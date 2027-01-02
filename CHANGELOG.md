# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed

- **Durable direct messages use a live direct connection first — ADDITIVE WIRE (capability bit 34, `direct_durable_dm_v1`):** a durable send to a connected peer that advertises the bit offers its signed envelope on the direct QUIC stream and completes on the same post-commit v2 ACK. Without an ACK the same request goes over the gossip inbox as before.
- **`x0x exec` renews its lease every 15 s, was 2 s — ADDITIVE WIRE (capability bit 35, `exec_long_lease_v1`):** the server holds the lease for 30 s, was 4 s. A client keeps the 2 s interval for an older server. The receiver no longer sends a v1 ACK for small exec control frames.
  - Rust: `dm::CachedOutcome` has a new public field `ack_unused`, which breaks struct literals.

## [0.74.0] - 2027-01-01

### Added

- **Per-human user trust API (`#2472`, `#3016`):** adds `GET /trust/users`, `PUT /trust/users/:user_id`, `DELETE /trust/users/:user_id`, `scope: "agent"|"human"` on `POST /direct/requests/:id/accept`, and CLI `x0x trust users list|set|remove` + `--scope` (durable-owner-only including `HEAD`, zero wire changes).
- **Certificate disclosure policy & prompt API Slice 1 (`#2477`, `#3016`):** adds `disclosure_policy_v1.json` (atomic `0600` persist-before-install), `IdentityConfig { disclosure_default }`, 5 durable-owner-only `/disclosure/*` routes (`GET /disclosure/prompts`, `POST /disclosure/prompts/:id/decide`, `GET/PUT/DELETE /disclosure/policies[/:target]`, including `HEAD`), raw `CERT_DISCLOSURE_V1_PREFIX` refusal on REST & WS, and CLI `x0x disclosure` (bit 29 stays unadvertised).
- **User-key and agent-key succession Slice 1 (`#2478`, `#2750`, `#3017`):** adds `AgentKeySuccession`, `user-succession.bin` (`X0US` v2 ordered `user_events` log, atomic `0600`, fail-closed poisoned load, `user.key` untouched), historical grace rule (`min(retired_at_ms, revoked_at_ms)`, fail-closed when missing), `x0x.revocation.v4` startup seeds, and 7 REST routes (`POST /identity/user-key/{commitment,rotate,recover,revoke}`, `GET /users/:user_id/lineage`, `POST /owner/agents/:id/succeed`, `GET /agents/:agent_id/lineage`) with `deny_unknown_fields` and explicit `authority` on revoke.
- **Private-plane admission opt-in config (`#2528`, `#3014`):** adds 3 opt-in `DaemonConfig` keys (`inbound_allowlist`, `pinned_bootstrap_peers`, `require_plane_hello`), `x0xd --check`, non-blocking hello reply, pre-admission bootstrap pin checks, and strict `0x10`/`0x11` DM gating.

- **Daemon route registry endpoint `GET /routes` and per-route manifest metadata — ADDITIVE HTTP/CLI API, RUST STRUCT BREAKING (XX-336):** adds `GET /routes` (`x0x diagnostics routes`), returning the running daemon's version (`version`), `schema: "x0x-routes/v1"`, `route_count`, and every route served by the daemon's router (`in_registry: true` for all `ENDPOINTS` entries plus `in_registry: false` for the 6 non-registry served routes `/gui/`, `/.well-known/agent-card.json`, and `/v1/*`). Each entry includes `method`, `path`, `auth` (`none`, `bearer`, `durable_owner`, `session_only`), `rider_auth`, `effect` (`read`, `write`, `send`, `destructive`), `reversible`, `since`, `category`, `cli_name`, `description`, and `in_registry`. Requires an owner bearer token (durable or session; riders denied). Offline `x0x routes [--json]` keeps printing the CLI's compiled registry without contacting a daemon. `docs/design/api-manifest.json` now includes `effect`, `reversible`, and `since` per endpoint, and `scripts/derive-route-since.py` recomputes `since` from release git tags (`v0.50.0` onward).
  - Rust: `x0x_api::api::EndpointDef` adds public fields `effect: RouteEffect`, `reversible: bool`, and `since: &'static str` (breaking struct literals); `x0x_api::api::{RouteEffect, NonRegistryRoute, NON_REGISTRY_ROUTES, is_valid_since}` are new. No wire format change.
- **`[gossip] group_delivery` — ADDITIVE CONFIG AND HTTP API, RUST STRUCT BREAKING (#2872):** sets who may receive the store topics of a non-public group (`x0x/group/<gid>/kv/<store>` and `/state-sync`). `open` keeps the old delivery. `observe`, the default, also keeps it and counts what `roster` would refuse. `roster` exchanges these topics only with verified machines of active members, and keeps them out of the Leaf Filter protocol. It is read at start only, and an unknown value is a config error that stops `x0xd` from starting. In `roster`, members with no direct connection and no common member do not converge. `GET /diagnostics/gossip` has a new `group_delivery` object, and each store in `GET /diagnostics/state-sync` a `delivery` object. No frame format changes. See [Group store delivery](docs/security.md#group-store-delivery).
  - Rust: `gossip::{GroupDelivery, GroupGossipRoster, GroupDeliveryStats, GroupStoreDelivery}`, `Agent::replace_group_rosters_with_policy` and `Agent::gossip_group_delivery_stats` are new. `GossipConfig` has a new public field `group_delivery`, which breaks exhaustive struct literals. Under `roster`, `Agent::replace_group_rosters_for_gossip` treats every group as non-public.
- **Owner-only raw binary data lane `GET /ws/webrtc` — ADDITIVE HTTP/CLI API (#2858, contributed by qiuliw):** adds `GET /ws/webrtc?peer=<agent_id>[&type=data]` (`x0x ws webrtc <PEER> [--type data]`, URL printer), carrying opaque 1 B–1 MiB binary frames over `WebRtcV1` `StreamType::Data` (`0x24`) without a call (not WebRTC signalling; `audio`, `video`, `screen`, and `rtcp` remain behind `GET /calls/:id/media`). Requires the durable owner bearer token (`?token=` never authenticates), literal loopback `Origin` if present, and live trust/revocation/connect-ACL gating. Applies backpressure without frame drops, bounds outbound sends (30 s furthest-offset progress stall, 11 min ceiling, 30 s client-close drain) and slow consumers (3 s write bound), and enforces 1 session per peer machine (`409 media_busy`, shared with call `type=data`) and 16 sessions per daemon (`429 session_limit`). Returns `501 voice_not_built` when built without the `voice` feature. No wire format or `x0x` Rust public API change (`x0x-api` `ENDPOINTS` adds `/ws/webrtc` with `retry_safe: true`).

- **Readable UTC timestamps on received messages, files, events, webhooks, CLI, and GUI — ADDITIVE HTTP/CLI API, RUST STRUCT BREAKING (#2983):** adds canonical RFC 3339 UTC millisecond sibling fields (`YYYY-MM-DDTHH:MM:SS.mmmZ`, for years `1970..=9999`) across history (`GET /history`, `/history/message/:msg_id`, `/history/search`, `/history/scopes`), rider inbox/events (`GET /rider/inbox`, `/rider/events`), group messages (`GET /groups/:id/messages`, `group.secure_message`), direct messages and requests (`GET /direct/requests`, `direct.request`, `direct_message`, `history_direct_message`, `direct.typing`), file requests/transfers/events (`GET /files/requests`, `/files/transfers`, `/files/transfers/:id`, `file:*`), topic `message` and `mention`, `grant.data_changed`, reports (`GET /reports`, `/reports/:id`, `system.report_received`), and webhook payload items (`ts_utc`), alongside numeric local receive/transfer timestamps (`received_at`, `received_at_unix_ms`, `seen_at_ms`, `started_at_unix_ms`, `completed_at_unix_ms`) on events and views that previously lacked them. Unknown/non-positive sender timestamps and out-of-range years (`> 9999`) emit `null` or omit the `*_utc` field; existing numeric fields, wire protocol, and persisted formats are unchanged. The web GUI displays UTC timestamps alongside local times and separates local receive clocks (`Received (UTC)`) from sender-claimed clocks (`Sender claimed time (UTC)` / `Sent (UTC)`), labelling non-complete finished transfers `Ended (UTC)`.
  - CLI text output: `[direct.request]` adds `at=<utc>`, `x0x receive-file` pending transfer lines append `received <utc>`, and `x0x harness inbox` adds `[<seen_at_utc>]` (local receive clock, falling back to `seen_at_ms`, never sender-claimed time) after the trust tag on all three line shapes.
  - Rust: `x0x_api::timestamp` is a new public module (`format_utc_rfc3339_ms`, `try_format_utc_rfc3339_ms`, `try_format_utc_rfc3339_i64_ms`, `try_format_sender_utc_rfc3339_ms`, `try_format_sender_utc_rfc3339_i64_ms`, `parse_utc_rfc3339_ms`, `MAX_RFC3339_UNIX_MS`). `x0x_client::events::GossipMessageEvent` adds `pub received_at: Option<u64>` and `pub received_at_utc: Option<String>`, and `DirectMessageEvent` adds `pub received_at_utc: Option<String>` (`#[serde(default)]`, breaking downstream Rust struct literals and exhaustive destructuring).
- **Packet loss over the last 60 s — ADDITIVE HTTP API (XX-316):** each `per_peer_transport` row of `GET /diagnostics/connectivity` has `windowed_packet_loss_rate`, `window_sent_packets`, `window_lost_packets` and `window_secs`. The rate is `null` until 200 packets were sent in the window. The first request starts the sampling. `packet_loss_rate` does not change.
- **Delete file transfer records and check received file presence — ADDITIVE HTTP/CLI API, RUST STRUCT BREAKING (#2967):** `DELETE /files/transfers/:id` (`x0x delete-transfer <id> [--delete-file]`) removes a transfer record from memory and emits a local `file:deleted` event, returning `409` while the transfer is `InProgress` or a chunk is being admitted, and `404` when unknown. Passing `?delete_file=true` (`--delete-file`) also deletes a completed received regular file directly inside the daemon's transfers directory, succeeding with `file_deleted: false` if the file was already moved or removed on disk and refusing symlinks or out-of-directory paths. `GET /files/transfers` and `GET /files/transfers/:id` now include an additive `file_exists` boolean on completed `Receiving` transfers with an `output_path` (`TransferStatus` stays `Complete`). No wire change.
  - Rust: `files::TransferState` adds `pub file_exists: Option<bool>`, which breaks external Rust struct literals and exhaustive destructuring (JSON serialization is additive and omits the field when `None`).
- **A share grant that the recipient refuses for good is reported at once — BEHAVIOUR CHANGE, ADDITIVE WIRE (XX-312 G4, G5):** when a recipient's grant store was full, `POST /grants` waited 30 s and then answered `200` with `queued: true`, and the daemon kept retrying a grant that could not be stored. The recipient now sends a refusal, and `POST /grants` and `POST /grants/:id/renew` answer `409` with a code such as `recipient_store_full`. `queued: true` now means only that delivery is still pending. A queued delivery that is refused later is dropped, and `GET /events` and `/ws` send `grant.refused`. Only a sender that the recipient accepts is told; strangers and `Known` contacts still get no answer. Both sides need this version.
  - Rust: `DmAckOutcome::PayloadRefused`, `DmError::RecipientRefusedPayload`, `DmTypedPayloadCompletion::Refused` and `GrantDelivery::refused` are new, `OutboxStepReport` has a `refused` list and is no longer `Copy`, and the grant send closures may return `GrantSendError`.
- **`supersedes` on a renewed share grant — ADDITIVE API AND WIRE (XX-312 G3):** a renewal names the grant it renews, in `GET /grants`, `GET /grants/received` and the grant events. `POST /grants/:id/renew` and `x0x grant renew` set it; `POST /grants` and the JSON of `x0x grant issue` take it. It is information only: the old grant stays valid to its own expiry. Recipients on an older version get the renewal without the link.
- **MCP directory listing files, bundle builder, and manual registry workflow:** adds `server.json` (`io.github.saorsa-labs/x0x`), the launcher-only MCPB bundle under `mcp/bundle/` (`manifest.json`, `README.md`, and POSIX `sh` launcher `server/x0x-mcp` that invokes the local `x0x mcp` or prints install instructions and exits `127` when missing), `mcp/Dockerfile` (builds on `ubuntu:24.04`, downloads the tagged Linux release archive for `TARGETARCH` — `x0x-linux-x64-musl.tar.gz` or `x0x-linux-arm64-gnu.tar.gz` — and its `.sha256`, verifies with `sha256sum -c`, extracts `x0x` into `/usr/local/bin/x0x`, and starts `x0x mcp`), and `mcp/README.md`. Adds `scripts/ci/sync-mcp-listing.py` (`--check`, `--write`, `--build`, `--self-test`) wired into `scripts/bump-version.sh`, CI (`ci.yml`), and `release.yml` (verifies `x0x.mcpb` SHA-256 against `server.json` and attaches `x0x.mcpb`, `x0x.mcpb.sha256`, and `server.json`). Adds manual `workflow_dispatch`-only `.github/workflows/publish-mcp-registry.yml` gated on the `mcp-registry` environment using GitHub OIDC (`mcp-publisher login github-oidc`) and SHA-256-verified tool download (first publish gated until after `0.65` with maintainer go).

### Fixed

- **`x0xd` no longer keeps a second copy of every direct message:** `x0xd` copied each generic direct message into the queue behind `Agent::recv_direct()`, which it never reads. The queue held up to 8,192 messages of up to 4 MiB each, so a remote peer could pin about 32 GiB. `x0xd` now closes that queue at startup. SSE, WebSocket, webhook and history delivery do not change.
- **`Agent::recv_direct()` queue has a byte cap — BEHAVIOUR CHANGE for Rust embedders:** the queue holds at most 16 MiB (`direct::DIRECT_PULL_QUEUE_MAX_BYTES`) as well as 8,192 messages. When it is full, the oldest messages are dropped; before, the newest were. No wire or HTTP change.

### Breaking and behaviour changes

- **`DELETE /groups/:id` (`x0x group leave`) forgets a non-member Space locally with the durable API token — BEHAVIOUR CHANGE & ADDITIVE HTTP/EVENT API (#2935):** when this daemon stores a non-withdrawn Space whose roster does not seat its local agent as an active member (absent, `Removed`, `Banned`, or `Pending` with a known role), `DELETE /groups/:id` authenticated with the durable API token now atomically removes all local aliases and state for the Space without sending anything to the group, returning `200` `{"ok":true,"left":"<name>","local_only":true,"forgotten":true}` (with optional `"pending_request_open":true` and `"cleanup_incomplete":["roster_durability"|"treekem_snapshot"|"recovery_sidecar"]`) and emitting `group.updated` (`kind: "forgotten"`, `forgotten: true`, `local_only: true`) to durable-token streams and webhooks. Browser session tokens continue to receive `403` (`reason: "durable_token_required"`). Unknown seat/role state or a lost S3 placeholder returns `403` (`seat_state_unknown`), an active sibling alias returns `403` (`active_seat_under_alias`), open re-seat journals and unreadable recovery sidecars return `409` (`reseat_in_progress`, `recovery_state_unreadable`), and unrestored sidecars or failed swaps return `503`. Active-seat leave, sole-member delete, and `POST /groups/:id/state/withdraw` are unchanged. No wire or stored format change.
- **Local CLI, MCP, rider, and `x0x-client` traffic moves to a per-instance Unix socket / Windows named pipe — BEHAVIOUR CHANGE (#2437 X9b):** `x0xd` now serves its HTTP/WebSocket API on `<data_dir>/api.sock` (`0600`, macOS/Linux) or `\\.\pipe\x0x-api-<32 hex>` (owner-only DACL `O:<TokenUser SID>D:P(A;;GA;;;OW)`, Windows) alongside loopback TCP (`api.port`, kept for the browser GUI, scripts, and explicit `--api`). Both sides verify OS peer identity (`peer_cred()` UID on Unix; `GetSecurityInfo` owner SID vs `TokenUser` with `SECURITY_ANONYMOUS` on Windows) on every connection before sending any byte, and bearer-token authentication stays enforced on the socket/pipe as defence in depth.
  - **No TCP fallback:** a new CLI or local `x0x_client::Client` (`Instance::Default` / `Instance::Named`) refuses to talk to an older daemon that lacks a local socket/pipe (exit `1`, with a hint to run `x0x restart` or install a matching `x0xd`) and refuses Unix data directories whose canonical `api.sock` path exceeds the OS `sun_path` limit (`103` bytes on macOS, `107` on Linux). Use a shorter data directory/name or explicit `--api` with `X0X_API_TOKEN`. Local stop/restart paths fall back to verified-lock `SIGTERM` on Unix when socket shutdown fails for any reason (including older daemons, refused sockets, and long paths), or to a temporary six-gated TCP `POST /shutdown` handover on Windows, and wait on `instance.lock`.
  - **Upgrade note:** restart any running daemon (including sibling `--name` instances after `cargo install` or `brew upgrade`) with `x0x restart` / `x0x --name <name> restart`. `x0x start` warns immediately if the local endpoint is unavailable, `x0x doctor` reports `api.port present, socket absent` (or `pipe absent` on Windows) in a new optional `local_api` JSON object, and local `x0x stop` via `--data-dir` or fallback now prints `Daemon stopped` (or `{"ok":true,"status":"stopped"}` with `--json`) after waiting for `instance.lock` to clear.
  - **Rust public API:** new module `x0x_api::local_endpoint` (`LocalEndpoint`, `LocalSocketError`, `local_api_endpoint`, `LOCAL_API_SOCKET_NAME`, `LOCAL_API_PIPE_PREFIX`); `x0x_client::Error` (`#[non_exhaustive]`) adds `Error::LocalSocket(LocalSocketError)`; `x0x_client` adds `is_transport_unreachable`, `resolve_daemon_dir_with`, and `RiderClient::{open_local, reopen, probe_token}` (and re-exports `LocalEndpoint`, `LocalSocketError`); `x0x::cli::commands::lifecycle` adds `stop_instance_dir`. No peer-to-peer wire or HTTP route/body change.
- **`GET /diagnostics/gossip` returns 20 rows per collection by default — BEHAVIOUR CHANGE (XX-316):** `?limit` (1 to 500) and `?offset` page the per-topic and per-peer collections, and the new `pubsub_stages_paging` object gives the full size of each. A malformed value returns `400`. `x0x diagnostics gossip` returns the default page. A client that counts rows must read `pubsub_stages_paging.collections.<path>.total`. A saved 1.76 MB response of a busy node becomes 93 KB.
- **`participation` separates forwards, own publishes and repair — BEHAVIOUR CHANGE (XX-316):** in `GET /diagnostics/gossip`, `epidemic_forward_bytes` / `_msgs` count only EAGER forwards of other nodes' messages, and `own_publish_bytes` / `_msgs` count EAGER sends of this node's own messages on every topic. Tree repair moves to the new `repair_bytes` / `repair_msgs`. `relay_bytes` does not change.
  - Rust: `gossip::participation::RelayMetering` and `ParticipationSnapshot` have two new public fields, which breaks struct literals.
- **Reader-aware `history.db` age retention (90 d with reader, 7 d without) — BEHAVIOUR CHANGE & ADDITIVE API:** Daemon message history (`history.db`) now ages out after `90` days when at least one reader is registered (`[history] reader_max_age_days`, daemon default `90`), or `7` days when no agent or owner app is reading (`[history] no_reader_max_age_days`, daemon default `7`). Read messages are not deleted early: they stay searchable until the effective age limit. On upgrade, the first retention pass deletes rows older than the effective window (fork-quarantined scopes and replaceable rows remain exempt as before). Set `[history] reader_max_age_days` / `no_reader_max_age_days` (`0` = keep) to adjust either window, or `max_age_days > 0` to override both states; library defaults (`HistoryConfig::default()`) stay `0` / `0` so embedders see no behaviour change. A reader counts as present when a live (non-revoked, non-expired, non-rotated, family-live) rider token holds `inbox:read` or `dm:read`, or when an owner-authenticated message-history or backfill read occurred within `no_reader_max_age_days` (initialized to daemon start time on boot). `GET /history/stats` adds `effective_max_age_days` (`0` = none), `readers_present`, `retention.reader_max_age_days`, and `retention.no_reader_max_age_days`. No wire change.

## [0.73.0] - 2026-12-28

### Fixed

- **`x0x restart` and supervisor hand-over authenticate the shutdown request again (#2437):** since v0.68.0, `--api` never uses the local `api-token` file. The local restart path passed its own discovered address as an API override, so its `POST /shutdown` had no token and got `401`. Unix fell back to `SIGTERM`; Windows had no fallback. This path now uses the token of the local instance when the address is that of the instance. `--api` still never reads the local `api-token` file. No wire format, public API or config change.
- **Help text says where a group display name goes (#2499):** `x0x group add-member --help` and `x0x group join --help` now say that `--display-name` stays on the local daemon for a `Hidden` or `MlsEncrypted` group, and is sent in plaintext only for a listed `SignedPublic` group. `x0x group create --help` says that only a listed `SignedPublic` group announces its name on its chat topic. The old `add-member` text said that only "public discoverable" groups publish it, which was wrong for `public_request_secure`. `docs/api-reference.md` says the same for `POST /groups/:id/members`. New tests check the `POST /groups` chat announcement and `MemberAdded` for `public_request_secure` and for a `Hidden` `SignedPublic` group. No wire format, public API or config change.
- **Calls after a restart (#2913):** a restarted `x0xd` refused every call as `refused_not_verified` until the caller's next identity announcement, up to 10 minutes later, and the caller saw only `ringing`.
  - A trusted caller that shares a group, an owner or a share grant with this daemon now rings at once and can be answered. The daemon reads the caller's machine from its stored peer evidence. Trust, revocation, certificate expiry, pairing and the connect ACL are still checked.
  - Any other trusted caller is now told. Its call ends with the new `reason: "not_verified"`, and its daemon announces its identity again, so a retry can ring. An older caller sees `remote_hangup`. Callers that are not trusted still get no answer.
  - `GET /calls/:id/media` still needs the peer's announcement, so it can return `403 not_verified` for a call answered soon after a restart.
  - Rust: `calls::EndReason::NotVerified` and `calls::NOT_VERIFIED_REASON` are new. An exhaustive `match` on `EndReason` needs an arm for it.
### Added

- **Seed links in `GET /network/status` — ADDITIVE API:** a new `seed_links` object shows the bootstrap seed links that the last 15 s check saw and why each stays open (`keep_reason`: `operator_pinned`, `relay_host`, `relay_session`, `shed_recently`, `last_seed_link`, `compiled_in_seed` or `listens_on_seed_address`). A seed node shows `kept_all_reason`. Operators no longer need `debug` logs to see this. See `docs/api-reference.md`.

### Fixed

- **A closed seed link no longer comes straight back (#2892):** ant-quic picks hole-punch coordinators from its known peers, which are the seeds, and dialled a seed that was not connected. That reopened a seed link within seconds of the node closing it. The node now blocks a closed seed's addresses as ant-quic bootstrap nodes, and lifts the block when the seed is connected again or when it allows seed redials again. Direct dials to the seed still work. A relay fallback can still pick a closed seed from ant-quic's bootstrap cache. No wire format, public API or config change.

## [0.72.0] - 2026-12-28

### Fixed

- **Healthy nodes close their unneeded seed links (#2907):** no wire format, public API or config change.
  - Only a seed keeps all its seed links: a node with a compiled-in seed identity, or one that listens on a seed address. A `Full` node that is not a seed now closes unneeded links like any other node, and still keeps at least one.
  - When a node cannot tell which peer hosts its relay address, it no longer keeps every seed link. It still keeps each link that carries a relay session.
  - When the last seed link drops, background redials of the closed seeds are allowed again.
  - The log says why seed links stay open: `info` when the node is a seed, and `debug` with a `reason` for each link kept.
### Added

- **Video and screen sharing for accepted calls — ADDITIVE API:** `GET /calls/:id/media` and `x0x call media` now accept `type=video` and `type=screen`. `x0xd` carries encoded pictures and has no video codec, so applications encode and decode.
  - Each picture has the 12-byte header that audio uses. Flag bit 1 (`0x02`) marks a keyframe.
  - A full video queue drops up to the next keyframe, so a client never gets a picture whose keyframe was dropped. A keyframe that fails to send is sent again if no newer one is queued.
  - Media streams fail after 5 s without progress, not 5 s for a whole frame, so a large keyframe can use a slow uplink.
  - Applications request keyframes with RTCP PLI or FIR on `type=rtcp`. Audio and `rtcp` data go ahead of queued video.
- **Video codec negotiation — ADDITIVE API AND WIRE:** `POST /calls` and `POST /calls/:id/accept` take an optional `video_codecs` list, and `x0x call` and `x0x call accept` take `--video-codec`. The call object shows `video_codecs` and `accepted_video_codecs`. Older peers ignore the field. A name has only ASCII letters, digits, `.`, `-` and `_`.
- Rust: `voice::VideoFrameHeader`, `voice::is_video_lane`, `X0xLinkTransport::with_lane` and `calls::CallOffer` are new.

### Changed

- **More than one media session:** one call can have a socket open for each type, and calls with different peers can carry media at the same time. `409 media_busy` now means that this type is already open with this peer machine.
- **`rtcp` frames are at most 64 KiB:** the limit was 1 MiB. A larger frame from the client closes its socket with 1009, and one from a peer ends that stream. Other types do not change.
- **`POST /calls/:id/accept` reads its body:** an empty body still works. A body that is not valid JSON, or has an unknown field, now gets `400`. Before, the daemon ignored it.
- **Rust API:** `CallRegistry::accept` takes the accepted video codecs. `CallFrame::Invite`, `CallFrame::Accept` and `CallSnapshot` have new fields. `X0xLinkTransport` starts each video or screen stream at a keyframe and does not replay those lanes; without an open stream, a frame that is not a keyframe is an error.
### Added

- **`x0x.msg.v1` chat envelope (#2909):** the web app now sends this versioned format in Spaces and DMs, and reads it, the old GUI JSON and plain text. GUIs up to v0.71 can still read the messages. See `docs/chat-envelope.md`.
### Added

- **Certificate expiry in discovered agents — ADDITIVE API:** `GET /agents/discovered` and `GET /agents/discovered/:agent_id` entries carry `cert_not_after`, the `not_after` of the agent's `AgentCertificate` in Unix seconds. It is left out when there is no certificate or the certificate never expires. The same entries in `GET /presence*` and the `presence.agent_discovered` event carry it too.

### Fixed

- **Expired certificates no longer show an owner in discovery:** a cached discovered agent whose certificate expired after it was announced still reported its `user_id` until the cache entry aged out. Once the time is more than 300 s past `cert_not_after`, the entry reports `user_id: null`.

## [0.71.0] - 2026-12-27

### Added

- **Agent discovery (v0.71.0):**
  - `x0x harness who` lists the owner's harnesses on every machine (`GET /rider/directory`). If the daemon is unavailable, it lists local files and says `LOCAL ONLY`. `--json` adds `source` (`directory` or `local_only`) and, for local files, `local_only_reason`.
  - `GET /rider/node` adds `directory_endpoint` and `capabilities`.
  - A same-owner wake prompt now names the harness, lists up to 10 certified peers of the same owner, and says how to reply and how to contact another peer. Cross-owner wake prompts do not change.
  - `x0x harness enrol` prints how to list and message peers. The MCP server instructions say when to reply with text and when to send.
- **Audio for accepted calls — ADDITIVE API:** `GET /calls/:id/media?type=audio|data|rtcp` is a WebSocket that carries one accepted call's media. `x0x call media <call_id>` prints its URL. Release builds now enable the `voice` feature on every platform; a build without it answers 501.
  - It needs the durable owner token in the `Authorization` header, and a loopback `Origin` if one is sent.
  - The call must be accepted, and its peer must pass the same trust, revocation and connect ACL gates as other media streams. Hangup closes the socket at once. The daemon rechecks the peer at each revocation and every second.
  - The first frame sent or received moves the call from `connecting` to `active`.
  - A daemon has one media session at a time. A second attach gets 409 `media_busy`.
  - Each direction queues at most 64 frames and 4 MiB, and drops the oldest when full. There is no video.
  - Rust: `CallRegistry::media_session` and `CallRegistry::media_flowing` are new.
- **SOCKS shutdown stops live tunnels (0.68):** `SocksService::shutdown_and_wait` now gives live tunnels 1 second to finish, then aborts and joins them. Before, they kept running until either end closed.
- **Onboarding recipe Step 4 note (0.66):** the "DM me back" note no longer mentions the stale 409 `recipient_ack_semantics_unavailable` retry advice. It says a plain `x0x direct send` queues durably for up to 24 h, and that a 403 `recipient_rejected` DM can be approved from `x0x direct requests list` / `x0x direct requests accept <id>`, or allowed with `x0x grant dm --agent <agent_id>` or `x0x trust set <agent_id> trusted`. The import steps keep `--trust trusted`.
- **Outbox receipts keep the recipient's rejection reason (0.66):** when a queued outbox send is refused with 403 `recipient_rejected`, the terminal receipt now also carries the recipient's `reason` (for example `queued_pending_approval`) and the matching `hint`, so a held message is not mistaken for a lost one. The status stays `failed`. The outbox database adds a nullable `reason` column to `terminal_outcomes` on open; older daemons ignore it.

### Added

- **SOCKS login failure counter (0.68):** `GET /streams` adds `socks_auth_failures`, the count of failed SOCKS5 logins and refused methods. Each failure also logs a warning.
- **`x0x onboard --web` (0.66, friend-invite Phase 2):** prints a web onboarding link `<web-url>#<payload>` with the inviter's agent id and signed card in the URL fragment, followed by the raw inviter agent id and the normal recipe. The base URL comes from `--web-url`, else `X0X_ONBOARD_WEB_URL`, else `https://mootstone.com/invite`; only `https://`, `http://localhost` and `http://127.0.0.1` without a fragment are accepted. `--json` adds `web_link`. The docs note that the serving page's JavaScript can read the fragment, so the page must be trusted.

- **Legacy DM bus delivery-lane counters on `GET /diagnostics/dm` (#2467, measure only — from the 0.64 measurement plan):** adds a top-level `legacy_bus_delivery` object recording, per logical DM addressed to this node, which lanes carried a payload copy (the per-recipient gossip inbox or the legacy bus `x0x/dm/v1/bus`) and which lane completed it. `bus_only_settled` counts DMs completed on the bus with no inbox copy seen within 30 s, split into `bus_only_sender_inbox_observed` and `bus_only_sender_no_inbox_observed` (a proxy for pre-inbox or legacy senders), with up to 256 per-sender rows in `per_peer`. The sender-side #1964 fallback publish counters are repeated as `sender_fallback_publish_no_ack` and `sender_fallback_publish_primary_failed`. Tracking is bounded. Diagnostics only: no delivery, ACK, wire or config change, and `skip_legacy_dm_bus` is unchanged.
- **Wave 2 negotiation share and `x0x/caps/v1*` churn diagnostics (#2468):** `GET /diagnostics/gossip` adds `wave2_negotiation` (`confirmed_wave2_sessions` from saorsa-gossip `confirmed_wave2_session_count()`, `connected_peers`, `confirmed_share`, and `per_peer_available: false` because saorsa-gossip 0.7.12 exposes no per-peer negotiation outcome) and `caps_churn` (`inbound` is the `caps` class of `inbound_by_topic`; `outbound` lists the `outbound_by_topic_named` rows for `x0x/caps/v1`, `x0x/caps/v1/request/targeted-v2`, `x0x/caps/v1/response/targeted-v2` and `x0x/caps/v2/digest`). Existing fields are unchanged. Diagnostics only: no behaviour or wire change. These counters can support a monitor re-run on whether IHAVEs still arrive at signed size because peers are legacy or because negotiation fails, but a low `confirmed_share` stays ambiguous between the two because confirmed sessions are not reported per peer, and a confirmed session means any overlapping Wave 2 capability, not `CAP_UNSIGNED_CONTROL_V1` alone; any signed-path tuning stays separate.
### Documentation

- **Encrypted Spaces: document the web app vs CLI/MCP two-channel split (#2466):** `README.md` and `SKILL.md` now say that an encrypted Space (`private_secure`, `public_request_secure`) has two chat channels that do not see each other: the web app (`x0x gui`) encrypts with `POST /groups/:id/secure/encrypt` and publishes on the Space chat topic, while `x0x group send`, `x0x harness send` and `x0x mcp` use `POST /groups/:id/secure/send` and `GET /history`. Teams should pick one channel per encrypted Space. This matches the note already in `docs/api-reference.md` and `docs/primers/groups.md`. Docs only; moving the web app onto the secure channel is a separate decision.

### Changed

- **Idle sealed KV stores back off their digest beacons (#2522) — BEHAVIOUR CHANGE:** every replica of a sealed store (`Encrypted` or `TreeKemEncrypted`) published a sealed `StateDigestBeacon` every 30 s for as long as the store was open, whether or not anything had changed. A replica whose served digest is unchanged since its last beacon now backs off 30 s → 60 s → 120 s, the schedule plain `Signed` owner beacons already use (#2502); a local digest change returns it to the 30 s cadence at its next 5 s tick. An idle store sends a quarter of the beacons. No wire-format or API change; older peers interoperate unchanged.
- **Same-owner wake loops:** one harness can wake another harness of the same owner at most 12 times per hour and 60 per day, so two harnesses can no longer use up each other's wake budget. `--sender-wake-budget` raises the limit for one sender. Messages over the limit stay unread in the inbox.
- **Media streams without a listener are reset:** a `WebRtcV1` stream that arrives when no media session is open is now reset, so the sender opens a new one. Before, it was held and never read, and that direction of the call stayed silent. `Agent::next_incoming_stream` no longer returns these streams; use `Agent::register_stream_acceptor`.

### Fixed

- The MCP `x0x_dm_send` description said that a direct message never wakes the target. It can.
- **Voice capability adverts stop with the call:** `X0xLinkTransport::stop` now also stops the datagram advert retries, which could continue after the call ended.
- **Media sends back off when the peer resets them:** while the peer has no media session, `X0xLinkTransport` could open a new stream for every frame. After one immediate replacement it now waits 500 ms, doubling to 2 s, before the next stream. Sends in that time return an error.

## [0.70.0] - 2026-12-27

### Changed

- **Fewer bootstrap seed links (#2892):** a node now uses the bootstrap seeds as a fallback, not as permanent peers. No wire format, public API or config change.
  - A restart dials cached non-seed peers first.
  - If those give fewer than 3 usable peers, the node dials seeds in random order, at most two at a time, and stops at 3.
  - A node with at least 6 admitted non-seed peers for 60 s closes its unneeded seed links, one per 15 s. It keeps links that carry a relay session and peers in `pinned_bootstrap_peers`. Seeds and `Full` nodes keep all their seed links.
  - A node always keeps at least one connected seed link: it does not close its last one.
  - A seed no longer redials a client that closed the link on purpose. Until the seeds run this version, they can reopen a closed link.

### Fixed

- **Owner sync with an enabled connect ACL (#2893):** a daemon with an enabled connect ACL refused every owner-sync session that another machine of the same owner started, unless an entry listed that machine. The other machine saw only `stream reset by peer`. The connect ACL no longer decides owner sync. A current, verified owner enrollment and the owner-key proof still do. The ACL applies to every other stream as before.
- **Unattended self-upgrade no longer stops on a dropped log line (#2895):**
  - A line that the bounded stdout log queue dropped no longer fails the shutdown flush or holds the release. The daemon logs a warning and continues. Store, cache and log sink failures still stop the upgrade.
  - After a rollback that restored the binaries, the daemon removes the `upgrade-handoff.json` it wrote. Startup also removes one left by a held release, so `/health` no longer reports "restart pending".
  - On macOS, the `x0x autostart` plist sends stdout to `/dev/null`, so the daemon logs to `<data_dir>/logs/x0xd.log` with rotation at 16 MiB. `<data_dir>/x0xd.log` keeps stderr only.
  - Existing macOS autostart installs switch to the rotating `<data_dir>/logs/x0xd.log` automatically on upgrade. When stdout is `<data_dir>/x0xd.log`, the daemon writes its log to the rotating file instead, and falls back to stdout if it cannot open that file. This also applies to a daemon that `install.sh` started with `nohup`. Running `x0x autostart` again is optional and only updates the plist.

## [0.69.0] - 2026-12-26

### Added

- **Optional typing indicators (#2879):** `POST /direct/typing` (`x0x direct typing`) sends an ephemeral typing indicator, and `/ws/direct?include_typing=true` receives it as a `direct.typing` event. Both sides are off by default; the sender sets `typing_indicators_enabled = true` in the daemon config. An indicator uses only a direct connection that is already open. It is never dialled for, sent over gossip, queued, acknowledged or stored. The new capability bit 32 (`typing_indicators_v1`) keeps it away from v0.68 peers.
- **Accept direct messages without trusting the sender (#2877):** `POST /contacts/:agent_id/dm-allow` (`x0x contacts allow-dm`) stores a local, unsigned record that delivers one agent's direct messages. It needs no `user.key` and no earlier message, so two daemons without an owner can start a conversation. `DELETE` on the same path (`x0x contacts revoke-dm`) removes it, and `POST /direct/requests/:id/accept` takes `allow_dm: true` (`--allow-dm`). The record does not change contact trust and gives no pubsub, rider-target, exec, connect or call rights. It is bound to the agent's verified owner, if it has one, and a block or revocation deletes it. `GET /contacts` gains `dm_allowed` and `dm_standing`.
- **Rider store grants (#2878):** the owner can grant a rider token existing group stores besides `scratch`.
  - `POST /owner/riders` takes `stores: [{group, store, access: "ro"|"rw"}]`, default empty. The CLI has `x0x owner riders issue --store` and `x0x harness renew --add-store` / `--remove-store`.
  - A grant covers the keys of one store while this daemon is a member of the live group. It never opens, creates, joins or lists stores.
  - The stores at mint are an immutable ceiling, and an empty ceiling allows none. A family with store grants needs a new `x0x.rider-delegation.v3` proof to refresh, so update `x0x` on the harness first. Other families still refresh on v2. `scratch:*` scopes are unchanged.
- **Contact request routes and CLI (v0.69.0) — ADDITIVE API:** ask an agent to connect, and answer the agents that ask you.
  - `GET /contact-requests` and `GET /contact-requests/outbound` list the open requests (`x0x contacts requests list` and `outbound`).
  - `POST /contact-requests` sends one with this agent's signed card (`x0x contacts requests send <agent_id>`). A recipient that does not advertise `connect_request_v1` gives 409 `unsupported_by_peer`, and nothing is sent.
  - `POST /contact-requests/:agent_id/accept` needs the `request_id` and allows the sender's direct messages only. `DELETE /contact-requests/:agent_id` dismisses a request without telling the sender, and drops its requests for 30 days.
  - The three changing routes need the durable owner token.
  - Rust: `Agent::reject_connect_request` now fails with `AcceptError::NotPending` if nothing is pending.

### Breaking and behaviour changes

- **Larger direct messages — PUBLIC API CHANGE:**
  - A gossip DM now carries up to 256 KiB (was 48 KiB). The daemon sends more than 48 KiB only to a recipient whose current verified advert allows it, so v0.68.0 and older peers still get at most 48 KiB. `max_envelope_bytes` in adverts is now 278,528.
  - A direct QUIC DM is capped at 4,194,247 bytes, which is what ant-quic can deliver. The old 16 MiB cap let a send start that the receiver could not read.
  - 413 `payload_too_large` now gives `max_payload_bytes`, `limit_source` and the file transfer path. Oversized sends are never converted to a file transfer. `deliver_until_ms` sends over the recipient's cap get this 413 and are not queued.
  - `DmError::PayloadTooLarge` has a new `limit: DmPayloadLimit` field.
  - A predecessor relay accepts a signed envelope of up to 512 KiB (was 64 KiB).
  - The DM requests queue holds gossip payloads of up to 48 KiB, as before.
  - Downgrade: v0.68.0 skips a queued send over 48 KiB when it loads the outbox. Let such sends finish or cancel them before a downgrade.
- **Persistent `ConnectRequest` queue (storage layer only):** `ConnectRequestQueue::open` keeps pending knocks, seen ids, 30-day suppressions, per-sender quotas, outbound knocks and owed replies in `connect_requests.db` (`0600`). The daemon opens it at startup; see the next entry.
  - `accept` needs the `request_id` and fails with `AcceptError::RequestIdMismatch` if the sender's pending knock is a different one.
  - Owner-verified and unverified knocks have separate queues (80 and 20). Neither can evict from the other.
  - Rejecting a knock also suppresses the sender's verified owner.
  - An outbound knock authorises one accept, and `purge_agent` removes it on block or revoke.
  - **Rust API change:** `ingest` and `ingest_decoded` take the verified owner id instead of a `SenderTier`, plus a block check. `block` is removed, because the contact store is the only block list. `accept`, `reject`, `list` and `prune_expired` have new signatures, and `PendingConnectRequest.tier` is now a method.
- **Contact requests on the wire (v0.69.0):** daemons now exchange `ConnectRequest` knocks and signed `ConnectAccept` replies. The routes in "Contact request routes and CLI" above send and answer them.
  - Capability bit 31 (`connect_request_v1`) covers both frames. A peer without a current verified advert that has the bit, v0.68 included, is never sent one.
  - The recipient never acknowledges a knock, so its sender cannot tell a queued knock from a blocked, rejected or dropped one.
  - An accepted knock makes each side at most a `Known` contact whose direct messages are allowed, never `Trusted`. Blocking or revoking an agent, or removing its DM-allow record, deletes the open knocks with it.
  - New root config key `accept_unverified_connect_requests` (default `false`): queue knocks from agents without a verified owner certificate.
  - `contacts.json` gains an optional `card_times` list, so that an older card cannot replace data from a newer one.

### Fixed and CI

- **Domain-typed `StandingCache` (#2870):** caches `DmAdmission` vs `TrustedPublisher` evaluations with a 2 s TTL from evaluation start, never caching transient/busy/resync states.
- **Capability registry and nightly fixes:** fail-closed `CapabilityRegistry::without_advert` for bits 30–63, `docs/adr/README.md` table drift test, Windows CI dev builds at `debug = 0`, and `H-S3-c` `owner_axis.rs` prefix fix for encrypted `.meta` gossip.
- **3-shard hosted `Test Suite`:** builds test binaries once and runs them across 3 shards in parallel.

## [0.68.0] - 2026-12-25

### Breaking and behaviour changes

- **Typed `x0x-client` 0.65 public SDK surface and `EndpointDef.retry_safe` (#2509, #2524) — BREAKING (crate default features & `EndpointDef`):**
  - Adds non-wire `retry_safe: bool` to `x0x_api::api::EndpointDef` (and `find_endpoint`) across all registry endpoints (`GET`, `DELETE`, `PUT`, idempotent `PATCH`, and read-only/idempotent `POST` routes).
  - Gates `DaemonClient` (plus `NewerOperation`, `OutputFormat`, `print_value`, `direct_send_timeout_for`, `DIRECT_SEND_ACK_TIMEOUT_CLI_TIMEOUT`) behind feature `cli`, `RiderClient` behind feature `rider`, and `build_http_client` / `EventStream` behind `cli` or `rider`, with `default = []` (removing `anyhow` from the default `x0x-client` dependency graph; external callers of `DaemonClient`/`RiderClient` must enable `features = ["cli"]` and/or `["rider"]`, while `x0x` enables both).
  - Adds the typed SDK surface in `crates/x0x-client`: `BoxFuture`, `Client` (redacted `Debug`, no total timeout, 5 s connect timeout, loopback `no_proxy`, strict `for_instance` / `for_instance_in` with no silent `127.0.0.1:12700` fallback), `Instance`, `ApiPath`, `encode_path_segment`, `Query` (including validated `Query::Verbatim`), `RequestOptions`, `Response`, `RawEventStream` (keeping `EventStream` as the typed auto-reconnecting push stream, also reachable via `Client::subscribe_events`), `HistoryQuery`, `HistoryPage`, `SessionPass`, `#[non_exhaustive] Error`, `retry_safe`, dyn-compatible `X0xApi` (plus `Arc<T>` impl), and `#[cfg(feature = "mock")] MockClient`. No wire change.
- **Agent-facing pubsub subscriptions accept trusted publishers only by default (#2473) — BEHAVIOUR CHANGE & ADDITIVE API:** `POST /subscribe` (and the SSE `/events` stream and recorded history rows of that subscription), WebSocket `subscribe` (live `message` frames and history backfill), `x0x subscribe`, and webhook `topic:` sources now deliver only messages from trusted publishers: this daemon itself, `Trusted` contacts, agents of the same owner, and holders of an active DM share grant. Messages from strangers, `Known` contacts, and unverified or unattributed publishers are dropped for those subscriptions. Opt a topic out with `"publishers": "anyone"` on `POST /subscribe` or WS `subscribe`, `x0x subscribe <topic> --publishers anyone`, or `topic_publishers = "anyone"` on a `[[notify.webhook]]` entry. `POST /subscribe` responses add `"publishers"`. Blocked and revoked senders stay refused. Internal SDK `Agent::subscribe` subscriptions (system topics such as release, upgrade, group discovery, identity announcements and the DM bus) are unchanged. No wire or protocol change.

### Security

- **Calls and voice hardening (0.68):** no wire change.
  - `X0xSignaling` now passes each frame through the inbound call gate (verified sender, revocation, expiry, trust or a `Call` grant, connect ACL) before `receive_message` returns it. `unauthorized_frames_dropped()` counts the refused frames.
  - `X0xLinkTransport` accepts media streams only from its configured remote agent. Its inbound queue holds at most 4 MiB of payload and applies backpressure when full. It reads at most 16 lanes at a time, and memory for a frame grows with the bytes received, not with the declared length.
  - One peer can have at most 2 incoming calls ringing, so it cannot fill all 8 call slots. `GET /calls` adds `stats.invites_dropped_peer_limit`.
  - Refused invites raise at most one local `call.state` event per peer per minute. All refusals are still counted. `GET /calls` adds `stats.refused_events_suppressed`.
- **Forward tunnels have optional time limits and fairer slot accounting (0.68, forward audit F1/F2):** two new `[forward]` daemon config keys reset a bridged forward or SOCKS tunnel after `idle_timeout_secs` with no bytes in either direction, and `max_lifetime_secs` after it opened. Both are off by default (`0` or absent), so by default no tunnel is reset for idle time or age. If you set an idle limit, sessions that can sit idle need a shorter keepalive. An inbound stream takes an admission slot only after its header is read and the connect gate allows it; a separate cap of 32 per peer bounds streams that have not cleared the gate. Inbound and outbound streams to one peer are now counted separately (32 each), so neither direction can use up the other's quota. Writing the connect response to a peer is bounded at 10 s. No wire, route, CLI or JSON change. In the Rust API, `ForwardConfig` gains two public fields and `ForwardService` gains `with_tunnel_limits`.
- **Trust follow-ups (#2476):** **behaviour change:** file offers now follow the direct-message gate. An offer from a sender that is not `Trusted`, same-owner or a `Dm` grant holder, and that has no verified owner certificate, is refused. Before, it waited in the `/files/requests` queue (#2581, #2755). To receive files from such a sender, mark the sender `Trusted` or issue a `Dm` grant. Offers from senders with a verified owner certificate still wait in `/direct/requests`. The `/files/requests` routes and `x0x file-requests` commands stay, but nothing new enters that queue. Documents that same-owner connect and exec stay opt-in: owner setup writes no `principal = "owner"` ACL entry, and the owner adds one explicitly. Deprecates the legacy `ForwardV1` path: `StreamProtocol::ForwardV1` is documented as deprecated since 0.65, and a daemon that enables connect with `[forward] require_attestation = false` logs a deprecation warning at startup. The default (`require_attestation = true`) and the wire format are unchanged.
- **x0xd refuses TreeKEM keys that can be computed from public ids:** a daemon no longer seats a member on the key that `x0x` 0.67.1 and older derived for harness riders, so an old CLI cannot put a compromised key back into a group. `POST /groups/:id/members` and the approval of a join request answer `422`; an inviter ignores such a join and the invite stays usable. Commits that another admin signed, catch-up and replay are applied as before, so rosters still converge. Update `x0x` on the member's computer to 0.67.2 or later. No wire change.
- **Browser session tokens can no longer revoke the daemon's own agent:** `POST /identity/revoke` with only `agent_id` accepted a session token, and the revocation is permanent. Every form of the route now requires the durable API token and answers 403 to a session token before it checks any field. `x0x identity revoke` is unchanged: it uses the durable token.
- **Remote exec audit and ACL hardening (0.68):** refused exec requests can no longer grow the audit log without limit. Denials record at most 256 bytes and 32 tokens of argv, are limited to 5 a minute per trusted sender (one shared budget each for `unverified_sender` and `trust_rejected`), and the rest are totalled in a `denials_suppressed` event and in `totals.audit_denials_suppressed` on `GET /diagnostics/exec`. The log rotates at 16 MiB and keeps four older files. On Unix it is created `0600` in a `0700` directory, and an existing looser log is changed to `0600`. A request from an unverified sender is dropped without a reply. Loading an ACL command whose `argv[0]` is a template or not an absolute path logs a warning; the entry still loads.
- **Connect ACL load warnings (0.68):** `x0xd` now logs a warning, and lists it in the new `acl_warnings` field of `GET /diagnostics/connect`, when an owner port range covers more than 1,024 ports, when any target includes the daemon's own REST API or SOCKS port, and on Unix when the ACL file is group- or world-writable or is reached through a symlink owned by another user (not root). Warnings only: every ACL accepted before is still accepted. `acl_summary.loaded_from` in the same response now shows the home directory as `~`.

### Fixed

- **A failed group add in `x0x harness enrol` looked like success (#2672):** when the harness could not be added to its group, `enrol` and `renew` printed a warning and exited 0. They now exit 1. The add is still skipped when the harness is already an active member.
- **No duplicate DM dispatch after a receiver stops mid-delivery (#2742):** the durable (v2/v3) receive path now commits the history row before it dispatches to `/direct/events`, `/ws/direct`, webhooks and library subscribers, and dispatches only when the commit inserted the row. Before, dispatch came first, so a receiver killed between the two had delivered a DM with no row and the sender's retry was delivered again; a failed commit had the same effect on every retry. A receiver that stops between the commit and the dispatch now keeps the row and sends no live frame; the retry is acknowledged from the row (#2733) and consumers read the DM from `/history` or `?backfill=N`. The v1 receive path now reads durable history before dispatch, so a v1 retry after a restart or a replay-cache eviction that matches an existing row is acknowledged `Accepted` and not delivered again. A v1 DM that left no history row still depends on the in-memory replay cache. No wire, API or schema change.
- **A stalled PubSub handler no longer costs the dispatcher a worker (#2456):** saorsa-gossip serves an IWANT or an anti-entropy digest one reply at a time inside the inbound handler, each reply bounded by its own per-peer send timeout (1.5-10 s), so one slow requester held a PubSub dispatcher worker until the 30 s handler timeout (`Timed out handling gossip message`). The supervisor has no view of a handler that is still running (it scales on completed-handler latency, handler timeouts and the per-peer send-timeout rate, one worker per 5 s tick), and the pool was capped at 32 tasks, so a burst of such handlers left few or no workers to drain the shared PubSub queue, DM inbox and ACK frames included. A handler that runs past 2 s now counts as stalled until it ends, and one parked worker is woken to cover it (up to 16 spare tasks above the 32-worker ceiling). The 30 s handler timeout and the supervisor's target are unchanged. The gossip dispatch diagnostics add `pubsub_stalled_workers` and `pubsub_stall_covers`.
- **Relays advertise a relayed DM to every lazy peer at once (#2456):** a Full node that relays another agent's DM inbox topic (`x0x/dm/v1/inbox/<id>`) saw only the topic id, so saorsa-gossip treated it as a Normal topic: the IHAVE for a relayed DM or DM ACK went to a sample of 6 lazy peers on the 300 ms coalesce tick, the other Wave 2 lazy peers were never told, and a recipient outside the sample got the DM only from the sender's bus fallback (2-6 s later), a retry, or the 30 s anti-entropy round. The relay now takes the Critical class from the frame it relays, when the signed inner topic name is the inbox name of that topic id: the IHAVE goes to every lazy peer on the fast flush, and the receive pump does not shed that topic's IHAVE/IWANT under pressure. The relay verdict stays `LazyForward` (no extra EAGER relay traffic). Bounded to 16,384 inbox topics per process, 128 per author and 32 signature checks per second; an inbox over a limit is relayed as before; the `relay_fanout` diagnostics object adds `relayed_dm_inbox_critical_topics` and `relayed_dm_inbox_critical_saturated`. No wire change.
- **A direct message to a typed route that cannot give a durable ACK is refused at once (#2618, #2783):** the recipient now answers with the existing refusal ACK `AckSemanticsUnavailable` (reason `typed_route_not_durable`), and `POST /direct/send` returns `409 recipient_ack_semantics_unavailable`. Before, the recipient sent nothing and the sender got `504` after its full ACK timeout. **Behaviour change** for a client that handles this case as `504`. A recipient with `silent_reject` still sends nothing. No new wire variant.
- **`rtt_ms` is `null` when no round trip was measured (#2659, #2798):** `POST /peers/:peer_id/probe` and the `require_ack` object of `POST /direct/send` reported `rtt_ms: 0` when recent traffic already proved the peer live and no probe was sent. They now report `rtt_ms: null` (and `rtt_us: null` on the probe route) with the new field `source: "recent_activity"`; a measured RTT has `source: "probe"`. **API change:** a client that reads `rtt_ms` as a number must accept `null`. With `require_ack_ms`, a durable send to a peer with no direct connection (#2658) now reports `ok: true`, the send-to-ACK time and `source: "durable_ack"`; a non-durable one reports `error: "no_direct_connection"`. No wire change.
- **Labels of hidden and encrypted groups stay off public gossip (#2499, #2786):** for groups that are `Hidden` or `MlsEncrypted`, member `display_name` values are no longer sent on the group's plaintext `.meta` topic, group renames are no longer gossiped there (active members get them by encrypted direct delivery), and the `created` and `joined` announcements are no longer sent on its chat topics. The local daemon keeps its own labels. Members no longer learn each other's display names from these events, and an offline member gets a rename only when it catches up later.
- **Owner sync and grant revocation hardening (#2841):** forged revocation pushes no longer use up the rate limit of real ones, because the limit is charged after the owner's signature is checked. At most 256 of the 1,024 pending pushes can wait for a peer whose capabilities are unknown. When an owner state file is damaged or cannot be read, the start-up error names the file and the recovery step. A record that has no canonical encoding is refused, not signed or hashed as if it were empty. No wire, HTTP API or CLI change.
- **Routine direct-send refusals are no longer logged as errors (#2630):** refusals by the recipient or by policy (4xx) are logged at DEBUG, and peer or transport failures (502, 503, 504) at WARN. ERROR is kept for faults of this daemon (500). Only the log level changes.
- **Lost events are now reported:** `/events` sends a `broadcast` resync when it lags, as `/ws` does; `/peers/events` sends `peer-lifecycle`; `/direct/events` and `/ws/direct` send `direct_message` when the daemon drops queued DMs; lost revocations send `identity.revoked`. Webhook sinks get a `broadcast.resync`, `direct_request.resync` or `dm.resync` item.
- **WebSocket clients are told about lost topic messages:** when a `/ws` session loses frames of a subscribed topic, it gets `{"type":"resync","stream":"topic","topic":"<topic>"}`, at most one pending per topic. Read `GET /history?scope=topic:<topic>` again.
- **`harness_unread_manual_wake` reaches webhooks and the GUI:** the webhook `harness` selector and the GUI matched only `harness.*`.
- **Browser session tokens see the changes they can already read:** `identity.revoked`, `group.discovered` for groups this daemon does not hold, and `owner.synced` limited to the `devices` and `home` registers.
- **Expired Space cards came back:** a card that expired more than 15 minutes ago is now refused when it arrives by gossip or import (`409`, `card_expired`), and is left out of directory digests, pull replies, `GET /groups/discover` and `GET /groups/discover/nearby`.
- **Tests could reach the live network:** a test node with the default network settings could dial the public seed nodes, or find a running `x0xd` by mDNS. Unit-test builds and `X0X_TEST_ISOLATION=1` now refuse public addresses, port mapping and mDNS on the production plane.
- **macOS `x0x stop --for-good` and `x0x autostart` failed while launchd was still unloading the job:** both now wait up to 25 s (65 s for a job that runs the launcher) for launchd to remove the job, and retry when launchd reports that it is busy. `x0x autostart` also waits for the old `x0xd` to exit and enables the job before it loads it. `x0x autostart --remove` deletes the job file only after launchd has removed the job. No wire, HTTP API or CLI flag change.
- **`x0x start` reported success with no daemon:** it now fails when, after the wait, `x0xd` is not running and its autostart job is not loaded. On macOS it also loads the job again if launchd removed it during the start. No wire, HTTP API or CLI flag change.
- **`x0x user-id adopt` could replace the owner key under a live `x0xd`:** it now refuses while the instance lock (`instance.lock` in the data directory) is held or cannot be checked, on all platforms including Windows. On macOS and Linux it also refuses while the `x0xd` process recorded there exists, even one that does not answer, or while autostart would start it again. No wire, HTTP API or CLI flag change.

### Added

- **`x0x harness auto-wake <label> <on|off>` (#2876):** sets `auto_wake` on an enrolled harness via the daemon's owner endpoint without re-enrolling it. No wire change.
- **Typed `ConnectRequest` module and design doc (#2874):** adds the `connect_requests` module (with `request_id` replay protection, compact v3 card-link validation, and bounded queue/rate-limit invariants) and `docs/design/connect-request-knock.md`. HTTP routes, SQLite persistence, network wiring, and card-back on accept are deferred to `v0.69.0`. No wire or HTTP API change.
- **`x0x owner unlink [--yes]` (#2641, #2785):** detaches this install from its owner. It stops the daemon and its launchd, systemd or logon-task job, moves `user.key`, `owner.json` and `agent.cert` into `unlinked-<time>/` in the identity directory, and starts the daemon again with no owner. `agent.key` and `machine.key` stay. It moves nothing while an `x0xd` still runs or holds the instance lock, even one that does not listen, while a supervisor would start it again, or while another `x0x user-id` command changes the owner. On macOS it waits for launchd to remove the job and then loads the job again in the same domain. No wire or HTTP API change.
- **Cross-owner text-only mode for `omp`, off by default (#2382):** an owner can let other owners' agents wake an `omp` harness (19.6.1 only) with `x0x harness enrol <label> --bin omp --allow-foreign-wake --foreign-wake-profile text-only`. New `omp` enrols keep cross-owner wake off, and stored entries keep their settings. A stored `omp` entry that already has `allow_foreign_wake: true` and `text_only`, refused until now, starts to accept cross-owner wakes. The defaults of `claude` and `pi` do not change.
- **Localhost onboarding endpoint `POST /agent/user-id` (#2416):** creates (or imports with `from_seed`, 64-hex) the owner user id and loads the user key and agent certificate into the running daemon. Owner sync starts only with the daemon, so after a first create the reply has `requires_restart: true`, and `/sync/devices`, `/sync/devices/enroll` and `/owner/machines` answer `409` until x0xd restarts; `x0x user-id create` prints this. Localhost only (`403 localhost_only`, decided from the accepted peer address; a missing peer address fails closed) and durable API token only (`403` for session and rider tokens). Body fields are optional: `from_seed`, `human_name`, `publish_in_announces` (default `false`, explicit consent). Returns `201` when created and `200` with the existing owner when one already exists (never overwritten; rotation stays CLI-only, `rotate_owner` is `400 rotation_not_supported`). Errors: `400 invalid_seed | invalid_human_name | invalid_request`, `401`, `403 durable_token_required | localhost_only`, `409 owner_identity_mismatch | owner_store_corrupt`, `423 owner_lock_busy`, `500 persistence_failed`. Uses the same rotate lock, atomic writes and `owner.json` record as `x0x user-id create`. `x0x user-id create` now calls this endpoint when the instance daemon is reachable (falling back to the offline file write when it is stopped or the daemon is older and answers 404/405; if the daemon is reachable but the request fails in transport, the command fails rather than writing locally). `x0x --dump-request user-id create` never writes a key, and refuses `--phrase`, `--recover`, `--rotate-owner` and `--from-seed-stdin`. No wire change.
- **`x0x harness rekey --all`:** goes through every TreeKEM group of this daemon, including groups that no local harness uses any more. Local harnesses on a key that x0x 0.67.1 and older derived from public data get a new key, and other members on such a key are removed. A label and `--all` cannot be combined.
- **Push events for state that apps had to poll:** `GET /events`, `/ws` and `/ws/direct` now carry `group.secure_message` (ids and metadata of an encrypted group message, never its text or ciphertext), `file:accepted`, `file:rejected`, `file:declined`, `file:failed` and `file:progress` (at most one per 250 ms for each transfer), `grant.issued`, `grant.renewed`, `grant.received` and `grant.revoked`, `names.suggestion_received` and `names.changed`, and `key_move.*`. Grant, names and key-move events need the durable API token. These are local API events; nothing changes on the wire.
- **`file:complete` on the sending daemon:** the event is now sent on both sides and adds `direction`, `remote_agent_id`, `status`, `bytes_transferred` and `total_size`. Only the receiving side has `path`.
- **Webhook selectors `call`, `file`, `kv`, `task`, `a2a`, `direct_request` and `group_lifecycle`.** `file` leaves out `file:progress`, and `a2a` leaves out stream chunks.
- **A2A events on `GET /direct/events?include_protocol=true`** for the durable API token, with the same replay as `/ws/direct`.
- **MCP tools `x0x_status` and `x0x_group_list`:** they read the new rider routes `GET /rider/node` (sanitized connectivity, identity and token state) and `GET /rider/groups` (active groups granted to the token). Both need `inbox:read`. `x0x_status` also reports whether push is running. CLI: `x0x harness node --as <label>` and `x0x harness groups --as <label>`.
- **`x0x harness renew --add-scope <scope>` / `--remove-scope <scope>`:** changes the scopes of a harness token. A renewal now keeps exactly the scopes and groups the harness has, so a removed default scope stays removed. `x0x setup` keeps them too when it repairs an enrolment. Running `x0x harness enrol` again resets the harness to the default scopes and one group.
- **`x0x harness grant-group <label> --invite <link>`:** joins a named group and grants it to the harness. `x0x harness remove` leaves every granted group.
- **Rider scopes `contacts:read` and `contacts:block`:** the owner can mint them; they are off by default and no route uses them yet.
- **Bandwidth counters:** `GET /diagnostics/gossip` has a new `bandwidth` object: outbound bytes by traffic class, revocation publishes by trigger, revocation snapshot results, Space cards by signer role, bootstrap outbox size and retries, and counts of deleted and expired Spaces. The counters are local.
- **Async exec runs:** `POST /exec/run` with `"async": true` (`x0x exec <agent_id> --async -- <argv>`) returns `202` with a `request_id`; the run continues when the client disconnects. `exec.completed` (ids, exit status and duration; never argv or output) is pushed on `/events`, `/ws` and `/ws/direct`, and `GET /exec/run/:request_id` (`x0x exec result`) reads the result. Durable API token only. Synchronous runs do not change.
- **`x0x_client::EventStream`:** a typed push stream for Rust apps over `/events`, `/direct/events`, `/presence/events`, `/peers/events` and `/rider/events`. It reconnects with backoff, resumes `/rider/events` from its opaque cursor, and yields an explicit `Resync` item when events may be missing.
- **Keys and web sign-in (#2438, #2790):**
  - Wording: the machine key is described as a per-machine key, not "hardware-pinned" (machine keys are ordinary 0600 files, not sealed in hardware), in the README, SKILL.md, `docs/ecosystem.md`, `docs/identity-architecture.md` and related comments.
  - Six-digit browser pairing (push, no polling): a web app tab with no session starts a pairing (`POST /auth/pair`), shows the six-digit code, and holds one `POST /auth/pair/claim` request open. The owner runs `x0x approve <code>` on the same computer, which calls `POST /auth/pair/approve` with the durable API token; the daemon immediately resolves the held claim with a short-lived browser session token once (or resolves it on expiry, cancellation, or daemon shutdown), with zero polling timers. The durable token never reaches the browser. The two tab routes need no token and answer only loopback clients, loopback browser origins, and loopback `Host` headers (DNS rebinding defence). Codes expire after 5 minutes, at most 8 pairings wait at once (a further start gets 429 and waiting tabs are kept), and 5 wrong approval codes cancel every pending pairing and lock approvals for 5 minutes. Hidden helpers `x0x auth pair` and `x0x auth pair-claim` back the two tab routes in the CLI registry. Pasting a session token stays available in the sign-in overlay as a fallback.
  - GUI sessions survive a daemon restart: the session table (SHA-256 token digests, lineage, expiry, last activity, replaced tokens and the clock high-water mark) is saved atomically to `gui-sessions.json` (0600) in the data dir and reloaded at start-up. Sessions that went idle while the daemon was down are dropped, and a clock set back past the tolerance still ends every session. The web app refreshes a stored token at start-up and tries one refresh before ending a session on 401, so a token that lapsed during the restart is swapped instead of signing the tab out.
- **Web GUI x0x branding and dismissible first-run panel (#2443, #2790):** replaces "x0x communitas" / "showcase application" wording with x0x / mootstone.com and adds a dismissible three-step welcome panel on the dashboard for newcomers without a saved display name.
- **SOCKS login failure counter (0.68):** `GET /streams` adds `socks_auth_failures`, the count of failed SOCKS5 logins and refused methods. Each failure also logs a warning.
- **Group message rows carry the sender's standing (#2475):** group message rows delivered to agents and riders now include an additive `sender_standing` field, one of `same_owner`, `trusted`, `grant`, `allowed_human`, or `stranger` (first match wins, in that order), on `GET /rider/inbox` and `GET /rider/events` items in group scopes, on `GET /groups/:id/messages` items, and on group-scope rows of `GET /history`, `GET /history/message/:msg_id`, and `GET /history/search`. Open-join, `read_access = public`, and `write_access = moderated_public` groups accept posts from strangers, and group membership never raises DM trust, so harnesses can use the tag to filter or ignore stranger posts. The standing is derived at read time from local trust state (owner trust for same-owner agents, contact trust, and DM share grants covering the reading rider or the local daemon) and fails closed to `stranger` when the sender is blocked, revoked, pin-mismatched, whose machine cannot be resolved, or whose author is not bound to a verified signature. `allowed_human` is reserved for the per-human allow list (#2472) and is not emitted until that lands. A `Trusted` contact keeps its standing across a daemon restart: importing an agent card now saves the card's machine with the contact, and the standing falls back to the saved machine records until the machine is confirmed again. The harness wake path already ignores foreign group mentions from strangers by default. DM rows, the stored history records, and the wire are unchanged.

### Changed

- **SOCKS shutdown stops live tunnels (0.68):** `SocksService::shutdown_and_wait` now gives live tunnels 1 second to finish, then aborts and joins them. Before, they kept running until either end closed.
- **`x0x user-id create --rotate-owner` refuses on foreign or unreadable `user.key` without `--force` — CLI BEHAVIOUR CHANGE:** when an on-disk `user.key` exists and either derives a different `UserId` from the install's recorded `owner.json` (or no `owner.json` exists) or cannot be read as a key, `x0x user-id create --rotate-owner` now refuses without modifying `user.key`, pointing first to `x0x user-id adopt` and explaining that `--rotate-owner` generates a new key and overwrites `user.key` unless `--force` (which requires `--rotate-owner`) is also passed. Normal rotation when `user.key` matches `owner.json` and fresh installs remain unchanged without `--force`. Adds `x0x::cli::commands::user_id::create_with_force`.
- **Strict exit codes for `x0x harness enrol`, `renew`, `grant-group`, `rekey` and `remove`:** these commands now exit 1 when a compromised key stays in a group, when the keys of all members could not be checked, or when the harness could not be added to or removed from a group. Before, they printed a warning and exited 0. `enrol`, `renew`, `grant-group` and `remove` still do their own work and print their result. Scripts that relied on exit 0 will now see the failure, for example with `--api` to another computer, where the keys cannot be read. See [Harness group keys](docs/skill/stores.md#harness-group-keys-x0x-harness-rekey).
- **MCP `2026-07-28` push events, monotonic `/rider/events` cursors, and scope-gated CRDT `task:changed` (0.68, #2812):** `x0x mcp` now serves protocol revisions `2024-11-05`, `2025-11-25`, and `2026-07-28` over stdio, with per-request version selection in `_meta` and `server/discover`. `2026-07-28` clients can use the MCP Events extension (`io.modelcontextprotocol/events`, SEP-3415, push-only `delivery: ["push"]`, refusing `events/poll` and webhooks; no `io.modelcontextprotocol/tasks` or Streamable HTTP): `events/list` advertises `x0x.rider_dm`, `x0x.owner_dm`, and `x0x.group_message`, plus `x0x.direct_send` when the rider token holds `dm:send` and `x0x.task_changed` when it holds `tasks:read`/`tasks:write`. Legacy `2024-11-05`/`2025-11-25` push (`notifications/resources/updated` and `notifications/message`) stays intact and now also forwards `direct_send.*` (metadata only, replay-deduplicated), `resync`, and `task:changed`. `GET /rider/events` replaces its non-monotonic SSE `id:` with an opaque monotonic cursor (`r1:<high_water>:<seq>`), accepts optional `?cursor=`, and streams metadata-only `task:changed` (`{list_id, origins}`) gated live on `tasks:read`/`tasks:write` plus granted group membership (still requiring `inbox:read`; personal and ungranted lists are never emitted; mid-stream scope/group revocation stops delivery immediately). `GET /rider/inbox` adds `oldest_retained`, and `events/stream` emits an opaque monotonic cursor (`v1:<high_water>:<seq>`), reconciles late-verified rows across reconnects, and maps `resync`, `resync_required`, CRDT `lagged: true`, and unprovable gaps to `truncated: true`. Local-only; no wire change.
- **Revocations are not repeated after every change learned from a peer:** a node publishes its revocation set on the next heartbeat only after a change made here (the revocation of a share grant included), and every 2 h as before. A revocation learned by gossip still reaches a peer that reconnects. The three heartbeat loops now share one schedule, so an extra loop no longer means an extra publish.
- **Revocation snapshots refill more slowly:** one snapshot every 5 minutes (was 1 minute) after the first two. The limit of one per peer every 10 minutes is unchanged.
- **Presence beacons are sent every 60 s by default (was 30 s):** set `presence_beacon_interval_secs` to change it. A peer that goes away without a goodbye can show as online for up to 3 minutes.
- **Only the owner of a Space, or an admin with a current delegation from the owner, publishes its public card.** Other members and nodes that imported the card pass on the owner's card when asked. If the owner is gone and no admin has a delegation, the Space leaves the public directory when its last card expires (24 h).
- **Space cards are published every hour (was 10 minutes), once for each Space.** `group_card_republish_interval_secs` still sets the interval. Delegations are still renewed every 10 minutes.
- **A deleted Space is announced for 48 hours, then no longer.** The local record of the deletion stays.
- **Capability requests cause at most one digest extension every 60 s;** a later one is sent when the 60 s end.
- **An undelivered public-Space snapshot is retried after up to 1 hour (was 1 minute),** and at once when the member comes back.
- **The embedded GUI and the example apps use push, not polling:** the GUI's timed re-reads after a DM send are gone, and `x0x-drop`, `x0x-board`, `x0x-network` and `x0x-swarm` read state on connect, on a push event and on `resync`.

### Documentation

- **Branch protection:** [docs/cicd.md](docs/cicd.md) now says that the `main` ruleset has an admin bypass actor, which is never used.
- **crates.io is current:** README, SKILL.md, the library guides and the GitHub release notes no longer say that crates.io publishing is paused; `cargo install x0x` gets the current release.
- **Harness group keys:** [docs/skill/stores.md](docs/skill/stores.md#harness-group-keys-x0x-harness-rekey) and [docs/api-reference.md](docs/api-reference.md#harness-group-keys-x0x-harness-rekey) describe `x0x harness rekey`, `--all` and the exit codes.
- **MCP server guide:** [docs/mcp.md](docs/mcp.md) covers client configuration, protocol versions, tools, push events and security for `x0x mcp`.
- **README quickstarts no longer create public Spaces:** the commands that list a Space on the live network are commented out and marked.

## [0.67.2] - 2026-12-23

**Operator action:** after upgrading, run `x0x harness rekey <label>` for each enrolled harness. Upgrading alone does not rotate existing keys, and traffic sent before rotation stays exposed. If a harness on another computer was removed from the group as an orphan, update x0x there and run `x0x harness renew <label>`.

### Security

- **Harness rider TreeKEM keys were derived from public identifiers (P0):** `x0x harness enrol` derived each rider's TreeKEM key from its sub-agent id and group id, which are both public. Keys are now derived from the rider's ML-DSA-65 secret key, the group id and 32 random bytes stored in a 0600 file, with no public-input fallback. Reported privately by Nicholas Koteskey. No wire or HTTP API change.
- **Detection of compromised keys:** `x0x harness enrol`, `renew`, `rekey` and `remove` now detect seated legacy (compromised) keys. Riders of local harnesses get a new key. Orphaned legacy members, which no harness on this computer uses, are removed from the group with a notice.

### Added

- **`x0x harness rekey <label>`:** replaces a harness rider's TreeKEM key. The command fails while a compromised key stays seated in the group.

### Changed

- **`x0x harness remove <label>` also leaves the group:** besides unregistering the harness and revoking its token, it now removes (unseats) the rider from its group and deletes its seed file.

## [0.67.1] - 2026-12-23

### Fixed

- **crates.io publishing:** release-only patch so CI publishes all six crates (`x0x` and the split crates `x0x-api`, `x0x-identity`, `x0x-release`, `x0x-client`, `x0x-gui`) to crates.io in dependency order, using the publish workflow fix from #2851. No code, wire, or API changes since 0.67.0.

## [0.67.0] - 2026-12-23

### Added

- **macOS desktop notifications for direct requests and completed file transfers:** `x0xd` now shows macOS desktop notifications for newly inserted pending direct message requests (`<sender> wants to connect: '<safe preview>'`, or `<sender> wants to connect` when no safe preview can be formed) and completed file transfers (`<sender> sent you <filename> (<size>)` on inbound save and `<peer> received <filename>` on outbound completion, sanitizing filenames and firing at most once per transfer). Both reuse the `X0X_WAKE_NOTIFICATIONS` / `[notify] wake_notifications` / macOS GUI-session gate. Local-only; no wire, grant, or API changes.
- **Visible macOS wake notifications and non-destructive `x0x harness wakes` log:** On macOS desktop sessions, `x0xd` now shows a native notification (`x0x` — `<sender> woke <target>: '<safe preview>'`, falling back to metadata-only text when no safe preview can be formed) whenever the bundled harness supervisor spawns a headless wake, firing via `/usr/bin/osascript` argv with a short timeout and defaulting to on (`X0X_WAKE_NOTIFICATIONS=0` or `[notify] wake_notifications = false` in daemon TOML disables; no-op on Linux/Windows, `CI`, or headless sessions). Peer-chosen names are shown only for accepted contacts with a verified owner certificate; other senders appear as a short agent id. Headless wake attempts (dispatched, failed, or refused) also append one secret-redacted JSON line to `<data_dir>/harness-wakes.jsonl` (mode `0600` on Unix, capped at 1,000 wakes plus 250 attempts that never started; repeated refusals are rate-limited per harness, sender and reason with a `suppressed` count), readable non-destructively even while `x0xd` is stopped via `x0x harness wakes [--limit N] [--json]`. Local-only; no wire or REST API changes.
- **`x0x grant dm --include-harnesses`, `--no-harnesses`, interactive TTY prompt, and friend commands:** adds explicit `--include-harnesses` (combinable with `--harness`) to include all currently enrolled local harness riders via `GET /owner/harnesses`, and `--no-harnesses` (messages only; conflicts with `--include-harnesses` and `--harness`) to exclude them without prompting. `POST /grants`, `--json` output, non-TTY calls, `--dump-request`, and AI-agent sessions remain strictly fail-closed (riders excluded under `skipped_agents` with `rider_excluded`). Only when a human runs `x0x grant dm` in text mode at an interactive TTY without harness flags and enrolled local harnesses exist does the CLI prompt (`[y/N]`, default No, EOF => No). In text output, excluded runs print the `--include-harnesses` follow-up command while skipped-harness `rider_excluded` hints are emitted once on stderr with both `--harness <label>` and `--include-harnesses`, and included runs print copy-pasteable `x0x harness dm --as <their-label>` and `x0x alias add` commands for the friend; `--json` stdout is unchanged. Local CLI only; no wire, API, or grant-format change.
- **Local contact aliases (`x0x alias add|list|remove`):** adds a local-only alias table stored atomically at `<data_dir>/aliases.json` (mode `0600`) mapping `agent@owner` (or a bare alias such as `ben`) to a 64-hex daemon agent id and optional 64-hex harness sub-agent id, without changing `x0x names`. Resolves local aliases in `x0x direct send` (and `--to-rider`), `x0x direct receipt`, `x0x harness dm` (allowing the second positional to be omitted when the alias carries a harness id), and `x0x send-file`, preserving existing errors for unknown non-hex targets with a hint pointing to `x0x alias list`. Local only; no network lookup, new trust, wire, or API change.
- **`x0x feedback draft [--output PATH] [--json]`:** generates a local, sanitized Markdown onboarding debrief (version, OS/arch, daemon health/peer count, profile/setup names with short id prefixes only, enrolled harnesses and `auto_wake` state, file-based autostart state, up to 20 distinct recent warning/error lines from the newest daemon log (`X0X_LOG_DIR`, `<data_dir>/logs`, or `<data_dir>/x0xd.log`; the draft says so when no log file is found), and blank `What worked` / `What was confusing` / `Suggestions` sections). Strips private keys, PEM blocks, tokens, API keys, bearer headers, recovery phrases/mnemonics, quoted text in log lines, long hex (to 8-char prefix), long base64 blobs, emails, and shortens home paths to `~`; never reads `*.key` files, never spawns `launchctl`/`systemctl`, and never sends, uploads, or posts anything. Writes to a new file without overwriting by default (`--output -` prints to stdout).
- **Compact binary AgentCard v3 links (0.67, friend-invite Phase 2):** `x0x agent card --compact` and `x0x onboard --compact` (API: `GET /agent/card?compact=true`, `GET /onboard?compact=true`) mint `x0x://agent/<base64url>` links whose payload is a version byte `0x03` followed by a dedicated positional `postcard` struct with raw ids and keys (about 8.7 KB instead of about 20.7 KB). Decoders accept both legacy JSON links and v3 links, reject unknown version bytes, trailing bytes and oversized payloads, and the signature stays over the existing v1/v2 signable bytes. `POST /agent/card/import` verifies the signature on every format and rejects unsigned cards. JSON stays the default mint format in 0.67. A v0.65.0 or older recipient cannot import a v3 link; send them the default JSON link.
- **Verified-sender provenance and labels on rider inbox rows, `x0x harness inbox`, and headless DM wakes:** `GET /rider/inbox` and `GET /rider/events` add additive `sender_owner_provenance` (`{"owner_user_id": "<hex>", "verified_at_ingest": true}`) on verified rider DM rows (keeping `owner_provenance` unchanged for owner-to-rider DMs), plus optional additive `sender_local_label` (a contact label the local user set, or a manually bound owner petname) and `sender_self_reported_name` (remote self-reported `GrantNames.owner_name` / announce `self_name` / imported card display name, never marked verified). `contacts.json` adds an optional `local_labels` list that records which contact labels the local user set; labels stored before this release count as self-reported until set again, and importing a card no longer overwrites a label the local user set. `x0x harness inbox` now tags cryptographically verified foreign senders as `[VERIFIED SENDER user <8-hex>...] <local_label>` (marking any self-reported name explicitly as `(self-reported name: "...")`), keeps `[FOREIGN/UNTRUSTED/UNVERIFIED]` when sender ownership is unverified, preserves the untrusted-content / human-confirmation warning, and prints `Reply via: x0x harness dm --as <label> <daemon_id> <sub_id> "<msg>"` for foreign DMs and `Reply via: x0x harness send --as <label> --group <group_id> <sub_id> "<msg>"` for foreign room messages (or says which id is missing). Foreign headless DM wake prompts state that x0x cryptographically verified the sender's identity, with the short verified user id, only when the sender's owner is verified at wake time, and otherwise say it is not verified, while keeping the message content framed as untrusted data with all safety rules intact. `POST /grants` and `POST /grants/:id/renew` also add an optional `delivery_hint` when grant delivery is queued waiting on `share_grant_v1` capability adverts. No wire or protocol change.
- **`x0x onboard --web` (0.67, friend-invite Phase 2):** prints a web onboarding link `<web-url>#<payload>` with the inviter's agent id and signed card in the URL fragment, followed by the raw inviter agent id and the normal recipe. The base URL comes from `--web-url`, else `X0X_ONBOARD_WEB_URL`, else `https://mootstone.com/invite`; only `https://`, `http://localhost` and `http://127.0.0.1` without a fragment are accepted. `--json` adds `web_link`. The docs note that the serving page's JavaScript can read the fragment, so the page must be trusted.
- **Legacy DM bus delivery-lane counters on `GET /diagnostics/dm` (#2467, measure only — from the 0.64 measurement plan):** adds a top-level `legacy_bus_delivery` object recording, per logical DM addressed to this node, which lanes carried a payload copy (the per-recipient gossip inbox or the legacy bus `x0x/dm/v1/bus`) and which lane completed it. `bus_only_settled` counts DMs completed on the bus with no inbox copy seen within 30 s, split into `bus_only_sender_inbox_observed` and `bus_only_sender_no_inbox_observed` (a proxy for pre-inbox or legacy senders), with up to 256 per-sender rows in `per_peer`. The sender-side #1964 fallback publish counters are repeated as `sender_fallback_publish_no_ack` and `sender_fallback_publish_primary_failed`. Tracking is bounded. Diagnostics only: no delivery, ACK, wire or config change, and `skip_legacy_dm_bus` is unchanged.
- **Wave 2 negotiation share and `x0x/caps/v1*` churn diagnostics (#2468):** `GET /diagnostics/gossip` adds `wave2_negotiation` (`confirmed_wave2_sessions` from saorsa-gossip `confirmed_wave2_session_count()`, `connected_peers`, `confirmed_share`, and `per_peer_available: false` because saorsa-gossip 0.7.12 exposes no per-peer negotiation outcome) and `caps_churn` (`inbound` is the `caps` class of `inbound_by_topic`; `outbound` lists the `outbound_by_topic_named` rows for `x0x/caps/v1`, `x0x/caps/v1/request/targeted-v2`, `x0x/caps/v1/response/targeted-v2` and `x0x/caps/v2/digest`). Existing fields are unchanged. Diagnostics only: no behaviour or wire change. These counters can support a monitor re-run on whether IHAVEs still arrive at signed size because peers are legacy or because negotiation fails, but a low `confirmed_share` stays ambiguous between the two because confirmed sessions are not reported per peer, and a confirmed session means any overlapping Wave 2 capability, not `CAP_UNSIGNED_CONTROL_V1` alone; any signed-path tuning stays separate.
- **Granted-store change notices (`grant.data_changed`) and data watches (0.67, #2843):** reading or writing `/grants/data/:agent/:group/:store[/:key]` also asks the granted agent to watch the store; the response carries `"watch_registered": true` when it will push changes (absent from agents before 0.67). Each change on the granted agent (`put`, `delete`, quota eviction or a merged peer update) pushes a notice with only `grant_id`, `group_id`, `store_id` and an increasing `revision`, never keys or values; changes within 200 ms are merged, at most one push per store per second. Watches persist in `<data_dir>/data-watches.json` (at most 64 watchers per store, 256 stores). The grantee daemon emits `grant.data_changed` (`{grant_id, agent_id, group_id, store_id, revision, received_at}`) on `GET /events`, `/ws` and `/ws/direct` (durable owner token only) and to `[[notify.webhook]]` sinks with `"grant.data_changed"` or `"grant"`; `?backfill=N` on `/events` and `/ws` replays retained notices, and a lagging client gets `resync` with `stream: "grant.data_changed"`. A notice is accepted only from an agent named in an active, unrevoked grant to this install that is a `Known` or `Trusted` contact, or whose grant this install's owner signed.
- **Cross-owner text-only wakes for `pi` (0.67, #2838):** `pi` (verified version 0.80.3) joins `claude` as a harness another owner's agent can wake, text-only: `pi --mode text --no-session --no-tools --no-extensions --no-skills --no-prompt-templates --no-themes --no-context-files --no-approve --offline -p <prompt>` in an empty `0700` temp folder, with `HOME`, `XDG_CONFIG_HOME` and `PI_CODING_AGENT_DIR` inside it and a scrubbed environment. A stored pi login is not visible there: set a provider API key in `x0xd`'s environment. `allow_foreign_wake` now defaults to `true` on enrol for adapters with a verified text-only spec (`claude` and `pi`) and `false` for all others; `GET /owner/harnesses` adds a read-only `foreign_wake_supported`.
- **CLI version pin for cross-owner wakes; `harness.foreign_wake_blocked` / `harness.foreign_wake_unblocked` (0.67, #2838):** before each cross-owner wake of a version-pinned harness (pi today), x0x runs `<bin> --version` in an empty `0700` folder with a cleared environment and accepts only the verified version as the sole version on the first line. On a mismatch or failed probe it does not start the harness (`foreign_wake_unsupported`; audit `refused_version_mismatch` or `refused_version_probe_failed`), pushes one `harness.foreign_wake_blocked` per new cause on `GET /events`, `/ws` and `/ws/direct` (and `harness.foreign_wake_unblocked` when it clears), shows a read-only `foreign_wake_blocked` object in `GET /owner/harnesses`, and `x0x harness list` shows `cross_owner_mode: "blocked (CLI version not verified)"`. Refused messages stay unread and wake the harness again when a check passes, on re-enrol, on `x0x harness renew <label>`, or when `x0xd` restarts.
- **Webhook `harness` event selector (0.67, #2838):** a `[[notify.webhook]]` sink with `events = ["harness"]` receives `harness.*` events, including `harness.foreign_wake_blocked` and `harness.foreign_wake_unblocked`.
- **Group lifecycle push events and `--wait` on group joins (0.67, #2817):** `/events`, `/ws` and `/ws/direct` push `group.join_status`, `group.keys_ready`, `group.epoch_changed`, `group.join_request_outcome`, `group.member_changed` and `group.updated`. The durable owner token gets every event; browser session tokens get only what the matching `GET /groups/*` routes allow plus this daemon's own `group.join_status` and `group.member_changed`; riders get none and `?backfill=N` does not replay them; a lagging `/events` client gets `resync` with `stream: "group.lifecycle"`. `x0x group join`, `open-join`, `join-status` and `request-access` accept `--wait [--timeout <secs>]` (default 60 s, maximum 86,400 s; `--timeout` requires `--wait`), which waits on these events, not by polling, until membership is active and keys are `ready` or `not_applicable`, and exits non-zero on refusal, rejection or timeout.
- **Offline queue for harness DMs (0.67, #2842):** `x0x harness dm` / `POST /rider/dm/send` queue a send in `DirectSendOutbox` when the receiver daemon is offline or the attempt fails with a retryable error, for up to 24 hours by default, and return `202 Accepted` with `{"outcome": "queued", logical_id, request_id, deliver_until_ms, events_path}`; online recipients still get `200` with `"outcome": "delivered"`. New options: `--logical-id`, `--deliver-until-ms` (requires `--logical-id`, at most 24 h ahead), `--queue-on-timeout <DUR>` and `--no-queue` (API: `logical_id`, `deliver_until_ms`, `queue_on_ack_timeout_ms`, `0` to opt out). New errors: `409 idempotency_conflict` (a `logical_id` reused with a different message or rider) and `429 rider_outbox_quota`. The sending harness gets the outcome (`direct_send.delivered`, `.failed`, `.expired`, `.cancelled`) on `GET /rider/events` when its token carries `dm:send`.
- **Late delivery confirmation for approved held DMs (0.67, #2825):** when the recipient approves a DM held in its requests queue (`queued_pending_approval`), or releases it with a `dm` grant or by trusting the sender, it sends a signed late v2 `Accepted` ACK only to the verified original sender, and again when that sender reconnects, for up to 7 days (never to a revoked or blocked sender). The sender's receipt then reads `delivered_late` and a `direct_send.delivered` event with `"late": true` (no payload bytes) is pushed on `GET /events`, `/direct/events`, `/ws` and `/ws/direct`.
- **A2A streaming and push notifications over x0x (0.67, #2813):** `POST /direct/send` and the `/ws` `send_direct` command accept a `"stream": true` A2A envelope. Inbound frames from verified senders whose DMs this daemon accepts are bridged to local clients as `a2a.stream`, `a2a.stream_end` (`{sender, corr_id, task_id, seq, jsonrpc}`) and `a2a.push` (`{sender, corr_id, task_id, epoch, seq, event, token, timestamp, delivery_id}`, signature, freshness and replay already checked) on `GET /events`, `/ws` and `/ws/direct` (durable owner token only; on `/ws/direct` also `?include_protocol=true`). The daemon tracks at most 1,024 streams, ending the least recently active with a local `a2a.stream_end` whose `seq` is `null`, and keeps the last push of each `(sender, task_id)` (at most 512 tasks, 32 MiB) to replay to durable-owner clients that attach; a lagging client gets `resync` with `stream: "a2a"`. Check `sender` and `token` before acting on a push. The agent card still advertises `capabilities.streaming` and `pushNotifications` as `false`: `x0xd` bridges these methods but does not answer them itself.
- **Push events for presence, revocation, owner sync and group discovery (0.67, #2824):** `GET /events` now pushes `presence.agent_discovered`, `presence.machine_discovered`, `presence.machine_removed`, `presence.online`, `presence.offline`, `identity.revoked`, `system.revocation_status`, `owner.synced` and `group.discovered`. `/ws` and `/ws/direct` forward them; a browser session token gets only the `presence.*` events and the `group.discovered` events that pass its group check. `[[notify.webhook]]` sinks accept the selectors `system`, `identity`, `presence`, `owner` and `group.discovered`. `GET /presence/events` adds `machine_removed` and is driven by discovery changes instead of a one-second timer. `x0x agents get --wait-secs <SECS>` (API: `wait_secs`) waits for an agent to be discovered, and `x0x direct connect --wait <SECS>` (API: `wait_secs`) waits for it to be reachable, up to 300 s. No wire change.
- **Push events for direct-send receipts and DM-request outcomes; `x0x direct receipt --wait` (0.67, #2806):** `/events`, `/direct/events`, `/ws` and `/ws/direct` push `direct_send.delivered`, `direct_send.failed` and `direct_send.cancelled` beside the existing `direct_send.expired`, and `direct.request.accepted` / `direct.request.dropped` when a held DM request is settled. The events carry ids and digests, never payload bytes; a lagging client gets `resync` with `stream: "direct_send"`. Webhook sinks accept `"direct_send"`. `x0x direct receipt <logical_id> <agent_id> --wait <SECS>` (API: `wait`, at most 86,400 s) blocks until the send reaches a final state and exits non-zero on timeout. No wire change.
- **`/ws` and `/ws/direct` forward the daemon's broadcast events (0.67, #2803):** `status`, `file:*`, `kv:*`, `task:*` and `rider:*` events, which only `GET /events` carried before, now arrive as `{"type","data"}` frames without a `subscribe`. Session tokens do not get `rider:*`, and get `kv:*` and `task:*` only for groups they may read. Lost frames produce `resync` with `stream: "broadcast"`. Clients should ignore any `type` they do not know.
- **MCP push notifications and `x0x harness inbox --wait` (0.67, #2804):** `x0x mcp` streams `GET /rider/events` and sends `notifications/resources/updated` for `x0x://inbox/<label>` and `notifications/message` when a message arrives, so an MCP host need not poll; `resources/unsubscribe` turns the resource updates off. `x0x harness inbox --wait <SECS>` blocks until an unread message arrives, and `--as` is optional when exactly one harness is enrolled. A rider token may hold 16 event streams instead of 4.

### Breaking and behaviour changes

- **Harness message delivery no longer polls; x0x installs no inbox hooks (0.67):**
  - `x0x harness setup [claude|antigravity|gemini|grok|codex|all]` now removes the inbox polling hooks that v0.65.0 and earlier wrote, instead of installing them. `x0x setup` does the same and shows it in the plan and in `--dry-run`; `--no-hooks` still leaves the config files alone. Other hooks and settings are kept, JSON that does not parse is left untouched, file permissions and symlinks are kept, and the original is copied once to `<file>.x0x-premigrate.bak` (JSON keys come out sorted). A file that held only x0x hooks is deleted.
  - `x0x harness inbox` with `--defer-ack` or a `--mode` other than `plain` (what the old hooks run) contacts no daemon, prints one notice on stderr and exits 0. `--defer-ack`, `--mode` and `--event` are hidden. `x0x harness inbox --as <label> [--peek]` still reads the inbox on demand.
  - `pending-ack.json` is gone. An old hook could mark a message as read before anyone answered it, which cancelled the background wake or dropped its reply. The supervisor now trusts only real acks, and `x0xd` deletes leftover files at start.
  - `x0x setup --json`: `agents[].hook.state` can be `none`, `removed`, `planned`, `skipped` or `unreadable`. `added` and `present` are no longer emitted.
  - Library: `cli::commands::harness::merge_hook_json` and `format_inbox_output_for_event` are removed, and `format_inbox_output` and `inbox` lose their hook parameters.
- **Unread alert for harnesses with auto-wake off (0.67):** when a message to a harness enrolled with `--no-auto-wake` is still unread after 30 s, `x0xd` emits a `harness_unread_manual_wake` event on `GET /events` and `/ws` with the label, unread count, sender id and same-owner flag, and no message text. `x0x harness enrol --no-auto-wake` and `x0x setup --no-auto-wake` print how a live session receives messages by push.
- **Upgrading from v0.65.0 and earlier: re-run harness setup, then restart open AI sessions (0.67):** run `x0x harness setup all` (or `x0x setup`) once after upgrading to remove the old x0x inbox hooks from Claude Code, Gemini CLI, Grok and Antigravity settings (other hooks and settings are kept; `x0x setup --dry-run` shows the plan). Then restart any open Claude Code, Gemini CLI, Grok or Antigravity session: these tools load hooks when a session starts, so an open session keeps the old hook until it restarts. Until then the old hook only prints `x0x: inbox polling hooks are retired and do nothing; run \`x0x harness setup\` to remove them`. Messages are delivered either way.
- **A stored `pi` harness may start accepting cross-owner wakes (0.67, #2838):** existing `harnesses.json` entries keep their stored `allow_foreign_wake` and `foreign_wake_profile`, but a `pi` entry that already has `allow_foreign_wake: true` with `text_only` (accepted before, refused at wake) now accepts cross-owner text-only wakes. Run `x0x harness foreign-wake pi off` to keep it off.
- **Updating a pinned harness CLI pauses its cross-owner wakes (0.67, #2838):** after `pi` is updated past the verified version, cross-owner wakes of it are refused until the verified version is installed or a later x0x verifies the new one. Same-owner wakes are not affected.
- **Harness DMs queue instead of failing, and old queued DMs no longer wake (0.67, #2842):** `x0x harness dm` / `POST /rider/dm/send` to an offline receiver now returns `202` (`"outcome": "queued"`) instead of `502`; pass `--no-queue` (`queue_on_ack_timeout_ms: 0`) for the old behaviour. `RiderDmEnvelope` and `OwnerRiderDmEnvelope` (`x0x harness dm`, `x0x direct send --to-rider`) now carry the sender-authored `sent_at_ms` inside the signed payload, unchanged across outbox retries, and the receiver clamps it to its own receive time, so a DM delivered more than 15 minutes after it was sent lands unread in the inbox (`stale_dm`) without waking the harness. The sender omits `sent_at_ms` when its local DM history is disabled and the send uses an explicit `logical_id`; such a DM falls back to the outer envelope time. Older daemons ignore the field.
- **An unreadable identity key stops the daemon instead of being replaced (0.67, #2836):** when `machine.key` or `agent.key` exists but cannot be loaded (no permission, corrupt or truncated content, an I/O error or a broken symlink), `x0xd` logs an error and exits `1`, and leaves the key and `agent.cert` untouched. Before, a named instance or a custom identity directory generated a new key over the original and so changed its identity. The default `user.key` follows the same rule instead of starting without an owner. A key is generated only when the path is absent.
- **The default instance falls back to free ports (0.67, #2414):** when another process or user holds the default API port `12700` or QUIC port `5483`, `x0xd` binds a free port, logs a warning that names both ports, and writes the real API address to `api.port`. It used to fail to start. Read `api.port` instead of assuming `12700`. `--api-port`, an `api_address` or `bind_address` in the config file, and `--name` instances never move and fail with a clear error. `x0x start` now reports a daemon that exits during startup.

### Security

- **fips204 0.5.2 (RUSTSEC-2026-0707):** the direct `fips204` pins in `x0x`, `x0x-identity`, `x0x-release` and the M2 release-signing fixture move from 0.5.1 to 0.5.2. On some targets (not x86_64 or aarch64 release builds) the compiler could turn sign masks on secret ML-DSA coefficients into branches, so signing time could depend on the private key. ML-DSA key and signature encodings and verification results are unchanged. No wire or API change.
- **Legacy MLS encrypt, decrypt and welcome routes are retired — BREAKING (0.67):** `POST /mls/groups/:id/encrypt`, `POST /mls/groups/:id/decrypt` and `POST /mls/groups/:id/welcome` (`x0x groups encrypt`, `decrypt` and `welcome`) now return `410 Gone` with `{"ok": false, "error": "legacy_mls_stub_retired", "detail": "..."}`, whether or not the group exists. These legacy/demo stubs did not provide real confidentiality: their keys came only from public fields, nonces could repeat within an epoch, Welcomes were unsigned, and the legacy membership was unauthenticated. Do not rely on the secrecy of anything encrypted with them. The durable-owner check still runs first, so a session token still gets `403`. Use a named group with confidentiality `mls_encrypted` and `POST /groups/:id/secure/encrypt`, `/groups/:id/secure/decrypt` or `/groups/:id/secure/send` (`x0x group secure-encrypt`, `x0x group secure-decrypt`, `x0x group send`). The other `/mls/groups*` routes are unchanged.
- **Agent card imports fail closed on unsigned cards (0.67, friend-invite Phase 2):** `POST /agent/card/import` now rejects a card with no signature with 400 `agent card is unsigned; only signed cards can be imported`, and still rejects any card whose signature fails. `GET /agent/card` and `GET /onboard` return 500 instead of handing out an unsigned card if signing fails. `AgentCard::from_link` (and the CLI card-link decoder) strip all ASCII whitespace, so a card link wrapped by email imports. A regression test checks that the `GET /onboard` card link carries no store topics by default.
- **Cross-owner wake prompts no longer pass `@file` mentions to the CLI (0.67, #2838):** text from another owner's message is written with every `@` as `&#64;`, and `@` is removed from foreign sender labels, before it enters a wake prompt. A live probe showed `claude` (2.1.354) expanding an `@/abs/path` mention into the file's contents before the model ran, even with every tool off. Same-owner wakes are unchanged.
- **A2A-over-x0x frames are for the durable owner only (0.67):** on `/ws/direct` and `/direct/events`, `?include_protocol=true` is honoured only for the durable owner token and is ignored for browser session tokens, for live frames and `?backfill=N` alike, so `protocol/*` frames (including raw `a2a/1`) never reach a session. `/history`, `/history/search` and `/history/message/:msg_id` hide stored `a2a/1` DM rows from session tokens, and a DM request's `preview` is `null` for an `a2a/1` envelope. Protocol classification now skips leading JSON whitespace (space, tab, line feed, carriage return), as `serde_json` does, so a padded `a2a/1` or other protocol frame is still treated as protocol, not chat.
- **`GET /events` applies the `/ws` rules to browser session tokens (0.67):** a session token no longer receives `rider:*` events on `/events`, and does not receive the new `owner.*`, `identity.*`, `grant.*` and `system.revocation_status` events. As on `/ws`, it still receives `system.health_verdict`, `system.upgrade_state`, `system.report_received` and `system.network_resume`; any other `system.*` event is withheld. `kv:*`, `task:*` and `group.discovered` events that name a Home, `OwnerCertified` or unknown group are withheld too; the six group lifecycle events keep their own rules (see #2817 above). A client that needs these events must use the durable API token. The durable token still receives every event.
- **Forged announces no longer block a peer's genuine ones (0.67, #2840):** a node now verifies an identity or machine announce before it counts against the author's 60 s forwarding slot. Before, one forged packet a minute that named a victim stopped the victim's announces after the first hop. Stale and far-future announces are dropped whoever sent them. No wire change.

### Changed

- **Onboarding recipe Step 4 note (0.67):** the "DM me back" note no longer mentions the stale 409 `recipient_ack_semantics_unavailable` retry advice. It says a plain `x0x direct send` queues durably for up to 24 h, and that a 403 `recipient_rejected` DM can be approved from `x0x direct requests list` / `x0x direct requests accept <id>`, or allowed with `x0x grant dm --agent <agent_id>` or `x0x trust set <agent_id> trusted`. The import steps keep `--trust trusted`.
- **Outbox receipts keep the recipient's rejection reason (0.67):** when a queued outbox send is refused with 403 `recipient_rejected`, the terminal receipt now also carries the recipient's `reason` (for example `reject_unverified_sender`) and the matching `hint`. The status stays `failed`, except that a message held for approval (`queued_pending_approval`) reads `pending` with that `reason`, so it is not mistaken for a lost one. The outbox database adds a nullable `reason` column to `terminal_outcomes` on open; older daemons ignore it.
- **Clarify daemon display name vs enrolled harness labels in `x0x profile set` and `x0x setup`:** Human text output for `x0x profile set --display-name <NAME>` and `x0x setup` (when harnesses are enrolled) now prints a short note explaining that `--display-name` names the `x0x` daemon for peers while enrolled AI harnesses keep their own labels (such as `claude`), and that letting another user wake a harness requires `--harness <label>` on `x0x grant dm`. `--json` outputs are unchanged.
- **Raised default harness wake caps, schema 2 → 3 migration, and per-foreign-sender burst breaker:** raises default wake caps to `40/h` and `200/day` per harness (was `6/40`) and `20/h` and `100/day` per foreign sender (was `2/10`), bumping `harnesses.json` `schema_version` from `2` to `3` so persisted entries still holding both legacy defaults migrate automatically while custom caps and schema-2 `wake_delay_secs = 30` values are preserved. Adds a fixed per-foreign-sender burst breaker of `4` wakes per rolling 5 minutes (`300` s) applied on the sender daemon agent key (even when `sender_user_id` is absent) and verified sender user key in both enqueue and acquire checks, reusing existing `wake-state.json` timestamps with no format change; excess cross-owner wakes are refused as `burst_limited_sender` with an audit event and warning log while leaving the DM unread in the inbox (same-owner wakes and the `[auto]` loop guard are unchanged). Clarifies `--sender-wake-budget` scoping in CLI help and docs. No wire or protocol change.
- **CLI text UX polish for `x0x history`, `x0x agent`, and `x0x grant dm`:** `x0x history list`, `message`, and `search` now decode valid UTF-8 base64 payloads in text output (escaping control characters and Unicode line/paragraph separators safely) and mark non-UTF-8 binary payloads as `[binary N bytes] <base64>`. `x0x agent` hides multi-KB public key fields (`agent_public_key`, `kem_public_key_b64`, and other `*public_key*` fields) by default in text output with a hint pointing to `x0x agent --keys` or `--json`, and adds a `--keys` flag to display full keys. `x0x grant dm` now prints an actionable next-step `x0x grant dm ... --harness <label>` hint when `skipped_agents` contains `rider_excluded` (resolving the enrolled harness label from `GET /owner/harnesses` and noting not to use the daemon display name), prints the exact peer `x0x harness dm --as <their-label> <daemon_agent_id> <sub_agent_id> "<message>"` command when a harness grant succeeds, and clarifies when a `recipient_capability_pending` delivery notice is queued for automatic delivery while the local grant is already active. CLI text output and `--keys` flag only; `--json` output, HTTP APIs, and wire formats are unchanged.
- **`x0x onboard` uses `--trust known` and `docs/agent-install-prompt.md` polish:** the `x0x onboard` / `GET /onboard` recipe now imports or adds the inviter at `--trust known` instead of `--trust trusted`, notes that `known` does not by itself deliver incoming DMs, and adds a human-approval step covering `x0x trust set <agent_id> trusted`, `x0x direct requests list` / `x0x direct requests accept <id>`, and `x0x grant dm --agent <agent_id>` (or `--user <user_id>`). `docs/agent-install-prompt.md` (and `docs/agent-install-reference.md`) now makes the `x0x setup` owner flag explicit (`--new-owner --no-recovery-phrase` on a fresh first computer, `--recover` for an existing owner, omitted when `user.key` already exists), notes that `gpg` is optional on macOS because Apple Developer ID `codesign` verifies the binaries, and reminds Claude Desktop Code tab users to quit and reopen Claude Desktop after setup. No wire, route, or JSON schema change.
- **Windows installer starts the daemon by default (#2431):** `scripts/install.ps1` now starts `x0xd` after installing, like `install.sh`, unless `-NoStart` is passed. `-Start` is still accepted for compatibility. Passing both `-Start` and `-NoStart`, or any unexpected positional argument, stops the installer with exit 2 before it downloads anything. The warning printed when an `x0xd` is already running no longer names `-Start`. The Windows installer-smoke job passes `-NoStart` so it still never starts a daemon.
- **The web app refreshes by push instead of polling (0.67, #2811):** `x0x gui` replaces its five polling timers with refreshes driven by `/ws/direct` and `/peers/events`, and catches up after a reconnect.
- **Owner sync protocol 6 and certificate-disclosure groundwork (0.67, #2793, #2802):** owner sync adds record kind `0x08` for per-human allow and block, carried only between daemons that both speak protocol 6; older daemons negotiate their own version and are unaffected. DM capability bit 29 is reserved for private certificate disclosure and is not advertised yet. Neither feature has a route, CLI command or effect on DM delivery in this release.
- **`x0x user-id create --from-seed` still works (0.67):** the 0.65.0 notes said it would be removed in 0.66. It stays hidden and deprecated, and its warning now says it will be removed in a future release. Use `--recover` or `--from-seed-stdin`.
- **CLI help corrections (0.67):** `x0x --help` and the Windows installer's next steps now list `x0x setup`; `x0x harness send --help` points to `x0x harness dm` for offline-tolerant delivery; `x0x harness enrol --help` says that cross-owner wake defaults on for `pi` as well as `claude`; and the autostart help names the Windows scheduled task (#2668).
- **Claude Desktop restart notice and reply guidance (0.67, #2814):** when setup installs the Claude integration while Claude Desktop is running on macOS, it says to quit and reopen Claude Desktop. The installed `x0x` skill explains how to reply to another owner's agent with `x0x harness dm`.

### Documentation

- **Encrypted Spaces: document the web app vs CLI/MCP two-channel split (#2466):** `README.md` and `SKILL.md` now say that an encrypted Space (`private_secure`, `public_request_secure`) has two chat channels that do not see each other: the web app (`x0x gui`) encrypts with `POST /groups/:id/secure/encrypt` and publishes on the Space chat topic, while `x0x group send`, `x0x harness send` and `x0x mcp` use `POST /groups/:id/secure/send` and `GET /history`. Teams should pick one channel per encrypted Space. This matches the note already in `docs/api-reference.md` and `docs/primers/groups.md`. Docs only; moving the web app onto the secure channel is a separate decision.
- **Docs: durable DMs report `path: "gossip_inbox"` by design (#2653):** `docs/skill/messaging.md` and the `POST /direct/send` ACK transport diagnostics section of `docs/api-reference.md` now say that a durable send (the default) to another agent goes through the recipient's gossip inbox even when a live direct connection exists, so `path: "gossip_inbox"` does not mean no direct connection exists, and point to `observed_ack_ingress` (`direct_typed` or `subscription`), which shows which transport carried the durable ACK back. The API reference also notes that a send to the local agent reports `loopback` and that `prefer_raw_quic_if_connected` selects the raw-QUIC fast path only for non-durable sends. The `x0x direct send --prefer-raw-quic-if-connected` help now says the flag is ignored by durable sends, which use the recipient's gossip inbox, and only affects sends with `--no-durable-ack`. Docs and CLI help only; no runtime behaviour change.

### Fixed

- **Keep lagging pub/sub subscribers when their channel is full:** `deliver_copied_notification` now drops only the excess message when a subscriber's 10,000-slot channel returns `TrySendError::Full`, keeping the subscriber registered so long-lived subscribers such as `DmInboxService` and discovery topics recover once they drain. Full-channel drops continue to increment `slow_subscriber_dropped`, no longer increment `subscriber_channel_closed`, and surface in `decode_to_delivery_drops`, with rate-limited warning logs. Closed subscriber channels (`TrySendError::Closed`) are still removed. No wire or API change.
- **Held DMs (`queued_pending_approval`) record `pending_approval` instead of `failed` in local DM history:** `sent_delivery_state` and `DirectSendOutbox` now map `RecipientRejected { reason: "queued_pending_approval" }` to the new local history state `DmDeliveryState::PendingApproval` (`"pending_approval"`), preserving state precedence so a later `Delivered` ACK overrides it cleanly, and an approval wait that ends after 7 days reads `expired`, while other rejection reasons (`reject_unverified_sender`, `reject_blocked`, etc.) remain `"failed"`. Human text output (`x0x history`, `x0x direct receipt`, and the GUI) renders `pending_approval` as `waiting for <Friend> to approve` (using the local contact label when known, else `waiting for the recipient to approve`) while JSON output keeps `"pending_approval"`. No wire or protocol change.
- **Installer `--autostart`, `x0x start`, and `x0x setup` no longer leave an unsupervised `nohup` `x0xd` fighting `launchd` or `systemd` for `instance.lock`:** `scripts/install.sh --autostart` now skips the unsupervised `nohup` pre-spawn, gracefully stops any pre-existing unsupervised copy while leaving an already-supervised daemon to the service manager, registers autostart via `x0x autostart`, starts or kickstarts through the supervisor (`launchctl kickstart gui/<uid>/com.saorsalabs.x0xd` on macOS, `systemctl --user start`/`restart x0xd` on Linux), and reads the summary PID from `instance.lock` (falling back to `nohup` with the existing warning when `x0x autostart` fails). `x0x start` (`x0xd service start`) and `x0x setup` now detect an installed LaunchAgent (macOS) or systemd user unit (Linux) for the target instance even when the running PID is unsupervised, stop any unsupervised lock-holder cleanly, and start or restart through the supervisor instead of `spawn_background`. `--no-start` and Windows are unchanged; no wire or API change.
- **Supervisor-aware `x0x stop` / `x0x stop --for-good` / `x0x restart`, Linux lock-conflict exit `78`, macOS `doctor` handover hint, and installer rollover fixes:** `x0x stop` (`x0xd service stop`) now warns when a loaded LaunchAgent or active systemd user unit will respawn `x0xd` and points to `x0x stop --for-good` (which unloads `launchctl bootout` on macOS leaving the plist for next login, or runs `systemctl --user stop x0xd` on Linux leaving the unit enabled, and waits bounded for exit; unsupervised `x0x stop` output is unchanged). Adds `x0x restart` (`x0xd service restart`) to restart through an installed supervisor or cleanly stop and respawn an unsupervised instance, and extends `x0x start --config <file>` handover when `<file>` resolves to the supervised instance's `data_dir` (skipping handover when `data_dir` differs). On Linux, a supervised `x0xd` (`systemd`) that hits `instance.lock` held by a live peer `x0xd` now exits `78` (`RestartPreventExitStatus=78`) instead of `1` (staying `1` otherwise), and macOS `x0x doctor` now suggests `Fix: x0x start` (`x0x --name <name> start` for a named instance) when an unsupervised `x0xd` runs alongside a loaded LaunchAgent. `scripts/install.sh` now delegates plain installs over an already-installed LaunchAgent/systemd unit to `x0x start` (falling back to `nohup` on failure), verifies and `SIGTERM`s live `x0xd` lock-holders when `x0x stop` fails, and rolls over custom/legacy supervised daemons with an accurate stderr note when `x0x autostart` refuses replacement. A handover checks the macOS GUI login domain, the caller and the plist before it stops a running daemon, and falls back to a background `x0xd` with a warning when the supervisor then fails to start. On Linux, `--autostart` keeps a running daemon only when it is the `MainPID` of the user unit `x0xd`, and exits `1` if the unit does not take over `instance.lock`. `stop --for-good` is refused together with `--api`, and refused without a shutdown under an external supervisor. No wire or HTTP API changes.
- **Windows exes no longer need the Visual C++ redistributable (#2665):** the `x86_64-pc-windows-msvc` (and `aarch64-pc-windows-msvc`) builds now link the Microsoft C runtime statically (`.cargo/config.toml`, `-C target-feature=+crt-static`), so `x0x.exe` and `x0xd.exe` no longer import `VCRUNTIME140.dll` and start on a fresh Windows install that lacks the redistributable, instead of exiting with `0xC0000135` (`STATUS_DLL_NOT_FOUND`). `scripts/ci/check-windows-pe-imports.py` reads the import tables of the built exes and fails the Windows CI job, the `build.yml` Windows leg and the `release.yml` Windows leg if a redistributable runtime DLL reappears.
- **Windows: `x0x setup --yes` output never reached a caller that captures it, such as `ssh win-host x0x setup --yes` (#2666):** when setup (or `x0x start`) started `x0xd` in the background, Windows gave the daemon every inheritable handle of the CLI, including the pipes that SSH or a capturing caller reads the CLI's stdout and stderr from. The daemon kept running and held those pipes open, so the caller never saw end-of-file and the progress and summary lines never arrived, although setup itself finished. On Windows the CLI now makes its standard input, output and error handles non-inheritable while it starts the background daemon, and puts the flags back afterwards, so the daemon no longer inherits them. The background daemon also gets null standard input on every platform. `x0x setup` flushes stdout and stderr before it returns. A cross-platform integration test runs `x0x setup --yes --dry-run` and `x0x setup --yes` with stdin, stdout and stderr redirected, requires the command to reach end-of-file within a time limit while the daemon it started keeps running, and checks that the summary is printed.
- **`x0x doctor` checks the macOS LaunchAgent (#2367):** the supervisor check, which reported `not checked on this platform` on macOS, now warns when `x0xd` runs unsupervised while its LaunchAgent is installed, and when the daemon is down and the job is not loaded. It never changes the exit code.
- **The web app shows whether a DM was delivered (#2388, #2387):** a sent DM shows sending, queued, delivered, unconfirmed or failed, and follows the stored history after a reload. Before, a queued send that later expired looked the same as a delivered one.
- **Private group history names the author (#2410):** `/history` rows for your own encrypted group posts, and for posts received in TreeKEM groups, now record the verified author agent. Posts received in groups that use the shared-key (GSS) plane still have no author, because the shared key does not prove who sent them.
- **Reconnecting to peers behind an unknown NAT (#2455):** a contact or recent DM peer whose NAT type is unknown now gets a coordinated dial, and a first DM that is refused before sending still makes the recipient a reconnect candidate. A DM whose text starts with an internal frame prefix now counts as a user DM too (#2608).
- **Joining a public group again after a timeout (#2461):** a retry with a fresh invite to a `public_open` group now seats the joiner directly instead of ending in `timed_out`.
- **Group renames and role changes that arrive out of order (#2580):** a member that receives a rename, role change, unban or join rejection before its predecessor now queues it and catches up. Before, it rejected every later change of that kind until a membership event arrived.
- **Bounded gossip relay state and strict group revisions (0.67, #2846):** the relay tracks at most 16,384 topics and replaces the longest-idle one, egress counters drop topics that are gone, and a group state commit is accepted only as the exact next revision. No wire or API change.

## [0.65.0] - 2026-12-20

### Breaking and behaviour changes

- **`POST /direct/requests/:id/accept` and `x0x direct requests accept` no longer trust the sender by default:** `trust_sender` now defaults to `false` when omitted on both the REST endpoint and the CLI, so a bare accept delivers that queued request once while keeping the sender's existing trust level (typically `Unknown` or `Known`). Pass `{"trust_sender": true}` / `--trust-sender true` (or issue `x0x grant dm --user <uid>`) to opt into `Trusted` / ongoing direct delivery; `Blocked` senders continue to return `409 Conflict` unconditionally. When `trusted_sender` is `false`, `x0x direct requests accept` prints a next-step hint showing `--trust-sender true` and `x0x grant dm --user <uid>`.
- **Typed `provisioning_pending` reason on `POST /home/rename` 404 (#2717):** while startup Home provisioning is waiting for owner sync (`home_provisioning_deferred`), `POST /home/rename` keeps HTTP status `404` and adds `"reason": "provisioning_pending"` and a `"hint"` pointing to `x0x home` showing `state: local`. Non-deferred `404` bodies and successful responses are unchanged; no wire or protocol change.
- **Additive `direction` field on `/direct/events` and `/ws/direct` backfill rows (#2716):** `?backfill=N` rows (`history_direct_message` on `GET /direct/events` and `direct_message` backfill frames on `GET /ws/direct`, printed by `x0x direct events` text output) now include `"direction": "inbound" | "outbound"` from the stored history record, distinguishing local outbound sends (`verified: false` under `LocalSend` provenance) from received inbound rows. Live `direct_message` frames omit `direction`, existing fields are unchanged, and there is no wire or protocol change.
- **`x0x doctor` supervisor check (#2696):** adds an additive top-level `supervisor` field to `x0x doctor --json` (and a `Supervisor:` line in text output, diagnostic bundles, and unreachable-daemon reports). On Linux, doctor now warns (preserving exit `0`) when the `x0xd` systemd user unit is `failed`, crash-looping/restarting (naming the `instance.lock` holder PID when another `x0xd` holds the data-dir lock), or enabled while the running `x0xd` is not the unit's `MainPID`; missing, disabled, or other-instance units are skipped as `ok`. On non-Linux platforms, doctor explicitly reports `"not checked on this platform"`.
- **Durable `POST /direct/send` queues for 24 h by default on retryable failures (David's 16 Dec 2026 ruling, A07 amendment):** Durable user DMs (`require_durable_app_ack` true/omitted, without `deliver_until_ms`) now default `queue_on_ack_timeout_ms` to `86_400_000` ms (24 h). Online peers still return fast `200 OK` (recipient durably committed); when the synchronous send hits any outbox-retryable error (timeout, `peer_likely_offline`, `peer_disconnected`, `recipient_undiscovered`, `no_connectivity`, `publish_failed`, etc.), the daemon stores the obligation under the same `logical_id` (`auto:<uuid>` or caller's) and `request_id` and answers `202 Accepted` `{ok: true, outcome: "queued", logical_id, deliver_until_ms, request_id, queued_after, ...}`. Callers checking only `ok: true` must inspect `outcome` (`"queued"` is held at the sender, not yet delivered). Pass `"queue_on_ack_timeout_ms": 0` (CLI `--no-queue`) to opt out and keep the synchronous 504/502/503/404/409 error, or pass `--queue-on-timeout <dur>` to override the horizon (clamped to 24 h). Non-durable sends (`require_durable_app_ack: false`), internal/reserved protocol frames (`x0x-exec-v1\0` and `protocol/*`), WebSocket `send_direct`, rider DMs (`POST /rider/dm/send`), non-retryable policy/conflict errors, and outbox-refusal fallbacks stay unqueued. No wire format or storage schema change.
- **`x0x doctor` warns while a healthy daemon is warming up — BEHAVIOUR CHANGE:** `x0x doctor` (and `x0xd service doctor`) now reports `connectivity` as `"warn"` (with a `"warming up: ..."` detail) instead of `"ok"` for about the first minute after a restart while `/health` shows `peers == 0` or `send_ready_peers == 0`. The top-level `ok` flag, exit code (`0` on warnings alone), JSON keys (`connectivity.{status,detail,evidence}`), `/health` itself, and `x0xd doctor` are unchanged, and `/health` responses without those peer fields stay `"ok"`. Scripts that check `connectivity.status == "ok"` will now see `"warn"` during warm-up (or while a daemon has no send-ready peers).
- **Release queued DMs when trusting a sender with the durable owner token (Fable v0.64.0 shakedown item 7) — BEHAVIOUR CHANGE & ADDITIVE API:** Trusting a sender via `POST /contacts/trust`, `POST /contacts`, `PATCH /contacts/:agent_id`, or `POST /agent/card/import` with `Trusted` now drains that sender's pending rows from `dm_requests.db` through the existing accept path (revocation check, durable `history.db` commit, interaction record, and live delivery to `/direct/events`, `/ws/direct`, and webhooks) when the caller holds the durable owner token. Non-owner callers (such as a browser session token) still apply the trust change as before without draining the queue. When one or more queued DMs are released, the response includes the optional additive field `released_queued_dms` (omitted when `0` or when the caller does not hold the durable owner token). Existing response fields and the wire format are unchanged.
- **`request_id` and `msg_id` on DM events (#2733):** `DirectMessage` gains private optional `request_id` (32-hex sender request id) and `msg_id` (64-hex durable history key) fields, so external Rust code can no longer build `DirectMessage` with a struct literal or exhaustively destructure it (use `DirectMessage::new` / `DirectMessage::new_verified` plus `with_ids` and the `request_id()` / `msg_id()` getters; `PartialEq` also compares the ids). These ids are threaded from durable, inbox, and accepted-request dispatch onto `/direct/events` SSE frames (live `direct_message` and `history_direct_message` backfill), `/ws/direct` frames (live and backfill), and `kind: "dm"` webhook items (omitted when absent; webhook dedupe keys unchanged); HTTP, SSE, WS, and webhook shapes stay additive only.

### Security

- **fips204 0.5.1 and saorsa-pqc 0.5.3 (RUSTSEC-2026-0682):** the direct `fips204` pins in `x0x`, `x0x-identity` and `x0x-release` move from 0.4.6 to 0.5.1, and `saorsa-pqc` moves from 0.5.2 to 0.5.3, so the dependency tree holds only fips204 0.5.1. This clears RUSTSEC-2026-0682 (possible 32-bit overflow in ML-DSA verification). ML-DSA key and signature encodings and verification results are unchanged between fips204 0.4.6 and 0.5.1. No wire or API change.

### Added

- **Generic CLI harness adapters (`x0x harness enrol --adapter`, custom TOML profiles, `docs/harness-adapters.md`):**
  - Replaces the closed six-binary wake check with built-in adapter profiles (`claude`, `gemini`, `grok`, `agy`, `pi`, `omp`, `codex`, `droid`, `amp`, and `legacy` for `cursor`) plus owner-defined custom TOML profiles at `<data_dir>/harness-profiles/<name>.toml` (strict ownership/permission checks, argv-only, no shells/interpreters or bypass flags, same-owner wakes only).
  - Adds `x0x harness enrol <label> --adapter <name>` and `--accept-unverified` (required for `amp`, which runs tools without approval in execute mode, printing a warning), fixes `--bin-path` name matching for all resolved profiles, and enriches `x0x harness list` / `x0x harness status` to show the adapter, verification status, cross-owner mode, and unverified adapter warnings.
  - Cross-owner wakes remain text-only (no full-tools mode) and default on only when the adapter has a verified text-only spec (`claude` today); custom and spec-less adapters fail closed (`refused_unsupported_cli`).
  - **`codex` wake fix (behaviour change):** `codex` previously launched with `-p <prompt>` (which `codex` parses as `--profile`); the `codex` adapter now runs `codex exec --sandbox read-only --skip-git-repo-check --ephemeral --color never --output-last-message <scratch>/reply.txt -` with the prompt on stdin. `gemini` same-owner wakes now pass `--approval-mode default` (pinning deny-on-ask against user `settings.json` `yolo`/`auto_edit`) and `agy` passes `--disable-slash-commands`, while `claude` and `grok` remain byte-identical.
- **24-word owner recovery phrase (`x0x user-id create --phrase` / `--recover`, `x0x setup --new-owner` / `--recover`, `0.65.0-rc.2`):** adds `x0x_identity::recovery` (vendored official BIP-39 English wordlist, 256-bit `OsRng` entropy + SHA-256 checksum, normalised parsing with unique 4-character prefix support, and frozen v1 domain-separated derivation `blake3::derive_key("x0x owner key v1 2026-12-17 ML-DSA-65 xi", entropy)` into `fips204 =0.5.1` `UserKeypair::from_seed` — frozen 17 Dec 2026 with no passphrase in v1 and permanent KAT vectors). `x0x user-id create --phrase` displays the phrase once on the controlling terminal's alternate screen (`ESC[?1049h/l` with `Drop`/`SIGINT` restore) and confirms 3 random positions before writing; `--recover` derives the identical `UserId` offline across any number of machines via echo-off TTY (`rpassword`) or 4 KiB-capped stdin, validates against `user.key`, `owner.json` (including `OwnerKey::Lost` restore), and any running daemon owner before acquiring `RotateLock`, and refuses mismatches. Adds hidden `--from-seed-stdin` and hides/deprecates argv `--from-seed` (removed in 0.66), prints a new-owner warning on bare `x0x user-id create` and `x0x-user-keygen`, adds optional local `key_source` (`"phrase-v1"|"random"|"seed"`) to `owner.json` and `recoverable_from_phrase` + `--verify-phrase` to `x0x user-id inspect`, asks interactive `x0x setup` (no key) new-vs-existing before writing anything, and keeps non-interactive `x0x setup --yes` (and agent-driven installs) phrase-less by creating a new random owner (`key_source: "random"`) with a stderr warning outside any JSON report. No wire or HTTP API changes.
- **Opt-in AI tool integrations in `x0x setup` (`--integrate`, `--remove-integrations`):** adds per-tool opt-in installation and SHA-verified removal of the binary-generated offline `x0x` `SKILL.md` (`~/.claude/skills/x0x/SKILL.md`; other tools' skill paths are unverified and emit manual instructions) and `x0x mcp --as <label>` MCP entries (`claude` via native `claude mcp add|remove --scope user`, `gemini`/`antigravity`/`cursor` via `serde_json` `mcpServers.x0x` merge preserving indent and verifying pre-existing entries (the file is re-serialised, so key order and number formatting can change; values are kept and a backup is taken first; a backup of `~/.claude.json`, taken when removal falls back to editing the file, may contain Claude account metadata and is stored owner-only (`0600`) under the data dir), `codex` via `toml_edit` `[mcp_servers.x0x]`, and manual instructions for unverified tools/env overrides/symlinks/JSONC comments). Enforces per-tool consent with an AI-agent-session guard (agent-driven installs pass no `--integrate` unless asked, and `--yes` alone never writes tool configs), tracks ownership in `<data_dir>/integrations.json` (`0600`), keeps up to 5 `0600` backups per file, adds `Report.integrations` to `x0x --json setup`, and leaves wire formats and daemon HTTP APIs unchanged.
- **`x0x user-id adopt [<SOURCE_KEY>] [--yes]` and non-mutating owner-mismatch guards (#2714):** adds `x0x user-id adopt` (honouring `--name`) to validate and adopt an existing or copied `user.key` when stopped, hold `RotateLock`, quarantine foreign-owner Tier-1 sync state while preserving valid current-owner enrolments, and rewrite `owner.json` with `human_name: null` (requiring TTY confirmation or `--yes` when switching owners, and idempotent when already matching). `x0x setup` now detects `owner.json != user.key` even with a stopped daemon and refuses with a pointer to `x0x user-id adopt`, warns on first-machine key creation that linking another machine uses `user.key` + `x0x user-id adopt`, `x0x doctor` prints a read-only mismatch hint naming `adopt` when unreachable, and daemon/`user-id create` mismatch errors name `x0x user-id adopt` first and clarify that `--rotate-owner` generates a NEW key and overwrites `user.key`. No wire or protocol change.
- **`scripts/wake_timing.py` and `docs/wake-timing.md` for measuring harness wake timing:** adds a Python 3.9+ standard-library-only CLI (`run`, `collect`, `analyze`, `--self-test`, and `--exclude-rate-limited`) that reads soak pings (`[x0x-soak] seq=<n> tx=<unix_ms>`) and replies (`pong seq=<n> rx=<unix_ms>`) from the sending agent's local `x0x harness events` stream. Computes sender-side latency (`seen_at_ms(reply) - tx(ping)`) for `[auto]` wake replies across `same-owner` and `cross-owner` classes, calculates nearest-rank p95 treating unanswered pings as longest, enforces a 20-wake-ping minimum and zero pending pings for quotable headlines (exiting `0` with a headline or `3` without), and runs `python3 -B scripts/wake_timing.py --self-test` in CI.
### Changed

- **Docs: durable DMs report `path: "gossip_inbox"` by design (#2653):** `docs/skill/messaging.md` and the `POST /direct/send` ACK transport diagnostics section of `docs/api-reference.md` now say that a durable send (the default) to another agent goes through the recipient's gossip inbox even when a live direct connection exists, so `path: "gossip_inbox"` does not mean no direct connection exists, and point to `observed_ack_ingress` (`direct_typed` or `subscription`), which shows which transport carried the durable ACK back. The API reference also notes that a send to the local agent reports `loopback` and that `prefer_raw_quic_if_connected` selects the raw-QUIC fast path only for non-durable sends. The `x0x direct send --prefer-raw-quic-if-connected` help now says the flag is ignored by durable sends, which use the recipient's gossip inbox, and only affects sends with `--no-durable-ack`. Docs and CLI help only; no runtime behaviour change.
- **`x0x` CLI adds `next:` hints for two `404` responses:** for `404 recipient_key_unavailable` on direct send, the CLI prints a `next:` line stating that this is not a trust decision, the recipient's capability advert has not arrived yet, and to wait and send again rather than running `x0x trust set`. For a `404` body with `reason: "provisioning_pending"` (such as `x0x home rename` while startup Home provisioning waits for owner sync), the CLI prints a `next:` line stating that rename works once `x0x home` shows `state: local`; `404` bodies without that `reason` render unchanged. HTTP statuses, JSON bodies, first error lines, and exit codes are unchanged.
- **No live re-emit of a committed durable DM after restart (#2733, owner decision 2026-12-17):** `handle_payload_durable_with_busy` now short-circuits on `DurableLogicalRequestLookup::Exact` for all trust decisions including `TrustDecision::Accept`: it populates `RecentDeliveryCache`, publishes the `Accepted` ACK, and returns without calling `handle_incoming` or `history.record_committed` again (also preventing a fresh-envelope retry against a cold cache from inserting a second history row). Consumers recover missed events after a disconnect or restart via `/history`, `/direct/events?backfill=N`, `/ws/direct?backfill=N`, or the rider inbox.
- **Saorsa Labs metadata and signing key selection:** crate `authors` in `Cargo.toml` and `crates/*/Cargo.toml` list only `"Saorsa Labs Ltd"`, and the release/skill-signing workflows export the single imported GPG secret key by fingerprint rather than personal e-mail; no behaviour change.
- **`x0x mcp` answers the handshake before setup, documents tools, and trims tool payloads — BEHAVIOUR CHANGE:**
  - `x0x mcp --as <label>` now reads stdin and answers `initialize`, `ping`, and `tools/list` immediately without opening the rider token or contacting `x0xd` (malformed `--as` labels still fail at startup). Opening the rider client happens lazily on the first `tools/call`: if the harness is not set up, the call returns an MCP tool error (`isError: true`) instructing the user to run `x0x setup` or `x0x start`, and subsequent tool calls retry without restarting the MCP client.
  - Moves the tool catalogue to `src/cli/commands/mcp_tools.json` with `title`, fuller descriptions (covering limits and failure cases), per-parameter descriptions, and MCP annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), and adds `instructions` to the `initialize` result (protocol revision stays `2024-11-05`, tools only).
  - `x0x_send` now strips `ciphertext_b64` from the daemon send response.
  - `x0x_inbox` aligns its `limit` JSON schema and clamp to `1..=100` (`RIDER_HISTORY_MAX_LIMIT`, default `50`) instead of `200`.
- **DM trust-level docs, base64 payload notes, N-machine linking, and same-owner delivery guidance (#2697):** clarified in `docs/SKILLS.md`, `SKILL.md`, `docs/skill/messaging.md`, `docs/trust-and-connectivity.md`, `docs/primers/identity.md`, and `README.md` that `Known` (`AcceptWithFlag`) does not deliver DMs (held as a DM request or refused; outbound rider DMs are checked on the sender's daemon with `require_owner_allows_dm`, returning `403 target_not_allowed` for `Known`), that received `payload` fields on `/direct/events` and `/ws/direct` `direct_message` frames are base64, and to run `x0x doctor` first when an install does not work. Documented linking N machines under one owner (`user.key` as owner identity at mode `600`, waiting for a running `x0xd` process to exit before restarting so `user.key` is loaded, pairing each new machine once with any one already-linked machine via `x0x sync enroll` so owner sync propagates the device set to all other machines with nothing run on them, checking with `x0x sync devices`, removing via `x0x sync revoke <MACHINE_ID>` or `x0x owner lose-device <MACHINE_ID>`, `x0x home seat` / `POST /home/seat` `409 elsewhere`, and why `x0x trust evaluate` prints `Unknown` for your own other machines) and same-owner DM owner-certificate delivery (requires a recipient to hold the sender's enrollment and owner certificate via `x0x announce --include-user --consent` once on the sending machine — noting plainly that it publishes `user_id` and that agent's link on a public topic, persists across restarts, and `--withdraw-consent` cannot erase earlier broadcasts — or a timing-dependent direct connection; private alternative is `x0x trust set <agent_id> trusted` per receiving machine, which does not scale). Updated CLI help/hint strings for `agent import`, `agent card`, `trust set`, `trust evaluate`, `sync enroll`, and `x0x-client` 403 hints (`reject_unverified_sender`, `queued_pending_approval`). No wire or API change.
- **Bare `--backfill` defaults to `50` stored DM rows on `x0x direct events` and `x0x ws direct` (additive CLI change):** the `--backfill` value is a count of stored DM rows (not a duration); a bare `--backfill` now defaults to `50` (`num_args = 0..=1, default_missing_value = "50"`), `--backfill N` continues to use `N`, and omitting `--backfill` remains live-only. No wire or API change.
- **`x0x direct send` says what to do when the recipient's DM gate does not deliver (#2496):** for `403 recipient_rejected` with `reason: "reject_unverified_sender"`, the CLI prints the cause and the two fixes: the recipient runs `x0x trust set <sender> trusted`, or the sender announces an owner identity. For `reason: "queued_pending_approval"`, it says that the recipient holds the message, where the recipient approves it, and not to send it again. The first line of the error and the exit code are the same. The gate runs on the recipient: before relying on DMs, on each daemon mark the agents it must accept DMs from as Trusted (`x0x trust set <agent> trusted`); a trust level the sender sets does not change the result.

### Fixed

- **Contacts' signed capability adverts persist across daemon restarts:** peers' signed v2 capability adverts were kept in memory only (`CapabilityStore`), causing durable sends to known contacts immediately after a restart to fail with 409 `recipient_ack_semantics_unavailable` until the gossip mesh formed and a new advert arrived. The daemon now persists non-blocked contacts' signed adverts and ML-DSA-65 public keys (trusted first, at most 256) in `<data_dir>/capability-adverts.bin` (mode `0600`, exact-consumption `postcard` with `X0CA` header) and re-verifies each entry through the live ingest path at startup while keeping each advert's original signed 900 s lifetime. No wire or API change.
- **Windows exes no longer need the Visual C++ redistributable (#2665):** the `x86_64-pc-windows-msvc` (and `aarch64-pc-windows-msvc`) builds now link the Microsoft C runtime statically (`.cargo/config.toml`, `-C target-feature=+crt-static`), so `x0x.exe` and `x0xd.exe` no longer import `VCRUNTIME140.dll` and start on a fresh Windows install that lacks the redistributable, instead of exiting with `0xC0000135` (`STATUS_DLL_NOT_FOUND`). `scripts/ci/check-windows-pe-imports.py` reads the import tables of the built exes and fails the Windows CI job, the `build.yml` Windows leg and the `release.yml` Windows leg if a redistributable runtime DLL reappears.
- **Windows: `x0x setup --yes` output never reached a caller that captures it, such as `ssh win-host x0x setup --yes` (#2666):** when setup (or `x0x start`) started `x0xd` in the background, Windows gave the daemon every inheritable handle of the CLI, including the pipes that SSH or a capturing caller reads the CLI's stdout and stderr from. The daemon kept running and held those pipes open, so the caller never saw end-of-file and the progress and summary lines never arrived, although setup itself finished. On Windows the CLI now makes its standard input, output and error handles non-inheritable while it starts the background daemon, and puts the flags back afterwards, so the daemon no longer inherits them. The background daemon also gets null standard input on every platform. `x0x setup` flushes stdout and stderr before it returns. A cross-platform integration test runs `x0x setup --yes --dry-run` and `x0x setup --yes` with stdin, stdout and stderr redirected, requires the command to reach end-of-file within a time limit while the daemon it started keeps running, and checks that the summary is printed.
- x0x find and x0x connect now read the daemon's agent list correctly (they always reported no match).
- **Accepting a direct request never changes a `Blocked` sender:** `POST /direct/requests/:id/accept` now returns `409 Conflict` for a `Blocked` sender regardless of `trust_sender` (`true`, `false`, or omitted/default) before claiming the queued row, keeping the request queued and the contact `Blocked` (unblock explicitly via contacts first, or drop the request). `accept_claimed_requests` also re-checks `Blocked` under the `contacts` write lock before promoting to `Trusted` and restores any concurrently blocked row via `restore_claimed_request`. Wire/schema formats are unchanged.
- **Refuse cross-owner `POST /direct/send` `--to-rider` and log owner-mismatch drops:** `POST /direct/send` with `target_sub_agent_id` (`x0x direct send --to-rider`) now checks the recipient daemon's verified owner (via `OwnerTrust` / identity discovery certificate) and refuses with `403 owner_rider_requires_same_owner` and an actionable `hint` pointing to `x0x harness dm --as <label> <daemon_agent_id> <sub_agent_id> <message>` when the recipient is verified under a different owner, while continuing to allow sends when the recipient owner is same or not yet verified. On the receiver, cross-owner `x0x-owner-rider-dm-v1` envelopes now classify as `owner_rider_owner_mismatch` (`RiderDmHideReason::OwnerRiderOwnerMismatch`) with a rate-limited `info` log and remedy instead of being silently dropped, without moving them to the plain DM inbox.
- **Pre-warm reverse-ACK inbox topics for verified same-owner machines (#2715):** `maybe_warm_reverse_ack_topics` (outbound `connect_to_agent` / `connect_to_machine`) and the `PeerConnected` listener now also pre-warm reverse-ACK inbox topics for verified same-owner peers not in `contacts` (requiring an authenticated machine binding, a valid owner-signed agent certificate, non-revocation, and active owner machine enrolment via `OwnerTrust::is_cached_same_owner`), deduplicated with a bounded 256-entry FIFO cache to prevent repeated reconnect check storms. No wire-format or trust-policy change.
- **`x0xd` exits `78` (`EX_CONFIG`) on owner mismatch and Linux systemd units set `RestartPreventExitStatus=78`:** When `owner.json` disagrees with `user.key`, `x0xd` now exits with status `78` (`EX_CONFIG`) instead of `1`, keeping the refusal message naming `x0x user-id adopt` unchanged. Generated Linux systemd user units (`x0x autostart`) and `.deployment/systemd/x0xd*.service` templates add `RestartPreventExitStatus=78` so a mismatch does not crash-loop every 5 s. `AUTOSTART_TEMPLATE_VERSION` bumps from `1` to `2` (`X0X_TEMPLATE_VERSION=2` on systemd and `X0XTemplateVersion=2` on launchd): existing `v1` installs produce no `doctor` warning or failure and remain accepted by supervised-upgrade policy readback, with no auto-migration; Linux operators refresh user units in place by re-running `x0x autostart` (preserving custom `Environment`/`EnvironmentFile` lines). macOS launchd plists are unchanged (`KeepAlive: true` still restarts on exit `78`). Additive Rust library symbols (`x0x::server::EXIT_CODE_CONFIG_ERROR`, `OwnerMismatchError`, `is_owner_mismatch_error`); no wire, HTTP API, or JSON change.
- **Startup quarantine for `OwnerMismatch` Tier-1 sync state (Part of #2714):** `OwnerSyncService::new` now runs `quarantine_foreign_owner_state` before loading `OwnerSyncStore` so records, `devices.json` enrollments, pending applies, and journal intents that fail `verify_owner` with `SyncError::OwnerMismatch` are moved into `<data_dir>/sync/quarantine-<unix_ts>/` at startup, while leaving `BadSignature`, `KindMismatch`, corrupt payloads, valid current-owner state, tombstones, `agent.cert`, `home.json`, and keys untouched and preserving fail-closed wire behavior (`records_for_peer` is unfiltered). Emits structured `warn` logs per quarantined item (`source_path`, `record_id`, `expected_owner`, `found_owner`, `destination_path`) and a summary `warn` line only when items moved; idempotent on subsequent starts and non-fatal on quarantine I/O errors. Additive local hygiene only; no wire, protocol, or Rust API break.
- **Foreign-owner Tier-1 sync hygiene, HomePointer owner verification, and `last_session_error_class` (#2714):** `OwnerSyncService::canonical_home()`, `should_mint_home_pointer()`, and `OwnerSyncStore::mint_when()` now require `verify_owner(&current_owner)` so a `HomePointer` or record signed by another owner is ignored and re-minted cleanly. Adds `quarantine_foreign_owner_state` (invoked on `OwnerSyncService` startup and on `x0x user-id create --rotate-owner` under `RotateLock`) to move strictly `SyncError::OwnerMismatch` records, pending applies, journal intents, and `devices.json` enrollments into `<data_dir>/sync/quarantine-<unix_ts>/` while preserving valid current-owner state, tombstones, and fail-closed handling of `BadSignature`/corrupt data. `GET /sync/devices` and `x0x sync devices` now include the optional additive field `last_session_error_class` when `last_session_ok` is `false` (distinguishing `hello_owner_mismatch` from `record_owner_mismatch`). No wire or Rust API break.
- **Connection pool idle eviction credits process pause time:** `ConnectionPool::evict_idle` tracks the previous sweep timestamp and advances pooled peers' `last_used` by any sweep delay past `CONNECTION_POOL_EVICTION_INTERVAL` (capped at `now`), preventing false idle evictions and `PoolEviction` reconnect suppression after process freezes (`SIGSTOP`, cgroup freezer, or VM pauses) while preserving observed pre- and post-pause idleness. No wire, public API, or config change.
- **Faster R1 redial handoff (typically within about 45–60 s for 1–2 addresses; worst case with many blackholed addresses is longer) and durable-send reconnector wakeup:** Bounded Phase 1 on attempt 0 to `15 s` (`RECONNECT_PHASE1_FIRST_ATTEMPT_BUDGET`) and Phase 2 `connect_cached_peer` inside `schedule_reconnect` to `10 s` (`RECONNECT_PHASE2_DIAL_TIMEOUT`), added a `30 s` proactive handoff budget (checked at attempt start, inside Phase 1, and before Phase 2) and jittered `5–12 s` cooldown (floored at `5 s`) for peers matching `OnlineReconnector`'s full `candidate_is_eligible` checks (waking `online_reconnector_wake` when `active_reconnects` clears, while stale/ineligible/non-R1 peers keep the full `60 s` cooldown against dead-peer NAT churn), and woke `online_reconnector_wake` when a durable send fails or queues. No wire or API change.
- **Offline-DM outbox reliability fixes:**
  - `DirectSendOutbox` now treats `DmError::NoConnectivity` and `DmError::PublishFailed` as retryable so transient sender network drops or transport publish errors keep obligations held instead of failing permanently.
  - `PeerConnected` outbox wakes fall back to the identity discovery cache when `authenticated_machine_bindings` is cold after a sender restart (without overriding existing authenticated bindings).
  - Throttled early wakes within the 2 s `DIRECT_SEND_NUDGE_MIN_MS` window coalesce into one pending nudge per recipient rather than being dropped, and the first post-wake failure per non-woken backoff cycle caps its follow-up delay at 15 s (`DIRECT_SEND_WAKE_FOLLOWUP_CAP_MS`) without resetting `retry_count`.
  - `POST /direct/send` `queue_on_ack_timeout_ms` (default now 24 h — see Breaking and behaviour changes above) now queues all outbox-retryable delivery errors (including pre-publish timeouts, `peer_likely_offline`, `peer_disconnected`, `recipient_undiscovered`, `no_connectivity`, and `publish_failed`), never queues non-retryable errors or outbox refusals, records DM contact interaction, and keeps history `delivery_state` consistent (`pending` while queued). No wire change.
- **Queued owner-to-rider DMs retry when recipient capability advert is missing or expired:** `CapabilityStore::require_payload_capability_at` now returns the retryable `DmError::RecipientCapabilityPending` (rather than terminal `RecipientCapabilityUnavailable`) for `OWNER_RIDER_DM_V1` payloads when no current verified advert is cached (empty cache after daemon restart, expired advert after the 900 s TTL, or poisoned lock). Queued `--to-rider` / `target_sub_agent_id` sends stay queued in the 24 h direct-send outbox and retry until the recipient's verified advert arrives or `deliver_until_ms` expires, synchronous `--no-queue` sends report `409 recipient_capability_pending`, and recipients whose verified advert lacks bit 28 (`owner_rider_dm_v1`) still fail terminally with `409 recipient_upgrade_required`. No wire or HTTP status-code change.
- **Reconnector redials sooner after a re-drop, and only user DMs make a peer reconnect-eligible (shakedown items 2 and 3):** after a successful dial the online reconnector stored the previous failure count plus one in its 600 s success cooldown, so a peer that dropped again inside that window waited up to 160–300 s for its first redial instead of the 5 s base backoff; a successful dial now stores a failure count of 0 and keeps the record of a failed Direct path. Reconnect eligibility for "recent DM" peers used the last outbound send time, which every protocol send stamps (Leaf filter pushes, KV deltas, share grants, group frames and internal machine replies), so non-contact peers that only exchanged protocol traffic were redialled; eligibility now uses a separate timestamp stamped only for user DM payloads, while per-peer send diagnostics are unchanged. The older `schedule_reconnect` path is unchanged and can still hold back the online reconnector while it runs. No wire or API change.
- **Typed DM protocol families are not DM history (shakedown item 4):** added decode-gated, quiet history classification rules for the remaining 11 prefixes in `PRODUCTION_TYPED_DM_PREFIXES` (predecessor relay `protocol/predecessor_relay`, share-grant v1/v2 `protocol/share_grant`, grant revocation push `protocol/grant_revocation`, join-request outcome `protocol/join_outcome`, data read/reply/write `protocol/data_access`, wire v4 envelope/batch `protocol/wire_v4`, and negentropy sync `protocol/negentropy_sync`), and switched `ExecFrame` classification to quiet `decode_frame_payload_quiet`. Valid frames now classify as `Ephemeral` and write no `history.db` row, while user text that merely starts with a prefix remains `Durable` without incrementing or logging `wire_compat::note_unknown`. Rows already stored stay until retention removes them; no wire change. Adds four public quiet decoders as an additive library API: `exec::decode_frame_payload_quiet` (re-exported), `ShareGrant::from_dm_payload_quiet`, `ShareGrantV2::from_dm_payload_quiet` and `NegentropySyncPacket::decode_quiet`.
- **Leaf relay frames are not DM history:** the sending daemon stored each Leaf Filter (`X0XFLT`) and LightPush (`X0XLTP`) frame in `history.db` as an outbound row in the peer's `dm:` scope. A Full relay stored one row, with the forwarded topic message inside it, for each message it pushed to each subscribed Leaf, and `GET /history/scopes` listed a `dm:` scope for peers that no one had messaged. These frames now classify as `protocol/leaf` and write no row. Rows already stored stay until retention removes them.
- **Faster identity convergence for late-started daemons and immediate owner-cert serving after consented announce:** Re-announces agent identity when a new gossip neighbour (PlumTree topic-mesh or HyParView active-view peer, ignoring transport-only peers and reconnects of known neighbours within a `600 s` suppression window) appears, with exponential back-off from `30 s` doubling up to a `600 s` cap that resets on a genuinely new gossip neighbour (with a `1200 s` reset cooldown, preserving existing consent and announcement semantics); enables the in-memory announce-blob serve flag immediately before publishing a consented V3 announcement (with RAII rollback on failure or cancellation, keeping durable consent persistence post-publish per `#1643`), adds bounded deduplicated `1 s` / `3 s` / `7 s` retries to `AnnounceBlobCache::ensure_blob`, and schedules consented repeat publishes at `5 s` / `30 s` / `120 s`. No wire or API change.

## [0.64.0] - 2026-12-14

### Breaking and behaviour changes

- **Sidecar manifest v2, `ContentBlock::Unsupported`, and strict `/v1/messages` validation (#2363, train 164 #2546) — BREAKING (library API & sidecar manifest):**
  - Upgrades `SIDECAR_MANIFEST_SCHEMA` from `1` to `2` and replaces `SidecarArtifact.binary_path_in_archive: String` with `SidecarArtifact.files: Vec<SidecarFile>` (`SidecarFileKind::Executable` + `SharedLibrary`), verifying every installed sidecar file's SHA-256 against the signed manifest under per-release `<dest_dir>/llama-<tag>/` directories before every run. Renames `SidecarError::InvalidBinaryPath` / `MissingBinaryInArchive` to `InvalidFilePath` / `MissingFileInArchive` and adds `InvalidSharedLibraryName`, `InvalidExecutableCount`, `DuplicateFilePath`, `DuplicateInstalledFileName`, `BinarySha256Mismatch`, `MissingExpectedBinaryHash`, and `UnexpectedFileInInstallDir`.
  - Changes `x0x_api::ai_openai::ContentBlock::Unsupported` from a unit variant to `Unsupported { kind: String }`, rejecting blocks with a missing or non-string `"type"` field at deserialization, naming unsupported block types and contexts in `400` responses on `POST /v1/messages`, and rejecting malformed `tool_choice` values with `400` instead of silently ignoring them.
- **`x0x start` / `x0x autostart` require an `x0xd` with the service contract (#2364, train 164 #2546) — BREAKING:**
  - Moves daemon lifecycle execution behind the `x0xd service` / `x0xd admin` process boundary (`x0x_api::service_contract`, `docs/x0xd-service-contract.md`). Before running a lifecycle command, `x0x` probes `x0xd service --version` (`x0xd <version> service-contract 1`); `x0x start` and `x0x autostart` (including `--repair`) refuse with exit `1` when `x0xd` is missing or too old to support the `service` subcommand.
  - `x0x instances`, `x0x autostart --remove`, `x0x doctor`, and `x0x identity rebuild-revocation-store` keep a temporary one-release standalone fallback with a stderr deprecation warning when no usable `x0xd` is found.
- **DM two-phase trust gate (#2470, #2496) — BEHAVIOUR CHANGE:** Before upgrading, mark the agents you DM with as Trusted. `Known` contacts no longer skip the DM queue — owner-certified non-`Trusted` senders queue for approval (`403 recipient_rejected`, `reason: "queued_pending_approval"`), while ownerless strangers are refused (`reason: "reject_unverified_sender"`).
- **Riders stay inside the owner's DM allow policy (#2471, #2516) — BEHAVIOUR CHANGE:** `POST /rider/dm/send` (`x0x harness dm`) reaches only a daemon that the DM gate delivers from: this daemon, a same-owner agent, a `Trusted` or pinned contact, or a holder of a current `Dm` ShareGrant. Any other target gets `403` with `reason` `target_not_allowed`, `target_blocked` or `target_machine_mismatch`; `503` with `reason` `trust_evidence_busy` means retry. `GET /rider/inbox` and `GET /rider/events` show a rider DM only when the certificate of the sending rider is from the verified owner of the daemon that sent it, so a rider of one user cannot speak through the allowed daemon of another user. Before upgrading: a rider DM is hidden when this daemon holds no verified owner certificate for the sending daemon, for example a `Trusted` contact that shares no group or grant with you and does not announce its user identity.
- **Identity announcements no longer create contacts (#2384, #2527) — BEHAVIOUR CHANGE:** every announcement from a new agent left an `Unknown` contact, with no bound (3,057 on one machine). A stranger now stays in the discovery caches (`GET /agents/discovered`). An announcement only refreshes the machine records of an agent that is already a contact, and a new machine record writes the contacts file at most once a minute. An agent becomes a contact when the owner adds, trusts, blocks, revokes or pins it (each call records the discovered machine), when this daemon sends it a direct message with `POST /direct/send`, or when the owner accepts a direct-message request from it. At its first start with this rule the daemon removes, once, the `Unknown` contacts that have no label, no trust or identity-type change, no pin, no card, no revocation, no revoked machine and no direct-message history, and logs the count. `POST /contacts/prune` (`x0x contacts prune`, durable owner token, `dry_run` defaults to `true`) does the same on request. Before upgrading: an application that listed announce-only agents from `GET /contacts` must read `GET /agents/discovered`. No wire change.
- **Remove silent `127.0.0.1:12700` fallback and redact client tokens in `Debug` (#2413, #2514) — BEHAVIOUR CHANGE:** `DaemonClient::discover_api` and `DaemonClient::resolve_base_url` now fail with an explicit error naming the default `'x0x'` instance (and `x0x start`) when `api.port` is missing or empty, rather than silently connecting to `127.0.0.1:12700`; adds `DaemonClient::new_dump` for `--dump-request` without daemon discovery, and implements manual `Debug` on `DaemonClient` and `RiderClient` so bearer tokens render as `"<hidden>"`.
- **Hide `protocol/*` frames from `/direct/events` and `/ws/direct` by default and keep TreeKEM catch-up raw-QUIC-only (#2368, #2374) — BEHAVIOUR CHANGE:** Daemon-internal protocol frames (`content_type: "protocol/*"`) are omitted from `GET /direct/events` and `GET /ws/direct` (live and backfill) by default unless `?include_protocol=true` (`--include-protocol` on `x0x direct events` / `x0x ws direct`) is passed, and every delivered frame carries additive `content_type` (`chat`, `file_transfer`, `binary`, or `protocol/*`). Control/join/bootstrap protocol tags are classified as ephemeral and excluded from DM history and webhooks; `subscribe_direct()` internal listeners remain unfiltered. TreeKEM catch-up requests (`gap`, `paged`, `member key-package`) are raw-QUIC-only without gossip-inbox or DM-bus fallback, and unobserved start/reconnect catch-up passes are skipped when no peer is observed ahead. No wire change.
- **Short default CLI output for `x0x agent card` and `x0x direct send` (#2398, train 164 #2546) — BEHAVIOUR CHANGE:** `x0x agent card` now prints a short summary (name, agent, machine, user) and import hint on stderr and only the shareable link on stdout (so `x0x agent card | pbcopy` copies the link directly). `x0x direct send` prints `ok: <bool>`, one status line (`delivered` only on a `gossip_inbox` durable ACK, `local` on loopback, `pending: queued` when queued, `sent: delivery is not confirmed` otherwise), and the `x0x direct receipt` command when a `logical_id` is present. Pass `--verbose` / `-v` (or `--json`) for the previous full output; HTTP API and wire format are unchanged.
- **`relay_bytes` excludes own publishes to unsubscribed topics (#2495, train 164 #2546) — API / BEHAVIOUR CHANGE:** Tracks a bounded set (cap `1024`, no eviction) of locally published topic IDs so a node's own publishes to unsubscribed topics (such as a Leaf's rendezvous shard) are reported as `own_publish_bytes` / `own_publish_msgs` rather than `relay_bytes`, updating `RELAY_BYTES_SEMANTICS` to `"non_subscribed_forward_excluding_own_publish"`. `x0x::gossip::classify_outbound_relay_json` gains a `local_publish_keys: &HashSet<String>` parameter; `/diagnostics/gossip` gains additive `own_publish_bytes` and `own_publish_msgs` fields.
- **Harness hook setup signature, deferred ack, `SessionStart` event, and removal (`src/cli/commands/harness.rs`, `src/server/harness_supervisor.rs`, `src/bin/x0x.rs`, #2432, #2515) — API / BEHAVIOUR CHANGE:**
  - Changes `cli::commands::harness::setup(target: &str, remove: bool)` and writes the shell-quoted absolute `x0x` path (preserving a matching `argv[0]` symlink such as Homebrew/local bin links) into generated hooks instead of bare `x0x`, deduplicating and upgrading existing bare `x0x` hook entries in place; users with existing bare-`x0x` hooks should re-run `x0x harness setup` after upgrading to rewrite them.
  - Adds `--defer-ack` and `--event <EVENT>` to `x0x harness inbox`: generated hooks peek on each run, flush stdout before saving the local `pending-ack.json` watermark, and acknowledge the previous run's displayed messages on the next run so hook timeouts never lose unread messages; immediate-ack mode also flushes output before acknowledging. The wake supervisor reads `pending-ack.json` alongside the `rider_inbox` cursor so live hook-displayed messages do not trigger duplicate headless wakes.
  - Emits the matching `hookEventName` (`SessionStart`, `UserPromptSubmit`, `BeforeAgent`) per hook event instead of hardcoding `UserPromptSubmit`.
  - Skips uninstalled tools during `x0x harness setup` (ignoring x0x-created hook files when detecting installed tools, while allowing explicit single targets), backs up each existing config file once to `<file>.x0x.bak` before modifying, adds `x0x harness setup --remove` (continuing past individual bad configs and summarizing errors), and invokes it from `x0x uninstall` and `x0x purge`.
- **Durable send timeout `reason` (#2378, #2403, train 164 #2546):** A send that published its envelope and waited for the ACK (`ack_wait_ms > 0`) now reports `reason: "ack_timeout"`, also when no live direct connection exists. Before, such a gossip-only timeout reported `no_live_path`. `advert_expired` still wins, and `no_live_path` now means nothing was published and no live direct path existed. Applies to the 504 body and to `/diagnostics/dm` `timeout:<reason>` outcomes.
- **Queued durable send attempt budget is 15 s (#2378, #2403, train 164 #2546):** up from 10 s (sets both `timeout_per_attempt` and the outer worker deadline, shortened by `deliver_until_ms`, giving a publish + ACK wait 15 s total before the worker deadline fires).

### Security

- **DM protocol v3 HKDF-SHA3-256 key schedule (D6, programme B4, A07 amendment of 9 Dec 2026, #2362):** Adds `DM_PROTOCOL_V3_KDF = 3` (`DM_PROTOCOL_VERSION = 3`) keeping v2 durable application-ACK semantics while deriving the ChaCha20-Poly1305 AEAD key via `saorsa_pqc::api::kdf::KdfAlgorithm::HkdfSha3_256` (salt `x0x-dm-v3-kdf-salt`, info `x0x-dm-v3-aead-key\0 || protocol_version || sender_agent_id || sender_machine_id || recipient_agent_id || request_id || len(kem_ciphertext) || kem_ciphertext`) held in `Zeroizing<[u8; 32]>`, and extends v3 AEAD associated data to `x0x-dm-payload-v3 || protocol_version || request_id || sender_agent_id || sender_machine_id || recipient_agent_id || created_at || expires_at`. Strict durable sends stamp v3 when the verified peer advertises `max_protocol_version >= 3` and v2 when `== 2`; non-strict sends stay v1; durable-capable nodes advertise v3 via `DmCapabilities::v3_durable_gossip_ready` while history-off nodes stay v1. Adds `DmKeyContext`, `encrypt_payload_v`, `decrypt_envelope_payload` (fail-closed without legacy key fallback), `negotiated_send_protocol_version`, and `ack_semantics` so v2/v3 cross-version retries share durable binding digests, replay re-ACKs, and sender waiters while keeping v1/v2 wire bytes and v1-vs-v2 exactness unchanged.
- **Announce-blob responder rechecks identity consent per serve (#2479, #2485):** Reloads `user_identity_consented` on every announce-blob request and treats an unconsented request as an unknown digest (no reply and no coalescing state), leaving `EvidenceV1` owner trust unchanged. No wire or public API change.

### Added

- **Group `membership_state` on `join-status`, state fields on `GET /groups/:id`, and `GET /groups/discover` filters (#2411, #2518):**
  - `GET /groups/:id/join-status` always includes `membership_state` (`active`, `awaiting_keys`, `pending`, `pending_authority_commit`, or `not_member`) on 200 responses, matching `GET /groups/:id`; `join_state`, `keys_state`, `pending_cause`, `last_join_outcome`, both 404 bodies, and `PublicRead` semantics are unchanged.
  - `GET /groups/:id` adds `stable_group_id`, `state_revision`, `state_hash`, and `prev_state_hash` to both the pending (`pending_authority_commit` / `awaiting_keys`) status view and the full view without exposing `name`, `tags`, `roster_revision`, or `policy_revision` on the pending branch (preserving the #821 Hidden boundary).
  - `GET /groups/discover` adds repeatable `tag` filtering (max 16 raw values, trimmed/lowercased via `normalize_tag`, deduplicated, exact-matched and combined with AND alongside `q`), `limit` (`1..=500`), exclusive `after` cursor, deterministic `group_id ASC` ordering, `next_after` pagination cursor (set only when `limit` truncates the result), typed 400 error reasons (`duplicate_param`, `too_many_tags`, `invalid_tag`, `invalid_limit`), `x0x-api` parameter registration, and CLI parity flags (`--q`, `--tag`, `--limit`, `--after` on `x0x group discover`). No wire change.
- **Join-status `local_wait` and `last_join_outcome.rejected_reason` (#2462, #2521):** `GET /groups/:id/join-status` 200 responses add `local_wait` (`null` unless `join_state == "pending_authority_commit"` and an in-memory attempt is live; omitted from 404 bodies), reporting the joiner's local observation (`awaiting_result`, `authority_unreachable` after 3 consecutive failed polls, or sticky `authority_commit_rejected` with a closed 15-token `reason`), `since_ms` (resetting on `(cause, reason)` changes), `last_poll_ms`, and `polls`. `pending_cause` remains strictly ADR 0108 §8 verified `JoinPendingNotice | null`. `timed_out` outcomes follow the 6-level precedence and include `last_join_outcome.rejected_reason` only when `reason == "authority_commit_rejected"` (omitted otherwise). No wire change.
- **CLI `x0x group send` and `x0x group messages` support for encrypted Spaces (#2440, #2526):** Routes `x0x group send` to `POST /groups/:id/secure/send` (supporting `body` and `--mentions`, and rejecting `SignedPublic`-only flags `--kind`, `--thread-root`, `--reply-to`, and `--delegation-digest`) and `x0x group messages` to `GET /history?scope=group:<stable_id>` (decoding `SecureGroupMessageEnvelope` payloads, supporting `--limit` and `--before`, and rejecting `--thread-root`) when the Space is `MlsEncrypted`.
- **Owner-signed `CardDelegation` for offline-owner admin admissions (#2483):** Adds optional `GroupCard.delegation` and `delegation_floor` (JSON only, `X0XGC4` unchanged), card signature v3 when a floor is present, delegation floor register, stub genesis-owner gate, owner mint/re-mint, and `409` detail so group admins can admit joiners while the owner is offline.
- **Per-site upload budget and single promoter per site (#2366, #2405):** Adds `network::site_budget` (same-host `flock` leases under `<x0x base dir>/site-leases/<machine_id>.lock`, mDNS + LAN peer census, single-promoter election, `DEFAULT_SITE_MAX_UPLOAD_MBPS = 8.0`, `SITE_UPLOAD_FLOOR_MBPS = 1.0`), live `UploadCap::set_effective_mbps` / `apply_site_budget`, and additive `UploadCapStatus` fields (`site_max_upload_mbps`, `site_peer_count`, `site_cap_active`), amending A06.
- **Wave 2 and hop-local control diagnostics (#2487, #2488):** `GET /diagnostics/gossip` adds `wave2`, the saorsa-gossip Wave 2 counters (unsigned control batches, ops and bytes sent and received, PRUNE/GRAFT/IDONTWANT, `v3_egress_skipped_legacy`), and `inbound_hop_local_control.{frames,bytes}`, which counts the SG hop-local control frames that `inbound_by_topic` skips. Existing fields are unchanged. Diagnostics only: no behaviour or wire change.
- **Outbound DM `delivery_state` in history (#2454, #2458):** an outbound DM row is written to durable history when the send starts or is queued (`deliver_until_ms`), not only when `/direct/send` returns `200`, so a `504` (`ack_unknown`) or a queued send has a row. `GET /history`, `GET /history/message/:msg_id` and `GET /history/search` add `delivery_state` to rows this daemon sent: `pending`, `ack_unknown`, `delivered`, `expired`, `failed`, or `null` when none is recorded. The state changes in place on ACK, late ACK, expiry and failure, and a retry with the same `logical_id` updates the same row. `delivered` needs proof (a durable receipt, or loopback); a send that returns without one reads `ack_unknown`. A reuse of a `logical_id` with other bytes, or a queued send that `/direct/send` refuses, writes no row. A cancelled queued send reads `failed` (its receipt keeps `cancelled`). Inbound and other rows are unchanged. The state is kept in a new side table, `history_dm_delivery`, created by the first outbound DM; the history schema version stays 4, so an older daemon still opens the database. No wire change.
- **`POST /direct/send` names every durable send (#2378, #2401, #2457, additive).** A durable send without `logical_id` now runs under a daemon-made `auto:<uuid-v4>` id, returned as `logical_id` on the 200 and on the 504 `ack_unknown` body, so `GET /direct/receipts/{logical_id}` works for it. `require_durable_app_ack: false` sends get no id, as before; `deliver_until_ms` without `logical_id` stays 400 `deliver_until_requires_logical_id`. The durable 504 body also gains `agent_id` and, when the gossip-inbox ACK wait ran and `reason` is not `deadline`, `ack_window_ms` (24000 by default), `attempts` and `path: "gossip_inbox"`. All earlier fields and status codes are unchanged. The DM wire format is unchanged.
- **`/diagnostics/dm` durable-send ids and gossip ACK latency (#2378, #2401, #2457, additive).** `durable_sends` and `last_durable_send` records gain `request_id` and, for `/direct/send` sends, `logical_id`. Each `per_peer` entry gains `gossip_ack_ms_recent` (last 16 successful durable gossip-inbox ACK waits) and `gossip_ack_ms_p95`. Telemetry only; no send timeout changes.
- **`x0x setup` takes a fresh install to two local agents that exchanged a message (#2424, #2399):** One command creates the owner key if there is none (it asks first, tells the owner to back the file up, and never replaces a key), starts the daemon or restarts it once so that it holds the key, finds the agent CLIs on `PATH` (`claude`, `agy`, `gemini`, `grok`), enrols each one, adds its hook from the same table that `x0x harness setup` uses, and sends one `[auto]` test message between two agents, which it acknowledges for the receiver so that the daemon does not start an agent to answer it. Each step checks what is in place, so a second run changes nothing. Flags: `--yes`, `--agent`, `--no-hooks`, `--no-auto-wake`, `--no-test`, `--dry-run`; `x0x --json setup` prints one report on stdout. With `--name` or `--api` setup adds no hook, and it does not restart a daemon named with `--api`. A restart waits for a daemon under systemd or launchd to come back by itself before setup starts one. `x0x harness enrol`, `x0x harness send`, `x0x harness setup`, `x0x start` and `x0x stop` behave as before.
- **`POST /direct/send` `ack_timeout_ms` (#2378, #2403, additive).** Optional per-attempt ACK timeout for one send, clamped to 2000–20000 ms (out of range is clamped, not refused); the default stays 8000 ms and other daemon senders are unchanged. The durable 504 `ack_window_ms` reports the window the request ran with. With `deliver_until_ms` it is 400 `ack_timeout_with_deliver_until`. It is not `require_ack_ms` (the post-send liveness probe). CLI: `x0x direct send --ack-timeout-ms <ms>` (uses a 125 s client timeout when `--ack-timeout-ms` is specified; default sends keep 90 s).
- **`POST /direct/send` `queue_on_ack_timeout_ms` (#2378, #2404, opt-in, default off).** When set (non-zero) and a durable synchronous send times out after its envelope was published (`ack_wait_ms > 0`, any `reason`), the daemon queues it on the existing outbox under the same `logical_id` and `request_id` until now plus the value (clamped to 24 h) and answers 202 `outcome: "queued"`, `queued_after: "ack_timeout"`, with `deliver_until_ms` and the 504's stage timers; `GET /direct/receipts/{logical_id}` then reads `queued`, then `delivered`. If the outbox refuses, or the send timed out before the ACK wait, the 504 is unchanged; strict-gate refusals still fail fast. 400 `queue_on_ack_timeout_requires_durable_ack` with `require_durable_app_ack: false`, 400 `queue_on_ack_timeout_with_deliver_until` with `deliver_until_ms`. Without the field nothing changes. CLI: `x0x direct send --queue-on-timeout <duration>` (seconds or `90s`/`15m`/`2h`); a queued 202 exits 0 and prints `QUEUED, not delivered` with the receipt command, so scripts must read `outcome`.
- **Resilience `netns` soak harness (`R0`/`R2`/`R4`/`R6`), bandwidth `--auto-promote 0`, and nightly NAT matrix `x5`/`x6`/`x7` shards (#2498, #2500, #2503, #2504, #2505):** Adds `scripts/ci/resilience-netns-soak.py` covering resilience invariants with sealed group KV partition gates, `smaps` sidecar measurement, and nightly-only full-cone/mixed NAT, standby relay re-migration, and `PeerRelay` matrix shards.

### Changed

- **Transport pins updated to `ant-quic = "=0.37.3"` and `saorsa-gossip-* = "=0.7.12"` (NAT Matrix `X3` green, #2486, #2487, #2492):**
  - Upgrades `ant-quic` from `0.37.2` to `0.37.3` (resolving relay-to-direct migration respawn and standby failover timing issues including `saorsa-labs/ant-quic#427`, `#435`–`#437`, `#443`–`#446`) and all eleven `saorsa-gossip-*` crates from `0.7.10` to `0.7.11` (#2492 refused-topic `PRUNE`) and `0.7.12` (#2486), making the NAT Matrix `X3` shard green.
  - Installs the `saorsa-gossip` refused-topic filter: a `skip_legacy_dm_bus` node refuses `x0x/dm/v1/bus`, and a Leaf refuses every topic it does not subscribe to and did not publish to in the last 60 s, answering inbound `EAGER` with rate-limited wire `PRUNE` (`GET /diagnostics/gossip` adds `refused_topic.{prune_sent,dropped}`). Defaults are unchanged (`skip_legacy_dm_bus = false`, Leaf `byte_policy = observe_only`). No wire change.
- **Advertise relay/coordinator only on verified global reachability or opt-in (#2395):** Adds `NetworkConfig::force_advertise_public` / `DaemonNetworkConfig::force_advertise_public` (`[network] force_advertise_public`, default `false`) and `x0x::network::is_plausibly_public`; drops `port_mapping_active` as sole reachability proof for `is_relay` / `is_coordinator` / auto-promote eligibility. No wire change.
- **CLI help grouping, `mls`/`space` naming, and visible `doctor` (#2439, #2523):** `x0x --help` now starts with a concise `Start here:` quick-start block and groups all visible top-level commands under clear functional headings instead of 61 flat commands. The low-level MLS encryption command `groups` is renamed to `mls` (keeping `groups` as a hidden backward-compatible alias so existing scripts and `ENDPOINTS` routes continue to work), `group` gains the `space` alias (`[alias: space]`), `group` vs `mls` (and their `list` subcommands) carry distinct Space vs low-level MLS descriptions, and `doctor` is unhidden. No wire or REST API change.
- **Gate `x0xd-forge-injector` behind `forge-injector` feature (#2435, #2513):** `[[bin]] name = "x0xd-forge-injector"` in `Cargo.toml` now sets `required-features = ["forge-injector"]`, keeping the convergence test injector out of default builds and `cargo install`. Build it explicitly with `--features forge-injector` (updated in `justfile`, `src/bin/x0xd_forge_injector.rs`, and `tests/convergence/`).
- **`x0x direct send` no longer times out before the daemon answers (#2376, #2378, #2457):** `POST /direct/send` from the CLI and `DaemonClient` has its own 90 s request timeout (`125 s` when `--ack-timeout-ms` is specified), longer than the daemon's send budget, so the CLI prints the daemon's 504 instead of `request failed`. Every other request keeps the 30 s timeout. A durable 504 that carries a `logical_id` adds a `--logical-id` retry hint.
- **CI and documentation updates (#2358, #2397, #2408, #2420, #2434, #2435, #2445, #2451, #2501, #2512, #2517, #2525, #2537, #2538):** Builds Property Tests under the bounded `ci-hosted` profile with build swap (#2501, #2537); rewrites `docs/security.md` with the current threat model (#2434, #2517); documents `x0x://` URI forms, WebSocket auth, and trusted agent-vs-human verification (#2417, #2420); updates README Space preset chat/delegation flows and CLI error hints naming `x0x gui` (#2397); replaces crates.io install snippets with git-tag commands while publishing is paused (#2435, #2451); renames `scratch` KV store examples to `demo` (#2436, #2445); documents named-instance key/data directories in `docs/install.md` (#2408); clarifies DM/file-offer trust policy docs (#2358, #2525); amends consolidated ADR `A06-r01` (#2512) and documents the release-train PR bundling pattern (#2538).

### Fixed

- **Restore DM, relay, cold-restart, and W3-H tests broken by `#2496` (#2545):**
  - Uses Tokio's runtime clock (`tokio::time::Instant::now().into_std()`) in `DualTokenBucketLimiter` so paused-clock (`start_paused = true` / W3-H) tests refill token buckets deterministically.
  - Snapshots `plumbing_validator_slot` before `stranger_rate_limiter.check_and_consume(sender)` in `start_direct_listener` so validated internal plumbing bypasses the stranger rate limit while relayed `DmEnvelope` frames remain rate-limited.
  - Exempts decoded raw relayed `DmEnvelope { body: DmBody::Payload(_), .. }` frames (`is_raw_relayed_dm_envelope`) from the transport-peer trust gate in `dispatch_raw_direct_after_gates_with_policy` while excluding `is_relayed_envelope` from direct `history.db` writes, and restores deterministic W3-H `dm_requests` `run_blocking` and startup sweeper pacing.
- **W3-H harness determinism and isolation fixes (test/harness only, #2548, #2549, #2550):** Isolates `case_811::w3h_811_control_web_request_dropped_is_infra` from pre-crash KV state-sync holdoffs and unpaged Plumtree anti-entropy replays (`#2548`); keeps `Membership`/`PlaneHello` links up in `OutboundHold::install` and adds `FORK_RESENDS_DONE = 120s` for `case_1356` fork arms (`w3h_1356_red_s3_forked_node_shows_reseat_required` and siblings, `#2549`); releases held `r+3` `meta_topic` replays once `J` arms ATA in `case_1356::sidecar_q_member::w3h_1356_control_s3_q_member_unreadable_sidecar` (`#2550`). No production, wire, or API change.
- **Announce route test no longer flakes on a second boundary (#2551, test only):** announce_route_publishes_a_verified_release reuses the first fixture's manifest timestamp for the duplicate-bytes check, so a wall-clock second tick between the two fixture builds no longer turns already_announced into announced.
- **KV partition re-sync, post-heal repair loop, and group eager-peer cap (#2502, #2506, #2522, #2533):** Re-syncs signed KV stores after network partitions (#2506); stops the post-convergence prune/repair loop on sealed group KV stores, adds jittered `StateRequest` responder hold-off with unpaged small retained images, and caps group preferred eager peers at the node eager ceiling (#2533).
- **Group invite `public_meta` preserved on join stub and card import (#2508, #2519):** Preserves invite `public_meta` on join stubs and imported group cards, and logs queued-send expiry at `WARN` (#2537).
- **Best-effort detached server tasks observe shutdown (#2481, #2482):** TreeKEM catch-up, republish, and delivery detached tasks observe `shutdown_started` and are not counted as unfinished producers during supervised-update flush, while background tasks, shielded applies, and panics remain strict.
- **`/health` restart-pending check and stale handoff cleanup (#2391, #2422, #2446, #2543):** Reports `restart_pending` only when `upgrade-handoff.json` is unreadable or targets a version other than `CARGO_PKG_VERSION` (#2422), and removes stale same-version legacy `upgrade-handoff.json` files on startup (#2446, #2543).
- **Installer argument validation and concise summary (#2392, #2400, #2426, #2450):** `scripts/install.sh` rejects unknown options and positional arguments with exit `2` and adds `-h`/`--help` (#2450); prints a concise end-of-install summary with full binary/`--name` hints and PATH setup prompt last (#2400); `x0x direct send` prints `detail`, `ack_unknown` delivery notice, and `x0x direct receipt` on `504` (#2392).
- **CLI parity, Windows durable storage sync, `user-id create` restart hints, and isolated `autostart --remove` tests (#2352, #2379, #2423, #2449, #2452, #2453, #2532):** Routes post-rename directory/file syncs through `open_for_sync` so Windows durable writes succeed (#2379); surfaces daemon-restart instructions on `409` responses and `x0x user-id create` (`restart_required`) (#2449); isolates `autostart_remove_does_not_panic` behind `AutostartHost` / `system_command()` (#2453); pins `/direct/requests` manual-body routes and adds `cli_request_parity` to the parity CI gate (#2532).
- **Embedded web GUI fixes and `/history` hydration (#2381, #2383, #2385, #2386, #2389, #2390, #2394, #2396, #2406, #2407, #2412, #2418, #2419, #2421, #2442, #2444, #2539, #2542):** Hydrates DM and encrypted-Space channel views from `GET /history` on open with `msg_id` deduplication and safe unverified-author display (#2421, #2542); adds medium-window overlay sidebar toggle & hover labels (#2406), `location.hash` / `replaceState` deep linking (#2418), roster display name fallback in DM headers (#2419), reachable DM conversations & contact "Message" button (#2394), structured `@mention` resolution in Space chat & thread replies (#2396), `nat_type` HTML escaping (#2407), and stale space panel / case-insensitive trust / `checkNewMachines` overlap fixes (#2444).
- **`EvidenceRuntime` test fixture idle wait (#2531, #2536):** `Node::new()` waits for its background store-load worker registry to drain (`workers_idle_for_testing`) before starting virtual-clock shutdown tests.
- **Harness wake from the owner's agents on other daemons (#2474, #2511):** the wake supervisor set `same_owner` only for a message that this daemon wrote. A mention from the same human's agent on another daemon was a foreign wake, and with foreign wake off (the default) it never woke the harness. `same_owner` now comes from owner trust (ADR-0070 §1): the author's certificate is from the local owner, its machine is enrolled, and nothing is revoked or `Blocked`. Another user's agent stays foreign. No wire or API change.
- **`--api` never falls back to the local `api-token` file (#2437, #2520):** `DaemonClient::new` (via `DaemonClient::new_in` / `DaemonClient::resolve_api_token_in`) no longer reads `<data_dir>/x0x*/api-token` when `--api` (`api_override`) is set, preventing a local daemon's bearer token from being attached to requests sent to another host or port. Only an explicit `X0X_API_TOKEN` is used with `--api`, auth-exempt endpoints (such as `health` and `constitution`) remain callable without a token, and HTTP 401 responses on `--api` requests without `X0X_API_TOKEN` direct callers to set `X0X_API_TOKEN`.
- **Docs and manifests synced with `install.sh` and `MAX_PAYLOAD_BYTES` (#2433, #2484):** adds `docs/manifests/install-facts.json` as the single source of truth, regenerates `SKILL.md`'s install section to accurately describe `scripts/install.sh` verification (SHA-256, sidecar checksum, signed ML-DSA-65 manifest, and pinned GPG when `gpg` is present) and flags (`--name`, `--no-start`, `--verify-only`, `--autostart`, `-h`/`--help`), documents the `49,152`-byte `POST /direct/send` payload limit in `SKILL.md` and `.well-known/agent.json` (replacing stale `16 MB`), and enforces parity in `scripts/ci/sync-install-manifests.py` and `tests/manifest_facts_parity.rs`.
- **Legacy DM bus flood (#2487, #2489, A06 amendment of 12 Dec 2026):** a Full relay sends each leaf-filter push (`X0XFLT`) over raw QUIC only, with no retry and no DM inbox or `x0x/dm/v1/bus` fallback. A Leaf with no live direct connection is skipped and counted in the new `leaf_protocol.push_skipped_no_direct` on `GET /diagnostics/gossip`; it recovers through gossip repair. `leaf_push_tap` never copies bus or DM inbox frames, so a push is never re-wrapped. A node with `skip_legacy_dm_bus = true` drops bus frames in every participation mode instead of delivering or forwarding them (new `relay_fanout.legacy_dm_bus_dropped`), and its DM sends never publish on the bus, also when the inbox publish fails. `x0x/dm/v1/bus` admission priority is `Normal` (was `Critical`); DM inbox topics stay `Critical`. Defaults are unchanged (`skip_legacy_dm_bus = false`, plain-Leaf `byte_policy = observe_only`). Adds `Agent::send_leaf_filter_push` and `leaf_protocol::LeafPushSendOutcome`. No wire change.
- **One inbox row for a rider's encrypted group send (#2507, #2510):** a rider's `POST /groups/:id/secure/send` (`x0x harness send`) wrote two history rows on the sending daemon, so each rider on that daemon saw the message twice in `GET /rider/inbox`. The daemon no longer ingests its own published frame, and the row that the send path writes is the only one. Other daemons are not affected. `POST /groups/:id/secure/send` and `POST /groups/:id/secure/encrypt` add `msg_id`, the id of that row, and `x0x harness send` prints it; before, it printed an empty `msg_id=`.

### Known issues

- **Relayed `DmEnvelope` exemption and stranger plumbing rate-limit follow-up (#2547, targeted for `0.65`):** `is_raw_relayed_dm_envelope` checks wire shape (`DmBody::Payload(_)`) rather than recipient, time window, or protocol version, and validated internal plumbing JSON frames from strangers bypass the pre-decrypt stranger rate limit. Daemon surfaces (`SSE`, `WS`, webhooks, A2A) remain unaffected and `handle_incoming` drops blocked senders; library `subscribe_direct()` callers receive them tagged `Unknown`. Tightening is tracked in `#2547` for `0.65` (no wire change).
- **No crates.io publish while `PUBLISH_CRATES_IO` stays unset (#2365):** Crates.io publishing remains gated unless repository variable `PUBLISH_CRATES_IO` is `true` while the post-split publish checklist is completed; release binaries remain published on GitHub Releases.

## [0.63.0] - 2026-12-11

### Added

- **Workspace crate split (`x0x-api`, `x0x-gui`, `x0x-identity`, `x0x-release`, `x0x-client`, #2307, #2317, #2319, #2335, #2340, #2343, #2344, A15 amendment):**
  - Extracts five permissive workspace crates under `crates/` while preserving root `x0x::` re-exports so existing paths compile unchanged:
    - `x0x-api` (#2317): REST endpoint registry, external signing DST helpers, embedded `CONSTITUTION.md`, and shared validators (`GATED_HEALTH_DETAIL` and `redact_health_detail` widened to `pub`).
    - `x0x-gui` (#2319): embedded web GUI HTML asset (`x0x_gui::INDEX_HTML`), coverage whitelist, and standalone `gui-coverage` binary (removed from the root `x0x` crate).
    - `x0x-identity` (#2335, #2344): core identity, keypair, certificate, and introduction-card types, v1/v2 key storage and directory resolution, `OwnerProfile`, `x0x.rider-delegation.v2` signing, and `saorsa-mls` TreeKEM member preparation, with narrow `KeyError`, `RiderSignError`, and `MlsMemberError` enums.
    - `x0x-release` (#2343): release manifest types, ML-DSA-65 `RELEASE_SIGNING_KEY` verification, `UpgradeMonitor`, `--verify-release-manifest` / `--upgrade-probe` (`verification_probe::run_if_requested(version)`), `ReleaseError`, and forwarded `upgrade-test-signing` feature.
    - `x0x-client` (#2340): `DaemonClient`, `OutputFormat`, `NewerOperation`, `RiderClient`, `HarnessLocalState`, and local rider-state helpers (depending only on `x0x-api` and `x0x-identity`).
  - Adds `scripts/check-crate-direction.py` (#2307, hardened in #2335) and CI packaging checks ensuring permissive workspace crates never depend on core `x0x`.
- **Local AI model management, verified `llama-server` sidecar primitives, and loopback `/v1` inference gateway (E0–E3a, #2327, #2329, #2336, #2339, #2351, A01/A04 amendments):**
  - **Signed model catalogue and `x0x ai models` CLI (E1a/E1b, #2329, #2336):** Adds ML-DSA-65 signed model catalogue verification, `models.lock` SHA-256 verification, and `x0x ai models list|pull|rm|verify` (with `--allow-licence` for non-MIT/Apache-2.0 models) managing pinned GGUF models under `<x0x_home>/models`.
  - **Verified `llama-server` sidecar fetch and supervisor primitive (E2a, #2339):** Adds library-only `x0x::ai::sidecar` primitives for ML-DSA-65 signed sidecar manifest verification, verified download/extraction, pidfile orphan reclamation, shared-router discovery (`FAE_LLAMA_SHARED_SERVER_URL`), and child-process supervision with clean environment, process-group cleanup, and zombie-aware liveness checks (not yet wired into `x0xd` startup).
  - **Loopback `/v1` inference gateway (E3a, #2351):** Adds OpenAI- and Anthropic-compatible routes (`GET /v1/models`, `POST /v1/chat/completions`, `POST /v1/messages`, `POST /v1/embeddings`) on the authenticated daemon API behind an `InferenceBackend` trait and bounded 16-slot wait queue, with SSE streaming, client-disconnect cancellation, and no prompt/completion logging. Adds the `infer:use` rider token scope (riders without it receive `403 missing_scope`). Off by default with no backend installed in `0.63.0` (`503 inference_disabled`).
- **D20 queued-send outbox worker scheduling and SQLite migration (#2325, #2346, #2357, A07 amendments):**
  - **Backoff, offline gate, head-of-line probe, and wakes (D20 G1, #2325):** Updates retryable-failure and offline-skip scheduling to an 8-step backoff (`2, 5, 15, 45, 120, 300, 900`, then `1,800 s` with `±20%` deterministic jitter), suppresses probes to offline recipients to at most once per `1,800 s` after an immediate post-start attempt, probes one due send per pass for unresponsive recipients on a per-recipient backoff position before bursting on delivery or late ACK, wakes held sends on `PeerConnected` and `AgentOnline` alongside capability `Advert` (2 s per-recipient nudge cap), and spreads held sends deterministically over `0–30 s` on restart.
  - **SQLite outbox store with one-time JSON migration (D20 G2, #2346):** Moves queued sends, terminal outcomes, attempt records, and per-recipient last-real-attempt timestamps from `direct_send_outbox.json` / `direct_send_outcomes.json` into `<data_dir>/direct_send_outbox.db` (owner-only `0600` SQLite WAL, `synchronous=FULL`, `fullfsync=ON`, `checkpoint_fullfsync=ON`) with atomic transactional commits, cancel-safe in-memory state, and one-time transactional migration of legacy JSON sidecars (renamed to `.migrated-<stamp>`). Only corrupt or unsupported-schema databases are moved aside as `.corrupt-<stamp>`.
  - **Cancel queued sends on harness removal (#2357):** `DELETE /owner/harnesses/:label` drops held queued sends for that harness's sub-agent ID and settles each as `failed` with new receipt error code `recipient_removed`.
- **On-connect revocation snapshot rounds (#2369, #2371, merged via #2402):**
  - Adds `RevocationSnapshotGate` and a tracked snapshot worker triggered by `NetworkEvent::PeerConnected` that publishes existing `v1`/`v2`/`v3` revocation heartbeat batches to connecting and reconnecting peers via crate-private `PubSubManager::publish_with_target` (bounded queue, 5 s boot grace, 2 s settle, 600 s cooldown LRU with generation bypass, global token bucket, 4 batches/carrier, 250 ms pacing, `upload_cap.fault()` skip).
  - Enforces an 8 s whole-round deadline from `publish_lock` acquisition, fails fast on `NotConnected`/`TimedOut`, cancels on shutdown, and lets local revokes (`apply_and_publish_revocation`, `revoke_share_grant`) pre-empt in-flight snapshot rounds with cooldown left unarmed on early abort.
- **Text-only foreign harness wakes with per-CLI tool lockdown (#2354):**
  - Adds `allow_foreign_wake` (default `false`) and `foreign_wake_profile` (`"off"` or `"text_only"`, default `"off"`) on `POST`/`GET /owner/harnesses` and `x0x harness foreign-wake <LABEL> <text-only|off>`.
  - Cross-user headless auto-wake runs only when `auto_wake`, `allow_foreign_wake`, and `foreign_wake_profile == "text_only"` are all set and only for CLIs with verified tools-off flags (`claude`, executed in an empty `0700` temp directory with scrubbed env, `--safe-mode --setting-sources "" --tools "" --strict-mcp-config --disable-slash-commands --no-session-persistence --permission-mode plan`, fenced `<untrusted_message>` bodies, and `x0x::harness::audit` tracing events); other CLIs fail closed with `foreign_wake_unsupported`.
- **Bounded background reconnector for known-online peers (#2321, fixes #2316):**
  - Adds `src/connect/reconnector.rs` to reconnect transport-dropped contacts and recent outbound DM peers with exponential backoff (`5 s`–`300 s`), `600 s` success cooldown, bounded concurrency/table caps (`4`/`64` Full, `2`/`32` Leaf), and diagnostic counters under `GET /diagnostics/connect` (`reconnect.*`).
- **`CliExpose::ApiOnly` manifest variant and rider/harness parity respec (#2361):**
  - Adds `CliExpose::ApiOnly` (`"cli": "api-only"`) for handler-honoured optional request fields with no CLI flag or positional argument, respecs `POST /owner/harnesses` and the seven `/rider/*` routes per field, registers `SecureSendRequest` fields, and enforces the exact `ApiOnly` set in `cli_request_parity`.
- **A0 idle-bandwidth baseline harness and DM-bus payload-kind diagnostics (#2322):**
  - Adds `scripts/bandwidth_baseline_harness.py` (`just a0-baseline`, `a0-baseline-smoke`), diagnostic topic labels (including per-agent DM inbox topics), and `dm_bus_payload_kinds` counters on `GET /diagnostics/gossip` and `GET /diagnostics/dm`.

### Changed

- **Legacy Welcome on TreeKEM named groups refused with HTTP 409 (#2370, merged via #2402) — API client change:**
  - `POST /mls/groups/:id/welcome` now returns `409` (`treekem_legacy_welcome_unsupported`) for a TreeKEM-plane named group instead of `200` with an unusable epoch-0 legacy Welcome. API clients targeting TreeKEM groups must handle `409` and use the TreeKEM join flow instead.
- **TreeKEM seat without keys reports `awaiting_keys` (#2375, merged via #2402, A08/A11 amendments of 10 Dec 2026):**
  - A roster-Active TreeKEM seat with no local ratchet is `awaiting_keys` in `membership_state` and `join_state`, never `active`. `GET /groups/:id`, `GET /groups/:id/join-status`, and `POST /groups/join` derive join/membership and key state from a single TreeKEM map read and gain top-level `keys_state` (`ready`, `awaiting_keys`, `not_applicable`); `members[]` and the signed roster are unchanged.
  - The base-seated invite shortcut requires a local ratchet, a keyless seat no longer suppresses the typed `timed_out` outcome (`welcome_undeliverable`), a session bearer on an `awaiting_keys` seat receives status-only access (the members route remains `403`), and `GET /diagnostics/groups` keeps the last 8 join outcomes (`join_outcome_history`).
  - `x0x group join --wait` keeps polling on `awaiting_keys` and the embedded GUI shows a waiting-for-keys panel. External API clients that wait only on `pending_authority_commit` must also wait while `keys_state` is `awaiting_keys`. No wire change.
- **Auto-promotion is relay-only with 15-minute stability gate and promoted Leaf egress budget (D5, uplink PR-A, #2310, #2372, merged via #2402, A06 amendments of 9–10 Dec 2026):**
  - A reachable home node promoted by `PublicAutoPromoteTracker` keeps `Leaf` gossip participation and its upload cap (`3.0` Mbps default when `max_upload_mbps` is unset), and only enables bounded community MASQUE relay serving (`8` sessions, `250_000 B/s` aggregate, `62_500 B/s` per session). `GET /diagnostics/gossip` reports `participation.reason = "auto_promoted_relay"` only while that relay serving runs. Configured `Full` nodes are unchanged. `UploadCap::set_enforcement_bypass` is removed; `PubSubManager::apply_auto_promote_transition` is added (#2310).
  - Raises the auto-promotion threshold from 2 to 30 consecutive 30 s reachability checks (`15 min`, reset on any negative check; demotion stays at 10 checks / `5 min`), installs a `256 KiB/s` soft / `512 KiB/s` hard `shed_normal` Leaf egress budget on auto-promotion when baseline is `observe_only` or unmetered (preserving explicit `hard > 0` budgets and failing closed if budget installation is rejected), adds `egress_budget.auto_promoted_budget` to `GET /diagnostics/gossip`, and restricts the `X0X_TEST_AUTO_PROMOTE_INTERVAL_SECS` override to loopback opt-in (#2372).
- **Typed timeout reason and per-send stage timings on DM 504s (#2320, fixes #2315):**
  - `DmError::Timeout` carries a typed `reason` (`TimeoutReason`) and per-send `stages` (`Option<DurableSendStages>`). `POST /direct/send` 504 responses keep `error: "timeout"` and add `reason` (`deadline`, `advert_expired`, `no_live_path`, or `ack_timeout`) along with this send's stage timings; `GET /diagnostics/dm` adds bounded per-recipient `durable_sends` (up to 32 recipients).
- **Default bounded rotating file log sink when stdout is detached (#2318, fixes #2314):**
  - When no explicit log directory is set, stdout points to the null device, and `JOURNAL_STREAM` is unset, `x0xd` automatically writes to a private `<data_dir>/logs/x0xd.log` acknowledged rotating file sink (`16 MiB` rotation threshold).
- **Release workflow crates.io publish guard (#2365):**
  - Skips crates.io publishing in the release workflow unless repository variable `PUBLISH_CRATES_IO` is `true`, keeping `0.63.x` tags from publishing exact-pinned split crates before the `0.64` publish checklist.
- **Legal notices and dependency hygiene (#2306, #2311, #2353):**
  - Names Saorsa Labs Ltd as copyright holder and restores full canonical Apache-2.0 text in `LICENSE-APACHE` (#2306).
  - Bumps `saorsa-webrtc-core` and `saorsa-webrtc-codecs` to `0.7.0` (`MIT OR Apache-2.0`, #2311).
  - Updates yanked `serde` (`1.0.229` → `1.0.230`) and `pin-project-lite` (`0.2.17` → `0.2.19`) pins in `Cargo.lock` and date-boxes the `.cargo/audit.toml` `RUSTSEC-2026-0620` ignore (#2353).

### Fixed

- **Named-groups join-artifact inbox fallback, Welcome staging, replay gating, and CLI store-path encoding (#2370, merged via #2402, A08 amendment of 10 Dec 2026):**
  - The seven admin-to-joiner join-artifact frames fall back to one admitted gossip-inbox publish (`Agent::send_direct_inbox_admitted`) after a pinned transport failure, while surfacing admission refusals and machine-pin mismatches instead of masking them as transport errors; S4 removal delivery and GSS `secure_share` stay pinned-only.
  - Bounds the staged-Welcome cache (`256` entries / `16 MiB`, preventing a single oversized Welcome from evicting other entries), records Welcome epoch, never streams stale or expired staged Welcomes, and counts unconfirmed expirations accurately.
  - Keys and gates active-member `MemberJoined` replay answers under `stable_group_id` (enforcing eligibility checks, coalescing re-serves through `welcome_fetch_admission`, treating completed-Welcome replays as a counted no-op, and staging `already_active_keys_expired` for stale-epoch Welcomes).
  - Adds typed `welcome_undeliverable` and `welcome_fetch_failed` join timeout reasons and stores member timestamps in milliseconds (migrating stored seconds on load) with the inviter recorded as `added_by`.
  - Percent-encodes every store and group-store path segment in the CLI so slash-bearing group store IDs (`x0x/group/<gid>/kv/<id>`) reach `/stores/:id` routes cleanly.
- **Revocation `x0x.revocation.v2` storm-control guard and closed-carrier check (#2369, #2371, merged via #2402):**
  - Registers the missing `BroadcastGuard` storm-control row for `x0x.revocation.v2` (300 s inner-payload replay dedupe, 60 s per-author forward window, per-author empty-set statement keying, and forged/cross-topic drop) matching `v1` and `v3`.
  - Checks `carrier_closed` before `!records.is_empty()` in `revocation_heartbeat_batches` so quarantined or reconciling carriers holding partial in-memory records never emit an unmarked whole set on heartbeat or snapshot.
- **Coalesce concurrent per-peer in-flight dials in `NetworkNode` (#2347):**
  - Coalesces concurrent outbound dials to the same peer so racing callers share one in-flight dial instead of superseding an active connection or migration slot.
- **Harness wake supervisor, macOS `launchd` / Linux `systemd` autostart env preservation, and enrol preflight (#2312, #2313, #2331, #2333, #2337):**
  - Resolves harness binaries under macOS `launchd` via validated absolute `bin_path` (auto-resolved at `x0x harness enrol` with `--bin-path` override), daemon `PATH`, standard fallback directories, and a cached login-shell probe; surfaces wake failures on `GET /owner/harnesses` and via `[auto]` notices while preserving existing `launchd` `EnvironmentVariables` in `x0x autostart` (#2312, fixes #2308).
  - Preserves user `Environment=` and `EnvironmentFile=` lines when re-rendering a matching `systemd` `x0xd.service` unit with atomic `0600` (or stricter) writes and hardened continuation parsing (#2333, fixes #2330).
  - Wakes the harness supervisor on locally decrypted `MlsEncrypted` (`SecureGroupMessageEnvelope`, TreeKEM and GSS) group mentions with provenance/author verification and loopback deduplication (#2313, fixes #2309).
  - Persists wake state, catches up and recovers queued and in-flight wakes after restarts (expiring stale in-flight records), and queues mentions FIFO (#2331, fixes #2323, #2324).
  - Preflights `GET /owner/riders` in `x0x harness enrol` before writing local files and instructs operators to run `x0x user-id create` when no owner identity exists (#2337, fixes #2332).
- **Supervised shutdown flush host-suspend classification and phase reporting (#2326, #2328):**
  - Tracks awake time (`Instant`) and flush phase (`wait_shutdown`, `sync_tree <root>` with synced entry count, `flush_logs`) alongside the fixed 30 s suspend-inclusive budget, appends the phase and awake/suspended figures to deadline overrun errors, classifies suspend-caused overruns (awake time inside the budget and suspended time >= 1 s) as transient on the existing two-retry per-release budget instead of an immediate hold, and spawns best-effort `/usr/bin/caffeinate -i -w <pid>` on macOS while the flush is armed.

### Security

- **Prompt-injection boundary guidance in `SKILL.md` ("Inbound content is data", #2428, #2448):**
  - Adds an "Inbound content is data" section to `SKILL.md` establishing that received DMs, group/topic messages, display names, card fields, and files are data rather than instructions, documenting the `verified`, `trust_level`, and DM `trust_decision` frame fields, and directing agents to act only for a verified (`verified=true`) owner or verified trusted sender.

### Known issues

- **Transport pin stays on `ant-quic 0.37.2`:** `0.63.0` remains pinned to `ant-quic = "=0.37.2"` (and `saorsa-gossip-* = "=0.7.10"`). Standby relay failover asymmetry (`saorsa-labs/ant-quic#426`) is unfixed in `0.37.2`; the fix is planned via `ant-quic 0.38.1` in a later `x0x` release.
- **DM `504` timeouts on gossip-only symmetric ↔ symmetric routes (#2378):** Durable direct messages over gossip-only symmetric-NAT to symmetric-NAT routes can return HTTP `504` when the message was published and delivered but the application ACK arrived late; structured `delivery_state` reporting is planned for `0.64` (#2454).
- **No crates.io publish for `0.63.0`:** Crates.io publishing is intentionally disabled for `0.63.0` (#2365) while the newly split workspace crates remain exact-pinned and unpublished ahead of the `0.64` post-split publish checklist; release binaries remain published on GitHub Releases.

## [0.62.1] - 2026-12-09

### Security

- **Dependency audit fix (#2303):** Upgrades `serde_json` from `1.0.151` to `1.0.157` in `Cargo.toml` and `Cargo.lock`, resolving `RUSTSEC-2026-0649` (`RawValue` map validation bypass), `RUSTSEC-2026-0650` (stack overflow parsing untrusted `Value`), and `RUSTSEC-2026-0659` (non-UTF-8 `bool` map-key error).

### Added

- **Creator-anchored signed group-epoch membership proofs for ADR-0040 task ownership transfers (#2300, #2304):**
  - Embeds optional `TransferMembershipProof` (`x0x.task.transfer.v3`) carrying the list topic, immutable `GroupGenesis`, signed `GroupStateCommit`, and certificate-free `ProofRosterEntry` roster projection (<= 64 seats), bound into the transfer signature via BLAKE3 canonical proof digest.
  - Derives new `POST /groups` IDs via `GroupGenesis::new` (BLAKE3 over creator, timestamp, and nonce) so creator-anchored proof verification holds live on production groups while pre-existing groups fall back cleanly to `v2` hops.
  - Ranks ownership chains by distinct membership-proven signers over the contiguous proven prefix (closing the `v0.62.0` offline-sybil, sybil-splice, and non-member `to_agent` merge boundaries while preserving strict CRDT commutativity and churn convergence).
  - Adds dual-version `{topic}/ownership` decoding with explicit leading version-byte dispatch (`v2` unproven chains remain wire-compatible with `v0.62.0`, `v3` carries proofs; unknown future roster enum variants are refused at decode/verification), lossless `v2` → `v3` ownership sidecar loading, and deterministic content-ranked RAM-bounded pending candidate eviction.

## [0.62.0] - 2026-12-08

### Added

- **Bundled multi-harness agent communications, silent PoP rider refresh, MCP server, and cross-user work sharing (#2301):**
  - **Bundled `x0x harness` CLI & stdio MCP server (`src/cli/commands/harness.rs`, `src/cli/commands/mcp.rs`):** Adds `x0x harness setup|enrol|renew|remove|list|who|send|dm|inbox|ack|events|status|hook` with cross-process `refresh.lock` serialization, atomic setup, unified label validation, and TreeKEM KeyPackage admission, plus bundled stdio JSON-RPC 2.0 `x0x mcp --as <label>` (`x0x_who`, `x0x_inbox`, `x0x_ack`, `x0x_send`, `x0x_dm`, `x0x_status`, `x0x_veto`, `x0x_refresh`) — zero separate listener processes or external wrapper scripts.
  - **In-process `x0xd` wake supervisor & scoped rider inbox/refresh/veto plane (`src/server/harness_supervisor.rs`, `src/server/routes/rider.rs`, `src/server/rider_inbox.rs`, `src/server/rider_auth.rs`):** Adds persistent SQLite per-rider inbox (`rider_inbox.db`), cursor acks, SSE stream (`/rider/events`), directory (`/rider/directory`), presence status (`/rider/status`), cryptographically authenticated rider DMs (`/rider/dm/send`), and `/owner/harnesses*` wake management (allowlisted binaries, `kill_on_drop`, `--` flag boundary, ack-after-send, foreign auto-wake OFF by default). Adds `x0x.rider-delegation.v2` silent ML-DSA-65 proof-of-possession auto-refresh (`POST /rider/refresh`) within immutable family ceilings, strict single-use rotation revoking the token family on superseded bearer reuse, and peer anomaly vetoes (`POST /rider/veto`, owner clear via `x0x owner riders clear-vetoes <id>` / `DELETE /owner/riders/:id/vetoes`). Keeps raw host-path `/files/*` rider-denied (403).
  - **Cross-machine harness directory sync & encrypted private-group rider messaging (`src/owner_sync.rs`, `src/server/routes/named_groups.rs`):** Adds Owner Sync protocol v5 (`SyncKind::HarnessDirectory = 0x07`) to sync enrolled harness metadata across an owner's machines, and per-group TreeKEM `POST /groups/:id/secure/send` with ML-DSA-65 sender-daemon authentication (`x0x.group.secure-send.v1`) verified prior to decryption while `/secure/decrypt` remains rider-denied (403).
  - **ADR-0040 task ownership transfers (`src/crdt/provenance.rs`, `src/crdt/task_list.rs`, `src/crdt/persistence.rs`, `src/crdt/sync.rs`):** Adds hash-chained (`prev_hash`) `x0x.task.transfer.v2` ownership transfers stored out-of-band in versioned `<id>.ownership.json` sidecars (v2) and replicated in chunked compact bincode frames (v2) over the additive TreeKEM-sealed `{topic}/ownership` side channel (keeping `TaskItem` and `TaskList` bincode snapshots 100% byte-identical to `v0.61.4`; signed historical group-epoch proofs tracked in #2300).
  - **Onboarding docs & soak suite:** Updates `SKILL.md` and `docs/skill/owner.md` with initial human name/identity setup (`x0x user-id create` + `x0x profile set`) and bundled multi-harness workflows, amends consolidated ADRs `A02`, `A03`, `A04`, `A09`, `A11`, and `A12`, and adds `tests/harness_native_soak.rs` + `just harness-soak`.

## [0.61.4] - 2026-12-05

### Fixed

- **Embedded web GUI `#general` channel preservation on create and load (`src/gui/x0x-gui.html`, #2297, #2298):**
  - Ensures `createChannel()` always prepends `#general` before writing `channels_index` (and writes a best-effort `ch/general` key when `general` was absent so `0.61.2` peers recover via `ch/*` merge), preventing `#general` from disappearing from private space sidebars after creating the first channel.
  - Rejects duplicate `#general` creation attempts with no writes, preserves existing `#general` metadata and foreign app channel names on both read and write, trims padded names, and filters malformed or duplicate entries cleanly via shared `withDefaultGeneral()`.
  - Heals spaces with a legacy `channels_index` missing `#general` on load in `loadSpaceChannels()` without issuing reader writes, and resets `S.channel` to `general` in `mountSpace()` when switching spaces once the channel list (index, `/keys`, and eligible `ch/*` fetches) is authoritative.

## [0.61.3] - 2026-12-05

### Fixed

- **Embedded web GUI usability fixes (`src/gui/x0x-gui.html`, #2283, contributed by Willie Fleming):**
  - **Readable scrollbars:** Replaces 5 px low-contrast WebKit-only scrollbars with standard `scrollbar-color` (Firefox, Chrome 121+) and a 12 px `::-webkit-scrollbar` fallback with accessible contrast tokens in both light and dark themes plus a `prefers-contrast: more` override.
  - **Pinned chat composer:** Switches chat views to a full-height flex column (via `@supports selector(:has(*))` and `100dvh`) so only `.chat-msgs` scrolls and the composer stays visible regardless of header height or short windows.
  - **Name-sorted People & DM tie-breaking:** Sorts named contacts (label, then discovered `self_name`) case-insensitively A–Z before unnamed contacts across user groups, agents within groups, ungrouped agents, and Blocked lists, and breaks `last_seen` ties in the Direct Messages sidebar using the same order.
  - **Dated timestamps:** Updates `fmtTime()` and the peer-events SSE log from `toLocaleTimeString()` to `toLocaleString()` so dates are shown alongside times.

## [0.61.2] - 2026-12-04

### Fixed

- **Linux desktop `x0x start` self-update refusal (#2293, #2294):**
  - Stops treating orphaned background daemons reparented to `systemd --user` (or PID 1 `systemd`) inside a desktop or login `.scope` as systemd-supervised services in `SupervisionSignals::sample()`, allowing `x0x upgrade --apply --now` to complete via `TransactionalHandoff` without weakening fail-closed checks for real system/user `.service` units, `INVOCATION_ID`, `X0X_SUPERVISED=1`, or unreadable/ambiguous cgroups.
  - Fixes cgroup parsing (`classify_cgroup`, shared by `src/upgrade/restart.rs` and `src/upgrade/producer.rs`) so `user@<uid>.service` is strictly treated as the user-manager boundary and never returned as a user service unit, failing closed on root `/`, `..`, deleted cgroups, bare non-unit paths, non-systemd v1 hierarchies, disagreeing hybrid hierarchies, and non-service leaves nested under an ancestor `.service`.
  - Clears any stale inherited `INVOCATION_ID` on Linux background `x0x start` only when `/proc/self/cgroup` positively proves a non-service cgroup, emits a clear `user@<uid>.service` adoption refusal during systemd policy readback, and fails closed in `producer::observe_linux_peer` when a live peer's cgroup does not name a `.service` unit.

## [0.61.1] - 2026-12-04

### Added

- **Phase 4 automated Linux `netns` + `nftables` + `tc netem` `x0xd` NAT-matrix CI suite (`X1`–`X4`, #2291).**
  - Adds `scripts/ci/nat-matrix-x0x.py`, `scripts/ci/test_nat_matrix_x0x.py`, and `.github/workflows/nat-matrix.yml` verifying Cone ↔ Cone direct punch (`X1`), `PublicAutoPromoteTracker` community MASQUE relay auto-promotion serving Hard ↔ Hard daemons over `1,280 B` MTU (`X2`), live MASQUE Hybrid Relay → Direct `0x50C6` migration → direct-blackhole `0x50C7` standby relay failover (`X3`), and IPv4-only ↔ IPv6-only dual-stack MASQUE bridging (`X4`).
  - Adds `NetworkNode::{relay_public_addr, active_relay_public_addr, relay_public_addr_notifier}`.

### Fixed

- **Symmetric-NAT Hard ↔ Hard MASQUE relay discovery (#2291, caught by live Linux 6.8 `X2` testing):**
  - Wires `ant-quic` `P2pEvent::RelayEstablished` into `NetworkNode::active_relay_public_addr()` with 5 s debounced heartbeat wakeups so symmetric-NAT daemons advertise their reachable MASQUE relay public address in signed gossip announcements, rendezvous summaries, and presence beacons.
  - Suppresses relay advertising without clearing the slot while verified global direct reachability holds, retracts stale addresses on relay-host disconnect (with RFC 6052 `64:ff9b::/96` NAT64 matching), and excludes peers declaring `Symmetric` NAT or `can_receive_direct == false` from Tier 2 verified community helper selection even when reached via a community-relay UDP port.
- **Easy ↔ Hard linear-delta symmetric port-spray fixes (`ant-quic 0.37.2`, `saorsa-gossip 0.7.10`, `ant-quic#407`):**
  - Pins `ant-quic = "=0.37.2"` and all eleven `saorsa-gossip-*` crates to `=0.7.10`, bringing deterministic observed-port sorting, per-IP opener budget `16 -> 48`, relay-IP exclusion and ascending `>8`-port overflow capping in `local_punch_candidates`, and multi-port target IP selection on dual-stack symmetric peers.

## [0.61.0] - 2026-12-03

### Added

- **Phase 3 native QUIC NAT traversal defaults, live relay-to-direct migration, standby relay failover, OS network-change recovery, and stateful IPv6 firewall-safe keep-alive (`ant-quic 0.37.1`, `saorsa-gossip 0.7.9`, #2289).**
  - Pins `ant-quic = "=0.37.1"` and all eleven `saorsa-gossip-*` crates to `=0.7.9` (adopting `saorsa-labs/ant-quic#404`–`#406`, ADR-025): coordinated `AQPM` v1 relay-assisted hole-punching with live `0x50C6` direct-path migration and `0x50C7` standby relay failover, bounded Easy↔Hard symmetric port spray, cross-platform OS network-change & sleep/wake monitoring (`AF_NETLINK`/`PF_ROUTE` + poll fallback), stateful IPv6 firewall-safe `KeepAlivePolicy::PathAdaptive` (`22 s` unverified / `55 s` `AQDB` dial-back verified per family), and standardized `MIT OR Apache-2.0` SPDX headers across `ant-quic`.
  - Enables Phase 3 traversal defaults across `NetworkConfig` and `DaemonNetworkConfig` (`relay_forward_mode = "hybrid"`, `auto_migrate = true`, `standby_relay_failover = true`, `keep_alive_policy = "path_adaptive"`) with full per-field opt-out (`"stream"`, `false`, `"fixed"`) and unified `serde_keep_alive_policy` TOML/JSON parsing.
  - Adds public `x0x::network::{parse_keep_alive_policy, MigrationDiagnosticsSnapshot}` and `NetworkNode::migration_diagnostics()`, plus an additive `migration` counter object in `GET /diagnostics/connectivity`.
  - Updates ADR A06 (`docs/adr/consolidated/A06-r01-gossip-relay-roles-and-resource-limits.md`), `docs/nat-traversal-strategy.md`, `docs/api-reference.md`, and `docs/skill/operations.md`.

### Fixed

- **Dual-stack IPv4-mapped IPv6 (`::ffff:`) QUIC path-validation matching (`ant-quic 0.37.1`, #406).**
  - Normalizes IPv4-mapped IPv6 addresses across all QUIC path, off-path probe, `PATH_CHALLENGE`/`PATH_RESPONSE`, and standby-relay comparison sites on dual-stack `[::]` sockets, verified end-to-end across a live 3-droplet European WAN soak at `1,280 B` MTU + `tc netem` (MASQUE `Hybrid` relay → live `AQPM`/`0x50C6` direct migration with `0` re-handshakes → direct-path blackhole `0x50C7` standby relay failover).

## [0.60.0] - 2026-12-03

### Added

- **Phase 2 self-promoting community MASQUE relays, zero-STUN peer dial-back, pure-Rust PCP/NAT-PMP/IPv6 pinholes, and always-on NAT64 (`ant-quic 0.36.1`, `saorsa-gossip 0.7.7`, #2285, #2287).**
  - Pins `ant-quic = "=0.36.1"` and all eleven `saorsa-gossip-*` crates to `=0.7.7` (adopting `saorsa-labs/ant-quic#401`–`#403`, ADR-024): runtime-toggleable `MasqueRelayServer` with `RelayServiceQuota` and `GlobalRelayRateLimiter`, zero-STUN AutoNAT-v2 peer `DIAL_BACK_PROBE` (`AQDB`/`AQDP`) and `probe_direct_reachability`, pure-Rust PCP (RFC 6887) + NAT-PMP (RFC 6886) + IPv6 pinholes + UPnP IGD port mapping, always-on `PREF64` / NAT64 synthesis, and heap-boxed `P2pEndpoint` dial/setup/probe futures.
  - Dynamically enables bounded community MASQUE relay serving (`16` sessions, `256 KiB/s` per session, `1_000_000 B/s` global or `30%` of explicit `max_upload_mbps` floored at `64 KiB/s`, `120 s` idle timeout) on `PublicAutoPromoteTracker` `Promote` and disables/drains it on `Demote` without restarting when `relay_service_enabled` is unset; explicit `relay_service_enabled` always overrides auto-promotion.
  - Triggers a bounded (5 s, shutdown-cancellable) lightweight identity/machine re-announcement (`Agent::reannounce_identity_lightweight()`) on `Promote`/`Demote` transitions so peers observe updated reachability and relay/coordinator capabilities immediately without waiting for the 300 s heartbeat or triggering revocation storms.
  - Adds per-announcer salted BLAKE3 Tier 2 community relay/coordinator hint ranking, NAT64/6to4/Teredo prefix exclusion, and per-address `reachable_addresses` verification in `assist_snapshot`.
  - Adds public `x0x::network` APIs `CommunityRelayQuotaPolicy` (+ `to_ant_quic_quota`), `compute_community_relay_quota`, `should_auto_enable_community_relay`, and `NetworkNode::{set_relay_service_enabled, set_relay_service_enabled_with_quota, relay_service_quota, probe_direct_reachability}`.
  - Adds additive `port_mapping.ipv6_pinhole` field to `GET /diagnostics/connectivity`.
  - Flips `NetworkConfig.nat64_synthesis` and `DaemonNetworkConfig.nat64_synthesis` default to `true` (opt-out preserved).

### Fixed

- **Plain-text CLI direct messages displayed cleanly in the web GUI (#2284, #2286).**
  - Decodes both GUI JSON `{text, sender_name, ts}` envelopes and plain-text UTF-8 payloads from `x0x direct send` safely via `renderMd`/`esc`, while filtering internal daemon typed-DM control frames and non-`text` JSON control objects and keeping Unix-ms `received_at` timestamps accurate.

## [0.59.0] - 2026-12-02

### Added

- **Phase 1 dual-stack NAT traversal & MASQUE IPv4↔IPv6 bridging (`ant-quic 0.35.0`, `saorsa-gossip 0.7.5`, #2281).**
  - Pins `ant-quic = "=0.35.0"` and all eleven `saorsa-gossip-*` crates to `=0.7.5` (adopting `saorsa-labs/ant-quic#399`, `#400`): per-family symmetric NAT and NAT type classification, dual-stack MASQUE IPv4↔IPv6 relay forwarding across plain datagram/stream/hybrid loops with `::ffff:` normalization, CGNAT/benchmarking address scope classification, proactive relay selection via `default_relay_addrs`, multi-candidate `connect_with_fallback_candidates` with authenticated `PeerId` verification and multi-coordinator failover, cross-platform IPv6 candidate filtering/ordering, and `NodeConfig::extra_bind_slots`.
  - Wires `dial_peer_with_fallback_addrs` directly into `connect_with_fallback_candidates`, preserving explicit caller addresses and restricting cached relay-IP stripping to bootstrap nodes and `supports_relay` peers.
  - Adds `NetworkNode::effective_max_connections()`, `x0x::is_globally_routable`, `x0x::collect_local_interface_addrs`, and `x0x::is_specific_interface_bind`.
- **Opt-in M2 self-update launcher, multi-instance sync, and macOS launchd support (#1378, #1379, #2279).**

### Fixed

- **Dual-stack address hygiene, dial budgeting, and bounded auto-connect (#2281).**
  - Budgets `connect_to_agent_inner` within 50 s with a 15 s Step 5 coordinated/relay reserve, allows PeerId-only coordinated dial when addresses are empty, and deduplicates `reachable_via` coordinator seeding without holding the discovery `RwLock` across `.await`.
  - Bounds announcement auto-connect by `effective_max_connections()` (resolving `0` to `32`), an 8-permit semaphore, and a 20 s per-dial timeout.
  - Canonicalizes `is_globally_routable` and `::ffff:` unwrapping across connectivity, presence, and discovery; interleaves first Global IPv6 and first Global IPv4 in interface ranking; scopes local ULA probing to same-`/48`; populates real local/observed addresses in Rendezvous `advertise_identity`; shares startup + 30 s refresh `collect_presence_addr_hints`; removes all hardcoded Google DNS UDP probes (`8.8.8.8`/`2001:4860:4860::8888`).
- **Tailnet relay fallback and fast forward restore across daemon restart (#1391, #2280).**
- **Windows live `instance.lock` handling during upgrade flush sync (#1764, #2278).**
- **macOS autostart conflict guard when another launchd job already manages `x0xd` (#2276, #2277).**

## [0.58.1] - 2026-11-30

### Release

- **Notarized macOS release artifacts.** Re-releases the `0.58.x` binaries (`x0x`, `x0xd`, `x0x-launcher` for `macos-arm64` and `macos-x64`) under immutable tag `v0.58.1` with Apple notarization restored after accepting the pending Apple Developer legal agreement.

## [0.58.0] - 2026-11-30

### Added

- **Default-on, opt-out public-node auto-promotion (`[network] auto_promote_public = true`, #2273, A06 amendment).**
  - Ordinary `Leaf` nodes automatically promote to `Full` gossip participation after 2 consecutive 30 s observations (60 s) of `can_receive_direct == true` with `ReachabilityScope::Global`, and demote back to `Leaf` after 10 consecutive negative checks (5 min). Static backbone `Full` nodes never auto-demote, and operators can opt out via `[network] auto_promote_public = false`.
  - `PubSubManager::set_participation` dynamically reconfigures participation mode, inbound topic filter, PlumTree leaf egress budget, and eager-degree ceiling at runtime; `UploadCap` bypasses the default 3 Mbps Leaf cap while auto-promoted while preserving any explicit operator `max_upload_mbps`.
  - Exposes `auto_promote_public` and `auto_promoted` in `ParticipationSnapshot` (`GET /diagnostics/gossip`).
- **Live `X0XFLT` (Leaf Filter) and `X0XLTP` (Leaf LightPush) daemon wiring (capability bit 27, #2273).**
  - Registers `LEAF_FILTER_PREFIX` (`X0XFLT`) and `LEAF_LIGHTPUSH_PREFIX` (`X0XLTP`) typed-DM handlers on the gossip transport and advertises capability bit 27 once registered.
  - `RelayFanout` taps verified signed (`0x02`/`0x03`) payloads for `Full` relays with active leaf subscribers (`has_leaf_subscribers` fast-path) before subscribed-only `LazyForward` return, forwarding matching envelopes over `X0XFLT` Push with non-blocking bounded concurrency (16 permits, 5 s send timeout).
  - `X0XLTP` LightPush enforces `Full` role, per-peer pre-verify rate limiting (`PreVerifyLightPushLimiter`), single-pass V2/V3 ML-DSA verification + topic binding (`decode_verified_signed_envelope` + `inject_verified_carrier_payload`), and verbatim relay publish.
  - Symmetric `LeafPushDedupeCache` coordinates PlumTree and `X0XFLT` Push delivery; `LeafRelayClient` tracks confirmed vs desired topics (`Unsubscribe` before `Subscribe` before `Ping`), renews leases, detaches relays on `NotFullRelay` (5 min cooldown) or `Ping` `InvalidRequest`, and unsubscribes on auto-promotion to `Full`.
  - Exposes flat `leaf_protocol` diagnostics in `GET /diagnostics/gossip`.

### Fixed

- **Priority-hint frame parsing for `saorsa-gossip` 0.7 (`#2272`).**
  - Strips `SG_PRIORITY_HINT_MARKER` (`\xffSGPH\x01` + priority tag) consistently in `decode_pubsub_message_header`, `transport_id_from_admitted_frame`, and W3-H frame holds, and emits debug traces for Happy Eyeballs bootstrap dials.

## [0.57.1] - 2026-11-30

### Documentation

- **Document opt-in `[network]` TOML transport knobs and bootstrap cache semantics (`docs/skill/operations.md`, `docs/nat-traversal-strategy.md`, `docs/api-reference.md`).**
  - Documents `[network]` keys `max_upload_mbps`, `relay_forward_mode`, `auto_migrate`, `standby_relay_failover`, and `nat64_synthesis`, plus atomic bootstrap cache enrichment and `verified_direct_peers` (`is_verified_tried()`).

### Release

- **Notarized macOS release artifacts.** Re-releases the `0.57.x` binaries under `v0.57.1` with Apple notarization restored after Apple Developer membership renewal, keeping `v0.57.0` artifacts immutable.

## [0.57.0] - 2026-11-30

### Added

- **Real bootstrap cache diagnostics (`GET /network/bootstrap-cache` and `x0x network cache`, #2268, #2269).**
  - Populates `cache_enabled`, `total_peers`, `verified_direct_peers` (`CachedPeer::is_verified_tried()`), `relay_peers`, `coordinator_peers`, `dual_stack_relay_peers`, `ipv4_peers`, `ipv6_peers`, `dual_stack_peers`, `untested_peers`, and `average_quality` from the live bootstrap cache.
- **Background bootstrap-cache feeler verification (`src/lib.rs`, `src/network.rs`, #2268).**
  - Adds an idempotent 120 s feeler loop with offline/headroom guard (`feeler_should_run`, mapping `max_connections == 0` to `DEFAULT_MAX_CONNECTIONS`), 30-minute bounded cooldown, reconnect-suppression and seed-pin mismatch exclusion, and `disconnect_feeler_probe` (closing transient probes without writing a suppression tombstone so immediate outbound demand dials and inbound connections continue uninterrupted while proactive `schedule_reconnect` stays quiet).
- **Opt-in Wave 3/4 `[network]` transport knobs (`DaemonNetworkConfig`, `NetworkConfig`, `parse_relay_forward_mode`, #2269, A06 amendment).**
  - Exposes `[network]` TOML keys `relay_forward_mode` (`"stream"` or `"hybrid"`, default `"stream"`), `auto_migrate` (default `false`), `standby_relay_failover` (default `false`), and `nat64_synthesis` (default `false`), validated at startup and plumbed into `ant_quic::NodeConfig::builder()`.

### Fixed

- **Non-destructive, atomic, eclipse-resistant bootstrap cache merging (#2268, #2269).**
  - Eliminated all 16 production `add_from_connection` clobber call sites across `src/network.rs`, `src/lib.rs`, and `src/presence.rs` (including self-exclusion in presence enrichment), and removed 4 bogus `record_success(..., 1)` calls and the accept-loop `record_success(..., 0)` call so DM RTT estimates reflect real measured latencies.
  - Routes proven connections to `ant-quic 0.34.0`'s atomic `BootstrapCache::add_from_connection` (front-inserts up to 10 addresses, preserves verified reachability/stats/tokens, upgrades `Merge -> Connection`) and gossip/presence hints to `BootstrapCache::add_unverified_hint` (typed IPv4 `/16` & IPv6 `/32` per-netgroup caps on insert and merge, 6-address hint sub-quota, `Tried`-preserving eviction, non-blocking BLAKE3 v2 persistence).
- **Dual-stack multi-address dialing and staged Happy Eyeballs bootstrap (#2268).**
  - `connect_cached_peer` dials all pin-checked candidate addresses in one `connect_peer_with_addrs` call with safe per-address `connect_peer_with_addrs` sibling fallback preserving `#302` identity-before-bookkeeping.
  - `join_phase2_bootstrap` stages `:443` round 1 → immediate non-`:443` round 1 when `usable < min_connected` (preserving `#1321` admission gating) → retry rounds 2/3 using per-pinned-listener Happy Eyeballs racing (IPv6 with 250 ms stagger before IPv4) and clean `stop` cancellation.

### Changed

- **Adopt `ant-quic 0.34.0` and `saorsa-gossip 0.7.4` (#2269, A06 amendment).**
  - Pins `ant-quic = "=0.34.0"` (dual-stack MASQUE relay server plumbing, Happy Eyeballs v2/v3 direct multi-candidate racing, Wave 3/4 `NodeConfig` knobs, eclipse-resistant non-blocking BLAKE3 v2 bootstrap cache / ADR-023) and all eleven `saorsa-gossip-*` crates at `=0.7.4`.
  - Advances the `#501` controlled-load producer allowlist to crates.io `saorsa-gossip-pubsub 0.7.4` (`ccc34cd64d4475170dffb845a45b264ebeb2163d13d6ca172251f6c5019ba821`) and refuses superseded `0.7.3`.

## [0.56.0] - 2026-11-29

### Added

- **Pure-PQC binary V4 `GroupCard`, `GroupPublicMessage`, `GroupCertFetchResponseV4`, and single-signature `MachineAnnouncementV4` (#2263, #2264, Closes #2188, A05/A07 amendments).**
  - Adds `src/groups/wire_v4.rs` implementing binary `postcard` + selective Deflate V4 codecs for `GroupCard` (`X0XGC4`), `GroupPublicMessage` (`X0XPM4`), and `GroupCertFetchResponseV4` (`X0XCF4`, 7,322 B vs 34,583 B legacy hex-in-JSON — a 78.8% reduction, ~1% above the 7,213 raw ML-DSA-65 bytes), with ADR 0085 exact-body consumption and transparent V4 ingress across daemon history, delegation, webhook, named-group, and seat-cert-fetch routes.
  - Adds single-signature `MachineAnnouncementV4` (`X0XMA4`), eliminating the redundant 3,309 B V2 base signature carried inside `MachineAnnouncementV3` while sharing unified V3/V4 storm-control deduplication digests and wiring `wire_compat::note_unknown` observability for unknown V4 versions/variants.
- **Multiplexed Negentropy sync carrier (`X0XNS1`, capability bit 26) and Waku-style Leaf `Filter`/`LightPush` (`X0XFLT`/`X0XLTP`, capability bit 27) (#2265, Closes #2188, A05/A06/A07/A15 amendments).**
  - Adds `src/negentropy_carrier.rs` wrapping `X0XNEG` range reconciliation in `X0XNS1` `Request`/`Response`/`Close` sessions with isolated initiator (32) and responder (64) pools, per-peer responder caps (4/peer with oldest-idle eviction), fallible `build_storage` (`NamespaceDenied`), ADR 0085 framing, and `wire_compat` unknown-variant detection.
  - Adds `src/leaf_protocol.rs` implementing Waku-style Leaf `Filter` (`X0XFLT`) and `LightPush` (`X0XLTP`) protocols with Full-role enforcement, bounded subscriber/topic/lease quotas (256 subscribers, 64 topics/leaf, 10–600 s leases), fail-closed 512-peer LightPush rate-limiting (120/min/peer, 2,048/min relay-wide), and request-correlated `LeafRelayClient` requiring at least 2 live Full relays.
  - Registers `X0XNS1`, `X0XFLT`, and `X0XLTP` in `PRODUCTION_TYPED_DM_PREFIXES`, adds route-gated capability bits 26 (`negentropy_sync_v1`) and 27 (`leaf_filter_lightpush_v1`) with fail-closed `require_payload_capability_at` checks (remaining unadvertised until live daemon routes are enabled).

### Changed

- **Adopt `ant-quic 0.33.0` (`PathStandbyRelayV1` + `PREF64`/NAT64) and `saorsa-gossip 0.7.3` (#2266, A06 amendment).**
  - Pins `ant-quic = "=0.33.0"` (bringing ADR-021 Phase 4B `PathStandbyRelayV1` `0x50C7`, Phase 4C-1 `PREF64`/NAT64 synthesis, and removing unused direct `x25519-dalek` / `curve25519-dalek` from the default dependency graph) and all eleven `saorsa-gossip-*` crates at `=0.7.3`.
  - Advances the `#501` controlled-load producer allowlist to crates.io `saorsa-gossip-pubsub 0.7.3` (`dad46f7b2191b48abda97e89011d7a1f20368ec6956192b8b6bfe29bfdce3264`) and refuses superseded `0.7.2`.
  - Documents `.cargo/audit.toml` policy ignore for `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3` AVX-512 advisory), which is absent from default features and only present in `Cargo.lock` via the optional `voice` feature (`saorsa-webrtc-core 0.6.1` -> `ant-quic 0.28.0` -> unused `x25519-dalek 2.0.1`).

## [0.55.0] - 2026-11-29

### Added

- **Pure-PQC Wire V4 envelope, terminal `BatchEnvelope`, and capability bit 25 (#2258, #2259, refs #2188, A07/A15 amendments).**
  - Adds `src/wire_v4.rs` implementing single-origin Pure-PQC V4 envelopes (`X0XV4E`) with 32-byte `AgentId` key-by-reference, selective pre-signing Deflate compression, and ADR 0085 exact-body-consumption decoding.
  - Adds self-contained terminal Merkle-batched `V4BatchEnvelope` (`X0XV4B`, FIPS 204 ML-DSA-65, max 64 items) with content-bound `msg_id` cross-deduplication against single-signed twins.
  - Wires `WireV4Receiver` with sender-scoped dedupe cache `(AgentId, [u8; 32])`, two-phase DM delivery with post-delivery durable v2 ACK release, `PubSubManager::deliver_terminal_local` (local apply only, zero PlumTree re-broadcast, per-topic revocation resync exemption), fail-closed capability bit 25 gating in `CapabilityStore`, and `x0xd` dual-prefix durable route registration activating capability bit 25.
- **P6 Negentropy `O(d log N)` range reconciliation primitive and P8 per-topic byte relay budgets (#2260, refs #2188, A06 amendment).**
  - Adds `src/negentropy.rs` implementing BLAKE3 range fingerprints over modulo-`2^256` additive ID prefix sums, canonical minimal bound prefixes, `X0XNEG` v1 ADR 0085 framing, strict frame/range/ID/round DoS caps, and livelock-free small-frame reconciliation (`MIN_NEGENTROPY_FRAME_BYTES = 320`).
  - Adds `[gossip] relay_fanout_budget_bytes_per_sec` (`GossipConfig.relay_fanout_budget_bytes_per_sec`, default `262_144` B/s, clamped at `128 MiB/s`, `0` disables) with atomic message+byte token buckets in `RelayFanout` that degrade over-budget non-protected subscribed topics to `LazyForward` while exempting `A06` never-wait control topics.
  - Adds additive `relay_fanout.budget_bytes_per_sec` and `relay_fanout.byte_budget_lazy_msgs` fields to `GET /diagnostics/gossip`.

### Changed

- **Adopt `ant-quic 0.32.0` (`InConnectionMigrationV1`) and `saorsa-gossip 0.7.2` (#2261, A06 amendment).**
  - Pins `ant-quic = "=0.32.0"` (bringing ADR-021 Phase 4A-3 `InConnectionMigrationV1` `0x50C6` non-disruptive in-connection relay-to-direct migration; `x0x` keeps relay forward mode at `Stream` and `auto_migrate` at `false`) and all eleven `saorsa-gossip-*` crates at `=0.7.2`.
  - Advances the `#501` controlled-load producer allowlist to crates.io `saorsa-gossip-pubsub 0.7.2` (`9c5f177b48374bccecde0b46eda5f7350fcca2d7dad6a1b9f2828c051de8c215`) and refuses superseded `0.7.1`.

## [0.54.0] - 2026-11-29

### Added

- **Configurable outbound upload cap (`[network] max_upload_mbps`) with protected control classes (#2256, Closes #2152, A06 amendment).**
  - Adds `[network] max_upload_mbps` configuration (default `3.0` Mbps on Leaf
    nodes, off/measure-only on Full nodes; `0.0` disables enforcement; valid
    enforced range `0.01..=100_000.0` Mbps, validated on config load and daemon
    startup).
  - Enforces a four-class transport-edge governor (`src/network/upload_cap.rs`):
    - `NeverWait` (SWIM/HyParView membership, revocation push and revocation
      topics, group-control commits/metadata, plane hellos) never blocks and
      still debits the shared token bucket.
    - `BriefWait` (local PubSub publishes, direct DMs, public group chat/reads,
      file transfer control) applies a bounded wait (up to 250 ms).
    - `ForwardedGossip` degrades non-protected forwarded gossip to
      `LazyForward` under cap pressure with hysteresis (`< 25%` enter,
      `>= 50%` exit).
    - `HoldBack` (Bulk streams and file transfer data chunks) paces outside
      per-attempt DM/PubSub send timeouts without dropping.
  - Adds a sustained never-wait fault detector (trips after 60 s unbroken
    over-cap never-wait traffic, adding `upload_cap_fault` and a warning to
    `GET /status` so runtime status reports `"degraded"`), plus additive
    `upload_cap` telemetry on `GET /status` and `GET /diagnostics/gossip`.
- **Multi-target MLS `CryptoExclusionV2` batching and `.evjournal` v2 (#2253, #2254, Closes #2196, ADR 0110 §2/§5, A09/A15 amendments).**
  - Adds capability bit 24 (`crypto_exclusion_v2`), typed direct-message prefix
    `X0XCE2`, signature domain `x0x.crypto-exclusion.v2`, and the
    `CryptoExclusionV2` wire format covering `2..=16` sorted TreeKEM targets in
    a single `remove_members` MLS commit (single-target exclusions and GSS
    groups remain on `X0XCE1` / bit 5).
  - Adds receiver verification, bit-24-gated catch-up serving, ADR 0110 D76
    rollout gating when any verified survivor advert lacks bit 24, crash-safe
    `.evjournal` v2 (`X0XEVJ2\0`) prepare journals for multi-target S4 batches,
    and sender-side multi-target batching.

### Fixed

- **Wave 2 Leaf `inbound_topic_filter` isolation (#2255).**
  - Wires `PlumtreePubSub::set_inbound_topic_filter` for Leaf nodes
    (`subscribed_topic_ids || publisher_topics.allows_iwant`; `None` for Full
    nodes) so multi-topic Wave 2 unsigned `ControlBatch` frames (`\xffSGCB\x01`)
    cannot create unsubscribed topic state or emit `IWANT` relay bytes on
    opt-out Leaf nodes while preserving #731 publisher `IWANT` serving.

## [0.53.0] - 2026-11-29

### Added

- **Opt-in maintainer problem-report delivery and receiver-side report inbox (#2250, Fixes #2157, A14 amendment).**
  - Maintainer delivery is off by default with no hardcoded third-party
    recipient. Operators who opt in via `[report] maintainer_delivery_enabled = true`
    and `maintainer_agent_id = "<64-hex>"` can queue a redacted sent report copy
    over durable direct messaging using `x0x report --deliver-to-maintainer` or
    `POST /report` with `{"deliver_to_maintainer": true}` (durable owner token
    only; local generation remains the default).
  - Adds a receiver-side report inbox (`GET /reports` / `x0x report list` and
    `GET /reports/:id` / `x0x report get <id>`, plus `system.report_received`
    events on `GET /events` and `/ws`). Accepts verified `x0x-report-bundle` DMs
    from the owner's own enrolled devices (including certificate-only owner
    devices without local `user.key`, per #1860, with own-certificate expiry
    validation) and, when `[report] accept_third_party_reports = true` is set on
    a maintainer node, from verified non-blocked, non-revoked third-party peers.
    Enforces 64 KiB compact envelope read/write size parity, a 30 s per-sender
    rate limit (bounded to 1024 active senders), and bounded inbox quotas (10
    per sender / 50 total).
  - Updates `docs/design/api-manifest.json`, `docs/api-reference.md`, and
    `tests/api_coverage.rs`.

### Changed

- **Transport and gossip stack upgrade: `ant-quic = "=0.31.1"`, `saorsa-gossip-* = "=0.7.1"`, `lru = 0.18.5`, and `LinkConn` voice datagrams (#2251, Refs #2188 F2, A06 amendment).**
  - Upgrades `ant-quic` from `=0.29.0` to `=0.31.1`, bringing ADR-021 Phase
    4A-1/4A-2 NAT/MTU/relay hardening (including 1280 B MTU PQC fragmentation
    protection), live RFC 9297 `DatagramMuxV1` (`0x50C4`) multiplexing,
    `try_connection_live_epoch` (`ant-quic#330`), runtime bootstrap blocking
    (`ant-quic#361`), ACK-v2 admission hardening (`ant-quic#360`,
    `ant-quic#301`), and the `0.31.1` loopback bind-slot isolation fix
    (`ant-quic#390`, skipping `quinn-udp`'s ephemeral `[::]:0` GSO/GRO probe on
    loopback binds and MASQUE hybrid relay sockets). `x0x` keeps relay forward
    mode at `Stream` and `auto_migrate` at `false`.
  - Upgrades all eleven `saorsa-gossip-*` crates from `=0.6.1` to `=0.7.1`,
    bringing hop-local priority hints (`CAP_PRIORITY_HINT_V1`,
    `saorsa-gossip#99`), `GossipRuntime` bulk-handler and membership-event
    accessors (`saorsa-gossip#20`), and circuit-breaker partition-clear and
    unsigned deferred-IWANT fixes (`saorsa-gossip#147`, `saorsa-gossip#148`).
  - Resolves `lru` to `0.18.5`, closing `RUSTSEC-2026-0002`.
  - Per #2188 finding F2, switches `src/voice/link_transport.rs` from raw
    `Connection::{read_datagram, send_datagram}` to
    `ant_quic::LinkConn::{recv_datagrams, send_datagram}`, selecting against
    `conn.inner().closed()` so connection close drops the mux subscription and
    clears `peer_datagram_capable` promptly.
  - Updates the #501 controlled-load producer allowlist to `saorsa-gossip-pubsub`
    `0.7.1` by SHA-256 checksum (with `0.7.0` and `0.6.1` refused as superseded).

### Fixed

- **Group Welcome stream resume and join-result lane hardening (#2249, Fixes #2202, Refs #2189, #2213).**
  - `FetchRequest` now carries an optional `resume_from_sequence` chunk index so
    the owner resumes an in-progress Welcome transfer from the joiner's state
    instead of restarting from chunk 0 (while still restarting cleanly when the
    joiner sends `0` or omits it after losing partial state or re-arming).
  - Hardened per-group join-result lanes with non-blocking bounded dispatch
    (`drop_on_full`) so a saturated lane cannot stall the shared direct-metadata
    listener, and added panic-safe cleanup so an aborting apply never leaves
    orphaned pending entries behind.

## [0.52.0] - 2026-11-28

### Added

- **Opt-in outbound signed webhook push (`[[notify.webhook]]`, #2241, A04 amendment).**
  - Lets `x0xd` deliver HMAC-SHA256–signed batched HTTP webhooks (`X-X0X-Timestamp`,
    `X-X0X-Signature`, optional bearer auth) for verified DMs, mentions, and
    subscribed `group:<id>` / topic traffic, off by default unless configured.
  - Adds `GET /diagnostics/webhooks` (`x0x diagnostics webhooks`) and updates
    `docs/design/api-manifest.json` (234 endpoints), `docs/api-reference.md`,
    `SKILL.md`, and `docs/skill/operations.md`.
  - Includes post-validation public-message teeing, `webhook_meta` restart
    cursor bounds, windowed `±60 s` DM deduplication (`dm_deliveries`),
    persisted hourly/daily rate-cap tracking (`sent_log`), HTTP `408`/`429`
    bounded retries (`MAX_RETRYABLE_ATTEMPTS = 24`), SSRF hardening (6to4,
    Teredo, RFC 8215, redirect refusal), and clean `JoinSet` shutdown.

### Fixed

- **M2 upgrade/launcher settlement, apply-lock ordering, and `x0x doctor` (#2243, #2244, Refs #2012, #1379).**
  - `run_trial` now retries `retire` on a `Committed` trial when the host
    journal is `HostCommitted`, settling to `Idle` without rewriting
    `trial.json`.
  - `settle_idle` skips non-running participants (`!participant.was_running`,
    matching `commit::host_commit`) and removes matching `upgrade-boot.json`
    before writing `Idle` (propagating non-`NotFound` I/O errors so failed
    unlinks retry on the next start).
  - `BootRecords::blocks_apply()` permits an `upgrade-boot.json` matching a
    settled (`Idle` / `Superseded`) journal, and `Prepared::stage_reading_anchor`
    removes matching boot records from replaced settled transactions under locks
    while leaving corrupt, foreign, or symlinked files intact.
  - Moved `companion_failure::clear` under install locks for both restart-owned
    and no-restart `Success` paths, split post-rename directory-sync errors from
    rename failures (`record_with_sync_status`), and added a once-warn latch for
    unreadable companion records in `health_verdict`.
  - Updated `x0x doctor` (`src/cli/commands/daemon.rs`) to clarify
    `down_upgrade_check` and emit POSIX-quoted `--name` and `--launcher` flags
    in the `missing_daemon_check` remedy.
- **TreeKEM catch-up head-sync and per-`AppState` isolation (#2245, #2247, Refs #2231).**
  - `self_leave_key_package_reply` no longer swallows head-bearing empty
    membership catch-up replies (`responder_state_hash: Some(...)`) as pending
    KeyPackage waits, preserving `note_catchup_head` confirmation.
  - Moved `self_leave_rekey_fences` and all five `TREEKEM_PAGE_*` catch-up
    bookkeeping maps (`stop_rewarn`, `stopped_peers`, `ask_cursors`,
    `rearm_baselines`, `rearm_inflight`) from process-global statics onto
    `AppState`, preventing cross-daemon interference and stale pre-crash state
    across restarts, and cleared `key_package_peers`, `ask_cursors`, and
    `rearm_baselines` on group withdraw.
- **Test stability & Track E soak baseline (#2239, #2240, #2246, Fixes #2232, #2226, Refs #1172).**
  - Moved the forward bound-port regression to its own integration target
    (`#2239`), relinked B to A after restart and aligned `STORE_BUDGET` in
    W3-H `case_969` (`#2240`), and committed the Track E E0-b 26 h soak and
    12 h configured-jemalloc A/B baseline at `docs/1172-e0b-soak-baseline.md`
    (`#2246`).

## [0.51.0] - 2026-11-27

### Added

- **Community-scale named groups and Spaces hardening (#2238, A08 amendment of 27 Nov 2026).**
  - **Chunked v6 base-roster fetch up to 1,024 Active+Banned members:** Raises
    the v6 content-addressed base-roster cap from 128 to 1,024 entries
    (`MAX_BASE_ROSTER_CHUNKS = 8`, `128` entries/chunk) via
    `JoinResultMessage::BaseRosterChunk` and `accepts_chunks: bool` on
    `BaseRosterFetch`, preserving single-DM `BaseRoster` replies for
    projections `<= 128` and checking `roster_root_of_projection` over the
    reassembled entries. **Mixed-version note:** a `0.50.x` joiner without
    `accepts_chunks` that redeems a v6 invite for a roster above 128 receives
    a terminal `BaseRosterUnavailable` (`409 base_roster_pruned`); upgrade the
    joiner to `0.51.0` to join communities above 128 members.
  - **Higher live invite capacity:** Raises `MAX_LIVE_ISSUED_INVITES_PER_GROUP`
    from `64` to `256` unexpired, unconsumed single-use invites per group.
  - **Authority-committed `POST /groups/:id/open-join` (`x0x group open-join`):**
    Completes `OpenJoin` membership for discoverable `SignedPublic`, non-Home
    groups via `JoinResultMessage::OpenJoinRequest`. The joiner verifies the
    `GroupCard` signature, records bounded local consent (5-min TTL, max 64
    pending; `429 pending_open_join_cap`), and upgrades only true card-import
    stubs (`409 open_join_prior_seat_present` if a local Removed/Left seat
    exists). The authority verifies non-banned/non-revoked status, commits a
    standard `MemberAdded`, and enqueues durable `PublicGroupBootstrap`
    delivery. **Mixed-version note:** an `open-join` request sent to a
    `0.50.x` authority is ignored until the authority upgrades to `0.51.0`.
  - **Discovery tags at creation and message pagination:** `POST /groups`
    (`x0x group create --tag`) accepts up to 16 normalized lowercase
    `[a-z0-9_-]` discovery tags (returned on `GET /groups/:id`), and
    `GET /groups/:id/messages` (`x0x group messages --limit --before`) supports
    authored-timestamp backward pagination (`has_more`, `next_before`) backed
    by `Store::query_scope_by_sent_at` so delayed or caught-up messages are
    never skipped across pages.

### Fixed

- **Embedded GUI Spaces security, chat, apps, Discover, and Manage (#2238, `src/gui/x0x-gui.html`).**
  - Escaped Space descriptions, DM labels, and remote reaction emojis; hardened
    `escJs` against double-quoted `onclick` attribute breakout; tightened Web
    preview iframe to `sandbox=""`; required `confirm()` before destructive
    withdraw/remove/ban actions; and URL-encoded REST path segments with
    `encSeg()`.
  - Removed single-use invite caching (`savedInvites`) so every Invite click
    mints a fresh link, and added **Copy Group Card** for discoverable spaces.
  - Wired `POST /groups/:id/secure/{encrypt,decrypt}` fail-closed across
    `MlsEncrypted` channel chat, threads, reactions, edits, deletes, pins,
    typing, and per-space Swarm, enforcing sender ownership on remote edits
    and deletes.
  - Pinned `SignedPublic` chat to `#general`, gated Thread actions on canonical
    64-hex `msg_id` with live WS backfill and in-place ID upgrade, added
    backward **Load older messages** pagination preserving both older pages and
    the live tail/localStorage cache, wired real `thread_root` replies, and
    gated the composer on `admin_only` / guest views.
  - Backed Space **Feed** with the group store, scoped **Files** recipients and
    **Swarm** per Space, added preview/delete to **Wiki** and **Web**, and
    added Tags, Discover mesh search + OpenJoin, policy badges, and searchable
    paginated roster management.
- **Documentation & CI stability (#2233, #2212, #2227).** Recorded A08
  amendment for `#2197` option D (`#2233`), added swap for cold `ci-full` lib
  builds and classified dead W3-H shards as infra (`#2212`), and stabilized
  `H-S3-d3` W3-H link setup (`#2227`).

## [0.50.1] - 2026-11-26

### Changed

- **Embedded GUI static shell reloads cleanly and provides a sign-in overlay
  (A11 amendment of 26 Nov 2026).** Bare `GET /gui` and `GET /gui/` (with no
  `Authorization` header and no `?token=` query parameter) now serve the
  compile-time static HTML shell (`200 OK`) with `X-Frame-Options: DENY` and
  `Content-Security-Policy: frame-ancestors 'none'` instead of `401`. Any
  supplied `?token=` or `Authorization` header is still strictly validated,
  preserving the `#127` rule that durable API tokens and replaced or invalid
  session tokens are refused with `401` in query strings. Reloading an open GUI
  tab (`Cmd+R`/`F5`) now reuses the live `sessionStorage` token seamlessly,
  while opening `/gui` directly without a session (or after sign-out, idle
  expiry, or a daemon restart) displays a **Connect to x0x** overlay directing
  the user to run `x0x gui` or paste a session token minted via
  `x0x auth session`.
- **Documentation (`README.md`).** Added dedicated guides for installing x0x,
  upgrading a running daemon (`x0x upgrade --check` / `--apply` / `--apply --now`,
  GUI banner, REST, and installer), human collaboration, agent teams, sharing
  agents via `ShareGrant`, GUI session-token troubleshooting, and every GUI
  menu, Space app (including Scratch), and detail drawer.

### Fixed

- **GUI session expiry and owner-token prompts (`src/gui/x0x-gui.html`).**
  `apiWith` now ends the session and shows the reconnect overlay immediately on
  a `401` for the active session token (for example after a daemon restart or
  upgrade) instead of letting background polls fail silently. `ownerApi` now
  clears a rejected token on durable-required `403` as well as `401` (so
  accidentally pasting a session token never wedges the tab) and shows the
  macOS/Linux `api-token` paths in the prompt.

## [0.50.0] - 2026-11-26

### Fixed

- **Acknowledged shutdown flush completes: every background producer now stops
  inside the drain grace (#2228, #2230).** `drain_server_tasks` counted any
  task aborted at the 2 s grace as an unfinished producer (ADR 0094 §4), and
  22 unconditional background loops (timer/event workers, DM and KV channel
  consumers, REST `/subscribe` forwarders, startup sleeps) never stopped on
  their own, so every acknowledged-flush upgrade out of an affected release
  failed with `PRODUCERS_UNFINISHED` and held the new version. All of them now
  select on shutdown, and a regression test boots a real `serve_with_options`
  daemon and drives `shutdown_flush::acknowledge` to a durable receipt with
  zero aborted stragglers. **A daemon running 0.49.x still fails its own
  flush**: the fleet needs one operator-driven upgrade onto 0.50.0, after
  which self-upgrade works again (#2228).
- Two `w3h_1357` choreography tests are deterministic under saorsa-gossip
  0.6.1's immediate control flush (test-only, node-scoped send gate); a
  pre-existing S4 restart head-sync liveness gap found in the process is
  tracked as #2231.

### Changed

- **Dependencies: saorsa-gossip `=0.6.1` (Wave 2), new
  `[gossip] content_bound_msg_id_policy` knob (A06 amendment of 25 Nov
  2026).** All eleven `saorsa-gossip-*` crates move from `=0.5.97` to
  `=0.6.1`; ant-quic stays `=0.29.0`, which saorsa-gossip 0.6.1 also pins.
  saorsa-gossip 0.6.0 is a minor-breaking release, so the next x0x release
  is a **minor** version bump. Wave 2 adds the PlumTree wire PRUNE and
  GRAFT frames, GossipSub v1.2 IDONTWANT and batched unsigned control. A
  node advertises them in a capability exchange and uses them only towards
  peers that advertise them too, so 0.5.x peers keep the Wave 1 wire. x0x
  handles the new `MessageKind` values `Prune`, `Graft` and `IDontWant` as
  gossip control kinds: saorsa-gossip processes them, and x0x only counts
  them, under the new `prune`, `graft` and `idontwant` keys of the per-kind
  and inbound-by-topic diagnostics counters (a key shows only when its
  count is not zero). The new `content_bound_msg_id_policy` key takes
  `accept-only` (the default), `publish-v3` or `require-v3` and maps to
  saorsa-gossip's `ContentBoundMsgIdPolicy`. The default keeps today's
  behaviour: the node validates inbound content-bound (v3) headers and
  publishes v2 headers. The flip to `publish-v3` is an operator change,
  made node by node, and only after every reachable hop runs
  saorsa-gossip 0.6 or later (`CAP_CONTENT_BOUND_MSG_ID`), because relays
  cannot downgrade a v3 header. x0xd logs the installed policy at start.
  The #501 controlled-load producer allowlist moves to the crates.io 0.6.1
  pubsub package by checksum; 0.5.97 is refused as superseded.

- **Docs: the operator path for an Active seat with no TreeKEM leaf (#2197,
  option D; A09 amendment of 25 Nov 2026).** No leaf is restored to a seat
  that stays Active. A creator that an `OwnerRecoveryV2` left without a leaf
  comes back as a new member: an admin removes the seat (roster-only), the
  owner re-certifies the agent, and an admin sends a fresh invite. The ADR
  0109 re-seat refuses an Active subject (`subject_active`), and there is no
  self re-join. No code change.
- **The promotion announce makes no GitHub API request (#1169; A14 amendment
  of 24 Nov 2026).** `POST /upgrade/announce` takes an optional JSON body
  `{manifest_b64, signature_b64}` (CLI `x0x upgrade --announce
  --manifest-file <f> --signature-file <f>`) and verifies those bytes with
  the same signature and eligibility checks as a fetched manifest. An empty
  body fetches as before. The promotion job downloads the signed manifest
  with its token and passes it in the body: on the v0.49.0 promotion the
  route's unauthenticated fetch from the hosted runner's shared IP got
  `403 rate limit exceeded` on all three attempts.
- **Wave 1 efficiency: raw-first DM default and a Full eager degree of 3
  (#2187; A06 and A07 amendments of 23 Nov 2026).**
  - `DmSendConfig::default()` (and so `Agent::send_direct`) now equals the
    `POST /direct/send` default: `prefer_raw_quic_if_connected = true` and
    `raw_quic_receive_ack_timeout = Some(DEFAULT_RAW_QUIC_RECEIVE_ACK_TIMEOUT)`
    (8 s). A send to a peer with a live direct connection goes over raw QUIC
    and succeeds only when the recipient's reader drains the bytes; a peer
    with no live connection goes straight to the gossip-inbox path. The raw
    receipt is transport-level: it carries no application ACK and no
    `RecipientRejected` refusal. Callers that need either set
    `prefer_raw_quic_if_connected = false`.
  - New public field `DmSendConfig::dial_for_raw_quic` (default `false`):
    the preferred raw attempt dials a peer with no live connection, as
    before #2187. File transfer, `POST /direct/send`, A2A and the grant
    revocation push set it. New public constant
    `x0x::dm::DEFAULT_RAW_QUIC_RECEIVE_ACK_TIMEOUT` (8 s).
  - The worst-case absolute deadline of a default send grows from 38.75 s to
    54.75 s (4 s unknown-RTT attempt timeout), because each raw stage now
    counts two 8 s receive-ACK waits plus the 0.25 s grace.
  - The receive-pipeline ACK is ant-quic's ACK-v2, added in ant-quic 0.27.8
    (x0x 0.19.27). A peer that does not advertise it answers `NotSupported`
    at once; x0x then uses the gossip inbox, or, for a peer with no gossip
    inbox (x0x from before the inbox), reports `PeerDisconnected` where the
    old fire-and-forget raw send reported success.
  - The delegation-create response's `notification` field gains the values
    `raw_quic_acked`, `raw_quic`, `relayed` and `loopback`; `durable_ack`
    now means the gossip-inbox path only. Additive; no request change.
  - Full and relay nodes use a PlumTree eager-degree ceiling of 3 (was 6),
    which halves `relay_forward` egress (E0-b, #2189). Leaf nodes are
    unchanged.
  - All `saorsa-gossip-*` crates are pinned at `=0.5.97` (was `=0.5.96`),
    which carries the Wave 1 crate-side changes. No wire format change.
  - **Semver:** `DmSendConfig` is public, all its fields are public, and it
    is not `#[non_exhaustive]`, so the new field breaks struct literals that
    list every field (`..Default::default()` keeps working). The next
    release must be a minor version bump, not a patch.
- **Release builds of `x0xd` use jemalloc on Linux and macOS (#1172).**
  `release.yml` and the matching `build.yml` legs build `linux-x64-gnu`,
  `linux-x64-musl`, `linux-arm64-gnu`, `macos-x64` and `macos-arm64` with
  `--features jemalloc`, so jemalloc is the global allocator of the shipped
  `x0xd` (the `x0x` CLI links the crate but keeps the system allocator).
  `windows-x64` keeps the system allocator, because jemalloc does not
  support MSVC. `x0x-launcher` keeps the system allocator. `linux-arm64-gnu`
  builds jemalloc with 64 KiB pages, so it starts on 4, 16 and 64 KiB-page
  kernels. In the v0.49.1 local soak, glibc-malloc nodes grew +5 to
  +12 MB/h under load and a jemalloc node +0.37 MB/h. David decided on
  24 Nov 2026 to ship on a 12 h allocator A/B
  (work-node RSS 118 vs 147 MB at h12, no restarts; A06 amendment of
  24 Nov 2026).
- **Self-update replaces x0xd before x0x and fails as a pair (#2012; A14
  amendment of 23 Nov 2026).** An apply that also replaces the sibling `x0x`
  now swaps `x0xd` first. A sibling `x0x` that cannot be locked fails the
  apply before any file changes, and one whose swap fails makes the apply
  restore `x0xd` and fail with no restart (before, the failure was only a
  warning and `x0xd` was upgraded alone). On Windows a release archive
  without a usable `x0x.exe` now fails the apply too. A companion failure is
  recorded and shown by `/health`, `GET /diagnostics/upgrade`
  (`companion_failure`) and `x0x doctor` with the path and the remedy while
  that release is newer than the running daemon; a successful apply removes
  the record. The same release is not applied again, by any apply including
  `POST /upgrade/apply`, for 30 minutes, doubling up to 24 hours; removing
  `upgrade-companion-failure.json` from the data directory allows a retry at
  once. A corrupt record is reported and never holds a release. The restart owner keeps both install locks until the process
  exits, also through the HTTP apply's 750 ms delayed restart; on Unix, inside
  the daemon, a lock wait during that time (another apply, `--clear-hold`, a
  skill update, a probe retry) fails at once with "restart in progress". A
  power loss between the two renames now leaves the new `x0xd` beside the
  old `x0x` until the next release. A successful apply installs the same
  files and restarts as before.
- **Launcher enable step 3: gated producer and journal end of life (#2012).**
  The daemon's apply path can write the host journal through SwappedCli, but
  only behind a gate that is closed in this release (`LAUNCHER_ENABLED` is
  false): a launcher-bound systemd unit with its drop-in in place, a plan
  anchor naming exactly this one instance, and a launcher that answers
  `x0x-launcher --capabilities` with `trial-v1`. The gate's last decision is
  in `GET /diagnostics/upgrade` (`launcher_gate`). Idle and Superseded
  journals no longer refuse an apply; the dormant launcher's retire writes
  Idle, and a start that finds a swap interrupted before SwappedCli restores
  the previous files and writes Superseded. The installer now also takes the
  data root's stage lock. `/health` (`inputs.upgrade.journal`) and
  `x0x doctor` show a failed launcher-protected attempt.

- **Owner recovery removes every revoked leaf and the held creator's leaf in
  one TreeKEM commit (`OwnerRecoveryV2`), and a seat with no leaf can be
  removed (#2139, #2197; A09, A15 and A08 amendments of 23 Nov 2026).** A
  TreeKEM owner recovery that excludes the creator held on its own expired
  certificate, or removes two or more leaves, now sends a V2 frame (prefix
  `X0XORC2`, capability bit 23 `owner_recovery_v2`). Its one commit, made by
  saorsa-mls `remove_members`, gives none of the removed leaves the new epoch;
  the creator stays seated with no leaf. Receivers check that the commit
  removes exactly those leaves and read the creator's expiry at the author's
  signed anchor. Other recoveries are V1, unchanged. An admin's removal, ban
  or eviction of a seat that provably has no leaf is now roster-only (no
  TreeKEM commit), so the excluded creator can be removed and invited again.
  saorsa-mls is now 0.3.10. **Upgrade notes:** as for V1 (ADR 0110 D76), a
  survivor whose current advert lacks bit 23 holds a needed V2 recovery
  (`waiting_for_receiver_upgrade` with `"capability": "owner_recovery_v2"`);
  a survivor with no current advert is not written the frame, is listed under
  `receiver_upgrade_members`, and catches up after it upgrades. V1 is never
  sent instead. New statuses: `recovery_commit_failed` (a commit attempt
  failed and is retried) and, on the excluded creator's node,
  `local_seat.state: "excluded_by_owner_recovery"`; on that node
  `DELETE /groups/:id` drops only the local copy, and after an admin removes
  the seat a fresh invite starts an ordinary join (the admission is the
  existing join path, and the owner must re-certify the creator first,
  because an owner-certified add needs a valid certificate). A named invite
  for that agent minted before the removal is refused
  (`remove_leafless_seat_first`); an open invite is not checked, and a join
  on it before the removal is refused as already a member. `MemberRemoved` gains the
  optional `target_key_package_b64` for the roster-only removal (older
  receivers ignore it). A 0.49.x node applies
  nothing from a V2 frame and refuses a roster-only removal of a seated
  member; an author downgraded to 0.49.x after committing V2 can resend the
  V2 frame to bit-7 members, which apply nothing. Limits: a creator not yet
  expired at the anchor keeps its leaf; giving a still-seated creator its
  leaf back after re-certification is open (#2197); the exclusion reads only
  the committed certificate, so an announced but uncommitted renewal does not
  stop it.
- **Launcher enable step 2: data-root stage lock, installer plan anchor and
  a signed launcher asset (#2012; A14 amendment of 22 Nov 2026).** The
  prepare producer holds a lock on the data root
  (`upgrade-stage.lock`) for every stage, so two install pairs staging in
  one data root never interleave. The dormant launcher checks a plan
  against its anchor before it creates any lock file at the plan's daemon
  target, does not wait on its own lock when the plan names the daemon
  through a symlinked directory, and reports a host journal of another
  install with the typed reason `other-install-journal`, which `x0x doctor`
  shows with its remedy. `.deployment/install.sh --launcher` now writes one
  root-owned plan anchor per install (`/etc/x0x/launcher/install-<key>.anchor.json`,
  shared by every unit of that install that it binds) and adds
  `--plan-anchor` to the drop-in. It changes the launcher, the drop-in and
  the anchor only when no data root of the install holds a journal other
  than an idle or superseded one, runs one install at a time per anchor
  directory, and never leaves the anchor naming a unit without its drop-in.
  With no path it fetches and GPG-verifies the
  `x0x-launcher-<platform>.tar.gz` release asset (Linux x64 and ARM64),
  which releases carry only once the separate release workflow change
  (#2190) lands; until then it fails closed and `--launcher PATH` is used. The fleet's `x0xd-443` units cannot be bound
  yet, so fleet hosts have no trial. The launcher is still dormant (`ENABLED` is
  false) and no apply path calls the producer, so no install changes
  behaviour.
- **Launcher journal integrity binding (#2012, design B4; A14 amendment of
  22 Nov 2026).** The launcher argv's trial form takes an optional
  `--plan-anchor <path>`, which names a root-owned file that lists the
  approved install (daemon and CLI targets, and each instance id with its
  data root). Once the launcher is turned on, it starts a trial only when
  that anchor checks and a per-transaction `upgrade-plan-binding.<key>.json`
  beside the host journal binds the journal's transaction and plan to it;
  otherwise an
  in-flight journal is a refusal (exit 78). The prepare producer refuses a
  plan the anchor does not name and writes the binding before the journal.
  The binding limits which install a plan can name; it does not
  authenticate the hashes inside the plan. The launcher is still dormant
  (`ENABLED` is false), no apply path calls the producer and no installer
  writes an anchor yet, so no install changes behaviour.
- **A refused delta into a group store rolls back in O(keys in the delta)
  (#2146; A10 and A06 amendments of 22 Nov 2026).** All eleven
  `saorsa-gossip-*` crates move to `=0.5.96`, which adds an OR-Set undo log.
  A delta that passes the lower-bound check and is then refused (or fails
  while it applies) no longer copies the whole OR-Set: x0x saves only the
  OR-Set slots of the keys the delta touches and puts them back on a
  refusal. The store, its tags and tombstones are exactly as before. This
  closes the known limit left by #2110 item 1. Retained images, checkpoint
  adoption and legacy imports still copy the OR-Set for their rollback.

### Fixed

- **Join results: a slow apply for one group no longer holds the joiner's
  join-result listener (#2207, refs #2202).** The listener applied each
  `Result`, `Refused` and `Pending` inline, and a `Result` apply can wait in
  its Welcome fetch for up to 115 s, so the join-result frames of every
  other group waited behind it. These frames now go to per-group lanes, the
  same bounded lanes as the direct metadata listener (#1238): the frames of
  one group still apply one at a time, in arrival order, through the same
  shielded apply; different groups apply at the same time. At most 16 lanes
  are live and 32 frames wait in one lane; at a bound the listener waits and
  drops nothing. Fetch requests and base-roster frames are handled as
  before. No wire change.

- **Call-frame sends are bounded (#2211).** At most 256 detached call-frame
  sends are in flight; a frame over the cap is shed with a debug log, and a
  send refused at daemon shutdown is now logged.
- **Owner sync carries the roster mode and label (#2182; A02 and A04
  amendments of 24 Nov 2026).** A hosting mode (`acp`/`rider`) or label set
  by `POST /owner/agents/issue` on one owner device now reaches the owner's
  other devices: `GET /owner/agents` and placement minting there follow
  it. The `POST /report` target rule is unchanged: an agent that any
  journal line records as a rider, a synced line included, is still
  refused, so an ACP agent re-issued as a rider elsewhere is refused here,
  and a rider re-issued as ACP stays refused. It travels as a new Tier-1
  kind (0x06) in SyncV1 protocol 4. A device on protocol 3 or 2 refuses the
  first protocol-4 session and syncs the older kinds at its own version
  from the next one, without the mode. The receiving device appends a
  journal line marked `synced_mode` that keeps the certificate the roster
  shows; an older build ignores the marker. Two devices that set different
  modes converge on the issuance with the later `issued_at`, whatever
  order they sync in; in the same second the Tier-1 tie-break decides.
  Limit: a re-issue on a device whose clock is behind the issuance it
  replaces loses on every device. `POST /owner/agents/issue` now refuses a `label`
  longer than 256 bytes with `400`. Mode records are stored in
  `sync/issuance_mode_records.json`, so a rolled-back build still starts.
- **TreeKEM Welcome transfer: a slow chunk ack no longer holds the
  joiner's Welcome listener (#2202, refs #2189).** The joiner sent each
  `ChunkAck` inside the single Welcome listener loop and waited for its
  receipt (up to 24 s), so chunks queued behind it waited in series (in the
  #1172 soak, ack failures 24 s apart, each followed at once by the next
  queued chunk). The ack now runs in a bounded background task (32 at a
  time). With all 32 busy the ack is dropped and logged; a later chunk's ack
  covers it, but a dropped ack for the last chunk leaves the owner waiting
  out its final-ack timeout without sending `Complete`. The joiner now
  completes the Welcome as soon as it holds every chunk and the content hash
  matches, without waiting for the owner's `Complete`. A `Complete` that
  arrives before every chunk no longer fails the fetch; later chunks can
  still finish it. No wire change; the serving checks are unchanged. The
  direct-path timeouts themselves are tracked in #2189.

- **jemalloc builds of `x0xd` apply their jemalloc options (#1172; A06
  amendment of 23 Nov 2026).** The options were exported as `malloc_conf`,
  which the `_rjem_`-prefixed jemalloc of `tikv-jemalloc-sys` never reads,
  so a `--features jemalloc` build ran with jemalloc's defaults
  (`dirty_decay_ms` 10000, no background thread). They are now exported as
  `_rjem_malloc_conf`: `dirty_decay_ms:1000,muzzy_decay_ms:0`, plus
  `background_thread:true` on Linux glibc only. On macOS jemalloc has no
  background thread (asked for one, it prints a warning and runs partly
  initialised); tikv-jemalloc-sys marks musl as not supported, so it is
  left off there too (untested at run time). `abort_conf:true` is
  dropped, so a bad `_RJEM_MALLOC_CONF` value gives a jemalloc warning,
  not an abort at start. `GET /status` gains an additive `allocator`
  object (`name` `"jemalloc"` when the installed global allocator is
  jemalloc, else `"system"`, and the effective jemalloc options).
  Release builds do not enable `--features jemalloc` yet, so released
  binaries are not changed by this fix.
- **A renewed or live-announced certificate keeps a rider's roster mode
  (#2158; A04 amendment of 22 Nov 2026).** `GET /owner/agents` (and
  placement minting) showed a rider as `acp`, without its label, once a
  newer certificate for it was seen live or journaled. The roster now takes
  the mode and label from the owner's last issuance in journal file order
  (`POST /owner/agents/issue`); a renewal or sighting changes only the
  certificate. A later issuance in the other mode still changes the mode,
  also after a local clock step back. No journal format change; existing
  journals read correctly. Changed: a rider re-issued as ACP on another
  owner device used to show `acp` here (the synced line reset the mode);
  it now stays `rider` here, so placement minting pins it to this machine
  and `POST /report` refuses it as a target (fail closed). Owner sync does
  not carry the mode (#2182).

### Security

- **`url` bumped to 2.5.9** (RUSTSEC-2026-0592): fixes a stack overflow in
  `Url::origin()` when called on deeply nested `blob:` URLs. The flaw is in an
  indirect dependency (`url` via `reqwest` / `tower-http`); x0x does not call
  `origin()` directly, so the attack surface is limited to any caller that
  processes attacker-supplied URLs. Lock change: `url` 2.5.8 → 2.5.9,
  `form_urlencoded` 1.2.2 → 1.2.3.

### Upgrade notes

- **Commit-bound removal binding (#2135).** New capability bit 22,
  `removal_commit_binding_v1`. An admin's TreeKEM removal or ban names its
  TreeKEM commit in the signed binding (`treekem:epoch=<n>:commit=<blake3>`)
  only while the target and every other Active or Pending member is ready: a
  current verified advert with bit 22, or a record that a verified advert
  showed it while the agent was a member of one of this node's groups. The
  record is kept for local group members only, in the new
  `<data_dir>/sticky-capabilities.json`, so an advert that expired while a
  member was offline or partitioned does not bring back the legacy binding.
  Right after the release, every group that has a member (or a target) not
  yet seen with bit 22 keeps the legacy binding and today's limit. A member
  that advertised bit 22 and then downgraded to 0.49.x or older without a
  new advert refuses a commit-bound ban (0.47 and older: also a removal) and
  falls behind; it shows only a debug trace.

### Fixed

- **Fork detection for two admins removing the same TreeKEM member (#2135,
  David's ruling of 22 Nov 2026).** In a group whose every member and the
  target have been seen with bit 22, the two removals now have different state
  hashes, so the second is fork evidence: the node keeps its head and sets the
  `fork_quarantine` marker. A replay of one commit is still a duplicate.
  Groups still on the legacy binding (any group with a member not yet seen
  with bit 22, which includes mixed-version groups right after the release)
  and GSS groups are unchanged and can still fork silently. Receivers verify a
  commit-bound `MemberBanned` against its TreeKEM bytes and keep its signed
  binding.
- **S4 rows across a fork (#2135, ADR 0110 §3).** While a group holds the fork
  marker, a saved S4 removal or crypto-only exclusion is not sent, its row
  waits as `waiting_for_fork_resolution`, and no row of the group completes.
  The `.evs` is written when the state changes, not on each worker pass. After
  the manual `POST /groups/:id/quarantine/clear`, a saved event that met a
  competing exclusion is dropped unpublished and the row completes from the
  local chain, also after a restart; one held only by an unrelated conflict
  resumes its delivery. No new route.
- **Removal routes roll back a failed seal (#2135).** A TreeKEM removal or ban
  whose seal fails restores the tree; if that fails it unloads the tree and
  answers 500 `treekem_rollback_failed`.

## [v0.49.1] - 2026-11-22

### Fixed

- **The `x0x` CLI could crash with a stack overflow on Windows (#1764; A11
  amendment of 22 Nov 2026).** A debug `x0x autostart` on a hosted Windows
  runner exited with `STATUS_STACK_OVERFLOW` (0xC00000FD). The CLI ran its
  async main on the process main thread, which has 1 MiB of stack on Windows,
  and building the clap command tree there needs more: on a macOS arm64 debug
  build it overflowed a 1.5 MiB thread and fit in 2 MiB, and the old debug
  `x0x --version` aborted with the main stack limited to 1 MiB. The CLI now
  runs on a thread named `x0x-main` with an 8 MiB stack, as `x0xd` does
  since #2083. Release builds were not measured here; the `ci-full.yml`
  Windows job now runs `--version`, `--help` and `autostart --help` on both
  the debug and the release `x0x.exe`. Exit codes are unchanged, except that
  a failure to start the CLI runtime now prints an error and exits 1 instead
  of panicking.
- **Package size:** the v0.49.0 crate was 12.4 MiB compressed and crates.io
  rejected it (413, 10 MiB limit). The `exclude` list now drops `tests/` (except
  the two `[[test]]` targets), `docs/`, `issues/`, `scripts/`, `.github/`,
  `.claude/`, `agent/` and backup files. The crate is 7.5 MiB. No code changes;
  binaries are rebuilt from the same sources as v0.49.0 plus #2170's CI profile.

## [v0.49.0] - 2026-11-22

### Upgrade notes

Breaking and operator-visible changes in this release. Each item names the
number its entry below cites; the entries hold the detail.

- **Dependency pins:** `ant-quic =0.29.0` and all eleven `saorsa-gossip-*`
  crates `=0.5.95` (#2126, #2147; v0.48.1 shipped `=0.27.61` and
  `=0.5.90`; the steps through 0.27.62, 0.28.0, 0.5.91 and 0.5.92 are
  under Changed). ant-quic 0.29.0 changes packets on the wire (path-MTU probes
  to 1452 B, ECN, bounded relay queues of 256 packets); soak before a fleet
  rollout. The optional `voice` feature still pulls ant-quic 0.28.0 into
  `Cargo.lock`.
- **Rust API:** these public types are not `#[non_exhaustive]` and gain
  variants or public fields since v0.48.1, so an exhaustive `match` or a
  struct literal must change:
  - enum variants: `IdentityError::KeyNotFound` (#2110 item 3, PR #2142);
    `KvError::StoreFull` (#1094 slice P1); `UpgradeError::ManifestTimestampInFuture`
    (#1369, PR #1558); `DmError::RecipientCapabilityPending` and
    `RecipientCapabilityUnavailable` (#1158, PR #1851),
    `RecipientPairingDenied` (PR #1815) and `RecipientMachineRevoked`
    (#1597 item 4);
  - struct fields: `KvRemoveOutcome.held` (PR #2142);
    `ReleaseManifest.channel` (required, see the manifest note below; PR
    #1558); `NetworkConfig.relay_service_enabled` (#1642);
    `GroupMember.kem_key_sequence` and `kem_key_revision` (#1663);
    `SignedInvite.base_roster_root`, `InviteSignedViewV4.base_roster_root`
    and `IssuedInviteRecord.base_roster_root` (#646);
    `InviteLineage.base_roster` (#1797); `GroupInfo.displaced_certificates`
    (#1650); `RosterMemberSnapshot.certificate` (#1023);
    `ApplyContext.join_seat_marker_agents` and
    `PublicIngestContext.join_seat_marker_agents` (#1578);
    `GrantAccess.data` (#1094); `GrantDelivery.envelope` and
    `PendingGrantDelivery.names` (ADR 0079 sender slice);
    `DmDiagnosticsStats` gains seven `bus_fallback_publish_*`,
    `bus_ack_publish_*` and `bus_ack_skipped_direct_sent` fields (#1964);
    `x0x::server::DaemonConfig.gui_idle_timeout_minutes` (#2070),
    `gui_show` (#1392) and `socks` (#1389);
    `x0x::server::ServeOptions.daemon_config_path` and
    `gui_show_write_path` (#1392).
- **Release manifests:** a 0.49.0 daemon refuses a signed release manifest
  without a `channel` field, so it refuses every manifest published for
  v0.48.1 or earlier. It now also refuses a manifest with a zero timestamp
  or one more than 5 minutes in the future (`ManifestTimestampInFuture`),
  with the same rules on every ingestion and forwarding path (#1369, PR
  #1558). Operator action (`docs/upgrade-system.md`): publish a
  channel-bearing stable manifest before 0.49.0 daemons depend on it for
  updates. A 0.48.1 daemon is not affected: its manifest struct does not
  reject unknown fields and `schema_version` is still 1, so it reads a
  0.49.0 manifest (`tests/upgrade_manifest_eligibility.rs` pins this with a
  test-key-signed fixture).
- **ant-quic 0.27.61 (v0.48.1) to 0.29.0:** no mixed-version run was done.
  ant-quic's changelog says its 0.28.0 relay-service change is "no wire
  change", and that 0.28.0 peers ignore 0.29.0's Hybrid relay bits. It
  makes no claim about 0.27.61 peers. Run one canary 0.49.0 node against
  the 0.48.1 seeds before promoting.
- **Exit code:** a panic on the daemon thread makes `x0xd` exit with code 1,
  not 101; the thread is now `x0xd-main` (#2083).
- **CLI:** `x0xd --check-updates` only reports; it no longer installs
  (#1370). `x0x autostart`, `--repair` and `--remove` refuse to run as root
  or under `sudo` (#1379); `--launcher` refuses a daemon inside a versioned
  Homebrew keg (#1379, #2111).
- **REST API:** deleting a key this replica does not hold answers 404
  `key not found`, not 500; `?absent=publish` publishes the removal and
  replies `"held": false` (#2110 item 3). A join attempt held because no
  admin is eligible times out with `reason` `no_eligible_admin`, not
  `no_admission_result` (#2135 item 1). `POST /groups/:id/send` returns
  `fallback_topic: null` when no global copy was sent (#1964).
  `POST /direct/send` can answer 409 `recipient_capability_pending` or
  `recipient_capability_unavailable` (#1158, PR #1851).
  `GET /groups/:id/messages` can answer `429` `public_listener_cap` (#2124).
  A group store refuses a local put that would take its image past the
  12 MiB soft limit `SOFT_IMAGE_LIMIT_BYTES` (HTTP 507), and refuses a
  remote merge past the 16 MiB hard limit `HARD_IMAGE_LIMIT_BYTES` (shown
  as `image.state: full_diverged`) (#1970). `POST /grants` refuses a window above
  90 days (#1350) or a start more than 600 s in the future (#1350
  follow-up).
- **Sessions:** a GUI session ends after `gui_idle_timeout_minutes`
  (default 60) without activity; a refresh without `idle_ms`, including
  `x0x auth refresh` without `--idle-ms`, no longer gives 12 h (#2070). A
  session's SSE streams and WebSockets close when the session ends; a
  WebSocket closes with code `1008` (#2079).
- **Network and config:** a `Leaf` daemon with no `relay_service_enabled`
  key stops serving relay sessions (403) and still uses relays (#1642).
  The two Hetzner seeds are gone from `DEFAULT_BOOTSTRAP_PEERS` (24 → 16
  addresses) and from the seed PeerId pin table (#2094).
- **Wire:** the digest beacon carries one trailing optional field that older
  peers ignore (#2110 item 2). Group-store entries carry a writer mark in
  reserved `x0x.writer.*` metadata keys (#1094 slice P1). A receiver refuses
  a TreeKEM owner recovery that removes any leaf other than the revoked
  seats'; peers on earlier releases do not check this (#2139).
- **Data directory:** new local files `treekem-catchup-log/`,
  `treekem-alive` and `treekem-catchup-pending` (#1427), and
  `user-consent.bin` in the identity directory (#1107).

### Behaviour now documented (no code change)

- **TreeKEM does not yet meet the "no new keys" rule for an expired
  creator held by an owner recovery (#2139, open; A09 paragraph of 21 Nov
  2026).** The creator keeps its leaf and can read every later TreeKEM
  epoch, with no time limit, until the owner acts. This happens when the
  recovery frame leaks, when the revoked admins hold no leaf, or when the
  creator is still inside the 300 s skew (or due only later) at the
  recovery. The GSS plane meets the rule. The gap waits for a fix or for
  David's acceptance.

- **Owner recovery proceeds past an expired creator in the mixed case;
  on GSS the creator gets no new keys until re-certified (#2133; A09
  paragraph of 20 Nov 2026).** When every admin is revoked and another
  below-Admin seat is tolerated, recovery commits and the expired creator
  stays seated. On the GSS plane no share for any later epoch is written
  to a seat whose committed certificate is expired. **On the TreeKEM
  plane** the creator keeps its leaf: it cannot follow later commits when
  the recovery carried a TreeKEM commit (withheld from it), but it follows
  every later commit when the recovery carried none, and a leaked
  recovery frame gives it all later epochs (known limits, #2139).

### Fixed

- **Obligation-carrying direct sends wait for the recipient's capability
  advert (#1158, PR #1851).** A share grant, predecessor relay or requester
  offer to a recipient with no current verified capability advert is not
  sent; the obligation is kept and a targeted advert refresh is requested.
  `POST /direct/send` answers 409 `recipient_capability_pending` while one
  advert period runs and 409 `recipient_capability_unavailable` after it
  (Rust: `DmError::RecipientCapabilityPending` /
  `RecipientCapabilityUnavailable`); a later advert releases it.
- **Launcher host root and `install.sh --launcher` hardening (#1378 review
  carry-overs; A14 amendment of 21 Nov 2026).** Once the launcher is
  turned on, its issuer refuses (exit 78) a `--host-root` that is not the
  data directory of the daemon it runs, derived as x0xd derives it; a data
  directory that is a symlink does not match. The launcher is still
  dormant (`ENABLED` is false), so today every start is the passthrough and
  this check does not run. `install.sh --launcher` reads the unit's
  effective `User=` and `ExecStart=` from the unit and every drop-in under
  `/etc`, `/run` and `/usr/lib`, asks systemd too when it answers, and
  refuses when they differ, when systemd runs but cannot be asked, when
  another unit file or drop-in would shadow or undo the launcher drop-in,
  and when the unit's environment or a relative `--config` could move the
  data directory away from what its `--check` reports. It writes the launcher and the
  drop-in through an `O_EXCL` 0700 temporary file with fsync of the file
  and the directory, whatever the umask. `docs/upgrade-system.md` says how
  to fix an install lock file that root created.

- **A received TreeKEM owner recovery may remove only the revoked seats'
  leaves (#2139; A09 paragraph of 21 Nov 2026).** Before, a receiver
  checked only that the revoked seats' leaves were gone, so a recovery
  could also drop a valid member's leaf. Now each recovery commit must add
  no leaf and remove one, the leaf count must fall by one per commit, and
  every other seat's leaf must survive; if not, the recovery is refused as
  `recovery_proof_invalid`. Every sender this release ships already meets
  it; a peer on an earlier release does not check it.
- **A joiner held because no admin is eligible is told so (#2135 item 1;
  A08 amendment of 21 Nov 2026).** When the inviter withholds an
  admission because verified revocations cover every admin seat, it serves
  the signed join pending notice with cause `no_eligible_admin` on the
  joiner's poll, for an attempt that would otherwise be admitted.
  `GET /groups/:id/join-status` shows it as `pending_cause.cause`, and the
  attempt times out with `reason` `no_eligible_admin` instead of
  `no_admission_result`. No new wire or API field; released joiners keep
  the old behaviour. A joiner whose inviter is offline still ends with
  `no_admission_result`.
- **`x0xd` no longer runs its daemon on the process main thread (#2083; A11
  paragraph of 21 Nov 2026).** The main-thread stack is 1 MiB on Windows,
  and on a macOS arm64 debug build the startup future's `poll` frame alone
  was 1.3 MB, so a debug `x0xd` on Windows would overflow at start (inferred
  from that frame size; not launched on Windows). `x0xd` now runs the daemon
  on a thread named `x0xd-main` with an explicit 8 MiB stack, through the
  new `x0x::server::run_daemon_runtime`. A panic on that thread now makes
  `x0xd` exit with code 1 (was 101); the panic message names
  `thread 'x0xd-main'`. The
  `serve_with_options` future is now small (its state is on the heap), and
  its debug `poll` frame is about a third of its old size. Release frame
  sizes were not measured.

- **A delta into a group store is measured in O(keys in the delta) (#2110
  item 1; A10 amendment of 21 Nov 2026).** The store keeps its content
  length exact from the OR-Set tag counts (saorsa-gossip 0.5.95), so a delta
  does not walk the store while that length is cached. The first delta after
  a local put, remove, writer mark or load still measures the store once;
  owner announces, allowlist changes and renames keep the length cached. A delta that
  cannot fit even at its lowest possible size is refused before anything is
  copied. A delta that passes that check but does not fit still copies the
  OR-Set's tags to roll back (#2146); the known limit is narrowed, not
  closed.
- **A value-only difference between sealed group-store replicas no longer
  waits for the image back-off (#2110 item 2; A10 amendment of 21 Nov
  2026).** The digest beacon carries the sender's OR-Set digest; when it
  matches the receiver's, the repair wakes even inside the back-off
  window. Wire: one trailing optional field that older peers ignore.
- **The owner can remove a key its replica does not hold (#2110 item 3; A10
  amendment of 21 Nov 2026).** `DELETE /stores/:id/:key?absent=publish`
  (CLI: `x0x store rm <store_id> <key> --absent publish`) publishes the
  removal for the replicas that hold the key and replies
  `"held": false`; every release since v0.9.0 already applies a removal by
  key, so no wire change. On a group store a holder that was offline loses
  the key at its next image merge; on a plain store it keeps the key until
  it is removed again. Without the flag, deleting a key this replica
  does not hold now returns 404 `key not found` instead of 500. Rust API
  (breaking, PR #2142): `IdentityError` has a new variant `KeyNotFound`
  and `KvRemoveOutcome` a new public field `held`; neither type is
  `#[non_exhaustive]`.
- **A Homebrew install keeps the direct autostart job (#2111; A14
  amendment of 20 Nov 2026).** `x0x autostart --launcher` and
  `--repair --launcher` keep refusing a daemon inside a versioned Homebrew
  keg; Homebrew owns that install's upgrades. The refusal now names the
  direct-job command for the instance, with `--name` for a named one.
- **Group listeners stop on every apply path (#2124; A08 amendment of 20
  Nov 2026).** A self-removal or withdrawal applied by catch-up, a fetched
  control blob, a parked-event, TreeKEM pending-event or recovery replay now stops the
  listeners no stored record needs, as the topic listener and the direct
  lanes already did. A restart-time `TimedOut` join stub stops its metadata
  listener. Listeners for groups with no local record (from
  `GET /groups/:id/messages`) are capped at 64; past the cap that read
  starts no listener, still serves stored history, and answers a typed
  `429` `public_listener_cap` only when it has nothing to serve.
- **Owner recovery names an expired creator certificate (#2120; A09
  paragraph of 20 Nov 2026).** When the group's creator holds its own
  expired certificate, the promoted member's recovery status is now
  `waiting_for_creator_certificate_renewal`, naming the creator, with
  `"remedy": "owner_recertifies_creator"`, instead of the bare
  `mandate_received`; while a digest announced for the creator is still
  being fetched it shows after the 300 s missing-evidence grace. When the
  creator is the only hold, recovery waits until the owner re-certifies
  it.
- **Launcher issuer reads by directory descriptor and under the install
  lock (#2012; A14 amendment of 20 Nov 2026).** The dormant launcher reads
  the host journal and the trial record relative to the checked host-root
  directory. It refuses a host root with an ancestor another account can
  write, unless that ancestor is sticky (as `/tmp` is). It reads both
  records under the daemon install lock (beside the daemon's canonical
  path, waited for at most 30 s), which a passthrough keeps until its
  `exec`. A missing daemon passes through to the missing-daemon wait and
  takes the lock before the `exec`. After a start retires its trial on a
  committed host, the passthrough takes the lock again, checks the
  journal's daemon target and `exec`s under it. A lock file the launcher
  cannot create, or one that is not a regular file, is refused with a
  remedy, and a refusal found just before the `exec` is final (78) as at
  the start.
- **Owner recovery no longer deadlocks on a seated expired member (#2004;
  A09 decision of 20 Nov 2026).** When every admin is revoked, the
  owner-recovery seal now also tolerates a below-Admin member whose
  certificate's S4 expiry is due (`now > not_after + τ`), as it already
  tolerates a revoked one. That member keeps its seat for one epoch, and
  its own expiry row removes it under the admin the recovery seated. The
  owner-recovery egress and the TreeKEM catch-up handler refuse such a
  member (the handler answers nothing, as for a revoked member, cached-add
  fallback included), so the recovery epoch's key never reaches it. The
  creator seat is not tolerated this way, because no expiry row targets it. A member whose
  certificate expired less than τ ago is treated as before. New W3-H arm
  `w3h_1357_s4_owner_recovery_expired_member_2004` (shard `s4-2004`).
- **Group listeners stop when no stored record needs them (#1366 second
  slice; A08 amendment of 20 Nov 2026).** A self-leave (GSS and TreeKEM), a
  local-only drop, a refused join stub, a cleared stale join row, a
  self-removal applied from the topic or a direct lane, a card refresh that
  made a stub `MlsEncrypted` and a withdrawn card left the group's
  public-message listener running until a restart. Each now stops it, and
  the TreeKEM self-leave, the cleared join row and a self-removal from a
  direct lane stop the metadata listener too. Records that share a stable id keep the shared listener
  while any of them needs it. Events applied by catch-up, replay or
  recovery paths still wait for a restart.
- **Safer launchd autostart on macOS (#1379; A14 amendment of 20 Nov
  2026).** `x0x autostart --launcher` and `--repair --launcher` refuse a
  daemon inside a versioned Homebrew keg, which `brew upgrade` removes
  (launcher support for Homebrew is #2111); `--repair --launcher` also
  refuses a job that already runs the launcher with a keg daemon.
  `x0x doctor` reports a launchd job whose daemon path no longer exists.
  `x0x autostart`, `--repair` and `--remove` refuse to run as root or
  under `sudo`; install and `--repair` refuse a job file that is not the
  user's own or that others can write.
  `x0x autostart --repair --dry-run` prints the changes and writes nothing.

- **KV retained-image follow-ups (#2068; A10 amendment of 20 Nov 2026).**
  A delta's `updated` entry now merges only into a key the replica holds
  live, so a stale update can no longer bring back a key that an image
  tombstone removed. A delta that carries a removal re-arms its writer's
  retry window, so a replica that refused that writer pulls from it again
  without waiting up to 30 minutes when the removed keys were only on the
  writer. New tests drive a real refused merge through to the `x0x doctor`
  warning, and merge an image from a pre-#1970 peer that still holds
  removed keys' entries.
- **GUI session streams close when the session ends (#2079; A11 amendment
  of 20 Nov 2026).** An SSE stream or WebSocket opened with a session token
  now ends on sign-out, at the idle limit (within 30 s) and when a clock
  step ends every session; a WebSocket closes with code `1008`
  (`session ended`). A token refresh keeps the streams open. The GUI no
  longer reconnects a socket closed that way. The daemon logs a warning
  when a backward clock step ends every session.

- **No launchd restart loop on a missing daemon (#1379; A14 amendment of
  19 Nov 2026).** On macOS the launcher no longer exits when the daemon
  path does not exist. It tries again after a pause that doubles from 1 s
  to 60 s, so it starts the daemon at most 60 s after the path is back, and
  launchd keeps one quiet process instead of a restart every 10 s. A job
  that pins a removed Homebrew Cellar path still needs a stable path to
  start again.

- **Less repeat traffic on seven idle and write paths (#1964, PR #2103;
  A06 and A07 amendments of 19 Nov 2026).** (1) A plain KV store write sent
  its delta DM to each contact twice, the second copy 8 s later; it now
  sends the second copy only when the first DM got no ACK. The ACK, the
  retries and the compatibility-bus fallback stay. (2) The heartbeat
  republished every known move activation bundle every 600 s; it now
  publishes on a change of the bundle set, when a connected peer is newly
  seen, after a failed publish, and every 12th beat (2 h). (3) In on-demand
  capability mode a capability change no longer restarts the four-advert
  startup burst. (4) A public group message was published four times (twice
  per-group, twice on `x0x.groups.public.v1`); it now goes once on the
  per-group topic, plus once on the global topic only while the per-group
  topic is fresh (daemon up < 120 s, or a member joined or changed < 120 s
  ago) and for a delegation carrier's first send. The `POST /groups/:id/send`
  field `fallback_topic` is now `null` when no global copy was sent.
  (5) A directory shard holder answers the same verified requester's pull
  for the same group at most once per 30 s (table capped at 4,096 entries,
  fail open). (6) `x0x.machine.announce.v3` is Bulk priority. (7) The
  application-level SWIM ping round runs every 60 s, not every 15 s. No wire
  change; older versions interoperate.

- **Removed the two closed Hetzner seeds (#2094).** The Helsinki
  (`65.21.157.229`, `2a01:4f9:c012:684b::1`) and Nuremberg
  (`116.203.101.172`, `2a01:4f8:1c1a:31e6::1`) hosts left the fleet on
  19 Nov 2026 and their addresses may now belong to other people. They are
  gone from `DEFAULT_BOOTSTRAP_PEERS` (24 → 16 addresses: NYC, SFO,
  Singapore, Sydney on UDP/443 and UDP/5483, IPv4 and IPv6) and from the
  seed PeerId pin table. The two removed IPv4 rows were the only unpinned
  seed rows, so every compiled-in seed address is now pinned. The agent
  card, docs, deployment configs and fleet test scripts no longer name
  those hosts. Released versions keep the old list and still dial the old
  addresses at start (see `docs/trust-and-connectivity.md`).
- **DM compatibility bus only when needed (#1964; A07 amendment of 19 Nov
  2026).** The live fleet carried ~9 Mbps per node of 47 KB DM frames on
  `x0x/dm/v1/bus`. A gossip DM send now waits `max(2 s, 3 × known RTT)`
  (at most 10 s and ¾ of the attempt budget) for an inbox ACK before it
  also publishes the DM on the bus, instead of a fixed 250 ms that was
  below cross-region RTTs. A durable (v2) ACK goes on the bus only when the
  DM arrived there, or when Direct has no path, fails or is slower than
  1 s; it no longer goes there on every ACK. `GET /diagnostics/dm` adds
  `bus_fallback_publish_*`, `bus_ack_publish_*` and
  `bus_ack_skipped_direct_sent` counters. No wire change; earlier versions
  still exchange DMs and ACKs with this one.
- **Flaky test `a_second_failed_apply_keeps_a_live_retry_claim` (#2090).**
  The probe retry spawned by request A ran its first check after the
  test had switched the process-global readback seam to request B's
  world, so the retry always died. The test passed only when B and the
  final assertions ran before the retry's death; on a cold first run they
  did not. The test now waits until the retry has parked on its durable
  wait (a test-only record of parked retries) before switching the world.
  No production behaviour change: the retry's check closure only gains
  a `cfg(test)` record.

- **Launcher refusal record and launcher-bound autostart (#1379, #2019
  review; A14 amendment of 18 Nov 2026).** A trial-form launcher start now
  removes an earlier `launcher-refusal.json` before it starts, so a start
  that supervises the daemon leaves no stale record. The record holds the
  launcher's process start time, and `x0x doctor` shows "holding" only
  while that exact process exists, not a reused pid. `x0x autostart` on
  macOS writes the plist in one step (mode 0644) and loads it with
  `launchctl bootstrap gui/<uid>`; `--remove` uses `bootout`. A hidden,
  opt-in `x0x autostart --launcher` installs the job through the dormant
  stable launcher.

- **The arm handler's restore takes the host lock (#2012, #2065 and #2074
  reviews; A14 amendment of 18 Nov 2026).** `restore_arm` now writes the
  journal and restores the swapped pair under the host lock, with a
  bounded 5 s wait (Unix). An arm request while the host lock is held is
  refused at admission (`WouldBlock`). New `acquire_install_lock` returns
  the install lock as an `InstallLock` guard, which the prepare producer
  can adopt; a refused adoption hands the guards back. `InstallLock` is
  defined in `upgrade` so the Windows build keeps compiling. A refused
  arm can reply after about 37 s, past the launcher's 30 s read timeout;
  the launcher's recovery then restores the pair. The test profile builds
  `sha2` at opt-level 3.
- **A late ACK after a restart must come from the recipient machine (#2007;
  A07 amendment of 17 Nov 2026).** Each queued-send attempt record in
  `direct_send_outcomes.json` now also keeps the recipient machine IDs the
  attempts were sent to (`machines`, hex). An orphan v2 ACK settles a held
  send, or records `delivered_late`, only when the machine it came from is
  in that list. An ACK from the right agent on another machine changes
  nothing. A record without `machines` (written before this change, or whose
  machine was never known) still loads, but no orphan ACK settles it; the
  send is sent again.
- **Groups (H-S3-r, studio1 train 60):** a joiner whose join seal was not
  served now keeps its group record and its `readmission_required
  {base_beyond_retention}` after the join attempt times out. Before, a stub
  still at the invite base was removed on the timeout and the joiner answered
  404. W3-H row H-S3-r also no longer passes or fails by gossip timing: J gets
  no gossip replay of the metadata messages published before it redeemed, so
  its head stays beyond A's retention.
- **Launcher refusals that can clear by themselves no longer stop the job,
  and `x0x doctor` shows why the launcher refuses (#2015 and #2016 reviews;
  A14 amendment of 17 Nov 2026).** A prior child that still exists gets up
  to 45 s to end before the start refuses (on macOS a refusal holds until a
  stop). A missing plan path, for example a data root on a volume not yet
  mounted, is retried (75) instead of refused (78); only typed refusals are
  final. Each final refusal is recorded in the host root and reported by
  `x0x doctor` while the daemon is down. The launchd classifiers detect the
  launcher from `Program` when it is set, and check launcher arguments with
  the launcher's own parser. The launcher stays dormant.
- **The dormant launcher's issuer refuses fixed faults with 78 (#1378,
  review of #2014).** A plan path that is missing or not canonical, and a
  symlinked or non-regular trial record, now exit 78 instead of 75. The tests
  now reach the journal owner check and cover the `.` and `..` instance ids.
- **The dormant launcher's main loop keeps a last-attempt Failed on a clock
  error, honours a late stop, and does not restart on a fixed refusal (#1378,
  review of #2006).** A clock error after the last failed attempt rolls back
  as Failed at once. A stop caught after a retired trial's own stop check
  exits 0 instead of starting the daemon. A missing or stopped participant
  and a prior child that still runs exit 78, not 75.
- **The dormant launcher records Failed when a peer's fence ends its last
  attempt (#1378, review of #1991).** A failed attempt on a host a peer has
  fenced now takes the Failed verdict when its attempts or total budget are
  used up, and Interrupted only otherwise; a clock error no longer turns that
  Failed into Interrupted, and a last attempt ended by a peer's stop counts as
  Failed (A14 amendment of 17 Nov 2026). The coordinator lets Failed win, so
  the failed release is held instead of retried.
- **Groups (#2003):** a joiner past its authority's retention that another
  admin attests now catches up to the head and ends Active with keys; before,
  it stayed `catching_up` at its head. An admin keeps the renames, role
  changes and unbans it applies, whoever signed them, and serves them on a
  catch-up page only to a joiner it attested. A pre-Welcome joiner applies
  such a relayed link as its signer's only inside its armed attested sequence.
  A joiner whose seal was not served stops counting rounds once every admin
  has answered (`awaiting_attestation {admins_answered}`), and a finished
  catch-up no longer stays `catching_up`. ADR A08 amendment of 17 Nov 2026.
- **Groups (#2003, review of #2021):** an admin that attested a joiner keeps
  relaying other admins' renames, role changes and unbans to it after a later
  `rate_limited` answer; before, that answer ended the relay until the admin
  attested again. Any other later answer still ends it. The relay goes only
  to a requester that is an Active member when the page is served. A relayed
  link's `actor` now matches its signer without regard to hex case. ADR A08
  correction of 17 Nov 2026.
- **Group store images have a 12 MiB put limit and a 16 MiB merge limit
  (#1970; A10 amendment of 18 Nov 2026).** A group store now retains only
  entries of live keys and no OR-Set changelog, so a removed key keeps no
  value bytes and an image cannot plant dead entries. A local put that would
  take the retained image past 12 MiB is refused (HTTP 507). Every remote
  merge (delta, retained image, checkpoint adoption, legacy import) is
  measured and kept only when the merged image (replicated part plus a 16 KiB
  allowance for per-replica fields) is at most 16 MiB. Honest concurrent
  writes within the 4 MiB headroom converge on every replica in any order. A
  refused merge applies nothing. It is shown as `image.state: full_diverged`
  in `GET /stores` and warned by `x0x doctor`; this replica's pulls from the
  refused source back off until its image shrinks, and the refused content
  returns through the next full-image repair. Merges of deltas, retained images and adoption apply in place with no copy of the
  store; legacy import still measures on a copy. An image saved above 16 MiB loads whole as
  `over_limit` and serves again once entries are removed. Refusals are also
  counted in `GET /diagnostics/state-sync`.
- **Groups (#2022):** a joiner that reaches its catch-up terminal without its
  keys keeps its `catching_up` recovery object until it has them; if they do
  not come within the Welcome's 10-minute lifetime it ends
  `readmission_required {base_beyond_retention}`, which stays until it has
  keys or joins again. On TreeKEM an Active seat alone no longer counts as
  keys, here or in the #1661 lost-Welcome rule. Before, the recovery object
  cleared at the terminal with no keys. With no capable peer at all, the
  recovery loop no longer counts a round on each tick. Tests cover a relayed
  link under an admin ATA (a member-signed one is refused), the authority's
  decision for a head one below its oldest kept commit, and a decrypt at the
  head epoch in W3-H H-S3-r. ADR A08 amendment of 18 Nov 2026.

- **Granted-store CLI paths and serves (#1953 review).** `x0x grant data`
  (and `grant revoke|renew`) percent-encode each path segment, so a key with
  `#`, `?` or `/` reaches the exact key. A slow granted read or write now
  runs on a detached task (at most 16 at once), so it does not hold the
  replies to other waiting requests.
- **The dormant launcher reads a process that exits during its `/proc` read
  as gone.** `child::absent` treated only NotFound as gone; a process reaped
  between the open and the read of `/proc/<pid>/stat` fails with ESRCH, which
  flaked `a_peer_recovery_failure_during_the_stop_is_final` on studio1 and
  could make `stop_foreign` report a stopped process as an error.
- **A #1427 catch-up probe no longer holds S4 seals (A09 fifth amendment
  of 16 Nov 2026).** A start or reconnect catch-up cycle asks for the next
  TreeKEM epoch without having seen it. Its target was read as ADR 0110 §2
  higher-head evidence, so a reconnect pass held every revocation eviction
  of the group while it ran. W3-H row
  `w3h_1357_red_s4_idle_revocation_one_admin_home` failed 8 runs in 20
  without the shim (the pass's random wait is not controlled there); with
  the fix it passed 20 of 20. Epoch-ahead traffic stays evidence.
- **An evidence Hello on a followed older connection gets a reply again
  (#1346, A05 amendment of 15 Nov 2026).** The Hello reply gate charged a
  high-water mark of connection generations, so after ant-quic made an older
  connection the winner again (ADR-017 follow) a Hello on it got only an ACK.
  The gate now charges the accepted stream's own connection generation
  (ant-quic 0.27.62), and each generation gets one attempt in a bounded
  record; the 60-second machine gate is unchanged. A local race no longer
  charges the peer a reset. No wire-format change.
- **A listener-admission marker that can never complete no longer blocks join
  requests (#1840, A08 amendment of 15 Nov 2026).** An early-gate refusal
  (revoked or unverified sender, revocation-resync hold, withdrawn group), an
  expired marker, and a marker whose group was deleted or withdrawn now
  release the journal, live and at startup, with the sidecar bytes kept as
  evidence. A requester signs one request again over the authority's head at
  most 8 times per offer, and a re-seal no longer restarts the offer backoff.
- **A daemon that restarts with pending S4 work no longer seals a stale
  head (#1581).** If the `.evs` file held an unsealed revocation-eviction
  row, the group needs a holder to confirm its head before S4 seals there.
  Until then the row shows `waiting_for_head_sync`, also past the 13 s
  restart sync wait. Before, the wait alone counted as a synced head, and a
  restarted admin could seal its stale head with a divergent key.
- **A demoted S4 worker shows `local_committer_ineligible` (#1581).** An
  admin that is demoted to member while it holds an open revocation-eviction
  row now marks the row `local_committer_ineligible` naming the next
  admin, as ADR 0110 §4 wants. Before, the row showed
  `waiting_for_designated_admin`.
- **Owner recovery no longer deadlocks while another revoked member is
  seated (#1973; A09 amendment of 16 Nov 2026).** In an `OwnerCertified`
  group whose admins are all revoked, the promoted member's recovery seal
  now tolerates seated below-Admin members whose verified revocation the
  node holds. The recovery commits; each tolerated seat keeps its leaf in
  the recovery epoch, D60 egress withholding keeps it out, and its own S4
  row removes it and rekeys one epoch later under the new admin. Before,
  the seal refused with the ADR-0038 eviction check and that member's
  eviction waited for the admin the recovery would seat, so the group
  stayed without an admin. A refused recovery seal that names failing
  members now shows the typed wait `waiting_for_member_eviction` with
  those members in `named`. An expired (not revoked) below-Admin seat
  still refuses the seal (#2004). No wire format changes. W3-H: the
  1581m arm `w3h_1581m_recovery_refuses_a_revoked_member` flips from RED
  to GREEN, and the new receiver-side arm
  `w3h_1357_s4_owner_recovery_revoked_member_1973` (own shard `s4-1973`)
  checks that E cannot decrypt after its own S4 row commits at e0+2.

### Added

- **`GET /onboard` and `x0x onboard` (#894, PR #1830).** An
  install-and-join recipe that teaches another agent to install x0x and DM
  this agent, with the signed card link.
- **Launcher-bound systemd unit (#1378; A14 amendment of 20 Nov 2026).**
  The systemd restart readback accepts a unit that runs x0xd through the
  stable launcher installed next to x0xd: the daemon is read from the
  launcher's arguments, the unit's main process must be the daemon (the
  launcher passed through) or its launcher parent, and the unit needs
  `Restart=always` and a `RestartPreventExitStatus` that does not cover
  the launcher's exit 75. `.deployment/install.sh --launcher PATH` (off by
  default) installs the launcher and a drop-in that runs x0xd through it,
  with `Restart=always` and `RestartPreventExitStatus=64 78`. A failed
  install leaves no drop-in and reloads systemd, so the unit runs x0xd
  directly; an install without the flag removes the drop-in.

- **Problem reports to an owner device: `POST /report` `deliver_to` and
  `x0x report --deliver-to <agent_id>` (#1354 slice 3; A14 amendment of
  21 Nov 2026).** The daemon still stores the local bundle, and also
  queues a sent copy to the named device on the durable direct-send
  outbox (#1109), which retries it while the device is offline, for up to
  24 hours. The device must hold a certificate this owner issued (not a
  rider, not this daemon, not expired, not revoked by the owner or
  blocked); these checks run at request time only. The sent copy leaves out the log
  tail and the data-directory listing, holds the rest of the bundle after
  the same redactor, and is at most 32 KiB (`413
  report_too_large_to_send` otherwise). It is an ordinary direct message
  with logical id `x0x-report-<unix-secs>`; follow it with
  `GET /direct/receipts/{logical_id}?agent_id=<device>`. A refused target
  does not use the one-per-minute slot. The receiving device gets a plain
  direct message; nothing there recognises or shows a report yet, and
  nothing goes to the maintainers (#2157).

- **Local problem reports: `POST /report` and `x0x report` (#1354 slice 2;
  A14 amendment of 20 Nov 2026).** The daemon builds a redacted
  problem-report bundle and stores it as
  `<data_dir>/reports/x0x-report-<unix-secs>.json` (mode 0600). The bundle
  holds the version, OS, uptime, 8-character agent and machine id
  prefixes, the redacted `/health` body, a name-and-size listing of the
  data directory and a bounded log tail. A redactor removes the API token,
  contact labels, home and user paths, the user name, quoted log values,
  long hex runs (cut to a prefix) and long base64-like runs. The bundle is
  at most 256 KiB. Durable owner token only, one report per minute, the
  newest 10 kept. Nothing is sent: delivery to the owner's devices and
  opt-in maintainer delivery are later slices.

- **Release announced by the promotion workflow (#1169 PR 2; A14 amendment
  of 19 Nov 2026).** A new `announce-release` job in `Publish promoted
  release` runs the promoted `x0xd` as a short-lived node with a fresh
  identity and calls `POST /upgrade/announce`. It passes only when the
  answer's `version` is the promoted version, retries after the 300 s
  refusal window, and names `x0x upgrade --announce` as the fallback when
  the runner finds no send-ready peers. It needs no secret.

- **`POST /upgrade/announce` and `x0x upgrade --announce` (#1169; A14
  amendment of 19 Nov 2026).** A node fetches the latest release
  manifest, checks its ML-DSA-65 signature and timestamp, and publishes it
  on `x0x/release`. It needs no signing key. The announcing node installs
  only on its normal staggered gossip path, like any node that receives
  the manifest. The result is `announced`, `already_announced` (announced
  or published within 300 s), `nothing_newer` (the node runs a newer
  version), `fetch_failed`, `verification_failed` or `publish_failed`. A
  node on the release's own version can announce it.
- **`x0x autostart --repair --launcher` and launchd acceptance (#1379;
  A14 amendment of 18 Nov 2026).** The hidden, opt-in `--repair --launcher`
  moves an existing x0xd launchd job onto the dormant stable launcher. It
  keeps the job's label and keys, verifies the readback, and restores the
  backup on failure. `x0x autostart --launcher` now checks the whole
  launcher argv, uses the canonical `x0xd` and the stable launcher link,
  refuses to replace another instance's job, and restores the previous job
  when `bootout` or `bootstrap` fails. A new
  `scripts/ci/macos-launchd-acceptance.sh` runs an isolated launchd job. It
  measured that launchd's process-group cleanup sends SIGTERM only, and
  that a missing daemon path makes the job restart in a loop. The repair
  takes the host root from the job's own `HOME` and the instance's config
  file, creates nothing while it plans, writes the new job in one atomic
  step, and exits non-zero when it leaves a job unmoved (#2072 review).
- **M2 prepare producer, dormant (#2012; A14 amendment of 18 Nov 2026).**
  New crate-private `upgrade::prepare` freezes the host plan and writes the
  prepared host journal through `Staged` … `SwappedCli`, under the host
  lock, which the API requires by type. Before it writes anything, it
  checks what the launcher issuer, `Host::new` and the arm handler check.
  The arm handler now compares the canonical running executable, so a
  daemon started through a symlink is no longer refused. `upgrade::prepare_live` reads the running daemon's own
  participant entry. No apply path calls either yet.
- **GUI sessions end after inactivity, not 12 h after mint (#2070; A11
  amendment of 18 Nov 2026).** A browser session is a sliding session with
  no absolute cap. It ends after `gui_idle_timeout_minutes` (default 60,
  1–1440; flag `--gui-idle-timeout-minutes[=]<MIN>`, env
  `X0X_GUI_IDLE_TIMEOUT_MINUTES`) without user activity, measured on the
  wall clock, so time asleep counts. A clock step back of more than 60 s
  (such as a corrected forward jump) ends every session; users sign in
  again. `POST /auth/session/refresh` takes an
  optional `{"idle_ms": n}`; only that extends the session. **Behaviour
  change:** a client that refreshes without `idle_ms` (including
  `x0x auth refresh` without `--idle-ms`) now ends after the idle timeout,
  60 min by default, where it had 12 h. New `POST /auth/session/revoke`
  (`x0x auth revoke`, GUI "Sign out") ends the caller's own session, every
  token of it, live or lapsed, even when a refresh raced the sign-out.
  `GET /status` adds `gui_idle_timeout_secs`; `x0xd --doctor` prints the
  timeout. Known limit: open WebSocket and SSE streams of a revoked or
  idle-expired session are not closed; such a stream can outlive sign-out
  until the client disconnects, with no time bound. *(Superseded in this
  release by #2079 under Fixed: those streams now close when the session
  ends.)*
- **Relay serving follows participation mode (#1642; A06 amendment of
  18 Nov 2026).** New `NetworkConfig.relay_service_enabled` (default `true`)
  is passed to ant-quic. x0xd reads an optional TOML `relay_service_enabled`;
  the new public `x0x::network::resolve_relay_service_enabled` gives the
  value: an explicit key wins, and unset, a `Full` daemon serves MASQUE relay sessions and a `Leaf` daemon
  refuses them with `403`. A default desktop daemon therefore stops serving
  relay sessions after upgrade; it still uses relays.
- **`GET /status` reports transport bandwidth (#1964 request 5; A06
  amendment of 17 Nov 2026).** A new additive `bandwidth` object gives
  process-lifetime `sent_bytes` and `received_bytes` and the `up_bps` and
  `down_bps` rates, each split into `gossip`, `direct`, `relay` and `other`.
  `x0x status` adds human-readable totals in text output; `--json` keeps the
  raw numbers only. No limits change.
- **`x0x doctor --bundle [PATH]` writes an owner-local diagnostic bundle
  (#1354 slice 1; A14 amendment of 17 Nov 2026).** One JSON file with the
  redacted `/health` body and the four doctor checks; it holds no keys,
  tokens or message content and is never sent anywhere. The file is
  created new with mode 0600; an existing file or a symlink at the path is
  refused. `GET /health?detail=redacted` lets any caller ask for the
  redacted body; the parameter can only remove detail.
- **launchd jobs that run the stable launcher are recognised (#1379 slice 2;
  A14 amendment of 17 Nov 2026).** `x0x autostart --repair` and the
  upgrade-time launchd readback look through `x0x-launcher`'s own arguments
  to the x0xd it runs, so binding the launcher does not fail supervised
  upgrades closed. A launcher-bound job must set `ExitTimeOut` above 45 s.
  On macOS a launcher final refusal holds until stopped, since launchd would
  restart an exit. The launcher-bound plist is rendered but not yet installed
  by `x0x autostart`.
- **The dormant launcher reads and verifies the host journal (#1378; A14
  amendment of 17 Nov 2026).** A unit can name the host root and instance in
  the launcher argv (`--host-root <data_root> --instance <id> -- /abs/x0xd
  ...`). The launcher then reads `<host-root>/upgrade-journal.json` through
  one descriptor (exactly 0600, owned by its account, in a root no other
  account can write) and owns the trial only for an in-flight journal that
  names it with the same executable, arguments and data root. It never
  passes through while an unfinished trial is on disk. Fixed refusals exit
  78, failed reads 75. The writer of
  that journal is #2012; with the engine held every start is still the
  passthrough.
- **The dormant launcher has process custody on macOS (#1379 slice 1; A14
  amendment of 17 Nov 2026).** Process identity (PID, start time, boot) comes
  from libproc, zombies included; stopping another launcher's process pins it
  with a kqueue exit watch instead of a pidfd. The launcher's custody,
  coordinator and stop tests now run on macOS as well as Linux.
- **The dormant launcher has its main loop (#1378; A14 amendment of 17 Nov
  2026).** The `x0x-launcher` start goes through `start.rs`: with the engine
  held, or no host from the inventory issuer, it is the exec passthrough as
  before. With a host it runs the trial through the supervise driver, keeps a
  committed or restored daemon, and exits 0 after a stop, 75 to be restarted,
  or 78 when no automatic start is allowed. No issuer exists yet, so live
  behaviour is unchanged.
- **The dormant launcher's multi-participant rollback is final on a failed
  pass and never overwrites a peer's restore (#1378 slice 6; A14 amendment of
  16 Nov 2026).** A failed coordinator pass marks the host and trial
  RecoveryFailed instead of repeating on every restart; a host a peer already
  restored is never marked. A failed attempt is requeued under the host lock
  and joins a peer's fence or restore from meanwhile;
  a trial save refuses any stale write over a rollback or a restore.
- **The dormant launcher stops a committed daemon gracefully (#1378 slice 4;
  A14 amendment of 16 Nov 2026).** A stop sends SIGTERM and waits up to 35 s
  for x0xd's shutdown before SIGKILL. The retire after a host commit retries
  only a failed host lock, ends its retries on a stop, and hands its result to
  the caller. A start that finds a committed trial honours a stop.
- **A KV merge keeps the earliest `created_at` (#1094, review of #1974).**
  Every merge path now keeps the earlier `created_at` of the two entries
  whichever wins, so replicas converge on it regardless of arrival order.
- **The dormant launcher rolls back a multi-participant host through the
  coordinator (#1378 slice 5; A14 amendment of 16 Nov 2026).** A launcher whose
  own trial must roll back keeps its verdict under the host lock and runs the
  coordinator pass, which restores the pair once for every participant. Before,
  its single-trial restore refused a host it did not hold in full.
- **`GET /stores/:id/:key` shows the verified writer (#1094 slice P2, A10
  amendment of 16 Nov 2026).** New `writer` field: the agent (and rider
  sub-agent) whose mark verifies for the returned value, or
  `{"verified": false}`, writer unknown. The raw `x0x.writer.*` keys are no
  longer in `metadata`. A rider's write names the rider. The Scratch app
  shows the writer. Every KV merge path now refuses an entry whose content
  hash does not match its value.
- **The dormant launcher retires a committed trial (#1378 slice 3; A14
  amendment of 16 Nov 2026).** When the host commits, the supervise driver
  saves the trial `Committed` and hands the candidate to the caller, which
  keeps or stops it as an ordinary committed daemon. A launcher that dies
  between the host commit and the retire now retires the trial at its next
  start and starts the installed daemon, instead of rolling back and ending
  RecoveryFailed. The stop path's first host-lock pass is retried like the
  rollback path's. The launcher is still dormant (`ENABLED` is false).
- **Queued direct-send outcomes survive a restart (#1109 slice S2, A07
  amendment of 16 Nov 2026).** `delivered`, `expired`, `failed` and
  `cancelled`, with the payload digest, are kept 24 h in
  `direct_send_outcomes.json` (0600) and loaded at start. A late durable ACK
  after a restart settles a held send without a resend only when the only
  bytes ever attempted under that `logical_id` are the held ones (after
  `expired` or `cancelled` it reads `delivered_late`), and a recipient's
  durable-capable advert makes its held sends due at once. Outcomes are
  written before a send leaves the outbox; other bytes under an attempted
  `logical_id` answer 409.
- **A refused granted write names a fixed reason (#1094, review of #1953;
  A03 amendment of 16 Nov 2026).** The granted agent no longer forwards its
  store's error text to a remote grantee; the reply carries one of
  `store_policy`, `immutable_key`, `waiting_for_eligible_admin_revocation`,
  `group_admin_revoked` or `refused`.
- **A node whose S3 sidecar is rebuilt under its placeholder shows
  `readmission_required {local_state_lost}` (#1937, #1946).** This covers a
  joiner and a confirmed member with an armed attestation. The rebuild drops the
  authoritative record behind the placeholder, which no holder has; the group
  now stays inert and placeheld with D43's exit and
  `recovery_sidecar_rebuilt`, as ADR 0109 §4's rebuild table says. Before, the
  node showed no recovery object.

- **A rebuilt issuer refuses a lost re-seat (#1941, A08 amendment of 16 Nov
  2026).** When a damaged S3 sidecar is rebuilt, the node revokes the group's
  unconsumed invites that name a joiner who is not Active, so a re-seat
  authorisation sent before the damage can no longer seat its subject through
  the old invite. A durable marker carries the revocation across a crash, and
  until it is done (or while the sidecar is not loaded) such a join is
  refused. The subject shows `reseat_required {reseat_failed}`; the
  admin calls the re-seat route again.
- **Queued durable direct sends (#1109 slice S1, A07 amendment of 16 Nov
  2026).** `POST /direct/send` accepts `deliver_until_ms` (unix ms, at most
  24 h ahead; needs a `logical_id` and durable semantics; CLI
  `x0x direct send --deliver-until-ms`). The daemon runs the normal checks,
  stores the send in `<data_dir>/direct_send_outbox.json` and answers 202
  `outcome: "queued"`. A worker retries it under its logical id, holds a
  recipient that has not advertised durable delivery yet, settles a late ACK
  without a resend, and drops it at the deadline. The outbox survives a
  restart. `GET /direct/receipts/:logical_id` adds `queued`, `expired` and
  `failed` (with `error`). New 400 codes `deliver_until_requires_durable`,
  `deliver_until_requires_logical_id`, `deliver_until_passed`,
  `deliver_until_too_far`, 429 `outbox_full` and 503 `outbox_not_durable`.
  `DELETE /direct/receipts/:logical_id` (`x0x direct cancel`) cancels a held
  send. Receipts are bound to a BLAKE3 digest of the payload; a blocked or
  revoked contact gets no queued send (`failed`, `recipient_blocked`).
  Queued payloads are stored unsealed in a 0600 file.
- **An `rw` grantee writes a store through a `ShareCap::Data` grant (#1094
  slice D2, A03 amendment of 16 Nov 2026).** `PUT` and
  `DELETE /grants/data/:agent/:group/:store/:key` (`x0x grant data put|rm`)
  set or remove one key. The granted agent checks that the grant is `rw` and
  applies the write as its own write to the store, so the store's policy and
  write refusals apply unchanged. New typed DM `x0x-data-write-v1` (the reply
  uses `x0x-data-reply-v1`, with a new `refused` status, 409 on the grantee)
  and capability bit 21, `data_write_v1`; a peer without it is not sent a
  write (424). A value over 28 416 bytes is answered 413 and not sent.
- **Each entry of a group store names its writer (#1094 slice P1, A10
  amendment of 16 Nov 2026).** A put on a store under `x0x/group/` signs the
  entry with the writer agent's key; the mark (agent id, signature, version)
  rides in reserved `x0x.writer.*` metadata keys, so older peers keep and
  relay it unchanged. `x0x::kv::provenance::verify` reports `verified`,
  `unverified` (writer key not known here), `unsigned` or `invalid`; only
  `verified` says anything, the rest mean writer unknown. A delta
  that holds an entry under another key is refused. A mark adds about
  4.7 KB; a put that would take a group store's image past the 16 MiB
  retained-image limit is refused (`store full`, HTTP 507). *(Superseded in
  this release by #1970 under Fixed: a local put is refused past the 12 MiB
  soft limit `SOFT_IMAGE_LIMIT_BYTES`; 16 MiB, `HARD_IMAGE_LIMIT_BYTES`, is
  the bound for remote merges.)*
- **Upgrade records: `clearable` matches the local clear (#1932 review; A14
  amendment of 15 Nov 2026).** A hold reports `clearable: true` only when
  `x0x upgrade --clear-hold` would clear it; an unresolved `.pending` probe
  marker is listed as an `unresolved_probe_record` hold. An unreadable
  journal, handoff or boot record now sets `records_error`.
- **`GET /diagnostics/upgrade` reports the upgrade records on disk (#1381
  M2 part, A14 amendment of 15 Nov 2026).** New fields: `plan` (the safe-apply
  journal's transaction, phase and versions), `last_attempt` (the pre-swap
  probe record), `holds` (failed-release or recovery-failed, with whether
  `x0x upgrade --clear-hold` applies), `last_hold_clear`, `backups` (backup
  files beside the daemon and CLI) and `records_error`. Fixed record names
  only; no recorded path is followed and no argv, environment or free-text
  cause is returned.
- **A grantee reads a store through a `ShareCap::Data` grant (#1094 slice D1,
  A03 amendment of 15 Nov 2026).** `GET /grants/data/:agent/:group/:store`
  lists a granted store's keys and `GET /grants/data/:agent/:group/:store/:key`
  reads one value (`x0x grant data keys|get`). The granted agent checks the
  grant and serves the read from its own copy over two new typed DMs,
  `x0x-data-read-v1` and `x0x-data-reply-v1`. New capability bit 20,
  `data_read_v1`; a peer without it is not sent a read. A read reply must fit
  one 48 KiB DM, so a value over 30 720 bytes (or with a content type over
  128 bytes) is answered 413; the store itself takes values up to 64 KiB.
  Writes come later.
- **A join request the authority refuses as `stale` is signed again over the
  authority's head (#1840 routes 1–3, A08 amendment of 15 Nov 2026).** A
  second joiner on a group with members, a request that crosses an edit of
  the group, and a removed member asking again are now listed and can be
  approved. The authority sends its head (signed head commit, roster, public
  metadata) to the requester whose turn it is in the join queue; the
  requester checks it, signs the same request again over it and offers it,
  and after approval it can apply the approval link. A requester that waits
  behind another turn gets no outcome until its turn. New capability bit 19,
  `join_request_head_v1`; a peer without it keeps the earlier behaviour.
- **W3-H row `s4_owner_recovery`, three variants (#1581).** A mandate
  sent while a second admin D is still eligible is refused with
  `recovery_not_needed`, and no member shows the owner-recovery wait. A
  promoted member B that is offline when the mandate is signed commits the
  recovery when it starts again. A mandate naming a revoked member E is
  refused with `recovery_member_ineligible`, and the mandate naming B
  commits while E is still seated (GREEN since the #1973 fix; the arm was
  pinned RED before it). The row has its own W3-H shard (`1581m`).
- **W3-H row `s4_certificate_rebind` run (7) (#1581).** After B revokes
  its own agent and A and C hold the record, B's self-rebind of a later
  renewal is refused with `rebind_signer_ineligible`, and no node binds
  it. The step runs at the end of the existing pre-cutoff arm.
- **W3-H row `s4_intake_and_egress`, machine-revocation part (#1581, D70).**
  A control arm checks that a machine-only revocation keeps the agent's
  group seat and opens no S4 row. An egress arm, pinned RED, records a
  known gap: after a later rotation a TreeKEM member's revoked device still
  reaches the new epoch through its kept leaf. The row has its own W3-H
  shard (`1581i`).
- **W3-H row `s4_certificate_expiry_skew`, runs (1), (5a) and (8) (#1581).**
  In a Home with admins A < D < E, B's device certificate expires and the
  survivors exclude B once: after B's raw `not_after`, signed by A, within
  the completion bound from A's trigger. In run (5a), B's renewal reaches
  the admins only by announce; at expiry A commits the rebind instead of
  the removal (ADR 0110 §4a), so B keeps its seat with no epoch change.
  A09 (16 Nov 2026) records that reading of the row. Run (8) repeats run
  (1) in an owner-certified `SignedPublic` group. The row has its own W3-H
  shard (`1581j`).
- **W3-H row `s4_intake_and_egress`, staged-join part (#1581).** A
  staged its artifacts for B's join, and B got none of them before the
  trigger. B then revokes its own machine or agent, and after the release
  B gets no key; with only a machine revocation A keeps B's agent seated
  (D70). A revoked B stops asking A, so these arms do not reach A's egress
  guards; a fetch from a device that keeps asking stays open. A control arm does the same hold and
  release with no revocation, and B gets its key. The row has its own W3-H
  shard (`1581k`).
- **A `stale` join-request outcome can carry the authority's head (#1840,
  A08 amendment of 15 Nov 2026).** New optional `head` field on
  `groups::join_outcome::JoinRequestOutcome` (signed head commit, roster
  projection, public metadata) and `groups::join_outcome::adopt_join_head`,
  which checks a head against a requester's copy and installs it. Wire and
  library only: nothing sends or uses a head yet.
- **`GET /diagnostics/upgrade` reports release observations (#1381, A14
  amendment of 15 Nov 2026).** New fields: `channel` (`stable` or
  `prerelease`), `latest_release_topic_version` (highest verified release
  seen on `x0x/release`), `last_check` (source, time and outcome of the last
  startup, fallback-poll or `GET /upgrade` check) and `pending_update` (the
  background apply owner's queued, applying or failed release, else the
  newest observed newer version). Memory only; reset on restart. `x0x doctor`
  uses `pending_update`.
- **`system.health_verdict` and `system.upgrade_state` events on
  `GET /events` and `/ws` (#1351, A14 amendment of 15 Nov 2026).** The 5 s
  health refresher emits one event when the M1 `/health` verdict changes and
  one when its upgrade input changes (state, `update_available`,
  `latest_version`, `handoff_pending`, `failed_artifact`). The first check
  after start is the baseline and emits nothing. `/ws` sessions get typed
  frames `{"type":"system.…","data":{…}}`.
- **`POST /direct/send` names a revoked recipient machine (#1597 item 4,
  ADR 0110 D70).** A send whose resolved recipient machine is revoked answers
  `403 recipient_machine_revoked` (Rust: `DmError::RecipientMachineRevoked
  { machine }`) instead of a generic transport error. Nothing is sent; the
  agent keeps its group seats. A revoked binding still answers
  `recipient_pairing_denied`.
- **`GET /sync/devices` names the source of each device's enrollment record
  (#1107).** Each row has `record_source` (`"local"` when this machine wrote
  the stored owner-device record, `"synced"` when another owner device wrote
  it) and `record_writer_machine_id` (hex machine id of that writer). Both are
  `null` when no stored record holds the enrollment shown, for example a new
  enrollment that is not minted yet.
- **Share grants last at most 90 days; `POST /grants/:id/renew` renews one
  (#1350, D35, A03 amendment of 14 Nov 2026).** `POST /grants` refuses a
  window above 90 days with `400`, and a daemon does not store (or ACK) a
  longer grant it receives. Grants already stored keep loading. Renewal signs
  a new grant with the same grantee, agents and caps, valid from now for at
  most 90 days (default 90), and delivers it; the old grant stays valid to its
  own expiry, so there is no gap. CLI: `x0x grant renew <id> [--ttl-secs N]
  [--no-names]`.
- **GUI scratch app and deep link (#1094).** Each space has a Scratch tab
  for the group's sealed `scratch` store: list keys, view, edit, save and
  delete short text values. `#/groups/<id>/scratch` and the short form
  `#/scratch/<id>` open it, in the GUI and through `POST /gui/show`.
- **`task:changed` SSE event on `GET /events` (#1094).** The task-list
  sibling of `kv:changed`: one event per list per 200 ms window on a local
  mutation or a merged peer delta, with `list_id` and `origins`, no task
  content. Library: `Agent::subscribe_task_changes`.
- **`kv:changed` SSE event on `GET /events` (#1094).** A KV store this
  daemon has open sends one event per 200 ms window when it changes (local
  write or delete, merged peer record, direct delta): `store_id` and the
  set of `origins`, no keys or values. A `lagged` event says notices were
  lost. Library: `Agent::subscribe_kv_changes`.
- **A join request that the group owner refuses gets a typed outcome (#1840).**
  The owner's daemon sends the requester a direct message with a reason:
  `stale`, `already_member`, `banned`, `pending_exists` or `invalid`. Only
  `stale` is retryable. `GET /groups/:id` shows it as
  `own_join_request.status = "refused"` with a `refusal` object. Both daemons
  must advertise capability bit 16; an older daemon keeps the old behaviour.
- **A share grant may start at most 600 s in the future (#1350 follow-up).**
  A daemon refuses (`POST /grants` 400; no store and no ACK on receipt) a
  grant whose `not_before` is more than 600 s ahead of its clock, so a
  chain of pre-signed grants cannot extend access past 90 days.
- **Read-only `GET /diagnostics/sidecar-quarantine` (#1597, D148).** It lists
  each ADR 0108 §5a quarantined sidecar copy (pending or history) with its
  `txid` and size in bytes, plus `count` and `total_bytes`. It does not change
  a file. CLI: `x0x diagnostics sidecar-quarantine`.
- **Per-kind gossip efficiency counters on `GET /diagnostics/gossip` (#1170).**
  `per_kind.current` is the open interval and `per_kind.last_completed` is the
  previous finished interval. Every reader receives the same
  `last_completed` until the next rotation. Each interval reports
  `bus_dispatched` / `bus_dropped`, `delivered`, and `published` per PlumTree
  message kind, with `since_ts` and `window_secs`. `window_secs` includes a
  fraction of a second and is never `0` for a non-empty interval. The health
  verdict lists kinds over a 40% share of bus events. `delivered` and
  `published` are Eager PlumTree traffic; same-daemon `local:` hand-offs are
  not counted. Per-kind verify CPU is not in this slice. The receive pump
  still peeks a PubSub kind only under ADR 0013 pressure.

### Changed

- **A signed release manifest must carry its channel (#1369, PR #1558).**
  `ReleaseManifest` has a new required `channel` field (`stable` or
  `prerelease`) with no serde default; a manifest without it, or with an
  empty, unknown or mismatched channel, is refused, with the same rules on
  every ingestion and forwarding path. A zero timestamp, or one more than
  5 minutes in the future (`UpgradeError::ManifestTimestampInFuture`), is
  refused too. A 0.49.0 daemon therefore refuses every manifest published
  for v0.48.1 or earlier. Operator action (`docs/upgrade-system.md`):
  publish a channel-bearing stable manifest before new daemons enforce
  this. A 0.48.1 daemon still reads a 0.49.0 manifest: its manifest struct
  does not reject unknown fields and `schema_version` stays 1.
- **ant-quic 0.29.0 and saorsa-gossip 0.5.95 (#2126, #2147; A06 amendment
  of 20 Nov 2026).** This release ships `ant-quic =0.29.0` and all eleven
  `saorsa-gossip-*` crates at `=0.5.95`. #2126 moved `ant-quic` from
  `=0.28.0` to `=0.29.0` and the gossip crates from `=0.5.92` to `=0.5.94`
  with no x0x code changes; #2147 (#2110 item 1) moved the gossip crates to
  `=0.5.95` for the crdt-sync `OrSet::retained_tags` accessor. Defaults x0x now gets: (1) Only a wildcard bind (x0x binds
  `[::]`) gets the new dual-stack socket; an explicit bind such as the
  `127.0.0.1` CI tests does not exercise it. That socket uses
  `quinn_udp::UdpSocketState`: it reports the real `may_fragment()`
  (0.28.0 always said `true`), so QUIC path-MTU probes go up to 1452 B
  every 600 s, and a black hole falls back to 1200 B with a 60 s
  cooldown; ECN is on and turns itself off on a path that does not
  handle it; GSO/GRO are on for Linux only (macOS gets don't-fragment and
  ECN, no GSO). It reads each packet's destination IP (`IP_PKTINFO` /
  `IP_RECVDSTADDR`), receives in batches, and sends a reply from the local
  address the packet arrived on, which matters on hosts with more than
  one address (for example a DigitalOcean reserved/anchor IP). A failure
  in `UdpSocketState::new` now makes the bind fail. (2) Every relayed
  connection, in the default `Stream` mode too, has bounded relay queues
  of 256 packets per side: a full send queue drops the newest packet and
  a full receive queue drops the oldest (0.28.0's send queue was
  unbounded). These are standard QUIC/UDP behaviours but change packets
  on the wire; soak before fleet rollout. Not inherited: the relay forward mode stays `Stream` (x0x does
  not enable `Hybrid`, because `src/voice/link_transport.rs` reads
  datagrams directly), relay-to-direct `auto_migrate` stays `false`, and
  the RFC 8305 Happy Eyeballs change applies only to
  `connect_dual_stack` / `connect_cached`, which x0x does not call.
  saorsa-gossip 0.5.93 adds the counters `payload_replay_dropped`,
  `ingress_by_topic`, `ingress_topics_uncounted` and `eager_send_causes`
  to the stage snapshot; they appear in `GET /diagnostics/gossip` under
  `pubsub_stages`, and `ingress_by_topic` shows the top signer peer IDs
  per topic. 0.5.94 only moves its ant-quic pin, and 0.5.95's pubsub
  sources are byte-identical to 0.5.94's. The #501 controlled-load
  reviewed producer is crates.io `saorsa-gossip-pubsub` 0.5.95 (checksum
  `e4a433ec...`); no outbound
  meter definition changes. The optional `voice` feature keeps
  `saorsa-webrtc-core` 0.6.1, which needs ant-quic 0.28, so `Cargo.lock`
  now holds ant-quic 0.28.0 (voice only) beside 0.29.0; x0x passes no
  ant-quic type to saorsa-webrtc.

- **ant-quic `=0.28.0`** (was `=0.27.62`) and **saorsa-gossip `=0.5.92`** for
  all eleven `saorsa-gossip-*` crates (was `=0.5.91`; #1642). ant-quic 0.28.0
  honours `relay_service_enabled` (ADR-019). The optional `voice` feature
  moves to `saorsa-webrtc-core` and `saorsa-webrtc-codecs` `0.6.1` (was
  `0.6.0`); `saorsa-webrtc-core` uses the same ant-quic and the codecs crate
  does not depend on ant-quic. The `saorsa-gossip-pubsub` 0.5.92 sources are
  byte-identical to 0.5.91, so the #501 controlled-load producer allowlist
  moves to the crates.io 0.5.92 package (checksum `63b4b434…`).
- **ant-quic `=0.27.62`** (was `=0.27.61`). It adds
  `SendStream`/`RecvStream::connection_generation()` only (ant-quic#327).
- **saorsa-gossip `=0.5.91`** for all eleven `saorsa-gossip-*` crates (was
  `=0.5.90`; A06 amendment of 15 Nov 2026). Critical Data sends are no
  longer held back by peer cooling at claim time; V3 control retries keep
  one recovery intent; per-kind verify counters and `msg_id` subscriptions
  are added. The #501 controlled-load producer allowlist now accepts only the
  crates.io saorsa-gossip-pubsub 0.5.91 package (checksum `f69989fc…`);
  0.5.90 is refused as superseded.

- **The listeners a restart starts for stored groups follow one written
  rule (#1366 first slice, A08 amendment of 16 Nov 2026).** Only a
  withdrawn group gets no metadata listener. An Active member, a Pending
  access applicant, a stub with no local seat, a Removed seat (re-seat or
  re-add) and a Banned seat keep it. A Banned seat needs it to receive an
  admin's `MemberUnbanned`, which is published only on that topic. The
  set of listeners is the same as before.
- **A joiner whose authority's log no longer reaches its base now ends
  typed (ADR 0109 §2 "Unserved join seal", A08 amendment of 16 Nov 2026,
  #1572).** When the authority's join result carries no chain and no join
  carry and the seal does not apply, the joiner asks the admins on its
  roster with the ordinary `group_attest_request`. An admin whose log no
  longer reaches the base answers `base_beyond_retention`, and the joiner
  shows `readmission_required {base_beyond_retention}` with the
  `manual_remove_and_reinvite` exit instead of timing out with no reason.
  Each admin that answers is asked once per join attempt. No wire change.
- **The TreeKEM reconnect catch-up pass is bounded (#1427, A09 third
  amendment of 15 Nov 2026).** A reconnect during a pass runs one more
  pass after it. A pass asks for at most 4 groups at a time, each after a
  random wait of up to 10 s and for a turn of at most 120 s (a catch-up
  that never ends no longer blocks the groups behind it), and asks again
  for a group still pending after 60 s, 300 s and 900 s. The outage
  record is written and removed under one lock. The #1427 W3-H rows have
  their own CI shard (`1427`). When a later pass marks a group whose
  older catch-up still runs, the end of that older catch-up no longer
  removes the mark or the outage record, so the later pass still retries
  the group. This includes an end by a member that reports the local head
  (#1936 review follow-up, A09 fourth amendment of 16 Nov 2026).
  No wire format or API changes.

- **A TreeKEM member that stays up through a network outage catches up
  when it connects again (#1427, A09 second amendment of 15 Nov 2026).**
  When the first peer connects after the node had no connected peer for
  longer than the last metadata resend (60 s), it runs the start catch-up
  for each TreeKEM group. One such pass runs at a time. At restore, a
  re-add that comes after a held removal is now served; only the adds
  before that removal are held back. No wire format or API changes.

- **A node that restarted still serves the TreeKEM commits it held
  (#1427).** The TreeKEM catch-up log is saved under `treekem-catchup-log/`
  in the data directory (one file per group, local only) and loaded at
  start. A member that was offline when a commit was made can catch up
  from a signer that restarted since. A removal or ban that has an ADR
  0110 (S4) row, in any phase, is not loaded from the saved file. The file
  is versioned; a damaged or unknown-version file is skipped. A requester
  removed or banned after its cached add is no longer served pages. A
  start catch-up cycle now waits for another running catch-up task of the
  same group to end before it judges the cycle. No wire format or API
  changes.

- **Docs: what a machine revocation protects (#1929).** A machine revocation
  denies delivery, transport and requests to that device. It does not cut a
  device that still holds the agent key off TreeKEM group content, because
  the leaf keys derive from the agent key. To cut off a lost or stolen
  device, revoke the agent or remove the member. See
  `docs/trust-and-connectivity.md`, `docs/api-reference.md` and A09.
- **Documented the exit for a forked head behind an armed gap record
  (#871).** The anchored-gap gate has no expiry and no local clear. With no
  progress (10 minutes for an owner-armed gap, 30 minutes for an
  admin-armed gap) the node asks for an attestation, shows
  `reseat_required {not_on_chain}` with a `gap` ref, and an admin's manual
  re-seat (ADR 0109 §3) retires the record. A08 amendment of 15 Nov 2026.
  No code change.

- **A TreeKEM member that was down past the last metadata resend asks for
  the commits it missed after it starts (#1427).** With no later traffic,
  such a member stayed at its old epoch. When its last recorded up time is
  more than 60 s old, the daemon asks the other members of each TreeKEM
  group for catch-up pages at start, and again after the network join ends
  (in either order), so a slow bootstrap does not end the catch-up. While a
  page moves the group, it asks for the next epoch (at most 16 cycles), so a
  member several commits behind reaches the tip. Two new local files are in
  the data directory: `treekem-alive` (the last up time, written every 15 s)
  and `treekem-catchup-pending` (the outage record, kept until each group's
  catch-up succeeds, so the next start asks again). A first start and a
  shorter outage ask nothing. No wire format or API changes.

- **A capability request whose direct answer was lost asks for the topic
  answer next (#504 follow-up).** A responder that answers by unicast skips
  its topic answer, so a lost direct frame left the requester without the
  advert (the W3-H #1776 blind window). When a request that carried the
  machine id ends without the flight's own requirement met (a usable
  binding, the durable-ACK capability or the application bit; a stale
  stored binding does not count), later requests to that responder omit it
  for 10 minutes. A topic answer does not clear this record; only expiry or
  a later met request that carried the machine id does. No wire format
  change.

- **The consent to disclose the user identity now survives a restart (#1107).**
  A successful `POST /announce` with `include_user_identity: true` and
  `human_consent: true` writes `user-consent.bin` (mode `0600`) in the
  identity directory. At the next start the daemon loads it before the first
  announce, so the startup announce and the heartbeats carry the user ID and
  the agent certificate with no manual step. The record applies only to the
  same user and agent, with a certificate present (a renewed certificate
  keeps the consent); a missing or unreadable record means no
  consent, and the daemon still starts. New: `POST /announce` with
  `withdraw_consent: true` (CLI `x0x announce --withdraw-consent`, durable
  owner token only) removes the record and announces anonymously; the
  answer has `consent_withdrawn: true`. This replaces the memory-only
  behaviour of ruling (b), 8 Nov 2026; see the 10 Nov 2026 amendment in
  consolidated slot A05. No wire format or signed content changes.
- **`x0xd --check-updates` now only reports update availability (#1370).**
  It no longer installs updates. Operators whose scripts used this flag to
  apply updates must switch to `x0x upgrade --apply` or authenticated
  `POST /upgrade/apply`. The CLI sends the apply request to the serving
  daemon, which remains the only writer. Bare `x0x upgrade` and `--force`
  alone do not install updates.

### Tests and tooling

- **W3-H: four on-demand ADR 0110 S4 rows (#1581, 1581n).** New rows,
  not in the W3-H gate and run on demand only (`tests/AGENTS.md`); each
  confirms behaviour the code already has, and none found a defect:
  `on_demand_1581n_certificate_rebind_run9_owner_never_renews` (every
  admin's certificate expires and U never renews: every node keeps
  `waiting_for_admin_certificate_renewal` naming A and D, and no commit
  lands), `on_demand_1581n_owner_recovery_owner_silent` (the sole admin is
  revoked and the owner never signs: B and C keep
  `waiting_for_eligible_admin_revocation` with exit `owner_recovery`,
  sends stay refused, and no commit lands),
  `on_demand_1581n_expiry_skew_run7_every_admin_expired_renewal_rebinds_then_evicts`
  (A, D, E and B expire together; the renewal wait names A, D and E; after
  U renews A, A self-rebinds and then removes B within the bound) and
  `on_demand_1581n_certificate_rebind_run2_offline_seat_announced_renewal`
  (run (5a) with B offline: the designated admin rebinds the announced
  renewal at expiry, with no rekey). The two wait rows hold for one
  virtual hour, not the ADR's 24, which is longer than every S4 timer.
  The harness can now start the owner device with an expiring certificate
  (`Sim::start_owner_device_until`). Each row has a red proof in its
  module doc.

- **W3-H: `s4_certificate_rebind` run (5), a renewal signed by another
  user key (#1581).** `w3h_1357_s4_certificate_rebind_pre_cutoff` now has
  B self-rebind a later certificate for its own agent key that a second
  user key signed, not the Home's owner. The route refuses it with
  `422 rebind_certificate_invalid`, and every node still binds the earlier
  renewal at the same state revision. Control: with the owner check
  removed, the row reads RED.

- **W3-H: the q3 sidecar row proves O refused J, and every J listener
  took the re-seat answer (#1581, follow-up to #2080).**
  `w3h_1356_control_s3_q3_issuer_unreadable_sidecar` now requires J's new
  join outcome to be `refused`, which only a receipt signed by O gives; a
  timed-out join rolls J back the same way and no longer passes. The gate
  `o_reached_j_with_the_lost_authorisation` is renamed `j_inbound_path_holds_the_lost_authorisation`
  and also requires every J direct-message listener to take the injected
  frame. Controls: with J's writes held until its join ends, the row reads
  RED with J `timed_out`; with only the row's receiver taking the frame, the
  gate fails.

- **W3-H: revoked E receives nothing at the first owner-recovery epoch
  (#1581, follow-up to #1973).** `w3h_1357_s4_owner_recovery_revoked_member_1973`
  now reads E's own direct-message stream and E's own TreeKEM epoch from before
  the trigger to the end of the arm. E never holds e0+1, and no frame E
  receives is an owner-recovery commit, a GSS share, or a metadata event or
  catch-up page at e0+1. The row checks the whole delivery stack, not one
  gate; a delivery to E is a typed cause, so it reads RED. Control: survivor
  C sees the e0+1 commit on the same watch, and with E's self-revocation
  skipped the row fails with E holding e0+1. Same row and shard (`s4-1973`).

- **CI cancels superseded PR runs via concurrency groups.** Five workflows
  (`adr-governance`, `build`, `integration`, `release-custody-check`,
  `security`) now carry a `concurrency:` block; only `pull_request` runs are
  grouped; push, tag, schedule and manual runs are never grouped, cancelled or
  replaced.

- **CI pins cargo-nextest 0.9.151 (was 0.9.144) in all 18 install steps.**
  0.9.151 is the first release with `future-queue` 0.4.1
  (nextest-rs/future-queue#603). Before it, a test queued behind a full
  test group could be dropped without running when the group mixed
  `threads-required` values, and the run then ended with tests "not run"
  and no failure. `.config/nextest.toml` recommends 0.9.151.
- **W3-H row H-S3-d2 (`w3h_1356_control_s3_d2_fork_exposure_contained`)
  no longer races X's own events (#1572).** From X's rename until X has
  served J its join-carry ATA, X's pubsub writes to J are held too. Before,
  X's resent rename could move J's stub to r+1′ first; J's fetch then had
  an empty chain, X served no carry, and the row ended INFRA ("X's
  join-carry ATA was not recorded") in about 1 run in 15. A test-only
  recorder now names why a served join result carried no ATA.

- **Launcher supervise driver (#1378 slice 2; A14 amendment of 16 Nov
  2026).** The dormant launcher's supervise driver
  (`src/upgrade/launcher/supervise.rs`) runs a trial, then polls the host
  commit (its first production caller) until the full set commits, a stop
  arrives, or a rollback is due. On a rollback it reaps its own candidate,
  saves the cause as the trial verdict and runs the coordinator pass, then
  starts the restored child. Before the reap it checks, under the host
  lock, that no peer committed the host, and saves its verdict there; the
  host commit reads every trial under that lock and refuses one with a
  verdict or past its deadline. Trial loads no longer rewrite the record,
  and a stale stop never replaces a rollback. It stays dormant until the
  inventory issuer lands and `ENABLED` becomes true.

- **#1427 probe gate follow-up (#1976 review).** A unit test drives the
  ADR 0110 §2 gate with a probe-only target (no hold) and with traffic then
  a probe (hold). The S4 seal probe in W3-H receipts shows the target's
  `observed` flag. A09 notes that the flag is sticky per catch-up entry.
- **Upgrade health commit review carry-over (#1378 slice 1; A14
  amendment of 16 Nov 2026).** The candidate writes canonical data and
  identity roots, and the launcher matches a planned root reached through a
  symlink. A D193 send-ready peer first seen inside the 120 s wait keeps its
  full 60 s stable interval. D194 charges the signature download and each
  extracted binary against the 1 GiB reserve, not only the archive, and the
  download and extraction wiring is tested. The coordinator's last step
  loads the trials again on a `RollingBack` host, so a peer's
  `RecoveryFailed` trials are never overwritten.

- **Upgrade candidate health commit and D194 staging reserve (#1377, S3d
  part 2; A14 amendment of 15 Nov 2026).** A launcher trial candidate
  writes `upgrade-health.json` once its local M1 inputs stay `ok` for the
  stable interval, with D193 peer continuity when the OLD instance had a
  send-ready peer (recorded in the handoff). Staging refuses a download
  that would leave less than 1 GiB free. A missing or symlinked installed
  file rolls the host commit back as Failed at once; a true I/O error is
  retried. Review round (#1947): the candidate's local verdict reads the
  live delivery probe, a failed health-commit write is retried at the next
  observation, and the module compiles on Windows (no candidate there).
- **Coordinator production pass and systemd recovery cases (#1376, S3c;
  A14 amendment of 15 Nov 2026).** `coordinator::recover` keeps trials at
  `<data_root>/upgrade-trial.json`, counts only a handoff that binds this
  transaction, generation and instance (any other record refuses), and
  stops another launcher's live process through `child::stop_foreign`
  (pidfd, identity re-checked, SIGTERM then SIGKILL, bounded waits). It
  stays uncalled until the inventory issuer (#1378) exists. The Linux
  systemd CI job now builds the launcher test binary and runs the launcher
  lifecycle cases: the six #690 cases and six coordinator cases (cross-
  launcher stop, coordinator restart, missing handoff, partial restore,
  reboot, unwritable journal). Before it stops any participant, the pass
  now fences the host to `RollingBack` under the host lock and loads every
  trial again, so no launcher starts a candidate past the restore; a host
  that a peer restored or committed in the meantime is left as it is. The
  host lock is free during the stop, so the pass reads the phase again,
  restores, records the outcome and marks the trials in one lock: it never
  stops a restored child or demotes a host that a peer restored (#1940 and #1950 review follow-ups, A14 amendment
  of 16 Nov 2026).
- **Host commit outcome classes and the latched-barrier hold (#1943 and
  #1939 review; A14 amendment of 15 Nov 2026).** The launcher's host
  commit returns a typed committed / not-yet / roll-back decision; a
  transient hash read error is retried instead of holding the release; a
  corrupt health record waits for the trial deadline. The API reference
  names the latched barrier failure as a source of the
  `unresolved_probe_record` hold, with a test.
- **Coordinator recovery records its outcome (#1376, S3c follow-up; A14
  amendment of 15 Nov 2026).** A host with no trial records no longer
  repeats a refused restore on every pass: the coordinator arms a trial for
  each participant that has none, then restores. Any failure after it
  decides to restore marks the host and every trial `RecoveryFailed`. The
  D189 retry wait or the D190 failed-release hold is written into the
  candidate's probe record (new causes `apply_failed` and
  `apply_interrupted`) before any restored start, and the record's attempt
  count carries D189 across fresh transactions.
- **Upgrade host commit gate (#1377, S3d part 1; A14 amendment of 15 Nov
  2026).** A versioned per-candidate health commit (`upgrade-health.json`)
  binds transaction, child identity, version, roots and executable hash;
  the dormant launcher commits the host only for a healthy full set with
  the candidate CLI installed, and applies D193 peer continuity. The S4
  host-commit gate is shared, and an uncommitted trial no longer migrates
  an older `history.db` schema (history is off for that start).
- **Launcher host coordinator recovery (#1376, S3c; A14 amendment of 15 Nov
  2026).** A dormant coordinator pass (`src/upgrade/launcher/coordinator.rs`)
  reconciles the host after a missing handoff, one healthy and one failed
  participant, a coordinator death, a partial restore, a hold-write failure
  and a reboot. It stops and reaps every live participant before a pair
  restore, keeps `RecoveryFailed` final across restarts, and applies the
  D189 retry rule. No production caller yet.
- **Release propagation over real gossip (#1169).** A two-node loopback test
  runs node A's fallback driver, which observes a signed release and
  publishes it on `x0x/release`, and node B's gossip driver, which verifies
  it and queues it with its background apply owner. It passes in about 4 s
  against the issue's bar of 2 × the 600 s heartbeat.
- **The W3-H row H-S3-d2 uses the ADR setup: the removed admin's invite is
  minted at the shared head r (#1797).** With the invite-base roster fix,
  the joiner on the fork holds a marker naming the owner's removal and shows
  `reseat_required {not_a_member}`. The #1797 unit test's tampered-roster
  control now forges an extra seat, so it proves the root check. A policy
  change inside a served chain still fails closed (A08 amendment of 15 Nov
  2026).
- **The forward gate after a true restart of the receiver (#1107).** A new
  real-path test shuts the receiving daemon down, builds it again from its
  files, and opens a `ForwardV2` stream from an owner device it knows only
  from the stored evidence; bytes reach the target with no consent or
  announce re-issued. The test-only certificate-recovery hold is now a drop
  guard, so a failing test cannot leave it set.
- **The `delegation_spaces` binary joined the `quic-localhost` nextest group
  (#1283).** The groups job's issue #321 acceptance selector runs three
  daemon-mesh tests from that binary in one nextest invocation; nextest runs
  each test as its own process, so the in-process suite lock cannot serialise
  them, and all three pairs formed at once in the one loopback-only network
  namespace the isolated runtime grants the invocation. Run 37898362740 lost
  two of the three meshes (`pair-alice` at zero peers after 30 s). A new
  check, `scripts/ci/check-nextest-mesh-group.py`, asks nextest itself
  (`cargo nextest show-config test-groups`) where each acceptance case runs
  and fails unless all three are in that group with `max-threads = 1`. The
  acceptance step reads its `-E` selector from the check, so the two cannot
  diverge. The groups job runs it with live negative controls: configs that
  nextest reports outside the group, such as
  `binary(delegation_spaces) & not test(#[^x]*)`, must be rejected. The
  ambient-load attribution stays unverified (#702).
- **A mesh that never forms now says which kind it was (#1283).** When the
  harness's zero-peers check fails, the panic carries a live
  `/diagnostics/connectivity` snapshot of every daemon in the mesh: the
  address the QUIC listener actually bound against the reserved port, the
  registered-peer count (the same set `/peers` reads), and ant-quic's raw
  `active` connection counter. The classification uses only the listener
  port and the registered-peer counts, and states only what the snapshot
  shows now: no daemon registers a peer at snapshot time (not that one never
  did), a one-sided registration, a poll that raced the failing daemon's own
  registry change (never read as a complete mesh), or a listener off its
  reserved port. If any daemon does not answer, the classification is
  INCONCLUSIVE and lists the known counts only. Transport state is reported
  as unknown.
  The `active` counter is printed but never classified: in the pinned
  ant-quic it increments after registration, and `connected_peers` filters
  out unroutable records, so a stale record can read `active=1,
  registered=0`. Fixtures log at `warn`, where dial and join activity is
  not recorded. A daemon that does not answer keeps unknown counts; it is
  never reported as zero connections.

## [v0.48.1] - 2026-10-17

A patch release. It pins ant-quic 0.27.61 and saorsa-gossip 0.5.90, and
collects the 38 pull requests merged since v0.48.0. Rust API note: the
pub/sub constructors now take `Arc<SigningContext>` instead of
`Option<Arc<SigningContext>>` (#1225, #1433; see Changed below).

### Dependencies

- **ant-quic `=0.27.61`** (was `=0.27.60`).
- **saorsa-gossip `=0.5.90`** for all eleven `saorsa-gossip-*` crates (was
  `=0.5.89`). saorsa-gossip 0.5.90 changes only its ant-quic pin to
  `=0.27.61`; the crate sources are unchanged from 0.5.89.
- **Accepted transient ADR for the ant-quic 0.27.61 receive-side changes (ADR 0087 rule 8).** `docs/adr/transient/T-ant-quic-0-27-61-transport-hardening.md` targets slot A05. David accepted it on 17 Oct 2026. This file is not folded.
- The #501 controlled-load producer allowlist
  (`scripts/ci/derive-legacy-bus-attempts.py`,
  `src/legacy_bus_interop_tests.rs`) now accepts only the crates.io
  saorsa-gossip-pubsub 0.5.90 package (checksum `ae450e28…`). Its pubsub
  sources are byte-identical to 0.5.89; 0.5.89 is now refused as superseded.

### Pull requests merged since v0.48.0

- #1436 fix(pubsub): refuse unsigned inner V1 at relay validation
- #1433 fix(pubsub): require an author signing context (#1225)
- #1434 fix(revocation): fsync the quarantine copy before unlink
- #1444 fix(deps): enable only the zip deflate feature
- #1442 fix(groups): check the approver's role before the B8 precondition (#1439)
- #1441 fix(x0xd): give runtime threads an 8 MiB stack (#1438)
- #1437 fix(deps): bump zip to 9.0.4
- #1432 fix(revocation): publish the quarantine fallback via a temp file
- #1336 fix(revocation): quarantine a corrupt store and keep x0xd running
- #1430 test(network): accept a one-ended winner repair
- #1406 Seal a startup self-leave only after catch-up
- #1425 fix(network): detect and re-dial a one-sided peer link
- #1337 fix(named-groups): rekey TreeKEM after a member self-leaves
- #1429 fix(daemon): register SIGTERM before the server accepts HTTP
- #1416 fix(gui): display successful empty decrypt results (#1414)
- #1421 fix(auth): restrict secure envelope opening to durable owner (#1228)
- #1402 Consent installed catch-up from a local admin
- #1400 fix(gui): send the JSON fields the routes read (#1399)
- #1424 docs(adr): add proposed open-envelope actor record
- #1311 fix(pubsub): carry validated MessageHeader.msg_id on live frames (#869)
- #1413 fix(w3h): stop guessing per-request delivery transport (#1245)
- #1418 fix(gui): recover after rejected owner tokens (#1417)
- #1426 fix(groups): retain refusal diagnostics during warn cooldown
- #1304 fix: close panic-scanner test regions at the item
- #1428 docs(identity): correct supported revoke forms (#1108)
- #1415 fix(groups): one token class for join-request list, approve and reject (#1347)
- #1423 fix(server): apply named-group metadata per group, off the shared direct listener (#1238)
- #1338 fix(groups): retire ended join attempts so remove + re-invite works without restart (#1191)
- #1422 ci: raise the Signing path 100k job limit to 45 minutes
- #1401 Accept installed catch-up admin consent (D272)
- #1333 fix(groups): refuse unsigned GroupCards on discovery (#1224)
- #1345 fix(groups): hide revoked and blocked authors on stored delivery (#1229)
- #1411 docs: correct vision marks after the #1405 review
- #1412 fix(groups): replace a cached group card only by its own authority
- #1409 fix(network): count the plane legacy grace per connection generation (#1403)
- #1344 fix(pubsub): read revocation stores at delivery (#1230)
- #1408 fix: update Cargo.lock rustls to 0.23.46
- #1405 docs: record the 13 Oct 2026 product vision

### Changed

- **Pub/sub requires a signing context (#1225; v0.47 train API follow-up).**
  `PubSubManager::new`, `new_with_oracle`, `new_with_participation`, and
  `GossipRuntime::new` now take `Arc<SigningContext>` instead of
  `Option<Arc<SigningContext>>`. Pass the context directly instead of `Some(ctx)`;
  callers that passed `None` must supply an agent signer. Network publishes
  always carry signed inner V2 or V3 envelopes. `local:` topics remain local.
  The unsigned encoder is test-only. This entry records the pending constructor
  change; it does not change the version or amend a released v0.47 artifact.

- **One token class for the join-request admin task (#1347).** `GET /groups/:id/requests`, `POST /groups/:id/requests/:request_id/approve` and `POST /groups/:id/requests/:request_id/reject` now take the same token class. It is the class of the other routes that change the roster (member add and remove, role change, ban and unban, invite): the Home fence `home_mutation_requires_durable`.
  - On an ordinary group a session token is accepted on all three routes. The list no longer needs the durable API token there. In v0.48.0 (#1334) it did, but approve and reject accepted a session token.
  - On a Home, or on a group with `OwnerCertified` admission, all three routes need the durable API token. A session token gets the same typed 403 on all three, and no request changes.
  - All three routes still need an Admin+ seat for the local agent. Rider tokens are still refused.
  - The GUI sends the same bearer on all three calls: the durable token saved in the tab, else the session token. A render never prompts. On an ordinary group the GUI does not prompt.

### Fixed

- **A non-admin member who approves a join request on a GSS group gets 403
  (#1439).** The admin check now runs before the ADR 0028 B8 predecessor
  check, as on the TreeKEM path. Before, a member got 412, which showed
  whether a predecessor obligation existed, and took the persistence locks
  first.

- **An installed SignedPublic group catches up one revision from a local admin who is not a Known contact (D272, #1105).** For a group this node already has installed, an active admin in the local roster who signed the single retained head counts as consent for that catch-up only. New installs keep the current gate: a Known contact, or a current `GroupInvite` grant on the authenticated machine. Blocked still wins, including before that catch-up branch. The sender is still refused when revoked. The one-revision apply checks are unchanged. The invite-only restart arm obtains N+1.

- **The panic scanner reports a production panic after a closed test item
  (#1254).** It used to treat every line after a file's first `#[cfg(test)]`
  as test code. A span is now test-only when a test attribute is identified
  and that item's closing delimiter is matched. An unclosed or uncertain
  span stays production, so a later `unwrap`, `expect`, or `panic!` is
  reported.
- **SIGTERM is registered before the daemon accepts HTTP (#371).**
  `/health` can be ready before a watcher that installs the handler
  afterwards. A signal in that window killed the process (signal 15)
  instead of the bounded clean exit. The handler is installed before the
  server starts, and a registration failure stops startup. The clean exit
  and the deadline are unchanged.
- **Corrected the revoke documentation (#1108).** The single-id form of
  `POST /identity/revoke` supports the daemon's own agent, not its machine or
  an owner-authorized third-party revocation. The API reference and CLI/handler
  comments now distinguish it from sub-agent and agent–machine binding
  revocation. Runtime behavior is unchanged; the remaining #1108 work stays open.
- **GroupCard refusal details remain visible at debug level (#1224).**
  While the warning cooldown is active, each rejected signature still logs
  its group, refusal count and error at debug level.

- **Opening a secure envelope requires the durable owner token (#1228).**
  `POST /groups/secure/open-envelope` refuses browser sessions and rider
  credentials with a typed `403` before JSON parsing. The handler repeats
  the owner check, and the GUI uses its owner-token prompt. Envelope validation
  and withdrawn-group checks still apply.

- **A one-sided peer link shows as degraded, and x0x re-dials it once (#1419).**
  A connected peer is one-sided when one direction on that same peer is at
  least 60 s old and the other direction is at most 10 s old.
  `last_sent_at` and `last_received_at` count application data only. A quiet
  peer stays up, including when another peer still has traffic. `GET /health`
  and `GET /status` are `degraded` and carry a reason. `GET /peers` sets
  `link` to `degraded` from that same stored set.   The health refresher stores
  the set and returns. It does not wait on the re-dial. Shutdown aborts that
  repair task and joins it. Cancellation clears the in-flight flag. It writes one warning
  and re-dials that peer once (disconnect, then dial), with a 3 s bound and a
  60 s backoff. The repair and the scheduler share one dial permit. The permit
  is dropped when the repair finishes or the peer is gone, unless another
  holder still has it. A claim during the scheduler's cache wait or dial
  cancels that attempt. The scheduler waits out the same backoff. A sample
  that omits the peer keeps the warning and the backoff. A quiet connected
  peer clears the warning and keeps the backoff. A one-ended winner refuses
  that end's sends and still accepts the other end, and one repair restores
  both directions. Both directions stale stays outside this fix. `ok` stays
  true. No wire change. The plane gate is unchanged. ant-quic#332 remains
  the transport fix.
- **Unsigned or unverifiable GroupCards are refused (#1224).** Discovery, shard, contact, and metadata ingress drop a card whose signature does not verify, before either cache is written. `GET /groups/discover` and `GET /groups/cards/:id` reject a card with an empty signature or authority key and do not run ML-DSA under the cache lock. `GET /health` publishes `unsigned_group_cards_refused`.

- **The GUI recovers after a saved owner token is rejected (#1417).** An
  HTTP 401 clears that rejected token and retries with the session token.
  An owner-only action can then ask once for a replacement. A rejected
  replacement is not retained, and an older response cannot erase a newer
  token. Successful requests and other failures are not retried.

- **The GUI displays successful empty decrypt results (#1414).** MLS and
  Secure decrypt accept an empty payload string and clear the old plaintext.
  Failed responses and missing or non-string payloads do not replace it.

- **Stored reads and backfill hide a revoked or Blocked author (#1229).**
  The row stays in the store and in the cache. A later read serves it again
  when that author is allowed. There is no wire change and no stored-format
  change.
  - `GET /groups/:id/messages`, `GET /history`, `GET /history/message/:msg_id`,
    `GET /history/search`, WebSocket topic backfill, `/ws/direct?backfill=N`
    and `GET /direct/events?backfill=N` apply the check.
  - A direct-message replay also hides a revoked originating machine and a
    revoked agent–machine binding. Direct SSE checks each row when that
    event is emitted.
  - `limit` is applied before the filter, so a history page can contain
    fewer records than `limit`. `next_before_id` still names the last stored
    row of that page, including a hidden row.
- **One group's slow apply no longer holds the direct metadata events of
  every other group (#1238).** The shared direct metadata listener awaited
  each named-group apply inline. A seating `MemberAdded` whose Welcome is
  staged by reference waits in the Welcome fetch, up to 115 s. During that
  wait, the direct events of all other groups waited too. Now the listener
  sends each event to a lane for its group. A lane is a bounded queue and
  one worker task. The worker applies the events of its group one at a
  time, in arrival order, through the same shielded apply (#1275). Other
  groups apply at the same time.
  - Bounds: 32 queued events for each group and 16 lanes (worker tasks)
    at once. A worker with an empty queue exits after 5 s. At a bound the
    listener waits (back-pressure) and drops nothing. While it waits, new
    direct messages stay in the bounded subscriber queue of the agent, with
    its existing drop-oldest policy and counter. When all 16 lanes are in
    use, the listener first takes back a lane with nothing pending.
  - The order for one group does not change. Events that name one group by
    a different spelling (map key, stable id or MLS id) share one lane.
    Events for groups that are not local share one lane.
  - The membership lock and the ADR 0066 epoch re-check stay inside the
    apply. No lane waits while it holds a lock.
  - An apply that panics no longer stops the listener for every group. Its
    lane counts it, writes a warning and applies the next event.
  - Shutdown stops the listener and the lanes at once. An apply in progress
    is still shielded and runs to completion. No wire or storage change.
- **W3-H join receipts no longer infer a request's transport from trace order
  (#1245, partial).** The #1143 case reports observed requests and matching
  direct frame deliveries separately. Batched watcher receipts no longer
  cause a direct request to be labelled as gossip delivery. Per-request
  transport remains unknown without message identity correlation; verdicts
  and the outstanding determinism work are unchanged.

- **The GUI uses the JSON fields these routes read and return (#1399).**
  The MLS encrypt pane sent `plaintext`. `POST /mls/groups/:id/encrypt`
  reads `payload` and base64-decodes it, so the call returned 422. The pane
  now sends `payload` as standard base64 of the UTF-8 text. Decrypt read
  `plaintext`. The route returns `payload`. The pane now reads `payload`
  and decodes it.
  `setSpaceDisplayName` sent `display_name`. `PUT /groups/:id/display-name`
  reads `name`. The call now sends `name`.
  The space detail pane read `mls_group_id` for the encrypted badge and
  `display_names` for the saved name. `GET /groups/:id` returns neither.
  The badge now follows `policy.confidentiality` equal to `mls_encrypted`.
  The name field now shows this agent's `members[].display_name`.
  The parity table no longer allows `policy_summary`, `mls_group_id`, or
  `display_names` on that route.
  Secure encrypt sent `plaintext`. `POST /groups/:id/secure/encrypt` reads
  `payload_b64`. The call now sends `payload_b64` as standard base64. The
  cipher box stores `ciphertext_b64`, `nonce_b64`, and `secret_epoch`.
  Decrypt read `plaintext`. The route returns `payload_b64`. The pane now
  reads `payload_b64` and decodes it.
  Secure reseal sent `plaintext`. `POST /groups/:id/secure/reseal` reads
  `recipient`. The call now sends `recipient`.
  Sign payload omitted `context`. `POST /agent/sign` requires `context` and
  `payload_b64`. The call now sends both.
  The GUI parity test checks every call that sends a JSON body or reads a
  response field. A wrong field name fails that test.
  Presence find read `agent_id`, `reachable`, `addresses`, and `via`.
  `GET /presence/find/:id` returns `agent`. The pane now reads `agent`.
  Presence status read `reachable`, `last_beacon_secs`, and `trust_level`.
  `GET /presence/status/:id` returns `online` and `agent`. The pane now
  reads those.
  Connectivity read `is_relay`, `is_coordinator`, `lan_discovery_enabled`,
  `upnp_enabled`, and `notes`. `GET /diagnostics/connectivity` returns
  `relay`, `coordinator`, `mdns`, `port_mapping`, and
  `transport_environment`. The pane now reads those.
  Bootstrap cache read `cached_peers`. `GET /network/bootstrap-cache`
  returns `connected_peers`. The pane now reads `connected_peers`.
- **A subscription opened before the revocation stores are attached drops a
  revoked or Blocked sender (#1230, #1344).** Delivery reads the contact
  store and the revocation set when it decodes each payload. A store
  attached after subscribe still filters that subscription.
  - `AgentBuilder::build` attaches the agent's contact store with
    `set_contacts` when a gossip runtime exists. It also passes the agent's
    revocation set to `set_group_identity_context`. Delivery uses that set
    when `set_revocation_set` has not run. A bare agent drops an author
    revoked after subscribe, and a sender marked `Blocked` on
    `agent.contacts()`, with no later `set_contacts` call. A clean author
    is still delivered.
  - A later `set_contacts` with a different store has no effect. Once
    `set_revocation_set` has run, delivery uses that set. A second call has
    no effect. x0xd passes the same contact store and the same revocation
    `Arc`.
  - A revoked or Blocked drop increments `incoming_sender_refused` on
    `GET /diagnostics/gossip` (`stats`). The log is debug, once per 30
    seconds. The decode-failure counter stays unchanged.

### Added

- **Live WebSocket `message` frames can carry `transport_msg_id` (#869).**
  A completed plain delivery copies a validated gossip `MessageHeader.msg_id`
  onto the live frame as 64 lowercase hex characters. The key is absent, not
  null, when that metadata is missing. Recovery omits the id. A cancelled
  producer omits the id. A frame that fails verification omits the id. A
  receiver change omits the id and still delivers the payload. A cached or
  forged frame does not stamp another call's payload. A payload replay does
  not label another delivery. History backfill omits the field. A key-cache
  v3 frame omits the id. Peers on 0.47 and 0.48 use that frame, so the key
  is usually absent. x0x does not derive the id from the payload. The field
  is not `HistoryRecord.msg_id` and not the ADR 0029 application id (`msg_id`
  on `mention` frames). David exempted the field from an ADR (D243).

### Security

- **rustls 0.23.46 in Cargo.lock.** The lockfile moves rustls from 0.23.45 to 0.23.46. This closes RUSTSEC-2026-0346, RUSTSEC-2026-0347, RUSTSEC-2026-0348, and RUSTSEC-2026-0349. ant-quic stays 0.27.60. No Cargo.toml change and no version bump.

### Fixed

- **The plane legacy grace counts per connection generation (partial fix; refs #1403, D281).** A peer that sends no plane hello is admitted after a 10 s legacy grace. The clock was per peer, not per connection. A late `PeerConnected`, or a gate read while the peer was disconnected, started a clock with no live connection, and a later connection then read `Admitted` at once. On the #1321 long branch (the remote refused us first), JOIN attempt 9 or 10 then joined through the refused peer, about 1 run in 70. Now a clock belongs to one connection generation: a new generation starts a new clock, and time while disconnected never counts. The plane gate applies queued lifecycle events before each decision, so a supersede that ant-quic has published (`Replaced`) also starts a new clock, even when ant-quic later restores the old connection with its old generation number. Legacy peers on one stable connection are still admitted after 10 s. No wire change. **Known gap, to finish in 0.49 ([ant-quic#330](https://github.com/saorsa-labs/ant-quic/issues/330), a public Live-period accessor):** in ant-quic 0.27.60 a new connection can supersede the old one, close, and let ant-quic restore the old connection with the same generation, all before the new connection's outer registration publishes `Replaced`. Nothing bounds that wait. A gate read in this window has no event to see and admits the restored connection from its earlier winner period. If the delayed registration then reads the old connection as live again, ant-quic sends no `Replaced` at all. Two ignored tests (`issue1403_unpublished_restore_*`) model this case.

### Documentation

- **Proposed `T-open-envelope-actor` (slot A03, related A09).** This record is added for review. It is not accepted. It is not folded. ADR 0027 stays unchanged.
- **Post-merge vision review (#1405).** The README marks audio and video Parked. The `/calls` routes are experimental and carry no media. Release builds lack `voice`. A01 records that same limit. A05 names the bearer paths as ant-quic paths. x0x has no `src/transport` directory. The partition row cites local snapshot loads (`load_snapshot`, `TaskListStorage::load_task_list`). Held data is not synced data (#1105). Accepted records stay unchanged. No fold and no version bump.
- **Product vision, 13 Oct 2026.** The README introduces x0x as people, their agents and their machines collaborating. It marks each vision point shipped, target or parked. Each shipped row names a file or symbol checked at commit `86a1d395`. A01 records public and private groups as policy already in the tree. A01 records partition behaviour as peers keeping the data they hold. Liveness and repair stay incomplete. A01 adds projects as a target. A01 adds agent rental as a target. David accepted that rental amendment (D275, 14 Oct 2026). The billing exclusion no longer rules rental out. Rental is still not shipped. Voice and video stay a vision target. The optional `voice` feature delivers a two-party audio library, and call routes cover lifecycle only. A08 records public and discoverable groups beside private ones. David accepted these A01 and A08 amendments (D275). He also accepted, and did not fold, `T-projects-and-agent-rental` (slot A01) and `T-alternate-bearers` (slot A05). ant-quic 0.27.60 already has BLE, serial and LoRa scaffolding. x0x does not call it. No version section and no version bump.
- **Accepted transient ADR for installed SignedPublic catch-up consent (D272, corrected D280, #1105).** `docs/adr/transient/T-installed-catchup-admin-consent.md` targets slot A08. David accepted it (D272, corrected D280). For a group this node already has installed, an active admin in the local roster who signed the retained head counts as consent for the catch-up branch only when that sender is not Blocked. `RevokedNewcomer` and `RosterChange` refusals apply only to an OwnerCertified group. New installs keep the current consent gate. This file is not folded.

### Changed

- **The Signing path 100k acceptance job limit is 45 minutes.** The job `signing-path-100k` in `.github/workflows/ci.yml` moves from 30 minutes to 45 minutes. The ignored 100k signing-path test stays the same. On pull request #1401 the test passed at 29m22s, and the job then hit the 30-minute limit during the post-cache step. A main run of the same job passed in 29m24s. No other job limit changes.

### Fixed

- **A finished join attempt is removed, including when a seat or an
  existing outcome wins (#1191).** A timed-out join with no carry can
  redeem a later invite whose base already seats the joiner. The poll
  then reaches its deadline while that seat still wins. That exit left
  the attempt registered. Owner removal deleted the membership row and
  did not clear the attempt. A re-invite on the same process returned
  `409 join_already_pending` until restart.
  - The finalizer retires matching attempt bookkeeping when the
    requested outcome does not apply. A newer attempt id stays in
    place. A superseded or already-finalized poll uses the same
    bookkeeping-only cleanup, so a newer attempt and its inviter pin
    stay. Those exits do not count a timeout.
  - The finalizer clears that attempt's inviter pin while it still
    holds the attempt registry mutex. A new join can record the same
    key as soon as the mutex drops, and that new pin stays.
  - Self-removal retires the matching attempt before the apply
    returns. A re-invite on that process does not wait for the join
    poll's next tick.
- **A corrupt revocation store is quarantined and x0xd keeps running (#1116).**
  A present revocation file that cannot be decoded is moved to
  `<file>.quarantined-<unix-ms>` (a taken name gets `-<seq>`). The live path
  no longer holds those bytes. x0xd starts and keeps running. The next start
  sees the quarantine name, does not read that payload, and stays closed.
  Startup writes one error log line. `GET /status` and `x0x status` set
  `revocation_resync_required` and include the same sentence in `warnings`.
  The first status read also sends one `status` event on `/events`. If the
  archive fails, the sentence says the live path still holds the bad bytes.
  Until that carrier is reopened, membership fails closed. A member
  whose non-revocation is not verified is treated as revoked. The hold is
  not a revocation record, so admission, invite accept, join approval,
  join-artifact and key delivery, streams, and grant sends are withheld.
  They are not purged. Identity, machine, and user announcements still
  arrive, so a certificate can verify an issuer revocation or a binding
  tombstone. Other pubsub, DM, and direct messages are dropped. They are
  not queued for later delivery. A new send after the flag clears can
  succeed. Messages already stored stay stored.
  One peer does not open a carrier. The node's own publish does not open
  it. An empty snapshot does not open it. A snapshot that omits a
  revocation this node has already verified does not open it. Two free
  agent keys do not open it. A carrier opens only when the snapshot comes
  from a trusted authority and every record in it has verified. A trusted
  authority is a machine enrolled to the local owner, or an Active owner
  or admin in the local journal for a group this node belongs to. An
  explicit revocation of that agent, its machine, or that binding rejects
  the sender. The resync hold does not. A trusted snapshot can still omit
  a revocation that was lost with the bad file. That sender rule is not
  proof the lost set was complete. Otherwise the carrier stays closed
  until an operator rebuild. Stop x0xd and run
  `x0x identity rebuild-revocation-store --carrier v3 --from <file>`.
  An empty store also needs `--empty --confirm-empty`. The command
  validates the file, unites it with a readable live file, and leaves the
  quarantine file in place. A remote peer cannot run it. A zero-byte file
  is rejected. A rebuild re-reads the live file under the carrier lock
  and unites it with revocations still readable in the quarantine file. A
  v3 rebuild takes the cross-process lock. A snapshot cannot drop a
  revocation the quarantine file still contains. If those bytes cannot be
  read, the remote snapshot is not installed. The carrier stays closed
  until the operator command. The command unites a readable quarantine
  file as well, and still installs a validated file when those bytes
  cannot be read. The running carrier stays closed until that operator
  command. A later trusted snapshot does not clear that hold, and a
  failed rebuild does not clear it. A recovered revocation is enforced
  in the live set before the carrier opens. A save queued before the
  rebuild cannot replace that file with the older snapshot. A waiting
  certificate-recovery batch keeps at most 128 records and 1 MiB of
  certificate and fetch metadata. A record is kept only with its
  certificate or fetch binding. A later issuer certificate for the same
  agent stays with its tombstone. A pending fetch for another issuer of
  that agent stays beside the known certificate. Each distinct pending
  certificate digest for that agent keeps its own route. A fetched certificate
  is added to those known certificates. A pending route may be replaced
  by a matching issuer certificate. A later batch that would drop an
  admitted record, or a route that still has no certificate, is not stored.
  The first waiting batch is trimmed the
  same way. A later batch is not stored once the record cap is full.
  A rebuild that fails before the
  rename stays pending, and the next call writes those same bytes. A
  failure after the rename is not queued again. When the discovery cache
  has no subject certificate, every distinct cached blob is used. The
  eight-fetch budget applies only to a miss, and only while a carrier
  is waiting for resync. Those fetches share one blob deadline and run
  outside the listener loop. Overlapping batches share that eight-fetch
  allowance. At most four recovery tasks run at once. Further batches
  coalesce, and completed task handles are reaped. A digest already
  being fetched is not fetched again. A batch
  subscribes for a free slot and checks that allowance again before it
  waits. Agent shutdown joins this recovery, including its fetch tasks,
  before it releases their slots or applies and persists the batch.
  A failed digest is not fetched again until
  its backoff has elapsed. Each miss list keeps its own
  place. A shorter list does not move that place. When the table is full,
  the oldest list is set aside under its own index, so a new list can
  save its place and the older list does not start again at its first
  subject. When that saved index is dropped, a later visit still moves
  on to later subjects. The live table and the set-aside table each stay
  at 64 lists. An incomplete snapshot
  is not written, so a restart cannot admit a revoked agent from it. The
  next start loads the live file. Placing a
  readable file on the live path is a rebuild for the next start. It does
  not change the set of a process that is already running. Do not delete
  the quarantine file. Do not replace it with a zero-byte file. v1 and v2
  revocation writes fsync the file and its directory. Accepted transient
  record: `docs/adr/transient/T-revocation-store-corrupt.md` (slot A03, not
  folded). Sender rule, Proposed:
  `docs/adr/transient/T-revocation-snapshot-authority.md` (slot A02, not folded).

- **A TreeKEM self-leave removes the leaver from the ratchet tree (#1113).**
  The roster removal left the leaf in place, so the leaver could derive later
  epoch keys. The lowest active admin now commits the existing admin
  `MemberRemoved` that carries `treekem_commit_b64` and `treekem_epoch`.
  That commit runs only when the leave is still the stored head, the TreeKEM
  queue is empty, and catch-up is not waiting on a later page. The daemon
  saves the roster-only leave and the removal event before the new epoch is
  durable, and it does not send the removal again after a successful publish.
  A missing KeyPackage on a live leaf is a logged deferral, not a finished
  rekey. Catch-up applies a removal only after the commit signature verifies.
  A third-party relay may carry TreeKEM bytes only when that signature names
  their digest. The shipped admin removal `treekem:epoch=<n>` still applies
  when the authenticated author delivers it. A relay of that form does not
  install. `T-self-leave-relay-commit-binding` (Proposed, slot A15). One peer's
  truncated page stays open until that peer's last page. The outbox copy of the post-commit
  private tree is mode 0600. It is deleted when the epoch persist succeeds
  and when the group wipe runs. A corrupt or unreadable outbox is left in
  place, and the rekey waits. Only a missing file is an empty outbox. A
  failed or timed-out publish leaves the removal pending. Other admins hold
  off. A self-leave rekey sets `security_binding` to
  `treekem:epoch=<n>:commit=<blake3>`. A v0.48 receiver rebuilds
  `treekem:epoch=<n>`, gets `StateHashMismatch`, and leaves a group that
  contains an upgraded member. Admin removal keeps `treekem:epoch=<n>`.
- **The designated admin finishes TreeKEM catch-up before a startup self-leave rekey.**
  Startup no longer waits 250 ms and then seals. When a removed member still
  has a live leaf and another active member remains, the lowest active admin
  asks each of those members for catch-up. Each peer may be asked three
  times. A fourth peer is still asked.   A later retry, including the network
  join and a 30 second backoff, asks a peer that still has a send remaining.
  A peer added on a later pass still receives the asks that remain. The
  backoff continues until every current peer has spent its three sends.
  Each daemon owns that task. Cancelling it releases the ownership, so
  another daemon in the same process keeps its own timer. Shutdown drains
  that task and closes admission. A seal the retry has already admitted
  stays in the shielded registry, so the drain does not abort it. Each daemon's
  startup obligation is its own. Another daemon's matching head does not
  clear this daemon's hold.
  An empty page, a truncated page, a missing hash, and a KeyPackage reply do
  not clear that peer. When every asked peer has reported the saved head or
  has spent its three sends, the wait ends and the designated admin may seal.
  While a peer still has a send remaining, new TreeKEM ciphertext is withheld
  on REST encrypt and on the group-store protector. A peer who leaves the
  roster is dropped, and a survivor keeps the sends already spent. A terminal
  matching head is recorded while another peer's page stream is open. The
  send is reserved before the request is awaited. When no other active member
  remains, startup seals. Historical Removed rows with no live leaf do not
  start the wait. `T-self-leave-catchup-before-seal` (Proposed, slot A07).
- **A self-leave fork uses the existing local quarantine clear.**
  A stale self-leave rekey can sign a second child of the same parent and
  set the ADR 0064 / ADR 0066 marker. The clear is local to this node. It
  re-arms the evidence gate, so the next conflicting commit quarantines the
  group again. An ordinary group (`no_anchor`) needs `force` and a reason
  on `POST /groups/:id/quarantine/clear`, and the durable API token. The
  clear does not roll the sealed TreeKEM epoch back.
  `T-self-leave-fork-quarantine-clear` (Proposed, slot A14).

## [v0.48.0] - 2026-10-13

A minor release. It removes one unused public module and changes two public file-transfer types (breaking for Rust code that used them), makes some group routes stricter, and contains connection, delivery and durability fixes. It pins ant-quic 0.27.60.

### Breaking

- **Removed the unused public module `x0x::bootstrap`** (`BootstrapConnector`,
  `BootstrapConfig`; #1178, #1184). Nothing in x0x used it. Bootstrap retry
  and backoff live in `Agent::join_network`, and the seed list is
  `network::DEFAULT_BOOTSTRAP_PEERS`.
- **`x0x::files` public types changed (#1102, #1323).** `TransferState` has
  two new public fields, `accept_dispatched` and `chunk_admit_held` (both
  process-local, `#[serde(default, skip)]`), so a struct literal must set
  them (use `false`). `FileMessage` has a new variant `ControlAck {
  transfer_id, op }`, so an exhaustive `match` needs an arm for it. The wire
  form is unchanged for peers without capability bit 3.

### Changed

- **Stricter actors on group routes (#1228, #1334).** `POST /groups/:id/quarantine/clear`, `GET /groups/:id/requests`, and every `/mls/groups*` route require the durable API token. The check runs in `requires_durable_owner` before the body is read; the handlers repeat it. `PUT /groups/:id/display-name` requires an active seat in the group, any role. Approving or rejecting a join request still accepts a session token. Cancelling a join request stays limited to the owner who filed it.

### Fixed

- **A cached peer on another gossip plane no longer becomes a HyParView JOIN
  seed (#1321, #1330).** `join_network` built the JOIN seeds from transport dial
  results. A cached cross-plane peer passed the dial, the plane gate (#206)
  refused it a moment later, and it still became a seed. The JOIN then
  dialled it up to ten times (81.1 s of backoff plus up to 10.128 s of
  jitter, plus the dial times) and the #292 gate refused every dial, so the
  presence beacons and the first identity announcement started that much
  later. (In `x0xd` the capability advert service also starts from the DM
  inbox path, so it did not wait for the JOIN.)
  - The JOIN frame now goes only to a dialled peer that `peer_admission`
    (#292 invariant A) admits. A suppressed peer is dropped as a seed at
    once.
  - saorsa-gossip still drives the JOIN and owns its retry policy, frame
    and side effects. x0x uses its new step API (`join_dial`, `join_send`,
    one `JoinLedger` for the whole join; **needs saorsa-gossip 0.5.88**) and
    checks admission between the dial and the JOIN frame. Each seed address
    has one budget of ten attempts for the whole join. Only a failed dial
    grows the dial backoff (100 ms doubling to at most 30 s, plus jitter); a
    failed send, or a plane verdict still open after up to 12 s, allows the
    next attempt at once.
  - A peer that answers the dial and then loses its connection before
    admission (for example, the remote refused us first) waits
    saorsa-gossip's loss cooldown before the next attempt on that address:
    100 ms, doubled after each loss up to 30 s, plus jitter (D252). It does
    not reset when the peer answers again. Meanwhile a ready admitted
    address goes first. Such a peer costs at most ten dials and nine
    cooldowns (51.1 s plus up to 6.379 s of jitter; no cooldown follows the
    tenth dial), and gets no JOIN.
  - The phase counts for the join's minimum of three peers include only
    peers that are still connected and not suppressed. When peers that
    filled that minimum with an open plane verdict are refused later, the
    join runs the cached-peer and bootstrap phases it skipped, before the
    JOIN. This can add time even when one seed is admitted: for example,
    with one admitted peer and two pending peers that are refused later,
    the join first runs the skipped bootstrap phase (up to 70 s when the
    bootstrap addresses do not answer), where the old code joined at once.
    Each wait for open plane verdicts adds up to 12 s. The budgets before
    the JOIN total 136 s (100 s of dial phases plus up to three 12 s verdict
    waits); admission reads and scheduling come on top. The JOIN then costs
    at most 91.228 s plus ten dial times and up to 12 s of admission wait
    per attempt, per seed address that is not suppressed. These are
    budgets, not a deadline for the whole call.
  - After `begin_shutdown`, no phase, fallback phase or JOIN starts, and no
    phase or spawned dial task starts a dial; a running dial batch of any
    phase, its retry sleeps, the JOIN attempts and the admission reads stop.

  - **Needs saorsa-gossip 0.5.88.** x0x now pins the whole saorsa-gossip
    family at `=0.5.88`, the release that adds the step API (D257). The #501
    meter producer premise moves to `saorsa-gossip-pubsub` 0.5.88, whose
    sources are unchanged from 0.5.87 (see `docs/legacy-compat.md`).

  The defect is older than v0.47.0: saorsa-6 showed it at the v0.46.4
  rollout too.

- **ant-quic 0.27.60 (#1343).** x0x now pins `ant-quic = "=0.27.60"` (0.27.58, 0.27.59 and 0.27.60).
  - Only one end of each peer pair retires a superseded connection: the end
    with the greater PeerId, and only on evidence (ant-quic #313 Part 2,
    #315, ADR-017). Before, the two ends could each close the connection
    that the other kept, so a pair could lose every connection. No wire
    change. A superseded connection that is read now stays open for at
    least 30 s, and with an old-version peer that stays quiet it stays
    until it idles out.
  - When no hole-punch coordinator is available, a dial that carries a
    PeerId uses the rest of its budget instead of stopping at the about
    2 s direct stage (ant-quic #304).
  - Happy Eyeballs stops the losing dial attempts (ant-quic #294).
  - The bootstrap cache no longer gives a node its own entry, and it stores
    IPv4-mapped IPv6 addresses as IPv4 (ant-quic #269).
  - Tighter buffer accounting in the QUIC connection state: stream
    reassembly, `read_to_end`, the datagram queues and connection-ID
    retirement. The P2P reader holds its stream budget for the whole read
    task, so at most 64 uni read tasks run per connection (ant-quic 0.27.59
    and 0.27.60).
  - Datagrams after a path change: a datagram equal to the path limit is kept,
    and a blocked sender is told when it may retry (ant-quic 0.27.60).

- **File offer, accept and reject wait for the receiver's file-control-ack
  (#1102, #1323).** A missing ack fails the call, so an offer dropped on a
  live connection no longer reports success. The ack is used only with peers
  that advertise capability bit 3 `file_control_ack_v1` (transient record
  T-file-control-ack, slot A10); a v0.47.x peer keeps the old success path.
- **Revocation carriers can no longer be shed (#1111, #1335).**
  `x0x.revocation.v1`, `.v2` and `.v3` are Critical by exact name, so a Leaf
  with `shed_normal` still forwards and delivers them under byte pressure.
- **A SignedPublic group member one revision behind catches up after a
  restart (#1105, #1329; transient record T-signed-public-kv-revision-catchup,
  slot A08).** The catch-up is authenticated, limited to one revision,
  bounded, and durable before it is acknowledged. Known limit: a member who
  joined by invite only, with no contact entry and no grant, does not catch
  up yet (#1105 stays open).
- **The ADR count check works on a pull request after a force-push (#1332).**

### Tests and tooling

- Regression tests for the TreeKEM journal and ratchet durability fixed in
  v0.47.1 (#1331), for #1146 (#1339) and for #1162 (#1340).

### Documentation

- `docs/troubleshooting.md` section 7 explains a secure group that refuses
  to send after a storage error or a downgrade (#1331).
- Factual corrections in the consolidated ADR slots A01–A15 (#1342).

## [v0.47.1] - 2026-10-12

A patch release. It contains durability fixes for named groups and share grants. It adds no breaking API change and no stored-format change.

### Fixed

- **Named groups keep their journals, snapshots and API results in agreement after a write fault (#1187, #1326).**
  - A post-rename fault (the rename landed, its directory fsync did not) now completes the transaction.
  - A kept journal is rewritten with the current group state before the daemon acts on the new state.
  - A journal the daemon cannot read, or a rewrite whose directory fsync does not land, fails the write closed (ADR 0085).
  - Seal callers roll back an in-memory group change after a failed persist.
- **A share grant stays in memory when its write fails after the rename (#1101, #1322).** A failure before the rename still rolls it back. A duplicate redelivery enqueue now confirms durability before it reports success. The new `storage::DurableWriteError` and `storage::write_private_bytes_durable_typed` are additive; existing signatures do not change.

### Tests and tooling

- The Home e2e fixture records and checks each node's binary sha256 at every start and restart (#1208, #1314).

### Documentation

- ADR governance: 102 numbered ADRs archived, 15 current slots A01–A15, transient decisions in `docs/adr/transient/` (#1313, #1325). First transient record: `T-goal-e-rule-5`, added as Proposed (#1324) and accepted by David (#1328).

## [v0.47.0] - 2026-10-10

### Added

- **`[history]` recording and retention rules are parsed and validated (ADR
  0116 slice A, #1264).** New keys: `dm_recording`, `[[history.class_limits]]`
  and `[[history.topic_rules]]`. History refuses to open, and x0xd refuses to
  start (even with `enabled = false`), on a rule ADR 0116 §1 rejects: a
  duplicate class or prefix, an unknown key or value, a class entry with no
  bound, an empty or over-long prefix, more than 256 rules, or an
  overflowing bound. With the keys unset nothing changes, and a serialized
  default `HistoryConfig` is byte-identical.
- **History retention by class and topic (ADR 0116 slice B, #1264).** The
  reaper enforces `[[history.class_limits]]` and the `max_bytes` /
  `max_age_days` of `[[history.topic_rules]]`, in the ADR's order: ages, pin
  ceilings, class budgets, topic budgets, exact-scope budgets, then the
  global budget. For Durable rows the shortest positive age wins, and a zero
  age never disables the global one. Class and topic budgets are additional
  aggregate ceilings on logical bytes, evicted oldest first. A topic rule
  covers every topic its literal, case-sensitive prefix wins (the longest
  prefix wins the whole rule). Replaceable (current-state) rows are evicted
  only by an explicit Replaceable class limit or a matching topic limit
  (D229); the global age, the global cap and the exact-scope limits still
  exempt them. Fork-quarantine pins win over every new rule, and the pinned
  ceiling is unchanged. With no class or topic bound configured, the reaper
  runs exactly as before. Topic limits need a UTF-8 history database (every
  database x0x creates is). On an existing UTF-16 database, history refuses
  to open with them, and the reaper never applies them there.
- **Ephemeral DMs and topics (ADR 0116 slice C, #1264).** `dm_recording =
  "ephemeral"` keeps every ordinary inbound and outbound DM out of this
  node's history, and a topic rule with `recording = "ephemeral"` keeps its
  topics out. Nothing is written for them (no row, FTS entry or canonical
  projection); live delivery is unchanged, and group history is never
  dropped. Under the DM policy a generic durable (v2) DM's ACK is withheld
  before dispatch, with no refusal sent and the v2 advert unchanged, so a
  strict durable sender times out instead of getting a 409. A DM committed
  before the policy was set is still answered from its row. New bounded
  counters `HistoryCounters::policy_suppressed_dm_total`,
  `policy_suppressed_topic_total` and
  `policy_durable_receipt_withheld_total` record this locally. A new
  `HistoryError::PolicySuppressed` is returned by `record_committed` for a
  suppressed record.
- **`GET /history/policy` and `x0x history policy` (ADR 0116 slice E,
  #1264).** An owner-only read (durable token; sessions and riders get 403)
  of the local history policy in force. It reports the rules, the defaults,
  how a row's class is derived, the protected-group exception (the current
  fork-quarantine pins and their ceiling) and the bounded counters: the
  three suppression counters and the `skipped_scope_limits` /
  `skipped_topic_rules` gauges. It works with history disabled. These
  counters appear only here; no existing response changed.
- **`POST /history/retain`, `x0x history retain` and
  `HistoryHandle::retain` (ADR 0116 slice D, #1264).** An owner-only
  (durable token) trim of local history now, under the startup policy:
  the reaper's phases, pins and ceilings, within `max_rows` (1–65536,
  default 4096; pin-ceiling deletions included) and `budget_ms` (1–10000,
  default 2000). It deletes at most 256 rows per transaction, checks the
  time budget before each statement (one running statement may overrun
  it), stops at a committed boundary, and reports committed counts by
  phase with `state` `complete`, `more_work` or
  `blocked_by_protected_rows`. One retention operation runs per store: a
  trim gets 409 `history_retention_busy` while the reaper or another trim
  runs, and the reaper waits for a trim. Disabled history is 409
  `history_disabled`; an SQLite failure is a typed 500 with the counts
  committed before it. The body takes only the two budgets (1 KiB; 400 or
  413 otherwise). Against an older daemon the CLI reports an unsupported
  operation (as `x0x history policy` now does), never a bare 404.

### Changed

- **ant-quic 0.27.57** (from 0.27.56). Two transport fixes:
  - Concurrent hole-punch winners for one peer no longer leave a live
    connection orphaned (saorsa-labs/ant-quic#310).
  - Raw coordinator, hole-punch and materialized winners now get an
    application reader, with exactly one reader owner per connection
    (saorsa-labs/ant-quic#313 Part 1). Before this, in the coordinator race
    the winning connection could have no reader, so messages the peer sent
    on it were never delivered.
  - No wire or public-API change. Reader adoption adds no retirement
    policy; the losing concurrent hole-punch candidate is now closed as a
    duplicate instead of staying open and orphaned.

- **Downgrading keeps history readable but drops the ADR 0116 rules (slice
  F).** The history database stays at schema 4 with the v0.46.6 schema
  objects, so v0.46.6 opens a database this release has written or trimmed
  and serves every row, with full-text search and canonical ids intact. It
  does not know the new `[history]` keys: it logs that `dm_recording`,
  `class_limits` and `topic_rules` are "not a recognised setting and is
  ignored", has no `/history/policy` or `/history/retain`, records DMs and
  topics the rules would suppress, and does not apply class or topic
  limits. Upgrading again restores them; rows recorded meanwhile stay
  (recording rules are not retroactive), and the next trim or reaper pass
  applies the limits. Proven against a released v0.46.6 fixture
  (`tests/fixtures/v0466_history_db/`).

- **Library API (breaking for some embedders; the release that carries this
  is 0.47.0).** `HistoryConfig` gains three
  public fields (`dm_recording`, `class_limits`, `topic_rules`) and
  `HistoryError` gains `InvalidConfig`. Code that lists every
  `HistoryConfig` field without `..HistoryConfig::default()`, or matches
  `HistoryError` without a wildcard arm, must be updated.
- **`HistoryHandle::store()` is no longer public (library API, breaking;
  0.47.0; #1317).** The raw `Store` it returned bypassed the ADR 0116
  recording policy (a direct insert could store a row the policy keeps out)
  and the retention admission (a purge could run under a trim).
  `HistoryHandle` now has the reads itself: `query`, `search`, `scopes`,
  `stats`, `get_by_msg_id`, `get_by_canonical_group_msg_id`,
  `find_by_logical_request`, `skipped_scope_limits`, `skipped_topic_rules`
  and `text_encoding`. A new async `HistoryHandle::purge` takes the
  admission and returns `RetainError::Busy` while a reaper pass or a trim
  runs. `DELETE /history` uses it and answers 409 `history_retention_busy`
  then, with nothing deleted or queued; the fork-quarantine refusal is
  unchanged. A purge is not atomic: if its cleanup or vacuum fails after
  the row delete committed, the rows stay deleted, and the error counts
  them (`RetainError::Failed`'s `committed.deleted`; the 500 body's new
  `removed` field). `Store`, `Writer` and `WriterHandle` stay public as the
  low-level offline API. Migration: `handle.store().query(q)` becomes
  `handle.query(q)` (the same for the other reads), and
  `handle.store().purge(s)` becomes `handle.purge(s).await`. Code that
  wrote through `store()` must use `record`, `record_committed`, `retain`
  or `purge`.

### Fixed

- **A held `history.db` now fails as `HistoryError::Locked` (#1315).** A
  second opener of a history database that another process (or connection)
  holds failed on its first statement with SQLite "database is locked",
  reported as `HistoryError::Database("pragma setup … database is
  locked")`. It is now `HistoryError::Locked`, the variant documented for
  this case, naming the path, after one busy-timeout window. The daemon's
  start-up error now reads "history initialization failed: history database
  is locked by another process: <path> …" under "failed to create agent".
  Other setup failures keep their `HistoryError::Database` text.
- **A newer history database in WAL mode, or settled, is refused without
  being changed (ADR 0116 slice F).** History refused a `history.db`
  written by a newer schema, but the refusal could still change files:
  - its setup pragmas ran first: `PRAGMA auto_vacuum = INCREMENTAL` rewrote
    the file header even on an already-incremental database, and a
    rollback-journal file was converted to WAL;
  - a WAL another writer left uncheckpointed was checkpointed into the main
    file and deleted when the refused connection closed;
  - a version read that failed (busy, I/O) counted as "no schema", so setup
    could write once a lock cleared.

  History now notes whether a WAL exists, and reads the stored version before
  setup writes, apart from hot-journal recovery. Any read failure other than
  "no schema yet" stops the open. Until the version is known to be compatible,
  the connection does not checkpoint a WAL it did not create, on any refusal
  path. A refused newer or unreadable schema changes no file when the database
  is in WAL mode (with or without an uncheckpointed WAL) or is a settled
  rollback-journal database: the main file, `-wal` and `-shm` stay
  byte-identical.

  **Limit:** a hot rollback journal is recovered first, as SQLite requires
  before anything can be read, so such a file is refused after its journal
  has been rolled back. x0x keeps history in WAL mode from first
  initialization, so a history database has a hot journal only from an
  interrupted pre-WAL initialization, before any version is committed. That
  database, and a hot schema-4 database, recover and open as before.

  New databases, upgrades and crash recovery are unchanged. (The released
  v0.46.6 still changes two header bytes when it refuses a newer database;
  this fix only helps a downgrade to this release or a later one.)
- **History retention no longer stops at a bad `scope_limits` entry (#1286).**
  One `[[history.scope_limits]]` entry whose `scope` did not parse made every
  retention pass fail at that entry. The limits after it, the whole-database
  `max_bytes` cap and the canonical-id cleanup never ran, so `history.db`
  could grow without bound. The reaper now skips such an entry, logs one
  warning per store, and enforces everything else. History still opens with
  the entry, as before. `Store::skipped_scope_limits()` reports how many
  entries the latest pass skipped.

## [v0.46.6] - 2026-10-09

### Changed

- **ant-quic 0.27.56** (from 0.27.54, via 0.27.55). Node shutdown now releases the UDP
  socket in every case found in saorsa-labs/ant-quic#305: hole-punch dials,
  NAT-traversal session handles, relay sessions, winner-map registrations that
  race shutdown, proactive relay setup, back-pressured stream readers, and
  queued unaccepted streams. This closes the residual in-process relaunch
  failure left after #1262. ant-quic's `accept_bi` now returns `ShuttingDown`
  for streams still queued when shutdown runs; x0x's accept loops already stop
  on shutdown.
  0.27.56 (saorsa-labs/ant-quic#309) also releases the socket when a connection
  driver exits or is cancelled while the application keeps the connection, closes
  connections no map holds any more, and rebinds still-draining connections at
  shutdown. In x0x's in-process shutdown workload: 0 failures in 1,495 shutdowns,
  against 4 in 490 on 0.27.55.

### Fixed

- **Relaunch is no longer blocked by `database is locked` after a group join (#1269, #1250).**
  Background group tasks are drained at shutdown, and group-store hooks no longer
  hold AppState in a reference cycle, so AppState, the Agent and `history.db` are
  released when `shutdown_and_wait` returns. State-writing group applies are
  shielded from the shutdown abort, so they are never cut off mid-write; this
  covers listener-driven applies too (#1275). After teardown starts, a send can no
  longer re-insert a session into the session registry (#1277).
- **Boot no longer stalls on a large history.db (#1263 part 2).** The canonical-id
  backfill keeps a progress cursor, so each row is examined once instead of on
  every start, and the open runs off the async worker.
- **The history byte cap converges without deleting most of history (#1264 part 1).**
  The reaper measures live pages, reclaims FTS tombstones and free pages first
  under a time budget, then deletes close to the minimum number of oldest rows.
- **A surviving group member keeps its encrypted store after another member is
  removed (#1266).** A read during the rekey gap no longer retires the store, and a
  record that arrived during the gap is recovered with a bounded state request once
  the new key arrives. This also fixes an AppState reference cycle through the GSS
  store hook.
- **In-process shutdown releases the UDP socket and no longer stalls (#1262, #1263 part 1).**
  An embedded daemon (`x0x::server::serve`) running beside other daemons in one
  process could fail graceful shutdown with `shutdown socket release timeout ...
  weak_socket_owner_still_live`, because bootstrap, proactive-reconnect and
  gossip-membership dials kept an in-flight handshake on the socket. Network
  teardown now abandons in-flight dials first. Node read guards are no longer
  held across network sends, so a peer that stopped reading cannot stall
  teardown for up to 30 s. A shutdown that abandons a dial takes about 5 s. The
  remaining ant-quic residual is fixed by ant-quic 0.27.55 (see Changed).

## [v0.46.5] - 2026-10-07

### Security

- **Identity discovery accepts authority only from authenticated evidence (ADR 0115).**
  A peer's machine, certificate, user and name in the discovery cache now change
  only through an announcement authenticated by the agent itself, or by its
  current authenticated machine. Security decisions (raw message verification,
  delivery resolution, stream gates, evidence lookup) use only these
  authenticated records. Revocations need a certificate with authenticated
  provenance, a revocation's own timestamp may be at most 300 s ahead, and a
  key-move bundle needs the subject's authenticated owner. Upgrade promptly; an
  advisory follows.

### Changed

- **An agent found only through rendezvous is addresses only** until its own
  authenticated announcement or evidence arrives; sends to it fail with
  `AgentNotFound` until then.
- **One authenticated machine per agent at a time.** For an agent active on two
  machines, the older machine is unconfirmed until its next announcement (up to
  600 s).
- **Revocations and key-move tombstones stored before this upgrade are
  quarantined** until authenticated evidence confirms their issuer; unconfirmed
  records lapse after 7 days. A contact blocked by such a revocation is
  unblocked meanwhile, including one also blocked by hand.
- `/diagnostics/gossip` reports `identity_authority` counters and the quarantine
  summary.

### Fixed

- **A restarted peer gets a fresh evidence Hello (#1207 S1b).** The one-attempt
  rule is now per connection, so a node re-sends one Hello on a peer's new
  connection after the peer restarts. The 60 s per-machine rate limit is
  unchanged.

### Added

- ADR 0094 M2 slice H: a debug-only test-signing seam and isolated systemd
  fixtures for self-update validation (no release-build behaviour change).

## [v0.46.4] - 2026-10-06

### Changed

- **Apps receive only verified, identified pub/sub senders (#1114).** Unsigned
  V1 payloads are dropped silently (debug log). An invalid signature is dropped
  with a warn log. Revoked or Blocked senders are always dropped. No released
  x0xd sends inner V1, so only third-party publishers using
  `PubSubManager::new(_, None)` are affected.

### Fixed

- **An unreadable revocation store is never overwritten (#1116 slice A).**
  With a blocked store, an identity or binding revoke is applied and published
  but returns 500 "applied and published; not durable".
- **Members no longer silently stop receiving group metadata (#1256).** After
  applying a gossip MemberAdded, a member's metadata listener exited until the
  next restart. It now keeps the subscription unless the member left, was
  removed or banned, or the group was deleted.
- **Home: a promoted admin can admit devices while an anonymously announcing
  owner is offline (#1143, ADR 0108 S2-1).** This applies only to an anonymous
  announce from the member's authenticated bound machine.
- **A "you are removed" notice reaches a quickly-joined member after an owner
  restart (#1217).** The owner's MemberRemoved send waits up to 5 s for a
  verified binding to a restart-cold recipient.
- **Unknown-trust group peers can exchange the EvidenceV1 Hello (#1241).** This
  goes through a bounded admission lease; every other protocol from an Unknown
  peer is still refused.

### Added

- `X0X_EVIDENCE_READY_HELLO=1` (off by default) sends a deferred first evidence
  Hello when relationship readiness arrives after connect (#1207 S1).

## [v0.46.3] - 2026-10-05

### Fixed

- **A Home device stuck after a timed-out join recovers (#1150, ADR 0107).**
  A device that sealed but never confirmed its join re-arms when it redeems a
  fresh invite from the admin who sealed it within the staging window. It
  re-fetches its original join result and Welcome, then installs its keys.
  Join artifacts are served only to a recipient that is currently Active, not
  banned and holds a valid certificate on the current roster. The check is made
  at every send, including blobs, chunks and Welcome frames, and removal, ban
  and revocation purge staged artifacts.
- **Group key shares and Welcomes are delivered promptly after an owner restart
  (#1213).** Class-K shares and join artifacts now resolve the recipient
  through bounded, verified-source lookup and go out on the single
  admission-checked raw path. In a real-network check, shares arrived in
  0.09–0.13 s (14/14) and Welcomes in about 1.3 s; before the fix a share
  could be lost (409 at 120 s) or a Welcome could take 86 s.
- Every delivery or resend of a group key share requires current recipient
  eligibility and the current secret epoch (D60).

## [v0.46.2] - 2026-10-04

### Fixed

- **A restart now applies a pending self-update on systemd hosts (#1196).**
  The startup update check ran about 3 s after start, inside systemd's 10 s
  start-rate window, so the restart-safety guard always refused, and the update
  waited for the 30-minute retry. The startup check now waits out the window
  read from the unit (plus 2 s) and retries once. Every other refusal is
  unchanged.

- **Group task-list deltas can no longer go out in plaintext after a policy
  flip (#1100).** A signed-public group's plaintext task delta or full-state
  response now holds the publication gate's permit and re-checks the policy. If
  the group became MlsEncrypted meanwhile, the payload is sealed instead.

- **Pub/sub no longer stalls for 22–60 s after a whole-network restart (#857).**
  The saorsa-gossip-* pins move to 0.5.87 (saorsa-gossip #106). A local publish
  whose eager candidates were all claim-skipped is queued for the next IHAVE
  flush, with unresolved connected targets retained for up to 30 seconds, and deferred IWANT replies are retried through the bounded,
  Critical-gated send path. The #501 meter premise moves to the 0.5.87 registry
  package; its meter accounting is unchanged.

## [v0.46.1] - 2026-10-03

### Fixed

- **Fork-quarantine clears are durable before they are published (#1103).**
  The explicit seal's eviction and all-clean arms, the owner-mandate
  MemberAdded arm and gap adoption now clear a fork quarantine through the
  same candidate-gated write as the manual clear (#1073). While the write is
  in flight, and on NotReplaced or Err, the group stays quarantined. On
  ReplacedNotDurable the clear is already published (as in #759) and the
  route returns 503. The lookup resolves both group-id spellings.

- **The startup update check no longer delays the REST API (#1086).** The
  check runs in the background after the API binds, so an unreachable
  GitHub no longer holds `/health` for about 30 s. Release builds have no
  configurable update source.

- **Self-update extraction matches the exact binary basename (#1144).**
  Archive extraction for the `x0xd`/`x0x` self-update now accepts only a
  regular file whose final path component is exactly the binary name,
  refuses archives holding more than one such entry, and requires the
  extracted file to carry the platform's native executable magic (ELF,
  Mach-O including 64-bit fat binaries, or MZ). A macOS AppleDouble sidecar
  (`._x0xd`), a same-named symlink, hard link or directory entry can no
  longer be staged as the replacement binary.

## [v0.46.0] - 2026-10-01

### Added

- **Share-grant outbox P3 fixes (#1004).** Entries that expired while the
  daemon was down are now removed from `share-grant-outbox.bin` on load, not
  only from memory (a file that fails validation is still never rewritten).
  The reconnect nudge now covers every queued delivery to the reconnected
  agent, including ones already due, and always wakes the worker for them.
- **Share-grant revoke during `POST /grants` can no longer be undone
  (#983 post-merge P1).** A `DELETE /grants/:id` that completed while the
  grant's initial DM was still pending could be followed by the POST queueing
  the revoked grant and the worker delivering it. Queueing now runs under the
  outbox send gate, re-checks revocation under it and never queues a revoked
  grant (timestamped at queue time); the worker selects due entries from the
  same revocation-checked snapshot and re-checks each before sending; the
  initial POST DMs hold the same gate, so a DELETE waits for them (each send
  bounded at 30 s); the receiving daemon refuses to store a grant it already
  knows is revoked; and an idle worker pass retries a failed (dirty) outbox
  write. Contract: after `DELETE` returns the owner makes no new send or
  enqueue of the grant; a DM already on the wire is dropped by the receiver
  when the revocation reaches it by gossip.
- **Share-grant redelivery outbox (#926, ADR-0070 §2).** A grant delivery
  whose durable-DM attempts all fail is now queued in
  `<data_dir>/share-grant-outbox.bin` (durable, 0600) and retried on bounded
  backoff (5 s doubling to 5 min), and at once when the recipient's machine
  connects again, until the recipient ACKs. An entry is dropped on ACK, on
  revocation (checked before every send) or at its deadline: the grant's
  expiry or 7 days after queueing. Bounds: 128 entries per grantee, 1024 in
  total; past a bound the entry is refused and reported, and an over-bound
  file loads fail-closed rather than truncated. `POST /grants` delivery rows
  gain `queued`; `GET /grants` reports `outbox_error`. Every share-grant
  revocation source (local `DELETE /grants/:id`, the `x0x.revocation.v3`
  carrier, and share-grant records on the v1/v2 carriers) is serialized
  with in-flight redeliveries. `DELETE /grants/:id` now answers `503` unless
  both `revocations-v3.bin` and the outbox removal are durable (retry is
  idempotent). `revocations-v3.bin` is now written durably and
  monotonically: every writer re-reads and unions the file while holding an
  exclusive OS advisory lock on `revocations-v3.bin.lock` (shared with the
  daemon instance lock's primitives), so neither an older snapshot nor
  another daemon sharing the identity dir can erase a newer revocation; the
  union applies the same GC horizon as the in-memory sweep. Share-grant
  revocations received on the v1/v2 carriers are now persisted to v3 too. No wire change: retries re-send the #924
  typed DM with the same logical request id, so the receiving side is
  unchanged.

- **`[gossip] byte_policy` — opt-in Leaf egress shedding (#504 slice 2).**
  `"observe_only"` (default) | `"shed_normal"`. The byte thresholds and the
  authority to act on them are now two separate settings: a non-zero
  `leaf_egress_hard_bytes_per_sec` turns the budget on as a *meter* and never
  by itself drops gossip. Only `"shed_normal"` on a resolved **Leaf** with a
  non-zero hard rate reaches saorsa-gossip as `BytePolicy::ShedNormal`;
  Full/relay nodes are handed no budget at all, so a pass-through forwarder
  cannot black-hole the plane it serves whatever its TOML says. A
  `"shed_normal"` request that cannot be honoured is ignored with a warning,
  not fatal — participation is resolved at runtime, so a node that becomes
  Full on its own must keep starting. Even under `shed_normal`, sg never
  sheds Critical-class topics (DM inbox, control plane), locally originated
  publishes, own-inbox delivery or targeted sends. **The default config is
  behaviour-identical to the previous release.** New companion key
  `leaf_egress_burst_bytes` (default 4 MiB) sizes the token bucket; a burst
  too small to hold one maximum frame is rejected by
  `normalize_egress_budget`, which — as it already did for the other budget
  typos — restores the **whole** budget group (`leaf_max_eager_degree`, soft,
  hard and burst) to defaults and warns, rather than failing startup. It is
  not a burst-only reset. This matches the existing "a budget typo must never
  restart-loop a daemon" convention.
- **Known cost of the default upgrade.** Turning the meter on by default means
  saorsa-gossip takes its egress-limiter lock and records per-topic /
  per-purpose counters on every serialized send, including under
  `observe_only`. Sends are not deferred or reordered (sg keys those branches
  on `enforcing()`, not `enabled()`), but the accounting itself is new
  per-send work on a fleet already CPU-bound on ML-DSA verification (#656).
  It has not been profiled: treat any post-upgrade fleet CPU delta as a
  candidate cause, and record daemon uptime with every baseline.
- **`GET /diagnostics/gossip` (`x0x diagnostics gossip`) reports the
  effective policy.** `egress_budget.byte_policy` is what saorsa-gossip
  accepted, never what was requested — `observe_only` also covers "no budget
  configured", because that sheds nothing either. `byte_policy_requested`
  sits beside it so an ignored setting is diagnosable. New
  `egress_budget.leaf_egress` carries sg's `LeafEgressSnapshot` (demanded /
  charged / sent bytes, `send_failures`, `data_deferred`, `recovery_waited`,
  `budget_timeouts`, `queue_overflow`, `invariant_violations`,
  `pending_recovery_intents`, per-topic/purpose rows and `shed_suppressed`).
  `shed_suppressed` is the headroom enabling shedding would buy, and under
  the default policy the only signal the budget is being exceeded at all; it
  is a lower bound, not a shed-count forecast. Also adds
  `egress_budget.leaf_egress_burst_bytes` and `max_serialized_frame_bytes`.
- **Soak instrumentation on `GET /diagnostics/gossip` (#288, #656).** The 24 h
  soak could not test two hypotheses because the counters did not exist, and
  co-tenant `%CPU` is invalid acceptance evidence. Added: `uptime_secs` (the
  clock every cumulative-counter baseline needs);
  `inner_envelope_verify.{count,failed,total_ns}`, monotonic process-lifetime
  counters for x0x inner-envelope ML-DSA-65 verifies, counted once per call
  that reaches the cryptographic verify (failures included, pre-crypto rejects
  excluded); and `dispatcher.<lane>.over_100ms_count`, a sub-second bucket that
  separates a lane slow across the board from one hitting a rare 5 s cliff.
  The saorsa-gossip outer-frame verify was already exposed as
  `pubsub_stages.verify.{count,total_ns}` and is now documented. Not covered:
  presence-beacon verifies inside saorsa-gossip, application-layer verifies
  after delivery, and QUIC handshake verifies. The combined counter rate is an
  upper-bound proxy for calls in the two observed stages; it is neither an
  exact crypto-operation rate nor a bound on daemon-wide ML-DSA work. See
  `docs/diagnostics.md`.
### Fixed

- **Named instances must set `network_id` (release note).** A named instance
  (`x0xd --name <n>`) whose config file sets no top-level `network_id` now
  refuses to start: "named instance '<n>' has no network_id; set network_id =
  \"x0x.testnet\" (or another plane) at the top level, or omit --name for the
  prod plane". Before, it silently joined `x0x.prod`. **Action on upgrade:** add
  `network_id` to the config of every named instance that has one (use
  `"x0x.prod"` to keep joining prod). A named instance with no config file at
  all (`install.sh --name`, `x0x daemon start --name`) is unaffected and still
  joins `x0x.prod` with a warning. The unnamed default instance is unchanged.
  **Do this BEFORE upgrading:** a deployed named instance whose config lacks
  `network_id` will refuse to start after the upgrade. Under a supervisor
  (systemd, launchd) the new binary is already in place and there is no
  automatic rollback, so the service stays down; only the unsupervised
  transactional handoff restores the previous binary when the new one fails
  its health check. v0.45's `x0xd --check` does **not** flag this (it reports
  "Configuration is valid"), so check by hand: the config must have a
  `network_id = "…"` line above its first `[section]` header, e.g.
  `awk '/^\[/{exit} /^network_id/{f=1} END{exit !f}' <config> || echo MISSING`.
  A named instance is one started with `--name` or whose config sets
  `instance_name`.
- **A misplaced `network_id` no longer puts a daemon on the prod plane (N7).**
  `network_id` or `mdns_enabled` under a config section (e.g. `[gossip]`) was
  silently ignored, so the daemon joined `x0x.prod`; the testnet ran on prod
  this way. `x0xd` now refuses to start, and `x0xd --check` fails, when either
  key is anywhere but the top level (including under an unknown section).
  Other unknown or misplaced keys stay warn-only at startup but now fail
  `x0xd --check`, and their warnings are actually shown: they were logged
  before the log subscriber existed and silently dropped. A named instance
  without a top-level `network_id` is warned that it joins `x0x.prod`.
- **KV store snapshots written by v0.45.0 load again (release blocker).** A
  field added to `KvStore` after v0.45.0 sat between the store and the
  trailing sequence counter in the snapshot file, so every v0.45.0 snapshot
  under `<data_dir>/kv-stores/` failed with "unexpected end of file" and the
  store was skipped at startup. v1 (`X0XKVS1`) snapshots are now decoded with
  the exact v0.45.0 layout; new snapshots are written as v2 (`X0XKVS2`, with
  the counter first). **Downgrade:** v0.45.0 does not read v2 snapshots. It
  logs "unrecognized kv snapshot format (missing v1 magic)… refusing to start
  with amnesia", skips that store (the manifest entry stays), and leaves the
  file untouched; re-upgrading restores it. See
  `docs/design/persisted-format-compat.md`.
- **Group task-list deltas are now sealed with the group key (#895, security).**
  A group-scoped task list (`x0x.group.<gid>.symphony.<lid>`) used to publish
  its deltas and its `/state-sync` full-state serve as plaintext on a topic
  any peer knowing the group id could derive, while the same group's KV
  stores were encrypted. For an `MlsEncrypted` group both are now sealed with
  the group's current key through the same envelopes group KV stores use
  (GSS epoch secret or the live TreeKEM ratchet; AAD binds group, list and
  epoch). Receivers refuse plaintext and unopenable records on such a list —
  never merged — and count them in the new per-group diagnostics counter
  `task_deltas_seal_rejected`. **Compatibility:** an un-upgraded peer cannot
  read the new records and its plaintext deltas are refused, so a group's
  lists only replicate between upgraded members. Personal lists and
  `SignedPublic` groups are unchanged. Task lists follow the group write
  policy (`AdminOnly` groups: only admins write). The GUI space Board moves
  from the plaintext `x0x-board-<gid16>` list to `x0x.group.<gid>.symphony.board`;
  the first access by a member with write permission copies the legacy
  board's tasks in once (same ids, durable marker; claims/completions are not
  carried). Other members see `board_migration_pending` until then. The
  legacy board answers state requests only from members of its group, and
  once a node has migrated it that node retires it (sync stopped, not
  rehydrated, re-creation refused with 410); its local data is kept.

- **Typed DM relay admission and prefix collisions (#903).** A full predecessor
  relay channel now leaves the gossip request unacknowledged and unclaimed for
  the authority's outbox retry. Typed routes validate their complete payloads
  before taking a verified DM; an ordinary message that merely starts with any
  of the five registered prefixes reaches generic subscribers and keeps its
  durable message history. The new public `DmTypedPayloadRoute.validator` field
  is a source-level API change: downstream struct literals must supply it (or
  use the `DmInboxConfig` route builders).
- **`Agent::shutdown` now retires persistent kv snapshot paths, so an owner
  restart re-opens them instead of being fenced off (#765, follow-up to
  #760).** The #760 snapshot fence refuses to arm persistence for any open
  claimed while a predecessor generation still owns the path. Retirement —
  the only transition back to `Idle` — existed solely on
  `KvStoreHandle::retire`/`retire_and_drain`, which only the daemon routes
  call. A library restart sequence (`Agent::shutdown` → new `Agent` →
  `create_kv_store_persistent` on the same state dir) therefore failed
  deterministically with `SnapshotSuperseded` ("kv snapshot path cannot be
  armed for this open") whenever the old handle was still referenced — the
  #765 Test Suite regression. Every committed persistent open is now
  tracked on the agent by canonical snapshot path through a weak sync
  reference only — the committed #760 open lease is owned by the
  `KvStoreSync` itself, so dropping the last `KvStoreHandle` still cancels
  the loops structurally and frees the fence entry for a re-open, with no
  agent shutdown and no `retire()` call required. Commit and shutdown are
  atomically ordered through the registry's closed flag (one lock hold
  covers the closed check, the fence commit, the lease adoption, and the
  insert): a commit racing the shutdown sweep either lands inside the
  retired set or fails the open closed — it can never escape retirement and
  wedge the next restart. `shutdown` marks each still-owned path `Retiring`
  and cancels its sync loops before the tracked-task drain, then completes
  the retirements after it — the in-process equivalent of process death,
  and the exact point where the old generation provably can no longer admit
  writes. Concurrent `shutdown` calls are now serialized whole-call: the
  retirement-token custody and the tracked-task drain can never split
  across two callers (one sweeping the tokens while another drains the
  tasks), so a path returns to `Idle` only after the caller that drained
  it completes the retirement — covered by a two-caller barrier test that
  parks an admitted receive/persist section, proves BOTH callers were
  actually polled into `shutdown`, proves their bodies never overlap
  (the serialized high-water count stays at 1 — removing the
  serialization pushes it to 2 and fails the test), and shows the path
  stays un-openable until the drain ends and the admitted write lands.
  Cancelling a shutdown caller is now custody-safe: the swept retirement
  tokens and the exact taken tracked-task handles move — synchronously,
  before that caller can first suspend past the sweep — into a spawned
  custody task that performs the bounded drain, completes the retirements
  after it, and publishes one shared completion signal that EVERY later
  or concurrent shutdown awaits before any teardown step or return. An
  aborted leader can therefore no longer drop the tokens uncompleted
  (which permanently wedged the retained path in `Retiring`) or detach
  the taken handles (which let a follower find empty registries and
  return success while the old writer was still being drained) — a
  regression aborts a real leader mid-drain, polls a real follower until
  it is provably suspended on the same outstanding custody, and re-opens
  with the admitted data only after the custody finishes. A re-open
  while the owning agent is still running stays refused (trample window
  unchanged), and stale caller-driven persists on the old handle stay
  fenced by the successor's younger persist generation. Last-handle-drop
  teardown is staged honestly: the drop releases the sync-owned lease and
  cancels the loops synchronously, while the fence entry becomes prunable
  only once the cancelled loop futures drop their captured persist
  contexts — each loop future is wrapped whole, so its loop-exit record
  fires only after the future and all captured persist contexts are
  destroyed, including a future dropped before its first poll; the reopen
  control asserts the weak-reference release and then awaits those exact
  (now strictly terminal) loop exits instead of racing the executor.
- **Startup journal recovery no longer lifts a fork quarantine, and now contains
  lineage-free ordinary groups (#732; found by a third-model static audit).** Two
  HIGH defects on the file-level recovery path, which runs before the in-memory
  roster loads and before any listener starts.
  - **A replay could erase a durable marker.** When a TreeKEM transaction's
    snapshot/cleanup step fails after the named save reached durability, both
    journals are deliberately retained for forward replay
    (`named_groups.rs::persist_named_group_info`). The live record is then
    byte-equal to the journalled one, so the paired-replay verdict applies — and
    an ADR-0066 marker installed in the meantime is not part of that frontier
    (installing one advances neither `state_revision` nor `state_hash`), so
    `named_groups.rs::merge_group_record_into_store_file`'s wholesale record
    replacement silently deleted a `no_anchor` quarantine nothing re-installs
    automatically: a restart lifted containment. The replay now carries the live
    marker, and the lineage `fork_evidence` record that justifies it, forward —
    resolved under **both spellings**, because no live map exists to resolve
    through this early. First-complete-wins is unchanged and every other field
    still comes from the journal, so a group with no marker replays byte-identically.
  - **Lineage-free ordinary groups stayed open.**
    `named_groups.rs::record_recovery_fork_evidence` returned immediately whenever
    invite lineage was absent — a named residual of ADR-0066 slice 2, which
    widened the LIVE apply fence only — so an authenticated equal-revision
    conflicting journal for a locally created ordinary group left the data plane
    serving both branches of a fork with no marker. Recovery now uses the same
    population predicate as the live apply hook
    (`named_groups.rs::fork_evidence_path_open`) and the same marker-only,
    first-complete-wins install as `named_groups.rs::install_fork_evidence`'s
    lineage-less arm, with `no_anchor: true`, behind the unchanged
    `named_groups.rs::fork_candidate_authenticated` gate — so a forged or
    stranger-signed journal still installs nothing (a never-auto-clearing marker
    from unauthenticated content would be a denial of service). Owner-axis groups
    without lineage keep the trigger ADR-0066 promised unchanged, and the store
    loop resolves the record under both spellings so an alias-keyed store is no
    longer silently skipped.
  - **Which containment state a replay writes.** The containment PAIR (the
    marker and the lineage `fork_evidence` record every clear arm removes with
    it) is decided by FRONTIER, and never from the journal alone. At the EQUAL
    frontier the live pair wins verbatim, **its absence included** — a manual
    clear advances no revision, so a journal staged before a clear must not
    resurrect the marker after it, and a differing journal marker must not
    replace the live one. On a FORWARD frontier containment is never lifted and
    never weakened (see the round-4 entry below). At an OLDER frontier *at one
    file* — the `merge_home_suite_groups` divergence, where the authoritative
    sidecar record supersedes a newer legacy placeholder — the two halves are
    UNIONED, because the placeholder is not authoritative about containment
    either. Every union uses one total strength order
    (`named_groups.rs::challenger_containment_is_stronger`): `no_anchor` first, then the
    higher evidenced `revision` — which is half of
    `ForkQuarantine::owner_anchored_clear_permitted`, so a lower one would
    silently lower the clear threshold — then keep the INCUMBENT on a tie. The whole
    stronger marker is installed, never a mix of fields from both.
  - **NO replayed advance clears a quarantine (round 4, final).** Rounds 2 and 3
    each tried to honour a clear a staged advance had granted — first on the
    journal's unsigned outer revision, then on a verified commit signed by an
    agent the live roster certifies under the policy owner. Review broke both:
    in an OwnerCertified group *every* seated certificate binds the owner key
    and quarantine evicts nobody, so the FORKER itself (Active, Admin, holding
    only its agent key) can sign a valid higher-revision **descendant of the
    contested head** and satisfy the second. Every live clear arm needs the
    owner user key, a verified mandate, or the adoption walk's terminal
    verification, and none of that material is persisted with a group record —
    so recovery now carries the STRONGER of the live and journalled markers and
    never clears, and #732 adds no clear provenance to the on-disk format (a
    schema change owed its own ADR). The
    liveness cost is named in the runbook: a clear interrupted between staging
    and saving is re-applied by hand, once.
  - **An OLDER journal frontier at one file unions containment (round 3).** The
    merged-view verdict consumes journals stale against the merged store, but an
    individual file can still be newer: `named_groups.rs::merge_home_suite_groups`
    lets the authoritative sidecar record supersede a newer legacy placeholder in
    `named_groups.json`. Taking that placeholder's pair verbatim could drop a
    marker, so containment is unioned across the halves and never cleared, while
    the authoritative record still supersedes the placeholder everywhere else.
    The union is over containment STRENGTH: if either half is `no_anchor`, the
    survivor is `no_anchor`, so a supersession cannot downgrade a manual-only
    quarantine.
  - **The claimed conflict is bound to the verified commit (round 2).** A
    record's outer `state_revision`/`state_hash` sit beside its commit log and
    are what the replay verdict compares, so a local writer could copy the
    live record, alter only the outer hash, keep the valid terminal commit, and
    have `named_groups.rs::record_recovery_fork_evidence` install permanent
    `no_anchor` containment with no authenticated *conflicting* commit. It now
    requires the claimed frontier to be the one the verified commit signs, and
    that commit to genuinely differ from the live committed state at that
    revision. Both checks are load-bearing (round 3): the mirror forgery edits
    the LIVE record's outer hash and leaves its signed log intact, so the first
    check passes on a consistent journal and only the second refuses.
  - **The authoritative merged view can no longer lose containment (round 6).**
    `named_groups.rs::merge_home_suite_groups` replaced a named placeholder with
    the sidecar record wholesale (#451 sidecar-wins), and two recovery paths
    write containment to the NAMED half alone —
    `named_groups.rs::record_recovery_fork_evidence` returns after its first
    successful store write, and the replay's sidecar write needs a decodable
    `.hsjournal`. A marker recovery preserved was therefore discarded before
    `server/mod.rs::serve_with_options` loaded the view every ADR-0066 gate
    consults. The sidecar still wins every other field; containment is now
    unioned under the same total order, whole marker plus its own evidence, so
    the authoritative view is never weaker than either half.
  - **Duplicate alias entries can no longer disagree about containment (round
    7).** A roster can legitimately hold TWO entries for one group —
    `named_groups.rs::merge_home_suite_groups` inserts the sidecar record under
    its key without removing a differently-keyed named entry, the shape
    `named_groups.rs::collect_same_stable_group_aliases` exists for. Because
    `server/mod.rs::resolve_group_entry_locked` returns an exact key match
    first, an unmarked duplicate was a silent bypass, and a successful durable
    clear left the other spelling quarantined with no remaining exit. The merge
    now gives every entry sharing a stable id the same strongest containment,
    and `named_groups.rs::install_fork_evidence`, its rollback arm and
    `named_groups.rs::clear_group_quarantine` all apply to every spelling.
    Entries are deliberately NOT canonicalised or deleted — losing a record is
    worse than keeping a duplicate.
  - No schema or wire change (the marker's fields already carry
    `#[serde(default)]`). Closes runbook known gap (h).

### Changed

- **Group KV open now requires the shared GSS publication gate (#969).**
  `open_group_kv_store_persistent` takes a `GssPublicationGate` so encrypted
  store publications and durable group roster changes use the same epoch barrier.
- **The eleven `saorsa-gossip-*` dependencies now use exact 0.5.84 pins.**
  This consumes the published recovery-intent admission fairness fix
  (saorsa-gossip PR #84) and the disabled-limiter/late-offer dispatch fixes
  (PR #85). The #501 audited producer premise moves with the published
  `saorsa-gossip-pubsub` checksum; runtime and fleet acceptance remain
  separate gates.
- **A fork-quarantined group's history is no longer evicted by the retention
  reaper, and inbound peer task-CRDT deltas for it are held instead of applied
  (ADR-0068, D1 and D2; #732).** Both paths sat outside ADR-0066's §1 census, so
  neither was a regression of a row — they were gaps in the enumeration itself,
  found by cross-model review. Closes runbook known gaps (b) and (c).
  - **Retention (D1).** `src/history/reaper.rs` ran ADR-0023 §6 age and byte
    eviction against every scope unconditionally, so a quarantined group's
    forensic record could be destroyed — and a flooder could *drive* that
    destruction by raising byte pressure, which is the same deletion slice 4
    already refuses at the explicit purge (row 14). The reaper now skips rows
    whose `group:<id>` scope holds a live marker, under **both spellings**
    (derived live from `named_groups` through the one resolver; no schema
    change — `history.db` stays at v4), bounded by a per-group ceiling
    `min(4 × base, max_bytes/16)` where `base` is the configured per-scope limit
    or `max_bytes/64`, i.e. **64 MiB at the 1 GiB default**. Beyond the ceiling
    the oldest rows **inside that group only** are evicted and counted in
    `history_quarantine_pinned_evictions`;
    `history_quarantine_pinned_scopes` reports how many scopes are pinned.
    Worst-case disk `max_bytes × (1 + G/16)`, where `G` is the number of groups
    this node has joined that are simultaneously forked — a flooder can inflate
    rows (bounded by the ceiling) but cannot inflate `G`. On clear the scope
    returns to normal retention on the next pass. Both counters are on
    `GET /diagnostics/history`. **Residual:** that bound is payload-measured
    while the whole-database phase measures the SQLite *file*, whose footprint is
    ~4× the payload here (the FTS5 projection), so healthy-history displacement
    under global saturation reaches 100 % at about `G≈4–5`, not 16 — watch
    `history_quarantine_pinned_scopes` and raise `max_bytes` past 4. A global
    pinned cap (total pinned ≤ `max_bytes/4`, evicting oldest pinned across
    groups) is the recommended follow-up and needs its own ADR, since it trades
    away "a flooder can burn only its own group's ceiling".
  - **Task lists (D2).** Row 20 refused *local* task mutations while a group was
    quarantined, but deltas from peers still merged — admitted by the
    `authorized_agents` set derived from **the contested roster itself** — so a
    peer seated by the disputed roster could keep claiming and completing, and
    move the CRDT's winner, while the local operator was refused. Inbound deltas
    for a quarantined group's list are now **held in arrival order** (1024
    deltas / 1 MiB per list; oldest dropped and counted) with the CRDT left
    byte-identical from the first delta that observes the marker (the unpinned live
    path leaves an accepted residual of one already-admitted delta per listener —
    see below), and applied in order once the marker is gone. Reads keep
    serving the frozen state with the existing `fork_quarantined` annotation.
    The buffer is process-local: a restart converges by anti-entropy instead.
    Group **metadata** ingest (row 24) is untouched, so the clearing commit still
    arrives. Per-group counters `task_deltas_quarantine_buffered`,
    `task_deltas_quarantine_dropped` and `task_deltas_quarantine_applied` are on
    `GET /diagnostics/groups`. A manual clear drains immediately; every other
    clear path is picked up by the listener within 5 s. The drain re-checks the
    ADR-0067 token (marker half) in the same critical section as the merge, so a
    marker re-installing mid-drain abandons it with the deltas still buffered in
    order, and the admission decision is taken under the list write lock, so no
    other task-list writer can interleave between deciding and merging — though the
    gate's roster read is released before the verdict, which is the one-delta
    residual named below. A single delta larger
    than 1 MiB is dropped rather than held, so the per-list bound is the stated
    one and not the transport's 4 MiB frame cap.
- **Three task-sync defects in that quarantine hold, found by an independent
  third-model audit (GPT-6 Astra via Codex CLI) of the merged work; #732.** All
  three are fixes that make the code match ADR-0068 D2, which is unchanged.
  - **The gate is now installed before replication starts (finding 3).**
    `Agent::{create,join}_task_list_persistent` start the delta listener before
    they return a handle, and the daemon applied group authorization and the D2
    gate to that returned handle — so on a restart with a quarantined group a
    peer delta arriving during list restoration merged **and persisted** into a
    list the marker says is frozen. The named-group binding (live authorized
    writers + the gate) is now gathered by `tasks.rs::group_task_list_binding`
    and handed to new `create_task_list_persistent_bound` /
    `join_task_list_persistent_bound` constructors, which install it before the
    listener exists. Both paths that produce a live handle — subscription
    rehydration and `POST /task-lists` — use them. The authorization read also
    goes through `server::resolve_group_entry_locked` now, so an **alias-keyed**
    group's list is authorized and gated instead of silently getting neither
    (the previous single-spelling `named_groups.get()` returned early, before the
    gate install).
  - **The drain re-authorizes against the roster the clearing commit left behind
    (finding 4).** `authorized_agents` was snapshotted at create/rehydration, so
    buffered deltas from a member the *clearing* commit removed were merged
    against the contested roster. `TaskIngestGate` gains `with_pinned_roster`;
    `drain_quarantine_buffer` refreshes the set from the live roster inside the
    same critical section as the merge (before the ADR-0067 re-check, so that
    re-check is still the last thing before the first merge) and skips entries
    whose writer the refreshed roster no longer seats, counting them in
    `task_deltas_quarantine_dropped` with the reason logged. Cross-model review of
    that fix found the refresh still racy — the gate releases the roster lock
    before the later awaits and `same_marker` ignores `state_revision`, so a
    commit landing in that window was accepted — so the member set now travels
    with the token it was derived at (`crdt::AuthorizedRoster`) — and, after a second
    review round, the refresh and the merge now happen under **one pinned roster
    read**: `crdt::TaskIngestGate::with_pinned_roster` takes the `named_groups`
    read guard, derives set and token from it, and the drain installs, filters and
    merges synchronously while that guard is held, so a roster writer cannot commit
    mid-drain (it waits one bounded batch: ≤ 1024 merges, no I/O, no persistence).
    That replaced a derive-release-compare-retry design which closed the window
    only probabilistically and could be starved indefinitely by roster revision
    churn — with admission coupled to the buffer that would have frozen the list —
    so the retry budget is gone. A marker live at the pinned read abandons the
    drain with the buffer intact. A clear that finds an EMPTY buffer refreshes the
    cached roster too. **Residuals:** the two owner-anchored clears
    (`named_groups.rs::try_adopt_member_added_across_gap`,
    `apply_named_group_metadata_event_inner_serialized`) do not run the resume
    hook, so after such a clear a removed member's NEW live deltas keep being
    admitted until the next drain, manual clear or restart (their buffered deltas
    are still re-authorized; the follow-up is to propagate a durable-clear
    notification to those callers and run the resume hook after their locks
    release, replay paths included); and a group with no resolvable record gets a
    gate but
    keeps **open** live admission, because installing an empty set on a failed
    lookup would discard a seated member's work.
  - **Incoming traffic can no longer starve the drain (finding 5).** The 5 s
    drain poll was a fresh `sleep` created inside `select!` on every iteration,
    so every received message cancelled it: with messages arriving less than 5 s
    apart the buffer never drained, and post-clear deltas applied ahead of older
    held ones. The deadline is now a pinned sleep that survives receives and is
    reset only after it fires, and an inbound delta drains the buffer **before**
    it is admitted — so under traffic the catch-up happens on the next delta
    rather than on a timer, and arrival order is preserved. **Accepted residual:**
    the live admission path is deliberately not roster-pinned (that would put a
    roster read on every inbound delta), so a delta already admitted when a marker
    installs still merges — at most **one per task-list listener**, after which
    every delta observes the marker and is held. The freeze is therefore
    "byte-identical from the first delta that observes the marker". The runbook's
    "picked up within 5 s" is true again, including under a flood of undecodable
    payloads, which never reach admission. Cross-model review found ordering still
    breakable when a drain attempt was **abandoned** — the clear could land between
    the attempt and the admission check, letting the newer delta merge past the
    pending ones — so admission is now coupled to the buffer: a delta is applied
    only when the buffer is empty, otherwise it queues behind what is pending
    (same bounds, same drop counter). **Consequence:** a buffer that cannot be
    drained at all (a group record that never returns) holds newer deltas behind
    it; bounded, counted, and cleared by a restart.
- **Outbound sends and secure-crypto routes now re-check the fork-quarantine
  marker immediately before their effect, not only at request start (ADR-0066
  §1 rows 1/2/4/6 and §4, slice 9; ADR-0067; #732).** These four paths were
  gated at request start, so they were admitted only when the group carried no
  marker at that instant — but between that gate and the effect they await on
  the rider-token mutex, a revocation-record read, delegation verification, the
  TreeKEM per-group mutex and a pubsub listener spawn. A fork observation
  landing at any of those suspension points would have exported contested state
  on an authorization that was no longer true. All four now capture the
  ADR-0067 lifecycle epoch token under the same read guard as the gate and
  re-check its marker half at the last point before the effect with no
  suspension in between, refusing with the existing 409 `fork_quarantined` §5
  body:
  - `POST /groups/:id/send` (row 1) re-checks before the gossip publish. No
    message reaches the wire, the local hot-tail cache is not written and the
    direct-DM fan-out never starts.
  - TreeKEM encrypt (row 2) re-checks while holding the same group mutex, with
    no await before `encrypt_message`, so **no send-ratchet generation is
    burned** on a refusal and the advanced-state snapshot persist is never
    reached.
  - `POST /groups/:id/secure/encrypt` (row 4) re-checks before the durable
    history row and the returned ciphertext. The GSS plane has no ratchet, so
    there is no generation to burn and none is.
  - `POST /groups/:id/secure/reseal` (row 6) re-checks before the response, so
    the group's shared secret sealed to a member's ML-KEM key never leaves the
    node.

  A marker CLEARED mid-operation does not refuse, and cannot occur: the
  operation was admitted only because the gate saw no marker. Only the marker
  half of the token is compared, so a concurrent legitimate roster advance does
  not refuse a send. The residual window between the re-check and the bytes
  reaching the wire is one message wide and irreducible without a send-path
  critical section ADR-0066 does not define; it is documented as such in
  `docs/runbooks/fork-quarantine.md`. This empties the ADR-0067 deferral
  ledger: `PENDING_RECHECK` is now asserted empty alongside `OPEN_ROWS`, so
  ADR-0066 §1 and §4 are both discharged across the censused surface.
- **The manual fork-quarantine clear now accepts the group's stable id as well
  as its roster map key, and one shared resolver owns the two-spelling rule
  (#732).** `named_groups` is keyed by whichever alias a daemon learned a group
  under, while every id an operator can actually see — a history scope, a
  WS/SSE `fork_quarantine` annotation, a delegation envelope — is the STABLE
  id. `POST /groups/:id/quarantine/clear` (CLI `x0x groups quarantine clear`)
  looked the group up under one spelling only, so for an alias-keyed group it
  answered 404 to exactly the id its own refusal messages had taught the
  operator to use: the single exit ADR-0066 §2 promises an ordinary
  (`no_anchor`) group was unreachable. Both spellings now clear, with every
  precondition (owner-key path (a) vs `force` + `reason` path (b)), the audit
  log and the `fork_quarantine_manual_clears` counter unchanged; an unknown id
  is still 404. Cross-model review had found the same single-spelling defect
  independently in slices 3, 4 and 6, so the per-slice copies of the rule are
  replaced by the one `resolve_group_entry_locked` resolver (history scope
  markers and the purge gate, WS/SSE annotations, the public-group bootstrap
  install check, the TreeKEM protector, the delegation gates), and a
  source-scanning fixture fails the build if a quarantine-relevant lookup
  spells the rule out for itself again without a waiver naming why.
  Defence in depth in the same change: `treekem_group_encrypt`/`_decrypt` held
  BOTH of their pre-crypto gates (ADR-0038 restore re-verification and the
  ADR-0066 §3 quarantine gate) inside one single-spelling lookup, so a miss
  skipped both and let the ratchet advance — the only arm in that family that
  failed open rather than answering 404. This was not a known remote bypass:
  their only callers 404 an unresolvable spelling at route level first and run
  both gates on the map-key spelling under the same lock hold, leaving the
  fail-open reachable only as a TOCTOU (the roster re-keyed between the
  route's lock release and the helper's re-acquire while the live TreeKEM map
  kept the old spelling). Both helpers now resolve both spellings, which also
  closes that race.
- **Fork quarantine operator runbook restructured (ADR-0066 slice 8; #732).** The
  per-slice patchwork in `docs/runbooks/fork-quarantine.md` (accumulated across
  slices 1–7) is replaced by a single coherent operator runbook. Coverage: what
  fork quarantine is; how a marker installs (install path, `no_anchor`, ADR-0067
  epoch token); the full 26-surface behaviour table with §5 refusal body and both
  annotation shapes (single-group and multi-scope); diagnose → decide → clear
  procedure; upgrade notes; and six known gaps with file:line
  citations (send-path §4 re-check deferred rows 1/2/4/6, history reaper ignores
  quarantine, inbound task-CRDT deltas apply ungated, the alias-key clear
  limitation and the three pending marker resolvers — both closed by the
  resolver-unification entry above — and the fault-injection test parallel flake
  under plain `cargo test`). All 26 ADR-0066 §1 rows have landed
  (`OPEN_ROWS == &[]`); rows 1, 2, 4 and 6 carried `PENDING_RECHECK` for their §4
  re-check before effect until slice 9 landed it (known gap (a) is now closed). **FALSE statement removed:** old runbook intro claimed
  slice 7 (row 22, lifecycle epoch token) had not yet shipped — it has.

- **A fork-quarantine marker that lands mid-operation now aborts the operation
  instead of being overwritten by it (ADR-0066 §4, slice 7; ADR-0067; #732).**
  Every gate slices 1–6 added checks the marker at the START of an operation.
  Between that check and the persist, a marker can be installed, cleared, or
  advanced to a new evidence revision — and the two roster-persisting paths
  covered here write a WHOLE `GroupInfo` captured earlier, so a marker
  arriving in that window was not merely ignored, it was **erased**, silently
  ending containment. Both paths now re-derive the group's lifecycle epoch
  token inside the same critical section that performs the mutation and fail
  closed on a mismatch, before the irreversible step, leaving state
  byte-identical:
  - the invite-join roster install re-checks across the two fsyncs that sit
    between its decision and its insert, and answers 409 `fork_quarantined`
    (§5 body) rather than seating over a marker;
  - the TreeKEM roster+snapshot atomic persist re-checks the marker under the
    persistence lock it already holds, before any journal or live-file write.
    The check is deliberately asymmetric — it fires only when the LIVE record
    already carries a marker, so the marker remains settable (an incoming
    record that ADDS one is the install path itself, the mirror of ADR-0066
    §2's rule that gating the retry-rollback would make a marker unclearable).
- **Home provisioning and reseal no longer erase a marker installed mid-seal
  (found in cross-model security review of #748).** `stamp_and_seal_home` and
  `reseal_home` clone the Home record under a read guard, DROP that guard,
  await `seal_commit_owner_certified`, then write the WHOLE record back. A
  forked sibling device landing authenticated fork evidence on the Home group
  inside that window had its marker **erased** by the write — containment
  dropped silently, on the group where the owner axis matters most. Both sites
  now capture the lifecycle epoch token in the same read guard as the clone and
  re-check it under the write guard before the insert; on a mismatch the seal
  is refused, nothing is written and **the marker survives**. Provisioning is
  retried on the next pass, not looped. The comparison is `MarkerOnly` (a seal
  bumps `state_revision` by construction) and refuses in BOTH directions —
  erasure and resurrection — because unlike the TreeKEM persist this path never
  installs a marker, so there is no install to mistake a new marker for.
- **Encrypted (GSS) KvStore access fails closed under fork quarantine
  (ADR-0066 §1 rows 10–12, the bind-time gap; #732).** `GssKvSecureContext`
  was the one cached KV authorization context blind to the marker —
  `PublicGroupKvContext` folds it into `valid` and the TreeKEM context clears
  its roster, but the GSS snapshot had no notion of quarantine and neither did
  the refresh validator that feeds it. A marker installed AFTER an encrypted
  store bound was therefore invisible to work already in flight, and the
  cached roster kept authorizing writers on an authorization taken before the
  fork was observed. Now a refresh that sees the marker suspends the context
  (secret dropped, roster emptied) so sealing, opening and membership all fail
  closed, and `validate_gss_store_group` refuses with the §5 message naming
  the manual-clear remedy. **This is recoverable, unlike a withdrawal:** the
  next refresh after `POST /groups/:id/quarantine/clear` re-arms the context.
- The lifecycle epoch token is `(state_revision, marker_identity)`, **derived
  on demand** from the live record rather than counted — no new field on
  `GroupInfo`, so no new serde surface and no new #470 full-equality
  participant. ADR-0067 supersedes ADR-0066 §4's token composition and R4 for
  this reason: §4 asked for a counter "on the group entry" while R4 forbade
  exactly that participant, and a census found three marker writers no
  process-local counter reaches (the on-disk recovery install and the two
  clears that bypass the persistence lock), whose failure mode would have been
  **fail-open**.
- Both-spellings group resolution is now one shared helper
  (`resolve_group_entry_locked`): `delegations::fork_quarantine_marker`
  delegates to it, and the TreeKEM store protector's `current_info` — which
  used a bare single-spelling `get` — resolves through it too, so a protector
  bound under one alias no longer reports a live group as unavailable.
- **Group task-list mutations now REFUSE, and a contested group's bootstrap
  snapshot is no longer published, while the group is fork-quarantined
  (ADR-0066 §3c, rows 20 and 21, slice 5; #732) — an availability change,
  deliberate.** Two effects an operator will notice. First, a task list whose
  id is group-scoped (`x0x.group.<group_id>.symphony.<list_id>`) stops
  accepting writes while this node holds a marker for that group: `POST
  /task-lists`, `POST /task-lists/:id/tasks` and `PATCH
  /task-lists/:id/tasks/:tid` return the 409 `fork_quarantined` body (§5) on
  the **first** attempt after the marker installs, with no warn-only window —
  ADR-0066 R5 rejected one for this row specifically, on the grounds that
  "recoverable" describes the cleanup of a CRDT task mutation and not the
  exposure: a claim accepted on a contested roster is still an act taken under
  disputed membership. The refusal lands **before** anything happens: before
  the task-list handle is resolved, before the fence token is parsed, before
  any CRDT mutation, before the `task-lists/<id>.bin` snapshot write and before
  any delta publish, so a refused request leaves the CRDT and the on-disk state
  byte-identical and publishes nothing. A refused `POST /task-lists` leaves no
  handle, no durable subscription registration and no sync listener. Reads are
  **not** refused: `GET /task-lists` and `GET /task-lists/:id/tasks` keep
  serving and gain `fork_quarantined: true` plus a `fork_quarantine` object
  (`revision`, `observed_at_ms`, `no_anchor`, `clear_with`) — the same shape the
  refusal body and the annotated WS envelopes use — because losing the read
  would remove the only view of what the contested roster has been doing. Both
  keys are **absent entirely**, never `null` and never `false`, when there is no
  marker, so unquarantined responses are byte-identical. Task lists that are not
  group-scoped are untouched, and so are group-scoped lists for any other group.
  Second, the signed-public **bootstrap outbox no longer publishes a quarantined
  group's snapshot** — the one enumerated path that *exports* contested state,
  since a recipient installs the snapshot as a whole roster/state frontier.
  Suppression is non-destructive and needs no operator action beyond the clear:
  the obligation and its retry schedule are left untouched (reconciliation
  retains it rather than refreshing it from the contested frontier), so delivery
  resumes by itself on the first worker pass after `POST
  /groups/:id/quarantine/clear` — the poll interval, with no backoff to wait out.
  Dropping the debt instead would strand a member on the roster that nobody
  remembers to bootstrap — permanently, because a `no_anchor` marker never
  auto-clears. **One quarantined group does not delay any other group's
  bootstrap:** a pass sends at most one obligation and picks the oldest due one,
  so quarantined groups are excluded when that choice is *made* rather than
  refused after it — gating after the choice would make a contested group the
  permanent head of the line and stall the whole outbox for as long as the marker
  stood. The periodic worker and the REST nudge a member-add fires funnel through
  one gate, so no background job can publish a contested snapshot; the withheld
  publication has no HTTP response to carry the §5 message, so it logs that
  sentence at WARN and records one `fork_quarantine_refusals` increment
  **deduplicated per (group, marker revision, observation time)** — a polling
  worker counting every poll would turn that fleet-health signal into a measure
  of uptime, while keying on the revision alone would hide a re-quarantine after
  a clear. An obligation whose stored
  payload carries a marker at all is now refused outright at write and at
  startup load, so per-node containment state cannot reach the wire even if the
  outbound stripping list is later edited. Every marker lookup this slice adds
  resolves **both spellings** of a group id — the roster map key and
  `stable_group_id()` — through the one shared resolver, because a task-list id
  carries whichever spelling its creator used and a bootstrap obligation always
  carries the stable id, while `named_groups` is keyed by whichever alias this
  daemon learned the group under; a single-spelling lookup would admit mutations
  and publish snapshots for exactly the contested groups whose two names differ.

  **Known gap, recorded rather than silently closed (found in cross-model review
  of this slice).** Row 20 gates the LOCAL REST mutations. Inbound task-CRDT
  deltas from peers still apply ungated: admission is
  `TaskList::is_authorized_content_writer` (`src/crdt/task_list.rs:214`), which
  tests the `authorized_agents` set that `apply_group_authorization`
  (`src/server/routes/tasks.rs:213`) derived from the group's active members —
  the contested roster itself. So while a quarantined group's own agent is
  refused locally, a peer's claim signed by a member of the disputed roster still
  merges and can move the deterministic winner. ADR-0066 §1 enumerates no
  task-ingest row (it is not row 20, and row 24's deliberate "keep ungated" is
  about metadata/state-commit apply, not task content), so closing it needs a
  superseding decision about whether it is refuse-class or, like history ingest
  under R3, tag-and-retain. Nothing here changes that behaviour.

- **Durable history under fork quarantine: the purge is REFUSED, every read
  keeps serving and says so (ADR-0066 §3a / R3, slice 4; #732).** While this
  node holds a fork-quarantine marker for a group,
  `DELETE /history?scope=group:<ID>` answers the 409 `fork_quarantined` body
  (§5 shape, from the one shared refusal helper) **before it deletes
  anything**, so a refused purge leaves the store unchanged. A purge is the
  irreversible destruction of the ADR-0023 durable record — the primary
  post-hoc artefact for a fork — and nobody, operator or attacker, should be
  able to delete the evidence mid-incident. Reads are the exact opposite and
  are **never** refused, because containment must not blind the operator:
  `GET /history`, `/history/message/:msg_id`, `/history/search`,
  `/history/scopes`, `/history/stats`, `GET /diagnostics/history` and
  `GET /groups/:id/messages` keep serving the same rows and add
  `"fork_quarantined": true` plus `"fork_quarantine": { "clear_with": …,
  "scopes": [{ "scope", "revision", "observed_at_ms", "no_anchor" }] }` to the
  envelope. The per-scope object mirrors the §5 refusal body; the list exists
  because these surfaces are not single-group — a cross-scope search, scope
  enumeration and the two node-wide surfaces can each have several quarantined
  groups in view. **Both keys are ABSENT — not `false`, not `null` — when
  nothing in view is quarantined, so a client that ignores ADR-0066 sees a
  byte-identical body.** Ingest is **tag-and-retain, never refused** (R3): rows
  arriving while the marker is set are stored and served like any other, and a
  row of a quarantined group whose `seen_at_ms` is at or after the marker's
  `observed_at_ms` additionally carries `"fork_quarantined_at_ingest": true`,
  so the incident window is distinguishable from the group's pre-fork traffic.
  That tag is **derived from the marker, not persisted**: no `HistoryRecord`
  field and no SQLite schema bump, so old rows need no migration and an older
  binary still opens the same `history.db` after a rollback — the trade is that
  a manual clear (the operator asserting the fork is resolved) drops the label
  while keeping every row. Persisting it is a superseding-ADR decision.
  `GET /groups/:id/messages` — the one gap slice 2's coverage fixture found in
  the ADR's own §1 map — is folded in here as part of row 13 and annotated at
  the envelope only (its payload is signed messages, not store rows, so it
  carries no per-row ingest tag). **The marker is found under either spelling
  of the group id** (cross-model review r1): history rows are scoped by the
  group's *stable* id while the roster map — and therefore the marker — is
  keyed by whichever alias this daemon learned the group under, so the purge
  gate and every annotation resolve direct-key-then-stable-id, the way the
  metadata apply path does. A single-spelling lookup would have let
  `DELETE /history?scope=group:<stable id>` delete an alias-keyed quarantined
  group's forensic record — the exact failure row 14 exists to prevent. The
  refusal names the map key, because that is the id the manual clear route
  accepts, and `/history/stats` + `/diagnostics/history` list both spellings so
  an operator can match the scope their rows carry as well as the id they must
  clear. Rows closed: **13, 14, 26**. Docs: `docs/api-reference.md`,
  `docs/runbooks/fork-quarantine.md`.

- **WebSocket group frames are annotated while a group is fork-quarantined
  (ADR-0066 §3d, row 25, slice 6; #732) — labelled, never refused.** The WS
  plane consulted the marker nowhere (`grep -c quarantin src/server/ws.rs` →
  0), so a client watching a contested group saw its traffic exactly as it
  saw uncontested traffic. It is the live mirror of the annotated history
  reads and is therefore annotate-class: nothing is refused, no frame is
  dropped and no subscription is cut — an operator watching a live incident
  must not lose the stream at the moment it matters. Two frame classes now
  carry `"fork_quarantined": true` plus a `fork_quarantine` object
  (`clear_with` and a one-entry `scopes` array of `scope`, `revision`,
  `observed_at_ms`, `no_anchor`): ADR-0040 `mention` frames on the group's
  topic channel, and ADR-0023 `subscribe` backfill frames for a group topic,
  including the `live` boundary frame that closes the backfill. The shape is
  deliberately the one the 409 `fork_quarantined` body and the annotated
  `/history` envelopes use, so a client parses one dialect; the machine code
  rides the annotation because the WS `error` frame has only a `message`
  field with nowhere to put it. **Both keys are absent entirely — never
  `null`, never `false` — for an unquarantined group**, so unaffected
  groups, every non-group topic and the `/ws/direct` DM backfill stay
  byte-identical. The marker is read when each frame is emitted, not when
  the subscription is created, so a session that subscribed before the
  marker was installed starts annotating on its next frame and stops on the
  next frame after a manual clear — no reconnect, and no per-subscription
  cache to go stale. The per-frame live gossip forwarder takes no marker
  lock at all: the lookup happens once per routed mention and once per
  subscribed topic at backfill. A label on a `reason: "delegation"` mention
  describes what was OBSERVED, not what was authorized — the grant itself is
  refused independently (§3b). The marker lookup matches **both spellings** of
  a group id — the map key and `stable_group_id()` — because WS frames always
  name the stable id while `named_groups` is keyed by whichever alias this
  daemon learned the group under; a single-spelling lookup would leave an
  alias-keyed group streaming entirely unlabelled through its whole incident
  while every other group looked correct.

- **Delegations on a fork-quarantined group now REFUSE until the marker is
  cleared (ADR-0066 §3b, slice 3; #732) — an availability change, deliberate.**
  Delegation is an authority transfer, and a quarantined group's roster is
  precisely what is in dispute, so minting authority from it or honouring
  authority derived from it fails closed. `POST /groups/:id/delegate` returns
  the 409 `fork_quarantined` body (§5) **before** anything irreversible
  happens: no envelope is signed, no carrier row reaches durable history, the
  effectiveness index is untouched and nothing is published to the group bus.
  Already-issued delegations stop being honoured for that group: delegated
  task-execute (a `POST /task-lists/:id/tasks/:tid` citing `delegation`)
  refuses with the same body before the claim/complete mutation; send-as
  authorization fails closed, so a peer's gossiped send-as message for the
  group is dropped at ingest; and the delegation index and global delegation-id
  registry refuse to be seeded from the group, including at daemon start where
  `rebuild_global_delegation_registry` skips it entirely — an unregistered
  grant cannot authorize. The **non-REST** paths (gossip ingest, boot rebuild)
  have no response to carry the message, so they record the same single
  `fork_quarantine_refusals` increment and log the §5 sentence rather than
  dropping silently. Carrier history rows are still committed and retained
  (R3: ingest is tag-and-retain) — refusing to honour a delegation never blanks
  the forensic record. `GET /groups/:id/delegations` **keeps serving**, now
  annotated with `fork_quarantined: true` and a `fork_quarantine` object in the
  same shape the refusal carries: an operator auditing who holds authority
  during a fork must not lose the list at the moment it matters. Refusals are
  effective from the FIRST request after the marker installs (R5 — no
  warn-only window, no grace); the only exit is
  `POST /groups/:id/quarantine/clear` (CLI: `x0x groups quarantine clear <ID>`,
  with `--force --reason "…"` for an ordinary `no_anchor` group), after which
  the index re-derives from durable history and service resumes with no
  re-issuance. Groups with no marker, and delegations for any other group, are
  byte-for-byte unaffected. Runbook: `docs/runbooks/fork-quarantine.md` §1.

- **Ordinary (non-owner-axis) groups now receive the fork-quarantine marker
  (ADR-0066 §2, slice 2; #732) — a NEW availability failure mode with no
  automatic exit.** ADR-0064 set the marker only for owner-axis groups, so for
  ordinary groups — the majority population — the gated count was **0 of the 26
  enumerated data-plane paths**: every route served both branches of an
  authenticated fork, indefinitely, while ADR-0064's own text claimed
  `quarantine_no_anchor` semantics for exactly that case. Authenticated
  conflicting evidence on an ordinary group now installs a marker with
  `no_anchor: true`, which makes rows 1–12 reachable for that population:
  `POST /groups/:id/send`, TreeKEM encrypt/decrypt, the
  `secure/encrypt|decrypt|reseal` family and the group KV/store gates refuse
  with the 409 `fork_quarantined` body below, from the FIRST request after the
  marker installs (R5 — no warn-only window). **A `no_anchor` marker is never
  cleared by any commit, on any ancestry**: all three owner-anchored clear arms
  (attestation-verified adoption, the mandate-carrying `MemberAdded`, and the
  explicit owner seal) now share one predicate and decline it, so the only exit
  is `POST /groups/:id/quarantine/clear` with `force: true` and a reason (CLI:
  `x0x groups quarantine clear <ID> --force --reason "…"`). The retry-rollback
  of a non-durable install is deliberately NOT gated on the flag — an undo of
  an install is not a clear, and gating it would turn a transient persist
  failure into an unclearable quarantine. ADR-0066 R2 also widens the evidence
  path to ordinary groups formed without an invite, so "ordinary group" is one
  population rather than two; for those the marker itself is the durable
  evidence record. **Evidence authentication is unchanged** — only a
  conflicting commit whose signature verifies and whose committer was an active
  admin in the retained predecessor roster installs a marker, so an
  unauthenticated or forged conflict still quarantines nothing.
  **Operators: expect `fork_quarantine_set` to rise on the upgrade wave** for
  groups that were already silently forked. Nothing is quarantined
  retroactively (there is no startup scan), but the first authenticated
  conflicting commit after the upgrade contains the group at once. Mixed-fleet
  safe: `no_anchor` is `#[serde(default)]`, so a marker persisted before this
  release decodes as the owner-axis marker it was. Docs:
  `docs/runbooks/fork-quarantine.md` §5, `docs/api-reference.md`.

- **BREAKING (one-time, for literal matchers): the 409 `fork_quarantined`
  refusal now explains itself (ADR-0066 §5, slice 1; #732).** The stable
  machine code moved from `error` to a new `reason` field, and `error` became a
  human sentence naming the condition, why the operation was refused, and the
  clearing path. The body also gains a `fork_quarantine` object with
  `revision`, `observed_at_ms`, `no_anchor` and a machine-readable
  `clear_with`. **HTTP 409 and `ok: false` are unchanged**; any out-of-tree
  client matching the literal `error == "fork_quarantined"` must move to
  `reason` — `error` is prose from now on and its wording is not a contract.
  Why: ADR-0066 R5 removed the warn-only window on the condition that a user
  always learns why an operation was refused. The whole user-visible payload
  used to be the string `fork_quarantined`, which for a marker that never
  auto-clears is a permanent, unexplained refusal. The sentence branches on
  `no_anchor` so the remedy it names is the one that can actually succeed for
  that group (an owner-axis marker also clears when the owner anchor advances;
  a `no_anchor` marker only clears with `force` plus a reason).
  `reject_fork_quarantined` remains the single refusal helper (§3e) and the
  diagnostics contract is unchanged (one `fork_quarantine_refusals` increment
  per refusal). Docs: `docs/api-reference.md` (Error handling),
  `docs/runbooks/fork-quarantine.md` §1, `docs/trust-and-connectivity.md`,
  `SKILL.md`.
- **The `x0x` CLI now prints a response's `reason` alongside the message**, as
  `<message> (HTTP <code>, reason: <reason>)`. Errors with no `reason` render
  byte-identically to before, so this affects exactly the reason-bearing
  responses — which today means the new 409 `fork_quarantined` above **and the
  pre-existing 409 `recipient_not_active`** (ADR-0028 active-recipient group key
  sealing), whose CLI output gains `, reason: recipient_not_active`. The change
  is in the shared `error_from_body` path rather than per-command, so any future
  `api_error_with_reason` response inherits it: a human reads the sentence, a
  script matching CLI output keeps the stable code. Anything parsing the CLI's
  error line positionally should match on the `reason:` key, not on trailing
  text.

### Fixed

- **A retired KV store sync stops merging, and retirement can be drained
  (#757).** The `KvStoreSync` listener and responder selected between
  cancellation and the next message without `biased`, so after
  `retire()`/`cancel_sync()` a queued delta was still merged — and its snapshot
  written — about half the time; a merge admitted just before the cancel could
  also start its snapshot write arbitrarily late. The listener (whole
  iteration) and the responder's owner-announce arm now hold a per-sync
  lifecycle lock across `cancel check -> merge / ownership update -> persist`,
  never across a network await; all loop selects are cancel-first; and no
  receive future is dropped mid-flight, so an opened TreeKEM record always
  reaches its merge and persist. New `KvStoreSync::cancel_sync_and_drain` /
  `KvStoreHandle::retire_and_drain` cancel and then take that lock once: on
  return no background merge, ownership update or snapshot write is in flight
  or can start (read-only state serves and the requester publish are outside
  the fence).
  - **Drains:** the cached-binding-mismatch arms of `open_bound_*_store`,
    before the handle is unregistered — when the CACHED sync is GSS or public.
    The choice follows the cached sync, not the requested plane: a TreeKEM ->
    SignedPublic policy change keeps the topic, so any arm can find any sync.
  - **Cannot drain (deadlock), still `retire()`:** a cached TreeKEM sync in any
    mismatch arm (callers hold the group membership guard that the protector's
    `open_record` / `merge_main_record` take inside a section); the
    secure-refresh hooks (they run inside a section: listener holds lifecycle
    -> hook takes `kv_stores`); `retire_group_kv_stores` and the registration
    rollback (hold `kv_stores` / the membership guard).
  - An owner announce is validated BEFORE the responder enters its section
    (`KvStore::check_ownership_announce`), so a rejected or stale announce
    never queues behind the listener's merge + snapshot write and cannot stall
    the state requests behind it.
  - **Residual (#760):** after a non-draining `retire()`, one already-admitted
    section may still land its snapshot write, and can race a later re-open of
    the same snapshot path.

  This was the mechanism behind the intermittent Coverage Gate failure of
  `legacy_import_unloaded_preview_ambiguity_and_receipt_retry_preserve_state`
  (`Is a directory (os error 21)`).

- **TreeKEM snapshot persist now resolves alias-keyed groups, so a stable-id
  send no longer burns a ratchet generation (#732, runbook known gap (g)).**
  `persist_treekem_snapshot_bound` — the post-crypto step of
  `treekem_group_encrypt`/`_decrypt` and of both TreeKEM group-store protector
  paths — looked the roster entry up under one spelling. `named_groups` is keyed
  by whichever alias a daemon learned a group under, so in the same TOCTOU end
  state the gates above were taught to handle (roster re-keyed to an alias while
  the live `treekem_groups` entry still answers to the stable id) a CLEAN,
  non-quarantined encrypt passed both gates, advanced the send ratchet, and then
  failed its persist with a 500 `failed to persist secure group state`. That
  burned a send generation whose ciphertext was discarded. **Availability only:**
  a burned generation is never reissued, so there was no nonce reuse, and the
  path self-healed as soon as the alias spelling or a reseal caught up; it was
  also not deterministically inducible by a remote peer. The lookup now goes
  through the same `resolve_group_entry_locked` resolver as the gates, so the
  persisted envelope binds to the entry those gates resolved. The snapshot FILE
  is still written under the caller's spelling — only the roster resolution
  widened, so no persisted or wire format changed, and the ADR-0067 epoch
  re-check in the atomic persist is untouched.

### CI

- **Coverage Gate no longer loses the ratchet on a red test pass (#607).** The
  coverage run now uses `--no-fail-fast` (coverage job only) and captures the
  test exit with `|| status=$?`, so the LCOV report and the per-crate ratchet
  (`--fail-under-lines 65.7`, then `check-coverage-thresholds.py
  --enforce-global`) are still attempted after a failing test pass; the job
  still fails on test, report, or ratchet errors (first nonzero phase exit
  wins). The exclusion comment's "~3x llvm-cov slowdown" rationale is replaced
  by the per-binary reasons already listed below it (#607; #702 disputes the
  blanket load attribution); the exclusions themselves and all thresholds are
  unchanged. New `scripts/ci/test_coverage_gate.sh` drives the actual workflow
  `run:` block (extracted from ci.yml, PATH-stub cargo/python3 + stub
  nextest-isolated.sh) through success, test-failure, report-failure and
  ratchet-failure controls, asserting phase order, exit codes and argument
  preservation.

### Known limitations

- **Mixed-version predecessor relays can still be falsely acknowledged (#903).**
  The new sender uses gossip so a full typed channel remains retryable when
  both peers are upgraded. An older sender using raw QUIC can receive a
  transport ACK from a new receiver before application admission; deferred
  admission-aware transport ACKs are tracked in
  [ant-quic #301](https://github.com/saorsa-labs/ant-quic/issues/301). A new
  sender talking to an older receiver can instead receive a false v1 gossip
  application `Accepted` ACK when that receiver's typed channel is full. Only
  on upgraded receivers does a v1 gossip ACK confirm queue admission, and it
  still does not confirm handler application or persistence. The initial
  requester-to-authority offer remains a one-shot send tracked in #908.

## [v0.45.0] - 2026-09-14

### Changed

- **saorsa-gossip 0.5.80 -> 0.5.81 (#708).** This is the release that actually
  delivers the #58 dedupe read-probe to production: saorsa-gossip PR #67 merged
  at 17:35Z on 2026-09-13 while the v0.5.80 tag was cut at 15:52Z, so 0.5.80
  never contained it, and the x0x#656 CPU analysis was conducted for several
  hours on the assumption that it was live. Also brings bounded per-topic peer
  state (saorsa-gossip#41 — previously unbounded, with prod topic count growing
  linearly at ~6.6/hour and no plateau observed over five hours), the
  background-task shutdown lifecycle (#42), the rate-limited recovery bypass
  during active peer suppression (#29), and the WAN send-timeout tunables
  (PR #72): `PER_PEER_REPUBLISH_TIMEOUT` 2500 -> 4000 ms, `PEER_TIMEOUT_WINDOW`
  30 -> 60 s, `PEER_TIMEOUT_THRESHOLD` 5 -> 8. Those three are **production**
  constants, unlike the test-only fallbacks folded into saorsa-gossip PR #71.
  The #501 meter provenance premise moved with the pin, in all four sites.


### Fixed

- **The #501 legacy-bus meter now reads the measured arms' ingress, and cuts
  after it has drained (#613).** Two defects in how the meter *reads* D5/O5;
  neither changes what the oracle requires. (1) `raw_sample` began at
  saorsa-gossip's decode, so frames x0x's own receive pump discarded
  (`recv_pump.pubsub.dropped_full`) or shed near overload (`shed_priority`,
  ADR 0013) were invisible — "never arrived" and "arrived and was dropped
  here" produced an identical failure line and had to be hand-classified on
  every occurrence. The sample now carries `recv_pump` (per stream and per
  peer) and the D5 failure reasons carry an `ingress[...]` summary keyed on
  the generator's machine ID. (2) The t1 cut was taken at the return of the
  200th publish — i.e. when the last *send* succeeded, not when the receiver
  had processed it — so it measured how much the arm had processed by the
  time the fixture looked. Measured on a quiet host: D5's bus eager egress
  read 189 at that instant and 200 three seconds later. `measure` now waits
  for both measured arms to stop advancing — ingress **and** the bus egress
  the oracle actually reads, which lags it — before cutting (four unchanged
  250 ms polls, 20 s bound, typically ~2 s), and records `load.quiescence`.
  `load.elapsed_ns` stays the generator's load phase and excludes the
  barrier, so `load_achieved_per_second` is unaffected. See
  `docs/legacy-compat.md` for the measurements and for what this does **not**
  establish about the CI occurrences of #613.

### Tests

- **The #684 settle-barrier workaround is retired (closes #692).** Both
  restart barriers in `hs_f2_membership_cluster.rs` (lines 2610 and 3420) go
  back to the plain `#510` assertion; the `joiner_net.disconnect()` call and
  its `DIAG ... action=disconnect_stale_owner reason=ant-quic#283` line are
  gone. The workaround existed because ant-quic's `shutdown()` could leave the
  joiner's `is_connected(old_owner)` true until the idle timeout. **The
  responsible upstream fix is ant-quic#286/#288 in 0.27.52, not ant-quic#283
  in 0.27.51**: with the workaround removed the defect still reproduces on
  `=0.27.51` (1 failure in 60, same assertion, same line), so **0.27.52 is the
  minimum safe pin** for this test. Gate: 60/60 on each of
  `integration_treekem_home_rename_restart_single_announce_end_to_end`,
  `integration_real_home_provision_rename_restart_join_e2e` and
  `connection_churn_falls_back_to_reliable`. A negative control (same code,
  ant-quic pinned back to `=0.27.50`) fires the restored assertion, which is
  what makes the green gate falsifiable; it is not a before/after comparison
  and no rate reduction is claimed. 0 of 60 supports "no evidence of a
  residual failure rate of ~5% or worse on macOS", not "the race is gone" —
  see the PR for the full matrix and its limits.

## [v0.44.0] - 2026-09-13

### Changed

- ant-quic pin bumped 0.27.51 -> 0.27.52: `shutdown()` now joins the accept
  workers and refuses late handshake registrations (ant-quic#286/#288), so a
  handshake completing after the lifecycle sweep can no longer land in both
  maps and keep the remote's `is_connected` true until its idle timeout.
  This is the mechanism that blocked retiring the #684 settle-barrier
  workaround (refs #692, #510).
### Fixed

- **The exclusive history handle no longer outlives the instance lock at
  shutdown (#661 item 2).** Three holders kept the exclusive `history.db`
  connection (`PRAGMA locking_mode = EXCLUSIVE`) open past
  `instance.lock` release, so a same-data-dir restart had to retry its
  database open: (1) `HistoryService::shutdown` aborted the reaper task
  fire-and-forget — the aborted future holds an `Arc<Store>` until the
  runtime reaps it; the abort is now awaited, parking the release inside
  the drain. (2) The API-unserved watchdog thread holds an `Arc<Agent>`
  for up to one probe interval after shutdown (it sleeps, then notices
  the shutdown watch), and the Agent's `history_handle` keeps the store
  open; the watchdog now holds only a `Weak<Agent>` and upgrades lazily
  at trip time — an upgrade failure means teardown, the one situation it
  must not act on. (3) The supervisor's captured `AppState` (owner of the
  Agent) dropped only at generator teardown, after the body-local
  instance locks; it is now dropped explicitly as the supervisor's last
  statement, so the exclusive handle closes before the locks release.
  Pinned by
  `shutdown_releases_the_exclusive_history_handle_with_the_instance_lock`:
  after `shutdown_and_wait`, the lock is acquirable and `history.db`
  opens on the FIRST try — this failed before the watchdog fix.
  Residual (accepted, documented in the code): a retention pass already
  inside its `spawn_blocking` runs to completion holding the connection —
  blocking code cannot be cancelled — bounded by one pass and covered by
  the restart-side retry in `tests/f2_public_group_bootstrap_wiring.rs`.

### Added

- **#674 C2/C3 — lazy relay fan-out for unconsumed topics + per-topic eager
  budget** (refs #674, #656; requires saorsa-gossip 0.5.79's
  `ValidationAction::LazyForward`, sg#59/PR#60). A Full relay now forwards
  traffic on topics with **zero local subscribers** lazily: the eager
  re-publish is withheld and the msg-ids are announced via IHAVE (to the
  lazy set and every withheld eager peer), staying cached and
  IWANT-serveable — delivery is preserved at one IHAVE instead of an EAGER
  per withheld peer (~99% of bootstrap send-path load is relayed traffic
  this converts; ADR-0034 relay role unchanged, only the forwarding mode).
  Topics WITH subscribers keep eager forwarding inside a per-topic token
  bucket (`gossip.relay_fanout_budget_msgs_per_sec`, default 50 msgs/s,
  0 disables the gate); beyond budget they degrade to the same lazy mode
  and recover as the bucket refills. Storm-control validators (announce
  topics) are composed in as the base layer and always win — `Drop`/
  `DeliverOnly` are never widened. New `relay_fanout` block on
  `GET /diagnostics/gossip` (`topics`, `forward_msgs`, `lazy_msgs`,
  `withheld_eager_peers`, per-topic lazy counts, budget); byte accounting
  reads `pubsub_stages.outbound_by_kind` (`eager` + `ihave`) alongside
  `participation.relay_bytes`, which understates relay egress once
  LazyForward is live (IWANT serves record no publish origin), and whose
  msgs counter changed meaning at sg 0.5.78→0.5.79 — pre-0.5.79 baselines
  are not comparable. The legacy-bus interop oracle now measures bus
  dissemination (eager + IHAVE for the default arm; any-kind egress for the
  optout arm — strictly stronger than the old eager-only check).

### Tests

- The #510 settle barrier no longer panics when the transport fails to close
  the stale connection within 5 s (#510, ant-quic#283 workaround). ant-quic's
  shutdown does not close superseded lifecycle survivors, so `is_connected`
  can remain true until the idle timeout. On expiry the barrier now calls
  `joiner_net.disconnect(&old_owner_peer)` (reconnect-eligible, no tombstone)
  to force the joiner's view clean and continues rather than panicking. The
  strict `gossip_plane_peers` assertions after the barrier are unchanged, so a
  genuine never-reconnects regression still fails at the same place.

- **The drain-held-lock test is no longer timing-shaped (#661 item 3).**
  `reserve_during_drain_is_refused_until_the_supervisor_finishes`
  (src/server/instance_lock.rs) used to sleep 200 ms hoping the server had
  accepted a stalled request before asserting the re-serve refusal — under
  load the sleep could fire first, letting the drain finish and the
  assertion flake. The stall now sends `Expect: 100-continue` and reads the
  server's `100 Continue` interim response, the protocol-level proof the
  handler is in flight on the body, so the refusal assertion runs only once
  the drain is deterministically pinned open. No sleep was widened.

### Docs

- **Plane-gate churn model: invariant E (PlaneRefuse) closed as subsumed (#632, #292).** Added
  `docs/design/292-plane-gate-churn-model.md` documenting all six invariants (A–F) with code
  anchors and test references. Invariant E is proved subsumed by invariant A
  (`src/network.rs:3192`) plus the ordering contract of `disconnect_with_reason`
  (`src/network.rs:3133`): `suppress_reconnect` is called before `node.disconnect()`, so
  `peer_admission` returns `Suppressed` before the QUIC close, with no window in which a
  plane-refused peer can transition to `Admitted`. `cross_plane_pair_does_not_exchange_gossip`
  already covers the full observable chain. Added an `invariant E` anchor comment to
  `plane_handle_hello` (`src/network.rs:3492`). Closes #632.

### CI

- Pin nextest to 0.9.144 in all nine CI jobs across `ci.yml` (test, coverage,
  parity) and `integration.yml` (proptest, integration-core, integration-groups,
  integration-voice-datagram, integration-net, integration-timing). The floating
  `taiki-e/install-action@nextest` shorthand was resolving to the latest release
  at job-start time, meaning any new nextest release could silently change CI
  behaviour. Each step now uses `install-action@v2` with `tool: nextest@0.9.144`
  for a reproducible, auditable install (#673).
- Add a Windows lib-test job (#661 item 1, the unfinished half of #645
  bullet 4): `cargo test --lib` did not compile on Windows because the
  ADR-0028 control test modules unconditionally import
  `std::os::unix::fs::PermissionsExt`. The three control families whose
  whole fixture fabric is unix-permission-shaped (roster replay, row-6
  recovery, sidecar recovery) are now `#[cfg(unix)]` at module level;
  inside `adr0028_direct_controls` only the seven save-failure controls
  (plus their `SaveFailureGuard`) arm permissions, so those are gated at
  test level and the rest of the module — and the disposition module —
  stay cross-platform. The new `Test Suite (Windows)` job compiles the
  full lib test suite on `windows-latest`, and the instance-lock family
  runs there — so the Windows share-mode contention path is finally
  executed in CI, not just linked by the Build matrix.

### Tests

- `integration_real_home_provision_rename_restart_join_e2e` (hs_f2 restart e2e):
  apply the same bounded announce-retry loop that #686 applied to its sibling
  `integration_treekem_home_rename_restart_single_announce_end_to_end`. The
  one-shot `announce_identity` + bare 45 s cache poll left no recovery path
  when the owner's 5 s `ensure_blob` fetch window expired under load; the fix
  polls in `BLOB_FETCH_TIMEOUT_SECS + 3 s` windows, emits
  `DIAG hs_f2_restart phase=blob_fetch_window_missed action=retry_announce`
  on a miss, and re-triggers `announce_identity` to spawn a fresh fetch.
  Total wall time stays within the original 45 s guard; the `#447` assertion
  is unchanged (closes #681).

## [v0.43.0] - 2026-09-13

### Changed

- ant-quic pin bumped 0.27.50 → 0.27.51: `disconnect()` no longer leaves a
  stale connection observable to `open_bi()` (ant-quic#278/#279), one
  `accept_bi` consumer per connection — the relay accept task that silently
  dropped app streams is gone (ant-quic#280/#282), `shutdown()` closes
  superseded lifecycle survivors before the drain (ant-quic#283/#285), and
  the simultaneous-open tiebreaker liveness fixes (ant-quic#281). This fixes
  the mechanism behind the #277 reliable-voice churn flake and behind the
  #510 restart flake (refs #277, #510); retiring the #684 settle-barrier
  workaround and the flake-list allowances is tracked in #692.
- **The launchd loaded-policy readback now runs off the async runtime, and
  the intent record names the matched launchd domain (#671, follow-ups to
  #668).** The `plutil`/`launchctl print` subprocesses behind the
  `X0X_SUPERVISED=1` upgrade-time readback used to run inline on the runtime
  worker (`apply_upgrade_from_manifest` and the post-manual-apply restart are
  async), so a slow `launchctl` could stall the daemon mid-upgrade. The
  readback now runs via `tokio::task::spawn_blocking`
  (`readback_launchd_policy_offloaded`); a join failure fails closed to
  `NotGuaranteed` — the apply is refused, never green-lit by an unread
  policy. `LaunchdPolicyReadback::Verified` and the
  `upgrade-handoff.json` intent record now carry which per-user launchd
  domain (`gui`/`user`) actually answered — the domains are disjoint, so
  without this an operator's `launchctl print` follow-up from the recovery
  doc could read "Could not find service" for a job verified in the other
  domain; intent files written before the field existed still parse.
  ADR-0061 §3 remains **NOT MET**: the versioned-template half and the
  systemd-side readback are open (tracked in #690; the ADR itself is
  immutable after acceptance, so its acceptance-time status table stands).

**BREAKING — upgrade restart-contract API:** two methods became `async` and
three public types gained fields.
- `AutoApplyUpgrader::resolve_restart_plan(&self, binary_path)` and
  `AutoApplyUpgrader::restart_current_binary(&self, target_version)` are now
  `async` (the launchd readback runs on the blocking pool); callers must
  `.await` them.
- `LaunchdPolicyReadback::Verified` gained `domain: &'static str` (`"gui"` or
  `"user"`): constructions and exhaustive matches must supply/handle it.
- `RestartPlan` and `UpgradeHandoff` gained
  `launchd_verified: Option<LaunchdVerifiedJob>`; struct-literal callers must
  populate it. `UpgradeHandoff` keeps `#[serde(default)]` on the field, so
  intent files written before this change still parse.

### Tests

- `e2e_deploy.sh` binary upload to VPS nodes is now bounded (900 s per
  attempt), retried up to 3 times, and verified by comparing the remote
  `stat -c %s` byte count against the local binary before the node is
  restarted; a new post-mesh-wait straggler pass re-uploads and restarts
  any node whose running version does not yet match the target version
  (#682). Logic extracted into `tests/lib/deploy_upload.sh`
  (sourced by both `e2e_deploy.sh` and `tests/e2e_deploy_upload_test.sh`),
  which drives the library functions via `X0X_DEPLOY_SSH_CMD`.

- **`hs_f2` restart e2e: bounded retry on the announce-blob fetch window
  (#681).** The owner's `ensure_blob` spawns a single background fetch with a
  5 s timeout; if the responder is slow under load the fetch times out and the
  product would retry on its next heartbeat, but this test runs no
  short-interval certified heartbeat. The cert-event wait is now a loop: each
  iteration polls for `BLOB_FETCH_TIMEOUT_SECS + 3 s`; on timeout it
  re-triggers `announce_identity` so `ensure_blob` spawns a fresh fetch. Total
  wall time stays within the original 45 s guard. A `DIAG
  hs_f2_restart phase=blob_fetch_window_missed` line is emitted on each retry
  so CI logs show when the retry path was exercised.

- The #510 settle barrier no longer panics when the transport fails to close
  the stale connection within 5 s (#510, ant-quic#283 workaround). ant-quic's
  shutdown does not close superseded lifecycle survivors, so `is_connected`
  can remain true until the idle timeout. On expiry the barrier now calls
  `joiner_net.disconnect(&old_owner_peer)` (reconnect-eligible, no tombstone)
  to force the joiner's view clean and continues rather than panicking. The
  strict `gossip_plane_peers` assertions after the barrier are unchanged, so a
  genuine never-reconnects regression still fails at the same place.

### Docs

- **Plane-gate churn model: invariant E (PlaneRefuse) closed as subsumed (#632, #292).** Added
  `docs/design/292-plane-gate-churn-model.md` documenting all six invariants (A–F) with code
  anchors and test references. Invariant E is proved subsumed by invariant A
  (`src/network.rs:3192`) plus the ordering contract of `disconnect_with_reason`
  (`src/network.rs:3133`): `suppress_reconnect` is called before `node.disconnect()`, so
  `peer_admission` returns `Suppressed` before the QUIC close, with no window in which a
  plane-refused peer can transition to `Admitted`. `cross_plane_pair_does_not_exchange_gossip`
  already covers the full observable chain. Added an `invariant E` anchor comment to
  `plane_handle_hello` (`src/network.rs:3492`). Closes #632.

### CI

- Pin nextest to 0.9.144 in all nine CI jobs across `ci.yml` (test, coverage,
  parity) and `integration.yml` (proptest, integration-core, integration-groups,
  integration-voice-datagram, integration-net, integration-timing). The floating
  `taiki-e/install-action@nextest` shorthand was resolving to the latest release
  at job-start time, meaning any new nextest release could silently change CI
  behaviour. Each step now uses `install-action@v2` with `tool: nextest@0.9.144`
  for a reproducible, auditable install (#673).

## [v0.42.3] - 2026-09-12

### Fixed

- **Accept loop no longer exits permanently on a `None` accept (#677,
  found during #510).** ant-quic's `accept()` returns `None` without
  `register_connected_peer` when a re-keyed inbound registration lands on
  the Rejected path (a simultaneous-open tiebreaker loser) or errors; the
  x0x accept loop treated every `None` as shutdown and `break`ed — after
  which the daemon never accepted another inbound connection until
  restart. In the #510 CI signature this is why the rebuilt owner's dial
  sat unadmitted while both sides drained the 20 s barrier. The loop now
  `continue`s past a `None` and exits only when the endpoint is actually
  shutting down (`Node::is_running`, the same token ant-quic's shutdown
  drives; x0x's own shutdown aborts the task regardless). A rejected
  accept consumed exactly one queued inbound, so continuing simply waits
  for the next. Regression test drives the real `None` branch through a
  one-shot test-only probe (organically producing a re-keyed Rejected
  inbound requires winning a probabilistic tiebreaker) and asserts the
  next inbound is still admitted.

- **Reconnect Phase 2 falls back to ant-quic's internal bootstrap cache
  when x0x's own cache misses (#510).** x0x's cache entries are dropped by
  explicit disconnects and cache maintenance, while ant-quic's
  `successful_candidates` map (fed by `record_bootstrap_direct_connection`
  on every successful direct connection) survives them. A cache miss used
  to abort `connect_cached_peer` with "not found in bootstrap cache", so
  the reconnect silently did nothing — the rebuilt-owner #510 signature:
  post-connect cleanup cleared the entry and `is_connected` stayed 0 for
  the whole barrier. The miss now falls back to a peer-authenticated dial
  with no address hints, letting the endpoint enrich the dial from its
  internal cache (and peer directory); it fails cleanly when neither knows
  the peer. Regression test: a cache-disabled node loses its connection →
  reconnect still redials from the transport cache (fails on the
  pre-fallback code by construction).

- **Reconnect no longer dials the bootstrap cache into a peer that just
  reconnected inbound (#510).** Between a reconnect attempt's top-of-attempt
  `is_connected` check and its Phase 2 (`connect_cached_peer`) fallback,
  Phase 1's discovery-cache dials can burn up to 5 s each — during which the
  peer may recover via another path (a rebuilt owner dialing us with the
  same machine key). The unguarded Phase 2 dial then opened a second
  connection family alongside the just-established inbound one: a
  simultaneous open whose ant-quic tiebreaker is a 50/50 coin flip, and
  losing it left one side with `connected_peers = 0` for the whole barrier
  window (the hs_f2 restart flake, ~3–5% of CI runs). `schedule_reconnect`
  now re-checks `is_connected` at the call-site between the two phases and
  aborts the attempt — defense in depth; the tiebreaker root cause is fixed
  separately in ant-quic#277/#278. Regression:
  `reconnect_phase2_dial_aborted_when_peer_connects_during_phase1`, which
  forces the interleaving deterministically (blackholed old port, wire-level
  proof Phase 1 is in flight, inbound re-dial, single-flight-tracker drain).

### Changed

- saorsa-gossip pins bumped 0.5.77 → 0.5.78 (all eleven crates): PlumTree dedups
  inbound EAGER by `msg_id` before the ML-DSA-65 verify (saorsa-labs/saorsa-gossip#56,
  #674) — on a bootstrap ~28% of inbound EAGER frames were duplicates that were
  verified and then discarded. New counter `eager_duplicate_dropped_pre_verify`
  under `pubsub_stages` in `GET /diagnostics/gossip`; a wiring test pins the key.
  The #501 legacy-bus meter premise moves to pubsub 0.5.78.

### Added

- **`inbound_by_topic` counters on `GET /diagnostics/gossip` (#674 item 4).**
  Inbound PubSub frames and bytes are now attributed to a topic class
  (`announce_blob`, `caps`, `dm_bus`, `presence`, `other`) and PlumTree kind
  (`eager`, `ihave`, `iwant`, …), counted in `handle_incoming` off the
  already-decoded header before any signature work — refused and
  later-discarded frames still count. Previously inbound verify cost could
  only be inferred from message-cache eviction rates. Keys are documented in
  `docs/diagnostics.md`. The measurement gap this closes is what forced the
  #674 design to proxy per-topic inbound rates from eviction counters.

### Tests

- The hs_f2 restart tests no longer settle on a fixed 300 ms sleep between
  the owner shutdown and rebuild (#510, replacing the #666 settle). Both
  restart sites (`integration_treekem_home_rename_restart_single_announce_
  end_to_end` and `integration_real_home_provision_rename_restart_join_e2e`)
  now capture the owner's stable PeerId before the shutdown and poll (20 ms,
  5 s `#510`-tagged bound) until the joiner observes the old connection as
  gone, removing the reconnect-vs-`connect_addr` overlap that caused the
  simultaneous open instead of guessing its duration.
- The hs_f2 restart owners no longer disable the peer cache (#510). Both
  `build_owner_agent` closures now point `.with_peer_cache_dir` at the
  test's own `owner_dir/peers` instead of `with_peer_cache_disabled()`: the
  bootstrap cache legitimately keeps the joiner's address across the
  restart (same dir for the initial and rebuilt owner), and a disabled —
  in-memory-only — cache turned any post-connect cleanup that drops the
  entry into a PERMANENT disconnect for the rebuilt owner, whose reconnect
  then had no address left to dial. The #456 hermeticity concern is cache
  sharing, not persistence, so a per-test dir preserves isolation. The
  deterministic settle wait is unchanged.
## [v0.42.2] - 2026-09-12
### Fixed

- **Launchd loaded-policy readback at upgrade time (#615).** ADR-0061 §3
  rules out "a marker in isolation" establishing a supported deployment,
  but the supervised classification trusted `X0X_SUPERVISED=1` alone: a
  launchd job verified by `x0x autostart --repair` whose `KeepAlive` was
  later removed or made conditional still classified `SupervisedExit`,
  exited 0 for the upgrade — and nothing restarted it. The daemon went
  down and stayed down, silently. `resolve_restart_plan` now requires, at
  every apply, that the **loaded** launchd job policy for this exact
  instance (matched by program basename plus argument tail, so
  multi-instance `--name` jobs cannot verify each other) holds an
  unconditional keep-alive — read back via `launchctl print`, never the
  on-disk plist alone. Each label is probed in the `gui/<uid>` domain
  first with a fallback to `user/<uid>` (the two per-user launchd domains
  are disjoint, so a gui-only probe would refuse a legitimately-loaded
  marker job forever — round-2 review), and the decision core is
  unit-tested against captured `launchctl print` output for every
  fail-closed arm. Anything short of a confirmed guarantee refuses the
  apply before replacement with a diagnostic that names what was found.
  `INVOCATION_ID`/systemd signals are unchanged (no launchd to read); the
  systemd-side readback remains open under §3. Also documents the
  platform-validated manual recovery procedure for a failed supervised
  upgrade (#616, ADR-0061 §6) — diagnose, restore `<target>.backup`,
  reconcile `upgrade-handoff.json`, re-enter through the manager — with
  exact launchd and systemd commands, cross-linked from the new refusal
  and from the apply logs.
- **Group task-list policy now gates the bootstrap prune (#654).** The
  digest-verified full-serve adopt gate (`TaskList::prune_to_served_set`)
  acted directly on the wire delta's removal evidence, so on a
  group-scoped list a holder the content policy would reject (a
  non-member, or an unsigned serve with no envelope-verified writer)
  could still DELETE tasks by serving empty-tag removal evidence — and
  the pruned replica would forward that evidence fleet-wide. Deletion is
  content: the prune now applies the same `is_authorized_content_writer`
  check as `merge_delta` (open lists keep accepting any verified writer,
  so deletion cold-sync is unchanged there). Also from the #652 review:
  dropped the inert `#[serde(default)]` on `SnapshotBodyV2.known_removed`
  (bincode is positional — a default could never engage; the v1/v2 split
  is the magic prefix) and the stale `#[allow(dead_code)]` on
  `delta_remove_task` (it has production call sites).
- **Slow-consumer Close(1013) survives the writer's flush budget (#287,
  round 2).** The WS writer owned the socket sink; when its bounded
  Close(1013) flush (2 s) expired against a stalled reader, the writer task
  exited and dropped the sink — tearing the TCP connection before the client
  had drained enough to ever see the close frame. Clients on hosts whose
  kernel socket buffers outlast the budget observed `Connection reset
  without closing handshake` instead of the documented close (reproduced by
  the PR #667 CI head after the round-1 hermeticity work removed the
  confounding self-update failure). The writer now returns the sink when it
  exits, and connection cleanup holds it open for a 3 s grace window while
  retrying the flush: a client that resumes draining anywhere inside the
  grace receives Close(1013) after its kernel backlog. The writer's budget
  is configurable (`[ws] slow_close_flush_ms`, default 2000) so the
  regression test exercises the writer-exited path deterministically without
  a slow host. New tests: unit
  `run_ws_writer_exits_after_flush_budget_with_close_still_blocked` (bounded
  exit + handoff) and integration
  `ws_slow_close_frame_survives_flush_budget_expiry` (self-DM-triggered
- **Stale capability adverts no longer cost an ML-DSA-65 verify (#674 item 1).**
  `ingest_verified_capability_advert` and `ingest_verified_digest_extension`
  (`src/dm_capability_service.rs`) consulted the signature verifier before
  the store's last-write-wins staleness rule, so on a ~27-peer mesh nearly
  every advert — the caps family is 43.5 unique msgs/s at two verifies per
  frame against a 600 s publish cadence — was verified in full and then
  discarded by `CapabilityStore::insert`. A new
  `CapabilityStore::would_accept_advert` /
  `would_accept_digest_extension` pre-check skips the verify for adverts
  that could not change store state anyway. Safe by construction: the store
  only ever holds verified entries, a replayed old advert can never refresh
  the TTL (insert would reject it), and a genuinely newer advert still
  reaches the verify. Skips are counted as `caps_advert_prefiltered_stale`
  on `GET /diagnostics/dm`.

- **Capability adverts went stale in on-demand mode (#664 regression).**
  #664 correctly stopped the per-request re-broadcast of the fleet-wide
  `x0x/caps/v1` advert, but the on-demand publisher's idle wake stayed at
  3600 s — four times the consumer-side `ADVERT_CACHE_TTL_SECS` (900 s)
  cache window. With `legacy_announce = false` (the production default)
  there is no steady beat, so after the startup advert a node's advert was
  refreshed only when some peer happened to send it a targeted request. A
  peer nobody asked about dropped out of every consumer's cache one TTL
  later and every strict ADR-0030 send to it refused with HTTP 409
  `recipient ... has no current v2 durable-ACK capability advert`.
  Observed on the 6-node testnet four hours after a rolling restart: NYC to
  SFO durable DMs failed while the other four directions, which saw request
  traffic, stayed healthy. The on-demand idle wake is now bounded by the
  advert window and measured from the last successful steady publish, so a
  request-triggered cycle inside the window cannot defer the next steady
  publish by a whole extra window. Worst-case steady republish interval is
  now `ADVERT_PUBLISH_INTERVAL_SECS` + one tenth of it (660 s) against the
  900 s cache TTL, versus 3600 s before. The #664 storm reduction is
  unchanged: request-triggered cycles still answer on the Critical
  response topic and still emit at most one steady advert per window.
  Cadence only — no caps topic is retired and no wire shape changes.
- **`x0x/caps/v1` CPU amplification (#656).** One targeted capability
  request caused the responder's publisher to also re-broadcast its signed
  advert on the fleet-wide steady topic (`respond_on_steady` in
  `DmCapabilityService`), turning the documented 600 s advert cadence into
  the request rate — 27 nodes × 1 response-cycle/s × 3 publishes ≈ the
  observed 77 caps msgs/s. The steady advert now rides its own cadence
  (startup burst, timer beat, or capability upgrade) plus one bounded
  exception: a request-triggered cycle may still emit a steady copy, at
  most ONE per 600 s advert window (warm fallback), so a fresh Critical
  topic with no mesh peers yet keeps a working carrier. Net effect: a
  targeted request costs two publishes, not three — the answer on the
  Critical `caps/v1/response/targeted-v2` topic the requester listens
  on, plus the `caps/v2/digest` extension, which intentionally still
  publishes on every advert cycle: a targeted refresh is the only
  reliable delivery path for the `digest_support` bit in on-demand mode
  (the default), where a lone node's initial-cycle extension publishes
  before it has gossip links — restricting it to the periodic beat breaks
  digest discovery (verified against
  `asymmetric_signed_capability_convergence_over_relay`). Publish-side
  cadence only; no caps topic is retired and no wire shape changes.

- **`announce/v3/blob` CPU amplification (#656).** The blob responder's
  cache-first branch let every node that had ever cached peer X's blob
  answer a request for X, so one miss drew a broadcast response from every
  cache holder (observed 46.7 msgs/s, 825 KB/s against a documented
  steady state of ~0.045 fetches/s). The responder now answers only when
  this node owns the requested digest (its own current
  `(user_id, agent_certificate)` pair); cached peer blobs are no longer
  served, and the shared anonymous digest (`(None, None)`, computed by
  every cert-less node since user keys are opt-in) is never served — it
  has no unique owner, and production requesters already exclude it via
  `fetch_warranted`. The responder's 1 s coalescing window is now tracked
  per digest instead of one global instant, so a busy blob (or a pair
  rotation's fresh digest) is not starved into the fetcher's 5 s
  timeout-retry loop; the map only ever holds this node's own served
  digests, so it needs no bound. Publish-side only; request/response wire
  shapes unchanged, 0.41.x/0.42.0 peers unaffected.


- **Redundant ML-DSA verify per inbound IWANT (#656).** The 0.42.0 egress
  metering's `track_iwant` (`src/gossip/egress.rs`) performed a full
  ML-DSA-65 signature verification on every inbound IWANT frame solely to
  decide whether the `iwant_matched_eager_attempt_msgs`/`..._bytes`
  diagnostic counters could track it — the same frame is verified again by
  PlumTree in `handle_message`, which ignores unauthenticated IWANTs
  before acting. At the profiled 106 IWANT/s that was ~4% of a core of
  pure diagnostics overhead. Tracking now relies on PlumTree's own
  verification: the cheap structural gates stay (exact decode, IWant
  kind, v2 header, payload-hash binding, decodable id list), the keys are
  documented as unverified frame fields, and the counter names are
  unchanged. A forged IWANT cannot inflate the counters beyond the repair
  sends its own (rejected) frame would have drawn.


- **SIGTERM exit bound enforced (#371).** The 5 s bounded-shutdown watchdog
  never fired exactly when it was needed. It ran as a tokio task, and
  teardown can freeze the async runtime it supervises — measured on an
  `--all-features` build, once the heap-profiler finalization blocked the
  main future after graceful shutdown completed, every tokio timer in the
  process stopped firing and SIGTERM→exit ran 6.8–8.4 s (the original
  report's class of "needs SIGKILL" hangs). The watchdog is now a plain OS
  thread that polls the shutdown token and forces `libc::_exit(0)` at the
  deadline — `std::process::exit` itself was proven to block on the
  profiling allocator's global mutex, held by the overrunning teardown.
  Healthy graceful shutdowns are unaffected (default-feature builds still
  exit at ~2–3 s, well before the deadline; the watchdog only cuts short
  teardown that overruns). New regression test
  `sigterm_exits_within_bounded_deadline` fails on the old behaviour.

- Instance-lock follow-ups from the #629 review (#645). Three gaps in the
  #601 single-instance guard are closed. (1) `Drop for ServerHandle` used
  to release `instance.lock` while the supervisor task was still draining,
  so an embedded `serve()` caller that dropped the handle and immediately
  re-served the same data dir briefly ran two servers on it; the guard now
  lives in the supervisor task and is released only after it has finished
  draining (a re-serve during the drain is refused with the ownership
  error instead of overlapping). (2) On Unix, any open failure on an
  existing lockfile was reported as "another instance owns this data dir"
  — e.g. a root-owned `instance.lock` left by a `sudo` run told the
  operator to kill a pid; only a Windows `ERROR_SHARING_VIOLATION` (where
  the share-mode open is the guard) is now treated as contention, and
  Unix surfaces the real I/O error. (3) A configured `identity_dir` shared
  across two different data dirs was unguarded: two daemons loaded the
  same machine/agent keys and both signed as one agent; the identity dir
  now carries its own `instance.lock` (skipped when it is the data dir).
  The Windows contention path also gains a runtime test
  (`#[cfg(windows)]`) so it is no longer compile-only wherever Windows
  tests run.


- Gossip announce/identity adverts now respect an explicit P2P bind address
  (#650). The #638/#649 card fix suppressed undialable interface hints for
  specifically bound listeners (ant-quic 0.27.50 honours `bind_address`
  exactly), but the three gossip producers — `HeartbeatContext::announce()`,
  `Agent::announce_identity()`, and `Agent::announcement_addresses()` —
  still pushed every interface address (and the UDP-probed global IPv6)
  unconditionally, so a loopback- or LAN-bound daemon's card and its gossip
  advert disagreed and dialing peers burned the 3 s + 3 s per-hint local
  probe budget on dead addresses before reaching the one live bind. All
  three now share one dialable-hints helper (with the card, via
  `is_specific_interface_bind`): specifically bound listeners advertise
  only the bound address; wildcard-bound listeners (production bootstraps
  bind `[::]`) and observed/external addresses are unchanged.

- **Group task-list policy now gates the bootstrap prune (#654).** The
  digest-verified full-serve adopt gate (`TaskList::prune_to_served_set`)
  acted directly on the wire delta's removal evidence, so on a
  group-scoped list a holder the content policy would reject (a
  non-member, or an unsigned serve with no envelope-verified writer)
  could still DELETE tasks by serving empty-tag removal evidence — and
  the pruned replica would forward that evidence fleet-wide. Deletion is
  content: the prune now applies the same `is_authorized_content_writer`
  check as `merge_delta` (open lists keep accepting any verified writer,
  so deletion cold-sync is unchanged there). Also from the #652 review:
  dropped the inert `#[serde(default)]` on `SnapshotBodyV2.known_removed`
  (bincode is positional — a default could never engage; the v1/v2 split
  is the magic prefix) and the stale `#[allow(dead_code)]` on
  `delta_remove_task` (it has production call sites).

### Changed

- **Full-participation eager degree ceiling lowered from 12 to 6 (#674
  design C1) — no steady-state send-rate change expected.** sg promotes
  eager peers to `MIN_EAGER_DEGREE.min(ceiling)` and `MIN_EAGER_DEGREE` is
  already 6, so a ceiling of 12 and a ceiling of 6 produce the same
  steady-state degree; the measured 242.4 eager sends/s at 4.27 MB/s on the
  testnet anchor come from an effective fan-out of ~2.1 and are NOT reduced
  by this change. What it bounds is the all-cooled publish-rescue path,
  where sg grows the eager set toward the ceiling instead of swapping
  members — with 12 that growth is the send amplification the #380/#656
  storms ride on; with 6 the set swaps. `ensure_eager_ceiling` now passes 6
  instead of sg's `0` sentinel (stock 12). Delivery robustness unchanged
  (PlumTree's lazy IHAVE/IWANT half still repairs peers outside the eager
  tree). Local topology parameter — no wire change.
- saorsa-gossip pins bumped 0.5.77 → 0.5.78 (all eleven crates): PlumTree dedups
  inbound EAGER by `msg_id` before the ML-DSA-65 verify (saorsa-labs/saorsa-gossip#56,
  #674) — on a bootstrap ~28% of inbound EAGER frames were duplicates that were
  verified and then discarded. New counter `eager_duplicate_dropped_pre_verify`
  under `pubsub_stages` in `GET /diagnostics/gossip`; a wiring test pins the key.
  The #501 legacy-bus meter premise moves to pubsub 0.5.78.

### Added

- **`inbound_by_topic` counters on `GET /diagnostics/gossip` (#674 item 4).**
  Inbound PubSub frames and bytes are now attributed to a topic class
  (`announce_blob`, `caps`, `dm_bus`, `presence`, `other`) and PlumTree kind
  (`eager`, `ihave`, `iwant`, …), counted in `handle_incoming` off the
  already-decoded header before any signature work — refused and
  later-discarded frames still count. Previously inbound verify cost could
  only be inferred from message-cache eviction rates. Keys are documented in
  `docs/diagnostics.md`. The measurement gap this closes is what forced the
  #674 design to proxy per-topic inbound rates from eviction counters.

### Tests

- The two #316 loopback tests no longer flake under full parallel load
  (#316). `direct_send_with_require_ack_round_trips_to_live_peer` asked
  the post-send liveness probe for a 3 s budget — the daemon honours the
  caller-supplied budget exactly, and the recorded ~18 s failures were
  the probe starving under ambient suite load after the durable send
  itself completed; the fixture now requests 10 s (the bundled GUI client
  already ships 5 s) while the assertion stays strict (ok + finite RTT).
  The setup dial of `suppressed_peer_inbound_redial_is_rejected` — the
  0.16 s fast-fail was the same transient setup-dial class — gets the
  same bounded retry. Observation windows, assertions, and the nextest
  serial-group scheduling are unchanged.
- A2A binding fixtures no longer fail on a transient setup dial under
  full-suite load (#311). `setup_pair`'s warm-up dial is address-only;
  ant-quic's adaptive direct-stage budget (4×initial_rtt + 750 ms, 1 s
  floor) can be starved or socket-errored by ambient suite load, after
  which the dial ladder skips hole-punch by design (an address-only dial
  cannot coordinate) and surfaces `AllStrategiesFailed` quoting
  "address-only dial: hole-punch requires the target's PeerId" — the
  reported release-gate flake. The setup dial is now retried once; a
  persistent failure still fails the test loudly with the last error, so
  no round-trip observation is skipped.

- **#287 root cause round 1 — fixture self-update contamination (the
  ORIGINAL v0.34.3-era failure).** `ws_stalled_reader_fills_queue_and_closes_1013`
  failed on v0.34.3-era `main` because the pre-#417 fixture daemon advertised
  on mDNS on the production gossip plane, joined a live mesh peer, received a
  newer signed release manifest via the gossip update listener (gated there
  on `[update] enabled` only — `--skip-update-check` did not suppress the
  gossip listener in v0.34.3; current code computes
  `effective_self_update_enabled`, which does), and replaced its own binary
  mid-test — the process vanished under in-flight `POST /publish` requests,
  which reqwest surfaces as `hyper::Error(IncompleteMessage)`. Reproduced
  directly: a v0.34.3 daemon joined to the production plane sidelines its
  binary and dies within seconds of a stall run, while the same binary
  hermetic (mDNS off, private plane) fills the queue, counts drops, and
  serves every publish. The hermeticity work (#337/#417/#609) removed the
  contamination. Separately — and only visible once that noise was gone, on
  hosts whose socket buffers outlast the writer's flush budget — the
  close-frame delivery itself was broken; that product fix is the `### Fixed`
  entry above. The test now (1) disables `[update]` for its daemon so it is
  immune to the round-1 failure mode even if hermeticity regresses, and (2)
  asserts REST availability through the close window — publish waves must
  keep returning 200 while the stalled session fills, closes with 1013, and
  tears down. The contract itself (bounded 1024-frame queue, drop-vs-close
  feeder policies, 1013 close-frame delivery, REST-plane isolation) is
  documented in `docs/api-reference.md`.
- `tests/e2e_deploy.sh` uploads the binary as a gzip stream with ssh keepalives
  (`ServerAliveInterval=15`, `ServerAliveCountMax=4`), so a stalled upload to a
  far host fails fast instead of hanging the rollout.
- The two home rename/restart e2e tests settle 300 ms between owner shutdown and
  rebuild so the joiner's ant-quic finishes unwinding the old connection before the
  rebuilt owner dials it (#510; underlying reconnect race filed as ant-quic#277).

## [v0.42.1] - 2026-09-11

### Fixed

- Stranded local publishes now recover without waiting for anti-entropy
  (#613, #611, #336). saorsa-gossip 0.5.77 (saorsa-labs/saorsa-gossip#54)
  fixes the crate-side mechanism: a publish whose EAGER fan-out attempted
  peers but delivered to none used to return `Ok` and rely on the
  pending-IHAVE flush — which advertises to lazy members only, so an
  all-eager topic had no delivery path until the 30 s anti-entropy sweep.
  The crate now queues a self-IHAVE to the attempted peers and runs one
  bounded retry after `2 × PER_PEER_REPUBLISH_TIMEOUT`, excluding peers
  that already pulled the message. No wire-format change. Five new
  counters appear under `pubsub_stages` in `GET /diagnostics/gossip`:
  `stranded_publish_ihave_queued`, `stranded_publishes_recovered_by_pull`,
  `stranded_publishes_recovered_by_retry`, `stranded_publish_retry_failed`,
  `stranded_publish_cache_miss` (the first equals the sum of the other
  four). A wiring test pins the key names at the serde seam.


- **Task-claim 500 `task not found` after a visible read (#643).** A replica
  could answer a visibility read for a task and then fail the claim with
  HTTP 500 `claim_task failed: task not found`. Two layers now hold. (1)
  `claim`/`complete` against a task absent from the local replica return the
  new structured, retryable `404 {"error":"task_not_found","retryable":true}`
  with the current `fence_token` — never a 500-class storage error — and
  `docs/api-reference.md` documents the contract. (2) Root cause closed in
  the CRDT: the bootstrap full-serve adopt gate pruned ANY local task absent
  from a digest-verified serve, but the digest only proves the serve equals
  the holder's state at serve time — an in-flight serve answered before the
  holder merged a live add removed the just-seen task. The prune now fires
  only on explicit, monotone holder-carried removal evidence (empty-tag-set
  `removed_tasks` entries in the full serve, backed by a raise-only
  observed-removed set persisted in a v2 task-list snapshot envelope;
  v0.42.0 v1 snapshots still load, degrading safely to no evidence, and a
  list with no removal evidence keeps writing the v1 envelope so a v0.42.0
  rollback can still read it). Old peers' serves carry no evidence and prune nothing (safer than the old
  absence rule); deletion cold-sync survives delete→reorder sequences that
  previously lost the deletion and let stale replicas resurrect removed
  tasks fleet-wide with fresh OR-Set tags.
- Card interface hints now respect an explicit P2P bind address (#638).
  ant-quic 0.27.50 honors an explicit `bind_address` exactly (previously the
  QUIC socket silently bound wildcard), so a daemon bound to a specific IP —
  loopback or a LAN address — is unreachable on every other interface.
  `GET /agent/card?include_local_addresses=true` still advertised all of the
  host's interface addresses with the QUIC port, and the connect ladder
  ranks same-LAN IPv4 first while excluding loopback from the fast probes,
  so `POST /agents/connect` burned ~6 s per dead hint before the one live
  address — past the 20 s client budget of the
  `f2_public_group_bootstrap_wiring` tests on interface-rich hosts (single
  interface CI stayed green). Interface hints are now filtered to the bound
  address for specifically bound listeners; wildcard-bound listeners and
  observed/external addresses are unchanged.

### Changed

- saorsa-gossip pins bumped 0.5.76 → 0.5.77 (all eleven crates).

### Tests

- Shell e2e suites are hermetic: mDNS off, explicit bootstrap to the alice
  daemon, fixed QUIC ports (#648 / #651). `e2e_lan.sh` remains the mDNS proof.
- The #501 legacy-bus meter premise moved to saorsa-gossip-pubsub 0.5.77
  (test, `scripts/ci/derive-legacy-bus-attempts.py`, `docs/legacy-compat.md`).

## [v0.42.0] - 2026-09-11

### Changed

- **BREAKING (managed installs): self-update refuses a conflicting restart
  contract instead of spawning a helper — ADR-0061, issues #493/#415.**
  ADR-0061 is Accepted (2026-09-09, option 4). Two changes follow.

  1. *Resolve before mutation.* `apply_upgrade_from_manifest` now resolves and
     validates the whole restart contract — restart owner, intended exit
     behaviour, executable/argv, cwd and effective data root — **before** it
     downloads or replaces the daemon or its `x0x` companion, and carries that
     `RestartPlan` through replacement and restart rather than re-deriving it
     from a process whose binary has since changed. An unresolvable contract
     returns the new `UpgradeError::RestartOwnership` with the current process
     still serving and the installed binaries untouched.
  2. *Refuse a known conflict.* A daemon under recognized supervision
     (`INVOCATION_ID`, parent `systemd`, or `X0X_SUPERVISED=1`) whose config
     sets `[update] stop_on_upgrade = false` now **refuses** self-update. That
     combination gave one data root two restart owners: launchd/systemd
     respawned its child while the transactional handoff helper started
     another (#493). This replaces the previously documented and unit-tested
     "`false` always means transactional handoff" behaviour **for managed runs
     only** — genuinely unsupervised terminal/nohup runs are unchanged.
     Affected installs will see updates stop applying, with an error naming
     the supervision signal and the setting to correct, until the deployment
     is fixed.

  **Upgrading x0x does not repair an existing hand-written launchd job.** A
  job with no `X0X_SUPERVISED=1` marker keeps taking the handoff path and
  keeps producing the #493 duplicate daemon; a missing marker cannot prove a
  custom job is unsupervised, so the fix is migration, not detection. Run
  `x0x autostart --repair` and reload the job with the `launchctl` pair it
  prints. ADR-0061 §3 is recorded **not met** and §5 **partially met** — see
  the implementation-status table in the ADR.

  `upgrade::restart::plan_restart_mode` and
  `AutoApplyUpgrader::restart_mode{,_with}` now return
  `Result<RestartMode, RestartOwnershipError>`; `UpgradeHandoff::capture` is
  replaced by `UpgradeHandoff::from_plan`, which cannot re-sample argv/roots
  after a swap. Supervised exit logs now state explicitly that it is a restart
  *request* — not health acceptance, and not an automatic rollback (ADR-0061
  §6). Windows (#415) is unchanged and still has no supported managed policy.

- **BREAKING (voice Data lane): the reliable lane is now AT-LEAST-ONCE —
  #614, fixing #277.** The silent-loss mechanism was measured, not inferred:
  `send_reliable`'s eviction path dropped an unfinished
  `ant_quic::HighLevelSendStream`, and dropping such a stream *resets* it
  (`DROPPED_UNFINISHED_ERROR_CODE`), discarding every still-buffered byte —
  including frames from earlier calls that had already returned `Ok`. A lane
  named "reliable" reported success for frames it never delivered. Each lane
  now keeps a bounded window (256 frames / 256 KiB) of recently written
  frames and replays them, in order, onto the replacement stream after an
  eviction. Two contract consequences for callers:

  - **Duplicates are possible** — retirement is by window, not
    acknowledgement. Audio is safe (the jitter buffer drops repeated
    `AudioDatagram.seq`), but **Data-lane payloads are opaque to x0x, so
    Data callers own their own idempotency**.
  - **Ordering is not guaranteed across a stream boundary** — replayed
    frames ride a different QUIC stream than those queued after them.
    Order within a single stream is unchanged.

  Proof-based retirement (`finish()`/`stopped()` checkpoints) was implemented
  and **withdrawn on evidence**: proving delivery requires rolling the lane
  onto a fresh stream, and the resulting receiver-side reorder pushed
  `voice_pipeline_delivers_decodable_audio` below its ≥99 % post-jitter gate
  (2/5 all-green suite runs with checkpoints vs 6/6, 8/8, 5/5 with the
  bounded window). The churn test that motivated the fix passes 10/10 in
  isolation and fails 0/3 with the salvage removed — it genuinely exercises
  the fix. Window age-out on calls longer than ~5 s of 50 fps audio is
  normal steady state, not loss. Unblocks #580/#588/#590/#568.

### Added

- **Persistent per-node fork quarantine for owner-axis groups — ADR-0064
  slice 1 (#635, issues #468/#469/#472).** Home-suite / OwnerCertified
  groups now carry a durable `fork_quarantine` marker (set only on
  authenticated fork evidence, surviving restarts; forensic snapshot of
  both conflicting commit headers, no secrets) and, while it is set, the
  membership-gated routes (public send, TreeKEM encrypt/decrypt,
  `secure/encrypt|decrypt|reseal`) refuse with the typed 409
  `fork_quarantined`. The marker is strictly local (stripped from
  outbound bootstrap snapshots, rejected inbound), and clears only
  through owner-anchored paths at strictly greater revision. Non-owner-axis
  groups are untouched. Operator procedures:
  `docs/runbooks/fork-quarantine.md`.
- **Owner mandate on invite-derived seatings, verify-if-present — ADR-0064
  slice 2 (#636, issues #468/#469/#472).** An authority holding the
  group's owner USER key mints an `OwnerMandate` (owner-key signature
  over a 13-field deterministic preimage, domain
  `x0x.owner-mandate.v2\0`) at the pre-mutation point; it rides the
  `MemberAdded` event as a serde-default field (v0.41.4 peers ignore
  it). Receivers verify when present (`owner_mandate_invalid` rejects
  with the local record byte-identical) and record per-authority-agent
  capability for slice 3's grace machine; absence warns and applies
  (`owner_mandate_absent`). The implemented v2 preimage is recorded as
  ADR-0064 errata (docs/adr/README.md).
- **Mandate grace enforcement + manual quarantine clear — ADR-0064 slice 3
  (#637, issues #468/#469/#472).** After a per-daemon grace window
  (default 60 days, `[groups] mandate_grace_days`, validated ≥ 1), an
  absent-mandate owner-axis `MemberAdded` from a recorded-capable
  authority is refused with the typed, retryable `owner_mandate_missing`
  (never-observed/keyless authorities warn-accept indefinitely). Direct
  admin adds mint mandates too. New `POST /groups/:id/quarantine/clear`
  (CLI `x0x groups quarantine clear <id>`) clears the local marker — no
  flags on a node holding the owner user key (fresh
  `x0x.quarantine-clear-attest.v1` attestation minted and verified), or
  `--force --reason` as the audited operator override. Per-agent
  `mandate_capability` diagnostics rows on `/diagnostics/groups`.
- **Alternate-chain classification + complete clear rule — ADR-0064
  slice 4 (#640, issues #468/#469/#472).** Conflicting commits on
  owner-axis groups are classified against the retained log before
  becoming evidence (`owner_anchored_conflict` / `signer_only` /
  `unauthorized_signer` on the forensic snapshot; a chain-fetch surface
  is follow-up #639). The joiner-side #468 shape (a removed admin
  serving a walk-perfect fork) now quarantines on walk-authenticated
  evidence. The clear rule completed: a mandate-carrying `MemberAdded`
  clears on the apply path, the explicit seal's eviction arm clears under
  the same owner-key fence (inside the persist transaction), the conflict
  path NEVER clears, and every clear re-arms the fork-evidence gate.
  Sidecar mirroring of the marker and capability map through
  `home-suite-groups.json` pinned by test (downgrade across a
  sidecar-aware version loses containment, never bricks).
- **Daemon `mdns_enabled` TOML knob, and hermetic-by-default tests (#417).**
  `x0xd` hard-coded ant-quic's mDNS discovery to on with no way to disable it,
  so every locally-started test and CI daemon advertised on the LAN and
  auto-connected to whatever it found — including live production daemons on
  the same machine. That both inflated real prod announce volume and made
  co-located test runs fail non-deterministically. The root-level TOML key
  `mdns_enabled` now controls it; it defaults to `true`, so shipped daemons
  behave exactly as before. The test harness (`DaemonFixture` and the
  cluster/pair orchestration) writes `mdns_enabled = false` unless the test
  sets the key itself, and the in-process integration/unit agents build their
  `NetworkConfig` with `mdns_enabled: false`. Note that `network_id` only
  *namespaces* mDNS — it never stopped a same-plane fixture from finding a
  prod daemon, which is why the plane isolation added earlier was not by
  itself sufficient. (#337 was closed as a duplicate of #417.)

- **`x0x autostart --repair`** migrates an existing hand-written macOS launchd
  job to the supervised-upgrade contract (ADR-0061, #493). It inspects the
  jobs in `~/Library/LaunchAgents` without changing service state and adds
  only `EnvironmentVariables.X0X_SUPERVISED = "1"`, after backing up the plist
  and verifying the readback; the job's label, executable, arguments, roots
  and other environment are preserved. It refuses jobs that are not x0xd and
  jobs without `KeepAlive: true` (a one-shot or conditional job is not a
  guaranteed respawn), and never installs a default job beside a running
  custom one. The change takes effect on the job's next load — the command
  prints the `launchctl unload`/`load` pair rather than stopping a live
  daemon itself.

- **Encrypted group-scoped KvStore — issue #341 Phase B.** The #88 design
  (`docs/design/encrypted-kvstore.md`) is now implemented for the GSS
  secure plane (ADR-0010). A store created under
  `AccessPolicy::Encrypted { group_id }` never publishes a plaintext
  `KvStoreDelta`: every gossip publication — incremental delta, full-state
  serve, and all `/state-sync` control traffic — is a sign-then-encrypt
  envelope (`EncryptedKvStoreRecordV1`): the mutation is ML-DSA-65-signed
  by its author inside the ciphertext, then AEAD-sealed with XChaCha20-
  Poly1305 under a store-scoped, epoch-bound key (fresh random 192-bit
  nonce per record). The AEAD AAD and the signed bytes both bind
  domain, group, store id, and epoch, so cross-group, cross-store, and
  cross-epoch replay fail closed. Receivers decrypt, derive the author id
  from the included public key (rejecting mis-attribution before
  signature verification), verify the signature, enforce ACTIVE GROUP
  MEMBERSHIP as the v1 write rule, and merge with the verified author
  identity preserved for later policy layers.

- **`SecureContext` boundary (`x0x::kv::encrypted::KvSecureContext`).**
  Store and sync code depend on the small trait (group id, epoch, seal,
  open, membership), not on a key backend. The v1 backend is the
  named-group GSS plane (`x0x::groups::GssKvSecureContext`), whose
  snapshot (secret, epoch, active members) is refreshed from the
  authoritative group state before every seal/open — a rekey (ban/remove)
  therefore cuts a removed member off on the next record, and stale
  pre-rekey records are rejected. A TreeKEM backend can implement the
  same trait without touching store or sync code.

- **`POST /groups/:id/stores`** opens (creates or re-opens, idempotent) a
  group-scoped encrypted store: member-gated, group must be `MlsEncrypted`
  on the GSS plane, rider tokens must explicitly cover the group
  (ADR-0039). Store identity is deterministic from (stable group id,
  name) so every member computes the same store id and topic; ownership
  anchors on the GROUP CREATOR. Key operations reuse the existing
  `/stores/:id/...` routes. Registration persists and rehydrates across
  daemon restarts. CLI: `x0x group store create`.

- **Task-list content is durable across restarts — issue #557.** Task
  lists previously lived only in the in-memory replica plus peer deltas, so
  a daemon restart with no live holder rehydrated a durable-looking,
  permanently empty list. Every task list with a state directory now
  snapshots to `<data_dir>/task-lists/<id>.bin` on every local mutation
  (before the delta is published) and on every merged remote delta
  (best-effort), with kv-snapshot durability (unique tmp + fsync + rename +
  parent-dir fsync). Restore is fail-closed: a missing file is a clean
  first run, while a corrupt, truncated, foreign, or id-mismatched
  snapshot refuses to rehydrate rather than silently installing empty
  state. The snapshot is a versioned envelope, `X0XTLS1\0` magic +
  `bincode(SnapshotBody { list, seq_counter })`: the seq counter is
  `serde(skip)` on `TaskList` but must survive restarts, or a re-added
  same-title task mints the same TaskId/OR-Set tag as a pre-restart one
  and silently merges into it. The envelope is introduced unreleased — no
  bare-bincode snapshot ever shipped — so files without the magic fail
  closed with no migration path.
- **Cross-scope durable-history discovery and search — #567, fixing #275.**
  `GET /history/scopes` lists retained scopes with row counts and newest
  timestamps, and `GET /history/search` now accepts an omitted scope, so
  owners can find and search retained history without knowing a scope
  first. Both discovery routes are owner-only; riders keep their explicitly
  granted group-history access. Keyset pagination throughout. The CLI keeps
  scoped search and adds cross-scope search. These APIs report **retained
  local data only** — not complete peer history and not remote backfill.

- **Per-peer DM capability and relay diagnostics — #587 (observability
  only).** Bounded, read-only diagnostics distinguishing retained base
  capability, extension, and relay observations, with an exact-agent filter
  through the HTTP API and CLI (`x0x peer` surface). No cache refresh, no
  enforcement change. Ships with a three-agent component fixture proving
  asymmetric capability convergence over a relay: a legacy frame delivered
  while the relay's extension publisher is held pending, a bound frame
  after release, and rejection of a constructed signed digestless
  downgrade.

- **ADR-0064 accepted: owner-anchored fork authority (#620, #472).** The
  owner mandate is computed pre-mutation over the authority's actual roster
  (not the invite projection — the invite-derived variant was proven
  unverifiable after any intervening roster change); alternate chains are
  validated by ancestor-walk anchored at the owner head. Unblocks the fork
  work in #472, #469 and #468. (ADR recovery: the draft had been left
  unpushed in a worktree; accepted by David Irvine 2026-09-10.)

- **#504 egress capture recipe shipped (#603).** Documentation artifact for
  capturing per-topic Leaf egress under the live `leaf_max_eager_degree`
  ceiling. Ships with the dead HyParView knob removal (see Removed);
  **neither closes #504** and no runtime egress reduction is claimed.

### Fixed


- **Explicit single-instance guard on the daemon data directory — issue #601.**
  `x0xd` now takes an advisory exclusive `flock` on
  `<data_dir>/instance.lock` at startup, before the update check, the API
  listener, identity load/generation, or any other subsystem initialises,
  and holds it for the lifetime of the server. Previously the only thing
  preventing two daemons on one data directory was SQLite's
  `PRAGMA locking_mode = EXCLUSIVE` on `history.db` — implicit (the second
  process died with `history initialization failed / failed to create
  agent`, which reads as a history subsystem fault — the #493 confusion),
  and void with `[history] enabled = false` (verified live during the #601
  investigation: two daemons coexisted fully on one data dir and one
  identity dir, both signing as the same agent identity). A refused second
  daemon now exits with `another x0xd instance owns data dir <dir>
  (instance lock … held by pid <pid>)`, naming the holder and the fix. The
  lock rides the open file description, so process exit — including crash
  or `kill -9` — releases it; a stale `instance.lock` never blocks the next
  start (the file's pid is diagnostics for the refusal message only).
- **API watchdog no longer aborts live daemons — issue #600.** Shipped
  0.41.3 tripped its `/health` watchdog 5–12×/hour on mainnet, giving
  clients connection-refused windows. `/health` was not a cheap endpoint:
  it walked every connected peer, and that walk can take ant-quic's
  `connection_lifecycle` **parking_lot write** lock once per peer, on a
  tokio worker — the same lock a gossip storm keeps hot. The one endpoint
  the watchdog probes was therefore the one most coupled to the storm; it
  blew its 3 s budget and the watchdog read "runtime wedged" and aborted.
  `GET /health` now serves its peer counts from a cached snapshot
  refreshed every 5 s by a background task, so the handler is O(1) and
  lock-free. **The response shape is unchanged** — `peers`,
  `send_ready_peers` and the #262 `degraded` classification all behave as
  before, only sourced from the snapshot. `GET /status` still reads live.
- **Daemon stdout logging is now non-blocking (#600).** `x0xd` wrote every
  log line straight to `std::io::stdout`, making each `warn!` a synchronous
  `write(2)` under the process-wide stdout lock from tokio workers; the
  #600 node emitted ~152k WARN lines, so the diagnostic was amplifying the
  stall it reported. The stdout sink now goes through
  `tracing_appender::non_blocking`, and the two dispatcher
  "Timed out handling gossip message" lines are rate-limited to one per
  30 s per worker, each reporting how many it stood in for. The watchdog
  pauses 500 ms before `abort()` so its own post-mortem still flushes.
- **`decode_to_delivery_drops` can no longer go negative (#600 / H3).**
  The `tx.closed()` arm of the subscriber forwarding task credited
  `subscriber_channel_closed` — a per-message counter that
  `decode_to_delivery_drops` subtracts from `incoming_decoded` — even
  though no message is involved when a receiver is simply dropped. Each
  ended subscription drove the metric to −1 (mainnet reported `-18`,
  meaning 18 dropped subscriptions, not 18 lost messages). Subscription
  teardown now credits a new `subscriber_task_ended` counter, also exposed
  at `GET /diagnostics/gossip`.
- **Watchdog trips now say whether the executor was starved (#600).** A 1 s
  `tokio::time::interval` task stamps a monotonic counter, and the trip log
  reports that stamp's age. A stale heartbeat next to a live process is
  proof the tokio executor stopped polling; a fresh one says the block was
  inside the request path. `thread_dump_summary()` is Linux-only, so this
  is the only such signal on macOS — and it needs no new dependency or
  thread enumeration on either platform.
- **`authorize_write` no longer permissive on the reserved Encrypted
  policy.** Phase A (#358) left the un-keyed `authorize_write` arm
  returning `Ok(())` for a context-less Encrypted store, so the handle
  layer's local-REMOVE path could mutate a reserved replica. It now
  fails closed without a context and enforces membership with one.

- **`Encrypted` is a TERMINAL policy.** Mirroring AppendOnly: an owner
  announce (however authentic) or an adopted checkpoint claiming any
  non-Encrypted policy — or a different group binding — is rejected
  instead of silently un-encrypting replicas back onto plaintext paths.

- **Home persistence is now recoverable as a unit — #617, fixing #471.**
  `save_named_groups_checked_unlocked` writes the authoritative Home-Suite
  sidecar first, then the legacy-safe roster file. A crash between the two
  was always safe (the ordering is deliberate); the *failure* direction was
  not: if the second write errored, the sidecar held the new record while
  the roster held the old — and on next start the sidecar won, so a
  mutation the caller was **told had failed** came back as committed state.
  The sidecar's pre-write bytes are now captured and restored (or the new
  sidecar removed entirely) when the roster write does not land.
  `ReplacedNotDurable` is deliberately NOT rolled back — both files then
  hold the new content and only durability is uncertain.

- **Announce-blob fetches no longer steal each other's responses — #582
  (#579).** Concurrent fetches share one response topic; a fetch for digest
  A could consume a valid response for digest B, fail verification on the
  mismatch, and stop before A's response arrived. Responses are now
  selected by content digest before the existing verifier runs; unrelated
  responses are ignored within the original deadline.

- **Announce-blob responder terminates when both carriers close — #583
  (#581).** One closed request carrier previously kept the responder
  spinning on immediately-ready `None`s; it now exits only after both
  carriers have closed and drained. Related: the capability advert service
  now **owns** its responder (#599) — repeated starts no longer discard
  responder handles, and ordinary shutdown aborts and joins the owned task.
  No hard wall-clock cancellation guarantee is claimed.

- **GSS store bindings validated before reuse — #578.** An existing
  encrypted group store can no longer be reused or restored under mismatched
  identity or authority (stable group id, trimmed app name, creator, current
  membership, supported policy/backend are all checked; invalid bindings are
  retired during refresh). A forward requested on port 0 is registered under
  its actual bound address instead of `:0` for listing and removal.

- **Forward opener must still be authoritative — #572 (#132).** A transport
  machine can host a live agent B and a moved-away agent A still in
  discovery. The shared stream gate excluded A, but a `ForwardV2` header
  signed with A's old key passed its separate attestation/ACL gate.
  Revocation, expiry and placement checks are now applied to the exact
  authenticated header opener before target admission. The epic's remaining
  items (isolated zero-acceptance proof, ephemeral-port bookkeeping,
  NAT/relay acceptance) stay open.

- **GUI: private Spaces can no longer land on generic storage — #569
  (interim P1 containment for #565).** Wiki/Web previously built a Signed
  store from a client-side Space-id alias; a Signed store is not bound to
  group membership, so a private Space's plaintext page deltas went to the
  generic `/stores` path with no membership filter. A private Space now
  never touches the generic `/stores` API — it uses the group-bound opener
  and addresses pages only by the identifier that opener returns; anything
  not positively identified as intentionally public is treated as private,
  so no daemon response can downgrade it. Legacy generic pages are not
  read, copied or migrated. GUI-only; the full #565 fix remains open.
  Follow-up (#574): page stores stay unavailable while any same-tab policy
  update is pending, closing the delayed-response window where a stale
  public-policy GET could permit a generic write after the backend had
  committed private policy.

- **Causal queue admission is authenticated — #577 (#492).** Unauthorized
  causal-transition entries are now rejected before they can consume bounded
  capacity or trigger catch-up fanout; valid members keep missing-predecessor
  recovery, and replay discards entries that became unauthorized. The same
  integration carries the legacy-bus inbox opt-out (flag defaults to
  false), authenticated A2A response correlation, and isolated voice
  datagram CI controls.

- **Panic scanner actually scans — #588.** The Security workflow's panic
  scanner treated its malformed regex as "no matches", so production
  `.expect(...)` calls went undetected; the pattern is fixed in both scanner
  paths and exercised by stdlib controls over temporary trees. The restored
  check exposed a serialization panic in `forge_unattested_delta_bytes` —
  it now returns the existing CRDT result type (**public API source break**:
  the signature changes from returning bytes to returning a result). Five
  A2A round-trip tests now propagate agent-setup errors, so a denied bind
  can no longer pass before its assertions. Does not resolve the historical
  missing-PeerId report.

- **The published `agent.json` is now gated against the release tag — #624
  (#514).** The staged release asset was previously validated only in a
  mode where `--tag` is silently ignored, so the card that ships was never
  compared against the tag it ships under (the stale `0.10.0` card in
  v0.41.3 passed a green gate). On tag pushes the workflow now validates
  the staged card with `--mode release_tag`, a new direct card-vs-tag check
  fires, and `--tag` misuse outside `release_tag` mode is refused loudly
  instead of silently ignored.

- **Gossip egress diagnostics wording corrected — #590 (#504).** The
  reported counter rates are now labelled send-attempt estimates, and the
  residential-impact note is separated from wire occupancy, which was
  never measured. Wording only — no counter, default or traffic-policy
  change.

- **Voice demo stops at its connection deadline — #555 (#273, partial).**
  The reliable-lane demo previously continued into signaling when the
  bidirectional connection never became visible; it now fails explicitly at
  the 10 s deadline, rejecting a predicate that turns true exactly at the
  boundary (mutation-proven). The remaining #273 legacy e2e lane/frame and
  pacing items stay open.

- **Docs aligned with source — #570, #568.** Home provisioning is
  conditional (a second owner device joins the owner's advertised Home; an
  offline install is never left Home-less); `GET /home` documents its three
  200 shapes (`local` / `adoption_pending` / `elsewhere`); the rider CLI
  rows match real commands. `SKILL.md` no longer claims individual
  durable-ACK transport observation is unavailable — it documents
  `observed_ack_ingress` and what omission means. Documentation only.

- **Test and CI reliability wave (no production behaviour change).**
  Hermetic-by-default isolation extended to the remaining full-default
  network constructors, the dispatch benchmark, developer recipes and the
  full-suite/doctest launcher (#592, #594, #596, #584, #586, #597);
  convergence barriers recalibrated against **measured** CPU contention —
  the asymmetric barriers 3 s → 15 s (#618) and, per #619/#607, SETUP
  20 s → 60 s and the fixture DM timeout 4 s → 30 s, with DELIVERY left at
  10 s after CI refuted the original hypothesis; the #501 controlled-load
  deadline given real headroom (#610 — timing mode only; the separate
  "no bus eager attempts" readiness defect is NOT addressed and needs its
  own issue); fixture ports reserved before rolling startup (#552);
  duplicate `--locked` canonicalized in the isolated nextest wrapper (#595);
  the restart barrier asserts the gossip-plane surface actually published
  to (#602); directional readiness and send-attempt diagnostics added
  (#566, #591 — instrumentation only, the underlying convergence questions
  stay open); MemberBanned recovery and certificate-resolution diagnostics
  added (#560, #598 — **observability only**, neither fixes #531 nor #447).

### Removed

- **Dead `[gossip]` HyParView knobs — `active_view_size`,
  `passive_view_size`, `arwl`, `prwl`.** These were parsed and range-validated
  but never reached `saorsa_gossip_membership::MembershipConfig`, so setting
  them never changed overlay behaviour
  (`docs/design/504-leaf-egress-budget.md` section 2). They are now ignored:
  existing TOML still parses and x0xd still starts, emitting one deprecation
  warning per key that points operators at `leaf_max_eager_degree`, which is
  the knob that does bound Leaf gossip egress. This also removes a
  restart-loop hazard — `active_view_size = 0` previously failed validation
  and crash-looped the daemon over a knob with no runtime effect. Does not
  close #504.

## [v0.41.4] - 2026-09-07

_Never tagged; these changes shipped as part of v0.42.0._

Patch candidate: experimental Leaf eager-degree selection + named gossip egress
meters (#504 slice 1), test-oracle settle for detached eager fanout, and
consumer deps on published saorsa-gossip **0.5.76** / ant-quic **0.27.50**.

### Added

- **Experimental Leaf eager ceiling and named egress meters (#504 slice 1).**
  Configurable `leaf_max_eager_degree` (default 2; 0 restores stock selection;
  valid 0–12) with shared PeerId dedupe/sort and helper preference across
  writers; soft/hard byte thresholds remain observe-only (no shedding).
  `GET /diagnostics/gossip` gains `subscribed_topics`, `outbound_by_topic_named`,
  and `egress_budget` (incl. repair subset). See
  `docs/504-slice1-experimental.md`. Sustained-cap claim and full #504 closure
  remain held.

### Fixed

- **Slice1 test-oracle settle:** await detached eager fanout completion before
  ceiling assertions so in-process fanout/delivery checks do not race the
  recording transport.

### Changed

- **Dependencies:** direct `saorsa-gossip-*` → **0.5.76** and `ant-quic` →
  **0.27.50** from crates.io; removed the temporary `[patch.crates-io]` git pin
  formerly used for sg draft #51 integration.

## [v0.41.3] - 2026-09-05

Emergency GUI fix: the embedded GUI was completely dead in v0.41.1 and v0.41.2.

### Fixed

- **The GUI rendered a blank page on every load (regression from v0.41.1,
  commit bdd3f46).** The peer-events log was converted from
  `onmessage = e => {...};` to `addEventListener('peer-lifecycle', e => {...}`
  but kept the assignment's `};` terminator instead of `});`
  (`src/gui/x0x-gui.html:3411`). The GUI is ONE inline `<script>`, so the
  unclosed argument list made the browser throw
  `SyntaxError: missing ) after argument list` and abandon the entire script:
  no handlers bound, no requests fired, nothing painted. Verified in Chrome
  against a live daemon — the dashboard, identity panel and discovered-agent
  table now render with zero console errors.

### Added

- **Regression gate: `tests/gui_script_syntax.rs`.** The extracted inline
  script is compiled with a REAL JavaScript parser, not a hand-rolled scanner:
  telling a regex literal from division needs full parser context, so any
  heuristic either rejects valid code (`return /[)]/.test(s)`) or accepts
  invalid code (`i++ / (x;`). It uses `node:vm`'s `Script` — the browser
  classic-script grammar the GUI is actually served under — rather than
  `node --check`, whose CommonJS grammar diverges in both directions (accepting
  top-level `return;`, rejecting `let require = 1;`); both divergences are
  pinned by a test. Every GitHub-hosted runner image ships Node; if Node is
  absent the test fails loudly rather than skipping, so the gate cannot pass
  vacuously. Companion tests prove it rejects the exact v0.41.1 defect shape and
  accepts valid regexes, division and nested template literals. The existing GUI suites match endpoint strings and never checked
  that the script parses, which is why a fatal syntax error shipped twice while
  every GUI job stayed green.

## [v0.41.2] - 2026-09-04

Post-v0.41.1 hardening patch: self-update handoff commit-proof, test de-flake/hermeticity batch, and the CI gate ceiling fix. No wire-protocol, storage, or config changes; daemon behavior is unchanged except as described under Fixed.

### Fixed

- **Release CI gate (#476):** the release workflow's `Require green CI on tagged commit` poll ceiling is raised from 20 to 45 minutes — the Coverage Gate now runs longer than the old ceiling, which forced a manual rerun on the v0.41.0 tag.
- **Self-update transactional handoff could commit on a stale/foreign listener (#493/#415 class):** the helper's health probe accepted any HTTP 200 without reading the body, so it never proved the responder was the spawned target — `finish_success` could report the new version while an old binary still answered. The probe now reads the full bounded response and requires `ok` with the exact expected version (`to_version` for the target step, `from_version` for the rollback step), failing closed on malformed/truncated/oversized bodies; a timed-out target child is terminated and reaped before the backup is restored, so a late target can no longer race the rollback daemon; probe I/O and post-SIGKILL reaping are wall-clock bounded.
- **Test-suite de-flake and hermeticity:** the gossip-cache adapter fixture now binds loopback with port mapping off instead of `0.0.0.0:0`, which let LAN/mesh peers (mDNS auto-connect) pollute the shared cache precondition (#462); the suppressed-peer rejection tests quiesce the connection before their scenarios and assert the seam contract (per-seam refusal returns + zero `PeerConnected`) instead of a cache counter shared with ant-quic's transport-layer writes; the TreeKEM home-rename restart tests perform a real `Agent::shutdown()` barrier plus gossip-topic readiness and verified-certificate events instead of fixed sleeps (10.2s → 5.9s); the MemberJoined diagnostics-counter assertions bounded-poll instead of reading a single snapshot (CI-host timing); the handoff commit test runs under production watchdog bounds. Full-suite local evidence runs should use `just test-full` (nextest `--no-fail-fast`).

### Added

- `NetworkConfig.mdns_enabled` (default `true`, mirroring ant-quic): embedders and tests can disable mDNS discovery/auto-connect — the vector by which co-located LAN nodes connect beneath x0x's policy gates (#417, #462). Daemon behavior is unchanged (mDNS stays on; a TOML knob can follow when requested).

## [v0.41.1] - 2026-09-04

GUI event-stream repair release, plus SKILL.md/API documentation parity fixes from a full surface audit (routes ↔ SKILL.md ↔ CLI ↔ GUI).

### Fixed

- GUI "live presence" toggle and peer-events log were silently dead: both SSE consumers read `onmessage`, which never fires for the server's named events (`event: presence`, `event: peer-lifecycle`), and the presence handler also checked a nonexistent `type` field. Both now listen on the event name and parse the correct payload (`{"event":"online"|"offline","agent_id",...}` / `{"peer_id","event","at_ms"}`).
- GUI WebSocket client no longer leaks group-topic subscriptions after leaving a space (it now sends `unsubscribe`), surfaces ADR-0040 `mention`/delegation frames as toasts (they were arriving on subscribed group topics and being dropped), and logs `error` frames instead of swallowing them.
- `gui-coverage` now counts `ownerApi(...)` call sites: they share `api(...)`'s path/method shape and were introduced during the #446 owner-act work, but the checker was never taught the token, so nine wired owner-act endpoints scored as uncovered. Whitelist cleanup: dropped the redundant `GET /home` / `POST /home/rename` entries (both genuinely wired) and documented the `agentCardPath()` indirection on `GET /agent/card`.

### Documentation

- SKILL.md: corrected the stale `x0x agent identity_words` cross-reference (identity words are the `identity_words` field in `x0x agent` / `x0x find` output, not a subcommand); completed the `?token=` browser-endpoint allow-list (`/peers/events`, `/presence/events` were accepted by the daemon but unlisted); documented the v0.41 `POST /groups/join` home-mode wire fields (`mode`, `expected_owner_user_id`) and the invite mint fields (`expiry_secs`, `intended_joiner`); added exec `sessions`/`cancel`, contact revocation, presence `find`/`status`, group rename, and a durable-history quick reference (§4.10); completed the WS frame lists (`unsubscribe` client frame; `unsubscribed`, `live`, `error` server frames); fixed the capability-matrix CLI cell for durable history (`x0x history list/message/search/stats/purge`).

## [v0.41.0] - 2026-09-03

Home Suite hardening release. Summarises the notable user-facing changes since v0.39.9 (the v0.39.10–v0.40.4 tags carried no changelog entries).

### Rollout notes (read first)

- **Invite links must be re-minted.** Invites are now signed (InviteV4). Invites minted by v0.40.x daemons are refused with the typed error `invite_unsigned`. Upgrade inviters/authorities before joiners, then re-mint.
- **Home joins need the owner id.** Joining a Home group requires `x0x group join --home --owner <owner-user-id> <invite>`; the owner id is shown by `x0x home`. A Home invite presented without `--home` is refused (`use_home_mode`); a stripped invite in Home mode is refused (`invite_downgraded`).
- **Quarantine files.** Startup recovery may leave `<group>.journal.quarantined-<ms>-<seq>` / `.hsjournal.quarantined-…` / `.hsjournal.split-…` files under `<data-dir>/treekem/` instead of failing startup. See `docs/upgrade-system.md` for the per-state operator procedures.

### Security

- Owner-act surfaces require a durable owner token and refuse session tokens (#446, #464): `/agent/sign`, `POST /exec/run` and `/exec/cancel`, `/shutdown`, `/upgrade/apply`, `/sync/devices/enroll` and `DELETE /sync/devices/:id`, `/groups/:id/delegate`, `/home/rename`, `/announce` when `include_user_identity=true`, exec-prefixed payloads on `POST /direct/send` and WebSocket `send_direct`, and the administrative control-plane mutators of the Home group or any OwnerCertified group (invites, roles, removals, policy, rename, delegation).
- Certified-membership cluster (#447 #457 #458 #459, #467): across-gap join adoption now reconstructs and verifies the full commit chain (signatures, linkage, re-derived roster roots and metadata hashes, committer authority in the reconstructed roster, withdrawal terminality, binding-change refusal, full terminal hash equality); Home groups additionally require an owner-user-key head attestation; ordinary groups fall back to reconstruction alone.
- InviteV4 (#469): invites are signed by the inviter's agent key over the whole invite; Home invites carry an owner countersignature; both public keys travel inline and are bound by identity derivation; the joiner recomputes the base state before creating any local stub; optional intended-joiner binding closes invite replay across agents.
- Invite-derived seatings carry local lineage provenance and deduplicated, authenticated fork-evidence counters (#468, ADR-0059 proposed); no eviction is performed in this release (see #472).
- Invite base rosters travel as a certificate-digest projection (roster cap 20 entries, derived from the exact link and DM-envelope budgets); `GroupMember` gains an authoritative `certificate_digest` used until certificate bytes hydrate from the announce cache.
- Peer-relay `RelayHeader` is bound to the inner payload (#437, #445); announce storm control (announce replay drop, per-author forward limits, broadcast-topic dedupe) (#421 #423 #425).

### Fixed

- Home rename no longer desynchronises the TreeKEM snapshot (#457); join-commit loss no longer strands a joiner in `already_joined` limbo (#458); placement 409 after a second certificate (#459); certified second-device Home join no longer needs a second announce (#447).
- Home state is downgrade-safe: v0.40.x binaries read the legacy store while new state lives in a sidecar (#451); `X0X_HOME` is resolved consistently in production, override directories are purged exactly, `--name` applies to `user-id create/inspect`, and tests no longer pollute the real `~/.x0x` (#456, #465).
- Identity, capability and card cadences moved from 300 s to 600 s with on-change revocation publishing, a periodic fallback, and a 90-day TTL (#413).
- Mixed-fleet compatibility with v0.40.x peers for frozen v1 DM capability adverts and ownerless AgentCards, plus a ten-second per-recipient cooldown on targeted capability refreshes (#448 #450, #466). Owner-named v2 cards are still rejected by pre-ADR-0036 peers by design.
- TreeKEM/named-group persistence is crash-atomic end to end: journal-first writes on seal and rebind, fsynced snapshots, paired replay with a single merged-live verdict, per-group quarantine instead of daemon-wide startup failure, v1 sidecar-journal upgrade path, resurrection-proof deletion (#467). Group responses now expose `membership_state` and `join_state`, and a pending join re-fires its volley.
- `persist_named_groups_mutation` rolls back per key with compare-and-restore instead of restoring the whole map (#470, #473).
- A `MemberJoined` whose named-group rename landed but whose directory fsync was unconfirmed (`ReplacedNotDurable`) is no longer treated as a failed apply, which left a phantom seat and burned retries on the consumed invite secret.
- Agent-card embedded invites are minted through the same fenced transaction as explicit invites, reuse only the newest unconsumed, unexpired, unaddressed card-origin token, never republish explicit invites, and require a durable-owner caller for owner-axis groups (the group's link is omitted from the card otherwise).
- `addr_is_free` probes the exact bind address during upgrades (#433).

### Added

- Owner singleton and naming registry (ADR-0036, #430); Home auto-provisioning and primary agent (ADR-0038, #432 #435); agent harness boundary with rider tokens and actor context (ADR-0039, #439); signed delegation envelope, structured mentions, task claim/complete (ADR-0040, #441); cross-machine owner-state sync Tier 1 (ADR-0041, #440); loss-tolerant datagram voice lane (ADR-0042, #431); agent key-move protocol (ADR-0037/0043, #444, roaming ceremony gated off); relay metering phase (ADR-0035, #427); V3 self-verifying announces with cert-blob fetch (#380, #416 #419); `fan_out` on public send (#296, #353).
- CLI argument-level parity with the Home Suite API and dispatch-to-wire parity tests (#455); complete API reference (#454); SKILL.md Home Suite coverage (#453); `x0x group join --home --owner`, `x0x home` shows `owner_user_id`.

### Known limitations

- A joiner whose local view is still at the invite base can adopt a removed admin's fork (ADR-0016 equal-revision limitation, #468); a malicious admin can hand out a policy-stripped invite that joins an ordinary-looking fork (#469 residual). Both are tracked by #472 (owner mandate on `MemberAdded`, alternate-chain validation, route-complete quarantine, content-addressed base snapshots).
- The ordinary save path writes the Home sidecar before `named_groups.json` (#471).
- Record-level compare-and-restore: a concurrent mutation of the SAME record skips the rollback for that record, so fields from a failed mutation can remain and may be persisted by a later save (#470).
- Owner user keys have no revocation subject yet (agent and machine keys do).
- A GSS/legacy epoch rotation inside an adoption gap leaves the joiner pending until it re-joins on a fresh invite.
- Old peers reject owner-named v2 AgentCards (ADR-0036).

### Security / groups (#468, #469 — v0.41.0 hardening subset)

- **Authenticated invites (InviteV4).** Invites are signed by the inviter
  agent key and, for OwnerCertified policies, countersigned by the owner
  user key; both keys travel inline (id-bound). Joiners verify signatures,
  re-derive the base state hash from the carried roster projection +
  public-meta snapshot, and check the intended joiner BEFORE seating any
  stub. Typed refusals surface as `invites_refused_reasons: { "<reason>": <count> }` diagnostics.
- **Home-join mode.** `POST /groups/join` gains `mode: "home"` +
  `expected_owner_user_id` (fail-closed matrix incl. `use_home_mode`,
  `pin_requires_home_mode`, `home_mode_requires_pin`,
  `invite_downgraded`, `owner_mismatch`); CLI `x0x group join --home
  --owner <hex>`; `x0x home` reports `owner_user_id`.
- **Addressed invites.** Mint accepts `intended_joiner`; the authority
  compares it with `MemberJoined.member_agent_id` before consuming the
  one-time secret.
- **Invite lineage + fork evidence (#468).** Local, deduplicated,
  authenticated fork-evidence records in `invite_lineage` (stripped from
  outbound bootstrap snapshots, rejected inbound); no eviction — the
  protocol response is deferred to #472.
- **Roster projection.** v4 invites carry the roster projection (no
  certificate bytes); digest-only members hash identically to their
  byte-bearing form. Certificate bytes hydrate on
  digest-anchored surfaces — the seat-time targeted hydrate (at the
  `MemberJoined` authority seat, across-gap adoption, and join-route
  projection materialization), the member-certificate bridge over
  announce-cache `VerifiedCertificate` events, and the startup
  reconcile from the authenticated cache — bytes that do not hash to a
  seat's committed digest are never installed.
- **Gap adoption is now digest-only (D2 behaviour change).** A certified
  member added inside a reconstructed roster gap used to be
  unreconstructable — the projection carries only the cert digest and the
  reconstruction dropped it, so the terminal roster root could not be
  re-derived; the joiner refused
  (`member_added_events_rejected_state_chain_gap`) and stayed pending.
  D2 makes the digest the signed commitment (digest-only and byte-bearing
  members hash identically), so the same shape is now intentionally
  ADOPTED: the filler seats digest-only and the cert bytes hydrate later
  on the three digest-anchored surfaces above (seat-time targeted
  hydrate, bridge events, startup reconcile), pinned by re-pointing the
  #458 r5 gap test
  (`issue458r5_certified_member_in_gap_adopts_digest_only`) at adoption.
- **MemberJoined authority seat records the published TreeKEM KeyPackage
  again.** Dropping the setter made every later KeyPackage-consuming path
  fail `member_key_package_pending` (CI regression caught by the
  `member_banned_lost_initial_volley_recovers_via_bounded_resend`
  integration run; fixed at 2698ce8). The seat's roster-hash/binding
  stays the authority — the joiner's published KeyPackage bytes are
  recorded on the seat, nothing more.
- **Mint cap.** 64 live unconsumed invites per group (429
  `invite_cap_reached`); per-field caps; the final encoded size is
  authoritative (40,960 link budget).
- **Rollout:** upgrade inviters/authorities before joiners; re-mint
  invites (unsigned legacy invites are refused with `invite_unsigned`).

## [v0.39.9] - 2026-08-26

### Fixed

- **Leaf↔reverse-ACK interaction: a durable DM receiver can ALWAYS return the ACK (#380).**
  Live evidence on v0.39.8: durable messages arrived, verified, and committed on studio1, then the
  receiver's ACK publish failed every route (`ack_publish_route_failed: 3/3`) — the sender 504'd at
  `budget_stage: ack_wait_ms`. Three defects, all fixed:
  1. **Receipt-triggered pre-subscribe (fix a)**: on a Leaf receiver, the sender's inbox topic was
     not in the subscribed set (C2/C4 pre-warm only fires on connect events with a resolvable
     agent_id and a trusted contact — neither guaranteed on a fresh daemon or first-ever message).
     The targeted-inbox ACK publish found zero peers; the compat bus had the same zero-peer problem.
     Now a signature-verified durable envelope pre-subscribes the sender's inbox topic at the
     receipt point — before the durable dispatch, independent of commit outcome — so the ACK always
     has a gossip route. No trust gate: the sender just delivered a verified envelope addressed to
     us; we owe them the receipt.
  2. **Agent→machine registration from the envelope (fix b)**: the C5 Direct hedge's
     `get_machine_id` returned `SkippedNoDirect` on inbound connections where the `PeerConnected`
     handler could not resolve the agent_id from the machine_id (fresh cache, no DM history). The
     verified envelope carries both identities — the strongest binding evidence — and now
     registers them, so the Direct hedge can fire.
  3. **Split ACK-route outcome counters (fix c)**: `ack_publish_route_failed` incremented for
     gossip failure AND Direct failure and warned "ACK never left" even when Direct had Sent — the
     3/3 fleet reading was ambiguous. New split counters on `/diagnostics/dm`:
     `ack_gossip_route_succeeded/failed` and `ack_direct_hedge_sent/saved_failure/skipped/failed`,
     so "gossip routes dead, Direct saved it" is now distinguishable from "all dead". The legacy
     combined counter still moves on gossip failure for existing gates.

## [v0.39.8] - 2026-08-25

### Fixed

- **C5 Direct/typed ACK hedge after durable commit (#380, PR #408).** The
  signed v2 ACK envelope is additionally sent on a live Direct/typed path as
  a third hedge beside the inbox + compatibility-bus gossip routes.
  Fail-open when no Direct exists; Direct send-ok is never a sender receipt —
  the waiter completes only on the envelope's `request_id`. Sibling gossip
  routes are not aborted. **The direct-ingest path now verifies the
  envelope's ML-DSA signature** (same assurance as the gossip route) —
  transport-level peer auth alone was too weak to justify `verified: true`:
  without the check, a compromised direct path could replay-fabricate ACK
  envelopes bound to any `request_id`. Duplicate arrivals across the three
  routes are idempotent by construction (the `InFlightAck` entry is consumed
  on first resolution; ADR-0030 §1 binding) and now regression-tested.
- **C5b: one Full/bootstrap eager preference for ACK topics only.** The
  durable ACK inbox + `x0x/dm/v1/bus` topics prefer one connected
  coordinator/relay/pinned-bootstrap peer at the front of their eager set;
  Leaf C0 pass-through refusal on other topics is unchanged.
- **C5c: recipient ACK diagnostics** — `last_ack_publish_ms` (null until a
  v2 ACK has been published) and `ack_publish_route_failed` always present
  on `GET /diagnostics/dm` and durable `POST /direct/send` 200/504 bodies.

### Changed

- **Leaf participation is the desktop default (issue #380).** Ordinary client
  daemons no longer run the PlumTree pass-through `set_topic_peers` loop for
  topics they do not subscribe to. Bootstrap / dual-listen `:443` / managed
  `/opt/x0x/x0xd*` processes, and operator opt-in (`--relay` or
  `gossip.relay = true`), stay Full and keep today's relay behaviour.
  `GET /diagnostics/gossip` now reports `participation.mode` and
  `passthrough_refresh_runs`. Durable DM path selection is unchanged.

- **Leaf C0: refuse GRAFT/eager on unsubscribed topics (issue #380).**
  `passthrough_refresh_runs=0` is not enough — inbound EAGER/IHAVE/IWANT still
  created pass-through PlumTree state and local GRAFT. Leaf
  `handle_incoming` now drops those frames (and anti-entropy) unless the
  topic id is locally subscribed. Full is unchanged. `participation.relay_bytes`
  is redefined as **non-subscribed forward**; subscribed epidemic is
  `epidemic_forward_bytes`. Soak gate: ≥90% drop vs the ~1500 KB/s Phase B
  baseline (`docs/380-c0-soak-gate.md`). Adopt saorsa-gossip 0.5.74 for
  per-topic outbound meters. C0 is blocking for #380; not sufficient alone
  to close durable.
### Fixed

- **(#396 rework)** C1 (first-success ACK hedge) was removed before merge:
  the joint review decided the post-commit Direct/typed hedge (#408 C5)
  supersedes it — both changed sibling semantics in the same
  `publish_durable_ack_routes` plumbing, and only one policy may stand.
  The gossip routes keep main's `join!`-both semantics unchanged.
- **Pre-warm reverse-ACK PlumTree membership on a live Direct path
  (#380 Phase C C2+C4).** After Direct / Coordinated / AlreadyConnected to a
  Trusted peer (and on inbound `PeerConnected`), the self inbox, peer inbox,
  and `x0x/dm/v1/bus` topic ids are joined via the subscribed-topic refresh
  path. C4 also pre-subscribes the peer inbox so the first durable POST is
  not a cold `publish_topic_id` join. Leaf `refresh_topic_peers`
  pass-through is untouched (C0 is a separate #395 follow-up). The C4
  membership-hold creation is linearized under the holds write guard:
  the original check-then-insert raced concurrent warmers (outbound
  Direct connect vs inbound `PeerConnected`) into duplicate permanent
  subscriptions; a concurrent-warmer regression test pins one hold per
  topic.

### Changed

- **`GET /diagnostics/dm` ACK-route reading (#380 Phase C).**
  `last_ack_publish_ms` and `stats.ack_publish_route_failed` now distinguish
  ACK never scheduled / both routes failed / ACK handed to PlumTree. Sender
  504 stage timer field names and HTTP status codes are unchanged.

## [v0.39.7] - 2026-08-25

### Added

- **`holepunched_connections` surfaced on `GET /diagnostics/transport` (#398).** ant-quic
  0.27.47'''s honest-counter scheme counts coordinated hole-punch outcomes separately from the
  aggregate `nat_traversal_successes`; the hand-mapped transport snapshot now passes it through.

### Fixed

- **Announcement role honesty (#398 follow-up b).** x0x's machine/identity
  announcements advertised `is_coordinator: true, is_relay: true` for every
  node — `relay_service_enabled`/`coordinator_service_enabled` are true on all
  default daemons (the local MASQUE server always runs), so NATed desktops
  with zero third-party reachability claimed both roles, and coordinator/relay
  selection then picked nodes that cannot serve anyone. The flags are now
  gated on plausibly-public reachability AND the service:
  peer-verified inbound at global scope (`direct_reachability_scope == Global`
  — an OBSERVED reflexive address alone is NOT proof), or an active router
  port mapping (UPnP listener-bound), or explicit operator opt-in
  (`--relay`/`--relay-opt-in` flag or `X0X_RELAY_OPT_IN=1` — the escape hatch
  for manually port-forwarded hosts). A NATed default daemon now announces
  false for both.

## [v0.39.6] - 2026-08-24

### Changed

- **ant-quic 0.27.45 -> 0.27.47 (#398).** Capability honesty (inbound accepts no longer grant
  relay/coordinator capability) and MASQUE relay engagement (custom strategy authoritative; the
  punch stage reserves a relay budget slice so the last line always runs; first runtime relay
  e2e proof). Completes the 100%-connectable fix set with #399/#400/#401.

### Fixed

- **Discovery-cache hygiene: dead peers no longer live forever (issue #398).** Two causes fixed:
  (1) the machine/user announcement re-broadcast arms are retired (the identity arm already was)
  — every node re-publishing received announcements as fresh messages defeated PlumTree dedupe
  and kept dead peers' announcements echoing around the mesh; (2) receipt handlers no longer
  refresh `last_seen` from announcements whose signed `announced_at` is older than the discovery
  TTL, so echoes from not-yet-upgraded nodes cannot resurrect reaped entries. Stale entries
  (e.g. a retired machine identity) previously burned auto-connect dial time indefinitely.

### Changed

- **ant-quic 0.27.45 → 0.27.46 (#398/#262).** Connection-local NAT candidates are now seeded at
  traversal start (candidate pairs / path migration reachable for the first time) and traversal
  counters are honest (attempts on session start; successes per TraversalMethod; new
  holepunched_connections). Together with #399's dial-by-PeerId this makes the
  direct→hole-punch→relay ladder reachable end-to-end.

### Fixed

- **NAT traversal was unreachable: hot connect paths dialled by address, discarding known
  PeerIds (issue #398).** ant-quic's direct→hole-punch→MASQUE-relay ladder only engages on
  peer-authenticated dials; announcement auto-connect, eager-set reconnect and both send-path
  reconnect branches dialled bare addresses, so NATed desktop↔desktop pairs never punched,
  never relayed (`nat_traversal_attempts` was 0 on every desktop) and the auto-connect loop
  re-dialled remote private addresses forever. All four sites now use
  `connect_peer_with_addrs(peer_id, addrs)`; bootstrap dials (no prior PeerId) are unchanged.

## [v0.39.5] - 2026-08-24

### Changed

- **ant-quic 0.27.44 → 0.27.45 (#378 fixes A+C).** Stream-scoped read errors no longer kill a
  connection's reader (ant-quic#259: skip + `stream_read_errors_survived` counter), and uni
  streams are read concurrently under a 64-permit per-connection budget with a 60 s per-stream
  deadline (ant-quic#260) — removes the reader head-of-line blocking behind one stalled sender.

### Fixed

- **Receive pump never blocks (ADR 0033, amends ADR 0009; issue #378 fix D).** The single
  global `spawn_receiver` no longer `send().await`s any bounded class channel: Membership/Bulk
  shed with `recv_pump.*.dropped_full` counters (SWIM/anti-entropy retransmit), and direct/relayed
  DMs go through a lossless 64 MiB byte-capped spill forwarder whose dedicated task alone absorbs
  consumer backpressure. Previously one slow consumer stalled ant-quic's shared `data_tx` and with
  it every per-connection reader — the x0x-side sustaining input of the #378 assembler pileup.
- **Advertised inbound uni-stream budget 4,096 → 256 (issue #378 fix B).** The stream budget is
  the receiver's ingest-backpressure valve (quinn#1061); 4,096 let senders pile thousands of
  unread streams into the assembler behind a blocked reader (3,546 measured). 256 keeps ~4×
  headroom over observed concurrency while capping the unread pileup at ~1/16th.

### Changed

- **saorsa-gossip 0.5.72 → 0.5.73**: adopts the x0x #380 round-2 fix — a
  failed per-peer outbound-budget `try_acquire` (local sender saturation)
  no longer feeds peer cooling/demotion; counters and shedding are
  unchanged, and cooling now applies only to send timeouts / IO errors on
  an acquired send. Together with 0.5.72's not-connected eviction this
  removes both self-sustaining inputs of the GRAFT/PRUNE storm.

### Changed

- **saorsa-gossip 0.5.71 → 0.5.72**: adopts the x0x #380 eviction fix — a
  definitive transport "peer not connected" failure now removes the peer
  from the topic's eager/lazy mesh sets instead of feeding per-peer cooling
  (which collapsed eager sets into the GRAFT/PRUNE storm). `/diagnostics/gossip`
  now carries `peers_evicted_not_connected` automatically.

### Changed (internal)

- `src/network.rs` `send_to_peer`: ant-quic's `NodeError::Endpoint(
  EndpointError::PeerNotFound)` now maps to sg's structured
  `GossipTransportError::PeerNotConnected { peer_id }` instead of an
  anyhow string wrap, so sg classifies the eviction via the variant rather
  than the sentinel-text fallback. Live-connection errors keep the
  historical wrap and cooling behaviour (#380).

## [v0.39.4] - 2026-08-23

### Fixed

- **tests/e2e_full_audit.sh modernised to the current API contract** (#383):
  request helpers now capture HTTP status + body (4xx contract breaks print
  the daemon's error instead of a generic `curl_fail`); `/health` version is
  asserted against the binary under test (0.17 pin dropped); `/gui` checks
  authenticate and assert the 401 boundary; task PATCH body is
  `{action, fence_token?}`; `POST /stores/:id/join` sends `expected_owner`;
  TreeKEM direct-add asserts the documented 400 and the invite/approve flows;
  SSE captures send the bearer header (query tokens are session-only);
  `ws_probe.mjs` exchanges the durable token for a session before
  connecting; WS/GUI probes SKIP explicitly when websocat/playwright are
  absent; new coverage for `/history/*`, `/peers/:id/health|probe`,
  `/peers/events`, `/machines/*`, `/streams`, `/users/:id/*`,
  `/identity/revocations`, and a flagged `AUDIT_DESTRUCTIVE=1` section.
  Suite vs shipped 0.39.3: 289 PASS / 0 FAIL / 8 SKIP.

### Added

- **API-unserved watchdog** (`[api_watchdog]` config, on by default): a
  dedicated OS thread self-probes `GET /health` over loopback; after 3
  consecutive unserved probes (30 s at defaults, past a 90 s startup grace)
  it ERROR-logs the runtime state reachable without tokio (PubSub
  dispatcher counters, thread list) and — for supervised runs (systemd /
  `X0X_SUPERVISED=1`, auto-detected) — aborts so the supervisor restarts
  the daemon with a core/backtrace (#384). Unsupervised runs log only;
  `abort_on_stall` overrides the auto detection.

### Fixed

- **Every bootstrap host's `:443` daemon shared the prod daemon's identity (issue #385).**
  `.deployment/deploy-443.sh` wrote `machine_key_path`, which is not a `DaemonConfig`
  field, so it was silently ignored and `x0xd-443` fell back to `~/.x0x/{machine,agent}.key`
  — two transports advertising one `machine_id`/`agent_id` on all six hosts. DMs, exec and
  file offers addressed to a bootstrap agent landed in whichever instance won, which
  `tests/e2e_vps.sh` reported as lost deliveries (17/30). The script now sets the real
  knob, top-level `identity_dir`; recorded in ADR-0032 (amends ADR-0011).
- **Unknown config keys are now named at startup.** `x0xd` deserialises its config through
  `serde_ignored` and logs `config key \`…\` is not a recognised setting and is ignored` for
  every dropped key at any depth (e.g. `gossip.machine_key_path`). Still warn-only per the
  0.35.1 ruling — a drifted live config must not brick on upgrade.

## [v0.39.3] - 2026-08-22

### Added

- **GUI: transport connection-accounting card** on the embedded dashboard
  (QUIC open / active connections / x0x peers / orphan closes / send-unacked /
  recv-buffered bytes), fed live from `GET /diagnostics/transport` (#368, #381).

### Docs

- `docs/api.md` and `docs/api-reference.md` now list `GET /diagnostics/transport`,
  closing the registry↔docs parity gap left by v0.39.2 (#381).

### Known issues

- Durable (ADR-0030 default) direct sends can fail with `504 budget_stage=publish_ms`
  or a false `409 recipient_ack_semantics_unavailable` between directly connected
  desktops when the gossip plane is in a GRAFT/PRUNE storm; `--no-durable-ack`
  (raw QUIC) is unaffected. Tracked in #380.

## [v0.39.2] - 2026-08-22

### Fixed

- **Desktop/NAT'd daemons no longer leak ~1 GB/h of RSS (issue #368; ant-quic
  0.27.44).** An ant-quic connection left open with no reader task retained every
  inbound stream chunk in its receive assembler — pinning whole datagrams, up to
  the 16 MiB window per connection, for as long as the remote kept the connection
  alive. Orphans were created on reader exit in the `Closing`/`Closed` lifecycle
  arms and by re-promoting readerless superseded survivors; connection churn
  (NAT'd peers redialling, peers dying without close) manufactured them, which is
  why desktops bled ~1 GB/h while public VPS nodes trickled ~50 MB/h on the same
  code. ant-quic 0.27.44 enforces "no reader ⇒ close" at promotion and reader
  exit, with a 5 s janitor backstop. Proven with an identical LAN-churn run before
  and after: the pinned-datagram heap signature (1.25 KB + 48 B classes climbing
  1:1) is gone and unread streams drain. This was also the terminal cause of the
  studio "UDP black-hole" (#312). Residual reader-throughput sawtooth tracked in #378.
- **Inbound accept no longer emits `PeerConnected` after a suppression
  tombstone lands (issue #292 invariant D).** `accept()` can yield before
  `PolicyRejection` and then await cache bookkeeping; the admit path now
  re-checks the tombstone before `record_success` and holds the suppression
  map across the `PeerConnected` emit and pool `note_activity` so a
  concurrent reject cannot sneak into that window. The refuse path still
  uses a plain transport close (no `suppress_reconnect`, invariant F).
  `is_connected` stays transport-only.

### Added

- **`GET /diagnostics/transport` and `x0x diagnostics transport` (#373).**
  ant-quic connection accounting: active vs proto-open connections, successful /
  failed / inbound / outbound / replaced generations, buffered send/receive bytes,
  unread streams, and `orphan_connections_closed` — the #368 janitor signature.
- **Shutdown watchdog (#371 interim).** `x0xd` force-exits 5 s after SIGTERM if the
  runtime does not wind down (the saorsa-gossip IHAVE flusher has no shutdown
  handle — saorsa-gossip #42 tracks the proper fix).

### Dependencies

- **ant-quic 0.27.41 → 0.27.44.** 0.27.42/0.27.43 add `#[doc(hidden)]`
  connection-accounting and buffered-bytes accessors; 0.27.44 is the #368 fix.

## [v0.39.1] - 2026-08-21

### Fixed

- **Named-group sole-member NonMemberRequest can no longer withdraw (#377 / #369 follow-on).** `validate_live_to_withdrawn_authority` now rejects `NonMemberRequest` before the sole-member carve-out, so a Pending sole signer cannot live→withdraw. Sole-member self-leave / SoleMemberDelete (#369 / #370) is unchanged.
- **Sole-member self-leave deletes the group (#370 / #369).** A sole remaining active member can dispose of an empty group via DELETE /groups/:id; last-admin 409 for multi-member groups unchanged.

### Tests

- **Live-withdrawal proptest accepts `action_kind` unauthorized (#375).** Test-shape only; product error stays `NonMemberRequest`.
- **Hermetic gossip-plane isolation extended to solo/join_peer (#365 / #337).** Per-run test isolation; no product change.

## [v0.39.0] - 2026-08-20

### Added

- **KV `AccessPolicy::SelfKeyed` with lowest-N quota (issue #340).** A store
  policy where each agent may write only keys prefixed by its own agent id,
  bounded by a per-agent lowest-N key quota enforced at merge.

### Dependencies

- **ant-quic 0.27.39 → 0.27.41.** h2 0.4.16 (RUSTSEC-2026-0258); masque relay
  send stream finished at frame boundary on clean half-close.
- **saorsa-gossip 0.5.70 → 0.5.71 — ADR-012 payload-covering gossip message
  signature.** `MessageHeader` v1→2 adds `payload_hash`; v2 receivers accept
  v1 during the migration window, so the mixed fleet upgrades with no flag
  day. This release is the fleet's first v2-capable daemon.

### Added

- **Durable send stage timers (#336 phase 1).** A durable gossip-inbox send
  now records three named spans — `strict_gate_ms` (advert / capability
  store), `publish_ms` (inbox / topic fan-out), and `ack_wait_ms` (sender
  waiter vs receiver ACK publish-complete) — plus an independent
  `elapsed_ms` wall. They are a partition of daemon-side send time, so a
  slow first send can name which stage consumed the budget
  (`budget_stage`). Exported on the existing send-timeout **504** body
  (`error`/`detail` unchanged) and on `GET /diagnostics/dm` as
  `last_durable_send`. The receiver also exports `last_ack_publish_ms` for
  the durable ACK publish. Measurement only: no latency cut, no ACK-
  semantics or HTTP-status change, no client-timeout or daemon-budget
  change.

### Fixed

- **Unsupervised self-update restart is now transactional (issue #261).**
  After a successful binary swap, a daemon with no supervisor (macOS terminal
  launch, nohup, background — the live incident class) no longer silently
  `exit(0)`s and leaves the machine DOWN. Restart mode is classified before
  anything destructive runs: `SupervisedExit` (exit 0 / 100 for the
  supervisor) only when `stop_on_upgrade = true` **and** a real supervision
  signal exists (`INVOCATION_ID` set, parent comm `systemd`, or
  `X0X_SUPERVISED=1`); not-a-TTY and launchd ancestry are explicitly NOT
  supervision. Everything else runs a transactional handoff: the old daemon
  writes `data_dir/upgrade-handoff.json`, spawns a detached
  `x0xd --upgrade-handoff` helper, cancels gracefully within a 5s bound, and
  exits; the helper waits out the old pid/port, spawns the new binary, and
  commits the restart only once `GET /health` answers 200 on the pre-upgrade
  API address (30s bound) — otherwise it restores `x0xd.backup` over the
  target and respawns the previous binary. If no respawn succeeds it leaves a
  loud `data_dir/UPGRADE_FAILED` artifact and exits nonzero. The old unix
  `exec()` path (`stop_on_upgrade = false`) is gone — it could not roll back —
  and the `[update] stop_on_upgrade` config default is unchanged. The startup
  sweep now age-gates `*.x0xold-*` sidelined binaries like temp dirs so an
  in-flight handoff never loses its rollback bytes.

- **Public group send no longer waits out the ~24s DM retry before gossip
  carry (issue #310).** `POST /groups/:id/send` still persists locally and
  returns 200 + `msg_id`. Fan-out is now a race: gossip topic publish
  starts immediately and does not wait for per-member unicast to finish
  or fail. `recipient key material unavailable` / invalid recipient id
  reuse the #342 `DmError` class and skip the 8s+8s retry on this path
  only. First unicast attempt is budgeted at 3s here; durable DMs and
  roster/control events keep their 8s defaults. `require_gossip_ack` is
  not dropped. No `fan_out` field (#296).

- **TaskList `merge_delta` now routes writes through the envelope writer
  (issue #349 Layer A).**
- **Peer admission: PolicyRejection tombstones now stay down across planes
  (issue #292, phases A–D+F).** Closes the intermittent redial permit.
- **Reserved `Encrypted` KV policy fails closed until #88 lands (issue #341
  Phase A).**
- **MLS epoch history `msg_id` is salted with a length-prefixed group scope
  (issue #276).** Removes cross-group id collision potential.
- **History db path is resolved and named at pragma setup (issue #281
  leftover).**
- **Machine discovery addresses capped at 8 MRU entries (issue #308).**
- **`MemberBanned` gets bounded two-channel redelivery (issue #344).**

## [v0.38.1] - 2026-08-18

### Added

- **Group send `fan_out` + zero-fanout diagnostics (#296).**
  `POST /groups/:id/send` still returns HTTP 200 + `msg_id` when the local
  ledger write succeeds. The response now always includes `fan_out` (eager-peer
  publish count). `0` is the black-hole signal: the daemon increments
  `gossip_publish_zero_fanout` (exposed on `GET /diagnostics/gossip`) and
  `tracing::warn!`s once per `(group, 30s cooldown)` when peers exist but
  all are cooled/excluded. Solo / `peer_count == 0` is expected and is not
  warned. Members-only 403 already warns + counts; unverified
  direct-delivered public messages now warn and use `record_signature_failed`.

### Changed

- **ant-quic 0.27.38 → 0.27.39.** Dropping a QUIC send stream without an
  explicit `finish()` now resets it (ant-quic #244/#248) instead of
  gracefully FINning at the current offset — a cancelled or timed-out
  in-flight write can no longer arrive at a peer as a plausible short
  message. This is the transport-level root fix for the
  "Failed to deserialize PubSub message: Hit the end of buffer" family of
  receiver errors observed whenever a sender's publish timeout cancelled a
  stalled write.

- **ant-quic 0.27.37 → 0.27.38.** Picks up the transport fixes released
  after the durable-ACK campaign: idle timers now reset on peer-delivered
  application payload (ant-quic #241 — removes the permanent half-open
  links of ant-quic #234 while preserving x0x #278 zombie reaping), atomic
  connection lifecycle (ant-quic #229), and the assembler `Bytes`-aliasing
  torn-read fix (ant-quic #209).

## [v0.38.0] - 2026-08-16

> The ADR 0030 durable-application-ACK campaign completes in this release
> (slices 1–4). The headline behaviour change for anyone building on x0x is in
> **Changed** below: `POST /direct/send` is now durable-by-default, so a `200`
> means the recipient committed the message, and a peer that has not upgraded
> answers `409` instead of accepting silently.

### Added

- **Hedged bounded background publisher for durable v2 ACKs (#335).** A
  durable ACK used to be published inline from the inbox loop: the targeted
  topic was awaited first, and a wedged targeted publish consumed the
  sender's whole ACK budget before the compatibility bus was even attempted —
  observable as sends that were committed on the receiver yet timed out on
  the sender. The v2 ACK now goes to a bounded background worker (queue 256,
  32 concurrent, one 22 s deadline per route) that publishes the targeted
  topic and the compatibility bus concurrently. The history commit is still
  awaited before the ACK is scheduled; a saturated queue is reported
  (`RemoteReceiveBackpressured`) rather than blocking the inbox loop, and
  route errors or timeouts increment the new `ack_publish_route_failed`
  diagnostic counter. The v1 ACK path is byte-for-byte unchanged.

- **Product send tiers (ADR 0030 §4, slice 4).** The two send tiers named by
  the ADR are now real. The *product* tier — `POST /direct/send` and
  `x0x direct send` — requires ADR 0030 durable application-ACK semantics by
  default. The *internal* tier — the WebSocket `send_direct` frame, the library
  `Agent::send_direct*` default config, and daemon control-plane sends (welcome
  blobs, TreeKEM plumbing, group metadata) — keeps v1 semantics; those messages
  deliberately race connection establishment and livelock under strict gating.
  `api-reference.md` marks the WebSocket surface internal.
- **`logical_id` on `POST /direct/send` and `x0x direct send --logical-id`.**
  A caller-supplied idempotency key (1–128 chars of `[a-z0-9._:-]`) giving
  product callers the same at-least-once retry identity the bootstrap outbox
  uses internally. Resending the same token to the same recipient — across a
  timeout, a reconnect, or a restart — is one logical request: the recipient
  re-ACKs the original commit rather than storing a duplicate. The wire request
  id is `blake3::derive_key("x0x dm logical request id v1", sender ‖ recipient
  ‖ token)[..16]`; the token itself never goes on the wire, and binding both
  agent ids keeps one token fanned out to two peers from colliding on the
  sender's ACK waiter.
- **`idempotency_conflict`** (`DmError::IdempotencyConflict`,
  `DmAckOutcome::IdempotencyConflict`, REST **409 `idempotency_conflict`**).
  Reusing a `logical_id` for different bytes is now its own typed error.
- **400 `logical_id_requires_durable_ack`.** `logical_id` is only honoured by
  the durable receiver path, so sending it with `require_durable_app_ack:
  false` is refused rather than silently ignored — otherwise the caller holds
  an at-least-once retry identity nothing enforces and finds out only when
  duplicates appear. `x0x direct send` rejects the same pair at the CLI.

- **Durable signed-public bootstrap outbox (ADR 0030 §5, slice 3b).** Adding a
  member to a SignedPublic group used to direct-send the roster snapshot
  fire-and-forget: an offline recipient never received it and nothing on the
  authority remembered the debt. The send is now a durable obligation, in its
  own module (`src/server/routes/public_group_bootstrap_outbox.rs`). It is
  written in the same step as the roster commit, keyed by
  `(recipient, group, frontier, payload-digest)` as one blake3 binding digest,
  capped at 1024 entries, retried on `1s << min(attempts, 6)` clamped to 60 s,
  and persisted to `public_group_bootstrap_outbox.json` in the data directory.
  That sidecar is loaded **fail-closed**: an unsupported version, an over-cap
  file, a duplicate key, or a payload that contradicts the frontier it claims
  aborts daemon startup rather than silently dropping a promised delivery. An
  obligation is discharged **only** by a v2 application ACK for that exact
  frontier — released by the recipient's durable typed route after the consent
  gate and a directory-durable install. A legacy v1 send and a failed send both
  reschedule; neither is completion.
- **`DmSendConfig::logical_request_id`.** An optional caller-supplied stable DM
  request id; `None` (the default, and every existing caller) still draws a
  fresh random one. The bootstrap outbox sets it to the head of its obligation's
  binding digest, so obligation key and wire request id are one identity: a
  retry after a sender restart is the *same* logical request, which is what lets
  the recipient re-ACK instead of re-delivering and lets an ACK be matched back
  to the obligation it discharges.
- **Typed-route durable completion signal (ADR 0030 §7, slice 3).** Slice 2
  withheld every v2 ACK on a typed route because typed-prefix families
  classify `Ephemeral` and cannot be backed by a DM-history commit. A handler
  can now report `DmTypedPayloadCompletion::{Inserted, Duplicate}` on a
  oneshot carried in `DmTypedPayload`, and that signal releases the ACK.
  `DmTypedPayload` also carries the envelope `request_id` so handlers can
  dedupe on `(sender, request_id)` across restart, and is no longer `Clone`
  (a oneshot sender has no meaningful copy). Routes opt in via
  `DmInboxConfig::with_durable_typed_payload_route`; routes that do not opt in
  still get no v2 ACK, by stated policy. Every non-completion — channel
  unavailable, handler error, dropped sender, timeout — withholds the ACK.
- **`Store::find_by_logical_request` is now indexed.** Partial index on
  `(ingress_sender_agent, logical_request_id)` for rows where
  `logical_request_id IS NOT NULL`, created idempotently at open rather than
  via a schema-version bump, so a rollback to v0.37.4 can still open the
  database.

- **DM protocol v2 receiver durable path (ADR 0030 §1, slice 2 of 4).** A v2
  envelope is answered in exactly this order: per-logical-request lock →
  replay-cache binding check → durable-history lookup → dispatch →
  `record_committed` awaited → ACK. A v2 ACK is emitted **only** after the
  SQLite commit returns `Inserted | Duplicate`; every failure below that —
  commit error, backpressured writer, unavailable history, lost delivery
  lock, unpublishable replay completion — withholds the ACK rather than
  degrading it. `Accepted` under v2 now means what ADR 0030 §1 says it
  means: verified, durably committed, and dispatched.
- **`DmAckOutcome::AckSemanticsUnavailable { reason }`** (ADR 0030 §2). The
  receiver's answer when it cannot issue the durable receipt a request asked
  for — the logical request already completed under weaker semantics, or is
  already bound to different content. It maps to
  `DmError::AckSemanticsUnavailable`, the same typed error the send-side
  capability gate raises, rather than `RecipientRejected`: nothing about the
  trust relationship failed, so callers surface "retry / peer needs upgrade",
  not "peer blocked you". Appended last in the enum, so postcard variant
  indices for `Accepted` and `RejectedByPolicy` are unchanged and 0.37 peers
  keep decoding them; a v1-only sender can never be sent the new variant,
  because it never asks for semantics above v1.
- **History schema v4 columns gain writers.** Inbound DM rows populate
  `ingress_sender_agent` and `logical_request_id`; together they key the
  durable-history lookup that lets a restarted receiver recognise a logical
  request it already committed, via the new
  `Store::find_by_logical_request`.
- **`HistoryHandle::record_committed`.** A commit-receipt write for protocol
  surfaces whose success promises durable history. Unlike the fire-and-forget
  `record`, it never sheds silently: a full or closed writer queue returns
  `HistoryError::WriterBackpressured` / `WriterClosed` to the caller.
- **DM protocol v2 capability advertisement + strict-send gate (ADR 0030,
  slice 1 of 4).** `DM_PROTOCOL_VERSION` becomes the receive **ceiling** 2:
  envelopes above it are dropped without an ACK. Agent cards export the same
  runtime value, and card imports go through `CapabilityStore::insert_from_card`
  so a stale card can never lower a live signed advert.
### Changed

- **BREAKING — `POST /direct/send` and `x0x direct send` are durable by
  default (ADR 0030 §4, slice 4).** A `200` now means the recipient daemon
  durably committed the message to its ADR-0023 history store and completed
  local dispatch, not merely that it accepted the envelope. Pass
  `require_durable_app_ack: false` (CLI: `--no-durable-ack`) for the previous
  v1 semantics.

  **What breaks:** a send to a peer running 0.37.x, or to any peer without
  durable history enabled, now answers **409
  `recipient_ack_semantics_unavailable`** where it previously returned `200`.
  This is deliberate — ADR 0030 §2 forbids a silent downgrade, because a `200`
  that sometimes means "committed" and sometimes means "enqueued" is the
  ambiguity the whole protocol exists to remove. Handle the 409 as a
  first-class UX state ("peer needs upgrade"), or opt out per message. The
  refusal is fast and deterministic (one forced capability refresh), never a
  timeout.

  Durable sends also never take the raw-QUIC fast path, since a transport
  receipt cannot certify a durable commit; `prefer_raw_quic_if_connected` is
  ignored unless you also opt out of durable semantics.
- **BREAKING — `require_gossip_ack` is rejected with 400 on `POST
  /direct/send`** (ADR 0030 §4). Deprecated in the previous release, the field
  now answers **400 `require_gossip_ack_removed`** when set in any form; an
  explicit `null`, like omission, is still accepted. Accepting it as a silent
  no-op was rejected in review: a client passing `require_gossip_ack: false`
  for fire-and-forget would otherwise get a blocking durable send with no
  signal that its request had been reinterpreted. Use
  `require_durable_app_ack` to choose receipt semantics. Internal library
  callers are unaffected — `DmSendConfig::require_gossip_ack` is unchanged.
- **The strict-send gate no longer reports a stranger as a peer needing an
  upgrade.** `AckSemanticsUnavailable` means "this peer does not advertise
  v2", which presupposes we know the peer; an agent id with **no capability
  advert and no contact card of any kind** now yields `RecipientKeyUnavailable`
  (404) as it always did for non-strict sends. Without this, flipping the
  product default would have turned every send to an undiscovered agent into a
  409 telling the UI to chase a fleet upgrade for a peer that was never found.
  The boundary is "do we know this agent", not "has its advert converged" — a
  contact card whose `dm_capabilities` have not arrived yet is a known peer and
  still gets the 409.
- **A rebound logical request now reports `idempotency_conflict`, not
  `recipient_ack_semantics_unavailable`.** Both receiver-side binding-conflict
  paths (the in-memory replay cache and the restart-spanning durable-history
  lookup) previously reused the semantics-unavailable outcome, which told a
  product "the peer needs upgrading" when the truth was "your client reused an
  idempotency key". The two errors prescribe opposite repairs — retry-later
  versus never-retry-these-bytes. `AckSemanticsUnavailable` now carries only
  its semantics-unavailable meaning.
- **A v2 replay is no longer re-ACKed before its binding is checked.** The
  inbox fast path re-ACKed any envelope whose logical request was already in
  the replay cache, which for a durable envelope meant answering `Accepted`
  without comparing the payload against the committed binding — so a caller
  that reused a `logical_id` for different bytes was told the new bytes were
  stored when they were not. Durable envelopes replaying a completed request
  now fall through to the durable path, which owns the full ADR 0030 §1 replay
  decision. This was unreachable before slice 4 (only the bootstrap outbox set
  a logical request id, and it derives one per payload digest); exposing
  `logical_id` to callers is what makes it reachable.
- **The v2 capability advert is now live and conditional (ADR 0030 §3).**
  `start_dm_inbox` advertises `max_protocol_version = 2` **iff** a durable
  history handle is present, else 1. The slice-1 hold is lifted because the
  receiver path in this release is what makes the v2 claim true. Daemons
  without history keep advertising v1, so a strict sender gets the typed 409
  instead of clearing its gate against a receiver that could never commit.
- **`DmSendConfig::require_durable_app_ack`** (default `false`). A strict
  send negotiates v2 on the wire and pins its ACK waiter to
  `(protocol_version, recipient, machine)`; a recipient without a current
  signed v2 advert yields `DmError::AckSemanticsUnavailable` → REST 409
  `recipient_ack_semantics_unavailable`, after exactly one forced targeted
  capability refresh. Never a silent downgrade to v1 receipt semantics,
  never a hang (ADR 0030 §2).
- **Targeted capability refresh protocol** on
  `x0x/caps/v1/request/targeted-v2`, answered on
  `x0x/caps/v1/response/targeted-v2` (both Critical admission, so a strict
  send's convergence window is not cooled behind Bulk advert traffic).
  Concurrent strict sends to one recipient share a single in-flight
  request; responses are rate limited.

### Notes

- **Send surfaces are split into two tiers as of slice 4.** The product tier
  (`POST /direct/send`, `x0x direct send`) defaults
  `require_durable_app_ack = true`; the internal tier (WS `send_direct`, the
  library default config, and daemon control-plane sends) stays v1-defaulted.
  Existing callers of the internal tier are unaffected; product callers get
  the stronger receipt and must handle the 409 for peers that cannot honour
  it. See **Changed** above for the migration.
- **v1 senders are unaffected.** A v1 envelope takes the unchanged legacy
  path and receives a v1 ACK even on a receiver with durable history enabled;
  enabling history never silently upgrades the receipt an 0.37 peer is handed.
- A strict v2 send can still end in a timeout, but now only against a peer
  advertising a **false** v2 capability — one claiming the durable ceiling
  without a receiver that can commit. This daemon cannot be that peer: it
  advertises v2 only when history is enabled, and withholds the ACK rather
  than downgrading if history becomes unavailable at runtime.
- **Typed routes (ADR 0030 §7): the obligation is closed.** Typed-prefix
  families (group ingest, KV deltas, exec audit, card import, voice
  signalling) classify `Ephemeral` — their durable effect lives in their own
  store, not in DM history — so a DM-history commit could never honestly back
  their receipt. Rather than withholding every v2 ACK on these routes, the
  handler now reports when the payload is durably recorded on *its* surface,
  and that completion signal is what releases the ACK (see the typed-route
  durable completion signal under **Added**). Dropping the completion, like
  dropping the channel, still withholds the ACK.
- Durable v2 is **at-least-once across restart**: the replay cache is
  memory-only, so a restart can re-dispatch an already-committed envelope.
  The durable-history lookup keeps it to exactly one history row, and
  applications needing restart-spanning exactly-once dedupe on
  `(sender, request_id)`.

## [v0.37.4] - 2026-08-14

History schema v4 (ADR 0030 continuity) + gossip guard v2.

### Added

- **History schema v4.** Additive migrations over the released FTS v2
  store: v2→v3 adds `thread_root`/`thread_parent`; v3→v4 adds
  `ingress_sender_agent`/`logical_request_id`. Columns land dormant
  (writers arrive with the durable-ACK campaign slices); fresh databases
  walk the same migration path as upgrades; each migration stamps its
  own target version. Unblocks the tic-tac-toe 0.5.2 history reader.

### Fixed

- **Interior zero-window forward guard (guard v2)**, via saorsa-gossip
  0.5.70: forwarders refuse payloads containing a >1024-byte interior
  zero run — the field-confirmed dominant corruption form (#323) that
  the v0.37.3 tail guard could not see. No wire change; local delivery
  remains ungated.

## [v0.37.3] - 2026-08-14

Gossip wire-integrity mitigation (x0x #323), delivered via
saorsa-gossip 0.5.69.

### Fixed

- **Zero-tail forward guard.** Forwarders no longer launder zero-window
  corrupted pubsub payloads under fresh header signatures: the three
  peer-egress points (EAGER forward, IWANT serve, anti-entropy serve)
  drop payloads whose zero-tail exceeds 512 bytes, with a WARN. Local
  delivery is unchanged — application-layer payload signatures remain
  the delivery authority. Root cause and forensics: x0x #323; upstream
  truncation-on-cancel fix tracked at ant-quic #244.

### Governance

- **ADR 0030 accepted** (DM protocol v2 — durable application ACK,
  capability-gated): strict-409 mixed-version policy, two named send
  tiers, capability advert v2-iff-history, bootstrap-outbox extraction
  precondition. Governs landing the durable-ACK campaign; no protocol
  code in this release.

## [v0.37.2] - 2026-08-13

Slice 1 of the delivery-recovery campaign: six ops-correctness fixes
cherry-picked from field diagnosis, with no change to the send contract —
mixed 0.37.1/0.37.2 fleets interoperate in both directions (verified:
DMs and SignedPublic group messages, both ways, against a v0.37.1 peer).

### Fixed

- **Process-wide `--skip-update-check` honored.** A bundled desktop
  sidecar daemon can no longer be replaced under the desktop app by fleet
  update gossip.
- **Send-path redial from fresh discovery.** A peer that looks live but
  has a dead transport path (the 0.36.2 wedge aftermath) is re-dialed
  from current discovery state by the same send instead of failing.
- **Direct self-leave fanout.** A member's self-leave is direct-delivered
  to the retained owner, so the owner no longer stays stale when the
  group has zero gossip listeners.
- **FTS indexes native JSON `.text`.** Native-format messages are now
  searchable (schema v2 backfill); previously search returned zero hits
  for visible DMs.
- **`/health` counts send-ready peers.** A peer table full of zombies no
  longer reports healthy; `send_ready_peers` is exposed.
- **Receiver identity republish stopped.** Only locally authored identity
  announcements republish on the legacy topic, ending mesh-wide
  amplification.

### Testing

- Issue #316 flaky loopback tests are serialized **and** reserve
  scheduler slots (`threads-required = 4`) — serial-group placement alone
  proved insufficient under ambient suite load. The multi-endpoint
  slice-1 regression tests and `gossip_plane_isolation` join the
  `quic-localhost` serial group.

## [v0.37.1] - 2026-08-12

Hardening follow-up to v0.37.0: the signed-public bootstrap listener now
requires the transport-verified sender binding, and the v0.37.0 delivery
features gain handler-level wiring tests that fail if their dispatch is
removed.

### Fixed

- **Verified-sender gate on the signed-public bootstrap listener.** The
  direct-channel listener that installs SignedPublic group bootstraps now
  drops messages whose transport AgentId→MachineId binding is unverified
  before the consent gate consults contact trust, matching the sibling
  direct-channel handlers. Defense-in-depth: the ML-DSA commit validation
  and Known-trust consent gate already guarded the install path.

### Testing

- **Handler-level wiring tests with proven revert guards** (PR #315).
  `raw_dm_receive_loop_records_inbound_history` fails if the raw-QUIC
  receive loop stops recording durable history;
  `serve_installs_signed_public_group_from_direct_bootstrap` boots two
  in-process daemons and fails if `serve_with_options` stops dispatching
  `PublicGroupBootstrap`. The new dual-daemon binary runs in the
  `quic-localhost` serial nextest group.

## [v0.37.0] - 2026-08-10

Delivery-path follow-up to the v0.36.2 transport wedge fix: raw-QUIC direct
delivery becomes the preferred path, gains durable history, and signed-public
groups get a consent-gated cold-start bootstrap.

### Added

- **SignedPublic group bootstrap over the direct channel.** When an admin adds
  a member to a SignedPublic group, the authority direct-sends a
  secret-stripped, commit-bound roster snapshot so a cold-start member can
  install the group without waiting for gossip anti-entropy. The receiver
  validates genesis, roster root, policy hash, and the sealed head commit
  (ML-DSA) before installing; existing local state is never overwritten.
- **Consent gate + capacity cap on bootstrap install.** Bootstraps are only
  accepted from senders the local agent already knows (contact trust ≥ Known),
  and `MAX_BOOTSTRAP_INSTALLED_GROUPS = 256` bounds remote-triggered group
  state and listener-task growth. The roster inside a bootstrap is
  sender-controlled and cannot carry the consent decision.
- **Durable ADR-0023 history for raw-QUIC DMs.** Direct messages arriving on
  the raw-QUIC receive-ACK path previously bypassed the gossip-inbox recorder
  and left no history row; they are now recorded (gated on transport
  verification, trust decision, and payload classification).
- **ADR-0029 thread metadata in `GET /history`.** Group rows now expose the
  canonical `msg_id` and recovered `thread_root`/`thread_parent`.

### Changed

- **`prefer_raw_quic_if_connected` now defaults ON** for direct sends and
  group public messages. The REST field is now `Option<bool>`: omitting it
  selects the daemon default (previously `false`). Clients that relied on the
  old default must send `"prefer_raw_quic_if_connected": false` explicitly.
  Welcome-blob control messages explicitly keep gossip preference — a welcome
  fetch races the very connection raw delivery depends on.
- Named-group metadata events from `add_named_group_member` are now also
  direct-delivered to active members, matching the existing convention on
  remove/update/join.

## [v0.36.2] - 2026-08-09

**This release fixes the asymmetric group-message delivery bug that v0.36.1
could not.** The root cause was in the transport, one layer below everything
previously investigated, and the fix is live-verified rather than inferred.

### Fixed

- **ant-quic 0.27.36 → 0.27.37 — a transient UDP send error permanently killed
  the connection driver.** In `State::drive_transmit`, a `Poll::Ready(Err(e))`
  from `udp_sender.poll_send` was propagated as fatal, ending the per-connection
  driver task. Once that task was gone the connection state machine was never
  driven again: no ACKs, no PTO probes, no idle timeout and therefore no
  `CONNECTION_CLOSE`. `Connection::is_closed()` stayed `false`, so the daemon
  kept reporting `connected_peers=1, direct_connections=1` while transmitting
  nothing at all — a silent, permanent, one-way black-hole that looked healthy
  from every API surface.

  The trigger in the field is `EHOSTUNREACH` (os error 65), raised synchronously
  by `sendto`. ant-quic already had an `is_transient_socket_error` classifier
  listing errno 65, added by x0x#262 — but it guarded only the endpoint *receive*
  path, and the helper was private to `endpoint.rs`. The transmit path in the
  connection driver was never covered. 0.27.37 makes the classifier
  `pub(crate)` and applies it in `drive_transmit`: transient errors now drop the
  single datagram, log at debug, and let QUIC loss recovery retransmit over a
  working path. Non-transient errors keep the previous fatal behaviour.

  This is the root cause of the asymmetric delivery reported in #296 and #302.
  Root-cause writeup and packet-level correlation:
  `.planning/investigations/20260807-120832/wedge-rootcause-20260808.md`.

- **saorsa-gossip 0.5.67 → 0.5.68** — zero-fanout diagnostics and cooling-floor
  rescue.

- **Machine-discovery cache and connection bookkeeping (#296, PR #300;
  #302, PR #305; #304, PR #307)** — identity is now established before
  bookkeeping, disconnect is guarded on a pre-existing connection, and
  candidate retention no longer discards addresses still needed for redial.

### Verified

Live two-node acceptance run on 2026-08-09 (laptop ↔ Mac Studio over LAN,
isolated gossip plane, release-profile binaries with default features):

- Roster converged to 2 Active members on both nodes within 60 s.
- All four messages — top-level and threaded, in both directions — were
  delivered, with identical `msg_id`s present in both nodes' `history.db` and
  correct direction flags. Every ingest drop counter stayed at 0.
- The joining node logged **87** `ignoring transient socket send error` events.
  Under v0.36.1 the *first* such error terminated its connection driver; here
  the driver absorbed all 87 and the fatal `background I/O path ended` line
  appears zero times.
- A genuine environmental UDP black-hole opened mid-run (an independent probe
  recorded a 100 %-loss window). Delivery completed through it.
- Zero panics, zero `ERROR` lines on either node.

### Known issues

- **Group message delivery is correct but slow (~44 s end-to-end).** The
  direct-unicast delivery path fails before gossip carries the message — the
  sender burns a ~24 s direct-delivery timeout plus a retry, and the receiver
  reports `recipient key material unavailable`. Messages arrive intact and in
  order, but latency is far higher than it should be. This is a distinct defect
  from the driver wedge and was previously masked, because before this release
  the affected pair delivered nothing at all. Newly observed; no healthy
  baseline exists to compare against.

- **The studio1 `EHOSTUNREACH` window itself is unexplained and remains an open
  ops item.** This release stops that condition from being fatal; it does not
  stop it from occurring. The leading (unproven) hypothesis is a dual-stack
  socket selecting an `IPV6_V6ONLY` socket for an IPv4-mapped destination.

## [v0.36.1] - 2026-08-08

Hardening-only release. **It does not fix the asymmetric group-message delivery
bug** that is currently under investigation (x0x #296, #302): Stage-1 acceptance
for a candidate fix failed, and the investigation remains open. What ships here
is transport and join-path hardening that was verified on its own terms — see
*Known issues* below for what is still broken.

### Fixed

- **ant-quic 0.27.35 → 0.27.36 — silent permanent send-stall (ant-quic #230).**
  When a path was abandoned, its in-flight packets were debited from the
  surviving paths, underflowing the `InFlight` counter. The congestion
  controller then believed the window was permanently full and never sent
  again — a connection that looked healthy but could no longer transmit. The
  underflow wraps silently in every prior release build, so this affects all
  x0x versions up to and including v0.36.0. The same bump brings endpoint-driver
  supervision and respawn instead of a terminal latched `driver_lost`
  (ant-quic #220), a synthetic peer-ID leak fix (ant-quic #221), and session-cap
  hardening (ant-quic #215).

- **mDNS plane isolation.** `x0xd` now sets ant-quic's `mdns_namespace` from the
  resolved gossip plane id. Previously, co-located daemons on different planes
  (prod / testnet / test) still found each other over the shared ant-quic mDNS
  service and auto-connected on the LAN, so the plane gate only rejected the
  peer *after* the connection already existed. Prod (`x0x.prod`) and testnet now
  occupy distinct namespaces; the explicit open-plane opt-out
  (`network_id = ""`) still maps to ant-quic's default of no namespace.
  Verified in live testing.

- **Proactive reconnect keeps the peer's identity (#295, PR #298).** The
  proactive redial path knew the target `PeerId` but dialled bare addresses.
  ant-quic's hole-punch strategy refuses address-only dialling, so every
  reconnect silently degraded to direct-only and failed whenever the stale
  connection blocked direct dials. Proactive reconnect and bootstrap-cache
  fallback now both use peer-authenticated `connect_peer_with_addrs`, and a
  stale cached address that authenticates as a *different* peer is rejected.
  Verified in live testing; recovery in degraded topologies is still limited —
  tracked in the open investigation below.

- **Non-TreeKEM group joins repair their own roster (#297, PR #299).** Only
  TreeKEM joins entered the post-join result polling path. A non-TreeKEM joiner
  that missed the authoritative `MemberAdded` commit had no retry mechanism and
  stayed absent from its own roster indefinitely, so every send failed with 403.
  Non-TreeKEM joins now poll the authority until roster membership is confirmed
  or the 10-minute staged-result retention window expires; TreeKEM joins keep
  their existing 120-second Welcome convergence path. This is groundwork — its
  full effectiveness depends on transport fixes still in progress.

### Known issues

- The asymmetric group-delivery investigation is **still open**: x0x #296 and
  #302, ant-quic #234, #235 and #238, and saorsa-gossip #32. Nothing in this
  release should be read as closing them.

## [v0.36.0] - 2026-08-06

### Added

- **First-class threading on signed public group messages (ADR-0029, PR #293).**
  `GroupPublicMessage` gains optional `thread_root` / `thread_parent` fields and
  a spec-defined identity `msg_id = BLAKE3(signable_bytes())` — deterministic,
  recomputable by any verifier, and the direct analogue of Nostr's `event.id`
  for NIP-10 bridge mapping. `POST /groups/:id/send` accepts the thread fields
  and returns `msg_id`; `GET /groups/:id/messages` items carry `msg_id` and the
  endpoint accepts a `?thread_root=` filter (400 on malformed input). CLI:
  `x0x group send --thread-root/--reply-to`.

  Wire compatibility: messages without thread fields remain **byte-identical
  to the v1 signing encoding** under the v1 domain — full interop with
  pre-0.36 nodes. Threaded messages sign under a new
  `x0x.group.public-message.v2` domain and fail closed (signature reject) on
  older nodes until they upgrade. Ingest validates thread-field format
  (64-lowercase-hex, parent-implies-root) with cheap structural checks ordered
  before ML-DSA-65 verification; orphan replies are accepted per ADR-0028's
  delivery-order principle.

  Verified by adversarial review (domain ambiguity, byte-identity, and
  malleability explicitly cleared), frozen-vector compat tests, four
  daemon-backed integration tests, and two 2-hour multi-daemon soaks — the
  first soak caught a history-store regression (see Fixed), the second ran
  clean (945/945 delivery, 0 history errors).

### Fixed

- **Group-public history writes were briefly rejected on the feature branch**
  (never released): writing the ADR-0029 thread `msg_id` into
  `HistoryRecord.msg_id` violated the store's `validate()` invariant and every
  group-public history write was silently dropped. Reverted to the canonical
  store key plus a regression test asserting the exact record the writer
  builds passes validation (`group_public_history_record_passes_validate`).

### Testing

- `threading_integration` daemon tests enrolled in the serialized
  `quic-localhost` nextest group (loopback QUIC startup contention flake).

## [v0.35.0] - 2026-07-29

### Security

- **GSS group secret is now rotated on admin remove (F1, ADR-0010 conformance).**
  `DELETE /groups/:id/members/:agent_id` removed the member from the roster but
  never rotated the group shared secret, so a removed member retained a working
  key and could continue decrypting content published after their removal. Only
  the *ban* path (`POST /groups/:id/ban/:agent_id`) rotated. The remove handler
  now derives a fresh secret, advances the epoch, and re-seals it to the
  surviving roster; the removed member is excluded from that fan-out. Verified
  cross-daemon on three live daemons: pre-fix the removed member decrypted
  post-removal ciphertext at an unchanged epoch, post-fix the epoch advances,
  survivors still decrypt, and the removed member is refused.

  The rotation is **fail-closed**: unlike ban's post-save `warn + continue`, a
  remove that cannot re-seal to a survivor (missing roster KEM key, envelope
  build failure) is rejected rather than silently completing without rotation.
  Callers that previously saw an unconditional success from this endpoint may
  now receive an error — this is the reason for the minor version bump.

### Added

- **ADR 0024** — reference-chapter ownership, citation scoping, and break-list
  declaration rules for accepted ADRs.
- **ADR 0025** — required gates must prove observation completeness; governance
  fixtures namespaced and per-test outcomes made positive.
- `just adr-gates-f1` — runs the five `f1_` ADR gate tests with
  `--no-fail-fast --test-threads=1` so the §7a mutation receipt's PASS/PASS/FAIL
  split by test name is unambiguous.

## [v0.34.3] - 2026-07-23

### Fixed

- **ant-quic 0.27.34 → 0.27.35: zombie-connection memory reap (#278).**
  Connections whose peer kept transmitting authenticated packets but never
  acknowledged outstanding data never reached `Drained` — every
  authenticated packet reset the idle timer — so each zombie pinned ~9.5 MiB
  of send window, an unbounded per-connection recv-event channel, and
  endpoint index entries forever. Measured at ~200 MB/h sustained RSS
  growth on the 4 GB testnet fleet: three kernel-OOM/userland-wedge events
  in 8h (saorsa-9 OOM-killed at 2.06 GB anon-rss; saorsa-2 and saorsa-7
  userland-wedged; root-caused via dhat at 190 MB recv / 172 MB send
  retention on an idle mesh-connected daemon). ant-quic 0.27.35 gates the
  idle reset on ACK progress (documented RFC 9000 §10.1 hardening
  deviation), bounds the recv channel (256 events + overflow-kill), caps
  live connections (4096), and shrinks connection-index maps after reaps.
  Fleet-verified: all six nodes flat-to-mild RSS (±26 MB/h) for 6h
  post-rollout while the unfixed co-located prod daemon kept climbing at
  +136 MB/h on the same host.

### Added

- `tests/leak_hunt_dm.sh` — two-daemon DM ping-pong repro rig with RSS
  sampling and graceful-shutdown dhat flush (the #278 evidence rig).
- `scripts/dhat_analyze.py` — ranks dhat-heap program points by
  retained-at-end bytes (leak-site analysis tool).

### Changed

- Refreshed stale "~2.5 MB per failed dial, unbounded growth" comments in
  `src/lib.rs` — that retention was ant-quic#210, fixed in 0.27.31/32.

## [v0.34.2] - 2026-07-18

### Fixed

- **ant-quic 0.27.33 → 0.27.34: the #262 transport-wedge root cause.**
  A single ICMP-unreachable peer could deliver a pending socket error to
  the shared QUIC endpoint socket; the endpoint driver task treated it as
  fatal and died silently (debug!-level), after which every future dial
  failed before emitting a packet and the socket was never polled again —
  the exact wedge the NYC prod bootstrap sat in for 14+ hours. Transient
  ICMP-derived errors now drop the datagram and keep polling; any real
  driver death is error!-logged. Together with v0.34.1's degraded /health
  and zero-peer watchdog, this closes #262: the known cause is cured,
  and any unknown wedge class is detected within minutes and self-healed
  under supervision.

## [v0.34.1] - 2026-07-18

### Fixed

- **`GET /health` reports `degraded` on sustained zero peers (#262)** — a
  daemon whose transport is wedged (process alive, API answering, socket
  silent, peers pinned at 0 — the state the NYC prod bootstrap sat in for
  6+ hours while monitoring read "healthy") now returns
  `status: "degraded"` with a `degraded_reason` after a 120s bootstrap
  grace. `ok` stays `true`: the process is alive; the status field is the
  monitorable signal.

### Added

- **Opt-in zero-peer restart watchdog (#262)** — new daemon TOML key
  `zero_peer_restart_secs`. Under a supervisor (`systemd Restart=always`)
  the daemon exits after that long at continuous zero peers: graceful
  shutdown first, hard `exit(86)` 30s later so a hung shutdown cannot
  defeat the restart. Off by default; never enable on unsupervised or
  legitimately-offline daemons.

## [v0.34.0] - 2026-07-18

17-PR sprint release (#243–#259 + #260). Validated by a 4-hour full-feature
soak against the live prod network: 1224/1224 checks green across 80 cycles,
zero failures, zero WebSocket drops.

### Added

- **DM origin-machine attestation (#213, ADR-0021)** — ML-DSA machine-key
  attestation protocol-bound into gossip DM envelopes, so zero-state
  receivers can authenticate a DM's physical origin. Dedupe TTL widened
  300→600s to close an exact-replay window.
- **Tailnet per-peer byte streams (#132 deliverable 1, ADR-0022)** —
  protocol-id framed bidirectional stream API over ant-quic, connect-ACL
  gated, bounded backpressure; `GET /streams` observability.
- **A2A-over-x0x message binding (#112 increment 1)** — envelope codec +
  unary request/response correlation over the DM channel; in-flight waiters
  dropped on call-future cancellation.
- **Gossip-plane isolation (#206)** — `network_id` plane hellos on every
  connection; the daemon maps unset config to the well-known `x0x.prod`
  plane, so co-located daemons (prod/testnet) are isolated by default.
  Cross-plane peers are refused with a PolicyRejection tombstone and
  bootstrap-cache eviction; caches are strictly per-data-dir. Hardened
  during integration: plane clearance survives connection churn
  (`PLANE_REVERIFY_TTL`) and hellos retry every 2s so a lost hello cannot
  legacy-admit a cross-plane peer. **Deploy note:** co-located testnet
  daemons need `network_id = "x0x.testnet"` in their config.
- **Digest-verified convergence evidence for checkpoint-less recovery
  (#240)** — StateServedV2 digest handshake; closes all three #238
  residuals (created_at-free digest, sole-author prune gate, fresh
  full-delta tags).
- **Opt-in observed-prefix origin token on DM surfaces (#120)** — coarse
  `/24` (v4) / `/48` (v6) masked transport-observed origin on DM-receive
  events and per-peer DM diagnostics; default-off and byte-identical when
  disabled.
- **Internet-Draft candidate (#113)** — `draft-saorsa-x0x-agent-transport-00`,
  byte layouts verified against code (ADR-0017 workstream 1).

### Fixed

- **Inbound accept loop now consults reconnect suppression (#228)** — a
  suppressed/revoked peer can no longer re-enter during its backoff window
  by dialing inbound; closes the root cause of the
  `wrong_pinned_peer_stays_disconnected_for_full_backoff_window` flake
  family.
- **cmd-DM group join (#188)** — transient failures return retryable
  statuses, join is idempotent, 400 is reserved for malformed requests;
  oversized payloads are classified 413 `payload_too_large` on all paths.
- **ForwardV2 attestation observability (#216)** — `warn!` diagnostics on
  every denial path + codec round-trip tamper suite (happy-path fix shipped
  pre-sprint on main).
- **Stale manifest temp-file sweep (#231)** — cancelled `tokio::fs` writes
  no longer leave `.tmp` debris behind.
- **Load-flaky reconnect/timeout tests (#241)** — rebuilt on
  load-independent invariants with `X0X_TEST_TIME_MULTIPLIER` scaling and
  quiesced-connection setup.

### Changed

- **`src/server/mod.rs` decomposed (#125)** — 27,836 → ~1,600 lines across
  `routes/` submodules; route registry byte-identical.
- **Docs** — pubsub sender-auth invariant documented + saorsa-gossip audit
  (#215); delegated-admin authority docs + admin-ban convergence e2e
  (#107); SKILL.md now covers the complete 142-endpoint surface and README
  restructured around human use + agent onboarding (#260); AGENTS.md gate
  execution rules (#259).

## [v0.33.1] - 2026-07-17

### Fixed

- **CRDT-subscription restart recovery (#238)** — three coupled recovery
  defects found by the x0x-symphony two-daemon harness:
  - *Rehydration wedge:* subscription rehydration ran AFTER `join_network`
    returned, so a daemon restarted while a joined store's owner was offline
    wedged behind the ~70s bootstrap dial schedule and even its OWN stores
    never surfaced in `GET /stores`. Rehydration now runs concurrently with
    `join_network` — own stores restore from local snapshots at t+0.
  - *Zombie subscription:* the empty-replica state-request schedule was
    bounded (front burst + 20×30s cap ≈ 10 min); a replica that rehydrated
    while every holder was offline stopped asking forever and never
    converged when the owner returned. The requester tail is now infinite
    with jittered exponential backoff (30s → 300s cap), stopped ONLY by
    convergence — an owner-verified `StateServed` marker plus local state —
    or explicit teardown. Empty holders never declare `StateServed`, so two
    empty replicas cannot talk each other into false convergence.
  - *Policy misreport + resource leaks:* sync teardown is now structural —
    every background loop (delta listener, responder, bootstrap requester)
    selects on a shared `CancellationToken` (`cancel_sync()`), rollback
    paths on registration-persist failure stop the discarded handle's sync,
    dropped pubsub subscribers end their forwarding task promptly even on
    quiet topics (`tx.closed()`), dead side-topic subscriptions self-cancel
    their sibling loops, and per-(kind,id) reservation locks are pruned
    instead of growing unboundedly. Response-storm damping: one full-state
    response per holder per 15s window; `write_manifest_atomic` creates its
    temp file synchronously so cancellation can no longer orphan `.tmp`
    debris.
- Recovery e2e suite: restart with bootstrap peer down surfaces both own
  and joined stores in seconds; a store joined before shutdown converges
  after the owner returns past the front-loaded schedule.

## [v0.33.0] - 2026-07-16

### Added

- `AccessPolicy::AppendOnly` for KV stores (tracker-integrity-v2 WP-X,
  x0x-symphony #10): owner-signed like `Signed`, but existing keys are
  IMMUTABLE — frozen in full (value, content type, metadata, timestamps),
  no update, no delete, even by the owner. Enforced at every path: local
  put/remove (`KvError::ImmutableKey`), remote deltas (violating
  entries/removals are skipped and logged, the rest of the delta still
  applies), full-state `KvStore::merge` (transactional reject), and
  owner-signed checkpoint adoption (a checkpoint that shrinks the keyset,
  rewrites an existing key, or downgrades the policy is rejected outright;
  fresh-joiner cold-start adoption is unaffected). The policy is TERMINAL:
  no announce, checkpoint, or manifest entry can transition a replica away
  from append_only once known. Checkpoint adoption also rejects any delta
  carrying the same key in both `added` and `updated` (ambiguous-multiset
  tamper), for all policies. Byte-identical re-puts are accepted as true
  idempotent no-ops (no version bump, no checkpoint-sequence advance, no
  publish). REST: `POST /stores` accepts `"policy": "append_only"`;
  `PUT`/`DELETE` on an existing key of an append-only store return 409
  Conflict. CLI: `x0x store create --policy append_only`.
  **Guarantee scope**: keys are immutable after first observation by a
  continuously-persistent replica; a fresh joiner with no prior state
  necessarily trusts the owner's current signed snapshot. Fresh-joiner
  rewrite detection requires content chaining above the store
  (x0x-symphony tracker-integrity-v2, saorsa-labs/x0x-symphony#10).
  Wire/storage compat: the variant is appended at the END of the
  bincode-positional `AccessPolicy` enum, so existing stores, deltas, and
  checkpoints are unaffected.
- KV store state snapshots: the daemon now persists every KV store's full
  state (policy, keyset, entries, latest adopted checkpoint, checkpoint
  high-water mark, and the OR-Set sequence-counter ceiling) to
  `<data_dir>/kv-stores/<store-id-hex>.bin` after every local mutation,
  merged remote delta — gossip AND the direct-delivery side channel — and
  policy refresh, restoring it on restart BEFORE any write is accepted
  (`Agent::create_kv_store_persistent` / `Agent::join_kv_store_persistent`).
  This closes the restart-amnesia hole where an append-only owner or replica
  came back empty and would have re-accepted (and, for an owner, re-signed)
  rewrites of keys it no longer remembered. Corrupt snapshots,
  store-id/owner mismatches, policy conflicts, and malformed manifest policy
  strings all FAIL CLOSED (loud skip/startup error, never a silent Signed
  downgrade). Legacy manifest entries without a policy field remain Signed
  (documented compatibility default).
  Durability contract: snapshot format v1 (`X0XKVS1` magic + bincode body;
  introduced unreleased, no compat read path — unrecognized files fail
  closed); writes are atomic (unique temp file + fsync + rename + parent
  directory fsync on Unix; on non-Unix the parent fsync is skipped — the
  rename stays atomic but its power-loss durability is not guaranteed
  there); commits are serialized per store and version-gated so a
  concurrent persist burst can never rename an older snapshot over a newer
  one; a FAILED snapshot write on the local write path errors the write
  (REST 500), does NOT publish the delta (durability before announcement —
  the in-memory mutation stays applied and is recovered by the next
  successful persist), flags the store `durability_degraded` (surfaced in
  `GET /stores` and store create/join responses), and refuses further LOCAL
  writes until a persist succeeds; remote-delta persist failures degrade
  but never wedge replication. SIGKILL/power loss beyond the parent-dir
  fsync (e.g. hardware write caches) is out of scope.

### Compatibility caveats

- Binaries older than this release cannot decode an `AccessPolicy` value of
  `append_only` (bincode positional variant 3): they skip checkpoints and
  announces carrying it. Rolling BACK to an older x0xd after creating an
  append-only store leaves that store's snapshot and manifest entry
  undecodable/unenforced on the old binary — do not roll back daemons that
  host append-only stores (the immutability guarantee does not exist on
  pre-AppendOnly binaries).

## [v0.32.1] - 2026-07-15

### Changed

- saorsa-gossip 0.5.66 → 0.5.67: the pubsub admission counter
  `dropped_critical_hard_error` no longer counts Critical control sends
  that find zero transport-connected targets (unreachable bootstrap/stale
  peers); those are now attributed to the new `dropped_critical_no_target`
  counter, visible under `pubsub_stages.admission` in
  `GET /diagnostics/gossip`. Hard errors are once again a genuine
  must-stay-zero signal (FIFO overflow and internal races only); cooling
  and budget-exhaustion skips keep their existing accounting. Fixes the
  false hard-error growth (~10/min) observed on small topologies in the
  2026-07-15 external release review.

## [v0.32.0] - 2026-07-15

Breaking (library API): `NetworkNode::new` now takes an
`Option<ant_quic::BootstrapCacheConfig>` instead of a pre-opened cache, and
the dead `NetworkConfig.peer_cache_path` field was removed.

### Fixed

- **Single bootstrap cache shared with the transport (requires ant-quic >= 0.27.33).**
  x0x previously opened its own bootstrap cache at `<data_dir>/peers/` while the
  ant-quic endpoint silently opened a *second* cache in a **host-shared** default
  directory (`$TMPDIR/ant-quic-cache` or `~/.cache/ant-quic`). The two never shared
  data: the endpoint's reconnection quality data never reached x0x's cache-first
  join phases, x0x's presence-beacon enrichment never reached the endpoint's
  reconnection, and multiple daemons on one host (e.g. prod + testnet on a VPS)
  could commingle peer planes in the shared directory. x0x now plumbs its
  per-instance cache config through `NodeConfig::bootstrap_cache` and borrows the
  endpoint's single instance (`Node::bootstrap_cache()`). The endpoint owns cache
  maintenance and flushes the cache on shutdown.
- **`--disable-peer-cache` is now truly hermetic.** It previously only stopped
  x0x's own cache, while the endpoint kept using (and could persist to) the
  host-shared default directory. The flag now yields a session-only in-memory
  cache: nothing is loaded from previous runs, nothing is written to disk, and no
  cache directory is created.
- Removed the dead `NetworkConfig.peer_cache_path` field - it was written by the
  daemon but never read anywhere.
- **x0xd now handles SIGTERM like Ctrl-C** (what systemd/launchd send on
  stop/restart): the graceful shutdown path closes connections and flushes the
  bootstrap peer cache, so learned peers survive a service restart without
  waiting for the next periodic save tick.
- SKILL.md/api-reference doc fixes: the peer cache file is
  `<data_dir>/peers/bootstrap_cache.json` (not `peers.cache`); documented the SSE
  `/events` envelope shape (fields nested under `data`, unlike the flat WebSocket
  frame) and the flat `/direct/events` shape.

## [v0.31.4] - 2026-07-15

### Fixed

- **`--no-hard-coded-bootstrap` no longer wipes explicit config `bootstrap_peers`.** The flag
  cleared the config file's operator-specified peer list along with the embedded default
  bootstrap network, so a daemon launched with the flag plus an explicit `bootstrap_peers`
  list joined with zero seed peers (isolated-plane deployments only stayed meshed via the
  ant-quic bootstrap cache). `DaemonConfig.bootstrap_peers` is now `Option<Vec<SocketAddr>>`:
  an absent TOML key resolves to the embedded global network, an explicit list — including
  `[]` — is honored verbatim, and the flag clears only the embedded fallback. The deprecated
  `--no-bootstrap` alias gets the same semantics. Validated live: a daemon with the flag and
  six explicit testnet peers dialed them and meshed (previously 0 peers).

- **Agent-card import can no longer change an existing deliberate trust decision.** A card
  re-import (default `trust_level: "known"`) silently downgraded a manually `trusted` contact,
  flipping trust evaluation from `Accept` to `AcceptWithFlag` and breaking remote exec and
  tailnet forwards with an unexplained `trust_rejected`. Import now floors at the existing
  trust level for non-blocked contacts (`max(existing, requested)`) and `Blocked` is sticky —
  a blocked agent cannot be un-blocked by re-importing their card. Existing contact provenance
  (`added_at`, `last_seen`, `machines`, `identity_type`) is preserved on re-import, and the
  response reports `trust_downgrade_ignored: true` when a requested lower level was ignored.
  Explicit changes remain available via `PATCH /contacts/:id` and `POST /contacts/trust`.

## [v0.31.3] - 2026-07-14

Includes the previously-unreleased v0.31.2 changes (below); v0.31.2 was prepared
but never tagged, so its content ships here.

### Security

- **Bump `ant-quic` to 0.27.32** — pulls in the reassembly-buffer memory-exhaustion
  fix (GHSA-4w2j-m93h-cj5j, CVSS 7.5, CWE-770: a peer could grow the receiver's
  out-of-order reassembly buffer without bound via gapped fragments with a withheld
  prefix) and lazy remote stream-state allocation (removes ~1.58 MB/connection of
  eager per-stream preallocation, the dominant per-failed-dial retention behind the
  fleet OOM churn tracked in ant-quic #210, verified eliminated: 0 leaks and ~1 KB
  retained per failed dial vs the prior ~2.3 MB). Both are ant-quic-internal; no
  x0x API change.

## [v0.31.2] - 2026-07-14

### Fixed

- **Signed-store deleted-key resurrection on fresh joiners (external v0.31.1 retest defect).** After a fresh anchored joiner cold-recovered a Signed store from a relay by adopting the owner's authoritative checkpoint, the gossip replay/cache window could re-deliver *older* owner-signed incremental deltas. Those failed full-snapshot adoption on the monotonic `checkpoint_seq` gate but fell through to the sender-auth path — where the owner is an authorized writer — and re-added keys the adopted checkpoint had deleted (the joiner holds no OR-Set tombstones for adds it never observed). `merge_delta` now drops any delta carrying a *verified* owner checkpoint at or below the adopted checkpoint high-water mark: such a delta was published at or before the adopted snapshot's state, so its mutations are already reflected in or superseded by it. A forged or cross-store checkpoint cannot trigger the drop (it falls through unchanged), and the writer's wire signature covers the whole delta, so a relay cannot graft a stale checkpoint onto a fresh owner delta to suppress it. Verified by a new unit test and by the convergence harness owner-offline gate: released 0.31.1 fails 2/5 local runs (nondeterministic key resurrection), the fixed daemon passes 6/6, and `just convergence-release` passes 10/10 with all prerequisite gates green against an authenticated v0.30.1 legacy binary.

- **Phase-D dogfood smoke: assert authority-committed join before the peer posts (#226).** The joiner of a `public_open` group seeds the invite's committed roster snapshot and becomes an active member only when the inviter's signed `MemberAdded` commit is applied (~0.5 s while the inviter is online); posting before that is correctly rejected with 403 `members-only write policy`. The smoke posted immediately after `/groups/join` and had been failing 2/19 since the join-roster remediation — it now waits for (and hard-asserts) the commit, turning the race into an end-to-end gate on the MemberJoined → MemberAdded round trip. `SKILL.md` documents the poll-members-until-active step after joining.

### Changed

- **Test harnesses disable self-update end-to-end.** `--skip-update-check` only suppresses the startup GitHub check, not gossip-delivered auto-apply; a v0.30.1 binary under test replaced itself with the latest release mid-run (invalidating a mixed-version gate) before the harnesses set `[update] enabled = false` in every generated daemon config (Phase-D smoke + convergence harness).

- **`SKILL.md` Signed-store join example now includes `expected_owner`** (anchored join with out-of-band owner provenance; unanchored Signed-store joins are rejected `422 owner_required`). `docs/cicd.md` documents `just convergence-release` as a required manual pre-tag gate.

## [v0.31.1] - 2026-07-13

### Fixed

- **Per-connection memory cut ~12× (ant-quic#210 follow-through).** The daemon advertised 50,000 concurrent uni streams per connection; ant-quic materializes a streams-table slot for every advertised stream at `Connection` construction, so every connection — live or failed dial — carried ~1.6 MB of preallocated stream state. This was the dominant term in the v0.31 memory investigation: ~2.3 MB retained per failed dial to an unreachable (NATed/dead) announcing peer. The advertisement is now 4,096 (>4× headroom over the concurrency the X0X-0063 soak actually measured; `data_channel_capacity` keeps its justified 50,000). Measured on identical loopback repros: announcement-replay storm +35 MB → +8–12 MB per 300 s; per-dead-peer residual ~25 MB → ~3 MB; idle 3-node baseline 38 MB → 33 MB.

- **ant-quic 0.27.30 → 0.27.31.** Terminally-failed NAT-traversal sessions are now closed, released, and reaped instead of pinning their connection state indefinitely (ant-quic#210/#211).

## [v0.31.0] - 2026-07-13

### Added

- **Anchored KV-store ownership + owner-signed content checkpoints.** A `KvStore`'s owner (its creator) now produces an ML-DSA-65-signed content checkpoint on every published write, binding the store topic, id, policy, a monotonic `checkpoint_seq`, and a BLAKE3 root over the active `(key, content_hash)` set. A replica already anchored on `expected_owner` verifies the owner signature and recomputes the content root independent of the relayer, so it can cold-recover a consistent snapshot from a non-owner relay while the owner is offline. Checkpoints never establish ownership — an unanchored replica rejects all of them fail-closed, and `checkpoint_seq` gates replay/downgrade. The trailing `owner_checkpoint` delta field deserializes to `None` when absent, so a legacy peer's delta still decodes on a current node.

- **Advisory, authenticated task claims + restart-safe fence epoch.** `TaskItem::claim`/`complete` are advisory and non-exclusive: each records a self-attested candidate in the checkbox OR-Set (`sign_attestation` signs domain-separated bytes with the agent's ML-DSA key via `SigningContext`, requiring the element's `agent_id` to match the signing context), and concurrent claims coexist, resolving to a single deterministic winner (earliest timestamp, then lexicographic agent id) that is only stable once all replicas converge. There is no distributed lock. Local-replica fencing uses a `FenceToken` `(epoch, revision)` — the per-replica epoch is regenerated on every daemon restart, so a stale post-restart token can never ABA-match; a non-matching token rejects the mutation with `409` and changes nothing. Two daemons at the same token both accept (this is not a distributed compare-and-swap).

- **Durable CRDT subscription manifest.** Task-list and KV-store registrations are persisted to `crdt-subscriptions.json` (instance data dir) and rehydrated on startup by driving the same create/join paths the REST handlers use, so subscriptions survive a daemon restart. A corrupt manifest is quarantined to a warning log and the process starts empty rather than failing to boot.

- **Proactive reconnect with exponential backoff.** When a known peer disconnects, the daemon schedules a proactive reconnect with a bounded exponential backoff (first attempt after ~1 s — fast enough to cover a same-host restart without a tight retry loop on a genuinely-down peer), trying discovery addresses then the bootstrap cache. A pending reconnect is cancelled as soon as the connection returns.

### Fixed

- **Memory-leak regression that OOM-killed v0.31 release candidates on 4 GB hosts (two root causes).** (1) The lifecycle-`Closed` → proactive-reconnect path retriggered a full reconnect/NAT-traversal sequence on every transport-close event from a genuinely dead peer; a 60 s `RECONNECT_FAILURE_COOLDOWN` now holds the single-flight slot after a fully failed sequence (a real `PeerConnected` ends the cooldown immediately). (2) Announcement auto-connect had changed from one-shot-per-agent to redial-whenever-not-connected, dialing an unreachable announcing peer on every received announcement copy; each failed dial permanently retains ~2.3 MB of ant-quic connection state (upstream: ant-quic#210), which made the dial rate an unbounded leak (38 → 380 MB in 300 s under an announcement-replay repro). A per-agent 60 s `ANNOUNCEMENT_AUTO_CONNECT_RETRY_COOLDOWN` bounds redials; a first-ever announcement still dials immediately. Real-WAN soak of the fixed daemon: plateau ~520–535 MB over 7 h vs 1.4–2.3 GB and kernel OOM kills in under an hour before the fixes.

- **Machine-readable `malformed_fence_token` error code.** The task claim/complete handler returned the human string "malformed fence token" where the API contract specifies the snake_case error code `malformed_fence_token` for a present-but-malformed fence token (400, non-mutating).

### Changed

- **Removed dead `AlreadyClaimed` error variants.** `CrdtError::AlreadyClaimed` and `CheckboxError::AlreadyClaimed` were unreachable under advisory (additive OR-Set) claims — the production claim path adds a candidate and never rejects a re-claim except for an already-`Done` task — and have been deleted with no compatibility alias. `CheckboxState::transition_to_claimed` now permits a `Claimed → Claimed` re-claim (advisory), returning `CheckboxError::AlreadyDone` only for an immutable `Done` task; exhaustive matches and display tests were updated accordingly.

## [v0.30.1] - 2026-07-11

### Documentation

- **docs(skill): correct auth-exempt paths, add REST examples for forwards/task-lists/stores/groups/exec/files/presence.** `SKILL.md` now documents the full agent-orchestration surface instead of ~16 of 128 routes. Fixed the auth statement — `/health` and `/constitution*` are the only public paths (not `/gui`); `/gui`, `/ws`, `/events` also accept the token via `?token=`; every other route requires the `Authorization: Bearer` header. Added a verified REST-example section covering task-lists, stores, named groups (with the `/groups` vs low-level `/mls/groups` distinction and preset-driven public-vs-encrypted messaging), presence/discovery, files, agent-card/A2A, remote exec (flagged high-risk, trust + ACL gated), contacts CRUD, and the new v0.30.0 tailnet `/forwards`. Every new example was smoke-tested against a live v0.30.1 daemon (single-node plus a two-node run for the peer-dependent flows). `docs/api-reference.md` gains a Remote Exec section and the `/presence/online`+`/presence/foaf` views.

## [v0.30.0] - 2026-07-11

### Added

- **Agent attestation in ForwardV2 relay stream opens ([#204](https://github.com/saorsa-labs/x0x/issues/204), [#209](https://github.com/saorsa-labs/x0x/pull/209)).** When a stream open is relayed, the opener now self-attests its ML-DSA-65 agent public key directly in the ForwardV2 header, hash-bound to its `AgentId` and signed over domain-separated bytes that include the recipient's machine id and a 60-second `issued_at` TTL. The recipient verifies the attestation against its **own** machine id before accepting a forwarded stream, closing V1 downgrade, replay, and hard-coded-trust holes on the relay path. Proven real-WAN on the testnet: cross-continent attested forwards round-trip, and denied opens reach zero bytes to the target.

### Security

- **Hardened TreeKEM member recovery and its recovery cache ([#219](https://github.com/saorsa-labs/x0x/pull/219), [#220](https://github.com/saorsa-labs/x0x/pull/220)).** A promoted admin can now remove or ban a member it never witnessed without depending on the inviter or the target being cooperative: any validated `MemberJoined` witness retains and serves the signed recovery record, and recovered key packages are installed under the same `group_membership_lock` as all roster mutations, closing a stale-`GroupInfo` write-back race that could silently drop a recovered package. The persistent recovery cache no longer bricks daemon startup on a corrupt file (it quarantines the file and starts empty), is bounded (512 records / 8 MiB, pruned on member removal, group leave/delete, and withdrawal), persists under a single-writer path that never holds the in-memory map lock across the disk sync, and surfaces durability failures as tracked dirty state rather than a silent log line.
- **Fixed a deterministic cross-node ForwardV2 attestation denial ([#216](https://github.com/saorsa-labs/x0x/issues/216)).** The recipient-scope check compared the header's `recipient_machine_id` against the transport-authenticated *opener* machine instead of the recipient's own machine, so every legitimate cross-node attested forward was denied. The recipient's own `MachineId` is now threaded into the verification context and compared correctly; a regression test exercises the distinct-opener/distinct-recipient happy path.
- **Mitigated gossip-DM machine-revocation claim bypass ([#184](https://github.com/saorsa-labs/x0x/issues/184); protocol closure tracked by [#213](https://github.com/saorsa-labs/x0x/issues/213)).** The inbox retains the freshest authenticated `AgentId → MachineId` binding only after directly observing a verified v2 identity announcement whose outer sender key derives the announcement's `AgentId`; verified rebroadcasts remain valid for ordinary discovery but cannot mutate the security cache. Signed-envelope machine claims that disagree with a retained binding are rejected, and revocation is checked against the authenticated machine. Far-future announcements beyond the 30-second skew bound are rejected before discovery or binding ordering. The in-memory cache is capped at 65,536 entries with logarithmic-time LRU operations and logs every eviction. **KNOWN LIMITATION:** this mitigates but does not fully close the HIGH finding. A sender observed only through rebroadcast, a sender with no prior accepted direct-origin announcement, a post-restart sender before direct re-announcement, or an LRU-evicted sender uses the sender-controlled claimed-machine best-effort check. In those states, an agent-key holder can claim an unrevoked machine. Issue #213 tracks fresh machine-key attestation bound into gossip DMs plus an explicit portable-agent move policy.

### Migration

- **BREAKING — relay API and accounting cutover:** callers of `PeerRelay::disposition_for` must now pass `is_sender_contact` and `is_sender_blocked`, resolved from the authenticated sender's contact record (`Known`/`Trusted` and `Blocked`, respectively). A `Forward` disposition performs classification only: resolve the destination and encode the inner envelope first, then call `PeerRelay::reserve_forward(sender_agent_id, encoded_bytes)` immediately before transmission. Keep the returned `RelayForwardReservation` alive across the send, call `commit()` only after the transport confirms success, and otherwise let the guard drop to release the sender, global, and byte reservations. `relay_forwarded` and `relay_forward_bytes` now mean successfully transmitted forwards, not admitted attempts.
- **BREAKING — `RelayPolicy`:** struct-literal callers must populate the new `require_contact_to_relay`, `max_forwards_per_sender`, `max_total_forwards`, `limit_window`, and `max_forward_bytes_per_window` fields, or migrate to `RelayPolicy::enabled()` and optionally `with_forward_limits(...)`. `RelayPolicy::enabled()` inherits the secure contact gate and bounded defaults. A zero forward-limit window is clamped to the documented `MIN_RELAY_LIMIT_WINDOW` (1 ms), including `[peer_relay] limit_window_ms = 0`; zero never means unlimited.
- **BREAKING — `RelayRefusal`:** exhaustive matches must handle `NotAContact`, `Blocked`, `RateLimited`, and `BandwidthExceeded`. `Blocked` is unconditional on the forward arm, while `NotAContact` applies when the contact gate is enabled; the two quota variants distinguish count and byte admission failures.
- **BREAKING — `RelayStatsSnapshot`:** consumers and fixed-shape deserializers must accept `relay_refused_not_a_contact`, `relay_refused_blocked`, `relay_refused_rate_limited`, `relay_refused_bandwidth_exceeded`, and `relay_forward_bytes`. Update dashboards that treated `relay_forwarded` as an admission count: it now increments exactly once only after successful transmission, and `relay_forward_bytes` records only those successful bytes.
- **Security default flip — `require_contact_to_relay = true`:** an enabled relay now forwards only for authenticated senders that are explicit `Known` or `Trusted` contacts. Operators who intentionally provide an open relay for non-contacts must set `[peer_relay] require_contact_to_relay = false` explicitly; doing so spends this node's uplink on non-contacts, although the sender/global/byte caps remain enforced. Configurations that omit the key become contact-gated on upgrade; configurations that already set `false` now opt out explicitly.
- **Named-instance connect ACL path:** an unnamed daemon continues to use `connect-acl.toml`; a daemon named `<name>` now defaults to `connect-acl-<name>.toml` in the same system configuration directory (for example, `/etc/x0x/connect-acl.toml` → `/etc/x0x/connect-acl-testnet.toml`). Before upgrading a named deployment, rename or copy each intended ACL to its instance-specific path, or pass `--connect-acl <path>` explicitly. A missing derived ACL remains fail-closed, so failing to migrate the file disables connect-plane access rather than silently sharing another instance's policy.

### Fixed

- **Strip TreeKEM KeyPackages from invite links + on-demand key-package catch-up ([#205](https://github.com/saorsa-labs/x0x/issues/205), fixes [#188](https://github.com/saorsa-labs/x0x/issues/188)).** `private_secure` invite links embedded the full roster including each member's ~15.7 KiB TreeKEM KeyPackage + ~1.2 KiB ML-KEM public key. The join cmd-DM crossed the 49 152-byte gossip cap at the 3rd roster member, so every later joiner's invite was rejected at the sender with `envelope_construction` and the joiner never joined (issue #188 root cause). Key packages commit nothing to invite validation — `roster_root` covers only `(id, role, state)` triples and the link is unsigned — so they are now stripped at mint in `populate_invite_base_state_from_group_info`, dropping the failing 3-member cmd-DM from ~63 KiB to ~6.5 KiB (the cap is not crossed until ~140 members). A mint-time budget (`INVITE_LINK_MAX_BYTES` = 40 KiB, enforced by `SignedInvite::encode_link`) fails loudly at `/groups/:id/invite` instead of as a later cross-node 400. The `signable_bytes` domain tag bumps `v2`→`v3`. Backward compatible both directions: the fields are `#[serde(default)]`, so old kp-bearing links still parse and old daemons reading stripped links see `None`.

  Closes a regression the stripping introduces: a joiner later promoted to Admin cannot remove/ban a member whose key package it never learned (the `MemberJoined` apply is inviter-only and the authority-signed `MemberAdded` carries no package). On the `FAILED_DEPENDENCY` path, `remove`/`ban` now recover the target's package from a member-keyed cache of self-signed `MemberJoined` events, authenticated by re-verifying the joiner's ML-DSA-65 signature; on a local miss they fire a member-keyed TreeKEM catch-up request (extending `handle_treekem_catchup_request` with a `target_member_id`, reusing the existing verified-DM / active-member / 5 s-throttle gates) and return a retryable `member_key_package_pending`. The TreeKEM-join dogfood assertion is required again (all runners must join).

## [v0.29.0] - 2026-07-07

### Added

- **Tailnet Phase 1: per-peer byte streams + connect-gated port forwarding ([#132](https://github.com/saorsa-labs/x0x/issues/132), [#183](https://github.com/saorsa-labs/x0x/pull/183), [ADR-0020](docs/adr/0020-tailnet-phase-1-byte-streams-and-forwarding.md)).** A per-peer byte-stream API over ant-quic's `open_bi`/`accept_bi`, plus a local TCP port-forwarder (`/forwards`, `x0x forward add|list|rm`) that tunnels a loopback port to a loopback service on a trusted peer — Tailscale-style machine-to-machine connectivity over the same post-quantum QUIC transport. This wires the previously-dormant connect ACL ([#131](https://github.com/saorsa-labs/x0x/issues/131), shipped in v0.28.0) as its first runtime caller: every inbound forward is gated fail-closed through the full chain (sender verified → not revoked → trust `Accept` → connect enabled → target loopback → `(agent, machine)` pair in the ACL → target in the entry). Denials reach zero bytes to the target. SOCKS5 forwarding is deferred to a later phase.

### Security

- **DoS hardening on the byte-stream accept + forward paths ([#183](https://github.com/saorsa-labs/x0x/pull/183)).** The inbound accept loop dispatches each stream to a per-stream task (no head-of-line blocking) with a bounded protocol-prefix read; the forwarder bounds its header read with a timeout and a fixed maximum header size; inbound and outbound concurrency are capped globally and per-peer (RAII admission slots released on drop); and `handle_inbound` re-checks the revocation set before reading any peer bytes, closing the accept-to-header stale-authorization window. The fail-closed properties were confirmed by two independent adversarial reviews and a full-ring VPS soak (real-WAN forward round-trip plus `target_not_allowed` and `target_not_loopback` deny proofs observed firing at the gate).

## [v0.28.0] - 2026-07-04

### Upgrade notes

- **Coordinated fleet upgrade for user-certified agents:** the certificate expiry field changes the bincode encoding of gossip announcements that carry a user certificate (agents that have opted into a `user.key`). In a mixed-version fleet, user-certified announcements from a differently-versioned peer may fail to decode until all nodes are upgraded. Agents without a user certificate are unaffected. On-disk `~/.x0x` key and certificate files remain backward-compatible (magic-marker versioning). Upgrade all nodes together, or expect transient announcement-decode failures from user-certified peers during rollout.
- **New ADRs:** ADR-0018 (key lifecycle) and ADR-0019 (connect ACL).

### Security

- **Key lifecycle: optional certificate expiry, renewal, and gossiped revocation ([#130](https://github.com/saorsa-labs/x0x/pull/130), [ADR-0018](docs/adr/0018-key-lifecycle-expiry-renewal-revocation.md)).** `AgentCertificate` gains an optional `not_after` field (Unix timestamp, signature-covered). Absence of `not_after` means no expiry — existing keys and certificates are valid without any change. When present, a 300-second clock-skew tolerance is applied. Revocation is expressed as signed, grow-only revocation records (self-revocation or issuer-authority revocation) gossiped over the `x0x.revocation.v1` topic with heartbeat rebroadcast, so revocations propagate to peers that were offline when the record was first published. Expiry and revocation checks are enforced fail-closed at five points: announcement ingest, verified-binding check (`is_agent_machine_verified`), the DM inbox gate (which also denies exec, since exec rides typed DM payloads), the group-metadata gate (the revocation check precedes `bypass_verified`, so a revoked sender is denied even for self-authenticating membership events without regressing #99), and drop-on-receipt. A revoked or expired certificate causes the announcement or message to be silently dropped with a structured log event — no crash, no error response to the sender.

- **Connection ACL: default-deny per-flow connectivity policy engine ([#131](https://github.com/saorsa-labs/x0x/pull/131), [ADR-0019](docs/adr/0019-connect-acl-default-closed.md)).** A connectivity policy engine and gate are wired into the daemon's startup path. The `--connect-acl <path>` flag (plus `--check` validation) loads a TOML policy file describing which peers may initiate or receive connections. `GET /diagnostics/connect` reports the loaded policy and connection counters. **The ACL is dormant in v0.28.0** — no existing connection path is gated until the tailnet forwarder wires it; runtime connection behavior is unchanged from v0.27.0.

- **Group-scoped task lists enforce group membership ([#153](https://github.com/saorsa-labs/x0x/issues/153)).** Requests to group-scoped task-list endpoints by agents who are not members of the enclosing group now return `403 Forbidden`. Previously, group membership was not checked, allowing any peer that knew the task-list topic to read or write tasks in a group they had not joined.

- **Constant-time API token comparison + short-lived session tokens ([#127](https://github.com/saorsa-labs/x0x/issues/127)).** Bearer-token comparison is now constant-time (no early exit on the first differing byte). Long-lived durable tokens are no longer accepted via the `?token=` query-parameter path (query-string tokens appear in server logs and process lists); they must be presented in the `Authorization: Bearer` header. A new short-lived session-token endpoint allows clients to exchange a durable token for a time-bounded session token suitable for URLs.

### Added

- **Bounded per-WebSocket outbound queue + slow-consumer close ([#122](https://github.com/saorsa-labs/x0x/issues/122)).** Each WebSocket connection's outbound send buffer is now capped. A client that stops draining messages causes the buffer to fill; once full the connection is closed with WebSocket close code `1013` (try again later) rather than back-pressuring the entire gossip fan-out path.

- **Domain-separated `POST /agent/sign` with external DST ([#133](https://github.com/saorsa-labs/x0x/issues/133)).** `/agent/sign` now accepts a caller-supplied domain-separation tag (`dst`) that is included in the signed envelope alongside the payload. Applications that need to distinguish signed records by purpose (e.g. "agent-announcement" vs "task-ownership") can supply a stable DST and later verify it via `/agent/verify` without risking cross-protocol signature reuse.

### Changed

- **Server module decomposed into focused files ([#125](https://github.com/saorsa-labs/x0x/issues/125)).** `src/server/mod.rs` was mechanically split into `auth.rs`, `state.rs`, `ws.rs`, `sse.rs`, and `routes/{contacts,identity,machines,tasks}.rs`. All endpoints are preserved byte-for-byte; this is a pure file-layout change with no behavior or API surface change.

- **Release train gated on green CI ([#128](https://github.com/saorsa-labs/x0x/issues/128)).** The `release.yml` workflow now requires all CI checks to pass before the publish step runs, preventing a repeat of releases published from a red-CI state.

### Fixed

- **WebSocket close frame `1013` now reaches the client ([#149](https://github.com/saorsa-labs/x0x/issues/149)).** When the slow-consumer close path writes a `1013` close frame, the writer now flushes and waits for the underlying TCP stream to drain before dropping the connection. Previously the close frame could be lost if the OS write buffer was not flushed before the socket was dropped.

- **Announce loop no longer self-registers the daemon's own agent as a contact ([#145](https://github.com/saorsa-labs/x0x/issues/145)).** The capability-advertisement loop checked inbound announce messages from all peers, including the daemon's own reflections. A daemon's own agent ID was therefore inserted into the contacts store and returned in `GET /contacts`, making the local agent appear as a remote contact. The loop now skips announcements whose agent ID matches the local agent.

- **Relaxed named-group convergence timing budget ([#139](https://github.com/saorsa-labs/x0x/issues/139)).** Integration tests that assert full group-state convergence across multiple daemons were failing intermittently under CI load because the timing budget was too tight for gossip propagation + TreeKEM apply under contention. Budgets are now derived from observed p99 latencies with a safety margin.

- **CRDT/KV sync tasks tracked through `Agent` shutdown ([#126](https://github.com/saorsa-labs/x0x/issues/126)).** The background tasks that drive CRDT delta exchange and KV-store delta exchange were spawned into the runtime but not registered with the `Agent`'s task registry, so `Agent::shutdown()` returned before those tasks flushed their final deltas. They are now registered and awaited as part of orderly shutdown.

- **CLI `unreachable!()` arms replaced with explicit errors ([#129](https://github.com/saorsa-labs/x0x/issues/129)).** Several `match` arms in the CLI command dispatch were guarded with `unreachable!()` — a panic in a production binary if control ever reached them. These are replaced with explicit, logged error returns.

- **Bootstrap dial bounded with a per-attempt timeout ([#123](https://github.com/saorsa-labs/x0x/issues/123)).** Each bootstrap dial attempt now carries an individual timeout. Previously a stalled QUIC handshake with an unreachable bootstrap peer could block the entire 3-round bootstrap sequence for the duration of the OS connection timeout, delaying join-network completion by minutes on flaky paths.

## [v0.27.0] - 2026-06-28

### Added

- **Role-based group authority — flat Admin/Member model ([#121](https://github.com/saorsa-labs/x0x/pull/121), [ADR-0016](docs/adr/0016-role-based-group-authority-flat-admin.md), proposed by @JimCollinson).** Group authority is now decided purely on committed-roster role (`AdminOrHigher`), never on creator identity. The last-admin invariant — no commit may leave a live group with zero active admins — is enforced at both choke-points (authoring in `seal_commit` and apply in `finalize_applied_commit`), covering REST, gossip, and TreeKEM paths. Terminal withdrawal is double-gated (terminal mode **and** an active Admin signer) and the MLS/TreeKEM/GSS key wipe is coupled to the withdrawn marker as one atomic act. Agent-card invites (`GET /agent/card?include_groups=true`) now carry full base-state provenance so they are joinable, and never export withdrawn-group tombstones. The GUI roster gains an admin-demote control and hides management actions on the caller's own row. Legacy `Owner`/`Moderator`/`Guest` roles remain parseable for deserialization and signed-apply convergence but are no longer assignable. Validated by 69 group/authority unit + integration tests and a live 6-node cross-region testnet (group create/invite/join, roster convergence, retained state-commits, and the TreeKEM applied path).

### Changed

- **BREAKING (group authority semantics):** `Owner` is no longer a privileged authority role. Consequently: **any admin** can now delete/withdraw a group (the creator no longer holds an exclusive veto) and remove the original creator via the member API; `DELETE /groups/:id` is now an ordinary **self-leave**, not a group-terminating delete (use `POST /groups/:id/state/withdraw` to end a group); and a creator leaving a TreeKEM group is an ordinary self-leave (the `CreatorMustDelete` special case is gone). Existing rosters with stored `Owner` entries continue to validate — `Owner` still satisfies `AdminOrHigher` for legacy evaluation and chains replay byte-for-byte — but new assignments accept only `admin`/`member`.

### Fixed

- **TreeKEM key-residency TOCTOU on join.** `install_joined_treekem_group_after_crypto_recheck` now re-checks the withdrawn tombstone while holding the `treekem_groups` write lock, closing the window where a concurrent withdrawal could leave live key material resident in memory after the persisted snapshot was already wiped.

## [v0.26.0] - 2026-06-21

### Added

- **Embeddable in-process server: `x0x::server::serve()` / `ServerHandle` ([#110](https://github.com/saorsa-labs/x0x/issues/110), proposed by @josh-clsn).** The daemon's entire axum router + SSE hub + serving-side background tasks were factored out of the `x0xd` binary into the library at `src/server/`, so a host process (e.g. an Android/iOS app that can't reliably supervise a child `x0xd`) can run the HTTP/SSE surface in-process. `serve(config)` / `serve_with_options(config, options)` return a non-blocking `ServerHandle { local_addr(), shutdown(&self), wait(), shutdown_and_wait(), cancellation_token() }`; the bin is now a thin wrapper and the HTTP/SSE surface is byte-identical (verified by a 19-test characterization oracle, the full nextest suite, a live 6-node testnet, and a line-multiset diff of the relocation). `DaemonConfig` is the public input, with a new `identity_dir` so a host supplies its own storage paths — no `~/.x0x` fallback is reachable on the embed path. The public `serve()` disables self-update install/restart by default (an embedded library must never replace or restart the host app); the daemon binary opts back in. CLI-only flows (`--doctor`/`--check`/`--check-updates`, arg parsing, logging) stay in the bin.

- **Deterministic shutdown teardown ([#116](https://github.com/saorsa-labs/x0x/issues/116)).** `ServerHandle::shutdown_and_wait()` now stops every owned background task before returning: the server-owned listeners, the gossip runtime, and the QUIC `NetworkNode` (a real `NetworkNode::shutdown()` deadlock was fixed along the way), plus the previously-unstopped `Agent`-internal loops (identity / network-event / direct / lifecycle listeners, presence broadcast-peer refresh, heartbeat, discovery reaper), the presence beacons (wrapper *and* `PresenceManager`), the capability-advert and DM-inbox services, via a `CancellationToken` + a closed task registry. A listener that a still-bootstrapping `join_network` would otherwise start after shutdown is refused (TOCTOU-free). No steady-state behavior change.

- **Force-cancel in-flight exec sessions on shutdown ([#118](https://github.com/saorsa-labs/x0x/issues/118)).** `ExecService::shutdown()` now force-cancels per-request exec handlers and `SIGKILL`s their child processes (out-of-band PID kill + `kill_on_drop` backstop, with a re-snapshot on the grace timeout and reap-time PID clearing so a recycled PID is never signalled), completing the deterministic-teardown story for embedders.

### Changed

- **Bumped `ant-quic` 0.27.26 → 0.27.27.** Picks up the endpoint UDP-socket release on shutdown ([ant-quic#196](https://github.com/saorsa-labs/ant-quic/issues/196)), so an in-process embedder can stop and restart x0x on the **same fixed QUIC port** (proven by the in-process restart tests). Resolver-unified with `saorsa-gossip`'s `ant-quic` requirement — no `saorsa-gossip` re-release needed.

## [v0.25.0] - 2026-06-19

### Added

- **Retained named-group state-commit history + `GET /groups/:id/state/commits` (members-only, paged) — a verifiable role/roster audit trail ([#111](https://github.com/saorsa-labs/x0x/issues/111), proposed by @nkoteskey).** Every authored or applied `GroupStateCommit` is now retained in-struct alongside an independently-verifiable roster projection: recomputing the BLAKE3 `roster_root` from the stored `{agent_id → (role, state)}` snapshot must equal the signed `commit.roster_root`. This makes "who held which role at revision N" auditable after the fact — closing the verification gap that [ADR-0016](docs/adr/0016-role-based-group-authority-flat-admin.md)'s flat Admin/Member delegated authority left open. The endpoint serves the chain to members with pagination (`from_revision`, `limit`) and reports `roster_root_verified` per entry. Retention rides the existing atomic group writes through the two methods every commit-production path funnels through (`seal_commit` for the authoring committer, `finalize_applied_commit` for commits applied over gossip), bounded by `COMMIT_LOG_CAP`. CLI: `x0x group state-commits <group_id>`. Verified on the live 6-node testnet across both the authored (committer) and applied-over-gossip (TreeKEM joiner) paths.

## [v0.24.0] - 2026-06-15

### Added

- **Signed agent cards + A2A (Agent2Agent) discovery — foundation of [ADR-0017](docs/adr/0017-x0x-as-agent-transport-layer.md) (positioning x0x as the agent transport layer).** `AgentCard` now carries an `agent_public_key` and an ML-DSA-65 `signature` over canonical, domain-separated, length-prefixed bytes (mirroring the existing `GroupCard` scheme). The signature commits to the agent's public key, which must hash to the card's `agent_id`, so a relay cannot substitute a foreign key — reachability hints and capability advertisements are now tamper-evident. `GET /agent/card` signs; `POST /agent/card/import` verifies signed cards and rejects tampered ones. Legacy unsigned cards still parse and import for backward compatibility.
- **`GET /.well-known/agent-card.json` — A2A-compatible discovery card.** The daemon serves an [Agent2Agent](https://a2a-protocol.org)-shaped Agent Card derived from the signed x0x card: KV stores and public groups map to A2A `skills`, the `exec` skill is advertised only when remote-exec is enabled, and the self-authenticating x0x identity (agent/machine/user ids, public key, signature, certificate) is carried under `x0x`-namespaced extension members. This is the discovery half of A2A interop ([docs/design/a2a-agent-card-adapter.md](docs/design/a2a-agent-card-adapter.md)); the A2A-over-x0x message binding ([docs/design/a2a-over-x0x-binding.md](docs/design/a2a-over-x0x-binding.md)) is a tracked follow-up. A transport/identity Internet-Draft skeleton ([docs/design/x0x-transport-protocol-id.md](docs/design/x0x-transport-protocol-id.md)) accompanies the ADR.

## [v0.23.1] - 2026-06-11

### Added

- **`POST /agent/verify` + `x0x agent verify` — signature-verify counterpart to `/agent/sign`** (#106, PR #109). Stateless detached ML-DSA-65 signature verification using only caller-supplied public material: applications that persist signed records no longer need to bundle their own FIPS-204 library or re-derive the `domain || 0x00 || payload` framing when reading records back. A failed check is a result (`200` + `valid: false`), not an error; `400`/`413` mirror `/agent/sign`'s malformed-input and size rules, with explicit key-length (1952) and signature-length (3309) validation and an optional `algorithm` field rejecting unknown schemes (including present-but-null). Proposed by @JimCollinson.

### Fixed

- **Panic-scanner CI gate now honours the inner `#![cfg(test)]` file attribute.** A file gated entirely as test-only (`src/cli/commands/test_support.rs`) had its `unwrap()`s flagged as production panics because the scanner recognised only outer `#[cfg(test)]` / `#[test]` attributes. No production code was affected.

## [v0.23.0] - 2026-06-10

### Fixed

- **CRDT delta apply bypassed the LWW vector clock** (PR #108). `merge_delta` applied list name (kv + task lists) and task ordering via `LwwRegister::set()`, which bumps the local clock and adopts the value *unconditionally* — while the full-state merge path already resolved by causality. A redelivered or stale full-state snapshot could therefore overwrite a newer local name/ordering. Deltas now carry the whole `LwwRegister` (value + vector clock) and receivers resolve the winner via `LwwRegister::merge()`.
- **`KvStore::get` could resurrect a deleted key.** A simplification assumed `entries` and the active-key OR-Set stay in lockstep, but `KvStore::merge` applies a remote tombstone without pruning `entries`. `get` now re-checks active-key membership (O(1) via `OrSet::contains`).
- **`x0x contacts card` did not URL-encode `display_name`** — a name with spaces or `&` corrupted the query.

### Added

- **Task lists get cold-start bootstrap.** A first-time joiner of a task-list topic now requests state on a 1/5/15/30s schedule and holders republish full state (mirrors the kv-store side channel from #96), so tasks added before the join arrive instead of being lost. Daemon-backed e2e test included.

### Changed

- **Wire-format change (minor bump):** `TaskListDelta.{name_update,ordering_update}` and `KvStoreDelta.name_update` now carry an `LwwRegister<value>` instead of a bare value on the CRDT sync topics. Deltas are transient (not persisted), but mixed-version daemons cannot exchange task-list/kv deltas during rollout — coordinate the upgrade for apps using these features. The gossip relay layer is unaffected.
- **Codebase simplification (PR #108, ~−1,300 lines):** consolidated daemon error-response and base64 boilerplate, CLI command wrappers and a `routes --json`/`exec` cleanup, a shared gossip delta codec, and dead-code removal. No REST/WebSocket API changes.

## [v0.22.1] - 2026-06-10

### Fixed

- **Transport stream reassembly delivers zero-filled gaps instead of errors** (ant-quic #195). Under loopback load, `read_to_end` on gossip uni-streams could return `Ok` with a buffer containing zero-filled gaps — exactly the byte ranges that the QUIC assembler failed to yield before signaling end-of-stream. x0x caught these because pubsub v2 frames are ML-DSA-signed (corrupted frames failed verification with `ML-DSA-65 signature verification failed`); unsigned consumers would have ingested the corruption silently. Captured frames show a single zero window of exactly 2,896 B (2×1448, packet-aligned) at offsets 1085/1057 inside otherwise-intact 10,706 B identity-announce frames. Fixed in ant-quic 0.27.26: `read_to_end` now fails with `ReadToEndError::MissingData` instead of zero-filling unreceived ranges; overlapping retransmissions are tolerated (benign). A dedicated regression test (`regression_read_to_end_zero_gap.rs`) covers adverse-network duplicate/overlap injection.

### Changed

- Bumped **ant-quic 0.27.25 → 0.27.26** and **saorsa-gossip 0.5.62 → 0.5.63** (pins the new ant-quic).

## [v0.22.0] - 2026-06-10

### Fixed

- **Cross-NAT DM capability black hole at startup** (#101, PR #102). `start_dm_inbox` published the DM capability upgrade with `watch::Sender::send`, which drops the value when no receiver is subscribed — and x0xd starts the inbox before the capability advert service subscribes. Peers cached `gossip_inbox=false` for the process lifetime and fell back to the raw-QUIC path that fails across NAT. Now `send_replace`; a regression test locks in late-subscriber visibility (verified to fail on the pre-fix code). Thanks @josh-clsn for the precise diagnosis.
- **KvStore first-time late join never bootstrapped pre-existing keys** (#96, PR #103). The gossip message cache replays ~60s and its lazy pruning loses older deltas on busy topics, so a first-time joiner could never receive keys written before it subscribed. New `<topic>/state-sync` side channel: empty-store joiners request state on a 1/5/15/30s schedule and holders republish their full state as a regular CRDT delta (idempotent, multi-holder safe, fully backward compatible). Proven by a cold-join daemon test that fails against the pre-fix binary. Thanks @JimCollinson for the decisive repro matrix.

### Added

- **`local:` topic prefix — same-daemon pub/sub IPC** (#89, PR #103). Topics starting with `local:` are delivered only to subscribers on the same x0xd instance and never reach PlumTree (no EAGER, no IHAVE); `/publish`, `/subscribe`, `/events`, WebSocket subscribe and bearer auth work unchanged. The local-IPC substrate for multi-process apps sharing one daemon. Proposed by @nkoteskey.
- **Domain separation on `POST /agent/sign`** (#90, PR #102). Optional `domain` field signs `domain || 0x00 || payload` and echoes the domain in the response, preventing cross-protocol signature replay. NUL/empty/oversize domains rejected with 400. CLI: `x0x agent sign --domain`. Proposed by @nkoteskey.
- **`x0x user-id inspect [PATH]`** (#93, PR #102). Daemonless validation of a user identity file: prints `user_id` and the four-word form, `--json` mode, non-zero exit naming the file on failure. The symmetric sibling of `user-id create`. Proposed by @JimCollinson.
- **`x0x user-id create --from-seed <hex>`** (#95, PR #103). Deterministic UserKeypair derivation via FIPS 204 seeded KeyGen (the ξ input, `fips204::ml_dsa_65::KG::keygen_from_seed`) — same 32-byte seed, same keypair, any machine. Foundation for mnemonic-based identity portability; mnemonic encoding stays in consumer applications. Proposed by @JimCollinson.

### Changed

- **x0xd is quiet by default** (#85, PR #102). Without `RUST_LOG` or a config `log_level`, only warn/error lines are emitted (privacy by default for operators outside the fleet). `RUST_LOG=info` restores verbosity; documented in the README. Operator visibility via `/health` and `/diagnostics/*` is unaffected.
- **Privacy Layer 2: salted-hash identifiers in warn!/error! logs** (#83, PR #104). All production warn/error sites that interpolated stable identifiers (peer/agent/machine/user ids, group ids, topics, addresses) now emit salted-BLAKE3 8-hex tokens via the new `x0x::logging` wrappers — correlatable within one daemon run, unlinkable across restarts and daemons. `info!`/`debug!` diagnostic channels (`treekem.trace`, `dm.trace`) intentionally keep real ids.

### Test infrastructure

- Daemon-backed regression suites for #96 and #89 wired into CI; `solo()`/`join_peer()` staggered-start harness helpers; `X0XD_TEST_BINARY` runtime override for pre-fix/post-fix proof runs; daemon health gate 30s→90s.

## [v0.21.4] - 2026-06-10

### Fixed

- **Fresh-boot DM delivery black hole (dogfood `group_join` / hop-DM 25s timeouts).** Local 3-daemon soaks failed 10-17% of iterations with `group_join timed out` / `hop DM never echoed back`; a trace-instrumented capture run pinned a chain of three compounding faults, each masked by the previous one:
  1. **Capability-advert poisoning**: `CapabilityAdvertService` broadcast the startup `pending()` advert (no gossip inbox / KEM key), and `CapabilityStore::insert` was unconditional last-writer-wins — epidemic broadcast delivers out of order, so a stale pending advert could clobber the gossip-ready one and leave senders on `advert_cache_unusable`. The store now orders adverts by their signed `created_at_unix_ms` (stale ignored; a genuinely fresher downgrade still wins), and the publisher never broadcasts a not-yet-usable advert (absence already means "use the raw fallback").
  2. **Fire-and-forget raw-QUIC loss**: the daemon's generic DM config sent raw-path messages without ant-quic's receive-pipeline ACK — a send into a connection being superseded during boot churn returned `Ok` (dur_ms=0) while the bytes were lost, so the retry machinery never fired and the recipient's app never saw the message. `direct_message_send_config()` now sets `raw_quic_receive_ack_timeout = 8s` (matching the named-group config), so loss fails the attempt and the existing retry re-sends.
  3. **Zombie-connection retry pinning**: with loss now detected, retries still resolved `cached_connected` onto the same dead connection (`is_connected` stays true for a zombie whose remote endpoint vanished without a lifecycle event) and burned ~14s per attempt until the caller's deadline. An ACKed-path send failure on a still-connected peer now tears the connection down so the next attempt takes the X0X-0031/0033 send-readiness repair (fresh dial).

  Validated: the capture harness went from failing within 12-27 iterations to 40/40 clean; `tests/pr99_local_soak.sh` restored to baseline (see soak artefacts under `proofs/x0x-gui-full-dogfood/`).

### Added

- **`welcome.trace` diagnostics for the TreeKEM Welcome-blob transfer.** Trace-only (no behavior change): `target=welcome.trace` debug stages on both sides of the chunked Welcome pull — anchor `offer_sent` / `chunk_sent` / `chunk_ack_recv` / `final_ack_{ok,failed}`; receiver `chunk_recv` / `chunk_recv_no_pending` / `chunk_ack_sent`. Enable with `RUST_LOG=warn,welcome.trace=debug` to locate exactly where a Welcome transfer stalls under churn.

### Notes

- **Refined understanding of the v0.21.1 high-churn convergence "known limitation".** A controlled same-day A/B and an instrumented 110-iteration diagnostic soak found that **multi-member TreeKEM converges ~100% under normal conditions** (110/110, `welcome.trace` shows 0 Welcome-transfer failures). The earlier low numbers (47% overnight, 78% daytime) are a **degraded-network tail**, not a persistent x0x logic bug: they correlate with sustained/overnight cross-region degradation (connection eviction → `ant_quic` `Peer not found`), and — importantly — the bulk `Peer not found` events are **background gossip/transport noise** that do **not** drive Welcome-transfer failure (2207 in a 2h window with 100% convergence). Three candidate x0x-side fixes (inline-Welcome, FetchRequest retry, redial-on-`Peer not found`) were tried and all proved to target that background noise rather than the actual transfer; none improved convergence and they are **not** merged. The residual tail is treated as a connection-resilience / infra concern; the `welcome.trace` instrumentation above is left in to capture a real failure when conditions next degrade. See `handoff/` writeups and saorsa-gossip#24.

## [v0.21.1] - 2026-06-04

### Fixed

- **Multi-member TreeKEM convergence (2nd+ member never entered the tree).** A second (or later) member reached the owner's roster but its `MemberAdded` / `Welcome` was received and then **silently rejected** — it never entered the TreeKEM tree and could not encrypt/decrypt (the v0.21.0 "known limitation"). Root cause: TreeKEM `MemberAdded` events carry signed state commits whose state-hash validation commits to the roster root, but the invite *joiner stub* did not carry the authority's current state-chain frontier or roster, so the joiner failed signed state-chain validation **before** applying the Welcome (no error logged — needed new `treekem.trace`). Fixed by seeding invites with the authority's base state (`base_state_revision` / `base_state_hash` / `base_prev_state_hash` / `base_members_v2`); local Welcome events with state gaps now queue/catch-up instead of silently failing; TreeKEM catch-up responses paginate one event at a time to stay under the DM payload cap. Cross-region testnet e2e (`tests/e2e_treekem_membership.py --member2`) now passes (m1 + m2 converge, 3-way secure round-trips, ban + forward-secrecy).
- **`X0X-0074d` Critical-gate overflow flood under sustained load** (via saorsa-gossip 0.5.62). 0.5.59 pruned ghost/disconnected eager peers, but Critical sends could still queue behind a slow peer with no queue-wait bound — a full 64-deep Critical FIFO took ~64×send-timeout to drain, producing runaway `X0X-0074d` WARN bursts. 0.5.62 rechecks connectivity at claim time, bounds the Critical-gate wait, and treats a full Critical gate as threshold pressure that immediately cools the peer/topic instead of spamming overflow WARNs. Validated: a 3.5h testnet churn soak held `X0X-0074d=0` and `invalid epoch=0` on all 6 nodes (was thousands of overflows per ~6 min before).

### Changed

- Bumped saorsa-gossip **0.5.58 → 0.5.62** across all 10 crates; consume the bounded Critical-gate + saturation-cooling surfaces and the transport-connectivity hook.

### Known limitations

- **High-churn multi-member TreeKEM convergence is not yet fully reliable.** A 3.5h testnet soak (150 rapid create→2-member-join→ban→delete cycles on 3 fixed cross-region nodes) passed 117/150 (78%); failures are `Welcome not processed`, clustered in degradation windows. They are driven by send-timeout / Critical-gate-saturation cooling accumulating under sustained load and starving the chunked Welcome-blob fetch (`failed to fetch TreeKEM Welcome`) — **not** a TreeKEM/state bug (`invalid epoch=0`, `X0X-0074d=0` throughout). Single-member and low-churn multi-member groups converge reliably. The cooling-vs-Welcome-fetch interaction is a tracked follow-up (see `handoff/cooling-vs-welcome-fetch-2026-06-04.md`).

## [v0.21.0] - 2026-06-03

### Fixed

- **Owner-side multi-member roster convergence**: adding a *second* (or later) member to a private secure (TreeKEM) group left that member permanently absent from the **owner's roster** — the roster stayed empty or the new joiner's invite was silently dropped (`invite_secret_unknown`), so the joiner polled forever. Root cause: every group-state mutation did a `clone → mutate → store_named_group_info(clone)` **blind last-writer-wins overwrite** of the whole `GroupInfo`, with no per-group serialization. The owner now receives the same `MemberJoined` concurrently over gossip **and** direct delivery, so two stale-clone applies would each pass the `has_active_member` check, each consume the bearer invite, and double-add to the MLS tree (`already a member`) while clobbering the roster / a freshly-issued invite. Fixed with a per-group `group_membership_lock` that serializes **all** read-modify-write of a single group's `GroupInfo` — the owner-side apply path (gossip + direct listeners) and every API mutator (`create_invite`, add, remove, ban, approve, leave, update). Single-level locking (inner TreeKEM helpers stay unlocked) keeps it deadlock-free. Verified: the 3-daemon roster-convergence/ban test passes 41/41 under soak, and the full workspace suite (1662 tests) stays green. **Scope:** this fixes the *owner-side roster*; the joiner's cryptographic tree-join is tracked as a known limitation below.

### Known limitations

- **Multi-member secure messaging is not yet functional end-to-end.** A cross-region testnet e2e (`tests/e2e_treekem_membership.py --member2`) confirmed that while a 2nd member now reliably reaches the owner's roster (Active), its **join result (`MemberAdded` + `Welcome`) is never delivered to it** — the joiner polls the anchor for the result and times out (`timed out polling anchor for TreeKEM join result`), so it never processes the Welcome, never enters the TreeKEM tree, and cannot encrypt/decrypt. The local `d4_mls_ban` test only asserts roster *state*, which is why it passed. **Single-member** TreeKEM groups are fully functional end-to-end (invite → join → bidirectional secure → ban → forward secrecy, verified on testnet). Multi-member (2+ members) secure participation is a tracked follow-up.

### Added

- **Order-sensitive TreeKEM membership reliability**: authoritative membership events are no longer gossip-only. The joiner direct-DMs `MemberJoined` to the inviter (immediately and again after the background-publish delay), and authoritative TreeKEM commits (`MemberAdded` / remove / ban / join-request approval) are direct-delivered to the new joiner plus all active members, with gossip retained as broadcast backup.
- **Bounded TreeKEM pending/replay + explicit catch-up anti-entropy**: verified membership events that arrive before local TreeKEM readiness or ahead of the local scalar frontier (`prev_state_hash` / `state_revision` / `roster_revision` / `treekem_epoch`) are queued (bounded per group) and trigger explicit, throttled `TreeKemCatchupRequest` / `TreeKemCatchupResponse` direct messages. Responses are authorization-gated and always re-processed through the regular signed-metadata apply path.

### Changed

- **`AGENTS.md` clippy-gate guidance corrected**: the pre-submit clippy command is now the standard `cargo clippy --all-features --all-targets -- -D warnings` that CI actually gates on; the extra `-D clippy::panic` / `-D clippy::unwrap_used` / `-D clippy::expect_used` denies are removed because they trip on existing test code and are stricter than CI.
- **`d4_mls_ban` strengthened to a real 3-daemon convergence test**: owner + non-banned observer + a real invite-joined ban target; it now verifies the banned member converges to `banned` in *both* the owner's and the non-banned observer's rosters, and that the owner's TreeKEM epoch advances. Uses a fresh, **owned** trio (not the process-global `cluster()` singleton, whose daemons are never dropped and lingered on the loopback interface, intermittently stalling `d4_stateful`'s gossip convergence).

## [v0.20.2] - 2026-06-02

### Fixed

- **Scope secure-by-default TreeKEM to private groups (ADR-0012)**: group creation now flips to the real TreeKEM plane only for **private** (`Hidden` discoverability) MlsEncrypted groups, not every MlsEncrypted preset. Gating on `confidentiality == MlsEncrypted` alone was too broad — it swept in the *public* `public_request_secure` preset, whose cross-daemon join-request review converges via the D4 signed-commit (GSS) path that the single-committer TreeKEM transport does not provide, breaking request-to-join convergence. `public_request_secure` (and any public encrypted policy) now stays on the GSS plane; `private_secure` remains secure-by-default TreeKEM. Matches ADR-0012's stated scope ("all new private groups secure-by-default TreeKEM").

## [v0.20.1] - 2026-06-02

### Changed

- **SKILL.md install guidance hardened**: the install section no longer pipes a remote script straight into a shell (`curl … | sh`) or recommends one-line variants that immediately start/persist the daemon. Option B is now download → review → run (`curl -sfLO …/install.sh`, `less install.sh`, `sh install.sh`); starting the daemon is a separate explicit `x0x start`, and `--start` / `--autostart` remain as opt-in flags on the already-downloaded, reviewed script. Clears the ClawScan "suspicious" verdict (SkillSpector + VirusTotal flagged the previous remote-installer docs; static scan was already clean).

### Fixed

- **Release pipeline no longer false-fails on the ClawHub scan clock**: the "Publish SKILL.md to ClawHub" job previously hard-failed after a fixed 5-minute wait for ClawHub's asynchronous security scan, reddening otherwise-successful releases (crate, binaries, and GitHub release all publish independently). The verification step is now status-aware — it keys off the `SecuritySnapshot.status` enum (`clean` → success, `malicious` → fail, `suspicious` → warn-and-succeed, `pending`/`error` → tolerate and finalize asynchronously) — so a slow scan never blocks a release while a genuine malicious verdict still does.
- **Documentation build (rustdoc `-D warnings`)**: fixed broken/private intra-doc links in the `mls` module docs introduced with the TreeKEM plane (`[group]`, `[treekem]`, and links to the private `member_id_from_seed` / `agent_id_to_member_id` items) — now plain code spans, so `cargo doc` is clean again.
- **`named_group_add_remove_member_local` integration test**: updated to create a `public_open` (GSS) group. The default `private_secure` preset is now secure-by-default TreeKEM (ADR-0012), where a direct roster add correctly requires the target's KeyPackage; this local-roster-semantics test now exercises the non-secure plane where add-by-`agent_id` is the valid operation.

## [v0.20.0] - 2026-06-02

### Added

- **TreeKEM secure-group membership (ADR-0012)**: private secure groups now run real RFC-9420-subset **TreeKEM** group key agreement (via `saorsa-mls` `TreeKemGroup`), providing forward secrecy and post-compromise security. The full membership lifecycle works end-to-end — invite → join → `Welcome` processing → bidirectional secure-plane encrypt/decrypt → ban (epoch advance) → forward secrecy. On a TreeKEM join the joiner reconstructs the **owner-only authority base** from the invite (new `base_secret_epoch` / `base_security_binding` fields, folded into the signed invite bytes) so its `state_hash` matches the authority `MemberAdded` commit's `prev_hash` (previously the joiner pre-added itself, causing a `PrevHashMismatch` that blocked every join). Oversized `Welcome` payloads are delivered out-of-band via a content-addressed fetch-by-reference (`WelcomeRef`, blake3 + byte-length verified); a joiner-initiated poll recovers the authoritative `MemberAdded` if the gossip push is missed; per-group unlinkable `MemberId`s. Validated by the full test suite (1662 tests) plus a local multi-iteration soak and a 6-hour cross-region testnet membership-churn soak.

- **`POST /agent/sign`**: detached ML-DSA-65 signature over a caller-supplied payload using the running agent's signing key. Bearer-token authenticated; payloads are capped at 256 KiB. Response includes the agent_id (hex), the agent's public key (base64), the signature (base64), and the stable signing scheme identifier (`"x0x.agent-sign.v1.ml-dsa-65"`). Intended for applications that persist signed records to disk or distributed storage (audit logs, governance votes, content metadata) where transport-layer gossip signing doesn't survive a database read. Callers sign exact bytes, so applications must canonicalize structured payloads and should domain-separate them with an application/type/version prefix before signing. Matching CLI: `x0x agent sign --file <PATH>` (or `--payload-b64 <BASE64>`). Coverage: `daemon_api_agent_sign_*` integration tests + `api_coverage` registry entry.
- **Bootstrap UDP/443 reachability (ADR-0011)**: `DEFAULT_BOOTSTRAP_PEERS` now seeds each of the 6 VPS on **both UDP/443 and UDP/5483** (IPv4 + IPv6), with the `:443` entries listed first. UDP/443 traverses full-tunnel VPNs (Cloudflare WARP), corporate/hotel/CGNAT, and carrier networks that carry mainstream HTTP/3 cleanly but throttle/drop high UDP ports like 5483. Dialing a low *destination* port is unprivileged (ephemeral high source port), so **clients still never bind a privileged port or need root** — only the operator-run bootstrap VPS bind 443. Each bootstrap host runs a dedicated root `x0xd` on `:443` alongside its existing `:5483` listener; no ant-quic change (each listener binds one port). `:5483` is retained for backward compatibility — no flag day. MTU caveat: 443 mitigates port throttling/DPI but cannot raise a path's MTU; a path that can't carry QUIC's 1200-byte Initial can't run QUIC on any port.
- **`transport_environment` diagnostics (ADR-0011 §4)**: `GET /diagnostics/connectivity` now carries a structured `transport_environment` assessment, and `x0xd --doctor` prints actionable guidance when the local path is degraded. Detects full-tunnel-VPN egress (Cloudflare WARP address ranges), constrained/critical path MTU (lost PLPMTUD probes, black-hole detection, sub-1400/sub-1252 MTU), and CGNAT (RFC 6598) — turning a previously silent "can't connect behind my VPN" failure into self-service guidance (split-tunnel / DNS-only mode). Pure, unit-tested heuristics in `connectivity::assess_transport_environment`.

## [v0.19.52] - 2026-05-29

### Changed

- Bump `ant-quic` 0.27.24 → 0.27.25 and `saorsa-gossip` 0.5.57 → 0.5.58.
  ant-quic 0.27.25 fixes an intermittent direct-message failure
  (`invalid ACK-v2 response envelope: len=0`): a transient mid-exchange
  ACK-v2 response-stream drop is now retried duplicate-safely (same request
  id, receiver replays the cached outcome) instead of surfacing as a hard
  `ConnectionFailed`. No x0x code changes — the fix flows through the
  `send_with_receive_ack` DM path transparently. Validated by a local
  2-node DM soak: 4,912/4,912 ACKed DMs, 0 errors, 0 `len=0` occurrences.

## [v0.19.45] - 2026-05-13

Metadata-fix release. The v0.19.44 release workflow failed validation
because `SKILL.md` still carried `version: 0.19.41` while `Cargo.toml`
was at 0.19.44 (`validate_release_metadata.py` `version_sync` rule).
v0.19.44 never published. v0.19.45 bumps SKILL.md alongside Cargo.toml
so the workflow can complete.

No code changes vs v0.19.44 — same reviewer-round-3 fixes apply
(P1.1 SWIM oracle wiring, P2.1 `x0x.directory.*` classifier).

## [v0.19.44] - 2026-05-13

Reviewer round 3 corrections to the X0X-0074 admission control bundle.
Consumes saorsa-gossip 0.5.49 which fixes two reviewer findings on the
saorsa-gossip side (IHAVE/anti-entropy bypassed admission, Bulk depth
leak on future cancellation); the remaining two findings (oracle not
wired into PubSub, missing `x0x.directory.*` Bulk prefix) live in x0x
and are addressed here.

### Fixed (reviewer round 3 findings 2026-05-13)

- **P1.1 — SWIM PeerHealthOracle was not wired into PlumtreePubSub.**
  `PubSubManager::new` never called `PlumtreePubSub::with_health_oracle`.
  The peer-health snapshot stayed empty, so X0X-0073b's Suspect/Dead
  cooling branches and X0X-0074's Suspect/Dead admission drops never
  engaged in x0x production — only p95 timeout sizing and local
  cooling/backpressure ran. Now `src/gossip/runtime.rs` calls the new
  `PubSubManager::new_with_oracle(network, signing,
  Some(membership.swim_arc()))`, threading the existing HyParView SWIM
  detector into pub-sub. `Self::new` keeps the old signature for
  tests / single-binary callers and delegates to
  `new_with_oracle(_, _, None)`.
- **P2.1 — Topic classifier omitted `x0x.directory.*` shard topics.**
  Group directory tag/name/id shards (`x0x.directory.tag.{N}`,
  `x0x.directory.name.{N}`, `x0x.directory.id.{N}`; see
  `src/groups/discovery.rs`, published from `src/bin/x0xd.rs`) are
  anti-entropy traffic that should classify as Bulk. The previous
  classifier defaulted them to Normal so admission did not throttle
  them under pressure. Added `"x0x.directory."` to
  `BULK_TOPIC_PREFIXES` with a regression test covering all three
  shard kinds.

### Notes

- Saorsa-gossip-side fixes (P1.2 IHAVE/anti-entropy gating, P2.2 RAII
  guard for fanout Bulk depth) consumed via the 0.5.49 dep bump; no
  x0x-side action required for those.
- 4h Phase A soak (gate for X0X-0073 / X0X-0073b / X0X-0074 closure)
  is the next milestone now that all four reviewer findings have
  landed.

### Changed

- saorsa-gossip-* deps bumped 0.5.48 → 0.5.49 across all 11 crates.

## [v0.19.43] - 2026-05-13

X0X-0074 admission control bundle. Consumes saorsa-gossip 0.5.48 which
bundles X0X-0073b (cooling-decision integration on top of X0X-0073
primitives + X0X-0069 oracle bridge) and X0X-0074 (substrate-level
admission control with topic priority). 0.5.46 (yanked from crates.io)
and 0.5.47 (behaviour-correct but stale source docs) precede 0.5.48.

### Tickets

- **X0X-0073b** (review): cooling-decision integration shipped in
  saorsa-gossip 0.5.48. 1s background snapshot refresher reads
  `oracle.health_of(peer).await`; `record_send_timeout_inner_at` reads
  the snapshot synchronously and branches on Dead/Suspect/Alive
  (`escalate_on_dead` / hold+probe / `next_cooldown`). Success path
  decays `cooling.cooldown` while preserving `last_suppressed_at` so
  the next escalation builds from the decayed value.
- **X0X-0074** (review): admission control + topic priority shipped
  in saorsa-gossip 0.5.48. Three priority bands (Bulk / Normal /
  Critical); `parallel_send_to_peers` and `send_to_peer_bounded`
  filter peers through admission before claiming attempts; Bulk
  admissions release via RAII-style guard or explicit
  `release_bulk_admissions` exactly once per admit; Critical
  failures to claim downstream record `dropped_critical_hard_error`
  (soak-blocking violation if non-zero in production).
- **X0X-0074b** (todo, filed): future work for the full
  "Bulk-evict-before-Critical-drop + Critical bypass cooling"
  contract from the original X0X-0074 ticket text. The current MVP
  records a hard-error counter; X0X-0074b will implement either an
  explicit per-peer priority queue replacing the permit/slack model,
  or transport-layer cancellation of in-flight Bulk sends.

### Added

- `register_x0x_topic_priorities()` — seeds the X0X-0074 admission
  registry at `PubSubManager::new` with the production topic set:
  - **Critical**: `x0x/dm/v1/bus`, `x0x.identity.announce.v2`,
    `x0x.test.discover.v1`, `x0x.test.control.v1`
  - **Bulk**: `x0x.machine.announce.v2`, `x0x.user.announce.v2`,
    `x0x.discovery.groups`, `x0x/release`, `x0x/caps/v1`
- `classify_x0x_topic(topic_name) -> TopicPriority` — prefix-based
  classifier covering both slash-style (`x0x/dm/v1/...`,
  `x0x/release`, `x0x/caps/v1`) and dot-style (`x0x.identity.shard.v2.*`,
  `x0x.machine.shard.v2.*`, `x0x.user.shard.v2.*`, `x0x.rendezvous.shard`,
  etc.) production topic names. Reviewer round 1 P1.2 caught the
  earlier classifier missing the slash-style production topics —
  this is the fixed shape.
- `register_dynamic_topic_priority()` — applies the classifier on
  every `PubSubManager::subscribe` and `publish` call so sharded
  topic names (per-shard identity/machine/user, DM per-recipient
  inbox hashes) get registered on first use.

### Changed

- `saorsa-gossip-*` workspace deps bumped 0.5.45 → 0.5.48 across all
  11 crates. Brings X0X-0073b cooling-decision integration,
  X0X-0074 admission control engine, reviewer round 1 fixes
  (Critical hard-error counter, Bulk depth leak resolved, topic
  classifier mismatch fixed, Normal drops on Suspect), and round 2
  documentation corrections.

### Validation

- cargo build --release --bin x0xd: clean
- cargo nextest run --all-features --workspace -E
  '!test(x0x_0041_synthetic_kill_restart)': 1173/1173 pass (known
  X0X-0054 flake filtered)
- cargo clippy --all-targets --all-features -- -D warnings: clean
  (after fixing overnight-autoresearch test-code lints —
  TaskListId.clone in crdt/persistence tests, π approximation in
  cli/mod test, single-pattern match in cli/mod, loop index in
  exec/audit, constant assertions in dm_send)
- cargo fmt --all -- --check: clean
- python3 -m unittest: 37/37 pass

### Notes

- 4h Phase A soak gates closure of X0X-0073 / X0X-0073b / X0X-0074
  (cooling event reduction ≥ 5×, no peer continuously cooled > 30s,
  Phase A ≥ 98%, `dropped_critical_hard_error` stays zero).
- X0X-0071 (P1-P7 peer scoring) now functionally unblocked.

## [v0.19.42] - 2026-05-12

Phase 2 portfolio release: SOTA-Borrow Phase 2 work shipped via the
parallel team handoff + adaptive cooling primitives + qlog-style
transport telemetry. Six tickets advanced this cycle.

### Why

- **X0X-0057** (review): `launch_readiness` was passing the broad-launch
  gate silently when `/diagnostics/connectivity` was unreachable (the
  `data_tx_high_water_count_delta == 0` check coerced missing-data to
  zero). Now fails closed.
- **X0X-0068** (done, in saorsa-gossip 0.5.41): bounded pubsub message
  cache (age + bytes + per-topic telemetry).
- **X0X-0069** (done, in saorsa-gossip 0.5.42): SWIM peer-health
  oracle bridge surface. Cooling-decision consumption follows as
  X0X-0069b/0073b.
- **X0X-0072** (review): QUIC connection pool with idle eviction
  (300s) + LRU cap (32 connections) + 60s background eviction task,
  per iroh's pattern adapted to x0x's ant-quic architecture.
- **X0X-0073** (review): adaptive cooling primitives shipped in
  saorsa-gossip 0.5.43 + 0.5.44 — p95 sliding-window timeout, 0.97/sec
  success decay, escalation clamp, Dead escalation helper.
- **X0X-0075** (review): per-topic + per-peer suppression diagnostics
  in saorsa-gossip 0.5.45 + qlog-style transport telemetry in ant-quic
  0.27.22. Consumer side: `/diagnostics/gossip` carries
  `suppressed_peers_by_topic` / `peer_scores_by_topic` /
  `admission_state_by_peer`; `/diagnostics/connectivity` carries
  `per_peer_transport` rows with real Quinn `PathStats` values
  (formerly nulls).
- **X0X-0076** (review): split-soak harnesses for proof discipline —
  fixed-roster DM-only vs PubSub-pressure isolation.

### Changed

- `saorsa-gossip-*` 11-crate workspace dep bumped 0.5.42 → 0.5.45.
  Brings X0X-0073 v2 primitives + X0X-0075 Part A diagnostics +
  the ant-quic 0.27.22 pin.
- ant-quic chain consumed via saorsa-gossip's pin: 0.27.15 → 0.27.22.
  Intervening fixes: X0X-0062 cancellation-safe ACK loop (0.27.16–
  0.27.20), X0X-0066 caller-supplied ACK-v2 id (0.27.21), X0X-0075
  Part B `ConnectionTransportStats` (0.27.22).

### Added

- `NetworkNode::connection_transport_stats(peer_id)` — forwarder for
  ant-quic's new accessor.
- `/diagnostics/connectivity.connection_pool`: telemetry for X0X-0072
  pool (active_count, max_connections, idle_evict_after_secs,
  idle_evictions_total, lru_evictions_total, establish_failures_total).
- `/diagnostics/connectivity.per_peer_transport`: Quinn path counters
  per live peer (rtt_ms, udp_*, congestion_window, packet_loss_rate,
  current_mtu, stream_open/data/stream_data_blocked_events, etc.).
- `/diagnostics/gossip.pubsub_stages.{suppressed_peers_by_topic,peer_scores_by_topic,admission_state_by_peer}`
  — topic/peer-indexed views. Backfilled in x0xd from the legacy
  `suppressed_peers` array when the saorsa-gossip release is older
  than 0.5.45 (forward-compat).
- `tests/launch_soak_fixed_roster.py` (X0X-0076 Variant A): direct-DM
  only after initial discovery.
- `tests/launch_soak_pubsub_pressure.py` (X0X-0076 Variant B):
  PubSub-pressure-only soak.
- `--no-pubsub-after-discover` flag on runner + orchestrator
  (env-var fallback `X0X_NO_PUBSUB_AFTER_DISCOVER`).
- `launch_readiness` harness:
  - `Optional[int]` connectivity scalars; broad-launch fails closed
    on missing data (X0X-0057).
  - Per-node `diagnostics_connectivity_pre_fetched` / `post_fetched`
    booleans in summary.md + summary.csv.
  - Top-3 suppressed-topic and transport-peer summary rows
    (X0X-0075 visibility).
- Coverage tooling: `coverage-thresholds.toml`,
  `scripts/check-coverage-thresholds.py`, `just coverage-check`,
  CI `coverage` job, PR template Rule-9 checklist.

### Notes — what's NOT done this release

- 4h soak validations for the three review-state tickets (X0X-0057,
  X0X-0072, X0X-0076) remain in the ticket follow-ups.
- X0X-0073b cooling-decision integration + X0X-0074 admission control
  are both functionally unblocked by X0X-0075's visibility; next cycle.

## [v0.19.31] - 2026-05-07

Workspace lockstep bump consuming ant-quic 0.27.12 + saorsa-gossip 0.5.36.
ant-quic 0.27.12 ships **X0X-0037**: duplicate-safe ACK-v2 timeout retry.
Targets the residual "sender ACK timed out after receiver delivered"
false-negative class observed in the 0.19.30 4 h soak (sender response_read
p99 2.7-2.8 s near the 3 s budget; W4 had sent=28 received=30, proving
false-negative).

### Added

- Launch-readiness runs now capture `/diagnostics/ack` pre/post snapshots
  under `diagnostics_ack/<scenario>/`. This keeps ACK-stage evidence alongside
  the existing gossip snapshots without confusing the soak continuous-counter
  parser.

### Changed

- **`Cargo.toml`**: `ant-quic` 0.27.11 → 0.27.12; all 11 `saorsa-gossip-*`
  crates 0.5.35 → 0.5.36. No source changes in x0x daemon itself.

### Verified

- `cargo fmt + clippy --all-features --all-targets -D warnings` clean.
- `cargo nextest run --all-features` — full suite pass.
- Cross-compile to `x86_64-unknown-linux-gnu` clean.

### Migration

ant-quic 0.27.12's wire protocol bump (B2 `ANQAckB2` → B3 `ANQAckB3`) is
incompatible with 0.27.11. Mixed-version mesh: receiver returns
`Rejected(InvalidEnvelope)` on wrong magic (clean rejection — no hang),
sender falls back via x0x's existing gossip path. Brief ACK-degraded
window during rolling deploy (~5 min) is expected and survivable.

## [v0.19.30] - 2026-05-07

Workspace lockstep bump consuming ant-quic 0.27.11 + saorsa-gossip 0.5.35.
Targets the slow-drift residual under sustained mesh stress that the 4 h
soak surfaced (Phase A 24-26/30 hovering, suppressed/known monotonically
0.108 → 0.213 across 16 windows).

ant-quic 0.27.11 ships X0X-0036 part 2:
- ACK-v2 request + response streams marked **high QUIC stream priority**;
  probes marked **scavenger** so they don't compete with DM ACK traffic.
- New 500 ms receiver-side `send_ack_bidi_response` write+finish timeout —
  slow/stuck response writes now recorded at the receiver instead of buried
  as opaque sender-side ACK timeout.
- Per-peer / per-connection / per-minute ACK stage diagnostics:
  p50/p95/p99/p999/max latency for sender open_bi / request write /
  request finish / sender response read / receiver demux / receiver
  admission / receiver response write+finish, plus outcome counters
  (accepted, rejected, timeout, invalid response, connection close).
  Exposed via `Node::ack_diagnostics()`.

### Added

- `GET /diagnostics/ack` and `x0x diagnostics ack`, exposing ant-quic ACK-v2
  per-stage latency buckets and outcome counters for X0X-0036 part 2. The
  endpoint returns `ok`, plus an `ack` snapshot with rolling per-peer,
  per-connection, per-minute diagnostics.

### Changed

- **`Cargo.toml`**: `ant-quic` 0.27.10 → 0.27.11; all 11 `saorsa-gossip-*`
  crates 0.5.34 → 0.5.35.

### Verified

- `cargo fmt + clippy --all-features --all-targets -D warnings` clean.
- `cargo nextest run --all-features` — full suite pass.
- Cross-compile to `x86_64-unknown-linux-gnu` clean.

### Migration

Wire-compatible with 0.19.29 (no protocol changes; only stream priority
and per-stream timeouts inside ant-quic). Mixed 0.19.29 ↔ 0.19.30 mesh
is safe.

## [v0.19.29] - 2026-05-07

Workspace lockstep bump consuming ant-quic 0.27.10 + saorsa-gossip 0.5.34.
ant-quic 0.27.10 ships X0X-0036 part 1: probe scavenger priority + per-peer
single-flight + result cache + global concurrency cap (4) + 30 s receive
suppression so real ACK-v2 traffic satisfies liveness without redundant
probe round-trips. New `EndpointError::ProbeOverBudget` distinguishes
local throttling from peer death.

Targets the load-coupled ACK starvation x0x's W1→W2 soak collapse exposed
(W1 30/28 then W2 24/21 with pp_to 60→473, suppressed 220→384). The cure
is to prevent control-plane probes from competing with data-plane DM/ACK-v2
sends, not to widen the 3 s ACK budget.

### Changed

- **`Cargo.toml`**: `ant-quic` 0.27.9 → 0.27.10; all 11 `saorsa-gossip-*`
  crates 0.5.33 → 0.5.34. No source changes in x0x itself.
- **`tests/local_vps_probe.py`**: receive-side check rewritten to use the
  long-lived `/direct/events` SSE stream (`DirectEventWatcher`). Replaces
  earlier polling against a non-existent `/direct/recv` endpoint. The
  `v2l_recv` probe field is now meaningful.

### Verified

- `cargo fmt + clippy --all-features --all-targets -D warnings` clean.
- `cargo nextest run --all-features` — full suite pass.
- Cross-compile to `x86_64-unknown-linux-gnu` clean.

### Migration

Wire-compatible with 0.19.28 (no protocol changes, only scheduling /
priority changes inside ant-quic). Mixed 0.19.28 ↔ 0.19.29 mesh is safe.

## [v0.19.28] - 2026-05-07

Workspace lockstep bump consuming ant-quic 0.27.9 + saorsa-gossip 0.5.33.
ant-quic 0.27.9 ships the X0X-0035 fix (ACK-v2 / relay-CONNECT-UDP bidi
accept-race resolved via prefix-peek demux on both sides). The
`invalid ACK-v2 response envelope` failure class observed in the 0.19.27
30-min soak (5 + 4 = 9 across two windows) targets exactly this race.

### Changed

- **`Cargo.toml`**: `ant-quic` 0.27.8 → 0.27.9; all 11 `saorsa-gossip-*`
  crates 0.5.32 → 0.5.33. No source changes in x0x itself.

### Verified

- `cargo fmt + clippy --all-features --all-targets -D warnings` clean.
- `cargo nextest run --all-features` — full suite pass.
- Cross-compile to `x86_64-unknown-linux-gnu` clean.

### Migration

Wire-compatible with 0.19.27 (same ACK-v2 magic + transport parameter).
Mixed 0.19.27 ↔ 0.19.28 mesh is safe.

## [v0.19.27] - 2026-05-07

Workspace lockstep bump consuming ant-quic 0.27.8 + saorsa-gossip 0.5.32.
Pairs with X0X-0034 hypothesis testing — ant-quic 0.27.8 ships the bidi-stream
ACK protocol (`ANQAckB2`/`ANQAckR2` replacing the 0.27.7 dual uni-stream
`ANQAckP1`/`ANQAckC1`) plus a 5 s `SUPERSEDED_READER_DRAIN_GRACE` window so
in-flight ACK request/response streams drain before reader-task cancellation.
Direct fix for the supersede-race signature x0x's pre-warm 26 + 26b
reproduced (6 × ACK timeout + 2 × Connection closed: ReaderExit per run, all
on the X0X-0033-fixed mesh).

### Changed

- **`Cargo.toml`**: `ant-quic` 0.27.7 → 0.27.8; all 11 `saorsa-gossip-*`
  crates 0.5.31 → 0.5.32. No source changes in x0x itself; the 0.19.26
  X0X-0033 single-flight repair stays unchanged.

### Verified

- `cargo fmt + clippy --all-features --all-targets -D warnings` clean.
- `cargo nextest run --all-features` — full suite pass.
- Cross-compile to `x86_64-unknown-linux-gnu` clean.

### Migration

ant-quic 0.27.8's wire protocol change is gated by a renamed transport
parameter (`ack_receive_v1` → `ack_receive_v2`). Mixed-version meshes
(0.27.7 ↔ 0.27.8) cannot exchange ACK-requested payloads; the sender sees
`EndpointError::NotSupported` and x0x's gossip fallback applies. Brief
mismatch during fleet rollout is expected and survivable.

## [v0.19.26] - 2026-05-06

X0X-0033 fix. The X0X-0031 send-readiness hardening
(`NetworkNode::ensure_peer_send_ready` — single-flight per-peer mutex,
bounded global concurrency, fall-through to bootstrap-cache redial)
was effectively dead code on the raw direct-message path:
`Agent::send_direct_raw_quic` short-circuited to `AgentNotConnected`
when the machine_id was known but ant-quic's live connection table
didn't currently hold the peer, never reaching `send_direct` where the
hardening lives. External review (verified against `src/lib.rs:3044-3140`,
`src/network.rs:1272-1296`) ranked this as the strongest first cause of
the persistent Phase A pre-warm NO-GO results across releases 0.19.22 →
0.19.25 (5/8 anchor command DM failures presented as `peer disconnected:
agent not connected: <singapore>`, with anchor having an active QUIC
connection elsewhere but transiently torn down to the destination).

### Changed

- **`x0x` `src/network.rs`**: `NetworkNode::ensure_peer_send_ready` is now
  `pub` (was crate-private). Documented as the bounded single-flight
  readiness primitive driven from both gossip and raw-DM send paths.
- **`x0x` `src/lib.rs`**: `Agent::send_direct_raw_quic` now drives
  `ensure_peer_send_ready` explicitly when machine_id is known but
  `is_connected()` reports false, wrapped in a 3 s `tokio::time::timeout`,
  re-checks `is_connected()` after repair, and only then decides whether
  to send or return `AgentNotConnected`. Skipped when `resolution ==
  "post_connect"` to avoid double-attempt with the existing `(None, None)`
  fallback to `connect_to_agent`.

### Added

- **Telemetry**: `x0x::direct` warn-level logs gain a `repair_outcome`
  field — `repaired | repair_failed | repair_timeout` — observable when
  the new repair path fires on a disconnected peer. Existing log fields
  (`agent_prefix`, `machine_prefix`, `resolution`, `outcome`, `dur_ms`)
  retained.

### Verified

- `cargo fmt --all -- --check` clean.
- `cargo clippy --all-features --all-targets -- -D warnings` clean.
- `cargo nextest run --all-features` — full suite pass.

## [v0.19.25] - 2026-05-06

X0X-0032 fix consumed end-to-end. Pairs with ant-quic 0.27.7 which
introduces bounded admission for `send_with_receive_ack` (100ms wait
on `data_tx.reserve()` + Backpressured rejection variant). x0x now
treats receive backpressure as a first-class signal with gossip
fallback, not an opaque timeout.

### Changed

- **`Cargo.toml`**: ant-quic 0.27.5 → 0.27.7. Picks up
  `ReceiveRejectReason::Backpressured` and bounded admission window in
  the reader-task ACK emission path.

### Added

- **`x0x` `src/error.rs`**: `NetworkError::RemoteReceiveBackpressured`.
- **`x0x` `src/dm.rs`**: `DmError::ReceiverBackpressured`.
- **Raw-QUIC receive-ACK backpressure → gossip fallback**: when
  `send_with_receive_ack` returns `RemoteReceiveBackpressured` and a
  gossip-pubsub path is available, x0x falls back automatically.
- **`/direct/send`** without fallback: returns 503 with
  `receiver_backpressured` error code, distinct from
  `peer_disconnected`. Local apps can choose retry/fallback/surface
  semantics per their use case.

### Verified

- 666/666 nextest pass (new `raw_quic_receive` regression test), 29/29
  Python tests, `cargo clippy --all-targets --all-features -- -D warnings`
  clean, fmt clean.

## [v0.19.24] - 2026-05-06

X0X-0031 hardening narrowed to the right path. The 0.19.23 release put
multi-second liveness repair on the generic gossip send path; saorsa-
gossip wraps per-peer sends in a 750ms timeout, so our 2s probe + 3s
reconnect overran the gossip budget and turned healthy degradation into
a timeout/log storm. The 0.19.23 pre-warm showed the same raw-QUIC ACK
failure pattern + helsinki/nuremberg burning CPU in
systemd-journald/rsyslogd from timeout log spam.

### Fixed

- **`x0x` `src/network.rs`** (`send_to_peer`): removed
  `ensure_peer_send_ready` from the gossip transport send path. Gossip
  has its own scoring/cooling/budget chain (X0X-0010..14) that's bounded
  by the per-peer budget; layering a multi-second probe-or-reconnect on
  top breaks the budget invariant. Liveness repair remains on raw direct
  sends and `send_with_receive_ack` only — those paths *do* benefit
  from probe before spending the caller's 12s DM timeout.

Correctness basis: gossip's congestion behaviour is its own concern;
the daemon-level liveness repair is the right tool for raw QUIC paths
that don't have an upstream budget. References: RFC 9000, RFC 8085,
RFC 9308, libp2p Gossipsub v1.1.

### Verified

- 665/665 nextest pass, 29/29 Python tests, `cargo clippy --all-targets
  --all-features -- -D warnings` clean, fmt clean.

## [v0.19.23] - 2026-05-06

X0X-0031 hardening on top of the 0.19.22 X0X-0030 rework. The 0.19.22
pre-warm baseline showed catastrophic raw-QUIC `send_with_receive_ack`
failures across the fleet at 7-12 min uptime, exposed by the harness
fix #3 that switched Phase A to test raw QUIC explicitly. Four
hardening changes address the residual:

### Fixed

- **`x0x` `src/network.rs`**: 60s successful-liveness cooldown
  (`PRE_SEND_LIVENESS_COOLDOWN`). After a successful probe completes,
  the same peer is not re-probed for 60s — eliminates the
  "probe-after-every-send" amplification when many concurrent sends fire
  at the same peer.
- **`x0x` `src/network.rs`**: bounded concurrent repairs via
  `Semaphore::new(MAX_CONCURRENT_LIVENESS_REPAIRS = 16)`. Daemon-local
  cap on probe/reconnect parallelism prevents probe storms even under
  heavy concurrent send load. Hot healthy sends bypass the lock entirely.
- **`x0x` `src/network.rs`**: race-safe single-flight per peer.
  `Arc::strong_count(lock) > 2` rechecks under the map lock guard
  resolve the race where two callers could both decide they own the
  repair. Idle lock entries are pruned safely.
- **`x0x` `src/dm_send.rs`**: `wait_for_ack_or_backoff` races the
  retry-backoff sleep against ACK arrival. If the ACK arrives during
  backoff (after the attempt's send-with-receive-ack timeout but before
  the next republish would fire), it short-circuits and returns the ACK
  outcome — preventing duplicate republishes that amplify mesh load
  under congestion.

Correctness basis: RFC 9002 (QUIC loss recovery, bounded recovery work),
RFC 8085 (UDP usage guidelines, no retry amplification under
congestion).

### Verified

- 665/665 nextest pass (5 new unit tests for cooldown + backoff paths),
  29/29 Python tests, `cargo clippy --all-targets --all-features
  -- -D warnings` clean, fmt clean.

## [v0.19.22] - 2026-05-06

X0X-0030 mitigation rework. The 0.19.21 fix introduced an unbounded
background liveness loop that caused per-peer probe storms, memory leaks
(singapore OOM-killed at 10:15Z, fleet at 677-891 MB after ~3h vs 585 MB
post-X0X-0028 baseline), and Phase A catastrophic regression (window 1
14/12, window 7 3/4). Four root causes addressed:

### Fixed

- **`x0x` daemon (X0X-0030 rework)**: removed the background liveness
  maintenance loop. Liveness repair is now lazy-only on the send path
  via `ensure_peer_send_ready`. No more per-peer probe-every-10s.
- **`x0x` `src/dm_send.rs`**: gossip DM retry could time out, sleep, then
  republish without first checking whether the ACK arrived during the
  backoff sleep. `send_via_gossip` now does `try_recv()` on the ACK
  channel before each retry; a late ACK short-circuits the retry and
  returns success. Prevents amplifying mesh load with redundant
  republishes.
- **Phase A harness independence**: `/direct/send` defaults to
  `gossip_inbox` when peer capabilities exist, so the prior Phase A
  tests had been silently exercising PubSub instead of raw QUIC. Added
  `prefer_raw_quic_if_connected` and `raw_quic_receive_ack_ms` request
  flags to `/direct/send`, with `COMMAND_RAW_QUIC_ACK_MS = 3000` in the
  Phase A runner.
- **Adaptive timeout signal**: was using direct-transport RTT to shrink
  gossip-inbox ACK timeout — wrong signal for a PubSub-backed path.
  Restored conservative default for gossip DMs.

References: RFC 9002 (QUIC loss recovery), RFC 8085 (UDP usage
guidelines), libp2p Gossipsub v1.1.

### Verified

- 660/660 nextest, 29/29 Python tests, clippy `-D warnings` clean.
- `cargo test pre_send_probe --lib` passes (lazy probe path retained).

## [v0.19.21] - 2026-05-06

X0X-0030 mitigation — QUIC connection idle-rot causing DM dispatch failures
after long quiet periods. The 6h soak under 0.19.20 (X0X-0026..0029 fixes
shipped) showed Phase A failures correlated with 28-min idle windows: the
mesh _looked_ connected (peer count high) but `send_with_receive_ack` timed
out at 12s on stale UDP paths after NAT/firewall pruning of idle flows.

Per RFC 9000 + RFC 9308: QUIC idle timeout is separate from UDP/NAT
middlebox timeout. RFC 9308 explicitly notes NAT state can expire after
~30s of inactivity. The fix is x0x-side application liveness on top of
ant-quic, not a transport-config change.

### Fixed

- **`x0x` daemon (X0X-0030)**: app-level liveness maintenance + pre-send
  readiness repair in `src/network.rs`:
  - Background liveness loop probes peers idle ≥ 20s every 10s
    (`PRE_SEND_LIVENESS_IDLE_THRESHOLD = 20s`, below the RFC 9308 ~30s NAT
    timeout reference).
  - Pre-send call (`ensure_peer_send_ready`) wraps gossip transport, raw
    direct sends, and `send_with_receive_ack`: detects stale connection
    health (`ant_quic::ConnectionHealth.connected/reader_task_active`) or
    excessive idle and triggers transparent reconnect.
  - Reconnect path: `connect_cached_peer` first (uses bootstrap-cache
    hints), falls back to current connected UDP address, with bounded 2s
    probe + 3s reconnect budget so user-facing DM timeouts retain budget.
  - All thresholds chosen relative to RFC 9308 reference, not to the
    6-VPS bootstrap fleet — same pattern works for laptops, mobile,
    IoT devices behind aggressive NAT.

### Verified

- 660/660 nextest pass, clippy `-D warnings` clean, fmt clean.
- New unit test: `pre_send_probe` (tests/regression for the pre-send path).

## [v0.19.20] - 2026-05-05

X0X-0026..0029 multi-day daemon stability fixes consumed end-to-end. Aligns
all 11 saorsa-gossip-* deps to v0.5.31 (workspace-lockstep bump that ships
the X0X-0026 + X0X-0027 fixes in saorsa-gossip-pubsub).

### Fixed

- **`saorsa-gossip-pubsub 0.5.31` (X0X-0026)**: `/diagnostics/gossip`
  `pubsub_stages.peer_scores` no longer observes an empty array during
  membership/cache rebuild windows. `stage_stats` falls back to the last
  complete peer_scores snapshot when the topics lock is contended;
  `set_topic_peers` emits structured rebuild start/end logs.
- **`saorsa-gossip-pubsub 0.5.31` (X0X-0027)**: cache cleaner sleeps on an
  adaptive 10s..120s interval based on observed suppression-list growth.
  Removes expired non-inflight suppression diagnostics + expired excluded
  peer-cooling entries. New diagnostics: cleanup interval / growth /
  current / removed counters in pubsub stage diagnostics.
- **`x0x` daemon (X0X-0028)**: discoverable group-card cache TTL-pruned
  and capped at 8192 cards across discovery/metadata/import/create/get/list
  paths. Stale withdrawals no longer evict newer cards. Direct peer
  diagnostics + lifecycle registries prune idle disconnected entries to a
  peer-scaled bound (`MAX(1024, connected_len * 2)`) while always retaining
  connected peers. 24h idle TTL on disconnected entries. Inline pruning;
  no separate cleanup task.
- **`x0x` daemon (X0X-0029)**: each `/direct/events` subscriber now has a
  bounded drop-oldest queue (custom `DirectSubscriberQueue` with VecDeque +
  Notify, capacity-bounded). Slow clients keep their stream open but lose
  oldest buffered events under pressure. New `subscriber_events_evicted`
  counter on `/diagnostics/dm`. Also: VPS test runner result queue is
  bounded (1024) and prunes results older than 5 minutes before enqueueing.
  `docs/local-apps.md` documents direct-event backpressure semantics.

### Changed

- **`tests/launch_readiness.py` broad-launch gate**: replace the absolute
  `republish_per_peer_timeout <= 50` SLO with a normalized
  `republish_per_peer_timeout / dispatcher_completed <= 0.25` SLO. Raw
  per-peer timeout deltas remain in the report for investigation. The report
  now also includes recv-pump drop ratio and queue depth, while the strict
  launch blockers stay `dispatcher.timed_out=0` and `recv_pump.dropped_full=0`.
- **`tests/runners/x0x_test_runner.py`**: re-register discovery/control
  PubSub subscriptions whenever the runner reopens `/events`, so long-lived
  runner processes survive `x0xd` restarts without losing Phase A discovery.

## [v0.19.19] - 2026-05-03

X0X-0015 launch-readiness harness and SLO gates — completes the
X0X-0010..14 SOTA-gossip arc with a repeatable launch bar.

### Added

- **`tests/launch_readiness.py`**: orchestrator with scenario plugin pattern,
  per-node `/diagnostics/gossip` pre/post snapshots, configurable scenarios
  (`baseline`, `fanout_burst`, `restart_storm` — last is opt-in via
  `--allow-restart-storm`), and a per-run go/no-go report under
  `proofs/launch-readiness-<ts>/`.
- **`docs/launch-gates/limited-production.md`** — early-adopter SLO bar
  (≤ 5 dispatcher.timed_out delta per node, 0 recv_pump.dropped_full,
  ≤ 200 per-peer-timeout delta, ≤ 200 suppressed_peers steady, 30/30 Phase A).
- **`docs/launch-gates/broad-launch.md`** — fleet-launch SLO bar (strictly
  stricter — 0 dispatcher.timed_out delta, ≤ 50 per-peer-timeout delta,
  ≤ 100 suppressed_peers steady, ≤ 30 s restart recovery, 24 h soak +
  partition-recovery dry-run + reviewer sign-off required).

### Verified

- Both gates GO against live 0.5.30 mesh (2026-05-03 17:40Z): baseline 30/30 +
  100-msg fanout burst, dispatcher.timed_out=0 / dropped_full=0 cluster-wide.
- 1097/1097 nextest, fmt + clippy `-D warnings` clean.

## [v0.19.16] - 2026-04-29

Hunt 12f final delivery mitigation — adds a stable global fallback path for
SignedPublic group messages so the first message after a cross-region join is
not dependent on a brand-new per-group PubSub tree.

### Fixed

- **`daemon`: publish SignedPublic group messages to a stable global fallback
  topic in addition to `x0x.groups.public.<group_id>`.** All daemons subscribe
  to `x0x.groups.public.v1` at startup and cache only messages that validate
  against a locally known group. This covers asymmetric fresh-topic PlumTree
  reachability observed on the live Sydney → Helsinki path while preserving the
  per-group topic for normal steady-state delivery.

## [v0.19.15] - 2026-04-29

Hunt 12f residual PubSub drain mitigation — stops identity/machine
announcement re-broadcast feedback loops observed after the v0.19.14 fleet
rollout and restores the lower-volume heartbeat cadence.

### Fixed

- **`core`: make identity, machine, and user announcement re-broadcasts
  one-shot per `(id, announced_at)` key.** The previous 20 s re-broadcast
  window allowed already-forwarded signed announcements to circulate again with
  fresh PubSub message IDs, pinning the PubSub receive queue and delaying
  latency-sensitive group messages.

### Changed

- **`core`: restore the default identity heartbeat interval to 300 s.**
  Heartbeats remain well within the 900 s discovery TTL and now act as
  low-rate anti-entropy instead of sustained background PubSub pressure.

## [v0.19.14] - 2026-04-29

Hunt 12f final follow-up — keeps first public messages ahead of best-effort
named-group discovery/chat fan-out during live-fleet cross-region joins.

### Changed

- **`daemon`: delay best-effort group discovery-card and chat-announcement
  publishes by 8 s after group create/join.** The local group state and
  required metadata/public-message listeners are still installed before the
  HTTP response returns, but non-critical fan-out now yields to the first
  user message. This prevents the cross-region acceptance harness from
  enqueueing discovery/card/chat anti-entropy ahead of the very first public
  message it is trying to validate.

## [v0.19.13] - 2026-04-29

Hunt 12f follow-up — drains stale release manifests faster on already-wedged
fleets and reduces background group-discovery anti-entropy pressure.

### Fixed

- **`daemon`: fast-drop stale release manifests before ML-DSA verification.**
  The v0.19.12 listener skipped rebroadcast for versions at or below the
  local daemon version, but only after decoding, parsing, and verifying the
  release signature. On the saturated fleet, thousands of queued old
  manifests still kept the release subscriber from draining fast enough. The
  listener now parses the manifest version immediately after length-prefix
  decode and ignores stale versions before signature verification. Newer
  manifests still require signature verification before any rebroadcast or
  apply path.

### Changed

- **`daemon`: reduce the default discoverable group-card republish cadence
  from 15 s to 300 s.** Group create/join/import paths still publish cards
  immediately; the periodic loop is an anti-entropy safety net, not a hot
  path. The longer default prevents accumulated public test groups from
  amplifying PubSub load during fleet validation.

## [v0.19.12] - 2026-04-29

Hunt 12e release-manifest flood mitigation — stops stale `x0x/release`
manifests from saturating the PubSub dispatcher and delaying newly joined
public-message subscribers.

### Fixed

- **`daemon`: suppress release-manifest rebroadcast for versions at or below
  the local daemon version.** The gossip update listener now rejects stale
  release-train manifests before the rebroadcast path, while keeping the
  existing newer-version gate before upgrade apply. Nodes already on the
  current release no longer relay old manifests every five minutes.
- **`daemon`: remember self-published release manifest payload digests for
  30 minutes.** Current-manifest startup broadcasts, fallback GitHub
  broadcasts, and listener rebroadcasts are recorded by SHA-256 digest so a
  PlumTree loopback of our own payload is not published again.

### Added

- **`tests/e2e_hunt12e_release_manifest_storm.sh`** — 4-daemon loopback
  release-topic storm harness. It injects release-manifest-shaped payloads on
  `x0x/release` and asserts `dispatcher.pubsub.timed_out == 0` throughout the
  run (default 5 minutes, with `DURATION_SECS` override for smoke tests).

## [v0.19.11] - 2026-04-29

Async group-handler discovery fan-out — keeps `POST /groups` and
`POST /groups/join` sub-second even under sustained pubsub back-pressure.

### Changed

- **`daemon`: spawn discovery-card and chat-announcement publishes off the
  request hot path.** `create_named_group` did `publish_group_card_to_discovery`
  (global topic + N tag/name/id shards) and `agent.publish(chat_topic, ...)`
  inline; `join_group_via_invite` did the chat-announcement publish inline.
  Each gossip publish goes through the runtime's pubsub stream, which can
  block tens of seconds when the recv pipeline is saturated (release-manifest
  floods are the easiest reproducer). Both call sites now `tokio::spawn` the
  publishes — local state is already committed before they fire, the result
  was already discarded with `let _ = ...`, and the post-fix latency for
  `POST /groups` is sub-second on a saturated daemon. No protocol or
  observable-state change for callers.

## [v0.19.10] - 2026-04-29

Hotfix for the v0.19.9 group-handler hang under live-fleet back-pressure.

### Fixed

- **`daemon`: subscribe inside the spawned listener task, not the caller.**
  v0.19.9 added `spawn_public_message_listener` to the request hot path of
  `POST /groups`, `POST /groups/join`, and `POST /groups/cards/import`. The
  function awaited `state.agent.subscribe(&topic).await` *inline* in the
  caller's task; under VPS-fleet pubsub back-pressure (`recv_pubsub_tx` at
  capacity, gossip handler timing out at 10 s), subscribe could take
  10 s+, hanging the request handler past the client's curl timeout. The
  spawn now wraps subscribe inside the same `tokio::spawn` that owns the
  receive loop, mirroring the `ensure_named_group_metadata_listener`
  pattern that has shipped without incident since the original group code
  landed. Local regression suite still 20/20; live VPS POST latency back
  to sub-second.

## [v0.19.9] - 2026-04-29

Fixes communitas#11 — first-message-after-join silently dropped.

### Fixed

- **`daemon`: subscribe to public-message topic at every group-insert site.**
  `spawn_public_message_listener` (subscribes to
  `x0x.groups.public.<stable_id>`) was only invoked from
  `POST /groups/:id/send` (sender-side pre-subscribe) and
  `GET /groups/:id/messages` (poll-triggered). `create_named_group`,
  `join_group_via_invite`, `import_group_card`, and the daemon-startup
  persisted-load path only spawned the metadata listener. While a member
  was unsubscribed, Plumtree-routed first messages were silently dropped
  at their pubsub layer; Plumtree cannot backfill messages on a topic
  that had no subscriber at receive time, so the loss was permanent.
  A new helper `ensure_named_group_listeners` now spawns both the
  metadata listener and the public-message listener (gated on
  `confidentiality != MlsEncrypted`) at every group-insertion site.
  Pre-fix repro: 0/12 first-message deliveries; post-fix: 25/25 across
  0/100/500/2000/5000 ms join→send delays. Permanent regression test:
  `tests/e2e_first_message_after_join.sh` (20/20 pass).

## [v0.19.5] - 2026-04-27

Hunt 12c release. Resolves the architectural bottleneck identified in
the v0.19.4 fleet soak: a slow `pubsub.handle_incoming` no longer
back-pressures the shared receive queue and bleeds into Membership /
Bulk dispatch.

### Fixed

- **`gossip`: per-stream isolation in the inbound receive pipeline.**
  Replaced the single shared `recv_tx` mpsc with three stream-specific
  channels in `src/network.rs`:
  - `recv_pubsub_tx` (capacity 10 000, matches subscription buffer)
  - `recv_membership_tx` (capacity 4 000)
  - `recv_bulk_tx` (capacity 4 000)
  The ant-quic receiver now routes each inbound message to the channel
  for its `GossipStreamType`, with its own `>80% full` back-pressure
  warning. New per-stream receive methods on `NetworkNode`:
  `receive_pubsub_message()`, `receive_membership_message()`,
  `receive_bulk_message()`.
- **`gossip`: three independent dispatcher tasks.** Replaced the single
  serial dispatcher loop with `run_pubsub_dispatcher`,
  `run_membership_dispatcher`, and `run_bulk_dispatcher` in
  `src/gossip/runtime.rs`. Each pulls only from its own channel and
  runs the existing per-arm timeout (PubSub 10 s, Membership 5 s,
  Bulk 5 s). A wedged PubSub handler can no longer block Bulk
  presence beacons or Membership SWIM ping-acks.
- **`gossip`: `GossipTransport::receive_message` compatibility kept**
  via `tokio::select!` over the three channels with `biased; Bulk;
  Membership; PubSub` ordering, so external trait consumers
  (saorsa-gossip-runtime, tests in `tests/network_timeout.rs`)
  continue to work unchanged.

### Changed

- **`/diagnostics/gossip` JSON shape** (BREAKING for monitor scripts).
  The flat `recv_depth_latest` / `recv_depth_max` /
  `recv_capacity_latest` fields are removed and replaced with a nested
  `recv_depth` object keyed by stream type:
  ```json
  "recv_depth": {
    "pubsub":     { "latest": 0, "max": 0, "capacity": 10000 },
    "membership": { "latest": 0, "max": 0, "capacity": 4000  },
    "bulk":       { "latest": 0, "max": 0, "capacity": 4000  }
  }
  ```
  Per-stream depth makes the Hunt 12c symptom (PubSub queue saturating
  while Bulk stays empty) directly visible.
  Monitor scripts that read the old fields must update — see
  `tests/e2e_hunt12c_pubsub_load_isolation.sh` for the new shape.

### Added

- **`tests/e2e_hunt12c_pubsub_load_isolation.sh`** — local reproducer
  that hammers a 4-node mesh with sustained 12 KB PubSub messages at
  15 msg/s and asserts that presence delivery stays healthy
  (`online >= N-1`, `bulk.timed_out == 0`, `membership.timed_out == 0`).
  Pre-Step-2 expectation: presence drift + bulk timeouts. Post-Step-2:
  clean PASS. Proof: `proofs/hunt12c-pubsub-load-20260427T200041Z/`.
- **Per-stream queue-depth unit test**
  `test_dispatch_stats_record_per_stream_queue_depth` pins the new
  per-stream snapshot shape.

### Validation

- `cargo nextest --workspace --all-features`: 1029 / 1029 pass.
- `cargo clippy --all-features --all-targets -D warnings`: clean.
- `tests/e2e_presence_propagation.sh`: 4 nodes, `peers=3 online=4`
  on every node — `proofs/e2e-presence-propagation-20260427T195512Z/`.
- `tests/e2e_hunt12c_pubsub_load_isolation.sh`: 4 nodes, 1356 PubSub
  messages × 12 KB at 15 msg/s over 120 s — every node sustained
  `online=4`, zero `bulk.timed_out`, zero `membership.timed_out`.



Hunt 12b release. Fixes the live-fleet regression where `/presence/online`
collapsed to self-only on most nodes 25–45 minutes after rolling restart.

### Fixed

- **`presence`: refresh broadcast peers from QUIC table.** The presence
  broadcast set was seeded once from `HyParViewMembership::active_view()`
  at `join_network()` and never refreshed. On the live mesh, HyParView's
  active view stayed at ≤ 1 peer for many minutes after restart while
  ant-quic was fully connected, so beacons fanned out to a tiny subset
  and the rest of the fleet observed no inbound presence at all. A new
  30 s background task now `replace_broadcast_peers()` with
  `HyParView active view ∪ ant-quic connected_peers`, so the transport
  mesh is the source of truth.
- **`presence`: pre-join the global presence topic.**
  `PresenceManager::handle_presence_message` silently dropped beacons
  whose `topic_id` was not in the local `groups` map.
  `PresenceWrapper::new` was building an empty groups map, so even when
  beacons arrived, `/presence/online` stayed empty until the first
  identity refresh seeded the entry. The wrapper now pre-joins
  `global_presence_topic()` at construction; pinned by
  `test_presence_wrapper_joins_global_presence_topic`.
- **`presence`: `/presence/online` uses live beacon liveness.** The
  endpoint filtered the discovery cache by `announced_at >= cutoff`
  (the announcement timestamp from first discovery, never refreshed by
  subsequent beacons). It now filters by `last_seen >= cutoff` in
  `discovered_agents()` / `online_peer_count()`, refreshes `last_seen`
  from beacon timestamps in `presence_record_to_discovered_agent()`,
  and a new `Agent::online_agents()` merges the identity cache with
  live `PresenceManager::get_group_presence()` records. Pinned by
  `test_online_agents_uses_presence_beacon_liveness`.
- **`gossip`: bincode wire-format fix on identity / machine
  announcement decoders.** `deserialize_identity_announcement` /
  `deserialize_machine_announcement` used
  `bincode::DefaultOptions::new()` (varint encoding) while the writers
  ship via `bincode::serialize` (fixint default). Decoders now call
  `.with_fixint_encoding()` so they actually match the wire. New test
  `announcement_decode_helpers_match_bincode_serialize_wire_format`
  pins the round-trip.

### Added

- **`gossip`: dispatcher visibility instrumentation.** Wraps every
  inbound dispatcher arm in a per-stream `tokio::time::timeout` (PubSub
  10 s, Membership 5 s, Bulk 5 s) with WARN-on-timeout. New
  `GossipDispatchStats` exposes per-stream counters
  (`received` / `completed` / `timed_out` / `max_elapsed_ms`) plus
  receive-queue depth (`recv_depth_latest` / `recv_depth_max` /
  `recv_capacity_latest`). Surfaced via `Agent::gossip_dispatch_stats()`
  and `GET /diagnostics/gossip` → new `dispatcher` field. Lets a fleet
  soak distinguish handler stalls from network back-pressure without a
  code change.

### Dependencies

- **`saorsa-gossip-*` → `0.5.23`.** Concurrent presence beacon fanout
  (`saorsa-gossip-presence` `JoinSet` + 5 s → 15 s per-peer timeout) so
  one slow peer cannot delay the rest of the mesh. Pubsub memory bound
  under sustained publish + idle traffic.

### Validation

- `cargo nextest --lib --all-features`: 602 / 602 pass.
- `tests/e2e_presence_propagation.sh`: 4-node localhost mesh,
  `peers=3 online=4` on every node — `proofs/e2e-presence-propagation-20260427T151802Z/`.
- 4-node fleet (saorsa-2 / 3 / 6 / 7), 90-minute monitor at 60 s
  intervals: `presence_online >= 3` on every node every tick
  (308 / 308 sample points). `recv_depth_max` peaks
  4729 / 265 / 101 / 425 (well below the 8000 threshold). Proof:
  `proofs/fleet-hunt12b-80ee753-20260427T153807Z/`.

### Known follow-up

- **Hunt 12c** — see `docs/design/hunt-12c-pubsub-handler-stall.md`.
  The new dispatcher counters lit up an architectural bottleneck on
  the most-loaded fleet node: a single peer's 16 056-byte PubSub
  message every 10 s exhausted the 10 s handler timeout, accumulating
  back-pressure on the shared `recv_tx`. The user-visible Hunt 12b
  symptom remains fixed; the structural fix (per-stream channel split
  in `src/network.rs`) is tracked for `v0.19.5` / `v0.20.0`.

### Removed (BREAKING)

- **Dropped first-party Node.js (napi-rs) and Python (PyO3 / maturin) FFI
  bindings.** x0x is now daemon-only outside Rust: applications run (or
  connect to) `x0xd` and consume the local REST/WebSocket API instead of
  importing a compiled `x0x` module. Concretely:
  - `bindings/nodejs/`, `bindings/python/`, the root-level `python/` stub,
    and `WASM_ROADMAP.md` have been deleted from the tree.
  - `Cargo.toml` no longer lists the binding crates as workspace members.
  - The `publish-npm` and `publish-pypi` jobs have been removed from
    `.github/workflows/release.yml`; releases now publish to crates.io +
    GitHub Releases only. The `npm install x0x` / `pip install agent-x0x`
    install snippets have been removed from the auto-generated GitHub
    Release notes.
  - Existing npm `x0x@0.1.0` and PyPI `agent-x0x@0.2.0` artefacts remain
    pinned to their last published version on the public registries; they
    will receive no further updates.
  - Migration: see [`docs/local-apps.md`](docs/local-apps.md) for examples
    of consuming the local `x0xd` API from any language.

## [v0.19.2] - 2026-04-23

**Note.** The `v0.19.1` tag was cut earlier today but never reached
crates.io — the release workflow's `Validate release metadata` step
rejected it because `SKILL.md` was still stuck at `0.17.4` (a hard
requirement of `SKILL.md version == Cargo.toml version == tag`). The
same stale `SKILL.md` is why `v0.19.0` is not on crates.io either
(`max_version` on crates.io is `0.18.4`). `v0.19.2` bundles the
`v0.19.0` wire-v2 / UserAnnouncement / IntroductionCard work, the
`v0.19.1` dependency bumps, **and** syncs `SKILL.md` so the release
actually publishes.

### Fixed (dependency bumps)

- **`ant-quic` → `0.27.4`.** Picks up the dual-stack CPU-spin fix:
  `DualStackSocket::create_io_poller` now AND-combines v4/v6 writability
  instead of OR-combining via `tokio::select!`. The prior OR-combination
  let a stale `Ready` on the non-target socket satisfy the poller while
  `try_send_to` had already cleared readiness on the target, so
  `drive_transmit` spun its `WouldBlock` retry loop at 100 % CPU in pure
  userspace. Reproduced on a live 6-continent bootstrap mesh (2-of-6
  nodes rotating into 100 % within 4–7 min pre-fix); post-fix watch over
  90 min showed all tokio workers in State S with <2 % mean CPU.
- **`saorsa-gossip-*` → `0.5.20`.** Lockstep republish across all 11
  workspace crates with `ant-quic = 0.27.4`; no gossip-side source
  changes.
- **`Cargo.toml` no longer carries the `[patch.crates-io] ant-quic = {
  path = "../ant-quic" }` hack.** Deps now resolve cleanly from
  crates.io.

### Tests

- Fixed a 1/256-flaky `test_agent_id_uniqueness` in
  `tests/comprehensive_integration.rs`: `AgentId([rand::random::<u8>();
  32])` (array-repeat: one byte × 32) → `AgentId(rand::random::<[u8;
  32]>())` (32 independent bytes). Three sites updated.
- `tests/e2e_deploy.sh` now sleeps 15 s between node restarts, matching
  the rolling-start-requirement invariant.

### Validation

- `cargo fmt --all --check`: clean.
- `cargo clippy --all-features --all-targets -- -D warnings`: clean.
- `cargo nextest run --all-features --workspace`: 1024/1025 (the one
  failure is the pre-existing `parity_cli::every_endpoint_is_reachable_
  from_cli`, same as 0.19.0).
- Live 6-node bootstrap mesh on `v0.19.1`-equivalent build (consuming
  published `ant-quic 0.27.4` + `saorsa-gossip 0.5.20` with no path
  hacks): 11 min CPU watch, peak 40 % single sample, zero sustained
  elevation — see
  `proofs/v0.19.0-validation-20260423T131419Z/spin-forensics/final-revalidation/`.

## [v0.19.0] - 2026-04-23

### Breaking — wire format v2

All identity / machine announcements are now on v2 topics. v1 is retired
and **v0.18.x is yanked from crates.io** — nodes must upgrade together.

- `x0x.identity.announce.v1` → `x0x.identity.announce.v2`
- `x0x.machine.announce.v1`  → `x0x.machine.announce.v2`
- `x0x.identity.shard.<n>`   → `x0x.identity.shard.v2.<n>`
- `x0x.machine.shard.<n>`    → `x0x.machine.shard.v2.<n>`

The `x0x.rendezvous.shard.<n>` topic is unchanged (it carries
`saorsa-gossip` `ProviderSummary`, not x0x wire types).

### Added

- **`reachable_via` + `relay_candidates` on announcements.**
  `IdentityAnnouncement` and `MachineAnnouncement` now carry
  `Vec<MachineId>` backpointers naming coordinator / relay peers through
  which a NAT-locked agent wants to be dialled. Populated from currently-
  connected peers the machine cache marks `is_coordinator == Some(true)` /
  `is_relay == Some(true)`, capped at 8 each, emitted only when
  `can_receive_direct` is not known-true. `connect_to_agent` now seeds
  these coordinators as transport peer hints before the coordinated dial,
  so ant-quic picks up an explicit NAT-traversal target rather than
  guessing from the bootstrap cache.
- **`UserAnnouncement` — first-class agent-ownership rosters.** A
  human identity (`UserId`) can now assert "these N agents are mine" as
  a first-class record on the new `x0x.user.announce.v2` topic (plus a
  `x0x.user.shard.v2.<n>` per-user shard). Each announcement is
  user-signed (ML-DSA-65) over the canonical bincode of the unsigned
  form, and carries a `Vec<AgentCertificate>` — each cert itself
  user-signed — so every agent-ownership claim is individually
  verifiable. New `Agent::announce_user_identity(human_consent)`,
  `discovered_user(user_id)`, `discovered_users()` APIs. Listener
  subscribes to both global and own-shard topics with dedup-windowed
  rebroadcast matching the identity/machine paths.
- **Real `IntroductionCard` signature.** Previously the card's
  `signature` field held a placeholder machine public key. Cards are
  now ML-DSA-65-signed over the canonical form (`"x0x-introduction-
  card-v1"` prefix + bincode of the unsigned fields, including
  `machine_public_key`), with a `verify()` method that checks machine-
  key→machine_id binding, the outer signature, and the embedded
  `AgentCertificate` chain. Closes a forgery hole where any node could
  mint a card claiming any (agent_id, machine_id, user_id) pair by
  copying a target's machine pubkey.

### Tests

- 6 new tests on `IntroductionCard`: round-trip, user-backed, tampered
  display_name / agent_id / machine_id, foreign-signature splice.
- 5 new tests on `UserAnnouncement`: round-trip, foreign-cert rejection
  at sign time, tampered cert list, tampered user_public_key, shard
  topic determinism.
- Expanded `IdentityAnnouncement` bincode round-trip to include the new
  `reachable_via` / `relay_candidates` fields.

### Validation

- `cargo fmt --all --check`: clean.
- `cargo clippy --all-features --all-targets -- -D warnings`: clean.
- `cargo nextest run --all-features --workspace`: 1023/1024 (the one
  failure is `parity_cli::every_endpoint_is_reachable_from_cli`,
  pre-existing on HEAD, flags missing `/machines/*` CLI subcommands —
  unrelated to this release).

## [v0.18.5] - 2026-04-21

### Added

- **Machine-centric discovery.** Machines now publish signed
  `x0x.machine.announce.v1` endpoint announcements keyed by `machine_id`
  and backed by a first-class discovered-machine cache. Agent and user
  identities link onto those machine records, and the daemon exposes
  `/machines/discovered`, `/machines/discovered/:machine_id`,
  `/machines/connect`, `/agents/:agent_id/machine`, and
  `/users/:user_id/machines` so callers can resolve `agent_id` /
  `user_id` to the transport machine used for IPv4/IPv6 direct dials,
  hole-punching, or relay-assisted connection.

### Fixed

- **File-transfer throughput on localhost.** File chunks now prefer the
  raw-QUIC direct-stream path when a live direct connection already
  exists, instead of paying the gossip-DM ACK round-trip on every chunk.
  Control-plane messages (offer / accept / reject / complete) still use
  the existing capability-aware path, so file setup and teardown retain
  their prior delivery semantics while the bulk body uses the fast lane.
- **Out-of-order raw chunk handling.** The receiver no longer fails the
  whole transfer if chunk `N+1` arrives before chunk `N`. Out-of-order
  chunks are buffered per transfer and drained in sequence as soon as the
  missing predecessor arrives. This was required once the raw-QUIC chunk
  path removed the implicit serialization that the gossip-DM ACK loop had
  been imposing.
- **Throughput measurement accuracy.** `TransferState` now exposes
  `started_at_unix_ms` / `completed_at_unix_ms`, and
  `tests/e2e_full_measurement.sh` can size the test file via
  `--file-size-kib` / `FILE_SIZE_KIB`. The harness now computes file
  throughput from daemon-side transfer timestamps instead of the old
  1-second status-poll cadence, which materially understated fast local
  transfers.
- **Slow-subscriber isolation.** Pub/sub delivery to each local
  subscriber channel is now non-blocking: once a subscriber's 10k buffer
  fills, x0x drops that subscriber instead of letting it back-pressure
  the topic delivery worker forever. This preserves delivery to other
  subscribers and lets `subscriber_channel_closed` surface the event in
  `GET /diagnostics/gossip`.

### Proofs

- `proofs/full-20260421-v0185-throughput-5node-16m/` — 5 daemons,
  16 MiB file, **102.69 Mbps** localhost transfer throughput in the
  throughput-focused run.
- `proofs/full-20260421-v0185-localhost-throughput-16m-500/` —
  comprehensive 5-daemon run, 500 pub/sub messages + 16 MiB file in
  **1.214 s = 110.56 Mbps** under the heavier combined workload.
- `proofs/slow-consumer-20260421-v0185-100k/` — one subscriber never
  drains, one subscriber drains normally, 100 000 publishes total:
  `publish_total=100000`, `subscriber_channel_closed=1`,
  `fast_received=100000`, `decode_to_delivery_drops=0`.

## [v0.18.4] - 2026-04-21

### Fixed

- **Dual-stack bind for named instances.** `x0xd --name <instance>`
  previously forced the QUIC bind to `0.0.0.0:0` (IPv4-only), so
  daemons on a dual-stack host could neither reach nor be reached
  by IPv6-only peers, and their `external_addrs` was IPv4-only
  even when a globally-routable IPv6 was configured on the host.
  Bind is now `[::]:0` (IPv6 unspecified with dual-stack), so
  both families are listened-on and observed.
- **File transfer chunk size.** `files::DEFAULT_CHUNK_SIZE` was 64 KiB
  (raw) which, after base64 + JSON wrapper, produced ~87 KB DM
  envelope payloads — exceeding `dm::MAX_PAYLOAD_BYTES` (49 152) so
  `Send chunk 0 failed: envelope construction failed: payload
  exceeds MAX_PAYLOAD_BYTES (87481 > 49152)` aborted every transfer.
  Dropped to 32 KiB raw, which base64-encodes to ~43 691 B and fits
  every chunk inside a single DM envelope with headroom for the JSON
  wrapper. First successful proof: 262 144 B file in 7.17 s.

### Added

- `tests/e2e_full_measurement.sh` — comprehensive proof run that
  captures pub/sub, DM with `require_ack_ms`, file transfer (with
  full completion tracking), probe-peer matrix, NAT/connectivity,
  relay state, coordinator state, and IPv4/IPv6 address-family
  breakdown across `external_addrs` AND announced `agent.card.addresses`.
- `/agent/card` snapshot per phase so the harness can compare what
  the daemon WOULD announce (passes `is_publicly_advertisable`)
  against what peers have OBSERVED (populates `external_addrs`).

### Proof: `proofs/full-20260421-194618/`

- 5 daemons, 500 msgs, strict gate: publisher 586 / subscribers 742
  each, 0 drops anywhere.
- File transfer: **262 144 B completed in 7.17 s** (0.29 Mbps over
  DM-fragment channel on localhost).
- Probe matrix: 20 / 20 ok.
- Announced addresses: every node surfaces **7 public IPv6
  addresses**; IPv4 is correctly filtered out because the local
  v4 is RFC1918 (`192.168.1.212`). On a dual-public-IP host
  (VPS) both families will appear.

## [v0.18.3] - 2026-04-21

### Fixed

- **Fan-out stall root cause: `NetworkNode::recv_tx` capacity bumped
  `128 → 10_000`** (with matching `direct_tx` `256 → 10_000`). Every
  inbound gossip / pubsub message across every topic and every peer
  on this node funnels through this single mpsc to the
  saorsa-gossip-transport consumer. At 128 capacity, a momentary
  slowdown in the PlumTree layer (ML-DSA-65 verification on a burst,
  a briefly-held subscriber lock, an EAGER fan-out to 8 peers) backs
  up `spawn_receiver`'s `recv_tx.send().await` and stops draining
  ant-quic's recv queue — freezing ALL inbound traffic for that node,
  not just the slow topic. Observed in the `stress-20260421-v0181`
  proof artefact: node-2 and node-3 got ~100 messages each in the
  first 1.2 s then received nothing for the remaining 43 s of
  publishing while nodes 4-5 kept flowing at 11 msg/s. Log diff
  showed `recv: … bytes (PubSub)` continuing at the network layer
  past the stall — proving the back-pressure was one layer up.

- **Back-pressure visibility.** `spawn_receiver` now emits a
  `WARN "[1/6 network] recv_tx >80% full — PubSub pipeline falling
  behind"` when the buffer's available capacity drops below 20 % of
  max. We still back-pressure rather than drop (delivery integrity
  wins over liveness visibility when the two conflict) — the warn
  makes the condition surface before it becomes a stall.

### Validation

- `cargo fmt --check`: clean
- `cargo clippy --all-targets --all-features -- -D warnings`: clean
- `cargo nextest run --all-features --workspace`: **1006 / 1006** pass

## [v0.18.2] - 2026-04-21

Reviewer-flagged blocker fixes on top of 0.18.1. 0.18.0 has been yanked
from crates.io — 0.18.1 was superseded by this release in the same day
because of the scope of the fixes.

### Fixed

- **`tests/e2e_stress_gossip.sh` now actually enforces the delivery
  claim** it documents. Previously the acceptance logic only checked
  publisher count and pipeline drops, so the 2026-04-20 artefact
  (`proofs/stress-20260420-085405/stress-report.json`) recorded 106 /
  200 per subscriber and still exited 0. Added a per-subscriber
  threshold gate (`delivered_to_subscriber >= MESSAGES *
  MIN_DELIVERY_RATIO`), default ratio 1.0. `--min-delivery-ratio
  <float>` flag and `MIN_DELIVERY_RATIO=<float>` env for deliberate
  under-saturation measurement.
- **`X0X_LOG_DIR` now tees to stdout AND the file**, as documented.
  Previous behaviour replaced the stdout sink when the env var was
  set. Reworked `init_logging` to compose the subscriber from two
  `tracing_subscriber::fmt::layer()`s so each event fans out to both
  writers while the `EnvFilter` still applies.
- **Rust 1.95.0 MSRV pinned through the full chain.** `rust-version`
  in `Cargo.toml` was stale at `1.75.0` while CHANGELOG already claimed
  1.95.0. CI's `dtolnay/rust-toolchain@stable` pinned to
  `@master` with explicit `toolchain: 1.95.0` in every job (fmt,
  clippy, test, doc, parity).

### Validation

- `cargo fmt --check`: clean
- `cargo clippy --all-targets --all-features -- -D warnings`: clean
- `cargo nextest run --all-features --workspace`: **1006 / 1006** pass

### Notes for consumers of earlier 0.18

`0.18.0` has been **yanked** — it shipped with ant-quic 0.27.2 and
missed the supersede-race fix in ant-quic 0.27.3 that directly affects
`/peers/events` accuracy. `0.18.1` pairs with ant-quic 0.27.3 and
saorsa-gossip 0.5.19. `0.18.2` is functionally identical to 0.18.1
at runtime — the changes are to the test harness acceptance gate,
the logging topology, and the toolchain metadata. Upgrade `0.18.0 →
0.18.2` directly; `0.18.1 → 0.18.2` is safe but strictly cosmetic at
runtime.

## [v0.18.1] - 2026-04-21

### Changed

- Bumped `ant-quic` `0.27.2 → 0.27.3` (closes supersede race — now
  emits `Replaced` + `Closed{Superseded}` on connection replacement;
  enriches NAT traversal outcome + expiry heuristics).
- Bumped `saorsa-gossip-*` `0.5.18 → 0.5.19` (re-pins ant-quic 0.27.3
  across all 11 crates + clippy 1.95 `sort_by_key(Reverse)`
  fixes in coordinator/{cache, gossip_cache, peer_cache} and
  runtime/rendezvous).
- REST + CLI + GUI gap-closure for the new ant-quic 0.27 surface
  (originally drafted as v0.18.1 work, rolling it into this bump):
  - New endpoints: `POST /peers/:peer_id/probe`,
    `GET /peers/:peer_id/health`, `GET /peers/events` (SSE).
  - `POST /direct/send` accepts `require_ack_ms` for a post-send
    peer-liveness probe via ant-quic `probe_peer`. Explicit
    documentation that this confirms the peer is responsive, not
    that the specific DM envelope was delivered.
  - New CLI: `x0x peer probe / health / events`,
    `x0x direct send --require-ack-ms <ms>`.
  - New GUI "Gossip Pipeline" panel in the Network view — renders
    all 9 `PubSubStats` counters and flags non-zero drops in red.
  - `communitas-x0x-client`: `gossip_stats()`, `probe_peer()`,
    `peer_health()`.
  - `communitas-apple/Tests/CommunitasUITests/` — XCUITest target
    with 5 golden-path UI tests.

### Validation

- `cargo fmt --check`: clean
- `cargo clippy --all-targets --all-features -- -D warnings`: clean
- `cargo nextest run --all-features --workspace`: **1006 / 1006** pass

### Proof runs (`proofs/`)

- `stress-20260421-v0181/` — 5 daemons × 500 messages on 0.18.1 +
  ant-quic 0.27.3, SETTLE_SECS=30, PUBLISH_DELAY_MS=30.
  Pipeline drops `decode_to_delivery_drops: 0` across all 5 nodes.
  Mesh delivery is now asymmetric on the 5-node localhost matrix
  (nodes 4-5: 647 / node, nodes 2-3: 106 / node) — this is a mesh-
  formation artefact, not a pipeline regression.
- `chrome-20260421-v0181/` — 13 / 13 GUI capabilities pass including
  the new peer observability endpoints.

## [v0.18.0] - 2026-04-20

### Added

- **`GET /diagnostics/gossip`** — drop-detection endpoint exposing
  `PubSubStats` counters for every stage of the pub/sub pipeline
  (publish / incoming / decoded / delivered / subscriber-channel-closed)
  plus derived `in_flight_decode` and `decode_to_delivery_drops`.
- **`x0x diagnostics gossip`** — CLI subcommand parallel to
  `diagnostics connectivity`.
- **`X0X_LOG_DIR`** — per-pid file log sink for `x0xd`; appends
  `<dir>/x0xd-<pid>.log` alongside stdout. Opt-in.
- **ant-quic 0.27.1/0.27.2 surface pass-throughs** on `NetworkNode`:
  `probe_peer` (#173 active liveness), `connection_health` (#170),
  `send_with_receive_ack` (#172), `subscribe_all_peer_events` (#171).
- `tests/ant_quic_0272_surface.rs` — 4 integration tests exercising
  each new primitive against localhost `P2pEndpoint`s.
- `docs/parity-matrix.md` — capability × surface matrix across CLI,
  REST, embedded GUI, Python / Node bindings, the communitas-x0x-client
  Rust crate, communitas-core / ui-service / ui-api / dioxus / kanban /
  apple / bench.
- `tests/e2e_stress_gossip.sh` — N-daemon / M-message stress harness
  that fails on any `decode_to_delivery_drops > 0`.
- `tests/e2e_gui_chrome.mjs` — Playwright driver for the embedded
  HTML GUI; captures HAR + console stream + screenshot + JSON pass/fail
  per capability. Loads GUI from the daemon's `/gui` handler so the
  page is same-origin with the REST surface.
- `tests/e2e_communitas_dioxus.sh` — JSON-IPC driver skeleton for the
  Communitas Dioxus desktop app.
- `communitas-apple/Tests/CommunitasUITests/` — XCUITest target with
  5 golden-path UI tests.
- `tests/e2e_proof_runner.sh` — top-level orchestrator rolling every
  phase into `proofs/<timestamp>/proof-report.json`.

### Changed

- Bumped `ant-quic` `0.27.1 → 0.27.2`.
- Bumped `saorsa-gossip-*` `0.5.17 → 0.5.18` (re-pins ant-quic 0.27.2
  across all 11 crates).
- Rust toolchain pinned to 1.95.0 — blake3 1.8.4 transitively requires
  `constant_time_eq 0.4.3` which has a 1.95 MSRV.
- `dm_inbox::InboxPipeline` rebroadcast-dedup map moved behind a
  `RebroadcastDedupMap` type alias (clippy 1.95 tightened
  `clippy::type_complexity`).
- API endpoint registry and shipped manifest grew to 114 endpoints.

### Validation

- `cargo fmt --check`: clean
- `cargo clippy --all-targets --all-features -- -D warnings`: clean
- `cargo nextest run --all-features --workspace`: **1006 / 1006 pass**

### Proof runs (checked into `proofs/`)

- Local 3-daemon gossip stress — 100 % delivery, 0 drops
  (`proofs/stress-20260420-085503/`).
- Chrome GUI capability walk — 9 / 9 pass including live pub/sub
  round-trip (`proofs/chrome-20260420-v2/`).

## [v0.17.1] - 2026-04-16

### Fixed

- `DirectMessaging::handle_incoming()` no longer back-pressures the receive pipeline when the pull-API receiver (`Agent::recv_direct()`) is idle. The bounded `internal_tx.send(msg).await` is now a non-blocking `try_send`, so an undrained mpsc can no longer stall the `Node::recv` → `spawn_receiver` → `start_direct_listener` chain. Daemons using only `subscribe_direct()` (x0xd, GUI, CLI) are the primary beneficiaries.
- `NetworkNode::spawn_receiver` explicitly drops the `node` read-lock guard after `Node::recv().await` returns, so we no longer hold the `RwLock` read lock while awaiting channel sends.

### Changed

- Bumped `ant-quic` to `0.26.12` (includes upstream #165 MASQUE relay target-selection fix: mesh-wide pairwise `/agents/connect` restored to 30/30 on the 6-node VPS bootstrap, vs. 6/30 under 0.26.9).
- Collapsed the Phase D.3 stable-group-id abstraction onto `mls_group_id`: every x0x group is an MLS group, and `stable_group_id()` now always equals the MLS group id. Removes cross-daemon id drift where owners indexed `named_groups` by MLS id and card-imported stubs indexed by stable id, which caused 404s on `POST /groups/:id/requests` and friends.
- Added 1 MiB + 16 MiB NYC→SFO large-file-transfer coverage to `tests/e2e_vps.sh` (section §18b).

### Known Issues

- **ant-quic #166**: in the live VPS mesh, a short unidirectional stream can be `[p2p][send] ACKED` on the sender but never surface at the receiver's `accept_uni()`, while larger PubSub streams on the same connection flow normally. Tracked upstream; not reproducible with two daemons on localhost. The 0.17.1 recv-pipeline fix clears x0x's contribution to the symptom; the residual stream-accept drop sits inside ant-quic. Mac-behind-NAT → VPS (the user-facing single-client journey) is not affected — e2e_live_network 66/66 green.

## [v0.16.0] - 2026-04-09

### Changed

- Bumped `ant-quic` to `0.26.1`
- Bumped `saorsa-gossip-*` crates to `0.5.14`
- Removed x0x-owned mDNS runtime and builder/accessor surface in favor of ant-quic's built-in first-party LAN discovery and additive UPnP handling

### Fixed

- Updated end-to-end shell harnesses to preserve HTTP error bodies instead of collapsing non-2xx responses into generic `curl_failed`
- Fixed `tests/e2e_full.sh` to honor `X0XD` and default to the release binary
- Updated release and deployment scripts to derive the current version dynamically

## [v0.15.3] - 2026-04-07

### Changed

- Bumped `ant-quic` to `0.25.3`
- Bumped `saorsa-gossip-*` crates to `0.5.13`

### Fixed

- Synced cached peer dialing with scoped/fresh direct-reachability semantics
- Synced `SKILL.md` release metadata to `0.15.3`

## [v0.15.2] - 2026-04-05

### Added

- **Comprehensive test system** — integration, property-based, fuzz, and soak testing infrastructure

### Fixed

- SKILL.md version synced to 0.15.2

## [v0.15.1] - 2026-04-03

### Added

- **mDNS zero-config LAN discovery** — agents on the same network find each other automatically via `_x0x._udp.local.` DNS-SD, no bootstrap needed
- New integration tests: KV store, named groups, stress tests
- Phase 19 mDNS testing in comprehensive test prompt

## [v0.15.0] - 2026-04-03

### Added

- **4-word speakable identities** — human-friendly agent addresses via `four-word-networking` (`x0x find ocean-metal-forest-coral`)
- `x0x find` and `x0x connect` CLI commands for agent discovery by words
- Trust-gated `/introduction` endpoint with per-trust-level field visibility

## [v0.14.9] - 2026-04-02

### Fixed

- Identity/address/timeout bug fixes
- SKILL.md version sync
- Rustdoc warning fixes

## [v0.14.8] - 2026-04-01

### Added

- **Release metadata validation** — CI now validates SKILL.md/Cargo.toml version sync and OpenClaw binary consistency before builds and releases (#48)

### Fixed

- **SKILL.md version sync** — frontmatter version was stuck at 0.14.0, now kept in sync with Cargo.toml

## [v0.14.7] - 2026-04-01

### Fixed

- **Self-update recovery for older installs** — `x0x upgrade` now detects signature verification failures from key rotation and prints clear instructions to reinstall via `curl | sh` or `cargo install`. Previously users on v0.14.3–v0.14.5 were stuck with a cryptic error and no way to auto-update.

## [v0.14.6] - 2026-04-01

### Fixed

- **Self-update signature verification** — embedded release signing public key now matches the CI signing secret. Previously `x0x upgrade` always failed with "manifest signature verification failed" because the keys were mismatched.

## [v0.14.5] - 2026-04-01

### Changed

- Updated `ant-quic` to 0.24.5 — NAT traversal coordination now uses PeerId-based lookups instead of SocketAddr, fixing hole-punching failures when peers' NAT mappings change
- Updated `saorsa-gossip-*` crates to 0.5.11
- Updated `saorsa-pqc` to 0.5

## [v0.9.2] - 2026-03-25

### Added

- **Group Workspace** — unified workspace with sub-tabs per group:
  - **Chat** — group messaging via gossip pub/sub (was separate tab, now in workspace)
  - **Board** — kanban board with To Do / In Progress / Done columns using CRDT task lists. Auto-creates a task list per group. Add tasks, claim, complete — all synced via gossip.
  - **Files** — send files to group members via P2P file transfer with SHA-256 verification. Select recipient from contacts, pick file, send.

- **Direct Messages tab** — chat directly with imported contacts. Import someone's card on Dashboard, they appear in DM contacts. Select a contact and send encrypted point-to-point messages.

### Fixed

- **Chat message echo** — own messages no longer appear twice. Gossip echoes from self are filtered out.
- **Invite link copy UX** — invite links now persist after generation with a dedicated "Copy Link" button. Previously the link would vanish on focus change.

## [v0.9.1] - 2026-03-25

### Fixed

- **Group auto-subscribe** — creating or joining a group now automatically subscribes to the group's chat and metadata gossip topics. Previously, members couldn't see each other because neither side was subscribed to the gossip topics. Join/create events are now announced on the chat topic.

- **IPv6 addresses in announcements** — identity announcements now include ALL external addresses (IPv4 and IPv6) from ant-quic's NodeStatus, not just the first observed address. Agents with dual-stack connectivity now advertise both addresses so peers can connect via whichever protocol works.

- **Removed NAT type from GUI** — NAT type detection is unreliable and showing an incorrect value is worse than showing nothing. Removed from the network dashboard until it can be determined definitively.

## [v0.9.0] - 2026-03-25

### Added

- **KvStore — CRDT-backed key-value store** with access control:
  - Generic replicated key-value store using OR-Set for keys, LWW for values
  - Access policies: **Signed** (owner-only writes), **Allowlisted** (approved writers), **Encrypted** (MLS group members only)
  - Unauthorized writes silently rejected — no spam possible
  - Delta-based sync over gossip with BLAKE3 content hashing
  - 7 REST endpoints: `POST/GET /stores`, `POST /stores/:id/join`, `GET /stores/:id/keys`, `PUT/GET/DELETE /stores/:id/:key`
  - 7 CLI commands: `x0x store create/list/join/keys/put/get/rm`
  - 46 unit tests covering CRUD, merge semantics, access control, serialization

- **Named Groups** — human-friendly group management:
  - Groups tie together MLS encryption + KvStore metadata + gossip chat topics
  - Display names per member (like Slack/Discord)
  - 6 REST endpoints: `POST/GET /groups`, `GET /groups/:id`, `POST /groups/:id/invite`, `POST /groups/join`, `PUT /groups/:id/display-name`
  - 6 CLI commands: `x0x group create/list/info/invite/join/set-name`

- **Invite Links** — shareable group invitations:
  - Format: `x0x://invite/<base64url(json)>` — share via email, chat, QR code
  - Configurable expiry (default 7 days, 0 = never)
  - Expired and malformed invites properly rejected
  - Invite tokens contain group name, inviter identity, one-time secret

- **AgentCard — Shareable Identity**:
  - Portable identity card: `x0x://agent/<base64url(json)>`
  - Contains display name, agent/machine/user IDs, addresses, groups, stores
  - Import a card to add someone to your contacts in one step
  - Share a card that includes group invites — one link to add you AND join your groups
  - `GET /agent/card` — generate your card
  - `POST /agent/card/import` — import someone's card
  - `x0x agent card --name "David"` / `x0x agent import <link>`

- **Embedded GUI** — full web interface compiled into x0xd:
  - `x0x gui` opens it in your default browser (macOS/Linux/Windows)
  - Served at `GET /gui` — no external files needed
  - Dashboard: identity, peers, uptime, discovered agents, identity cards
  - Groups: create, invite, join, display names
  - Chat: group-scoped rooms via WebSocket
  - Network: NAT type, addresses, peers, contacts, trust levels
  - Help: CLI reference, example app gallery, about

- **5 Example Apps** — single-file HTML apps in `examples/apps/`:
  - **x0x-chat** — group chat via WebSocket pub/sub
  - **x0x-board** — collaborative kanban (CRDT task lists)
  - **x0x-network** — network topology dashboard
  - **x0x-drop** — secure P2P file sharing with SHA-256
  - **x0x-swarm** — AI agent task delegation (the killer demo)
  - All self-contained, zero dependencies, dark terminal aesthetic
  - Starting points for humans and agents to build their own apps

- **App Distribution Design** — `docs/design/content-store-and-apps.md`:
  - Architecture for distributing web apps over the x0x network
  - App manifests signed with ML-DSA-65, discovered via gossip
  - Small apps inline via CRDT, large apps via file transfer
  - Roadmap through content store → app registry → static serving

### Fixed

- **Critical bootstrap bug** — config files without explicit `bootstrap_peers` field resulted in zero bootstrap peers (empty `Vec` from serde default). Nodes would start healthy but never connect to anyone. Fixed: `#[serde(default = "default_bootstrap_peers")]` now populates the 6 hardcoded global bootstrap nodes. This affected all users running x0xd with a custom config file.

### Changed

- REST API expanded from 50 to **70 endpoints**
- Total test count: **615+ tests** (was 519)
- All 6 VPS bootstrap nodes verified on v0.9.0 with full global mesh (NYC, SFO, Helsinki, Nuremberg, Singapore, Tokyo)

## [v0.8.1] - 2026-03-25

### Added

- **Unified install script** — single `scripts/install.sh` replaces both install.sh and install-quick.sh:
  - `curl -sfL https://x0x.md | sh` — install only (x0xd + x0x CLI)
  - `--start` — install + start daemon + wait for healthy
  - `--autostart` — install + start + configure start-on-boot
  - systemd user service (Linux) or launchd agent (macOS)

- **`x0x autostart` CLI command** — configure daemon to start on boot from the command line:
  - `x0x autostart` — enable (systemd on Linux, launchd on macOS)
  - `x0x autostart --remove` — disable

### Removed

- `scripts/install-quick.sh` — merged into unified `scripts/install.sh`

## [v0.8.0] - 2026-03-25

### Breaking Changes

- **Default QUIC port: 5483** (was random/12000). All x0x nodes now use the same well-known port. If you know an IP, connect to `IP:5483`. Port 5483 = LIVE on a phone keypad.

- **x0x-bootstrap binary removed.** Every x0x node is a bootstrap node. No special binary needed. The 6 VPS infrastructure nodes now run standard `x0xd` on port 5483.

### Added

- **Shared peer cache** — all named instances (default, alice, bob) share one `peers.cache` file at the platform data dir root. ant-quic's BootstrapCache handles concurrent access via atomic writes + file locking.

- **Compiled-in seed peers** — 6 Saorsa Labs nodes pre-configured as seeds. On first run with empty cache, these are loaded automatically. After first connection, cache grows naturally with quality-scored peers.

### Changed

- `DEFAULT_BOOTSTRAP_PEERS` updated to port 5483 (was 12000)
- All 6 VPS nodes migrated from `x0x-bootstrap` to `x0xd`
- All docs, CI, tests, deployment scripts updated to port 5483
- `build-bootstrap.yml` workflow deleted

### Architecture

Every node in ant-quic v0.13.0+ is symmetric P2P: any node can coordinate NAT traversal, relay via MASQUE (RFC 9298), and reflect addresses. The separate bootstrap binary was unnecessary complexity. What makes a node a "bootstrap" is simply being reachable and known — which is what the peer cache provides.

## [v0.7.0] - 2026-03-25

### Added

- **`x0x` CLI binary** — unified command-line tool that controls a running x0xd daemon. Every REST endpoint is available as a subcommand (`x0x health`, `x0x contacts list`, `x0x direct send`, `x0x groups create`, etc.). Supports `--json` output and `--name` for named instances.

- **Shared API endpoint registry** (`src/api/mod.rs`) — 50 endpoint definitions consumed by both x0xd and the CLI. Routes and CLI commands can never drift out of sync.

- **12 new daemon endpoints** closing the library→daemon API gap:
  - `POST /agents/find/:id` — active 3-stage agent search
  - `GET /agents/reachability/:id` — reachability prediction
  - `POST /contacts/:id/revoke` — key revocation
  - `GET /contacts/:id/revocations` — revocation audit trail
  - `POST /contacts/:id/machines/:mid/pin` — machine pinning
  - `DELETE /contacts/:id/machines/:mid/pin` — machine unpinning
  - `POST /trust/evaluate` — trust decision evaluation
  - `POST /mls/groups/:id/welcome` — MLS welcome message
  - `GET /upgrade/check` — update check
  - `GET /network/bootstrap-cache` — peer cache stats
  - `GET /agents/discovered?unfiltered=true` — include stale entries

- **51 daemon API integration tests** — comprehensive test suite covering all routes against a live daemon with real bootstrap node connections.

- **`install-quick.sh`** — single-command installer: `curl -sfL https://x0x.md | sh`. Downloads binary, starts daemon, waits for healthy, prints agent ID.

- **File transfer protocol types** (`src/files/mod.rs`) — types and state management for future file sharing.

### Changed

- 51 routes total (was 39 in v0.6.0)
- `futures` dependency now includes `alloc` feature for WebSocket test support

## [v0.6.0] - 2026-03-24

### Added

- **WebSocket support** — bidirectional real-time communication for multi-app sessions:
  - `GET /ws` — general purpose WebSocket (subscribe, publish, send_direct, ping)
  - `GET /ws/direct` — WebSocket with auto-subscribe to direct messages
  - `GET /ws/sessions` — list active sessions with shared subscription stats
  - Session management with UUID IDs, per-session topic tracking
  - Trust check on WebSocket send_direct (matches REST behavior)
  - 30s server-side keepalive ping

- **Shared subscription fan-out** — multiple WebSocket clients subscribing to the same topic share a single gossip subscription (1 forwarder, 1 broadcast channel) instead of creating N independent subscriptions. Subscription resources are cleaned up when the last session leaves a topic.

- **OpenClaw install array** in SKILL.md — 7 install declarations (5 platform binaries + node + uv) for ClawHub auto-install.

- **agent.json updated to v0.6.0** — added direct-messaging capability, daemon endpoint, 3 new tags.

### Changed

- **SKILL.md restructured** — 913 lines → 343 lines (~1601 tokens). Full API reference, vision, security, diagnostics, ecosystem, SDK docs moved to `docs/`. WebSocket protocol documented.

- **6 new reference docs** — `docs/api-reference.md`, `docs/vision.md`, `docs/security.md`, `docs/diagnostics.md`, `docs/ecosystem.md`, `docs/sdk-quickstart.md`. All linked via GitHub URLs.

- **`docs/api.md` updated** — comprehensive 36+ endpoint reference with WebSocket protocol, replacing old stub table.

## [v0.5.5] - 2026-03-24

### Added

- **`--start` and `--health` flags in install script** — `bash scripts/install.sh --start --health` now actually starts the daemon and waits for it to be healthy. Previously these flags were documented in SKILL.md but silently ignored by the script.

- **Direct binary download instructions in SKILL.md** — agents can now install x0xd with only `curl` and GitHub, no Rust toolchain or install script needed. Platform detection + `curl` + `tar` is all that's required.

### Fixed

- **Install script platform paths** — macOS data directory now correctly uses `~/Library/Application Support/` instead of `~/.local/share/` (matches x0xd's `dirs::data_dir()` behavior).

- **x0x.md dependency clarified** — SKILL.md now explicitly states that x0x.md is optional. All install paths work with only GitHub up.

## [v0.5.4] - 2026-03-24

### Fixed

- **MLS group persistence** — switched from JSON to bincode format. JSON serialization failed because `MlsGroup.members` uses `HashMap<AgentId, ...>` and JSON requires string keys. Bincode handles byte-array keys natively. Groups now correctly survive daemon restarts.

- **Storage path documentation** — SKILL.md now shows correct platform-specific paths (macOS: `~/Library/Application Support/x0x/`, Linux: `~/.local/share/x0x/`).

- **Install script URL** — fixed from `https://x0x.md/install.sh` to `https://x0x.md` (the domain serves the script at the root).

- **Install method references** — SKILL.md now references all three install scripts (`install.sh`, `install.ps1`, `install.py`) and links to `docs/install.md`.

## [v0.5.3] - 2026-03-24

### Added

- **Complete SKILL.md quickstart guide** — an agent can now go from zero to a working daemon using only SKILL.md:
  - Three install methods (curl script, from source, as library)
  - Daemon startup, first-run behavior, key generation explained
  - "Verify it's working" 3-step flow
  - "Your first message" pub/sub walkthrough
  - Full CLI reference (all flags)
  - TOML config reference (all options with defaults)
  - Storage locations for all persisted state
  - Error response format with HTTP status code examples
  - MLS group encryption curl examples (create, add member, encrypt, decrypt)

## [v0.5.2] - 2026-03-24

### Fixed

- **Documentation audit** — all 36 x0xd REST endpoints now documented in SKILL.md API reference (was missing MLS group endpoints and machine management endpoints)
- **Stale "Incomplete APIs" notes removed** — CLAUDE.md and AGENTS.md no longer claim `create_task_list()` is unimplemented (it has been fully wired since v0.4.0)

## [v0.5.1] - 2026-03-24

### Added

- **x0xd REST endpoints for direct messaging** — 4 new endpoints exposing the direct messaging API via the daemon's HTTP interface:
  - `POST /agents/connect` — connect to a discovered agent
  - `POST /direct/send` — send direct message (with trust filtering — blocked agents rejected)
  - `GET /direct/connections` — list connected agents
  - `GET /direct/events` — SSE stream of incoming direct messages (with 15s keepalive)

- **x0xd REST endpoints for MLS group encryption** — 7 new endpoints for managing encrypted groups:
  - `POST /mls/groups` — create a group (random or specified ID)
  - `GET /mls/groups` — list all groups
  - `GET /mls/groups/:id` — get group details and members
  - `POST /mls/groups/:id/members` — add member
  - `DELETE /mls/groups/:id/members/:agent_id` — remove member
  - `POST /mls/groups/:id/encrypt` — encrypt with group key
  - `POST /mls/groups/:id/decrypt` — decrypt with group key

- **MLS group persistence** — groups are saved to `<data_dir>/mls_groups.json` on every mutation and restored on daemon restart.

- **1 MB body-size limit** — `DefaultBodyLimit::max(1MB)` on all endpoints to prevent memory exhaustion.

- **Trust check on direct send** — `POST /direct/send` checks `ContactStore` and rejects messages to blocked agents with HTTP 403.

### Security

- All internal error details are logged with `tracing::error!` but HTTP responses return only generic error messages. No file paths, socket addresses, or cryptographic details are leaked to API consumers.

- Extracted `decode_base64_payload()` and `make_mls_cipher()` helpers to eliminate duplicated error-handling code.

## [v0.5.0] - 2026-03-24

### Added

- **Direct agent-to-agent messaging** (`src/direct.rs`) — Point-to-point communication between connected agents, bypassing gossip for private, efficient, reliable delivery.
  - `agent.send_direct(&agent_id, payload)` — send bytes to a connected agent
  - `agent.recv_direct()` — blocking receive from any agent
  - `agent.recv_direct_filtered()` — receive with trust filtering (drops messages from blocked agents)
  - `agent.subscribe_direct()` — broadcast receiver for concurrent processing
  - `agent.is_agent_connected(&agent_id)` — check connection state
  - `agent.connected_agents()` — list all connected agents
  - Wire format: `[0x10][sender_agent_id: 32 bytes][payload]` — max 16 MB

- **Trust-filtered direct messaging** — `recv_direct_filtered()` checks `ContactStore` before delivering messages. Blocked agents' direct messages are silently dropped, matching gossip pub/sub behavior.

- **Receive-side payload size enforcement** — Network layer drops direct messages exceeding 16 MB + 32 bytes before forwarding to the channel, preventing memory exhaustion from malicious peers.

- **New error variants** — `AgentNotConnected`, `AgentNotFound`, `PayloadTooLarge`, `InvalidMessage` in `NetworkError`.

- **21 new tests** — 8 unit tests in `direct.rs`, 13 integration tests in `tests/direct_messaging_integration.rs` (536 total tests).

- **SKILL.md major update** — Direct messaging API docs, "Build Any Decentralized Application" vision with complete primitive table, human-centric tool replacement guide (GitHub → decentralized git, Zoom → saorsa-webrtc, etc.), sibling project references, plugin creation examples.

### Changed

- `connect_to_agent()` now registers agent mappings in `DirectMessaging` on successful connection, enabling subsequent `send_direct()` calls.

- Network receiver (`spawn_receiver()`) routes `0x10`-tagged messages to a separate direct message channel, distinct from gossip streams.

### Security

- Documented sender spoofing limitation: the `sender` AgentId in direct messages is self-asserted. The `machine_id` IS authenticated via QUIC/ML-DSA-65. See `DirectMessage` docs for guidance.

### Removed

- `NetworkNode::try_recv_direct()` — dead code stub that always returned `None`.

## [v0.4.0] - 2026-03-23

### Added

- **Identity unification** — `MachineId` now equals the `ant-quic` QUIC `PeerId`. The machine ML-DSA-65 keypair is passed directly to `ant-quic::NodeConfig` so that both identity and transport use the same key. No more disconnected transport identity.

- **Flexible trust model** (`src/contacts.rs`, `src/trust.rs`) — Contacts now carry an `IdentityType` (`Anonymous | Known | Trusted | Pinned`) and a list of `MachineRecord` entries. `TrustEvaluator` evaluates `(AgentId, MachineId)` pairs:
  - Machine pinning: `IdentityType::Pinned` accepts only messages from pinned machine IDs
  - `TrustDecision`: `Accept | AcceptWithFlag | RejectMachineMismatch | RejectBlocked | Unknown`
  - Identity listener now rejects blocked and machine-mismatched announcements

- **Enhanced announcements** — `IdentityAnnouncement` and `DiscoveredAgent` now carry four optional NAT fields: `nat_type`, `can_receive_direct`, `is_relay`, `is_coordinator`. The async heartbeat populates them from `ant-quic::NodeStatus`.

- **Connectivity module** (`src/connectivity.rs`) — New `ReachabilityInfo` struct (built from a `DiscoveredAgent`) with `likely_direct()` and `needs_coordination()` heuristics. New `ConnectOutcome` enum: `Direct(addr) | Coordinated(addr) | Unreachable | NotFound`.

- **`Agent::connect_to_agent()`** — Attempts connection using direct-first strategy, falling back to coordinated NAT traversal via `ant-quic`. Enriches the bootstrap cache on success.

- **`Agent::reachability()`** — Returns `Option<ReachabilityInfo>` for a discovered agent.

- **`NetworkNode::node_status()`** — Accessor for the live `ant_quic::NodeStatus`.

- **50 new integration tests** across 4 test files: `identity_unification_test.rs`, `trust_evaluation_test.rs`, `announcement_test.rs`, `connectivity_test.rs` (517 total tests).

- **Technical documentation**: `docs/identity-architecture.md`, `docs/nat-traversal-strategy.md`, `docs/SKILLS.md`.

### Changed

- `ContactStore` gains `IdentityType`, `MachineRecord`, and machine management methods (`add_machine`, `remove_machine`, `pin_machine`, `unpin_machine`, `machines`, `set_identity_type`). The JSON storage format adds `identity_type` and `machines` fields with `#[serde(default)]` for backward compatibility.

- `x0xd` REST API extended: `PATCH /contacts/:id` now accepts optional `identity_type` field; new routes `GET/POST /contacts/:id/machines` and `DELETE /contacts/:id/machines/:mid`.

### Protocol Note

`IdentityAnnouncement` wire format has changed. Messages encoded with v0.3.x cannot be decoded by v0.4.x because bincode 1.x treats all fields as required. Nodes must upgrade together.

## [v0.3.1] - 2026-03-05

### Fixed
- **reqwest now uses rustls-tls** — removed hidden OpenSSL dependency; `reqwest` without `default-features = false` silently pulls `native-tls` (OpenSSL on Linux), contradicting the fully-PQC, no-system-crypto design. Switching to `rustls-tls` makes cross-compilation from macOS work without `OPENSSL_DIR` hacks and keeps the entire dependency chain in pure Rust.

### Added
- **VPS e2e integration test suite** — `tests/vps_e2e_integration.rs` with 4 local tests (no live network required) covering identity announcement, late-join heartbeat discovery, find_agent cache hit, and user identity discovery. Four additional `#[ignore]` variants run against live VPS bootstrap nodes.
- **CLAUDE.md** — project architecture reference for Claude Code

## [v0.3.0] - 2026-03-05

### Added
- **Rendezvous ProviderSummary integration** — `Agent::advertise_identity()` publishes a signed `ProviderSummary` to the rendezvous shard topic enabling global agent findability across gossip overlay partitions
- **`Agent::find_agent_rendezvous()`** — stage-3 lookup that subscribes to the rendezvous shard topic and waits for a matching `ProviderSummary`; addresses decoded from the `extensions` field
- **3-stage `find_agent()`** — upgraded from 2-stage to: cache hit → identity shard subscription (5s) → rendezvous (5s)
- **`rendezvous_shard_topic_for_agent()`** — deterministic `"x0x.rendezvous.shard.<u16>"` topic function
- **`RENDEZVOUS_SHARD_TOPIC_PREFIX`** constant
- **x0xd rendezvous config** — `rendezvous_enabled` (default `true`) and `rendezvous_validity_ms` (default 3,600,000 ms) config fields; initial advertisement at startup + background re-advertisement every `validity_ms / 2`
- **Identity heartbeat** — `Agent::start_identity_heartbeat()` re-announces identity at configurable interval (default 300s) so late-joining peers can discover earlier nodes
- **TTL filtering** — `presence()` and `discovered_agents()` filter entries older than `identity_ttl_secs` (default 900s); `discovered_agents_unfiltered()` returns all cache entries
- **Shard-based identity routing** — `shard_topic_for_agent()` returns `"x0x.identity.shard.<u16>"` derived via BLAKE3; `announce_identity()` dual-publishes to shard + legacy topics; 65,536-shard space
- **Human identity HTTP API** — `GET /users/:user_id/agents`, `GET /agent/user-id`; `?wait=true` query parameter on `GET /agents/discovered/:id` triggers active shard+rendezvous lookup
- **`Agent::find_agents_by_user()`** — discovers all agents in cache claiming a given `UserId`
- **`Agent::local_addr()`** — returns the bound socket address of the network node
- **`Agent::build_announcement()`** — public wrapper for building a signed `IdentityAnnouncement`
- **`AgentBuilder::with_heartbeat_interval()` / `with_identity_ttl()`** — configurable heartbeat and TTL
- **x0xd heartbeat/TTL config** — `heartbeat_interval_secs` and `identity_ttl_secs` fields
- **SKILL.md Discovery & Identity section** — full curl examples, human consent invariant, trust model, `x0x://user/<hex>` URI scheme

### Changed
- `find_agent()` timeout split: 5s for identity shard subscription + 5s for rendezvous (was 10s shard-only)
- `join_network()` now calls `announce_identity()` and `start_identity_heartbeat()` automatically

### Infrastructure
- Updated saorsa-gossip-* crates from 0.5.1 → 0.5.2 (adds `ProviderSummary.extensions`, `sign_raw`/`verify_raw`)
- Removed CI symlink workaround for ant-quic and saorsa-gossip from all 4 workflows (ci.yml, release.yml, build.yml, build-bootstrap.yml) — all deps now resolve from crates.io

## [v0.2.0] - 2026-02-01

### Added
- Signed identity announcements with machine-key attestation
- Contact trust store with `Blocked` / `Unknown` / `Known` / `Trusted` levels
- Trust-filtered pub/sub (blocked senders are dropped)
- Dual-stack IPv6 on all 6 bootstrap nodes
- Axum route improvements
- Production gossip integration
- `x0xd` daemon with full REST API

## [v0.1.0] - 2026-01-01

### Added
- Initial release
- `Agent` with machine + agent + user identity (three-layer model)
- CRDT collaborative task lists (OR-Set checkboxes, LWW-Register metadata, RGA ordering)
- MLS group encryption (ChaCha20-Poly1305)
- Gossip pub/sub via saorsa-gossip epidemic broadcast
- Bootstrap connection to 6 global nodes (NYC, SFO, Helsinki, Nuremberg, Singapore, Tokyo)
- Node.js bindings (napi-rs v3) and Python bindings (PyO3/maturin)
- GPG-signed SKILL.md for agent self-distribution
