# Security & Threat Model

This document describes the shipped security model, trust boundaries, and known limits of `x0x` and `x0xd`.

## 1. Cryptographic Primitives

Every peer-to-peer connection on the wire uses QUIC (RFC 9000 / RFC 9001) and TLS 1.3 (RFC 8446) through `ant-quic` with RFC 7250 Raw Public Keys instead of X.509 certificate authorities.

| Purpose | Algorithm / Standard | Key / Digest Size | Implementation |
|---|---|---|---|
| Digital signatures | **ML-DSA-65** (FIPS 204) | 1,952-byte public key | `saorsa-pqc` / `ant-quic` |
| Key encapsulation | **ML-KEM-768** (FIPS 203) | 1,184-byte public key | `saorsa-pqc` / `ant-quic` |
| Symmetric AEAD | **ChaCha20-Poly1305** (RFC 8439) | 256-bit key, 96-bit nonce | `chacha20poly1305` |
| Group encryption | **MLS TreeKEM** (RFC 9420) | Per-epoch keys | `saorsa-mls` |
| Content addressing & digests | **BLAKE3** | 256-bit digest | `blake3` |
| Identity & token hashing | **SHA-256** (FIPS 180-4) | 256-bit digest | `sha2` |

## 2. Identities and Key Custody

`x0x` separates transport, participant, and human-owner authority across three ML-DSA-65 keypairs. Each identifier (`MachineId`, `AgentId`, `UserId`) is the 32-byte SHA-256 digest of its public key.

- **`MachineId` (`machine.key`)**: Auto-generated per installation. It authenticates the local QUIC endpoint (`ant-quic` Raw Public Key handshake) and signs per-message origin attestations.
- **`AgentId` (`agent.key`)**: Auto-generated per installation. It identifies a participant across machines and signs direct messages, gossip envelopes, group commits, and KV mutations. A daemon also holds an `AgentKemKeypair` (`agent_kem.key`, ML-KEM-768) to decrypt sealed direct messages and group key material.
- **`UserId` (`user.key`)**: Optional human owner identity, never auto-generated. It signs `AgentCertificate` records (`x0x-agent-cert-v1` or expiry-bound `x0x-agent-cert-v2`), `OwnerEnrollment` records for multi-device sync, `ShareGrant`s, and owner revocations.

A device may run with an owner-signed `agent.cert` and without `user.key`. That limits exposure if an ordinary machine is lost, because that machine cannot issue certificates, enrollments, or `ShareGrant`s.

Private keys, `api-token`, `dm_requests.db`, `connect_requests.db`, `direct_send_outbox.db`, `sticky-capabilities.json`, `data-watches.json`, `capability-adverts.bin`, and local journals are written atomically (temp file, `fsync`, rename) with Unix `0600` owner-only permissions. `x0xd` does not encrypt local files at rest in the application layer; local confidentiality depends on operating-system user isolation and disk encryption.

Local message storage is unencrypted on disk. By default, `history.db` keeps messages within the `[history]` size limit (`max_bytes`, 1 GiB by default, evicted oldest first) and expires messages after 90 days while a reader is registered (`reader_max_age_days`) or 7 days when no reader is registered (`no_reader_max_age_days`, overridden by `max_age_days` when non-zero; `0` disables age expiry), without deleting read messages early so they remain searchable until the age limit; pending DM requests expire after 7 days (`dm_requests.db`); pending contact requests expire after at most 7 days, and records of sent ones 7 days later (`connect_requests.db`); the sender outbox retries for up to 24 hours (`direct_send_outbox.db`); and received files in `transfers/` stay on disk until you delete them. On macOS and Linux, `x0xd` sets the data directory and `transfers/` to `0700` and local message, history, transfer, wake-state, and exec audit files to `0600`, tightening existing files when the daemon starts; on Windows, it relies on per-user profile permissions. Enable full-disk encryption (FileVault, BitLocker, or LUKS) to protect data at rest. Deleting messages or files removes them from active storage, but does not securely erase them on SSDs, copy-on-write filesystems (such as APFS or Btrfs), filesystem snapshots, or backups.

## 3. What Is Authenticated vs. What Is Not

Possession of a network connection, a topic subscription, or a display name never grants authority. Different layers prove different facts:

| Surface | Authenticated | Not Authenticated / Visible to Relays |
|---|---|---|
| **QUIC transport (`ant-quic`)** | Peer `MachineId` via ML-DSA-65 raw public key handshake | Does not by itself prove which `AgentId` or `UserId` owns a message |
| **Gossip pub/sub (`SignaturePolicy::RejectV1`)** | Author `AgentId` via ML-DSA-65 signature over topic and payload (`V2` / `V3` envelopes; `V1` unsigned frames are dropped) | Topic IDs, `AgentId`, packet sizes, and timing are visible to gossip relay peers. With `[gossip] group_delivery = "roster"`, frames on the store topics of a non-public group go to verified machines of active members only (see [Group store delivery](#group-store-delivery)) |
| **Gossip Direct Messages (`DmEnvelope`)** | End-to-end encrypted (`ML-KEM-768` + `ChaCha20-Poly1305`); author `AgentId` via ML-DSA-65 (`x0x-dm-v1`); origin `MachineId` when `DmOriginAttestation` (`x0x-dm-origin-v1`) verifies or matches `AuthenticatedMachineBindings` | Sender/recipient `AgentId`, `request_id`, timestamps, and envelope size are visible in the outer envelope; without an attestation or retained binding, `sender_machine_id` is an unauthenticated claim (`origin_authenticated = false`) |
| **Raw-QUIC Direct Messages (`0x10`)** | Transport `MachineId` via QUIC handshake | The 32-byte `sender` `AgentId` prefix is verified only if it matches `discovery_cache`, `AuthenticatedMachineBindings`, or `EvidenceRuntime` (`verified = true`); otherwise `verified = false` |
| **Owner binding (`UserId`)** | `AgentCertificate` ML-DSA-65 signature chaining `UserId` -> `AgentId` (and `OwnerEnrollment` for machines) | Display names, `human_name`, `machine_name`, and uncertified discovery hints carry no identity authority |

Rules enforced on unauthenticated or mismatched origin claims:

- If a `DmOriginAttestation` is present and invalid, `x0xd` drops the message immediately and does not fall back to cached bindings.
- If a sender has a known machine revocation or an overflowed attribution set, an unattested DM is dropped.
- An unauthenticated machine claim (`origin_authenticated = false`) can never mark a peer connected or update `DirectMessaging` routing.
- On raw-QUIC direct streams, unverified frames (`verified = false`) that carry any recognized typed-protocol prefix are dropped before dispatch so they cannot reach typed handlers or masquerade as user DMs.

## 4. Who Can Message Whom and Access Rules

### Revocations Fail Closed

Agent, machine, and binding revocations in `RevocationSet` fail closed across gossip DMs, raw-QUIC DMs, peer streams, group admission/key release, and rider authentication. If the local revocation store is corrupt at startup, `x0xd` quarantines the bad file, sets `revocation_resync_required`, and withholds DM delivery and group membership operations until revocation state is rebuilt or resynced.

### Direct Message Trust & Two-Phase Gate

Inbound DMs are evaluated by `TrustEvaluator` and `OwnerTrust` in strict precedence:

1. **Explicit denials always win**: Contacts marked `Blocked` (`RejectBlocked`) or pinned contacts arriving from a non-pinned machine (`RejectMachineMismatch`) are dropped before KEM decapsulation in gossip DMs and before dispatch in raw-QUIC DMs. One exception: a daemon that answers blocked senders with a refusal first decrypts the DM, within the rate limit of item 4, so that it does not answer a contact request or an accept.
2. **Owner trust**: A verified same-`UserId` agent on a currently enrolled, non-revoked machine promotes `Unknown` or `AcceptWithFlag` to `Accept`. It never overrides `Blocked` or a machine-pin mismatch.
3. **`Trusted` contacts and `Dm` `ShareGrant`s**: Contacts marked `Trusted`, or senders holding a current, non-revoked, owner-signed `ShareGrant` with `"dm"` capability (max 90-day lifetime, non-transitive), resolve to `Accept`.
4. **`Known` and `Unknown` senders**: Non-exempt senders pass through a pre-decrypt dual token-bucket rate limiter (`10/min` per sender, burst `5`; `120/min` global, burst `30`) to bound ML-KEM-768 decapsulation CPU.

After decryption and verification, ordinary DMs follow a two-phase gate:

- **Accepted (`TrustDecision::Accept`)**: Committed to `history.db` (subject to retention policy) and delivered to live subscribers (`recv_direct`, SSE, WebSocket, webhooks, rider inboxes). The `harness_unread_manual_wake` alert for a harness with auto-wake off carries only the label, unread count, sender id and same-owner flag, never message text.
- **Non-accepted with a verified `UserId` certificate**: Ordinary payloads up to `48 KiB` over gossip, or `64 KiB` over direct QUIC, are stored in a separate SQLite requests queue (`dm_requests.db`, mode `0600`; capped at `512` total, `16` per sender agent, `64` per owner `UserId`, 7-day TTL) and answered with a policy refusal (`queued_pending_approval`). Queued requests never enter `history.db`, live DM streams, webhooks, or rider inboxes unless the local owner approves them with `POST /direct/requests/:id/accept` (or releases them by issuing an active `dm` share grant or promoting the sender to `Trusted` with the durable API token). On release, the recipient sends a signed, machine-attested late v2 `Accepted` ACK only to the verified original sender, and again when that sender reconnects (up to 7 days, never to a revoked or blocked sender); `DELETE /direct/requests/:id` stays silent on the wire so dropping a request exposes no rejection oracle.
- **Contact requests (`ConnectRequest`)**: Kept apart from all DM storage and event streams in `connect_requests.db`. The recipient never acknowledges one, so the sender cannot tell a queued request from a blocked, rejected or dropped one. Requests without a verified owner certificate are dropped unless `accept_unverified_connect_requests = true`. An accepted request allows direct messages only.
- **Non-accepted without a verified `UserId` certificate** (or above that size): Refused (`reject_unverified_sender`) without entering `dm_requests.db` or `history.db`.

### Groups, Confidentiality Modes, and KV Stores

Named groups use a five-axis `GroupPolicy`: `discoverability`, `admission`, `confidentiality`, `read_access`, and `write_access`.

- **`MlsEncrypted` (`private_secure`, `public_request_secure`, Home)**:
  - **TreeKEM (`SecureGroupPlane::TreeKem`, default)**: Uses RFC 9420 TreeKEM with forward secrecy, post-compromise security, and per-group unlinkable `MemberId`s. Removals, bans, self-leaves, and evictions trigger key rotation.
  - **Legacy GSS (`SecureGroupPlane::Gss`)**: Uses a per-epoch shared secret for grandfathered groups. It provides epoch confidentiality among active members, **without** forward secrecy or post-compromise security.
- **`SignedPublic` (`public_open`, `public_announce`)**: Messages carry ML-DSA-65 signatures for author and role authenticity, **not** encryption. Any peer that observes the topic can read plaintext content.
- **Home space**: Enforces `Hidden` discoverability, `OwnerCertified(UserId)` admission, `MlsEncrypted` confidentiality, and `MembersOnly` read/write. `ShareGrant`s never admit an external agent into Home.

Replicated KV stores (`src/kv/store.rs`) enforce per-store `AccessPolicy`:

- **`Signed`**: Only the store owner can write; anyone holding the topic can read.
- **`Allowlisted`**: Only owner-allowlisted agents can write; anyone holding the topic can read.
- **`AppendOnly`**: Only the owner can write, and existing keys are immutable once observed by a continuously persistent replica. A fresh joiner with no prior state trusts the signed snapshot it receives.
- **`SelfKeyed`**: No central owner; each agent may write only under keys prefixed with its 64-hex `AgentId` within deterministic per-agent quotas.
- **`Encrypted { group_id }`**: Only active members of the bound encrypted group may write, and all publications are sign-then-encrypt sealed records. Replicas without an attached secure context fail closed.

### Group store delivery

`[gossip] group_delivery` sets who may receive a group's store topics: `x0x/group/<gid>/kv/<store>` and its `/state-sync` side topic. `x0xd` reads it at start only, and does not start when the value is not one of these modes.

| Mode | Effect |
|---|---|
| `open` | Any connected peer can receive the frames. This was the only behaviour up to v0.73.0 |
| `observe` (default) | Delivery is the same as `open`. `x0xd` counts the frames that `roster` would refuse |
| `roster` | For a non-public group, `x0xd` exchanges these topics only with verified machines of active members |

A group is non-public when it is not in the public directory and its confidentiality is not `SignedPublic`. Public groups are not affected.

In `roster` mode:

- `x0xd` does not send `EAGER`, `IHAVE`, `IWANT`, `GRAFT` or anti-entropy frames for these topics to other peers, and it drops such frames from them. A peer that pushes an `EAGER` frame gets a `PRUNE`, which names the topic id that the peer sent.
- `x0xd` leaves these topic ids out of its Leaf Filter subscriptions and pushes. It accepts Leaf Filter pushes, LightPush requests and `X0XV4E`/`X0XV4B` items for them from active members only.
- A machine is admitted when an authenticated binding or a usable ADR 0089 evidence record ties it to an active member, and neither a revocation nor a key move forbids the pair. A QUIC connection alone does not admit a machine. An agent with several verified machines gets all of them admitted.
- An open store whose group is not on the local roster feed (a group that this node left, for example) exchanges frames with nobody.

Limits of `roster` mode:

- It protects what this daemon sends. A member that runs an older release, or another mode, still sends the frames to any peer.
- Members that have no direct connection, and no member connected to both, do not converge. `GET /diagnostics/state-sync` shows `delivery.path = "no_path"`.
- A removed member keeps receiving until this node applies the removal. A newly bound machine is admitted, and a revoked or moved machine is cut off, within about one second after this node learns of the change.
- Group metadata, chat, task-list, presence and direct-message traffic does not change.

## 5. Local Daemon Boundary

For local CLI, rider, MCP, and `x0x-client` (`Instance::Default` / `Instance::Named`) traffic, `x0xd` serves the same HTTP/WebSocket router on a per-instance `0600` Unix domain socket (`<data_dir>/api.sock`) on macOS/Linux and an owner-only named pipe (`\\.\pipe\x0x-api-<32 hex>`, SDDL `O:<TokenUser SID>D:P(A;;GA;;;OW)`) on Windows. The OS excludes other local users from connecting to or squatting on the endpoint, closing the stale-`api.port` loopback capture window where another local user could bind a crashed daemon's port and receive the CLI's durable token. Both sides verify peer identity (`peer_cred()` UID on Unix; `GetSecurityInfo` owner SID vs `TokenUser` with `SECURITY_ANONYMOUS` on Windows) on every connection before sending any byte, and the bearer token is still enforced on the socket/pipe as defence in depth. A symlinked data directory whose target is group/world-writable (such as `0775`) is refused and cannot serve the local socket.

Loopback TCP (`127.0.0.1:12700` by default, written to `api.port`) remains active for the embedded browser GUI, local scripts, and explicit `--api` / `Instance::Url` clients. If configured to bind a non-loopback address, the API relies solely on bearer tokens with no TLS and no auth rate-limiting, so remote access should be tunnelled (for example over SSH).

CORS permits only literal `http://` and `https://` origins on `127.0.0.1` and `[::1]`. The `localhost` hostname is rejected because local name resolution can be redirected off-host.

### Credential Classes

Only `/health`, `/constitution*`, and the secret-free static `GET /gui` shell are exempt from authentication. Every other route enforces one of three principal classes:

1. **Durable API Token (`<data_dir>/api-token`)**: 32 random bytes (64 hex chars), stored with mode `0600` and compared in constant time over SHA-256 digests. It grants full owner authority and is never accepted in `?token=` URL query strings. Required for all sensitive owner actions, including `/agent/sign`, `POST /identity/revoke`, `/exec/*`, `/acl/*`, `/grants/*`, `/names/*`, `/owner/harnesses*`, `/sync/devices/*`, `/direct/requests/:id/accept`, `/direct/requests/:id`, `/upgrade/apply`, `/shutdown`, `/mls/groups/*`, `/groups/secure/open-envelope`, and `/gui/show`.
2. **Browser Session Token (`POST /auth/session`)**: Exchanged from the durable token for Web GUI use. Held in daemon memory only (cleared on restart), valid for 10 minutes with a rotating refresh (`POST /auth/session/refresh`) and a sliding idle timeout (default 60 minutes). Accepted on `?token=` only for browser shell/stream routes (`/gui`, `/ws*`, `/events`, `/*/events`), bound to its session lineage so `/auth/session/revoke` or timeout terminates active SSE/WS streams. Cannot mint sessions or call durable-owner routes (`403`).
3. **Rider Token (`<data_dir>/rider-tokens.json`)**: Scoped ADR-0039 bearer token for local sub-agent harnesses, stored SHA-256 hashed with a maximum 90-day TTL and checked against sub-agent revocation on every request. Riders are bearer-only (never `?token=`) and **deny-by-default**: a rider can access only explicitly granted groups and explicit scopes (`gui:show`, `scratch:read`, `scratch:read_write`, `inbox:read`, `dm:read`, `dm:send`, `tasks:read`, `tasks:write`, `infer:use`). Host-path `/files/*` routes remain denied to riders. Presenting a rotated rider token on a non-refresh route revokes the entire token `family_id` immediately.

Within the HTTP server, every group-plane route (`/groups*`, `/history*`, `/task-lists*`, `/mls/groups*`) is classified in `GROUP_PLANE_ROUTES` (`src/server/group_access.rs`). Routes marked `PublicRead` in that table mean "no extra group-seat check beyond an authenticated local owner-class caller (durable or session token)" — never unauthenticated network access.

### Inbound Content and Local Execution

All inbound network payloads (DMs, group chat, KV values, task boards, and published group web pages) are untrusted data. Cryptographic verification proves sender identity and group/contact policy only; it never proves that content is benign.

- **Remote execution (`/exec/*`) and port forwarding (`/forwards/*`)**: Both remain default-closed until an explicit ACL entry permits the principal (`owner`, `grant`, or exact peer/target), and `x0x exec` requires `[exec].enabled = true` plus an exact command/argument allowlist.
- **Granted-store change notices (`grant.data_changed`)**: A share grant is self-signed, so holding one proves nothing about its sender. A notice is accepted only from an agent named by an active, unrevoked `Data` grant to this install, and only when that agent is a `Known` or `Trusted` contact or the grant is signed by this install's own owner. Other notices emit no event and cannot displace those of an accepted sender. A notice carries ids and a revision, never keys or values, and the granted agent stops sending when the grant ends, or when either agent is revoked.
- **Published group web pages**: Rendered by the GUI inside a script-disabled sandboxed `<iframe>`.

## 6. Non-Goals and Known Limits

- **No global traffic-analysis resistance**: Network observers, bootstrap nodes, and gossip relays can observe IP/UDP metadata, QUIC peer connections, topic subscriptions, message timing, and packet sizes. `group_delivery = "roster"` hides only the frames and ids of a non-public group's store topics from peers outside the group. A network observer still sees the connections between members and their traffic volume.
- **No defense against local root or host compromise**: Because keys, `api-token`, and local databases are stored without application-layer encryption at rest, a process running as the same local user or `root` can read keys and act as the daemon owner.
- **No confidentiality on `SignedPublic` groups or plain KV policies**: `SignedPublic` groups and `Signed`, `Allowlisted`, `AppendOnly`, and `SelfKeyed` KV stores provide authenticity and write control only; any peer on the topic can read their data.
- **Machine revocation vs. `agent.key` in TreeKEM**: Revoking a `MachineId` blocks transport, delivery, and requests from that device, but if the device still holds `agent.key`, it can derive per-group leaf secrets for groups where that `AgentId` remains seated. To cut off a lost or compromised device from TreeKEM content, revoke the `AgentId` or remove its group seat.
- **Asynchronous revocation and non-erasure**: Offline or partitioned peers continue enforcing their last received state until revocation records arrive. No cryptographic mechanism can erase plaintext already received and stored by another peer.
- **No owner-key rotation or succession**: Losing `user.key` cannot be recovered in place and requires establishing a new `UserId`.
