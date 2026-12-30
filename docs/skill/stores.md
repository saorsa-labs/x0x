# Stores, files, and history

Task lists, KV stores, files, remote exec, WebSocket, and local history. The KV store write stays in [SKILL.md](../../SKILL.md).

### 4.5 Task lists & KV stores (CRDTs)

```bash
x0x tasks create "Sprint Backlog" hsd1-tasks       # POST /task-lists {"name","topic"} -> {id}
x0x tasks add hsd1-tasks "Write integration tests" # POST /task-lists/<id>/tasks {"title","description"} -> {task_id}
x0x tasks claim hsd1-tasks <task_id>               # PATCH .../tasks/<tid> {"action":"claim"} | complete
x0x tasks delete hsd1-tasks                        # DELETE /task-lists/<id> (local leave/remove)
x0x store create shared-config team-config         # POST /stores {"name","topic"} -> {id}
x0x store delete team-config                       # DELETE /stores/<id> (local leave/remove)
curl -X PUT "http://$API/stores/team-config/greeting" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"value":"'$(echo -n hello | base64 | tr -d '\n')'","content_type":"text/plain"}'
# Join a store (anchor expected_owner out-of-band; wait_ms<=30000 / --wait-ms -> {synced,timed_out}):
curl -X POST "http://$API/stores/team-config/join" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"expected_owner":"<owner agent_id>","wait_ms":10000}'
```

**Group-scoped encrypted stores** use a separate route from ordinary `/stores` (which keep their creation policy). Callers use durable or session bearer and must be active members; rider tokens are denied by the ADR-0039 fence. `MlsEncrypted` groups (GSS or TreeKEM) get encrypted stores; `SignedPublic` groups get signed plaintext:

```bash
curl -X POST "http://$API/groups/<group_id>/stores" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"private-app-state"}'
# 201 -> {"ok":true,"id":"x0x/group/.../kv/...","store_id":"<hex>",
#         "group_id":"<stable-group-id>","topic":"...","policy":"encrypted",
#         "epoch":1,"checkpoint_available":false,"ownership":{...}}
```

Reopening the same name is idempotent (`200`). Errors: `400` empty name or unsupported group policy/plane; `404` missing group; `403` non-member or rider token (middleware + handler defense in depth); `409` withdrawn group or missing local shared secret on create. Reopening can return `200` with `epoch: 0` if secure context is unavailable (metadata success does not prove readiness). Rekey refreshes context/`epoch`; leaving, removing, or withdrawing the group retires handles (later activity fails closed). Existing ordinary `/stores` records are unchanged. See [encrypted-store API design](https://github.com/saorsa-labs/x0x/blob/main/docs/design/encrypted-kvstore.md#api-shape) and [API reference](https://github.com/saorsa-labs/x0x/blob/main/docs/api-reference.md).

Claims are advisory (never exclusive); `fence_token` fences your local replica across restarts. Ownership transfer rides ADR-0040 delegation (claiming ≠ ownership).

Claim/complete on an absent task returns retryable `404 {"error":"task_not_found","retryable":true,...}` (with current `fence_token`), not `500`: during convergence a task can be transiently absent or deleted elsewhere. Re-read and retry, or conclude it is gone.

**Joining a task list = create with the SAME topic.** There is no join verb (`TaskListId::from_topic`): another machine runs `x0x tasks create <any-name> <same-topic>` and converges via state-sync. Plain `x0x subscribe <topic>` does NOT materialize a replica. Contrast KV stores, which use `POST /stores/:id/join` anchored on the owner's `agent_id`.


#### Group Wiki/Web stores

Open a deterministic group-bound store with the full canonical group ID and
the application name (`wiki` or `web`):

```bash
curl -X POST "http://$API/groups/$GROUP_ID/stores" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"name":"wiki"}'
# -> {ok,id,store_id,group_id,topic,policy,epoch,...}
```

Use the returned `id` with the ordinary store endpoints:

```bash
curl "http://$API/stores/$STORE_ID/keys" -H "Authorization: Bearer $TOKEN"
curl "http://$API/stores/$STORE_ID/$KEY" -H "Authorization: Bearer $TOKEN"
curl -X PUT "http://$API/stores/$STORE_ID/$KEY" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"value":"<base64 bytes>","content_type":"text/markdown"}'
curl -X DELETE "http://$API/stores/$STORE_ID/$KEY" -H "Authorization: Bearer $TOKEN"
```

`$STORE_ID` and `$KEY` each occupy one URL path segment: percent-encode `/`,
`%`, `?`, `#`, spaces, and non-ASCII bytes. Check both the HTTP status and
the JSON `ok` field.
`403` means the current read/write role does not allow the operation, `404`
means the store or key is unavailable, and `409` means a binding, immutable-key,
or idempotency conflict. Do not infer success from a transport-level response.

For `SignedPublic`, reads follow the group's current public/member read policy;
writes require a current group writer. Confidential Home and TreeKEM Wiki/Web
stores use the same group-bound routes above, but remain encrypted: current
members may read, while the current role policy controls writes. Never fall back
to generic `Signed` create/join routes for any group-bound Wiki/Web store.

Retained-history bootstrap is endorsed by the current writer who serves or
imports it. That endorser is authenticated against the current group binding and
role. If historical entry authorship is surfaced, treat it as unverified
historical metadata: the current endorsement does not verify or recreate the original
authors' provenance.

#### Explicit legacy Wiki/Web recovery

The group-bound identity does not implicitly republish viewer-owned legacy
Wiki/Web stores. Discover and review an exact local source first:

```bash
curl "http://$API/groups/$GROUP_ID/stores/wiki/legacy-imports" \
  -H "Authorization: Bearer $TOKEN"
curl "http://$API/groups/$GROUP_ID/stores/wiki/legacy-imports/$SOURCE_ID" \
  -H "Authorization: Bearer $TOKEN"
```

Listing/download requires authority to read that local source. Use only the
typed `source_store_id` returned for the full canonical group ID and `wiki` or
`web`; do not construct paths or source IDs. If `ambiguous_group_prefix` is
true, stop and select the full group explicitly—no 16-character alias is chosen
implicitly. Preserve the downloaded snapshot before import.

A current group writer may endorse the reviewed source into the destination:

```bash
curl -X POST "http://$API/groups/$GROUP_ID/stores/wiki/legacy-imports/$SOURCE_ID" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"source_digest":"<digest from listing>","idempotency_key":"<stable retry key>"}'
```

Keep the same idempotency key, source ID, and `source_digest` for every retry;
reusing a key with different arguments returns `409`. Import merges CRDT history,
preserving concurrent destination state and reporting conflicts rather than
silently deleting it. If the response is lost or reports that the destination
persisted but its receipt did not, the outcome is uncertain: list the candidate
again and inspect its `imported` state. Preserve the source snapshot, then retry only with the exact same source,
digest, and idempotency key; do not create a new key to force another import.
A receipt attributes endorsement to the current writer, not to the legacy
entries' original authors.

#### Harness group keys (`x0x harness rekey`)

```bash
x0x harness rekey <label>   # new key for one harness in its own group
x0x harness rekey --all     # check every TreeKEM group of this daemon
```

x0x 0.67.1 and older derived harness keys in TreeKEM groups from public data. Both commands give local harnesses on such a key a new one and remove other members on one. `--all` leaves healthy keys alone and also covers groups no harness uses now. Run them on the computer that runs `x0xd`.

Exit 1 means a compromised key is left, or not every member's key could be checked; read stderr. `enrol`, `renew`, `grant-group` and `remove` do the same, after finishing their own work. Details: [API reference](https://github.com/saorsa-labs/x0x/blob/main/docs/api-reference.md#harness-group-keys-x0x-harness-rekey).

### 4.6 Files

```bash
x0x send-file <agent_id> <path>          # POST /files/send {"agent_id","filename","size","sha256","data_b64"|"path"}
x0x transfers                             # GET /files/transfers (also transfer-status/delete-transfer/accept/reject)
```

Recipient must be a reachable, known peer; `sha256` = hex digest of the bytes.

### 4.7 Remote exec (⚠️ high-risk, trust + ACL gated)

Runs a command on ANOTHER agent's machine. Disabled by default and fully gated on the responder: exec enabled there + sender an `Accept`-trust contact + `(agent, machine)` + exact argv in its exec ACL. Denials return `200` with a `denial_reason` (`exec_disabled`, `trust_rejected`, `argv_not_allowed`) — the refusal is in the body. argv is never shell-interpreted. See [docs/exec.md](https://github.com/saorsa-labs/x0x/blob/main/docs/exec.md).

```bash
x0x exec <agent_id> -- echo hi           # POST /exec/run {"agent_id","argv":[...],"stdin_b64"?,"timeout_ms"?}
x0x exec <agent_id> --async -- echo hi   # 202 + request_id; wait for `exec.completed` on /events
x0x exec result <request_id>             # GET /exec/run/<request_id>
x0x exec sessions                        # GET /exec/sessions — local pending + remote active sessions
x0x exec cancel <request_id>             # POST /exec/cancel
```

### 4.8 WebSocket (bidirectional)

```bash
SESSION=$(curl -s -X POST "http://$API/auth/session" -H "Authorization: Bearer $TOKEN" | jq -r .session_token)
wscat -c "ws://$API/ws?token=$SESSION"           # or /ws/direct for auto-subscribe to DMs
curl -H "Authorization: Bearer $TOKEN" "http://$API/ws/sessions"
```

Client → server: `{"type":"subscribe","topics":[...],"backfill":{"limit":N}}`, `{"type":"unsubscribe","topics":[...]}`, `{"type":"publish","topic","payload"}`, `{"type":"send_direct","agent_id","payload"}`, `{"type":"ping"}`. `backfill` is optional; when present it is an object, not an integer or boolean. **`payload` values in `publish`/`send_direct` are base64** — the server rejects non-base64 payloads with an error frame.
Server → client: `connected` (session_id, agent_id), `message` (topic, payload, origin), `direct_message` (sender, machine_id, payload, received_at), `mention` (topic, group_id, msg_id, author_agent_id, reason `mention`|`delegation`), `subscribed`/`unsubscribed` (topics), `live` (topic — transition after a requested best-effort backfill attempt), `error` (message), `pong`. `live` does not prove that history existed, its query succeeded, or every replay row reached the client; reconcile durable messages through `/history`. **`mention` frames require this session to be SUBSCRIBED to the group's topic** — routing still happens daemon-side, but an unsubscribed `/ws` session receives nothing. Multiple sessions on one topic share a single gossip subscription. A reconnect creates a new session: mint a fresh session token if needed, recreate subscriptions, and do not assume SSE/WS cursor continuation. Plain `ws://` is fine because the API is loopback by default; if you bind it non-loopback ([SKILL.md](../../SKILL.md) §1.3), front it with TLS before using `wss://`-grade flows. See the [full reconnect and replay contract](https://github.com/saorsa-labs/x0x/blob/main/docs/api-reference.md#reconnect-and-replay).

### 4.9 Identity ops (sign / verify / revoke)

Detached ML-DSA-65 signatures with a mandatory domain-separation `context` (`[a-z0-9._-]{1,64}`); the signed DST is disjoint from every internal x0x signing input.

```bash
x0x agent sign --context my-app-v1 --file -      # POST /agent/sign {"context","payload_b64"} -> signature_b64
x0x agent verify ...                             # POST /agent/verify (stateless; 200 {valid:false} on bad sig)
x0x identity revoke --agent-id <64-hex>          # POST /identity/revoke — this daemon's own agent only; cannot be undone
x0x identity revoke --machine-id <64-hex>        # this daemon's own machine only; cannot be undone
x0x identity revoke --agent-id <64-hex> --machine-id <64-hex> --move-epoch <N>   # ADR-0043 binding form: permanent (agent,machine) tombstone (all three required together)
```

`/agent/sign` is owner-plane (never reachable by riders). The one-id revoke form revokes this daemon's own agent (agent key) or own machine (machine key); it cannot revoke another agent or machine. Use `x0x owner agents revoke <AGENT_ID>` for a registered sub-agent (durable API token, loaded owner key and retained certificate required). The both-id binding form also requires owner authority. Every revoke form requires the durable API token; a session token gets `403`. `x0x identity revocations` (`GET /identity/revocations`) lists the revocation events this daemon has seen.

### 4.10 Durable history (local, ADR-0023)

Everything this daemon sent/received lands in `<data_dir>/history.db`; queries are purely LOCAL ([SKILL.md](../../SKILL.md) §5.1 — no network backfill).

```bash
x0x history scopes                                # GET /history/scopes — which scopes hold rows
x0x history list "group:<gid>" --limit 50         # GET /history?scope&since_ms&until_ms&limit&before_id
x0x history message <msg_id> --scope group:<gid>  # GET /history/message/:msg_id (scope hint for group ids)
x0x history search "group:<gid>" <terms>          # GET /history/search?scope&q= — one scope
x0x history search <terms>                        # GET /history/search?q=      — ALL scopes
x0x history stats                                 # GET /history/stats
x0x history purge "dm:<agent_hex>"                # DELETE /history?scope= — destructive LOCAL purge
```

**Discovery (#275).** Use `x0x history scopes` when you lack a scope string: returns `scope`, `scope_kind`/`scope_id`, `rows`, `newest_seen_at_ms` ordered by `(scope_kind, scope_id)`. Page via `--after-scope <canonical>` (`next_after_scope`); `--limit` defaults to 100 (max 500). Only scopes with retained rows appear — retention/`history purge` shrink counts and can remove scopes; this reflects local storage, not network completeness.

`history search` distinguishes forms by arg count: two positionals search one scope, one searches all retained scopes. Both paginate via `--before-id` / `next_before_id`; malformed scope or empty query returns `400`.

**Auth:** `GET /history/search` and `GET /history/scopes` are **owner-only** (riders get `403` under ADR-0039). Rider `GET /history` stays limited to granted `group:` scopes (limit clamped to 100).

Encrypted-group symphony lists use the topic `x0x.group.<group_id>.symphony.<list_id>` and seal deltas with the group key (#895).

Back to [SKILL.md](../../SKILL.md).
