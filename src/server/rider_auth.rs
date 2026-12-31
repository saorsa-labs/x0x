//! ADR-0039 rider authentication: `ActorContext`, the persisted
//! rider-token store, and the deny-by-default route predicate.
//!
//! A **rider** is a harness process that authenticates to the owner's
//! daemon with a scoped bearer token instead of the durable API token
//! (gapcheck blockers 21/22/24). Riders are a distinct principal class:
//!
//! - The durable API token and browser session tokens resolve to
//!   [`ActorContext::Owner`] — full control plane, exactly as before.
//! - A rider token resolves to [`ActorContext::Rider`] with the identity
//!   of the registered sub-agent it belongs to and its granted scopes.
//! - Every route NOT in [`rider_route_allowed`] rejects a rider token
//!   with `403` **before any handler runs** — deny-by-default. In
//!   particular `/agent/sign`, `/exec/*`, `/owner/*`, `/identity/*`,
//!   `/shutdown` and every admin surface are permanently
//!   rider-forbidden, so the daemon can never be turned into an
//!   unscoped signing or exec oracle through a rider credential.
//! - `POST /gui/show` is on that list only when the token carries
//!   [`GUI_SHOW_SCOPE`]. A scopeless rider is `403` `missing_scope`.
//! - An unknown, expired, or revoked bearer is `401` —
//!   indistinguishable from any other bad token.
//!
//! Rider tokens are 32 random bytes (64 hex chars), stored **hashed**
//! (SHA-256) at rest in `<data_dir>/rider-tokens.json`, and carry an
//! expiry and revocation time so lifecycle survives a daemon restart
//! (blocker 24). Revocation takes effect on the next request — the
//! middleware validates against the live store on every call, no
//! restart, no cache.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

pub(in crate::server) use x0x_api::harness::SCRATCH_STORE_NAME;
use x0x_api::harness::{parse_rider_stores, DataAccess};
pub(super) use x0x_api::harness::{RiderStoreGrant, RIDER_MAX_GROUPS, RIDER_SCOPES};
/// Default rider-token lifetime: 30 days (A04 amendment, 8 Dec 2026).
pub(super) const RIDER_DEFAULT_TTL_SECS: u64 = 30 * 24 * 60 * 60;
/// Maximum rider-token lifetime: 90 days.
pub(super) const RIDER_MAX_TTL_SECS: u64 = 90 * 24 * 60 * 60;
/// Default PoP auto-refresh envelope: 365 days (always capped by `cert_not_after`).
pub(super) const RIDER_DEFAULT_REFRESH_ENVELOPE_SECS: u64 = 365 * 24 * 60 * 60;
/// Maximum PoP refreshes allowed per token family per rolling hour.
pub(super) const RIDER_MAX_REFRESHES_PER_HOUR: usize = 10;
/// Minimum interval between self-reported adapter status updates per token.
pub(super) const RIDER_STATUS_MIN_INTERVAL_SECS: u64 = 2;
/// Maximum rows a rider may pull from `GET /history` or `GET /rider/inbox` per request.
pub(super) const RIDER_HISTORY_MAX_LIMIT: usize = x0x_api::harness::RIDER_INBOX_MAX_LIMIT;

/// The first defined rider-token scope (ADR 0083 slice 2).
pub(super) const GUI_SHOW_SCOPE: &str = "gui:show";

/// Scratch read scope (issue #1094, ADR 0075 decision 5): the token may
/// read the `scratch` store of its granted groups.
pub(super) const SCRATCH_READ_SCOPE: &str = "scratch:read";

/// Scratch read-write scope (issue #1094, ADR 0075 decision 5): the token
/// may read, write and open the `scratch` store of its granted groups.
pub(super) const SCRATCH_READ_WRITE_SCOPE: &str = "scratch:read_write";

/// Durable per-rider inbox, SSE, status, PoP refresh, and peer veto scope (A04, 8 Dec 2026).
pub(super) const INBOX_READ_SCOPE: &str = "inbox:read";
/// Scoped rider DM read (filtered strictly to DMs targeting this rider's `sub_agent_id`).
pub(super) const DM_READ_SCOPE: &str = "dm:read";
/// Scoped rider DM send (embeds verified `RiderProvenance` inside the signed envelope).
pub(super) const DM_SEND_SCOPE: &str = "dm:send";
/// Group-scoped CRDT task read.
pub(super) const TASKS_READ_SCOPE: &str = "tasks:read";
/// Group-scoped CRDT task write (ownership transfer remains gated separately).
pub(super) const TASKS_WRITE_SCOPE: &str = "tasks:write";
/// Use of the loopback `/v1` inference gateway (E3a, D12).
pub(super) const INFER_USE_SCOPE: &str = "infer:use";

/// File name of the persisted rider-token store, in the daemon data dir.
pub(super) const RIDER_TOKENS_FILE: &str = "rider-tokens.json";

/// The per-request acting principal, resolved by the auth middleware and
/// inserted into the request extensions (ADR-0039, gapcheck blocker 22).
///
/// Handlers that care (the rider send/read surfaces) extract it with
/// `Extension<ActorContext>`; every other handler keeps using
/// `state.agent` unchanged — the deny-by-default predicate in the
/// middleware, not a handler-side audit, is what keeps riders off the
/// rest of the control plane.
#[derive(Debug, Clone)]
pub(super) enum ActorContext {
    /// The durable API token (`durable: true`) or a browser session
    /// token (`durable: false`) — the human owner's control plane.
    /// Also the context for exempt paths (`/health`, CORS preflights)
    /// with `durable: false`. Owner-ADMIN acts — certifying sub-agents,
    /// minting/revoking rider tokens, agent signing, remote exec,
    /// shutdown, sync-device enrollment, and delegation issuance
    /// (issue #446) — require `durable: true` (review fix: a
    /// 10-minute session bearer must not mint 90-day credentials,
    /// permanent signatures, or owner-signed certificates);
    /// read-only surfaces accept either.
    Owner { durable: bool },
    /// A scoped rider token: acts as the registered `sub_agent_id`
    /// through this daemon. `groups` is the explicit named-group grant
    /// list (Home is additionally always permitted).
    Rider {
        /// Hex `AgentId` of the registered sub-agent.
        sub_agent_id: String,
        /// Opaque numeric id of the rider token.
        token_id: u64,
        /// SHA-256 hex of the rider token (hashed-at-rest identifier).
        token_hash: String,
        /// Granted named-group ids (in addition to Home).
        groups: Vec<String>,
        /// Rider-token scopes. Empty means the default token, which
        /// cannot call `POST /gui/show`.
        scopes: Vec<String>,
        /// Effective store grants ([`RiderTokenRecord::effective_stores`]).
        /// Empty means no store other than scratch.
        stores: Vec<RiderStoreGrant>,
    },
}

impl ActorContext {
    /// Whether this actor may operate on `group_id`. Owners are
    /// unrestricted; a rider may only reach groups explicitly granted
    /// to its token (review r4: the implicit Home grant is GONE — Home
    /// is delegated like any other group, or not reachable at all).
    pub(super) fn rider_allows_group(&self, group_id: &str) -> bool {
        match self {
            ActorContext::Owner { .. } => true,
            ActorContext::Rider { groups, .. } => groups.iter().any(|g| g.as_str() == group_id),
        }
    }

    /// `true` only for the durable API token — the authority required
    /// for owner-admin acts (`/owner/agents/issue`, the rider-token
    /// lifecycle, agent revocation). Session bearers are refused here
    /// (review fix: no privilege amplification from a 10-minute browser
    /// token), but they are not read-only on other owner routes.
    pub(super) fn is_durable_owner(&self) -> bool {
        matches!(self, ActorContext::Owner { durable: true })
    }
}

/// Deny-by-default route predicate: the COMPLETE set of routes a rider
/// token may reach (ADR-0039 "send to Home + explicitly named groups,
/// bounded history read"). Everything else — including `/agent/sign`,
/// `/exec/*`, `/owner/*`, `/identity/*`, `/shutdown`, every diagnostic
/// and admin surface — returns `403` for riders in the middleware.
///
/// The concrete minimal set:
///
/// - `POST /groups/:id/send` — send to a `SignedPublic` named group
///   (per-group scope still checked in the handler; Home is not
///   `SignedPublic` and uses the secure plane below).
/// - `POST /groups/:id/secure/encrypt` — the send surface for
///   `MlsEncrypted` groups, which is what Home is (ADR-0038).
/// - `GET /history` — bounded read (scope restricted to granted groups
///   in the handler, limit clamped to [`RIDER_HISTORY_MAX_LIMIT`]).
/// - `POST /gui/show` — only when `scopes` contains [`GUI_SHOW_SCOPE`].
/// - The `/v1` inference routes — only with [`INFER_USE_SCOPE`].
///   The send, encrypt, and history rows ignore `scopes`.
///
/// The scratch rows (#1094, ADR 0075 decision 5) live in
/// [`rider_scratch_route_allowed`], which the middleware consults as a
/// second predicate, and the rows for granted stores (#2878) in
/// [`rider_store_route_allowed`]; all deny by default.
pub(super) fn rider_route_allowed(
    method: &axum::http::Method,
    path: &str,
    scopes: &[String],
) -> bool {
    use axum::http::Method;
    if *method == Method::POST && path == "/gui/show" {
        return scopes_allow_gui_show(scopes);
    }
    if x0x_api::ai_openai::is_v1_route(method.as_str(), path) {
        return scopes_allow_infer(scopes);
    }
    if matches!(
        (method.as_str(), path),
        ("GET", "/rider/inbox")
            | ("GET", "/rider/directory")
            | ("GET", "/rider/node")
            | ("GET", "/rider/groups")
            | ("POST", "/rider/inbox/ack")
            | ("GET", "/rider/events")
            | ("POST", "/rider/status")
            | ("POST", "/rider/refresh")
            | ("POST", "/rider/veto")
    ) {
        return scopes_allow_inbox(scopes);
    }
    if *method == Method::POST && path == "/rider/dm/send" {
        return scopes_allow_dm_send(scopes);
    }
    if is_task_read_path(method, path) {
        return scopes_allow_tasks(scopes, false);
    }
    if is_task_write_path(method, path) {
        return scopes_allow_tasks(scopes, true);
    }
    // `files:read` / `files:write` stay reserved until group-sandboxed blob
    // endpoints exist; raw host-path `/files/*` routes remain rider-denied.
    match *method {
        Method::POST => {
            is_group_send_path(path) || is_secure_encrypt_path(path) || is_secure_send_path(path)
        }
        Method::GET => path == "/history",
        _ => false,
    }
}

/// Shared predicate for `POST /gui/show`: the token lists `gui:show`.
pub(super) fn scopes_allow_gui_show(scopes: &[String]) -> bool {
    scopes.iter().any(|scope| scope == GUI_SHOW_SCOPE)
}

pub(super) fn scopes_allow_infer(scopes: &[String]) -> bool {
    scopes.iter().any(|scope| scope == INFER_USE_SCOPE)
}

pub(super) fn scopes_allow_inbox(scopes: &[String]) -> bool {
    scopes.iter().any(|scope| scope == INBOX_READ_SCOPE)
}

pub(super) fn scopes_allow_dm_read(scopes: &[String]) -> bool {
    scopes.iter().any(|scope| scope == DM_READ_SCOPE)
}

pub(super) fn scopes_allow_dm_send(scopes: &[String]) -> bool {
    scopes.iter().any(|scope| scope == DM_SEND_SCOPE)
}

pub(super) fn scopes_allow_tasks(scopes: &[String], write: bool) -> bool {
    scopes
        .iter()
        .any(|scope| scope == TASKS_WRITE_SCOPE || (!write && scope == TASKS_READ_SCOPE))
}

fn is_task_read_path(method: &axum::http::Method, path: &str) -> bool {
    if *method != axum::http::Method::GET {
        return false;
    }
    let Some(rest) = path.strip_prefix("/task-lists/") else {
        return false;
    };
    let segs: Vec<&str> = rest.split('/').collect();
    matches!(segs.as_slice(), [id, "tasks"] if !id.is_empty())
}

fn is_task_write_path(method: &axum::http::Method, path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/task-lists/") else {
        return false;
    };
    let segs: Vec<&str> = rest.split('/').collect();
    match (method.as_str(), segs.as_slice()) {
        ("POST", [id, "tasks"]) if !id.is_empty() => true,
        ("PATCH", [id, "tasks", task_id]) if !id.is_empty() && !task_id.is_empty() => true,
        _ => false,
    }
}

/// Accept only the defined scopes. An empty list is the default minimal token.
/// Duplicates collapse to a single entry.
/// `Err` is the rejected scope text, with no added words.
pub(super) fn parse_rider_scopes(scopes: &[String]) -> Result<Vec<String>, String> {
    let mut parsed = Vec::new();
    for scope in scopes {
        let Some(known) = RIDER_SCOPES.iter().find(|known| *known == scope) else {
            return Err(scope.clone());
        };
        if !parsed.iter().any(|have| have == known) {
            parsed.push((*known).to_string());
        }
    }
    Ok(parsed)
}

/// Whether the token's scratch scope admits a read (`scratch:read` or
/// `scratch:read_write`) or, with `write`, a write (`scratch:read_write`
/// only). No scratch scope is `scratch: none` — the ADR 0075 default.
pub(super) fn scopes_allow_scratch(scopes: &[String], write: bool) -> bool {
    scopes
        .iter()
        .any(|scope| scope == SCRATCH_READ_WRITE_SCOPE || (!write && scope == SCRATCH_READ_SCOPE))
}

/// JSON body for a rider that reached `POST /gui/show` without the scope.
pub(super) fn missing_gui_show_scope_body() -> serde_json::Value {
    serde_json::json!({
        "error": format!("rider token is missing scope {GUI_SHOW_SCOPE}"),
        "reason": "missing_scope",
    })
}

/// JSON body for a rider that reached a `/v1` route without `infer:use`.
pub(super) fn missing_infer_scope_body() -> serde_json::Value {
    serde_json::json!({
        "error": format!("rider token is missing scope {INFER_USE_SCOPE}"),
        "reason": "missing_scope",
    })
}

/// Handler admission for `POST /gui/show`. The same predicate as
/// [`rider_route_allowed`]. Tests call the handler without middleware,
/// so the handler repeats this check.
pub(super) enum AdmitGuiShow {
    /// `rider` is true only for a rider token that carries `gui:show`.
    Allow { rider: bool },
    /// `403` JSON. The durable-owner refusal has no `reason`.
    Forbidden(serde_json::Value),
}

pub(super) fn admit_gui_show(actor: &ActorContext) -> AdmitGuiShow {
    match actor {
        ActorContext::Owner { durable: true } => AdmitGuiShow::Allow { rider: false },
        ActorContext::Owner { durable: false } => AdmitGuiShow::Forbidden(serde_json::json!({
            "error": "/gui/show requires the durable API token (not a session token)"
        })),
        ActorContext::Rider { scopes, .. } if scopes_allow_gui_show(scopes) => {
            AdmitGuiShow::Allow { rider: true }
        }
        ActorContext::Rider { .. } => AdmitGuiShow::Forbidden(missing_gui_show_scope_body()),
    }
}

/// `true` for exactly `/groups/<id>/send` (two segments after the
/// prefix). Static prefixes like `/groups/discover` cannot collide
/// because the second segment must be the literal `send`.
fn is_group_send_path(path: &str) -> bool {
    is_two_segment_action(path, "send")
}

/// `true` for exactly `/groups/<id>/secure/encrypt`.
fn is_secure_encrypt_path(path: &str) -> bool {
    match path.strip_prefix("/groups/") {
        Some(rest) => {
            let mut segs = rest.split('/');
            segs.next().is_some_and(|id| !id.is_empty())
                && segs.next() == Some("secure")
                && segs.next() == Some("encrypt")
                && segs.next().is_none()
        }
        None => false,
    }
}

/// `true` for exactly `/groups/<id>/secure/send`.
fn is_secure_send_path(path: &str) -> bool {
    match path.strip_prefix("/groups/") {
        Some(rest) => {
            let mut segs = rest.split('/');
            segs.next().is_some_and(|id| !id.is_empty())
                && segs.next() == Some("secure")
                && segs.next() == Some("send")
                && segs.next().is_none()
        }
        None => false,
    }
}

/// `true` when `path` is `/groups/<nonempty-id>/<action>` for exactly
/// the given single-segment action.
fn is_two_segment_action(path: &str, action: &str) -> bool {
    match path.strip_prefix("/groups/") {
        Some(rest) => {
            let mut segs = rest.split('/');
            segs.next().is_some_and(|id| !id.is_empty())
                && segs.next() == Some(action)
                && segs.next().is_none()
        }
        None => false,
    }
}

/// Strict percent-decode of one path segment. `None` on a malformed or
/// non-UTF-8 encoding — the caller denies.
pub(super) fn percent_decode_segment(segment: &str) -> Option<String> {
    fn hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_val(*bytes.get(i + 1)?)?;
            let lo = hex_val(*bytes.get(i + 2)?)?;
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Whether `store_id` is the scratch-store topic of a group on the
/// token's grant list (ADR 0075 decision 4). Group stores publish under
/// `x0x/group/<gid>/kv/<store digest hex>` — the digest, not the literal
/// store name ([`crate::kv::encrypted::group_store_identity`]) — so the
/// check recomputes the scratch digest from the grant-list gid and
/// compares the WHOLE topic. A topic that spells `scratch` literally is
/// not a group store and is refused.
pub(super) fn is_granted_scratch_topic(store_id: &str, groups: &[String]) -> bool {
    let Some((gid, _)) = store_id
        .strip_prefix("x0x/group/")
        .and_then(|rest| rest.split_once("/kv/"))
    else {
        return false;
    };
    groups.iter().any(|g| g == gid)
        && crate::kv::encrypted::group_store_identity(gid, SCRATCH_STORE_NAME).1 == store_id
}

/// Issue #1094 / ADR 0075 decision 5 — the scratch rows of the rider
/// matrix. Deny-by-default stands; this admits EXACTLY:
///
/// - `POST /groups/:id/stores` with `scratch:read_write` — the handler
///   additionally requires `name == "scratch"` and the group grant
///   (`admit_group_store_route`), so a rider can open only the scratch
///   store of a granted group;
/// - `GET /stores/:id/keys` and `GET /stores/:id/:key` with
///   `scratch:read` or `scratch:read_write`;
/// - `PUT /stores/:id/:key` and `DELETE /stores/:id/:key` with
///   `scratch:read_write`;
///
/// where `:id` strictly percent-decodes to the DERIVED scratch topic
/// (`group_store_identity(gid, "scratch")`) of a group on the token's
/// grant list.
/// The auth middleware ADDITIONALLY requires the open store at that
/// topic to be group-bound (sealed or group-signed) before admitting a
/// rider, so a personal store planted at a scratch-shaped topic stays
/// out of reach. A rider never reaches any other store, and a token
/// without a scratch scope (`scratch: none`, the default) changes
/// nothing.
pub(super) fn rider_scratch_route_allowed(
    method: &axum::http::Method,
    path: &str,
    scopes: &[String],
    groups: &[String],
) -> bool {
    use axum::http::Method;
    if *method == Method::POST {
        return is_two_segment_action(path, "stores") && scopes_allow_scratch(scopes, true);
    }
    let Some((store_id, write)) = store_key_route(method, path) else {
        return false;
    };
    scopes_allow_scratch(scopes, write) && is_granted_scratch_topic(&store_id, groups)
}

/// The decoded store id and whether the request writes, for exactly
/// `GET /stores/:id/keys` and `GET|PUT|DELETE /stores/:id/:key`.
fn store_key_route(method: &axum::http::Method, path: &str) -> Option<(String, bool)> {
    use axum::http::Method;
    let write = match *method {
        Method::GET => false,
        Method::PUT | Method::DELETE => true,
        _ => return None,
    };
    let mut segs = path.strip_prefix("/stores/")?.split('/');
    let (Some(id_enc), Some(tail), None) = (segs.next(), segs.next(), segs.next()) else {
        return None;
    };
    if id_enc.is_empty() || tail.is_empty() {
        return None;
    }
    Some((percent_decode_segment(id_enc)?, write))
}

/// The grant that admits `store_id`, matched on the whole derived topic
/// ([`crate::kv::encrypted::group_store_identity`]).
pub(super) fn granted_store<'a>(
    store_id: &str,
    stores: &'a [RiderStoreGrant],
    write: bool,
) -> Option<&'a RiderStoreGrant> {
    let wanted = if write {
        DataAccess::Rw
    } else {
        DataAccess::Ro
    };
    stores.iter().find(|grant| {
        grant.access.covers(wanted)
            && grant.store != SCRATCH_STORE_NAME
            && crate::kv::encrypted::group_store_identity(&grant.group, &grant.store).1 == store_id
    })
}

/// Issue #2878: the key routes of an owner-granted store. A grant covers
/// keys only: opening, creating, joining and listing stores stay denied,
/// with write access too.
///
/// The middleware also requires the open store to be group-bound, and the
/// handlers check the live group
/// ([`super::group_access::admit_rider_store_key`]).
pub(super) fn rider_store_route_allowed(
    method: &axum::http::Method,
    path: &str,
    stores: &[RiderStoreGrant],
) -> bool {
    !stores.is_empty()
        && store_key_route(method, path)
            .is_some_and(|(store_id, write)| granted_store(&store_id, stores, write).is_some())
}

pub(in crate::server) fn route_rider_access(
    method: &axum::http::Method,
    path_template: &str,
) -> &'static str {
    let concrete = super::auth::materialize_template_path(path_template);
    if super::auth::is_exempt_from_bearer(method, &concrete) {
        return "exempt";
    }
    if rider_route_allowed(method, &concrete, &[]) {
        return "base";
    }
    let mut allowed_scopes: Vec<&'static str> = Vec::new();
    for &scope in RIDER_SCOPES {
        if rider_route_allowed(method, &concrete, &[scope.to_string()]) {
            allowed_scopes.push(scope);
        }
    }
    match allowed_scopes.as_slice() {
        [scope] => return scope,
        [TASKS_READ_SCOPE, TASKS_WRITE_SCOPE] | [TASKS_WRITE_SCOPE, TASKS_READ_SCOPE] => {
            return "tasks:read|tasks:write";
        }
        _ => {}
    }
    if rider_scratch_route_allowed(
        method,
        &concrete,
        &[SCRATCH_READ_WRITE_SCOPE.to_string()],
        &[],
    ) {
        return SCRATCH_READ_WRITE_SCOPE;
    }
    if let Some((_, write)) = store_key_route(method, &concrete) {
        return if write {
            "scratch_or_store:write"
        } else {
            "scratch_or_store:read"
        };
    }
    "denied"
}

/// `grants` with the derived store id that the `/stores/:id` routes take. A
/// rider cannot list or open the store, so this is where it learns the id.
pub(super) fn store_grants_json(grants: &[RiderStoreGrant]) -> Vec<serde_json::Value> {
    grants
        .iter()
        .map(|grant| {
            serde_json::json!({
                "group": grant.group,
                "store": grant.store,
                "access": grant.access,
                "id": crate::kv::encrypted::group_store_identity(&grant.group, &grant.store).1,
            })
        })
        .collect()
}

/// Closed enum for self-reported adapter runtime state (`POST /rider/status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum RiderAdapterState {
    Idle,
    Busy,
    Error,
}

/// Self-reported adapter status (untrusted, rate-limited, in-memory only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(super) struct RiderSelfStatus {
    pub state: RiderAdapterState,
    pub updated_at_unix: u64,
    pub self_reported: bool,
}

/// One persisted rider token. The token SECRET is never stored — only
/// its SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct RiderTokenRecord {
    /// Opaque numeric id (monotonic per install).
    pub token_id: u64,
    /// SHA-256 hex of the 64-hex-char token secret.
    pub token_hash: String,
    /// Hex `AgentId` of the registered sub-agent this token acts as.
    pub sub_agent_id: String,
    /// Granted named-group ids.
    pub groups: Vec<String>,
    /// Rider-token scopes. Absent on a pre-change record, which loads
    /// as an empty list and therefore has no `gui:show`.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Operator label.
    pub label: Option<String>,
    /// Unix seconds when the token was issued.
    pub issued_at: u64,
    /// Unix seconds after which the token is invalid.
    pub expires_at: u64,
    /// BLAKE3 hex of the sub-agent certificate this token was issued
    /// against (review fix #2: the token is bound to the exact
    /// issuance).
    pub cert_digest: String,
    /// The bound certificate's expiry — the token can never outlive
    /// its certificate even if `expires_at` is later.
    pub cert_not_after: Option<u64>,
    /// The sub-agent-signed delegation capability bound at issuance
    /// (review r3, option B). `None` only for records predating the
    /// capability requirement — such tokens cannot produce a
    /// receiver-verifiable rider send and are refused at the send path.
    #[serde(default)]
    pub delegation: Option<crate::groups::RiderDelegation>,
    /// Unix seconds when the token was revoked, if it was.
    #[serde(default)]
    pub revoked_at: Option<u64>,
    /// Stable family id across PoP rotations (`0` on legacy records -> `token_id`).
    #[serde(default)]
    pub family_id: u64,
    /// Monotonic rotation counter within `family_id` (`0` at initial issue).
    #[serde(default)]
    pub refresh_seq: u64,
    /// Immutable refresh envelope ceiling set at initial issue.
    #[serde(default)]
    pub max_refresh_until: Option<u64>,
    /// Immutable group ceiling set at initial issue (`empty` on legacy -> `groups`).
    #[serde(default)]
    pub ceiling_groups: Vec<String>,
    /// Immutable scope ceiling set at initial issue (`empty` on legacy -> `scopes`).
    #[serde(default)]
    pub ceiling_scopes: Vec<String>,
    /// Granted stores besides scratch. Read [`Self::effective_stores`] to
    /// authorize a request.
    #[serde(default)]
    pub stores: Vec<RiderStoreGrant>,
    /// Immutable store ceiling set at initial issue. Unlike the group and
    /// scope ceilings, empty always means no store: it never falls back to
    /// `stores`.
    #[serde(default)]
    pub ceiling_stores: Vec<RiderStoreGrant>,
    /// Unix seconds when this token was cleanly rotated out (distinct from `revoked_at`).
    #[serde(default)]
    pub rotated_at: Option<u64>,
    /// Replacement `token_id` when rotated.
    #[serde(default)]
    pub superseded_by: Option<u64>,
    /// Floor timestamp (unix seconds) for inbox history visibility (`0` on legacy -> `issued_at`).
    #[serde(default)]
    pub granted_at: u64,
}

impl RiderTokenRecord {
    pub(super) fn effective_family_id(&self) -> u64 {
        if self.family_id == 0 {
            self.token_id
        } else {
            self.family_id
        }
    }

    pub(super) fn effective_granted_at(&self) -> u64 {
        if self.granted_at == 0 {
            self.issued_at
        } else {
            self.granted_at
        }
    }

    pub(super) fn effective_ceiling_groups(&self) -> &[String] {
        if self.ceiling_groups.is_empty() && !self.groups.is_empty() {
            &self.groups
        } else {
            &self.ceiling_groups
        }
    }

    pub(super) fn effective_ceiling_scopes(&self) -> &[String] {
        if self.ceiling_scopes.is_empty() && !self.scopes.is_empty() {
            &self.scopes
        } else {
            &self.ceiling_scopes
        }
    }

    /// Store grants inside both the ceiling and the token's current groups.
    pub(super) fn effective_stores(&self) -> Vec<RiderStoreGrant> {
        self.stores
            .iter()
            .filter(|grant| {
                self.groups.contains(&grant.group)
                    && self.ceiling_stores.iter().any(|cap| cap.covers(grant))
            })
            .cloned()
            .collect()
    }

    /// Whether a refresh must carry a v3 store proof. A v2 signature does not
    /// cover stores.
    pub(super) fn needs_store_proof(&self) -> bool {
        !self.stores.is_empty() || !self.ceiling_stores.is_empty()
    }
}

/// Outcome of validating a bearer token on a normal (non-refresh) route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RiderValidateOutcome {
    Valid(ValidatedRider),
    /// A rotated-out token was presented on a normal route: triggers immediate
    /// family revocation and owner alert.
    RotatedReuse {
        family_id: u64,
        token_id: u64,
        sub_agent_id: String,
    },
    Invalid,
}

/// Outcome of resolving a bearer token on `POST /rider/refresh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RefreshLookup {
    pub presented: RiderTokenRecord,
    pub family_head: RiderTokenRecord,
    pub was_rotated: bool,
}

/// Errors returned by [`RiderTokenStore::rotate_family`].
#[derive(Debug)]
pub(super) enum RotateRiderError {
    FamilyRevoked,
    ConcurrentRotation,
    EnvelopeExhausted,
    ScopeWidening(String),
    GroupWidening(String),
    StoreWidening(String),
    UnknownScope(String),
    InvalidStores(String),
    RateLimited,
    Persist(std::io::Error),
}

/// A validated rider credential — the data the middleware puts into
/// [`ActorContext::Rider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ValidatedRider {
    pub token_id: u64,
    pub sub_agent_id: String,
    pub token_hash: String,
    pub groups: Vec<String>,
    pub scopes: Vec<String>,
    pub stores: Vec<RiderStoreGrant>,
}

/// `POST /owner/riders` maps [`IssueRiderError::UnknownScope`] and
/// [`IssueRiderError::InvalidStores`] to HTTP 400 and [`IssueRiderError::Persist`] to HTTP 500.
#[derive(Debug)]
pub(super) enum IssueRiderError {
    Persist(std::io::Error),
    UnknownScope(String),
    InvalidStores(String),
}

impl std::fmt::Display for IssueRiderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Persist(error) => write!(f, "{error}"),
            Self::UnknownScope(scope) => write!(f, "unknown rider scope: {scope}"),
            Self::InvalidStores(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for IssueRiderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Persist(error) => Some(error),
            Self::UnknownScope(_) | Self::InvalidStores(_) => None,
        }
    }
}

/// SHA-256 hex of a token secret.
fn token_hash_hex(token: &str) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(token.as_bytes());
    hex::encode(digest)
}

/// Constant-time equality of two SHA-256 hex digests (review fix #6:
/// token matching must not leak digest bytes through early-exit string
/// comparison). Both sides decode to fixed 32-byte buffers first; a
/// malformed hex digest simply never matches.
fn constant_time_hex_eq(a: &str, b: &str) -> bool {
    match (hex::decode(a), hex::decode(b)) {
        (Ok(a), Ok(b)) if a.len() == 32 && b.len() == 32 => {
            use subtle::ConstantTimeEq;
            a.ct_eq(&b).into()
        }
        _ => false,
    }
}

/// Persists as the plain JSON map `{"next_id": u64, "tokens": {id: rec}}`.
#[derive(Debug, Default, Serialize, Deserialize)]
struct RiderTokenFile {
    next_id: u64,
    tokens: BTreeMap<String, RiderTokenRecord>,
}

/// The rider-token store: in-memory map guarded by a tokio mutex, with
/// every mutation persisted atomically to `<data_dir>/rider-tokens.json`.
pub(super) struct RiderTokenStore {
    path: PathBuf,
    next_id: u64,
    records: BTreeMap<u64, RiderTokenRecord>,
    changes_tx: watch::Sender<u64>,
    self_statuses: BTreeMap<u64, RiderSelfStatus>,
    refresh_history: BTreeMap<u64, Vec<u64>>,
}

/// STRICT typed probe of the persisted rider-token file, returning every
/// granted group id (#449 P4 review r3).
///
/// [`RiderTokenStore::load`] flattens read AND schema failures to an empty
/// store — correct for authentication, which fails closed by granting
/// nothing. An observation gate needs the distinction: an unreadable or
/// wrong-schema file is not proof that the durable grant set is empty. A
/// generic-JSON probe would not do, since `null` and a wrong-typed `tokens`
/// field are valid JSON this schema rejects.
///
/// `Ok(None)` = file absent · `Ok(Some(ids))` = parsed and schema-valid ·
/// `Err(why)` = present but unreadable or wrong schema.
pub(super) async fn probe_granted_groups_strict(
    path: &std::path::Path,
) -> Result<Option<Vec<String>>, String> {
    match tokio::fs::read(path).await {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
        Ok(bytes) => match serde_json::from_slice::<RiderTokenFile>(&bytes) {
            Ok(file) => Ok(Some(
                file.tokens
                    .into_values()
                    .flat_map(|record| record.groups)
                    .collect(),
            )),
            Err(e) => Err(e.to_string()),
        },
    }
}

impl RiderTokenStore {
    /// Load the store from `path` (a missing file is an empty store; a
    /// corrupt file is logged and treated as empty — rider tokens fail
    /// closed, they can never grant more than was persisted).
    pub(super) async fn load(path: PathBuf) -> Self {
        let parsed = match tokio::fs::read(&path).await {
            Ok(bytes) => serde_json::from_slice::<RiderTokenFile>(&bytes)
                .map_err(|e| {
                    tracing::warn!(
                        "failed to parse {}: {e} — rider tokens start empty (fail closed)",
                        path.display()
                    );
                    e
                })
                .ok(),
            Err(_) => None,
        };
        let (changes_tx, _) = watch::channel(0u64);
        match parsed {
            Some(file) => {
                let records = file
                    .tokens
                    .into_iter()
                    .filter_map(|(k, v)| k.parse::<u64>().ok().map(|id| (id, v)))
                    .collect();
                Self {
                    path,
                    next_id: file.next_id.max(1),
                    records,
                    changes_tx,
                    self_statuses: BTreeMap::new(),
                    refresh_history: BTreeMap::new(),
                }
            }
            None => Self {
                path,
                next_id: 1,
                records: BTreeMap::new(),
                changes_tx,
                self_statuses: BTreeMap::new(),
                refresh_history: BTreeMap::new(),
            },
        }
    }

    fn notify_change(&self) {
        let next = self.changes_tx.borrow().saturating_add(1);
        let _ = self.changes_tx.send(next);
    }

    pub(super) fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.changes_tx.subscribe()
    }

    /// Persist the current state atomically. Failures are returned to
    /// the caller: an unpersisted token must not be reported as issued.
    async fn persist(&self) -> std::io::Result<()> {
        let file = RiderTokenFile {
            next_id: self.next_id,
            tokens: self
                .records
                .iter()
                .map(|(id, rec)| (id.to_string(), rec.clone()))
                .collect(),
        };
        let bytes = serde_json::to_vec_pretty(&file)
            .map_err(|e| std::io::Error::other(format!("serialize rider tokens: {e}")))?;
        crate::secret_file::write_secret_file(&self.path, &bytes).await
    }

    /// [`Self::issue_with_stores`] with no store grant.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn issue(
        &mut self,
        sub_agent_id: String,
        groups: Vec<String>,
        label: Option<String>,
        ttl_secs: u64,
        cert_digest: String,
        cert_not_after: Option<u64>,
        delegation: Option<crate::groups::RiderDelegation>,
        now_unix: u64,
        scopes: Vec<String>,
    ) -> Result<(String, RiderTokenRecord), IssueRiderError> {
        self.issue_with_stores(
            sub_agent_id,
            groups,
            label,
            ttl_secs,
            cert_digest,
            cert_not_after,
            delegation,
            now_unix,
            scopes,
            Vec::new(),
        )
        .await
    }

    /// Issue a new rider token. Returns the one-time secret (shown to
    /// the caller exactly once) alongside its record.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn issue_with_stores(
        &mut self,
        sub_agent_id: String,
        groups: Vec<String>,
        label: Option<String>,
        ttl_secs: u64,
        cert_digest: String,
        cert_not_after: Option<u64>,
        delegation: Option<crate::groups::RiderDelegation>,
        now_unix: u64,
        scopes: Vec<String>,
        stores: Vec<RiderStoreGrant>,
    ) -> Result<(String, RiderTokenRecord), IssueRiderError> {
        let default_envelope = now_unix.saturating_add(RIDER_DEFAULT_REFRESH_ENVELOPE_SECS);
        let max_refresh_until = Some(
            cert_not_after.map_or(default_envelope, |cert_exp| default_envelope.min(cert_exp)),
        );
        self.issue_with_envelope(
            sub_agent_id,
            groups,
            label,
            ttl_secs,
            cert_digest,
            cert_not_after,
            delegation,
            now_unix,
            scopes,
            stores,
            max_refresh_until,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn issue_with_envelope(
        &mut self,
        sub_agent_id: String,
        groups: Vec<String>,
        label: Option<String>,
        ttl_secs: u64,
        cert_digest: String,
        cert_not_after: Option<u64>,
        delegation: Option<crate::groups::RiderDelegation>,
        now_unix: u64,
        scopes: Vec<String>,
        stores: Vec<RiderStoreGrant>,
        max_refresh_until: Option<u64>,
    ) -> Result<(String, RiderTokenRecord), IssueRiderError> {
        let scopes = match parse_rider_scopes(&scopes) {
            Ok(scopes) => scopes,
            Err(scope) => return Err(IssueRiderError::UnknownScope(scope)),
        };
        let stores =
            parse_rider_stores(&stores, &groups).map_err(IssueRiderError::InvalidStores)?;
        use rand::RngCore;
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        let token = hex::encode(secret);
        let token_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let max_refresh_until =
            max_refresh_until.map(|cap| cert_not_after.map_or(cap, |cert_exp| cap.min(cert_exp)));
        let record = RiderTokenRecord {
            token_id,
            token_hash: token_hash_hex(&token),
            sub_agent_id,
            ceiling_groups: groups.clone(),
            groups,
            ceiling_scopes: scopes.clone(),
            scopes,
            ceiling_stores: stores.clone(),
            stores,
            label,
            issued_at: now_unix,
            expires_at: now_unix.saturating_add(ttl_secs.max(1)),
            cert_digest,
            cert_not_after,
            delegation,
            revoked_at: None,
            family_id: token_id,
            refresh_seq: 0,
            max_refresh_until,
            rotated_at: None,
            superseded_by: None,
            granted_at: now_unix,
        };
        self.records.insert(token_id, record.clone());
        if let Err(e) = self.persist().await {
            self.records.remove(&token_id);
            return Err(IssueRiderError::Persist(e));
        }
        self.notify_change();
        Ok((token, record))
    }

    pub(super) fn delegation_of(&self, token_id: u64) -> Option<crate::groups::RiderDelegation> {
        let record = self.records.get(&token_id)?;
        if record.revoked_at.is_some() || record.rotated_at.is_some() {
            return None;
        }
        record.delegation.clone()
    }

    pub(super) fn get_live_record(&self, token_id: u64, now_unix: u64) -> Option<RiderTokenRecord> {
        let record = self.records.get(&token_id)?;
        if record.revoked_at.is_some()
            || record.rotated_at.is_some()
            || now_unix >= record.expires_at
            || record
                .cert_not_after
                .is_some_and(|not_after| now_unix >= not_after)
        {
            return None;
        }
        Some(record.clone())
    }

    /// The live record of the family that `token_id` belongs to. A PoP refresh
    /// rotates `token_id` out and keeps the family live; revoking any token of
    /// the family ends it.
    pub(super) fn live_family_head(
        &self,
        token_id: u64,
        now_unix: u64,
    ) -> Option<RiderTokenRecord> {
        let family_id = self.records.get(&token_id)?.effective_family_id();
        let head = self
            .records
            .values()
            .filter(|r| r.effective_family_id() == family_id && r.rotated_at.is_none())
            .max_by_key(|r| r.token_id)?;
        self.get_live_record(head.token_id, now_unix)
    }

    pub(super) fn validate_with_reuse(&self, token: &str, now_unix: u64) -> RiderValidateOutcome {
        let hash = token_hash_hex(token);
        let Some(record) = self
            .records
            .values()
            .find(|r| constant_time_hex_eq(&r.token_hash, &hash))
        else {
            return RiderValidateOutcome::Invalid;
        };
        if record.revoked_at.is_some() {
            return RiderValidateOutcome::Invalid;
        }
        if record.rotated_at.is_some() {
            return RiderValidateOutcome::RotatedReuse {
                family_id: record.effective_family_id(),
                token_id: record.token_id,
                sub_agent_id: record.sub_agent_id.clone(),
            };
        }
        if now_unix >= record.expires_at {
            return RiderValidateOutcome::Invalid;
        }
        if record
            .cert_not_after
            .is_some_and(|not_after| now_unix >= not_after)
        {
            return RiderValidateOutcome::Invalid;
        }
        RiderValidateOutcome::Valid(ValidatedRider {
            token_id: record.token_id,
            sub_agent_id: record.sub_agent_id.clone(),
            token_hash: record.token_hash.clone(),
            groups: record.groups.clone(),
            scopes: record.scopes.clone(),
            stores: record.effective_stores(),
        })
    }

    /// Validate a presented bearer token. `None` for unknown, expired,
    /// rotated, or revoked tokens — and for tokens whose bound certificate
    /// has expired.
    #[cfg(test)]
    pub(super) fn validate(&self, token: &str, now_unix: u64) -> Option<ValidatedRider> {
        match self.validate_with_reuse(token, now_unix) {
            RiderValidateOutcome::Valid(v) => Some(v),
            RiderValidateOutcome::RotatedReuse { .. } | RiderValidateOutcome::Invalid => None,
        }
    }

    /// Resolve a token presented to `POST /rider/refresh` (accepts either the
    /// active family head or a rotated predecessor for crash-safe PoP retry,
    /// rejecting any revoked or expired family).
    pub(super) fn lookup_for_refresh(&self, token: &str, now_unix: u64) -> Option<RefreshLookup> {
        let hash = token_hash_hex(token);
        let presented = self
            .records
            .values()
            .find(|r| constant_time_hex_eq(&r.token_hash, &hash))?
            .clone();
        if presented.revoked_at.is_some() {
            return None;
        }
        let family_id = presented.effective_family_id();
        // If any token in the family has been revoked, the whole family is dead.
        if self
            .records
            .values()
            .any(|r| r.effective_family_id() == family_id && r.revoked_at.is_some())
        {
            return None;
        }
        let family_head = self
            .records
            .values()
            .filter(|r| r.effective_family_id() == family_id && r.rotated_at.is_none())
            .max_by_key(|r| r.token_id)?
            .clone();
        if family_head.revoked_at.is_some()
            || now_unix >= family_head.expires_at
            || family_head
                .cert_not_after
                .is_some_and(|not_after| now_unix >= not_after)
        {
            return None;
        }
        Some(RefreshLookup {
            was_rotated: presented.rotated_at.is_some(),
            presented,
            family_head,
        })
    }

    /// Atomically rotate `family_id` into a new token with verified PoP
    /// delegation, verifying expected head under the same lock so concurrent
    /// refreshes cannot double-rotate and accidentally trigger reuse revocation.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn rotate_family(
        &mut self,
        family_id: u64,
        expected_head_id: u64,
        expected_head_seq: u64,
        requested_groups: Vec<String>,
        requested_scopes: Vec<String>,
        requested_stores: Vec<RiderStoreGrant>,
        ttl_secs: u64,
        delegation_not_after: u64,
        delegation: crate::groups::RiderDelegation,
        now_unix: u64,
    ) -> Result<(String, RiderTokenRecord, u64), RotateRiderError> {
        let parsed_scopes =
            parse_rider_scopes(&requested_scopes).map_err(RotateRiderError::UnknownScope)?;
        // A store grant ends with the grant of its group.
        let mut kept_stores = requested_stores;
        kept_stores.retain(|grant| requested_groups.contains(&grant.group));
        let parsed_stores = parse_rider_stores(&kept_stores, &requested_groups)
            .map_err(RotateRiderError::InvalidStores)?;

        if self
            .records
            .values()
            .any(|r| r.effective_family_id() == family_id && r.revoked_at.is_some())
        {
            return Err(RotateRiderError::FamilyRevoked);
        }
        let head = self
            .records
            .values()
            .filter(|r| r.effective_family_id() == family_id && r.rotated_at.is_none())
            .max_by_key(|r| r.token_id)
            .cloned()
            .ok_or(RotateRiderError::FamilyRevoked)?;
        if head.token_id != expected_head_id || head.refresh_seq != expected_head_seq {
            return Err(RotateRiderError::ConcurrentRotation);
        }

        let envelope_cap = head
            .max_refresh_until
            .unwrap_or(head.expires_at)
            .min(head.cert_not_after.unwrap_or(u64::MAX));
        if now_unix >= envelope_cap {
            return Err(RotateRiderError::EnvelopeExhausted);
        }

        let allowed_groups: BTreeSet<&str> = head
            .effective_ceiling_groups()
            .iter()
            .map(String::as_str)
            .collect();
        for g in &requested_groups {
            if !allowed_groups.contains(g.as_str()) {
                return Err(RotateRiderError::GroupWidening(g.clone()));
            }
        }
        let allowed_scopes: BTreeSet<&str> = head
            .effective_ceiling_scopes()
            .iter()
            .map(String::as_str)
            .collect();
        for s in &parsed_scopes {
            if !allowed_scopes.contains(s.as_str()) {
                return Err(RotateRiderError::ScopeWidening(s.clone()));
            }
        }
        if let Some(wider) = parsed_stores
            .iter()
            .find(|grant| !head.ceiling_stores.iter().any(|cap| cap.covers(grant)))
        {
            return Err(RotateRiderError::StoreWidening(wider.store.clone()));
        }

        let cutoff = now_unix.saturating_sub(3_600);
        let hist = self.refresh_history.entry(family_id).or_default();
        hist.retain(|&ts| ts >= cutoff);
        if hist.len() >= RIDER_MAX_REFRESHES_PER_HOUR {
            return Err(RotateRiderError::RateLimited);
        }

        use rand::RngCore;
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        let token = hex::encode(secret);
        let new_id = self.next_id;
        let prev_id = head.token_id;
        let new_expires = now_unix
            .saturating_add(ttl_secs.clamp(1, RIDER_MAX_TTL_SECS))
            .min(envelope_cap)
            .min(delegation_not_after);
        if new_expires <= now_unix {
            return Err(RotateRiderError::EnvelopeExhausted);
        }

        let new_record = RiderTokenRecord {
            token_id: new_id,
            token_hash: token_hash_hex(&token),
            sub_agent_id: head.sub_agent_id.clone(),
            groups: requested_groups,
            scopes: parsed_scopes,
            stores: parsed_stores,
            label: head.label.clone(),
            issued_at: now_unix,
            expires_at: new_expires,
            cert_digest: head.cert_digest.clone(),
            cert_not_after: head.cert_not_after,
            delegation: Some(delegation),
            revoked_at: None,
            family_id,
            refresh_seq: head.refresh_seq.saturating_add(1),
            max_refresh_until: head.max_refresh_until,
            ceiling_groups: head.effective_ceiling_groups().to_vec(),
            ceiling_scopes: head.effective_ceiling_scopes().to_vec(),
            ceiling_stores: head.ceiling_stores.clone(),
            rotated_at: None,
            superseded_by: None,
            granted_at: head.effective_granted_at(),
        };

        self.next_id = self.next_id.saturating_add(1);
        if let Some(prev) = self.records.get_mut(&prev_id) {
            prev.rotated_at = Some(now_unix);
            prev.superseded_by = Some(new_id);
        }
        self.records.insert(new_id, new_record.clone());

        if let Err(e) = self.persist().await {
            self.records.remove(&new_id);
            if let Some(prev) = self.records.get_mut(&prev_id) {
                prev.rotated_at = None;
                prev.superseded_by = None;
            }
            self.next_id = new_id;
            return Err(RotateRiderError::Persist(e));
        }

        self.refresh_history
            .entry(family_id)
            .or_default()
            .push(now_unix);
        self.notify_change();
        Ok((token, new_record, prev_id))
    }

    /// Atomically revoke every token in `family_id` (persist-or-fail).
    pub(super) async fn revoke_family(
        &mut self,
        family_id: u64,
        now_unix: u64,
    ) -> Result<usize, std::io::Error> {
        let mut revoked_ids = Vec::new();
        for record in self.records.values_mut() {
            if record.effective_family_id() == family_id && record.revoked_at.is_none() {
                record.revoked_at = Some(now_unix);
                revoked_ids.push(record.token_id);
            }
        }
        if revoked_ids.is_empty() {
            return Ok(0);
        }
        if let Err(e) = self.persist().await {
            for id in revoked_ids {
                if let Some(record) = self.records.get_mut(&id) {
                    record.revoked_at = None;
                }
            }
            return Err(e);
        }
        self.notify_change();
        Ok(revoked_ids.len())
    }

    pub(super) fn set_self_status(
        &mut self,
        token_id: u64,
        state: RiderAdapterState,
        now_unix: u64,
    ) -> Result<RiderSelfStatus, u64> {
        if let Some(prev) = self.self_statuses.get(&token_id) {
            let elapsed = now_unix.saturating_sub(prev.updated_at_unix);
            if elapsed < RIDER_STATUS_MIN_INTERVAL_SECS {
                return Err(RIDER_STATUS_MIN_INTERVAL_SECS - elapsed);
            }
        }
        let status = RiderSelfStatus {
            state,
            updated_at_unix: now_unix,
            self_reported: true,
        };
        self.self_statuses.insert(token_id, status);
        Ok(status)
    }

    pub(super) fn family_exists(&self, sub_agent_id: &str, family_id: u64) -> bool {
        self.records
            .values()
            .any(|r| r.sub_agent_id == sub_agent_id && r.effective_family_id() == family_id)
    }

    pub(super) fn record_by_id(&self, token_id: u64) -> Option<RiderTokenRecord> {
        self.records.get(&token_id).cloned()
    }

    pub(super) fn self_status(&self, token_id: u64) -> Option<RiderSelfStatus> {
        self.self_statuses.get(&token_id).copied()
    }

    /// Revoke one token by id. `Ok(false)` when the id is unknown;
    /// `Err` when the revocation could not be made DURABLE — the
    /// in-memory mutation is rolled back so the token stays valid
    /// everywhere and the caller reports failure (review fix #3:
    /// revocation is persist-or-fail, never fail-open across a
    /// restart).
    #[cfg(test)]
    pub(super) async fn revoke(
        &mut self,
        token_id: u64,
        now_unix: u64,
    ) -> Result<bool, std::io::Error> {
        let Some(record) = self.records.get_mut(&token_id) else {
            return Ok(false);
        };
        if record.revoked_at.is_some() {
            return Ok(true);
        }
        record.revoked_at = Some(now_unix);
        if let Err(e) = self.persist().await {
            // Roll back: on disk the token is still live, so it must
            // remain live in memory too. The caller surfaces the error.
            if let Some(record) = self.records.get_mut(&token_id) {
                record.revoked_at = None;
            }
            return Err(e);
        }
        self.notify_change();
        Ok(true)
    }

    /// Revoke every token bound to `sub_agent_id` (used when the
    /// sub-agent itself is revoked via `DELETE /owner/agents/:id`).
    /// Same persist-or-fail contract as [`revoke`](Self::revoke): on a
    /// persistence failure every in-memory mutation is rolled back and
    /// the error is returned (the caller's cert-level revocation and
    /// the middleware's per-request agent-revocation check still fence
    /// the tokens).
    pub(super) async fn revoke_for_agent(
        &mut self,
        sub_agent_id: &str,
        now_unix: u64,
    ) -> Result<usize, std::io::Error> {
        let mut revoked_ids = Vec::new();
        for record in self.records.values_mut() {
            if record.sub_agent_id == sub_agent_id && record.revoked_at.is_none() {
                record.revoked_at = Some(now_unix);
                revoked_ids.push(record.token_id);
            }
        }
        if revoked_ids.is_empty() {
            return Ok(0);
        }
        if let Err(e) = self.persist().await {
            for id in revoked_ids {
                if let Some(record) = self.records.get_mut(&id) {
                    record.revoked_at = None;
                }
            }
            return Err(e);
        }
        self.notify_change();
        Ok(revoked_ids.len())
    }

    /// All records, ordered by id (for `GET /owner/riders`). No secrets.
    pub(super) fn list(&self) -> Vec<RiderTokenRecord> {
        self.records.values().cloned().collect()
    }

    #[cfg(test)]
    pub(super) fn mutate_record_for_test(
        &mut self,
        token_id: u64,
        f: impl FnOnce(&mut RiderTokenRecord),
    ) {
        if let Some(rec) = self.records.get_mut(&token_id) {
            f(rec);
            let next = self.changes_tx.borrow().wrapping_add(1);
            let _ = self.changes_tx.send(next);
        }
    }

    /// Whether at least one live (non-revoked, non-expired, non-rotated,
    /// family-live) rider token carries an inbox or DM read scope.
    pub(super) fn has_live_inbox_reader(&self, now_unix: u64) -> bool {
        let revoked_families: BTreeSet<u64> = self
            .records
            .values()
            .filter(|r| r.revoked_at.is_some())
            .map(RiderTokenRecord::effective_family_id)
            .collect();
        self.records.values().any(|record| {
            record.revoked_at.is_none()
                && record.rotated_at.is_none()
                && record.superseded_by.is_none()
                && now_unix < record.expires_at
                && record
                    .cert_not_after
                    .is_none_or(|not_after| now_unix < not_after)
                && record.max_refresh_until.is_none_or(|cap| now_unix < cap)
                && !revoked_families.contains(&record.effective_family_id())
                && (scopes_allow_inbox(&record.scopes) || scopes_allow_dm_read(&record.scopes))
        })
    }
}

/// Current wall-clock unix seconds (best effort; never panics).
pub(super) fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use axum::http::Method;
    use x0x_api::harness::{
        FILES_READ_SCOPE, FILES_WRITE_SCOPE, SCOPE_CONTACTS_BLOCK, SCOPE_CONTACTS_READ,
    };

    // ── Route predicate: the deny-by-default scope matrix ──────────────

    #[test]
    fn rider_routes_allow_exactly_send_secure_encrypt_and_history() {
        // WHY: ADR-0039 validation — the allowlist must be minimal and
        // exact; a fuzzy match here would silently widen rider reach.
        assert!(rider_route_allowed(
            &Method::POST,
            "/groups/abc123/send",
            &[]
        ));
        assert!(rider_route_allowed(
            &Method::POST,
            "/groups/abc123/secure/encrypt",
            &[],
        ));
        assert!(rider_route_allowed(&Method::GET, "/history", &[]));
    }

    #[test]
    fn rider_routes_reject_signing_exec_owner_and_admin_surfaces() {
        // WHY: gapcheck blocker 21 — a rider credential must never turn
        // the daemon into a signing/exec oracle or reach owner/admin
        // surfaces. These are the exact abuse paths named there.
        let forbidden = [
            ("/agent/sign", Method::POST),
            ("/agent/verify", Method::POST),
            ("/identity/revoke", Method::POST),
            ("/exec/run", Method::POST),
            ("/exec/cancel", Method::POST),
            ("/owner/agents", Method::GET),
            ("/owner/agents/issue", Method::POST),
            ("/owner/agents/abc", Method::DELETE),
            ("/owner/riders", Method::POST),
            // #1383: the machine census leaks the owner's device set and
            // this machine's version/policy digest — owner-only.
            ("/owner/machines", Method::GET),
            ("/shutdown", Method::POST),
            ("/publish", Method::POST),
            ("/direct/send", Method::POST),
            ("/groups", Method::POST),
            ("/groups/abc", Method::GET),
            ("/groups/abc/members", Method::POST),
            ("/groups/abc/secure/decrypt", Method::POST),
            ("/history/search", Method::GET),
            // Issue #275 added cross-scope search and scope discovery. Both
            // stay OUTSIDE the ADR-0039 allowlist: either would hand a rider
            // rows or row counts for scopes it was never granted.
            ("/history/scopes", Method::GET),
            ("/history/stats", Method::GET),
            ("/history/policy", Method::GET),
            ("/history/retain", Method::POST),
            ("/history", Method::DELETE),
            ("/files/send", Method::POST),
            ("/files/transfers/tx-1", Method::DELETE),
            ("/forwards", Method::POST),
            // Empty scopes: POST /gui/show stays forbidden.
            ("/gui/show", Method::POST),
            // Deleting a forward removes the owner's persisted record.
            ("/forwards/127.0.0.1:8022", Method::DELETE),
        ];
        for (path, method) in forbidden {
            assert!(
                !rider_route_allowed(&method, path, &[]),
                "{method} {path} must be rider-forbidden"
            );
        }
    }

    #[test]
    fn rider_route_predicate_rejects_lookalike_paths() {
        // WHY: path confusion (`/groups/discover/send`, empty ids,
        // deeper nesting) must not slip through a prefix/ends-with match.
        for path in [
            "/groups//send",
            "/groups/send",
            "/groups/a/b/send",
            "/groups/discover",
            "/groups/abc/secure/encrypt/extra",
            "/groups/abc/secure",
            "/vgroups/abc/send",
            "/history/",
        ] {
            assert!(
                !rider_route_allowed(&Method::POST, path, &[]) || path == "/groups/a/b/send", // POST-only lookalike set
                "lookalike {path} must not be allowed for POST"
            );
        }
        assert!(!rider_route_allowed(&Method::GET, "/history/", &[]));
        assert!(!rider_route_allowed(&Method::PUT, "/history", &[]));
    }

    // ── Scratch rows (#1094, ADR 0075 decision 5) ───────────────────────

    fn scratch_store_path(gid: &str) -> String {
        let (_, topic) = crate::kv::encrypted::group_store_identity(gid, SCRATCH_STORE_NAME);
        format!("/stores/{}", topic.replace('/', "%2F"))
    }

    #[test]
    fn scratch_scopes_parse_and_dedupe() {
        // WHY: ADR 0075 Q5 — the scope set widens by exactly these two
        // names; anything else still fails closed at issuance.
        let parsed = parse_rider_scopes(&[
            SCRATCH_READ_SCOPE.to_string(),
            SCRATCH_READ_SCOPE.to_string(),
            GUI_SHOW_SCOPE.to_string(),
            SCRATCH_READ_WRITE_SCOPE.to_string(),
        ])
        .expect("known scopes parse");
        assert_eq!(
            parsed,
            vec![
                SCRATCH_READ_SCOPE.to_string(),
                GUI_SHOW_SCOPE.to_string(),
                SCRATCH_READ_WRITE_SCOPE.to_string(),
            ]
        );
        assert_eq!(
            parse_rider_scopes(&["scratch:write".to_string()]),
            Err("scratch:write".to_string()),
            "undefined scratch scope spellings stay refused"
        );
        assert_eq!(
            parse_rider_scopes(&["scratch".to_string()]),
            Err("scratch".to_string())
        );
    }

    #[test]
    fn scratch_matrix_scope_gates_read_and_write() {
        // WHY: issue #1094 acceptance — a rider with scope `none`
        // (no scratch scope) or `read` cannot write; `read_write` can.
        let gid = "stable-g";
        let groups = vec![gid.to_string()];
        let read = vec![SCRATCH_READ_SCOPE.to_string()];
        let rw = vec![SCRATCH_READ_WRITE_SCOPE.to_string()];
        let keys = format!("{}/keys", scratch_store_path(gid));
        let key = format!("{}/note", scratch_store_path(gid));

        // scope none (default): nothing is admitted.
        for method in [Method::GET, Method::PUT, Method::DELETE] {
            assert!(
                !rider_scratch_route_allowed(&method, &key, &[], &groups),
                "{method} must be denied without a scratch scope"
            );
        }
        assert!(!rider_scratch_route_allowed(
            &Method::POST,
            "/groups/g/stores",
            &[],
            &groups
        ));

        // read: GET only.
        assert!(rider_scratch_route_allowed(
            &Method::GET,
            &keys,
            &read,
            &groups
        ));
        assert!(rider_scratch_route_allowed(
            &Method::GET,
            &key,
            &read,
            &groups
        ));
        assert!(!rider_scratch_route_allowed(
            &Method::PUT,
            &key,
            &read,
            &groups
        ));
        assert!(!rider_scratch_route_allowed(
            &Method::DELETE,
            &key,
            &read,
            &groups
        ));
        assert!(
            !rider_scratch_route_allowed(&Method::POST, "/groups/g/stores", &read, &groups),
            "opening the store is a write"
        );

        // read_write: all four, plus the open route.
        assert!(rider_scratch_route_allowed(
            &Method::GET,
            &keys,
            &rw,
            &groups
        ));
        assert!(rider_scratch_route_allowed(
            &Method::PUT,
            &key,
            &rw,
            &groups
        ));
        assert!(rider_scratch_route_allowed(
            &Method::DELETE,
            &key,
            &rw,
            &groups
        ));
        assert!(rider_scratch_route_allowed(
            &Method::POST,
            "/groups/g/stores",
            &rw,
            &groups
        ));
    }

    #[test]
    fn scratch_matrix_is_store_and_group_exact() {
        // WHY: ADR 0075 §5 — a rider never reaches notes, wiki, personal
        // stores, task lists or an ungranted group's scratch; a
        // store-name or group check bug would expose them.
        let groups = vec!["granted".to_string()];
        let rw = vec![SCRATCH_READ_WRITE_SCOPE.to_string()];
        let denied = [
            // another group's scratch store
            format!("{}/k", scratch_store_path("other")),
            // prefix near-miss on the grant
            format!("{}/k", scratch_store_path("grante")),
            // a non-scratch store of the granted group (real derived topic)
            format!(
                "/stores/{}/k",
                crate::kv::encrypted::group_store_identity("granted", "notes")
                    .1
                    .replace('/', "%2F")
            ),
            // a LITERAL scratch-named topic — group stores publish under
            // the derived digest, so a planted literal name is refused
            "/stores/x0x%2Fgroup%2Fgranted%2Fkv%2Fscratch/k".to_string(),
            // a personal store named scratch
            "/stores/scratch/k".to_string(),
            // nested-key shapes beyond the route's two segments
            format!("{}/a/b", scratch_store_path("granted")),
            // store listing stays owner-only
            "/stores".to_string(),
            // malformed percent-encoding fails closed
            "/stores/x0x%2%2Fgroup/k".to_string(),
            // an encoded extra path segment inside the group id
            "/stores/x0x%2Fgroup%2Fgranted%2Fextra%2Fkv%2Fscratch/k".to_string(),
        ];
        for path in &denied {
            assert!(
                !rider_scratch_route_allowed(&Method::GET, path, &rw, &groups),
                "GET {path} must be denied"
            );
        }
        // "/join" IS a valid key segment name for GET/PUT of a key named
        // join on the scratch store — but POST join is not admitted.
        assert!(!rider_scratch_route_allowed(
            &Method::POST,
            &format!("{}/join", scratch_store_path("granted")),
            &rw,
            &groups
        ));
        // The granted scratch store itself is admitted.
        assert!(rider_scratch_route_allowed(
            &Method::GET,
            &format!("{}/k", scratch_store_path("granted")),
            &rw,
            &groups
        ));
    }

    #[test]
    fn scratch_topic_is_derived_and_group_exact() {
        // WHY: group stores publish under the DERIVED store digest
        // (group_store_identity), never the literal name — the predicate
        // must match exactly that topic, for exactly a granted group.
        let groups = vec!["g1".to_string()];
        let derived =
            |gid: &str, name: &str| crate::kv::encrypted::group_store_identity(gid, name).1;
        assert!(is_granted_scratch_topic(
            &derived("g1", SCRATCH_STORE_NAME),
            &groups
        ));
        // The literal name is not a group-store topic.
        assert!(!is_granted_scratch_topic(
            "x0x/group/g1/kv/scratch",
            &groups
        ));
        // Another store of the same group.
        assert!(!is_granted_scratch_topic(&derived("g1", "notes"), &groups));
        // An ungranted group's scratch store.
        assert!(!is_granted_scratch_topic(
            &derived("g2", SCRATCH_STORE_NAME),
            &groups
        ));
        // g2's digest planted under g1's prefix (whole-topic equality).
        let (_, g2_topic) = crate::kv::encrypted::group_store_identity("g2", SCRATCH_STORE_NAME);
        let digest = g2_topic.rsplit('/').next().unwrap_or_default();
        assert!(!is_granted_scratch_topic(
            &format!("x0x/group/g1/kv/{digest}"),
            &groups
        ));
        assert!(!is_granted_scratch_topic("", &groups));
        assert!(!is_granted_scratch_topic("x0x/group/g1/kv/", &groups));
    }

    // ── Store grants (#2878) ────────────────────────────────────────────

    fn store_grant(group: &str, store: &str, access: DataAccess) -> RiderStoreGrant {
        RiderStoreGrant {
            group: group.to_string(),
            store: store.to_string(),
            access,
        }
    }

    fn store_path(gid: &str, name: &str) -> String {
        let (_, topic) = crate::kv::encrypted::group_store_identity(gid, name);
        format!("/stores/{}", topic.replace('/', "%2F"))
    }

    fn test_delegation() -> crate::groups::RiderDelegation {
        crate::groups::RiderDelegation {
            cert_b64: String::new(),
            payload_b64: String::new(),
            signature: String::new(),
        }
    }

    async fn issue_for_stores(
        store: &mut RiderTokenStore,
        stores: Vec<RiderStoreGrant>,
    ) -> Result<(String, RiderTokenRecord), IssueRiderError> {
        store
            .issue_with_stores(
                "aa".repeat(32),
                vec!["g1".to_string(), "g2".to_string()],
                None,
                3_600,
                "digest".to_string(),
                None,
                None,
                1_000,
                vec![INBOX_READ_SCOPE.to_string()],
                stores,
            )
            .await
    }

    async fn rotate_stores(
        store: &mut RiderTokenStore,
        head: &RiderTokenRecord,
        groups: &[&str],
        stores: Vec<RiderStoreGrant>,
    ) -> Result<RiderTokenRecord, RotateRiderError> {
        store
            .rotate_family(
                head.effective_family_id(),
                head.token_id,
                head.refresh_seq,
                groups.iter().map(|g| (*g).to_string()).collect(),
                vec![INBOX_READ_SCOPE.to_string()],
                stores,
                3_600,
                1_000 + 3_600,
                test_delegation(),
                1_001,
            )
            .await
            .map(|(_, record, _)| record)
    }

    #[test]
    fn default_token_reaches_no_custom_store() {
        let groups = vec!["g1".to_string()];
        let all: Vec<String> = RIDER_SCOPES.iter().map(|s| (*s).to_string()).collect();
        let key = format!("{}/k", store_path("g1", "canvas"));
        for method in [Method::GET, Method::PUT, Method::DELETE] {
            assert!(!rider_store_route_allowed(&method, &key, &[]));
            assert!(!rider_scratch_route_allowed(&method, &key, &all, &groups));
            assert!(!rider_route_allowed(&method, &key, &all));
        }
    }

    #[test]
    fn store_grant_admits_only_the_keys_of_its_own_store() {
        let ro = [store_grant("g1", "canvas", DataAccess::Ro)];
        let rw = [store_grant("g1", "canvas", DataAccess::Rw)];
        let base = store_path("g1", "canvas");
        let key = format!("{base}/k");
        for path in [&key, &format!("{base}/keys")] {
            assert!(rider_store_route_allowed(&Method::GET, path, &ro));
            assert!(rider_store_route_allowed(&Method::GET, path, &rw));
        }
        for method in [Method::PUT, Method::DELETE] {
            assert!(!rider_store_route_allowed(&method, &key, &ro));
            assert!(rider_store_route_allowed(&method, &key, &rw));
        }

        let sibling = format!("{}/k", store_path("g1", "notes"));
        let other_group = format!("{}/k", store_path("g2", "canvas"));
        let scratch = format!("{}/k", store_path("g1", SCRATCH_STORE_NAME));
        for path in [
            sibling.as_str(),
            &other_group,
            &scratch,
            "/stores/canvas/k",
            "/stores/x0x%2Fgroup%2Fg1%2Fkv%2Fcanvas/k",
            &format!("{base}/a/b"),
        ] {
            for method in [Method::GET, Method::PUT, Method::DELETE] {
                assert!(
                    !rider_store_route_allowed(&method, path, &rw),
                    "{method} {path}"
                );
            }
        }
        // A scratch entry that did not come through validation grants nothing.
        assert!(!rider_store_route_allowed(
            &Method::GET,
            &scratch,
            &[store_grant("g1", SCRATCH_STORE_NAME, DataAccess::Rw)]
        ));
    }

    #[test]
    fn write_grant_does_not_manage_list_or_watch_stores() {
        let rw = [store_grant("g1", "canvas", DataAccess::Rw)];
        let base = store_path("g1", "canvas");
        for (method, path) in [
            (Method::POST, "/groups/g1/stores".to_string()),
            (Method::POST, "/stores".to_string()),
            (Method::GET, "/stores".to_string()),
            (Method::POST, format!("{base}/join")),
            (Method::POST, format!("{base}/seal")),
            (Method::DELETE, base.clone()),
            (Method::PATCH, base.clone()),
            (Method::PATCH, format!("{base}/k")),
            (
                Method::GET,
                "/groups/g1/stores/wiki/legacy-imports".to_string(),
            ),
            (Method::GET, "/events".to_string()),
            (Method::GET, "/direct/events".to_string()),
            (Method::GET, "/ws".to_string()),
            (Method::GET, "/ws/direct".to_string()),
            (Method::POST, "/subscribe".to_string()),
        ] {
            let all: Vec<String> = RIDER_SCOPES
                .iter()
                .filter(|s| !s.starts_with("scratch:"))
                .map(|s| (*s).to_string())
                .collect();
            assert!(
                !rider_store_route_allowed(&method, &path, &rw)
                    && !rider_route_allowed(&method, &path, &all),
                "{method} {path}"
            );
        }
    }

    #[tokio::test]
    async fn refresh_keeps_stores_inside_the_immutable_ceiling() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(RIDER_TOKENS_FILE);
        let mut store = RiderTokenStore::load(path.clone()).await;
        let canvas_ro = store_grant("g1", "canvas", DataAccess::Ro);
        let board_rw = store_grant("g2", "board", DataAccess::Rw);
        let ceiling = vec![canvas_ro.clone(), board_rw.clone()];
        let (_, head) = issue_for_stores(&mut store, ceiling.clone())
            .await
            .expect("issue");
        assert!(head.needs_store_proof());

        for wider in [
            store_grant("g1", "canvas", DataAccess::Rw),
            store_grant("g1", "board", DataAccess::Ro),
            store_grant("g1", "notes", DataAccess::Ro),
        ] {
            assert!(matches!(
                rotate_stores(&mut store, &head, &["g1", "g2"], vec![wider]).await,
                Err(RotateRiderError::StoreWidening(_))
            ));
        }

        let head = rotate_stores(&mut store, &head, &["g1"], ceiling.clone())
            .await
            .expect("drop g2");
        assert_eq!(head.stores, vec![canvas_ro], "the stores of g2 go with it");
        assert_eq!(head.ceiling_stores, ceiling);

        let head = rotate_stores(&mut store, &head, &["g1", "g2"], Vec::new())
            .await
            .expect("narrow to none");
        assert!(head.effective_stores().is_empty());
        assert!(head.needs_store_proof(), "the ceiling still needs a proof");

        let reloaded = RiderTokenStore::load(path).await;
        assert_eq!(reloaded.record_by_id(head.token_id), Some(head));
    }

    #[tokio::test]
    async fn empty_store_ceiling_never_widens_or_falls_back() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut store = RiderTokenStore::load(dir.path().join(RIDER_TOKENS_FILE)).await;
        let (_, head) = issue_for_stores(&mut store, Vec::new())
            .await
            .expect("issue");
        assert!(!head.needs_store_proof());
        let canvas = store_grant("g1", "canvas", DataAccess::Ro);
        assert!(matches!(
            rotate_stores(&mut store, &head, &["g1", "g2"], vec![canvas.clone()]).await,
            Err(RotateRiderError::StoreWidening(_))
        ));

        // Entries without a ceiling, as a damaged file could hold.
        store.mutate_record_for_test(head.token_id, |rec| rec.stores = vec![canvas.clone()]);
        let head = store.record_by_id(head.token_id).expect("record");
        assert!(head.effective_stores().is_empty());
        assert!(matches!(
            rotate_stores(&mut store, &head, &["g1", "g2"], vec![canvas]).await,
            Err(RotateRiderError::StoreWidening(_))
        ));
    }

    #[tokio::test]
    async fn v068_record_loads_with_scratch_and_without_store_grants() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut store = RiderTokenStore::load(dir.path().join(RIDER_TOKENS_FILE)).await;
        let (_, record) = store
            .issue(
                "aa".repeat(32),
                vec!["g1".to_string()],
                None,
                3_600,
                "digest".to_string(),
                None,
                None,
                1_000,
                vec![SCRATCH_READ_WRITE_SCOPE.to_string()],
            )
            .await
            .expect("issue");
        let mut json = serde_json::to_value(&record).expect("serialize");
        let fields = json.as_object_mut().expect("object");
        assert!(fields.remove("stores").is_some());
        assert!(fields.remove("ceiling_stores").is_some());
        let old: RiderTokenRecord = serde_json::from_value(json).expect("v0.68 record");
        assert_eq!(old, record);
        assert!(!old.needs_store_proof());
        assert!(rider_scratch_route_allowed(
            &Method::PUT,
            &format!("{}/k", scratch_store_path("g1")),
            &old.scopes,
            &old.groups
        ));
    }

    #[test]
    // #1166 S5: unit test of the grant predicate itself — the ceiling
    // governs call sites, not the definition it polices.
    #[allow(clippy::disallowed_methods)]
    fn rider_group_scope_explicit_grants_only() {
        // WHY (review r4): there is NO implicit Home grant — a rider
        // reaches exactly the groups on its explicit grant list (which
        // mirror the sub-agent-signed delegation scopes); owners are
        // unrestricted.
        let owner = ActorContext::Owner { durable: true };
        let rider = ActorContext::Rider {
            sub_agent_id: "aa".repeat(32),
            token_id: 1,
            token_hash: "deadbeef".to_string(),
            groups: vec!["group-b".to_string()],
            scopes: Vec::new(),
            stores: Vec::new(),
        };
        assert!(owner.rider_allows_group("anything"));
        assert!(rider.rider_allows_group("group-b"), "granted group");
        assert!(
            !rider.rider_allows_group("group-a"),
            "ungranted group must be denied — including Home unless delegated"
        );
    }

    // ── Token store lifecycle ──────────────────────────────────────────

    #[tokio::test]
    async fn rider_token_issue_validate_revoke_round_trip() {
        // WHY: blocker 24 lifecycle — a token validates until revoked,
        // then the SAME secret stops validating immediately (no restart).
        let dir = tempfile::tempdir().unwrap();
        let mut store = RiderTokenStore::load(dir.path().join(RIDER_TOKENS_FILE)).await;
        let (token, record) = store
            .issue(
                "ab".repeat(32),
                vec!["g1".to_string()],
                Some("ci-agent".into()),
                60,
                "d1".repeat(32),
                None,
                None,
                1_000,
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(record.expires_at, 1_060);
        assert_eq!(record.cert_digest, "d1".repeat(32));
        let ok = store.validate(&token, 1_050).unwrap();
        assert_eq!(ok.sub_agent_id, "ab".repeat(32));
        assert_eq!(ok.groups, vec!["g1".to_string()]);

        assert!(store.revoke(record.token_id, 1_055).await.unwrap());
        assert!(
            store.validate(&token, 1_056).is_none(),
            "revoked token must fail closed"
        );
    }

    #[tokio::test]
    async fn rider_token_expiry_and_bad_secret_fail_closed() {
        // WHY: expiry must be enforced by the store (not just filtered
        // elsewhere) and an unknown secret must never validate.
        let dir = tempfile::tempdir().unwrap();
        let mut store = RiderTokenStore::load(dir.path().join(RIDER_TOKENS_FILE)).await;
        let (token, _) = store
            .issue(
                "cd".repeat(32),
                vec![],
                None,
                10,
                "d2".repeat(32),
                None,
                None,
                1_000,
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(store.validate(&token, 1_009).is_some());
        assert!(
            store.validate(&token, 1_010).is_none(),
            "expired token must fail closed"
        );
        assert!(store.validate(&"0".repeat(64), 1_000).is_none());
    }

    #[tokio::test]
    async fn rider_token_cannot_outlive_its_bound_certificate() {
        // WHY (review fix #2): the token's TTL may outlast the
        // sub-agent certificate; the store must refuse validation the
        // moment the bound certificate expires.
        let dir = tempfile::tempdir().unwrap();
        let mut store = RiderTokenStore::load(dir.path().join(RIDER_TOKENS_FILE)).await;
        let (token, _) = store
            .issue(
                "ee".repeat(32),
                vec![],
                None,
                10_000,
                "d3".repeat(32),
                Some(1_500),
                None,
                1_000,
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(store.validate(&token, 1_499).is_some());
        assert!(
            store.validate(&token, 1_500).is_none(),
            "token must die with its certificate, not at its own TTL"
        );
    }

    #[tokio::test]
    async fn revocation_is_persist_or_fail_never_fail_open() {
        // WHY (review fix #3): if the revocation cannot be made durable,
        // the caller must see the error and the token must stay live
        // EVERYWHERE (in-memory rollback) — a silent success would
        // resurrect the token after a restart.
        let dir = tempfile::tempdir().unwrap();
        // The store file is a DIRECTORY: every write fails.
        let broken = dir.path().join(RIDER_TOKENS_FILE);
        std::fs::create_dir(&broken).unwrap();
        let mut store = RiderTokenStore::load(dir.path().join("alt.json")).await;
        // Issue through a working path, then swap in the broken one.
        let (token, record) = store
            .issue(
                "aa".repeat(32),
                vec![],
                None,
                60,
                "d4".repeat(32),
                None,
                None,
                1_000,
                Vec::new(),
            )
            .await
            .unwrap();
        store.path = broken;
        assert!(store.revoke(record.token_id, 1_010).await.is_err());
        assert!(
            store.validate(&token, 1_020).is_some(),
            "in-memory rollback keeps the token live until revocation is durable"
        );
    }

    #[tokio::test]
    async fn rider_tokens_survive_restart_and_agent_revocation_sweeps() {
        // WHY: blocker 24 — lifecycle state (issued, revoked) must be
        // durable across restarts, and revoking the SUB-AGENT must
        // revoke all of its tokens in one sweep.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RIDER_TOKENS_FILE);
        let agent = "ef".repeat(32);
        let (token_a, rec_a) = {
            let mut store = RiderTokenStore::load(path.clone()).await;
            let (ta, ra) = store
                .issue(
                    agent.clone(),
                    vec![],
                    None,
                    60,
                    "d5".repeat(32),
                    None,
                    None,
                    1_000,
                    Vec::new(),
                )
                .await
                .unwrap();
            let (_tb, rb) = store
                .issue(
                    agent.clone(),
                    vec![],
                    None,
                    60,
                    "d5".repeat(32),
                    None,
                    None,
                    1_000,
                    Vec::new(),
                )
                .await
                .unwrap();
            store.revoke(rb.token_id, 1_001).await.unwrap();
            (ta, ra)
        };
        // Simulated restart: reload from disk.
        let mut store = RiderTokenStore::load(path).await;
        assert!(
            store.validate(&token_a, 1_020).is_some(),
            "survives restart"
        );
        assert_eq!(store.revoke_for_agent(&agent, 1_030).await.unwrap(), 1);
        assert!(store.validate(&token_a, 1_031).is_none());
        assert_eq!(rec_a.token_id, 1);
    }

    #[test]
    fn parse_rider_scopes_accepts_only_gui_show() {
        assert_eq!(parse_rider_scopes(&[]).unwrap(), Vec::<String>::new());
        assert_eq!(
            parse_rider_scopes(&[GUI_SHOW_SCOPE.to_string(), GUI_SHOW_SCOPE.to_string()]).unwrap(),
            vec![GUI_SHOW_SCOPE.to_string()]
        );
        for bad in ["not-a-scope", "", " gui:show ", "GUI:SHOW", "scratch"] {
            let err = parse_rider_scopes(&[bad.to_string()]).unwrap_err();
            assert_eq!(err, bad);
        }
    }

    #[test]
    fn gui_show_scope_admits_only_post_gui_show() {
        let scopes = vec![GUI_SHOW_SCOPE.to_string()];
        assert!(rider_route_allowed(&Method::POST, "/gui/show", &scopes));
        assert!(!rider_route_allowed(&Method::POST, "/gui/show", &[]));
        assert!(!rider_route_allowed(
            &Method::POST,
            "/auth/session",
            &scopes
        ));
        assert!(!rider_route_allowed(&Method::POST, "/agent/sign", &scopes));
        assert!(rider_route_allowed(
            &Method::POST,
            "/groups/abc123/send",
            &[]
        ));
        assert!(rider_route_allowed(&Method::GET, "/history", &scopes));
    }

    #[tokio::test]
    async fn live_family_head_follows_refresh_and_ends_with_revoke_or_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = RiderTokenStore::load(dir.path().join("riders.json")).await;
        let del = crate::groups::RiderDelegation {
            cert_b64: "Y2VydA".to_string(),
            payload_b64: "cGF5".to_string(),
            signature: "11".repeat(32),
        };
        let scopes = vec![DM_SEND_SCOPE.to_string()];
        let (_, first) = store
            .issue_with_envelope(
                "ab".repeat(32),
                Vec::new(),
                None,
                3_600,
                "dd".repeat(32),
                Some(20_000),
                Some(del.clone()),
                1_000,
                scopes.clone(),
                Vec::new(),
                Some(10_000),
            )
            .await
            .unwrap();
        let (_, second, _) = store
            .rotate_family(
                first.effective_family_id(),
                first.token_id,
                first.refresh_seq,
                Vec::new(),
                scopes,
                Vec::new(),
                3_600,
                9_000,
                del,
                2_000,
            )
            .await
            .unwrap();
        let head = store.live_family_head(first.token_id, 2_001).unwrap();
        assert_eq!(head.token_id, second.token_id);
        assert!(store
            .live_family_head(first.token_id, second.expires_at + 1)
            .is_none());
        assert!(store.live_family_head(u64::MAX, 2_001).is_none());
        store
            .revoke_family(first.effective_family_id(), 2_002)
            .await
            .unwrap();
        assert!(store.live_family_head(first.token_id, 2_003).is_none());
    }

    #[tokio::test]
    async fn issue_rejects_unknown_scope_without_persisting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RIDER_TOKENS_FILE);
        let mut store = RiderTokenStore::load(path.clone()).await;
        let err = store
            .issue(
                "aa".repeat(32),
                Vec::new(),
                None,
                60,
                "dd".repeat(32),
                None,
                None,
                1_000,
                vec!["not-a-scope".to_string()],
            )
            .await
            .unwrap_err();
        match err {
            IssueRiderError::UnknownScope(scope) => assert_eq!(scope, "not-a-scope"),
            other => panic!("expected unknown scope, got {other:?}"),
        }
        assert!(store.list().is_empty());
        assert!(
            !path.exists(),
            "an unknown scope must not create the token file"
        );
        let reloaded = RiderTokenStore::load(path).await;
        assert!(reloaded.list().is_empty());
    }

    #[tokio::test]
    async fn record_without_scopes_field_validates_with_empty_scopes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RIDER_TOKENS_FILE);
        let mut store = RiderTokenStore::load(path.clone()).await;
        let (token, record) = store
            .issue(
                "ab".repeat(32),
                vec!["g1".to_string()],
                None,
                60,
                "d1".repeat(32),
                None,
                None,
                1_000,
                vec![GUI_SHOW_SCOPE.to_string(), GUI_SHOW_SCOPE.to_string()],
            )
            .await
            .unwrap();
        assert_eq!(record.scopes, vec![GUI_SHOW_SCOPE.to_string()]);
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value["tokens"][&record.token_id.to_string()]
            .as_object_mut()
            .unwrap()
            .remove("scopes");
        std::fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
        let bare: RiderTokenRecord =
            serde_json::from_value(value["tokens"][&record.token_id.to_string()].clone()).unwrap();
        assert!(bare.scopes.is_empty());
        let store = RiderTokenStore::load(path).await;
        let validated = store.validate(&token, 1_010).unwrap();
        assert!(validated.scopes.is_empty());
        assert_eq!(validated.groups, vec!["g1".to_string()]);
    }

    #[test]
    fn rider_inbox_and_dm_routes_require_matching_scopes() {
        for (method, path) in [
            (Method::GET, "/rider/directory"),
            (Method::GET, "/rider/inbox"),
            (Method::POST, "/rider/inbox/ack"),
            (Method::GET, "/rider/events"),
            (Method::POST, "/rider/status"),
            (Method::POST, "/rider/refresh"),
            (Method::POST, "/rider/veto"),
        ] {
            assert!(!rider_route_allowed(&method, path, &[]));
            assert!(rider_route_allowed(
                &method,
                path,
                &[INBOX_READ_SCOPE.to_string()]
            ));
        }
        assert!(!rider_route_allowed(&Method::POST, "/rider/dm/send", &[]));
        assert!(!rider_route_allowed(
            &Method::POST,
            "/rider/dm/send",
            &[INBOX_READ_SCOPE.to_string()]
        ));
        assert!(rider_route_allowed(
            &Method::POST,
            "/rider/dm/send",
            &[DM_SEND_SCOPE.to_string()]
        ));

        // TreeKEM secure/send is admitted for riders while secure/decrypt stays denied.
        assert!(rider_route_allowed(
            &Method::POST,
            "/groups/g1/secure/send",
            &[]
        ));
        assert!(!rider_route_allowed(
            &Method::POST,
            "/groups/g1/secure/decrypt",
            &[INBOX_READ_SCOPE.to_string()]
        ));

        // Task and file scopes gate only their exact read/write routes.
        assert!(!rider_route_allowed(
            &Method::GET,
            "/task-lists/x0x.group.g1.symphony.l1/tasks",
            &[]
        ));
        assert!(rider_route_allowed(
            &Method::GET,
            "/task-lists/x0x.group.g1.symphony.l1/tasks",
            &[TASKS_READ_SCOPE.to_string()]
        ));
        assert!(!rider_route_allowed(
            &Method::POST,
            "/task-lists/x0x.group.g1.symphony.l1/tasks",
            &[TASKS_READ_SCOPE.to_string()]
        ));
        assert!(rider_route_allowed(
            &Method::POST,
            "/task-lists/x0x.group.g1.symphony.l1/tasks",
            &[TASKS_WRITE_SCOPE.to_string()]
        ));
        assert!(rider_route_allowed(
            &Method::PATCH,
            "/task-lists/x0x.group.g1.symphony.l1/tasks/deadbeef",
            &[TASKS_WRITE_SCOPE.to_string()]
        ));
        // Raw host-path /files/* routes stay denied even when reserved files:* scopes are set.
        assert!(!rider_route_allowed(
            &Method::GET,
            "/files/transfers",
            &[FILES_READ_SCOPE.to_string()]
        ));
        assert!(!rider_route_allowed(
            &Method::POST,
            "/files/send",
            &[FILES_WRITE_SCOPE.to_string()]
        ));
        assert!(!rider_route_allowed(
            &Method::DELETE,
            "/files/transfers/tx-1",
            &[FILES_READ_SCOPE.to_string(), FILES_WRITE_SCOPE.to_string()]
        ));
    }

    #[tokio::test]
    async fn family_rotation_enforces_ceilings_and_detects_reuse() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RIDER_TOKENS_FILE);
        let mut store = RiderTokenStore::load(path).await;
        let sub = "aa".repeat(32);
        let del = crate::groups::RiderDelegation {
            cert_b64: "Y2VydA==".to_string(),
            payload_b64: "cGF5".to_string(),
            signature: "11".repeat(32),
        };
        let (tok1, rec1) = store
            .issue_with_envelope(
                sub.clone(),
                vec!["g1".to_string(), "g2".to_string()],
                Some("claude".to_string()),
                3_600,
                "dd".repeat(32),
                Some(20_000),
                Some(del.clone()),
                1_000,
                vec![INBOX_READ_SCOPE.to_string(), SCRATCH_READ_SCOPE.to_string()],
                Vec::new(),
                Some(10_000),
            )
            .await
            .unwrap();
        assert_eq!(rec1.effective_family_id(), rec1.token_id);

        // Widening groups or scopes is refused.
        assert!(matches!(
            store
                .rotate_family(
                    rec1.effective_family_id(),
                    rec1.token_id,
                    rec1.refresh_seq,
                    vec!["g1".to_string(), "g3".to_string()],
                    vec![INBOX_READ_SCOPE.to_string()],
                    Vec::new(),
                    3_600,
                    9_000,
                    del.clone(),
                    2_000,
                )
                .await,
            Err(RotateRiderError::GroupWidening(_))
        ));
        assert!(matches!(
            store
                .rotate_family(
                    rec1.effective_family_id(),
                    rec1.token_id,
                    rec1.refresh_seq,
                    vec!["g1".to_string()],
                    vec![INBOX_READ_SCOPE.to_string(), DM_SEND_SCOPE.to_string()],
                    Vec::new(),
                    3_600,
                    9_000,
                    del.clone(),
                    2_000,
                )
                .await,
            Err(RotateRiderError::ScopeWidening(_))
        ));

        // Same-or-narrower subset rotates cleanly; old token is marked rotated (NOT revoked).
        let (tok2, rec2, prev_id) = store
            .rotate_family(
                rec1.effective_family_id(),
                rec1.token_id,
                rec1.refresh_seq,
                vec!["g1".to_string()],
                vec![INBOX_READ_SCOPE.to_string()],
                Vec::new(),
                3_600,
                9_000,
                del.clone(),
                2_000,
            )
            .await
            .unwrap();
        assert!(matches!(
            store
                .rotate_family(
                    rec1.effective_family_id(),
                    rec1.token_id,
                    rec1.refresh_seq,
                    vec!["g1".to_string()],
                    vec![INBOX_READ_SCOPE.to_string()],
                    Vec::new(),
                    3_600,
                    9_000,
                    del.clone(),
                    2_000,
                )
                .await,
            Err(RotateRiderError::ConcurrentRotation)
        ));
        assert_eq!(prev_id, rec1.token_id);
        assert_eq!(rec2.refresh_seq, 1);
        assert_eq!(rec2.granted_at, 1_000);
        assert!(store.validate(&tok2, 2_100).is_some());

        // Presenting rotated tok1 on a normal route triggers RotatedReuse!
        assert!(matches!(
            store.validate_with_reuse(&tok1, 2_100),
            RiderValidateOutcome::RotatedReuse { family_id, .. } if family_id == rec1.token_id
        ));

        // Presenting rotated tok1 to lookup_for_refresh is accepted for crash-safe PoP retry.
        let retry = store.lookup_for_refresh(&tok1, 2_100).unwrap();
        assert!(retry.was_rotated);
        assert_eq!(retry.family_head.token_id, rec2.token_id);

        // Revoking the family kills both tokens and prevents future rotation.
        assert_eq!(
            store
                .revoke_family(rec1.effective_family_id(), 2_200)
                .await
                .unwrap(),
            2
        );
        assert!(store.validate(&tok2, 2_201).is_none());
        assert!(store.lookup_for_refresh(&tok2, 2_201).is_none());
    }

    #[test]
    fn mcp_inbox_max_limit_matches_rider_history_cap() {
        assert_eq!(
            crate::cli::commands::mcp::INBOX_MAX_LIMIT,
            RIDER_HISTORY_MAX_LIMIT as u64
        );
    }

    #[test]
    fn parse_rider_scopes_accepts_contacts_scopes_and_rejects_unknown() {
        assert_eq!(
            RIDER_SCOPES,
            [
                GUI_SHOW_SCOPE,
                SCRATCH_READ_SCOPE,
                SCRATCH_READ_WRITE_SCOPE,
                INBOX_READ_SCOPE,
                DM_READ_SCOPE,
                DM_SEND_SCOPE,
                TASKS_READ_SCOPE,
                TASKS_WRITE_SCOPE,
                FILES_READ_SCOPE,
                FILES_WRITE_SCOPE,
                INFER_USE_SCOPE,
                SCOPE_CONTACTS_READ,
                SCOPE_CONTACTS_BLOCK,
            ]
        );
        let all_scopes: Vec<String> = RIDER_SCOPES.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(parse_rider_scopes(&all_scopes).unwrap(), all_scopes);

        let parsed = parse_rider_scopes(&[
            SCOPE_CONTACTS_READ.to_string(),
            SCOPE_CONTACTS_READ.to_string(),
            SCOPE_CONTACTS_BLOCK.to_string(),
        ])
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                SCOPE_CONTACTS_READ.to_string(),
                SCOPE_CONTACTS_BLOCK.to_string(),
            ]
        );

        for unknown in [
            "contacts:write",
            "contacts:unblock",
            "trust:write",
            "groups:join",
            "contacts",
            "not-a-scope",
        ] {
            assert_eq!(
                parse_rider_scopes(&[unknown.to_string()]),
                Err(unknown.to_string())
            );
        }
    }

    #[test]
    fn rider_routes_allow_node_and_groups_only_with_inbox_read() {
        let inbox = vec![INBOX_READ_SCOPE.to_string()];
        for path in ["/rider/node", "/rider/groups"] {
            assert!(rider_route_allowed(&Method::GET, path, &inbox), "{path}");
            assert!(
                !rider_route_allowed(&Method::GET, path, &[]),
                "{path} must deny empty scopes"
            );
            for other in [
                DM_READ_SCOPE,
                DM_SEND_SCOPE,
                SCOPE_CONTACTS_READ,
                SCOPE_CONTACTS_BLOCK,
                FILES_READ_SCOPE,
                GUI_SHOW_SCOPE,
            ] {
                assert!(
                    !rider_route_allowed(&Method::GET, path, &[other.to_string()]),
                    "{path} must deny {other}"
                );
            }
            for method in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
                assert!(
                    !rider_route_allowed(&method, path, &inbox),
                    "{method} {path} must be denied"
                );
            }
        }
    }
}
