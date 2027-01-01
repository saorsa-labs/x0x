#![cfg(test)]
//! In-process API contract sweep with an independent per-route auth table.
//!
//! Covers all 292 routes in `x0x_api::api::ENDPOINTS` plus the 6 non-registry
//! routes (`/gui/`, `/.well-known/agent-card.json`, and `/v1/*`) through the
//! real `build_api_router` via `tower::ServiceExt::oneshot`.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Method as HttpMethod, Request, StatusCode};
use axum::Router;
use tower::ServiceExt;
use x0x_api::ai_openai::V1_ROUTES;
use x0x_api::api::{Method as ApiMethod, ENDPOINTS, NON_REGISTRY_ROUTES};

use super::auth::{self, Grant};
use super::build_api_router;
use super::rider_auth::{
    self, DM_SEND_SCOPE, GUI_SHOW_SCOPE, INBOX_READ_SCOPE, INFER_USE_SCOPE, SCRATCH_READ_SCOPE,
    SCRATCH_READ_WRITE_SCOPE, TASKS_READ_SCOPE, TASKS_WRITE_SCOPE,
};
use super::routes::named_groups::tests::secure_endpoint_test_state_at;
use super::state::AppState;
use crate as x0x;

const CANARY_DURABLE: &str = "x0x-canary-durable-7c3e91a2b4d5f608-secret";
const CANARY_WRONG: &str = "x0x-canary-wrong-1a2b3c4d5e6f7890-secret";
const CANARY_MALFORMED: &str = "x0x-canary-malformed-9e8d7c6b5a4f3210-secret";
const MAX_INSPECT_BODY_BYTES: usize = 4 * 1024 * 1024;
const SCRATCH_TEST_GROUP_ID: &str =
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// Store granted read-write to the full-scope sweep rider (#2878).
const GRANTED_TEST_STORE: &str = "canvas";

const ALL_RIDER_SCOPES: &[&str] = rider_auth::RIDER_SCOPES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteOrigin {
    Registry,
    NonRegistry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerAuth {
    /// `is_auth_exempt_path`: returns 200 regardless of auth header or `?token=`.
    Exempt,
    /// `GET /gui` and `GET /gui/`: bare GET returns 200; invalid headers or `?token=<durable>` return 401; `?token=<session>` returns 200.
    GuiShell,
    /// Standard authenticated route: durable or session bearer passes middleware.
    SessionOrDurable,
    /// `POST /auth/session/refresh`, `POST /auth/session/revoke`: session bearer only; durable bearer returns 403.
    SessionOnly,
    /// `auth::requires_durable_owner == true`: middleware rejects session bearer with 403 pre-extractor.
    DurableMiddleware,
    /// Handler checks `is_durable_owner()` / `ct_eq`: session bearer returns 403 from handler.
    DurableHandler,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RiderAuth {
    /// Exempt path (`authorize` returns `Grant::Open` before rider fallback).
    Exempt,
    /// Deny-by-default: 403 even with every rider scope and a store grant.
    Denied,
    /// Allowed by `rider_route_allowed` with empty scopes.
    Base,
    /// Allowed by `rider_route_allowed` only with the named scope.
    Scope(&'static str),
    /// `GET /task-lists/:id/tasks`: allowed with `tasks:read` or `tasks:write`.
    TasksRead,
    /// `POST /groups/:id/stores`: allowed by `rider_scratch_route_allowed` with `scratch:read_write`.
    ScratchGroupOpen,
    /// `GET /stores/:id/keys`, `GET /stores/:id/:key`: allowed on a granted group's derived scratch topic with `scratch:read` or `scratch:read_write`, or on a store the token is granted.
    ScratchStoreRead,
    /// `PUT /stores/:id/:key`, `DELETE /stores/:id/:key`: allowed on a granted group's derived scratch topic with `scratch:read_write`, or on a store the token is granted `rw`.
    ScratchStoreWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueryTokenRule {
    Exempt,
    SessionAllowed,
    Forbidden,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseKind {
    Json,
    Markdown,
    Html,
    Sse,
    WebSocket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SideEffect {
    Safe,
    Denylisted,
}

#[derive(Debug, Clone, Copy)]
struct RouteContract {
    method: ApiMethod,
    path: &'static str,
    origin: RouteOrigin,
    owner: OwnerAuth,
    rider: RiderAuth,
    query: QueryTokenRule,
    kind: ResponseKind,
    side_effect: SideEffect,
}

impl RouteContract {
    fn http_method(self) -> HttpMethod {
        match self.method {
            ApiMethod::Get => HttpMethod::GET,
            ApiMethod::Post => HttpMethod::POST,
            ApiMethod::Put => HttpMethod::PUT,
            ApiMethod::Patch => HttpMethod::PATCH,
            ApiMethod::Delete => HttpMethod::DELETE,
        }
    }

    const fn method_str(self) -> &'static str {
        match self.method {
            ApiMethod::Get => "GET",
            ApiMethod::Post => "POST",
            ApiMethod::Put => "PUT",
            ApiMethod::Patch => "PATCH",
            ApiMethod::Delete => "DELETE",
        }
    }

    fn is_durable_only(self) -> bool {
        matches!(
            self.owner,
            OwnerAuth::DurableMiddleware | OwnerAuth::DurableHandler
        )
    }
}

const fn r(
    method: ApiMethod,
    path: &'static str,
    owner: OwnerAuth,
    rider: RiderAuth,
    query: QueryTokenRule,
    kind: ResponseKind,
    side_effect: SideEffect,
) -> RouteContract {
    RouteContract {
        method,
        path,
        origin: RouteOrigin::Registry,
        owner,
        rider,
        query,
        kind,
        side_effect,
    }
}

const fn nr(
    method: ApiMethod,
    path: &'static str,
    owner: OwnerAuth,
    rider: RiderAuth,
    query: QueryTokenRule,
    kind: ResponseKind,
) -> RouteContract {
    RouteContract {
        method,
        path,
        origin: RouteOrigin::NonRegistry,
        owner,
        rider,
        query,
        kind,
        side_effect: SideEffect::Safe,
    }
}

const fn std_route(method: ApiMethod, path: &'static str) -> RouteContract {
    r(
        method,
        path,
        OwnerAuth::SessionOrDurable,
        RiderAuth::Denied,
        QueryTokenRule::Forbidden,
        ResponseKind::Json,
        SideEffect::Safe,
    )
}

const fn dur_mw(method: ApiMethod, path: &'static str) -> RouteContract {
    r(
        method,
        path,
        OwnerAuth::DurableMiddleware,
        RiderAuth::Denied,
        QueryTokenRule::Forbidden,
        ResponseKind::Json,
        SideEffect::Safe,
    )
}

const fn dur_h(method: ApiMethod, path: &'static str) -> RouteContract {
    r(
        method,
        path,
        OwnerAuth::DurableHandler,
        RiderAuth::Denied,
        QueryTokenRule::Forbidden,
        ResponseKind::Json,
        SideEffect::Safe,
    )
}

#[rustfmt::skip]
const AUTH_TABLE: &[RouteContract] = &[
    // ── Status ──────────────────────────────────────────────────────────
    r(ApiMethod::Get, "/health", OwnerAuth::Exempt, RiderAuth::Exempt, QueryTokenRule::Exempt, ResponseKind::Json, SideEffect::Safe),
    std_route(ApiMethod::Get, "/status"),
    std_route(ApiMethod::Get, "/routes"),
    std_route(ApiMethod::Get, "/groups/:id/stores/:app/legacy-imports/:source_id"),
    r(ApiMethod::Post, "/shutdown", OwnerAuth::DurableMiddleware, RiderAuth::Denied, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Denylisted),
    dur_mw(ApiMethod::Post, "/report"),
    std_route(ApiMethod::Get, "/reports"),
    std_route(ApiMethod::Get, "/reports/:id"),
    dur_h(ApiMethod::Post, "/auth/session"),
    r(ApiMethod::Post, "/auth/session/refresh", OwnerAuth::SessionOnly, RiderAuth::Denied, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Post, "/auth/session/revoke", OwnerAuth::SessionOnly, RiderAuth::Denied, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Post, "/auth/pair", OwnerAuth::Exempt, RiderAuth::Exempt, QueryTokenRule::Exempt, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Post, "/auth/pair/claim", OwnerAuth::Exempt, RiderAuth::Exempt, QueryTokenRule::Exempt, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Post, "/auth/pair/approve", OwnerAuth::DurableHandler, RiderAuth::Denied, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),

    // ── Identity ────────────────────────────────────────────────────────
    std_route(ApiMethod::Get, "/agent"),
    std_route(ApiMethod::Post, "/announce"),
    std_route(ApiMethod::Get, "/agent/user-id"),
    dur_mw(ApiMethod::Post, "/agent/user-id"),
    std_route(ApiMethod::Get, "/agent/card"),
    std_route(ApiMethod::Get, "/introduction"),
    std_route(ApiMethod::Get, "/onboard"),
    std_route(ApiMethod::Post, "/agent/card/import"),
    dur_mw(ApiMethod::Post, "/agent/sign"),
    std_route(ApiMethod::Post, "/agent/verify"),
    r(ApiMethod::Post, "/identity/revoke", OwnerAuth::DurableHandler, RiderAuth::Denied, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Denylisted),
    std_route(ApiMethod::Get, "/identity/revocations"),
    dur_mw(ApiMethod::Post, "/identity/user-key/commitment"),
    dur_mw(ApiMethod::Post, "/identity/user-key/rotate"),
    dur_mw(ApiMethod::Post, "/identity/user-key/recover"),
    dur_mw(ApiMethod::Post, "/identity/user-key/revoke"),
    std_route(ApiMethod::Get, "/users/:user_id/lineage"),
    dur_mw(ApiMethod::Post, "/owner/agents/:id/succeed"),
    std_route(ApiMethod::Get, "/agents/:agent_id/lineage"),

    // ── ADR-0043 agent key-move ceremony + placement ledger ─────────────
    dur_h(ApiMethod::Post, "/agent/move"),
    dur_h(ApiMethod::Post, "/agent/move/export"),
    dur_h(ApiMethod::Post, "/agent/move/import"),
    dur_h(ApiMethod::Post, "/agent/move/activate"),
    dur_h(ApiMethod::Post, "/agent/move/abort"),
    dur_h(ApiMethod::Post, "/agent/move/retire"),
    std_route(ApiMethod::Get, "/agent/moves"),
    dur_h(ApiMethod::Get, "/owner/placement"),
    dur_h(ApiMethod::Get, "/owner/agents/:id/placement"),
    std_route(ApiMethod::Get, "/profile"),
    std_route(ApiMethod::Put, "/profile"),
    std_route(ApiMethod::Get, "/home"),
    dur_mw(ApiMethod::Post, "/home/rename"),
    dur_mw(ApiMethod::Post, "/home/seat"),
    std_route(ApiMethod::Get, "/owner/agents"),
    std_route(ApiMethod::Get, "/owner/machines"),
    r(ApiMethod::Post, "/owner/devices/:machine_id/lose", OwnerAuth::DurableHandler, RiderAuth::Denied, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Denylisted),
    dur_h(ApiMethod::Post, "/owner/agents/issue"),
    dur_h(ApiMethod::Delete, "/owner/agents/:id"),
    dur_h(ApiMethod::Post, "/owner/riders"),
    dur_h(ApiMethod::Get, "/owner/riders"),
    dur_h(ApiMethod::Delete, "/owner/riders/:id"),
    dur_mw(ApiMethod::Delete, "/owner/riders/:id/vetoes"),
    dur_mw(ApiMethod::Get, "/owner/harnesses"),
    dur_mw(ApiMethod::Post, "/owner/harnesses"),
    dur_mw(ApiMethod::Delete, "/owner/harnesses/:label"),
    r(ApiMethod::Get, "/rider/directory", OwnerAuth::SessionOrDurable, RiderAuth::Scope(INBOX_READ_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Get, "/rider/inbox", OwnerAuth::SessionOrDurable, RiderAuth::Scope(INBOX_READ_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Post, "/rider/inbox/ack", OwnerAuth::SessionOrDurable, RiderAuth::Scope(INBOX_READ_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Get, "/rider/events", OwnerAuth::SessionOrDurable, RiderAuth::Scope(INBOX_READ_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Sse, SideEffect::Safe),
    r(ApiMethod::Post, "/rider/status", OwnerAuth::SessionOrDurable, RiderAuth::Scope(INBOX_READ_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Post, "/rider/refresh", OwnerAuth::SessionOrDurable, RiderAuth::Scope(INBOX_READ_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Post, "/rider/veto", OwnerAuth::SessionOrDurable, RiderAuth::Scope(INBOX_READ_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Post, "/rider/dm/send", OwnerAuth::SessionOrDurable, RiderAuth::Scope(DM_SEND_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Get, "/rider/node", OwnerAuth::SessionOrDurable, RiderAuth::Scope(INBOX_READ_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Get, "/rider/groups", OwnerAuth::SessionOrDurable, RiderAuth::Scope(INBOX_READ_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    dur_h(ApiMethod::Post, "/owner/groups/:id/recovery-mandate"),
    std_route(ApiMethod::Get, "/sync/devices"),
    dur_mw(ApiMethod::Post, "/sync/devices/enroll"),
    dur_mw(ApiMethod::Delete, "/sync/devices/:machine_id"),

    // ── Network & Presence ──────────────────────────────────────────────
    std_route(ApiMethod::Get, "/peers"),
    std_route(ApiMethod::Get, "/presence"),
    std_route(ApiMethod::Get, "/presence/online"),
    std_route(ApiMethod::Get, "/presence/foaf"),
    std_route(ApiMethod::Get, "/presence/find/:id"),
    std_route(ApiMethod::Get, "/presence/status/:id"),
    r(ApiMethod::Get, "/presence/events", OwnerAuth::SessionOrDurable, RiderAuth::Denied, QueryTokenRule::SessionAllowed, ResponseKind::Sse, SideEffect::Safe),
    std_route(ApiMethod::Get, "/network/status"),
    std_route(ApiMethod::Get, "/network/bootstrap-cache"),
    std_route(ApiMethod::Get, "/diagnostics/connectivity"),
    std_route(ApiMethod::Get, "/diagnostics/ack"),
    std_route(ApiMethod::Get, "/diagnostics/gossip"),
    std_route(ApiMethod::Get, "/diagnostics/transport"),
    std_route(ApiMethod::Get, "/diagnostics/upgrade"),
    std_route(ApiMethod::Get, "/diagnostics/relay"),
    std_route(ApiMethod::Get, "/diagnostics/dm"),
    std_route(ApiMethod::Get, "/diagnostics/groups"),
    std_route(ApiMethod::Get, "/diagnostics/history"),
    std_route(ApiMethod::Get, "/diagnostics/state-sync"),

    // ── History ─────────────────────────────────────────────────────────
    r(ApiMethod::Get, "/history", OwnerAuth::SessionOrDurable, RiderAuth::Base, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    std_route(ApiMethod::Get, "/history/message/:msg_id"),
    std_route(ApiMethod::Get, "/history/scopes"),
    std_route(ApiMethod::Get, "/history/search"),
    std_route(ApiMethod::Get, "/history/stats"),
    dur_mw(ApiMethod::Get, "/history/policy"),
    dur_mw(ApiMethod::Post, "/history/retain"),
    r(ApiMethod::Delete, "/history", OwnerAuth::SessionOrDurable, RiderAuth::Denied, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Denylisted),
    std_route(ApiMethod::Get, "/diagnostics/exec"),
    std_route(ApiMethod::Get, "/diagnostics/connect"),
    std_route(ApiMethod::Get, "/diagnostics/ws"),
    std_route(ApiMethod::Get, "/diagnostics/sidecar-quarantine"),
    dur_mw(ApiMethod::Get, "/diagnostics/webhooks"),
    std_route(ApiMethod::Post, "/peers/:peer_id/probe"),
    std_route(ApiMethod::Get, "/peers/:peer_id/health"),
    r(ApiMethod::Get, "/peers/events", OwnerAuth::SessionOrDurable, RiderAuth::Denied, QueryTokenRule::SessionAllowed, ResponseKind::Sse, SideEffect::Safe),

    // ── Messaging ───────────────────────────────────────────────────────
    std_route(ApiMethod::Post, "/publish"),
    std_route(ApiMethod::Post, "/subscribe"),
    std_route(ApiMethod::Delete, "/subscribe/:id"),
    r(ApiMethod::Get, "/events", OwnerAuth::SessionOrDurable, RiderAuth::Denied, QueryTokenRule::SessionAllowed, ResponseKind::Sse, SideEffect::Safe),

    // ── Discovery ───────────────────────────────────────────────────────
    std_route(ApiMethod::Get, "/agents/discovered"),
    std_route(ApiMethod::Get, "/agents/discovered/:agent_id"),
    std_route(ApiMethod::Get, "/agents/:agent_id/machine"),
    std_route(ApiMethod::Get, "/machines/discovered"),
    std_route(ApiMethod::Get, "/machines/discovered/:machine_id"),
    std_route(ApiMethod::Post, "/agents/find/:agent_id"),
    std_route(ApiMethod::Get, "/agents/reachability/:agent_id"),
    std_route(ApiMethod::Get, "/users/:user_id/agents"),
    std_route(ApiMethod::Get, "/users/:user_id/machines"),

    // ── Contacts & Machines & Trust ─────────────────────────────────────
    std_route(ApiMethod::Get, "/contacts"),
    std_route(ApiMethod::Post, "/contacts"),
    std_route(ApiMethod::Post, "/contacts/trust"),
    dur_mw(ApiMethod::Post, "/contacts/prune"),
    std_route(ApiMethod::Patch, "/contacts/:agent_id"),
    std_route(ApiMethod::Delete, "/contacts/:agent_id"),
    std_route(ApiMethod::Post, "/contacts/:agent_id/revoke"),
    dur_mw(ApiMethod::Post, "/contacts/:agent_id/dm-allow"),
    dur_mw(ApiMethod::Delete, "/contacts/:agent_id/dm-allow"),
    std_route(ApiMethod::Get, "/contact-requests"),
    dur_mw(ApiMethod::Post, "/contact-requests"),
    std_route(ApiMethod::Get, "/contact-requests/outbound"),
    dur_mw(ApiMethod::Post, "/contact-requests/:agent_id/accept"),
    dur_mw(ApiMethod::Delete, "/contact-requests/:agent_id"),
    std_route(ApiMethod::Get, "/contacts/:agent_id/revocations"),
    std_route(ApiMethod::Get, "/contacts/:agent_id/machines"),
    std_route(ApiMethod::Post, "/contacts/:agent_id/machines"),
    std_route(ApiMethod::Delete, "/contacts/:agent_id/machines/:machine_id"),
    std_route(ApiMethod::Post, "/contacts/:agent_id/machines/:machine_id/pin"),
    std_route(ApiMethod::Delete, "/contacts/:agent_id/machines/:machine_id/pin"),
    std_route(ApiMethod::Post, "/trust/evaluate"),
    dur_mw(ApiMethod::Get, "/trust/users"),
    dur_mw(ApiMethod::Put, "/trust/users/:user_id"),
    dur_mw(ApiMethod::Delete, "/trust/users/:user_id"),

    // ── Direct messaging ────────────────────────────────────────────────
    std_route(ApiMethod::Post, "/agents/connect"),
    std_route(ApiMethod::Post, "/machines/connect"),
    std_route(ApiMethod::Post, "/direct/send"),
    std_route(ApiMethod::Post, "/direct/typing"),
    std_route(ApiMethod::Get, "/direct/connections"),
    std_route(ApiMethod::Get, "/direct/receipts/:logical_id"),
    std_route(ApiMethod::Delete, "/direct/receipts/:logical_id"),
    r(ApiMethod::Get, "/direct/events", OwnerAuth::SessionOrDurable, RiderAuth::Denied, QueryTokenRule::SessionAllowed, ResponseKind::Sse, SideEffect::Safe),
    std_route(ApiMethod::Get, "/direct/requests"),
    dur_mw(ApiMethod::Post, "/direct/requests/:id/accept"),
    dur_mw(ApiMethod::Delete, "/direct/requests/:id"),

    // ── Certificate disclosure (#2477) ──────────────────────────────────
    dur_mw(ApiMethod::Get, "/disclosure/prompts"),
    dur_mw(ApiMethod::Post, "/disclosure/prompts/:id/decide"),
    dur_mw(ApiMethod::Get, "/disclosure/policies"),
    dur_mw(ApiMethod::Put, "/disclosure/policies/:target"),
    dur_mw(ApiMethod::Delete, "/disclosure/policies/:target"),

    // ── Exec & Calls ────────────────────────────────────────────────────
    r(ApiMethod::Post, "/exec/run", OwnerAuth::DurableMiddleware, RiderAuth::Denied, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Denylisted),
    dur_mw(ApiMethod::Get, "/exec/run/:request_id"),
    dur_mw(ApiMethod::Post, "/exec/cancel"),
    std_route(ApiMethod::Get, "/exec/sessions"),
    std_route(ApiMethod::Post, "/calls"),
    std_route(ApiMethod::Get, "/calls"),
    std_route(ApiMethod::Get, "/calls/:id"),
    std_route(ApiMethod::Post, "/calls/:id/accept"),
    std_route(ApiMethod::Post, "/calls/:id/reject"),
    std_route(ApiMethod::Post, "/calls/:id/hangup"),
    r(ApiMethod::Get, "/calls/:id/media", OwnerAuth::DurableMiddleware, RiderAuth::Denied, QueryTokenRule::Forbidden, ResponseKind::WebSocket, SideEffect::Safe),

    // ── MLS groups (legacy) ─────────────────────────────────────────────
    dur_mw(ApiMethod::Post, "/mls/groups"),
    dur_mw(ApiMethod::Get, "/mls/groups"),
    dur_mw(ApiMethod::Get, "/mls/groups/:id"),
    dur_mw(ApiMethod::Post, "/mls/groups/:id/members"),
    dur_mw(ApiMethod::Delete, "/mls/groups/:id/members/:agent_id"),
    dur_mw(ApiMethod::Post, "/mls/groups/:id/encrypt"),
    dur_mw(ApiMethod::Post, "/mls/groups/:id/decrypt"),
    dur_mw(ApiMethod::Post, "/mls/groups/:id/welcome"),

    // ── Named groups ────────────────────────────────────────────────────
    std_route(ApiMethod::Post, "/groups"),
    std_route(ApiMethod::Get, "/groups"),
    std_route(ApiMethod::Get, "/groups/:id"),
    std_route(ApiMethod::Get, "/groups/:id/members"),
    std_route(ApiMethod::Post, "/groups/:id/members"),
    std_route(ApiMethod::Delete, "/groups/:id/members/:agent_id"),
    r(ApiMethod::Post, "/groups/:id/send", OwnerAuth::SessionOrDurable, RiderAuth::Base, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    std_route(ApiMethod::Get, "/groups/:id/messages"),
    dur_mw(ApiMethod::Post, "/groups/:id/delegate"),
    std_route(ApiMethod::Get, "/groups/:id/delegations"),
    std_route(ApiMethod::Post, "/groups/:id/invite"),
    dur_mw(ApiMethod::Post, "/groups/:id/quarantine/clear"),
    std_route(ApiMethod::Post, "/groups/join"),
    std_route(ApiMethod::Post, "/groups/:id/open-join"),
    std_route(ApiMethod::Get, "/groups/:id/join-status"),
    std_route(ApiMethod::Put, "/groups/:id/display-name"),
    std_route(ApiMethod::Delete, "/groups/:id"),
    std_route(ApiMethod::Get, "/groups/:id/state"),
    std_route(ApiMethod::Get, "/groups/:id/state/commits"),
    std_route(ApiMethod::Post, "/groups/:id/state/seal"),
    std_route(ApiMethod::Post, "/groups/:id/state/withdraw"),
    std_route(ApiMethod::Patch, "/groups/:id"),
    std_route(ApiMethod::Patch, "/groups/:id/policy"),
    std_route(ApiMethod::Patch, "/groups/:id/members/:agent_id/role"),
    std_route(ApiMethod::Post, "/groups/:id/members/:agent_id/reseat"),
    std_route(ApiMethod::Get, "/groups/:id/recovery"),
    std_route(ApiMethod::Post, "/groups/:id/members/:agent_id/certificate/rebind"),
    std_route(ApiMethod::Post, "/groups/:id/ban/:agent_id"),
    std_route(ApiMethod::Delete, "/groups/:id/ban/:agent_id"),
    std_route(ApiMethod::Get, "/groups/:id/requests"),
    std_route(ApiMethod::Post, "/groups/:id/requests"),
    std_route(ApiMethod::Post, "/groups/:id/requests/:request_id/approve"),
    std_route(ApiMethod::Post, "/groups/:id/requests/:request_id/reject"),
    std_route(ApiMethod::Delete, "/groups/:id/requests/:request_id"),
    std_route(ApiMethod::Get, "/groups/discover"),
    std_route(ApiMethod::Get, "/groups/discover/nearby"),
    std_route(ApiMethod::Get, "/groups/discover/subscriptions"),
    std_route(ApiMethod::Post, "/groups/discover/subscribe"),
    std_route(ApiMethod::Delete, "/groups/discover/subscribe/:kind/:shard"),
    std_route(ApiMethod::Get, "/groups/cards/:id"),
    std_route(ApiMethod::Post, "/groups/cards/import"),
    r(ApiMethod::Post, "/groups/:id/secure/encrypt", OwnerAuth::SessionOrDurable, RiderAuth::Base, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Post, "/groups/:id/secure/send", OwnerAuth::SessionOrDurable, RiderAuth::Base, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    std_route(ApiMethod::Post, "/groups/:id/secure/decrypt"),
    std_route(ApiMethod::Post, "/groups/:id/secure/reseal"),
    dur_mw(ApiMethod::Post, "/groups/secure/open-envelope"),

    // ── Task lists ──────────────────────────────────────────────────────
    std_route(ApiMethod::Get, "/task-lists"),
    std_route(ApiMethod::Post, "/task-lists"),
    r(ApiMethod::Get, "/task-lists/:id/tasks", OwnerAuth::SessionOrDurable, RiderAuth::TasksRead, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Post, "/task-lists/:id/tasks", OwnerAuth::SessionOrDurable, RiderAuth::Scope(TASKS_WRITE_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Patch, "/task-lists/:id/tasks/:tid", OwnerAuth::SessionOrDurable, RiderAuth::Scope(TASKS_WRITE_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    std_route(ApiMethod::Delete, "/task-lists/:id"),

    // ── Key-value stores ────────────────────────────────────────────────
    std_route(ApiMethod::Get, "/stores"),
    std_route(ApiMethod::Post, "/stores"),
    std_route(ApiMethod::Delete, "/stores/:id"),
    std_route(ApiMethod::Post, "/stores/:id/join"),
    r(ApiMethod::Post, "/groups/:id/stores", OwnerAuth::SessionOrDurable, RiderAuth::ScratchGroupOpen, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    std_route(ApiMethod::Get, "/groups/:id/stores/:app/legacy-imports"),
    std_route(ApiMethod::Post, "/groups/:id/stores/:app/legacy-imports/:source_id"),
    r(ApiMethod::Get, "/stores/:id/keys", OwnerAuth::SessionOrDurable, RiderAuth::ScratchStoreRead, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Put, "/stores/:id/:key", OwnerAuth::SessionOrDurable, RiderAuth::ScratchStoreWrite, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Get, "/stores/:id/:key", OwnerAuth::SessionOrDurable, RiderAuth::ScratchStoreRead, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),
    r(ApiMethod::Delete, "/stores/:id/:key", OwnerAuth::SessionOrDurable, RiderAuth::ScratchStoreWrite, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),

    // ── Files ───────────────────────────────────────────────────────────
    std_route(ApiMethod::Post, "/files/send"),
    std_route(ApiMethod::Get, "/files/transfers"),
    std_route(ApiMethod::Get, "/files/transfers/:id"),
    std_route(ApiMethod::Delete, "/files/transfers/:id"),
    std_route(ApiMethod::Post, "/files/accept/:id"),
    std_route(ApiMethod::Post, "/files/reject/:id"),
    std_route(ApiMethod::Get, "/files/requests"),
    std_route(ApiMethod::Post, "/files/requests/:id/accept"),
    std_route(ApiMethod::Delete, "/files/requests/:id"),

    // ── Constitution & Upgrade ──────────────────────────────────────────
    r(ApiMethod::Get, "/constitution", OwnerAuth::Exempt, RiderAuth::Exempt, QueryTokenRule::Exempt, ResponseKind::Markdown, SideEffect::Safe),
    r(ApiMethod::Get, "/constitution/json", OwnerAuth::Exempt, RiderAuth::Exempt, QueryTokenRule::Exempt, ResponseKind::Json, SideEffect::Safe),
    std_route(ApiMethod::Get, "/upgrade"),
    r(ApiMethod::Post, "/upgrade/apply", OwnerAuth::DurableMiddleware, RiderAuth::Denied, QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Denylisted),
    dur_mw(ApiMethod::Post, "/upgrade/announce"),
    dur_mw(ApiMethod::Post, "/upgrade/clear-hold"),

    // ── WebSocket & GUI ─────────────────────────────────────────────────
    r(ApiMethod::Get, "/ws", OwnerAuth::SessionOrDurable, RiderAuth::Denied, QueryTokenRule::SessionAllowed, ResponseKind::WebSocket, SideEffect::Safe),
    r(ApiMethod::Get, "/ws/direct", OwnerAuth::SessionOrDurable, RiderAuth::Denied, QueryTokenRule::SessionAllowed, ResponseKind::WebSocket, SideEffect::Safe),
    r(ApiMethod::Get, "/ws/webrtc", OwnerAuth::DurableMiddleware, RiderAuth::Denied, QueryTokenRule::Forbidden, ResponseKind::WebSocket, SideEffect::Safe),
    std_route(ApiMethod::Get, "/ws/sessions"),
    r(ApiMethod::Get, "/gui", OwnerAuth::GuiShell, RiderAuth::Denied, QueryTokenRule::SessionAllowed, ResponseKind::Html, SideEffect::Safe),
    r(ApiMethod::Post, "/gui/show", OwnerAuth::DurableMiddleware, RiderAuth::Scope(GUI_SHOW_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json, SideEffect::Safe),

    // ── Tailnet forwarding & ACLs & Grants & Names ──────────────────────
    dur_mw(ApiMethod::Post, "/forwards"),
    std_route(ApiMethod::Get, "/forwards"),
    dur_mw(ApiMethod::Delete, "/forwards/:local_addr"),
    std_route(ApiMethod::Get, "/streams"),
    dur_mw(ApiMethod::Get, "/acl/connect"),
    dur_mw(ApiMethod::Post, "/acl/connect"),
    dur_mw(ApiMethod::Delete, "/acl/connect/:id"),
    dur_mw(ApiMethod::Get, "/acl/exec"),
    dur_mw(ApiMethod::Post, "/acl/exec"),
    dur_mw(ApiMethod::Delete, "/acl/exec/:id"),
    dur_mw(ApiMethod::Post, "/acl/reload"),
    dur_mw(ApiMethod::Get, "/grants"),
    dur_mw(ApiMethod::Post, "/grants"),
    dur_mw(ApiMethod::Delete, "/grants/:id"),
    dur_h(ApiMethod::Post, "/grants/:id/renew"),
    dur_mw(ApiMethod::Get, "/grants/received"),
    dur_mw(ApiMethod::Get, "/grants/data/:agent/:group/:store"),
    dur_mw(ApiMethod::Get, "/grants/data/:agent/:group/:store/:key"),
    dur_mw(ApiMethod::Put, "/grants/data/:agent/:group/:store/:key"),
    dur_mw(ApiMethod::Delete, "/grants/data/:agent/:group/:store/:key"),
    dur_mw(ApiMethod::Get, "/names"),
    dur_mw(ApiMethod::Post, "/names/resolve"),
    dur_mw(ApiMethod::Post, "/names/owners"),
    dur_mw(ApiMethod::Delete, "/names/owners/:label"),
    dur_mw(ApiMethod::Post, "/names/machines"),
    dur_mw(ApiMethod::Delete, "/names/pins/:name"),
    dur_mw(ApiMethod::Post, "/names/accept"),
    dur_mw(ApiMethod::Delete, "/names/suggestions/:label"),

    // ── Non-registry routes (6) ─────────────────────────────────────────
    nr(ApiMethod::Get, "/gui/", OwnerAuth::GuiShell, RiderAuth::Denied, QueryTokenRule::SessionAllowed, ResponseKind::Html),
    nr(ApiMethod::Get, "/.well-known/agent-card.json", OwnerAuth::SessionOrDurable, RiderAuth::Denied, QueryTokenRule::Forbidden, ResponseKind::Json),
    nr(ApiMethod::Get, "/v1/models", OwnerAuth::SessionOrDurable, RiderAuth::Scope(INFER_USE_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json),
    nr(ApiMethod::Post, "/v1/chat/completions", OwnerAuth::SessionOrDurable, RiderAuth::Scope(INFER_USE_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json),
    nr(ApiMethod::Post, "/v1/messages", OwnerAuth::SessionOrDurable, RiderAuth::Scope(INFER_USE_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json),
    nr(ApiMethod::Post, "/v1/embeddings", OwnerAuth::SessionOrDurable, RiderAuth::Scope(INFER_USE_SCOPE), QueryTokenRule::Forbidden, ResponseKind::Json),
];

fn route_key(method: HttpMethod, path: &str) -> (String, String) {
    (method.as_str().to_string(), path.to_string())
}

fn materialize_path(template: &str) -> String {
    let hex_id = "00".repeat(32);
    template
        .split('/')
        .map(|seg| match seg {
            "" => String::new(),
            ":id" | ":agent_id" | ":machine_id" | ":peer_id" | ":user_id" | ":agent" | ":group"
            | ":msg_id" | ":request_id" | ":tid" | ":source_id" | ":logical_id" => hex_id.clone(),
            ":local_addr" => "127.0.0.1:19999".to_string(),
            ":app" => "wiki".to_string(),
            ":kind" => "tag".to_string(),
            ":shard" => "0".to_string(),
            ":label" | ":name" | ":store" | ":key" => "sample".to_string(),
            other if other.starts_with(':') => "sample".to_string(),
            literal => literal.to_string(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

fn sweep_store_grants() -> Vec<rider_auth::RiderStoreGrant> {
    vec![rider_auth::RiderStoreGrant {
        group: SCRATCH_TEST_GROUP_ID.to_string(),
        store: GRANTED_TEST_STORE.to_string(),
        access: x0x::share_grant::DataAccess::Rw,
    }]
}

fn materialize_store_path(template: &str, group_id: &str, store: &str) -> String {
    let (_, topic) = x0x::kv::encrypted::group_store_identity(group_id, store);
    let encoded_topic = percent_encode_segment(&topic);
    template
        .split('/')
        .map(|seg| match seg {
            ":id" => encoded_topic.clone(),
            ":key" => "sample".to_string(),
            other => other.to_string(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn dummy_transfer_bundle_json() -> String {
    let bundle = x0x::key_move::TransferBundle {
        authorization: x0x::key_move::ChainedRecord {
            prev: [0u8; 32],
            record: x0x::key_move::MoveRecord::PlacementMint {
                agent_id: x0x::identity::AgentId([0u8; 32]),
                placement: x0x::key_move::Placement::Roaming,
                custodian_machine: x0x::identity::MachineId([0u8; 32]),
                issued_at: 0,
            },
            owner_public_key: Vec::new(),
            owner_signature: Vec::new(),
        },
        export_receipt: None,
        envelope: None,
    };
    serde_json::to_string(&bundle).expect("dummy TransferBundle serializes")
}

/// Minimal valid-shaped JSON bodies for routes whose auth check runs inside the
/// handler after `Json<T>` extraction, or for passing middleware to probe the handler.
fn handler_auth_probe_body(route: &RouteContract) -> Option<String> {
    match (route.method, route.path) {
        (ApiMethod::Post, "/owner/agents/issue") => Some(r#"{"agent_public_key":""}"#.to_string()),
        (ApiMethod::Post, "/identity/revoke") => Some("{}".to_string()),
        (ApiMethod::Post, "/owner/riders") => Some(r#"{"sub_agent_id":""}"#.to_string()),
        (ApiMethod::Post, "/owner/groups/:id/recovery-mandate") => {
            Some(r#"{"promoted_agent_id":""}"#.to_string())
        }
        (ApiMethod::Post, "/agent/move") => {
            Some(r#"{"agent_id":"","to_machine":"","placement":"roaming"}"#.to_string())
        }
        (ApiMethod::Post, "/agent/move/export") | (ApiMethod::Post, "/agent/move/import") => {
            Some(dummy_transfer_bundle_json())
        }
        (ApiMethod::Post, "/agent/move/activate")
        | (ApiMethod::Post, "/agent/move/abort")
        | (ApiMethod::Post, "/agent/move/retire") => {
            Some(r#"{"agent_id":"","move_epoch":1}"#.to_string())
        }
        (ApiMethod::Post, "/rider/refresh") => {
            Some(r#"{"delegation":{"payload_b64":"","signature":""}}"#.to_string())
        }
        (ApiMethod::Post, "/rider/inbox/ack") => Some("{}".to_string()),
        (ApiMethod::Post, "/rider/status") => Some(r#"{"state":"idle"}"#.to_string()),
        (ApiMethod::Post, "/rider/veto") => Some(format!(
            r#"{{"target_sub_agent_id":"{}","family_id":1,"reason":"sweep"}}"#,
            "aa".repeat(32)
        )),
        (ApiMethod::Post, "/rider/dm/send") => Some(format!(
            r#"{{"daemon_agent_id":"{}","target_sub_agent_id":"{}","body":"sweep"}}"#,
            "aa".repeat(32),
            "bb".repeat(32)
        )),
        (ApiMethod::Post, "/gui/show") => Some(r#"{"view":"overview"}"#.to_string()),
        (ApiMethod::Post, "/v1/chat/completions") => {
            Some(r#"{"model":"mock","messages":[{"role":"user","content":"hi"}]}"#.to_string())
        }
        (ApiMethod::Post, "/v1/messages") => Some(
            r#"{"model":"mock","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}"#
                .to_string(),
        ),
        (ApiMethod::Post, "/v1/embeddings") => Some(r#"{"model":"mock","input":"hi"}"#.to_string()),
        (ApiMethod::Post, "/task-lists/:id/tasks") => Some(r#"{"title":"sweep"}"#.to_string()),
        (ApiMethod::Patch, "/task-lists/:id/tasks/:tid") => {
            Some(r#"{"action":"claim"}"#.to_string())
        }
        (ApiMethod::Post, "/groups/:id/send") => Some(r#"{"body":"sweep"}"#.to_string()),
        (ApiMethod::Post, "/groups/:id/secure/encrypt") => {
            Some(r#"{"payload_b64":"c3dlZXA="}"#.to_string())
        }
        (ApiMethod::Post, "/groups/:id/secure/send") => Some(r#"{"body":"sweep"}"#.to_string()),
        (ApiMethod::Post, "/groups/:id/stores") => Some(r#"{"name":"scratch"}"#.to_string()),
        _ => None,
    }
}

struct SweepFixture {
    state: Arc<AppState>,
    router: Router,
    _dir: tempfile::TempDir,
    // `shutdown_handler` signals `shutdown_notify` rather than cancelling `shutdown_started`,
    // and `tokio::sync::watch::Sender::send` drops updates when `receiver_count() == 0`.
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    session_token: String,
    rider_scopeless: String,
    rider_all_scopes: String,
    rider_revoked: String,
    scope_tokens: BTreeMap<&'static str, String>,
    without_scope_tokens: BTreeMap<&'static str, String>,
    canaries: Vec<String>,
}

impl SweepFixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp data dir");
        let data_dir = dir.path();
        let agent = Arc::new(
            crate::Agent::builder()
                .with_identity_dir(data_dir)
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key(
                    crate::identity::AgentKeypair::generate().expect("generate test agent key"),
                )
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_user_key_path(data_dir.join("user.key"))
                .with_contact_store_path(data_dir.join("contacts.json"))
                .with_peer_cache_disabled()
                .with_history(x0x::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(data_dir.join("history.db")),
                    ..x0x::history::HistoryConfig::default()
                })
                .build()
                .await
                .expect("offline test agent"),
        );

        let mut state = secure_endpoint_test_state_at(data_dir, agent)
            .await
            .expect("offline test AppState");
        Arc::get_mut(&mut state)
            .expect("unique Arc<AppState> to set canary token")
            .api_token = CANARY_DURABLE.to_string();

        let session_token = state.sessions.issue();
        let now = rider_auth::unix_now_secs();
        let mut canaries = vec![
            CANARY_DURABLE.to_string(),
            CANARY_WRONG.to_string(),
            CANARY_MALFORMED.to_string(),
            session_token.clone(),
        ];

        let mut scope_tokens = BTreeMap::new();
        let mut without_scope_tokens = BTreeMap::new();
        let (rider_scopeless, rider_all_scopes, rider_revoked) = {
            let mut store = state.rider_tokens.lock().await;
            let groups = vec![SCRATCH_TEST_GROUP_ID.to_string()];

            let (scopeless, _) = store
                .issue(
                    "aa".repeat(32),
                    groups.clone(),
                    Some("sweep-scopeless".to_string()),
                    3600,
                    "cc".repeat(32),
                    None,
                    None,
                    now,
                    Vec::new(),
                )
                .await
                .expect("issue scopeless rider");
            canaries.push(scopeless.clone());

            let all_vec: Vec<String> = ALL_RIDER_SCOPES.iter().map(|s| (*s).to_string()).collect();
            let (all_scopes, _) = store
                .issue_with_stores(
                    "aa".repeat(32),
                    groups.clone(),
                    Some("sweep-all-scopes".to_string()),
                    3600,
                    "cc".repeat(32),
                    None,
                    None,
                    now,
                    all_vec,
                    sweep_store_grants(),
                )
                .await
                .expect("issue full-scope rider");
            canaries.push(all_scopes.clone());

            let (revoked_tok, revoked_rec) = store
                .issue(
                    "aa".repeat(32),
                    groups.clone(),
                    Some("sweep-revoked".to_string()),
                    3600,
                    "cc".repeat(32),
                    None,
                    None,
                    now,
                    ALL_RIDER_SCOPES.iter().map(|s| (*s).to_string()).collect(),
                )
                .await
                .expect("issue revoked rider");
            assert!(
                store
                    .revoke(revoked_rec.token_id, now)
                    .await
                    .expect("revoke rider token"),
                "revoked test token must be marked revoked"
            );
            canaries.push(revoked_tok.clone());

            for &scope in ALL_RIDER_SCOPES {
                let (tok, _) = store
                    .issue(
                        "aa".repeat(32),
                        groups.clone(),
                        Some(format!("sweep-only-{scope}")),
                        3600,
                        "cc".repeat(32),
                        None,
                        None,
                        now,
                        vec![scope.to_string()],
                    )
                    .await
                    .expect("issue single-scope rider");
                canaries.push(tok.clone());
                scope_tokens.insert(scope, tok);

                // Omit scratch:read_write too when testing scratch:read absence,
                // because scratch:read_write implies read access.
                let omitted: Vec<String> = ALL_RIDER_SCOPES
                    .iter()
                    .copied()
                    .filter(|candidate| {
                        *candidate != scope
                            && !(scope == SCRATCH_READ_SCOPE
                                && *candidate == SCRATCH_READ_WRITE_SCOPE)
                            && !(scope == TASKS_READ_SCOPE && *candidate == TASKS_WRITE_SCOPE)
                    })
                    .map(str::to_string)
                    .collect();
                let (without_tok, _) = store
                    .issue(
                        "aa".repeat(32),
                        groups.clone(),
                        Some(format!("sweep-without-{scope}")),
                        3600,
                        "cc".repeat(32),
                        None,
                        None,
                        now,
                        omitted,
                    )
                    .await
                    .expect("issue complement-scope rider");
                canaries.push(without_tok.clone());
                without_scope_tokens.insert(scope, without_tok);
            }

            (scopeless, all_scopes, revoked_tok)
        };

        let router = build_api_router(&state);
        let shutdown_rx = state.shutdown_notify.subscribe();
        Self {
            state,
            router,
            _dir: dir,
            shutdown_rx,
            session_token,
            rider_scopeless,
            rider_all_scopes,
            rider_revoked,
            scope_tokens,
            without_scope_tokens,
            canaries,
        }
    }

    fn shutdown_triggered(&self) -> bool {
        *self.shutdown_rx.borrow() || self.state.shutdown_started.is_cancelled()
    }

    async fn assert_no_denylisted_side_effects(&self, ctx: &str) {
        assert!(
            !self.shutdown_triggered(),
            "{ctx}: shutdown must never be triggered by contract sweep"
        );
        assert!(
            self.state.agent.all_revocation_records().await.is_empty(),
            "{ctx}: identity/revoke must never be triggered by contract sweep"
        );
    }
}

enum AuthHeader<'a> {
    None,
    Raw(&'a str),
    Bearer(&'a str),
}

fn build_request(
    method: HttpMethod,
    uri: &str,
    auth: AuthHeader<'_>,
    json_body: Option<String>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    match auth {
        AuthHeader::None => {}
        AuthHeader::Raw(val) => builder = builder.header(header::AUTHORIZATION, val),
        AuthHeader::Bearer(tok) => {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }
    }
    let body = match json_body {
        Some(raw) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(raw)
        }
        None => Body::empty(),
    };
    builder.body(body).expect("request builds")
}

fn is_sse_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"))
}

fn assert_no_canaries(headers: &HeaderMap, body: &[u8], canaries: &[String], ctx: &str) {
    for (name, val) in headers {
        let name_str = name.as_str();
        let val_str = val.to_str().unwrap_or("");
        for canary in canaries {
            assert!(
                !name_str.contains(canary.as_str()) && !val_str.contains(canary.as_str()),
                "{ctx}: canary token leaked in response header {name_str}"
            );
        }
    }
    let body_text = String::from_utf8_lossy(body);
    for canary in canaries {
        assert!(
            !body_text.contains(canary.as_str()),
            "{ctx}: canary token leaked in response body: {body_text}"
        );
    }
}

fn assert_json_error(status: StatusCode, body: &[u8], ctx: &str) -> serde_json::Value {
    assert_ne!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{ctx}: unexpected 500 Internal Server Error: {}",
        String::from_utf8_lossy(body)
    );
    assert!(
        !status.is_success(),
        "{ctx}: expected non-2xx status, got {status}"
    );
    let json: serde_json::Value = serde_json::from_slice(body).unwrap_or_else(|e| {
        panic!(
            "{ctx}: non-2xx ({status}) body is not valid JSON ({e}): {}",
            String::from_utf8_lossy(body)
        )
    });
    let err_msg = json["error"]
        .as_str()
        .or_else(|| json["error"]["message"].as_str())
        .unwrap_or("");
    assert!(
        !err_msg.trim().is_empty(),
        "{ctx}: non-2xx ({status}) JSON missing non-empty error field: {json}"
    );
    json
}

async fn send_and_inspect(
    router: &Router,
    req: Request<Body>,
    kind: ResponseKind,
    canaries: &[String],
    ctx: &str,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let resp = router.clone().oneshot(req).await.expect("router answers");
    let status = resp.status();
    let headers = resp.headers().clone();

    // SSE and WS streams stay open on auth success; inspect status + headers only.
    let stream_opened = matches!(kind, ResponseKind::Sse | ResponseKind::WebSocket)
        && (status.is_success()
            || status == StatusCode::SWITCHING_PROTOCOLS
            || is_sse_content_type(&headers));
    if stream_opened {
        assert_no_canaries(&headers, &[], canaries, ctx);
        return (status, headers, Vec::new());
    }

    let body = to_bytes(resp.into_body(), MAX_INSPECT_BODY_BYTES)
        .await
        .expect("read response body")
        .to_vec();
    assert_no_canaries(&headers, &body, canaries, ctx);
    (status, headers, body)
}

fn lookup_contract(method: ApiMethod, path: &str) -> &'static RouteContract {
    AUTH_TABLE
        .iter()
        .find(|entry| entry.method == method && entry.path == path)
        .unwrap_or_else(|| panic!("route missing from AUTH_TABLE: {method:?} {path}"))
}

async fn send_durable_if_safe(
    fx: &SweepFixture,
    entry: &RouteContract,
    path: &str,
    body: Option<String>,
    ctx: &str,
) -> Option<(StatusCode, HeaderMap, Vec<u8>)> {
    if entry.side_effect == SideEffect::Denylisted {
        return None;
    }
    let req = build_request(
        entry.http_method(),
        path,
        AuthHeader::Bearer(CANARY_DURABLE),
        body,
    );
    Some(send_and_inspect(&fx.router, req, entry.kind, &fx.canaries, ctx).await)
}

#[test]
fn auth_table_covers_registry_and_non_registry_routes_and_matches_middleware_predicates() {
    let mut table_keys = HashSet::new();
    let mut table_map = BTreeMap::new();
    for entry in AUTH_TABLE {
        let key = route_key(entry.http_method(), entry.path);
        assert!(
            table_keys.insert(key.clone()),
            "duplicate entry in AUTH_TABLE: {} {}",
            key.0,
            key.1
        );
        table_map.insert(key, *entry);
    }

    let mut registry_keys = HashSet::new();
    for ep in ENDPOINTS {
        let http_method = match ep.method {
            ApiMethod::Get => HttpMethod::GET,
            ApiMethod::Post => HttpMethod::POST,
            ApiMethod::Put => HttpMethod::PUT,
            ApiMethod::Patch => HttpMethod::PATCH,
            ApiMethod::Delete => HttpMethod::DELETE,
        };
        let key = route_key(http_method, ep.path);
        assert!(
            registry_keys.insert(key.clone()),
            "duplicate in ENDPOINTS: {} {}",
            key.0,
            key.1
        );
        let entry = table_map.get(&key).unwrap_or_else(|| {
            panic!(
                "registry route missing from AUTH_TABLE: {} {}",
                key.0, key.1
            )
        });
        assert_eq!(
            entry.origin,
            RouteOrigin::Registry,
            "route {} {} must have RouteOrigin::Registry",
            key.0,
            key.1
        );
    }

    let mut non_registry_keys: HashSet<(String, String)> = [
        ("GET".to_string(), "/gui/".to_string()),
        (
            "GET".to_string(),
            "/.well-known/agent-card.json".to_string(),
        ),
    ]
    .into_iter()
    .collect();
    for (method, path) in V1_ROUTES {
        non_registry_keys.insert(((*method).to_string(), (*path).to_string()));
    }
    assert_eq!(non_registry_keys.len(), 6, "expected 6 non-registry routes");

    for key in &non_registry_keys {
        let entry = table_map.get(key).unwrap_or_else(|| {
            panic!(
                "non-registry route missing from AUTH_TABLE: {} {}",
                key.0, key.1
            )
        });
        assert_eq!(
            entry.origin,
            RouteOrigin::NonRegistry,
            "route {} {} must have RouteOrigin::NonRegistry",
            key.0,
            key.1
        );
    }

    let expected_all: HashSet<(String, String)> =
        registry_keys.union(&non_registry_keys).cloned().collect();
    assert_eq!(
        table_keys, expected_all,
        "AUTH_TABLE must match ENDPOINTS (292) + non-registry (6) = 298 routes exactly"
    );
    assert_eq!(AUTH_TABLE.len(), 298);

    let non_registry_from_api: HashSet<(String, String)> = NON_REGISTRY_ROUTES
        .iter()
        .map(|nr| (nr.method.to_string(), nr.path.to_string()))
        .collect();
    assert_eq!(
        non_registry_from_api, non_registry_keys,
        "NON_REGISTRY_ROUTES must match the 6 served non-registry routes"
    );

    let served_data = super::routes::status::served_routes_data();
    let served_keys: HashSet<(String, String)> = served_data
        .routes
        .iter()
        .map(|r| (r.method.clone(), r.path.to_string()))
        .collect();
    assert_eq!(
        served_keys, expected_all,
        "GET /routes payload must cover the exact served route set"
    );

    let sessions = auth::SessionStore::new(
        auth::SESSION_TOKEN_TTL,
        std::time::Duration::from_secs(auth::DEFAULT_GUI_IDLE_TIMEOUT_MINUTES * 60),
    );
    let session = sessions.issue();

    for entry in AUTH_TABLE {
        let method = entry.http_method();
        let concrete = materialize_path(entry.path);

        // 1. Cross-check auth::authorize
        let no_auth = auth::authorize(&concrete, &method, None, None, CANARY_DURABLE, &sessions);
        match entry.owner {
            OwnerAuth::Exempt | OwnerAuth::GuiShell => assert_eq!(
                no_auth,
                Ok(Grant::Open),
                "{method} {} unauthenticated must be Grant::Open",
                entry.path
            ),
            _ => assert_eq!(
                no_auth,
                Err(StatusCode::UNAUTHORIZED),
                "{method} {} unauthenticated must be 401",
                entry.path
            ),
        }

        let durable_query = auth::authorize(
            &concrete,
            &method,
            None,
            Some(CANARY_DURABLE),
            CANARY_DURABLE,
            &sessions,
        );
        match entry.query {
            QueryTokenRule::Exempt => assert_eq!(durable_query, Ok(Grant::Open)),
            QueryTokenRule::SessionAllowed | QueryTokenRule::Forbidden => assert_eq!(
                durable_query,
                Err(StatusCode::UNAUTHORIZED),
                "{method} {} ?token=<durable> must be 401",
                entry.path
            ),
        }

        let session_query = auth::authorize(
            &concrete,
            &method,
            None,
            Some(&session),
            CANARY_DURABLE,
            &sessions,
        );
        match entry.query {
            QueryTokenRule::Exempt => assert_eq!(session_query, Ok(Grant::Open)),
            QueryTokenRule::SessionAllowed => assert!(
                matches!(session_query, Ok(Grant::Session(_))),
                "{method} {} ?token=<session> must be accepted",
                entry.path
            ),
            QueryTokenRule::Forbidden => assert_eq!(
                session_query,
                Err(StatusCode::UNAUTHORIZED),
                "{method} {} ?token=<session> must be 401",
                entry.path
            ),
        }

        let options_preflight = auth::authorize(
            &concrete,
            &HttpMethod::OPTIONS,
            None,
            None,
            CANARY_DURABLE,
            &sessions,
        );
        assert_eq!(
            options_preflight,
            Ok(Grant::Open),
            "OPTIONS {} must bypass auth",
            entry.path
        );

        // 2. Cross-check auth::requires_durable_owner and production auth metadata
        let mw_durable = auth::requires_durable_owner(&method, &concrete);
        assert_eq!(
            mw_durable,
            entry.owner == OwnerAuth::DurableMiddleware,
            "{method} {} requires_durable_owner mismatch (table={:?}, predicate={mw_durable})",
            entry.path,
            entry.owner
        );
        let expected_auth_str = match entry.owner {
            OwnerAuth::Exempt | OwnerAuth::GuiShell => "none",
            OwnerAuth::SessionOrDurable => "bearer",
            OwnerAuth::SessionOnly => "session_only",
            OwnerAuth::DurableMiddleware | OwnerAuth::DurableHandler => "durable_owner",
        };
        assert_eq!(
            auth::route_auth_requirement(&method, entry.path),
            expected_auth_str,
            "{method} {} route_auth_requirement mismatch",
            entry.path
        );
        let expected_rider_str = match entry.rider {
            RiderAuth::Exempt => "exempt",
            RiderAuth::Denied => "denied",
            RiderAuth::Base => "base",
            RiderAuth::Scope(scope) => scope,
            RiderAuth::TasksRead => "tasks:read|tasks:write",
            RiderAuth::ScratchGroupOpen => SCRATCH_READ_WRITE_SCOPE,
            RiderAuth::ScratchStoreRead => "scratch_or_store:read",
            RiderAuth::ScratchStoreWrite => "scratch_or_store:write",
        };
        assert_eq!(
            rider_auth::route_rider_access(&method, entry.path),
            expected_rider_str,
            "{method} {} route_rider_access mismatch",
            entry.path
        );

        // 3. Cross-check rider_auth::rider_route_allowed & rider_scratch_route_allowed
        let empty_scopes: Vec<String> = Vec::new();
        let all_scopes: Vec<String> = ALL_RIDER_SCOPES.iter().map(|s| (*s).to_string()).collect();
        let scratch_groups = vec![SCRATCH_TEST_GROUP_ID.to_string()];

        let allowed_empty = rider_auth::rider_route_allowed(&method, &concrete, &empty_scopes)
            || rider_auth::rider_scratch_route_allowed(
                &method,
                &concrete,
                &empty_scopes,
                &scratch_groups,
            );
        let allowed_all = rider_auth::rider_route_allowed(&method, &concrete, &all_scopes)
            || rider_auth::rider_scratch_route_allowed(
                &method,
                &concrete,
                &all_scopes,
                &scratch_groups,
            )
            || rider_auth::rider_store_route_allowed(&method, &concrete, &sweep_store_grants());
        let granted_store_path =
            materialize_store_path(entry.path, SCRATCH_TEST_GROUP_ID, GRANTED_TEST_STORE);
        assert_eq!(
            rider_auth::rider_store_route_allowed(
                &method,
                &granted_store_path,
                &sweep_store_grants()
            ),
            matches!(
                entry.rider,
                RiderAuth::ScratchStoreRead | RiderAuth::ScratchStoreWrite
            ),
            "{method} {} store-grant mismatch",
            entry.path
        );

        match entry.rider {
            RiderAuth::Exempt | RiderAuth::Denied => {
                assert!(
                    !allowed_empty && !allowed_all,
                    "{method} {} must be denied by rider predicates",
                    entry.path
                );
            }
            RiderAuth::Base => {
                assert!(
                    allowed_empty && allowed_all,
                    "{method} {} must be allowed for base rider",
                    entry.path
                );
            }
            RiderAuth::Scope(req_scope) => {
                assert!(
                    !allowed_empty,
                    "{method} {} must deny scopeless rider",
                    entry.path
                );
                let only_req = vec![req_scope.to_string()];
                assert!(
                    rider_auth::rider_route_allowed(&method, &concrete, &only_req),
                    "{method} {} must allow scope {req_scope}",
                    entry.path
                );
                let without_req: Vec<String> = ALL_RIDER_SCOPES
                    .iter()
                    .copied()
                    .filter(|s| *s != req_scope)
                    .map(str::to_string)
                    .collect();
                assert!(
                    !rider_auth::rider_route_allowed(&method, &concrete, &without_req),
                    "{method} {} must deny rider without scope {req_scope}",
                    entry.path
                );
            }
            RiderAuth::TasksRead => {
                assert!(!allowed_empty);
                assert!(rider_auth::rider_route_allowed(
                    &method,
                    &concrete,
                    &[TASKS_READ_SCOPE.to_string()]
                ));
                assert!(rider_auth::rider_route_allowed(
                    &method,
                    &concrete,
                    &[TASKS_WRITE_SCOPE.to_string()]
                ));
            }
            RiderAuth::ScratchGroupOpen => {
                assert!(!allowed_empty);
                assert!(rider_auth::rider_scratch_route_allowed(
                    &method,
                    &concrete,
                    &[SCRATCH_READ_WRITE_SCOPE.to_string()],
                    &scratch_groups
                ));
                assert!(!rider_auth::rider_scratch_route_allowed(
                    &method,
                    &concrete,
                    &[SCRATCH_READ_SCOPE.to_string()],
                    &scratch_groups
                ));
            }
            RiderAuth::ScratchStoreRead => {
                assert!(!allowed_empty);
                // Generic non-scratch store ID must stay denied even with scratch:read_write.
                assert!(!rider_auth::rider_scratch_route_allowed(
                    &method,
                    &concrete,
                    &all_scopes,
                    &scratch_groups
                ));
                let scratch_path = materialize_store_path(
                    entry.path,
                    SCRATCH_TEST_GROUP_ID,
                    rider_auth::SCRATCH_STORE_NAME,
                );
                assert!(rider_auth::rider_scratch_route_allowed(
                    &method,
                    &scratch_path,
                    &[SCRATCH_READ_SCOPE.to_string()],
                    &scratch_groups
                ));
                assert!(rider_auth::rider_scratch_route_allowed(
                    &method,
                    &scratch_path,
                    &[SCRATCH_READ_WRITE_SCOPE.to_string()],
                    &scratch_groups
                ));
            }
            RiderAuth::ScratchStoreWrite => {
                assert!(!allowed_empty);
                assert!(!rider_auth::rider_scratch_route_allowed(
                    &method,
                    &concrete,
                    &all_scopes,
                    &scratch_groups
                ));
                let scratch_path = materialize_store_path(
                    entry.path,
                    SCRATCH_TEST_GROUP_ID,
                    rider_auth::SCRATCH_STORE_NAME,
                );
                assert!(!rider_auth::rider_scratch_route_allowed(
                    &method,
                    &scratch_path,
                    &[SCRATCH_READ_SCOPE.to_string()],
                    &scratch_groups
                ));
                assert!(rider_auth::rider_scratch_route_allowed(
                    &method,
                    &scratch_path,
                    &[SCRATCH_READ_WRITE_SCOPE.to_string()],
                    &scratch_groups
                ));
            }
        }
    }
}

#[tokio::test]
async fn sweep_unauthenticated_malformed_wrong_and_revoked_bearers_all_routes() {
    let fx = SweepFixture::new().await;
    let basic_header = format!("Basic {CANARY_MALFORMED}");

    for entry in AUTH_TABLE {
        let method = entry.http_method();
        let path = materialize_path(entry.path);

        // 1. No Authorization header
        let req = build_request(method.clone(), &path, AuthHeader::None, None);
        let (status, _hdrs, body) = send_and_inspect(
            &fx.router,
            req,
            entry.kind,
            &fx.canaries,
            &format!("no-auth {} {}", method, entry.path),
        )
        .await;
        match entry.owner {
            OwnerAuth::Exempt | OwnerAuth::GuiShell => {
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "no-auth {} {} must return 200",
                    method,
                    entry.path
                );
            }
            _ => {
                assert_eq!(
                    status,
                    StatusCode::UNAUTHORIZED,
                    "no-auth {} {} must return 401",
                    method,
                    entry.path
                );
                assert_json_error(status, &body, &format!("no-auth {} {}", method, entry.path));
            }
        }

        // 2. Malformed Authorization header (Basic scheme + bare Bearer)
        for (label, hdr) in [
            ("malformed-basic", AuthHeader::Raw(&basic_header)),
            ("malformed-bare-bearer", AuthHeader::Raw("Bearer")),
        ] {
            let req = build_request(method.clone(), &path, hdr, None);
            let (status, _hdrs, body) = send_and_inspect(
                &fx.router,
                req,
                entry.kind,
                &fx.canaries,
                &format!("{label} {} {}", method, entry.path),
            )
            .await;
            if entry.owner == OwnerAuth::Exempt {
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "{label} exempt {} {} must return 200",
                    method,
                    entry.path
                );
            } else {
                assert_eq!(
                    status,
                    StatusCode::UNAUTHORIZED,
                    "{label} {} {} must return 401",
                    method,
                    entry.path
                );
                assert_json_error(status, &body, &format!("{label} {} {}", method, entry.path));
            }
        }

        // 3. Wrong bearer token & revoked rider token
        for (label, tok) in [
            ("wrong-bearer", CANARY_WRONG),
            ("revoked-rider", fx.rider_revoked.as_str()),
        ] {
            let req = build_request(method.clone(), &path, AuthHeader::Bearer(tok), None);
            let (status, _hdrs, body) = send_and_inspect(
                &fx.router,
                req,
                entry.kind,
                &fx.canaries,
                &format!("{label} {} {}", method, entry.path),
            )
            .await;
            if entry.owner == OwnerAuth::Exempt {
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "{label} exempt {} {} must return 200",
                    method,
                    entry.path
                );
            } else {
                assert_eq!(
                    status,
                    StatusCode::UNAUTHORIZED,
                    "{label} {} {} must return 401",
                    method,
                    entry.path
                );
                assert_json_error(status, &body, &format!("{label} {} {}", method, entry.path));
            }
        }
    }

    fx.assert_no_denylisted_side_effects(
        "sweep_unauthenticated_malformed_wrong_and_revoked_bearers_all_routes",
    )
    .await;
}

#[tokio::test]
async fn sweep_query_token_rules_all_routes() {
    let fx = SweepFixture::new().await;

    for entry in AUTH_TABLE {
        let method = entry.http_method();
        let base_path = materialize_path(entry.path);

        // 1. Durable token in ?token= must ALWAYS be 401 on non-exempt routes.
        let durable_uri = format!("{base_path}?token={CANARY_DURABLE}");
        let req = build_request(method.clone(), &durable_uri, AuthHeader::None, None);
        let (status, _hdrs, body) = send_and_inspect(
            &fx.router,
            req,
            entry.kind,
            &fx.canaries,
            &format!("query-durable {} {}", method, entry.path),
        )
        .await;
        if entry.query == QueryTokenRule::Exempt {
            assert_eq!(status, StatusCode::OK);
        } else {
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "query-durable {} {} must be 401",
                method,
                entry.path
            );
            assert_json_error(
                status,
                &body,
                &format!("query-durable {} {}", method, entry.path),
            );
        }

        // 2. Rider token in ?token= must ALWAYS be 401 on non-exempt routes.
        let rider_uri = format!("{base_path}?token={}", fx.rider_all_scopes);
        let req = build_request(method.clone(), &rider_uri, AuthHeader::None, None);
        let (status, _hdrs, body) = send_and_inspect(
            &fx.router,
            req,
            entry.kind,
            &fx.canaries,
            &format!("query-rider {} {}", method, entry.path),
        )
        .await;
        if entry.query == QueryTokenRule::Exempt {
            assert_eq!(status, StatusCode::OK);
        } else {
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "query-rider {} {} must be 401",
                method,
                entry.path
            );
            assert_json_error(
                status,
                &body,
                &format!("query-rider {} {}", method, entry.path),
            );
        }

        // 3. Session token in ?token= is allowed only on allowlisted browser paths.
        let session_uri = format!("{base_path}?token={}", fx.session_token);
        let req = build_request(method.clone(), &session_uri, AuthHeader::None, None);
        let (status, headers, body) = send_and_inspect(
            &fx.router,
            req,
            entry.kind,
            &fx.canaries,
            &format!("query-session {} {}", method, entry.path),
        )
        .await;
        match entry.query {
            QueryTokenRule::Exempt => assert_eq!(status, StatusCode::OK),
            QueryTokenRule::Forbidden => {
                assert_eq!(
                    status,
                    StatusCode::UNAUTHORIZED,
                    "query-session {} {} must be 401",
                    method,
                    entry.path
                );
                assert_json_error(
                    status,
                    &body,
                    &format!("query-session {} {}", method, entry.path),
                );
            }
            QueryTokenRule::SessionAllowed => {
                assert_ne!(
                    status,
                    StatusCode::UNAUTHORIZED,
                    "query-session allowlisted {} {} must not be 401",
                    method,
                    entry.path
                );
                assert_ne!(
                    status,
                    StatusCode::FORBIDDEN,
                    "query-session allowlisted {} {} must not be 403",
                    method,
                    entry.path
                );
                assert_ne!(
                    status,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "query-session allowlisted {} {} must not be 500",
                    method,
                    entry.path
                );
                if entry.kind == ResponseKind::Html {
                    assert_eq!(status, StatusCode::OK);
                } else if entry.kind == ResponseKind::Sse && status.is_success() {
                    assert!(is_sse_content_type(&headers));
                }
            }
        }
    }

    fx.assert_no_denylisted_side_effects("sweep_query_token_rules_all_routes")
        .await;
}

#[tokio::test]
async fn sweep_durable_owner_and_session_scope_all_routes() {
    let fx = SweepFixture::new().await;

    for entry in AUTH_TABLE {
        let method = entry.http_method();
        let path = materialize_path(entry.path);

        if entry.is_durable_only() {
            // 1. Session bearer must be refused with 403 JSON error.
            // For DurableMiddleware routes, send NO body to prove pre-extractor 403.
            let body = if entry.owner == OwnerAuth::DurableHandler {
                handler_auth_probe_body(entry)
            } else {
                None
            };
            let req = build_request(
                method.clone(),
                &path,
                AuthHeader::Bearer(&fx.session_token),
                body,
            );
            let (status, _hdrs, resp_body) = send_and_inspect(
                &fx.router,
                req,
                entry.kind,
                &fx.canaries,
                &format!("session-on-durable {} {}", method, entry.path),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "session bearer on durable route {} {} must return 403",
                method,
                entry.path
            );
            assert_json_error(
                status,
                &resp_body,
                &format!("session-on-durable {} {}", method, entry.path),
            );

            // 2. Rider bearer must also be refused with 403 JSON error.
            // Use scopeless rider for POST /gui/show because gui:show admits riders.
            let rider_tok = if entry.rider == RiderAuth::Denied {
                &fx.rider_all_scopes
            } else {
                &fx.rider_scopeless
            };
            let req = build_request(method.clone(), &path, AuthHeader::Bearer(rider_tok), None);
            let (status, _hdrs, resp_body) = send_and_inspect(
                &fx.router,
                req,
                entry.kind,
                &fx.canaries,
                &format!("rider-on-durable {} {}", method, entry.path),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "rider bearer on durable route {} {} must return 403",
                method,
                entry.path
            );
            assert_json_error(
                status,
                &resp_body,
                &format!("rider-on-durable {} {}", method, entry.path),
            );
        }

        if entry.owner == OwnerAuth::SessionOnly {
            let durable_ctx = format!("durable-on-session-only {} {}", method, entry.path);
            let (status, _hdrs, resp_body) =
                send_durable_if_safe(&fx, entry, &path, None, &durable_ctx)
                    .await
                    .expect("SessionOnly route must not be SideEffect::Denylisted");
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{durable_ctx} must return 403"
            );
            assert_json_error(status, &resp_body, &durable_ctx);

            let rider_ctx = format!("rider-on-session-only {} {}", method, entry.path);
            let req = build_request(
                method.clone(),
                &path,
                AuthHeader::Bearer(fx.rider_all_scopes.as_str()),
                None,
            );
            let (status, _hdrs, resp_body) =
                send_and_inspect(&fx.router, req, entry.kind, &fx.canaries, &rider_ctx).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{rider_ctx} must return 403");
            assert_json_error(status, &resp_body, &rider_ctx);
        }
    }

    fx.assert_no_denylisted_side_effects("sweep_durable_owner_and_session_scope_all_routes")
        .await;
}

#[tokio::test]
async fn sweep_rider_deny_by_default_and_scope_matrix_all_routes() {
    let fx = SweepFixture::new().await;

    for entry in AUTH_TABLE {
        let method = entry.http_method();
        let path = materialize_path(entry.path);

        match entry.rider {
            RiderAuth::Exempt => {
                let req = build_request(
                    method.clone(),
                    &path,
                    AuthHeader::Bearer(&fx.rider_all_scopes),
                    None,
                );
                let (status, _hdrs, _body) = send_and_inspect(
                    &fx.router,
                    req,
                    entry.kind,
                    &fx.canaries,
                    &format!("rider-exempt {} {}", method, entry.path),
                )
                .await;
                assert_eq!(status, StatusCode::OK);
            }
            RiderAuth::Denied => {
                // Even a rider carrying all 11 scopes is denied by default with 403.
                let req = build_request(
                    method.clone(),
                    &path,
                    AuthHeader::Bearer(&fx.rider_all_scopes),
                    None,
                );
                let (status, _hdrs, body) = send_and_inspect(
                    &fx.router,
                    req,
                    entry.kind,
                    &fx.canaries,
                    &format!("rider-denied {} {}", method, entry.path),
                )
                .await;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "rider-all-scopes on {} {} must be 403",
                    method,
                    entry.path
                );
                assert_json_error(
                    status,
                    &body,
                    &format!("rider-denied {} {}", method, entry.path),
                );
            }
            RiderAuth::Base => {
                let req = build_request(
                    method.clone(),
                    &path,
                    AuthHeader::Bearer(&fx.rider_scopeless),
                    handler_auth_probe_body(entry),
                );
                let (status, _hdrs, body) = send_and_inspect(
                    &fx.router,
                    req,
                    entry.kind,
                    &fx.canaries,
                    &format!("rider-base {} {}", method, entry.path),
                )
                .await;
                assert_ne!(status, StatusCode::UNAUTHORIZED);
                assert_ne!(status, StatusCode::INTERNAL_SERVER_ERROR);
                if !status.is_success() {
                    let json = assert_json_error(
                        status,
                        &body,
                        &format!("rider-base {} {}", method, entry.path),
                    );
                    assert!(
                        !json["error"]
                            .as_str()
                            .unwrap_or("")
                            .contains("deny-by-default"),
                        "{method} {} base rider must pass middleware: {json}",
                        entry.path
                    );
                }
            }
            RiderAuth::Scope(req_scope) => {
                // 1. Scopeless rider -> 403
                let req = build_request(
                    method.clone(),
                    &path,
                    AuthHeader::Bearer(&fx.rider_scopeless),
                    handler_auth_probe_body(entry),
                );
                let (status, _hdrs, body) = send_and_inspect(
                    &fx.router,
                    req,
                    entry.kind,
                    &fx.canaries,
                    &format!("rider-scopeless {} {}", method, entry.path),
                )
                .await;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "scopeless rider on {} {} must be 403",
                    method,
                    entry.path
                );
                let json = assert_json_error(
                    status,
                    &body,
                    &format!("rider-scopeless {} {}", method, entry.path),
                );
                if entry.path == "/gui/show" || entry.path.starts_with("/v1/") {
                    assert_eq!(json["reason"], "missing_scope");
                }

                // 2. Rider with every other scope except the required one -> 403
                let without_tok = fx
                    .without_scope_tokens
                    .get(req_scope)
                    .expect("without-scope token");
                let req = build_request(
                    method.clone(),
                    &path,
                    AuthHeader::Bearer(without_tok),
                    handler_auth_probe_body(entry),
                );
                let (status, _hdrs, body) = send_and_inspect(
                    &fx.router,
                    req,
                    entry.kind,
                    &fx.canaries,
                    &format!("rider-missing-{req_scope} {} {}", method, entry.path),
                )
                .await;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "rider without {req_scope} on {} {} must be 403",
                    method,
                    entry.path
                );
                assert_json_error(
                    status,
                    &body,
                    &format!("rider-missing-{req_scope} {} {}", method, entry.path),
                );

                // 3. Rider with the required scope passes middleware (and handler scope gate).
                let grant_tok = fx.scope_tokens.get(req_scope).expect("scope token");
                let granted_path = if req_scope == TASKS_WRITE_SCOPE {
                    let scoped_id = format!("x0x.group.{SCRATCH_TEST_GROUP_ID}.symphony.sample");
                    entry
                        .path
                        .replace(":id", &scoped_id)
                        .replace(":tid", "task-1")
                } else {
                    path.clone()
                };
                let req = build_request(
                    method.clone(),
                    &granted_path,
                    AuthHeader::Bearer(grant_tok),
                    handler_auth_probe_body(entry),
                );
                let (status, headers, body) = send_and_inspect(
                    &fx.router,
                    req,
                    entry.kind,
                    &fx.canaries,
                    &format!("rider-granted-{req_scope} {} {}", method, entry.path),
                )
                .await;
                assert_ne!(status, StatusCode::UNAUTHORIZED);
                assert_ne!(status, StatusCode::INTERNAL_SERVER_ERROR);
                if entry.kind == ResponseKind::Sse {
                    assert_eq!(status, StatusCode::OK);
                    assert!(is_sse_content_type(&headers));
                } else if entry.path == "/rider/refresh" {
                    // Refresh test token has no delegation; reaches PoP/delegation gate, not scope gate.
                    let json = assert_json_error(status, &body, "rider-refresh-granted");
                    assert_eq!(json["reason"], "missing_delegation");
                } else if entry.path == "/rider/dm/send" {
                    // Handler checks delegation/allow policy, never missing_scope or deny-by-default.
                    if !status.is_success() {
                        let json = assert_json_error(status, &body, "rider-dm-send-granted");
                        let err = json["error"].as_str().unwrap_or("");
                        assert!(!err.contains("missing scope") && !err.contains("deny-by-default"));
                    }
                } else if req_scope == TASKS_WRITE_SCOPE {
                    let json = assert_json_error(status, &body, "tasks-write-granted");
                    assert_eq!(
                        json["error"].as_str(),
                        Some("not a member of task-list group"),
                        "tasks:write must clear middleware + rider task-list scope gate: {json}"
                    );
                } else if entry.path.starts_with("/v1/") {
                    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                    let json = assert_json_error(status, &body, "rider-v1-granted");
                    assert_eq!(json["error"]["code"], "inference_disabled");
                } else {
                    assert_ne!(
                        status,
                        StatusCode::FORBIDDEN,
                        "rider with {req_scope} on {} {} must not be 403: {}",
                        method,
                        entry.path,
                        String::from_utf8_lossy(&body)
                    );
                }
            }
            RiderAuth::TasksRead => {
                let req = build_request(
                    method.clone(),
                    &path,
                    AuthHeader::Bearer(&fx.rider_scopeless),
                    None,
                );
                let (status, _hdrs, body) = send_and_inspect(
                    &fx.router,
                    req,
                    entry.kind,
                    &fx.canaries,
                    "tasks-read-scopeless",
                )
                .await;
                assert_eq!(status, StatusCode::FORBIDDEN);
                assert_json_error(status, &body, "tasks-read-scopeless");

                let scoped_path =
                    format!("/task-lists/x0x.group.{SCRATCH_TEST_GROUP_ID}.symphony.sample/tasks");
                for scope in [TASKS_READ_SCOPE, TASKS_WRITE_SCOPE] {
                    let tok = fx.scope_tokens.get(scope).expect("tasks scope token");
                    let req =
                        build_request(method.clone(), &scoped_path, AuthHeader::Bearer(tok), None);
                    let (status, _hdrs, body) = send_and_inspect(
                        &fx.router,
                        req,
                        entry.kind,
                        &fx.canaries,
                        &format!("tasks-read-{scope}"),
                    )
                    .await;
                    assert_ne!(status, StatusCode::UNAUTHORIZED);
                    assert_ne!(status, StatusCode::INTERNAL_SERVER_ERROR);
                    let json = assert_json_error(status, &body, &format!("tasks-read-{scope}"));
                    assert_eq!(
                        json["error"].as_str(),
                        Some("not a member of task-list group"),
                        "{scope} must clear middleware + rider task-list scope gate: {json}"
                    );
                }
            }
            RiderAuth::ScratchGroupOpen => {
                for (label, tok) in [
                    ("scratch-open-scopeless", fx.rider_scopeless.as_str()),
                    (
                        "scratch-open-read-only",
                        fx.scope_tokens[SCRATCH_READ_SCOPE].as_str(),
                    ),
                ] {
                    let req = build_request(
                        method.clone(),
                        &path,
                        AuthHeader::Bearer(tok),
                        handler_auth_probe_body(entry),
                    );
                    let (status, _hdrs, body) =
                        send_and_inspect(&fx.router, req, entry.kind, &fx.canaries, label).await;
                    assert_eq!(status, StatusCode::FORBIDDEN);
                    assert_json_error(status, &body, label);
                }

                // Granted group + scratch:read_write passes middleware (handler returns 404 for absent group).
                let scratch_group_path = format!("/groups/{SCRATCH_TEST_GROUP_ID}/stores");
                let req = build_request(
                    method.clone(),
                    &scratch_group_path,
                    AuthHeader::Bearer(&fx.scope_tokens[SCRATCH_READ_WRITE_SCOPE]),
                    handler_auth_probe_body(entry),
                );
                let (status, _hdrs, body) =
                    send_and_inspect(&fx.router, req, entry.kind, &fx.canaries, "scratch-open-rw")
                        .await;
                assert_ne!(status, StatusCode::UNAUTHORIZED);
                assert_ne!(status, StatusCode::FORBIDDEN);
                assert_ne!(status, StatusCode::INTERNAL_SERVER_ERROR);
                assert_json_error(status, &body, "scratch-open-rw");
            }
            RiderAuth::ScratchStoreRead => {
                // Non-scratch store ID must return 403 even with all scopes.
                let req = build_request(
                    method.clone(),
                    &path,
                    AuthHeader::Bearer(&fx.rider_all_scopes),
                    None,
                );
                let (status, _hdrs, body) = send_and_inspect(
                    &fx.router,
                    req,
                    entry.kind,
                    &fx.canaries,
                    &format!("scratch-non-topic {} {}", method, entry.path),
                )
                .await;
                assert_eq!(status, StatusCode::FORBIDDEN);
                assert_json_error(status, &body, "scratch-non-topic");

                // Granted group's derived scratch topic: scopeless -> 403; scratch:read -> passes middleware (404 unopened store).
                let scratch_path = materialize_store_path(
                    entry.path,
                    SCRATCH_TEST_GROUP_ID,
                    rider_auth::SCRATCH_STORE_NAME,
                );
                let req = build_request(
                    method.clone(),
                    &scratch_path,
                    AuthHeader::Bearer(&fx.rider_scopeless),
                    None,
                );
                let (status, _hdrs, body) = send_and_inspect(
                    &fx.router,
                    req,
                    entry.kind,
                    &fx.canaries,
                    &format!("scratch-read-scopeless {} {}", method, entry.path),
                )
                .await;
                assert_eq!(status, StatusCode::FORBIDDEN);
                assert_json_error(status, &body, "scratch-read-scopeless");

                let req = build_request(
                    method.clone(),
                    &scratch_path,
                    AuthHeader::Bearer(&fx.scope_tokens[SCRATCH_READ_SCOPE]),
                    None,
                );
                let (status, _hdrs, body) = send_and_inspect(
                    &fx.router,
                    req,
                    entry.kind,
                    &fx.canaries,
                    &format!("scratch-read-granted {} {}", method, entry.path),
                )
                .await;
                assert_eq!(status, StatusCode::NOT_FOUND);
                assert_json_error(status, &body, "scratch-read-granted");
            }
            RiderAuth::ScratchStoreWrite => {
                let scratch_path = materialize_store_path(
                    entry.path,
                    SCRATCH_TEST_GROUP_ID,
                    rider_auth::SCRATCH_STORE_NAME,
                );
                for (label, tok) in [
                    ("scratch-write-non-topic", fx.rider_all_scopes.as_str()),
                    (
                        "scratch-write-read-only",
                        fx.scope_tokens[SCRATCH_READ_SCOPE].as_str(),
                    ),
                ] {
                    let target = if label == "scratch-write-non-topic" {
                        path.as_str()
                    } else {
                        scratch_path.as_str()
                    };
                    let req = build_request(method.clone(), target, AuthHeader::Bearer(tok), None);
                    let (status, _hdrs, body) = send_and_inspect(
                        &fx.router,
                        req,
                        entry.kind,
                        &fx.canaries,
                        &format!("{label} {} {}", method, entry.path),
                    )
                    .await;
                    assert_eq!(status, StatusCode::FORBIDDEN);
                    assert_json_error(status, &body, label);
                }

                let body_payload =
                    (method == HttpMethod::PUT).then(|| r#"{"value":"c3dlZXA="}"#.to_string());
                let req = build_request(
                    method.clone(),
                    &scratch_path,
                    AuthHeader::Bearer(&fx.scope_tokens[SCRATCH_READ_WRITE_SCOPE]),
                    body_payload,
                );
                let (status, _hdrs, body) = send_and_inspect(
                    &fx.router,
                    req,
                    entry.kind,
                    &fx.canaries,
                    &format!("scratch-write-granted {} {}", method, entry.path),
                )
                .await;
                assert_eq!(status, StatusCode::NOT_FOUND);
                assert_json_error(status, &body, "scratch-write-granted");
            }
        }
    }

    fx.assert_no_denylisted_side_effects("sweep_rider_deny_by_default_and_scope_matrix_all_routes")
        .await;
}

/// #2878: through the router, a store grant reaches the key routes of the
/// granted store only while this daemon is a member of the live group.
#[tokio::test]
async fn sweep_rider_store_grant_follows_the_live_group() {
    let fx = SweepFixture::new().await;
    let path =
        |store: &str| materialize_store_path("/stores/:id/:key", SCRATCH_TEST_GROUP_ID, store);
    let status = |method: HttpMethod, path: String, token: String| {
        let body = (method == HttpMethod::PUT).then(|| r#"{"value":"c3dlZXA="}"#.to_string());
        let request = build_request(method, &path, AuthHeader::Bearer(&token), body);
        let (router, canaries) = (fx.router.clone(), fx.canaries.clone());
        async move {
            send_and_inspect(
                &router,
                request,
                ResponseKind::Json,
                &canaries,
                "store-grant",
            )
            .await
            .0
        }
    };
    let methods = [HttpMethod::GET, HttpMethod::PUT, HttpMethod::DELETE];
    for method in &methods {
        assert_eq!(
            status(
                method.clone(),
                path(GRANTED_TEST_STORE),
                fx.rider_all_scopes.clone()
            )
            .await,
            StatusCode::FORBIDDEN,
            "{method}: this daemon is not in the group"
        );
    }

    fx.state.named_groups.write().await.insert(
        SCRATCH_TEST_GROUP_ID.to_string(),
        x0x::groups::GroupInfo::new(
            "sweep".to_string(),
            String::new(),
            fx.state.agent.agent_id(),
            SCRATCH_TEST_GROUP_ID.to_string(),
        ),
    );
    for method in &methods {
        assert_eq!(
            status(
                method.clone(),
                path(GRANTED_TEST_STORE),
                fx.rider_all_scopes.clone()
            )
            .await,
            StatusCode::NOT_FOUND,
            "{method}: admitted, and the store is not open"
        );
        assert_eq!(
            status(method.clone(), path("notes"), fx.rider_all_scopes.clone()).await,
            StatusCode::FORBIDDEN,
            "{method}: sibling store"
        );
        assert_eq!(
            status(
                method.clone(),
                path(GRANTED_TEST_STORE),
                fx.rider_scopeless.clone()
            )
            .await,
            StatusCode::FORBIDDEN,
            "{method}: no grant"
        );
    }
}

#[tokio::test]
async fn sweep_side_effect_denylist_redaction_and_cors() {
    let fx = SweepFixture::new().await;

    // 1. Verify exact side-effect denylist, active skip guard, and refused probes.
    let denylisted: Vec<(&str, &str)> = AUTH_TABLE
        .iter()
        .filter(|e| e.side_effect == SideEffect::Denylisted)
        .map(|e| (e.method_str(), e.path))
        .collect();
    assert_eq!(
        denylisted,
        vec![
            ("POST", "/shutdown"),
            ("POST", "/identity/revoke"),
            ("POST", "/owner/devices/:machine_id/lose"),
            ("DELETE", "/history"),
            ("POST", "/exec/run"),
            ("POST", "/upgrade/apply"),
        ]
    );
    for entry in AUTH_TABLE
        .iter()
        .filter(|e| e.side_effect == SideEffect::Denylisted)
    {
        let method = entry.http_method();
        let path = materialize_path(entry.path);

        assert!(
            send_durable_if_safe(
                &fx,
                entry,
                &path,
                None,
                &format!("denylisted-skip {} {}", method, entry.path),
            )
            .await
            .is_none(),
            "SideEffect::Denylisted must skip durable dispatch for {} {}",
            method,
            entry.path
        );

        let no_auth_req = build_request(method.clone(), &path, AuthHeader::None, None);
        let (status, _hdrs, body) = send_and_inspect(
            &fx.router,
            no_auth_req,
            entry.kind,
            &fx.canaries,
            &format!("denylist-no-auth {} {}", method, entry.path),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_json_error(
            status,
            &body,
            &format!("denylist-no-auth {} {}", method, entry.path),
        );

        let rider_req = build_request(
            method.clone(),
            &path,
            AuthHeader::Bearer(&fx.rider_all_scopes),
            None,
        );
        let (status, _hdrs, body) = send_and_inspect(
            &fx.router,
            rider_req,
            entry.kind,
            &fx.canaries,
            &format!("denylist-rider {} {}", method, entry.path),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_json_error(
            status,
            &body,
            &format!("denylist-rider {} {}", method, entry.path),
        );

        if entry.is_durable_only() {
            let session_req = build_request(
                method.clone(),
                &path,
                AuthHeader::Bearer(&fx.session_token),
                handler_auth_probe_body(entry),
            );
            let (status, _hdrs, body) = send_and_inspect(
                &fx.router,
                session_req,
                entry.kind,
                &fx.canaries,
                &format!("denylist-session {} {}", method, entry.path),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_json_error(
                status,
                &body,
                &format!("denylist-session {} {}", method, entry.path),
            );
        }
    }

    // The auth middleware admits a session bearer on POST /identity/revoke, so the
    // handler must refuse every form without recording a revocation.
    let fx_agent_hex = hex::encode(fx.state.agent.agent_id().as_bytes());
    let fx_machine_hex = hex::encode(fx.state.agent.machine_id().as_bytes());
    let foreign_agent_hex = "11".repeat(32);
    for (label, payload) in [
        (
            "revoke-own-agent-session",
            format!(r#"{{"agent_id":"{fx_agent_hex}"}}"#),
        ),
        (
            "revoke-own-machine-session",
            format!(r#"{{"machine_id":"{fx_machine_hex}"}}"#),
        ),
        (
            "revoke-binding-session",
            format!(
                r#"{{"agent_id":"{fx_agent_hex}","machine_id":"{fx_machine_hex}","move_epoch":1}}"#
            ),
        ),
        (
            "revoke-foreign-agent-session",
            format!(r#"{{"agent_id":"{foreign_agent_hex}"}}"#),
        ),
    ] {
        let req = build_request(
            HttpMethod::POST,
            "/identity/revoke",
            AuthHeader::Bearer(&fx.session_token),
            Some(payload),
        );
        let (status, _hdrs, body) =
            send_and_inspect(&fx.router, req, ResponseKind::Json, &fx.canaries, label).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{label} must return 403");
        assert_json_error(status, &body, label);
    }

    // 2. Read-only endpoints with valid durable canary must never leak any canary token.
    for path in [
        "/health",
        "/status",
        "/routes",
        "/agent",
        "/agent/user-id",
        "/agent/card",
        "/profile",
        "/home",
        "/owner/agents",
        "/owner/riders",
        "/owner/harnesses",
        "/network/status",
        "/network/bootstrap-cache",
        "/diagnostics/connectivity",
        "/diagnostics/ack",
        "/diagnostics/gossip",
        "/diagnostics/transport",
        "/diagnostics/upgrade",
        "/diagnostics/relay",
        "/diagnostics/dm",
        "/diagnostics/groups",
        "/diagnostics/history",
        "/diagnostics/state-sync",
        "/diagnostics/exec",
        "/diagnostics/connect",
        "/diagnostics/ws",
        "/diagnostics/sidecar-quarantine",
        "/diagnostics/webhooks",
        "/history/stats",
        "/history/policy",
        "/reports",
        "/acl/connect",
        "/acl/exec",
        "/grants",
        "/grants/received",
        "/names",
        "/ws/sessions",
        "/streams",
        "/forwards",
        "/.well-known/agent-card.json",
    ] {
        let entry = lookup_contract(ApiMethod::Get, path);
        let (status, _hdrs, _body) =
            send_durable_if_safe(&fx, entry, path, None, &format!("durable-read GET {path}"))
                .await
                .expect("durable-read route must not be SideEffect::Denylisted");
        assert_ne!(
            status,
            StatusCode::UNAUTHORIZED,
            "durable GET {path} must not return 401"
        );
        assert_ne!(
            status,
            StatusCode::FORBIDDEN,
            "durable GET {path} must not return 403"
        );
        assert_ne!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "durable GET {path} must not return 500"
        );
    }

    // Network-dependent reads return 503 offline; verify auth passes and errors stay redacted.
    for path in ["/peers", "/presence", "/presence/online"] {
        let entry = lookup_contract(ApiMethod::Get, path);
        let (status, _hdrs, _body) = send_durable_if_safe(
            &fx,
            entry,
            path,
            None,
            &format!("durable-offline-network-read GET {path}"),
        )
        .await
        .expect("durable-offline-network-read route must not be SideEffect::Denylisted");
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "offline GET {path} must return 503"
        );
    }

    // 3. CORS preflight OPTIONS bypasses auth and allows only literal loopback origins.
    for (origin, expect_allowed) in [
        ("http://127.0.0.1:12700", true),
        ("http://[::1]:12700", true),
        ("http://localhost:12700", false),
        ("https://evil.example", false),
    ] {
        let req = Request::builder()
            .method(HttpMethod::OPTIONS)
            .uri("/status")
            .header(header::ORIGIN, origin)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .body(Body::empty())
            .expect("CORS request builds");
        let (status, headers, _body) = send_and_inspect(
            &fx.router,
            req,
            ResponseKind::Json,
            &fx.canaries,
            &format!("cors OPTIONS {origin}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let acao = headers
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok());
        if expect_allowed {
            assert_eq!(
                acao,
                Some(origin),
                "loopback origin {origin} must be echoed"
            );
        } else {
            assert_eq!(acao, None, "non-loopback origin {origin} must be rejected");
        }
    }

    // 4. Confirm after all sweep requests that neither denylisted state was triggered on `fx`.
    fx.assert_no_denylisted_side_effects("sweep_side_effect_denylist_redaction_and_cors")
        .await;

    // 5. Control fixture: prove both detectors flip when the denylisted side effects actually happen.
    let control = SweepFixture::new().await;
    control
        .assert_no_denylisted_side_effects("control baseline")
        .await;

    let shutdown_req = build_request(
        HttpMethod::POST,
        "/shutdown",
        AuthHeader::Bearer(CANARY_DURABLE),
        None,
    );
    let (status, _hdrs, _body) = send_and_inspect(
        &control.router,
        shutdown_req,
        ResponseKind::Json,
        &control.canaries,
        "control POST /shutdown",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        control.shutdown_triggered(),
        "control shutdown detector must flip when POST /shutdown succeeds"
    );

    let control_agent_hex = hex::encode(control.state.agent.agent_id().as_bytes());
    let revoke_req = build_request(
        HttpMethod::POST,
        "/identity/revoke",
        AuthHeader::Bearer(CANARY_DURABLE),
        Some(format!(r#"{{"agent_id":"{control_agent_hex}"}}"#)),
    );
    let (status, _hdrs, _body) = send_and_inspect(
        &control.router,
        revoke_req,
        ResponseKind::Json,
        &control.canaries,
        "control POST /identity/revoke",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !control.state.agent.revocation_records().await.is_empty(),
        "control revocation_records() detector must flip when POST /identity/revoke succeeds"
    );
    assert!(
        !control
            .state
            .agent
            .all_revocation_records()
            .await
            .is_empty(),
        "control all_revocation_records() detector must flip when POST /identity/revoke succeeds"
    );

    fx.assert_no_denylisted_side_effects("sweep fixture isolated from control")
        .await;
}
