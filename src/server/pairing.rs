//! Six-digit browser pairing for the web GUI (#2438).
//!
//! A tab with no session asks for a pairing (POST /auth/pair) and shows
//! the six-digit code. The owner approves that code on the same computer
//! with the durable API token (x0x approve <code>, POST
//! /auth/pair/approve). The tab polls POST /auth/pair/claim with the
//! secret pairing id it got at the start and receives a fresh browser
//! session token once, after approval. The durable token never reaches
//! the browser.
//!
//! The two tab routes need no bearer token, so they only answer clients
//! on this machine (loopback peer address). Pending pairings live in
//! memory only and expire after PAIRING_TTL.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use sha2::{Digest, Sha256};

use super::auth::{ct_eq, extract_bearer, SESSION_TOKEN_TTL_SECS};
use super::state::AppState;

/// How long a pairing code stays valid.
pub(super) const PAIRING_TTL: Duration = Duration::from_secs(5 * 60);
/// Most pairings waiting at once. A new start is refused (429) when full,
/// so a flood of starts cannot evict a tab that is waiting for approval.
const MAX_PENDING_PAIRINGS: usize = 8;
/// Wrong approval codes allowed before every pending pairing is dropped.
const MAX_FAILED_APPROVALS: u32 = 5;
/// Largest body read on the pairing routes.
const PAIRING_BODY_LIMIT: usize = 1024;

struct PendingPairing {
    code: String,
    pairing_id_hash: [u8; 32],
    expires_at: Instant,
    approved: bool,
}

/// In-memory table of pending browser pairings.
#[derive(Default)]
pub(super) struct PairingStore {
    pending: StdMutex<PendingState>,
}

#[derive(Default)]
struct PendingState {
    entries: Vec<PendingPairing>,
    failed_approvals: u32,
    /// When the approval lockout ends, after too many wrong codes.
    locked_until: Option<Instant>,
}

/// Result of starting a browser pairing.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum StartOutcome {
    /// The code to show in the tab and the secret pairing id.
    Started { code: String, pairing_id: String },
    /// The pending-pairing table is full.
    Full,
    /// The pairing table is unavailable.
    Unavailable,
}

/// Result of a tab claiming its pairing.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ClaimOutcome {
    Pending,
    Approved,
    Unknown,
}

/// Result of the owner approving a code.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ApproveOutcome {
    Approved,
    Unknown,
    Locked,
}

fn hash(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

fn random_hex() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn random_code() -> String {
    use rand::Rng;
    format!("{:06}", rand::thread_rng().gen_range(0..1_000_000u32))
}

impl PairingStore {
    fn prune(state: &mut PendingState, now: Instant) {
        state.entries.retain(|p| p.expires_at > now);
    }

    /// Start a pairing. Returns the code shown in the tab and the secret
    /// pairing id the tab uses to claim the session.
    pub(super) fn start(&self) -> StartOutcome {
        self.start_at(Instant::now())
    }

    fn start_at(&self, now: Instant) -> StartOutcome {
        let Ok(mut state) = self.pending.lock() else {
            return StartOutcome::Unavailable;
        };
        Self::prune(&mut state, now);
        if state.entries.len() >= MAX_PENDING_PAIRINGS {
            return StartOutcome::Full;
        }
        let mut code = random_code();
        while state.entries.iter().any(|p| p.code == code) {
            code = random_code();
        }
        let pairing_id = random_hex();
        state.entries.push(PendingPairing {
            code: code.clone(),
            pairing_id_hash: hash(&pairing_id),
            expires_at: now + PAIRING_TTL,
            approved: false,
        });
        StartOutcome::Started { code, pairing_id }
    }

    /// Approve the pending pairing that shows this code.
    pub(super) fn approve(&self, code: &str) -> ApproveOutcome {
        self.approve_at(code, Instant::now())
    }

    fn approve_at(&self, code: &str, now: Instant) -> ApproveOutcome {
        let code = code.trim();
        let Ok(mut state) = self.pending.lock() else {
            return ApproveOutcome::Unknown;
        };
        Self::prune(&mut state, now);
        if let Some(until) = state.locked_until {
            if now < until {
                return ApproveOutcome::Locked;
            }
            // The lockout has passed: approvals work again.
            state.locked_until = None;
            state.failed_approvals = 0;
        }
        let found = state
            .entries
            .iter_mut()
            .find(|p| !p.approved && p.code.len() == code.len() && ct_eq(&p.code, code));
        match found {
            Some(p) => {
                p.approved = true;
                // Give the tab a fresh window to collect the session.
                p.expires_at = p.expires_at.max(now + PAIRING_TTL);
                state.failed_approvals = 0;
                ApproveOutcome::Approved
            }
            None => {
                state.failed_approvals += 1;
                if state.failed_approvals >= MAX_FAILED_APPROVALS {
                    state.entries.clear();
                    state.locked_until = Some(now + PAIRING_TTL);
                    ApproveOutcome::Locked
                } else {
                    ApproveOutcome::Unknown
                }
            }
        }
    }

    /// Check a pairing id. An approved pairing is removed and reported
    /// once.
    pub(super) fn claim(&self, pairing_id: &str) -> ClaimOutcome {
        self.claim_at(pairing_id, Instant::now())
    }

    fn claim_at(&self, pairing_id: &str, now: Instant) -> ClaimOutcome {
        let Ok(mut state) = self.pending.lock() else {
            return ClaimOutcome::Unknown;
        };
        Self::prune(&mut state, now);
        let candidate = hash(pairing_id);
        let Some(index) = state.entries.iter().position(|p| {
            use subtle::ConstantTimeEq;
            bool::from(p.pairing_id_hash.ct_eq(&candidate))
        }) else {
            return ClaimOutcome::Unknown;
        };
        if state.entries[index].approved {
            state.entries.swap_remove(index);
            ClaimOutcome::Approved
        } else {
            ClaimOutcome::Pending
        }
    }
}

/// Whether a request came from this machine. A missing peer address means
/// the router was served without connect info, which the production
/// listener never does; it is allowed only in test builds.
fn from_loopback(peer: Option<ConnectInfo<SocketAddr>>) -> bool {
    match peer {
        Some(ConnectInfo(addr)) => {
            let ip = addr.ip();
            ip.is_loopback()
                || match ip {
                    std::net::IpAddr::V6(v6) => {
                        v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
                    }
                    std::net::IpAddr::V4(_) => false,
                }
        }
        None => cfg!(test),
    }
}

/// A browser Origin header, when present, must be a loopback origin.
fn origin_ok(headers: &HeaderMap) -> bool {
    headers
        .get(header::ORIGIN)
        .is_none_or(super::auth::is_allowed_loopback_origin)
}

/// The Host header, when present, must name this computer: a literal
/// loopback IP, or the localhost name (which the local CLI may use). A DNS
/// rebinding page reaches the daemon with its own host name here, so it
/// is refused even though its connection comes from loopback (#2438).
fn host_ok(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST) else {
        // HTTP/1.1 clients send Host; an absent header is not a browser.
        return true;
    };
    let Ok(host) = host.to_str() else {
        return false;
    };
    let host = host.trim();
    let name = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((name, tail)) if tail.is_empty() || tail.starts_with(':') => name,
            _ => return false,
        }
    } else {
        match host.rsplit_once(':') {
            Some((name, _port)) if !name.contains(':') => name,
            Some(_) => return false,
            None => host,
        }
    };
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn refused(status: StatusCode, error: &str) -> Response {
    (status, Json(serde_json::json!({ "error": error }))).into_response()
}

fn guard(peer: Option<ConnectInfo<SocketAddr>>, headers: &HeaderMap) -> Option<Response> {
    if !from_loopback(peer) {
        return Some(refused(
            StatusCode::FORBIDDEN,
            "browser pairing is only available on this computer",
        ));
    }
    if !origin_ok(headers) || !host_ok(headers) {
        return Some(refused(
            StatusCode::FORBIDDEN,
            "browser pairing is only available to the local web app",
        ));
    }
    None
}

async fn read_json(body: axum::body::Body) -> Option<serde_json::Value> {
    let bytes = axum::body::to_bytes(body, PAIRING_BODY_LIMIT).await.ok()?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Some(serde_json::json!({}));
    }
    serde_json::from_slice(&bytes).ok()
}

/// POST /auth/pair: start a browser pairing. No bearer token needed;
/// loopback only.
pub(super) async fn start_pairing(
    State(state): State<Arc<AppState>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    req: axum::http::Request<axum::body::Body>,
) -> Response {
    if let Some(refusal) = guard(peer, req.headers()) {
        return refusal;
    }
    let (code, pairing_id) = match state.pairings.start() {
        StartOutcome::Started { code, pairing_id } => (code, pairing_id),
        StartOutcome::Full => {
            return refused(
                StatusCode::TOO_MANY_REQUESTS,
                "too many browser tabs are waiting to pair; approve or close one, or try again in a few minutes",
            );
        }
        StartOutcome::Unavailable => {
            return refused(
                StatusCode::SERVICE_UNAVAILABLE,
                "browser pairing is unavailable; try again",
            );
        }
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "code": code,
            "pairing_id": pairing_id,
            "expires_in": PAIRING_TTL.as_secs(),
        })),
    )
        .into_response()
}

/// POST /auth/pair/claim: the tab asks whether its pairing was approved.
/// Always 200; the status field says pending, approved or unknown.
pub(super) async fn claim_pairing(
    State(state): State<Arc<AppState>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    req: axum::http::Request<axum::body::Body>,
) -> Response {
    if let Some(refusal) = guard(peer, req.headers()) {
        return refusal;
    }
    let pairing_id = read_json(req.into_body())
        .await
        .and_then(|v| {
            v.get("pairing_id")
                .and_then(|p| p.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_default();
    match state.pairings.claim(&pairing_id) {
        ClaimOutcome::Approved => {
            let token = state.sessions.issue();
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "approved",
                    "session_token": token,
                    "expires_in": SESSION_TOKEN_TTL_SECS,
                    "idle_timeout_secs": state.sessions.idle_timeout().as_secs(),
                })),
            )
                .into_response()
        }
        ClaimOutcome::Pending => (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "pending" })),
        )
            .into_response(),
        ClaimOutcome::Unknown => (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "unknown" })),
        )
            .into_response(),
    }
}

/// POST /auth/pair/approve: the owner approves a code shown in a tab.
/// Needs the durable API token.
pub(super) async fn approve_pairing(
    State(state): State<Arc<AppState>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    req: axum::http::Request<axum::body::Body>,
) -> Response {
    if !from_loopback(peer) {
        return refused(
            StatusCode::FORBIDDEN,
            "browser pairing can only be approved on this computer",
        );
    }
    if !host_ok(req.headers()) || !origin_ok(req.headers()) {
        return refused(
            StatusCode::FORBIDDEN,
            "browser pairing can only be approved from this computer",
        );
    }
    let durable = extract_bearer(req.headers()).is_some_and(|t| ct_eq(&t, &state.api_token));
    if !durable {
        return refused(
            StatusCode::FORBIDDEN,
            "durable API token required to approve a browser pairing",
        );
    }
    let Some(code) = read_json(req.into_body())
        .await
        .and_then(|v| v.get("code").and_then(|c| c.as_str()).map(str::to_owned))
    else {
        return refused(
            StatusCode::BAD_REQUEST,
            "body must be JSON like {\"code\": \"123456\"}",
        );
    };
    let code = code.trim().to_string();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return refused(StatusCode::BAD_REQUEST, "code must be six digits");
    }
    match state.pairings.approve(&code) {
        ApproveOutcome::Approved => (
            StatusCode::OK,
            Json(serde_json::json!({ "approved": true })),
        )
            .into_response(),
        ApproveOutcome::Unknown => refused(
            StatusCode::NOT_FOUND,
            "no browser tab is waiting with that code; check the code, or start again in the tab",
        ),
        ApproveOutcome::Locked => refused(
            StatusCode::TOO_MANY_REQUESTS,
            "too many wrong codes; every pending pairing was cancelled, start again in the tab",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::state::AppState;

    #[test]
    fn pairing_needs_approval_and_is_claimed_once() {
        let store = PairingStore::default();
        let (code, id) = match store.start() {
            StartOutcome::Started { code, pairing_id } => (code, pairing_id),
            other => panic!("pairing did not start: {other:?}"),
        };
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(store.claim(&id), ClaimOutcome::Pending);
        assert_eq!(store.approve(&code), ApproveOutcome::Approved);
        assert_eq!(store.claim(&id), ClaimOutcome::Approved);
        assert_eq!(store.claim(&id), ClaimOutcome::Unknown);
    }

    #[test]
    fn wrong_code_does_not_approve_and_other_pairing_id_gets_nothing() {
        let store = PairingStore::default();
        let (code, id) = match store.start() {
            StartOutcome::Started { code, pairing_id } => (code, pairing_id),
            other => panic!("pairing did not start: {other:?}"),
        };
        let wrong = if code == "000000" { "000001" } else { "000000" };
        assert_eq!(store.approve(wrong), ApproveOutcome::Unknown);
        assert_eq!(store.claim(&id), ClaimOutcome::Pending);
        assert_eq!(store.claim("not-the-pairing-id"), ClaimOutcome::Unknown);
    }

    #[test]
    fn expired_pairing_cannot_be_approved_or_claimed() {
        let store = PairingStore::default();
        let start = Instant::now();
        let (code, id) = match store.start_at(start) {
            StartOutcome::Started { code, pairing_id } => (code, pairing_id),
            other => panic!("pairing did not start: {other:?}"),
        };
        let later = start + PAIRING_TTL + Duration::from_secs(1);
        assert_eq!(store.approve_at(&code, later), ApproveOutcome::Unknown);
        assert_eq!(store.claim_at(&id, later), ClaimOutcome::Unknown);
    }

    #[test]
    fn repeated_wrong_codes_cancel_pending_pairings() {
        let store = PairingStore::default();
        let (code, id) = match store.start() {
            StartOutcome::Started { code, pairing_id } => (code, pairing_id),
            other => panic!("pairing did not start: {other:?}"),
        };
        let wrong = if code == "000000" { "000001" } else { "000000" };
        for _ in 0..(MAX_FAILED_APPROVALS - 1) {
            assert_eq!(store.approve(wrong), ApproveOutcome::Unknown);
        }
        assert_eq!(store.approve(wrong), ApproveOutcome::Locked);
        assert_eq!(store.approve(&code), ApproveOutcome::Locked);
        assert_eq!(store.claim(&id), ClaimOutcome::Unknown);
    }

    #[test]
    fn lockout_ends_after_the_pairing_ttl() {
        let store = PairingStore::default();
        let start = Instant::now();
        let (code, _id) = match store.start_at(start) {
            StartOutcome::Started { code, pairing_id } => (code, pairing_id),
            other => panic!("pairing did not start: {other:?}"),
        };
        let wrong = if code == "000000" { "000001" } else { "000000" };
        for _ in 0..MAX_FAILED_APPROVALS {
            let _ = store.approve_at(wrong, start);
        }
        let (code2, id2) = match store.start_at(start + Duration::from_secs(1)) {
            StartOutcome::Started { code, pairing_id } => (code, pairing_id),
            other => panic!("pairing did not start: {other:?}"),
        };
        assert_eq!(
            store.approve_at(&code2, start + Duration::from_secs(2)),
            ApproveOutcome::Locked
        );
        let after = start + PAIRING_TTL + Duration::from_secs(1);
        let (code3, id3) = match store.start_at(after) {
            StartOutcome::Started { code, pairing_id } => (code, pairing_id),
            other => panic!("pairing did not start: {other:?}"),
        };
        assert_eq!(store.approve_at(&code3, after), ApproveOutcome::Approved);
        assert_eq!(store.claim_at(&id3, after), ClaimOutcome::Approved);
        let _ = id2;
    }

    #[test]
    fn approval_near_expiry_stays_claimable() {
        let store = PairingStore::default();
        let start = Instant::now();
        let (code, id) = match store.start_at(start) {
            StartOutcome::Started { code, pairing_id } => (code, pairing_id),
            other => panic!("pairing did not start: {other:?}"),
        };
        let late = start + PAIRING_TTL - Duration::from_secs(1);
        assert_eq!(store.approve_at(&code, late), ApproveOutcome::Approved);
        let after_original_expiry = start + PAIRING_TTL + Duration::from_secs(30);
        assert_eq!(
            store.claim_at(&id, after_original_expiry),
            ClaimOutcome::Approved
        );
    }

    #[test]
    fn loopback_check() {
        let lo: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let lo6: SocketAddr = "[::1]:5000".parse().unwrap();
        let remote: SocketAddr = "192.0.2.10:5000".parse().unwrap();
        assert!(from_loopback(Some(ConnectInfo(lo))));
        assert!(from_loopback(Some(ConnectInfo(lo6))));
        assert!(!from_loopback(Some(ConnectInfo(remote))));
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:5000".parse().unwrap();
        let mapped_remote: SocketAddr = "[::ffff:192.0.2.10]:5000".parse().unwrap();
        assert!(from_loopback(Some(ConnectInfo(mapped))));
        assert!(!from_loopback(Some(ConnectInfo(mapped_remote))));
    }

    // Route-level checks through the real router.
    async fn route_fixture() -> (tempfile::TempDir, axum::Router, Arc<AppState>) {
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
                .build()
                .await
                .expect("test agent"),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            data_dir, agent,
        )
        .await
        .expect("test state");
        let router = crate::server::build_api_router(&state);
        (dir, router, state)
    }

    async fn call(
        router: &axum::Router,
        path: &str,
        bearer: Option<&str>,
        body: serde_json::Value,
        peer: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        use tower::ServiceExt as _;
        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json");
        if let Some(b) = bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        let mut req = req
            .body(axum::body::Body::from(body.to_string()))
            .expect("request");
        if let Some(peer) = peer {
            let addr: SocketAddr = peer.parse().expect("peer addr");
            req.extensions_mut().insert(ConnectInfo(addr));
        }
        let resp = router.clone().oneshot(req).await.expect("response");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("body");
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    /// #2438: a tab starts a pairing, the owner approves the code with the
    /// durable token, and the tab claims a session token that works.
    #[tokio::test]
    async fn gui_pairing_start_claim_approve() {
        let (_dir, router, state) = route_fixture().await;
        let (status, start) = call(&router, "/auth/pair", None, serde_json::json!({}), None).await;
        assert_eq!(status, StatusCode::OK, "{start}");
        let code = start["code"].as_str().expect("code").to_string();
        let pairing_id = start["pairing_id"]
            .as_str()
            .expect("pairing_id")
            .to_string();
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));

        let (status, claim) = call(
            &router,
            "/auth/pair/claim",
            None,
            serde_json::json!({ "pairing_id": pairing_id }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(claim["status"], "pending");

        // A session bearer cannot approve.
        let session = state.sessions.issue();
        let (status, _) = call(
            &router,
            "/auth/pair/approve",
            Some(&session),
            serde_json::json!({ "code": code }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(
            &router,
            "/auth/pair/approve",
            None,
            serde_json::json!({ "code": code }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // A wrong code is refused and leaves the pairing pending.
        let wrong = if code == "000000" { "000001" } else { "000000" };
        let (status, _) = call(
            &router,
            "/auth/pair/approve",
            Some(&state.api_token),
            serde_json::json!({ "code": wrong }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, approved) = call(
            &router,
            "/auth/pair/approve",
            Some(&state.api_token),
            serde_json::json!({ "code": code }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{approved}");
        assert_eq!(approved["approved"], true);

        // Another tab's pairing id gets nothing.
        let (_, other) = call(
            &router,
            "/auth/pair/claim",
            None,
            serde_json::json!({ "pairing_id": "someone-else" }),
            None,
        )
        .await;
        assert_eq!(other["status"], "unknown");

        let (status, claim) = call(
            &router,
            "/auth/pair/claim",
            None,
            serde_json::json!({ "pairing_id": pairing_id }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(claim["status"], "approved");
        let token = claim["session_token"].as_str().expect("session token");
        assert_ne!(
            token, state.api_token,
            "the durable token is never handed out"
        );
        assert!(
            state.sessions.is_valid(token),
            "claimed token is a live session"
        );
        let (status, _) = call(
            &router,
            "/auth/session/refresh",
            Some(token),
            serde_json::json!({}),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "claimed session works on the API");

        let (_, again) = call(
            &router,
            "/auth/pair/claim",
            None,
            serde_json::json!({ "pairing_id": pairing_id }),
            None,
        )
        .await;
        assert_eq!(again["status"], "unknown", "claimed once only");
    }

    #[tokio::test]
    async fn pairing_routes_refuse_clients_off_this_machine() {
        let (_dir, router, state) = route_fixture().await;
        let (status, _) = call(
            &router,
            "/auth/pair",
            None,
            serde_json::json!({}),
            Some("192.0.2.10:40000"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, start) = call(
            &router,
            "/auth/pair",
            None,
            serde_json::json!({}),
            Some("127.0.0.1:40000"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(
            &router,
            "/auth/pair/claim",
            None,
            serde_json::json!({ "pairing_id": start["pairing_id"] }),
            Some("198.51.100.7:40000"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(
            &router,
            "/auth/pair/approve",
            Some(&state.api_token),
            serde_json::json!({ "code": "12ab" }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    fn started(outcome: StartOutcome) -> (String, String) {
        match outcome {
            StartOutcome::Started { code, pairing_id } => (code, pairing_id),
            other => panic!("pairing did not start: {other:?}"),
        }
    }

    /// #2438: a full pairing table refuses a new start instead of evicting
    /// the oldest tab that is still waiting for approval.
    #[test]
    fn full_pairing_table_refuses_new_start_and_keeps_oldest() {
        let store = PairingStore::default();
        let start = Instant::now();
        let (_code, first_id) = started(store.start_at(start));
        for _ in 1..MAX_PENDING_PAIRINGS {
            started(store.start_at(start));
        }
        assert_eq!(store.start_at(start), StartOutcome::Full);
        assert_eq!(store.claim_at(&first_id, start), ClaimOutcome::Pending);
        // Once the oldest pairing expires, a new start works again.
        let later = start + PAIRING_TTL + Duration::from_secs(1);
        started(store.start_at(later));
    }

    /// #2438: the ninth waiting tab gets 429 and the first tab keeps its pairing.
    #[tokio::test]
    async fn pairing_start_returns_429_when_table_is_full() {
        let (_dir, router, state) = route_fixture().await;
        let mut first_id = String::new();
        for i in 0..MAX_PENDING_PAIRINGS {
            let (status, body) =
                call(&router, "/auth/pair", None, serde_json::json!({}), None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            if i == 0 {
                first_id = body["pairing_id"].as_str().expect("pairing_id").to_string();
            }
        }
        let (status, body) = call(&router, "/auth/pair", None, serde_json::json!({}), None).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        let (status, claim) = call(
            &router,
            "/auth/pair/claim",
            None,
            serde_json::json!({ "pairing_id": first_id }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(claim["status"], "pending", "oldest pairing was kept");
        drop(state);
    }

    async fn status_with_headers(
        router: &axum::Router,
        path: &str,
        bearer: Option<&str>,
        headers: &[(&str, &str)],
    ) -> StatusCode {
        use tower::ServiceExt as _;
        let mut req = axum::http::Request::builder().method("POST").uri(path);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if let Some(b) = bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        let req = req.body(axum::body::Body::from("{}")).expect("request");
        router
            .clone()
            .oneshot(req)
            .await
            .expect("response")
            .status()
    }

    /// #2438: a DNS rebinding page reaches the daemon from loopback but
    /// carries its own host name; the pairing routes refuse it.
    #[tokio::test]
    async fn pairing_routes_refuse_rebinding_host_headers() {
        let (_dir, router, state) = route_fixture().await;
        for host in [
            "evil.example",
            "evil.example:12700",
            "localhost.evil.example",
        ] {
            for path in ["/auth/pair", "/auth/pair/claim"] {
                let status = status_with_headers(&router, path, None, &[("host", host)]).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{path} Host {host}");
            }
            let status = status_with_headers(
                &router,
                "/auth/pair/approve",
                Some(&state.api_token),
                &[("host", host)],
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "approve Host {host}");
        }
        for host in [
            "127.0.0.1:12700",
            "127.0.0.1",
            "[::1]:12700",
            "localhost:12700",
        ] {
            let status = status_with_headers(&router, "/auth/pair", None, &[("host", host)]).await;
            assert_eq!(status, StatusCode::OK, "Host {host}");
        }
        let status = status_with_headers(
            &router,
            "/auth/pair",
            None,
            &[
                ("host", "127.0.0.1:12700"),
                ("origin", "http://127.0.0.1:12700"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn pairing_routes_refuse_foreign_browser_origins() {
        use tower::ServiceExt as _;
        let (_dir, router, _state) = route_fixture().await;
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/auth/pair")
            .header("origin", "https://evil.example")
            .body(axum::body::Body::empty())
            .expect("request");
        let resp = router.clone().oneshot(req).await.expect("response");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
}
