//! Six-digit browser pairing for the web GUI (#2438).
//!
//! A tab with no session starts a pairing (`POST /auth/pair`) and shows
//! the six-digit code, then opens one held `POST /auth/pair/claim` request
//! with the secret `pairing_id`. The owner approves that code on the same
//! computer with the durable API token (`x0x approve <code>`,
//! `POST /auth/pair/approve`). The daemon immediately pushes the outcome
//! by resolving the held claim with a fresh browser session token once
//! (or with `unknown` when the pairing expires or is cancelled). The
//! durable token never reaches the browser.
//!
//! The two tab routes need no bearer token, so they only answer clients
//! on this machine (loopback peer address, loopback Origin, loopback Host).
//! Pending pairings live in memory only and expire after `PAIRING_TTL`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PairingSignal {
    Pending,
    Approved,
    Cancelled,
}

struct PendingPairing {
    code: String,
    pairing_id_hash: [u8; 32],
    expires_at: Instant,
    approved: bool,
    signal_tx: watch::Sender<PairingSignal>,
    active_claim: Option<(u64, CancellationToken)>,
}

/// In-memory table of pending browser pairings.
pub(super) struct PairingStore {
    ttl: Duration,
    pending: StdMutex<PendingState>,
}

impl Default for PairingStore {
    fn default() -> Self {
        Self::with_ttl(PAIRING_TTL)
    }
}

#[derive(Default)]
struct PendingState {
    entries: Vec<PendingPairing>,
    failed_approvals: u32,
    /// When the approval lockout ends, after too many wrong codes.
    locked_until: Option<Instant>,
    next_waiter_id: u64,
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

/// Result of a synchronous pairing check (used by unit tests).
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ClaimOutcome {
    Pending,
    Approved,
    Unknown,
}

/// Result of awaiting a held claim request.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ClaimWaitOutcome {
    Approved,
    Unknown,
    ShuttingDown,
}

enum ClaimWait {
    Approved,
    Unknown,
    Waiting {
        rx: watch::Receiver<PairingSignal>,
        expires_at: Instant,
        cancel: CancellationToken,
        waiter_id: u64,
        pairing_id_hash: [u8; 32],
    },
}

struct ClaimGuard<'a> {
    store: &'a PairingStore,
    pairing_id_hash: [u8; 32],
    waiter_id: u64,
}

impl Drop for ClaimGuard<'_> {
    fn drop(&mut self) {
        let Ok(mut state) = self.store.pending.lock() else {
            return;
        };
        if let Some(entry) = state.entries.iter_mut().find(|p| {
            use subtle::ConstantTimeEq;
            bool::from(p.pairing_id_hash.ct_eq(&self.pairing_id_hash))
        }) {
            if entry
                .active_claim
                .as_ref()
                .is_some_and(|(id, _)| *id == self.waiter_id)
            {
                entry.active_claim = None;
            }
        }
    }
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

async fn wait_signal(rx: &mut watch::Receiver<PairingSignal>) -> Option<PairingSignal> {
    loop {
        let current = *rx.borrow();
        if current != PairingSignal::Pending {
            return Some(current);
        }
        rx.changed().await.ok()?;
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

impl PairingStore {
    pub(super) fn with_ttl(ttl: Duration) -> Self {
        Self {
            ttl,
            pending: StdMutex::new(PendingState::default()),
        }
    }

    pub(super) fn ttl(&self) -> Duration {
        self.ttl
    }

    fn prune(state: &mut PendingState, now: Instant) {
        let mut i = 0;
        while i < state.entries.len() {
            if state.entries[i].expires_at <= now {
                let expired = state.entries.swap_remove(i);
                let _ = expired.signal_tx.send(PairingSignal::Cancelled);
            } else {
                i += 1;
            }
        }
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
        let (signal_tx, _) = watch::channel(PairingSignal::Pending);
        state.entries.push(PendingPairing {
            code: code.clone(),
            pairing_id_hash: hash(&pairing_id),
            expires_at: now + self.ttl,
            approved: false,
            signal_tx,
            active_claim: None,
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
                p.expires_at = p.expires_at.max(now + self.ttl);
                let _ = p.signal_tx.send(PairingSignal::Approved);
                state.failed_approvals = 0;
                ApproveOutcome::Approved
            }
            None => {
                state.failed_approvals += 1;
                if state.failed_approvals >= MAX_FAILED_APPROVALS {
                    for cancelled in state.entries.drain(..) {
                        let _ = cancelled.signal_tx.send(PairingSignal::Cancelled);
                    }
                    state.locked_until = Some(now + self.ttl);
                    ApproveOutcome::Locked
                } else {
                    ApproveOutcome::Unknown
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn claim(&self, pairing_id: &str) -> ClaimOutcome {
        self.claim_at(pairing_id, Instant::now())
    }

    #[cfg(test)]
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

    fn prepare_claim(&self, pairing_id: &str, now: Instant) -> ClaimWait {
        if pairing_id.is_empty() {
            return ClaimWait::Unknown;
        }
        let Ok(mut state) = self.pending.lock() else {
            return ClaimWait::Unknown;
        };
        Self::prune(&mut state, now);
        let candidate = hash(pairing_id);
        let Some(index) = state.entries.iter().position(|p| {
            use subtle::ConstantTimeEq;
            bool::from(p.pairing_id_hash.ct_eq(&candidate))
        }) else {
            return ClaimWait::Unknown;
        };
        if state.entries[index].approved {
            state.entries.swap_remove(index);
            return ClaimWait::Approved;
        }
        state.next_waiter_id = state.next_waiter_id.wrapping_add(1);
        let waiter_id = state.next_waiter_id;
        let cancel = CancellationToken::new();
        let entry = &mut state.entries[index];
        if let Some((_, prev)) = entry.active_claim.replace((waiter_id, cancel.clone())) {
            prev.cancel();
        }
        let rx = entry.signal_tx.subscribe();
        let expires_at = entry.expires_at;
        ClaimWait::Waiting {
            rx,
            expires_at,
            cancel,
            waiter_id,
            pairing_id_hash: candidate,
        }
    }

    fn take_approved(&self, pairing_id_hash: [u8; 32]) -> bool {
        let Ok(mut state) = self.pending.lock() else {
            return false;
        };
        Self::prune(&mut state, Instant::now());
        let Some(index) = state.entries.iter().position(|p| {
            use subtle::ConstantTimeEq;
            bool::from(p.pairing_id_hash.ct_eq(&pairing_id_hash))
        }) else {
            return false;
        };
        if state.entries[index].approved {
            state.entries.swap_remove(index);
            true
        } else {
            false
        }
    }

    /// Wait until `pairing_id` is approved, expires, is cancelled, is superseded
    /// by a newer claim, or daemon shutdown begins.
    pub(super) async fn wait_claim(
        &self,
        pairing_id: &str,
        shutdown: &mut watch::Receiver<bool>,
    ) -> ClaimWaitOutcome {
        if *shutdown.borrow() {
            return ClaimWaitOutcome::ShuttingDown;
        }
        let (mut rx, expires_at, cancel, waiter_id, pairing_id_hash) =
            match self.prepare_claim(pairing_id, Instant::now()) {
                ClaimWait::Approved => return ClaimWaitOutcome::Approved,
                ClaimWait::Unknown => return ClaimWaitOutcome::Unknown,
                ClaimWait::Waiting {
                    rx,
                    expires_at,
                    cancel,
                    waiter_id,
                    pairing_id_hash,
                } => (rx, expires_at, cancel, waiter_id, pairing_id_hash),
            };
        let _guard = ClaimGuard {
            store: self,
            pairing_id_hash,
            waiter_id,
        };
        tokio::select! {
            biased;
            _ = wait_shutdown(shutdown) => ClaimWaitOutcome::ShuttingDown,
            signal = wait_signal(&mut rx) => match signal {
                Some(PairingSignal::Approved) if self.take_approved(pairing_id_hash) => {
                    ClaimWaitOutcome::Approved
                }
                _ => ClaimWaitOutcome::Unknown,
            },
            _ = cancel.cancelled() => ClaimWaitOutcome::Unknown,
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(expires_at)) => {
                if self.take_approved(pairing_id_hash) {
                    ClaimWaitOutcome::Approved
                } else {
                    ClaimWaitOutcome::Unknown
                }
            }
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
            "expires_in": state.pairings.ttl().as_secs(),
        })),
    )
        .into_response()
}

/// POST /auth/pair/claim: held until the pairing is approved, expires, is
/// cancelled, or the daemon shuts down. Returns the session token once on
/// approval, or `{"status":"unknown"}` on expiry/cancellation/unknown id.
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
    let mut shutdown_rx = state.shutdown_notify.subscribe();
    match state
        .pairings
        .wait_claim(&pairing_id, &mut shutdown_rx)
        .await
    {
        ClaimWaitOutcome::Approved => {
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
        ClaimWaitOutcome::Unknown => (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "unknown" })),
        )
            .into_response(),
        ClaimWaitOutcome::ShuttingDown => {
            refused(StatusCode::SERVICE_UNAVAILABLE, "daemon is shutting down")
        }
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

    /// #2438: a tab starts a pairing and holds one claim request open; when the
    /// owner approves the code with the durable token, the held claim resolves
    /// immediately with a working session token, claimed once only.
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

        // Start one held claim request BEFORE approval.
        let claim_router = router.clone();
        let claim_id = pairing_id.clone();
        let mut held_claim = tokio::spawn(async move {
            call(
                &claim_router,
                "/auth/pair/claim",
                None,
                serde_json::json!({ "pairing_id": claim_id }),
                None,
            )
            .await
        });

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

        // A wrong code is refused and leaves the held claim waiting.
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

        // Another tab's unknown pairing id returns unknown immediately without waiting.
        let (_, other) = call(
            &router,
            "/auth/pair/claim",
            None,
            serde_json::json!({ "pairing_id": "someone-else" }),
            None,
        )
        .await;
        assert_eq!(other["status"], "unknown");

        // Held claim must still be waiting before approval.
        assert!(
            tokio::time::timeout(Duration::from_millis(40), &mut held_claim)
                .await
                .is_err(),
            "held claim must stay open until approved"
        );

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

        // The held claim completes immediately with the session token.
        let (status, claim) = tokio::time::timeout(Duration::from_secs(2), held_claim)
            .await
            .expect("held claim resolves promptly on approve")
            .expect("claim task ok");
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

    /// A held claim resolves immediately with `unknown` when repeated wrong
    /// codes cancel every pending pairing.
    #[tokio::test]
    async fn held_claim_completes_on_cancel_from_repeated_wrong_codes() {
        let (_dir, router, state) = route_fixture().await;
        let (status, start) = call(&router, "/auth/pair", None, serde_json::json!({}), None).await;
        assert_eq!(status, StatusCode::OK);
        let code = start["code"].as_str().expect("code").to_string();
        let pairing_id = start["pairing_id"]
            .as_str()
            .expect("pairing_id")
            .to_string();

        let claim_router = router.clone();
        let held_claim = tokio::spawn(async move {
            call(
                &claim_router,
                "/auth/pair/claim",
                None,
                serde_json::json!({ "pairing_id": pairing_id }),
                None,
            )
            .await
        });
        tokio::task::yield_now().await;

        let wrong = if code == "000000" { "000001" } else { "000000" };
        for _ in 0..(MAX_FAILED_APPROVALS - 1) {
            let (st, _) = call(
                &router,
                "/auth/pair/approve",
                Some(&state.api_token),
                serde_json::json!({ "code": wrong }),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND);
        }
        let (st, _) = call(
            &router,
            "/auth/pair/approve",
            Some(&state.api_token),
            serde_json::json!({ "code": wrong }),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

        let (status, claim) = tokio::time::timeout(Duration::from_secs(2), held_claim)
            .await
            .expect("held claim resolves promptly on cancellation")
            .expect("claim task ok");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(claim["status"], "unknown");
    }

    /// A held claim completes with `unknown` when the pairing TTL expires.
    #[tokio::test]
    async fn held_claim_completes_on_expiry() {
        let store = PairingStore::with_ttl(Duration::from_millis(80));
        let (_code, pairing_id) = started(store.start());
        let (_tx, mut shutdown_rx) = watch::channel(false);
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            store.wait_claim(&pairing_id, &mut shutdown_rx),
        )
        .await
        .expect("expiry resolves held claim");
        assert_eq!(outcome, ClaimWaitOutcome::Unknown);
    }

    /// Daemon shutdown releases any held claim cleanly with 503.
    #[tokio::test]
    async fn held_claim_exits_cleanly_on_daemon_shutdown() {
        let (_dir, router, state) = route_fixture().await;
        let (status, start) = call(&router, "/auth/pair", None, serde_json::json!({}), None).await;
        assert_eq!(status, StatusCode::OK);
        let pairing_id = start["pairing_id"]
            .as_str()
            .expect("pairing_id")
            .to_string();

        let claim_router = router.clone();
        let mut held_claim = tokio::spawn(async move {
            call(
                &claim_router,
                "/auth/pair/claim",
                None,
                serde_json::json!({ "pairing_id": pairing_id }),
                None,
            )
            .await
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut held_claim)
                .await
                .is_err(),
            "claim should be held"
        );

        let _ = state.shutdown_notify.send(true);
        let (status, body) = tokio::time::timeout(Duration::from_secs(2), held_claim)
            .await
            .expect("shutdown releases held claim")
            .expect("claim task ok");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    }

    /// Dropping a client's held claim cleans up its waiter without breaking
    /// approval or a subsequent claim.
    #[tokio::test]
    async fn held_claim_client_disconnect_cleans_up_waiter() {
        let (_dir, router, state) = route_fixture().await;
        let (status, start) = call(&router, "/auth/pair", None, serde_json::json!({}), None).await;
        assert_eq!(status, StatusCode::OK);
        let code = start["code"].as_str().expect("code").to_string();
        let pairing_id = start["pairing_id"]
            .as_str()
            .expect("pairing_id")
            .to_string();

        let claim_router = router.clone();
        let claim_id = pairing_id.clone();
        let held_claim = tokio::spawn(async move {
            call(
                &claim_router,
                "/auth/pair/claim",
                None,
                serde_json::json!({ "pairing_id": claim_id }),
                None,
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        held_claim.abort();
        let _ = held_claim.await;

        let (status, _) = call(
            &router,
            "/auth/pair/approve",
            Some(&state.api_token),
            serde_json::json!({ "code": code }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);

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
        assert!(claim["session_token"].as_str().is_some());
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
        let mut first_code = String::new();
        let mut first_id = String::new();
        for i in 0..MAX_PENDING_PAIRINGS {
            let (status, body) =
                call(&router, "/auth/pair", None, serde_json::json!({}), None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            if i == 0 {
                first_code = body["code"].as_str().expect("code").to_string();
                first_id = body["pairing_id"].as_str().expect("pairing_id").to_string();
            }
        }
        let (status, body) = call(&router, "/auth/pair", None, serde_json::json!({}), None).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(
            state.pairings.claim(&first_id),
            ClaimOutcome::Pending,
            "oldest pairing was kept"
        );
        let (status, _) = call(
            &router,
            "/auth/pair/approve",
            Some(&state.api_token),
            serde_json::json!({ "code": first_code }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "oldest pairing can still approve");
        let (status, claim) = call(
            &router,
            "/auth/pair/claim",
            None,
            serde_json::json!({ "pairing_id": first_id }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(claim["status"], "approved", "oldest pairing was kept");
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
