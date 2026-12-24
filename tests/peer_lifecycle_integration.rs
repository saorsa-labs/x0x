//! Round-trip integration tests for the ant-quic 0.27.x peer-lifecycle
//! REST surfaces:
//!
//! - `POST /peers/:peer_id/probe` — `probe_peer` (ant-quic 0.27.2 #173)
//! - `GET /peers/:peer_id/health` — `connection_health` (ant-quic 0.27.1 #170)
//! - `GET /peers/events` (SSE) — `subscribe_all_peer_events` (ant-quic 0.27.1 #171)
//! - `POST /direct/send` with `require_ack_ms` — post-send `probe_peer` liveness confirmation
//!
//! Coverage rationale: `tests/api_coverage.rs` and `tests/parity_cli.rs`
//! verify these endpoints + commands *exist*; `tests/ant_quic_0272_surface.rs`
//! verifies the underlying ant-quic primitives. This file proves the daemon
//! REST handlers actually round-trip with a real second peer attached.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use base64::Engine;
use reqwest::StatusCode;
use serde_json::Value;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::time::Duration;

#[path = "harness/src/daemon.rs"]
mod daemon;

use daemon::DaemonFixture;

const STARTUP_SETTLE: Duration = Duration::from_secs(5);

/// HTTP client timeout for the two tests that issue a bare — and therefore,
/// since ADR 0030 slice 4, durable — `POST /direct/send`.
///
/// This aligns the test's observer with the daemon's own send budget rather
/// than widening a race: `direct_message_send_config` allows 8 s per attempt
/// with one retry and an 8 s backoff, so a legitimate durable send can occupy
/// ~24 s before the daemon itself gives up. A 10 s client abandons work the
/// daemon is still correctly doing and reports it as a test failure. The
/// bundled tic-tac-toe client already uses 30 s for exactly this reason.
///
/// The cold-path latency this exposes is tracked in issue #336; it is
/// deliberately not frozen into a documented contract here.
const DURABLE_SEND_CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(unix)]
struct PeerLifecycleLock(std::fs::File);

#[cfg(unix)]
fn peer_lifecycle_lock() -> PeerLifecycleLock {
    let lock_path = std::env::temp_dir().join("x0x-peer-lifecycle-integration.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .truncate(false)
        .write(true)
        .open(lock_path)
        .expect("open peer lifecycle lock file");

    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return PeerLifecycleLock(file);
        }

        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            panic!("failed to lock peer lifecycle tests: {err}");
        }
    }
}

#[cfg(unix)]
impl Drop for PeerLifecycleLock {
    fn drop(&mut self) {
        let _ = unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(not(unix))]
struct PeerLifecycleLock;

#[cfg(not(unix))]
fn peer_lifecycle_lock() -> PeerLifecycleLock {
    PeerLifecycleLock
}

/// Boot bob, read his QUIC bind addr from `/status`, then boot alice with
/// bob as a bootstrap peer. After cross-importing cards as Trusted, both
/// daemons should have a live QUIC connection to each other.
async fn alice_and_bob_connected() -> (DaemonFixture, DaemonFixture, String, String) {
    let bob = DaemonFixture::start("plc-bob").await;
    let bob_client = bob.authed_client(Duration::from_secs(10));

    // Bob's QUIC bind addr is in /network/status as `local_addr`. (The
    // shorter /status endpoint reports api_address + external_addrs, not
    // the bound QUIC socket.)
    let bob_status: Value = bob_client
        .get(bob.url("/network/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_quic = bob_status["local_addr"]
        .as_str()
        .expect("network/status.local_addr")
        .to_string();
    // ant-quic binds dual-stack; rewrite [::]/0.0.0.0 to 127.0.0.1 so alice
    // can dial it on loopback.
    let bob_quic = rewrite_unspecified_to_loopback(&bob_quic);

    let alice = DaemonFixture::start_with_config(
        "plc-alice",
        &format!("bootstrap_peers = [\"{bob_quic}\"]\n"),
    )
    .await;

    // Cross-import cards as Trusted so the trust gate passes.
    let alice_client = alice.authed_client(Duration::from_secs(10));
    let alice_card: Value = alice_client
        .get(alice.url("/agent/card"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_card: Value = bob_client
        .get(bob.url("/agent/card"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_link = alice_card["link"].as_str().unwrap().to_string();
    let bob_link = bob_card["link"].as_str().unwrap().to_string();

    let r = alice_client
        .post(alice.url("/agent/card/import"))
        .json(&serde_json::json!({"card": bob_link, "trust_level": "Trusted"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "alice imports bob card");
    let r = bob_client
        .post(bob.url("/agent/card/import"))
        .json(&serde_json::json!({"card": alice_link, "trust_level": "Trusted"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "bob imports alice card");

    // Let the QUIC mesh settle.
    tokio::time::sleep(STARTUP_SETTLE).await;

    let alice_agent: Value = alice_client
        .get(alice.url("/agent"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_agent: Value = bob_client
        .get(bob.url("/agent"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_machine = alice_agent["machine_id"].as_str().unwrap().to_string();
    let bob_machine = bob_agent["machine_id"].as_str().unwrap().to_string();

    (alice, bob, alice_machine, bob_machine)
}

fn rewrite_unspecified_to_loopback(addr: &str) -> String {
    // SocketAddr "0.0.0.0:1234" / "[::]:1234" → "127.0.0.1:1234"
    if let Some(rest) = addr.strip_prefix("0.0.0.0:") {
        return format!("127.0.0.1:{rest}");
    }
    if let Some(rest) = addr.strip_prefix("[::]:") {
        return format!("127.0.0.1:{rest}");
    }
    if let Some(rest) = addr.strip_prefix("[::1]:") {
        return format!("127.0.0.1:{rest}");
    }
    addr.to_string()
}

/// Retry an HTTP GET up to `attempts` times with short exponential backoff.
///
/// Under CI load the daemon's loopback socket can transiently refuse or drop a
/// connection even when the daemon is healthy (OS accept-queue pressure,
/// scheduler preemption).  The retry loop lets the socket clear without failing
/// the test on the first transport error.
async fn retry_get(client: &reqwest::Client, url: String, attempts: u8) -> reqwest::Response {
    let mut last_err = String::new();
    for attempt in 0..attempts {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(200 * u64::from(attempt))).await;
        }
        match client.get(&url).send().await {
            Ok(r) => return r,
            Err(e) => last_err = e.to_string(),
        }
    }
    panic!("GET {url} failed after {attempts} attempts: {last_err}");
}

/// Retry an HTTP POST with a JSON body up to `attempts` times with short
/// exponential backoff (see [`retry_get`] for rationale).
async fn retry_post_json(
    client: &reqwest::Client,
    url: String,
    body: serde_json::Value,
    attempts: u8,
) -> reqwest::Response {
    let mut last_err = String::new();
    for attempt in 0..attempts {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(200 * u64::from(attempt))).await;
        }
        match client.post(&url).json(&body).send().await {
            Ok(r) => return r,
            Err(e) => last_err = e.to_string(),
        }
    }
    panic!("POST {url} failed after {attempts} attempts: {last_err}");
}

/// Wait until `/peers` on `fixture` lists `peer_machine`. Returns the elapsed
/// poll count for diagnostics.
async fn wait_for_peer(fixture: &DaemonFixture, peer_machine: &str, deadline: Duration) -> usize {
    let client = fixture.authed_client(Duration::from_secs(5));
    let started = tokio::time::Instant::now();
    let mut polls = 0usize;
    while started.elapsed() < deadline {
        polls += 1;
        if let Ok(resp) = client.get(fixture.url("/peers")).send().await {
            if let Ok(body) = resp.json::<Value>().await {
                if let Some(arr) = body["peers"].as_array() {
                    if arr.iter().any(|p| p["id"].as_str() == Some(peer_machine)) {
                        return polls;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!(
        "peer {peer_machine} not visible in /peers within {:?} ({polls} polls)",
        deadline
    );
}

/// Wait until this daemon has *an* advert in its capability store.
///
/// Since ADR 0030 slice 4 a bare `POST /direct/send` is a durable send, so it
/// depends on the recipient's advert having converged. This shortens that
/// window but does **not** close it: `capability_store_entries` is the only
/// REST-visible signal, and it is a count — it cannot say whether the entry is
/// the signed, machine-bound v2 binding the strict gate actually requires.
///
/// Measured on this fixture: the first durable send to a peer takes ~17.5 s
/// even after this wait returns (subsequent sends ~200-450 ms), because the
/// send itself still performs the ADR 0030 §2 forced targeted refresh and
/// waits for the gossip ACK. A caller whose HTTP timeout is below that will
/// still fail. Closing the gap properly needs either a REST surface exposing
/// per-peer advert state, or a product change to the cold-start path.
async fn wait_for_durable_capability(fixture: &DaemonFixture, deadline: Duration) -> usize {
    let client = fixture.authed_client(Duration::from_secs(5));
    let started = tokio::time::Instant::now();
    let mut polls = 0usize;
    while started.elapsed() < deadline {
        polls += 1;
        if let Ok(resp) = client.get(fixture.url("/diagnostics/dm")).send().await {
            if let Ok(body) = resp.json::<Value>().await {
                if body["capability_store_entries"].as_u64().unwrap_or(0) > 0 {
                    return polls;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!(
        "no peer capability advert converged within {deadline:?} ({polls} polls); \
         a durable /direct/send would 409"
    );
}

/// A measured probe must report a finite number in every field of
/// `rtt_fields`. When ant-quic proves liveness from recent activity it sends
/// no probe, so each field must be present and null (#2659).
fn assert_probe_rtt(body: &Value, rtt_fields: &[&str]) {
    let source = body["source"].as_str();
    for field in rtt_fields {
        let rtt = body.get(field);
        match source {
            Some("probe") => {
                let ceiling = if *field == "rtt_us" {
                    30_000_000
                } else {
                    30_000
                };
                assert!(
                    rtt.and_then(Value::as_u64).is_some_and(|v| v < ceiling),
                    "measured probe lacked a finite {field}: {body}"
                );
            }
            Some("recent_activity") => assert!(
                rtt.is_some_and(Value::is_null),
                "{field} must be null when nothing was measured: {body}"
            ),
            _ => panic!("unexpected probe source: {body}"),
        }
    }
}

// ---------------------------------------------------------------------------
// /peers/:peer_id/probe — active liveness
// ---------------------------------------------------------------------------

#[tokio::test]
async fn peer_probe_reports_rtt_or_recent_activity_against_live_peer() {
    let _guard = peer_lifecycle_lock();
    let (alice, _bob, _alice_machine, bob_machine) = alice_and_bob_connected().await;
    wait_for_peer(&alice, &bob_machine, Duration::from_secs(15)).await;

    let client = alice.authed_client(Duration::from_secs(10));
    let r = client
        .post(alice.url(&format!("/peers/{bob_machine}/probe?timeout_ms=3000")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "probe returned non-200");
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["ok"], true, "probe ok=false: {body}");

    assert_probe_rtt(&body, &["rtt_ms", "rtt_us"]);
    assert_eq!(body["timeout_ms"], 3000);
}

#[tokio::test]
async fn peer_probe_returns_400_on_invalid_peer_id() {
    let _guard = peer_lifecycle_lock();
    let alice = DaemonFixture::start("plc-probe-bad").await;
    let client = alice.authed_client(Duration::from_secs(10));
    // Not 64 hex chars — must be a structured 4xx, not 5xx panic.
    let r = client
        .post(alice.url("/peers/not-a-real-id/probe"))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_client_error(), "got {}", r.status());
}

// ---------------------------------------------------------------------------
// /peers/:peer_id/health — connection health snapshot
// ---------------------------------------------------------------------------

#[ignore = "daemon-backed + wait_for_peer convergence (15s budget) flakes under CI scheduling load; runs in the integration tier"]
#[tokio::test]
async fn peer_health_snapshot_observable_for_live_peer() {
    let _guard = peer_lifecycle_lock();
    let (alice, _bob, _alice_machine, bob_machine) = alice_and_bob_connected().await;
    wait_for_peer(&alice, &bob_machine, Duration::from_secs(15)).await;

    let client = alice.authed_client(Duration::from_secs(10));
    let r = client
        .get(alice.url(&format!("/peers/{bob_machine}/health")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["peer_id"], bob_machine);

    // Structured snapshot is the supported wire shape (v0.19.7+). The
    // `health` Debug string is still emitted for legacy clients but the
    // assertion lives on `snapshot`.
    let snapshot = &body["snapshot"];
    assert_eq!(
        snapshot["connected"], true,
        "snapshot.connected should be true for live peer: {body}"
    );
    assert!(
        snapshot["generation"].as_u64().is_some(),
        "snapshot.generation should be present for live peer: {body}"
    );
    // close_reason is null on a live peer.
    assert!(
        snapshot["close_reason"].is_null(),
        "snapshot.close_reason should be null on a live peer: {body}"
    );

    // Legacy field still present (back-compat).
    assert!(
        body["health"].is_string(),
        "legacy `health` Debug string should still be emitted: {body}"
    );
}

// ---------------------------------------------------------------------------
// /peers/events — SSE lifecycle bus
// ---------------------------------------------------------------------------

#[tokio::test]
async fn peer_events_sse_emits_established_on_new_connection() {
    let _guard = peer_lifecycle_lock();
    // Boot alice first so we can subscribe to her SSE *before* the connection
    // happens. ant-quic's broadcast bus only delivers transitions that occur
    // *after* the receiver subscribes (existing connections are not replayed).
    let alice = DaemonFixture::start("plc-evts-alice").await;
    let alice_token = alice.api_token().to_string();
    let alice_url = alice.url("/peers/events");

    // Open the SSE in a background task; collect raw lines until the event
    // arrives. The window includes the start-up of bob, which can take tens of
    // seconds in a debug build on a busy host.
    const SSE_WINDOW: Duration = Duration::from_secs(90);
    let (sse_ready_tx, sse_ready_rx) = tokio::sync::oneshot::channel();
    let alice_token_clone = alice_token.clone();
    let collector = tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(SSE_WINDOW + Duration::from_secs(5))
            .build()
            .unwrap();
        let mut resp = client
            .get(&alice_url)
            .bearer_auth(&alice_token_clone)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "SSE subscription failed");
        let _ = sse_ready_tx.send(());
        let mut acc = String::new();
        let started = tokio::time::Instant::now();
        while started.elapsed() < SSE_WINDOW {
            match tokio::time::timeout(Duration::from_millis(500), resp.chunk()).await {
                Ok(Ok(Some(bytes))) => acc.push_str(&String::from_utf8_lossy(&bytes)),
                Ok(Ok(None)) => break, // server closed
                Ok(Err(_)) => break,   // transport error
                Err(_) => continue,    // timeout — keep polling
            }
            if acc.contains("Established") {
                break; // early-exit once we've seen the event we care about
            }
        }
        acc
    });

    sse_ready_rx.await.unwrap();

    // Read alice's QUIC bind, then boot bob pointed at her.
    let alice_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let alice_status: Value = alice_client
        .get(alice.url("/network/status"))
        .bearer_auth(&alice_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_quic = rewrite_unspecified_to_loopback(
        alice_status["local_addr"]
            .as_str()
            .expect("network/status.local_addr"),
    );

    let bob = DaemonFixture::start_with_config(
        "plc-evts-bob",
        &format!("bootstrap_peers = [\"{alice_quic}\"]\n"),
    )
    .await;

    // Trust each other so the announce flow doesn't get rejected.
    let bob_client = bob.authed_client(Duration::from_secs(10));
    let alice_card: Value = alice_client
        .get(alice.url("/agent/card"))
        .bearer_auth(&alice_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_card: Value = bob_client
        .get(bob.url("/agent/card"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    alice_client
        .post(alice.url("/agent/card/import"))
        .bearer_auth(&alice_token)
        .json(&serde_json::json!({
            "card": bob_card["link"].as_str().unwrap(),
            "trust_level": "Trusted",
        }))
        .send()
        .await
        .unwrap();
    bob_client
        .post(bob.url("/agent/card/import"))
        .json(&serde_json::json!({
            "card": alice_card["link"].as_str().unwrap(),
            "trust_level": "Trusted",
        }))
        .send()
        .await
        .unwrap();

    let captured = collector.await.unwrap();
    assert!(
        captured.contains("event: peer-lifecycle"),
        "no peer-lifecycle frame in {SSE_WINDOW:?}: {captured:?}"
    );
    assert!(
        captured.contains("Established"),
        "no Established transition observed in {SSE_WINDOW:?}: {captured:?}"
    );
}

// ---------------------------------------------------------------------------
// /direct/send + require_ack_ms — round-trip ACK probe
// ---------------------------------------------------------------------------

#[tokio::test]
async fn direct_send_with_require_ack_round_trips_to_live_peer() {
    let _guard = peer_lifecycle_lock();
    let (alice, bob, _alice_machine, _bob_machine) = alice_and_bob_connected().await;

    let bob_agent_id = {
        let bob_client = bob.authed_client(Duration::from_secs(5));
        let v: Value = bob_client
            .get(bob.url("/agent"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        v["agent_id"].as_str().unwrap().to_string()
    };

    // A bare /direct/send is durable since ADR 0030 slice 4; wait for Bob's v2
    // advert so this test fails only on the probe behaviour it is about.
    wait_for_durable_capability(&alice, Duration::from_secs(30)).await;

    let payload = base64::engine::general_purpose::STANDARD.encode(b"plc-ack-test");
    let alice_client = alice.authed_client(DURABLE_SEND_CLIENT_TIMEOUT);
    // Issue #316: 3000 ms starved under full-suite ambient load — both
    // recorded failures (~18 s total) were the durable send completing and
    // then the post-send probePeer exhausting its caller-supplied budget
    // because the daemon processes had not been scheduled for seconds. The
    // daemon clamps the budget to [100 ms, 30 s] and honours exactly what
    // the caller asks, so this is a fixture choice, not a product deadline:
    // the bundled GUI client already uses 5000. Give the probe the same
    // order of headroom the send observer gets (DURABLE_SEND_CLIENT_TIMEOUT
    // = 30 s). The assertion itself stays strict: the probe must still
    // return ok with a finite RTT, or say that recent activity already
    // proved the peer live, or the test fails.
    let r = alice_client
        .post(alice.url("/direct/send"))
        .json(&serde_json::json!({
            "agent_id": bob_agent_id,
            "payload": payload,
            "require_ack_ms": 10_000,
        }))
        .send()
        .await
        .unwrap();
    let status = r.status();
    let body: Value = r.json().await.unwrap();
    // Carry status *and* body: a durable send's refusals are typed (409
    // recipient_ack_semantics_unavailable when the advert has not converged),
    // and a bare status code cannot distinguish that from a real regression.
    assert_eq!(status, StatusCode::OK, "direct/send {status}: {body}");
    assert_eq!(body["ok"], true, "direct/send body: {body}");
    let ack = &body["require_ack"];
    assert_eq!(ack["ok"], true, "require_ack absent or failed: {body}");
    assert_probe_rtt(ack, &["rtt_ms"]);
}

#[ignore = "daemon-backed direct-send over a live peer; transient connection/convergence under CI load flakes the always-on Test Suite; runs in the integration tier"]
#[tokio::test]
async fn direct_send_without_require_ack_omits_ack_block() {
    let _guard = peer_lifecycle_lock();
    // Negative coverage: opting out leaves require_ack absent so legacy
    // clients aren't broken by the new field appearing unsolicited.
    let (alice, bob, _alice_machine, _bob_machine) = alice_and_bob_connected().await;

    // Fetch bob's agent_id with retry: under CI load the loopback socket can
    // transiently refuse even when the daemon is healthy.
    let bob_agent_id = {
        let bob_client = bob.authed_client(Duration::from_secs(5));
        let r = retry_get(&bob_client, bob.url("/agent"), 5).await;
        let v: Value = r.json().await.unwrap();
        v["agent_id"].as_str().unwrap().to_string()
    };

    // Same durable-send convergence wait as the sibling test above.
    wait_for_durable_capability(&alice, Duration::from_secs(30)).await;

    let payload = base64::engine::general_purpose::STANDARD.encode(b"plc-no-ack-test");
    let alice_client = alice.authed_client(DURABLE_SEND_CLIENT_TIMEOUT);
    // Retry the direct-send POST: same transient-connection rationale as above.
    let r = retry_post_json(
        &alice_client,
        alice.url("/direct/send"),
        serde_json::json!({
            "agent_id": bob_agent_id,
            "payload": payload,
        }),
        5,
    )
    .await;
    let status = r.status();
    let body: Value = r.json().await.unwrap();
    assert_eq!(status, StatusCode::OK, "direct/send {status}: {body}");
    assert_eq!(body["ok"], true, "direct/send body: {body}");
    assert!(
        body.get("require_ack").is_none() || body["require_ack"].is_null(),
        "require_ack should be absent when not requested, got: {body}"
    );
}
