//! Integration tests for the A2A-over-x0x binding (issue #112, increment 1).
//!
//! Two in-process agents exchange A2A unary JSON-RPC calls over the real
//! DM path (loopback QUIC, `RawQuicAcked`-preferred):
//!
//! - round-trip success for `message/send`, `tasks/get`, `tasks/cancel`
//! - unknown method → JSON-RPC `-32601` error
//! - request timeout fires and the in-flight map is cleaned up
//! - concurrent interleaving keeps `corrId` correlation intact

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use x0x::a2a::binding::{
    A2aLocalEvent, BindingConfig, BindingError, BindingSession, JsonRpcError,
    A2A_PUSH_NOTIFICATION_NOT_SUPPORTED, A2A_TASK_NOT_FOUND, JSONRPC_INVALID_PARAMS,
    JSONRPC_METHOD_NOT_FOUND,
};
use x0x::a2a::push::{PushAuthenticationInfo, PushNotificationConfig};
use x0x::network::{NetworkConfig, NetworkEvent};
use x0x::{Agent, DiscoveredAgent};

fn loopback_network_config() -> NetworkConfig {
    NetworkConfig {
        bind_addr: Some("127.0.0.1:0".parse().expect("loopback addr literal")),
        bootstrap_nodes: Vec::new(),
        port_mapping_enabled: false,
        mdns_enabled: false,
        ..NetworkConfig::default()
    }
}

fn normalize_loopback(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    if addr.ip().is_unspecified() {
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            addr.port(),
        )
    } else {
        addr
    }
}

fn discovered_agent(agent: &Agent, addr: std::net::SocketAddr, now_secs: u64) -> DiscoveredAgent {
    DiscoveredAgent {
        self_name: None,
        cert_digest: None,
        agent_id: agent.agent_id(),
        machine_id: agent.machine_id(),
        user_id: None,
        addresses: vec![addr],
        announced_at: now_secs,
        last_seen: now_secs,
        machine_public_key: vec![],
        nat_type: None,
        can_receive_direct: Some(true),
        is_relay: None,
        is_coordinator: None,
        reachable_via: Vec::new(),
        relay_candidates: Vec::new(),
        cert_not_after: None,
        agent_certificate: None,
        agent_public_key: Vec::new(),
    }
}

/// Helper to create a loopback-only test agent with isolated storage.
async fn create_loopback_test_agent(
    temp_dir: &TempDir,
    name: &str,
) -> Result<Agent, Box<dyn std::error::Error>> {
    let machine_key_path = temp_dir.path().join(format!("{name}_machine.key"));
    let agent_key_path = temp_dir.path().join(format!("{name}_agent.key"));
    let contacts_path = temp_dir.path().join(format!("{name}_contacts.json"));

    // Setup errors, including denied UDP binds, must fail the selected test.
    // Returning a success-shaped skip would bypass every round-trip assertion.
    let agent = Agent::builder()
        .with_machine_key(machine_key_path)
        .with_agent_key_path(agent_key_path)
        .with_contact_store_path(contacts_path)
        .with_peer_cache_disabled()
        .with_network_config(loopback_network_config())
        .build()
        .await?;
    Ok(agent)
}

struct BindingPair {
    alice_id: x0x::identity::AgentId,
    bob_id: x0x::identity::AgentId,
    alice: Arc<Agent>,
    bob: Arc<Agent>,
    bob_addr: std::net::SocketAddr,
    alice_session: Arc<BindingSession>,
    bob_session: Arc<BindingSession>,
}

/// Bring up two loopback agents on the real DM path, each with a binding
/// session. Any setup failure, including a denied UDP bind, fails the caller.
async fn setup_pair(
    temp_dir: &TempDir,
    alice_request_timeout: Duration,
) -> Result<BindingPair, Box<dyn std::error::Error>> {
    let alice_config = BindingConfig {
        request_timeout: alice_request_timeout,
        ..BindingConfig::default()
    };
    setup_pair_with_configs(temp_dir, alice_config, BindingConfig::default()).await
}

async fn setup_pair_with_configs(
    temp_dir: &TempDir,
    alice_config: BindingConfig,
    bob_config: BindingConfig,
) -> Result<BindingPair, Box<dyn std::error::Error>> {
    let alice = create_loopback_test_agent(temp_dir, "alice").await?;
    let bob = create_loopback_test_agent(temp_dir, "bob").await?;

    alice.join_network().await?;
    bob.join_network().await?;

    let alice = Arc::new(alice);
    let bob = Arc::new(bob);

    let alice_network = alice.network().expect("alice network").clone();
    let bob_network = bob.network().expect("bob network").clone();
    let alice_addr = normalize_loopback(alice_network.bound_addr().await.expect("alice bound"));
    let bob_addr = normalize_loopback(bob_network.bound_addr().await.expect("bob bound"));
    let alice_peer = ant_quic::PeerId(alice.machine_id().0);
    let bob_peer = ant_quic::PeerId(bob.machine_id().0);

    // Issue #311: this dial is fixture warm-up, not the behaviour under
    // test — every assertion below exercises the binding round-trip over
    // the DM path, which establishes connectivity itself. ant-quic gives a
    // fresh node's direct stage an adaptive budget of 4×initial_rtt + 750 ms
    // (1 s floor, ≈2.1 s here); under full-suite ambient load the loopback
    // PQC handshake can transiently exceed that budget or error at the
    // socket. The ladder then skips hole-punch — an address-only dial
    // cannot coordinate by design — and has no relay configured, so the
    // surfaced `AllStrategiesFailed` string quotes "address-only dial:
    // hole-punch requires the target's PeerId": the #311 signature. Retry
    // the SETUP dial a bounded number of times so scheduler noise cannot
    // fail the binding assertions; a persistent dial failure still fails
    // the test loudly with the last error (no silent skips — a14828f).
    let mut last_dial_error = None;
    let connected = loop {
        match alice_network.connect_addr(bob_addr).await {
            Ok(peer) => break peer,
            Err(error) => {
                eprintln!("a2a setup dial attempt failed, retrying: {error}");
                if last_dial_error.is_some() {
                    return Err(Box::new(error));
                }
                last_dial_error = Some(error);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    };
    assert_eq!(connected.0, bob.machine_id().0);

    // The binding is bidirectional (requests alice→bob, responses bob→alice),
    // so wait for BOTH directions of the QUIC connection to be visible.
    let connected_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < connected_deadline {
        if alice_network.is_connected(&bob_peer).await
            && bob_network.is_connected(&alice_peer).await
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(alice_network.is_connected(&bob_peer).await);
    assert!(bob_network.is_connected(&alice_peer).await);

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time after epoch")
        .as_secs();
    alice
        .insert_discovered_agent_for_testing(discovered_agent(&bob, bob_addr, now_secs))
        .await;
    bob.insert_discovered_agent_for_testing(discovered_agent(&alice, alice_addr, now_secs))
        .await;
    // #2496: A2A binding DMs require trusted contacts so frames deliver rather than queue.
    alice.set_contact_trusted_for_testing(bob.agent_id()).await;
    bob.set_contact_trusted_for_testing(alice.agent_id()).await;
    alice
        .direct_messaging()
        .mark_connected(bob.agent_id(), bob.machine_id())
        .await;
    bob.direct_messaging()
        .mark_connected(alice.agent_id(), alice.machine_id())
        .await;

    let alice_session = Arc::new(BindingSession::start(Arc::clone(&alice), alice_config));
    let bob_session = Arc::new(BindingSession::start(Arc::clone(&bob), bob_config));

    Ok(BindingPair {
        alice_id: alice.agent_id(),
        bob_id: bob.agent_id(),
        alice,
        bob,
        bob_addr,
        alice_session,
        bob_session,
    })
}

/// Register the three A2A unary methods of this increment with canned,
/// A2A-shaped responses that echo identifying bits of the params so tests
/// can verify correlation.
fn register_a2a_handlers(session: &BindingSession) {
    session.register_handler("message/send", |params| async move {
        let text = params
            .as_ref()
            .and_then(|p| p.get("message"))
            .and_then(|m| m.get("parts"))
            .and_then(|parts| parts.get(0))
            .and_then(|part| part.get("text"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        Ok(serde_json::json!({
            "kind": "message",
            "messageId": format!("msg-{text}"),
            "role": "agent",
            "parts": [{"kind": "text", "text": format!("ack:{text}")}],
        }))
    });

    session.register_handler("tasks/get", |params| async move {
        let id = task_id(params.as_ref());
        Ok(serde_json::json!({
            "kind": "task",
            "id": id,
            "status": {"state": "completed", "timestamp": "2026-07-17T00:00:00Z"},
        }))
    });

    session.register_handler("tasks/cancel", |params| async move {
        let id = task_id(params.as_ref());
        Ok(serde_json::json!({
            "kind": "task",
            "id": id,
            "status": {"state": "canceled", "timestamp": "2026-07-17T00:00:00Z"},
        }))
    });
}

fn task_id(params: Option<&Value>) -> String {
    params
        .and_then(|p| p.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("task-unknown")
        .to_string()
}

fn message_send_params(text: &str) -> Value {
    serde_json::json!({
        "message": {
            "kind": "message",
            "messageId": format!("req-{text}"),
            "role": "user",
            "parts": [{"kind": "text", "text": text}],
        }
    })
}

/// Round-trip: alice completes message/send + tasks/get + tasks/cancel
/// against bob over the real DM path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unary_round_trip_over_dm() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(30)).await?;
    register_a2a_handlers(&pair.bob_session);

    let message = pair
        .alice_session
        .call(
            &pair.bob_id,
            "message/send",
            Some(message_send_params("hello-a2a")),
        )
        .await?;
    assert_eq!(message["kind"], Value::String("message".to_string()));
    assert_eq!(message["role"], Value::String("agent".to_string()));
    assert_eq!(
        message["parts"][0]["text"],
        Value::String("ack:hello-a2a".to_string())
    );

    let task = pair
        .alice_session
        .call(
            &pair.bob_id,
            "tasks/get",
            Some(serde_json::json!({"id": "task-42"})),
        )
        .await?;
    assert_eq!(task["id"], Value::String("task-42".to_string()));
    assert_eq!(
        task["status"]["state"],
        Value::String("completed".to_string())
    );

    let cancelled = pair
        .alice_session
        .call(
            &pair.bob_id,
            "tasks/cancel",
            Some(serde_json::json!({"id": "task-42"})),
        )
        .await?;
    assert_eq!(cancelled["id"], Value::String("task-42".to_string()));
    assert_eq!(
        cancelled["status"]["state"],
        Value::String("canceled".to_string())
    );

    // Completed calls drain from the in-flight map.
    assert_eq!(pair.alice_session.in_flight_len(), 0);
    Ok(())
}

/// Unknown method: bob has no handler registered, so alice receives a
/// JSON-RPC `-32601` error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_method_returns_jsonrpc_error() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(30)).await?;
    register_a2a_handlers(&pair.bob_session);

    let err = pair
        .alice_session
        .call(&pair.bob_id, "message/stream", None)
        .await
        .expect_err("unregistered method must fail");
    match err {
        BindingError::Remote { code, message, .. } => {
            assert_eq!(code, JSONRPC_METHOD_NOT_FOUND);
            assert!(message.contains("message/stream"));
        }
        other => panic!("expected BindingError::Remote, got {other:?}"),
    }
    assert_eq!(pair.alice_session.in_flight_len(), 0);
    Ok(())
}

/// Timeout: bob's handler never answers; alice's call times out, the
/// in-flight entry is removed, and the session stays healthy for a
/// follow-up call (no cross-talk with the stalled request).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_timeout_fires_and_session_stays_healthy() -> Result<(), Box<dyn std::error::Error>>
{
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_millis(500)).await?;
    register_a2a_handlers(&pair.bob_session);
    pair.bob_session.register_handler("work/stall", |_params| {
        std::future::pending::<Result<Value, JsonRpcError>>()
    });

    let started = Instant::now();
    let err = pair
        .alice_session
        .call(&pair.bob_id, "work/stall", None)
        .await
        .expect_err("stalled handler must time out");
    assert!(
        matches!(err, BindingError::Timeout(d) if d == Duration::from_millis(500)),
        "expected 500ms timeout, got {err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "timeout should fire at the configured 500ms, not hang"
    );
    // Timed-out request is evicted from the in-flight map.
    assert_eq!(pair.alice_session.in_flight_len(), 0);

    // The stall handler occupies only its own task: a follow-up unary call
    // still round-trips.
    let message = pair
        .alice_session
        .call(
            &pair.bob_id,
            "message/send",
            Some(message_send_params("after-timeout")),
        )
        .await?;
    assert_eq!(
        message["parts"][0]["text"],
        Value::String("ack:after-timeout".to_string())
    );
    Ok(())
}

/// Caller cancellation: the caller drops the `call` future mid-flight
/// (HTTP-client-disconnect shape) and the peer never responds — the
/// in-flight entry MUST be removed, not leaked for the session's life.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_call_future_cleans_in_flight_entry() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(30)).await?;
    pair.bob_session.register_handler("work/stall", |_params| {
        std::future::pending::<Result<Value, JsonRpcError>>()
    });

    let session = Arc::clone(&pair.alice_session);
    let bob_id = pair.bob_id;
    let handle = tokio::spawn(async move { session.call(&bob_id, "work/stall", None).await });

    // Wait until the request is registered in-flight.
    let deadline = Instant::now() + Duration::from_secs(5);
    while pair.alice_session.in_flight_len() == 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(pair.alice_session.in_flight_len(), 1);

    // Caller "disconnects": the call future is dropped while awaiting a
    // response that will never come.
    handle.abort();
    let join_err = handle
        .await
        .expect_err("aborted task must join as cancelled");
    assert!(join_err.is_cancelled());

    assert_eq!(
        pair.alice_session.in_flight_len(),
        0,
        "dropped call future must not leak its in-flight waiter"
    );
    Ok(())
}

/// Concurrent interleaving: many in-flight unary calls across all three A2A
/// methods (plus a delayed echo method) must each receive their own
/// correlated response — corrIds never cross.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_calls_do_not_cross_correlation() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(30)).await?;
    register_a2a_handlers(&pair.bob_session);
    pair.bob_session
        .register_handler("work/echo", |params| async move {
            let i = params
                .as_ref()
                .and_then(|p| p.get("i"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            // Deterministic scatter so responses arrive out of order.
            tokio::time::sleep(Duration::from_millis(((i * 37) % 5) * 10)).await;
            Ok(serde_json::json!({"i": i, "echoed": true}))
        });

    let mut set = tokio::task::JoinSet::new();
    for lane in 0..4u64 {
        let session = Arc::clone(&pair.alice_session);
        let bob_id = pair.bob_id;
        set.spawn(async move {
            session
                .call(
                    &bob_id,
                    "message/send",
                    Some(message_send_params(&format!("lane-{lane}"))),
                )
                .await
                .map(|v| ("message/send".to_string(), lane, v))
        });
        let session = Arc::clone(&pair.alice_session);
        let bob_id = pair.bob_id;
        set.spawn(async move {
            session
                .call(
                    &bob_id,
                    "tasks/get",
                    Some(serde_json::json!({"id": format!("get-{lane}")})),
                )
                .await
                .map(|v| ("tasks/get".to_string(), lane, v))
        });
        let session = Arc::clone(&pair.alice_session);
        let bob_id = pair.bob_id;
        set.spawn(async move {
            session
                .call(
                    &bob_id,
                    "tasks/cancel",
                    Some(serde_json::json!({"id": format!("cancel-{lane}")})),
                )
                .await
                .map(|v| ("tasks/cancel".to_string(), lane, v))
        });
        let session = Arc::clone(&pair.alice_session);
        let bob_id = pair.bob_id;
        set.spawn(async move {
            session
                .call(&bob_id, "work/echo", Some(serde_json::json!({"i": lane})))
                .await
                .map(|v| ("work/echo".to_string(), lane, v))
        });
    }

    let mut completed = 0usize;
    while let Some(joined) = set.join_next().await {
        let (method, lane, value) = joined.expect("call task panicked")?;
        match method.as_str() {
            "message/send" => assert_eq!(
                value["parts"][0]["text"],
                Value::String(format!("ack:lane-{lane}"))
            ),
            "tasks/get" => {
                assert_eq!(value["id"], Value::String(format!("get-{lane}")));
                assert_eq!(
                    value["status"]["state"],
                    Value::String("completed".to_string())
                );
            }
            "tasks/cancel" => {
                assert_eq!(value["id"], Value::String(format!("cancel-{lane}")));
                assert_eq!(
                    value["status"]["state"],
                    Value::String("canceled".to_string())
                );
            }
            "work/echo" => assert_eq!(value["i"], Value::from(lane)),
            other => panic!("unexpected method {other}"),
        }
        completed += 1;
    }
    assert_eq!(completed, 16);
    assert_eq!(pair.alice_session.in_flight_len(), 0);
    Ok(())
}

async fn connect_third_agent_to_bob(
    temp_dir: &TempDir,
    bob: &Arc<Agent>,
    bob_addr: std::net::SocketAddr,
) -> Result<(x0x::identity::AgentId, Arc<BindingSession>), Box<dyn std::error::Error>> {
    let charlie = create_loopback_test_agent(temp_dir, "charlie").await?;
    charlie.join_network().await?;
    let charlie = Arc::new(charlie);
    let charlie_net = charlie.network().expect("charlie network").clone();
    let bob_net = bob.network().expect("bob network").clone();
    let charlie_addr = normalize_loopback(charlie_net.bound_addr().await.expect("charlie bound"));
    let charlie_peer = ant_quic::PeerId(charlie.machine_id().0);
    let bob_peer = ant_quic::PeerId(bob.machine_id().0);

    let mut last_err = None;
    let connected = loop {
        match charlie_net.connect_addr(bob_addr).await {
            Ok(peer) => break peer,
            Err(err) => {
                if last_err.is_some() {
                    return Err(Box::new(err));
                }
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    };
    assert_eq!(connected.0, bob.machine_id().0);

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if charlie_net.is_connected(&bob_peer).await && bob_net.is_connected(&charlie_peer).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(charlie_net.is_connected(&bob_peer).await);
    assert!(bob_net.is_connected(&charlie_peer).await);

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("epoch")
        .as_secs();
    charlie
        .insert_discovered_agent_for_testing(discovered_agent(bob, bob_addr, now_secs))
        .await;
    bob.insert_discovered_agent_for_testing(discovered_agent(&charlie, charlie_addr, now_secs))
        .await;
    charlie
        .set_contact_trusted_for_testing(bob.agent_id())
        .await;
    bob.set_contact_trusted_for_testing(charlie.agent_id())
        .await;
    charlie
        .direct_messaging()
        .mark_connected(bob.agent_id(), bob.machine_id())
        .await;
    bob.direct_messaging()
        .mark_connected(charlie.agent_id(), charlie.machine_id())
        .await;

    let session = Arc::new(BindingSession::start(
        Arc::clone(&charlie),
        BindingConfig::default(),
    ));
    Ok((charlie.agent_id(), session))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_delivers_ordered_updates_to_terminal_then_closes(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(15)).await?;

    pair.bob_session
        .register_stream_handler("message/stream", |ctx, sink| async move {
            let _ = sink
                .emit(serde_json::json!({
                    "kind": "status-update",
                    "taskId": ctx.task_id,
                    "status": {"state": "working"},
                }))
                .await;
            let _ = sink
                .emit(serde_json::json!({
                    "kind": "artifact-update",
                    "taskId": ctx.task_id,
                    "artifact": {"name": "out", "parts": [{"kind": "text", "text": "chunk-1"}]},
                }))
                .await;
            let _ = sink
                .emit(serde_json::json!({
                    "kind": "status-update",
                    "taskId": ctx.task_id,
                    "final": true,
                    "status": {"state": "completed"},
                }))
                .await;
        });

    let mut stream = pair
        .alice_session
        .stream_call(
            &pair.bob_id,
            "message/stream",
            Some(serde_json::json!({"id": "task-stream-1"})),
        )
        .await?;

    let mut events = Vec::new();
    while let Some(item) = stream.next().await {
        events.push(item?);
    }

    assert_eq!(events.len(), 3);
    assert_eq!(events[0].seq, 0);
    assert_eq!(events[0].data["status"]["state"], "working");
    assert_eq!(events[1].seq, 1);
    assert_eq!(events[1].data["kind"], "artifact-update");
    assert_eq!(events[2].seq, 2);
    assert_eq!(events[2].data["status"]["state"], "completed");
    assert!(stream.next().await.is_none());
    assert_eq!(pair.alice_session.in_flight_streams_len(), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resubscribe_resumes_from_last_seq_to_terminal() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(15)).await?;

    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
    let gate_rx = Arc::new(tokio::sync::Mutex::new(Some(gate_rx)));
    pair.bob_session.register_stream_handler("message/stream", {
        let gate_rx = Arc::clone(&gate_rx);
        move |ctx, sink| {
            let gate_rx = Arc::clone(&gate_rx);
            async move {
                let _ = sink
                    .emit(serde_json::json!({
                        "kind": "status-update",
                        "taskId": ctx.task_id,
                        "status": {"state": "working"},
                        "step": 0,
                    }))
                    .await;
                if let Some(rx) = gate_rx.lock().await.take() {
                    let _ = rx.await;
                }
                let _ = sink
                    .emit(serde_json::json!({
                        "kind": "status-update",
                        "taskId": ctx.task_id,
                        "status": {"state": "working"},
                        "step": 1,
                    }))
                    .await;
                let _ = sink
                    .emit(serde_json::json!({
                        "kind": "status-update",
                        "taskId": ctx.task_id,
                        "final": true,
                        "status": {"state": "completed"},
                        "step": 2,
                    }))
                    .await;
            }
        }
    });

    let mut initial = pair
        .alice_session
        .stream_call(
            &pair.bob_id,
            "message/stream",
            Some(serde_json::json!({"id": "client-supplied-ignored"})),
        )
        .await?;
    let first = initial.next().await.expect("first event")?;
    assert_eq!(first.seq, 0);
    assert_eq!(first.data["step"], 0);
    let server_task_id = initial
        .task_id()
        .expect("server must assign task id")
        .to_string();
    assert_ne!(
        server_task_id, "client-supplied-ignored",
        "server must ignore client-chosen task ids"
    );
    drop(initial);

    let _ = gate_tx.send(());

    let mut resumed = pair
        .alice_session
        .resubscribe(&pair.bob_id, &server_task_id, Some(0))
        .await?;
    let mut rest = Vec::new();
    while let Some(item) = resumed.next().await {
        rest.push(item?);
    }
    assert_eq!(rest.len(), 2);
    assert_eq!(rest[0].seq, 1);
    assert_eq!(rest[0].data["step"], 1);
    assert_eq!(rest[1].seq, 2);
    assert_eq!(rest[1].data["step"], 2);
    assert_eq!(rest[1].data["status"]["state"], "completed");
    assert_eq!(pair.alice_session.in_flight_streams_len(), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthorized_subscriber_rejected_on_resubscribe_and_push_config(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(15)).await?;
    let (_charlie_id, charlie_session) =
        connect_third_agent_to_bob(&temp_dir, &pair.bob, pair.bob_addr).await?;

    let sink = pair
        .bob_session
        .create_task_stream("task-owner-only", pair.alice_id)?;
    let _ = sink
        .emit(serde_json::json!({
            "kind": "status-update",
            "status": {"state": "working"},
        }))
        .await?;

    let resub_err = charlie_session
        .resubscribe(&pair.bob_id, "task-owner-only", None)
        .await
        .err()
        .expect("charlie must be denied resubscribe");
    assert!(
        matches!(resub_err, BindingError::Remote { code, .. } if code == A2A_TASK_NOT_FOUND),
        "expected A2A_TASK_NOT_FOUND on resubscribe, got {resub_err:?}"
    );

    let push_cfg = PushNotificationConfig {
        url: format!("x0x://agent/{}", hex::encode(pair.alice_id.0)),
        token: None,
        authentication: None,
    };
    let set_err = charlie_session
        .set_push_notification_config(&pair.bob_id, "task-owner-only", &push_cfg)
        .await
        .expect_err("charlie must be denied push config set");
    assert!(
        matches!(set_err, BindingError::Remote { code, .. } if code == A2A_TASK_NOT_FOUND),
        "expected A2A_TASK_NOT_FOUND on push set, got {set_err:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_notification_delivers_verified_dm_push_to_owner(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    // Webhooks are opt-in since the review turnaround; bob opts in so the SSRF
    // check below is reached instead of the default-policy refusal.
    let mut bob_config = BindingConfig::default();
    bob_config.push_policy.allow_webhook_targets = true;
    let pair = setup_pair_with_configs(&temp_dir, BindingConfig::default(), bob_config).await?;
    let mut local_events = pair.alice_session.subscribe_events();

    // Under the default policy a remote webhook target is refused as unsupported.
    let default_dir = TempDir::new().unwrap();
    let default_pair = setup_pair(&default_dir, Duration::from_secs(15)).await?;
    let _default_sink = default_pair
        .bob_session
        .create_task_stream("task-push-default", default_pair.alice_id)?;
    let default_err = default_pair
        .alice_session
        .set_push_notification_config(
            &default_pair.bob_id,
            "task-push-default",
            &PushNotificationConfig {
                url: "https://example.com/hook".to_string(),
                token: None,
                authentication: None,
            },
        )
        .await
        .expect_err("webhook target must be refused under the default policy");
    assert!(
        matches!(default_err, BindingError::Remote { code, .. } if code == A2A_PUSH_NOTIFICATION_NOT_SUPPORTED),
        "expected A2A_PUSH_NOTIFICATION_NOT_SUPPORTED under default policy, got {default_err:?}"
    );

    let sink = pair
        .bob_session
        .create_task_stream("task-push-1", pair.alice_id)?;

    // SSRF callback must be rejected by the server.
    let ssrf_cfg = PushNotificationConfig {
        url: "http://127.0.0.1:9/hook".to_string(),
        token: None,
        authentication: None,
    };
    let ssrf_err = pair
        .alice_session
        .set_push_notification_config(&pair.bob_id, "task-push-1", &ssrf_cfg)
        .await
        .expect_err("SSRF URL must be rejected");
    assert!(
        matches!(ssrf_err, BindingError::Remote { code, .. } if code == JSONRPC_INVALID_PARAMS),
        "expected JSONRPC_INVALID_PARAMS for SSRF URL, got {ssrf_err:?}"
    );

    let dm_cfg = PushNotificationConfig {
        url: format!("x0x://agent/{}", hex::encode(pair.alice_id.0)),
        token: Some("push-tok-1".to_string()),
        authentication: Some(PushAuthenticationInfo {
            schemes: vec!["Bearer".to_string()],
            credentials: Some("never-echo-me".to_string()),
        }),
    };
    let set_resp = pair
        .alice_session
        .set_push_notification_config(&pair.bob_id, "task-push-1", &dm_cfg)
        .await?;
    assert!(
        set_resp["pushNotificationConfig"]["authentication"]["credentials"].is_null(),
        "credentials must be redacted in set response"
    );
    let get_resp = pair
        .alice_session
        .get_push_notification_config(&pair.bob_id, "task-push-1")
        .await?;
    assert_eq!(get_resp["pushNotificationConfig"]["url"], dm_cfg.url);
    assert!(
        get_resp["pushNotificationConfig"]["authentication"]["credentials"].is_null(),
        "credentials must be redacted in get response"
    );

    sink.emit(serde_json::json!({
        "kind": "status-update",
        "final": true,
        "status": {"state": "completed"},
    }))
    .await?;

    let deadline = Instant::now() + Duration::from_secs(10);
    let push_event = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, local_events.recv()).await {
            Ok(Ok(ev @ A2aLocalEvent::Push { .. })) => break ev,
            Ok(Ok(_other)) => continue,
            other => panic!("expected verified A2aLocalEvent::Push, got {other:?}"),
        }
    };
    assert_eq!(
        pair.alice_session.retained_pushes(),
        std::slice::from_ref(&push_event),
        "a subscriber that attaches now must still find the push"
    );
    match push_event {
        A2aLocalEvent::Push {
            peer,
            task_id,
            seq,
            event,
            token,
            ..
        } => {
            assert_eq!(peer, pair.bob_id);
            assert_eq!(task_id, "task-push-1");
            assert_eq!(seq, 0);
            assert_eq!(event["status"]["state"], "completed");
            assert_eq!(token.as_deref(), Some("push-tok-1"));
        }
        other => panic!("unexpected event {other:?}"),
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_peer_without_streaming_returns_clear_fallback_error(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(10)).await?;
    register_a2a_handlers(&pair.bob_session);

    let err = pair
        .alice_session
        .stream_call(&pair.bob_id, "message/stream", None)
        .await
        .err()
        .expect("old server without message/stream must fail immediately");
    assert!(err.is_streaming_unsupported());
    assert!(err.should_fallback_to_tasks_get());
    assert!(matches!(
        err,
        BindingError::Remote {
            code: JSONRPC_METHOD_NOT_FOUND,
            ..
        }
    ));
    assert_eq!(pair.alice_session.in_flight_streams_len(), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_emits_preserve_strict_sequence_order() -> Result<(), Box<dyn std::error::Error>>
{
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(15)).await?;

    pair.bob_session
        .register_stream_handler("message/stream", |_ctx, sink| async move {
            let mut set = tokio::task::JoinSet::new();
            for worker in 0..4u64 {
                let s = sink.clone();
                set.spawn(async move {
                    for i in 0..25u64 {
                        let _ = s
                            .emit(serde_json::json!({
                                "kind": "status-update",
                                "status": {"state": "working"},
                                "worker": worker,
                                "i": i,
                            }))
                            .await;
                    }
                });
            }
            while set.join_next().await.is_some() {}
            let _ = sink.finish().await;
        });

    let mut stream = pair
        .alice_session
        .stream_call(&pair.bob_id, "message/stream", None)
        .await?;

    let mut seqs = Vec::with_capacity(100);
    while let Some(item) = stream.next().await {
        seqs.push(item?.seq);
    }
    let expected: Vec<u64> = (0..100).collect();
    assert_eq!(seqs, expected);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_lived_streams_do_not_starve_unary_handlers_and_enforce_stream_cap(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let bob_cfg = BindingConfig {
        max_concurrent_handlers: 2,
        max_streams_per_peer: 3,
        ..BindingConfig::default()
    };
    let pair = setup_pair_with_configs(&temp_dir, BindingConfig::default(), bob_cfg).await?;
    register_a2a_handlers(&pair.bob_session);

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let dropped_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dropped_in_handler = Arc::clone(&dropped_count);
    pair.bob_session
        .register_stream_handler("message/stream", move |ctx, sink| {
            let mut rx = stop_rx.clone();
            let dropped = Arc::clone(&dropped_in_handler);
            async move {
                struct DropCounter(Arc<std::sync::atomic::AtomicUsize>);
                impl Drop for DropCounter {
                    fn drop(&mut self) {
                        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                let _guard = DropCounter(dropped);
                let _ = sink
                    .emit(serde_json::json!({
                        "kind": "status-update",
                        "taskId": ctx.task_id,
                        "status": {"state": "working"},
                    }))
                    .await;
                let _ = rx.changed().await;
            }
        });

    let mut open_streams = Vec::new();
    for _ in 0..3 {
        let s = pair
            .alice_session
            .stream_call(&pair.bob_id, "message/stream", None)
            .await?;
        open_streams.push(s);
    }
    assert_eq!(pair.bob_session.active_server_streams_len(), 3);

    // Unary calls must succeed immediately even though active streams exceed max_concurrent_handlers (2).
    let unary = pair
        .alice_session
        .call(
            &pair.bob_id,
            "tasks/get",
            Some(serde_json::json!({"id": "health"})),
        )
        .await?;
    assert_eq!(unary["id"], "health");

    // Fourth stream exceeds max_streams_per_peer (3).
    let cap_err = pair
        .alice_session
        .stream_call(&pair.bob_id, "message/stream", None)
        .await
        .err()
        .expect("4th stream must be rejected by per-peer cap");
    assert!(
        matches!(cap_err, BindingError::Remote { ref message, .. } if message.contains("stream limit"))
    );

    // Dropping the server session must abort tracked stream handler tasks.
    let bob_session = pair.bob_session;
    drop(bob_session);
    drop(open_streams);
    let deadline = Instant::now() + Duration::from_secs(5);
    while dropped_count.load(std::sync::atomic::Ordering::SeqCst) < 3 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(dropped_count.load(std::sync::atomic::Ordering::SeqCst), 3);
    let _ = stop_tx.send(true);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminal_tasks_evict_after_grace_period_and_enforce_task_caps(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let bob_cfg = BindingConfig {
        task_retention_after_terminal: Duration::from_millis(120),
        max_tasks_per_owner: 2,
        ..BindingConfig::default()
    };
    let pair = setup_pair_with_configs(&temp_dir, BindingConfig::default(), bob_cfg).await?;

    let sink1 = pair
        .bob_session
        .create_task_stream("cap-1", pair.alice_id)?;
    let sink2 = pair
        .bob_session
        .create_task_stream("cap-2", pair.alice_id)?;
    assert_eq!(pair.bob_session.tasks_len(), 2);

    let err = pair
        .bob_session
        .create_task_stream("cap-3", pair.alice_id)
        .err()
        .expect("3rd task for owner must fail");
    assert!(matches!(err, BindingError::InvalidResponse(ref m) if m.contains("task limit")));

    sink1
        .emit(serde_json::json!({
            "kind": "status-update",
            "final": true,
            "status": {"state": "completed"},
        }))
        .await?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while pair.bob_session.tasks_len() > 1 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(pair.bob_session.tasks_len(), 1);

    let _sink3 = pair
        .bob_session
        .create_task_stream("cap-3", pair.alice_id)?;
    assert_eq!(pair.bob_session.tasks_len(), 2);
    drop(sink2);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_timeout_and_open_timeout_send_stream_cancel_to_server(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let alice_cfg = BindingConfig {
        request_timeout: Duration::from_millis(300),
        stream_idle_timeout: Some(Duration::from_millis(250)),
        ..BindingConfig::default()
    };
    let pair = setup_pair_with_configs(&temp_dir, alice_cfg, BindingConfig::default()).await?;

    pair.bob_session
        .register_stream_handler("stream/stall_after_first", |_ctx, sink| async move {
            let _ = sink
                .emit(serde_json::json!({
                    "kind": "status-update",
                    "status": {"state": "working"},
                }))
                .await;
            std::future::pending::<()>().await;
        });
    let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
    pair.bob_session
        .register_stream_handler("stream/stall_before_first", move |_ctx, sink| {
            let started_tx = started_tx.clone();
            async move {
                // An unused sink is not captured, and dropping it ends the stream.
                let _open_sink = sink;
                let _ = started_tx.send(());
                std::future::pending::<()>().await;
            }
        });

    let mut stream = pair
        .alice_session
        .stream_call(&pair.bob_id, "stream/stall_after_first", None)
        .await?;
    assert_eq!(stream.next().await.expect("first")?.seq, 0);
    let err = stream
        .next()
        .await
        .expect("idle timeout")
        .expect_err("must timeout");
    assert!(matches!(err, BindingError::Timeout(_)));
    assert!(!err.should_fallback_to_tasks_get());

    let deadline = Instant::now() + Duration::from_secs(5);
    while pair.bob_session.active_server_streams_len() > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        pair.bob_session.active_server_streams_len(),
        0,
        "idle timeout must cancel server feeder"
    );

    let (open_result, active_while_opening) = tokio::join!(
        pair.alice_session
            .stream_call(&pair.bob_id, "stream/stall_before_first", None),
        async {
            started_rx.recv().await.expect("handler started");
            pair.bob_session.active_server_streams_len()
        }
    );
    assert_eq!(active_while_opening, 1);
    let open_err = open_result.err().expect("open timeout must fail");
    assert!(matches!(open_err, BindingError::Timeout(_)));
    assert!(!open_err.should_fallback_to_tasks_get());

    let deadline = Instant::now() + Duration::from_secs(5);
    while pair.bob_session.active_server_streams_len() > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        pair.bob_session.active_server_streams_len(),
        0,
        "open timeout must cancel server feeder"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_sink_before_first_event_ends_stream_cleanly(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(10)).await?;

    pair.bob_session
        .register_stream_handler("stream/drop_sink", |_ctx, sink| async move {
            drop(sink);
            std::future::pending::<()>().await;
        });

    let mut stream = pair
        .alice_session
        .stream_call(&pair.bob_id, "stream/drop_sink", None)
        .await?;
    assert!(stream.next().await.is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registered_app_handler_takes_precedence_over_builtin(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(10)).await?;

    pair.bob_session
        .register_handler("tasks/pushNotificationConfig/set", |_params| async move {
            Ok(serde_json::json!({"handledBy": "app"}))
        });
    pair.bob_session
        .register_handler("tasks/resubscribe", |_params| async move {
            Ok(serde_json::json!({"handledBy": "app-resub"}))
        });

    let push_cfg = PushNotificationConfig {
        url: format!("x0x://agent/{}", hex::encode(pair.alice_id.0)),
        token: None,
        authentication: None,
    };
    let set_resp = pair
        .alice_session
        .set_push_notification_config(&pair.bob_id, "missing-task", &push_cfg)
        .await?;
    assert_eq!(set_resp["handledBy"], "app");

    let resub_resp = pair
        .alice_session
        .call(
            &pair.bob_id,
            "tasks/resubscribe",
            Some(serde_json::json!({})),
        )
        .await?;
    assert_eq!(resub_resp["handledBy"], "app-resub");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resubscribe_after_buffer_eviction_returns_clear_error(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let bob_cfg = BindingConfig {
        stream_event_buffer: 3,
        ..BindingConfig::default()
    };
    let pair = setup_pair_with_configs(&temp_dir, BindingConfig::default(), bob_cfg).await?;

    let sink = pair
        .bob_session
        .create_task_stream("evict-replay", pair.alice_id)?;
    for i in 0..6u64 {
        sink.emit(serde_json::json!({
            "kind": "status-update",
            "status": {"state": "working"},
            "i": i,
        }))
        .await?;
    }

    let err = pair
        .alice_session
        .resubscribe(&pair.bob_id, "evict-replay", Some(0))
        .await
        .err()
        .expect("evicted sequence must return clear remote error");
    match err {
        BindingError::Remote {
            code,
            message,
            data,
        } => {
            assert_eq!(code, JSONRPC_INVALID_PARAMS);
            assert!(message.contains("evicted"), "unexpected message: {message}");
            let data = data.expect("structured eviction data");
            assert_eq!(data["evicted"], true);
            assert_eq!(data["requestedStartSeq"], 1);
            assert_eq!(data["earliestAvailableSeq"], 3);
        }
        other => panic!("expected Remote eviction error, got {other:?}"),
    }
    Ok(())
}

/// A v0.65/v0.66 client sends `message/stream` and `tasks/resubscribe` as
/// unary requests and cannot decode stream frames.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unary_request_for_a_streaming_method_gets_a_prompt_error(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(10)).await?;
    pair.bob_session
        .register_stream_handler("message/stream", |_ctx, sink| async move {
            let _open = sink;
            std::future::pending::<()>().await;
        });
    let _owned = pair
        .bob_session
        .create_task_stream("owned", pair.alice_id)?;

    for method in ["message/stream", "tasks/resubscribe"] {
        let err = pair
            .alice_session
            .call(
                &pair.bob_id,
                method,
                Some(serde_json::json!({"id": "owned"})),
            )
            .await
            .expect_err("unary call must not open a stream");
        assert!(
            matches!(err, BindingError::Remote { code, .. } if code == JSONRPC_METHOD_NOT_FOUND),
            "{method}: {err:?}"
        );
    }
    assert_eq!(pair.bob_session.active_server_streams_len(), 0);
    assert_eq!(pair.bob_session.tasks_len(), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_cancel_signals_the_handler_which_can_release_its_task(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let bob_cfg = BindingConfig {
        task_retention_after_terminal: Duration::from_millis(1),
        ..BindingConfig::default()
    };
    let pair = setup_pair_with_configs(&temp_dir, BindingConfig::default(), bob_cfg).await?;
    pair.bob_session
        .register_stream_handler("message/stream", |ctx, sink| async move {
            let _ = sink.emit(serde_json::json!({})).await;
            ctx.subscriber_gone().await;
        });

    let stream = pair
        .alice_session
        .stream_call(&pair.bob_id, "message/stream", None)
        .await?;
    assert_eq!(pair.bob_session.tasks_len(), 1);
    drop(stream);

    let deadline = Instant::now() + Duration::from_secs(10);
    while pair.bob_session.tasks_len() > 0 {
        assert!(Instant::now() < deadline, "cancelled task was not released");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rapid_emits_deliver_every_push_in_order() -> Result<(), Box<dyn std::error::Error>> {
    const EVENTS: u64 = 30;
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(15)).await?;
    let mut local_events = pair.alice_session.subscribe_events();
    let sink = pair
        .bob_session
        .create_task_stream("push-order", pair.alice_id)?;
    let push_cfg = PushNotificationConfig {
        url: format!("x0x://agent/{}", hex::encode(pair.alice_id.0)),
        token: None,
        authentication: None,
    };
    pair.alice_session
        .set_push_notification_config(&pair.bob_id, "push-order", &push_cfg)
        .await?;

    for i in 0..EVENTS {
        sink.emit(serde_json::json!({"i": i})).await?;
    }

    let mut seqs = Vec::new();
    while seqs.len() < EVENTS as usize {
        let event = tokio::time::timeout(Duration::from_secs(15), local_events.recv()).await??;
        if let A2aLocalEvent::Push { seq, .. } = event {
            seqs.push(seq);
        }
    }
    assert_eq!(seqs, (0..EVENTS).collect::<Vec<_>>());
    Ok(())
}

/// The task completes while its owner is offline. The terminal push must arrive
/// after the owner is back, without the owner asking for anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminal_push_reaches_an_owner_that_was_offline_at_completion(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let mut bob_cfg = BindingConfig {
        task_retention_after_terminal: Duration::from_millis(1),
        ..BindingConfig::default()
    };
    bob_cfg.push_policy.retry_initial_backoff = Duration::from_millis(500);
    bob_cfg.push_policy.retry_max_backoff = Duration::from_secs(3600);
    bob_cfg.send_config.max_retries = 0;
    bob_cfg.send_config.timeout_per_attempt = Duration::from_millis(500);
    let pair = setup_pair_with_configs(&temp_dir, BindingConfig::default(), bob_cfg).await?;
    let sink = pair
        .bob_session
        .create_task_stream("offline-push", pair.alice_id)?;
    let push_cfg = PushNotificationConfig {
        url: format!("x0x://agent/{}", hex::encode(pair.alice_id.0)),
        token: None,
        authentication: None,
    };
    pair.alice_session
        .set_push_notification_config(&pair.bob_id, "offline-push", &push_cfg)
        .await?;

    pair.alice.shutdown().await;
    drop(pair.alice_session);
    drop(pair.alice);
    sink.emit(serde_json::json!({"status": {"state": "completed"}}))
        .await?;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        pair.bob_session.tasks_len(),
        1,
        "undelivered terminal event must be retained"
    );

    let alice = Arc::new(create_loopback_test_agent(&temp_dir, "alice").await?);
    assert_eq!(alice.agent_id(), pair.alice_id);
    alice.join_network().await?;
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    alice
        .insert_discovered_agent_for_testing(discovered_agent(&pair.bob, pair.bob_addr, now_secs))
        .await;
    alice
        .set_contact_trusted_for_testing(pair.bob.agent_id())
        .await;
    let session = BindingSession::start(Arc::clone(&alice), BindingConfig::default());
    let mut local_events = session.subscribe_events();
    alice
        .network()
        .expect("alice network")
        .connect_addr(pair.bob_addr)
        .await?;

    let event = tokio::time::timeout(Duration::from_secs(45), local_events.recv()).await??;
    assert!(
        matches!(
            &event,
            A2aLocalEvent::Push { task_id, event, .. }
                if task_id == "offline-push" && event["status"]["state"] == "completed"
        ),
        "unexpected event {event:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_reconnect_releases_idle_streams_that_a_restarted_client_forgot(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDir::new().unwrap();
    let pair = setup_pair(&temp_dir, Duration::from_secs(15)).await?;
    let (resume_tx, _) = tokio::sync::broadcast::channel::<()>(1);
    let resume = resume_tx.clone();
    pair.bob_session
        .register_stream_handler("message/stream", move |ctx, sink| {
            let mut resume = resume.subscribe();
            async move {
                let _ = sink.emit(serde_json::json!({"step": 0})).await;
                tokio::select! {
                    () = ctx.subscriber_gone() => {}
                    _ = resume.recv() => {
                        let _ = sink.emit(serde_json::json!({"step": 1})).await;
                    }
                }
            }
        });

    let forgotten = pair
        .alice_session
        .stream_call(&pair.bob_id, "message/stream", None)
        .await?;
    drop(pair.alice_session);
    drop(forgotten);

    let restarted = BindingSession::start(Arc::clone(&pair.alice), BindingConfig::default());
    let mut live = restarted
        .stream_call(&pair.bob_id, "message/stream", None)
        .await?;
    assert_eq!(live.next().await.expect("first")?.seq, 0);
    assert_eq!(pair.bob_session.active_server_streams_len(), 2);

    pair.bob
        .network()
        .expect("bob network")
        .emit_event(NetworkEvent::PeerConnected {
            peer_id: pair.alice.machine_id().0,
            address: pair.bob_addr,
        });
    let deadline = Instant::now() + Duration::from_secs(10);
    while pair.bob_session.active_server_streams_len() > 1 {
        assert!(Instant::now() < deadline, "forgotten stream not released");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    resume_tx.send(())?;
    let event = tokio::time::timeout(Duration::from_secs(10), live.next()).await?;
    assert_eq!(event.expect("live stream survives")?.seq, 1);
    Ok(())
}
