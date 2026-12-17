//! Regression test: after a receiving `x0xd` is killed with SIGKILL soon after
//! receiving plain synchronous DMs and restarted on the same data directory,
//! those DMs must not be re-emitted as fresh events on `/direct/events` while
//! `/history` retains exactly one inbound copy of each.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use base64::Engine as _;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::future::Future;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, timeout_at, Duration, Instant};

#[path = "harness/src/daemon.rs"]
mod daemon;

use daemon::DaemonFixture;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

const HTTP_TIMEOUT: Duration = Duration::from_secs(60);
const SSE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const PRE_KILL_DELIVERY_TIMEOUT: Duration = Duration::from_secs(45);
const KILL_TO_RESTART_GAP: Duration = Duration::from_secs(3);
const POST_RESTART_PEER_TIMEOUT: Duration = Duration::from_secs(30);
const POST_RESTART_WATCH: Duration = Duration::from_secs(90);
const MARKER_COUNT: usize = 20;

struct EnvGuard {
    saved: Vec<(&'static str, Option<OsString>)>,
}

impl EnvGuard {
    fn set(vars: &[(&'static str, Option<&str>)]) -> Self {
        let mut saved = Vec::with_capacity(vars.len());
        for &(key, value) in vars {
            saved.push((key, std::env::var_os(key)));
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, prev) in self.saved.drain(..).rev() {
            match prev {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }
}

#[derive(Debug)]
struct ObservedDm {
    sender: String,
    payload: Vec<u8>,
    received_at: Option<u64>,
    observed_at: Instant,
}

#[derive(Debug)]
enum SseItem {
    DirectMessage(ObservedDm),
    Closed(Option<String>),
}

struct DirectEventsStream {
    rx: mpsc::UnboundedReceiver<SseItem>,
    task: JoinHandle<()>,
}

impl Drop for DirectEventsStream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl DirectEventsStream {
    async fn connect(daemon: &DaemonFixture) -> Self {
        let resp = timeout(
            SSE_CONNECT_TIMEOUT,
            sse_client(daemon).get(daemon.url("/direct/events")).send(),
        )
        .await
        .expect("timed out connecting to GET /direct/events")
        .expect("GET /direct/events request failed");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "GET /direct/events returned non-200 status"
        );
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            content_type.contains("text/event-stream"),
            "GET /direct/events must return text/event-stream, got {content_type:?}"
        );

        let (tx, rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut resp = resp;
            let mut buf: Vec<u8> = Vec::new();
            let mut event_name: Option<String> = None;
            let mut data_lines: Vec<String> = Vec::new();

            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        buf.extend_from_slice(&chunk);
                        while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                            let mut line_bytes = buf.drain(..=pos).collect::<Vec<u8>>();
                            line_bytes.pop();
                            if line_bytes.last() == Some(&b'\r') {
                                line_bytes.pop();
                            }
                            let line = String::from_utf8_lossy(&line_bytes);
                            if line.is_empty() {
                                dispatch_sse_event(&tx, &mut event_name, &mut data_lines);
                            } else if line.starts_with(':') {
                                continue;
                            } else if let Some(rest) = line.strip_prefix("event:") {
                                event_name = Some(rest.trim_start_matches(' ').to_string());
                            } else if let Some(rest) = line.strip_prefix("data:") {
                                data_lines.push(rest.trim_start_matches(' ').to_string());
                            }
                        }
                    }
                    Ok(None) => {
                        if !data_lines.is_empty() {
                            dispatch_sse_event(&tx, &mut event_name, &mut data_lines);
                        }
                        let _ = tx.send(SseItem::Closed(None));
                        break;
                    }
                    Err(err) => {
                        let _ = tx.send(SseItem::Closed(Some(err.to_string())));
                        break;
                    }
                }
            }
        });

        Self { rx, task }
    }
}

fn dispatch_sse_event(
    tx: &mpsc::UnboundedSender<SseItem>,
    event_name: &mut Option<String>,
    data_lines: &mut Vec<String>,
) {
    let kind = event_name.take();
    if data_lines.is_empty() {
        return;
    }
    let data = data_lines.join("\n");
    data_lines.clear();

    if kind.as_deref() != Some("direct_message") {
        return;
    }

    let Ok(json) = serde_json::from_str::<Value>(&data) else {
        return;
    };
    let Some(sender) = json["sender"].as_str().map(str::to_string) else {
        return;
    };
    let Some(payload_b64) = json["payload"].as_str() else {
        return;
    };
    let Ok(payload) = B64.decode(payload_b64) else {
        return;
    };
    let received_at = json["received_at"].as_u64();

    let _ = tx.send(SseItem::DirectMessage(ObservedDm {
        sender,
        payload,
        received_at,
        observed_at: Instant::now(),
    }));
}

fn sse_client(daemon: &DaemonFixture) -> reqwest::Client {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&daemon.auth_header()).expect("valid bearer header"),
    );
    // SSE streams are long-lived; only cap TCP/TLS connect, not total stream lifetime.
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .default_headers(headers)
        .build()
        .expect("build SSE client")
}

#[derive(Debug)]
struct FreshDuplicate {
    marker: String,
    initial_received_at: u64,
    duplicate_received_at: Option<u64>,
    secs_after_restart: f64,
    secs_after_reconnect: f64,
}

#[tokio::test]
async fn receiver_sigkill_restart_does_not_reemit_delivered_dms_on_direct_events() {
    let sender = DaemonFixture::start("dm-dup-sender").await;
    let sender_quic = quic_addr(&sender).await;
    let mut receiver = DaemonFixture::start_with_config(
        "dm-dup-receiver",
        &format!("bootstrap_peers = [\"{sender_quic}\"]\n"),
    )
    .await;

    let (sender_id, sender_machine) = agent_identity(&sender).await;
    let (receiver_id, _receiver_machine) = agent_identity(&receiver).await;

    import_card(&sender, &receiver).await;
    import_card(&receiver, &sender).await;

    wait_for_peer(&receiver, &sender_machine, Duration::from_secs(30)).await;

    // Warm-up plain synchronous DM proves the QUIC link, gossip mesh, and
    // durable capability advertisement are live before we test the markers.
    poll_until(
        "warm-up plain DM succeeds",
        Duration::from_secs(60),
        || async {
            let (status, body) = send_plain_dm(&sender, &receiver_id, b"dm-dup-warmup").await;
            if status == StatusCode::OK && body["ok"] == true {
                Ok(())
            } else {
                Err(format!("{status} {body}"))
            }
        },
    )
    .await;

    let run_nonce = rand::random::<u64>();
    let markers: Vec<String> = (1..=MARKER_COUNT)
        .map(|i| format!("dm-dup-marker-{run_nonce}-{i}"))
        .collect();
    let marker_set: HashSet<&str> = markers.iter().map(String::as_str).collect();

    let mut pre_sse = DirectEventsStream::connect(&receiver).await;

    for marker in &markers {
        let (status, body) = send_plain_dm(&sender, &receiver_id, marker.as_bytes()).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "plain synchronous POST /direct/send failed for {marker}: {body}"
        );
        assert_eq!(
            body["ok"], true,
            "plain synchronous POST /direct/send returned ok != true for {marker}: {body}"
        );
    }

    let mut first_seen: HashMap<String, u64> = HashMap::new();
    let mut pre_kill_dups: Vec<String> = Vec::new();
    let pre_deadline = Instant::now() + PRE_KILL_DELIVERY_TIMEOUT;
    while first_seen.len() < MARKER_COUNT {
        match timeout_at(pre_deadline, pre_sse.rx.recv()).await {
            Ok(Some(SseItem::DirectMessage(dm))) => {
                if dm.sender != sender_id {
                    continue;
                }
                let Ok(text) = std::str::from_utf8(&dm.payload) else {
                    continue;
                };
                if !marker_set.contains(text) {
                    continue;
                }
                let marker = text.to_string();
                let received_at = dm
                    .received_at
                    .expect("direct_message SSE event must carry received_at");
                if let Some(&prev_received_at) = first_seen.get(&marker) {
                    if prev_received_at != received_at {
                        pre_kill_dups.push(format!(
                            "{marker} (prev={prev_received_at}, new={received_at})"
                        ));
                    }
                } else {
                    first_seen.insert(marker, received_at);
                }
            }
            Ok(Some(SseItem::Closed(err))) => {
                panic!("pre-kill /direct/events stream closed early: {err:?}");
            }
            Ok(None) => {
                panic!("pre-kill /direct/events channel ended unexpectedly");
            }
            Err(_) => {
                let missing: Vec<&str> = markers
                    .iter()
                    .map(String::as_str)
                    .filter(|m| !first_seen.contains_key(*m))
                    .collect();
                panic!(
                    "timed out after {PRE_KILL_DELIVERY_TIMEOUT:?} waiting for initial SSE \
                     deliveries; missing markers: {missing:?}"
                );
            }
        }
    }
    assert!(
        pre_kill_dups.is_empty(),
        "receiver emitted duplicate DM(s) before SIGKILL: {pre_kill_dups:?}"
    );
    assert_eq!(first_seen.len(), MARKER_COUNT);

    // SIGKILL the receiver immediately after the app sees the last marker,
    // without delaying for a pre-kill /history query.
    let old_pid = receiver.pid();
    receiver.kill();
    drop(pre_sse);

    // Leave a short gap so the sender's QUIC transport notices the disconnect.
    sleep(KILL_TO_RESTART_GAP).await;

    // Restart the receiver on the same data directory and config with
    // `dm.trace=debug` directed to a dedicated log dir so we can verify the
    // Exact re-ACK path ran after restart.
    let post_restart_log_dir = receiver.data_dir().join("post-restart-logs");
    let post_restart_log_dir_str = post_restart_log_dir
        .to_str()
        .expect("post-restart log dir path must be valid UTF-8")
        .to_string();
    {
        let _env = EnvGuard::set(&[
            ("RUST_LOG", Some("warn,dm.trace=debug")),
            ("X0X_LOG_DIR", Some(&post_restart_log_dir_str)),
            ("X0X_TEST_LOG_DIR", None),
        ]);
        receiver.restart().await;
    }
    let new_pid = receiver.pid();
    assert_ne!(
        new_pid, old_pid,
        "restarted receiver must run under a new PID"
    );
    let restarted_at = Instant::now();
    let post_restart_log_path = post_restart_log_dir.join(format!("x0xd-{new_pid}.log"));

    let mut post_sse = DirectEventsStream::connect(&receiver).await;
    wait_for_peer(&receiver, &sender_machine, POST_RESTART_PEER_TIMEOUT).await;
    let reconnected_at = Instant::now();

    let mut fresh_duplicates: Vec<FreshDuplicate> = Vec::new();
    let mut duplicated_markers: HashSet<String> = HashSet::new();
    let watch_deadline = reconnected_at + POST_RESTART_WATCH;

    while Instant::now() < watch_deadline && duplicated_markers.len() < MARKER_COUNT {
        match timeout_at(watch_deadline, post_sse.rx.recv()).await {
            Ok(Some(SseItem::DirectMessage(dm))) => {
                if dm.sender != sender_id {
                    continue;
                }
                let Ok(text) = std::str::from_utf8(&dm.payload) else {
                    continue;
                };
                if !marker_set.contains(text) {
                    continue;
                }
                let initial_received_at = first_seen[text];
                if dm.received_at == Some(initial_received_at) {
                    eprintln!(
                        "ignoring identical SSE reconnect replay for {text} \
                         (received_at={initial_received_at})"
                    );
                    continue;
                }
                let secs_after_restart = dm
                    .observed_at
                    .saturating_duration_since(restarted_at)
                    .as_secs_f64();
                let secs_after_reconnect = dm
                    .observed_at
                    .saturating_duration_since(reconnected_at)
                    .as_secs_f64();
                duplicated_markers.insert(text.to_string());
                fresh_duplicates.push(FreshDuplicate {
                    marker: text.to_string(),
                    initial_received_at,
                    duplicate_received_at: dm.received_at,
                    secs_after_restart,
                    secs_after_reconnect,
                });
            }
            Ok(Some(SseItem::Closed(err))) => {
                panic!(
                    "post-restart /direct/events stream closed before watch window elapsed: {err:?}"
                );
            }
            Ok(None) => {
                panic!("post-restart /direct/events channel ended unexpectedly");
            }
            Err(_) => break,
        }
    }

    drop(post_sse);

    // Assert duplicate re-emission first so unfixed code always fails on the
    // regression assertion rather than being masked by later checks.
    if !fresh_duplicates.is_empty() {
        let details = fresh_duplicates
            .iter()
            .map(|dup| {
                format!(
                    "  - {} at +{:.2}s after restart (+{:.2}s after reconnect) \
                     (initial received_at={}, duplicate received_at={:?})",
                    dup.marker,
                    dup.secs_after_restart,
                    dup.secs_after_reconnect,
                    dup.initial_received_at,
                    dup.duplicate_received_at
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        panic!(
            "receiver re-emitted {} fresh duplicate DM event(s) on /direct/events after \
             SIGKILL+restart (while /history check follows):\n{details}",
            fresh_duplicates.len()
        );
    }

    assert_history_has_one_inbound_copy_each(
        &receiver,
        &sender_id,
        &markers,
        "after SIGKILL+restart",
    )
    .await;

    let post_restart_log = std::fs::read_to_string(&post_restart_log_path).unwrap_or_else(|e| {
        panic!(
            "failed to read post-restart receiver log at {}: {e}",
            post_restart_log_path.display()
        )
    });
    let reack_lines: Vec<&str> = post_restart_log
        .lines()
        .filter(|line| line.contains("inbound_durable_exact_reacked"))
        .collect();
    if let Some(first_reack) = reack_lines.first() {
        eprintln!(
            "post-restart replay proof: observed {} inbound_durable_exact_reacked line(s) in {}; first: {}",
            reack_lines.len(),
            post_restart_log_path.display(),
            first_reack
        );
    }
    assert!(
        !reack_lines.is_empty(),
        "expected at least one inbound_durable_exact_reacked line in post-restart receiver log {} \
         to prove replay was exercised (found 0; log tail:\n{})",
        post_restart_log_path.display(),
        post_restart_log
            .lines()
            .rev()
            .take(25)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

async fn poll_until<T, F, Fut>(what: &str, within: Duration, mut probe: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, String>>,
{
    let deadline = Instant::now() + within;
    loop {
        let last = match probe().await {
            Ok(value) => return value,
            Err(last) => last,
        };
        if Instant::now() >= deadline {
            panic!("timed out after {within:?} waiting until {what}; last: {last}");
        }
        sleep(Duration::from_millis(250)).await;
    }
}

async fn get(daemon: &DaemonFixture, path: &str) -> (StatusCode, Value) {
    let response = daemon
        .authed_client(HTTP_TIMEOUT)
        .get(daemon.url(path))
        .send()
        .await
        .unwrap_or_else(|e| panic!("GET {path}: {e}"));
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn post(daemon: &DaemonFixture, path: &str, body: &Value) -> (StatusCode, Value) {
    let response = daemon
        .authed_client(HTTP_TIMEOUT)
        .post(daemon.url(path))
        .json(body)
        .send()
        .await
        .unwrap_or_else(|e| panic!("POST {path}: {e}"));
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn agent_identity(daemon: &DaemonFixture) -> (String, String) {
    let (status, body) = get(daemon, "/agent").await;
    assert_eq!(status, StatusCode::OK, "GET /agent: {body}");
    let agent_id = body["agent_id"]
        .as_str()
        .expect("agent_id in GET /agent")
        .to_string();
    let machine_id = body["machine_id"]
        .as_str()
        .expect("machine_id in GET /agent")
        .to_string();
    (agent_id, machine_id)
}

async fn import_card(into: &DaemonFixture, from: &DaemonFixture) {
    let (status, card) = get(from, "/agent/card").await;
    assert_eq!(status, StatusCode::OK, "GET /agent/card: {card}");
    let link = card["link"].as_str().expect("card link");
    let (status, body) = post(
        into,
        "/agent/card/import",
        &json!({ "card": link, "trust_level": "Trusted" }),
    )
    .await;
    assert!(status.is_success(), "card import: {status} {body}");
}

async fn quic_addr(daemon: &DaemonFixture) -> String {
    let (status, body) = get(daemon, "/network/status").await;
    assert_eq!(status, StatusCode::OK, "GET /network/status: {body}");
    let addr = body["local_addr"].as_str().expect("local_addr");
    let port = addr.rsplit(':').next().expect("port");
    format!("127.0.0.1:{port}")
}

async fn wait_for_peer(daemon: &DaemonFixture, peer_machine: &str, within: Duration) {
    poll_until(
        &format!("peer {peer_machine} appears in /peers"),
        within,
        || async {
            let (status, body) = get(daemon, "/peers").await;
            if status != StatusCode::OK {
                return Err(format!("GET /peers returned {status}: {body}"));
            }
            let connected = body["peers"]
                .as_array()
                .is_some_and(|peers| peers.iter().any(|p| p["id"].as_str() == Some(peer_machine)));
            if connected {
                Ok(())
            } else {
                Err(format!("peer {peer_machine} not in {body}"))
            }
        },
    )
    .await;
}

async fn send_plain_dm(
    sender: &DaemonFixture,
    receiver_id: &str,
    payload: &[u8],
) -> (StatusCode, Value) {
    post(
        sender,
        "/direct/send",
        &json!({
            "agent_id": receiver_id,
            "payload": B64.encode(payload),
        }),
    )
    .await
}

async fn assert_history_has_one_inbound_copy_each(
    receiver: &DaemonFixture,
    sender_id: &str,
    markers: &[String],
    phase: &str,
) {
    let (status, body) = get(
        receiver,
        &format!("/history?scope=dm:{sender_id}&limit=500"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "GET /history ({phase}): {body}");
    let records = body["records"]
        .as_array()
        .unwrap_or_else(|| panic!("GET /history ({phase}) missing records array: {body}"));

    for marker in markers {
        let count = records
            .iter()
            .filter(|r| r["direction"] == "Inbound")
            .filter(|r| {
                r["payload"]
                    .as_str()
                    .and_then(|p| B64.decode(p).ok())
                    .is_some_and(|bytes| bytes == marker.as_bytes())
            })
            .count();
        assert_eq!(
            count, 1,
            "expected exactly 1 inbound /history record for {marker} ({phase}), found {count}: {body}"
        );
    }
}
