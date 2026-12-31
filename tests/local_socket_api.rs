//! Integration tests for per-instance Unix socket local API client transport,
//! token forwarding, trap-listener isolation, and CLI UX.
//!
//! Real daemon-side socket auth, loopback locality, and shutdown cleanup are
//! tested hermetically via `serve_with_options` in `src/server/local_api.rs`.

#![allow(clippy::expect_used, clippy::unwrap_used)]
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[path = "harness/src/local_mock.rs"]
mod local_mock;

use local_mock::{ensure_private_test_dir, short_tempdir, LocalSocketMock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use x0x_client::{
    ApiPath, Client, DaemonClient, DaemonEvent, EventStreamOptions, Instance, OutputFormat,
    RiderClient, StreamItem,
};

struct TcpTrap {
    addr: std::net::SocketAddr,
    listener: std::net::TcpListener,
}

impl TcpTrap {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind trap");
        listener.set_nonblocking(true).expect("nonblocking trap");
        let addr = listener.local_addr().expect("addr");
        Self { addr, listener }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn assert_untouched(&self, ctx: &str) {
        assert!(
            self.listener.accept().is_err(),
            "{ctx}: TCP trap listener received a connection!"
        );
    }
}

fn seed_rider_state(data_dir: &Path, label: &str, token: &str) {
    let dir = data_dir.join("harnesses").join(label);
    ensure_private_test_dir(&dir);
    let state = serde_json::json!({
        "label": label,
        "sub_agent_id": "bb".repeat(32),
        "daemon_agent_id": "cc".repeat(32),
        "group_id": "g1",
        "token_id": 1,
        "family_id": 1,
        "refresh_seq": 0,
        "expires_at_unix": u64::MAX / 2,
        "groups": ["g1"],
        "scopes": ["inbox:read", "dm:send"],
        "bin": label
    });
    std::fs::write(dir.join("state.json"), state.to_string()).expect("state");
    std::fs::write(dir.join("rider.token"), format!("{token}\n")).expect("rider token");
}

#[derive(Debug, Clone)]
struct CapturedReq {
    path: String,
    auth: Option<String>,
    host: Option<String>,
}

#[tokio::test]
async fn every_token_client_uses_socket_and_never_touches_tcp_trap() {
    let dir = short_tempdir("x0x");
    let daemon_dir = dir.path().join("x0x");
    let x0x_home = dir.path().join("xh");
    ensure_private_test_dir(&daemon_dir);
    ensure_private_test_dir(&x0x_home);

    let trap = TcpTrap::start();
    std::fs::write(daemon_dir.join("api.port"), format!("{}\n", trap.addr)).expect("port");
    std::fs::write(daemon_dir.join("api-token"), "owner-secret-tok\n").expect("token");
    seed_rider_state(&x0x_home, "claude", "rider-secret-tok");

    // Local Unix socket server recording path, Authorization, and Host headers,
    // and serving SSE events for `/events` and `/rider/events`.
    let sock = daemon_dir.join("api.sock");
    let listener = UnixListener::bind(&sock).expect("bind api.sock");
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let seen_reqs = Arc::new(std::sync::Mutex::new(Vec::<CapturedReq>::new()));
    let seen_bg = Arc::clone(&seen_reqs);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen_bg = Arc::clone(&seen_bg);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos + 4);
                    }
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break None,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                };
                let Some(end) = header_end else { return };
                let text = String::from_utf8_lossy(&buf[..end]).into_owned();
                let mut lines = text.split("\r\n");
                let path = lines
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                let mut auth = None;
                let mut host = None;
                for l in lines.take_while(|l| !l.is_empty()) {
                    if let Some((k, v)) = l.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("authorization") {
                            auth = Some(v.trim().to_string());
                        } else if k.trim().eq_ignore_ascii_case("host") {
                            host = Some(v.trim().to_string());
                        }
                    }
                }
                seen_bg.lock().unwrap().push(CapturedReq {
                    path: path.clone(),
                    auth,
                    host,
                });
                if path.starts_with("/events") || path.starts_with("/rider/events") {
                    let event_payload = if path.starts_with("/rider/events") {
                        r#"{"store_id":"rider-s1","origins":["rider"],"lagged":false}"#
                    } else {
                        r#"{"store_id":"daemon-s1","origins":["local"],"lagged":false}"#
                    };
                    let sse = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: kv:changed\ndata: {event_payload}\n\n"
                    );
                    let _ = stream.write_all(sse.as_bytes()).await;
                    let _ = stream.flush().await;
                    std::future::pending::<()>().await;
                } else {
                    let body = if path == "/rider/directory" {
                        r#"{"ok":true,"harnesses":[]}"#
                    } else {
                        r#"{"ok":true,"status":"ok"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });

    // DaemonClient: regular GET, POST /upgrade/apply, and SSE subscribe.
    let dc = DaemonClient::new_in(None, None, None, dir.path(), OutputFormat::Json).expect("dc");
    assert_eq!(dc.base_url(), trap.url());
    assert_eq!(dc.get("/status").await.expect("status")["ok"], true);
    assert_eq!(
        dc.post_empty("/upgrade/apply").await.expect("apply")["ok"],
        true
    );
    let mut dc_stream = dc
        .subscribe_events(EventStreamOptions::default())
        .await
        .expect("dc subscribe");
    let dc_item = tokio::time::timeout(Duration::from_secs(2), dc_stream.next())
        .await
        .expect("dc SSE timed out")
        .expect("dc SSE ended prematurely");
    assert!(
        matches!(
            dc_item,
            Ok(StreamItem::Event {
                event: DaemonEvent::KvChanged(ref ev),
                ..
            }) if ev.store_id.as_deref() == Some("daemon-s1")
                && ev.origins == ["local"]
                && !ev.lagged
        ),
        "expected KvChanged event from /events, got: {dc_item:?}"
    );
    drop(dc_stream);

    // x0x_client::Client (Instance::Default).
    let sdk = Client::for_instance_in(Instance::Default, dir.path()).expect("sdk");
    assert_eq!(
        sdk.get(&ApiPath::new("/agent"))
            .await
            .expect("agent")
            .status,
        200
    );

    // RiderClient: open_local, reopen, probe_token, and subscribe_events.
    let mut rider =
        RiderClient::open_local(x0x_home.clone(), daemon_dir.clone(), trap.url(), "claude")
            .expect("rider");
    assert_eq!(
        rider.get_json("/rider/node").await.expect("node")["ok"],
        true
    );
    let mut reopened = rider.reopen().expect("reopen");
    assert_eq!(
        reopened.get_json("/rider/directory").await.expect("dir")["ok"],
        true
    );
    let probe_status =
        RiderClient::probe_token(&x0x_home, Some(&daemon_dir), &trap.url(), "claude")
            .await
            .expect("probe_token");
    assert_eq!(probe_status, reqwest::StatusCode::OK);
    let mut rider_stream = rider.subscribe_events(None).await.expect("rider subscribe");
    let rider_item = tokio::time::timeout(Duration::from_secs(2), rider_stream.next())
        .await
        .expect("rider SSE timed out")
        .expect("rider SSE ended prematurely");
    assert!(
        matches!(
            rider_item,
            Ok(StreamItem::Event {
                event: DaemonEvent::KvChanged(ref ev),
                ..
            }) if ev.store_id.as_deref() == Some("rider-s1")
                && ev.origins == ["rider"]
                && !ev.lagged
        ),
        "expected KvChanged event from /rider/events, got: {rider_item:?}"
    );
    drop(rider_stream);

    trap.assert_untouched("every token-bearing client");
    let expected_host = trap.addr.to_string();
    let recorded = seen_reqs.lock().unwrap().clone();
    assert!(!recorded.is_empty());
    for req in &recorded {
        assert_eq!(
            req.host.as_deref(),
            Some(expected_host.as_str()),
            "Host header on {} must match loopback base_url",
            req.path
        );
    }
    let has_req = |path_prefix: &str, expected_auth: &str| {
        recorded.iter().any(|r| {
            (r.path == path_prefix || r.path.starts_with(&format!("{path_prefix}?")))
                && r.auth.as_deref() == Some(expected_auth)
        })
    };
    assert!(
        has_req("/status", "Bearer owner-secret-tok"),
        "{recorded:?}"
    );
    assert!(
        has_req("/upgrade/apply", "Bearer owner-secret-tok"),
        "{recorded:?}"
    );
    assert!(
        has_req("/events", "Bearer owner-secret-tok"),
        "{recorded:?}"
    );
    assert!(has_req("/agent", "Bearer owner-secret-tok"), "{recorded:?}");
    assert!(
        has_req("/rider/node", "Bearer rider-secret-tok"),
        "{recorded:?}"
    );
    assert!(
        has_req("/rider/directory", "Bearer rider-secret-tok"),
        "{recorded:?}"
    );
    assert!(
        recorded.iter().any(|r| {
            r.path == "/rider/inbox?limit=1" && r.auth.as_deref() == Some("Bearer rider-secret-tok")
        }),
        "{recorded:?}"
    );
    assert!(
        has_req("/rider/events", "Bearer rider-secret-tok"),
        "{recorded:?}"
    );

    server.abort();
}

#[tokio::test]
async fn client_forwards_token_and_surfaces_401_over_socket() {
    let dir = short_tempdir("x0x");
    let daemon_dir = dir.path().join("x0x");
    ensure_private_test_dir(&daemon_dir);
    let trap = TcpTrap::start();
    std::fs::write(daemon_dir.join("api.port"), format!("{}\n", trap.addr)).expect("port");
    // Deliberately write NO api-token file.

    let _mock = LocalSocketMock::start(&daemon_dir, |req| {
        if req.path == "/health" {
            ("200 OK", r#"{"ok":true,"status":"healthy"}"#.to_string())
        } else if req.auth.as_deref() == Some("Bearer valid-durable") {
            ("200 OK", r#"{"ok":true}"#.to_string())
        } else {
            (
                "401 Unauthorized",
                r#"{"ok":false,"error":"unauthorized"}"#.to_string(),
            )
        }
    });

    // No token: /health works, /status returns 401.
    let no_tok =
        DaemonClient::new_in(None, None, None, dir.path(), OutputFormat::Json).expect("dc");
    assert_eq!(no_tok.get("/health").await.expect("health")["ok"], true);
    let err = no_tok.get("/status").await.expect_err("no token -> 401");
    assert!(err.to_string().contains("401"), "{err}");

    // Wrong token: /status returns 401.
    let bad_tok = DaemonClient::new_in(None, None, Some("wrong"), dir.path(), OutputFormat::Json)
        .expect("dc");
    let err = bad_tok
        .get("/status")
        .await
        .expect_err("wrong token -> 401");
    assert!(err.to_string().contains("401"), "{err}");

    // Valid token: /status returns 200.
    let good_tok = DaemonClient::new_in(
        None,
        None,
        Some("valid-durable"),
        dir.path(),
        OutputFormat::Json,
    )
    .expect("dc");
    assert_eq!(good_tok.get("/status").await.expect("ok")["ok"], true);
    trap.assert_untouched("socket auth forwarding");
}

#[tokio::test]
async fn instances_are_isolated_across_named_and_data_dir_and_x0x_home() {
    let root = short_tempdir("x0x");
    let alpha = root.path().join("x0x-alpha");
    let beta = root.path().join("x0x-beta");
    let custom = root.path().join("custom");
    let x0x_home = root.path().join("rider-home");
    let trap = TcpTrap::start();
    for d in [&alpha, &beta, &custom] {
        ensure_private_test_dir(d);
        std::fs::write(d.join("api.port"), format!("{}\n", trap.addr)).expect("port");
    }
    ensure_private_test_dir(&x0x_home);
    std::fs::write(alpha.join("api-token"), "tok-alpha\n").expect("tok");
    std::fs::write(beta.join("api-token"), "tok-beta\n").expect("tok");
    std::fs::write(custom.join("api-token"), "tok-custom\n").expect("tok");
    seed_rider_state(&x0x_home, "claude", "tok-rider-home");

    let m_alpha = LocalSocketMock::start(&alpha, |_| ("200 OK", r#"{"who":"alpha"}"#.into()));
    let m_beta = LocalSocketMock::start(&beta, |_| ("200 OK", r#"{"who":"beta"}"#.into()));
    let m_custom = LocalSocketMock::start(&custom, |_| ("200 OK", r#"{"who":"custom"}"#.into()));

    let c_alpha = DaemonClient::new_in(Some("alpha"), None, None, root.path(), OutputFormat::Json)
        .expect("alpha");
    let c_beta = DaemonClient::new_in(Some("beta"), None, None, root.path(), OutputFormat::Json)
        .expect("beta");
    let c_custom = DaemonClient::new_in_instance_dir(None, None, None, &custom, OutputFormat::Json)
        .expect("custom");

    assert_eq!(c_alpha.get("/agent").await.unwrap()["who"], "alpha");
    assert_eq!(c_beta.get("/agent").await.unwrap()["who"], "beta");
    assert_eq!(c_custom.get("/agent").await.unwrap()["who"], "custom");

    // Rider credentials live in `x0x_home`, while the socket lives in `custom` (daemon dir).
    let mut rider = RiderClient::open_local(x0x_home.clone(), custom.clone(), trap.url(), "claude")
        .expect("rider");
    assert_eq!(
        rider.get_json("/rider/node").await.unwrap()["who"],
        "custom"
    );

    assert_eq!(
        m_alpha.requests()[0].auth.as_deref(),
        Some("Bearer tok-alpha")
    );
    assert_eq!(
        m_beta.requests()[0].auth.as_deref(),
        Some("Bearer tok-beta")
    );
    assert_eq!(
        m_custom.requests()[0].auth.as_deref(),
        Some("Bearer tok-custom")
    );
    assert_eq!(
        m_custom.requests()[1].auth.as_deref(),
        Some("Bearer tok-rider-home")
    );
    trap.assert_untouched("isolated instances");
}

#[tokio::test]
async fn api_override_uses_tcp_ignores_live_socket_and_never_reads_token_file() {
    let dir = short_tempdir("x0x");
    let daemon_dir = dir.path().join("x0x");
    ensure_private_test_dir(&daemon_dir);
    std::fs::write(daemon_dir.join("api-token"), "local-secret\n").expect("tok");

    // Live socket that should NOT be touched when `--api` is passed.
    let sock_mock =
        LocalSocketMock::start(&daemon_dir, |_| ("200 OK", r#"{"from":"sock"}"#.into()));

    // TCP listener for `--api`.
    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("tcp");
    let tcp_addr = tcp.local_addr().expect("addr");
    std::fs::write(daemon_dir.join("api.port"), format!("{tcp_addr}\n")).expect("port");
    let tcp_hits = Arc::new(AtomicUsize::new(0));
    let tcp_hits_bg = Arc::clone(&tcp_hits);
    let tcp_task = tokio::spawn(async move {
        let (mut stream, _) = tcp.accept().await.expect("accept");
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap_or(0);
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(
            !text.contains("local-secret"),
            "--api must never send local api-token"
        );
        tcp_hits_bg.fetch_add(1, Ordering::SeqCst);
        let body = r#"{"from":"tcp"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
    });

    let api_url = format!("http://{tcp_addr}");
    let client = DaemonClient::new_in(None, Some(&api_url), None, dir.path(), OutputFormat::Json)
        .expect("api client");
    assert_eq!(client.get("/health").await.unwrap()["from"], "tcp");
    tcp_task.await.expect("tcp_task assertions must pass");
    assert_eq!(tcp_hits.load(Ordering::SeqCst), 1);
    assert!(
        sock_mock.requests().is_empty(),
        "--api must ignore the live local socket"
    );
}

#[test]
fn old_daemon_without_socket_exits_1_with_restart_hint_and_never_touches_tcp() {
    let dir = short_tempdir("x0x");
    let home = dir.path().join("h");
    let data_base = if cfg!(target_os = "macos") {
        home.join("Library").join("Application Support")
    } else {
        home.join(".local").join("share")
    };
    let inst = data_base.join("x0x");
    ensure_private_test_dir(&inst);

    let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("tcp");
    tcp.set_nonblocking(true).expect("nonblocking");
    let addr = tcp.local_addr().expect("addr");
    std::fs::write(inst.join("api.port"), format!("{addr}\n")).expect("port");
    std::fs::write(inst.join("api-token"), "secret\n").expect("tok");

    let out = Command::new(env!("CARGO_BIN_EXE_x0x"))
        .args(["status"])
        .env_clear()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &data_base)
        .env("X0X_HOME", home.join(".x0x"))
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()
        .expect("run x0x");

    assert_eq!(
        out.status.code(),
        Some(1),
        "missing socket must exit 1 (not 2): stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no local API at"), "{stderr}");
    assert!(stderr.contains("x0x restart"), "{stderr}");
    assert!(stderr.contains("x0xd.log"), "{stderr}");
    assert!(
        tcp.accept().is_err(),
        "new CLI must NEVER fall back to TCP when api.sock is absent"
    );

    // Doctor must still emit its full JSON report with the local_api finding.
    let doc_out = Command::new(env!("CARGO_BIN_EXE_x0x"))
        .args(["--json", "doctor"])
        .env_clear()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &data_base)
        .env("X0X_HOME", home.join(".x0x"))
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()
        .expect("run x0x doctor");
    assert!(!doc_out.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&doc_out.stdout).expect("doctor emits full JSON report");
    assert_eq!(report["ok"], false);
    let local_api_detail = report["local_api"]["detail"].as_str().unwrap_or("");
    assert!(
        local_api_detail.contains("api.port present, socket absent"),
        "expected distinct local_api finding in doctor JSON: {report}"
    );
}

#[tokio::test]
async fn printed_urls_stay_tcp_with_live_socket() {
    let dir = short_tempdir("x0x");
    let daemon_dir = dir.path().join("x0x");
    ensure_private_test_dir(&daemon_dir);

    let trap = TcpTrap::start();
    std::fs::write(daemon_dir.join("api.port"), format!("{}\n", trap.addr)).expect("port");
    std::fs::write(daemon_dir.join("api-token"), "tok\n").expect("token");
    let _mock = LocalSocketMock::start(&daemon_dir, |_| ("200 OK", r#"{"ok":true}"#.into()));

    let client =
        DaemonClient::new_in(None, None, None, dir.path(), OutputFormat::Json).expect("client");
    let base = client.base_url();
    assert_eq!(base, format!("http://{}", trap.addr));
    assert!(!base.contains("api.sock"));
    trap.assert_untouched("base_url must not touch TCP trap");
}
