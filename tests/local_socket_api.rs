//! End-to-end tests for #2437 X9b: per-instance Unix socket local API transport,
//! auth enforcement, loopback locality, trap-listener isolation, and CLI UX.

#![allow(clippy::expect_used, clippy::unwrap_used)]
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[path = "harness/src/local_mock.rs"]
mod local_mock;

use local_mock::{short_tempdir, LocalSocketMock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use x0x_client::{
    ApiPath, Client, DaemonClient, EventStreamOptions, Instance, OutputFormat, RiderClient,
};

struct TcpTrap {
    addr: std::net::SocketAddr,
    hit: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl TcpTrap {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind trap");
        let addr = listener.local_addr().expect("addr");
        let hit = Arc::new(AtomicBool::new(false));
        let hit_bg = Arc::clone(&hit);
        let task = tokio::spawn(async move {
            if listener.accept().await.is_ok() {
                hit_bg.store(true, Ordering::SeqCst);
            }
        });
        Self { addr, hit, task }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn assert_untouched(&self, ctx: &str) {
        assert!(
            !self.hit.load(Ordering::SeqCst),
            "{ctx}: TCP trap listener received a connection!"
        );
    }
}

impl Drop for TcpTrap {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn seed_rider_state(data_dir: &Path, label: &str, token: &str) {
    let dir = data_dir.join("harnesses").join(label);
    std::fs::create_dir_all(&dir).expect("mkdir harness");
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

#[tokio::test]
async fn every_token_client_uses_socket_and_never_touches_tcp_trap() {
    let dir = short_tempdir("x0x");
    let daemon_dir = dir.path().join("x0x");
    let x0x_home = dir.path().join("xh");
    std::fs::create_dir_all(&daemon_dir).expect("mkdir daemon");
    std::fs::create_dir_all(&x0x_home).expect("mkdir x0x_home");

    let trap = TcpTrap::start().await;
    std::fs::write(daemon_dir.join("api.port"), format!("{}\n", trap.addr)).expect("port");
    std::fs::write(daemon_dir.join("api-token"), "owner-secret-tok\n").expect("token");
    seed_rider_state(&x0x_home, "claude", "rider-secret-tok");

    // Local Unix socket server verifying auth, Host header, and SSE streams.
    let sock = daemon_dir.join("api.sock");
    let listener = UnixListener::bind(&sock).expect("bind api.sock");
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let expected_host = trap.addr.to_string();
    let seen_paths = Arc::new(std::sync::Mutex::new(Vec::<(String, Option<String>)>::new()));
    let seen_bg = Arc::clone(&seen_paths);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen_bg = Arc::clone(&seen_bg);
            let expected_host = expected_host.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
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
                assert_eq!(
                    host.as_deref(),
                    Some(expected_host.as_str()),
                    "Host header on {path} must be loopback base_url"
                );
                seen_bg.lock().unwrap().push((path.clone(), auth));
                if path.starts_with("/events") || path.starts_with("/rider/events") {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: kv:changed\ndata: {\"key\":\"k\"}\n\n",
                        )
                        .await;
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

    // 1. DaemonClient (regular GET + POST /upgrade/apply + subscribe SSE)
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
    let _ = tokio::time::timeout(Duration::from_secs(2), dc_stream.next()).await;
    drop(dc_stream);

    // 2. x0x_client::Client (Instance::Default)
    let sdk = Client::for_instance_in(Instance::Default, dir.path()).expect("sdk");
    assert_eq!(
        sdk.get(&ApiPath::new("/agent"))
            .await
            .expect("agent")
            .status,
        200
    );

    // 3. RiderClient::open_local + reopen + probe_token + subscribe_events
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
    let _ = tokio::time::timeout(Duration::from_secs(2), rider_stream.next()).await;
    drop(rider_stream);

    trap.assert_untouched("every token-bearing client");
    let recorded = seen_paths.lock().unwrap().clone();
    assert!(recorded
        .iter()
        .any(|(p, a)| p == "/status" && a.as_deref() == Some("Bearer owner-secret-tok")));
    assert!(recorded
        .iter()
        .any(|(p, a)| p == "/upgrade/apply" && a.as_deref() == Some("Bearer owner-secret-tok")));
    assert!(recorded
        .iter()
        .any(|(p, a)| p == "/rider/node" && a.as_deref() == Some("Bearer rider-secret-tok")));
    assert!(recorded
        .iter()
        .any(|(p, a)| p == "/rider/directory" && a.as_deref() == Some("Bearer rider-secret-tok")));
    assert!(recorded.iter().any(|(p, a)| {
        p == "/rider/inbox?limit=1" && a.as_deref() == Some("Bearer rider-secret-tok")
    }));

    server.abort();
}

#[tokio::test]
async fn token_required_on_socket_enforces_401_without_token_and_health_open() {
    let dir = short_tempdir("x0x");
    let daemon_dir = dir.path().join("x0x");
    std::fs::create_dir_all(&daemon_dir).expect("mkdir");
    std::fs::write(daemon_dir.join("api.port"), "127.0.0.1:12700\n").expect("port");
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
}

#[tokio::test]
async fn instances_are_isolated_across_named_and_data_dir_and_x0x_home() {
    let root = short_tempdir("x0x");
    let alpha = root.path().join("x0x-alpha");
    let beta = root.path().join("x0x-beta");
    let custom = root.path().join("custom");
    for d in [&alpha, &beta, &custom] {
        std::fs::create_dir_all(d).expect("mkdir");
        std::fs::write(d.join("api.port"), "127.0.0.1:12700\n").expect("port");
    }
    std::fs::write(alpha.join("api-token"), "tok-alpha\n").expect("tok");
    std::fs::write(beta.join("api-token"), "tok-beta\n").expect("tok");
    std::fs::write(custom.join("api-token"), "tok-custom\n").expect("tok");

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
}

#[tokio::test]
async fn api_override_uses_tcp_ignores_live_socket_and_never_reads_token_file() {
    let dir = short_tempdir("x0x");
    let daemon_dir = dir.path().join("x0x");
    std::fs::create_dir_all(&daemon_dir).expect("mkdir");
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
    assert_eq!(tcp_hits.load(Ordering::SeqCst), 1);
    assert!(
        sock_mock.requests().is_empty(),
        "--api must ignore the live local socket"
    );
    let _ = tcp_task.await;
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
    std::fs::create_dir_all(&inst).expect("mkdir");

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
    std::fs::create_dir_all(&daemon_dir).expect("mkdir");

    let trap = TcpTrap::start().await;
    std::fs::write(daemon_dir.join("api.port"), format!("{}\n", trap.addr)).expect("port");
    std::fs::write(daemon_dir.join("api-token"), "tok\n").expect("token");
    let _mock = LocalSocketMock::start(&daemon_dir, |_| ("200 OK", r#"{"ok":true}"#.into()));

    let client =
        DaemonClient::new_in(None, None, None, dir.path(), OutputFormat::Json).expect("client");
    let base = client.base_url();
    assert_eq!(base, format!("http://{}", trap.addr));
    assert!(!base.contains("api.sock"));
    let ws_url = base
        .strip_prefix("http://")
        .map(|rest| format!("ws://{rest}/ws"))
        .expect("http prefix");
    assert_eq!(ws_url, format!("ws://{}/ws", trap.addr));
    let media_url = base
        .strip_prefix("http://")
        .map(|rest| format!("ws://{rest}/ws/call/c1"))
        .expect("http prefix");
    assert_eq!(media_url, format!("ws://{}/ws/call/c1", trap.addr));
    let gui_url = format!("{base}/gui");
    assert_eq!(gui_url, format!("http://{}/gui", trap.addr));
    trap.assert_untouched("printed URLs must not touch TCP trap");
}
