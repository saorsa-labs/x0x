//! #2416: x0x user-id create calls POST /agent/user-id when the daemon is
//! reachable, and falls back to the offline file write when it is not.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn short_home() -> tempfile::TempDir {
    #[cfg(unix)]
    {
        tempfile::Builder::new()
            .prefix("x0x")
            .tempdir_in("/tmp")
            .unwrap_or_else(|_| tempfile::tempdir().expect("home"))
    }
    #[cfg(not(unix))]
    {
        tempfile::tempdir().expect("home")
    }
}

fn run_x0x(home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_x0x"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("X0X_HOME", home.join(".x0x"))
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn x0x")
}

/// Data dirs the CLI may use for the default instance on this platform.
fn candidate_data_dirs(home: &Path) -> Vec<PathBuf> {
    let mut v = vec![
        home.join("Library/Application Support/x0x"),
        home.join(".local/share/x0x"),
    ];
    if let Ok(x) = std::env::var("XDG_DATA_HOME") {
        v.push(PathBuf::from(x).join("x0x"));
    }
    v
}

#[test]
fn issue2416_cli_offline_create_writes_key_locally() {
    let home = tempfile::tempdir().expect("home");
    let out = run_x0x(home.path(), &["--json", "user-id", "create"]);
    assert!(
        out.status.success(),
        "offline create failed: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(home.path().join(".x0x/user.key").exists());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(json["restart_required"], false);
}

/// Serve one canned response per connection on a Unix socket and record request lines.
#[cfg(unix)]
fn serve_unix_mock(
    home: &Path,
    status_line: &'static str,
    body: &'static str,
    hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    for d in candidate_data_dirs(home) {
        std::fs::create_dir_all(&d).expect("data dir");
        let sock = d.join("api.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind unix mock");
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let hits = std::sync::Arc::clone(&hits);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                if req.starts_with("POST /agent/user-id") {
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
    }
}

/// Serve one canned response per connection and record request lines.
#[cfg(not(unix))]
fn serve_mock(
    listener: TcpListener,
    status_line: &'static str,
    body: &'static str,
    hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            if req.starts_with("POST /agent/user-id") {
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            let resp = format!(
                "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    })
}

fn install_port_file(home: &Path, addr: std::net::SocketAddr) -> bool {
    // Find where the CLI looks by checking candidates; write to all so the
    // platform-specific one is covered.
    for d in candidate_data_dirs(home) {
        std::fs::create_dir_all(&d).expect("data dir");
        std::fs::write(d.join("api.port"), format!("{addr}\n")).expect("port file");
        std::fs::write(d.join("api-token"), "test-token\n").expect("token");
    }
    true
}

#[cfg(unix)]
#[test]
fn issue2416_cli_online_create_uses_endpoint_and_reports_no_restart() {
    let home = short_home();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    install_port_file(home.path(), addr);
    serve_unix_mock(
        home.path(),
        "201 Created",
        "{\"ok\":true,\"user_id\":\"ab\",\"created\":true,\"requires_restart\":false}",
        std::sync::Arc::clone(&hits),
    );
    let _keep_tcp = listener;
    let out = run_x0x(home.path(), &["--json", "user-id", "create"]);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "{stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "{stdout}"
    );
    assert!(stdout.contains("\"restart_required\": false"), "{stdout}");
    assert!(
        !home.path().join(".x0x/user.key").exists(),
        "online path must not write the key locally: {stdout} hits={}",
        hits.load(std::sync::atomic::Ordering::SeqCst)
    );
}

#[cfg(unix)]
#[test]
fn issue2416_cli_online_older_daemon_404_falls_back_to_local_write() {
    let home = short_home();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    install_port_file(home.path(), addr);
    serve_unix_mock(
        home.path(),
        "404 Not Found",
        "",
        std::sync::Arc::clone(&hits),
    );
    let _keep_tcp = listener;
    let out = run_x0x(home.path(), &["--json", "user-id", "create"]);
    assert!(
        out.status.success(),
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(home.path().join(".x0x/user.key").exists());
}

#[cfg(unix)]
#[test]
fn issue2416_cli_online_daemon_refusal_is_reported_not_written_locally() {
    let home = short_home();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    install_port_file(home.path(), addr);
    serve_unix_mock(
        home.path(),
        "409 Conflict",
        "{\"ok\":false,\"error\":\"owner_identity_mismatch\"}",
        std::sync::Arc::clone(&hits),
    );
    let _keep_tcp = listener;
    let out = run_x0x(home.path(), &["--json", "user-id", "create"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("owner_identity_mismatch"));
    assert!(!home.path().join(".x0x/user.key").exists());
}

/// Accept connections on Unix socket and close them without answering, so the
/// CLI's request fails in transport while the port still counts as listening.
#[cfg(unix)]
fn serve_unix_closing(home: &Path) {
    for d in candidate_data_dirs(home) {
        std::fs::create_dir_all(&d).expect("data dir");
        let sock = d.join("api.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind unix closing");
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                drop(stream);
            }
        });
    }
}

#[cfg(unix)]
#[test]
fn issue2416_cli_online_transport_failure_does_not_write_locally() {
    let home = short_home();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    install_port_file(home.path(), addr);
    serve_unix_closing(home.path());
    let _keep_tcp = listener;
    let out = run_x0x(home.path(), &["--json", "user-id", "create"]);
    assert!(
        !out.status.success(),
        "transport failure must fail the command: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !home.path().join(".x0x/user.key").exists(),
        "must not write the key locally while the daemon is reachable"
    );
}

#[test]
fn issue2416_cli_dump_request_prints_request_and_writes_nothing() {
    let home = tempfile::tempdir().expect("home");
    let out = run_x0x(home.path(), &["--dump-request", "user-id", "create"]);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "{stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("/agent/user-id"), "{stdout}");
    assert!(
        !home.path().join(".x0x/user.key").exists(),
        "--dump-request must not create a key"
    );
}

#[test]
fn issue2416_cli_dump_request_refuses_key_flags_and_writes_nothing() {
    for flag in [
        "--rotate-owner",
        "--phrase",
        "--recover",
        "--from-seed-stdin",
    ] {
        let home = tempfile::tempdir().expect("home");
        let out = run_x0x(home.path(), &["--dump-request", "user-id", "create", flag]);
        assert!(!out.status.success(), "{flag}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("no request to print"),
            "{flag}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!home.path().join(".x0x/user.key").exists(), "{flag}");
    }
}

#[cfg(unix)]
#[test]
fn issue2416_cli_online_create_passes_on_a_required_restart() {
    let home = short_home();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    install_port_file(home.path(), addr);
    serve_unix_mock(
        home.path(),
        "201 Created",
        "{\"ok\":true,\"user_id\":\"ab\",\"created\":true,\"requires_restart\":true}",
        std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    );
    let _keep_tcp = listener;
    let json = run_x0x(home.path(), &["--json", "user-id", "create"]);
    let json = String::from_utf8_lossy(&json.stdout).to_string();
    assert!(json.contains("\"restart_required\": true"), "{json}");
    let text = run_x0x(home.path(), &["user-id", "create"]);
    let text = String::from_utf8_lossy(&text.stdout).to_string();
    assert!(text.contains("`x0x stop`, then `x0x start`"), "{text}");
    assert!(!text.contains("no restart is needed"), "{text}");
}

/// Mock that records the body of each POST /agent/user-id over the Unix socket.
#[cfg(unix)]
fn serve_unix_mock_recording(
    home: &Path,
    status_line: &'static str,
    body: &'static str,
    bodies: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    for d in candidate_data_dirs(home) {
        std::fs::create_dir_all(&d).expect("data dir");
        let sock = d.join("api.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind unix recording");
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let bodies = std::sync::Arc::clone(&bodies);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(idx) = text.find("\r\n\r\n") {
                        let len = text[..idx]
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if buf.len() >= idx + 4 + len {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                if text.starts_with("POST /agent/user-id") {
                    let b = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string());
                    bodies.lock().expect("bodies").push(b.unwrap_or_default());
                }
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
    }
}

fn run_x0x_with_stdin(home: &Path, args: &[&str], stdin_text: &str) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_x0x"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("X0X_HOME", home.join(".x0x"))
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn x0x");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin_text.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait x0x")
}

#[cfg(unix)]
#[test]
fn issue2416_cli_online_from_seed_stdin_uses_endpoint_and_sends_seed() {
    let home = short_home();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    let bodies = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    install_port_file(home.path(), addr);
    serve_unix_mock_recording(
        home.path(),
        "201 Created",
        "{\"ok\":true,\"user_id\":\"ab\",\"created\":true,\"requires_restart\":false}",
        std::sync::Arc::clone(&bodies),
    );
    let _keep_tcp = listener;
    let seed = "5a".repeat(32);
    let out = run_x0x_with_stdin(
        home.path(),
        &["--json", "user-id", "create", "--from-seed-stdin"],
        &format!("{seed}\n"),
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "{stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let got = bodies.lock().expect("bodies").clone();
    assert_eq!(got.len(), 1, "{stdout}");
    assert!(got[0].contains(&seed), "seed not forwarded: {}", got[0]);
    assert!(stdout.contains("\"restart_required\": false"), "{stdout}");
    assert!(
        !home.path().join(".x0x/user.key").exists(),
        "online stdin path must not write the key locally"
    );
}

#[cfg(unix)]
#[test]
fn issue2416_cli_online_from_seed_stdin_404_falls_back_with_same_seed() {
    let home = short_home();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    let bodies = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    install_port_file(home.path(), addr);
    serve_unix_mock_recording(
        home.path(),
        "404 Not Found",
        "",
        std::sync::Arc::clone(&bodies),
    );
    let _keep_tcp = listener;
    let seed = "6b".repeat(32);
    let out = run_x0x_with_stdin(
        home.path(),
        &["--json", "user-id", "create", "--from-seed-stdin"],
        &format!("{seed}\n"),
    );
    assert!(
        out.status.success(),
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(bodies.lock().expect("bodies").len(), 1);
    let key = home.path().join(".x0x/user.key");
    assert!(key.exists(), "404 fallback must write the key locally");
    let expected = x0x::identity::UserKeypair::from_seed(&[0x6b; 32]).expect("seed");
    let written = tokio::runtime::Runtime::new()
        .expect("runtime")
        .block_on(x0x::storage::load_user_keypair_from(&key))
        .expect("load key");
    assert_eq!(
        hex::encode(written.user_id().as_bytes()),
        hex::encode(expected.user_id().as_bytes()),
        "fallback wrote a different owner than the seed"
    );
}
