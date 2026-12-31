#![allow(clippy::expect_used, clippy::panic)]
// Unix only: on Windows `dirs::data_dir()` comes from the Known Folder API,
// not from environment variables, so a child process cannot be pointed at a
// scratch data dir through its environment and the isolation below (and the
// no-`--api` canary) would not hold.
#![cfg(unix)]

//! #2437 (X9a): with \`--api\`, the CLI never falls back to the local
//! daemon's \`api-token\` file.
//!
//! These tests drive the real \`x0x\` binary against a loopback mock daemon
//! and inspect the \`Authorization\` header of every request it receives.
//! The child's environment is fully isolated: \`HOME\`, \`X0X_HOME\` and the
//! platform data-dir variables point into a scratch directory that holds a
//! local \`api-token\` (default and named instance), so a regression that
//! re-reads the local token file would show up as that secret on the wire.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const LOCAL_SECRET: &str = "local-durable-secret-2437";
const NAMED_SECRET: &str = "alice-durable-secret-2437";
const EXPLICIT: &str = "explicit-remote-token-2437";

/// One request the mock daemon received.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    auth: Option<String>,
}

struct Mock {
    addr: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Mock {
    /// Start a mock daemon. When \`require_auth\` is set, every path other
    /// than \`/health\` answers 401 unless an \`Authorization\` header is sent.
    fn start(require_auth: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().expect("mock addr").to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                if serve(stream, require_auth, &sink) {
                    break;
                }
            }
        });
        Self { addr, seen }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn requests(&self) -> Vec<Seen> {
        self.seen.lock().expect("mock lock").clone()
    }
}

/// Answer one request. Returns whether it was an accepted `/shutdown`.
fn serve(mut stream: TcpStream, require_auth: bool, sink: &Mutex<Vec<Seen>>) -> bool {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let path = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("")
        .to_string();
    let auth = lines.take_while(|l| !l.is_empty()).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("authorization")
            .then(|| v.trim().to_string())
    });
    sink.lock().expect("mock lock").push(Seen {
        path: path.clone(),
        auth: auth.clone(),
    });
    let bare_path = path.split('?').next().unwrap_or("");
    let refused = require_auth && auth.is_none() && bare_path != "/health";
    let (code, body) = if refused {
        (
            "401 Unauthorized",
            "{\"ok\":false,\"error\":\"unauthorized\"}",
        )
    } else {
        ("200 OK", "{\"ok\":true,\"status\":\"ok\"}")
    };
    let resp = format!(
        "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
    !refused && bare_path == "/shutdown"
}

fn serve_unix(mut stream: UnixStream, require_auth: bool, sink: &Mutex<Vec<Seen>>) -> bool {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let path = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("")
        .to_string();
    let auth = lines.take_while(|l| !l.is_empty()).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("authorization")
            .then(|| v.trim().to_string())
    });
    sink.lock().expect("mock lock").push(Seen {
        path: path.clone(),
        auth: auth.clone(),
    });
    let bare_path = path.split('?').next().unwrap_or("");
    let refused = require_auth && auth.is_none() && bare_path != "/health";
    let (code, body) = if refused {
        (
            "401 Unauthorized",
            "{\"ok\":false,\"error\":\"unauthorized\"}",
        )
    } else {
        ("200 OK", "{\"ok\":true,\"status\":\"ok\"}")
    };
    let resp = format!(
        "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
    !refused && bare_path == "/shutdown"
}

struct UnixMock {
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl UnixMock {
    fn start(instance_dir: &Path, require_auth: bool) -> Self {
        std::fs::create_dir_all(instance_dir).expect("mkdir instance");
        std::fs::set_permissions(instance_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 instance");
        let sock = instance_dir.join("api.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind unix mock");
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                if serve_unix(stream, require_auth, &sink) {
                    break;
                }
            }
        });
        Self { seen }
    }

    fn requests(&self) -> Vec<Seen> {
        self.seen.lock().expect("mock lock").clone()
    }
}

/// Scratch home holding a default and a named local instance, each with a
/// port file and an `api-token`.
struct Scratch {
    _dir: tempfile::TempDir,
    home: PathBuf,
    data_base: PathBuf,
}

impl Scratch {
    fn new(local_port_target: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("x0x")
            .tempdir_in("/tmp")
            .unwrap_or_else(|_| tempfile::tempdir().expect("scratch"));
        let home = dir.path().join("h");
        let data_base = if cfg!(target_os = "macos") {
            home.join("Library").join("Application Support")
        } else {
            home.join(".local").join("share")
        };
        for (name, secret) in [("x0x", LOCAL_SECRET), ("x0x-alice", NAMED_SECRET)] {
            let d = data_base.join(name);
            std::fs::create_dir_all(&d).expect("mkdir instance");
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 instance");
            std::fs::write(d.join("api-token"), format!("{secret}\n")).expect("write token");
            std::fs::write(d.join("api.port"), format!("{local_port_target}\n"))
                .expect("write port");
        }
        let x0x_home = home.join(".x0x");
        std::fs::create_dir_all(&x0x_home).expect("mkdir x0x home");
        std::fs::write(x0x_home.join("api-token"), format!("{LOCAL_SECRET}\n"))
            .expect("write x0x home token");
        Self {
            _dir: dir,
            home,
            data_base,
        }
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_x0x"));
        cmd.env_clear()
            .env("HOME", &self.home)
            .env("X0X_HOME", self.home.join(".x0x"))
            .env("XDG_DATA_HOME", &self.data_base)
            .env("TMPDIR", &self.home)
            .env("NO_PROXY", "*")
            .env("no_proxy", "*")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        cmd
    }

    fn run(&self, args: &[&str], token: Option<&str>) -> Output {
        let mut cmd = self.command();
        if let Some(token) = token {
            cmd.env("X0X_API_TOKEN", token);
        }
        cmd.args(args)
            .spawn()
            .expect("spawn x0x")
            .wait_with_output()
            .expect("wait x0x")
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn assert_no_local_secret(out: &Output, seen: &[Seen], ctx: &str) {
    let t = text(out);
    assert!(
        !t.contains(LOCAL_SECRET) && !t.contains(NAMED_SECRET),
        "{ctx}: local token leaked into CLI output: {t}"
    );
    for s in seen {
        let a = s.auth.clone().unwrap_or_default();
        assert!(
            !a.contains(LOCAL_SECRET) && !a.contains(NAMED_SECRET),
            "{ctx}: local token was sent to the --api host on {}: {a}",
            s.path
        );
    }
}

fn assert_local_files_intact(scratch: &Scratch) {
    let p: &Path = &scratch.data_base;
    let d = std::fs::read_to_string(p.join("x0x").join("api-token")).expect("read token");
    assert_eq!(d.trim(), LOCAL_SECRET);
}

#[test]
fn api_override_without_token_never_sends_local_token_and_names_env_var() {
    let mock = Mock::start(true);
    let scratch = Scratch::new(&mock.addr);
    let url = mock.url();
    let hostport = mock.addr.clone();
    let cases: Vec<Vec<&str>> = vec![
        vec!["--api", &url, "--json", "agent"],
        vec!["--api", &hostport, "--json", "agent"],
        vec!["--api-url", &url, "--json", "agent"],
        vec!["--api", &url, "--name", "alice", "--json", "agent"],
        vec!["agent", "--api", &url],
        vec!["--api", &url, "peers"],
        vec!["--api", &url, "status"],
        vec!["--api", &url, "contacts", "list"],
        vec!["--api", &url, "doctor"],
    ];
    for case in &cases {
        let before = mock.requests().len();
        let out = scratch.run(case, None);
        let seen = mock.requests()[before..].to_vec();
        let ctx = format!("{case:?}");
        assert!(!seen.is_empty(), "{ctx}: mock daemon saw no request");
        assert_no_local_secret(&out, &seen, &ctx);
        for s in &seen {
            assert!(
                s.auth.is_none(),
                "{ctx}: unexpected Authorization on {}: {:?}",
                s.path,
                s.auth
            );
        }
        assert!(
            !out.status.success(),
            "{ctx}: a 401 must fail; output: {}",
            text(&out)
        );
        let t = text(&out);
        assert!(
            t.contains("X0X_API_TOKEN") && t.contains("--api"),
            "{ctx}: error must tell the user to set X0X_API_TOKEN: {t}"
        );
    }
    assert_local_files_intact(&scratch);
}

#[test]
fn api_override_with_blank_env_token_never_falls_back_to_local_file() {
    let mock = Mock::start(true);
    let scratch = Scratch::new(&mock.addr);
    let url = mock.url();
    for blank in ["", "   "] {
        let before = mock.requests().len();
        let out = scratch.run(&["--api", &url, "--json", "agent"], Some(blank));
        let seen = mock.requests()[before..].to_vec();
        assert!(
            seen.iter().any(|s| s.path.starts_with("/agent")),
            "blank X0X_API_TOKEN {blank:?}: mock saw no /agent request: {seen:?}; output: {}",
            text(&out)
        );
        assert_no_local_secret(&out, &seen, "blank X0X_API_TOKEN");
        assert!(seen.iter().all(|s| s.auth.is_none()), "{seen:?}");
        assert!(!out.status.success(), "{}", text(&out));
        assert!(
            text(&out).contains("X0X_API_TOKEN"),
            "blank X0X_API_TOKEN {blank:?}: {}",
            text(&out)
        );
    }
}

#[test]
fn api_override_with_explicit_env_token_sends_that_token() {
    let mock = Mock::start(true);
    let scratch = Scratch::new(&mock.addr);
    let url = mock.url();
    let out = scratch.run(&["--api", &url, "--json", "agent"], Some(EXPLICIT));
    let seen = mock.requests();
    assert!(out.status.success(), "{}", text(&out));
    assert_no_local_secret(&out, &seen, "explicit token");
    let agent: Vec<_> = seen
        .iter()
        .filter(|s| s.path.starts_with("/agent"))
        .collect();
    assert!(!agent.is_empty(), "{seen:?}");
    for s in agent {
        assert_eq!(
            s.auth.as_deref(),
            Some(format!("Bearer {EXPLICIT}").as_str()),
            "{seen:?}"
        );
    }
}

#[test]
fn api_override_without_token_still_reaches_auth_exempt_endpoints() {
    // Documented behaviour: endpoints that need no token (health) stay
    // callable with --api and no X0X_API_TOKEN, and carry no local token.
    let mock = Mock::start(true);
    let scratch = Scratch::new(&mock.addr);
    let url = mock.url();
    let out = scratch.run(&["--api", &url, "--json", "health"], None);
    let seen = mock.requests();
    assert!(out.status.success(), "{}", text(&out));
    assert_no_local_secret(&out, &seen, "health");
    assert!(seen.iter().all(|s| s.auth.is_none()), "{seen:?}");
}

#[test]
fn without_api_override_local_token_file_is_still_used() {
    let tcp_trap = Mock::start(false);
    let scratch = Scratch::new(&tcp_trap.addr);
    let default_sock = UnixMock::start(&scratch.data_base.join("x0x"), false);
    let alice_sock = UnixMock::start(&scratch.data_base.join("x0x-alice"), false);

    let out = scratch.run(&["--json", "agent"], None);
    let seen = default_sock.requests();
    assert!(out.status.success(), "{}", text(&out));
    let agent: Vec<_> = seen
        .iter()
        .filter(|s| s.path.starts_with("/agent"))
        .collect();
    assert!(!agent.is_empty(), "{seen:?}");
    for s in agent {
        assert_eq!(
            s.auth.as_deref(),
            Some(format!("Bearer {LOCAL_SECRET}").as_str()),
            "{seen:?}"
        );
    }

    let out = scratch.run(&["--name", "alice", "--json", "agent"], None);
    assert!(out.status.success(), "{}", text(&out));
    let seen = alice_sock.requests();
    assert!(
        seen.iter()
            .any(|s| s.auth.as_deref() == Some(format!("Bearer {NAMED_SECRET}").as_str())),
        "named instance must still read its own api-token: {seen:?}"
    );
    assert!(
        tcp_trap.requests().is_empty(),
        "local CLI requests must use the Unix socket, not TCP: {:?}",
        tcp_trap.requests()
    );
}

#[test]
fn restart_without_api_override_authenticates_shutdown_with_local_token() {
    for (name, secret) in [(None, LOCAL_SECRET), (Some("alice"), NAMED_SECRET)] {
        let tcp_trap = Mock::start(true);
        let scratch = Scratch::new(&tcp_trap.addr);
        let instance_dir = match name {
            Some(n) => scratch.data_base.join(format!("x0x-{n}")),
            None => scratch.data_base.join("x0x"),
        };
        let sock_mock = UnixMock::start(&instance_dir, true);

        // Hold instance.lock so handover sees a live daemon in this directory.
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(instance_dir.join("instance.lock"))
            .expect("open lock");
        lock_file.lock().expect("lock instance.lock");

        // `restart` starts the `x0xd` next to its own executable. Run a
        // renamed copy beside a stub so that no real daemon starts.
        let bin = scratch.home.join("bin");
        std::fs::create_dir(&bin).expect("mkdir bin");
        let cli = bin.join("x0xd-under-test");
        std::fs::copy(env!("CARGO_BIN_EXE_x0xd"), &cli).expect("copy x0xd");
        let stub = bin.join("x0xd");
        std::fs::write(&stub, "#!/bin/sh\nexit 1\n").expect("write stub");
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
            .expect("chmod stub");

        let mut cmd = Command::new(&cli);
        cmd.env_clear()
            .env("HOME", &scratch.home)
            .env("X0X_HOME", scratch.home.join(".x0x"))
            .env("XDG_DATA_HOME", &scratch.data_base)
            .env("PATH", &bin)
            .args(["service", "restart"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(name) = name {
            cmd.args(["--name", name]);
        }
        let mut child = cmd.spawn().expect("spawn restart");

        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let shutdown = loop {
            let found = sock_mock
                .requests()
                .into_iter()
                .find(|s| s.path == "/shutdown");
            if found.is_some() || std::time::Instant::now() >= deadline {
                break found;
            }
            thread::sleep(Duration::from_millis(20));
        };
        drop(lock_file);
        let _ = child.kill();
        let _ = child.wait();

        let shutdown = shutdown.expect("restart must ask the local daemon to shut down");
        assert_eq!(
            shutdown.auth.as_deref(),
            Some(format!("Bearer {secret}").as_str()),
            "instance {name:?}"
        );
        assert!(
            tcp_trap.requests().is_empty(),
            "local restart shutdown must use the Unix socket, not TCP"
        );
    }
}
