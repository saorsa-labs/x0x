//! Integration tests for the retirement of the x0x inbox polling hooks.
//!
//! Spawns the real `x0x` binary against isolated temp directories and a
//! loopback-only listener (zero external network traffic).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::{json, Value};

struct Computer {
    _temp: tempfile::TempDir,
    home: PathBuf,
    x0x_home: PathBuf,
    xdg_data: PathBuf,
    empty_bin: PathBuf,
}

impl Computer {
    fn new() -> Self {
        #[cfg(unix)]
        let temp = tempfile::Builder::new()
            .prefix("x0x")
            .tempdir_in("/tmp")
            .unwrap_or_else(|_| tempfile::tempdir().unwrap());
        #[cfg(not(unix))]
        let temp = tempfile::tempdir().unwrap();
        let computer = Self {
            home: temp.path().join("h"),
            x0x_home: temp.path().join("xh"),
            xdg_data: temp.path().join("xd"),
            empty_bin: temp.path().join("b"),
            _temp: temp,
        };
        for dir in [&computer.home, &computer.x0x_home, &computer.empty_bin] {
            std::fs::create_dir_all(dir).unwrap();
        }
        computer
    }

    fn x0x(&self, args: &[&str]) -> Output {
        std::process::Command::new(env!("CARGO_BIN_EXE_x0x"))
            .args(args)
            .env("HOME", &self.home)
            .env("XDG_DATA_HOME", &self.xdg_data)
            .env("PATH", &self.empty_bin)
            .env("X0X_HOME", &self.x0x_home)
            .env_remove("GROK_HOOK_EVENT")
            .env_remove("X0X_HARNESS_WAKE")
            .output()
            .expect("run x0x")
    }

    /// Enrol `label` on disk and point the CLI at `daemon` (plus Unix socket listeners on Unix).
    fn enrol(&self, label: &str, daemon: &TcpListener) -> Vec<UnixListenerGuard> {
        let dir = self.x0x_home.join("harnesses").join(label);
        std::fs::create_dir_all(&dir).unwrap();
        let state = json!({
            "label": label,
            "sub_agent_id": "bb".repeat(32),
            "daemon_agent_id": "cc".repeat(32),
            "group_id": "g1",
            "token_id": 1,
            "family_id": 1,
            "refresh_seq": 0,
            "expires_at_unix": u64::MAX / 2,
            "groups": ["g1"],
            "scopes": ["inbox:read"],
            "bin": label
        });
        std::fs::write(dir.join("state.json"), state.to_string()).unwrap();
        std::fs::write(dir.join("rider.token"), "test-rider-token\n").unwrap();
        let addr = daemon.local_addr().unwrap();
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut guards = Vec::new();
        for root in [
            self.xdg_data.join("x0x"),
            self.home.join("Library/Application Support/x0x"),
        ] {
            std::fs::create_dir_all(&root).unwrap();
            #[cfg(unix)]
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(root.join("api.port"), format!("{addr}\n")).unwrap();
            #[cfg(unix)]
            {
                let sock = root.join("api.sock");
                let _ = std::fs::remove_file(&sock);
                let l = UnixListener::bind(&sock).unwrap();
                std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
                l.set_nonblocking(true).unwrap();
                guards.push(UnixListenerGuard(l));
            }
        }
        guards
    }
}

struct UnixListenerGuard(#[cfg(unix)] UnixListener);

impl UnixListenerGuard {
    fn contacted(&self) -> bool {
        #[cfg(unix)]
        {
            self.0.accept().is_ok()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

fn contacted_any(daemon: &TcpListener, sockets: &[UnixListenerGuard]) -> bool {
    daemon.accept().is_ok() || sockets.iter().any(UnixListenerGuard::contacted)
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn hook_mode_inbox_exits_zero_without_contacting_the_daemon() {
    let computer = Computer::new();
    let daemon = TcpListener::bind("127.0.0.1:0").unwrap();
    daemon.set_nonblocking(true).unwrap();
    let sockets = computer.enrol("claude", &daemon);

    for hook in [
        vec!["--mode", "claude"],
        vec!["--mode", "claude", "--event", "SessionStart", "--defer-ack"],
        vec!["--hook-format", "gemini"],
        vec!["--defer-ack"],
        vec!["--defer-ack", "--peek"],
    ] {
        let output = computer.x0x(&[&["harness", "inbox", "--as", "claude"], &hook[..]].concat());
        assert_success(&output);
        assert!(output.stdout.is_empty(), "{hook:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        assert!(stderr.contains("x0x harness setup"), "{stderr}");
        assert!(
            !contacted_any(&daemon, &sockets),
            "{hook:?} contacted the daemon"
        );
    }
    assert!(!computer
        .x0x_home
        .join("harnesses/claude/pending-ack.json")
        .exists());

    // An agent that was never enrolled must not fail its prompt either.
    assert_success(&computer.x0x(&["harness", "inbox", "--as", "gemini", "--mode", "gemini"]));
}

#[tokio::test]
async fn plain_inbox_still_reads_and_acknowledges() {
    use std::sync::{Arc, Mutex};

    let acks: Arc<Mutex<Vec<Value>>> = Arc::default();
    let seen = Arc::clone(&acks);
    let app = axum::Router::new()
        .route(
            "/rider/inbox",
            axum::routing::get(|| async {
                axum::Json(json!({
                    "ok": true,
                    "cursor": 0,
                    "count": 1,
                    "items": [{
                        "id": 7,
                        "is_self": false,
                        "same_owner": true,
                        "body_b64": "aGVsbG8gaW5ib3g=",
                        "rider_provenance": {"sub_agent_id": "aa".repeat(32)}
                    }]
                }))
            }),
        )
        .route(
            "/rider/inbox/ack",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| async move {
                seen.lock().unwrap().push(body);
                axum::Json(json!({"ok": true}))
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let computer = Computer::new();
    let sockets = computer.enrol("claude", &listener);
    let mut servers = Vec::new();
    #[cfg(unix)]
    {
        for guard in sockets {
            let app_clone = app.clone();
            let tokio_unix = tokio::net::UnixListener::from_std(guard.0).unwrap();
            servers.push(tokio::spawn(async move {
                while let Ok((stream, _)) = tokio_unix.accept().await {
                    let svc = hyper_util::service::TowerToHyperService::new(app_clone.clone());
                    tokio::spawn(async move {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }));
        }
    }
    #[cfg(windows)]
    let win_data_dir = {
        let _ = sockets;
        // On Windows `--data-dir` overrides both rider state and daemon endpoint lookup,
        // so point it at `x0x_home` where `enrol` wrote `harnesses/claude/` and seed `api.port`.
        let dir = computer.x0x_home.clone();
        std::fs::write(
            dir.join("api.port"),
            format!("{}\n", listener.local_addr().unwrap()),
        )
        .unwrap();
        let Ok(x0x_api::local_endpoint::LocalEndpoint::Pipe(pipe_name)) =
            x0x_api::local_endpoint::local_api_endpoint(&dir)
        else {
            panic!("expected Windows pipe endpoint");
        };
        let app_clone = app.clone();
        let mut server = x0x_api::local_endpoint::with_api_pipe_security_attributes(|sa| unsafe {
            tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(&pipe_name, sa)
        })
        .expect("create windows mock pipe");
        servers.push(tokio::spawn(async move {
            loop {
                if server.connect().await.is_err() {
                    break;
                }
                let connected = server;
                server =
                    match x0x_api::local_endpoint::with_api_pipe_security_attributes(|sa| unsafe {
                        tokio::net::windows::named_pipe::ServerOptions::new()
                            .reject_remote_clients(true)
                            .create_with_security_attributes_raw(&pipe_name, sa)
                    }) {
                        Ok(next) => next,
                        Err(_) => break,
                    };
                let svc = hyper_util::service::TowerToHyperService::new(app_clone.clone());
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(connected), svc)
                        .await;
                });
            }
        }));
        dir
    };

    tokio::task::spawn_blocking(move || {
        #[cfg(unix)]
        let peek = computer.x0x(&["harness", "inbox", "--as", "claude", "--peek"]);
        #[cfg(windows)]
        let peek = {
            let dir_str = win_data_dir.to_string_lossy().into_owned();
            computer.x0x(&[
                "--data-dir",
                &dir_str,
                "harness",
                "inbox",
                "--as",
                "claude",
                "--peek",
            ])
        };
        assert_success(&peek);
        assert!(String::from_utf8_lossy(&peek.stdout).contains("hello inbox"));
        assert!(acks.lock().unwrap().is_empty());

        #[cfg(unix)]
        let read = computer.x0x(&["harness", "inbox", "--as", "claude"]);
        #[cfg(windows)]
        let read = {
            let dir_str = win_data_dir.to_string_lossy().into_owned();
            computer.x0x(&["--data-dir", &dir_str, "harness", "inbox", "--as", "claude"])
        };
        assert_success(&read);
        assert!(String::from_utf8_lossy(&read.stdout).contains("hello inbox"));
        assert_eq!(*acks.lock().unwrap(), [json!({"up_to_id": 7})]);
    })
    .await
    .unwrap();
    assert!(
        listener.accept().is_err(),
        "plain inbox must use local socket/pipe, not TCP"
    );
    for s in servers {
        s.abort();
    }
}

#[test]
fn harness_setup_removes_old_hooks_keeps_user_settings_and_installs_nothing() {
    let computer = Computer::new();
    let hook = |label: &str| json!({"hooks": [{"type": "command", "command": format!("'/opt/my x0x/x0x' harness inbox --as {label} --mode {label} --event SessionStart --defer-ack"), "timeout": 10}]});
    let user_hook = json!({"hooks": [{"type": "command", "command": "echo mine", "timeout": 5}]});
    let claude = computer.home.join(".claude/settings.json");
    let grok = computer.home.join(".grok/hooks/x0x-harness.json");
    for path in [&claude, &grok] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    }
    let original = json!({"theme": "dark", "hooks": {"SessionStart": [user_hook, hook("claude")]}})
        .to_string();
    std::fs::write(&claude, &original).unwrap();
    std::fs::write(
        &grok,
        json!({"hooks": {"SessionStart": [hook("grok")]}}).to_string(),
    )
    .unwrap();

    let first = computer.x0x(&["harness", "setup"]);
    assert_success(&first);
    let stdout = String::from_utf8_lossy(&first.stdout);
    assert!(
        stdout.contains("Removed Claude Code polling hooks"),
        "{stdout}"
    );
    assert!(stdout.contains("x0x harness events --as"), "{stdout}");
    let migrated = json!({"theme": "dark", "hooks": {"SessionStart": [user_hook]}});
    assert_eq!(read_json(&claude), migrated);
    assert!(!grok.exists());
    let backup = computer
        .home
        .join(".claude/settings.json.x0x-premigrate.bak");
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), original);

    for args in [
        vec!["harness", "setup"],
        vec!["harness", "setup", "claude"],
        vec!["harness", "setup", "codex"],
    ] {
        assert_success(&computer.x0x(&args));
    }
    assert_eq!(read_json(&claude), migrated);
    assert!(!computer.home.join(".gemini").exists());
    assert!(!computer.home.join(".codex").exists());

    let quiet = computer.x0x(&["harness", "setup", "--remove"]);
    assert_success(&quiet);
    assert!(quiet.stdout.is_empty(), "uninstall must stay silent");
}
