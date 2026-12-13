//! Integration tests for `x0x harness setup` and live hook execution (#2432).
//!
//! Spawns the real `x0x` binary against isolated temp directories and a
//! loopback-only mock HTTP server (zero external network traffic).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde_json::{json, Value};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_x0x")
}

struct MockInboxState {
    cursor: u64,
    delay_ms: u64,
    items: Vec<Value>,
}

async fn spawn_mock_rider_server(
    state: Arc<Mutex<MockInboxState>>,
) -> (String, tokio::sync::oneshot::Sender<()>) {
    let st_get = Arc::clone(&state);
    let st_ack = Arc::clone(&state);
    let app = axum::Router::new()
        .route(
            "/rider/inbox",
            axum::routing::get(move || {
                let st = Arc::clone(&st_get);
                async move {
                    let (delay_ms, cursor, visible) = {
                        let guard = st.lock().unwrap();
                        let visible: Vec<_> = guard
                            .items
                            .iter()
                            .filter(|it| it["id"].as_u64().unwrap_or(0) > guard.cursor)
                            .cloned()
                            .collect();
                        (guard.delay_ms, guard.cursor, visible)
                    };
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    axum::Json(json!({
                        "ok": true,
                        "cursor": cursor,
                        "count": visible.len(),
                        "items": visible,
                    }))
                }
            }),
        )
        .route(
            "/rider/inbox/ack",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let st = Arc::clone(&st_ack);
                async move {
                    let up_to = body["up_to_id"].as_u64().unwrap_or(0);
                    let mut guard = st.lock().unwrap();
                    guard.cursor = guard.cursor.max(up_to);
                    axum::Json(json!({ "ok": true, "cursor": guard.cursor }))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock server");
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .with_graceful_shutdown(async {
                rx.await.ok();
            })
            .await
            .ok();
    });
    (format!("http://{addr}"), tx)
}

fn write_enrolled_rider_state(x0x_home: &Path, label: &str) {
    let dir = x0x_home.join("harnesses").join(label);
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
    std::fs::write(
        dir.join("state.json"),
        serde_json::to_vec_pretty(&state).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("rider.token"), "test-rider-token\n").unwrap();
    let peers: HashMap<&str, Value> = HashMap::new();
    std::fs::write(
        x0x_home.join("harnesses").join("peers.json"),
        serde_json::to_vec_pretty(&json!({ "peers": peers })).unwrap(),
    )
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn live_harness_setup_hook_timeout_preserves_unread_and_acks_next_run() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let x0x_home = temp.path().join("x0x-home");
    let bin_dir = temp.path().join("bin");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&x0x_home).unwrap();
    std::fs::create_dir_all(&bin_dir).unwrap();

    let fake_claude = bin_dir.join("claude");
    std::fs::write(&fake_claude, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&fake_claude, std::fs::Permissions::from_mode(0o755)).unwrap();

    let claude_settings = home.join(".claude/settings.json");
    std::fs::create_dir_all(claude_settings.parent().unwrap()).unwrap();
    let original_settings = "{\n  \"theme\": \"dark\"\n}\n";
    std::fs::write(&claude_settings, original_settings).unwrap();
    let user_bak = PathBuf::from(format!("{}.bak", claude_settings.display()));
    std::fs::write(&user_bak, "user-owned-backup\n").unwrap();

    let setup_out = tokio::process::Command::new(bin_path())
        .args(["harness", "setup"])
        .env("HOME", &home)
        .env("PATH", &bin_dir)
        .env("X0X_HOME", &x0x_home)
        .output()
        .await
        .expect("run x0x harness setup");
    assert!(
        setup_out.status.success(),
        "setup failed: {}",
        String::from_utf8_lossy(&setup_out.stderr)
    );

    assert_eq!(
        std::fs::read_to_string(format!("{}.x0x.bak", claude_settings.display())).unwrap(),
        original_settings
    );
    assert_eq!(
        std::fs::read_to_string(&user_bak).unwrap(),
        "user-owned-backup\n"
    );
    let host_has = |bin: &str| {
        Path::new("/opt/homebrew/bin").join(bin).exists()
            || Path::new("/usr/local/bin").join(bin).exists()
    };
    if !host_has("gemini") {
        assert!(!home.join(".gemini/settings.json").exists());
    }
    if !host_has("grok") {
        assert!(!home.join(".grok/hooks/x0x-harness.json").exists());
    }
    if !host_has("agy") && !Path::new("/Applications/Antigravity.app").exists() {
        assert!(!home.join(".gemini/config/hooks.json").exists());
    }

    let parsed: Value =
        serde_json::from_str(&std::fs::read_to_string(&claude_settings).unwrap()).unwrap();
    let session_cmd = parsed["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .to_string();
    let prompt_cmd = parsed["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .to_string();
    let canonical_bin = PathBuf::from(bin_path())
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(bin_path()));
    assert!(
        session_cmd.contains(&canonical_bin.to_string_lossy().to_string())
            || session_cmd.contains(bin_path()),
        "expected absolute binary path in hook command: {session_cmd}"
    );

    write_enrolled_rider_state(&x0x_home, "claude");
    let state = Arc::new(Mutex::new(MockInboxState {
        cursor: 0,
        delay_ms: 0,
        items: vec![json!({
            "id": 1,
            "is_self": false,
            "same_owner": true,
            "body_b64": BASE64.encode("live-msg-1"),
            "rider_provenance": {"sub_agent_id": "aa".repeat(32)}
        })],
    }));
    let (base_url, shutdown) = spawn_mock_rider_server(Arc::clone(&state)).await;
    let host_port = base_url.strip_prefix("http://").unwrap();
    let xdg_data = temp.path().join("xdg-data");
    for data_root in [
        xdg_data.join("x0x"),
        home.join("Library/Application Support/x0x"),
    ] {
        std::fs::create_dir_all(&data_root).unwrap();
        std::fs::write(data_root.join("api.port"), format!("{host_port}\n")).unwrap();
    }

    let run1 = tokio::process::Command::new("/bin/sh")
        .args(["-c", &session_cmd])
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("PATH", "/usr/bin:/bin")
        .env("X0X_HOME", &x0x_home)
        .output()
        .await
        .expect("run SessionStart hook");
    assert!(
        run1.status.success(),
        "SessionStart hook failed: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let run1_json: Value = serde_json::from_slice(&run1.stdout).unwrap();
    assert_eq!(
        run1_json["hookSpecificOutput"]["hookEventName"].as_str(),
        Some("SessionStart")
    );
    let ctx1 = run1_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx1.contains("live-msg-1"), "{ctx1}");
    assert_eq!(state.lock().unwrap().cursor, 0);

    {
        let mut guard = state.lock().unwrap();
        guard.delay_ms = 800;
        guard.items.push(json!({
            "id": 2,
            "is_self": false,
            "same_owner": true,
            "body_b64": BASE64.encode("live-msg-2"),
            "rider_provenance": {"sub_agent_id": "aa".repeat(32)}
        }));
    }
    let exec_prompt_cmd = format!("exec {prompt_cmd}");
    let mut timed_cmd = tokio::process::Command::new("/bin/sh");
    timed_cmd
        .args(["-c", &exec_prompt_cmd])
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("PATH", "/usr/bin:/bin")
        .env("X0X_HOME", &x0x_home)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let timed_result = tokio::time::timeout(Duration::from_millis(120), timed_cmd.output()).await;
    match timed_result {
        Err(_) => {}
        Ok(Ok(out)) => panic!(
            "expected hook command to time out, exited {:?} cmd={prompt_cmd:?} stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Ok(Err(e)) => panic!("failed to spawn hook command: {e}"),
    }
    assert!(
        state.lock().unwrap().cursor <= 1,
        "timed-out hook must never ack unshown message 2"
    );

    state.lock().unwrap().delay_ms = 0;
    let run2 = tokio::process::Command::new("/bin/sh")
        .args(["-c", &prompt_cmd])
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("PATH", "/usr/bin:/bin")
        .env("X0X_HOME", &x0x_home)
        .output()
        .await
        .expect("run UserPromptSubmit hook");
    assert!(
        run2.status.success(),
        "UserPromptSubmit hook failed: {}",
        String::from_utf8_lossy(&run2.stderr)
    );
    let run2_json: Value = serde_json::from_slice(&run2.stdout).unwrap();
    assert_eq!(
        run2_json["hookSpecificOutput"]["hookEventName"].as_str(),
        Some("UserPromptSubmit")
    );
    let ctx2 = run2_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(!ctx2.contains("live-msg-1"), "{ctx2}");
    assert!(ctx2.contains("live-msg-2"), "{ctx2}");
    assert_eq!(state.lock().unwrap().cursor, 1);

    state.lock().unwrap().items.push(json!({
        "id": 3,
        "is_self": false,
        "same_owner": true,
        "body_b64": BASE64.encode("live-msg-3"),
        "rider_provenance": {"sub_agent_id": "aa".repeat(32)}
    }));
    let run3 = tokio::process::Command::new("/bin/sh")
        .args(["-c", &prompt_cmd])
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("PATH", "/usr/bin:/bin")
        .env("X0X_HOME", &x0x_home)
        .output()
        .await
        .expect("run second UserPromptSubmit hook");
    assert!(
        run3.status.success(),
        "UserPromptSubmit hook failed: {}",
        String::from_utf8_lossy(&run3.stderr)
    );
    let run3_json: Value = serde_json::from_slice(&run3.stdout).unwrap();
    let ctx3 = run3_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(!ctx3.contains("live-msg-2"), "{ctx3}");
    assert!(ctx3.contains("live-msg-3"), "{ctx3}");
    assert_eq!(state.lock().unwrap().cursor, 2);

    let immediate_out = tokio::process::Command::new(bin_path())
        .args([
            "harness",
            "inbox",
            "--as",
            "claude",
            "--mode",
            "claude",
            "--event",
            "SessionStart",
        ])
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("PATH", &bin_dir)
        .env("X0X_HOME", &x0x_home)
        .output()
        .await
        .expect("run immediate-ack inbox");
    assert!(
        immediate_out.status.success(),
        "immediate-ack inbox failed: {}",
        String::from_utf8_lossy(&immediate_out.stderr)
    );
    let imm_json: Value = serde_json::from_slice(&immediate_out.stdout).unwrap();
    assert!(imm_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("live-msg-3"));
    assert_eq!(state.lock().unwrap().cursor, 3);
    assert!(!x0x_home.join("harnesses/claude/pending-ack.json").exists());

    let remove_out = tokio::process::Command::new(bin_path())
        .args(["harness", "setup", "--remove"])
        .env("HOME", &home)
        .env("PATH", &bin_dir)
        .env("X0X_HOME", &x0x_home)
        .output()
        .await
        .expect("run x0x harness setup --remove");
    assert!(
        remove_out.status.success(),
        "setup --remove failed: {}",
        String::from_utf8_lossy(&remove_out.stderr)
    );
    let after_remove: Value =
        serde_json::from_str(&std::fs::read_to_string(&claude_settings).unwrap()).unwrap();
    assert_eq!(after_remove, json!({ "theme": "dark" }));
    assert!(!PathBuf::from(format!("{}.x0x.bak", claude_settings.display())).exists());
    assert_eq!(
        std::fs::read_to_string(&user_bak).unwrap(),
        "user-owned-backup\n"
    );

    let _ = shutdown.send(());
}
