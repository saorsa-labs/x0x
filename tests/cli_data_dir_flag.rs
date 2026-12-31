#![allow(clippy::expect_used, clippy::panic)]
#![cfg(unix)]

//! H3: global `--data-dir <path>` CLI flag tests.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const DEFAULT_TOKEN: &str = "default-data-dir-token-h3";
const CUSTOM_TOKEN: &str = "custom-data-dir-token-h3";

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
    fn start(expected_tag: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().expect("mock addr").to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                serve(stream, expected_tag, &sink);
            }
        });
        Self { addr, seen }
    }

    fn attach_unix_socket(
        &self,
        instance_dir: &Path,
        tag: &'static str,
        lock_holder: Option<Arc<Mutex<Option<std::fs::File>>>>,
    ) {
        std::fs::create_dir_all(instance_dir).expect("mkdir instance");
        std::fs::set_permissions(instance_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 instance");
        let sock = instance_dir.join("api.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind mock api.sock");
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let sink = Arc::clone(&self.seen);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let path = serve_io(stream, tag, &sink);
                if path == "/shutdown" {
                    if let Some(ref holder) = lock_holder {
                        if let Ok(mut guard) = holder.lock() {
                            guard.take();
                        }
                    }
                }
            }
        });
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn requests(&self) -> Vec<Seen> {
        self.seen.lock().expect("mock lock").clone()
    }
}

fn serve(stream: TcpStream, tag: &str, sink: &Mutex<Vec<Seen>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = serve_io(stream, tag, sink);
}

fn serve_io<S: Read + Write>(mut stream: S, tag: &str, sink: &Mutex<Vec<Seen>>) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break Some(pos + 4);
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let header_bytes = header_end.map_or(buf.as_slice(), |end| &buf[..end]);
    let text = String::from_utf8_lossy(header_bytes);
    let mut lines = text.split("\r\n");
    let path = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("")
        .to_string();
    let mut auth = None;
    let mut content_length = 0usize;
    for line in lines.take_while(|l| !l.is_empty()) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("authorization") {
                auth = Some(v.trim().to_string());
            } else if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    if let Some(end) = header_end {
        let target = end.saturating_add(content_length);
        while buf.len() < target {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    }
    if header_end.is_none() || path.is_empty() {
        return String::new();
    }
    sink.lock().expect("mock lock").push(Seen {
        path: path.clone(),
        auth,
    });
    let body = match path.as_str() {
        "/agent/user-id" => format!(
            "{{\"ok\":true,\"user_id\":\"{}\",\"created\":true,\"requires_restart\":false}}",
            "aa".repeat(32)
        ),
        _ => format!("{{\"ok\":true,\"status\":\"ok\",\"agent_id\":\"{tag}\"}}"),
    };
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
    path
}

struct Scratch {
    _dir: tempfile::TempDir,
    home: PathBuf,
    data_base: PathBuf,
    x0x_home: PathBuf,
    custom_data_dir: PathBuf,
}

impl Scratch {
    fn new(default_addr: &str, custom_addr: &str) -> Self {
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
        let default_instance = data_base.join("x0x");
        std::fs::create_dir_all(&default_instance).expect("mkdir default");
        std::fs::set_permissions(&default_instance, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 default");
        std::fs::write(
            default_instance.join("api.port"),
            format!("{default_addr}\n"),
        )
        .expect("write default port");
        std::fs::write(
            default_instance.join("api-token"),
            format!("{DEFAULT_TOKEN}\n"),
        )
        .expect("write default token");

        let x0x_home = dir.path().join("x0x-home-env");
        std::fs::create_dir_all(&x0x_home).expect("mkdir x0x_home");
        std::fs::set_permissions(&x0x_home, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 x0x_home");

        let custom_data_dir = dir.path().join("node-custom-data");
        std::fs::create_dir_all(&custom_data_dir).expect("mkdir custom");
        std::fs::set_permissions(&custom_data_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 custom");
        std::fs::write(custom_data_dir.join("api.port"), format!("{custom_addr}\n"))
            .expect("write custom port");
        std::fs::write(
            custom_data_dir.join("api-token"),
            format!("{CUSTOM_TOKEN}\n"),
        )
        .expect("write custom token");

        Self {
            _dir: dir,
            home,
            data_base,
            x0x_home,
            custom_data_dir,
        }
    }

    fn run(&self, args: &[&str], set_x0x_home: bool) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_x0x"));
        cmd.env_clear()
            .env("HOME", &self.home)
            .env("XDG_DATA_HOME", &self.data_base)
            .env("TMPDIR", &self.home)
            .env("NO_PROXY", "*")
            .env("no_proxy", "*")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if set_x0x_home {
            cmd.env("X0X_HOME", &self.x0x_home);
        }
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        cmd.args(args)
            .spawn()
            .expect("spawn x0x")
            .wait_with_output()
            .expect("wait x0x")
    }
}

#[test]
fn data_dir_flag_selects_daemon_directory_and_token() {
    let default_mock = Mock::start("default-daemon");
    let custom_mock = Mock::start("custom-daemon");
    let scratch = Scratch::new(&default_mock.addr, &custom_mock.addr);
    default_mock.attach_unix_socket(&scratch.data_base.join("x0x"), "default-daemon", None);
    custom_mock.attach_unix_socket(&scratch.custom_data_dir, "custom-daemon", None);
    let custom = scratch.custom_data_dir.to_string_lossy().to_string();

    let out_default = scratch.run(&["--json", "agent"], true);
    assert!(
        out_default.status.success(),
        "{}",
        String::from_utf8_lossy(&out_default.stderr)
    );
    let body_default: serde_json::Value =
        serde_json::from_slice(&out_default.stdout).expect("parse default json");
    assert_eq!(body_default["agent_id"], "default-daemon");
    assert!(default_mock.requests().iter().any(
        |s| s.path == "/agent" && s.auth.as_deref() == Some(&format!("Bearer {DEFAULT_TOKEN}"))
    ));

    let out_custom = scratch.run(&["--data-dir", &custom, "--json", "agent"], true);
    assert!(
        out_custom.status.success(),
        "{}",
        String::from_utf8_lossy(&out_custom.stderr)
    );
    let body_custom: serde_json::Value =
        serde_json::from_slice(&out_custom.stdout).expect("parse custom json");
    assert_eq!(body_custom["agent_id"], "custom-daemon");
    assert!(custom_mock.requests().iter().any(
        |s| s.path == "/agent" && s.auth.as_deref() == Some(&format!("Bearer {CUSTOM_TOKEN}"))
    ));
}

#[test]
fn data_dir_flag_precedence_for_local_data_over_x0x_home_and_default() {
    let default_mock = Mock::start("default-daemon");
    let custom_mock = Mock::start("custom-daemon");
    let scratch = Scratch::new(&default_mock.addr, &custom_mock.addr);
    let custom = scratch.custom_data_dir.to_string_lossy().to_string();
    let agent_a = "11".repeat(32);
    let agent_b = "22".repeat(32);
    let agent_c = "33".repeat(32);

    let out = scratch.run(
        &["--data-dir", &custom, "alias", "add", "from-flag", &agent_a],
        true,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(scratch.custom_data_dir.join("aliases.json").is_file());
    assert!(!scratch.x0x_home.join("aliases.json").exists());
    assert!(!scratch.data_base.join("x0x").join("aliases.json").exists());

    let out = scratch.run(&["alias", "add", "from-env", &agent_b], true);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(scratch.x0x_home.join("aliases.json").is_file());
    assert!(!scratch.data_base.join("x0x").join("aliases.json").exists());

    let out = scratch.run(&["alias", "add", "from-default", &agent_c], false);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(scratch.data_base.join("x0x").join("aliases.json").is_file());

    let list_custom = scratch.run(&["--data-dir", &custom, "--json", "alias", "list"], true);
    assert!(list_custom.status.success());
    let text = String::from_utf8_lossy(&list_custom.stdout);
    assert!(text.contains("from-flag"), "{text}");
    assert!(!text.contains("from-env"), "{text}");
    assert!(!text.contains("from-default"), "{text}");
}

#[test]
fn data_dir_with_api_override_preserves_token_isolation_and_rejects_empty() {
    let default_mock = Mock::start("default-daemon");
    let custom_mock = Mock::start("custom-daemon");
    let scratch = Scratch::new(&default_mock.addr, &custom_mock.addr);
    let custom = scratch.custom_data_dir.to_string_lossy().to_string();
    let api_url = custom_mock.url();

    // --api + --data-dir must NOT send custom/api-token (#2437).
    let out = scratch.run(
        &["--data-dir", &custom, "--api", &api_url, "--json", "health"],
        true,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        custom_mock.requests().iter().all(|s| s.auth.is_none()),
        "local api-token must never be attached when --api is set: {:?}",
        custom_mock.requests()
    );

    let empty_out = scratch.run(&["--data-dir", "", "--json", "health"], true);
    assert!(!empty_out.status.success());
    let stderr = String::from_utf8_lossy(&empty_out.stderr);
    assert!(stderr.contains("--data-dir"), "{stderr}");
}

#[test]
fn data_dir_refused_by_supervisor_and_destructive_commands() {
    let default_mock = Mock::start("default-daemon");
    let custom_mock = Mock::start("custom-daemon");
    let scratch = Scratch::new(&default_mock.addr, &custom_mock.addr);
    let custom = scratch.custom_data_dir.to_string_lossy().to_string();

    let start_out = scratch.run(&["--data-dir", &custom, "start"], true);
    assert!(
        !start_out.status.success(),
        "expected failure for start --data-dir, stdout={}",
        String::from_utf8_lossy(&start_out.stdout)
    );
    let start_stderr = String::from_utf8_lossy(&start_out.stderr);
    assert!(start_stderr.contains("--data-dir"), "{start_stderr}");
    assert!(
        start_stderr.contains("x0xd --config") && start_stderr.contains("data_dir"),
        "start refusal must advise configuring data_dir with x0xd --config: {start_stderr}"
    );
    assert!(
        !start_stderr.contains("x0xd --data-dir"),
        "start refusal must not suggest nonexistent x0xd --data-dir flag: {start_stderr}"
    );

    let cases: &[&[&str]] = &[
        &["--data-dir", &custom, "stop", "--for-good"],
        &["--data-dir", &custom, "restart"],
        &["--data-dir", &custom, "autostart"],
        &["--data-dir", &custom, "instances"],
        &["--data-dir", &custom, "purge"],
        &["--data-dir", &custom, "uninstall"],
        &["--data-dir", &custom, "owner", "unlink"],
        &["--data-dir", &custom, "ai", "models", "list"],
        &["--data-dir", &custom, "plugin", "list"],
        &["--data-dir", &custom, "voice", "status"],
        &[
            "--data-dir",
            &custom,
            "identity",
            "rebuild-revocation-store",
            "--carrier",
            "v1",
            "--empty",
            "--confirm-empty",
        ],
    ];

    for args in cases {
        let out = scratch.run(args, true);
        assert!(
            !out.status.success(),
            "expected failure for {args:?}, stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--data-dir"),
            "expected --data-dir explanation for {args:?}, got: {stderr}"
        );
    }

    assert!(
        default_mock.requests().is_empty(),
        "refused --data-dir commands must never touch default daemon: {:?}",
        default_mock.requests()
    );
    assert!(
        custom_mock.requests().is_empty(),
        "refused --data-dir commands must not send requests: {:?}",
        custom_mock.requests()
    );
}

#[test]
fn data_dir_targets_custom_daemon_for_stop_doctor_and_user_id_create() {
    let default_mock = Mock::start("default-daemon");
    let custom_mock = Mock::start("custom-daemon");
    let scratch = Scratch::new(&default_mock.addr, &custom_mock.addr);
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(scratch.custom_data_dir.join("instance.lock"))
        .expect("open lock");
    lock_file.lock().expect("lock");
    let lock_holder = Arc::new(Mutex::new(Some(lock_file)));
    default_mock.attach_unix_socket(&scratch.data_base.join("x0x"), "default-daemon", None);
    custom_mock.attach_unix_socket(
        &scratch.custom_data_dir,
        "custom-daemon",
        Some(Arc::clone(&lock_holder)),
    );
    let custom = scratch.custom_data_dir.to_string_lossy().to_string();

    let stop_out = scratch.run(&["--data-dir", &custom, "stop"], true);
    assert!(
        stop_out.status.success(),
        "{}",
        String::from_utf8_lossy(&stop_out.stderr)
    );
    assert!(custom_mock.requests().iter().any(|s| {
        s.path == "/shutdown" && s.auth.as_deref() == Some(&format!("Bearer {CUSTOM_TOKEN}"))
    }));
    assert!(
        default_mock.requests().is_empty(),
        "stop with --data-dir must not contact default daemon"
    );

    let doctor_out = scratch.run(&["--data-dir", &custom, "--json", "doctor"], true);
    assert!(
        !doctor_out.stdout.is_empty(),
        "doctor --json must emit summary: stderr={}",
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    assert!(
        custom_mock.requests().iter().any(|s| {
            s.path == "/health?detail=redacted"
                && s.auth.as_deref() == Some(&format!("Bearer {CUSTOM_TOKEN}"))
        }),
        "expected doctor /health?detail=redacted request to custom daemon, got: {:?}",
        custom_mock.requests()
    );
    assert!(
        default_mock.requests().is_empty(),
        "doctor with --data-dir must not contact default daemon"
    );

    let _ = std::fs::remove_file(scratch.data_base.join("x0x").join("api.port"));
    let uid_out = scratch.run(
        &["--data-dir", &custom, "--json", "user-id", "create"],
        true,
    );
    assert!(
        uid_out.status.success(),
        "{}",
        String::from_utf8_lossy(&uid_out.stderr)
    );
    assert!(custom_mock.requests().iter().any(|s| {
        s.path == "/agent/user-id" && s.auth.as_deref() == Some(&format!("Bearer {CUSTOM_TOKEN}"))
    }));
    assert!(
        default_mock.requests().is_empty(),
        "user-id create with --data-dir must not contact default daemon"
    );
}

#[test]
fn data_dir_live_default_daemon_blocks_adopt_and_create_when_override_stopped() {
    let default_mock = Mock::start("default-daemon");
    let custom_mock = Mock::start("custom-daemon");
    let scratch = Scratch::new(&default_mock.addr, &custom_mock.addr);
    let stopped_dir = scratch.home.join("stopped-override");
    let stopped = stopped_dir.to_string_lossy().to_string();
    let custom = scratch.custom_data_dir.to_string_lossy().to_string();

    let source_key = scratch.home.join("other-user.key");
    let source_key_arg = source_key.to_string_lossy().to_string();
    let gen_source = scratch.run(&["user-id", "create", &source_key_arg], true);
    assert!(
        gen_source.status.success(),
        "{}",
        String::from_utf8_lossy(&gen_source.stderr)
    );
    let source_bytes = std::fs::read(&source_key).expect("read source key");

    let create_out = scratch.run(
        &["--data-dir", &stopped, "--json", "user-id", "create"],
        true,
    );
    assert!(
        !create_out.status.success(),
        "user-id create with live default daemon and stopped --data-dir must fail: stdout={}",
        String::from_utf8_lossy(&create_out.stdout)
    );
    let create_stderr = String::from_utf8_lossy(&create_out.stderr);
    assert!(create_stderr.contains("x0x stop"), "{create_stderr}");
    assert!(
        !scratch.x0x_home.join("user.key").exists(),
        "must not write user.key locally while default daemon is live"
    );
    assert!(
        default_mock.requests().is_empty(),
        "must not hit default daemon when --data-dir targets stopped dir"
    );

    let default_port_file = scratch.data_base.join("x0x").join("api.port");
    let default_port_contents = std::fs::read_to_string(&default_port_file).expect("read port");
    std::fs::remove_file(&default_port_file).expect("remove default port");
    let seed_out = scratch.run(&["user-id", "create"], true);
    assert!(
        seed_out.status.success(),
        "{}",
        String::from_utf8_lossy(&seed_out.stderr)
    );
    let original_key = std::fs::read(scratch.x0x_home.join("user.key")).expect("original key");
    let original_owner =
        std::fs::read(scratch.x0x_home.join("owner.json")).expect("original owner");
    assert_ne!(original_key, source_bytes);

    std::fs::write(&default_port_file, &default_port_contents).expect("restore default port");
    let adopt_stopped_out = scratch.run(
        &[
            "--data-dir",
            &stopped,
            "user-id",
            "adopt",
            &source_key_arg,
            "--yes",
        ],
        true,
    );
    assert!(
        !adopt_stopped_out.status.success(),
        "adopt with live default daemon and stopped --data-dir must fail: stdout={}",
        String::from_utf8_lossy(&adopt_stopped_out.stdout)
    );
    let adopt_stopped_stderr = String::from_utf8_lossy(&adopt_stopped_out.stderr);
    assert!(
        adopt_stopped_stderr.contains("`x0x stop`"),
        "{adopt_stopped_stderr}"
    );
    assert_eq!(
        std::fs::read(scratch.x0x_home.join("user.key")).expect("key unchanged"),
        original_key
    );
    assert_eq!(
        std::fs::read(scratch.x0x_home.join("owner.json")).expect("owner unchanged"),
        original_owner
    );

    std::fs::remove_file(&default_port_file).expect("stop default port");
    let adopt_custom_live_out = scratch.run(
        &[
            "--data-dir",
            &custom,
            "user-id",
            "adopt",
            &source_key_arg,
            "--yes",
        ],
        true,
    );
    assert!(
        !adopt_custom_live_out.status.success(),
        "adopt with live --data-dir daemon must fail: stdout={}",
        String::from_utf8_lossy(&adopt_custom_live_out.stdout)
    );
    let adopt_custom_stderr = String::from_utf8_lossy(&adopt_custom_live_out.stderr);
    assert!(
        adopt_custom_stderr.contains("--data-dir") && adopt_custom_stderr.contains("stop"),
        "recovery hint for live --data-dir daemon must include --data-dir stop: {adopt_custom_stderr}"
    );
    assert_eq!(
        std::fs::read(scratch.x0x_home.join("user.key")).expect("key still unchanged"),
        original_key
    );

    std::fs::remove_file(scratch.custom_data_dir.join("api.port")).expect("stop custom port");
    let adopt_ok = scratch.run(
        &[
            "--data-dir",
            &custom,
            "user-id",
            "adopt",
            &source_key_arg,
            "--yes",
        ],
        true,
    );
    assert!(
        adopt_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&adopt_ok.stderr)
    );
    assert_eq!(
        std::fs::read(scratch.x0x_home.join("user.key")).expect("adopted key"),
        source_bytes
    );
}

#[test]
fn data_dir_refused_by_service_subcommands_without_mutating_instances() {
    let default_mock = Mock::start("default-daemon");
    let custom_mock = Mock::start("custom-daemon");
    let scratch = Scratch::new(&default_mock.addr, &custom_mock.addr);
    let custom = scratch.custom_data_dir.to_string_lossy().to_string();

    let default_reg = scratch.x0x_home.join("mcp-services.json");
    let default_body = serde_json::json!({
        "services": [{
            "url": "https://default.example.com/v1/",
            "metadata_url": "https://default.example.com/.well-known/oauth-protected-resource/v1/"
        }]
    })
    .to_string();
    std::fs::write(&default_reg, &default_body).expect("seed default service registry");

    let named_dir = scratch
        .x0x_home
        .parent()
        .expect("x0x_home parent")
        .join(".x0x-alice");
    std::fs::create_dir_all(&named_dir).expect("mkdir named instance dir");
    std::fs::set_permissions(&named_dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 named instance dir");
    let named_reg = named_dir.join("mcp-services.json");
    let named_body = serde_json::json!({
        "services": [{
            "url": "https://alice.example.com/v1/",
            "metadata_url": "https://alice.example.com/.well-known/oauth-protected-resource/v1/"
        }]
    })
    .to_string();
    std::fs::write(&named_reg, &named_body).expect("seed named service registry");

    let list_default = scratch.run(&["--json", "service", "list"], true);
    assert!(
        list_default.status.success(),
        "{}",
        String::from_utf8_lossy(&list_default.stderr)
    );
    assert!(
        String::from_utf8_lossy(&list_default.stdout).contains("https://default.example.com/v1/")
    );

    let list_named = scratch.run(&["--name", "alice", "--json", "service", "list"], true);
    assert!(
        list_named.status.success(),
        "{}",
        String::from_utf8_lossy(&list_named.stderr)
    );
    assert!(String::from_utf8_lossy(&list_named.stdout).contains("https://alice.example.com/v1/"));

    let refused_cases: &[&[&str]] = &[
        &["--data-dir", &custom, "service", "list"],
        &[
            "--data-dir",
            &custom,
            "service",
            "add",
            "https://new.example.com/v1/",
        ],
        &[
            "--data-dir",
            &custom,
            "service",
            "remove",
            "https://default.example.com/v1/",
        ],
        &["--data-dir", &custom, "--name", "alice", "service", "list"],
        &[
            "--data-dir",
            &custom,
            "--name",
            "alice",
            "service",
            "add",
            "https://new.example.com/v1/",
        ],
        &[
            "--data-dir",
            &custom,
            "--name",
            "alice",
            "service",
            "remove",
            "https://alice.example.com/v1/",
        ],
    ];

    for args in refused_cases {
        let out = scratch.run(args, true);
        assert!(
            !out.status.success(),
            "expected refusal for {args:?}, stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            out.stdout.is_empty(),
            "refused {args:?} must not emit stdout, got: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--data-dir"),
            "expected --data-dir explanation for {args:?}, got: {stderr}"
        );
    }

    assert_eq!(
        std::fs::read_to_string(&default_reg).expect("read default registry"),
        default_body,
        "default service registry must remain unchanged"
    );
    assert_eq!(
        std::fs::read_to_string(&named_reg).expect("read named registry"),
        named_body,
        "named instance service registry must remain unchanged"
    );
    assert!(
        !scratch.custom_data_dir.join("mcp-services.json").exists(),
        "refused service commands must not create mcp-services.json in --data-dir"
    );
}

#[test]
fn data_dir_targets_custom_daemon_for_upgrade_mutations() {
    let default_mock = Mock::start("default-daemon");
    let custom_mock = Mock::start("custom-daemon");
    let scratch = Scratch::new(&default_mock.addr, &custom_mock.addr);
    default_mock.attach_unix_socket(&scratch.data_base.join("x0x"), "default-daemon", None);
    custom_mock.attach_unix_socket(&scratch.custom_data_dir, "custom-daemon", None);
    let custom = scratch.custom_data_dir.to_string_lossy().to_string();

    for (args, expected_path) in [
        (
            vec![
                "--data-dir",
                custom.as_str(),
                "--json",
                "upgrade",
                "--apply",
            ],
            "/upgrade/apply",
        ),
        (
            vec![
                "--data-dir",
                custom.as_str(),
                "--json",
                "upgrade",
                "--clear-hold",
                "0.50.0",
            ],
            "/upgrade/clear-hold?version=0.50.0",
        ),
        (
            vec![
                "--data-dir",
                custom.as_str(),
                "--json",
                "upgrade",
                "--announce",
            ],
            "/upgrade/announce",
        ),
    ] {
        let out = scratch.run(&args, true);
        assert!(
            out.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            custom_mock.requests().iter().any(|s| {
                s.path == expected_path
                    && s.auth.as_deref() == Some(&format!("Bearer {CUSTOM_TOKEN}"))
            }),
            "expected {expected_path} on custom daemon, got: {:?}",
            custom_mock.requests()
        );
    }

    assert!(
        default_mock.requests().is_empty(),
        "upgrade mutations with --data-dir must never contact default daemon: {:?}",
        default_mock.requests()
    );
}
