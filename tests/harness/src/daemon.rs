//! Shared x0xd launcher for daemon integration tests.
//!
//! Starts a fresh daemon per test with an isolated temp data dir, a unique
//! instance-scoped identity dir, and update checks disabled for determinism.

#![allow(clippy::expect_used, clippy::panic)]

use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::LazyLock;
use std::time::Duration;
use tempfile::TempDir;

/// A private gossip-plane id shared by every fixture in this test process
/// (#337). Nextest runs each test in its own process, so this is effectively
/// per-test: fixtures a single test starts share a plane and can connect, while
/// other tests and ambient daemons are isolated. Computed once per process.
fn process_gossip_plane_id() -> &'static str {
    static PLANE_ID: LazyLock<String> =
        LazyLock::new(|| format!("x0x-test-{}", rand::random::<u32>()));
    PLANE_ID.as_str()
}

/// The hermeticity line every fixture daemon gets (#417).
///
/// An unset `mdns_enabled` resolves to `true` — the production default — which
/// leaves the fixture advertising and browsing on the LAN and AUTO-CONNECTING
/// to whatever it finds, including a live `x0xd` on the developer's own machine.
/// That is the #417 defect: test daemons join the prod mesh, inflate real
/// announce volume, and make co-located test runs fail non-deterministically.
/// The private plane above is NOT sufficient on its own — `network_id` only
/// *namespaces* mDNS.
///
/// Returns `""` when the caller already set the key, so a test that deliberately
/// exercises mDNS can opt back in; a duplicate TOML key is a parse error. This
/// is duplicated in `cluster.rs` because integration tests `#[path]`-include
/// each harness module on its own, with no shared crate root between them.
fn hermetic_mdns_line(extra_config: &str) -> &'static str {
    let caller_set_it = extra_config
        .lines()
        .any(|l| l.trim_start().starts_with("mdns_enabled"));
    if caller_set_it {
        ""
    } else {
        "mdns_enabled = false\n"
    }
}

const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Per-test x0xd daemon fixture.
pub struct DaemonFixture {
    process: Child,
    api_addr: String,
    api_token: String,
    tempdir: TempDir,
    identity_dir: PathBuf,
    /// Child stderr, retained only when the test asked for it.
    stderr_log: Option<PathBuf>,
    startup_timeout: Duration,
}

#[allow(dead_code)]
impl DaemonFixture {
    /// Start a daemon with a unique instance name derived from `prefix`.
    pub async fn start(prefix: &str) -> Self {
        Self::start_with_config(prefix, "").await
    }

    /// Start a daemon and keep its stderr in the data dir.
    ///
    /// `sigterm_exits_within_bounded_deadline` reads that log on failure. Other
    /// tests keep the null stderr of [`Self::start`].
    pub async fn start_retaining_child_stderr(prefix: &str) -> Self {
        Self::start_inner(prefix, "", true, STARTUP_TIMEOUT).await
    }

    /// Start a daemon with extra TOML config appended to the generated config.
    pub async fn start_with_config(prefix: &str, extra_config: &str) -> Self {
        Self::start_inner(prefix, extra_config, false, STARTUP_TIMEOUT).await
    }

    /// Start a daemon that may take up to `startup_timeout` to write its port
    /// file, and as long again to answer `/health`.
    pub async fn start_with_startup_timeout(prefix: &str, startup_timeout: Duration) -> Self {
        Self::start_inner(prefix, "", false, startup_timeout).await
    }

    async fn start_inner(
        prefix: &str,
        extra_config: &str,
        retain_stderr: bool,
        startup_timeout: Duration,
    ) -> Self {
        let name = format!("{prefix}-{}", rand::random::<u32>());
        let binary = find_x0xd_binary();
        assert!(binary.exists(), "Build x0xd first: cargo build --bin x0xd");

        let tempdir = TempDir::new().expect("temp dir");
        let config_path = tempdir.path().join("config.toml");
        // Base keys; `bootstrap_peers` is suppressed when `extra_config`
        // already supplies one to avoid TOML duplicate-key parse errors.
        let extra_has_bootstrap = extra_config
            .lines()
            .any(|l| l.trim_start().starts_with("bootstrap_peers"));
        let bootstrap_line = if extra_has_bootstrap {
            ""
        } else {
            "bootstrap_peers = []\n"
        };
        // Hermetic gossip plane (#337): an unset `network_id` resolves to the
        // PROD plane, which namespaces ant-quic's mDNS — so a fixture advertises
        // on the prod plane's LAN discovery and auto-connects to any live x0xd
        // on the machine (e.g. a running app daemon). Give fixtures a private
        // plane unless the caller set one.
        //
        // The plane is per-PROCESS, not per-fixture: nextest runs each test in
        // its own process, so all fixtures a single test starts share one plane
        // and can still discover/connect to each other (e.g. bob as alice's
        // bootstrap peer), while a different test process and any ambient daemon
        // stay on different planes. A per-fixture plane would wrongly isolate the
        // two daemons of a pairing test from each other. Same suppression shape
        // as `bootstrap_peers` above: a duplicate TOML key is a parse error, and
        // this lets a caller override the plane deliberately.
        let extra_has_network_id = extra_config
            .lines()
            .any(|l| l.trim_start().starts_with("network_id"));
        let network_line = if extra_has_network_id {
            String::new()
        } else {
            format!("network_id = \"{}\"\n", process_gossip_plane_id())
        };
        // #417: hermetic by default — a private plane namespaces mDNS but does
        // not stop the fixture advertising on the LAN, so turn mDNS off outright.
        let mdns_line = hermetic_mdns_line(extra_config);
        // #609: identity must be FIXTURE-OWNED, not home-derived. Without an
        // explicit `identity_dir` the daemon resolves identity from the
        // instance name — `$HOME/.x0x-<name>` — so the fixture daemon READS
        // AND WRITES key material under whichever home the test process
        // inherited (the real one under plain `cargo test`; the nextest
        // wrapper's scratch only by accident of env). An explicit dir inside
        // the fixture tempdir makes isolation hold by construction, runner
        // or no runner, and the assert below fails loudly if the daemon ever
        // stops honouring it.
        let identity_dir = tempdir.path().join("identity");
        let mut config = format!(
            "bind_address = \"0.0.0.0:0\"\napi_address = \"127.0.0.1:0\"\ndata_dir = \"{}\"\nidentity_dir = \"{}\"\nlog_level = \"warn\"\n{}{}{}instance_name = \"{}\"\n",
            tempdir.path().display(),
            identity_dir.display(),
            bootstrap_line,
            network_line,
            mdns_line,
            name,
        );
        if !extra_config.trim().is_empty() {
            config.push_str(extra_config);
            if !extra_config.ends_with('\n') {
                config.push('\n');
            }
        }
        std::fs::write(&config_path, config).expect("write config");

        let stderr_log = retain_stderr.then(|| tempdir.path().join("child-stderr.log"));
        let process = spawn_x0xd(&binary, &config_path, stderr_log.as_deref());

        let mut fixture = Self {
            process,
            api_addr: String::new(),
            api_token: String::new(),
            tempdir,
            identity_dir,
            stderr_log,
            startup_timeout,
        };

        fixture.wait_for_startup().await;

        // #609 hermeticity gate: the daemon must keep its identity inside
        // the fixture tempdir and must NOT have fallen back to the
        // instance-name path under the process's home (the leak this
        // guards against wrote real key files into the operator's home;
        // thousands of stale ~/.x0x-<name> dirs were found in the wild).
        assert!(
            fixture.identity_dir.join("machine.key").exists(),
            "#609: fixture daemon did not place its identity in the fixture-owned dir {}",
            fixture.identity_dir.display()
        );
        let leaked = dirs::home_dir().map(|h| h.join(format!(".x0x-{name}")));
        assert!(
            leaked.as_ref().is_none_or(|p| !p.exists()),
            "#609: fixture daemon leaked identity to the home-derived instance dir {}",
            leaked.map_or_else(|| "<none>".to_string(), |p| p.display().to_string())
        );
        fixture
    }

    async fn wait_for_startup(&mut self) {
        let port_file = self.port_file();
        let deadline = tokio::time::Instant::now() + self.startup_timeout;
        self.api_addr = loop {
            if tokio::time::Instant::now() > deadline {
                self.panic_with_child_stderr("Timeout waiting for port file");
            }
            if let Ok(addr) = std::fs::read_to_string(&port_file) {
                let trimmed = addr.trim();
                if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
                    break addr.to_string();
                }
                if let Ok(port) = trimmed.parse::<u16>() {
                    break format!("127.0.0.1:{port}");
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };

        let client = reqwest::Client::new();
        let deadline = tokio::time::Instant::now() + self.startup_timeout;
        loop {
            if tokio::time::Instant::now() > deadline {
                self.panic_with_child_stderr("Timeout waiting for health");
            }
            if let Ok(resp) = client
                .get(format!("http://{}/health", self.api_addr))
                .send()
                .await
            {
                if resp.status().is_success() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        let token_file = self.token_file();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        self.api_token = loop {
            if let Ok(token) = std::fs::read_to_string(&token_file) {
                let token = token.trim().to_string();
                if !token.is_empty() {
                    break token;
                }
            }
            if tokio::time::Instant::now() > deadline {
                self.panic_with_child_stderr("Timeout waiting for api-token file");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
    }

    /// Full HTTP URL for `path`.
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.api_addr, path)
    }

    /// Exchange the durable API token for a short-lived browser session token
    /// (#127 / WS1.6). Session tokens are the only kind accepted via `?token=`
    /// query strings on WS/SSE endpoints.
    pub async fn session_token(&self) -> String {
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("http://{}/auth/session", self.api_addr))
            .header(AUTHORIZATION, self.auth_header())
            .send()
            .await
            .expect("POST /auth/session failed");
        let json: serde_json::Value = resp.json().await.expect("/auth/session response json");
        json["session_token"]
            .as_str()
            .expect("session_token field")
            .to_string()
    }

    /// Full WS URL for `path` with a short-lived session `?token=` attached
    /// (#127 / WS1.6). The durable API token is no longer accepted in query
    /// strings, so the WS handshake must use a session token.
    pub async fn ws_url(&self, path: &str) -> String {
        let session = self.session_token().await;
        format!("ws://{}{}?token={session}", self.api_addr, path)
    }

    /// Bearer token header value as a string.
    pub fn auth_header(&self) -> String {
        format!("Bearer {}", self.api_token)
    }

    /// Authenticated reqwest client with a configurable timeout.
    pub fn authed_client(&self, timeout: Duration) -> reqwest::Client {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&self.auth_header()).expect("valid bearer header"),
        );
        reqwest::Client::builder()
            .timeout(timeout)
            .default_headers(headers)
            .build()
            .expect("build authenticated client")
    }

    /// Unauthenticated reqwest client with a configurable timeout.
    pub fn client(timeout: Duration) -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .expect("build client")
    }

    /// API address written by x0xd (host:port).
    pub fn api_addr(&self) -> &str {
        &self.api_addr
    }

    /// Raw API token.
    pub fn api_token(&self) -> &str {
        &self.api_token
    }

    /// `<data_dir>/api.port` path.
    pub fn port_file(&self) -> PathBuf {
        self.tempdir.path().join("api.port")
    }

    /// `<data_dir>/api-token` path.
    pub fn token_file(&self) -> PathBuf {
        self.tempdir.path().join("api-token")
    }

    /// Temp data dir used for this daemon.
    pub fn data_dir(&self) -> &Path {
        self.tempdir.path()
    }

    /// PID of the daemon child process (black-hole / signal tests, #368).
    pub fn pid(&self) -> u32 {
        self.process.id()
    }

    /// Poll child process exit status.
    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.process.try_wait()
    }

    /// Child stderr captured for this daemon, or empty when it was discarded.
    pub fn child_stderr(&self) -> String {
        self.stderr_log
            .as_ref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .unwrap_or_default()
    }

    /// `<data_dir>/config.toml` path. A test may edit it before [`Self::restart`].
    pub fn config_path(&self) -> PathBuf {
        self.tempdir.path().join("config.toml")
    }

    /// Kill the daemon (SIGKILL, no clean shutdown) and leave its data and
    /// identity in place. [`Self::restart`] starts it again.
    pub fn kill(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }

    /// Kill the daemon if it runs, then start it again on the same config,
    /// data dir and identity. The API port and token are read again.
    pub async fn restart(&mut self) {
        self.kill();
        // A stale port file would point the startup wait at the old port.
        let _ = std::fs::remove_file(self.port_file());
        self.process = spawn_x0xd(
            &find_x0xd_binary(),
            &self.config_path(),
            self.stderr_log.as_deref(),
        );
        self.wait_for_startup().await;
    }

    fn panic_with_child_stderr(&self, message: &str) -> ! {
        let log = self.child_stderr();
        if log.is_empty() {
            panic!("{message}");
        }
        panic!("{message}\n--- child stderr ---\n{log}");
    }
}

impl Drop for DaemonFixture {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.identity_dir);
    }
}

/// Spawn x0xd on `config_path`. `stderr_log`, when set, is appended to.
/// `--no-hard-coded-bootstrap` keeps the built-in seeds out even if a
/// config ever omits `bootstrap_peers`.
fn spawn_x0xd(binary: &Path, config_path: &Path, stderr_log: Option<&Path>) -> Child {
    let mut process_cmd = Command::new(binary);
    process_cmd
        .arg("--config")
        .arg(config_path)
        .arg("--skip-update-check")
        .arg("--no-hard-coded-bootstrap")
        .env("X0X_TEST_ISOLATION", "1")
        .stdout(Stdio::null());
    if let Some(path) = stderr_log {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("open child stderr log");
        process_cmd.stderr(Stdio::from(file));
    } else {
        process_cmd.stderr(Stdio::null());
    }
    // `Command` inherits the parent environment by default, so `RUST_LOG`
    // and `X0X_LOG_DIR` set in the test parent's env reach the daemon
    // without explicit forwarding. The single non-redundant behavior
    // here is the `X0X_TEST_LOG_DIR` alias: when set, map it to the
    // daemon's actual log-dir env var so test scripts don't need to
    // know the daemon's variable name. When neither is set, the
    // daemon behaves exactly as before.
    if let Some(v) = std::env::var_os("X0X_TEST_LOG_DIR") {
        process_cmd.env("X0X_LOG_DIR", v);
    }
    process_cmd.spawn().expect("Failed to start x0xd")
}

fn find_x0xd_binary() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cargo_test_binary = option_env!("CARGO_BIN_EXE_x0xd").map(PathBuf::from);
    let current_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let mut candidates = Vec::new();
    if let Some(path) = cargo_test_binary {
        candidates.push(path);
    }
    candidates.extend([
        manifest_dir.join("target/release/x0xd"),
        manifest_dir.join("../../target/release/x0xd"),
        current_dir.join("target/release/x0xd"),
        manifest_dir.join("target/debug/x0xd"),
        manifest_dir.join("../../target/debug/x0xd"),
        current_dir.join("target/debug/x0xd"),
    ]);

    for candidate in candidates {
        if candidate.exists() {
            return candidate;
        }
    }

    manifest_dir.join("target/release/x0xd")
}
