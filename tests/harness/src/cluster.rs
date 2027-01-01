#![allow(dead_code)]
//! Three-agent daemon orchestration for integration tests.
//!
//! Provides `AgentCluster` which manages 3 x0xd daemon processes
//! (alice, bob, charlie) with mutual discovery for multi-agent testing.

use std::net::{TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::Duration;
use tokio::sync::OnceCell;

#[path = "fixture_ownership.rs"]
mod fixture_ownership;
use fixture_ownership::{FixtureDirectory, OwnedChild, PortReservations};

/// A pair of daemon ports whose listeners remain held until the corresponding
/// child reaches the spawn boundary. Keeping the listeners alongside the
/// numbers prevents duplicate allocations within one fixture and protects
/// delayed rolling starts from unrelated claimants.
struct ReservedPorts {
    listeners: PortReservations,
    api_port: u16,
    bind_port: u16,
}

impl ReservedPorts {
    fn bind(name: &str) -> Self {
        let listeners = PortReservations::bind(0, 0)
            .unwrap_or_else(|error| panic!("Cannot reserve ports for {name}: {error}"));
        let (api_port, bind_port) = listeners
            .ports()
            .unwrap_or_else(|error| panic!("Cannot inspect reserved ports for {name}: {error}"));
        Self {
            listeners,
            api_port,
            bind_port,
        }
    }
}

/// A single x0xd daemon instance.
pub struct AgentInstance {
    process: OwnedChild,
    binary: PathBuf,
    config_path: PathBuf,
    /// Instance name (e.g., "alice-12345").
    pub name: String,
    /// API address (e.g., "127.0.0.1:19101").
    pub api_addr: String,
    /// Bearer token for authentication.
    pub api_token: String,
    /// Data directory (cleaned up on drop if temp).
    data_dir: PathBuf,
    api_port: u16,
    bind_port: u16,
    extra_env: Vec<(String, String)>,
    directory: FixtureDirectory,
}

/// Per-file byte offsets for reading daemon logs appended after a checkpoint.
/// Tracking each file independently avoids shifting stdout offsets when
/// `daemon.stderr.log` (or another log file) is non-empty.
#[derive(Debug, Clone)]
pub struct LogCursor {
    offsets: Vec<(PathBuf, usize)>,
}

impl LogCursor {
    pub fn from_paths(paths: Vec<PathBuf>) -> Self {
        let offsets = paths
            .into_iter()
            .map(|path| {
                let len = std::fs::metadata(&path)
                    .map(|m| m.len() as usize)
                    .unwrap_or(0);
                (path, len)
            })
            .collect();
        Self { offsets }
    }

    pub fn read_chunks(&self) -> Vec<(PathBuf, String)> {
        self.offsets
            .iter()
            .filter_map(|(path, offset)| {
                let bytes = std::fs::read(path).ok()?;
                let start = (*offset).min(bytes.len());
                Some((
                    path.clone(),
                    String::from_utf8_lossy(&bytes[start..]).into_owned(),
                ))
            })
            .collect()
    }
}

#[allow(dead_code)]
impl AgentInstance {
    pub fn data_dir(&self) -> &std::path::Path {
        &self.data_dir
    }

    fn log_paths(&self) -> Vec<PathBuf> {
        let mut paths = vec![
            self.data_dir.join("daemon.stdout.log"),
            self.data_dir.join("daemon.stderr.log"),
        ];
        if let Ok(dir) = std::env::var("X0X_TEST_LOG_DIR") {
            let dir = dir.trim();
            if !dir.is_empty() {
                for suffix in ["start", "restart", "restart-newport"] {
                    paths.push(
                        std::path::Path::new(dir).join(format!("{}.{suffix}.log", self.name)),
                    );
                }
            }
        }
        paths
    }

    pub fn log_cursor(&self) -> LogCursor {
        LogCursor::from_paths(self.log_paths())
    }

    pub fn read_log_chunks_since(&self, cursor: &LogCursor) -> Vec<(PathBuf, String)> {
        cursor.read_chunks()
    }

    pub fn read_logs_since(&self, cursor: &LogCursor) -> String {
        let mut out = String::new();
        for (_, chunk) in self.read_log_chunks_since(cursor) {
            if !chunk.is_empty() {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(&chunk);
            }
        }
        out
    }

    pub fn read_logs(&self) -> String {
        let mut out = String::new();
        for path in self.log_paths() {
            if let Ok(bytes) = std::fs::read(&path) {
                let text = String::from_utf8_lossy(&bytes);
                if !text.is_empty() {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str(&text);
                }
            }
        }
        out
    }

    /// PID of the daemon child process (black-hole / signal tests, #368).
    pub fn pid(&self) -> u32 {
        self.process.id()
    }

    /// Poll the daemon's exit status. Reaps the child when it has exited,
    /// so callers must NOT use `kill -0` style liveness checks on the PID
    /// (an unreaped child stays a zombie and `kill -0` keeps succeeding).
    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.process.try_wait()
    }

    pub fn directory_subscriptions_path(&self) -> PathBuf {
        self.data_dir.join("directory-subscriptions.json")
    }

    pub async fn restart(&mut self) {
        self.stop();
        self.start().await;
    }

    /// Kill the daemon process without restarting it. Pair with
    /// [`Self::start`] to create a downtime window during which other
    /// instances can mutate shared state (offline-mutation tests).
    pub fn stop(&mut self) {
        if let Err(error) = self.process.stop() {
            self.directory.preserve();
            panic!("Failed to stop owned x0xd {}: {error}", self.name);
        }
    }

    /// Start the daemon again after [`Self::stop`] and wait until healthy.
    ///
    /// Test-only: when `X0X_TEST_LOG_DIR` is set, the restarted daemon's
    /// stdout/stderr are appended to `{dir}/{name}.restart.{out,err}.log`
    /// (outside the per-node temp data_dir, so logs survive cleanup and are
    /// preserved on test failure). When unset, I/O is discarded as before.
    /// The daemon inherits `RUST_LOG` from this process — set it in the test
    /// environment to raise verbosity for post-restart diagnostics.
    ///
    /// Hermeticity (PR #634 review round 2): like the initial spawn and
    /// `restart_on_new_quic_port_no_bootstrap`, a restart must never dial
    /// the EMBEDDED production bootstrap peers. `--no-hard-coded-bootstrap`
    /// keeps the config file's own `bootstrap_peers` (the hermetic
    /// sibling), so pair/trio mesh reconnection is unchanged — only the
    /// prod addresses drop out.
    pub async fn start(&mut self) {
        let reservations = self.prepare_start();
        let (stdout, stderr) = match test_log_stdio(&self.name, "restart") {
            Some(pair) => pair,
            None => {
                let open_append = |file: &str| {
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(self.data_dir.join(file))
                        .map(Stdio::from)
                        .unwrap_or_else(|_| Stdio::null())
                };
                (
                    open_append("daemon.stdout.log"),
                    open_append("daemon.stderr.log"),
                )
            }
        };
        let mut command = Command::new(&self.binary);
        command
            .arg("--config")
            .arg(&self.config_path)
            .arg("--name")
            .arg(&self.name)
            .arg("--no-hard-coded-bootstrap")
            .env("X0X_TEST_ISOLATION", "1")
            .stdout(stdout)
            .stderr(stderr);
        for (key, value) in &self.extra_env {
            command.env(key, value);
        }
        drop(reservations);
        self.process = OwnedChild::new(
            command
                .spawn()
                .unwrap_or_else(|e| panic!("Failed to restart x0xd {}: {e}", self.name)),
        );
        self.refresh_runtime_state().await;
    }
    /// Restart the daemon on a FORCED NEW QUIC (bind) port, keeping the same
    /// data_dir (hence the same `machine.key`/`agent.key` → same MachineId and
    /// QUIC peer_id), and with NO bootstrap peers configured.
    ///
    /// This is the named-node-restart primitive for the reconnect-policy
    /// regression: the restarted peer cannot startup-dial anyone (no
    /// bootstrap, `--no-hard-coded-bootstrap`), so the mesh can only reform
    /// via the SURVIVOR's proactive reconnect refreshing the new mDNS-announced
    /// endpoint. Returns the new QUIC bind port so the test can assert it
    /// differs from the pre-kill port (no fixed-port shortcut).
    pub async fn restart_on_new_quic_port_no_bootstrap(&mut self) -> u16 {
        self.stop();
        let new_bind = allocate_unused_udp_port();

        // Rewrite the config in place: drop every `bootstrap_peers` line (so
        // the restarted peer cannot initiate) and repoint `bind_address` at the
        // new port. `data_dir` is preserved verbatim → identity is preserved.
        let old_cfg = std::fs::read_to_string(&self.config_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", self.config_path.display()));
        let mut rebuilt = String::new();
        for line in old_cfg.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("bootstrap_peers") {
                continue;
            }
            if trimmed.starts_with("bind_address") {
                rebuilt.push_str(&format!("bind_address = \"0.0.0.0:{new_bind}\"\n"));
                continue;
            }
            rebuilt.push_str(line);
            rebuilt.push('\n');
        }
        std::fs::write(&self.config_path, &rebuilt)
            .unwrap_or_else(|e| panic!("rewrite {}: {e}", self.config_path.display()));

        self.bind_port = new_bind;
        let reservations = self.prepare_start();

        let (stdout, stderr) = match test_log_stdio(&self.name, "restart-newport") {
            Some(pair) => pair,
            None => {
                let open_append = |file: &str| {
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(self.data_dir.join(file))
                        .map(Stdio::from)
                        .unwrap_or_else(|_| Stdio::null())
                };
                (
                    open_append("daemon.stdout.log"),
                    open_append("daemon.stderr.log"),
                )
            }
        };
        let mut command = Command::new(&self.binary);
        command
            .arg("--config")
            .arg(&self.config_path)
            .arg("--name")
            .arg(&self.name)
            // No hard-coded internet bootstrap either: this peer must be
            // unreachable by its own dialing so reconnection is attributable
            // solely to the survivor's proactive path.
            .arg("--no-hard-coded-bootstrap")
            .env("X0X_TEST_ISOLATION", "1")
            .stdout(stdout)
            .stderr(stderr);
        for (key, value) in &self.extra_env {
            command.env(key, value);
        }
        drop(reservations);
        self.process = OwnedChild::new(
            command
                .spawn()
                .unwrap_or_else(|e| panic!("Failed to restart x0xd {}: {e}", self.name)),
        );
        self.refresh_runtime_state().await;
        new_bind
    }

    fn prepare_start(&mut self) -> PortReservations {
        self.process
            .require_stopped()
            .unwrap_or_else(|e| panic!("Cannot start x0xd {}: {e}", self.name));
        self.directory.preserve();
        // A persistent token alone cannot distinguish a failed restart from a
        // foreign listener. Require an advertisement produced by this startup.
        self.directory
            .clear_api_advertisement()
            .unwrap_or_else(|e| panic!("clear owned api.port for {}: {e}", self.name));
        PortReservations::bind(self.api_port, self.bind_port)
            .unwrap_or_else(|e| panic!("Cannot admit x0xd {}: {e}", self.name))
    }

    fn require_running(&mut self) {
        self.process
            .require_running()
            .unwrap_or_else(|e| panic!("x0xd {} startup failed: {e}", self.name));
    }

    async fn refresh_runtime_state(&mut self) {
        let api_addr = self.api_addr.clone();
        // 90s, not 30s: debug-build daemons doing ML-DSA keygen plus
        // hard-coded internet bootstrap rounds come healthy anywhere from
        // ~15s to >30s depending on machine load — the old deadline was a
        // flakiness knife-edge for the first daemon of a run.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
        let client = reqwest::Client::new();
        let mut last_api_advertisement = None;
        loop {
            self.require_running();
            // Server startup writes api.port only after binding its listener
            // and loading causal state. This file is private and was cleared
            // before restart; never contact a health endpoint without it.
            if self
                .directory
                .advertises_api(&api_addr, &mut last_api_advertisement)
                .unwrap_or_else(|e| panic!("read owned api.port for {}: {e}", self.name))
            {
                if let Ok(resp) = client.get(format!("http://{api_addr}/health")).send().await {
                    self.require_running();
                    if resp.status().is_success() {
                        break;
                    }
                }
            }
            if tokio::time::Instant::now() > deadline {
                panic!(
                    "x0xd {} did not become healthy within 90s; last owned api.port: {:?}",
                    self.name, last_api_advertisement
                );
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        let token_file = self.data_dir.join("api-token");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            self.require_running();
            if let Ok(token) = std::fs::read_to_string(&token_file) {
                let token = token.trim().to_string();
                if !token.is_empty() {
                    self.require_running();
                    self.api_token = token;
                    self.directory.allow_cleanup();
                    return;
                }
            }
            if tokio::time::Instant::now() > deadline {
                panic!("Cannot find api-token for {}", self.name);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Full URL for a given API path.
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.api_addr, path)
    }

    /// Exchange the durable API token for a short-lived browser session token
    /// (#127 / WS1.6). Session tokens are the only kind accepted via `?token=`
    /// query strings on WS/SSE endpoints.
    pub async fn session_token(&self) -> String {
        let resp = reqwest::Client::new()
            .post(format!("http://{}/auth/session", self.api_addr))
            .header("Authorization", format!("Bearer {}", self.api_token))
            .send()
            .await
            .expect("POST /auth/session failed");
        let json: serde_json::Value = resp.json().await.expect("/auth/session response json");
        json["session_token"]
            .as_str()
            .expect("session_token field")
            .to_string()
    }

    /// WebSocket URL with a short-lived session token in the query parameter
    /// (#127 / WS1.6). The durable token is no longer accepted in query strings.
    pub async fn ws_url(&self, path: &str) -> String {
        let session = self.session_token().await;
        format!("ws://{}{}?token={session}", self.api_addr, path)
    }

    /// Authenticated GET request.
    pub async fn get(&self, path: &str) -> reqwest::Response {
        reqwest::Client::new()
            .get(self.url(path))
            .header("Authorization", format!("Bearer {}", self.api_token))
            .send()
            .await
            .expect("GET request failed")
    }

    /// Wait until this daemon has *an* advert in its capability store.
    ///
    /// Since ADR 0030 slice 4 a bare `POST /direct/send` is a durable send, so it
    /// depends on the recipient's advert having converged. This shortens that
    /// window but does **not** close it: `capability_store_entries` is the only
    /// REST-visible signal, and it is a count — it cannot say whether the entry is
    /// the signed, machine-bound v2 binding the strict gate actually requires.
    ///
    /// Measured on this fixture: the first durable send to a peer takes ~17.5 s
    /// even after this wait returns (subsequent sends ~200-450 ms), because the
    /// send itself still performs the ADR 0030 §2 forced targeted refresh and
    /// waits for the gossip ACK. A caller whose HTTP timeout is below that will
    /// still fail. Closing the gap properly needs either a REST surface exposing
    /// per-peer advert state, or a product change to the cold-start path.
    ///
    /// # Panics
    ///
    /// Panics if no advert appears within `deadline`.
    pub async fn wait_for_durable_capability(&self, deadline: std::time::Duration) {
        let started = std::time::Instant::now();
        let mut polls = 0_usize;
        while started.elapsed() < deadline {
            polls += 1;
            let resp = self.get("/diagnostics/dm").await;
            if let Ok(body) = resp.json::<serde_json::Value>().await {
                if body["capability_store_entries"].as_u64().unwrap_or(0) > 0 {
                    return;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        panic!(
            "no peer capability advert converged within {deadline:?} ({polls} polls); \
             a durable /direct/send would 409"
        );
    }

    /// Authenticated POST request with JSON body.
    pub async fn post(&self, path: &str, body: serde_json::Value) -> reqwest::Response {
        reqwest::Client::new()
            .post(self.url(path))
            .header("Authorization", format!("Bearer {}", self.api_token))
            .json(&body)
            .send()
            .await
            .expect("POST request failed")
    }

    /// Authenticated PUT request with JSON body.
    pub async fn put(&self, path: &str, body: serde_json::Value) -> reqwest::Response {
        reqwest::Client::new()
            .put(self.url(path))
            .header("Authorization", format!("Bearer {}", self.api_token))
            .json(&body)
            .send()
            .await
            .expect("PUT request failed")
    }

    /// Authenticated PATCH request with JSON body.
    pub async fn patch(&self, path: &str, body: serde_json::Value) -> reqwest::Response {
        reqwest::Client::new()
            .patch(self.url(path))
            .header("Authorization", format!("Bearer {}", self.api_token))
            .json(&body)
            .send()
            .await
            .expect("PATCH request failed")
    }

    /// Authenticated DELETE request.
    pub async fn delete(&self, path: &str) -> reqwest::Response {
        reqwest::Client::new()
            .delete(self.url(path))
            .header("Authorization", format!("Bearer {}", self.api_token))
            .send()
            .await
            .expect("DELETE request failed")
    }

    /// Unauthenticated GET request.
    pub async fn raw_get(&self, path: &str) -> reqwest::Response {
        reqwest::Client::new()
            .get(self.url(path))
            .send()
            .await
            .expect("raw GET request failed")
    }

    /// Get this agent's ID by calling GET /agent.
    pub async fn agent_id(&self) -> String {
        let resp: serde_json::Value = self.get("/agent").await.json().await.expect("parse agent");
        resp["agent_id"]
            .as_str()
            .expect("agent_id field")
            .to_string()
    }
}

/// Three x0xd daemon instances for multi-agent testing.
pub struct AgentCluster {
    pub alice: AgentInstance,
    pub bob: AgentInstance,
    #[allow(dead_code)]
    pub charlie: AgentInstance,
}

/// Two-daemon local pair for deterministic cross-peer tests.
pub struct AgentPair {
    pub alice: AgentInstance,
    pub bob: AgentInstance,
}

impl Drop for AgentInstance {
    fn drop(&mut self) {
        if let Err(error) = self.process.stop() {
            self.directory.preserve();
            eprintln!("[cluster] could not stop owned x0xd {}: {error}", self.name);
        }
    }
}

impl Drop for AgentCluster {
    fn drop(&mut self) {
        // AgentInstance::drop handles killing each process.
        // Explicit drop order: charlie, bob, alice (reverse of start).
        // (Rust drops fields in declaration order, which is alice, bob, charlie —
        //  but the order doesn't matter for cleanup, just that it happens.)
    }
}

impl Drop for AgentPair {
    fn drop(&mut self) {
        // AgentInstance::drop handles child cleanup.
    }
}

static CLUSTER: OnceCell<AgentCluster> = OnceCell::const_new();

/// Returns a shared `AgentCluster` singleton.
///
/// The cluster is created once per test binary (via `OnceCell`) and reused
/// across all tests in the same binary. This matches nextest's model where
/// each test file is a separate process.
///
/// # Panics
///
/// Panics if x0xd binary is not found or agents fail to start.
pub async fn cluster() -> &'static AgentCluster {
    CLUSTER.get_or_init(create_cluster).await
}

/// Start a fresh two-daemon pair with Bob bootstrapping to Alice.
///
/// Hermetic: the pair gets its own gossip plane, so it neither sees nor is seen
/// by other x0x daemons on the machine. See
/// `pair_with_extra_config_and_node_env` for why that is not the default.
pub async fn pair() -> AgentPair {
    pair_with_extra_config("").await
}

/// Gossip plane shared by the [`solo`]/[`join_peer`] family for this test
/// process (#337).
///
/// `pair*` and the trio each mint an id inside a single constructor call, but
/// these are two independent entry points that must land on ONE plane:
/// [`join_peer`] bootstraps to a [`solo`] anchor and then asserts the two
/// peered, and it cannot read the anchor's plane. Nextest runs every test in its
/// own process, so a process-scoped id is per-test in practice — the daemons of
/// one test share a plane while other tests and ambient daemons stay out.
/// Mirrors `daemon.rs`'s `process_gossip_plane_id`.
fn solo_plane_id() -> &'static str {
    static PLANE_ID: LazyLock<String> =
        LazyLock::new(|| format!("x0x-test-{}", rand::random::<u32>()));
    PLANE_ID.as_str()
}

/// Start a single daemon with no bootstrap peers. Returns the instance
/// and its UDP bind port so a later daemon can bootstrap to it — the
/// staggered-start primitive for cold-late-join tests (issue #96), where
/// state must exist before the second daemon's process does.
pub async fn solo() -> (AgentInstance, u16) {
    let binary = find_x0xd_binary();
    let suffix = rand::random::<u16>();
    let ports = ReservedPorts::bind("solo");
    let bind = ports.bind_port;
    let instance = start_instance(
        &binary,
        &format!("solo-{suffix}"),
        ports,
        "",
        &with_private_plane(solo_plane_id(), ""),
    )
    .await;
    (instance, bind)
}

/// Start a daemon that bootstraps to an already-running instance's UDP
/// bind port (as returned by [`solo`]). Waits for the mesh to settle and
/// asserts the two nodes actually peered, mirroring [`pair`]'s guarantees.
pub async fn join_peer(anchor: &AgentInstance, anchor_bind: u16) -> AgentInstance {
    let binary = find_x0xd_binary();
    let suffix = rand::random::<u16>();
    let ports = ReservedPorts::bind("join_peer");
    let instance = start_instance(
        &binary,
        &format!("late-{suffix}"),
        ports,
        &format!("bootstrap_peers = [\"127.0.0.1:{anchor_bind}\"]"),
        &with_private_plane(solo_plane_id(), ""),
    )
    .await;
    tokio::time::sleep(MESH_SETTLE_TIME).await;
    assert_nodes_connected(&[anchor, &instance]).await;
    instance
}

pub async fn trio_with_extra_config(extra_config: &str) -> AgentCluster {
    create_cluster_with_extra_config_and_env(extra_config, &[]).await
}

pub async fn trio_with_extra_config_and_env(
    extra_config: &str,
    env: &[(&str, &str)],
) -> AgentCluster {
    create_cluster_with_extra_config_and_env(extra_config, env).await
}

/// Start a fresh pair with the same extra TOML appended to each daemon's
/// generated config. Useful for test-only timing overrides.
pub async fn pair_with_extra_config(extra_config: &str) -> AgentPair {
    pair_with_extra_config_and_node_env(extra_config, &[], &[]).await
}

/// Start a fresh pair with extra environment variables set on **bob only**.
///
/// Daemons otherwise inherit the test process environment, which is shared —
/// so a fault-injection hook set that way would fire on both nodes. Tests that
/// must break one side of a two-party exchange (e.g. #333: drop the joiner's
/// initial `MemberJoined` volley while the authority behaves normally) need
/// exactly one node configured, and bob is the harness's joiner.
pub async fn pair_with_bob_env(env: &[(&str, &str)]) -> AgentPair {
    pair_with_node_env(&[], env).await
}

/// Start a fresh pair with extra environment variables set on **alice only**.
///
/// The mirror of [`pair_with_bob_env`], for exchanges where alice is the
/// sender: she is the harness's group authority, so removals and deletes
/// originate with her (#333 slice C/D).
pub async fn pair_with_alice_env(env: &[(&str, &str)]) -> AgentPair {
    pair_with_node_env(env, &[]).await
}

/// Start a fresh pair with per-node environment variables. Either slice may be
/// empty; both nodes still inherit the test process environment on top.
pub async fn pair_with_node_env(alice_env: &[(&str, &str)], bob_env: &[(&str, &str)]) -> AgentPair {
    pair_with_extra_config_and_node_env("", alice_env, bob_env).await
}

/// Every `pair*` constructor funnels through here, so the hermetic-plane
/// guarantee below is stated once and cannot be forgotten by a new variant.
async fn pair_with_extra_config_and_node_env(
    extra_config: &str,
    alice_env: &[(&str, &str)],
    bob_env: &[(&str, &str)],
) -> AgentPair {
    let binary = find_x0xd_binary();
    let suffix = rand::random::<u16>();
    // Hermetic by default: give this pair its own gossip plane.
    //
    // `network_id` is unset in generated test configs, and
    // `DaemonConfig::resolved_network_id` (src/server/state.rs:568-574) maps
    // unset to the PROD plane. The plane id is also what namespaces ant-quic's
    // mDNS service (src/network.rs:1612-1618), so an unset value puts every
    // test pair on the prod plane's LAN discovery: it advertises to, browses,
    // and auto-connects to every other x0x daemon on the machine, including
    // unrelated app daemons. `--no-hard-coded-bootstrap` does not help — that
    // only stops this node dialling OUT, not others finding it.
    //
    // Measured on the two historically-flaky propagation tests (#337): 2/6
    // passing at 39-55s each without a private plane, 6/6 at 22-25s with one.
    // The pollution manifests as slow invite-join convergence, which is what
    // those tests wait on.
    let plane_id = format!("x0x-test-{}", rand::random::<u32>());
    let owned_extra = with_private_plane(&plane_id, extra_config);
    let extra_config = owned_extra.as_str();
    let alice_ports = ReservedPorts::bind("pair-alice");
    let alice_bind = alice_ports.bind_port;
    let bob_ports = ReservedPorts::bind("pair-bob");

    let alice = start_instance_with_env(
        &binary,
        &format!("pair-alice-{suffix}"),
        alice_ports,
        "",
        extra_config,
        alice_env,
    )
    .await;
    // Rolling start: use the same empirically-required delay as the trio so
    // bob has a stable alice to bootstrap against. The previous 5s was too
    // short and let propagation-dependent tests race mesh formation.
    tokio::time::sleep(ROLLING_START_DELAY).await;
    let bob = start_instance_with_env(
        &binary,
        &format!("pair-bob-{suffix}"),
        bob_ports,
        &format!("bootstrap_peers = [\"127.0.0.1:{alice_bind}\"]"),
        extra_config,
        bob_env,
    )
    .await;
    tokio::time::sleep(MESH_SETTLE_TIME).await;

    // Enforce peering before returning. Without this, propagation-dependent
    // assertions (member convergence, delete propagation) flake when alice and
    // bob have not yet connected — exactly the failure mode the trio path
    // already guards against via assert_mesh_connected.
    assert_nodes_connected(&[&alice, &bob]).await;

    AgentPair { alice, bob }
}

/// Delay between starting each node to allow connections and the gossip
/// mesh to form. Discovered empirically — without this rolling start,
/// nodes that come up simultaneously fail to establish stable connections.
const ROLLING_START_DELAY: Duration = Duration::from_secs(15);

/// Extra settling time after all nodes are up, before we start checking
/// for peers. Gives the mesh time to fully stabilise.
const MESH_SETTLE_TIME: Duration = Duration::from_secs(5);

async fn create_cluster() -> AgentCluster {
    create_cluster_with_extra_config("").await
}

/// Prepend a private per-run gossip plane to `extra_config` unless the caller
/// already set one, so every daemon this harness starts is isolated from the
/// prod plane. See the rationale in `pair_with_extra_config_and_node_env`
/// (#337): an unset `network_id` resolves to PROD and namespaces mDNS, so test
/// daemons otherwise auto-connect to any live x0xd on the machine. The
/// suppression check mirrors `daemon.rs`'s `bootstrap_peers` handling — a
/// duplicate TOML key would be a parse error, and it lets a caller override the
/// plane deliberately.
/// The hermeticity line every harness-started daemon gets (#417).
///
/// An unset `mdns_enabled` resolves to `true` — the production default — which
/// leaves the fixture advertising and browsing on the LAN and AUTO-CONNECTING
/// to whatever it finds, including a live `x0xd` on the developer's own machine.
/// That is the #417 defect: test daemons join the prod mesh, inflate real
/// announce volume, and make co-located test runs fail non-deterministically.
/// `with_private_plane` above is NOT sufficient on its own — `network_id` only
/// *namespaces* mDNS, so a fixture that is handed the prod plane still finds
/// prod daemons.
///
/// Returns `""` when the caller already set the key, so a test that deliberately
/// exercises mDNS can opt back in; a duplicate TOML key is a parse error. This
/// is duplicated in `daemon.rs` because integration tests `#[path]`-include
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

/// The plane a harness daemon joins when its constructor chooses none. This is
/// what an unset `network_id` resolved to before named instances had to
/// declare one, so no test changes plane.
const HARNESS_DEFAULT_PLANE: &str = "x0x.prod";

fn with_private_plane(plane_id: &str, extra_config: &str) -> String {
    let has_network_id = extra_config
        .lines()
        .any(|l| l.trim_start().starts_with("network_id"));
    if has_network_id {
        extra_config.to_string()
    } else {
        format!("network_id = \"{plane_id}\"\n{extra_config}")
    }
}

async fn create_cluster_with_extra_config(extra_config: &str) -> AgentCluster {
    create_cluster_with_extra_config_and_env(extra_config, &[]).await
}

async fn create_cluster_with_extra_config_and_env(
    extra_config: &str,
    env: &[(&str, &str)],
) -> AgentCluster {
    let binary = find_x0xd_binary();
    let suffix = rand::random::<u16>();
    // One plane id shared by all three nodes (they must discover each other),
    // unique to this cluster instance (no other run or ambient daemon joins).
    let plane_id = format!("x0x-test-{}", rand::random::<u32>());
    let owned_extra = with_private_plane(&plane_id, extra_config);
    let extra_config = owned_extra.as_str();
    let alice_ports = ReservedPorts::bind("cluster-alice");
    let alice_bind = alice_ports.bind_port;
    let bob_ports = ReservedPorts::bind("cluster-bob");
    let charlie_ports = ReservedPorts::bind("cluster-charlie");

    // Rolling start: each node needs time for its QUIC listener to bind and
    // mDNS/bootstrap to propagate before the next node comes up. Starting
    // all three simultaneously causes connection races and mesh instability.

    eprintln!("[cluster] starting alice...");
    let alice = start_instance_with_env(
        &binary,
        &format!("test-alice-{suffix}"),
        alice_ports,
        "",
        extra_config,
        env,
    )
    .await;

    eprintln!(
        "[cluster] waiting {}s for alice to stabilise before starting bob...",
        ROLLING_START_DELAY.as_secs()
    );
    tokio::time::sleep(ROLLING_START_DELAY).await;

    eprintln!("[cluster] starting bob (bootstraps to alice)...");
    let bob = start_instance_with_env(
        &binary,
        &format!("test-bob-{suffix}"),
        bob_ports,
        &format!("bootstrap_peers = [\"127.0.0.1:{alice_bind}\"]"),
        extra_config,
        env,
    )
    .await;

    eprintln!(
        "[cluster] waiting {}s for bob to join mesh before starting charlie...",
        ROLLING_START_DELAY.as_secs()
    );
    tokio::time::sleep(ROLLING_START_DELAY).await;

    eprintln!("[cluster] starting charlie (bootstraps to alice)...");
    let charlie = start_instance_with_env(
        &binary,
        &format!("test-charlie-{suffix}"),
        charlie_ports,
        &format!("bootstrap_peers = [\"127.0.0.1:{alice_bind}\"]"),
        extra_config,
        env,
    )
    .await;

    // Give the full mesh a moment to settle after all three are up
    eprintln!(
        "[cluster] all nodes up — waiting {}s for mesh to settle...",
        MESH_SETTLE_TIME.as_secs()
    );
    tokio::time::sleep(MESH_SETTLE_TIME).await;

    // Enforce mesh connectivity — alice must see at least one peer.
    // A disconnected cluster is useless for integration tests, so we
    // panic rather than silently producing flaky results.
    assert_mesh_connected(&alice, &bob, &charlie).await;

    AgentCluster {
        alice,
        bob,
        charlie,
    }
}

/// Verify that the three-node mesh is connected. Panics if any node
/// cannot see at least one peer within 30 seconds.
async fn assert_mesh_connected(
    alice: &AgentInstance,
    bob: &AgentInstance,
    charlie: &AgentInstance,
) {
    assert_nodes_connected(&[alice, bob, charlie]).await;
    eprintln!("[cluster] mesh verified — all 3 nodes connected");
}

/// Poll `/peers` on each node until it reports at least one peer. Panics if any
/// node still has zero peers after 30s. A disconnected mesh produces flaky
/// propagation results, so we fail loudly here rather than let the test proceed
/// and time out on a downstream convergence assertion.
///
/// On failure the panic carries a live `/diagnostics/connectivity` snapshot
/// of every daemon in the mesh ([`mesh_failure_evidence`]): issue #1283's
/// flake left no other usable evidence, because fixtures run at
/// `log_level = "warn"` and dial or join activity is not logged at that
/// level.
async fn assert_nodes_connected(nodes: &[&AgentInstance]) {
    for node in nodes {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let resp: serde_json::Value = node.get("/peers").await.json().await.unwrap_or_default();
            let peers = resp
                .as_array()
                .or_else(|| resp["peers"].as_array())
                .map_or(0, |a| a.len());
            if peers > 0 {
                eprintln!("[cluster] {} sees {peers} peer(s)", node.name);
                break;
            }
            if tokio::time::Instant::now() > deadline {
                let evidence = mesh_failure_evidence(nodes).await;
                let snapshots = evidence
                    .iter()
                    .map(|e| e.summary())
                    .collect::<Vec<_>>()
                    .join(" ");
                panic!(
                    "[cluster] FATAL: {} has zero peers after 30s — mesh is disconnected. \
                     Integration tests require a connected cluster. \
                     Check that x0xd bootstrap and mDNS are working. \
                     #1283 diagnostics evidence: [{snapshots}] \
                     Classification: {}. \
                     Daemon logs: {}/daemon.stdout.log and daemon.stderr.log \
                     (kept by the failure-only fixture diagnostics collector).",
                    node.name,
                    classify_mesh_failure(&node.name, &evidence),
                    node.data_dir.display(),
                );
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}

/// Transport-level evidence for one daemon at mesh-failure time (#1283).
struct MeshFailureEvidence {
    /// Daemon instance name (e.g. `pair-alice-1234`).
    name: String,
    /// UDP port the harness reserved for this daemon's QUIC listener; the
    /// address its joiner peers are told to dial.
    expected_bind_port: u16,
    /// Diagnostics `local_addr` — where the QUIC listener actually bound.
    /// `None` when the diagnostics request itself failed: unknown, not
    /// "bound nowhere".
    local_addr: Option<String>,
    /// Diagnostics `connections.connected_peers` — the size of the same
    /// registered-peer set `GET /peers` reads (`Agent::peers()` and
    /// `NodeStatus::connected_peers` both project ant-quic's connection
    /// pool). On its own it says nothing about transport handshakes or
    /// gossip-plane admission. `None` when the request failed or the field
    /// was absent — unknown, never folded into zero.
    registered_peers: Option<u64>,
    /// Diagnostics `connections.active` — ant-quic
    /// `EndpointStats::active_connections`. Printed raw and NEVER used to
    /// classify: in the pinned ant-quic the counter increments only after
    /// the peer is registered, while `connected_peers` filters out
    /// unroutable records, so a stale record can read `active=1,
    /// registered=0`. Neither count separates "transport formed" from
    /// "registration incomplete" (#1283 review). `None` — unknown.
    active_connections: Option<u64>,
}

impl MeshFailureEvidence {
    fn from_diagnostics(name: &str, expected_bind_port: u16, status: &serde_json::Value) -> Self {
        let connections = &status["connections"];
        Self {
            name: name.to_owned(),
            expected_bind_port,
            local_addr: status["local_addr"].as_str().map(str::to_owned),
            registered_peers: connections["connected_peers"].as_u64(),
            active_connections: connections["active"].as_u64(),
        }
    }

    fn unreachable(name: &str, expected_bind_port: u16) -> Self {
        Self {
            name: name.to_owned(),
            expected_bind_port,
            local_addr: None,
            registered_peers: None,
            active_connections: None,
        }
    }

    /// The QUIC listener bound the port the harness reserved for it. Works for
    /// both address families the daemon reports (`[::]:p` after the daemon's
    /// dual-stack promotion of a `0.0.0.0:p` config, or `0.0.0.0:p` itself).
    fn listener_on_reserved_port(&self) -> bool {
        self.local_addr
            .as_deref()
            .and_then(|addr| addr.rsplit(':').next())
            .is_some_and(|port| port.parse::<u16>() == Ok(self.expected_bind_port))
    }

    /// One compact, greppable line for the panic message. Unknown counts
    /// print as `unknown`, so a daemon that did not answer is never mistaken
    /// for one that answered zero.
    fn summary(&self) -> String {
        let mismatch = if self.local_addr.is_some() && !self.listener_on_reserved_port() {
            " MISMATCH"
        } else {
            ""
        };
        format!(
            "{} quic_local={} expected=:{}{mismatch} registered={} active={}",
            self.name,
            self.local_addr.as_deref().unwrap_or("unreachable"),
            self.expected_bind_port,
            Self::count(self.registered_peers),
            Self::count(self.active_connections),
        )
    }

    fn count(value: Option<u64>) -> String {
        value.map_or_else(|| "unknown".to_owned(), |n| n.to_string())
    }
}

/// Best-effort `/diagnostics/connectivity` snapshot of every daemon in a mesh
/// that just failed to form (#1283). The failure-only fixture collector
/// retains daemon logs, but fixtures run at `log_level = "warn"`, so the live
/// snapshot is the evidence that classifies the failure: `local_addr` proves
/// where the QUIC listener actually bound, and `connections.connected_peers`
/// sizes the same registered-peer set `/peers` reads. `connections.active` is
/// recorded raw for the log but cannot classify anything (see
/// [`MeshFailureEvidence::active_connections`]). Daemons that do not answer keep `None`
/// counts — unknown, not zero.
async fn mesh_failure_evidence(nodes: &[&AgentInstance]) -> Vec<MeshFailureEvidence> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap_or_default();
    let mut evidence = Vec::with_capacity(nodes.len());
    for node in nodes {
        let status: Option<serde_json::Value> = match client
            .get(format!("http://{}/diagnostics/connectivity", node.api_addr))
            .header("Authorization", format!("Bearer {}", node.api_token))
            .send()
            .await
        {
            Ok(resp) => resp.json().await.ok(),
            Err(_) => None,
        };
        evidence.push(match status {
            Some(status) => {
                MeshFailureEvidence::from_diagnostics(&node.name, node.bind_port, &status)
            }
            None => MeshFailureEvidence::unreachable(&node.name, node.bind_port),
        });
    }
    evidence
}

/// Classify a mesh that never formed (#1283) from the diagnostics snapshot
/// alone. Every statement is a current observation: a snapshot taken after
/// the 30s poll gave up cannot show what happened earlier, so no
/// classification claims that registration "never happened". The listener
/// port and the registered-peer counts are the only inputs. `/peers` and
/// `connections.connected_peers` read the same ant-quic registered-peer set,
/// so these counts say who registers whom now and nothing about transport
/// handshakes or gossip-plane admission. `connections.active` is not
/// consulted: in the pinned ant-quic it cannot separate a live transport from
/// a stale record, so transport state stays UNKNOWN in every classification.
/// If any daemon's count is unknown (no diagnostics answer), the result is
/// INCONCLUSIVE: the unanswered daemon may register peers, so no pattern
/// across the mesh can be stated.
fn classify_mesh_failure(failing: &str, evidence: &[MeshFailureEvidence]) -> String {
    /// Join names, or `none` when the list is empty.
    fn listed(names: &[&str]) -> String {
        if names.is_empty() {
            "none".to_owned()
        } else {
            names.join(", ")
        }
    }
    fn registers(n: u64) -> String {
        format!("registers {n} peer{}", if n == 1 { "" } else { "s" })
    }

    if let Some(mismatch) = evidence
        .iter()
        .find(|e| e.local_addr.is_some() && !e.listener_on_reserved_port())
    {
        return format!(
            "a QUIC listener is NOT on its reserved port at snapshot time — peers that \
             dial the reserved port reach no listener ({} bound {})",
            mismatch.name,
            mismatch.local_addr.as_deref().unwrap_or("?"),
        );
    }
    let Some(failing_ev) = evidence.iter().find(|e| e.name == failing) else {
        return format!("INCONCLUSIVE — no diagnostics evidence for {failing}");
    };
    let unknown: Vec<&str> = evidence
        .iter()
        .filter(|e| e.registered_peers.is_none())
        .map(|e| e.name.as_str())
        .collect();
    if !unknown.is_empty() {
        let observed: Vec<String> = evidence
            .iter()
            .filter_map(|e| {
                e.registered_peers
                    .map(|n| format!("{} {}", e.name, registers(n)))
            })
            .collect();
        return format!(
            "INCONCLUSIVE — registered-peer counts are unknown for {} (no diagnostics \
             answer at snapshot time), and an unanswered daemon may register peers, so \
             no mesh-wide pattern is claimed. Snapshot observations: {}. Transport state \
             is unknown",
            unknown.join(", "),
            if observed.is_empty() {
                "none".to_owned()
            } else {
                observed.join("; ")
            },
        );
    }
    let peers_registered: Vec<&str> = evidence
        .iter()
        .filter(|e| e.name != failing && e.registered_peers.is_some_and(|n| n > 0))
        .map(|e| e.name.as_str())
        .collect();
    match failing_ev.registered_peers {
        // Unreachable: every count is known past the INCONCLUSIVE return.
        None => format!("INCONCLUSIVE — no registered-peer count for {failing}"),
        Some(0) if peers_registered.is_empty() => {
            "at snapshot time no daemon registers a peer. This is the current state only: \
             it does not show whether a registration existed earlier; transport state is \
             unknown (the ant-quic counters cannot show it)"
                .to_owned()
        }
        Some(0) => format!(
            "at snapshot time the failing daemon registers no peer while {} register \
             peers — the current registrations are one-sided; transport state is unknown \
             (the ant-quic counters cannot show it)",
            listed(&peers_registered),
        ),
        // The failing daemon now registers peers. /peers reads that same
        // registry, so the registry changed after the poll's last read. That
        // is evidence about this daemon only — another daemon may still
        // register nothing (#1283 review), so the classification never
        // claims the mesh completed.
        Some(n) => {
            let disconnected: Vec<&str> = evidence
                .iter()
                .filter(|e| e.name != failing && e.registered_peers == Some(0))
                .map(|e| e.name.as_str())
                .collect();
            let others = if disconnected.is_empty() {
                String::new()
            } else {
                format!(
                    "; at snapshot time still registering no peer: {}",
                    listed(&disconnected)
                )
            };
            format!(
                "at snapshot time the failing daemon {} — /peers reads that same registry, \
                 so its 30s poll raced a registry change after the last read. This shows \
                 only that daemon's current state, not a complete mesh{others}",
                registers(n),
            )
        }
    }
}

fn find_x0xd_binary() -> PathBuf {
    // Runtime override — lets a test run pin the daemon build (e.g. to
    // prove a regression test fails against a pre-fix binary while the
    // test code itself compiles from the current tree).
    if let Ok(path) = std::env::var("X0XD_TEST_BINARY") {
        let path = PathBuf::from(path);
        if path.exists() {
            return path;
        }
        panic!(
            "X0XD_TEST_BINARY set but does not exist: {}",
            path.display()
        );
    }
    if let Some(path) = option_env!("CARGO_BIN_EXE_x0xd") {
        let path = PathBuf::from(path);
        if path.exists() {
            return path;
        }
    }
    // From tests/harness/, the project root is ../../
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let debug = PathBuf::from(manifest_dir).join("target/debug/x0xd");
    if debug.exists() {
        return debug;
    }
    let release = PathBuf::from(manifest_dir).join("target/release/x0xd");
    if release.exists() {
        return release;
    }
    let legacy = PathBuf::from(manifest_dir).join("../../target/release/x0xd");
    if legacy.exists() {
        return legacy;
    }
    panic!(
        "x0xd binary not found. Build first: cargo build --bin x0xd\n\
         Searched: {}, {}, {}",
        debug.display(),
        release.display(),
        legacy.display()
    );
}

fn allocate_unused_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral TCP port")
        .local_addr()
        .expect("tcp local addr")
        .port()
}

fn allocate_unused_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .expect("bind ephemeral UDP port")
        .local_addr()
        .expect("udp local addr")
        .port()
}

/// Test-only daemon log capture.
///
/// When `X0X_TEST_LOG_DIR` is set, returns stdout/stderr `Stdio` handles that
/// append to `{dir}/{name}.{suffix}.{out,err}.log`. That path lives outside the
/// per-node temp data_dir, so the logs survive data-dir cleanup and are
/// preserved on test failure. Returns `None` when the env var is unset so the
/// caller's default sink (per-node data-dir files, or `Stdio::null()`) is used
/// and other tests are unaffected.
///
/// The daemon inherits `RUST_LOG` from this process, so set `RUST_LOG` (e.g.
/// `x0x::crdt=debug,x0x::server=debug`) in the test environment to raise
/// verbosity; the directive is honoured by the daemon's `init_logging`.
fn test_log_stdio(name: &str, suffix: &str) -> Option<(Stdio, Stdio)> {
    let dir = std::env::var("X0X_TEST_LOG_DIR").ok()?;
    let dir = dir.trim();
    if dir.is_empty() {
        return None;
    }
    let _ = std::fs::create_dir_all(dir);
    let base = std::path::Path::new(dir).join(format!("{name}.{suffix}"));
    let open = || {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(format!("{}.log", base.display()))
            .unwrap_or_else(|e| panic!("open test log {base:?}: {e}"))
    };
    // Two independent append handles to the same path; both file descriptions
    // share O_APPEND, so interleaved stdout/stderr writes stay ordered.
    Some((Stdio::from(open()), Stdio::from(open())))
}

async fn start_instance(
    binary: &PathBuf,
    name: &str,
    ports: ReservedPorts,
    bootstrap: &str,
    extra_config: &str,
) -> AgentInstance {
    start_instance_with_env(binary, name, ports, bootstrap, extra_config, &[]).await
}

/// As [`start_instance`], plus environment variables applied to this daemon
/// process only (on top of the inherited test environment).
async fn start_instance_with_env(
    binary: &PathBuf,
    name: &str,
    ports: ReservedPorts,
    bootstrap: &str,
    extra_config: &str,
    env: &[(&str, &str)],
) -> AgentInstance {
    let ReservedPorts {
        listeners: reservations,
        api_port,
        bind_port,
    } = ports;
    let directory = FixtureDirectory::new_in(&std::env::temp_dir())
        .unwrap_or_else(|e| panic!("create owned fixture directory for {name}: {e}"));
    let config_dir = directory.path().to_path_buf();

    let config_path = config_dir.join("config.toml");
    // NOTE: `[update] enabled = false` is MANDATORY in every test config —
    // test binaries otherwise SELF-REPLACE via gossip-delivered auto-update
    // (x0x#226 standing rule). It goes LAST so table sections opened by
    // `extra_config` cannot swallow the flat keys above it.
    // #417: hermetic by default. Sits with the other flat keys, ABOVE
    // `extra_config`, for the same reason `[update]` sits below it.
    let mdns_line = hermetic_mdns_line(extra_config);
    // A named instance whose config file sets no `network_id` refuses to start
    // (David, 2026-09-29). Constructors that do not choose a plane (`cluster`,
    // `solo`, `join_peer`, `trio_*`) keep their previous plane, prod, stated
    // explicitly; `pair*` already passes a private plane.
    let owned_extra = with_private_plane(HARNESS_DEFAULT_PLANE, extra_config);
    let extra_config = owned_extra.as_str();
    let config_content = format!(
        "api_address = \"127.0.0.1:{api_port}\"\n\
         bind_address = \"0.0.0.0:{bind_port}\"\n\
         data_dir = \"{}\"\n\
         identity_dir = \"{}/identity\"\n\
         log_level = \"warn\"\n\
         {mdns_line}\
         {bootstrap}\n\
         {extra_config}\n\
         [update]\n\
         enabled = false\n",
        config_dir.display(),
        config_dir.display()
    );
    std::fs::write(&config_path, &config_content).expect("write config");

    // Test-only capture (see `test_log_stdio`); fall back to per-node data-dir
    // logs so the default behaviour is unchanged.
    let (stdout, stderr) = match test_log_stdio(name, "start") {
        Some(pair) => pair,
        None => {
            let stdout_path = config_dir.join("daemon.stdout.log");
            let stderr_path = config_dir.join("daemon.stderr.log");
            let out = std::fs::File::create(&stdout_path)
                .unwrap_or_else(|e| panic!("Failed to create stdout log for {name}: {e}"));
            let err = std::fs::File::create(&stderr_path)
                .unwrap_or_else(|e| panic!("Failed to create stderr log for {name}: {e}"));
            (Stdio::from(out), Stdio::from(err))
        }
    };

    let mut command = Command::new(binary);
    command
        .arg("--config")
        .arg(&config_path)
        .arg("--name")
        .arg(name)
        .arg("--no-hard-coded-bootstrap")
        .env("X0X_TEST_ISOLATION", "1")
        .stdout(stdout)
        .stderr(stderr);
    for (key, value) in env {
        command.env(key, value);
    }
    // Reservations cannot be handed to x0xd. Release only at the spawn boundary;
    // an intervening claimant must make this child fail, never be evicted.
    drop(reservations);
    let process = OwnedChild::new(
        command
            .spawn()
            .unwrap_or_else(|e| panic!("Failed to start x0xd {name}: {e}")),
    );

    // Wrap the Child in an AgentInstance immediately so that Drop kills
    // the process if anything below panics (health timeout, token read, etc.).
    // We'll fill in api_token once we have it.
    let api_addr = format!("127.0.0.1:{api_port}");
    let mut instance = AgentInstance {
        process,
        binary: binary.clone(),
        config_path: config_path.clone(),
        name: name.to_string(),
        api_addr: api_addr.clone(),
        api_token: String::new(), // placeholder — filled below
        data_dir: config_dir.clone(),
        api_port,
        bind_port,
        extra_env: env
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect(),
        directory,
    };

    // Wait for health / token — if this panics, `instance` is dropped,
    // killing the process.
    instance.refresh_runtime_state().await;
    instance
}

#[cfg(test)]
mod reservation_tests {
    use super::{fixture_ownership::PortReservations, ReservedPorts};

    #[test]
    fn reserved_pair_ports_are_distinct_and_held() {
        let first = ReservedPorts::bind("pure-test-first");
        let second = ReservedPorts::bind("pure-test-second");

        assert_ne!(first.api_port, second.api_port);
        assert_ne!(first.bind_port, second.bind_port);
        assert!(PortReservations::bind(first.api_port, first.bind_port).is_err());
        assert!(PortReservations::bind(second.api_port, second.bind_port).is_err());
    }
}

#[cfg(test)]
mod hermeticity_tests {
    use super::hermetic_mdns_line;

    #[test]
    fn harness_daemons_disable_mdns_unless_the_test_opts_in() {
        // #417: a harness daemon must not be discoverable by — or able to
        // auto-connect to — a production daemon on the same machine. The key
        // is only absent-means-ON at the daemon, so if this line ever stops
        // being emitted, every test daemon silently rejoins the prod mesh.
        assert_eq!(hermetic_mdns_line(""), "mdns_enabled = false\n");
        assert_eq!(
            hermetic_mdns_line("bootstrap_peers = []\n"),
            "mdns_enabled = false\n"
        );

        // A test that is actually about mDNS must be able to turn it back on,
        // and emitting our line as well would be a duplicate-key parse error.
        assert_eq!(hermetic_mdns_line("mdns_enabled = true\n"), "");
        assert_eq!(hermetic_mdns_line("  mdns_enabled = false\n"), "");
    }
}

#[cfg(test)]
mod mesh_failure_evidence_tests {
    use super::{classify_mesh_failure, MeshFailureEvidence};
    use serde_json::json;

    fn evidence(
        name: &str,
        expected_bind_port: u16,
        local_addr: Option<&str>,
        registered_peers: Option<u64>,
        active_connections: Option<u64>,
    ) -> MeshFailureEvidence {
        MeshFailureEvidence {
            name: name.to_owned(),
            expected_bind_port,
            local_addr: local_addr.map(str::to_owned),
            registered_peers,
            active_connections,
        }
    }

    fn diagnostics_json(connected_peers: u64, active: u64) -> serde_json::Value {
        // The `/diagnostics/connectivity` shape the panic path parses
        // (#1283): `local_addr` plus the `connections` table, where
        // `connected_peers` sizes the registered-peer set `/peers` reads
        // and `active` is ant-quic's raw `active_connections` counter
        // (printed, never classified).
        json!({
            "ok": true,
            "local_addr": "[::]:40211",
            "connections": {
                "connected_peers": connected_peers,
                "active": active,
                "direct": active,
                "relayed": 0,
                "hole_punch_success_rate": 0.0,
            },
            "uptime_s": 47,
        })
    }

    #[test]
    fn diagnostics_json_populates_listener_and_both_counts() {
        let parsed =
            MeshFailureEvidence::from_diagnostics("pair-alice-7", 40211, &diagnostics_json(0, 0));
        assert_eq!(parsed.local_addr.as_deref(), Some("[::]:40211"));
        assert_eq!(parsed.registered_peers, Some(0));
        assert_eq!(parsed.active_connections, Some(0));
        assert!(parsed.listener_on_reserved_port());
        let summary = parsed.summary();
        assert!(summary.contains("registered=0"), "got {summary}");
        assert!(summary.contains("active=0"), "got {summary}");
        assert!(!summary.contains("MISMATCH"), "got {summary}");
    }

    #[test]
    fn ipv4_listener_address_is_also_recognised() {
        let parsed = MeshFailureEvidence::from_diagnostics(
            "pair-bob-7",
            5111,
            &json!({"local_addr": "0.0.0.0:5111", "connections": {"connected_peers": 1, "active": 1}}),
        );
        assert!(parsed.listener_on_reserved_port());
    }

    #[test]
    fn missing_fields_and_failed_requests_stay_unknown_not_zero() {
        // A daemon that did not answer, or answered without the fields we
        // read, must keep UNKNOWN counts — never zero (#1283 review).
        let empty = MeshFailureEvidence::from_diagnostics("pair-bob-7", 5111, &json!({}));
        assert_eq!(empty.registered_peers, None);
        assert_eq!(empty.active_connections, None);
        let unreachable = MeshFailureEvidence::unreachable("pair-alice-7", 40211);
        assert_eq!(unreachable.registered_peers, None);
        assert_eq!(unreachable.active_connections, None);
        for summary in [empty.summary(), unreachable.summary()] {
            assert!(summary.contains("registered=unknown"), "got {summary}");
            assert!(summary.contains("active=unknown"), "got {summary}");
            assert!(!summary.contains("registered=0"), "got {summary}");
            assert!(!summary.contains("MISMATCH"), "got {summary}");
        }
    }

    #[test]
    fn listener_off_the_reserved_port_is_flagged_and_classified() {
        let alice = evidence("pair-alice-7", 40211, Some("[::]:60304"), Some(0), Some(0));
        assert!(!alice.listener_on_reserved_port());
        let summary = alice.summary();
        assert!(summary.contains("expected=:40211"), "got {summary}");
        assert!(summary.contains("MISMATCH"), "got {summary}");
        let classification = classify_mesh_failure("pair-alice-7", &[alice]);
        assert!(
            classification.contains("NOT on its reserved port"),
            "got {classification}"
        );
        assert!(
            classification.contains("bound [::]:60304"),
            "got {classification}"
        );
    }

    #[test]
    fn dark_pair_reports_current_absence_only_with_transport_unknown() {
        // #1283 review (8de6edd): all-zero snapshots show the current state
        // only; they cannot establish that registration never happened.
        let alice = evidence("pair-alice-7", 40211, Some("[::]:40211"), Some(0), Some(0));
        let bob = evidence("pair-bob-7", 5111, Some("[::]:5111"), Some(0), Some(0));
        let classification = classify_mesh_failure("pair-alice-7", &[alice, bob]);
        assert!(
            classification.contains("at snapshot time no daemon registers a peer"),
            "got {classification}"
        );
        assert!(
            classification.contains("current state only"),
            "got {classification}"
        );
        assert!(!classification.contains("never"), "got {classification}");
        assert!(
            !classification.contains("INCONCLUSIVE"),
            "got {classification}"
        );
        assert!(
            classification.contains("transport state is unknown"),
            "got {classification}"
        );
        assert!(!classification.contains("raced"), "got {classification}");
    }

    #[test]
    fn disconnected_trio_zero_one_one_is_one_sided_not_a_polling_race() {
        // The #1283 review case: counts [0, 1, 1] are a disconnected trio,
        // not a poll racing a forming mesh. The zero side is the failing
        // node — /peers on it legitimately stayed empty.
        let alice = evidence("pair-alice-7", 40211, Some("[::]:40211"), Some(0), Some(0));
        let bob = evidence("pair-bob-7", 5111, Some("[::]:5111"), Some(1), Some(1));
        let carol = evidence("pair-carol-7", 6222, Some("[::]:6222"), Some(1), Some(1));
        let classification = classify_mesh_failure("pair-alice-7", &[alice, bob, carol]);
        assert!(classification.contains("one-sided"), "got {classification}");
        assert!(
            classification.contains("pair-bob-7"),
            "got {classification}"
        );
        assert!(
            classification.contains("pair-carol-7"),
            "got {classification}"
        );
        assert!(!classification.contains("raced"), "got {classification}");
    }

    #[test]
    fn unreachable_failing_daemon_is_inconclusive_not_zero_and_no_race_claim() {
        // The #1283 review case: a missing response must not become "zero
        // connections", and the surviving counts must not be read as a
        // completed mesh the poll merely raced.
        let alice = MeshFailureEvidence::unreachable("pair-alice-7", 40211);
        let bob = evidence("pair-bob-7", 5111, Some("[::]:5111"), Some(1), Some(1));
        let carol = evidence("pair-carol-7", 6222, Some("[::]:6222"), Some(1), Some(1));
        let classification = classify_mesh_failure("pair-alice-7", &[alice, bob, carol]);
        assert!(
            classification.starts_with("INCONCLUSIVE"),
            "got {classification}"
        );
        assert!(
            classification.contains("counts are unknown for pair-alice-7 (no diagnostics answer"),
            "got {classification}"
        );
        assert!(
            classification.contains("pair-bob-7 registers 1 peer; pair-carol-7 registers 1 peer"),
            "got {classification}"
        );
        assert!(!classification.contains("raced"), "got {classification}");
        assert!(
            !classification.contains("one-sided"),
            "got {classification}"
        );
    }

    #[test]
    fn failing_daemon_now_registering_peers_is_a_poll_race() {
        // Same registry on both reads: the poll saw empty for 30s, the
        // snapshot sees peers — the failing daemon registered after the last
        // read. Nothing more is claimed about the mesh.
        let alice = evidence("pair-alice-7", 40211, Some("[::]:40211"), Some(1), Some(1));
        let bob = evidence("pair-bob-7", 5111, Some("[::]:5111"), Some(1), Some(1));
        let classification = classify_mesh_failure("pair-alice-7", &[alice, bob]);
        assert!(classification.contains("raced"), "got {classification}");
        assert!(
            !classification.contains("still registering no peer"),
            "got {classification}"
        );
        assert!(
            !classification.contains("mesh completed"),
            "got {classification}"
        );
        assert!(
            classification.contains("same registry"),
            "got {classification}"
        );
    }

    #[test]
    fn active_count_never_drives_the_classification() {
        // #1283 review: in the pinned ant-quic `active` increments after
        // registration and `connected_peers` filters unroutable records, so a
        // stale record reads `active=1, registered=0`. The classifier must
        // give the same answer whatever `active` says, and must never claim
        // a live transport or an incomplete registration from it.
        let bob = evidence("pair-bob-7", 5111, Some("[::]:5111"), Some(1), Some(1));
        let mut answers = Vec::new();
        for active in [None, Some(0), Some(1), Some(3)] {
            let alice = evidence("pair-alice-7", 40211, Some("[::]:40211"), Some(0), active);
            let classification = classify_mesh_failure(
                "pair-alice-7",
                &[
                    alice,
                    evidence("pair-bob-7", 5111, Some("[::]:5111"), Some(1), Some(1)),
                ],
            );
            assert!(classification.contains("one-sided"), "got {classification}");
            assert!(
                classification.contains("transport state is unknown"),
                "got {classification}"
            );
            assert!(
                !classification.contains("transport formed"),
                "got {classification}"
            );
            assert!(
                !classification.contains("live transport connection"),
                "got {classification}"
            );
            answers.push(classification);
        }
        assert!(answers.windows(2).all(|w| w[0] == w[1]), "got {answers:?}");
        // The raw counter still reaches the log line.
        assert!(bob.summary().contains("active=1"), "got {}", bob.summary());
    }

    #[test]
    fn recovered_failing_daemon_with_a_disconnected_peer_is_not_a_complete_mesh() {
        // #1283 review (3a0cd6b): counts [1, 1, 0]. The failing daemon now
        // registers a peer, but carol registers none — the mesh is still
        // partial. Report only the failing daemon's recovery, and name carol.
        let alice = evidence("pair-alice-7", 40211, Some("[::]:40211"), Some(1), Some(1));
        let bob = evidence("pair-bob-7", 5111, Some("[::]:5111"), Some(1), Some(1));
        let carol = evidence("pair-carol-7", 6222, Some("[::]:6222"), Some(0), Some(0));
        let classification = classify_mesh_failure("pair-alice-7", &[alice, bob, carol]);
        assert!(
            classification.contains("only that daemon's current state"),
            "got {classification}"
        );
        assert!(
            classification.contains("still registering no peer: pair-carol-7"),
            "got {classification}"
        );
        assert!(
            !classification.contains("mesh completed"),
            "got {classification}"
        );
        assert!(
            !classification.contains("mesh that completed"),
            "got {classification}"
        );
    }

    #[test]
    fn recovered_failing_daemon_with_an_unanswered_peer_is_inconclusive() {
        // #1283 review (3a0cd6b, 8de6edd): counts [1, 1, unknown]. carol did
        // not answer, so the mesh is unverified — never "completed", and no
        // diagnosis is drawn from the known counts.
        let alice = evidence("pair-alice-7", 40211, Some("[::]:40211"), Some(1), Some(1));
        let bob = evidence("pair-bob-7", 5111, Some("[::]:5111"), Some(1), Some(1));
        let carol = MeshFailureEvidence::unreachable("pair-carol-7", 6222);
        let classification = classify_mesh_failure("pair-alice-7", &[alice, bob, carol]);
        assert!(
            classification.starts_with("INCONCLUSIVE"),
            "got {classification}"
        );
        assert!(
            classification.contains("counts are unknown for pair-carol-7"),
            "got {classification}"
        );
        assert!(
            classification.contains("pair-alice-7 registers 1 peer; pair-bob-7 registers 1 peer"),
            "got {classification}"
        );
        assert!(!classification.contains("raced"), "got {classification}");
        assert!(
            !classification.contains("still registering no peer"),
            "got {classification}"
        );
        assert!(
            !classification.contains("mesh completed"),
            "got {classification}"
        );
        assert!(
            !classification.contains("mesh that completed"),
            "got {classification}"
        );
    }

    #[test]
    fn zero_and_unknown_counts_are_inconclusive_not_a_dark_mesh() {
        // #1283 review (8de6edd): counts [0, unknown]. The unanswered daemon
        // may register peers, so neither "no daemon registers a peer" nor any
        // historical claim may follow. Both orders are checked.
        for failing_first in [true, false] {
            let alice = evidence("pair-alice-7", 40211, Some("[::]:40211"), Some(0), Some(0));
            let bob = MeshFailureEvidence::unreachable("pair-bob-7", 5111);
            let nodes = if failing_first {
                [alice, bob]
            } else {
                [bob, alice]
            };
            let classification = classify_mesh_failure("pair-alice-7", &nodes);
            assert!(
                classification.starts_with("INCONCLUSIVE"),
                "got {classification}"
            );
            assert!(
                classification.contains("counts are unknown for pair-bob-7"),
                "got {classification}"
            );
            assert!(
                classification.contains("Snapshot observations: pair-alice-7 registers 0 peers."),
                "got {classification}"
            );
            for forbidden in ["no daemon registers", "never", "one-sided", "raced"] {
                assert!(
                    !classification.contains(forbidden),
                    "{forbidden:?} in {classification}"
                );
            }
        }
    }

    #[test]
    fn missing_failing_evidence_is_inconclusive() {
        let bob = evidence("pair-bob-7", 5111, Some("[::]:5111"), Some(0), Some(0));
        let classification = classify_mesh_failure("pair-alice-7", &[bob]);
        assert!(
            classification.starts_with("INCONCLUSIVE"),
            "got {classification}"
        );
    }
}
