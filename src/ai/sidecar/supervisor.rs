//! Child-process supervisor for the pinned `llama-server` sidecar (E2a, D13).

use std::fmt;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::ai::sidecar::pidfile::{
    reclaim_orphan, remove_pidfile, terminate_process_group, write_pidfile, SidecarPidRecord,
};
use crate::ai::sidecar::router::{discover_shared_router, probe_shared_router_url};
use crate::ai::sidecar::SidecarError;

/// Environment variable used to pass the per-boot bearer key exclusively via child env.
pub const LLAMA_API_KEY_ENV: &str = "LLAMA_API_KEY";

/// Fixed router-mode argument table for `llama-server`.
///
/// Kept in a single constant table so experimental server-side tool execution, MCP,
/// and RPC flags cannot be introduced accidentally (threat model section 2.3, D7).
pub const SIDECAR_ROUTER_ARGS: &[&str] = &["--host", "127.0.0.1", "--jinja", "--models-dir"];

/// Flags that MUST NEVER be passed to `llama-server` (threat model section 2.3, D7).
pub const FORBIDDEN_SIDECAR_FLAGS: &[&str] = &[
    "--tools",
    "--mcp",
    "--mcp-server",
    "--mcp-config",
    "--rpc",
    "--rpc-server",
    "--api-key",
];

const BEARER_KEY_BYTES: usize = 32;
const SHUTDOWN_REAP_POLL: Duration = Duration::from_millis(20);

/// Callback invoked when the sidecar remains idle past `idle_unload_timeout`.
pub type IdleUnloadHook = Arc<dyn Fn() + Send + Sync>;

/// Per-boot 32-byte random bearer key for authenticating daemon-to-sidecar requests.
///
/// Zeroized on drop and redacted in `Debug`/`Display` so it is never logged.
#[derive(Clone)]
pub struct SidecarBearerKey(Zeroizing<String>);

impl SidecarBearerKey {
    /// Generate a fresh 32-byte CSPRNG bearer key encoded as 64 lowercase hex characters.
    #[must_use]
    pub fn generate() -> Self {
        let mut raw = Zeroizing::new([0u8; BEARER_KEY_BYTES]);
        OsRng.fill_bytes(raw.as_mut());
        Self(Zeroizing::new(hex::encode(raw.as_ref())))
    }

    /// Expose the raw key string solely for child environment injection or Authorization headers.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SidecarBearerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SidecarBearerKey(<redacted>)")
    }
}

impl fmt::Display for SidecarBearerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SidecarBearerKey(<redacted>)")
    }
}

/// Build the argv vector for launching `llama-server` in loopback router mode.
///
/// Uses [`SIDECAR_ROUTER_ARGS`] and asserts that no flag from [`FORBIDDEN_SIDECAR_FLAGS`]
/// appears in the resulting argument list.
pub fn build_sidecar_args(port: u16, models_dir: &Path) -> Result<Vec<String>, SidecarError> {
    let models_dir_str = models_dir
        .to_str()
        .ok_or_else(|| SidecarError::ForbiddenArgument("non-UTF-8 models_dir".to_string()))?;
    if models_dir_str.contains('\0') {
        return Err(SidecarError::ForbiddenArgument(
            "NUL byte in models_dir".to_string(),
        ));
    }

    let args = vec![
        SIDECAR_ROUTER_ARGS[0].to_string(),
        SIDECAR_ROUTER_ARGS[1].to_string(),
        "--port".to_string(),
        port.to_string(),
        SIDECAR_ROUTER_ARGS[2].to_string(),
        SIDECAR_ROUTER_ARGS[3].to_string(),
        models_dir_str.to_string(),
    ];

    for (idx, arg) in args.iter().enumerate() {
        // Skip the value slot of `--models-dir` when checking option names.
        if idx == args.len() - 1 {
            continue;
        }
        let lower = arg.to_ascii_lowercase();
        for forbidden in FORBIDDEN_SIDECAR_FLAGS {
            if lower == *forbidden || lower.starts_with(&format!("{forbidden}=")) {
                return Err(SidecarError::ForbiddenArgument(arg.clone()));
            }
        }
    }

    Ok(args)
}

/// Compute saturating exponential restart backoff capped at `max`.
#[must_use]
pub fn compute_backoff(initial: Duration, max: Duration, attempt: u32) -> Duration {
    let factor = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
    initial.saturating_mul(factor).min(max)
}

/// Runtime state of a [`SidecarSupervisor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarMode {
    /// Supervised child process managed by this supervisor.
    Managed {
        /// Loopback base URL (`http://127.0.0.1:<port>`).
        base_url: String,
        /// Current child OS PID.
        pid: u32,
        /// Number of crash restarts completed since [`SidecarSupervisor::start`].
        restart_count: u32,
    },
    /// Healthy pre-existing shared router discovered via `FAE_LLAMA_SHARED_SERVER_URL`.
    External {
        /// Validated loopback base URL.
        base_url: String,
    },
    /// Not running (before start, after clean shutdown, or after restart cap exhaustion).
    Stopped {
        /// Human-readable reason if stopped due to failure or restart cap exhaustion.
        reason: Option<String>,
    },
}

/// Configuration for [`SidecarSupervisor`].
#[derive(Debug, Clone)]
pub struct SidecarConfig {
    /// Path to the verified `llama-server` executable.
    pub executable: PathBuf,
    /// Directory passed to `--models-dir` for router mode.
    pub models_dir: PathBuf,
    /// Pidfile path used for exe-verified orphan reclaim on startup.
    pub pidfile: PathBuf,
    /// Timeout for a single `/health` HTTP probe.
    pub health_probe_timeout: Duration,
    /// Maximum time to wait for a newly spawned child to pass `/health`.
    pub startup_health_timeout: Duration,
    /// Poll interval while waiting for startup `/health`.
    pub health_poll_interval: Duration,
    /// Initial delay before restarting a crashed child.
    pub initial_restart_backoff: Duration,
    /// Ceiling on exponential restart backoff.
    pub max_restart_backoff: Duration,
    /// Maximum crash restarts before stopping (daemon remains unaffected).
    pub max_restarts: u32,
    /// Grace period between `SIGTERM` and `SIGKILL` on shutdown or orphan reclaim.
    pub shutdown_grace_period: Duration,
    /// Optional idle duration after which the idle-unload hook fires.
    pub idle_unload_timeout: Option<Duration>,
    /// Override for `FAE_LLAMA_SHARED_SERVER_URL` discovery:
    /// - `None`: read `FAE_LLAMA_SHARED_SERVER_URL` from the process environment.
    /// - `Some(Some(url))`: probe `url` instead of reading the environment.
    /// - `Some(None)`: disable shared-router discovery.
    pub shared_router_override: Option<Option<String>>,
}

impl SidecarConfig {
    /// Construct a configuration with conservative production defaults.
    #[must_use]
    pub fn new(executable: PathBuf, models_dir: PathBuf, pidfile: PathBuf) -> Self {
        Self {
            executable,
            models_dir,
            pidfile,
            health_probe_timeout: Duration::from_secs(2),
            startup_health_timeout: Duration::from_secs(30),
            health_poll_interval: Duration::from_millis(100),
            initial_restart_backoff: Duration::from_millis(250),
            max_restart_backoff: Duration::from_secs(30),
            max_restarts: 5,
            shutdown_grace_period: Duration::from_secs(3),
            idle_unload_timeout: Some(Duration::from_secs(300)),
            shared_router_override: None,
        }
    }
}

/// Supervisor managing either an external shared router or a single supervised `llama-server` child.
pub struct SidecarSupervisor {
    config: SidecarConfig,
    http_client: reqwest::Client,
    mode_tx: watch::Sender<SidecarMode>,
    mode_rx: watch::Receiver<SidecarMode>,
    shutdown_tx: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
    bearer_key: Option<SidecarBearerKey>,
    active_pid: Arc<AtomicU32>,
    last_activity: Arc<Mutex<Instant>>,
    idle_unload_hook: Option<IdleUnloadHook>,
}

impl SidecarSupervisor {
    /// Create a new stopped [`SidecarSupervisor`].
    pub fn new(config: SidecarConfig) -> Result<Self, SidecarError> {
        let http_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| SidecarError::Internal(format!("failed to build loopback client: {e}")))?;
        let (mode_tx, mode_rx) = watch::channel(SidecarMode::Stopped { reason: None });
        Ok(Self {
            config,
            http_client,
            mode_tx,
            mode_rx,
            shutdown_tx: None,
            task: None,
            bearer_key: None,
            active_pid: Arc::new(AtomicU32::new(0)),
            last_activity: Arc::new(Mutex::new(Instant::now())),
            idle_unload_hook: None,
        })
    }

    /// Attach a callback fired when the managed sidecar sits idle past `idle_unload_timeout`.
    #[must_use]
    pub fn with_idle_unload_hook(mut self, hook: IdleUnloadHook) -> Self {
        self.idle_unload_hook = Some(hook);
        self
    }

    /// Current runtime state of the supervisor.
    #[must_use]
    pub fn mode(&self) -> SidecarMode {
        self.mode_rx.borrow().clone()
    }

    /// Subscribe to state transitions (restarts, shutdown, external attachment).
    #[must_use]
    pub fn subscribe_mode(&self) -> watch::Receiver<SidecarMode> {
        self.mode_rx.clone()
    }

    /// Returns `true` when reusing an external shared router.
    #[must_use]
    pub fn is_external(&self) -> bool {
        matches!(*self.mode_rx.borrow(), SidecarMode::External { .. })
    }

    /// Active loopback base URL, if running in managed or external mode.
    #[must_use]
    pub fn base_url(&self) -> Option<String> {
        match &*self.mode_rx.borrow() {
            SidecarMode::Managed { base_url, .. } | SidecarMode::External { base_url } => {
                Some(base_url.clone())
            }
            SidecarMode::Stopped { .. } => None,
        }
    }

    /// Per-boot bearer key when running a managed child (`None` in external or stopped mode).
    #[must_use]
    pub fn bearer_key(&self) -> Option<&SidecarBearerKey> {
        self.bearer_key.as_ref()
    }

    /// Record inference activity to reset the idle-unload timer.
    pub fn record_activity(&self) {
        if let Ok(mut guard) = self.last_activity.lock() {
            *guard = Instant::now();
        }
    }

    /// Start supervision: reuse a healthy shared router if available, otherwise spawn and supervise.
    pub async fn start(&mut self) -> Result<SidecarMode, SidecarError> {
        if self.task.is_some() || !matches!(self.mode(), SidecarMode::Stopped { .. }) {
            return Ok(self.mode());
        }

        let shared = match &self.config.shared_router_override {
            None => discover_shared_router(self.config.health_probe_timeout).await,
            Some(Some(url)) => probe_shared_router_url(url, self.config.health_probe_timeout).await,
            Some(None) => None,
        };
        if let Some(router) = shared {
            let mode = SidecarMode::External {
                base_url: router.base_url,
            };
            let _ = self.mode_tx.send(mode.clone());
            info!("reusing healthy external shared llama-server router");
            return Ok(mode);
        }

        let pidfile = self.config.pidfile.clone();
        let exe = self.config.executable.clone();
        let grace = self.config.shutdown_grace_period;
        let _reclaim = tokio::task::spawn_blocking(move || reclaim_orphan(&pidfile, &exe, grace))
            .await
            .map_err(|e| SidecarError::Internal(format!("orphan reclaim task failed: {e}")))??;

        let bearer_key = SidecarBearerKey::generate();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let spawned = match spawn_and_wait_healthy(
            &self.config,
            &self.http_client,
            &bearer_key,
            None,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                let _ = self.mode_tx.send(SidecarMode::Stopped {
                    reason: Some(err.to_string()),
                });
                return Err(err);
            }
        };

        self.active_pid.store(spawned.pid, Ordering::Release);
        self.record_activity();
        let initial_mode = SidecarMode::Managed {
            base_url: spawned.base_url.clone(),
            pid: spawned.pid,
            restart_count: 0,
        };
        let _ = self.mode_tx.send(initial_mode.clone());

        self.bearer_key = Some(bearer_key.clone());
        self.shutdown_tx = Some(shutdown_tx);

        let task = tokio::spawn(supervise_loop(SupervisorLoopCtx {
            config: self.config.clone(),
            http_client: self.http_client.clone(),
            bearer_key,
            mode_tx: self.mode_tx.clone(),
            shutdown_rx,
            active_pid: Arc::clone(&self.active_pid),
            last_activity: Arc::clone(&self.last_activity),
            idle_unload_hook: self.idle_unload_hook.clone(),
            child: spawned.child,
            current_pid: spawned.pid,
        }));
        self.task = Some(task);

        Ok(initial_mode)
    }

    /// Perform an explicit `/health` probe against the active endpoint.
    pub async fn probe_health(&self) -> Result<(), SidecarError> {
        let Some(base_url) = self.base_url() else {
            return Err(SidecarError::NotRunning);
        };
        probe_health_once(
            &self.http_client,
            &base_url,
            self.bearer_key.as_ref(),
            self.config.health_probe_timeout,
        )
        .await
    }

    /// Cleanly stop the supervised child and its process group, removing the pidfile.
    pub async fn shutdown(&mut self) -> Result<(), SidecarError> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        self.active_pid.store(0, Ordering::Release);
        self.bearer_key = None;
        let _ = self.mode_tx.send(SidecarMode::Stopped { reason: None });
        Ok(())
    }
}

impl Drop for SidecarSupervisor {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        let pid = self.active_pid.swap(0, Ordering::AcqRel);
        if pid != 0 {
            terminate_process_group(pid, Duration::from_millis(100));
            let _ = remove_pidfile(&self.config.pidfile);
        }
    }
}

struct SpawnedChild {
    child: Child,
    pid: u32,
    base_url: String,
}

struct SupervisorLoopCtx {
    config: SidecarConfig,
    http_client: reqwest::Client,
    bearer_key: SidecarBearerKey,
    mode_tx: watch::Sender<SidecarMode>,
    shutdown_rx: watch::Receiver<bool>,
    active_pid: Arc<AtomicU32>,
    last_activity: Arc<Mutex<Instant>>,
    idle_unload_hook: Option<IdleUnloadHook>,
    child: Child,
    current_pid: u32,
}

async fn supervise_loop(mut ctx: SupervisorLoopCtx) {
    let mut restart_count: u32 = 0;
    let mut idle_fired = false;
    let mut last_seen_activity = read_instant(&ctx.last_activity);

    loop {
        let now_activity = read_instant(&ctx.last_activity);
        if now_activity != last_seen_activity {
            last_seen_activity = now_activity;
            idle_fired = false;
        }

        let idle_wait = match (
            ctx.config.idle_unload_timeout,
            &ctx.idle_unload_hook,
            idle_fired,
        ) {
            (Some(timeout), Some(_), false) => {
                let remaining = timeout.saturating_sub(last_seen_activity.elapsed());
                Some(remaining)
            }
            (Some(timeout), Some(_), true) => {
                // Re-check periodically so a later `record_activity()` rearms the timer.
                Some(timeout.min(Duration::from_millis(250)))
            }
            _ => None,
        };

        tokio::select! {
            _ = ctx.shutdown_rx.changed() => {
                if *ctx.shutdown_rx.borrow() {
                    stop_child_and_group(&mut ctx.child, ctx.current_pid, ctx.config.shutdown_grace_period).await;
                    ctx.active_pid.store(0, Ordering::Release);
                    let _ = remove_pidfile(&ctx.config.pidfile);
                    let _ = ctx.mode_tx.send(SidecarMode::Stopped { reason: None });
                    return;
                }
            }
            wait_res = ctx.child.wait() => {
                let status_str = match wait_res {
                    Ok(status) => status.to_string(),
                    Err(e) => format!("wait error: {e}"),
                };
                warn!(pid = ctx.current_pid, status = %status_str, "sidecar child exited unexpectedly");
                terminate_process_group(ctx.current_pid, Duration::from_millis(100));
                ctx.active_pid.store(0, Ordering::Release);
                let _ = remove_pidfile(&ctx.config.pidfile);

                match restart_with_backoff(&mut ctx, &mut restart_count).await {
                    RestartOutcome::Restarted(spawned) => {
                        ctx.child = spawned.child;
                        ctx.current_pid = spawned.pid;
                        ctx.active_pid.store(spawned.pid, Ordering::Release);
                        if let Ok(mut guard) = ctx.last_activity.lock() {
                            *guard = Instant::now();
                            last_seen_activity = *guard;
                        }
                        idle_fired = false;
                        let _ = ctx.mode_tx.send(SidecarMode::Managed {
                            base_url: spawned.base_url,
                            pid: spawned.pid,
                            restart_count,
                        });
                    }
                    RestartOutcome::ShutdownRequested => {
                        let _ = ctx.mode_tx.send(SidecarMode::Stopped { reason: None });
                        return;
                    }
                    RestartOutcome::CapExhausted(reason) => {
                        warn!(restarts = restart_count, %reason, "sidecar supervisor stopping; daemon unaffected");
                        let _ = ctx.mode_tx.send(SidecarMode::Stopped { reason: Some(reason) });
                        return;
                    }
                }
            }
            _ = sleep_optional(idle_wait) => {
                let current_activity = read_instant(&ctx.last_activity);
                if current_activity != last_seen_activity {
                    last_seen_activity = current_activity;
                    idle_fired = false;
                    continue;
                }
                if !idle_fired {
                    if let (Some(timeout), Some(hook)) = (ctx.config.idle_unload_timeout, &ctx.idle_unload_hook) {
                        if last_seen_activity.elapsed() >= timeout {
                            idle_fired = true;
                            debug!("sidecar idle-unload timeout reached; invoking hook");
                            hook();
                        }
                    }
                }
            }
        }
    }
}

enum RestartOutcome {
    Restarted(SpawnedChild),
    ShutdownRequested,
    CapExhausted(String),
}

async fn restart_with_backoff(
    ctx: &mut SupervisorLoopCtx,
    restart_count: &mut u32,
) -> RestartOutcome {
    loop {
        if *restart_count >= ctx.config.max_restarts {
            return RestartOutcome::CapExhausted(format!(
                "sidecar restart cap ({}) exhausted",
                ctx.config.max_restarts
            ));
        }

        let delay = compute_backoff(
            ctx.config.initial_restart_backoff,
            ctx.config.max_restart_backoff,
            *restart_count,
        );
        tokio::select! {
            _ = ctx.shutdown_rx.changed() => {
                if *ctx.shutdown_rx.borrow() {
                    return RestartOutcome::ShutdownRequested;
                }
            }
            _ = tokio::time::sleep(delay) => {}
        }

        *restart_count = restart_count.saturating_add(1);
        match spawn_and_wait_healthy(
            &ctx.config,
            &ctx.http_client,
            &ctx.bearer_key,
            Some(&mut ctx.shutdown_rx),
        )
        .await
        {
            Ok(spawned) => return RestartOutcome::Restarted(spawned),
            Err(SidecarError::NotRunning) => return RestartOutcome::ShutdownRequested,
            Err(err) => {
                warn!(
                    attempt = *restart_count,
                    max = ctx.config.max_restarts,
                    error = %err,
                    "sidecar restart attempt failed"
                );
            }
        }
    }
}

async fn spawn_and_wait_healthy(
    config: &SidecarConfig,
    http_client: &reqwest::Client,
    bearer_key: &SidecarBearerKey,
    mut shutdown_rx: Option<&mut watch::Receiver<bool>>,
) -> Result<SpawnedChild, SidecarError> {
    let port = allocate_loopback_port()?;
    let args = build_sidecar_args(port, &config.models_dir)?;
    let base_url = format!("http://127.0.0.1:{port}");

    let mut cmd = Command::new(&config.executable);
    cmd.args(&args)
        .env(LLAMA_API_KEY_ENV, bearer_key.expose())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    #[cfg(unix)]
    {
        // Put the child in its own process group so shutdown cleanly terminates grandchildren too.
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(|source| SidecarError::SpawnFailed {
        path: config.executable.clone(),
        source,
    })?;
    let pid = child
        .id()
        .ok_or_else(|| SidecarError::Internal("spawned sidecar child had no OS pid".to_string()))?;

    write_pidfile(
        &config.pidfile,
        &SidecarPidRecord {
            pid,
            exe_path: config.executable.clone(),
        },
    )?;

    let deadline = Instant::now() + config.startup_health_timeout;
    loop {
        if let Some(rx) = shutdown_rx.as_deref() {
            if *rx.borrow() {
                stop_child_and_group(&mut child, pid, config.shutdown_grace_period).await;
                let _ = remove_pidfile(&config.pidfile);
                return Err(SidecarError::NotRunning);
            }
        }

        if let Some(status) = child
            .try_wait()
            .map_err(|e| SidecarError::Internal(format!("failed checking child status: {e}")))?
        {
            let _ = remove_pidfile(&config.pidfile);
            return Err(SidecarError::ChildExitedEarly {
                status: status.to_string(),
            });
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            stop_child_and_group(&mut child, pid, config.shutdown_grace_period).await;
            let _ = remove_pidfile(&config.pidfile);
            return Err(SidecarError::StartupHealthTimeout {
                timeout_ms: config.startup_health_timeout.as_millis() as u64,
            });
        }

        let probe_timeout = config.health_probe_timeout.min(remaining);
        if probe_health_once(http_client, &base_url, Some(bearer_key), probe_timeout)
            .await
            .is_ok()
        {
            return Ok(SpawnedChild {
                child,
                pid,
                base_url,
            });
        }

        let sleep_dur = config
            .health_poll_interval
            .min(deadline.saturating_duration_since(Instant::now()));
        if let Some(rx) = shutdown_rx.as_deref_mut() {
            tokio::select! {
                _ = rx.changed() => {}
                _ = tokio::time::sleep(sleep_dur) => {}
            }
        } else {
            tokio::time::sleep(sleep_dur).await;
        }
    }
}

async fn probe_health_once(
    http_client: &reqwest::Client,
    base_url: &str,
    bearer_key: Option<&SidecarBearerKey>,
    timeout: Duration,
) -> Result<(), SidecarError> {
    let url = format!("{base_url}/health");
    let mut req = http_client.get(&url).timeout(timeout);
    if let Some(key) = bearer_key {
        req = req.header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {}", key.expose()),
        );
    }
    let response = req
        .send()
        .await
        .map_err(|e| SidecarError::HealthProbeFailed(e.to_string()))?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(SidecarError::HealthProbeFailed(format!(
            "HTTP {}",
            response.status()
        )))
    }
}

fn allocate_loopback_port() -> Result<u16, SidecarError> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|source| SidecarError::Io {
        path: PathBuf::from("127.0.0.1:0"),
        source,
    })?;
    let port = listener
        .local_addr()
        .map_err(|source| SidecarError::Io {
            path: PathBuf::from("127.0.0.1:0"),
            source,
        })?
        .port();
    Ok(port)
}

async fn stop_child_and_group(child: &mut Child, pid: u32, grace_period: Duration) {
    #[cfg(unix)]
    {
        if let Ok(raw_pid) = libc::pid_t::try_from(pid) {
            if raw_pid > 1 {
                // SAFETY: `getpgid` reads kernel metadata; `kill(-raw_pid, SIGTERM)` targets
                // only the child's own process group when `raw_pid` is group leader.
                let pgid = unsafe { libc::getpgid(raw_pid) };
                let target = if pgid == raw_pid { -raw_pid } else { raw_pid };
                let _ = unsafe { libc::kill(target, libc::SIGTERM) };

                let deadline = Instant::now() + grace_period;
                while Instant::now() < deadline {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        // Ensure any straggler grandchildren in the process group are gone.
                        if pgid == raw_pid {
                            let _ = unsafe { libc::kill(-raw_pid, libc::SIGKILL) };
                        }
                        return;
                    }
                    tokio::time::sleep(SHUTDOWN_REAP_POLL).await;
                }
                let _ = unsafe { libc::kill(target, libc::SIGKILL) };
            }
        }
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
}

fn read_instant(mutex: &Mutex<Instant>) -> Instant {
    mutex.lock().map(|g| *g).unwrap_or_else(|e| *e.into_inner())
}

async fn sleep_optional(duration: Option<Duration>) {
    match duration {
        Some(d) => tokio::time::sleep(d).await,
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai::sidecar::pidfile::is_process_alive;
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::Router;
    use std::sync::atomic::AtomicUsize;
    use tempfile::TempDir;

    /// Write a tiny Python HTTP fake child that binds `--host`/`--port`, requires
    /// `LLAMA_API_KEY` in env, serves `/health`, and optionally spawns a grandchild
    /// `sleep` in the same process group to prove group teardown.
    fn write_fake_sidecar(dir: &Path, spawn_grandchild: bool, healthy: bool) -> (PathBuf, PathBuf) {
        let script_path = dir.join("fake-llama-server");
        let grandchild_pid_file = dir.join("grandchild.pid");
        let health_status = if healthy { 200 } else { 503 };
        let grandchild_block = if spawn_grandchild {
            format!(
                r#"
gc = subprocess.Popen(["/bin/sleep", "60"])
with open({gc_path:?}, "w") as f:
    f.write(str(gc.pid))
"#,
                gc_path = grandchild_pid_file.to_string_lossy()
            )
        } else {
            String::new()
        };

        let script = format!(
            r#"#!/usr/bin/env python3
import http.server, os, signal, subprocess, sys

host = "127.0.0.1"
port = 0
argv = sys.argv[1:]
i = 0
while i < len(argv):
    if argv[i] == "--host" and i + 1 < len(argv):
        host = argv[i + 1]
        i += 2
    elif argv[i] == "--port" and i + 1 < len(argv):
        port = int(argv[i + 1])
        i += 2
    else:
        i += 1

api_key = os.environ.get("LLAMA_API_KEY", "")
if not api_key or len(api_key) != 64:
    sys.exit(42)

{grandchild_block}

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            auth = self.headers.get("Authorization", "")
            if auth != "Bearer " + api_key:
                self.send_response(401)
                self.end_headers()
                return
            self.send_response({health_status})
            self.end_headers()
            self.wfile.write(b'{{"status":"ok"}}')
        else:
            self.send_response(404)
            self.end_headers()
    def log_message(self, format, *args):
        pass

server = http.server.ThreadingHTTPServer((host, port), Handler)
signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
server.serve_forever()
"#
        );

        std::fs::write(&script_path, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        (script_path, grandchild_pid_file)
    }

    #[cfg(target_os = "macos")]
    fn inspect_live_process_argv(pid: u32) -> Vec<String> {
        let pid_i = libc::c_int::try_from(pid).unwrap();
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid_i];
        let mut size: libc::size_t = 0;
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        assert_eq!(rc, 0, "sysctl KERN_PROCARGS2 size query failed");
        let mut buf = vec![0u8; size];
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        assert_eq!(rc, 0, "sysctl KERN_PROCARGS2 read failed");
        let argc = i32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
        // Skip exec_path (NUL-terminated) and trailing NUL padding before argv[0].
        let mut pos = 4;
        while pos < size && buf[pos] != 0 {
            pos += 1;
        }
        while pos < size && buf[pos] == 0 {
            pos += 1;
        }
        let mut args = Vec::with_capacity(argc);
        for _ in 0..argc {
            let start = pos;
            while pos < size && buf[pos] != 0 {
                pos += 1;
            }
            args.push(String::from_utf8_lossy(&buf[start..pos]).into_owned());
            pos += 1;
            if pos >= size {
                break;
            }
        }
        args
    }

    #[cfg(target_os = "linux")]
    fn inspect_live_process_argv(pid: u32) -> Vec<String> {
        let raw = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
        raw.split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect()
    }

    fn fast_test_config(exe: PathBuf, models_dir: PathBuf, pidfile: PathBuf) -> SidecarConfig {
        let mut cfg = SidecarConfig::new(exe, models_dir, pidfile);
        cfg.health_probe_timeout = Duration::from_secs(2);
        cfg.startup_health_timeout = Duration::from_secs(10);
        cfg.health_poll_interval = Duration::from_millis(40);
        cfg.initial_restart_backoff = Duration::from_millis(50);
        cfg.max_restart_backoff = Duration::from_millis(200);
        cfg.max_restarts = 3;
        cfg.shutdown_grace_period = Duration::from_millis(500);
        cfg.idle_unload_timeout = None;
        cfg.shared_router_override = Some(None);
        cfg
    }

    #[test]
    fn build_sidecar_args_matches_table_and_excludes_forbidden_flags() {
        let args = build_sidecar_args(41234, Path::new("/tmp/models")).unwrap();
        assert_eq!(
            args,
            vec![
                "--host",
                "127.0.0.1",
                "--port",
                "41234",
                "--jinja",
                "--models-dir",
                "/tmp/models",
            ]
        );
        for forbidden in FORBIDDEN_SIDECAR_FLAGS {
            assert!(
                !args.iter().any(|a| a.eq_ignore_ascii_case(forbidden)),
                "forbidden flag {forbidden} appeared in sidecar args"
            );
        }
    }

    #[test]
    fn bearer_key_is_random_32_bytes_and_redacted_in_debug_and_display() {
        let k1 = SidecarBearerKey::generate();
        let k2 = SidecarBearerKey::generate();
        assert_eq!(k1.expose().len(), 64);
        assert_ne!(k1.expose(), k2.expose());
        assert_eq!(format!("{k1:?}"), "SidecarBearerKey(<redacted>)");
        assert_eq!(format!("{k1}"), "SidecarBearerKey(<redacted>)");
        assert!(!format!("{k1:?}").contains(k1.expose()));
    }

    #[test]
    fn compute_backoff_grows_exponentially_caps_and_never_overflows() {
        let init = Duration::from_millis(100);
        let max = Duration::from_millis(500);
        assert_eq!(compute_backoff(init, max, 0), Duration::from_millis(100));
        assert_eq!(compute_backoff(init, max, 1), Duration::from_millis(200));
        assert_eq!(compute_backoff(init, max, 2), Duration::from_millis(400));
        assert_eq!(compute_backoff(init, max, 3), Duration::from_millis(500));
        assert_eq!(compute_backoff(init, max, 100), Duration::from_millis(500));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn supervisor_starts_hides_key_from_cmdline_restarts_after_sigkill_and_shuts_down_group()
    {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        std::fs::create_dir_all(&models_dir).unwrap();
        let pidfile = dir.path().join("sidecar.pid");
        let (fake_exe, gc_pid_file) = write_fake_sidecar(dir.path(), true, true);

        let cfg = fast_test_config(fake_exe, models_dir, pidfile.clone());
        let mut sup = SidecarSupervisor::new(cfg).unwrap();
        let mut mode_rx = sup.subscribe_mode();

        let mode = sup.start().await.unwrap();
        let (first_pid, first_url) = match mode {
            SidecarMode::Managed {
                base_url,
                pid,
                restart_count,
            } => {
                assert_eq!(restart_count, 0);
                assert!(base_url.starts_with("http://127.0.0.1:"));
                (pid, base_url)
            }
            other => panic!("expected Managed mode, got {other:?}"),
        };

        sup.probe_health().await.unwrap();
        assert!(pidfile.exists());

        // Inspect the live child's OS argv to prove LLAMA_API_KEY is never in cmdline.
        let key_plain = sup.bearer_key().unwrap().expose().to_string();
        let live_argv = inspect_live_process_argv(first_pid);
        assert!(
            !live_argv.iter().any(|arg| arg.contains(&key_plain)),
            "bearer key leaked into child argv: {live_argv:?}"
        );
        assert!(live_argv.iter().any(|arg| arg == "--jinja"));
        assert!(live_argv.iter().any(|arg| arg == "--models-dir"));
        for forbidden in FORBIDDEN_SIDECAR_FLAGS {
            assert!(!live_argv.iter().any(|arg| arg == forbidden));
        }

        // Kill child with SIGKILL and assert supervisor restarts it with a new PID.
        unsafe {
            libc::kill(first_pid as libc::pid_t, libc::SIGKILL);
        }

        let restarted_pid = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                mode_rx.changed().await.unwrap();
                if let SidecarMode::Managed {
                    pid,
                    restart_count,
                    base_url,
                } = mode_rx.borrow().clone()
                {
                    if restart_count >= 1 && pid != first_pid {
                        assert!(base_url.starts_with("http://127.0.0.1:"));
                        let _ = first_url;
                        break pid;
                    }
                }
            }
        })
        .await
        .expect("supervisor did not restart child after SIGKILL");

        sup.probe_health().await.unwrap();

        // Read the restarted child's grandchild PID so we verify group shutdown kills it too.
        let gc_pid: u32 = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(text) = std::fs::read_to_string(&gc_pid_file) {
                    if let Ok(p) = text.trim().parse::<u32>() {
                        if is_process_alive(p) {
                            break p;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("fake child did not write grandchild pid");

        sup.shutdown().await.unwrap();
        assert!(matches!(sup.mode(), SidecarMode::Stopped { reason: None }));
        assert!(!pidfile.exists());
        assert!(
            !is_process_alive(restarted_pid),
            "sidecar child survived shutdown"
        );
        // Wait briefly for OS to finish reaping grandchild killed by SIGKILL to -pgid.
        tokio::time::timeout(Duration::from_secs(2), async {
            while is_process_alive(gc_pid) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("grandchild in sidecar process group survived shutdown");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn supervisor_respects_restart_cap_and_leaves_daemon_unaffected() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        std::fs::create_dir_all(&models_dir).unwrap();
        let pidfile = dir.path().join("sidecar.pid");
        let (fake_exe, _) = write_fake_sidecar(dir.path(), false, true);

        let mut cfg = fast_test_config(fake_exe, models_dir, pidfile.clone());
        cfg.max_restarts = 1;
        let mut sup = SidecarSupervisor::new(cfg).unwrap();
        let mut mode_rx = sup.subscribe_mode();

        let first_pid = match sup.start().await.unwrap() {
            SidecarMode::Managed { pid, .. } => pid,
            other => panic!("expected Managed, got {other:?}"),
        };

        // First crash -> restarts (restart_count == 1).
        unsafe {
            libc::kill(first_pid as libc::pid_t, libc::SIGKILL);
        }
        let second_pid = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                mode_rx.changed().await.unwrap();
                if let SidecarMode::Managed {
                    pid,
                    restart_count: 1,
                    ..
                } = mode_rx.borrow().clone()
                {
                    break pid;
                }
            }
        })
        .await
        .expect("first restart timed out");

        // Second crash -> cap (1) exhausted -> transitions cleanly to Stopped with reason.
        unsafe {
            libc::kill(second_pid as libc::pid_t, libc::SIGKILL);
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                mode_rx.changed().await.unwrap();
                if let SidecarMode::Stopped { reason: Some(_) } = mode_rx.borrow().clone() {
                    break;
                }
            }
        })
        .await
        .expect("restart cap exhaustion not reported");

        assert!(!pidfile.exists());
        sup.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn supervisor_reuses_healthy_external_shared_router_without_spawning() {
        let app = Router::new().route("/health", get(|| async { StatusCode::OK }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = TempDir::new().unwrap();
        let pidfile = dir.path().join("sidecar.pid");
        let shared_url = format!("http://127.0.0.1:{}", addr.port());

        // Deliberately point executable at a nonexistent path: external mode MUST NOT spawn it.
        let mut cfg = fast_test_config(
            dir.path().join("nonexistent-llama-server"),
            dir.path().join("models"),
            pidfile.clone(),
        );
        cfg.shared_router_override = Some(Some(shared_url.clone()));

        let mut sup = SidecarSupervisor::new(cfg).unwrap();
        let mode = sup.start().await.unwrap();
        assert_eq!(
            mode,
            SidecarMode::External {
                base_url: shared_url.clone()
            }
        );
        assert!(sup.is_external());
        assert_eq!(sup.base_url().as_deref(), Some(shared_url.as_str()));
        assert!(sup.bearer_key().is_none());
        assert!(!pidfile.exists());
        sup.probe_health().await.unwrap();

        sup.shutdown().await.unwrap();
        server.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn supervisor_cleans_stale_pidfile_on_start_and_fires_idle_unload_hook() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        std::fs::create_dir_all(&models_dir).unwrap();
        let pidfile = dir.path().join("sidecar.pid");
        let (fake_exe, _) = write_fake_sidecar(dir.path(), false, true);

        // Pre-seed a stale pidfile pointing at a dead PID.
        let mut dead = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .unwrap();
        let dead_pid = dead.id();
        let _ = dead.wait();
        write_pidfile(
            &pidfile,
            &SidecarPidRecord {
                pid: dead_pid,
                exe_path: fake_exe.clone(),
            },
        )
        .unwrap();

        let idle_fires = Arc::new(AtomicUsize::new(0));
        let idle_fires_cb = Arc::clone(&idle_fires);
        let mut cfg = fast_test_config(fake_exe, models_dir, pidfile);
        cfg.idle_unload_timeout = Some(Duration::from_millis(80));

        let mut sup = SidecarSupervisor::new(cfg)
            .unwrap()
            .with_idle_unload_hook(Arc::new(move || {
                idle_fires_cb.fetch_add(1, Ordering::SeqCst);
            }));

        sup.start().await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while idle_fires.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("idle-unload callback did not fire");

        // Firing once does not spam continuously until activity rearms the timer.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(idle_fires.load(Ordering::SeqCst), 1);

        sup.record_activity();
        tokio::time::timeout(Duration::from_secs(2), async {
            while idle_fires.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("idle-unload callback did not re-fire after record_activity");

        sup.shutdown().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn supervisor_unhealthy_child_fails_cleanly_without_leaking_process() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        std::fs::create_dir_all(&models_dir).unwrap();
        let pidfile = dir.path().join("sidecar.pid");
        let (fake_exe, _) = write_fake_sidecar(dir.path(), false, false);

        let mut cfg = fast_test_config(fake_exe, models_dir, pidfile.clone());
        cfg.startup_health_timeout = Duration::from_millis(300);
        let mut sup = SidecarSupervisor::new(cfg).unwrap();

        let err = sup.start().await.unwrap_err();
        assert!(matches!(err, SidecarError::StartupHealthTimeout { .. }));
        assert!(matches!(
            sup.mode(),
            SidecarMode::Stopped { reason: Some(_) }
        ));
        assert!(!pidfile.exists());
    }
}
