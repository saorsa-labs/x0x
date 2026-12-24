//! Child-process supervisor for the pinned `llama-server` sidecar (E2a, D13).

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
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

use crate::ai::sidecar::fetch::{
    verify_file_sha256_open, verify_release_dir_entries, InstalledSidecar, VerifiedSidecarFile,
};
use crate::ai::sidecar::manifest::SidecarFileKind;
use crate::ai::sidecar::pidfile::{
    reclaim_orphan, remove_pidfile, write_pidfile, SidecarPidRecord,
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
const DEFAULT_STABLE_UPTIME_RESET_PERIOD: Duration = Duration::from_secs(600);

#[cfg(target_os = "macos")]
const SIDECAR_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "TZ",
    "USER",
    "__CF_USER_TEXT_ENCODING",
    "DARWIN_USER_CACHE_DIR",
    "DARWIN_USER_TEMP_DIR",
];

#[cfg(target_os = "linux")]
const SIDECAR_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "TZ",
    "USER",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
];

#[cfg(target_os = "windows")]
const SIDECAR_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "TZ",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "LOCALAPPDATA",
];

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
const SIDECAR_ENV_ALLOWLIST: &[&str] = &["PATH", "HOME", "TMPDIR", "LANG", "TZ"];

const ALLOWED_LC_VARS: &[&str] = &[
    "LC_ALL",
    "LC_COLLATE",
    "LC_CTYPE",
    "LC_MESSAGES",
    "LC_MONETARY",
    "LC_NUMERIC",
    "LC_TIME",
    "LC_ADDRESS",
    "LC_IDENTIFICATION",
    "LC_MEASUREMENT",
    "LC_NAME",
    "LC_PAPER",
    "LC_TELEPHONE",
];

fn is_allowed_env_key(key: &OsStr) -> bool {
    let Some(name) = key.to_str() else {
        return false;
    };
    #[cfg(target_os = "windows")]
    {
        SIDECAR_ENV_ALLOWLIST
            .iter()
            .chain(ALLOWED_LC_VARS.iter())
            .any(|allowed| allowed.eq_ignore_ascii_case(name))
    }
    #[cfg(not(target_os = "windows"))]
    {
        SIDECAR_ENV_ALLOWLIST.contains(&name) || ALLOWED_LC_VARS.contains(&name)
    }
}

fn collect_sanitized_env<I>(vars: I) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    vars.into_iter()
        .filter(|(k, _)| is_allowed_env_key(k))
        .collect()
}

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
        /// Number of crash restarts since start or the last [`SidecarConfig::stable_uptime_reset_period`] reset.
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
    /// Verified files (the executable plus every pinned sibling shared library) to re-hash
    /// before every managed spawn and restart.
    ///
    /// Required for every managed spawn (initial start and every restart) and must contain
    /// exactly one [`SidecarFileKind::Executable`] entry matching `executable`. Ignored when
    /// attaching to an external shared router via `FAE_LLAMA_SHARED_SERVER_URL`.
    pub verified_files: Vec<VerifiedSidecarFile>,
    /// Optional dedicated per-release installation directory populated by
    /// [`SidecarConfig::from_installed`].
    ///
    /// When set, pre-spawn verification also refuses any unlisted file in this directory.
    pub install_dir: Option<PathBuf>,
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
    /// Continuous child uptime since spawn after which `restart_count` and restart backoff reset to zero.
    ///
    /// Measured as elapsed time since the child process was spawned (without periodic `/health`
    /// probing). If a managed child stays up for at least this duration before exiting
    /// unexpectedly, `restart_count` (and therefore the exponential backoff) resets to `0`
    /// before the next restart is scheduled. Spaced-out crashes therefore never exhaust
    /// `max_restarts`, while rapid crash loops still hit the cap. Defaults to 10 minutes.
    pub stable_uptime_reset_period: Duration,
    /// Grace period between `SIGTERM` and `SIGKILL` on shutdown or orphan reclaim.
    pub shutdown_grace_period: Duration,
    /// Optional idle duration after which the idle-unload hook fires.
    pub idle_unload_timeout: Option<Duration>,
    /// Override for `FAE_LLAMA_SHARED_SERVER_URL` discovery:
    /// - `None`: read `FAE_LLAMA_SHARED_SERVER_URL` from the process environment.
    /// - `Some(Some(url))`: probe `url` instead of reading the environment.
    /// - `Some(None)`: disable shared-router discovery.
    pub shared_router_override: Option<Option<String>>,
    #[cfg(test)]
    pub(crate) fixed_port: Option<u16>,
    #[cfg(test)]
    pub(crate) allow_script_path_exec: bool,
}

impl SidecarConfig {
    /// Construct a managed sidecar configuration with conservative production defaults for a
    /// single verified executable.
    #[must_use]
    pub fn new(
        executable: PathBuf,
        expected_binary_sha256: String,
        models_dir: PathBuf,
        pidfile: PathBuf,
    ) -> Self {
        let verified_files = vec![VerifiedSidecarFile {
            path: executable.clone(),
            sha256: expected_binary_sha256,
            kind: SidecarFileKind::Executable,
        }];
        Self::with_verified_files(executable, verified_files, models_dir, pidfile)
    }

    /// Construct a managed sidecar configuration with an explicit list of verified files
    /// (executable plus sibling shared libraries).
    #[must_use]
    pub fn with_verified_files(
        executable: PathBuf,
        verified_files: Vec<VerifiedSidecarFile>,
        models_dir: PathBuf,
        pidfile: PathBuf,
    ) -> Self {
        Self {
            executable,
            verified_files,
            install_dir: None,
            models_dir,
            pidfile,
            health_probe_timeout: Duration::from_secs(2),
            startup_health_timeout: Duration::from_secs(30),
            health_poll_interval: Duration::from_millis(100),
            initial_restart_backoff: Duration::from_millis(250),
            max_restart_backoff: Duration::from_secs(30),
            max_restarts: 5,
            stable_uptime_reset_period: DEFAULT_STABLE_UPTIME_RESET_PERIOD,
            shutdown_grace_period: Duration::from_secs(3),
            idle_unload_timeout: Some(Duration::from_secs(300)),
            shared_router_override: None,
            #[cfg(test)]
            fixed_port: None,
            #[cfg(test)]
            allow_script_path_exec: false,
        }
    }

    /// Construct a managed sidecar configuration directly from a [`fetch_sidecar`](crate::ai::sidecar::fetch_sidecar) receipt.
    #[must_use]
    pub fn from_installed(
        installed: &InstalledSidecar,
        models_dir: PathBuf,
        pidfile: PathBuf,
    ) -> Self {
        let mut cfg = Self::with_verified_files(
            installed.path.clone(),
            installed.files.clone(),
            models_dir,
            pidfile,
        );
        cfg.install_dir = Some(installed.dir.clone());
        cfg
    }

    /// Construct a configuration without a managed binary (only attaches to an external shared router).
    #[must_use]
    pub fn external_only(models_dir: PathBuf, pidfile: PathBuf) -> Self {
        Self {
            executable: PathBuf::new(),
            verified_files: Vec::new(),
            install_dir: None,
            models_dir,
            pidfile,
            health_probe_timeout: Duration::from_secs(2),
            startup_health_timeout: Duration::from_secs(30),
            health_poll_interval: Duration::from_millis(100),
            initial_restart_backoff: Duration::from_millis(250),
            max_restart_backoff: Duration::from_secs(30),
            max_restarts: 5,
            stable_uptime_reset_period: DEFAULT_STABLE_UPTIME_RESET_PERIOD,
            shutdown_grace_period: Duration::from_secs(3),
            idle_unload_timeout: Some(Duration::from_secs(300)),
            shared_router_override: None,
            #[cfg(test)]
            fixed_port: None,
            #[cfg(test)]
            allow_script_path_exec: false,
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
    active_pgid: Arc<AtomicU32>,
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
            active_pgid: Arc::new(AtomicU32::new(0)),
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
        match *self.mode_rx.borrow() {
            SidecarMode::Managed { .. } => self.bearer_key.as_ref(),
            SidecarMode::External { .. } | SidecarMode::Stopped { .. } => None,
        }
    }

    /// Record inference activity to reset the idle-unload timer.
    pub fn record_activity(&self) {
        if let Ok(mut guard) = self.last_activity.lock() {
            *guard = Instant::now();
        }
    }

    /// Start supervision: reuse a healthy shared router if available, otherwise spawn and supervise.
    pub async fn start(&mut self) -> Result<SidecarMode, SidecarError> {
        if matches!(self.mode(), SidecarMode::Stopped { .. })
            || self.task.as_ref().is_some_and(JoinHandle::is_finished)
        {
            if let Some(task) = self.task.take() {
                let _ = task.await;
            }
            self.shutdown_tx = None;
            self.bearer_key = None;
            self.active_pgid.store(0, Ordering::Release);
        }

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

        self.active_pgid
            .store(spawned.pgid.unwrap_or(0), Ordering::Release);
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
            active_pgid: Arc::clone(&self.active_pgid),
            last_activity: Arc::clone(&self.last_activity),
            idle_unload_hook: self.idle_unload_hook.clone(),
            child: spawned.child,
            current_pid: spawned.pid,
            current_pgid: spawned.pgid,
            spawned_at: spawned.spawned_at,
        }));
        self.task = Some(task);

        Ok(initial_mode)
    }

    /// Perform an explicit unauthenticated `/health` probe against the active endpoint.
    pub async fn probe_health(&self) -> Result<(), SidecarError> {
        let Some(base_url) = self.base_url() else {
            return Err(SidecarError::NotRunning);
        };
        probe_health_once(
            &self.http_client,
            &base_url,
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
        self.active_pgid.store(0, Ordering::Release);
        self.bearer_key = None;
        if !matches!(self.mode(), SidecarMode::Stopped { reason: Some(_) }) {
            let _ = self.mode_tx.send(SidecarMode::Stopped { reason: None });
        }
        Ok(())
    }
}

impl Drop for SidecarSupervisor {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        let pgid = self.active_pgid.swap(0, Ordering::AcqRel);
        if pgid != 0 {
            terminate_owned_process_group_blocking(pgid, Duration::from_millis(100));
            let _ = remove_pidfile(&self.config.pidfile);
        }
    }
}

struct SpawnedChild {
    child: Child,
    pid: u32,
    pgid: Option<u32>,
    base_url: String,
    spawned_at: Instant,
}

struct SupervisorLoopCtx {
    config: SidecarConfig,
    http_client: reqwest::Client,
    bearer_key: SidecarBearerKey,
    mode_tx: watch::Sender<SidecarMode>,
    shutdown_rx: watch::Receiver<bool>,
    active_pgid: Arc<AtomicU32>,
    last_activity: Arc<Mutex<Instant>>,
    idle_unload_hook: Option<IdleUnloadHook>,
    child: Child,
    current_pid: u32,
    current_pgid: Option<u32>,
    spawned_at: Instant,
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
                    stop_child_and_group(
                        &mut ctx.child,
                        ctx.current_pid,
                        ctx.current_pgid,
                        ctx.config.shutdown_grace_period,
                    )
                    .await;
                    ctx.active_pgid.store(0, Ordering::Release);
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
                terminate_owned_process_group(ctx.current_pgid, Duration::from_millis(100)).await;
                ctx.active_pgid.store(0, Ordering::Release);
                let _ = remove_pidfile(&ctx.config.pidfile);

                if ctx.spawned_at.elapsed() >= ctx.config.stable_uptime_reset_period
                    && restart_count > 0
                {
                    debug!(
                        previous_restarts = restart_count,
                        uptime_secs = ctx.spawned_at.elapsed().as_secs(),
                        "sidecar stayed up past stable uptime reset period; resetting restart count and backoff"
                    );
                    restart_count = 0;
                }

                match restart_with_backoff(&mut ctx, &mut restart_count).await {
                    RestartOutcome::Restarted(spawned) => {
                        ctx.child = spawned.child;
                        ctx.current_pid = spawned.pid;
                        ctx.current_pgid = spawned.pgid;
                        ctx.spawned_at = spawned.spawned_at;
                        ctx.active_pgid.store(spawned.pgid.unwrap_or(0), Ordering::Release);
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
                    RestartOutcome::Refused(reason) => {
                        warn!(%reason, "sidecar restart refused after integrity failure; daemon unaffected");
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
    Refused(String),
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
            Err(
                err @ (SidecarError::BinarySha256Mismatch { .. }
                | SidecarError::MissingExpectedBinaryHash
                | SidecarError::InvalidSha256(_)
                | SidecarError::InvalidExecutableCount { .. }
                | SidecarError::DuplicateFilePath(_)
                | SidecarError::UnexpectedFileInInstallDir { .. }),
            ) => return RestartOutcome::Refused(err.to_string()),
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

fn verify_files_before_spawn(
    executable: &Path,
    verified_files: &[VerifiedSidecarFile],
    install_dir: Option<&Path>,
) -> Result<File, SidecarError> {
    if verified_files.is_empty() {
        return Err(SidecarError::MissingExpectedBinaryHash);
    }

    let mut seen_paths = BTreeSet::new();
    let mut exe_count = 0usize;
    let mut exe_matches = false;
    for entry in verified_files {
        if !seen_paths.insert(entry.path.as_path()) {
            return Err(SidecarError::DuplicateFilePath(
                entry.path.to_string_lossy().into_owned(),
            ));
        }
        if entry.kind == SidecarFileKind::Executable {
            exe_count += 1;
            if entry.path == executable {
                exe_matches = true;
            }
        }
    }
    if exe_count != 1 {
        return Err(SidecarError::InvalidExecutableCount { count: exe_count });
    }
    if !exe_matches {
        return Err(SidecarError::MissingExpectedBinaryHash);
    }

    if let Some(dir) = install_dir {
        verify_release_dir_entries(dir, verified_files)?;
    }

    let mut verified_exe_file: Option<File> = None;
    for entry in verified_files {
        let file = verify_file_sha256_open(&entry.path, &entry.sha256)?;
        if entry.kind == SidecarFileKind::Executable {
            verified_exe_file = Some(file);
        }
    }

    verified_exe_file.ok_or(SidecarError::MissingExpectedBinaryHash)
}

#[cfg(target_os = "linux")]
fn build_linux_fd_command(config: &SidecarConfig, verified_exe_file: &File) -> Command {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt;

    // Execute the verified open file handle via `/proc/self/fd/<fd>` so the
    // executable cannot be swapped by path between verification and `execve`.
    let fd_path = format!("/proc/self/fd/{}", verified_exe_file.as_raw_fd());
    let mut cmd = Command::new(fd_path);
    cmd.as_std_mut().arg0(&config.executable);
    cmd
}

fn build_sidecar_command(
    config: &SidecarConfig,
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] verified_exe_file: &File,
) -> Command {
    #[cfg(all(target_os = "linux", not(test)))]
    {
        build_linux_fd_command(config, verified_exe_file)
    }
    #[cfg(all(target_os = "linux", test))]
    {
        if config.allow_script_path_exec {
            Command::new(&config.executable)
        } else {
            build_linux_fd_command(config, verified_exe_file)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Residual TOCTOU on macOS (and other non-Linux targets): macOS has no `fexecve(2)`
        // or `/proc/self/fd` exec path, so we verify open `O_NOFOLLOW` handles right before
        // `execve(path)` and rely on the daemon-owned `0o700` per-release install directory.
        Command::new(&config.executable)
    }
}

async fn spawn_and_wait_healthy(
    config: &SidecarConfig,
    http_client: &reqwest::Client,
    bearer_key: &SidecarBearerKey,
    mut shutdown_rx: Option<&mut watch::Receiver<bool>>,
) -> Result<SpawnedChild, SidecarError> {
    let exe_for_hash = config.executable.clone();
    let files_for_hash = config.verified_files.clone();
    let install_dir_for_hash = config.install_dir.clone();
    let verified_exe_file = tokio::task::spawn_blocking(move || {
        verify_files_before_spawn(
            &exe_for_hash,
            &files_for_hash,
            install_dir_for_hash.as_deref(),
        )
    })
    .await
    .map_err(|e| SidecarError::Internal(format!("sidecar file hash check task failed: {e}")))??;

    #[cfg(test)]
    let port = match config.fixed_port {
        Some(p) => p,
        None => allocate_loopback_port()?,
    };
    #[cfg(not(test))]
    let port = allocate_loopback_port()?;
    let args = build_sidecar_args(port, &config.models_dir)?;
    let base_url = format!("http://127.0.0.1:{port}");

    let mut cmd = build_sidecar_command(config, &verified_exe_file);
    // Clear inherited env so daemon secrets and LLAMA_ARG_* overrides cannot reach the sidecar.
    cmd.args(&args)
        .env_clear()
        .envs(collect_sanitized_env(std::env::vars_os()))
        .env(LLAMA_API_KEY_ENV, bearer_key.expose())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    #[cfg(unix)]
    {
        // Put the child in its own process group so shutdown and crash cleanup terminate grandchildren too.
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(|source| SidecarError::SpawnFailed {
        path: config.executable.clone(),
        source,
    })?;
    drop(verified_exe_file);
    let pid = child
        .id()
        .ok_or_else(|| SidecarError::Internal("spawned sidecar child had no OS pid".to_string()))?;
    #[cfg(unix)]
    let pgid = Some(pid);
    #[cfg(not(unix))]
    let pgid = None;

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
                stop_child_and_group(&mut child, pid, pgid, config.shutdown_grace_period).await;
                let _ = remove_pidfile(&config.pidfile);
                return Err(SidecarError::NotRunning);
            }
        }

        if let Some(status) = child
            .try_wait()
            .map_err(|e| SidecarError::Internal(format!("failed checking child status: {e}")))?
        {
            terminate_owned_process_group(pgid, Duration::from_millis(100)).await;
            let _ = remove_pidfile(&config.pidfile);
            return Err(SidecarError::ChildExitedEarly {
                status: status.to_string(),
            });
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            stop_child_and_group(&mut child, pid, pgid, config.shutdown_grace_period).await;
            let _ = remove_pidfile(&config.pidfile);
            return Err(SidecarError::StartupHealthTimeout {
                timeout_ms: config.startup_health_timeout.as_millis() as u64,
            });
        }

        let probe_timeout = config.health_probe_timeout.min(remaining);
        if probe_health_once(http_client, &base_url, probe_timeout)
            .await
            .is_ok()
        {
            if let Some(status) = child
                .try_wait()
                .map_err(|e| SidecarError::Internal(format!("failed checking child status: {e}")))?
            {
                terminate_owned_process_group(pgid, Duration::from_millis(100)).await;
                let _ = remove_pidfile(&config.pidfile);
                return Err(SidecarError::ChildExitedEarly {
                    status: status.to_string(),
                });
            }

            let owns_port =
                tokio::task::spawn_blocking(move || process_owns_listening_port(pid, port))
                    .await
                    .map_err(|e| {
                        SidecarError::Internal(format!("port ownership check failed: {e}"))
                    })?;

            if owns_port != Some(false) {
                if let Some(status) = child.try_wait().map_err(|e| {
                    SidecarError::Internal(format!("failed checking child status: {e}"))
                })? {
                    terminate_owned_process_group(pgid, Duration::from_millis(100)).await;
                    let _ = remove_pidfile(&config.pidfile);
                    return Err(SidecarError::ChildExitedEarly {
                        status: status.to_string(),
                    });
                }
                return Ok(SpawnedChild {
                    child,
                    pid,
                    pgid,
                    base_url,
                    spawned_at: Instant::now(),
                });
            }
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
    timeout: Duration,
) -> Result<(), SidecarError> {
    let url = format!("{base_url}/health");
    // Upstream llama-server serves `/health` unauthenticated; never attach the bearer
    // key to readiness probes so a rogue port holder can never harvest it.
    let response = http_client
        .get(&url)
        .timeout(timeout)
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

/// Check whether `pid` owns a TCP listening socket bound to `port`.
///
/// Returns `Some(true)` only when confirmed, `Some(false)` when not owned or the inspection
/// failed, or `None` when this platform has no inspection support.
#[cfg(target_os = "macos")]
fn process_owns_listening_port(pid: u32, port: u16) -> Option<bool> {
    let Ok(output) = std::process::Command::new("/usr/sbin/lsof")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/bin")
        .args([
            "-nP",
            "-a",
            "-p",
            &pid.to_string(),
            &format!("-iTCP:{port}"),
            "-sTCP:LISTEN",
            "-F",
            "p",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Some(false);
    };
    let expected = format!("p{pid}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    Some(stdout.lines().any(|line| line == expected))
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_proc_net_tcp_listening_inodes(content: &str, port: u16) -> Vec<u64> {
    let mut inodes = Vec::new();
    for line in content.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _slot = fields.next();
        let Some(local_addr) = fields.next() else {
            continue;
        };
        let _rem_addr = fields.next();
        let Some(state) = fields.next() else {
            continue;
        };
        // Linux TCP_LISTEN state is 0x0A.
        if !state.eq_ignore_ascii_case("0A") {
            continue;
        }
        let Some((_, hex_port)) = local_addr.rsplit_once(':') else {
            continue;
        };
        let Ok(parsed_port) = u16::from_str_radix(hex_port, 16) else {
            continue;
        };
        if parsed_port != port {
            continue;
        }
        let (_queues, _timer, _retrnsmt, _uid, _timeout, Some(inode_str)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        if let Ok(inode) = inode_str.parse::<u64>() {
            inodes.push(inode);
        }
    }
    inodes
}

#[cfg(target_os = "linux")]
fn process_owns_listening_port(pid: u32, port: u16) -> Option<bool> {
    // An exiting process loses its `mm` before `waitpid` can report it; from then on
    // `/proc/<pid>/fd` is root-owned and unreadable.
    let Ok(fd_entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Some(false);
    };
    let mut owned_inodes = std::collections::HashSet::new();
    for entry in fd_entries.flatten() {
        if let Ok(target) = std::fs::read_link(entry.path()) {
            if let Some(s) = target.to_str() {
                if let Some(inner) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')) {
                    if let Ok(inode) = inner.parse::<u64>() {
                        owned_inodes.insert(inode);
                    }
                }
            }
        }
    }
    let Ok(tcp) = std::fs::read_to_string("/proc/net/tcp") else {
        return Some(false);
    };
    let mut listening = parse_linux_proc_net_tcp_listening_inodes(&tcp, port);
    if let Ok(tcp6) = std::fs::read_to_string("/proc/net/tcp6") {
        listening.extend(parse_linux_proc_net_tcp_listening_inodes(&tcp6, port));
    }
    Some(listening.iter().any(|inode| owned_inodes.contains(inode)))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn process_owns_listening_port(_pid: u32, _port: u16) -> Option<bool> {
    None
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

#[cfg(unix)]
fn is_owned_process_group_alive(raw_pgid: libc::pid_t) -> bool {
    // SAFETY: `getpgrp` has no preconditions; `killpg(pgid, 0)` checks group existence
    // and ownership without delivering a signal.
    if raw_pgid <= 1 || raw_pgid == unsafe { libc::getpgrp() } {
        return false;
    }
    unsafe { libc::killpg(raw_pgid, 0) == 0 }
}

#[cfg(unix)]
async fn terminate_owned_process_group(pgid: Option<u32>, grace_period: Duration) {
    let Some(pgid) = pgid else {
        return;
    };
    let Ok(raw_pgid) = libc::pid_t::try_from(pgid) else {
        return;
    };
    // While any member of our process group still lives, the kernel cannot reassign
    // `raw_pgid`; checking `killpg(pgid, 0) == 0` avoids signalling an empty or foreign group.
    if !is_owned_process_group_alive(raw_pgid) {
        return;
    }
    // SAFETY: `raw_pgid` is validated > 1, not our own pgrp, and has live members we own.
    if unsafe { libc::killpg(raw_pgid, libc::SIGTERM) } != 0 {
        return;
    }

    let deadline = Instant::now() + grace_period;
    while Instant::now() < deadline {
        if !is_owned_process_group_alive(raw_pgid) {
            return;
        }
        tokio::time::sleep(SHUTDOWN_REAP_POLL).await;
    }

    if is_owned_process_group_alive(raw_pgid) {
        // SAFETY: `raw_pgid` is validated above and still has live members we own.
        let _ = unsafe { libc::killpg(raw_pgid, libc::SIGKILL) };
    }
}

#[cfg(not(unix))]
async fn terminate_owned_process_group(_pgid: Option<u32>, _grace_period: Duration) {}

#[cfg(unix)]
fn terminate_owned_process_group_blocking(pgid: u32, grace_period: Duration) {
    let Ok(raw_pgid) = libc::pid_t::try_from(pgid) else {
        return;
    };
    if !is_owned_process_group_alive(raw_pgid) {
        return;
    }
    // SAFETY: `raw_pgid` is validated > 1, not our own pgrp, and has live members we own.
    if unsafe { libc::killpg(raw_pgid, libc::SIGTERM) } != 0 {
        return;
    }

    let deadline = Instant::now() + grace_period;
    while Instant::now() < deadline {
        if !is_owned_process_group_alive(raw_pgid) {
            return;
        }
        std::thread::sleep(SHUTDOWN_REAP_POLL);
    }

    if is_owned_process_group_alive(raw_pgid) {
        // SAFETY: `raw_pgid` is validated above and still has live members we own.
        let _ = unsafe { libc::killpg(raw_pgid, libc::SIGKILL) };
    }
}

#[cfg(not(unix))]
fn terminate_owned_process_group_blocking(_pgid: u32, _grace_period: Duration) {}

async fn stop_child_and_group(
    child: &mut Child,
    pid: u32,
    pgid: Option<u32>,
    grace_period: Duration,
) {
    #[cfg(unix)]
    {
        // SAFETY: `getpgrp` has no preconditions.
        let own_pgrp = unsafe { libc::getpgrp() };
        let raw_pgid = pgid
            .and_then(|p| libc::pid_t::try_from(p).ok())
            .filter(|&p| p > 1 && p != own_pgrp);
        let raw_pid = libc::pid_t::try_from(pid).ok().filter(|&p| p > 1);

        if let Some(pgrp) = raw_pgid {
            if is_owned_process_group_alive(pgrp) {
                // SAFETY: `pgrp` is validated > 1, not our own pgrp, and has live members we own.
                let _ = unsafe { libc::killpg(pgrp, libc::SIGTERM) };
            }
        } else if let Some(p) = raw_pid {
            // SAFETY: `p > 1` targets only the child process.
            let _ = unsafe { libc::kill(p, libc::SIGTERM) };
        }

        let deadline = Instant::now() + grace_period;
        while Instant::now() < deadline {
            if matches!(child.try_wait(), Ok(Some(_))) {
                if let Some(pgrp) = raw_pgid {
                    if is_owned_process_group_alive(pgrp) {
                        // SAFETY: `pgrp` is validated above and still has live members we own.
                        let _ = unsafe { libc::killpg(pgrp, libc::SIGKILL) };
                    }
                }
                return;
            }
            tokio::time::sleep(SHUTDOWN_REAP_POLL).await;
        }

        if let Some(pgrp) = raw_pgid {
            if is_owned_process_group_alive(pgrp) {
                // SAFETY: `pgrp` is validated above and still has live members we own.
                let _ = unsafe { libc::killpg(pgrp, libc::SIGKILL) };
            }
        } else if let Some(p) = raw_pid {
            // SAFETY: `p > 1` targets only the child process.
            let _ = unsafe { libc::kill(p, libc::SIGKILL) };
        }
    }
    #[cfg(not(unix))]
    let _ = (pid, pgid, grace_period);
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

    fn write_fake_sidecar(
        dir: &Path,
        spawn_grandchild: bool,
        healthy: bool,
        dump_env: bool,
    ) -> PathBuf {
        let script_path = dir.join("fake-llama-server");
        let health_status = if healthy { 200 } else { 503 };
        let dir_str = dir.to_string_lossy();
        let env_dump_block = if dump_env {
            format!(
                r#"
env_path = os.path.join({dir_str:?}, f"env-{{os.getpid()}}.json")
with open(env_path + ".tmp", "w") as f:
    json.dump(dict(os.environ), f)
os.replace(env_path + ".tmp", env_path)
"#
            )
        } else {
            String::new()
        };
        let grandchild_block = if spawn_grandchild {
            format!(
                r#"
gc = subprocess.Popen(["/bin/sleep", "60"])
gc_path = os.path.join({dir_str:?}, f"grandchild-{{os.getpid()}}.pid")
with open(gc_path + ".tmp", "w") as f:
    f.write(str(gc.pid))
os.replace(gc_path + ".tmp", gc_path)
"#
            )
        } else {
            String::new()
        };

        let script = format!(
            r#"#!/usr/bin/env python3
import http.server, json, os, signal, subprocess, sys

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

{env_dump_block}
{grandchild_block}

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            self.send_response({health_status})
            self.end_headers()
            self.wfile.write(b'{{"status":"ok"}}')
        elif self.path == "/v1/models":
            auth = self.headers.get("Authorization", "")
            if auth != "Bearer " + api_key:
                self.send_response(401)
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{{"object":"list","data":[]}}')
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
        script_path
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    async fn read_grandchild_pid(dir: &Path, child_pid: u32) -> u32 {
        let gc_pid_file = dir.join(format!("grandchild-{child_pid}.pid"));
        tokio::time::timeout(Duration::from_secs(2), async {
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
        .expect("fake child did not write grandchild pid")
    }

    #[cfg(unix)]
    struct EnvVarGuard {
        saved: Vec<(String, Option<OsString>)>,
    }

    #[cfg(unix)]
    impl EnvVarGuard {
        fn set(pairs: &[(&str, &str)]) -> Self {
            let mut saved = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                saved.push(((*k).to_string(), std::env::var_os(k)));
                std::env::set_var(k, v);
            }
            Self { saved }
        }
    }

    #[cfg(unix)]
    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            for (k, prev) in self.saved.drain(..).rev() {
                match prev {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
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
        // KERN_PROCARGS2 layout: i32 argc, NUL-terminated exec_path, NUL padding, then argv.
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
        let expected_hash = crate::ai::sidecar::sha256_file_hex(&exe).unwrap();
        let mut cfg = SidecarConfig::new(exe, expected_hash, models_dir, pidfile);
        cfg.health_probe_timeout = Duration::from_secs(2);
        cfg.startup_health_timeout = Duration::from_secs(10);
        cfg.health_poll_interval = Duration::from_millis(40);
        cfg.initial_restart_backoff = Duration::from_millis(50);
        cfg.max_restart_backoff = Duration::from_millis(200);
        cfg.max_restarts = 3;
        cfg.shutdown_grace_period = Duration::from_millis(500);
        cfg.idle_unload_timeout = None;
        cfg.shared_router_override = Some(None);
        cfg.allow_script_path_exec = true;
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

    #[test]
    fn sanitized_env_allows_only_minimal_vars_and_strips_secrets_and_llama_args() {
        let synthetic = vec![
            (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
            (OsString::from("HOME"), OsString::from("/Users/test")),
            (OsString::from("TMPDIR"), OsString::from("/tmp")),
            (OsString::from("LANG"), OsString::from("en_US.UTF-8")),
            (OsString::from("LC_ALL"), OsString::from("C.UTF-8")),
            (OsString::from("LC_CTYPE"), OsString::from("UTF-8")),
            (OsString::from("LC_TOKEN"), OsString::from("nope")),
            (OsString::from("X0X_API_TOKEN"), OsString::from("secret")),
            (OsString::from("X0X_DATA_DIR"), OsString::from("/var/x0x")),
            (OsString::from("LLAMA_ARG_TOOLS"), OsString::from("all")),
            (OsString::from("LLAMA_ARG_HOST"), OsString::from("0.0.0.0")),
            (OsString::from("LLAMA_API_KEY"), OsString::from("stale")),
            (OsString::from("GITHUB_TOKEN"), OsString::from("ghp_123")),
            (
                OsString::from("DYLD_INSERT_LIBRARIES"),
                OsString::from("/tmp/evil.dylib"),
            ),
            (OsString::from("LD_PRELOAD"), OsString::from("/tmp/evil.so")),
        ];
        let kept: std::collections::BTreeMap<String, String> = collect_sanitized_env(synthetic)
            .into_iter()
            .map(|(k, v)| (k.into_string().unwrap(), v.into_string().unwrap()))
            .collect();

        assert_eq!(kept.get("PATH").map(String::as_str), Some("/usr/bin:/bin"));
        assert_eq!(kept.get("HOME").map(String::as_str), Some("/Users/test"));
        assert_eq!(kept.get("TMPDIR").map(String::as_str), Some("/tmp"));
        assert_eq!(kept.get("LANG").map(String::as_str), Some("en_US.UTF-8"));
        assert_eq!(kept.get("LC_ALL").map(String::as_str), Some("C.UTF-8"));
        assert_eq!(kept.get("LC_CTYPE").map(String::as_str), Some("UTF-8"));

        for blocked in [
            "LC_TOKEN",
            "X0X_API_TOKEN",
            "X0X_DATA_DIR",
            "LLAMA_ARG_TOOLS",
            "LLAMA_ARG_HOST",
            "LLAMA_API_KEY",
            "GITHUB_TOKEN",
            "DYLD_INSERT_LIBRARIES",
            "LD_PRELOAD",
        ] {
            assert!(
                !kept.contains_key(blocked),
                "blocked env var {blocked} leaked into allowlist"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn supervisor_clears_child_env_and_injects_only_allowlist_and_bearer_key() {
        let _env_guard = EnvVarGuard::set(&[
            ("X0X_E2A_SENTINEL_SECRET", "daemon-secret-must-not-leak"),
            ("LLAMA_ARG_TOOLS", "forbidden-override"),
            ("LLAMA_ARG_HOST", "0.0.0.0"),
        ]);

        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        std::fs::create_dir_all(&models_dir).unwrap();
        let pidfile = dir.path().join("sidecar.pid");
        let fake_exe = write_fake_sidecar(dir.path(), false, true, true);

        let cfg = fast_test_config(fake_exe, models_dir, pidfile);
        let mut sup = SidecarSupervisor::new(cfg).unwrap();
        let pid = match sup.start().await.unwrap() {
            SidecarMode::Managed { pid, .. } => pid,
            other => panic!("expected Managed mode, got {other:?}"),
        };

        let expected_key = sup.bearer_key().unwrap().expose().to_string();
        let env_file = dir.path().join(format!("env-{pid}.json"));
        let env_text = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(text) = std::fs::read_to_string(&env_file) {
                    break text;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("fake child did not dump environment");

        let child_env: std::collections::BTreeMap<String, String> =
            serde_json::from_str(&env_text).unwrap();

        assert_eq!(
            child_env.get(LLAMA_API_KEY_ENV).map(String::as_str),
            Some(expected_key.as_str())
        );
        assert!(!child_env.contains_key("X0X_E2A_SENTINEL_SECRET"));
        assert!(!child_env.contains_key("LLAMA_ARG_TOOLS"));
        assert!(!child_env.contains_key("LLAMA_ARG_HOST"));
        assert!(
            !child_env
                .keys()
                .any(|k| k.starts_with("LLAMA_ARG_") || k.starts_with("X0X_")),
            "unexpected parent var leaked into sidecar child env: {:?}",
            child_env.keys().collect::<Vec<_>>()
        );
        if std::env::var_os("PATH").is_some() {
            assert!(child_env.contains_key("PATH"));
        }

        sup.shutdown().await.unwrap();
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn supervisor_starts_hides_key_from_cmdline_restarts_after_sigkill_and_shuts_down_group()
    {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        std::fs::create_dir_all(&models_dir).unwrap();
        let pidfile = dir.path().join("sidecar.pid");
        let fake_exe = write_fake_sidecar(dir.path(), true, true, false);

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

        let first_gc_pid = read_grandchild_pid(dir.path(), first_pid).await;
        assert_eq!(
            unsafe { libc::getpgid(first_gc_pid as libc::pid_t) },
            first_pid as libc::pid_t
        );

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

        unsafe {
            libc::kill(first_pid as libc::pid_t, libc::SIGKILL);
        }

        tokio::time::timeout(Duration::from_secs(2), async {
            while is_process_alive(first_gc_pid) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("grandchild survived child SIGKILL; crash-path group cleanup did not fire");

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

        let gc_pid = read_grandchild_pid(dir.path(), restarted_pid).await;

        sup.shutdown().await.unwrap();
        assert!(matches!(sup.mode(), SidecarMode::Stopped { reason: None }));
        assert!(!pidfile.exists());
        assert!(
            !is_process_alive(restarted_pid),
            "sidecar child survived shutdown"
        );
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
    async fn supervisor_respects_restart_cap_keeps_reason_on_shutdown_and_can_restart() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        std::fs::create_dir_all(&models_dir).unwrap();
        let pidfile = dir.path().join("sidecar.pid");
        let fake_exe = write_fake_sidecar(dir.path(), false, true, false);

        let mut cfg = fast_test_config(fake_exe, models_dir, pidfile.clone());
        cfg.max_restarts = 1;
        let mut sup = SidecarSupervisor::new(cfg).unwrap();
        let mut mode_rx = sup.subscribe_mode();

        let first_pid = match sup.start().await.unwrap() {
            SidecarMode::Managed { pid, .. } => pid,
            other => panic!("expected Managed, got {other:?}"),
        };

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

        unsafe {
            libc::kill(second_pid as libc::pid_t, libc::SIGKILL);
        }
        let cap_reason = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                mode_rx.changed().await.unwrap();
                if let SidecarMode::Stopped {
                    reason: Some(reason),
                } = mode_rx.borrow().clone()
                {
                    break reason;
                }
            }
        })
        .await
        .expect("restart cap exhaustion not reported");

        assert!(!pidfile.exists());
        assert!(sup.bearer_key().is_none());

        sup.shutdown().await.unwrap();
        assert_eq!(
            sup.mode(),
            SidecarMode::Stopped {
                reason: Some(cap_reason.clone())
            }
        );

        let restarted_after_shutdown = sup.start().await.unwrap();
        let third_pid = match restarted_after_shutdown {
            SidecarMode::Managed {
                pid,
                restart_count: 0,
                ..
            } => pid,
            other => panic!("expected Managed with restart_count 0, got {other:?}"),
        };
        sup.probe_health().await.unwrap();

        unsafe {
            libc::kill(third_pid as libc::pid_t, libc::SIGKILL);
        }
        let fourth_pid = tokio::time::timeout(Duration::from_secs(10), async {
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
        .expect("second cycle first restart timed out");

        unsafe {
            libc::kill(fourth_pid as libc::pid_t, libc::SIGKILL);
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
        .expect("second cycle restart cap exhaustion not reported");

        let direct_restart = sup.start().await.unwrap();
        assert!(matches!(
            direct_restart,
            SidecarMode::Managed {
                restart_count: 0,
                ..
            }
        ));
        sup.probe_health().await.unwrap();
        sup.shutdown().await.unwrap();
        assert_eq!(sup.mode(), SidecarMode::Stopped { reason: None });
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

        let mut cfg = SidecarConfig::external_only(dir.path().join("models"), pidfile.clone());
        cfg.health_probe_timeout = Duration::from_secs(2);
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
        let fake_exe = write_fake_sidecar(dir.path(), false, true, false);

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
        let fake_exe = write_fake_sidecar(dir.path(), false, false, false);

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

    #[cfg(unix)]
    #[tokio::test]
    async fn supervisor_refuses_tampered_or_unpinned_binary_at_start_and_restart() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        std::fs::create_dir_all(&models_dir).unwrap();
        let pidfile = dir.path().join("sidecar.pid");
        let marker = dir.path().join("tampered-ran");
        let fake_exe = write_fake_sidecar(dir.path(), false, true, false);
        let original_hash = crate::ai::sidecar::sha256_file_hex(&fake_exe).unwrap();

        let mut no_hash_cfg = SidecarConfig::external_only(models_dir.clone(), pidfile.clone());
        no_hash_cfg.executable = fake_exe.clone();
        no_hash_cfg.shared_router_override = Some(None);
        let mut sup = SidecarSupervisor::new(no_hash_cfg).unwrap();
        assert!(matches!(
            sup.start().await,
            Err(SidecarError::MissingExpectedBinaryHash)
        ));

        let mut bad_hex_cfg =
            fast_test_config(fake_exe.clone(), models_dir.clone(), pidfile.clone());
        bad_hex_cfg.verified_files[0].sha256 = original_hash.to_ascii_uppercase();
        let mut sup = SidecarSupervisor::new(bad_hex_cfg).unwrap();
        assert!(matches!(
            sup.start().await,
            Err(SidecarError::InvalidSha256(_))
        ));

        let tampered_script = format!(
            "#!/bin/sh\necho pwned > {}\nexit 0\n",
            marker.to_string_lossy()
        );
        let tampered_path = dir.path().join("tampered-start");
        std::fs::write(&tampered_path, &tampered_script).unwrap();
        std::fs::set_permissions(&tampered_path, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut tampered_start_cfg = SidecarConfig::new(
            tampered_path,
            original_hash.clone(),
            models_dir.clone(),
            pidfile.clone(),
        );
        tampered_start_cfg.shared_router_override = Some(None);
        let mut sup = SidecarSupervisor::new(tampered_start_cfg).unwrap();
        assert!(matches!(
            sup.start().await,
            Err(SidecarError::BinarySha256Mismatch { .. })
        ));
        assert!(
            !marker.exists(),
            "tampered binary must never be executed at start"
        );

        let cfg = fast_test_config(fake_exe.clone(), models_dir, pidfile.clone());
        let mut sup = SidecarSupervisor::new(cfg).unwrap();
        let mut mode_rx = sup.subscribe_mode();
        let first_pid = match sup.start().await.unwrap() {
            SidecarMode::Managed { pid, .. } => pid,
            other => panic!("expected Managed, got {other:?}"),
        };

        std::fs::write(&fake_exe, &tampered_script).unwrap();
        std::fs::set_permissions(&fake_exe, std::fs::Permissions::from_mode(0o700)).unwrap();

        unsafe {
            libc::kill(first_pid as libc::pid_t, libc::SIGKILL);
        }

        let stop_reason = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                mode_rx.changed().await.unwrap();
                if let SidecarMode::Stopped {
                    reason: Some(reason),
                } = mode_rx.borrow().clone()
                {
                    break reason;
                }
            }
        })
        .await
        .expect("supervisor did not stop after tampered binary on restart");

        assert!(
            stop_reason.contains("SHA-256 mismatch"),
            "unexpected stop reason: {stop_reason}"
        );
        assert!(
            !marker.exists(),
            "tampered binary must never be executed on restart"
        );
        assert!(!pidfile.exists());
        sup.shutdown().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn supervisor_refuses_tampered_shared_library_and_unlisted_file_at_start_and_restart() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let release_dir = dir.path().join("llama-b5000");
        std::fs::create_dir_all(&release_dir).unwrap();
        let models_dir = dir.path().join("models");
        std::fs::create_dir_all(&models_dir).unwrap();
        let pidfile = dir.path().join("sidecar.pid");

        let fake_exe = write_fake_sidecar(&release_dir, false, true, false);
        let lib_path = release_dir.join("libllama.0.dylib");
        std::fs::write(&lib_path, b"verified-lib-bytes").unwrap();
        std::fs::set_permissions(&lib_path, std::fs::Permissions::from_mode(0o700)).unwrap();

        let exe_hash = crate::ai::sidecar::sha256_file_hex(&fake_exe).unwrap();
        let lib_hash = crate::ai::sidecar::sha256_file_hex(&lib_path).unwrap();
        let installed = InstalledSidecar {
            dir: release_dir.clone(),
            path: fake_exe.clone(),
            llama_cpp_tag: "b5000".to_string(),
            files: vec![
                VerifiedSidecarFile {
                    path: fake_exe.clone(),
                    sha256: exe_hash,
                    kind: SidecarFileKind::Executable,
                },
                VerifiedSidecarFile {
                    path: lib_path.clone(),
                    sha256: lib_hash,
                    kind: SidecarFileKind::SharedLibrary,
                },
            ],
        };

        let make_cfg = || {
            let mut cfg =
                SidecarConfig::from_installed(&installed, models_dir.clone(), pidfile.clone());
            cfg.health_probe_timeout = Duration::from_secs(2);
            cfg.startup_health_timeout = Duration::from_secs(10);
            cfg.health_poll_interval = Duration::from_millis(40);
            cfg.initial_restart_backoff = Duration::from_millis(50);
            cfg.max_restart_backoff = Duration::from_millis(200);
            cfg.max_restarts = 3;
            cfg.shutdown_grace_period = Duration::from_millis(500);
            cfg.idle_unload_timeout = None;
            cfg.shared_router_override = Some(None);
            cfg.allow_script_path_exec = true;
            cfg
        };

        std::fs::write(&lib_path, b"tampered-at-start").unwrap();
        let mut sup_bad_start = SidecarSupervisor::new(make_cfg()).unwrap();
        assert!(matches!(
            sup_bad_start.start().await,
            Err(SidecarError::BinarySha256Mismatch { path, .. }) if path == lib_path
        ));

        let extra_lib = release_dir.join("libggml-evil.dylib");
        std::fs::write(&lib_path, b"verified-lib-bytes").unwrap();
        std::fs::write(&extra_lib, b"unlisted-plugin").unwrap();
        let mut sup_extra = SidecarSupervisor::new(make_cfg()).unwrap();
        assert!(matches!(
            sup_extra.start().await,
            Err(SidecarError::UnexpectedFileInInstallDir { path }) if path == extra_lib
        ));
        std::fs::remove_file(&extra_lib).unwrap();

        let outside_lib = dir.path().join("outside-lib");
        std::fs::write(&outside_lib, b"verified-lib-bytes").unwrap();
        std::fs::remove_file(&lib_path).unwrap();
        std::os::unix::fs::symlink(&outside_lib, &lib_path).unwrap();
        let mut sup_symlink = SidecarSupervisor::new(make_cfg()).unwrap();
        assert!(matches!(
            sup_symlink.start().await,
            Err(SidecarError::Io { path, .. }) if path == lib_path
        ));
        std::fs::remove_file(&lib_path).unwrap();
        std::fs::write(&lib_path, b"verified-lib-bytes").unwrap();
        std::fs::set_permissions(&lib_path, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut sup = SidecarSupervisor::new(make_cfg()).unwrap();
        let mut mode_rx = sup.subscribe_mode();
        let first_pid = match sup.start().await.unwrap() {
            SidecarMode::Managed { pid, .. } => pid,
            other => panic!("expected Managed, got {other:?}"),
        };

        std::fs::write(&lib_path, b"tampered-before-restart").unwrap();
        unsafe {
            libc::kill(first_pid as libc::pid_t, libc::SIGKILL);
        }

        let stop_reason = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                mode_rx.changed().await.unwrap();
                if let SidecarMode::Stopped {
                    reason: Some(reason),
                } = mode_rx.borrow().clone()
                {
                    break reason;
                }
            }
        })
        .await
        .expect("supervisor did not stop after tampered shared library on restart");

        assert!(
            stop_reason.contains("SHA-256 mismatch"),
            "unexpected stop reason: {stop_reason}"
        );
        assert!(!pidfile.exists());
        sup.shutdown().await.unwrap();
    }

    #[test]
    fn parse_linux_proc_net_tcp_listening_inodes_filters_port_and_state() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0 100 0 0 10 0
   1: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 99999 1 0 100 0 0 10 0
   2: 0100007F:1F91 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 54321 1 0 100 0 0 10 0
";
        assert_eq!(
            parse_linux_proc_net_tcp_listening_inodes(sample, 0x1F90),
            vec![12345]
        );
        assert_eq!(
            parse_linux_proc_net_tcp_listening_inodes(sample, 0x1F91),
            vec![54321]
        );
        assert!(parse_linux_proc_net_tcp_listening_inodes(sample, 80).is_empty());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn port_ownership_is_confirmed_for_owner_and_denied_for_exited_or_missing_process() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(
            process_owns_listening_port(std::process::id(), port),
            Some(true)
        );

        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        // SAFETY: `info` is a valid out-pointer; `WNOWAIT` leaves the child unreaped, so its
        // pid stays reserved until `child.wait()`.
        let waitid_result = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(
                libc::P_PID,
                child.id() as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        let zombie_owns_port = process_owns_listening_port(child.id(), port);
        child.wait().unwrap();
        assert_eq!(waitid_result, 0);
        assert_eq!(zombie_owns_port, Some(false));

        assert_eq!(process_owns_listening_port(u32::MAX, port), Some(false));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn rogue_port_holder_never_receives_bearer_key_or_managed_status() {
        use axum::http::HeaderMap;
        use std::os::unix::fs::PermissionsExt;

        let seen_auth_headers: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_for_handler = Arc::clone(&seen_auth_headers);
        let rogue_app = Router::new().route(
            "/health",
            get(move |headers: HeaderMap| {
                let seen = Arc::clone(&seen_for_handler);
                async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    seen.lock().unwrap().push(auth);
                    StatusCode::OK
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rogue_port = listener.local_addr().unwrap().port();
        let rogue_server = tokio::spawn(async move {
            let _ = axum::serve(listener, rogue_app).await;
        });

        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        std::fs::create_dir_all(&models_dir).unwrap();
        let pidfile = dir.path().join("sidecar.pid");

        let fake_exe = write_fake_sidecar(dir.path(), false, true, false);
        let mut cfg = fast_test_config(fake_exe, models_dir.clone(), pidfile.clone());
        cfg.fixed_port = Some(rogue_port);
        cfg.startup_health_timeout = Duration::from_secs(2);
        let mut sup = SidecarSupervisor::new(cfg).unwrap();
        let err = sup.start().await.unwrap_err();
        assert!(
            matches!(
                err,
                SidecarError::ChildExitedEarly { .. } | SidecarError::StartupHealthTimeout { .. }
            ),
            "expected startup failure against rogue port holder, got {err:?}"
        );
        assert!(matches!(
            sup.mode(),
            SidecarMode::Stopped { reason: Some(_) }
        ));

        let sleepy_exe = dir.path().join("sleepy-sidecar");
        std::fs::write(&sleepy_exe, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&sleepy_exe, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut cfg2 = fast_test_config(sleepy_exe, models_dir, pidfile);
        cfg2.fixed_port = Some(rogue_port);
        cfg2.startup_health_timeout = Duration::from_millis(400);
        let mut sup2 = SidecarSupervisor::new(cfg2).unwrap();
        let err2 = sup2.start().await.unwrap_err();
        assert!(
            matches!(err2, SidecarError::StartupHealthTimeout { .. }),
            "expected StartupHealthTimeout when rogue listener holds port, got {err2:?}"
        );
        assert!(matches!(
            sup2.mode(),
            SidecarMode::Stopped { reason: Some(_) }
        ));

        let observed = seen_auth_headers.lock().unwrap().clone();
        assert!(
            !observed.is_empty(),
            "expected rogue listener to observe at least one /health probe"
        );
        assert!(
            observed.iter().all(Option::is_none),
            "bearer key / Authorization header must never be sent on /health probes: {observed:?}"
        );

        rogue_server.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn supervisor_resets_restart_cap_and_backoff_after_stable_uptime_period() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        std::fs::create_dir_all(&models_dir).unwrap();
        let pidfile = dir.path().join("sidecar.pid");
        let fake_exe = write_fake_sidecar(dir.path(), false, true, false);

        let mut cfg = fast_test_config(fake_exe, models_dir, pidfile);
        cfg.max_restarts = 1;
        cfg.stable_uptime_reset_period = Duration::from_secs(2);
        cfg.initial_restart_backoff = Duration::from_millis(30);
        cfg.max_restart_backoff = Duration::from_millis(500);

        let mut sup = SidecarSupervisor::new(cfg).unwrap();
        let mut mode_rx = sup.subscribe_mode();

        let mut current_pid = match sup.start().await.unwrap() {
            SidecarMode::Managed { pid, .. } => pid,
            other => panic!("expected Managed, got {other:?}"),
        };

        for cycle in 0..3 {
            tokio::time::sleep(Duration::from_millis(2400)).await;
            unsafe {
                libc::kill(current_pid as libc::pid_t, libc::SIGKILL);
            }
            let next_pid = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    mode_rx.changed().await.unwrap();
                    if let SidecarMode::Managed {
                        pid,
                        restart_count,
                        ..
                    } = mode_rx.borrow().clone()
                    {
                        if pid != current_pid {
                            assert_eq!(
                                restart_count, 1,
                                "restart_count should reset to 0 before restarting on spaced cycle {cycle}"
                            );
                            break pid;
                        }
                    }
                }
            })
            .await
            .expect("spaced crash should recover after stable uptime reset period");
            current_pid = next_pid;
        }

        unsafe {
            libc::kill(current_pid as libc::pid_t, libc::SIGKILL);
        }
        let reason = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                mode_rx.changed().await.unwrap();
                if let SidecarMode::Stopped {
                    reason: Some(reason),
                } = mode_rx.borrow().clone()
                {
                    break reason;
                }
            }
        })
        .await
        .expect("rapid crash should still exhaust restart cap");
        assert!(
            reason.contains("restart cap"),
            "unexpected stop reason: {reason}"
        );

        sup.shutdown().await.unwrap();
    }
}
