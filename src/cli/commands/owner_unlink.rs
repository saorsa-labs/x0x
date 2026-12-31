//! `x0x owner unlink`: detach this install from its owner (#2641).
//!
//! The daemon refuses to start while `owner.json` names an owner whose
//! `user.key` is missing (ADR-0036, fail-closed), and launchd `KeepAlive` /
//! systemd `Restart=always` then restart it without end. Unlink stops the
//! service-managed job, moves `user.key`, `owner.json` and `agent.cert` into
//! `<identity dir>/unlinked-<ts>/`, and starts the daemon again as an
//! unowned install. `agent.key` and `machine.key` stay in place.

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};

#[cfg(target_os = "macos")]
use super::purge::AUTOSTART_LAUNCHD_LABEL;
use super::user_id::{
    daemon_alive, daemon_listening_in_data_dir, registered_daemon_probes, require_daemon_probes,
    resolve_daemon_data_dir, DaemonProbes, RotateLock,
};

/// Files that link an install to its owner, in the order they are moved.
/// `owner.json` goes first: if a move fails and cannot be undone, a key with
/// no owner record still starts, whereas an owner record with no key does not.
pub(crate) const OWNER_LINK_FILES: [&str; 3] = ["owner.json", "user.key", "agent.cert"];

const ARCHIVE_PREFIX: &str = "unlinked-";
const MAX_ARCHIVE_SUFFIX: u32 = 100;
const STOP_POLL_ATTEMPTS: usize = 150;
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Identity-related keys read from the daemon's `config.toml`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct IdentityConfig {
    pub identity_dir: Option<PathBuf>,
    pub user_key_path: Option<PathBuf>,
}

impl IdentityConfig {
    pub(crate) fn parse(text: &str) -> Result<Self> {
        let table: toml::Table = toml::from_str(text).context("config.toml is not valid TOML")?;
        let path = |key: &str| {
            table
                .get(key)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        };
        Ok(Self {
            identity_dir: path("identity_dir"),
            user_key_path: path("user_key_path"),
        })
    }
}

/// Resolve the identity directory the daemon for `instance` reads its keys
/// from, the way x0xd does: a configured `identity_dir`, else `.x0x-<name>`
/// beside the x0x home for a named instance, else the x0x home itself.
///
/// A configured `user_key_path` outside that directory is refused: the
/// owner record sits beside the key, and unlink only archives one directory.
pub(crate) fn resolve_identity_dir(
    x0x_home: Option<PathBuf>,
    instance: Option<&str>,
    config: &IdentityConfig,
) -> Result<PathBuf> {
    let dir = match (&config.identity_dir, instance) {
        (Some(dir), _) => dir.clone(),
        (None, Some(name)) => x0x_identity::storage::resolve_x0x_instance_dir(x0x_home, name)
            .with_context(|| format!("cannot resolve identity directory for instance '{name}'"))?,
        (None, None) => x0x_home.context("cannot determine the x0x home directory")?,
    };
    if let Some(key_path) = config
        .user_key_path
        .as_ref()
        .filter(|key_path| !same_path(key_path, &dir.join("user.key")))
    {
        anyhow::bail!(
            "config.toml sets user_key_path = {}, outside the identity directory {}; \
                 `x0x owner unlink` only handles user.key inside the identity directory. \
                 Stop the daemon, move {} and the owner.json beside it yourself, \
                 or remove user_key_path from config.toml",
            key_path.display(),
            dir.display(),
            key_path.display()
        );
    }
    Ok(dir)
}

/// Lexically normalise a path: make it absolute against the current
/// directory and drop `.` and `..` components, without touching the file
/// system (the key may already be gone).
fn lexical_normalize(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => path.to_path_buf(),
        }
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Whether two configured paths name the same file, ignoring spelling
/// differences (relative vs absolute, `.`/`..`, and on Windows letter case
/// and slash direction).
fn same_path(a: &Path, b: &Path) -> bool {
    let (a, b) = (lexical_normalize(a), lexical_normalize(b));
    #[cfg(windows)]
    {
        let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").to_lowercase();
        norm(&a) == norm(&b)
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

/// The owner-link files in `identity_dir` that exist now.
pub(crate) fn present_link_files(identity_dir: &Path) -> Vec<&'static str> {
    OWNER_LINK_FILES
        .into_iter()
        .filter(|name| std::fs::symlink_metadata(identity_dir.join(name)).is_ok())
        .collect()
}

/// Where the owner-link files went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Archive {
    pub dir: PathBuf,
    pub moved: Vec<&'static str>,
}

/// An archive move failed and at least one file that had been moved could
/// not be put back, so the identity directory may be left with `owner.json`
/// and no `user.key`. The daemon must stay stopped in that state.
#[derive(Debug)]
pub(crate) struct IncompleteRollback {
    pub archive_dir: PathBuf,
}

impl std::fmt::Display for IncompleteRollback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "some owner files could not be put back and are in {}",
            self.archive_dir.display()
        )
    }
}

impl std::error::Error for IncompleteRollback {}

/// Move the owner-link files of `identity_dir` into a new
/// `unlinked-<timestamp>` directory. Missing files are skipped; `Ok(None)`
/// when none exist. An existing archive directory is never reused. If a move
/// fails, the moves already done are undone before the error is returned.
pub(crate) fn archive_owner_files(identity_dir: &Path, timestamp: &str) -> Result<Option<Archive>> {
    archive_owner_files_with(identity_dir, timestamp, &|from, to| {
        std::fs::rename(from, to)
    })
}

pub(crate) fn archive_owner_files_with(
    identity_dir: &Path,
    timestamp: &str,
    rename: &dyn Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<Option<Archive>> {
    let present = present_link_files(identity_dir);
    if present.is_empty() {
        return Ok(None);
    }
    let archive_dir = create_archive_dir(identity_dir, timestamp)?;

    let mut moved: Vec<&'static str> = Vec::new();
    for name in present {
        let from = identity_dir.join(name);
        let to = archive_dir.join(name);
        if let Err(err) = rename(&from, &to) {
            let mut unrestored = Vec::new();
            for done in moved.iter().rev() {
                if let Err(undo) = rename(&archive_dir.join(done), &identity_dir.join(done)) {
                    unrestored.push(format!("{done} ({undo})"));
                }
            }
            if unrestored.is_empty() {
                let _ = std::fs::remove_dir(&archive_dir);
                return Err(anyhow::anyhow!(
                    "failed to move {} to {}: {err}; the files moved before it were put back",
                    from.display(),
                    to.display()
                ));
            }
            return Err(anyhow::Error::new(IncompleteRollback {
                archive_dir: archive_dir.clone(),
            })
            .context(format!(
                "failed to move {} to {}: {err}; could not put back {} from {}",
                from.display(),
                to.display(),
                unrestored.join(", "),
                archive_dir.display()
            )));
        }
        moved.push(name);
    }
    Ok(Some(Archive {
        dir: archive_dir,
        moved,
    }))
}

fn create_archive_dir(identity_dir: &Path, timestamp: &str) -> Result<PathBuf> {
    let base = format!("{ARCHIVE_PREFIX}{timestamp}");
    for suffix in 0..MAX_ARCHIVE_SUFFIX {
        let name = if suffix == 0 {
            base.clone()
        } else {
            format!("{base}-{suffix}")
        };
        let dir = identity_dir.join(name);
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt as _;
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = std::fs::DirBuilder::new();
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| format!("failed to create {}", dir.display()))
            }
        }
    }
    anyhow::bail!(
        "could not pick a free {base} directory in {}",
        identity_dir.display()
    )
}

/// Hex machine id from `<identity_dir>/machine.key`, if it can be read.
pub(crate) fn local_machine_id(identity_dir: &Path) -> Option<String> {
    let bytes = std::fs::read(identity_dir.join("machine.key")).ok()?;
    let keypair = x0x_identity::storage::deserialize_machine_keypair(&bytes).ok()?;
    Some(hex::encode(keypair.machine_id().as_bytes()))
}

/// Service-manager and daemon operations unlink needs, injectable for tests.
#[async_trait::async_trait]
pub(crate) trait UnlinkHost: Sync {
    /// Stop the service-managed job for this instance; `None` when no
    /// service manager runs it.
    fn stop_supervisor(&self) -> Result<Option<SupervisedJob>>;
    fn start_supervisor(&self, job: &SupervisedJob) -> Result<()>;
    /// Whether an x0xd still uses the data directory, listening or not.
    async fn daemon_running(&self) -> bool;
    /// Whether a supervisor would still start the daemon again.
    fn would_respawn(&self) -> bool;
    /// Ask a running daemon to shut down and wait until it has stopped.
    async fn stop_daemon(&self) -> Result<()>;
    async fn start_daemon(&self) -> Result<()>;
}

/// How the daemon was brought back after the files moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Restart {
    Supervisor(&'static str),
    Daemon,
    /// The daemon was not running before, so it was left stopped.
    NotRunning,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnlinkOutcome {
    pub archive: Option<Archive>,
    pub restart: Restart,
}

/// Stop, archive, restart. The daemon is down for the whole move so a
/// service manager cannot respawn it against a half-moved directory.
pub(crate) async fn execute_unlink(
    host: &dyn UnlinkHost,
    identity_dir: &Path,
    timestamp: &str,
) -> Result<UnlinkOutcome> {
    execute_unlink_with(host, identity_dir, timestamp, &archive_owner_files).await
}

async fn execute_unlink_with(
    host: &dyn UnlinkHost,
    identity_dir: &Path,
    timestamp: &str,
    archive: &dyn Fn(&Path, &str) -> Result<Option<Archive>>,
) -> Result<UnlinkOutcome> {
    let job = host
        .stop_supervisor()
        .context("failed to stop the service-managed daemon")?;

    let mut run_after = job.as_ref().is_some_and(SupervisedJob::restart_after);
    if host.daemon_running().await {
        if let Err(err) = host.stop_daemon().await {
            let restored = restore(host, job.as_ref(), true).await;
            return Err(err.context(format!(
                "failed to stop the daemon; nothing was moved ({})",
                describe_restart(&restored)
            )));
        }
        run_after = true;
    }

    let archived = match lock_stopped_install(host, identity_dir).await {
        Ok(_rotate_lock) => archive(identity_dir, timestamp),
        Err(err) => Err(err),
    };
    let archive = match archived {
        Ok(archive) => archive,
        Err(err) => {
            if err.downcast_ref::<IncompleteRollback>().is_some() {
                // Restarting now could bring the daemon back with owner.json
                // and no user.key, which is the crash loop again.
                return Err(err.context(
                    "unlink failed; the daemon was left stopped so it cannot crash-loop. \
                     Put the owner files back from the unlinked-<time> directory (or finish \
                     moving them out), then start the daemon",
                ));
            }
            let restored = restore(host, job.as_ref(), run_after).await;
            return Err(err.context(format!("unlink failed ({})", describe_restart(&restored))));
        }
    };

    let restart = restore(host, job.as_ref(), run_after).await;
    Ok(UnlinkOutcome { archive, restart })
}

/// Keep `x0x user-id` commands away from the owner files and check that x0xd
/// did not come back since it was stopped.
async fn lock_stopped_install(host: &dyn UnlinkHost, identity_dir: &Path) -> Result<RotateLock> {
    let lock = RotateLock::acquire(&identity_dir.join("user.key")).await?;
    if host.would_respawn() || host.daemon_running().await {
        anyhow::bail!(
            "x0xd is running again, or a supervisor would start it again; nothing was moved"
        );
    }
    Ok(lock)
}

async fn restore(host: &dyn UnlinkHost, job: Option<&SupervisedJob>, run_daemon: bool) -> Restart {
    if let Some(job) = job {
        if !job.restart_after() && !run_daemon {
            return Restart::NotRunning;
        }
        return match host.start_supervisor(job) {
            Ok(()) => Restart::Supervisor(job.describe()),
            Err(err) => Restart::Failed(format!("{err:#}")),
        };
    }
    if !run_daemon {
        return Restart::NotRunning;
    }
    match host.start_daemon().await {
        Ok(()) => Restart::Daemon,
        Err(err) => Restart::Failed(format!("{err:#}")),
    }
}

fn describe_restart(restart: &Restart) -> String {
    match restart {
        Restart::Supervisor(what) => format!("{what} started again"),
        Restart::Daemon => "daemon started again".to_string(),
        Restart::NotRunning => "daemon left stopped".to_string(),
        Restart::Failed(err) => format!("restart failed: {err}"),
    }
}

/// The step to run on another of the owner's devices.
pub(crate) fn lose_device_hint(machine_id: Option<&str>) -> String {
    match machine_id {
        Some(id) => format!("x0x owner lose-device {id}"),
        None => "x0x owner lose-device <MACHINE_ID>   \
                 (find this machine's id with `x0x owner machines`)"
            .to_string(),
    }
}

// Service-manager stop/start for unlink. New CLI code must not reach into
// crate::lifecycle (crate split plan, section 7), so core registers the
// launchd operations at start-up.

/// The launchd operations unlink needs from core.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
pub(crate) struct LaunchdHooks {
    /// Unload the autostart job and wait until launchd has removed it. Returns
    /// the domain that held it, `None` when it was not loaded.
    pub(crate) stop: fn(&Path) -> Result<Option<String>>,
    /// Load the job file into a domain and confirm that launchd holds the job.
    pub(crate) start: fn(&str, &Path) -> Result<()>,
}

#[cfg(target_os = "macos")]
static LAUNCHD_HOOKS: std::sync::OnceLock<LaunchdHooks> = std::sync::OnceLock::new();

/// Register core's launchd operations. The first registration wins.
#[cfg(target_os = "macos")]
pub(crate) fn register_launchd_hooks(hooks: LaunchdHooks) {
    let _ = LAUNCHD_HOOKS.set(hooks);
}

#[cfg(target_os = "macos")]
fn registered_launchd_hooks() -> Result<LaunchdHooks> {
    LAUNCHD_HOOKS
        .get()
        .copied()
        .context("the launchd operations are not registered in this process")
}

/// Scheduled-task name the Windows autostart registers.
const WINDOWS_AUTOSTART_TASK: &str = "x0xd";

/// Build a `std::process::Command`, panicking under `cfg(test)` for host autostart tools so a
/// test can never reach the real service manager.
fn system_command(program: &str) -> std::process::Command {
    #[cfg(test)]
    if matches!(program, "launchctl" | "systemctl" | "schtasks") {
        panic!("test tripwire: real {program} invoked under cfg(test); inject a fake host (#2452)");
    }
    std::process::Command::new(program)
}

/// Exit status and captured stderr from a host service-manager command.
struct CommandOutcome {
    success: bool,
    /// Exit code, or `None` when the process was killed by a signal.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    code: Option<i32>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    stdout: String,
    stderr: String,
}

impl CommandOutcome {
    #[cfg(all(test, target_os = "linux"))]
    fn from_success(success: bool, stderr: String) -> Self {
        Self {
            success,
            code: Some(if success { 0 } else { 1 }),
            stdout: String::new(),
            stderr,
        }
    }
}

/// Host environment seam for the service-manager stop/start unlink does.
trait SupervisorHost {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn home_dir(&self) -> Result<PathBuf>;

    #[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
    fn config_dir(&self) -> Result<PathBuf>;

    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutcome>;

    #[cfg(target_os = "macos")]
    fn stop_launchd_job(&self, plist: &Path) -> Result<Option<String>>;

    #[cfg(target_os = "macos")]
    fn start_launchd_job(&self, domain: &str, plist: &Path) -> Result<()>;
}

/// Production [`SupervisorHost`] backed by user directories and [`system_command`].
struct RealSupervisorHost;

impl SupervisorHost for RealSupervisorHost {
    fn home_dir(&self) -> Result<PathBuf> {
        dirs::home_dir().context("cannot determine home directory")
    }

    fn config_dir(&self) -> Result<PathBuf> {
        dirs::config_dir().context("cannot determine config directory")
    }

    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutcome> {
        let out = system_command(program)
            .args(args)
            .output()
            .with_context(|| format!("failed to run {program}"))?;
        Ok(CommandOutcome {
            success: out.status.success(),
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    #[cfg(target_os = "macos")]
    fn stop_launchd_job(&self, plist: &Path) -> Result<Option<String>> {
        (registered_launchd_hooks()?.stop)(plist)
    }

    #[cfg(target_os = "macos")]
    fn start_launchd_job(&self, domain: &str, plist: &Path) -> Result<()> {
        (registered_launchd_hooks()?.start)(domain, plist)
    }
}

/// A service-manager job that `x0x owner unlink` stopped and starts again
/// once the owner files have moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SupervisedJob {
    /// The launchd agent, booted out of `domain` with its plist left in place.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Launchd { domain: String, plist: PathBuf },
    /// The `systemd --user` unit `x0xd.service`.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Systemd {
        /// Start the unit again afterwards: it was active, auto-restarting
        /// or failed. A unit the user had stopped stays stopped.
        restart: bool,
    },
    /// The Windows logon task.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    WindowsTask,
}

impl SupervisedJob {
    pub(crate) fn describe(&self) -> &'static str {
        match self {
            Self::Launchd { .. } => "launchd job",
            Self::Systemd { .. } => "systemd user unit",
            Self::WindowsTask => "logon task",
        }
    }

    /// Whether the stopped job should be started again when the daemon was
    /// not listening before unlink.
    fn restart_after(&self) -> bool {
        match self {
            Self::Launchd { .. } => true,
            Self::Systemd { restart } => *restart,
            // schtasks reports the task status in the system language, so an
            // idle task cannot be told apart from a crash-looping one without
            // locale-specific text. Restarting is the conservative choice:
            // the daemon comes back unowned either way.
            Self::WindowsTask => true,
        }
    }
}

/// Stop the autostart job that runs `instance`, if one runs it, so the
/// service manager cannot respawn the daemon (launchd `KeepAlive`, systemd
/// `Restart=always`). The launchd plist and systemd unit stay installed.
fn unlink_stop_supervisor(instance: Option<&str>) -> Result<Option<SupervisedJob>> {
    let host = RealSupervisorHost;
    unlink_stop_supervisor_for(&host, instance)
}

/// Whether the installed autostart job runs `instance`. A directory that
/// cannot be resolved is an error, not "no job": guessing "no job" would let
/// unlink stop a supervised daemon over HTTP while the service manager
/// respawns it.
fn autostart_targets_checked(host: &dyn SupervisorHost, instance: Option<&str>) -> Result<bool> {
    #[cfg(target_os = "macos")]
    let home = Some(
        host.home_dir()
            .context("cannot locate the launchd agent directory")?,
    );
    #[cfg(not(target_os = "macos"))]
    let home: Option<PathBuf> = None;
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let config = Some(
        host.config_dir()
            .context("cannot locate the autostart configuration directory")?,
    );
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let config: Option<PathBuf> = None;
    Ok(super::purge::autostart_targets_in(
        home.as_deref(),
        config.as_deref(),
        instance,
    ))
}

/// [`unlink_stop_supervisor`] over an injected host, resolving whether the
/// autostart job runs `instance` first.
fn unlink_stop_supervisor_for(
    host: &dyn SupervisorHost,
    instance: Option<&str>,
) -> Result<Option<SupervisedJob>> {
    let targets = autostart_targets_checked(host, instance)?;
    unlink_stop_supervisor_with(host, targets)
}

/// Start again a job that [`unlink_stop_supervisor`] stopped.
fn unlink_start_supervisor(job: &SupervisedJob) -> Result<()> {
    unlink_start_supervisor_with(&RealSupervisorHost, job)
}

/// [`unlink_stop_supervisor`] over an injected host. `targets` says whether
/// the installed autostart job runs this instance.
fn unlink_stop_supervisor_with(
    host: &dyn SupervisorHost,
    targets: bool,
) -> Result<Option<SupervisedJob>> {
    if !targets {
        return Ok(None);
    }

    #[cfg(target_os = "macos")]
    {
        let plist = host
            .home_dir()?
            .join("Library/LaunchAgents")
            .join(format!("{AUTOSTART_LAUNCHD_LABEL}.plist"));
        Ok(host
            .stop_launchd_job(&plist)?
            .map(|domain| SupervisedJob::Launchd { domain, plist }))
    }

    #[cfg(target_os = "linux")]
    {
        let state = systemd_unit_state(host)?;
        let Some(state) = state else {
            return Ok(None);
        };
        let stop = host
            .run("systemctl", &["--user", "stop", "x0xd"])
            .context("failed to run systemctl --user stop")?;
        if !stop.success {
            anyhow::bail!("systemctl --user stop x0xd failed: {}", stop.stderr.trim());
        }
        Ok(Some(SupervisedJob::Systemd {
            restart: state.restart_after,
        }))
    }

    #[cfg(target_os = "windows")]
    {
        let query = host
            .run(
                "schtasks",
                &[
                    "/Query",
                    "/TN",
                    WINDOWS_AUTOSTART_TASK,
                    "/V",
                    "/FO",
                    "CSV",
                    "/NH",
                ],
            )
            .context("cannot ask Task Scheduler whether the x0xd logon task exists")?;
        if !query.success {
            // A missing task is reported as a failure; confirm by listing all
            // tasks, which only succeeds when Task Scheduler itself answers.
            let all = host
                .run("schtasks", &["/Query", "/FO", "CSV", "/NH"])
                .context("cannot query Task Scheduler")?;
            if all.success {
                return Ok(None);
            }
            anyhow::bail!("schtasks /Query failed: {}", query.stderr.trim());
        }
        // "/End" fails when the task is not running; the caller still stops
        // a daemon that is listening.
        let _ = host.run("schtasks", &["/End", "/TN", WINDOWS_AUTOSTART_TASK]);
        Ok(Some(SupervisedJob::WindowsTask))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = host;
        Ok(None)
    }
}

/// What systemd reports about the user unit before unlink stops it.
#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SystemdUnitState {
    restart_after: bool,
}

/// Read the x0xd user unit state. Ok(None) when the unit is not loaded and
/// not enabled, so nothing would start it. A unit that is active,
/// auto-restarting, or failed (for example after hitting its start limit
/// while crash-looping) is started again afterwards; a unit the user stopped
/// (enabled, inactive, dead) is left stopped.
#[cfg(target_os = "linux")]
fn systemd_unit_state(host: &dyn SupervisorHost) -> Result<Option<SystemdUnitState>> {
    let out = host
        .run(
            "systemctl",
            &[
                "--user",
                "show",
                "x0xd",
                "--property=LoadState,ActiveState,SubState,UnitFileState",
            ],
        )
        .context("cannot ask systemd about x0xd.service")?;
    if !out.success {
        anyhow::bail!(
            "systemctl --user show x0xd failed (exit {:?}): {}",
            out.code,
            out.stderr.trim()
        );
    }
    Ok(parse_systemd_show(&out.stdout))
}

#[cfg(any(test, target_os = "linux"))]
fn parse_systemd_show(stdout: &str) -> Option<SystemdUnitState> {
    let prop = |key: &str| {
        stdout.lines().find_map(|line| {
            line.trim()
                .strip_prefix(key)
                .and_then(|rest| rest.strip_prefix('='))
                .map(str::trim)
        })
    };
    let load = prop("LoadState").unwrap_or("");
    let active = prop("ActiveState").unwrap_or("");
    let sub = prop("SubState").unwrap_or("");
    let unit_file = prop("UnitFileState").unwrap_or("");
    let enabled = matches!(
        unit_file,
        "enabled" | "enabled-runtime" | "linked" | "linked-runtime" | "alias"
    );
    let busy = matches!(
        active,
        "active" | "activating" | "reloading" | "deactivating"
    ) || sub == "auto-restart"
        || active == "failed";
    if load == "not-found" && !busy {
        return None;
    }
    if !enabled && !busy {
        return None;
    }
    Some(SystemdUnitState {
        restart_after: busy,
    })
}

/// [`unlink_start_supervisor`] over an injected host.
fn unlink_start_supervisor_with(host: &dyn SupervisorHost, job: &SupervisedJob) -> Result<()> {
    let (program, args): (&str, Vec<String>) = match job {
        #[cfg(target_os = "macos")]
        SupervisedJob::Launchd { domain, plist } => {
            return host.start_launchd_job(domain, plist);
        }
        SupervisedJob::Systemd { .. } => {
            let _ = host.run("systemctl", &["--user", "reset-failed", "x0xd"]);
            (
                "systemctl",
                vec!["--user".into(), "start".into(), "x0xd".into()],
            )
        }
        SupervisedJob::WindowsTask => (
            "schtasks",
            vec!["/Run".into(), "/TN".into(), WINDOWS_AUTOSTART_TASK.into()],
        ),
        #[cfg(not(target_os = "macos"))]
        SupervisedJob::Launchd { .. } => {
            anyhow::bail!("a launchd job cannot be started on this platform")
        }
    };
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = host
        .run(program, &arg_refs)
        .with_context(|| format!("failed to run {program}"))?;
    if !out.success {
        anyhow::bail!("{program} {} failed: {}", args.join(" "), out.stderr.trim());
    }
    Ok(())
}

struct RealUnlinkHost<'a> {
    instance: Option<&'a str>,
    data_dir: PathBuf,
    probes: DaemonProbes,
}

#[async_trait::async_trait]
impl UnlinkHost for RealUnlinkHost<'_> {
    fn stop_supervisor(&self) -> Result<Option<SupervisedJob>> {
        unlink_stop_supervisor(self.instance)
    }

    fn start_supervisor(&self, job: &SupervisedJob) -> Result<()> {
        unlink_start_supervisor(job)
    }

    async fn daemon_running(&self) -> bool {
        daemon_alive(&self.data_dir, &self.probes)
    }

    fn would_respawn(&self) -> bool {
        (self.probes.supervisor_would_respawn)(self.instance, &self.data_dir)
    }

    async fn stop_daemon(&self) -> Result<()> {
        let timeout = STOP_POLL_INTERVAL.saturating_mul(STOP_POLL_ATTEMPTS as u32);
        stop_daemon_with(&self.data_dir, &self.probes, STOP_POLL_ATTEMPTS, || async {
            match (self.probes.request_stop)(&self.data_dir).await? {
                super::user_id::StopOutcome::NotRunning => Ok(()),
                super::user_id::StopOutcome::Asked(asked) => {
                    (self.probes.wait_stopped)(&self.data_dir, &asked, timeout).await
                }
            }
        })
        .await
    }

    async fn start_daemon(&self) -> Result<()> {
        super::lifecycle::start(self.instance, None, false).await
    }
}

/// Wait until no x0xd uses `data_dir`. One that listens is asked to shut down
/// once; one that does not (starting or already stopping) is waited for.
pub(crate) async fn stop_daemon_with<F, Fut>(
    data_dir: &Path,
    probes: &DaemonProbes,
    attempts: usize,
    request_shutdown: F,
) -> Result<()>
where
    F: Fn() -> Fut + Send + Sync,
    Fut: std::future::Future<Output = Result<()>> + Send,
{
    let mut asked = None;
    for _ in 0..attempts {
        if !daemon_alive(data_dir, probes) {
            return Ok(());
        }
        if asked.is_none() && daemon_listening_in_data_dir(data_dir) {
            asked = Some(request_shutdown().await);
        }
        tokio::time::sleep(STOP_POLL_INTERVAL).await;
    }
    if !daemon_alive(data_dir, probes) {
        return Ok(());
    }
    let still = match (
        (probes.live_pid)(data_dir),
        (probes.instance_lock_held)(data_dir),
    ) {
        (Some(pid), _) => format!("x0xd (pid {pid}) is still running; stop it and re-run"),
        (None, Err(err)) => format!(
            "cannot check the x0xd instance lock in {}: {err}",
            data_dir.display()
        ),
        (None, Ok(_)) => format!(
            "an x0xd still uses {}; stop it and re-run",
            data_dir.display()
        ),
    };
    match asked {
        Some(Err(err)) => Err(err.context(still)),
        _ => anyhow::bail!(still),
    }
}

fn confirm(identity_dir: &Path, files: &[&str]) -> Result<bool> {
    eprintln!(
        "This detaches the install at {} from its owner.",
        identity_dir.display()
    );
    eprintln!(
        "It stops the daemon, moves {} into an unlinked-<time> directory there,",
        files.join(", ")
    );
    eprintln!("and starts the daemon again without an owner. agent.key and machine.key stay.");
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("no terminal to confirm on; re-run with --yes");
    }
    eprint!("Proceed? [y/N] ");
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    Ok(input.trim().eq_ignore_ascii_case("y"))
}

/// `x0x [--name <n>] owner unlink [--yes]`.
pub async fn unlink(instance: Option<&str>, yes: bool) -> Result<()> {
    if let Some(name) = instance {
        crate::cli::validate_instance_name(name)?;
    }
    let config_path =
        x0x_api::daemon_paths::daemon_config_path_in(dirs::config_dir().as_deref(), instance);
    let config = match std::fs::read_to_string(&config_path) {
        Ok(text) => IdentityConfig::parse(&text)
            .with_context(|| format!("failed to read {}", config_path.display()))?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => IdentityConfig::default(),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to read {}", config_path.display()))
        }
    };
    let identity_dir =
        resolve_identity_dir(x0x_identity::storage::default_home_dir(), instance, &config)?;

    let files = present_link_files(&identity_dir);
    if files.is_empty() {
        println!(
            "No owner link in {} (no user.key, owner.json or agent.cert); nothing to do.",
            identity_dir.display()
        );
        return Ok(());
    }
    let host = RealUnlinkHost {
        instance,
        data_dir: resolve_daemon_data_dir(instance),
        probes: require_daemon_probes(registered_daemon_probes(), "unlink the owner")?,
    };
    if !yes && !confirm(&identity_dir, &files)? {
        eprintln!("Cancelled.");
        return Ok(());
    }

    let machine_id = local_machine_id(&identity_dir);
    let timestamp = super::integrations::format_utc_timestamp(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    );
    let outcome = execute_unlink(&host, &identity_dir, &timestamp).await?;

    match &outcome.archive {
        Some(archive) => println!(
            "Moved {} to {}",
            archive.moved.join(", "),
            archive.dir.display()
        ),
        None => println!("No owner files were left to move."),
    }
    let selector = instance
        .map(|name| format!("x0x --name {name} "))
        .unwrap_or_else(|| "x0x ".to_string());
    match &outcome.restart {
        Restart::Supervisor(what) => println!("Started the {what} again."),
        Restart::Daemon => println!("Started the daemon again."),
        Restart::NotRunning => {
            println!("The daemon was not running; start it with `{selector}start`.")
        }
        Restart::Failed(err) => {
            eprintln!("warning: could not start the daemon again: {err}");
            eprintln!("Start it with `{selector}start` or `{selector}autostart`.");
        }
    }
    println!();
    println!("On another of the owner's devices, stop this machine's agents with:");
    println!("  {}", lose_device_hint(machine_id.as_deref()));

    if let Restart::Failed(err) = outcome.restart {
        anyhow::bail!("owner files moved, but the daemon did not start again: {err}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn write(dir: &Path, name: &str) {
        std::fs::write(dir.join(name), name.as_bytes()).expect("write fixture");
    }

    fn linked_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in [
            "user.key",
            "owner.json",
            "agent.cert",
            "agent.key",
            "machine.key",
        ] {
            write(dir.path(), name);
        }
        std::fs::create_dir(dir.path().join("contacts")).expect("mkdir");
        dir
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn archive_moves_only_owner_link_files() {
        let dir = linked_dir();
        let archive = archive_owner_files(dir.path(), "20261220T155300Z")
            .expect("archive")
            .expect("files present");

        assert_eq!(archive.dir, dir.path().join("unlinked-20261220T155300Z"));
        assert_eq!(archive.moved, vec!["owner.json", "user.key", "agent.cert"]);
        assert_eq!(
            entries(&archive.dir),
            vec!["agent.cert", "owner.json", "user.key"]
        );
        assert_eq!(
            entries(dir.path()),
            vec![
                "agent.key",
                "contacts",
                "machine.key",
                "unlinked-20261220T155300Z"
            ]
        );
        assert_eq!(
            std::fs::read(archive.dir.join("user.key")).expect("read"),
            b"user.key"
        );
    }

    #[test]
    fn archive_tolerates_already_missing_user_key() {
        let dir = linked_dir();
        std::fs::remove_file(dir.path().join("user.key")).expect("rm");
        let archive = archive_owner_files(dir.path(), "T")
            .expect("archive")
            .expect("files present");
        assert_eq!(archive.moved, vec!["owner.json", "agent.cert"]);
        assert_eq!(entries(&archive.dir), vec!["agent.cert", "owner.json"]);
        assert!(present_link_files(dir.path()).is_empty());
    }

    #[test]
    fn archive_with_no_link_files_creates_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "agent.key");
        assert_eq!(archive_owner_files(dir.path(), "T").expect("archive"), None);
        assert_eq!(entries(dir.path()), vec!["agent.key"]);
    }

    #[test]
    fn archive_never_reuses_an_existing_directory() {
        let dir = linked_dir();
        let taken = dir.path().join("unlinked-T");
        std::fs::create_dir(&taken).expect("mkdir");
        write(&taken, "user.key");
        let archive = archive_owner_files(dir.path(), "T")
            .expect("archive")
            .expect("files present");
        assert_eq!(archive.dir, dir.path().join("unlinked-T-1"));
        assert_eq!(entries(&taken), vec!["user.key"]);
    }

    #[cfg(unix)]
    #[test]
    fn archive_directory_is_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = linked_dir();
        let archive = archive_owner_files(dir.path(), "T")
            .expect("archive")
            .expect("files present");
        let mode = std::fs::metadata(&archive.dir)
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
    }

    #[test]
    fn failed_move_rolls_back_earlier_moves() {
        let dir = linked_dir();
        let failing = |from: &Path, to: &Path| {
            if from.file_name().is_some_and(|n| n == "agent.cert") {
                Err(std::io::Error::other("injected"))
            } else {
                std::fs::rename(from, to)
            }
        };
        let err = archive_owner_files_with(dir.path(), "T", &failing).expect_err("must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("agent.cert") && msg.contains("put back"),
            "{msg}"
        );
        assert_eq!(
            entries(dir.path()),
            vec![
                "agent.cert",
                "agent.key",
                "contacts",
                "machine.key",
                "owner.json",
                "user.key"
            ]
        );
    }

    #[test]
    fn identity_dir_resolution_follows_the_daemon() {
        let home = PathBuf::from("/srv/site/x0x");
        let none = IdentityConfig::default();
        assert_eq!(
            resolve_identity_dir(Some(home.clone()), None, &none).expect("default"),
            home
        );
        assert_eq!(
            resolve_identity_dir(Some(home.clone()), Some("alice"), &none).expect("named"),
            PathBuf::from("/srv/site/.x0x-alice")
        );
        let configured = IdentityConfig {
            identity_dir: Some(PathBuf::from("/var/lib/x0x/identity")),
            user_key_path: None,
        };
        assert_eq!(
            resolve_identity_dir(Some(home.clone()), Some("alice"), &configured)
                .expect("configured"),
            PathBuf::from("/var/lib/x0x/identity")
        );
        assert!(resolve_identity_dir(None, None, &none).is_err());
    }

    #[test]
    fn identity_dir_resolution_uses_x0x_home_override() {
        let home = x0x_identity::storage::resolve_x0x_home(
            Some("/tmp/override/x0x"),
            Some(PathBuf::from("/Users/someone")),
        );
        let none = IdentityConfig::default();
        assert_eq!(
            resolve_identity_dir(home.clone(), None, &none).expect("default"),
            PathBuf::from("/tmp/override/x0x")
        );
        assert_eq!(
            resolve_identity_dir(home, Some("bob"), &none).expect("named"),
            PathBuf::from("/tmp/override/.x0x-bob")
        );
        let unset =
            x0x_identity::storage::resolve_x0x_home(None, Some(PathBuf::from("/Users/someone")));
        assert_eq!(
            resolve_identity_dir(unset, None, &none).expect("default"),
            PathBuf::from("/Users/someone/.x0x")
        );
    }

    #[test]
    fn user_key_path_outside_identity_dir_is_refused() {
        let home = PathBuf::from("/srv/x0x");
        let inside = IdentityConfig {
            identity_dir: None,
            user_key_path: Some(home.join("user.key")),
        };
        assert!(resolve_identity_dir(Some(home.clone()), None, &inside).is_ok());
        let outside = IdentityConfig::parse("user_key_path = '/secure/user.key'\n").expect("toml");
        let err = resolve_identity_dir(Some(home), None, &outside).expect_err("refused");
        assert!(format!("{err:#}").contains("user_key_path"));
    }

    #[test]
    fn config_parse_reads_identity_keys() {
        let cfg = IdentityConfig::parse(
            "identity_dir = '/id'\nuser_key_path = ''\n[gossip]\nrelay = true\n",
        )
        .expect("toml");
        assert_eq!(cfg.identity_dir, Some(PathBuf::from("/id")));
        assert_eq!(cfg.user_key_path, None);
    }

    #[test]
    fn machine_id_comes_from_machine_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(local_machine_id(dir.path()), None);
        let keypair = x0x_identity::MachineKeypair::generate().expect("keypair");
        let bytes = x0x_identity::storage::serialize_machine_keypair(&keypair).expect("ser");
        std::fs::write(dir.path().join("machine.key"), bytes).expect("write");
        let id = local_machine_id(dir.path()).expect("id");
        assert_eq!(id, hex::encode(keypair.machine_id().as_bytes()));
        assert!(lose_device_hint(Some(&id)).ends_with(&id));
        assert!(lose_device_hint(None).contains("x0x owner machines"));
    }

    /// Records each host call and, at stop/start time, which link files
    /// still sit in the identity directory.
    struct FakeHost {
        dir: PathBuf,
        job: Option<SupervisedJob>,
        running: Mutex<bool>,
        fail_stop_daemon: bool,
        respawns: bool,
        calls: Mutex<Vec<String>>,
    }

    impl FakeHost {
        fn new(dir: &Path, job: Option<SupervisedJob>, running: bool) -> Self {
            Self {
                dir: dir.to_path_buf(),
                job,
                running: Mutex::new(running),
                fail_stop_daemon: false,
                respawns: false,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn record(&self, call: &str) {
            let files = present_link_files(&self.dir).len();
            self.calls
                .lock()
                .expect("lock")
                .push(format!("{call} files={files}"));
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("lock").clone()
        }
    }

    #[async_trait::async_trait]
    impl UnlinkHost for FakeHost {
        fn stop_supervisor(&self) -> Result<Option<SupervisedJob>> {
            self.record("stop_supervisor");
            if self.job.is_some() {
                *self.running.lock().expect("lock") = false;
            }
            Ok(self.job.clone())
        }
        fn start_supervisor(&self, _job: &SupervisedJob) -> Result<()> {
            self.record("start_supervisor");
            Ok(())
        }
        async fn daemon_running(&self) -> bool {
            *self.running.lock().expect("lock")
        }
        fn would_respawn(&self) -> bool {
            self.respawns
        }
        async fn stop_daemon(&self) -> Result<()> {
            self.record("stop_daemon");
            if self.fail_stop_daemon {
                anyhow::bail!("injected stop failure");
            }
            *self.running.lock().expect("lock") = false;
            Ok(())
        }
        async fn start_daemon(&self) -> Result<()> {
            self.record("start_daemon");
            Ok(())
        }
    }

    #[tokio::test]
    async fn supervised_job_is_stopped_before_and_started_after_the_move() {
        let dir = linked_dir();
        let host = FakeHost::new(
            dir.path(),
            Some(SupervisedJob::Launchd {
                domain: "gui/501".to_string(),
                plist: PathBuf::from("/fake.plist"),
            }),
            true,
        );
        let outcome = execute_unlink(&host, dir.path(), "T")
            .await
            .expect("unlink");
        assert_eq!(
            host.calls(),
            vec!["stop_supervisor files=3", "start_supervisor files=0"]
        );
        assert_eq!(outcome.restart, Restart::Supervisor("launchd job"));
        assert_eq!(
            outcome.archive.expect("archive").moved,
            vec!["owner.json", "user.key", "agent.cert"]
        );
    }

    #[tokio::test]
    async fn crash_looping_supervised_job_is_unlinked_without_user_key() {
        let dir = linked_dir();
        std::fs::remove_file(dir.path().join("user.key")).expect("rm");
        let host = FakeHost::new(
            dir.path(),
            Some(SupervisedJob::Systemd { restart: true }),
            false,
        );
        let outcome = execute_unlink(&host, dir.path(), "T")
            .await
            .expect("unlink");
        assert_eq!(
            host.calls(),
            vec!["stop_supervisor files=2", "start_supervisor files=0"]
        );
        assert_eq!(
            outcome.archive.expect("archive").moved,
            vec!["owner.json", "agent.cert"]
        );
    }

    #[tokio::test]
    async fn unsupervised_running_daemon_is_stopped_and_started_again() {
        let dir = linked_dir();
        let host = FakeHost::new(dir.path(), None, true);
        let outcome = execute_unlink(&host, dir.path(), "T")
            .await
            .expect("unlink");
        assert_eq!(
            host.calls(),
            vec![
                "stop_supervisor files=3",
                "stop_daemon files=3",
                "start_daemon files=0"
            ]
        );
        assert_eq!(outcome.restart, Restart::Daemon);
    }

    #[tokio::test]
    async fn stopped_unsupervised_daemon_is_left_stopped() {
        let dir = linked_dir();
        let host = FakeHost::new(dir.path(), None, false);
        let outcome = execute_unlink(&host, dir.path(), "T")
            .await
            .expect("unlink");
        assert_eq!(host.calls(), vec!["stop_supervisor files=3"]);
        assert_eq!(outcome.restart, Restart::NotRunning);
        assert!(present_link_files(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn failed_daemon_stop_moves_nothing() {
        let dir = linked_dir();
        let mut host = FakeHost::new(dir.path(), None, true);
        host.fail_stop_daemon = true;
        let err = execute_unlink(&host, dir.path(), "T")
            .await
            .expect_err("must fail");
        assert!(format!("{err:#}").contains("nothing was moved"));
        assert_eq!(present_link_files(dir.path()).len(), 3);
        assert_eq!(
            host.calls(),
            vec![
                "stop_supervisor files=3",
                "stop_daemon files=3",
                "start_daemon files=3"
            ]
        );
    }

    #[tokio::test]
    async fn a_supervisor_that_still_owns_the_daemon_moves_nothing() {
        let dir = linked_dir();
        let mut host = FakeHost::new(dir.path(), None, false);
        host.respawns = true;
        let err = execute_unlink(&host, dir.path(), "T")
            .await
            .expect_err("must refuse");
        assert!(format!("{err:#}").contains("nothing was moved"), "{err:#}");
        assert_eq!(present_link_files(dir.path()).len(), 3);
    }

    #[tokio::test]
    async fn a_held_owner_lock_moves_nothing_and_is_kept() {
        let dir = linked_dir();
        let held = RotateLock::acquire(&dir.path().join("user.key"))
            .await
            .expect("lock");
        let host = FakeHost::new(
            dir.path(),
            Some(SupervisedJob::Systemd { restart: true }),
            false,
        );
        let err = execute_unlink(&host, dir.path(), "T")
            .await
            .expect_err("must refuse");
        assert!(format!("{err:#}").contains("in progress"), "{err:#}");
        assert_eq!(
            host.calls(),
            vec!["stop_supervisor files=3", "start_supervisor files=3"]
        );
        assert!(dir.path().join("user.key.ownerlock").exists());
        drop(held);
        execute_unlink(&host, dir.path(), "T")
            .await
            .expect("the lock is free");
        assert!(!dir.path().join("user.key.ownerlock").exists());
    }

    const STOPPED: DaemonProbes = DaemonProbes {
        supervisor_would_respawn: |_, _| false,
        live_pid: |_| None,
        instance_lock_held: |_| Ok(false),
        request_stop: |_| {
            Box::pin(async { Ok(crate::cli::commands::user_id::StopOutcome::NotRunning) })
        },
        wait_stopped: |_, _, _| Box::pin(async { Ok(()) }),
    };

    #[tokio::test(start_paused = true)]
    async fn stop_waits_for_a_live_x0xd_that_does_not_listen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let never_asked = || async { anyhow::bail!("a silent x0xd cannot be asked") };

        let live = DaemonProbes {
            live_pid: |_| Some(5128),
            ..STOPPED
        };
        let err = stop_daemon_with(dir.path(), &live, 5, never_asked)
            .await
            .expect_err("a live pid blocks unlink");
        assert!(err.to_string().contains("pid 5128"), "{err:#}");

        let unknown = DaemonProbes {
            instance_lock_held: |_| Err(std::io::Error::other("unreadable")),
            ..STOPPED
        };
        let err = stop_daemon_with(dir.path(), &unknown, 5, never_asked)
            .await
            .expect_err("an unknown lock state blocks unlink");
        assert!(err.to_string().contains("unreadable"), "{err:#}");

        let exits = DaemonProbes {
            live_pid: |dir| {
                let polls = dir.join("polls");
                let seen = std::fs::read(&polls).map_or(0, |b| b.len());
                std::fs::write(&polls, vec![0; seen + 1]).ok()?;
                (seen < 3).then_some(5128)
            },
            ..STOPPED
        };
        stop_daemon_with(dir.path(), &exits, 5, never_asked)
            .await
            .expect("x0xd exited during the wait");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_archive_restarts_the_supervisor_and_keeps_files() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = linked_dir();
        let original = std::fs::metadata(dir.path()).expect("stat").permissions();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500))
            .expect("chmod");
        let host = FakeHost::new(
            dir.path(),
            Some(SupervisedJob::Systemd { restart: true }),
            true,
        );
        let result = execute_unlink(&host, dir.path(), "T").await;
        std::fs::set_permissions(dir.path(), original).expect("chmod back");
        if result.is_ok() {
            // Running as root ignores directory permissions; nothing to prove.
            return;
        }
        assert_eq!(
            host.calls(),
            vec!["stop_supervisor files=3", "start_supervisor files=3"]
        );
        assert_eq!(present_link_files(dir.path()).len(), 3);
    }

    #[cfg(target_os = "linux")]
    type FakeResponder = Box<dyn Fn(&str, &[&str]) -> CommandOutcome>;

    /// Recording test double for [`SupervisorHost`].
    #[cfg(target_os = "linux")]
    struct FakeSupervisorHost {
        home: PathBuf,
        config: PathBuf,
        calls: Mutex<Vec<String>>,
        respond: FakeResponder,
    }

    #[cfg(target_os = "linux")]
    impl FakeSupervisorHost {
        fn new(root: &Path, respond: impl Fn(&str, &[&str]) -> CommandOutcome + 'static) -> Self {
            Self {
                home: root.join("home"),
                config: root.join("config"),
                calls: Mutex::new(Vec::new()),
                respond: Box::new(respond),
            }
        }

        fn recorded_calls(&self) -> Vec<String> {
            match self.calls.lock() {
                Ok(guard) => guard.clone(),
                Err(poisoned) => poisoned.into_inner().clone(),
            }
        }
    }

    #[cfg(target_os = "linux")]
    impl SupervisorHost for FakeSupervisorHost {
        fn home_dir(&self) -> Result<PathBuf> {
            Ok(self.home.clone())
        }

        fn config_dir(&self) -> Result<PathBuf> {
            Ok(self.config.clone())
        }

        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutcome> {
            let line = if args.is_empty() {
                program.to_string()
            } else {
                format!("{program} {}", args.join(" "))
            };
            match self.calls.lock() {
                Ok(mut guard) => guard.push(line),
                Err(poisoned) => poisoned.into_inner().push(line),
            }
            Ok((self.respond)(program, args))
        }
    }

    /// Stands in for the launchd hooks: one job, loaded in `domain`.
    #[cfg(target_os = "macos")]
    struct FakeLaunchdHost {
        home: Option<PathBuf>,
        domain: Option<&'static str>,
        calls: Mutex<Vec<String>>,
    }

    #[cfg(target_os = "macos")]
    impl SupervisorHost for FakeLaunchdHost {
        fn home_dir(&self) -> Result<PathBuf> {
            self.home.clone().context("no home")
        }

        fn config_dir(&self) -> Result<PathBuf> {
            anyhow::bail!("launchd needs no config directory")
        }

        fn run(&self, program: &str, _args: &[&str]) -> Result<CommandOutcome> {
            anyhow::bail!("unlink must reach {program} through the launchd hooks")
        }

        fn stop_launchd_job(&self, plist: &Path) -> Result<Option<String>> {
            self.calls
                .lock()
                .expect("lock")
                .push(format!("stop {}", plist.display()));
            Ok(self.domain.map(str::to_string))
        }

        fn start_launchd_job(&self, domain: &str, plist: &Path) -> Result<()> {
            self.calls
                .lock()
                .expect("lock")
                .push(format!("start {domain} {}", plist.display()));
            Ok(())
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn unlink_restarts_the_launchd_job_in_the_domain_that_held_it() -> Result<()> {
        let host = |domain| FakeLaunchdHost {
            home: Some(PathBuf::from("/home/u")),
            domain,
            calls: Mutex::new(Vec::new()),
        };
        let plist = format!("/home/u/Library/LaunchAgents/{AUTOSTART_LAUNCHD_LABEL}.plist");

        let other_instance = host(Some("gui/501"));
        assert_eq!(unlink_stop_supervisor_with(&other_instance, false)?, None);
        assert!(other_instance.calls.lock().expect("lock").is_empty());

        assert_eq!(unlink_stop_supervisor_with(&host(None), true)?, None);

        let loaded = host(Some("user/501"));
        let job = unlink_stop_supervisor_with(&loaded, true)?.context("the job was loaded")?;
        unlink_start_supervisor_with(&loaded, &job)?;
        assert_eq!(
            *loaded.calls.lock().expect("lock"),
            vec![format!("stop {plist}"), format!("start user/501 {plist}")]
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unlink_stop_and_start_systemd_unit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let show = |active: &'static str, sub: &'static str, unit: &'static str| {
            move |_: &str, args: &[&str]| {
                let mut out = CommandOutcome::from_success(true, String::new());
                if args.contains(&"show") {
                    out.stdout = format!(
                        "LoadState=loaded\nActiveState={active}\nSubState={sub}\nUnitFileState={unit}\n"
                    );
                }
                out
            }
        };
        let prop = "--property=LoadState,ActiveState,SubState,UnitFileState";

        // Active unit: stopped and started again.
        let host = FakeSupervisorHost::new(dir.path(), show("active", "running", "enabled"));
        let job = unlink_stop_supervisor_with(&host, true)?;
        assert_eq!(job, Some(SupervisedJob::Systemd { restart: true }));
        unlink_start_supervisor_with(&host, &SupervisedJob::Systemd { restart: true })?;
        assert_eq!(
            host.recorded_calls(),
            vec![
                format!("systemctl --user show x0xd {prop}"),
                "systemctl --user stop x0xd".to_string(),
                "systemctl --user reset-failed x0xd".to_string(),
                "systemctl --user start x0xd".to_string(),
            ]
        );

        // Crash-looping unit that hit its start limit: failed, started again.
        let failed = FakeSupervisorHost::new(dir.path(), show("failed", "failed", "enabled"));
        assert_eq!(
            unlink_stop_supervisor_with(&failed, true)?,
            Some(SupervisedJob::Systemd { restart: true })
        );
        let looping =
            FakeSupervisorHost::new(dir.path(), show("activating", "auto-restart", "enabled"));
        assert_eq!(
            unlink_stop_supervisor_with(&looping, true)?,
            Some(SupervisedJob::Systemd { restart: true })
        );

        // Enabled unit the user stopped: stopped (no-op) and left stopped.
        let stopped = FakeSupervisorHost::new(dir.path(), show("inactive", "dead", "enabled"));
        assert_eq!(
            unlink_stop_supervisor_with(&stopped, true)?,
            Some(SupervisedJob::Systemd { restart: false })
        );

        // Disabled and inactive, or not installed: no job.
        let disabled = FakeSupervisorHost::new(dir.path(), show("inactive", "dead", "disabled"));
        assert_eq!(unlink_stop_supervisor_with(&disabled, true)?, None);

        // A systemctl failure is an error, not "no job".
        let broken = FakeSupervisorHost::new(dir.path(), |_, _| {
            CommandOutcome::from_success(false, "Failed to connect to bus".to_string())
        });
        assert!(unlink_stop_supervisor_with(&broken, true).is_err());
        Ok(())
    }

    // #2641 follow-up: an incomplete rollback leaves the daemon stopped.
    #[tokio::test]
    async fn incomplete_rollback_leaves_the_supervisor_stopped() {
        let dir = linked_dir();
        let host = FakeHost::new(
            dir.path(),
            Some(SupervisedJob::Launchd {
                domain: "gui/501".to_string(),
                plist: PathBuf::from("/fake.plist"),
            }),
            true,
        );
        let archive = |_: &Path, _: &str| -> Result<Option<Archive>> {
            Err(anyhow::Error::new(IncompleteRollback {
                archive_dir: PathBuf::from("/fake/unlinked-T"),
            })
            .context("injected incomplete rollback"))
        };
        let err = execute_unlink_with(&host, dir.path(), "T", &archive)
            .await
            .expect_err("must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("left stopped"), "{msg}");
        assert_eq!(host.calls(), vec!["stop_supervisor files=3"]);
    }

    // A complete rollback still restarts the supervisor.
    #[tokio::test]
    async fn complete_rollback_still_restarts_the_supervisor() {
        let dir = linked_dir();
        let host = FakeHost::new(
            dir.path(),
            Some(SupervisedJob::Launchd {
                domain: "gui/501".to_string(),
                plist: PathBuf::from("/fake.plist"),
            }),
            true,
        );
        let archive = |_: &Path, _: &str| -> Result<Option<Archive>> {
            anyhow::bail!("injected move failure; the files moved before it were put back")
        };
        let err = execute_unlink_with(&host, dir.path(), "T", &archive)
            .await
            .expect_err("must fail");
        assert!(format!("{err:#}").contains("launchd job started again"));
        assert_eq!(
            host.calls(),
            vec!["stop_supervisor files=3", "start_supervisor files=3"]
        );
    }

    #[test]
    fn archive_reports_incomplete_rollback_as_typed_error() {
        let dir = linked_dir();
        // Moving agent.cert fails, and putting user.key back fails too.
        let failing = |from: &Path, to: &Path| {
            let name = from.file_name().map(|n| n.to_string_lossy().into_owned());
            let undo_user_key = from.parent().is_some_and(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("unlinked-"))
            });
            if name.as_deref() == Some("agent.cert")
                || (undo_user_key && name.as_deref() == Some("user.key"))
            {
                Err(std::io::Error::other("injected"))
            } else {
                std::fs::rename(from, to)
            }
        };
        let err = archive_owner_files_with(dir.path(), "T", &failing).expect_err("must fail");
        assert!(
            err.downcast_ref::<IncompleteRollback>().is_some(),
            "{err:#}"
        );
    }

    // Finding 3: a supervised job that was not running stays stopped.
    #[tokio::test]
    async fn idle_supervised_unit_is_left_stopped_after_unlink() {
        let dir = linked_dir();
        let host = FakeHost::new(
            dir.path(),
            Some(SupervisedJob::Systemd { restart: false }),
            false,
        );
        let outcome = execute_unlink(&host, dir.path(), "T")
            .await
            .expect("unlink");
        assert_eq!(host.calls(), vec!["stop_supervisor files=3"]);
        assert_eq!(outcome.restart, Restart::NotRunning);
        assert!(present_link_files(dir.path()).is_empty());
    }

    // Finding 5: a failed stop of an unsupervised running daemon starts it again.
    #[tokio::test]
    async fn failed_daemon_stop_restarts_the_unsupervised_daemon() {
        let dir = linked_dir();
        let mut host = FakeHost::new(dir.path(), None, true);
        host.fail_stop_daemon = true;
        let err = execute_unlink(&host, dir.path(), "T")
            .await
            .expect_err("must fail");
        assert!(format!("{err:#}").contains("nothing was moved"));
        assert_eq!(
            host.calls(),
            vec![
                "stop_supervisor files=3",
                "stop_daemon files=3",
                "start_daemon files=3"
            ]
        );
    }

    // Finding 7: user_key_path spellings that name <identity dir>/user.key.
    #[test]
    fn user_key_path_aliases_of_the_identity_key_are_accepted() {
        let home = PathBuf::from("/srv/x0x");
        for spelling in [
            "/srv/x0x/./user.key",
            "/srv/x0x/sub/../user.key",
            "/srv/./x0x/user.key",
        ] {
            let config = IdentityConfig {
                identity_dir: None,
                user_key_path: Some(PathBuf::from(spelling)),
            };
            assert_eq!(
                resolve_identity_dir(Some(home.clone()), None, &config).expect(spelling),
                home,
                "{spelling}"
            );
        }
        let dotted = IdentityConfig {
            identity_dir: Some(PathBuf::from("/var/lib/x0x/identity/")),
            user_key_path: Some(PathBuf::from("/var/lib/x0x/identity/user.key")),
        };
        assert!(resolve_identity_dir(Some(home.clone()), None, &dotted).is_ok());
        let cwd = std::env::current_dir().expect("cwd");
        let relative = IdentityConfig {
            identity_dir: Some(cwd.join("rel-identity")),
            user_key_path: Some(PathBuf::from("rel-identity/user.key")),
        };
        assert!(resolve_identity_dir(Some(home), None, &relative).is_ok());
    }

    #[test]
    fn systemd_show_output_decides_restart() {
        let show = |load: &str, active: &str, sub: &str, unit: &str| {
            format!(
                "LoadState={load}\nActiveState={active}\nSubState={sub}\nUnitFileState={unit}\n"
            )
        };
        assert_eq!(
            parse_systemd_show(&show("loaded", "active", "running", "enabled")),
            Some(SystemdUnitState {
                restart_after: true
            })
        );
        assert_eq!(
            parse_systemd_show(&show("loaded", "activating", "auto-restart", "enabled")),
            Some(SystemdUnitState {
                restart_after: true
            })
        );
        assert_eq!(
            parse_systemd_show(&show("loaded", "failed", "failed", "enabled")),
            Some(SystemdUnitState {
                restart_after: true
            })
        );
        assert_eq!(
            parse_systemd_show(&show("loaded", "inactive", "dead", "enabled")),
            Some(SystemdUnitState {
                restart_after: false
            })
        );
        assert_eq!(
            parse_systemd_show(&show("loaded", "inactive", "dead", "disabled")),
            None
        );
        assert_eq!(
            parse_systemd_show(&show("not-found", "inactive", "dead", "")),
            None
        );
    }

    #[test]
    fn restart_flag_follows_the_job_kind() {
        assert!(SupervisedJob::Systemd { restart: true }.restart_after());
        assert!(!SupervisedJob::Systemd { restart: false }.restart_after());
        assert!(SupervisedJob::WindowsTask.restart_after());
        assert!(SupervisedJob::Launchd {
            domain: "gui/501".to_string(),
            plist: PathBuf::from("/x")
        }
        .restart_after());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn unresolvable_home_directory_is_an_error() {
        let host = FakeLaunchdHost {
            home: None,
            domain: Some("gui/501"),
            calls: Mutex::new(Vec::new()),
        };
        assert!(unlink_stop_supervisor_for(&host, None).is_err());
        assert!(host.calls.lock().expect("lock").is_empty());
    }
}
