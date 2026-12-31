//! `x0x setup` — take a fresh install to local agents that message each other.
//!
//! One run creates or confirms the owner key, starts or restarts the daemon
//! so that it holds the key, enrols each installed agent CLI, removes the
//! polling hooks that older versions added, and sends one test message between
//! two agents. Each step first checks what is already in place, so a second
//! run changes nothing.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::Serialize;

use crate::cli::commands::harness::{self, HookTarget, MigrateOutcome};
use crate::cli::commands::recovery_io::{
    harden_process_memory, show_and_confirm_new_phrase, SecretPrompter, TtySecretPrompter,
};
use crate::cli::commands::{integrations, user_id};
use crate::cli::{DaemonClient, OutputFormat};
use crate::lifecycle::service as daemon;
use x0x_api::harness::{harness_bin_name_matches, is_executable_file};
use x0x_client::rider::{load_local_state, load_rider_token, resolve_data_dir_with, RiderClient};
use x0x_identity::profile::{
    KeySource, OwnerProfile, KEY_SOURCE_PHRASE_V1, KEY_SOURCE_RANDOM, KEY_SOURCE_SEED,
};
use x0x_identity::recovery;

const RIDER_TTL_DAYS: u64 = 30;
const INBOX_PAGE: usize = 100;
const POLL: Duration = Duration::from_millis(200);
const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(45);
const DAEMON_STOP_TIMEOUT: Duration = Duration::from_secs(45);
// systemd units from `x0x autostart` restart after 5 seconds and launchd
// throttles a respawn to 10; the rest is start-up time.
const RESPAWN_WAIT: Duration = Duration::from_secs(30);
const API_RIDER_TOKEN_REFUSAL: &str = "`--api` cannot be used with a local rider token; omit `--api` (or use `--name <instance>`) so the local rider token is never sent to another host or port";

/// What `x0x setup` was asked to do.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Answer yes to every question.
    pub yes: bool,
    /// Agents to connect. Empty means every agent CLI that is found.
    pub agents: Vec<String>,
    /// Leave the agents' config files alone.
    pub no_hooks: bool,
    /// Do not let the daemon start an agent in the background.
    pub no_auto_wake: bool,
    /// Do not send the test message.
    pub no_test: bool,
    /// Show the plan and change nothing.
    pub dry_run: bool,
    /// Create a brand-new owner key (with a 24-word recovery phrase unless `--no-recovery-phrase`).
    pub new_owner: bool,
    /// Recover an existing owner key from a 24-word recovery phrase.
    pub recover: bool,
    /// With `--new-owner`, generate a random key without a recovery phrase (for CI/headless use).
    pub no_recovery_phrase: bool,
    /// Opt-in: install x0x skill and MCP server for these AI tools.
    pub integrate: Vec<String>,
    /// Remove x0x-managed AI tool integrations (empty = all, non-empty = named tools).
    pub remove_integrations: Option<Vec<String>>,
}

/// `x0x setup`.
pub async fn run(
    data_dir_override: Option<&Path>,
    instance: Option<&str>,
    api: Option<&str>,
    format: OutputFormat,
    options: &Options,
) -> Result<()> {
    let host = Host::detect(data_dir_override, instance, api)?;
    let mut daemon = LocalDaemon {
        x0x: host.x0x_command(),
        instance: instance.map(str::to_string),
        api: api.map(str::to_string),
        data_dir_override: data_dir_override.map(Path::to_path_buf),
        format,
    };
    let mut prompter = TerminalPrompter {
        interactive: std::io::stdin().is_terminal(),
        secret: TtySecretPrompter,
    };
    match format {
        OutputFormat::Text => {
            run_with(
                &host,
                options,
                &mut daemon,
                &mut prompter,
                &mut std::io::stdout(),
                &mut std::io::stderr(),
            )
            .await?;
        }
        OutputFormat::Json => {
            let mut progress_err = std::io::stderr();
            let mut warn_err = std::io::stderr();
            let report = run_with(
                &host,
                options,
                &mut daemon,
                &mut prompter,
                &mut progress_err,
                &mut warn_err,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    // #2666: every progress and summary line is written before setup
    // returns, whatever stdout is (console, pipe, or SSH channel).
    std::io::stdout().flush()?;
    std::io::stderr().flush()?;
    Ok(())
}

/// The computer setup runs on: where it reads and writes, and how long it
/// waits.
pub(crate) struct Host {
    instance: Option<String>,
    api: Option<String>,
    data_dir_override: Option<PathBuf>,
    user_key: PathBuf,
    /// Holds the rider state of each enrolled agent.
    data_dir: PathBuf,
    /// Holds the agents' config files.
    home: PathBuf,
    path_var: Option<OsString>,
    /// Extra directories checked when deciding if a wake can find an agent
    /// binary that is not on `path_var`.
    wake_fallback_dirs: Vec<PathBuf>,
    /// Whether wake lookup may run the Unix login-shell probe after `path_var`
    /// and `wake_fallback_dirs` miss.
    allow_login_shell_probe: bool,
    cwd: PathBuf,
    exe: Option<PathBuf>,
    env: BTreeMap<String, String>,
    owner_load_wait: Duration,
    test_timeout: Duration,
}

impl Host {
    fn detect(
        data_dir_override: Option<&Path>,
        instance: Option<&str>,
        api: Option<&str>,
    ) -> Result<Self> {
        let user_key = match instance {
            Some(name) => user_id::instance_user_key_path(name)?,
            None => user_id::default_user_key_path()?,
        };
        let home = dirs::home_dir().context("cannot determine home directory")?;
        let wake_fallback_dirs = harness::default_fallback_bin_dirs(&home);
        Ok(Self {
            instance: instance.map(str::to_string),
            api: api.map(str::to_string),
            data_dir_override: data_dir_override.map(Path::to_path_buf),
            user_key,
            data_dir: resolve_data_dir_with(data_dir_override, instance)?,
            home,
            path_var: std::env::var_os("PATH"),
            wake_fallback_dirs,
            allow_login_shell_probe: true,
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            exe: harness::current_x0x_exe().ok(),
            env: integrations::snapshot_relevant_env(),
            owner_load_wait: Duration::from_secs(10),
            test_timeout: Duration::from_secs(15),
        })
    }

    fn harness_bin_findable_for_wake(&self, bin: &str) -> bool {
        harness::harness_bin_findable_for_wake_in(
            bin,
            self.path_var.as_deref(),
            &self.wake_fallback_dirs,
            self.allow_login_shell_probe,
        )
    }

    pub(crate) fn integration_env(&self) -> integrations::IntegrationEnv {
        integrations::IntegrationEnv {
            home: self.home.clone(),
            data_dir: self.data_dir.clone(),
            path_var: self.path_var.clone(),
            cwd: self.cwd.clone(),
            exe: self.exe.clone(),
            hookable: self.hookable(),
            env: self.env.clone(),
        }
    }

    fn on_path(&self, program: &str) -> Option<PathBuf> {
        let path_var = self.path_var.as_ref()?;
        which::which_in(program, Some(path_var), &self.cwd).ok()
    }

    /// Whether an integration entry reaches the daemon that setup talks to.
    /// An entry names no daemon, so it reaches the default one only.
    fn hookable(&self) -> bool {
        self.instance.is_none() && self.api.is_none() && self.data_dir_override.is_none()
    }

    /// How to write an `x0x` command that works in this person's shell and
    /// acts on the files of this instance.
    fn x0x_local_command(&self) -> String {
        let mut command = match (&self.exe, self.on_path("x0x")) {
            (Some(exe), None) => shell_word(&exe.to_string_lossy()),
            _ => "x0x".to_string(),
        };
        if let Some(name) = &self.instance {
            command.push_str(&format!(" --name {name}"));
        }
        if let Some(dir) = &self.data_dir_override {
            command.push_str(&format!(
                " --data-dir {}",
                shell_word(&dir.to_string_lossy())
            ));
        }
        command
    }

    /// As [`Self::x0x_local_command`], for a command that talks to the
    /// daemon: it also reaches the daemon that setup talks to.
    fn x0x_command(&self) -> String {
        let mut command = self.x0x_local_command();
        if let Some(api) = &self.api {
            command.push_str(&format!(" --api {api}"));
        }
        command
    }
}

pub(crate) fn shell_word(word: &str) -> String {
    let needs_quoting = word.is_empty()
        || word.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\''
                        | '\\'
                        | '$'
                        | '`'
                        | ';'
                        | '&'
                        | '|'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '*'
                        | '?'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '!'
                        | '#'
                        | '~'
                )
        });
    if !needs_quoting {
        return word.to_string();
    }
    let mut out = String::with_capacity(word.len() + 2);
    out.push('"');
    for ch in word.chars() {
        if matches!(ch, '"' | '\\' | '$' | '`') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// How setup reaches, starts and restarts the daemon.
pub(crate) trait DaemonControl {
    /// A client for the daemon as it runs now. A restart can move its port.
    fn client(&self) -> Result<DaemonClient>;
    /// Whether setup may start and stop this daemon.
    fn managed(&self) -> bool;
    async fn running(&self) -> bool;
    /// Start the daemon and wait until it answers.
    async fn start(&mut self) -> Result<()>;
    /// Stop the daemon and wait until a new one answers.
    async fn restart(&mut self) -> Result<()>;
}

struct LocalDaemon {
    /// How hints spell an `x0x` command for this daemon.
    x0x: String,
    instance: Option<String>,
    api: Option<String>,
    data_dir_override: Option<PathBuf>,
    format: OutputFormat,
}

impl LocalDaemon {
    async fn answers_within(&self, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        loop {
            if self.running().await {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Start `x0xd` and wait until the daemon answers. `Ok(false)` means
    /// that this `x0xd` exited first.
    async fn spawn_and_wait(&self, deadline: Instant) -> Result<bool> {
        let mut child = daemon::spawn_background(self.instance.as_deref(), None)?;
        loop {
            if self.running().await {
                return Ok(true);
            }
            if matches!(child.try_wait(), Ok(Some(_))) {
                return Ok(false);
            }
            if Instant::now() >= deadline {
                return Err(self.not_back("the daemon was started but does not answer."));
            }
            tokio::time::sleep(POLL).await;
        }
    }

    fn not_back(&self, what: &str) -> anyhow::Error {
        let x0x = &self.x0x;
        anyhow::anyhow!(
            "{what} Read x0xd.log in the daemon's data directory, start the daemon with \
             `{x0x} start`, then run `{x0x} setup` again."
        )
    }
}

impl DaemonControl for LocalDaemon {
    fn client(&self) -> Result<DaemonClient> {
        DaemonClient::new_with_data_dir(
            self.instance.as_deref(),
            self.api.as_deref(),
            self.data_dir_override.as_deref(),
            self.format,
        )
    }

    fn managed(&self) -> bool {
        self.api.is_none() && self.data_dir_override.is_none()
    }

    // With no port file the client falls back to the default address. While
    // a daemon on another port restarts, that address is not this daemon,
    // so a daemon that setup manages counts as running only with its file.
    async fn running(&self) -> bool {
        if self.managed() {
            return matches!(
                daemon::reachable_base_url(self.instance.as_deref()).await,
                Ok(Some(_))
            );
        }
        match self.client() {
            Ok(client) => client.ensure_running().await.is_ok(),
            Err(_) => false,
        }
    }

    async fn start(&mut self) -> Result<()> {
        if !self.managed() {
            if self.data_dir_override.is_some() && self.api.is_none() {
                bail!("setup does not start a daemon that is named with --data-dir");
            }
            bail!("setup does not start a daemon that is named with --api");
        }
        let instance_dir = crate::cli::commands::user_id::port_file_path(self.instance.as_deref())
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        match daemon::handover_to_installed_supervisor(
            self.instance.as_deref(),
            instance_dir.as_deref(),
        )
        .await?
        {
            daemon::SupervisorHandover::NotInstalled | daemon::SupervisorHandover::StartFailed => {}
            daemon::SupervisorHandover::AlreadyRunning | daemon::SupervisorHandover::Started => {
                if self.answers_within(DAEMON_START_TIMEOUT).await {
                    return Ok(());
                }
                return Err(self.not_back(
                    "the daemon was started by the service manager but does not answer.",
                ));
            }
        }
        if self
            .spawn_and_wait(Instant::now() + DAEMON_START_TIMEOUT)
            .await?
        {
            return Ok(());
        }
        Err(self.not_back("the daemon stopped right after it started."))
    }

    async fn restart(&mut self) -> Result<()> {
        if !self.managed() {
            if self.data_dir_override.is_some() && self.api.is_none() {
                bail!("setup does not restart a daemon that is named with --data-dir");
            }
            bail!("setup does not restart a daemon that is named with --api");
        }
        let instance_dir = daemon::resolve_instance_data_dir(self.instance.as_deref());
        let old_pid = daemon::live_instance_x0xd_pid(&instance_dir);
        let has_supervisor =
            daemon::has_installed_supervisor(self.instance.as_deref(), Some(&instance_dir));
        let respawns = if has_supervisor {
            Some(true)
        } else {
            daemon::respawns_after_exit(&instance_dir)
        };
        let strategy = choose_setup_restart_strategy(has_supervisor, respawns);
        if strategy == SetupRestartStrategy::InstalledSupervisor {
            daemon::preflight_installed_supervisor(self.instance.as_deref(), Some(&instance_dir))?;
        }
        match daemon::request_stop(&instance_dir)
            .await
            .context("the daemon refused the shutdown request")?
        {
            super::user_id::StopOutcome::NotRunning => {}
            super::user_id::StopOutcome::Asked(asked) => {
                daemon::wait_stopped(&instance_dir, &asked, DAEMON_STOP_TIMEOUT)
                    .await
                    .with_context(|| {
                        format!(
                            "the daemon did not stop within {} seconds. Stop it with `{} stop`, \
                             start it with `{} start`, then run `{} setup` again.",
                            DAEMON_STOP_TIMEOUT.as_secs(),
                            self.x0x,
                            self.x0x,
                            self.x0x,
                        )
                    })?;
            }
        }

        match strategy {
            SetupRestartStrategy::InstalledSupervisor => {
                daemon::wait_for_x0xd_pid_exit(old_pid, DAEMON_STOP_TIMEOUT).await?;
                match daemon::start_installed_supervisor_after_stop(
                    self.instance.as_deref(),
                    Some(&instance_dir),
                ) {
                    daemon::SupervisorHandover::NotInstalled
                    | daemon::SupervisorHandover::StartFailed => {}
                    daemon::SupervisorHandover::AlreadyRunning
                    | daemon::SupervisorHandover::Started => {
                        if self.answers_within(DAEMON_START_TIMEOUT).await {
                            return Ok(());
                        }
                        return Err(self.not_back(
                            "the daemon was restarted through the service manager but does not \
                             answer.",
                        ));
                    }
                }
            }
            SetupRestartStrategy::PassiveRespawnThenSpawn => {
                // A daemon under a service manager comes back by itself. Starting a
                // second one here would take the data directory from it.
                if self.answers_within(RESPAWN_WAIT).await {
                    return Ok(());
                }
            }
            SetupRestartStrategy::SpawnBackground => {}
        }
        // The stopped daemon holds the data directory until it has drained,
        // and an `x0xd` that starts before that exits at once. Try again.
        let deadline = Instant::now() + DAEMON_START_TIMEOUT;
        while !self.spawn_and_wait(deadline).await? {
            if Instant::now() >= deadline {
                return Err(self.not_back("the daemon stopped right after it started."));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SetupRestartStrategy {
    InstalledSupervisor,
    PassiveRespawnThenSpawn,
    SpawnBackground,
}

fn choose_setup_restart_strategy(
    has_installed_supervisor: bool,
    respawns_after_exit: Option<bool>,
) -> SetupRestartStrategy {
    if has_installed_supervisor {
        SetupRestartStrategy::InstalledSupervisor
    } else if respawns_after_exit != Some(false) {
        SetupRestartStrategy::PassiveRespawnThenSpawn
    } else {
        SetupRestartStrategy::SpawnBackground
    }
}

/// Owner setup intent chosen interactively when no owner key exists yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerIntent {
    NewOwner,
    ExistingOwner,
}

/// Questions for the person at the terminal.
pub(crate) trait Prompter {
    /// Whether this prompter can interact with a human at a terminal.
    fn is_interactive(&self) -> bool {
        false
    }
    /// Ask a yes/no question. `None` when nobody can answer.
    fn confirm(&mut self, question: &str, out: &mut dyn Write) -> Result<Option<bool>>;
    /// Wait for Enter. Returns at once when nobody can press it.
    fn pause(&mut self, text: &str, out: &mut dyn Write) -> Result<()>;
    /// Ask whether this is a new owner or an existing owner. `None` when nobody can answer.
    fn ask_owner_intent(&mut self, out: &mut dyn Write) -> Result<Option<OwnerIntent>>;
    /// Access the separate secret terminal channel (never writes to `out`/stdout/JSON).
    fn secret(&mut self) -> &mut dyn SecretPrompter;
}

struct TerminalPrompter {
    interactive: bool,
    secret: TtySecretPrompter,
}

impl TerminalPrompter {
    fn read_line(&self, prompt: &str, out: &mut dyn Write) -> Result<String> {
        write!(out, "{prompt}")?;
        out.flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Ok(line)
    }
}

impl Prompter for TerminalPrompter {
    fn is_interactive(&self) -> bool {
        self.interactive
    }

    fn confirm(&mut self, question: &str, out: &mut dyn Write) -> Result<Option<bool>> {
        if !self.interactive {
            return Ok(None);
        }
        let answer = self.read_line(&format!("{question} [y/N] "), out)?;
        Ok(Some(matches!(
            answer.trim().to_lowercase().as_str(),
            "y" | "yes"
        )))
    }

    fn pause(&mut self, text: &str, out: &mut dyn Write) -> Result<()> {
        if self.interactive {
            self.read_line(&format!("{text} "), out)?;
        }
        Ok(())
    }

    fn ask_owner_intent(&mut self, out: &mut dyn Write) -> Result<Option<OwnerIntent>> {
        if !self.interactive {
            return Ok(None);
        }
        for _ in 0..3 {
            let answer = self.read_line(
                "Is this a new owner, or another machine for an owner you already have? [new/existing] ",
                out,
            )?;
            match answer.trim().to_ascii_lowercase().as_str() {
                "new" | "n" => return Ok(Some(OwnerIntent::NewOwner)),
                "existing" | "e" | "recover" => return Ok(Some(OwnerIntent::ExistingOwner)),
                _ => {
                    writeln!(out, "Please answer 'new' or 'existing'.")?;
                }
            }
        }
        bail!("aborted: expected 'new' or 'existing'")
    }

    fn secret(&mut self) -> &mut dyn SecretPrompter {
        &mut self.secret
    }
}

/// What setup did, as `x0x --json setup` prints it.
#[derive(Debug, Default, Serialize)]
pub(crate) struct Report {
    /// Two or more agents are connected and the test message, when it was
    /// sent, arrived.
    pub(crate) ready: bool,
    pub(crate) dry_run: bool,
    /// The person answered no, so nothing was changed.
    pub(crate) declined: bool,
    owner: Option<OwnerReport>,
    daemon: Option<DaemonReport>,
    agents: Vec<AgentReport>,
    /// Supported agent CLIs that were not found.
    not_found: Vec<&'static str>,
    test_message: Option<TestReport>,
    pub(crate) integrations: Vec<integrations::IntegrationReport>,
    pub(crate) warnings: Vec<String>,
    pub(crate) next_steps: Vec<String>,
}

#[derive(Debug, Serialize)]
struct OwnerReport {
    user_id: String,
    key_path: Option<String>,
    created: bool,
}

#[derive(Debug, Serialize)]
struct DaemonReport {
    base_url: String,
    started: bool,
    restarted: bool,
}

#[derive(Debug, Serialize)]
struct AgentReport {
    label: &'static str,
    tool: &'static str,
    cli: Option<String>,
    workdir: String,
    enrolled: Enrolled,
    auto_wake: bool,
    hook: HookReport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Enrolled {
    New,
    Existing,
    /// A dry run: the agent would be enrolled.
    Planned,
}

#[derive(Debug, Serialize)]
struct HookReport {
    path: String,
    state: HookState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum HookState {
    /// There is no polling hook in the config file.
    None,
    /// Setup removed the polling hooks of an older version.
    Removed,
    /// A dry run: the polling hooks would be removed.
    Planned,
    /// Setup was told to leave the config file alone.
    Skipped,
    /// The config file is not valid JSON, so setup left it alone.
    Unreadable,
}

#[derive(Debug, Serialize)]
struct TestReport {
    from: &'static str,
    to: &'static str,
    delivered: bool,
}

enum OwnerKey {
    Missing,
    Present {
        user_id: String,
        words: Option<String>,
        key_source: Option<String>,
    },
    /// `owner.json` names an owner, but the key file is gone.
    Lost {
        user_id: String,
    },
    Mismatch {
        recorded_owner: String,
        key_owner: String,
    },
    Unreadable(String),
}

impl OwnerKey {
    async fn read(path: &Path) -> Self {
        if !path.exists() {
            return match OwnerProfile::load_from(&OwnerProfile::path_for_key(path)).await {
                Ok(Some(owner)) => Self::Lost {
                    user_id: owner.user_id,
                },
                _ => Self::Missing,
            };
        }
        match user_id::inspect(Some(path.to_path_buf())).await {
            Ok(report) => match OwnerProfile::load_from(&OwnerProfile::path_for_key(path)).await {
                Ok(Some(owner)) if owner.user_id != report.user_id => Self::Mismatch {
                    recorded_owner: owner.user_id,
                    key_owner: report.user_id,
                },
                Ok(Some(owner)) => Self::Present {
                    user_id: report.user_id,
                    words: report.user_words,
                    key_source: owner.key_source,
                },
                Ok(None) => Self::Present {
                    user_id: report.user_id,
                    words: report.user_words,
                    key_source: None,
                },
                Err(e) => Self::Unreadable(format!("owner profile is unreadable: {e:#}")),
            },
            Err(e) => Self::Unreadable(format!("{e:#}")),
        }
    }

    fn user_id(&self) -> Option<&str> {
        match self {
            Self::Present { user_id, .. } => Some(user_id),
            _ => None,
        }
    }
}

/// An agent CLI that setup connects.
struct Agent {
    target: &'static HookTarget,
    bin: String,
    cli: Option<PathBuf>,
    wake_findable: bool,
}

impl Agent {
    fn label(&self) -> &'static str {
        self.target.label
    }

    /// True when the program cannot be found for a wake and there is no
    /// active/unchecked enrolment to preserve, so setup will skip it.
    fn will_skip(&self, state: &Enrolment) -> bool {
        !self.wake_findable && matches!(state, Enrolment::None | Enrolment::Stale(_))
    }
}

struct Selection {
    agents: Vec<Agent>,
    not_found: Vec<&'static str>,
}

fn canonical_agent_name(name: &str) -> &str {
    match name {
        "agy" => "antigravity",
        other => other,
    }
}

fn select_agents(host: &Host, requested: &[String]) -> Result<Selection> {
    let requested: Vec<&str> = requested
        .iter()
        .map(|name| canonical_agent_name(name))
        .collect();
    if let Some(unknown) = requested
        .iter()
        .find(|name| HookTarget::find(name).is_none())
    {
        bail!(
            "unknown agent {unknown:?}: use {}",
            known_agents().join(", ")
        );
    }
    let mut selection = Selection {
        agents: Vec::new(),
        not_found: Vec::new(),
    };
    for target in &harness::HOOK_TARGETS {
        let named = requested.contains(&target.label);
        if !requested.is_empty() && !named {
            continue;
        }
        let bin = harness::default_bin_for_label(target.label);
        let cli = host.on_path(&bin);
        if cli.is_none() && !named {
            selection.not_found.push(target.label);
            continue;
        }
        let wake_findable = cli.is_some() || host.harness_bin_findable_for_wake(&bin);
        selection.agents.push(Agent {
            target,
            bin,
            cli,
            wake_findable,
        });
    }
    Ok(selection)
}

fn known_agents() -> Vec<&'static str> {
    harness::HOOK_TARGETS.iter().map(|t| t.label).collect()
}

/// The path to register for background starts, when the daemon accepts its
/// form. Without it the daemon looks the CLI up each time it starts one.
fn wake_path(cli: &Path, bin: &str) -> Option<String> {
    let plain = cli.is_absolute()
        && !cli
            .components()
            .any(|part| matches!(part, Component::ParentDir));
    (plain && harness_bin_name_matches(cli, bin) && is_executable_file(cli))
        .then(|| cli.to_string_lossy().into_owned())
}

struct DaemonSeen {
    base_url: String,
    version: Option<String>,
    owner: Option<String>,
}

async fn see_daemon<D: DaemonControl>(daemon: &D) -> Result<Option<(DaemonClient, DaemonSeen)>> {
    if !daemon.running().await {
        return Ok(None);
    }
    let client = daemon.client()?;
    let version = client
        .get("/health")
        .await
        .ok()
        .and_then(|health| health["version"].as_str().map(str::to_string));
    let owner = daemon_owner(&client).await?;
    let seen = DaemonSeen {
        base_url: client.base_url().to_string(),
        version,
        owner,
    };
    Ok(Some((client, seen)))
}

async fn daemon_owner(client: &DaemonClient) -> Result<Option<String>> {
    let reply = client
        .get("/agent/user-id")
        .await
        .context("the daemon did not say who owns it")?;
    Ok(reply["user_id"].as_str().map(str::to_string))
}

enum Enrolment {
    /// No rider state on this computer.
    None,
    /// The daemon cannot be asked yet; rider state is on this computer.
    Unchecked,
    Active {
        auto_wake: bool,
        entry: serde_json::Value,
    },
    /// Rider state is on this computer, but the daemon no longer accepts it.
    Stale(String),
}

async fn registered_agents(client: &DaemonClient) -> Result<Vec<serde_json::Value>> {
    let reply = client
        .get("/owner/harnesses")
        .await
        .context("the daemon did not list its enrolled agents")?;
    Ok(reply["harnesses"].as_array().cloned().unwrap_or_default())
}

enum TokenCheck {
    Valid,
    Stale(String),
}

async fn enrolment(
    host: &Host,
    client: &DaemonClient,
    registry: &[serde_json::Value],
    label: &str,
) -> Result<Enrolment> {
    let Ok(state) = load_local_state(&host.data_dir, label) else {
        return Ok(Enrolment::None);
    };
    let Some(entry) = registry
        .iter()
        .find(|entry| entry["label"].as_str() == Some(label))
    else {
        return Ok(Enrolment::Stale(
            "the daemon has no record of it".to_string(),
        ));
    };
    if entry["sub_agent_id"].as_str() != Some(state.sub_agent_id.as_str()) {
        return Ok(Enrolment::Stale(
            "the daemon holds a different key for it".to_string(),
        ));
    }
    match rider_token_works(host, client.instance_dir(), client.base_url(), label).await? {
        TokenCheck::Valid => Ok(Enrolment::Active {
            auto_wake: entry["auto_wake"].as_bool().unwrap_or(true),
            entry: entry.clone(),
        }),
        TokenCheck::Stale(why) => Ok(Enrolment::Stale(format!(
            "its token no longer works ({why})"
        ))),
    }
}

/// Ask the daemon whether it accepts the agent's rider token.
///
/// A [`RiderClient`] renews a token that is close to its expiry. This check
/// also runs for a dry run and before the person agrees to the plan, so it
/// sends the token as it is and writes nothing.
///
/// Only missing local token state or HTTP 401/403 counts as stale; transient
/// daemon errors (such as 503 or 429) and transport failures return an error
/// so setup does not silently re-enrol a working agent.
async fn rider_token_works(
    host: &Host,
    daemon_dir: Option<&Path>,
    base_url: &str,
    label: &str,
) -> Result<TokenCheck> {
    let Some(daemon_dir) = daemon_dir else {
        bail!("{API_RIDER_TOKEN_REFUSAL}");
    };
    if let Err(e) = load_rider_token(&host.data_dir, label) {
        return Ok(TokenCheck::Stale(e.to_string()));
    }
    let status = RiderClient::probe_token(&host.data_dir, Some(daemon_dir), base_url, label)
        .await
        .context("the daemon did not answer; run setup again")?;
    if status.is_success() {
        return Ok(TokenCheck::Valid);
    }
    if matches!(
        status,
        reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
    ) {
        return Ok(TokenCheck::Stale(format!("the daemon answered {status}")));
    }
    bail!("the daemon did not answer; run setup again (HTTP {status})")
}

enum HookPlan {
    /// The config file holds polling hooks of an older version.
    MigrateRemove(PathBuf),
    Clean(PathBuf),
    Unreadable(PathBuf, String),
    Off(PathBuf),
}

impl HookPlan {
    fn of(host: &Host, options: &Options, target: &HookTarget) -> Self {
        let path = target.path(&host.home);
        if options.no_hooks {
            return Self::Off(path);
        }
        match target.has_legacy_hooks(&host.home) {
            Ok(true) => Self::MigrateRemove(path),
            Ok(false) => Self::Clean(path),
            Err(e) => Self::Unreadable(path, format!("{e:#}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerPlan {
    Existing,
    NewPhrase,
    NewRandom,
    Recover,
    AskOrCreate,
}

/// What setup intends to change, worked out before it asks.
struct Plan {
    create_key: bool,
    owner_plan: OwnerPlan,
    start_daemon: bool,
    restart_daemon: bool,
    enrol: Vec<&'static str>,
    workdirs: Vec<(&'static str, PathBuf)>,
    wake_off: Vec<&'static str>,
    hooks: Vec<PathBuf>,
    skipped_agents: Vec<(&'static str, String)>,
    test: Option<(&'static str, &'static str)>,
}

impl Plan {
    fn changes(&self) -> bool {
        self.create_key
            || self.start_daemon
            || self.restart_daemon
            || !self.enrol.is_empty()
            || !self.wake_off.is_empty()
            || !self.hooks.is_empty()
    }
}

struct Looked {
    key: OwnerKey,
    daemon: Option<DaemonSeen>,
    /// One entry for each selected agent, in the same order.
    enrolments: Vec<Enrolment>,
    hooks: Vec<HookPlan>,
}

fn make_plan(
    host: &Host,
    looked: &Looked,
    selection: &Selection,
    options: &Options,
    owner_plan: OwnerPlan,
) -> Plan {
    let daemon_owner = looked.daemon.as_ref().and_then(|d| d.owner.as_deref());
    let create_key = match owner_plan {
        OwnerPlan::Recover => {
            matches!(looked.key, OwnerKey::Lost { .. })
                || (matches!(looked.key, OwnerKey::Missing) && daemon_owner.is_none())
        }
        OwnerPlan::NewPhrase | OwnerPlan::NewRandom | OwnerPlan::AskOrCreate => {
            matches!(looked.key, OwnerKey::Missing) && daemon_owner.is_none()
        }
        OwnerPlan::Existing => false,
    };
    let restart_daemon = looked.daemon.is_some() && daemon_owner.is_none();
    let mut enrol = Vec::new();
    let mut workdirs = Vec::new();
    let mut wake_off = Vec::new();
    let mut skipped_agents = Vec::new();
    let mut active_labels = Vec::new();
    for (agent, state) in selection.agents.iter().zip(&looked.enrolments) {
        if agent.will_skip(state) {
            skipped_agents.push((agent.label(), agent.bin.clone()));
            continue;
        }
        active_labels.push(agent.label());
        match state {
            Enrolment::None | Enrolment::Stale(_) => {
                enrol.push(agent.label());
                workdirs.push((
                    agent.label(),
                    x0x_api::harness_workdir::harness_workdir_path(
                        &host.data_dir,
                        agent.label(),
                        &agent.bin,
                    ),
                ));
            }
            Enrolment::Active {
                auto_wake: true, ..
            } if options.no_auto_wake => wake_off.push(agent.label()),
            Enrolment::Active { .. } | Enrolment::Unchecked => {}
        }
    }
    let hooks = selection
        .agents
        .iter()
        .zip(&looked.enrolments)
        .zip(&looked.hooks)
        .filter(|((agent, state), _)| !agent.will_skip(state))
        .filter_map(|((_, _), hook)| match hook {
            HookPlan::MigrateRemove(path) => Some(path.clone()),
            _ => None,
        })
        .collect();
    let test = match active_labels.as_slice() {
        [from, to, ..] if !options.no_test => Some((*from, *to)),
        _ => None,
    };
    Plan {
        create_key,
        owner_plan,
        start_daemon: looked.daemon.is_none(),
        restart_daemon,
        enrol,
        workdirs,
        wake_off,
        hooks,
        skipped_agents,
        test,
    }
}

/// A state setup must not change by itself. The message says what the
/// person does instead.
fn blocker<D: DaemonControl>(
    looked: &Looked,
    host: &Host,
    daemon: &D,
    options: &Options,
) -> Option<String> {
    let key_path = host.user_key.display();
    let x0x = host.x0x_command();
    let local_cmd = host.x0x_local_command();
    let rotate = format!("`{local_cmd} user-id create --rotate-owner`");
    match &looked.key {
        OwnerKey::Unreadable(why) => {
            return Some(format!(
                "the owner key file {key_path} exists, but x0x cannot read it ({why}). \
                 Restore the file from your backup. To replace the owner on purpose, run \
                 {rotate}."
            ));
        }
        OwnerKey::Lost { user_id } => {
            if !options.recover {
                return Some(format!(
                    "this install has an owner ({}), but its key file {key_path} is missing. \
                     Restore the file from your backup (or recover it with `{local_cmd} user-id create --recover`). \
                     To replace the owner on purpose, run {rotate}.",
                    short_id(user_id)
                ));
            }
        }
        OwnerKey::Mismatch {
            recorded_owner,
            key_owner,
        } => {
            let adopt = format!("`{local_cmd} user-id adopt`");
            return Some(format!(
                "this install is owned by {}, but {key_path} holds {}. Setup does \
                 not change the owner. Run {adopt} to adopt the key on disk as this \
                 install's owner (or {rotate} to generate a NEW key and overwrite user.key).",
                short_id(recorded_owner),
                short_id(key_owner)
            ));
        }
        OwnerKey::Missing | OwnerKey::Present { .. } => {}
    }
    if options.new_owner {
        if let OwnerKey::Present { user_id, .. } = &looked.key {
            return Some(format!(
                "refusing --new-owner: this install already has owner {} at {key_path}. \
                 Pass --recover to verify/upgrade an existing owner, or omit --new-owner.",
                short_id(user_id)
            ));
        }
        if let Some(loaded) = looked.daemon.as_ref().and_then(|d| d.owner.as_deref()) {
            return Some(format!(
                "refusing --new-owner: the running daemon already holds owner {}; \
                 to put its key on this disk run `{local_cmd} user-id create --recover` (or omit --new-owner).",
                short_id(loaded)
            ));
        }
    }
    match &looked.daemon {
        None if !daemon.managed() => Some(format!(
            "no daemon answers at the address given with --api. Start that daemon, then \
             run `{x0x} setup` again."
        )),
        Some(seen) => match (seen.owner.as_deref(), looked.key.user_id()) {
            (Some(loaded), Some(on_disk)) if loaded != on_disk => Some(format!(
                "the daemon runs with owner {}, but {key_path} holds owner {}. Setup does \
                 not change the owner. To load the key file, restart the daemon: \
                 `{x0x} stop`, then `{x0x} start`.",
                short_id(loaded),
                short_id(on_disk)
            )),
            (None, _) if !daemon.managed() => Some(format!(
                "the daemon at {} has not loaded an owner key, and setup does not restart a \
                 daemon that is named with --api. {}",
                seen.base_url,
                if matches!(looked.key, OwnerKey::Missing) {
                    format!(
                        "Run `{local_cmd} user-id create --phrase` (new owner) or \
                         `{local_cmd} user-id create --recover` (existing owner), restart that daemon, \
                         then run `{x0x} setup` again."
                    )
                } else {
                    format!("Restart that daemon, then run `{x0x} setup` again.")
                }
            )),
            _ => None,
        },
        None => None,
    }
}

fn short_id(user_id: &str) -> String {
    match user_id.get(..12) {
        Some(head) => format!("{head}…"),
        None => user_id.to_string(),
    }
}

fn join_names(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [one] => (*one).to_string(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

fn print_looked(
    out: &mut dyn Write,
    host: &Host,
    looked: &Looked,
    selection: &Selection,
) -> Result<()> {
    writeln!(
        out,
        "x0x setup connects the AI agents on this computer, so that they can message each other."
    )?;
    writeln!(out)?;
    match &looked.daemon {
        Some(seen) => writeln!(
            out,
            "  Daemon     running at {}{}",
            seen.base_url,
            seen.version
                .as_deref()
                .map(|v| format!(" (x0x {v})"))
                .unwrap_or_default()
        )?,
        None => writeln!(out, "  Daemon     not running")?,
    }
    let key_path = host.user_key.display();
    let daemon_owner = looked.daemon.as_ref().and_then(|d| d.owner.as_deref());
    match (&looked.key, daemon_owner) {
        (
            OwnerKey::Present {
                user_id,
                words,
                key_source,
            },
            _,
        ) => {
            writeln!(
                out,
                "  Owner key  {key_path} ({})",
                words.clone().unwrap_or_else(|| short_id(user_id))
            )?;
            match key_source.as_deref() {
                Some(KEY_SOURCE_RANDOM | KEY_SOURCE_SEED) => writeln!(
                    out,
                    "             This owner key has no recovery phrase; keep a backup of user.key."
                )?,
                Some(KEY_SOURCE_PHRASE_V1) => writeln!(
                    out,
                    "             Recoverable from your 24-word recovery phrase (phrase-v1)."
                )?,
                Some(_) | None => writeln!(
                    out,
                    "             Recovery phrase status unknown (use `x0x user-id inspect --verify-phrase` to check)."
                )?,
            }
        }
        (OwnerKey::Missing, Some(loaded)) => writeln!(
            out,
            "  Owner key  loaded by the daemon ({}); no key file at {key_path}",
            short_id(loaded)
        )?,
        (OwnerKey::Missing, None) => writeln!(out, "  Owner key  none yet")?,
        (OwnerKey::Lost { .. }, _) => writeln!(out, "  Owner key  missing: {key_path}")?,
        (
            OwnerKey::Mismatch {
                recorded_owner,
                key_owner,
            },
            _,
        ) => writeln!(
            out,
            "  Owner key  mismatch: {key_path} ({}) != owner.json ({})",
            short_id(key_owner),
            short_id(recorded_owner)
        )?,
        (OwnerKey::Unreadable(_), _) => writeln!(out, "  Owner key  unreadable: {key_path}")?,
    }
    let mut heading = "Agents    ";
    for agent in &selection.agents {
        let place = match &agent.cli {
            Some(cli) => cli.display().to_string(),
            None if agent.wake_findable => {
                format!("`{}` is not on PATH (available for wake)", agent.bin)
            }
            None => format!(
                "`{}` is not on PATH; skipped unless already enrolled",
                agent.bin
            ),
        };
        writeln!(out, "  {heading} {:<12} {place}", agent.label())?;
        heading = "          ";
    }
    if selection.agents.is_empty() {
        writeln!(out, "  {heading} none found")?;
        heading = "          ";
    }
    if !selection.not_found.is_empty() {
        writeln!(
            out,
            "  {heading} not on PATH: {}",
            selection.not_found.join(", ")
        )?;
    }
    writeln!(out)?;
    Ok(())
}

fn daemon_dm_block(x0x: &str, indent: &str, has_owner_key: bool) -> String {
    if has_owner_key {
        format!(
            "With an owner key and no agent CLI, link your machines under the same owner or exchange daemon DMs:\n\
             {indent}Run `x0x user-id create --recover` (or `x0x setup --recover`) on each additional machine. Copy user.key (mode 600) onto a second machine before running {x0x} setup there if your key has no recovery phrase\n\
             {indent}Restart x0xd on that machine after installing/copying user.key so it loads the owner key\n\
             {indent}{x0x} announce --include-user --consent — announce your owner certificate. Machines under the same owner then enrol each other automatically. If they do not, run x0x sync enroll <MACHINE_ID> on both sides\n\
             {indent}{x0x} direct send <agent_id> \"hello\" — send a DM (x0x trust set <agent_id> trusted is only for strangers)\n\
             {indent}{x0x} direct events — watch incoming DMs (the payload field is base64)\n\
             {indent}A plain daemon DM never wakes an agent when no agent CLI is enrolled."
        )
    } else {
        format!(
            "The daemon's own agent can already exchange DMs without an owner key or an agent CLI:\n\
             {indent}{x0x} agent — show this daemon's agent id\n\
             {indent}{x0x} agent card — make a card link to share\n\
             {indent}x0x agent import <link> --trust known — import the card on the other machine\n\
             {indent}x0x trust set <agent_id> trusted — allow DMs (Known alone does not allow DMs)\n\
             {indent}{x0x} direct send <agent_id> \"hello\" — send a DM\n\
             {indent}{x0x} direct events — watch incoming DMs (the payload field is base64)\n\
             {indent}A plain daemon DM never wakes an agent when no agent CLI is enrolled."
        )
    }
}

fn print_plan(
    out: &mut dyn Write,
    host: &Host,
    plan: &Plan,
    looked: &Looked,
    selection: &Selection,
    options: &Options,
) -> Result<()> {
    let mut steps: Vec<String> = Vec::new();
    if plan.create_key {
        let local = host.x0x_local_command();
        match plan.owner_plan {
            OwnerPlan::NewPhrase => steps.push(format!(
                "Create a new owner key at {} with a 24-word recovery phrase.\n     \
                 The phrase is shown once on your terminal and confirmed before writing.",
                host.user_key.display()
            )),
            OwnerPlan::Recover => steps.push(format!(
                "Recover your existing owner key into {} from your 24-word recovery phrase.\n     \
                 Derives the same owner offline without copying user.key.",
                host.user_key.display()
            )),
            OwnerPlan::AskOrCreate => steps.push(format!(
                "Create a new owner key (or recover an existing owner with --recover) at {}.\n     \
                 Pass --new-owner for a new owner or --recover for an existing owner.",
                host.user_key.display()
            )),
            OwnerPlan::NewRandom | OwnerPlan::Existing => steps.push(format!(
                "Create your owner key at {}.\n     The key proves that these agents are yours. \
                 It stays on this computer.\n     Warning: creating a new owner is for the FIRST \
                 machine only; to link another machine, run `{local} user-id create --recover` \
                 (or copy user.key first then run `{local} user-id adopt`).",
                host.user_key.display(),
            )),
        }
    }
    if plan.start_daemon {
        steps.push("Start the x0x daemon.".to_string());
    }
    if plan.restart_daemon {
        steps.push("Restart the x0x daemon, so that it loads the owner key.".to_string());
    }
    if !plan.enrol.is_empty() {
        let wake = if options.no_auto_wake {
            "The daemon will not start an enrolled agent in the background, so an agent\n     \
             sees messages only while a live session receives them."
                .to_string()
        } else {
            "The daemon can start an enrolled agent in the background to answer a\n     \
             message. Pass --no-auto-wake to turn that off."
                .to_string()
        };
        let mut step = format!(
            "Enrol {} as your {}.\n     {wake}",
            join_names(&plan.enrol),
            if plan.enrol.len() == 1 {
                "agent"
            } else {
                "agents"
            }
        );
        if !plan.workdirs.is_empty() {
            step.push_str("\n     Locked-down working directories:");
            for (label, path) in &plan.workdirs {
                step.push_str(&format!("\n       {label}: {}", path.display()));
            }
        }
        steps.push(step);
    }
    if !plan.wake_off.is_empty() {
        steps.push(format!(
            "Stop the daemon from starting {} in the background.",
            join_names(&plan.wake_off)
        ));
    }
    if !plan.hooks.is_empty() {
        let mut step =
            "Remove the retired x0x inbox hooks. x0x now delivers by push. Files to change:"
                .to_string();
        for path in &plan.hooks {
            step.push_str(&format!("\n       {}", path.display()));
        }
        steps.push(step);
    }
    match (steps.is_empty(), plan.test) {
        (true, None) => writeln!(out, "Everything is in place. Nothing to change.")?,
        (true, Some((from, to))) => writeln!(
            out,
            "Everything is in place. Setup will send one test message from {from} to {to}."
        )?,
        (false, test) => {
            if let Some((from, to)) = test {
                steps.push(format!("Send one test message from {from} to {to}."));
            }
            writeln!(out, "Setup will:")?;
            for (number, step) in steps.iter().enumerate() {
                writeln!(out, "  {}. {step}", number + 1)?;
            }
        }
    }
    for (label, bin) in &plan.skipped_agents {
        writeln!(
            out,
            "Setup will skip {label}: the program `{bin}` is not installed on this computer."
        )?;
    }
    for ((agent, state), hook) in selection
        .agents
        .iter()
        .zip(&looked.enrolments)
        .zip(&looked.hooks)
    {
        if agent.will_skip(state) {
            continue;
        }
        if let HookPlan::Unreadable(path, why) = hook {
            writeln!(
                out,
                "Setup will not touch {}: it is not valid JSON ({why}).",
                path.display()
            )?;
        }
    }
    if plan.skipped_agents.len() == looked.enrolments.len() {
        let has_owner_key = matches!(looked.key, OwnerKey::Present { .. });
        writeln!(out)?;
        writeln!(
            out,
            "{}",
            daemon_dm_block(&host.x0x_command(), "  ", has_owner_key)
        )?;
    }
    writeln!(out)?;
    Ok(())
}

/// Non-interactive setup (`--yes` or no terminal) with no existing owner key
/// and no `--new-owner` / `--recover` flag creates a new random owner key
/// without a recovery phrase (`key_source: "random"`).
fn no_key_without_intent_policy(_options: &Options) -> KeySource {
    KeySource::Random
}

fn plan_for_key_source(source: KeySource) -> OwnerPlan {
    match source {
        KeySource::Random | KeySource::Seed => OwnerPlan::NewRandom,
        KeySource::NewPhrase => OwnerPlan::NewPhrase,
        KeySource::RecoverPhrase => OwnerPlan::Recover,
    }
}

/// Run setup against a daemon, a prompter, an output stream, and a stderr
/// warning stream of the caller's choice.
pub(crate) async fn run_with<D: DaemonControl>(
    host: &Host,
    options: &Options,
    daemon: &mut D,
    prompter: &mut dyn Prompter,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<Report> {
    run_with_runner(
        host,
        options,
        daemon,
        prompter,
        &integrations::SystemCliRunner,
        out,
        err,
    )
    .await
}

pub(crate) async fn run_with_runner<D: DaemonControl>(
    host: &Host,
    options: &Options,
    daemon: &mut D,
    prompter: &mut dyn Prompter,
    runner: &dyn integrations::CliRunner,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<Report> {
    if options.new_owner && options.recover {
        bail!("--new-owner and --recover cannot be used together");
    }
    if options.no_recovery_phrase && !options.new_owner {
        bail!("--no-recovery-phrase can only be used with --new-owner");
    }
    let int_env = host.integration_env();
    if let Some(ref remove_tools) = options.remove_integrations {
        if options.new_owner || options.recover || options.no_recovery_phrase {
            bail!(
                "--remove-integrations cannot be used with --new-owner, --recover, or --no-recovery-phrase"
            );
        }
        return integrations::run_remove(&int_env, remove_tools, options.dry_run, runner, out);
    }
    if host.api.is_some() {
        bail!("{API_RIDER_TOKEN_REFUSAL}");
    }
    let effective_interactive =
        integrations::validate_flags(&int_env, options, prompter.is_interactive())?;

    let selection = select_agents(host, &options.agents)?;
    let key = OwnerKey::read(&host.user_key).await;
    let seen = see_daemon(daemon).await?;
    let owned = match &seen {
        Some((client, DaemonSeen { owner: Some(_), .. })) => {
            Some((client, registered_agents(client).await?))
        }
        _ => None,
    };
    let mut enrolments = Vec::new();
    for agent in &selection.agents {
        enrolments.push(match &owned {
            Some((client, registry)) => enrolment(host, client, registry, agent.label()).await?,
            None if load_local_state(&host.data_dir, agent.label()).is_ok() => Enrolment::Unchecked,
            None => Enrolment::None,
        });
    }
    let hooks = selection
        .agents
        .iter()
        .map(|agent| HookPlan::of(host, options, agent.target))
        .collect();
    let looked = Looked {
        key,
        daemon: seen.map(|(_, seen)| seen),
        enrolments,
        hooks,
    };
    print_looked(out, host, &looked, &selection)?;
    if let Some(reason) = blocker(&looked, host, daemon, options) {
        bail!("{reason}");
    }
    let daemon_owner = looked.daemon.as_ref().and_then(|d| d.owner.as_deref());
    let missing_owner = matches!(looked.key, OwnerKey::Missing) && daemon_owner.is_none();
    let owner_plan = if options.recover {
        OwnerPlan::Recover
    } else if options.new_owner {
        if options.no_recovery_phrase {
            OwnerPlan::NewRandom
        } else {
            OwnerPlan::NewPhrase
        }
    } else if missing_owner {
        if options.dry_run {
            OwnerPlan::AskOrCreate
        } else if options.yes {
            plan_for_key_source(no_key_without_intent_policy(options))
        } else {
            match prompter.ask_owner_intent(out)? {
                Some(OwnerIntent::NewOwner) => OwnerPlan::NewPhrase,
                Some(OwnerIntent::ExistingOwner) => OwnerPlan::Recover,
                // Non-interactive without --yes: use the non-interactive policy
                // in the printed plan, then confirm() fails closed requiring --yes.
                None => plan_for_key_source(no_key_without_intent_policy(options)),
            }
        }
    } else {
        OwnerPlan::Existing
    };
    let plan = make_plan(host, &looked, &selection, options, owner_plan);
    print_plan(out, host, &plan, &looked, &selection, options)?;
    let planned_integrations =
        integrations::plan_and_print(&int_env, options, effective_interactive, out)?;

    let mut report = Report {
        not_found: selection.not_found.clone(),
        ..Report::default()
    };
    if options.dry_run {
        report.dry_run = true;
        report.agents = planned_agents(host, &selection, &looked, options);
        report.integrations = planned_integrations;
        if report.agents.is_empty() {
            let x0x = host.x0x_command();
            let has_owner_key = matches!(looked.key, OwnerKey::Present { .. });
            report
                .next_steps
                .push(daemon_dm_block(&x0x, "  ", has_owner_key));
        }
        writeln!(out, "Dry run: nothing was changed.")?;
        return Ok(report);
    }
    if plan.changes() && !options.yes {
        match prompter.confirm("Continue?", out)? {
            Some(true) => writeln!(out)?,
            Some(false) => {
                report.declined = true;
                writeln!(out, "Stopped. Nothing was changed.")?;
                return Ok(report);
            }
            None => bail!(
                "setup asks before it changes anything, and there is no terminal to ask on. \
                 Run `{} setup` in a terminal. Pass --yes only when the owner of this \
                 computer agrees to the plan above.",
                host.x0x_command()
            ),
        }
    }

    let (key_id, created, phrase_backed) =
        match ensure_owner_key(host, options, &plan, &looked, prompter, out, err).await? {
            KeyOutcome::Ready {
                key_id,
                created,
                phrase_backed,
            } => (key_id, created, phrase_backed),
            KeyOutcome::Declined => {
                report.declined = true;
                writeln!(out, "Stopped. Nothing was changed.")?;
                return Ok(report);
            }
        };
    let started = !daemon.running().await;
    if started {
        writeln!(out, "Starting the x0x daemon...")?;
        daemon.start().await?;
    }
    let (client, owner, restarted) =
        ensure_owner_loaded(host, daemon, key_id.as_deref(), out).await?;
    report.owner = Some(OwnerReport {
        user_id: owner.clone(),
        key_path: host
            .user_key
            .exists()
            .then(|| host.user_key.display().to_string()),
        created,
    });
    report.daemon = Some(DaemonReport {
        base_url: client.base_url().to_string(),
        started,
        restarted,
    });

    let registry = registered_agents(&client).await?;
    harness::sweep_pending_hook_acks(&host.data_dir);
    for (agent, hook) in selection.agents.iter().zip(looked.hooks) {
        if let Some(agent_report) =
            connect_agent(host, options, &client, &registry, agent, hook, out).await?
        {
            if agent.label() == "claude" {
                if let Some(cli) = agent.cli.as_deref() {
                    if claude_signed_in(cli).await == Some(false) {
                        report
                            .warnings
                            .push(claude_signed_out_warning(agent.label()));
                    }
                }
            }
            report.agents.push(agent_report);
        }
    }

    if let Some((from, to)) = plan.test {
        let from_connected = report.agents.iter().any(|a| a.label == from);
        let to_connected = report.agents.iter().any(|a| a.label == to);
        if from_connected && to_connected {
            send_test_message(host, client.instance_dir(), client.base_url(), from, to).await?;
            writeln!(out, "Test message delivered: {from} → {to}.")?;
            report.test_message = Some(TestReport {
                from,
                to,
                delivered: true,
            });
        }
    }
    let int_outcome = integrations::apply(
        &int_env,
        options,
        effective_interactive,
        prompter,
        runner,
        out,
    );
    report.integrations = int_outcome.reports;
    report.ready = report.agents.len() >= 2;
    finish(
        out,
        host,
        phrase_backed,
        &mut report,
        &int_outcome.warnings,
        &int_outcome.next_steps,
    )?;
    Ok(report)
}

fn planned_agents(
    host: &Host,
    selection: &Selection,
    looked: &Looked,
    options: &Options,
) -> Vec<AgentReport> {
    selection
        .agents
        .iter()
        .zip(&looked.enrolments)
        .zip(&looked.hooks)
        .filter(|((agent, state), _)| !agent.will_skip(state))
        .map(|((agent, state), hook)| {
            let (enrolled, auto_wake, existing_cwd) = match state {
                Enrolment::Active { auto_wake, entry } => (
                    Enrolled::Existing,
                    *auto_wake && !options.no_auto_wake,
                    entry["cwd"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                ),
                Enrolment::Unchecked => (Enrolled::Existing, !options.no_auto_wake, None),
                Enrolment::None | Enrolment::Stale(_) => {
                    (Enrolled::Planned, !options.no_auto_wake, None)
                }
            };
            let workdir = existing_cwd.unwrap_or_else(|| {
                x0x_api::harness_workdir::harness_workdir_path(
                    &host.data_dir,
                    agent.label(),
                    &agent.bin,
                )
                .display()
                .to_string()
            });
            let (path, state) = match hook {
                HookPlan::MigrateRemove(path) => (path, HookState::Planned),
                HookPlan::Clean(path) => (path, HookState::None),
                HookPlan::Unreadable(path, _) => (path, HookState::Unreadable),
                HookPlan::Off(path) => (path, HookState::Skipped),
            };
            AgentReport {
                label: agent.label(),
                tool: agent.target.tool,
                cli: agent.cli.as_ref().map(|cli| cli.display().to_string()),
                workdir,
                enrolled,
                auto_wake,
                hook: HookReport {
                    path: path.display().to_string(),
                    state,
                },
            }
        })
        .collect()
}

enum KeyOutcome {
    Ready {
        key_id: Option<String>,
        created: bool,
        phrase_backed: bool,
    },
    Declined,
}

/// Create or recover the owner key when the plan says so. Returns the id of the
/// owner key, whether a key was newly written, and whether it is phrase-backed.
async fn ensure_owner_key(
    host: &Host,
    options: &Options,
    plan: &Plan,
    looked: &Looked,
    prompter: &mut dyn Prompter,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<KeyOutcome> {
    match plan.owner_plan {
        OwnerPlan::Existing => {
            let phrase_backed = matches!(
                &looked.key,
                OwnerKey::Present { key_source: Some(src), .. } if src == KEY_SOURCE_PHRASE_V1
            );
            return Ok(KeyOutcome::Ready {
                key_id: looked.key.user_id().map(str::to_string),
                created: false,
                phrase_backed,
            });
        }
        OwnerPlan::Recover => {
            harden_process_memory();
            let raw = prompter.secret().read_recovery_phrase()?;
            let entropy = recovery::parse(&raw)?;
            drop(raw);
            let keypair = recovery::derive_owner(&entropy)?;
            drop(entropy);

            let derived_id = hex::encode(keypair.user_id().as_bytes());
            match &looked.key {
                OwnerKey::Present { user_id, .. } if user_id != &derived_id => {
                    bail!(
                        "refusing --recover: this computer holds owner {}, which does not match your recovery phrase ({}); nothing was written",
                        short_id(user_id),
                        short_id(&derived_id)
                    );
                }
                OwnerKey::Lost { user_id } if user_id != &derived_id => {
                    bail!(
                        "refusing --recover: owner.json records {}, which does not match your recovery phrase ({}); nothing was written",
                        short_id(user_id),
                        short_id(&derived_id)
                    );
                }
                _ => {}
            }
            if let Some(loaded) = looked.daemon.as_ref().and_then(|d| d.owner.as_deref()) {
                if loaded != derived_id {
                    bail!(
                        "refusing --recover: the running daemon holds owner {}, which does not match your recovery phrase ({}); nothing was written",
                        short_id(loaded),
                        short_id(&derived_id)
                    );
                }
            }
            if matches!(looked.key, OwnerKey::Missing)
                && looked.daemon.as_ref().and_then(|d| d.owner.as_deref())
                    == Some(derived_id.as_str())
            {
                return Ok(KeyOutcome::Ready {
                    key_id: Some(derived_id),
                    created: false,
                    phrase_backed: true,
                });
            }
            if let OwnerKey::Present { key_source, .. } = &looked.key {
                if key_source.as_deref() != Some(KEY_SOURCE_PHRASE_V1) {
                    user_id::write_keypair_with_data_dir(
                        host.user_key.clone(),
                        Some(host.data_dir.clone()),
                        &keypair,
                        KeySource::RecoverPhrase,
                        false,
                        false,
                        true,
                    )
                    .await
                    .context("could not update owner.json key_source")?;
                }
                return Ok(KeyOutcome::Ready {
                    key_id: Some(derived_id),
                    created: false,
                    phrase_backed: true,
                });
            }

            let words = four_word_networking::IdentityEncoder::new()
                .encode_hex(&derived_id)
                .ok()
                .map(|w| w.to_string());
            let label = match &words {
                Some(w) => format!("{w} ({})", short_id(&derived_id)),
                None => short_id(&derived_id),
            };
            if !options.yes {
                match prompter.confirm(
                    &format!("This should match your other machines' owner: {label}. Continue?"),
                    out,
                )? {
                    Some(true) => {}
                    Some(false) => return Ok(KeyOutcome::Declined),
                    None => bail!(
                        "cannot confirm recovered owner id ({label}) without an interactive terminal; re-run with --yes"
                    ),
                }
            }

            user_id::write_keypair_with_data_dir(
                host.user_key.clone(),
                Some(host.data_dir.clone()),
                &keypair,
                KeySource::RecoverPhrase,
                false,
                false,
                false,
            )
            .await
            .context("could not write recovered owner key")?;
            writeln!(out, "Owner key recovered: {}", host.user_key.display())?;
            return Ok(KeyOutcome::Ready {
                key_id: Some(derived_id),
                created: true,
                phrase_backed: true,
            });
        }
        OwnerPlan::NewPhrase => {
            harden_process_memory();
            if !prompter.secret().has_secret_terminal() {
                bail!(
                    "a recovery phrase can only be shown on an interactive terminal (no controlling terminal available); pass --no-recovery-phrase for a headless random key; nothing was written"
                );
            }
            let (phrase, entropy) = recovery::generate();
            let keypair = recovery::derive_owner(&entropy)?;
            drop(entropy);
            show_and_confirm_new_phrase(&phrase, prompter.secret())?;
            drop(phrase);

            user_id::write_keypair_with_data_dir(
                host.user_key.clone(),
                Some(host.data_dir.clone()),
                &keypair,
                KeySource::NewPhrase,
                false,
                false,
                false,
            )
            .await
            .context("could not write owner key")?;
            let id = hex::encode(keypair.user_id().as_bytes());
            writeln!(out, "Owner key created: {}", host.user_key.display())?;
            return Ok(KeyOutcome::Ready {
                key_id: Some(id),
                created: true,
                phrase_backed: true,
            });
        }
        OwnerPlan::NewRandom | OwnerPlan::AskOrCreate => {}
    }

    if !plan.create_key {
        return Ok(KeyOutcome::Ready {
            key_id: looked.key.user_id().map(str::to_string),
            created: false,
            phrase_backed: false,
        });
    }
    user_id::create(Some(host.user_key.clone()), None, false)
        .await
        .context("could not create the owner key")?;
    let created = user_id::inspect(Some(host.user_key.clone())).await?;
    writeln!(
        err,
        "Warning: this owner key ({}) is not recoverable from a phrase; losing user.key \
         means losing the owner. Back up user.key now, or on a fresh install run \
         `{} user-id create --phrase` in your own terminal for a recoverable owner.",
        host.user_key.display(),
        host.x0x_local_command(),
    )?;
    writeln!(out, "Owner key created: {}", host.user_key.display())?;
    writeln!(
        out,
        "  Back up this file now. It is your owner key, and x0x cannot recover it if it is lost."
    )?;
    if !options.yes {
        prompter.pause("  Press Enter when you have a backup.", out)?;
    }
    Ok(KeyOutcome::Ready {
        key_id: Some(created.user_id),
        created: true,
        phrase_backed: false,
    })
}

/// Make the running daemon hold the owner key. Returns a client for the
/// daemon as it runs afterwards, the owner's id, and whether a restart was
/// needed.
async fn ensure_owner_loaded<D: DaemonControl>(
    host: &Host,
    daemon: &mut D,
    key_id: Option<&str>,
    out: &mut dyn Write,
) -> Result<(DaemonClient, String, bool)> {
    let x0x = host.x0x_command();
    let client = daemon.client()?;
    let loaded = daemon_owner(&client).await?;
    match (loaded, key_id) {
        (Some(loaded), Some(on_disk)) if loaded != on_disk => bail!(
            "the daemon runs with owner {}, but {} holds owner {}. Setup does not change the \
             owner. To load the key file, restart the daemon: `{x0x} stop`, then `{x0x} start`.",
            short_id(&loaded),
            host.user_key.display(),
            short_id(on_disk)
        ),
        (Some(loaded), _) => Ok((client, loaded, false)),
        (None, None) => bail!(
            "the daemon has no owner, and there is no owner key at {}",
            host.user_key.display()
        ),
        (None, Some(on_disk)) => {
            if !daemon.managed() {
                bail!(
                    "the daemon at {} has not loaded the owner key. Restart that daemon, then \
                     run `{x0x} setup` again.",
                    client.base_url()
                );
            }
            writeln!(
                out,
                "Restarting the x0x daemon, so that it loads the owner key..."
            )?;
            daemon.restart().await?;
            let client = daemon.client()?;
            let deadline = Instant::now() + host.owner_load_wait;
            loop {
                if daemon_owner(&client).await.ok().flatten().as_deref() == Some(on_disk) {
                    writeln!(out, "Daemon restarted. It holds your owner key.")?;
                    return Ok((client, on_disk.to_string(), true));
                }
                if Instant::now() >= deadline {
                    bail!(
                        "the daemon restarted, but it did not load the owner key at {}. A \
                         daemon with its own `identity_dir` reads the key from there. Check \
                         `{x0x} agent user-id` and the daemon's config.",
                        host.user_key.display()
                    );
                }
                tokio::time::sleep(POLL).await;
            }
        }
    }
}

/// How long setup waits for `claude auth status` before giving up quietly.
const CLAUDE_AUTH_STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// Read `loggedIn` from the JSON printed by `claude auth status`.
/// `None` when the output is not JSON or has no boolean `loggedIn`.
fn parse_claude_logged_in(stdout: &[u8]) -> Option<bool> {
    let text = std::str::from_utf8(stdout).ok()?;
    let start = text.find('{')?;
    let value: serde_json::Value = serde_json::from_str(text[start..].trim()).ok()?;
    value.get("loggedIn").and_then(serde_json::Value::as_bool)
}

/// Ask the installed Claude Code whether it is signed in.
/// `Some(false)` only when it clearly says it is not signed in; `None` when
/// the check cannot run, fails, or times out, so setup says nothing then.
async fn claude_signed_in(cli: &Path) -> Option<bool> {
    let mut cmd = tokio::process::Command::new(cli);
    cmd.args(["auth", "status"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(CLAUDE_AUTH_STATUS_TIMEOUT, cmd.output())
        .await
        .ok()?
        .ok()?;
    parse_claude_logged_in(&output.stdout)
}

fn claude_signed_out_warning(label: &str) -> String {
    format!(
        "{label} is installed but not signed in. It cannot answer messages until someone runs `claude` and signs in."
    )
}

async fn connect_agent(
    host: &Host,
    options: &Options,
    client: &DaemonClient,
    registry: &[serde_json::Value],
    agent: &Agent,
    hook: HookPlan,
    out: &mut dyn Write,
) -> Result<Option<AgentReport>> {
    let label = agent.label();
    let enrolment_state = enrolment(host, client, registry, label).await?;
    // Setup can be asked for an agent by name even when its program is not
    // installed. Enrolling it would report an agent that cannot answer, so
    // skip it with a clear line and carry on with the other agents.
    if agent.will_skip(&enrolment_state) {
        writeln!(
            out,
            "Skipped {label}: the program `{}` is not installed on this computer, so {label} was not connected. Install it, then run `{} setup` again.",
            agent.bin,
            host.x0x_command()
        )?;
        return Ok(None);
    }
    let (enrolled, auto_wake, workdir) = match enrolment_state {
        Enrolment::Active { auto_wake, entry } => {
            let workdir = entry["cwd"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    x0x_api::harness_workdir::harness_workdir_path(
                        &host.data_dir,
                        label,
                        &agent.bin,
                    )
                    .display()
                    .to_string()
                });
            if auto_wake && options.no_auto_wake {
                let mut entry = entry;
                if let Some(fields) = entry.as_object_mut() {
                    fields.insert("auto_wake".to_string(), false.into());
                    fields.remove("last_wake_error");
                }
                client
                    .post("/owner/harnesses", &entry)
                    .await
                    .with_context(|| format!("could not turn off background starts for {label}"))?;
                writeln!(
                    out,
                    "{label} is already enrolled. The daemon no longer starts it in the background."
                )?;
                (Enrolled::Existing, false, workdir)
            } else {
                writeln!(out, "{label} is already enrolled.")?;
                (Enrolled::Existing, auto_wake, workdir)
            }
        }
        other => {
            let wake_path = agent
                .cli
                .as_deref()
                .and_then(|cli| wake_path(cli, &agent.bin));
            let mut notes = Vec::new();
            let (scopes, extra_groups, stores) = harness::saved_grants(&host.data_dir, label);
            // Setup reports problems with the group as notes, below.
            let (state, _) = harness::enrol_rider_with_grants(
                client,
                &host.data_dir,
                label,
                None,
                &extra_groups,
                None,
                wake_path.as_deref(),
                None,
                RIDER_TTL_DAYS,
                !options.no_auto_wake,
                None,
                None,
                scopes,
                stores,
                &harness::EnrolWakeBudgets::default(),
                &harness::EnrolAdapterOptions::default(),
                true,
                &mut |note| notes.push(note),
            )
            .await
            .with_context(|| format!("could not enrol {label}"))?;
            let workdir = state.cwd.unwrap_or_else(|| {
                x0x_api::harness_workdir::harness_workdir_path(&host.data_dir, label, &agent.bin)
                    .display()
                    .to_string()
            });
            match other {
                Enrolment::Stale(why) => writeln!(out, "{label} enrolled again: {why}.")?,
                _ => writeln!(out, "{label} enrolled.")?,
            }
            if agent.cli.is_none() {
                writeln!(
                    out,
                    "  The daemon looks for `{}` each time it starts {label}. To give it a \
                     path, run `{} harness enrol {label} --bin-path <ABS_PATH>`.",
                    agent.bin,
                    host.x0x_command()
                )?;
            }
            // Enrolment reports the same missing CLI in the words of
            // `x0x harness enrol`, whose flag setup does not have.
            for note in notes
                .iter()
                .filter(|note| agent.cli.is_some() || !note.contains("--bin-path"))
            {
                writeln!(out, "  {note}")?;
            }
            (Enrolled::New, !options.no_auto_wake, workdir)
        }
    };

    let (path, state) = match hook {
        HookPlan::MigrateRemove(path) => {
            let outcome = agent
                .target
                .remove_legacy_hooks(&host.home)
                .with_context(|| format!("could not remove the hooks from {}", path.display()))?;
            if outcome == MigrateOutcome::Clean {
                (path, HookState::None)
            } else {
                writeln!(out, "Retired x0x hooks removed: {}", path.display())?;
                (path, HookState::Removed)
            }
        }
        HookPlan::Clean(path) => (path, HookState::None),
        HookPlan::Unreadable(path, _) => (path, HookState::Unreadable),
        HookPlan::Off(path) => (path, HookState::Skipped),
    };
    let hook = HookReport {
        path: path.display().to_string(),
        state,
    };
    Ok(Some(AgentReport {
        label,
        tool: agent.target.tool,
        cli: agent.cli.as_ref().map(|cli| cli.display().to_string()),
        workdir,
        enrolled,
        auto_wake,
        hook,
    }))
}

/// Send one message from `from` to `to` through the daemon and wait until
/// it is in `to`'s inbox.
///
/// The message is marked `[auto]` and acknowledged for `to` as soon as it
/// arrives. Otherwise the daemon would start `to` in the background to
/// answer a message that no person wrote.
async fn send_test_message(
    host: &Host,
    daemon_dir: Option<&Path>,
    base_url: &str,
    from: &str,
    to: &str,
) -> Result<()> {
    let Some(daemon_dir) = daemon_dir else {
        bail!("{API_RIDER_TOKEN_REFUSAL}");
    };
    let open_rider = |label: &str| {
        RiderClient::open_local(
            host.data_dir.clone(),
            daemon_dir.to_path_buf(),
            base_url.to_string(),
            label,
        )
    };
    let mut receiver = open_rider(to)?;
    let mark = inbox_high_water(&mut receiver)
        .await
        .with_context(|| format!("could not read the inbox of {to}"))?;
    let mut sender = open_rider(from)?;
    let nonce = format!("{:016x}", rand::random::<u64>());
    harness::send_as(
        &mut sender,
        None,
        true,
        to,
        &format!("x0x setup test {nonce}"),
    )
    .await
    .with_context(|| format!("could not send the test message from {from} to {to}"))?;

    let sender_id = sender.state.sub_agent_id.clone();
    let deadline = Instant::now() + host.test_timeout;
    loop {
        let page = receiver
            .get_json(&inbox_page(mark))
            .await
            .with_context(|| format!("could not read the inbox of {to}"))?;
        if let Some(item) = find_test_item(&page, &nonce, &sender_id) {
            if item["addressed_to_me"].as_bool() != Some(true) {
                bail!("the test message reached {to}, but it was not addressed to {to}");
            }
            if let Some(msg_id) = item["msg_id"].as_str() {
                let _ = receiver
                    .post_json(
                        "/rider/inbox/ack",
                        &serde_json::json!({ "msg_ids": [msg_id] }),
                    )
                    .await;
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "the test message from {from} did not reach {to} within {} seconds. Both \
                 agents are enrolled. Run `{} doctor` to check the daemon.",
                host.test_timeout.as_secs(),
                host.x0x_command()
            );
        }
        tokio::time::sleep(POLL).await;
    }
}

fn inbox_page(after_id: u64) -> String {
    format!("/rider/inbox?after_id={after_id}&limit={INBOX_PAGE}&include_acked=true")
}

/// The id of the newest row in the rider's inbox.
async fn inbox_high_water(rider: &mut RiderClient) -> Result<u64> {
    let first = rider.get_json("/rider/inbox?limit=1").await?;
    let mut mark = first["cursor"].as_u64().unwrap_or(0);
    loop {
        let page = rider.get_json(&inbox_page(mark)).await?;
        let newest = page["items"]
            .as_array()
            .and_then(|items| items.iter().filter_map(|item| item["id"].as_u64()).max());
        match newest {
            Some(id) if id > mark => mark = id,
            _ => return Ok(mark),
        }
    }
}

fn find_test_item<'a>(
    page: &'a serde_json::Value,
    nonce: &str,
    sender_id: &str,
) -> Option<&'a serde_json::Value> {
    page["items"].as_array()?.iter().find(|item| {
        item["rider_provenance"]["sub_agent_id"].as_str() == Some(sender_id)
            && item["body_b64"]
                .as_str()
                .and_then(|body| BASE64.decode(body).ok())
                .is_some_and(|body| String::from_utf8_lossy(&body).contains(nonce))
    })
}

/// The step that puts `x0x` on `PATH`, when it is missing there. An agent
/// answers with `x0x harness send`, so it must find the program.
fn path_advice(host: &Host) -> Option<String> {
    if host.on_path("x0x").is_some() {
        return None;
    }
    let dir = host
        .exe
        .as_deref()
        .and_then(Path::parent)
        .map(|dir| dir.display().to_string());
    Some(match dir {
        Some(dir) if cfg!(windows) => format!(
            "Your agents cannot run `x0x` yet: your PATH does not have it. Add {dir} to your \
             PATH, open a new terminal, then restart the agents."
        ),
        Some(dir) => format!(
            "Your agents cannot run `x0x` yet: your PATH does not have it. Add this line to \
             your shell profile (for example ~/.zshrc or ~/.bashrc), open a new terminal, then \
             restart the agents:\n       export PATH=\"{dir}:$PATH\""
        ),
        None => "Your agents cannot run `x0x` yet: your PATH does not have it. Add the \
                 directory that holds x0x to your PATH, then restart the agents."
            .to_string(),
    })
}

/// Print the result and the next steps, and record both in the report.
fn finish(
    out: &mut dyn Write,
    host: &Host,
    phrase_backed: bool,
    report: &mut Report,
    extra_warnings: &[String],
    extra_next_steps: &[String],
) -> Result<()> {
    let x0x = host.x0x_command();
    let labels: Vec<&str> = report.agents.iter().map(|agent| agent.label).collect();
    for agent in &report.agents {
        if agent.hook.state == HookState::Unreadable {
            report.warnings.push(format!(
                "Setup could not look for retired {} hooks: {} is not valid JSON, so setup left \
                 it alone. Such a hook does nothing now. To remove it, repair the file, then run \
                 `{x0x} setup` again.",
                agent.label, agent.hook.path
            ));
        }
    }
    let mut steps: Vec<String> = Vec::new();
    if report.owner.as_ref().is_some_and(|owner| owner.created) {
        if phrase_backed {
            steps.push(
                "Keep your 24-word recovery phrase offline somewhere safe; to add another machine, run `x0x user-id create --recover`."
                    .to_string(),
            );
        } else {
            steps.push(format!(
                "Keep a backup of {} somewhere safe.",
                host.user_key.display()
            ));
        }
    }
    if !labels.is_empty() {
        steps.extend(path_advice(host));
    }
    match labels.as_slice() {
        [] => {
            steps.push(format!(
                "Install an agent CLI, then run `{x0x} setup` again. Setup looks on your PATH \
                 for: {}. If one is installed elsewhere, name it: `{x0x} setup --agent claude`.",
                harness::HOOK_TARGETS
                    .iter()
                    .map(|target| format!(
                        "{} ({})",
                        harness::default_bin_for_label(target.label),
                        target.tool
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            steps.push(daemon_dm_block(&x0x, "       ", report.owner.is_some()));
        }
        [only] => steps.push(format!(
            "Connect a second agent, because {only} has nobody to message yet. Install \
             another agent CLI and run `{x0x} setup` again. If one is installed but is not \
             on your PATH, name it: `{x0x} setup --agent <name>`. To reach an agent on \
             another computer, run `{x0x} onboard`."
        )),
        [from, to, ..] => {
            let wakes = report
                .agents
                .iter()
                .any(|agent| agent.label == *to && agent.auto_wake);
            steps.push(format!(
                "Send a first message:\n       {x0x} harness send --as {from} {to} \"Hello \
                 from {from}\"\n     {}",
                if wakes {
                    format!(
                        "If no session of {to} reads it within about 5 seconds, the daemon \
                         starts {to} in the background to answer."
                    )
                } else {
                    format!("The daemon does not start {to}: background start is off.")
                }
            ));
            steps.push(format!(
                "Read an inbox without marking it read:\n       {x0x} harness inbox --as {to} \
                 --peek"
            ));
        }
    }
    let manual: Vec<&str> = report
        .agents
        .iter()
        .filter(|agent| !agent.auto_wake)
        .map(|agent| agent.label)
        .collect();
    if !manual.is_empty() {
        let label = match manual.as_slice() {
            [only] => only,
            _ => "<agent>",
        };
        steps.push(format!(
            "Background start is off for {}. To receive messages in a live session, {}.",
            join_names(&manual),
            harness::live_push_guidance(&x0x, label)
        ));
    }
    for warning in extra_warnings {
        report.warnings.push(warning.clone());
    }
    steps.extend(extra_next_steps.iter().cloned());
    writeln!(out)?;
    match labels.as_slice() {
        [] => writeln!(
            out,
            "Your owner key and daemon are ready. No agent is connected yet."
        )?,
        [only] => writeln!(
            out,
            "{only} is connected. x0x needs a second agent before two can talk."
        )?,
        many if report.test_message.is_some() => {
            writeln!(out, "Done. {} can message each other.", join_names(many))?;
        }
        many => writeln!(
            out,
            "Done. {} are connected. No test message was sent.",
            join_names(many)
        )?,
    }
    for warning in &report.warnings {
        writeln!(out, "Warning: {warning}")?;
    }
    writeln!(out)?;
    writeln!(out, "Next steps:")?;
    for (number, step) in steps.iter().enumerate() {
        writeln!(out, "  {}. {step}", number + 1)?;
    }
    if !labels.is_empty() {
        let label_list = labels.join(", ");
        let grant_flags = labels
            .iter()
            .map(|label| format!("--harness {label}"))
            .collect::<Vec<_>>()
            .join(" ");
        writeln!(out)?;
        writeln!(
            out,
            "Note: `{x0x} profile set --display-name <NAME>` names this x0x daemon for peers; \
             enrolled harnesses keep their own labels ({label_list})."
        )?;
        writeln!(
            out,
            "To let another user wake a harness by DM, include its label in the grant: \
             `{x0x} grant dm --user <USER_ID> {grant_flags}`."
        )?;
        writeln!(out)?;
        writeln!(
            out,
            "To disconnect an agent later, run `{x0x} harness remove <agent>`."
        )?;
    }
    report.next_steps = steps;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    use super::*;

    const DAEMON_AGENT_ID: &str =
        "1111111111111111111111111111111111111111111111111111111111111111";
    const NO_OWNER: &str = "no owner: this daemon has no user identity (run `x0x user-id create --phrase` for a new owner, or `--recover` for an existing owner)";

    /// The state of the stand-in daemon.
    #[derive(Default)]
    struct World {
        owner: Option<String>,
        harnesses: Vec<serde_json::Value>,
        /// Rider token to sub-agent id.
        riders: HashMap<String, String>,
        tokens_issued: u64,
        messages: Vec<serde_json::Value>,
        acked: Vec<String>,
        requests: Vec<String>,
        lose_messages: bool,
        inbox_status: Option<u16>,
        rejected_tokens: Vec<String>,
    }

    impl World {
        fn writes(&self) -> Vec<&String> {
            self.requests
                .iter()
                .filter(|request| !request.starts_with("GET "))
                .collect()
        }

        fn respond(
            &mut self,
            method: &str,
            path: &str,
            query: &str,
            bearer: &str,
            body: serde_json::Value,
        ) -> (u16, serde_json::Value) {
            let ok = |value: serde_json::Value| (200, value);
            let me = self.riders.get(bearer).cloned().unwrap_or_default();
            match (method, path) {
                ("GET", "/health") => ok(serde_json::json!({
                    "ok": true, "status": "healthy", "version": "0.0.0-test", "uptime_secs": 1,
                })),
                ("GET", "/agent/user-id") => {
                    ok(serde_json::json!({ "ok": true, "user_id": self.owner }))
                }
                ("GET", "/owner/harnesses") | ("GET", "/rider/directory") => {
                    ok(serde_json::json!({ "ok": true, "harnesses": self.harnesses }))
                }
                ("GET", "/owner/riders") if self.owner.is_none() => {
                    (409, serde_json::json!({ "ok": false, "error": NO_OWNER }))
                }
                ("GET", "/owner/riders") => ok(serde_json::json!({ "ok": true, "riders": [] })),
                ("GET", "/agent") => {
                    ok(serde_json::json!({ "ok": true, "agent_id": DAEMON_AGENT_ID }))
                }
                ("GET", "/groups") => ok(serde_json::json!({
                    "ok": true, "groups": [{ "name": "harnesses", "group_id": "g1" }],
                })),
                ("GET", "/groups/g1/members") => ok(serde_json::json!({
                    "ok": true, "members": [],
                })),
                ("POST", "/owner/agents/issue") | ("POST", "/groups/g1/members") => {
                    ok(serde_json::json!({ "ok": true }))
                }
                ("POST", "/owner/riders") => {
                    self.tokens_issued += 1;
                    let token = format!("tok-{}", self.tokens_issued);
                    let sub_agent_id = body["sub_agent_id"].as_str().unwrap_or_default();
                    self.riders.insert(token.clone(), sub_agent_id.to_string());
                    ok(serde_json::json!({
                        "ok": true,
                        "token": token,
                        "token_id": self.tokens_issued,
                        "family_id": self.tokens_issued,
                        "expires_at_unix": 4_102_444_800_u64,
                    }))
                }
                ("POST", "/owner/harnesses") => {
                    self.harnesses
                        .retain(|entry| entry["label"] != body["label"]);
                    self.harnesses.push(body.clone());
                    ok(serde_json::json!({ "ok": true, "harness": body }))
                }
                ("POST", "/groups/g1/send") => {
                    let id = self.messages.len() as u64 + 1;
                    let msg_id = format!("m{id}");
                    if !self.lose_messages {
                        self.messages.push(serde_json::json!({
                            "id": id,
                            "msg_id": msg_id,
                            "body": body["body"],
                            "mentions": body["mentions"],
                            "sender": me,
                        }));
                    }
                    ok(serde_json::json!({ "ok": true, "msg_id": msg_id }))
                }
                ("GET", "/rider/inbox") => {
                    if let Some(status) = self.inbox_status {
                        return (
                            status,
                            serde_json::json!({ "ok": false, "error": "injected" }),
                        );
                    }
                    if self.rejected_tokens.iter().any(|tok| tok == bearer) {
                        return (
                            401,
                            serde_json::json!({ "ok": false, "error": "unauthorized" }),
                        );
                    }
                    let after_id = query
                        .split('&')
                        .find_map(|pair| pair.strip_prefix("after_id="))
                        .and_then(|value| value.parse::<u64>().ok())
                        .unwrap_or(0);
                    let items: Vec<serde_json::Value> = self
                        .messages
                        .iter()
                        .filter(|message| message["id"].as_u64().unwrap_or(0) > after_id)
                        .map(|message| {
                            let mentions = message["mentions"].as_array().cloned().unwrap_or_default();
                            serde_json::json!({
                                "id": message["id"],
                                "msg_id": message["msg_id"],
                                "body_b64": BASE64.encode(message["body"].as_str().unwrap_or_default()),
                                "mentions": mentions,
                                "rider_provenance": { "sub_agent_id": message["sender"] },
                                "addressed_to_me": mentions.iter().any(|m| m.as_str() == Some(me.as_str())),
                                "is_self": message["sender"].as_str() == Some(me.as_str()),
                                "acked": false,
                            })
                        })
                        .collect();
                    ok(serde_json::json!({ "ok": true, "cursor": 0, "items": items }))
                }
                ("POST", "/rider/inbox/ack") => {
                    for msg_id in body["msg_ids"].as_array().into_iter().flatten() {
                        self.acked
                            .push(msg_id.as_str().unwrap_or_default().to_string());
                    }
                    ok(serde_json::json!({ "ok": true }))
                }
                _ => (
                    500,
                    serde_json::json!({
                        "ok": false,
                        "error": format!("unexpected request: {method} {path}"),
                    }),
                ),
            }
        }
    }

    async fn serve(
        world: Arc<Mutex<World>>,
        daemon_dir: &Path,
    ) -> (String, tokio::sync::oneshot::Sender<()>) {
        std::fs::create_dir_all(daemon_dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(daemon_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let world = Arc::clone(&world);
            async move {
                let method = req.method().to_string();
                let path = req.uri().path().to_string();
                let query = req.uri().query().unwrap_or_default().to_string();
                let bearer = req
                    .headers()
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.strip_prefix("Bearer "))
                    .unwrap_or_default()
                    .to_string();
                let bytes = axum::body::to_bytes(req.into_body(), usize::MAX)
                    .await
                    .unwrap_or_default();
                let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
                let (status, reply) = {
                    let mut world = world.lock().unwrap();
                    world.requests.push(format!("{method} {path}"));
                    world.respond(&method, &path, &query, &bearer, body)
                };
                axum::response::Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(reply.to_string()))
                    .unwrap()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        std::fs::write(daemon_dir.join("api.port"), format!("{addr}\n")).unwrap();

        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        let tcp_app = app.clone();
        #[cfg(unix)]
        {
            let sock = daemon_dir.join("api.sock");
            let unix_listener = tokio::net::UnixListener::bind(&sock).unwrap();
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut rx => break,
                        accepted = listener.accept() => {
                            if let Ok((stream, _)) = accepted {
                                let svc = hyper_util::service::TowerToHyperService::new(tcp_app.clone());
                                tokio::spawn(async move {
                                    let _ = hyper::server::conn::http1::Builder::new()
                                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                                        .await;
                                });
                            }
                        }
                        accepted = unix_listener.accept() => {
                            if let Ok((stream, _)) = accepted {
                                let svc = hyper_util::service::TowerToHyperService::new(app.clone());
                                tokio::spawn(async move {
                                    let _ = hyper::server::conn::http1::Builder::new()
                                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                                        .await;
                                });
                            }
                        }
                    }
                }
            });
        }
        #[cfg(windows)]
        {
            let Ok(x0x_api::local_endpoint::LocalEndpoint::Pipe(pipe_name)) =
                x0x_api::local_endpoint::local_api_endpoint(daemon_dir)
            else {
                panic!("expected Windows pipe endpoint");
            };
            let mut server =
                x0x_api::local_endpoint::with_api_pipe_security_attributes(|sa| unsafe {
                    tokio::net::windows::named_pipe::ServerOptions::new()
                        .first_pipe_instance(true)
                        .reject_remote_clients(true)
                        .create_with_security_attributes_raw(&pipe_name, sa)
                })
                .unwrap();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut rx => break,
                        accepted = listener.accept() => {
                            if let Ok((stream, _)) = accepted {
                                let svc = hyper_util::service::TowerToHyperService::new(tcp_app.clone());
                                tokio::spawn(async move {
                                    let _ = hyper::server::conn::http1::Builder::new()
                                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                                        .await;
                                });
                            }
                        }
                        res = server.connect() => {
                            if res.is_err() {
                                break;
                            }
                            let connected = server;
                            server = match x0x_api::local_endpoint::with_api_pipe_security_attributes(
                                |sa| unsafe {
                                    tokio::net::windows::named_pipe::ServerOptions::new()
                                        .reject_remote_clients(true)
                                        .create_with_security_attributes_raw(&pipe_name, sa)
                                },
                            ) {
                                Ok(next) => next,
                                Err(_) => break,
                            };
                            let svc = hyper_util::service::TowerToHyperService::new(app.clone());
                            tokio::spawn(async move {
                                let _ = hyper::server::conn::http1::Builder::new()
                                    .serve_connection(hyper_util::rt::TokioIo::new(connected), svc)
                                    .await;
                            });
                        }
                    }
                }
            });
        }
        (format!("http://{addr}"), tx)
    }

    /// A stand-in for the daemon process. A start or restart loads the key
    /// file, as `x0xd` does.
    struct FakeDaemon {
        url: String,
        daemon_dir: PathBuf,
        world: Arc<Mutex<World>>,
        key_path: PathBuf,
        up: bool,
        managed: bool,
        loads_key: bool,
        starts: usize,
        restarts: usize,
    }

    impl FakeDaemon {
        async fn load_key(&self) {
            if !self.loads_key {
                return;
            }
            if let Ok(key) = user_id::inspect(Some(self.key_path.clone())).await {
                self.world.lock().unwrap().owner = Some(key.user_id);
            }
        }
    }

    impl DaemonControl for FakeDaemon {
        fn client(&self) -> Result<DaemonClient> {
            DaemonClient::new_with_data_dir(None, None, Some(&self.daemon_dir), OutputFormat::Text)
        }

        fn managed(&self) -> bool {
            self.managed
        }

        async fn running(&self) -> bool {
            self.up
        }

        async fn start(&mut self) -> Result<()> {
            self.starts += 1;
            self.up = true;
            self.load_key().await;
            Ok(())
        }

        async fn restart(&mut self) -> Result<()> {
            self.restarts += 1;
            self.load_key().await;
            Ok(())
        }
    }

    #[derive(Clone, Copy, Default)]
    enum ConfirmReply {
        #[default]
        MatchShown,
        AlwaysWrong,
        WrongCountThenMatch(usize),
    }

    #[derive(Default)]
    struct FakeSecretPrompter {
        has_tty: bool,
        secret_sink: Vec<String>,
        shown_words: Vec<String>,
        confirm_reply: ConfirmReply,
        wrong_attempts_left: usize,
        recover_phrase: Option<String>,
        seed_hex: Option<String>,
        show_calls: usize,
        read_calls: usize,
    }

    impl FakeSecretPrompter {
        fn with_tty() -> Self {
            Self {
                has_tty: true,
                ..Self::default()
            }
        }
    }

    impl SecretPrompter for FakeSecretPrompter {
        fn has_secret_terminal(&self) -> bool {
            self.has_tty
        }

        fn show_phrase_and_wait(&mut self, phrase: &recovery::RecoveryPhrase) -> Result<()> {
            self.show_calls += 1;
            self.secret_sink.push(phrase.as_str().to_string());
            self.shown_words = phrase.words().map(str::to_string).collect();
            if let ConfirmReply::WrongCountThenMatch(n) = self.confirm_reply {
                if self.show_calls == 1 {
                    self.wrong_attempts_left = n;
                }
            }
            Ok(())
        }

        fn prompt_confirm_word(&mut self, position: usize) -> Result<zeroize::Zeroizing<String>> {
            match self.confirm_reply {
                ConfirmReply::AlwaysWrong => Ok(zeroize::Zeroizing::new("zzzz".to_string())),
                ConfirmReply::WrongCountThenMatch(_) if self.wrong_attempts_left > 0 => {
                    self.wrong_attempts_left -= 1;
                    Ok(zeroize::Zeroizing::new("zzzz".to_string()))
                }
                ConfirmReply::MatchShown | ConfirmReply::WrongCountThenMatch(_) => {
                    let word = self
                        .shown_words
                        .get(position - 1)
                        .cloned()
                        .unwrap_or_default();
                    Ok(zeroize::Zeroizing::new(word))
                }
            }
        }

        fn secret_note(&mut self, message: &str) -> Result<()> {
            self.secret_sink.push(message.to_string());
            Ok(())
        }

        fn read_recovery_phrase(&mut self) -> Result<zeroize::Zeroizing<String>> {
            self.read_calls += 1;
            let s = self
                .recover_phrase
                .clone()
                .ok_or_else(|| anyhow::anyhow!("no recovery phrase configured in test"))?;
            Ok(zeroize::Zeroizing::new(s))
        }

        fn read_seed_hex(&mut self) -> Result<zeroize::Zeroizing<String>> {
            self.read_calls += 1;
            let s = self
                .seed_hex
                .clone()
                .ok_or_else(|| anyhow::anyhow!("no seed hex configured in test"))?;
            Ok(zeroize::Zeroizing::new(s))
        }
    }

    #[derive(Default)]
    struct Script {
        answers: Vec<bool>,
        asked: Vec<String>,
        pauses: usize,
        intent: Option<OwnerIntent>,
        intent_asked: usize,
        secret: FakeSecretPrompter,
    }

    impl Prompter for Script {
        fn is_interactive(&self) -> bool {
            !self.answers.is_empty()
        }

        fn confirm(&mut self, question: &str, _out: &mut dyn Write) -> Result<Option<bool>> {
            self.asked.push(question.to_string());
            Ok((!self.answers.is_empty()).then(|| self.answers.remove(0)))
        }

        fn pause(&mut self, _text: &str, _out: &mut dyn Write) -> Result<()> {
            self.pauses += 1;
            Ok(())
        }

        fn ask_owner_intent(&mut self, _out: &mut dyn Write) -> Result<Option<OwnerIntent>> {
            self.intent_asked += 1;
            Ok(self.intent)
        }

        fn secret(&mut self) -> &mut dyn SecretPrompter {
            &mut self.secret
        }
    }

    struct Rig {
        dir: tempfile::TempDir,
        host: Host,
        daemon: FakeDaemon,
        world: Arc<Mutex<World>>,
        _shutdown: tokio::sync::oneshot::Sender<()>,
    }

    fn executable(path: &Path) {
        std::fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A computer with the named programs on `PATH`, and a daemon that runs
    /// without an owner.
    async fn rig(programs: &[&str]) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        let home = dir.path().join("home");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        for program in programs {
            executable(&bin.join(program));
        }
        let world = Arc::new(Mutex::new(World::default()));
        let daemon_dir = dir.path().join("d");
        let (url, shutdown) = serve(Arc::clone(&world), &daemon_dir).await;
        let wake_fallback_dirs = harness::user_fallback_bin_dirs(&home);
        let host = Host {
            instance: None,
            api: None,
            data_dir_override: None,
            user_key: dir.path().join("identity").join("user.key"),
            data_dir: dir.path().join("data"),
            home,
            path_var: Some(bin.clone().into_os_string()),
            wake_fallback_dirs,
            allow_login_shell_probe: false,
            cwd: dir.path().to_path_buf(),
            exe: Some(bin.join("x0x")),
            env: BTreeMap::new(),
            owner_load_wait: Duration::from_millis(300),
            test_timeout: Duration::from_millis(600),
        };
        let daemon = FakeDaemon {
            url,
            daemon_dir,
            world: Arc::clone(&world),
            key_path: host.user_key.clone(),
            up: true,
            managed: true,
            loads_key: true,
            starts: 0,
            restarts: 0,
        };
        Rig {
            dir,
            host,
            daemon,
            world,
            _shutdown: shutdown,
        }
    }

    struct NoopCliRunner;

    impl integrations::CliRunner for NoopCliRunner {
        fn run(
            &self,
            _program: &Path,
            _args: &[&str],
            _timeout: Duration,
        ) -> Result<std::process::ExitStatus> {
            Ok(std::os::unix::process::ExitStatusExt::from_raw(0))
        }
    }

    impl Rig {
        async fn run_with_stderr(
            &mut self,
            options: &Options,
            script: &mut Script,
        ) -> (Result<Report>, String, String) {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let result = run_with_runner(
                &self.host,
                options,
                &mut self.daemon,
                script,
                &NoopCliRunner,
                &mut out,
                &mut err,
            )
            .await;
            (
                result,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        }

        async fn run(
            &mut self,
            options: &Options,
            script: &mut Script,
        ) -> (Result<Report>, String) {
            self.run_with_cli(options, script, &NoopCliRunner).await
        }

        async fn run_with_cli(
            &mut self,
            options: &Options,
            script: &mut Script,
            runner: &dyn integrations::CliRunner,
        ) -> (Result<Report>, String) {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let result = run_with_runner(
                &self.host,
                options,
                &mut self.daemon,
                script,
                runner,
                &mut out,
                &mut err,
            )
            .await;
            (result, String::from_utf8(out).unwrap())
        }

        async fn run_yes(&mut self) -> (Report, String) {
            let options = Options {
                yes: true,
                ..Options::default()
            };
            let (result, out) = self.run(&options, &mut Script::default()).await;
            (result.unwrap(), out)
        }

        fn hook_file(&self, label: &str) -> PathBuf {
            HookTarget::find(label).unwrap().path(&self.host.home)
        }

        /// Write the polling hook that v0.66 installed, beside `extra` keys.
        fn write_legacy_hook(&self, label: &str, extra: serde_json::Value) {
            let mut config = extra;
            config["hooks"] = serde_json::json!({
                "SessionStart": [{"hooks": [{
                    "type": "command",
                    "command": format!("/opt/x0x harness inbox --as {label} --mode {label} --event SessionStart --defer-ack"),
                    "timeout": 10
                }]}]
            });
            let path = self.hook_file(label);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        }
    }

    fn x0x_md() -> String {
        ["x0x", "md"].join(".")
    }

    #[tokio::test]
    async fn fresh_install_ends_with_two_agents_that_exchanged_a_message() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        let (report, out) = rig.run_yes().await;

        assert!(rig.host.user_key.is_file());
        assert_eq!((rig.daemon.starts, rig.daemon.restarts), (0, 1));
        assert!(report.ready);
        assert!(report.owner.as_ref().unwrap().created);
        assert!(report.daemon.as_ref().unwrap().restarted);
        let labels: Vec<&str> = report.agents.iter().map(|agent| agent.label).collect();
        assert_eq!(labels, ["claude", "gemini"]);
        for agent in &report.agents {
            assert_eq!(agent.enrolled, Enrolled::New);
            assert_eq!(agent.hook.state, HookState::None);
            assert!(agent.auto_wake);
            assert!(
                !rig.hook_file(agent.label).exists(),
                "setup installs no hook"
            );
        }
        assert_eq!(report.not_found, ["antigravity", "grok"]);
        assert!(report.test_message.as_ref().unwrap().delivered);

        {
            let world = rig.world.lock().unwrap();
            let body = world.messages[0]["body"].as_str().unwrap();
            assert!(body.starts_with("claude → @gemini [auto]: x0x setup test "));
            assert_eq!(world.acked, ["m1"]);
        }
        for line in [
            "Owner key created:",
            "Back up this file now. It is your owner key",
            "Restarting the x0x daemon",
            "claude enrolled.",
            "gemini enrolled.",
            "Test message delivered: claude → gemini.",
            "Done. claude and gemini can message each other.",
            "x0x harness send --as claude gemini",
            "If no session of gemini reads it within about 5 seconds,",
            "the daemon starts gemini in the background to answer.",
        ] {
            assert!(out.contains(line), "missing {line:?} in:\n{out}");
        }
        assert!(!out.contains(&x0x_md()));
        assert!(!report.next_steps.join("\n").contains("export PATH"));
        assert!(!out.contains("hook"), "{out}");
    }

    #[tokio::test]
    async fn second_run_asks_nothing_and_changes_nothing() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.run_yes().await;
        let files = [
            rig.host.data_dir.join("harnesses/claude/state.json"),
            rig.host.data_dir.join("harnesses/gemini/rider.token"),
            rig.host.user_key.clone(),
        ];
        let before: Vec<Vec<u8>> = files
            .iter()
            .map(|file| std::fs::read(file).unwrap())
            .collect();
        let tokens_before = rig.world.lock().unwrap().tokens_issued;
        rig.world.lock().unwrap().requests.clear();

        let mut script = Script::default();
        let (result, out) = rig.run(&Options::default(), &mut script).await;
        let report = result.unwrap();

        assert!(
            script.asked.is_empty(),
            "nothing to change, so nothing to ask"
        );
        let after: Vec<Vec<u8>> = files
            .iter()
            .map(|file| std::fs::read(file).unwrap())
            .collect();
        assert_eq!(before, after);
        assert_eq!(rig.world.lock().unwrap().tokens_issued, tokens_before);
        assert_eq!(rig.daemon.restarts, 1, "only the first run restarts");
        assert!(report.ready);
        assert!(!report.owner.as_ref().unwrap().created);
        for agent in &report.agents {
            assert_eq!(agent.enrolled, Enrolled::Existing);
            assert_eq!(agent.hook.state, HookState::None);
        }
        assert!(out.contains(
            "Everything is in place. Setup will send one test message from claude to gemini."
        ));
        assert!(!out.contains("Setup will:"));
        assert!(out.contains("claude is already enrolled."));
        assert_eq!(
            rig.world.lock().unwrap().writes(),
            ["POST /groups/g1/send", "POST /rider/inbox/ack"],
            "a second run only sends and acknowledges the test message"
        );
    }

    #[tokio::test]
    async fn a_no_changes_nothing() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        let mut script = Script {
            answers: vec![false],
            ..Script::default()
        };
        let options = Options {
            new_owner: true,
            no_recovery_phrase: true,
            ..Options::default()
        };
        let (result, out) = rig.run(&options, &mut script).await;

        assert!(result.unwrap().declined);
        assert_eq!(script.asked, ["Continue?"]);
        assert!(out.contains("Stopped. Nothing was changed."));
        assert!(!rig.host.user_key.exists());
        assert!(!rig.hook_file("claude").exists());
        assert!(rig.world.lock().unwrap().writes().is_empty());
        assert_eq!((rig.daemon.starts, rig.daemon.restarts), (0, 0));
    }

    #[tokio::test]
    async fn a_yes_at_the_terminal_runs_the_plan_and_waits_for_the_backup() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        let mut script = Script {
            answers: vec![true],
            ..Script::default()
        };
        let options = Options {
            new_owner: true,
            no_recovery_phrase: true,
            ..Options::default()
        };
        let (result, out) = rig.run(&options, &mut script).await;

        assert!(result.unwrap().ready);
        assert_eq!(script.pauses, 1, "the backup notice waits for Enter");
        let plan_at = out.find("Setup will:").unwrap();
        let created_at = out.find("Owner key created:").unwrap();
        assert!(plan_at < created_at, "the plan comes before any change");
        for step in [
            "1. Create your owner key at",
            "2. Restart the x0x daemon, so that it loads the owner key.",
            "3. Enrol claude and gemini as your agents.",
            "Pass --no-auto-wake to turn that off.",
            "4. Send one test message from claude to gemini.",
        ] {
            assert!(out.contains(step), "missing {step:?} in:\n{out}");
        }
    }

    #[tokio::test]
    async fn without_a_terminal_it_refuses_unless_yes_is_passed() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        let (result, _) = rig.run(&Options::default(), &mut Script::default()).await;

        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("--yes"), "{error}");
        assert!(!rig.host.user_key.exists());
        assert!(rig.world.lock().unwrap().writes().is_empty());
    }

    #[test]
    fn parse_claude_logged_in_reads_the_logged_in_field() {
        assert_eq!(
            parse_claude_logged_in(br#"{"loggedIn": false, "authMethod": "none"}"#),
            Some(false)
        );
        assert_eq!(
            parse_claude_logged_in(
                b"\n{\n  \"loggedIn\": true,\n  \"authMethod\": \"claude.ai\"\n}\n"
            ),
            Some(true)
        );
        assert_eq!(parse_claude_logged_in(b"Not logged in"), None);
        assert_eq!(parse_claude_logged_in(br#"{"authMethod": "none"}"#), None);
        assert_eq!(parse_claude_logged_in(br#"{"loggedIn": "no"}"#), None);
        assert_eq!(parse_claude_logged_in(b""), None);
    }

    #[test]
    fn claude_signed_out_warning_is_plain() {
        let warning = claude_signed_out_warning("claude");
        assert!(warning.contains("not signed in"), "{warning}");
        assert!(warning.contains("runs `claude` and signs in"), "{warning}");
    }

    #[tokio::test]
    async fn dry_run_prints_the_plan_and_changes_nothing() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.write_legacy_hook("claude", serde_json::json!({}));
        let hook_before = std::fs::read(rig.hook_file("claude")).unwrap();
        let options = Options {
            dry_run: true,
            ..Options::default()
        };
        let mut script = Script::default();
        let (result, out) = rig.run(&options, &mut script).await;
        let report = result.unwrap();

        assert!(report.dry_run && !report.ready);
        assert!(script.asked.is_empty());
        assert!(out.contains("Setup will:"));
        assert!(out.contains("Locked-down working directories:"));
        let expected_claude =
            x0x_api::harness_workdir::harness_workdir_path(&rig.host.data_dir, "claude", "claude")
                .display()
                .to_string();
        let expected_gemini =
            x0x_api::harness_workdir::harness_workdir_path(&rig.host.data_dir, "gemini", "gemini")
                .display()
                .to_string();
        assert!(out.contains(&expected_claude), "{out}");
        assert!(out.contains(&expected_gemini), "{out}");
        assert_eq!(report.agents[0].workdir, expected_claude);
        assert_eq!(report.agents[1].workdir, expected_gemini);
        assert!(!rig
            .host
            .data_dir
            .join(x0x_api::harness_workdir::HARNESS_WORKDIRS_DIR)
            .exists());
        assert!(out.contains("Dry run: nothing was changed."));
        assert_eq!(report.agents[0].enrolled, Enrolled::Planned);
        assert!(out.contains("Remove the retired x0x inbox hooks."));
        assert_eq!(report.agents[0].hook.state, HookState::Planned);
        assert_eq!(report.agents[1].hook.state, HookState::None);
        assert!(!rig.host.user_key.exists());
        assert_eq!(std::fs::read(rig.hook_file("claude")).unwrap(), hook_before);
        assert!(rig.world.lock().unwrap().writes().is_empty());
    }

    #[tokio::test]
    async fn setup_registers_locked_workdirs_for_all_agents_and_preserves_existing_cwd() {
        let mut rig = rig(&["claude", "agy", "gemini", "grok", "x0x"]).await;
        let (report, _) = rig.run_yes().await;
        assert_eq!(report.agents.len(), 4);

        {
            let world = rig.world.lock().unwrap();
            assert_eq!(world.harnesses.len(), 4);
            for (agent_report, entry) in report.agents.iter().zip(world.harnesses.iter()) {
                let expected = x0x_api::harness_workdir::harness_workdir_path(
                    &rig.host.data_dir,
                    agent_report.label,
                    agent_report.label,
                );
                let expected_str = expected.display().to_string();
                assert_eq!(agent_report.workdir, expected_str);
                assert_eq!(entry["cwd"].as_str(), Some(expected_str.as_str()));
                assert!(expected.is_dir());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::metadata(&expected).unwrap().permissions().mode() & 0o777;
                    assert_eq!(mode, 0o700);
                }
                match agent_report.label {
                    "grok" => assert!(expected.join(".grok/config.toml").is_file()),
                    "claude" => assert!(expected.join(".claude/settings.json").is_file()),
                    "gemini" | "antigravity" => {
                        assert_eq!(std::fs::read_dir(&expected).unwrap().count(), 0)
                    }
                    other => panic!("unexpected agent {other}"),
                }
            }
        }

        let custom_cwd = rig.dir.path().join("custom-claude-cwd");
        std::fs::create_dir_all(&custom_cwd).unwrap();
        let custom_cwd_str = custom_cwd.display().to_string();
        {
            let mut world = rig.world.lock().unwrap();
            let claude_entry = world
                .harnesses
                .iter_mut()
                .find(|e| e["label"] == "claude")
                .unwrap();
            claude_entry["cwd"] = serde_json::Value::String(custom_cwd_str.clone());
        }

        let options = Options {
            dry_run: true,
            ..Options::default()
        };
        let (dry_report, _) = rig.run(&options, &mut Script::default()).await;
        let dry_report = dry_report.unwrap();
        let claude_dry = dry_report
            .agents
            .iter()
            .find(|a| a.label == "claude")
            .unwrap();
        assert_eq!(claude_dry.workdir, custom_cwd_str);
    }

    #[tokio::test]
    async fn a_stopped_daemon_is_started_once_with_the_key_in_place() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.daemon.up = false;
        let (report, out) = rig.run_yes().await;

        assert_eq!((rig.daemon.starts, rig.daemon.restarts), (1, 0));
        let daemon = report.daemon.unwrap();
        assert!(daemon.started && !daemon.restarted);
        assert!(out.contains("Start the x0x daemon."));
        assert!(!out.contains("Restart the x0x daemon"));
        assert!(report.ready);
    }

    #[tokio::test]
    async fn a_daemon_named_with_api_is_never_restarted() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.daemon.managed = false;
        let options = Options {
            yes: true,
            ..Options::default()
        };
        let (result, _) = rig.run(&options, &mut Script::default()).await;

        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("--api"), "{error}");
        assert!(error.contains("x0x user-id create"), "{error}");
        assert!(!rig.host.user_key.exists());
        assert_eq!((rig.daemon.starts, rig.daemon.restarts), (0, 0));
        assert!(rig.world.lock().unwrap().writes().is_empty());
    }

    #[tokio::test]
    async fn a_restart_that_does_not_load_the_key_is_an_error() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.daemon.loads_key = false;
        let options = Options {
            yes: true,
            ..Options::default()
        };
        let (result, _) = rig.run(&options, &mut Script::default()).await;

        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("did not load the owner key"), "{error}");
        assert_eq!(rig.daemon.restarts, 1);
        assert!(rig.world.lock().unwrap().harnesses.is_empty());
    }

    #[tokio::test]
    async fn an_owner_key_that_is_lost_or_unreadable_is_never_replaced() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        user_id::create(Some(rig.host.user_key.clone()), None, false)
            .await
            .unwrap();
        let options = Options {
            yes: true,
            ..Options::default()
        };

        std::fs::write(&rig.host.user_key, b"not a key").unwrap();
        let (result, _) = rig.run(&options, &mut Script::default()).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("cannot read it"), "{error}");
        assert_eq!(std::fs::read(&rig.host.user_key).unwrap(), b"not a key");

        std::fs::remove_file(&rig.host.user_key).unwrap();
        let (result, _) = rig.run(&options, &mut Script::default()).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("its key file"), "{error}");
        assert!(error.contains("--rotate-owner"), "{error}");
        assert!(!rig.host.user_key.exists());
        assert_eq!(rig.daemon.restarts, 0);
    }

    #[tokio::test]
    async fn a_daemon_with_another_owner_is_left_alone() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        user_id::create(Some(rig.host.user_key.clone()), None, false)
            .await
            .unwrap();
        rig.world.lock().unwrap().owner = Some("ab".repeat(32));
        let options = Options {
            yes: true,
            ..Options::default()
        };
        let (result, _) = rig.run(&options, &mut Script::default()).await;

        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("Setup does not change the owner"), "{error}");
        assert_eq!(rig.daemon.restarts, 0);
        assert!(rig.world.lock().unwrap().writes().is_empty());
    }

    #[tokio::test]
    async fn one_agent_is_connected_and_told_what_is_missing() {
        let mut rig = rig(&["claude", "x0x"]).await;
        let (report, out) = rig.run_yes().await;

        assert!(!report.ready);
        assert!(report.test_message.is_none());
        assert_eq!(report.agents.len(), 1);
        assert!(out.contains("claude is connected. x0x needs a second agent"));
        assert!(report
            .next_steps
            .join("\n")
            .contains("Connect a second agent"));
        assert!(rig.world.lock().unwrap().messages.is_empty());
    }

    #[tokio::test]
    async fn no_agent_still_leaves_owner_key_and_daemon_ready() {
        let mut rig = rig(&["x0x"]).await;
        let (report, out) = rig.run_yes().await;

        assert!(rig.host.user_key.is_file());
        assert!(report.agents.is_empty() && !report.ready);
        assert_eq!(
            report.not_found,
            ["claude", "antigravity", "gemini", "grok"]
        );
        assert!(out.contains("No agent is connected yet."));
        let steps = report.next_steps.join("\n");
        for name in [
            "claude (Claude Code)",
            "agy (Antigravity)",
            "gemini (Gemini CLI)",
        ] {
            assert!(steps.contains(name), "{steps}");
        }
    }

    fn assert_daemon_dm_block(text: &str) {
        let mut cursor = 0;
        for needle in [
            "without an owner key or an agent CLI",
            "x0x agent —",
            "x0x agent card",
            "x0x agent import <link> --trust known",
            "x0x trust set <agent_id> trusted",
            "Known alone does not allow DMs",
            "x0x direct send <agent_id> \"hello\"",
            "x0x direct events",
            "base64",
            "never wakes",
        ] {
            let Some(offset) = text[cursor..].find(needle) else {
                panic!("missing {needle:?} after byte {cursor} in:\n{text}");
            };
            cursor += offset + needle.len();
        }
    }

    fn assert_owner_key_daemon_dm_block(text: &str) {
        assert!(
            !text.contains("without an owner key"),
            "unexpected \"without an owner key\" in:\n{text}"
        );
        assert!(
            !text.contains("#2656"),
            "next steps must not cite an internal pull request number:\n{text}"
        );
        assert!(
            text.contains("enrol each other automatically"),
            "next steps must say same-owner machines enrol each other automatically:\n{text}"
        );
        let mut cursor = 0;
        for needle in [
            "Copy user.key",
            "before running",
            "Restart",
            "announce --include-user --consent",
            "x0x sync enroll <MACHINE_ID>",
            "direct send <agent_id> \"hello\"",
            "only for strangers",
            "direct events",
            "base64",
            "never wakes",
        ] {
            let Some(offset) = text[cursor..].find(needle) else {
                panic!("missing {needle:?} after byte {cursor} in:\n{text}");
            };
            cursor += offset + needle.len();
        }
    }

    #[tokio::test]
    async fn no_agent_prints_daemon_dm_commands_in_order() {
        let mut rig = rig(&["x0x"]).await;

        let (result, out) = rig.run(&Options::default(), &mut Script::default()).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("--yes"), "{error}");
        assert_daemon_dm_block(&out);
        assert!(!rig.host.user_key.exists());
        assert!(rig.world.lock().unwrap().writes().is_empty());

        let dry_run = Options {
            dry_run: true,
            ..Options::default()
        };
        let (result, out) = rig.run(&dry_run, &mut Script::default()).await;
        let report = result.unwrap();
        assert!(report.dry_run && !report.ready);
        assert!(out.contains("Dry run: nothing was changed."));
        assert_daemon_dm_block(&out);
        assert_daemon_dm_block(&report.next_steps.join("\n"));
        assert!(!rig.host.user_key.exists());

        let (report, out) = rig.run_yes().await;
        let next_steps_at = out.find("Next steps:").unwrap();
        assert_daemon_dm_block(&out[..next_steps_at]);
        assert_owner_key_daemon_dm_block(&out[next_steps_at..]);
        assert_owner_key_daemon_dm_block(&report.next_steps.join("\n"));
    }

    #[tokio::test]
    async fn no_agent_with_existing_owner_key_prints_same_owner_link_steps() {
        let mut rig = rig(&["x0x"]).await;
        user_id::create(Some(rig.host.user_key.clone()), None, false)
            .await
            .unwrap();

        let dry_run = Options {
            dry_run: true,
            ..Options::default()
        };
        let (result, out) = rig.run(&dry_run, &mut Script::default()).await;
        let report = result.unwrap();
        assert!(report.dry_run && !report.ready);
        assert_owner_key_daemon_dm_block(&out);
        assert_owner_key_daemon_dm_block(&report.next_steps.join("\n"));

        let (report, out) = rig.run_yes().await;
        let next_steps_at = out.find("Next steps:").unwrap();
        assert_owner_key_daemon_dm_block(&out[..next_steps_at]);
        assert_owner_key_daemon_dm_block(&out[next_steps_at..]);
        assert_owner_key_daemon_dm_block(&report.next_steps.join("\n"));
    }

    #[tokio::test]
    async fn found_agent_omits_daemon_dm_commands() {
        let mut rig = rig(&["claude", "x0x"]).await;
        let forbidden = [
            "without an owner key or an agent CLI",
            "x0x direct send",
            "x0x direct events",
            "never wakes",
            "announce --include-user --consent",
        ];

        let (result, out) = rig.run(&Options::default(), &mut Script::default()).await;
        assert!(result.is_err());
        for needle in forbidden {
            assert!(!out.contains(needle), "unexpected {needle:?} in:\n{out}");
        }

        let dry_run = Options {
            dry_run: true,
            ..Options::default()
        };
        let (result, out) = rig.run(&dry_run, &mut Script::default()).await;
        let report = result.unwrap();
        assert!(report.next_steps.is_empty());
        for needle in forbidden {
            assert!(!out.contains(needle), "unexpected {needle:?} in:\n{out}");
        }

        let (report, out) = rig.run_yes().await;
        let steps = report.next_steps.join("\n");
        for needle in forbidden {
            assert!(!out.contains(needle), "unexpected {needle:?} in:\n{out}");
            assert!(
                !steps.contains(needle),
                "unexpected {needle:?} in:\n{steps}"
            );
        }
    }

    #[tokio::test]
    async fn an_agent_cli_outside_path_is_not_found_and_setup_says_how_to_name_it() {
        let mut rig = rig(&["gemini", "x0x"]).await;
        let local = rig.dir.path().join("home/.claude/local");
        std::fs::create_dir_all(&local).unwrap();
        executable(&local.join("claude"));
        let (report, out) = rig.run_yes().await;

        let labels: Vec<&str> = report.agents.iter().map(|agent| agent.label).collect();
        assert_eq!(labels, ["gemini"]);
        assert_eq!(report.not_found, ["claude", "antigravity", "grok"]);
        assert!(
            out.contains("not on PATH: claude, antigravity, grok"),
            "{out}"
        );
        assert!(
            report
                .next_steps
                .join("\n")
                .contains("x0x setup --agent <name>"),
            "{:?}",
            report.next_steps
        );
    }

    #[tokio::test]
    async fn agent_flag_limits_the_agents_and_rejects_an_unknown_name() {
        let mut rig = rig(&["claude", "gemini", "grok", "x0x"]).await;
        let options = Options {
            yes: true,
            agents: vec!["grok".to_string(), "claude".to_string()],
            ..Options::default()
        };
        let (result, _) = rig.run(&options, &mut Script::default()).await;
        let report = result.unwrap();
        let labels: Vec<&str> = report.agents.iter().map(|agent| agent.label).collect();
        assert_eq!(labels, ["claude", "grok"]);
        assert!(report.not_found.is_empty());
        assert!(!rig.hook_file("gemini").exists());

        let options = Options {
            yes: true,
            agents: vec!["gemini".to_string()],
            ..Options::default()
        };
        let mut lone = self::rig(&["x0x"]).await;
        let (result, out) = lone.run(&options, &mut Script::default()).await;
        assert!(result.unwrap().agents.is_empty());
        assert!(
            out.contains("Skipped gemini: the program `gemini` is not installed"),
            "{out}"
        );
        assert!(!out.contains("Enrol gemini"), "{out}");
        assert!(!out.contains("connected because you named it"), "{out}");

        let options = Options {
            yes: true,
            agents: vec!["codex".to_string()],
            ..Options::default()
        };
        let (result, _) = rig.run(&options, &mut Script::default()).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("unknown agent \"codex\""), "{error}");
    }

    #[tokio::test]
    async fn missing_named_agent_is_not_planned_on_dry_run_and_does_not_prompt_when_nothing_else_changes(
    ) {
        let mut fresh = rig(&["x0x"]).await;
        let dry_run = Options {
            dry_run: true,
            agents: vec!["gemini".to_string()],
            ..Options::default()
        };
        let (result, out) = fresh.run(&dry_run, &mut Script::default()).await;
        let report = result.unwrap();
        assert!(report.dry_run);
        assert!(
            report.agents.is_empty(),
            "missing agent must not be Planned: {:?}",
            report.agents
        );
        assert!(
            out.contains("Setup will skip gemini: the program `gemini` is not installed"),
            "{out}"
        );
        assert!(!out.contains("Enrol gemini"), "{out}");

        fresh.run_yes().await;
        let mut script = Script::default();
        let non_interactive = Options {
            agents: vec!["gemini".to_string()],
            ..Options::default()
        };
        let (result, out) = fresh.run(&non_interactive, &mut script).await;
        let report = result.unwrap();
        assert!(
            script.asked.is_empty(),
            "must not prompt: {:?}",
            script.asked
        );
        assert!(report.agents.is_empty());
        assert!(
            out.contains("Everything is in place. Nothing to change."),
            "{out}"
        );
        assert!(
            out.contains("Skipped gemini: the program `gemini` is not installed"),
            "{out}"
        );
    }

    #[tokio::test]
    async fn named_agent_in_fallback_dir_is_planned_and_enrolled() {
        let mut rig = rig(&["x0x"]).await;
        let local = rig.dir.path().join("home/.claude/local");
        std::fs::create_dir_all(&local).unwrap();
        executable(&local.join("claude"));

        let dry_run = Options {
            dry_run: true,
            agents: vec!["claude".to_string()],
            ..Options::default()
        };
        let (result, out) = rig.run(&dry_run, &mut Script::default()).await;
        let report = result.unwrap();
        assert_eq!(report.agents.len(), 1);
        assert_eq!(report.agents[0].label, "claude");
        assert_eq!(report.agents[0].enrolled, Enrolled::Planned);
        assert!(out.contains("Enrol claude as your agent."), "{out}");

        let apply = Options {
            yes: true,
            agents: vec!["claude".to_string()],
            ..Options::default()
        };
        let (result, out) = rig.run(&apply, &mut Script::default()).await;
        let report = result.unwrap();
        assert_eq!(report.agents.len(), 1);
        assert_eq!(report.agents[0].label, "claude");
        assert_eq!(report.agents[0].enrolled, Enrolled::New);
        assert!(out.contains("claude enrolled."), "{out}");
    }

    #[tokio::test]
    async fn no_hooks_leaves_every_config_file_alone() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.write_legacy_hook("claude", serde_json::json!({}));
        let before = std::fs::read(rig.hook_file("claude")).unwrap();
        let options = Options {
            yes: true,
            no_hooks: true,
            ..Options::default()
        };
        let (result, out) = rig.run(&options, &mut Script::default()).await;
        let report = result.unwrap();

        assert!(report.ready);
        assert_eq!(std::fs::read(rig.hook_file("claude")).unwrap(), before);
        assert!(!rig.hook_file("gemini").exists());
        assert_eq!(report.agents[0].hook.state, HookState::Skipped);
        assert!(!out.contains("retired x0x inbox hooks"));
    }

    #[tokio::test]
    async fn setup_removes_the_hooks_of_an_older_version_and_keeps_the_rest() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.write_legacy_hook("claude", serde_json::json!({"theme": "dark"}));
        rig.write_legacy_hook("gemini", serde_json::json!({}));
        let pending = rig.host.data_dir.join("harnesses/claude/pending-ack.json");
        std::fs::create_dir_all(pending.parent().unwrap()).unwrap();
        std::fs::write(&pending, r#"{"pending_up_to_id":9}"#).unwrap();

        let (report, out) = rig.run_yes().await;
        assert!(report.ready);
        for agent in &report.agents {
            assert_eq!(agent.hook.state, HookState::Removed);
        }
        assert_eq!(
            serde_json::to_value(HookState::Removed).unwrap(),
            serde_json::json!("removed")
        );
        let claude: serde_json::Value =
            serde_json::from_slice(&std::fs::read(rig.hook_file("claude")).unwrap()).unwrap();
        assert_eq!(claude, serde_json::json!({"theme": "dark"}));
        assert!(!rig.hook_file("gemini").exists());
        assert!(!pending.exists());
        assert!(out.contains("Retired x0x hooks removed:"));

        let (again, _) = rig.run_yes().await;
        assert!(again
            .agents
            .iter()
            .all(|agent| agent.hook.state == HookState::None));
    }

    #[tokio::test]
    async fn a_named_instance_gets_commands_that_name_it() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.host.instance = Some("alice".to_string());
        let (report, out) = rig.run_yes().await;

        assert!(report.ready);
        assert!(!rig.hook_file("claude").exists());
        assert_eq!(report.agents[0].hook.state, HookState::None);
        assert!(report.warnings.is_empty());
        assert!(out.contains("x0x --name alice harness send --as claude gemini"));
    }

    #[tokio::test]
    async fn a_config_file_that_is_not_json_is_left_alone_and_reported() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        let settings = rig.hook_file("claude");
        std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
        std::fs::write(&settings, "{ // a comment\n}").unwrap();
        let (report, out) = rig.run_yes().await;

        assert_eq!(
            std::fs::read_to_string(&settings).unwrap(),
            "{ // a comment\n}"
        );
        assert_eq!(report.agents[0].hook.state, HookState::Unreadable);
        assert_eq!(report.agents[1].hook.state, HookState::None);
        assert!(
            report.ready,
            "the agents are enrolled and the message arrived"
        );
        assert!(out.contains("Setup will not touch"));
        assert!(report.warnings[0].contains("could not look for retired claude hooks"));
    }

    #[tokio::test]
    async fn no_auto_wake_applies_to_new_and_to_enrolled_agents() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.run_yes().await;
        let wakes = |world: &World| -> Vec<bool> {
            world
                .harnesses
                .iter()
                .map(|entry| entry["auto_wake"].as_bool().unwrap())
                .collect()
        };
        assert_eq!(wakes(&rig.world.lock().unwrap()), [true, true]);

        let options = Options {
            yes: true,
            no_auto_wake: true,
            ..Options::default()
        };
        let (result, out) = rig.run(&options, &mut Script::default()).await;
        let report = result.unwrap();

        assert_eq!(wakes(&rig.world.lock().unwrap()), [false, false]);
        assert!(report.agents.iter().all(|agent| !agent.auto_wake));
        assert!(out.contains("Stop the daemon from starting claude and gemini in the background."));
        assert!(out.contains("The daemon no longer starts it in the background."));
        assert!(!report
            .next_steps
            .join("\n")
            .contains("in the background to answer"));
        assert!(out.contains("Background start is off for claude and gemini."));
        assert!(out.contains("`x0x harness events --as <agent>`"));
        assert_eq!(rig.world.lock().unwrap().tokens_issued, 2, "no new token");
    }

    #[tokio::test]
    async fn an_agent_the_daemon_forgot_is_enrolled_again() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.run_yes().await;
        rig.world
            .lock()
            .unwrap()
            .harnesses
            .retain(|entry| entry["label"] != "claude");
        let (report, out) = rig.run_yes().await;

        assert!(out.contains("Enrol claude as your agent."));
        assert!(out.contains("claude enrolled again: the daemon has no record of it."));
        assert!(out.contains("gemini is already enrolled."));
        assert_eq!(report.agents[0].enrolled, Enrolled::New);
        assert_eq!(report.agents[1].enrolled, Enrolled::Existing);
        assert!(report.ready);
    }

    #[tokio::test]
    async fn a_transient_503_on_rider_inbox_errors_instead_of_reenrolling() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.run_yes().await;
        {
            let mut world = rig.world.lock().unwrap();
            world.requests.clear();
            world.inbox_status = Some(503);
        }

        let options = Options {
            yes: true,
            ..Options::default()
        };
        let (result, _) = rig.run(&options, &mut Script::default()).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(
            error.contains("the daemon did not answer; run setup again"),
            "{error}"
        );
        let world = rig.world.lock().unwrap();
        assert_eq!(world.tokens_issued, 2, "must not re-enrol on 503");
        assert!(world.writes().is_empty(), "must not mutate on 503");
    }

    #[tokio::test]
    async fn an_agent_whose_token_returns_401_is_enrolled_again() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.run_yes().await;
        rig.world
            .lock()
            .unwrap()
            .rejected_tokens
            .push("tok-1".to_string());

        let (report, out) = rig.run_yes().await;
        assert!(out.contains("claude enrolled again: its token no longer works"));
        assert!(out.contains("gemini is already enrolled."));
        assert_eq!(report.agents[0].enrolled, Enrolled::New);
        assert_eq!(report.agents[1].enrolled, Enrolled::Existing);
        assert_eq!(rig.world.lock().unwrap().tokens_issued, 3);
        assert!(report.ready);
    }

    #[tokio::test]
    async fn agent_agy_alias_maps_to_antigravity() {
        let mut rig = rig(&["claude", "agy", "x0x"]).await;
        let options = Options {
            yes: true,
            agents: vec!["agy".to_string()],
            no_test: true,
            ..Options::default()
        };
        let (result, _) = rig.run(&options, &mut Script::default()).await;
        let report = result.unwrap();
        assert_eq!(report.agents.len(), 1);
        assert_eq!(report.agents[0].label, "antigravity");
    }

    #[tokio::test]
    async fn a_test_message_that_does_not_arrive_fails_setup() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.world.lock().unwrap().lose_messages = true;
        let options = Options {
            yes: true,
            ..Options::default()
        };
        let (result, _) = rig.run(&options, &mut Script::default()).await;

        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("did not reach gemini"), "{error}");
        assert!(
            rig.host
                .data_dir
                .join("harnesses/claude/state.json")
                .is_file(),
            "earlier steps stay"
        );
    }

    #[tokio::test]
    async fn no_test_skips_the_message_and_says_so() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        let options = Options {
            yes: true,
            no_test: true,
            ..Options::default()
        };
        let (result, out) = rig.run(&options, &mut Script::default()).await;
        let report = result.unwrap();

        assert!(report.ready && report.test_message.is_none());
        assert!(out.contains("claude and gemini are connected. No test message was sent."));

        let (result, out) = rig.run(&options, &mut Script::default()).await;
        assert!(result.unwrap().ready);
        assert!(out.contains("Everything is in place. Nothing to change."));
        assert!(rig.world.lock().unwrap().messages.is_empty());
    }

    #[tokio::test]
    async fn x0x_that_is_not_on_path_gets_a_first_next_step() {
        let mut rig = rig(&["claude", "gemini"]).await;
        let (report, out) = rig.run_yes().await;

        let bin = rig.dir.path().join("bin");
        assert!(report.next_steps[1].contains("your PATH does not have it"));
        assert!(report.next_steps[1].contains(&format!("export PATH=\"{}:$PATH\"", bin.display())));
        let full_path = bin.join("x0x").display().to_string();
        assert!(
            out.contains(&format!("{full_path} harness send --as claude gemini")),
            "commands use the full path while x0x is off PATH:\n{out}"
        );
    }

    #[test]
    fn wake_path_takes_only_a_plain_absolute_path_to_the_named_cli() {
        let dir = tempfile::tempdir().unwrap();
        let claude = dir.path().join("claude");
        executable(&claude);
        assert_eq!(wake_path(&claude, "claude").as_deref(), claude.to_str());
        assert_eq!(wake_path(&claude, "gemini"), None);
        assert_eq!(wake_path(Path::new("claude"), "claude"), None);
        let dotted = dir.path().join("sub").join("..").join("claude");
        assert_eq!(wake_path(&dotted, "claude"), None);
    }

    #[test]
    fn test_item_needs_the_sender_and_the_nonce() {
        let page = serde_json::json!({ "items": [
            { "msg_id": "other-sender", "body_b64": BASE64.encode("x0x setup test abc"),
              "rider_provenance": { "sub_agent_id": "bb" } },
            { "msg_id": "other-text", "body_b64": BASE64.encode("x0x setup test zzz"),
              "rider_provenance": { "sub_agent_id": "aa" } },
            { "msg_id": "match", "body_b64": BASE64.encode("claude → @gemini [auto]: x0x setup test abc"),
              "rider_provenance": { "sub_agent_id": "aa" } },
        ]});
        assert_eq!(
            find_test_item(&page, "abc", "aa").unwrap()["msg_id"],
            "match"
        );
        assert!(find_test_item(&page, "abc", "cc").is_none());
    }

    #[test]
    fn nothing_in_this_file_points_at_the_old_install_domain() {
        assert!(!include_str!("setup.rs").contains(&x0x_md()));
    }

    #[tokio::test]
    async fn fresh_setup_with_yes_stays_unchanged_and_warns_first_machine_only() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        assert!(!rig.host.user_key.exists());
        let owner_path = OwnerProfile::path_for_key(&rig.host.user_key);
        assert!(!owner_path.exists());

        let (report, out) = rig.run_yes().await;
        assert!(report.ready);
        assert!(report.owner.as_ref().is_some_and(|o| o.created));
        assert!(rig.host.user_key.is_file());
        assert!(owner_path.is_file());
        assert!(out.contains("FIRST machine only"), "{out}");
        assert!(out.contains("user-id adopt"), "{out}");
    }

    #[tokio::test]
    async fn setup_blocks_on_owner_key_mismatch_even_with_stopped_daemon_and_yes() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.daemon.up = false;

        let kp_a = x0x_identity::identity::UserKeypair::from_seed(&[0x11; 32]).unwrap();
        let kp_b = x0x_identity::identity::UserKeypair::from_seed(&[0x22; 32]).unwrap();
        x0x_identity::storage::save_user_keypair_to(&kp_b, &rig.host.user_key)
            .await
            .unwrap();
        let owner_path = OwnerProfile::path_for_key(&rig.host.user_key);
        OwnerProfile {
            user_id: hex::encode(kp_a.user_id().as_bytes()),
            human_name: None,
            key_source: None,
        }
        .save_to(&owner_path)
        .await
        .unwrap();

        let options = Options {
            yes: true,
            ..Options::default()
        };
        let (result, _) = rig.run(&options, &mut Script::default()).await;
        let err = format!("{:#}", result.expect_err("mismatch must block setup"));
        assert!(err.contains("user-id adopt"), "{err}");
        assert_eq!(
            x0x_identity::storage::load_user_keypair_from(&rig.host.user_key)
                .await
                .unwrap()
                .user_id(),
            kp_b.user_id()
        );
        assert_eq!(
            OwnerProfile::load_from(&owner_path)
                .await
                .unwrap()
                .unwrap()
                .user_id,
            hex::encode(kp_a.user_id().as_bytes())
        );
        assert_eq!(rig.daemon.starts, 0);
        assert_eq!(rig.daemon.restarts, 0);
    }

    #[tokio::test]
    async fn setup_new_owner_phrase_uses_secret_sink_only_never_out_or_json() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        let mut script = Script {
            answers: vec![true],
            secret: FakeSecretPrompter::with_tty(),
            ..Script::default()
        };
        let options = Options {
            new_owner: true,
            ..Options::default()
        };
        let (result, out) = rig.run(&options, &mut script).await;
        let report = result.unwrap();
        assert!(report.ready);
        assert!(report.owner.as_ref().unwrap().created);
        assert_eq!(script.secret.show_calls, 1);
        let phrase = script.secret.secret_sink[0].clone();
        assert_eq!(phrase.split_whitespace().count(), 24);

        assert!(!out.contains(&phrase), "phrase leaked into setup out");
        let report_json = serde_json::to_string(&report).unwrap();
        assert!(
            !report_json.contains(&phrase),
            "phrase leaked into JSON report"
        );
        let words: Vec<&str> = phrase.split_whitespace().collect();
        for pair in words.windows(2) {
            let two = format!("{} {}", pair[0], pair[1]);
            assert!(!out.contains(&two), "setup out leaked {two:?}");
            assert!(!report_json.contains(&two), "JSON report leaked {two:?}");
        }

        let inspected = user_id::inspect(Some(rig.host.user_key.clone()))
            .await
            .unwrap();
        assert_eq!(inspected.recoverable_from_phrase, "yes");
    }

    #[tokio::test]
    async fn setup_new_owner_wrong_confirmation_aborts_with_no_key() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        let mut script = Script {
            answers: vec![true],
            secret: FakeSecretPrompter {
                has_tty: true,
                confirm_reply: ConfirmReply::AlwaysWrong,
                ..FakeSecretPrompter::default()
            },
            ..Script::default()
        };
        let options = Options {
            new_owner: true,
            ..Options::default()
        };
        let (result, _) = rig.run(&options, &mut script).await;
        let err = format!(
            "{:#}",
            result.expect_err("3 wrong confirmations must abort")
        );
        assert!(err.contains("3 attempts"), "{err}");
        assert_eq!(script.secret.show_calls, 3);
        assert!(!rig.host.user_key.exists());
        assert!(!OwnerProfile::path_for_key(&rig.host.user_key).exists());
        assert_eq!((rig.daemon.starts, rig.daemon.restarts), (0, 0));

        // 1 wrong confirmation triggers a re-show and succeeds on attempt 2.
        let mut retry_script = Script {
            answers: vec![true],
            secret: FakeSecretPrompter {
                has_tty: true,
                confirm_reply: ConfirmReply::WrongCountThenMatch(1),
                ..FakeSecretPrompter::default()
            },
            ..Script::default()
        };
        let (retry_res, _) = rig.run(&options, &mut retry_script).await;
        assert!(retry_res.unwrap().ready);
        assert_eq!(retry_script.secret.show_calls, 2);
        assert!(rig.host.user_key.exists());
    }

    #[tokio::test]
    async fn setup_new_owner_no_terminal_refuses_unless_no_recovery_phrase() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        let mut script = Script {
            answers: vec![true],
            secret: FakeSecretPrompter::default(),
            ..Script::default()
        };
        let options = Options {
            new_owner: true,
            ..Options::default()
        };
        let (result, _) = rig.run(&options, &mut script).await;
        let err = format!("{:#}", result.expect_err("no tty must refuse"));
        assert!(err.contains("terminal"), "{err}");
        assert!(!rig.host.user_key.exists());

        // With --no-recovery-phrase, headless --new-owner --yes succeeds (random key).
        let headless = Options {
            yes: true,
            new_owner: true,
            no_recovery_phrase: true,
            ..Options::default()
        };
        let (res, _) = rig.run(&headless, &mut Script::default()).await;
        assert!(res.unwrap().ready);
        assert_eq!(
            user_id::inspect(Some(rig.host.user_key.clone()))
                .await
                .unwrap()
                .recoverable_from_phrase,
            "no"
        );
    }

    #[tokio::test]
    async fn setup_new_owner_refuses_when_key_exists_or_daemon_holds_owner() {
        // Case 1: existing key on disk.
        let mut rig1 = rig(&["claude", "gemini", "x0x"]).await;
        user_id::create(Some(rig1.host.user_key.clone()), None, false)
            .await
            .unwrap();
        let before = std::fs::read(&rig1.host.user_key).unwrap();
        let options = Options {
            yes: true,
            new_owner: true,
            ..Options::default()
        };
        let (res1, _) = rig1.run(&options, &mut Script::default()).await;
        assert!(format!("{:#}", res1.unwrap_err()).contains("already has owner"));
        assert_eq!(std::fs::read(&rig1.host.user_key).unwrap(), before);

        // Case 2: no key on disk, but running daemon already holds an owner.
        let mut rig2 = rig(&["claude", "gemini", "x0x"]).await;
        rig2.world.lock().unwrap().owner = Some("cd".repeat(32));
        let (res2, _) = rig2.run(&options, &mut Script::default()).await;
        let err2 = format!("{:#}", res2.unwrap_err());
        assert!(
            err2.contains("running daemon already holds owner"),
            "{err2}"
        );
        assert!(err2.contains("user-id create --recover"), "{err2}");
        assert!(!err2.contains("Pass --recover to install"), "{err2}");
        assert!(!rig2.host.user_key.exists());
    }

    #[tokio::test]
    async fn setup_recover_daemon_owner_mismatch_refuses_and_same_id_writes_nothing_stray() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let entropy = recovery::parse(phrase).unwrap();
        let expected_id = hex::encode(
            recovery::derive_owner(&entropy)
                .unwrap()
                .user_id()
                .as_bytes(),
        );

        // Mismatch: daemon holds a different owner, no key on disk -> refuses, writes nothing.
        let mut rig_bad = rig(&["claude", "gemini", "x0x"]).await;
        rig_bad.world.lock().unwrap().owner = Some("ef".repeat(32));
        let mut script_bad = Script {
            secret: FakeSecretPrompter {
                recover_phrase: Some(phrase.to_string()),
                ..FakeSecretPrompter::default()
            },
            ..Script::default()
        };
        let options = Options {
            yes: true,
            recover: true,
            ..Options::default()
        };
        let (res_bad, _) = rig_bad.run(&options, &mut script_bad).await;
        let err_bad = format!(
            "{:#}",
            res_bad.expect_err("daemon owner mismatch must refuse")
        );
        assert!(err_bad.contains("efefefefefef"), "{err_bad}");
        assert!(err_bad.contains("0deee5c515e8"), "{err_bad}");
        assert!(!rig_bad.host.user_key.exists());
        assert!(!OwnerProfile::path_for_key(&rig_bad.host.user_key).exists());

        // Match: daemon already holds recovered owner, no key on disk -> idempotent, writes nothing stray.
        let mut rig_ok = rig(&["claude", "gemini", "x0x"]).await;
        rig_ok.world.lock().unwrap().owner = Some(expected_id.clone());
        let mut script_ok = Script {
            secret: FakeSecretPrompter {
                recover_phrase: Some(phrase.to_string()),
                ..FakeSecretPrompter::default()
            },
            ..Script::default()
        };
        let (res_ok, _) = rig_ok.run(&options, &mut script_ok).await;
        let report_ok = res_ok.unwrap();
        assert!(report_ok.ready);
        assert_eq!(report_ok.owner.as_ref().unwrap().user_id, expected_id);
        assert!(!report_ok.owner.as_ref().unwrap().created);
        assert!(
            !rig_ok.host.user_key.exists(),
            "must write nothing stray on disk"
        );
        assert!(!OwnerProfile::path_for_key(&rig_ok.host.user_key).exists());
    }

    #[tokio::test]
    async fn setup_recover_owner_key_lost_restores_matching_and_refuses_mismatch() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let other_phrase = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";
        let expected_id = hex::encode(
            recovery::derive_owner(&recovery::parse(phrase).unwrap())
                .unwrap()
                .user_id()
                .as_bytes(),
        );

        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        std::fs::create_dir_all(rig.host.user_key.parent().unwrap()).unwrap();
        let owner_path = OwnerProfile::path_for_key(&rig.host.user_key);
        OwnerProfile {
            user_id: expected_id.clone(),
            human_name: Some("Alice".to_string()),
            key_source: Some(KEY_SOURCE_PHRASE_V1.to_string()),
        }
        .save_to(&owner_path)
        .await
        .unwrap();

        let options = Options {
            yes: true,
            recover: true,
            ..Options::default()
        };
        let mut wrong = Script {
            secret: FakeSecretPrompter {
                recover_phrase: Some(other_phrase.to_string()),
                ..FakeSecretPrompter::default()
            },
            ..Script::default()
        };
        let (res_wrong, _) = rig.run(&options, &mut wrong).await;
        let err = format!("{:#}", res_wrong.expect_err("Lost mismatch must refuse"));
        assert!(err.contains("owner.json records"), "{err}");
        assert!(!rig.host.user_key.exists());

        let mut right = Script {
            secret: FakeSecretPrompter {
                recover_phrase: Some(phrase.to_string()),
                ..FakeSecretPrompter::default()
            },
            ..Script::default()
        };
        let (res_ok, _) = rig.run(&options, &mut right).await;
        let report = res_ok.unwrap();
        assert!(report.ready);
        assert!(report.owner.as_ref().unwrap().created);
        assert!(rig.host.user_key.exists());
        assert_eq!(
            user_id::inspect(Some(rig.host.user_key.clone()))
                .await
                .unwrap()
                .user_id,
            expected_id
        );
    }

    #[tokio::test]
    async fn setup_interactive_asks_owner_intent_new_or_existing() {
        // Interactive new owner flow.
        let mut rig1 = rig(&["claude", "gemini", "x0x"]).await;
        let mut script1 = Script {
            intent: Some(OwnerIntent::NewOwner),
            answers: vec![true],
            secret: FakeSecretPrompter::with_tty(),
            ..Script::default()
        };
        let (res1, _) = rig1.run(&Options::default(), &mut script1).await;
        assert!(res1.unwrap().ready);
        assert_eq!(script1.intent_asked, 1);
        assert_eq!(script1.secret.show_calls, 1);
        let phrase = script1.secret.secret_sink[0].clone();

        // Interactive existing owner flow on a second machine derives identical UserId.
        let mut rig2 = rig(&["claude", "gemini", "x0x"]).await;
        let mut script2 = Script {
            intent: Some(OwnerIntent::ExistingOwner),
            answers: vec![true, true],
            secret: FakeSecretPrompter {
                recover_phrase: Some(phrase),
                ..FakeSecretPrompter::default()
            },
            ..Script::default()
        };
        let (res2, _) = rig2.run(&Options::default(), &mut script2).await;
        let report2 = res2.unwrap();
        assert!(report2.ready);
        assert_eq!(script2.intent_asked, 1);
        assert_eq!(script2.secret.read_calls, 1);
        assert_eq!(
            user_id::inspect(Some(rig1.host.user_key))
                .await
                .unwrap()
                .user_id,
            user_id::inspect(Some(rig2.host.user_key))
                .await
                .unwrap()
                .user_id
        );
    }

    #[tokio::test]
    async fn setup_dry_run_never_reads_or_shows_phrase() {
        for opts in [
            Options {
                dry_run: true,
                new_owner: true,
                ..Options::default()
            },
            Options {
                dry_run: true,
                recover: true,
                ..Options::default()
            },
            Options {
                dry_run: true,
                ..Options::default()
            },
        ] {
            let mut rig = rig(&["claude", "gemini", "x0x"]).await;
            let mut script = Script::default();
            let (res, _) = rig.run(&opts, &mut script).await;
            let report = res.unwrap();
            assert!(report.dry_run);
            assert_eq!(script.intent_asked, 0);
            assert_eq!(script.secret.show_calls, 0);
            assert_eq!(script.secret.read_calls, 0);
            assert!(!rig.host.user_key.exists());
        }
    }

    #[tokio::test]
    async fn setup_named_instance_recovery_and_ownerless_managed_daemon_restart() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.host.instance = Some("alice".to_string());
        // Managed daemon is running ownerless before setup.
        assert!(rig.daemon.up);
        assert!(rig.world.lock().unwrap().owner.is_none());

        let mut script = Script {
            secret: FakeSecretPrompter {
                recover_phrase: Some(phrase.to_string()),
                ..FakeSecretPrompter::default()
            },
            ..Script::default()
        };
        let options = Options {
            yes: true,
            recover: true,
            ..Options::default()
        };
        let (res, out) = rig.run(&options, &mut script).await;
        let report = res.unwrap();
        assert!(report.ready);
        assert_eq!((rig.daemon.starts, rig.daemon.restarts), (0, 1));
        assert!(report.daemon.as_ref().unwrap().restarted);
        assert!(out.contains("x0x --name alice harness send"));
        assert!(rig.world.lock().unwrap().owner.is_some());
    }

    #[tokio::test]
    async fn setup_yes_with_no_key_creates_random_owner_and_warns_to_stderr_not_json() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        assert!(!rig.host.user_key.exists());

        let options = Options {
            yes: true,
            ..Options::default()
        };
        let (result, _, err) = rig.run_with_stderr(&options, &mut Script::default()).await;
        let report = result.unwrap();
        assert!(report.ready);
        assert!(report.owner.as_ref().is_some_and(|o| o.created));

        let owner_path = OwnerProfile::path_for_key(&rig.host.user_key);
        let owner = OwnerProfile::load_from(&owner_path)
            .await
            .unwrap()
            .expect("owner.json written");
        assert_eq!(owner.key_source.as_deref(), Some(KEY_SOURCE_RANDOM));

        let inspected = user_id::inspect(Some(rig.host.user_key.clone()))
            .await
            .unwrap();
        assert_eq!(inspected.recoverable_from_phrase, "no");

        assert!(err.contains("not recoverable from a phrase"), "{err}");
        assert!(
            err.contains("losing user.key means losing the owner"),
            "{err}"
        );
        assert!(err.contains("user-id create --phrase"), "{err}");

        assert!(
            !report
                .warnings
                .iter()
                .any(|w| w.contains("phrase") || w.contains("recoverable")),
            "warning must stay on stderr, not report.warnings: {:?}",
            report.warnings
        );
        let report_json = serde_json::to_string(&report).unwrap();
        assert!(
            !report_json.contains("not recoverable from a phrase"),
            "warning must not appear in JSON report: {report_json}"
        );

        let (second_res, _, second_err) =
            rig.run_with_stderr(&options, &mut Script::default()).await;
        assert!(second_res.unwrap().ready);
        assert!(
            second_err.is_empty(),
            "no key-creation warning on subsequent run: {second_err}"
        );
    }

    #[tokio::test]
    async fn setup_integrate_validates_before_daemon_and_applies_opt_in_only() {
        let mut rig = rig(&["claude", "gemini", "x0x"]).await;
        rig.daemon.up = false;

        // Unknown integration tool fails BEFORE touching user.key or starting daemon.
        let bad_opts = Options {
            yes: true,
            integrate: vec!["bogus".to_string()],
            ..Options::default()
        };
        let (res, _) = rig.run(&bad_opts, &mut Script::default()).await;
        assert!(res.is_err());
        assert!(!rig.host.user_key.exists());
        assert_eq!(rig.daemon.starts, 0);

        // Non-TTY --integrate without --yes fails early before daemon/enrolment.
        let non_tty_opts = Options {
            integrate: vec!["gemini".to_string()],
            ..Options::default()
        };
        let (res, _) = rig.run(&non_tty_opts, &mut Script::default()).await;
        assert!(res.is_err());
        assert!(!rig.host.user_key.exists());
        assert_eq!(rig.daemon.starts, 0);

        // Failed test message leaves external tool integration configs untouched.
        rig.daemon.up = true;
        rig.world.lock().unwrap().lose_messages = true;
        let fail_msg_opts = Options {
            yes: true,
            no_hooks: true,
            integrate: vec!["gemini".to_string()],
            ..Options::default()
        };
        let (res, _) = rig.run(&fail_msg_opts, &mut Script::default()).await;
        assert!(res.is_err());
        assert!(!rig.host.home.join(".gemini/settings.json").exists());
        assert!(!rig.host.home.join(".gemini/skills/x0x/SKILL.md").exists());
        assert!(!rig.host.data_dir.join("integrations.json").exists());

        // Successful --integrate gemini with --no-hooks installs gemini MCP config, leaves skill Manual, and leaves hooks absent.
        rig.world.lock().unwrap().lose_messages = false;
        let ok_opts = Options {
            yes: true,
            no_hooks: true,
            integrate: vec!["gemini".to_string()],
            ..Options::default()
        };
        let (res, _) = rig.run(&ok_opts, &mut Script::default()).await;
        let rep = res.unwrap();
        assert!(rep.ready);
        assert_eq!(rep.integrations.len(), 1);
        assert_eq!(
            rep.integrations[0].skill.as_ref().unwrap().state,
            integrations::ArtifactState::Manual
        );
        assert_eq!(
            rep.integrations[0].mcp.as_ref().unwrap().state,
            integrations::ArtifactState::Installed
        );
        let gem_cfg = std::fs::read_to_string(rig.host.home.join(".gemini/settings.json")).unwrap();
        assert!(gem_cfg.contains("\"mcpServers\"") && !gem_cfg.contains("\"hooks\""));
        assert!(!rig.host.home.join(".gemini/skills/x0x/SKILL.md").exists());
        assert!(!rig.hook_file("claude").exists());
        assert!(rep
            .agents
            .iter()
            .all(|a| a.hook.state == HookState::Skipped));

        // Offline --remove-integrations works with stopped daemon and without --yes.
        rig.daemon.up = false;
        rig.world.lock().unwrap().requests.clear();
        let rm_opts = Options {
            remove_integrations: Some(Vec::new()),
            ..Options::default()
        };
        let (rm_res, _) = rig.run(&rm_opts, &mut Script::default()).await;
        let rm_rep = rm_res.unwrap();
        assert_eq!(
            rm_rep.integrations[0].mcp.as_ref().unwrap().state,
            integrations::ArtifactState::Removed
        );
        assert!(!rig.host.home.join(".gemini/settings.json").exists());
        assert!(!rig.host.home.join(".gemini/skills/x0x/SKILL.md").exists());
        assert!(rig.world.lock().unwrap().requests.is_empty());
    }

    #[tokio::test]
    async fn enrolled_harnesses_print_daemon_name_vs_harness_label_note_without_changing_json_report(
    ) {
        let mut two_rig = rig(&["claude", "gemini", "x0x"]).await;
        let opts = Options {
            yes: true,
            no_test: true,
            ..Options::default()
        };
        let (res, out) = two_rig.run(&opts, &mut Script::default()).await;
        let rep = res.unwrap();
        assert!(rep.ready);
        assert!(
            out.contains("profile set --display-name <NAME>` names this x0x daemon for peers")
                && out.contains("enrolled harnesses keep their own labels (claude, gemini)")
                && out.contains("grant dm --user <USER_ID> --harness claude --harness gemini"),
            "{out}"
        );
        assert!(
            !rep.next_steps
                .iter()
                .any(|s| s.contains("enrolled harnesses keep their own labels")),
            "JSON Report.next_steps must stay unchanged: {:?}",
            rep.next_steps
        );
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);

        let mut single_rig = rig(&["claude", "x0x"]).await;
        let (single_res, single_out) = single_rig.run(&opts, &mut Script::default()).await;
        let single_rep = single_res.unwrap();
        assert!(!single_rep.ready);
        assert!(
            single_out
                .contains("profile set --display-name <NAME>` names this x0x daemon for peers")
                && single_out.contains("enrolled harnesses keep their own labels (claude)")
                && single_out.contains("grant dm --user <USER_ID> --harness claude"),
            "{single_out}"
        );
        assert!(
            !single_rep
                .next_steps
                .iter()
                .any(|s| s.contains("enrolled harnesses keep their own labels")),
            "JSON Report.next_steps must stay unchanged: {:?}",
            single_rep.next_steps
        );
        assert!(single_rep.warnings.is_empty(), "{:?}", single_rep.warnings);
    }

    #[test]
    fn finish_prints_daemon_name_vs_harness_label_note_without_changing_report() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        executable(&bin.join("x0x"));
        let home = dir.path().join("home");
        let wake_fallback_dirs = harness::user_fallback_bin_dirs(&home);
        let host = Host {
            instance: None,
            api: None,
            data_dir_override: None,
            user_key: dir.path().join("user.key"),
            data_dir: dir.path().join("data"),
            home,
            path_var: Some(bin.clone().into_os_string()),
            wake_fallback_dirs,
            allow_login_shell_probe: false,
            cwd: dir.path().to_path_buf(),
            exe: Some(bin.join("x0x")),
            env: BTreeMap::new(),
            owner_load_wait: Duration::from_millis(10),
            test_timeout: Duration::from_millis(10),
        };
        let mut report = Report {
            ready: false,
            agents: vec![AgentReport {
                label: "claude",
                tool: "Claude Code",
                cli: Some("/usr/local/bin/claude".to_string()),
                workdir: "/tmp/claude-workdir".to_string(),
                enrolled: Enrolled::New,
                auto_wake: true,
                hook: HookReport {
                    path: "/tmp/settings.json".to_string(),
                    state: HookState::None,
                },
            }],
            ..Report::default()
        };
        let mut out = Vec::new();
        finish(&mut out, &host, false, &mut report, &[], &[]).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("profile set --display-name <NAME>` names this x0x daemon for peers")
                && rendered.contains("enrolled harnesses keep their own labels (claude)")
                && rendered.contains("grant dm --user <USER_ID> --harness claude"),
            "{rendered}"
        );
        for forbidden in [
            "without an owner key or an agent CLI",
            "x0x direct send",
            "x0x direct events",
            "never wakes",
            "announce --include-user --consent",
        ] {
            assert!(!rendered.contains(forbidden), "{forbidden} in {rendered}");
        }
        assert!(
            !report
                .next_steps
                .iter()
                .any(|s| s.contains("enrolled harnesses keep their own labels")),
            "{:?}",
            report.next_steps
        );
        assert!(report.warnings.is_empty());

        // When no harnesses are enrolled, the harness-label note is omitted.
        let mut no_agents_report = Report::default();
        let mut no_agents_out = Vec::new();
        finish(
            &mut no_agents_out,
            &host,
            false,
            &mut no_agents_report,
            &[],
            &[],
        )
        .unwrap();
        let no_agents_str = String::from_utf8(no_agents_out).unwrap();
        assert!(!no_agents_str.contains("enrolled harnesses keep their own labels"));
    }

    #[test]
    fn setup_restart_strategy_uses_installed_supervisor_even_when_current_pid_is_unsupervised() {
        for respawns in [Some(false), Some(true), None] {
            assert_eq!(
                choose_setup_restart_strategy(true, respawns),
                SetupRestartStrategy::InstalledSupervisor,
                "installed supervisor must win over respawns={respawns:?}"
            );
        }
        assert_eq!(
            choose_setup_restart_strategy(false, Some(true)),
            SetupRestartStrategy::PassiveRespawnThenSpawn
        );
        assert_eq!(
            choose_setup_restart_strategy(false, None),
            SetupRestartStrategy::PassiveRespawnThenSpawn
        );
        assert_eq!(
            choose_setup_restart_strategy(false, Some(false)),
            SetupRestartStrategy::SpawnBackground
        );
    }

    #[tokio::test]
    async fn data_dir_override_disables_hooks_and_management_and_formats_commands() {
        let dir = tempfile::tempdir().unwrap();
        let custom_dir = dir.path().join("custom data");
        let host = Host::detect(Some(&custom_dir), None, None).unwrap();
        assert!(
            !host.hookable(),
            "--data-dir must not install global integrations pointing at the default daemon"
        );
        let expected_flag = format!("--data-dir \"{}\"", custom_dir.to_string_lossy());
        assert!(
            host.x0x_local_command().contains(&expected_flag),
            "{}",
            host.x0x_local_command()
        );
        assert!(
            host.x0x_command().contains(&expected_flag),
            "{}",
            host.x0x_command()
        );

        let mut daemon = LocalDaemon {
            x0x: host.x0x_command(),
            instance: None,
            api: None,
            data_dir_override: Some(custom_dir),
            format: OutputFormat::Text,
        };
        assert!(!daemon.managed());
        let start_err = daemon.start().await.unwrap_err().to_string();
        assert!(start_err.contains("--data-dir"), "{start_err}");
        let restart_err = daemon.restart().await.unwrap_err().to_string();
        assert!(restart_err.contains("--data-dir"), "{restart_err}");
    }

    #[tokio::test]
    async fn api_override_refuses_to_load_or_send_local_rider_token() {
        let rig = rig(&["claude", "gemini"]).await;
        for label in ["claude", "gemini"] {
            let hdir = rig.host.data_dir.join("harnesses").join(label);
            std::fs::create_dir_all(&hdir).unwrap();
            let state = serde_json::json!({
                "label": label,
                "sub_agent_id": format!("{label}-sub-id"),
                "daemon_agent_id": "daemon-id",
                "group_id": "group-id",
                "token_id": 1,
                "family_id": 1,
                "refresh_seq": 0,
                "expires_at_unix": u64::MAX / 2,
                "groups": ["group-id"],
                "scopes": ["inbox:read", "dm:send"],
                "bin": label
            });
            std::fs::write(hdir.join("state.json"), state.to_string()).unwrap();
            std::fs::write(hdir.join("rider.token"), format!("tok-{label}\n")).unwrap();
        }
        rig.world.lock().unwrap().requests.clear();

        let probe_err = rider_token_works(&rig.host, None, &rig.daemon.url, "claude")
            .await
            .expect_err("rider_token_works must refuse --api mode (daemon_dir = None)")
            .to_string();
        assert!(
            probe_err.contains("--api") && probe_err.contains("local rider token"),
            "unexpected probe error: {probe_err}"
        );

        let send_err = send_test_message(&rig.host, None, &rig.daemon.url, "claude", "gemini")
            .await
            .expect_err("send_test_message must refuse --api mode (daemon_dir = None)")
            .to_string();
        assert!(
            send_err.contains("--api") && send_err.contains("local rider token"),
            "unexpected send error: {send_err}"
        );

        assert!(
            rig.world.lock().unwrap().requests.is_empty(),
            "local rider.token must never be sent to an --api URL"
        );
    }

    #[tokio::test]
    async fn api_override_is_refused_before_any_changes() {
        let mut rig = rig(&["claude", "gemini"]).await;
        rig.host.api = Some(rig.daemon.url.clone());
        rig.world.lock().unwrap().requests.clear();

        let options = Options {
            yes: true,
            ..Options::default()
        };
        let (result, out) = rig.run(&options, &mut Script::default()).await;
        let err = result
            .expect_err("setup must refuse --api before making any changes")
            .to_string();
        assert!(
            err.contains("--api") && err.contains("local rider token"),
            "unexpected error: {err}"
        );
        assert!(out.is_empty(), "expected no progress output, got: {out}");
        assert!(
            !rig.host.user_key.exists(),
            "setup must not create user.key when refusing --api"
        );
        assert!(
            !rig.host.data_dir.join("harnesses").exists(),
            "setup must not enrol agents when refusing --api"
        );
        assert!(
            rig.world.lock().unwrap().requests.is_empty(),
            "setup must not send any daemon requests when refusing --api"
        );
    }
}
