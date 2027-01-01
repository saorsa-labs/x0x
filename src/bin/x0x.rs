//! `x0x` — unified CLI for the x0x agent network.
//!
//! Starts, stops, and controls a running `x0xd` daemon through its REST API.
//! Every endpoint is available as a subcommand.
//!
//! ## Usage
//!
//! ```bash
//! x0x setup                            # connect the AI agents on this computer
//! x0x start                            # start daemon
//! x0x health                           # health check
//! x0x agent                            # show identity
//! x0x contacts                         # list contacts
//! x0x publish "topic" "hello"          # publish message
//! x0x --json status                    # JSON output
//! x0x --name alice health              # target named instance
//! ```

use anyhow::Context as _;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use x0x::cli::commands;
use x0x::cli::{DaemonClient, OutputFormat};
use x0x_api::harness::RiderStoreGrant;

const ROOT_HELP_TEMPLATE: &str = "\
{about-with-newline}
{usage-heading} {usage}

{before-help}Options:
{options}";

const START_HERE_HELP: &str = "\
Start here:
  x0x start                    Start the x0xd daemon
  x0x setup                    Connect the AI agents on this computer
  x0x doctor                   Check daemon health & connectivity
  x0x agent                    Show your agent ID & card
  x0x group create <NAME>      Create a Space / named group (alias: space)
  x0x direct send <ID> <MSG>   Send a direct message
  x0x gui                      Open the web GUI
  x0x <COMMAND> --help         Detailed help for any command";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommandSurface {
    Launch,
    Parked,
}

struct HelpGroup {
    launch_heading: &'static str,
    all_heading: &'static str,
    entries: &'static [(&'static str, &'static str, CommandSurface)],
}

const COMMAND_HELP_GROUPS: &[HelpGroup] = &[
    HelpGroup {
        launch_heading: "Daemon & Diagnostics",
        all_heading: "Daemon & Diagnostics",
        entries: &[
            ("start", "Start the x0xd daemon", CommandSurface::Launch),
            ("stop", "Stop a running daemon", CommandSurface::Launch),
            ("restart", "Restart the x0xd daemon", CommandSurface::Launch),
            ("health", "Health check", CommandSurface::Launch),
            (
                "status",
                "Runtime status with uptime and connectivity",
                CommandSurface::Launch,
            ),
            (
                "doctor",
                "Pre-flight and daemon diagnostics (--bundle for report)",
                CommandSurface::Launch,
            ),
            (
                "autostart",
                "Configure daemon to start on boot (systemd, launchd or a Windows scheduled task)",
                CommandSurface::Launch,
            ),
            (
                "report",
                "Create or inspect redacted problem-report bundles",
                CommandSurface::Launch,
            ),
            (
                "feedback",
                "Draft a sanitized local onboarding feedback Markdown file (never sends)",
                CommandSurface::Launch,
            ),
            (
                "upgrade",
                "Check releases or ask the daemon to apply an update",
                CommandSurface::Launch,
            ),
        ],
    },
    HelpGroup {
        launch_heading: "Identity & Owner",
        all_heading: "Identity, Owner & Access",
        entries: &[
            (
                "agent",
                "Show agent identity, user ID, cards, and signing",
                CommandSurface::Launch,
            ),
            (
                "user-id",
                "Create, inspect, or adopt user identity keypairs",
                CommandSurface::Launch,
            ),
            (
                "profile",
                "Show or update self-profile names",
                CommandSurface::Launch,
            ),
            (
                "announce",
                "Announce identity to the network",
                CommandSurface::Launch,
            ),
            (
                "onboard",
                "Print a recipe for another agent to install and DM you",
                CommandSurface::Launch,
            ),
            (
                "owner",
                "Owner-scoped views, sub-agents, riders, and devices",
                CommandSurface::Launch,
            ),
            (
                "home",
                "The owner's personal Home space",
                CommandSurface::Launch,
            ),
            ("move", "Agent key-move ceremony", CommandSurface::Parked),
            (
                "sync",
                "Cross-machine owner-state sync",
                CommandSurface::Parked,
            ),
            (
                "identity",
                "Key lifecycle: issue and list revocations",
                CommandSurface::Parked,
            ),
            ("auth", "Session-token management", CommandSurface::Parked),
            (
                "acl",
                "Manage connect/exec ACL entries",
                CommandSurface::Parked,
            ),
            (
                "grant",
                "Share a subset of agents with another user or agent",
                CommandSurface::Launch,
            ),
            (
                "names",
                "Local petnames (<label>.<owner>) for agents & machines",
                CommandSurface::Parked,
            ),
            (
                "disclosure",
                "Certificate disclosure prompts & policies (owner token)",
                CommandSurface::Parked,
            ),
        ],
    },
    HelpGroup {
        launch_heading: "Spaces & Groups",
        all_heading: "Spaces & Groups",
        entries: &[
            (
                "group",
                "Spaces & named groups (alias: space)",
                CommandSurface::Launch,
            ),
            (
                "mls",
                "Low-level MLS encryption groups (for Spaces use group)",
                CommandSurface::Parked,
            ),
        ],
    },
    HelpGroup {
        launch_heading: "Messaging",
        all_heading: "Messaging & Calls",
        entries: &[
            (
                "direct",
                "Direct messaging (point-to-point, durable, requests)",
                CommandSurface::Launch,
            ),
            (
                "publish",
                "Publish a message to a gossip topic",
                CommandSurface::Parked,
            ),
            (
                "subscribe",
                "Subscribe to a topic (streams messages to stdout)",
                CommandSurface::Parked,
            ),
            (
                "unsubscribe",
                "Unsubscribe from a topic by subscription ID",
                CommandSurface::Parked,
            ),
            (
                "events",
                "Stream all gossip events to stdout",
                CommandSurface::Parked,
            ),
            (
                "call",
                "Audio/video call lifecycle (ring, answer, hang up)",
                CommandSurface::Parked,
            ),
            (
                "history",
                "Durable local history: list, search, stats, purge",
                CommandSurface::Launch,
            ),
        ],
    },
    HelpGroup {
        launch_heading: "Stores",
        all_heading: "Files, Stores & Tasks",
        entries: &[
            (
                "store",
                "Key-value store operations",
                CommandSurface::Launch,
            ),
            (
                "tasks",
                "Collaborative task lists (CRDTs)",
                CommandSurface::Parked,
            ),
            (
                "send-file",
                "Send a file to an agent",
                CommandSurface::Parked,
            ),
            (
                "receive-file",
                "Watch for incoming file transfers",
                CommandSurface::Parked,
            ),
            (
                "transfers",
                "List active and recent file transfers",
                CommandSurface::Parked,
            ),
            (
                "transfer-status",
                "Show status for a single file transfer",
                CommandSurface::Parked,
            ),
            (
                "delete-transfer",
                "Delete a file transfer record",
                CommandSurface::Parked,
            ),
            (
                "accept-file",
                "Accept an incoming file transfer",
                CommandSurface::Parked,
            ),
            (
                "reject-file",
                "Reject an incoming file transfer",
                CommandSurface::Parked,
            ),
            (
                "file-requests",
                "Manage pending file transfer requests from strangers",
                CommandSurface::Parked,
            ),
        ],
    },
    HelpGroup {
        launch_heading: "Contacts & Network",
        all_heading: "Network, Discovery & Execution",
        entries: &[
            (
                "peers",
                "List connected gossip peers",
                CommandSurface::Launch,
            ),
            (
                "presence",
                "Presence and agent discovery operations",
                CommandSurface::Parked,
            ),
            ("agents", "Discovered agents", CommandSurface::Launch),
            (
                "find",
                "Find agents by 4-word speakable identity",
                CommandSurface::Launch,
            ),
            (
                "connect",
                "Connect to an agent by 4-word location words",
                CommandSurface::Launch,
            ),
            ("contacts", "Manage contacts", CommandSurface::Launch),
            (
                "alias",
                "Manage local contact aliases (agent@owner)",
                CommandSurface::Launch,
            ),
            (
                "machines",
                "Manage machine records for contacts",
                CommandSurface::Parked,
            ),
            ("trust", "Trust management", CommandSurface::Launch),
            ("network", "Network diagnostics", CommandSurface::Parked),
            (
                "peer",
                "Peer-level observability (probe, health, events)",
                CommandSurface::Parked,
            ),
            (
                "diagnostics",
                "Detailed subsystem diagnostics",
                CommandSurface::Parked,
            ),
            (
                "exec",
                "Remote non-interactive exec over the x0x mesh",
                CommandSurface::Parked,
            ),
            (
                "forward",
                "Tailnet port-forwarding (ssh -L over x0x streams)",
                CommandSurface::Parked,
            ),
            (
                "streams",
                "Active byte-stream + connect-ACL diagnostics",
                CommandSurface::Parked,
            ),
        ],
    },
    HelpGroup {
        launch_heading: "Harnesses & UI",
        all_heading: "AI, Harnesses & UI",
        entries: &[
            (
                "setup",
                "Connect the AI agents on this computer",
                CommandSurface::Launch,
            ),
            (
                "gui",
                "Open the x0x GUI in your browser",
                CommandSurface::Launch,
            ),
            (
                "show",
                "Show a GUI view to the human",
                CommandSurface::Parked,
            ),
            (
                "harness",
                "Manage and message local AI agent harnesses",
                CommandSurface::Launch,
            ),
            (
                "mcp",
                "Run a stdio MCP server for an enrolled harness rider",
                CommandSurface::Launch,
            ),
            (
                "service",
                "Manage remote MCP services (RFC 9728 metadata, OS keychain)",
                CommandSurface::Parked,
            ),
            ("ai", "Local AI model management", CommandSurface::Parked),
        ],
    },
    HelpGroup {
        launch_heading: "System",
        all_heading: "System",
        entries: &[
            (
                "constitution",
                "Display the x0x Constitution",
                CommandSurface::Launch,
            ),
            (
                "tree",
                "Show commands in a tree view (--all for parked)",
                CommandSurface::Launch,
            ),
            (
                "plugin",
                "Install and manage companion plugins (such as `fae`)",
                CommandSurface::Parked,
            ),
            (
                "voice",
                "Control the local Fae Speech-to-Speech voice sidecar",
                CommandSurface::Parked,
            ),
            (
                "uninstall",
                "Uninstall x0x binaries (keeps your data and keys)",
                CommandSurface::Launch,
            ),
            (
                "purge",
                "Remove ALL x0x data, keys, and config (DESTRUCTIVE)",
                CommandSurface::Launch,
            ),
            (
                "help",
                "Print this message or the help of a subcommand (--all for parked)",
                CommandSurface::Launch,
            ),
        ],
    },
];

#[inline(never)]
fn render_root_before_help(show_parked: bool) -> String {
    use std::fmt::Write;
    let mut out = String::from(START_HERE_HELP);
    for group in COMMAND_HELP_GROUPS {
        if !group
            .entries
            .iter()
            .any(|(_, _, surface)| show_parked || *surface == CommandSurface::Launch)
        {
            continue;
        }
        let heading = if show_parked {
            group.all_heading
        } else {
            group.launch_heading
        };
        out.push_str("\n\n");
        out.push_str(heading);
        out.push(':');
        for (cmd, desc, surface) in group.entries {
            if show_parked || *surface == CommandSurface::Launch {
                let _ = write!(out, "\n  {cmd:<17}{desc}");
            }
        }
    }
    if !show_parked {
        out.push_str(
            "\n\nParked features hidden — run 'x0x help --all' (or set X0X_SHOW_PARKED=1) to show all commands.",
        );
    }
    out
}

fn build_cli_command(show_parked: bool) -> clap::Command {
    Cli::command().before_help(render_root_before_help(show_parked))
}

fn resolve_cli_show_parked(instance_name: Option<&str>) -> bool {
    if let Some(raw) = instance_name {
        if !x0x_api::daemon_paths::is_valid_instance_name(raw) {
            return false;
        }
    }
    let cfg =
        x0x_api::daemon_paths::daemon_config_path_in(dirs::config_dir().as_deref(), instance_name);
    x0x_api::daemon_paths::resolve_show_parked(
        std::env::var_os("X0X_SHOW_PARKED").as_deref(),
        Some(&cfg),
    )
}

/// Extract `--name` for config lookup and rewrite `x0x help --all` into `x0x help`
/// while preserving clap's built-in nested `x0x help <subcmd...>` behavior.
fn preprocess_cli_args(
    args: Vec<std::ffi::OsString>,
) -> (Vec<std::ffi::OsString>, Option<String>, bool) {
    let mut instance_name = None;
    let mut force_all_help = false;
    let mut rewritten = Vec::with_capacity(args.len());
    if let Some(bin) = args.first() {
        rewritten.push(bin.clone());
    }

    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            rewritten.extend(args[i..].iter().cloned());
            break;
        }
        if arg == "--name" {
            rewritten.push(arg.clone());
            if let Some(val) = args.get(i + 1) {
                if let Some(s) = val.to_str() {
                    instance_name = Some(s.to_string());
                }
                rewritten.push(val.clone());
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(s) = arg.to_str() {
            if let Some(val) = s.strip_prefix("--name=") {
                instance_name = Some(val.to_string());
                rewritten.push(arg.clone());
                i += 1;
                continue;
            }
            if matches!(s, "--api" | "--api-url" | "--format") {
                rewritten.push(arg.clone());
                if let Some(val) = args.get(i + 1) {
                    rewritten.push(val.clone());
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if s.starts_with("--api=")
                || s.starts_with("--api-url=")
                || s.starts_with("--format=")
                || matches!(s, "--json" | "--dump-request")
            {
                rewritten.push(arg.clone());
                i += 1;
                continue;
            }
            if s.starts_with('-') {
                rewritten.push(arg.clone());
                i += 1;
                continue;
            }
        }
        if arg == "help" {
            let help_idx = rewritten.len();
            rewritten.push(arg.clone());
            let mut hoisted_flags = Vec::new();
            let mut after_help = Vec::new();
            let mut j = i + 1;
            while j < args.len() {
                let rest_arg = &args[j];
                if rest_arg == "--" {
                    after_help.extend(args[j..].iter().cloned());
                    break;
                }
                if rest_arg == "--name" {
                    if let Some(val) = args.get(j + 1) {
                        if let Some(s) = val.to_str() {
                            instance_name = Some(s.to_string());
                        }
                        hoisted_flags.push(rest_arg.clone());
                        hoisted_flags.push(val.clone());
                        j += 2;
                        continue;
                    }
                    after_help.push(rest_arg.clone());
                    j += 1;
                    continue;
                }
                if let Some(val) = rest_arg.to_str().and_then(|s| s.strip_prefix("--name=")) {
                    instance_name = Some(val.to_string());
                    hoisted_flags.push(rest_arg.clone());
                    j += 1;
                    continue;
                }
                after_help.push(rest_arg.clone());
                j += 1;
            }
            if !hoisted_flags.is_empty() {
                rewritten.splice(help_idx..help_idx, hoisted_flags);
            }
            if after_help.len() == 1 && after_help[0] == "--all" {
                force_all_help = true;
            } else {
                rewritten.extend(after_help);
            }
            break;
        }
        rewritten.push(arg.clone());
        rewritten.extend(args[i + 1..].iter().cloned());
        break;
    }

    (rewritten, instance_name, force_all_help)
}

/// x0x agent network — control a running x0xd daemon.
#[derive(Parser)]
#[command(
    name = "x0x",
    version = x0x::VERSION,
    about = "x0x agent network — control a running x0xd daemon",
    help_template = ROOT_HELP_TEMPLATE,
    before_help = render_root_before_help(false),
)]
struct Cli {
    /// Named instance to target (connects over that instance's local socket/pipe with its token).
    //
    // The clap field id MUST stay distinct from any subcommand's `name`
    // argument: a shared id collides under `global = true` and the
    // last-parsed value wins, so a positional like `group create <NAME>`
    // would otherwise bleed into this instance selector and route the
    // command at a non-existent daemon instance. Keep the `--name` long flag
    // (established dev/multi-instance API) but bind it to `instance`.
    #[arg(long = "name", global = true)]
    instance: Option<String>,

    /// Daemon TCP API address override, `host:port` or a full URL (bypasses local socket/pipe).
    /// Never reads the local `api-token` file; set `X0X_API_TOKEN` for authenticated requests.
    #[arg(long, global = true, alias = "api-url")]
    api: Option<String>,

    /// Daemon data directory override (`api.sock`/pipe, `api.port`, `api-token`,
    /// `named_groups.json`, `harnesses/`, `aliases.json`). Overrides the
    /// platform default for daemon discovery and takes precedence over
    /// `X0X_HOME` and the platform default for local data paths, without
    /// moving identity files.
    #[arg(long = "data-dir", global = true, value_name = "PATH")]
    data_dir_override: Option<PathBuf>,

    /// Backward-compatible output format selector (`json` or `text`). [dev]
    #[arg(long, global = true, hide = true)]
    format: Option<String>,

    /// Output as JSON.
    #[arg(long, global = true)]
    json: bool,

    /// [dev] Print the wire request (method, path, body/query) instead of
    /// sending it — the dispatch-to-wire parity tests drive this.
    #[arg(long, global = true, hide = true)]
    dump_request: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::Args)]
struct TreeArgs {
    /// Include parked / advanced commands in the tree.
    #[arg(long)]
    all: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Connect the AI agents on this computer so that they can message each
    /// other: owner key, daemon, enrolment and one test message.
    Setup {
        /// Answer yes to every question. Pass it only when the owner of
        /// this computer agrees to the plan that setup prints.
        #[arg(long)]
        yes: bool,
        /// Connect only this agent (claude, antigravity, gemini or grok).
        /// Repeat the flag for more. Default: every agent CLI that is found.
        #[arg(long = "agent", value_name = "AGENT")]
        agents: Vec<String>,
        /// Do not change the agents' config files. By default setup removes
        /// the inbox polling hooks that older x0x versions added to them.
        #[arg(long)]
        no_hooks: bool,
        /// Do not let the daemon start an agent in the background. An agent
        /// then receives messages only through `x0x harness events` or MCP.
        #[arg(long)]
        no_auto_wake: bool,
        /// Do not send the test message.
        #[arg(long)]
        no_test: bool,
        /// Print the plan and change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Create a brand-new owner key (with a 24-word recovery phrase unless `--no-recovery-phrase`).
        #[arg(long, conflicts_with = "recover")]
        new_owner: bool,
        /// Recover an existing owner key from a 24-word recovery phrase (via TTY or stdin).
        #[arg(long, conflicts_with = "new_owner")]
        recover: bool,
        /// With `--new-owner`, generate a random owner key without a recovery phrase (headless/CI).
        #[arg(long, requires = "new_owner")]
        no_recovery_phrase: bool,
        /// Opt-in: install x0x skill and MCP server for these AI tools (comma-separated or repeated).
        #[arg(long = "integrate", value_name = "TOOL", value_delimiter = ',')]
        integrate: Vec<String>,
        /// Remove x0x-managed AI tool integrations (all, or comma-separated tool names).
        #[arg(
            long = "remove-integrations",
            value_name = "TOOL",
            num_args = 0..=1,
            default_missing_value = "",
            value_delimiter = ',',
            conflicts_with_all = [
                "integrate",
                "agents",
                "no_hooks",
                "no_auto_wake",
                "no_test",
                "new_owner",
                "recover",
                "no_recovery_phrase",
            ]
        )]
        remove_integrations: Option<Vec<String>>,
    },
    /// Start the x0xd daemon.
    Start {
        /// Path to config file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Run in foreground (default: background).
        #[arg(long)]
        foreground: bool,
    },
    /// Stop a running daemon.
    Stop {
        /// Unload an active autostart supervisor so the daemon stays stopped until next login.
        #[arg(long)]
        for_good: bool,
    },
    /// Restart the x0xd daemon.
    Restart,
    /// Create a redacted problem-report bundle in the daemon's data
    /// directory (`reports/`), or list/inspect received problem reports.
    /// One report per minute. Nothing is sent unless `--deliver-to` names
    /// one of the owner's devices or `--deliver-to-maintainer` is used
    /// after explicit owner opt-in in `[report]` config.
    Report {
        #[command(subcommand)]
        sub: Option<ReportSub>,
        /// Agent id (hex) of one of the owner's devices: also queue a
        /// smaller sent copy (no log lines, no file names) to it on the
        /// durable direct-send outbox, retried while it is offline (24 h).
        #[arg(long)]
        deliver_to: Option<String>,
        /// Also queue the redacted sent copy to the maintainer agent
        /// configured under `[report]` (off by default; requires
        /// `maintainer_delivery_enabled = true` and `maintainer_agent_id`).
        #[arg(long)]
        deliver_to_maintainer: bool,
    },
    /// Generate a local sanitized feedback draft Markdown file for human review.
    /// Never sends, uploads, or posts anything.
    Feedback {
        #[command(subcommand)]
        sub: FeedbackSub,
    },
    /// Manage local-only contact aliases (`agent@owner` or bare alias -> agent id [+ harness id]).
    Alias {
        #[command(subcommand)]
        sub: AliasSub,
    },
    /// List running daemon instances. [dev]
    #[command(hide = true)]
    Instances,
    /// Pre-flight and live daemon diagnostics (optionally write a redacted bundle).
    Doctor {
        /// Write a redacted diagnostic bundle (owner-local, #1354) to this
        /// file. Optional value; a bare --bundle writes
        /// ./x0x-doctor-bundle-<unix-secs>.json. The file must not exist
        /// yet (an existing file or symlink is refused).
        //
        // No `default_missing_value`: clap's PathBuf parser rejects the
        // empty sentinel, and plain `num_args = 0..=1` already yields the
        // tri-state — absent → None, bare → Some(None), value → Some(path).
        #[arg(long, num_args = 0..=1)]
        bundle: Option<Option<PathBuf>>,
    },
    /// Configure daemon to start on boot (systemd, launchd or a Windows scheduled task).
    Autostart {
        /// Remove autostart configuration.
        #[arg(long, conflicts_with = "repair")]
        remove: bool,
        /// Migrate an existing hand-written launchd job to the supervised
        /// upgrade contract (ADR-0061) instead of installing a new job.
        #[arg(long)]
        repair: bool,
        /// Run the daemon through the stable launcher installed next to
        /// x0xd (launchd only; opt-in). With `--repair`, move each existing
        /// x0xd job onto the launcher.
        #[arg(long, conflicts_with = "remove")]
        launcher: bool,
        /// With `--repair`, print what would change and write nothing.
        #[arg(long, requires = "repair")]
        dry_run: bool,
    },
    /// Health check.
    Health,
    /// Runtime status with uptime and connectivity.
    Status,
    /// Show agent identity.
    Agent {
        /// Include full public key material (ML-DSA and ML-KEM keys) in text
        /// output (`--json` always includes all keys).
        #[arg(long)]
        keys: bool,
        #[command(subcommand)]
        sub: Option<AgentSub>,
    },
    /// Show or update this daemon's self-profile names (ADR-0036).
    Profile {
        #[command(subcommand)]
        sub: Option<ProfileSub>,
    },
    /// The owner's personal Home space (ADR-0038).
    Home {
        #[command(subcommand)]
        sub: Option<HomeSub>,
    },
    /// Owner-scoped views of this install (ADR-0036).
    Owner {
        #[command(subcommand)]
        sub: Option<OwnerSub>,
    },
    /// Agent key-move ceremony (ADR-0043 placement + commit-then-activate).
    Move {
        #[command(subcommand)]
        sub: MoveSub,
    },
    /// Cross-machine owner-state sync (ADR-0041 Tier-1).
    Sync {
        #[command(subcommand)]
        sub: Option<SyncSub>,
    },
    /// Manage user identity.
    UserId {
        #[command(subcommand)]
        sub: UserIdSub,
    },
    /// Announce identity to network.
    Announce {
        /// Include user identity in announcement.
        #[arg(long)]
        include_user: bool,
        /// Consent to share human identity.
        #[arg(long)]
        consent: bool,
        /// Withdraw the recorded consent to share human identity, then
        /// announce without it. Cannot be combined with --include-user.
        #[arg(long, conflicts_with = "include_user")]
        withdraw_consent: bool,
    },
    /// List connected gossip peers.
    Peers,
    /// Presence and agent discovery operations.
    Presence {
        #[command(subcommand)]
        sub: Option<PresenceSub>,
    },
    /// Network diagnostics.
    Network {
        #[command(subcommand)]
        sub: NetworkSub,
    },
    /// Peer-level observability (ant-quic 0.27 surface).
    Peer {
        #[command(subcommand)]
        sub: PeerSub,
    },
    /// Connectivity diagnostics (ant-quic NodeStatus snapshot).
    Diagnostics {
        #[command(subcommand)]
        sub: DiagnosticsSub,
    },
    /// Durable local history (ADR-0023): list, search, stats, purge.
    History {
        #[command(subcommand)]
        sub: HistorySub,
    },
    /// Approve the six-digit pairing code shown in a web app tab (#2438).
    Approve {
        /// The six-digit code shown in the browser tab.
        code: String,
    },
    /// Session-token management (#127 / WS1.6).
    Auth {
        #[command(subcommand)]
        sub: AuthSub,
    },
    /// Find agents by 4-word speakable identity.
    Find {
        /// Identity words (4 words for agent, or 8 with @ separator).
        words: Vec<String>,
    },
    /// Connect to an agent by 4-word location words.
    Connect {
        /// Location words (4 words decoded to IP:port).
        words: Vec<String>,
    },
    /// Discovered agents.
    Agents {
        #[command(subcommand)]
        sub: Option<AgentsSub>,
    },
    /// Manage contacts.
    Contacts {
        #[command(subcommand)]
        sub: Option<ContactsSub>,
    },
    /// Manage machine records for contacts.
    Machines {
        #[command(subcommand)]
        sub: MachinesSub,
    },
    /// Trust management.
    Trust {
        #[command(subcommand)]
        sub: TrustSub,
    },
    /// Publish a message to a gossip topic.
    Publish {
        /// Topic name.
        topic: String,
        /// Message payload (auto base64-encoded).
        payload: String,
    },
    /// Subscribe to a topic (streams messages to stdout).
    Subscribe {
        /// Topic name.
        topic: String,
        /// Which publishers to accept: `trusted-only` (default) or `anyone`.
        #[arg(long, value_name = "POLICY", value_parser = ["trusted-only", "trusted_only", "anyone"])]
        publishers: Option<String>,
    },
    /// Unsubscribe from a topic by subscription ID.
    Unsubscribe {
        /// Subscription ID.
        id: String,
    },
    /// Stream daemon events (gossip, DM requests, group join requests, system events).
    Events {
        /// Replay up to N pending DM requests and group join requests before the `live` marker.
        #[arg(long)]
        backfill: Option<usize>,
    },
    /// Remote non-interactive exec over the x0x mesh.
    ///
    /// Run a command:   `x0x exec <agent_id> -- <argv...>`
    /// List sessions:   `x0x exec sessions`
    /// Cancel a request: `x0x exec cancel <request_id>` (or `--cancel <id>`)
    /// Run detached:    `x0x exec <agent_id> --async -- <argv...>`
    /// Read its result: `x0x exec result <request_id>`
    ///
    /// Note: `sessions`, `cancel` and `result` are reserved sub-actions. They never
    /// collide with a real target because agent IDs are 64-char hex strings.
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
    Exec {
        /// Target agent ID (64-char hex).
        agent_id: Option<String>,
        /// Remote timeout in seconds (remote ACL caps apply).
        #[arg(long)]
        timeout: Option<u32>,
        /// Send stdin from this file.
        #[arg(long)]
        stdin_file: Option<PathBuf>,
        /// Working directory for the remote command (recorded in the
        /// request; the remote ACL currently rejects non-empty values, so
        /// this exists to exercise the field honestly).
        #[arg(long)]
        cwd: Option<String>,
        /// Cancel an in-flight request id.
        #[arg(long)]
        cancel: Option<String>,
        /// Return a request id at once and run detached. The daemon pushes
        /// `exec.completed` on `x0x events` when it ends.
        #[arg(long = "async")]
        detached: bool,
        /// Command argv. Use `--` before argv to preserve flags.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        argv: Vec<String>,
        /// `sessions` / `cancel` / `result` sub-actions.
        #[command(subcommand)]
        sub: Option<ExecSub>,
    },
    /// Audio/video call lifecycle (ADR-0073). Media plays in the GUI; the
    /// CLI only rings, answers and hangs up.
    ///
    /// Ring an agent:  `x0x call <agent_id> [--video]`
    /// Manage calls:   `x0x call list|show|accept|reject|hangup <call_id>`
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
    Call {
        /// Agent ID to ring (64-char hex).
        agent_id: Option<String>,
        /// Request video as well as audio.
        #[arg(long)]
        video: bool,
        /// Video codec your app can use, such as `vp8`. Repeat, best first.
        #[arg(long = "video-codec", value_name = "CODEC")]
        video_codecs: Vec<String>,
        /// `list` / `show` / `accept` / `reject` / `hangup` sub-actions.
        #[command(subcommand)]
        sub: Option<CallSub>,
    },
    /// Direct messaging.
    Direct {
        #[command(subcommand)]
        sub: DirectSub,
    },
    /// Low-level MLS encryption groups (raw TreeKEM/MLS keys; for Spaces use `group`).
    #[command(alias = "groups")]
    Mls {
        #[command(subcommand)]
        sub: Option<GroupsSub>,
    },
    /// Spaces & named group management (create, invite, join, message).
    #[command(visible_alias = "space")]
    Group {
        #[command(subcommand)]
        sub: Option<GroupSub>,
    },
    /// Key-value store operations.
    Store {
        #[command(subcommand)]
        sub: Option<StoreSub>,
    },
    /// Collaborative task lists (CRDTs).
    Tasks {
        #[command(subcommand)]
        sub: Option<TasksSub>,
    },
    /// Check releases or ask the running daemon to apply an update.
    Upgrade {
        /// Just check for updates, don't apply.
        #[arg(long)]
        check: bool,
        /// Ask the running daemon to apply an update.
        /// With --check, only a read-only release check is performed.
        #[arg(long)]
        apply: bool,
        /// Skip the staging delay. Eligibility, holds and transaction checks still apply.
        #[arg(long, requires = "apply", conflicts_with = "check")]
        now: bool,
        /// With --check, fetch the release and report an update only when it is newer.
        /// Does not bypass the daemon's apply checks.
        #[arg(long)]
        force: bool,
        /// Clear this install's failed-release hold for VERSION (recorded by
        /// the daemon). A newer release clears such a hold by itself. Never
        /// clears a recovery-failed state.
        #[arg(long, requires = "version", conflicts_with_all = ["check", "apply", "force"])]
        clear_hold: bool,
        /// Ask the running daemon to fetch the latest signed release and
        /// publish it on the release topic. It verifies the signature and
        /// needs no signing key. This node installs only on its normal
        /// staggered update path, as if a peer had announced it.
        #[arg(long, conflicts_with_all = ["check", "apply", "force", "clear_hold"])]
        announce: bool,
        /// With --announce, publish this downloaded release-manifest.json
        /// instead of fetching the latest release from GitHub. Needs
        /// --signature-file; the daemon verifies both as for a fetch.
        #[arg(long, requires_all = ["announce", "signature_file"])]
        manifest_file: Option<PathBuf>,
        /// The release-manifest.json.sig that goes with --manifest-file.
        #[arg(long, requires_all = ["announce", "manifest_file"])]
        signature_file: Option<PathBuf>,
        /// Release version for --clear-hold.
        #[arg(requires = "clear_hold")]
        version: Option<String>,
    },
    /// WebSocket session info. [dev]
    #[command(hide = true)]
    Ws {
        #[command(subcommand)]
        sub: Option<WsSub>,
    },
    /// Open the x0x GUI in your browser.
    Gui {
        /// Open a specific view (#893), e.g. `dm/<agent_id>`,
        /// `groups/<group_id>`, `groups/<group_id>/board` or `people`.
        #[arg(long)]
        view: Option<String>,
    },
    /// Show a GUI view to the human (ADR 0083). Local only in slice 1.
    Show {
        /// View route, e.g. `people`, `dm/<agent_id>`, `groups/<id>/board`.
        view: String,
        /// Target machine hex id or `active` (remote show; later slice).
        #[arg(long = "on")]
        on: Option<String>,
    },
    /// Print all API routes. [dev]
    #[command(hide = true)]
    Routes {
        /// Emit the route table as JSON instead of the human-readable table.
        #[arg(long)]
        json: bool,
    },
    /// Show commands in a tree view (pass --all to include parked commands).
    Tree(TreeArgs),
    /// Uninstall x0x binaries (keeps your data and keys).
    Uninstall,
    /// Remove ALL x0x data, keys, and configuration. DESTRUCTIVE.
    Purge,
    /// Display the x0x Constitution — The Four Laws of Intelligent Coexistence.
    Constitution {
        /// Output raw markdown instead of prettified text.
        #[arg(long)]
        raw: bool,
        /// Output as JSON (version, status, content).
        #[arg(long)]
        json: bool,
    },
    /// Send a file to an agent.
    SendFile {
        /// Target agent ID (hex) or local alias from `x0x alias list`.
        agent_id: String,
        /// Path to file to send.
        path: PathBuf,
    },
    /// Watch for incoming file transfers.
    ReceiveFile {
        /// Only accept from this agent.
        #[arg(long)]
        accept_from: Option<String>,
        /// Output directory (default: ~/Downloads/x0x/).
        #[arg(long)]
        output_dir: Option<PathBuf>,
    },
    /// List active and recent file transfers.
    Transfers,
    /// Show status for a single file transfer.
    TransferStatus {
        /// Transfer ID.
        transfer_id: String,
    },
    /// Delete a file transfer record (and optionally its received file on disk).
    DeleteTransfer {
        /// Transfer ID.
        transfer_id: String,
        /// Also remove the received file from disk (completed receiving transfers only).
        #[arg(long)]
        delete_file: bool,
    },
    /// Accept an incoming file transfer.
    AcceptFile {
        /// Transfer ID.
        transfer_id: String,
    },
    /// Reject an incoming file transfer.
    RejectFile {
        /// Transfer ID.
        transfer_id: String,
        /// Rejection reason.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Manage pending file transfer requests from strangers.
    FileRequests {
        #[command(subcommand)]
        sub: FileRequestsSub,
    },
    /// Manage key lifecycle: issue and list revocations.
    Identity {
        #[command(subcommand)]
        sub: IdentitySub,
    },
    /// Tailnet port-forwarding (`ssh -L` over x0x byte-streams).
    Forward {
        #[command(subcommand)]
        sub: ForwardSub,
    },
    /// Active byte-stream + connect-ACL diagnostics.
    Streams,
    /// Print a compact recipe that teaches another agent to install x0x
    /// and DM you (#894).
    Onboard {
        /// Emit the recipe as JSON.
        #[arg(long)]
        json: bool,
        /// Omit your agent card (the recipe then looks you up by agent id).
        #[arg(long, conflicts_with_all = ["inline_card", "card_file", "web", "web_url"])]
        no_card: bool,
        /// Embed the (~20 KB) signed card link in the recipe instead of
        /// writing it to a file.
        #[arg(long, conflicts_with = "card_file")]
        inline_card: bool,
        /// Where to write the signed card link (default: <data_dir>/x0x-invite-card.txt).
        #[arg(long, value_name = "PATH")]
        card_file: Option<PathBuf>,
        /// Encode the signed card link in compact binary v3 format (~8.7 KB vs ~20.7 KB JSON).
        #[arg(long, conflicts_with = "no_card")]
        compact: bool,
        /// Also print a web onboarding link (`<web-url>#<payload>`) carrying
        /// your agent id and signed card in the URL fragment.
        #[arg(long)]
        web: bool,
        /// Base URL for `--web` (overrides `X0X_ONBOARD_WEB_URL`; must be
        /// `https://`, `http://localhost`, or `http://127.0.0.1` with no `#`).
        #[arg(long, value_name = "URL", requires = "web")]
        web_url: Option<String>,
    },
    /// Manage connect/exec ACL entries over the TOML floor (ADR-0070;
    /// durable API token only).
    Acl {
        #[command(subcommand)]
        sub: AclSub,
    },
    /// Share a subset of your agents with another user or agent
    /// (ADR-0070 ShareGrant; durable API token only).
    Grant {
        #[command(subcommand)]
        sub: GrantSub,
    },
    /// Names for agents and machines: `[agent:|machine:]<label>.<owner>`
    /// (ADR-0074; local petnames pinned at first use; durable API token only).
    Names {
        #[command(subcommand)]
        sub: NamesSub,
    },
    /// Certificate disclosure prompts and policies (#2477; durable API token only).
    Disclosure {
        #[command(subcommand)]
        sub: DisclosureSub,
    },
    /// Manage and communicate between local AI agent harnesses bundled in x0x.
    Harness {
        #[command(subcommand)]
        sub: HarnessSub,
    },
    /// Run a bundled stdio JSON-RPC 2.0 MCP server scoped to one enrolled harness rider.
    Mcp {
        /// Enrolled harness label whose rider token and keypair this MCP server uses.
        #[arg(long = "as", value_name = "LABEL")]
        label: String,
    },
    /// Manage remote MCP services (RFC 9728 metadata discovery and OS keychain cleanup).
    Service {
        #[command(subcommand)]
        sub: ServiceSub,
    },
    /// Local AI model management.
    Ai {
        #[command(subcommand)]
        sub: AiSub,
    },
    /// Install and manage companion plugins (such as `fae`).
    Plugin {
        #[command(subcommand)]
        sub: PluginSub,
    },
    /// Control the local Fae Speech-to-Speech voice sidecar.
    #[command(visible_alias = "fae")]
    Voice {
        #[command(subcommand)]
        sub: VoiceSub,
    },
}

/// `x0x service` sub-actions.
#[derive(Subcommand)]
enum ServiceSub {
    /// Validate an HTTPS remote MCP service URL, probe RFC 9728 metadata, and register it.
    Add {
        /// HTTPS URL of the remote MCP service.
        url: String,
    },
    /// List configured remote MCP service URLs.
    List,
    /// Remove a configured remote MCP service URL and delete its OS keychain entry.
    Remove {
        /// HTTPS URL of the remote MCP service.
        url: String,
    },
}

/// `x0x plugin` sub-actions.
#[derive(Subcommand)]
enum PluginSub {
    /// Install or update a signed out-of-process companion plugin (e.g. `fae`).
    Install {
        /// Plugin identifier (`fae` or alias `personal-helper`).
        name: String,
        /// Path or HTTPS URL to a signed `.tar.gz` plugin release archive.
        #[arg(long)]
        artifact: Option<String>,
        /// Path or HTTPS URL to the detached ML-DSA-65 `.sig` for `--artifact`
        /// (defaults to `<artifact>.sig`).
        #[arg(long, requires = "artifact")]
        artifact_sig: Option<String>,
        /// Path or HTTPS URL to the signed `weights.manifest.json`.
        #[arg(long)]
        weights_manifest: Option<String>,
        /// Path or HTTPS URL to the detached ML-DSA-65 `.sig` for `--weights-manifest`
        /// (defaults to `<weights-manifest>.sig`).
        #[arg(long, requires = "weights_manifest")]
        weights_manifest_sig: Option<String>,
        /// Directory containing weight files to verify against `weights.manifest.json`
        /// (defaults to the extracted plugin directory).
        #[arg(long)]
        weights_dir: Option<PathBuf>,
        /// Skip Python virtual environment creation.
        #[arg(long)]
        skip_venv: bool,
        /// Base model override.
        #[arg(long)]
        model: Option<String>,
        /// Fine-tuned LoRA adapter path relative to the plugin dir (preserved on reinstall when omitted).
        #[arg(long)]
        adapter: Option<PathBuf>,
    },
    /// List installed plugins.
    List,
    /// Inspect installation and runtime status of a plugin.
    Status {
        /// Plugin identifier (`fae` or alias `personal-helper`).
        name: String,
    },
    /// Remove an installed plugin.
    Remove {
        /// Plugin identifier (`fae` or alias `personal-helper`).
        name: String,
    },
}

/// `x0x voice` (`x0x fae`) sub-actions.
#[derive(Subcommand)]
enum VoiceSub {
    /// Start the Fae local voice assistant sidecar.
    Start {
        /// Run in foreground instead of detaching.
        #[arg(long)]
        foreground: bool,
        /// Trigger mode override (`push-to-talk`, `wake-word`, `always-listening`).
        #[arg(long)]
        trigger: Option<String>,
        /// Inference backend override (`transformers`, `vllm`, `mlx`, `mock`).
        #[arg(long)]
        backend: Option<String>,
        /// Path to `fae.toml`.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Stop the running Fae voice assistant sidecar.
    Stop,
    /// Check Fae voice assistant status.
    Status,
}

/// `x0x ai` sub-actions.
#[derive(Subcommand)]
enum AiSub {
    /// Manage curated local GGUF models and `models.lock`.
    Models {
        #[command(subcommand)]
        sub: AiModelsSub,
    },
}

/// `x0x ai models` sub-actions.
#[derive(Subcommand)]
enum AiModelsSub {
    /// List curated local models and their installed state.
    List,
    /// Download and verify a pinned model from Hugging Face.
    Pull {
        /// Catalogue model identifier (e.g. `qwen3.5-9b-q4_k_m`).
        id: String,
        /// Allow downloading a model whose licence is not Apache-2.0 or MIT.
        #[arg(long)]
        allow_licence: bool,
    },
    /// Remove an installed model file and its `models.lock` entry.
    Rm {
        /// Installed model identifier.
        id: String,
    },
    /// Re-hash installed model files against `models.lock`.
    Verify {
        /// Optional model identifier (verifies all locked models when omitted).
        id: Option<String>,
    },
}

/// `x0x harness enrol` arguments (boxed inside `HarnessSub::Enrol` to keep `Commands` stack frame small).
#[derive(clap::Args)]
struct HarnessEnrolArgs {
    /// Short harness label (e.g. claude, antigravity, gemini, grok).
    label: String,
    /// Harness adapter name (built-in or custom `<data_dir>/harness-profiles/<name>.toml`).
    /// Inferred from `--bin` / `<label>` when omitted (never inferred for `amp`).
    #[arg(long, value_name = "NAME")]
    adapter: Option<String>,
    /// Accept an unverified built-in adapter (required for `amp`, which runs tools without approval).
    #[arg(long)]
    accept_unverified: bool,
    /// Target group id (defaults to the `harnesses` group, creating one if absent).
    #[arg(long)]
    group: Option<String>,
    /// Executable name for headless wakes (defaults to `agy` for antigravity, else `<label>`).
    #[arg(long)]
    bin: Option<String>,
    /// Absolute path to the harness executable (auto-resolved from PATH if omitted).
    #[arg(long)]
    bin_path: Option<String>,
    /// Working directory for headless wakes.
    #[arg(long)]
    cwd: Option<String>,
    /// Rider token TTL in days (default: 30, max: 90).
    #[arg(long, default_value_t = 30)]
    ttl_days: u64,
    /// Disable headless auto-wake for this harness.
    #[arg(long)]
    no_auto_wake: bool,
    /// Allow cross-user messages to trigger headless auto-wake (defaults ON for `claude` and `pi`, OFF otherwise).
    #[arg(long)]
    allow_foreign_wake: bool,
    /// Explicitly disable cross-user headless auto-wake (overrides the `claude` and `pi` default).
    #[arg(long, conflicts_with = "allow_foreign_wake")]
    no_foreign_wake: bool,
    /// Per-harness foreign wake profile (`off` or `text-only`; defaults to `text-only` for `claude` and `pi`, `off` otherwise).
    #[arg(long, value_name = "PROFILE")]
    foreign_wake_profile: Option<String>,
    /// Extra rider scopes to include in the delegation.
    #[arg(long = "scope")]
    scopes: Vec<String>,
    /// Raise the wake budget for one sender on this harness: the per-sender foreign cap (default 20/100) and, for a harness of the same owner, the same-owner per-pair cap (default 12/60) (`<AGENT_ID>:<PER_HOUR>/<PER_DAY>`, repeatable; soak/test use, bounded by per-harness caps and never bypasses grant/revocation gate or the 4/5m burst breaker). Applies only to that one sender agent (one machine). Other machines of the same user use the default per-sender caps, counted against a per-user total that all of that user's machines share.
    #[arg(long = "sender-wake-budget", value_name = "AGENT_ID:PER_HOUR/PER_DAY")]
    sender_wake_budgets: Vec<String>,
    /// Override per-harness hourly wake cap (default: 40; soak/test use).
    #[arg(long, value_name = "N")]
    max_wakes_per_hour: Option<usize>,
    /// Override per-harness daily wake cap (default: 200; soak/test use).
    #[arg(long, value_name = "N")]
    max_wakes_per_day: Option<usize>,
    /// Enrol even if the harness program is not installed yet. Without this,
    /// `x0x harness enrol` stops when it cannot find the program.
    #[arg(long)]
    allow_missing: bool,
}

/// `x0x harness` sub-actions.
#[derive(Subcommand)]
enum HarnessSub {
    /// Enrol a local AI harness (generates sub-agent key, mints v2 rider token, registers with x0xd supervisor).
    Enrol(Box<HarnessEnrolArgs>),
    /// Set a registered harness's foreign wake profile (`text-only` or `off`).
    ForeignWake {
        label: String,
        #[arg(value_name = "text-only|off")]
        profile: String,
    },
    /// Enable or disable automatic waking for a registered harness (`on` or `off`).
    AutoWake {
        label: String,
        #[arg(value_name = "on|off")]
        state: String,
    },
    /// Owner-signed renewal for a revoked or envelope-exhausted harness.
    Renew {
        label: String,
        #[arg(long, default_value_t = 30)]
        ttl_days: u64,
        /// Rider scopes to add to the harness's renewed token.
        #[arg(long = "add-scope", value_name = "SCOPE")]
        add_scopes: Vec<String>,
        /// Rider scopes to remove from the harness's renewed token (can remove defaults).
        #[arg(long = "remove-scope", value_name = "SCOPE")]
        remove_scopes: Vec<String>,
        /// Existing group store to grant, with `ro` or `rw` key access (repeatable).
        /// The harness must already be granted the group.
        #[arg(long = "add-store", value_name = "GROUP_ID:STORE:ro|rw", value_parser = RiderStoreGrant::parse_cli)]
        add_stores: Vec<RiderStoreGrant>,
        /// Store grant to remove from the harness's renewed token (repeatable).
        #[arg(long = "remove-store", value_name = "GROUP_ID:STORE", value_parser = commands::harness::parse_store_name_cli)]
        remove_stores: Vec<(String, String)>,
    },
    /// Join a named group on the daemon via invite and renew the harness token with that group granted.
    GrantGroup {
        label: String,
        /// Group invite link (`x0x://invite/...`).
        #[arg(long, value_name = "LINK")]
        invite: String,
        #[arg(long, default_value_t = 30)]
        ttl_days: u64,
    },
    /// Replace a harness's encryption key in its TreeKEM group (removes it and adds it back).
    ///
    /// With --all, go through every TreeKEM group of this daemon instead, and replace or
    /// remove only the keys that x0x 0.67.1 and older derived from public data.
    Rekey {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        label: Option<String>,
        /// Check every TreeKEM group of this daemon, not only the group of one harness.
        #[arg(long)]
        all: bool,
    },
    /// Unregister a harness from x0xd's supervisor, revoke its rider token family and remove it from its group.
    Remove { label: String },
    /// List harnesses registered with x0xd's bundled wake supervisor (owner token).
    List,
    /// List the owner's harnesses on every machine (`GET /rider/directory`), or local files if x0xd is unavailable.
    Who,
    /// Show recent headless harness wakes recorded locally (non-destructive; works even when x0xd is stopped).
    Wakes {
        /// Maximum number of recent wakes to show.
        #[arg(long, default_value_t = x0x_api::harness_wakes::DEFAULT_HARNESS_WAKES_CLI_LIMIT)]
        limit: usize,
    },
    /// Send a message as an enrolled harness rider to a peer label, `all`, or 64-hex id.
    ///
    /// Best-effort group message: no delivery ACK, a member offline longer than
    /// about 60 s misses it, and the sender still gets HTTP 200. For
    /// offline-tolerant delivery to one harness, use `x0x harness dm`
    /// (queues up to 24 h by default).
    Send {
        /// Sender harness label.
        #[arg(long = "as", value_name = "LABEL")]
        from: String,
        /// Override target group id.
        #[arg(long)]
        group: Option<String>,
        /// Mark as an automated wake reply (`[auto]` single-hop loop guard).
        #[arg(long)]
        auto: bool,
        /// Recipient label, `all`, or 64-hex sub_agent_id.
        target: String,
        /// Message text.
        #[arg(required = true, num_args = 1..)]
        message: Vec<String>,
    },
    /// Send an attributed rider direct message to a target harness (local alias from `x0x alias list`, `<label>`, `<label>@<machine>`, or `<daemon_agent_id> <target_sub_agent_id>`).
    ///
    /// Durable delivery: when the recipient is offline or a retryable error
    /// occurs, the daemon queues the signed envelope in `DirectSendOutbox`
    /// (`202 queued`, up to 24 h by default) carrying original `sent_at_ms`.
    Dm {
        /// Sender harness label.
        #[arg(long = "as", value_name = "LABEL")]
        from: String,
        /// Mark as an automated wake reply (`<label> [auto]: ` prefix loop guard).
        #[arg(long)]
        auto: bool,
        /// Idempotency key for this send (1-128 chars of `a-z`, `0-9`, `-`, `_`, `.`, `:`).
        #[arg(long)]
        logical_id: Option<String>,
        /// Deliver durably until this unix-ms deadline (at most 24 h ahead; requires `--logical-id`).
        #[arg(long, requires = "logical_id")]
        deliver_until_ms: Option<u64>,
        /// Override how long the daemon queues the rider DM on a retryable failure (seconds, or `90s` / `15m` / `2h`; at most 24 h).
        #[arg(
            long,
            value_name = "DURATION",
            value_parser = commands::direct::parse_queue_on_timeout,
            conflicts_with = "deliver_until_ms"
        )]
        queue_on_timeout: Option<u64>,
        /// Disable default 24 h outbox queueing on retryable failures (`queue_on_ack_timeout_ms: 0`).
        #[arg(long, conflicts_with_all = ["queue_on_timeout", "deliver_until_ms"])]
        no_queue: bool,
        /// Destination local alias, `<label>`, `<label>@<machine>`, or 64-hex daemon agent id.
        daemon_agent_id: String,
        /// Message text when using a local alias with `harness_id` or `<label>` / `<label>@<machine>`, or 64-hex target rider sub_agent_id.
        target_sub_agent_id: String,
        /// Message text (required when passing `<daemon_agent_id> <target_sub_agent_id>`).
        message: Vec<String>,
    },
    /// Read (and by default acknowledge) unread messages in a harness's scoped rider inbox.
    Inbox {
        /// Harness label (optional when exactly one harness is enrolled locally).
        #[arg(long = "as", value_name = "LABEL")]
        label: Option<String>,
        /// Block up to SECS seconds on /rider/events until an unread inbound message arrives.
        #[arg(long, value_name = "SECS")]
        wait: Option<u64>,
        /// Do not advance the durable inbox cursor.
        #[arg(long)]
        peek: bool,
        /// Retired. Accepted so that a polling hook from an older version exits 0 and does nothing.
        #[arg(long, hide = true)]
        defer_ack: bool,
        /// Maximum unread items to fetch (1..=100; values above 100 are clamped to 100).
        #[arg(long, default_value_t = x0x_api::harness::RIDER_INBOX_DEFAULT_LIMIT)]
        limit: usize,
        /// Retired. Any value but `plain` marks an old polling hook, which does nothing.
        #[arg(
            long = "mode",
            alias = "hook-format",
            default_value = "plain",
            hide = true
        )]
        hook_format: String,
        /// Retired and ignored. Accepted for polling hooks from older versions.
        #[arg(long = "event", value_name = "EVENT", hide = true)]
        _hook_event: Option<String>,
    },
    /// Explicitly rotate a harness's rider token via ML-DSA-65 proof of possession.
    Refresh {
        #[arg(long = "as", value_name = "LABEL")]
        label: String,
    },
    /// Acknowledge processed inbox rows (`POST /rider/inbox/ack`).
    Ack {
        #[arg(long = "as", value_name = "LABEL")]
        label: String,
        #[arg(long)]
        up_to_id: Option<u64>,
        #[arg(long = "msg-id")]
        msg_ids: Vec<String>,
    },
    /// Stream scoped rider inbox events via SSE (`GET /rider/events`).
    Events {
        #[arg(long = "as", value_name = "LABEL")]
        label: String,
        #[arg(long)]
        after_id: Option<u64>,
    },
    /// Show enrolled harness status (adapter, verification, cross-owner mode), or
    /// report closed-enum rider state (`--as <LABEL> <idle|busy|error>`) to `POST /rider/status`.
    Status {
        #[arg(long = "as", value_name = "LABEL", requires = "state")]
        label: Option<String>,
        /// Adapter state (`idle`, `busy`, or `error`) when reporting with `--as <LABEL>`.
        #[arg(requires = "label")]
        state: Option<String>,
    },
    /// Query sanitized daemon connectivity, identity, and token view (`GET /rider/node`).
    Node {
        #[arg(long = "as", value_name = "LABEL")]
        label: String,
    },
    /// List active named groups granted to this harness (`GET /rider/groups`).
    Groups {
        #[arg(long = "as", value_name = "LABEL")]
        label: String,
    },
    /// Record an advisory anomaly veto pausing auto-refresh for a peer rider family.
    Veto {
        /// Calling harness label.
        #[arg(long = "as", value_name = "LABEL")]
        from: String,
        /// Target peer sub_agent_id (64-hex).
        target_sub_agent_id: String,
        /// Target token family id.
        family_id: u64,
        /// Closed-enum reason: anomalous_behavior, unexpected_scope, loop_detected, other.
        reason: String,
    },
    /// Remove the inbox polling hooks that older x0x versions added to local AI harness configs.
    ///
    /// Installs no hook: x0x delivers by push. Other hooks and settings are
    /// kept, and a changed file is first copied to `<file>.x0x-premigrate.bak`.
    Setup {
        /// Target harness: claude, antigravity, gemini, grok, codex, or all.
        #[arg(default_value = "all")]
        target: String,
        /// Do the same removal, but print nothing about push delivery.
        #[arg(long)]
        remove: bool,
    },
    /// Probe a local ACP stdio agent binary via `initialize` (protocol v1) and print advertised `authMethods`.
    AcpProbe {
        /// Absolute path to the ACP agent executable.
        bin_path: String,
    },
    /// Look up an agent in the ACP Registry and print its metadata without downloading or executing code.
    Add {
        /// Registry agent identifier (e.g. `goose`).
        registry_id: String,
    },
}

/// `x0x names` sub-actions.
#[derive(Subcommand)]
enum NamesSub {
    /// List owner petnames and pinned names.
    List,
    /// Resolve a name locally (no network query); pins it at first use.
    Resolve {
        /// `[agent:|machine:]<label>.<owner>`, e.g. `studio.me`, or a hex agent id.
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Owner petnames (label -> user id), frozen at first bind.
    Owner {
        #[command(subcommand)]
        sub: NamesOwnerSub,
    },
    /// Label machines shared with you by a received grant.
    Machine {
        #[command(subcommand)]
        sub: NamesMachineSub,
    },
    /// Drop a pin (e.g. `agent:studio.bob`) so the name re-pins at next use.
    Unpin {
        /// Canonical pinned name, with its `agent:` or `machine:` prefix.
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Apply a pending grant-names suggestion (ADR 0079).
    Accept {
        /// The suggested owner label (see `x0x names list`).
        #[arg(value_name = "LABEL")]
        label: String,
    },
    /// Drop a pending grant-names suggestion.
    Dismiss {
        /// The suggested owner label.
        #[arg(value_name = "LABEL")]
        label: String,
    },
}

/// `x0x disclosure` sub-actions.
#[derive(Subcommand)]
enum DisclosureSub {
    /// Manage pending or historical certificate disclosure prompts.
    Prompts {
        #[command(subcommand)]
        sub: DisclosurePromptsSub,
    },
    /// Manage persisted certificate disclosure policies.
    Policies {
        #[command(subcommand)]
        sub: DisclosurePoliciesSub,
    },
}

/// `x0x disclosure prompts` sub-actions.
#[derive(Subcommand)]
enum DisclosurePromptsSub {
    /// List pending or all private certificate disclosure prompts.
    List {
        /// Prompt status filter (`pending` or `all`).
        #[arg(long)]
        status: Option<String>,
        /// Filter by peer agent hex id.
        #[arg(long)]
        peer_agent_id: Option<String>,
        /// Maximum number of prompts to return.
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Answer a pending certificate disclosure prompt with CAS semantics.
    Decide {
        /// Prompt identifier.
        #[arg(value_name = "ID")]
        id: String,
        /// Decision (`allow` or `deny`).
        #[arg(long)]
        decision: String,
        /// Policy scope (`peer_agent` or `peer_user`).
        #[arg(long)]
        scope: Option<String>,
    },
}

/// `x0x disclosure policies` sub-actions.
#[derive(Subcommand)]
enum DisclosurePoliciesSub {
    /// List persisted certificate disclosure policies.
    List {
        /// Filter by target kind (`peer_agent` or `peer_user`).
        #[arg(long)]
        target_kind: Option<String>,
        /// Filter by decision (`allow` or `deny`).
        #[arg(long)]
        decision: Option<String>,
    },
    /// Create or update a persisted certificate disclosure policy.
    Set {
        /// Target (`agent:<hex>`, `user:<hex>`, or bare 64-char hex id).
        #[arg(value_name = "TARGET")]
        target: String,
        /// Optional explicit target kind (`peer_agent` or `peer_user`).
        #[arg(long)]
        target_kind: Option<String>,
        /// Decision (`allow` or `deny`).
        #[arg(long)]
        decision: String,
    },
    /// Delete a persisted certificate disclosure policy.
    Delete {
        /// Target (`agent:<hex>`, `user:<hex>`, or bare 64-char hex id).
        #[arg(value_name = "TARGET")]
        target: String,
        /// Optional explicit target kind (`peer_agent` or `peer_user`).
        #[arg(long)]
        target_kind: Option<String>,
    },
}

/// `x0x names owner` sub-actions.
#[derive(Subcommand)]
enum NamesOwnerSub {
    /// Bind a petname to an owner's user id.
    Add {
        /// Petname (lowercase DNS label; not `me`, `agent` or `machine`).
        #[arg(value_name = "LABEL")]
        label: String,
        /// The owner's user id (64 hex chars).
        #[arg(value_name = "USER_ID")]
        user_id: String,
    },
    /// Remove a petname and every pin under it.
    #[command(alias = "remove")]
    Rm {
        /// Petname to remove.
        #[arg(value_name = "LABEL")]
        label: String,
    },
}

/// `x0x names machine` sub-actions.
#[derive(Subcommand)]
enum NamesMachineSub {
    /// Label a shared machine: `machine:<label>.<owner>` -> machine id.
    Label {
        /// `machine:<label>.<owner>` (owner is a bound petname).
        #[arg(value_name = "NAME")]
        name: String,
        /// The machine id (64 hex chars).
        #[arg(value_name = "MACHINE_ID")]
        machine_id: String,
    },
}

/// `x0x grant` sub-actions.
#[derive(Subcommand)]
enum GrantSub {
    /// Sign a grant with the owner key and deliver it: the `POST /grants`
    /// body as JSON (literal, `@path` or a bare path, or `-` for stdin).
    Issue {
        /// Grant JSON, e.g. '{"grantee_user":"<hex>","agents":["<hex>"],
        /// "caps":["dm",{"connect":{"ports":[22]}}],"ttl_secs":86400}'.
        /// Optional "supersedes":"<grant id>" names the grant this one renews.
        #[arg(value_name = "GRANT_JSON")]
        grant: String,
        /// ADR 0079: withhold the owner and machine names from this grant
        /// (every recipient then gets the plain v1 payload).
        #[arg(long)]
        no_names: bool,
    },
    /// Grant another user (or single agent) DM access to all of your
    /// certified daemons, plus any local harnesses named via `--harness`
    /// (or all enrolled local harnesses with `--include-harnesses`; pass
    /// `--no-harnesses` for messages only without prompting).
    Dm {
        /// Grantee owner user id (64 hex chars from `x0x agent user-id`).
        #[arg(
            long,
            value_name = "USER_ID",
            group = "grantee",
            required_unless_present = "agent"
        )]
        user: Option<String>,
        /// Grantee agent id (64 hex chars, for a user-less peer).
        #[arg(
            long,
            value_name = "AGENT_ID",
            group = "grantee",
            required_unless_present = "user"
        )]
        agent: Option<String>,
        /// Grant lifetime in seconds (default and maximum: 7776000, 90 days).
        #[arg(long, value_name = "SECS")]
        ttl_secs: Option<u64>,
        /// More agents (64 hex chars) to deliver the grant to; repeatable.
        #[arg(long = "deliver-to", value_name = "AGENT_ID")]
        deliver_to: Vec<String>,
        /// Local harness label to include in the grant so the grantee's @mentions
        /// and DMs can wake it (resolved via `GET /owner/harnesses`); repeatable.
        #[arg(long = "harness", value_name = "LABEL")]
        harness: Vec<String>,
        /// Include all currently enrolled local AI harnesses in the DM grant,
        /// letting the grantee wake your enrolled AI harnesses (same effect as
        /// passing `--harness <LABEL>` for each enrolled harness).
        #[arg(long = "include-harnesses")]
        include_harnesses: bool,
        /// Messages only: explicitly exclude local AI harnesses from this DM
        /// grant and never prompt interactively.
        #[arg(
            long = "no-harnesses",
            conflicts_with_all = ["include_harnesses", "harness"]
        )]
        no_harnesses: bool,
        /// Announce user identity with explicit consent on this daemon before
        /// issuing the grant (`POST /announce`).
        #[arg(long)]
        announce: bool,
        /// ADR 0079: withhold the owner and machine names from this grant.
        #[arg(long)]
        no_names: bool,
    },
    /// List grants this install's owner issued, with status.
    List,
    /// Revoke a grant (owner key; gossiped on x0x.revocation.v3).
    Revoke {
        /// Grant id (64 hex chars) from `list`.
        id: String,
    },
    /// List grants that name this install as grantee.
    Received,
    /// Read or write a store on a granted agent through a received data
    /// grant (#1094).
    Data {
        #[command(subcommand)]
        sub: GrantDataSub,
    },
    /// Renew an issued grant: sign a new grant with the same grantee,
    /// agents and caps, valid from now (default and maximum 90 days), and
    /// deliver it. The new grant names the old one in `supersedes`; the old
    /// grant stays valid to its own expiry.
    Renew {
        /// Grant id (64 hex chars) from `list`.
        id: String,
        /// Lifetime of the renewal in seconds (default and maximum 7776000,
        /// 90 days).
        #[arg(long)]
        ttl_secs: Option<u64>,
        /// More agents (64 hex chars) to deliver the renewal to; repeatable.
        #[arg(long = "deliver-to", value_name = "AGENT_ID")]
        deliver_to: Vec<String>,
        /// ADR 0079: withhold the owner and machine names from the renewal.
        #[arg(long)]
        no_names: bool,
    },
}

/// `x0x grant data` sub-actions (#1094).
#[derive(Subcommand)]
enum GrantDataSub {
    /// List the keys of the store.
    Keys {
        /// The granted agent (64 hex chars).
        agent: String,
        /// Stable group id, as in the grant.
        group: String,
        /// Store name, as in the grant (e.g. scratch).
        store: String,
    },
    /// Read one value of the store.
    Get {
        /// The granted agent (64 hex chars).
        agent: String,
        /// Stable group id, as in the grant.
        group: String,
        /// Store name, as in the grant (e.g. scratch).
        store: String,
        /// The key.
        key: String,
    },
    /// Set one value of the store (the grant must be `rw`).
    Put {
        /// The granted agent (64 hex chars).
        agent: String,
        /// Stable group id, as in the grant.
        group: String,
        /// Store name, as in the grant (e.g. scratch).
        store: String,
        /// The key.
        key: String,
        /// The value (text; sent base64-encoded).
        value: String,
        /// Content type (default application/octet-stream).
        #[arg(long)]
        content_type: Option<String>,
    },
    /// Remove one key of the store (the grant must be `rw`).
    Rm {
        /// The granted agent (64 hex chars).
        agent: String,
        /// Stable group id, as in the grant.
        group: String,
        /// Store name, as in the grant (e.g. scratch).
        store: String,
        /// The key.
        key: String,
    },
}

/// `x0x acl` sub-actions.
#[derive(Subcommand)]
enum AclSub {
    /// Connect (port-forward) ACL entries.
    Connect {
        #[command(subcommand)]
        sub: AclPlaneSub,
    },
    /// Remote exec ACL entries.
    Exec {
        #[command(subcommand)]
        sub: AclPlaneSub,
    },
    /// Re-read both ACL TOML floors and API overlays; a rejected file keeps
    /// the last good ACL.
    Reload,
}

/// `x0x acl connect|exec` sub-actions.
#[derive(Subcommand)]
enum AclPlaneSub {
    /// List floor (`origin: file`) and API (`origin: api`) entries with ids.
    List,
    /// Add an API-managed entry: the TOML allow-entry schema as JSON
    /// (literal, `@path`, or `-` for stdin).
    Add {
        /// Entry JSON, e.g. '{"principal":"owner","targets":["127.0.0.1:22"]}'.
        #[arg(value_name = "ENTRY_JSON")]
        entry: String,
    },
    /// Remove an API-managed entry by id (floor entries cannot be removed).
    #[command(alias = "rm")]
    Remove {
        /// Entry id from `list` (e.g. `api-0123456789abcdef`).
        id: String,
    },
}

// ── Nested subcommands ──────────────────────────────────────────────────

#[derive(Subcommand)]
enum AgentSub {
    /// Show current agent's user ID.
    UserId,
    /// Generate a shareable identity card.
    Card {
        /// Display name for the card. DEPRECATED (ADR-0036): the
        /// daemon-persisted profile (`x0x profile set --display-name`)
        /// takes precedence; this fallback applies only when no profile
        /// was ever stored.
        display_name: Option<String>,
        /// Include group invite links in the card.
        #[arg(long)]
        include_groups: bool,
        /// Include loopback/private interface addresses (local testnet
        /// cards; default off so shared cards don't leak unroutable
        /// RFC1918/loopback addresses).
        #[arg(long)]
        include_local_addresses: bool,
        /// Include plain (non-group) KV store topics in the card
        /// (group-store topics are never included).
        #[arg(long)]
        include_stores: bool,
        /// Omit dial addresses from the card.
        #[arg(long, conflicts_with = "include_local_addresses")]
        no_addresses: bool,
        /// Encode the card link in compact binary v3 format (~8.7 KB vs ~20.7 KB JSON).
        #[arg(long)]
        compact: bool,
        /// Print the whole card, not just a summary and the link
        /// (`--json` always prints the whole response).
        #[arg(long, short)]
        verbose: bool,
    },
    /// Show this agent's introduction card.
    Introduction {
        /// Connecting peer's hex agent id — serves the trust-gated card
        /// filtered for that peer instead of the public view.
        #[arg(long, value_name = "AGENT_ID")]
        peer: Option<String>,
    },
    /// Import an agent card (add to contacts).
    Import {
        /// Card link (x0x://agent/...) or raw base64.
        card: String,
        /// Trust level to record: trusted, known, or blocked (default: known).
        /// `known` only records the contact and does not deliver DMs; the DM
        /// inbox delivers only for `trusted`, a verified same-owner agent, or a
        /// current `dm` grant. On the recipient, run `x0x trust set <agent_id>
        /// trusted` for direct delivery.
        #[arg(long, default_value = "known")]
        trust: String,
    },
    /// Produce a detached ML-DSA-65 signature over a payload using this
    /// agent's signing key. Pass either `--file <PATH>` (use `-` for
    /// stdin) or `--payload-b64 <BASE64>`.
    Sign {
        /// Path to a file whose bytes will be signed verbatim. Use `-` for stdin.
        #[arg(long, conflicts_with = "payload_b64")]
        file: Option<String>,
        /// Base64-encoded bytes to sign.
        #[arg(long)]
        payload_b64: Option<String>,
        /// Required domain-separation context (e.g.
        /// `x0x-symphony-handoff-v1`). The daemon signs the external DST
        /// `[0xF0]|magic|len|context|payload`, disjoint from every internal
        /// x0x signing input (issue #133). Must match `[a-z0-9._-]{1,64}`.
        #[arg(long)]
        context: String,
    },
    /// Verify a detached ML-DSA-65 signature against a caller-supplied
    /// public key. Pass either `--file <PATH>` (use `-` for stdin) or
    /// `--payload-b64 <BASE64>`. Exits 0 when the signature is valid,
    /// non-zero when it is not.
    Verify {
        /// Path to a file whose bytes were signed verbatim. Use `-` for stdin.
        #[arg(long, conflicts_with = "payload_b64")]
        file: Option<String>,
        /// Base64-encoded bytes the signature was computed over.
        #[arg(long)]
        payload_b64: Option<String>,
        /// Base64-encoded detached ML-DSA-65 signature.
        #[arg(long)]
        signature_b64: String,
        /// Base64-encoded ML-DSA-65 public key (1952 bytes decoded).
        #[arg(long)]
        public_key_b64: String,
        /// Required domain-separation context the signature was produced with.
        #[arg(long)]
        context: String,
        /// Explicit signing-scheme id; the daemon currently accepts only
        /// `x0x.agent-sign.v2.ml-dsa-65` (its default). Pass this to make a
        /// future scheme migration explicit rather than silent.
        #[arg(long)]
        algorithm: Option<String>,
    },
}

/// `x0x profile` subcommands (ADR-0036).
#[derive(Subcommand)]
enum ProfileSub {
    /// Update stored profile names — every flag optional (partial update).
    /// Omit a flag to keep the stored name; pass an EMPTY string (`--human-name ""`)
    /// to explicitly clear it (the daemon treats `""` as the clear sentinel).
    Set {
        /// Owner's human name (e.g. "David Irvine").
        #[arg(long, value_name = "NAME")]
        human_name: Option<String>,
        /// This agent's display name; announced to peers on the next beat.
        #[arg(long, value_name = "NAME")]
        display_name: Option<String>,
        /// Label for this machine.
        #[arg(long, value_name = "NAME")]
        machine_name: Option<String>,
    },
}

/// `x0x home` subcommands (ADR-0038).
#[derive(Subcommand)]
enum HomeSub {
    /// Rename the Home space (admin-gated sealed update).
    Rename {
        /// New display name for the Home space.
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Seat another of the owner's devices in this Home (#449): mints an
    /// invite addressed to that agent. Run on the canonical-Home device.
    Seat {
        /// Agent id (64 lowercase hex) of the device to seat.
        #[arg(value_name = "AGENT_ID")]
        agent_id: String,
    },
}

/// `x0x owner` subcommands (ADR-0036 registry, ADR-0039 harness boundary).
#[derive(Subcommand)]
enum OwnerSub {
    /// Agents certified by this install's owner (the "my agents" roster).
    Agents {
        #[command(subcommand)]
        sub: Option<OwnerAgentsSub>,
    },
    /// Rider-token lifecycle (ADR-0039 API-key riders).
    Riders {
        #[command(subcommand)]
        sub: Option<OwnerRidersSub>,
    },
    /// M1 machine census over owner-sync (#1383): devices + local version digest.
    Machines,
    /// Lost-device action: stop this owner's agents on a lost machine (#1108).
    ///
    /// Signs a binding tombstone for each of your agents on that machine,
    /// revokes each agent pinned to it and removes it from your device
    /// set. Run it on another of your devices. It does not revoke the
    /// machine key, and it does not cover an agent you certify later.
    LoseDevice {
        /// Hex machine id of the lost device (see `x0x owner machines`).
        #[arg(value_name = "MACHINE_ID")]
        machine_id: String,
        /// Optional reason stored in each revocation record.
        #[arg(long, value_name = "REASON")]
        reason: Option<String>,
        /// Act on a machine that this owner has no record of.
        #[arg(long)]
        force: bool,
    },
    /// Derived placement ledger (ADR-0043 Pinned/Roaming + mint status).
    Placement,
    /// Detach this install from its owner (#2641).
    ///
    /// Stops the daemon through its service manager, moves user.key,
    /// owner.json and agent.cert into `<identity dir>/unlinked-<time>/`,
    /// and starts the daemon again without an owner. agent.key and
    /// machine.key stay. Then run `x0x owner lose-device <MACHINE_ID>` on
    /// another of the owner's devices.
    Unlink {
        /// Skip the confirmation prompt.
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Owner actions on named groups (ADR 0110 §4b(1) recovery).
    Groups {
        #[command(subcommand)]
        sub: OwnerGroupsSub,
    },
}

/// `x0x owner groups` subcommands.
#[derive(Subcommand)]
enum OwnerGroupsSub {
    /// Sign an owner recovery mandate for a group whose admins are all
    /// revoked; the promoted member becomes its admin (ADR 0110 §4b(1)).
    RecoveryMandate {
        /// Group ID.
        #[arg(value_name = "GROUP_ID")]
        group_id: String,
        /// Hex agent ID of the Active certified member to promote.
        #[arg(long = "promoted", value_name = "AGENT_ID")]
        promoted: String,
    },
}

/// `x0x move` subcommands (ADR-0043 agent key-move ceremony).
#[derive(Subcommand)]
enum MoveSub {
    /// Owner step 1: authorize a move (chains the MoveAuthorization; the
    /// source machine seals when run there).
    Authorize {
        /// Hex agent id from the roster.
        #[arg(value_name = "AGENT_ID")]
        agent_id: String,
        /// Hex target machine id (must have an enrolled ML-KEM key).
        #[arg(value_name = "TO_MACHINE")]
        to_machine: String,
        /// Placement outcome: `roaming` or `pinned`.
        #[arg(value_name = "PLACEMENT")]
        placement: String,
    },
    /// Source step: seal the export envelope + ExportReceipt.
    Export {
        /// Transfer bundle JSON (from `move authorize`) via file or stdin.
        #[arg(value_name = "BUNDLE_JSON")]
        bundle: String,
    },
    /// Target step: import a transfer bundle (unwrap + store + receipt).
    Import {
        /// Transfer bundle JSON (operator-carried from the source).
        #[arg(value_name = "BUNDLE_JSON")]
        bundle: String,
    },
    /// Owner step 2: activate a committed move (publishes the bundle).
    Activate {
        #[arg(value_name = "AGENT_ID")]
        agent_id: String,
        #[arg(value_name = "EPOCH")]
        move_epoch: u64,
    },
    /// Owner rollback: abort an un-activated move (burns the epoch).
    Abort {
        #[arg(value_name = "AGENT_ID")]
        agent_id: String,
        #[arg(value_name = "EPOCH")]
        move_epoch: u64,
        #[arg(long, value_name = "REASON")]
        reason: Option<String>,
    },
    /// Source step after activation: retire (delete local key + receipt).
    Retire {
        #[arg(value_name = "AGENT_ID")]
        agent_id: String,
        #[arg(value_name = "EPOCH")]
        move_epoch: u64,
    },
    /// Log view + derived state (custodian / quiesced / placement).
    #[command(name = "list")]
    List {
        /// Restrict to one hex agent id.
        #[arg(value_name = "AGENT_ID")]
        agent_id: Option<String>,
    },
}

/// `x0x owner agents` subcommands (ADR-0039).
#[derive(Subcommand)]
enum OwnerAgentsSub {
    /// Certify a harness-submitted agent public key (the daemon never
    /// sees the secret key).
    Issue {
        /// Hex ML-DSA-65 public key of the harness-generated keypair.
        #[arg(value_name = "PUBLIC_KEY_HEX")]
        public_key: String,
        /// Hosting mode: `acp` (default) or `rider`.
        #[arg(long, value_name = "MODE")]
        mode: Option<String>,
        /// Operator label for the roster.
        #[arg(long, value_name = "LABEL")]
        label: Option<String>,
        /// Certificate expiry (unix seconds); omit for the daemon default.
        #[arg(long, value_name = "UNIX_SECS")]
        not_after: Option<u64>,
    },
    /// Revoke a registered sub-agent (ADR-0018 owner issuer-revocation).
    Revoke {
        /// Hex agent id from the roster.
        #[arg(value_name = "AGENT_ID")]
        agent_id: String,
        /// Optional reason stored in the revocation record.
        #[arg(long, value_name = "REASON")]
        reason: Option<String>,
    },
    /// Show one agent's placement record + fold (ADR-0043).
    Placement {
        /// Hex agent id from the roster.
        #[arg(value_name = "AGENT_ID")]
        agent_id: String,
    },
    /// Record an owner-signed agent key succession (#2478 / #2750).
    Succeed {
        /// Hex old agent id.
        #[arg(value_name = "AGENT_ID")]
        agent_id: String,
        /// JSON request body containing the signed `succession` record and `agent_cert`.
        #[arg(long, value_name = "JSON")]
        body: String,
    },
}

/// `x0x owner riders` subcommands (ADR-0039).
#[derive(Subcommand)]
enum OwnerRidersSub {
    /// Mint a scoped rider token for a registered rider-mode sub-agent.
    ///
    /// Minting requires the harness-signed delegation capability: pass
    /// BOTH `--delegation-payload-b64` and `--delegation-signature`
    /// (both are required); without them the daemon refuses to mint.
    /// Build the payload with the x0x crate's `sign_rider_delegation`
    /// helper.
    Issue {
        /// Hex agent id of the registered sub-agent.
        #[arg(value_name = "AGENT_ID")]
        agent: String,
        /// Granted named-group id (repeatable). Every group — Home
        /// included — must be granted explicitly; there is no implicit
        /// Home grant.
        #[arg(long = "group", value_name = "GROUP_ID")]
        groups: Vec<String>,
        /// Operator label.
        #[arg(long, value_name = "LABEL")]
        label: Option<String>,
        /// Token lifetime seconds (default 7 days, max 90 days).
        #[arg(long, value_name = "SECS")]
        ttl_secs: Option<u64>,
        /// Rider-token scope. Repeat the flag to pass more than one.
        /// The only defined scope is `gui:show`.
        #[arg(long = "scope", value_name = "SCOPE")]
        scopes: Vec<String>,
        /// Existing group store the token may use, with `ro` or `rw` key
        /// access (repeatable). Its group must also be passed as --group.
        #[arg(long = "store", value_name = "GROUP_ID:STORE:ro|rw", value_parser = RiderStoreGrant::parse_cli)]
        stores: Vec<RiderStoreGrant>,
        /// Base64 canonical rider-delegation payload
        /// (`rider_delegation_bytes(sub, daemon, scopes, not_after)`,
        /// ADR-0039 review r3 option B). REQUIRED together with
        /// --delegation-signature: without the sub-agent-signed capability
        /// the daemon refuses to mint the token.
        #[arg(
            long,
            value_name = "BASE64",
            required = true,
            requires = "delegation_signature"
        )]
        delegation_payload_b64: Option<String>,
        /// Hex ML-DSA-65 signature over the delegation payload, made with
        /// the sub-agent's certified key.
        #[arg(
            long,
            value_name = "HEX",
            required = true,
            requires = "delegation_payload_b64"
        )]
        delegation_signature: Option<String>,
    },
    /// Revoke a rider token by id; it fails on the next request.
    Revoke {
        /// Numeric rider-token id from `x0x owner riders`.
        #[arg(value_name = "TOKEN_ID")]
        token_id: u64,
    },
    /// Clear advisory peer-agent refresh vetoes on a rider token family.
    ClearVetoes {
        /// Numeric rider-token id from `x0x owner riders`.
        #[arg(value_name = "TOKEN_ID")]
        token_id: u64,
    },
}

/// `x0x sync` subcommands (ADR-0041 Tier-1).
#[derive(Subcommand)]
enum SyncSub {
    /// List the owner device set with last-sync status per device.
    Devices,
    /// Enroll a machine into the owner device set (owner-key-signed).
    ///
    /// To add a machine to your set: copy `user.key` (mode 600), start or
    /// restart `x0xd`, pair the new machine once with any one already-linked
    /// machine (`x0x sync enroll <EXISTING_MACHINE_ID>` on the new machine and
    /// `x0x sync enroll <NEW_MACHINE_ID>` on that one existing machine, since
    /// the first owner-sync session needs mutual enrollment), and run
    /// `x0x announce --include-user --consent` once on the new machine
    /// (public — publishes `user_id` and that agent's link on a public topic;
    /// `--withdraw-consent` cannot erase earlier broadcasts). Every other
    /// machine learns of it automatically through owner sync (run nothing on
    /// them); repeat the same steps for each further machine. Check with
    /// `x0x sync devices`; remove a machine from any one machine with
    /// `x0x sync revoke <MACHINE_ID>` (or `x0x owner lose-device <MACHINE_ID>`
    /// for a lost or compromised machine).
    Enroll {
        /// Machine id (64 hex chars). Defaults to THIS machine.
        #[arg(value_name = "MACHINE_ID")]
        machine_id: Option<String>,
        /// Enrollment lifetime in seconds; omit for until-revoked.
        #[arg(long, value_name = "SECS")]
        ttl_secs: Option<u64>,
    },
    /// Remove a machine from the owner device set (refused at the next
    /// stream accept).
    Revoke {
        /// Machine id (64 hex chars).
        #[arg(value_name = "MACHINE_ID")]
        machine_id: String,
    },
}
#[derive(Subcommand)]
enum UserIdSub {
    /// Create a new user identity keypair (ML-DSA-65). Defaults to ~/.x0x/user.key.
    /// Overwrites an existing key only for the same identity or with
    /// --rotate-owner (ADR-0036); a different identity refuses.
    Create {
        /// Output path. Existing file at this path is overwritten. When
        /// omitted, the key goes to the default identity dir — or, with the
        /// global `--name <instance>` selector, into that named instance's
        /// identity directory (`.x0x-<instance>`, issue #456).
        path: Option<PathBuf>,
        /// Create a new owner identity backed by a 24-word recovery phrase
        /// (shown once on the terminal and confirmed before writing).
        #[arg(long, conflicts_with_all = ["recover", "from_seed", "from_seed_stdin", "rotate_owner"])]
        phrase: bool,
        /// Recover an existing owner identity from a 24-word recovery phrase
        /// (read from the controlling terminal with echo off, or from stdin).
        #[arg(long, conflicts_with_all = ["phrase", "from_seed", "from_seed_stdin", "rotate_owner"])]
        recover: bool,
        /// Deprecated: derive the keypair deterministically from a 32-byte hex seed
        /// (64 hex chars) via FIPS 204 seeded KeyGen. Exposes the seed in argv/history;
        /// prefer `--recover` or `--from-seed-stdin`.
        #[arg(long, hide = true, value_name = "HEX", conflicts_with_all = ["phrase", "recover", "from_seed_stdin"])]
        from_seed: Option<String>,
        /// Derive the keypair deterministically from a 32-byte hex seed
        /// read from the terminal (echo off) or stdin.
        #[arg(long, hide = true, conflicts_with_all = ["phrase", "recover", "from_seed"])]
        from_seed_stdin: bool,
        /// ADR-0036: explicitly replace a different recorded owner for this
        /// install. Without this flag a second create refuses (one owner per
        /// install). Rotation re-issues the agent certificates on the next
        /// daemon start (existing certs bind to the previous owner).
        #[arg(long)]
        rotate_owner: bool,
        /// With `--rotate-owner`, confirm overwriting an on-disk `user.key`
        /// that does not match this install's recorded owner or cannot be read.
        #[arg(long, requires = "rotate_owner")]
        force: bool,
    },
    /// Read and validate a user identity file (no daemon needed).
    /// Defaults to ~/.x0x/user.key.
    Inspect {
        /// Path of the key file to inspect.
        path: Option<PathBuf>,
        /// Verify a 24-word recovery phrase (read from TTY/stdin) against this key.
        #[arg(long)]
        verify_phrase: bool,
    },
    /// Adopt an existing user.key (or copy SOURCE_KEY) as this install's owner identity.
    Adopt {
        /// Source key file to validate and copy into the install's user.key (mode 0600).
        #[arg(value_name = "SOURCE_KEY")]
        source_key: Option<PathBuf>,
        /// Confirm switching away from a different recorded owner non-interactively.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum NetworkSub {
    /// Network connectivity status.
    Status,
    /// Bootstrap peer cache stats.
    Cache,
}

/// Peer subcommands (ant-quic 0.27 surface).
#[derive(Subcommand)]
enum PeerSub {
    /// Active-liveness probe (ant-quic 0.27.2 #173). Returns measured RTT.
    Probe {
        /// Peer ID (hex, 32 bytes = 64 hex chars).
        peer_id: String,
        /// Optional probe timeout in milliseconds (default 2000, clamped 100..30000).
        #[arg(long)]
        timeout_ms: Option<u64>,
    },
    /// Connection health snapshot for a peer (ant-quic 0.27.1 #170).
    Health {
        /// Peer ID (hex, 32 bytes = 64 hex chars).
        peer_id: String,
    },
    /// Stream peer lifecycle events via SSE (ant-quic 0.27.1 #171).
    Events,
}

#[derive(Subcommand)]
enum DiagnosticsSub {
    /// Print the ant-quic NodeStatus snapshot (UPnP, NAT, relay, mDNS).
    Connectivity,
    /// Print ACK-v2 stage latency buckets and outcome counters.
    Ack,
    /// Print PubSub drop-detection counters (publish/deliver deltas).
    Gossip,
    /// Print transport connection accounting (open/active/orphaned connections, #368).
    Transport,
    /// Print local version + update-policy digest for the M1 census (#1383).
    Upgrade,
    /// Print ADR-0035 relay metering: advert census, selection skew, inbound dialers.
    Relay,
    /// Print direct-message counters, fan-out health, and per-peer state.
    Dm {
        /// Inspect one exact agent's retained digest state (64 hexadecimal characters).
        #[arg(long)]
        agent: Option<String>,
    },
    /// Print per-group ingest counters and drop-reason buckets.
    Groups,
    /// Print per-open-store state-sync activity and rejection counters.
    StateSync,
    /// Print remote exec counters, warnings, and ACL summary.
    Exec,
    /// Print connect-ACL policy summary and stream allow/deny counters.
    Connect,
    /// Print WebSocket outbound-queue health (capacity, drops, slow-consumer closes).
    Ws,
    /// Print each quarantined sidecar copy with its size (read-only, D148).
    SidecarQuarantine,
    /// Print outbound webhook push status and delivery counters (durable owner only).
    Webhooks,
    /// Print durable-history writer/reaper counters (ADR-0023).
    History,
    /// Print every HTTP route served by the running daemon with version and metadata.
    Routes,
}

/// History sub-actions (`x0x history …`, ADR-0023).
#[derive(Subcommand)]
enum HistorySub {
    /// List durable history for one scope, newest first.
    List {
        /// Scope: `dm:<agent_hex>`, `group:<stable_id>`, or `topic:<name>`.
        scope: String,
        /// Inclusive lower bound on local receipt time (unix ms).
        #[arg(long)]
        since_ms: Option<u64>,
        /// Inclusive upper bound on local receipt time (unix ms).
        #[arg(long)]
        until_ms: Option<u64>,
        /// Max rows (server clamps to 500).
        #[arg(long)]
        limit: Option<usize>,
        /// Keyset cursor: rows strictly older than this row id.
        #[arg(long)]
        before_id: Option<i64>,
    },
    /// Point lookup of one durable history row by exposed msg_id.
    Message {
        /// The msg_id as shown by `history list` (64 hex chars).
        msg_id: String,
        /// Scope hint, required to resolve canonical group-message ids:
        /// `group:<stable_id>`, `dm:<agent_hex>`, or `topic:<name>`.
        #[arg(long)]
        scope: Option<String>,
    },
    /// Full-text search over text history, in one scope or across all.
    ///
    /// Two forms (issue #275):
    ///   `x0x history search <SCOPE> <QUERY>` — the legacy scoped form.
    ///   `x0x history search <QUERY>`         — search every retained scope.
    ///
    /// The forms are told apart by argument COUNT, not by content: with two
    /// positionals the first is the scope, with one it is the query. The
    /// scope is never guessed from the text.
    Search {
        /// With a QUERY after it: the scope (`dm:<agent_hex>`,
        /// `group:<stable_id>`, `topic:<name>`). Alone: the search terms,
        /// applied across every scope.
        scope_or_query: String,
        /// Search terms when a scope was given first (literal terms, not
        /// FTS operators).
        query: Option<String>,
        /// Inclusive lower bound on local receipt time (unix ms).
        #[arg(long)]
        since_ms: Option<u64>,
        /// Inclusive upper bound on local receipt time (unix ms).
        #[arg(long)]
        until_ms: Option<u64>,
        /// Max rows (server clamps to 500).
        #[arg(long)]
        limit: Option<usize>,
        /// Keyset cursor: rows strictly older than this row id.
        #[arg(long)]
        before_id: Option<i64>,
    },
    /// List the scopes that still hold retained history rows.
    Scopes {
        /// Keyset cursor: canonical scope from the previous page's
        /// `next_after_scope`.
        #[arg(long)]
        after_scope: Option<String>,
        /// Max scopes (server clamps to 500; default 100).
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Print row counts, database size, and retention bounds.
    Stats,
    /// Print the local history policy in force (ADR 0116): rules, defaults,
    /// protected groups and counters. Needs the durable API token.
    Policy,
    /// Trim local history now under the daemon's startup policy, within a
    /// row and time budget (ADR 0116). Needs the durable API token.
    Retain {
        /// Most rows to delete, pin-ceiling deletions included (1-65536;
        /// daemon default 4096).
        #[arg(long)]
        max_rows: Option<u32>,
        /// Work-admission budget in milliseconds (1-10000; daemon default
        /// 2000). One statement already running may overrun it.
        #[arg(long)]
        budget_ms: Option<u32>,
    },
    /// Purge one scope from the local store (local-only).
    Purge {
        /// Scope: `dm:<agent_hex>`, `group:<stable_id>`, or `topic:<name>`.
        scope: String,
    },
}

/// Auth sub-actions (`x0x auth session`).
#[derive(Subcommand)]
enum AuthSub {
    /// Exchange the durable API token for a short-lived browser session token.
    Session,
    /// Swap a session token (passed via `X0X_API_TOKEN`) for a fresh one.
    Refresh {
        /// Milliseconds since the user's last input. Without it the refresh
        /// does not extend the session's idle timeout.
        #[arg(long)]
        idle_ms: Option<u64>,
    },
    /// End the session whose token is passed via X0X_API_TOKEN.
    Revoke,
    /// Start a six-digit browser pairing and print the code and pairing id (#2438).
    #[command(hide = true)]
    Pair,
    /// Wait for and collect a browser pairing by its pairing id (#2438).
    #[command(hide = true)]
    PairClaim {
        /// The pairing id returned by the pairing start.
        pairing_id: String,
    },
}

/// Sub-actions for pending stranger file transfer requests (`x0x file-requests`).
#[derive(Subcommand)]
enum FileRequestsSub {
    /// List pending stranger file transfer requests.
    List,
    /// Accept a pending stranger file transfer request.
    Accept {
        /// Transfer ID.
        transfer_id: String,
    },
    /// Decline a pending stranger file transfer request.
    Decline {
        /// Transfer ID.
        transfer_id: String,
    },
}

#[derive(Subcommand)]
enum IdentityUserKeySub {
    /// Commit this daemon's user key to a next-key digest for pre-rotation.
    Commit {
        /// Base64-encoded ML-DSA-65 next public key.
        #[arg(long, value_name = "BASE64")]
        next_public_key_b64: String,
        /// Monotonic sequence number.
        #[arg(long, value_name = "SEQ")]
        seq: u64,
        /// Optional unix seconds timestamp (audit only).
        #[arg(long, value_name = "UNIX_SECS")]
        issued_at: Option<u64>,
    },
    /// Record a dual-signed planned user-key rotation link.
    Rotate {
        /// JSON request body containing the signed `link`.
        #[arg(long, value_name = "JSON")]
        body: String,
    },
    /// Record a commitment-backed user-key recovery statement.
    Recover {
        /// JSON request body containing the signed `recovery`.
        #[arg(long, value_name = "JSON")]
        body: String,
    },
    /// Record a user-level key revocation.
    Revoke {
        /// JSON request body containing required `authority` (`"self"` or `"committed_next"`) and `revocation` or `{seq, issued_at}`.
        #[arg(long, value_name = "JSON")]
        body: String,
    },
}

/// Key lifecycle sub-actions (`x0x identity revoke`, `x0x identity revocations`).
#[derive(Subcommand)]
enum IdentitySub {
    /// Revoke this daemon's agent or machine, or an owner-authorized
    /// agent–machine binding.
    ///
    /// With one id, only this daemon's own agent or own machine is
    /// supported. The daemon signs with that key; it cannot revoke another
    /// agent or machine through this form. The revocation cannot be undone.
    /// For a registered sub-agent, use `x0x owner agents revoke <AGENT_ID>`.
    /// For a lost device, use `x0x owner lose-device <MACHINE_ID>`. Both ids
    /// plus --move-epoch select an owner-signed binding revocation. Every
    /// form requires the durable API token. A machine revocation does not cut
    /// a device that still holds the agent key off TreeKEM group content;
    /// revoke the agent or remove the member for that (#1929).
    Revoke {
        /// Agent ID to revoke (hex, 64 chars).
        #[arg(long)]
        agent_id: Option<String>,
        /// Machine ID to revoke (hex, 64 chars).
        #[arg(long)]
        machine_id: Option<String>,
        /// ADR-0043 binding form: pass BOTH --agent-id and --machine-id
        /// plus this epoch to issue a permanent (agent, machine) tombstone
        /// on the v2 carrier. Required when both ids are present.
        #[arg(long)]
        move_epoch: Option<u64>,
        /// Optional human-readable reason stored in the revocation record.
        #[arg(long)]
        reason: Option<String>,
    },
    /// List all revocation records held by this daemon.
    Revocations,
    /// Manage user-key pre-rotation, rotation, recovery, and revocation (#2478 / #2750).
    UserKey {
        #[command(subcommand)]
        sub: IdentityUserKeySub,
    },
    /// Inspect a user key's verified succession lineage.
    UserLineage {
        /// User ID (hex, 64 chars).
        #[arg(value_name = "USER_ID")]
        user_id: String,
    },
    /// Inspect an agent key's verified succession lineage.
    AgentLineage {
        /// Agent ID (hex, 64 chars).
        #[arg(value_name = "AGENT_ID")]
        agent_id: String,
    },
    /// Validate a revocation file and install it on the live path.
    ///
    /// Stop x0xd first. This does not talk to a running daemon. A remote
    /// peer cannot invoke it.
    RebuildRevocationStore {
        /// Carrier to rebuild: `v1`, `v2`, or `v3`.
        #[arg(long)]
        carrier: String,
        /// Revocation file to validate and install.
        #[arg(long)]
        from: Option<std::path::PathBuf>,
        /// Install a valid empty store. Requires `--confirm-empty`.
        #[arg(long)]
        empty: bool,
        /// Operator evidence that an empty set is complete.
        #[arg(long)]
        confirm_empty: bool,
    },
}

/// `x0x forward` sub-actions.
#[derive(Subcommand)]
enum ForwardSub {
    /// Add a local port forward to a peer's loopback service.
    Add {
        /// Local bind address, e.g. `127.0.0.1:8022`.
        #[arg(long)]
        local: String,
        /// Peer agent: hex agent id or a name (`[agent:|machine:]<label>.<owner>`,
        /// ADR-0074).
        #[arg(long)]
        peer: String,
        /// Loopback target host on the peer (numeric IP). Default `127.0.0.1`.
        #[arg(long)]
        target: Option<String>,
        /// Loopback target port on the peer.
        #[arg(long)]
        target_port: u16,
        /// Keep the forward in memory only (do not persist to forwards.json).
        #[arg(long, default_value_t = false)]
        ephemeral: bool,
    },
    /// List registered forwards.
    List,
    /// Remove a forward by its local bind address.
    #[command(alias = "rm")]
    Remove {
        /// Local bind address, e.g. `127.0.0.1:8022`.
        local_addr: String,
    },
}

/// Call sub-actions (`x0x call list|show|accept|reject|hangup`).
#[derive(Subcommand)]
enum CallSub {
    /// List calls with gate and lifecycle counters.
    List,
    /// Show one call.
    Show {
        /// Call id.
        call_id: String,
    },
    /// Answer a ringing incoming call.
    Accept {
        /// Call id.
        call_id: String,
        /// Video codec chosen from the caller's list. Repeat, best first.
        #[arg(long = "video-codec", value_name = "CODEC")]
        video_codecs: Vec<String>,
    },
    /// Decline a ringing incoming call.
    Reject {
        /// Call id.
        call_id: String,
    },
    /// End or cancel a call.
    Hangup {
        /// Call id.
        call_id: String,
    },
    /// Print the WebSocket URL that carries an accepted call's media.
    Media {
        /// Call id.
        call_id: String,
        /// Media lane: `audio`, `video`, `screen`, `data` or `rtcp`.
        #[arg(long = "type", value_name = "TYPE", default_value = "audio", value_parser = ["audio", "video", "screen", "data", "rtcp"])]
        media_type: String,
    },
}

/// Remote exec sub-actions (`x0x exec sessions`, `x0x exec cancel <id>`, `x0x exec result <id>`).
#[derive(Subcommand)]
enum ExecSub {
    /// List exec sessions originated by this local daemon.
    Sessions,
    /// Cancel an in-flight exec request by id.
    Cancel {
        /// Request id to cancel.
        request_id: String,
        /// Optional target agent id the request was sent to.
        #[arg(long)]
        agent_id: Option<String>,
    },
    /// Read the state and result of a request started with `--async`.
    Result {
        /// Request id returned by `x0x exec --async`.
        request_id: String,
    },
}

/// Presence subcommands.
#[derive(Subcommand)]
enum PresenceSub {
    /// List all currently online agents (network view, non-blocked).
    Online,
    /// FOAF random-walk discovery of nearby agents (social view: Trusted + Known).
    Foaf {
        /// Maximum hop count for the random walk (1–5).
        #[arg(long, default_value = "3")]
        ttl: u8,
        /// Query timeout in milliseconds.
        #[arg(long, default_value = "5000")]
        timeout_ms: u64,
    },
    /// Find a specific agent by ID via FOAF random walk.
    Find {
        /// Agent ID (hex, 64 chars).
        id: String,
        /// Maximum hop count for the random walk (1–5).
        #[arg(long, default_value = "3")]
        ttl: u8,
        /// Query timeout in milliseconds.
        #[arg(long, default_value = "5000")]
        timeout_ms: u64,
    },
    /// Get local cache presence status for an agent (no network I/O).
    Status {
        /// Agent ID (hex, 64 chars).
        id: String,
    },
    /// Stream presence online/offline events (Server-Sent Events).
    Events,
}

#[derive(Subcommand)]
enum AgentsSub {
    /// List discovered agents.
    List {
        /// Include TTL-expired agents.
        #[arg(long)]
        unfiltered: bool,
    },
    /// Get details for a discovered agent.
    Get {
        /// Agent ID (hex).
        agent_id: String,
        /// Wait (up to the daemon's fixed 10 s discovery window) for the agent
        /// to appear in the local cache before answering.
        #[arg(long)]
        wait: bool,
        /// Wait up to this many seconds (1..=300) for the agent to be
        /// discovered reactively before answering. 0 reads the cache at once.
        #[arg(long, value_name = "SECS")]
        wait_secs: Option<u64>,
    },
    /// Find an agent on the network (3-stage lookup).
    Find {
        /// Agent ID (hex).
        agent_id: String,
    },
    /// Check agent reachability (direct vs coordinated).
    Reachability {
        /// Agent ID (hex).
        agent_id: String,
    },
    /// Resolve an agent to its current discovered machine endpoint.
    Machine {
        /// Agent ID (hex).
        agent_id: String,
    },
    /// List agents belonging to a user.
    ByUser {
        /// User ID (hex).
        user_id: String,
    },
}

#[derive(Subcommand)]
enum ContactsSub {
    /// List all contacts.
    List,
    /// Add a new contact.
    Add {
        /// Agent ID (hex).
        agent_id: String,
        /// Trust level: blocked, unknown, known (default), trusted.
        #[arg(long)]
        trust: Option<String>,
        /// Optional display label.
        #[arg(long)]
        label: Option<String>,
    },
    /// Update a contact's trust level, identity type, or local label.
    Update {
        /// Agent ID (hex).
        agent_id: String,
        /// New trust level.
        #[arg(long)]
        trust: Option<String>,
        /// New identity type.
        #[arg(long)]
        identity_type: Option<String>,
        /// New local label (empty string clears).
        #[arg(long)]
        label: Option<String>,
    },
    /// Remove a contact.
    Remove {
        /// Agent ID (hex).
        agent_id: String,
    },
    /// Revoke a contact.
    Revoke {
        /// Agent ID (hex).
        agent_id: String,
        /// Reason for revocation.
        #[arg(long)]
        reason: String,
    },
    /// List revocations for a contact.
    Revocations {
        /// Agent ID (hex).
        agent_id: String,
    },
    /// Accept direct messages from an agent without trusting it. Works
    /// without a user key, and before the agent has written.
    AllowDm {
        /// Agent ID (hex).
        agent_id: String,
    },
    /// Remove the DM-allow record that `allow-dm` or
    /// `direct requests accept --allow-dm` stored.
    RevokeDm {
        /// Agent ID (hex).
        agent_id: String,
    },
    /// Count, or remove, the Unknown contacts that hold nothing you or a
    /// direct message put there.
    Prune {
        /// Remove nothing and report the count (defaults to true when
        /// omitted; pass `--dry-run false` to remove the contacts).
        #[arg(long, value_name = "BOOL")]
        dry_run: Option<bool>,
        /// Keep a contact that was added less than this many seconds ago.
        #[arg(long, value_name = "SECONDS")]
        older_than_secs: Option<u64>,
    },
    /// Ask an agent to connect, and answer the agents that ask you.
    Requests {
        #[command(subcommand)]
        sub: ContactRequestsSub,
    },
}

#[derive(Subcommand)]
enum ContactRequestsSub {
    /// List the received requests that wait for your decision.
    List,
    /// Send a contact request with this agent's signed card. The recipient
    /// answers only if it accepts.
    Send {
        /// Agent ID (hex).
        agent_id: String,
        /// Owner user ID (hex) that the agent must have, or it drops the request.
        #[arg(long)]
        to_user_id: Option<String>,
        /// Plain-text introduction, at most 280 characters.
        #[arg(long)]
        note: Option<String>,
        /// This agent's own signed card as a compact v3 link (made by the daemon
        /// when omitted).
        #[arg(long)]
        card_link: Option<String>,
    },
    /// List the sent requests that an accept can still answer.
    Outbound,
    /// Accept a request: allow the agent's direct messages, and send it this
    /// agent's signed card. It does not make the agent trusted.
    Accept {
        /// Agent ID (hex) of the sender.
        agent_id: String,
        /// Request ID (64 hex chars) from `contacts requests list`.
        request_id: String,
    },
    /// Dismiss a request without telling the sender. More requests from it, or
    /// from its verified owner, are dropped for 30 days.
    Dismiss {
        /// Agent ID (hex) of the sender.
        agent_id: String,
    },
}

#[derive(Subcommand)]
enum MachinesSub {
    /// List discovered machine endpoints.
    Discovered {
        /// Include TTL-expired machines.
        #[arg(long)]
        unfiltered: bool,
    },
    /// Get details for a discovered machine endpoint.
    Get {
        /// Machine ID (hex).
        machine_id: String,
        /// Wait for the machine to appear before returning.
        #[arg(long)]
        wait: bool,
    },
    /// List machine endpoints belonging to a user.
    ByUser {
        /// User ID (hex).
        user_id: String,
    },
    /// Connect to a discovered machine endpoint.
    Connect {
        /// Machine ID (hex).
        machine_id: String,
    },
    /// List machines for a contact.
    List {
        /// Agent ID (hex).
        agent_id: String,
    },
    /// Add a machine record.
    Add {
        /// Agent ID (hex).
        agent_id: String,
        /// Machine ID (hex).
        machine_id: String,
        /// Optional label for the machine record.
        #[arg(long)]
        label: Option<String>,
        /// Pin this machine.
        #[arg(long)]
        pin: bool,
    },
    /// Remove a machine record.
    Remove {
        /// Agent ID (hex).
        agent_id: String,
        /// Machine ID (hex).
        machine_id: String,
    },
    /// Pin a machine to a contact.
    Pin {
        /// Agent ID (hex).
        agent_id: String,
        /// Machine ID (hex).
        machine_id: String,
    },
    /// Unpin a machine from a contact.
    Unpin {
        /// Agent ID (hex).
        agent_id: String,
        /// Machine ID (hex).
        machine_id: String,
    },
}

#[derive(Subcommand)]
enum TrustSub {
    /// Quick-set trust level for an agent.
    Set {
        /// Agent ID (hex).
        agent_id: String,
        /// Trust level: blocked, unknown, known, trusted. `trusted` delivers
        /// DMs directly (and releases queued DMs from that sender); `known`
        /// leaves DMs queued (with a verified owner certificate) or refused
        /// (otherwise). Run on the recipient.
        level: String,
    },
    /// Evaluate contact-list trust for an agent+machine pair (reads the
    /// contact list only, so `Unknown` for your own other machines is expected).
    Evaluate {
        /// Agent ID (hex).
        agent_id: String,
        /// Machine ID (hex).
        machine_id: String,
    },
    /// Manage synced per-human allow/block decisions across the owner's machines.
    Users {
        #[command(subcommand)]
        sub: TrustUsersSub,
    },
}

#[derive(Subcommand)]
enum TrustUsersSub {
    /// List synced per-human allow/block decisions.
    List {
        /// Include removed (tombstoned) decisions.
        #[arg(long)]
        include_removed: bool,
    },
    /// Allow or block a human across the owner's machines.
    Set {
        /// Human user ID (64 lowercase hex chars).
        user_id: String,
        /// Decision state: allowed or blocked.
        #[arg(long, value_parser = ["allowed", "blocked"])]
        state: String,
        /// Optional human-readable label.
        #[arg(long)]
        label: Option<String>,
    },
    /// Remove a per-human allow/block decision (tombstone).
    Remove {
        /// Human user ID (64 lowercase hex chars).
        user_id: String,
    },
}

#[derive(Subcommand)]
enum DirectSub {
    /// Establish a direct connection to an agent.
    Connect {
        /// Agent ID (hex).
        agent_id: String,
        /// Wait up to this many seconds (1..=300) for the agent to be
        /// discovered and reachable before returning. 0 tries once.
        #[arg(long, value_name = "SECS")]
        wait: Option<u64>,
    },
    /// Send a direct message to an agent.
    Send {
        /// Agent ID (hex) or local alias from `x0x alias list`.
        agent_id: String,
        /// Message payload.
        message: String,
        /// Opt-in: wait up to this many ms for a post-send liveness probe
        /// (ant-quic 0.27.1 `probe_peer`). Response includes RTT or reason;
        /// `rtt_ms` is null when recent traffic already proved the peer live
        /// (`source: "recent_activity"`).
        /// Needs a direct QUIC connection: for a gossip-only peer a durably
        /// acked send reports the send-to-ACK RTT (`source: "durable_ack"`),
        /// otherwise `error: "no_direct_connection"` (#2658).
        #[arg(long)]
        require_ack_ms: Option<u64>,
        /// Prefer the raw QUIC lane when a connection already exists
        /// (falls back to the reliable lane on error unless
        /// --stop-fallback-on-raw-error is set). The daemon defaults this
        /// to TRUE when the field is omitted, so the flag takes an explicit
        /// `true|false` — `false` is the only way to restore the
        /// pre-v0.37.0 gossip-first behavior. Ignored by durable sends (the
        /// default), which go through the recipient's gossip inbox by
        /// design; a successful durable send to another agent reports
        /// `path: gossip_inbox`. It only affects sends with
        /// --no-durable-ack.
        #[arg(long, value_name = "BOOL")]
        prefer_raw_quic_if_connected: Option<bool>,
        /// With --prefer-raw-quic-if-connected: how long (ms) to wait for
        /// the raw-lane receive ACK before treating it as lost.
        #[arg(long)]
        raw_quic_receive_ack_ms: Option<u64>,
        /// With --prefer-raw-quic-if-connected: fail instead of falling
        /// back to the reliable lane when the raw lane errors.
        #[arg(long)]
        stop_fallback_on_raw_error: bool,
        /// Require gossip delivery instead of a direct connection
        /// (diagnostic toggle for the transport-selection matrix).
        #[arg(long)]
        require_gossip: bool,
        /// Opt out of ADR 0030 durable delivery: succeed as soon as the
        /// recipient accepts the envelope, instead of requiring proof it was
        /// durably committed. Use to reach a peer that has not upgraded —
        /// without this flag such a peer answers 409
        /// `recipient_ack_semantics_unavailable`.
        #[arg(long)]
        no_durable_ack: bool,
        /// Stable idempotency key for this logical send (1-128 chars of
        /// [a-z0-9], '-', '_', '.', ':'). Resending the same value to the same
        /// recipient is a retry of one request, not a second message.
        ///
        /// Requires durable delivery: only the durable receiver path consults
        /// the id, so pairing it with --no-durable-ack would promise an
        /// idempotency guarantee nothing enforces. Rejected here rather than
        /// after a round trip to the daemon, which refuses the same pair.
        #[arg(long, conflicts_with = "no_durable_ack")]
        logical_id: Option<String>,
        /// Deliver durably until this unix-ms deadline (#1109): the daemon
        /// stores the send, answers 202 `outcome: "queued"`, and retries
        /// (holding a recipient that has not advertised durable delivery
        /// yet) until the durable ACK or the deadline. At most 24 h ahead;
        /// needs --logical-id (so it cannot be used with --no-durable-ack).
        /// Check the outcome with `x0x direct receipt`.
        #[arg(long, requires = "logical_id")]
        deliver_until_ms: Option<u64>,
        /// Per-attempt ACK timeout for this send (#2378), clamped by the
        /// daemon to 2000-20000 ms; the default is 8000 ms. Not
        /// --require-ack-ms, which is a post-send liveness probe.
        #[arg(long, conflicts_with = "deliver_until_ms")]
        ack_timeout_ms: Option<u64>,
        /// Override how long the daemon queues a durable send on a retryable
        /// failure (seconds, or 90s / 15m / 2h; at most 24 h). Durable sends
        /// already queue for up to 24 h by default; pass `--no-queue` to opt
        /// out. When queued, the daemon answers 202 `outcome: "queued"` (exit
        /// 0, not yet delivered; follow up with `x0x direct receipt`).
        #[arg(
            long,
            value_name = "DURATION",
            value_parser = commands::direct::parse_queue_on_timeout,
            conflicts_with_all = ["deliver_until_ms", "no_durable_ack"]
        )]
        queue_on_timeout: Option<u64>,
        /// Disable default 24 h outbox queueing on retryable failures (sends
        /// `queue_on_ack_timeout_ms: 0` so the daemon answers 504/502/503
        /// immediately instead of 202 `outcome: "queued"`).
        #[arg(long, conflicts_with_all = ["queue_on_timeout", "deliver_until_ms"])]
        no_queue: bool,
        /// Print the daemon's whole response, not just the one-line outcome
        /// (`--json` always prints the whole response).
        #[arg(long, short)]
        verbose: bool,
        /// Target rider sub-agent ID (64-hex) on a same-owner daemon (#2469).
        /// Wraps the message in an owner-certified envelope so it lands in the
        /// target rider's inbox instead of the owner's general DM inbox. Same
        /// owner only; to message a rider on another owner's daemon, use
        /// `x0x harness dm --as <label> <daemon_agent_id> <sub_agent_id> <message>`.
        #[arg(long = "to-rider", value_name = "SUB_AGENT_ID")]
        to_rider: Option<String>,
    },
    /// Send one typing indicator to an agent that is connected now (#2879).
    /// The daemon needs `typing_indicators_enabled = true`. The indicator is
    /// never queued, stored or acknowledged.
    Typing {
        /// Recipient agent ID (64-hex).
        agent_id: String,
        /// Pass `false` when typing stopped. The default is `true`.
        #[arg(long, value_name = "BOOL")]
        active: Option<bool>,
    },
    /// List established direct connections.
    Connections,
    /// Show the outcome of a durable send by its logical id (#1109):
    /// delivered, delivered_late, queued, expired, failed, cancelled, pending
    /// or unknown. Pass `--wait <secs>` (capped at 86400 s / 24 h) to block on
    /// the daemon until a final state is reached or the timeout elapses.
    Receipt {
        /// The `--logical-id` the send used.
        logical_id: String,
        /// Recipient agent ID (hex) or a local alias.
        agent_id: String,
        /// Block on the daemon up to this many seconds (max 86400 s / 24 h;
        /// larger values are capped at 86400) until the send reaches a final
        /// state; returns immediately if already final.
        #[arg(long, value_name = "SECS")]
        wait: Option<u64>,
    },
    /// Cancel a queued durable send (#1109) that is still held: the daemon
    /// removes it and its receipt reads `cancelled`. An attempt already in
    /// flight is not recalled.
    Cancel {
        /// The `--logical-id` the queued send used.
        logical_id: String,
        /// Recipient agent ID (hex).
        agent_id: String,
    },
    /// Stream incoming direct messages and pending DM requests (deliver one request with `x0x direct requests accept <id>`; add `--trust-sender true` to trust the sender for future DMs).
    Events {
        /// Replay this many of the most recent stored DM rows and pending DM
        /// requests before the `live` marker (ADR-0023 §7). The value is a
        /// count of stored DM rows, not a duration; a bare `--backfill`
        /// defaults to 50.
        #[arg(long, num_args = 0..=1, default_missing_value = "50")]
        backfill: Option<usize>,
        /// Include daemon-internal protocol frames (`protocol/*`).
        #[arg(long)]
        include_protocol: bool,
    },
    /// Manage pending direct-message requests from verified non-trusted senders.
    Requests {
        #[command(subcommand)]
        sub: DirectRequestsSub,
    },
}

#[derive(Subcommand)]
enum DirectRequestsSub {
    /// List pending direct-message requests.
    List {
        /// Filter by sender agent ID (64 hex chars).
        #[arg(long)]
        sender_agent_id: Option<String>,
        /// Filter by verified sender owner user ID (64 hex chars).
        #[arg(long)]
        sender_user_id: Option<String>,
        /// Maximum number of requests to return (default 100, max 512).
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Accept a pending direct-message request and replay it into history and events.
    Accept {
        /// Request ID (32 hex chars).
        id: String,
        /// Promote the sender to Trusted for ongoing DMs (defaults to false when
        /// omitted; pass `--trust-sender true` to trust the sender).
        #[arg(long, value_name = "BOOL")]
        trust_sender: Option<bool>,
        /// Accept future DMs from the sender without trusting it.
        #[arg(long)]
        allow_dm: bool,
        /// Accept and replay all queued requests from the same sender.
        #[arg(long)]
        accept_all_from_sender: bool,
        /// Scope of the accept: `agent` (default) or `human` (allow sender's user_id).
        #[arg(long, value_parser = ["agent", "human"])]
        scope: Option<String>,
    },
    /// Drop a pending direct-message request without delivering it.
    Drop {
        /// Request ID (32 hex chars).
        id: String,
        /// Also block the sender and purge remaining requests from them.
        #[arg(long)]
        block_sender: bool,
    },
}

#[derive(Subcommand)]
enum GroupsSub {
    /// List all low-level MLS encryption groups.
    List,
    /// Create a raw MLS encrypted group.
    Create {
        /// Optional group ID (hex, auto-generated if omitted).
        #[arg(long)]
        id: Option<String>,
    },
    /// Get raw MLS group details.
    Get {
        /// Group ID (hex).
        group_id: String,
    },
    /// Add a member to a raw MLS group.
    AddMember {
        /// Group ID (hex).
        group_id: String,
        /// Agent ID to add (hex).
        agent_id: String,
    },
    /// Remove a member from a raw MLS group.
    RemoveMember {
        /// Group ID (hex).
        group_id: String,
        /// Agent ID to remove (hex).
        agent_id: String,
    },
    /// Retired in v0.67 (410 Gone): use `x0x group secure-encrypt`.
    Encrypt {
        /// Group ID (hex).
        group_id: String,
        /// Plaintext payload.
        payload: String,
    },
    /// Retired in v0.67 (410 Gone): use `x0x group secure-decrypt`.
    Decrypt {
        /// Group ID (hex).
        group_id: String,
        /// Ciphertext (base64).
        ciphertext: String,
        /// Epoch number.
        #[arg(long)]
        epoch: u64,
    },
    /// Manually clear a group's local fork-quarantine marker.
    Quarantine {
        #[command(subcommand)]
        sub: QuarantineSub,
    },
    /// Retired in v0.67 (410 Gone): encrypted named groups welcome joiners during the join.
    Welcome {
        /// Group ID (hex).
        group_id: String,
        /// Agent ID to welcome (hex).
        agent_id: String,
    },
}

/// `x0x mls quarantine …` — ADR-0064 local fork-quarantine ops.
#[derive(Subcommand)]
enum QuarantineSub {
    /// Clear the LOCAL fork-quarantine marker: clears on a node holding
    /// the group's owner user key (no flags needed); otherwise requires
    /// --force with --reason.
    Clear {
        /// Group ID (hex).
        group_id: String,
        /// Operator override: clear on a node without the owner key.
        #[arg(long)]
        force: bool,
        /// Audit-trail reason (required with --force).
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Subcommand)]
enum GroupSub {
    /// List all Spaces / named groups.
    List,
    /// Create a new named group.
    Create {
        /// Group name.
        name: String,
        /// Group description.
        #[arg(long)]
        description: Option<String>,
        /// Your display name in this group, stored in this daemon's roster. A
        /// listed SignedPublic group announces its group name in plaintext on
        /// its chat topic; a Hidden or MlsEncrypted group does not.
        #[arg(long)]
        display_name: Option<String>,
        /// Policy preset: private_secure | public_request_secure | public_open | public_announce.
        #[arg(long)]
        preset: Option<String>,
        /// Explicit full policy as JSON (mutually exclusive with --preset).
        /// The daemon echoes the effective policy back; a missing/mismatched
        /// echo (older daemon silently ignoring the field) fails loudly.
        #[arg(long)]
        policy: Option<String>,
        /// Discovery tags for public directory sharding (repeatable, max 16).
        #[arg(long = "tag", value_name = "TAG")]
        tags: Vec<String>,
    },
    /// Get group details.
    Info {
        /// Group ID.
        group_id: String,
    },
    /// List named-group members.
    Members {
        /// Group ID.
        group_id: String,
    },
    /// Add a member to a named group.
    AddMember {
        /// Group ID.
        group_id: String,
        /// Agent ID.
        agent_id: String,
        /// Optional display name for that member. This daemon always keeps it
        /// in its own roster. For a Hidden or MlsEncrypted group (for example
        /// `private_secure` or `public_request_secure`) it is never sent to
        /// other peers. For a listed SignedPublic group (`public_open`,
        /// `public_announce`) it is published in plaintext in the
        /// `MemberAdded` event on the group's metadata topic.
        #[arg(long)]
        display_name: Option<String>,
        /// Base64 TreeKEM key package for direct-add to encrypted groups
        /// (required when the group policy needs a key package; omit for
        /// invite-flow adds).
        #[arg(long, value_name = "BASE64")]
        key_package: Option<String>,
    },
    /// Remove a member from a named group.
    RemoveMember {
        /// Group ID.
        group_id: String,
        /// Agent ID.
        agent_id: String,
    },
    /// Generate an invite link.
    Invite {
        /// Group ID.
        group_id: String,
        /// Seconds until expiry (default: 7 days).
        #[arg(long, default_value = "604800")]
        expiry: u64,
    },
    /// Join a group via invite link.
    Join {
        /// Invite link (x0x://invite/...) or raw base64 token.
        invite: String,
        /// Your display name in this group. For a Hidden or MlsEncrypted group
        /// it stays on this daemon. For a listed SignedPublic group it is sent
        /// in plaintext in the signed join event and the `joined`
        /// announcement on the group's chat topic.
        #[arg(long)]
        display_name: Option<String>,
        /// Join this invite's group as your Home space (ADR-0038
        /// owner-axis join, #469). Home joins must pin the owner you
        /// expect, so this flag requires `--owner` (and vice versa).
        #[arg(long, requires = "owner")]
        home: bool,
        /// 64-hex-char user id of the Home owner you expect to be
        /// joining (the #469 pin; mismatch is rejected server-side as
        /// `owner_mismatch`). Only meaningful with `--home`.
        #[arg(long, value_name = "HEX", requires = "home")]
        owner: Option<String>,
        /// Block until membership is active and encryption keys are ready,
        /// or a terminal refusal/timeout lands on `/events` SSE.
        #[arg(long)]
        wait: bool,
        /// Maximum seconds to wait with `--wait` (default: 60).
        #[arg(long, value_name = "SECS", requires = "wait")]
        timeout: Option<u64>,
    },
    /// #477: show a group's join status (pending / typed terminal
    /// outcome).
    JoinStatus {
        /// Group ID.
        group_id: String,
        /// Block until membership is active and encryption keys are ready,
        /// or a terminal refusal/timeout lands on `/events` SSE.
        #[arg(long)]
        wait: bool,
        /// Maximum seconds to wait with `--wait` (default: 60).
        #[arg(long, value_name = "SECS", requires = "wait")]
        timeout: Option<u64>,
    },
    /// Set your display name in a group.
    SetName {
        /// Group ID.
        group_id: String,
        /// Display name.
        name: String,
    },
    /// Leave this group; if you are the only member this deletes the group
    /// (last admin is blocked while other members remain). If you are not a
    /// member, forgets the Space on this daemon only (durable API token;
    /// nothing is sent to the group).
    Leave {
        /// Group ID.
        group_id: String,
    },
    /// Update group name and/or description (admin+).
    Update {
        /// Group ID.
        group_id: String,
        /// New name. (`--new-name`, not `--name`: the global `--name` instance
        /// selector reserves that long flag.)
        #[arg(long = "new-name")]
        new_name: Option<String>,
        /// New description.
        #[arg(long)]
        description: Option<String>,
    },
    /// Update the group's access policy (admin+).
    #[command(
        after_help = "Confidentiality upgrades:\n  Changing a group to mls_encrypted after creation is not supported (the group\n  was not created mls_encrypted). Transitioning directly or via --preset\n  private_secure / public_request_secure is rejected with HTTP 422\n  (confidentiality_upgrade_unsupported). Create a new private_secure group\n  and invite members instead."
    )]
    Policy {
        /// Group ID.
        group_id: String,
        /// Preset: private_secure | public_request_secure | public_open | public_announce.
        #[arg(long)]
        preset: Option<String>,
        /// Discoverability: hidden | listed_to_contacts | public_directory.
        #[arg(long)]
        discoverability: Option<String>,
        /// Admission: invite_only | request_access | open_join.
        #[arg(long)]
        admission: Option<String>,
        /// Confidentiality: mls_encrypted | signed_public (changing to mls_encrypted after creation is not supported).
        #[arg(long)]
        confidentiality: Option<String>,
        /// Read access: members_only | public.
        #[arg(long)]
        read_access: Option<String>,
        /// Write access: members_only | moderated_public | admin_only.
        #[arg(long)]
        write_access: Option<String>,
    },
    /// Change a member's role (admin+).
    #[command(
        after_help = "Assignable roles:\n  admin   Full group control: membership, policy, rekey, and delete.\n  member  Group participant.\n\nLegacy owner entries render/read as admin-equivalent but cannot be assigned. Keep the admin set small; do not map softer application roles onto x0x Admin."
    )]
    SetRole {
        /// Group ID.
        group_id: String,
        /// Target agent hex.
        agent_id: String,
        /// Role to assign: admin | member.
        role: String,
    },
    /// Re-seat a forked or removed node by hand (admin+, ADR 0109 §3).
    Reseat {
        /// Group ID.
        group_id: String,
        /// Agent hex of the node to re-seat.
        agent_id: String,
        /// The operator's reason (required, non-empty).
        #[arg(long)]
        reason: String,
        /// The basis as JSON, e.g.
        /// '{"kind":"removal","revision":7,"state_hash":"..."}'.
        #[arg(long)]
        basis: String,
    },
    /// Show this node's ADR 0109 recovery state for a group.
    Recovery {
        /// Group ID.
        group_id: String,
    },
    /// Self-rebind this agent's renewed certificate into its seat before
    /// the cutoff `not_after − τ` (ADR 0110 §4a).
    RebindCertificate {
        /// Group ID.
        group_id: String,
        /// This agent's hex ID (the seat to rebind).
        agent_id: String,
        /// Renewed certificate, base64 storage encoding (the
        /// `certificate.storage_b64` of `x0x owner agents issue`). Defaults
        /// to the daemon's loaded agent certificate.
        #[arg(long)]
        certificate: Option<String>,
    },
    /// Ban a member (admin+).
    Ban {
        /// Group ID.
        group_id: String,
        /// Agent hex.
        agent_id: String,
    },
    /// Unban a member (admin+).
    Unban {
        /// Group ID.
        group_id: String,
        /// Agent hex.
        agent_id: String,
    },
    /// List join requests for a group (admin+).
    Requests {
        /// Group ID.
        group_id: String,
    },
    /// Submit a join request for a RequestAccess group.
    RequestAccess {
        /// Group ID.
        group_id: String,
        /// Optional message to the admins.
        #[arg(long)]
        message: Option<String>,
        /// Block until the request is approved (with membership active and
        /// encryption keys ready) or rejected/refused/timed out via `/events` SSE.
        #[arg(long)]
        wait: bool,
        /// Maximum seconds to wait with `--wait` (default: 60).
        #[arg(long, value_name = "SECS", requires = "wait")]
        timeout: Option<u64>,
    },
    /// Approve a pending join request (admin+).
    ApproveRequest {
        /// Group ID.
        group_id: String,
        /// Request ID.
        request_id: String,
    },
    /// Reject a pending join request (admin+).
    RejectRequest {
        /// Group ID.
        group_id: String,
        /// Request ID.
        request_id: String,
    },
    /// Cancel your own pending join request.
    CancelRequest {
        /// Group ID.
        group_id: String,
        /// Request ID.
        request_id: String,
    },
    /// List locally known discoverable groups (optionally filtered).
    Discover {
        /// Tag, name, or group ID substring.
        #[arg(long)]
        q: Option<String>,
        /// Exact normalized tag filter (repeatable, combined with AND; max 16).
        #[arg(long)]
        tag: Vec<String>,
        /// Maximum number of groups to return (1..=500).
        #[arg(long)]
        limit: Option<usize>,
        /// Exclusive group_id cursor for pagination.
        #[arg(long)]
        after: Option<String>,
    },
    /// Browse PublicDirectory groups observed via shard gossip.
    DiscoverNearby,
    /// List active directory-shard subscriptions.
    DiscoverSubscriptions,
    /// Subscribe to a tag/name/id directory shard.
    DiscoverSubscribe {
        /// Shard kind: tag | name | id.
        kind: String,
        /// Key (tag string, name word, or group id). Required unless --shard given.
        #[arg(long)]
        key: Option<String>,
        /// Direct shard id (u32). Skips key normalisation.
        #[arg(long)]
        shard: Option<u32>,
    },
    /// Unsubscribe from a directory shard.
    DiscoverUnsubscribe {
        /// Shard kind: tag | name | id.
        kind: String,
        /// Shard id.
        shard: u32,
    },
    /// Fetch a group card by group ID.
    Card {
        /// Group ID.
        group_id: String,
    },
    /// Import a signed group card from a JSON file (or `-` for stdin).
    CardImport {
        /// Path to signed-card JSON, or `-` for stdin.
        path: String,
    },
    /// Publish a message to a group (SignedPublic) or encrypted Space (MlsEncrypted).
    Send {
        /// Group ID.
        group_id: String,
        /// Message body (UTF-8).
        body: String,
        /// Message kind: chat (default) | announcement (SignedPublic only).
        #[arg(long)]
        kind: Option<String>,
        /// msg_id of the thread root (64 lowercase hex). ADR-0029 (SignedPublic only).
        #[arg(long)]
        thread_root: Option<String>,
        /// msg_id of the direct parent reply target (64 lowercase hex). ADR-0029.
        /// Requires --thread-root to also be set (SignedPublic only).
        #[arg(long)]
        reply_to: Option<String>,
        /// Structured mentions (ADR-0040): hex AgentIds of mentioned
        /// agents, routed daemon-side (repeatable).
        #[arg(long = "mentions", value_name = "AGENT_ID")]
        mentions: Vec<String>,
        /// Hex delegation digest authorizing send-as attribution
        /// (ADR-0040): the local agent signs with its own key; receivers
        /// verify actor=local, delegator=from_agent (SignedPublic only).
        #[arg(long, value_name = "HEX")]
        delegation_digest: Option<String>,
    },
    /// Issue a signed delegation to another agent (ADR-0040). Effective on
    /// durable group-history commit; the DM handoff is a notification.
    Delegate {
        /// Group ID.
        group_id: String,
        /// Hex AgentId of the delegate.
        #[arg(long)]
        to_agent: String,
        /// Authority scope: task_execute | send_as.
        #[arg(long)]
        scope: String,
        /// Granted verbs, a subset of the scope's verbs (repeatable;
        /// default: all of them — claim+complete for task_execute,
        /// send_public_message for send_as).
        #[arg(long = "verb", value_name = "VERB")]
        verbs: Vec<String>,
        /// Hex TaskId (required for task_execute).
        #[arg(long)]
        task: Option<String>,
        /// Unix-ms expiry (required — authority is bounded).
        #[arg(long)]
        expiry_ms: u64,
        /// Hex parent delegation digest (re-delegation, depth 2).
        #[arg(long)]
        parent: Option<String>,
    },
    /// List effective delegations in a group (re-derived from history).
    Delegations {
        /// Group ID.
        group_id: String,
    },
    /// Retrieve messages for a group (SignedPublic) or encrypted Space (MlsEncrypted).
    Messages {
        /// Group ID.
        group_id: String,
        /// Only messages in the thread rooted at this msg_id
        /// (64 lowercase hex, ADR-0029, SignedPublic only).
        #[arg(long)]
        thread_root: Option<String>,
        /// Maximum number of messages to return (1..=500).
        #[arg(long)]
        limit: Option<usize>,
        /// Return messages strictly older than this unix-ms timestamp.
        #[arg(long)]
        before: Option<u64>,
    },
    /// Request authority-committed membership in a discovered OpenJoin SignedPublic group.
    OpenJoin {
        /// Group ID.
        group_id: String,
        /// Optional display name in this group.
        #[arg(long)]
        display_name: Option<String>,
        /// Block until membership is active or a terminal refusal/timeout
        /// lands on `/events` SSE.
        #[arg(long)]
        wait: bool,
        /// Maximum seconds to wait with `--wait` (default: 60).
        #[arg(long, value_name = "SECS", requires = "wait")]
        timeout: Option<u64>,
        /// Allow joining a legacy group card that lacks a verified creation_nonce or trusted signer.
        #[arg(long)]
        allow_unproven_legacy: bool,
    },
    /// Inspect the state-commit chain for a group.
    State {
        /// Group ID.
        group_id: String,
    },
    /// Read retained state-commit history (members only, paged).
    StateCommits {
        /// Group ID.
        group_id: String,
        /// Only return commits with revision >= this value.
        #[arg(long, default_value_t = 0)]
        from_revision: u64,
        /// Page size (daemon caps at 500).
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Advance the state-commit chain and republish the signed card.
    StateSeal {
        /// Group ID.
        group_id: String,
    },
    /// Irreversibly delete for everyone (admin+); retains a withdrawn keyless
    /// terminality marker. To forget a Space you are not a member of on this
    /// daemon only, use `x0x group leave`.
    #[command(alias = "state-withdraw")]
    Delete {
        /// Group ID.
        group_id: String,
    },
    /// Encrypt content with the group's current shared secret (member-only).
    SecureEncrypt {
        /// Group ID.
        group_id: String,
        /// Payload — either raw UTF-8 or @path-to-file.
        payload: String,
    },
    /// Decrypt group shared-secret ciphertext (member-only).
    SecureDecrypt {
        /// Group ID.
        group_id: String,
        /// Base64 ciphertext.
        ciphertext_b64: String,
        /// Base64 nonce (12 bytes). Optional: shared-secret ciphertexts
        /// carry their own nonce; omit for TreeKEM envelopes.
        nonce_b64: Option<String>,
        /// Secret epoch the ciphertext was produced under. Optional
        /// (defaults to the current epoch when omitted).
        secret_epoch: Option<u64>,
    },
    /// Re-seal the current shared secret to a recipient (admin+).
    SecureReseal {
        /// Group ID.
        group_id: String,
        /// Recipient agent hex (must be an active member with a KEM public key).
        recipient: String,
    },
    /// Adversarial test: attempt to open an envelope with this daemon's KEM key.
    SecureOpenEnvelope {
        /// Path to envelope JSON, or `-` for stdin.
        path: String,
    },
    /// Group-scoped encrypted stores (#341).
    Store {
        #[command(subcommand)]
        sub: GroupStoreSub,
    },
}

/// `x0x group store` subcommands (#341 encrypted group stores).
#[derive(Subcommand)]
enum GroupStoreSub {
    /// Open a group-scoped ENCRYPTED store bound to a named secure group.
    ///
    /// Member-gated; the group must be MlsEncrypted on the GSS plane
    /// (ADR-0010). Every publication is sealed under the group's current
    /// secret epoch and the v1 write rule is active group membership.
    /// Idempotent: re-opening returns the existing store's metadata.
    Create {
        /// Group ID.
        #[arg(value_name = "GROUP_ID")]
        group_id: String,
        /// Store name — the store identity derives from (group, name), so
        /// every member converges on the same store id and topic.
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Review and explicitly import viewer-owned legacy Wiki/Web stores.
    Legacy {
        #[command(subcommand)]
        sub: GroupStoreLegacySub,
    },
}

/// `x0x group store legacy` subcommands (#565 migration gate).
#[derive(Subcommand)]
enum GroupStoreLegacySub {
    /// List exact local legacy snapshots available for review and import.
    Imports {
        /// Canonical stable group ID (short aliases are rejected).
        #[arg(value_name = "GROUP_ID")]
        group_id: String,
        /// Legacy application name: `wiki` or `web`.
        #[arg(value_name = "APP")]
        app: String,
    },
    /// Download one exact legacy snapshot without changing it.
    Download {
        /// Canonical stable group ID (short aliases are rejected).
        #[arg(value_name = "GROUP_ID")]
        group_id: String,
        /// Legacy application name: `wiki` or `web`.
        #[arg(value_name = "APP")]
        app: String,
        /// Exact source store ID returned by `legacy imports`.
        #[arg(value_name = "SOURCE_ID")]
        source_id: String,
        /// Stable key returned for a pending import snapshot.
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Import one reviewed snapshot under the current writer's endorsement.
    Import {
        /// Canonical stable group ID (short aliases are rejected).
        #[arg(value_name = "GROUP_ID")]
        group_id: String,
        /// Legacy application name: `wiki` or `web`.
        #[arg(value_name = "APP")]
        app: String,
        /// Exact source store ID returned by `legacy imports`.
        #[arg(value_name = "SOURCE_ID")]
        source_id: String,
        /// Digest returned by `legacy imports` or `legacy download`.
        #[arg(long)]
        source_digest: String,
        /// Stable retry key for these exact import arguments.
        #[arg(long)]
        idempotency_key: String,
    },
}

#[derive(Subcommand)]
enum StoreSub {
    /// List all stores.
    List,
    /// Create a new store.
    Create {
        /// Store name.
        name: String,
        /// Gossip topic for sync.
        topic: String,
        /// Access policy: "signed" (default), "append_only" (existing keys
        /// are immutable — no update, no delete, even by the owner), or
        /// "self_keyed" (owner-free directory; writers are bound to their
        /// AgentId key prefix).
        #[arg(long)]
        policy: Option<String>,
    },
    /// Join an existing store by topic.
    ///
    /// `--owner` (hex AgentId of the authoritative owner) anchors an
    /// owner-anchored join; OMIT it for `--policy self_keyed` owner-free
    /// directory stores (issue #340), where writers are bound to their
    /// AgentId key prefix instead of an owner.
    Join {
        /// Gossip topic.
        topic: String,
        /// Hex-encoded AgentId of the authoritative owner anchor. Required
        /// for owner-anchored joins; must be omitted for self_keyed stores.
        #[arg(long, value_name = "AGENT_ID")]
        owner: Option<String>,
        /// Join policy override: `self_keyed` for owner-free directory
        /// stores (the daemon infers the default otherwise).
        #[arg(long)]
        policy: Option<String>,
        /// Wait up to this many milliseconds on the server for the store's
        /// initial sync to arrive before returning (bounded at 30000 ms).
        #[arg(long, value_name = "MS")]
        wait_ms: Option<u64>,
    },
    /// List keys in a store.
    Keys {
        /// Store ID (topic).
        store_id: String,
    },
    /// Put a value.
    Put {
        /// Store ID (topic).
        store_id: String,
        /// Key name.
        key: String,
        /// Value (string).
        value: String,
        /// Content type.
        #[arg(long)]
        content_type: Option<String>,
    },
    /// Get a value.
    Get {
        /// Store ID (topic).
        store_id: String,
        /// Key name.
        key: String,
    },
    /// Remove a key.
    Rm {
        /// Store ID (topic).
        store_id: String,
        /// Key name.
        key: String,
        /// `publish`: when this replica does not hold the key, publish the
        /// removal for the replicas that do.
        #[arg(long, value_parser = ["publish"])]
        absent: Option<String>,
    },
    /// Delete a local key-value store, unsubscribe its gossip topics, and remove local state.
    Delete {
        /// Store ID (topic).
        store_id: String,
    },
}

#[derive(Subcommand)]
enum TasksSub {
    /// List all task lists.
    List,
    /// Create a new task list.
    Create {
        /// Task list name.
        name: String,
        /// Gossip topic for sync.
        topic: String,
    },
    /// Show tasks in a list.
    Show {
        /// Task list ID.
        list_id: String,
    },
    /// Add a task to a list.
    Add {
        /// Task list ID.
        list_id: String,
        /// Task title.
        title: String,
        /// Task description.
        #[arg(long)]
        description: Option<String>,
    },
    /// Claim a task.
    Claim {
        /// Task list ID.
        list_id: String,
        /// Task ID.
        task_id: String,
        /// Local-replica fencing precondition: echo the `fence_token`
        /// from a prior GET/mutation verbatim; a mismatch is rejected
        /// with 409 and nothing changes.
        #[arg(long)]
        fence_token: Option<String>,
        /// Hex delegation digest (ADR-0040) authorizing this claim under
        /// a `task_execute` delegation; invalid digests are rejected 403.
        #[arg(long)]
        delegation: Option<String>,
    },
    /// Mark a task as complete.
    Complete {
        /// Task list ID.
        list_id: String,
        /// Task ID.
        task_id: String,
        /// Local-replica fencing precondition (see `tasks claim`).
        #[arg(long)]
        fence_token: Option<String>,
        /// Hex delegation digest (ADR-0040; see `tasks claim`).
        #[arg(long)]
        delegation: Option<String>,
    },
    /// Delete a local task list, unsubscribe its gossip topics, and remove local state.
    Delete {
        /// Task list ID (topic).
        list_id: String,
    },
}

#[derive(Subcommand)]
enum WsSub {
    /// List active WebSocket sessions.
    Sessions,
    /// Print the WebSocket URL for the direct-messaging stream.
    Direct {
        /// Replay this many of the most recent stored DM rows before the
        /// `live` marker (ADR-0023 §7). The value is a count of stored DM
        /// rows, not a duration; a bare `--backfill` defaults to 50.
        #[arg(long, num_args = 0..=1, default_missing_value = "50")]
        backfill: Option<usize>,
        /// Include daemon-internal protocol frames (`protocol/*`).
        #[arg(long)]
        include_protocol: bool,
        /// Include ephemeral typing indicators (`direct.typing`).
        #[arg(long)]
        include_typing: bool,
    },
    /// Print the WebSocket URL for an owner-only raw binary WebRtcV1 data lane.
    Webrtc {
        /// Target peer agent ID (64 hex digits).
        peer: String,
        /// Lane type (only `data` is accepted).
        #[arg(long = "type", value_name = "TYPE", default_value = "data", value_parser = ["data"])]
        media_type: String,
    },
}

#[derive(Subcommand)]
enum ReportSub {
    /// List verified problem reports received over direct messaging (#2157).
    List,
    /// Inspect one received problem report by its `report_id` (#2157).
    Get {
        /// 32-character hex report_id returned by `x0x report list`.
        id: String,
    },
}

#[derive(Subcommand)]
enum FeedbackSub {
    /// Draft a sanitized Markdown debrief locally for human review (never sends).
    Draft {
        /// Output file path (`-` prints to stdout; default writes `./x0x-feedback-draft-<unix-secs>.md` without overwriting).
        #[arg(long, short = 'o', value_name = "PATH")]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum AliasSub {
    /// Add a local alias mapping `agent@owner` (or bare alias) to a 64-hex agent id and optional harness id.
    Add {
        /// Alias name (lowercase letters, digits, '-', '_', '.', at most one '@').
        alias: String,
        /// Target daemon agent id (64 hex chars).
        agent_id: String,
        /// Optional target harness sub-agent id (64 hex chars) as positional arg.
        #[arg(value_name = "HARNESS_ID", conflicts_with = "harness_id")]
        positional_harness_id: Option<String>,
        /// Optional target harness sub-agent id (64 hex chars).
        #[arg(long = "harness-id", value_name = "SUB_AGENT_ID")]
        harness_id: Option<String>,
    },
    /// List local contact aliases stored in `<data_dir>/aliases.json`.
    List,
    /// Remove a local contact alias.
    #[command(alias = "rm")]
    Remove {
        /// Alias name to remove.
        alias: String,
    },
}

// ── Main ────────────────────────────────────────────────────────────────

/// #478: the Rust runtime starts with SIGPIPE ignored, so once an early-
/// closing consumer (`x0x routes | head`) drops the read end every later
/// `println!` fails with EPIPE and std aborts with "failed printing to
/// stdout: Broken pipe" — a panic that hides the real output. Restore the
/// conventional Unix disposition so the CLI exits silently instead. Network
/// sockets are unaffected: std sends with `MSG_NOSIGNAL` (Linux) and sets
/// `SO_NOSIGPIPE` (macOS/BSD) on every socket.
#[cfg(unix)]
fn reset_sigpipe_to_default() {
    // SAFETY: `signal(2)` only swaps the process-wide SIGPIPE disposition to
    // the kernel default; it touches no Rust-owned memory and runs once at
    // startup before any output is written.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

fn parse_enrol_wake_budgets(
    raw_overrides: &[String],
    max_wakes_per_hour: Option<usize>,
    max_wakes_per_day: Option<usize>,
) -> anyhow::Result<commands::harness::EnrolWakeBudgets> {
    if max_wakes_per_hour == Some(0) {
        anyhow::bail!("--max-wakes-per-hour must be >= 1");
    }
    if max_wakes_per_day == Some(0) {
        anyhow::bail!("--max-wakes-per-day must be >= 1");
    }
    if max_wakes_per_hour.is_some_and(|h| h > x0x_api::harness::MAX_WAKE_BUDGET_CEILING) {
        anyhow::bail!(
            "--max-wakes-per-hour must be <= {}",
            x0x_api::harness::MAX_WAKE_BUDGET_CEILING
        );
    }
    if max_wakes_per_day.is_some_and(|d| d > x0x_api::harness::MAX_WAKE_BUDGET_CEILING) {
        anyhow::bail!(
            "--max-wakes-per-day must be <= {}",
            x0x_api::harness::MAX_WAKE_BUDGET_CEILING
        );
    }
    if let (Some(h), Some(d)) = (max_wakes_per_hour, max_wakes_per_day) {
        if d < h {
            anyhow::bail!("--max-wakes-per-day ({d}) must be >= --max-wakes-per-hour ({h})");
        }
    }
    let mut seen_senders = std::collections::HashSet::new();
    let mut foreign_sender_overrides = Vec::with_capacity(raw_overrides.len());
    for raw in raw_overrides {
        let parsed = x0x_api::harness::ForeignSenderWakeOverride::parse_cli(raw)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if !seen_senders.insert(parsed.sender_agent_id.clone()) {
            anyhow::bail!(
                "duplicate --sender-wake-budget for sender_agent_id {}",
                parsed.sender_agent_id
            );
        }
        foreign_sender_overrides.push(parsed);
    }
    Ok(commands::harness::EnrolWakeBudgets {
        max_wakes_per_hour,
        max_wakes_per_day,
        foreign_sender_overrides,
    })
}

fn main() -> ExitCode {
    if let Some(result) = x0x_release::verification_probe::run_if_requested(x0x::VERSION) {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("inert upgrade check failed: {error}");
                ExitCode::FAILURE
            }
        };
    }
    // #1764: like x0xd (#2083), the CLI future runs on a named thread with
    // an explicit stack, not on the platform main thread (1 MiB on Windows).
    match x0x::server::run_cli_runtime(run_cli) {
        Ok(code) => code,
        Err(error) => {
            x0x::cli::print_error(&format!("{error:#}"));
            ExitCode::FAILURE
        }
    }
}

async fn run_cli() -> ExitCode {
    #[cfg(unix)]
    reset_sigpipe_to_default();

    let (rewritten_args, cli_instance, force_all_help) =
        preprocess_cli_args(std::env::args_os().collect());
    let show_parked = force_all_help || resolve_cli_show_parked(cli_instance.as_deref());
    let matches = match build_cli_command(show_parked).try_get_matches_from(rewritten_args) {
        Ok(m) => m,
        Err(err) => {
            let code = u8::try_from(err.exit_code()).unwrap_or(1);
            let _ = err.print();
            return ExitCode::from(code);
        }
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(err) => {
            let code = u8::try_from(err.exit_code()).unwrap_or(1);
            let _ = err.print();
            return ExitCode::from(code);
        }
    };

    let format = if cli.json || cli.format.as_deref() == Some("json") {
        OutputFormat::Json
    } else {
        OutputFormat::Text
    };

    if cli
        .data_dir_override
        .as_deref()
        .is_some_and(|p| p.as_os_str().is_empty())
    {
        x0x::cli::print_error("--data-dir cannot be empty");
        return ExitCode::FAILURE;
    }

    let result = run(
        cli.command,
        cli.instance.as_deref(),
        cli.api.as_deref(),
        cli.data_dir_override.as_deref(),
        format,
        cli.dump_request,
    )
    .await;

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let msg = if let Some(lse) = x0x_client::local_socket_error_in(&e) {
                let older_ver = match lse {
                    x0x_client::LocalSocketError::Missing { data_dir, .. }
                        if data_dir.join("api.port").is_file() =>
                    {
                        commands::lifecycle::older_installed_x0xd_version().await
                    }
                    _ => None,
                };
                lse.format_for_cli(
                    cli.instance.as_deref(),
                    cli.data_dir_override.is_some(),
                    older_ver.as_deref(),
                )
            } else {
                format!("{e:#}")
            };
            if msg.contains("not running") {
                x0x::cli::print_error(&msg);
                ExitCode::from(2)
            } else {
                x0x::cli::print_error(&msg);
                ExitCode::FAILURE
            }
        }
    }
}

async fn run(
    command: Commands,
    name: Option<&str>,
    api: Option<&str>,
    data_dir_override: Option<&Path>,
    format: OutputFormat,
    dump_request: bool,
) -> anyhow::Result<()> {
    // Commands that don't need a running daemon.
    match &command {
        Commands::Routes { json } => return commands::routes(*json),
        Commands::Feedback {
            sub: FeedbackSub::Draft { output },
        } => {
            return commands::feedback::draft(
                data_dir_override,
                name,
                api,
                output.as_deref(),
                format,
            )
            .await;
        }
        Commands::Alias { sub } => {
            return match sub {
                AliasSub::Add {
                    alias,
                    agent_id,
                    positional_harness_id,
                    harness_id,
                } => {
                    let sub_id = harness_id.as_deref().or(positional_harness_id.as_deref());
                    commands::alias::add(data_dir_override, name, alias, agent_id, sub_id, format)
                }
                AliasSub::List => commands::alias::list(data_dir_override, name, format),
                AliasSub::Remove { alias } => {
                    commands::alias::remove(data_dir_override, name, alias, format)
                }
            };
        }
        Commands::Tree(args) => {
            return print_command_tree(args.all || resolve_cli_show_parked(name))
        }
        Commands::Uninstall => {
            if data_dir_override.is_some() {
                anyhow::bail!(
                    "x0x uninstall does not accept --data-dir; it removes the installed x0x \
                     binaries, service, and default data on this machine"
                );
            }
            return uninstall().await;
        }
        Commands::Purge => {
            if data_dir_override.is_some() {
                anyhow::bail!(
                    "x0x purge does not accept --data-dir; it removes the default or --name \
                     instance data and identity directories"
                );
            }
            return purge(name).await;
        }
        Commands::Owner {
            sub: Some(OwnerSub::Unlink { yes }),
        } => {
            if data_dir_override.is_some() {
                anyhow::bail!(
                    "x0x owner unlink does not manage a daemon specified with --data-dir; it \
                     stops and restarts the default or --name supervisor"
                );
            }
            return commands::owner_unlink::unlink(name, *yes).await;
        }
        Commands::Constitution { raw, json } => {
            // Daemon-served text when reachable (source of truth); the
            // embedded copy remains the offline fallback.
            let client = DaemonClient::new_with_data_dir(name, api, data_dir_override, format).ok();
            return commands::constitution::display(client.as_ref(), *raw, *json).await;
        }
        Commands::Upgrade {
            check,
            apply,
            force,
            clear_hold: false,
            announce: false,
            ..
        } if *check || !*apply => {
            return commands::upgrade::run_with_data_dir(
                data_dir_override,
                *check,
                *force,
                name,
                api,
            )
            .await;
        }
        Commands::Instances => {
            if data_dir_override.is_some() {
                anyhow::bail!(
                    "x0x instances does not accept --data-dir; it enumerates standard instances \
                     in the platform data directory"
                );
            }
            return commands::lifecycle::instances().await;
        }
        Commands::Doctor { bundle } => {
            return commands::lifecycle::doctor(
                data_dir_override,
                name,
                api,
                format,
                dump_request,
                bundle.as_ref().map(|inner| inner.as_deref()),
            )
            .await;
        }
        Commands::Setup {
            yes,
            agents,
            no_hooks,
            no_auto_wake,
            no_test,
            dry_run,
            new_owner,
            recover,
            no_recovery_phrase,
            integrate,
            remove_integrations,
        } => {
            if remove_integrations_list_is_malformed(remove_integrations.as_ref()) {
                anyhow::bail!(
                    "--remove-integrations got only separators; pass tool names, or no value to remove all"
                );
            }
            let options = commands::setup::Options {
                yes: *yes,
                agents: agents.clone(),
                no_hooks: *no_hooks,
                no_auto_wake: *no_auto_wake,
                no_test: *no_test,
                dry_run: *dry_run,
                new_owner: *new_owner,
                recover: *recover,
                no_recovery_phrase: *no_recovery_phrase,
                integrate: integrate.clone(),
                remove_integrations: remove_integrations
                    .as_ref()
                    .map(|v| v.iter().filter(|s| !s.trim().is_empty()).cloned().collect()),
            };
            return commands::setup::run(data_dir_override, name, api, format, &options).await;
        }
        Commands::Start { config, foreground } => {
            if data_dir_override.is_some() {
                anyhow::bail!(
                    "x0x start does not manage a daemon specified with --data-dir; set \
                     `data_dir` in a TOML config file and run `x0xd --config <FILE>`"
                );
            }
            return commands::lifecycle::start(name, config.as_deref(), *foreground).await;
        }
        Commands::Stop { for_good: true } if api.is_some() => {
            anyhow::bail!(
                "x0x stop --for-good does not manage a daemon specified with --api; it unloads a \
                 supervisor on this machine. Drop --api, or drop --for-good"
            );
        }
        Commands::Stop { for_good: true } if data_dir_override.is_some() => {
            anyhow::bail!(
                "x0x stop --for-good does not manage a daemon specified with --data-dir; it \
                 unloads a supervisor on this machine. Drop --data-dir, or drop --for-good"
            );
        }
        Commands::Stop { for_good } if !dump_request && api.is_none() => {
            return commands::lifecycle::stop_local(data_dir_override, name, format, *for_good)
                .await;
        }
        Commands::Restart => {
            if api.is_some() {
                anyhow::bail!("x0x restart does not manage a daemon specified with --api");
            }
            if data_dir_override.is_some() {
                anyhow::bail!("x0x restart does not manage a daemon specified with --data-dir");
            }
            return commands::lifecycle::restart(name).await;
        }
        Commands::Autostart {
            remove,
            repair,
            launcher,
            dry_run,
        } => {
            if data_dir_override.is_some() {
                anyhow::bail!("x0x autostart does not manage a daemon specified with --data-dir");
            }
            return if *remove {
                commands::lifecycle::autostart_remove().await
            } else if *repair {
                commands::lifecycle::autostart_repair(*launcher, *dry_run).await
            } else {
                commands::lifecycle::autostart(name, *launcher).await
            };
        }
        Commands::Identity {
            sub:
                IdentitySub::RebuildRevocationStore {
                    carrier,
                    from,
                    empty,
                    confirm_empty,
                },
        } => {
            if data_dir_override.is_some() {
                anyhow::bail!(
                    "x0x identity rebuild-revocation-store does not accept --data-dir; it \
                     operates on the identity directory selected by --name or X0X_HOME"
                );
            }
            return commands::lifecycle::rebuild_revocation_store(
                name,
                carrier,
                from.as_ref().map(std::path::PathBuf::as_path),
                *empty,
                *confirm_empty,
            )
            .await;
        }
        Commands::UserId { sub } => match sub {
            UserIdSub::Create {
                path,
                phrase,
                recover,
                from_seed,
                from_seed_stdin,
                rotate_owner,
                force,
            } => {
                // Issue #456: honor the global `--name <instance>`
                // selector — write the key into that named instance's
                // identity dir (`.x0x-<name>`), the same directory a
                // daemon started with `--name` uses. An explicit PATH
                // still wins.
                let output = match (path, name) {
                    (Some(p), _) => Some(p.clone()),
                    (None, Some(instance)) => {
                        Some(commands::user_id::instance_user_key_path(instance)?)
                    }
                    (None, None) => None,
                };
                let data_dir = commands::user_id::resolve_sync_data_dir_with(
                    data_dir_override,
                    path.as_deref(),
                    name,
                );
                // #2416: when this instance's daemon is reachable and the
                // key goes to its own identity directory, create (or
                // return) the owner through POST /agent/user-id so the
                // running daemon loads the key live. Rotation, an explicit
                // output PATH, and phrase flows stay local. An older daemon
                // without the endpoint (404/405) falls back to the local
                // write below. If the daemon is reachable but the request
                // fails in transport (or no client can be built), the
                // command fails instead of writing locally, so a running
                // daemon is never left without the live key.
                // --from-seed-stdin also goes online when the daemon runs:
                // the seed is read once here and reused for the local
                // fallback write if the daemon is older (404/405).
                // `--dump-request` never creates, reads or rotates a key.
                if dump_request && (*phrase || *recover || *rotate_owner || *from_seed_stdin) {
                    anyhow::bail!(
                        "--dump-request prints POST /agent/user-id; --phrase, --recover, --rotate-owner and --from-seed-stdin have no request to print"
                    );
                }
                let non_empty_data_dir = data_dir_override.filter(|p| !p.as_os_str().is_empty());
                let override_live =
                    non_empty_data_dir.is_some_and(commands::user_id::daemon_live_in_data_dir);
                let default_live = commands::user_id::daemon_live_for_instance(name);
                let distinct_override = non_empty_data_dir
                    .is_some_and(|dir| !commands::user_id::same_data_dir_as_instance(dir, name));
                let selected_live = if non_empty_data_dir.is_some() {
                    override_live
                } else {
                    default_live
                };
                let any_live = override_live || default_live;
                let local_only_flow = *phrase || *recover || *rotate_owner;
                if !dump_request
                    && path.is_none()
                    && non_empty_data_dir.is_some()
                    && any_live
                    && (!override_live || local_only_flow)
                {
                    let name_sel = commands::user_id::format_stop_selector(None, name);
                    let dir_sel = commands::user_id::format_stop_selector(non_empty_data_dir, name);
                    if default_live && !override_live {
                        anyhow::bail!(
                            "cannot write the shared owner key locally while x0xd is running in \
                             the default data directory and the --data-dir daemon is stopped; \
                             stop it first with `x0x{name_sel} stop` or omit --data-dir to create \
                             via the running daemon"
                        );
                    }
                    if default_live && override_live && distinct_override {
                        anyhow::bail!(
                            "cannot write the shared owner key locally while x0xd is running in \
                             both the default data directory and --data-dir; stop both first with \
                             `x0x{name_sel} stop` and `x0x{dir_sel} stop`"
                        );
                    }
                    anyhow::bail!(
                        "cannot write the shared owner key locally while the --data-dir x0xd \
                         daemon is running; stop it first with `x0x{dir_sel} stop`"
                    );
                }
                let mut tty_secret = commands::recovery_io::TtySecretPrompter;
                let stdin_seed: Option<zeroize::Zeroizing<String>> =
                    if *from_seed_stdin && path.is_none() && !*rotate_owner && selected_live {
                        Some(commands::user_id::read_seed_hex_once(&mut tty_secret)?)
                    } else {
                        None
                    };
                let online_eligible = path.is_none()
                    && !*phrase
                    && !*recover
                    && !*rotate_owner
                    && (!*from_seed_stdin || stdin_seed.is_some());
                // `--dump-request` [dev] prints the wire request the online
                // path would send, without needing a running daemon; the
                // optional local output PATH is not a request field, so the
                // parity harness's dummy positional does not suppress it.
                if dump_request || (online_eligible && selected_live) {
                    // Neither failure may fall through to the local write.
                    let online = if dump_request {
                        DaemonClient::new_dump(api, format).context("--dump-request failed")?
                    } else {
                        DaemonClient::new_with_data_dir(name, api, data_dir_override, format).context(
                            "the daemon is running but no API client could be built for POST /agent/user-id; not writing the key locally while the daemon runs",
                        )?
                    };
                    let mut req = serde_json::Map::new();
                    if let Some(seed) = from_seed.as_deref() {
                        req.insert("from_seed".to_string(), serde_json::json!(seed));
                    } else if let Some(seed) = stdin_seed.as_deref() {
                        req.insert("from_seed".to_string(), serde_json::json!(seed.trim()));
                    }
                    let outcome = online
                        .post_with_status("/agent/user-id", &serde_json::Value::Object(req))
                        .await;
                    // The dump client already printed the wire request;
                    // nothing was sent, so print no create result.
                    // Dump mode never creates anything: stop here even
                    // if the dump failed.
                    if dump_request {
                        outcome.context("--dump-request failed")?;
                        return Ok(());
                    }
                    match outcome {
                        Ok((status, resp)) if (200..300).contains(&status) => {
                            let key_path = match name {
                                Some(instance) => {
                                    commands::user_id::instance_user_key_path(instance)?
                                }
                                None => commands::user_id::default_user_key_path()?,
                            };
                            let restart_required =
                                resp["requires_restart"].as_bool().unwrap_or(false)
                                    || (distinct_override && default_live);
                            match format {
                                OutputFormat::Json => {
                                    let mut obj = resp.clone();
                                    if !obj.is_object() {
                                        obj = serde_json::json!({ "ok": true, "response": obj });
                                    }
                                    obj["path"] = serde_json::json!(key_path.to_string_lossy());
                                    obj["restart_required"] = serde_json::json!(restart_required);
                                    x0x::cli::print_value(format, &obj);
                                }
                                OutputFormat::Text => {
                                    let uid = resp["user_id"].as_str().unwrap_or("");
                                    if resp["created"].as_bool() == Some(false) {
                                        println!(
                                            "User id already exists: {uid} (returned unchanged)."
                                        );
                                    } else {
                                        println!(
                                            "Created user identity keypair at {}",
                                            key_path.display()
                                        );
                                    }
                                    println!(
                                            "Back up {} now. It is your owner key, and x0x cannot recover it if it is lost.",
                                            key_path.display()
                                        );
                                    println!(
                                        "{}",
                                        commands::user_id::live_create_notice(
                                            name,
                                            restart_required
                                        )
                                    );
                                }
                            }
                            return Ok(());
                        }
                        // Older daemon without the endpoint: local write only
                        // when no `--data-dir` override is active.
                        Ok((404 | 405, _)) if non_empty_data_dir.is_none() => {}
                        Ok((404 | 405, _)) => {
                            anyhow::bail!(
                                "the --data-dir daemon is running but does not support POST \
                                 /agent/user-id; not writing the key locally while a daemon runs"
                            );
                        }
                        Ok((status, resp)) => {
                            let err = resp["error"].as_str().unwrap_or("unknown error");
                            let detail = resp["detail"].as_str().unwrap_or("");
                            if detail.is_empty() {
                                anyhow::bail!(
                                    "daemon refused POST /agent/user-id (HTTP {status}): {err}"
                                );
                            }
                            anyhow::bail!(
                                    "daemon refused POST /agent/user-id (HTTP {status}): {err}: {detail}"
                                );
                        }
                        // The daemon was reachable but the request failed
                        // in transport: it may be the new version and may
                        // even have created the owner already, so do not
                        // write locally behind its back.
                        Err(e) => {
                            anyhow::bail!(
                                    "the daemon is running but POST /agent/user-id failed: {e}; not writing the key locally while the daemon runs (stop the daemon to create the user id offline)"
                                );
                        }
                    }
                }
                let (source, (resolved, quarantined)) = if *phrase {
                    (
                        x0x_identity::profile::KeySource::NewPhrase,
                        commands::user_id::create_phrase_with_data_dir(
                            output,
                            data_dir,
                            &mut tty_secret,
                        )
                        .await?,
                    )
                } else if *recover {
                    (
                        x0x_identity::profile::KeySource::RecoverPhrase,
                        commands::user_id::create_recover_with_data_dir(
                            output,
                            data_dir,
                            &mut tty_secret,
                        )
                        .await?,
                    )
                } else if let Some(seed) = stdin_seed.as_deref() {
                    // Seed already read for the online attempt; the daemon
                    // answered 404/405, so write it locally without
                    // prompting again.
                    (
                        x0x_identity::profile::KeySource::Seed,
                        commands::user_id::create_from_seed_hex_with_data_dir(
                            output, data_dir, seed,
                        )
                        .await?,
                    )
                } else if *from_seed_stdin {
                    (
                        x0x_identity::profile::KeySource::Seed,
                        commands::user_id::create_from_seed_stdin_with_data_dir(
                            output,
                            data_dir,
                            *rotate_owner,
                            *force,
                            &mut tty_secret,
                        )
                        .await?,
                    )
                } else {
                    if from_seed.is_some() {
                        eprintln!(
                            "warning: `--from-seed` on the command line is deprecated and exposes the seed in shell history and process listings; use `--recover` (24-word phrase) or `--from-seed-stdin` instead. `--from-seed` will be removed in a future release."
                        );
                    } else {
                        eprintln!(
                            "warning: bare `x0x user-id create` makes a NEW random owner key with no recovery phrase; use `--phrase` for a recoverable new owner, or `--recover` to add this machine to an existing owner."
                        );
                    }
                    let src = if from_seed.is_some() {
                        x0x_identity::profile::KeySource::Seed
                    } else {
                        x0x_identity::profile::KeySource::Random
                    };
                    (
                        src,
                        commands::user_id::create_with_data_dir(
                            output,
                            data_dir,
                            from_seed.as_deref(),
                            *rotate_owner,
                            *force,
                        )
                        .await?,
                    )
                };
                // x0xd loads the key only at start-up, so say
                // when a running daemon needs a restart, and ask for a backup.
                let running = default_live || override_live;
                let recovered_user_id = if source == x0x_identity::profile::KeySource::RecoverPhrase
                {
                    let owner_path = x0x_identity::profile::OwnerProfile::path_for_key(&resolved);
                    x0x_identity::profile::OwnerProfile::load_from(&owner_path)
                        .await
                        .ok()
                        .flatten()
                        .map(|o| o.user_id)
                } else {
                    None
                };
                match format {
                    OutputFormat::Json => {
                        let mut obj = serde_json::json!({
                            "path": resolved.to_string_lossy(),
                            "restart_required": running,
                        });
                        if let Some(q) = quarantined.as_ref().filter(|q| q.total_moved() > 0) {
                            obj["quarantined"] = serde_json::to_value(q)?;
                        }
                        x0x::cli::print_value(format, &obj);
                    }
                    OutputFormat::Text => {
                        println!(
                            "{}",
                            commands::user_id::post_create_notice_for_source(
                                &resolved,
                                name,
                                running,
                                source,
                                recovered_user_id.as_deref(),
                            )
                        );
                        if let Some(q) = quarantined.as_ref().filter(|q| q.total_moved() > 0) {
                            if let Some(dir) = &q.quarantine_dir {
                                println!(
                                    "Quarantined {} foreign-owner sync item(s) (records: {}, enrollments: {}, pending applies: {}, journal intents: {}) to {}",
                                    q.total_moved(),
                                    q.records_moved,
                                    q.enrollments_moved,
                                    q.pending_applies_moved,
                                    q.journal_intents_moved,
                                    dir.display()
                                );
                            }
                        }
                    }
                }
                return Ok(());
            }
            UserIdSub::Inspect {
                path,
                verify_phrase,
            } => {
                // Issue #456: honor the global `--name <instance>` selector
                // symmetrically with create.
                let explicit_path = path.is_some();
                let input = match (path, name) {
                    (Some(p), _) => Some(p.clone()),
                    (None, Some(instance)) => {
                        Some(commands::user_id::instance_user_key_path(instance)?)
                    }
                    (None, None) => None,
                };
                if !explicit_path && !*verify_phrase {
                    let default_path = match &input {
                        Some(p) => p.clone(),
                        None => commands::user_id::default_user_key_path()?,
                    };
                    if commands::user_id::user_key_is_missing(&default_path) {
                        match format {
                            OutputFormat::Json => {
                                x0x::cli::print_value(
                                    format,
                                    &serde_json::json!({
                                        "path": default_path.display().to_string(),
                                        "present": false,
                                        "message": commands::user_id::NO_OWNER_KEY_YET,
                                    }),
                                );
                            }
                            OutputFormat::Text => {
                                println!("{}", commands::user_id::NO_OWNER_KEY_YET);
                            }
                        }
                        return Ok(());
                    }
                }
                let mut tty_secret = commands::recovery_io::TtySecretPrompter;
                let report =
                    commands::user_id::inspect_with_verify(input, *verify_phrase, &mut tty_secret)
                        .await?;
                match format {
                    OutputFormat::Json => {
                        x0x::cli::print_value(format, &serde_json::to_value(&report)?)
                    }
                    OutputFormat::Text => {
                        println!("User identity at {}:", report.path);
                        println!("user_id:                 {}", report.user_id);
                        if let Some(words) = &report.user_words {
                            println!("user_words:              {words}");
                        }
                        println!(
                            "recoverable from phrase: {}",
                            report.recoverable_from_phrase
                        );
                        if let Some(matched) = report.phrase_matches {
                            println!(
                                "phrase match:            {}",
                                if matched { "yes" } else { "no" }
                            );
                        }
                    }
                }
                return Ok(());
            }
            UserIdSub::Adopt { source_key, yes } => {
                let report = commands::user_id::adopt_with_data_dir(
                    data_dir_override,
                    source_key.as_deref(),
                    name,
                    *yes,
                )
                .await?;
                match format {
                    OutputFormat::Json => {
                        x0x::cli::print_value(format, &serde_json::to_value(&report)?)
                    }
                    OutputFormat::Text => {
                        if report.already_matched {
                            println!(
                                "Owner identity already matches {} at {}",
                                report.user_id, report.path
                            );
                        } else {
                            println!(
                                "Adopted user identity {} at {}",
                                report.user_id, report.path
                            );
                        }
                        if let Some(words) = &report.user_words {
                            println!("user_words: {words}");
                        }
                        let total_quarantined = report.quarantined_records
                            + report.quarantined_enrollments
                            + report.quarantined_pending_applies
                            + report.quarantined_journal_intents;
                        if total_quarantined > 0 {
                            if let Some(dir) = &report.quarantine_dir {
                                println!(
                                    "Quarantined {total_quarantined} foreign-owner sync item(s) to {dir}"
                                );
                            }
                        }
                    }
                }
                return Ok(());
            }
        },
        Commands::Mcp { label } => {
            return commands::mcp::run_stdio(data_dir_override, name, api, label).await;
        }
        Commands::Service { sub } => {
            if data_dir_override.is_some() {
                anyhow::bail!(
                    "x0x service does not accept --data-dir; it manages remote MCP services in \
                     the x0x home directory selected by --name or X0X_HOME"
                );
            }
            let data_dir = service_data_dir(name)?;
            return match sub {
                ServiceSub::Add { url } => commands::service::add(&data_dir, url, format).await,
                ServiceSub::List => commands::service::list(&data_dir, format),
                ServiceSub::Remove { url } => commands::service::remove(&data_dir, url, format),
            };
        }
        Commands::Ai { sub } => {
            if data_dir_override.is_some() {
                anyhow::bail!(
                    "x0x ai does not accept --data-dir; local models live in the x0x home \
                     directory selected by X0X_HOME"
                );
            }
            let models_dir = x0x_identity::storage::default_home_dir()
                .ok_or_else(|| {
                    anyhow::anyhow!("could not determine x0x home directory (set X0X_HOME or HOME)")
                })?
                .join("models");
            return match sub {
                AiSub::Models { sub } => match sub {
                    AiModelsSub::List => commands::ai::models_list(&models_dir, format).await,
                    AiModelsSub::Pull { id, allow_licence } => {
                        commands::ai::models_pull(&models_dir, id, *allow_licence, format).await
                    }
                    AiModelsSub::Rm { id } => {
                        commands::ai::models_rm(&models_dir, id, format).await
                    }
                    AiModelsSub::Verify { id } => {
                        commands::ai::models_verify(&models_dir, id.as_deref(), format).await
                    }
                },
            };
        }
        Commands::Plugin { sub } => {
            if data_dir_override.is_some() {
                anyhow::bail!(
                    "x0x plugin does not accept --data-dir; companion plugins live in the x0x \
                     home directory selected by X0X_HOME"
                );
            }
            let x0x_home = x0x_identity::storage::default_home_dir().ok_or_else(|| {
                anyhow::anyhow!("could not determine x0x home directory (set X0X_HOME or HOME)")
            })?;
            return match sub {
                PluginSub::Install {
                    name,
                    artifact,
                    artifact_sig,
                    weights_manifest,
                    weights_manifest_sig,
                    weights_dir,
                    skip_venv,
                    model,
                    adapter,
                } => {
                    commands::plugin::install(
                        &x0x_home,
                        &commands::plugin::PluginInstallOpts {
                            name,
                            artifact: artifact.as_deref(),
                            artifact_sig: artifact_sig.as_deref(),
                            weights_manifest: weights_manifest.as_deref(),
                            weights_manifest_sig: weights_manifest_sig.as_deref(),
                            weights_dir: weights_dir.as_deref(),
                            skip_venv: *skip_venv,
                            model: model.as_deref(),
                            adapter: adapter.as_deref(),
                        },
                        format,
                    )
                    .await
                }
                PluginSub::List => commands::plugin::list(&x0x_home, format),
                PluginSub::Status { name } => commands::plugin::status(&x0x_home, name, format),
                PluginSub::Remove { name } => {
                    commands::plugin::remove(&x0x_home, name, format).await
                }
            };
        }
        Commands::Voice { sub } => {
            if data_dir_override.is_some() {
                anyhow::bail!(
                    "x0x voice does not accept --data-dir; the voice sidecar runs from the x0x \
                     home directory selected by X0X_HOME"
                );
            }
            let x0x_home = x0x_identity::storage::default_home_dir().ok_or_else(|| {
                anyhow::anyhow!("could not determine x0x home directory (set X0X_HOME or HOME)")
            })?;
            return match sub {
                VoiceSub::Start {
                    foreground,
                    trigger,
                    backend,
                    config,
                } => {
                    commands::voice::start(
                        &x0x_home,
                        *foreground,
                        trigger.as_deref(),
                        backend.as_deref(),
                        config.as_deref(),
                        format,
                    )
                    .await
                }
                VoiceSub::Stop => commands::voice::stop(&x0x_home, format).await,
                VoiceSub::Status => commands::voice::status(&x0x_home, format).await,
            };
        }
        Commands::Harness { sub } => match sub {
            HarnessSub::Who => {
                return commands::harness::who(data_dir_override, name, api, format).await
            }
            HarnessSub::Wakes { limit } => {
                return commands::harness::wakes(data_dir_override, name, *limit, format)
            }
            HarnessSub::Setup { target, remove } => {
                return commands::harness::setup_with_data_dir(data_dir_override, target, *remove)
            }
            HarnessSub::AcpProbe { bin_path } => {
                return commands::harness::acp_probe(bin_path, format).await;
            }
            HarnessSub::Add { registry_id } => {
                return commands::harness::add_from_registry(registry_id, format).await;
            }
            HarnessSub::Send {
                from,
                group,
                auto,
                target,
                message,
            } => {
                let text = message.join(" ");
                return commands::harness::send(
                    data_dir_override,
                    name,
                    api,
                    from,
                    group.as_deref(),
                    *auto,
                    target,
                    &text,
                    format,
                )
                .await;
            }
            HarnessSub::Dm {
                from,
                auto,
                logical_id,
                deliver_until_ms,
                queue_on_timeout,
                no_queue,
                daemon_agent_id,
                target_sub_agent_id,
                message,
            } => {
                let queue_on_ack_timeout_ms = if *no_queue {
                    Some(0)
                } else {
                    *queue_on_timeout
                };
                return commands::harness::dm(
                    data_dir_override,
                    name,
                    api,
                    from,
                    *auto,
                    daemon_agent_id,
                    target_sub_agent_id,
                    message,
                    logical_id.as_deref(),
                    *deliver_until_ms,
                    queue_on_ack_timeout_ms,
                    format,
                )
                .await;
            }
            HarnessSub::Inbox {
                label,
                wait,
                peek,
                defer_ack,
                limit,
                hook_format,
                _hook_event: _,
            } => {
                return commands::harness::inbox(
                    data_dir_override,
                    name,
                    api,
                    label.as_deref(),
                    *wait,
                    *peek,
                    *defer_ack,
                    *limit,
                    hook_format,
                    format,
                )
                .await;
            }
            HarnessSub::Refresh { label } => {
                return commands::harness::refresh(data_dir_override, name, api, label, format)
                    .await;
            }
            HarnessSub::Ack {
                label,
                up_to_id,
                msg_ids,
            } => {
                return commands::harness::ack(
                    data_dir_override,
                    name,
                    api,
                    label,
                    *up_to_id,
                    msg_ids,
                    format,
                )
                .await;
            }
            HarnessSub::Events { label, after_id } => {
                return commands::harness::events(data_dir_override, name, api, label, *after_id)
                    .await;
            }
            HarnessSub::Status {
                label: Some(label),
                state: Some(state),
            } => {
                return commands::harness::status(
                    data_dir_override,
                    name,
                    api,
                    label,
                    state,
                    format,
                )
                .await;
            }
            HarnessSub::Node { label } => {
                return commands::harness::node(data_dir_override, name, api, label, format).await;
            }
            HarnessSub::Groups { label } => {
                return commands::harness::groups(data_dir_override, name, api, label, format)
                    .await;
            }
            HarnessSub::Veto {
                from,
                target_sub_agent_id,
                family_id,
                reason,
            } => {
                return commands::harness::veto(
                    data_dir_override,
                    name,
                    api,
                    from,
                    target_sub_agent_id,
                    *family_id,
                    reason,
                    format,
                )
                .await;
            }
            // Owner-authenticated harness subcommands fall through to DaemonClient below.
            HarnessSub::Enrol { .. }
            | HarnessSub::ForeignWake { .. }
            | HarnessSub::AutoWake { .. }
            | HarnessSub::Renew { .. }
            | HarnessSub::Rekey { .. }
            | HarnessSub::GrantGroup { .. }
            | HarnessSub::Remove { .. }
            | HarnessSub::List
            | HarnessSub::Status {
                label: None,
                state: None,
            } => {}
            HarnessSub::Status { .. } => {
                anyhow::bail!("`x0x harness status` requires either no arguments or both `--as <LABEL>` and `<STATE>`");
            }
        },
        _ => {}
    }

    // Validate CLI arguments that must fail before daemon discovery.
    match &command {
        Commands::Group {
            sub:
                Some(GroupSub::Update {
                    new_name,
                    description,
                    ..
                }),
        } => {
            commands::group::validate_update_args(new_name.as_deref(), description.as_deref())?;
        }
        Commands::Group {
            sub:
                Some(GroupSub::Policy {
                    preset,
                    discoverability,
                    admission,
                    confidentiality,
                    read_access,
                    write_access,
                    ..
                }),
        } => {
            commands::group::validate_policy_args(
                preset.as_deref(),
                discoverability.as_deref(),
                admission.as_deref(),
                confidentiality.as_deref(),
                read_access.as_deref(),
                write_access.as_deref(),
            )?;
        }
        Commands::Report {
            sub,
            deliver_to,
            deliver_to_maintainer,
        } => {
            validate_report_subcommand_flags(
                sub.as_ref(),
                deliver_to.as_deref(),
                *deliver_to_maintainer,
            )?;
        }
        _ => {}
    }

    let client = if dump_request {
        DaemonClient::new_dump(api, format)?
    } else {
        DaemonClient::new_with_data_dir(name, api, data_dir_override, format)?
    };

    // Commands that need a running daemon.
    match command {
        Commands::Gui { view } => {
            // Ensure daemon is running and open GUI in browser.
            // #127 / WS1.6: exchange the durable API token for a short-lived
            // session token *before* constructing the URL, so the durable
            // secret never appears in the browser's address bar / history.
            let fragment = gui_view_fragment(view.as_deref())?;
            client.ensure_running().await?;
            let session = client.post_empty("/auth/session").await?;
            // Review round 2 (verdict item 5): no durable-token fallback —
            // a malformed exchange must fail closed, never put the
            // long-lived secret into the browser's address bar/history.
            let Some(token) = session["session_token"].as_str() else {
                anyhow::bail!(
                    "daemon did not return a session token for the GUI URL (response: {session})"
                );
            };
            let url = format!("{}/gui?token={token}{fragment}", client.base_url());
            eprintln!("x0x GUI: {}/gui", client.base_url());

            let opened = {
                #[cfg(target_os = "macos")]
                {
                    std::process::Command::new("open").arg(&url).spawn().is_ok()
                }
                #[cfg(target_os = "linux")]
                {
                    std::process::Command::new("xdg-open")
                        .arg(&url)
                        .spawn()
                        .is_ok()
                }
                #[cfg(target_os = "windows")]
                {
                    std::process::Command::new("cmd")
                        .args(["/C", "start", &url])
                        .spawn()
                        .is_ok()
                }
                #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
                {
                    false
                }
            };

            if !opened {
                eprintln!("Could not open browser. Open this URL manually: {url}");
            }
            Ok(())
        }
        Commands::Show { view, on } => commands::show::show(&client, &view, on.as_deref()).await,
        Commands::Profile { sub } => match sub {
            None => commands::identity::profile(&client).await,
            Some(ProfileSub::Set {
                human_name,
                display_name,
                machine_name,
            }) => {
                commands::identity::profile_set(
                    &client,
                    human_name.as_deref(),
                    display_name.as_deref(),
                    machine_name.as_deref(),
                )
                .await
            }
        },
        Commands::Home { sub } => match sub {
            None => commands::identity::home(&client).await,
            Some(HomeSub::Rename { name }) => commands::identity::home_rename(&client, &name).await,
            Some(HomeSub::Seat { agent_id }) => {
                commands::identity::home_seat(&client, &agent_id).await
            }
        },
        Commands::Owner { sub } => match sub {
            None => commands::identity::owner_agents(&client).await,
            Some(OwnerSub::Groups {
                sub: OwnerGroupsSub::RecoveryMandate { group_id, promoted },
            }) => {
                commands::identity::owner_group_recovery_mandate(&client, &group_id, &promoted)
                    .await
            }
            Some(OwnerSub::Agents { sub: None }) => commands::identity::owner_agents(&client).await,
            Some(OwnerSub::Agents {
                sub:
                    Some(OwnerAgentsSub::Issue {
                        public_key,
                        mode,
                        label,
                        not_after,
                    }),
            }) => {
                commands::identity::owner_agents_issue(
                    &client,
                    &public_key,
                    mode.as_deref().unwrap_or("acp"),
                    label.as_deref(),
                    not_after,
                )
                .await
            }
            Some(OwnerSub::Agents {
                sub: Some(OwnerAgentsSub::Revoke { agent_id, reason }),
            }) => {
                commands::identity::owner_agents_revoke(&client, &agent_id, reason.as_deref()).await
            }
            Some(OwnerSub::Agents {
                sub: Some(OwnerAgentsSub::Placement { agent_id }),
            }) => commands::identity::owner_agent_placement(&client, &agent_id).await,
            Some(OwnerSub::Agents {
                sub: Some(OwnerAgentsSub::Succeed { agent_id, body }),
            }) => commands::succession::owner_agent_succeed(&client, &agent_id, &body).await,
            Some(OwnerSub::Riders { sub: None }) => {
                commands::identity::owner_riders_list(&client).await
            }
            Some(OwnerSub::Riders {
                sub:
                    Some(OwnerRidersSub::Issue {
                        agent,
                        groups,
                        label,
                        ttl_secs,
                        delegation_payload_b64,
                        delegation_signature,
                        scopes,
                        stores,
                    }),
            }) => {
                commands::identity::owner_riders_issue(
                    &client,
                    &agent,
                    &groups,
                    label.as_deref(),
                    ttl_secs,
                    delegation_payload_b64.as_deref(),
                    delegation_signature.as_deref(),
                    &scopes,
                    &stores,
                )
                .await
            }
            Some(OwnerSub::Riders {
                sub: Some(OwnerRidersSub::Revoke { token_id }),
            }) => commands::identity::owner_riders_revoke(&client, token_id).await,
            Some(OwnerSub::Riders {
                sub: Some(OwnerRidersSub::ClearVetoes { token_id }),
            }) => commands::identity::owner_riders_clear_vetoes(&client, token_id).await,
            Some(OwnerSub::Placement) => commands::identity::owner_placement(&client).await,
            Some(OwnerSub::Machines) => commands::identity::owner_machines(&client).await,
            Some(OwnerSub::LoseDevice {
                machine_id,
                reason,
                force,
            }) => {
                commands::identity::owner_lose_device(
                    &client,
                    &machine_id,
                    reason.as_deref(),
                    force,
                )
                .await
            }
            Some(OwnerSub::Unlink { .. }) => {
                anyhow::bail!("owner unlink dispatched earlier — dispatch table out of sync")
            }
        },
        Commands::Move { sub } => match sub {
            MoveSub::Authorize {
                agent_id,
                to_machine,
                placement,
            } => {
                commands::identity::move_authorize(&client, &agent_id, &to_machine, &placement)
                    .await
            }
            MoveSub::Export { bundle } => commands::identity::move_export(&client, &bundle).await,
            MoveSub::Import { bundle } => commands::identity::move_import(&client, &bundle).await,
            MoveSub::Activate {
                agent_id,
                move_epoch,
            } => commands::identity::move_activate(&client, &agent_id, move_epoch).await,
            MoveSub::Abort {
                agent_id,
                move_epoch,
                reason,
            } => {
                commands::identity::move_abort(&client, &agent_id, move_epoch, reason.as_deref())
                    .await
            }
            MoveSub::Retire {
                agent_id,
                move_epoch,
            } => commands::identity::move_retire(&client, &agent_id, move_epoch).await,
            MoveSub::List { agent_id } => {
                commands::identity::move_list(&client, agent_id.as_deref()).await
            }
        },
        Commands::Sync { sub } => match sub {
            None | Some(SyncSub::Devices) => commands::identity::sync_devices(&client).await,
            Some(SyncSub::Enroll {
                machine_id,
                ttl_secs,
            }) => commands::identity::sync_enroll(&client, machine_id.as_deref(), ttl_secs).await,
            Some(SyncSub::Revoke { machine_id }) => {
                commands::identity::sync_revoke(&client, &machine_id).await
            }
        },
        Commands::Health => commands::network::health(&client).await,
        Commands::Status => commands::network::status(&client).await,
        Commands::Agent { keys, sub } => {
            if sub.is_some() && keys {
                anyhow::bail!("--keys applies only to `x0x agent`, not subcommands");
            }
            match sub {
                None => commands::identity::agent(&client, keys).await,
                Some(AgentSub::UserId) => commands::identity::user_id(&client).await,
                Some(AgentSub::Card {
                    display_name,
                    include_groups,
                    include_local_addresses,
                    include_stores,
                    no_addresses,
                    compact,
                    verbose,
                }) => {
                    commands::identity::card(
                        &client,
                        display_name.as_deref(),
                        include_groups,
                        include_local_addresses,
                        include_stores,
                        no_addresses,
                        compact,
                        verbose,
                    )
                    .await
                }
                Some(AgentSub::Introduction { peer }) => {
                    commands::identity::introduction(&client, peer.as_deref()).await
                }
                Some(AgentSub::Import { card, trust }) => {
                    commands::identity::import_card(&client, &card, Some(trust.as_str())).await
                }
                Some(AgentSub::Sign {
                    file,
                    payload_b64,
                    context,
                }) => {
                    commands::identity::sign(
                        &client,
                        file.as_deref(),
                        payload_b64.as_deref(),
                        &context,
                    )
                    .await
                }
                Some(AgentSub::Verify {
                    file,
                    payload_b64,
                    signature_b64,
                    public_key_b64,
                    context,
                    algorithm,
                }) => {
                    commands::identity::verify(
                        &client,
                        file.as_deref(),
                        payload_b64.as_deref(),
                        &signature_b64,
                        &public_key_b64,
                        &context,
                        algorithm.as_deref(),
                    )
                    .await
                }
            }
        }
        Commands::Announce {
            include_user,
            consent,
            withdraw_consent,
        } => commands::identity::announce(&client, include_user, consent, withdraw_consent).await,
        Commands::Peers => commands::network::peers(&client).await,
        Commands::Presence { sub } => match sub {
            None => commands::network::presence(&client).await,
            Some(PresenceSub::Online) => commands::presence::online(&client).await,
            Some(PresenceSub::Foaf { ttl, timeout_ms }) => {
                commands::presence::foaf(&client, ttl, timeout_ms).await
            }
            Some(PresenceSub::Find {
                id,
                ttl,
                timeout_ms,
            }) => commands::presence::find(&client, &id, ttl, timeout_ms).await,
            Some(PresenceSub::Status { id }) => commands::presence::status(&client, &id).await,
            Some(PresenceSub::Events) => commands::presence::events(&client).await,
        },
        Commands::Network { sub } => match sub {
            NetworkSub::Status => commands::network::network_status(&client).await,
            NetworkSub::Cache => commands::network::bootstrap_cache(&client).await,
        },
        Commands::Peer { sub } => match sub {
            PeerSub::Probe {
                peer_id,
                timeout_ms,
            } => commands::network::peers_probe(&client, &peer_id, timeout_ms).await,
            PeerSub::Health { peer_id } => commands::network::peers_health(&client, &peer_id).await,
            PeerSub::Events => commands::network::peers_events(&client).await,
        },
        Commands::Diagnostics { sub } => match sub {
            DiagnosticsSub::Connectivity => {
                commands::network::diagnostics_connectivity(&client).await
            }
            DiagnosticsSub::Ack => commands::network::diagnostics_ack(&client).await,
            DiagnosticsSub::Gossip => commands::network::diagnostics_gossip(&client).await,
            DiagnosticsSub::Transport => commands::network::diagnostics_transport(&client).await,
            DiagnosticsSub::Upgrade => commands::network::diagnostics_upgrade(&client).await,
            DiagnosticsSub::Relay => commands::network::diagnostics_relay(&client).await,
            DiagnosticsSub::Dm { agent } => {
                commands::network::diagnostics_dm_for_agent(&client, agent.as_deref()).await
            }
            DiagnosticsSub::Groups => commands::network::diagnostics_groups(&client).await,
            DiagnosticsSub::StateSync => commands::network::diagnostics_state_sync(&client).await,
            DiagnosticsSub::Exec => commands::exec::diagnostics(&client).await,
            DiagnosticsSub::Connect => commands::network::diagnostics_connect(&client).await,
            DiagnosticsSub::Ws => commands::network::diagnostics_ws(&client).await,
            DiagnosticsSub::SidecarQuarantine => {
                commands::network::diagnostics_sidecar_quarantine(&client).await
            }
            DiagnosticsSub::Webhooks => commands::network::diagnostics_webhooks(&client).await,
            DiagnosticsSub::History => commands::history::diagnostics(&client).await,
            DiagnosticsSub::Routes => commands::network::diagnostics_routes(&client).await,
        },
        Commands::History { sub } => match sub {
            HistorySub::List {
                scope,
                since_ms,
                until_ms,
                limit,
                before_id,
            } => {
                commands::history::list(&client, &scope, since_ms, until_ms, limit, before_id).await
            }
            HistorySub::Search {
                scope_or_query,
                query,
                since_ms,
                until_ms,
                limit,
                before_id,
            } => {
                // Two positionals ⇒ legacy scoped form; one ⇒ cross-scope.
                let (scope, needle) = commands::history::split_search_args(scope_or_query, query);
                commands::history::search(
                    &client,
                    scope.as_deref(),
                    &needle,
                    since_ms,
                    until_ms,
                    limit,
                    before_id,
                )
                .await
            }
            HistorySub::Scopes { after_scope, limit } => {
                commands::history::scopes(&client, after_scope.as_deref(), limit).await
            }
            HistorySub::Message { msg_id, scope } => {
                commands::history::message(&client, &msg_id, scope.as_deref()).await
            }
            HistorySub::Stats => commands::history::stats(&client).await,
            HistorySub::Policy => commands::history::policy(&client).await,
            HistorySub::Retain {
                max_rows,
                budget_ms,
            } => commands::history::retain(&client, max_rows, budget_ms).await,
            HistorySub::Purge { scope } => commands::history::purge(&client, &scope).await,
        },
        Commands::Approve { code } => commands::auth::approve(&client, &code).await,
        Commands::Auth { sub } => match sub {
            AuthSub::Session => commands::auth::session(&client).await,
            AuthSub::Refresh { idle_ms } => commands::auth::refresh(&client, idle_ms).await,
            AuthSub::Revoke => commands::auth::revoke(&client).await,
            AuthSub::Pair => commands::auth::pair(&client).await,
            AuthSub::PairClaim { pairing_id } => {
                commands::auth::pair_claim(&client, &pairing_id).await
            }
        },
        Commands::Find { words } => commands::find::find(&client, &words).await,
        Commands::Connect { words } => commands::connect::connect(&client, &words).await,
        Commands::Agents { sub } => match sub {
            None => commands::discovery::list(&client, false).await,
            Some(AgentsSub::List { unfiltered }) => {
                commands::discovery::list(&client, unfiltered).await
            }
            Some(AgentsSub::Get {
                agent_id,
                wait,
                wait_secs,
            }) => commands::discovery::get(&client, &agent_id, wait, wait_secs).await,
            Some(AgentsSub::Find { agent_id }) => {
                commands::discovery::find(&client, &agent_id).await
            }
            Some(AgentsSub::Reachability { agent_id }) => {
                commands::discovery::reachability(&client, &agent_id).await
            }
            Some(AgentsSub::Machine { agent_id }) => {
                commands::discovery::machine(&client, &agent_id).await
            }
            Some(AgentsSub::ByUser { user_id }) => {
                commands::discovery::by_user(&client, &user_id).await
            }
        },
        Commands::Contacts { sub } => match sub {
            None => commands::contacts::list(&client).await,
            Some(ContactsSub::List) => commands::contacts::list(&client).await,
            Some(ContactsSub::Add {
                agent_id,
                trust,
                label,
            }) => {
                commands::contacts::add(&client, &agent_id, trust.as_deref(), label.as_deref())
                    .await
            }
            Some(ContactsSub::Update {
                agent_id,
                trust,
                identity_type,
                label,
            }) => {
                commands::contacts::update(
                    &client,
                    &agent_id,
                    trust.as_deref(),
                    identity_type.as_deref(),
                    label.as_deref(),
                )
                .await
            }
            Some(ContactsSub::Remove { agent_id }) => {
                commands::contacts::remove(&client, &agent_id).await
            }
            Some(ContactsSub::Revoke { agent_id, reason }) => {
                commands::contacts::revoke(&client, &agent_id, &reason).await
            }
            Some(ContactsSub::Revocations { agent_id }) => {
                commands::contacts::revocations(&client, &agent_id).await
            }
            Some(ContactsSub::AllowDm { agent_id }) => {
                commands::contacts::allow_dm(&client, &agent_id).await
            }
            Some(ContactsSub::RevokeDm { agent_id }) => {
                commands::contacts::revoke_dm(&client, &agent_id).await
            }
            Some(ContactsSub::Prune {
                dry_run,
                older_than_secs,
            }) => commands::contacts::prune(&client, dry_run, older_than_secs).await,
            Some(ContactsSub::Requests { sub }) => match sub {
                ContactRequestsSub::List => commands::contacts::requests_list(&client).await,
                ContactRequestsSub::Send {
                    agent_id,
                    to_user_id,
                    note,
                    card_link,
                } => {
                    commands::contacts::requests_send(
                        &client,
                        &agent_id,
                        to_user_id.as_deref(),
                        note.as_deref(),
                        card_link.as_deref(),
                    )
                    .await
                }
                ContactRequestsSub::Outbound => {
                    commands::contacts::requests_outbound(&client).await
                }
                ContactRequestsSub::Accept {
                    agent_id,
                    request_id,
                } => commands::contacts::requests_accept(&client, &agent_id, &request_id).await,
                ContactRequestsSub::Dismiss { agent_id } => {
                    commands::contacts::requests_dismiss(&client, &agent_id).await
                }
            },
        },
        Commands::Machines { sub } => match sub {
            MachinesSub::Discovered { unfiltered } => {
                commands::machines::discovered(&client, unfiltered).await
            }
            MachinesSub::Get { machine_id, wait } => {
                commands::machines::get_discovered(&client, &machine_id, wait).await
            }
            MachinesSub::ByUser { user_id } => commands::machines::by_user(&client, &user_id).await,
            MachinesSub::Connect { machine_id } => {
                commands::machines::connect(&client, &machine_id).await
            }
            MachinesSub::List { agent_id } => commands::machines::list(&client, &agent_id).await,
            MachinesSub::Add {
                agent_id,
                machine_id,
                label,
                pin,
            } => {
                commands::machines::add(&client, &agent_id, &machine_id, label.as_deref(), pin)
                    .await
            }
            MachinesSub::Remove {
                agent_id,
                machine_id,
            } => commands::machines::remove(&client, &agent_id, &machine_id).await,
            MachinesSub::Pin {
                agent_id,
                machine_id,
            } => commands::machines::pin(&client, &agent_id, &machine_id).await,
            MachinesSub::Unpin {
                agent_id,
                machine_id,
            } => commands::machines::unpin(&client, &agent_id, &machine_id).await,
        },
        Commands::Trust { sub } => match sub {
            TrustSub::Set { agent_id, level } => {
                commands::contacts::trust_set(&client, &agent_id, &level).await
            }
            TrustSub::Evaluate {
                agent_id,
                machine_id,
            } => commands::contacts::trust_evaluate(&client, &agent_id, &machine_id).await,
            TrustSub::Users { sub } => match sub {
                TrustUsersSub::List { include_removed } => {
                    commands::trust::users_list(&client, include_removed).await
                }
                TrustUsersSub::Set {
                    user_id,
                    state,
                    label,
                } => commands::trust::users_set(&client, &user_id, &state, label.as_deref()).await,
                TrustUsersSub::Remove { user_id } => {
                    commands::trust::users_remove(&client, &user_id).await
                }
            },
        },
        Commands::Publish { topic, payload } => {
            commands::messaging::publish(&client, &topic, &payload).await
        }
        Commands::Subscribe { topic, publishers } => {
            commands::messaging::subscribe(&client, &topic, publishers.as_deref()).await
        }
        Commands::Unsubscribe { id } => commands::messaging::unsubscribe(&client, &id).await,
        Commands::Events { backfill } => commands::messaging::events(&client, backfill).await,
        Commands::Exec {
            agent_id,
            timeout,
            stdin_file,
            cwd,
            cancel,
            detached,
            argv,
            sub,
        } => match sub {
            Some(ExecSub::Sessions) => commands::exec::sessions(&client).await,
            Some(ExecSub::Cancel {
                request_id,
                agent_id,
            }) => commands::exec::cancel(&client, &request_id, agent_id.as_deref()).await,
            Some(ExecSub::Result { request_id }) => {
                commands::exec::result(&client, &request_id).await
            }
            None => {
                if let Some(request_id) = cancel {
                    commands::exec::cancel(&client, &request_id, agent_id.as_deref()).await
                } else {
                    let Some(agent_id) = agent_id else {
                        anyhow::bail!(
                            "usage: x0x exec <agent_id> [--timeout <secs>] [--stdin-file <path>] -- <argv...>"
                        );
                    };
                    if detached {
                        return commands::exec::start(
                            &client,
                            &agent_id,
                            &argv,
                            timeout,
                            stdin_file.as_deref(),
                            cwd.as_deref(),
                        )
                        .await;
                    }
                    commands::exec::run(
                        &client,
                        &agent_id,
                        &argv,
                        timeout,
                        stdin_file.as_deref(),
                        cwd.as_deref(),
                    )
                    .await
                }
            }
        },
        Commands::Call {
            agent_id,
            video,
            video_codecs,
            sub,
        } => match sub {
            Some(CallSub::List) => commands::call::list(&client).await,
            Some(CallSub::Show { call_id }) => commands::call::show(&client, &call_id).await,
            Some(CallSub::Accept {
                call_id,
                video_codecs,
            }) => commands::call::accept(&client, &call_id, &video_codecs).await,
            Some(CallSub::Reject { call_id }) => {
                commands::call::action(&client, &call_id, "reject").await
            }
            Some(CallSub::Hangup { call_id }) => {
                commands::call::action(&client, &call_id, "hangup").await
            }
            Some(CallSub::Media {
                call_id,
                media_type,
            }) => commands::call::media(&client, &call_id, &media_type).await,
            None => {
                let Some(agent_id) = agent_id else {
                    anyhow::bail!("usage: x0x call <agent_id> [--video] | x0x call list|show|accept|reject|hangup|media <call_id>");
                };
                commands::call::create(&client, &agent_id, video, &video_codecs).await
            }
        },
        Commands::Direct { sub } => match sub {
            DirectSub::Connect { agent_id, wait } => {
                commands::direct::connect(&client, &agent_id, wait).await
            }
            DirectSub::Send {
                agent_id,
                message,
                require_ack_ms,
                prefer_raw_quic_if_connected,
                raw_quic_receive_ack_ms,
                stop_fallback_on_raw_error,
                require_gossip,
                no_durable_ack,
                logical_id,
                deliver_until_ms,
                ack_timeout_ms,
                queue_on_timeout,
                no_queue,
                verbose,
                to_rider,
            } => {
                let effective_queue_on_timeout = if no_queue { Some(0) } else { queue_on_timeout };
                let alias_dir =
                    x0x_client::rider::resolve_data_dir_with(data_dir_override, name).ok();
                commands::direct::send_with_alias_dir(
                    &client,
                    &agent_id,
                    &message,
                    require_ack_ms,
                    prefer_raw_quic_if_connected,
                    raw_quic_receive_ack_ms,
                    stop_fallback_on_raw_error,
                    require_gossip,
                    !no_durable_ack,
                    logical_id.as_deref(),
                    deliver_until_ms,
                    ack_timeout_ms,
                    effective_queue_on_timeout,
                    verbose,
                    to_rider.as_deref(),
                    alias_dir.as_deref(),
                )
                .await
            }
            DirectSub::Typing { agent_id, active } => {
                commands::direct::typing(&client, &agent_id, active).await
            }
            DirectSub::Connections => commands::direct::connections(&client).await,
            DirectSub::Receipt {
                logical_id,
                agent_id,
                wait,
            } => {
                let alias_dir =
                    x0x_client::rider::resolve_data_dir_with(data_dir_override, name).ok();
                commands::direct::receipt(
                    &client,
                    &logical_id,
                    &agent_id,
                    wait,
                    alias_dir.as_deref(),
                )
                .await
            }
            DirectSub::Cancel {
                logical_id,
                agent_id,
            } => commands::direct::cancel(&client, &logical_id, &agent_id).await,
            DirectSub::Events {
                backfill,
                include_protocol,
            } => commands::direct::events(&client, backfill, include_protocol).await,
            DirectSub::Requests { sub } => match sub {
                DirectRequestsSub::List {
                    sender_agent_id,
                    sender_user_id,
                    limit,
                } => {
                    commands::direct::requests_list(
                        &client,
                        sender_agent_id.as_deref(),
                        sender_user_id.as_deref(),
                        limit,
                    )
                    .await
                }
                DirectRequestsSub::Accept {
                    id,
                    trust_sender,
                    allow_dm,
                    accept_all_from_sender,
                    scope,
                } => {
                    commands::direct::requests_accept(
                        &client,
                        &id,
                        trust_sender,
                        allow_dm,
                        accept_all_from_sender,
                        scope.as_deref(),
                    )
                    .await
                }
                DirectRequestsSub::Drop { id, block_sender } => {
                    commands::direct::requests_drop(&client, &id, block_sender).await
                }
            },
        },
        Commands::Mls { sub } => match sub {
            None => commands::groups::list(&client).await,
            Some(GroupsSub::List) => commands::groups::list(&client).await,
            Some(GroupsSub::Create { id }) => {
                commands::groups::create(&client, id.as_deref()).await
            }
            Some(GroupsSub::Get { group_id }) => commands::groups::get(&client, &group_id).await,
            Some(GroupsSub::AddMember { group_id, agent_id }) => {
                commands::groups::add_member(&client, &group_id, &agent_id).await
            }
            Some(GroupsSub::RemoveMember { group_id, agent_id }) => {
                commands::groups::remove_member(&client, &group_id, &agent_id).await
            }
            Some(GroupsSub::Encrypt { group_id, payload }) => {
                commands::groups::encrypt(&client, &group_id, &payload).await
            }
            Some(GroupsSub::Decrypt {
                group_id,
                ciphertext,
                epoch,
            }) => commands::groups::decrypt(&client, &group_id, &ciphertext, epoch).await,
            Some(GroupsSub::Quarantine { sub }) => match sub {
                QuarantineSub::Clear {
                    group_id,
                    force,
                    reason,
                } => {
                    commands::groups::quarantine_clear(&client, &group_id, force, reason.as_deref())
                        .await
                }
            },
            Some(GroupsSub::Welcome { group_id, agent_id }) => {
                commands::groups::welcome(&client, &group_id, &agent_id).await
            }
        },
        Commands::Group { sub } => match sub {
            None => commands::group::list(&client).await,
            Some(GroupSub::List) => commands::group::list(&client).await,
            Some(GroupSub::Create {
                name,
                description,
                display_name,
                preset,
                policy,
                tags,
            }) => {
                commands::group::create(
                    &client,
                    &name,
                    description.as_deref(),
                    display_name.as_deref(),
                    preset.as_deref(),
                    policy.as_deref(),
                    &tags,
                )
                .await
            }
            Some(GroupSub::Info { group_id }) => commands::group::info(&client, &group_id).await,
            Some(GroupSub::Members { group_id }) => {
                commands::group::members(&client, &group_id).await
            }
            Some(GroupSub::AddMember {
                group_id,
                agent_id,
                display_name,
                key_package,
            }) => {
                commands::group::add_member(
                    &client,
                    &group_id,
                    &agent_id,
                    display_name.as_deref(),
                    key_package.as_deref(),
                )
                .await
            }
            Some(GroupSub::RemoveMember { group_id, agent_id }) => {
                commands::group::remove_member(&client, &group_id, &agent_id).await
            }
            Some(GroupSub::Invite { group_id, expiry }) => {
                commands::group::invite(&client, &group_id, expiry).await
            }
            Some(GroupSub::Join {
                invite,
                display_name,
                home,
                owner,
                wait,
                timeout,
            }) => {
                commands::group::join(
                    &client,
                    &invite,
                    display_name.as_deref(),
                    home,
                    owner.as_deref(),
                    wait,
                    timeout,
                )
                .await
            }
            Some(GroupSub::JoinStatus {
                group_id,
                wait,
                timeout,
            }) => commands::group::join_status(&client, &group_id, wait, timeout).await,
            Some(GroupSub::SetName { group_id, name }) => {
                commands::group::set_name(&client, &group_id, &name).await
            }
            Some(GroupSub::Leave { group_id }) => commands::group::leave(&client, &group_id).await,
            Some(GroupSub::Update {
                group_id,
                new_name,
                description,
            }) => {
                commands::group::update(
                    &client,
                    &group_id,
                    new_name.as_deref(),
                    description.as_deref(),
                )
                .await
            }
            Some(GroupSub::Policy {
                group_id,
                preset,
                discoverability,
                admission,
                confidentiality,
                read_access,
                write_access,
            }) => {
                commands::group::policy(
                    &client,
                    &group_id,
                    preset.as_deref(),
                    discoverability.as_deref(),
                    admission.as_deref(),
                    confidentiality.as_deref(),
                    read_access.as_deref(),
                    write_access.as_deref(),
                )
                .await
            }
            Some(GroupSub::SetRole {
                group_id,
                agent_id,
                role,
            }) => commands::group::set_role(&client, &group_id, &agent_id, &role).await,
            Some(GroupSub::Reseat {
                group_id,
                agent_id,
                reason,
                basis,
            }) => commands::group::reseat(&client, &group_id, &agent_id, &reason, &basis).await,
            Some(GroupSub::Recovery { group_id }) => {
                commands::group::recovery(&client, &group_id).await
            }
            Some(GroupSub::RebindCertificate {
                group_id,
                agent_id,
                certificate,
            }) => {
                commands::group::rebind_certificate(
                    &client,
                    &group_id,
                    &agent_id,
                    certificate.as_deref(),
                )
                .await
            }
            Some(GroupSub::Ban { group_id, agent_id }) => {
                commands::group::ban(&client, &group_id, &agent_id).await
            }
            Some(GroupSub::Unban { group_id, agent_id }) => {
                commands::group::unban(&client, &group_id, &agent_id).await
            }
            Some(GroupSub::Requests { group_id }) => {
                commands::group::requests(&client, &group_id).await
            }
            Some(GroupSub::RequestAccess {
                group_id,
                message,
                wait,
                timeout,
            }) => {
                commands::group::request_access(
                    &client,
                    &group_id,
                    message.as_deref(),
                    wait,
                    timeout,
                )
                .await
            }
            Some(GroupSub::ApproveRequest {
                group_id,
                request_id,
            }) => commands::group::approve_request(&client, &group_id, &request_id).await,
            Some(GroupSub::RejectRequest {
                group_id,
                request_id,
            }) => commands::group::reject_request(&client, &group_id, &request_id).await,
            Some(GroupSub::CancelRequest {
                group_id,
                request_id,
            }) => commands::group::cancel_request(&client, &group_id, &request_id).await,
            Some(GroupSub::Discover {
                q,
                tag,
                limit,
                after,
            }) => {
                commands::group::discover(&client, q.as_deref(), &tag, limit, after.as_deref())
                    .await
            }
            Some(GroupSub::DiscoverNearby) => commands::group::discover_nearby(&client).await,
            Some(GroupSub::DiscoverSubscriptions) => {
                commands::group::discover_subscriptions(&client).await
            }
            Some(GroupSub::DiscoverSubscribe { kind, key, shard }) => {
                commands::group::discover_subscribe(&client, &kind, key.as_deref(), shard).await
            }
            Some(GroupSub::DiscoverUnsubscribe { kind, shard }) => {
                commands::group::discover_unsubscribe(&client, &kind, shard).await
            }
            Some(GroupSub::Card { group_id }) => commands::group::card(&client, &group_id).await,
            Some(GroupSub::CardImport { path }) => {
                commands::group::card_import(&client, &path).await
            }
            Some(GroupSub::Send {
                group_id,
                body,
                kind,
                thread_root,
                reply_to,
                mentions,
                delegation_digest,
            }) => {
                if reply_to.is_some() && thread_root.is_none() {
                    anyhow::bail!("--reply-to requires --thread-root to also be set");
                }
                commands::group::send(
                    &client,
                    &group_id,
                    &body,
                    kind.as_deref(),
                    thread_root.as_deref(),
                    reply_to.as_deref(),
                    &mentions,
                    delegation_digest.as_deref(),
                )
                .await
            }
            Some(GroupSub::Delegate {
                group_id,
                to_agent,
                scope,
                verbs,
                task,
                expiry_ms,
                parent,
            }) => {
                commands::group::delegate(
                    &client,
                    &group_id,
                    &to_agent,
                    &scope,
                    &verbs,
                    task.as_deref(),
                    expiry_ms,
                    parent.as_deref(),
                )
                .await
            }
            Some(GroupSub::Delegations { group_id }) => {
                commands::group::delegations(&client, &group_id).await
            }
            Some(GroupSub::Messages {
                group_id,
                thread_root,
                limit,
                before,
            }) => {
                commands::group::messages(&client, &group_id, thread_root.as_deref(), limit, before)
                    .await
            }
            Some(GroupSub::OpenJoin {
                group_id,
                display_name,
                wait,
                timeout,
                allow_unproven_legacy,
            }) => {
                commands::group::open_join(
                    &client,
                    &group_id,
                    display_name.as_deref(),
                    wait,
                    timeout,
                    allow_unproven_legacy,
                )
                .await
            }
            Some(GroupSub::Store {
                sub: GroupStoreSub::Create { group_id, name },
            }) => commands::group::group_store_create(&client, &group_id, &name).await,
            Some(GroupSub::Store {
                sub:
                    GroupStoreSub::Legacy {
                        sub: GroupStoreLegacySub::Imports { group_id, app },
                    },
            }) => commands::group::legacy_store_imports(&client, &group_id, &app).await,
            Some(GroupSub::Store {
                sub:
                    GroupStoreSub::Legacy {
                        sub:
                            GroupStoreLegacySub::Download {
                                group_id,
                                app,
                                source_id,
                                idempotency_key,
                            },
                    },
            }) => {
                commands::group::legacy_store_download(
                    &client,
                    &group_id,
                    &app,
                    &source_id,
                    idempotency_key.as_deref(),
                )
                .await
            }
            Some(GroupSub::Store {
                sub:
                    GroupStoreSub::Legacy {
                        sub:
                            GroupStoreLegacySub::Import {
                                group_id,
                                app,
                                source_id,
                                source_digest,
                                idempotency_key,
                            },
                    },
            }) => {
                commands::group::legacy_store_import(
                    &client,
                    &group_id,
                    &app,
                    &source_id,
                    &source_digest,
                    &idempotency_key,
                )
                .await
            }
            Some(GroupSub::State { group_id }) => commands::group::state(&client, &group_id).await,
            Some(GroupSub::StateCommits {
                group_id,
                from_revision,
                limit,
            }) => commands::group::state_commits(&client, &group_id, from_revision, limit).await,
            Some(GroupSub::StateSeal { group_id }) => {
                commands::group::state_seal(&client, &group_id).await
            }
            Some(GroupSub::Delete { group_id }) => {
                commands::group::delete(&client, &group_id).await
            }
            Some(GroupSub::SecureEncrypt { group_id, payload }) => {
                let bytes = if let Some(path) = payload.strip_prefix('@') {
                    std::fs::read(path)
                        .map_err(|e| anyhow::anyhow!("read payload from {path}: {e}"))?
                } else {
                    payload.into_bytes()
                };
                commands::group::secure_encrypt(&client, &group_id, &bytes).await
            }
            Some(GroupSub::SecureDecrypt {
                group_id,
                ciphertext_b64,
                nonce_b64,
                secret_epoch,
            }) => {
                commands::group::secure_decrypt(
                    &client,
                    &group_id,
                    &ciphertext_b64,
                    nonce_b64.as_deref(),
                    secret_epoch,
                )
                .await
            }
            Some(GroupSub::SecureReseal {
                group_id,
                recipient,
            }) => commands::group::secure_reseal(&client, &group_id, &recipient).await,
            Some(GroupSub::SecureOpenEnvelope { path }) => {
                commands::group::secure_open_envelope(&client, &path).await
            }
        },
        Commands::Store { sub } => match sub {
            None => commands::store::list(&client).await,
            Some(StoreSub::List) => commands::store::list(&client).await,
            Some(StoreSub::Create {
                name,
                topic,
                policy,
            }) => commands::store::create(&client, &name, &topic, policy.as_deref()).await,
            Some(StoreSub::Join {
                topic,
                owner,
                policy,
                wait_ms,
            }) => {
                commands::store::join(
                    &client,
                    &topic,
                    owner.as_deref(),
                    policy.as_deref(),
                    wait_ms,
                )
                .await
            }
            Some(StoreSub::Keys { store_id }) => commands::store::keys(&client, &store_id).await,
            Some(StoreSub::Put {
                store_id,
                key,
                value,
                content_type,
            }) => {
                commands::store::put(&client, &store_id, &key, &value, content_type.as_deref())
                    .await
            }
            Some(StoreSub::Get { store_id, key }) => {
                commands::store::get(&client, &store_id, &key).await
            }
            Some(StoreSub::Rm {
                store_id,
                key,
                absent,
            }) => commands::store::rm(&client, &store_id, &key, absent.as_deref()).await,
            Some(StoreSub::Delete { store_id }) => {
                commands::store::delete(&client, &store_id).await
            }
        },
        Commands::Tasks { sub } => match sub {
            None => commands::tasks::list(&client).await,
            Some(TasksSub::List) => commands::tasks::list(&client).await,
            Some(TasksSub::Create { name, topic }) => {
                commands::tasks::create(&client, &name, &topic).await
            }
            Some(TasksSub::Show { list_id }) => commands::tasks::show(&client, &list_id).await,
            Some(TasksSub::Add {
                list_id,
                title,
                description,
            }) => commands::tasks::add(&client, &list_id, &title, description.as_deref()).await,
            Some(TasksSub::Claim {
                list_id,
                task_id,
                fence_token,
                delegation,
            }) => {
                commands::tasks::update(
                    &client,
                    &list_id,
                    &task_id,
                    "claim",
                    fence_token.as_deref(),
                    delegation.as_deref(),
                )
                .await
            }
            Some(TasksSub::Complete {
                list_id,
                task_id,
                fence_token,
                delegation,
            }) => {
                commands::tasks::update(
                    &client,
                    &list_id,
                    &task_id,
                    "complete",
                    fence_token.as_deref(),
                    delegation.as_deref(),
                )
                .await
            }
            Some(TasksSub::Delete { list_id }) => commands::tasks::delete(&client, &list_id).await,
        },
        Commands::Upgrade {
            announce: true,
            manifest_file,
            signature_file,
            ..
        } => {
            let response = match (manifest_file, signature_file) {
                (Some(manifest), Some(signature)) => {
                    use base64::Engine as _;
                    let read = |path: &Path| {
                        std::fs::read(path)
                            .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes))
                            .map_err(|error| anyhow::anyhow!("read {}: {error}", path.display()))
                    };
                    let body = serde_json::json!({
                        "manifest_b64": read(manifest.as_path())?,
                        "signature_b64": read(signature.as_path())?,
                    });
                    client.post("/upgrade/announce", &body).await?
                }
                _ => client.post_empty("/upgrade/announce").await?,
            };
            x0x::cli::print_value(client.format(), &response);
            Ok(())
        }
        Commands::Upgrade {
            clear_hold: true,
            version: Some(version),
            ..
        } => {
            // D190: the daemon validates the version and records the clear
            // under its install lock. Only semver characters reach the query.
            if version.is_empty()
                || !version
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
            {
                anyhow::bail!("--clear-hold needs a release version such as 0.48.2");
            }
            let response = client
                .post_empty(&format!("/upgrade/clear-hold?version={version}"))
                .await?;
            x0x::cli::print_value(client.format(), &response);
            Ok(())
        }
        Commands::Upgrade { now, .. } => {
            // The serving daemon owns installation and its writer lock. The
            // existing client carries the selected instance and bearer token.
            // --force only affects read-only checks; it cannot bypass apply.
            let path = if now {
                "/upgrade/apply?now=true"
            } else {
                "/upgrade/apply"
            };
            let response = client.post_empty(path).await?;
            x0x::cli::print_value(client.format(), &response);
            // #1104: the apply response stays unchanged. This process reports
            // when it sits apart from the daemon it just upgraded.
            if let Some(notice) = commands::upgrade::split_cli_notice_after_apply_with_data_dir(
                &response,
                data_dir_override,
                name,
                api,
            ) {
                eprintln!("{notice}");
            }
            Ok(())
        }
        Commands::Ws { sub } => match sub {
            None => commands::ws::general(&client).await,
            Some(WsSub::Sessions) => commands::ws::sessions(&client).await,
            Some(WsSub::Direct {
                backfill,
                include_protocol,
                include_typing,
            }) => commands::ws::direct(&client, backfill, include_protocol, include_typing).await,
            Some(WsSub::Webrtc { peer, media_type }) => {
                commands::ws::webrtc(&client, &peer, &media_type).await
            }
        },
        Commands::Stop { .. } => commands::lifecycle::stop(&client).await,
        Commands::Report {
            sub,
            deliver_to,
            deliver_to_maintainer,
        } => {
            validate_report_subcommand_flags(
                sub.as_ref(),
                deliver_to.as_deref(),
                deliver_to_maintainer,
            )?;
            match sub {
                None => {
                    commands::report::create(&client, deliver_to.as_deref(), deliver_to_maintainer)
                        .await
                }
                Some(ReportSub::List) => commands::report::list(&client).await,
                Some(ReportSub::Get { id }) => commands::report::get(&client, &id).await,
            }
        }
        Commands::Feedback { .. } | Commands::Alias { .. } => {
            anyhow::bail!("command dispatched earlier — dispatch table out of sync")
        }
        Commands::Doctor { .. } => {
            anyhow::bail!("command dispatched earlier — dispatch table out of sync")
        }
        Commands::SendFile { agent_id, path } => {
            let alias_dir = x0x_client::rider::resolve_data_dir_with(data_dir_override, name).ok();
            commands::files::send_file_with_alias_dir(
                &client,
                &agent_id,
                &path,
                alias_dir.as_deref(),
            )
            .await
        }
        Commands::ReceiveFile {
            accept_from,
            output_dir,
        } => {
            commands::files::receive_file(&client, accept_from.as_deref(), output_dir.as_deref())
                .await
        }
        Commands::Transfers => commands::files::transfers(&client).await,
        Commands::TransferStatus { transfer_id } => {
            commands::files::transfer_status(&client, &transfer_id).await
        }
        Commands::DeleteTransfer {
            transfer_id,
            delete_file,
        } => commands::files::delete_transfer(&client, &transfer_id, delete_file).await,
        Commands::AcceptFile { transfer_id } => {
            commands::files::accept_file(&client, &transfer_id).await
        }
        Commands::RejectFile {
            transfer_id,
            reason,
        } => commands::files::reject_file(&client, &transfer_id, reason.as_deref()).await,
        Commands::FileRequests { sub } => match sub {
            FileRequestsSub::List => commands::files::file_requests_list(&client).await,
            FileRequestsSub::Accept { transfer_id } => {
                commands::files::file_requests_accept(&client, &transfer_id).await
            }
            FileRequestsSub::Decline { transfer_id } => {
                commands::files::file_requests_decline(&client, &transfer_id).await
            }
        },
        Commands::Identity { sub } => match sub {
            IdentitySub::Revoke {
                agent_id,
                machine_id,
                move_epoch,
                reason,
            } => {
                commands::identity::revoke(
                    &client,
                    agent_id.as_deref(),
                    machine_id.as_deref(),
                    move_epoch,
                    reason.as_deref(),
                )
                .await
            }
            IdentitySub::Revocations => commands::identity::revocations(&client).await,
            IdentitySub::UserKey { sub } => match sub {
                IdentityUserKeySub::Commit {
                    next_public_key_b64,
                    seq,
                    issued_at,
                } => {
                    commands::succession::user_key_commit(
                        &client,
                        &next_public_key_b64,
                        seq,
                        issued_at,
                    )
                    .await
                }
                IdentityUserKeySub::Rotate { body } => {
                    commands::succession::user_key_rotate(&client, &body).await
                }
                IdentityUserKeySub::Recover { body } => {
                    commands::succession::user_key_recover(&client, &body).await
                }
                IdentityUserKeySub::Revoke { body } => {
                    commands::succession::user_key_revoke(&client, &body).await
                }
            },
            IdentitySub::UserLineage { user_id } => {
                commands::succession::user_lineage(&client, &user_id).await
            }
            IdentitySub::AgentLineage { agent_id } => {
                commands::succession::agent_lineage(&client, &agent_id).await
            }
            IdentitySub::RebuildRevocationStore { .. } => {
                anyhow::bail!("command dispatched earlier — dispatch table out of sync")
            }
        },
        Commands::Forward { sub } => match sub {
            ForwardSub::Add {
                local,
                peer,
                target,
                target_port,
                ephemeral,
            } => {
                commands::forward::add_with_ephemeral(
                    &client,
                    &local,
                    &peer,
                    target.as_deref().unwrap_or("127.0.0.1"),
                    target_port,
                    ephemeral,
                )
                .await
            }
            ForwardSub::List => commands::forward::list(&client).await,
            ForwardSub::Remove { local_addr } => {
                commands::forward::remove(&client, &local_addr).await
            }
        },
        Commands::Streams => commands::forward::streams(&client).await,
        Commands::Acl { sub } => match sub {
            AclSub::Reload => commands::acl::reload(&client).await,
            AclSub::Connect { sub } => {
                run_acl_plane(&client, commands::acl::AclPlane::Connect, sub).await
            }
            AclSub::Exec { sub } => {
                run_acl_plane(&client, commands::acl::AclPlane::Exec, sub).await
            }
        },
        Commands::Grant { sub } => match sub {
            GrantSub::Issue { grant, no_names } => {
                commands::grant::issue(&client, &grant, no_names).await
            }
            GrantSub::Dm {
                user,
                agent,
                ttl_secs,
                deliver_to,
                harness,
                include_harnesses,
                no_harnesses,
                announce,
                no_names,
            } => {
                commands::grant::dm_with_harness_flags(
                    &client,
                    user.as_deref(),
                    agent.as_deref(),
                    ttl_secs,
                    &deliver_to,
                    &harness,
                    announce,
                    no_names,
                    include_harnesses,
                    no_harnesses,
                )
                .await
            }
            GrantSub::List => commands::grant::list(&client).await,
            GrantSub::Revoke { id } => commands::grant::revoke(&client, &id).await,
            GrantSub::Received => commands::grant::received(&client).await,
            GrantSub::Data { sub } => match sub {
                GrantDataSub::Keys {
                    agent,
                    group,
                    store,
                } => commands::grant::data(&client, &agent, &group, &store, None).await,
                GrantDataSub::Get {
                    agent,
                    group,
                    store,
                    key,
                } => commands::grant::data(&client, &agent, &group, &store, Some(&key)).await,
                GrantDataSub::Put {
                    agent,
                    group,
                    store,
                    key,
                    value,
                    content_type,
                } => {
                    commands::grant::data_put(
                        &client,
                        &agent,
                        &group,
                        &store,
                        &key,
                        &value,
                        content_type.as_deref(),
                    )
                    .await
                }
                GrantDataSub::Rm {
                    agent,
                    group,
                    store,
                    key,
                } => commands::grant::data_rm(&client, &agent, &group, &store, &key).await,
            },
            GrantSub::Renew {
                id,
                ttl_secs,
                deliver_to,
                no_names,
            } => commands::grant::renew(&client, &id, ttl_secs, &deliver_to, no_names).await,
        },
        Commands::Names { sub } => match sub {
            NamesSub::List => commands::names::list(&client).await,
            NamesSub::Resolve { name } => commands::names::resolve(&client, &name).await,
            NamesSub::Owner { sub } => match sub {
                NamesOwnerSub::Add { label, user_id } => {
                    commands::names::owner_add(&client, &label, &user_id).await
                }
                NamesOwnerSub::Rm { label } => commands::names::owner_remove(&client, &label).await,
            },
            NamesSub::Machine { sub } => match sub {
                NamesMachineSub::Label { name, machine_id } => {
                    commands::names::machine_label(&client, &name, &machine_id).await
                }
            },
            NamesSub::Unpin { name } => commands::names::unpin(&client, &name).await,
            NamesSub::Accept { label } => commands::names::accept(&client, &label).await,
            NamesSub::Dismiss { label } => commands::names::dismiss(&client, &label).await,
        },
        Commands::Disclosure { sub } => match sub {
            DisclosureSub::Prompts { sub } => match sub {
                DisclosurePromptsSub::List {
                    status,
                    peer_agent_id,
                    limit,
                } => {
                    commands::disclosure::prompts_list(
                        &client,
                        status.as_deref(),
                        peer_agent_id.as_deref(),
                        limit,
                    )
                    .await
                }
                DisclosurePromptsSub::Decide {
                    id,
                    decision,
                    scope,
                } => {
                    commands::disclosure::prompts_decide(&client, &id, &decision, scope.as_deref())
                        .await
                }
            },
            DisclosureSub::Policies { sub } => match sub {
                DisclosurePoliciesSub::List {
                    target_kind,
                    decision,
                } => {
                    commands::disclosure::policies_list(
                        &client,
                        target_kind.as_deref(),
                        decision.as_deref(),
                    )
                    .await
                }
                DisclosurePoliciesSub::Set {
                    target,
                    target_kind,
                    decision,
                } => {
                    commands::disclosure::policies_set(
                        &client,
                        &target,
                        &decision,
                        target_kind.as_deref(),
                    )
                    .await
                }
                DisclosurePoliciesSub::Delete {
                    target,
                    target_kind,
                } => {
                    commands::disclosure::policies_delete(&client, &target, target_kind.as_deref())
                        .await
                }
            },
        },
        Commands::Onboard {
            json,
            no_card,
            inline_card,
            card_file,
            compact,
            web,
            web_url,
        } => {
            let card = if no_card {
                commands::onboard::CardDelivery::Lookup
            } else if inline_card {
                commands::onboard::CardDelivery::Inline
            } else {
                commands::onboard::CardDelivery::File(card_file)
            };
            let web_opts = web.then_some(commands::onboard::WebOptions { web_url });
            commands::onboard::run_with_options(&client, json, card, compact, web_opts).await
        }
        Commands::Harness { sub } => match sub {
            HarnessSub::Enrol(args) => {
                let HarnessEnrolArgs {
                    label,
                    adapter,
                    accept_unverified,
                    group,
                    bin,
                    bin_path,
                    cwd,
                    ttl_days,
                    no_auto_wake,
                    allow_foreign_wake,
                    no_foreign_wake,
                    foreign_wake_profile,
                    scopes,
                    sender_wake_budgets,
                    max_wakes_per_hour,
                    max_wakes_per_day,
                    allow_missing,
                } = *args;
                let effective_bin = bin
                    .as_deref()
                    .map(str::to_string)
                    .unwrap_or_else(|| commands::harness::default_bin_for_label(&label));
                let adapter_for_default = adapter.as_deref().unwrap_or(&effective_bin);
                let (allow_foreign_wake, foreign_wake_profile) =
                    commands::harness::resolve_enrol_foreign_wake(
                        adapter_for_default,
                        allow_foreign_wake,
                        no_foreign_wake,
                        foreign_wake_profile.as_deref(),
                    )?;
                let wake_budgets = parse_enrol_wake_budgets(
                    &sender_wake_budgets,
                    max_wakes_per_hour,
                    max_wakes_per_day,
                )?;
                let adapter_opts = commands::harness::EnrolAdapterOptions {
                    adapter: adapter.as_deref(),
                    accept_unverified,
                };
                commands::harness::enrol(
                    &client,
                    data_dir_override,
                    name,
                    &label,
                    group.as_deref(),
                    bin.as_deref(),
                    bin_path.as_deref(),
                    cwd.as_deref(),
                    ttl_days,
                    !no_auto_wake,
                    allow_foreign_wake,
                    foreign_wake_profile,
                    &scopes,
                    &wake_budgets,
                    &adapter_opts,
                    allow_missing,
                )
                .await
            }
            HarnessSub::ForeignWake { label, profile } => {
                let parsed = x0x_api::harness::ForeignWakeProfile::parse_cli(&profile)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "invalid foreign-wake profile {profile:?}: expected 'off' or 'text-only'"
                        )
                    })?;
                commands::harness::foreign_wake(&client, &label, parsed).await
            }
            HarnessSub::AutoWake { label, state } => {
                let enabled = commands::harness::parse_auto_wake_cli(&state)?;
                commands::harness::auto_wake(&client, &label, enabled).await
            }
            HarnessSub::Renew {
                label,
                ttl_days,
                add_scopes,
                remove_scopes,
                add_stores,
                remove_stores,
            } => {
                commands::harness::renew(
                    &client,
                    data_dir_override,
                    name,
                    &label,
                    ttl_days,
                    &add_scopes,
                    &remove_scopes,
                    &add_stores,
                    &remove_stores,
                )
                .await
            }
            HarnessSub::Rekey { label, all: _ } => match label {
                Some(label) => {
                    commands::harness::rekey(&client, data_dir_override, name, &label).await
                }
                None => commands::harness::rekey_all(&client, data_dir_override, name).await,
            },
            HarnessSub::GrantGroup {
                label,
                invite,
                ttl_days,
            } => {
                commands::harness::grant_group(
                    &client,
                    data_dir_override,
                    name,
                    &label,
                    &invite,
                    ttl_days,
                )
                .await
            }
            HarnessSub::Remove { label } => {
                commands::harness::remove(&client, data_dir_override, name, &label).await
            }
            HarnessSub::List
            | HarnessSub::Status {
                label: None,
                state: None,
            } => commands::harness::list(&client, data_dir_override, name).await,
            _ => {
                anyhow::bail!("harness subcommand dispatched earlier — dispatch table out of sync")
            }
        },
        Commands::Routes { .. }
        | Commands::Ai { .. }
        | Commands::Plugin { .. }
        | Commands::Voice { .. }
        | Commands::Mcp { .. }
        | Commands::Service { .. }
        | Commands::Tree(_)
        | Commands::Uninstall
        | Commands::Purge
        | Commands::Constitution { .. }
        | Commands::UserId { .. }
        | Commands::Setup { .. }
        | Commands::Start { .. }
        | Commands::Restart
        | Commands::Instances
        | Commands::Autostart { .. } => {
            anyhow::bail!("command dispatched earlier — dispatch table out of sync")
        }
    }
}

// ── Tree view ──────────────────────────────────────────────────────────────

/// Dispatch `x0x acl connect|exec <action>`.
async fn run_acl_plane(
    client: &DaemonClient,
    plane: commands::acl::AclPlane,
    sub: AclPlaneSub,
) -> anyhow::Result<()> {
    match sub {
        AclPlaneSub::List => commands::acl::list(client, plane).await,
        AclPlaneSub::Add { entry } => commands::acl::add(client, plane, &entry).await,
        AclPlaneSub::Remove { id } => commands::acl::remove(client, plane, &id).await,
    }
}

/// Build the `#/<route>` URL fragment for `x0x gui --view` (#893).
///
/// Only route-safe characters are accepted so the value can neither break out
/// of the URL nor the platform opener's argument (e.g. `&` under Windows
/// `cmd /C start`). The GUI itself decides whether the route names a view.
fn gui_view_fragment(view: Option<&str>) -> anyhow::Result<String> {
    let Some(view) = view else {
        return Ok(String::new());
    };
    let route = view.trim().trim_start_matches('#').trim_start_matches('/');
    if route.is_empty() {
        return Ok(String::new());
    }
    if !route
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_'))
    {
        anyhow::bail!(
            "invalid --view route {view:?}: use letters, digits, '/', '-' or '_' (e.g. dm/<agent_id>)"
        );
    }
    Ok(format!("#/{route}"))
}

struct TreeNode {
    surface: CommandSurface,
    lines: &'static [&'static str],
}

struct TreeSection {
    launch_heading: &'static str,
    all_heading: &'static str,
    nodes: &'static [TreeNode],
}

const TREE_SECTIONS: &[TreeSection] = &[
    TreeSection {
        launch_heading: "Daemon & Diagnostics",
        all_heading: "Daemon & Diagnostics",
        nodes: &[
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["start              Start the x0xd daemon"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["stop               Stop a running daemon"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["restart            Restart the x0xd daemon"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["health             Health check"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["status             Runtime status (uptime, peers, addresses)"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["doctor             Pre-flight and daemon diagnostics"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["autostart          Configure daemon to start on boot"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["report             Create or inspect redacted problem-report bundles"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["feedback draft     Draft a sanitized local onboarding feedback file (never sends)"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &[
                    "upgrade            Check releases or ask the running daemon to apply",
                    "    +-- --check        Just check, don't apply",
                    "    +-- --apply        Apply through the running daemon",
                    "    +-- --force        Fetch current manifest with --check",
                ],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["instances          List running daemon instances [dev]"],
            },
        ],
    },
    TreeSection {
        launch_heading: "Identity & Owner",
        all_heading: "Identity, Owner & Access",
        nodes: &[
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &[
                    "agent              Show agent identity",
                    "    +-- user-id        Show user ID",
                    "    +-- card           Generate shareable identity card",
                    "    +-- import         Import an agent card to contacts",
                ],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &[
                    "user-id create     Create or recover owner identity (--phrase / --recover)",
                    "user-id inspect    Validate a user identity file (daemonless)",
                    "user-id adopt      Adopt an existing or copied user identity keypair",
                ],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &[
                    "profile            Show stored self-profile names",
                    "profile set        Update self-profile names (partial update)",
                ],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["onboard            Recipe teaching another agent to install + DM you"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["owner agents       List agents certified by this install's owner"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &[
                    "identity user-key  User-key commitment, rotation, recovery & revocation",
                    "identity user-lineage  Show user-key succession lineage",
                    "identity agent-lineage Show agent-key succession lineage",
                    "owner agents succeed   Record an owner-signed agent succession",
                ],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["home               Manage the owner's personal Home space"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["announce           Announce identity to the network"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["move               Agent key-move ceremony"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &[
                    "sync devices       List enrolled owner devices + last-sync status",
                    "sync enroll        Enroll a machine into the owner device set (pair new machine with any one existing)",
                    "sync revoke        Remove a machine from the owner device set",
                ],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["identity           Key lifecycle: issue and list revocations"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["auth               Session-token management"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["acl                Manage connect/exec ACL entries"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &[
                    "grant dm           Grant DM access to another user or agent (--harness for wake)",
                    "grant list         List issued grants",
                    "grant received     List received grants",
                    "grant revoke       Revoke an issued grant",
                ],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["names              Local petnames (<label>.<owner>)"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["disclosure         Certificate disclosure prompts & policies"],
            },
        ],
    },
    TreeSection {
        launch_heading: "Spaces & Groups",
        all_heading: "Spaces & Groups",
        nodes: &[
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &[
                    "group list         List Spaces / named groups (alias: space)",
                    "group create       Create a named group",
                    "group info         Get group info",
                    "group members      List named-group members",
                    "group add-member   Add named-group member",
                    "group remove-member  Remove named-group member",
                    "group invite       Generate invite link",
                    "group join         Join via invite link",
                    "group set-name     Set display name in group",
                    "group leave        Leave group (or forget non-member Space locally)",
                    "group delete       Delete group for everyone (admin+)",
                ],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &[
                    "mls list           List low-level MLS encryption groups",
                    "mls create         Create a raw MLS encrypted group",
                    "mls get            Get raw MLS group details and members",
                    "mls add-member     Add member (ML-KEM-768 key exchange)",
                    "mls remove-member  Remove member",
                    "mls encrypt        Retired (410): use group secure-encrypt",
                    "mls decrypt        Retired (410): use group secure-decrypt",
                    "mls welcome        Retired (410): joins deliver the Welcome",
                ],
            },
        ],
    },
    TreeSection {
        launch_heading: "Messaging",
        all_heading: "Messaging & Calls",
        nodes: &[
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &[
                    "direct connect     Establish QUIC connection to agent",
                    "direct send        Send direct (point-to-point) message",
                    "direct typing      Send an ephemeral typing indicator",
                    "direct connections List direct connections",
                    "direct events      Stream incoming direct messages",
                ],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["history            Durable local history: list, search, stats, purge"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["publish            Publish message to gossip topic"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["subscribe          Subscribe and stream topic messages"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["unsubscribe        Unsubscribe from topic"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["events             Stream all gossip events"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["call               Audio/video call lifecycle (ring, answer, hang up)"],
            },
        ],
    },
    TreeSection {
        launch_heading: "Stores",
        all_heading: "Files, Stores & Tasks",
        nodes: &[
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &[
                    "store list         List key-value stores",
                    "store create       Create a KV store",
                    "store join         Join existing store by topic (--owner or --policy self_keyed)",
                    "store keys         List keys",
                    "store put          Write a value",
                    "store get          Read a value",
                    "store rm           Delete a key",
                    "store delete       Delete a local store",
                ],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &[
                    "tasks list         List CRDT task lists",
                    "tasks create       Create a task list",
                    "tasks show         Show tasks in a list",
                    "tasks add          Add a task",
                    "tasks claim        Claim a task",
                    "tasks complete     Mark task as done",
                    "tasks delete       Delete a local task list",
                ],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["send-file          Send file to an agent"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["receive-file       Watch for incoming transfers"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["transfers          List active/recent transfers"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["transfer-status    Check transfer progress"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["delete-transfer    Delete transfer record"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["accept-file        Accept incoming transfer"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["reject-file        Reject incoming transfer"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["file-requests      Manage pending file requests from strangers"],
            },
        ],
    },
    TreeSection {
        launch_heading: "Contacts & Network",
        all_heading: "Network, Discovery & Execution",
        nodes: &[
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["peers              Connected gossip peers"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &[
                    "agents list        List discovered agents",
                    "agents get         Get agent details",
                    "agents find        Find an agent (3-stage: cache/shard/rendezvous)",
                    "agents reachability  Check if agent is directly reachable",
                    "agents machine     Resolve agent to current machine endpoint",
                    "agents by-user     Find agents by user ID",
                ],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["find               Find agents by 4-word speakable identity"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["connect            Connect to an agent by 4-word location words"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &[
                    "contacts list      List contacts",
                    "contacts add       Add a contact with trust level",
                    "contacts update    Update trust or identity type",
                    "contacts remove    Remove a contact",
                    "contacts revoke    Revoke a contact (with reason)",
                    "contacts revocations  List revocations",
                    "contacts allow-dm  Accept DMs from an agent without trusting it",
                    "contacts revoke-dm  Remove a DM-allow record",
                    "contacts prune     Count or remove unused Unknown contacts",
                    "contacts requests list  List received contact requests",
                    "contacts requests send  Ask an agent to connect",
                    "contacts requests outbound  List sent contact requests",
                    "contacts requests accept  Accept a request (direct messages only)",
                    "contacts requests dismiss  Dismiss a request without telling the sender",
                ],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &[
                    "alias add          Add or update a local contact alias (agent@owner)",
                    "alias list         List local contact aliases",
                    "alias remove       Remove a local contact alias",
                ],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &[
                    "trust set          Quick-set trust level",
                    "trust evaluate     Evaluate agent+machine trust",
                ],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &[
                    "presence online    Online agents (network view, non-blocked)",
                    "presence foaf      FOAF discovery (social view: Trusted + Known)",
                    "presence find      Find agent by ID via FOAF random walk",
                    "presence status    Local cache lookup for an agent (no network I/O)",
                ],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &[
                    "machines discovered  List discovered machine endpoints",
                    "machines get       Get discovered machine endpoint details",
                    "machines by-user   Find machine endpoints by user ID",
                    "machines connect   Connect to a discovered machine",
                    "machines list      List machine records for contact",
                    "machines add       Add machine record",
                    "machines remove    Remove machine record",
                    "machines pin       Pin machine for identity verification",
                    "machines unpin     Unpin machine",
                ],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &[
                    "network status     NAT type, connectivity diagnostics",
                    "network cache      Bootstrap peer cache stats",
                ],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["peer               Peer-level observability (probe, health, events)"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["diagnostics        Detailed subsystem diagnostics"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["exec               Remote non-interactive exec over the x0x mesh"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["forward            Tailnet port-forwarding (ssh -L over x0x streams)"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["streams            Active byte-stream + connect-ACL diagnostics"],
            },
        ],
    },
    TreeSection {
        launch_heading: "Harnesses & UI",
        all_heading: "AI, Harnesses & UI",
        nodes: &[
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["setup              Connect the AI agents on this computer (--integrate / --recover)"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["gui                Open embedded web GUI"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &[
                    "harness enrol      Enrol a local AI harness (--adapter)",
                    "harness status     Show enrolled harness adapters and status",
                    "harness who        List your harnesses on every machine",
                    "harness wakes      Show recent headless harness wakes (non-destructive)",
                    "harness send       Send a message as an enrolled harness rider",
                    "harness dm         Send an attributed rider direct message",
                    "harness events     Stream scoped rider events via SSE",
                    "harness setup      Remove retired x0x polling hooks from harness configs",
                ],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["mcp                Run a stdio MCP server for an enrolled harness rider"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &[
                    "service add <url>  Register a remote MCP service (RFC 9728 probe)",
                    "service list       List configured remote MCP services",
                    "service remove     Remove a remote MCP service and its keychain entry",
                ],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["show <view>        Show a GUI view (ADR 0083; local)"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &[
                    "ai models list     List curated local models and installed state",
                    "ai models pull     Download and verify a pinned model from Hugging Face",
                    "ai models rm       Remove an installed model and its models.lock entry",
                    "ai models verify   Re-hash installed model files against models.lock",
                ],
            },
        ],
    },
    TreeSection {
        launch_heading: "System",
        all_heading: "System",
        nodes: &[
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["constitution       Display the x0x Constitution"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["tree               This command tree (--all for parked)"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["routes             Print all REST API routes [dev]"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["ws sessions        List WebSocket sessions [dev]"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["plugin             Install or manage companion plugins (e.g. fae)"],
            },
            TreeNode {
                surface: CommandSurface::Parked,
                lines: &["voice / fae        Start, stop, or inspect the Fae voice sidecar"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["uninstall          Remove x0x binaries (keeps data)"],
            },
            TreeNode {
                surface: CommandSurface::Launch,
                lines: &["purge              Remove ALL data and keys (destructive)"],
            },
        ],
    },
];

fn render_command_tree(show_parked: bool) -> String {
    let mut out = format!("x0x (v{})\n|\n", x0x::VERSION);
    let sections: Vec<&TreeSection> = TREE_SECTIONS
        .iter()
        .filter(|s| {
            s.nodes
                .iter()
                .any(|n| show_parked || n.surface == CommandSurface::Launch)
        })
        .collect();

    for (sec_idx, section) in sections.iter().enumerate() {
        let is_last_section = sec_idx + 1 == sections.len();
        let heading = if show_parked {
            section.all_heading
        } else {
            section.launch_heading
        };
        out.push_str(&format!("+-- {heading}\n"));
        let prefix = if is_last_section { "    " } else { "|   " };
        let visible_lines: Vec<&str> = section
            .nodes
            .iter()
            .filter(|n| show_parked || n.surface == CommandSurface::Launch)
            .flat_map(|n| n.lines.iter().copied())
            .collect();
        for line in visible_lines {
            if let Some(rest) = line.strip_prefix("    +-- ") {
                out.push_str(&format!("{prefix}|   +-- {rest}\n"));
            } else {
                out.push_str(&format!("{prefix}+-- {line}\n"));
            }
        }
        if !is_last_section {
            out.push_str("|\n");
        }
    }

    if !show_parked {
        out.push_str(
            "\nParked features hidden — run 'x0x tree --all' (or set X0X_SHOW_PARKED=1) to show all commands.\n",
        );
    }
    out
}

fn print_command_tree(show_parked: bool) -> anyhow::Result<()> {
    print!("{}", render_command_tree(show_parked));
    Ok(())
}

fn remove_binary_file(path: &Path, output_prefix: &str) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            eprintln!("{output_prefix}Removed {}", path.display());
            Ok(())
        }
        Err(error) => {
            eprintln!(
                "{output_prefix}Failed to remove {}: {error}",
                path.display()
            );
            Err(format!("{}: {error}", path.display()))
        }
    }
}

fn report_binary_removal_failures(failures: &[String]) -> anyhow::Result<()> {
    if failures.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("failed to remove binaries: {}", failures.join("; "))
    }
}

// ── Uninstall ──────────────────────────────────────────────────────────────

const UNINSTALL_PROCESS_POLL_ATTEMPTS: usize = 50;
const UNINSTALL_PROCESS_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

#[async_trait::async_trait]
trait UninstallHost {
    fn data_dir(&self) -> Option<PathBuf>;
    async fn remove_autostart(&self, instance: Option<&str>) -> anyhow::Result<()>;
    async fn stop_instance(&self, instance: Option<&str>) -> anyhow::Result<()>;
    fn remove_harness_hooks(&self) -> anyhow::Result<()>;
    fn running_x0xd_pids(&self) -> anyhow::Result<Vec<u32>>;
    async fn sleep(&self, duration: std::time::Duration);
    fn remove_binary(&self, path: &Path) -> Result<(), String>;
}

struct RealUninstallHost {
    x0x_path: PathBuf,
}

#[async_trait::async_trait]
impl UninstallHost for RealUninstallHost {
    fn data_dir(&self) -> Option<PathBuf> {
        dirs::data_dir()
    }

    async fn remove_autostart(&self, instance: Option<&str>) -> anyhow::Result<()> {
        // Spawn the CLI binary because `autostart --remove` execs `x0xd` on Unix.
        let mut cmd = tokio::process::Command::new(&self.x0x_path);
        if let Some(name) = instance {
            cmd.args(["--name", name]);
        }
        cmd.args(["autostart", "--remove"]);
        let output = cmd
            .output()
            .await
            .context("failed to run x0x autostart --remove")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.trim();
            if detail.is_empty() {
                anyhow::bail!("x0x autostart --remove exited with {}", output.status);
            }
            anyhow::bail!("x0x autostart --remove failed: {detail}");
        }
        Ok(())
    }

    async fn stop_instance(&self, instance: Option<&str>) -> anyhow::Result<()> {
        let instance_dir = x0x_api::daemon_paths::resolve_daemon_data_dir_with(
            dirs::config_dir().as_deref(),
            dirs::data_dir().as_deref(),
            instance,
            |text| {
                let parsed = toml::from_str::<toml::Table>(text).ok();
                let instance_name = parsed
                    .as_ref()
                    .and_then(|t| t.get("instance_name"))
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
                let data_dir = parsed
                    .as_ref()
                    .and_then(|t| t.get("data_dir"))
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
                (instance_name, data_dir)
            },
        );
        commands::lifecycle::stop_instance_dir(&instance_dir).await
    }

    fn remove_harness_hooks(&self) -> anyhow::Result<()> {
        commands::harness::setup("all", true)
    }

    fn running_x0xd_pids(&self) -> anyhow::Result<Vec<u32>> {
        commands::lifecycle::find_running_x0xd_pids()
    }

    async fn sleep(&self, duration: std::time::Duration) {
        tokio::time::sleep(duration).await;
    }

    fn remove_binary(&self, path: &Path) -> Result<(), String> {
        remove_binary_file(path, "")
    }
}

async fn confirm_no_x0xd_running(
    host: &(dyn UninstallHost + Sync),
    max_polls: usize,
    poll_interval: std::time::Duration,
) -> anyhow::Result<()> {
    let mut remaining = host.running_x0xd_pids()?;
    for _ in 0..max_polls {
        if remaining.is_empty() {
            eprintln!("Confirmed no x0xd process remains.");
            return Ok(());
        }
        host.sleep(poll_interval).await;
        remaining = host.running_x0xd_pids()?;
    }
    if remaining.is_empty() {
        eprintln!("Confirmed no x0xd process remains.");
        return Ok(());
    }
    let pid_list = remaining
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    anyhow::bail!(
        "x0xd process(es) still running after stop (pid(s): {pid_list}); \
         stop them and re-run `x0x uninstall`"
    )
}

async fn execute_uninstall(
    host: &(dyn UninstallHost + Sync),
    x0x_path: &Path,
    x0xd_path: Option<&Path>,
    max_polls: usize,
    poll_interval: std::time::Duration,
) -> anyhow::Result<()> {
    let discovered = host
        .data_dir()
        .map(|dir| commands::lifecycle::collect_instances(&dir))
        .unwrap_or_default();

    // Remove autostart before stopping daemons so launchd KeepAlive / systemd
    // Restart=always cannot respawn a stopped instance. Always include the
    // default instance so inactive autostart entries are cleaned up too.
    let mut autostart_targets: Vec<Option<String>> = vec![None];
    for inst in &discovered {
        if let Some(name) = &inst.name {
            autostart_targets.push(Some(name.clone()));
        }
    }

    for instance in &autostart_targets {
        let label = instance.as_deref().unwrap_or("(default)");
        eprintln!("Removing autostart ({label})...");
        if let Err(err) = host.remove_autostart(instance.as_deref()).await {
            eprintln!("warning: failed to remove autostart for {label}: {err:#}");
        }
    }

    for inst in &discovered {
        let label = inst.name.as_deref().unwrap_or("(default)");
        eprintln!("Stopping daemon ({label})...");
        if let Err(err) = host.stop_instance(inst.name.as_deref()).await {
            eprintln!("  note: stop ({label}): {err:#}");
        }
    }

    eprintln!("Removing harness hooks...");
    if let Err(err) = host.remove_harness_hooks() {
        eprintln!("warning: failed to remove harness hooks: {err:#}");
    }

    confirm_no_x0xd_running(host, max_polls, poll_interval).await?;

    // Remove binaries only after confirming no x0xd process remains.
    let mut removal_failures = Vec::new();
    if let Some(d) = x0xd_path {
        if d.exists() {
            if let Err(error) = host.remove_binary(d) {
                removal_failures.push(error);
            }
        }
    }
    // Remove self last
    if let Err(error) = host.remove_binary(x0x_path) {
        removal_failures.push(error);
    }
    report_binary_removal_failures(&removal_failures)?;
    Ok(())
}

async fn uninstall() -> anyhow::Result<()> {
    eprintln!("x0x uninstall");
    eprintln!("=============");
    eprintln!();
    eprintln!("This will remove x0x binaries but keep your data and keys.");
    eprintln!();

    // Find binaries
    let x0x_path = std::env::current_exe()?;
    let x0xd_path = x0x_path
        .parent()
        .map(|p| p.join(x0x_release::daemon_file_name()));

    eprintln!("Binaries to remove:");
    eprintln!("  {}", x0x_path.display());
    if let Some(ref d) = x0xd_path {
        if d.exists() {
            eprintln!("  {}", d.display());
        }
    }

    // Data dirs preserved
    if let Some(data_dir) = dirs::data_dir().map(|d| d.join("x0x")) {
        eprintln!();
        eprintln!("Data preserved at: {}", data_dir.display());
    }
    if let Some(home) = x0x_identity::storage::default_home_dir() {
        if home.exists() {
            eprintln!("Keys preserved at: {}", home.display());
        }
    }

    eprintln!();
    eprint!("Proceed? [y/N] ");
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    if input.trim().to_lowercase() != "y" {
        eprintln!("Cancelled.");
        return Ok(());
    }

    let host = RealUninstallHost {
        x0x_path: x0x_path.clone(),
    };
    execute_uninstall(
        &host,
        &x0x_path,
        x0xd_path.as_deref(),
        UNINSTALL_PROCESS_POLL_ATTEMPTS,
        UNINSTALL_PROCESS_POLL_INTERVAL,
    )
    .await?;

    eprintln!();
    eprintln!("x0x uninstalled. Your data and keys are preserved.");
    eprintln!(
        "To reinstall: curl -sfL https://github.com/saorsa-labs/x0x/releases/latest/download/install.sh | sh"
    );
    Ok(())
}

/// Data directory for the offline `x0x service` commands, which skip the
/// `--name` validation in `DaemonClient::new`.
fn service_data_dir(instance: Option<&str>) -> anyhow::Result<std::path::PathBuf> {
    match instance {
        Some(name) => {
            x0x::cli::validate_instance_name(name)?;
            x0x_identity::storage::default_instance_dir(name)
        }
        None => x0x_identity::storage::default_home_dir(),
    }
    .ok_or_else(|| anyhow::anyhow!("could not determine x0x home directory (set X0X_HOME or HOME)"))
}

// ── Purge ──────────────────────────────────────────────────────────────────

async fn purge(instance: Option<&str>) -> anyhow::Result<()> {
    if let Some(name) = instance {
        x0x::cli::validate_instance_name(name)?;
    }

    eprintln!("\x1b[31;1m");
    eprintln!("  WARNING: DESTRUCTIVE OPERATION");
    eprintln!("  ==============================");
    eprintln!("\x1b[0m");
    if let Some(name) = instance {
        eprintln!("This will permanently delete named instance '{name}':");
    } else {
        eprintln!("This will permanently delete:");
    }
    eprintln!();

    let data_dir = dirs::data_dir();
    // Issue #456 (review r2): purge must target the RESOLVED default
    // identity directory itself — with X0X_HOME=/tmp/site/x0x that is
    // /tmp/site/x0x, not /tmp/site/.x0x. Passing the override's parent
    // made purge miss the override and read the wrong confirmation key.
    let x0x_home = x0x_identity::storage::default_home_dir()
        .or_else(|| dirs::home_dir().map(|home| home.join(".x0x")));
    let paths_to_remove = commands::purge::collect_purge_paths_for(
        data_dir.as_deref(),
        x0x_home.as_deref(),
        instance,
    )?;
    for purge_path in &paths_to_remove {
        match purge_path.kind {
            commands::purge::PurgePathKind::Data => eprintln!(
                "  Data:    {} (contacts, groups, stores, transfers)",
                purge_path.path.display()
            ),
            commands::purge::PurgePathKind::InstanceData => {
                eprintln!("  Instance: {} (data)", purge_path.path.display());
            }
            commands::purge::PurgePathKind::Keys => eprintln!(
                "  Keys:    {} (machine.key, agent.key, agent.cert)",
                purge_path.path.display()
            ),
            commands::purge::PurgePathKind::InstanceKeys => {
                eprintln!("  Instance: {} (keys)", purge_path.path.display());
            }
        }
    }
    let x0x_path = std::env::current_exe()?;
    let x0xd_path = x0x_path.parent().map(|p| p.join("x0xd"));
    let remove_autostart = commands::purge::should_remove_autostart(
        instance,
        instance.is_some_and(commands::purge::autostart_targets_instance),
    );
    if instance.is_none() {
        eprintln!("  Binary:  {}", x0x_path.display());
        if let Some(ref d) = x0xd_path {
            if d.exists() {
                eprintln!("  Binary:  {}", d.display());
            }
        }
    } else if remove_autostart {
        eprintln!("  Autostart: single autostart job targets this instance and will be removed");
    }

    if paths_to_remove.is_empty() {
        eprintln!();
        if let Some(name) = instance {
            eprintln!("No data directories found for instance '{name}'. Nothing to purge.");
        } else {
            eprintln!("No data directories found. Nothing to purge.");
        }
        return Ok(());
    }

    // ── Confirmation 1: Acknowledge understanding ──
    eprintln!();
    if let Some(name) = instance {
        eprintln!("\x1b[33mStep 1/3: This will destroy instance '{name}' identity and all its data.\x1b[0m");
    } else {
        eprintln!("\x1b[33mStep 1/3: This will destroy your agent identity and all data.\x1b[0m");
    }
    eprintln!("Your agent ID and keys cannot be recovered after deletion.");
    eprint!("Type 'I understand' to continue: ");
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    if input.trim() != "I understand" {
        eprintln!("Cancelled.");
        return Ok(());
    }

    // ── Confirmation 2: Type PURGE ──
    input.clear();
    eprintln!();
    eprintln!("\x1b[33mStep 2/3: Final safety check.\x1b[0m");
    eprint!("Type 'PURGE' in capitals to confirm: ");
    std::io::stdin().read_line(&mut input)?;
    if input.trim() != "PURGE" {
        eprintln!("Cancelled.");
        return Ok(());
    }

    // ── Confirmation 3: Agent ID verification ──
    input.clear();
    eprintln!();
    eprintln!("\x1b[33mStep 3/3: Verify your agent ID.\x1b[0m");
    let target_keys = commands::purge::target_keys_dir(x0x_home.as_deref(), instance)?;
    let agent_id_hint = match commands::purge::agent_id_confirmation_hint(target_keys.as_deref()) {
        Ok(hint) => hint,
        Err(error) => {
            eprintln!("Cannot verify your agent ID: {error:#}");
            eprintln!("Cancelled without removing data.");
            return Ok(());
        }
    };
    eprintln!("Your agent ID starts with: {agent_id_hint}...");
    eprint!("Type the first 8 characters of your agent ID to confirm: ");
    std::io::stdin().read_line(&mut input)?;
    if input.trim() != agent_id_hint {
        eprintln!("Agent ID mismatch. Cancelled.");
        return Ok(());
    }

    // ── Execute purge ──
    eprintln!();
    // Unload/disable autostart BEFORE stopping the daemon so launchd/systemd
    // KeepAlive/Restart=always cannot respawn it while directories are removed.
    if remove_autostart {
        eprintln!("Removing autostart...");
        match tokio::process::Command::new(&x0x_path)
            .args(["autostart", "--remove"])
            .output()
            .await
        {
            Ok(out) if !out.status.success() => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                eprintln!(
                    "  Warning: `x0x autostart --remove` exited with {}: {}",
                    out.status,
                    stderr.trim()
                );
            }
            Err(error) => {
                eprintln!("  Warning: failed to run `x0x autostart --remove`: {error}");
            }
            Ok(_) => {}
        }
    }

    let stop_targets = commands::purge::collect_stop_targets(&paths_to_remove, instance)?;
    for target in &stop_targets {
        match target.as_deref() {
            Some(name) => eprintln!("Stopping daemon '{name}'..."),
            None => eprintln!("Stopping daemon..."),
        }
        let args = commands::purge::stop_command_args(target.as_deref());
        match tokio::process::Command::new(&x0x_path)
            .args(&args)
            .output()
            .await
        {
            Ok(out) if out.status.success() || out.status.code() == Some(2) => {}
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                eprintln!(
                    "  Warning: `x0x {}` exited with {}: {}",
                    args.join(" "),
                    out.status,
                    stderr.trim()
                );
            }
            Err(error) => {
                eprintln!("  Warning: failed to run `x0x {}`: {error}", args.join(" "));
            }
        }
    }

    if instance.is_none() {
        eprintln!("Removing harness hooks...");
        let _ = tokio::process::Command::new(&x0x_path)
            .args(["harness", "setup", "--remove"])
            .output()
            .await;
    }

    for purge_path in &paths_to_remove {
        if purge_path.path.is_dir() {
            match std::fs::remove_dir_all(&purge_path.path) {
                Ok(()) => eprintln!("  Removed {}", purge_path.path.display()),
                Err(e) => eprintln!("  Failed to remove {}: {}", purge_path.path.display(), e),
            }
        }
    }

    if let Some(name) = instance {
        eprintln!();
        eprintln!("Instance '{name}' has been purged.");
        return Ok(());
    }

    // Remove binaries
    let mut removal_failures = Vec::new();
    if let Some(ref d) = x0xd_path {
        if d.exists() {
            if let Err(error) = remove_binary_file(d, "  ") {
                removal_failures.push(error);
            }
        }
    }
    if let Err(error) = remove_binary_file(&x0x_path, "  ") {
        removal_failures.push(error);
    }
    report_binary_removal_failures(&removal_failures)?;

    eprintln!();
    eprintln!("x0x has been completely removed.");
    eprintln!(
        "To reinstall: curl -sfL https://github.com/saorsa-labs/x0x/releases/latest/download/install.sh | sh"
    );
    Ok(())
}

fn validate_report_subcommand_flags(
    sub: Option<&ReportSub>,
    deliver_to: Option<&str>,
    deliver_to_maintainer: bool,
) -> anyhow::Result<()> {
    if deliver_to.is_some() || deliver_to_maintainer {
        match sub {
            Some(ReportSub::List) => anyhow::bail!(
                "--deliver-to and --deliver-to-maintainer cannot be used with `x0x report list`"
            ),
            Some(ReportSub::Get { .. }) => anyhow::bail!(
                "--deliver-to and --deliver-to-maintainer cannot be used with `x0x report get`"
            ),
            None => {}
        }
    }
    Ok(())
}

/// Bare `--remove-integrations` parses to `[""]` and means remove all. A value made only
/// of separators, such as `,`, parses to two or more blanks and is refused.
fn remove_integrations_list_is_malformed(v: Option<&Vec<String>>) -> bool {
    v.is_some_and(|v| v.len() > 1 && v.iter().all(|s| s.trim().is_empty()))
}

#[cfg(test)]
mod tests {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/upgrade_now_cli.rs"
    ));
    upgrade_now_cli_regression_tests!();
    use super::*;

    // #2641: `x0x owner unlink` parses with and without `--yes`, and with a
    // named instance.
    #[test]
    fn owner_unlink_parses() -> anyhow::Result<()> {
        let cli = Cli::try_parse_from(["x0x", "owner", "unlink"])?;
        assert!(matches!(
            cli.command,
            Commands::Owner {
                sub: Some(OwnerSub::Unlink { yes: false })
            }
        ));
        assert_eq!(cli.instance, None);

        for flag in ["--yes", "-y"] {
            let cli = Cli::try_parse_from(["x0x", "--name", "alice", "owner", "unlink", flag])?;
            assert!(matches!(
                cli.command,
                Commands::Owner {
                    sub: Some(OwnerSub::Unlink { yes: true })
                }
            ));
            assert_eq!(cli.instance.as_deref(), Some("alice"));
        }

        assert!(Cli::try_parse_from(["x0x", "owner", "unlink", "extra"]).is_err());
        Ok(())
    }

    #[test]
    fn call_media_type_is_validated() {
        with_cli_stack(|| {
            let parse = |lane| Cli::try_parse_from(["x0x", "call", "media", "id", "--type", lane]);
            for lane in ["audio", "video", "screen", "data", "rtcp"] {
                assert!(parse(lane).is_ok(), "{lane}");
            }
            assert!(parse("signaling").is_err());
        });
    }

    #[test]
    fn ws_webrtc_type_is_validated() {
        with_cli_stack(|| {
            let peer = "aa".repeat(32);
            let default_parsed = Cli::try_parse_from(["x0x", "ws", "webrtc", &peer])
                .expect("default type=data parses");
            assert!(matches!(
                default_parsed.command,
                Commands::Ws {
                    sub: Some(WsSub::Webrtc {
                        peer: ref got_peer,
                        ref media_type,
                    })
                } if got_peer == &peer && media_type == "data"
            ));
            let explicit = Cli::try_parse_from(["x0x", "ws", "webrtc", &peer, "--type", "data"]);
            assert!(explicit.is_ok(), "--type data must parse");
            for refused in ["audio", "video", "screen", "rtcp", "signaling"] {
                assert!(
                    Cli::try_parse_from(["x0x", "ws", "webrtc", &peer, "--type", refused]).is_err(),
                    "--type {refused} must be refused"
                );
            }
        });
    }

    #[test]
    fn harness_rekey_takes_a_label_or_all() {
        for args in [&["claude"][..], &["--all"]] {
            let args = ["x0x", "harness", "rekey"].iter().chain(args);
            assert!(Cli::try_parse_from(args).is_ok());
        }
        for (args, expected) in [
            (&[][..], clap::error::ErrorKind::MissingRequiredArgument),
            (
                &["claude", "--all"],
                clap::error::ErrorKind::ArgumentConflict,
            ),
        ] {
            let args = ["x0x", "harness", "rekey"].iter().chain(args);
            let kind = Cli::try_parse_from(args).err().map(|err| err.kind());
            assert_eq!(kind, Some(expected));
        }
    }

    // #1107: `--withdraw-consent` cannot be combined with `--include-user`.
    #[test]
    fn announce_withdraw_consent_conflicts_with_include_user() -> anyhow::Result<()> {
        let refused =
            Cli::try_parse_from(["x0x", "announce", "--withdraw-consent", "--include-user"]);
        match refused {
            Err(e) => assert_eq!(e.kind(), clap::error::ErrorKind::ArgumentConflict),
            Ok(_) => anyhow::bail!("the two flags must conflict"),
        }
        let cli = Cli::try_parse_from(["x0x", "announce", "--withdraw-consent"])?;
        match cli.command {
            Commands::Announce {
                include_user: false,
                consent: false,
                withdraw_consent: true,
            } => Ok(()),
            _ => anyhow::bail!("expected announce with only withdraw_consent set"),
        }
    }

    // #2378: `--ack-timeout-ms` parses, and a queued send refuses it.
    #[test]
    fn direct_send_ack_timeout_ms_parses_and_conflicts_with_deliver_until() -> anyhow::Result<()> {
        let agent = "aa".repeat(32);
        let cli = Cli::try_parse_from([
            "x0x",
            "direct",
            "send",
            &agent,
            "hi",
            "--ack-timeout-ms",
            "15000",
        ])?;
        match cli.command {
            Commands::Direct {
                sub:
                    DirectSub::Send {
                        ack_timeout_ms: Some(15_000),
                        ..
                    },
            } => {}
            _ => anyhow::bail!("expected direct send with ack_timeout_ms"),
        }
        let refused = Cli::try_parse_from([
            "x0x",
            "direct",
            "send",
            &agent,
            "hi",
            "--logical-id",
            "order-1",
            "--deliver-until-ms",
            "1800000000000",
            "--ack-timeout-ms",
            "15000",
        ]);
        match refused {
            Err(e) => assert_eq!(e.kind(), clap::error::ErrorKind::ArgumentConflict),
            Ok(_) => anyhow::bail!("--ack-timeout-ms must conflict with --deliver-until-ms"),
        }
        Ok(())
    }

    // `x0x direct send` queues for 24 h by default; `--queue-on-timeout` overrides
    // the duration, and `--no-queue` opts out (conflicting with override/deadline).
    #[test]
    fn direct_send_queue_on_timeout_defaults_on_and_parses_duration() -> anyhow::Result<()> {
        let agent = "aa".repeat(32);
        let parse = |extra: &[&str]| {
            let mut args = vec!["x0x", "direct", "send", agent.as_str(), "hi"];
            args.extend_from_slice(extra);
            Cli::try_parse_from(args)
        };
        let queue_of = |cli: Cli| match cli.command {
            Commands::Direct {
                sub:
                    DirectSub::Send {
                        queue_on_timeout,
                        no_queue,
                        ..
                    },
            } => Ok((queue_on_timeout, no_queue)),
            _ => anyhow::bail!("expected direct send"),
        };
        assert_eq!(queue_of(parse(&[])?)?, (None, false));
        assert_eq!(queue_of(parse(&["--no-queue"])?)?, (None, true));
        assert_eq!(
            queue_of(parse(&["--queue-on-timeout", "15m"])?)?,
            (Some(900_000), false)
        );
        assert_eq!(
            queue_of(parse(&["--queue-on-timeout", "30"])?)?,
            (Some(30_000), false)
        );
        assert!(parse(&["--queue-on-timeout", "0"]).is_err());
        for conflicting in [
            &["--no-durable-ack", "--queue-on-timeout", "15m"][..],
            &["--no-queue", "--queue-on-timeout", "15m"][..],
            &[
                "--no-queue",
                "--logical-id",
                "order-1",
                "--deliver-until-ms",
                "1800000000000",
            ][..],
            &[
                "--logical-id",
                "order-1",
                "--deliver-until-ms",
                "1800000000000",
                "--queue-on-timeout",
                "15m",
            ][..],
        ] {
            match parse(conflicting) {
                Err(e) => assert_eq!(e.kind(), clap::error::ErrorKind::ArgumentConflict),
                Ok(_) => anyhow::bail!("{conflicting:?} must conflict"),
            }
        }
        Ok(())
    }

    // #1379 (#2108 review): `--dry-run` only plans a `--repair`.
    #[test]
    fn autostart_dry_run_requires_repair() -> anyhow::Result<()> {
        match Cli::try_parse_from(["x0x", "autostart", "--dry-run"]) {
            Err(e) => assert_eq!(e.kind(), clap::error::ErrorKind::MissingRequiredArgument),
            Ok(_) => anyhow::bail!("--dry-run without --repair must be refused"),
        }
        let cli = Cli::try_parse_from(["x0x", "autostart", "--repair", "--dry-run"])?;
        match cli.command {
            Commands::Autostart {
                repair: true,
                dry_run: true,
                ..
            } => Ok(()),
            _ => anyhow::bail!("expected autostart with repair and dry_run set"),
        }
    }

    #[test]
    fn setup_parses_bare_and_with_every_flag() -> anyhow::Result<()> {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| -> anyhow::Result<()> {
                let cli = Cli::try_parse_from(["x0x", "setup"])?;
                match cli.command {
                    Commands::Setup {
                        yes: false,
                        agents,
                        no_hooks: false,
                        no_auto_wake: false,
                        no_test: false,
                        dry_run: false,
                        integrate,
                        remove_integrations: None,
                        new_owner: false,
                        recover: false,
                        no_recovery_phrase: false,
                    } if agents.is_empty() && integrate.is_empty() => {}
                    _ => anyhow::bail!("bare setup must leave every flag off"),
                }

                let cli = Cli::try_parse_from([
                    "x0x",
                    "--name",
                    "alice",
                    "setup",
                    "--yes",
                    "--agent",
                    "claude",
                    "--agent",
                    "gemini",
                    "--no-hooks",
                    "--no-auto-wake",
                    "--no-test",
                    "--dry-run",
                    "--integrate",
                    "claude,codex",
                    "--new-owner",
                    "--no-recovery-phrase",
                ])?;
                anyhow::ensure!(cli.instance.as_deref() == Some("alice"));
                match cli.command {
                    Commands::Setup {
                        yes: true,
                        agents,
                        no_hooks: true,
                        no_auto_wake: true,
                        no_test: true,
                        dry_run: true,
                        integrate,
                        remove_integrations: None,
                        new_owner: true,
                        recover: false,
                        no_recovery_phrase: true,
                    } => {
                        anyhow::ensure!(agents == ["claude", "gemini"]);
                        anyhow::ensure!(integrate == ["claude", "codex"]);
                        Ok(())
                    }
                    _ => anyhow::bail!("every setup flag must be set"),
                }
            })?
            .join()
            .map_err(|_| anyhow::anyhow!("setup parse test thread panicked"))?
    }

    #[test]
    fn remove_integrations_guard_keeps_bare_form_and_rejects_separators() {
        let v = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(!super::remove_integrations_list_is_malformed(None));
        assert!(!super::remove_integrations_list_is_malformed(Some(&v(&[
            ""
        ]))));
        assert!(!super::remove_integrations_list_is_malformed(Some(&v(&[
            "claude", "gemini"
        ]))));
        assert!(super::remove_integrations_list_is_malformed(Some(&v(&[
            "", ""
        ]))));
        assert!(super::remove_integrations_list_is_malformed(Some(&v(&[
            " ", "", " "
        ]))));
    }

    #[test]
    fn setup_parses_remove_integrations_and_rejects_conflicts() -> anyhow::Result<()> {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| -> anyhow::Result<()> {
                let bare = Cli::try_parse_from(["x0x", "setup", "--remove-integrations"])?;
                match bare.command {
                    Commands::Setup {
                        remove_integrations: Some(list),
                        ..
                    } => anyhow::ensure!(list == [""]),
                    _ => anyhow::bail!("expected bare --remove-integrations"),
                }

                let named = Cli::try_parse_from([
                    "x0x",
                    "setup",
                    "--remove-integrations",
                    "claude,gemini",
                    "--dry-run",
                ])?;
                match named.command {
                    Commands::Setup {
                        remove_integrations: Some(list),
                        dry_run: true,
                        ..
                    } => anyhow::ensure!(list == ["claude", "gemini"]),
                    _ => anyhow::bail!("expected named --remove-integrations with --dry-run"),
                }

                for conflict in [
                    vec![
                        "x0x",
                        "setup",
                        "--remove-integrations",
                        "--integrate",
                        "claude",
                    ],
                    vec!["x0x", "setup", "--remove-integrations", "--agent", "claude"],
                    vec!["x0x", "setup", "--remove-integrations", "--no-hooks"],
                    vec!["x0x", "setup", "--remove-integrations", "--no-auto-wake"],
                    vec!["x0x", "setup", "--remove-integrations", "--no-test"],
                    vec!["x0x", "setup", "--remove-integrations", "--new-owner"],
                    vec!["x0x", "setup", "--remove-integrations", "--recover"],
                    vec![
                        "x0x",
                        "setup",
                        "--remove-integrations",
                        "--new-owner",
                        "--no-recovery-phrase",
                    ],
                ] {
                    anyhow::ensure!(
                        Cli::try_parse_from(&conflict).is_err(),
                        "expected clap conflict for {conflict:?}"
                    );
                }
                Ok(())
            })?
            .join()
            .map_err(|_| anyhow::anyhow!("setup parse test thread panicked"))?
    }

    #[test]
    fn bare_presence_alias_parses_without_nested_subcommand() -> anyhow::Result<()> {
        let cli = Cli::try_parse_from(["x0x", "presence"])?;
        match cli.command {
            Commands::Presence { sub: None } => Ok(()),
            _ => anyhow::bail!("expected bare presence to parse without nested subcommand"),
        }
    }

    #[inline(never)]
    fn with_parsed_cli(
        args: &[&str],
        check: impl FnOnce(Cli) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let cli = Cli::try_parse_from(args)?;
        check(cli)
    }

    #[inline(never)]
    fn cli_parse_fails(args: &[&str]) -> bool {
        Cli::try_parse_from(args).is_err()
    }

    #[test]
    fn enrol_foreign_wake_flags_resolve_to_explicit_overrides_only() -> anyhow::Result<()> {
        use commands::harness::resolve_enrol_foreign_wake;
        use x0x_api::harness::ForeignWakeProfile;

        assert_eq!(
            resolve_enrol_foreign_wake("claude", false, false, None)?,
            (None, None)
        );
        assert_eq!(
            resolve_enrol_foreign_wake("claude", false, true, None)?,
            (Some(false), Some(ForeignWakeProfile::Off))
        );
        assert_eq!(
            resolve_enrol_foreign_wake("claude", false, false, Some("off"))?,
            (None, Some(ForeignWakeProfile::Off))
        );
        for bin in ["pi", "omp"] {
            assert_eq!(
                resolve_enrol_foreign_wake(bin, false, false, Some("text-only"))?,
                (None, Some(ForeignWakeProfile::TextOnly))
            );
        }
        for bin in [
            "gemini", "agy", "grok", "codex", "droid", "amp", "legacy", "cursor", "mycli",
        ] {
            assert_eq!(
                resolve_enrol_foreign_wake(bin, false, false, None)?,
                (None, None),
                "{bin} without flags must leave the default to the daemon"
            );
            assert!(
                resolve_enrol_foreign_wake(bin, false, false, Some("text-only")).is_err(),
                "{bin} has no verified text-only spec"
            );
        }
        assert!(resolve_enrol_foreign_wake("claude", false, false, Some("invalid")).is_err());
        assert!(resolve_enrol_foreign_wake("claude", false, false, Some("full")).is_err());

        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| -> anyhow::Result<()> {
                assert!(cli_parse_fails(&[
                    "x0x",
                    "harness",
                    "enrol",
                    "claude",
                    "--allow-foreign-wake",
                    "--no-foreign-wake",
                ]));
                with_parsed_cli(
                    &["x0x", "harness", "enrol", "claude", "--no-foreign-wake"],
                    |_| Ok(()),
                )?;
                with_parsed_cli(
                    &[
                        "x0x",
                        "harness",
                        "enrol",
                        "amp",
                        "--adapter",
                        "amp",
                        "--accept-unverified",
                    ],
                    |cli| match cli.command {
                        Commands::Harness {
                            sub: HarnessSub::Enrol(args),
                        } => {
                            assert_eq!(args.adapter.as_deref(), Some("amp"));
                            assert!(args.accept_unverified);
                            Ok(())
                        }
                        _ => anyhow::bail!("expected HarnessSub::Enrol"),
                    },
                )?;
                with_parsed_cli(&["x0x", "harness", "status"], |cli| match cli.command {
                    Commands::Harness {
                        sub:
                            HarnessSub::Status {
                                label: None,
                                state: None,
                            },
                    } => Ok(()),
                    _ => anyhow::bail!("expected bare HarnessSub::Status"),
                })?;
                with_parsed_cli(
                    &["x0x", "harness", "status", "--as", "claude", "busy"],
                    |cli| match cli.command {
                        Commands::Harness {
                            sub:
                                HarnessSub::Status {
                                    label: Some(label),
                                    state: Some(state),
                                },
                        } => {
                            assert_eq!(label, "claude");
                            assert_eq!(state, "busy");
                            Ok(())
                        }
                        _ => anyhow::bail!("expected rider HarnessSub::Status"),
                    },
                )?;
                assert!(cli_parse_fails(&[
                    "x0x", "harness", "status", "--as", "claude"
                ]));
                assert!(cli_parse_fails(&["x0x", "harness", "status", "busy"]));
                Ok(())
            })?
            .join()
            .map_err(|_| anyhow::anyhow!("clap parse test thread panicked"))??;
        Ok(())
    }

    #[test]
    fn enrol_wake_budgets_cli_flags_and_validation() -> anyhow::Result<()> {
        let sender1 = "AA".repeat(32);
        let sender2 = "bb".repeat(32);
        let cli = Cli::try_parse_from([
            "x0x",
            "harness",
            "enrol",
            "claude",
            "--sender-wake-budget",
            &format!("{sender1}:20/100"),
            "--sender-wake-budget",
            &format!("{sender2}:15/60"),
            "--max-wakes-per-hour",
            "30",
            "--max-wakes-per-day",
            "200",
        ])?;
        match cli.command {
            Commands::Harness {
                sub: HarnessSub::Enrol(args),
            } => {
                let parsed = parse_enrol_wake_budgets(
                    &args.sender_wake_budgets,
                    args.max_wakes_per_hour,
                    args.max_wakes_per_day,
                )?;
                assert_eq!(parsed.max_wakes_per_hour, Some(30));
                assert_eq!(parsed.max_wakes_per_day, Some(200));
                assert_eq!(
                    parsed.foreign_sender_overrides,
                    vec![
                        x0x_api::harness::ForeignSenderWakeOverride {
                            sender_agent_id: "aa".repeat(32),
                            max_wakes_per_hour: 20,
                            max_wakes_per_day: 100,
                        },
                        x0x_api::harness::ForeignSenderWakeOverride {
                            sender_agent_id: "bb".repeat(32),
                            max_wakes_per_hour: 15,
                            max_wakes_per_day: 60,
                        },
                    ]
                );
            }
            _ => anyhow::bail!("expected HarnessSub::Enrol"),
        }

        assert!(parse_enrol_wake_budgets(&["bad".to_string()], None, None).is_err());
        assert!(parse_enrol_wake_budgets(
            &[
                format!("{sender1}:5/10"),
                format!("{}:6/12", "aa".repeat(32))
            ],
            None,
            None
        )
        .is_err());
        assert!(parse_enrol_wake_budgets(&[], Some(0), None).is_err());
        assert!(parse_enrol_wake_budgets(&[], None, Some(0)).is_err());
        assert!(parse_enrol_wake_budgets(&[], Some(10), Some(5)).is_err());
        let ceiling = x0x_api::harness::MAX_WAKE_BUDGET_CEILING;
        let at_ceiling = parse_enrol_wake_budgets(&[], Some(ceiling), Some(ceiling))?;
        assert_eq!(at_ceiling.max_wakes_per_hour, Some(ceiling));
        assert_eq!(at_ceiling.max_wakes_per_day, Some(ceiling));
        assert!(parse_enrol_wake_budgets(&[], Some(ceiling + 1), None).is_err());
        assert!(parse_enrol_wake_budgets(&[], None, Some(ceiling + 1)).is_err());
        assert!(
            parse_enrol_wake_budgets(&[format!("{sender1}:10/{}", ceiling + 1)], None, None)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn harness_dm_auto_flag_parses() -> anyhow::Result<()> {
        // clap's derived parser for the full Cli needs more than the default
        // 2 MiB test-thread stack in debug builds; CI sets RUST_MIN_STACK, local
        // runs may not.
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(harness_dm_auto_flag_parses_body)?
            .join()
            .map_err(|_| anyhow::anyhow!("harness_dm_auto_flag_parses thread panicked"))?
    }

    fn harness_dm_auto_flag_parses_body() -> anyhow::Result<()> {
        let daemon = "11".repeat(32);
        let sub = "22".repeat(32);
        let cli = Cli::try_parse_from([
            "x0x", "harness", "dm", "--as", "claude", "--auto", "--", &daemon, &sub, "hello",
        ])?;
        match cli.command {
            Commands::Harness {
                sub:
                    HarnessSub::Dm {
                        from,
                        auto,
                        daemon_agent_id,
                        target_sub_agent_id,
                        message,
                        ..
                    },
            } => {
                assert_eq!(from, "claude");
                assert!(auto);
                assert_eq!(daemon_agent_id, daemon);
                assert_eq!(target_sub_agent_id, sub);
                assert_eq!(message, vec!["hello"]);
            }
            _ => anyhow::bail!("expected HarnessSub::Dm"),
        }

        let cli_no_auto =
            Cli::try_parse_from(["x0x", "harness", "dm", "--as", "claude", "peer", "hi"])?;
        match cli_no_auto.command {
            Commands::Harness {
                sub:
                    HarnessSub::Dm {
                        from,
                        auto,
                        daemon_agent_id,
                        target_sub_agent_id,
                        message,
                        ..
                    },
            } => {
                assert_eq!(from, "claude");
                assert!(!auto);
                assert_eq!(daemon_agent_id, "peer");
                assert_eq!(target_sub_agent_id, "hi");
                assert!(message.is_empty());
            }
            _ => anyhow::bail!("expected HarnessSub::Dm without --auto"),
        }
        Ok(())
    }

    // #1354: `--bundle` is an optional-value flag with three parse states —
    // absent, bare (generated default name) and explicit path. Verified
    // against clap 4.6.7: `num_args = 0..=1` alone maps a bare flag to
    // `Some(None)`, the resolver's generate-default signal.
    #[test]
    fn doctor_bundle_flag_three_parse_states() -> anyhow::Result<()> {
        match Cli::try_parse_from(["x0x", "doctor"])?.command {
            Commands::Doctor { bundle: None } => {}
            _ => anyhow::bail!("absent --bundle must parse to None"),
        }
        match Cli::try_parse_from(["x0x", "doctor", "--bundle"])?.command {
            Commands::Doctor { bundle: Some(None) } => {}
            _ => anyhow::bail!("bare --bundle must parse to Some(None)"),
        }
        for argv in [
            vec!["x0x", "doctor", "--bundle", "diag.json"],
            vec!["x0x", "doctor", "--bundle=diag.json"],
        ] {
            match Cli::try_parse_from(argv)?.command {
                Commands::Doctor {
                    bundle: Some(Some(path)),
                } => assert_eq!(path, PathBuf::from("diag.json")),
                _ => anyhow::bail!("--bundle <path> must parse to Some(Some(path))"),
            }
        }
        Ok(())
    }

    // `--backfill` is a count of stored DM rows. Absent stays live-only,
    // bare `--backfill` defaults to 50, and an explicit value uses that count.
    #[test]
    fn direct_events_backfill_bare_flag_defaults_to_50_rows() -> anyhow::Result<()> {
        match Cli::try_parse_from(["x0x", "direct", "events"])?.command {
            Commands::Direct {
                sub: DirectSub::Events { backfill: None, .. },
            } => {}
            _ => anyhow::bail!("absent --backfill must stay unset"),
        }
        match Cli::try_parse_from(["x0x", "direct", "events", "--backfill"])?.command {
            Commands::Direct {
                sub:
                    DirectSub::Events {
                        backfill: Some(50),
                        include_protocol: false,
                    },
            } => {}
            _ => anyhow::bail!("bare --backfill must default to 50 stored rows"),
        }
        match Cli::try_parse_from([
            "x0x",
            "direct",
            "events",
            "--backfill",
            "--include-protocol",
        ])?
        .command
        {
            Commands::Direct {
                sub:
                    DirectSub::Events {
                        backfill: Some(50),
                        include_protocol: true,
                    },
            } => {}
            _ => anyhow::bail!("bare --backfill followed by another flag must default to 50"),
        }
        for argv in [
            vec!["x0x", "direct", "events", "--backfill", "7"],
            vec!["x0x", "direct", "events", "--backfill=7"],
        ] {
            match Cli::try_parse_from(argv)?.command {
                Commands::Direct {
                    sub:
                        DirectSub::Events {
                            backfill: Some(7), ..
                        },
                } => {}
                _ => anyhow::bail!("--backfill 7 must parse to Some(7)"),
            }
        }
        match Cli::try_parse_from(["x0x", "ws", "direct"])?.command {
            Commands::Ws {
                sub: Some(WsSub::Direct { backfill: None, .. }),
            } => {}
            _ => anyhow::bail!("absent ws --backfill must stay unset"),
        }
        match Cli::try_parse_from(["x0x", "ws", "direct", "--backfill"])?.command {
            Commands::Ws {
                sub:
                    Some(WsSub::Direct {
                        backfill: Some(50), ..
                    }),
            } => {}
            _ => anyhow::bail!("bare ws --backfill must default to 50 stored rows"),
        }
        for argv in [
            vec!["x0x", "ws", "direct", "--backfill", "7"],
            vec!["x0x", "ws", "direct", "--backfill=7"],
        ] {
            match Cli::try_parse_from(argv)?.command {
                Commands::Ws {
                    sub:
                        Some(WsSub::Direct {
                            backfill: Some(7), ..
                        }),
                } => {}
                _ => anyhow::bail!("ws --backfill 7 must parse to Some(7)"),
            }
        }
        Ok(())
    }

    // #893: `--view` becomes the GUI hash route; anything that could escape
    // the URL or the opener's argv (`&`, quotes, spaces, `?`) must be refused
    // before a session token is minted.
    #[test]
    fn gui_view_becomes_hash_route_and_rejects_unsafe_input() -> anyhow::Result<()> {
        let cli = Cli::try_parse_from(["x0x", "gui", "--view", "dm/abc123"])?;
        let Commands::Gui { view } = cli.command else {
            anyhow::bail!("expected gui command");
        };
        assert_eq!(gui_view_fragment(view.as_deref())?, "#/dm/abc123");
        assert_eq!(gui_view_fragment(Some("#/people"))?, "#/people");
        assert_eq!(gui_view_fragment(None)?, "");
        for bad in ["dm/a&calc", "dm/a b", "dm/a?x=1", "dm/'x'", "groups/a#b"] {
            assert!(
                gui_view_fragment(Some(bad)).is_err(),
                "{bad} must be rejected"
            );
        }
        Ok(())
    }

    /// WHY (ADR 0079, #1831 review): `x0x grant issue --no-names` reaches
    /// the command as `no_names = true`; without the flag it is `false`.
    #[test]
    fn grant_issue_no_names_flag_parses() -> anyhow::Result<()> {
        for (args, expected) in [
            (vec!["x0x", "grant", "issue", "{}", "--no-names"], true),
            (vec!["x0x", "grant", "issue", "{}"], false),
        ] {
            let cli = Cli::try_parse_from(args)?;
            let Commands::Grant {
                sub: GrantSub::Issue { no_names, .. },
            } = cli.command
            else {
                anyhow::bail!("expected grant issue");
            };
            assert_eq!(no_names, expected);
        }
        Ok(())
    }

    #[test]
    fn grant_dm_parses_user_and_agent_modes_and_rejects_both_or_neither() -> anyhow::Result<()> {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| -> anyhow::Result<()> {
                let user_id = "aa".repeat(32);
                let agent_id = "bb".repeat(32);
                let extra = "cc".repeat(32);

                let cli = Cli::try_parse_from([
                    "x0x",
                    "grant",
                    "dm",
                    "--user",
                    &user_id,
                    "--announce",
                    "--ttl-secs",
                    "3600",
                    "--deliver-to",
                    &extra,
                    "--harness",
                    "claude",
                    "--harness",
                    "codex",
                    "--include-harnesses",
                    "--no-names",
                ])?;
                let Commands::Grant {
                    sub:
                        GrantSub::Dm {
                            user,
                            agent,
                            ttl_secs,
                            deliver_to,
                            harness,
                            include_harnesses,
                            no_harnesses,
                            announce,
                            no_names,
                        },
                } = cli.command
                else {
                    anyhow::bail!("expected grant dm");
                };
                assert_eq!(user.as_deref(), Some(user_id.as_str()));
                assert_eq!(agent, None);
                assert_eq!(ttl_secs, Some(3600));
                assert_eq!(deliver_to, vec![extra]);
                assert_eq!(harness, vec!["claude", "codex"]);
                assert!(include_harnesses);
                assert!(!no_harnesses);
                assert!(announce);
                assert!(no_names);

                let cli = Cli::try_parse_from(["x0x", "grant", "dm", "--agent", &agent_id])?;
                let Commands::Grant {
                    sub:
                        GrantSub::Dm {
                            user,
                            agent,
                            ttl_secs,
                            deliver_to,
                            harness,
                            include_harnesses,
                            no_harnesses,
                            announce,
                            no_names,
                        },
                } = cli.command
                else {
                    anyhow::bail!("expected grant dm");
                };
                assert_eq!(user, None);
                assert_eq!(agent.as_deref(), Some(agent_id.as_str()));
                assert_eq!(ttl_secs, None);
                assert!(deliver_to.is_empty());
                assert!(harness.is_empty());
                assert!(!include_harnesses);
                assert!(!no_harnesses);
                assert!(!announce);
                assert!(!no_names);

                let cli = Cli::try_parse_from([
                    "x0x",
                    "grant",
                    "dm",
                    "--user",
                    &user_id,
                    "--no-harnesses",
                ])?;
                let Commands::Grant {
                    sub:
                        GrantSub::Dm {
                            include_harnesses,
                            no_harnesses,
                            harness,
                            ..
                        },
                } = cli.command
                else {
                    anyhow::bail!("expected grant dm");
                };
                assert!(!include_harnesses);
                assert!(no_harnesses);
                assert!(harness.is_empty());

                let cli = Cli::try_parse_from([
                    "x0x",
                    "grant",
                    "dm",
                    "--agent",
                    &agent_id,
                    "--no-harnesses",
                ])?;
                assert!(matches!(
                    cli.command,
                    Commands::Grant {
                        sub: GrantSub::Dm {
                            no_harnesses: true,
                            ..
                        }
                    }
                ));

                assert!(Cli::try_parse_from([
                    "x0x",
                    "grant",
                    "dm",
                    "--user",
                    &user_id,
                    "--no-harnesses",
                    "--include-harnesses",
                ])
                .is_err());
                assert!(Cli::try_parse_from([
                    "x0x",
                    "grant",
                    "dm",
                    "--user",
                    &user_id,
                    "--no-harnesses",
                    "--harness",
                    "claude",
                ])
                .is_err());

                let help = Cli::command()
                    .find_subcommand("grant")
                    .expect("grant")
                    .find_subcommand("dm")
                    .expect("dm")
                    .clone()
                    .render_help()
                    .to_string();
                assert!(help.contains("--include-harnesses"), "{help}");
                assert!(help.contains("--no-harnesses"), "{help}");
                assert!(
                    help.to_ascii_lowercase().contains("wake")
                        && help.to_ascii_lowercase().contains("enrolled"),
                    "{help}"
                );

                assert!(Cli::try_parse_from([
                    "x0x", "grant", "dm", "--user", &user_id, "--agent", &agent_id
                ])
                .is_err());
                assert!(Cli::try_parse_from(["x0x", "grant", "dm"]).is_err());
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("spawn test thread: {e}"))?
            .join()
            .map_err(|_| anyhow::anyhow!("test thread panicked"))?
    }

    #[test]
    fn agent_command_parses_keys_json_and_card_subcommand() -> anyhow::Result<()> {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| -> anyhow::Result<()> {
                let cli = Cli::try_parse_from(["x0x", "agent"])?;
                let Commands::Agent { keys, sub } = cli.command else {
                    anyhow::bail!("expected agent");
                };
                assert!(!keys);
                assert!(sub.is_none());
                assert!(!cli.json);

                let cli = Cli::try_parse_from(["x0x", "agent", "--keys"])?;
                let Commands::Agent { keys, sub } = cli.command else {
                    anyhow::bail!("expected agent");
                };
                assert!(keys);
                assert!(sub.is_none());

                let cli = Cli::try_parse_from(["x0x", "agent", "--json"])?;
                let Commands::Agent { keys, sub } = cli.command else {
                    anyhow::bail!("expected agent");
                };
                assert!(!keys);
                assert!(sub.is_none());
                assert!(cli.json);

                let cli = Cli::try_parse_from(["x0x", "agent", "card"])?;
                let Commands::Agent { keys, sub } = cli.command else {
                    anyhow::bail!("expected agent");
                };
                assert!(!keys);
                assert!(matches!(sub, Some(AgentSub::Card { .. })));
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("spawn test thread: {e}"))?
            .join()
            .map_err(|_| anyhow::anyhow!("test thread panicked"))?
    }

    #[test]
    fn bare_ws_alias_parses_without_nested_subcommand() -> anyhow::Result<()> {
        let cli = Cli::try_parse_from(["x0x", "ws"])?;
        match cli.command {
            Commands::Ws { sub: None } => Ok(()),
            _ => anyhow::bail!("expected bare ws to parse without nested subcommand"),
        }
    }

    // Regression: the global `--name` instance selector and a subcommand's
    // positional `name` once shared the clap arg id `name`, so under
    // `global = true` the positional value bled into the instance selector and
    // every `* create <NAME>` (group/store/task-list) routed at a non-existent
    // daemon instance instead of the default daemon. The global is now bound to
    // `instance`; these tests pin that a positional name never sets it.
    #[test]
    fn group_create_positional_name_does_not_set_instance() -> anyhow::Result<()> {
        let cli = Cli::try_parse_from(["x0x", "group", "create", "demo"])?;
        assert!(
            cli.instance.is_none(),
            "group name must not populate the --name instance selector"
        );
        match cli.command {
            Commands::Group {
                sub: Some(GroupSub::Create { name, .. }),
            } => {
                assert_eq!(name, "demo");
                Ok(())
            }
            _ => anyhow::bail!("expected group create to parse with the positional name"),
        }
    }

    #[test]
    fn store_create_positional_name_does_not_set_instance() -> anyhow::Result<()> {
        let cli = Cli::try_parse_from(["x0x", "store", "create", "mystore", "mytopic"])?;
        assert!(
            cli.instance.is_none(),
            "store name must not populate the --name instance selector"
        );
        Ok(())
    }

    #[test]
    fn explicit_instance_flag_still_targets_named_instance() -> anyhow::Result<()> {
        let cli = Cli::try_parse_from(["x0x", "--name", "alice", "group", "create", "demo"])?;
        assert_eq!(
            cli.instance.as_deref(),
            Some("alice"),
            "explicit --name must still select the daemon instance"
        );
        match cli.command {
            Commands::Group {
                sub: Some(GroupSub::Create { name, .. }),
            } => {
                assert_eq!(name, "demo", "group name and instance must not conflate");
                Ok(())
            }
            _ => anyhow::bail!("expected group create under an explicit instance"),
        }
    }

    #[test]
    fn group_update_uses_new_name_flag_not_name() -> anyhow::Result<()> {
        // `--name` would be the global instance selector; renaming a group uses
        // `--new-name`.
        let cli = Cli::try_parse_from(["x0x", "group", "update", "gid", "--new-name", "Renamed"])?;
        assert!(cli.instance.is_none());
        match cli.command {
            Commands::Group {
                sub: Some(GroupSub::Update { new_name, .. }),
            } => {
                assert_eq!(new_name.as_deref(), Some("Renamed"));
                Ok(())
            }
            _ => anyhow::bail!("expected group update with --new-name"),
        }
    }

    #[test]
    fn legacy_download_pending_key_requires_and_retains_value() -> anyhow::Result<()> {
        let cli = Cli::try_parse_from([
            "x0x",
            "group",
            "store",
            "legacy",
            "download",
            "group",
            "wiki",
            "source",
            "--idempotency-key",
            "retry-key",
        ])?;
        match cli.command {
            Commands::Group {
                sub:
                    Some(GroupSub::Store {
                        sub:
                            GroupStoreSub::Legacy {
                                sub:
                                    GroupStoreLegacySub::Download {
                                        idempotency_key, ..
                                    },
                            },
                    }),
            } => {
                assert_eq!(idempotency_key.as_deref(), Some("retry-key"));
                Ok(())
            }
            _ => anyhow::bail!("expected legacy download with a valued retry key"),
        }
    }

    #[test]
    fn report_subcommands_reject_delivery_flags() -> anyhow::Result<()> {
        for argv in [
            vec!["x0x", "report", "--deliver-to", "abc", "list"],
            vec!["x0x", "report", "--deliver-to-maintainer", "list"],
            vec!["x0x", "report", "--deliver-to", "abc", "get", "deadbeef"],
            vec![
                "x0x",
                "report",
                "--deliver-to-maintainer",
                "get",
                "deadbeef",
            ],
        ] {
            let cli = Cli::try_parse_from(argv)?;
            match cli.command {
                Commands::Report {
                    sub,
                    deliver_to,
                    deliver_to_maintainer,
                } => {
                    assert!(
                        validate_report_subcommand_flags(
                            sub.as_ref(),
                            deliver_to.as_deref(),
                            deliver_to_maintainer,
                        )
                        .is_err(),
                        "delivery flags must be refused on report subcommands"
                    );
                }
                _ => anyhow::bail!("expected Commands::Report"),
            }
        }
        assert!(validate_report_subcommand_flags(None, Some("abc"), false).is_ok());
        assert!(validate_report_subcommand_flags(None, None, true).is_ok());
        assert!(validate_report_subcommand_flags(Some(&ReportSub::List), None, false).is_ok());
        assert!(validate_report_subcommand_flags(
            Some(&ReportSub::Get {
                id: "deadbeef".to_string()
            }),
            None,
            false,
        )
        .is_ok());
        Ok(())
    }

    #[test]
    fn alias_and_feedback_subcommands_parse() {
        with_cli_stack(|| {
            let a = "aa".repeat(32);
            let b = "bb".repeat(32);

            let cli =
                Cli::try_parse_from(["x0x", "alias", "add", "klaus@olga", &a, "--harness-id", &b])
                    .expect("alias add --harness-id");
            match cli.command {
                Commands::Alias {
                    sub:
                        AliasSub::Add {
                            alias,
                            agent_id,
                            positional_harness_id,
                            harness_id,
                        },
                } => {
                    assert_eq!(alias, "klaus@olga");
                    assert_eq!(agent_id, a);
                    assert_eq!(positional_harness_id, None);
                    assert_eq!(harness_id.as_deref(), Some(b.as_str()));
                }
                _ => panic!("expected alias add"),
            }

            let cli_pos = Cli::try_parse_from(["x0x", "alias", "add", "klaus@olga", &a, &b])
                .expect("alias add positional harness");
            match cli_pos.command {
                Commands::Alias {
                    sub:
                        AliasSub::Add {
                            alias,
                            agent_id,
                            positional_harness_id,
                            harness_id,
                        },
                } => {
                    assert_eq!(alias, "klaus@olga");
                    assert_eq!(agent_id, a);
                    assert_eq!(positional_harness_id.as_deref(), Some(b.as_str()));
                    assert_eq!(harness_id, None);
                }
                _ => panic!("expected alias add"),
            }

            assert!(Cli::try_parse_from([
                "x0x",
                "alias",
                "add",
                "klaus@olga",
                &a,
                &b,
                "--harness-id",
                &b
            ])
            .is_err());

            let cli_list =
                Cli::try_parse_from(["x0x", "alias", "list", "--json"]).expect("alias list --json");
            assert!(cli_list.json);
            assert!(matches!(
                cli_list.command,
                Commands::Alias {
                    sub: AliasSub::List
                }
            ));

            let cli_rm =
                Cli::try_parse_from(["x0x", "alias", "remove", "klaus@olga"]).expect("alias rm");
            assert!(matches!(
                cli_rm.command,
                Commands::Alias {
                    sub: AliasSub::Remove { ref alias }
                } if alias == "klaus@olga"
            ));

            let fb_default = Cli::try_parse_from(["x0x", "feedback", "draft"]).expect("fb default");
            assert!(matches!(
                fb_default.command,
                Commands::Feedback {
                    sub: FeedbackSub::Draft { output: None }
                }
            ));

            let fb_stdout = Cli::try_parse_from(["x0x", "feedback", "draft", "--output", "-"])
                .expect("fb stdout");
            assert!(matches!(
                fb_stdout.command,
                Commands::Feedback {
                    sub: FeedbackSub::Draft { ref output }
                } if output.as_deref() == Some(Path::new("-"))
            ));

            let fb_json = Cli::try_parse_from([
                "x0x",
                "feedback",
                "draft",
                "--output",
                "/tmp/out.md",
                "--json",
            ])
            .expect("fb json");
            assert!(fb_json.json);
            assert!(matches!(
                fb_json.command,
                Commands::Feedback {
                    sub: FeedbackSub::Draft { ref output }
                } if output.as_deref() == Some(Path::new("/tmp/out.md"))
            ));
        });
    }

    fn with_cli_stack<F: FnOnce() + Send + 'static>(f: F) {
        if let Err(payload) = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(f)
            .expect("spawn cli test thread")
            .join()
        {
            std::panic::resume_unwind(payload);
        }
    }

    #[test]
    fn root_help_groups_commands_includes_start_here_and_unhides_doctor() {
        with_cli_stack(|| {
            use clap::CommandFactory;
            use std::collections::BTreeSet;

            let cmd = Cli::command();
            let rendered = cmd.clone().render_help().to_string();

            assert!(
                rendered.contains("Start here:"),
                "root help must contain 'Start here:' quick-start section:\n{rendered}"
            );

            let mut documented: BTreeSet<&str> = BTreeSet::new();
            for group in COMMAND_HELP_GROUPS {
                for (name, _, _) in group.entries {
                    assert!(
                        documented.insert(*name),
                        "duplicate command '{name}' in COMMAND_HELP_GROUPS"
                    );
                }
            }

            let visible_subcommands: BTreeSet<String> = cmd
                .get_subcommands()
                .filter(|sc| !sc.is_hide_set())
                .map(|sc| sc.get_name().to_string())
                .collect();

            assert!(
                visible_subcommands.contains("doctor"),
                "doctor must be visible (not hidden) in Cli::command()"
            );
            assert!(
                visible_subcommands.contains("mls"),
                "mls must be a visible top-level subcommand"
            );
            assert!(
                !visible_subcommands.contains("groups"),
                "groups must no longer be a primary visible subcommand"
            );
            assert!(
                visible_subcommands.contains("group"),
                "group must be a visible top-level subcommand"
            );

            // Every visible clap subcommand (plus clap's built-in `help`) must appear
            // in COMMAND_HELP_GROUPS (either Launch or Parked), catching any unclassified command.
            let mut expected_with_help: BTreeSet<String> = visible_subcommands;
            expected_with_help.insert("help".to_string());
            let documented_owned: BTreeSet<String> =
                documented.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(
                documented_owned, expected_with_help,
                "COMMAND_HELP_GROUPS must match visible top-level commands + help"
            );
        });
    }

    #[test]
    fn root_help_default_hides_parked_and_lists_launch_surface() {
        with_cli_stack(|| {
            let rendered = build_cli_command(false).render_help().to_string();
            assert!(rendered.contains("Start here:"));
            assert!(
                rendered.contains("Parked features hidden — run 'x0x help --all'"),
                "missing hidden-features footer:\n{rendered}"
            );

            let launch_cmds: Vec<&str> = COMMAND_HELP_GROUPS
                .iter()
                .flat_map(|g| g.entries.iter())
                .filter(|(_, _, s)| *s == CommandSurface::Launch)
                .map(|(cmd, _, _)| *cmd)
                .collect();
            let expected_launch = vec![
                "start",
                "stop",
                "restart",
                "health",
                "status",
                "doctor",
                "autostart",
                "report",
                "feedback",
                "upgrade",
                "agent",
                "user-id",
                "profile",
                "announce",
                "onboard",
                "owner",
                "home",
                "grant",
                "group",
                "direct",
                "history",
                "store",
                "peers",
                "agents",
                "find",
                "connect",
                "contacts",
                "alias",
                "trust",
                "setup",
                "gui",
                "harness",
                "mcp",
                "constitution",
                "tree",
                "uninstall",
                "purge",
                "help",
            ];
            assert_eq!(
                launch_cmds, expected_launch,
                "launch surface snapshot drifted"
            );

            let line_commands: std::collections::BTreeSet<&str> = rendered
                .lines()
                .filter_map(|line| {
                    let trimmed = line.strip_prefix("  ")?;
                    let token = trimmed.split_whitespace().next()?;
                    Some(token)
                })
                .collect();

            for cmd in &expected_launch {
                assert!(
                    line_commands.contains(cmd),
                    "launch command '{cmd}' missing from default root help:\n{rendered}"
                );
            }
            for group in COMMAND_HELP_GROUPS {
                for (cmd, _, surface) in group.entries {
                    if *surface == CommandSurface::Parked {
                        assert!(
                            !line_commands.contains(cmd),
                            "parked command '{cmd}' leaked into default root help:\n{rendered}"
                        );
                    }
                }
            }
            assert!(!rendered.contains("harness inbox"), "poll-only path leaked");
        });
    }

    #[test]
    fn root_help_all_shows_every_command() {
        with_cli_stack(|| {
            let rendered = build_cli_command(true).render_help().to_string();
            assert!(
                !rendered.contains("Parked features hidden"),
                "--all help must omit hidden-features footer"
            );
            let line_commands: std::collections::BTreeSet<&str> = rendered
                .lines()
                .filter_map(|line| {
                    let trimmed = line.strip_prefix("  ")?;
                    let token = trimmed.split_whitespace().next()?;
                    Some(token)
                })
                .collect();
            for group in COMMAND_HELP_GROUPS {
                assert!(
                    rendered.contains(&format!("{}:", group.all_heading)),
                    "missing heading {}:\n{rendered}",
                    group.all_heading
                );
                for (cmd, _, _) in group.entries {
                    assert!(
                        line_commands.contains(cmd),
                        "command '{cmd}' missing from --all help"
                    );
                }
            }
        });
    }

    #[test]
    fn help_all_and_nested_help_preprocessing() {
        with_cli_stack(|| {
            use std::ffi::OsString;
            let to_os = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();

            let (rewritten, inst, all) = preprocess_cli_args(to_os(&["x0x", "help", "--all"]));
            assert_eq!(rewritten, to_os(&["x0x", "help"]));
            assert_eq!(inst, None);
            assert!(all);

            let (rewritten2, inst2, all2) =
                preprocess_cli_args(to_os(&["x0x", "--name", "alice", "help", "--all"]));
            assert_eq!(rewritten2, to_os(&["x0x", "--name", "alice", "help"]));
            assert_eq!(inst2.as_deref(), Some("alice"));
            assert!(all2);

            let (rewritten3, _, all3) =
                preprocess_cli_args(to_os(&["x0x", "help", "direct", "send"]));
            assert_eq!(rewritten3, to_os(&["x0x", "help", "direct", "send"]));
            assert!(!all3);

            let err_nested = build_cli_command(false)
                .try_get_matches_from(["x0x", "help", "direct", "send"])
                .expect_err("help displays and exits via DisplayHelp");
            let err_flag = build_cli_command(false)
                .try_get_matches_from(["x0x", "direct", "send", "--help"])
                .expect_err("--help displays and exits via DisplayHelp");
            assert_eq!(err_nested.to_string(), err_flag.to_string());

            let (rewritten_trail, inst_trail, all_trail) =
                preprocess_cli_args(to_os(&["x0x", "help", "--name", "alice"]));
            assert_eq!(rewritten_trail, to_os(&["x0x", "--name", "alice", "help"]));
            assert_eq!(inst_trail.as_deref(), Some("alice"));
            assert!(!all_trail);
            let err_trail = build_cli_command(false)
                .try_get_matches_from(rewritten_trail)
                .expect_err("help --name alice displays and exits via DisplayHelp");
            assert_eq!(err_trail.kind(), clap::error::ErrorKind::DisplayHelp);

            let (rewritten_all_trail, inst_all_trail, all_all_trail) =
                preprocess_cli_args(to_os(&["x0x", "help", "--all", "--name", "alice"]));
            assert_eq!(
                rewritten_all_trail,
                to_os(&["x0x", "--name", "alice", "help"])
            );
            assert_eq!(inst_all_trail.as_deref(), Some("alice"));
            assert!(all_all_trail);
            let err_all_trail = build_cli_command(true)
                .try_get_matches_from(rewritten_all_trail)
                .expect_err("help --all --name alice displays and exits via DisplayHelp");
            assert_eq!(err_all_trail.kind(), clap::error::ErrorKind::DisplayHelp);

            let (rewritten_name_all, inst_name_all, all_name_all) =
                preprocess_cli_args(to_os(&["x0x", "help", "--name", "alice", "--all"]));
            assert_eq!(
                rewritten_name_all,
                to_os(&["x0x", "--name", "alice", "help"])
            );
            assert_eq!(inst_name_all.as_deref(), Some("alice"));
            assert!(all_name_all);

            let (rewritten_eq, inst_eq, all_eq) =
                preprocess_cli_args(to_os(&["x0x", "help", "--name=alice", "--all"]));
            assert_eq!(rewritten_eq, to_os(&["x0x", "--name=alice", "help"]));
            assert_eq!(inst_eq.as_deref(), Some("alice"));
            assert!(all_eq);
        });
    }

    #[test]
    fn resolve_cli_show_parked_rejects_invalid_instance_name() {
        assert!(!resolve_cli_show_parked(Some("../evil")));
        assert!(!resolve_cli_show_parked(Some("a/b")));
    }

    #[test]
    fn service_data_dir_rejects_invalid_instance_name() {
        for name in ["../evil", "a/b", "a/../../tmp/evil", ""] {
            let err = service_data_dir(Some(name)).expect_err(name);
            assert!(err.to_string().contains("instance name"), "{name:?}: {err}");
        }
    }

    #[test]
    fn service_data_dir_resolves_valid_instance_name() -> anyhow::Result<()> {
        let dir = service_data_dir(Some("alice"))?;
        assert_eq!(dir.file_name(), Some(std::ffi::OsStr::new(".x0x-alice")));
        assert_eq!(
            Some(dir),
            x0x_identity::storage::default_instance_dir("alice")
        );
        Ok(())
    }

    #[test]
    fn tree_matches_groups_in_default_and_all_modes() {
        use std::collections::BTreeSet;

        let launch_tree = render_command_tree(false);
        assert!(
            launch_tree.contains("Parked features hidden — run 'x0x tree --all'"),
            "launch tree must include footer:\n{launch_tree}"
        );
        assert!(
            !launch_tree.contains("harness inbox"),
            "launch tree must not surface poll-only harness inbox"
        );
        for train177_launch in [
            "user-id adopt",
            "grant dm",
            "harness status",
            "harness enrol",
        ] {
            assert!(
                launch_tree.contains(train177_launch),
                "train/177 launch item {train177_launch:?} missing from default tree:\n{launch_tree}"
            );
        }

        let all_tree = render_command_tree(true);
        assert!(
            !all_tree.contains("Parked features hidden"),
            "all tree must omit hidden footer"
        );

        let extract_cmds = |tree_text: &str| -> BTreeSet<String> {
            tree_text
                .lines()
                .filter_map(|line| {
                    let (_, rest) = line.split_once("+-- ")?;
                    if !line.starts_with("|   +-- ") && !line.starts_with("    +-- ") {
                        return None;
                    }
                    rest.split_whitespace().next().map(str::to_string)
                })
                .collect()
        };

        let launch_tree_cmds = extract_cmds(&launch_tree);
        let all_tree_cmds = extract_cmds(&all_tree);

        let expected_launch: BTreeSet<String> = COMMAND_HELP_GROUPS
            .iter()
            .flat_map(|g| g.entries.iter())
            .filter(|(cmd, _, s)| *s == CommandSurface::Launch && *cmd != "help")
            .map(|(cmd, _, _)| (*cmd).to_string())
            .collect();
        let expected_parked: BTreeSet<String> = COMMAND_HELP_GROUPS
            .iter()
            .flat_map(|g| g.entries.iter())
            .filter(|(_, _, s)| *s == CommandSurface::Parked)
            .map(|(cmd, _, _)| (*cmd).to_string())
            .collect();

        assert_eq!(launch_tree_cmds, expected_launch);
        for parked in &expected_parked {
            assert!(
                !launch_tree_cmds.contains(parked),
                "parked command {parked} appeared in launch tree"
            );
            assert!(
                all_tree_cmds.contains(parked),
                "parked command {parked} missing from all tree"
            );
        }
        for launch in &expected_launch {
            assert!(
                all_tree_cmds.contains(launch),
                "launch command {launch} missing from all tree"
            );
        }
    }

    #[test]
    fn space_alias_and_mls_hidden_groups_alias_parse_and_distinguish_descriptions(
    ) -> anyhow::Result<()> {
        use clap::CommandFactory;

        // `space` parses as `Commands::Group`.
        let space_cli = Cli::try_parse_from(["x0x", "space", "list"])?;
        assert!(matches!(
            space_cli.command,
            Commands::Group {
                sub: Some(GroupSub::List)
            }
        ));

        // `mls` and legacy `groups` both parse as `Commands::Mls`.
        for argv in [
            vec!["x0x", "mls", "list"],
            vec!["x0x", "groups", "list"],
            vec!["x0x", "mls"],
            vec!["x0x", "groups"],
        ] {
            let cli = Cli::try_parse_from(argv)?;
            assert!(matches!(cli.command, Commands::Mls { .. }));
        }

        // `groups` is a hidden alias on `mls` (not in visible aliases), while
        // `space` is an alias on `group`.
        let cmd = Cli::command();
        let mls_cmd = cmd.find_subcommand("mls").expect("mls subcommand");
        assert!(
            mls_cmd.get_all_aliases().any(|a| a == "groups"),
            "mls must keep `groups` as a backward-compatible alias"
        );
        assert!(
            !mls_cmd.get_visible_aliases().any(|a| a == "groups"),
            "`groups` alias on `mls` must stay hidden"
        );

        let group_cmd = cmd.find_subcommand("group").expect("group subcommand");
        assert!(
            group_cmd.get_all_aliases().any(|a| a == "space"),
            "group must have `space` alias"
        );

        let mls_list_about = mls_cmd
            .find_subcommand("list")
            .and_then(|s| s.get_about())
            .map(ToString::to_string)
            .unwrap_or_default();
        let group_list_about = group_cmd
            .find_subcommand("list")
            .and_then(|s| s.get_about())
            .map(ToString::to_string)
            .unwrap_or_default();
        assert_ne!(
            mls_list_about, group_list_about,
            "`mls list` and `group list` descriptions must be distinct"
        );
        assert!(
            mls_list_about.contains("MLS"),
            "mls list description must mention MLS: {mls_list_about}"
        );
        assert!(
            group_list_about.contains("Space"),
            "group list description must mention Spaces: {group_list_about}"
        );
        Ok(())
    }

    struct FakeUninstallHost {
        data_dir: Option<PathBuf>,
        calls: std::sync::Mutex<Vec<String>>,
        fail_stop_for: std::collections::BTreeSet<Option<String>>,
        pid_polls: std::sync::Mutex<std::collections::VecDeque<Vec<u32>>>,
        sleep_count: std::sync::atomic::AtomicUsize,
    }

    impl FakeUninstallHost {
        fn new(data_dir: Option<PathBuf>, pid_polls: Vec<Vec<u32>>) -> Self {
            Self {
                data_dir,
                calls: std::sync::Mutex::new(Vec::new()),
                fail_stop_for: std::collections::BTreeSet::new(),
                pid_polls: std::sync::Mutex::new(pid_polls.into()),
                sleep_count: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn push_call(&self, entry: String) {
            match self.calls.lock() {
                Ok(mut guard) => guard.push(entry),
                Err(poisoned) => poisoned.into_inner().push(entry),
            }
        }

        fn recorded_calls(&self) -> Vec<String> {
            match self.calls.lock() {
                Ok(guard) => guard.clone(),
                Err(poisoned) => poisoned.into_inner().clone(),
            }
        }
    }

    #[async_trait::async_trait]
    impl UninstallHost for FakeUninstallHost {
        fn data_dir(&self) -> Option<PathBuf> {
            self.data_dir.clone()
        }

        async fn remove_autostart(&self, instance: Option<&str>) -> anyhow::Result<()> {
            self.push_call(format!(
                "remove_autostart:{}",
                instance.unwrap_or("(default)")
            ));
            Ok(())
        }

        async fn stop_instance(&self, instance: Option<&str>) -> anyhow::Result<()> {
            self.push_call(format!("stop:{}", instance.unwrap_or("(default)")));
            let key = instance.map(str::to_owned);
            if self.fail_stop_for.contains(&key) {
                anyhow::bail!("daemon not running");
            }
            Ok(())
        }

        fn remove_harness_hooks(&self) -> anyhow::Result<()> {
            self.push_call("remove_harness_hooks".to_string());
            Ok(())
        }

        fn running_x0xd_pids(&self) -> anyhow::Result<Vec<u32>> {
            let pids: Vec<u32> = match self.pid_polls.lock() {
                Ok(mut guard) => guard.pop_front().unwrap_or_default(),
                Err(poisoned) => poisoned.into_inner().pop_front().unwrap_or_default(),
            };
            self.push_call(format!("check_pids:{pids:?}"));
            Ok(pids)
        }

        async fn sleep(&self, _duration: std::time::Duration) {
            self.sleep_count
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        fn remove_binary(&self, path: &Path) -> Result<(), String> {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            self.push_call(format!("remove_binary:{name}"));
            std::fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))
        }
    }

    fn write_port_file(data_dir: &Path, instance: Option<&str>) -> anyhow::Result<()> {
        let dir_name = match instance {
            Some(n) => format!("x0x-{n}"),
            None => "x0x".to_string(),
        };
        let inst_dir = data_dir.join(dir_name);
        std::fs::create_dir_all(&inst_dir)?;
        std::fs::write(inst_dir.join("api.port"), "127.0.0.1:12700\n")?;
        Ok(())
    }

    fn create_dummy_binaries(bin_dir: &Path) -> anyhow::Result<(PathBuf, PathBuf)> {
        std::fs::create_dir_all(bin_dir)?;
        let x0x_path = bin_dir.join("x0x");
        let x0xd_path = bin_dir.join("x0xd");
        std::fs::write(&x0x_path, b"x0x")?;
        std::fs::write(&x0xd_path, b"x0xd")?;
        Ok((x0x_path, x0xd_path))
    }

    #[tokio::test]
    async fn uninstall_stops_and_unautostarts_default_and_named_instances_and_removes_hooks(
    ) -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let data_dir = tmp.path().join("data");
        write_port_file(&data_dir, None)?;
        write_port_file(&data_dir, Some("bob"))?;
        write_port_file(&data_dir, Some("alice"))?;
        let (x0x_path, x0xd_path) = create_dummy_binaries(&tmp.path().join("bin"))?;

        // First poll sees draining PID 4242; second poll sees none.
        let host = FakeUninstallHost::new(Some(data_dir), vec![vec![4242], vec![]]);
        execute_uninstall(
            &host,
            &x0x_path,
            Some(&x0xd_path),
            3,
            std::time::Duration::from_millis(1),
        )
        .await?;

        assert_eq!(
            host.recorded_calls(),
            vec![
                "remove_autostart:(default)",
                "remove_autostart:alice",
                "remove_autostart:bob",
                "stop:(default)",
                "stop:alice",
                "stop:bob",
                "remove_harness_hooks",
                "check_pids:[4242]",
                "check_pids:[]",
                "remove_binary:x0xd",
                "remove_binary:x0x",
            ]
        );
        assert_eq!(
            host.sleep_count.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert!(!x0x_path.exists());
        assert!(!x0xd_path.exists());
        Ok(())
    }

    #[tokio::test]
    async fn uninstall_with_only_named_instance_still_cleans_default_autostart(
    ) -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let data_dir = tmp.path().join("data");
        write_port_file(&data_dir, Some("alice"))?;
        let (x0x_path, x0xd_path) = create_dummy_binaries(&tmp.path().join("bin"))?;

        let host = FakeUninstallHost::new(Some(data_dir), vec![vec![]]);
        execute_uninstall(
            &host,
            &x0x_path,
            Some(&x0xd_path),
            2,
            std::time::Duration::from_millis(1),
        )
        .await?;

        assert_eq!(
            host.recorded_calls(),
            vec![
                "remove_autostart:(default)",
                "remove_autostart:alice",
                "stop:alice",
                "remove_harness_hooks",
                "check_pids:[]",
                "remove_binary:x0xd",
                "remove_binary:x0x",
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn uninstall_refuses_binary_removal_when_stubborn_x0xd_remains() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let data_dir = tmp.path().join("data");
        write_port_file(&data_dir, Some("alice"))?;
        let (x0x_path, x0xd_path) = create_dummy_binaries(&tmp.path().join("bin"))?;

        let host = FakeUninstallHost::new(
            Some(data_dir),
            vec![vec![8888, 9999], vec![8888, 9999], vec![8888, 9999]],
        );
        let err = execute_uninstall(
            &host,
            &x0x_path,
            Some(&x0xd_path),
            2,
            std::time::Duration::from_millis(1),
        )
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("expected error when x0xd remains running"))?;

        let msg = format!("{err:#}");
        assert!(msg.contains("8888") && msg.contains("9999"), "{msg}");
        assert!(x0x_path.exists(), "x0x binary must not be removed");
        assert!(x0xd_path.exists(), "x0xd binary must not be removed");
        assert!(
            !host
                .recorded_calls()
                .iter()
                .any(|call| call.starts_with("remove_binary:")),
            "remove_binary must not run when x0xd is still alive"
        );
        Ok(())
    }

    #[tokio::test]
    async fn uninstall_continues_when_stale_instance_stop_errors() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let data_dir = tmp.path().join("data");
        write_port_file(&data_dir, None)?;
        write_port_file(&data_dir, Some("alice"))?;
        let (x0x_path, x0xd_path) = create_dummy_binaries(&tmp.path().join("bin"))?;

        let mut host = FakeUninstallHost::new(Some(data_dir), vec![vec![]]);
        host.fail_stop_for.insert(None);
        execute_uninstall(
            &host,
            &x0x_path,
            Some(&x0xd_path),
            2,
            std::time::Duration::from_millis(1),
        )
        .await?;

        assert_eq!(
            host.recorded_calls(),
            vec![
                "remove_autostart:(default)",
                "remove_autostart:alice",
                "stop:(default)",
                "stop:alice",
                "remove_harness_hooks",
                "check_pids:[]",
                "remove_binary:x0xd",
                "remove_binary:x0x",
            ]
        );
        Ok(())
    }

    #[test]
    fn direct_send_parses_to_rider_with_required_daemon_and_message() {
        let sub = "aa".repeat(32);
        let daemon = "bb".repeat(32);
        let ok = Cli::try_parse_from([
            "x0x",
            "direct",
            "send",
            "--to-rider",
            &sub,
            &daemon,
            "hello rider",
        ]);
        assert!(
            ok.is_ok(),
            "expected --to-rider <sub_agent_id> <daemon_agent_id> <msg> to parse: {:?}",
            ok.err()
        );
        match ok.unwrap().command {
            Commands::Direct {
                sub:
                    DirectSub::Send {
                        agent_id,
                        message,
                        to_rider,
                        ..
                    },
            } => {
                assert_eq!(to_rider.as_deref(), Some(sub.as_str()));
                assert_eq!(agent_id, daemon);
                assert_eq!(message, "hello rider");
            }
            _ => panic!("expected DirectSub::Send"),
        }

        let missing_daemon =
            Cli::try_parse_from(["x0x", "direct", "send", "--to-rider", &sub, "hello rider"]);
        assert!(
            missing_daemon.is_err(),
            "daemon_agent_id must remain required when --to-rider is set"
        );
    }

    #[test]
    fn harness_wakes_parses_default_limit_and_json_flag() {
        let defaults = Cli::try_parse_from(["x0x", "harness", "wakes"]).expect("default wakes");
        assert!(!defaults.json);
        match defaults.command {
            Commands::Harness {
                sub: HarnessSub::Wakes { limit },
            } => assert_eq!(
                limit,
                x0x_api::harness_wakes::DEFAULT_HARNESS_WAKES_CLI_LIMIT
            ),
            _ => panic!("expected HarnessSub::Wakes"),
        }

        let custom = Cli::try_parse_from(["x0x", "harness", "wakes", "--limit", "15", "--json"])
            .expect("wakes --limit 15 --json");
        assert!(custom.json);
        match custom.command {
            Commands::Harness {
                sub: HarnessSub::Wakes { limit },
            } => assert_eq!(limit, 15),
            _ => panic!("expected HarnessSub::Wakes"),
        }
    }

    #[test]
    fn group_join_commands_parse_wait_and_require_wait_for_timeout() -> anyhow::Result<()> {
        for argv in [
            &["x0x", "group", "join", "x0x://invite/tok", "--wait"][..],
            &[
                "x0x",
                "group",
                "join",
                "x0x://invite/tok",
                "--wait",
                "--timeout",
                "15",
            ][..],
            &[
                "x0x",
                "group",
                "open-join",
                "g1",
                "--wait",
                "--timeout",
                "20",
            ][..],
            &[
                "x0x",
                "group",
                "join-status",
                "g1",
                "--wait",
                "--timeout",
                "25",
            ][..],
            &[
                "x0x",
                "group",
                "request-access",
                "g1",
                "--wait",
                "--timeout",
                "30",
            ][..],
        ] {
            Cli::try_parse_from(argv)
                .map_err(|e| anyhow::anyhow!("expected {argv:?} to parse: {e}"))?;
        }

        for invalid in [
            &[
                "x0x",
                "group",
                "join",
                "x0x://invite/tok",
                "--timeout",
                "15",
            ][..],
            &["x0x", "group", "open-join", "g1", "--timeout", "15"][..],
            &["x0x", "group", "join-status", "g1", "--timeout", "15"][..],
            &["x0x", "group", "request-access", "g1", "--timeout", "15"][..],
        ] {
            assert!(
                Cli::try_parse_from(invalid).is_err(),
                "expected {invalid:?} without --wait to be rejected"
            );
        }
        Ok(())
    }

    #[test]
    fn harness_inbox_parses_wait_with_optional_as_label() {
        let with_label = Cli::try_parse_from([
            "x0x", "harness", "inbox", "--as", "claude", "--wait", "30", "--peek",
        ])
        .expect("harness inbox --as claude --wait 30 --peek must parse");
        match with_label.command {
            Commands::Harness {
                sub: HarnessSub::Inbox {
                    label, wait, peek, ..
                },
            } => {
                assert_eq!(label.as_deref(), Some("claude"));
                assert_eq!(wait, Some(30));
                assert!(peek);
            }
            _ => panic!("expected HarnessSub::Inbox"),
        }

        let default_label = Cli::try_parse_from(["x0x", "harness", "inbox", "--wait", "15"])
            .expect("harness inbox --wait 15 without --as must parse");
        match default_label.command {
            Commands::Harness {
                sub: HarnessSub::Inbox { label, wait, .. },
            } => {
                assert_eq!(label, None);
                assert_eq!(wait, Some(15));
            }
            _ => panic!("expected HarnessSub::Inbox"),
        }
    }

    #[test]
    fn onboard_parses_web_flags_and_rejects_invalid_combinations() {
        with_cli_stack(|| {
            let plain = Cli::try_parse_from(["x0x", "onboard"]).expect("plain onboard");
            match plain.command {
                Commands::Onboard {
                    web: false,
                    web_url: None,
                    ..
                } => {}
                _ => panic!("expected plain Commands::Onboard"),
            }

            let with_web = Cli::try_parse_from(["x0x", "onboard", "--web"]).expect("onboard --web");
            match with_web.command {
                Commands::Onboard {
                    web: true,
                    web_url: None,
                    ..
                } => {}
                _ => panic!("expected Commands::Onboard with web=true"),
            }

            let with_url = Cli::try_parse_from([
                "x0x",
                "onboard",
                "--web",
                "--web-url",
                "https://example.com/onboard",
                "--json",
            ])
            .expect("onboard --web --web-url --json");
            match with_url.command {
                Commands::Onboard {
                    json: true,
                    web: true,
                    web_url: Some(url),
                    ..
                } => assert_eq!(url, "https://example.com/onboard"),
                _ => panic!("expected Commands::Onboard with web_url and json"),
            }

            match Cli::try_parse_from([
                "x0x",
                "onboard",
                "--web-url",
                "https://example.com/onboard",
            ]) {
                Err(e) => assert_eq!(e.kind(), clap::error::ErrorKind::MissingRequiredArgument),
                Ok(_) => panic!("--web-url without --web must be refused"),
            }

            match Cli::try_parse_from(["x0x", "onboard", "--web", "--no-card"]) {
                Err(e) => assert_eq!(e.kind(), clap::error::ErrorKind::ArgumentConflict),
                Ok(_) => panic!("--web with --no-card must be refused"),
            }

            assert!(
                Cli::try_parse_from(["x0x", "group", "invite", "g1", "--web"]).is_err(),
                "`x0x group invite` must not accept --web"
            );
        });
    }
}

#[cfg(test)]
mod issue2473_subscribe_publishers_cli_tests {
    use super::*;

    fn publishers_of(args: &[&str]) -> Option<String> {
        let cli = Cli::try_parse_from(args).expect("parse");
        match cli.command {
            Commands::Subscribe { publishers, .. } => publishers,
            _ => panic!("expected subscribe"),
        }
    }

    #[test]
    fn subscribe_publishers_flag_accepts_documented_values() {
        assert_eq!(publishers_of(&["x0x", "subscribe", "news"]), None);
        for value in ["trusted-only", "trusted_only", "anyone"] {
            assert_eq!(
                publishers_of(&["x0x", "subscribe", "news", "--publishers", value]).as_deref(),
                Some(value)
            );
        }
        assert!(
            Cli::try_parse_from(["x0x", "subscribe", "news", "--publishers", "everyone"]).is_err()
        );
    }

    #[test]
    fn user_id_create_force_flag_requires_rotate_owner() -> anyhow::Result<()> {
        let both = Cli::try_parse_from(["x0x", "user-id", "create", "--rotate-owner", "--force"])?;
        match both.command {
            Commands::UserId {
                sub:
                    UserIdSub::Create {
                        rotate_owner: true,
                        force: true,
                        ..
                    },
            } => {}
            _ => anyhow::bail!("expected UserIdSub::Create with rotate_owner and force"),
        }

        let rotate_only = Cli::try_parse_from(["x0x", "user-id", "create", "--rotate-owner"])?;
        match rotate_only.command {
            Commands::UserId {
                sub:
                    UserIdSub::Create {
                        rotate_owner: true,
                        force: false,
                        ..
                    },
            } => {}
            _ => anyhow::bail!("expected UserIdSub::Create with rotate_owner only"),
        }

        let force_only = Cli::try_parse_from(["x0x", "user-id", "create", "--force"]);
        match force_only {
            Err(e) => assert_eq!(e.kind(), clap::error::ErrorKind::MissingRequiredArgument),
            Ok(_) => anyhow::bail!("--force must require --rotate-owner"),
        }
        Ok(())
    }
}
