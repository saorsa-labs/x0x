//! Daemon lifecycle commands, run as `x0xd service ...` and `x0xd admin ...`.
//!
//! The `x0x` CLI reaches them by running the sibling `x0xd` with argv and
//! reading its stdout, stderr and exit code
//! (`docs/x0xd-service-contract.md`). For one release, `x0x` without a
//! usable `x0xd` runs `instances`, `autostart --remove`, `doctor` and
//! `identity rebuild-revocation-store` from here in its own process.

pub mod admin;
pub(crate) mod cli_probes;
pub(crate) mod handover;
pub mod service;
pub(crate) mod supervisor;

use clap::{Parser, Subcommand};
use std::ffi::OsString;
use std::path::PathBuf;

/// Lifecycle subcommands of `x0xd`.
#[derive(Parser, Debug)]
#[command(
    name = "x0xd",
    bin_name = "x0xd",
    disable_version_flag = true,
    disable_help_subcommand = true
)]
struct LifecycleCli {
    #[command(subcommand)]
    command: Lifecycle,
}

#[derive(Subcommand, Debug, PartialEq)]
enum Lifecycle {
    /// Start, install, list and diagnose x0xd instances.
    /// `x0xd service --version` prints the contract probe line.
    Service {
        #[command(subcommand)]
        sub: ServiceCommand,
    },
    /// Offline operator commands.
    Admin {
        #[command(subcommand)]
        sub: AdminCommand,
    },
}

#[derive(Subcommand, Debug, PartialEq)]
enum ServiceCommand {
    /// Start the x0xd daemon.
    Start {
        /// Named instance.
        #[arg(long)]
        name: Option<String>,
        /// Path to config file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Run in foreground (default: background).
        #[arg(long)]
        foreground: bool,
    },
    /// Stop a running daemon.
    Stop {
        /// Named instance.
        #[arg(long)]
        name: Option<String>,
        /// Daemon API address override, `host:port` or a full URL.
        #[arg(long)]
        api: Option<String>,
        /// Unload an active autostart supervisor so the daemon stays stopped until next login.
        #[arg(long)]
        for_good: bool,
        /// Output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Restart the x0xd daemon.
    Restart {
        /// Named instance.
        #[arg(long)]
        name: Option<String>,
    },
    /// Configure daemon to start on boot (systemd, launchd or a Windows scheduled task).
    Autostart {
        /// Named instance.
        #[arg(long)]
        name: Option<String>,
        /// Run the daemon through the stable launcher installed next to
        /// x0xd (launchd only; opt-in).
        #[arg(long)]
        launcher: bool,
        /// The x0x CLI to record in the macOS plan anchor.
        #[arg(long)]
        cli: Option<PathBuf>,
    },
    /// Migrate existing hand-written launchd jobs to the supervised
    /// upgrade contract (ADR-0061).
    AutostartRepair {
        /// Move each existing x0xd job onto the stable launcher.
        #[arg(long)]
        launcher: bool,
        /// Print what would change and write nothing.
        #[arg(long)]
        dry_run: bool,
        /// The x0x CLI to record in the macOS plan anchor.
        #[arg(long)]
        cli: Option<PathBuf>,
    },
    /// Remove autostart configuration.
    AutostartRemove,
    /// List running daemon instances.
    Instances,
    /// Pre-flight diagnostics.
    Doctor {
        /// Explicit daemon data directory override.
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Named instance.
        #[arg(long)]
        name: Option<String>,
        /// Daemon API address override, `host:port` or a full URL.
        #[arg(long)]
        api: Option<String>,
        /// Output as JSON.
        #[arg(long)]
        json: bool,
        /// Print the wire requests instead of sending them.
        #[arg(long)]
        dump_request: bool,
        /// Write a redacted diagnostic bundle to this file; a bare
        /// --bundle writes ./x0x-doctor-bundle-<unix-secs>.json.
        #[arg(long, num_args = 0..=1)]
        bundle: Option<Option<PathBuf>>,
    },
}

#[derive(Subcommand, Debug, PartialEq)]
enum AdminCommand {
    /// Offline identity-store operations. Stop x0xd first.
    Identity {
        #[command(subcommand)]
        sub: AdminIdentityCommand,
    },
}

#[derive(Subcommand, Debug, PartialEq)]
enum AdminIdentityCommand {
    /// Validate a revocation file and install it in the identity directory.
    InstallRevocationStore {
        /// Named instance.
        #[arg(long)]
        name: Option<String>,
        /// Carrier to rebuild: `v1`, `v2`, or `v3`.
        #[arg(long)]
        carrier: String,
        /// Revocation file to validate and install.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Install a valid empty store. Requires `--confirm-empty`.
        #[arg(long)]
        empty: bool,
        /// Operator evidence that an empty set is complete.
        #[arg(long)]
        confirm_empty: bool,
    },
}

/// Run `x0xd service ...` or `x0xd admin ...` and return the process exit
/// code, or `None` when argv names neither.
pub fn run_if_requested() -> Option<i32> {
    let args: Vec<OsString> = std::env::args_os().collect();
    if !is_lifecycle_argv(&args) {
        return None;
    }
    Some(run(args))
}

fn is_lifecycle_argv(args: &[OsString]) -> bool {
    args.get(1)
        .is_some_and(|first| first == "service" || first == "admin")
}

fn run(args: Vec<OsString>) -> i32 {
    if args.len() == 3 && args[1] == "service" && args[2] == "--version" {
        println!(
            "{}",
            x0x_api::service_contract::version_line(crate::VERSION)
        );
        return 0;
    }
    let cli = match LifecycleCli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return err.exit_code();
        }
    };
    match crate::server::run_cli_runtime(move || execute(cli.command)) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            1
        }
    }
}

async fn execute(command: Lifecycle) -> i32 {
    #[cfg(unix)]
    reset_sigpipe_to_default();
    match dispatch(command).await {
        Ok(()) => 0,
        Err(e) => {
            let msg = format!("{e:#}");
            eprintln!("error: {msg}");
            if msg.contains("not running") {
                2
            } else {
                1
            }
        }
    }
}

/// Restore the default SIGPIPE disposition, as the `x0x` CLI does (#478),
/// so `x0x instances | head` ends quietly in this process too.
#[cfg(unix)]
fn reset_sigpipe_to_default() {
    // SAFETY: `signal(2)` only swaps the process-wide SIGPIPE disposition to
    // the kernel default; it touches no Rust-owned memory and runs once at
    // startup before any output is written.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

async fn dispatch(command: Lifecycle) -> anyhow::Result<()> {
    match command {
        Lifecycle::Service { sub } => match sub {
            ServiceCommand::Start {
                name,
                config,
                foreground,
            } => {
                #[cfg(windows)]
                let _ctrl_c = foreground.then(tokio::signal::windows::ctrl_c);
                service::start(name.as_deref(), config.as_deref(), foreground).await
            }
            ServiceCommand::Stop {
                name,
                api,
                for_good,
                json,
            } => service::stop(name.as_deref(), api.as_deref(), for_good, json).await,
            ServiceCommand::Restart { name } => service::restart(name.as_deref()).await,
            ServiceCommand::Autostart {
                name,
                launcher,
                cli,
            } => service::autostart(name.as_deref(), launcher, cli.as_deref()).await,
            ServiceCommand::AutostartRepair {
                launcher,
                dry_run,
                cli,
            } => service::autostart_repair(launcher, dry_run, cli.as_deref()).await,
            ServiceCommand::AutostartRemove => service::autostart_remove().await,
            ServiceCommand::Instances => service::instances().await,
            ServiceCommand::Doctor {
                data_dir,
                name,
                api,
                json,
                dump_request,
                bundle,
            } => {
                doctor(
                    data_dir.as_deref(),
                    name.as_deref(),
                    api.as_deref(),
                    json,
                    dump_request,
                    bundle.as_ref().map(|inner| inner.as_deref()),
                )
                .await
            }
        },
        Lifecycle::Admin {
            sub:
                AdminCommand::Identity {
                    sub:
                        AdminIdentityCommand::InstallRevocationStore {
                            name,
                            carrier,
                            from,
                            empty,
                            confirm_empty,
                        },
                },
        } => {
            admin::rebuild_revocation_store(
                name.as_deref(),
                &carrier,
                from.as_deref(),
                empty,
                confirm_empty,
            )
            .await
        }
    }
}

pub(crate) async fn doctor(
    data_dir_override: Option<&std::path::Path>,
    name: Option<&str>,
    api: Option<&str>,
    json: bool,
    dump_request: bool,
    bundle: Option<Option<&std::path::Path>>,
) -> anyhow::Result<()> {
    use crate::cli::{DaemonClient, OutputFormat};
    let format = if json {
        OutputFormat::Json
    } else {
        OutputFormat::Text
    };
    if dump_request {
        let client = DaemonClient::new_dump(api, format)?;
        return service::doctor(&client, bundle).await;
    }
    // Doctor must still emit its summary when an instance has no
    // api.port. Do not fall through to DaemonClient::new(?) — that
    // leaves --json with empty stdout. Keep the named-instance
    // boundary: never silently target the default daemon.
    //
    // The raw `--bundle` flag value (bare vs explicit) travels to
    // the lib (#1354): it resolves the path there; every target is
    // created fresh and never overwritten.
    match DaemonClient::new_with_data_dir(name, api, data_dir_override, format) {
        Ok(client) => service::doctor(&client, bundle).await,
        Err(err) if api.is_none() => {
            service::doctor_unreachable_with_data_dir(format, data_dir_override, name, &err, bundle)
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Lifecycle {
        LifecycleCli::try_parse_from(std::iter::once("x0xd").chain(args.iter().copied()))
            .unwrap_or_else(|e| panic!("{args:?}: {e}"))
            .command
    }

    #[test]
    fn lifecycle_argv_is_only_service_or_admin_first() {
        let argv = |args: &[&str]| -> Vec<OsString> {
            std::iter::once("x0xd")
                .chain(args.iter().copied())
                .map(OsString::from)
                .collect()
        };
        assert!(is_lifecycle_argv(&argv(&["service", "start"])));
        assert!(is_lifecycle_argv(&argv(&["admin"])));
        assert!(!is_lifecycle_argv(&argv(&[])));
        assert!(!is_lifecycle_argv(&argv(&["--name", "service"])));
        assert!(!is_lifecycle_argv(&argv(&["--config", "admin"])));
    }

    #[test]
    fn service_argv_parses_to_each_command() {
        assert_eq!(
            parse(&[
                "service",
                "start",
                "--name=alice",
                "--config=/etc/x0x/a.toml",
                "--foreground"
            ]),
            Lifecycle::Service {
                sub: ServiceCommand::Start {
                    name: Some("alice".into()),
                    config: Some("/etc/x0x/a.toml".into()),
                    foreground: true,
                }
            }
        );
        assert_eq!(
            parse(&["service", "stop", "--name=alice", "--for-good", "--json"]),
            Lifecycle::Service {
                sub: ServiceCommand::Stop {
                    name: Some("alice".into()),
                    api: None,
                    for_good: true,
                    json: true,
                }
            }
        );
        assert_eq!(
            parse(&["service", "restart", "--name=alice"]),
            Lifecycle::Service {
                sub: ServiceCommand::Restart {
                    name: Some("alice".into()),
                }
            }
        );
        assert_eq!(
            parse(&["service", "autostart", "--launcher", "--cli=/opt/x0x"]),
            Lifecycle::Service {
                sub: ServiceCommand::Autostart {
                    name: None,
                    launcher: true,
                    cli: Some("/opt/x0x".into()),
                }
            }
        );
        assert_eq!(
            parse(&["service", "autostart-repair", "--dry-run"]),
            Lifecycle::Service {
                sub: ServiceCommand::AutostartRepair {
                    launcher: false,
                    dry_run: true,
                    cli: None,
                }
            }
        );
        assert_eq!(
            parse(&["service", "autostart-remove"]),
            Lifecycle::Service {
                sub: ServiceCommand::AutostartRemove
            }
        );
        assert_eq!(
            parse(&["service", "instances"]),
            Lifecycle::Service {
                sub: ServiceCommand::Instances
            }
        );
    }

    #[test]
    fn doctor_bundle_keeps_its_three_forms() {
        let bundle = |args: &[&str]| match parse(args) {
            Lifecycle::Service {
                sub: ServiceCommand::Doctor { bundle, .. },
            } => bundle,
            other => panic!("{other:?}"),
        };
        assert_eq!(bundle(&["service", "doctor"]), None);
        assert_eq!(bundle(&["service", "doctor", "--bundle"]), Some(None));
        assert_eq!(
            bundle(&["service", "doctor", "--bundle=-b.json"]),
            Some(Some("-b.json".into()))
        );
        match parse(&["service", "doctor", "--data-dir=/tmp/custom-x0x"]) {
            Lifecycle::Service {
                sub: ServiceCommand::Doctor { data_dir, .. },
            } => assert_eq!(data_dir, Some(PathBuf::from("/tmp/custom-x0x"))),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn admin_argv_parses_install_revocation_store() {
        assert_eq!(
            parse(&[
                "admin",
                "identity",
                "install-revocation-store",
                "--name=alice",
                "--carrier=v3",
                "--empty",
                "--confirm-empty"
            ]),
            Lifecycle::Admin {
                sub: AdminCommand::Identity {
                    sub: AdminIdentityCommand::InstallRevocationStore {
                        name: Some("alice".into()),
                        carrier: "v3".into(),
                        from: None,
                        empty: true,
                        confirm_empty: true,
                    }
                }
            }
        );
    }

    #[test]
    fn unknown_service_command_is_a_usage_error() {
        let err = LifecycleCli::try_parse_from(["x0xd", "service", "bogus"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }
}
