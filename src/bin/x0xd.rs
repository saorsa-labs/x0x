//! x0xd — local agent daemon for the x0x gossip network.
//!
//! Runs a persistent x0x agent with a REST API for local control.
//! Designed to be started once and left running; external tools
//! (CLI, Fae, scripts) interact through the HTTP endpoints.
//!
//! ## Usage
//!
//! ```bash
//! x0xd                                  # default config
//! x0xd --config /path/to/config.toml    # custom config
//! x0xd --check                          # validate config and exit
//! x0xd --check-updates                  # report update availability and exit
//! x0xd --skip-update-check              # run daemon with self-update disabled
//! x0xd --name alice                     # run a named instance (separate identity)
//! x0xd --list                           # list running instances
//! x0xd service --help                   # lifecycle commands (docs/x0xd-service-contract.md)
//! ```

use anyhow::{Context, Result};
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
#[cfg(unix)]
#[path = "../upgrade/launcher/mod.rs"]
mod launcher;
#[path = "../upgrade/log_flush.rs"]
mod log_flush;

#[cfg(feature = "profile-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

// jemalloc as the daemon's global allocator, only in builds with
// `--features jemalloc`. Release builds enable it on Linux and macOS;
// Windows (MSVC) keeps the system allocator (#1172). Under glibc malloc,
// arenas keep freed pages; jemalloc returns them. The options in
// `x0x::allocator::JEMALLOC_CONF` reach jemalloc through the prefixed
// `_rjem_malloc_conf` symbol that `export_jemalloc_conf!` defines here.
#[cfg(all(
    feature = "jemalloc",
    not(feature = "profile-heap"),
    not(target_env = "msvc")
))]
#[global_allocator]
static ALLOC: x0x::allocator::GlobalJemalloc = x0x::allocator::GlobalJemalloc;

#[cfg(all(
    feature = "jemalloc",
    not(feature = "profile-heap"),
    not(target_env = "msvc")
))]
x0x::export_jemalloc_conf!();

use x0x::server::{DaemonConfig, InstanceName, ServeOptions};

/// The GUI idle timeout requested on the command line or, failing that, in
/// `X0X_GUI_IDLE_TIMEOUT_MINUTES`. Bounds are checked with the config value.
fn gui_idle_timeout_override(args: &[OsString]) -> Result<Option<u64>> {
    gui_idle_timeout_from(args, std::env::var_os("X0X_GUI_IDLE_TIMEOUT_MINUTES"))
}

fn gui_idle_timeout_from(args: &[OsString], env: Option<OsString>) -> Result<Option<u64>> {
    const FLAG: &str = "--gui-idle-timeout-minutes";
    let mut flag_value = None;
    for (index, arg) in args.iter().enumerate() {
        if arg == FLAG {
            let value = args
                .get(index + 1)
                .with_context(|| format!("{FLAG} requires a number of minutes"))?;
            flag_value = Some(value.clone());
            break;
        }
        if let Some(value) = arg
            .as_encoded_bytes()
            .strip_prefix(b"--gui-idle-timeout-minutes=")
        {
            let value = std::str::from_utf8(value)
                .with_context(|| format!("{FLAG} must be a whole number of minutes"))?;
            flag_value = Some(OsString::from(value));
            break;
        }
    }
    let (source, raw) = if let Some(value) = flag_value {
        (FLAG, value)
    } else if let Some(value) = env {
        ("X0X_GUI_IDLE_TIMEOUT_MINUTES", value)
    } else {
        return Ok(None);
    };
    let minutes = raw
        .to_str()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .with_context(|| format!("{source} must be a whole number of minutes"))?;
    Ok(Some(minutes))
}

fn apply_show_parked_env(config: &mut DaemonConfig, env: Option<&std::ffi::OsStr>) {
    if let Some(show_parked) = x0x::server::config::parse_show_parked_env(env) {
        config.show_parked = show_parked;
    }
}

/// First `--name value` or `--name=value` on `args`.
///
/// An empty value is the same error as a missing value. `x0xd` and the CLI
/// split check both accept these two spellings. argv is raw OS bytes, so a
/// non-UTF-8 name is refused here rather than panicking at collection (#1375).
fn cli_name_argument(args: &[OsString]) -> Result<Option<String>> {
    for (index, arg) in args.iter().enumerate() {
        let value = if arg == "--name" {
            args.get(index + 1)
                .context("--name requires an instance name")?
                .as_os_str()
        } else if let Some(value) = arg.as_encoded_bytes().strip_prefix(b"--name=") {
            // Match on bytes so a non-UTF-8 `--name=` value is refused, not
            // skipped as an unrelated argument.
            let value = std::str::from_utf8(value).context("--name value must be valid UTF-8")?;
            std::ffi::OsStr::new(value)
        } else {
            continue;
        };
        let value = value.to_str().context("--name value must be valid UTF-8")?;
        if value.is_empty() {
            anyhow::bail!("--name requires an instance name");
        }
        return Ok(Some(value.to_owned()));
    }
    Ok(None)
}

/// Resolve CLI/config precedence before deriving any instance-scoped ACL path.
///
/// A CLI name is already validated because it may be needed to locate the
/// named default config file. A config name is validated only when it wins,
/// so an invalid discarded config value cannot override a valid CLI name.
fn resolve_instance_startup(
    cli_name: Option<InstanceName>,
    config_name: Option<String>,
    connect_acl_override: Option<&Path>,
) -> Result<(Option<InstanceName>, Option<PathBuf>)> {
    let instance_name = match cli_name {
        Some(name) => Some(name),
        None => config_name.map(InstanceName::try_from).transpose()?,
    };
    let connect_acl_path = match (connect_acl_override, instance_name.as_ref()) {
        (Some(path), _) => Some(path.to_path_buf()),
        (None, Some(name)) => Some(x0x::connect::default_connect_acl_path_for(name)),
        (None, None) => None,
    };
    Ok((instance_name, connect_acl_path))
}

fn exit_status_for_error(err: &anyhow::Error) -> u8 {
    x0x::server::daemon_exit_status_for_error(err)
}

fn exit_code_for_error(err: &anyhow::Error) -> std::process::ExitCode {
    std::process::ExitCode::from(exit_status_for_error(err))
}

fn main() -> std::process::ExitCode {
    match run_main() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err:?}");
            exit_code_for_error(&err)
        }
    }
}

fn run_main() -> anyhow::Result<()> {
    if let Some(result) = x0x::upgrade::verification_probe::run_if_requested(x0x::VERSION) {
        return result;
    }
    if let Some(code) = x0x::lifecycle::run_if_requested() {
        std::process::exit(code);
    }
    #[cfg(unix)]
    launcher::candidate_boot(env!("CARGO_PKG_VERSION"))?;
    // #2083: the daemon runs on its own thread with an explicit stack, not
    // on the main thread, whose stack the platform sets (1 MiB on Windows).
    x0x::server::run_daemon_runtime(run_daemon)
}

async fn run_daemon() -> anyhow::Result<()> {
    // argv is not guaranteed UTF-8; args_os() keeps the raw OS bytes, so a
    // non-UTF-8 argument is refused by the flag that consumes it instead of
    // panicking at collection, before logging exists (#1375).
    let args: Vec<OsString> = std::env::args_os().collect();

    // Handle --version and --help before anything else
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("x0xd {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("x0xd {} — x0x agent daemon", env!("CARGO_PKG_VERSION"));
        println!();
        println!("USAGE:");
        println!("    x0xd [OPTIONS]");
        println!();
        println!("OPTIONS:");
        println!("    --config <PATH>                 Path to config file (TOML)");
        println!("    --name <NAME>                   Instance name for multi-instance support");
        println!("    --api-port <PORT>               Override API server port");
        println!(
            "    --gui-idle-timeout-minutes <MIN> End a GUI session after MIN idle minutes (1-1440, default 60; env X0X_GUI_IDLE_TIMEOUT_MINUTES)"
        );
        println!(
            "    --no-hard-coded-bootstrap       Skip embedded bootstrap peers (config peers kept)"
        );
        println!(
            "    --relay                         Be a relay node: Full participation + capability advertisement (ADR-0034); the advert is informational only and grants no hint eligibility (#1112)"
        );
        println!("    --disable-peer-cache            Do not load or save cached peers");
        println!("    --exec-acl <PATH>               Override default exec ACL path");
        println!("    --connect-acl <PATH>            Override default connect ACL path");
        println!("    --check                         Check configuration and exit");
        println!("    --check-updates       Check for updates and exit");
        println!("    --skip-update-check   Disable self-update for this process");
        println!("    --doctor              Run diagnostics");
        println!("    --version, -V         Print version and exit");
        println!("    --help, -h            Print this help and exit");
        return Ok(());
    }

    // Private handoff-helper mode (#261): `x0xd --upgrade-handoff <file>` is
    // spawned detached by a daemon that just swapped its binary. It must run
    // BEFORE any config load, logging init, or daemon startup: the helper
    // joins no gossip, binds nothing, and takes no instance lock — it only
    // shepherds the swap-to-restart transaction (see src/upgrade/restart.rs).
    if let Some(idx) = args.iter().position(|a| a == "--upgrade-handoff") {
        let path = args
            .get(idx + 1)
            .context("--upgrade-handoff requires a path argument")?;
        let exit_code = x0x::upgrade::restart::run_upgrade_handoff(Path::new(path));
        std::process::exit(exit_code);
    }

    let config_path = if let Some(idx) = args.iter().position(|a| a == "--config") {
        Some(
            args.get(idx + 1)
                .context("--config requires a path argument")?
                .clone(),
        )
    } else {
        None
    };

    let exec_acl_override = if let Some(idx) = args.iter().position(|a| a == "--exec-acl") {
        Some(PathBuf::from(
            args.get(idx + 1)
                .context("--exec-acl requires a path argument")?
                .clone(),
        ))
    } else {
        None
    };
    let exec_acl_load_mode = if exec_acl_override.is_some() {
        x0x::exec::LoadMode::ExplicitPath
    } else {
        x0x::exec::LoadMode::DefaultPath
    };

    let connect_acl_override = if let Some(idx) = args.iter().position(|a| a == "--connect-acl") {
        Some(PathBuf::from(
            args.get(idx + 1)
                .context("--connect-acl requires a path argument")?
                .clone(),
        ))
    } else {
        None
    };
    let connect_acl_load_mode = if connect_acl_override.is_some() {
        x0x::connect::LoadMode::ExplicitPath
    } else {
        x0x::connect::LoadMode::DefaultPath
    };

    let check_only = args.iter().any(|a| a == "--check");
    let check_updates_only = args.iter().any(|a| a == "--check-updates");
    let skip_update_check = args.iter().any(|a| a == "--skip-update-check");
    let doctor_mode = args.iter().any(|arg| arg == "doctor" || arg == "--doctor");
    let no_hard_coded_bootstrap = args.iter().any(|a| a == "--no-hard-coded-bootstrap");
    let legacy_no_bootstrap = args.iter().any(|a| a == "--no-bootstrap");
    if legacy_no_bootstrap {
        eprintln!("warning: --no-bootstrap is deprecated; use --no-hard-coded-bootstrap");
    }
    let disable_configured_bootstrap = no_hard_coded_bootstrap || legacy_no_bootstrap;

    // X0X-0062 reviewer P2 #2: `--no-port-mapping` lets operators disable
    // ant-quic's best-effort UPnP IGD on networks without IGD support or
    // where operator policy forbids unsolicited router port mappings. This
    // overrides the daemon config's `port_mapping_enabled` field.
    let cli_no_port_mapping = args.iter().any(|a| a == "--no-port-mapping");
    let cli_disable_peer_cache = args.iter().any(|a| a == "--disable-peer-cache");
    let cli_relay = args.iter().any(|a| a == "--relay");

    // Parse --api-port for overriding the API server port
    let api_port_override = if let Some(idx) = args.iter().position(|a| a == "--api-port") {
        let port_str = args
            .get(idx + 1)
            .context("--api-port requires a port number")?;
        let port: u16 = port_str
            .to_str()
            .context("--api-port value must be valid UTF-8")?
            .parse()
            .context("--api-port value must be a valid port number (0-65535)")?;
        Some(port)
    } else {
        None
    };

    let gui_idle_override = gui_idle_timeout_override(&args)?;

    // Parse and validate --name before using it to locate a named config file.
    // `--name alice` and `--name=alice` are the same flag.
    let cli_instance_name = match cli_name_argument(&args)? {
        Some(name) => Some(InstanceName::try_from(name)?),
        None => None,
    };

    // Handle --list: discover running instances and exit
    if args.iter().any(|a| a == "--list") {
        x0x::server::list_instances().await?;
        return Ok(());
    }

    #[cfg(feature = "profile-heap")]
    eprintln!("dhat is the global allocator, not jemalloc: do not measure RSS with this build");

    // dhat heap profiler. Each daemon writes its own file so multi-daemon
    // runs don't overwrite each other's dump. Set DHAT_OUT_DIR to override.
    // dhat's own exit path collects argv with std::env::args(), which panics
    // on a non-UTF-8 argument. Some flags (`--config`) accept raw OS bytes,
    // so the profiler runs only when every argument is UTF-8; otherwise that
    // panic would hide the daemon's own exit error (#1375).
    #[cfg(feature = "profile-heap")]
    let _dhat_profiler = if args.iter().all(|a| a.to_str().is_some()) {
        let dir = std::env::var("DHAT_OUT_DIR").unwrap_or_else(|_| ".".to_string());
        let path = format!("{}/dhat-heap-{}.json", dir, std::process::id());
        eprintln!("dhat: writing heap dump to {} on exit", path);
        Some(dhat::Profiler::builder().file_name(&path).build())
    } else {
        eprintln!("dhat: heap profiler off, an argument is not UTF-8");
        None
    };

    // Whether a config file was actually loaded (explicit `--config`, or the
    // instance's default path). A named instance with a file must declare its
    // plane (David, 2026-09-29); one with no file keeps unset = prod.
    // `[gui_show]` reload follows this same path, including the default file
    // when startup loaded it without `--config`.
    let default_config_path =
        x0x::server::config::default_config_path_for(cli_instance_name.as_ref());
    let loaded_config_path =
        x0x::gui::startup_config_path(config_path.as_deref().map(Path::new), &default_config_path);
    let config_file_loaded = loaded_config_path.is_some();
    let (mut config, mut config_findings, explicit_api_address, explicit_bind_address) =
        match loaded_config_path.as_ref() {
            Some(path) => {
                let (cfg, findings, explicit) = load_config_with_explicit_ports(path).await?;
                (cfg, findings, explicit.api_address, explicit.bind_address)
            }
            None => (DaemonConfig::default(), Vec::new(), false, false),
        };
    apply_show_parked_env(&mut config, std::env::var_os("X0X_SHOW_PARKED").as_deref());

    let (instance_name, effective_connect_acl_path) = resolve_instance_startup(
        cli_instance_name,
        config.instance_name.clone(),
        connect_acl_override.as_deref(),
    )?;

    // A named instance whose config file sets no top-level `network_id` would
    // silently join the prod plane: refuse (the operator-authored case where
    // the testnet ran on prod). Without any config file, keep unset = prod
    // (install.sh / `x0x daemon start --name` write none) and only warn below.
    if let Some(name) = instance_name.as_ref() {
        if x0x::server::config::named_instance_refuses_startup(
            config_file_loaded,
            config.network_id.as_deref(),
        ) {
            anyhow::bail!(x0x::server::config::named_instance_missing_network_id(
                name.as_str()
            ));
        }
    }

    // Apply instance-scoped defaults for data_dir and api_address when --name
    // is active but the config didn't explicitly set instance-scoped values.
    // The launcher derives data_dir the same way
    // (`src/upgrade/launcher/daemon_root.rs`, `tests/launcher_data_dir_parity.rs`).
    if let Some(ref name) = instance_name {
        let default_data_dir = x0x::server::default_data_dir();
        if config.data_dir == default_data_dir {
            config.data_dir = x0x::server::default_data_dir_for_instance(Some(name.as_str()));
        }
        if config.api_address == x0x::server::default_api_address() {
            config.api_address = SocketAddr::from(([127, 0, 0, 1], 0));
        }
        // Use ephemeral QUIC port for named instances to avoid conflicts
        // when running multiple instances on the same machine. Keep the
        // family at `[::]` (IPv6 unspecified, dual-stack) so both IPv4
        // and IPv6 inbound reach the daemon — otherwise IPv6-only peers
        // on the same machine can't connect and `external_addrs` is
        // IPv4-only on multi-family hosts.
        if config.bind_address == x0x::server::default_bind_address() {
            config.bind_address = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0));
        }
        config.instance_name = Some(name.as_str().to_owned());
    }

    // CLI --api-port overrides config (applied after instance defaults)
    if let Some(port) = api_port_override {
        config.api_address.set_port(port);
    }

    if let Some(minutes) = gui_idle_override {
        config.gui_idle_timeout_minutes = minutes;
    }
    x0x::server::gui_idle_timeout(config.gui_idle_timeout_minutes)
        .map_err(|e| anyhow::anyhow!("invalid config: {e}"))?;

    // CLI --no-hard-coded-bootstrap clears the *embedded* global bootstrap
    // network only. When the config file explicitly set `bootstrap_peers`
    // (Some), the operator's list is honored verbatim; when the value came
    // from the embedded default (None), flip it to an explicit empty list so
    // no seed peers are dialed. See DaemonConfig::resolved_bootstrap_peers.
    if disable_configured_bootstrap && config.bootstrap_peers.is_none() {
        config.bootstrap_peers = Some(Vec::new());
    }

    if let Some(warning) = config.gossip.normalize_egress_budget() {
        eprintln!("Warning: {warning}");
    }

    for warning in config.gossip.deprecation_warnings() {
        eprintln!("Warning: {warning}");
    }

    config
        .gossip
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid gossip config: {e}"))?;

    // Held for the rest of `main` (issue #600): dropping the guard stops the
    // non-blocking stdout writer thread and silently discards every later log
    // line. Named (not `_`) so it is not dropped at the end of this statement.
    let _log_guard = init_logging(&config.log_level, &config.log_format, &config.data_dir)?;
    // N7: config findings are emitted only now, once a subscriber exists.
    // Before this they were logged inside `load_config`, ahead of
    // `init_logging`, and so were silently dropped.
    if let Some(name) = instance_name.as_ref() {
        if let Some(warning) = x0x::server::config::named_instance_plane_warning(
            name.as_str(),
            config.network_id.as_deref(),
        ) {
            config_findings.push(warning);
        }
    }
    for finding in &config_findings {
        tracing::warn!(target: "x0x::startup", "{finding}");
    }

    let exec_policy = x0x::exec::load_exec_policy(exec_acl_override.as_deref(), exec_acl_load_mode)
        .await
        .context("failed to load exec ACL")?;

    let connect_policy = x0x::connect::load_connect_policy(
        effective_connect_acl_path.as_deref(),
        connect_acl_load_mode,
    )
    .await
    .context("failed to load connect ACL")?;
    tracing::info!(
        target: "x0x::startup",
        path = %effective_connect_acl_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| x0x::connect::default_connect_acl_path().display().to_string()),
        explicit = connect_acl_override.is_some(),
        "Resolved connect-ACL policy path"
    );

    if doctor_mode {
        return run_doctor(&config).await;
    }

    if check_only {
        // N7: `--check` fails on any config finding, so an operator sees the
        // drift. Startup itself only warns on these (a stray key must not
        // stop a live daemon after a self-update); misplaced plane keys were
        // already refused in `load_config`.
        if !config_findings.is_empty() {
            for finding in &config_findings {
                println!("FINDING  {finding}");
            }
            anyhow::bail!(
                "configuration has {} finding(s); see FINDING lines above",
                config_findings.len()
            );
        }
        println!("Configuration is valid");
        println!("{:#?}", config);
        println!("Exec ACL summary: {:#?}", exec_policy.summary());
        println!("Connect ACL summary: {:#?}", connect_policy.summary());
        return Ok(());
    }

    // `--check-updates` is a print-and-exit mode: run the update check, report,
    // and return without serving (matches pre-extraction behaviour).
    if check_updates_only {
        return x0x::server::run_update_check_and_report(&config, skip_update_check).await;
    }

    x0x::upgrade::restart::cleanup_stale_same_version_handoff(
        &config.data_dir,
        env!("CARGO_PKG_VERSION"),
    );

    // Phase 2 (Issue #110): start the server via the library handle. The daemon
    // opts in to configured self-update unless this invocation supplied the
    // process-scoped skip flag, and owns Ctrl-C itself — the library must not
    // steal the host's signal.
    //
    // Register SIGTERM before `serve_with_options` can accept HTTP. `/health`
    // returns as soon as the server is listening, and a supervisor can signal
    // in that window. The stream is installed here and moved into the watcher
    // below. A registration failure stops startup before readiness. A coverage
    // failure showed a raw signal-15 exit and did not record this order;
    // `X0X_CHILD_DIAGNOSTICS` records it for the isolated test.
    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("failed to install SIGTERM handler")?;
    #[cfg(unix)]
    x0x::server::record_startup_diagnostic("sigterm stream registered");
    let self_update_enabled = config.update_enabled();
    let is_default_instance = instance_name.is_none();
    let options = ServeOptions {
        skip_update_check,
        cli_no_port_mapping,
        cli_disable_peer_cache,
        cli_relay,
        instance_name: instance_name.map(InstanceName::into_string),
        exec_policy,
        connect_policy,
        self_update_enabled,
        daemon_config_path: loaded_config_path.clone(),
        // Stop does not write this file. Reload reads the config startup
        // loaded, or this default path when startup loaded no file.
        gui_show_write_path: Some(loaded_config_path.unwrap_or(default_config_path)),
        fallback_default_api_port: is_default_instance
            && !explicit_api_address
            && api_port_override.is_none(),
        fallback_default_bind_port: is_default_instance && !explicit_bind_address,
    };
    let handle = x0x::server::serve_with_options(config, options).await?;

    // Own Ctrl-C in the binary: a detached watcher cancels the server's
    // shutdown token on signal, while the main path awaits run-to-completion.
    // The `/shutdown` HTTP path drives the same exit. The library never installs
    // a Ctrl-C handler itself — that signal belongs to the host process.
    let cancel = handle.cancellation_token();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            cancel.cancel();
        }
    });
    // SIGTERM (what systemd/launchd send on stop/restart) must drive the same
    // graceful exit as Ctrl-C: the shutdown path closes connections and
    // flushes the bootstrap peer cache so learned peers survive restart.
    // The stream was registered before the server started; this watcher only
    // waits on it.
    #[cfg(unix)]
    {
        let cancel = handle.cancellation_token();
        tokio::spawn(async move {
            if sigterm.recv().await.is_some() {
                cancel.cancel();
            }
        });
    }
    // ADR-0070 §3: SIGHUP re-reads the connect/exec ACL floors and API
    // overlays. A rejected reload keeps the last good ACL (the reason is
    // logged and surfaced in /diagnostics/connect and /diagnostics/exec).
    #[cfg(unix)]
    {
        let acl_reload = handle.acl_reload_trigger();
        tokio::spawn(async move {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
                Ok(mut sighup) => {
                    while sighup.recv().await.is_some() {
                        match acl_reload.reload().await {
                            Ok(()) => tracing::info!("SIGHUP: ACL reload applied"),
                            Err(e) => tracing::warn!("SIGHUP: {e}"),
                        }
                    }
                }
                Err(e) => tracing::warn!("failed to install SIGHUP handler: {e}"),
            }
        });
    }

    // #368/#371: bounded shutdown. saorsa-gossip 0.5.71's IHAVE flusher is a
    // detached loop with no shutdown handle; once the node is torn down its
    // sends fail ("node not initialized") but the flusher keeps iterating —
    // observed as a 100%-CPU, allocation-growing livelock that prevented
    // SIGTERM exit for 13+ minutes. Graceful teardown still gets its window
    // (peer-cache flush, connection closes); past the deadline the daemon
    // exits so the operator-visible contract holds: x0xd terminates within
    // SHUTDOWN_EXIT_DEADLINE of the first shutdown signal.
    //
    // #371: the watchdog is deliberately an ordinary OS thread, not a tokio
    // task. Measured on an --all-features build, once the post-shutdown tail
    // blocked the block_on thread (heap-profiler finalization), every tokio
    // timer in the process stopped firing: the previous tokio-task watchdog
    // armed on cancellation but never went off, and SIGTERM→exit ran 6.8–8.4 s
    // past the 5 s contract with no forced-exit marker. A std thread with
    // plain sleeps keeps time no matter what state the async runtime — or any
    // blocking teardown join — is in.
    const SHUTDOWN_EXIT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
    {
        let cancel = handle.cancellation_token();
        let spawn_result = std::thread::Builder::new()
            .name("x0xd-exit-watchdog".to_string())
            .spawn(move || {
                // Poll the token: arming must not depend on the async
                // runtime either. 50 ms cadence bounds detection latency.
                while !cancel.is_cancelled() {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                std::thread::sleep(SHUTDOWN_EXIT_DEADLINE);
                eprintln!(
                    "x0xd: graceful shutdown exceeded {SHUTDOWN_EXIT_DEADLINE:?}; forcing exit"
                );
                // _exit, not process::exit: exit() runs std's rt cleanup,
                // which deallocates through the global allocator — and under
                // the dhat profiling allocator that lock is held by the very
                // teardown overrunning the deadline, so exit() itself blocks
                // and the bound is missed (#371). _exit skips all cleanup;
                // the eprintln above is an unbuffered write and the graceful
                // path has already flushed by the time the deadline expires.
                // Exit code 0 preserves the "clean stop" contract (#261/#363).
                unsafe { libc::_exit(0) };
            });
        if let Err(e) = spawn_result {
            // Best-effort by construction (same stance as the API watchdog):
            // a failed thread spawn must not take the daemon down.
            tracing::warn!("failed to spawn shutdown-exit watchdog thread: {e}");
        }
    }
    handle.wait().await
}

async fn run_doctor(config: &DaemonConfig) -> Result<()> {
    let mut warnings = 0usize;
    let mut failures = 0usize;

    let print_pass = |msg: &str| println!("PASS  {msg}");
    let mut print_warn = |msg: &str| {
        warnings += 1;
        println!("WARN  {msg}");
    };
    let mut print_fail = |msg: &str| {
        failures += 1;
        println!("FAIL  {msg}");
    };

    println!("x0xd doctor");
    println!("-----------");

    // Binary location
    match std::env::current_exe() {
        Ok(path) => print_pass(&format!("binary: {}", path.display())),
        Err(err) => print_warn(&format!("could not determine binary path: {err}")),
    }

    // PATH check
    let in_path = std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|p| p.join("x0xd").exists()))
        .unwrap_or(false);
    if in_path {
        print_pass("x0xd found on PATH");
    } else {
        print_warn("x0xd not found on PATH");
    }

    print_pass("configuration loaded");
    print_pass(&format!(
        "GUI session idle timeout: {} min",
        config.gui_idle_timeout_minutes
    ));

    // Probe daemon endpoints
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .context("failed to build HTTP client")?;

    let base = format!("http://{}", config.api_address);
    let mut daemon_reachable = false;

    match client.get(format!("{base}/health")).send().await {
        Ok(resp) if resp.status().is_success() => {
            daemon_reachable = true;
            print_pass(&format!("daemon reachable at {}", config.api_address));
            match resp.json::<serde_json::Value>().await {
                Ok(body) if body.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                    print_pass("/health ok=true");
                }
                Ok(body) => print_warn(&format!("/health unexpected payload: {body}")),
                Err(err) => print_warn(&format!("/health invalid JSON: {err}")),
            }
        }
        Ok(resp) => print_warn(&format!("/health HTTP {}", resp.status())),
        Err(err) => print_warn(&format!(
            "daemon not reachable at {}: {err}",
            config.api_address
        )),
    }

    if daemon_reachable {
        // /agent check
        if let Ok(resp) = client.get(format!("{base}/agent")).send().await {
            if resp.status().is_success() {
                if let Ok(body) = resp.json::<serde_json::Value>().await {
                    let has_id = body
                        .get("agent_id")
                        .and_then(|v| v.as_str())
                        .is_some_and(|v| !v.is_empty());
                    if has_id {
                        print_pass("/agent returned agent_id");
                    } else {
                        print_warn("/agent response missing agent_id");
                    }
                }
            }
        }

        // /status check
        if let Ok(resp) = client.get(format!("{base}/status")).send().await {
            if resp.status().is_success() {
                if let Ok(body) = resp.json::<serde_json::Value>().await {
                    let state = body
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    print_pass(&format!("/status connectivity: {state}"));
                }
            }
        }

        // ADR-0011 §4: full-tunnel-VPN / constrained-MTU environment check.
        if let Ok(resp) = client
            .get(format!("{base}/diagnostics/connectivity"))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(body) = resp.json::<serde_json::Value>().await {
                    match body.get("transport_environment") {
                        Some(env)
                            if env.get("degraded").and_then(|v| v.as_bool()) == Some(true) =>
                        {
                            let guidance = env
                                .get("guidance")
                                .and_then(|v| v.as_str())
                                .unwrap_or("transport path is degraded");
                            print_warn(&format!("transport environment degraded: {guidance}"));
                            if let Some(reasons) = env.get("reasons").and_then(|v| v.as_array()) {
                                for reason in reasons.iter().filter_map(|r| r.as_str()) {
                                    println!("        • {reason}");
                                }
                            }
                        }
                        Some(_) => print_pass("transport environment: healthy"),
                        None => {}
                    }
                }
            }
        }
    } else {
        // Check if port is free (daemon not running) or blocked (conflict)
        match tokio::net::TcpListener::bind(config.api_address).await {
            Ok(listener) => {
                drop(listener);
                print_warn(&format!(
                    "daemon not running (port {} is free)",
                    config.api_address.port()
                ));
            }
            Err(err) => {
                print_fail(&format!(
                    "port {} in use by another process: {err}",
                    config.api_address.port()
                ));
            }
        }
    }

    println!("-----------");
    if failures > 0 {
        println!("FAIL  {failures} failure(s), {warnings} warning(s)");
        anyhow::bail!("doctor detected failures")
    } else if warnings > 0 {
        println!("WARN  {warnings} warning(s)");
        Ok(())
    } else {
        println!("PASS  all checks passed");
        Ok(())
    }
}

/// Load configuration from TOML file.
///
/// Returns the config and its non-fatal findings as warning lines, which the
/// caller emits once logging is initialised (N7). A plane-isolation key
/// (`network_id`, `mdns_enabled`) below the top level is fatal here.
/// The path is raw OS bytes end to end: an explicit `--config` value that is
/// not UTF-8 names the file it names, never a silent fallback to the system
/// config (#1375). Only the file *contents* must be UTF-8 TOML.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ExplicitPortKeys {
    api_address: bool,
    bind_address: bool,
}

fn explicit_port_keys(content: &str) -> ExplicitPortKeys {
    let root = toml::from_str::<toml::Table>(content).unwrap_or_default();
    ExplicitPortKeys {
        api_address: root.contains_key("api_address"),
        bind_address: root.contains_key("bind_address"),
    }
}

#[cfg(test)]
async fn load_config(path: &Path) -> Result<(DaemonConfig, Vec<String>)> {
    let (config, warnings, _) = load_config_with_explicit_ports(path).await?;
    Ok((config, warnings))
}

async fn load_config_with_explicit_ports(
    path: &Path,
) -> Result<(DaemonConfig, Vec<String>, ExplicitPortKeys)> {
    let content = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("failed to read config file: {}", path.display()))?;
    let explicit = explicit_port_keys(&content);
    // Issue #385 / N7: name every key the schema drops (any depth) instead
    // of letting it vanish into a default. Only plane-isolation keys are
    // fatal: an ignored `network_id` joins the prod plane. Every other
    // dropped or misplaced key stays warn-only (0.35.1 ruling), because live
    // prod configs carry stray keys and rejecting them would stop the
    // daemon after a self-update.
    let (config, findings) = x0x::server::config::analyze(&content)
        .with_context(|| format!("failed to parse config file: {}", path.display()))?;
    if let Some(message) = findings.plane_error() {
        anyhow::bail!("{message} (config file: {})", path.display());
    }
    // ADR-0064 §1b: an out-of-range enforcement value changes security
    // behaviour (a 0-day grace would refuse every recorded-capable
    // authority's absent-mandate event immediately), so unlike unknown
    // keys — warn-only — this refuses startup.
    config
        .evidence
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid evidence configuration: {e}"))?;
    if let Err(message) = config.groups.validate() {
        anyhow::bail!("invalid [groups] configuration: {message}");
    }
    if let Err(message) = config.network.validate() {
        anyhow::bail!("invalid [network] configuration: {message}");
    }
    // ADR 0116 §1 (ruling Q9): the `[history]` recording and retention rules
    // are validated here whether or not history is enabled, so a bad rule
    // refuses startup. Unknown keys elsewhere stay warn-only; an unknown key
    // inside a new rule object already failed the parse above.
    config
        .history
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid [history] configuration: {e}"))?;
    // ADR-0074 §3: non-loopback SOCKS binds are a hard refuse at load time.
    config
        .socks
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid [socks] configuration: {e}"))?;
    config
        .plugins
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid [plugins] configuration: {e}"))?;
    let resolved_network_id = config.resolved_network_id();
    x0x::server::validate_plane_admission_config(&config, resolved_network_id.as_deref())
        .map_err(|e| anyhow::anyhow!("{e} (config file: {})", path.display()))?;
    Ok((config, findings.warning_lines(), explicit))
}

/// Whether the stdout log layer emits ANSI colour codes.
///
/// #1036: colour the stdout log only for an interactive terminal, and never
/// when `NO_COLOR` is set (<https://no-color.org/>).
fn log_ansi_enabled(stdout_is_terminal: bool, no_color: bool) -> bool {
    stdout_is_terminal && !no_color
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LogSinkSelection {
    Explicit(PathBuf),
    Default(PathBuf),
    StdoutOnly,
}

impl LogSinkSelection {
    fn kind(&self) -> &'static str {
        match self {
            Self::Explicit(_) => "explicit",
            Self::Default(_) => "default",
            Self::StdoutOnly => "stdout",
        }
    }

    fn dir(&self) -> Option<&Path> {
        match self {
            Self::Explicit(dir) | Self::Default(dir) => Some(dir.as_path()),
            Self::StdoutOnly => None,
        }
    }
}

fn resolve_log_sink(
    explicit_log_dir: Option<&std::ffi::OsStr>,
    data_dir: &Path,
    stdout_is_null: bool,
    legacy_log_stdout: bool,
    journal_stream_set: bool,
) -> LogSinkSelection {
    if let Some(dir) = explicit_log_dir.filter(|v| !v.is_empty()) {
        return LogSinkSelection::Explicit(PathBuf::from(dir));
    }
    if (stdout_is_null || legacy_log_stdout) && !journal_stream_set {
        return LogSinkSelection::Default(data_dir.join("logs"));
    }
    LogSinkSelection::StdoutOnly
}

#[cfg(unix)]
fn open_log_dir_parent(dir: &Path) -> Option<std::fs::File> {
    match std::fs::File::open(dir) {
        Ok(parent) => Some(parent),
        Err(error) => {
            eprintln!(
                "x0xd: log directory {} open warning: {error}",
                dir.display()
            );
            None
        }
    }
}

fn open_file_sink(
    selection: &LogSinkSelection,
    rotate_bytes: u64,
) -> std::io::Result<Option<(PathBuf, log_flush::LogWriter, log_flush::LogGuard)>> {
    match selection {
        LogSinkSelection::StdoutOnly => Ok(None),
        LogSinkSelection::Explicit(dir) => {
            #[cfg(unix)]
            log_flush::prepare_log_dir(
                dir,
                |path| std::fs::File::open(path)?.sync_all(),
                |path, error| {
                    eprintln!(
                        "x0xd: log directory {} sync warning: {error}",
                        path.display()
                    );
                },
            )?;
            #[cfg(not(unix))]
            std::fs::create_dir_all(dir)?;
            let path = dir.join(format!("x0xd-{}.log", std::process::id()));
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)?;
            #[cfg(unix)]
            let parent = open_log_dir_parent(dir);
            #[cfg(not(unix))]
            let parent = None;
            let (writer, guard) = log_flush::acknowledged_file(file, parent)?;
            Ok(Some((path, writer, guard)))
        }
        LogSinkSelection::Default(dir) => {
            #[cfg(unix)]
            log_flush::prepare_private_log_dir(
                dir,
                |path| std::fs::File::open(path)?.sync_all(),
                |path, error| {
                    eprintln!(
                        "x0xd: log directory {} sync warning: {error}",
                        path.display()
                    );
                },
            )?;
            #[cfg(not(unix))]
            std::fs::create_dir_all(dir)?;
            let path = dir.join(log_flush::DEFAULT_LOG_FILE_NAME);
            let file = log_flush::open_default_log_file(&path)?;
            #[cfg(unix)]
            let parent = open_log_dir_parent(dir);
            #[cfg(not(unix))]
            let parent = None;
            let (writer, guard) =
                log_flush::acknowledged_rotating_file(path.clone(), file, parent, rotate_bytes)?;
            Ok(Some((path, writer, guard)))
        }
    }
}

/// Initialize structured logging.
///
/// Filter resolution order:
/// 1. `RUST_LOG` env var if set (supports targets like `ant_quic=debug,x0x=info`)
/// 2. Falls back to `log_flush::default_filter_directive` for the `log_level` config value
///
/// The effective filter string is logged at startup so operators can verify
/// what ended up active.
///
/// Keep the returned guards alive until the process stops accepting logs.
fn init_logging(level: &str, format: &str, data_dir: &Path) -> Result<Vec<log_flush::LogGuard>> {
    use tracing_subscriber::EnvFilter;

    let fallback_directive = log_flush::default_filter_directive(level);

    let (filter, source) = match std::env::var("RUST_LOG") {
        Ok(val) if !val.trim().is_empty() => match EnvFilter::try_new(&val) {
            Ok(f) => (f, format!("RUST_LOG={val}")),
            Err(e) => (
                EnvFilter::new(&fallback_directive),
                format!("RUST_LOG invalid ({e}), falling back to {fallback_directive}"),
            ),
        },
        _ => (
            EnvFilter::new(&fallback_directive),
            format!("config log_level={fallback_directive}"),
        ),
    };

    let stdout_is_terminal = std::io::IsTerminal::is_terminal(&std::io::stdout());
    // `X0X_LOG_DIR` = opt-in per-daemon log file. When set and writable, the
    // subscriber appends structured lines to `<dir>/x0xd-<pid>.log` in addition
    // to stdout (unless stdout is the legacy log file). Format (json vs pretty)
    // follows the same `format` arg; this is the drop-detection substrate
    // required by e2e_full_audit/e2e_stress.
    let explicit_log_dir = std::env::var_os("X0X_LOG_DIR");
    // Autostart plists from v0.69.0 and older send stdout to this file, which
    // launchd never rotates (#2895).
    let legacy_log_stdout = log_flush::stdout_matches_file(&data_dir.join("x0xd.log"));
    let sink_selection = resolve_log_sink(
        explicit_log_dir.as_deref(),
        data_dir,
        log_flush::stdout_is_null_device(),
        legacy_log_stdout,
        log_flush::journal_stream_active(),
    );
    let sink_kind = sink_selection.kind();

    let (stdout_writer, stdout_guard) = log_flush::acknowledged(std::io::stdout())?;
    let mut guards = vec![stdout_guard];
    let file_writer = match open_file_sink(&sink_selection, log_flush::DEFAULT_ROTATE_BYTES) {
        Ok(Some((path, writer, guard))) => {
            guards.push(guard);
            Some((path, writer))
        }
        Ok(None) => None,
        Err(error) => {
            stdout_writer.record_setup_error(&error);
            if let Some(dir) = sink_selection.dir() {
                eprintln!("x0xd: log sink {} setup failed: {error}", dir.display());
            }
            None
        }
    };

    let stdout_replaced = legacy_log_stdout && file_writer.is_some();
    let stdout_writer = (!stdout_replaced).then_some(stdout_writer);
    let writers = stdout_writer
        .iter()
        .chain(file_writer.iter().map(|(_, writer)| writer))
        .cloned()
        .collect();

    let file_path_for_log = file_writer.as_ref().map(|(p, _)| p.display().to_string());

    // Events go to stdout and, when configured, to the file sink. If stdout is
    // the legacy log file, an open file sink replaces it.
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    // Issue #600: the stdout sink is NON-BLOCKING. Writing straight to
    // `std::io::stdout` makes every `warn!` a synchronous `write(2)` under the
    // process-wide stdout lock — from tokio workers, and under a gossip storm
    // that is tens of thousands of serialised syscalls competing with the very
    // tasks that must stay responsive for the API watchdog's `/health` probe.
    // The acknowledged writer sends formatted lines to a dedicated thread.
    // #1036: ANSI colour codes only when stdout is an interactive terminal.
    // Under systemd/journald (and in log files) escape sequences are noise
    // that inflates syslog and breaks grep.
    let stdout_ansi = log_ansi_enabled(stdout_is_terminal, std::env::var_os("NO_COLOR").is_some());

    let stdout_layer = stdout_writer.map(
        |writer| -> Box<dyn tracing_subscriber::Layer<_> + Send + Sync + 'static> {
            if format == "json" {
                Box::new(
                    tracing_subscriber::fmt::layer()
                        .json()
                        .with_ansi(false)
                        .with_writer(writer),
                )
            } else {
                Box::new(
                    tracing_subscriber::fmt::layer()
                        .with_ansi(stdout_ansi)
                        .with_writer(writer),
                )
            }
        },
    );

    let file_layer: Option<Box<dyn tracing_subscriber::Layer<_> + Send + Sync + 'static>> =
        match file_writer {
            Some((_, writer)) => {
                if format == "json" {
                    Some(Box::new(
                        tracing_subscriber::fmt::layer()
                            .json()
                            .with_ansi(false)
                            .with_writer(writer),
                    ))
                } else {
                    Some(Box::new(
                        tracing_subscriber::fmt::layer()
                            .with_ansi(false)
                            .with_writer(writer),
                    ))
                }
            }
            None => None,
        };

    let registry = tracing_subscriber::registry()
        .with(filter)
        .with(stdout_layer)
        // #1380 (M1 log input): one relaxed atomic per ERROR event feeds
        // the /health verdict's rolling error count. Cheapest possible
        // layer — no formatting, no I/O — so it keeps the #600 logging
        // path non-blocking.
        .with(x0x::server::health_verdict::ErrorCountLayer)
        .with(log_flush::FlushLayer::new(writers)?);
    if let Some(layer) = file_layer {
        registry.with(layer).init();
    } else {
        registry.init();
    }

    if let Some(path) = file_path_for_log.as_deref() {
        tracing::info!(
            target: "x0x::startup",
            source = %source,
            sink = sink_kind,
            log_file = %path,
            "tracing subscriber initialised (file sink active)"
        );
    } else {
        tracing::info!(
            target: "x0x::startup",
            source = %source,
            sink = "stdout",
            "tracing subscriber initialised"
        );
    }

    Ok(guards)
}

#[cfg(test)]
mod tests {
    #[test]
    fn gui_idle_timeout_flag_wins_over_env_and_bad_values_fail() {
        use std::ffi::OsString;
        let args = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        let env = Some(OsString::from("90"));
        assert_eq!(
            super::gui_idle_timeout_from(&args(&["x0xd"]), None).unwrap(),
            None
        );
        assert_eq!(
            super::gui_idle_timeout_from(&args(&["x0xd"]), env.clone()).unwrap(),
            Some(90)
        );
        assert_eq!(
            super::gui_idle_timeout_from(
                &args(&["x0xd", "--gui-idle-timeout-minutes", "15"]),
                env.clone()
            )
            .unwrap(),
            Some(15)
        );
        assert_eq!(
            super::gui_idle_timeout_from(
                &args(&["x0xd", "--gui-idle-timeout-minutes=15"]),
                env.clone()
            )
            .unwrap(),
            Some(15)
        );
        for bad in [
            args(&["x0xd", "--gui-idle-timeout-minutes="]),
            args(&["x0xd", "--gui-idle-timeout-minutes=ten"]),
            args(&["x0xd", "--gui-idle-timeout-minutes"]),
            args(&["x0xd", "--gui-idle-timeout-minutes", "ten"]),
            args(&["x0xd", "--gui-idle-timeout-minutes", "-5"]),
        ] {
            assert!(super::gui_idle_timeout_from(&bad, None).is_err(), "{bad:?}");
        }
        assert!(
            super::gui_idle_timeout_from(&args(&["x0xd"]), Some(OsString::from("1h"))).is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn shutdown_log_directory_skips_unrelated_existing_ancestors() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/upgrade-log-dir-tests");
        std::fs::create_dir_all(&root).unwrap();
        let fixture = tempfile::tempdir_in(root).unwrap();
        let ancestor = fixture.path().join("search-only");
        let existing = ancestor.join("logs");
        std::fs::create_dir_all(&existing).unwrap();
        // Permission checks need a non-root process; the injected check below is unconditional.
        // SAFETY: geteuid has no pointer or memory preconditions.
        if unsafe { libc::geteuid() } != 0 {
            let original = std::fs::metadata(&ancestor).unwrap().permissions();
            std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o111)).unwrap();
            let denied = std::fs::File::open(&ancestor);
            let write = std::fs::write(existing.join("accepted.log"), b"accepted");
            let result = super::log_flush::prepare_log_dir(
                &existing,
                |path| std::fs::File::open(path)?.sync_all(),
                |_, error| panic!("unexpected warning: {error}"),
            );
            std::fs::set_permissions(&ancestor, original).unwrap();
            assert_eq!(
                denied.unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            write.unwrap();
            result.unwrap();
        }
        super::log_flush::prepare_log_dir(
            &existing,
            |_| {
                Err(std::io::Error::other(
                    "existing directory needs no ancestor sync",
                ))
            },
            |_, error| panic!("unexpected warning: {error}"),
        )
        .unwrap();
        let nested = existing.join("new/deep");
        let mut synced = Vec::new();
        super::log_flush::prepare_log_dir(
            &nested,
            |path| {
                if path == ancestor {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "unrelated ancestor",
                    ));
                }
                synced.push(path.to_path_buf());
                std::fs::File::open(path)?.sync_all()
            },
            |_, error| panic!("unexpected warning: {error}"),
        )
        .unwrap();
        assert_eq!(synced, vec![nested.clone(), existing.join("new")]);
        assert!(nested.is_dir());
    }

    #[test]
    fn logs_are_uncoloured_unless_stdout_is_a_terminal() {
        // #1036: journald/syslog captured ANSI escapes from every WARN line.
        assert!(
            !super::log_ansi_enabled(false, false),
            "non-TTY must not be coloured"
        );
        assert!(
            super::log_ansi_enabled(true, false),
            "an interactive TTY keeps colour"
        );
        assert!(
            !super::log_ansi_enabled(true, true),
            "NO_COLOR disables colour"
        );
    }

    use super::*;
    use x0x::server::InstanceName;

    /// Construct a valid `InstanceName` from test data. Mirrors the CLI's own
    /// `InstanceName::try_from(name)?` construction at the `--name` parse site.
    fn valid_name(raw: &str) -> InstanceName {
        InstanceName::try_from(raw.to_owned())
            .unwrap_or_else(|e| panic!("{raw:?}: expected valid instance name, got {e}"))
    }

    #[test]
    fn name_flag_accepts_the_equals_spelling() {
        let separate = cli_name_argument(&["x0xd".into(), "--name".into(), "alice".into()])
            .expect("two-argument form");
        assert_eq!(separate.as_deref(), Some("alice"));
        let equals =
            cli_name_argument(&["x0xd".into(), "--name=alice".into()]).expect("equals form");
        assert_eq!(equals.as_deref(), Some("alice"));
        assert!(cli_name_argument(&["x0xd".into()]).unwrap().is_none());
        let missing = cli_name_argument(&["x0xd".into(), "--name".into()]).unwrap_err();
        assert!(missing.to_string().contains("requires an instance name"));
        let empty = cli_name_argument(&["x0xd".into(), "--name=".into()]).unwrap_err();
        assert!(empty.to_string().contains("requires an instance name"));
    }

    #[cfg(unix)]
    #[test]
    fn name_flag_refuses_non_utf8_in_both_spellings() {
        use std::os::unix::ffi::OsStringExt;
        let separate = cli_name_argument(&[
            "x0xd".into(),
            "--name".into(),
            OsString::from_vec(b"al\xffce".to_vec()),
        ])
        .unwrap_err();
        assert!(separate.to_string().contains("valid UTF-8"));
        let equals = cli_name_argument(&[
            "x0xd".into(),
            OsString::from_vec(b"--name=al\xffce".to_vec()),
        ])
        .unwrap_err();
        assert!(equals.to_string().contains("valid UTF-8"));
        // An unrelated non-UTF-8 argument is not this flag's business.
        let other = cli_name_argument(&["x0xd".into(), OsString::from_vec(b"\xff".to_vec())])
            .expect("unrelated argument");
        assert!(other.is_none());
    }

    #[test]
    fn cli_name_wins_over_invalid_config_loser() {
        // A CLI name is already validated; a config name is validated only when
        // it wins. So an invalid config value must be silently discarded, never
        // allowed to veto a valid CLI name. The named CLI instance still owns
        // the identity and derives its plane-scoped ACL path.
        let cli = valid_name("prod");
        let expected_path = x0x::connect::default_connect_acl_path_for(&cli);
        let (instance, path) =
            resolve_instance_startup(Some(cli.clone()), Some("../etc/passwd".to_owned()), None)
                .expect("valid CLI name must shadow an invalid config loser");
        assert_eq!(
            instance,
            Some(cli),
            "CLI name must win the instance identity"
        );
        assert_eq!(
            path,
            Some(expected_path),
            "named CLI instance must derive its plane-scoped ACL path"
        );
    }

    #[test]
    fn config_only_traversal_name_is_rejected_with_canonical_error() {
        // No CLI name: the config value is validated, and a traversal name must
        // be rejected before any ACL path is derived. `resolve_instance_startup`
        // is pure (no filesystem access), so this needs no fixtures. The bare
        // `?` means the CLI/config invalid winner surfaces the exact, established
        // InstanceName error — no extra context added.
        let bad = "../etc/passwd".to_owned();
        let resolver_err = resolve_instance_startup(None, Some(bad.clone()), None)
            .expect_err("traversal config name must be rejected before path derivation")
            .to_string();
        let canonical_err = InstanceName::try_from(bad)
            .expect_err("traversal name must be rejected by the grammar")
            .to_string();
        assert_eq!(
            resolver_err, canonical_err,
            "resolver must propagate the canonical InstanceName error unchanged"
        );
        assert!(
            resolver_err.contains("alphanumeric"),
            "expected the grammar error, got {resolver_err:?}"
        );
    }

    #[test]
    fn unnamed_instance_has_no_default_acl_path() {
        // No name anywhere and no explicit override: no instance identity and
        // no derived ACL path. The unnamed daemon falls through to the base
        // default and load_connect_policy's DefaultPath fail-closed behaviour.
        let (instance, path) =
            resolve_instance_startup(None, None, None).expect("no inputs resolves trivially");
        assert_eq!(instance, None, "no name ⇒ no instance identity");
        assert_eq!(path, None, "no name and no override ⇒ no derived ACL path");
    }

    #[test]
    fn connect_acl_override_shadows_named_instance() {
        // An explicit --connect-acl path always wins, even over a named
        // instance's plane-scoped default. The CLI name still owns identity.
        let cli = valid_name("prod");
        let override_path = std::path::Path::new("/etc/x0x/custom-connect.toml");
        let (instance, path) = resolve_instance_startup(
            Some(cli.clone()),
            Some("testnet".to_owned()), // a valid config loser, also ignored for identity
            Some(override_path),
        )
        .expect("override + valid names resolve");
        assert_eq!(instance, Some(cli), "CLI name owns the instance identity");
        assert_eq!(
            path.as_deref(),
            Some(override_path),
            "explicit override must shadow the named default path"
        );
    }

    #[test]
    fn valid_config_name_resolves_when_no_cli_name() {
        // The config-name arm: with no CLI name, the config value is validated
        // and becomes the instance identity, deriving its own plane-scoped path.
        let resolved = valid_name("testnet");
        let expected_path = x0x::connect::default_connect_acl_path_for(&resolved);
        let (instance, path) = resolve_instance_startup(None, Some("testnet".to_owned()), None)
            .expect("valid config name resolves");
        assert_eq!(
            instance,
            Some(resolved),
            "config name wins when no CLI name is present"
        );
        assert_eq!(
            path,
            Some(expected_path),
            "config name derives its plane-scoped default"
        );
    }

    /// ADR 0116 §1 and ruling Q9: the daemon validates the `[history]`
    /// rules when it loads its config, whether or not history is enabled.
    /// A bad rule refuses startup; it is not dropped with a warning like an
    /// unknown key.
    #[tokio::test]
    async fn invalid_history_rule_refuses_startup_even_with_history_disabled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "[history]\nenabled = false\n\n[[history.class_limits]]\nclass = \"durable\"\n",
        )
        .expect("write config");
        let error = super::load_config(&path)
            .await
            .expect_err("an invalid [history] rule must refuse startup");
        let message = format!("{error:#}");
        assert!(
            message.contains("[history]")
                && message.contains("sets neither max_bytes nor a positive max_age_days"),
            "refused for the wrong reason: {message}"
        );

        std::fs::write(&path, "[history]\nenabled = false\n").expect("rewrite config");
        assert!(
            super::load_config(&path).await.is_ok(),
            "a config without the new rules still loads"
        );
    }

    /// #1375: the config path is raw OS bytes, so a `--config` value that is
    /// not UTF-8 must load the file it names — never a silent fallback to
    /// `/etc/x0x/config.toml`. APFS refuses to create a name that is not
    /// UTF-8, so off Linux the raw path must at least reach the read error.
    #[cfg(unix)]
    #[tokio::test]
    async fn load_config_reads_a_file_whose_name_is_not_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let raw = std::ffi::OsString::from_vec(b"config\xff.toml".to_vec());
        let path = dir.path().join(raw);
        #[cfg(target_os = "linux")]
        {
            std::fs::write(&path, "[history]\nenabled = false\n").expect("write config");
            let (config, _findings) = super::load_config(&path).await.expect(
                "the named file must load; a fallback to the system config is a silent plane change",
            );
            assert!(
                !config.history.enabled,
                "the loaded values came from the named file"
            );
        }
        #[cfg(not(target_os = "linux"))]
        {
            let error = super::load_config(&path)
                .await
                .expect_err("the raw path must reach the read error, not a fallback");
            let message = format!("{error:#}");
            let lossy = path.display().to_string();
            assert!(
                message.contains("failed to read config file") && message.contains(lossy.as_str()),
                "the error must name the file the flag named, losslessly: {message}"
            );
        }
    }

    /// ADR-0074 §3: a non-loopback `[socks] listen` refuses config load.
    #[tokio::test]
    async fn load_config_refuses_non_loopback_socks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[socks]\nlisten = \"0.0.0.0:1080\"\n").expect("write config");
        let error = super::load_config(&path)
            .await
            .expect_err("non-loopback socks listen must refuse startup");
        let message = format!("{error:#}").to_ascii_lowercase();
        assert!(
            message.contains("loopback"),
            "refused for the wrong reason: {message}"
        );
    }

    #[tokio::test]
    async fn load_config_refuses_invalid_plane_admission_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "network_id = \"\"\nrequire_plane_hello = true\n")
            .expect("write config");
        let error = super::load_config(&path)
            .await
            .expect_err("require_plane_hello with empty network_id must fail config load");
        assert!(
            error.to_string().contains("require_plane_hello"),
            "unexpected error: {error}"
        );

        std::fs::write(&path, "inbound_allowlist = [\"not-hex\"]\n").expect("write config");
        let error = super::load_config(&path)
            .await
            .expect_err("malformed inbound_allowlist must fail config load");
        assert!(
            error.to_string().contains("inbound_allowlist"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn default_log_sink_needs_null_or_legacy_stdout_without_journal_stream_and_explicit_wins() {
        let data_dir = Path::new("/var/lib/x0x");
        assert_eq!(
            resolve_log_sink(None, data_dir, true, false, false),
            LogSinkSelection::Default(data_dir.join("logs"))
        );
        assert_eq!(
            resolve_log_sink(Some(std::ffi::OsStr::new("")), data_dir, true, false, false),
            LogSinkSelection::Default(data_dir.join("logs"))
        );
        assert_eq!(
            resolve_log_sink(None, data_dir, true, false, true),
            LogSinkSelection::StdoutOnly
        );
        assert_eq!(
            resolve_log_sink(None, data_dir, false, false, false),
            LogSinkSelection::StdoutOnly
        );
        assert_eq!(
            resolve_log_sink(None, data_dir, false, false, true),
            LogSinkSelection::StdoutOnly
        );
        assert_eq!(
            resolve_log_sink(None, data_dir, false, true, false),
            LogSinkSelection::Default(data_dir.join("logs"))
        );
        assert_eq!(
            resolve_log_sink(None, data_dir, false, true, true),
            LogSinkSelection::StdoutOnly
        );
        let explicit = std::ffi::OsStr::new("/custom/logs");
        for is_null in [true, false] {
            for legacy in [true, false] {
                for journal in [true, false] {
                    assert_eq!(
                        resolve_log_sink(Some(explicit), data_dir, is_null, legacy, journal),
                        LogSinkSelection::Explicit(PathBuf::from("/custom/logs"))
                    );
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn dev_null_pipe_socket_and_regular_file_sink_selection() {
        let data_dir = Path::new("/var/lib/x0x");

        let dev_null = std::fs::File::open("/dev/null").expect("open /dev/null");
        assert_eq!(
            resolve_log_sink(
                None,
                data_dir,
                log_flush::fd_is_null_device(&dev_null),
                false,
                false
            ),
            LogSinkSelection::Default(data_dir.join("logs"))
        );
        assert_eq!(
            resolve_log_sink(
                None,
                data_dir,
                log_flush::fd_is_null_device(&dev_null),
                false,
                true
            ),
            LogSinkSelection::StdoutOnly
        );

        let (_pipe_r, pipe_w) = std::io::pipe().expect("pipe");
        assert_eq!(
            resolve_log_sink(
                None,
                data_dir,
                log_flush::fd_is_null_device(&pipe_w),
                false,
                false
            ),
            LogSinkSelection::StdoutOnly
        );

        let (sock_a, _sock_b) = std::os::unix::net::UnixStream::pair().expect("unix socket pair");
        assert_eq!(
            resolve_log_sink(
                None,
                data_dir,
                log_flush::fd_is_null_device(&sock_a),
                false,
                false
            ),
            LogSinkSelection::StdoutOnly
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let regular = std::fs::File::create(dir.path().join("stdout.log")).expect("regular file");
        assert_eq!(
            resolve_log_sink(
                None,
                data_dir,
                log_flush::fd_is_null_device(&regular),
                false,
                false
            ),
            LogSinkSelection::StdoutOnly
        );
    }

    #[test]
    fn default_sink_is_bounded_across_restarts_and_explicit_is_unbounded() {
        use std::io::Write as _;
        use std::time::Instant;

        let dir = tempfile::tempdir().expect("tempdir");
        let default_dir = dir.path().join("logs");

        for run in 0..2 {
            let (path, mut writer, mut guard) =
                open_file_sink(&LogSinkSelection::Default(default_dir.clone()), 32)
                    .expect("open default sink")
                    .expect("default sink active");
            assert_eq!(path, default_dir.join("x0xd.log"));
            writer
                .write_all(format!("run-{run}-first-aaaaaaaa\n").as_bytes())
                .expect("write 1");
            writer
                .write_all(format!("run-{run}-second-bbbbbbb\n").as_bytes())
                .expect("write 2");
            guard
                .shutdown_until(Instant::now() + Duration::from_secs(5))
                .expect("shutdown");
        }

        let mut default_names: Vec<String> = std::fs::read_dir(&default_dir)
            .expect("read default dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        default_names.sort();
        assert_eq!(default_names, vec!["x0xd.log", "x0xd.log.1"]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&default_dir)
                    .expect("dir meta")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            for name in &default_names {
                assert_eq!(
                    std::fs::metadata(default_dir.join(name))
                        .expect("file meta")
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600
                );
            }
        }

        let explicit_dir = dir.path().join("explicit");
        let (explicit_path, mut writer, mut guard) =
            open_file_sink(&LogSinkSelection::Explicit(explicit_dir.clone()), 32)
                .expect("open explicit sink")
                .expect("explicit sink active");
        let expected_name = format!("x0xd-{}.log", std::process::id());
        assert_eq!(explicit_path, explicit_dir.join(&expected_name));
        for i in 0..5 {
            writer
                .write_all(format!("audit-line-{i}-payload-xxxxxxxx\n").as_bytes())
                .expect("write audit line");
        }
        guard
            .shutdown_until(Instant::now() + Duration::from_secs(5))
            .expect("shutdown explicit");

        let explicit_names: Vec<String> = std::fs::read_dir(&explicit_dir)
            .expect("read explicit dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(explicit_names, vec![expected_name]);
        let contents = std::fs::read_to_string(&explicit_path).expect("read explicit log");
        for i in 0..5 {
            assert!(contents.contains(&format!("audit-line-{i}-payload-xxxxxxxx")));
        }
    }

    #[test]
    fn exit_code_maps_owner_mismatch_to_78_and_other_errors_to_1() {
        let mismatch = anyhow::Error::new(x0x::server::OwnerMismatchError {
            recorded_owner: "aa".repeat(32),
            key_path: PathBuf::from("/tmp/user.key"),
            loaded_user_id: "bb".repeat(32),
        });
        assert_eq!(exit_status_for_error(&mismatch), 78);
        assert_eq!(
            format!("{:?}", exit_code_for_error(&mismatch)),
            format!("{:?}", std::process::ExitCode::from(78))
        );

        let wrapped = anyhow::Error::new(x0x::server::OwnerMismatchError {
            recorded_owner: "aa".repeat(32),
            key_path: PathBuf::from("/tmp/user.key"),
            loaded_user_id: "bb".repeat(32),
        })
        .context("startup failed");
        assert_eq!(exit_status_for_error(&wrapped), 78);

        let other = anyhow::anyhow!("other startup failure");
        assert_eq!(exit_status_for_error(&other), 1);
        assert_eq!(
            format!("{:?}", exit_code_for_error(&other)),
            format!("{:?}", std::process::ExitCode::from(1))
        );
    }

    #[test]
    fn show_parked_env_overrides_config_and_ignores_garbage() {
        use std::ffi::OsStr;

        let mut cfg = x0x::server::DaemonConfig::default();
        assert!(!cfg.show_parked);

        super::apply_show_parked_env(&mut cfg, Some(OsStr::new("1")));
        assert!(cfg.show_parked);

        super::apply_show_parked_env(&mut cfg, Some(OsStr::new("garbage")));
        assert!(cfg.show_parked);

        super::apply_show_parked_env(&mut cfg, Some(OsStr::new("0")));
        assert!(!cfg.show_parked);
    }

    #[test]
    fn issue2414_explicit_port_keys_detects_top_level_pins_only() {
        assert_eq!(
            super::explicit_port_keys(""),
            super::ExplicitPortKeys {
                api_address: false,
                bind_address: false,
            }
        );
        assert_eq!(
            super::explicit_port_keys(r#"api_address = "127.0.0.1:12700""#),
            super::ExplicitPortKeys {
                api_address: true,
                bind_address: false,
            }
        );
        assert_eq!(
            super::explicit_port_keys(r#"bind_address = "[::]:5483""#),
            super::ExplicitPortKeys {
                api_address: false,
                bind_address: true,
            }
        );
        assert_eq!(
            super::explicit_port_keys(
                r#"[gossip]
api_address = "127.0.0.1:12700""#
            ),
            super::ExplicitPortKeys {
                api_address: false,
                bind_address: false,
            }
        );
    }
}
