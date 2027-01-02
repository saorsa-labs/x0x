//! Daemon configuration, server handle, and shared application state.
//!
//! Extracted from `server/mod.rs` (#125 / WS1.4) as a mechanical move.
//! Public API items are re-exported from the parent module; `AppState` and
//! the internal config/cache types are `pub(super)` — internal to `server`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::RwLock as StdRwLock;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::{broadcast, mpsc, watch, Mutex, RwLock};

use crate as x0x;
use crate::contacts::ContactStore;
use crate::{Agent, KvStoreHandle, TaskListHandle};

// Local types that stay in `mod.rs` (groups/files domain). A child module can
// name private items of its parent, so no `pub(super)` is needed on them —
// they are imported here and claimed by their own submodules later.
use super::auth::SessionStore;
use super::routes::named_groups::{
    RequesterOfferObligation, SelfLeaveFence, StartupCatchupObligation, TrackedJoinStatus,
    TreeKemPageBookkeeping,
};
use super::routes::public_group_bootstrap_outbox::PublicGroupBootstrapObligation;
use super::routes::{
    AuthorityKeyResendLimiter, ExpectedJoinResultInviter, FileChunkAckSlot, JoinRefusalSignLimiter,
    LastJoinOutcome, ListenerRegistration, NamedGroupMetadataEvent, ParkedRoleUpdate,
    PendingCausalApproval, PendingChunkAckQueue, PendingJoinAttempt, PendingJoinRefusal,
    PendingJoinResult, PendingTreeKemMetadataEvent, PendingWelcome, PendingWelcomeReceive,
    PredecessorRelayObligation, RestSubscription, SelfPublishedReleaseManifests,
    WelcomeFetchWaiter,
};
use super::sse::SseEvent;
use super::ws::{SharedTopicState, WsOutboundStats, WsSession};

/// The gossip roster last published per group, by stable ID, or `None` for a
/// withdrawn group ([`AppState::group_roster_gossip_lock`]).
pub(super) type GossipRosterHints = BTreeMap<String, Option<x0x::gossip::GroupGossipRoster>>;

fn validate_instance_name_grammar(name: &str) -> anyhow::Result<()> {
    crate::cli::validate_instance_name(name)
}

/// Validate a daemon instance name without taking ownership or allocating on
/// the success path.
///
/// New path-derivation code should construct [`InstanceName`] so invalid state
/// is unrepresentable. This function remains the stable borrowed validation API.
pub fn validate_instance_name(name: &str) -> anyhow::Result<()> {
    validate_instance_name_grammar(name)
}

/// Validated daemon instance name used for every instance-scoped path.
///
/// Construction enforces the shared CLI/config grammar, so path derivation
/// cannot receive separators, traversal components, or empty names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceName(String);

impl InstanceName {
    /// Borrow the validated instance name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the validated name and return its owned representation.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl TryFrom<String> for InstanceName {
    type Error = anyhow::Error;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        validate_instance_name_grammar(&name)?;
        Ok(Self(name))
    }
}

/// Carries the CLI-derived flags that the server-bringup path consumes.
/// Phase 1: minimal — do not redesign config here.
#[derive(Default)]
pub struct ServeOptions {
    /// Disable self-update for this process invocation.
    ///
    /// This suppresses the startup GitHub check, gossip-delivered apply,
    /// fallback polling, manifest broadcast side effects, and manual apply.
    /// It does not change the persisted update configuration, so later
    /// invocations without the flag retain normal updater behavior.
    pub skip_update_check: bool,
    /// Disable ant-quic UPnP IGD port mapping for this invocation.
    pub cli_no_port_mapping: bool,
    /// Operator opt-in to Full gossip participation (`--relay`).
    pub cli_relay: bool,
    /// Do not load or save the cached peer set.
    pub cli_disable_peer_cache: bool,
    /// Active instance name (`--name`), if any.
    pub instance_name: Option<String>,
    /// Loaded exec ACL policy.
    pub exec_policy: x0x::exec::ExecPolicy,
    /// Loaded connect ACL policy.
    ///
    /// `Default` is [`x0x::connect::ConnectPolicy::Disabled`], so embedders
    /// that build `ServeOptions` without supplying a connect ACL get
    /// default-deny for free.
    pub connect_policy: x0x::connect::ConnectPolicy,
    /// Whether the self-update install/restart paths are allowed to run.
    ///
    /// AND-ed with `config.update.enabled` and disabled by
    /// [`ServeOptions::skip_update_check`]. The daemon binary sets this to
    /// `config.update.enabled`. The public
    /// [`crate::server::serve`] entrypoint defaults it to `false` — an embedded library must
    /// never replace or restart the host application. Updater-owned manifest
    /// broadcast/listener side effects are gated with the install paths.
    pub self_update_enabled: bool,
    /// Path of the daemon TOML that produced `DaemonConfig`, when known.
    /// Used by ADR 0083 to re-read `[gui_show]` on `POST /acl/reload`.
    pub daemon_config_path: Option<std::path::PathBuf>,
    /// Config path `POST /acl/reload` can read.
    ///
    /// The daemon passes the loaded config, or the default config path
    /// when startup loaded no file. Stop does not create or modify it.
    pub gui_show_write_path: Option<std::path::PathBuf>,
    /// Fall back to an OS-assigned loopback port when the default API address
    /// (`127.0.0.1:12700`) is already held by another process or user (#2414).
    ///
    /// Disabled by default so explicit/library callers fail closed; `x0xd`
    /// enables it only when neither `--api-port` nor `api_address` in
    /// `config.toml` pinned a specific port.
    pub fallback_default_api_port: bool,
    /// Fall back to an OS-assigned QUIC port when the default bind address
    /// (`[::]:5483` / `0.0.0.0:5483`) is already held by another process or
    /// user (#2414).
    ///
    /// Disabled by default so explicit/library callers fail closed; `x0xd`
    /// enables it only when `bind_address` in `config.toml` did not pin a
    /// specific port.
    pub fallback_default_bind_port: bool,
    /// Test-only override for the acknowledged shutdown-flush failure exit
    /// callback so regression tests observe an exit code instead of
    /// terminating the test harness process.
    #[cfg(test)]
    pub(crate) flush_exit: Option<Arc<dyn Fn(i32) + Send + Sync>>,
}

pub(super) const fn effective_self_update_enabled(
    configured_for_process: bool,
    skip_update_check: bool,
) -> bool {
    configured_for_process && !skip_update_check
}

/// Handle to a running, in-process x0x server.
///
/// Returned by [`crate::server::serve`] / [`crate::server::serve_with_options`]. The server runs on a
/// detached supervisor task; the handle owns its lifecycle. All synchronous,
/// fallible startup (data-dir create, identity load/gen, listener bind, state
/// and router build, `api.port` write) has already completed by the time the
/// handle is returned, so [`local_addr`](ServerHandle::local_addr) is readable
/// immediately, which matters when binding `127.0.0.1:0` for tests.
/// Dropping the handle requests shutdown (the supervisor is cancelled) but does
/// not block; await [`wait`](ServerHandle::wait) or
/// [`shutdown_and_wait`](ServerHandle::shutdown_and_wait) to observe completion,
/// including a typed transport-release failure that makes an immediate
/// same-port restart unsafe.
/// The data-dir (and, when configured, shared-identity-dir) instance locks are
/// held by the supervisor task itself and released only after it has finished
/// draining (#645) — so after dropping the handle without awaiting completion,
/// a re-serve on the same directories is refused with the instance-lock
/// ownership error until that drain completes, never silently overlapped.
pub struct ServerHandle {
    pub(super) local_addr: SocketAddr,
    pub(super) cancel: tokio_util::sync::CancellationToken,
    /// ADR-0070 §3 ACL manager, for [`ServerHandle::acl_reload_trigger`].
    pub(super) acl_admin: Arc<super::acl_admin::AclAdmin>,
    // `Option` so the consuming `wait`/`shutdown_and_wait` can take the join
    // handle out without conflicting with the `Drop` impl (which only cancels).
    pub(super) task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
    /// W3-H (#1164) test builds: the daemon's state (weak, so a restart can
    /// drop it) and its router, so the harness drives the public API through
    /// `Router::oneshot` without a socket.
    #[cfg(test)]
    pub(super) test_state: std::sync::Weak<AppState>,
    #[cfg(test)]
    pub(super) test_router: axum::Router,
    // Issue #601/#645: the data-dir and identity-dir instance locks are NOT
    // fields here. They are moved into the supervisor task by
    // `serve_with_options` so they are released only after the supervisor has
    // finished draining — a `Drop` here used to release them while the
    // supervisor was still tearing down, letting an embedded caller overlap
    // two servers on one data dir (#645).
}

impl ServerHandle {
    /// The actual bound API address. Readable immediately after the handle is
    /// returned, including the resolved port when the caller bound to port 0.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Request graceful shutdown. Idempotent and non-consuming — safe to call
    /// repeatedly and from a `&self` reference. Returns immediately; await the
    /// handle to observe run-to-completion.
    pub fn shutdown(&self) {
        self.cancel.cancel();
    }

    /// Handle that re-reads the connect/exec ACL floors and API overlays
    /// (ADR-0070 §3) — what `x0xd` runs on `SIGHUP`.
    #[must_use]
    pub fn acl_reload_trigger(&self) -> super::AclReloadTrigger {
        super::AclReloadTrigger(Arc::clone(&self.acl_admin))
    }

    /// Await the server's run-to-completion, returning its supervisor result.
    pub async fn wait(mut self) -> anyhow::Result<()> {
        // `task` is always `Some` here — it is only taken by this consuming
        // method, so a single `wait`/`shutdown_and_wait` call sees it set.
        let Some(task) = self.task.take() else {
            return Err(anyhow::anyhow!("server handle already consumed"));
        };
        match task.await {
            Ok(res) => res,
            Err(e) => Err(anyhow::Error::new(e).context("server supervisor task failed")),
        }
    }

    /// A clone of the cancellation token that drives shutdown. Lets a host
    /// `select!` over its own signal handling and cancel without holding the
    /// handle (the daemon binary uses this for Ctrl-C). Cancelling the returned
    /// token is equivalent to calling [`shutdown`](ServerHandle::shutdown).
    #[must_use]
    pub fn cancellation_token(&self) -> tokio_util::sync::CancellationToken {
        self.cancel.clone()
    }

    /// Return whether the owned supervisor task has completed.
    ///
    /// This is a non-blocking lifecycle observation for embedders and tests
    /// diagnosing a lost control-plane listener. It does not consume the
    /// handle or alter shutdown behavior.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.task
            .as_ref()
            .is_none_or(tokio::task::JoinHandle::is_finished)
    }

    /// Request shutdown, then await run-to-completion, including confirmation
    /// that the transport released its bound socket.
    pub async fn shutdown_and_wait(self) -> anyhow::Result<()> {
        self.cancel.cancel();
        self.wait().await
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        // No detached daemon: dropping the handle requests shutdown. Drop does
        // not block — callers that need to observe completion use `wait`. The
        // instance locks live in the supervisor task (see the struct comment)
        // and are released only once it finishes draining.
        self.cancel.cancel();
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// `[key_move]` TOML section (ADR-0043).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct KeyMoveConfig {
    /// Whether the roaming-move ceremony endpoints are live. Default
    /// `false`: experimental in v1 (review-r4 scope decision).
    #[serde(default)]
    pub ceremony_enabled: bool,
}

/// Per-identity settings under TOML `[identity]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityConfig {
    /// Default action for private per-peer certificate disclosure (#2477):
    /// `"ask"` (default) or `"never"`.
    #[serde(default)]
    pub disclosure_default: x0x::disclosure::DisclosureDefault,
}

/// Daemon configuration loaded from TOML.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    /// QUIC bind address for gossip (default 0.0.0.0:0 = random).
    #[serde(default = "default_bind_address")]
    pub bind_address: SocketAddr,

    /// HTTP API address (default 127.0.0.1:12700).
    #[serde(default = "default_api_address")]
    pub api_address: SocketAddr,

    /// Data directory for persistent storage.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,

    /// Log level (trace, debug, info, warn, error).
    #[serde(default = "default_log_level")]
    pub log_level: String,

    /// Log format ("text" or "json").
    #[serde(default = "default_log_format")]
    pub log_format: String,

    /// Bootstrap peers to connect on startup.
    ///
    /// `None` (the TOML key absent, or `DaemonConfig::default()`) resolves to
    /// the hardcoded global bootstrap network via [`Self::resolved_bootstrap_peers`].
    /// `Some(vec)` honors the operator's explicit list verbatim — including an
    /// explicit `bootstrap_peers = []`, which means "no seed peers at all".
    ///
    /// This three-valued distinction lets `--no-hard-coded-bootstrap` clear
    /// *only* the embedded fallback (`None` → `Some([])`) without clobbering
    /// peers an operator deliberately listed in their config file.
    #[serde(default)]
    pub bootstrap_peers: Option<Vec<SocketAddr>>,

    /// X0X-0062 reviewer P2 #2: enable or disable ant-quic's best-effort
    /// UPnP IGD port-mapping. Default `true` (matches ant-quic). Set to
    /// `false` in the daemon TOML (`port_mapping_enabled = false`) or via
    /// the `--no-port-mapping` CLI flag on networks without IGD support
    /// or where unsolicited router port mappings are policy-forbidden.
    #[serde(default = "default_port_mapping_enabled")]
    pub(super) port_mapping_enabled: bool,

    /// #417: operator toggle for ant-quic's first-party mDNS LAN discovery
    /// and auto-connect (TOML `mdns_enabled`). Default `true`, matching
    /// ant-quic and every shipped daemon to date — this key changes nothing
    /// unless it is set. Set `false` for a hermetic daemon that neither
    /// advertises nor browses on the LAN: the test harness does exactly that
    /// so a fixture cannot discover and auto-connect to a live production
    /// daemon on the same machine (the #417 defect). Note that
    /// `network_id` only *namespaces* mDNS; this key turns it off outright.
    #[serde(default = "default_mdns_enabled")]
    pub(super) mdns_enabled: bool,

    /// Serve MASQUE relay sessions (TOML `relay_service_enabled`).
    /// Unset follows the resolved participation mode: Full serves, Leaf
    /// refuses. See [`x0x::network::resolve_relay_service_enabled`].
    #[serde(default)]
    pub(super) relay_service_enabled: Option<bool>,

    /// X0X-0070b: peer-relay fallback configuration (TOML `[peer_relay]`).
    /// Defaults to disabled — opt in by setting `peer_relay.enabled = true`
    /// and listing relay-candidate hex agent IDs under
    /// `peer_relay.candidates`. The relay path only activates when a direct
    /// DM crosses the failure threshold; the happy path allocates nothing
    /// extra.
    #[serde(default)]
    pub(super) peer_relay: x0x::network::PeerRelayConfig,

    /// Issue #120: opt-in surfacing of the transport-observed peer address
    /// as a coarse, masked origin token (`/24` IPv4, `/48` IPv6) on
    /// point-to-point DM surfaces only — the DM-receive WS/SSE event and
    /// per-peer `GET /diagnostics/dm`. Default `false`; when disabled the
    /// fields are entirely absent and wire behaviour is byte-identical. The
    /// token is never gossiped, never announced, and never on `/peers`.
    /// Like `[peer_relay]` (opt-in), there is intentionally no CLI flag.
    #[serde(default)]
    pub(super) observed_prefix_enabled: bool,

    /// #2879: opt in to sending typing indicators with `POST /direct/typing`.
    /// Default `false`. Receiving is a separate opt-in, per `/ws/direct`
    /// connection (`include_typing=true`).
    #[serde(default)]
    pub(super) typing_indicators_enabled: bool,

    /// Opt out of the inbox's legacy-bus subscription, reverse-ACK bus
    /// pre-warm, and legacy ACK hedge. Default false. Sender bus fallback
    /// is unchanged; bus-only senders cannot reach this inbox when enabled.
    #[serde(default)]
    pub(super) skip_legacy_dm_bus: bool,

    /// Re-enable publishing signed public group cards to the legacy global
    /// discovery topic (`x0x.discovery.groups`). Default `false`; the listener
    /// stays active to ingest cards from older peers.
    #[serde(default)]
    pub(super) legacy_group_discovery_publish: bool,

    /// Reveal parked / post-launch features in CLI help, tree, and GUI (`show_parked`).
    /// Default `false`. Overridden by `X0X_SHOW_PARKED`.
    #[serde(default)]
    pub show_parked: bool,

    /// Update configuration.
    #[serde(default)]
    pub(super) update: DaemonUpdateConfig,

    /// ADR-0023 durable local history (TOML `[history]`). Default-on in the
    /// daemon; `history.enabled = false` is the escape hatch. The database
    /// lives at `<data_dir>/history.db` unless `history.db_path` overrides.
    #[serde(
        default = "default_history_config",
        deserialize_with = "x0x::history::deserialize_daemon_config"
    )]
    pub history: x0x::history::HistoryConfig,

    /// Gossip overlay configuration (TOML: `[gossip]`).
    #[serde(default)]
    pub gossip: x0x::gossip::GossipConfig,

    /// Named-group enforcement configuration (TOML: `[groups]`).
    #[serde(default)]
    pub groups: DaemonGroupsConfig,

    /// Identity and certificate-disclosure configuration (TOML: `[identity]`).
    #[serde(default)]
    pub identity: IdentityConfig,

    /// Stored evidence lifetime configuration (ADR 0089).
    #[serde(default)]
    pub evidence: x0x::peer_evidence::EvidenceConfig,

    /// How often to re-announce identity (seconds).
    #[serde(default = "default_heartbeat_interval")]
    pub(super) heartbeat_interval_secs: u64,

    /// Re-enable the legacy V2 announce set (V2 identity + machine
    /// announcements + periodic caps advert) alongside V3. Default false
    /// since the L3 retirement flip; escape hatch for debugging or isolated
    /// pre-V3 networks.
    #[serde(default)]
    pub(super) legacy_announce: bool,

    /// How long before a discovered agent entry is considered stale (seconds).
    #[serde(default = "default_identity_ttl")]
    pub(super) identity_ttl_secs: u64,

    /// Optional path to a user keypair file for human identity.
    /// When set, the agent can announce with `include_user_identity: true`.
    #[serde(default)]
    pub(super) user_key_path: Option<PathBuf>,

    /// Enable rendezvous `ProviderSummary` advertisements for global findability.
    #[serde(default = "default_rendezvous_enabled")]
    pub(super) rendezvous_enabled: bool,

    /// Validity period (milliseconds) for each rendezvous advertisement.
    /// The daemon re-advertises every `validity_ms / 2` so that the record
    /// is always fresh before it expires.
    #[serde(default = "default_rendezvous_validity_ms")]
    pub(super) rendezvous_validity_ms: u64,

    /// Override the presence beacon interval (seconds; default 60) for tests /
    /// embeddings.
    #[serde(default)]
    pub(super) presence_beacon_interval_secs: Option<u64>,

    /// Override the presence event poll interval (seconds) for tests / embeddings.
    #[serde(default)]
    pub(super) presence_event_poll_interval_secs: Option<u64>,

    /// Override the fallback offline timeout used by presence events (seconds).
    #[serde(default)]
    pub(super) presence_offline_timeout_secs: Option<u64>,

    /// Instance name for multi-agent support.
    /// When set, identity and data are scoped to this name.
    #[serde(default)]
    pub instance_name: Option<String>,

    /// Explicit directory for identity material (machine/agent/user/cert keys).
    ///
    /// When set, ALL identity keys derive from this directory and the daemon
    /// never falls back to `~/.x0x`. This is the storage boundary required for
    /// in-process embedding ([`crate::server::serve`]): the host supplies its own directory so
    /// nothing is written under the user's home. When unset (the default for
    /// the daemon binary), identity falls back to the existing behaviour
    /// (`~/.x0x`, or the `--name`-scoped `~/.x0x-<name>` directory).
    #[serde(default)]
    pub identity_dir: Option<PathBuf>,

    /// Override the shard digest anti-entropy interval (seconds) for tests.
    #[serde(default)]
    pub(super) directory_digest_interval_secs: Option<u64>,

    /// Override discoverable group card republish interval (seconds; default
    /// 3,600). Delegation renewal keeps its own 600 s cadence. `Some(0)`
    /// disables the whole loop, renewal included, for tests.
    #[serde(default)]
    pub(super) group_card_republish_interval_secs: Option<u64>,

    /// Override startup shard resubscribe jitter window (milliseconds)
    /// for restart-persistence tests.
    #[serde(default)]
    pub(super) directory_resubscribe_jitter_ms: Option<u64>,

    /// Forward (tailnet) configuration (TOML: `[forward]`).
    /// Default: `require_attestation = true` — inbound ForwardV1 streams are
    /// denied. Set `require_attestation = false` for mixed-version deployments
    /// (#204 must-fix 1). `idle_timeout_secs` and `max_lifetime_secs` bound
    /// each tunnel; both default to `0` (off).
    #[serde(default)]
    pub(super) forward: x0x::forward::ForwardConfig,

    /// SOCKS5 front-end (TOML: `[socks]`). Off until `listen` is set.
    /// Bind address must be loopback (ADR-0074 §3).
    #[serde(default)]
    pub socks: x0x::socks::SocksConfig,

    /// ADR-0043 agent key-move configuration (TOML: `[key_move]`).
    /// `ceremony_enabled` defaults to **false** — the roaming-move
    /// ceremony is experimental in v1; machine ML-KEM enrollment, the
    /// placement ledger/mint, and B/P enforcement ship always, but the
    /// commit-then-activate ceremony endpoints stay dark until this flag
    /// is set (review-r4 scope decision; see
    /// `docs/design/agent-key-move-implementation.md`).
    #[serde(default)]
    pub(super) key_move: KeyMoveConfig,

    /// Gossip-plane identifier (issue #206, TOML: `network_id`).
    ///
    /// - Unset → the daemon joins the well-known prod plane
    ///   (`PROD_PLANE_ID`) and refuses gossip traffic with peers that
    ///   declare a different plane. This is the safe default: co-located
    ///   daemons are only same-plane if they are *both* undeclared, which
    ///   mirrors today's shared-bootstrap deployments (prod, `x0xd-443`,
    ///   personal named instances).
    /// - `""` (explicit empty) → open plane: no isolation at all. Escape
    ///   hatch for embedders and legacy test rigs that deliberately bridge.
    /// - Any other value → that plane, e.g. `network_id = "x0x.testnet"`
    ///   for the co-located testnet. Validated by
    ///   [`x0x::network::validate_plane_id`].
    #[serde(default)]
    pub network_id: Option<String>,

    /// Opt-in inbound machine ID allowlist (issue #2528, TOML: `inbound_allowlist`).
    ///
    /// Entries are 64-character hex-encoded machine IDs. When non-empty,
    /// inbound connections from peers outside this set are rejected and disconnected.
    #[serde(default)]
    pub inbound_allowlist: Vec<String>,

    /// Opt-in pinned bootstrap machine IDs (issue #2528, TOML: `pinned_bootstrap_peers`).
    ///
    /// Entries are 64-character hex-encoded machine IDs. When non-empty,
    /// bootstrap dials reject peers whose machine ID is not in this set.
    #[serde(default)]
    pub pinned_bootstrap_peers: Vec<String>,

    /// Opt-in strict gossip-plane hello enforcement (issue #2528, TOML: `require_plane_hello`).
    ///
    /// Requires a non-empty `network_id`. When `true`, peers that do not send a
    /// matching plane hello within the grace window are never promoted to
    /// legacy-cleared, receive a plain disconnect (no permanent
    /// `PolicyRejection` ban), and cannot exchange direct messages (`0x10`/`0x11`)
    /// until cleared.
    #[serde(default)]
    pub require_plane_hello: bool,

    /// Zero-peer watchdog (issue #262, TOML: `zero_peer_restart_secs`).
    ///
    /// When set, the daemon exits after `peers == 0` has held continuously
    /// for this many seconds (a startup grace of the same length applies).
    /// Intended for supervised deployments (`systemd Restart=always`): a
    /// wedged transport — process alive, API answering, socket silent, the
    /// state the NYC prod bootstrap sat in for 6+ hours — self-heals via
    /// supervisor restart. The exit first attempts graceful shutdown, then
    /// hard-exits (code 86) after 30s so a hung shutdown cannot defeat it.
    ///
    /// Default: unset (off). Do NOT set this on unsupervised daemons or
    /// machines that are legitimately offline for long stretches — the
    /// process will exit without anything to restart it.
    #[serde(default)]
    pub zero_peer_restart_secs: Option<u64>,

    /// API-unserved watchdog (issue #384, TOML: `[api_watchdog]`).
    ///
    /// Probes the daemon's own `GET /health` over loopback on a dedicated
    /// OS thread (immune to a wedged async runtime) every
    /// `probe_interval_secs`; after `miss_threshold` consecutive unserved
    /// probes past `startup_grace_secs` it logs the runtime state reachable
    /// without tokio (PubSub dispatcher counters, platform thread list) and,
    /// when `abort_on_stall` resolves true, aborts so a supervisor restarts
    /// the daemon with a core/backtrace. Enabled by default; abort defaults
    /// to on only for supervised runs (`INVOCATION_ID`, parent `systemd`,
    /// `X0X_SUPERVISED=1`) and off for terminal-launched daemons.
    #[serde(default)]
    pub api_watchdog: super::ApiWatchdogConfig,

    /// WebSocket session tuning (`[ws]` in TOML).
    #[serde(default)]
    pub ws: DaemonWsConfig,

    /// ADR 0083 agent-initiated GUI show (`[gui_show]`).
    #[serde(default)]
    pub gui_show: x0x::gui::GuiShowConfig,

    /// Minutes without user activity after which a GUI session ends
    /// (default 60, range 1..=1440). Overridden by `--gui-idle-timeout-minutes`
    /// and `X0X_GUI_IDLE_TIMEOUT_MINUTES`.
    #[serde(default = "default_gui_idle_timeout_minutes")]
    pub gui_idle_timeout_minutes: u64,

    /// Queue contact requests from agents without a verified owner certificate
    /// (default false). They go to a small queue of their own.
    #[serde(default)]
    pub accept_unverified_connect_requests: bool,

    /// Opt-in outbound notification sinks (`[[notify.webhook]]`).
    #[serde(default)]
    pub notify: super::webhook::NotifyConfig,

    /// Problem-report delivery settings (`[report]`, #2157).
    /// Maintainer delivery is off by default and requires explicit owner opt-in.
    #[serde(default)]
    pub report: DaemonReportConfig,

    /// Network transport limits (`[network]`).
    #[serde(default)]
    pub network: DaemonNetworkConfig,

    /// Optional out-of-process companion plugin configurations (`[plugins.*]`).
    #[serde(default)]
    pub plugins: x0x_api::plugins::PluginsConfig,
}

/// Network transport settings (`[network]` in the daemon TOML).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DaemonNetworkConfig {
    /// Maximum outbound upload rate in megabits per second (`[network] max_upload_mbps`).
    ///
    /// Unset defaults to `3.0` Mbps on Leaf daemons and off (measure only) on
    /// Full daemons. Explicit `0.0` disables the cap on any mode.
    #[serde(default)]
    pub max_upload_mbps: Option<f64>,

    /// Shared per-site upload budget in megabits per second (`[network] site_max_upload_mbps`).
    ///
    /// Unset defaults to `8.0` Mbps on Leaf daemons (`min(node_cap, max(site_max / N_site, 1.0))`),
    /// where an explicit `max_upload_mbps` is never lowered. When set explicitly to
    /// a positive value, acts as a true site-wide ceiling (`min(node_cap, site_max / N_site)`,
    /// no `1.0` Mbps floor) even when `max_upload_mbps` is also set; explicit `0.0`
    /// disables per-site sharing. Never affects Full daemons.
    #[serde(default)]
    pub site_max_upload_mbps: Option<f64>,

    /// Minimum co-located site peer count (`[network] site_min_peers`, `1..=64`).
    ///
    /// Unset defaults to `1`. Effective divisor is `max(census.site_peer_count, site_min_peers)`.
    #[serde(default)]
    pub site_min_peers: Option<usize>,

    /// Secondary observed-public-IP corroboration policy for per-site upload
    /// sharing (`[network] site_observed_ip`: `"auto"`, `"always"`, or `"off"`).
    ///
    /// Unset defaults to `"auto"` (active post-grace only when mDNS is not both
    /// browsing and advertising). `"always"` ignores mDNS flags post-grace
    /// (needed on silent multicast blackholes such as AP isolation or split
    /// VLANs where mDNS binds cleanly without delivering packets). `"off"`
    /// disables observed-IP corroboration.
    #[serde(default)]
    pub site_observed_ip: Option<String>,

    /// MASQUE relay forwarding mode (`[network] relay_forward_mode`: `"hybrid"` or `"stream"`).
    /// Unset defaults to `"hybrid"`.
    #[serde(default)]
    pub relay_forward_mode: Option<String>,

    /// Automatic relay-to-direct path migration (`[network] auto_migrate`, default `true`).
    ///
    /// Opt out by setting `false`.
    #[serde(default = "default_auto_migrate")]
    pub auto_migrate: bool,

    /// Standby MASQUE relay failover (`[network] standby_relay_failover`, default `true`).
    ///
    /// Opt out by setting `false`.
    #[serde(default = "default_standby_relay_failover")]
    pub standby_relay_failover: bool,

    /// PREF64 / NAT64 IPv4-to-IPv6 candidate synthesis (`[network] nat64_synthesis`, default `true`).
    ///
    /// Opt out by setting `false`.
    #[serde(default = "default_nat64_synthesis")]
    pub nat64_synthesis: bool,

    /// Firewall-safe keep-alive interval policy (`[network] keep_alive_policy`:
    /// `"path_adaptive"` or `"fixed"`). Unset defaults to `"path_adaptive"`.
    #[serde(default)]
    pub keep_alive_policy: Option<String>,

    /// Default-on public-node auto-promotion (`[network] auto_promote_public`, default `true`).
    ///
    /// When enabled and the daemon starts as `Leaf`, 15 minutes (30 consecutive
    /// 30 s checks) of global direct inbound reachability (verified by
    /// `ant-quic`) auto-promotes the node to bounded MASQUE relay serving with
    /// a `256/512 KiB/s` `shed_normal` egress budget (keeping any explicit
    /// `shed_normal` budget) while gossip stays `Leaf` and the upload cap stays
    /// enforced. 10 consecutive negative checks (5 min) demote it and restore
    /// the baseline egress budget. Static backbone `Full` nodes (`dual_listen`,
    /// `seed_addr`, `managed_binary`, `operator_relay`) are never affected.
    #[serde(default = "default_auto_promote_public")]
    pub auto_promote_public: bool,

    /// Explicit operator opt-in to advertise relay/coordinator capability and
    /// qualify as plausibly public without verified global reachability
    /// (`[network] force_advertise_public`, default `false`).
    ///
    /// Use on manually port-forwarded hosts or operator-trusted edges without
    /// forcing `Full` gossip participation.
    #[serde(default)]
    pub force_advertise_public: bool,

    /// Wall-clock vs monotonic-clock jump threshold (seconds) to detect
    /// host sleep/wake (`[network] resume_detect_jump_secs`, default `15`, `0` disables).
    #[serde(default = "default_resume_detect_jump_secs")]
    pub resume_detect_jump_secs: u64,

    /// Poll interval (seconds) for sleep/wake and local interface address
    /// changes (`[network] interface_poll_secs`, default `5`, `0` disables).
    #[serde(default = "default_interface_poll_secs")]
    pub interface_poll_secs: u64,

    /// Minimum cooldown (seconds) between non-sleep resume sweeps
    /// (`[network] resume_sweep_cooldown_secs`, default `60`, `0` disables).
    #[serde(default = "default_resume_sweep_cooldown_secs")]
    pub resume_sweep_cooldown_secs: u64,
}

impl DaemonNetworkConfig {
    /// Validate `[network]` keys at startup.
    ///
    /// # Errors
    /// Returns a human-readable message naming the key and the bound.
    pub fn validate(&self) -> Result<(), String> {
        x0x::network::upload_cap::validate_max_upload_mbps(self.max_upload_mbps)?;
        x0x::network::upload_cap::validate_site_max_upload_mbps(self.site_max_upload_mbps)?;
        x0x::network::site_budget::validate_site_min_peers(self.site_min_peers)?;
        if let Some(ref mode) = self.site_observed_ip {
            x0x::network::site_budget::parse_site_observed_ip_mode(mode)?;
        }
        if let Some(ref mode) = self.relay_forward_mode {
            x0x::network::parse_relay_forward_mode(mode)?;
        }
        if let Some(ref policy) = self.keep_alive_policy {
            x0x::network::parse_keep_alive_policy(policy)?;
        }
        Ok(())
    }

    /// Resolve `[network] site_max_upload_mbps` (`None` -> `Some(8.0)`, `Some(0.0)` -> `None`).
    pub fn resolved_site_max_upload_mbps(&self) -> Option<f64> {
        x0x::network::upload_cap::resolve_site_max_upload_mbps(self.site_max_upload_mbps)
    }

    /// Resolve `[network] site_min_peers` (`None` -> `1`, clamped to `1..=64`).
    pub fn resolved_site_min_peers(&self) -> usize {
        x0x::network::site_budget::resolve_site_min_peers(self.site_min_peers)
    }

    /// Resolve `[network] site_observed_ip`, defaulting to `Auto`.
    pub fn resolved_site_observed_ip(&self) -> x0x::network::site_budget::SiteObservedIpMode {
        self.site_observed_ip
            .as_deref()
            .and_then(|s| x0x::network::site_budget::parse_site_observed_ip_mode(s).ok())
            .unwrap_or_default()
    }

    /// Resolve `[network] relay_forward_mode`, defaulting to `Hybrid`.
    pub fn resolved_relay_forward_mode(&self) -> ant_quic::masque::RelayForwardMode {
        self.relay_forward_mode
            .as_deref()
            .and_then(|s| x0x::network::parse_relay_forward_mode(s).ok())
            .unwrap_or(ant_quic::masque::RelayForwardMode::Hybrid)
    }

    /// Resolve `[network] keep_alive_policy`, defaulting to `PathAdaptive`.
    pub fn resolved_keep_alive_policy(&self) -> ant_quic::KeepAlivePolicy {
        self.keep_alive_policy
            .as_deref()
            .and_then(|s| x0x::network::parse_keep_alive_policy(s).ok())
            .unwrap_or_else(ant_quic::KeepAlivePolicy::path_adaptive)
    }
}

impl Default for DaemonNetworkConfig {
    fn default() -> Self {
        Self {
            max_upload_mbps: None,
            site_max_upload_mbps: None,
            site_min_peers: None,
            site_observed_ip: None,
            relay_forward_mode: None,
            auto_migrate: true,
            standby_relay_failover: true,
            nat64_synthesis: true,
            keep_alive_policy: None,
            auto_promote_public: true,
            force_advertise_public: false,
            resume_detect_jump_secs: DEFAULT_RESUME_DETECT_JUMP_SECS,
            interface_poll_secs: DEFAULT_INTERFACE_POLL_SECS,
            resume_sweep_cooldown_secs: DEFAULT_RESUME_SWEEP_COOLDOWN_SECS,
        }
    }
}

/// Problem-report configuration (`[report]` in the daemon TOML, #2157).
///
/// Maintainer delivery is off by default: nothing is ever sent to a third
/// party unless the owner explicitly sets `maintainer_delivery_enabled = true`,
/// configures `maintainer_agent_id`, and passes `deliver_to_maintainer: true`
/// on `POST /report`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonReportConfig {
    /// Explicit owner opt-in to permit `POST /report` with
    /// `deliver_to_maintainer: true` to queue redacted sent copies to
    /// `maintainer_agent_id`. Default `false`.
    #[serde(default)]
    pub maintainer_delivery_enabled: bool,

    /// 64-char hex `AgentId` of the maintainer recipient when
    /// `maintainer_delivery_enabled = true`. Unset by default so no
    /// third-party address is hardcoded or contacted without explicit opt-in.
    #[serde(default)]
    pub maintainer_agent_id: Option<String>,

    /// Explicit opt-in to accept verified inbound problem reports from peers
    /// outside the owner's issued-certificate roster (for maintainer inbox
    /// nodes). Default `false`: only reports from the owner's own devices are
    /// accepted into `GET /reports`.
    #[serde(default)]
    pub accept_third_party_reports: bool,
}

/// WebSocket session tuning (`[ws]` in the daemon TOML).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonWsConfig {
    /// Budget the WS writer gives its Close(1013) flush before exiting, in
    /// milliseconds (#287). Default 2000. Cleanup then holds the sink open
    /// for its own grace window and keeps retrying the flush, so this only
    /// moves WHEN the writer gives up — the client-visible contract (a
    /// reader that resumes draining still receives Close(1013)) is governed
    /// by the cleanup grace, not by this budget. Primarily a knob for the
    /// stalled-reader regression test, which shrinks it to exercise the
    /// writer-exited-early path without a slow host; leave the default in
    /// production.
    #[serde(default = "default_slow_close_flush_ms")]
    pub slow_close_flush_ms: u64,
}

fn default_slow_close_flush_ms() -> u64 {
    u64::try_from(super::ws::WS_SLOW_CLOSE_FLUSH_BUDGET.as_millis()).unwrap_or(u64::MAX)
}

impl Default for DaemonWsConfig {
    fn default() -> Self {
        Self {
            slow_close_flush_ms: default_slow_close_flush_ms(),
        }
    }
}

/// Default QUIC port: 5483 (LIVE on a phone keypad).
/// Every x0x node uses the same well-known port by default.
pub const DEFAULT_QUIC_PORT: u16 = 5483;

fn default_bootstrap_peers() -> Vec<SocketAddr> {
    x0x::network::DEFAULT_BOOTSTRAP_PEERS
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect()
}

/// Default sleep/wake clock-jump threshold in seconds (`[network] resume_detect_jump_secs`).
pub const DEFAULT_RESUME_DETECT_JUMP_SECS: u64 =
    x0x::connect::resume::DEFAULT_RESUME_DETECT_JUMP_SECS;
/// Default interface/sleep-wake poll interval in seconds (`[network] interface_poll_secs`).
pub const DEFAULT_INTERFACE_POLL_SECS: u64 = x0x::connect::resume::DEFAULT_INTERFACE_POLL_SECS;
/// Default cooldown in seconds between non-sleep resume sweeps (`[network] resume_sweep_cooldown_secs`).
pub const DEFAULT_RESUME_SWEEP_COOLDOWN_SECS: u64 =
    x0x::connect::resume::DEFAULT_RESUME_SWEEP_COOLDOWN_SECS;

fn default_resume_detect_jump_secs() -> u64 {
    DEFAULT_RESUME_DETECT_JUMP_SECS
}

fn default_interface_poll_secs() -> u64 {
    DEFAULT_INTERFACE_POLL_SECS
}

fn default_resume_sweep_cooldown_secs() -> u64 {
    DEFAULT_RESUME_SWEEP_COOLDOWN_SECS
}

fn default_auto_promote_public() -> bool {
    true
}

fn default_auto_migrate() -> bool {
    true
}

fn default_standby_relay_failover() -> bool {
    true
}

fn default_nat64_synthesis() -> bool {
    true
}

fn default_port_mapping_enabled() -> bool {
    true
}

/// #417: mDNS stays on by default so shipped daemons keep the LAN discovery
/// behaviour they have always had. Only an explicit `mdns_enabled = false`
/// (the test harness, or an operator on a hostile-discovery LAN) turns it off.
fn default_mdns_enabled() -> bool {
    true
}

pub fn default_bind_address() -> SocketAddr {
    // Bind to IPv6 unspecified ([::]) which accepts both IPv4 and IPv6
    // via dual-stack sockets. This avoids port conflicts on macOS where
    // binding 0.0.0.0:port prevents a subsequent [::]:port bind.
    SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], DEFAULT_QUIC_PORT))
}

pub fn default_api_address() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 12700))
}

pub(crate) fn default_data_dir_in(data_base: Option<&Path>, name: Option<&str>) -> PathBuf {
    x0x_api::daemon_paths::default_data_dir_in(data_base, name)
}

pub fn default_data_dir_for_instance(name: Option<&str>) -> PathBuf {
    default_data_dir_in(dirs::data_dir().as_deref(), name)
}

pub fn default_data_dir() -> PathBuf {
    default_data_dir_for_instance(None)
}

pub(crate) fn resolve_daemon_data_dir_in(
    config_base: Option<&Path>,
    data_base: Option<&Path>,
    name: Option<&str>,
) -> PathBuf {
    x0x_api::daemon_paths::resolve_daemon_data_dir_with(config_base, data_base, name, |text| {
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
    })
}

pub fn resolve_daemon_data_dir(name: Option<&str>) -> PathBuf {
    resolve_daemon_data_dir_in(
        dirs::config_dir().as_deref(),
        dirs::data_dir().as_deref(),
        name,
    )
}

/// The well-known gossip plane every x0xd joins when its TOML does not
/// declare a `network_id` (issue #206). Prod, `x0xd-443`, and unnamed
/// personal instances all land here, preserving today's mesh; a co-located
/// second plane (testnet, experiments) declares its own id and is refused.
pub const PROD_PLANE_ID: &str = "x0x.prod";

fn default_log_level() -> String {
    // Privacy by default for operators outside our fleet (issue #85): without
    // an explicit RUST_LOG or config log_level override, x0xd logs warn/error
    // only. Opt in to verbose logging with RUST_LOG=info.
    "warn".to_string()
}

fn default_log_format() -> String {
    "text".to_string()
}

/// Update configuration for x0xd daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct DaemonUpdateConfig {
    /// Enable listening for release manifests via gossip and the GitHub fallback poll.
    #[serde(default = "default_true")]
    pub(super) enabled: bool,

    /// Maximum rollout window in minutes. Default: 60 (D183).
    /// The calculator uses the MachineId and release version to select a
    /// deterministic delay below this window.
    #[serde(default = "default_rollout_window_minutes")]
    pub(super) rollout_window_minutes: u64,

    /// Prefer exiting for a service manager restart instead of the
    /// transactional handoff. Default: true — under real supervision
    /// (`INVOCATION_ID`, parent comm `systemd`, or `X0X_SUPERVISED=1`) the
    /// daemon stops with exit code 0 so systemd (or any supervisor with
    /// Restart=always) picks up the new binary. Unsupervised daemons —
    /// including every terminal/nohup launch — use the transactional handoff
    /// regardless of this flag (#261), as does `false` explicitly: the restart
    /// only commits after the replacement serves `/health`, else the backup
    /// is restored and the previous binary respawned.
    #[serde(default = "default_true")]
    pub(super) stop_on_upgrade: bool,

    /// GitHub fallback poll interval in minutes. Default: 2880 (48 hours).
    /// Set to 0 to disable the fallback entirely (gossip-only mode).
    #[serde(default = "default_fallback_check_interval_minutes")]
    pub(super) fallback_check_interval_minutes: u64,

    /// GitHub repo for update discovery.
    #[serde(default = "default_update_repo")]
    pub(super) repo: String,

    /// Include pre-releases in update checks (default: false).
    #[serde(default)]
    pub(super) include_prereleases: bool,

    /// Enable gossip-based release manifest propagation (default: true).
    /// Set to false to only use the GitHub fallback poll.
    #[serde(default = "default_true")]
    pub(super) gossip_updates: bool,
}

impl Default for DaemonUpdateConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rollout_window_minutes: default_rollout_window_minutes(),
            stop_on_upgrade: true,
            fallback_check_interval_minutes: 2880,
            repo: default_update_repo(),
            include_prereleases: false,
            gossip_updates: true,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_rollout_window_minutes() -> u64 {
    60
}

fn default_fallback_check_interval_minutes() -> u64 {
    2880
}

fn default_update_repo() -> String {
    "saorsa-labs/x0x".to_string()
}

/// Named-group enforcement configuration (TOML `[groups]`).
///
/// ADR-0064 §1b: the mandate grace window. Defaults to 60 days (one
/// release cycle) so a mixed fleet never wedges while authorities roll
/// out mandate production; members begin refusing absent mandates from
/// a RECORDED-capable authority only after this window elapses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonGroupsConfig {
    /// Grace window in days before an absent-mandate event from a
    /// recorded-capable authority is refused with `owner_mandate_missing`.
    /// Must be ≥ 1 (0 would refuse every capable authority's event the
    /// moment capability is recorded — a fleet brick, not an enforcement).
    #[serde(default = "default_mandate_grace_days")]
    pub mandate_grace_days: u64,
    /// Opt-in authority key resend for active keyless TreeKEM seats (#3000).
    /// Defaults to `false` (OFF) so existing wire and resend behaviour stays
    /// untouched unless explicitly enabled under `[groups]`.
    #[serde(default)]
    pub treekem_authority_key_resend: bool,
}

impl Default for DaemonGroupsConfig {
    fn default() -> Self {
        Self {
            mandate_grace_days: default_mandate_grace_days(),
            treekem_authority_key_resend: false,
        }
    }
}

impl DaemonGroupsConfig {
    /// Validate the section. `mandate_grace_days` must be ≥ 1: the daemon
    /// refuses to start on 0 rather than silently entering
    /// refuse-everything enforcement (unlike unknown keys — warn-only —
    /// an out-of-range value here changes security behaviour).
    ///
    /// # Errors
    /// Returns a human-readable message naming the key and the bound.
    pub fn validate(&self) -> Result<(), String> {
        if self.mandate_grace_days == 0 {
            return Err(
                "config key `mandate_grace_days` under `[groups]` must be >= 1 \
                 (0 would refuse every recorded-capable authority's \
                 absent-mandate event immediately)"
                    .to_string(),
            );
        }
        Ok(())
    }
}

fn default_mandate_grace_days() -> u64 {
    60
}

fn default_heartbeat_interval() -> u64 {
    x0x::IDENTITY_HEARTBEAT_INTERVAL_SECS
}

fn default_history_config() -> x0x::history::HistoryConfig {
    x0x::history::HistoryConfig::daemon_default()
}

/// Current wall-clock unix milliseconds (best effort; never panics).
pub(super) fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn default_gui_idle_timeout_minutes() -> u64 {
    super::auth::DEFAULT_GUI_IDLE_TIMEOUT_MINUTES
}

fn default_identity_ttl() -> u64 {
    x0x::IDENTITY_TTL_SECS
}

fn default_rendezvous_enabled() -> bool {
    true
}

fn default_rendezvous_validity_ms() -> u64 {
    3_600_000 // 1 hour
}

impl DaemonConfig {
    /// Whether self-update is enabled in this config. The daemon binary uses
    /// this to set [`ServeOptions::self_update_enabled`]; the process-scoped
    /// skip flag is applied separately by [`crate::server::serve_with_options`].
    #[must_use]
    pub fn update_enabled(&self) -> bool {
        self.update.enabled
    }

    /// Resolve `bootstrap_peers` to a concrete dial list.
    /// - `Some(v)` → the operator's explicit peers, verbatim (including `[]`).
    /// - `None` → the embedded global bootstrap network
    ///   (`x0x::network::DEFAULT_BOOTSTRAP_PEERS`).
    ///
    /// The daemon applies `--no-hard-coded-bootstrap` *before* serving by
    /// flipping `None` to `Some([])`, so the embedded fallback never reaches
    /// this method under that flag while an explicit operator list is
    /// preserved untouched.
    #[must_use]
    pub fn resolved_bootstrap_peers(&self) -> Vec<SocketAddr> {
        self.bootstrap_peers
            .clone()
            .unwrap_or_else(default_bootstrap_peers)
    }

    /// Resolve `network_id` to the effective gossip-plane id (issue #206).
    ///
    /// - `None` (unset) → `Some(PROD_PLANE_ID)` — planes isolated by
    ///   default: any daemon declaring a different plane is refused.
    /// - `Some("")` → `None` — explicit opt-out (open plane, pre-#206
    ///   behaviour).
    /// - `Some(id)` → `Some(id)` verbatim; validity is enforced at
    ///   `NetworkNode` construction via
    ///   [`x0x::network::validate_plane_id`].
    #[must_use]
    pub fn resolved_network_id(&self) -> Option<String> {
        match &self.network_id {
            None => Some(PROD_PLANE_ID.to_string()),
            Some(id) if id.is_empty() => None,
            Some(id) => Some(id.clone()),
        }
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            bind_address: default_bind_address(),
            api_address: default_api_address(),
            data_dir: default_data_dir(),
            log_level: default_log_level(),
            log_format: default_log_format(),
            bootstrap_peers: None,
            port_mapping_enabled: default_port_mapping_enabled(),
            mdns_enabled: default_mdns_enabled(),
            relay_service_enabled: None,
            peer_relay: x0x::network::PeerRelayConfig::default(),
            observed_prefix_enabled: false,
            typing_indicators_enabled: false,
            skip_legacy_dm_bus: false,
            legacy_group_discovery_publish: false,
            show_parked: false,
            update: DaemonUpdateConfig::default(),
            history: default_history_config(),
            gossip: x0x::gossip::GossipConfig::default(),
            key_move: KeyMoveConfig::default(),
            groups: DaemonGroupsConfig::default(),
            identity: IdentityConfig::default(),
            evidence: Default::default(),
            ws: DaemonWsConfig::default(),
            heartbeat_interval_secs: default_heartbeat_interval(),
            legacy_announce: false,
            identity_ttl_secs: default_identity_ttl(),
            user_key_path: None,
            rendezvous_enabled: default_rendezvous_enabled(),
            rendezvous_validity_ms: default_rendezvous_validity_ms(),
            presence_beacon_interval_secs: None,
            presence_event_poll_interval_secs: None,
            presence_offline_timeout_secs: None,
            instance_name: None,
            identity_dir: None,
            directory_digest_interval_secs: None,
            group_card_republish_interval_secs: None,
            directory_resubscribe_jitter_ms: None,
            forward: x0x::forward::ForwardConfig::default(),
            socks: x0x::socks::SocksConfig::default(),
            network_id: None,
            inbound_allowlist: Vec::new(),
            pinned_bootstrap_peers: Vec::new(),
            require_plane_hello: false,
            zero_peer_restart_secs: None,
            api_watchdog: super::ApiWatchdogConfig::default(),
            gui_show: x0x::gui::GuiShowConfig::default(),
            accept_unverified_connect_requests: false,
            gui_idle_timeout_minutes: default_gui_idle_timeout_minutes(),
            notify: super::webhook::NotifyConfig::default(),
            report: DaemonReportConfig::default(),
            network: DaemonNetworkConfig::default(),
            plugins: x0x_api::plugins::PluginsConfig::default(),
        }
    }
}

pub(in crate::server) const LOCAL_PUBLISHED_SECURE_FRAME_CAP: usize = 1024;

#[derive(Debug)]
pub(in crate::server) struct LocalSecureFrameDigests {
    cap: usize,
    order: VecDeque<[u8; 32]>,
    entries: HashMap<[u8; 32], bool>,
}

impl Default for LocalSecureFrameDigests {
    fn default() -> Self {
        Self::with_cap(LOCAL_PUBLISHED_SECURE_FRAME_CAP)
    }
}

impl LocalSecureFrameDigests {
    pub(in crate::server) fn with_cap(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    pub(in crate::server) fn record(&mut self, digest: [u8; 32]) {
        if self.entries.contains_key(&digest) {
            return;
        }
        while self.order.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.order.push_back(digest);
        self.entries.insert(digest, false);
    }

    pub(in crate::server) fn observe(&mut self, digest: &[u8; 32]) -> Option<bool> {
        let woken = self.entries.get_mut(digest)?;
        if *woken {
            Some(false)
        } else {
            *woken = true;
            Some(true)
        }
    }

    #[cfg(test)]
    pub(in crate::server) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(in crate::server) fn contains(&self, digest: &[u8; 32]) -> bool {
        self.entries.contains_key(digest)
    }
}

/// Persistence coalescing and debounce state for [`AppState::delegation_floors`].
#[derive(Debug, Default)]
pub(super) struct DelegationFloorsPersistenceState {
    pub(super) persisted_gen: u64,
    pub(super) last_save_at: Option<std::time::Instant>,
}

/// Maximum number of deleted transfer IDs remembered in memory to block late
/// duplicate offers from resurrecting a deleted transfer and to re-ack
/// retransmitted chunks for recently deleted completed receives.
pub(in crate::server) const MAX_DELETED_TRANSFER_TOMBSTONES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompletedReceiveReack {
    remote_agent_id_lower: String,
    total_chunks: u64,
}

#[derive(Default)]
struct DeletedTransferTombstones {
    entries: HashMap<String, Option<CompletedReceiveReack>>,
    order: std::collections::VecDeque<String>,
}

impl DeletedTransferTombstones {
    fn insert(&mut self, id_lower: String, completed_receive: Option<CompletedReceiveReack>) {
        if let Some(slot) = self.entries.get_mut(&id_lower) {
            *slot = completed_receive;
            return;
        }
        self.entries.insert(id_lower.clone(), completed_receive);
        self.order.push_back(id_lower);
        while self.order.len() > MAX_DELETED_TRANSFER_TOMBSTONES {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
    }

    fn contains(&self, id_lower: &str) -> bool {
        self.entries.contains_key(id_lower)
    }

    fn has_completed_receive(&self, id_lower: &str) -> bool {
        self.entries.get(id_lower).is_some_and(Option::is_some)
    }

    fn should_reack_chunk(&self, id_lower: &str, sender_hex: &str, sequence: u64) -> bool {
        self.entries
            .get(id_lower)
            .and_then(Option::as_ref)
            .is_some_and(|reack| {
                reack.remote_agent_id_lower.eq_ignore_ascii_case(sender_hex)
                    && sequence < reack.total_chunks
            })
    }
}

/// Transfer table that keeps the file correlation index in step.
///
/// Every write guard refreshes the index when it is dropped, so inserts,
/// status changes and removals cannot drift apart. The index uses its own
/// std lock and is never held across an await, so the stranger gate can read
/// it without waiting on, or failing against, the table's async lock.
pub(in crate::server) struct FileTransferTable {
    inner: RwLock<HashMap<String, x0x::files::TransferState>>,
    index: x0x::files::FileCorrelationIndex,
    /// Transfers with a `file:progress` event already scheduled.
    progress_armed: StdMutex<HashSet<String>>,
    deleted_ids: StdMutex<DeletedTransferTombstones>,
}

impl FileTransferTable {
    pub(in crate::server) fn new() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
            index: x0x::files::FileCorrelationIndex::default(),
            progress_armed: StdMutex::new(HashSet::new()),
            deleted_ids: StdMutex::new(DeletedTransferTombstones::default()),
        }
    }

    pub(in crate::server) fn mark_deleted(&self, transfer: &x0x::files::TransferState) {
        let completed_receive = (transfer.direction == x0x::files::TransferDirection::Receiving
            && transfer.status == x0x::files::TransferStatus::Complete)
            .then(|| CompletedReceiveReack {
                remote_agent_id_lower: transfer.remote_agent_id.to_ascii_lowercase(),
                total_chunks: x0x::files::total_chunks_for_size(
                    transfer.total_size,
                    transfer.chunk_size,
                )
                .min(transfer.total_chunks),
            });
        self.deleted_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(transfer.transfer_id.to_ascii_lowercase(), completed_receive);
    }

    pub(in crate::server) fn is_deleted(&self, transfer_id: &str) -> bool {
        self.deleted_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&transfer_id.to_ascii_lowercase())
    }

    pub(in crate::server) fn should_reack_deleted_chunk(
        &self,
        transfer_id: &str,
        sender_hex: &str,
        chunk_sequence: u64,
    ) -> bool {
        self.deleted_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .should_reack_chunk(
                &transfer_id.to_ascii_lowercase(),
                sender_hex,
                chunk_sequence,
            )
    }

    /// `false` when a progress event for this transfer is already scheduled.
    pub(in crate::server) fn arm_progress(&self, transfer_id: &str) -> bool {
        self.progress_armed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(transfer_id.to_string())
    }

    pub(in crate::server) fn disarm_progress(&self, transfer_id: &str) {
        self.progress_armed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(transfer_id);
    }

    pub(in crate::server) fn correlation_index(&self) -> x0x::files::FileCorrelationIndex {
        Arc::clone(&self.index)
    }

    pub(in crate::server) async fn read(
        &self,
    ) -> tokio::sync::RwLockReadGuard<'_, HashMap<String, x0x::files::TransferState>> {
        self.inner.read().await
    }

    pub(in crate::server) async fn write(&self) -> FileTransferWriteGuard<'_> {
        FileTransferWriteGuard {
            guard: self.inner.write().await,
            index: &self.index,
            deleted_ids: &self.deleted_ids,
        }
    }
}

pub(in crate::server) struct FileTransferWriteGuard<'a> {
    guard: tokio::sync::RwLockWriteGuard<'a, HashMap<String, x0x::files::TransferState>>,
    index: &'a x0x::files::FileCorrelationIndex,
    deleted_ids: &'a StdMutex<DeletedTransferTombstones>,
}

impl std::ops::Deref for FileTransferWriteGuard<'_> {
    type Target = HashMap<String, x0x::files::TransferState>;
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl std::ops::DerefMut for FileTransferWriteGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for FileTransferWriteGuard<'_> {
    fn drop(&mut self) {
        let now = Instant::now();
        let deleted = self
            .deleted_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut index = self
            .index
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        index.retain(|id, entry| {
            if self.guard.contains_key(id) || self.guard.keys().any(|k| k.eq_ignore_ascii_case(id))
            {
                return true;
            }
            // Preserve terminal correlation for deleted completed receives
            // across FILE_CONTINUATION_GRACE so a stranger-accepted sender's
            // late Complete frame or retransmitted final chunk still clears
            // the raw-direct gate without resurrecting the deleted record.
            entry.direction == x0x::files::TransferDirection::Receiving
                && entry.status == x0x::files::TransferStatus::Complete
                && entry.terminal_since.is_some_and(|since| {
                    now.saturating_duration_since(since) <= x0x::files::FILE_CONTINUATION_GRACE
                })
                && deleted.has_completed_receive(id)
        });
        drop(deleted);
        for (id, t) in self.guard.iter() {
            let id_lower = id.to_ascii_lowercase();
            let terminal = t.status.is_terminal();
            match index.get_mut(&id_lower) {
                Some(entry) => {
                    entry.remote_agent_id = t.remote_agent_id.to_ascii_lowercase();
                    entry.direction = t.direction;
                    entry.accept_dispatched = t.accept_dispatched;
                    if terminal {
                        if entry.terminal_since.is_none() || !entry.status.is_terminal() {
                            entry.terminal_since = Some(now);
                        }
                    } else {
                        entry.terminal_since = None;
                    }
                    entry.status = t.status;
                }
                None => {
                    index.insert(
                        id_lower,
                        x0x::files::FileCorrelationEntry {
                            remote_agent_id: t.remote_agent_id.to_ascii_lowercase(),
                            direction: t.direction,
                            status: t.status,
                            accept_dispatched: t.accept_dispatched,
                            terminal_since: terminal.then_some(now),
                        },
                    );
                }
            }
        }
    }
}

pub(in crate::server) const FILE_REQUEST_TTL: Duration = Duration::from_secs(20 * 60);
pub(in crate::server) const MAX_FILE_REQUESTS_PER_SENDER: usize = 16;
pub(in crate::server) const MAX_FILE_REQUESTS_GLOBAL: usize = 128;

#[derive(Debug, Clone)]
pub(in crate::server) struct FileOfferRequest {
    pub(in crate::server) transfer_id: String,
    pub(in crate::server) sender_agent_id: x0x::identity::AgentId,
    pub(in crate::server) sender_machine_id: Option<x0x::identity::MachineId>,
    pub(in crate::server) sender_hex: String,
    pub(in crate::server) filename: String,
    pub(in crate::server) size: u64,
    pub(in crate::server) sha256: String,
    pub(in crate::server) chunk_size: usize,
    pub(in crate::server) total_chunks: u64,
    pub(in crate::server) received_at: Instant,
    pub(in crate::server) received_at_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(in crate::server) struct FileOfferRequestSummary {
    pub(in crate::server) transfer_id: String,
    pub(in crate::server) remote_agent_id: String,
    pub(in crate::server) sender: String,
    pub(in crate::server) filename: String,
    pub(in crate::server) total_size: u64,
    pub(in crate::server) size: u64,
    pub(in crate::server) sha256: String,
    pub(in crate::server) chunk_size: usize,
    pub(in crate::server) total_chunks: u64,
    pub(in crate::server) received_at_unix_ms: u64,
    pub(in crate::server) received_at_utc: String,
    pub(in crate::server) expires_at_unix_ms: u64,
}

impl FileOfferRequest {
    pub(in crate::server) fn to_summary(&self, ttl_ms: u64) -> FileOfferRequestSummary {
        FileOfferRequestSummary {
            transfer_id: self.transfer_id.clone(),
            remote_agent_id: self.sender_hex.clone(),
            sender: self.sender_hex.clone(),
            filename: self.filename.clone(),
            total_size: self.size,
            size: self.size,
            sha256: self.sha256.clone(),
            chunk_size: self.chunk_size,
            total_chunks: self.total_chunks,
            received_at_unix_ms: self.received_at_unix_ms,
            received_at_utc: x0x_api::timestamp::format_utc_rfc3339_ms(self.received_at_unix_ms),
            expires_at_unix_ms: self.received_at_unix_ms.saturating_add(ttl_ms),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::server) enum FileRequestEnqueueOutcome {
    Inserted,
    Duplicate,
    SenderCapReached,
    GlobalCapReached,
}

pub(in crate::server) struct FileRequestQueue {
    entries: StdMutex<HashMap<(x0x::identity::AgentId, String), FileOfferRequest>>,
    ttl: Duration,
    max_per_sender: usize,
    max_global: usize,
}

impl FileRequestQueue {
    pub(in crate::server) fn new() -> Self {
        Self {
            entries: StdMutex::new(HashMap::new()),
            ttl: FILE_REQUEST_TTL,
            max_per_sender: MAX_FILE_REQUESTS_PER_SENDER,
            max_global: MAX_FILE_REQUESTS_GLOBAL,
        }
    }

    #[cfg(test)]
    pub(in crate::server) fn with_limits(
        ttl: Duration,
        max_per_sender: usize,
        max_global: usize,
    ) -> Self {
        Self {
            entries: StdMutex::new(HashMap::new()),
            ttl,
            max_per_sender,
            max_global,
        }
    }

    pub(in crate::server) fn ttl(&self) -> Duration {
        self.ttl
    }

    fn sweep_expired(
        entries: &mut HashMap<(x0x::identity::AgentId, String), FileOfferRequest>,
        ttl: Duration,
        now: Instant,
    ) {
        entries.retain(|_, req| now.saturating_duration_since(req.received_at) < ttl);
    }

    pub(in crate::server) fn enqueue(
        &self,
        mut req: FileOfferRequest,
        now: Instant,
    ) -> FileRequestEnqueueOutcome {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::sweep_expired(&mut entries, self.ttl, now);
        let id_lower = req.transfer_id.to_ascii_lowercase();
        let key = (req.sender_agent_id, id_lower.clone());
        if entries.contains_key(&key)
            || entries
                .keys()
                .any(|(_, existing_id)| existing_id == &id_lower)
        {
            return FileRequestEnqueueOutcome::Duplicate;
        }
        let sender_count = entries
            .keys()
            .filter(|(sender, _)| *sender == req.sender_agent_id)
            .count();
        if sender_count >= self.max_per_sender {
            return FileRequestEnqueueOutcome::SenderCapReached;
        }
        if entries.len() >= self.max_global {
            return FileRequestEnqueueOutcome::GlobalCapReached;
        }
        req.transfer_id = id_lower;
        entries.insert(key, req);
        FileRequestEnqueueOutcome::Inserted
    }

    pub(in crate::server) fn list(&self, now: Instant) -> Vec<FileOfferRequest> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::sweep_expired(&mut entries, self.ttl, now);
        let mut list: Vec<FileOfferRequest> = entries.values().cloned().collect();
        list.sort_by(|a, b| {
            a.received_at_unix_ms
                .cmp(&b.received_at_unix_ms)
                .then_with(|| a.transfer_id.cmp(&b.transfer_id))
        });
        list
    }

    pub(in crate::server) fn take_by_id(
        &self,
        transfer_id: &str,
        now: Instant,
    ) -> Option<FileOfferRequest> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::sweep_expired(&mut entries, self.ttl, now);
        let id_lower = transfer_id.to_ascii_lowercase();
        let key = entries
            .keys()
            .find(|(_, existing_id)| existing_id == &id_lower)
            .cloned()?;
        entries.remove(&key)
    }

    pub(in crate::server) fn remove_for_sender(&self, sender: &x0x::identity::AgentId) -> usize {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = entries.len();
        entries.retain(|(s, _), _| s != sender);
        before.saturating_sub(entries.len())
    }
}

/// Shared state accessible from all route handlers.
pub(super) struct AppState {
    pub(super) agent: Arc<Agent>,
    pub(super) instance_name: Option<String>,
    /// The `/v1` inference backend and its gate. `None` (the default) makes
    /// every `/v1` route answer `503 inference_disabled`.
    pub(super) inference: StdRwLock<Option<Arc<crate::ai::InferenceGate>>>,
    /// ADR-0043 review-r4 scope decision: the roaming-move ceremony is
    /// **experimental in v1 and OFF by default** (`[key_move]
    /// ceremony_enabled = false`). With the flag off, the `/agent/move*`
    /// endpoints answer `501`, no `MoveAuthorization` can ever be chained,
    /// every agent stays Pinned to its mint machine (the local agent is
    /// minted Roaming for the ADR-0038 Home invariant — inert without the
    /// ceremony), and the quiesced/quarantined states are unreachable.
    pub(super) key_move_ceremony_enabled: bool,
    /// Topics this daemon records durably (ADR-0023 §4 opt-in; from
    /// `[history] record_topics`). Local ingest option only.
    pub(super) history_record_topics: Vec<String>,
    /// The `[history]` config as loaded — surfaced by `/history/stats` so
    /// operators can see the retention bounds in force.
    pub(super) history_config: x0x::history::HistoryConfig,
    /// Unix timestamp (ms) of the last owner-authenticated message-history
    /// read; initialized to daemon start time so restarts do not trigger
    /// early no-reader age eviction.
    pub(super) last_owner_read_ms: std::sync::atomic::AtomicU64,
    /// The `[groups]` config as loaded — the ADR-0064 §1b mandate grace
    /// window consulted by the MemberAdded enforcement arm and surfaced
    /// (derived) in `/diagnostics/groups` capability phases.
    pub(super) groups_config: DaemonGroupsConfig,
    /// Problem-report delivery settings (`[report]`, #2157).
    pub(super) report_config: DaemonReportConfig,
    /// Outbound stream correlation and push replay tracker for `a2a_events`.
    pub(super) a2a_tracker: Arc<super::a2a_events::A2aEventTracker>,
    /// Live REST `/subscribe` forwarders, keyed by subscription id.
    ///
    /// #1288 row 2: the shutdown drain takes this map after cancelling
    /// `shutdown_started`. `subscribe` checks that token under this lock
    /// and does not admit a forwarder the drain will not join. A topic in
    /// `[history] record_topics` makes the forwarder hold `history.db`.
    pub(super) subscriptions: RwLock<HashMap<String, RestSubscription>>,
    pub(super) task_lists: RwLock<HashMap<String, TaskListHandle>>,
    pub(super) kv_stores: RwLock<HashMap<String, KvStoreHandle>>,
    /// Persisted task-list/kv-store subscription manifest so registrations
    /// survive a daemon restart (rehydrated after `join_network`; see
    /// `crdt_subscriptions`).
    pub(super) crdt_subscriptions: RwLock<super::crdt_subscriptions::CrdtSubscriptionManifest>,
    /// Disk location for the CRDT subscription manifest (instance data dir,
    /// alongside `directory-subscriptions.json`).
    pub(super) crdt_subscriptions_path: PathBuf,
    /// Directory holding per-store KV state snapshots
    /// (`kv-stores/<store-id-hex>.bin`). Restored on create/join/rehydrate so
    /// store contents — and in particular `AppendOnly` immutability knowledge
    /// — survive a daemon restart instead of coming back as empty replicas.
    pub(super) kv_store_state_dir: PathBuf,
    /// Directory holding per-list task-list state snapshots
    /// (`task-lists/<list-id-hex>.bin`, issue #557). Restored on
    /// create/join/rehydrate so task content survives a daemon restart even
    /// when no live replica holds it.
    pub(super) task_list_state_dir: PathBuf,
    /// Serializes snapshot-and-write of `crdt-subscriptions.json` so an older
    /// in-memory snapshot cannot rename over a newer one after a concurrent
    /// `crdt_subscriptions::record` (the snapshot-after-unlock lost update).
    /// Mirrors `named_groups_persistence_lock`.
    pub(super) crdt_subscriptions_persistence_lock: Mutex<()>,
    /// Per-`(kind,id)` reservation locks serialising the full
    /// create/join → insert-handle → persist-manifest transaction for CRDT
    /// subscriptions. Shared by REST handlers and rehydration so concurrent
    /// same-`(kind,id)` requests cannot interleave handle insertion with
    /// failure rollback, and REST-vs-rehydrate cannot spawn duplicate
    /// long-lived sync listeners. Keyed by `"{kind}:{id}"`.
    pub(super) crdt_handle_locks: RwLock<HashMap<String, Arc<Mutex<()>>>>,
    pub(super) named_groups: super::reseat_scope::ScopedGroupMap<x0x::groups::GroupInfo>,
    /// Orders every GSS encrypted KV seal/publish with authoritative roster
    /// transactions. Writers hold it through durability or rollback.
    pub(super) gss_publication_gate: Arc<RwLock<()>>,
    /// Orders roster snapshots sent to gossip after committed mutations.
    /// It holds the roster last published for each group (by stable ID;
    /// `None` = withdrawn), which a held-back group keeps (#1570).
    pub(super) group_roster_gossip_lock: Mutex<GossipRosterHints>,
    pub(super) named_groups_path: PathBuf,
    /// Issue #451: disk location of the Home-Suite sidecar
    /// (`home-suite-groups.json`) — the AUTHORITATIVE durable state for
    /// owner-certified groups. `named_groups_path` holds only legacy-safe
    /// placeholders for those entries so pre-ADR-0038 binaries can parse
    /// (and downgrade-run) the same data dir without the #451 crash loop.
    pub(super) home_suite_groups_path: PathBuf,
    /// Serializes snapshot-and-write of `named_groups.json` so an older
    /// snapshot cannot rename over a newer recovered KeyPackage.
    pub(super) named_groups_persistence_lock: Mutex<()>,
    /// Set when a roster rename is visible but its parent-directory fsync did
    /// not complete. Metadata applies must re-save the exact visible roster to
    /// `Durable` before consulting it for another state transition.
    pub(super) named_groups_requires_durability_confirmation: AtomicBool,
    /// Background metadata listeners for named groups (one per group id).
    pub(super) group_metadata_tasks: RwLock<HashMap<String, ListenerRegistration>>,
    /// Cached group cards discovered via gossip or imported from peers.
    pub(super) group_card_cache: RwLock<HashMap<String, x0x::groups::GroupCard>>,
    /// Local trust provenance paired with each entry in `group_card_cache`.
    pub(super) group_card_trust: RwLock<HashMap<String, x0x::groups::CachedCardTrust>>,
    /// Persistent monotonic register of owner-signed delegation floors,
    /// decoupled from the 24 h card cache.
    pub(super) delegation_floors: RwLock<x0x::groups::DelegationFloorRegister>,
    /// Disk location for `delegation_floors` persistence.
    pub(super) delegation_floors_path: PathBuf,
    /// Serialises durable saves of `delegation_floors`, tracking the highest
    /// persisted `mutation_gen` and last successful save time for debouncing.
    pub(super) delegation_floors_persistence_lock: Mutex<DelegationFloorsPersistenceState>,
    /// Persistent user-key and agent-key succession ledger (`user-succession.bin`, #2478 / #2750).
    pub(super) succession: Arc<std::sync::RwLock<x0x::succession::SuccessionStore>>,
    /// Disk location for `user-succession.bin`.
    pub(super) succession_path: PathBuf,
    /// Phase C.2: per-shard cache of signed cards received via
    /// `x0x.directory.{tag|name|id}.{N}` gossip topics.
    pub(super) directory_cache: RwLock<x0x::groups::DirectoryShardCache>,
    /// Phase C.2: persistent set of shard subscriptions. Survives
    /// daemon restart (see `directory_subscriptions_path`).
    pub(super) directory_subscriptions: RwLock<x0x::groups::SubscriptionSet>,
    /// Phase C.2: disk location for subscription persistence.
    pub(super) directory_subscriptions_path: PathBuf,
    /// Phase C.2: background shard-listener tasks, keyed by (kind, shard).
    pub(super) directory_tasks:
        RwLock<HashMap<(x0x::groups::ShardKind, u32), tokio::task::JoinHandle<()>>>,
    /// Phase C.2: digest anti-entropy interval in seconds.
    pub(super) directory_digest_interval_secs: u64,
    /// Phase C.2: startup shard resubscribe jitter window in milliseconds.
    pub(super) directory_resubscribe_jitter_ms: u64,
    /// Phase E: per-group ring buffer of validated public messages.
    /// Keyed by `group_id`. Bounded by `PUBLIC_MESSAGE_HISTORY_CAP`.
    pub(super) public_messages: RwLock<HashMap<String, Vec<x0x::groups::GroupPublicMessage>>>,
    /// Phase E: background listener tasks on public-chat topics.
    pub(super) public_message_tasks: RwLock<HashMap<String, tokio::task::JoinHandle<()>>>,
    /// #1964: per-requester cooldown for directory pull answers (bounded).
    pub(super) directory_pull_cooldown:
        std::sync::Mutex<super::routes::named_groups::PullResponseCooldown>,
    /// ADR-0040 delegation registry: per-group index of delegation
    /// envelopes whose carriers are durably committed in THIS daemon's
    /// history. Lazily rebuilt from history (crash/restart re-derives from
    /// the durable store — the single effectiveness rule, blocker 28).
    pub(super) delegation_index:
        RwLock<HashMap<String, crate::server::delegations::DelegationIndex>>,
    /// ADR-0040 GLOBAL delegation-id registry (review r3): one issuance id
    /// may name one envelope, ever, across ALL groups — keyed globally so
    /// cross-group id reuse is rejected, not just within-group replay.
    pub(super) delegation_ids: RwLock<std::collections::HashMap<[u8; 16], [u8; 32]>>,
    /// Per-daemon ML-KEM-768 keypair used to open `SecureShareDelivered`
    /// envelopes addressed to this agent. Public half is published in the
    /// `/agent` response and in `JoinRequestCreated` so other daemons can
    /// seal to us. Replaces the earlier publicly-derivable envelope key.
    pub(super) agent_kem_keypair: Arc<x0x::groups::kem_envelope::AgentKemKeypair>,
    pub(super) contacts: Arc<RwLock<ContactStore>>,
    /// ADR-0036 daemon self-profile (human/agent/machine names). Mutated by
    /// `PUT /profile`, persisted at `profile_path` (`<data_dir>/profile.json`).
    pub(super) profile: RwLock<x0x::profile::SelfProfile>,
    /// On-disk location of the self-profile.
    pub(super) profile_path: PathBuf,
    pub(super) mls_groups: super::reseat_scope::ScopedGroupMap<x0x::mls::MlsGroup>,
    #[allow(dead_code)]
    pub(super) mls_groups_path: PathBuf,
    /// Authority-signed MemberAdded results staged by an anchor for joiner polling.
    pub(super) pending_join_results: RwLock<HashMap<String, PendingJoinResult>>,
    /// #646: per-(stable group, roster root) slots for the content-addressed
    /// base-roster fetch of v6 invites — the joins parked on that key, each
    /// bound to the inviter its invite names. Replies are never cached.
    pub(super) base_roster_fetch_slots:
        StdMutex<HashMap<String, Vec<crate::server::routes::named_groups::BaseRosterWaiter>>>,
    /// Chunk reassembly state for multi-chunk v6 base-roster replies (>128
    /// Active+Banned entries). Only populated while a matching waiter is
    /// parked and cleared on waiter drop or completion.
    pub(super) base_roster_chunk_buffers: StdMutex<
        HashMap<
            (String, x0x::identity::AgentId),
            crate::server::routes::named_groups::BaseRosterChunkAssembly,
        >,
    >,
    /// Explicit local `POST /groups/:id/open-join` requests keyed by
    /// `(stable_group_id, authority_agent_id) -> requested_at` (5-min TTL,
    /// bounded to 64 entries) so `public_group_bootstrap` admits the
    /// authority's snapshot only for an open-join this daemon initiated.
    pub(super) pending_open_joins:
        StdMutex<HashMap<(String, x0x::identity::AgentId), std::time::Instant>>,
    /// Signed rejoin (#2986): this node's saved departures, and the questions
    /// it has asked as an admin.
    pub(super) rejoin: crate::server::routes::named_groups::RejoinRuntime,
    /// Expected inviter for a pending TreeKEM join-result response, keyed by
    /// stable group id + joining member id. Transient process-local state.
    pub(super) expected_join_result_inviters: StdMutex<HashMap<String, ExpectedJoinResultInviter>>,
    /// TreeKEM Welcome blobs staged by an anchor for pull-based delivery.
    pub(super) pending_welcomes: RwLock<HashMap<String, PendingWelcome>>,
    /// Bounded per-seat/per-group rate limiter for opt-in authority key resend (#3000).
    pub(super) authority_key_resend: StdMutex<AuthorityKeyResendLimiter>,
    /// In-progress pulled TreeKEM Welcome blob receives, keyed by blake3 id.
    pub(super) pending_welcome_receives: RwLock<HashMap<String, PendingWelcomeReceive>>,
    /// Waiters blocked on a Welcome blob receive completing.
    pub(super) pending_welcome_waiters: RwLock<HashMap<String, Vec<WelcomeFetchWaiter>>>,
    /// Per-active Welcome blob transfer ack slots.
    pub(super) pending_welcome_acks: RwLock<HashMap<String, Arc<FileChunkAckSlot>>>,
    /// One cancellable owner-side stream per staged Welcome.
    /// `None` closes admission during shutdown under the same lock as replacement.
    pub(super) pending_welcome_streams: Mutex<Option<HashMap<String, tokio::task::JoinHandle<()>>>>,
    /// #1269: detached best-effort tasks that capture the Agent or this
    /// AppState: named-group event direct deliveries (immediate and
    /// delayed), the terminal-event and delegation-carrier redelivery
    /// schedules, legacy join work, control-blob fetches and sends, the
    /// owner-side join-result and Welcome fetch handlers, the delayed card
    /// and chat publishes of `POST /groups`, and since #1274 the public
    /// message fan-out race (gossip publish and member unicasts), the
    /// one-shot predecessor-relay offer used when the durable offer
    /// obligation could not be persisted, the member-keyed KeyPackage
    /// catch-up requests, the KV-store delta direct deliveries and the
    /// outgoing file-chunk streams, and since #1288 the WebSocket session
    /// loop and its child tasks (the writer, the direct-message, call, and
    /// keepalive forwarders, the shared and per-session topic forwarders,
    /// and the queued GUI reveal that waits on a full outbound queue). None
    /// of them owns a write that an abort
    /// could cut: the most a send leaves behind is the outbound DM history
    /// row that `Agent::send_direct_with_history` enqueues synchronously
    /// after a successful send, and the history writer owns that
    /// transaction. `None` closes admission during shutdown; the shutdown
    /// tail drains them with the other server tasks (grace, then abort), so
    /// none of them keeps the Agent and its exclusive `history.db`
    /// connection alive after `shutdown_and_wait`.
    pub(super) detached_tasks: StdMutex<Option<Vec<tokio::task::JoinHandle<()>>>>,
    /// Spawn-site labels for tasks in [`Self::detached_tasks`], keyed by task
    /// id. Lock order: `detached_tasks`, then this.
    pub(super) detached_task_labels:
        StdMutex<HashMap<tokio::task::Id, &'static std::panic::Location<'static>>>,
    /// #1269 r2: admitted applies that persist group state (a pulled
    /// control blob's apply, the owner-certificate join retry) and, since
    /// #1275, every apply a server listener runs for an event it received
    /// (named-group metadata, join results, catch-up responses, group
    /// bootstraps, predecessor relays, KV-store deltas, certificate
    /// hydrations), and since #1274 the owner-sync profile catch-up write.
    /// Shutdown never aborts them: an abort inside an atomic
    /// write or its journal step would leave the persisted state torn, or
    /// leave a blocking write running after the daemon released its locks.
    /// `None` closes admission (an apply that has not started is refused);
    /// the shutdown tail then awaits the admitted ones, bounded, before the
    /// Agent stops.
    pub(super) shielded_tasks: StdMutex<Option<Vec<tokio::task::JoinHandle<()>>>>,
    /// #1269 r2: cancelled when the shutdown drain starts. A network wait
    /// inside a shielded apply (the joiner's Welcome fetch) selects on it,
    /// so the apply takes its ordinary failure path instead of waiting out
    /// a peer that can no longer answer while shutdown waits for it.
    pub(super) shutdown_started: tokio_util::sync::CancellationToken,
    /// ADR 0107 (review r2): every in-flight join-artifact egress task
    /// (join-result send, control-blob staging and chunk sends), keyed by
    /// `(group id, recipient hex)`. Registered under the group's membership
    /// lock before it runs; a removal or ban aborts and awaits them inside
    /// its critical section, before it commits.
    pub(super) join_artifact_egress: StdMutex<JoinArtifactEgressRegistry>,
    /// #1274 r3: the shutdown drain's completion fence for join-artifact
    /// egress. One `AbortHandle` per accepted egress task, pushed under the
    /// `join_artifact_egress` lock when the task is registered, and pruned
    /// only once the task is finished. A task's own cleanup and the
    /// removal/ban quiesce edit the registry above, so registry emptiness
    /// does not prove that a task has released what it captured; a
    /// finished task has. Tokio drops a task's future, and with it every
    /// owner the future captured, before it marks the task complete
    /// (tokio 1.53 `runtime/task/harness.rs`: `poll_future` stores the
    /// output, replacing the future, and `cancel_task` drops it, both
    /// before `complete()` sets COMPLETE, which `AbortHandle::is_finished`
    /// reads). Lock order: `join_artifact_egress`, then this.
    pub(super) join_artifact_egress_owners: StdMutex<Vec<tokio::task::AbortHandle>>,
    /// ADR 0107 (review r2; r5 G6): fair, coalescing admission for Welcome
    /// `FetchRequest` handlers, which run off the single Welcome listener
    /// loop (they can wait on a group membership lock): one in-flight
    /// handler per Welcome, a per-group share and a global cap.
    pub(super) welcome_fetch_admission: crate::server::routes::named_groups::FairAdmission,
    /// #2202: bounds the Welcome `ChunkAck` sends that run off the Welcome
    /// listener, so a slow ack never blocks the frames queued behind it.
    pub(super) welcome_ack_sends: Arc<tokio::sync::Semaphore>,
    /// ADR 0107 (r5 G7): fair, coalescing admission for join-result
    /// `FetchRequest` handlers, which run off the shared join-result
    /// listener: one in-flight handler per `(group, member)`, a per-group
    /// share and a global cap.
    pub(super) join_result_fetch_admission: crate::server::routes::named_groups::FairAdmission,
    /// #646 (review r6): fair, coalescing admission for base-roster serve
    /// handlers — its OWN pool (never shared with join-result fetch
    /// recovery), coalesced per invite by the secret hash, with a small
    /// per-group share and global cap.
    pub(super) base_roster_serve_admission: crate::server::routes::named_groups::FairAdmission,
    /// ADR 0107 (r5 G8): fair, coalescing admission for join-result chunk
    /// tasks: one in-flight task per chunk, a per-group share and a global
    /// cap. A fetch is validated (staged copy, existing sequence) first.
    pub(super) join_result_chunk_admission: crate::server::routes::named_groups::FairAdmission,
    /// ADR 0107 (r6 P3): fair, coalescing admission for inline join-result
    /// egress tasks: one in flight per `(group, recipient)` (the ticket
    /// lives in the task), a per-group share and a global cap.
    pub(super) join_result_egress_admission: crate::server::routes::named_groups::FairAdmission,
    /// Bounded, process-local exact-byte transfers for oversized named-group
    /// direct events and join results. No control payload is persisted.
    pub(super) control_blobs: crate::server::routes::ControlBlobState,
    /// Bounded per-group queue for verified TreeKEM membership events that
    /// arrived before local TreeKEM readiness or ahead of our state frontier.
    pub(super) treekem_pending_events:
        RwLock<HashMap<String, VecDeque<PendingTreeKemMetadataEvent>>>,
    /// #878 r4 (review finding 2): one in-flight oversized join-result
    /// staging task per (group, recipient) — a 1-permit semaphore each;
    /// duplicates are dropped while a staging is running (the recipient
    /// can re-request; the reference it fetches is byte-identical).
    pub(super) join_result_staging_guards: StdMutex<
        HashMap<(String, crate::identity::AgentId), std::sync::Arc<tokio::sync::Semaphore>>,
    >,
    /// #876: signed `MemberRoleUpdated` events that arrived before their
    /// target member was seated locally (the member's `MemberAdded` blob
    /// was still in flight behind the control-blob staging budget). Parked,
    /// never dropped; replayed after the group's next accepted
    /// `MemberAdded`. Bounded per group (`PARKED_ROLE_UPDATE_CAP`).
    pub(super) parked_role_updates: StdMutex<HashMap<String, Vec<ParkedRoleUpdate>>>,
    /// #1573 (ADR 0110 §3): signed GSS `MemberRemoved`/`MemberBanned`
    /// events that rotate the secret epoch and arrived before this
    /// survivor holds the new epoch's secret. The head stays at the parent
    /// until the `SecureShareDelivered` share installs; the share replays
    /// them. Bounded per group (`PARKED_ROLE_UPDATE_CAP`).
    pub(super) parked_gss_removals: StdMutex<HashMap<String, Vec<ParkedRoleUpdate>>>,
    /// #1573 (#1508/#1533 rc13): the durable side of the GSS share hold.
    /// Parked removals above and held crypto-only exclusions are written to
    /// `gss-share-holds/` and loaded again at restart, so no time limit or
    /// restart resumes sealing under the removed member's secret.
    pub(in crate::server) gss_share_holds: crate::server::routes::named_groups::GssShareHolds,
    /// #1663 review P2: republish frames (`X0XKR1`) still owed to
    /// recipients whose verified advert was missing or expired at the
    /// send, or whose send failed, keyed by the group's stable id. The
    /// sweep in `key_republish.rs` retries them; the startup pass rebuilds
    /// the debt after a restart (the seat stays selected until its share
    /// seals). Memory-only by design: dropping the state drops the debt.
    pub(super) key_republish_pending: StdMutex<
        std::collections::BTreeMap<String, super::routes::named_groups::PendingKeyRepublish>,
    >,
    /// True while this state's pending-republish sweep task runs; the task
    /// clears it when nothing is owed. A second daemon has its own flag.
    pub(super) key_republish_sweep_armed: std::sync::atomic::AtomicBool,
    /// #447: `MemberJoined` events rejected ONLY for missing OwnerCertified
    /// certificate evidence (retryable), retained so the authority can
    /// re-apply them once the joiner's announce blob resolves. Keyed by
    /// `join_result_key(stable_group_id, member)`. Bounded + TTL-pruned.
    pub(super) owner_cert_pending_joins:
        RwLock<HashMap<String, crate::server::routes::named_groups::PendingOwnerCertJoin>>,
    /// #458 r3: map keys of UNCONFIRMED join stubs (inserted in memory by
    /// `POST /groups/join`, not yet durable). Every named_groups.json
    /// serialization EXCLUDES them, so no unrelated group save can durably
    /// capture a stub before its `MemberAdded` lands. Cleared when the
    /// group's next durable persist happens (the confirmation itself) and
    /// on restart (the set is memory-only; the stub was never on disk).
    pub(super) pending_join_stubs: StdMutex<std::collections::HashSet<String>>,
    /// #824: true while startup Home provisioning is deferred, waiting for
    /// a successful owner-sync session (or its rank-scaled deadline) to deliver the canonical Home
    /// pointer. `GET /home` reports `provisioning_pending` meanwhile.
    pub(super) home_provisioning_deferred: AtomicBool,
    /// #477: authority-side staged join refusals, keyed
    /// `(group_id, member_agent_id, attempt_id)` — terminal facts with a
    /// lazy ML-DSA signature materialized on first capable serve. Bounded
    /// (1024) and TTL-swept alongside `pending_join_results`.
    pub(super) pending_join_refusals: StdMutex<HashMap<String, PendingJoinRefusal>>,
    /// ADR 0108 §8 (#1575): member-side staged join pending notices, keyed
    /// `(group_id, member_agent_id, attempt_id)` like the staged refusals.
    /// Typed local state for held join attempts; the signed wire body
    /// materializes lazily at the first capable serve (§8) under
    /// `join_pending_notice_sign_limiter`. Memory-only, TTL-swept at the
    /// join staging lifetime.
    pub(super) pending_join_notices:
        StdMutex<HashMap<String, crate::server::routes::named_groups::PendingJoinNotice>>,
    /// ADR 0108 §8: the notice lazy-signing limiter — the #477 limiter
    /// shape (per-(group, member) tokens + a global bucket) with the same
    /// values as the refusals while §8 Q3 stays open with David.
    pub(super) join_pending_notice_sign_limiter:
        StdMutex<crate::server::routes::named_groups::JoinRefusalSignLimiter>,
    /// #477: joiner-side pending-join attempt registry, keyed
    /// `join_result_key` — the attempt id, the pinned inviter, and the
    /// poll task handle, so a typed refusal / timeout / seat can
    /// compare-finalize exactly this attempt's state.
    pub(super) pending_join_attempts: StdMutex<HashMap<String, PendingJoinAttempt>>,
    /// #477: joiner-side terminal outcomes, keyed by the LOCAL group key —
    /// served by `GET /groups/:id/join-status` (and the 404 path after the
    /// stub is finalized away). Process-local; a restart clears them.
    pub(super) last_join_outcomes: StdMutex<HashMap<String, LastJoinOutcome>>,
    /// #477 A2: the refusal lazy-signing limiter (per-member tokens +
    /// global bucket; bounded).
    pub(super) join_refusal_sign_limiter: StdMutex<JoinRefusalSignLimiter>,
    /// #458 r3: intervening state-commits delivered with a join-result
    /// response, keyed by `join_result_key` — consumed (and verified) by
    /// the joiner's chain-verified adoption. Transient, single-apply scope.
    pub(super) pending_adoption_chains:
        StdMutex<HashMap<String, Vec<x0x::groups::state_commit::RetainedCommit>>>,
    /// #458 r5: owner-signed head attestations delivered with a join
    /// result, keyed by `join_result_key` — the CAS anchor consumed (and
    /// verified) by the joiner's chain-verified adoption. Single-apply.
    pub(super) pending_head_attestations:
        StdMutex<HashMap<String, crate::server::routes::named_groups::HeadAttestation>>,
    /// Serializes the per-joiner join-result context lifecycle
    /// (chain/attestation insertion → apply → removal) keyed by
    /// `join_result_key`, so a detached fetch task delivering a stale
    /// bound result can never clobber the context of a concurrently
    /// applying current result. Lock order: this mutex is always acquired
    /// BEFORE the group membership lock inside apply; nothing acquires it
    /// while holding the membership lock.
    pub(super) pending_join_result_processing:
        StdMutex<HashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>>,
    /// ADR 0028: bounded per-group queue for `JoinRequestApproved` events that
    /// arrived before their matching `JoinRequestCreated` predecessor. The
    /// approval is retained without mutating group state and drained after
    /// each accepted state advance or restart restoration.
    pub(super) causal_approval_queue: RwLock<HashMap<String, VecDeque<PendingCausalApproval>>>,
    /// ADR 0028: per-group relay outbox for requester-signed predecessor
    /// envelopes. The authority persists the exact V2 bytes and relays them
    /// to active witnesses on a bounded retry schedule.
    pub(super) predecessor_relay_outbox: RwLock<HashMap<String, Vec<PredecessorRelayObligation>>>,
    /// ADR 0028 B3: digests rejected by conflict, keyed by group_id.
    /// Prevents re-admission of a conflicting entry after restart.
    /// Finding 4: entries carry timestamps for deterministic oldest-first.
    pub(super) causal_conflict_tombstones:
        RwLock<HashMap<String, Vec<crate::server::routes::named_groups::ConflictTombstoneEntry>>>,
    /// ADR 0028 B6: completed relay obligation tombstones, keyed by group_id.
    /// Pruned from the live retry outbox after all targets delivered; retained
    /// for the B8 approval precondition check.
    pub(super) completed_relay_tombstones:
        RwLock<HashMap<String, Vec<crate::server::routes::named_groups::CompletedRelayTombstone>>>,
    /// ADR 0028: disk location for the durable causal approval queue sidecar.
    pub(super) causal_approval_queue_path: PathBuf,
    /// ADR 0028: disk location for the durable predecessor relay outbox.
    pub(super) predecessor_relay_outbox_path: PathBuf,
    /// ADR 0030 §5: durable signed-public bootstrap obligations, keyed by an
    /// exact binding over recipient, stable group, committed frontier, and
    /// canonical typed-payload digest. Entries survive daemon restart and are
    /// removed only by a frontier-matching v2 application ACK or by a
    /// committed membership cancellation.
    pub(super) public_group_bootstrap_outbox:
        RwLock<HashMap<String, PublicGroupBootstrapObligation>>,
    /// ADR 0030 §5: disk location for the bootstrap outbox sidecar.
    pub(super) public_group_bootstrap_outbox_path: PathBuf,
    /// Serializes snapshot-and-write of the causal approval queue sidecar so
    /// an older snapshot cannot rename over a newer conflict tombstone.
    pub(super) causal_approval_queue_persistence_lock: Mutex<()>,
    /// Serializes snapshot-and-write of the predecessor relay outbox sidecar
    /// so an older snapshot cannot rename over a newer completed receipt.
    pub(super) predecessor_relay_outbox_persistence_lock: Mutex<()>,
    /// #908: the REQUESTER's durable predecessor-offer obligations, keyed
    /// by group id (obligation identity is `(group, request_id)`). The
    /// requester persists the exact signed envelope it offered to the
    /// authority and retries on a bounded schedule until the authority
    /// ACKs or the join resolves. See
    /// `routes::named_groups::requester_offer`.
    pub(super) requester_offer_outbox: RwLock<HashMap<String, Vec<RequesterOfferObligation>>>,
    /// #908: disk location for the requester offer outbox sidecar.
    pub(super) requester_offer_outbox_path: PathBuf,
    /// #908: serializes snapshot-and-write of the requester offer outbox
    /// sidecar (the relay outbox's discipline).
    pub(super) requester_offer_outbox_persistence_lock: Mutex<()>,
    /// #1109: durable `POST /direct/send` obligations (`deliver_until_ms`),
    /// keyed by recipient. See `routes::direct_outbox`.
    pub(super) direct_send_outbox: crate::server::routes::direct_outbox::DirectSendOutbox,
    /// Serializes bootstrap outbox mutation and durable replacement. The retry
    /// worker never holds this while awaiting network delivery.
    pub(super) public_group_bootstrap_outbox_persistence_lock: Mutex<()>,
    /// #946 r2: requester-side per-digest suppression for group-scoped
    /// certificate fetches (in-flight dedup + 60 s negative cache).
    pub(super) cert_fetch_requested:
        StdMutex<std::collections::HashMap<String, tokio::time::Instant>>,
    /// #946: responder-side suppression deadline per (stable group id,
    /// digest) — the answer rate limit and the miss negative cache.
    pub(super) cert_fetch_answered:
        StdMutex<std::collections::HashMap<String, tokio::time::Instant>>,
    /// #946: the current certificate-unobtainable refusal window per
    /// (stable group id, joining member) — the typed refusal is staged only
    /// after CERT_EVIDENCE_DEADLINE_MS of continuous refusals.
    pub(super) cert_unresolvable_since: StdMutex<
        std::collections::HashMap<String, crate::server::routes::named_groups::CertEvidenceStamp>,
    >,
    /// ADR 0028 B5: write-ahead journal for the cross-file B8 operation
    /// (outbox refresh + roster save). Set before the outbox refresh save;
    /// cleared after both saves succeed. On restart, a pending entry triggers
    /// compensation (restore outbox if roster lacks the approval).
    pub(super) pending_b8_compensation:
        Mutex<Option<crate::server::routes::named_groups::PendingB8Compensation>>,
    /// Watson item 5: in-memory pending listener admission journal.
    /// Mirrors the durable sidecar field. Cleared after both request apply
    /// and obligation save complete.
    ///
    /// Single-writer invariant: after startup, only the predecessor-relay
    /// typed-DM receiver task writes this slot
    /// (`handle_predecessor_relay_typed_payload`), and that task awaits each
    /// payload to completion in arrival order. The startup loader
    /// (`load_predecessor_relay_outbox`) writes it before that task runs.
    /// The #1840 release therefore takes the slot without an identity
    /// re-check: the marker it finds is the one the same call wrote or
    /// matched. A second writer, or a concurrent receiver, must add that
    /// re-check first.
    pub(super) pending_listener_admission:
        Mutex<Option<crate::server::routes::named_groups::PendingListenerAdmission>>,
    /// Issue #1840: join requests the authority refused only because the
    /// requester sealed over a head that is partial or used, in arrival
    /// order. Memory only; rebuilt from the requesters' re-offers.
    pub(super) join_sequencer:
        Mutex<crate::server::routes::named_groups::join_sequence::JoinSequencer>,
    /// Bounded per-group log of locally authored/applied TreeKEM membership
    /// events used to satisfy explicit catch-up requests.
    pub(super) treekem_event_log: RwLock<HashMap<String, VecDeque<NamedGroupMetadataEvent>>>,
    /// Bounded member-keyed cache of verified TreeKEM key-package-bearing
    /// `MemberJoined` recovery records. It retains inviter-authority-attested
    /// records and independently witnessed provisional records under the same
    /// global count/byte limits, and owns lifecycle pruning, serialized
    /// persistence, dirty retry state, and diagnostics.
    pub(super) treekem_member_key_packages: super::routes::TreeKemMemberKeyPackageCache,
    /// Anti-spam throttle for outbound catch-up requests. It runs on the
    /// runtime clock, as the catch-up rounds do (#1427).
    pub(super) treekem_catchup_throttle: RwLock<HashMap<String, tokio::time::Instant>>,
    /// #1357 (ADR 0110 §2): the catch-up pages this daemon is sending now.
    /// Each served request sends its page on its own task, so a slow or
    /// unreachable requester never holds the catch-up listener (and the
    /// head-round answers queued behind it). The permits bound those tasks.
    pub(super) treekem_catchup_serve_slots: Arc<tokio::sync::Semaphore>,
    /// #1427: per group key, the epoch-ahead traffic seen while an
    /// epoch-ahead catch-up task runs for that group. An entry means one
    /// task runs; each later observation updates the entry.
    pub(super) treekem_epoch_ahead_targets:
        Mutex<HashMap<String, crate::server::routes::named_groups::EpochAheadTarget>>,
    /// #1427: the keys of the TreeKEM groups whose start catch-up has not
    /// succeeded since an outage past the last metadata resend. The
    /// outage record on disk stays until this set is empty.
    pub(super) treekem_start_catchup_pending: std::sync::Mutex<std::collections::HashSet<String>>,
    /// #1427: the daemon's one reconnect gate. Every removal of a pending
    /// mark goes through it, so a later pass's mark is not lost.
    pub(super) treekem_reconnect_gate:
        Arc<crate::server::routes::named_groups::TreeKemReconnectGate>,
    /// #1427: true once the network join task has ended (Ok or Err). A
    /// start catch-up waits for it, in any order, and then asks again for
    /// each group that is still pending.
    pub(super) treekem_network_join_ended: tokio::sync::watch::Sender<bool>,
    /// #1427: how many start catch-up passes this daemon began. A pass is
    /// one run of the start catch-up for one group, which runs up to 16
    /// catch-up cycles; a group gets a first pass at start and at most one
    /// more after the network join. Diagnostics only.
    pub(super) treekem_start_catchup_passes: std::sync::atomic::AtomicU64,
    /// #1427: how many reconnect catch-up passes this daemon began. A
    /// reconnect pass runs the start catch-up for every TreeKEM group after
    /// the node had no connected peer for longer than the last metadata
    /// resend. Diagnostics only.
    pub(super) treekem_reconnect_catchup_passes: std::sync::atomic::AtomicU64,
    /// #1427: orders the writes and the removal of the outage record. A
    /// pass marks its groups pending and keeps the record under this
    /// lock, and the last finished group removes the record under it only
    /// when no group is pending, so a removal never follows a new mark.
    pub(super) treekem_catchup_record_lock: tokio::sync::Mutex<()>,
    /// #1657 (ADR 0110 §3): the latest typed TreeKEM catch-up refusal
    /// this daemon received, per group, keyed by the group id its own
    /// request used. Surfaced in the operator log at receive time and
    /// kept here so tests (and a later diagnostics surface) can read
    /// which revocation a peer named, from which peer, and when. A
    /// refusal for a group this node does not hold records nothing
    /// (review finding 2), so the map is bounded by the local groups.
    pub(super) treekem_catchup_refusals: StdMutex<HashMap<String, TreeKemCatchupRefusalNote>>,
    /// Issue #1840: when (Unix millis) and to which requester this
    /// authority last sent a join-request outcome, per refused envelope
    /// digest. It limits the outcome to one per digest per interval;
    /// `join_request_outcome` prunes it and caps it per requester and in
    /// total.
    pub(super) join_request_outcome_sends:
        StdMutex<HashMap<[u8; 32], (u64, crate::identity::AgentId)>>,
    /// Issue #1094 D1: grantee-side reads waiting for their reply.
    pub(super) data_read_waiters: StdMutex<crate::server::data_read::DataReadWaiters>,
    /// Issue #1094 D1: granted-agent side, per-sender serve counters.
    pub(super) data_read_serve_limits: StdMutex<crate::server::data_read::DataReadServeLimits>,
    /// Granted-agent side: opted-in active `ShareCap::Data` invalidation watchers.
    pub(super) data_watch_registry: StdMutex<crate::server::data_watch::DataWatchRegistry>,
    /// Grantee side: verified `grant.data_changed` tracker for dedupe and `?backfill`.
    pub(super) data_changed_tracker: StdMutex<crate::server::data_read::DataChangedTracker>,
    /// Per-group serialization for authoritative membership mutations. The
    /// owner-side `MemberJoined`→`MemberAdded` add (and every other membership
    /// apply) is a read-modify-write that loads `info`, mutates a clone, mutates
    /// the live MLS tree, then commits the roster — across several locks, not
    /// one. The gossip metadata listener and the direct-channel listener call
    /// `apply_named_group_metadata_event` for the same group concurrently, so
    /// without serialization two stale clones can both pass the
    /// `has_active_member` check, both consume the bearer invite, and double-add
    /// to the MLS tree (the second add fails "already a member") while the
    /// roster is clobbered or never committed — leaving tree and roster
    /// permanently diverged. This per-group mutex serializes those applies so
    /// the second observes the committed add and cleanly no-ops.
    pub(super) group_membership_locks: RwLock<HashMap<String, Arc<Mutex<()>>>>,
    /// Since when each group id has had per-group memory but no stored
    /// record; the left-group sweeper reads it.
    pub(super) left_group_clock: crate::server::routes::named_groups::LeftGroupClock,
    /// Live real-TreeKEM groups (ADR-0012), keyed by group-id hex. Each is
    /// wrapped in its own async mutex so a group's encrypt/decrypt/commit op
    /// and the snapshot-persist that follows it are serialized per group
    /// without blocking other groups (and without holding the map lock across
    /// disk IO). Snapshots persist under [`Self::treekem_dir`].
    pub(super) treekem_groups:
        super::reseat_scope::ScopedGroupMap<Arc<tokio::sync::Mutex<x0x::mls::TreeKemMlsGroup>>>,
    /// ADR 0109 §3 step 2 (#1699): the open re-seat stagings, whose staged
    /// joins use the staging slot of the three group maps.
    pub(super) reseat_stagings: super::reseat_scope::ReseatStagings,
    /// Directory holding `<group_id>.snap` snapshots and `<group_id>.journal`
    /// TreeKEM persistence journals (mode 0600).
    pub(super) treekem_dir: PathBuf,
    /// ADR 0110 S4: revocation-eviction obligations and budgets.
    pub(super) revocation_evictions: super::routes::named_groups::S4Runtime,
    /// ADR 0109 S3: ownerless attestation and manual re-seat runtime.
    pub(super) group_recovery: super::routes::named_groups::S3Runtime,
    /// Active WebSocket sessions.
    pub(super) ws_sessions: RwLock<HashMap<String, WsSession>>,
    /// Shared WS topic state (single lock for channel + subscribers + forwarder per topic).
    pub(super) ws_topics: RwLock<HashMap<String, SharedTopicState>>,
    /// Per-WS-outbound-queue observability (drop / slow-consumer-close counters).
    pub(super) ws_outbound_stats: Arc<WsOutboundStats>,
    #[cfg(feature = "voice")]
    pub(super) ws_webrtc_sessions: Arc<tokio::sync::Semaphore>,
    /// Close(1013) flush budget for the per-session WS writer, from
    /// `[ws] slow_close_flush_ms` (#287). See `DaemonWsConfig`.
    pub(super) ws_slow_close_flush: Duration,
    /// #2879: sender opt-in for `POST /direct/typing`.
    pub(super) typing_indicators_enabled: bool,
    /// Opt-in to publish signed public group cards to `x0x.discovery.groups`.
    pub(super) legacy_group_discovery_publish: bool,
    pub(super) api_address: SocketAddr,
    /// Daemon data directory — where the upgrade handoff/intent file and
    /// `UPGRADE_FAILED` artifact live (#261).
    pub(super) data_dir: PathBuf,
    pub(super) start_time: Instant,
    /// Cached transport peer counts served by the auth-exempt `/health`
    /// (issue #600). Refreshed by a background task; the handler only reads
    /// atomics, so the watchdog's liveness probe never touches ant-quic's
    /// `connection_lifecycle` lock. See
    /// [`super::routes::status::HealthSnapshot`].
    pub(super) health_snapshot: Arc<super::routes::status::HealthSnapshot>,
    pub(super) broadcast_tx: broadcast::Sender<SseEvent>,
    pub(super) presence_sse_tx: broadcast::Sender<super::push_bridges::PresenceSseFrame>,
    pub(super) secure_group_listener_notify: Arc<tokio::sync::Notify>,
    pub(super) join_status_tracker: StdMutex<HashMap<String, TrackedJoinStatus>>,
    /// ADR-0073 call lifecycle registry (slice 1: signalling only).
    pub(super) calls: tokio::sync::Mutex<x0x::calls::CallRegistry>,
    /// Active file transfers.
    pub(super) file_transfers: FileTransferTable,
    /// In-memory queue for pending file offers from strangers.
    pub(super) file_requests: FileRequestQueue,
    /// Incremental SHA-256 hashers for receiving transfers.
    pub(super) receive_hashers: RwLock<HashMap<String, Sha256>>,
    /// Out-of-order decoded chunks buffered until their predecessors arrive.
    pub(super) pending_file_chunks: RwLock<HashMap<String, BTreeMap<u64, Vec<u8>>>>,
    /// Per-active-send-transfer chunk-ack slots used to apply windowed
    /// back-pressure. Sender registers a slot at the start of
    /// `stream_file_chunks`; receiver replies with `FileMessage::ChunkAck`
    /// after each chunk is persisted; sender waits before exceeding the
    /// in-flight window. Removed when the transfer terminates. See
    /// `FILE_CHUNK_WINDOW` and `FileChunkAckSlot`.
    pub(super) file_chunk_acks: RwLock<HashMap<String, Arc<FileChunkAckSlot>>>,
    /// In-flight detached duplicate-accept control-ack sends, keyed by lowercase transfer id.
    pub(super) file_dup_accept_acks: Arc<StdMutex<HashSet<String>>>,
    /// Bounds concurrent detached outbound file chunk ACK sends so
    /// `file_transfer_listener` never blocks on slow reverse delivery while
    /// avoiding unbounded detached task growth.
    pub(super) file_ack_permits: Arc<tokio::sync::Semaphore>,
    /// Bounds concurrent detached outbound file control ACK sends separately
    /// from `file_ack_permits` so heavy chunk ACK traffic cannot starve
    /// offer/accept/reject confirmations.
    pub(super) file_control_ack_permits: Arc<tokio::sync::Semaphore>,
    /// Highest pending chunk ACK per transfer waiting for an outbound permit,
    /// drained when an in-flight chunk ACK task completes.
    pub(super) pending_file_chunk_acks: StdMutex<PendingChunkAckQueue>,
    /// Directory for received file data.
    pub(super) transfers_dir: PathBuf,
    /// Channel to trigger graceful shutdown from the /shutdown endpoint.
    pub(super) shutdown_tx: mpsc::Sender<()>,
    /// Broadcasts daemon shutdown so long-lived SSE/WS connections can close.
    pub(super) shutdown_notify: watch::Sender<bool>,
    /// Update configuration honored by manual API-triggered update checks.
    pub(super) update_config: DaemonUpdateConfig,
    /// Whether install/restart-capable self-update is allowed. `false` on the
    /// embed path so `/upgrade/apply` cannot replace/restart the host process.
    pub(super) self_update_enabled: bool,
    /// Cached `/upgrade` response so polling clients cannot hammer GitHub.
    pub(super) upgrade_check_cache: Mutex<Option<CachedUpgradeCheck>>,
    /// Serializes all destructive binary replacement attempts.
    pub(super) upgrade_apply_lock: Arc<Mutex<()>>,
    /// Bounds HTTP staging waits without holding the shared replacement lock.
    pub(super) http_upgrade_wait_lock: Arc<Mutex<()>>,
    /// Release-topic payloads this daemon published itself. Shared by
    /// `/upgrade/apply` and the gossip/fallback publishers plus the boot
    /// manifest broadcast so the gossip driver never rebroadcasts its own
    /// self-delivered announcement (#1169). Only a payload claimed by
    /// `/upgrade/apply` also skips the submit to the background owner;
    /// echoes of the driver's own publishes still reach the owner, whose
    /// version dedup absorbs them. A plain mutex: no caller
    /// holds it across an await, and `/upgrade/apply`'s claim guard
    /// decides its claim synchronously from `Drop` — release before
    /// admission with nothing resuming the install, keep otherwise.
    pub(super) self_published_release_manifests: Arc<StdMutex<SelfPublishedReleaseManifests>>,
    /// Releases seen on the topic and the last release check (#1381),
    /// reported by `GET /diagnostics/upgrade`. Memory only.
    pub(super) upgrade_observations: Arc<std::sync::Mutex<super::routes::UpgradeObservations>>,
    /// The background apply owner's intake, once the daemon has started it
    /// (#1381: `pending_update` reads its selected release).
    pub(super) background_submit: std::sync::OnceLock<super::routes::BackgroundSubmit>,
    /// Actual boot identity; unavailable identity refuses HTTP update only.
    #[cfg(unix)]
    pub(super) upgrade_staging: Option<super::routes::StartupStagingContext>,
    /// API bearer token for authenticating local clients.
    pub(super) api_token: String,
    /// Short-lived browser session tokens (#127 / WS1.6). The only tokens
    /// accepted via `?token=` query strings on WS/SSE endpoints.
    pub(super) sessions: SessionStore,
    /// Pending six-digit browser pairings (#2438). In memory only.
    pub(super) pairings: super::pairing::PairingStore,
    /// ADR-0039 rider-token store: scoped sub-agent bearer tokens
    /// (hashed at rest, persisted in `rider-tokens.json`). Consulted by
    /// the auth middleware on every request after the owner-token
    /// checks fail.
    pub(super) rider_tokens: tokio::sync::Mutex<super::rider_auth::RiderTokenStore>,
    /// Per-rider durable inbox cursors, acks, and advisory vetoes (`rider_inbox.db`).
    pub(super) rider_inbox: Arc<super::rider_inbox::RiderInboxStore>,
    /// Local SQLite queue of pending inbound DM requests from verified
    /// non-trusted senders (`dm_requests.db`).
    pub(super) dm_requests: Arc<x0x::dm_requests::DmRequestsStore>,
    /// Persisted certificate disclosure policies and pending prompts
    /// (`disclosure_policy_v1.json`, #2477).
    pub(super) disclosure_store: Arc<x0x::disclosure::DisclosureStore>,
    /// Runtime state for inbound `CERT_DISCLOSURE_V1_PREFIX` dispatch and
    /// fail-closed outbound certificate disclosure gating (#2477 Slice 2).
    pub(super) disclosure_runtime: Arc<x0x::disclosure::DisclosureRuntime>,
    /// Active `/rider/events` SSE stream counts per `token_id`.
    pub(super) rider_sse_counts: Arc<std::sync::Mutex<std::collections::HashMap<u64, usize>>>,
    /// Lightweight internal wakeup channel for `/rider/events` SSE subscribers.
    pub(super) rider_wake_tx: tokio::sync::broadcast::Sender<()>,
    /// Bundled in-process local harness wake registry (`harnesses.json`).
    pub(super) harness_registry:
        Arc<tokio::sync::Mutex<super::harness_supervisor::HarnessRegistry>>,
    /// Serializes ADR-0036 journal read-modify-write cycles performed
    /// by the ADR-0039 owner routes (review fix #5: issuance appends
    /// must not interleave).
    pub(super) cert_journal_lock: tokio::sync::Mutex<()>,
    /// Tier-1 remote exec service.
    pub(super) exec_service: Arc<x0x::exec::ExecService>,
    /// Per-group ingest diagnostics surfaced via `/diagnostics/groups`.
    pub(super) groups_diagnostics: Arc<x0x::groups::GroupsDiagnostics>,
    /// ADR-0070 §3: API-managed connect/exec ACL entries over the TOML
    /// floor, and hot reload (`/acl/*`).
    pub(super) acl_admin: Arc<super::acl_admin::AclAdmin>,
    /// ADR 0083: local GUI show runtime (`[gui_show]`, rate limit, opener).
    pub(super) gui_show: x0x::gui::GuiShowRuntime,
    /// Whether parked features should be revealed by default in GUI/status (`show_parked`).
    pub(super) show_parked: bool,
    /// Connect-ACL allow/deny counters + policy summary for
    /// `/diagnostics/connect`. Counters reflect live forwards when connect is
    /// enabled (the forwarder calls `record_allowed`/`record_denied`) and read
    /// 0 when it is disabled (the default).
    pub(super) connect_diagnostics: Arc<x0x::connect::ConnectDiagnostics>,
    /// Tailnet forwarder service (#132 T4/T6): owns the inbound connect-gated
    /// consumer + outbound local-port listeners. `None` when connect is
    /// disabled (no policy) so the daemon runs zero forwarder tasks.
    pub(super) forward_service: Option<Arc<x0x::forward::ForwardService>>,
    /// ADR-0074 §3 SOCKS5 listener. `None` when `[socks] listen` is unset
    /// or connect/forward is disabled (SOCKS needs ForwardV2).
    pub(super) socks_service: Option<x0x::socks::SocksService>,
    /// Opt-in outbound webhook push service (`[[notify.webhook]]`).
    pub(in crate::server) webhook_service: Option<Arc<super::webhook::WebhookService>>,
    /// ADR-0041 Tier-1 owner-state sync service: owns the `SyncV1` stream
    /// acceptor, the owner device set, and the winning versioned records.
    /// `None` when the install has no owner key (ownerless installs sync
    /// nothing and register no acceptor).
    pub(super) owner_sync: Option<Arc<x0x::owner_sync::OwnerSyncService>>,
    /// ADR-0074 §1 name store: owner petnames and TOFU name pins
    /// (`<data_dir>/names.json`). An unreadable file refuses every name
    /// operation (fail closed); hex ids keep working.
    pub(super) names: Arc<x0x::names::NameStore>,
    /// ADR-0074 §2 persistent forwards (`<data_dir>/forwards.json`),
    /// restored at start. An unreadable file restores nothing and refuses
    /// persistent adds (fail closed); `--ephemeral` forwards still work.
    pub(super) forwards: Arc<x0x::forward::store::ForwardStore>,
    pub(super) leaf_protocol: Arc<x0x::leaf_protocol::LeafProtocolHandle>,
    pub(super) local_published_secure_frames: StdMutex<LocalSecureFrameDigests>,
    /// Per-instance fault-injection cell for `save_named_groups_checked_unlocked`.
    /// Each test that calls `set_save_fault` arms and RAII-clears this; because it
    /// lives on the `AppState` rather than in a process-global static, parallel
    /// tests running on independent `AppState` instances cannot observe each
    /// other's injected faults (fixes #732 / #673 ambient flake).
    #[cfg(test)]
    pub(super) named_groups_save_fault: std::sync::Arc<std::sync::atomic::AtomicU8>,
    /// Per-instance deterministic-interleave cell for the #470 save-race hook:
    /// an armed test parks `save_named_groups` between the roster snapshot and
    /// the durable writes until released. It lives on the `AppState` — like
    /// `named_groups_save_fault`, NOT in a process-global static — because the
    /// plain `cargo test --lib` binary runs these tests in parallel in one
    /// process: a global single slot let one test's arm overwrite another's
    /// (whose save then hung awaiting a pair nobody would release) and let a
    /// FOREIGN save park forever on a pair whose arming test had finished
    /// (#759 item 4).
    #[cfg(test)]
    pub(super) named_groups_save_after_snapshot_notify: std::sync::Mutex<
        Option<(
            std::sync::Arc<tokio::sync::Notify>,
            std::sync::Arc<tokio::sync::Notify>,
        )>,
    >,
    /// This daemon's startup catch-up obligations, keyed by a group id
    /// this state reserved. A second daemon with the same group id has
    /// its own map, so that daemon's matching head does not clear this
    /// hold. Dropping the state drops the map.
    pub(super) startup_catchup_obligations: StdMutex<HashMap<String, StartupCatchupObligation>>,
    /// Per-daemon self-leave rekey fences (active replay depth, open catch-up
    /// page peers, and pending member-keyed KeyPackage waits), keyed by group
    /// id / alias. Kept on `AppState` rather than a process-global static so
    /// independent daemons in the same process never clobber each other and
    /// restarting a daemon starts with empty fences (#2231).
    pub(in crate::server) self_leave_rekey_fences: Arc<StdMutex<HashMap<String, SelfLeaveFence>>>,
    /// Per-daemon TreeKEM catch-up page bookkeeping (stopped peers, stop
    /// re-warn timestamps, ask cursors, re-arm baselines, and in-flight re-arm
    /// slots). Kept on `AppState` so independent daemons in one process never
    /// share or clobber stopped-page state and restarts start clean (#2231).
    pub(in crate::server) treekem_page_bookkeeping: TreeKemPageBookkeeping,
    /// True after this daemon has installed its startup self-leave gates.
    /// It starts true, so a test that never takes the hold can seal.
    /// Production sets it false before the direct metadata listener and
    /// true after the gates exist. A second daemon has its own flag.
    pub(super) startup_catchup_gates_ready: AtomicBool,
    /// Token of this daemon's startup catch-up backoff task. Zero means no
    /// task owns the state. The task clears the token on exit and on
    /// cancellation, and only when it still holds that token. A second
    /// daemon has its own token, so one task cannot block the other.
    pub(super) startup_catchup_backoff_owner: std::sync::atomic::AtomicU64,
    /// Abort handle for the backoff task above. Tests cancel it without
    /// closing admission, then check that a new task can take the token.
    /// Production shutdown does not use this handle. The task lives in
    /// `detached_tasks`, and the drain joins it. Dropping the handle does
    /// not abort the task.
    #[cfg(test)]
    pub(super) startup_catchup_backoff_abort: StdMutex<Option<tokio::task::AbortHandle>>,
    /// Per-instance named-group transport observations. These remain on the
    /// exact `AppState` whose route emitted them so parallel tests cannot
    /// clear or append another instance's evidence (#759 item 4).
    #[cfg(test)]
    pub(super) named_group_test_recorders: NamedGroupTestRecorders,
}

impl AppState {
    /// Record an owner-authenticated message-history read (durable or session
    /// token; riders are ignored). Monotonic via `fetch_max`.
    pub(super) fn record_owner_history_read(
        &self,
        actor: &crate::server::rider_auth::ActorContext,
    ) {
        if matches!(actor, crate::server::rider_auth::ActorContext::Owner { .. }) {
            self.last_owner_read_ms
                .fetch_max(unix_now_ms(), std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// The current `/v1` inference gate, if a backend is installed.
    pub(super) fn inference_gate(&self) -> Option<Arc<crate::ai::InferenceGate>> {
        self.inference
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Install or remove the `/v1` inference backend. Requests already
    /// admitted keep the gate they started with.
    // The E2a sidecar supervisor is the production caller; until it lands
    // only tests install a backend.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn set_inference_backend(
        &self,
        backend: Option<Arc<dyn crate::ai::InferenceBackend>>,
        limits: crate::ai::GateLimits,
    ) {
        let gate = backend.map(|backend| Arc::new(crate::ai::InferenceGate::new(backend, limits)));
        *self
            .inference
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = gate;
    }

    /// #1269: spawn `task` and register it in [`AppState::detached_tasks`],
    /// so the shutdown tail drains it (grace, then abort). Once shutdown has
    /// closed admission, `task` is dropped unrun and `false` is returned.
    #[track_caller]
    pub(super) fn spawn_detached<F>(&self, task: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.spawn_detached_with_abort(task).is_some()
    }

    /// #1288 row 4: [`spawn_detached`](Self::spawn_detached), plus the task's
    /// abort handle so a WebSocket session can stop one child on
    /// unsubscribe without dropping the drain's `JoinHandle`. `None` once
    /// shutdown has closed admission; `task` is not started.
    #[track_caller]
    pub(super) fn spawn_detached_with_abort<F>(&self, task: F) -> Option<tokio::task::AbortHandle>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let caller = std::panic::Location::caller();
        let mut guard = self
            .detached_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tasks = guard.as_mut()?;
        let mut labels = self
            .detached_task_labels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Reap finished tasks so the registry holds only live ones.
        tasks.retain(|task| {
            let live = !task.is_finished();
            if !live {
                labels.remove(&task.id());
            }
            live
        });
        // #1699: a step that a staged re-seat join spawns stays in its scope.
        let handle = tokio::spawn(super::reseat_scope::inherit_reseat_scope(task));
        let abort = handle.abort_handle();
        labels.insert(handle.id(), caller);
        tasks.push(handle);
        Some(abort)
    }

    /// #1269: whether shutdown has closed detached-task admission.
    pub(super) fn detached_admission_closed(&self) -> bool {
        self.detached_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_none()
    }

    /// #1269 r2: spawn an apply that persists group state and register it in
    /// [`AppState::shielded_tasks`]. Shutdown awaits it and never aborts it.
    /// Once shutdown has closed admission, `task` is dropped unrun (the apply
    /// never starts) and `false` is returned.
    pub(super) fn spawn_shielded<F>(&self, task: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut guard = self
            .shielded_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(tasks) = guard.as_mut() else {
            return false;
        };
        tasks.retain(|task| !task.is_finished());
        // #2083: box the apply once here, so only a pointer moves through the
        // scope wrapper and `tokio::spawn`. An unoptimised build otherwise
        // keeps copies of the whole apply in each of those frames.
        let task = Box::pin(task);
        // #1699: an apply that a staged re-seat join spawns stays in its scope.
        tasks.push(tokio::spawn(super::reseat_scope::inherit_reseat_scope(
            task,
        )));
        true
    }

    /// #1269 r2: run `task` as a shielded apply and wait for its output. If
    /// the caller is aborted or times out while it waits, the apply still
    /// runs to completion. `None` when shutdown refused it before it
    /// started.
    pub(super) async fn run_shielded<F>(&self, task: F) -> Option<F::Output>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        // #2083: box the apply before it is wrapped, so the wrapper below and
        // `spawn_shielded` move a pointer and not the whole apply.
        let task = Box::pin(task);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let admitted = self.spawn_shielded(async move {
            let _ = done_tx.send(task.await);
        });
        if !admitted {
            return None;
        }
        done_rx.await.ok()
    }
}

/// ADR 0107 (review r2): in-flight join-artifact egress tasks keyed by
/// `(group id, recipient hex)` (see `AppState::join_artifact_egress`).
pub(super) type JoinArtifactEgressRegistry =
    HashMap<(String, String), Vec<tokio::task::JoinHandle<()>>>;

/// #1657 (ADR 0110 §3): one typed TreeKEM catch-up refusal this daemon
/// received — which revocation the refusing peer named, from which peer,
/// and when (see `AppState::treekem_catchup_refusals`). Read by the
/// #1657 tests today; a diagnostics surface is the follow-up owner.
#[derive(Debug, Clone)]
pub(crate) struct TreeKemCatchupRefusalNote {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) reason: crate::direct::TreeKemCatchupRefusalReason,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) peer: [u8; 32],
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) at: std::time::Instant,
}

#[cfg(test)]
#[derive(Default)]
pub(super) struct NamedGroupTestRecorders {
    pub(super) publish_attempts: StdMutex<Vec<(String, String, Option<String>)>>,
    pub(super) publish_bytes: StdMutex<Vec<(String, Vec<u8>)>>,
    /// #2499: every chat-topic `group_event` announcement decision, as
    /// `(chat topic, bytes)`; `None` when the group policy suppressed it.
    /// Recorded before the delayed publish task is spawned.
    pub(super) chat_announcements: StdMutex<Vec<(String, Option<Vec<u8>>)>>,
    pub(super) direct_deliveries: StdMutex<Vec<(String, String, &'static str, &'static str)>>,
    /// ADR 0107: every join result the `FetchRequest` arm decided to serve,
    /// as `(recipient, group, exact payload)`, recorded at the serve
    /// DECISION (before any egress task runs). Tests read the payload here.
    pub(super) join_result_serves: StdMutex<Vec<(String, String, Vec<u8>)>>,
    /// ADR 0109 §2: why a served join result carried no join-carry ATA,
    /// as `(joiner, reason)` (W3-H H-S3-d2 receipts).
    pub(super) join_carry_refusals: StdMutex<Vec<(String, String)>>,
    /// ADR 0107 (review r2): every join-artifact EGRESS handoff, as
    /// `(recipient, group, kind)`, recorded immediately before the bytes
    /// are handed to the transport (`join_result`, `join_result_reference`,
    /// `join_result_chunk`, `welcome_frame`).
    pub(super) join_artifact_egress: StdMutex<Vec<(String, String, &'static str)>>,
    /// ADR 0107 (review r2 P1-2): the delivery path every join-artifact
    /// egress was handed to, as `(recipient, kind, can_reach_gossip)`. A
    /// path that can reach the gossip inbox can leave the bytes with a
    /// detached stranded-publish retry.
    pub(super) join_artifact_delivery_paths: StdMutex<Vec<(String, &'static str, bool)>>,
    /// ADR 0107 (r5, G3): the transport discipline every class-R exchange
    /// was handed to, as `(recipient, kind, transport)`. Only
    /// `pinned_single_exchange` admits every physical write.
    pub(super) join_artifact_transports: StdMutex<Vec<(String, &'static str, &'static str)>>,
    /// x0x #1150 (r7b): every class-R/class-K exchange's outcome, in
    /// order, as `(recipient, kind, error text)`; an empty text is a write.
    pub(super) join_artifact_outcomes: StdMutex<Vec<(String, &'static str, String)>>,
    /// ADR 0107 (r5, G4): ordered lifecycle events — an egress task or
    /// Welcome stream ending (`egress_ended:<group>:<recipient>`,
    /// `welcome_stream_ended:<welcome id>`) and a terminal commit
    /// (`tombstone_persist:<group>`) — so tests can check quiesce-then-commit
    /// ordering.
    pub(super) join_artifact_lifecycle: StdMutex<Vec<String>>,
    /// ADR 0107 / D60 (r5, G11): every class-K share delivery scheduled, as
    /// `(group, recipient, exact payload)`.
    pub(super) secure_share_scheduled: StdMutex<Vec<(String, String, Vec<u8>)>>,
    /// Every class-K share write the transport accepted, as
    /// `(recipient, secret epoch)`.
    pub(super) secure_share_written: StdMutex<Vec<(String, u64)>>,
    /// ADR 0107 (r6): seconds added to the stream seam's clock, to land a
    /// certificate expiry between the pre-phase and the seam.
    pub(super) seam_clock_skew_secs: std::sync::atomic::AtomicU64,
    /// #1113: admins the test treats as not running the responsive rekey.
    /// Production has no such list. See `T-self-leave-rekey-committer`.
    pub(super) incapable_self_leave_admins: StdMutex<Vec<[u8; 32]>>,
    /// #1113: when set, metadata publish reports this outcome and does not
    /// call the transport. `timeout` is the timeout arm. Any other text is
    /// a transport error. Production leaves this empty.
    pub(super) metadata_publish_fault: StdMutex<Option<String>>,
    /// #1113: the unit-test agent has no gossip runtime, so a real publish
    /// returns an error. Tests that want the success arm set this. Production
    /// leaves it false and uses the transport result.
    pub(super) metadata_publish_force_ok: std::sync::atomic::AtomicBool,
    /// #1840: the unit-test agent has no gossip runtime, so a publish that
    /// must return its signed V2 envelope returns none. Tests that need the
    /// envelope set this; the publish then returns the envelope the gossip
    /// layer would sign (`sign_v2_envelope`), without a transport.
    pub(super) metadata_publish_envelope: std::sync::atomic::AtomicBool,
    /// #1113 startup catch-up: tests that want a page send to count as
    /// delivered set this. Production builds omit the recorders.
    pub(super) catchup_page_force_ok: std::sync::atomic::AtomicBool,
    /// Catch-up page requests handed to the send path, as
    /// `(group_id, recipient_hex, stop_fallback_on_raw_error)`.
    pub(super) catchup_page_sends: StdMutex<Vec<(String, String, bool)>>,
    /// #1573: install a GSS removal head before its share, as a released
    /// receiver does (`legacy_gss_removal_receiver`).
    pub(super) legacy_gss_removal_receiver: std::sync::atomic::AtomicBool,
    /// #1508 rc14: whether the group's sends were held at each step of a
    /// parked GSS removal replay (`gss_replay_probe`).
    pub(super) gss_replay_holds: StdMutex<Vec<bool>>,
    /// #1508 rc16: a one-shot pause after a GSS encrypt reads its key
    /// (`gss_encrypt_after_key_probe`): `(reached, resume)`.
    pub(super) gss_encrypt_pause:
        StdMutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// #1508 rc18: a one-shot pause after a GSS encrypt checks the hold
    /// under its publication permit (`gss_encrypt_after_hold_probe`).
    pub(super) gss_encrypt_hold_pause:
        StdMutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// XX-312 M3: a one-shot pause of a membership-log insert between its
    /// withdrawn check and the insert (`park_before_log_insert`).
    pub(super) membership_log_insert_pause:
        StdMutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// #1663: tests that pin the #1578 keyless state machine (the hold,
    /// the head disclaimer and the open S4 row while the seat stays
    /// keyless) set this, so the automatic key republish — the keyless
    /// install's own trigger — stays off and the state lasts. Production
    /// leaves it false: a real keyless survivor republishes at once.
    pub(super) key_republish_suppressed: std::sync::atomic::AtomicBool,
    /// #1663 review P2: every republish frame send the first pass or the
    /// sweep spawned, as the recipient's bytes, in order.
    pub(super) key_republish_sends: StdMutex<Vec<[u8; 32]>>,
    /// Pages `handle_treekem_catchup_request` built, including a cold log.
    pub(super) catchup_responses: StdMutex<Vec<Vec<u8>>>,
    /// #1657: every typed catch-up refusal `handle_treekem_catchup_request`
    /// built, as the exact serialized payload, recorded at the refusal
    /// DECISION (before any egress). Tests read the payload here.
    pub(super) catchup_refusals: StdMutex<Vec<Vec<u8>>>,
    /// #1664 review round 3: every control-blob frame the entry ladder
    /// dropped because the authenticated sender is machine- or
    /// binding-revoked, as `(arm, group id, requester hex)` — recorded at
    /// the HANDLER's drop decision, so a test pins this gate independently
    /// of the send seam, which re-checks at the write.
    pub(super) control_blob_revoked_drops: StdMutex<Vec<(&'static str, String, String)>>,
    /// #1685: every typed stop of the truncated-page re-request loop, as
    /// `(group, peer, reason)` — the page applied nothing, the catch-up
    /// cursor did not move, and the identical next page request was
    /// deliberately not sent. Tests read the reason here.
    pub(super) catchup_page_stops: StdMutex<Vec<(String, String, &'static str)>>,
    /// #1685 round 3: every page-loop re-arm that was sent, as
    /// `(group, peer, reason)` — a replay applied retained state, so a
    /// peer stopped with `truncated_page_no_progress` was asked for its
    /// next page again at the moved cursor. Tests read the reason here.
    pub(super) catchup_page_rearms: StdMutex<Vec<(String, String, &'static str)>>,
    /// #1685 round 4, in its round 8 shape (Engineer ruling, 31 Oct
    /// 2026): every stopped peer the re-arm pre-check retired as
    /// departed — the agent is revoked, or it holds no Active seat on
    /// the live roster any more — as `(group, peer, reason)`: no
    /// re-arm ask, its stopped-loop row dropped, its page fence
    /// closed. Tests read the reason here.
    pub(super) catchup_page_departed: StdMutex<Vec<(String, String, &'static str)>>,
    /// #1685 rounds 8 and 9 (Engineer rulings, 31 Oct 2026): every
    /// stopped peer the re-arm pre-check DEFERRED — the agent keeps its
    /// Active seat but a machine or binding revocation, or a pending
    /// revocation resync, holds pages from the machine its stopped page
    /// came from — as `(group, peer, reason)`. `revocation_hold_ask_sent`
    /// (round 9): the deferred ask went to the agent anyway and the
    /// stopped-loop row stays armed until a valid page closes it;
    /// `revocation_hold`: nothing was sent (a pending resync holds the
    /// apply gate, or every send failed) and the row stays armed. The
    /// page fence stays open in both shapes. Tests read the reason here.
    pub(super) catchup_page_deferred: StdMutex<Vec<(String, String, &'static str)>>,
    /// #2124: how many listener stop or reconcile steps ran on this state,
    /// so a lock-order check can tell that its path reached one.
    pub(super) listener_steps: std::sync::atomic::AtomicUsize,
    /// #2124: set when a listener step ran while its caller held
    /// `group_card_cache`.
    pub(super) listener_step_held_card_cache: std::sync::atomic::AtomicBool,
    /// #2124: how many metadata-listener stop checks ran on this state.
    pub(super) metadata_retire_steps: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
mod named_group_test_recorder_tests {
    use super::NamedGroupTestRecorders;

    #[test]
    fn independent_instances_do_not_clear_or_pollute_each_other() {
        let a = NamedGroupTestRecorders::default();
        let b = NamedGroupTestRecorders::default();
        a.publish_attempts.lock().expect("A recorder").push((
            "a-topic".into(),
            "a-group".into(),
            None,
        ));
        b.publish_attempts.lock().expect("B recorder").push((
            "b-topic".into(),
            "b-group".into(),
            Some("b-recipient".into()),
        ));
        b.publish_bytes
            .lock()
            .expect("B bytes recorder")
            .push(("b-topic".into(), vec![2]));
        b.direct_deliveries
            .lock()
            .expect("B delivery recorder")
            .push((
                "b-recipient".into(),
                "b-group".into(),
                "member_added",
                "direct",
            ));

        a.publish_attempts.lock().expect("A recorder").clear();
        a.publish_bytes.lock().expect("A bytes recorder").clear();
        a.direct_deliveries
            .lock()
            .expect("A delivery recorder")
            .clear();
        a.publish_attempts.lock().expect("A recorder").push((
            "a-second-topic".into(),
            "a-second-group".into(),
            None,
        ));

        assert_eq!(
            a.publish_attempts.lock().expect("A recorder").as_slice(),
            &[("a-second-topic".into(), "a-second-group".into(), None)],
            "A must contain only its post-clear append"
        );
        assert!(a.publish_bytes.lock().expect("A bytes recorder").is_empty());
        assert!(a
            .direct_deliveries
            .lock()
            .expect("A delivery recorder")
            .is_empty());
        assert_eq!(
            b.publish_attempts.lock().expect("B recorder").as_slice(),
            &[(
                "b-topic".into(),
                "b-group".into(),
                Some("b-recipient".into())
            )],
            "clearing A must retain B's exact evidence"
        );
        assert_eq!(
            b.publish_bytes.lock().expect("B bytes recorder").as_slice(),
            &[("b-topic".into(), vec![2])]
        );
        assert_eq!(
            b.direct_deliveries
                .lock()
                .expect("B delivery recorder")
                .as_slice(),
            &[(
                "b-recipient".into(),
                "b-group".into(),
                "member_added",
                "direct"
            )]
        );
    }
}

#[derive(Clone)]
pub(super) struct CachedUpgradeCheck {
    pub(super) checked_at: Instant,
    pub(super) status: StatusCode,
    pub(super) body: serde_json::Value,
    pub(super) ttl: Duration,
}

#[cfg(test)]
mod tests {
    #[test]
    fn groups_config_defaults_and_validation() {
        // WHY (ADR-0064 §1b): 60 days is one release cycle — the default
        // must keep a mixed fleet warn-accepting while authorities roll
        // out mandate production; 0 would refuse every capable
        // authority's absent-mandate event immediately, so the daemon
        // must refuse to start on it.
        let default = DaemonGroupsConfig::default();
        assert_eq!(default.mandate_grace_days, 60);
        assert!(!default.treekem_authority_key_resend);
        assert!(default.validate().is_ok());

        let zero: DaemonGroupsConfig = toml::from_str("mandate_grace_days = 0\n").expect("parses");
        assert_eq!(zero.mandate_grace_days, 0);
        let err = zero.validate().expect_err("0 must be rejected");
        assert!(err.contains("mandate_grace_days"), "{err}");

        let one: DaemonGroupsConfig = toml::from_str("mandate_grace_days = 1\n").expect("parses");
        assert_eq!(one.mandate_grace_days, 1);
        assert!(one.validate().is_ok());

        // Absent section → derived default (serde default on the section);
        // present section → the operator's value verbatim.
        let daemon: DaemonConfig = toml::from_str("").expect("empty config");
        assert_eq!(daemon.groups.mandate_grace_days, 60);
        assert!(!daemon.groups.treekem_authority_key_resend);
        let daemon: DaemonConfig = toml::from_str(
            "[groups]\nmandate_grace_days = 5\ntreekem_authority_key_resend = true\n",
        )
        .expect("section parses");
        assert_eq!(daemon.groups.mandate_grace_days, 5);
        assert!(daemon.groups.treekem_authority_key_resend);
    }

    #[test]
    fn forward_tunnel_limits_default_off_and_parse_from_daemon_toml() {
        let limits = |text: &str| {
            let config: DaemonConfig = toml::from_str(text).expect("daemon config parses");
            (
                config.forward.idle_timeout_secs,
                config.forward.max_lifetime_secs,
            )
        };
        assert_eq!(limits(""), (0, 0));
        assert_eq!(limits("[forward]\nrequire_attestation = true\n"), (0, 0));
        assert_eq!(
            limits("[forward]\nidle_timeout_secs = 900\nmax_lifetime_secs = 86400\n"),
            (900, 86_400)
        );
    }

    use super::*;

    #[test]
    fn skip_update_check_disables_every_process_update_path_without_changing_defaults() {
        assert!(effective_self_update_enabled(true, false));
        assert!(!effective_self_update_enabled(true, true));
        assert!(!effective_self_update_enabled(false, false));
        assert!(!effective_self_update_enabled(false, true));
    }

    #[test]
    fn resolved_network_id_maps_unset_to_prod_and_empty_to_open() {
        // Issue #206: the daemon default must isolate planes — an unset
        // TOML `network_id` joins the well-known prod plane (isolation
        // ON), and only an explicit empty string opts out.
        let unset = DaemonConfig::default();
        assert_eq!(
            unset.resolved_network_id().as_deref(),
            Some(PROD_PLANE_ID),
            "unset network_id must resolve to the well-known prod plane"
        );

        let open = DaemonConfig {
            network_id: Some(String::new()),
            ..DaemonConfig::default()
        };
        assert_eq!(
            open.resolved_network_id(),
            None,
            "explicit empty network_id must opt out (open plane)"
        );

        let testnet = DaemonConfig {
            network_id: Some("x0x.testnet".to_string()),
            ..DaemonConfig::default()
        };
        assert_eq!(
            testnet.resolved_network_id().as_deref(),
            Some("x0x.testnet"),
            "explicit network_id is honored verbatim"
        );
    }

    #[test]
    fn network_id_toml_roundtrip_defaults_to_unset() {
        // A config file without the key must parse with network_id unset
        // (serde default), so existing deployments upgrade cleanly onto
        // the prod plane.
        let cfg: DaemonConfig =
            toml::from_str("bind_address = '[::]:5483'").expect("minimal TOML parses");
        assert_eq!(cfg.network_id, None);

        let cfg: DaemonConfig =
            toml::from_str("network_id = 'x0x.testnet'").expect("network_id TOML parses");
        assert_eq!(cfg.network_id.as_deref(), Some("x0x.testnet"));
    }

    #[test]
    fn issue2528_plane_admission_toml_defaults_and_roundtrip() {
        let cfg: DaemonConfig =
            toml::from_str("bind_address = '[::]:5483'").expect("minimal TOML parses");
        assert!(cfg.inbound_allowlist.is_empty());
        assert!(cfg.pinned_bootstrap_peers.is_empty());
        assert!(!cfg.require_plane_hello);

        let a = "aa".repeat(32);
        let b = "bb".repeat(32);
        let toml_src = format!(
            "network_id = 'x0x.private'\n\
             inbound_allowlist = ['{a}']\n\
             pinned_bootstrap_peers = ['{b}']\n\
             require_plane_hello = true\n"
        );
        let cfg: DaemonConfig = toml::from_str(&toml_src).expect("plane admission TOML parses");
        assert_eq!(cfg.inbound_allowlist, vec![a]);
        assert_eq!(cfg.pinned_bootstrap_peers, vec![b]);
        assert!(cfg.require_plane_hello);
    }

    // The two canonical messages enforced by `InstanceName::try_from`.
    // `x0xd::resolve_instance_startup` propagates these verbatim (bare `?`,
    // no added context), so an invalid CLI or config name surfaces one
    // identical, established message at startup.
    const GRAMMAR_ERR: &str =
        "instance name must start with alphanumeric and contain only alphanumeric or hyphens";
    const LENGTH_ERR: &str = "instance name must be 1-64 characters";

    #[test]
    fn try_from_rejects_path_traversal_separators_and_invalid_grammar() {
        // Each row is a named boundary a path-injection or grammar bug would
        // ride in on. The separator/traversal cluster is security-critical:
        // these are the exact strings that must never reach path derivation.
        let overlength = "a".repeat(65); // 65 > 64 max
        let cases: &[(&str, &str)] = &[
            // separators — forward slash + backslash, bare and embedded
            ("/", GRAMMAR_ERR),
            ("\\", GRAMMAR_ERR),
            ("a/b", GRAMMAR_ERR),
            ("a\\b", GRAMMAR_ERR),
            // traversal components / absolute paths
            ("..", GRAMMAR_ERR),
            ("../etc/passwd", GRAMMAR_ERR),
            ("/etc/passwd", GRAMMAR_ERR),
            // emptiness (length rule, checked before grammar)
            ("", LENGTH_ERR),
            // whitespace
            ("   ", GRAMMAR_ERR),
            ("ab cd", GRAMMAR_ERR),
            // leading hyphen (also a CLI-flag-injection hazard)
            ("-lead", GRAMMAR_ERR),
            // non-ASCII
            ("café", GRAMMAR_ERR),
            // overlength boundary (length rule)
            (overlength.as_str(), LENGTH_ERR),
        ];

        for &(raw, expected) in cases {
            let err = InstanceName::try_from(raw.to_owned())
                .expect_err("invalid instance name must be rejected");
            let msg = err.to_string();
            assert!(
                msg.contains(expected),
                "{raw:?}: expected error containing {expected:?}, got {msg:?}"
            );
        }
    }

    #[test]
    fn try_from_accepts_valid_names_and_preserves_bytes() {
        // Boundary pair with the 65-char case above: 64 passes, 65 fails.
        let max_len = "a".repeat(64);
        let cases: &[&str] = &[
            "a",              // single char — lower length boundary
            "testnet",        // lowercase alphanumeric
            "x0x-443",        // alphanumeric + hyphen
            "ProdNode1",      // mixed case + digits
            "build-",         // trailing hyphen allowed (hyphen barred only at position 0)
            max_len.as_str(), // exactly 64 chars — upper length boundary
        ];

        for &raw in cases {
            let name = InstanceName::try_from(raw.to_owned())
                .unwrap_or_else(|e| panic!("{raw:?}: expected valid, got {e}"));
            assert_eq!(
                name.as_str(),
                raw,
                "an accepted name must be preserved byte-for-byte (no trim/lowercase)"
            );
        }
    }

    /// Backcompat / parity guard for the stable borrowed validator.
    ///
    /// `x0x::server::validate_instance_name` is the documented
    /// `fn(&str) -> anyhow::Result<()>` surface that pre-dates the typed
    /// [`InstanceName`] constructor. It must reach the SAME verdict as
    /// [`InstanceName::try_from`] and emit the SAME error bytes for every
    /// grammar/length boundary, so a caller cannot observe a name that one path
    /// accepts but the other rejects. The two `try_from_*` tests above pin the
    /// constructor's absolute behavior against the canonical messages; this test
    /// pins the *relationship* between the two surfaces and deliberately does
    /// not re-encode the grammar (it derives expectations from the sibling API),
    /// so it stays correct if the messages are ever reworded.
    #[test]
    fn borrowed_validator_matches_typed_constructor_outcomes_and_messages() {
        // Bind the restored public signature as a typed fn pointer. If the
        // `fn(&str) -> anyhow::Result<()>` surface ever changes arity, argument
        // type, or return type, this binding fails to COMPILE — a
        // backcompat guard stronger than any runtime assertion.
        let validate: fn(&str) -> anyhow::Result<()> = x0x::server::validate_instance_name;

        let max = "a".repeat(64); // exactly 64 — upper length boundary (valid)
        let over = "a".repeat(65); // 65 — one past the boundary (invalid)

        // One representative row per documented category: valid boundaries on
        // the success side; every documented rejection class on the failure
        // side. No grammar is re-encoded below — each row is compared against
        // the typed constructor's actual output.
        let cases: &[&str] = &[
            // --- valid boundaries ---
            "a",          // single char — lower length boundary
            "testnet",    // lowercase alphanumeric
            "x0x-443",    // alphanumeric + hyphen (embedded hyphen allowed)
            max.as_str(), // exactly 64 chars — upper length boundary
            // --- invalid: empty (length rule) ---
            "",
            // --- invalid: whitespace ---
            "   ",   // whitespace only
            "ab cd", // embedded space
            "\t",    // tab
            // --- invalid: path separators ---
            "/",    // forward slash
            "\\",   // backslash
            "a/b",  // embedded forward slash
            "a\\b", // embedded backslash
            // --- invalid: traversal + absolute & platform path forms ---
            "..",                // parent traversal
            "../etc/passwd",     // traversal with target
            "/etc/passwd",       // absolute POSIX path
            "C:\\Users",         // absolute Windows drive path (platform form)
            "\\\\server\\share", // UNC path form
            // --- invalid: leading hyphen (also a CLI-flag-injection hazard) ---
            "-lead",
            // --- invalid: non-ASCII ---
            "café", // accented Latin
            "测试", // CJK
            // --- invalid: overlength (length rule) ---
            over.as_str(),
        ];

        for &raw in cases {
            let borrowed = validate(raw);
            let typed = InstanceName::try_from(raw.to_owned());
            match (&borrowed, &typed) {
                (Ok(()), Ok(_)) => {}
                (Err(borrowed_err), Err(typed_err)) => assert_eq!(
                    borrowed_err.to_string(),
                    typed_err.to_string(),
                    "borrowed and typed validators disagree on error message for {raw:?}"
                ),
                (Ok(()), Err(typed_err)) => panic!(
                    "parity break: borrowed validator ACCEPTED {raw:?} \
                     but typed constructor rejected it: {typed_err}"
                ),
                (Err(borrowed_err), Ok(_)) => panic!(
                    "parity break: borrowed validator REJECTED {raw:?} \
                     but typed constructor accepted it: {borrowed_err}"
                ),
            }
        }
    }
    // Mirrors the exact logic in `src/bin/x0xd.rs` so the unit tests below
    // exercise the real flag application, not an approximation.
    fn apply_no_hard_coded_bootstrap(config: &mut DaemonConfig) {
        if config.bootstrap_peers.is_none() {
            config.bootstrap_peers = Some(Vec::new());
        }
    }

    #[test]
    fn flag_with_explicit_config_peers_keeps_them() {
        // (1) Flag + explicit `bootstrap_peers` in config → operator peers
        // kept verbatim, embedded defaults absent. This is the regression we
        // are fixing: previously the flag wiped operator peers too.
        let mut config: DaemonConfig =
            toml::from_str(r#"bootstrap_peers = ["127.0.0.1:6483", "[::1]:6483"]"#)
                .expect("explicit peers parse");
        assert_eq!(
            config.bootstrap_peers,
            Some(vec![
                "127.0.0.1:6483".parse().unwrap(),
                "[::1]:6483".parse().unwrap(),
            ])
        );

        apply_no_hard_coded_bootstrap(&mut config);

        // Unchanged — the operator's list survives the flag.
        let resolved = config.resolved_bootstrap_peers();
        assert_eq!(resolved.len(), 2);
        assert!(resolved.contains(&"127.0.0.1:6483".parse().unwrap()));
        assert!(resolved.contains(&"[::1]:6483".parse().unwrap()));
    }

    #[test]
    fn flag_without_config_key_clears_embedded_defaults() {
        // (2) Flag + no `bootstrap_peers` key in config → the embedded
        // global bootstrap network is skipped (resolves to empty).
        let mut config: DaemonConfig = toml::from_str("").expect("empty config parses");
        assert!(
            config.bootstrap_peers.is_none(),
            "absent key must deserialize to None, not the embedded defaults"
        );

        apply_no_hard_coded_bootstrap(&mut config);

        assert_eq!(config.resolved_bootstrap_peers(), Vec::<SocketAddr>::new());
    }

    #[test]
    fn no_flag_without_config_key_uses_embedded_defaults() {
        // (3) No flag + no `bootstrap_peers` key → embedded global bootstrap
        // network resolves (unchanged pre-existing behaviour).
        let config: DaemonConfig = toml::from_str("").expect("empty config parses");
        let resolved = config.resolved_bootstrap_peers();
        let embedded: Vec<SocketAddr> = x0x::network::DEFAULT_BOOTSTRAP_PEERS
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        assert!(!embedded.is_empty(), "sanity: embedded list is non-empty");
        assert_eq!(resolved, embedded);
    }

    #[test]
    fn explicit_empty_list_is_honored_not_treated_as_default() {
        // An explicit `bootstrap_peers = []` means "the operator wants no seed
        // peers". It must deserialize to Some([]) — distinct from the absent
        // key (None) — and survive the flag untouched.
        let mut config: DaemonConfig =
            toml::from_str("bootstrap_peers = []").expect("empty list parses");
        assert_eq!(config.bootstrap_peers, Some(Vec::new()));

        apply_no_hard_coded_bootstrap(&mut config);

        // Still Some([]) — explicit-empty is an operator choice, not a default.
        assert_eq!(config.resolved_bootstrap_peers(), Vec::<SocketAddr>::new());
    }

    #[test]
    fn default_config_resolves_to_embedded_network() {
        // DaemonConfig::default() (no config file at all) must resolve to the
        // embedded bootstrap network — same as an absent TOML key.
        let config = DaemonConfig::default();
        assert!(config.bootstrap_peers.is_none());
        let embedded: Vec<SocketAddr> = x0x::network::DEFAULT_BOOTSTRAP_PEERS
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        assert_eq!(config.resolved_bootstrap_peers(), embedded);
    }

    #[test]
    fn observed_prefix_enabled_defaults_off_and_parses_opt_in() {
        // Issue #120: the gate is default-OFF in every construction path —
        // absent TOML key, empty TOML, and `DaemonConfig::default()` — so
        // unconfigured daemons keep byte-identical DM wire output.
        let config: DaemonConfig = toml::from_str("").expect("empty config parses");
        assert!(!config.observed_prefix_enabled);
        assert!(!DaemonConfig::default().observed_prefix_enabled);

        // Explicit opt-in parses through.
        let config: DaemonConfig =
            toml::from_str("observed_prefix_enabled = true").expect("opt-in parses");
        assert!(config.observed_prefix_enabled);
    }

    #[test]
    fn typing_indicators_default_off_and_parse_opt_in() {
        let config: DaemonConfig = toml::from_str("").expect("empty config parses");
        assert!(!config.typing_indicators_enabled);
        assert!(!DaemonConfig::default().typing_indicators_enabled);

        let config: DaemonConfig =
            toml::from_str("typing_indicators_enabled = true").expect("opt-in parses");
        assert!(config.typing_indicators_enabled);
    }

    #[test]
    fn mdns_defaults_on_and_parses_explicit_opt_out() {
        // Issue #417: mDNS is how a daemon finds LAN peers with no bootstrap,
        // so adding the knob must NOT change what already-deployed daemons do
        // — every construction path that does not name the key stays ON.
        // Regressing this default would silently strip LAN discovery from the
        // production fleet on upgrade.
        let config: DaemonConfig = toml::from_str("").expect("empty config parses");
        assert!(config.mdns_enabled);
        assert!(DaemonConfig::default().mdns_enabled);

        // The opt-out is what makes a daemon hermetic: without it a test
        // fixture advertises on the LAN and auto-connects to any live
        // production daemon on the same machine (the #417 defect).
        let config: DaemonConfig = toml::from_str("mdns_enabled = false").expect("opt-out parses");
        assert!(!config.mdns_enabled);
    }

    #[test]
    fn relay_service_enabled_is_unset_by_default_and_parses_both_values() {
        let config: DaemonConfig = toml::from_str("").expect("empty config parses");
        assert_eq!(config.relay_service_enabled, None);
        assert_eq!(DaemonConfig::default().relay_service_enabled, None);

        let config: DaemonConfig =
            toml::from_str("relay_service_enabled = false").expect("opt-out parses");
        assert_eq!(config.relay_service_enabled, Some(false));
        let config: DaemonConfig =
            toml::from_str("relay_service_enabled = true").expect("opt-in parses");
        assert_eq!(config.relay_service_enabled, Some(true));
    }

    #[test]
    fn zero_peer_restart_defaults_off_and_parses_opt_in() {
        // Issue #262: the watchdog exits the PROCESS — it must be impossible
        // to arm by accident. Off in every construction path; only an
        // explicit TOML key enables it (supervised fleet deployments).
        let config: DaemonConfig = toml::from_str("").expect("empty config parses");
        assert!(config.zero_peer_restart_secs.is_none());
        assert!(DaemonConfig::default().zero_peer_restart_secs.is_none());

        let config: DaemonConfig =
            toml::from_str("zero_peer_restart_secs = 900").expect("opt-in parses");
        assert_eq!(config.zero_peer_restart_secs, Some(900));
    }

    #[test]
    fn api_watchdog_defaults_on_with_auto_abort() {
        // Issue #384: the watchdog is cheap enough to default on everywhere;
        // only the ABORT defaults to supervision-detected (None), so an
        // unsupervised terminal daemon can never abort itself by accident.
        let config: DaemonConfig = toml::from_str("").expect("empty config parses");
        assert!(config.api_watchdog.enabled);
        assert_eq!(config.api_watchdog.abort_on_stall, None);
        assert_eq!(DaemonConfig::default().api_watchdog, config.api_watchdog);

        let config: DaemonConfig = toml::from_str(
            "[api_watchdog]
probe_interval_secs = 5
abort_on_stall = true
",
        )
        .expect("section parses");
        assert_eq!(config.api_watchdog.probe_interval_secs, 5);
        assert_eq!(config.api_watchdog.abort_on_stall, Some(true));
    }

    #[test]
    fn network_max_upload_mbps_defaults_unset_parses_and_validates() {
        let config: DaemonConfig = toml::from_str("").expect("empty config parses");
        assert_eq!(config.network.max_upload_mbps, None);
        assert!(config.network.validate().is_ok());

        let (parsed, ignored) =
            super::super::config::parse_with_ignored_keys("[network]\nmax_upload_mbps = 3.0\n")
                .expect("parses");
        assert!(ignored.is_empty(), "expected no ignored keys: {ignored:?}");
        assert_eq!(parsed.network.max_upload_mbps, Some(3.0));
        assert!(parsed.network.validate().is_ok());

        let zero: DaemonConfig =
            toml::from_str("[network]\nmax_upload_mbps = 0.0\n").expect("zero parses");
        assert_eq!(zero.network.max_upload_mbps, Some(0.0));
        assert!(zero.network.validate().is_ok());

        let negative: DaemonConfig =
            toml::from_str("[network]\nmax_upload_mbps = -1.5\n").expect("negative parses");
        assert!(negative.network.validate().is_err());
    }

    #[test]
    fn network_wave34_transport_knobs_default_parse_and_validate() {
        let default_cfg: DaemonConfig = toml::from_str("").expect("empty config parses");
        assert_eq!(default_cfg.network.relay_forward_mode, None);
        assert_eq!(
            default_cfg.network.resolved_relay_forward_mode(),
            ant_quic::masque::RelayForwardMode::Hybrid
        );
        assert!(default_cfg.network.auto_migrate);
        assert!(default_cfg.network.standby_relay_failover);
        assert!(default_cfg.network.nat64_synthesis);
        assert_eq!(default_cfg.network.keep_alive_policy, None);
        assert_eq!(
            default_cfg.network.resolved_keep_alive_policy(),
            ant_quic::KeepAlivePolicy::path_adaptive()
        );
        assert!(default_cfg.network.validate().is_ok());

        let (parsed, ignored) = super::super::config::parse_with_ignored_keys(
            "[network]\nrelay_forward_mode = \"stream\"\nauto_migrate = false\nstandby_relay_failover = false\nnat64_synthesis = false\nkeep_alive_policy = \"fixed\"\n",
        )
        .expect("wave34 opt-out keys parse");
        assert!(ignored.is_empty(), "expected no ignored keys: {ignored:?}");
        assert!(parsed.network.validate().is_ok());
        assert_eq!(
            parsed.network.resolved_relay_forward_mode(),
            ant_quic::masque::RelayForwardMode::Stream
        );
        assert!(!parsed.network.auto_migrate);
        assert!(!parsed.network.standby_relay_failover);
        assert!(!parsed.network.nat64_synthesis);
        assert_eq!(
            parsed.network.resolved_keep_alive_policy(),
            ant_quic::KeepAlivePolicy::Fixed
        );

        let partial: DaemonConfig =
            toml::from_str("[network]\nauto_migrate = false\n").expect("partial parses");
        assert!(!partial.network.auto_migrate);
        assert!(partial.network.standby_relay_failover);
        assert!(partial.network.nat64_synthesis);
        assert_eq!(
            partial.network.resolved_relay_forward_mode(),
            ant_quic::masque::RelayForwardMode::Hybrid
        );
        assert_eq!(
            partial.network.resolved_keep_alive_policy(),
            ant_quic::KeepAlivePolicy::path_adaptive()
        );

        let invalid_mode: DaemonConfig =
            toml::from_str("[network]\nrelay_forward_mode = \"bogus\"\n").expect("parses");
        let err = invalid_mode.network.validate().unwrap_err();
        assert!(
            err.contains("relay_forward_mode"),
            "error should name relay_forward_mode: {err}"
        );

        let invalid_ka: DaemonConfig =
            toml::from_str("[network]\nkeep_alive_policy = \"bogus\"\n").expect("parses");
        let err = invalid_ka.network.validate().unwrap_err();
        assert!(
            err.contains("keep_alive_policy"),
            "error should name keep_alive_policy: {err}"
        );
    }

    #[test]
    fn daemon_network_config_default_auto_promote_public_is_true() {
        assert!(super::DaemonNetworkConfig::default().auto_promote_public);
    }

    #[test]
    fn daemon_config_default_network_auto_promote_public_is_true() {
        assert!(super::DaemonConfig::default().network.auto_promote_public);
    }

    #[test]
    fn empty_toml_parses_auto_promote_public_true() {
        let cfg: super::DaemonConfig = toml::from_str("").expect("empty config parses");
        assert!(cfg.network.auto_promote_public);
    }

    #[test]
    fn explicit_auto_promote_public_false_parses() {
        let cfg: super::DaemonConfig =
            toml::from_str("[network]\nauto_promote_public = false\n").expect("parses");
        assert!(!cfg.network.auto_promote_public);
    }

    #[test]
    fn partial_network_table_omitting_auto_promote_public_defaults_true() {
        let cfg: super::DaemonConfig =
            toml::from_str("[network]\nauto_migrate = true\n").expect("parses");
        assert!(cfg.network.auto_promote_public);
    }

    #[test]
    fn force_advertise_public_defaults_false_and_parses_without_ignored_keys() {
        assert!(!super::DaemonNetworkConfig::default().force_advertise_public);
        assert!(
            !super::DaemonConfig::default()
                .network
                .force_advertise_public
        );

        let empty: super::DaemonConfig = toml::from_str("").expect("empty config parses");
        assert!(!empty.network.force_advertise_public);

        let partial: super::DaemonConfig =
            toml::from_str("[network]\nauto_migrate = true\n").expect("partial parses");
        assert!(!partial.network.force_advertise_public);

        let (opted_in, ignored) = super::super::config::parse_with_ignored_keys(
            "[network]\nforce_advertise_public = true\n",
        )
        .expect("opt-in config parses");
        assert!(ignored.is_empty(), "expected no ignored keys: {ignored:?}");
        assert!(opted_in.network.force_advertise_public);
        assert!(opted_in.network.validate().is_ok());
    }

    #[test]
    fn network_site_max_upload_mbps_defaults_parses_and_validates() {
        let default_cfg: DaemonConfig = toml::from_str("").expect("empty config parses");
        assert_eq!(default_cfg.network.site_max_upload_mbps, None);
        assert_eq!(
            default_cfg.network.resolved_site_max_upload_mbps(),
            Some(x0x::network::upload_cap::DEFAULT_SITE_MAX_UPLOAD_MBPS)
        );
        assert!(default_cfg.network.validate().is_ok());

        let (parsed, ignored) = super::super::config::parse_with_ignored_keys(
            "[network]\nsite_max_upload_mbps = 6.0\n",
        )
        .expect("parses");
        assert!(ignored.is_empty(), "expected no ignored keys: {ignored:?}");
        assert_eq!(parsed.network.site_max_upload_mbps, Some(6.0));
        assert_eq!(parsed.network.resolved_site_max_upload_mbps(), Some(6.0));
        assert!(parsed.network.validate().is_ok());

        let disabled: DaemonConfig =
            toml::from_str("[network]\nsite_max_upload_mbps = 0.0\n").expect("zero parses");
        assert_eq!(disabled.network.site_max_upload_mbps, Some(0.0));
        assert_eq!(disabled.network.resolved_site_max_upload_mbps(), None);
        assert!(disabled.network.validate().is_ok());

        for bad in [
            "[network]\nsite_max_upload_mbps = -1.0\n",
            "[network]\nsite_max_upload_mbps = 0.001\n",
            "[network]\nsite_max_upload_mbps = 200000.0\n",
        ] {
            let cfg: DaemonConfig = toml::from_str(bad).expect("invalid value parses as f64");
            let err = cfg.network.validate().unwrap_err();
            assert!(
                err.contains("site_max_upload_mbps"),
                "error should name site_max_upload_mbps: {err}"
            );
        }
    }

    #[test]
    fn network_site_min_peers_defaults_parses_and_validates() {
        let default_cfg: DaemonConfig = toml::from_str("").expect("empty config parses");
        assert_eq!(default_cfg.network.site_min_peers, None);
        assert_eq!(default_cfg.network.resolved_site_min_peers(), 1);
        assert!(default_cfg.network.validate().is_ok());

        for count in [1usize, 2, 64] {
            let (parsed, ignored) = super::super::config::parse_with_ignored_keys(&format!(
                "[network]\nsite_min_peers = {count}\n"
            ))
            .expect("parses");
            assert!(ignored.is_empty(), "expected no ignored keys: {ignored:?}");
            assert_eq!(parsed.network.site_min_peers, Some(count));
            assert_eq!(parsed.network.resolved_site_min_peers(), count);
            assert!(parsed.network.validate().is_ok());
        }

        for bad in [
            "[network]\nsite_min_peers = 0\n",
            "[network]\nsite_min_peers = 65\n",
        ] {
            let cfg: DaemonConfig = toml::from_str(bad).expect("invalid value parses as usize");
            let err = cfg.network.validate().unwrap_err();
            assert!(
                err.contains("site_min_peers"),
                "error should name site_min_peers: {err}"
            );
        }
    }

    #[test]
    fn network_site_observed_ip_defaults_parses_and_validates() {
        use x0x::network::site_budget::SiteObservedIpMode;

        let default_cfg: DaemonConfig = toml::from_str("").expect("empty config parses");
        assert_eq!(default_cfg.network.site_observed_ip, None);
        assert_eq!(
            default_cfg.network.resolved_site_observed_ip(),
            SiteObservedIpMode::Auto
        );
        assert!(default_cfg.network.validate().is_ok());

        for (raw, expected) in [
            ("auto", SiteObservedIpMode::Auto),
            ("always", SiteObservedIpMode::Always),
            ("off", SiteObservedIpMode::Off),
        ] {
            let (parsed, ignored) = super::super::config::parse_with_ignored_keys(&format!(
                "[network]\nsite_observed_ip = \"{raw}\"\n"
            ))
            .expect("parses");
            assert!(ignored.is_empty(), "expected no ignored keys: {ignored:?}");
            assert_eq!(parsed.network.site_observed_ip.as_deref(), Some(raw));
            assert_eq!(parsed.network.resolved_site_observed_ip(), expected);
            assert!(parsed.network.validate().is_ok());
        }

        let bad: DaemonConfig =
            toml::from_str("[network]\nsite_observed_ip = \"sometimes\"\n").expect("parses");
        let err = bad.network.validate().unwrap_err();
        assert!(
            err.contains("site_observed_ip"),
            "error should name site_observed_ip: {err}"
        );
    }

    #[test]
    fn network_resume_detect_and_interface_poll_defaults_and_overrides() {
        let default_cfg = DaemonNetworkConfig::default();
        assert_eq!(default_cfg.resume_detect_jump_secs, 15);
        assert_eq!(default_cfg.interface_poll_secs, 5);
        assert_eq!(default_cfg.resume_sweep_cooldown_secs, 60);

        let empty: DaemonConfig = toml::from_str("").expect("empty config parses");
        assert_eq!(empty.network.resume_detect_jump_secs, 15);
        assert_eq!(empty.network.interface_poll_secs, 5);
        assert_eq!(empty.network.resume_sweep_cooldown_secs, 60);

        let (overridden, ignored) = super::super::config::parse_with_ignored_keys(
            "[network]\nresume_detect_jump_secs = 30\ninterface_poll_secs = 2\nresume_sweep_cooldown_secs = 120\n",
        )
        .expect("override parses");
        assert!(ignored.is_empty(), "expected no ignored keys: {ignored:?}");
        assert_eq!(overridden.network.resume_detect_jump_secs, 30);
        assert_eq!(overridden.network.interface_poll_secs, 2);
        assert_eq!(overridden.network.resume_sweep_cooldown_secs, 120);

        let (disabled, ignored_zero) = super::super::config::parse_with_ignored_keys(
            "[network]\nresume_detect_jump_secs = 0\ninterface_poll_secs = 0\nresume_sweep_cooldown_secs = 0\n",
        )
        .expect("zero disables parses");
        assert!(
            ignored_zero.is_empty(),
            "expected no ignored keys: {ignored_zero:?}"
        );
        assert_eq!(disabled.network.resume_detect_jump_secs, 0);
        assert_eq!(disabled.network.interface_poll_secs, 0);
        assert_eq!(disabled.network.resume_sweep_cooldown_secs, 0);
    }
}
