//! M1 structured `/health` verdict v1 (issue #1380, #1119 M1 row, ADR 0096
//! §6: health truth does not wait for R12).
//!
//! `GET /health` historically answers a liveness question (`status:
//! healthy|degraded` from peer counts, #262/#1419). That is not a health
//! *verdict*: a node can serve HTTP while its delivery pipeline is wedged
//! (the closed #288), its disk is filling, or its upgrade attempt failed.
//! This module adds the verdict — `ok|degraded|error` over the ten M1
//! inputs (plane, peers, seed reachable, send-failure rate, delivery
//! probe, recv-pump shed, disk, log, identity, upgrade state).
//!
//! Two invariants shape the design:
//!
//! - **The handler stays O(1) and lock-free over transport state (#600).**
//!   The watchdog probes `/health` every 10 s with a 3 s budget and aborts
//!   after 3 misses; the handler must never walk ant-quic's peer table.
//!   Every expensive input (seed counts, recv-pump counters, disk stats,
//!   upgrade artifacts, identity presence) is therefore sampled off-path
//!   by the 5 s background refresher in `serve_with_options` into a
//!   `VerdictSample`; the handler merges that cached sample with the live
//!   peer atomics, uptime and delivery-probe atomics, stamps the sample's
//!   age, and runs `classify` — a pure function. The live probe merge and
//!   the age stamp keep the verdict truthful when the refresher stalls:
//!   a probe failure recorded after the last refresh still degrades, and
//!   a sample older than the freshness bound cannot vouch for health
//!   (RC3 review of #1380).
//!
//! - **`/health` is auth-exempt (ADR-0038 review fix, issue #600).** The
//!   verdict reports counts, booleans and classifications only: no agent
//!   or machine ids, no custom plane id, no seed addresses, no upgrade
//!   repo. The existing `status`/`degraded_reason` fields keep their exact
//!   legacy semantics (additive JSON only); the new information lives in
//!   the `verdict` object.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::watch;

use super::routes::status::{
    classify_health, HealthSnapshot, CONNECTIVITY_GRACE_SECS, VERDICT_SAMPLE_MAX_AGE_SECS,
};
use super::state::{AppState, PROD_PLANE_ID};

/// Topic the delivery probe publishes on. `local:`-prefixed, so the
/// payload never reaches PlumTree or any remote peer (issue #89): no
/// frame leaves the node, no peer receives or verifies the probe, and no
/// network-visible topic exists. RC5 review of #1380: a shared topic made
/// every daemon broadcast a signed frame every 30 s that PlumTree spread
/// network-wide, while own-nonce self-delivery proved nothing about
/// remote delivery. The wire-crypto halves (inner envelope: sign → encode
/// → decode → verify; machine-key transport signer: sign, verify and
/// peer-id binding) are exercised locally by [`sign_decode_verify_local`]
/// and [`transport_signer_round_trip`] instead of by the publish itself.
pub(in crate::server) const DELIVERY_PROBE_TOPIC: &str = "local:x0x.health.probe.v1";
/// Probe cadence. Every 30 s one probe round per daemon; the publish is
/// same-daemon only and the sign/verify round is in-process, so the
/// probe adds no network traffic at all.
pub(in crate::server) const DELIVERY_PROBE_INTERVAL_SECS: u64 = 30;
/// How long a probe waits for its own payload to come back before the
/// delivery input is degraded.
pub(in crate::server) const DELIVERY_PROBE_TIMEOUT_SECS: u64 = 5;
/// Delay before the first probe so a freshly started daemon is not flagged
/// while gossip is still joining.
pub(in crate::server) const DELIVERY_PROBE_STARTUP_DELAY_SECS: u64 = 10;
/// Magic prefix distinguishing probe frames from anything else arriving
/// on the probe topic; this daemon's probe carries a random nonce after
/// it, unique per round.
const PROBE_MAGIC: &[u8] = b"x0x-health-probe-v1:";

/// Window duration every rolling counter measures. The refresher's 5 s
/// cadence makes that roughly 12 ticks, but expiry is by elapsed time, not
/// tick count: quiet ticks record no entry, so a count-only window would
/// keep the last nonzero deltas alive for as long as the node stays idle
/// (RC1 review of #1380).
pub(in crate::server) const WINDOW_SECS: u64 = 60;

/// Publish attempts below this in the window make the rate statistically
/// meaningless (idle nodes publish a handful of beacons per minute); the
/// input stays `ok` with `rate: null` instead of paging on 1/1.
const SEND_FAILURE_MIN_ATTEMPTS: u64 = 5;
/// Fraction of failed publishes (over the window, with enough attempts)
/// that degrades the send-failure-rate input.
const SEND_FAILURE_RATE_DEGRADED: f64 = 0.5;

/// Error-level log events in the window that degrade the log input. Well
/// below a storm (thousands/min), well above routine connection churn.
const LOG_ERROR_DEGRADED_THRESHOLD: u64 = 50;

/// Free space under which the disk input is `degraded` (warning).
const DISK_DEGRADED_FREE_BYTES: u64 = 1024 * 1024 * 1024;
/// Free space under which the disk input is `error`: durable writes are
/// about to fail outright, so the node cannot do its job.
const DISK_CRITICAL_FREE_BYTES: u64 = 64 * 1024 * 1024;

/// Process-lifetime count of ERROR-level tracing events. Incremented by
/// [`ErrorCountLayer`], which the `x0xd` binary installs in its tracing
/// registry. Embedders that bring their own subscriber without the layer
/// read a permanent 0 — the log input then reports `ok` with `errors: 0`;
/// the field is a lower bound, not a claim of silence.
static ERROR_LOG_EVENTS: AtomicU64 = AtomicU64::new(0);

/// Counting layer for ERROR-level tracing events (M1 "log" input).
///
/// Cheap by construction: one relaxed atomic increment per ERROR event,
/// no formatting, no I/O — safe to keep on the #600-sensitive logging
/// path.
pub struct ErrorCountLayer;

impl<S> tracing_subscriber::Layer<S> for ErrorCountLayer
where
    S: tracing::Subscriber,
{
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if *event.metadata().level() == tracing::Level::ERROR {
            ERROR_LOG_EVENTS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Total ERROR-level events counted this process. Monotonic; the verdict
/// reads the delta over the rolling window.
pub(in crate::server) fn error_log_events_total() -> u64 {
    ERROR_LOG_EVENTS.load(Ordering::Relaxed)
}

/// Effective-plane classification for the plane input. The *value* of a
/// custom plane is deliberately not reported on the auth-exempt endpoint —
/// a custom id can name a private deployment; `prod`/`custom`/`open` is
/// the whole answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(in crate::server) enum PlaneSample {
    /// Not yet sampled (first refresher tick has not run).
    #[default]
    NotSampled,
    /// The well-known prod plane (`x0x.prod`, the unset-`network_id`
    /// default).
    Prod,
    /// Any other declared plane id.
    Custom,
    /// Explicit opt-out (`network_id = ""`): no plane isolation at all.
    Open,
}

impl PlaneSample {
    fn as_str(self) -> &'static str {
        match self {
            PlaneSample::NotSampled => "not_sampled",
            PlaneSample::Prod => "prod",
            PlaneSample::Custom => "custom",
            PlaneSample::Open => "open",
        }
    }
}

impl From<Option<&str>> for PlaneSample {
    fn from(resolved: Option<&str>) -> Self {
        match resolved {
            None => PlaneSample::Open,
            Some(PROD_PLANE_ID) => PlaneSample::Prod,
            Some(_) => PlaneSample::Custom,
        }
    }
}

/// Everything [`classify`] needs, gathered off-path by the refresher and
/// merged with live peer counts/uptime by the handler. `Default` is the
/// unsampled-but-benign state: before the first 5 s refresh the verdict
/// must read `ok`, not a transient error from absent data. The default
/// carries identity presence because a serving daemon cannot lack its
/// auto-generated keys — a derived default would flip those booleans to
/// `false` and classify a never-refreshed snapshot as `error` (RC1 review
/// of #1380).
#[derive(Debug, Clone)]
pub(in crate::server) struct VerdictSample {
    /// Effective gossip plane (handler-irrelevant, refresher-sampled).
    pub plane: PlaneSample,
    // Handler-filled live values (fresh, from the health atomics).
    pub peers: usize,
    pub send_ready_peers: usize,
    pub one_sided_peers: usize,
    pub uptime_secs: u64,
    // Refresher-sampled values (up to HEALTH_SNAPSHOT_REFRESH_SECS old).
    pub seeds_configured: u64,
    pub seeds_connected: u64,
    pub send_attempts_window: u64,
    pub send_failed_window: u64,
    pub probes_run: u64,
    pub last_probe_ok: Option<bool>,
    pub last_probe_latency_ms: Option<u64>,
    pub shed_window: u64,
    pub dropped_full_window: u64,
    pub disk_free_bytes: Option<u64>,
    pub disk_total_bytes: Option<u64>,
    pub log_errors_window: u64,
    pub identity_agent: bool,
    pub identity_machine: bool,
    pub identity_user: bool,
    pub upgrade_checks_enabled: bool,
    pub upgrade_update_available: Option<bool>,
    pub upgrade_latest_version: Option<String>,
    pub upgrade_checked_age_secs: Option<u64>,
    pub upgrade_handoff_pending: bool,
    /// Local recovery-record diagnosis; represented by existing verdict reasons.
    pub upgrade_record_diagnostic: Option<String>,
    pub upgrade_failed_artifact: bool,
    /// The host journal's phase and cause, when a journal exists (#2012).
    pub upgrade_journal: Option<JournalReport>,
    /// A sibling `x0x` that made the last apply of a release fail (#2012).
    pub upgrade_companion_failure: Option<crate::upgrade::companion_failure::CompanionFailure>,
    /// The companion failure record exists but cannot be read (#2012).
    pub upgrade_companion_record_unreadable: bool,
    /// Age of the refresher's cached sample when it was served, set by
    /// the handler merge in `HealthSnapshot::merged_verdict_inputs`.
    /// `None` on a bare/unsampled sample (no staleness claim). Past
    /// `routes::status::VERDICT_SAMPLE_MAX_AGE_SECS` the overall verdict
    /// degrades: a stalled refresher's frozen inputs cannot vouch for
    /// current health (RC3 review of #1380).
    pub sample_age_secs: Option<u64>,
}

impl Default for VerdictSample {
    fn default() -> Self {
        Self {
            plane: PlaneSample::NotSampled,
            peers: 0,
            send_ready_peers: 0,
            one_sided_peers: 0,
            uptime_secs: 0,
            seeds_configured: 0,
            seeds_connected: 0,
            send_attempts_window: 0,
            send_failed_window: 0,
            probes_run: 0,
            last_probe_ok: None,
            last_probe_latency_ms: None,
            shed_window: 0,
            dropped_full_window: 0,
            disk_free_bytes: None,
            disk_total_bytes: None,
            log_errors_window: 0,
            identity_agent: true,
            identity_machine: true,
            identity_user: false,
            upgrade_checks_enabled: false,
            upgrade_update_available: None,
            upgrade_latest_version: None,
            upgrade_checked_age_secs: None,
            upgrade_handoff_pending: false,
            upgrade_record_diagnostic: None,
            upgrade_failed_artifact: false,
            upgrade_journal: None,
            upgrade_companion_failure: None,
            upgrade_companion_record_unreadable: false,
            sample_age_secs: None,
        }
    }
}

impl VerdictSample {
    /// The unsampled baseline: every input `ok` by absence of contrary
    /// data (identity presence is assumed — a serving daemon cannot lack
    /// its auto-generated keys — and unknown disk/log/upgrade read `ok`).
    pub(in crate::server) fn unsampled() -> Self {
        Self::default()
    }
}

/// Rolling sum of per-tick counter deltas over the last [`WINDOW_SECS`]
/// seconds. Fed by the refresher from monotonic counters (publish totals,
/// recv-pump shed totals, the ERROR-event count); each push records the
/// delta since the previous push.
///
/// Expiry runs on the runtime clock so every window measures the same
/// elapsed [`WINDOW_SECS`], including across quiet periods where no delta
/// is recorded: a burst ages out 60 s after it happened, not the next time
/// enough newer entries arrive. Timestamps therefore come from
/// `tokio::time::Instant` (testable under a paused clock); production
/// callers only ever run inside the refresher task's runtime.
#[derive(Debug, Default)]
pub(in crate::server) struct CounterWindow {
    entries: VecDeque<(tokio::time::Instant, u64)>,
    last_total: Option<u64>,
}

impl CounterWindow {
    /// Record a new monotonic total; returns this tick's delta.
    fn push_total(&mut self, total: u64) -> u64 {
        let delta = self.last_total.map_or(0, |prev| total.saturating_sub(prev));
        self.last_total = Some(total);
        if delta > 0 {
            self.entries.push_back((tokio::time::Instant::now(), delta));
        }
        self.prune();
        delta
    }

    /// Sum of deltas recorded within the last [`WINDOW_SECS`]. Reading
    /// filters by age as well, so the answer stays true to the window even
    /// between pushes — pruning only runs on push, so the front may have
    /// gone stale since; those entries are skipped, not stopped at (a
    /// `take_while` here would discard every newer delta too).
    fn window_sum(&self) -> u64 {
        match recent_cutoff() {
            Some(cutoff) => self
                .entries
                .iter()
                .filter(|(at, _)| *at > cutoff)
                .map(|(_, delta)| *delta)
                .sum(),
            // The runtime clock is younger than the window: nothing
            // recorded can be stale yet.
            None => self.entries.iter().map(|(_, delta)| *delta).sum(),
        }
    }

    /// Drop entries older than [`WINDOW_SECS`] — on quiet ticks too, so an
    /// idle node's last burst cannot outlive its window.
    fn prune(&mut self) {
        let Some(cutoff) = recent_cutoff() else {
            return;
        };
        while self.entries.front().is_some_and(|(at, _)| *at <= cutoff) {
            self.entries.pop_front();
        }
    }
}

/// The instant before which window entries are stale: [`WINDOW_SECS`] ago.
/// `None` when the runtime clock cannot look that far back (a clock younger
/// than the window has no stale entries at all).
fn recent_cutoff() -> Option<tokio::time::Instant> {
    tokio::time::Instant::now().checked_sub(Duration::from_secs(WINDOW_SECS))
}

/// Per-daemon rolling-window state owned by the refresher task.
#[derive(Debug, Default)]
pub(in crate::server) struct VerdictWindows {
    send_attempts: CounterWindow,
    send_failed: CounterWindow,
    shed: CounterWindow,
    dropped_full: CounterWindow,
    log_errors: CounterWindow,
}

/// Gather every off-path verdict input. Runs on the 5 s refresher tick
/// where blocking is survivable (#600); never call this from a handler.
pub(in crate::server) async fn sample_verdict_inputs(
    state: &AppState,
    resolved_plane: Option<String>,
    windows: &mut VerdictWindows,
) -> VerdictSample {
    let mut sample = VerdictSample::unsampled();
    sample.plane = PlaneSample::from(resolved_plane.as_deref());

    // Identity: presence only — ids stay on the authed /agent endpoint.
    sample.identity_agent = true; // Agent cannot serve without one.
    sample.identity_machine = true; // Auto-generated at startup.
    sample.identity_user = state.agent.user_id().is_some();

    // Send-failure rate over the rolling window.
    if let Some(stats) = state.agent.gossip_stats() {
        let successes = stats.publish_total;
        let failed = stats.publish_failed;
        windows.send_attempts.push_total(successes + failed);
        windows.send_failed.push_total(failed);
        sample.send_attempts_window = windows.send_attempts.window_sum();
        sample.send_failed_window = windows.send_failed.window_sum();
    }

    // Seed reachability + recv-pump shed/drop counters need the transport.
    if let Some(network) = state.agent.network() {
        // RC3 #1380 (P2): count seeds from the connection table x0x
        // actually holds. ant-quic's `connected_bootstrap_nodes` counter
        // only advances from its own `connect_known_peers()`; x0x joins
        // through `connect_addr()`, so a successful join still measured
        // zero reachable seeds and healthy seeded nodes read degraded.
        let (seeds_configured, seeds_connected) = network.seed_reachability().await;
        sample.seeds_configured = seeds_configured;
        sample.seeds_connected = seeds_connected;

        let pump = network.recv_pump_diagnostics();
        let shed_total =
            pump.pubsub.shed_priority + pump.membership.shed_priority + pump.bulk.shed_priority;
        let dropped_total =
            pump.pubsub.dropped_full + pump.membership.dropped_full + pump.bulk.dropped_full;
        windows.shed.push_total(shed_total);
        windows.dropped_full.push_total(dropped_total);
        sample.shed_window = windows.shed.window_sum();
        sample.dropped_full_window = windows.dropped_full.window_sum();
    }

    // Disk: the data-dir filesystem is where every durable write lands.
    if let Some(bytes) = filesystem_bytes(&state.data_dir) {
        sample.disk_free_bytes = Some(bytes.free_bytes);
        sample.disk_total_bytes = Some(bytes.total_bytes);
    }

    // Log: delta of the ERROR-event counter over the window.
    windows.log_errors.push_total(error_log_events_total());
    sample.log_errors_window = windows.log_errors.window_sum();

    // Upgrade state, read only through existing accessors/artifacts (#1380
    // fence: no edits to src/upgrade). `update_available` alone stays `ok`
    // — matching `x0x doctor`, an available release is info, not illness.
    sample.upgrade_checks_enabled = state.update_config.enabled;
    {
        let cache = state.upgrade_check_cache.lock().await;
        if let Some(cached) = cache.as_ref() {
            sample.upgrade_checked_age_secs = Some(cached.checked_at.elapsed().as_secs());
            sample.upgrade_update_available = cached
                .body
                .get("update_available")
                .and_then(serde_json::Value::as_bool);
            sample.upgrade_latest_version = cached
                .body
                .get("version")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
        }
    }
    sample.upgrade_handoff_pending = handoff_pending(&state.data_dir);
    // Read at the initial sample and every refresh. Corrupt and unknown records
    // degrade the existing verdict without blocking configured daemon startup,
    // following recorded paths, or attempting recovery (ADR 0094 section 6).
    sample.upgrade_record_diagnostic = recovery_record_diagnostic(&state.data_dir);
    sample.upgrade_journal = journal_report(&state.data_dir);
    (
        sample.upgrade_companion_failure,
        sample.upgrade_companion_record_unreadable,
    ) = companion_sample(&state.data_dir);
    sample.upgrade_failed_artifact = state
        .data_dir
        .join(crate::upgrade::restart::UPGRADE_FAILED_FILE_NAME)
        .exists();

    // Delivery probe results are NOT copied into the stored sample: the
    // probe task records them straight onto the health snapshot, and the
    // handler merges them live at serve time. A refresher-side copy would
    // freeze the last outcome at refresh time, so a stalled refresher
    // could hide a newer probe failure behind a cached success (RC3
    // review of #1380).

    sample
}

// Use fixed text: parser errors can contain data copied from a local record.
fn recovery_record_diagnostic(data_dir: &Path) -> Option<String> {
    crate::upgrade::journal::read_boot_records(data_dir)
        .blocks_apply()
        .then(|| {
            "upgrade recovery records require reconciliation; protection \
             unprotected/degraded; records preserved"
                .to_string()
        })
}

/// The host journal's phase and cause class, read only (#2012). The cause's
/// free text is never copied: it can quote local data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::server) struct JournalReport {
    pub(in crate::server) phase: crate::upgrade::journal::Phase,
    pub(in crate::server) cause: Option<crate::upgrade::journal::CauseClass>,
    /// The last launcher-protected attempt did not commit: its cause is
    /// recorded, or the host is restored or recovery failed.
    pub(in crate::server) failed_attempt: bool,
}

fn journal_report(data_dir: &Path) -> Option<JournalReport> {
    use crate::upgrade::journal::{Phase, RecordRead};
    let RecordRead::Journal(record) = crate::upgrade::journal::read_boot_records(data_dir).journal
    else {
        return None;
    };
    let cause = record.cause.as_ref().map(|cause| cause.class);
    Some(JournalReport {
        phase: record.phase,
        cause,
        failed_attempt: cause.is_some()
            || matches!(record.phase, Phase::Restored | Phase::RecoveryFailed),
    })
}

/// The companion failure record as the verdict reads it (#2012).
fn companion_sample(
    data_dir: &Path,
) -> (
    Option<crate::upgrade::companion_failure::CompanionFailure>,
    bool,
) {
    use crate::upgrade::companion_failure::{current, Read};
    static UNREADABLE_COMPANION_WARNED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    match current(data_dir) {
        Read::Record(record) => {
            UNREADABLE_COMPANION_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
            (Some(record), false)
        }
        Read::Unreadable => {
            if !UNREADABLE_COMPANION_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!(
                    "the companion failure record cannot be read; it is reported and ignored"
                );
            }
            (None, true)
        }
        Read::Missing => {
            UNREADABLE_COMPANION_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
            (None, false)
        }
    }
}

/// Whether a staged upgrade handoff still requires a restart.
///
/// Pending iff the handoff file exists and either fails to parse or names a
/// target other than the running binary's version. A corrupt file must stay
/// degraded rather than silently report healthy.
fn handoff_pending(data_dir: &Path) -> bool {
    let path = data_dir.join(crate::upgrade::restart::HANDOFF_FILE_NAME);
    if !path.exists() {
        return false;
    }
    match crate::upgrade::restart::UpgradeHandoff::read(&path) {
        Ok(handoff) => handoff.to_version != env!("CARGO_PKG_VERSION"),
        Err(_) => true,
    }
}

/// Publish the boot-time diagnosis before HTTP starts serving or refresh waits.
/// This inspection is read-only and cannot reject configured daemon startup.
pub(in crate::server) fn initial_health_snapshot(data_dir: &Path) -> HealthSnapshot {
    let snapshot = HealthSnapshot::default();
    let diagnostic = recovery_record_diagnostic(data_dir);
    if let Some(reason) = &diagnostic {
        tracing::warn!("{reason}; starting configured binary normally");
    }
    snapshot.store_verdict_sample(VerdictSample {
        upgrade_handoff_pending: handoff_pending(data_dir),
        upgrade_record_diagnostic: diagnostic,
        upgrade_journal: journal_report(data_dir),
        ..VerdictSample::unsampled()
    });
    snapshot
}

/// Filesystem capacity for the given path, or `None` where unsupported
/// (non-unix) or unstatable.
#[derive(Debug, Clone, Copy)]
struct FilesystemBytes {
    free_bytes: u64,
    total_bytes: u64,
}

#[cfg(unix)]
fn filesystem_bytes(path: &Path) -> Option<FilesystemBytes> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `c_path` is a valid NUL-terminated path and `statvfs` only
    // writes into the zeroed struct we pass; no pointers are retained.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    // POSIX: f_frsize is the fundamental block size; older filesystems
    // report 0 there, f_bsize always holds a usable size.
    let block = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    Some(FilesystemBytes {
        free_bytes: stat.f_bavail as u64 * block,
        total_bytes: stat.f_blocks as u64 * block,
    })
}

#[cfg(not(unix))]
fn filesystem_bytes(_path: &Path) -> Option<FilesystemBytes> {
    None
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

/// Per-input state badge. `error` is reserved for inputs whose failure
/// means the node cannot do its job (identity gone, disk at a critical
/// floor); everything else degrades at most — the process is still alive
/// and serving, which is what the watchdog's `ok: true` keeps saying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::server) enum InputState {
    Ok,
    Degraded,
    Error,
}

impl InputState {
    fn as_str(self) -> &'static str {
        match self {
            InputState::Ok => "ok",
            InputState::Degraded => "degraded",
            InputState::Error => "error",
        }
    }

    fn severity(self) -> u8 {
        match self {
            InputState::Ok => 0,
            InputState::Degraded => 1,
            InputState::Error => 2,
        }
    }
}

/// Audience a verdict is served to: a loopback or authenticated caller
/// ([`DetailAccess::Full`]) versus a non-loopback unauthenticated caller
/// ([`DetailAccess::Redacted`]).
///
/// David's ruling of 20 Oct 2026 (01:51 BST) on the #1480 M2 question:
/// `/health` detail beyond the verdict is hidden from non-loopback callers
/// unless they are authenticated. "Detail" is the node's own measured
/// numbers — disk free/total bytes, `latest_version`, `user_present`, the
/// windowed error count and the windowed publish-failure counts. The
/// verdict itself stays auth-exempt (#600): states, classifications and
/// every other field are served to every caller unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::server) enum DetailAccess {
    /// Loopback or authenticated caller: the full current payload.
    Full,
    /// Non-loopback unauthenticated caller: the listed values are
    /// withheld — from the inputs report at serve time
    /// ([`redact_health_detail`]) and from reason sentences here.
    Redacted,
}

impl DetailAccess {
    /// May reason sentences carry the node's own measured numbers? The
    /// bounds that appear instead are compile-time constants, not node
    /// state, so a redacted reason still names what was crossed.
    fn shows_node_numbers(self) -> bool {
        matches!(self, DetailAccess::Full)
    }
}

macro_rules! input_report {
    (struct $name:ident { $($field:ident : $ty:ty),* $(,)? }) => {
        #[derive(Debug, Serialize)]
        pub(in crate::server) struct $name {
            pub(in crate::server) state: &'static str,
            $(pub(in crate::server) $field: $ty,)*
        }
    };
}

input_report! {
    struct PlaneReport {
        plane: &'static str,
    }
}

input_report! {
    struct PeersReport {
        peers: usize,
        send_ready_peers: usize,
        one_sided_peers: usize,
    }
}

input_report! {
    struct SeedReachableReport {
        configured: u64,
        connected: u64,
    }
}

input_report! {
    struct SendFailureRateReport {
        window_secs: u64,
        attempts: u64,
        failed: u64,
        rate: Option<f64>,
    }
}

input_report! {
    struct DeliveryProbeReport {
        probes_run: u64,
        last_ok: Option<bool>,
        last_latency_ms: Option<u64>,
    }
}

input_report! {
    struct RecvPumpShedReport {
        window_secs: u64,
        shed: u64,
        dropped_full: u64,
    }
}

input_report! {
    struct DiskReport {
        free_bytes: Option<u64>,
        total_bytes: Option<u64>,
    }
}

input_report! {
    struct LogReport {
        window_secs: u64,
        errors: u64,
    }
}

input_report! {
    struct IdentityReport {
        agent: bool,
        machine: bool,
        user_present: bool,
    }
}

input_report! {
    struct UpgradeReport {
        checks_enabled: bool,
        update_available: Option<bool>,
        latest_version: Option<String>,
        checked_age_secs: Option<u64>,
        handoff_pending: bool,
        failed_artifact: bool,
        journal: Option<JournalReport>,
        companion_failure: Option<crate::upgrade::companion_failure::CompanionFailure>,
        companion_record_unreadable: bool,
    }
}

/// The ten M1 inputs, each with its own `state` badge.
#[derive(Debug, Serialize)]
pub(in crate::server) struct InputsReport {
    pub(in crate::server) plane: PlaneReport,
    pub(in crate::server) peers: PeersReport,
    pub(in crate::server) seed_reachable: SeedReachableReport,
    pub(in crate::server) send_failure_rate: SendFailureRateReport,
    pub(in crate::server) delivery_probe: DeliveryProbeReport,
    pub(in crate::server) recv_pump_shed: RecvPumpShedReport,
    pub(in crate::server) disk: DiskReport,
    pub(in crate::server) log: LogReport,
    pub(in crate::server) identity: IdentityReport,
    pub(in crate::server) upgrade: UpgradeReport,
}

/// The structured verdict served as `GET /health`'s additive `verdict`
/// field. `verdict` is the worst input state; `reasons` collects one
/// sentence per non-`ok` input.
#[derive(Debug, Serialize)]
pub(in crate::server) struct HealthVerdict {
    pub(in crate::server) verdict: &'static str,
    pub(in crate::server) reasons: Vec<String>,
    pub(in crate::server) inputs: InputsReport,
    /// How old the refresher's cached sample was when it was served.
    /// Always set by the serving path; `None` only on a bare sample that
    /// never went through the handler merge (omitted from the JSON).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::server) sample_age_secs: Option<u64>,
}

/// D193 (#1377): the worst state over the local inputs only. Network
/// inputs (peers, seed reachability, send failures) never block a health
/// commit on their own, and the upgrade input reports the trial itself.
pub(in crate::server) fn local_verdict(
    verdict: &HealthVerdict,
) -> crate::upgrade::journal::LocalVerdict {
    use crate::upgrade::journal::LocalVerdict;
    let inputs = &verdict.inputs;
    let states = [
        inputs.plane.state,
        inputs.delivery_probe.state,
        inputs.recv_pump_shed.state,
        inputs.disk.state,
        inputs.log.state,
        inputs.identity.state,
    ];
    if states.contains(&"error") {
        LocalVerdict::Error
    } else if states.contains(&"degraded") {
        LocalVerdict::Degraded
    } else {
        LocalVerdict::Ok
    }
}

/// Classify the M1 verdict over a sample for the full-detail audience —
/// the loopback/authenticated view, and the default of the tests below.
/// Pure: no I/O, no locks beyond the caller's — safe to run inside a
/// handler. Production reaches this through
/// [`classify_with_detail`], which picks the audience per request.
#[cfg(test)]
pub(in crate::server) fn classify(sample: &VerdictSample) -> HealthVerdict {
    classify_with_detail(sample, DetailAccess::Full)
}

/// [`classify`] with an explicit [`DetailAccess`]. The states, badges,
/// input values and the overall verdict are identical for every audience
/// (#600: the verdict is never redacted); only reason sentences differ.
/// A redacted reason names the bound that was crossed without the node's
/// measured number, so the gated values cannot leak through `reasons`
/// instead of `inputs`.
pub(in crate::server) fn classify_with_detail(
    sample: &VerdictSample,
    access: DetailAccess,
) -> HealthVerdict {
    let mut reasons: Vec<String> = Vec::new();
    let mut worst: u8 = 0;
    let mut bump = |state: InputState| worst = worst.max(state.severity());

    // Plane: an open plane (`network_id = ""`) is an explicit operator
    // opt-out from isolation — gossip traffic from every plane is admitted
    // (#206). Surfacing it as degraded is the verdict doing its job; the
    // operator who meant it can read the reason and move on.
    let plane_state = match sample.plane {
        PlaneSample::Open => {
            bump(InputState::Degraded);
            reasons.push(
                "open plane (network_id = \"\"): no plane isolation, gossip is admitted \
                 from every plane"
                    .to_string(),
            );
            InputState::Degraded
        }
        PlaneSample::NotSampled | PlaneSample::Prod | PlaneSample::Custom => InputState::Ok,
    };

    // Peers: the legacy #262/#1419 classification, verbatim.
    let (peers_status, peers_degraded_reason) = classify_health(
        sample.peers,
        sample.send_ready_peers,
        sample.uptime_secs,
        sample.one_sided_peers,
    );
    let peers_state = if peers_status == "degraded" {
        bump(InputState::Degraded);
        if let Some(reason) = peers_degraded_reason {
            reasons.push(reason);
        }
        InputState::Degraded
    } else {
        InputState::Ok
    };

    // Seeds: hints only (ADR 0001), so an unreachable seed with a working
    // mesh is not fatal — but a daemon that configured seeds, is past the
    // bootstrap grace and reaches none of them has lost its join path.
    let seed_state = if sample.seeds_configured > 0
        && sample.seeds_connected == 0
        && sample.uptime_secs >= CONNECTIVITY_GRACE_SECS
    {
        bump(InputState::Degraded);
        reasons.push(format!(
            "0 of {} configured bootstrap seeds reachable past the \
                 {CONNECTIVITY_GRACE_SECS}s grace; the join path is down",
            sample.seeds_configured
        ));
        InputState::Degraded
    } else {
        InputState::Ok
    };

    // Send-failure rate over the rolling window.
    let attempts = sample.send_attempts_window;
    let failed = sample.send_failed_window;
    let rate = if attempts >= SEND_FAILURE_MIN_ATTEMPTS {
        Some(failed as f64 / attempts as f64)
    } else {
        None
    };
    let send_state = match rate {
        Some(rate) if rate >= SEND_FAILURE_RATE_DEGRADED => {
            bump(InputState::Degraded);
            // Two decimals: the real values (0.75 ≥ 0.50), not the
            // whole-number rounding that printed "rate 1 ≥ 0" (#1466
            // review finding).
            reasons.push(if access.shows_node_numbers() {
                format!(
                    "{failed}/{attempts} publishes failed in the last {WINDOW_SECS}s \
                     (rate {rate:.2} ≥ {SEND_FAILURE_RATE_DEGRADED:.2})"
                )
            } else {
                format!(
                    "publish failures in the last {WINDOW_SECS}s are at or above \
                     the degraded rate bound (≥ {SEND_FAILURE_RATE_DEGRADED:.2})"
                )
            });
            InputState::Degraded
        }
        _ => InputState::Ok,
    };

    // Delivery probe: the last completed probe decides. No probe yet (or
    // no gossip runtime — embed path) is `ok`, not degraded.
    let probe_state = match (sample.probes_run, sample.last_probe_ok) {
        (0, _) | (_, Some(true)) => InputState::Ok,
        (_, Some(false)) => {
            bump(InputState::Degraded);
            reasons.push(format!(
                "delivery probe did not complete within \
                 {DELIVERY_PROBE_TIMEOUT_SECS}s (#288: serving HTTP while the \
                 local dispatch pipeline is wedged; local scope only — see \
                 docs/api-reference.md)"
            ));
            InputState::Degraded
        }
        (_, None) => InputState::Ok,
    };

    // Recv-pump shed: ADR 0013 shedding is recoverable by design, but any
    // recent shed or full-queue drop says the pump ran into near-overload.
    let shed = sample.shed_window;
    let dropped = sample.dropped_full_window;
    let shed_state = if shed + dropped > 0 {
        bump(InputState::Degraded);
        reasons.push(format!(
            "recv pump shed {shed} recoverable control frames (ADR 0013) and \
             dropped {dropped} frames at a full queue in the last {WINDOW_SECS}s"
        ));
        InputState::Degraded
    } else {
        InputState::Ok
    };

    // Disk: `error` at the critical floor — durable writes are about to
    // fail, which is beyond "degraded".
    let disk_state = match sample.disk_free_bytes {
        None => InputState::Ok,
        Some(free) if free < DISK_CRITICAL_FREE_BYTES => {
            bump(InputState::Error);
            reasons.push(if access.shows_node_numbers() {
                format!(
                    "data-dir filesystem has {free} bytes free (< {DISK_CRITICAL_FREE_BYTES}); \
                     durable writes are failing or about to"
                )
            } else {
                format!(
                    "data-dir filesystem free space is below the critical bound \
                     (< {DISK_CRITICAL_FREE_BYTES}); durable writes are failing or about to"
                )
            });
            InputState::Error
        }
        Some(free) if free < DISK_DEGRADED_FREE_BYTES => {
            bump(InputState::Degraded);
            reasons.push(if access.shows_node_numbers() {
                format!("data-dir filesystem has {free} bytes free (< {DISK_DEGRADED_FREE_BYTES})")
            } else {
                format!(
                    "data-dir filesystem free space is below the degraded bound \
                     (< {DISK_DEGRADED_FREE_BYTES})"
                )
            });
            InputState::Degraded
        }
        Some(_) => InputState::Ok,
    };

    // Log: an error-level storm, not individual errors (a failed dial
    // logs ERROR; that is routine).
    let log_state = if sample.log_errors_window >= LOG_ERROR_DEGRADED_THRESHOLD {
        bump(InputState::Degraded);
        reasons.push(if access.shows_node_numbers() {
            format!(
                "{} error-level log events in the last {WINDOW_SECS}s",
                sample.log_errors_window
            )
        } else {
            format!(
                "error-level log events in the last {WINDOW_SECS}s are at or above \
                 the storm threshold ({LOG_ERROR_DEGRADED_THRESHOLD})"
            )
        });
        InputState::Degraded
    } else {
        InputState::Ok
    };

    // Identity: a serving daemon cannot actually lack its auto-generated
    // machine/agent keys — this arm is defensive depth and keeps the
    // input honest for embedders. The optional user key is info, never a
    // verdict mover.
    let identity_state = if !sample.identity_agent || !sample.identity_machine {
        bump(InputState::Error);
        reasons.push("agent or machine identity missing; the node cannot sign".to_string());
        InputState::Error
    } else {
        InputState::Ok
    };

    // Upgrade: read through existing accessors only. A staged handoff or
    // the loud UPGRADE_FAILED artifact is a real maintenance state. An
    // available update or a failed lookup stays `ok` (matches doctor).
    let upgrade_state = if let Some(journal) = sample
        .upgrade_journal
        .as_ref()
        .filter(|journal| journal.failed_attempt)
    {
        bump(InputState::Degraded);
        reasons.push(format!(
            "the last launcher-protected update attempt did not commit (host journal {:?}, \
             cause {:?}); see x0x doctor",
            journal.phase, journal.cause
        ));
        InputState::Degraded
    } else if let Some(failed) = &sample.upgrade_companion_failure {
        bump(InputState::Degraded);
        let outcome = if failed.pair_mixed {
            "the daemon could not be restored, so the installed pair is mixed and needs \
             manual recovery"
        } else {
            "the installed binaries were not changed"
        };
        reasons.push(if access.shows_node_numbers() {
            format!(
                "the last apply of {} failed on the sibling x0x CLI ({} time(s)); {outcome}; \
                 see x0x doctor",
                failed.version, failed.failures
            )
        } else {
            format!("the last update failed on the sibling x0x CLI; {outcome}")
        });
        InputState::Degraded
    } else if sample.upgrade_companion_record_unreadable {
        bump(InputState::Degraded);
        reasons.push(format!(
            "the companion failure record ({}) cannot be read; it is ignored; see x0x doctor",
            crate::upgrade::companion_failure::RECORD
        ));
        InputState::Degraded
    } else if let Some(diagnostic) = &sample.upgrade_record_diagnostic {
        bump(InputState::Degraded);
        reasons.push(diagnostic.clone());
        InputState::Degraded
    } else if sample.upgrade_handoff_pending {
        bump(InputState::Degraded);
        reasons.push(format!(
            "upgrade handoff staged ({} present); restart pending",
            crate::upgrade::restart::HANDOFF_FILE_NAME
        ));
        InputState::Degraded
    } else if sample.upgrade_failed_artifact {
        bump(InputState::Degraded);
        reasons.push(format!(
            "last upgrade attempt failed ({} artifact present)",
            crate::upgrade::restart::UPGRADE_FAILED_FILE_NAME
        ));
        InputState::Degraded
    } else {
        InputState::Ok
    };

    // Sample freshness (RC3 review of #1380): the refresher's tick awaits
    // transport operations with no deadline, so it can stall — and a
    // stalled refresher freezes every sampled input at its last value.
    // Past the freshness bound the overall verdict degrades and says why.
    // This is not an input badge: the ten inputs above describe their
    // data as of the sample; staleness is a property of the sample
    // itself. `None` (a bare sample that never went through the handler
    // merge) makes no age claim and does not degrade.
    let sample_age = sample.sample_age_secs;
    if let Some(age) = sample_age.filter(|age| *age > VERDICT_SAMPLE_MAX_AGE_SECS) {
        bump(InputState::Degraded);
        reasons.push(format!(
            "verdict inputs are {age}s old (bound \
             {VERDICT_SAMPLE_MAX_AGE_SECS}s): the background sampler has not \
             completed a refresh recently"
        ));
    }

    let verdict = match worst {
        2 => "error",
        1 => "degraded",
        _ => "ok",
    };

    HealthVerdict {
        verdict,
        reasons,
        sample_age_secs: sample_age,
        inputs: InputsReport {
            plane: PlaneReport {
                state: plane_state.as_str(),
                plane: sample.plane.as_str(),
            },
            peers: PeersReport {
                state: peers_state.as_str(),
                peers: sample.peers,
                send_ready_peers: sample.send_ready_peers,
                one_sided_peers: sample.one_sided_peers,
            },
            seed_reachable: SeedReachableReport {
                state: seed_state.as_str(),
                configured: sample.seeds_configured,
                connected: sample.seeds_connected,
            },
            send_failure_rate: SendFailureRateReport {
                state: send_state.as_str(),
                window_secs: WINDOW_SECS,
                attempts,
                failed,
                rate,
            },
            delivery_probe: DeliveryProbeReport {
                state: probe_state.as_str(),
                probes_run: sample.probes_run,
                last_ok: sample.last_probe_ok,
                last_latency_ms: sample.last_probe_latency_ms,
            },
            recv_pump_shed: RecvPumpShedReport {
                state: shed_state.as_str(),
                window_secs: WINDOW_SECS,
                shed,
                dropped_full: dropped,
            },
            disk: DiskReport {
                state: disk_state.as_str(),
                free_bytes: sample.disk_free_bytes,
                total_bytes: sample.disk_total_bytes,
            },
            log: LogReport {
                state: log_state.as_str(),
                window_secs: WINDOW_SECS,
                errors: sample.log_errors_window,
            },
            identity: IdentityReport {
                state: identity_state.as_str(),
                agent: sample.identity_agent,
                machine: sample.identity_machine,
                user_present: sample.identity_user,
            },
            upgrade: UpgradeReport {
                state: upgrade_state.as_str(),
                checks_enabled: sample.upgrade_checks_enabled,
                update_available: sample.upgrade_update_available,
                latest_version: sample.upgrade_latest_version.clone(),
                checked_age_secs: sample.upgrade_checked_age_secs,
                handoff_pending: sample.upgrade_handoff_pending,
                failed_artifact: sample.upgrade_failed_artifact,
                journal: sample.upgrade_journal.clone(),
                companion_failure: sample.upgrade_companion_failure.clone(),
                companion_record_unreadable: sample.upgrade_companion_record_unreadable,
            },
        },
    }
}

pub use x0x_api::health_verdict::{redact_health_detail, GATED_HEALTH_DETAIL};

// ---------------------------------------------------------------------------
// Delivery probe
// ---------------------------------------------------------------------------

/// Background delivery probe, scoped to this daemon (RC5 review of
/// #1380): every [`DELIVERY_PROBE_INTERVAL_SECS`] it (a) signs a nonce
/// with the agent's ML-DSA-65 key — the signer production publishes sign
/// message payloads with — encodes the V2 envelope, decodes and verifies
/// it, all in-process, [`sign_decode_verify_local`]; (a2) signs the same
/// nonce with the machine-bound transport key — the signer PlumTree signs
/// outer frames with, [`transport_signer_round_trip`] — and checks its
/// binding to this node's transport peer id; and (b) publishes the nonce
/// on the `local:` [`DELIVERY_PROBE_TOPIC`] and requires its own payload
/// back through subscribe → subscriber handoff.
///
/// What that covers: the inner-envelope wire crypto (sign, encode, decode,
/// verify) and the machine-key transport signer's sign/verify plus its
/// peer-id binding, and the same-daemon dispatch path. What it deliberately
/// does not cover: PlumTree admission, outer-frame construction for a real
/// peer, and delivery to remote peers — that would need network-wide
/// traffic, which no longer ships with this probe (any such probe is a wire
/// question for David). The #288 wedge it can still catch is a daemon
/// serving HTTP while its own dispatch pipeline is wedged.
///
/// Schedule: the first probe runs at the documented
/// [`DELIVERY_PROBE_STARTUP_DELAY_SECS`] boundary (10 s, see
/// `docs/api-reference.md`), then every [`DELIVERY_PROBE_INTERVAL_SECS`].
pub(in crate::server) async fn run_delivery_probe(
    agent: Arc<crate::Agent>,
    snapshot: Arc<HealthSnapshot>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // Startup delay, bounded by shutdown: gossip is still joining on a
    // freshly started daemon.
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(DELIVERY_PROBE_STARTUP_DELAY_SECS)) => {}
        _ = shutdown_rx.changed() => return,
    }
    if *shutdown_rx.borrow() {
        return;
    }

    // Probe-owned verify counters: the inner-envelope round must not add
    // verifies to the wire diagnostics behind `inner_verify_stats` (#1466
    // review finding).
    let verify_stats = crate::gossip::InnerVerifyStats::default();
    let mut ticker = tokio::time::interval(Duration::from_secs(DELIVERY_PROBE_INTERVAL_SECS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut subscription: Option<crate::gossip::Subscription> = None;
    loop {
        // The interval's first tick fires immediately, so the first probe
        // runs at the 10 s boundary above — not one interval later.
        tokio::select! {
            _ = ticker.tick() => {}
            _ = shutdown_rx.changed() => return,
        }
        if *shutdown_rx.borrow() {
            return;
        }
        // Subscribe lazily, under the same deadline as the probe itself:
        // an unbounded initial subscribe would park this task (and leave
        // the delivery input `ok`) exactly when the path is wedged. A
        // subscribe that fails outright means no gossip runtime (embed
        // path): `probes_run: 0`, the input stays `ok`, and the task ends.
        // A subscribe that stalls is a delivery failure — recorded, then
        // retried on the next tick.
        let subscription = match subscription.as_mut() {
            Some(subscription) => subscription,
            None => {
                match tokio::time::timeout(
                    Duration::from_secs(DELIVERY_PROBE_TIMEOUT_SECS),
                    agent.subscribe(DELIVERY_PROBE_TOPIC),
                )
                .await
                {
                    Ok(Ok(fresh)) => subscription.insert(fresh),
                    Ok(Err(err)) => {
                        tracing::debug!(
                            error = %err,
                            "health delivery probe: no gossip runtime, not probing"
                        );
                        return;
                    }
                    Err(_) => {
                        tracing::warn!(
                            "health delivery probe: subscribe did not complete \
                             within {DELIVERY_PROBE_TIMEOUT_SECS}s"
                        );
                        snapshot.record_probe(false, None);
                        continue;
                    }
                }
            }
        };
        let started = Instant::now();
        match probe_once(&agent, subscription, &verify_stats).await {
            Ok(()) => {
                snapshot.record_probe(true, Some(started.elapsed().as_millis() as u64));
            }
            Err(err) => {
                // Rate-limited by the 30 s cadence: one warn per failed
                // probe, never a storm.
                tracing::warn!("health delivery probe failed: {err}");
                snapshot.record_probe(false, None);
            }
        }
    }
}

/// One probe round-trip, three halves: the in-process inner-envelope check
/// (sign → encode → decode → verify, [`sign_decode_verify_local`]), the
/// in-process machine-key transport-signer check
/// ([`transport_signer_round_trip`]), and the bounded same-daemon dispatch
/// exchange. `Ok(())` only when both signatures verify, the decoded payload
/// is intact and this daemon's exact payload came back on the subscription
/// within the timeout.
async fn probe_once(
    agent: &crate::Agent,
    subscription: &mut crate::gossip::Subscription,
    verify_stats: &crate::gossip::InnerVerifyStats,
) -> Result<(), String> {
    let payload = probe_payload();
    // Inner-envelope half. Pure CPU — no locks, no awaits — so it is bounded
    // by its own work and sits outside the exchange deadline (a deadline
    // cannot preempt synchronous signing anyway). The stats land in the
    // probe's own counters: a local round must not add verifies to the
    // wire diagnostics behind `inner_verify_stats` (#1466 review finding).
    let signing = crate::gossip::SigningContext::from_keypair(agent.identity().agent_keypair());
    let message = crate::gossip::pubsub::sign_decode_verify_local(
        &signing,
        DELIVERY_PROBE_TOPIC,
        &bytes::Bytes::from(payload.clone()),
        verify_stats,
    )
    .map_err(|err| format!("probe sign/verify failed: {err}"))?;
    if message.payload.as_ref() != payload.as_slice() {
        return Err("probe sign/verify round-trip altered the payload".to_string());
    }
    // Machine-key transport-signer half (#1466 review finding 2): the
    // publish path's outer PlumTree frame is signed by the machine-bound
    // transport key, which the inner half above never touches. Same
    // pure-CPU boundedness. Skipped on the embed path (no network node —
    // there the dispatch exchange below cannot run either).
    if let Some(network) = agent.network() {
        transport_signer_round_trip(&network.pubsub_signing_key(), &network.peer_id(), &payload)?;
    }
    // Dispatch half.
    let mut channel = AgentChannel {
        agent,
        subscription,
    };
    probe_exchange(&mut channel, payload).await
}

/// The machine-key half of one probe: sign the nonce with the transport
/// signer — the same key copy the pub-sub manager handed PlumTree for
/// outer-frame signing at construction (`pubsub_signing_key`) — verify the
/// signature against the signer's public key, and check the binding to this
/// node's transport peer id (an outer frame must authenticate as the
/// adjacent QUIC peer; `bound_transport_signing_key` enforces the same
/// match at node construction). In-process: no frame is constructed and no
/// peer is contacted.
fn transport_signer_round_trip(
    signer: &saorsa_gossip_identity::MlDsaKeyPair,
    transport_peer_id: &ant_quic::PeerId,
    payload: &[u8],
) -> Result<(), String> {
    if signer.peer_id().to_bytes() != transport_peer_id.0 {
        return Err("transport signer is not bound to this node's peer id".to_string());
    }
    let signature = signer
        .sign(payload)
        .map_err(|err| format!("transport signer sign failed: {err}"))?;
    let verified =
        saorsa_gossip_identity::MlDsaKeyPair::verify(signer.public_key(), payload, &signature)
            .map_err(|err| format!("transport signer verify failed: {err}"))?;
    if !verified {
        return Err("transport signer signature did not verify".to_string());
    }
    Ok(())
}

/// The transport-facing half of one probe, as an injectable seam: the
/// production pair is [`Agent::publish`] plus the subscription's recv,
/// and tests substitute channels that block, echo or stall.
trait ProbeChannel {
    async fn publish(&mut self, payload: Vec<u8>) -> Result<(), String>;
    async fn recv(&mut self) -> Option<Vec<u8>>;
}

/// [`ProbeChannel`] over the real delivery path: a publish on the
/// `local:` probe topic (which must produce no wire envelope — a
/// `local:` topic never reaches PlumTree or a peer) and this daemon's
/// own subscription on it.
struct AgentChannel<'a> {
    agent: &'a crate::Agent,
    subscription: &'a mut crate::gossip::Subscription,
}

impl ProbeChannel for AgentChannel<'_> {
    async fn publish(&mut self, payload: Vec<u8>) -> Result<(), String> {
        // `publish_and_get_envelope` rather than `publish`: the plain
        // path counts a zero-fanout publish into the #1135 diagnostics
        // counter, which a same-daemon probe is not. The envelope result
        // doubles as the scope guard: a `local:` topic produces `None`,
        // and `Some(_)` means the topic constant regressed to a network
        // topic — fail the probe rather than silently broadcast.
        let envelope = self
            .agent
            .publish_and_get_envelope(DELIVERY_PROBE_TOPIC, payload)
            .await
            .map_err(|err| format!("probe publish failed: {err}"))?;
        if envelope.is_some() {
            return Err("delivery probe left local scope: a wire envelope \
                        was produced for the probe topic"
                .to_string());
        }
        Ok(())
    }

    async fn recv(&mut self) -> Option<Vec<u8>> {
        self.subscription
            .recv()
            .await
            .map(|message| message.payload.to_vec())
    }
}

/// The payload one probe publishes and must hear back: the probe magic
/// plus 16 random bytes, unique per round, so nothing else arriving on
/// the probe topic (another round's stale frame, any other same-daemon
/// publisher) ever satisfies this round.
fn probe_payload() -> Vec<u8> {
    use rand::RngCore;

    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let mut payload = PROBE_MAGIC.to_vec();
    payload.extend_from_slice(&nonce);
    payload
}

/// One bounded probe exchange: publish the nonce, then wait for the exact
/// payload to come back — publish included, all under a single
/// [`DELIVERY_PROBE_TIMEOUT_SECS`] deadline. A publish that never
/// completes means the gossip runtime itself is wedged while HTTP still
/// serves, so it must fail the probe, not outlive the cap.
async fn probe_exchange<C: ProbeChannel>(channel: &mut C, payload: Vec<u8>) -> Result<(), String> {
    tokio::time::timeout(Duration::from_secs(DELIVERY_PROBE_TIMEOUT_SECS), async {
        channel.publish(payload.clone()).await?;
        loop {
            match channel.recv().await {
                Some(echo) if echo == payload => return Ok(()),
                // Another same-daemon publisher on the probe topic — keep
                // waiting for this round's nonce.
                Some(_) => {}
                // Subscription dropped (shutdown): the outer loop exits on
                // the shutdown watch right after.
                None => return Err("probe subscription closed".to_string()),
            }
        }
    })
    .await
    .map_err(|_| format!("probe did not complete within {DELIVERY_PROBE_TIMEOUT_SECS}s"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> VerdictSample {
        VerdictSample {
            plane: PlaneSample::Prod,
            peers: 4,
            send_ready_peers: 4,
            one_sided_peers: 0,
            uptime_secs: 600,
            identity_agent: true,
            identity_machine: true,
            ..VerdictSample::unsampled()
        }
    }

    fn assert_ok(verdict: &HealthVerdict) {
        assert_eq!(verdict.verdict, "ok", "reasons: {:?}", verdict.reasons);
    }

    // Plane ------------------------------------------------------------

    /// #1380: an open plane must be able to move the verdict — the daemon
    /// deliberately disabled plane isolation.
    #[test]
    fn open_plane_degrades_the_verdict() {
        let mut sample = sample();
        sample.plane = PlaneSample::Open;
        let verdict = classify(&sample);
        assert_eq!(verdict.verdict, "degraded");
        assert_eq!(verdict.inputs.plane.state, "degraded");
        assert!(verdict.reasons.iter().any(|r| r.contains("open plane")));
    }

    #[test]
    fn prod_and_custom_planes_are_ok() {
        for plane in [PlaneSample::Prod, PlaneSample::Custom] {
            let mut sample = sample();
            sample.plane = plane;
            let verdict = classify(&sample);
            assert_eq!(verdict.inputs.plane.state, "ok");
            assert_eq!(verdict.inputs.plane.plane, plane.as_str());
            assert_ok(&verdict);
        }
    }

    #[test]
    fn unsampled_plane_is_ok_not_degraded() {
        // Before the first refresher tick the verdict must not flag.
        let mut sample = sample();
        sample.plane = PlaneSample::NotSampled;
        assert_ok(&classify(&sample));
    }

    // Peers ------------------------------------------------------------

    /// The peers input reuses the #262 wedged-transport classification.
    #[test]
    fn zero_peers_past_grace_degrades_the_verdict() {
        let mut sample = sample();
        sample.peers = 0;
        sample.send_ready_peers = 0;
        sample.uptime_secs = CONNECTIVITY_GRACE_SECS + 1;
        let verdict = classify(&sample);
        assert_eq!(verdict.verdict, "degraded");
        assert_eq!(verdict.inputs.peers.state, "degraded");
        assert!(verdict.reasons.iter().any(|r| r.contains("zero peers")));
    }

    /// The #1419 one-sided link signal also moves the peers input.
    #[test]
    fn one_sided_peers_degrade_the_verdict() {
        let mut sample = sample();
        sample.one_sided_peers = 1;
        let verdict = classify(&sample);
        assert_eq!(verdict.inputs.peers.state, "degraded");
        assert!(verdict.reasons.iter().any(|r| r.contains("one-sided")));
    }

    #[test]
    fn healthy_peers_input_is_ok() {
        let verdict = classify(&sample());
        assert_eq!(verdict.inputs.peers.state, "ok");
        assert_ok(&verdict);
    }

    // Seeds ------------------------------------------------------------

    #[test]
    fn seeds_configured_but_none_reachable_past_grace_degrades() {
        let mut sample = sample();
        sample.seeds_configured = 3;
        sample.seeds_connected = 0;
        let verdict = classify(&sample);
        assert_eq!(verdict.verdict, "degraded");
        assert_eq!(verdict.inputs.seed_reachable.state, "degraded");
        assert!(verdict
            .reasons
            .iter()
            .any(|r| r.contains("0 of 3 configured bootstrap seeds")));
    }

    #[test]
    fn seeds_unreachable_within_grace_is_ok() {
        let mut sample = sample();
        sample.seeds_configured = 3;
        sample.seeds_connected = 0;
        sample.uptime_secs = CONNECTIVITY_GRACE_SECS - 1;
        assert_ok(&classify(&sample));
    }

    #[test]
    fn no_configured_seeds_and_reachable_seeds_are_ok() {
        let mut no_seeds = sample();
        no_seeds.seeds_configured = 0;
        no_seeds.seeds_connected = 0;
        assert_ok(&classify(&no_seeds));

        let mut reachable = sample();
        reachable.seeds_configured = 3;
        reachable.seeds_connected = 1;
        let verdict = classify(&reachable);
        assert_eq!(verdict.inputs.seed_reachable.state, "ok");
        assert_ok(&verdict);
    }

    /// RC3 #1380 (P2): healthy seeded nodes reported degraded. The seed
    /// input read ant-quic's `connected_bootstrap_nodes`, which only that
    /// crate's own `connect_known_peers()` advances; x0x joins through
    /// `connect_addr()` (`join_network` phase 2 →
    /// `connect_peers_parallel_tracked` → `NetworkNode::connect_addr`),
    /// so a successful join still measured zero reachable seeds past the
    /// 120 s grace. This test dials a configured seed through that exact
    /// join-path call and asserts the measurement sees the connection x0x
    /// actually holds. Fails at 3ecb64c8 (compile: `seed_reachability` is
    /// the fix; see the RC3 evidence for the runtime demonstration of the
    /// old counter staying at zero after this same dial).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_successful_join_path_dial_counts_as_a_reachable_seed() {
        let plane = "issue1380-rc3-seed-join";
        let fabric = crate::network::sim::SimFabric::new(1380);
        crate::network::sim::register(plane, &fabric);
        let config = |host: u8, seeds: Vec<std::net::SocketAddr>| crate::network::NetworkConfig {
            bind_addr: Some(std::net::SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: seeds,
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..crate::network::NetworkConfig::default()
        };
        let seed_addr = std::net::SocketAddr::from(([198, 18, 0, 2], 5483));
        let seed = crate::network::NetworkNode::new(config(2, Vec::new()), None, None)
            .await
            .expect("seed node");
        let joiner = crate::network::NetworkNode::new(config(1, vec![seed_addr]), None, None)
            .await
            .expect("joiner node");
        let bystander = crate::network::NetworkNode::new(config(3, Vec::new()), None, None)
            .await
            .expect("bystander node");

        // Before the join: the seed is configured but not reachable.
        assert_eq!(joiner.seed_reachability().await, (1, 0));

        // The real join-path dial: `join_network` phase 2 calls exactly
        // this (`net.connect_addr(addr)` under a per-dial timeout).
        let seed_peer = joiner.connect_addr(seed_addr).await.expect("join dial");
        assert_eq!(seed_peer, seed.peer_id());

        // The successful join must count: 1 of 1 configured seeds
        // reachable, measured from the connection table x0x holds.
        let (configured, connected) = joiner.seed_reachability().await;
        assert_eq!(
            (configured, connected),
            (1, 1),
            "a successful join-path dial must count as a reachable seed"
        );

        // A connection to a non-seed peer does not count.
        let bystander_addr = std::net::SocketAddr::from(([198, 18, 0, 3], 5483));
        joiner
            .connect_addr(bystander_addr)
            .await
            .expect("bystander dial");
        assert_eq!(
            joiner.seed_reachability().await,
            (1, 1),
            "only configured seed addresses count"
        );

        // Fed into the verdict, the measurement keeps a seeded, connected
        // node past the grace `ok` — the state 3ecb64c8 read degraded.
        let mut seeded = sample();
        seeded.seeds_configured = configured;
        seeded.seeds_connected = connected;
        seeded.uptime_secs = CONNECTIVITY_GRACE_SECS + 1;
        assert_ok(&classify(&seeded));

        joiner.try_shutdown().await.expect("joiner shutdown");
        seed.try_shutdown().await.expect("seed shutdown");
        bystander.try_shutdown().await.expect("bystander shutdown");
    }

    // Send-failure rate -------------------------------------------------

    #[test]
    fn high_send_failure_rate_degrades() {
        let mut sample = sample();
        sample.send_attempts_window = 100;
        sample.send_failed_window = 60;
        let verdict = classify(&sample);
        assert_eq!(verdict.verdict, "degraded");
        assert_eq!(verdict.inputs.send_failure_rate.state, "degraded");
        assert_eq!(verdict.inputs.send_failure_rate.rate, Some(0.6));
        assert!(verdict
            .reasons
            .iter()
            .any(|r| r.contains("publishes failed")));
    }

    /// #1466 review finding 1: the reason must show the real rate and
    /// threshold. At 52a8f6c the format used `{:.0}`, which printed
    /// `rate 1 ≥ 0` for a 0.75 rate against the 0.5 threshold — the
    /// classification was right, the human-readable numbers were not.
    #[test]
    fn send_failure_rate_reason_shows_unrounded_values() {
        let mut sample = sample();
        sample.send_attempts_window = 100;
        sample.send_failed_window = 75;
        let verdict = classify(&sample);
        assert_eq!(verdict.inputs.send_failure_rate.rate, Some(0.75));
        assert!(
            verdict
                .reasons
                .iter()
                .any(|r| r.contains("(rate 0.75 ≥ 0.50)")),
            "reasons: {:?}",
            verdict.reasons
        );
    }

    #[test]
    fn too_few_attempts_keeps_the_rate_null_and_ok() {
        let mut sample = sample();
        sample.send_attempts_window = 2;
        sample.send_failed_window = 2;
        let verdict = classify(&sample);
        assert_eq!(verdict.inputs.send_failure_rate.rate, None);
        assert_ok(&verdict);
    }

    #[test]
    fn low_send_failure_rate_is_ok() {
        let mut sample = sample();
        sample.send_attempts_window = 100;
        sample.send_failed_window = 5;
        assert_ok(&classify(&sample));
    }

    // Delivery probe ----------------------------------------------------

    #[test]
    fn failed_delivery_probe_degrades() {
        let mut sample = sample();
        sample.probes_run = 7;
        sample.last_probe_ok = Some(false);
        let verdict = classify(&sample);
        assert_eq!(verdict.verdict, "degraded");
        assert_eq!(verdict.inputs.delivery_probe.state, "degraded");
        assert!(verdict.reasons.iter().any(|r| r.contains("delivery probe")));
    }

    #[test]
    fn successful_probe_and_no_probe_yet_are_ok() {
        let mut probed = sample();
        probed.probes_run = 7;
        probed.last_probe_ok = Some(true);
        probed.last_probe_latency_ms = Some(12);
        let verdict = classify(&probed);
        assert_eq!(verdict.inputs.delivery_probe.state, "ok");
        assert_eq!(verdict.inputs.delivery_probe.last_latency_ms, Some(12));
        assert_ok(&verdict);

        // Never probed (no gossip runtime, or before the first probe).
        let unprobed = sample();
        assert_eq!(classify(&unprobed).inputs.delivery_probe.probes_run, 0);
        assert_ok(&classify(&unprobed));
    }

    // Recv-pump shed ----------------------------------------------------

    #[test]
    fn recent_shed_or_dropped_frames_degrade() {
        let mut sample = sample();
        sample.shed_window = 40;
        sample.dropped_full_window = 2;
        let verdict = classify(&sample);
        assert_eq!(verdict.verdict, "degraded");
        assert_eq!(verdict.inputs.recv_pump_shed.state, "degraded");
        assert!(verdict
            .reasons
            .iter()
            .any(|r| r.contains("shed 40 recoverable")));
    }

    #[test]
    fn clean_pump_window_is_ok() {
        assert_ok(&classify(&sample()));
    }

    // Disk --------------------------------------------------------------

    #[test]
    fn critically_full_disk_is_an_error_verdict() {
        let mut sample = sample();
        sample.disk_free_bytes = Some(1024);
        sample.disk_total_bytes = Some(1024 * 1024);
        let verdict = classify(&sample);
        assert_eq!(verdict.verdict, "error");
        assert_eq!(verdict.inputs.disk.state, "error");
        assert!(verdict.reasons.iter().any(|r| r.contains("durable writes")));
    }

    #[test]
    fn low_disk_degrades_and_healthy_disk_is_ok() {
        let mut low = sample();
        low.disk_free_bytes = Some(512 * 1024 * 1024);
        low.disk_total_bytes = Some(64 * 1024 * 1024 * 1024);
        let verdict = classify(&low);
        assert_eq!(verdict.verdict, "degraded");
        assert_eq!(verdict.inputs.disk.state, "degraded");

        let mut healthy = sample();
        healthy.disk_free_bytes = Some(100 * 1024 * 1024 * 1024);
        healthy.disk_total_bytes = Some(256 * 1024 * 1024 * 1024);
        assert_ok(&classify(&healthy));
    }

    #[test]
    fn unknown_disk_is_ok() {
        let mut sample = sample();
        sample.disk_free_bytes = None;
        sample.disk_total_bytes = None;
        assert_ok(&classify(&sample));
    }

    // Log ---------------------------------------------------------------

    #[test]
    fn error_log_storm_degrades() {
        let mut sample = sample();
        sample.log_errors_window = LOG_ERROR_DEGRADED_THRESHOLD;
        let verdict = classify(&sample);
        assert_eq!(verdict.verdict, "degraded");
        assert_eq!(verdict.inputs.log.state, "degraded");
        assert!(verdict
            .reasons
            .iter()
            .any(|r| r.contains("error-level log events")));
    }

    #[test]
    fn routine_error_count_is_ok() {
        let mut sample = sample();
        sample.log_errors_window = LOG_ERROR_DEGRADED_THRESHOLD - 1;
        assert_ok(&classify(&sample));
    }

    // Identity ----------------------------------------------------------

    #[test]
    fn missing_machine_or_agent_identity_is_an_error_verdict() {
        let mut no_machine = sample();
        no_machine.identity_machine = false;
        let verdict = classify(&no_machine);
        assert_eq!(verdict.verdict, "error");
        assert_eq!(verdict.inputs.identity.state, "error");

        let mut no_agent = sample();
        no_agent.identity_agent = false;
        assert_eq!(classify(&no_agent).verdict, "error");
    }

    #[test]
    fn absent_optional_user_identity_is_ok() {
        let mut sample = sample();
        sample.identity_user = false;
        let verdict = classify(&sample);
        assert!(!verdict.inputs.identity.user_present);
        assert_ok(&verdict);
    }

    // Upgrade -----------------------------------------------------------

    #[test]
    fn recovery_records_degrade_health_without_exposing_or_changing_contents() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(recovery_record_diagnostic(dir.path()).is_none());
        for name in [
            crate::upgrade::journal::JOURNAL_FILE_NAME,
            crate::upgrade::journal::BOOT_FILE_NAME,
            crate::upgrade::restart::HANDOFF_FILE_NAME,
        ] {
            let path = dir.path().join(name);
            let bytes = br#"{"schema_version":999,"private-value":"must-not-escape"}"#;
            std::fs::write(&path, bytes).unwrap();
            let mut inputs = sample();
            let snapshot = initial_health_snapshot(dir.path());
            inputs.upgrade_record_diagnostic = snapshot.verdict_sample().upgrade_record_diagnostic;
            let verdict = classify(&inputs);
            assert_eq!(verdict.verdict, "degraded");
            assert_eq!(verdict.inputs.upgrade.state, "degraded");
            let output = serde_json::to_string(&verdict).unwrap();
            assert!(output.contains("unprotected/degraded"));
            assert!(!output.contains("must-not-escape"));
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn staged_upgrade_handoff_degrades() {
        let mut sample = sample();
        sample.upgrade_handoff_pending = true;
        let verdict = classify(&sample);
        assert_eq!(verdict.verdict, "degraded");
        assert_eq!(verdict.inputs.upgrade.state, "degraded");
        assert!(verdict
            .reasons
            .iter()
            .any(|r| r.contains(crate::upgrade::restart::HANDOFF_FILE_NAME)));
    }

    #[test]
    fn legacy_handoff_keeps_restart_pending_health_detail() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join(crate::upgrade::restart::HANDOFF_FILE_NAME);
        let bytes = serde_json::to_vec(&serde_json::json!({
            "from_version": "0.48.0",
            "to_version": "0.48.1",
            "target_path": dir.path().join("x0xd"),
            "backup_path": dir.path().join("x0xd.backup"),
            "argv": ["x0xd"],
            "cwd": dir.path(),
            "env": {},
            "old_pid": 123,
            "api_addr": "127.0.0.1:12700",
            "started_at": 1,
            "mode": "SupervisedExit"
        }))
        .unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let snapshot = initial_health_snapshot(dir.path()).verdict_sample();
        assert!(snapshot.upgrade_record_diagnostic.is_none());
        assert!(snapshot.upgrade_handoff_pending);
        let mut inputs = sample();
        inputs.upgrade_handoff_pending = snapshot.upgrade_handoff_pending;
        inputs.upgrade_record_diagnostic = snapshot.upgrade_record_diagnostic;
        let verdict = classify(&inputs);
        assert_eq!(verdict.inputs.upgrade.state, "degraded");
        assert!(verdict
            .reasons
            .iter()
            .any(|reason| reason.contains("restart pending")));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    #[test]
    fn handoff_for_running_version_is_not_pending() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join(crate::upgrade::restart::HANDOFF_FILE_NAME);
        let bytes = serde_json::to_vec(&serde_json::json!({
            "from_version": "0.48.0",
            "to_version": env!("CARGO_PKG_VERSION"),
            "target_path": dir.path().join("x0xd"),
            "backup_path": dir.path().join("x0xd.backup"),
            "argv": ["x0xd"],
            "cwd": dir.path(),
            "env": {},
            "old_pid": 123,
            "api_addr": "127.0.0.1:12700",
            "started_at": 1,
            "mode": "SupervisedExit"
        }))
        .unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let snapshot = initial_health_snapshot(dir.path()).verdict_sample();
        assert!(!snapshot.upgrade_handoff_pending);
        let mut inputs = sample();
        inputs.upgrade_handoff_pending = snapshot.upgrade_handoff_pending;
        inputs.upgrade_record_diagnostic = snapshot.upgrade_record_diagnostic;
        let verdict = classify(&inputs);
        assert!(!verdict
            .reasons
            .iter()
            .any(|reason| reason.contains("restart pending")));
    }

    #[test]
    fn health_verdict_stays_ok_after_same_version_handoff_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(crate::upgrade::restart::HANDOFF_FILE_NAME);
        let bytes = serde_json::to_vec(&serde_json::json!({
            "from_version": "0.48.0",
            "to_version": env!("CARGO_PKG_VERSION"),
            "target_path": dir.path().join("x0xd"),
            "backup_path": dir.path().join("x0xd.backup"),
            "argv": ["x0xd"],
            "cwd": dir.path(),
            "env": {},
            "old_pid": 123,
            "api_addr": "127.0.0.1:12700",
            "started_at": 1,
            "mode": "SupervisedExit"
        }))
        .unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert!(path.exists());

        crate::upgrade::restart::cleanup_stale_same_version_handoff(
            dir.path(),
            env!("CARGO_PKG_VERSION"),
        );
        assert!(!path.exists());

        let snapshot = initial_health_snapshot(dir.path()).verdict_sample();
        assert!(!snapshot.upgrade_handoff_pending);
        assert!(snapshot.upgrade_record_diagnostic.is_none());
        assert!(snapshot.upgrade_journal.is_none());

        let mut inputs = sample();
        inputs.upgrade_handoff_pending = snapshot.upgrade_handoff_pending;
        inputs.upgrade_record_diagnostic = snapshot.upgrade_record_diagnostic;
        inputs.upgrade_journal = snapshot.upgrade_journal;
        let verdict = classify(&inputs);
        assert_eq!(verdict.inputs.upgrade.state, "ok");
        assert_ok(&verdict);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn startup_after_a_held_upgrade_clears_restart_pending() {
        use crate::upgrade::shutdown_flush;

        let restart_pending = |root: &Path| {
            let snapshot = initial_health_snapshot(root).verdict_sample();
            let mut inputs = sample();
            inputs.upgrade_handoff_pending = snapshot.upgrade_handoff_pending;
            inputs.upgrade_record_diagnostic = snapshot.upgrade_record_diagnostic;
            classify(&inputs)
                .reasons
                .iter()
                .any(|reason| reason.contains("restart pending"))
        };
        for (held, still_pending) in [("99.0.0", false), ("98.0.0", true)] {
            let dir = tempfile::TempDir::new().unwrap();
            let bytes = serde_json::to_vec(&serde_json::json!({
                "from_version": env!("CARGO_PKG_VERSION"),
                "to_version": "99.0.0",
                "target_path": dir.path().join("x0xd"),
                "backup_path": dir.path().join("x0xd.backup"),
                "argv": ["x0xd"],
                "cwd": dir.path(),
                "env": {},
                "old_pid": 123,
                "api_addr": "127.0.0.1:12700",
                "started_at": 1,
                "mode": "SupervisedExit"
            }))
            .unwrap();
            std::fs::write(
                dir.path().join(crate::upgrade::restart::HANDOFF_FILE_NAME),
                bytes,
            )
            .unwrap();
            shutdown_flush::hold_failed_release(dir.path(), held, "injected").unwrap();
            assert!(restart_pending(dir.path()));

            shutdown_flush::clear_stale_records(dir.path());

            assert_eq!(restart_pending(dir.path()), still_pending, "held {held}");
            assert!(dir.path().join(shutdown_flush::HOLD_RECORD).is_file());
        }
    }

    #[test]
    fn corrupt_handoff_file_stays_restart_pending() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join(crate::upgrade::restart::HANDOFF_FILE_NAME);
        std::fs::write(&path, b"{ not json").unwrap();
        let snapshot = initial_health_snapshot(dir.path()).verdict_sample();
        assert!(snapshot.upgrade_handoff_pending);
        let mut inputs = sample();
        inputs.upgrade_handoff_pending = snapshot.upgrade_handoff_pending;
        inputs.upgrade_record_diagnostic = snapshot.upgrade_record_diagnostic;
        // A corrupt handoff file also yields a recovery diagnostic, which classify()
        // reports ahead of the "restart pending" reason.
        assert!(inputs.upgrade_record_diagnostic.is_some());
        let verdict = classify(&inputs);
        assert_eq!(verdict.inputs.upgrade.state, "degraded");
        assert!(!verdict.reasons.is_empty());
    }

    #[test]
    fn handoff_helper_backs_both_computation_sites() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join(crate::upgrade::restart::HANDOFF_FILE_NAME);
        assert!(!handoff_pending(dir.path()));
        assert!(
            !initial_health_snapshot(dir.path())
                .verdict_sample()
                .upgrade_handoff_pending
        );
        let bytes = serde_json::to_vec(&serde_json::json!({
            "from_version": "0.48.0",
            "to_version": "0.48.1",
            "target_path": dir.path().join("x0xd"),
            "backup_path": dir.path().join("x0xd.backup"),
            "argv": ["x0xd"],
            "cwd": dir.path(),
            "env": {},
            "old_pid": 123,
            "api_addr": "127.0.0.1:12700",
            "started_at": 1,
            "mode": "SupervisedExit"
        }))
        .unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert!(handoff_pending(dir.path()));
        assert!(
            initial_health_snapshot(dir.path())
                .verdict_sample()
                .upgrade_handoff_pending
        );
    }

    /// #2012 (#1378 done-when): `/health` shows a failed launcher-protected
    /// attempt from the host journal: the phase and the cause class, never
    /// the cause text, and the upgrade input is degraded. A settled
    /// successful journal (Idle) is shown and stays ok. Red: drop the
    /// `failed_attempt` branch.
    #[cfg(unix)]
    #[test]
    fn a_failed_attempt_in_the_host_journal_is_shown_and_degrades() {
        use crate::upgrade::journal::Phase;
        use crate::upgrade::prepare::tests::{input_in, prepared_in, root, settle};
        let (_dir, data) = root();
        prepared_in(&data, input_in(&data));
        settle(&data, Phase::Restored);
        let mut failed = sample();
        failed.upgrade_journal = journal_report(&data);
        let verdict = classify(&failed);
        assert_eq!(verdict.inputs.upgrade.state, "degraded");
        assert!(
            verdict.reasons.iter().any(|r| r.contains("did not commit")),
            "{:?}",
            verdict.reasons
        );
        let json = serde_json::to_value(&verdict.inputs.upgrade).unwrap();
        assert_eq!(json["journal"]["phase"], "restored");
        assert_eq!(json["journal"]["cause"], "failed");
        assert_eq!(json["journal"]["failed_attempt"], true);
        assert!(!json.to_string().contains("fixture"), "no cause text");

        settle(&data, Phase::Idle);
        let mut path =
            std::fs::read(data.join(crate::upgrade::journal::JOURNAL_FILE_NAME)).unwrap();
        let mut record: serde_json::Value = serde_json::from_slice(&path).unwrap();
        record["cause"] = serde_json::Value::Null;
        path = serde_json::to_vec(&record).unwrap();
        let journal_path = data.join(crate::upgrade::journal::JOURNAL_FILE_NAME);
        std::fs::remove_file(&journal_path).unwrap();
        let record: crate::upgrade::journal::JournalRecord = serde_json::from_slice(&path).unwrap();
        crate::upgrade::journal::write_record(&journal_path, &record).unwrap();
        let mut settled = sample();
        settled.upgrade_journal = journal_report(&data);
        let verdict = classify(&settled);
        assert_eq!(verdict.inputs.upgrade.state, "ok");
        let json = serde_json::to_value(&verdict.inputs.upgrade).unwrap();
        assert_eq!(json["journal"]["phase"], "idle");
        assert_eq!(json["journal"]["failed_attempt"], false);
    }

    /// #2012 review: a release whose apply failed on the sibling x0x is
    /// shown (version, count, retry time, the detail naming the path) and
    /// degrades the upgrade input; the redacted body drops it. Red: drop
    /// the `companion_failure` branch.
    #[test]
    fn a_companion_failure_is_shown_and_degrades() {
        let dir = tempfile::tempdir().unwrap();
        crate::upgrade::companion_failure::record(
            dir.path(),
            "99.0.0",
            "x0x companion failed at /opt/x0x/x0x (unreadable); nothing was replaced",
        )
        .unwrap();
        let mut failed = sample();
        failed.upgrade_companion_failure = companion_sample(dir.path()).0;
        assert!(failed.upgrade_companion_failure.is_some());
        let redacted = classify_with_detail(&failed, DetailAccess::Redacted);
        assert_eq!(redacted.inputs.upgrade.state, "degraded");
        for reason in &redacted.reasons {
            for leak in ["99.0.0", "time(s)", "/opt/x0x"] {
                assert!(
                    !reason.contains(leak),
                    "redacted reason leaks {leak}: {reason}"
                );
            }
        }
        assert!(redacted.reasons.iter().any(|r| r.contains("not changed")));
        let verdict = classify(&failed);
        assert_eq!(verdict.inputs.upgrade.state, "degraded");
        assert!(
            verdict
                .reasons
                .iter()
                .any(|r| r.contains("sibling x0x CLI") && r.contains("99.0.0")),
            "{:?}",
            verdict.reasons
        );
        let mut json = serde_json::to_value(&verdict.inputs.upgrade).unwrap();
        assert_eq!(json["companion_failure"]["version"], "99.0.0");
        assert!(json["companion_failure"]["detail"]
            .as_str()
            .unwrap()
            .contains("/opt/x0x/x0x"));
        let mut body = serde_json::json!({"verdict": {"inputs": {"upgrade": json.take()}}});
        redact_health_detail(&mut body);
        assert!(body["verdict"]["inputs"]["upgrade"]
            .get("companion_failure")
            .is_none());
    }

    #[test]
    fn failed_upgrade_artifact_degrades() {
        let mut sample = sample();
        sample.upgrade_failed_artifact = true;
        let verdict = classify(&sample);
        assert_eq!(verdict.verdict, "degraded");
        assert_eq!(verdict.inputs.upgrade.state, "degraded");
        assert!(verdict
            .reasons
            .iter()
            .any(|r| r.contains(crate::upgrade::restart::UPGRADE_FAILED_FILE_NAME)));
    }

    #[test]
    fn available_update_and_disabled_checks_stay_ok() {
        // An available release is info, matching `x0x doctor` (#1382).
        let mut update = sample();
        update.upgrade_checks_enabled = true;
        update.upgrade_update_available = Some(true);
        update.upgrade_latest_version = Some("9.9.9".to_string());
        update.upgrade_checked_age_secs = Some(30);
        let verdict = classify(&update);
        assert_eq!(
            verdict.inputs.upgrade.update_available,
            Some(true),
            "the field is still reported"
        );
        assert_ok(&verdict);

        let mut disabled = sample();
        disabled.upgrade_checks_enabled = false;
        assert_ok(&classify(&disabled));
    }

    // Aggregation -------------------------------------------------------

    #[test]
    fn error_dominates_degraded_in_the_overall_verdict() {
        let mut sample = sample();
        sample.plane = PlaneSample::Open; // degraded
        sample.disk_free_bytes = Some(1024); // error
        let verdict = classify(&sample);
        assert_eq!(verdict.verdict, "error");
        assert_eq!(verdict.reasons.len(), 2, "both inputs carry a reason");
    }

    #[test]
    fn all_good_inputs_produce_an_ok_verdict() {
        let verdict = classify(&sample());
        assert_ok(&verdict);
        assert!(verdict.reasons.is_empty());
    }

    // Detail gate (David's 20 Oct 2026 ruling) ---------------------------

    /// A sample with every gated input degraded, so each gated reason
    /// shape is exercised. The values avoid colliding with the constants
    /// the redacted sentences keep (bounds, windows).
    fn gated_sample() -> VerdictSample {
        let mut sample = sample();
        sample.disk_free_bytes = Some(512 * 1024 * 1024); // 536870912 bytes
        sample.disk_total_bytes = Some(64 * 1024 * 1024 * 1024);
        sample.send_attempts_window = 100;
        sample.send_failed_window = 75;
        sample.log_errors_window = LOG_ERROR_DEGRADED_THRESHOLD + 7;
        sample
    }

    /// The redacted verdict keeps the classification — same verdict, same
    /// input states, same input values — and drops only the node's own
    /// numbers from the reason sentences. The bounds that replace them
    /// are compile-time constants, not node state, so a remote caller
    /// still learns what was crossed without learning the measurement.
    #[test]
    fn redacted_reasons_keep_the_verdict_and_lose_the_numbers() {
        let sample = gated_sample();
        let full = classify(&sample);
        let redacted = classify_with_detail(&sample, DetailAccess::Redacted);

        assert_eq!(redacted.verdict, full.verdict);
        assert_eq!(redacted.reasons.len(), full.reasons.len());
        assert_eq!(
            redacted.inputs.disk.free_bytes, full.inputs.disk.free_bytes,
            "the audience never changes the input values"
        );

        let full_text = full.reasons.join(" | ");
        assert!(
            full_text.contains("536870912"),
            "disk bytes in full reasons"
        );
        assert!(
            full_text.contains("75/100"),
            "publish counts in full reasons"
        );
        assert!(
            full_text.contains(&(LOG_ERROR_DEGRADED_THRESHOLD + 7).to_string()),
            "control: the full reasons carry the numbers"
        );

        let redacted_text = redacted.reasons.join(" | ");
        assert!(!redacted_text.contains("536870912"), "{redacted_text}");
        assert!(!redacted_text.contains("75/100"), "{redacted_text}");
        assert!(
            !redacted_text.contains(&(LOG_ERROR_DEGRADED_THRESHOLD + 7).to_string()),
            "{redacted_text}"
        );
        // Every degraded input still explains itself, bound-first:
        assert!(
            redacted_text.contains("below the degraded bound"),
            "{redacted_text}"
        );
        assert!(
            redacted_text.contains("publish failures in the last 60s"),
            "{redacted_text}"
        );
        assert!(
            redacted_text.contains("error-level log events in the last 60s"),
            "{redacted_text}"
        );
    }

    /// The JSON redaction removes exactly the gated fields and leaves
    /// every neighbour in place — including `null` values on ungated
    /// fields, which stay `null` rather than vanishing.
    #[test]
    fn redact_health_detail_removes_exactly_the_gated_fields() {
        let mut sample = gated_sample();
        sample.upgrade_latest_version = Some("9.9.9".to_string());
        sample.identity_user = true;
        let verdict = classify(&sample);
        let mut payload = serde_json::json!({
            "ok": true,
            "status": "healthy",
            "verdict": serde_json::to_value(&verdict).expect("verdict serializes"),
        });

        super::redact_health_detail(&mut payload);

        for absent in [
            "/verdict/inputs/disk/free_bytes",
            "/verdict/inputs/disk/total_bytes",
            "/verdict/inputs/upgrade/latest_version",
            "/verdict/inputs/identity/user_present",
            "/verdict/inputs/log/errors",
            "/verdict/inputs/send_failure_rate/attempts",
            "/verdict/inputs/send_failure_rate/failed",
            "/verdict/inputs/send_failure_rate/rate",
        ] {
            assert!(
                payload.pointer(absent).is_none(),
                "{absent} must be removed: {payload}"
            );
        }
        for kept in [
            "/ok",
            "/status",
            "/verdict/verdict",
            "/verdict/reasons",
            "/verdict/inputs/disk/state",
            "/verdict/inputs/log/window_secs",
            "/verdict/inputs/identity/agent",
            "/verdict/inputs/identity/machine",
            "/verdict/inputs/upgrade/update_available",
        ] {
            assert!(
                payload.pointer(kept).is_some(),
                "{kept} must survive the redaction: {payload}"
            );
        }
    }

    /// Redaction of a payload without a `verdict` object (a shape change
    /// or a future endpoint) is a no-op, never a panic.
    #[test]
    fn redact_health_detail_ignores_a_payload_without_a_verdict() {
        let mut payload = serde_json::json!({"ok": true});
        super::redact_health_detail(&mut payload);
        assert_eq!(payload, serde_json::json!({"ok": true}));
    }

    // Sample freshness ---------------------------------------------------

    /// RC3 #1380 (P2): a stale sample must not vouch for health. The
    /// refresher's tick awaits transport operations with no deadline, so
    /// it can stall; past the freshness bound the overall verdict
    /// degrades with a staleness reason. At or below the bound — and on a
    /// bare sample that makes no age claim — the verdict is unchanged.
    #[test]
    fn a_stale_sample_age_degrades_the_verdict() {
        let mut sample = sample();
        sample.sample_age_secs = None;
        assert_ok(&classify(&sample));

        sample.sample_age_secs = Some(VERDICT_SAMPLE_MAX_AGE_SECS);
        assert_ok(&classify(&sample));

        sample.sample_age_secs = Some(VERDICT_SAMPLE_MAX_AGE_SECS + 1);
        let verdict = classify(&sample);
        assert_eq!(verdict.verdict, "degraded");
        assert_eq!(
            verdict.sample_age_secs,
            Some(VERDICT_SAMPLE_MAX_AGE_SECS + 1)
        );
        assert!(verdict
            .reasons
            .iter()
            .any(|r| r.contains("background sampler")));
    }

    // Windows ------------------------------------------------------------

    /// RC1 #1380 (P1): expiry is by elapsed time, not entry count. Quiet
    /// ticks record no entry, so a count-only window kept the last nonzero
    /// deltas alive for as long as the node stayed idle — a 61 s-old error
    /// burst still degraded the verdict after 12 unchanged-total pushes.
    /// Fails at 8646cc84, where the window ignored the runtime clock.
    #[tokio::test(start_paused = true)]
    async fn counter_window_expires_an_old_burst_by_time_not_ticks() {
        let mut window = CounterWindow::default();
        window.push_total(0); // baseline
        assert_eq!(window.push_total(50), 50); // the error burst
        tokio::time::advance(Duration::from_secs(WINDOW_SECS + 1)).await;
        // Twelve quiet pushes: unchanged totals record nothing, but must
        // still age the burst out of the window.
        for _ in 0..12 {
            assert_eq!(window.push_total(50), 0);
        }
        assert_eq!(window.window_sum(), 0, "a 61 s-old burst must age out");
    }

    /// RC2 #1380 (P2): a read between pushes must skip the stale prefix,
    /// not stop at it. `window_sum` took a prefix oldest-first, so once
    /// the front entry expired it returned 0 and discarded every newer
    /// delta — a fresh 50-error burst read 61 s after a +1 at t=0 still
    /// reported `ok`. Fails at ec57af67, where the sum read 0.
    #[tokio::test(start_paused = true)]
    async fn window_sum_skips_a_stale_front_and_keeps_the_fresh_tail() {
        let mut window = CounterWindow::default();
        // Baseline, then the +1 that ages out first.
        window.push_total(0);
        assert_eq!(window.push_total(1), 1);
        tokio::time::advance(Duration::from_secs(30)).await;
        // The fresh burst.
        assert_eq!(window.push_total(51), 50);
        // No push prunes the +1 before this read; the 31 s-old burst must
        // still count.
        tokio::time::advance(Duration::from_secs(31)).await;
        let sum = window.window_sum();
        assert_eq!(sum, 50, "a stale front entry must not hide the fresh tail");
        let mut fresh = sample();
        fresh.log_errors_window = sum;
        let verdict = classify(&fresh);
        assert_eq!(verdict.verdict, "degraded");
        assert!(verdict
            .reasons
            .iter()
            .any(|r| r.contains("error-level log events")));
    }

    /// RC2 #1380 (P2): the boundary can also cross between a pruning push
    /// and the next read (a refresher descheduled across it). After a
    /// quiet push retires the +1 at t=0, the +50 at t=30 goes stale at
    /// t=91 while the +10 at t=35 is still fresh. Fails at ec57af67,
    /// where the read returned 0 instead of 10.
    #[tokio::test(start_paused = true)]
    async fn window_sum_survives_a_boundary_crossed_after_a_pruning_push() {
        let mut window = CounterWindow::default();
        window.push_total(0); // baseline
        window.push_total(1); // +1 at t=0
        tokio::time::advance(Duration::from_secs(30)).await;
        window.push_total(51); // +50 at t=30
        tokio::time::advance(Duration::from_secs(5)).await;
        window.push_total(61); // +10 at t=35
        tokio::time::advance(Duration::from_secs(26)).await; // t=61
        window.push_total(61); // quiet push prunes only the +1 at t=0
        assert_eq!(window.window_sum(), 60, "control: 50 + 10 still fresh");
        // Descheduled across the next boundary: the read must skip the
        // now-stale +50 and keep the +10.
        tokio::time::advance(Duration::from_secs(30)).await; // t=91
        assert_eq!(window.window_sum(), 10);
    }

    /// RC1 #1380 (P1): the attempt and failure windows must measure the
    /// same elapsed 60 s. Count-based eviction retired them on different
    /// activity schedules, so the rate divided mismatched windows.
    /// Fails at 8646cc84, where both sums stayed at their burst values.
    #[tokio::test(start_paused = true)]
    async fn attempt_and_failure_windows_expire_on_the_same_clock() {
        let mut attempts = CounterWindow::default();
        let mut failed = CounterWindow::default();
        attempts.push_total(0); // baselines
        failed.push_total(0);
        attempts.push_total(100);
        failed.push_total(60);
        assert_eq!(attempts.window_sum(), 100, "fresh bursts still count");
        assert_eq!(failed.window_sum(), 60);
        tokio::time::advance(Duration::from_secs(WINDOW_SECS + 1)).await;
        attempts.push_total(100); // quiet: unchanged total
        failed.push_total(60);
        assert_eq!(attempts.window_sum(), 0);
        assert_eq!(failed.window_sum(), 0);
    }

    /// RC1 #1380 (P1): a recovered pump — one shed burst, then quiet —
    /// must stop feeding the recv-pump input once its window passes. The
    /// shed/dropped counters run through the same time-based windows.
    /// Fails at 8646cc84, where the shed burst never aged out.
    #[tokio::test(start_paused = true)]
    async fn recovered_pump_shed_ages_out_of_the_window() {
        let mut windows = VerdictWindows::default();
        windows.shed.push_total(0); // baseline
        windows.shed.push_total(40); // the near-overload burst
        assert_eq!(windows.shed.window_sum(), 40);
        tokio::time::advance(Duration::from_secs(WINDOW_SECS + 1)).await;
        windows.shed.push_total(40); // quiet: the pump recovered
        assert_eq!(
            windows.shed.window_sum(),
            0,
            "a 61 s-old shed burst must age out"
        );
    }

    /// A burst inside the window still counts, whatever the tick count.
    #[tokio::test(start_paused = true)]
    async fn counter_window_keeps_fresh_bursts_regardless_of_entry_count() {
        let mut window = CounterWindow::default();
        window.push_total(0); // baseline
        for i in 0..17 {
            window.push_total((i + 1) as u64 * 10);
        }
        // 17 nonzero pushes within the window: all 17 count, not "the last 12".
        assert_eq!(window.window_sum(), 17 * 10);
    }

    /// The window reads the runtime clock, so this runs under tokio; an
    /// impossible total reset must not fabricate drops.
    #[tokio::test(start_paused = true)]
    async fn counter_window_ignores_zero_and_negative_deltas() {
        let mut window = CounterWindow::default();
        window.push_total(100);
        window.push_total(100);
        window.push_total(50); // impossible reset must not fabricate drops
        assert_eq!(window.window_sum(), 0);
    }

    // Log layer -----------------------------------------------------------

    #[test]
    fn error_count_layer_counts_only_error_events() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let before = error_log_events_total();
        tracing::subscriber::with_default(
            tracing_subscriber::registry().with(ErrorCountLayer),
            || {
                tracing::error!("counted");
                tracing::warn!("not counted");
                tracing::info!("not counted");
            },
        );
        assert_eq!(error_log_events_total(), before + 1);
    }

    // Disk helper ---------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn filesystem_bytes_reads_the_tempdir_filesystem() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bytes = filesystem_bytes(dir.path()).expect("statvfs on a tempdir");
        assert!(bytes.free_bytes > 0);
        assert!(bytes.total_bytes >= bytes.free_bytes);
    }

    // Delivery probe ------------------------------------------------------

    /// A loopback-only, bootstrap-free, mDNS-off agent: inert for test
    /// purposes, and the same shape the daemon runs in production.
    async fn loopback_agent() -> crate::Agent {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir = Box::leak(Box::new(dir)); // lives as long as the agent
        crate::Agent::builder()
            .with_identity_dir(dir.path())
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key_path(dir.path().join("agent.key"))
            // Explicit (absent) user key: skips the default ~/.x0x probe
            // (#456 test-home guard) — the user layer is opt-in.
            .with_user_key_path(dir.path().join("user.key"))
            .with_contact_store_path(dir.path().join("contacts.json"))
            .with_peer_cache_disabled()
            .with_peer_cache_dir(dir.path().join("peers"))
            .with_network_config(crate::network::NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().expect("loopback addr")),
                bootstrap_nodes: Vec::new(),
                port_mapping_enabled: false,
                mdns_enabled: false,
                ..crate::network::NetworkConfig::default()
            })
            .build()
            .await
            .expect("loopback agent")
    }

    /// Step the paused clock forward until `started.elapsed()` reaches
    /// `target`, in small hops so timer-driven tasks (probe rounds, their
    /// deadlines) actually run between hops. Auto-advance may already have
    /// moved the clock past `target`; the callers' checkpoints are one-sided.
    async fn advance_past(started: tokio::time::Instant, target: Duration) {
        while started.elapsed() < target {
            tokio::time::advance(Duration::from_millis(200)).await;
        }
    }

    /// RC1 #1380 (P1): the deadline must bound the whole probe, publish
    /// included. At 8646cc84 the publish was awaited before the deadline
    /// existed, so a stalled publish left the probe pending forever and
    /// the delivery input kept its previous verdict. This test targets the
    /// bounded exchange seam introduced by the fix; the paused-clock
    /// harness in the RC1 evidence reproduces the old unbounded shape.
    #[tokio::test(start_paused = true)]
    async fn a_blocked_publish_fails_within_the_probe_deadline() {
        struct BlockedPublish;

        impl ProbeChannel for BlockedPublish {
            async fn publish(&mut self, _payload: Vec<u8>) -> Result<(), String> {
                std::future::pending().await
            }

            async fn recv(&mut self) -> Option<Vec<u8>> {
                std::future::pending().await
            }
        }

        let started = tokio::time::Instant::now();
        let mut channel = BlockedPublish;
        let result = probe_exchange(&mut channel, probe_payload()).await;
        let Err(err) = result else {
            panic!("a publish that never completes must fail the probe");
        };
        assert!(
            err.contains(&format!("within {DELIVERY_PROBE_TIMEOUT_SECS}s")),
            "error names the deadline: {err}"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(DELIVERY_PROBE_TIMEOUT_SECS),
            "probe failed before its deadline: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(DELIVERY_PROBE_TIMEOUT_SECS + 1),
            "probe outlived its deadline: {elapsed:?}"
        );
    }

    /// A healthy exchange: the publish completes, a foreign probe's echo
    /// is skipped, and this daemon's own payload completes the probe.
    #[tokio::test(start_paused = true)]
    async fn an_immediate_echo_after_a_foreign_one_succeeds() {
        struct Echo {
            queued: VecDeque<Vec<u8>>,
        }

        impl ProbeChannel for Echo {
            async fn publish(&mut self, _payload: Vec<u8>) -> Result<(), String> {
                Ok(())
            }

            async fn recv(&mut self) -> Option<Vec<u8>> {
                self.queued.pop_front()
            }
        }

        let payload = probe_payload();
        let mut foreign = PROBE_MAGIC.to_vec();
        foreign.extend_from_slice(&[0xAA; 16]);
        let mut channel = Echo {
            queued: VecDeque::from(vec![foreign, payload.clone()]),
        };
        let result = probe_exchange(&mut channel, payload).await;
        assert_eq!(result, Ok(()));
    }

    /// A publish that completes but never echoes still fails at the
    /// deadline — the recv side of the exchange stays bounded too.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_receive_fails_at_the_deadline() {
        struct StalledRecv;

        impl ProbeChannel for StalledRecv {
            async fn publish(&mut self, _payload: Vec<u8>) -> Result<(), String> {
                Ok(())
            }

            async fn recv(&mut self) -> Option<Vec<u8>> {
                std::future::pending().await
            }
        }

        let started = tokio::time::Instant::now();
        let mut channel = StalledRecv;
        let result = probe_exchange(&mut channel, probe_payload()).await;
        assert!(result.is_err(), "a never-echoing exchange must fail");
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(DELIVERY_PROBE_TIMEOUT_SECS + 1));
    }

    /// The probe round-trips through a real (loopback-only, bootstrap-free,
    /// mDNS-off) agent, both halves: the in-process sign → encode → decode
    /// → verify check and the local publish → subscriber handoff. This is
    /// the #288 scenario it can still catch — serving fine, dispatching
    /// nothing — at local scope.
    #[tokio::test]
    async fn delivery_probe_round_trips_on_a_loopback_agent() {
        let agent = loopback_agent().await;

        let snapshot = Arc::new(HealthSnapshot::default());
        let verify_stats = crate::gossip::InnerVerifyStats::default();
        let mut subscription = agent
            .subscribe(DELIVERY_PROBE_TOPIC)
            .await
            .expect("subscribe");
        probe_once(&agent, &mut subscription, &verify_stats)
            .await
            .expect("probe round-trip within timeout");
        snapshot.record_probe(true, Some(1));
        assert_eq!(snapshot.probe_results(), (1, Some(true), Some(1)));
    }

    /// RC5 #1380 (probe scope): the probe topic must be `local:`-prefixed,
    /// and a probe publish must produce no wire envelope — no frame leaves
    /// the node, no peer receives or verifies the probe — while the
    /// same-daemon subscriber still receives the payload. Fails at
    /// dca38a76, where the topic was the network topic
    /// `x0x.health.probe.v1` and PlumTree spread every daemon's probe.
    #[tokio::test]
    async fn the_probe_topic_stays_local_and_off_the_wire() {
        assert!(
            crate::gossip::pubsub::is_local_topic(DELIVERY_PROBE_TOPIC),
            "the delivery probe topic must stay `local:`-prefixed"
        );
        let agent = loopback_agent().await;
        let mut subscription = agent
            .subscribe(DELIVERY_PROBE_TOPIC)
            .await
            .expect("subscribe");
        let payload = probe_payload();
        let envelope = agent
            .publish_and_get_envelope(DELIVERY_PROBE_TOPIC, payload.clone())
            .await
            .expect("probe publish");
        assert!(
            envelope.is_none(),
            "a `local:` probe publish must not produce a signed wire envelope"
        );
        let echo = tokio::time::timeout(Duration::from_secs(5), subscription.recv())
            .await
            .expect("same-daemon delivery within timeout")
            .expect("subscription open");
        assert_eq!(echo.payload.to_vec(), payload);
    }

    /// RC5 #1380 (probe scope): the wire-crypto half — sign with the
    /// agent's ML-DSA-65 key, encode the V2 envelope, decode and verify —
    /// runs in-process, so the local-only scope keeps the sign/verify
    /// coverage the `local:` publish path (which signs nothing) would
    /// otherwise lose. Fails at dca38a76 (compile:
    /// `sign_decode_verify_local` is the fix's seam).
    #[tokio::test]
    async fn the_probe_sign_verify_half_round_trips_locally() {
        let agent = loopback_agent().await;
        let signing = crate::gossip::SigningContext::from_keypair(agent.identity().agent_keypair());
        let payload = probe_payload();
        let verify_stats = crate::gossip::InnerVerifyStats::default();
        let message = crate::gossip::pubsub::sign_decode_verify_local(
            &signing,
            DELIVERY_PROBE_TOPIC,
            &bytes::Bytes::from(payload.clone()),
            &verify_stats,
        )
        .expect("local sign/encode/decode/verify round-trip");
        assert!(message.verified);
        assert_eq!(message.topic, DELIVERY_PROBE_TOPIC);
        assert_eq!(message.payload.to_vec(), payload);
        assert_eq!(message.sender, Some(agent.agent_id()));
    }

    /// #1466 review finding 2: the probe's verifies must land in its own
    /// counters, never in the wire diagnostics behind `inner_verify_stats`
    /// (`GET /diagnostics/gossip` → `inner_envelope_verify`), which one
    /// probe verify per 30 s used to pollute. Fails at 52a8f6c (compile:
    /// `sign_decode_verify_local` took no stats then — and it counted
    /// every probe round into the shared `INNER_VERIFY_STATS`).
    #[tokio::test]
    async fn the_probe_crypto_round_does_not_count_into_wire_verify_stats() {
        let agent = loopback_agent().await;
        let signing = crate::gossip::SigningContext::from_keypair(agent.identity().agent_keypair());
        let payload = probe_payload();
        let verify_stats = crate::gossip::InnerVerifyStats::default();

        let before = crate::gossip::inner_verify_stats();
        let transport = agent.network().expect("loopback agent has a network node");
        transport_signer_round_trip(
            &transport.pubsub_signing_key(),
            &transport.peer_id(),
            &payload,
        )
        .expect("transport signer round-trip");
        let message = crate::gossip::pubsub::sign_decode_verify_local(
            &signing,
            DELIVERY_PROBE_TOPIC,
            &bytes::Bytes::from(payload.clone()),
            &verify_stats,
        )
        .expect("local sign/encode/decode/verify round-trip");
        let after = crate::gossip::inner_verify_stats();

        assert!(message.verified);
        assert_eq!(
            before.count, after.count,
            "a local probe round must not add verifies to the wire diagnostics"
        );
        assert_eq!(
            verify_stats.snapshot().count,
            1,
            "the probe-owned counters see exactly the probe's own verify"
        );
    }

    /// #1466 review finding 2: the probe must also exercise the
    /// machine-bound transport signer — the key PlumTree signs outer
    /// frames with — not only the agent keypair, so a broken machine
    /// signer shows up in the delivery input. Fails at 52a8f6c (compile:
    /// `transport_signer_round_trip` is this fix's seam).
    #[tokio::test]
    async fn the_probe_exercises_the_machine_bound_transport_signer() {
        let agent = loopback_agent().await;
        let network = agent.network().expect("loopback agent has a network node");
        let payload = probe_payload();

        // The real signer, as the probe uses it: bound to this node's
        // transport peer id, signs and verifies.
        transport_signer_round_trip(&network.pubsub_signing_key(), &network.peer_id(), &payload)
            .expect("real transport signer round-trips");

        // A fresh key is a valid ML-DSA keypair but not bound to this
        // node: the peer-id guard must refuse it, exactly as
        // `bound_transport_signing_key` does at construction.
        let unbound = saorsa_gossip_identity::MlDsaKeyPair::generate().expect("fresh key");
        assert_ne!(
            unbound.peer_id().to_bytes(),
            network.peer_id().0,
            "the fresh key must actually differ from this node's transport id"
        );
        let err = transport_signer_round_trip(&unbound, &network.peer_id(), &payload)
            .expect_err("an unbound key must not pass the transport-signer check");
        assert!(err.contains("not bound"), "unexpected error: {err}");
    }

    /// RC1 #1380 (P2): the first probe must run at the documented 10 s
    /// boundary (`docs/api-reference.md`), not at 10 + 30 s. At 8646cc84
    /// the startup sleep was followed by discarding the interval's
    /// immediate tick, so the first publish happened at 40 s. Checkpoints
    /// are one-sided (at least N probes by T) so a probe that wedges under
    /// the paused clock still resolves via its own deadline.
    #[tokio::test(start_paused = true)]
    async fn first_probe_runs_at_the_documented_10s_boundary() {
        let agent = Arc::new(loopback_agent().await);
        let snapshot = Arc::new(HealthSnapshot::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(run_delivery_probe(
            Arc::clone(&agent),
            Arc::clone(&snapshot),
            shutdown_rx,
        ));
        let started = tokio::time::Instant::now();

        // Before the startup delay: no probe.
        advance_past(
            started,
            Duration::from_secs(DELIVERY_PROBE_STARTUP_DELAY_SECS - 2),
        )
        .await;
        assert_eq!(
            snapshot.probe_results().0,
            0,
            "no probe before the startup delay"
        );

        // First probe at 10 s: even a wedged round trip resolves (success
        // or failure) once its 5 s deadline expires, so by 16 s exactly
        // one probe has been recorded. Fails at 8646cc84, where the first
        // probe only fires at 40 s.
        advance_past(
            started,
            Duration::from_secs(
                DELIVERY_PROBE_STARTUP_DELAY_SECS + DELIVERY_PROBE_TIMEOUT_SECS + 1,
            ),
        )
        .await;
        assert_eq!(
            snapshot.probe_results().0,
            1,
            "first probe must run at the 10 s boundary, not 10 s + one interval"
        );

        // 30 s cadence afterwards: the second probe fires at 40 s and
        // resolves by 45 s.
        advance_past(
            started,
            Duration::from_secs(
                DELIVERY_PROBE_STARTUP_DELAY_SECS
                    + DELIVERY_PROBE_INTERVAL_SECS
                    + DELIVERY_PROBE_TIMEOUT_SECS
                    + 1,
            ),
        )
        .await;
        assert_eq!(
            snapshot.probe_results().0,
            2,
            "30 s cadence after the first probe"
        );

        shutdown_tx.send(true).expect("shutdown send");
        tokio::time::timeout(Duration::from_secs(60), task)
            .await
            .expect("probe task exits on shutdown")
            .expect("probe task join");
    }
}
