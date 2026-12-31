//! W3-H (#1164) simulation harness: real in-process daemons on the sim
//! fabric. Test builds only.
//!
//! Each node is the production daemon assembly
//! ([`super::serve_with_options`]) whose `NetworkNode` claimed a
//! [`crate::network::sim::SimFabric`] link instead of a QUIC socket. Cases
//! drive the public HTTP API through the daemon's own `Router`
//! (`tower::ServiceExt::oneshot`); no harness traffic uses a socket. Each
//! daemon still binds one idle loopback API listener that nothing uses.
//!
//! Time (plan §3b): virtual time moves only inside [`Sim::within`] /
//! [`Sim::until`] / [`Sim::api`]. With `--cfg tokio_unstable` (the W3-H
//! job) a blocking hold keeps auto-advance inhibited for the whole
//! scenario, and the barrier steps one millisecond only when the scheduler
//! is idle and that hold is the only blocking task. A closure that has
//! already returned does not count: Tokio marks the pool thread idle only
//! after it wakes the runtime, and waiting for that mark stalls the wall
//! clock (#1662). The excuse records the admission count the finish hook
//! already checked. A later admission moves the live count, so the clock
//! stays still for the new task. The step reads the blocking-pool metrics,
//! which exist only with that cfg. Without them the hold turns off tokio's
//! freeze-during-`spawn_blocking` rule and virtual time runs at CPU speed
//! (#1245). A build without the cfg keeps the clock
//! gate: it stays closed outside a barrier, and an open barrier lets paused
//! tokio auto-advance, which still freezes while a `spawn_blocking` task
//! runs. A step while a pool thread is still in flight lands at a different
//! virtual time on each rerun (#1245). Every
//! advance is attributed to a named barrier in the trace. The runtime
//! takes the local queue before any blocking-pool injection, and W3-H
//! filesystem and history commits run on the caller. When the
//! entropy/wall-clock shim (`scripts/w3h/w3h_shim.c`) is preloaded, the
//! wall clock is a fixed base plus virtual time: each `clock_gettime`
//! pulls the current virtual offset (no 1 ms ticker race; #1245), and
//! OS entropy is seeded per spawned task so one task's draws do not move
//! another's stream. With `--cfg tokio_unstable` the seed is the spawn
//! lineage (parent, spawn site, and child index), not the process-wide
//! task id, so an earlier spawn at another site cannot move a signature
//! (#1245). A lookup miss is counted and fails the case. Release binaries
//! are not built with that cfg.
//!
//! Determinism (plan §3a): [`Sim::finish`] renders the fabric's canonical
//! trace up to the `teardown begins` mark and prints
//! `W3H-TRACE case=… seed=… entropy=… digest=…`. The CI gate (ruling D196)
//! requires the same verdict with complete receipts in all 20 reruns and
//! reports the number of distinct digests per case without failing on it.
//! Teardown is recorded in a trace appendix that is not digested; a
//! teardown error still fails the run.
//! Every node's machine and agent keys are generated on the test thread
//! before any daemon starts ([`Sim::empty`]), so the entropy a daemon
//! draws can never shift a later node's identity.

#![cfg(test)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod case_1143;
mod case_1207;
mod control;
mod home;
mod receipt;
mod restart;

// Kept apart from the list above so concurrent case branches never touch
// the same lines.
mod case_1023;
mod case_1105;
mod case_1149;
mod case_1161;
mod case_1191;
mod case_1256;
mod case_1356;
mod case_1357;
mod case_1360;
mod case_1427;
mod case_1471;
mod case_1578;
mod case_1581;
mod case_1581b;
mod case_1581c;
mod case_1581d;
mod case_1581e;
mod case_1581f;
mod case_1581g;
mod case_1581h;
mod case_1581i;
mod case_1581k;
mod case_1623;
mod case_1765;
mod case_1776;
mod case_2872;
mod case_811;
mod case_818;
mod case_969;
mod case_join_no_direct_path;

use std::collections::BTreeMap;
use std::net::SocketAddr;
#[cfg(tokio_unstable)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use tower::ServiceExt;

use super::state::AppState;
use super::{serve_with_options, DaemonConfig, ServeOptions, ServerHandle};
use crate::identity::{AgentKeypair, MachineKeypair};
use crate::network::sim::{self, SimFabric};

/// Virtual-time budget for one API call (including any network round
/// trips it waits on).
const API_BUDGET: Duration = Duration::from_secs(60);
/// Upper bound for one run's raw payload dump.
const PAYLOAD_DUMP_CAP: usize = 32 * 1024 * 1024;
/// Separates the digested trace from the teardown appendix in a `.trace`
/// file (`scripts/ci/w3h-trace-check.py` compares only what precedes it).
const TRACE_APPENDIX: &str = "# --- appendix: teardown (not digested) ---";
/// Virtual-time budget for a daemon to start.
const START_BUDGET: Duration = Duration::from_secs(120);
/// Virtual time a stopped daemon's stray tasks get to release its state
/// before [`Sim::stop`] reports INFRA.
const DRAIN_BUDGET: Duration = Duration::from_secs(30);
/// Environment variable naming the agent-id order of a case's labels, from
/// lowest to highest (e.g. `A,X,O,J`): [`Sim::empty`] then assigns the
/// pre-generated keys sorted by agent id in that order. Set only by the
/// `w3h-permuted-*` nextest profiles (W3-H S3, ADR 0108 "repeat with
/// creator/admin identities permuted").
const IDENTITY_ORDER_ENV: &str = "W3H_IDENTITY_ORDER";
/// Real-time limit for an await made while the clock gate is closed. A
/// stall past it means the case needed time outside a named barrier.
const GATED_STALL_LIMIT: std::time::Duration = std::time::Duration::from_secs(20);

/// The preloaded `libw3h_shim.so`, if any.
#[derive(Clone, Copy)]
struct Shim {
    set_wall_offset_ns: unsafe extern "C" fn(u64),
    set_virt_time_ns_fn: unsafe extern "C" fn(Option<unsafe extern "C" fn() -> u64>),
    set_entropy_key_fn: unsafe extern "C" fn(Option<unsafe extern "C" fn() -> u64>),
    thread_stats: unsafe extern "C" fn(*mut libc::c_char, usize) -> libc::c_int,
}

/// Why the shim is not controlling this process (recorded in the trace).
const SHIM_NOT_LOADED: &str = "shim not preloaded";

/// Owning scenario clock for the shim's pull-based CLOCK_REALTIME (#1245).
/// Holds the fabric origin and the runtime [`Handle`] that owns the paused
/// clock. Set when a scenario starts; cleared in [`Sim::finish`].
struct VirtClock {
    origin: tokio::time::Instant,
    handle: tokio::runtime::Handle,
}

static VIRT_CLOCK: std::sync::Mutex<Option<VirtClock>> = std::sync::Mutex::new(None);

/// C ABI callback: nanoseconds since the scenario origin at the current
/// paused instant. Enters the owning runtime so a plain OS thread (no
/// tokio context) still reads virtual time, not real monotonic time.
unsafe extern "C" fn virt_offset_ns() -> u64 {
    let Ok(guard) = VIRT_CLOCK.lock() else {
        return 0;
    };
    let Some(clock) = guard.as_ref() else {
        return 0;
    };
    let origin = clock.origin;
    let handle = clock.handle.clone();
    drop(guard);
    let _enter = handle.enter();
    u64::try_from(
        tokio::time::Instant::now()
            .saturating_duration_since(origin)
            .as_nanos(),
    )
    .unwrap_or(u64::MAX)
}

/// C ABI: the current task's entropy key, or 0 when this draw is on the
/// test body (`block_on`) or a thread with no task. 0 selects the shim's
/// OS-thread stream. Must not draw entropy itself.
unsafe extern "C" fn entropy_task_key() -> u64 {
    current_task_entropy_key()
}

/// Stream key for the current task. A runtime built by [`block_on_paused`]
/// under `tokio_unstable` returns the lineage key recorded at spawn. A miss
/// is counted. [`block_on_paused`] and [`receipt::Receipt::emit`] fail the
/// case when that count is not zero, so a runtime with no spawn hooks
/// cannot fall back to the process-wide task id without a failure. Without
/// `tokio_unstable` the key is the task id. That still isolates siblings
/// and still moves when an earlier spawn shifts the process-wide counter.
fn current_task_entropy_key() -> u64 {
    let Some(id) = tokio::task::try_id() else {
        return 0;
    };
    let bits = task_id_bits(id);
    if bits == 0 {
        return 0;
    }
    if let Some(key) = lineage::lookup(bits) {
        return key;
    }
    // Tokio blocking tasks are unowned. `on_task_spawn` does not run for
    // them, so the table has no row yet. A runtime that installed hooks
    // records the row here. The key is the next index at one fixed site
    // under parent 0, not this task id. A runtime with no hooks counts a
    // miss. The shim calls this through a C function, so the miss must not
    // panic here. The case fails at the Rust boundary.
    if lineage::hooks_installed() {
        return lineage::record_unseen(bits);
    }
    lineage::note_miss();
    bits
}

/// Fail the test when a `tokio_unstable` build drew a key for a task that
/// had no recorded spawn. The count stays zero on any other build.
fn ensure_lineage_recorded() {
    let misses = lineage::misses();
    assert_eq!(
        misses, 0,
        "W3-H lineage lookup missed {misses} times under tokio_unstable; \
         the runtime has no spawn hooks and fell back to the process-wide task id"
    );
}

/// `Id` prints as its integer. A parse failure selects the thread stream.
fn task_id_bits(id: tokio::task::Id) -> u64 {
    id.to_string().parse().unwrap_or(0)
}

// One W3-H runtime uses two blocking threads: the clock hold and one
// worker. A control that needs two workers at once raises the cap for
// that call.
#[cfg(tokio_unstable)]
thread_local! {
    static BLOCKING_THREAD_CAP: std::cell::Cell<usize> = const { std::cell::Cell::new(2) };
}

#[cfg(tokio_unstable)]
struct BlockingThreadCapGuard(usize);

#[cfg(tokio_unstable)]
impl Drop for BlockingThreadCapGuard {
    fn drop(&mut self) {
        BLOCKING_THREAD_CAP.with(|cap| cap.set(self.0));
    }
}

#[cfg(tokio_unstable)]
fn push_blocking_thread_cap(cap: usize) -> BlockingThreadCapGuard {
    BLOCKING_THREAD_CAP.with(|cell| BlockingThreadCapGuard(cell.replace(cap)))
}

#[cfg(tokio_unstable)]
fn blocking_thread_cap() -> usize {
    BLOCKING_THREAD_CAP.with(|cap| cap.get())
}

/// Paused current-thread runtime for one W3-H test. Under `tokio_unstable`
/// every spawn records a lineage key before the task runs. A lookup miss
/// fails the test after the future finishes.
pub(crate) fn block_on_paused<F, T>(future: F) -> T
where
    F: std::future::Future<Output = T>,
{
    lineage::reset();
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_all().start_paused(true);
    // A blocking-pool completion sits on the injection queue. Every 31
    // polls the default interval takes that queue before the local queue,
    // so the completion reorders tasks that were already ready (#1245).
    // `u32::MAX` keeps the local queue first until it is empty. The seed
    // fixes `select!` and `watch` poll order on this runtime.
    builder.global_queue_interval(u32::MAX);
    // The 1 ms idle step needs blocking-pool metrics, so only the
    // `tokio_unstable` build installs it. The other build keeps tokio's
    // freeze-during-`spawn_blocking` rule and the default pool (#1245).
    #[cfg(tokio_unstable)]
    {
        // `block_on` polls its future every `event_interval` tasks (61).
        // A `spawn_blocking` completion wakes that future, so the poll cuts
        // a ready task chain (#1245). `u32::MAX` polls it only when the
        // ready queue is empty.
        builder.event_interval(u32::MAX);
        // The clock hold occupies one pool thread for the whole scenario.
        // Every other `spawn_blocking` task shares the remaining thread, in
        // spawn order. A wider pool lets the OS choose which completion
        // wakes first, and that order moves `offline@` and same-instant
        // stream direction between reruns (#1245).
        builder.max_blocking_threads(blocking_thread_cap());
        builder.on_thread_park(note_runtime_parked);
        builder.on_thread_unpark(note_runtime_unparked);
        builder.disable_lifo_slot();
        builder.rng_seed(tokio::runtime::RngSeed::from_bytes(
            b"x0x-w3h-runtime-seed-v1",
        ));
    }
    lineage::install(&mut builder);
    // A pool thread from the previous runtime on this test thread can
    // already hold that runtime's idle slot. Replacing the slot keeps its
    // later stamp or generation write off this runtime (#1662).
    #[cfg(tokio_unstable)]
    retire_idle_slot();
    #[cfg(not(tokio_unstable))]
    clear_idle_wait();
    let runtime = builder.build().expect("w3h runtime");
    #[cfg(tokio_unstable)]
    let result = runtime.block_on(async move {
        install_idle_poke();
        let _poke = IdlePokeGuard;
        future.await
    });
    #[cfg(not(tokio_unstable))]
    let result = runtime.block_on(future);
    #[cfg(tokio_unstable)]
    with_idle_slot(unbind_runtime);
    clear_idle_wait();
    ensure_lineage_recorded();
    result
}

/// Drop a waker left by an earlier test on this thread. `cargo test`
/// reuses threads, and waking a runtime that has already shut down is not
/// defined.
fn clear_idle_wait() {
    #[cfg(tokio_unstable)]
    with_idle_slot(|slot| clear_slot(slot));
}

/// Drop a waker and a wind-down stamp left on `slot`.
#[cfg(tokio_unstable)]
fn clear_slot(slot: &IdleWait) {
    // Epoch, ready, and the waker move together. A recheck thread that
    // publishes `ready` holds this same mutex, so it cannot store `true`
    // for an epoch this clear has already ended.
    let mut waker = slot
        .waker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    slot.epoch.fetch_add(1, Ordering::AcqRel);
    slot.recheck_epoch.store(0, Ordering::Release);
    slot.ready.store(false, Ordering::Release);
    slot.parked.store(false, Ordering::Release);
    *waker = None;
    drop(waker);
    slot.force_pool_busy.store(false, Ordering::Release);
    clear_wind_down(slot);
    // `IdlePokeGuard` calls this while `block_on` is still running, and
    // `block_on_paused` calls it again before the runtime is dropped.
    // Zeroing the counters, or clearing the excuse, drops a publish. It
    // does not arm one, so a later task has nothing to inherit (#1662).
    slot.blocking_admissions.store(0, Ordering::Release);
    slot.blocking_finished.store(0, Ordering::Release);
    slot.counted_tasks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    slot.pool_samples.store(0, Ordering::Release);
    slot.drop_gate_on_publish.store(false, Ordering::Release);
    *slot
        .hooks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = RecheckHooks::empty();
    *slot
        .finish_gate
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

#[cfg(tokio_unstable)]
mod lineage {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    struct Table {
        /// Next child index for one parent key and one spawn site.
        next_child: BTreeMap<(u64, u64), u32>,
        /// Tokio task id → lineage stream key. Removed when the task ends
        /// so a reused id does not keep the previous key. The child counter
        /// is not reused: a later spawn at the same site takes the next index.
        by_task: BTreeMap<u64, u64>,
        /// Ids `on_task_spawn` saw. A terminate that is not in this set is a
        /// blocking task: that hook does not run for `spawn_blocking`.
        async_spawned: std::collections::BTreeSet<u64>,
    }

    impl Table {
        const fn empty() -> Self {
            Self {
                next_child: BTreeMap::new(),
                by_task: BTreeMap::new(),
                async_spawned: std::collections::BTreeSet::new(),
            }
        }
    }

    /// Process-global. Two tests in one process share these counters and
    /// can move each other's keys. W3-H requires nextest, which runs one
    /// test per process. [`super::block_on_paused`] clears the table first.
    static TABLE: Mutex<Table> = Mutex::new(Table::empty());

    /// Lookup misses for this process. Same process-global limit as [`TABLE`].
    static MISSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// Task completions, including blocking tasks. Same process-global
    /// limit as [`TABLE`].
    static TERMINATIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn lock() -> std::sync::MutexGuard<'static, Table> {
        TABLE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Set while this process's runtime installed spawn hooks.
    static HOOKS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    pub(super) fn reset() {
        let mut table = lock();
        table.next_child.clear();
        table.by_task.clear();
        // Leave `async_spawned`. Reset runs while another test in this
        // process can still have an async task in flight, and clearing the
        // set makes that task's terminate look like `spawn_blocking`.
        // Task ids are not reused, so the set does not alias a later task.
        drop(table);
        MISSES.store(0, std::sync::atomic::Ordering::Relaxed);
        HOOKS.store(false, std::sync::atomic::Ordering::Relaxed);
        TERMINATIONS.store(0, std::sync::atomic::Ordering::Relaxed);
    }

    /// Completions observed by the terminate hook. `spawn_blocking` runs
    /// `wake_join` before this hook, so a waiter can spin until the
    /// `block_on` waker has already been woken (#1245).
    pub(super) fn task_terminations() -> u64 {
        TERMINATIONS.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(super) fn hooks_installed() -> bool {
        HOOKS.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(super) fn note_miss() {
        MISSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub(super) fn misses() -> u64 {
        MISSES.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(super) fn lookup(task_id: u64) -> Option<u64> {
        lock().by_task.get(&task_id).copied()
    }

    pub(super) fn install(builder: &mut tokio::runtime::Builder) {
        HOOKS.store(true, std::sync::atomic::Ordering::Relaxed);
        builder.on_task_spawn(note_spawn);
        builder.on_task_terminate(note_terminate);
    }

    /// First entropy draw for a task the spawn hook did not see. Tokio
    /// blocking tasks take this path. Parent key 0 is the same shared
    /// parent as a spawn from a thread with no task id. The site is fixed,
    /// so these tasks do not share a child counter with a real spawn site.
    /// The index is the order of first draws in this process, not the task id.
    pub(super) fn record_unseen(task_id: u64) -> u64 {
        const UNSEEN_SITE: u64 = 0xB10C_71D0_0000_0001;
        let mut table = lock();
        if let Some(key) = table.by_task.get(&task_id).copied() {
            return key;
        }
        let counter = table.next_child.entry((0, UNSEEN_SITE)).or_insert(0);
        *counter = counter.saturating_add(1);
        let key = stream_key(0, UNSEEN_SITE, *counter);
        table.by_task.insert(task_id, key);
        key
    }

    /// The hook runs on the spawner, before the child is scheduled, so
    /// `try_id` is the parent. `block_on` and any other thread with no task
    /// id have no parent key. Their children share parent key 0, and they
    /// share one child counter per spawn site. A child index counts spawns
    /// of one parent at one source location, so a spawn at another location
    /// does not move it.
    fn note_spawn(meta: &tokio::runtime::TaskMeta<'_>) {
        let child = super::task_id_bits(meta.id());
        if child == 0 {
            return;
        }
        let site = site_key(meta.spawned_at());
        let seen = super::task_id_bits_of_current();
        let mut table = lock();
        let parent_key = if seen != 0 && seen != child {
            table.by_task.get(&seen).copied().unwrap_or(0)
        } else {
            0
        };
        let counter = table.next_child.entry((parent_key, site)).or_insert(0);
        *counter = counter.saturating_add(1);
        let key = stream_key(parent_key, site, *counter);
        table.by_task.insert(child, key);
        table.async_spawned.insert(child);
    }

    fn note_terminate(meta: &tokio::runtime::TaskMeta<'_>) {
        TERMINATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let child = super::task_id_bits(meta.id());
        if child == 0 {
            return;
        }
        let async_task = {
            let mut table = lock();
            table.by_task.remove(&child);
            table.async_spawned.remove(&child)
        };
        if async_task {
            return;
        }
        // The closure has returned. Tokio marks the pool thread idle only
        // after this hook returns. The clock hold is not scenario work
        // (#1662).
        super::on_blocking_task_finished(child);
    }

    /// FNV-1a of [`std::panic::Location::file`], line, and column.
    /// `file()` for a registry crate is an absolute path under `CARGO_HOME`,
    /// so the key is stable on one machine and differs across hosts. A
    /// workspace path is relative to the crate and is stable across machines.
    fn site_key(loc: &'static std::panic::Location<'static>) -> u64 {
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        for byte in loc.file().as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
        hash ^= u64::from(loc.line());
        hash = hash.wrapping_mul(0x100_0000_01b3);
        hash ^= u64::from(loc.column());
        hash.wrapping_mul(0x100_0000_01b3)
    }

    fn stream_key(parent: u64, site: u64, index: u32) -> u64 {
        let mut mixed = parent
            ^ site.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ u64::from(index).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^= mixed >> 31;
        // The shim reserves the high bit for OS-thread streams, and 0 means
        // "use the thread stream".
        let key = mixed & !(1_u64 << 63);
        if key == 0 {
            1
        } else {
            key
        }
    }
}

#[cfg(not(tokio_unstable))]
mod lineage {
    pub(super) fn reset() {}

    pub(super) fn lookup(_task_id: u64) -> Option<u64> {
        None
    }

    /// The task-id fallback is the only key on this build. It is not a miss.
    pub(super) fn note_miss() {}

    pub(super) fn misses() -> u64 {
        0
    }

    pub(super) fn hooks_installed() -> bool {
        false
    }

    pub(super) fn record_unseen(_task_id: u64) -> u64 {
        0
    }

    pub(super) fn install(_builder: &mut tokio::runtime::Builder) {}
}

/// Task id of the spawner, or 0 when this thread is inside `block_on`.
#[cfg(tokio_unstable)]
fn task_id_bits_of_current() -> u64 {
    tokio::task::try_id().map(task_id_bits).unwrap_or(0)
}

/// Completions since the last lineage reset. `spawn_blocking` wakes the
/// join handle before this count moves.
#[cfg(tokio_unstable)]
fn task_terminations() -> u64 {
    lineage::task_terminations()
}

/// Test helper: install the pull origin on the current runtime.
#[cfg(test)]
pub(super) fn install_virt_clock_for_test(origin: tokio::time::Instant) {
    *VIRT_CLOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(VirtClock {
        origin,
        handle: tokio::runtime::Handle::current(),
    });
}

/// Test helper: clear the pull origin.
#[cfg(test)]
pub(super) fn clear_virt_clock_for_test() {
    *VIRT_CLOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

impl Shim {
    /// The shim, if it is preloaded, active (it requires `W3H_SHIM_ACTIVE=1`
    /// and `W3H_ENTROPY_SEED`), and demonstrably intercepting both entropy
    /// paths: `rand::rngs::OsRng` (getrandom 0.2 → `syscall(SYS_getrandom)`)
    /// and libc `getrandom()` (std, getrandom 0.3/0.4). Otherwise the reason.
    #[cfg(target_os = "linux")]
    fn detect() -> std::result::Result<Self, String> {
        use rand::RngCore as _;
        // SAFETY: `dlsym` with RTLD_DEFAULT and NUL-terminated names has no
        // preconditions; null means "not found".
        let (set_wall, set_virt, set_entropy, active, calls, stats) = unsafe {
            (
                libc::dlsym(libc::RTLD_DEFAULT, c"w3h_shim_set_wall_offset_ns".as_ptr()),
                libc::dlsym(libc::RTLD_DEFAULT, c"w3h_shim_set_virt_time_ns_fn".as_ptr()),
                libc::dlsym(libc::RTLD_DEFAULT, c"w3h_shim_set_entropy_key_fn".as_ptr()),
                libc::dlsym(libc::RTLD_DEFAULT, c"w3h_shim_active".as_ptr()),
                libc::dlsym(libc::RTLD_DEFAULT, c"w3h_shim_entropy_calls".as_ptr()),
                libc::dlsym(libc::RTLD_DEFAULT, c"w3h_shim_thread_stats".as_ptr()),
            )
        };
        if set_wall.is_null()
            || set_virt.is_null()
            || set_entropy.is_null()
            || active.is_null()
            || calls.is_null()
            || stats.is_null()
        {
            return Err(SHIM_NOT_LOADED.to_string());
        }
        // SAFETY: these are the shim's exported functions with exactly these
        // C ABI signatures (`scripts/w3h/w3h_shim.c`).
        let (set_wall_offset_ns, set_virt_time_ns_fn, set_entropy_key_fn, active, calls) = unsafe {
            (
                std::mem::transmute::<*mut libc::c_void, unsafe extern "C" fn(u64)>(set_wall),
                std::mem::transmute::<
                    *mut libc::c_void,
                    unsafe extern "C" fn(Option<unsafe extern "C" fn() -> u64>),
                >(set_virt),
                std::mem::transmute::<
                    *mut libc::c_void,
                    unsafe extern "C" fn(Option<unsafe extern "C" fn() -> u64>),
                >(set_entropy),
                std::mem::transmute::<*mut libc::c_void, unsafe extern "C" fn() -> libc::c_int>(
                    active,
                ),
                std::mem::transmute::<*mut libc::c_void, unsafe extern "C" fn() -> libc::c_ulong>(
                    calls,
                ),
            )
        };
        // SAFETY: plain reads of the shim's atomics.
        if unsafe { active() } != 1 {
            return Err("shim preloaded but inactive (W3H_SHIM_ACTIVE / W3H_ENTROPY_SEED)".into());
        }
        // SAFETY: as above.
        let before = unsafe { calls() };
        let _ = rand::rngs::OsRng.next_u64();
        let mut probe = [0u8; 8];
        // SAFETY: the buffer is valid for its length.
        let got = unsafe { libc::getrandom(probe.as_mut_ptr().cast(), probe.len(), 0) };
        // SAFETY: as above.
        let after = unsafe { calls() };
        if got != 8 || after < before.saturating_add(2) {
            return Err(format!(
                "shim active but an entropy path bypassed it (calls {before} -> {after})"
            ));
        }
        // SAFETY: the shim's `int w3h_shim_thread_stats(char *, size_t)`.
        let thread_stats = unsafe {
            std::mem::transmute::<
                *mut libc::c_void,
                unsafe extern "C" fn(*mut libc::c_char, usize) -> libc::c_int,
            >(stats)
        };
        Ok(Self {
            set_wall_offset_ns,
            set_virt_time_ns_fn,
            set_entropy_key_fn,
            thread_stats,
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn detect() -> std::result::Result<Self, String> {
        Err(SHIM_NOT_LOADED.to_string())
    }

    /// Per-thread entropy draws (`name#ordinal=draws` lines). Diagnostics
    /// only; never part of the canonical trace.
    fn thread_stats(self) -> String {
        let mut buffer = vec![0u8; 64 * 1024];
        // SAFETY: the buffer is valid and writable for its length; the shim
        // NUL-terminates within `cap`.
        let threads = unsafe { (self.thread_stats)(buffer.as_mut_ptr().cast(), buffer.len()) };
        let end = buffer
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(buffer.len());
        format!(
            "{threads} threads\n{}",
            String::from_utf8_lossy(&buffer[..end])
        )
    }

    fn set_wall(self, offset: Duration) {
        let nanos = u64::try_from(offset.as_nanos()).unwrap_or(u64::MAX);
        // SAFETY: the shim's setter only stores atomics.
        unsafe { (self.set_wall_offset_ns)(nanos) }
    }

    /// Pull-based wall clock: every `clock_gettime(CLOCK_REALTIME)` reads
    /// the current paused instant relative to `origin` (#1245).
    fn install_virt_time(self, origin: tokio::time::Instant) {
        *VIRT_CLOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(VirtClock {
            origin,
            handle: tokio::runtime::Handle::current(),
        });
        // SAFETY: `virt_offset_ns` matches the shim's C ABI; it only locks
        // `VIRT_CLOCK`, enters the owning handle, and reads the paused clock.
        unsafe { (self.set_virt_time_ns_fn)(Some(virt_offset_ns)) }
        self.install_entropy_key();
    }

    /// Per-task entropy. A spawned task's `getrandom` uses the lineage key
    /// recorded for that task, so another task's draws do not move it and
    /// an earlier spawn at another site does not move the key (#1245).
    fn install_entropy_key(self) {
        // SAFETY: `entropy_task_key` matches the shim's C ABI. It reads the
        // current task id and the lineage table. It does not draw entropy.
        unsafe { (self.set_entropy_key_fn)(Some(entropy_task_key)) }
    }

    fn clear_entropy_key(self) {
        // SAFETY: clearing the key fn is a plain atomic store in the shim.
        unsafe { (self.set_entropy_key_fn)(None) }
    }

    fn clear_virt_time(self) {
        // SAFETY: clearing the pull fn is a plain atomic store in the shim.
        unsafe { (self.set_virt_time_ns_fn)(None) }
        *VIRT_CLOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.clear_entropy_key();
    }
}

/// How long to wait before looking again at a pool that was busy at the
/// last park. Tokio wakes the runtime when a blocking task finishes, and
/// only then marks that pool thread idle. A park in that window must not
/// sleep until the barrier's virtual budget (#1245).
#[cfg(tokio_unstable)]
const IDLE_RECHECK_INTERVAL: Duration = Duration::from_millis(2);

/// One blocking task for the whole scenario. Its inhibit stays above zero,
/// so paused tokio never auto-advances. Auto-advance parks for zero wall
/// time and then skips the jump when any other thread has woken the
/// driver (`did_wake`), which moved `offline@` and same-instant admission
/// between reruns (#1245). [`drive_paused`] moves time instead.
///
/// Only the `tokio_unstable` build uses this. Without the blocking-pool
/// metrics the hold would disable tokio's freeze-during-`spawn_blocking`
/// rule and the idle step would run at CPU speed (#1245).
#[cfg(tokio_unstable)]
struct AutoAdvanceHold {
    release: std::sync::mpsc::Sender<()>,
    /// Dropped to detach. `JoinHandle::abort` does not stop a blocking
    /// task that has already started, so nothing here reads the handle.
    #[allow(dead_code)]
    task: tokio::task::JoinHandle<()>,
}

#[cfg(tokio_unstable)]
impl AutoAdvanceHold {
    /// Block until the pool thread is inside the closure, so the inhibit
    /// is held before the caller continues.
    fn acquire() -> Self {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let task = tokio::task::spawn_blocking(move || {
            let _ = started_tx.send(());
            let _ = wait.recv();
        });
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("W3-H clock hold did not start");
        // Count only after the pool thread is inside the closure. A failed
        // start must not stick, or the next acquire on this thread asserts.
        AUTO_ADVANCE_HOLDS.with(|holds| {
            debug_assert!(
                holds.get() == 0,
                "W3-H allows one AutoAdvanceHold. max_blocking_threads is 2 and pool_busy treats more than one busy pool thread as scenario work"
            );
            holds.set(holds.get() + 1);
        });
        let hold_id = task_id_bits(task.id());
        with_idle_slot(|slot| {
            slot.clock_hold_task.store(hold_id, Ordering::Release);
        });
        Self { release, task }
    }
}

// One hold per runtime thread. `max_blocking_threads` is 2, and
// `pool_busy` treats more than one busy pool thread as scenario work.
// A second hold fills the pool and the scenario deadlocks.
#[cfg(tokio_unstable)]
thread_local! {
    static AUTO_ADVANCE_HOLDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(tokio_unstable)]
impl Drop for AutoAdvanceHold {
    fn drop(&mut self) {
        AUTO_ADVANCE_HOLDS.with(|holds| holds.set(holds.get().saturating_sub(1)));
        // The terminate hook clears `clock_hold_task`. Clearing it here
        // races that hook, and the hold's completion looks like scenario work.
        let _ = self.release.send(());
    }
}

/// Set when [`note_idle_park`] sees an empty scheduler, cleared when
/// [`IdlePulse`] observes it. Shared with the recheck thread through `Arc`.
/// The thread-local owns the `Arc`: one W3-H runtime per test thread, and
/// the park hook runs on that same thread.
#[cfg(tokio_unstable)]
struct IdleWait {
    waker: Mutex<Option<std::task::Waker>>,
    ready: AtomicBool,
    /// Set in `before_park` and cleared at the end of `after_unpark`.
    /// It stays true in the gap after the driver wakes.
    parked: AtomicBool,
    /// Bumped when a barrier returns, so a recheck from the previous
    /// barrier cannot wake the next one.
    epoch: AtomicU64,
    /// Epoch of the in-flight recheck, or 0 when none is running.
    recheck_epoch: AtomicU64,
    /// When set, [`pool_busy`] stays true so a case can mark the pool idle
    /// without a runtime wake. That is the window the recheck thread
    /// closes. The flag is on this slot, so one test cannot change another.
    force_pool_busy: AtomicBool,
    /// Task id of [`AutoAdvanceHold`] on this runtime, or 0. The terminate
    /// hook runs on a pool thread, so this is not a thread-local cell.
    clock_hold_task: AtomicU64,
    /// Task id of a blocking closure that has returned and whose pool
    /// thread has not gone idle, or 0. The id is not the excuse. A later
    /// admission voids it (#1662).
    blocking_unsettled_task: AtomicU64,
    /// [`blocking_admissions`] when `blocking_unsettled_task` was published.
    /// The excuse holds only while the live count is still this value.
    blocking_unsettled_admissions: AtomicU64,
    /// Tasks admitted through [`counted_spawn_blocking`]. The count moves
    /// on the spawner, before Tokio queues the task. [`AutoAdvanceHold`],
    /// raw `spawn_blocking`, and `tokio::fs` do not increment this (#1662).
    blocking_admissions: AtomicU64,
    /// Finishes of the same tasks as [`blocking_admissions`]. The finish
    /// hook ignores every other task id.
    blocking_finished: AtomicU64,
    /// Task ids in that set. Inserted at the start of the counted closure,
    /// removed when that closure's finish hook runs.
    counted_tasks: Mutex<std::collections::BTreeSet<u64>>,
    /// Times [`pool_busy`] ran. Clock controls wait for a sample instead of
    /// a fixed wall slice.
    pool_samples: AtomicU64,
    /// Test gate held across the idle-mark gap. One runtime cannot take
    /// another's.
    finish_gate: Mutex<Option<BlockingFinishGate>>,
    /// When set, publishing a blocking completion drops `finish_gate` the
    /// way the barrier does when it ends. The hook must already own the
    /// gate, or the coordinator never sees `entered`.
    drop_gate_on_publish: AtomicBool,
    /// Id of the runtime bound in [`bind_runtime`], if any.
    runtime_id: Mutex<Option<tokio::runtime::Id>>,
    /// Gates the recheck thread hits. Same scope as `force_pool_busy`.
    hooks: Mutex<RecheckHooks>,
    /// Loopback datagram that wakes the reactor without waking `block_on`.
    poke: Mutex<Option<IdlePoke>>,
}

#[cfg(tokio_unstable)]
fn new_idle_wait() -> Arc<IdleWait> {
    Arc::new(IdleWait {
        waker: Mutex::new(None),
        ready: AtomicBool::new(false),
        parked: AtomicBool::new(false),
        epoch: AtomicU64::new(1),
        recheck_epoch: AtomicU64::new(0),
        force_pool_busy: AtomicBool::new(false),
        clock_hold_task: AtomicU64::new(0),
        blocking_unsettled_task: AtomicU64::new(0),
        blocking_unsettled_admissions: AtomicU64::new(0),
        blocking_admissions: AtomicU64::new(0),
        blocking_finished: AtomicU64::new(0),
        counted_tasks: Mutex::new(std::collections::BTreeSet::new()),
        pool_samples: AtomicU64::new(0),
        finish_gate: Mutex::new(None),
        drop_gate_on_publish: AtomicBool::new(false),
        runtime_id: Mutex::new(None),
        hooks: Mutex::new(RecheckHooks::empty()),
        poke: Mutex::new(None),
    })
}

#[cfg(tokio_unstable)]
thread_local! {
    static IDLE_WAIT: std::cell::RefCell<Arc<IdleWait>> = std::cell::RefCell::new(new_idle_wait());
}

#[cfg(tokio_unstable)]
fn with_idle_slot<R>(f: impl FnOnce(&Arc<IdleWait>) -> R) -> R {
    IDLE_WAIT.with(|slot| f(&slot.borrow()))
}

/// Install a fresh slot and clear the previous one. A leftover pool thread
/// keeps the previous `Arc` and cannot write this runtime's stamp.
#[cfg(tokio_unstable)]
fn retire_idle_slot() {
    let old = IDLE_WAIT.with(|slot| slot.replace(new_idle_wait()));
    unbind_runtime(&old);
    clear_slot(&old);
}

/// Wakes the current-thread reactor. Sending does not set the `block_on`
/// woken flag, so a task already on the injection queue keeps its turn.
#[cfg(tokio_unstable)]
struct IdlePoke {
    sender: std::net::UdpSocket,
    receiver: tokio::net::UdpSocket,
}

/// Drops the poke socket before the runtime shuts down, and ends any
/// recheck that still holds this epoch.
#[cfg(tokio_unstable)]
struct IdlePokeGuard;

#[cfg(tokio_unstable)]
impl Drop for IdlePokeGuard {
    fn drop(&mut self) {
        with_idle_slot(unbind_runtime);
        clear_idle_wait();
        drop_idle_poke();
    }
}

#[cfg(tokio_unstable)]
fn install_idle_poke() {
    let receiver = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("W3-H idle poke socket");
    receiver
        .set_nonblocking(true)
        .expect("W3-H idle poke socket");
    let addr = receiver.local_addr().expect("W3-H idle poke socket");
    let sender = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("W3-H idle poke socket");
    sender.set_nonblocking(true).expect("W3-H idle poke socket");
    sender.connect(addr).expect("W3-H idle poke socket");
    let receiver = tokio::net::UdpSocket::from_std(receiver).expect("W3-H idle poke socket");
    with_idle_slot(|slot| {
        *slot
            .poke
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(IdlePoke { sender, receiver });
        bind_runtime(slot);
    });
}

#[cfg(tokio_unstable)]
fn drop_idle_poke() {
    with_idle_slot(|slot| {
        *slot
            .poke
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    });
}

#[cfg(tokio_unstable)]
fn drain_idle_poke(slot: &IdleWait) {
    let mut poke = slot
        .poke
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(poke) = poke.as_mut() else {
        return;
    };
    let mut buf = [0u8; 64];
    loop {
        match poke.receiver.try_recv(&mut buf) {
            Ok(_) => continue,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

/// Wake the runtime so its park hook can publish `ready`. Does nothing
/// when `epoch` is no longer current. This does not publish `ready`:
/// only [`note_idle_park`] does, on the runtime thread (#1245).
#[cfg(tokio_unstable)]
fn wake_park_hook(slot: &IdleWait, epoch: u64) {
    if slot.epoch.load(Ordering::Acquire) != epoch || !slot.parked.load(Ordering::Acquire) {
        return;
    }
    let poke = slot
        .poke
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(poke) = poke.as_ref() {
        let _ = poke.sender.send(&[0]);
    }
}

#[cfg(tokio_unstable)]
fn set_force_pool_busy(slot: &IdleWait, busy: bool) {
    slot.force_pool_busy.store(busy, Ordering::Release);
}

/// Holds the pool thread after a blocking closure returns and before Tokio
/// marks that thread idle. The case releases it. Absent, the hook returns.
#[cfg(tokio_unstable)]
struct BlockingFinishGate {
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

/// Pool threads find the runtime that spawned them. One test cannot wake
/// another's parked clock.
#[cfg(tokio_unstable)]
static RUNTIMES: std::sync::LazyLock<
    Mutex<std::collections::HashMap<tokio::runtime::Id, Arc<IdleWait>>>,
> = std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

#[cfg(tokio_unstable)]
fn bind_runtime(slot: &Arc<IdleWait>) {
    let id = tokio::runtime::Handle::current().id();
    *slot
        .runtime_id
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(id);
    RUNTIMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(id, Arc::clone(slot));
}

#[cfg(tokio_unstable)]
fn unbind_runtime(slot: &Arc<IdleWait>) {
    let id = slot
        .runtime_id
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(id) = id {
        let mut runtimes = RUNTIMES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let remove = match runtimes.get(&id) {
            Some(existing) => Arc::ptr_eq(existing, slot),
            None => false,
        };
        if remove {
            runtimes.remove(&id);
        }
    }
    slot.clock_hold_task.store(0, Ordering::Release);
}

#[cfg(tokio_unstable)]
fn install_blocking_finish_gate(
    slot: &IdleWait,
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
) {
    *slot
        .finish_gate
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some(BlockingFinishGate { entered, release });
}

/// The next blocking completion drops the slot gate while publishing.
/// Simulates the barrier ending in that window (#1662).
#[cfg(tokio_unstable)]
fn arm_drop_finish_gate_on_publish(slot: &IdleWait) {
    slot.drop_gate_on_publish.store(true, Ordering::Release);
}

#[cfg(tokio_unstable)]
fn take_finish_gate(slot: &IdleWait) -> Option<BlockingFinishGate> {
    slot.finish_gate
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
}

/// A `spawn_blocking` closure has returned. The pool thread is not idle yet.
/// That lag is not scenario work: the paused clock may step once no other
/// counted task is outstanding (#1662). A test gate can hold the thread
/// in the gap. The stored excuse is the admission count this function has
/// already loaded. It does not read that counter again.
#[cfg(tokio_unstable)]
fn on_blocking_task_finished(task_id: u64) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let slot = RUNTIMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&handle.id())
        .cloned();
    let Some(slot) = slot else {
        return;
    };
    if task_id != 0 && slot.clock_hold_task.load(Ordering::Acquire) == task_id {
        slot.clock_hold_task.store(0, Ordering::Release);
        return;
    }
    // Outside the counted set. Raw `spawn_blocking` and `tokio::fs` move
    // neither counter, and this finish does not publish.
    if !take_counted_blocking_task(&slot, task_id) {
        return;
    }
    // Own the gate before publishing. The publish path drops a gate still
    // in the slot: the barrier can end on this wake, and the ordering
    // control does the same. A drop of the slot gate must not lose `entered`.
    let gate = take_finish_gate(&slot);
    slot.blocking_finished.fetch_add(1, Ordering::AcqRel);
    let spawned = slot.blocking_admissions.load(Ordering::Acquire);
    let finished = slot.blocking_finished.load(Ordering::Acquire);
    let queued = handle.metrics().blocking_queue_depth();
    if task_id != 0 && queued == 0 && spawned == finished {
        // The load is done. A test can admit the next task before the store.
        hold_before_wind_down_publish(&slot);
        publish_wind_down(&slot, task_id, spawned);
    } else {
        // Another counted task is still queued or running, or this id
        // cannot arm an excuse. Leave the clock frozen.
        clear_wind_down(&slot);
    }
    if slot.drop_gate_on_publish.swap(false, Ordering::AcqRel) {
        let _ = take_finish_gate(&slot);
    }
    let epoch = slot.epoch.load(Ordering::Acquire);
    wake_park_hook(&slot, epoch);
    if let Some(gate) = gate {
        let _ = gate.entered.send(());
        let _ = gate.release.recv();
    }
    // After the store. A spawn here is already outside the recorded count.
    hold_after_finish_check(&slot);
    hold_after_admission_check(&slot);
}

/// One counted blocking spawn. Called on the spawner before Tokio queues
/// the task, so the count has moved before the task can start (#1662).
/// [`AutoAdvanceHold`] stays on `tokio::task::spawn_blocking` and is not
/// counted. No bound runtime means this process is not inside a W3-H barrier.
#[cfg(tokio_unstable)]
pub(crate) fn note_blocking_admission() {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    note_blocking_admission_for(&handle);
}

#[cfg(tokio_unstable)]
fn note_blocking_admission_for(handle: &tokio::runtime::Handle) {
    let slot = RUNTIMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&handle.id())
        .cloned();
    if let Some(slot) = slot {
        slot.blocking_admissions.fetch_add(1, Ordering::AcqRel);
    }
}

/// Scenario `spawn_blocking`. The admission is recorded before the task
/// is queued, and the closure registers its id before the body runs.
#[cfg(tokio_unstable)]
fn spawn_blocking<F, R>(f: F) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    counted_spawn_blocking(f)
}

/// `Handle::spawn_blocking` for a thread that is not inside the runtime.
/// The coordinator in the clock controls uses this.
#[cfg(tokio_unstable)]
fn spawn_blocking_on<F, R>(handle: &tokio::runtime::Handle, f: F) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    note_blocking_admission_for(handle);
    handle.spawn_blocking(counted_body(f))
}

/// One counted blocking spawn. The admission moves before Tokio queues the
/// task. The closure records its task id before the body, so the finish
/// hook counts this task and no other (#1662).
#[cfg(tokio_unstable)]
pub(crate) fn counted_spawn_blocking<F, R>(f: F) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    note_blocking_admission();
    tokio::task::spawn_blocking(counted_body(f))
}

#[cfg(tokio_unstable)]
fn counted_body<F, R>(f: F) -> impl FnOnce() -> R
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    move || {
        register_counted_blocking_task();
        f()
    }
}

/// Remember the running task so its finish moves [`IdleWait::blocking_finished`].
#[cfg(tokio_unstable)]
fn register_counted_blocking_task() {
    let task_id = task_id_bits_of_current();
    if task_id == 0 {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let slot = RUNTIMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&handle.id())
        .cloned();
    if let Some(slot) = slot {
        slot.counted_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(task_id);
    }
}

/// `true` when `task_id` was admitted through [`counted_spawn_blocking`].
#[cfg(tokio_unstable)]
fn take_counted_blocking_task(slot: &IdleWait, task_id: u64) -> bool {
    slot.counted_tasks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&task_id)
}

#[cfg(tokio_unstable)]
fn clear_wind_down(slot: &IdleWait) {
    slot.blocking_unsettled_task.store(0, Ordering::Release);
    slot.blocking_unsettled_admissions
        .store(0, Ordering::Release);
}

/// Busy pool threads besides the clock hold.
#[cfg(tokio_unstable)]
fn blocking_extra(handle: &tokio::runtime::Handle) -> u64 {
    let metrics = handle.metrics();
    let busy = metrics
        .num_blocking_threads()
        .saturating_sub(metrics.num_idle_blocking_threads());
    u64::try_from(busy.saturating_sub(1)).unwrap_or(u64::MAX)
}

/// Record `checked` for `task_id`. `checked` is the admission count the
/// finish hook already compared with the finish count. This function does
/// not read [`IdleWait::blocking_admissions`] again: a task counted after
/// that comparison must stay outside the stored excuse (#1662). A task id
/// of 0 stores nothing, so the clock waits for the idle mark.
#[cfg(tokio_unstable)]
fn publish_wind_down(slot: &IdleWait, task_id: u64, checked: u64) {
    if task_id == 0 {
        return;
    }
    // The task id is stored after the count. A reader that sees a non-zero
    // id also sees this count. `checked` is the value the finish hook
    // compared; a later admission is not part of it.
    slot.blocking_unsettled_admissions
        .store(checked, Ordering::Release);
    slot.blocking_unsettled_task
        .store(task_id, Ordering::Release);
}

/// True when a blocking task besides [`AutoAdvanceHold`] is running or
/// queued. The hold keeps one pool thread for the whole scenario. Any
/// further running or queued `spawn_blocking` task freezes the clock.
/// Stepping 1 ms on each wake while that task runs spends a different
/// number of virtual milliseconds on each rerun (#1245).
///
/// A closure that has already returned can still be counted busy: Tokio
/// marks the pool thread idle only after it wakes the runtime. That lag
/// is not a running task, and waiting for the idle mark stalls the wall
/// clock (#1662). The excuse covers that one thread only while
/// `blocking_admissions` is still the count stored at publish. The next
/// counted spawn moves the count before the task starts.
///
/// `force_pool_busy` on the idle slot is a test seam. When it is set, this
/// function stays true so a case can mark the pool idle without a runtime
/// wake. That is the window the recheck thread closes. The flag does not
/// clear the excuse, so a case can hide the idle transition and then admit
/// another task.
#[cfg(tokio_unstable)]
fn pool_busy(handle: &tokio::runtime::Handle, slot: &IdleWait) -> bool {
    slot.pool_samples.fetch_add(1, Ordering::Release);
    if slot.force_pool_busy.load(Ordering::Acquire) {
        return true;
    }
    let queued = handle.metrics().blocking_queue_depth();
    // The hold keeps one pool thread for the scenario.
    let extra = blocking_extra(handle);
    if queued > 0 {
        // A task is visible in the queue. Drop the excuse so an uncounted
        // spawn cannot inherit it once the queue drains.
        clear_wind_down(slot);
        return true;
    }
    if extra == 0 {
        // The pool thread has absorbed the completion.
        clear_wind_down(slot);
        return false;
    }
    // `extra > 0` and the queue is empty. Excuse the publishing thread
    // only when no counted task has been admitted since publish. One
    // extra thread is that publisher. Any further busy thread is other
    // work.
    let unsettled = slot.blocking_unsettled_task.load(Ordering::Acquire);
    let recorded = slot.blocking_unsettled_admissions.load(Ordering::Acquire);
    let admitted = slot.blocking_admissions.load(Ordering::Acquire);
    if unsettled != 0 && admitted == recorded {
        return extra > 1;
    }
    true
}

/// The current-thread runtime has one worker. A queued task is not the
/// barrier task that is polling right now, so the clock must stay put.
#[cfg(tokio_unstable)]
fn scheduler_has_queued_tasks() -> bool {
    let metrics = tokio::runtime::Handle::current().metrics();
    metrics.global_queue_depth() > 0
        || (metrics.num_workers() > 0 && metrics.worker_local_queue_depth(0) > 0)
}

#[cfg(tokio_unstable)]
fn idle_waker_waiting(slot: &IdleWait) -> bool {
    slot.waker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some()
}

#[cfg(tokio_unstable)]
fn release_recheck(slot: &IdleWait, epoch: u64) {
    let _ = slot
        .recheck_epoch
        .compare_exchange(epoch, 0, Ordering::AcqRel, Ordering::Acquire);
}

/// One-shot pause inside the recheck thread. The case re-parks the runtime,
/// or ends the barrier, before it sends on `release`.
#[cfg(tokio_unstable)]
struct RecheckGate {
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

#[cfg(tokio_unstable)]
struct RecheckHooks {
    disarm: Option<RecheckGate>,
    before_publish: Option<RecheckGate>,
    /// Holds the runtime in `after_unpark` while `parked` is still true.
    unpark_gap: Option<RecheckGate>,
    /// Holds the finish hook after its queue check, so a case can queue
    /// the next blocking task in that window (#1662).
    after_finish_check: Option<RecheckGate>,
    /// Holds the finish hook after the admission snapshot. A spawn here
    /// is past every check in the hook (#1662).
    after_admission_check: Option<RecheckGate>,
    /// Holds the finish hook after it has loaded the admission count and
    /// before it stores that count (#1662).
    before_wind_down_publish: Option<RecheckGate>,
    finished: Option<std::sync::mpsc::Sender<()>>,
}

#[cfg(tokio_unstable)]
impl RecheckHooks {
    const fn empty() -> Self {
        Self {
            disarm: None,
            before_publish: None,
            unpark_gap: None,
            after_finish_check: None,
            after_admission_check: None,
            before_wind_down_publish: None,
            finished: None,
        }
    }
}

#[cfg(tokio_unstable)]
fn install_after_finish_check_gate(
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
) {
    idle_slot()
        .hooks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .after_finish_check = Some(RecheckGate { entered, release });
}

#[cfg(tokio_unstable)]
fn hold_after_finish_check(slot: &IdleWait) {
    let gate = slot
        .hooks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .after_finish_check
        .take();
    if let Some(gate) = gate {
        let _ = gate.entered.send(());
        let _ = gate.release.recv();
    }
}

#[cfg(tokio_unstable)]
fn install_after_admission_check_gate(
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
) {
    idle_slot()
        .hooks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .after_admission_check = Some(RecheckGate { entered, release });
}

#[cfg(tokio_unstable)]
fn hold_after_admission_check(slot: &IdleWait) {
    let gate = slot
        .hooks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .after_admission_check
        .take();
    if let Some(gate) = gate {
        let _ = gate.entered.send(());
        let _ = gate.release.recv();
    }
}

#[cfg(tokio_unstable)]
fn install_before_wind_down_publish_gate(
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
) {
    idle_slot()
        .hooks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .before_wind_down_publish = Some(RecheckGate { entered, release });
}

#[cfg(tokio_unstable)]
fn hold_before_wind_down_publish(slot: &IdleWait) {
    let gate = slot
        .hooks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .before_wind_down_publish
        .take();
    if let Some(gate) = gate {
        let _ = gate.entered.send(());
        let _ = gate.release.recv();
    }
}

#[cfg(tokio_unstable)]
fn install_disarm_gate(
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
) {
    idle_slot()
        .hooks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .disarm = Some(RecheckGate { entered, release });
}

#[cfg(tokio_unstable)]
fn install_before_publish_gate(
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
) {
    idle_slot()
        .hooks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .before_publish = Some(RecheckGate { entered, release });
}

/// The slot is the runtime thread's idle wait. The caller may be another
/// thread: the gate is taken from `after_unpark` on the runtime thread.
#[cfg(tokio_unstable)]
fn install_unpark_gap_gate(
    slot: &IdleWait,
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
) {
    slot.hooks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .unpark_gap = Some(RecheckGate { entered, release });
}

#[cfg(tokio_unstable)]
fn install_recheck_finished(finished: std::sync::mpsc::Sender<()>) {
    idle_slot()
        .hooks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .finished = Some(finished);
}

#[cfg(tokio_unstable)]
fn hold_gate(slot: &IdleWait, disarm: bool) {
    let gate = {
        let mut hooks = slot
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if disarm {
            hooks.disarm.take()
        } else {
            hooks.before_publish.take()
        }
    };
    if let Some(gate) = gate {
        let _ = gate.entered.send(());
        let _ = gate.release.recv();
    }
}

/// The recheck thread takes the finish sender when it starts. A barrier
/// end clears the slot hooks, and that clear must not drop the sender
/// while this thread is still inside a gate.
#[cfg(tokio_unstable)]
struct RecheckFinished {
    finished: Option<std::sync::mpsc::Sender<()>>,
}

#[cfg(tokio_unstable)]
impl Drop for RecheckFinished {
    fn drop(&mut self) {
        if let Some(finished) = self.finished.take() {
            let _ = finished.send(());
        }
    }
}

#[cfg(tokio_unstable)]
fn take_recheck_finished(slot: &IdleWait) -> RecheckFinished {
    let finished = slot
        .hooks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .finished
        .take();
    RecheckFinished { finished }
}

/// Owns one `recheck_epoch` claim. Drop releases it unless [`leave_recheck`]
/// already did. A release after a replacement thread has claimed the same
/// epoch would clear that thread, so the flag stays set once released.
#[cfg(tokio_unstable)]
struct RecheckClaim {
    slot: Arc<IdleWait>,
    epoch: u64,
    released: bool,
}

#[cfg(tokio_unstable)]
impl RecheckClaim {
    fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        release_recheck(&self.slot, self.epoch);
    }
}

#[cfg(tokio_unstable)]
impl Drop for RecheckClaim {
    fn drop(&mut self) {
        self.release();
    }
}

/// Clears the claim when [`arm_idle_recheck`] returns without a thread.
/// The thread's own [`RecheckClaim`] covers a panic after spawn.
#[cfg(tokio_unstable)]
struct UnspawnedClaim {
    slot: Arc<IdleWait>,
    epoch: u64,
    spawned: bool,
}

#[cfg(tokio_unstable)]
impl Drop for UnspawnedClaim {
    fn drop(&mut self) {
        if !self.spawned {
            release_recheck(&self.slot, self.epoch);
        }
    }
}

#[cfg(tokio_unstable)]
fn idle_slot() -> Arc<IdleWait> {
    with_idle_slot(Arc::clone)
}

/// Publish `ready` for `epoch` only. The waker mutex is the same one
/// [`clear_idle_wait`] holds while it bumps the epoch, so a store cannot
/// land in the next barrier. Only [`note_idle_park`] calls this, and only
/// on the runtime thread.
#[cfg(tokio_unstable)]
fn publish_ready(slot: &IdleWait, epoch: u64) -> bool {
    let mut waker = slot
        .waker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if slot.epoch.load(Ordering::Acquire) != epoch || !slot.parked.load(Ordering::Acquire) {
        return false;
    }
    slot.ready.store(true, Ordering::Release);
    let woken = waker.take();
    drop(waker);
    if let Some(woken) = woken {
        woken.wake();
    }
    true
}

/// Drop this thread's claim, then cover a park that happened while the
/// claim was still held. A park after the claim is gone starts its own
/// thread from the park hook. `handle` is the one captured on the runtime
/// thread. This function runs on the recheck thread.
#[cfg(tokio_unstable)]
fn leave_recheck(claim: &mut RecheckClaim, handle: &tokio::runtime::Handle) {
    let epoch = claim.epoch;
    let slot = Arc::clone(&claim.slot);
    // The lost-wake window: `parked` was false, and the runtime can park
    // again before the claim is cleared. The gate freezes that window.
    hold_gate(&slot, true);
    claim.release();
    if slot.epoch.load(Ordering::Acquire) != epoch || !slot.parked.load(Ordering::Acquire) {
        return;
    }
    if !idle_waker_waiting(&slot) {
        return;
    }
    if pool_busy(handle, &slot) {
        arm_idle_recheck(slot, handle.clone());
        return;
    }
    wake_park_hook(&slot, epoch);
}

/// One thread for this barrier epoch. When the pool is idle it wakes the
/// runtime so the park hook can publish `ready`. It does not publish
/// `ready` itself, and it does not move virtual time.
///
/// `handle` must be a handle captured on the runtime thread. The recheck
/// thread calls this function too, and `Handle::current` panics there.
/// The epoch claim is cleared on every exit that does not leave a running
/// thread, including a panic before `spawn` returns.
#[cfg(tokio_unstable)]
fn arm_idle_recheck(slot: Arc<IdleWait>, handle: tokio::runtime::Handle) {
    let epoch = slot.epoch.load(Ordering::Acquire);
    let previous = slot.recheck_epoch.swap(epoch, Ordering::AcqRel);
    if previous == epoch {
        return;
    }
    let mut pending = UnspawnedClaim {
        slot: Arc::clone(&slot),
        epoch,
        spawned: false,
    };
    let worker = Arc::clone(&slot);
    let spawned = std::thread::Builder::new()
        .name("w3h-idle-recheck".to_string())
        .spawn(move || {
            let mut claim = RecheckClaim {
                slot: Arc::clone(&worker),
                epoch,
                released: false,
            };
            let _finished = take_recheck_finished(&worker);
            loop {
                std::thread::sleep(IDLE_RECHECK_INTERVAL);
                if worker.epoch.load(Ordering::Acquire) != epoch {
                    leave_recheck(&mut claim, &handle);
                    return;
                }
                // A reactor wake clears `parked` in `after_unpark` even when
                // the thread does not stay asleep. The poke socket is one
                // such wake. Leaving on that flicker, once the pool is idle,
                // skips this gate. The next park then publishes `ready`
                // itself (#1676).
                if pool_busy(&handle, &worker) {
                    if !worker.parked.load(Ordering::Acquire) {
                        leave_recheck(&mut claim, &handle);
                        return;
                    }
                    continue;
                }
                if worker.epoch.load(Ordering::Acquire) != epoch {
                    leave_recheck(&mut claim, &handle);
                    return;
                }
                // Pause before the epoch check so a case can end this barrier
                // first. A stale epoch does not wake the runtime.
                hold_gate(&worker, false);
                wake_park_hook(&worker, epoch);
                leave_recheck(&mut claim, &handle);
                return;
            }
        });
    if spawned.is_ok() {
        pending.spawned = true;
    }
}

#[cfg(tokio_unstable)]
fn note_runtime_parked() {
    let slot = idle_slot();
    slot.parked.store(true, Ordering::Release);
    note_idle_park();
}

#[cfg(tokio_unstable)]
fn note_runtime_unparked() {
    let slot = idle_slot();
    // The driver has returned and `parked` is still true. A case can hold
    // that gap. Clearing `parked` is the end of it.
    hold_unpark_gap(&slot);
    slot.parked.store(false, Ordering::Release);
    drain_idle_poke(&slot);
}

/// Block until the case releases the unpark gap. The hooks mutex is not
/// held across the wait.
#[cfg(tokio_unstable)]
fn hold_unpark_gap(slot: &IdleWait) {
    let gate = slot
        .hooks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .unpark_gap
        .take();
    if let Some(gate) = gate {
        let _ = gate.entered.send(());
        let _ = gate.release.recv();
    }
}

/// Park hook. Wakes the open barrier when the scheduler has nothing ready
/// and the only blocking task is the clock hold. A closed barrier stores
/// no waker, so this returns without reading metrics.
#[cfg(tokio_unstable)]
fn note_idle_park() {
    let slot = idle_slot();
    if !idle_waker_waiting(&slot) {
        return;
    }
    let handle = tokio::runtime::Handle::current();
    if pool_busy(&handle, &slot) {
        // Leave `ready` set. `drive_paused` checks the pool again before
        // it steps. Clearing `ready` here dropped a wake the recheck had
        // already published, and the barrier waited another recheck.
        arm_idle_recheck(slot, handle);
        return;
    }
    // A pool completion can already be on the injection queue while this
    // hook runs. Publishing here would poll the barrier before that task.
    if scheduler_has_queued_tasks() {
        return;
    }
    let epoch = slot.epoch.load(Ordering::Acquire);
    let _ = publish_ready(&slot, epoch);
}

/// Completes when the runtime is about to park and [`note_idle_park`]
/// released the clock.
#[cfg(tokio_unstable)]
struct IdlePulse;

#[cfg(tokio_unstable)]
impl std::future::Future for IdlePulse {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        with_idle_slot(|slot| {
            // Same mutex as `publish_ready`. The ready bit and the waker
            // change together, so a wake cannot land between them.
            let mut waker = slot
                .waker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if slot.ready.swap(false, Ordering::AcqRel) {
                return std::task::Poll::Ready(());
            }
            *waker = Some(cx.waker().clone());
            std::task::Poll::Pending
        })
    }
}

/// Drops the idle waker when the barrier returns, including by panic.
/// A waker left behind wakes once on the next park for no reason (#1245).
#[cfg(tokio_unstable)]
struct EndIdleWait;

#[cfg(tokio_unstable)]
impl Drop for EndIdleWait {
    fn drop(&mut self) {
        clear_idle_wait();
    }
}

/// Poll `fut` until it is ready. Virtual time stays put while any task is
/// ready or a blocking task besides [`AutoAdvanceHold`] is running. When
/// the scheduler is idle, move one millisecond so the next timer fires on
/// the same virtual instant on every rerun.
#[cfg(tokio_unstable)]
async fn drive_paused<F: std::future::Future>(fut: F) -> F::Output {
    tokio::pin!(fut);
    let _end = EndIdleWait;
    with_idle_slot(|slot| {
        let _waker = slot
            .waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.ready.store(false, Ordering::Release);
    });
    loop {
        tokio::select! {
            biased;
            output = &mut fut => return output,
            _ = IdlePulse => {
                let busy = with_idle_slot(|slot| {
                    pool_busy(&tokio::runtime::Handle::current(), slot)
                });
                if busy || scheduler_has_queued_tasks() {
                    continue;
                }
                tokio::time::advance(Duration::from_millis(1)).await;
            }
        }
    }
}

/// Clock while a barrier is open. The unstable build steps one millisecond
/// at idle. The other build lets paused tokio auto-advance.
async fn run_open_barrier<F: std::future::Future>(fut: F) -> F::Output {
    #[cfg(tokio_unstable)]
    {
        drive_paused(fut).await
    }
    #[cfg(not(tokio_unstable))]
    {
        fut.await
    }
}

/// Gate installed outside a barrier. The unstable build does not take a
/// pool thread: [`AutoAdvanceHold`] already inhibits auto-advance.
fn shut_clock_gate() -> ClockGate {
    #[cfg(tokio_unstable)]
    {
        ClockGate::marker()
    }
    #[cfg(not(tokio_unstable))]
    {
        ClockGate::close()
    }
}

/// Holding one blocking task inhibits paused tokio's auto-advance
/// (tokio `runtime/blocking/schedule.rs`); releasing it allows it again.
struct ClockGate {
    release: Option<std::sync::mpsc::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ClockGate {
    fn close() -> Self {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let task = tokio::task::spawn_blocking(move || {
            let _ = started_tx.send(());
            let _ = wait.recv();
        });
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("W3-H clock gate did not start");
        Self {
            release: Some(release),
            task: Some(task),
        }
    }

    /// Nested-barrier token for [`Sim`] on the `tokio_unstable` build. It
    /// does not take a pool thread. [`AutoAdvanceHold`] already inhibits
    /// auto-advance, and the second pool thread must stay free for scenario
    /// work (#1245).
    #[cfg(tokio_unstable)]
    fn marker() -> Self {
        Self {
            release: None,
            task: None,
        }
    }

    async fn open(self) {
        if let Some(release) = self.release {
            let _ = release.send(());
        }
        if let Some(task) = self.task {
            let _ = task.await;
        }
    }
}

/// How [`Sim::stop`] takes a daemon down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RestartMode {
    /// The daemon stays on the fabric while it shuts down, so its farewell
    /// traffic (disconnects, last publishes) is part of the trace.
    Graceful,
    /// The node is taken off the fabric first, so no frame leaves it after
    /// the crash mark. A model, not a real crash: in-process tasks still
    /// drain and file writes still complete (torn-write cases damage files
    /// between [`Sim::stop`] and [`Sim::start_again`] instead).
    Crash,
}

/// One simulated daemon.
pub(crate) struct SimNode {
    label: String,
    /// The node's address slot (`198.20.0.<index + 1>`), kept across restarts.
    index: usize,
    handle: Option<ServerHandle>,
    router: Option<axum::Router>,
    state: Weak<AppState>,
    /// The daemon's agent. It owns handles the next incarnation needs
    /// released (the history database connection, among others), and it
    /// can outlive the daemon state, so [`Sim::stop`] checks it too.
    agent: Weak<crate::Agent>,
    /// The daemon's history store, when history is on.
    history: Option<HistoryRelease>,
    token: String,
    peer: ant_quic::PeerId,
    agent_hex: String,
}

/// A daemon's history store as the drain sees it. The store is the one
/// owner of the SQLite connection that holds the database's EXCLUSIVE lock
/// from open to close; every holder (the agent's handle, the writer thread,
/// the reaper) shares one `Arc<Store>`. Its strong count reaches zero
/// before its destructor runs, possibly on another thread, so the drain
/// waits for the store's close watch, which fires only once the connection
/// has closed; the count is kept for the message.
#[derive(Clone)]
struct HistoryRelease {
    store: Weak<crate::history::store::Store>,
    closed: Arc<crate::history::store::close_watch::CloseWatch>,
}

impl HistoryRelease {
    fn of(store: &Arc<crate::history::store::Store>) -> Self {
        Self {
            store: Arc::downgrade(store),
            closed: store.close_watch(),
        }
    }
}

/// What a stopped node's next incarnation needs released before it starts
/// on the same dirs, checked by [`Sim::stop`]'s drain: the old daemon
/// state, agent and history store (no strong references left), and the
/// data-dir and identity-dir instance locks (#601, #645).
///
/// The history database is checked in memory, never through SQLite: its
/// EXCLUSIVE lock lives exactly as long as the store's connection, so a
/// closed connection ([`HistoryRelease`]) is a released lock. Opening the file,
/// even read-only, could change what the restart sees (SQLite deletes the
/// WAL of a zero-page database before any lock check). The instance locks
/// are observed without creating or writing anything
/// ([`instance_lock_held`]).
struct Release {
    state: Weak<AppState>,
    agent: Weak<crate::Agent>,
    /// The history database's path (for the message) and its store, when
    /// history is on.
    history_db: std::path::PathBuf,
    history: Option<HistoryRelease>,
    data_dir: std::path::PathBuf,
    identity_dir: Option<std::path::PathBuf>,
}

impl Release {
    /// Everything still held; empty once all of it is released. The lock
    /// files are probed only after every object is gone: an object still
    /// alive is the cause, and its locks would only repeat it. A probe that
    /// fails is reported, never read as released.
    fn held(&self) -> Vec<String> {
        let mut held = Vec::new();
        if self.state.strong_count() > 0 {
            held.push(format!(
                "daemon state by {} references",
                self.state.strong_count()
            ));
        }
        if self.agent.strong_count() > 0 {
            held.push(format!("agent by {} references", self.agent.strong_count()));
        }
        if let Some(history) = self
            .history
            .as_ref()
            .filter(|history| !history.closed.closed())
        {
            held.push(format!(
                "history db {} (its connection, with the EXCLUSIVE lock, has not closed; \
                 store held by {} references)",
                self.history_db.display(),
                history.store.strong_count()
            ));
        }
        if !held.is_empty() {
            return held;
        }
        let locks = std::iter::once(("data-dir", &self.data_dir))
            .chain(self.identity_dir.iter().map(|dir| ("identity-dir", dir)));
        for (what, dir) in locks {
            let path = dir.join(super::instance_lock::INSTANCE_LOCK_FILE);
            match instance_lock_held(&path) {
                Ok(false) => {}
                Ok(true) => held.push(format!("{what} instance lock {} (locked)", path.display())),
                Err(error) => held.push(format!(
                    "{what} instance lock {} (probe failed: {error})",
                    path.display()
                )),
            }
        }
        held
    }
}

/// Whether the instance lock file at `path` is locked, observed without
/// changing it. A missing file is not held (and is not created). Otherwise
/// the existing file is opened read-only (never created or truncated) and
/// the production lock primitive ([`crate::file_lock::try_lock_exclusive`],
/// a non-blocking `flock`, per open file description, so a holder in this
/// process is seen) is tried; a lock it gets is released when the file
/// closes, with the file's bytes and times untouched.
#[cfg(unix)]
fn instance_lock_held(path: &std::path::Path) -> std::io::Result<bool> {
    let file = match std::fs::OpenOptions::new().read(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    Ok(!crate::file_lock::try_lock_exclusive(&file)?)
}

/// Windows' instance lock is a share-mode open, which an observer cannot
/// test without holding the file itself; W3-H daemon cases run on Linux.
#[cfg(not(unix))]
fn instance_lock_held(_path: &std::path::Path) -> std::io::Result<bool> {
    Ok(false)
}

/// Identity material written into a node's identity directory before its
/// daemon starts (a fixture preparing signed capabilities, ADR 0108
/// Validation; never discovered certificate bytes).
/// Each field is the on-disk encoding (`crate::storage::serialize_*`, or
/// `AgentCertificate::to_storage_bytes()` — e.g. `POST /owner/agents/issue`
/// `certificate.storage_b64`).
#[derive(Default)]
pub(crate) struct Provision {
    pub(crate) machine_key: Option<Vec<u8>>,
    pub(crate) agent_key: Option<Vec<u8>>,
    pub(crate) user_key: Option<Vec<u8>>,
    pub(crate) agent_cert: Option<Vec<u8>>,
}

/// One WARN-or-worse log event from any in-process daemon, with the
/// virtual time it was emitted at.
#[derive(Clone, Debug)]
pub(crate) struct CapturedLog {
    pub(crate) at: Duration,
    pub(crate) text: String,
}

struct LogCapture {
    fabric: Arc<SimFabric>,
    logs: Arc<Mutex<Vec<CapturedLog>>>,
}

struct LogText<'a>(&'a mut String);

impl tracing::field::Visit for LogText<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, "{}={:?} ", field.name(), value);
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LogCapture {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut text = format!(
            "{} {}: ",
            event.metadata().level(),
            event.metadata().target()
        );
        event.record(&mut LogText(&mut text));
        self.logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(CapturedLog {
                at: self.fabric.now(),
                text,
            });
    }
}

/// A running scenario.
pub(crate) struct Sim {
    case: String,
    seed: u64,
    plane: String,
    fabric: Arc<SimFabric>,
    nodes: BTreeMap<String, SimNode>,
    gate: Mutex<Option<ClockGate>>,
    /// Kept for the scenario so auto-advance stays inhibited. Time moves
    /// only in [`drive_paused`]. Absent without `tokio_unstable`: that
    /// build uses [`ClockGate::close`] and tokio auto-advance instead.
    #[cfg(tokio_unstable)]
    _clock_hold: AutoAdvanceHold,
    shim: Option<Shim>,
    logs: Arc<Mutex<Vec<CapturedLog>>>,
    /// Keys generated before any daemon started, not yet used by a node.
    keys: BTreeMap<String, (MachineKeypair, AgentKeypair)>,
    /// `[gossip] group_delivery` per label; the default for any other label.
    group_delivery: BTreeMap<String, crate::gossip::GroupDelivery>,
    root: tempfile::TempDir,
    // Last: the capture stays installed until every daemon has stopped.
    _log_guard: tracing::subscriber::DefaultGuard,
}

fn sim_addr(index: usize) -> Result<SocketAddr> {
    let octet = u8::try_from(index + 1).context("too many simulated nodes")?;
    Ok(SocketAddr::from(([198, 20, 0, octet], 5483)))
}

#[test]
fn sim_addrs_are_publicly_advertisable() {
    for index in [0, 1, 254] {
        let addr = sim_addr(index).expect("sim address");
        assert!(
            crate::is_publicly_advertisable(addr),
            "{addr} must be advertisable or sim nodes cannot dial each other"
        );
    }
}

/// Wait for `fut` while the clock gate is closed. Virtual time cannot
/// move, so a future that needs time stalls; a real-time watchdog turns
/// that into an INFRA error instead of a hang.
async fn gated<F: std::future::Future>(what: &str, fut: F) -> Result<F::Output> {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        std::thread::sleep(GATED_STALL_LIMIT);
        let _ = tx.send(());
    });
    tokio::select! {
        biased;
        out = fut => Ok(out),
        _ = rx => bail!("INFRA: '{what}' needed virtual time outside a named barrier"),
    }
}

/// A barrier's virtual budget ran out. Distinct from every other barrier
/// error (an INFRA stall, a failed read), so a wait whose expected outcome
/// is "never happened" accepts only this error ([`expired`]).
#[derive(Debug)]
pub(crate) struct BudgetExceeded {
    barrier: String,
    budget: Duration,
}

impl std::fmt::Display for BudgetExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "barrier '{}' exceeded its {:?} virtual budget",
            self.barrier, self.budget
        )
    }
}

impl std::error::Error for BudgetExceeded {}

/// Whether a barrier ended because its budget ran out.
pub(crate) fn expired(error: &anyhow::Error) -> bool {
    error.downcast_ref::<BudgetExceeded>().is_some()
}

/// The reads made inside one [`Sim::until`] predicate. A wait whose
/// expected outcome is "not yet" is only evidence when every read it made
/// completed and succeeded: a failed read (a broken endpoint) or a read cut
/// off by the budget (a hang) is INFRA, not "not admitted".
#[derive(Debug, Default)]
pub(crate) struct Observations {
    started: usize,
    completed: usize,
    failures: Vec<String>,
}

impl Observations {
    /// Await one read; `None` when it failed (recorded).
    pub(crate) async fn observe<T>(
        &mut self,
        read: impl std::future::Future<Output = Result<T>>,
    ) -> Option<T> {
        self.started += 1;
        let outcome = read.await;
        self.completed += 1;
        match outcome {
            Ok(value) => Some(value),
            Err(error) => {
                self.failures.push(format!("{error:#}"));
                None
            }
        }
    }

    /// Whether a read failed (the predicate should stop waiting).
    pub(crate) fn failed(&self) -> bool {
        !self.failures.is_empty()
    }

    /// INFRA unless at least one read completed, none failed and none was
    /// still running when the wait ended.
    pub(crate) fn verify(&self, what: &str) -> Result<()> {
        if let Some(first) = self.failures.first() {
            bail!(
                "INFRA: {what}: {} of {} reads failed; first: {first}",
                self.failures.len(),
                self.started
            );
        }
        ensure!(
            self.started == self.completed,
            "INFRA: {what}: a read was still running when the wait ended \
             ({} started, {} completed)",
            self.started,
            self.completed
        );
        ensure!(self.completed > 0, "INFRA: {what}: no read completed");
        Ok(())
    }
}

/// The permuted agent-id order of `labels` requested through
/// [`IDENTITY_ORDER_ENV`], if any. It must name exactly `labels`.
fn identity_order(labels: &[&str]) -> Result<Option<Vec<String>>> {
    let Ok(raw) = std::env::var(IDENTITY_ORDER_ENV) else {
        return Ok(None);
    };
    let order: Vec<String> = raw
        .split(',')
        .map(|label| label.trim().to_string())
        .collect();
    let mut wanted: Vec<&str> = order.iter().map(String::as_str).collect();
    let mut have = labels.to_vec();
    wanted.sort_unstable();
    have.sort_unstable();
    ensure!(
        wanted == have,
        "INFRA: {IDENTITY_ORDER_ENV}={raw} does not name exactly this case's nodes {labels:?}"
    );
    Ok(Some(order))
}

/// Whether this run of `case` writes a payload dump: the first run that
/// finishes (it records its digest in `<case>.first-digest`) and the first
/// run whose digest differs from it (`<case>.divergent-digest`). Later runs
/// write none, so a stress run keeps at most two dumps per case.
fn dump_this_run(dir: &std::path::Path, case: &str, digest: &str) -> bool {
    use std::io::Write as _;
    let claim = |name: String| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(name))
            .and_then(|mut file| file.write_all(digest.as_bytes()))
            .is_ok()
    };
    if claim(format!("{case}.first-digest")) {
        return true;
    }
    let first =
        std::fs::read_to_string(dir.join(format!("{case}.first-digest"))).unwrap_or_default();
    first.trim() != digest && claim(format!("{case}.divergent-digest"))
}

impl Sim {
    /// Start one daemon per label, in order, on a fresh fabric seeded by
    /// `seed`. Node 0 is every other node's bootstrap peer.
    pub(crate) async fn start(case: &str, seed: u64, labels: &[&str]) -> Result<Self> {
        let mut sim = Self::empty(case, seed, labels)?;
        for label in labels {
            sim.start_node_with(label, Provision::default()).await?;
        }
        Ok(sim)
    }

    /// A fabric, clock gate and WARN-log capture with no daemons yet.
    /// `labels` names every node the case will start: their machine and
    /// agent keys are generated here, on the test body, before any daemon
    /// runs. The test body has no spawned-task id, so keygen stays on the
    /// main-thread entropy stream. A daemon task's later `getrandom` uses
    /// that task's own stream and does not move these keys (#1245).
    pub(crate) fn empty(case: &str, seed: u64, labels: &[&str]) -> Result<Self> {
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::Layer as _;
        let fabric = SimFabric::new(seed);
        // #1357: peer-evidence Lookups run as runtime tasks here, never on
        // blocking workers that would freeze paused virtual time.
        crate::peer_evidence::set_w3h_inline_lookups(true);
        let plane = format!("w3h-{seed:x}");
        sim::register(&plane, &fabric);
        let (shim, entropy) = match Shim::detect() {
            Ok(shim) => {
                // Pull-based wall clock from this fabric's virtual origin so
                // every clock_gettime sees the exact paused now (#1245).
                shim.install_virt_time(fabric.origin());
                shim.set_wall(Duration::ZERO);
                (Some(shim), "controlled".to_string())
            }
            Err(reason) => (None, format!("uncontrolled ({reason})")),
        };
        let mut keys = BTreeMap::new();
        let mut generated = Vec::with_capacity(labels.len());
        for _ in labels {
            generated.push((MachineKeypair::generate()?, AgentKeypair::generate()?));
        }
        let order = identity_order(labels)?;
        let assigned: Vec<&str> = match &order {
            Some(order) => {
                // Lowest agent id first; `order` names who plays each rank.
                generated.sort_by_key(|pair| pair.1.agent_id().0);
                order.iter().map(String::as_str).collect()
            }
            None => labels.to_vec(),
        };
        for (label, pair) in assigned.into_iter().zip(generated) {
            if keys.insert(label.to_string(), pair).is_some() {
                bail!("node label {label} declared twice");
            }
        }
        // Every case records the actual agent-id order of its labels, so a
        // permuted run that did not take effect is visible in its trace.
        let mut ranked: Vec<(&String, [u8; 32])> = keys
            .iter()
            .map(|(label, (_, agent))| (label, agent.agent_id().0))
            .collect();
        ranked.sort_by_key(|entry| entry.1);
        let ranked: Vec<&str> = ranked.iter().map(|(label, _)| label.as_str()).collect();
        if let Some(order) = &order {
            ensure!(
                ranked == order.iter().map(String::as_str).collect::<Vec<_>>(),
                "INFRA: identity order {order:?} did not take effect (got {ranked:?})"
            );
        }
        let ranked = ranked.join("<");
        let logs = Arc::new(Mutex::new(Vec::new()));
        // Thread-local: the scenario runs on one current-thread runtime, so
        // every daemon task emits on this thread.
        let log_guard = tracing::subscriber::set_default(
            tracing_subscriber::registry().with(
                LogCapture {
                    fabric: Arc::clone(&fabric),
                    logs: Arc::clone(&logs),
                }
                .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
            ),
        );
        let sim = Self {
            case: case.to_string(),
            seed,
            plane,
            fabric,
            nodes: BTreeMap::new(),
            gate: Mutex::new(Some(shut_clock_gate())),
            #[cfg(tokio_unstable)]
            _clock_hold: AutoAdvanceHold::acquire(),
            shim,
            logs,
            keys,
            group_delivery: BTreeMap::new(),
            root: tempfile::tempdir()?,
            _log_guard: log_guard,
        };
        sim.fabric.mark(format!("case {case} entropy={entropy}"));
        sim.fabric.mark(format!(
            "identity order {ranked} (by agent id{})",
            if order.is_some() { ", permuted" } else { "" }
        ));
        Ok(sim)
    }

    /// WARN-or-worse logs captured so far whose text contains every needle.
    pub(crate) fn logs_containing(&self, needles: &[&str]) -> Vec<CapturedLog> {
        self.logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|log| needles.iter().all(|needle| log.text.contains(needle)))
            .cloned()
            .collect()
    }

    /// The pre-generated machine and agent keys of `label` (see
    /// [`Self::empty`]). Each label's keys can be taken once.
    pub(crate) fn take_keys(&mut self, label: &str) -> Result<(MachineKeypair, AgentKeypair)> {
        self.keys.remove(label).ok_or_else(|| {
            anyhow!(
                "no pre-generated keys for {label}: declare every node label to \
                 Sim::empty / Sim::start, and start each node once"
            )
        })
    }

    /// Reassign the pre-generated keys of `labels` so that their agent ids
    /// ascend in the given label order (for example A < D < E). Call it
    /// before any of these nodes starts; helpers that start a node with its
    /// own pre-generated keys (the Home owner device and certified devices)
    /// then get the ranked keys.
    pub(crate) fn rank_keys(&mut self, labels: &[&str]) -> Result<()> {
        let mut pairs = Vec::with_capacity(labels.len());
        for label in labels {
            pairs.push(self.take_keys(label)?);
        }
        pairs.sort_by_key(|pair| pair.1.agent_id().0);
        for (label, pair) in labels.iter().zip(pairs) {
            self.keys.insert((*label).to_string(), pair);
        }
        self.fabric.mark(format!(
            "case: keys reassigned so that agent ids ascend in the order {labels:?}"
        ));
        Ok(())
    }

    fn daemon_config(&self, label: &str, index: usize) -> Result<DaemonConfig> {
        let dir = self.root.path().join(label);
        let mut config = DaemonConfig {
            api_address: SocketAddr::from(([127, 0, 0, 1], 0)),
            bind_address: sim_addr(index)?,
            data_dir: dir.join("data"),
            identity_dir: Some(dir.join("identity")),
            network_id: Some(self.plane.clone()),
            bootstrap_peers: Some(if index == 0 {
                Vec::new()
            } else {
                vec![sim_addr(0)?]
            }),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..DaemonConfig::default()
        };
        config.api_watchdog.enabled = false;
        if let Some(mode) = self.group_delivery.get(label) {
            config.gossip.group_delivery = *mode;
        }
        Ok(config)
    }

    /// The delivery mode for `label`'s next start.
    pub(crate) fn set_group_delivery(&mut self, label: &str, mode: crate::gossip::GroupDelivery) {
        self.group_delivery.insert(label.to_string(), mode);
    }

    /// Write `provision` into the node's identity directory, then start its
    /// daemon. A provision without machine and agent keys gets the label's
    /// pre-generated ones. The first node started is every later node's
    /// bootstrap peer.
    pub(crate) async fn start_node_with(
        &mut self,
        label: &str,
        mut provision: Provision,
    ) -> Result<()> {
        if provision.machine_key.is_none() || provision.agent_key.is_none() {
            let (machine, agent) = self.take_keys(label)?;
            if provision.machine_key.is_none() {
                provision.machine_key = Some(crate::storage::serialize_machine_keypair(&machine)?);
            }
            if provision.agent_key.is_none() {
                provision.agent_key = Some(crate::storage::serialize_agent_keypair(&agent)?);
            }
        }
        let index = self.nodes.len();
        let config = self.daemon_config(label, index)?;
        let identity = config
            .identity_dir
            .clone()
            .context("sim nodes always have an identity dir")?;
        crate::w3h_inline::fs::create_dir_all(&identity).await?;
        for (file, bytes) in [
            ("machine.key", provision.machine_key),
            ("agent.key", provision.agent_key),
            ("user.key", provision.user_key),
            ("agent.cert", provision.agent_cert),
        ] {
            if let Some(bytes) = bytes {
                crate::storage::write_private_bytes(&identity.join(file), bytes).await?;
            }
        }
        let node = self.serve_node(label, index, config).await?;
        // Identities are part of the canonical trace: if key generation ever
        // diverges, the gate's first differing line says so.
        self.fabric.mark(format!(
            "identity {label} agent={} machine={}",
            node.agent_hex,
            hex::encode(node.peer.0)
        ));
        self.nodes.insert(label.to_string(), node);
        Ok(())
    }

    /// Serve `label`'s daemon from `config` inside a `start` barrier.
    async fn serve_node(&self, label: &str, index: usize, config: DaemonConfig) -> Result<SimNode> {
        let options = ServeOptions {
            skip_update_check: true,
            cli_no_port_mapping: true,
            cli_disable_peer_cache: true,
            self_update_enabled: false,
            ..ServeOptions::default()
        };
        let handle = self
            .within(
                &format!("start {label}"),
                START_BUDGET,
                serve_with_options(config, options),
            )
            .await??;
        let state = handle
            .test_state
            .upgrade()
            .ok_or_else(|| anyhow!("daemon {label} state dropped during start"))?;
        let peer = state
            .agent
            .network()
            .ok_or_else(|| anyhow!("daemon {label} has no network"))?
            .peer_id();
        self.fabric.label(&peer, label);
        Ok(SimNode {
            label: label.to_string(),
            index,
            router: Some(handle.test_router.clone()),
            state: Arc::downgrade(&state),
            agent: Arc::downgrade(&state.agent),
            history: state
                .agent
                .history()
                .map(|history| HistoryRelease::of(history.store())),
            token: state.api_token.clone(),
            peer,
            agent_hex: hex::encode(state.agent.agent_id().as_bytes()),
            handle: Some(handle),
        })
    }

    /// Stop `label`'s daemon. A [`RestartMode::Crash`] takes the node off
    /// the fabric first; a [`RestartMode::Graceful`] stop leaves it online
    /// while it shuts down. The daemon drains inside a `stop` barrier, then
    /// everything its next incarnation needs must be released ([`Release`];
    /// a `drain` barrier lets virtual time pass so stray tasks can finish).
    /// Anything still held is INFRA: a stopped daemon's objects could still
    /// act on its data and identity dirs while the next incarnation uses
    /// them, and a held lock fails the restart itself.
    ///
    /// Returns the trace position just after the `fault stop` mark. For a
    /// crash, the node leaves the fabric at that position: the mark and
    /// `set_online(false)` run on the test thread with no await between
    /// them, so no daemon task can write in between.
    pub(crate) async fn stop(&mut self, label: &str, mode: RestartMode) -> Result<usize> {
        let mode_name = match mode {
            RestartMode::Graceful => "graceful",
            RestartMode::Crash => "crash",
        };
        let index = self.node(label)?.index;
        let config = self.daemon_config(label, index)?;
        let (handle, peer, release) = {
            let node = self
                .nodes
                .get_mut(label)
                .ok_or_else(|| anyhow!("no simulated node {label}"))?;
            let handle = node
                .handle
                .take()
                .ok_or_else(|| anyhow!("{label} is already stopped"))?;
            node.router = None;
            let release = Release {
                state: node.state.clone(),
                agent: node.agent.clone(),
                // As the daemon resolves it (server/mod.rs, ADR-0023).
                history_db: config
                    .history
                    .db_path
                    .clone()
                    .unwrap_or_else(|| config.data_dir.join("history.db")),
                history: node.history.clone(),
                data_dir: config.data_dir.clone(),
                identity_dir: config.identity_dir.clone(),
            };
            (handle, node.peer, release)
        };
        let stop_mark = self.fabric.cut(format!("fault stop {label} {mode_name}"));
        if mode == RestartMode::Crash {
            self.fabric.set_online(&peer, false);
        }
        self.within(
            &format!("stop {label}"),
            START_BUDGET,
            handle.shutdown_and_wait(),
        )
        .await?
        .with_context(|| format!("INFRA: {label} shutdown"))?;
        let released = self
            .until(&format!("drain {label}"), DRAIN_BUDGET, async |_: &Sim| {
                release.held().is_empty()
            })
            .await;
        if let Err(error) = released {
            if expired(&error) {
                bail!(
                    "INFRA: {label}'s stopped daemon is still held after its stop: {}; a \
                     stopped daemon could still act on its data and identity dirs",
                    release.held().join("; ")
                );
            }
            return Err(error);
        }
        self.fabric.mark(format!("stopped {label}"));
        Ok(stop_mark)
    }

    /// Start a stopped daemon again on the same data and identity dirs and
    /// the same address. Its machine key persists, so its peer id must be
    /// unchanged; the fabric attaches it as the next incarnation.
    pub(crate) async fn start_again(&mut self, label: &str) -> Result<()> {
        let (index, peer, agent_hex) = {
            let node = self.node(label)?;
            ensure!(node.handle.is_none(), "{label} is still running");
            (node.index, node.peer, node.agent_hex.clone())
        };
        let config = self.daemon_config(label, index)?;
        let node = self.serve_node(label, index, config).await?;
        ensure!(
            node.peer == peer && node.agent_hex == agent_hex,
            "INFRA: {label} restarted with a different identity"
        );
        let incarnation = self
            .fabric
            .incarnation_of(&peer)
            .context("restarted node is not on the fabric")?;
        self.fabric
            .mark(format!("restarted {label} inc={incarnation}"));
        self.nodes.insert(label.to_string(), node);
        Ok(())
    }

    /// [`Self::stop`] then [`Self::start_again`].
    pub(crate) async fn restart(&mut self, label: &str, mode: RestartMode) -> Result<()> {
        self.stop(label, mode).await?;
        self.start_again(label).await
    }

    /// A node's data dir, for fixture file damage while it is stopped.
    pub(crate) fn data_dir(&self, label: &str) -> Result<std::path::PathBuf> {
        ensure!(
            self.node(label)?.handle.is_none(),
            "{label} is running; stop it before touching its files"
        );
        Ok(self.root.path().join(label).join("data"))
    }

    /// The node's address slot (its sim address is `sim_addr(index)`).
    pub(crate) fn node_index(&self, label: &str) -> Result<usize> {
        Ok(self.node(label)?.index)
    }

    /// The labels of this case's nodes.
    pub(crate) fn labels(&self) -> Vec<String> {
        self.nodes.keys().cloned().collect()
    }

    /// The node's transport peer id.
    pub(crate) fn peer(&self, label: &str) -> Result<ant_quic::PeerId> {
        Ok(self.node(label)?.peer)
    }

    fn node(&self, label: &str) -> Result<&SimNode> {
        self.nodes
            .get(label)
            .ok_or_else(|| anyhow!("no simulated node {label}"))
    }

    /// The node's agent id, hex.
    pub(crate) fn agent_hex(&self, label: &str) -> Result<String> {
        Ok(self.node(label)?.agent_hex.clone())
    }

    /// A label's agent and machine ids: from its pre-generated keys before
    /// its daemon starts ([`Self::empty`]), so a case can install fault
    /// rules about a node before it sends anything; from the node after.
    pub(crate) fn ids(
        &self,
        label: &str,
    ) -> Result<(crate::identity::AgentId, crate::identity::MachineId)> {
        if let Some((machine, agent)) = self.keys.get(label) {
            return Ok((agent.agent_id(), machine.machine_id()));
        }
        let node = self.node(label)?;
        let agent = <[u8; 32]>::try_from(hex::decode(&node.agent_hex)?.as_slice())
            .map_err(|_| anyhow!("{label}: malformed agent id"))?;
        Ok((
            crate::identity::AgentId(agent),
            crate::identity::MachineId(node.peer.0),
        ))
    }

    /// Read-only access to a running daemon's state.
    pub(crate) fn state(&self, label: &str) -> Result<Arc<AppState>> {
        self.node(label)?
            .state
            .upgrade()
            .ok_or_else(|| anyhow!("daemon {label} is not running"))
    }

    /// The fabric (faults, writes, trace).
    pub(crate) fn fabric(&self) -> &Arc<SimFabric> {
        &self.fabric
    }

    /// Run `fut` inside a named barrier. The clock gate opens, virtual time
    /// may advance up to `budget`, then the gate closes again. On the
    /// `tokio_unstable` build the advance is one millisecond per idle park.
    /// On any other build paused tokio auto-advances, and it freezes while
    /// a `spawn_blocking` task runs. The barrier, its virtual duration and
    /// outcome are recorded in the trace.
    pub(crate) async fn within<F: std::future::Future>(
        &self,
        name: &str,
        budget: Duration,
        fut: F,
    ) -> Result<F::Output> {
        let gate = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| anyhow!("nested barrier '{name}'"))?;
        let started = self.fabric.now();
        self.fabric.mark(format!("barrier '{name}' open"));
        gate.open().await;
        // Wall clock is pull-based (`install_virt_time`); no 1 ms ticker.
        let outcome = run_open_barrier(tokio::time::timeout(budget, fut)).await;
        *self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(shut_clock_gate());
        if let Some(shim) = self.shim {
            shim.set_wall(self.fabric.now());
        }
        let elapsed = self.fabric.now().saturating_sub(started);
        self.fabric.mark(format!(
            "barrier '{name}' close {} after {}us",
            if outcome.is_ok() { "done" } else { "timeout" },
            elapsed.as_micros()
        ));
        outcome.map_err(|_| {
            anyhow::Error::new(BudgetExceeded {
                barrier: name.to_string(),
                budget,
            })
        })
    }

    /// A named barrier that polls `done` every 100 virtual ms until it
    /// holds or `budget` elapses.
    pub(crate) async fn until(
        &self,
        name: &str,
        budget: Duration,
        mut done: impl AsyncFnMut(&Sim) -> bool,
    ) -> Result<()> {
        self.within(name, budget, async {
            loop {
                if done(self).await {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
    }

    /// One public-API request through the node's router, inside its own
    /// named barrier. Returns the status and the JSON body (`Null` if the
    /// body is not JSON).
    pub(crate) async fn api(
        &self,
        label: &str,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<(StatusCode, serde_json::Value)> {
        let name = format!("api {label} {method} {path}");
        let result = self
            .within(&name, API_BUDGET, self.request(label, method, path, body))
            .await??;
        self.fabric.mark(format!("{name} -> {}", result.0));
        Ok(result)
    }

    /// The same request without a barrier, for use inside [`Self::until`]
    /// predicates (which already run inside one).
    pub(crate) async fn request(
        &self,
        label: &str,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<(StatusCode, serde_json::Value)> {
        let node = self.node(label)?;
        let router = node
            .router
            .clone()
            .ok_or_else(|| anyhow!("daemon {label} is not running"))?;
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {}", node.token))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or_else(Body::empty, |json| Body::from(json.to_string())))?;
        let response = router.oneshot(request).await?;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024).await?;
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        Ok((status, json))
    }

    /// Take a node off the fabric (it keeps running, unreachable).
    pub(crate) fn set_online(&self, label: &str, online: bool) -> Result<()> {
        let peer = self.node(label)?.peer;
        self.fabric.mark(format!(
            "fault {label} {}",
            if online { "online" } else { "offline" }
        ));
        self.fabric.set_online(&peer, online);
        Ok(())
    }

    /// Wait for a future at the current, frozen virtual instant.
    pub(crate) async fn at_instant<F: std::future::Future>(
        &self,
        what: &str,
        fut: F,
    ) -> Result<F::Output> {
        gated(what, fut).await
    }

    /// Finish the case whatever its outcome, so a failed control still
    /// writes its trace: the failure is marked first, then [`Self::finish`]
    /// runs, and the scenario error (if any) wins over a teardown error.
    pub(crate) async fn conclude(self, outcome: Result<()>) -> Result<()> {
        if let Err(error) = &outcome {
            self.fabric.mark(format!("scenario failed: {error:#}"));
        }
        let finished = self.finish().await;
        outcome?;
        finished.map(|_| ())
    }

    /// Every node's KV stores, for the non-digested `<case>-<pid>.kv`
    /// diagnostics file: version, local sequence counter, served digest,
    /// and every live entry with its OR-set tag and timestamps. Read-only.
    async fn kv_probe(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        for (label, node) in &self.nodes {
            let Some(state) = node.state.upgrade() else {
                continue;
            };
            let stores = state.kv_stores.read().await;
            let mut ids: Vec<&String> = stores.keys().collect();
            ids.sort();
            for id in ids {
                let Some(handle) = stores.get(id) else {
                    continue;
                };
                let store = handle.sync.read().await;
                let _ = writeln!(
                    out,
                    "{label} store={id} version={} seq_counter={} served_digest={}",
                    store.current_version(),
                    store.seq_counter_value(),
                    hex::encode(store.served_digest())
                );
                match store.full_delta() {
                    Ok(delta) => {
                        let mut added: Vec<_> = delta.added.iter().collect();
                        added.sort_by(|a, b| a.0.cmp(b.0));
                        for (key, (entry, (peer, seq))) in added {
                            let mut metadata: Vec<_> = entry.metadata.iter().collect();
                            metadata.sort();
                            let _ = writeln!(
                                out,
                                "  {key} tag={}:{seq} created_at={} updated_at={} \
                                 content_hash={} metadata={metadata:?}",
                                hex::encode(peer.as_bytes()),
                                entry.created_at,
                                entry.updated_at,
                                hex::encode(entry.content_hash),
                            );
                        }
                        let _ = writeln!(
                            out,
                            "  delta version={} removed={} updated={}",
                            delta.version,
                            delta.removed.len(),
                            delta.updated.len()
                        );
                    }
                    Err(error) => {
                        let _ = writeln!(out, "  full_delta error: {error}");
                    }
                }
            }
        }
        out
    }

    /// Mark `teardown begins`, stop every daemon (in label order, each
    /// inside a named barrier) and verify the teardown. Then print the
    /// digest of the canonical trace up to that mark and, when
    /// `W3H_TRACE_DIR` is set, write `<case>-<pid>.trace` (the digested
    /// trace, then the teardown as a non-digested appendix),
    /// `<case>-<pid>.entropy` (per-thread draw counts) and `<case>-<pid>.kv`
    /// (every node's KV stores, read before teardown). Teardown runs on
    /// real OS threads as well as the runtime, so its timing is not part of
    /// the digest; a barrier timeout or a supervisor error still fails the
    /// run (after the trace is written).
    pub(crate) async fn finish(mut self) -> Result<String> {
        // Always clear the pull callback, even if an earlier step fails or
        // panics: a live callback must not outlive this scenario's runtime.
        struct ClearVirtOnDrop(Option<Shim>);
        impl Drop for ClearVirtOnDrop {
            fn drop(&mut self) {
                if let Some(shim) = self.0.take() {
                    shim.clear_virt_time();
                }
            }
        }
        let _clear_virt = ClearVirtOnDrop(self.shim);

        // Diagnostics only (never digested): read while the daemons run.
        let kv = match gated("kv probe", self.kv_probe()).await {
            Ok(kv) => kv,
            Err(error) => format!("kv probe failed: {error:#}\n"),
        };
        let cut = self.fabric.cut("teardown begins");
        let handles: Vec<(String, ServerHandle)> = self
            .nodes
            .values_mut()
            .filter_map(|node| {
                node.router = None;
                node.handle
                    .take()
                    .map(|handle| (node.label.clone(), handle))
            })
            .collect();
        let mut teardown_errors = Vec::new();
        for (label, handle) in handles {
            match self
                .within(
                    &format!("stop {label}"),
                    START_BUDGET,
                    handle.shutdown_and_wait(),
                )
                .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => teardown_errors.push(format!("{label}: shutdown: {error:#}")),
                Err(error) => teardown_errors.push(format!("{label}: {error:#}")),
            }
        }
        for node in self.nodes.values() {
            // A leaked holder of the daemon state is reported, not failed:
            // the supervisor already drained (`shutdown_and_wait` returned
            // Ok) and the count of stray holders is scheduling-dependent.
            if node.state.upgrade().is_some() {
                eprintln!(
                    "W3H-WARN {}: daemon state outlived its shutdown",
                    node.label
                );
            }
        }
        self.fabric.mark(if teardown_errors.is_empty() {
            "teardown verified".to_string()
        } else {
            format!("teardown failed: {}", teardown_errors.join("; "))
        });
        let trace = self.fabric.canonical_trace_until(cut);
        let digest = blake3::hash(trace.as_bytes()).to_hex().to_string();
        let entropy = if self.shim.is_some() {
            "controlled"
        } else {
            "uncontrolled"
        };
        eprintln!(
            "W3H-TRACE case={} seed={:#x} entropy={entropy} digest={digest}",
            self.case, self.seed
        );
        let stats = self.shim.map(Shim::thread_stats);
        if let Ok(dir) = std::env::var("W3H_TRACE_DIR") {
            let dir = std::path::PathBuf::from(dir);
            if std::fs::create_dir_all(&dir).is_ok() {
                let stem = format!("{}-{}", self.case, std::process::id());
                let file = format!(
                    "{trace}{TRACE_APPENDIX}\n{}",
                    self.fabric.trace_appendix(cut)
                );
                let _ = std::fs::write(dir.join(format!("{stem}.trace")), file);
                if let Some(stats) = &stats {
                    let _ = std::fs::write(dir.join(format!("{stem}.entropy")), stats);
                }
                if !kv.is_empty() {
                    let _ = std::fs::write(dir.join(format!("{stem}.kv")), &kv);
                }
                // Raw payloads (test identities only) are written only when
                // the CI gate job asks for them (nextest `w3h-gate` profile),
                // and only for the first run of a case and the first run
                // whose digest differs from it.
                if std::env::var("W3H_DUMP_PAYLOADS").as_deref() == Ok("1")
                    && dump_this_run(&dir, &self.case, &digest)
                {
                    let _ = std::fs::write(
                        dir.join(format!("{stem}.payloads")),
                        self.fabric.payload_dump(PAYLOAD_DUMP_CAP),
                    );
                }
            }
        }
        for line in stats.iter().flat_map(|stats| stats.lines()) {
            eprintln!("W3H-ENTROPY {} {line}", self.case);
        }
        if !teardown_errors.is_empty() {
            bail!("teardown failed: {}", teardown_errors.join("; "));
        }
        Ok(digest)
    }

    /// Live fabric links of a node.
    pub(crate) async fn connected_peer_count(&self, label: &str) -> usize {
        match self.state(label) {
            Ok(state) => match state.agent.network() {
                Some(network) => network.connected_peers().await.len(),
                None => 0,
            },
            Err(_) => 0,
        }
    }
}

/// Seconds, for readable budgets.
pub(crate) const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}
