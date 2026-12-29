//! Retention reaper (ADR-0023 §6) — the `discovery_cache_reaper` pattern:
//! a periodic tokio task, shutdown-race-guarded start, abort on shutdown.
//! The synchronous `Store::retain` runs under `spawn_blocking`.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::policy::HistoryPolicy;
use super::store::{RetentionPolicy, Store};
use super::writer::HistoryCounters;

/// Interval between retention passes.
pub const HISTORY_REAPER_INTERVAL_SECS: u64 = 300;

/// Spawn the reaper loop. The returned handle is aborted at shutdown by
/// [`super::HistoryService::shutdown`].
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn(
    store: Arc<Store>,
    policy: RetentionPolicy,
    age_limits: super::AgeLimits,
    rules: Arc<HistoryPolicy>,
    counters: Arc<HistoryCounters>,
    interval_secs: u64,
    pins: Arc<super::QuarantinePinSlot>,
    reader_presence: Arc<super::ReaderPresenceSlot>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let interval = std::time::Duration::from_secs(interval_secs.max(1));
        let mut last_effective_age_days = None;
        loop {
            tokio::time::sleep(interval).await;
            run_pass(
                &store,
                &policy,
                age_limits,
                &rules,
                &counters,
                &pins,
                &reader_presence,
                &mut last_effective_age_days,
            )
            .await;
        }
    })
}

/// Run a single retention pass, resolving reader presence and quarantine pins
/// once before entering `spawn_blocking`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_pass(
    store: &Arc<Store>,
    base_policy: &RetentionPolicy,
    age_limits: super::AgeLimits,
    rules: &Arc<HistoryPolicy>,
    counters: &HistoryCounters,
    pins: &super::QuarantinePinSlot,
    reader_presence: &super::ReaderPresenceSlot,
    last_effective_age_days: &mut Option<u64>,
) {
    let readers_present = reader_presence.readers_present();
    let effective_age_days = age_limits.effective(readers_present);
    if let Some(previous_max_age_days) = *last_effective_age_days {
        if previous_max_age_days != effective_age_days {
            tracing::info!(
                previous_max_age_days,
                effective_max_age_days = effective_age_days,
                readers_present,
                "[history] effective retention age bound changed"
            );
        }
    }
    *last_effective_age_days = Some(effective_age_days);

    let mut policy = base_policy.clone();
    policy.max_age_days = effective_age_days;

    // ADR-0068 D1: the pinned set is derived live from the marker state, once
    // per pass and BEFORE the blocking retain — so the async read the source
    // takes is never held across `spawn_blocking`, and a marker installed
    // mid-pass is honoured by the next pass (accepted residual: <= one interval).
    let pinned = pins.pinned().await;
    counters
        .quarantine_pinned_scopes
        .store(pinned.len() as u64, Ordering::Relaxed);

    let store = Arc::clone(store);
    let rules = Arc::clone(rules);
    let result =
        crate::history::run_blocking(move || store.retain_with_rules(&policy, &rules, &pinned))
            .await;
    match result {
        Ok(Ok(outcome)) => {
            if outcome.pinned_evicted > 0 {
                counters
                    .quarantine_pinned_evictions
                    .fetch_add(outcome.pinned_evicted, Ordering::Relaxed);
                tracing::warn!(
                    pinned_evicted = outcome.pinned_evicted,
                    pinned_scopes = outcome.pinned_scopes,
                    "[history] a fork-quarantined scope exceeded its pinned ceiling and \
                     shed its OWN oldest rows (ADR-0068 D1)"
                );
            }
            let evicted = outcome.evicted;
            if evicted > 0 {
                counters
                    .reaper_evicted_total
                    .fetch_add(evicted, Ordering::Relaxed);
                tracing::debug!(evicted, "[history] retention pass evicted rows");
            }
        }
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "[history] retention pass failed");
        }
        Err(e) => {
            tracing::warn!(error = %e, "[history] retention task join failed");
        }
    }
}
