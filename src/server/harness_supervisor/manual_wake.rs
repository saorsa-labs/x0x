//! Alerts for unread messages to a harness that the daemon must not wake.
//!
//! A harness enrolled with `auto_wake: false` gets no headless wake, so a
//! message that no live session reads would wait unseen. After a grace period
//! the daemon tells the owner that messages are waiting.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;

use super::{wait_for_shutdown, HarnessRegistry, LocalHarnessEntry, WakeSender};
use crate::server::rider_inbox::RiderInboxStore;
use crate::server::sse::SseEvent;

/// Event type on `GET /events` and `/ws`.
pub(in crate::server) const HARNESS_UNREAD_MANUAL_WAKE_EVENT: &str = "harness_unread_manual_wake";

/// Time a live session has to ack a message before the owner is alerted, and
/// the minimum time between two alerts for one harness.
pub(super) const MANUAL_WAKE_ALERT_GRACE: Duration = Duration::from_secs(30);

const MAX_TRACKED_ROWS_PER_HARNESS: usize = 256;

struct TrackedRow {
    row_id: u64,
    read_cursor_threshold: u64,
    sender_id: String,
    same_owner: bool,
    seen_at: tokio::time::Instant,
    alerted: bool,
}

struct TrackedHarness {
    sub_agent_id: String,
    rows: VecDeque<TrackedRow>,
    timer_running: bool,
}

/// It carries no message text: a cross-owner body is untrusted and private.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
struct UnreadAlert {
    label: String,
    unread_count: usize,
    sender_id: String,
    same_owner: bool,
}

#[derive(Clone)]
pub(super) struct ManualWakeAlerts {
    tracked: Arc<std::sync::Mutex<HashMap<String, TrackedHarness>>>,
    registry: Arc<Mutex<HarnessRegistry>>,
    rider_inbox: Arc<RiderInboxStore>,
    event_tx: tokio::sync::broadcast::Sender<SseEvent>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    grace: Duration,
}

impl ManualWakeAlerts {
    pub(super) fn new(
        registry: Arc<Mutex<HarnessRegistry>>,
        rider_inbox: Arc<RiderInboxStore>,
        event_tx: tokio::sync::broadcast::Sender<SseEvent>,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
        grace: Duration,
    ) -> Self {
        Self {
            tracked: Arc::default(),
            registry,
            rider_inbox,
            event_tx,
            shutdown_rx,
            grace,
        }
    }

    /// Track one message to `entry`, and alert the owner if it is still
    /// unread after the grace period.
    pub(super) fn record(
        &self,
        entry: &LocalHarnessEntry,
        sender: &WakeSender,
        row_id: u64,
        read_cursor_threshold: u64,
    ) {
        let start_timer = {
            let mut tracked = self.lock();
            let harness = tracked
                .entry(entry.label.clone())
                .or_insert_with(|| TrackedHarness {
                    sub_agent_id: entry.sub_agent_id.clone(),
                    rows: VecDeque::new(),
                    timer_running: false,
                });
            if harness.sub_agent_id != entry.sub_agent_id {
                harness.sub_agent_id.clone_from(&entry.sub_agent_id);
                harness.rows.clear();
            }
            if harness.rows.len() >= MAX_TRACKED_ROWS_PER_HARNESS {
                harness.rows.pop_front();
            }
            harness.rows.push_back(TrackedRow {
                row_id,
                read_cursor_threshold,
                sender_id: sender.full_id().to_string(),
                same_owner: sender.same_owner,
                seen_at: tokio::time::Instant::now(),
                alerted: false,
            });
            !std::mem::replace(&mut harness.timer_running, true)
        };
        if start_timer {
            let alerts = self.clone();
            let label = entry.label.clone();
            tokio::spawn(async move { alerts.run_timer(&label).await });
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, TrackedHarness>> {
        self.tracked.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn run_timer(&self, label: &str) {
        let mut shutdown_rx = self.shutdown_rx.clone();
        loop {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => return,
                _ = tokio::time::sleep(self.grace) => {}
            }
            let (alert, more) = self.settle(label).await;
            if let Some(alert) = alert {
                self.announce(&alert);
            }
            if !more {
                return;
            }
        }
    }

    /// Drop the messages that were read, and build the alert for those that
    /// were not. The flag says whether the timer must run again.
    async fn settle(&self, label: &str) -> (Option<UnreadAlert>, bool) {
        let enrolled_sub = {
            let registry = self.registry.lock().await;
            registry.get(label).map(|entry| entry.sub_agent_id.clone())
        };
        let Some(sub) = enrolled_sub else {
            self.lock().remove(label);
            return (None, false);
        };
        let checks: Vec<(u64, u64)> = {
            let mut tracked = self.lock();
            let Some(harness) = tracked.get(label) else {
                return (None, false);
            };
            if harness.sub_agent_id != sub {
                tracked.remove(label);
                return (None, false);
            }
            harness
                .rows
                .iter()
                .map(|row| (row.row_id, row.read_cursor_threshold))
                .collect()
        };
        let inbox = Arc::clone(&self.rider_inbox);
        let read: HashSet<u64> =
            tokio::task::spawn_blocking(move || read_rows(&inbox, &sub, &checks))
                .await
                .unwrap_or_default();

        let mut tracked = self.lock();
        let Some(harness) = tracked.get_mut(label) else {
            return (None, false);
        };
        harness.rows.retain(|row| !read.contains(&row.row_id));
        let mut due = false;
        for row in &mut harness.rows {
            if !row.alerted && row.seen_at.elapsed() >= self.grace {
                row.alerted = true;
                due = true;
            }
        }
        let alert = if due {
            let unread_count = harness.rows.iter().filter(|row| row.alerted).count();
            let newest = harness.rows.iter().rev().find(|row| row.alerted);
            newest.map(|row| UnreadAlert {
                label: label.to_string(),
                unread_count,
                sender_id: row.sender_id.clone(),
                same_owner: row.same_owner,
            })
        } else {
            None
        };
        let more = harness.rows.iter().any(|row| !row.alerted);
        harness.timer_running = more;
        if harness.rows.is_empty() {
            tracked.remove(label);
        }
        (alert, more)
    }

    /// The one place an alert leaves the daemon. A desktop notifier belongs
    /// here too.
    fn announce(&self, alert: &UnreadAlert) {
        tracing::info!(
            harness = %alert.label,
            unread_count = alert.unread_count,
            sender_id = %alert.sender_id,
            same_owner = alert.same_owner,
            "unread messages wait for a harness that has auto-wake off"
        );
        let _ = self.event_tx.send(SseEvent {
            event_type: HARNESS_UNREAD_MANUAL_WAKE_EVENT.to_string(),
            data: serde_json::to_value(alert).unwrap_or_default(),
        });
    }
}

/// Unlike the wake check, this honours unread holds: a stale DM stays unread
/// when a later ack moves the cursor past it.
fn read_rows(inbox: &RiderInboxStore, sub_agent_id: &str, rows: &[(u64, u64)]) -> HashSet<u64> {
    let cursor = inbox.get_cursor(sub_agent_id).unwrap_or(0);
    let held = inbox.unread_holds(sub_agent_id).unwrap_or_default();
    rows.iter()
        .filter(|(row_id, threshold)| {
            (cursor >= *threshold && !held.contains(row_id))
                || inbox.is_row_acked(sub_agent_id, *row_id).unwrap_or(false)
        })
        .map(|(row_id, _)| *row_id)
        .collect()
}
