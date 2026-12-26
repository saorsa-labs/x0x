//! Daemon wiring of [`x0x::connect_requests`]: the persistent queue, the two DM
//! routes, the owed replies and the periodic sweep.

use std::sync::Arc;
use std::time::Duration;

use crate::connect_requests::{
    ConnectAcceptOutcome, ConnectError, ConnectRequestQueue, ConnectRequests,
    CONNECT_REQUESTS_DB_FILE,
};
use crate::dm_inbox::DmTypedPayload;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use super::routes;
use super::{AppState, DaemonConfig};

const REPLY_INTERVAL: Duration = Duration::from_secs(60);
const SWEEP_INTERVAL: Duration = Duration::from_secs(600);

/// Opens `connect_requests.db` and installs it on `agent`.
pub(super) fn install(agent: &crate::Agent, config: &DaemonConfig) -> anyhow::Result<()> {
    let queue = ConnectRequestQueue::open(
        &config.data_dir.join(CONNECT_REQUESTS_DB_FILE),
        config.accept_unverified_connect_requests,
        crate::dm::now_unix_ms() / 1_000,
    )
    .map_err(|e| anyhow::anyhow!("failed to open the contact-request store: {e}"))?;
    agent.set_connect_requests(Arc::new(ConnectRequests::new(queue)));
    Ok(())
}

/// Starts the background tasks. Each ends at shutdown.
pub(super) fn spawn(
    state: &Arc<AppState>,
    knocks: mpsc::Receiver<DmTypedPayload>,
    accepts: mpsc::Receiver<DmTypedPayload>,
) -> [(&'static str, JoinHandle<()>); 4] {
    [
        (
            "connect_request_listener",
            tokio::spawn(run_knocks(Arc::clone(state), knocks)),
        ),
        (
            "connect_accept_listener",
            tokio::spawn(run_accepts(Arc::clone(state), accepts)),
        ),
        (
            "connect_reply_sender",
            tokio::spawn(run_replies(Arc::clone(state))),
        ),
        (
            "connect_request_sweeper",
            tokio::spawn(run_sweeper(Arc::clone(state))),
        ),
    ]
}

async fn next(state: &AppState, rx: &mut mpsc::Receiver<DmTypedPayload>) -> Option<DmTypedPayload> {
    tokio::select! {
        biased;
        () = state.shutdown_started.cancelled() => None,
        typed = rx.recv() => typed,
    }
}

async fn run_knocks(state: Arc<AppState>, mut rx: mpsc::Receiver<DmTypedPayload>) {
    while let Some(typed) = next(&state, &mut rx).await {
        let outcome = state.agent.handle_connect_request_delivery(typed).await;
        tracing::debug!(?outcome, "contact request handled");
    }
}

async fn run_accepts(state: Arc<AppState>, mut rx: mpsc::Receiver<DmTypedPayload>) {
    while let Some(typed) = next(&state, &mut rx).await {
        match state.agent.handle_connect_accept_delivery(typed).await {
            Ok(ConnectAcceptOutcome::Connected(agent)) => {
                routes::contacts::sync_contact_relationship(&state, agent).await;
                routes::direct::release_queued_dms_for_dm_allow(&state, agent).await;
            }
            Ok(ConnectAcceptOutcome::AlreadyUsed) => {}
            Err(error) => tracing::debug!(%error, "contact-request accept dropped"),
        }
    }
}

async fn run_replies(state: Arc<AppState>) {
    let Ok(service) = state.agent.connect_requests() else {
        return;
    };
    let mut interval = tokio::time::interval(REPLY_INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = state.shutdown_started.cancelled() => return,
            () = service.reply_due() => {}
            _ = interval.tick() => {}
        }
        if let Err(error) = send_replies(&state).await {
            tracing::warn!(%error, "cannot send contact-request accepts");
        }
    }
}

async fn send_replies(state: &Arc<AppState>) -> anyhow::Result<()> {
    if !state.agent.has_due_connect_replies().await? {
        return Ok(());
    }
    let mut card = routes::identity::build_base_card(state, None, false, false).await;
    let link = routes::identity::finish_signed_card(state, &mut card, false, true).await?;
    tokio::select! {
        biased;
        () = state.shutdown_started.cancelled() => {}
        sent = state.agent.send_owed_connect_replies(&link) => {
            sent?;
        }
    }
    Ok(())
}

async fn run_sweeper(state: Arc<AppState>) {
    let mut interval = tokio::time::interval(SWEEP_INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = state.shutdown_started.cancelled() => return,
            _ = interval.tick() => {}
        }
        match state.agent.sweep_connect_requests().await {
            Ok(()) => {}
            Err(ConnectError::NotInstalled) => return,
            Err(error) => tracing::warn!(%error, "cannot sweep the contact requests"),
        }
    }
}
