//! The member's schedules: sending joins, checks and withdrawals.
//!
//! One schedule runs per group. Starting another makes the older one stop at
//! its next step, so nothing has to be aborted part-way through a send.

use super::super::*;
use super::departures::{DepartureEntry, JoinPath, Phase};
use super::machine::{self, Event};
use super::runtime::{self, lock, JoinMessage, SentWithdraw};
use super::wire::{RejoinAnswer, RejoinQuery, RejoinWant};
use crate::groups::GroupInfo;
use crate::identity::MachineId;
use std::future::Future;
use std::sync::atomic::Ordering;

/// When each message to one admin is sent, from the first.
const SEND_OFFSETS_MS: [u64; 5] = [0, 6_000, 15_000, 30_000, 60_000];
/// Gap between sends after the last offset.
const SEND_REPEAT_MS: u64 = 60_000;
/// How long an open join stays with its first admin, and with each later one.
const FIRST_ADMIN_MS: u64 = 90_000;
const LATER_ADMIN_MS: u64 = 150_000;
/// How long one checked admin has to answer before the next one is asked.
const CHECK_ANSWER_MS: u64 = 10_000;
/// How long the last `withdraw` to an admin has to be answered.
const WITHDRAW_ANSWER_MS: u64 = 15_000;
const HOUR_MS: u64 = 60 * 60 * 1_000;
/// Rounds of withdrawals that run hourly. Later ones run daily.
const HOURLY_ROUNDS: u32 = 24;

/// When the `index`-th message of a series is due.
fn send_offset_ms(index: usize) -> u64 {
    match SEND_OFFSETS_MS.get(index) {
        Some(offset) => *offset,
        None => {
            let extra = u64::try_from(index + 1 - SEND_OFFSETS_MS.len()).unwrap_or(u64::MAX);
            SEND_OFFSETS_MS[SEND_OFFSETS_MS.len() - 1]
                .saturating_add(extra.saturating_mul(SEND_REPEAT_MS))
        }
    }
}

pub(super) fn new_query_id() -> String {
    use rand::RngCore as _;
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Sleep, or return `false` once the daemon is stopping.
pub(super) async fn pause(state: &AppState, ms: u64) -> bool {
    tokio::select! {
        biased;
        () = state.shutdown_started.cancelled() => false,
        () = tokio::time::sleep(Duration::from_millis(ms)) => true,
    }
}

/// Send one direct message without waiting for it.
pub(super) fn send_dm(
    state: &Arc<AppState>,
    to: AgentId,
    machine: Option<MachineId>,
    payload: Vec<u8>,
) {
    let task_state = Arc::clone(state);
    state.spawn_detached(async move {
        #[cfg(test)]
        if task_state.rejoin.link.carry(&task_state.agent, &to, &payload) {
            return;
        }
        let sent = match machine {
            Some(machine) => task_state
                .agent
                .send_machine_addressed_dm(&to, machine, &payload)
                .await
                .map(|_| ())
                .map_err(|error| error.to_string()),
            None => task_state
                .agent
                .send_direct_with_config(&to, payload, direct_message_send_config())
                .await
                .map(|_| ())
                .map_err(|error| error.to_string()),
        };
        if let Err(error) = sent {
            tracing::debug!(to = %LogHexId::agent(&hex::encode(to.as_bytes())), %error, "rejoin message was not sent");
        }
    });
}

pub(super) fn send_query(state: &Arc<AppState>, group_id: &str, to: AgentId, query: RejoinQuery) {
    let request = query.into_request(group_id, &runtime::local_id(state));
    match serde_json::to_vec(&request) {
        Ok(payload) => send_dm(state, to, None, payload),
        Err(error) => tracing::warn!(%error, "rejoin query was not encoded"),
    }
}

/// Send an answer, to the asking device when there was a question.
pub(super) fn send_answer(
    state: &Arc<AppState>,
    group_id: &str,
    to: AgentId,
    machine: Option<MachineId>,
    answer: RejoinAnswer,
) {
    match serde_json::to_vec(&answer.into_response(group_id)) {
        Ok(payload) => send_dm(state, to, machine, payload),
        Err(error) => tracing::warn!(%error, "rejoin answer was not encoded"),
    }
}

/// Admins this node may turn to, in the order they are tried.
///
/// An invite has only its inviter. An open join starts with the admin it was
/// first sent to and continues in ascending ID order.
fn join_order(entry: &DepartureEntry, info: Option<&GroupInfo>, local: &str) -> Vec<String> {
    if let Some(JoinPath::Invite { inviter, .. }) = entry.join.as_ref().map(|join| &join.path) {
        return vec![inviter.clone()];
    }
    let mut known: Vec<String> = match info {
        Some(info) => runtime::active_admins(info),
        None => entry
            .leaves
            .last()
            .map(|leave| leave.parent_admins.clone())
            .unwrap_or_default(),
    };
    known.retain(|id| id != local);
    known.sort();
    let first = entry.admins.first().map(|admin| admin.agent_id.clone());
    if let Some(first) = &first {
        known.retain(|id| id != first);
    }
    first.into_iter().chain(known).collect()
}

/// The admin to try after `admin` refused, if any is left.
pub(super) fn next_admin(
    entry: &DepartureEntry,
    info: Option<&GroupInfo>,
    admin: &str,
    local: &str,
) -> Option<String> {
    let order = join_order(entry, info, local);
    match order.iter().position(|id| id == admin) {
        Some(at) => order.get(at + 1).cloned(),
        // It is no longer an admin, so its place in the order is lost.
        None => order.into_iter().find(|id| entry.admin(id).is_none()),
    }
}

fn begin_schedule(state: &AppState, group_id: &str) -> u64 {
    let id = state.rejoin.next_schedule.fetch_add(1, Ordering::Relaxed);
    lock(&state.rejoin.schedules).insert(group_id.to_string(), id);
    id
}

fn is_current(state: &AppState, group_id: &str, schedule: u64) -> bool {
    lock(&state.rejoin.schedules).get(group_id) == Some(&schedule)
}

/// What a schedule does after one step.
enum Next {
    Wait(u64),
    Sent,
    /// Move to another admin.
    Turn,
    Stop,
}

/// Start the join schedule. `None` keeps the current admin.
pub(super) fn start_join(state: &Arc<AppState>, group_id: &str, admin: Option<String>) {
    let schedule = begin_schedule(state, group_id);
    let task_state = Arc::clone(state);
    let group_id = group_id.to_string();
    state.spawn_detached(run_join(task_state, group_id, schedule, admin));
}

fn run_join(
    state: Arc<AppState>,
    group_id: String,
    schedule: u64,
    admin: Option<String>,
) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        let mut admin = admin;
        let mut started: Option<u64> = None;
        let mut sent = 0;
        loop {
            let now = state.rejoin.clock().mono_ms;
            let due = started.map_or(now, |at| at.saturating_add(send_offset_ms(sent)));
            if due > now {
                if !pause(&state, (due - now).min(SEND_OFFSETS_MS[1])).await {
                    return;
                }
                // A short sleep notices a finished attempt and the deadline.
                match join_step(&state, &group_id, schedule, &mut admin, false, started).await {
                    Next::Stop => return,
                    Next::Turn => (started, sent) = (None, 0),
                    Next::Sent | Next::Wait(_) => {}
                }
                continue;
            }
            match join_step(&state, &group_id, schedule, &mut admin, true, started).await {
                Next::Stop => return,
                Next::Turn => (started, sent) = (None, 0),
                Next::Sent => {
                    started.get_or_insert(now);
                    sent += 1;
                }
                Next::Wait(ms) => {
                    if !pause(&state, ms).await {
                        return;
                    }
                }
            }
        }
    })
}

async fn join_step(
    state: &Arc<AppState>,
    group_id: &str,
    schedule: u64,
    admin: &mut Option<String>,
    send: bool,
    started: Option<u64>,
) -> Next {
    let membership = group_membership_lock(state, group_id).await;
    let guard = membership.lock().await;
    let entry = match Box::pin(runtime::current_entry(state, group_id)).await {
        Ok(entry) => entry,
        Err(runtime::Failed) => return Next::Wait(SEND_OFFSETS_MS[1]),
    };
    if !is_current(state, group_id, schedule) {
        return Next::Stop;
    }
    let Some(mut entry) = entry else {
        return Next::Stop;
    };
    if !matches!(entry.phase, Phase::Joining | Phase::Seated) {
        return Next::Stop;
    }
    let needs = runtime::needs(state, &entry).await;
    if entry.acknowledged && needs.is_none() {
        return Next::Stop;
    }
    let now = state.rejoin.clock();
    if entry.deadline_ms.is_none_or(|at| now.wall_ms >= at) {
        if runtime::handle(state, group_id, &Event::Deadline)
            .await
            .is_err()
        {
            return Next::Wait(SEND_OFFSETS_MS[1]);
        }
        return Next::Stop;
    }
    let until_deadline = entry
        .deadline_ms
        .map_or(SEND_REPEAT_MS, |at| at.saturating_sub(now.wall_ms).max(1));
    let record = runtime::live_record(state, group_id).await;
    let info = record.as_ref().map(|(_, info)| info);
    let local = runtime::local_id(state);
    let order = join_order(&entry, info, &local);
    let current = admin
        .clone()
        .or_else(|| entry.addressed.clone())
        .or_else(|| entry.admins.last().map(|admin| admin.agent_id.clone()))
        .or_else(|| order.first().cloned());
    let Some(current) = current else {
        return Next::Wait(SEND_REPEAT_MS.min(until_deadline));
    };
    *admin = Some(current.clone());
    if order.len() > 1 {
        let limit = if order.first() == Some(&current) {
            FIRST_ADMIN_MS
        } else {
            LATER_ADMIN_MS
        };
        if started.is_some_and(|at| now.mono_ms.saturating_sub(at) >= limit) {
            let at = order.iter().position(|id| *id == current).unwrap_or(0);
            *admin = order.get((at + 1) % order.len()).cloned();
            return Next::Turn;
        }
    }
    if !send {
        return Next::Wait(0);
    }
    let wait = machine::join_wait_ms(&entry, &current, now);
    if wait > 0 {
        return Next::Wait(wait.min(until_deadline));
    }
    let check = entry.admins.iter().any(|admin| admin.stored.is_some());
    let Some(message) = runtime::join_message(&entry, needs, check) else {
        return if entry.phase == Phase::Joining {
            Next::Wait(SEND_REPEAT_MS.min(until_deadline))
        } else {
            Next::Stop
        };
    };
    if info.is_none() && matches!(message, JoinMessage::Invite(_)) {
        return if entry.phase == Phase::Joining {
            Next::Wait(SEND_REPEAT_MS.min(until_deadline))
        } else {
            Next::Stop
        };
    }
    let Ok(to) = parse_agent_id_hex(&current) else {
        return if entry.phase == Phase::Joining {
            Next::Wait(SEND_REPEAT_MS.min(until_deadline))
        } else {
            Next::Stop
        };
    };
    if note_sent(state, &mut entry, &current).await.is_err() {
        return Next::Wait(SEND_OFFSETS_MS[1]);
    }
    if entry.phase == Phase::Joining && matches!(message, JoinMessage::OpenJoin(_)) {
        record_pending_open_join(state, group_id, to);
    }
    let topic = info.map(|info| info.metadata_topic.clone());
    drop(guard);
    send_join(state, to, topic, message);
    Next::Sent
}

/// Record where a message is about to go. A new contact is saved, because
/// the stop rule of a withdrawal needs it after a restart.
async fn note_sent(
    state: &AppState,
    entry: &mut DepartureEntry,
    admin: &str,
) -> Result<(), runtime::Failed> {
    let known = entry.admin(admin).is_some();
    machine::note_sent(entry, admin);
    if known {
        state.rejoin.keep_unsaved(entry).await;
        return Ok(());
    }
    state.rejoin.save(entry).await
}

fn send_join(state: &Arc<AppState>, to: AgentId, topic: Option<String>, message: JoinMessage) {
    match message {
        JoinMessage::OpenJoin(payload) => send_dm(state, to, None, payload),
        JoinMessage::Invite(event) => {
            let to_hex = hex::encode(to.as_bytes());
            if let Some(direct) =
                named_group_event_delivery_future(state, &to_hex, &event, "rejoin")
            {
                state.spawn_detached(direct);
            }
            let Some(topic) = topic else { return };
            let task_state = Arc::clone(state);
            state.spawn_detached(async move {
                publish_named_group_metadata_event(&task_state, &topic, &event).await;
            });
        }
    }
}

/// Send one join with `check` set to an admin that answered in this attempt,
/// and to the next such admin if it stays silent.
pub(super) fn start_check(state: &Arc<AppState>, group_id: &str) {
    let schedule = begin_schedule(state, group_id);
    let task_state = Arc::clone(state);
    let group_id = group_id.to_string();
    let run: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
        let mut asked: HashSet<String> = HashSet::new();
        loop {
            let seen = answers_seen(&task_state, &group_id);
            match check_step(&task_state, &group_id, schedule, &mut asked).await {
                Next::Stop | Next::Turn => return,
                Next::Wait(ms) => {
                    if !pause(&task_state, ms).await {
                        return;
                    }
                }
                Next::Sent => {
                    if !pause(&task_state, CHECK_ANSWER_MS).await
                        || answers_seen(&task_state, &group_id) != seen
                    {
                        return;
                    }
                }
            }
        }
    });
    state.spawn_detached(run);
}

fn answers_seen(state: &AppState, group_id: &str) -> u64 {
    lock(&state.rejoin.answers_seen)
        .get(group_id)
        .copied()
        .unwrap_or(0)
}

async fn check_step(
    state: &Arc<AppState>,
    group_id: &str,
    schedule: u64,
    asked: &mut HashSet<String>,
) -> Next {
    let membership = group_membership_lock(state, group_id).await;
    let guard = membership.lock().await;
    let Ok(Some(mut entry)) = Box::pin(runtime::current_entry(state, group_id))
        .await
        .map(|entry| entry.filter(|entry| entry.phase == Phase::Seated))
    else {
        return Next::Stop;
    };
    if !is_current(state, group_id, schedule) {
        return Next::Stop;
    }
    let next = entry
        .admins
        .iter()
        .find(|admin| admin.answered && !asked.contains(&admin.agent_id))
        .map(|admin| admin.agent_id.clone());
    let Some(admin) = next else {
        return Next::Stop;
    };
    let wait = machine::join_wait_ms(&entry, &admin, state.rejoin.clock());
    if wait > 0 {
        return Next::Wait(wait);
    }
    let needs = runtime::needs(state, &entry).await;
    let (Some(message), Ok(to)) = (
        runtime::join_message(&entry, needs, true),
        parse_agent_id_hex(&admin),
    ) else {
        return Next::Stop;
    };
    if note_sent(state, &mut entry, &admin).await.is_err() {
        return Next::Stop;
    }
    let topic = runtime::live_record(state, group_id)
        .await
        .map(|(_, info)| info.metadata_topic);
    drop(guard);
    asked.insert(admin);
    send_join(state, to, topic, message);
    Next::Sent
}

/// Admins to ask for removal: those that got a go-ahead first, newest first.
fn withdraw_order(entry: &DepartureEntry, last_roster: &[String], local: &str) -> Vec<String> {
    let mut order: Vec<String> = Vec::new();
    let last_go = entry
        .last_go
        .iter()
        .map(|go| go.admin.clone())
        .filter(|id| entry.admin(id).is_some_and(|admin| admin.go));
    let went = entry
        .admins
        .iter()
        .rev()
        .filter(|admin| admin.go)
        .map(|admin| admin.agent_id.clone());
    let at_leave = entry
        .leaves
        .last()
        .map(|leave| leave.parent_admins.clone())
        .unwrap_or_default();
    let contacted = entry.admins.iter().map(|admin| admin.agent_id.clone());
    for id in last_go
        .chain(went)
        .chain(last_roster.iter().cloned())
        .chain(at_leave)
        .chain(contacted)
    {
        let done = entry.admin(&id).is_some_and(|admin| admin.removed);
        if id != local && !done && !order.contains(&id) {
            order.push(id);
        }
    }
    order
}

pub(super) fn start_withdrawal(state: &Arc<AppState>, group_id: &str) {
    let schedule = begin_schedule(state, group_id);
    let task_state = Arc::clone(state);
    let group_id = group_id.to_string();
    let run: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
        let mut round: u32 = 0;
        while withdraw_round(&task_state, &group_id, schedule).await {
            round = round.saturating_add(1);
            let gap = if round <= HOURLY_ROUNDS {
                HOUR_MS
            } else {
                24 * HOUR_MS
            };
            if !pause(&task_state, gap).await {
                return;
            }
        }
    });
    state.spawn_detached(run);
}

/// Ask each known admin in turn. Returns `false` once the schedule is over.
async fn withdraw_round(state: &Arc<AppState>, group_id: &str, schedule: u64) -> bool {
    let local = runtime::local_id(state);
    let order = {
        let membership = group_membership_lock(state, group_id).await;
        let _guard = membership.lock().await;
        if !is_current(state, group_id, schedule) {
            return false;
        }
        let expiry = Event::Expiry { holds_key: true };
        if runtime::handle(state, group_id, &expiry).await.is_err() {
            return true;
        }
        let Some(entry) = state.rejoin.entry(group_id).await else {
            return false;
        };
        withdraw_order(&entry, &state.rejoin.last_admins(group_id), &local)
    };
    for admin in order {
        let mut sent = 0;
        let mut started = None;
        while sent < SEND_OFFSETS_MS.len() {
            let now = state.rejoin.clock().mono_ms;
            let due = started.map_or(now, |at: u64| at.saturating_add(SEND_OFFSETS_MS[sent]));
            if due > now && !pause(state, due - now).await {
                return false;
            }
            match withdraw_step(state, group_id, schedule, &admin).await {
                Next::Stop => return false,
                Next::Turn => break,
                Next::Wait(ms) => {
                    if !pause(state, ms).await {
                        return false;
                    }
                }
                Next::Sent => {
                    started.get_or_insert(state.rejoin.clock().mono_ms);
                    sent += 1;
                }
            }
        }
        if sent == SEND_OFFSETS_MS.len() && !pause(state, WITHDRAW_ANSWER_MS).await {
            return false;
        }
    }
    true
}

async fn withdraw_step(state: &Arc<AppState>, group_id: &str, schedule: u64, admin: &str) -> Next {
    let membership = group_membership_lock(state, group_id).await;
    let guard = membership.lock().await;
    let mut entry = match Box::pin(runtime::current_entry(state, group_id)).await {
        Ok(Some(entry)) if entry.phase == Phase::Withdrawing => entry,
        Ok(_) => return Next::Stop,
        Err(runtime::Failed) => return Next::Wait(SEND_OFFSETS_MS[1]),
    };
    if !is_current(state, group_id, schedule) {
        return Next::Stop;
    }
    if entry.admin(admin).is_some_and(|record| record.removed) {
        return Next::Turn;
    }
    let wait = machine::withdraw_wait_ms(&entry, admin, state.rejoin.clock());
    if wait > 0 {
        return Next::Wait(wait);
    }
    let Ok(to) = parse_agent_id_hex(admin) else {
        return Next::Turn;
    };
    if note_sent(state, &mut entry, admin).await.is_err() {
        return Next::Wait(SEND_OFFSETS_MS[1]);
    }
    let query_id = new_query_id();
    {
        let mut withdraws = lock(&state.rejoin.withdraws);
        withdraws.retain(|_, sent| sent.group_id != group_id || sent.seq == entry.last_seq);
        withdraws.insert(
            query_id.clone(),
            SentWithdraw {
                group_id: group_id.to_string(),
                admin: admin.to_string(),
                seq: entry.last_seq,
            },
        );
    }
    let query = RejoinQuery {
        query_id,
        member_agent_id: runtime::local_id(state),
        want: RejoinWant::Withdraw {
            seq: entry.last_seq,
            min_revision: entry.last_seat_revision,
            leave: entry
                .leave_to_send()
                .map(|leave| Box::new(leave.event().clone())),
        },
    };
    drop(guard);
    send_query(state, group_id, to, query);
    Next::Sent
}

/// Resume saved departures after a start, then look at each one every hour.
pub(in crate::server) async fn run_maintenance(state: Arc<AppState>) {
    runtime::resume_all(&state).await;
    while pause(&state, HOUR_MS).await {
        maintain(&state).await;
    }
}

/// Retire finished entries and check the others.
pub(in crate::server) async fn maintain(state: &Arc<AppState>) {
    for id in state.rejoin.group_ids().await {
        let membership = group_membership_lock(state, &id).await;
        let _guard = membership.lock().await;
        let Ok(Some(entry)) = Box::pin(runtime::current_entry(state, &id)).await else {
            continue;
        };
        let expiry = Event::Expiry {
            holds_key: runtime::holds_key(state, &entry).await,
        };
        if runtime::handle(state, &id, &expiry).await.is_err() {
            continue;
        }
        let Some(entry) = state.rejoin.entry(&id).await else {
            continue;
        };
        let now = state.rejoin.clock();
        let scheduled = entry.deadline_ms.is_some_and(|at| now.wall_ms < at)
            && !(entry.acknowledged && runtime::holds_key(state, &entry).await);
        if entry.phase == Phase::Seated && !scheduled {
            start_check(state, &id);
        }
    }
}
