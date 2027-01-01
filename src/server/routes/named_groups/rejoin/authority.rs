//! The admin's side of a rejoin: joins with a statement, withdrawals, and
//! hold-and-ask for a displaced leave.
//!
//! Nothing here seals under a lock that is held across a question. Each
//! decision is made again under the membership lock before anything changes.

use super::super::*;
use super::driver::{self, new_query_id, pause};
use super::runtime::{self, holds_group_key, live_record, local_id, lock, Asker};
use super::wire::{
    self_leave_commit, GoAheadAction, JoinRejoin, RejoinAnswer, RejoinNeeds, RejoinQuery,
    RejoinReply, RejoinWant,
};
use crate::groups::displaced_self_leave::{
    can_commit_displaced_self_leave_followup, within_displaced_self_leave_age_bound,
};
use crate::groups::rejoin::admin::{
    accepts_withdraw, decide_join, decide_removal, seat_ending, CatchUpCheck, JoinDecision,
    RemovalAction, SeatEnding, WithdrawFence,
};
use crate::groups::rejoin::hold::{Basis, Hold, HoldAction, HoldEvent};
use crate::groups::rejoin::{commit_digest, Clock, RejoinStatementV1};
use crate::groups::{GroupInfo, GroupRole};
use crate::identity::MachineId;
use std::future::Future;
use std::sync::Mutex as StdMutex;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// How long an admin may act on a `go`, from sending the question.
const GO_AHEAD_MS: u64 = 5_000;
/// How long a catch-up check waits for the other admins.
const CATCH_UP_MS: u64 = 6_000;
const MAX_ASKED_ADMINS: usize = 8;
const HOLD_TICK_MS: u64 = 250;
const ENDED_OFFSETS_MS: [u64; 5] = [0, 6_000, 15_000, 30_000, 60_000];
/// Admissions, withdrawals and holds in progress, each.
const MAX_IN_PROGRESS: usize = 64;

/// Shortest gap between two answers to one agent about one group.
const ANSWER_GAP_MS: u64 = 2_000;
const ANSWER_WINDOW_MS: u64 = 60 * 60 * 1_000;
/// Answers in one window to an agent that is not an active member.
const ANSWERS_TO_OUTSIDER: usize = 60;

type GroupAgent = (String, String);

/// Answers sent recently, per group and agent.
#[derive(Debug, Default)]
pub(super) struct AnswerBudget {
    sent: HashMap<GroupAgent, Vec<(u64, bool)>>,
    /// `status` answers inside the gap, by the member and leave they are about.
    status: HashMap<GroupAgent, HashMap<(String, String), u64>>,
}

impl AnswerBudget {
    /// True if an answer may go out now. `counted` answers also use up the
    /// hourly limit.
    pub(super) fn allows(&self, group_id: &str, agent: &str, counted: bool, now: u64) -> bool {
        let Some(sent) = self.sent.get(&(group_id.to_string(), agent.to_string())) else {
            return true;
        };
        let spaced = sent
            .last()
            .is_none_or(|(at, _)| now.saturating_sub(*at) >= ANSWER_GAP_MS);
        let used = sent
            .iter()
            .filter(|(at, counted)| *counted && now.saturating_sub(*at) < ANSWER_WINDOW_MS)
            .count();
        spaced && (!counted || used < ANSWERS_TO_OUTSIDER)
    }

    /// Use one answer if it may go out now.
    fn take(&mut self, group_id: &str, agent: &str, counted: bool, now: u64) -> bool {
        let allowed = self.allows(group_id, agent, counted, now);
        if allowed {
            self.note(group_id, agent, counted, now);
        }
        allowed
    }

    /// True if a `status` answer may go out now. An admin can hold the leaves
    /// of several members at once and asks about all of them on one schedule,
    /// so each leave has its own gap.
    pub(super) fn allows_status(
        &self,
        group_id: &str,
        agent: &str,
        member: &str,
        leave_digest: &str,
        now: u64,
    ) -> bool {
        let Some(recent) = self.status.get(&(group_id.to_string(), agent.to_string())) else {
            return true;
        };
        let live = |at: &u64| now.saturating_sub(*at) < ANSWER_GAP_MS;
        !recent
            .get(&(member.to_string(), leave_digest.to_string()))
            .is_some_and(live)
            && recent.values().filter(|at| live(at)).count() < MAX_IN_PROGRESS
    }

    pub(super) fn note_status(
        &mut self,
        group_id: &str,
        agent: &str,
        member: &str,
        leave_digest: &str,
        now: u64,
    ) {
        self.status.retain(|_, recent| {
            recent.retain(|_, at| now.saturating_sub(*at) < ANSWER_GAP_MS);
            !recent.is_empty()
        });
        self.status
            .entry((group_id.to_string(), agent.to_string()))
            .or_default()
            .insert((member.to_string(), leave_digest.to_string()), now);
    }

    pub(super) fn note(&mut self, group_id: &str, agent: &str, counted: bool, now: u64) {
        self.sent.retain(|_, sent| {
            sent.retain(|(at, _)| now.saturating_sub(*at) < ANSWER_WINDOW_MS);
            !sent.is_empty()
        });
        self.sent
            .entry((group_id.to_string(), agent.to_string()))
            .or_default()
            .push((now, counted));
    }
}

/// A question this node asked and still listens for.
struct Question {
    group_id: String,
    member: String,
    replies: mpsc::UnboundedSender<(String, RejoinReply)>,
}

/// The head another admin reported in a catch-up response.
#[derive(Debug, Clone)]
struct HeadReport {
    from: String,
    hash: Option<String>,
    revision: Option<u64>,
    /// More pages follow, so the local head is still moving.
    truncated: bool,
}

struct HeadWaiter {
    group_id: String,
    reports: mpsc::UnboundedSender<HeadReport>,
}

/// `rejoin_query` messages in progress, in total and from one agent. An admin
/// asks about each of its holds at once.
const MAX_QUERIES: usize = 4 * MAX_IN_PROGRESS;
const MAX_QUERIES_FROM_ONE: usize = MAX_IN_PROGRESS;

/// Room for one `rejoin_query`. Catch-up pages have their own slots: a lost
/// question reads as silence, and silence can remove a member.
pub(in crate::server) struct QuerySlot {
    state: Arc<AppState>,
    sender: AgentId,
}

impl QuerySlot {
    pub(in crate::server) fn take(state: &Arc<AppState>, sender: AgentId) -> Option<Self> {
        let mut running = lock(&state.rejoin.authority.queries);
        let from_sender = running.get(&sender).copied().unwrap_or(0);
        if from_sender >= MAX_QUERIES_FROM_ONE || running.values().sum::<usize>() >= MAX_QUERIES {
            return None;
        }
        running.insert(sender, from_sender + 1);
        drop(running);
        Some(Self {
            state: Arc::clone(state),
            sender,
        })
    }
}

impl Drop for QuerySlot {
    fn drop(&mut self) {
        let mut running = lock(&self.state.rejoin.authority.queries);
        if let Some(count) = running.get_mut(&self.sender) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                running.remove(&self.sender);
            }
        }
    }
}

struct Admission {
    id: u64,
    seq: u64,
    cancel: CancellationToken,
}

#[cfg(test)]
type GateJoinHook = Box<dyn FnOnce(&mut GroupInfo) + Send>;

#[derive(Default)]
pub(super) struct AuthorityState {
    fence: StdMutex<WithdrawFence>,
    questions: StdMutex<HashMap<String, Question>>,
    heads: StdMutex<HashMap<u64, HeadWaiter>>,
    admissions: StdMutex<HashMap<GroupAgent, Admission>>,
    withdrawals: StdMutex<HashSet<GroupAgent>>,
    holds: StdMutex<HashSet<GroupAgent>>,
    queries: StdMutex<HashMap<AgentId, usize>>,
    pub(super) answers: StdMutex<AnswerBudget>,
    next_id: AtomicU64,
    #[cfg(test)]
    gate_join_hook: StdMutex<Option<GateJoinHook>>,
    #[cfg(test)]
    admit_lock_waiters: std::sync::atomic::AtomicUsize,
}

impl AuthorityState {
    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn on_next_gate_join_ordinary(
        &self,
        hook: impl FnOnce(&mut GroupInfo) + Send + 'static,
    ) {
        *lock(&self.gate_join_hook) = Some(Box::new(hook));
    }

    #[cfg(test)]
    pub(super) fn admit_lock_waiters(&self) -> usize {
        self.admit_lock_waiters.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(super) fn highest_withdraw_seq(
        &self,
        group_id: &str,
        member: &str,
        now_mono_ms: u64,
    ) -> Option<u64> {
        lock(&self.fence).highest(group_id, member, now_mono_ms)
    }
}

#[cfg(test)]
pub(in crate::server) struct AdmitLockWaitGuard {
    state: Arc<AppState>,
}

#[cfg(test)]
impl Drop for AdmitLockWaitGuard {
    fn drop(&mut self) {
        self.state
            .rejoin
            .authority
            .admit_lock_waiters
            .fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
pub(in crate::server) fn note_admit_lock_wait(state: &Arc<AppState>) -> Option<AdmitLockWaitGuard> {
    ADMIT_PERMIT.try_with(|_| ()).ok()?;
    state
        .rejoin
        .authority
        .admit_lock_waiters
        .fetch_add(1, Ordering::SeqCst);
    Some(AdmitLockWaitGuard {
        state: Arc::clone(state),
    })
}

/// Holds one key of a set for as long as its task runs.
struct Slot<'a> {
    set: &'a StdMutex<HashSet<GroupAgent>>,
    key: GroupAgent,
}

impl<'a> Slot<'a> {
    fn take(set: &'a StdMutex<HashSet<GroupAgent>>, key: GroupAgent) -> Option<Self> {
        let mut held = lock(set);
        if held.len() >= MAX_IN_PROGRESS || !held.insert(key.clone()) {
            return None;
        }
        drop(held);
        Some(Self { set, key })
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        lock(self.set).remove(&self.key);
    }
}

/// Permission to run ordinary admission once, from a live `go`.
#[derive(Debug, Clone)]
struct AdmitPermit {
    group_id: String,
    member: String,
    seq: u64,
    ended_by: Option<String>,
    expires_mono_ms: u64,
    cancel: CancellationToken,
}

/// Permission to apply one carried leave, from a live `go` or `left`.
#[derive(Debug, Clone)]
struct LeavePermit {
    leave_digest: String,
    expires_mono_ms: u64,
    /// The displaced leave that a hold is about, if a hold asked.
    held: Option<HeldLeave>,
}

#[derive(Debug, Clone)]
struct HeldLeave {
    digest: String,
    committed_at: u64,
}

impl LeavePermit {
    /// The caller holds the membership lock.
    fn is_live(&self, info: &GroupInfo, member: &str, now: Clock) -> bool {
        now.mono_ms <= self.expires_mono_ms
            && self.held.as_ref().is_none_or(|held| {
                within_displaced_self_leave_age_bound(held.committed_at, now.wall_ms)
                    && !info.rejoin_covers_leave(member, &held.digest, now.wall_ms)
            })
    }
}

tokio::task_local! {
    static ADMIT_PERMIT: AdmitPermit;
    static LEAVE_PERMIT: LeavePermit;
}

/// The last check before a self-leave applies, under the membership lock. A
/// leave that its own member sent has no permit and is not limited.
pub(in crate::server) fn leave_may_apply(
    state: &AppState,
    info: &GroupInfo,
    member: &str,
    commit: &crate::groups::GroupStateCommit,
) -> bool {
    LEAVE_PERMIT
        .try_with(|permit| {
            permit.leave_digest != commit_digest(commit)
                || permit.is_live(info, member, state.rejoin.clock())
        })
        .unwrap_or(true)
}

fn is_local_admin(state: &AppState, info: &GroupInfo) -> bool {
    info.caller_role(&local_id(state))
        .is_some_and(|role| role.at_least(GroupRole::Admin))
}

/// The active admins to ask about `member`.
fn other_admins(state: &AppState, info: &GroupInfo, member: &str) -> Vec<String> {
    let local = local_id(state);
    let mut admins = runtime::active_admins(info);
    admins.retain(|id| *id != local && id != member);
    admins.truncate(MAX_ASKED_ADMINS);
    admins
}

// ------------------------------------------------------------ the catch-up check

/// Reports the head of one catch-up response when dropped, which is after its
/// page has been applied.
pub(in crate::server) struct HeadReporter {
    state: Arc<AppState>,
    group_id: String,
    report: HeadReport,
}

impl HeadReporter {
    pub(in crate::server) fn new(
        state: &Arc<AppState>,
        sender_hex: &str,
        stable_group_id: &str,
        hash: Option<String>,
        revision: Option<u64>,
        truncated: bool,
    ) -> Self {
        Self {
            state: Arc::clone(state),
            group_id: stable_group_id.to_string(),
            report: HeadReport {
                from: sender_hex.to_string(),
                hash,
                revision,
                truncated,
            },
        }
    }
}

impl Drop for HeadReporter {
    fn drop(&mut self) {
        for waiter in lock(&self.state.rejoin.authority.heads).values() {
            if waiter.group_id == self.group_id {
                let _ = waiter.reports.send(self.report.clone());
            }
        }
    }
}

/// True if a reported head shows a commit this node lacks.
fn blocks_seal(info: &GroupInfo, report: &HeadReport) -> bool {
    let Some(hash) = report.hash.as_deref().filter(|hash| !hash.is_empty()) else {
        return false;
    };
    if hash == info.state_hash {
        return false;
    }
    match report.revision {
        Some(revision) => revision >= info.state_revision,
        None => !info
            .commit_log
            .iter()
            .any(|link| link.commit.state_hash == hash),
    }
}

/// Listens for reported heads until dropped, also when the check is cancelled.
struct WaitingForHeads<'a> {
    state: &'a AppState,
    id: u64,
}

impl<'a> WaitingForHeads<'a> {
    fn listen(
        state: &'a AppState,
        stable_group_id: &str,
    ) -> (Self, mpsc::UnboundedReceiver<HeadReport>) {
        let (reports, received) = mpsc::unbounded_channel();
        let id = state.rejoin.authority.next_id();
        lock(&state.rejoin.authority.heads).insert(
            id,
            HeadWaiter {
                group_id: stable_group_id.to_string(),
                reports,
            },
        );
        (Self { state, id }, received)
    }
}

impl Drop for WaitingForHeads<'_> {
    fn drop(&mut self) {
        lock(&self.state.rejoin.authority.heads).remove(&self.id);
    }
}

/// Tracks catch-up head reports from asked admins during one [`catch_up_check`].
///
/// Delayed older reports must never overwrite a higher-revision or truncated
/// report from the same peer, and every distinct head reported by a peer stays
/// checked against the final local state.
struct HeadCheckTracker {
    peers: HashSet<String>,
    latest: HashMap<String, HeadReport>,
    seen: Vec<HeadReport>,
}

impl HeadCheckTracker {
    fn new(peers: impl IntoIterator<Item = String>) -> Self {
        Self {
            peers: peers.into_iter().collect(),
            latest: HashMap::new(),
            seen: Vec::new(),
        }
    }

    fn record(&mut self, report: HeadReport) {
        if !self.peers.contains(&report.from) {
            return;
        }
        let duplicate = self.seen.iter().any(|existing| {
            existing.from == report.from
                && existing.hash == report.hash
                && existing.revision == report.revision
        });
        if !duplicate {
            self.seen.push(report.clone());
        }
        match self.latest.get_mut(&report.from) {
            None => {
                self.latest.insert(report.from.clone(), report);
            }
            Some(current) => {
                if Self::replaces_latest(current, &report) {
                    *current = report;
                }
            }
        }
    }

    fn replaces_latest(current: &HeadReport, incoming: &HeadReport) -> bool {
        match (current.revision, incoming.revision) {
            (Some(cur), Some(inc)) => {
                inc > cur
                    || (inc == cur
                        && incoming.hash == current.hash
                        && (!incoming.truncated || current.truncated))
            }
            (None, Some(_)) => !current.truncated || incoming.hash == current.hash,
            (Some(_), None) => false,
            (None, None) => incoming.hash == current.hash && !incoming.truncated,
        }
    }

    fn all_complete(&self) -> bool {
        self.latest.len() == self.peers.len()
            && self.latest.values().all(|report| !report.truncated)
    }

    fn blocks(&self, info: &GroupInfo) -> bool {
        self.seen.iter().any(|report| blocks_seal(info, report))
    }
}

/// Ask up to eight other active admins for commits this node lacks.
async fn catch_up_check(state: &Arc<AppState>, group_id: &str, member: &str) -> CatchUpCheck {
    let Some((_, info)) = live_record(state, group_id).await else {
        return CatchUpCheck::Blocked;
    };
    let peers: Vec<(String, AgentId)> = other_admins(state, &info, member)
        .into_iter()
        .filter_map(|hex| parse_agent_id_hex(&hex).ok().map(|id| (hex, id)))
        .collect();
    if peers.is_empty() {
        return CatchUpCheck::Clear;
    }
    let (_waiting, mut received) = WaitingForHeads::listen(state, info.stable_group_id());
    for (_, peer) in &peers {
        let peer = *peer;
        let task_state = Arc::clone(state);
        let group_id = group_id.to_string();
        state.spawn_detached(async move {
            request_treekem_catchup_page(&task_state, &group_id, &peer).await;
        });
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(CATCH_UP_MS);
    let mut tracker = HeadCheckTracker::new(peers.into_iter().map(|(hex, _)| hex));
    while let Ok(Some(report)) = tokio::time::timeout_at(deadline, received.recv()).await {
        tracker.record(report);
        if tracker.all_complete() {
            break;
        }
    }
    let Some((_, info)) = live_record(state, group_id).await else {
        return CatchUpCheck::Blocked;
    };
    if tracker.blocks(&info) {
        tracing::info!(group_id = %LogHexId::group(group_id), "another admin holds a head this node lacks; not sealing");
        return CatchUpCheck::Blocked;
    }
    CatchUpCheck::Clear
}

// ---------------------------------------------------------------- questions

struct Asked<'a> {
    state: &'a AppState,
    query_id: String,
    replies: mpsc::UnboundedReceiver<(String, RejoinReply)>,
}

impl<'a> Asked<'a> {
    fn listen(state: &'a AppState, group_id: &str, member: &str) -> Self {
        let query_id = new_query_id();
        let (sender, replies) = mpsc::unbounded_channel();
        lock(&state.rejoin.authority.questions).insert(
            query_id.clone(),
            Question {
                group_id: group_id.to_string(),
                member: member.to_string(),
                replies: sender,
            },
        );
        Self {
            state,
            query_id,
            replies,
        }
    }
}

impl Drop for Asked<'_> {
    fn drop(&mut self) {
        lock(&self.state.rejoin.authority.questions).remove(&self.query_id);
    }
}

/// Ask the member to confirm one action live. Returns when the permission
/// ends, or `None` without a `go`.
async fn ask_go_ahead(
    state: &Arc<AppState>,
    group_id: &str,
    member: AgentId,
    action: GoAheadAction,
    seq: u64,
    leave_digest: Option<String>,
    cancel: &CancellationToken,
) -> Option<u64> {
    let member_hex = hex::encode(member.as_bytes());
    let mut asked = Asked::listen(state, group_id, &member_hex);
    let expires = state.rejoin.clock().mono_ms.saturating_add(GO_AHEAD_MS);
    let query = RejoinQuery {
        query_id: asked.query_id.clone(),
        member_agent_id: member_hex.clone(),
        want: RejoinWant::GoAhead {
            action,
            seq,
            leave_digest,
        },
    };
    driver::send_query(state, group_id, member, query);
    let deadline = tokio::time::Instant::now() + Duration::from_millis(GO_AHEAD_MS);
    loop {
        let reply = tokio::select! {
            biased;
            () = cancel.cancelled() => return None,
            reply = tokio::time::timeout_at(deadline, asked.replies.recv()) => reply,
        };
        match reply {
            Ok(Some((from, RejoinReply::Go))) if from == member_hex => return Some(expires),
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => return None,
        }
    }
}

/// Handle a `rejoin_query`. The caller has run the revocation gate and
/// checked that the requester is the authenticated sender.
pub(in crate::server) async fn receive_query(
    state: &Arc<AppState>,
    sender: AgentId,
    machine: MachineId,
    group_id: &str,
    query: RejoinQuery,
) {
    if !query.is_valid(group_id) {
        return;
    }
    let about_this_node = query.member_agent_id == local_id(state);
    match &query.want {
        RejoinWant::Withdraw { .. } => receive_withdraw(state, sender, machine, group_id, query),
        RejoinWant::Status { leave_digest } if !about_this_node => {
            let asker = Asker {
                agent: sender,
                machine,
                query_id: query.query_id.clone(),
            };
            answer_status(
                state,
                &asker,
                group_id,
                &query.member_agent_id,
                leave_digest,
            )
            .await;
        }
        RejoinWant::Status { .. } | RejoinWant::GoAhead { .. } if about_this_node => {
            runtime::answer_query(state, sender, machine, group_id, query).await;
        }
        RejoinWant::Status { .. } | RejoinWant::GoAhead { .. } | RejoinWant::Unrecognized => {}
    }
}

/// Tell another active admin what this node holds about a leaver.
async fn answer_status(
    state: &Arc<AppState>,
    asker: &Asker,
    group_id: &str,
    member: &str,
    leave_digest: &str,
) {
    let Some((_, info)) = live_record(state, group_id).await else {
        return;
    };
    let from = hex::encode(asker.agent.as_bytes());
    let entitled = info
        .caller_role(&from)
        .is_some_and(|role| role.at_least(GroupRole::Admin));
    if !entitled || info.withdrawn || !is_local_admin(state, &info) {
        return;
    }
    let now = state.rejoin.clock();
    let stable = info.stable_group_id();
    {
        let mut answers = lock(&state.rejoin.authority.answers);
        if !answers.allows_status(stable, &from, member, leave_digest, now.mono_ms) {
            return;
        }
        answers.note_status(stable, &from, member, leave_digest, now.mono_ms);
    }
    let held = info
        .rejoin_covers_leave(member, leave_digest, now.wall_ms)
        .then(|| info.member_rejoins.get(member))
        .flatten();
    let reply = held.map_or(RejoinReply::Unknown, |held| RejoinReply::Rejoined {
        statement: Box::new(held.statement.clone()),
    });
    runtime::reply_to(state, stable, asker, reply);
}

/// Handle a `rejoin_answer`, after the revocation gate.
pub(in crate::server) async fn receive_answer(
    state: &Arc<AppState>,
    sender: &AgentId,
    group_id: &str,
    answer: RejoinAnswer,
) {
    if let Some(query_id) = &answer.query_id {
        let questions = lock(&state.rejoin.authority.questions);
        if let Some(question) = questions.get(query_id) {
            if question.group_id == group_id && answer.is_valid(group_id, &question.member) {
                let from = hex::encode(sender.as_bytes());
                let _ = question.replies.send((from, answer.reply));
            }
            return;
        }
    }
    runtime::receive_answer(state, sender, group_id, answer).await;
}

/// Push an answer that no question asked for.
fn push(state: &Arc<AppState>, group_id: &str, to: AgentId, outsider: bool, reply: RejoinReply) {
    let to_hex = hex::encode(to.as_bytes());
    let now = state.rejoin.clock().mono_ms;
    if !lock(&state.rejoin.authority.answers).take(group_id, &to_hex, outsider, now) {
        return;
    }
    let answer = RejoinAnswer {
        query_id: None,
        reply,
    };
    driver::send_answer(state, group_id, to, None, answer);
}

// ----------------------------------------------------------------- admission

/// The join that carried a `rejoin`, kept so it can run again after a `go`.
#[derive(Clone)]
pub(in crate::server) enum JoinSource {
    OpenJoin {
        display_name: Option<String>,
        rejoin: Option<Box<JoinRejoin>>,
    },
    Invite {
        event: Box<NamedGroupMetadataEvent>,
        /// The KEM key whose binding verified in this join.
        kem_public_key_b64: Option<String>,
    },
}

/// What the join path does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::server) enum JoinGate {
    /// No valid `rejoin` (or out-of-scope plane): run the join as before this
    /// protocol.
    Ordinary,
    /// Active member with a valid `rejoin`: only serve a snapshot if still
    /// active; never seal.
    ServeActiveOnly,
    /// Valid `rejoin` authorised by a live `go_ahead: admit` permit.
    AllowSeal,
    /// The join is handled.
    Stop,
}

/// Decide a join that carries `rejoin`. The caller holds the membership lock
/// and has run its sender, revocation, ban and policy checks.
pub(in crate::server) async fn gate_join(
    state: &Arc<AppState>,
    group_key: &str,
    info: &GroupInfo,
    member: AgentId,
    rejoin: Option<&JoinRejoin>,
    source: JoinSource,
) -> JoinGate {
    let gate = gate_join_inner(state, group_key, info, member, rejoin, source).await;
    #[cfg(test)]
    if gate != JoinGate::Stop {
        let hook = lock(&state.rejoin.authority.gate_join_hook).take();
        if let Some(hook) = hook {
            if let Some(live) = state.named_groups.write().await.get_mut(group_key) {
                hook(live);
            }
        }
    }
    gate
}

async fn gate_join_inner(
    state: &Arc<AppState>,
    group_key: &str,
    info: &GroupInfo,
    member: AgentId,
    rejoin: Option<&JoinRejoin>,
    source: JoinSource,
) -> JoinGate {
    let Some(rejoin) = rejoin else {
        return JoinGate::Ordinary;
    };
    if info.secure_plane != x0x::mls::SecureGroupPlane::Gss {
        return JoinGate::Ordinary;
    }
    let member_hex = hex::encode(member.as_bytes());
    let stable = info.stable_group_id().to_string();
    let statement = &rejoin.statement;
    if let Err(error) = statement.verify(&stable, &member_hex, info.state_revision) {
        tracing::info!(
            group_id = %LogHexId::group(&stable),
            member = %LogHexId::agent(&member_hex),
            %error,
            "rejoin statement is not valid; handling the join without it"
        );
        return JoinGate::Ordinary;
    }
    let now = state.rejoin.clock();
    let fence = lock(&state.rejoin.authority.fence).highest(&stable, &member_hex, now.mono_ms);
    match decide_join(info, Some(statement), rejoin.check, fence) {
        JoinDecision::Ordinary => JoinGate::Ordinary,
        JoinDecision::Ignore | JoinDecision::Silent => JoinGate::Stop,
        JoinDecision::Store => {
            store_and_serve(state, group_key, info, member, rejoin, source).await
        }
        JoinDecision::Refuse => {
            let event = removal_event(state, info, &member_hex).await.map(Box::new);
            let reply = RejoinReply::Refused {
                seq: statement.seq,
                event,
            };
            push(state, &stable, member, true, reply);
            JoinGate::Stop
        }
        JoinDecision::AskToAdmit { ended_by } => {
            let permit = ADMIT_PERMIT
                .try_with(Clone::clone)
                .ok()
                .filter(|permit| permit.group_id == stable && permit.member == member_hex);
            if let Some(permit) = permit {
                let valid = permit.seq == statement.seq
                    && permit.ended_by == ended_by
                    && permit_is_live(state, &permit);
                return if valid {
                    JoinGate::AllowSeal
                } else {
                    JoinGate::Stop
                };
            }
            start_admission(
                state,
                &stable,
                member,
                statement.clone(),
                rejoin.check,
                source,
            );
            JoinGate::Stop
        }
    }
}

fn permit_is_live(state: &AppState, permit: &AdmitPermit) -> bool {
    !permit.cancel.is_cancelled() && state.rejoin.clock().mono_ms <= permit.expires_mono_ms
}

/// The last check before a join seals, under the membership lock against the
/// refreshed `info`. Re-verifies the Section 3 admission table, the withdrawal
/// fence and the live `go` permit whenever `rejoin` was honoured.
pub(in crate::server) fn admission_may_seal(
    state: &AppState,
    info: &GroupInfo,
    member_hex: &str,
    rejoin: Option<&JoinRejoin>,
    gate: JoinGate,
) -> bool {
    match gate {
        JoinGate::Stop | JoinGate::ServeActiveOnly => false,
        JoinGate::Ordinary => ADMIT_PERMIT
            .try_with(|permit| permit_is_live(state, permit))
            .unwrap_or(true),
        JoinGate::AllowSeal => {
            let Some(rejoin) = rejoin else {
                return false;
            };
            if info.secure_plane != x0x::mls::SecureGroupPlane::Gss {
                return false;
            }
            let stable = info.stable_group_id();
            let statement = &rejoin.statement;
            if statement
                .verify(stable, member_hex, info.state_revision)
                .is_err()
            {
                return false;
            }
            let now = state.rejoin.clock();
            let fence =
                lock(&state.rejoin.authority.fence).highest(stable, member_hex, now.mono_ms);
            let JoinDecision::AskToAdmit { ended_by } =
                decide_join(info, Some(statement), rejoin.check, fence)
            else {
                return false;
            };
            ADMIT_PERMIT
                .try_with(|permit| {
                    permit.group_id == stable
                        && permit.member == member_hex
                        && permit.seq == statement.seq
                        && permit.ended_by == ended_by
                        && permit_is_live(state, permit)
                })
                .unwrap_or(false)
        }
    }
}

async fn store_and_serve(
    state: &Arc<AppState>,
    group_key: &str,
    info: &GroupInfo,
    member: AgentId,
    rejoin: &JoinRejoin,
    source: JoinSource,
) -> JoinGate {
    let member_hex = hex::encode(member.as_bytes());
    let stable = info.stable_group_id().to_string();
    if store_statement(state, group_key, info.clone(), &rejoin.statement).await {
        let reply = RejoinReply::Stored {
            seq: rejoin.statement.seq,
            head_revision: info.state_revision,
        };
        push(state, &stable, member, false, reply);
    }
    match (source, rejoin.needs) {
        // Today's answer to a listed member is the snapshot it asks for.
        (JoinSource::OpenJoin { .. }, Some(RejoinNeeds::Seat)) => JoinGate::ServeActiveOnly,
        (
            JoinSource::Invite {
                event,
                kem_public_key_b64,
            },
            Some(needs @ (RejoinNeeds::Seat | RejoinNeeds::Key)),
        ) => {
            let share = needs == RejoinNeeds::Key
                || restage_join_result(state, info, &member_hex, &event).await;
            if share {
                serve_group_key(state, info, &member_hex, kem_public_key_b64.as_deref()).await;
            }
            JoinGate::Stop
        }
        _ => JoinGate::Stop,
    }
}

/// Keep a statement in the group record. The caller holds the membership
/// lock. `true` means it is held and durable.
async fn store_statement(
    state: &AppState,
    group_key: &str,
    mut info: GroupInfo,
    statement: &RejoinStatementV1,
) -> bool {
    let before = info.member_rejoins.get(&statement.member_agent_id).cloned();
    let stored = info.store_member_rejoin(statement, state.rejoin.clock().wall_ms);
    if !stored.is_held() {
        return false;
    }
    if info.member_rejoins.get(&statement.member_agent_id) == before.as_ref() {
        return true;
    }
    runtime::store_record(state, group_key, info).await.is_ok()
}

/// Drop the statement a member no longer stands by. The caller holds the
/// membership lock.
async fn drop_statement(state: &AppState, group_key: &str, member: &str) -> bool {
    let Some((_, mut info)) = live_record(state, group_key).await else {
        return false;
    };
    if info.member_rejoins.remove(member).is_none() {
        return true;
    }
    runtime::store_record(state, group_key, info).await.is_ok()
}

/// The latest logged event that `select` accepts.
async fn logged_event(
    state: &AppState,
    info: &GroupInfo,
    select: impl Fn(&NamedGroupMetadataEvent) -> bool,
) -> Option<NamedGroupMetadataEvent> {
    let logs = state.treekem_event_log.read().await;
    [info.stable_group_id(), info.mls_group_id.as_str()]
        .into_iter()
        .filter_map(|id| logs.get(id))
        .flat_map(|log| log.iter())
        .filter(|event| select(event))
        .max_by_key(|event| named_group_metadata_event_commit(event).map(|commit| commit.revision))
        .cloned()
}

/// The admin's removal that ended the member's seat, if this node holds it.
async fn removal_event(
    state: &AppState,
    info: &GroupInfo,
    member: &str,
) -> Option<NamedGroupMetadataEvent> {
    let SeatEnding::Ended(ending) = seat_ending(info, member) else {
        return None;
    };
    if ending.committed_by == member {
        return None;
    }
    logged_event(state, info, |event| {
        matches!(
            event,
            NamedGroupMetadataEvent::MemberRemoved { agent_id, commit: Some(commit), .. }
                if agent_id == member && commit.state_hash == ending.state_hash
        )
    })
    .await
}

enum CurrentSeatAdd<'a> {
    /// The commit in `info.commit_log` where `member`'s current continuous
    /// active seat began.
    Commit(&'a crate::groups::state_commit::GroupStateCommit),
    /// `member` was active across the entire contiguous retained commit log
    /// back to this revision (or the head is not in the retained log).
    AtOrBefore(u64),
}

fn current_seat_add<'a>(info: &'a GroupInfo, member: &str) -> CurrentSeatAdd<'a> {
    let active = |link: &crate::groups::state_commit::RetainedCommit| {
        link.roster
            .get(member)
            .is_some_and(|row| row.state == crate::groups::GroupMemberState::Active)
    };
    let Some(head) = info.commit_log.last() else {
        return CurrentSeatAdd::AtOrBefore(info.state_revision);
    };
    if head.commit.state_hash != info.state_hash || !active(head) {
        return CurrentSeatAdd::AtOrBefore(info.state_revision);
    }
    for pair in info.commit_log.windows(2).rev() {
        let (parent, link) = (&pair[0], &pair[1]);
        if link.commit.prev_state_hash.as_deref() != Some(parent.commit.state_hash.as_str())
            || parent.commit.revision.checked_add(1) != Some(link.commit.revision)
        {
            return CurrentSeatAdd::AtOrBefore(link.commit.revision);
        }
        if !active(parent) {
            return CurrentSeatAdd::Commit(&link.commit);
        }
    }
    CurrentSeatAdd::AtOrBefore(info.commit_log[0].commit.revision)
}

/// Make the member's join result available again. Returns `true` if the group
/// key may be sent now.
async fn restage_join_result(
    state: &Arc<AppState>,
    info: &GroupInfo,
    member: &str,
    join: &NamedGroupMetadataEvent,
) -> bool {
    let logged = match current_seat_add(info, member) {
        CurrentSeatAdd::Commit(start) => {
            logged_event(state, info, |event| {
                matches!(
                    event,
                    NamedGroupMetadataEvent::MemberAdded { agent_id, commit: Some(commit), .. }
                        if agent_id == member
                            && commit.state_hash == start.state_hash
                            && commit.revision == start.revision
                )
            })
            .await
        }
        CurrentSeatAdd::AtOrBefore(earliest_rev) => {
            let latest_removal = logged_event(state, info, |event| {
                matches!(
                    event,
                    NamedGroupMetadataEvent::MemberRemoved { agent_id, commit: Some(_), .. }
                        | NamedGroupMetadataEvent::MemberBanned { agent_id, commit: Some(_), .. }
                        if agent_id == member
                )
            })
            .await
            .and_then(|event| named_group_metadata_event_commit(&event).map(|c| c.revision));
            logged_event(state, info, |event| {
                matches!(
                    event,
                    NamedGroupMetadataEvent::MemberAdded { agent_id, commit: Some(commit), .. }
                        if agent_id == member
                            && commit.revision <= earliest_rev
                            && latest_removal.is_none_or(|rem| commit.revision > rem)
                )
            })
            .await
        }
    };
    let Some(event) = logged.or_else(|| rebuild_add(info, member)) else {
        tracing::info!(
            group_id = %LogHexId::group(info.stable_group_id()),
            member = %LogHexId::agent(member),
            "no retained add for a listed member; its join result cannot be staged again"
        );
        return false;
    };
    // A key newer than the add would change the stub's binding and make the
    // join result fail, so the member asks for it once it is seated.
    let same_key = named_group_metadata_event_commit(&event)
        .is_some_and(|commit| commit.security_binding == info.security_binding);
    let stable = info.stable_group_id();
    let add_hash = |event: &NamedGroupMetadataEvent| {
        named_group_metadata_event_commit(event).map(|commit| commit.state_hash.clone())
    };
    let attempt = member_joined_event_attempt_id(join);
    // The result of an earlier seat or a different invite attempt must be
    // replaced so the current attempt gets its staged result and clears any
    // refusal/pending notice held for it.
    let staged = state
        .pending_join_results
        .read()
        .await
        .get(&join_result_key(stable, member))
        .is_some_and(|held| {
            held.created_at.elapsed() < PENDING_JOIN_RESULT_TTL
                && add_hash(&held.event) == add_hash(&event)
                && held.attempt_id == attempt
        });
    if !staged {
        stage_join_result(state, stable, member, event, attempt.as_deref()).await;
    }
    same_key
}

/// Rebuild the add of a member from the head commit, after a crash that lost
/// the log entry.
fn rebuild_add(info: &GroupInfo, member: &str) -> Option<NamedGroupMetadataEvent> {
    use base64::Engine as _;
    let [.., parent, head] = info.commit_log.as_slice() else {
        return None;
    };
    let was_active = |link: &crate::groups::state_commit::RetainedCommit| {
        link.roster
            .get(member)
            .is_some_and(|row| row.state == crate::groups::GroupMemberState::Active)
    };
    let contiguous = head.commit.prev_state_hash.as_deref()
        == Some(parent.commit.state_hash.as_str())
        && parent.commit.revision.checked_add(1) == Some(head.commit.revision);
    if !contiguous
        || head.commit.state_hash != info.state_hash
        || was_active(parent)
        || !was_active(head)
    {
        return None;
    }
    let seat = info.members_v2.get(member)?;
    let certificate_b64 = seat
        .certificate
        .as_ref()
        .and_then(|certificate| bincode::serialize(certificate).ok())
        .map(|bytes| BASE64.encode(bytes));
    Some(NamedGroupMetadataEvent::MemberAdded {
        roster_certificates_b64: Vec::new(),
        group_id: info.stable_group_id().to_string(),
        revision: info.roster_revision,
        actor: head.commit.committed_by.clone(),
        agent_id: member.to_string(),
        display_name: wire_display_name_for_policy(&info.policy, seat.display_name.clone()),
        treekem_commit_b64: None,
        treekem_welcome_b64: None,
        welcome_ref: None,
        treekem_epoch: None,
        treekem_key_package_hash: seat.treekem_key_package_hash.clone(),
        member_joined_recovery: None,
        member_recovery_history: Vec::new(),
        certificate_b64,
        owner_mandate: None,
        commit: Some(head.commit.clone()),
        reseat_mandate: None,
    })
}

async fn serve_group_key(
    state: &Arc<AppState>,
    info: &GroupInfo,
    member: &str,
    kem_public_key_b64: Option<&str>,
) {
    let encrypted =
        info.policy.confidentiality == crate::groups::GroupConfidentiality::MlsEncrypted;
    if !encrypted || !holds_group_key(info) {
        return;
    }
    let secret = info
        .shared_secret
        .as_deref()
        .and_then(|secret| <[u8; 32]>::try_from(secret).ok());
    if let (Some(kem), Some(secret)) = (kem_public_key_b64, secret) {
        publish_secure_share(
            state,
            &info.metadata_topic,
            info.stable_group_id(),
            member,
            kem,
            &local_id(state),
            &secret,
            info.secret_epoch,
        )
        .await;
    }
}

fn start_admission(
    state: &Arc<AppState>,
    group_id: &str,
    member: AgentId,
    statement: RejoinStatementV1,
    check: bool,
    source: JoinSource,
) {
    let key = (group_id.to_string(), statement.member_agent_id.clone());
    let id = state.rejoin.authority.next_id();
    let cancel = CancellationToken::new();
    {
        let mut admissions = lock(&state.rejoin.authority.admissions);
        match admissions.get(&key) {
            Some(running) if running.seq >= statement.seq => return,
            Some(running) => running.cancel.cancel(),
            None if admissions.len() >= MAX_IN_PROGRESS => return,
            None => {}
        }
        admissions.insert(
            key.clone(),
            Admission {
                id,
                seq: statement.seq,
                cancel: cancel.clone(),
            },
        );
    }
    let task_state = Arc::clone(state);
    let task_key = key.clone();
    let started = state.spawn_detached(async move {
        admit(
            &task_state,
            &task_key.0,
            member,
            &statement,
            check,
            source,
            &cancel,
        )
        .await;
        finish_admission(&task_state, &task_key, id);
    });
    if !started {
        finish_admission(state, &key, id);
    }
}

fn finish_admission(state: &AppState, key: &GroupAgent, id: u64) {
    let mut admissions = lock(&state.rejoin.authority.admissions);
    if admissions.get(key).is_some_and(|running| running.id == id) {
        admissions.remove(key);
    }
}

async fn admit(
    state: &Arc<AppState>,
    group_id: &str,
    member: AgentId,
    statement: &RejoinStatementV1,
    check: bool,
    source: JoinSource,
    cancel: &CancellationToken,
) {
    let check_done = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        done = catch_up_check(state, group_id, &statement.member_agent_id) => done,
    };
    if check_done == CatchUpCheck::Blocked {
        return;
    }
    let Some((_, info)) = live_record(state, group_id).await else {
        return;
    };
    let fence = lock(&state.rejoin.authority.fence).highest(
        info.stable_group_id(),
        &statement.member_agent_id,
        state.rejoin.clock().mono_ms,
    );
    // The check may have applied commits that change the answer.
    let ended_by = match decide_join(&info, Some(statement), check, fence) {
        JoinDecision::AskToAdmit { ended_by } => ended_by,
        // The member sends again and gets the new answer.
        _ => return,
    };
    let go = ask_go_ahead(
        state,
        group_id,
        member,
        GoAheadAction::Admit,
        statement.seq,
        ended_by.clone(),
        cancel,
    )
    .await;
    let Some(expires_mono_ms) = go else { return };
    let permit = AdmitPermit {
        group_id: group_id.to_string(),
        member: statement.member_agent_id.clone(),
        seq: statement.seq,
        ended_by,
        expires_mono_ms,
        cancel: cancel.clone(),
    };
    ADMIT_PERMIT
        .scope(
            permit,
            run_ordinary_join(Arc::clone(state), group_id.to_string(), member, source),
        )
        .await;
}

/// Boxed as a plain type, because the join paths lead back here.
fn run_ordinary_join(
    state: Arc<AppState>,
    group_id: String,
    member: AgentId,
    source: JoinSource,
) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        match source {
            JoinSource::OpenJoin {
                display_name,
                rejoin,
            } => {
                handle_open_join_request(state, member, group_id, display_name, rejoin).await;
            }
            JoinSource::Invite { event, .. } => {
                apply_named_group_metadata_event(&state, *event, member, true, None).await;
            }
        }
    })
}

// --------------------------------------------------------------- withdrawals

fn receive_withdraw(
    state: &Arc<AppState>,
    sender: AgentId,
    machine: MachineId,
    group_id: &str,
    query: RejoinQuery,
) {
    if query.member_agent_id != hex::encode(sender.as_bytes()) {
        return;
    }
    let task_state = Arc::clone(state);
    let group_id = group_id.to_string();
    let run: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
        let asker = Asker {
            agent: sender,
            machine,
            query_id: query.query_id,
        };
        if let RejoinWant::Withdraw {
            seq,
            min_revision,
            leave,
        } = query.want
        {
            let request = Removal {
                member: sender,
                member_hex: query.member_agent_id,
                min_revision,
                leave,
            };
            handle_withdraw(&task_state, &group_id, &asker, seq, request).await;
        }
    });
    state.spawn_detached(run);
}

/// A member's confirmed wish to be off the roster.
struct Removal {
    member: AgentId,
    member_hex: String,
    min_revision: u64,
    leave: Option<Box<NamedGroupMetadataEvent>>,
}

impl Removal {
    fn decide(&self, info: &GroupInfo, check: CatchUpCheck) -> RemovalAction {
        let leave = self.leave_commit(info);
        decide_removal(info, &self.member_hex, self.min_revision, leave, check)
    }

    fn leave_commit(&self, info: &GroupInfo) -> Option<&crate::groups::GroupStateCommit> {
        self_leave_commit(
            self.leave.as_deref()?,
            info.stable_group_id(),
            &self.member_hex,
        )
    }
}

fn withdraw_allowed_on(state: &AppState, info: &GroupInfo, member: &str, seq: u64) -> bool {
    let key = (info.stable_group_id().to_string(), member.to_string());
    let admitting = lock(&state.rejoin.authority.admissions).contains_key(&key);
    is_local_admin(state, info) && accepts_withdraw(info, member, member, seq, admitting)
}

async fn handle_withdraw(
    state: &Arc<AppState>,
    group_id: &str,
    asker: &Asker,
    seq: u64,
    request: Removal,
) {
    let member = request.member_hex.clone();
    // Raise the fence and cancel older admissions without waiting on the
    // membership lock, so an admission already parked on that lock sees the
    // withdrawal before sealing.
    let stable = {
        let Some((_, info)) = live_record(state, group_id).await else {
            return;
        };
        if !withdraw_allowed_on(state, &info, &member, seq) {
            return;
        }
        let stable = info.stable_group_id().to_string();
        let key = (stable.clone(), member.clone());
        let now = state.rejoin.clock().mono_ms;
        lock(&state.rejoin.authority.fence).raise(&stable, &member, seq, now);
        if let Some(running) = lock(&state.rejoin.authority.admissions).get(&key) {
            if running.seq < seq {
                running.cancel.cancel();
            }
        }
        stable
    };
    let Some(_slot) = Slot::take(
        &state.rejoin.authority.withdrawals,
        (stable.clone(), member.clone()),
    ) else {
        return;
    };
    let check = catch_up_check(state, &stable, &member).await;
    // Wait for any admission that already passed `admission_may_seal` and holds
    // the membership lock to finish persisting before deciding the removal.
    let info = {
        let Some(membership) = group_membership_lock_for_known_group(state, &stable).await else {
            return;
        };
        let _guard = membership.lock().await;
        let Some((_, info)) = live_record(state, &stable).await else {
            return;
        };
        if !withdraw_allowed_on(state, &info, &member, seq) {
            return;
        }
        info
    };
    let action = request.decide(&info, check);
    if action.needs_go_ahead() {
        let go = ask_go_ahead(
            state,
            &stable,
            request.member,
            GoAheadAction::Remove,
            seq,
            None,
            &CancellationToken::new(),
        )
        .await;
        let Some(expires) = go else { return };
        if !remove_member(state, &stable, &request, check, expires, None, |live, _| {
            withdraw_allowed_on(state, live, &member, seq)
        })
        .await
        {
            return;
        }
    } else if action != RemovalAction::Removed {
        return;
    }
    let Some(membership) = group_membership_lock_for_known_group(state, &stable).await else {
        return;
    };
    let _guard = membership.lock().await;
    let Some((key, info)) = live_record(state, &stable).await else {
        return;
    };
    if !withdraw_allowed_on(state, &info, &member, seq)
        || request.decide(&info, CatchUpCheck::Clear) != RemovalAction::Removed
    {
        return;
    }
    drop_statement(state, &key, &member).await;
    let now = state.rejoin.clock().mono_ms;
    if lock(&state.rejoin.authority.answers).take(&stable, &member, true, now) {
        runtime::reply_to(state, &stable, asker, RejoinReply::Removed);
    }
}

/// Carry out the removal rule for a member that confirmed it. The rule, the
/// permission and `may_commit` are all checked again under the lock.
async fn remove_member(
    state: &Arc<AppState>,
    group_id: &str,
    request: &Removal,
    check: CatchUpCheck,
    expires_mono_ms: u64,
    held: Option<HeldLeave>,
    may_commit: impl Fn(&GroupInfo, u64) -> bool + Send + Sync,
) -> bool {
    let member = &request.member_hex;
    let mut permit = LeavePermit {
        leave_digest: String::new(),
        expires_mono_ms,
        held,
    };
    let key = {
        let Some(membership) = group_membership_lock_for_known_group(state, group_id).await else {
            return false;
        };
        let _guard = membership.lock().await;
        let Some((key, info)) = live_record(state, group_id).await else {
            return false;
        };
        let now = state.rejoin.clock();
        if !permit.is_live(&info, member, now) || !may_commit(&info, now.wall_ms) {
            return false;
        }
        match request.decide(&info, check) {
            RemovalAction::ApplyLeave => {
                let Some(commit) = request.leave_commit(&info) else {
                    return false;
                };
                permit.leave_digest = commit_digest(commit);
                // The member no longer stands by it, and a stored copy would
                // make this node push `ended` for its own act.
                if !drop_statement(state, &key, member).await {
                    return false;
                }
            }
            RemovalAction::CommitRemoval => {}
            _ => return false,
        }
        key
    };
    if !permit.leave_digest.is_empty() {
        let Some(event) = request.leave.as_deref() else {
            return false;
        };
        let apply = apply_carried_leave(state, event.clone(), request.member);
        return LEAVE_PERMIT.scope(permit, apply).await;
    }
    commit_confirmed_member_removal(state, &key, member, |info, now_ms| {
        permit.is_live(info, member, state.rejoin.clock())
            && request.decide(info, check) == RemovalAction::CommitRemoval
            && may_commit(info, now_ms)
    })
    .await
}

/// Apply a member's own leave as if the member had just sent it.
fn apply_carried_leave(
    state: &Arc<AppState>,
    event: NamedGroupMetadataEvent,
    member: AgentId,
) -> std::pin::Pin<Box<dyn Future<Output = bool> + Send>> {
    let state = Arc::clone(state);
    Box::pin(async move {
        apply_named_group_metadata_event(&state, event, member, true, None)
            .await
            .accepted
    })
}

// -------------------------------------------------------------- hold and ask

enum HoldInput {
    Reply(String, String, RejoinReply),
    Check(u64, CatchUpCheck, u64),
}

/// Hold a displaced leave that this node was chosen to act on.
pub(in crate::server) fn start_hold(state: &Arc<AppState>, pending: PendingDisplacedSelfLeave) {
    let key = (pending.group_key.clone(), pending.leave_digest.clone());
    let task_state = Arc::clone(state);
    let run: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
        let Some(_slot) = Slot::take(&task_state.rejoin.authority.holds, key) else {
            return;
        };
        run_hold(&task_state, pending).await;
    });
    state.spawn_detached(run);
}

/// Everything one hold keeps between steps.
struct HoldRun<'a> {
    state: &'a Arc<AppState>,
    pending: PendingDisplacedSelfLeave,
    leaver: AgentId,
    stable: String,
    /// Questions of the current round. An older round's answers are lost.
    query_id: String,
    check_id: u64,
    left: Option<Removal>,
    inputs: mpsc::UnboundedSender<HoldInput>,
}

impl Drop for HoldRun<'_> {
    fn drop(&mut self) {
        self.close_round();
    }
}

impl HoldRun<'_> {
    fn covered(&self, info: &GroupInfo) -> bool {
        info.rejoin_covers_leave(
            &self.pending.leaver_agent_id,
            &self.pending.leave_digest,
            self.state.rejoin.clock().wall_ms,
        )
    }

    fn close_round(&mut self) {
        if !self.query_id.is_empty() {
            lock(&self.state.rejoin.authority.questions).remove(&self.query_id);
            self.query_id.clear();
        }
    }

    fn new_round(&mut self) {
        self.close_round();
        let questions = &self.state.rejoin.authority.questions;
        self.query_id = new_query_id();
        self.left = None;
        let (sender, mut replies) = mpsc::unbounded_channel();
        lock(questions).insert(
            self.query_id.clone(),
            Question {
                group_id: self.stable.clone(),
                member: self.pending.leaver_agent_id.clone(),
                replies: sender,
            },
        );
        let round = self.query_id.clone();
        let inputs = self.inputs.clone();
        // Ends when the question is dropped at the next round.
        self.state.spawn_detached(async move {
            while let Some((from, reply)) = replies.recv().await {
                if inputs
                    .send(HoldInput::Reply(round.clone(), from, reply))
                    .is_err()
                {
                    return;
                }
            }
        });
    }

    async fn ask(&self) {
        let Some((_, info)) = live_record(self.state, &self.stable).await else {
            return;
        };
        let admins = other_admins(self.state, &info, &self.pending.leaver_agent_id);
        let others = admins.iter().filter_map(|id| parse_agent_id_hex(id).ok());
        for to in std::iter::once(self.leaver).chain(others) {
            let query = RejoinQuery {
                query_id: self.query_id.clone(),
                member_agent_id: self.pending.leaver_agent_id.clone(),
                want: RejoinWant::Status {
                    leave_digest: self.pending.leave_digest.clone(),
                },
            };
            driver::send_query(self.state, &self.stable, to, query);
        }
    }

    fn check(&mut self) {
        self.check_id = self.state.rejoin.authority.next_id();
        let id = self.check_id;
        let inputs = self.inputs.clone();
        let task_state = Arc::clone(self.state);
        let stable = self.stable.clone();
        let leaver = self.pending.leaver_agent_id.clone();
        self.state.spawn_detached(async move {
            let check = catch_up_check(&task_state, &stable, &leaver).await;
            let head = live_record(&task_state, &stable)
                .await
                .map_or(0, |(_, info)| info.state_revision);
            let _ = inputs.send(HoldInput::Check(id, check, head));
        });
    }

    /// Store a statement that lists the held leave.
    async fn store(&self, statement: &RejoinStatementV1) {
        let membership = group_membership_lock(self.state, &self.stable).await;
        let _guard = membership.lock().await;
        let Some((key, info)) = live_record(self.state, &self.stable).await else {
            return;
        };
        let valid = statement
            .verify(
                &self.stable,
                &self.pending.leaver_agent_id,
                info.state_revision,
            )
            .is_ok();
        if valid && statement.covers(&self.pending.leave_digest) {
            store_statement(self.state, &key, info, statement).await;
        }
    }

    async fn forget_statement(&self) {
        let membership = group_membership_lock(self.state, &self.stable).await;
        let _guard = membership.lock().await;
        if let Some((key, info)) = live_record(self.state, &self.stable).await {
            if self.covered(&info) {
                drop_statement(self.state, &key, &self.pending.leaver_agent_id).await;
            }
        }
    }

    /// Remove the leaver if every condition still holds under the lock.
    async fn commit(&self, hold: &Hold, basis: Basis) -> bool {
        let eligible = |info: &GroupInfo, now_ms: u64| {
            hold.may_commit(
                self.covered(info),
                info.state_revision,
                self.state.rejoin.clock(),
            ) && can_commit_displaced_self_leave_followup(
                info,
                &self.pending.parent_hash,
                &self.pending.displaced_by,
                &self.pending.leaver_agent_id,
                self.pending.committed_at,
                &local_id(self.state),
                now_ms,
            )
        };
        if let (Basis::Left { .. }, Some(request)) = (basis, &self.left) {
            let held = HeldLeave {
                digest: self.pending.leave_digest.clone(),
                committed_at: self.pending.committed_at,
            };
            return remove_member(
                self.state,
                &self.stable,
                request,
                CatchUpCheck::Clear,
                hold.permission_ends_ms(),
                Some(held),
                eligible,
            )
            .await;
        }
        commit_confirmed_member_removal(
            self.state,
            &self.pending.group_key,
            &self.pending.leaver_agent_id,
            eligible,
        )
        .await
    }

    /// Turn an answer to this round into a hold event and an optional `Left`
    /// payload to store only if `Hold` accepts it as this round's basis.
    async fn on_reply(
        &mut self,
        from: &str,
        reply: RejoinReply,
    ) -> Option<(HoldEvent, Option<Removal>)> {
        match reply {
            RejoinReply::Rejoined { statement } => {
                self.store(&statement).await;
                Some((HoldEvent::Tick, None))
            }
            RejoinReply::Left {
                leave_digest,
                min_revision,
                leave,
            } if from == self.pending.leaver_agent_id
                && leave_digest == self.pending.leave_digest =>
            {
                let removal = Removal {
                    member: self.leaver,
                    member_hex: self.pending.leaver_agent_id.clone(),
                    min_revision,
                    leave,
                };
                Some((HoldEvent::Left { min_revision }, Some(removal)))
            }
            _ => None,
        }
    }
}

async fn run_hold(state: &Arc<AppState>, pending: PendingDisplacedSelfLeave) {
    let Ok(leaver) = parse_agent_id_hex(&pending.leaver_agent_id) else {
        return;
    };
    let Some((_, info)) = live_record(state, &pending.group_key).await else {
        return;
    };
    let (inputs, mut received) = mpsc::unbounded_channel();
    let mut hold = Hold::new(pending.committed_at, state.rejoin.clock());
    let mut run = HoldRun {
        state,
        pending,
        leaver,
        stable: info.stable_group_id().to_string(),
        query_id: String::new(),
        check_id: 0,
        left: None,
        inputs,
    };
    loop {
        let input = tokio::select! {
            biased;
            () = state.shutdown_started.cancelled() => return,
            input = received.recv() => input,
            () = tokio::time::sleep(Duration::from_millis(HOLD_TICK_MS)) => None,
        };
        let (event, pending_left) = match input {
            None => (HoldEvent::Tick, None),
            Some(HoldInput::Reply(round, from, reply))
                if !run.query_id.is_empty() && round == run.query_id =>
            {
                match run.on_reply(&from, reply).await {
                    Some(pair) => pair,
                    None => continue,
                }
            }
            Some(HoldInput::Check(id, check, head_revision)) if id == run.check_id => (
                HoldEvent::CheckDone {
                    check,
                    head_revision,
                },
                None,
            ),
            Some(HoldInput::Reply(..) | HoldInput::Check(..)) => continue,
        };
        let Some((_, info)) = live_record(state, &run.stable).await else {
            return;
        };
        if info.withdrawn || !info.has_active_member(&run.pending.leaver_agent_id) {
            return;
        }
        match hold.step(event, run.covered(&info), state.rejoin.clock()) {
            HoldAction::None => {}
            HoldAction::Ask { new_round } => {
                if new_round {
                    run.new_round();
                }
                run.ask().await;
            }
            HoldAction::AskAndCheck => {
                run.ask().await;
                run.check();
            }
            HoldAction::DropStatement { start_check } => {
                run.close_round();
                if let Some(removal) = pending_left {
                    run.left = Some(removal);
                }
                run.forget_statement().await;
                if start_check {
                    run.check();
                }
            }
            HoldAction::Check => run.check(),
            HoldAction::Commit(basis) => {
                if run.commit(&hold, basis).await {
                    return;
                }
            }
            HoldAction::End => return,
        }
    }
}

// --------------------------------------------------------------- leave landed

/// The `seq` to report if this node holds a statement that lists a leave.
/// Call it before the leave applies: applying it can expire the record.
pub(in crate::server) fn covering_seq(
    state: &AppState,
    info: &GroupInfo,
    member: &str,
    commit: &crate::groups::GroupStateCommit,
) -> Option<(u64, String)> {
    if info.secure_plane == x0x::mls::SecureGroupPlane::TreeKem || !is_local_admin(state, info) {
        return None;
    }
    let leave_digest = commit_digest(commit);
    let covered = info.rejoin_covers_leave(member, &leave_digest, state.rejoin.clock().wall_ms);
    let held = info.member_rejoins.get(member).filter(|_| covered)?;
    Some((held.statement.seq, leave_digest))
}

/// Tell a member that a leave it cancelled has ended its seat after all.
pub(in crate::server) fn push_ended(
    state: &Arc<AppState>,
    group_id: &str,
    member: &str,
    seq: u64,
    leave_digest: String,
) {
    let Ok(to) = parse_agent_id_hex(member) else {
        return;
    };
    let task_state = Arc::clone(state);
    let group_id = group_id.to_string();
    let member = member.to_string();
    state.spawn_detached(async move {
        let mut at = 0;
        for offset in ENDED_OFFSETS_MS {
            if !pause(&task_state, offset - at).await {
                return;
            }
            at = offset;
            let over = live_record(&task_state, &group_id)
                .await
                .is_none_or(|(_, info)| info.has_active_member(&member) || info.is_banned(&member));
            if over {
                return;
            }
            let reply = RejoinReply::Ended {
                seq,
                leave_digest: leave_digest.clone(),
            };
            push(&task_state, &group_id, to, true, reply);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{World, T0};
    use super::*;

    /// The lock is released between the decision and the apply, so the
    /// permission must be able to end in that gap.
    #[test]
    fn a_leave_permit_ends_with_its_time_or_a_newer_statement() {
        let w = World::new();
        let held = w.leave_sealed_at(T0);
        let permit = LeavePermit {
            leave_digest: held.leave_digest.clone(),
            expires_mono_ms: 10,
            held: Some(HeldLeave {
                digest: held.leave_digest.clone(),
                committed_at: T0,
            }),
        };
        let at = |mono_ms| Clock {
            wall_ms: T0 + mono_ms,
            mono_ms,
        };
        let member = w.member_id();
        assert!(permit.is_live(&w.base, &member, at(10)));
        assert!(!permit.is_live(&w.base, &member, at(11)));
        let aged = Clock {
            wall_ms: T0 + 60 * 60 * 1_000,
            mono_ms: 10,
        };
        assert!(!permit.is_live(&w.base, &member, aged));

        let statement = w.sign(
            1,
            vec![crate::groups::rejoin::LeaveRef {
                leave_digest: held.leave_digest.clone(),
                leave_revision: held.revision(),
            }],
        );
        let mut rejoined = w.base.clone();
        assert!(rejoined.store_member_rejoin(&statement, T0).is_held());
        assert!(!permit.is_live(&rejoined, &member, at(10)));
    }

    /// Twenty minutes of questions from one entitled admin, then a full hour's
    /// limit of counted answers to the same agent.
    #[test]
    fn status_answers_do_not_use_up_the_hourly_limit() {
        let mut budget = AnswerBudget::default();
        let mut now = 0;
        for _round in 0..30 {
            for offset in [0, 3_000, 6_000, 10_000] {
                assert!(budget.take("g", "a", false, now + offset));
            }
            now += 40_000;
        }
        for _ in 0..ANSWERS_TO_OUTSIDER {
            assert!(budget.take("g", "a", true, now));
            assert!(!budget.take("g", "a", true, now + ANSWER_GAP_MS - 1));
            now += ANSWER_GAP_MS;
        }
        assert!(!budget.take("g", "a", true, now));
        assert!(budget.take("g", "a", false, now));
        assert!(budget.take("g", "b", true, now));
        assert!(budget.take("g", "a", true, now + ANSWER_WINDOW_MS));
    }

    #[test]
    fn each_held_leave_has_its_own_status_gap() {
        let mut budget = AnswerBudget::default();
        let gap = ANSWER_GAP_MS;
        budget.note_status("g", "a", "b1", "l1", 0);
        assert!(!budget.allows_status("g", "a", "b1", "l1", gap - 1));
        assert!(budget.allows_status("g", "a", "b1", "l1", gap));
        assert!(budget.allows_status("g", "a", "b2", "l1", 0));
        assert!(budget.allows_status("g", "a", "b1", "l2", 0));
        assert!(
            budget.allows("g", "a", true, 0),
            "the hourly limit is apart"
        );
        for n in 1..MAX_IN_PROGRESS {
            budget.note_status("g", "a", &n.to_string(), "l", 0);
        }
        assert!(!budget.allows_status("g", "a", "one more", "l", 0));
        assert!(budget.allows_status("g", "d", "one more", "l", 0));
        assert!(budget.allows_status("g", "a", "one more", "l", gap));
        budget.note_status("g", "a", "one more", "l", gap);
        assert_eq!(budget.status.values().map(HashMap::len).sum::<usize>(), 1);
    }

    #[test]
    fn only_a_head_this_node_lacks_blocks_a_seal() {
        let w = World::new();
        let info = &w.base;
        let parent = info.commit_log[0].commit.state_hash.clone();
        let other = "ab".repeat(32);
        let blocks = |hash: Option<&str>, revision| {
            blocks_seal(
                info,
                &HeadReport {
                    from: w.admin_id(),
                    hash: hash.map(Into::into),
                    revision,
                    truncated: false,
                },
            )
        };
        let (head, at) = (info.state_hash.clone(), info.state_revision);
        assert!(!blocks(Some(&head), Some(at)), "the same head");
        assert!(!blocks(Some(&parent), Some(at - 1)), "behind");
        assert!(blocks(Some(&other), Some(at + 1)), "ahead");
        assert!(blocks(Some(&other), Some(at)), "forked");
        assert!(!blocks(None, None) && !blocks(Some(""), None), "no head");
        // An older peer reports a hash without a revision.
        assert!(!blocks(Some(&parent), None), "a known commit");
        assert!(blocks(Some(&other), None), "an unknown commit");
    }

    #[test]
    fn head_check_tracker_does_not_let_stale_reports_overwrite_higher_or_forked_heads() {
        let w = World::new();
        let info = &w.base;
        let peer = w.admin_id();
        let parent = info.commit_log[0].commit.state_hash.clone();
        let higher = "ab".repeat(32);
        let fork = "cd".repeat(32);
        let at = info.state_revision;

        // A delayed lower-revision non-truncated report arriving after a
        // truncated higher-revision report must neither mark the peer complete
        // nor erase the blocking higher head.
        let mut tracker = HeadCheckTracker::new([peer.clone()]);
        tracker.record(HeadReport {
            from: peer.clone(),
            hash: Some(higher.clone()),
            revision: Some(at + 1),
            truncated: true,
        });
        tracker.record(HeadReport {
            from: peer.clone(),
            hash: Some(parent.clone()),
            revision: Some(at - 1),
            truncated: false,
        });
        assert!(
            !tracker.all_complete(),
            "delayed lower-revision report must not clear truncated flag"
        );
        assert!(
            tracker.blocks(info),
            "delayed lower-revision report must not erase blocking higher head"
        );
        // The final page for the same higher head completes the peer.
        tracker.record(HeadReport {
            from: peer.clone(),
            hash: Some(higher),
            revision: Some(at + 1),
            truncated: false,
        });
        assert!(tracker.all_complete());
        assert!(tracker.blocks(info));

        // A delayed lower-revision report must not erase a same-revision fork.
        let mut forked = HeadCheckTracker::new([peer.clone()]);
        forked.record(HeadReport {
            from: peer.clone(),
            hash: Some(fork),
            revision: Some(at),
            truncated: false,
        });
        forked.record(HeadReport {
            from: peer,
            hash: Some(parent),
            revision: Some(at - 1),
            truncated: false,
        });
        assert!(forked.blocks(info));
    }

    #[tokio::test(start_paused = true)]
    async fn catch_up_check_ignores_delayed_lower_report_after_truncated_higher_head() {
        use super::super::world::{Plane, World};
        let w = World::new(Plane::Public).await;
        w.isolate(&w.d);
        let info = w.info(&w.a).await.unwrap();
        let parent_hash = info.commit_log[0].commit.state_hash.clone();
        let at = info.state_revision;
        let state = Arc::clone(&w.a.state);
        let stable = info.stable_group_id().to_string();
        let peer_hex = w.d.hex();

        let injector = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(HeadReporter::new(
                &state,
                &peer_hex,
                &stable,
                Some("ef".repeat(32)),
                Some(at + 1),
                true,
            ));
            tokio::time::sleep(Duration::from_millis(10)).await;
            drop(HeadReporter::new(
                &state,
                &peer_hex,
                &stable,
                Some(parent_hash),
                Some(at.saturating_sub(1)),
                false,
            ));
        });

        let result = catch_up_check(&w.a.state, &w.group, &w.b.hex()).await;
        injector.await.unwrap();
        assert_eq!(result, CatchUpCheck::Blocked);
    }
}
