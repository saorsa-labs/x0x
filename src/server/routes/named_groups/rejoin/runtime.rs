//! The member's side of a rejoin: runs the effects of [`machine::step`].
//!
//! Every function here that takes an event needs the group's membership lock
//! held by its caller, so no answer is given part-way through a transition.

use super::super::*;
use super::authority::AuthorityState;
use super::departures::{DepartureEntry, DepartureStore, JoinPath, Phase, SavedJoin, SavedLeave};
use super::driver;
use super::machine::{self, Ask, Effect, Event, Live, Row, Step};
use super::wire::{
    GoAheadAction, JoinRejoin, RejoinAnswer, RejoinNeeds, RejoinQuery, RejoinReply, RejoinWant,
};
use crate::groups::rejoin::{Clock, RejoinStatementV1};
use crate::groups::{GroupInfo, GroupMemberState, GroupRole};
use crate::identity::MachineId;
use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::AtomicU64;
use std::sync::Mutex as StdMutex;

/// An effect that could not be completed. The rest of its list is not run.
#[derive(Debug)]
pub(in crate::server) struct Failed;

/// The parts of an entry that synchronous code reads.
#[derive(Debug, Clone, Copy)]
struct PhaseView {
    phase: Phase,
    acknowledged: bool,
    deadline_ms: Option<u64>,
}

/// One `withdraw` this node sent and may still get `removed` for.
#[derive(Debug, Clone)]
pub(super) struct SentWithdraw {
    pub(super) group_id: String,
    pub(super) admin: String,
    pub(super) seq: u64,
}

/// In-memory rejoin state of the daemon, for both roles.
pub(in crate::server) struct RejoinRuntime {
    started: tokio::time::Instant,
    #[cfg(test)]
    started_wall_ms: u64,
    /// How far this node's wall clock is ahead of the others, in tests.
    #[cfg(test)]
    pub(super) skew_ms: std::sync::atomic::AtomicI64,
    data_dir: std::path::PathBuf,
    departures: tokio::sync::OnceCell<Mutex<DepartureStore>>,
    phases: StdMutex<HashMap<String, PhaseView>>,
    /// The current schedule of each group. An older schedule stops itself.
    pub(super) schedules: StdMutex<HashMap<String, u64>>,
    pub(super) next_schedule: AtomicU64,
    pub(super) withdraws: StdMutex<HashMap<String, SentWithdraw>>,
    /// Active admins on the last local roster of a dropped group.
    last_admins: StdMutex<HashMap<String, Vec<String>>>,
    /// Counts pushed answers per group, so a check knows it was answered.
    pub(super) answers_seen: StdMutex<HashMap<String, u64>>,
    pub(super) authority: AuthorityState,
    #[cfg(test)]
    pub(in crate::server) link: Arc<super::link::TestLink>,
}

pub(super) fn lock<T>(mutex: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl RejoinRuntime {
    #[must_use]
    pub(in crate::server) fn new(data_dir: &FsPath) -> Self {
        let started = tokio::time::Instant::now();
        Self {
            started,
            #[cfg(test)]
            started_wall_ms: now_millis_u64(),
            #[cfg(test)]
            skew_ms: std::sync::atomic::AtomicI64::new(0),
            data_dir: data_dir.to_path_buf(),
            departures: tokio::sync::OnceCell::new(),
            phases: StdMutex::default(),
            schedules: StdMutex::default(),
            next_schedule: AtomicU64::new(1),
            withdraws: StdMutex::default(),
            last_admins: StdMutex::default(),
            answers_seen: StdMutex::default(),
            authority: AuthorityState::default(),
            #[cfg(test)]
            link: Arc::new(super::link::TestLink::new(started)),
        }
    }

    pub(in crate::server) fn clock(&self) -> Clock {
        let mono_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        // Tests run on a paused clock, which the wall clock must follow.
        #[cfg(test)]
        let wall_ms = now_millis_u64()
            .max(self.started_wall_ms.saturating_add(mono_ms))
            .saturating_add_signed(self.skew_ms.load(std::sync::atomic::Ordering::Relaxed));
        #[cfg(not(test))]
        let wall_ms = now_millis_u64();
        Clock { wall_ms, mono_ms }
    }

    async fn store(&self) -> tokio::sync::MutexGuard<'_, DepartureStore> {
        let store = self
            .departures
            .get_or_init(|| async {
                let store = DepartureStore::load(&self.data_dir, now_millis_u64()).await;
                for id in store.group_ids() {
                    if let Some(entry) = store.get(&id) {
                        self.show(entry);
                    }
                }
                Mutex::new(store)
            })
            .await;
        store.lock().await
    }

    fn show(&self, entry: &DepartureEntry) {
        lock(&self.phases).insert(
            entry.group_id.clone(),
            PhaseView {
                phase: entry.phase,
                acknowledged: entry.acknowledged,
                deadline_ms: entry.deadline_ms,
            },
        );
    }

    /// The saved entry for a stable ID or alias.
    pub(in crate::server) async fn entry(&self, id: &str) -> Option<DepartureEntry> {
        self.store().await.get(id).cloned()
    }

    pub(super) async fn group_ids(&self) -> Vec<String> {
        self.store().await.group_ids()
    }

    pub(super) async fn save(&self, entry: &DepartureEntry) -> Result<(), Failed> {
        let mut store = self.store().await;
        if let Err(error) = store.put(entry.clone()).await {
            tracing::error!(
                group_id = %LogHexId::group(&entry.group_id),
                %error,
                "group departure file was not saved"
            );
            return Err(Failed);
        }
        // The store stays locked, so saves of two groups cannot leave this
        // view behind the file.
        let kept: HashSet<String> = store.group_ids().into_iter().collect();
        lock(&self.phases).retain(|id, _| kept.contains(id));
        self.show(entry);
        drop(store);
        Ok(())
    }

    /// Keep a change to fields that the file does not hold.
    pub(super) async fn keep_unsaved(&self, entry: &DepartureEntry) {
        self.store().await.put_unsaved(entry.clone());
    }

    async fn delete(&self, group_id: &str) -> Result<(), Failed> {
        let mut store = self.store().await;
        if let Err(error) = store.remove(group_id).await {
            tracing::error!(group_id = %LogHexId::group(group_id), %error, "group departure entry was not deleted");
            return Err(Failed);
        }
        lock(&self.phases).remove(group_id);
        drop(store);
        lock(&self.last_admins).remove(group_id);
        lock(&self.answers_seen).remove(group_id);
        lock(&self.withdraws).retain(|_, sent| sent.group_id != group_id);
        Ok(())
    }

    fn phase(&self, stable_group_id: &str) -> Option<PhaseView> {
        lock(&self.phases).get(stable_group_id).copied()
    }

    /// An attempt is running and there is no local seat.
    #[must_use]
    pub(in crate::server) fn is_joining(&self, stable_group_id: &str) -> bool {
        self.phase(stable_group_id)
            .is_some_and(|view| view.phase == Phase::Joining)
    }

    /// No admin has confirmed the local seat of this rejoin, or the member has
    /// given it up. It must not win over a refusal of the same attempt.
    #[must_use]
    pub(in crate::server) fn seat_may_be_refused(&self, stable_group_id: &str) -> bool {
        self.phase(stable_group_id)
            .is_some_and(|view| view.phase != Phase::Seated || !view.acknowledged)
    }

    /// A join attempt is running and no admin has confirmed a seat for it.
    #[must_use]
    pub(in crate::server) fn has_attempt(&self, stable_group_id: &str) -> bool {
        self.phase(stable_group_id).is_some_and(|view| {
            view.phase == Phase::Joining || (view.phase == Phase::Seated && !view.acknowledged)
        })
    }

    /// The join-result poll of this attempt must go on.
    #[must_use]
    pub(in crate::server) fn is_awaiting_result(&self, stable_group_id: &str) -> bool {
        self.phase(stable_group_id).is_some_and(|view| {
            view.phase == Phase::Joining
                || (view.phase == Phase::Seated && !view.acknowledged && view.deadline_ms.is_some())
        })
    }

    /// The attempt still waits for a result and its schedule still runs. A
    /// lost seat starts a new schedule, which outlasts the first poll window.
    #[must_use]
    pub(in crate::server) fn extends_result_poll(&self, stable_group_id: &str) -> bool {
        let now = self.clock().wall_ms;
        self.is_awaiting_result(stable_group_id)
            && self
                .phase(stable_group_id)
                .and_then(|view| view.deadline_ms)
                .is_some_and(|at| now < at)
    }

    pub(super) fn last_admins(&self, group_id: &str) -> Vec<String> {
        lock(&self.last_admins)
            .get(group_id)
            .cloned()
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(super) fn on_next_gate_join_ordinary(
        &self,
        hook: impl FnOnce(&mut GroupInfo) + Send + 'static,
    ) {
        self.authority.on_next_gate_join_ordinary(hook);
    }

    #[cfg(test)]
    pub(super) fn admit_lock_waiters(&self) -> usize {
        self.authority.admit_lock_waiters()
    }

    #[cfg(test)]
    pub(super) fn highest_withdraw_seq(&self, group_id: &str, member: &str) -> Option<u64> {
        self.authority
            .highest_withdraw_seq(group_id, member, self.clock().mono_ms)
    }
}

pub(super) fn local_id(state: &AppState) -> String {
    hex::encode(state.agent.agent_id().as_bytes())
}

/// The stored record of a group, with its map key.
pub(super) async fn live_record(state: &AppState, id: &str) -> Option<(String, GroupInfo)> {
    let groups = state.named_groups.read().await;
    crate::server::resolve_group_entry_locked(&groups, id)
        .map(|(key, info)| (key.to_string(), info.clone()))
}

/// The membership lock of a group this node holds or has left. A remote
/// message can name any group, and taking a lock for each name would grow the
/// lock registry without limit.
pub(in crate::server) async fn known_group_lock(
    state: &AppState,
    id: &str,
) -> Option<Arc<Mutex<()>>> {
    if let Some(membership) = group_membership_lock_for_known_group(state, id).await {
        return Some(membership);
    }
    let entry = state.rejoin.entry(id).await?;
    Some(group_membership_lock(state, &entry.group_id).await)
}

fn live_of(info: Option<&GroupInfo>, local: &str) -> Live {
    let Some(info) = info else {
        return Live::NoRecord;
    };
    let row = match info.members_v2.get(local).map(|member| member.state) {
        Some(GroupMemberState::Active) => Row::Active,
        Some(GroupMemberState::Removed) => Row::Removed,
        _ => Row::Absent,
    };
    Live::Record {
        row,
        head_revision: info.state_revision,
        head_hash: info.state_hash.clone(),
    }
}

/// A key counts only if its epoch matches the binding of this node's head.
pub(super) fn holds_group_key(info: &GroupInfo) -> bool {
    info.policy.confidentiality != crate::groups::GroupConfidentiality::MlsEncrypted
        || (info.shared_secret.is_some()
            && info.security_binding.as_deref()
                == Some(format!("gss:epoch={}", info.secret_epoch).as_str()))
}

/// Undo a group key that came before the join result `add`, if the signed head
/// proves the epoch of the add.
///
/// Storing a key moves `security_binding` past the signed head, so an add
/// sealed at the head's epoch would fail its state-hash check. The member asks
/// for the key again once it is seated.
pub(in crate::server) fn without_early_key(
    info: GroupInfo,
    add: &crate::groups::GroupStateCommit,
) -> GroupInfo {
    use crate::groups::crypto_exclusion::{committed_secret_epoch, gss_epoch_of};
    let Some(epoch) = gss_epoch_of(add.security_binding.as_deref()) else {
        return info;
    };
    if epoch >= info.secret_epoch {
        return info;
    }
    let mut signed = info.clone();
    signed.secret_epoch = epoch;
    signed.security_binding = add.security_binding.clone();
    signed.shared_secret = None;
    // A stub made from an invite holds no commit for its head, only the hash.
    // A stub whose seat was dropped no longer matches the hash.
    if committed_secret_epoch(&info) == epoch || signed.state_hash_is_current() {
        signed
    } else {
        info
    }
}

pub(super) fn active_admins(info: &GroupInfo) -> Vec<String> {
    info.members_v2
        .iter()
        .filter(|(_, member)| member.is_active() && member.role.at_least(GroupRole::Admin))
        .map(|(id, _)| id.clone())
        .collect()
}

/// Where a reply goes: the exact query and the device that asked it.
#[derive(Debug, Clone)]
pub(super) struct Asker {
    pub(super) agent: AgentId,
    pub(super) machine: MachineId,
    pub(super) query_id: String,
}

struct DroppedStub {
    key: String,
    info: GroupInfo,
    was_pending_stub: bool,
}

/// An entry and the effects still to run.
pub(in crate::server) struct Transition {
    before: DepartureEntry,
    pub(in crate::server) entry: DepartureEntry,
    effects: VecDeque<Effect>,
    asker: Option<Asker>,
    saved: bool,
    dropped_stub: Option<DroppedStub>,
}

impl Transition {
    fn new(before: &DepartureEntry, step: Step, asker: Option<Asker>) -> Self {
        Self {
            before: before.clone(),
            entry: step.entry.unwrap_or_else(|| before.clone()),
            effects: step.effects.into(),
            asker,
            saved: false,
            dropped_stub: None,
        }
    }

    #[cfg(test)]
    pub(super) fn new_for_test(
        before: &DepartureEntry,
        entry: DepartureEntry,
        effects: Vec<Effect>,
    ) -> Self {
        Self::new(
            before,
            Step {
                entry: Some(entry),
                effects,
            },
            None,
        )
    }

    /// Run effects up to the first one that `stop` selects. That effect is
    /// taken off the list and left to the caller.
    pub(in crate::server) async fn run_to(
        &mut self,
        state: &Arc<AppState>,
        stop: fn(&Effect) -> bool,
    ) -> Result<Option<Effect>, Failed> {
        while let Some(effect) = self.effects.pop_front() {
            if stop(&effect) {
                return Ok(Some(effect));
            }
            run_effect(
                state,
                &mut self.entry,
                effect,
                self.asker.as_ref(),
                &mut self.saved,
                &mut self.dropped_stub,
            )
            .await?;
        }
        Ok(None)
    }

    pub(in crate::server) async fn finish(mut self, state: &Arc<AppState>) -> Result<(), Failed> {
        self.run_to(state, |_| false).await.map(|_| ())
    }

    /// Record that the caller has dropped the seat, then run what is left.
    pub(in crate::server) async fn dropped(mut self, state: &Arc<AppState>) -> Result<(), Failed> {
        if finish_drop(state, &mut self.entry).await? {
            self.saved = true;
        }
        self.finish(state).await
    }

    /// Clear any pending join once the route's own leave save has replaced
    /// the local record.
    pub(in crate::server) async fn clear_pending_join(&mut self, state: &AppState) {
        clear_pending_join(state, &self.entry).await;
    }

    /// Restore only the saved departure entry on disk, without touching
    /// join-attempt state or outcomes owned by the caller.
    pub(in crate::server) async fn restore_saved(self, state: &AppState) {
        if self.saved && state.rejoin.save(&self.before).await.is_err() {
            tracing::warn!(
                group_id = %LogHexId::group(&self.before.group_id),
                "failed to restore previous departure entry after rollback"
            );
        }
    }

    /// Restore the pre-transition departure record (and any stub dropped by
    /// `Effect::DropStub`) if the caller failed to save its own local stub or
    /// seat, or if a transition failed part-way through.
    pub(in crate::server) async fn rollback(self, state: &Arc<AppState>) {
        let mut restored_stub: Option<(String, String)> = None;
        if let Some(DroppedStub {
            key: prev_key,
            info: prev_info,
            was_pending_stub,
        }) = self.dropped_stub
        {
            let stable_id = prev_info.stable_group_id().to_string();
            if was_pending_stub {
                let _persistence_guard = state.named_groups_persistence_lock.lock().await;
                let mut groups = state.named_groups.write().await;
                if !groups.contains_key(&prev_key)
                    && crate::server::resolve_group_entry_locked(&groups, &self.before.group_id)
                        .is_none()
                {
                    lock(&state.pending_join_stubs).insert(prev_key.clone());
                    groups.insert(prev_key.clone(), prev_info);
                    restored_stub = Some((prev_key, stable_id));
                }
            } else {
                let mut skipped = false;
                let outcome = persist_named_groups_mutation(state, |groups| {
                    if groups.contains_key(&prev_key)
                        || crate::server::resolve_group_entry_locked(groups, &self.before.group_id)
                            .is_some()
                    {
                        skipped = true;
                        return false;
                    }
                    groups.insert(prev_key.clone(), prev_info);
                    true
                })
                .await;
                if !skipped {
                    if matches!(
                        outcome,
                        Ok(AtomicWriteOutcome::Durable | AtomicWriteOutcome::ReplacedNotDurable)
                    ) {
                        restored_stub = Some((prev_key.clone(), stable_id));
                    }
                    if !matches!(outcome, Ok(AtomicWriteOutcome::Durable)) {
                        tracing::warn!(
                            group_id = %LogHexId::group(&self.before.group_id),
                            restored_key = %prev_key,
                            outcome = ?outcome,
                            "failed to restore dropped rejoin stub during rollback"
                        );
                    }
                }
            }
        }
        let saved_ok = if self.saved {
            state.rejoin.save(&self.before).await.is_ok()
        } else {
            true
        };
        if let Some((prev_key, stable_id)) = restored_stub {
            listener_lifecycle::reconcile_named_group_listeners(
                state,
                &prev_key,
                Some(stable_id.as_str()),
            )
            .await;
            refresh_group_rosters_for_gossip(state).await;
        }
        if saved_ok && self.before.phase == Phase::Joining {
            let _ = register_pending_join(state, &self.before).await;
        }
    }
}

async fn finish_drop(state: &Arc<AppState>, entry: &mut DepartureEntry) -> Result<bool, Failed> {
    let before = entry.clone();
    machine::after_drop(entry);
    if *entry == before {
        return Ok(false);
    }
    state.rejoin.save(entry).await?;
    Ok(true)
}

/// Boxed as a plain type: registering a join starts tasks that apply events,
/// and an apply runs effects, so the compiler could not otherwise prove that
/// either is `Send`.
fn run_effect<'a>(
    state: &'a Arc<AppState>,
    entry: &'a mut DepartureEntry,
    effect: Effect,
    asker: Option<&'a Asker>,
    saved: &'a mut bool,
    dropped_stub: &'a mut Option<DroppedStub>,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), Failed>> + Send + 'a>> {
    Box::pin(run_effect_inner(
        state,
        entry,
        effect,
        asker,
        saved,
        dropped_stub,
    ))
}

async fn run_effect_inner(
    state: &Arc<AppState>,
    entry: &mut DepartureEntry,
    effect: Effect,
    asker: Option<&Asker>,
    saved: &mut bool,
    dropped_stub: &mut Option<DroppedStub>,
) -> Result<(), Failed> {
    match effect {
        Effect::SignStatement => {
            let statement = RejoinStatementV1::sign(
                entry.group_id.clone(),
                entry.last_seq,
                entry.leave_refs(),
                state.agent.identity().agent_keypair(),
            )
            .map_err(|error| {
                tracing::error!(group_id = %LogHexId::group(&entry.group_id), %error, "rejoin statement was not signed");
                Failed
            })?;
            entry.statement = Some(statement);
        }
        Effect::Save => {
            state.rejoin.save(entry).await?;
            *saved = true;
        }
        Effect::DeleteEntry => state.rejoin.delete(&entry.group_id).await?,
        Effect::PublishLeave { leave_digest } => {
            publish_saved_leave(state, entry, &leave_digest).await;
        }
        Effect::ApplyLeave { leave_digest } => {
            apply_own_leave(state, entry, &leave_digest).await?;
            if finish_drop(state, entry).await? {
                *saved = true;
            }
        }
        Effect::DropSeat => {
            drop_own_seat(state, entry).await?;
            if finish_drop(state, entry).await? {
                *saved = true;
            }
        }
        Effect::DropStub => {
            if let Some(dropped) = drop_stub(state, entry).await? {
                *dropped_stub = Some(dropped);
            }
            if finish_drop(state, entry).await? {
                *saved = true;
            }
        }
        Effect::DropGroup => {
            drop_group(state, entry).await?;
            if finish_drop(state, entry).await? {
                *saved = true;
            }
        }
        Effect::ClearPendingJoin => clear_pending_join(state, entry).await,
        Effect::RegisterPendingJoin => register_pending_join(state, entry).await?,
        Effect::SendJoin { admin } => driver::start_join(state, &entry.group_id, admin),
        Effect::SendCheck => driver::start_check(state, &entry.group_id),
        Effect::SendWithdrawal => driver::start_withdrawal(state, &entry.group_id),
        Effect::Reply(reply) => {
            if let Some(asker) = asker {
                reply_to(state, &entry.group_id, asker, reply);
            }
        }
        // The route that raised the event does these itself.
        Effect::SealLeave | Effect::SeatFromInvite | Effect::AlreadyMember | Effect::NotFound => {}
    }
    Ok(())
}

pub(super) fn reply_to(state: &Arc<AppState>, group_id: &str, asker: &Asker, reply: RejoinReply) {
    let answer = RejoinAnswer {
        query_id: Some(asker.query_id.clone()),
        reply,
    };
    driver::send_answer(state, group_id, asker.agent, Some(asker.machine), answer);
}

/// Give a join that ran out of time today's `timed_out` outcome. An open
/// join has no attempt, and its record clears with the phase.
async fn record_timed_out(state: &Arc<AppState>, entry: &DepartureEntry) {
    let member = local_id(state);
    let attempt = lock(&state.pending_join_attempts)
        .get(&join_result_key(&entry.group_id, &member))
        .map(|attempt| (attempt.attempt_id.clone(), attempt.local_group_key.clone()));
    let Some((attempt_id, key)) = attempt else {
        return;
    };
    if let Some((_, info)) = live_record(state, &entry.group_id).await {
        note_last_admins(state, entry, &info);
    }
    finalize_join_attempt_with_reason(
        state,
        &key,
        &entry.group_id,
        &member,
        &attempt_id,
        JoinAttemptOutcome::TimedOut,
        None,
        JoinFinalizeGuard::HeldByCaller,
    )
    .await;
}

/// Read, reconcile and return the entry. `Ok(None)` means no departure entry
/// exists; `Err(Failed)` means an entry exists but reconciliation could not
/// persist or apply its repair.
pub(in crate::server) async fn current_entry(
    state: &Arc<AppState>,
    id: &str,
) -> Result<Option<DepartureEntry>, Failed> {
    current_entry_inner(state, id, true).await
}

async fn current_entry_inner(
    state: &Arc<AppState>,
    id: &str,
    run_resume: bool,
) -> Result<Option<DepartureEntry>, Failed> {
    let Some(entry) = state.rejoin.entry(id).await else {
        return Ok(None);
    };
    let record = live_record(state, &entry.group_id).await;
    if record.as_ref().is_some_and(|(_, info)| info.withdrawn) {
        // The group itself is over, so there is no seat to return to.
        state.rejoin.delete(&entry.group_id).await?;
        clear_pending_join(state, &entry).await;
        return Ok(None);
    }
    let live = live_of(record.as_ref().map(|(_, info)| info), &local_id(state));
    let now = state.rejoin.clock();
    let step = machine::reconcile(&entry, &live, now);
    let out_of_time = entry.phase == Phase::Joining
        && entry.deadline_ms.is_some_and(|at| now.wall_ms >= at)
        && step
            .entry
            .as_ref()
            .is_some_and(|next| next.phase == Phase::Withdrawing);
    if step.effects.is_empty() {
        return Ok(Some(entry));
    }
    tracing::info!(
        group_id = %LogHexId::group(&entry.group_id),
        from = ?entry.phase,
        to = ?step.entry.as_ref().map(|next| next.phase),
        "group departure entry brought into line with the live group"
    );
    if out_of_time {
        let mut transition = Transition::new(&entry, step, None);
        let stopped_at_clear = transition
            .run_to(state, |effect| matches!(effect, Effect::ClearPendingJoin))
            .await?
            .is_some();
        record_timed_out(state, &entry).await;
        if stopped_at_clear {
            clear_pending_join(state, &transition.entry).await;
        }
        transition.finish(state).await?;
    } else {
        Transition::new(&entry, step, None).finish(state).await?;
    }
    let Some(after) = state.rejoin.entry(&entry.group_id).await else {
        return Ok(None);
    };
    if run_resume
        && after.phase == Phase::Seated
        && matches!(entry.phase, Phase::Left | Phase::Withdrawing)
    {
        resume(state, &after).await?;
        return Ok(state.rejoin.entry(&entry.group_id).await);
    }
    Ok(Some(after))
}

async fn live(state: &AppState, entry: &DepartureEntry) -> (Live, bool) {
    let record = live_record(state, &entry.group_id).await;
    let info = record.as_ref().map(|(_, info)| info);
    (
        live_of(info, &local_id(state)),
        info.is_some_and(holds_group_key),
    )
}

async fn resume(state: &Arc<AppState>, entry: &DepartureEntry) -> Result<(), Failed> {
    let (live, holds_key) = live(state, entry).await;
    let step = machine::step(
        entry,
        &Event::StartUp { holds_key },
        &live,
        state.rejoin.clock(),
    );
    Transition::new(entry, step, None).finish(state).await
}

/// Apply one event to the reconciled entry and return what is left to run.
pub(in crate::server) async fn begin(
    state: &Arc<AppState>,
    id: &str,
    event: &Event,
) -> Result<Option<Transition>, Failed> {
    begin_inner(state, id, event, None, true).await
}

async fn begin_for(
    state: &Arc<AppState>,
    id: &str,
    event: &Event,
    asker: Option<Asker>,
) -> Result<Option<Transition>, Failed> {
    begin_inner(state, id, event, asker, true).await
}

async fn begin_inner(
    state: &Arc<AppState>,
    id: &str,
    event: &Event,
    asker: Option<Asker>,
    run_resume: bool,
) -> Result<Option<Transition>, Failed> {
    let Some(entry) = Box::pin(current_entry_inner(state, id, run_resume)).await? else {
        return Ok(None);
    };
    let (live, _) = live(state, &entry).await;
    let step = machine::step(&entry, event, &live, state.rejoin.clock());
    if step.effects.is_empty() {
        return Ok(None);
    }
    tracing::debug!(
        group_id = %LogHexId::group(&entry.group_id),
        from = ?entry.phase,
        to = ?step.entry.as_ref().map(|next| next.phase),
        "group departure entry changes"
    );
    Ok(Some(Transition::new(&entry, step, asker)))
}

/// Apply one event and run everything it asks for.
pub(in crate::server) async fn handle(
    state: &Arc<AppState>,
    id: &str,
    event: &Event,
) -> Result<(), Failed> {
    let Some(transition) = begin(state, id, event).await? else {
        return Ok(());
    };
    let group_id = transition.entry.group_id.clone();
    let done = transition.finish(state).await;
    lifecycle_events::refresh_join_status_for_group(state, &group_id).await;
    done
}

/// Resume every saved entry after a start.
pub(super) async fn resume_all(state: &Arc<AppState>) {
    for id in state.rejoin.group_ids().await {
        let membership = group_membership_lock(state, &id).await;
        let _guard = membership.lock().await;
        if let Ok(Some(entry)) = Box::pin(current_entry_inner(state, &id, false)).await {
            let _ = resume(state, &entry).await;
        }
    }
}

/// Load the saved departures before any listener can ask for them.
pub(in crate::server) async fn load(state: &AppState) {
    drop(state.rejoin.store().await);
}

pub(super) async fn holds_key(state: &AppState, entry: &DepartureEntry) -> bool {
    live(state, entry).await.1
}

// ---------------------------------------------------------------- the seat

pub(super) async fn store_record(
    state: &AppState,
    key: &str,
    info: GroupInfo,
) -> Result<(), Failed> {
    match persist_named_group_info(state, key, info).await {
        Ok(AtomicWriteOutcome::Durable) => Ok(()),
        _ => Err(Failed),
    }
}

fn unseat(info: &mut GroupInfo, local: &str) {
    info.members_v2.remove(local);
    if let Some(lineage) = info.invite_lineage.as_mut() {
        lineage.seated_at_revision = None;
    }
}

/// Make this node's own leave the head and keep an unseated stub at it.
async fn apply_own_leave(
    state: &AppState,
    entry: &DepartureEntry,
    leave_digest: &str,
) -> Result<(), Failed> {
    let leave = entry.leave(leave_digest).ok_or(Failed)?;
    let commit = leave.commit().ok_or(Failed)?;
    let (key, info) = live_record(state, &entry.group_id).await.ok_or(Failed)?;
    let mut info = without_early_key(info, commit);
    if commit.prev_state_hash.as_deref() != Some(info.state_hash.as_str()) {
        return Err(Failed);
    }
    if let NamedGroupMetadataEvent::MemberRemoved { revision, .. } = leave.event() {
        info.roster_revision = adopt_roster_revision(info.roster_revision, *revision);
    }
    unseat(&mut info, &local_id(state));
    info.finalize_applied_commit(commit).map_err(|error| {
        tracing::warn!(group_id = %LogHexId::group(&entry.group_id), %error, "own leave does not extend the local head");
        Failed
    })?;
    store_record(state, &key, info).await
}

async fn drop_own_seat(state: &AppState, entry: &DepartureEntry) -> Result<(), Failed> {
    let Some((key, mut info)) = live_record(state, &entry.group_id).await else {
        return Ok(());
    };
    unseat(&mut info, &local_id(state));
    store_record(state, &key, info).await
}

fn note_last_admins(state: &AppState, entry: &DepartureEntry, info: &GroupInfo) {
    lock(&state.rejoin.last_admins).insert(entry.group_id.clone(), active_admins(info));
}

async fn drop_group(state: &Arc<AppState>, entry: &DepartureEntry) -> Result<(), Failed> {
    let Some((key, info)) = live_record(state, &entry.group_id).await else {
        return Ok(());
    };
    note_last_admins(state, entry, &info);
    let was_pending_stub = lock(&state.pending_join_stubs).remove(&key);
    if !drop_local_named_group_state(state, &key, Some(info.stable_group_id()), "rejoin_ended")
        .await
    {
        if was_pending_stub {
            lock(&state.pending_join_stubs).insert(key);
        }
        return Err(Failed);
    }
    listener_lifecycle::reconcile_named_group_listeners(state, &key, Some(info.stable_group_id()))
        .await;
    refresh_group_rosters_for_gossip(state).await;
    Ok(())
}

/// Drop an earlier attempt's stub and retire its pending-join bookkeeping only
/// once the local group state removal succeeds.
async fn drop_stub(
    state: &Arc<AppState>,
    entry: &DepartureEntry,
) -> Result<Option<DroppedStub>, Failed> {
    let Some((key, info)) = live_record(state, &entry.group_id).await else {
        clear_pending_join(state, entry).await;
        return Ok(None);
    };
    note_last_admins(state, entry, &info);
    let was_pending_stub = lock(&state.pending_join_stubs).remove(&key);
    if !drop_local_named_group_state(state, &key, Some(info.stable_group_id()), "rejoin_ended")
        .await
    {
        if was_pending_stub {
            lock(&state.pending_join_stubs).insert(key);
        }
        return Err(Failed);
    }
    clear_pending_join(state, entry).await;
    listener_lifecycle::reconcile_named_group_listeners(state, &key, Some(info.stable_group_id()))
        .await;
    refresh_group_rosters_for_gossip(state).await;
    Ok(Some(DroppedStub {
        key,
        info,
        was_pending_stub,
    }))
}

async fn publish_saved_leave(state: &Arc<AppState>, entry: &DepartureEntry, leave_digest: &str) {
    let Some(leave) = entry.leave(leave_digest) else {
        return;
    };
    let Some((_, info)) = live_record(state, &entry.group_id).await else {
        return;
    };
    let event = leave.event();
    publish_named_group_metadata_event(state, &info.metadata_topic, event).await;
    spawn_named_group_event_delivery_to_active_members(state, &info, event, &[]);
    spawn_group_control_event_redelivery(state, &info.metadata_topic, &info, event, &[]);
}

// -------------------------------------------------------- the pending join

async fn clear_pending_join(state: &AppState, entry: &DepartureEntry) {
    lock(&state.pending_open_joins).retain(|(group_id, _), _| *group_id != entry.group_id);
    let local = local_id(state);
    let key = live_record(state, &entry.group_id).await.map_or_else(
        || (entry.group_id.clone(), entry.group_id.clone()),
        |(key, info)| (key, info.mls_group_id),
    );
    retire_join_attempts_after_self_removal(state, &key.0, &entry.group_id, &key.1, &local).await;
    clear_expected_join_result_inviter(state, &join_result_key(&entry.group_id, &local));
}

/// The saved `MemberJoined` of an invite join.
pub(super) fn saved_member_joined(join: &SavedJoin) -> Option<NamedGroupMetadataEvent> {
    if !matches!(join.path, JoinPath::Invite { .. }) {
        return None;
    }
    let event = serde_json::from_str(&join.message).ok()?;
    matches!(event, NamedGroupMetadataEvent::MemberJoined { .. }).then_some(event)
}

/// The inviter's key, needed to verify a typed refusal after a restart. Any
/// key found must derive the inviter's ID, which the verifier checks.
async fn known_public_key_b64(state: &AppState, info: &GroupInfo, agent: &str) -> String {
    use base64::Engine as _;
    let from_chain = info
        .commit_log
        .iter()
        .rev()
        .find(|link| link.commit.committed_by == agent)
        .and_then(|link| hex::decode(&link.commit.signer_public_key).ok());
    let bytes = match (from_chain, parse_agent_id_hex(agent)) {
        (Some(bytes), _) => bytes,
        (None, Ok(id)) => state
            .agent
            .identity_discovery_cache()
            .read()
            .await
            .get(&id)
            .map(|found| found.agent_public_key.clone())
            .unwrap_or_default(),
        (None, Err(_)) => Vec::new(),
    };
    BASE64.encode(bytes)
}

/// Register an invite's join attempt and result poll again from the saved
/// bytes, or an open join with the admin it was last sent to.
async fn register_pending_join(
    state: &Arc<AppState>,
    entry: &DepartureEntry,
) -> Result<(), Failed> {
    let Some(join) = &entry.join else {
        return Err(Failed);
    };
    let JoinPath::Invite { inviter, .. } = &join.path else {
        let addressed = entry.addressed.as_deref();
        if let Some(admin) = addressed.and_then(|id| parse_agent_id_hex(id).ok()) {
            record_pending_open_join(state, &entry.group_id, admin);
        }
        return Ok(());
    };
    let (Some(event), Ok(inviter_id)) = (saved_member_joined(join), parse_agent_id_hex(inviter))
    else {
        return Err(Failed);
    };
    let Some(attempt_id) = member_joined_event_attempt_id(&event) else {
        return Err(Failed);
    };
    let Some((key, info)) = live_record(state, &entry.group_id).await else {
        return Err(Failed);
    };
    let member = local_id(state);
    let attempt_key = join_result_key(&entry.group_id, &member);
    record_expected_join_result_inviter(state, attempt_key.clone(), inviter.clone());
    let has_live_attempt = {
        let mut attempts = lock(&state.pending_join_attempts);
        let live = attempts.get(&attempt_key).is_some_and(|existing| {
            existing.attempt_id == attempt_id
                && existing.polls.iter().any(|handle| !handle.is_finished())
        });
        let stale = if live {
            None
        } else {
            attempts.remove(&attempt_key)
        };
        if let Some(mut stale) = stale {
            for handle in stale.polls.drain(..).chain(stale.tasks.drain(..)) {
                handle.abort();
            }
        }
        live
    };
    if has_live_attempt {
        return Ok(());
    }
    let inviter_public_key_b64 = known_public_key_b64(state, &info, inviter).await;
    lock(&state.last_join_outcomes).remove(&key);
    let payload = serde_json::to_vec(&event).unwrap_or_default();
    lock(&state.pending_join_attempts).insert(
        attempt_key.clone(),
        PendingJoinAttempt {
            attempt_id: attempt_id.clone(),
            local_group_key: key.clone(),
            invite_fingerprint: String::new(),
            invite_group_id: entry.group_id.clone(),
            inviter_public_key_b64,
            stored_resend: Some(MemberJoinedResend {
                metadata_topic: info.metadata_topic.clone(),
                event,
                payload,
            }),
            polls: Vec::new(),
            tasks: Vec::new(),
            listener_token: None,
            held_pending_notice: None,
            artifact_failure: None,
            local_wait: LocalWaitState::new(),
        },
    );
    lifecycle_events::begin_join_tracking(state, &entry.group_id, &key);
    ensure_named_group_listeners(Arc::clone(state), &key).await;
    let token = state
        .group_metadata_tasks
        .read()
        .await
        .get(&key)
        .map(|registration| registration.token);
    if let Some(attempt) = lock(&state.pending_join_attempts).get_mut(&attempt_key) {
        attempt.listener_token = token;
    }
    let poll = spawn_result_poll(
        Arc::clone(state),
        key,
        entry.group_id.clone(),
        inviter_id,
        member.clone(),
        attempt_id.clone(),
    );
    spawn_attempt_task_under_guard(
        state,
        &entry.group_id,
        &member,
        &attempt_id,
        AttemptTaskKind::Poll,
        None,
        poll,
    );
    Ok(())
}

/// Boxed as a plain type: the poll applies events, and an apply can register
/// a poll, so the compiler could not otherwise prove that either is `Send`.
fn spawn_result_poll(
    state: Arc<AppState>,
    group_key: String,
    stable_group_id: String,
    inviter: AgentId,
    member: String,
    attempt_id: String,
) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        poll_join_result_until_membership_confirmed(
            state,
            group_key,
            stable_group_id,
            inviter,
            member,
            false,
            None,
            attempt_id,
        )
        .await;
    })
}

/// Build one W1 from the saved join bytes. The signed part does not change.
pub(super) fn join_message(
    entry: &DepartureEntry,
    needs: Option<RejoinNeeds>,
    check: bool,
) -> Option<JoinMessage> {
    let statement = entry.statement.clone()?;
    let rejoin = Some(JoinRejoin {
        statement,
        check,
        needs,
    });
    let join = entry.join.as_ref()?;
    let fits = |bytes: Vec<u8>| {
        if bytes.len() <= x0x::dm::BASELINE_MAX_PAYLOAD_BYTES {
            return Some(bytes);
        }
        tracing::warn!(
            group_id = %LogHexId::group(&entry.group_id),
            bytes = bytes.len(),
            "join is too large to carry a rejoin statement; sending it without one"
        );
        None
    };
    if let Some(plain) = saved_member_joined(join) {
        let mut event = plain.clone();
        if let NamedGroupMetadataEvent::MemberJoined { rejoin: field, .. } = &mut event {
            *field = rejoin;
        }
        let event = match fits(serde_json::to_vec(&event).ok()?) {
            Some(_) => event,
            None if check => return None,
            None => plain,
        };
        return Some(JoinMessage::Invite(Box::new(event)));
    }
    let plain: JoinResultMessage = serde_json::from_str(&join.message).ok()?;
    let JoinResultMessage::OpenJoinRequest {
        group_id,
        member_agent_id,
        display_name,
        ..
    } = plain
    else {
        return None;
    };
    let message = JoinResultMessage::OpenJoinRequest {
        group_id,
        member_agent_id,
        display_name,
        rejoin,
    };
    fits(serde_json::to_vec(&message).ok()?).map(JoinMessage::OpenJoin)
}

pub(super) enum JoinMessage {
    OpenJoin(Vec<u8>),
    Invite(Box<NamedGroupMetadataEvent>),
}

/// What this node still lacks, for `needs`.
pub(super) async fn needs(state: &AppState, entry: &DepartureEntry) -> Option<RejoinNeeds> {
    if entry.phase == Phase::Joining {
        return Some(RejoinNeeds::Seat);
    }
    (!holds_key(state, entry).await).then_some(RejoinNeeds::Key)
}

// ---------------------------------------------------------------- messages

/// Answer a `status` or `go_ahead` about this node.
pub(super) async fn answer_query(
    state: &Arc<AppState>,
    sender: AgentId,
    machine: MachineId,
    group_id: &str,
    query: RejoinQuery,
) {
    let admin = hex::encode(sender.as_bytes());
    let Some(membership) = known_group_lock(state, group_id).await else {
        return;
    };
    let _guard = membership.lock().await;
    let Ok(Some(entry)) = Box::pin(current_entry(state, group_id)).await else {
        return;
    };
    let live_admin = live_record(state, &entry.group_id)
        .await
        .is_some_and(|(_, info)| {
            info.caller_role(&admin)
                .is_some_and(|role| role.at_least(GroupRole::Admin))
        });
    let mut status_about = None;
    let (event, counted) = match query.want {
        RejoinWant::Status { leave_digest } => {
            status_about = Some(leave_digest.clone());
            (
                Event::Status {
                    admin: admin.clone(),
                    leave_digest,
                    live_admin,
                },
                false,
            )
        }
        RejoinWant::GoAhead {
            action,
            seq,
            leave_digest,
        } => {
            let ask = match action {
                GoAheadAction::Admit => Ask::Admit {
                    ended_by: leave_digest,
                },
                GoAheadAction::Remove => Ask::Remove,
                GoAheadAction::Unrecognized => return,
            };
            (
                Event::GoAhead {
                    admin: admin.clone(),
                    seq,
                    ask,
                },
                !live_admin,
            )
        }
        RejoinWant::Withdraw { .. } | RejoinWant::Unrecognized => return,
    };
    // Checked before the step, so a suppressed answer never records a
    // go-ahead that was not given.
    let now = state.rejoin.clock().mono_ms;
    let budget = &state.rejoin.authority.answers;
    let group = &entry.group_id;
    let member = &query.member_agent_id;
    let allowed = match &status_about {
        Some(leave) => lock(budget).allows_status(group, &admin, member, leave, now),
        None => lock(budget).allows(group, &admin, counted, now),
    };
    if !allowed {
        return;
    }
    let asker = Asker {
        agent: sender,
        machine,
        query_id: query.query_id,
    };
    if let Ok(Some(transition)) = begin_for(state, &entry.group_id, &event, Some(asker)).await {
        match &status_about {
            Some(leave) => lock(budget).note_status(group, &admin, member, leave, now),
            None => lock(budget).note(group, &admin, counted, now),
        }
        let _ = transition.finish(state).await;
        lifecycle_events::refresh_join_status_for_group(state, &entry.group_id).await;
    }
}

/// True if `event` is a removal of this node that a `refused` may carry.
fn is_valid_removal(
    event: &NamedGroupMetadataEvent,
    info: Option<&GroupInfo>,
    entry: &DepartureEntry,
    local: &str,
) -> bool {
    let NamedGroupMetadataEvent::MemberRemoved {
        group_id,
        agent_id,
        actor,
        treekem_commit_b64,
        treekem_epoch,
        secret_epoch,
        commit: Some(commit),
        ..
    } = event
    else {
        return false;
    };
    if treekem_epoch.is_some() || treekem_commit_b64.is_some() {
        return false;
    }
    let Some(info) = info else {
        return false;
    };
    if *group_id != entry.group_id
        || commit.group_id != entry.group_id
        || agent_id != local
        || *actor != commit.committed_by
        || commit.committed_by == local
        || commit.withdrawn
        || commit.revision <= entry.last_seat_revision
    {
        return false;
    }
    if !info
        .members_v2
        .get(local)
        .is_some_and(crate::groups::GroupMember::is_active)
    {
        return false;
    }
    let ctx = crate::groups::state_commit::ApplyContext {
        current_state_hash: &info.state_hash,
        current_revision: info.state_revision,
        current_withdrawn: info.withdrawn,
        members_v2: &info.members_v2,
        join_seat_marker_agents: info.join_seat_key_marker_agents(),
        group_id: info.stable_group_id(),
    };
    // Behind-head members missing earlier commits fail closed here and receive genuine removals via normal chain catch-up.
    if crate::groups::state_commit::validate_apply(
        &ctx,
        commit,
        crate::groups::state_commit::ActionKind::AdminOrHigher,
    )
    .is_err()
    {
        return false;
    }
    let mut candidate = info.clone();
    candidate.remove_member(local, Some(actor.clone()));
    if let Some(epoch) = secret_epoch {
        candidate.secret_epoch = *epoch;
        candidate.security_binding = Some(format!("gss:epoch={epoch}"));
    }
    candidate.finalize_applied_commit(commit).is_ok()
}

/// Handle `stored`, `ended`, `refused` or `removed` sent to this node.
pub(super) async fn receive_answer(
    state: &Arc<AppState>,
    sender: &AgentId,
    group_id: &str,
    answer: RejoinAnswer,
) {
    let local = local_id(state);
    if !answer.is_valid(group_id, &local) {
        return;
    }
    let admin = hex::encode(sender.as_bytes());
    let Some(membership) = known_group_lock(state, group_id).await else {
        return;
    };
    let _guard = membership.lock().await;
    let Ok(Some(entry)) = Box::pin(current_entry(state, group_id)).await else {
        return;
    };
    // A check stops at the first answer, so only an answer to this attempt
    // may count as one.
    let answers_attempt = match &answer.reply {
        RejoinReply::Stored { seq, .. }
        | RejoinReply::Ended { seq, .. }
        | RejoinReply::Refused { seq, .. } => machine::from_attempt(&entry, &admin, *seq),
        _ => true,
    };
    if !answers_attempt {
        return;
    }
    let event = match answer.reply {
        RejoinReply::Stored { seq, head_revision } => Event::Stored {
            admin,
            seq,
            head_revision,
        },
        RejoinReply::Ended { seq, leave_digest } => Event::Ended {
            admin,
            seq,
            leave_digest,
        },
        RejoinReply::Refused { seq, event } => {
            let record = live_record(state, &entry.group_id).await;
            let info = record.as_ref().map(|(_, info)| info);
            let removal = event
                .as_deref()
                .is_some_and(|event| is_valid_removal(event, info, &entry, &local));
            if event.is_some() && !removal {
                tracing::debug!(group_id = %LogHexId::group(group_id), "refusal carries no usable removal event");
            }
            Event::Refused {
                next_admin: driver::next_admin(&entry, info, &admin, &local),
                admin,
                seq,
                removal,
            }
        }
        RejoinReply::Removed => {
            let known = answer
                .query_id
                .as_ref()
                .and_then(|id| lock(&state.rejoin.withdraws).get(id).cloned());
            let matches = known.is_some_and(|sent| {
                sent.group_id == entry.group_id && sent.admin == admin && sent.seq == entry.last_seq
            });
            if !matches {
                return;
            }
            Event::Removed { admin }
        }
        _ => return,
    };
    *lock(&state.rejoin.answers_seen)
        .entry(entry.group_id.clone())
        .or_default() += 1;
    let _ = handle(state, &entry.group_id, &event).await;
}

// ------------------------------------------------------- hooks in the routes

/// The invite join of `join_group_via_invite`, as the departure file keeps it.
#[must_use]
pub(in crate::server) fn invite_path(inviter: &str, invite_secret: &str) -> JoinPath {
    JoinPath::Invite {
        inviter: inviter.to_string(),
        invite_digest: blake3::hash(invite_secret.as_bytes()).to_hex().to_string(),
    }
}

/// Remember a leave before the seat changes. The returned transition is
/// `None` for a member with no rejoin attempt on record.
pub(in crate::server) async fn remember_leave(
    state: &Arc<AppState>,
    info: &GroupInfo,
    event: &NamedGroupMetadataEvent,
) -> Result<Option<Transition>, Failed> {
    let stable = info.stable_group_id().to_string();
    let local = local_id(state);
    let admins = active_admins(info)
        .into_iter()
        .filter(|id| *id != local)
        .collect();
    let leave = SavedLeave::new(event.clone(), admins).ok_or(Failed)?;
    if Box::pin(current_entry_inner(state, &stable, false))
        .await?
        .is_none()
    {
        let aliases = [info.mls_group_id.clone()]
            .into_iter()
            .filter(|alias| *alias != stable)
            .collect();
        let entry = DepartureEntry::first_leave(stable, aliases, leave, info.state_revision);
        state.rejoin.save(&entry).await?;
        return Ok(None);
    }
    let event = Event::UserDelete {
        leave: Some(Box::new(leave)),
    };
    let mut transition = begin_inner(state, &stable, &event, None, false)
        .await?
        .ok_or(Failed)?;
    transition
        .run_to(state, |effect| matches!(effect, Effect::ClearPendingJoin))
        .await?;
    // The route clears pending joins after its leave save lands, publishes the
    // leave and drops the group itself.
    transition
        .effects
        .retain(|effect| !matches!(effect, Effect::PublishLeave { .. } | Effect::DropGroup));
    Ok(Some(transition))
}

/// Remove a brand-new departure entry created by [`remember_leave`] when the
/// route's own leave save failed without replacing the local group record.
pub(in crate::server) async fn rollback_first_leave(state: &AppState, stable_group_id: &str) {
    let _ = state.rejoin.delete(stable_group_id).await;
}

/// The seal time for a new leave: `now_ms`, or the next millisecond that no
/// saved leave uses. Two leaves of one head differ only in this time.
pub(in crate::server) async fn unique_leave_time(
    state: &AppState,
    stable_group_id: &str,
    now_ms: u64,
) -> u64 {
    let Some(entry) = state.rejoin.entry(stable_group_id).await else {
        return now_ms;
    };
    let mut at = now_ms;
    while entry.leaves.iter().any(|leave| leave.sealed_at_ms() == at) {
        at = at.saturating_add(1);
    }
    at
}

/// `DELETE` while an attempt has no seat. Returns the group's name.
pub(in crate::server) async fn abandon_join(
    state: &Arc<AppState>,
    id: &str,
) -> Option<Result<String, Failed>> {
    let stable = state.rejoin.entry(id).await?.group_id;
    if !state.rejoin.is_joining(&stable) {
        return None;
    }
    let membership = group_membership_lock(state, &stable).await;
    let _guard = membership.lock().await;
    let entry = match Box::pin(current_entry(state, &stable)).await {
        Ok(Some(entry)) => entry,
        Ok(None) => return None,
        Err(Failed) => return Some(Err(Failed)),
    };
    if entry.phase != Phase::Joining {
        return None;
    }
    let name = live_record(state, &stable)
        .await
        .map_or_else(|| stable.clone(), |(_, info)| info.name);
    let done = handle(state, &stable, &Event::UserDelete { leave: None }).await;
    Some(done.map(|()| name))
}

/// A join result or snapshot has seated this node.
pub(in crate::server) async fn seat_granted(state: &Arc<AppState>, stable_group_id: &str) {
    let Some(entry) = state.rejoin.entry(stable_group_id).await else {
        return;
    };
    // Not reconciled first: reconciliation would read the new seat as one
    // that another path granted.
    let (live, _) = live(state, &entry).await;
    let step = machine::step(&entry, &Event::SeatGranted, &live, state.rejoin.clock());
    let _ = Transition::new(&entry, step, None).finish(state).await;
}

/// Before an add of this node applies: if the add extends one of this node's
/// own leaves, make that leave the head first.
pub(in crate::server) async fn apply_leave_named_by_add(
    state: &Arc<AppState>,
    stable_group_id: &str,
    actor: &str,
    commit: &crate::groups::GroupStateCommit,
) -> bool {
    let Ok(Some(entry)) = Box::pin(current_entry(state, stable_group_id)).await else {
        return false;
    };
    let local = local_id(state);
    let authorized = live_record(state, &entry.group_id)
        .await
        .is_some_and(|(_, info)| {
            info.secure_plane == x0x::mls::SecureGroupPlane::Gss
                && info
                    .caller_role(actor)
                    .is_some_and(|role| role.at_least(GroupRole::Admin))
        });
    if !authorized
        || actor == local
        || commit.group_id != entry.group_id
        || commit.withdrawn
        || commit.committed_by != actor
        || commit.verify_structure().is_err()
    {
        return false;
    }
    let named = entry.leaves.iter().rev().find(|leave| {
        leave.commit().is_some_and(|own| {
            Some(own.state_hash.as_str()) == commit.prev_state_hash.as_deref()
                && own.revision.checked_add(1) == Some(commit.revision)
        })
    });
    let Some(leave_digest) = named.map(|leave| leave.leave_digest.clone()) else {
        return false;
    };
    let (live, _) = live(state, &entry).await;
    // An add is not a W2 answer, so it must not record the actor as answered
    // whether or not the actor is already in `entry.admins`.
    let step = machine::ended_by_add(&entry, &leave_digest, &live, state.rejoin.clock());
    if step.effects.is_empty() {
        return false;
    }
    Transition::new(&entry, step, None)
        .finish(state)
        .await
        .is_ok()
}

/// What the apply path does with a removal of this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::server) enum SelfRemoval {
    /// Run today's teardown.
    TearDown,
    /// Take the commit as the new head but keep the attempt and its stub.
    KeepStub,
    /// Do not apply it.
    Ignore,
}

/// This node's own leave has arrived back by gossip.
pub(in crate::server) async fn own_leave_seen(
    state: &Arc<AppState>,
    stable_group_id: &str,
    commit: &crate::groups::GroupStateCommit,
) -> SelfRemoval {
    let leave_digest = crate::groups::rejoin::commit_digest(commit);
    let event = Event::OwnLeaveSeen { leave_digest };
    match begin(state, stable_group_id, &event).await {
        Ok(Some(transition)) => {
            let _ = transition.finish(state).await;
            SelfRemoval::Ignore
        }
        Ok(None) => SelfRemoval::TearDown,
        Err(Failed) => SelfRemoval::Ignore,
    }
}

/// An admin's removal or ban of this node is about to apply.
pub(in crate::server) async fn removal_applies(
    state: &Arc<AppState>,
    stable_group_id: &str,
    banned: bool,
) -> SelfRemoval {
    let entry = match Box::pin(current_entry(state, stable_group_id)).await {
        Ok(Some(entry)) => entry,
        Ok(None) => return SelfRemoval::TearDown,
        Err(Failed) => return SelfRemoval::Ignore,
    };
    if entry.phase == Phase::Joining && !banned {
        return SelfRemoval::KeepStub;
    }
    let event = if banned {
        Event::Banned
    } else {
        Event::RemovalApplied
    };
    let mut transition = match begin(state, stable_group_id, &event).await {
        Ok(Some(transition)) => transition,
        Ok(None) => return SelfRemoval::TearDown,
        Err(Failed) => return SelfRemoval::Ignore,
    };
    match transition
        .run_to(state, |effect| matches!(effect, Effect::DropGroup))
        .await
    {
        Ok(_) => SelfRemoval::TearDown,
        Err(Failed) => SelfRemoval::Ignore,
    }
}

/// A signed typed refusal is about to end this exact attempt. The new phase
/// is saved; the caller finalises the attempt and then runs the rest.
pub(in crate::server) async fn refuse_join(
    state: &Arc<AppState>,
    stable_group_id: &str,
    attempt_id: &str,
) -> Result<Option<Transition>, Failed> {
    let Some(entry) = Box::pin(current_entry(state, stable_group_id)).await? else {
        return Ok(None);
    };
    let entry_attempt = entry
        .join
        .as_ref()
        .and_then(saved_member_joined)
        .and_then(|event| member_joined_event_attempt_id(&event));
    if entry_attempt.as_deref() != Some(attempt_id) {
        return Ok(None);
    }
    let event = Event::JoinRefused { next_admin: None };
    let Some(mut transition) = begin(state, &entry.group_id, &event).await? else {
        return Ok(None);
    };
    if let Some((_, info)) = live_record(state, &entry.group_id).await {
        note_last_admins(state, &transition.entry, &info);
    }
    transition
        .run_to(state, |effect| matches!(effect, Effect::ClearPendingJoin))
        .await?;
    Ok(Some(transition))
}

/// How an open join starts.
pub(in crate::server) enum OpenJoinStart {
    /// This node has no departure to declare: send today's request.
    Ordinary,
    /// The rejoin schedule sends it.
    Started,
    NotSaved,
}

pub(in crate::server) async fn begin_open_join(
    state: &Arc<AppState>,
    stable_group_id: &str,
    message: &JoinResultMessage,
    authority: String,
) -> OpenJoinStart {
    let membership = group_membership_lock(state, stable_group_id).await;
    let _guard = membership.lock().await;
    let entry = match Box::pin(current_entry(state, stable_group_id)).await {
        Ok(Some(entry)) if entry.phase != Phase::Seated => entry,
        Ok(_) => return OpenJoinStart::Ordinary,
        Err(Failed) => return OpenJoinStart::NotSaved,
    };
    let Ok(message) = serde_json::to_string(message) else {
        return OpenJoinStart::NotSaved;
    };
    let event = Event::UserJoin {
        join: SavedJoin {
            path: JoinPath::OpenJoin,
            message,
        },
        base_seat: None,
    };
    let Ok(Some(mut transition)) = begin(state, &entry.group_id, &event).await else {
        return OpenJoinStart::NotSaved;
    };
    let resend = entry.phase == Phase::Joining
        && entry.join.as_ref().map(|join| &join.path) == Some(&JoinPath::OpenJoin);
    let ready = transition
        .run_to(state, |effect| matches!(effect, Effect::SendJoin { .. }))
        .await;
    if ready.is_err() {
        transition.rollback(state).await;
        return OpenJoinStart::NotSaved;
    }
    driver::start_join(state, &entry.group_id, (!resend).then_some(authority));
    lifecycle_events::refresh_join_status_for_group(state, &entry.group_id).await;
    OpenJoinStart::Started
}

/// How an invite join starts.
pub(in crate::server) enum InviteStart {
    /// No departure to declare, or already a member.
    Ordinary,
    /// The same invite is in progress. It was sent again.
    Resent(Box<GroupInfo>),
    /// A new attempt after a leave.
    Rejoin,
    /// A new attempt in place of one that has no seat yet.
    ReplacesAttempt,
    /// Departure state could not be reconciled or saved.
    NotSaved,
}

pub(in crate::server) async fn invite_start(
    state: &Arc<AppState>,
    stable_group_id: &str,
    path: &JoinPath,
) -> InviteStart {
    let entry = match Box::pin(current_entry(state, stable_group_id)).await {
        Ok(Some(entry)) if entry.phase != Phase::Seated => entry,
        Ok(_) => return InviteStart::Ordinary,
        Err(Failed) => return InviteStart::NotSaved,
    };
    if entry.phase != Phase::Joining {
        return InviteStart::Rejoin;
    }
    if let Some(join) = entry.join.clone().filter(|join| join.path == *path) {
        if let Some((_, info)) = live_record(state, &entry.group_id).await {
            let event = Event::UserJoin {
                join,
                base_seat: None,
            };
            if handle(state, &entry.group_id, &event).await.is_err() {
                return InviteStart::NotSaved;
            }
            return InviteStart::Resent(Box::new(info));
        }
    }
    InviteStart::ReplacesAttempt
}

/// Save a new invite attempt. The caller installs the stub and the attempt,
/// then runs the rest of the transition, which starts sending.
pub(in crate::server) async fn begin_invite_join(
    state: &Arc<AppState>,
    stable_group_id: &str,
    path: JoinPath,
    member_joined: &NamedGroupMetadataEvent,
    base_seat: Option<u64>,
) -> Result<Transition, Failed> {
    let message = serde_json::to_string(member_joined).map_err(|_| Failed)?;
    let event = Event::UserJoin {
        join: SavedJoin { path, message },
        base_seat,
    };
    let mut transition = begin(state, stable_group_id, &event).await?.ok_or(Failed)?;
    if transition
        .run_to(state, |effect| {
            matches!(effect, Effect::RegisterPendingJoin)
        })
        .await
        .is_err()
    {
        transition.rollback(state).await;
        return Err(Failed);
    }
    // Stub restoration after this point is owned by `join_group_via_invite`
    // under `named_groups_persistence_lock`.
    transition.dropped_stub = None;
    Ok(transition)
}

/// True if a snapshot must not seat this node: it gave up its seat, and the
/// snapshot can predate that.
pub(in crate::server) async fn refuses_snapshot(
    state: &Arc<AppState>,
    stable_group_id: &str,
    revision: u64,
) -> bool {
    match Box::pin(current_entry(state, stable_group_id)).await {
        Ok(Some(entry)) if entry.phase == Phase::Withdrawing => true,
        Ok(Some(entry)) if entry.phase == Phase::Left => revision <= entry.last_seat_revision,
        Ok(_) => false,
        Err(Failed) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{World, T0};
    use super::*;
    use crate::identity::AgentKeypair;

    fn spoofed_removal_with_commit(
        w: &World,
        commit: crate::groups::GroupStateCommit,
    ) -> NamedGroupMetadataEvent {
        NamedGroupMetadataEvent::MemberRemoved {
            group_id: w.group_id(),
            revision: 1,
            actor: w.admin_id(),
            agent_id: w.member_id(),
            treekem_commit_b64: None,
            treekem_epoch: None,
            secret_epoch: None,
            commit: Some(commit),
            target_key_package_b64: None,
        }
    }

    #[test]
    fn is_valid_removal_accepts_genuine_admin_removal_of_local() {
        let w = World::new();
        let entry = w.entry(Phase::Seated, true);
        let removal = w.removal_event();
        assert!(is_valid_removal(
            &removal,
            Some(&w.base),
            &entry,
            &w.member_id()
        ));
    }

    #[test]
    fn is_valid_removal_rejects_unrelated_admin_commits() {
        let w = World::new();
        let admin = AgentKeypair::generate().unwrap();
        let other = AgentKeypair::generate().unwrap();
        let mut base = GroupInfo::with_policy(
            "g".into(),
            String::new(),
            admin.agent_id(),
            "29".repeat(32),
            crate::groups::GroupPolicyPreset::PublicOpen.to_policy(),
        );
        base.seal_commit(&admin, T0 - 3).unwrap();
        let local = w.member_id();
        let other_hex = hex::encode(other.agent_id().as_bytes());
        let admin_hex = hex::encode(admin.agent_id().as_bytes());
        base.add_member(local.clone(), GroupRole::Member, None, None);
        base.seal_commit(&admin, T0 - 2).unwrap();
        base.add_member(other_hex.clone(), GroupRole::Member, None, None);
        base.seal_commit(&admin, T0 - 1).unwrap();

        let mut entry = w.entry(Phase::Seated, true);
        entry.group_id = base.stable_group_id().to_string();
        entry.last_seat_revision = base.state_revision;

        // Signed admin commit adding a third member.
        let third = AgentKeypair::generate().unwrap();
        let mut added = base.clone();
        added.add_member(
            hex::encode(third.agent_id().as_bytes()),
            GroupRole::Member,
            None,
            None,
        );
        let add_commit = added.seal_commit(&admin, T0).unwrap();
        let spoofed_add = NamedGroupMetadataEvent::MemberRemoved {
            group_id: entry.group_id.clone(),
            revision: 1,
            actor: admin_hex.clone(),
            agent_id: local.clone(),
            treekem_commit_b64: None,
            treekem_epoch: None,
            secret_epoch: None,
            commit: Some(add_commit),
            target_key_package_b64: None,
        };
        assert!(!is_valid_removal(&spoofed_add, Some(&base), &entry, &local));

        // Signed admin commit removing someone else.
        let mut removed_other = base.clone();
        removed_other.remove_member(&other_hex, Some(admin_hex.clone()));
        let remove_other_commit = removed_other.seal_commit(&admin, T0 + 1).unwrap();
        let spoofed_other = NamedGroupMetadataEvent::MemberRemoved {
            group_id: entry.group_id.clone(),
            revision: 1,
            actor: admin_hex,
            agent_id: local.clone(),
            treekem_commit_b64: None,
            treekem_epoch: None,
            secret_epoch: None,
            commit: Some(remove_other_commit),
            target_key_package_b64: None,
        };
        assert!(!is_valid_removal(
            &spoofed_other,
            Some(&base),
            &entry,
            &local
        ));
    }

    #[test]
    fn is_valid_removal_rejects_joining_without_trusted_roster_proof() {
        let w = World::new();
        let entry = w.entry(Phase::Joining, false);
        let removal = w.removal_event();

        // No local GroupInfo during open join.
        assert!(!is_valid_removal(&removal, None, &entry, &w.member_id()));

        // Local stub without an active seat for local.
        let mut stub = w.base.clone();
        stub.members_v2.remove(&w.member_id());
        assert!(!is_valid_removal(
            &removal,
            Some(&stub),
            &entry,
            &w.member_id()
        ));

        // Non-admin signer during Joining must not bypass admin verification.
        let outsider = AgentKeypair::generate().unwrap();
        let mut next = w.base.clone();
        next.remove_member(
            &w.member_id(),
            Some(hex::encode(outsider.agent_id().as_bytes())),
        );
        let outsider_commit = next.seal_commit(&outsider, T0 + 1).unwrap();
        let mut spoofed = spoofed_removal_with_commit(&w, outsider_commit);
        if let NamedGroupMetadataEvent::MemberRemoved { actor, .. } = &mut spoofed {
            *actor = hex::encode(outsider.agent_id().as_bytes());
        }
        assert!(!is_valid_removal(
            &spoofed,
            Some(&w.base),
            &entry,
            &w.member_id()
        ));
    }

    fn make_gss_removal_fixture() -> (
        GroupInfo,
        DepartureEntry,
        String,
        crate::groups::GroupStateCommit,
        u64,
        String,
    ) {
        let w = World::new();
        let admin = AgentKeypair::generate().unwrap();
        let member = AgentKeypair::generate().unwrap();
        let admin_hex = hex::encode(admin.agent_id().as_bytes());
        let member_hex = hex::encode(member.agent_id().as_bytes());

        let mut base = GroupInfo::with_policy(
            "gss-g".into(),
            String::new(),
            admin.agent_id(),
            "2a".repeat(32),
            crate::groups::GroupPolicyPreset::PrivateSecure.to_policy(),
        );
        base.seal_commit(&admin, T0 - 2).unwrap();
        base.add_member(member_hex.clone(), GroupRole::Member, None, None);
        base.seal_commit(&admin, T0 - 1).unwrap();

        let mut entry = w.entry(Phase::Seated, true);
        entry.group_id = base.stable_group_id().to_string();
        entry.last_seat_revision = base.state_revision;

        let mut next = base.clone();
        next.remove_member(&member_hex, Some(admin_hex.clone()));
        let (_, ep) = next.rotate_shared_secret();
        let commit = next.seal_commit(&admin, T0).unwrap();

        (base, entry, member_hex, commit, ep, admin_hex)
    }

    #[test]
    fn is_valid_removal_accepts_genuine_gss_removal_of_local() {
        let (base, entry, local, commit, ep, admin_hex) = make_gss_removal_fixture();
        let removal = NamedGroupMetadataEvent::MemberRemoved {
            group_id: entry.group_id.clone(),
            revision: 1,
            actor: admin_hex,
            agent_id: local.clone(),
            treekem_commit_b64: None,
            treekem_epoch: None,
            secret_epoch: Some(ep),
            commit: Some(commit),
            target_key_package_b64: None,
        };
        assert!(is_valid_removal(&removal, Some(&base), &entry, &local));
    }

    #[test]
    fn is_valid_removal_rejects_gss_removal_with_wrong_or_missing_secret_epoch() {
        let (base, entry, local, commit, ep, admin_hex) = make_gss_removal_fixture();
        let wrong_epoch = NamedGroupMetadataEvent::MemberRemoved {
            group_id: entry.group_id.clone(),
            revision: 1,
            actor: admin_hex.clone(),
            agent_id: local.clone(),
            treekem_commit_b64: None,
            treekem_epoch: None,
            secret_epoch: Some(ep + 1),
            commit: Some(commit.clone()),
            target_key_package_b64: None,
        };
        assert!(!is_valid_removal(&wrong_epoch, Some(&base), &entry, &local));

        let missing_epoch = NamedGroupMetadataEvent::MemberRemoved {
            group_id: entry.group_id.clone(),
            revision: 1,
            actor: admin_hex,
            agent_id: local.clone(),
            treekem_commit_b64: None,
            treekem_epoch: None,
            secret_epoch: None,
            commit: Some(commit),
            target_key_package_b64: None,
        };
        assert!(!is_valid_removal(
            &missing_epoch,
            Some(&base),
            &entry,
            &local
        ));
    }

    #[test]
    fn is_valid_removal_rejects_treekem_removal_payload() {
        let (base, entry, local, commit, ep, admin_hex) = make_gss_removal_fixture();
        let with_epoch = NamedGroupMetadataEvent::MemberRemoved {
            group_id: entry.group_id.clone(),
            revision: 1,
            actor: admin_hex.clone(),
            agent_id: local.clone(),
            treekem_commit_b64: None,
            treekem_epoch: Some(ep),
            secret_epoch: Some(ep),
            commit: Some(commit.clone()),
            target_key_package_b64: None,
        };
        assert!(!is_valid_removal(&with_epoch, Some(&base), &entry, &local));

        let with_commit_b64 = NamedGroupMetadataEvent::MemberRemoved {
            group_id: entry.group_id.clone(),
            revision: 1,
            actor: admin_hex,
            agent_id: local.clone(),
            treekem_commit_b64: Some("AAAA".into()),
            treekem_epoch: None,
            secret_epoch: Some(ep),
            commit: Some(commit),
            target_key_package_b64: None,
        };
        assert!(!is_valid_removal(
            &with_commit_b64,
            Some(&base),
            &entry,
            &local
        ));
    }
}
