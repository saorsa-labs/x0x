//! The leaving member's phases, as pure functions.
//!
//! [`step`] takes a saved entry and one event and returns the next entry and
//! an ordered list of effects. The caller runs the effects in order and stops
//! at the first that fails. A phase change is always saved before the seat
//! changes, and a `go` is sent only after both.
//!
//! Only `joining` can authorise a seat. Only `left` and `withdrawing` can
//! authorise a removal.

use super::departures::{
    DepartureEntry, GoKind, JoinPath, LastGo, Phase, SavedJoin, SavedLeave, StoredAnswer,
};
use super::wire::RejoinReply;
use crate::groups::rejoin::{next_seq, Clock, REJOIN_RECORD_MAX_AGE_MS, REJOIN_RECORD_SETTLE_MS};

/// How long an attempt stays in `joining`.
pub(in crate::server) const JOIN_DEADLINE_MS: u64 = 10 * 60 * 1_000;
/// After a go-ahead, no other admin is addressed or given one for this long.
const OTHER_ADMIN_WAIT_MS: u64 = 120_000;
/// Gap between opposite intentions towards one admin.
const OPPOSITE_WAIT_MS: u64 = 10_000;
/// Delay from the newest leave to the first `withdraw`. It lets the ordinary
/// hold and ask finish first and is not a safety rule.
const WITHDRAW_AFTER_LEAVE_MS: u64 = 6 * 60 * 1_000;

/// This node's own row in the live record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::server) enum Row {
    Active,
    /// The row is marked removed: the group is part-way through a deletion.
    Removed,
    /// There is no row: an unseated stub, which the user may have imported.
    Absent,
}

/// The live group record on this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::server) enum Live {
    NoRecord,
    Record {
        row: Row,
        head_revision: u64,
        head_hash: String,
    },
}

impl Live {
    fn seated(&self) -> bool {
        matches!(
            self,
            Self::Record {
                row: Row::Active,
                ..
            }
        )
    }

    fn head(&self) -> Option<(u64, &str)> {
        match self {
            Self::NoRecord => None,
            Self::Record {
                head_revision,
                head_hash,
                ..
            } => Some((*head_revision, head_hash)),
        }
    }
}

/// What an admin asks this node to confirm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::server) enum Ask {
    Admit { ended_by: Option<String> },
    Remove,
}

/// Everything that can happen to an entry. `admin` is always the
/// authenticated sender.
#[derive(Debug, Clone, PartialEq)]
pub(in crate::server) enum Event {
    UserJoin {
        join: SavedJoin,
        /// The invite base's revision, if that base lists this node.
        base_seat: Option<u64>,
    },
    /// `leave` is absent on the first call from a seat; the answer is then
    /// [`Effect::SealLeave`] and the caller tries again with the leave.
    UserDelete {
        leave: Option<Box<SavedLeave>>,
    },
    /// A join result or snapshot seats this node.
    SeatGranted,
    Stored {
        admin: String,
        seq: u64,
        head_revision: u64,
    },
    Ended {
        admin: String,
        seq: u64,
        leave_digest: String,
    },
    GoAhead {
        admin: String,
        seq: u64,
        ask: Ask,
    },
    Status {
        admin: String,
        leave_digest: String,
        /// The asker is an admin on this node's live roster.
        live_admin: bool,
    },
    /// An admin's removal of this node applies to the live group.
    RemovalApplied,
    /// This node's own leave arrived by gossip.
    OwnLeaveSeen {
        leave_digest: String,
    },
    Refused {
        admin: String,
        seq: u64,
        /// The answer carries a removal event the caller has validated.
        removal: bool,
        next_admin: Option<String>,
    },
    /// The signed typed refusal of this exact join attempt.
    JoinRefused {
        next_admin: Option<String>,
    },
    Banned,
    /// `removed`, matched to this node's own `withdraw`.
    Removed {
        admin: String,
    },
    Deadline,
    Expiry {
        /// This node holds every group key it needs.
        holds_key: bool,
    },
    StartUp {
        holds_key: bool,
    },
}

/// One thing the caller must do.
#[derive(Debug, Clone, PartialEq)]
pub(in crate::server) enum Effect {
    /// Sign a statement over the entry's `last_seq` and leaves into the entry.
    SignStatement,
    /// Save the entry.
    Save,
    /// Delete the entry from the file.
    DeleteEntry,
    /// Seal this node's leave, then repeat the event with it.
    SealLeave,
    /// Publish a saved leave.
    PublishLeave {
        leave_digest: String,
    },
    /// Take the seat that the invite base already lists.
    SeatFromInvite,
    /// Apply this node's own leave and keep an unseated stub at it.
    ApplyLeave {
        leave_digest: String,
    },
    /// Delete this node's row and keep the head as an unseated stub.
    DropSeat,
    /// Delete the unseated stub of an earlier attempt.
    DropStub,
    /// Delete the group locally, with today's teardown.
    DropGroup,
    /// Clear the open-join record and the join attempt.
    ClearPendingJoin,
    /// Register the open-join record, or the join attempt and its poll.
    RegisterPendingJoin,
    /// Run the W1 schedule. `None` keeps the current admin.
    SendJoin {
        admin: Option<String>,
    },
    /// Send one W1 with `check` set to an admin that answered over W2.
    SendCheck,
    /// Run the `withdraw` schedule.
    SendWithdrawal,
    Reply(RejoinReply),
    /// The join route answers that this node is already a member.
    AlreadyMember,
    /// The delete route answers 404.
    NotFound,
}

/// The result of one event. `entry` is `None` once the entry is deleted.
#[derive(Debug, Clone, PartialEq)]
pub(in crate::server) struct Step {
    pub(in crate::server) entry: Option<DepartureEntry>,
    pub(in crate::server) effects: Vec<Effect>,
}

impl Step {
    fn new(entry: DepartureEntry, effects: Vec<Effect>) -> Self {
        Self {
            entry: Some(entry),
            effects,
        }
    }

    /// No change and no answer.
    fn ignored(entry: &DepartureEntry) -> Self {
        Self::new(entry.clone(), Vec::new())
    }

    fn only(entry: &DepartureEntry, effect: Effect) -> Self {
        Self::new(entry.clone(), vec![effect])
    }
}

/// How this node's seat ends when one of its own leaves landed on an admin's
/// chain. `None` means the admin is on another branch.
fn head_rule(live: &Live, leave: &SavedLeave) -> Option<Effect> {
    let (revision, hash) = live.head()?;
    let parent = leave.commit()?.prev_state_hash.as_deref()?;
    if revision == leave.parent_revision() && hash == parent {
        Some(Effect::ApplyLeave {
            leave_digest: leave.leave_digest.clone(),
        })
    } else if revision < leave.parent_revision() {
        Some(Effect::DropSeat)
    } else {
        None
    }
}

fn enter_joining(entry: &mut DepartureEntry, now: Clock) {
    entry.phase = Phase::Joining;
    entry.acknowledged = false;
    entry.deadline_ms = Some(now.wall_ms.saturating_add(JOIN_DEADLINE_MS));
}

fn clear_attempt(entry: &mut DepartureEntry) {
    entry.acknowledged = false;
    entry.deadline_ms = None;
    entry.statement = None;
    entry.join = None;
}

fn enter_left(entry: &mut DepartureEntry) {
    entry.phase = Phase::Left;
    clear_attempt(entry);
}

/// Enter `withdrawing` for any reason but `DELETE` from a seat.
fn enter_withdrawing(entry: &mut DepartureEntry, now: Clock) {
    entry.phase = Phase::Withdrawing;
    clear_attempt(entry);
    start_new_seq(entry, now);
}

/// Mark the seat, or the stub of an attempt without one, as being dropped and
/// note its head.
fn begin_seat_drop(entry: &mut DepartureEntry, live: &Live) {
    entry.pending_drop_head = match live {
        Live::Record {
            row: Row::Active | Row::Absent,
            head_hash,
            ..
        } => Some(head_hash.clone()),
        _ => None,
    };
    raise_seat_revision(entry, live);
}

fn raise_seat_revision(entry: &mut DepartureEntry, live: &Live) {
    if let (true, Some((revision, _))) = (live.seated(), live.head()) {
        entry.last_seat_revision = entry.last_seat_revision.max(revision);
    }
}

/// Take a new `seq`. The old statement and the admins' `stored` and `removed`
/// answers belong to the old one.
fn start_new_seq(entry: &mut DepartureEntry, now: Clock) {
    entry.last_seq = next_seq(entry.last_seq, now.wall_ms);
    entry.statement = None;
    for admin in &mut entry.admins {
        admin.stored = None;
        admin.removed = false;
    }
}

/// Gap that a go-ahead of this kind keeps from an opposite one to the same
/// admin. `remove` and `left` both authorise a removal.
fn opposite_wait_ms(entry: &DepartureEntry, kind: GoKind) -> u64 {
    match &entry.last_go {
        Some(last) if (last.kind == GoKind::Admit) != (kind == GoKind::Admit) => OPPOSITE_WAIT_MS,
        _ => 0,
    }
}

/// True if a go-ahead of this kind to `admin` is allowed now.
fn may_go(entry: &DepartureEntry, admin: &str, kind: GoKind, now: Clock) -> bool {
    wait_after_go(entry, admin, opposite_wait_ms(entry, kind), now) == 0
}

fn record_go(entry: &mut DepartureEntry, admin: &str, kind: GoKind, now: Clock) {
    entry.last_go = Some(LastGo {
        admin: admin.to_string(),
        kind,
        at_ms: now.wall_ms,
        mono_ms: now.mono_ms,
    });
    if kind != GoKind::Left {
        entry.admin_mut(admin).go = true;
    }
}

fn wait_after_go(entry: &DepartureEntry, admin: &str, same_admin_ms: u64, now: Clock) -> u64 {
    entry.last_go.as_ref().map_or(0, |last| {
        let wait = if last.admin == admin {
            same_admin_ms
        } else {
            OTHER_ADMIN_WAIT_MS
        };
        wait.saturating_sub(now.mono_ms.saturating_sub(last.mono_ms))
    })
}

/// Milliseconds before a W1 may go to `admin`.
#[must_use]
pub(in crate::server) fn join_wait_ms(entry: &DepartureEntry, admin: &str, now: Clock) -> u64 {
    wait_after_go(entry, admin, opposite_wait_ms(entry, GoKind::Admit), now)
}

/// Milliseconds before a `withdraw` may go to `admin`.
#[must_use]
pub(in crate::server) fn withdraw_wait_ms(entry: &DepartureEntry, admin: &str, now: Clock) -> u64 {
    let after_leave = entry
        .newest_leave_ms()
        .saturating_add(WITHDRAW_AFTER_LEAVE_MS)
        .saturating_sub(now.wall_ms)
        .min(WITHDRAW_AFTER_LEAVE_MS);
    after_leave.max(wait_after_go(entry, admin, OPPOSITE_WAIT_MS, now))
}

/// Record that a W1 or `withdraw` is about to go to `admin`.
pub(in crate::server) fn note_sent(entry: &mut DepartureEntry, admin: &str) {
    entry.admin_mut(admin);
    entry.addressed = Some(admin.to_string());
}

/// Clear the drop marker, and the join bytes of a finished departure, once
/// the seat is gone from the saved group.
pub(in crate::server) fn after_drop(entry: &mut DepartureEntry) {
    entry.pending_drop_head = None;
    if matches!(entry.phase, Phase::Left | Phase::Withdrawing) {
        entry.join = None;
    }
}

/// Apply one event. The entry must already be reconciled with `live`.
#[must_use]
pub(in crate::server) fn step(
    entry: &DepartureEntry,
    event: &Event,
    live: &Live,
    now: Clock,
) -> Step {
    match event {
        Event::UserJoin { join, base_seat } => user_join(entry, join, *base_seat, live, now),
        Event::UserDelete { leave } => user_delete(entry, leave.as_deref(), live, now),
        Event::SeatGranted => seat_granted(entry, live),
        Event::Stored {
            admin,
            seq,
            head_revision,
        } => stored(entry, admin, *seq, *head_revision, now),
        Event::Ended {
            admin,
            seq,
            leave_digest,
        } => {
            if !from_attempt(entry, admin, *seq) {
                return Step::ignored(entry);
            }
            note_answer(entry, admin, ended(entry, leave_digest, live, now))
        }
        Event::GoAhead { admin, seq, ask } => go_ahead(entry, admin, *seq, ask, live, now),
        Event::Status {
            admin,
            leave_digest,
            live_admin,
        } => status(entry, admin, leave_digest, *live_admin, now),
        Event::RemovalApplied => match entry.phase {
            Phase::Seated => torn_down(entry, live),
            Phase::Left | Phase::Joining | Phase::Withdrawing => Step::ignored(entry),
        },
        Event::Banned => match entry.phase {
            Phase::Joining | Phase::Seated => torn_down(entry, live),
            Phase::Left | Phase::Withdrawing => Step::ignored(entry),
        },
        Event::OwnLeaveSeen { leave_digest } => match entry.phase {
            Phase::Joining | Phase::Seated if entry.leave(leave_digest).is_some() => {
                Step::only(entry, Effect::SendJoin { admin: None })
            }
            _ => Step::ignored(entry),
        },
        Event::Refused {
            admin,
            seq,
            removal,
            next_admin,
        } => {
            if !from_attempt(entry, admin, *seq) {
                return Step::ignored(entry);
            }
            let step = match entry.phase {
                Phase::Joining | Phase::Seated if *removal => torn_down(entry, live),
                _ => refused(entry, next_admin.as_ref(), live, now),
            };
            note_answer(entry, admin, step)
        }
        Event::JoinRefused { next_admin } => refused(entry, next_admin.as_ref(), live, now),
        Event::Removed { admin } => removed(entry, admin),
        Event::Deadline => deadline(entry, live, now),
        Event::Expiry { holds_key } => expiry(entry, *holds_key, live, now),
        Event::StartUp { holds_key } => start_up(entry, *holds_key, live, now),
    }
}

/// True if a pushed answer belongs to the current attempt.
pub(super) fn from_attempt(entry: &DepartureEntry, admin: &str, seq: u64) -> bool {
    seq == entry.last_seq && entry.admin(admin).is_some()
}

/// Record that a pushed answer that had an effect came from `admin`.
fn note_answer(before: &DepartureEntry, admin: &str, mut step: Step) -> Step {
    if step.effects.is_empty() {
        return step;
    }
    if let Some(next) = &mut step.entry {
        next.admin_mut(admin).answered = true;
        if *next != *before && !step.effects.contains(&Effect::Save) {
            step.effects.insert(0, Effect::Save);
        }
    }
    step
}

fn user_join(
    entry: &DepartureEntry,
    join: &SavedJoin,
    base_seat: Option<u64>,
    live: &Live,
    now: Clock,
) -> Step {
    let mut effects = Vec::new();
    match entry.phase {
        Phase::Seated => return Step::only(entry, Effect::AlreadyMember),
        Phase::Joining => {
            // An invite attempt without its stub was interrupted. The saved
            // join has nothing to receive its result.
            let resumable = join.path == JoinPath::OpenJoin || *live != Live::NoRecord;
            let same = entry
                .join
                .as_ref()
                .is_some_and(|held| held.path == join.path);
            if same && resumable {
                return Step::only(entry, Effect::SendJoin { admin: None });
            }
            effects.push(Effect::DropStub);
        }
        Phase::Left | Phase::Withdrawing => {}
    }
    let mut next = entry.clone();
    enter_joining(&mut next, now);
    start_new_seq(&mut next, now);
    next.join = Some(join.clone());
    next.admins.clear();
    next.addressed = None;
    next.pending_drop_head = None;
    effects.extend([
        Effect::SignStatement,
        Effect::Save,
        Effect::RegisterPendingJoin,
    ]);
    if let Some(revision) = base_seat {
        next.phase = Phase::Seated;
        next.last_seat_revision = next.last_seat_revision.max(revision);
        effects.push(Effect::SeatFromInvite);
    }
    effects.push(Effect::SendJoin { admin: None });
    Step::new(next, effects)
}

fn user_delete(
    entry: &DepartureEntry,
    leave: Option<&SavedLeave>,
    live: &Live,
    now: Clock,
) -> Step {
    let mut next = entry.clone();
    match entry.phase {
        Phase::Left | Phase::Withdrawing => Step::only(entry, Effect::NotFound),
        Phase::Joining => {
            begin_seat_drop(&mut next, live);
            enter_withdrawing(&mut next, now);
            Step::new(
                next,
                vec![
                    Effect::Save,
                    Effect::ClearPendingJoin,
                    Effect::DropGroup,
                    Effect::SendWithdrawal,
                ],
            )
        }
        Phase::Seated => {
            let Some(leave) = leave else {
                return Step::only(entry, Effect::SealLeave);
            };
            // `acknowledged`, the deadline and the join bytes stay until the
            // seat is gone, so a crash here can restore the seat as it was.
            next.phase = Phase::Withdrawing;
            next.pending_drop_head = None;
            raise_seat_revision(&mut next, live);
            next.remember_leave(leave.clone());
            start_new_seq(&mut next, now);
            Step::new(
                next,
                vec![
                    Effect::Save,
                    Effect::ClearPendingJoin,
                    Effect::PublishLeave {
                        leave_digest: leave.leave_digest.clone(),
                    },
                    Effect::DropGroup,
                    Effect::SendWithdrawal,
                ],
            )
        }
    }
}

fn seat_granted(entry: &DepartureEntry, live: &Live) -> Step {
    let waiting =
        entry.phase == Phase::Joining || (entry.phase == Phase::Seated && !entry.acknowledged);
    if !waiting {
        return Step::ignored(entry);
    }
    let mut next = entry.clone();
    next.phase = Phase::Seated;
    next.acknowledged = true;
    next.pending_drop_head = None;
    raise_seat_revision(&mut next, live);
    Step::new(next, vec![Effect::Save])
}

fn stored(entry: &DepartureEntry, admin: &str, seq: u64, head_revision: u64, now: Clock) -> Step {
    if !matches!(entry.phase, Phase::Joining | Phase::Seated) || !from_attempt(entry, admin, seq) {
        return Step::ignored(entry);
    }
    let mut next = entry.clone();
    if next.phase == Phase::Seated {
        next.acknowledged = true;
    }
    next.last_seat_revision = next.last_seat_revision.max(head_revision);
    let settled_at = next.highest_leave_revision();
    let record = next.admin_mut(admin);
    record.answered = true;
    // The retire hour runs from the first answer at or above the leaves, so
    // hourly checks do not restart it.
    if record
        .stored
        .is_none_or(|held| held.head_revision < settled_at)
    {
        record.stored = Some(StoredAnswer {
            head_revision,
            at_ms: now.wall_ms,
        });
    }
    if next == *entry {
        return Step::ignored(entry);
    }
    Step::new(next, vec![Effect::Save])
}

/// Lose a seat but keep trying: save, drop, then register and send again.
fn back_to_joining(
    entry: &DepartureEntry,
    drop: Effect,
    admin: Option<String>,
    live: &Live,
    now: Clock,
) -> Step {
    let mut next = entry.clone();
    begin_seat_drop(&mut next, live);
    enter_joining(&mut next, now);
    Step::new(
        next,
        vec![
            Effect::Save,
            drop,
            Effect::RegisterPendingJoin,
            Effect::SendJoin { admin },
        ],
    )
}

/// Apply a saved leave named as the parent of an incoming `MemberAdded`.
/// Unlike `Event::Ended`, an add is not a W2 answer and never marks any admin
/// answered or inserts an untracked admin into `entry.admins`.
#[must_use]
pub(in crate::server) fn ended_by_add(
    entry: &DepartureEntry,
    leave_digest: &str,
    live: &Live,
    now: Clock,
) -> Step {
    ended(entry, leave_digest, live, now)
}

fn ended(entry: &DepartureEntry, digest: &str, live: &Live, now: Clock) -> Step {
    let Some(rule) = entry.leave(digest).and_then(|leave| head_rule(live, leave)) else {
        return Step::ignored(entry);
    };
    match entry.phase {
        Phase::Left | Phase::Withdrawing => Step::ignored(entry),
        Phase::Joining => match rule {
            Effect::ApplyLeave { .. } => Step::only(entry, rule),
            _ => Step::ignored(entry),
        },
        Phase::Seated => back_to_joining(entry, rule, None, live, now),
    }
}

fn go_ahead(
    entry: &DepartureEntry,
    admin: &str,
    seq: u64,
    ask: &Ask,
    live: &Live,
    now: Clock,
) -> Step {
    let kind = match ask {
        Ask::Admit { .. } => GoKind::Admit,
        Ask::Remove => GoKind::Remove,
    };
    if seq != entry.last_seq
        || entry.addressed.as_deref() != Some(admin)
        || !may_go(entry, admin, kind, now)
    {
        return Step::ignored(entry);
    }
    let invite_without_record = *live == Live::NoRecord
        && entry
            .join
            .as_ref()
            .is_some_and(|join| matches!(join.path, JoinPath::Invite { .. }));
    if kind == GoKind::Admit && invite_without_record {
        return Step::ignored(entry);
    }
    let mut step = match (ask, entry.phase) {
        (Ask::Remove, Phase::Withdrawing) | (Ask::Admit { ended_by: None }, Phase::Joining) => {
            Step::ignored(entry)
        }
        (Ask::Admit { ended_by: None }, Phase::Seated) if !entry.acknowledged => {
            back_to_joining(entry, Effect::DropSeat, None, live, now)
        }
        (
            Ask::Admit {
                ended_by: Some(digest),
            },
            Phase::Joining | Phase::Seated,
        ) if entry.leave(digest).is_some() => ended(entry, digest, live, now),
        _ => return Step::ignored(entry),
    };
    let Some(next) = &mut step.entry else {
        return Step::ignored(entry);
    };
    if kind == GoKind::Admit && next.phase != Phase::Joining {
        return Step::ignored(entry);
    }
    record_go(next, admin, kind, now);
    if !step.effects.contains(&Effect::Save) {
        step.effects.insert(0, Effect::Save);
    }
    // The `go` must reach the admin within 5 s, so it leads the new schedule.
    let at = step
        .effects
        .iter()
        .position(|effect| matches!(effect, Effect::SendJoin { .. }))
        .unwrap_or(step.effects.len());
    step.effects.insert(at, Effect::Reply(RejoinReply::Go));
    step
}

fn status(
    entry: &DepartureEntry,
    admin: &str,
    leave_digest: &str,
    live_admin: bool,
    now: Clock,
) -> Step {
    let entitled = live_admin
        || entry.admin(admin).is_some()
        || entry
            .leaves
            .iter()
            .any(|leave| leave.parent_admins.iter().any(|id| id == admin));
    if !entitled {
        return Step::ignored(entry);
    }
    match entry.phase {
        Phase::Joining | Phase::Seated => match &entry.statement {
            Some(statement) => Step::only(
                entry,
                Effect::Reply(RejoinReply::Rejoined {
                    statement: Box::new(statement.clone()),
                }),
            ),
            None => Step::ignored(entry),
        },
        Phase::Left | Phase::Withdrawing => {
            if entry.leave(leave_digest).is_none() {
                return Step::only(entry, Effect::Reply(RejoinReply::Unknown));
            }
            if !may_go(entry, admin, GoKind::Left, now) {
                return Step::ignored(entry);
            }
            let mut next = entry.clone();
            record_go(&mut next, admin, GoKind::Left, now);
            let reply = RejoinReply::Left {
                leave_digest: leave_digest.to_string(),
                min_revision: next.last_seat_revision,
                leave: next
                    .leave_to_send()
                    .map(|leave| Box::new(leave.event().clone())),
            };
            Step::new(next, vec![Effect::Save, Effect::Reply(reply)])
        }
    }
}

/// End the attempt because an admin removed or banned this node.
fn torn_down(entry: &DepartureEntry, live: &Live) -> Step {
    let mut next = entry.clone();
    begin_seat_drop(&mut next, live);
    enter_left(&mut next);
    Step::new(
        next,
        vec![Effect::Save, Effect::ClearPendingJoin, Effect::DropGroup],
    )
}

fn give_up(entry: &DepartureEntry, live: &Live, now: Clock) -> Step {
    let mut next = entry.clone();
    begin_seat_drop(&mut next, live);
    enter_withdrawing(&mut next, now);
    Step::new(
        next,
        vec![
            Effect::Save,
            Effect::ClearPendingJoin,
            Effect::DropGroup,
            Effect::SendWithdrawal,
        ],
    )
}

/// A refusal with no removal event. It never ends an acknowledged seat.
fn refused(entry: &DepartureEntry, next_admin: Option<&String>, live: &Live, now: Clock) -> Step {
    match entry.phase {
        Phase::Left | Phase::Withdrawing => return Step::ignored(entry),
        Phase::Seated if entry.acknowledged => return Step::ignored(entry),
        Phase::Joining | Phase::Seated => {}
    }
    let Some(admin) = next_admin else {
        return give_up(entry, live, now);
    };
    let admin = Some(admin.clone());
    if entry.phase == Phase::Joining {
        return Step::only(entry, Effect::SendJoin { admin });
    }
    back_to_joining(entry, Effect::DropSeat, admin, live, now)
}

fn removed(entry: &DepartureEntry, admin: &str) -> Step {
    if entry.phase != Phase::Withdrawing || entry.admin(admin).is_none() {
        return Step::ignored(entry);
    }
    let mut next = entry.clone();
    let record = next.admin_mut(admin);
    record.answered = true;
    record.removed = true;
    // Any admin that got a `go` may have sealed on it, so each must confirm.
    let done = next
        .admins
        .iter()
        .all(|record| !record.go || record.removed);
    if done {
        enter_left(&mut next);
    }
    if next == *entry {
        return Step::ignored(entry);
    }
    Step::new(next, vec![Effect::Save])
}

fn deadline(entry: &DepartureEntry, live: &Live, now: Clock) -> Step {
    if entry.deadline_ms.is_none_or(|at| now.wall_ms < at) {
        return Step::ignored(entry);
    }
    match entry.phase {
        Phase::Left | Phase::Withdrawing => Step::ignored(entry),
        Phase::Joining => give_up(entry, live, now),
        Phase::Seated => {
            let mut next = entry.clone();
            next.deadline_ms = None;
            Step::new(next, vec![Effect::Save])
        }
    }
}

fn expiry(entry: &DepartureEntry, holds_key: bool, live: &Live, now: Clock) -> Step {
    let too_old = now.wall_ms.saturating_sub(entry.newest_leave_ms()) >= REJOIN_RECORD_MAX_AGE_MS;
    let expired = match entry.phase {
        Phase::Joining => false,
        Phase::Left | Phase::Withdrawing => too_old,
        Phase::Seated => too_old || (entry.acknowledged && holds_key && settled(entry, live, now)),
    };
    if !expired {
        return Step::ignored(entry);
    }
    Step {
        entry: None,
        effects: vec![Effect::DeleteEntry],
    }
}

/// The retire rule: an admin stored the statement at or above every listed
/// leave, this node has reached that head, and an hour has passed.
fn settled(entry: &DepartureEntry, live: &Live, now: Clock) -> bool {
    let floor = entry.highest_leave_revision();
    let Some((head, _)) = live.head() else {
        return false;
    };
    entry
        .admins
        .iter()
        .filter_map(|admin| admin.stored)
        .any(|stored| {
            stored.head_revision >= floor
                && head >= stored.head_revision
                && now.wall_ms.saturating_sub(stored.at_ms) >= REJOIN_RECORD_SETTLE_MS
        })
}

fn start_up(entry: &DepartureEntry, holds_key: bool, live: &Live, now: Clock) -> Step {
    let open = entry.deadline_ms.is_some_and(|at| now.wall_ms < at);
    match entry.phase {
        Phase::Left => Step::ignored(entry),
        Phase::Withdrawing => Step::only(entry, Effect::SendWithdrawal),
        Phase::Seated if entry.acknowledged && (holds_key || !open) => {
            Step::only(entry, Effect::SendCheck)
        }
        Phase::Joining | Phase::Seated if open => Step::new(
            entry.clone(),
            vec![
                Effect::RegisterPendingJoin,
                Effect::SendJoin { admin: None },
            ],
        ),
        Phase::Joining => give_up(entry, live, now),
        Phase::Seated => {
            let mut step = deadline(entry, live, now);
            step.effects.push(Effect::SendCheck);
            step
        }
    }
}

/// Bring a saved entry into line with the live group.
///
/// This runs at load and before every W2 answer, but not while this process
/// is part-way through a transition for the group. The live roster wins,
/// except that a drop this node had already saved is finished.
#[must_use]
pub(in crate::server) fn reconcile(entry: &DepartureEntry, live: &Live, now: Clock) -> Step {
    let mut next = entry.clone();
    if live.seated() {
        let (_, head_hash) = live.head().unwrap_or_default();
        let drop_pending = entry.pending_drop_head.as_deref() == Some(head_hash);
        if drop_pending && entry.phase != Phase::Seated {
            return Step::only(entry, finish_drop(entry, live));
        }
        next.pending_drop_head = None;
        raise_seat_revision(&mut next, live);
        let mut effects = Vec::new();
        match entry.phase {
            Phase::Seated => {}
            Phase::Joining => {
                next.phase = Phase::Seated;
                next.acknowledged = true;
            }
            Phase::Left | Phase::Withdrawing => {
                // Saved join bytes mean a `DELETE` that never finished.
                next.acknowledged = entry.join.is_none() || entry.acknowledged;
                next.phase = Phase::Seated;
                start_new_seq(&mut next, now);
                effects.push(Effect::SignStatement);
            }
        }
        if next != *entry {
            effects.push(Effect::Save);
        }
        return Step::new(next, effects);
    }

    after_drop(&mut next);
    let mut effects = Vec::new();
    match entry.phase {
        Phase::Left | Phase::Withdrawing => {
            // A stub that this node did not mark can be an imported card.
            let stub_left = matches!(
                live,
                Live::Record {
                    row: Row::Absent,
                    ..
                }
            ) && live.head().map(|(_, hash)| hash)
                == entry.pending_drop_head.as_deref();
            if stub_left {
                return Step::new(next, vec![Effect::DropGroup, Effect::Save]);
            }
            if let Live::Record {
                row: Row::Removed,
                head_hash,
                ..
            } = live
            {
                let unsent = entry.leaves.iter().rev().find(|leave| {
                    leave
                        .commit()
                        .is_some_and(|commit| commit.state_hash == *head_hash)
                });
                if let Some(leave) = unsent {
                    effects.push(Effect::PublishLeave {
                        leave_digest: leave.leave_digest.clone(),
                    });
                }
                effects.push(Effect::DropGroup);
            }
        }
        Phase::Seated => match live {
            Live::Record {
                row: Row::Absent, ..
            } if next.join.is_some() && next.statement.is_some() => {
                enter_joining(&mut next, now);
                effects.extend([
                    Effect::RegisterPendingJoin,
                    Effect::SendJoin { admin: None },
                ]);
            }
            Live::Record {
                row: Row::Removed, ..
            } => {
                enter_left(&mut next);
                effects.extend([Effect::ClearPendingJoin, Effect::DropGroup]);
            }
            _ => {
                enter_left(&mut next);
                effects.push(Effect::ClearPendingJoin);
            }
        },
        Phase::Joining => {
            let resumes = next.join.is_some()
                && next.statement.is_some()
                && next.deadline_ms.is_some_and(|at| now.wall_ms < at);
            if !resumes {
                return give_up(&next, live, now);
            }
        }
    }
    if next != *entry {
        effects.insert(0, Effect::Save);
    }
    Step::new(next, effects)
}

fn finish_drop(entry: &DepartureEntry, live: &Live) -> Effect {
    if entry.phase != Phase::Joining {
        return Effect::DropGroup;
    }
    entry
        .leaves
        .iter()
        .rev()
        .filter_map(|leave| head_rule(live, leave))
        .find(|effect| matches!(effect, Effect::ApplyLeave { .. }))
        .unwrap_or(Effect::DropSeat)
}
