#![cfg(test)]
//! The state table: every phase and event, every crash between saving a phase
//! and dropping the seat, and every reconciliation row.

use super::departures::{DepartureEntry, GoKind, JoinPath, LastGo, Phase, SavedJoin, StoredAnswer};
use super::fixtures::{digest, World, T0};
use super::machine::{
    after_drop, join_wait_ms, note_sent, reconcile, step, withdraw_wait_ms, Ask, Effect, Event,
    Live, Row, Step, JOIN_DEADLINE_MS,
};
use super::wire::RejoinReply;
use crate::groups::rejoin::{Clock, REJOIN_RECORD_MAX_AGE_MS, REJOIN_RECORD_SETTLE_MS};
use std::collections::BTreeSet;

const FORMS: [(&str, Phase, bool); 5] = [
    ("left", Phase::Left, false),
    ("joining", Phase::Joining, false),
    ("seated?", Phase::Seated, false),
    ("seated!", Phase::Seated, true),
    ("withdrawing", Phase::Withdrawing, false),
];

fn clock(after_leave_ms: u64) -> Clock {
    Clock {
        wall_ms: T0 + after_leave_ms,
        mono_ms: 1_000_000 + after_leave_ms,
    }
}

fn effect_name(effect: &Effect) -> String {
    match effect {
        Effect::SignStatement => "sign".into(),
        Effect::Save => "save".into(),
        Effect::DeleteEntry => "delete".into(),
        Effect::SealLeave => "seal".into(),
        Effect::PublishLeave { .. } => "publish".into(),
        Effect::SeatFromInvite => "seat".into(),
        Effect::ApplyLeave { .. } => "apply".into(),
        Effect::DropSeat => "drop-seat".into(),
        Effect::DropStub => "drop-stub".into(),
        Effect::DropGroup => "drop-group".into(),
        Effect::ClearPendingJoin => "clear".into(),
        Effect::RegisterPendingJoin => "register".into(),
        Effect::SendJoin { admin: None } => "send".into(),
        Effect::SendJoin { admin: Some(admin) } => format!("send:{admin}"),
        Effect::SendCheck => "check".into(),
        Effect::SendWithdrawal => "withdraw".into(),
        Effect::Reply(RejoinReply::Go) => "GO".into(),
        Effect::Reply(RejoinReply::Rejoined { .. }) => "REJOINED".into(),
        Effect::Reply(RejoinReply::Left { .. }) => "LEFT".into(),
        Effect::Reply(RejoinReply::Unknown) => "UNKNOWN".into(),
        Effect::Reply(other) => format!("{other:?}"),
        Effect::AlreadyMember => "member".into(),
        Effect::NotFound => "404".into(),
    }
}

fn form(entry: Option<&DepartureEntry>) -> &'static str {
    match entry.map(|entry| (entry.phase, entry.acknowledged)) {
        None => "deleted",
        Some((Phase::Left, _)) => "left",
        Some((Phase::Joining, _)) => "joining",
        Some((Phase::Seated, false)) => "seated?",
        Some((Phase::Seated, true)) => "seated!",
        Some((Phase::Withdrawing, _)) => "withdrawing",
    }
}

/// `-` for no change and no effect, else `form: effects`.
fn show(before: &DepartureEntry, step: &Step) -> String {
    if step.entry.as_ref() == Some(before) && step.effects.is_empty() {
        return "-".into();
    }
    let effects: Vec<String> = step.effects.iter().map(effect_name).collect();
    format!("{}: {}", form(step.entry.as_ref()), effects.join(" "))
}

/// The rules that hold in every cell, whatever the expected text says.
fn check_invariants(name: &str, before: &DepartureEntry, step: &Step) {
    let position = |wanted: fn(&Effect) -> bool| step.effects.iter().position(wanted);
    let saved = position(|e| matches!(e, Effect::Save | Effect::DeleteEntry));
    if step.entry.as_ref() != Some(before) {
        let saved = saved.unwrap_or_else(|| panic!("{name}: a change is not saved"));
        let first_visible = position(|e| {
            !matches!(
                e,
                Effect::Save | Effect::DeleteEntry | Effect::SignStatement | Effect::DropStub
            )
        });
        assert!(first_visible.is_none_or(|at| saved < at), "{name}");
    }
    let Some(after) = &step.entry else { return };
    let go = step.effects.contains(&Effect::Reply(RejoinReply::Go));
    let left = step
        .effects
        .iter()
        .any(|e| matches!(e, Effect::Reply(RejoinReply::Left { .. })));
    if go {
        let kind = after.last_go.as_ref().unwrap().kind;
        let phase = if kind == GoKind::Admit {
            Phase::Joining
        } else {
            Phase::Withdrawing
        };
        assert_eq!(after.phase, phase, "{name}");
    }
    if left {
        assert!(
            matches!(after.phase, Phase::Left | Phase::Withdrawing),
            "{name}"
        );
    }
    if after.phase == Phase::Joining {
        assert!(!after.acknowledged && after.deadline_ms.is_some(), "{name}");
    }
    let ends_attempt = matches!(before.phase, Phase::Joining | Phase::Seated)
        && matches!(after.phase, Phase::Left | Phase::Withdrawing);
    if ends_attempt {
        assert!(step.effects.contains(&Effect::ClearPendingJoin), "{name}");
        assert!(after.statement.is_none(), "{name}");
    }
    assert!(after.last_seq >= before.last_seq, "{name}");
    assert!(
        after.last_seat_revision >= before.last_seat_revision,
        "{name}"
    );
}

/// One number per event kind. A new kind does not compile until it is added
/// here, and the table then fails until it has a row.
fn event_kind(event: &Event) -> usize {
    match event {
        Event::UserJoin { .. } => 0,
        Event::UserDelete { .. } => 1,
        Event::SeatGranted => 2,
        Event::Stored { .. } => 3,
        Event::Ended { .. } => 4,
        Event::GoAhead { .. } => 5,
        Event::Status { .. } => 6,
        Event::RemovalApplied => 7,
        Event::OwnLeaveSeen { .. } => 8,
        Event::Refused { .. } => 9,
        Event::JoinRefused { .. } => 10,
        Event::Banned => 11,
        Event::Removed { .. } => 12,
        Event::Deadline => 13,
        Event::Expiry { .. } => 14,
        Event::StartUp { .. } => 15,
    }
}
const EVENT_KINDS: usize = 16;

/// Where the live head stands against the leave's parent `P`.
#[derive(Clone, Copy)]
enum Head {
    AtParent,
    Below,
    Past,
    Fork,
}

fn live_record(w: &World, row: Row, head: Head) -> Live {
    let (head_revision, head_hash) = match head {
        Head::AtParent => (w.head_revision(), w.head_hash()),
        Head::Below => (w.head_revision() - 1, digest(0xb0)),
        Head::Past => (w.head_revision() + 1, digest(0xb1)),
        Head::Fork => (w.head_revision(), digest(0xb2)),
    };
    Live::Record {
        row,
        head_revision,
        head_hash,
    }
}

fn live_for(w: &World, phase: Phase, head: Head) -> Live {
    match phase {
        Phase::Left | Phase::Withdrawing => Live::NoRecord,
        Phase::Joining => live_record(w, Row::Absent, head),
        Phase::Seated => live_record(w, Row::Active, head),
    }
}

fn invite() -> SavedJoin {
    SavedJoin {
        path: JoinPath::Invite {
            inviter: digest(0xaa),
            invite_digest: digest(0xcc),
        },
        message: "secret-value".into(),
    }
}

struct Case {
    name: &'static str,
    event: Event,
    head: Head,
    after_ms: u64,
    want: [&'static str; 5],
}

const NONE: &str = "-";
const GIVE_UP: &str = "withdrawing: save clear drop-group withdraw";
const TEARDOWN: &str = "left: save clear drop-group";
const LEFT_BY_USER: &str = "withdrawing: save clear publish drop-group withdraw";
const NEW_ATTEMPT: &str = "joining: sign save register send";
const NEW_SEAT: &str = "seated?: sign save register seat send";

#[allow(clippy::too_many_lines)]
fn cases(w: &World) -> Vec<Case> {
    let admin = w.admin_id();
    let leave_digest = w.leave_sealed_at(T0).leave_digest;
    let open_join = w.entry(Phase::Joining, false).join.unwrap();
    let next = Some("D".to_string());
    let ended = |leave_digest: &str| Event::Ended {
        admin: admin.clone(),
        seq: T0,
        leave_digest: leave_digest.into(),
    };
    let ask = |ask| Event::GoAhead {
        admin: admin.clone(),
        seq: T0,
        ask,
    };
    let admit = |digest: &str| {
        ask(Ask::Admit {
            ended_by: Some(digest.into()),
        })
    };
    let refused = |removal, next_admin: &Option<String>| Event::Refused {
        admin: admin.clone(),
        seq: T0,
        removal,
        next_admin: next_admin.clone(),
    };
    let status = |leave_digest: &str| Event::Status {
        admin: admin.clone(),
        leave_digest: leave_digest.into(),
        live_admin: false,
    };
    let case = |name, event, head, after_ms, want| Case {
        name,
        event,
        head,
        after_ms,
        want,
    };
    let at = Head::AtParent;
    let past_deadline = JOIN_DEADLINE_MS;
    vec![
        case(
            "user joins again, same open join",
            Event::UserJoin {
                join: open_join,
                base_seat: None,
            },
            at,
            1,
            [
                NEW_ATTEMPT,
                "joining: send",
                "seated?: member",
                "seated!: member",
                NEW_ATTEMPT,
            ],
        ),
        case(
            "user joins with an invite that does not list the member",
            Event::UserJoin {
                join: invite(),
                base_seat: None,
            },
            at,
            1,
            [
                NEW_ATTEMPT,
                "joining: drop-stub sign save register send",
                "seated?: member",
                "seated!: member",
                NEW_ATTEMPT,
            ],
        ),
        case(
            "user joins with an invite that lists the member",
            Event::UserJoin {
                join: invite(),
                base_seat: Some(w.head_revision()),
            },
            at,
            1,
            [
                NEW_SEAT,
                "seated?: drop-stub sign save register seat send",
                "seated?: member",
                "seated!: member",
                NEW_SEAT,
            ],
        ),
        case(
            "DELETE before the leave is sealed",
            Event::UserDelete { leave: None },
            at,
            1,
            [
                "left: 404",
                GIVE_UP,
                "seated?: seal",
                "seated!: seal",
                "withdrawing: 404",
            ],
        ),
        case(
            "DELETE with the sealed leave",
            Event::UserDelete {
                leave: Some(Box::new(w.leave_sealed_at(T0 + 1))),
            },
            at,
            1,
            [
                "left: 404",
                GIVE_UP,
                LEFT_BY_USER,
                LEFT_BY_USER,
                "withdrawing: 404",
            ],
        ),
        case(
            "join result or snapshot",
            Event::SeatGranted,
            at,
            1,
            [NONE, "seated!: save", "seated!: save", NONE, NONE],
        ),
        case(
            "stored",
            Event::Stored {
                admin: admin.clone(),
                seq: T0,
                head_revision: w.head_revision(),
            },
            at,
            1,
            [
                NONE,
                "joining: save",
                "seated!: save",
                "seated!: save",
                NONE,
            ],
        ),
        case(
            "ended, head at the leave's parent",
            ended(&leave_digest),
            at,
            1,
            [
                NONE,
                "joining: save apply",
                "joining: save apply register send",
                "joining: save apply register send",
                NONE,
            ],
        ),
        case(
            "ended, head below the leave's parent",
            ended(&leave_digest),
            Head::Below,
            1,
            [
                NONE,
                NONE,
                "joining: save drop-seat register send",
                "joining: save drop-seat register send",
                NONE,
            ],
        ),
        case(
            "ended, head past the leave's parent",
            ended(&leave_digest),
            Head::Past,
            1,
            [NONE; 5],
        ),
        case(
            "ended, another hash at the parent's revision",
            ended(&leave_digest),
            Head::Fork,
            1,
            [NONE; 5],
        ),
        case("ended, unknown digest", ended(&digest(9)), at, 1, [NONE; 5]),
        case(
            "go_ahead: admit with a digest",
            admit(&leave_digest),
            at,
            1,
            [
                NONE,
                "joining: save apply GO",
                "joining: save apply register GO send",
                "joining: save apply register GO send",
                NONE,
            ],
        ),
        case(
            "go_ahead: admit with a digest, head below",
            admit(&leave_digest),
            Head::Below,
            1,
            [
                NONE,
                "joining: save GO",
                "joining: save drop-seat register GO send",
                "joining: save drop-seat register GO send",
                NONE,
            ],
        ),
        case(
            "go_ahead: admit with a digest, another branch",
            admit(&leave_digest),
            Head::Fork,
            1,
            [NONE, "joining: save GO", NONE, NONE, NONE],
        ),
        case(
            "go_ahead: admit with an unknown digest",
            admit(&digest(9)),
            at,
            1,
            [NONE; 5],
        ),
        case(
            "go_ahead: admit without a digest",
            ask(Ask::Admit { ended_by: None }),
            at,
            1,
            [
                NONE,
                "joining: save GO",
                "joining: save drop-seat register GO send",
                NONE,
                NONE,
            ],
        ),
        case(
            "go_ahead: remove",
            ask(Ask::Remove),
            at,
            1,
            [NONE, NONE, NONE, NONE, "withdrawing: save GO"],
        ),
        case(
            "status about a saved leave",
            status(&leave_digest),
            at,
            1,
            [
                "left: save LEFT",
                "joining: REJOINED",
                "seated?: REJOINED",
                "seated!: REJOINED",
                "withdrawing: save LEFT",
            ],
        ),
        case(
            "status about an unknown leave",
            status(&digest(9)),
            at,
            1,
            [
                "left: UNKNOWN",
                "joining: REJOINED",
                "seated?: REJOINED",
                "seated!: REJOINED",
                "withdrawing: UNKNOWN",
            ],
        ),
        case(
            "an admin's removal applies",
            Event::RemovalApplied,
            at,
            1,
            [NONE, NONE, TEARDOWN, TEARDOWN, NONE],
        ),
        case(
            "the member's own leave arrives by gossip",
            Event::OwnLeaveSeen {
                leave_digest: leave_digest.clone(),
            },
            at,
            1,
            [
                NONE,
                "joining: send",
                "seated?: send",
                "seated!: send",
                NONE,
            ],
        ),
        case(
            "refused with a valid removal event",
            refused(true, &next),
            at,
            1,
            [NONE, TEARDOWN, TEARDOWN, TEARDOWN, NONE],
        ),
        case(
            "refused without one, another admin left",
            refused(false, &next),
            at,
            1,
            [
                NONE,
                "joining: save send:D",
                "joining: save drop-seat register send:D",
                NONE,
                NONE,
            ],
        ),
        case(
            "refused without one, no admin left",
            refused(false, &None),
            at,
            1,
            [NONE, GIVE_UP, GIVE_UP, NONE, NONE],
        ),
        case(
            "typed join refusal, another admin left",
            Event::JoinRefused { next_admin: next },
            at,
            1,
            [
                NONE,
                "joining: send:D",
                "joining: save drop-seat register send:D",
                NONE,
                NONE,
            ],
        ),
        case(
            "typed join refusal, no admin left",
            Event::JoinRefused { next_admin: None },
            at,
            1,
            [NONE, GIVE_UP, GIVE_UP, NONE, NONE],
        ),
        case(
            "ban applies",
            Event::Banned,
            at,
            1,
            [NONE, TEARDOWN, TEARDOWN, TEARDOWN, NONE],
        ),
        case(
            "removed",
            Event::Removed { admin },
            at,
            1,
            [NONE, NONE, NONE, NONE, "left: save"],
        ),
        case(
            "deadline not reached",
            Event::Deadline,
            at,
            past_deadline - 1,
            [NONE; 5],
        ),
        case(
            "deadline",
            Event::Deadline,
            at,
            past_deadline,
            [NONE, GIVE_UP, "seated?: save", "seated!: save", NONE],
        ),
        case(
            "expiry before 30 days",
            Event::Expiry { holds_key: true },
            at,
            REJOIN_RECORD_MAX_AGE_MS - 1,
            [NONE; 5],
        ),
        case(
            "expiry at 30 days",
            Event::Expiry { holds_key: false },
            at,
            REJOIN_RECORD_MAX_AGE_MS,
            [
                "deleted: delete",
                NONE,
                "deleted: delete",
                "deleted: delete",
                "deleted: delete",
            ],
        ),
        case(
            "start-up",
            Event::StartUp { holds_key: true },
            at,
            1,
            [
                NONE,
                "joining: register send",
                "seated?: register send",
                "seated!: check",
                "withdrawing: withdraw",
            ],
        ),
        case(
            "start-up without the group key",
            Event::StartUp { holds_key: false },
            at,
            1,
            [
                NONE,
                "joining: register send",
                "seated?: register send",
                "seated!: register send",
                "withdrawing: withdraw",
            ],
        ),
        case(
            "start-up past the deadline",
            Event::StartUp { holds_key: false },
            at,
            past_deadline,
            [
                NONE,
                GIVE_UP,
                "seated?: save check",
                "seated!: check",
                "withdrawing: withdraw",
            ],
        ),
    ]
}

#[test]
fn every_phase_and_event() {
    let w = World::new();
    let mut kinds = BTreeSet::new();
    let mut failures = Vec::new();
    for case in cases(&w) {
        kinds.insert(event_kind(&case.event));
        for ((label, phase, acknowledged), want) in FORMS.into_iter().zip(case.want) {
            let name = format!("{} in {label}", case.name);
            let before = w.entry(phase, acknowledged);
            let live = live_for(&w, phase, case.head);
            let got = step(&before, &case.event, &live, clock(case.after_ms));
            check_invariants(&name, &before, &got);
            let shown = show(&before, &got);
            if shown != want {
                failures.push(format!("{name}: want `{want}`, got `{shown}`"));
            }
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    assert_eq!(kinds, (0..EVENT_KINDS).collect(), "every event has a row");
}

/// Stop right after the save in every cell that takes a seat away. A restart
/// must finish the drop, or restore the seat after an interrupted `DELETE`.
#[test]
fn every_crash_between_the_save_and_the_drop() {
    let w = World::new();
    let mut crashes = 0;
    for case in cases(&w) {
        for acknowledged in [false, true] {
            let before = w.entry(Phase::Seated, acknowledged);
            let live = live_for(&w, Phase::Seated, case.head);
            let now = clock(case.after_ms);
            let got = step(&before, &case.event, &live, now);
            let Some(saved) = got.entry else { continue };
            if saved.phase == Phase::Seated {
                continue;
            }
            crashes += 1;
            let name = format!("{}, acknowledged {acknowledged}", case.name);
            let again = reconcile(&saved, &live, now);
            if matches!(case.event, Event::UserDelete { .. }) {
                let entry = again.entry.unwrap();
                assert_eq!(entry.phase, Phase::Seated, "{name}");
                assert_eq!(entry.acknowledged, acknowledged, "{name}");
                assert_eq!(entry.join, before.join, "{name}");
                assert!(entry.last_seq > saved.last_seq, "{name}");
                assert_eq!(entry.leaves.len(), 2, "the unsent leave stays listed");
                assert_eq!(again.effects, [Effect::SignStatement, Effect::Save]);
                continue;
            }
            let drops = got
                .effects
                .iter()
                .find(|e| {
                    matches!(
                        e,
                        Effect::DropGroup | Effect::DropSeat | Effect::ApplyLeave { .. }
                    )
                })
                .unwrap();
            assert_eq!(again.entry.as_ref(), Some(&saved), "{name}");
            assert_eq!(again.effects.len(), 1, "{name}");
            match (&again.effects[0], case.head) {
                // The head rule applies here: the file does not record which
                // message caused the drop.
                (Effect::ApplyLeave { .. }, Head::AtParent) => {
                    assert_eq!(saved.phase, Phase::Joining, "{name}");
                }
                (effect, _) => assert_eq!(effect, drops, "{name}"),
            }

            let gone = reconcile(&saved, &live_record(&w, Row::Absent, case.head), now);
            let entry = gone.entry.unwrap();
            assert_eq!(entry.phase, saved.phase, "{name}");
            assert_eq!(entry.pending_drop_head, None, "{name}");

            let moved = Live::Record {
                row: Row::Active,
                head_revision: w.head_revision() + 7,
                head_hash: digest(0xee),
            };
            let entry = reconcile(&saved, &moved, now).entry.unwrap();
            assert_eq!(form(Some(&entry)), "seated!", "{name}: a new seat wins");
            assert_eq!(entry.pending_drop_head, None, "{name}");
            assert_eq!(entry.last_seat_revision, w.head_revision() + 7, "{name}");
        }
    }
    assert!(crashes >= 15, "only {crashes} crash points");
}

#[test]
fn every_reconciliation_row() {
    let w = World::new();
    let head = Head::AtParent;
    let active = || live_record(&w, Row::Active, head);
    let absent = || live_record(&w, Row::Absent, head);
    let removed = || live_record(&w, Row::Removed, head);
    let own_leave_head = || Live::Record {
        row: Row::Removed,
        head_revision: w.head_revision() + 1,
        head_hash: w.leave_sealed_at(T0).commit().unwrap().state_hash.clone(),
    };
    let entry = |phase, acknowledged| w.entry(phase, acknowledged);
    let dropping = |phase| {
        let mut entry = w.entry(phase, false);
        entry.pending_drop_head = Some(w.head_hash());
        entry
    };
    let deleting = |acknowledged| {
        let mut entry = w.entry(Phase::Withdrawing, acknowledged);
        entry.join = w.entry(Phase::Seated, true).join;
        entry
    };
    let without_join = |phase| {
        let mut entry = w.entry(phase, true);
        entry.join = None;
        entry
    };
    let rows: Vec<(&str, DepartureEntry, Live, u64, &str)> = vec![
        (
            "1 left",
            dropping(Phase::Left),
            active(),
            1,
            "left: drop-group",
        ),
        (
            "1 withdrawing",
            dropping(Phase::Withdrawing),
            active(),
            1,
            "withdrawing: drop-group",
        ),
        (
            "1 joining, a leave extends the head",
            dropping(Phase::Joining),
            active(),
            1,
            "joining: apply",
        ),
        (
            "2 interrupted DELETE, unacknowledged",
            deleting(false),
            active(),
            1,
            "seated?: sign save",
        ),
        (
            "2 interrupted DELETE, acknowledged",
            deleting(true),
            active(),
            1,
            "seated!: sign save",
        ),
        (
            "3 left",
            entry(Phase::Left, false),
            active(),
            1,
            "seated!: sign save",
        ),
        (
            "3 withdrawing",
            entry(Phase::Withdrawing, false),
            active(),
            1,
            "seated!: sign save",
        ),
        (
            "4 left, own leave is the head",
            entry(Phase::Left, false),
            own_leave_head(),
            1,
            "left: publish drop-group",
        ),
        (
            "4 withdrawing, own leave is the head",
            entry(Phase::Withdrawing, false),
            own_leave_head(),
            1,
            "withdrawing: publish drop-group",
        ),
        (
            "4 left, another head",
            entry(Phase::Left, false),
            removed(),
            1,
            "left: drop-group",
        ),
        (
            "4 not for an imported stub",
            entry(Phase::Left, false),
            absent(),
            1,
            "-",
        ),
        (
            "5 joining",
            entry(Phase::Joining, false),
            active(),
            1,
            "seated!: save",
        ),
        (
            "6 unacknowledged, resumes",
            entry(Phase::Seated, false),
            absent(),
            1,
            "joining: save register send",
        ),
        (
            "6 acknowledged, resumes",
            entry(Phase::Seated, true),
            absent(),
            1,
            "joining: save register send",
        ),
        (
            "6 unacknowledged, removed row completes teardown",
            entry(Phase::Seated, false),
            removed(),
            1,
            "left: save clear drop-group",
        ),
        (
            "6 acknowledged, removed row completes teardown",
            entry(Phase::Seated, true),
            removed(),
            1,
            "left: save clear drop-group",
        ),
        (
            "6 cannot resume",
            without_join(Phase::Seated),
            absent(),
            1,
            "left: save clear",
        ),
        (
            "7 unacknowledged",
            entry(Phase::Seated, false),
            Live::NoRecord,
            1,
            "left: save clear",
        ),
        (
            "7 acknowledged",
            entry(Phase::Seated, true),
            Live::NoRecord,
            1,
            "left: save clear",
        ),
        ("8 stub", entry(Phase::Joining, false), absent(), 1, "-"),
        (
            "8 no record",
            entry(Phase::Joining, false),
            Live::NoRecord,
            1,
            "-",
        ),
        (
            "8 past the deadline",
            entry(Phase::Joining, false),
            Live::NoRecord,
            JOIN_DEADLINE_MS,
            GIVE_UP,
        ),
        (
            "consistent left",
            entry(Phase::Left, false),
            Live::NoRecord,
            1,
            "-",
        ),
        (
            "consistent withdrawing",
            entry(Phase::Withdrawing, false),
            Live::NoRecord,
            1,
            "-",
        ),
        (
            "consistent unacknowledged",
            entry(Phase::Seated, false),
            active(),
            1,
            "-",
        ),
        (
            "consistent acknowledged",
            entry(Phase::Seated, true),
            active(),
            1,
            "-",
        ),
    ];
    for (name, before, live, after_ms, want) in rows {
        let got = reconcile(&before, &live, clock(after_ms));
        check_invariants(name, &before, &got);
        assert_eq!(show(&before, &got), want, "{name}");
        let after = got.entry.unwrap();
        assert_eq!(after.leaves, before.leaves, "{name}: leaves are kept");
        if form(Some(&after)).starts_with("seated") {
            assert!(after.last_seat_revision >= w.head_revision(), "{name}");
        }
    }

    for head in [Head::Below, Head::Past, Head::Fork] {
        let live = live_record(&w, Row::Active, head);
        let Live::Record { head_hash, .. } = &live else {
            unreachable!()
        };
        let mut before = dropping(Phase::Joining);
        before.pending_drop_head = Some(head_hash.clone());
        let got = reconcile(&before, &live, clock(1));
        assert_eq!(show(&before, &got), "joining: drop-seat");
    }

    // A marked stub is this node's own. The unmarked one in row 4 is not.
    for (phase, want) in [
        (Phase::Left, "left: drop-group save"),
        (Phase::Withdrawing, "withdrawing: drop-group save"),
    ] {
        let before = dropping(phase);
        let got = reconcile(&before, &absent(), clock(1));
        assert_eq!(show(&before, &got), want);
        assert_eq!(got.entry.unwrap().pending_drop_head, None);
    }
}

/// An invite base can be past the leave's parent, where no leave of this node
/// extends the head. A crash there must still end in a dropped seat.
#[test]
fn a_crash_at_a_head_past_the_leave_still_drops_the_seat() {
    let w = World::new();
    let before = w.entry(Phase::Seated, false);
    let next_admin = Some(digest(0xd0));
    let events = [
        Event::JoinRefused {
            next_admin: next_admin.clone(),
        },
        Event::Refused {
            admin: w.admin_id(),
            seq: T0,
            removal: false,
            next_admin,
        },
        Event::GoAhead {
            admin: w.admin_id(),
            seq: T0,
            ask: Ask::Admit { ended_by: None },
        },
    ];
    for head in [Head::Past, Head::Fork] {
        let live = live_record(&w, Row::Active, head);
        for event in &events {
            let got = step(&before, event, &live, clock(1));
            assert!(got.effects.contains(&Effect::DropSeat), "{event:?}");
            let saved = got.entry.unwrap();
            assert_eq!(saved.phase, Phase::Joining, "{event:?}");
            let again = reconcile(&saved, &live, clock(1));
            assert_eq!(again.effects, [Effect::DropSeat], "{event:?}");
            assert_eq!(again.entry, Some(saved), "{event:?}");
        }
    }
}

#[test]
fn a_drop_marker_is_set_by_every_drop_but_delete_and_cleared_after_it() {
    let w = World::new();
    let live = live_record(&w, Row::Active, Head::AtParent);
    let before = w.entry(Phase::Seated, false);
    let refused = Event::JoinRefused { next_admin: None };
    let mut dropped = step(&before, &refused, &live, clock(1)).entry.unwrap();
    assert_eq!(dropped.pending_drop_head, Some(w.head_hash()));
    after_drop(&mut dropped);
    assert_eq!(dropped.pending_drop_head, None);

    let delete = Event::UserDelete {
        leave: Some(Box::new(w.leave_sealed_at(T0 + 1))),
    };
    let mut deleted = step(&before, &delete, &live, clock(1)).entry.unwrap();
    assert_eq!(deleted.pending_drop_head, None);
    assert!(deleted.join.is_some());
    after_drop(&mut deleted);
    assert!(deleted.join.is_none(), "the invite secret is dropped");

    let mut joining = w.entry(Phase::Joining, false);
    joining.pending_drop_head = Some(w.head_hash());
    after_drop(&mut joining);
    assert!(joining.join.is_some());
    joining.pending_drop_head = Some(w.head_hash());
    let join = Event::UserJoin {
        join: invite(),
        base_seat: None,
    };
    let next = step(&joining, &join, &live, clock(1)).entry.unwrap();
    assert_eq!(next.pending_drop_head, None);
}

#[test]
fn answers_from_another_attempt_or_admin_are_ignored() {
    let w = World::new();
    let leave_digest = w.leave_sealed_at(T0).leave_digest;
    for (admin, seq) in [
        (w.admin_id(), T0 - 1),
        (w.admin_id(), T0 + 1),
        (digest(5), T0),
    ] {
        let events = [
            Event::Stored {
                admin: admin.clone(),
                seq,
                head_revision: 9,
            },
            Event::Ended {
                admin: admin.clone(),
                seq,
                leave_digest: leave_digest.clone(),
            },
            Event::Refused {
                admin: admin.clone(),
                seq,
                removal: true,
                next_admin: None,
            },
            Event::GoAhead {
                admin: admin.clone(),
                seq,
                ask: Ask::Admit { ended_by: None },
            },
            Event::GoAhead {
                admin: admin.clone(),
                seq,
                ask: Ask::Remove,
            },
        ];
        for event in events {
            for (_, phase, acknowledged) in FORMS {
                let before = w.entry(phase, acknowledged);
                let live = live_for(&w, phase, Head::AtParent);
                let got = step(&before, &event, &live, clock(1));
                assert_eq!(show(&before, &got), "-", "{event:?} in {phase:?}");
            }
        }
    }

    let mut before = w.entry(Phase::Withdrawing, false);
    let stranger = Event::Removed { admin: digest(5) };
    let got = step(&before, &stranger, &Live::NoRecord, clock(1));
    assert_eq!(show(&before, &got), "-");
    note_sent(&mut before, &digest(5));
    let first_admin = Event::GoAhead {
        admin: w.admin_id(),
        seq: T0,
        ask: Ask::Remove,
    };
    let got = step(&before, &first_admin, &Live::NoRecord, clock(1));
    assert_eq!(show(&before, &got), "-", "no longer the addressed admin");
}

#[test]
fn status_is_answered_only_to_entitled_admins() {
    let w = World::new();
    let saved = w.leave_sealed_at(T0);
    let ask = |admin: String, live_admin| Event::Status {
        admin,
        leave_digest: saved.leave_digest.clone(),
        live_admin,
    };
    let mut before = w.entry(Phase::Left, false);
    let run = |before: &DepartureEntry, event| {
        show(before, &step(before, &event, &Live::NoRecord, clock(1)))
    };
    assert_eq!(run(&before, ask(digest(5), false)), "-");
    assert_eq!(run(&before, ask(digest(5), true)), "left: save LEFT");
    assert_eq!(run(&before, ask(w.admin_id(), false)), "left: save LEFT");
    note_sent(&mut before, &digest(5));
    assert_eq!(run(&before, ask(digest(5), false)), "left: save LEFT");
}

#[test]
fn left_reports_the_seat_floor_and_only_a_matching_leave() {
    let w = World::new();
    let saved = w.leave_sealed_at(T0);
    let ask = Event::Status {
        admin: w.admin_id(),
        leave_digest: saved.leave_digest.clone(),
        live_admin: false,
    };
    for (floor, has_leave) in [(w.head_revision(), true), (w.head_revision() + 3, false)] {
        let mut before = w.entry(Phase::Left, false);
        before.last_seat_revision = floor;
        let got = step(&before, &ask, &Live::NoRecord, clock(1));
        let Some(Effect::Reply(RejoinReply::Left {
            leave_digest,
            min_revision,
            leave,
        })) = got.effects.last()
        else {
            panic!("left");
        };
        assert_eq!(*leave_digest, saved.leave_digest);
        assert_eq!(*min_revision, floor);
        assert_eq!(
            leave.as_deref(),
            has_leave.then(|| before.leaves[0].event())
        );
    }

    let mut joining = w.entry(Phase::Joining, false);
    joining.last_seat_revision = 1;
    let stored = Event::Stored {
        admin: w.admin_id(),
        seq: T0,
        head_revision: 40,
    };
    let live = live_for(&w, Phase::Joining, Head::AtParent);
    let after = step(&joining, &stored, &live, clock(1)).entry.unwrap();
    assert_eq!(
        after.last_seat_revision, 40,
        "a stored head raises the floor"
    );
}

#[test]
fn one_go_ahead_at_a_time() {
    let w = World::new();
    let other = digest(5);
    let go_at = |admin: &str, kind, mono_ms| {
        Some(LastGo {
            admin: admin.into(),
            kind,
            at_ms: T0,
            mono_ms,
        })
    };
    let ask = Event::GoAhead {
        admin: w.admin_id(),
        seq: T0,
        ask: Ask::Admit { ended_by: None },
    };
    let status = Event::Status {
        admin: w.admin_id(),
        leave_digest: w.leave_sealed_at(T0).leave_digest,
        live_admin: true,
    };
    let now = |mono_ms| Clock {
        wall_ms: T0 + 1,
        mono_ms,
    };
    for kind in [GoKind::Admit, GoKind::Remove, GoKind::Left] {
        for (mono, allowed) in [(119_999, false), (120_000, true)] {
            let mut joining = w.entry(Phase::Joining, false);
            joining.last_go = go_at(&other, kind, 0);
            let stub = live_for(&w, Phase::Joining, Head::AtParent);
            let got = step(&joining, &ask, &stub, now(mono));
            assert_eq!(!got.effects.is_empty(), allowed, "{kind:?} {mono}");

            let mut left = w.entry(Phase::Left, false);
            left.last_go = go_at(&other, kind, 0);
            let got = step(&left, &status, &Live::NoRecord, now(mono));
            assert_eq!(!got.effects.is_empty(), allowed, "{kind:?} {mono}");
        }
        // The same admin may ask again at once, except for the opposite of
        // what it was last told.
        for (mono, waited) in [(9_999, false), (10_000, true)] {
            let mut left = w.entry(Phase::Left, false);
            left.last_go = go_at(&w.admin_id(), kind, 0);
            let got = step(&left, &status, &Live::NoRecord, now(mono));
            let allowed = waited || kind != GoKind::Admit;
            assert_eq!(!got.effects.is_empty(), allowed, "left {kind:?} {mono}");

            let mut joining = w.entry(Phase::Joining, false);
            joining.last_go = go_at(&w.admin_id(), kind, 0);
            let stub = live_for(&w, Phase::Joining, Head::AtParent);
            let got = step(&joining, &ask, &stub, now(mono));
            let allowed = waited || kind == GoKind::Admit;
            assert_eq!(!got.effects.is_empty(), allowed, "admit {kind:?} {mono}");
        }
    }
}

#[test]
fn waits_before_sending_use_the_monotonic_clock() {
    let w = World::new();
    let admin = w.admin_id();
    let other = digest(5);
    let six_minutes = 360_000;
    let mut entry = w.entry(Phase::Withdrawing, false);
    let at = |wall_after_leave: u64, mono_ms| Clock {
        wall_ms: T0 + wall_after_leave,
        mono_ms,
    };
    assert_eq!(join_wait_ms(&entry, &admin, at(0, 0)), 0);
    assert_eq!(withdraw_wait_ms(&entry, &admin, at(0, 0)), six_minutes);
    assert_eq!(withdraw_wait_ms(&entry, &admin, at(six_minutes, 0)), 0);
    let stepped_back = Clock {
        wall_ms: 0,
        mono_ms: 0,
    };
    assert_eq!(withdraw_wait_ms(&entry, &admin, stepped_back), six_minutes);

    for (kind, join_same) in [
        (GoKind::Admit, 0),
        (GoKind::Remove, 10_000),
        (GoKind::Left, 10_000),
    ] {
        entry.last_go = Some(LastGo {
            admin: admin.clone(),
            kind,
            at_ms: T0,
            mono_ms: 5_000,
        });
        let now = at(six_minutes, 5_000);
        assert_eq!(join_wait_ms(&entry, &admin, now), join_same, "{kind:?}");
        assert_eq!(join_wait_ms(&entry, &other, now), 120_000);
        assert_eq!(withdraw_wait_ms(&entry, &admin, now), 10_000);
        assert_eq!(withdraw_wait_ms(&entry, &other, now), 120_000);
        assert_eq!(withdraw_wait_ms(&entry, &admin, at(six_minutes, 15_000)), 0);
    }

    let json = serde_json::to_vec(&entry).unwrap();
    let restarted: DepartureEntry = serde_json::from_slice(&json).unwrap();
    let start = at(REJOIN_RECORD_SETTLE_MS, 0);
    assert_eq!(withdraw_wait_ms(&restarted, &admin, start), 10_000);
    assert_eq!(withdraw_wait_ms(&restarted, &other, start), 120_000);
    assert_eq!(restarted.addressed, None, "it answers no go until it sends");
}

#[test]
fn a_withdrawal_stops_only_when_every_admin_with_a_go_confirms() {
    let w = World::new();
    let (first, second) = (w.admin_id(), digest(5));
    let mut entry = w.entry(Phase::Withdrawing, false);
    note_sent(&mut entry, &second);
    let removed = |entry: &DepartureEntry, admin: &str| {
        let event = Event::Removed {
            admin: admin.into(),
        };
        step(entry, &event, &Live::NoRecord, clock(1))
            .entry
            .unwrap()
    };
    assert_eq!(removed(&entry, &second).phase, Phase::Left, "no go given");

    entry.admin_mut(&first).go = true;
    let half = removed(&entry, &second);
    assert_eq!(half.phase, Phase::Withdrawing);
    assert_eq!(removed(&half, &first).phase, Phase::Left);
}

#[test]
fn the_retire_rule_needs_every_condition() {
    let w = World::new();
    let floor = w.head_revision() + 1;
    let hour = REJOIN_RECORD_SETTLE_MS;
    let retired = |acknowledged, holds_key, stored: Option<u64>, head: Head, after_ms| {
        let mut entry = w.entry(Phase::Seated, acknowledged);
        let admin = w.admin_id();
        entry.admin_mut(&admin).stored = stored.map(|head_revision| StoredAnswer {
            head_revision,
            at_ms: T0,
        });
        let live = live_record(&w, Row::Active, head);
        let event = Event::Expiry { holds_key };
        step(&entry, &event, &live, clock(after_ms)).entry.is_none()
    };
    assert!(retired(true, true, Some(floor), Head::Past, hour));
    assert!(!retired(false, true, Some(floor), Head::Past, hour));
    assert!(!retired(true, false, Some(floor), Head::Past, hour));
    assert!(!retired(true, true, None, Head::Past, hour));
    assert!(!retired(true, true, Some(floor - 1), Head::Past, hour));
    assert!(!retired(true, true, Some(floor), Head::AtParent, hour));
    assert!(!retired(true, true, Some(floor + 1), Head::Past, hour));
    assert!(!retired(true, true, Some(floor), Head::Past, hour - 1));

    let mut entry = w.entry(Phase::Seated, true);
    let live = live_record(&w, Row::Active, Head::Past);
    for (head_revision, after_ms, want_at) in [
        (floor - 1, 1, T0 + 1),
        (floor, 2, T0 + 2),
        (floor + 1, 3, T0 + 2),
    ] {
        let event = Event::Stored {
            admin: w.admin_id(),
            seq: T0,
            head_revision,
        };
        entry = step(&entry, &event, &live, clock(after_ms)).entry.unwrap();
        let stored = entry.admin(&w.admin_id()).unwrap().stored.unwrap();
        assert_eq!(stored.at_ms, want_at, "a later check does not restart it");
    }
}

/// An answer to an earlier `seq` must not stop a later withdrawal or retire a
/// statement that no admin has stored.
#[test]
fn a_new_seq_forgets_older_answers() {
    let w = World::new();
    let admin = w.admin_id();
    let mut before = w.entry(Phase::Withdrawing, false);
    let record = before.admin_mut(&admin);
    (record.go, record.removed) = (true, true);
    record.stored = Some(StoredAnswer {
        head_revision: 9,
        at_ms: T0,
    });
    let live = live_record(&w, Row::Active, Head::Past);
    let seated = reconcile(&before, &live, clock(1)).entry.unwrap();
    assert_eq!(form(Some(&seated)), "seated!");
    let record = seated.admin(&admin).unwrap();
    assert!(record.go && !record.removed && record.stored.is_none());
}

#[test]
fn a_new_attempt_keeps_only_the_last_go_ahead() {
    let w = World::new();
    let mut before = w.entry(Phase::Withdrawing, false);
    before.admin_mut(&w.admin_id()).go = true;
    before.last_go = Some(LastGo {
        admin: w.admin_id(),
        kind: GoKind::Remove,
        at_ms: T0,
        mono_ms: 3,
    });
    before.last_seq = u64::MAX;
    let join = Event::UserJoin {
        join: invite(),
        base_seat: Some(50),
    };
    let after = step(&before, &join, &Live::NoRecord, clock(1))
        .entry
        .unwrap();
    assert!(after.admins.is_empty() && after.addressed.is_none());
    assert_eq!(after.last_go, before.last_go);
    assert_eq!(after.last_seq, u64::MAX, "seq saturates");
    assert_eq!(after.last_seat_revision, 50);
    assert_eq!(after.deadline_ms, Some(T0 + 1 + JOIN_DEADLINE_MS));
}
