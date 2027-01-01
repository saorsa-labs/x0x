//! Hold and ask: one admin's rounds of questions about a displaced leave.
//!
//! An answer or a silence is spent within 10 seconds of its own round. A
//! blocked hold asks everyone again, because a member can rejoin through
//! another admin without any commit that shows it.

use super::admin::CatchUpCheck;
use super::Clock;
use crate::groups::displaced_self_leave::within_displaced_self_leave_age_bound;

/// When each `status` question of a round is sent. The last one goes out with
/// the catch-up check, so one silent admin cannot use up the whole limit.
pub(crate) const QUESTION_OFFSETS_MS: [u64; 4] = [0, 3_000, 6_000, 10_000];

/// How long a `left`, or the silence after the last question, authorises a
/// removal.
pub(crate) const ANSWER_VALID_MS: u64 = 10_000;

/// Wait between catch-up checks while a hold is blocked.
pub(crate) const BLOCKED_RETRY_MS: u64 = 30_000;

/// Why a round may remove the member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Basis {
    /// The leaver answered `left` to this round's question.
    Left { at: u64, min_revision: u64 },
    /// Nobody had answered when the last question was sent.
    Silence { at: u64 },
}

impl Basis {
    fn at(self) -> u64 {
        match self {
            Self::Left { at, .. } | Self::Silence { at } => at,
        }
    }

    /// True while this answer or silence may still authorise a removal.
    fn is_fresh(self, now: Clock) -> bool {
        now.mono_ms.saturating_sub(self.at()) <= ANSWER_VALID_MS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Asking { started: u64, asked: usize },
    Checking { basis: Basis },
    Blocked { retry_at: u64 },
    Rechecking,
    Ended,
}

/// What happened to a hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HoldEvent {
    Tick,
    /// `left` from the leaver, for this leave and this round's `query_id`.
    Left {
        min_revision: u64,
    },
    /// The catch-up check finished at this local head.
    CheckDone {
        check: CatchUpCheck,
        head_revision: u64,
    },
}

/// What the caller does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HoldAction {
    None,
    /// Send one `status` question. `new_round` needs a fresh `query_id`.
    Ask {
        new_round: bool,
    },
    /// Send the last question and start the catch-up check.
    AskAndCheck,
    /// Drop any statement stored before this `left`.
    DropStatement {
        start_check: bool,
    },
    /// Run the catch-up check alone.
    Check,
    /// Take the lock, ask [`Hold::may_commit`], then remove the member.
    Commit(Basis),
    /// The hold is over.
    End,
}

/// One hold. The caller keeps one per group and leave digest.
#[derive(Debug, Clone)]
pub(crate) struct Hold {
    committed_at: u64,
    /// Highest `min_revision` the leaver reported in any round.
    floor: u64,
    step: Step,
}

impl Hold {
    /// Start a hold for a leave. The first tick sends the first question.
    #[must_use]
    pub(crate) fn new(committed_at: u64, now: Clock) -> Self {
        Self {
            committed_at,
            floor: 0,
            step: Step::Asking {
                started: now.mono_ms,
                asked: 0,
            },
        }
    }

    fn in_age(&self, now: Clock) -> bool {
        within_displaced_self_leave_age_bound(self.committed_at, now.wall_ms)
    }

    fn end(&mut self) -> HoldAction {
        self.step = Step::Ended;
        HoldAction::End
    }

    fn block(&mut self, now: Clock) -> HoldAction {
        self.step = Step::Blocked {
            retry_at: now.mono_ms.saturating_add(BLOCKED_RETRY_MS),
        };
        HoldAction::None
    }

    /// Advance the hold. `covered` is true while `member_rejoins` holds a
    /// statement that lists the leave.
    pub(crate) fn step(&mut self, event: HoldEvent, covered: bool, now: Clock) -> HoldAction {
        if self.step == Step::Ended {
            return HoldAction::None;
        }
        if !self.in_age(now) {
            return self.end();
        }
        if let HoldEvent::Left { min_revision } = event {
            return self.on_left(min_revision, now);
        }
        if covered {
            return self.end();
        }
        match (event, self.step) {
            (HoldEvent::Tick, Step::Asking { started, asked }) => {
                let due = QUESTION_OFFSETS_MS
                    .get(asked)
                    .is_some_and(|offset| now.mono_ms.saturating_sub(started) >= *offset);
                if !due {
                    return HoldAction::None;
                }
                let asked = asked + 1;
                if asked == QUESTION_OFFSETS_MS.len() {
                    self.step = Step::Checking {
                        basis: Basis::Silence { at: now.mono_ms },
                    };
                    return HoldAction::AskAndCheck;
                }
                self.step = Step::Asking { started, asked };
                HoldAction::Ask {
                    new_round: asked == 1,
                }
            }
            (HoldEvent::Tick, Step::Checking { basis }) => {
                if !basis.is_fresh(now) {
                    return self.block(now);
                }
                HoldAction::None
            }
            (HoldEvent::Tick, Step::Blocked { retry_at }) if now.mono_ms >= retry_at => {
                self.step = Step::Rechecking;
                HoldAction::Check
            }
            (
                HoldEvent::CheckDone {
                    check,
                    head_revision,
                },
                Step::Checking { basis },
            ) => {
                if basis.is_fresh(now)
                    && check == CatchUpCheck::Clear
                    && head_revision >= self.floor
                {
                    return HoldAction::Commit(basis);
                }
                self.block(now)
            }
            (
                HoldEvent::CheckDone {
                    check,
                    head_revision,
                },
                Step::Rechecking,
            ) => {
                if check == CatchUpCheck::Clear && head_revision >= self.floor {
                    self.step = Step::Asking {
                        started: now.mono_ms,
                        asked: 1,
                    };
                    return HoldAction::Ask { new_round: true };
                }
                self.block(now)
            }
            _ => HoldAction::None,
        }
    }

    fn on_left(&mut self, min_revision: u64, now: Clock) -> HoldAction {
        let start_check = match self.step {
            Step::Asking { asked, .. } if asked > 0 => true,
            Step::Checking {
                basis: Basis::Silence { .. },
            } => false,
            _ => return HoldAction::None,
        };
        self.floor = self.floor.max(min_revision);
        self.step = Step::Checking {
            basis: Basis::Left {
                at: now.mono_ms,
                min_revision,
            },
        };
        HoldAction::DropStatement { start_check }
    }

    /// Monotonic time at which the current answer or silence stops counting.
    #[must_use]
    pub(crate) fn permission_ends_ms(&self) -> u64 {
        match self.step {
            Step::Checking { basis } => basis.at().saturating_add(ANSWER_VALID_MS),
            _ => 0,
        }
    }

    /// The re-check under the membership lock, just before the commit.
    #[must_use]
    pub(crate) fn may_commit(&self, covered: bool, head_revision: u64, now: Clock) -> bool {
        let Step::Checking { basis } = self.step else {
            return false;
        };
        !covered && self.in_age(now) && basis.is_fresh(now) && head_revision >= self.floor
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::displaced_self_leave::{
        DISPLACED_SELF_LEAVE_MAX_AGE_MS, DISPLACED_SELF_LEAVE_MAX_FUTURE_SKEW_MS,
    };
    use HoldAction::{Ask, AskAndCheck, Check, Commit, DropStatement, End};
    use HoldEvent::{Left, Tick};

    const T0: u64 = 1_700_000_000_000;

    fn at(mono_ms: u64) -> Clock {
        Clock {
            wall_ms: T0 + mono_ms,
            mono_ms,
        }
    }

    fn done(check: CatchUpCheck, head_revision: u64) -> HoldEvent {
        HoldEvent::CheckDone {
            check,
            head_revision,
        }
    }

    const CLEAR: CatchUpCheck = CatchUpCheck::Clear;
    const BLOCKED: CatchUpCheck = CatchUpCheck::Blocked;

    /// Run one step per row and compare each action.
    fn run(hold: &mut Hold, rows: &[(u64, HoldEvent, bool, HoldAction)]) {
        for (index, (ms, event, covered, want)) in rows.iter().enumerate() {
            assert_eq!(
                hold.step(*event, *covered, at(*ms)),
                *want,
                "row {index} at {ms} ms"
            );
        }
    }

    fn asked_round(start: u64) -> Vec<(u64, HoldEvent, bool, HoldAction)> {
        vec![
            (start, Tick, false, Ask { new_round: true }),
            (start + 2_999, Tick, false, HoldAction::None),
            (start + 3_000, Tick, false, Ask { new_round: false }),
            (start + 6_000, Tick, false, Ask { new_round: false }),
            (start + 9_999, Tick, false, HoldAction::None),
            (start + 10_000, Tick, false, AskAndCheck),
        ]
    }

    #[test]
    fn silence_commits_inside_the_limit_when_one_admin_is_offline() {
        let mut hold = Hold::new(T0, at(0));
        run(&mut hold, &asked_round(0));
        let basis = Basis::Silence { at: 10_000 };
        run(&mut hold, &[(16_000, done(CLEAR, 5), false, Commit(basis))]);
        assert!(hold.may_commit(false, 5, at(20_000)));
        assert!(!hold.may_commit(false, 5, at(20_001)), "10 s have passed");
        assert!(!hold.may_commit(true, 5, at(16_000)), "a statement arrived");
    }

    #[test]
    fn left_ends_the_questions_and_wins_over_an_older_statement() {
        let mut hold = Hold::new(T0, at(0));
        let basis = Basis::Left {
            at: 1_000,
            min_revision: 5,
        };
        run(
            &mut hold,
            &[
                (0, Tick, false, Ask { new_round: true }),
                (
                    1_000,
                    Left { min_revision: 5 },
                    true,
                    DropStatement { start_check: true },
                ),
                (3_000, Tick, false, HoldAction::None),
                (7_000, done(CLEAR, 5), false, Commit(basis)),
            ],
        );
        assert!(hold.may_commit(false, 5, at(11_000)));
        assert!(!hold.may_commit(false, 4, at(11_000)));
        assert!(!hold.may_commit(false, 5, at(11_001)));

        let mut later = Hold::new(T0, at(0));
        run(
            &mut later,
            &[
                (0, Tick, false, Ask { new_round: true }),
                (
                    1_000,
                    Left { min_revision: 5 },
                    false,
                    DropStatement { start_check: true },
                ),
                (2_000, done(CLEAR, 5), true, End),
            ],
        );
    }

    #[test]
    fn an_answer_during_the_final_check_still_counts() {
        let mut hold = Hold::new(T0, at(0));
        run(&mut hold, &asked_round(0));
        run(
            &mut hold,
            &[
                (
                    12_000,
                    Left { min_revision: 9 },
                    false,
                    DropStatement { start_check: false },
                ),
                (13_000, done(CLEAR, 8), false, HoldAction::None),
            ],
        );
        assert!(!hold.may_commit(false, 9, at(13_000)), "below the floor");
    }

    #[test]
    fn a_covering_statement_ends_the_hold_in_every_step() {
        let mut fresh = Hold::new(T0, at(0));
        run(
            &mut fresh,
            &[(0, Tick, true, End), (1, Tick, false, HoldAction::None)],
        );

        let mut asking = Hold::new(T0, at(0));
        run(
            &mut asking,
            &[
                (0, Tick, false, Ask { new_round: true }),
                (100, Tick, true, End),
            ],
        );

        let mut checking = Hold::new(T0, at(0));
        run(&mut checking, &asked_round(0));
        run(&mut checking, &[(11_000, done(CLEAR, 5), true, End)]);

        let mut blocked = Hold::new(T0, at(0));
        run(&mut blocked, &asked_round(0));
        run(
            &mut blocked,
            &[
                (11_000, done(BLOCKED, 5), false, HoldAction::None),
                (12_000, Tick, true, End),
            ],
        );
    }

    /// The case that revision 6 got wrong: an old answer must not authorise a
    /// removal after the block clears.
    #[test]
    fn a_blocked_hold_asks_again_and_never_reuses_an_answer() {
        for with_left in [false, true] {
            let mut hold = Hold::new(T0, at(0));
            if with_left {
                run(
                    &mut hold,
                    &[
                        (0, Tick, false, Ask { new_round: true }),
                        (
                            1_000,
                            Left { min_revision: 7 },
                            false,
                            DropStatement { start_check: true },
                        ),
                        (2_000, done(BLOCKED, 5), false, HoldAction::None),
                    ],
                );
            } else {
                run(&mut hold, &asked_round(0));
                run(
                    &mut hold,
                    &[(12_000, done(BLOCKED, 5), false, HoldAction::None)],
                );
            }
            assert!(!hold.may_commit(false, 9, at(12_000)));
            run(
                &mut hold,
                &[
                    (20_000, Left { min_revision: 1 }, false, HoldAction::None),
                    (42_000, Tick, false, Check),
                    (43_000, done(BLOCKED, 9), false, HoldAction::None),
                    (73_000, Tick, false, Check),
                ],
            );
            assert!(!hold.may_commit(false, 9, at(73_000)));
            if with_left {
                run(
                    &mut hold,
                    &[
                        (74_000, done(CLEAR, 6), false, HoldAction::None),
                        (104_000, Tick, false, Check),
                    ],
                );
            }
            run(
                &mut hold,
                &[
                    (105_000, done(CLEAR, 7), false, Ask { new_round: true }),
                    (107_999, Tick, false, HoldAction::None),
                    (108_000, Tick, false, Ask { new_round: false }),
                    (109_000, Tick, true, End),
                ],
            );
        }
    }

    #[test]
    fn a_slow_check_discards_the_round() {
        let mut hold = Hold::new(T0, at(0));
        run(&mut hold, &asked_round(0));
        run(
            &mut hold,
            &[
                (20_001, Tick, false, HoldAction::None),
                (20_002, done(CLEAR, 5), false, HoldAction::None),
                (50_001, Tick, false, Check),
            ],
        );
        let mut late = Hold::new(T0, at(0));
        run(&mut late, &asked_round(0));
        run(
            &mut late,
            &[(20_001, done(CLEAR, 5), false, HoldAction::None)],
        );
        assert!(!late.may_commit(false, 5, at(20_001)));
    }

    #[test]
    fn nothing_is_asked_or_committed_past_the_age_limit() {
        let old = T0 - DISPLACED_SELF_LEAVE_MAX_AGE_MS;
        let mut hold = Hold::new(old, at(0));
        run(
            &mut hold,
            &[
                (0, Tick, false, Ask { new_round: true }),
                (1, Left { min_revision: 5 }, false, End),
            ],
        );
        assert!(!hold.may_commit(false, 5, at(1)));

        let mut checking = Hold::new(old + 10_000, at(0));
        run(&mut checking, &asked_round(0));
        assert!(checking.may_commit(false, 5, at(10_000)));
        assert!(!checking.may_commit(false, 5, at(10_001)));

        let future = T0 + DISPLACED_SELF_LEAVE_MAX_FUTURE_SKEW_MS + 1;
        let mut skewed = Hold::new(future, at(0));
        run(&mut skewed, &[(0, Tick, false, End)]);
    }
}
