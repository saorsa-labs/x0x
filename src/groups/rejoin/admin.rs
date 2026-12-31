//! What an admin does with a rejoin (`W1`), a `withdraw` or a `left` answer.
//!
//! These rules only decide. The caller runs them again under the membership
//! lock before it seals anything.

use super::{commit_digest, RejoinStatementV1};
use crate::groups::member::GroupMemberState;
use crate::groups::state_commit::GroupStateCommit;
use crate::groups::GroupInfo;
use std::collections::HashMap;

/// How long a withdrawal keeps blocking older joins after the last one seen.
const WITHDRAW_FENCE_MS: u64 = 10 * 60 * 1_000;

/// Result of the catch-up check, the last network step before a seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CatchUpCheck {
    /// No asked admin reported a head this node lacks.
    Clear,
    /// A fork, or a higher head that cannot be reached.
    Blocked,
}

/// How the member's latest seat ended on this node's chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SeatEnding<'a> {
    Active,
    /// The commit that ended the seat.
    Ended(&'a GroupStateCommit),
    /// The retained, contiguous chain shows no ending.
    Unknown,
}

/// Walk the retained log back from the head to the latest link where the
/// member stopped being active.
#[must_use]
pub(crate) fn seat_ending<'a>(info: &'a GroupInfo, member: &str) -> SeatEnding<'a> {
    if info.has_active_member(member) {
        return SeatEnding::Active;
    }
    let active = |link: &crate::groups::state_commit::RetainedCommit| {
        link.roster
            .get(member)
            .is_some_and(|row| row.state == GroupMemberState::Active)
    };
    if info
        .commit_log
        .last()
        .is_none_or(|head| head.commit.state_hash != info.state_hash || active(head))
    {
        return SeatEnding::Unknown;
    }
    for pair in info.commit_log.windows(2).rev() {
        let (parent, link) = (&pair[0], &pair[1]);
        if link.commit.prev_state_hash.as_deref() != Some(parent.commit.state_hash.as_str())
            || parent.commit.revision.checked_add(1) != Some(link.commit.revision)
        {
            return SeatEnding::Unknown;
        }
        if active(parent) {
            return SeatEnding::Ended(&link.commit);
        }
    }
    SeatEnding::Unknown
}

/// What an admin does with a join that carries `rejoin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JoinDecision {
    /// No valid statement: handle the join as before this protocol.
    Ordinary,
    /// Older than a withdrawal from the same member.
    Ignore,
    /// The member is active: store the statement, answer `stored`, serve
    /// `needs`. Seal nothing.
    Store,
    /// Ask `go_ahead: admit`, then run ordinary admission.
    AskToAdmit { ended_by: Option<String> },
    /// Answer `refused`, with the removal event if it is held.
    Refuse,
    /// Say nothing. The member keeps sending.
    Silent,
}

/// Decide a join. `statement` is `None` when the join has no valid `rejoin`.
#[must_use]
pub(crate) fn decide_join(
    info: &GroupInfo,
    statement: Option<&RejoinStatementV1>,
    check: bool,
    fence: Option<u64>,
) -> JoinDecision {
    let Some(statement) = statement else {
        return JoinDecision::Ordinary;
    };
    if fence.is_some_and(|highest| statement.seq < highest) {
        return JoinDecision::Ignore;
    }
    if info.withdrawn || info.is_fork_quarantined() {
        return JoinDecision::Silent;
    }
    let member = statement.member_agent_id.as_str();
    match seat_ending(info, member) {
        SeatEnding::Active => return JoinDecision::Store,
        SeatEnding::Ended(commit) if commit.committed_by == member => {
            let digest = commit_digest(commit);
            if statement.covers(&digest) {
                return JoinDecision::AskToAdmit {
                    ended_by: Some(digest),
                };
            }
        }
        SeatEnding::Ended(_) | SeatEnding::Unknown => {}
    }
    let stored_same_attempt = info
        .member_rejoins
        .get(member)
        .is_some_and(|held| held.statement.seq >= statement.seq);
    if check || stored_same_attempt {
        JoinDecision::Refuse
    } else {
        JoinDecision::AskToAdmit { ended_by: None }
    }
}

/// What an admin does with a member that confirmed it wants no seat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemovalAction {
    /// Request catch-up. Apply, seal and answer nothing.
    CatchUp,
    Silent,
    /// Already gone: `withdraw` is answered `removed`.
    Removed,
    /// Apply the member's own leave as the next commit.
    ApplyLeave,
    /// Commit an ordinary admin removal.
    CommitRemoval,
}

impl RemovalAction {
    /// True if `withdraw` needs a live `go_ahead: remove` first. For hold and
    /// ask, an unexpired `left` is already that go-ahead.
    #[must_use]
    pub(crate) fn needs_go_ahead(self) -> bool {
        matches!(self, Self::ApplyLeave | Self::CommitRemoval)
    }
}

/// The one removal rule for `withdraw` and `left`.
///
/// `leave` is the member's own leave from the message, already checked by the
/// caller. `min_revision` is the highest revision at which the member knows it
/// held a seat.
#[must_use]
pub(crate) fn decide_removal(
    info: &GroupInfo,
    member: &str,
    min_revision: u64,
    leave: Option<&GroupStateCommit>,
    check: CatchUpCheck,
) -> RemovalAction {
    if info.secure_plane != crate::mls::SecureGroupPlane::Gss {
        return RemovalAction::Silent;
    }
    if info.state_revision < min_revision {
        return RemovalAction::CatchUp;
    }
    if check == CatchUpCheck::Blocked || info.withdrawn || info.is_fork_quarantined() {
        return RemovalAction::Silent;
    }
    if !info.has_active_member(member) {
        return if info.state_revision > min_revision {
            RemovalAction::Removed
        } else {
            RemovalAction::Silent
        };
    }
    match leave {
        Some(leave) if leave.revision.checked_sub(1) == Some(info.state_revision) => {
            if leave.prev_state_hash.as_deref() == Some(info.state_hash.as_str()) {
                RemovalAction::ApplyLeave
            } else {
                RemovalAction::Silent
            }
        }
        _ => RemovalAction::CommitRemoval,
    }
}

/// Checks on a `withdraw` before the fence is raised and the removal rule runs.
#[must_use]
pub(crate) fn accepts_withdraw(
    info: &GroupInfo,
    sender: &str,
    member: &str,
    seq: u64,
    admission_in_flight: bool,
) -> bool {
    let known = admission_in_flight
        || info.members_v2.contains_key(member)
        || info
            .commit_log
            .iter()
            .any(|link| link.roster.contains_key(member) || link.commit.committed_by == member);
    info.secure_plane == crate::mls::SecureGroupPlane::Gss
        && sender == member
        && known
        && !info.is_banned(member)
        && !info.withdrawn
        && !info.is_fork_quarantined()
        && info
            .member_rejoins
            .get(member)
            .is_none_or(|held| held.statement.seq <= seq)
}

#[derive(Debug, Clone, Copy)]
struct Withdrawal {
    seq: u64,
    seen_ms: u64,
}

impl Withdrawal {
    fn is_live(self, mono_ms: u64) -> bool {
        mono_ms.saturating_sub(self.seen_ms) < WITHDRAW_FENCE_MS
    }
}

/// `highest_withdraw_seq` per group and member. In memory only: a restart
/// also loses the admission it would have to block.
#[derive(Debug, Default)]
pub(crate) struct WithdrawFence {
    highest: HashMap<(String, String), Withdrawal>,
}

impl WithdrawFence {
    /// Raise the fence and restart its 10 minutes.
    pub(crate) fn raise(&mut self, group_id: &str, member: &str, seq: u64, mono_ms: u64) {
        self.highest.retain(|_, held| held.is_live(mono_ms));
        let entry = self
            .highest
            .entry((group_id.to_string(), member.to_string()))
            .or_insert(Withdrawal {
                seq,
                seen_ms: mono_ms,
            });
        entry.seq = entry.seq.max(seq);
        entry.seen_ms = mono_ms;
    }

    /// Highest withdrawn `seq`. An admission with a lower one must not seal.
    #[must_use]
    pub(crate) fn highest(&self, group_id: &str, member: &str, mono_ms: u64) -> Option<u64> {
        self.highest
            .get(&(group_id.to_string(), member.to_string()))
            .filter(|held| held.is_live(mono_ms))
            .map(|held| held.seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::rejoin::LeaveRef;
    use crate::groups::{GroupPolicyPreset, GroupRole};
    use crate::identity::AgentKeypair;

    const T0: u64 = 1_700_000_000_000;

    struct World {
        admin: AgentKeypair,
        member: AgentKeypair,
        /// Head at the member's leave's parent.
        base: GroupInfo,
    }

    fn id(keypair: &AgentKeypair) -> String {
        hex::encode(keypair.agent_id().as_bytes())
    }

    fn world() -> World {
        let admin = AgentKeypair::generate().unwrap();
        let member = AgentKeypair::generate().unwrap();
        let mut base = GroupInfo::with_policy(
            "g".into(),
            String::new(),
            admin.agent_id(),
            "29".repeat(32),
            GroupPolicyPreset::PublicOpen.to_policy(),
        );
        base.seal_commit(&admin, T0).unwrap();
        base.add_member(id(&member), GroupRole::Member, Some(id(&admin)), None);
        base.seal_commit(&admin, T0 + 1).unwrap();
        World {
            admin,
            member,
            base,
        }
    }

    impl World {
        fn after_leave(&self) -> (GroupInfo, GroupStateCommit) {
            let mut next = self.base.clone();
            next.remove_member(&id(&self.member), Some(id(&self.member)));
            let leave = next.seal_commit(&self.member, T0 + 2).unwrap();
            (next, leave)
        }

        fn after_removal(&self) -> GroupInfo {
            let mut next = self.base.clone();
            next.remove_member(&id(&self.member), Some(id(&self.admin)));
            next.seal_commit(&self.admin, T0 + 2).unwrap();
            next
        }

        fn after_rename(&self, from: &GroupInfo, name: &str) -> GroupInfo {
            let mut next = from.clone();
            next.name = name.into();
            next.seal_commit(&self.admin, T0 + 3).unwrap();
            next
        }

        fn statement(&self, seq: u64, digest: String) -> RejoinStatementV1 {
            RejoinStatementV1::sign(
                self.base.stable_group_id().into(),
                seq,
                vec![LeaveRef {
                    leave_digest: digest,
                    leave_revision: self.base.state_revision + 1,
                }],
                &self.member,
            )
            .unwrap()
        }
    }

    fn quarantined(info: &GroupInfo) -> GroupInfo {
        let mut next = info.clone();
        next.fork_quarantine = Some(crate::groups::ForkQuarantine {
            revision: info.state_revision,
            state_hash: "ff".repeat(32),
            committed_by: "ee".repeat(32),
            observed_at_ms: T0,
            snapshot: crate::groups::ForkSnapshot {
                terminal_commit: info.terminal_commit_header(),
                conflicting_commit: info.terminal_commit_header(),
                classification: None,
            },
            no_anchor: true,
        });
        next
    }

    #[test]
    fn every_join_row() {
        let w = world();
        let (left, leave) = w.after_leave();
        let digest = commit_digest(&leave);
        let covering = w.statement(9, digest.clone());
        let other = w.statement(9, "ab".repeat(32));
        let ask = |ended_by: Option<&String>| JoinDecision::AskToAdmit {
            ended_by: ended_by.cloned(),
        };
        let removed = w.after_removal();
        let left_then_renamed = w.after_rename(&left, "later");
        let mut stored = left.clone();
        stored.member_rejoins.insert(
            id(&w.member),
            crate::groups::rejoin::MemberRejoin {
                statement: other.clone(),
                stored_at_ms: T0,
            },
        );
        let newer = w.statement(10, "ab".repeat(32));
        let mut withdrawn = left.clone();
        withdrawn.withdrawn = true;
        let forked_left = quarantined(&left);

        type Row<'a> = (
            &'a str,
            &'a GroupInfo,
            Option<&'a RejoinStatementV1>,
            bool,
            Option<u64>,
            JoinDecision,
        );
        let rows: Vec<Row> = vec![
            (
                "no rejoin",
                &left,
                None,
                true,
                Some(99),
                JoinDecision::Ordinary,
            ),
            (
                "active",
                &w.base,
                Some(&covering),
                false,
                None,
                JoinDecision::Store,
            ),
            (
                "active check",
                &w.base,
                Some(&other),
                true,
                None,
                JoinDecision::Store,
            ),
            (
                "covered",
                &left,
                Some(&covering),
                false,
                None,
                ask(Some(&digest)),
            ),
            (
                "covered check",
                &left,
                Some(&covering),
                true,
                None,
                ask(Some(&digest)),
            ),
            (
                "covered below the head",
                &left_then_renamed,
                Some(&covering),
                true,
                None,
                ask(Some(&digest)),
            ),
            ("uncovered", &left, Some(&other), false, None, ask(None)),
            (
                "uncovered check",
                &left,
                Some(&other),
                true,
                None,
                JoinDecision::Refuse,
            ),
            (
                "removed by an admin",
                &removed,
                Some(&covering),
                false,
                None,
                ask(None),
            ),
            (
                "removed by an admin, check",
                &removed,
                Some(&covering),
                true,
                None,
                JoinDecision::Refuse,
            ),
            (
                "same seq stored",
                &stored,
                Some(&other),
                false,
                None,
                JoinDecision::Refuse,
            ),
            (
                "newer attempt",
                &stored,
                Some(&newer),
                false,
                None,
                ask(None),
            ),
            (
                "fork",
                &forked_left,
                Some(&covering),
                false,
                None,
                JoinDecision::Silent,
            ),
            (
                "group withdrawn",
                &withdrawn,
                Some(&covering),
                false,
                None,
                JoinDecision::Silent,
            ),
            (
                "fenced",
                &w.base,
                Some(&covering),
                false,
                Some(10),
                JoinDecision::Ignore,
            ),
            (
                "fence at seq",
                &w.base,
                Some(&covering),
                false,
                Some(9),
                JoinDecision::Store,
            ),
        ];
        for (name, info, statement, check, fence, want) in rows {
            assert_eq!(decide_join(info, statement, check, fence), want, "{name}");
        }
    }

    #[test]
    fn a_broken_or_short_chain_shows_no_ending() {
        let w = world();
        let member = id(&w.member);
        let (left, leave) = w.after_leave();
        assert_eq!(seat_ending(&left, &member), SeatEnding::Ended(&leave));
        assert_eq!(seat_ending(&w.base, &member), SeatEnding::Active);

        let mut gap = w.after_rename(&left, "later");
        let at = gap.commit_log.len() - 2;
        gap.commit_log.remove(at);
        assert_eq!(seat_ending(&gap, &member), SeatEnding::Unknown);
        let mut short = left.clone();
        short.commit_log.drain(..short.commit_log.len() - 1);
        assert_eq!(seat_ending(&short, &member), SeatEnding::Unknown);
        short.commit_log.clear();
        assert_eq!(seat_ending(&short, &member), SeatEnding::Unknown);
    }

    #[test]
    fn every_removal_row() {
        use CatchUpCheck::{Blocked, Clear};
        let w = world();
        let member = id(&w.member);
        let (left, leave) = w.after_leave();
        let head = w.base.state_revision;
        let ahead = w.after_rename(&w.base, "ahead");
        let branch = w.after_rename(&w.base, "branch");
        let mut branch_leave_from = ahead.clone();
        branch_leave_from.remove_member(&member, Some(member.clone()));
        let branch_leave = branch_leave_from.seal_commit(&w.member, T0 + 4).unwrap();

        type Row<'a> = (
            &'a str,
            &'a GroupInfo,
            u64,
            Option<&'a GroupStateCommit>,
            CatchUpCheck,
            RemovalAction,
        );
        let forked = quarantined(&w.base);
        let mut treekem = w.base.clone();
        treekem.secure_plane = crate::mls::SecureGroupPlane::TreeKem;
        let rows: Vec<Row> = vec![
            (
                "treekem plane",
                &treekem,
                head,
                None,
                Clear,
                RemovalAction::Silent,
            ),
            (
                "head below the floor",
                &w.base,
                head + 1,
                None,
                Clear,
                RemovalAction::CatchUp,
            ),
            (
                "below, blocked",
                &w.base,
                head + 1,
                None,
                Blocked,
                RemovalAction::CatchUp,
            ),
            (
                "huge floor",
                &w.base,
                u64::MAX,
                Some(&leave),
                Clear,
                RemovalAction::CatchUp,
            ),
            (
                "unreachable head",
                &w.base,
                head,
                Some(&leave),
                Blocked,
                RemovalAction::Silent,
            ),
            (
                "quarantined",
                &forked,
                head,
                Some(&leave),
                Clear,
                RemovalAction::Silent,
            ),
            (
                "absent above the floor",
                &left,
                head,
                None,
                Clear,
                RemovalAction::Removed,
            ),
            (
                "absent at the floor",
                &left,
                head + 1,
                None,
                Clear,
                RemovalAction::Silent,
            ),
            (
                "leave extends the head",
                &w.base,
                head,
                Some(&leave),
                Clear,
                RemovalAction::ApplyLeave,
            ),
            (
                "leave from another branch",
                &branch,
                head + 1,
                Some(&branch_leave),
                Clear,
                RemovalAction::Silent,
            ),
            (
                "leave is displaced",
                &ahead,
                head,
                Some(&leave),
                Clear,
                RemovalAction::CommitRemoval,
            ),
            (
                "no leave",
                &w.base,
                head,
                None,
                Clear,
                RemovalAction::CommitRemoval,
            ),
        ];
        for (name, info, min, leave, check, want) in rows {
            let got = decide_removal(info, &member, min, leave, check);
            assert_eq!(got, want, "{name}");
            assert_eq!(
                got.needs_go_ahead(),
                matches!(
                    want,
                    RemovalAction::ApplyLeave | RemovalAction::CommitRemoval
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn every_withdraw_precheck() {
        let w = world();
        let member = id(&w.member);
        let stranger = "cd".repeat(32);
        let mut banned = w.base.clone();
        banned.ban_member(&member, None);
        let mut newer = w.base.clone();
        newer.store_member_rejoin(&w.statement(9, "ab".repeat(32)), T0);
        let mut trace = w.after_leave().0;
        trace.members_v2.remove(&member);
        let mut gone = w.base.clone();
        gone.withdrawn = true;
        let forked = quarantined(&w.base);
        let mut treekem = w.base.clone();
        treekem.secure_plane = crate::mls::SecureGroupPlane::TreeKem;

        type Row<'a> = (&'a str, &'a GroupInfo, &'a str, &'a str, u64, bool, bool);
        let rows: Vec<Row> = vec![
            ("treekem", &treekem, &member, &member, 5, false, false),
            ("member", &w.base, &member, &member, 5, false, true),
            (
                "another agent",
                &w.base,
                &stranger,
                &member,
                5,
                false,
                false,
            ),
            ("stranger", &w.base, &stranger, &stranger, 5, false, false),
            (
                "stranger being admitted",
                &w.base,
                &stranger,
                &stranger,
                5,
                true,
                true,
            ),
            (
                "trace in the log only",
                &trace,
                &member,
                &member,
                5,
                false,
                true,
            ),
            ("banned", &banned, &member, &member, 5, false, false),
            ("quarantined", &forked, &member, &member, 5, false, false),
            ("group withdrawn", &gone, &member, &member, 5, false, false),
            (
                "older than the statement",
                &newer,
                &member,
                &member,
                8,
                false,
                false,
            ),
            (
                "newer than the statement",
                &newer,
                &member,
                &member,
                10,
                false,
                true,
            ),
        ];
        for (name, info, sender, member, seq, in_flight, want) in rows {
            assert_eq!(
                accepts_withdraw(info, sender, member, seq, in_flight),
                want,
                "{name}"
            );
        }
    }

    #[test]
    fn a_withdrawal_blocks_older_joins_for_ten_minutes() {
        let mut fence = WithdrawFence::default();
        fence.raise("g", "m", 7, 0);
        fence.raise("g", "m", 5, 1_000);
        assert_eq!(fence.highest("g", "m", 1_000), Some(7));
        assert_eq!(fence.highest("g", "other", 1_000), None);
        assert_eq!(fence.highest("other", "m", 1_000), None);
        assert_eq!(
            fence.highest("g", "m", 1_000 + WITHDRAW_FENCE_MS - 1),
            Some(7)
        );
        let late = 1_000 + WITHDRAW_FENCE_MS;
        assert_eq!(fence.highest("g", "m", late), None);
        fence.raise("g", "other", 1, late);
        assert_eq!(fence.highest.len(), 1, "an old entry is dropped");
    }
}
