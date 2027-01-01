//! Statements an admin keeps in `GroupInfo::member_rejoins`.

use super::{RejoinStatementV1, REJOIN_RECORD_MAX_AGE_MS, REJOIN_RECORD_SETTLE_MS};
use crate::groups::GroupInfo;
use serde::{Deserialize, Serialize};

/// Most statements kept for one group (about 0.5 MB).
pub(crate) const MAX_MEMBER_REJOINS: usize = 64;

/// One member's statement as this node stored it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MemberRejoin {
    pub(crate) statement: RejoinStatementV1,
    pub(crate) stored_at_ms: u64,
}

impl MemberRejoin {
    fn expired(&self, head_revision: u64, now_ms: u64) -> bool {
        let age = now_ms.saturating_sub(self.stored_at_ms);
        age >= REJOIN_RECORD_MAX_AGE_MS
            || (age >= REJOIN_RECORD_SETTLE_MS
                && head_revision >= self.statement.highest_leave_revision())
    }
}

/// Result of [`GroupInfo::store_member_rejoin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoreRejoin {
    /// The record changed and must be saved.
    Stored,
    /// This statement is already the stored one.
    AlreadyStored,
    /// A statement that wins over this one is stored.
    Superseded,
    /// The member is not active on this head.
    NotActive,
    /// 64 live records are held for other members.
    Full,
}

impl StoreRejoin {
    /// True if the admin may answer `stored`.
    #[must_use]
    pub(crate) fn is_held(self) -> bool {
        matches!(self, Self::Stored | Self::AlreadyStored)
    }
}

impl GroupInfo {
    /// Keep a statement that the caller has already verified.
    ///
    /// When the group is full, only expired records are evicted. A live
    /// record is never dropped for another member.
    pub(crate) fn store_member_rejoin(
        &mut self,
        statement: &RejoinStatementV1,
        now_ms: u64,
    ) -> StoreRejoin {
        let member = &statement.member_agent_id;
        if !self.has_active_member(member) {
            return StoreRejoin::NotActive;
        }
        if let Some(held) = self.member_rejoins.get(member) {
            let same = held.statement.signing_input() == statement.signing_input();
            if same && !held.expired(self.state_revision, now_ms) {
                return StoreRejoin::AlreadyStored;
            }
            if !same && !statement.supersedes(&held.statement) {
                return StoreRejoin::Superseded;
            }
        } else if self.member_rejoins.len() >= MAX_MEMBER_REJOINS {
            let head = self.state_revision;
            self.member_rejoins
                .retain(|_, record| !record.expired(head, now_ms));
            if self.member_rejoins.len() >= MAX_MEMBER_REJOINS {
                return StoreRejoin::Full;
            }
        }
        self.member_rejoins.insert(
            member.clone(),
            MemberRejoin {
                statement: statement.clone(),
                stored_at_ms: now_ms,
            },
        );
        StoreRejoin::Stored
    }

    /// True if a live stored statement cancels this member's leave.
    #[must_use]
    pub(crate) fn rejoin_covers_leave(
        &self,
        member_agent_id: &str,
        leave_digest: &str,
        now_ms: u64,
    ) -> bool {
        self.member_rejoins
            .get(member_agent_id)
            .is_some_and(|record| {
                !record.expired(self.state_revision, now_ms)
                    && record.statement.covers(leave_digest)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::rejoin::LeaveRef;
    use crate::groups::{GroupPolicyPreset, GroupRole};
    use crate::identity::AgentKeypair;

    fn group() -> GroupInfo {
        let owner = AgentKeypair::generate().unwrap();
        GroupInfo::with_policy(
            "g".into(),
            String::new(),
            owner.agent_id(),
            "29".repeat(32),
            GroupPolicyPreset::PublicOpen.to_policy(),
        )
    }

    /// The store does not verify, so a placeholder signature is enough.
    fn statement(member: &str, seq: u64, leaf: u8) -> RejoinStatementV1 {
        RejoinStatementV1 {
            group_id: "g".into(),
            member_agent_id: member.into(),
            seq,
            leaves: vec![LeaveRef {
                leave_digest: hex::encode([leaf; 32]),
                leave_revision: 5,
            }],
            member_public_key_b64: String::new(),
            signature_b64: String::new(),
        }
    }

    fn member(n: usize) -> String {
        format!("{n:064x}")
    }

    #[test]
    fn only_active_members_can_fill_the_store() {
        let mut info = group();
        let one = statement(&member(1), 1, 1);
        assert_eq!(info.store_member_rejoin(&one, 0), StoreRejoin::NotActive);
        info.add_member(member(1), GroupRole::Member, None, None);
        assert_eq!(info.store_member_rejoin(&one, 0), StoreRejoin::Stored);
        assert_eq!(
            info.store_member_rejoin(&one, 9),
            StoreRejoin::AlreadyStored
        );
        assert_eq!(info.member_rejoins[&member(1)].stored_at_ms, 0);
        assert_eq!(
            info.store_member_rejoin(&one, REJOIN_RECORD_MAX_AGE_MS),
            StoreRejoin::Stored,
            "an expired record is renewed, not reported as held"
        );
    }

    #[test]
    fn the_winning_statement_does_not_depend_on_arrival_order() {
        let a = statement(&member(1), 5, 1);
        let b = statement(&member(1), 5, 2);
        let winners: Vec<_> = [[&a, &b], [&b, &a]]
            .into_iter()
            .map(|order| {
                let mut info = group();
                info.add_member(member(1), GroupRole::Member, None, None);
                for statement in order {
                    info.store_member_rejoin(statement, 0);
                }
                info.member_rejoins[&member(1)].statement.clone()
            })
            .collect();
        assert_eq!(winners[0], winners[1]);

        let mut info = group();
        info.add_member(member(1), GroupRole::Member, None, None);
        info.store_member_rejoin(&statement(&member(1), 6, 1), 0);
        let old = info.store_member_rejoin(&a, 0);
        assert_eq!(old, StoreRejoin::Superseded);
        assert!(!old.is_held());
    }

    #[test]
    fn a_65th_member_waits_for_an_expired_record() {
        let mut info = group();
        for n in 0..=64 {
            info.add_member(member(n), GroupRole::Member, None, None);
        }
        for n in 0..64 {
            let stored = info.store_member_rejoin(&statement(&member(n), 1, 1), n as u64);
            assert!(stored.is_held());
        }
        let last = statement(&member(64), 1, 1);
        assert_eq!(info.store_member_rejoin(&last, 100), StoreRejoin::Full);
        assert_eq!(info.member_rejoins.len(), 64);
        assert_eq!(
            info.store_member_rejoin(&statement(&member(3), 2, 1), 100),
            StoreRejoin::Stored,
            "a member can always replace its own record"
        );

        let settled = REJOIN_RECORD_SETTLE_MS + 1;
        assert_eq!(
            info.store_member_rejoin(&last, settled),
            StoreRejoin::Full,
            "the head has not reached the listed leave"
        );
        info.state_revision = 5;
        assert_eq!(
            info.store_member_rejoin(&last, settled),
            StoreRejoin::Stored
        );
        assert_eq!(
            info.member_rejoins.len(),
            63,
            "only records 0 and 1 had expired"
        );
    }

    #[test]
    fn coverage_ends_when_the_record_expires() {
        let mut info = group();
        info.add_member(member(1), GroupRole::Member, None, None);
        info.store_member_rejoin(&statement(&member(1), 1, 7), 0);
        let leaf = hex::encode([7; 32]);
        assert!(info.rejoin_covers_leave(&member(1), &leaf, REJOIN_RECORD_SETTLE_MS));
        assert!(!info.rejoin_covers_leave(&member(1), &member(9), 0));
        assert!(!info.rejoin_covers_leave(&member(2), &leaf, 0));
        assert!(!info.rejoin_covers_leave(&member(1), &leaf, REJOIN_RECORD_MAX_AGE_MS));
        info.state_revision = 5;
        assert!(!info.rejoin_covers_leave(&member(1), &leaf, REJOIN_RECORD_SETTLE_MS));
    }

    #[test]
    fn the_field_is_absent_when_empty_and_outside_the_state_hash() {
        let mut info = group();
        info.add_member(member(1), GroupRole::Member, None, None);
        info.recompute_state_hash();
        let before = info.state_hash.clone();
        let json = serde_json::to_value(&info).unwrap();
        assert!(json.get("member_rejoins").is_none());
        let old: GroupInfo = serde_json::from_value(json).unwrap();
        assert!(old.member_rejoins.is_empty());

        info.store_member_rejoin(&statement(&member(1), 1, 1), 3);
        info.recompute_state_hash();
        assert_eq!(info.state_hash, before);
        let loaded: GroupInfo =
            serde_json::from_slice(&serde_json::to_vec(&info).unwrap()).unwrap();
        assert_eq!(loaded.member_rejoins, info.member_rejoins);
    }
}
