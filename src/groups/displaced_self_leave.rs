//! Pure classification and writer-selection for displaced self-leave commits.

use crate::groups::directory::MAX_CLOCK_SKEW_MS;
use crate::groups::member::{GroupMemberState, GroupRole};
use crate::groups::policy::GroupConfidentiality;
use crate::groups::state_commit::{roster_root_of_projection, GroupStateCommit};
use crate::groups::GroupInfo;
use crate::mls::SecureGroupPlane;

/// Maximum age of a displaced self-leave commit (relative to the receiver's
/// clock) that a remaining admin will act on automatically. Leaves older than
/// this are still recognized as displaced leaves (so they do not record fork
/// evidence), but trigger no automatic removal.
pub(crate) const DISPLACED_SELF_LEAVE_MAX_AGE_MS: u64 = 5 * 60 * 1_000;

/// Maximum future clock skew tolerated on a displaced self-leave's
/// `committed_at` before refusing automatic removal.
pub(crate) const DISPLACED_SELF_LEAVE_MAX_FUTURE_SKEW_MS: u64 = MAX_CLOCK_SKEW_MS;

/// Outcome of classifying a pure self-leave commit against the local group
/// state and retained commit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DisplacedSelfLeave {
    /// A valid self-leave whose parent is in the retained log, with the leaver
    /// continuously active from that parent through our head and `committed_at`
    /// within the automatic-removal age bound.
    Displaced {
        parent_revision: u64,
        /// Hex agent ID of the signer of the retained commit at
        /// `parent_revision + 1`.
        displaced_by: String,
    },
    /// A valid self-leave whose parent is in the retained log, but the leaver
    /// is no longer continuously active through our head (already removed,
    /// banned, or left and rejoined). Do not act; not fork evidence.
    AlreadyGone,
    /// A valid self-leave whose parent is in the retained log, but
    /// `committed_at` falls outside the automatic-removal age bound. Do not
    /// act; not fork evidence.
    TooOld,
    /// Anything else: falls through to normal apply and fork-evidence handling.
    NotApplicable,
}

fn supports_displaced_self_leave(info: &GroupInfo) -> bool {
    info.secure_plane == SecureGroupPlane::Gss
        && matches!(
            info.policy.confidentiality,
            GroupConfidentiality::SignedPublic | GroupConfidentiality::MlsEncrypted
        )
}

fn suffix_is_contiguous_to_head(info: &GroupInfo, parent_idx: usize) -> bool {
    let Some(suffix) = info.commit_log.get(parent_idx..) else {
        return false;
    };
    let Some(head) = suffix.last() else {
        return false;
    };
    if head.commit.revision != info.state_revision || head.commit.state_hash != info.state_hash {
        return false;
    }
    suffix.windows(2).all(|pair| {
        pair[0].commit.revision.checked_add(1) == Some(pair[1].commit.revision)
            && pair[1].commit.prev_state_hash.as_deref() == Some(pair[0].commit.state_hash.as_str())
    })
}

fn leaver_continuously_active_from(
    info: &GroupInfo,
    parent_idx: usize,
    leaver_agent_id: &str,
) -> bool {
    info.has_active_member(leaver_agent_id)
        && info.commit_log.get(parent_idx..).is_some_and(|suffix| {
            suffix.iter().all(|rc| {
                rc.roster
                    .get(leaver_agent_id)
                    .is_some_and(|snap| snap.state == GroupMemberState::Active)
            })
        })
}

pub(crate) fn within_displaced_self_leave_age_bound(committed_at: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(committed_at) <= DISPLACED_SELF_LEAVE_MAX_AGE_MS
        && committed_at <= now_ms.saturating_add(DISPLACED_SELF_LEAVE_MAX_FUTURE_SKEW_MS)
}

/// Classify whether a pure self-leave `GroupStateCommit` was displaced by a
/// newer commit on this node's retained chain.
///
/// The caller must already have verified that the enclosing `MemberRemoved`
/// event is a pure self-leave (`sender == actor == agent_id == leaver_agent_id`,
/// with no TreeKEM, GSS epoch, or key-package fields).
#[must_use]
pub(crate) fn classify_displaced_self_leave(
    info: &GroupInfo,
    commit: &GroupStateCommit,
    leaver_agent_id: &str,
    now_ms: u64,
) -> DisplacedSelfLeave {
    if info.withdrawn || commit.withdrawn || !supports_displaced_self_leave(info) {
        return DisplacedSelfLeave::NotApplicable;
    }
    if commit.group_id != info.stable_group_id() || commit.committed_by != leaver_agent_id {
        return DisplacedSelfLeave::NotApplicable;
    }
    if commit.revision > info.state_revision {
        return DisplacedSelfLeave::NotApplicable;
    }
    let Some(prev_hash) = commit.prev_state_hash.as_deref() else {
        return DisplacedSelfLeave::NotApplicable;
    };

    let Some(parent_idx) = info
        .commit_log
        .iter()
        .rposition(|rc| rc.commit.state_hash == prev_hash)
    else {
        return DisplacedSelfLeave::NotApplicable;
    };
    let parent = &info.commit_log[parent_idx];
    if parent.commit.withdrawn
        || parent.commit.revision.checked_add(1) != Some(commit.revision)
        || parent.commit.revision >= info.state_revision
        || !parent.roster_root_consistent()
    {
        return DisplacedSelfLeave::NotApplicable;
    }

    let Some(displacing) = info.commit_log.get(parent_idx + 1) else {
        return DisplacedSelfLeave::NotApplicable;
    };
    if displacing.commit.revision != commit.revision
        || displacing.commit.prev_state_hash.as_deref() != Some(parent.commit.state_hash.as_str())
    {
        return DisplacedSelfLeave::NotApplicable;
    }

    if commit.verify_structure().is_err() {
        return DisplacedSelfLeave::NotApplicable;
    }

    if commit.policy_hash != parent.commit.policy_hash
        || commit.public_meta_hash != parent.commit.public_meta_hash
        || commit.security_binding != parent.commit.security_binding
    {
        return DisplacedSelfLeave::NotApplicable;
    }

    if !parent
        .roster
        .get(leaver_agent_id)
        .is_some_and(|snap| snap.state == GroupMemberState::Active)
    {
        return DisplacedSelfLeave::NotApplicable;
    }

    let mut expected_roster = parent.roster.clone();
    expected_roster.remove(leaver_agent_id);
    let expected_has_admin = expected_roster
        .values()
        .any(|snap| snap.state == GroupMemberState::Active && snap.role.at_least(GroupRole::Admin));
    if !expected_has_admin || roster_root_of_projection(&expected_roster) != commit.roster_root {
        return DisplacedSelfLeave::NotApplicable;
    }

    if !suffix_is_contiguous_to_head(info, parent_idx) {
        return DisplacedSelfLeave::NotApplicable;
    }

    if !leaver_continuously_active_from(info, parent_idx, leaver_agent_id) {
        return DisplacedSelfLeave::AlreadyGone;
    }

    if !within_displaced_self_leave_age_bound(commit.committed_at, now_ms) {
        return DisplacedSelfLeave::TooOld;
    }

    DisplacedSelfLeave::Displaced {
        parent_revision: parent.commit.revision,
        displaced_by: displacing.commit.committed_by.clone(),
    }
}

/// Re-verify under the group's membership lock that a pending displaced
/// self-leave is still eligible for automatic follow-up removal by
/// `local_agent_hex`.
///
/// Enforces the same plane/confidentiality, retained-chain continuity,
/// continuous active-membership, age-bound, and writer-selection checks as
/// [`classify_displaced_self_leave`] and [`choose_displaced_self_leave_actor`].
#[must_use]
pub(crate) fn can_commit_displaced_self_leave_followup(
    info: &GroupInfo,
    parent_hash: &str,
    displaced_by: &str,
    leaver_agent_id: &str,
    committed_at: u64,
    local_agent_hex: &str,
    now_ms: u64,
) -> bool {
    if info.withdrawn
        || info.is_fork_quarantined()
        || !supports_displaced_self_leave(info)
        || !within_displaced_self_leave_age_bound(committed_at, now_ms)
    {
        return false;
    }
    let Some(parent_idx) = info
        .commit_log
        .iter()
        .rposition(|rc| rc.commit.state_hash == parent_hash)
    else {
        return false;
    };
    let parent = &info.commit_log[parent_idx];
    if parent.commit.withdrawn
        || parent.commit.revision >= info.state_revision
        || !parent.roster_root_consistent()
    {
        return false;
    }
    if !suffix_is_contiguous_to_head(info, parent_idx) {
        return false;
    }
    if !leaver_continuously_active_from(info, parent_idx, leaver_agent_id) {
        return false;
    }
    choose_displaced_self_leave_actor(info, displaced_by, leaver_agent_id)
        .as_deref()
        .is_some_and(|chosen| chosen.eq_ignore_ascii_case(local_agent_hex))
}

/// Choose the single remaining active admin that commits the follow-up removal
/// for a displaced self-leave.
///
/// 1. The signer of the displacing commit (`displaced_by`), if it is not the
///    leaver and is still an active admin.
/// 2. Otherwise, the lowest active admin by raw 32-byte agent ID, excluding
///    the leaver.
#[must_use]
pub(crate) fn choose_displaced_self_leave_actor(
    info: &GroupInfo,
    displaced_by: &str,
    leaver_agent_id: &str,
) -> Option<String> {
    let is_remaining_active_admin = |agent_id_hex: &str| -> bool {
        !agent_id_hex.eq_ignore_ascii_case(leaver_agent_id)
            && info
                .caller_role(agent_id_hex)
                .is_some_and(|role| role.at_least(GroupRole::Admin))
    };
    if is_remaining_active_admin(displaced_by) {
        return info
            .members_v2
            .keys()
            .find(|key| key.eq_ignore_ascii_case(displaced_by))
            .cloned()
            .or_else(|| Some(displaced_by.to_string()));
    }
    info.members_v2
        .values()
        .filter(|member| {
            member.is_active()
                && member.role.at_least(GroupRole::Admin)
                && !member.agent_id.eq_ignore_ascii_case(leaver_agent_id)
        })
        .filter_map(|member| {
            let bytes = hex::decode(&member.agent_id).ok()?;
            (bytes.len() == 32).then(|| (bytes, member.agent_id.clone()))
        })
        .min_by(|(left, _), (right, _)| left.cmp(right))
        .map(|(_, id)| id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::policy::{GroupAdmission, GroupPolicy, GroupPolicyPreset};
    use crate::groups::state_commit::compute_roster_root;
    use crate::identity::{AgentCertificate, AgentKeypair, UserKeypair};

    const BASE_TIME_MS: u64 = 1_700_000_000_000;

    fn hex_id(kp: &AgentKeypair) -> String {
        hex::encode(kp.agent_id().as_bytes())
    }

    fn make_group(
        owner: &AgentKeypair,
        policy: GroupPolicy,
        members: &[(&AgentKeypair, GroupRole)],
    ) -> GroupInfo {
        let owner_hex = hex_id(owner);
        let mut info = GroupInfo::with_policy(
            "test-group".to_string(),
            String::new(),
            owner.agent_id(),
            "29".repeat(32),
            policy,
        );
        info.roster_revision = 1;
        for (kp, role) in members {
            info.add_member(hex_id(kp), *role, Some(owner_hex.clone()), None);
        }
        info.seal_commit(owner, BASE_TIME_MS).expect("seal parent");
        info
    }

    fn make_self_leave(
        parent: &GroupInfo,
        leaver: &AgentKeypair,
        committed_at: u64,
    ) -> GroupStateCommit {
        let leaver_hex = hex_id(leaver);
        let mut next = parent.clone();
        next.roster_revision = next.roster_revision.saturating_add(1);
        next.remove_member(&leaver_hex, Some(leaver_hex.clone()));
        next.seal_commit(leaver, committed_at)
            .expect("seal self-leave")
    }

    #[test]
    fn displaced_leave_on_previous_head_returns_displaced_with_signer() {
        let a = AgentKeypair::generate().expect("a");
        let b = AgentKeypair::generate().expect("b");
        let c = AgentKeypair::generate().expect("c");
        let mut info = make_group(
            &a,
            GroupPolicyPreset::PublicOpen.to_policy(),
            &[(&b, GroupRole::Admin), (&c, GroupRole::Member)],
        );
        let parent = info.clone();

        info.remove_member(&hex_id(&c), Some(hex_id(&a)));
        info.seal_commit(&a, BASE_TIME_MS + 100)
            .expect("seal displacing removal");

        let leave = make_self_leave(&parent, &b, BASE_TIME_MS + 200);
        assert_eq!(
            classify_displaced_self_leave(&info, &leave, &hex_id(&b), BASE_TIME_MS + 500),
            DisplacedSelfLeave::Displaced {
                parent_revision: 1,
                displaced_by: hex_id(&a),
            }
        );
    }

    #[test]
    fn displaced_leave_several_commits_behind_picks_first_displacing_signer() {
        let a = AgentKeypair::generate().expect("a");
        let b = AgentKeypair::generate().expect("b");
        let c = AgentKeypair::generate().expect("c");
        let d = AgentKeypair::generate().expect("d");
        let mut info = make_group(
            &a,
            GroupPolicyPreset::PublicOpen.to_policy(),
            &[
                (&b, GroupRole::Member),
                (&c, GroupRole::Admin),
                (&d, GroupRole::Member),
            ],
        );
        let parent = info.clone();

        info.name = "step-2".to_string();
        info.seal_commit(&c, BASE_TIME_MS + 100).expect("rev 2");
        info.remove_member(&hex_id(&d), Some(hex_id(&a)));
        info.seal_commit(&a, BASE_TIME_MS + 200).expect("rev 3");
        info.name = "step-4".to_string();
        info.seal_commit(&a, BASE_TIME_MS + 300).expect("rev 4");

        let leave = make_self_leave(&parent, &b, BASE_TIME_MS + 400);
        assert_eq!(
            classify_displaced_self_leave(&info, &leave, &hex_id(&b), BASE_TIME_MS + 500),
            DisplacedSelfLeave::Displaced {
                parent_revision: 1,
                displaced_by: hex_id(&c),
            }
        );
    }

    #[test]
    fn gss_and_owner_certified_groups_are_in_scope_while_treekem_is_not() {
        let a = AgentKeypair::generate().expect("a");
        let b = AgentKeypair::generate().expect("b");
        let c = AgentKeypair::generate().expect("c");

        let mut gss = make_group(
            &a,
            GroupPolicyPreset::PrivateSecure.to_policy(),
            &[(&b, GroupRole::Member), (&c, GroupRole::Member)],
        );
        assert_eq!(gss.secure_plane, SecureGroupPlane::Gss);
        let gss_parent = gss.clone();
        gss.remove_member(&hex_id(&c), Some(hex_id(&a)));
        let _ = gss.rotate_shared_secret();
        gss.seal_commit(&a, BASE_TIME_MS + 100).expect("gss rev 2");
        let gss_leave = make_self_leave(&gss_parent, &b, BASE_TIME_MS + 150);
        assert_eq!(
            classify_displaced_self_leave(&gss, &gss_leave, &hex_id(&b), BASE_TIME_MS + 200),
            DisplacedSelfLeave::Displaced {
                parent_revision: 1,
                displaced_by: hex_id(&a),
            }
        );

        let mut treekem = gss.clone();
        treekem.secure_plane = SecureGroupPlane::TreeKem;
        assert_eq!(
            classify_displaced_self_leave(&treekem, &gss_leave, &hex_id(&b), BASE_TIME_MS + 200),
            DisplacedSelfLeave::NotApplicable
        );

        let owner_user = UserKeypair::generate().expect("owner user");
        let cert_a = AgentCertificate::issue(&owner_user, &a).expect("cert a");
        let cert_b = AgentCertificate::issue(&owner_user, &b).expect("cert b");
        let cert_c = AgentCertificate::issue(&owner_user, &c).expect("cert c");
        let mut oc = GroupInfo::with_policy(
            "oc".to_string(),
            String::new(),
            a.agent_id(),
            "38".repeat(32),
            GroupPolicy {
                admission: GroupAdmission::OwnerCertified(owner_user.user_id()),
                confidentiality: GroupConfidentiality::SignedPublic,
                ..Default::default()
            },
        );
        oc.members_v2.get_mut(&hex_id(&a)).expect("a").certificate = Some(cert_a.clone());
        oc.add_member(hex_id(&b), GroupRole::Member, Some(hex_id(&a)), None);
        oc.members_v2.get_mut(&hex_id(&b)).expect("b").certificate = Some(cert_b.clone());
        oc.add_member(hex_id(&c), GroupRole::Member, Some(hex_id(&a)), None);
        oc.members_v2.get_mut(&hex_id(&c)).expect("c").certificate = Some(cert_c.clone());
        let mut evidence = crate::groups::owner_cert::OwnerCertEvidence::new(cert_a.issued_at());
        evidence.insert_cert(hex_id(&a), cert_a);
        evidence.insert_cert(hex_id(&b), cert_b);
        evidence.insert_cert(hex_id(&c), cert_c);
        let verdict = oc.owner_cert_verdict(&evidence);
        oc.seal_commit_with_owner_certs(&a, BASE_TIME_MS, &verdict)
            .expect("oc rev 1");
        let oc_parent = oc.clone();
        oc.remove_member(&hex_id(&c), Some(hex_id(&a)));
        let verdict = oc.owner_cert_verdict(&evidence);
        oc.seal_commit_with_owner_certs(&a, BASE_TIME_MS + 100, &verdict)
            .expect("oc rev 2");

        let mut oc_leave_state = oc_parent.clone();
        oc_leave_state.remove_member(&hex_id(&b), Some(hex_id(&b)));
        let leave_verdict = oc_leave_state.owner_cert_verdict(&evidence);
        let (oc_leave, _) = oc_leave_state
            .seal_commit_with_owner_certs(&b, BASE_TIME_MS + 150, &leave_verdict)
            .expect("oc leave");
        assert_eq!(
            classify_displaced_self_leave(&oc, &oc_leave, &hex_id(&b), BASE_TIME_MS + 200),
            DisplacedSelfLeave::Displaced {
                parent_revision: 1,
                displaced_by: hex_id(&a),
            }
        );
    }

    #[test]
    fn not_applicable_for_extra_changes_bad_sig_unknown_parent_wrong_signer_or_withdrawal() {
        let a = AgentKeypair::generate().expect("a");
        let b = AgentKeypair::generate().expect("b");
        let c = AgentKeypair::generate().expect("c");
        let mut info = make_group(
            &a,
            GroupPolicyPreset::PublicOpen.to_policy(),
            &[(&b, GroupRole::Admin), (&c, GroupRole::Member)],
        );
        let parent = info.clone();
        info.remove_member(&hex_id(&c), Some(hex_id(&a)));
        info.seal_commit(&a, BASE_TIME_MS + 100).expect("rev 2");

        // Extra roster change: removes both B and C.
        let mut extra_roster = parent.clone();
        extra_roster.remove_member(&hex_id(&b), Some(hex_id(&b)));
        extra_roster.remove_member(&hex_id(&c), Some(hex_id(&b)));
        let commit_extra = extra_roster
            .seal_commit(&b, BASE_TIME_MS + 150)
            .expect("extra");
        assert_eq!(
            classify_displaced_self_leave(&info, &commit_extra, &hex_id(&b), BASE_TIME_MS + 200),
            DisplacedSelfLeave::NotApplicable
        );

        // Role change on another member alongside leaving.
        let mut role_change = parent.clone();
        role_change.remove_member(&hex_id(&b), Some(hex_id(&b)));
        role_change.set_member_role(&hex_id(&c), GroupRole::Admin);
        let commit_role = role_change
            .seal_commit(&b, BASE_TIME_MS + 150)
            .expect("role");
        assert_eq!(
            classify_displaced_self_leave(&info, &commit_role, &hex_id(&b), BASE_TIME_MS + 200),
            DisplacedSelfLeave::NotApplicable
        );

        // Policy change alongside leaving.
        let mut policy_change = parent.clone();
        policy_change.remove_member(&hex_id(&b), Some(hex_id(&b)));
        policy_change.policy = GroupPolicyPreset::PublicRequestSecure.to_policy();
        let commit_policy = policy_change
            .seal_commit(&b, BASE_TIME_MS + 150)
            .expect("policy");
        assert_eq!(
            classify_displaced_self_leave(&info, &commit_policy, &hex_id(&b), BASE_TIME_MS + 200),
            DisplacedSelfLeave::NotApplicable
        );

        // Metadata change alongside leaving.
        let mut meta_change = parent.clone();
        meta_change.remove_member(&hex_id(&b), Some(hex_id(&b)));
        meta_change.name = "hijacked".to_string();
        let commit_meta = meta_change
            .seal_commit(&b, BASE_TIME_MS + 150)
            .expect("meta");
        assert_eq!(
            classify_displaced_self_leave(&info, &commit_meta, &hex_id(&b), BASE_TIME_MS + 200),
            DisplacedSelfLeave::NotApplicable
        );

        // Security binding change alongside leaving.
        let mut sec_change = parent.clone();
        sec_change.remove_member(&hex_id(&b), Some(hex_id(&b)));
        sec_change.security_binding = Some("gss:epoch=99".to_string());
        let commit_sec = sec_change.seal_commit(&b, BASE_TIME_MS + 150).expect("sec");
        assert_eq!(
            classify_displaced_self_leave(&info, &commit_sec, &hex_id(&b), BASE_TIME_MS + 200),
            DisplacedSelfLeave::NotApplicable
        );

        // Unknown parent hash.
        let mut unknown_parent_state = parent.clone();
        unknown_parent_state.remove_member(&hex_id(&b), Some(hex_id(&b)));
        let commit_unknown_parent = GroupStateCommit::sign(
            parent.stable_group_id().to_string(),
            parent.state_revision + 1,
            Some("ff".repeat(32)),
            compute_roster_root(&unknown_parent_state.members_v2),
            parent.commit_log[0].commit.policy_hash.clone(),
            parent.commit_log[0].commit.public_meta_hash.clone(),
            parent.commit_log[0].commit.security_binding.clone(),
            false,
            BASE_TIME_MS + 150,
            &b,
        )
        .expect("unknown parent");
        assert_eq!(
            classify_displaced_self_leave(
                &info,
                &commit_unknown_parent,
                &hex_id(&b),
                BASE_TIME_MS + 200
            ),
            DisplacedSelfLeave::NotApplicable
        );

        // Bad signature (preserve valid ML-DSA signature length; flip one hex nibble).
        let mut bad_sig = make_self_leave(&parent, &b, BASE_TIME_MS + 150);
        let flipped_first = if bad_sig.signature.starts_with('0') {
            '1'
        } else {
            '0'
        };
        bad_sig
            .signature
            .replace_range(0..1, &flipped_first.to_string());
        assert_eq!(
            classify_displaced_self_leave(&info, &bad_sig, &hex_id(&b), BASE_TIME_MS + 200),
            DisplacedSelfLeave::NotApplicable
        );

        // Signer other than the leaver.
        let mut other_signer = parent.clone();
        other_signer.remove_member(&hex_id(&b), Some(hex_id(&a)));
        let commit_other_signer = other_signer
            .seal_commit(&a, BASE_TIME_MS + 150)
            .expect("other signer");
        assert_eq!(
            classify_displaced_self_leave(
                &info,
                &commit_other_signer,
                &hex_id(&b),
                BASE_TIME_MS + 200
            ),
            DisplacedSelfLeave::NotApplicable
        );

        // Withdrawal commit.
        let mut withdrawn_state = parent.clone();
        withdrawn_state.remove_member(&hex_id(&b), Some(hex_id(&b)));
        let commit_withdrawn = GroupStateCommit::sign(
            parent.stable_group_id().to_string(),
            parent.state_revision + 1,
            Some(parent.state_hash.clone()),
            compute_roster_root(&withdrawn_state.members_v2),
            parent.commit_log[0].commit.policy_hash.clone(),
            parent.commit_log[0].commit.public_meta_hash.clone(),
            parent.commit_log[0].commit.security_binding.clone(),
            true,
            BASE_TIME_MS + 150,
            &b,
        )
        .expect("withdrawn");
        assert_eq!(
            classify_displaced_self_leave(
                &info,
                &commit_withdrawn,
                &hex_id(&b),
                BASE_TIME_MS + 200
            ),
            DisplacedSelfLeave::NotApplicable
        );
    }

    #[test]
    fn leave_rejoin_then_replay_old_leave_returns_already_gone() {
        let a = AgentKeypair::generate().expect("a");
        let b = AgentKeypair::generate().expect("b");
        let mut info = make_group(
            &a,
            GroupPolicyPreset::PublicOpen.to_policy(),
            &[(&b, GroupRole::Member)],
        );
        let parent = info.clone();
        let old_leave = make_self_leave(&parent, &b, BASE_TIME_MS + 50);

        // B is removed at rev 2, then rejoins at rev 3.
        info.remove_member(&hex_id(&b), Some(hex_id(&a)));
        info.seal_commit(&a, BASE_TIME_MS + 100).expect("rev 2");
        info.add_member(hex_id(&b), GroupRole::Member, Some(hex_id(&a)), None);
        info.seal_commit(&a, BASE_TIME_MS + 200).expect("rev 3");

        assert!(info.has_active_member(&hex_id(&b)));
        assert_eq!(
            classify_displaced_self_leave(&info, &old_leave, &hex_id(&b), BASE_TIME_MS + 300),
            DisplacedSelfLeave::AlreadyGone
        );
    }

    #[test]
    fn age_bound_rejects_old_or_far_future_leave_without_fork_evidence() {
        let a = AgentKeypair::generate().expect("a");
        let b = AgentKeypair::generate().expect("b");
        let c = AgentKeypair::generate().expect("c");
        let mut info = make_group(
            &a,
            GroupPolicyPreset::PublicOpen.to_policy(),
            &[(&b, GroupRole::Member), (&c, GroupRole::Member)],
        );
        let parent = info.clone();
        info.remove_member(&hex_id(&c), Some(hex_id(&a)));
        info.seal_commit(&a, BASE_TIME_MS + 100).expect("rev 2");

        let leave = make_self_leave(&parent, &b, BASE_TIME_MS + 100);
        // Right at the boundary: still acted on.
        assert_eq!(
            classify_displaced_self_leave(
                &info,
                &leave,
                &hex_id(&b),
                BASE_TIME_MS + 100 + DISPLACED_SELF_LEAVE_MAX_AGE_MS
            ),
            DisplacedSelfLeave::Displaced {
                parent_revision: 1,
                displaced_by: hex_id(&a),
            }
        );
        // 1 ms past the boundary: TooOld (no removal, no fork evidence).
        assert_eq!(
            classify_displaced_self_leave(
                &info,
                &leave,
                &hex_id(&b),
                BASE_TIME_MS + 100 + DISPLACED_SELF_LEAVE_MAX_AGE_MS + 1
            ),
            DisplacedSelfLeave::TooOld
        );
        // Far in the future: TooOld.
        let future_leave = make_self_leave(
            &parent,
            &b,
            BASE_TIME_MS + DISPLACED_SELF_LEAVE_MAX_FUTURE_SKEW_MS + 1,
        );
        assert_eq!(
            classify_displaced_self_leave(&info, &future_leave, &hex_id(&b), BASE_TIME_MS),
            DisplacedSelfLeave::TooOld
        );
    }

    #[test]
    fn choose_actor_excludes_leaver_and_falls_back_to_lowest_active_admin() {
        let a = AgentKeypair::generate().expect("a");
        let b = AgentKeypair::generate().expect("b");
        let c = AgentKeypair::generate().expect("c");
        let mut info = make_group(
            &a,
            GroupPolicyPreset::PublicOpen.to_policy(),
            &[(&b, GroupRole::Admin), (&c, GroupRole::Admin)],
        );

        let a_hex = hex_id(&a);
        let b_hex = hex_id(&b);
        let c_hex = hex_id(&c);
        let lowest_of_a_c = if a.agent_id().as_bytes() < c.agent_id().as_bytes() {
            a_hex.clone()
        } else {
            c_hex.clone()
        };

        // Rule 1: displacing signer is an active admin and not the leaver.
        assert_eq!(
            choose_displaced_self_leave_actor(&info, &c_hex, &b_hex).as_deref(),
            Some(c_hex.as_str())
        );

        // Rule 1 MUST exclude the leaver even if the leaver signed the displacing commit.
        assert_eq!(
            choose_displaced_self_leave_actor(&info, &b_hex, &b_hex).as_deref(),
            Some(lowest_of_a_c.as_str())
        );

        // Rule 2: displacing signer gone -> lowest remaining active admin excluding leaver.
        let d = AgentKeypair::generate().expect("d");
        let d_hex = hex_id(&d);
        assert_eq!(
            choose_displaced_self_leave_actor(&info, &d_hex, &b_hex).as_deref(),
            Some(lowest_of_a_c.as_str())
        );

        // Leaver is the only admin left -> None (last-admin rule holds).
        info.remove_member(&a_hex, Some(b_hex.clone()));
        info.remove_member(&c_hex, Some(b_hex.clone()));
        assert_eq!(
            choose_displaced_self_leave_actor(&info, &a_hex, &b_hex),
            None
        );
    }

    #[test]
    fn followup_recheck_enforces_chain_integrity_plane_and_age() {
        let a = AgentKeypair::generate().expect("a");
        let b = AgentKeypair::generate().expect("b");
        let c = AgentKeypair::generate().expect("c");
        let a_hex = hex_id(&a);
        let b_hex = hex_id(&b);
        let c_hex = hex_id(&c);
        let mut info = make_group(
            &a,
            GroupPolicyPreset::PublicOpen.to_policy(),
            &[(&b, GroupRole::Member), (&c, GroupRole::Member)],
        );
        let parent_hash = info.state_hash.clone();
        info.remove_member(&c_hex, Some(a_hex.clone()));
        info.seal_commit(&a, BASE_TIME_MS + 100).expect("rev 2");
        info.name = "renamed".to_string();
        info.seal_commit(&a, BASE_TIME_MS + 150).expect("rev 3");

        let leave_ts = BASE_TIME_MS + 120;
        assert!(can_commit_displaced_self_leave_followup(
            &info,
            &parent_hash,
            &a_hex,
            &b_hex,
            leave_ts,
            &a_hex,
            BASE_TIME_MS + 200,
        ));

        // Non-chosen actor is refused.
        assert!(!can_commit_displaced_self_leave_followup(
            &info,
            &parent_hash,
            &a_hex,
            &b_hex,
            leave_ts,
            &c_hex,
            BASE_TIME_MS + 200,
        ));

        // Stale tail: commit_log stops short of state_revision/state_hash.
        let mut stale_tail = info.clone();
        stale_tail.commit_log.pop();
        assert!(!can_commit_displaced_self_leave_followup(
            &stale_tail,
            &parent_hash,
            &a_hex,
            &b_hex,
            leave_ts,
            &a_hex,
            BASE_TIME_MS + 200,
        ));

        // Gap in commit_log suffix (missing intermediate link between parent and head).
        let mut gapped = info.clone();
        gapped.commit_log.remove(1);
        assert!(!can_commit_displaced_self_leave_followup(
            &gapped,
            &parent_hash,
            &a_hex,
            &b_hex,
            leave_ts,
            &a_hex,
            BASE_TIME_MS + 200,
        ));

        // Plane changed to TreeKEM.
        let mut treekem = info.clone();
        treekem.secure_plane = SecureGroupPlane::TreeKem;
        assert!(!can_commit_displaced_self_leave_followup(
            &treekem,
            &parent_hash,
            &a_hex,
            &b_hex,
            leave_ts,
            &a_hex,
            BASE_TIME_MS + 200,
        ));

        // Age expired past max age.
        assert!(!can_commit_displaced_self_leave_followup(
            &info,
            &parent_hash,
            &a_hex,
            &b_hex,
            leave_ts,
            &a_hex,
            leave_ts + DISPLACED_SELF_LEAVE_MAX_AGE_MS + 1,
        ));

        // Future skew beyond MAX_CLOCK_SKEW_MS.
        assert!(!can_commit_displaced_self_leave_followup(
            &info,
            &parent_hash,
            &a_hex,
            &b_hex,
            BASE_TIME_MS + DISPLACED_SELF_LEAVE_MAX_FUTURE_SKEW_MS + 1,
            &a_hex,
            BASE_TIME_MS,
        ));
    }
}
