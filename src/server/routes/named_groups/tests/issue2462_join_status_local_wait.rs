//! #2462: `local_wait` and `last_join_outcome.rejected_reason` on
//! `GET /groups/:id/join-status`.

use super::*;
use axum::http::StatusCode;
use std::collections::BTreeSet;

fn register_stub_and_attempt(
    state: &AppState,
    group_id: &str,
    attempt_id: &str,
    inviter: AgentId,
    with_stored_resend: bool,
) -> String {
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let key = join_result_key(group_id, &local_hex);
    record_expected_join_result_inviter(state, key.clone(), hex::encode(inviter.as_bytes()));
    state
        .pending_join_stubs
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(group_id.to_string());
    let stored_resend = with_stored_resend.then(|| MemberJoinedResend {
        metadata_topic: format!("x0x.groups.meta.{group_id}"),
        event: NamedGroupMetadataEvent::GroupDeleted {
            group_id: group_id.to_string(),
            revision: 0,
            actor: local_hex.clone(),
            commit: None,
        },
        payload: Vec::new(),
    });
    state
        .pending_join_attempts
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(
            key.clone(),
            PendingJoinAttempt {
                attempt_id: attempt_id.to_string(),
                local_group_key: group_id.to_string(),
                invite_fingerprint: "fp-2462".to_string(),
                invite_group_id: group_id.to_string(),
                inviter_public_key_b64: String::new(),
                stored_resend,
                polls: Vec::new(),
                tasks: Vec::new(),
                listener_token: None,
                held_pending_notice: None,
                artifact_failure: None,
                local_wait: LocalWaitState::new(),
            },
        );
    key
}

async fn install_pending_stub(
    state: &AppState,
    group_id: &str,
    inviter: AgentId,
    plane: x0x::mls::SecureGroupPlane,
    policy: x0x::groups::GroupPolicy,
) -> x0x::groups::GroupInfo {
    let mut info = x0x::groups::GroupInfo::with_policy(
        "wait-group".to_string(),
        String::new(),
        inviter,
        group_id.to_string(),
        policy,
    );
    info.secure_plane = plane;
    state
        .named_groups
        .write()
        .await
        .insert(group_id.to_string(), info.clone());
    info
}

fn hold_notice(state: &AppState, key: &str, cause: &str, inviter: &AgentId) {
    state
        .pending_join_attempts
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get_mut(key)
        .expect("pending attempt")
        .held_pending_notice = Some(HeldJoinPendingNotice {
        cause: cause.to_string(),
        detail: JoinPendingNoticeDetail::default(),
        issued_at_ms: now_millis_u64(),
        signer_agent_id: hex::encode(inviter.as_bytes()),
        canonical_hash: "00".repeat(32),
    });
}

#[test]
fn local_wait_transitions_threshold_sticky_rejection_and_since_ms_reset() {
    let mut wait = LocalWaitState::new_at(1_000);
    assert_eq!(wait.cause, LocalWaitCause::AwaitingResult);
    assert_eq!(wait.reason, None);
    assert_eq!(wait.since_ms, 1_000);
    assert_eq!(wait.last_poll_ms, None);
    assert_eq!(wait.polls, 0);

    // 1st and 2nd failures stay awaiting_result without resetting since_ms.
    wait.record_poll_failure(1_100);
    assert_eq!(wait.cause, LocalWaitCause::AwaitingResult);
    assert_eq!(wait.since_ms, 1_000);
    assert_eq!(wait.last_poll_ms, Some(1_100));
    assert_eq!(wait.polls, 1);
    assert_eq!(wait.consecutive_poll_failures, 1);

    wait.record_poll_failure(1_200);
    assert_eq!(wait.cause, LocalWaitCause::AwaitingResult);
    assert_eq!(wait.since_ms, 1_000);
    assert_eq!(wait.polls, 2);
    assert_eq!(wait.consecutive_poll_failures, 2);

    // 3rd consecutive failure reaches threshold -> authority_unreachable, since_ms resets.
    wait.record_poll_failure(1_300);
    assert_eq!(wait.cause, LocalWaitCause::AuthorityUnreachable);
    assert_eq!(wait.reason, None);
    assert_eq!(wait.since_ms, 1_300);
    assert_eq!(wait.last_poll_ms, Some(1_300));
    assert_eq!(wait.polls, 3);
    assert_eq!(wait.consecutive_poll_failures, 3);

    // 4th failure keeps authority_unreachable and does not reset since_ms.
    wait.record_poll_failure(1_400);
    assert_eq!(wait.cause, LocalWaitCause::AuthorityUnreachable);
    assert_eq!(wait.since_ms, 1_300);
    assert_eq!(wait.polls, 4);
    assert_eq!(wait.consecutive_poll_failures, 4);

    // Poll getting through restores awaiting_result, resets consecutive_poll_failures and since_ms.
    wait.record_poll_success(1_500);
    assert_eq!(wait.cause, LocalWaitCause::AwaitingResult);
    assert_eq!(wait.reason, None);
    assert_eq!(wait.since_ms, 1_500);
    assert_eq!(wait.last_poll_ms, Some(1_500));
    assert_eq!(wait.polls, 5);
    assert_eq!(wait.consecutive_poll_failures, 0);

    // Repeat poll success while already awaiting_result does not reset since_ms.
    wait.record_poll_success(1_600);
    assert_eq!(wait.since_ms, 1_500);
    assert_eq!(wait.polls, 6);

    // Commit rejection sets authority_commit_rejected + reason and resets since_ms.
    wait.record_commit_rejected(LocalWaitRejectReason::PrevHashMismatch, 1_700);
    assert_eq!(wait.cause, LocalWaitCause::AuthorityCommitRejected);
    assert_eq!(wait.reason, Some(LocalWaitRejectReason::PrevHashMismatch));
    assert_eq!(wait.since_ms, 1_700);

    // Same (cause, reason) keeps since_ms.
    wait.record_commit_rejected(LocalWaitRejectReason::PrevHashMismatch, 1_800);
    assert_eq!(wait.since_ms, 1_700);

    // Different reason under authority_commit_rejected resets since_ms.
    wait.record_commit_rejected(LocalWaitRejectReason::StaleRevision, 1_900);
    assert_eq!(wait.reason, Some(LocalWaitRejectReason::StaleRevision));
    assert_eq!(wait.since_ms, 1_900);

    // Sticky: neither poll success nor >=3 poll failures overwrite authority_commit_rejected.
    wait.record_poll_failure(2_000);
    wait.record_poll_failure(2_100);
    wait.record_poll_failure(2_200);
    assert_eq!(wait.cause, LocalWaitCause::AuthorityCommitRejected);
    assert_eq!(wait.reason, Some(LocalWaitRejectReason::StaleRevision));
    assert_eq!(wait.since_ms, 1_900);
    assert_eq!(wait.consecutive_poll_failures, 3);

    wait.record_poll_success(2_300);
    assert_eq!(wait.cause, LocalWaitCause::AuthorityCommitRejected);
    assert_eq!(wait.reason, Some(LocalWaitRejectReason::StaleRevision));
    assert_eq!(wait.since_ms, 1_900);
    assert_eq!(wait.consecutive_poll_failures, 0);
    assert_eq!(wait.polls, 10);
    assert_eq!(wait.last_poll_ms, Some(2_300));

    // Later commit applying clears authority_commit_rejected back to awaiting_result.
    wait.record_commit_applied(2_400);
    assert_eq!(wait.cause, LocalWaitCause::AwaitingResult);
    assert_eq!(wait.reason, None);
    assert_eq!(wait.since_ms, 2_400);

    // JSON shape has exact 5 public keys (never exposes consecutive_poll_failures).
    let json = wait.to_json();
    let keys: BTreeSet<String> = json
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let expected: BTreeSet<String> = ["cause", "reason", "since_ms", "last_poll_ms", "polls"]
        .into_iter()
        .map(str::to_string)
        .collect();
    assert_eq!(keys, expected);
}

#[test]
fn closed_reason_token_vocabulary_and_apply_error_mapping() {
    use x0x::groups::state_commit::ApplyError;

    let cases = [
        (
            ApplyError::StaleRevision { got: 1, have: 2 },
            "stale_revision",
        ),
        (
            ApplyError::PrevHashMismatch {
                expected: Some("a".into()),
                got: Some("b".into()),
            },
            "prev_hash_mismatch",
        ),
        (
            ApplyError::Unauthorized {
                signer: "aa".repeat(32),
                action: "add_member",
            },
            "unauthorized_signer",
        ),
        (
            ApplyError::InvalidSignature("bad".into()),
            "invalid_signature",
        ),
        (
            ApplyError::Invariant("last admin".into()),
            "invariant_violation",
        ),
        (ApplyError::Withdrawn, "group_withdrawn"),
        (ApplyError::MissingTarget("x".into()), "missing_target"),
        (
            ApplyError::StateHashMismatch {
                expected: "a".into(),
                got: "b".into(),
            },
            "state_hash_mismatch",
        ),
        (
            ApplyError::RosterRootMismatch {
                expected: "a".into(),
                got: "b".into(),
            },
            "roster_root_mismatch",
        ),
        (
            ApplyError::GroupIdMismatch {
                expected: "a".into(),
                got: "b".into(),
            },
            "group_id_mismatch",
        ),
        (
            ApplyError::OwnerCertifiedEvidenceRequired {
                group_id: "g".into(),
            },
            "owner_certificate_evidence",
        ),
        (
            ApplyError::OwnerCertifiedEvictionRequired {
                group_id: "g".into(),
                members: vec!["m".into()],
            },
            "owner_certificate_evidence",
        ),
        (
            ApplyError::OwnerCertMemberPending {
                group_id: "g".into(),
                members: vec!["m".into()],
            },
            "owner_certificate_evidence",
        ),
    ];
    for (err, expected) in cases {
        assert_eq!(
            LocalWaitRejectReason::from_apply_error(&err).as_str(),
            expected
        );
    }

    let all_tokens = [
        LocalWaitRejectReason::StaleRevision,
        LocalWaitRejectReason::PrevHashMismatch,
        LocalWaitRejectReason::UnauthorizedSigner,
        LocalWaitRejectReason::ActorNotAuthority,
        LocalWaitRejectReason::InvalidSignature,
        LocalWaitRejectReason::InvariantViolation,
        LocalWaitRejectReason::GroupWithdrawn,
        LocalWaitRejectReason::MissingTarget,
        LocalWaitRejectReason::StateHashMismatch,
        LocalWaitRejectReason::RosterRootMismatch,
        LocalWaitRejectReason::GroupIdMismatch,
        LocalWaitRejectReason::OwnerCertificateEvidence,
        LocalWaitRejectReason::UnanchoredChainGap,
        LocalWaitRejectReason::ForkQuarantined,
        LocalWaitRejectReason::Other,
    ];
    assert_eq!(all_tokens.len(), 15);
    for token in all_tokens {
        let s = token.as_str();
        assert!(!s.is_empty() && s.len() <= 64, "{s}");
        assert!(
            s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "token must match [a-z0-9_]{{1,64}}: {s}"
        );
    }
}

#[tokio::test]
async fn join_status_body_200_and_404_shapes_and_lost_on_restart() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let group_id = "2462-shape";
    let inviter = x0x::identity::AgentId([0x41; 32]);
    let policy = x0x::groups::GroupPolicyPreset::PrivateSecure.to_policy();
    install_pending_stub(
        &state,
        group_id,
        inviter,
        x0x::mls::SecureGroupPlane::Gss,
        policy,
    )
    .await;

    // Post-restart pending stub without in-memory PendingJoinAttempt -> local_wait is null.
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let key = join_result_key(group_id, &local_hex);
    record_expected_join_result_inviter(&state, key.clone(), hex::encode(inviter.as_bytes()));
    let (code, body) = join_status_body(&state, group_id).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["join_state"], "pending_authority_commit");
    assert!(body
        .get("local_wait")
        .is_some_and(serde_json::Value::is_null));

    // Installed attempt -> local_wait object present with initial awaiting_result.
    register_stub_and_attempt(&state, group_id, "att-1", inviter, true);
    let (code, body) = join_status_body(&state, group_id).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["join_state"], "pending_authority_commit");
    assert_eq!(body["local_wait"]["cause"], "awaiting_result");
    assert!(body["local_wait"]["reason"].is_null());
    assert!(body["local_wait"]["since_ms"].is_u64());
    assert!(body["local_wait"]["last_poll_ms"].is_null());
    assert_eq!(body["local_wait"]["polls"], 0);
    assert!(body["local_wait"]
        .get("consecutive_poll_failures")
        .is_none());

    // When join_state is awaiting_keys or idle, local_wait is null on 200.
    let mut seated = state
        .named_groups
        .read()
        .await
        .get(group_id)
        .cloned()
        .expect("group");
    seated.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    seated.add_member(
        local_hex.clone(),
        x0x::groups::GroupRole::Member,
        None,
        None,
    );
    state
        .named_groups
        .write()
        .await
        .insert(group_id.to_string(), seated);
    let (code, body) = join_status_body(&state, group_id).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["join_state"], "awaiting_keys");
    assert!(body
        .get("local_wait")
        .is_some_and(serde_json::Value::is_null));

    // After terminal timeout -> 404 omits `local_wait` key completely, and omits `rejected_reason`
    // unless reason == "authority_commit_rejected".
    let disposition = finalize_join_attempt(
        &state,
        group_id,
        group_id,
        &local_hex,
        "att-1",
        JoinAttemptOutcome::TimedOut,
        JoinFinalizeGuard::Unlocked,
    )
    .await;
    assert_eq!(disposition, JoinFinalizeDisposition::Finalized);
    let (code, body) = join_status_body(&state, group_id).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert!(
        body.get("local_wait").is_none(),
        "404 body must omit local_wait key entirely: {body}"
    );
    assert_eq!(body["error"], "group_not_found");
    assert_eq!(
        body["last_join_outcome"]["reason"],
        JOIN_WELCOME_UNDELIVERABLE_REASON
    );
    assert!(
        body["last_join_outcome"].get("rejected_reason").is_none(),
        "rejected_reason must be omitted when reason != authority_commit_rejected: {body}"
    );
    Ok(())
}

#[tokio::test]
async fn timed_out_precedence_all_six_levels() -> Result<()> {
    let inviter = x0x::identity::AgentId([0x42; 32]);
    let policy = x0x::groups::GroupPolicyPreset::PrivateSecure.to_policy();

    // Level 1: rearm_original_result_unavailable beats notice + commit_rejected + artifact_failure + keyless_seat.
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "2462-p1";
        let mut info = install_pending_stub(
            &state,
            gid,
            inviter,
            x0x::mls::SecureGroupPlane::TreeKem,
            policy.clone(),
        )
        .await;
        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        info.add_member(
            local_hex.clone(),
            x0x::groups::GroupRole::Member,
            None,
            None,
        );
        state.named_groups.write().await.insert(gid.into(), info);
        // Fetch-only (with_stored_resend = false) and NO pending_join_stubs entry.
        let key = register_stub_and_attempt(&state, gid, "p1", inviter, false);
        state
            .pending_join_stubs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(gid);
        hold_notice(&state, &key, "owner_certificate_pending", &inviter);
        {
            let mut attempts = state
                .pending_join_attempts
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let entry = attempts.get_mut(&key).expect("attempt");
            entry
                .local_wait
                .record_commit_rejected(LocalWaitRejectReason::PrevHashMismatch, now_millis_u64());
            entry.artifact_failure = Some(JOIN_WELCOME_FETCH_FAILED_REASON);
        }
        finalize_join_attempt(
            &state,
            gid,
            gid,
            &local_hex,
            "p1",
            JoinAttemptOutcome::TimedOut,
            JoinFinalizeGuard::Unlocked,
        )
        .await;
        let (code, body) = join_status_body(&state, gid).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["last_join_outcome"]["outcome"], "timed_out");
        assert_eq!(
            body["last_join_outcome"]["reason"],
            JOIN_REARM_TIMEOUT_REASON
        );
        assert!(body["last_join_outcome"].get("rejected_reason").is_none());
    }

    // Level 2: verified pending_cause.cause beats authority_commit_rejected + artifact_failure + keyless_seat.
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "2462-p2";
        install_pending_stub(
            &state,
            gid,
            inviter,
            x0x::mls::SecureGroupPlane::Gss,
            policy.clone(),
        )
        .await;
        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        let key = register_stub_and_attempt(&state, gid, "p2", inviter, true);
        hold_notice(&state, &key, "owner_certificate_pending", &inviter);
        {
            let mut attempts = state
                .pending_join_attempts
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let entry = attempts.get_mut(&key).expect("attempt");
            entry
                .local_wait
                .record_commit_rejected(LocalWaitRejectReason::PrevHashMismatch, now_millis_u64());
            entry.artifact_failure = Some(JOIN_WELCOME_FETCH_FAILED_REASON);
        }
        finalize_join_attempt(
            &state,
            gid,
            gid,
            &local_hex,
            "p2",
            JoinAttemptOutcome::TimedOut,
            JoinFinalizeGuard::Unlocked,
        )
        .await;
        let (code, body) = join_status_body(&state, gid).await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        assert_eq!(
            body["last_join_outcome"]["reason"],
            "owner_certificate_pending"
        );
        assert!(body["last_join_outcome"].get("rejected_reason").is_none());
    }

    // Level 3: authority_commit_rejected (+ rejected_reason) beats artifact_failure + keyless_seat + no_admission_result.
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "2462-p3";
        let mut info = install_pending_stub(
            &state,
            gid,
            inviter,
            x0x::mls::SecureGroupPlane::TreeKem,
            policy.clone(),
        )
        .await;
        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        info.add_member(
            local_hex.clone(),
            x0x::groups::GroupRole::Member,
            None,
            None,
        );
        state.named_groups.write().await.insert(gid.into(), info);
        let key = register_stub_and_attempt(&state, gid, "p3", inviter, true);
        {
            let mut attempts = state
                .pending_join_attempts
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let entry = attempts.get_mut(&key).expect("attempt");
            entry.local_wait.record_commit_rejected(
                LocalWaitRejectReason::UnanchoredChainGap,
                now_millis_u64(),
            );
            entry.artifact_failure = Some(JOIN_WELCOME_FETCH_FAILED_REASON);
        }
        finalize_join_attempt(
            &state,
            gid,
            gid,
            &local_hex,
            "p3",
            JoinAttemptOutcome::TimedOut,
            JoinFinalizeGuard::Unlocked,
        )
        .await;
        let (code, body) = join_status_body(&state, gid).await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        assert_eq!(
            body["last_join_outcome"]["reason"],
            "authority_commit_rejected"
        );
        assert_eq!(
            body["last_join_outcome"]["rejected_reason"],
            "unanchored_chain_gap"
        );
    }

    // Level 4: Welcome artifact failure beats keyless_seat + no_admission_result.
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "2462-p4";
        let mut info = install_pending_stub(
            &state,
            gid,
            inviter,
            x0x::mls::SecureGroupPlane::TreeKem,
            policy.clone(),
        )
        .await;
        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        info.add_member(
            local_hex.clone(),
            x0x::groups::GroupRole::Member,
            None,
            None,
        );
        state.named_groups.write().await.insert(gid.into(), info);
        let key = register_stub_and_attempt(&state, gid, "p4", inviter, true);
        state
            .pending_join_attempts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&key)
            .expect("attempt")
            .artifact_failure = Some(JOIN_WELCOME_FETCH_FAILED_REASON);
        finalize_join_attempt(
            &state,
            gid,
            gid,
            &local_hex,
            "p4",
            JoinAttemptOutcome::TimedOut,
            JoinFinalizeGuard::Unlocked,
        )
        .await;
        let (_, body) = join_status_body(&state, gid).await;
        assert_eq!(
            body["last_join_outcome"]["reason"],
            JOIN_WELCOME_FETCH_FAILED_REASON
        );
        assert!(body["last_join_outcome"].get("rejected_reason").is_none());
    }

    // Level 5: keyless TreeKEM seat gives welcome_undeliverable.
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "2462-p5";
        let mut info = install_pending_stub(
            &state,
            gid,
            inviter,
            x0x::mls::SecureGroupPlane::TreeKem,
            policy.clone(),
        )
        .await;
        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        info.add_member(
            local_hex.clone(),
            x0x::groups::GroupRole::Member,
            None,
            None,
        );
        state.named_groups.write().await.insert(gid.into(), info);
        register_stub_and_attempt(&state, gid, "p5", inviter, true);
        finalize_join_attempt(
            &state,
            gid,
            gid,
            &local_hex,
            "p5",
            JoinAttemptOutcome::TimedOut,
            JoinFinalizeGuard::Unlocked,
        )
        .await;
        let (_, body) = join_status_body(&state, gid).await;
        assert_eq!(
            body["last_join_outcome"]["reason"],
            JOIN_WELCOME_UNDELIVERABLE_REASON
        );
        assert!(body["last_join_outcome"].get("rejected_reason").is_none());
    }

    // Level 6: no_admission_result covers both awaiting_result and authority_unreachable.
    for unreachable in [false, true] {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = if unreachable {
            "2462-p6-unreach"
        } else {
            "2462-p6-await"
        };
        install_pending_stub(
            &state,
            gid,
            inviter,
            x0x::mls::SecureGroupPlane::Gss,
            policy.clone(),
        )
        .await;
        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        let key = register_stub_and_attempt(&state, gid, "p6", inviter, true);
        if unreachable {
            let mut attempts = state
                .pending_join_attempts
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let entry = attempts.get_mut(&key).expect("attempt");
            for step in 1..=3 {
                entry.local_wait.record_poll_failure(1_000 + step);
            }
            assert_eq!(entry.local_wait.cause, LocalWaitCause::AuthorityUnreachable);
        }
        finalize_join_attempt(
            &state,
            gid,
            gid,
            &local_hex,
            "p6",
            JoinAttemptOutcome::TimedOut,
            JoinFinalizeGuard::Unlocked,
        )
        .await;
        let (_, body) = join_status_body(&state, gid).await;
        assert_eq!(
            body["last_join_outcome"]["reason"],
            JOIN_NO_ADMISSION_RESULT_REASON
        );
        assert!(body["last_join_outcome"].get("rejected_reason").is_none());
    }

    Ok(())
}

#[tokio::test]
async fn apply_failure_sets_authority_commit_rejected_and_later_commit_clears_it() -> Result<()> {
    let (authority, _auth_dir) = secure_endpoint_test_state().await?;
    let (joiner, _join_dir) = secure_endpoint_test_state().await?;
    let auth_id = authority.agent.agent_id();
    let auth_hex = hex::encode(auth_id.as_bytes());
    let gid = "2462-apply-clear";
    let policy = x0x::groups::GroupPolicyPreset::PrivateSecure.to_policy();
    let mut base = x0x::groups::GroupInfo::with_policy(
        "base".to_string(),
        String::new(),
        auth_id,
        gid.to_string(),
        policy,
    );
    base.secure_plane = x0x::mls::SecureGroupPlane::Gss;
    base.seal_commit(authority.agent.identity().agent_keypair(), 1_000)?;
    joiner
        .named_groups
        .write()
        .await
        .insert(gid.to_string(), base.clone());
    register_stub_and_attempt(&joiner, gid, "att-apply", auth_id, true);

    // 1. A forged non-authority sender must NOT set `authority_commit_rejected`;
    //    `local_wait.cause` must remain `awaiting_result`.
    let mut forked = base.clone();
    forked.name = "step1".to_string();
    forked.updated_at = 1_100;
    forked.seal_commit(authority.agent.identity().agent_keypair(), 1_100)?;
    let mut skipped = forked.clone();
    skipped.name = "step2".to_string();
    skipped.updated_at = 1_200;
    skipped.seal_commit(authority.agent.identity().agent_keypair(), 1_200)?;

    let non_admin = x0x::identity::AgentKeypair::generate()?;
    let non_admin_id = non_admin.agent_id();
    let non_admin_hex = hex::encode(non_admin_id.as_bytes());
    let mut non_admin_commit = base.clone();
    non_admin_commit.name = "hijack-commit".to_string();
    non_admin_commit.updated_at = 1_150;
    non_admin_commit.seal_commit(&non_admin, 1_150)?;

    for (actor, commit) in [
        (non_admin_hex.clone(), forked.terminal_commit_header()),
        (auth_hex.clone(), forked.terminal_commit_header()),
        (
            non_admin_hex.clone(),
            non_admin_commit.terminal_commit_header(),
        ),
    ] {
        let forged_event = NamedGroupMetadataEvent::GroupMetadataUpdated {
            group_id: gid.to_string(),
            revision: forked.roster_revision,
            actor,
            name: Some("hijack".to_string()),
            description: None,
            commit: Some(commit),
        };
        let res =
            apply_named_group_metadata_event(&joiner, forged_event, non_admin_id, true, None).await;
        assert!(!res.accepted);
        let (code, body) = join_status_body(&joiner, gid).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["join_state"], "pending_authority_commit");
        assert_eq!(body["local_wait"]["cause"], "awaiting_result");
        assert!(body["local_wait"]["reason"].is_null());
    }

    // Forged GroupDeleted carrying a non-withdrawn authority commit header from a non-authority sender.
    let forged_delete = NamedGroupMetadataEvent::GroupDeleted {
        group_id: gid.to_string(),
        revision: forked.roster_revision,
        actor: auth_hex.clone(),
        commit: Some(forked.terminal_commit_header()),
    };
    let res =
        apply_named_group_metadata_event(&joiner, forged_delete, non_admin_id, false, None).await;
    assert!(!res.accepted);
    let (code, body) = join_status_body(&joiner, gid).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["local_wait"]["cause"], "awaiting_result");
    assert!(body["local_wait"]["reason"].is_null());

    // Unverified MemberRemoved claiming the authority as sender with a reused authority commit header.
    let unverified_remove = NamedGroupMetadataEvent::MemberRemoved {
        group_id: gid.to_string(),
        revision: forked.roster_revision,
        actor: auth_hex.clone(),
        agent_id: non_admin_hex,
        treekem_commit_b64: None,
        treekem_epoch: None,
        secret_epoch: None,
        target_key_package_b64: None,
        commit: Some(forked.terminal_commit_header()),
    };
    let res =
        apply_named_group_metadata_event(&joiner, unverified_remove, auth_id, false, None).await;
    assert!(!res.accepted);
    let (code, body) = join_status_body(&joiner, gid).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["local_wait"]["cause"], "awaiting_result");
    assert!(body["local_wait"]["reason"].is_null());

    // 2. Apply an authority-signed rejected commit with PrevHashMismatch (revision 2 built on a skipped revision).
    let bad_event = NamedGroupMetadataEvent::GroupMetadataUpdated {
        group_id: gid.to_string(),
        revision: skipped.roster_revision,
        actor: auth_hex.clone(),
        name: Some("step2".to_string()),
        description: None,
        commit: Some(skipped.terminal_commit_header()),
    };
    let res = apply_named_group_metadata_event(&joiner, bad_event, auth_id, true, None).await;
    assert!(!res.accepted);

    let (code, body) = join_status_body(&joiner, gid).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["join_state"], "pending_authority_commit");
    assert_eq!(body["local_wait"]["cause"], "authority_commit_rejected");
    assert_eq!(body["local_wait"]["reason"], "prev_hash_mismatch");

    // 3. Apply a valid contiguous authority commit -> clears authority_commit_rejected back to awaiting_result.
    let good_event = NamedGroupMetadataEvent::GroupMetadataUpdated {
        group_id: gid.to_string(),
        revision: forked.roster_revision,
        actor: auth_hex,
        name: Some("step1".to_string()),
        description: None,
        commit: Some(forked.terminal_commit_header()),
    };
    let res = apply_named_group_metadata_event(&joiner, good_event, auth_id, true, None).await;
    assert!(res.accepted);
    let (code, body) = join_status_body(&joiner, gid).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["join_state"], "pending_authority_commit");
    assert_eq!(body["local_wait"]["cause"], "awaiting_result");
    assert!(body["local_wait"]["reason"].is_null());

    Ok(())
}

#[tokio::test]
async fn live_poll_loop_unreachable_after_three_failures_and_times_out_as_no_admission_result(
) -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let gid = "2462-live-poll";
    let inviter = x0x::identity::AgentId([0x43; 32]);
    let policy = x0x::groups::GroupPolicyPreset::PrivateSecure.to_policy();
    install_pending_stub(
        &state,
        gid,
        inviter,
        x0x::mls::SecureGroupPlane::Gss,
        policy,
    )
    .await;
    let member = hex::encode(state.agent.agent_id().as_bytes());
    let key = register_stub_and_attempt(&state, gid, "att-poll", inviter, true);

    // Override poll window long enough for 3 failed polls (fast fail via AgentNotFound),
    // wait until `local_wait.cause == authority_unreachable`, then let it time out.
    let _poll_window = set_join_poll_window_override(gid, "att-poll", 5_200);
    let poll_state = Arc::clone(&state);
    let poll = tokio::spawn(async move {
        poll_join_result_until_membership_confirmed(
            poll_state,
            gid.to_string(),
            gid.to_string(),
            inviter,
            member,
            false,
            None,
            "att-poll".to_string(),
        )
        .await;
    });
    state
        .pending_join_attempts
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get_mut(&key)
        .expect("attempt")
        .polls
        .push(poll);

    let mut saw_unreachable = false;
    for _ in 0..240 {
        let (code, body) = join_status_body(&state, gid).await;
        if code == StatusCode::OK
            && body["local_wait"]["cause"] == "authority_unreachable"
            && body["local_wait"]["polls"].as_u64().unwrap_or(0) >= 3
        {
            saw_unreachable = true;
            assert!(body["local_wait"]["reason"].is_null());
            assert!(body["local_wait"]["last_poll_ms"].is_u64());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        saw_unreachable,
        "3 failed polls must set authority_unreachable"
    );

    let mut saw_timed_out = false;
    for _ in 0..200 {
        let (code, body) = join_status_body(&state, gid).await;
        if code == StatusCode::NOT_FOUND {
            assert!(body.get("local_wait").is_none());
            assert_eq!(body["last_join_outcome"]["outcome"], "timed_out");
            assert_eq!(
                body["last_join_outcome"]["reason"],
                JOIN_NO_ADMISSION_RESULT_REASON
            );
            assert!(body["last_join_outcome"].get("rejected_reason").is_none());
            saw_timed_out = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(saw_timed_out, "poll loop must finalize timed_out");
    Ok(())
}
