#![cfg(test)]
//! Rejoins between whole daemon states: the "Race closed" rows, abandoned
//! joins, refusals and what the API reports.

use super::super::*;
use super::departures::Phase;
use super::driver;
use super::world::*;
use crate::groups::GroupRole;
use serde_json::Value;

/// Row 1. A leave that lost its place, delivered after the rejoin.
#[tokio::test(start_paused = true)]
async fn a_displaced_leave_after_the_rejoin_does_not_remove_the_member() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        w.rename(&w.a).await;
        w.join(path).await;
        wait(60).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        let before = w.info(&w.a).await.unwrap();

        w.deliver(&leave, &w.b, &w.a).await;
        wait(120).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        let after = w.info(&w.a).await.unwrap();
        assert_eq!(after.state_hash, before.state_hash, "{plane:?} {path:?}");
        assert_eq!(after.secret_epoch, before.secret_epoch);
        assert_eq!(w.invites_used().await, 0);
    }
}

/// Row 2. The admin that gets the leave did not see the rejoin.
#[tokio::test(start_paused = true)]
async fn a_statement_at_another_admin_cancels_the_removal() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        let leave = w.leave().await;
        // `a` signs the displacing commit at `parent + 1`, so
        // `choose_displaced_self_leave_actor` selects `a` as the sole actor.
        // `d` then signs the head commit so `d` can serve an OpenJoin snapshot
        // while `a` remains the chosen actor for `leave`. `b` rejoins through
        // `d`, so `a` has no local copy of the statement and must query `d`.
        w.rename(&w.a).await;
        w.sync(&w.a, &w.d).await;
        w.rename(&w.d).await;
        w.sync(&w.d, &w.a).await;
        let before = w.info(&w.a).await.unwrap();
        w.join_through(path, &w.d).await;
        wait(60).await;
        w.assert_converged(&w.d, GroupRole::Admin).await;
        assert!(
            w.info(&w.d)
                .await
                .unwrap()
                .member_rejoins
                .contains_key(&w.b.hex()),
            "{plane:?} {path:?}: d must hold b's statement"
        );
        assert!(
            !w.info(&w.a)
                .await
                .unwrap()
                .member_rejoins
                .contains_key(&w.b.hex()),
            "{plane:?} {path:?}: a must not already hold b's statement"
        );

        w.isolate(&w.b);
        w.deliver(&leave, &w.b, &w.a).await;
        wait(120).await;
        assert!(
            w.sent(&w.a, |m| want(m) == Some("status"))
                .iter()
                .any(|sent| sent.to == w.d.id()),
            "{plane:?} {path:?}: chosen actor a must query d for status"
        );
        assert!(
            w.sent(&w.d, |m| answer(m) == Some("rejoined"))
                .iter()
                .any(|sent| sent.to == w.a.id()),
            "{plane:?} {path:?}: d must answer rejoined to a"
        );
        let (a, d) = (w.info(&w.a).await.unwrap(), w.info(&w.d).await.unwrap());
        assert!(
            a.member_rejoins.contains_key(&w.b.hex()),
            "{plane:?} {path:?}: a must store the statement learned from d"
        );
        assert_eq!(w.role_of_b(&w.a).await, Some(GroupRole::Admin));
        assert_eq!(w.role_of_b(&w.d).await, Some(GroupRole::Admin));
        assert_eq!(a.state_hash, before.state_hash, "{plane:?} {path:?}");
        assert_eq!(a.state_hash, d.state_hash, "{plane:?} {path:?}");
        assert_eq!(a.secret_epoch, before.secret_epoch, "{plane:?} {path:?}");
        assert!(!a.is_fork_quarantined() && !d.is_fork_quarantined());
    }
}

/// Rows 4 and 5. The leave still fits the chain, so it ends the seat and the
/// running join gives a new one.
#[tokio::test(start_paused = true)]
async fn an_ordinary_leave_after_the_rejoin_is_applied_and_the_member_is_readmitted() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        w.deliver(&leave, &w.b, &w.m).await;
        assert!(!w.lists_b(&w.m).await);
        w.join(path).await;
        wait(60).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;

        w.deliver(&leave, &w.b, &w.a).await;
        wait(180).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
        w.assert_converged(&w.m, GroupRole::Member).await;
        let used = usize::from(path == Via::Invite);
        assert_eq!(w.invites_used().await, used, "{plane:?} {path:?}");
    }
}

/// Row 6. The inviter is offline while the leave lands elsewhere.
#[tokio::test(start_paused = true)]
async fn a_member_seated_by_its_invite_is_readmitted_when_the_inviter_returns() {
    for plane in [Plane::Public, Plane::Gss] {
        let w = World::new(plane).await;
        let leave = w.leave().await;
        let link = w.invite().await;
        w.isolate(&w.a);
        let (status, body) = w.use_invite(link).await;
        assert!(status.is_success(), "{status} {body}");
        w.deliver(&leave, &w.b, &w.d).await;
        assert!(!w.lists_b(&w.d).await);
        wait(120).await;
        assert!(w.lists_b(&w.b).await);
        assert!(!w.entry().await.acknowledged);

        w.reconnect(&w.a);
        w.deliver(&leave, &w.b, &w.a).await;
        wait(240).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
        assert_eq!(w.invites_used().await, 1);
    }
}

/// Row 7. The member never hears that the leave ended its seat.
#[tokio::test(start_paused = true)]
async fn a_check_recovers_a_seat_when_every_ended_message_is_lost() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        w.join(path).await;
        wait(60).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        wait(600).await;

        w.a.state
            .rejoin
            .link
            .deliver_only(|_, message| answer(message) != Some("ended"));
        w.deliver(&leave, &w.b, &w.a).await;
        wait(300).await;
        assert!(!w.lists_b(&w.a).await, "{plane:?} {path:?}");
        assert!(w.lists_b(&w.b).await);

        driver::maintain(&w.b.state).await;
        wait(180).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
    }
}

/// Row 8. The leave lands when the invite is no longer good.
#[tokio::test(start_paused = true)]
async fn an_expired_invite_ends_in_a_refusal_and_a_withdrawal() {
    for plane in [Plane::Public, Plane::Gss] {
        let w = World::new(plane).await;
        let leave = w.leave().await;
        w.join(Via::Invite).await;
        wait(660).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        let mut info = w.info(&w.a).await.unwrap();
        for record in info.issued_invites.values_mut() {
            record.expires_at_secs = 1;
        }
        w.put(&w.a, info).await;

        w.deliver(&leave, &w.b, &w.a).await;
        wait(1_200).await;
        assert!(!w.lists_b(&w.a).await);
        assert!(!w.lists_b(&w.b).await);
        let entry = w.entry().await;
        assert!(
            matches!(entry.phase, Phase::Left | Phase::Withdrawing),
            "{:?}",
            entry.phase
        );
        assert_eq!(w.invites_used().await, 0);
    }
}

/// Nobody can say that the member returned, so the leave takes effect.
#[tokio::test(start_paused = true)]
async fn an_unanswered_displaced_leave_removes_the_member_and_tells_it() {
    for plane in [Plane::Public, Plane::Gss] {
        let w = World::new(plane).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        w.rename(&w.a).await;
        w.isolate(&w.b);
        w.deliver(&leave, &w.b, &w.a).await;
        assert!(w.lists_b(&w.a).await);
        wait(120).await;
        assert!(!w.lists_b(&w.a).await);
        assert!(!w.info(&w.a).await.unwrap().is_fork_quarantined());
        let told = w.a.state.rejoin.link.sent().iter().any(|(to, message)| {
            *to == w.b.id()
                && message["event"] == "member_removed"
                && message["agent_id"] == w.b.hex()
        });
        assert!(told, "{plane:?}");

        w.reconnect(&w.b);
        w.join(if plane == Plane::Public {
            Via::Open
        } else {
            Via::Invite
        })
        .await;
        wait(180).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
    }
}

/// `DELETE` while the attempt runs, and from both forms of a local seat.
#[tokio::test(start_paused = true)]
async fn a_delete_after_a_rejoin_leaves_the_member_unlisted() {
    for (plane, path) in PATHS {
        for joined_for in [0, 60] {
            let w = World::new(plane).await;
            let _first = w.leave().await;
            w.rename(&w.a).await;
            w.sync(&w.a, &w.d).await;
            w.join(path).await;
            wait(joined_for).await;
            assert_eq!(leave_status(&w).await, StatusCode::OK);
            assert!(w.info(&w.b).await.is_none());
            assert_eq!(leave_status(&w).await, StatusCode::NOT_FOUND);
            assert_eq!(w.entry().await.phase, Phase::Withdrawing);
            wait(1_200).await;
            assert_eq!(
                w.entry().await.phase,
                Phase::Left,
                "{plane:?} {path:?} {joined_for}"
            );
            w.assert_unlisted_everywhere().await;
        }
    }
}

/// No admin is reachable for the whole attempt.
#[tokio::test(start_paused = true)]
async fn a_join_that_nobody_answers_becomes_a_withdrawal() {
    let w = World::new(Plane::Public).await;
    let _leave = w.leave().await;
    w.isolate(&w.b);
    let (status, body) = w.open_join(&w.a).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "requested");
    assert_eq!(w.entry().await.phase, Phase::Joining);
    wait(660).await;
    assert_eq!(w.entry().await.phase, Phase::Withdrawing);
    assert!(w.info(&w.b).await.is_none());

    w.reconnect(&w.b);
    wait(4_000).await;
    assert_eq!(w.entry().await.phase, Phase::Left);
    w.assert_unlisted_everywhere().await;
}

/// The daemon stops in each phase and starts again from its files.
#[tokio::test(start_paused = true)]
async fn a_restarted_member_finishes_what_it_started() {
    for delete in [false, true] {
        let mut w = World::new(Plane::Public).await;
        let _leave = w.leave().await;
        w.rename(&w.a).await;
        w.isolate(&w.b);
        let (status, _) = w.open_join(&w.a).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        if delete {
            assert_eq!(leave_status(&w).await, StatusCode::OK);
        }
        w.restart(w.b.id()).await;
        wait(if delete { 1_200 } else { 120 }).await;
        if delete {
            assert!(!w.lists_b(&w.a).await);
            assert_eq!(w.entry().await.phase, Phase::Left);
        } else {
            w.assert_converged(&w.a, GroupRole::Admin).await;
        }
    }
}

/// An admin removed the member on purpose. A check must not undo it.
#[tokio::test(start_paused = true)]
async fn a_check_does_not_undo_a_deliberate_removal() {
    let w = World::new(Plane::Public).await;
    let _leave = w.leave().await;
    w.rename(&w.a).await;
    w.sync(&w.a, &w.d).await;
    w.join(Via::Open).await;
    wait(660).await;
    w.assert_converged(&w.a, GroupRole::Admin).await;

    w.isolate(&w.b);
    let status = remove_named_group_member(
        State(Arc::clone(&w.a.state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path((w.group.clone(), w.b.hex())),
    )
    .await
    .into_response()
    .status();
    assert_eq!(status, StatusCode::OK);
    wait(300).await;
    assert!(w.lists_b(&w.b).await);

    w.reconnect(&w.b);
    driver::maintain(&w.b.state).await;
    wait(180).await;
    assert!(!w.lists_b(&w.a).await);
    assert!(w.info(&w.b).await.is_none());
    assert_eq!(w.entry().await.phase, Phase::Left);

    w.join(Via::Open).await;
    wait(180).await;
    w.assert_converged(&w.a, GroupRole::Member).await;
}

/// Only the member itself may ask to be removed, and only it can confirm it.
#[tokio::test(start_paused = true)]
async fn a_withdrawal_for_a_seated_member_or_by_another_agent_does_nothing() {
    let w = World::new(Plane::Public).await;
    let _leave = w.leave().await;
    w.rename(&w.a).await;
    w.join(Via::Open).await;
    wait(60).await;
    w.assert_converged(&w.a, GroupRole::Admin).await;
    let head = w.info(&w.a).await.unwrap().state_hash;
    let withdraw = super::wire::RejoinQuery {
        query_id: driver::new_query_id(),
        member_agent_id: w.b.hex(),
        want: super::wire::RejoinWant::Withdraw {
            seq: w.entry().await.last_seq,
            min_revision: 1,
            leave: None,
        },
    };
    for sender in [&w.b, &w.m] {
        driver::send_query(&sender.state, &w.group, w.a.id(), withdraw.clone());
        wait(60).await;
        assert_eq!(w.info(&w.a).await.unwrap().state_hash, head);
    }
    let removed = w.a.state.rejoin.link.sent();
    assert!(!removed.iter().any(|(_, m)| answer(m) == Some("removed")));
    w.assert_converged(&w.a, GroupRole::Admin).await;
}

/// Without a `go` there is no seal, however often the join is sent again.
#[tokio::test(start_paused = true)]
async fn an_admin_does_not_admit_without_a_go() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        let leave = w.leave().await;
        w.deliver(&leave, &w.b, &w.a).await;
        w.deliver(&leave, &w.b, &w.d).await;
        w.b.state
            .rejoin
            .link
            .deliver_only(|_, message| answer(message) != Some("go"));
        w.join(path).await;
        wait(300).await;
        assert!(!w.lists_b(&w.a).await, "{plane:?} {path:?}");
        assert!(!w.lists_b(&w.d).await);
        assert_eq!(w.entry().await.phase, Phase::Joining);
        assert_eq!(w.invites_used().await, 0);

        w.b.state.rejoin.link.deliver_all();
        wait(240).await;
        assert_eq!(w.role_of_b(&w.b).await, Some(GroupRole::Member));
        assert!(w.entry().await.acknowledged);
    }
}

/// The join result is lost, and later the admin has none staged.
#[tokio::test(start_paused = true)]
async fn a_lost_join_result_is_served_again() {
    for plane in [Plane::Public, Plane::Gss] {
        for forget in [false, true] {
            let w = World::new(plane).await;
            w.isolate(&w.d);
            let leave = w.leave().await;
            w.deliver(&leave, &w.b, &w.a).await;
            w.a.state.rejoin.link.deliver_only(|_, message| {
                message["event"] != "member_added"
                    && message["event"] != "secure_share_delivered"
                    && message["type"] != "result"
            });
            w.join(Via::Invite).await;
            wait(45).await;
            assert!(w.lists_b(&w.a).await, "{plane:?}");
            assert_eq!(w.entry().await.phase, Phase::Joining);
            if forget {
                w.a.state.pending_join_results.write().await.clear();
                w.a.state.treekem_event_log.write().await.clear();
            }
            w.a.state.rejoin.link.deliver_all();
            wait(240).await;
            w.assert_converged(&w.a, GroupRole::Member).await;
            assert_eq!(w.invites_used().await, 1);
        }
    }
}

/// The attempt was saved and its stub was not, as after a crash.
#[tokio::test(start_paused = true)]
async fn using_an_invite_again_after_an_interrupted_install_starts_a_new_attempt() {
    let w = World::new(Plane::Public).await;
    let leave = w.leave().await;
    w.deliver(&leave, &w.b, &w.a).await;
    let link = w.invite().await;
    w.isolate(&w.b);
    let (status, body) = w.use_invite(link.clone()).await;
    assert!(status.is_success(), "{status} {body}");
    let first = w.entry().await.last_seq;
    persist_named_groups_mutation(&w.b.state, |groups| {
        groups.clear();
        true
    })
    .await
    .unwrap();
    w.b.state.pending_join_attempts.lock().unwrap().clear();
    w.reconnect(&w.b);

    let (status, body) = w.use_invite(link).await;
    assert!(status.is_success(), "{status} {body}");
    assert!(w.entry().await.last_seq > first);
    wait(180).await;
    w.assert_converged(&w.a, GroupRole::Member).await;
    assert_eq!(w.invites_used().await, 1);
}

async fn join_state(w: &World) -> (StatusCode, Value) {
    let response = get_group_join_status(
        State(Arc::clone(&w.b.state)),
        Path(w.group.clone()),
        axum::extract::Query(HashMap::new()),
    )
    .await
    .into_response();
    read(response).await
}

async fn listed_groups(w: &World) -> usize {
    let response = list_named_groups(State(Arc::clone(&w.b.state)))
        .await
        .into_response();
    let (_, body) = read(response).await;
    body["groups"].as_array().unwrap().len()
}

/// What the caller sees while the seat is lost and the attempt still runs.
#[tokio::test(start_paused = true)]
async fn the_api_reports_a_lost_seat_as_a_pending_join() {
    for path in [Via::Open, Via::Invite] {
        let w = World::new(Plane::Public).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        let link = w.invite().await;
        let (status, body) = match path {
            Via::Open => w.open_join(&w.a).await,
            Via::Invite => w.use_invite(link.clone()).await,
        };
        assert!(status.is_success(), "{status} {body}");
        wait(60).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        w.b.state
            .rejoin
            .link
            .deliver_only(|_, message| answer(message) != Some("go"));
        w.deliver(&leave, &w.b, &w.a).await;
        wait(60).await;

        assert_eq!(w.entry().await.phase, Phase::Joining, "{path:?}");
        assert_eq!(listed_groups(&w).await, 1);
        let (status, body) = join_state(&w).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["join_state"], "pending_authority_commit", "{body}");

        let seq = w.entry().await.last_seq;
        let (status, body) = match path {
            Via::Open => w.open_join(&w.a).await,
            Via::Invite => w.use_invite(link).await,
        };
        assert!(status.is_success(), "{status} {body}");
        assert_eq!(w.entry().await.last_seq, seq, "the same join only resends");

        assert_eq!(leave_status(&w).await, StatusCode::OK);
        assert_eq!(listed_groups(&w).await, 0);
        assert_eq!(leave_status(&w).await, StatusCode::NOT_FOUND);
    }
}

/// A ban ends the attempt, and the member stays out.
#[tokio::test(start_paused = true)]
async fn a_banned_member_is_not_readmitted() {
    let w = World::new(Plane::Public).await;
    let _leave = w.leave().await;
    w.rename(&w.a).await;
    w.sync(&w.a, &w.d).await;
    w.join(Via::Open).await;
    wait(60).await;
    w.assert_converged(&w.a, GroupRole::Admin).await;
    let status = ban_group_member(
        State(Arc::clone(&w.a.state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path((w.group.clone(), w.b.hex())),
    )
    .await
    .into_response()
    .status();
    assert_eq!(status, StatusCode::OK);
    driver::maintain(&w.b.state).await;
    wait(1_200).await;
    assert!(!w.lists_b(&w.a).await);
    assert!(w.info(&w.a).await.unwrap().is_banned(&w.b.hex()));
}
