#![cfg(test)]
//! Withdrawals and go-aheads between whole daemon states.

use super::super::*;
use super::departures::Phase;
use super::driver;
use super::machine::Event;
use super::runtime;
use super::wire::RejoinWant;
use super::world::*;
use crate::groups::GroupRole;
use serde_json::Value;

fn is_go(message: &Value) -> bool {
    answer(message) == Some("go")
}

fn is_removed(message: &Value) -> bool {
    answer(message) == Some("removed")
}

fn is_withdraw(message: &Value) -> bool {
    want(message) == Some("withdraw")
}

fn asks_to_admit(message: &Value) -> bool {
    want(message) == Some("go_ahead") && message["rejoin_query"]["action"] == "admit"
}

/// The `withdraw` that `b` would send now.
async fn withdraw_of(w: &World) -> RejoinWant {
    let entry = w.entry().await;
    RejoinWant::Withdraw {
        seq: entry.last_seq,
        min_revision: entry.last_seat_revision,
        leave: entry
            .leave_to_send()
            .map(|leave| Box::new(leave.event().clone())),
    }
}

/// `b` has gone from every roster and its leave is over 6 minutes old. It
/// joins again, and its `go` to `a` is held back and returned.
async fn go_held_back(plane: Plane, path: Via) -> (World, Value) {
    let w = World::new(plane).await;
    let leave = w.leave().await;
    for node in [&w.a, &w.d, &w.m] {
        w.deliver(&leave, &w.b, node).await;
    }
    wait(370).await;
    w.b.state
        .rejoin
        .link
        .deliver_only(|_, message| !is_go(message));
    w.join(path).await;
    let go = w.next_sent(&w.b, 0, 30, is_go).await;
    assert_eq!(go.to, w.a.id());
    w.b.state.rejoin.link.deliver_all();
    (w, go.message)
}

/// End the attempt by `DELETE` or by its deadline.
async fn give_up(w: &World, by_deadline: bool) {
    if !by_deadline {
        assert_eq!(leave_status(w).await, StatusCode::OK);
        return;
    }
    let mut entry = w.entry().await;
    entry.deadline_ms = Some(w.b.state.rejoin.clock().wall_ms);
    w.b.state.rejoin.save(&entry).await.unwrap();
    let membership = group_membership_lock(&w.b.state, &w.group).await;
    let _guard = membership.lock().await;
    runtime::handle(&w.b.state, &w.group, &Event::Deadline)
        .await
        .unwrap();
    assert_eq!(w.entry().await.phase, Phase::Withdrawing);
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Order {
    BeforeGo,
    BeforeLock,
    AfterSeal,
}

/// Finding 2. A `withdraw` meets the admission it gives up, in each order.
#[tokio::test(start_paused = true)]
async fn a_withdrawal_and_an_admission_in_flight_never_leave_a_seat() {
    for (plane, path) in PATHS {
        for by_deadline in [false, true] {
            for order in [Order::BeforeGo, Order::BeforeLock, Order::AfterSeal] {
                let label = format!("{plane:?} {path:?} deadline {by_deadline} {order:?}");
                let (w, go) = go_held_back(plane, path).await;
                give_up(&w, by_deadline).await;
                let withdraw = withdraw_of(&w).await;
                match order {
                    Order::BeforeGo => {
                        w.ask(&w.b, &w.a, &w.b, withdraw);
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        w.inject(&w.b, &w.a, go).await;
                    }
                    Order::BeforeLock => {
                        let withdraw_seq = w.entry().await.last_seq;
                        let membership = group_membership_lock(&w.a.state, &w.group).await;
                        let guard = membership.lock().await;
                        assert_eq!(w.a.state.rejoin.admit_lock_waiters(), 0, "{label}");
                        w.inject(&w.b, &w.a, go).await;
                        for _ in 0..50 {
                            if w.a.state.rejoin.admit_lock_waiters() == 1 {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        assert_eq!(
                            w.a.state.rejoin.admit_lock_waiters(),
                            1,
                            "{label}: admission must park on the membership lock before withdraw"
                        );
                        w.ask(&w.b, &w.a, &w.b, withdraw);
                        for _ in 0..50 {
                            if w.a
                                .state
                                .rejoin
                                .highest_withdraw_seq(&w.group, &w.b.hex())
                                .is_some_and(|seq| seq >= withdraw_seq)
                            {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        assert!(
                            w.a.state
                                .rejoin
                                .highest_withdraw_seq(&w.group, &w.b.hex())
                                .is_some_and(|seq| seq >= withdraw_seq),
                            "{label}: highest_withdraw_seq must be recorded while the lock is held"
                        );
                        assert_eq!(
                            w.a.state.rejoin.admit_lock_waiters(),
                            1,
                            "{label}: admission must stay parked until lock release"
                        );
                        drop(guard);
                        for _ in 0..50 {
                            if w.a.state.rejoin.admit_lock_waiters() == 0 {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        assert_eq!(w.a.state.rejoin.admit_lock_waiters(), 0, "{label}");
                    }
                    Order::AfterSeal => {
                        w.inject(&w.b, &w.a, go).await;
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        assert!(w.lists_b(&w.a).await, "{label}: a sealed it");
                        w.ask(&w.b, &w.a, &w.b, withdraw);
                    }
                }
                wait(8).await;
                if order != Order::AfterSeal {
                    assert!(!w.lists_b(&w.a).await, "{label}");
                } else {
                    assert!(w.sent(&w.a, is_removed).is_empty(), "{label}");
                }
                wait(1_200).await;
                assert_eq!(w.entry().await.phase, Phase::Left, "{label}");
                w.assert_unlisted_everywhere().await;
            }
        }
    }
}

/// The withdrawal comes while the admission waits for its catch-up check.
#[tokio::test(start_paused = true)]
async fn a_withdrawal_stops_an_admission_before_it_asks() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        let leave = w.leave().await;
        w.deliver(&leave, &w.b, &w.a).await;
        // `d` is silent, so the check takes its full 6 s.
        w.isolate(&w.d);
        w.join(path).await;
        w.next_sent(&w.b, 0, 5, is_join).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        give_up(&w, false).await;
        w.ask(&w.b, &w.a, &w.b, withdraw_of(&w).await);
        wait(20).await;
        assert!(w.sent(&w.a, asks_to_admit).is_empty(), "{plane:?} {path:?}");
        let asked = w.sent(&w.a, |message| {
            message["rejoin_query"]["action"] == "remove" || is_removed(message)
        });
        assert!(
            !asked.is_empty(),
            "{plane:?} {path:?}: a took the withdrawal"
        );
        assert!(!w.lists_b(&w.a).await, "{plane:?} {path:?}");
    }
}

/// Finding 2. The member's own gap after a go-ahead, and after a restart.
#[tokio::test(start_paused = true)]
async fn the_first_withdraw_waits_after_a_go_and_after_a_restart() {
    for by_deadline in [false, true] {
        for restart in [false, true] {
            let label = format!("deadline {by_deadline} restart {restart}");
            let (mut w, _go) = go_held_back(Plane::Public, Via::Open).await;
            let mut from = w.b.state.rejoin.link.now();
            give_up(&w, by_deadline).await;
            if restart {
                wait(8).await;
                from = w.b.state.rejoin.link.now();
                w.restart(w.b.id()).await;
            }
            let first = w.next_sent(&w.b, 0, 60, is_withdraw).await;
            assert_eq!(first.to, w.a.id(), "{label}");
            let gap = first.at - from;
            assert!(gap >= Duration::from_secs(9), "{label}: {gap:?}");
        }
    }
}

/// Finding 2. A copy of the old join arrives after the withdrawal.
#[tokio::test(start_paused = true)]
async fn an_old_join_copy_after_a_withdrawal_is_ignored() {
    for (plane, path) in PATHS {
        let label = format!("{plane:?} {path:?}");
        let (w, _go) = go_held_back(plane, path).await;
        let old = w.sent(&w.b, is_join).remove(0).message;
        assert!(old.get("rejoin").is_some());
        give_up(&w, false).await;
        wait(60).await;
        assert_eq!(w.entry().await.phase, Phase::Left, "{label}");

        let asked = w.sent(&w.a, asks_to_admit).len();
        w.inject(&w.b, &w.a, old.clone()).await;
        wait(20).await;
        assert_eq!(w.sent(&w.a, asks_to_admit).len(), asked, "{label}");
        assert!(!w.lists_b(&w.a).await, "{label}");

        w.join(path).await;
        wait(120).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
        let head = w.head(&w.a).await;
        w.inject(&w.b, &w.a, old).await;
        wait(60).await;
        assert_eq!(w.head(&w.a).await, head, "{label}");
        w.assert_converged(&w.a, GroupRole::Member).await;
    }
}

/// `a` applied the member's leave and went offline. `d` gets it with the
/// withdrawal, and `m` from a catch-up page of `d`.
#[tokio::test(start_paused = true)]
async fn an_admin_applies_the_leave_that_another_admin_already_holds() {
    for plane in PLANES {
        for timed_out in [false, true] {
            let label = format!("{plane:?} timed out {timed_out}");
            let w = World::new(plane).await;
            let mut leave = w.leave().await;
            if timed_out {
                w.isolate(&w.b);
                w.join(path_on(plane)).await;
            } else {
                w.rename(&w.a).await;
                w.sync(&w.a, &w.d).await;
                w.sync(&w.a, &w.m).await;
                w.join(path_on(plane)).await;
                wait(30).await;
                w.assert_converged(&w.a, GroupRole::Admin).await;
                leave = w.leave().await;
            }
            let epoch = w.info(&w.d).await.unwrap().secret_epoch;
            w.deliver(&leave, &w.b, &w.a).await;
            assert!(!w.lists_b(&w.a).await, "{label}");
            w.reconnect(&w.b);
            w.isolate(&w.a);
            if timed_out && plane == Plane::Gss {
                // An invite seats the member itself, and only `DELETE` ends
                // an unconfirmed seat.
                wait(660).await;
                assert_eq!(leave_status(&w).await, StatusCode::OK);
            }
            wait(1_500).await;
            assert!(!w.lists_b(&w.d).await, "{label}");
            assert_eq!(w.head(&w.d).await, w.head(&w.a).await, "{label}");
            assert_eq!(w.info(&w.d).await.unwrap().secret_epoch, epoch);

            assert!(w.lists_b(&w.m).await, "{label}: m has not seen it");
            request_treekem_catchup_page(&w.m.state, &w.group, &w.d.id()).await;
            wait(5).await;
            assert_eq!(w.head(&w.m).await, w.head(&w.d).await, "{label}");
            w.reconnect(&w.a);
            w.assert_unlisted_everywhere().await;
        }
    }
}

/// `d` lacks the commit that the member's leave follows.
#[tokio::test(start_paused = true)]
async fn an_admin_below_the_leaves_parent_seals_nothing() {
    let w = World::new(Plane::Public).await;
    w.leave().await;
    w.cut(&w.a, &w.d);
    w.rename(&w.a).await;
    w.join(Via::Open).await;
    wait(30).await;
    w.assert_converged(&w.a, GroupRole::Admin).await;
    w.leave().await;
    w.isolate(&w.a);
    let low = w.head(&w.d).await;
    wait(1_200).await;
    assert_eq!(w.head(&w.d).await, low);
    assert!(w.sent(&w.d, is_removed).is_empty());
    assert_eq!(w.entry().await.phase, Phase::Withdrawing);

    w.reconnect(&w.a);
    wait(4_200).await;
    assert_eq!(w.entry().await.phase, Phase::Left);
    w.assert_unlisted_everywhere().await;
}

/// A `withdraw` whose leave is forged is ignored as a whole.
#[tokio::test(start_paused = true)]
async fn a_forged_leave_in_a_withdrawal_removes_nobody() {
    let w = World::new(Plane::Public).await;
    let leave = w.leave().await;
    w.join(Via::Open).await;
    wait(30).await;
    assert_eq!(leave_status(&w).await, StatusCode::OK);
    let head = w.head(&w.a).await;
    let mut forged = leave.clone();
    if let NamedGroupMetadataEvent::MemberRemoved {
        commit: Some(commit),
        ..
    } = &mut forged
    {
        commit.committed_at += 1;
    }
    w.ask(
        &w.b,
        &w.a,
        &w.b,
        RejoinWant::Withdraw {
            seq: w.entry().await.last_seq,
            min_revision: w.entry().await.last_seat_revision,
            leave: Some(Box::new(forged)),
        },
    );
    wait(20).await;
    assert_eq!(w.head(&w.a).await, head);
    let asked = w.sent(&w.a, |message| want(message) == Some("go_ahead"));
    assert!(asked.is_empty(), "the member is not even asked");
    // No revision reaches this floor, so it authorises nothing either.
    w.ask(
        &w.b,
        &w.a,
        &w.b,
        RejoinWant::Withdraw {
            seq: w.entry().await.last_seq,
            min_revision: u64::MAX,
            leave: None,
        },
    );
    wait(20).await;
    assert_eq!(w.head(&w.a).await, head);
    assert!(w.sent(&w.a, is_removed).is_empty());
}

/// `a` saw an older seat of the member end, and `d` gave it a new one that
/// `a` does not know about.
#[tokio::test(start_paused = true)]
async fn an_admin_below_the_seat_floor_does_not_confirm_a_removal() {
    for plane in PLANES {
        let w = World::new(plane).await;
        let leave = w.leave().await;
        for node in [&w.a, &w.d] {
            w.deliver(&leave, &w.b, node).await;
        }
        w.isolate(&w.a);
        w.join_through(path_on(plane), &w.d).await;
        wait(60).await;
        w.rename(&w.d).await;
        w.sync(&w.d, &w.b).await;
        w.assert_converged(&w.d, GroupRole::Member).await;
        w.leave().await;
        w.isolate(&w.d);
        w.join_up(&w.a, &w.b);
        wait(1_200).await;
        assert!(!w.lists_b(&w.a).await);
        assert!(w.lists_b(&w.d).await);
        assert!(w.sent(&w.a, is_removed).is_empty(), "{plane:?}");
        assert_eq!(w.entry().await.phase, Phase::Withdrawing);

        w.reconnect(&w.d);
        w.join_up(&w.a, &w.d);
        wait(4_200).await;
        assert_eq!(w.entry().await.phase, Phase::Left, "{plane:?}");
        assert!(!w.lists_b(&w.d).await);
    }
}

/// `a` committed something else at the revision that `d` and the member are
/// at.
#[tokio::test(start_paused = true)]
async fn an_admin_on_another_branch_does_not_confirm_a_removal() {
    for d_online in [false, true] {
        let w = World::new(Plane::Public).await;
        w.leave().await;
        w.cut(&w.a, &w.d);
        w.cut(&w.a, &w.b);
        w.rename(&w.a).await;
        w.rename(&w.d).await;
        w.join_through(Via::Open, &w.d).await;
        wait(30).await;
        w.assert_converged(&w.d, GroupRole::Admin).await;
        w.leave().await;
        let (a, d) = (w.head(&w.a).await, w.head(&w.d).await);
        assert!(a.0 == d.0 && a.1 != d.1);
        // The member can reach only `a`.
        w.cut(&w.b, &w.d);
        w.join_up(&w.a, &w.b);
        if d_online {
            w.join_up(&w.a, &w.d);
        }
        wait(1_200).await;
        assert!(w.sent(&w.a, is_removed).is_empty(), "d online {d_online}");
        assert_eq!(w.head(&w.a).await, a);
        assert_eq!(w.entry().await.phase, Phase::Withdrawing);
    }
}

/// The invite listed the member at `P`, the leave has landed since, and the
/// group moved on again. The second leave finds no seat to end.
#[tokio::test(start_paused = true)]
async fn a_leave_from_an_outdated_invite_seat_still_ends_unlisted() {
    for plane in PLANES {
        let w = World::new(plane).await;
        let link = w.invite().await;
        let leave = w.leave().await;
        for node in [&w.a, &w.d] {
            w.deliver(&leave, &w.b, node).await;
        }
        w.isolate(&w.b);
        let (status, body) = w.use_invite(link).await;
        assert!(status.is_success(), "{status} {body}");
        assert!(w.lists_b(&w.b).await && !w.entry().await.acknowledged);
        w.rename(&w.a).await;
        w.sync(&w.a, &w.d).await;
        let head = w.head(&w.a).await;
        let second = w.leave().await;
        w.deliver(&second, &w.b, &w.a).await;
        assert_eq!(w.head(&w.a).await, head, "{plane:?}: already gone");
        assert!(!w.info(&w.a).await.unwrap().is_fork_quarantined());

        w.reconnect(&w.b);
        wait(1_200).await;
        assert_eq!(w.entry().await.phase, Phase::Left, "{plane:?}");
        w.assert_unlisted_everywhere().await;
        assert_eq!(w.head(&w.a).await, head);
    }
}

/// No admin is online for over an hour, and one restarts in between.
#[tokio::test(start_paused = true)]
async fn a_withdrawal_is_delivered_hours_later_to_a_restarted_admin() {
    let mut w = World::new(Plane::Public).await;
    w.leave().await;
    w.rename(&w.a).await;
    w.sync(&w.a, &w.d).await;
    w.join(Via::Open).await;
    wait(30).await;
    w.assert_converged(&w.a, GroupRole::Admin).await;
    w.leave().await;
    w.isolate(&w.b);
    wait(4_500).await;
    assert_eq!(w.entry().await.phase, Phase::Withdrawing);
    assert!(w.lists_b(&w.a).await);
    w.restart(w.a.id()).await;
    wait(4_200).await;
    assert_eq!(w.entry().await.phase, Phase::Left);
    w.assert_unlisted_everywhere().await;
}

/// A seat that arrives after the member gave up is not taken.
#[tokio::test(start_paused = true)]
async fn a_late_seat_does_not_undo_a_delete() {
    for (plane, path) in PATHS {
        let label = format!("{plane:?} {path:?}");
        let w = World::new(plane).await;
        let leave = w.leave().await;
        for node in [&w.a, &w.d] {
            w.deliver(&leave, &w.b, node).await;
        }
        let is_seat = |message: &Value| {
            message["type"] == "result"
                || message["event"] == "member_added"
                || is_snapshot(message)
        };
        let b = w.b.id();
        w.a.state
            .rejoin
            .link
            .deliver_only(move |to, message| *to != b || !is_seat(message));
        w.join(path).await;
        for _ in 0..90 {
            wait(1).await;
            if w.lists_b(&w.a).await && w.sent(&w.a, is_seat).iter().any(|sent| sent.to == b) {
                break;
            }
        }
        wait(6).await;
        assert!(w.lists_b(&w.a).await, "{label}");
        assert_eq!(leave_status(&w).await, StatusCode::OK);
        let mut late = w.sent(&w.a, is_seat);
        late.retain(|sent| sent.to == b);
        assert!(!late.is_empty(), "{label}: a tried to seat the member");
        for sent in late {
            if !is_snapshot(&sent.message) {
                w.inject(&w.a, &w.b, sent.message).await;
            } else {
                super::link::receive_snapshot(
                    &w.b.state,
                    w.a.id(),
                    w.a.state.agent.machine_id(),
                    &sent.message,
                )
                .await;
            }
            assert!(!w.lists_b(&w.b).await, "{label}");
            assert_eq!(w.entry().await.phase, Phase::Withdrawing, "{label}");
        }
        w.a.state.rejoin.link.deliver_all();
        wait(1_200).await;
        assert_eq!(w.entry().await.phase, Phase::Left, "{label}");
        w.assert_unlisted_everywhere().await;
    }
}

/// An old `withdraw` is delivered after the member came back.
#[tokio::test(start_paused = true)]
async fn a_delayed_withdrawal_does_not_remove_a_member_that_came_back() {
    for with_commit in [false, true] {
        for old_binary in [false, true] {
            let label = format!("commit {with_commit} old binary {old_binary}");
            let w = World::new(Plane::Public).await;
            let leave = w.leave().await;
            if with_commit {
                w.deliver(&leave, &w.b, &w.a).await;
            } else {
                w.rename(&w.a).await;
            }
            w.isolate(&w.b);
            w.join(Via::Open).await;
            assert_eq!(leave_status(&w).await, StatusCode::OK);
            let delayed = withdraw_of(&w).await;
            w.reconnect(&w.b);
            if old_binary {
                // It has no departure file and sends no statement.
                w.b.state.rejoin.link.act_as_old_peer();
            }
            w.join(Via::Open).await;
            wait(60).await;
            assert!(w.lists_b(&w.a).await, "{label}");
            let head = w.head(&w.a).await;
            let query = super::wire::RejoinQuery {
                query_id: driver::new_query_id(),
                member_agent_id: w.b.hex(),
                want: delayed,
            };
            let message = serde_json::to_value(query.into_request(&w.group, &w.b.hex())).unwrap();
            w.inject(&w.b, &w.a, message).await;
            wait(60).await;
            assert_eq!(w.head(&w.a).await, head, "{label}");
            assert!(w.lists_b(&w.a).await && w.lists_b(&w.b).await, "{label}");
            assert!(w.sent(&w.a, is_removed).is_empty(), "{label}");
        }
    }
}

/// Who gets silence: a stranger and a banned agent that ask to be removed.
#[tokio::test(start_paused = true)]
async fn a_stranger_and_a_banned_agent_get_no_answer() {
    let w = World::new(Plane::Public).await;
    w.leave().await;
    w.rename(&w.a).await;
    w.join(Via::Open).await;
    wait(30).await;
    let stranger = Node::new().await;
    stranger.state.rejoin.link.connect(&w.a.state);
    w.a.state.rejoin.link.connect(&stranger.state);
    let withdraw = || RejoinWant::Withdraw {
        seq: u64::MAX,
        min_revision: 1,
        leave: None,
    };
    let answers = || w.sent(&w.a, |message| answer(message).is_some()).len();
    let before = answers();
    w.ask(&stranger, &w.a, &stranger, withdraw());
    w.ask(&stranger, &w.a, &w.b, withdraw());
    wait(20).await;
    assert_eq!(answers(), before);
    assert!(w.lists_b(&w.a).await);

    let status = ban_group_member(
        State(Arc::clone(&w.a.state)),
        owner(),
        Path((w.group.clone(), w.b.hex())),
    )
    .await
    .into_response()
    .status();
    assert_eq!(status, StatusCode::OK);
    wait(5).await;
    let (before, head) = (answers(), w.head(&w.a).await);
    w.ask(&w.b, &w.a, &w.b, withdraw());
    wait(20).await;
    assert_eq!(answers(), before);
    assert_eq!(w.head(&w.a).await, head);
}

/// The user joins again within 10 s of a `go: remove` or a `left`.
#[tokio::test(start_paused = true)]
async fn a_join_right_after_a_permission_to_remove_waits() {
    for after_left in [false, true] {
        let w = World::new(Plane::Public).await;
        w.leave().await;
        w.rename(&w.a).await;
        w.sync(&w.a, &w.d).await;
        w.join(Via::Open).await;
        wait(30).await;
        let digest = {
            let leave = w.leave().await;
            crate::groups::rejoin::commit_digest(named_group_metadata_event_commit(&leave).unwrap())
        };
        let given = if after_left {
            let want = RejoinWant::Status {
                leave_digest: digest,
            };
            w.ask(&w.a, &w.b, &w.b, want);
            w.next_sent(&w.b, 0, 5, |message| answer(message) == Some("left"))
                .await
        } else {
            w.next_sent(&w.b, 0, 900, is_go).await
        };
        let admin = if given.to == w.a.id() { &w.a } else { &w.d };
        let seen = w.sent(&w.b, is_join).len();
        w.join_through(Via::Open, admin).await;
        let first = w.next_sent(&w.b, seen, 30, is_join).await;
        let gap = first.at - given.at;
        assert!(gap >= Duration::from_secs(10), "left {after_left}: {gap:?}");
        wait(180).await;
        assert!(w.lists_b(admin).await && w.lists_b(&w.b).await);
        assert!(w.entry().await.acknowledged);
    }
}

/// A `go` counts only for its own question and only for 5 s.
#[tokio::test(start_paused = true)]
async fn a_late_or_foreign_go_seals_nothing() {
    for (plane, path) in PATHS {
        let label = format!("{plane:?} {path:?}");
        let (w, go) = go_held_back(plane, path).await;
        w.b.state
            .rejoin
            .link
            .deliver_only(|_, message| !is_go(message));
        let head = w.head(&w.a).await;
        let mut foreign = go.clone();
        foreign["rejoin_answer"]["query_id"] = "0123456789abcdef".into();
        w.inject(&w.b, &w.a, foreign).await;
        w.inject(&w.m, &w.a, go.clone()).await;
        wait(1).await;
        assert_eq!(w.head(&w.a).await, head, "{label}: foreign");
        wait(5).await;
        w.inject(&w.b, &w.a, go).await;
        wait(2).await;
        assert_eq!(w.head(&w.a).await, head, "{label}: late");

        // A question with an old `seq` gets no answer.
        let seq = w.entry().await.last_seq - 1;
        let given = w.sent(&w.b, is_go).len();
        let query_id = w.ask(
            &w.a,
            &w.b,
            &w.b,
            RejoinWant::GoAhead {
                action: super::wire::GoAheadAction::Admit,
                seq,
                leave_digest: None,
            },
        );
        wait(1).await;
        let answered = w.sent(&w.b, is_go);
        assert!(answered[given.min(answered.len())..]
            .iter()
            .all(|sent| sent.message["rejoin_answer"]["query_id"] != query_id.as_str()));
        w.b.state.rejoin.link.deliver_all();
        wait(120).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
    }
}

/// The first admin is cut off just after it sealed. The next admin seals too,
/// after 120 s. Both added the same member to the same head, so they agree.
#[tokio::test(start_paused = true)]
async fn a_second_admin_waits_for_one_cut_off_after_sealing() {
    let w = World::new(Plane::Public).await;
    let leave = w.leave().await;
    for node in [&w.a, &w.d] {
        w.deliver(&leave, &w.b, node).await;
    }
    w.cut(&w.a, &w.d);
    w.a.state
        .rejoin
        .link
        .deliver_only(|_, message| want(message).is_some());
    w.join(Via::Open).await;
    let go = w.next_sent(&w.b, 0, 30, is_go).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(w.lists_b(&w.a).await);
    w.isolate(&w.a);
    let d = w.d.id();
    wait(100).await;
    let early = w.sent(&w.b, is_join);
    assert!(early.iter().all(|sent| sent.to != d));
    wait(120).await;
    let to_d = w.sent(&w.b, is_join);
    let first = to_d.iter().find(|sent| sent.to == d).unwrap();
    assert!(first.at - go.at >= Duration::from_secs(120));
    w.assert_converged(&w.d, GroupRole::Member).await;
    assert_eq!(w.head(&w.a).await, w.head(&w.d).await);
}

/// The 120 s wait starts again after a restart, whatever the clock says.
#[tokio::test(start_paused = true)]
async fn a_clock_moved_back_does_not_shorten_the_wait_for_another_admin() {
    for moved_s in [-3_600, 3_600] {
        let (mut w, _go) = go_held_back(Plane::Public, Via::Open).await;
        w.stop_and_open(w.b.id()).await;
        w.set_clock_ahead(&w.b, moved_s);
        let from = w.b.state.rejoin.link.now();
        let mut entry = w.entry().await;
        entry.deadline_ms = Some(w.b.state.rejoin.clock().wall_ms + 600_000);
        w.b.state.rejoin.save(&entry).await.unwrap();
        w.reconnect(&w.b);
        w.isolate(&w.a);
        runtime::resume_all(&w.b.state).await;
        wait(300).await;
        let d = w.d.id();
        let joins = w.sent(&w.b, is_join);
        let first = joins.iter().find(|sent| sent.to == d).unwrap();
        assert!(first.at - from >= Duration::from_secs(120), "{moved_s}");
        w.assert_converged(&w.d, GroupRole::Member).await;
    }
}

/// Opus finding 1: W2 `withdraw` and `commit_confirmed_member_removal` must
/// refuse TreeKEM groups so an ordinary member cannot overwrite a TreeKEM
/// `security_binding` with a GSS epoch or split the chain.
#[tokio::test(start_paused = true)]
async fn withdraw_is_refused_on_a_treekem_group() {
    let w = World::new(Plane::Gss).await;
    for node in w.nodes() {
        let mut info = w.info(node).await.unwrap();
        info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
        info.security_binding = Some("treekem:epoch=1".into());
        info.secret_epoch = 0;
        w.put(node, info).await;
    }
    let before = w.info(&w.a).await.unwrap();

    // Simulate a modified client on `b` that sends W2 `withdraw` and answers
    // `go` to any `go_ahead` question `a` sends.
    w.ask(
        &w.b,
        &w.a,
        &w.b,
        RejoinWant::Withdraw {
            seq: 1,
            min_revision: before.state_revision,
            leave: None,
        },
    );
    let mut answered = 0usize;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let asks = w.sent(&w.a, |m| want(m) == Some("go_ahead"));
        for ask in asks.into_iter().skip(answered) {
            answered += 1;
            if let Some(qid) = ask.message["rejoin_query"]["query_id"].as_str() {
                let go = super::wire::RejoinAnswer {
                    query_id: Some(qid.to_string()),
                    reply: super::wire::RejoinReply::Go,
                };
                driver::send_answer(&w.b.state, &w.group, w.a.id(), None, go);
            }
        }
    }
    wait(10).await;

    assert!(
        w.sent(&w.a, |m| want(m) == Some("go_ahead")).is_empty(),
        "TreeKEM group must not ask go_ahead for withdraw"
    );
    assert!(
        w.sent(&w.a, is_removed).is_empty(),
        "TreeKEM group must not reply removed for withdraw"
    );
    let after = w.info(&w.a).await.unwrap();
    assert_eq!(after.state_revision, before.state_revision);
    assert_eq!(after.state_hash, before.state_hash);
    assert_eq!(after.security_binding, before.security_binding);
    assert_eq!(after.secret_epoch, before.secret_epoch);
    assert_eq!(after.secure_plane, x0x::mls::SecureGroupPlane::TreeKem);
    assert!(after.has_active_member(&w.b.hex()));

    // Direct check on `commit_confirmed_member_removal` under the lock.
    assert!(
        !commit_confirmed_member_removal(&w.a.state, &w.group, &w.b.hex(), |_, _| true).await,
        "commit_confirmed_member_removal must refuse TreeKEM groups"
    );
    let after_direct = w.info(&w.a).await.unwrap();
    assert_eq!(after_direct.state_hash, before.state_hash);
    assert_eq!(after_direct.security_binding, before.security_binding);
    assert!(after_direct.has_active_member(&w.b.hex()));
}

/// Neon part 6 findings 1 & 2: `handle_withdraw` must re-check admin role,
/// ban, withdrawal and stored statement `seq` after `catch_up_check` and
/// `ask_go_ahead`, and `remove_member` must run `may_commit` before taking
/// the `ApplyLeave` path or dropping a stored statement.
#[tokio::test(start_paused = true)]
async fn withdraw_rechecks_authority_ban_and_newer_statement_after_awaits() {
    // (a) Admin demoted during `catch_up_check` with a carried leave that
    // extends the head: must neither ask `go_ahead`, apply the leave nor reply `removed`.
    {
        let w = World::new(Plane::Public).await;
        w.leave().await;
        w.join(Via::Open).await;
        wait(30).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        assert_eq!(leave_status(&w).await, StatusCode::OK);
        let leave2 = w.entry().await.leaves.last().unwrap().event().clone();
        let entry = w.entry().await;
        let before = w.head(&w.a).await;

        w.isolate(&w.d);
        w.ask(
            &w.b,
            &w.a,
            &w.b,
            RejoinWant::Withdraw {
                seq: entry.last_seq,
                min_revision: entry.last_seat_revision,
                leave: Some(Box::new(leave2)),
            },
        );
        wait(1).await;
        let mut info = w.info(&w.a).await.unwrap();
        info.members_v2.get_mut(&w.a.hex()).unwrap().role = GroupRole::Member;
        w.put(&w.a, info).await;
        wait(20).await;

        assert!(w.lists_b(&w.a).await, "demoted admin must not apply leave");
        assert_eq!(w.head(&w.a).await, before);
        assert!(w.sent(&w.a, |m| want(m) == Some("go_ahead")).is_empty());
        assert!(w.sent(&w.a, is_removed).is_empty());
    }

    // (b) Newer `seq + 1` statement stored and `b` absent above `min_revision`
    // during `catch_up_check`: must not drop the newer statement or reply `removed`.
    {
        let w = World::new(Plane::Public).await;
        w.leave().await;
        w.join(Via::Open).await;
        wait(30).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        assert_eq!(leave_status(&w).await, StatusCode::OK);
        let leave2 = w.entry().await.leaves.last().unwrap().event().clone();
        let entry = w.entry().await;
        let newer_stmt = crate::groups::rejoin::RejoinStatementV1::sign(
            w.group.clone(),
            entry.last_seq + 1,
            entry.leave_refs(),
            w.b.state.agent.identity().agent_keypair(),
        )
        .unwrap();

        w.isolate(&w.d);
        w.ask(
            &w.b,
            &w.a,
            &w.b,
            RejoinWant::Withdraw {
                seq: entry.last_seq,
                min_revision: entry.last_seat_revision,
                leave: None,
            },
        );
        wait(1).await;
        // Store the newer `seq + 1` statement while `b` is still active on `a`,
        // then apply `leave2` so `b` is absent above `min_revision` before
        // `catch_up_check` finishes.
        let mut info = w.info(&w.a).await.unwrap();
        let now_ms = w.a.state.rejoin.clock().wall_ms;
        assert!(info.store_member_rejoin(&newer_stmt, now_ms).is_held());
        w.put(&w.a, info).await;
        w.deliver(&leave2, &w.b, &w.a).await;
        wait(20).await;

        let after = w.info(&w.a).await.unwrap();
        assert_eq!(
            after
                .member_rejoins
                .get(&w.b.hex())
                .map(|held| held.statement.seq),
            Some(entry.last_seq + 1),
            "older withdraw must not drop a newer statement"
        );
        assert!(w.sent(&w.a, is_removed).is_empty());
    }

    // (c) Admin demoted during `ask_go_ahead` on the `ApplyLeave` path:
    // `remove_member` must run `may_commit` before dropping the stored
    // statement or applying the carried leave.
    {
        let w = World::new(Plane::Public).await;
        w.leave().await;
        w.join(Via::Open).await;
        wait(30).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        assert!(w
            .info(&w.a)
            .await
            .unwrap()
            .member_rejoins
            .contains_key(&w.b.hex()));
        assert_eq!(leave_status(&w).await, StatusCode::OK);
        let leave2 = w.entry().await.leaves.last().unwrap().event().clone();
        let entry = w.entry().await;
        let before = w.head(&w.a).await;

        // Hold back `b`'s `go` so we can demote `a` right after `go_ahead` goes out.
        w.b.state
            .rejoin
            .link
            .deliver_only(|_, m| answer(m) != Some("go"));
        w.ask(
            &w.b,
            &w.a,
            &w.b,
            RejoinWant::Withdraw {
                seq: entry.last_seq,
                min_revision: entry.last_seat_revision,
                leave: Some(Box::new(leave2)),
            },
        );
        let asked = w
            .next_sent(&w.a, 0, 15, |m| want(m) == Some("go_ahead"))
            .await;
        let go_sent = w.next_sent(&w.b, 0, 10, is_go).await;
        let _ = asked;
        let mut info = w.info(&w.a).await.unwrap();
        info.members_v2.get_mut(&w.a.hex()).unwrap().role = GroupRole::Member;
        w.put(&w.a, info).await;
        w.inject(&w.b, &w.a, go_sent.message).await;
        wait(10).await;

        let after = w.info(&w.a).await.unwrap();
        assert!(
            after.has_active_member(&w.b.hex()),
            "ApplyLeave must honour may_commit and refuse after demotion"
        );
        assert_eq!(w.head(&w.a).await, before);
        assert!(
            after.member_rejoins.contains_key(&w.b.hex()),
            "ApplyLeave must not drop stored statement when may_commit fails"
        );
        assert!(w.sent(&w.a, is_removed).is_empty());
    }
}

/// A backward wall-clock jump between queueing an active-member open-join
/// bootstrap obligation and delivering it must not stall convergence.
#[tokio::test(start_paused = true)]
async fn open_join_converges_after_backward_clock_step_on_bootstrap_outbox() {
    for old_binary in [false, true] {
        let w = World::new(Plane::Public).await;
        w.leave().await;
        w.cut(&w.a, &w.d);
        w.rename(&w.a).await;

        let info = w.info(&w.a).await.unwrap();
        let mut obligation = public_group_bootstrap_obligation_for_add(w.b.id(), &info)
            .unwrap()
            .unwrap();
        obligation.set_next_attempt_at_ms_for_test(now_millis_u64() + 60_000);
        let group_key = info.mls_group_id.clone();
        assert!(matches!(
            persist_named_group_info_with_bootstrap_obligation(
                &w.a.state, &group_key, info, obligation,
            )
            .await,
            Ok(AtomicWriteOutcome::Durable)
        ));

        if old_binary {
            w.b.state.rejoin.link.act_as_old_peer();
        }
        w.join(Via::Open).await;
        wait(30).await;
        if old_binary {
            assert!(w.lists_b(&w.a).await && w.lists_b(&w.b).await);
            assert_eq!(w.head(&w.b).await, w.head(&w.a).await);
        } else {
            w.assert_converged(&w.a, GroupRole::Admin).await;
        }
    }
}
