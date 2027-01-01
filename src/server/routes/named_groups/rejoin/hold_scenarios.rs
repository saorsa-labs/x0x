#![cfg(test)]
//! Hold and ask between whole daemon states: an admin holds a displaced
//! leave, is blocked, and asks again.

use super::super::*;
use super::departures::Phase;
use super::wire::RejoinWant;
use super::world::*;
use crate::groups::rejoin::commit_digest;
use crate::groups::GroupRole;
use std::sync::Mutex as StdMutex;

/// Almost the 15 minutes that a commit may lie in the future.
const FAST_CLOCK_S: i64 = 14 * 60 + 45;

fn is_status(message: &serde_json::Value) -> bool {
    want(message) == Some("status")
}

fn is_left(message: &serde_json::Value) -> bool {
    answer(message) == Some("left")
}

fn digest_of(event: &NamedGroupMetadataEvent) -> String {
    commit_digest(named_group_metadata_event_commit(event).unwrap())
}

/// `b` has left at `P`. `a` displaced the leave and is the admin that acts on
/// it. `d` is one commit further and cannot serve that commit.
async fn behind_another_admin(plane: Plane) -> (World, NamedGroupMetadataEvent, HiddenLog) {
    let w = World::new(plane).await;
    let leave = w.leave().await;
    w.rename(&w.a).await;
    w.sync(&w.a, &w.d).await;
    w.rename_apart(&w.d, &w.a).await;
    let log = w.hide_log(&w.d).await;
    (w, leave, log)
}

/// `a` never hears from `b` itself.
fn silence_b_towards_a(w: &World) {
    let b = w.b.id();
    w.a.state
        .rejoin
        .link
        .deliver_only(move |to, message| *to != b || want(message) != Some("status"));
}

fn rounds(w: &World, from: &Node) -> usize {
    let ids: HashSet<String> = w
        .sent(from, is_status)
        .iter()
        .map(|sent| sent.message["rejoin_query"]["query_id"].to_string())
        .collect();
    ids.len()
}

/// Finding 1. The block clears after the member rejoined through `d`, and no
/// commit shows that rejoin.
#[tokio::test(start_paused = true)]
async fn a_blocked_hold_asks_again_and_finds_a_rejoin_through_another_admin() {
    for plane in PLANES {
        for silent in [true, false] {
            let label = format!("{plane:?} silent {silent}");
            let (w, leave, log) = behind_another_admin(plane).await;
            if silent {
                silence_b_towards_a(&w);
            }
            w.deliver(&leave, &w.b, &w.a).await;
            wait(if silent { 25 } else { 5 }).await;
            assert!(w.lists_b(&w.a).await, "{label}: the hold is blocked");
            assert_eq!(w.sent(&w.b, is_left).is_empty(), silent, "{label}");

            w.join_through(path_on(plane), &w.d).await;
            wait(130).await;
            let stored = w.info(&w.d).await.unwrap().member_rejoins;
            assert!(stored.contains_key(&w.b.hex()), "{label}: d holds it");
            assert!(w.lists_b(&w.a).await);
            assert_eq!(rounds(&w, &w.a), 1, "{label}: no question while blocked");

            w.show_log(&w.d, log).await;
            wait(90).await;
            assert_eq!(rounds(&w, &w.a), 2, "{label}");
            assert_eq!(w.role_of_b(&w.a).await, Some(GroupRole::Admin), "{label}");
            assert_eq!(w.head(&w.a).await, w.head(&w.d).await, "{label}");
            wait(300).await;
            w.assert_converged(&w.d, GroupRole::Admin).await;
            w.assert_converged(&w.a, GroupRole::Admin).await;
        }
    }
}

/// Finding 1. `a` is below the revision at which the member last held a seat.
#[tokio::test(start_paused = true)]
async fn a_hold_below_the_seat_floor_asks_again() {
    for plane in PLANES {
        for through_a in [true, false] {
            let label = format!("{plane:?} through a {through_a}");
            let w = World::new(plane).await;
            w.set_clock_ahead(&w.b, FAST_CLOCK_S);
            let first = w.leave().await;
            w.rename(&w.a).await;
            w.sync(&w.a, &w.d).await;
            w.cut(&w.a, &w.d);
            w.cut(&w.a, &w.b);
            w.rename(&w.d).await;
            w.join_through(path_on(plane), &w.d).await;
            wait(30).await;
            w.assert_converged(&w.d, GroupRole::Admin).await;
            let floor = w.head(&w.d).await.0;
            w.leave().await;

            w.join_up(&w.a, &w.b);
            w.deliver(&first, &w.b, &w.a).await;
            wait(8).await;
            let left = w.sent(&w.b, is_left);
            assert_eq!(left.len(), 1, "{label}");
            assert_eq!(left[0].message["rejoin_answer"]["min_revision"], floor);
            assert!(w.head(&w.a).await.0 < floor, "{label}");
            assert!(w.lists_b(&w.a).await, "{label}: a is below the floor");

            wait(5).await;
            let admin = if through_a { &w.a } else { &w.d };
            w.join_through(path_on(plane), admin).await;
            wait(130).await;
            w.join_up(&w.a, &w.d);
            for _ in 0..12 {
                wait(60).await;
                assert_eq!(w.role_of_b(&w.a).await, Some(GroupRole::Admin), "{label}");
            }
            assert_eq!(w.role_of_b(&w.b).await, Some(GroupRole::Admin), "{label}");
            assert!(w.entry().await.acknowledged, "{label}");
        }
    }
}

/// Finding 1. The member stays away, so a new round ends in one removal.
#[tokio::test(start_paused = true)]
async fn a_blocked_hold_removes_a_member_that_stays_away_once() {
    for plane in PLANES {
        for silent in [true, false] {
            let label = format!("{plane:?} silent {silent}");
            let (w, leave, log) = behind_another_admin(plane).await;
            if silent {
                silence_b_towards_a(&w);
            }
            w.deliver(&leave, &w.b, &w.a).await;
            wait(100).await;
            assert!(w.lists_b(&w.a).await, "{label}");
            assert_eq!(rounds(&w, &w.a), 1, "{label}");
            let before = w.head(&w.d).await;

            w.show_log(&w.d, log).await;
            wait(120).await;
            assert_eq!(rounds(&w, &w.a), 2, "{label}");
            let fresh = if silent { 0 } else { 2 };
            assert_eq!(w.sent(&w.b, is_left).len(), fresh, "{label}");
            w.assert_removed_once(1, &before).await;
        }
    }
}

/// Finding 1. Every check takes its full 6 s when an admin is offline.
#[tokio::test(start_paused = true)]
async fn one_offline_admin_does_not_use_up_the_time_limit() {
    for plane in PLANES {
        let w = World::new(plane).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        w.rename(&w.a).await;
        silence_b_towards_a(&w);
        w.deliver(&leave, &w.b, &w.a).await;
        wait(15).await;
        assert!(w.lists_b(&w.a).await, "{plane:?}: the check still runs");
        wait(4).await;
        assert!(!w.lists_b(&w.a).await, "{plane:?}");
        assert_eq!(rounds(&w, &w.a), 1);
    }
}

/// Finding 1. The leave passes its age limit while the hold is blocked.
#[tokio::test(start_paused = true)]
async fn a_hold_ends_when_the_leave_is_too_old() {
    let (w, leave, log) = behind_another_admin(Plane::Public).await;
    w.deliver(&leave, &w.b, &w.a).await;
    wait(310).await;
    w.show_log(&w.d, log).await;
    wait(300).await;
    assert_eq!(rounds(&w, &w.a), 1);
    assert!(w.lists_b(&w.a).await);
}

/// Finding 1. Twenty minutes in which each round is blocked after its answer.
#[tokio::test(start_paused = true)]
async fn a_long_hold_gets_every_status_answer() {
    let w = World::new(Plane::Public).await;
    w.set_clock_ahead(&w.b, FAST_CLOCK_S);
    let leave = w.leave().await;
    w.rename(&w.a).await;
    w.sync(&w.a, &w.d).await;
    w.rename_apart(&w.d, &w.a).await;
    let _log = w.hide_log(&w.d).await;
    // `d` is offline for each retry and back in time to block the round.
    let asked = Arc::new(StdMutex::new(w.a.state.rejoin.link.now()));
    let seen = Arc::clone(&asked);
    let clock = Arc::clone(&w.a.state.rejoin.link);
    w.a.state.rejoin.link.deliver_only(move |_, message| {
        if is_status(message) {
            *seen.lock().unwrap() = clock.now();
        }
        true
    });
    w.d.state.rejoin.link.deliver_only(move |_, message| {
        message["message_type"] != "treekem_catchup_response"
            || message.get("rejoin_answer").is_some()
            || asked.lock().unwrap().elapsed() < Duration::from_secs(12)
    });
    w.deliver(&leave, &w.b, &w.a).await;
    wait(20 * 60).await;
    let b = w.b.id();
    let questions = w
        .sent(&w.a, is_status)
        .iter()
        .filter(|sent| sent.to == b)
        .count();
    assert!(questions >= 25, "{questions} questions");
    assert_eq!(w.sent(&w.b, is_left).len(), questions);
    assert!(w.lists_b(&w.a).await);
}

/// The hold's own `left` carries a second leave that fits `a`'s head.
#[tokio::test(start_paused = true)]
async fn a_held_leave_is_settled_by_the_members_later_leave() {
    for plane in PLANES {
        let w = World::new(plane).await;
        let first = w.leave().await;
        w.rename(&w.a).await;
        w.sync(&w.a, &w.d).await;
        w.isolate(&w.a);
        w.join_through(Via::Invite, &w.d).await;
        wait(30).await;
        w.assert_converged(&w.d, GroupRole::Admin).await;
        let second = w.leave().await;
        let epoch = w.info(&w.a).await.unwrap().secret_epoch;

        w.isolate(&w.d);
        w.join_up(&w.a, &w.b);
        w.deliver(&first, &w.b, &w.a).await;
        wait(20).await;
        let own = named_group_metadata_event_commit(&second).unwrap();
        assert_eq!(w.head(&w.a).await.1, own.state_hash, "{plane:?}");
        assert_eq!(w.info(&w.a).await.unwrap().secret_epoch, epoch);

        w.reconnect(&w.d);
        wait(900).await;
        w.assert_unlisted_everywhere().await;
        assert_eq!(w.entry().await.phase, Phase::Left);
    }
}

/// The member asked `d` to remove it while `a` comes back with the first
/// leave still inside its age limit.
#[tokio::test(start_paused = true)]
async fn a_withdrawal_and_a_returning_hold_make_one_removal() {
    for plane in PLANES {
        for ahead_s in [3 * 60, FAST_CLOCK_S] {
            for silent in [true, false] {
                let label = format!("{plane:?} {ahead_s} silent {silent}");
                let w = World::new(plane).await;
                w.set_clock_ahead(&w.b, ahead_s);
                let first = w.leave().await;
                w.rename(&w.a).await;
                w.sync(&w.a, &w.d).await;
                w.isolate(&w.a);
                w.join_through(Via::Invite, &w.d).await;
                wait(10).await;
                w.assert_converged(&w.d, GroupRole::Admin).await;
                w.leave().await;
                let before = w.head(&w.d).await;
                wait(345).await;
                assert!(w.lists_b(&w.d).await, "{label}");

                w.reconnect(&w.a);
                if silent {
                    silence_b_towards_a(&w);
                }
                w.deliver(&first, &w.b, &w.a).await;
                wait(900).await;
                assert_eq!(w.entry().await.phase, Phase::Left, "{label}");
                w.assert_removed_once(1, &before).await;
            }
        }
    }
}

/// An admin that got its role after the leave's parent. The member does not
/// know it, so only another admin can tell it about the rejoin.
#[tokio::test(start_paused = true)]
async fn an_admin_promoted_after_the_leave_learns_from_another_admin() {
    let w = World::new(Plane::Public).await;
    let leave = w.leave().await;
    let digest = digest_of(&leave);
    let ask = || RejoinWant::Status {
        leave_digest: digest.clone(),
    };
    w.ask(&w.m, &w.b, &w.b, ask());
    w.ask(&w.m, &w.d, &w.b, ask());
    wait(5).await;
    let m = w.m.id();
    let answers = |w: &World, node: &Node| {
        w.sent(node, |message| answer(message).is_some())
            .iter()
            .filter(|sent| sent.to == m)
            .count()
    };
    assert_eq!(answers(&w, &w.b), 0, "a plain member gets silence");
    assert_eq!(answers(&w, &w.d), 0, "a plain member gets silence");

    let status = update_member_role(
        State(Arc::clone(&w.a.state)),
        owner(),
        Path((w.group.clone(), w.m.hex())),
        Json(UpdateMemberRoleRequest {
            role: "admin".into(),
        }),
    )
    .await
    .into_response()
    .status();
    assert_eq!(status, StatusCode::OK);
    w.sync(&w.a, &w.d).await;
    w.sync(&w.a, &w.m).await;
    w.join(Via::Open).await;
    wait(60).await;
    w.assert_converged(&w.a, GroupRole::Admin).await;

    // The member's roster is current again, so hide the promotion from it.
    let mut old = w.info(&w.b).await.unwrap();
    old.members_v2.get_mut(&w.m.hex()).unwrap().role = GroupRole::Member;
    w.put(&w.b, old).await;
    let info = w.info(&w.m).await.unwrap();
    let commit = named_group_metadata_event_commit(&leave).unwrap();
    super::start_hold(
        &w.m.state,
        PendingDisplacedSelfLeave {
            group_key: info.mls_group_id.clone(),
            leaver_agent_id: w.b.hex(),
            parent_hash: commit.prev_state_hash.clone().unwrap(),
            displaced_by: w.a.hex(),
            committed_at: commit.committed_at,
            leave_digest: digest,
        },
    );
    wait(60).await;
    assert_eq!(answers(&w, &w.b), 0, "the member does not know this admin");
    assert!(answers(&w, &w.a) > 0);
    assert!(w.lists_b(&w.m).await);
    let held = w.info(&w.m).await.unwrap().member_rejoins;
    assert!(held.contains_key(&w.b.hex()), "the hold stored it");
}

/// One go-ahead at a time, between two whole admins.
#[tokio::test(start_paused = true)]
async fn an_answer_to_one_admin_keeps_the_other_one_waiting() {
    let w = World::new(Plane::Public).await;
    let first = w.leave().await;
    let digest = digest_of(&first);
    w.rename(&w.d).await;
    w.sync(&w.d, &w.a).await;
    w.join_through(Via::Open, &w.d).await;
    wait(30).await;
    w.leave().await;
    wait(355).await;

    // `left` to `a`, then the withdrawal that was due 5 s later at `d`.
    let status = || RejoinWant::Status {
        leave_digest: digest.clone(),
    };
    let a = w.a.id();
    w.b.state
        .rejoin
        .link
        .deliver_only(move |to, message| *to != a || want(message) != Some("withdraw"));
    w.ask(&w.a, &w.b, &w.b, status());
    let left = w.next_sent(&w.b, 0, 2, is_left).await;
    let go = w
        .next_sent(&w.b, 0, 300, |message| answer(message) == Some("go"))
        .await;
    assert_eq!(go.to, w.d.id());
    let first_to_d = w
        .sent(&w.b, |message| want(message) == Some("withdraw"))
        .into_iter()
        .find(|sent| sent.to == w.d.id())
        .unwrap();
    assert!(first_to_d.at - left.at >= Duration::from_secs(120));

    // The reverse: after the `go` to `d`, a question from `a`.
    let seen = w.sent(&w.b, is_left).len();
    w.ask(&w.a, &w.b, &w.b, status());
    wait(60).await;
    assert_eq!(w.sent(&w.b, is_left).len(), seen, "a gets no answer yet");
    tokio::time::sleep_until(go.at + Duration::from_secs(121)).await;
    w.ask(&w.a, &w.b, &w.b, status());
    w.next_sent(&w.b, seen, 5, is_left).await;
}

/// Finding 7: a second `left` with the same round's `query_id` must not
/// overwrite the earlier `left` (and its carried leave) while the round is
/// already checking.
#[tokio::test(start_paused = true)]
async fn a_later_left_in_the_same_hold_round_does_not_overwrite_the_first() {
    let w = World::new(Plane::Gss).await;
    let first = w.leave().await;
    w.rename(&w.a).await;
    w.sync(&w.a, &w.d).await;
    w.isolate(&w.a);
    w.join_through(Via::Invite, &w.d).await;
    wait(30).await;
    w.assert_converged(&w.d, GroupRole::Admin).await;
    let second = w.leave().await;
    let epoch = w.info(&w.a).await.unwrap().secret_epoch;

    // Isolating `d` makes `a`'s catch-up check after the first `left` wait the
    // full 6 s, opening a window for a second `left` with the same `query_id`.
    w.isolate(&w.d);
    w.join_up(&w.a, &w.b);
    w.deliver(&first, &w.b, &w.a).await;
    let first_left = w.next_sent(&w.b, 0, 5, is_left).await;
    assert!(first_left.message["rejoin_answer"]["leave"].is_object());

    wait(1).await;
    let mut second_left = first_left.message.clone();
    second_left["rejoin_answer"]
        .as_object_mut()
        .unwrap()
        .remove("leave");
    w.inject(&w.b, &w.a, second_left).await;

    wait(20).await;
    let own = named_group_metadata_event_commit(&second).unwrap();
    assert_eq!(w.head(&w.a).await.1, own.state_hash);
    assert_eq!(w.info(&w.a).await.unwrap().secret_epoch, epoch);
}

/// Neon part 6 finding 1: once the leaver answers `left` to a hold round,
/// that round's `status` question must close immediately so a stale `rejoined`
/// reply from another admin for the same `query_id` cannot override `left`
/// and cancel the hold.
#[tokio::test(start_paused = true)]
async fn stale_rejoined_reply_after_left_does_not_cancel_hold() {
    let w = World::new(Plane::Public).await;
    let first = w.leave().await;
    w.rename(&w.a).await;
    w.sync(&w.a, &w.d).await;

    // `b` rejoins through `d` so `d` holds `b`'s statement covering `first`,
    // then `b` leaves again so `b` genuinely wants to be removed.
    w.isolate(&w.a);
    w.join_through(Via::Invite, &w.d).await;
    wait(30).await;
    w.assert_converged(&w.d, GroupRole::Admin).await;
    let stale_statement = w
        .info(&w.d)
        .await
        .unwrap()
        .member_rejoins
        .get(&w.b.hex())
        .expect("d holds b's statement")
        .statement
        .clone();
    w.leave().await;

    // Isolate `d` so `a`'s catch-up check after `b`'s `left` takes the full
    // 6 s, then deliver `first` to `a`.
    w.isolate(&w.d);
    w.join_up(&w.a, &w.b);
    w.deliver(&first, &w.b, &w.a).await;
    let left_msg = w.next_sent(&w.b, 0, 5, is_left).await;
    let query_id = left_msg.message["rejoin_answer"]["query_id"]
        .as_str()
        .expect("left carries round query_id")
        .to_string();

    // While `a` is running the post-`left` catch-up check, inject a stale
    // `rejoined` reply from `d` carrying the same round's `query_id`.
    wait(1).await;
    let stale_reply = super::wire::RejoinAnswer {
        query_id: Some(query_id),
        reply: super::wire::RejoinReply::Rejoined {
            statement: Box::new(stale_statement),
        },
    }
    .into_response(&w.group);
    w.inject(&w.d, &w.a, serde_json::to_value(&stale_reply).unwrap())
        .await;

    wait(20).await;
    assert!(
        !w.lists_b(&w.a).await,
        "stale `rejoined` reply from another admin after `left` must not cancel the hold"
    );
    assert!(
        !w.info(&w.a)
            .await
            .unwrap()
            .member_rejoins
            .contains_key(&w.b.hex()),
        "stale `rejoined` reply after `left` must not be stored on a"
    );
}
