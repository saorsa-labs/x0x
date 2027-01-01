#![cfg(test)]
//! Crashes, restarts, refusals, lost results and older binaries, between
//! whole daemon states.

use super::super::*;
use super::departures::{DepartureEntry, Phase};
use super::driver;
use super::link::Sent;
use super::machine::{Ask, Effect, Event};
use super::runtime;
use super::wire::{RejoinAnswer, RejoinReply, RejoinWant};
use super::world::*;
use crate::groups::GroupRole;
use serde_json::Value;

/// `b` holds a seat that comes only from the invite base.
async fn unacknowledged(plane: Plane) -> World {
    let w = World::new(plane).await;
    let link = w.invite().await;
    w.leave().await;
    w.isolate(&w.b);
    let (status, body) = w.use_invite(link).await;
    assert!(status.is_success(), "{status} {body}");
    wait(1).await;
    let entry = w.entry().await;
    assert_eq!((entry.phase, entry.acknowledged), (Phase::Seated, false));
    w
}

/// `b` holds a seat that `a` has confirmed, with the leave's parent as head.
async fn acknowledged(plane: Plane) -> World {
    let w = World::new(plane).await;
    w.leave().await;
    w.join(Via::Invite).await;
    wait(30).await;
    w.assert_converged(&w.a, GroupRole::Admin).await;
    w.isolate(&w.b);
    w
}

/// Every event that drops a seat, other than `DELETE`.
fn seat_drops(entry: &DepartureEntry, admin: &str) -> Vec<(&'static str, Event)> {
    let seq = entry.last_seq;
    let leave_digest = entry.leaves[0].leave_digest.clone();
    let refused = |removal| Event::Refused {
        admin: admin.into(),
        seq,
        removal,
        next_admin: None,
    };
    let admit = |ended_by| Event::GoAhead {
        admin: admin.into(),
        seq,
        ask: Ask::Admit { ended_by },
    };
    let mut events = vec![
        ("refused with an event", refused(true)),
        (
            "ended",
            Event::Ended {
                admin: admin.into(),
                seq,
                leave_digest: leave_digest.clone(),
            },
        ),
        ("admit with a digest", admit(Some(leave_digest))),
    ];
    if !entry.acknowledged {
        events.extend([
            ("typed refusal", Event::JoinRefused { next_admin: None }),
            ("refused without an event", refused(false)),
            ("admit without a digest", admit(None)),
        ]);
    }
    events
}

/// Run `event` on `b` up to the seat drop, as a crash there would.
async fn stop_before_the_drop(w: &World, event: &Event) -> Phase {
    let membership = group_membership_lock(&w.b.state, &w.group).await;
    let _guard = membership.lock().await;
    let mut transition = runtime::begin(&w.b.state, &w.group, event)
        .await
        .unwrap()
        .unwrap();
    let drop = transition
        .run_to(&w.b.state, |effect| {
            matches!(
                effect,
                Effect::DropSeat | Effect::DropGroup | Effect::ApplyLeave { .. }
            )
        })
        .await
        .unwrap();
    assert!(drop.is_some());
    let entry = w.entry().await;
    assert!(entry.pending_drop_head.is_some());
    assert!(w.lists_b(&w.b).await, "the seat is still there");
    entry.phase
}

/// Finding 3. The phase is saved and the seat is not dropped yet.
#[tokio::test(start_paused = true)]
async fn a_restart_finishes_every_interrupted_seat_drop() {
    for plane in PLANES {
        for confirmed in [false, true] {
            let kinds = if confirmed { 3 } else { 6 };
            for kind in 0..kinds {
                let mut w = if confirmed {
                    acknowledged(plane).await
                } else {
                    unacknowledged(plane).await
                };
                let (name, event) = seat_drops(&w.entry().await, &w.a.hex()).remove(kind);
                let label = format!("{plane:?} {name} acknowledged {confirmed}");
                let phase = stop_before_the_drop(&w, &event).await;
                assert_ne!(phase, Phase::Seated, "{label}");

                w.stop_and_open(w.b.id()).await;
                runtime::resume_all(&w.b.state).await;
                wait(3).await;
                let entry = w.entry().await;
                assert_eq!(entry.phase, phase, "{label}");
                assert!(!entry.acknowledged, "{label}");
                assert_eq!(entry.pending_drop_head, None, "{label}");
                assert!(!w.lists_b(&w.b).await, "{label}");
                let kept = w.info(&w.b).await.is_some();
                assert_eq!(kept, phase == Phase::Joining, "{label}");
            }
        }
    }
}

/// Finding 3. `DELETE` saved its phase and never returned.
#[tokio::test(start_paused = true)]
async fn an_interrupted_delete_gives_the_same_seat_back() {
    for plane in PLANES {
        for confirmed in [false, true] {
            let label = format!("{plane:?} acknowledged {confirmed}");
            let mut w = if confirmed {
                acknowledged(plane).await
            } else {
                unacknowledged(plane).await
            };
            let before = w.entry().await;
            let info = w.info(&w.b).await.unwrap();
            let me = w.b.hex();
            let mut next = info.clone();
            next.remove_member(&me, Some(me.clone()));
            let commit = next
                .seal_commit(w.b.state.agent.identity().agent_keypair(), now_millis_u64())
                .unwrap();
            let event = NamedGroupMetadataEvent::MemberRemoved {
                group_id: w.group.clone(),
                revision: next.roster_revision,
                actor: me.clone(),
                agent_id: me,
                treekem_commit_b64: None,
                treekem_epoch: None,
                secret_epoch: None,
                commit: Some(commit),
                target_key_package_b64: None,
            };
            {
                let membership = group_membership_lock(&w.b.state, &w.group).await;
                let _guard = membership.lock().await;
                let kept = super::remember_leave(&w.b.state, &info, &event).await;
                assert!(kept.unwrap().is_some());
            }
            assert_eq!(w.entry().await.phase, Phase::Withdrawing, "{label}");

            w.stop_and_open(w.b.id()).await;
            runtime::resume_all(&w.b.state).await;
            wait(3).await;
            let after = w.entry().await;
            assert_eq!(after.phase, Phase::Seated, "{label}");
            assert_eq!(after.acknowledged, confirmed, "{label}");
            assert_eq!(after.join, before.join, "{label}: join bytes");
            assert!(after.last_seq > before.last_seq, "{label}");
            assert_eq!(after.statement.unwrap().seq, after.last_seq, "{label}");
            assert!(w.lists_b(&w.b).await, "{label}");

            w.reconnect(&w.b);
            wait(120).await;
            assert_eq!(leave_status(&w).await, StatusCode::OK, "{label}");
            wait(1_200).await;
            assert_eq!(w.entry().await.phase, Phase::Left, "{label}");
            w.assert_unlisted_everywhere().await;
        }
    }
}

/// Finding 3. The drop is done, or a later commit gave the seat back.
#[tokio::test(start_paused = true)]
async fn a_finished_or_overtaken_drop_is_not_repeated() {
    for overtaken in [false, true] {
        let mut w = unacknowledged(Plane::Public).await;
        let event = Event::Ended {
            admin: w.a.hex(),
            seq: w.entry().await.last_seq,
            leave_digest: w.entry().await.leaves[0].leave_digest.clone(),
        };
        stop_before_the_drop(&w, &event).await;
        if overtaken {
            w.rename(&w.a).await;
            w.sync(&w.a, &w.b).await;
        } else {
            let mut info = w.info(&w.b).await.unwrap();
            info.members_v2.remove(&w.b.hex());
            w.put(&w.b, info).await;
        }
        w.stop_and_open(w.b.id()).await;
        runtime::resume_all(&w.b.state).await;
        wait(3).await;
        let entry = w.entry().await;
        assert_eq!(entry.pending_drop_head, None);
        assert_eq!(w.lists_b(&w.b).await, overtaken);
        assert_eq!(entry.acknowledged, overtaken);
        let phase = if overtaken {
            Phase::Seated
        } else {
            Phase::Joining
        };
        assert_eq!(entry.phase, phase);
    }
}

/// A restart in each phase that `scenarios` does not cover.
#[tokio::test(start_paused = true)]
async fn a_restart_while_seated_or_left_keeps_the_phase() {
    for plane in PLANES {
        let mut w = unacknowledged(plane).await;
        let seq = w.entry().await.last_seq;
        w.restart(w.b.id()).await;
        wait(60).await;
        assert_eq!(w.entry().await.last_seq, seq);
        w.assert_converged(&w.a, GroupRole::Admin).await;

        // The confirmed seat sends one check at start.
        w.restart(w.b.id()).await;
        wait(10).await;
        let joins = w.sent(&w.b, is_join);
        assert_eq!(joins.len(), 1, "{plane:?}");
        assert_eq!(joins[0].message["rejoin"]["check"], true);
        w.assert_converged(&w.a, GroupRole::Admin).await;

        let mut w = World::new(plane).await;
        w.leave().await;
        w.restart(w.b.id()).await;
        wait(600).await;
        assert_eq!(w.entry().await.phase, Phase::Left);
        assert!(w.sent(&w.b, |_| true).is_empty(), "{plane:?}");
    }
}

/// A refusal from the inviter ends an unconfirmed seat, and the leave keeps
/// its effect. `race_1` is a removal by an admin that never saw the leave.
#[tokio::test(start_paused = true)]
async fn a_typed_refusal_ends_an_unconfirmed_seat() {
    for plane in PLANES {
        for race_1 in [true, false] {
            let label = format!("{plane:?} race 1 {race_1}");
            let w = World::new(plane).await;
            let link = w.invite().await;
            let leave = w.leave().await;
            // An older inviter runs the invite checks without asking first.
            w.a.state.rejoin.link.act_as_old_peer();
            w.isolate(&w.a);
            if race_1 {
                w.rename(&w.a).await;
                w.remove_through(&w.a, &w.b).await;
            } else {
                w.deliver(&leave, &w.b, &w.a).await;
            }
            let mut info = w.info(&w.a).await.unwrap();
            for record in info.issued_invites.values_mut() {
                record.expires_at_secs = 1;
            }
            w.put(&w.a, info).await;
            let (status, body) = w.use_invite(link).await;
            assert!(status.is_success(), "{status} {body}");
            wait(20).await;
            assert!(w.lists_b(&w.b).await, "{label}");
            assert!(!w.entry().await.acknowledged, "{label}");

            w.join_up(&w.a, &w.b);
            wait(120).await;
            assert!(!w.lists_b(&w.b).await, "{label}");
            assert!(w.info(&w.b).await.is_none(), "{label}");
            assert_eq!(w.entry().await.leaves.len(), 1, "{label}: no new leave");

            // `d` still lists the member and learns that it did not return.
            assert!(w.lists_b(&w.d).await, "{label}");
            wait(1_200).await;
            assert!(!w.lists_b(&w.d).await, "{label}");
        }
    }
}

fn refusal(entry: &DepartureEntry, group: &str) -> Value {
    let answer = RejoinAnswer {
        query_id: None,
        reply: RejoinReply::Refused {
            seq: entry.last_seq,
            event: None,
        },
    };
    serde_json::to_value(answer.into_response(group)).unwrap()
}

/// `refused` without an event, before and after an admin confirmed the seat.
#[tokio::test(start_paused = true)]
async fn a_refusal_without_an_event_never_ends_a_confirmed_seat() {
    for plane in PLANES {
        // `a` stored the statement and its answer was lost. It then removed
        // the member and lost the removal event.
        let w = unacknowledged(plane).await;
        w.a.state
            .rejoin
            .link
            .deliver_only(|_, message| answer(message).is_none_or(|kind| kind == "refused"));
        w.reconnect(&w.b);
        wait(20).await;
        let entry = w.entry().await;
        assert!(!entry.acknowledged && entry.phase == Phase::Seated);
        let held = w.info(&w.a).await.unwrap().member_rejoins;
        assert_eq!(held[&w.b.hex()].statement.seq, entry.last_seq);
        w.cut(&w.a, &w.b);
        w.remove_through(&w.a, &w.b).await;
        let _lost = w.hide_log(&w.a).await;
        w.a.state
            .rejoin
            .link
            .deliver_only(|_, message| answer(message) == Some("refused"));
        w.join_up(&w.a, &w.b);
        wait(70).await;
        let refused = w.sent(&w.a, |message| answer(message) == Some("refused"));
        assert!(!refused.is_empty(), "{plane:?}");
        assert!(refused[0].message["rejoin_answer"].get("event").is_none());
        assert!(!w.lists_b(&w.b).await, "{plane:?}");
        assert_eq!(w.entry().await.phase, Phase::Withdrawing);
        assert_eq!(w.entry().await.leaves.len(), 1);

        let mut w = acknowledged(plane).await;
        for restarted in [false, true] {
            if restarted {
                w.stop_and_open(w.b.id()).await;
                runtime::resume_all(&w.b.state).await;
            }
            let message = refusal(&w.entry().await, &w.group);
            w.inject(&w.a, &w.b, message).await;
            wait(2).await;
            let entry = w.entry().await;
            assert!(entry.phase == Phase::Seated && entry.acknowledged);
            assert!(w.lists_b(&w.b).await, "{plane:?} restarted {restarted}");
        }
    }
}

/// An admin's removal ends a confirmed seat, and nobody re-admits the member.
#[tokio::test(start_paused = true)]
async fn an_admins_removal_of_a_seated_member_is_final() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        w.leave().await;
        w.rename(&w.a).await;
        w.sync(&w.a, &w.d).await;
        w.join(path).await;
        wait(30).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        w.cut(&w.a, &w.d);
        w.remove_through(&w.a, &w.b).await;
        wait(5).await;
        let gone = w.sent(&w.a, |message| message["event"] == "member_removed");
        assert!(!gone.is_empty());
        if w.lists_b(&w.b).await {
            w.inject(&w.a, &w.b, gone[0].message.clone()).await;
        }
        assert_eq!(w.entry().await.phase, Phase::Left, "{plane:?} {path:?}");
        assert!(w.info(&w.b).await.is_none());
        let joins = w.sent(&w.b, is_join).len();
        driver::maintain(&w.b.state).await;
        wait(900).await;
        assert_eq!(w.sent(&w.b, is_join).len(), joins, "{plane:?} {path:?}");
        assert!(!w.lists_b(&w.a).await);
        assert_eq!(w.entry().await.phase, Phase::Left);
    }
}

/// A removal from before this attempt is still on its way.
#[tokio::test(start_paused = true)]
async fn an_older_removal_does_not_end_a_running_join() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        w.leave().await;
        w.rename(&w.a).await;
        w.join(path).await;
        wait(30).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        w.cut(&w.a, &w.b);
        assert_eq!(leave_status(&w).await, StatusCode::OK);
        w.remove_through(&w.a, &w.b).await;
        let removal = w.sent(&w.a, |message| {
            message["event"] == "member_removed" && message["agent_id"] == w.b.hex()
        });
        w.join(path).await;
        wait(2).await;
        assert_eq!(w.entry().await.phase, Phase::Joining, "{plane:?} {path:?}");
        for sent in removal {
            w.inject(&w.a, &w.b, sent.message).await;
        }
        assert_eq!(w.entry().await.phase, Phase::Joining, "{plane:?} {path:?}");
        w.join_up(&w.a, &w.b);
        wait(240).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
    }
}

/// The inviter stops right after it committed the add, with and without its
/// catch-up log saved.
#[tokio::test(start_paused = true)]
async fn a_restarted_inviter_serves_the_result_again() {
    for plane in PLANES {
        for log_saved in [true, false] {
            let label = format!("{plane:?} log saved {log_saved}");
            let mut w = World::new(plane).await;
            w.isolate(&w.d);
            let leave = w.leave().await;
            w.deliver(&leave, &w.b, &w.a).await;
            let b = w.b.id();
            w.a.state
                .rejoin
                .link
                .deliver_only(move |to, message| *to != b || want(message).is_some());
            w.join(Via::Invite).await;
            for _ in 0..600 {
                if w.lists_b(&w.a).await {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(w.lists_b(&w.a).await, "{label}");
            w.cut(&w.a, &w.b);
            if !log_saved {
                let _ =
                    tokio::fs::remove_dir_all(w.a._dir.path().join("treekem-catchup-log")).await;
            }
            assert_eq!(w.entry().await.phase, Phase::Joining, "{label}");
            w.restart(w.a.id()).await;
            w.isolate(&w.d);
            wait(240).await;
            w.assert_converged(&w.a, GroupRole::Member).await;
            assert_eq!(w.invites_used().await, 1, "{label}");
        }
    }
}

/// The group key rotated between the add and the resend. The join result
/// comes first, then the new key.
#[tokio::test(start_paused = true)]
async fn a_key_rotated_after_the_add_arrives_after_the_result() {
    let w = World::new(Plane::Gss).await;
    w.isolate(&w.d);
    let leave = w.leave().await;
    w.deliver(&leave, &w.b, &w.a).await;
    let b = w.b.id();
    w.a.state
        .rejoin
        .link
        .deliver_only(move |to, message| *to != b || want(message).is_some());
    w.join(Via::Invite).await;
    wait(20).await;
    assert!(w.lists_b(&w.a).await);
    assert_eq!(w.entry().await.phase, Phase::Joining);
    let epoch = w.info(&w.a).await.unwrap().secret_epoch;
    w.remove_through(&w.a, &w.m).await;
    assert!(w.info(&w.a).await.unwrap().secret_epoch > epoch);

    w.a.state.rejoin.link.deliver_all();
    wait(300).await;
    w.assert_converged(&w.a, GroupRole::Member).await;
}

/// The new key reaches the member before its join result does.
#[tokio::test(start_paused = true)]
async fn a_newer_key_that_comes_first_does_not_block_the_join_result() {
    let w = World::new(Plane::Gss).await;
    w.isolate(&w.d);
    let leave = w.leave().await;
    w.deliver(&leave, &w.b, &w.a).await;
    let b = w.b.id();
    w.a.state
        .rejoin
        .link
        .deliver_only(move |to, message| *to != b || want(message).is_some());
    w.join(Via::Invite).await;
    wait(20).await;
    w.remove_through(&w.a, &w.m).await;
    wait(1).await;
    let epoch = w.info(&w.a).await.unwrap().secret_epoch;
    let mut shares = w.sent(&w.a, |message| {
        message["event"] == "secure_share_delivered" && message["secret_epoch"] == epoch
    });
    shares.retain(|sent| sent.to == b);
    assert!(!shares.is_empty());
    assert_eq!(w.entry().await.phase, Phase::Joining);
    w.inject(&w.a, &w.b, shares[0].message.clone()).await;

    w.a.state.rejoin.link.deliver_all();
    wait(300).await;
    w.assert_converged(&w.a, GroupRole::Member).await;
}

/// `b` is confirmed and can read the group.
async fn holds_key(w: &World) -> bool {
    let entry = w.entry().await;
    runtime::holds_key(&w.b.state, &entry).await && entry.acknowledged
}

/// The join result carries the commits since the invite, so a member can use
/// an invite from before a key change.
#[tokio::test(start_paused = true)]
async fn an_invite_from_before_a_key_change_can_still_seat_the_member() {
    for extra in [0, 10] {
        let w = World::with_extra_members(Plane::Gss, extra).await;
        w.isolate(&w.d);
        let old = w.invite().await;
        let leave = w.leave().await;
        w.deliver(&leave, &w.b, &w.a).await;
        w.remove_through(&w.a, &w.m).await;
        let (status, body) = w.use_invite(old).await;
        assert!(status.is_success(), "{status} {body}");
        wait(300).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
    }
}

/// A large group's invite does not carry the roster, and an admin does not send
/// the roster to a member that it has removed. So the invite works only until
/// the leave has landed there.
#[tokio::test(start_paused = true)]
async fn a_large_group_takes_an_invite_back_only_before_the_leave_lands() {
    for plane in PLANES {
        for landed in [false, true] {
            let label = format!("{plane:?} landed {landed}");
            let w = World::with_extra_members(plane, 25).await;
            w.isolate(&w.d);
            let link = w.invite().await;
            let leave = w.leave().await;
            if landed {
                w.deliver(&leave, &w.b, &w.a).await;
                for link in [link, w.invite().await] {
                    let (status, body) = w.use_invite(link).await;
                    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{label}: {body}");
                }
                assert!(!w.lists_b(&w.a).await, "{label}");
                continue;
            }
            let (status, body) = w.use_invite(link).await;
            assert!(status.is_success(), "{label}: {status} {body}");
            wait(30).await;
            w.assert_converged(&w.a, GroupRole::Admin).await;
            w.deliver(&leave, &w.b, &w.a).await;
            wait(120).await;
            w.assert_converged(&w.a, GroupRole::Member).await;
        }
    }
}

/// Limit 1. The join result cannot reach the member, and the new key alone
/// does not seat it. A fresh invite does, while the first attempt runs and
/// after it gave up.
#[tokio::test(start_paused = true)]
async fn a_fresh_invite_replaces_one_from_before_a_key_change() {
    for extra in [0, 10] {
        for while_joining in [true, false] {
            let label = format!("extra {extra} while joining {while_joining}");
            let w = World::with_extra_members(Plane::Gss, extra).await;
            w.isolate(&w.d);
            let old = w.invite().await;
            let leave = w.leave().await;
            w.deliver(&leave, &w.b, &w.a).await;
            w.remove_through(&w.a, &w.m).await;
            let b = w.b.id();
            w.a.state.rejoin.link.deliver_only(move |to, message| {
                let page = message["message_type"] == "treekem_catchup_response"
                    && answer(message).is_none();
                let removed = answer(message) == Some("removed");
                *to != b || !(page || removed || message["type"] == "result")
            });
            let (status, body) = w.use_invite(old).await;
            assert!(status.is_success(), "{label}: {status} {body}");
            wait(120).await;
            let shares = w.sent(&w.a, |message| message["event"] == "secure_share_delivered");
            assert!(shares.iter().any(|sent| sent.to == b), "{label}");
            assert!(!holds_key(&w).await, "{label}: the old invite is stuck");
            assert_eq!(w.entry().await.phase, Phase::Joining, "{label}");
            if !while_joining {
                wait(540).await;
                assert_eq!(w.entry().await.phase, Phase::Withdrawing, "{label}");
            }
            w.a.state.rejoin.link.deliver_all();
            let fresh = w.invite().await;
            let (status, body) = w.use_invite(fresh).await;
            assert!(status.is_success(), "{label}: {status} {body}");
            wait(300).await;
            assert!(holds_key(&w).await, "{label}");
            w.assert_converged(&w.a, GroupRole::Member).await;
        }
    }
}

/// The member's stub is at its leave. The next admin is one revision lower.
/// A receiver takes a snapshot only from the admin that signed its head.
#[tokio::test(start_paused = true)]
async fn a_lower_snapshot_replaces_a_stub_at_the_leave() {
    let w = World::new(Plane::Public).await;
    w.rename(&w.d).await;
    for node in [&w.a, &w.b, &w.m] {
        w.sync(&w.d, node).await;
    }
    wait(10).await;
    w.cut(&w.a, &w.d);
    let leave = w.leave().await;
    w.join(Via::Open).await;
    wait(130).await;
    w.assert_converged(&w.d, GroupRole::Admin).await;
    assert_eq!(w.head(&w.a).await, w.head(&w.d).await);
    // `a` applies the leave and goes offline before it can admit anyone.
    w.a.state
        .rejoin
        .link
        .deliver_only(|_, message| answer(message) == Some("ended"));
    w.cut(&w.b, &w.d);
    w.deliver(&leave, &w.b, &w.a).await;
    wait(2).await;
    w.isolate(&w.a);
    assert_eq!(w.entry().await.phase, Phase::Joining);
    let stub = w.head(&w.b).await;
    assert!(stub.0 > w.head(&w.d).await.0);
    w.join_up(&w.b, &w.d);
    wait(400).await;
    assert_eq!(w.head(&w.b).await, w.head(&w.d).await);
    w.assert_converged(&w.d, GroupRole::Admin).await;
}

/// An older binary ran in between. It ignores the departure file and drops
/// `member_rejoins`.
#[tokio::test(start_paused = true)]
async fn a_downgrade_and_upgrade_in_each_phase_recovers() {
    for phase in [Phase::Left, Phase::Joining, Phase::Withdrawing] {
        for rejoined in [true, false] {
            let label = format!("{phase:?} rejoined {rejoined}");
            let mut w = World::new(Plane::Public).await;
            w.leave().await;
            w.rename(&w.a).await;
            w.sync(&w.a, &w.d).await;
            w.isolate(&w.b);
            if phase != Phase::Left {
                w.join(Via::Open).await;
            }
            if phase == Phase::Withdrawing {
                assert_eq!(leave_status(&w).await, StatusCode::OK);
            }
            assert_eq!(w.entry().await.phase, phase, "{label}");
            w.stop_and_open(w.b.id()).await;
            if rejoined {
                let mut info = w.info(&w.a).await.unwrap();
                info.member_rejoins.clear();
                info.issued_invites.clear();
                w.put(&w.b, info).await;
            }
            let mut admin = w.info(&w.a).await.unwrap();
            admin.member_rejoins.clear();
            w.put(&w.a, admin).await;
            w.reconnect(&w.b);
            runtime::resume_all(&w.b.state).await;
            wait(1_200).await;
            let entry = w.entry().await;
            if rejoined || phase == Phase::Joining {
                assert!(w.lists_b(&w.b).await && w.lists_b(&w.a).await, "{label}");
                assert_eq!(entry.phase, Phase::Seated, "{label}");
                assert!(entry.acknowledged, "{label}");
            } else {
                assert_eq!(entry.phase, Phase::Left, "{label}");
                assert!(w.info(&w.b).await.is_none(), "{label}");
            }
        }
    }
}

/// An older admin seats the member and answers nothing over W2. A check
/// could undo a removal there, so it gets none.
#[tokio::test(start_paused = true)]
async fn a_check_is_never_sent_to_an_old_admin() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        let leave = w.leave().await;
        w.deliver(&leave, &w.b, &w.a).await;
        w.a.state.rejoin.link.act_as_old_peer();
        w.isolate(&w.d);
        w.join(path).await;
        wait(700).await;
        assert!(w.lists_b(&w.a).await && w.lists_b(&w.b).await);
        let entry = w.entry().await;
        assert!(entry.acknowledged && entry.admins.iter().all(|admin| !admin.answered));
        let joins = w.sent(&w.b, is_join).len();
        driver::maintain(&w.b.state).await;
        wait(120).await;
        assert_eq!(w.sent(&w.b, is_join).len(), joins, "{plane:?} {path:?}");

        // An old peer reads the question as a request for a page. Its cursors
        // must bring back an empty one.
        w.join_up(&w.a, &w.d);
        let to_d = w.d.id();
        let pages_to_d = || {
            let mut pages = w.sent(&w.a, |message| {
                message["message_type"] == "treekem_catchup_response"
            });
            pages.retain(|sent| sent.to == to_d);
            pages
        };
        request_treekem_catchup_page(&w.d.state, &w.group, &w.a.id()).await;
        wait(5).await;
        let events = |sent: &Sent| sent.message["events"].as_array().unwrap().len();
        assert!(
            pages_to_d().iter().any(|sent| events(sent) > 0),
            "{plane:?} {path:?}: a has events that an ordinary request gets"
        );
        let before = pages_to_d().len();
        w.ask(
            &w.d,
            &w.a,
            &w.b,
            RejoinWant::Status {
                leave_digest: entry.leaves[0].leave_digest.clone(),
            },
        );
        wait(5).await;
        let pages = pages_to_d().split_off(before);
        assert_eq!(pages.len(), 1, "{plane:?} {path:?}: the old peer replied");
        assert_eq!(events(&pages[0]), 0, "{plane:?} {path:?}");
        assert!(pages[0].message.get("rejoin_answer").is_none());
    }
}

/// The member is offline when its leave lands, so it misses every `ended`.
#[tokio::test(start_paused = true)]
async fn a_member_that_was_offline_recovers_its_seat_at_the_next_check() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        w.join(path).await;
        wait(660).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        w.isolate(&w.b);
        w.deliver(&leave, &w.b, &w.a).await;
        wait(300).await;
        assert!(!w.lists_b(&w.a).await && w.lists_b(&w.b).await);
        w.join_up(&w.a, &w.b);
        w.join_up(&w.m, &w.b);
        driver::maintain(&w.b.state).await;
        wait(180).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
        let used = usize::from(path == Via::Invite);
        assert_eq!(w.invites_used().await, used, "{plane:?} {path:?}");
    }
}

/// Finding 3 (part a): a stale `MemberAdded` from an earlier seat in
/// `treekem_event_log` must not shadow `rebuild_add` after the current seat's
/// add was lost from the catch-up log.
#[tokio::test(start_paused = true)]
async fn a_stale_earlier_add_in_the_log_does_not_shadow_rebuilding_the_current_add() {
    for plane in PLANES {
        let label = format!("{plane:?}");
        let mut w = World::new(plane).await;
        w.isolate(&w.d);
        // Round 1: leave and rejoin so an earlier `MemberAdded` for `b` sits
        // in `a`'s catch-up log.
        let leave1 = w.leave().await;
        w.deliver(&leave1, &w.b, &w.a).await;
        w.join(Via::Invite).await;
        wait(240).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
        let first_add_rev = w.head(&w.a).await.0;

        // Round 2: leave and rejoin again, dropping the `JoinResult`.
        let leave2 = w.leave().await;
        w.deliver(&leave2, &w.b, &w.a).await;
        let b = w.b.id();
        w.a.state
            .rejoin
            .link
            .deliver_only(move |to, message| *to != b || want(message).is_some());
        w.join(Via::Invite).await;
        for _ in 0..600 {
            if w.lists_b(&w.a).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(w.lists_b(&w.a).await, "{label}");
        let second_add_rev = w.head(&w.a).await.0;
        assert!(second_add_rev > first_add_rev, "{label}");
        w.cut(&w.a, &w.b);
        assert_eq!(w.entry().await.phase, Phase::Joining, "{label}");

        // Restart `a` (ending in-memory staged results and redelivery tasks),
        // then lose only the second add from `a`'s catch-up log while keeping
        // the stale first `MemberAdded` on disk/memory.
        w.stop_and_open(w.a.id()).await;
        {
            let mut logs = w.a.state.treekem_event_log.write().await;
            for queue in logs.values_mut() {
                queue.retain(|event| {
                    named_group_metadata_event_commit(event).map(|c| c.revision)
                        != Some(second_add_rev)
                });
            }
        }
        let has_earlier_add = {
            let logs = w.a.state.treekem_event_log.read().await;
            logs.values().flatten().any(|event| {
                matches!(
                    event,
                    NamedGroupMetadataEvent::MemberAdded { agent_id, commit: Some(c), .. }
                        if agent_id == &w.b.hex() && c.revision == first_add_rev
                )
            })
        };
        assert!(has_earlier_add, "{label}: earlier add remains in log");

        w.join_up(&w.a, &w.b);
        wait(240).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
    }
}

/// Finding 3 (part b): if the current seat's `MemberAdded` was lost from the
/// catch-up log and the head has already moved past it, an earlier seat's
/// `MemberAdded` must not be re-staged.
#[tokio::test(start_paused = true)]
async fn a_stale_earlier_add_is_not_restaged_when_current_add_is_lost_and_head_moved_on() {
    let mut w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    let leave1 = w.leave().await;
    w.deliver(&leave1, &w.b, &w.a).await;
    w.join(Via::Invite).await;
    wait(240).await;
    w.assert_converged(&w.a, GroupRole::Member).await;
    let first_add_rev = w.head(&w.a).await.0;

    let leave2 = w.leave().await;
    w.deliver(&leave2, &w.b, &w.a).await;
    let b = w.b.id();
    w.a.state
        .rejoin
        .link
        .deliver_only(move |to, message| *to != b || want(message).is_some());
    w.join(Via::Invite).await;
    for _ in 0..600 {
        if w.lists_b(&w.a).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(w.lists_b(&w.a).await);
    let second_add_rev = w.head(&w.a).await.0;
    assert!(second_add_rev > first_add_rev);
    w.cut(&w.a, &w.b);
    // Advance `a`'s head past the second add so `rebuild_add` cannot rebuild it,
    // then restart `a` so no in-memory redelivery or staged result remains.
    w.rename(&w.a).await;
    assert!(w.head(&w.a).await.0 > second_add_rev);
    w.stop_and_open(w.a.id()).await;
    {
        let mut logs = w.a.state.treekem_event_log.write().await;
        for queue in logs.values_mut() {
            queue.retain(|event| {
                named_group_metadata_event_commit(event).map(|c| c.revision) != Some(second_add_rev)
            });
        }
    }
    let has_earlier_add = {
        let logs = w.a.state.treekem_event_log.read().await;
        logs.values().flatten().any(|event| {
            matches!(
                event,
                NamedGroupMetadataEvent::MemberAdded { agent_id, commit: Some(c), .. }
                    if agent_id == &w.b.hex() && c.revision == first_add_rev
            )
        })
    };
    assert!(has_earlier_add, "earlier add remains in log");

    w.join_up(&w.a, &w.b);
    wait(90).await;
    assert!(
        !w.sent(&w.a, |m| answer(m) == Some("stored")).is_empty(),
        "a received b's rejoin resend"
    );
    assert!(
        w.a.state
            .pending_join_results
            .read()
            .await
            .get(&join_result_key(&w.group, &w.b.hex()))
            .is_none(),
        "stale earlier add must not be staged"
    );
}

/// Finding 4 (part a): retrying with a different invite while the same commit
/// is already staged updates `attempt_id` and clears any refusal staged for
/// the new attempt.
#[tokio::test(start_paused = true)]
async fn restaging_for_a_new_invite_attempt_updates_attempt_id_and_clears_its_refusal() {
    let w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    let leave = w.leave().await;
    w.deliver(&leave, &w.b, &w.a).await;
    let b = w.b.id();
    w.a.state
        .rejoin
        .link
        .deliver_only(move |to, message| *to != b || want(message).is_some());
    let link1 = w.invite().await;
    // Mint `link2` while `b` is still absent on `a`, so `link2`'s base does
    // not seat `b` and retrying with `link2` sends `needs: seat`.
    let link2 = w.invite().await;
    let (status, body) = w.use_invite(link1).await;
    assert!(status.is_success(), "{status} {body}");
    for _ in 0..600 {
        if w.lists_b(&w.a).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(w.lists_b(&w.a).await);
    w.cut(&w.a, &w.b);
    assert_eq!(w.entry().await.phase, Phase::Joining);
    let key = join_result_key(&w.group, &w.b.hex());
    let attempt1 =
        w.a.state
            .pending_join_results
            .read()
            .await
            .get(&key)
            .and_then(|pending| pending.attempt_id.clone());
    assert!(attempt1.is_some());

    // Submit the second invite while `b` is still `joining`.
    let (status, body) = w.use_invite(link2).await;
    assert!(status.is_success(), "{status} {body}");
    let (attempt2, event2) = {
        let attempts = w.b.state.pending_join_attempts.lock().unwrap();
        let entry = attempts.get(&key).unwrap();
        (
            entry.attempt_id.clone(),
            entry.stored_resend.as_ref().unwrap().event.clone(),
        )
    };
    assert_ne!(attempt1.as_deref(), Some(attempt2.as_str()));

    // Stage a refusal for `attempt2` on `a`; re-staging for `attempt2` must
    // clear it and bind the staged result to `attempt2`.
    stage_join_refusal(
        &w.a.state,
        &w.group,
        &w.b.hex(),
        &event2,
        JoinRefusalReason::InviteExpired,
    )
    .await;
    let refusal_key = join_refusal_refusal_key(&w.group, &w.b.hex(), &attempt2);
    assert!(w
        .a
        .state
        .pending_join_refusals
        .lock()
        .unwrap()
        .contains_key(&refusal_key));

    w.a.state.rejoin.link.deliver_all();
    w.join_up(&w.a, &w.b);
    wait(90).await;
    let staged_attempt =
        w.a.state
            .pending_join_results
            .read()
            .await
            .get(&key)
            .and_then(|pending| pending.attempt_id.clone());
    assert_eq!(staged_attempt.as_deref(), Some(attempt2.as_str()));
    assert!(!w
        .a
        .state
        .pending_join_refusals
        .lock()
        .unwrap()
        .contains_key(&refusal_key));
}

/// Finding 4 (part b): a typed refusal must not advance the rejoin departure
/// state or drop the group when `finalize_join_attempt_with_reason` is not
/// applicable (existing terminal outcome) or when the refusal's `attempt_id`
/// does not match the departure entry's current attempt.
#[tokio::test(start_paused = true)]
async fn a_typed_refusal_only_advances_rejoin_for_owning_accepted_attempt() {
    for mismatch_entry in [false, true] {
        let label = format!("mismatch_entry {mismatch_entry}");
        let w = unacknowledged(Plane::Public).await;
        let key = join_result_key(&w.group, &w.b.hex());
        let (attempt_id, local_group_key, event) = {
            let attempts = w.b.state.pending_join_attempts.lock().unwrap();
            let entry = attempts.get(&key).unwrap();
            (
                entry.attempt_id.clone(),
                entry.local_group_key.clone(),
                entry.stored_resend.as_ref().unwrap().event.clone(),
            )
        };
        stage_join_refusal(
            &w.a.state,
            &w.group,
            &w.b.hex(),
            &event,
            JoinRefusalReason::InviteExpired,
        )
        .await;
        let lock_arc = group_membership_lock(&w.a.state, &w.group).await;
        let raw = serve_staged_join_refusal(
            &w.a.state,
            &w.group,
            &w.b.hex(),
            &attempt_id,
            lock_arc.lock().await,
        )
        .await
        .unwrap();
        let msg: JoinResultMessage = serde_json::from_slice(&raw).unwrap();

        if mismatch_entry {
            // Point the departure entry's saved join at a different attempt.
            let mut entry = w.entry().await;
            let mut other_event = event.clone();
            if let NamedGroupMetadataEvent::MemberJoined {
                ref mut invite_secret,
                ..
            } = other_event
            {
                invite_secret.push_str("-other");
            }
            assert_ne!(
                member_joined_event_attempt_id(&other_event).as_deref(),
                Some(attempt_id.as_str())
            );
            entry.join.as_mut().unwrap().message = serde_json::to_string(&other_event).unwrap();
            w.b.state.rejoin.save(&entry).await.unwrap();
        } else {
            // Record an existing terminal outcome so finalize returns
            // `NotApplicable`.
            record_last_join_outcome(
                &w.b.state,
                &local_group_key,
                LastJoinOutcome {
                    outcome: "timed_out",
                    reason: Some("no_admission_result"),
                    rejected_reason: None,
                    finished_at_ms: w.b.state.rejoin.clock().wall_ms,
                },
            );
        }

        handle_join_result_message(&w.b.state, &w.a.id(), true, msg).await;
        wait(2).await;
        assert_eq!(w.entry().await.phase, Phase::Seated, "{label}");
        assert!(w.lists_b(&w.b).await, "{label}: seat must not be dropped");
    }
}

/// Finding 5: an invite rejoin with no local record must neither send the
/// invite join nor answer `go_ahead: admit`.
#[tokio::test(start_paused = true)]
async fn an_invite_join_with_no_local_record_does_not_answer_go_or_send_join() {
    let mut w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    let leave = w.leave().await;
    w.deliver(&leave, &w.b, &w.a).await;
    w.isolate(&w.b);
    let link = w.invite().await;
    let (status, body) = w.use_invite(link).await;
    assert!(status.is_success(), "{status} {body}");
    wait(1).await;
    let mut entry = w.entry().await;
    assert_eq!(entry.phase, Phase::Joining);
    // Record `a` as addressed so `go_ahead` would otherwise match `entry`.
    entry.addressed = Some(w.a.hex());
    let seq = entry.last_seq;
    let leave_digest = entry.leaves[0].leave_digest.clone();
    w.b.state.rejoin.save(&entry).await.unwrap();

    // Remove the local stub (simulating an interrupted stub save or downgrade).
    persist_named_groups_mutation(&w.b.state, |groups| groups.remove(&w.group).is_some())
        .await
        .unwrap();
    assert!(w.info(&w.b).await.is_none());

    w.stop_and_open(w.b.id()).await;
    w.reconnect(&w.b);
    w.lose_leaves();
    runtime::resume_all(&w.b.state).await;
    wait(10).await;
    assert!(
        w.sent(&w.b, is_join).is_empty(),
        "must not send invite join without a local stub"
    );

    for ended_by in [None, Some(leave_digest)] {
        w.ask(
            &w.a,
            &w.b,
            &w.b,
            RejoinWant::GoAhead {
                action: super::wire::GoAheadAction::Admit,
                seq,
                leave_digest: ended_by,
            },
        );
    }
    wait(5).await;
    assert!(
        w.sent(&w.b, |m| answer(m) == Some("go")).is_empty(),
        "must not answer go without a local stub"
    );
    assert!(w.entry().await.last_go.is_none());
}

/// Finding 6: if saving the stub or base-seated record fails during an invite
/// rejoin, the departure record is rolled back and not left in `joining` or
/// unacknowledged `seated`.
#[tokio::test(start_paused = true)]
async fn a_failed_stub_save_rolls_back_the_departure_entry() {
    for base_seats in [false, true] {
        for fault in [SaveFault::Error, SaveFault::ReplacedNotDurable] {
            let label = format!("base_seats {base_seats} fault {fault:?}");
            let w = World::new(Plane::Public).await;
            w.isolate(&w.d);
            let link = if base_seats {
                let link = w.invite().await;
                w.leave().await;
                link
            } else {
                let leave = w.leave().await;
                w.deliver(&leave, &w.b, &w.a).await;
                w.invite().await
            };
            let before = w.entry().await;
            assert_eq!(before.phase, Phase::Left, "{label}");
            assert!(before.join.is_none(), "{label}");

            w.b.state
                .named_groups_save_fault
                .store(fault as u8, Ordering::SeqCst);
            let (status, _body) = w.use_invite(link).await;
            w.b.state.named_groups_save_fault.store(0, Ordering::SeqCst);

            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{label}");
            let after = w.entry().await;
            assert_eq!(after.phase, Phase::Left, "{label}");
            assert_eq!(after.last_seq, before.last_seq, "{label}");
            assert!(after.join.is_none(), "{label}");
            assert!(after.statement.is_none(), "{label}");
            assert!(!w.b.state.rejoin.has_attempt(&w.group), "{label}");
            assert!(w.info(&w.b).await.is_none(), "{label}");
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum PostGateMutation {
    Ban,
    Withdraw,
    ForkQuarantine,
}

fn apply_post_gate_mutation(
    info: &mut crate::groups::GroupInfo,
    member_hex: &str,
    actor_hex: &str,
    mutation: PostGateMutation,
) {
    match mutation {
        PostGateMutation::Ban => {
            info.ban_member(member_hex, Some(actor_hex.to_string()));
        }
        PostGateMutation::Withdraw => {
            info.withdrawn = true;
        }
        PostGateMutation::ForkQuarantine => {
            info.fork_quarantine = Some(crate::groups::ForkQuarantine {
                revision: info.state_revision,
                state_hash: info.state_hash.clone(),
                committed_by: actor_hex.to_string(),
                observed_at_ms: 1_726_000_000_000,
                snapshot: crate::groups::ForkSnapshot {
                    terminal_commit: info.terminal_commit_header(),
                    conflicting_commit: info.terminal_commit_header(),
                    classification: None,
                },
                no_anchor: true,
            });
        }
    }
}

/// Helium part 3: after `rejoin::gate_join` returns on `handle_open_join_request`,
/// ban, withdrawal and fork quarantine on the freshly read record must prevent
/// sealing.
#[tokio::test(start_paused = true)]
async fn open_join_rechecks_ban_withdrawal_and_quarantine_after_gate_join() {
    for mutation in [
        PostGateMutation::Ban,
        PostGateMutation::Withdraw,
        PostGateMutation::ForkQuarantine,
    ] {
        let w = World::new(Plane::Public).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        w.deliver(&leave, &w.b, &w.a).await;
        let head_before = w.head(&w.a).await;
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fired_hook = Arc::clone(&fired);
        let b_hex = w.b.hex();
        let a_hex = w.a.hex();
        w.a.state.rejoin.on_next_gate_join_ordinary(move |live| {
            fired_hook.store(true, Ordering::SeqCst);
            apply_post_gate_mutation(live, &b_hex, &a_hex, mutation);
        });

        w.join(Via::Open).await;
        wait(30).await;

        assert!(
            fired.load(Ordering::SeqCst),
            "{mutation:?}: gate_join hook must have run on the permitted open-join"
        );
        assert!(
            !w.lists_b(&w.a).await,
            "{mutation:?}: open-join must refuse to seal after post-gate state change"
        );
        assert_eq!(
            w.head(&w.a).await,
            head_before,
            "{mutation:?}: open-join must not advance the head"
        );
        let info = w.info(&w.a).await.unwrap();
        match mutation {
            PostGateMutation::Ban => assert!(info.is_banned(&w.b.hex())),
            PostGateMutation::Withdraw => assert!(info.withdrawn),
            PostGateMutation::ForkQuarantine => assert!(info.is_fork_quarantined()),
        }
    }
}

/// Helium part 3: after `rejoin::gate_join` returns on `MemberJoined` (`!listed`),
/// the freshly read record must be re-checked for ban, withdrawal and fork
/// quarantine before consuming the invite or sealing.
#[tokio::test(start_paused = true)]
async fn member_joined_unlisted_rechecks_ban_withdrawal_and_quarantine_after_gate_join() {
    for plane in [Plane::Public, Plane::Gss] {
        for mutation in [
            PostGateMutation::Ban,
            PostGateMutation::Withdraw,
            PostGateMutation::ForkQuarantine,
        ] {
            let label = format!("{plane:?} {mutation:?}");
            let w = World::new(plane).await;
            w.isolate(&w.d);
            let leave = w.leave().await;
            w.deliver(&leave, &w.b, &w.a).await;
            let head_before = w.head(&w.a).await;
            let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let fired_hook = Arc::clone(&fired);
            let b_hex = w.b.hex();
            let a_hex = w.a.hex();
            w.a.state.rejoin.on_next_gate_join_ordinary(move |live| {
                fired_hook.store(true, Ordering::SeqCst);
                apply_post_gate_mutation(live, &b_hex, &a_hex, mutation);
            });

            w.join(Via::Invite).await;
            wait(30).await;

            assert!(
                fired.load(Ordering::SeqCst),
                "{label}: gate_join hook must have run on the permitted MemberJoined"
            );
            assert!(
                !w.lists_b(&w.a).await,
                "{label}: MemberJoined must refuse to seal after post-gate state change"
            );
            assert_eq!(
                w.head(&w.a).await,
                head_before,
                "{label}: MemberJoined must not advance the head"
            );
            assert_eq!(
                w.invites_used().await,
                0,
                "{label}: refused MemberJoined must not consume the invite"
            );
            let info = w.info(&w.a).await.unwrap();
            match mutation {
                PostGateMutation::Ban => assert!(info.is_banned(&w.b.hex()), "{label}"),
                PostGateMutation::Withdraw => assert!(info.withdrawn, "{label}"),
                PostGateMutation::ForkQuarantine => assert!(info.is_fork_quarantined(), "{label}"),
            }
        }
    }
}

/// Helium part 9: an add from an admin not tracked in `entry.admins` applies
/// the leave it extends without marking that admin answered (an add is not a
/// W2 answer, so hourly checks must never go to it).
#[tokio::test(start_paused = true)]
async fn an_add_from_an_untracked_admin_applies_the_leave_without_marking_it_answered() {
    for start_acknowledged in [false, true] {
        let label = format!("start_acknowledged {start_acknowledged}");
        let w = World::new(Plane::Public).await;
        let leave = if start_acknowledged {
            let leave = w.leave().await;
            w.join(Via::Invite).await;
            wait(30).await;
            w.assert_converged(&w.a, GroupRole::Admin).await;
            w.isolate(&w.b);
            leave
        } else {
            let link = w.invite().await;
            let leave = w.leave().await;
            w.isolate(&w.b);
            let (status, body) = w.use_invite(link).await;
            assert!(status.is_success(), "{label}: {status} {body}");
            wait(1).await;
            leave
        };
        let before = w.entry().await;
        assert!(
            before.admin(&w.d.hex()).is_none(),
            "{label}: d must not be in entry.admins before the add"
        );

        // Untracked admin `d` applies `b`'s leave and seals a `MemberAdded`
        // extending that leave.
        w.deliver(&leave, &w.b, &w.d).await;
        assert!(!w.lists_b(&w.d).await, "{label}");
        handle_open_join_request(
            Arc::clone(&w.d.state),
            w.b.id(),
            w.group.clone(),
            None,
            None,
        )
        .await;
        assert!(w.lists_b(&w.d).await, "{label}: d sealed the add");
        let d_head = w.head(&w.d).await;
        let add_event = {
            let logs = w.d.state.treekem_event_log.read().await;
            logs.get(&w.group)
                .into_iter()
                .flatten()
                .find(|event| {
                    matches!(
                        event,
                        NamedGroupMetadataEvent::MemberAdded {
                            agent_id,
                            actor,
                            commit: Some(c),
                            ..
                        } if agent_id == &w.b.hex()
                            && actor == &w.d.hex()
                            && c.state_hash == d_head.1
                    )
                })
                .cloned()
                .expect("d logged its MemberAdded")
        };

        Box::pin(apply_named_group_metadata_event_inner(
            &w.b.state,
            add_event,
            w.d.id(),
            true,
            false,
            None,
        ))
        .await;

        assert_eq!(
            w.head(&w.b).await,
            d_head,
            "{label}: b must apply its own leave and adopt d's add"
        );
        assert!(w.lists_b(&w.b).await, "{label}");
        let after = w.entry().await;
        assert_eq!(
            (after.phase, after.acknowledged),
            (Phase::Seated, true),
            "{label}"
        );
        assert!(
            after.admin(&w.d.hex()).is_none_or(|admin| !admin.answered),
            "{label}: add from untracked admin must not mark it answered"
        );
        assert_eq!(
            after.admin(&w.a.hex()).map(|admin| admin.answered),
            before.admin(&w.a.hex()).map(|admin| admin.answered),
            "{label}: tracked admin's answered flag must stay unchanged"
        );

        // Hourly maintenance must not send checks to untracked admin `d`.
        w.join_up(&w.b, &w.d);
        let d_id = w.d.id();
        let before_to_d = w
            .sent(&w.b, is_join)
            .into_iter()
            .filter(|sent| sent.to == d_id)
            .count();
        driver::maintain(&w.b.state).await;
        wait(120).await;
        let after_to_d = w
            .sent(&w.b, is_join)
            .into_iter()
            .filter(|sent| sent.to == d_id)
            .count();
        assert_eq!(
            after_to_d, before_to_d,
            "{label}: no check may go to an admin that never answered over W2"
        );
    }
}

/// Helium part 4 finding 1: a non-replacing leave save failure must roll back
/// `group-departures.json` (and keep any pending join attempt) while
/// `ReplacedNotDurable` keeps the departure entry because the removed row is live.
#[tokio::test(start_paused = true)]
async fn a_failed_leave_save_rolls_back_the_departure_entry() {
    // (a) First leave (no prior departure entry), non-replacing failure.
    for fault in [SaveFault::NotReplaced, SaveFault::Error] {
        let w = World::new(Plane::Public).await;
        assert!(w.b.state.rejoin.entry(&w.group).await.is_none());
        let _fault = set_save_fault(&w.b.state, fault);
        assert_eq!(leave_status(&w).await, StatusCode::SERVICE_UNAVAILABLE);
        drop(_fault);
        assert!(
            w.b.state.rejoin.entry(&w.group).await.is_none(),
            "{fault:?}: uncommitted first leave must be rolled back"
        );
        assert!(w.lists_b(&w.b).await, "{fault:?}: seat still active");
    }

    // (b) Existing `Seated` unacknowledged entry with a live pending join
    // attempt: non-replacing failure rolls back phase, leaves and seq and keeps
    // the pending join attempt intact.
    {
        let w = unacknowledged(Plane::Public).await;
        let before = w.entry().await;
        let attempt_key = join_result_key(&w.group, &w.b.hex());
        assert!(w
            .b
            .state
            .pending_join_attempts
            .lock()
            .unwrap()
            .contains_key(&attempt_key));

        let _fault = set_save_fault(&w.b.state, SaveFault::NotReplaced);
        assert_eq!(leave_status(&w).await, StatusCode::SERVICE_UNAVAILABLE);
        drop(_fault);

        let after = w.entry().await;
        assert_eq!(after.phase, Phase::Seated);
        assert_eq!(after.acknowledged, before.acknowledged);
        assert_eq!(after.last_seq, before.last_seq);
        assert_eq!(after.leaves.len(), before.leaves.len());
        assert!(w.b.state.rejoin.has_attempt(&w.group));
        assert!(
            w.b.state
                .pending_join_attempts
                .lock()
                .unwrap()
                .contains_key(&attempt_key),
            "pending join attempt must survive a non-replacing leave save failure"
        );
        assert!(w.lists_b(&w.b).await);
    }

    // (c) `ReplacedNotDurable`: the `Row::Removed` record is live and renamed
    // on disk, so the departure entry must stay in `Withdrawing`.
    {
        let w = unacknowledged(Plane::Public).await;
        let _fault = set_save_fault(&w.b.state, SaveFault::ReplacedNotDurable);
        assert_eq!(leave_status(&w).await, StatusCode::SERVICE_UNAVAILABLE);
        drop(_fault);
        assert_eq!(w.entry().await.phase, Phase::Withdrawing);
        assert!(!w.lists_b(&w.b).await);
    }
}

/// Helium part 4 finding 2: when replacing an earlier `Joining` attempt's stub
/// fails to persist durably, both the previous stub and the previous departure
/// attempt must be restored.
#[tokio::test(start_paused = true)]
async fn a_failed_stub_replacement_restores_the_previous_stub() {
    for base_seats in [false, true] {
        for fault in [
            SaveFault::SkipOneThenReplacedNotDurableAfterWrite,
            SaveFault::SkipOneThenOneShotError,
        ] {
            let label = format!("base_seats {base_seats} fault {fault:?}");
            let w = World::new(Plane::Public).await;
            w.isolate(&w.d);
            let link_base = if base_seats {
                Some(w.invite().await)
            } else {
                None
            };
            let leave = w.leave().await;
            w.deliver(&leave, &w.b, &w.a).await;
            let link1 = w.invite().await;
            let link2 = match link_base {
                Some(link) => link,
                None => w.invite().await,
            };

            // Start invite 1 while `a` is offline so `b` stays in `Joining`
            // with stub1 on disk.
            w.isolate(&w.b);
            let (status, body) = w.use_invite(link1).await;
            assert!(status.is_success(), "{label}: {status} {body}");
            let before_entry = w.entry().await;
            let before_stub = w.info(&w.b).await.expect("stub1 present");
            assert_eq!(before_entry.phase, Phase::Joining, "{label}");

            let _fault = set_save_fault(&w.b.state, fault);
            let (status2, _body2) = w.use_invite(link2).await;
            drop(_fault);

            assert_eq!(status2, StatusCode::SERVICE_UNAVAILABLE, "{label}");
            assert_eq!(
                w.info(&w.b).await,
                Some(before_stub),
                "{label}: previous stub must be restored"
            );
            let after_entry = w.entry().await;
            assert_eq!(after_entry.phase, Phase::Joining, "{label}");
            assert_eq!(after_entry.last_seq, before_entry.last_seq, "{label}");
            assert_eq!(after_entry.join, before_entry.join, "{label}");
            let attempt_key = join_result_key(&w.group, &w.b.hex());
            assert!(
                w.b.state
                    .pending_join_attempts
                    .lock()
                    .unwrap()
                    .contains_key(&attempt_key),
                "{label}: previous attempt must be registered again"
            );
        }
    }
}

/// Helium part 11 finding 2 / Neon part 11 finding 1: a `refused` carrying a
/// historical removal commit at or below `last_seat_revision` must be rejected
/// even while `Joining` with no local `GroupInfo` record.
#[tokio::test(start_paused = true)]
async fn a_stale_historical_removal_below_last_seat_revision_is_rejected() {
    let w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    w.isolate(&w.b);
    // Capture a valid admin removal of `b` at an early revision (rev 2).
    w.remove_through(&w.a, &w.b).await;
    let early_rev = w.head(&w.a).await.0;
    let early_removal = {
        let logs = w.a.state.treekem_event_log.read().await;
        logs.get(&w.group)
            .into_iter()
            .flatten()
            .find(|event| {
                matches!(
                    event,
                    NamedGroupMetadataEvent::MemberRemoved {
                        agent_id,
                        commit: Some(c),
                        ..
                    } if agent_id == &w.b.hex() && c.revision == early_rev
                )
            })
            .cloned()
            .expect("logged early removal")
    };

    // Put `b` into `Joining` on an open join (`info` is `None`) with
    // `last_seat_revision` strictly above `early_rev`.
    let _leave = w.leave().await;
    let (status, body) = w.open_join(&w.a).await;
    assert!(status.is_success(), "{status} {body}");
    wait(1).await;
    assert!(
        w.info(&w.b).await.is_none(),
        "open join has no local record"
    );
    let mut entry = w.entry().await;
    assert_eq!(entry.phase, Phase::Joining);
    entry.last_seat_revision = early_rev + 5;
    w.b.state.rejoin.save(&entry).await.unwrap();
    let seq = entry.last_seq;

    // Deliver `Refused` carrying the stale rev 2 removal from addressed admin `a`.
    // `b` must NOT treat it as a valid removal (must NOT enter `Left`); instead
    // it treats it as an event-less refusal and advances to `d` or `Withdrawing`.
    let answer = RejoinAnswer {
        query_id: None,
        reply: RejoinReply::Refused {
            seq,
            event: Some(Box::new(early_removal)),
        },
    };
    super::receive_answer(&w.b.state, &w.a.id(), &w.group, answer).await;
    let after = w.entry().await;
    assert_ne!(
        after.phase,
        Phase::Left,
        "stale removal below last_seat_revision must not end the attempt in Left"
    );
}

/// Neon part 4: (a) an active-member open-join rejoin must never fall through
/// to sealing if the member is removed concurrently during `gate_join`;
/// (b) on a permitted `AllowSeal` rejoin, `admission_may_seal` must re-verify
/// the Section 3 table and `highest_withdraw_seq` on the freshly re-read `info`.
#[tokio::test(start_paused = true)]
async fn open_join_active_rejoin_never_falls_through_to_seal_and_rechecks_table() {
    // (a) Active-member open-join with `rejoin` (`check: true`, `needs: Seat`):
    // member removed concurrently during `gate_join` must NOT fall through to seal.
    {
        let w = World::new(Plane::Public).await;
        w.isolate(&w.d);
        w.leave().await;
        w.join(Via::Open).await;
        wait(30).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        let statement = w.entry().await.statement.unwrap();
        let b_hex = w.b.hex();
        let a_hex = w.a.hex();

        w.a.state.rejoin.on_next_gate_join_ordinary(move |live| {
            live.remove_member(&b_hex, Some(a_hex));
        });
        let rejoin = super::wire::JoinRejoin {
            statement,
            check: true,
            needs: Some(super::wire::RejoinNeeds::Seat),
        };
        handle_open_join_request(
            Arc::clone(&w.a.state),
            w.b.id(),
            w.group.clone(),
            None,
            Some(Box::new(rejoin)),
        )
        .await;
        assert!(
            !w.lists_b(&w.a).await,
            "active-member rejoin must never fall through to sealing an unapproved add"
        );
    }

    // (b) Permitted `AllowSeal` open-join: if a same-`seq` statement + uncovered
    // removal appears on the freshly re-read `info` after `gate_join`,
    // `admission_may_seal` must re-check the Section 3 table and refuse to seal.
    {
        let w = World::new(Plane::Public).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        w.deliver(&leave, &w.b, &w.a).await;
        assert!(!w.lists_b(&w.a).await);

        let b_hex = w.b.hex();
        let a_kp_bytes = w.a.state.agent.identity().agent_keypair().to_bytes();
        let b_kp_bytes = w.b.state.agent.identity().agent_keypair().to_bytes();
        let group_id = w.group.clone();
        w.a.state.rejoin.on_next_gate_join_ordinary(move |live| {
            // Re-add and deliberately remove `b` with an admin commit so the
            // ending commit is no longer covered, and store a high-seq statement.
            let a_kp =
                crate::identity::AgentKeypair::from_bytes(&a_kp_bytes.0, &a_kp_bytes.1).unwrap();
            let b_kp =
                crate::identity::AgentKeypair::from_bytes(&b_kp_bytes.0, &b_kp_bytes.1).unwrap();
            let now = live.updated_at.saturating_add(10);
            live.add_member(b_hex.clone(), GroupRole::Member, None, None);
            live.seal_commit(&a_kp, now).unwrap();
            let high_stmt = crate::groups::rejoin::RejoinStatementV1::sign(
                group_id,
                u64::MAX - 1,
                vec![crate::groups::rejoin::LeaveRef {
                    leave_digest: "ab".repeat(32),
                    leave_revision: 1,
                }],
                &b_kp,
            )
            .unwrap();
            assert!(live.store_member_rejoin(&high_stmt, now + 1).is_held());
            live.remove_member(&b_hex, None);
            live.seal_commit(&a_kp, now + 2).unwrap();
        });
        w.join(Via::Open).await;
        wait(30).await;
        assert!(
            !w.lists_b(&w.a).await,
            "admission_may_seal must re-check Section 3 table on refreshed info before sealing"
        );
    }
}

/// Neon part 11 finding 2: `apply_leave_named_by_add` must reject commits for
/// a different `group_id` or from an unauthorized actor.
#[tokio::test(start_paused = true)]
async fn apply_leave_named_by_add_rejects_mismatched_group_id_and_unauthorized_actor() {
    let w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    let leave = w.leave().await;
    w.join(Via::Open).await;
    wait(30).await;
    w.assert_converged(&w.a, GroupRole::Admin).await;
    let before = w.head(&w.b).await;

    let leave_commit = match &leave {
        NamedGroupMetadataEvent::MemberRemoved {
            commit: Some(c), ..
        } => c.clone(),
        _ => panic!("expected MemberRemoved with commit"),
    };

    // Build a structurally valid commit signed by admin `d` referencing
    // `leave_commit` as its parent, but for a different `group_id`.
    let mut wrong_group_info = w.info(&w.b).await.unwrap();
    wrong_group_info.state_revision = leave_commit.revision;
    wrong_group_info.state_hash = leave_commit.state_hash.clone();
    if let Some(genesis) = wrong_group_info.genesis.as_mut() {
        genesis.group_id = "other-group".into();
    }
    wrong_group_info.mls_group_id = "other-group".into();
    let wrong_group_commit = wrong_group_info
        .seal_commit(
            w.d.state.agent.identity().agent_keypair(),
            w.b.state.rejoin.clock().wall_ms,
        )
        .unwrap();

    // Also build a structurally valid commit signed by non-admin member `m`.
    let mut non_admin_info = w.info(&w.b).await.unwrap();
    non_admin_info.state_revision = leave_commit.revision;
    non_admin_info.state_hash = leave_commit.state_hash.clone();
    let non_admin_commit = non_admin_info
        .seal_commit(
            w.m.state.agent.identity().agent_keypair(),
            w.b.state.rejoin.clock().wall_ms,
        )
        .unwrap();

    {
        let membership = group_membership_lock(&w.b.state, &w.group).await;
        let _guard = membership.lock().await;
        assert!(
            !super::apply_leave_named_by_add(
                &w.b.state,
                &w.group,
                &w.d.hex(),
                &wrong_group_commit,
            )
            .await,
            "mismatched commit.group_id must be rejected"
        );
        assert!(
            !super::apply_leave_named_by_add(&w.b.state, &w.group, &w.m.hex(), &non_admin_commit,)
                .await,
            "non-admin actor must be rejected"
        );
    }
    assert_eq!(w.head(&w.b).await, before);
    assert!(w.lists_b(&w.b).await);
    assert_eq!(w.entry().await.phase, Phase::Seated);
}

/// Neon part 11 finding 3: when `current_entry` reconciles `Withdrawing` back
/// to `Seated` and runs `resume`, it must return the post-`resume` entry from
/// the store (with expired `deadline_ms` cleared), not the stale pre-`resume`
/// snapshot.
#[tokio::test(start_paused = true)]
async fn current_entry_returns_post_resume_entry_after_reconciliation() {
    let w = unacknowledged(Plane::Public).await;
    let mut entry = w.entry().await;
    // Simulate an interrupted DELETE from `Seated, unacknowledged` whose
    // 10-minute deadline has already passed.
    entry.phase = Phase::Withdrawing;
    entry.pending_drop_head = None;
    entry.deadline_ms = Some(w.b.state.rejoin.clock().wall_ms.saturating_sub(1_000));
    w.b.state.rejoin.save(&entry).await.unwrap();

    let returned = {
        let membership = group_membership_lock(&w.b.state, &w.group).await;
        let _guard = membership.lock().await;
        runtime::current_entry(&w.b.state, &w.group)
            .await
            .expect("reconciliation succeeded")
            .expect("reconciled entry")
    };
    let stored = w.entry().await;
    assert_eq!(returned.phase, Phase::Seated);
    assert!(!returned.acknowledged);
    assert_eq!(
        returned.deadline_ms, None,
        "current_entry must return the post-resume entry with expired deadline cleared"
    );
    assert_eq!(returned, stored);
}

/// Block writes to `group-departures.json` in `dir` by replacing it with a
/// directory, returning the original bytes so [`unblock_departures_file`] can
/// restore them.
fn block_departures_file(dir: &FsPath) -> Option<Vec<u8>> {
    let path = dir.join("group-departures.json");
    let saved = std::fs::read(&path).ok();
    let _ = std::fs::remove_file(&path);
    std::fs::create_dir(&path).expect("replace group-departures.json with directory");
    saved
}

fn unblock_departures_file(dir: &FsPath, saved: Option<Vec<u8>>) {
    let path = dir.join("group-departures.json");
    let _ = std::fs::remove_dir(&path);
    if let Some(bytes) = saved {
        std::fs::write(&path, bytes).expect("restore group-departures.json");
    }
}

/// Neon part 7 finding 1 & Helium part 7 finding 1: `join_step` must not
/// permanently strand an entry in `Phase::Joining` when an invite stub is
/// missing before `deadline_ms` or when saving `Event::Deadline` fails
/// transiently.
#[tokio::test(start_paused = true)]
async fn join_step_does_not_strand_joining_entry_without_stub_or_on_deadline_save_error() {
    // (a) Invite rejoin in `Phase::Joining` whose local stub was lost before
    // `deadline_ms`: `join_step` must suppress W1 without exiting the schedule,
    // and transition to `Phase::Withdrawing` at `deadline_ms`.
    {
        let w = World::new(Plane::Public).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        w.deliver(&leave, &w.b, &w.a).await;
        let link = w.invite().await;
        w.isolate(&w.b);
        let (status, body) = w.use_invite(link).await;
        assert!(status.is_success(), "{status} {body}");
        assert_eq!(w.entry().await.phase, Phase::Joining);

        // Remove the local stub (simulating a crash/downgrade) and restart
        // the join schedule.
        w.b.state.named_groups.write().await.clear();
        driver::start_join(&w.b.state, &w.group, None);
        let sent_before = w.b.state.rejoin.link.sent_log().len();

        wait(10 * 60 + 30).await;
        assert_eq!(
            w.entry().await.phase,
            Phase::Withdrawing,
            "missing invite stub must not strand Joining past the 10-minute deadline"
        );
        let join_sends = w.b.state.rejoin.link.sent_log()[sent_before..]
            .iter()
            .filter(|s| s.message["event"] == "member_joined")
            .count();
        assert_eq!(join_sends, 0, "no invite W1 should be sent without a stub");
    }

    // (b) Transient `group-departures.json` save failure when `Event::Deadline`
    // fires: `run_join` must retry instead of stopping and stranding `Joining`.
    {
        let w = World::new(Plane::Public).await;
        w.isolate(&w.d);
        w.leave().await;
        w.isolate(&w.b);
        let (status, body) = w.open_join(&w.a).await;
        assert!(status.is_success(), "{status} {body}");
        assert_eq!(w.entry().await.phase, Phase::Joining);

        wait(9 * 60 + 50).await;
        let saved = block_departures_file(w.b._dir.path());
        wait(25).await;
        assert_eq!(
            w.entry().await.phase,
            Phase::Joining,
            "still Joining while departures file cannot be saved"
        );

        unblock_departures_file(w.b._dir.path(), saved);
        wait(20).await;
        assert_eq!(
            w.entry().await.phase,
            Phase::Withdrawing,
            "run_join must retry Event::Deadline after transient save failure"
        );
    }
}

/// Neon part 11 finding 1 & Helium part 11 finding 1: reconciliation failure
/// inside `current_entry` must not collapse into `None` ("no departure entry")
/// and must fail closed across callers, without finalizing `TimedOut` before
/// `Phase::Withdrawing` is saved.
#[tokio::test(start_paused = true)]
async fn current_entry_reconciliation_failure_fails_closed_across_callers() {
    // (a) `Joining` past `deadline_ms` while `group-departures.json` is
    // unwritable: every caller must treat the failure as an error / fail closed
    // rather than as "no entry exists".
    {
        let w = World::new(Plane::Public).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        let leave_commit = named_group_metadata_event_commit(&leave).unwrap().clone();
        w.deliver(&leave, &w.b, &w.a).await;
        let link = w.invite().await;
        w.isolate(&w.b);
        let (status, body) = w.use_invite(link).await;
        assert!(status.is_success(), "{status} {body}");

        let attempt_key = join_result_key(&w.group, &w.b.hex());
        let attempt_id =
            w.b.state
                .pending_join_attempts
                .lock()
                .unwrap()
                .get(&attempt_key)
                .expect("pending invite attempt registered")
                .attempt_id
                .clone();

        let mut entry = w.entry().await;
        entry.deadline_ms = Some(w.b.state.rejoin.clock().wall_ms.saturating_sub(1_000));
        w.b.state.rejoin.save(&entry).await.unwrap();

        let saved = block_departures_file(w.b._dir.path());

        let dm = JoinResultMessage::OpenJoinRequest {
            group_id: w.group.clone(),
            member_agent_id: w.b.hex(),
            display_name: None,
            rejoin: None,
        };
        let open_start = rejoin::begin_open_join(&w.b.state, &w.group, &dm, w.a.hex()).await;
        assert!(
            matches!(open_start, rejoin::OpenJoinStart::NotSaved),
            "begin_open_join must return NotSaved on reconciliation failure, not Ordinary"
        );
        assert!(
            w.b.state
                .pending_join_attempts
                .lock()
                .unwrap()
                .contains_key(&attempt_key),
            "failed Withdrawing save must not prematurely finalize pending attempt as TimedOut"
        );

        let path = rejoin::invite_path(&w.a.hex(), "other-secret");
        {
            let membership = group_membership_lock(&w.b.state, &w.group).await;
            let _guard = membership.lock().await;
            let inv_start = rejoin::invite_start(&w.b.state, &w.group, &path).await;
            assert!(
                matches!(inv_start, rejoin::InviteStart::NotSaved),
                "invite_start must return NotSaved on reconciliation failure"
            );
            assert!(
                rejoin::refuses_snapshot(&w.b.state, &w.group, 0).await,
                "refuses_snapshot must fail closed on reconciliation failure"
            );
            assert_eq!(
                rejoin::own_leave_seen(&w.b.state, &w.group, &leave_commit).await,
                rejoin::SelfRemoval::Ignore,
                "own_leave_seen must fail closed (Ignore) on reconciliation failure"
            );
            assert_eq!(
                rejoin::removal_applies(&w.b.state, &w.group, false).await,
                rejoin::SelfRemoval::Ignore,
                "removal_applies must fail closed (Ignore) on reconciliation failure"
            );
            assert!(
                rejoin::refuse_join(&w.b.state, &w.group, &attempt_id)
                    .await
                    .is_err(),
                "refuse_join must return Err(Failed) on reconciliation failure"
            );
        }

        unblock_departures_file(w.b._dir.path(), saved);
    }

    // (b) `remember_leave` when reconciliation fails on `named_groups.json`
    // while `group-departures.json` IS writable: must return `Err(Failed)` and
    // preserve the existing entry instead of overwriting it with `first_leave`.
    {
        let w = unacknowledged(Plane::Public).await;
        let info = w.info(&w.b).await.unwrap();
        let mut entry = w.entry().await;
        entry.phase = Phase::Joining;
        entry.pending_drop_head = Some(info.state_hash.clone());
        entry.last_seq = 777;
        let prior_leaves = entry.leaves.len();
        w.b.state.rejoin.save(&entry).await.unwrap();

        let new_leave = entry.leaves[0].event().clone();
        let _fault = set_save_fault(&w.b.state, SaveFault::Error);
        let result = {
            let membership = group_membership_lock(&w.b.state, &w.group).await;
            let _guard = membership.lock().await;
            rejoin::remember_leave(&w.b.state, &info, &new_leave).await
        };
        drop(_fault);

        assert!(
            result.is_err(),
            "remember_leave must fail when reconciliation fails"
        );
        let after = w.entry().await;
        assert_eq!(
            after.last_seq, 777,
            "remember_leave must not overwrite an existing entry on reconciliation failure"
        );
        assert_eq!(after.leaves.len(), prior_leaves);
    }
}

/// Neon part 11 finding 2: when replacing an earlier `Joining` attempt fails
/// after `DropStub` (e.g. `group-departures.json` save fails), both
/// `begin_open_join` and `begin_invite_join` must roll back the dropped stub
/// and restore the previous pending join attempt.
#[tokio::test(start_paused = true)]
async fn replacing_joining_attempt_rolls_back_stub_and_pending_join_when_save_fails() {
    let w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    let leave = w.leave().await;
    w.deliver(&leave, &w.b, &w.a).await;
    let link1 = w.invite().await;
    w.isolate(&w.b);
    let (status, body) = w.use_invite(link1).await;
    assert!(status.is_success(), "{status} {body}");

    let before_stub = w.info(&w.b).await.expect("stub1 installed");
    let before_entry = w.entry().await;
    assert_eq!(before_entry.phase, Phase::Joining);
    let attempt_key = join_result_key(&w.group, &w.b.hex());
    assert!(w
        .b
        .state
        .pending_join_attempts
        .lock()
        .unwrap()
        .contains_key(&attempt_key));

    // Block `group-departures.json` while `named_groups.json` stays writable,
    // so `DropStub` succeeds and `Save` then fails.
    let saved = block_departures_file(w.b._dir.path());

    // (a) `begin_open_join` replacing the invite attempt.
    let dm = JoinResultMessage::OpenJoinRequest {
        group_id: w.group.clone(),
        member_agent_id: w.b.hex(),
        display_name: None,
        rejoin: None,
    };
    let open = rejoin::begin_open_join(&w.b.state, &w.group, &dm, w.a.hex()).await;
    assert!(matches!(open, rejoin::OpenJoinStart::NotSaved));
    assert_eq!(
        w.info(&w.b).await,
        Some(before_stub.clone()),
        "begin_open_join must restore the dropped stub when Save fails"
    );
    assert!(
        w.b.state
            .pending_join_attempts
            .lock()
            .unwrap()
            .contains_key(&attempt_key),
        "begin_open_join must restore the previous pending join attempt when Save fails"
    );

    // (b) `begin_invite_join` replacing the invite attempt with a different invite.
    let replacement_event = runtime::saved_member_joined(before_entry.join.as_ref().unwrap())
        .expect("saved MemberJoined");
    let new_path = rejoin::invite_path(&w.a.hex(), "replacement-invite-secret");
    let res = {
        let membership = group_membership_lock(&w.b.state, &w.group).await;
        let _guard = membership.lock().await;
        rejoin::begin_invite_join(&w.b.state, &w.group, new_path, &replacement_event, None).await
    };
    assert!(res.is_err());
    assert_eq!(
        w.info(&w.b).await,
        Some(before_stub),
        "begin_invite_join must restore the dropped stub when Save fails"
    );
    assert!(
        w.b.state
            .pending_join_attempts
            .lock()
            .unwrap()
            .contains_key(&attempt_key),
        "begin_invite_join must restore the previous pending join attempt when Save fails"
    );

    unblock_departures_file(w.b._dir.path(), saved);
}

/// Helium part 4 finding 2: the `else if rejoining` stub install path must
/// write the durable install-pending marker before persisting so a
/// `ReplacedNotDurable` followed by a failed corrective re-save excludes the
/// failed stub on startup.
#[tokio::test(start_paused = true)]
async fn rejoin_stub_install_writes_pending_marker_and_excludes_failed_stub_on_restart() {
    let mut w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    let leave = w.leave().await;
    w.deliver(&leave, &w.b, &w.a).await;
    let link = w.invite().await;
    w.isolate(&w.b);

    let _fault = set_save_fault(&w.b.state, SaveFault::ReplacedNotDurableAfterWriteThenError);
    let (status, _body) = w.use_invite(link).await;
    drop(_fault);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let markers = read_join_install_pending_markers(&w.b.state.named_groups_path)
        .await
        .expect("read install pending markers");
    assert!(
        markers.contains(&w.group),
        "rejoining stub install must leave a durable install-pending marker when corrective save fails"
    );

    w.restart(w.b.id()).await;
    assert!(
        w.info(&w.b).await.is_none(),
        "startup must exclude the failed rejoining stub recorded by the install-pending marker"
    );
    assert_eq!(w.entry().await.phase, Phase::Left);
}

/// Helium part 4 finding 1: rolling back a failed `base_seats_joiner`
/// replacement must never clobber a concurrent record that now occupies
/// `prev_key` / `group_id_hex` (e.g. a fork-quarantined record installed
/// before the epoch check).
#[tokio::test(start_paused = true)]
async fn base_seats_joiner_rollback_does_not_clobber_existing_record_with_replaced_stub() {
    let w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    let base_link = w.invite().await;
    let leave = w.leave().await;
    w.deliver(&leave, &w.b, &w.a).await;
    let stub_link = w.invite().await;

    // Install stub1 in `Phase::Joining`.
    w.isolate(&w.b);
    let (status, body) = w.use_invite(stub_link).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(w.entry().await.phase, Phase::Joining);
    let mut quarantined_record = w.info(&w.b).await.expect("stub1 present");
    let commit = w
        .info(&w.a)
        .await
        .unwrap()
        .commit_log
        .last()
        .unwrap()
        .commit
        .clone();
    quarantined_record.name = "quarantined-concurrent-record".into();
    quarantined_record.fork_quarantine = Some(crate::groups::ForkQuarantine {
        revision: commit.revision,
        state_hash: "ff".repeat(32),
        committed_by: w.a.hex(),
        observed_at_ms: w.b.state.rejoin.clock().wall_ms,
        snapshot: crate::groups::ForkSnapshot {
            terminal_commit: commit.clone(),
            conflicting_commit: commit,
            classification: None,
        },
        no_anchor: true,
    });
    let injected = quarantined_record.clone();
    let group_id = w.group.clone();
    let _barrier = epoch_recheck_barrier::install(
        &w.group,
        Box::new(move |groups| {
            groups.insert(group_id.clone(), injected.clone());
        }),
    );

    let (status2, _body2) = w.use_invite(base_link).await;
    drop(_barrier);
    assert_eq!(status2, StatusCode::CONFLICT);
    let live = w.info(&w.b).await.expect("quarantined record must remain");
    assert!(
        live.is_fork_quarantined(),
        "rollback must not overwrite the concurrent quarantined record with replaced_stub"
    );
    assert_eq!(live.name, "quarantined-concurrent-record");
}

/// Helium part 5 finding 1: `handle_join_result_message_bound` must hold the
/// group's membership lock when a local `PendingJoinAttempt` exists even if
/// neither `named_groups` nor `group-departures.json` currently has the group.
#[tokio::test(start_paused = true)]
async fn refused_receipt_holds_lock_for_pending_attempt_without_local_group_record() {
    let w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    // Remove `b` on `a` (not a self-leave, so `b` has no departure entry),
    // clear `b`'s local record, and start an ordinary invite join.
    w.remove_through(&w.a, &w.b).await;
    w.b.state.named_groups.write().await.clear();
    let link = w.invite().await;
    w.isolate(&w.b);
    let (status, body) = w.use_invite(link).await;
    assert!(status.is_success(), "{status} {body}");

    let attempt_key = join_result_key(&w.group, &w.b.hex());
    let attempt_id = {
        let mut attempts = w.b.state.pending_join_attempts.lock().unwrap();
        let attempt = attempts.get_mut(&attempt_key).expect("pending attempt");
        for handle in attempt.polls.drain(..).chain(attempt.tasks.drain(..)) {
            handle.abort();
        }
        attempt.attempt_id.clone()
    };

    w.b.state.named_groups.write().await.clear();
    assert!(rejoin::known_group_lock(&w.b.state, &w.group)
        .await
        .is_none());
    assert!(
        w.b.state
            .pending_join_attempts
            .lock()
            .unwrap()
            .contains_key(&attempt_key),
        "precondition: pending attempt must still be registered"
    );

    let mut receipt = JoinRefusalReceipt {
        group_id: w.group.clone(),
        member_agent_id: w.b.hex(),
        signer_agent_id: w.a.hex(),
        attempt_id: attempt_id.clone(),
        reason: JoinRefusalReason::InviteSecretUnknown,
        issued_at_ms: now_millis_u64(),
        nonce: "01".repeat(16),
        signature_b64: String::new(),
    };
    let canonical = canonical_join_refusal_bytes(&receipt);
    let sig = ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(
        w.a.state.agent.identity().agent_keypair().secret_key(),
        &canonical,
    )
    .expect("sign refusal receipt");
    receipt.signature_b64 = BASE64.encode(sig.as_bytes());

    let membership = group_membership_lock(&w.b.state, &w.group).await;
    let guard = membership.lock().await;

    let b_state = Arc::clone(&w.b.state);
    let a_id = w.a.id();
    let task = tokio::spawn(async move {
        handle_join_result_message_bound(
            &b_state,
            &a_id,
            true,
            JoinResultMessage::Refused {
                receipt: Box::new(receipt),
            },
            None,
        )
        .await;
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !task.is_finished(),
        "Refused receipt handling must serialize behind the group membership lock for a pending attempt"
    );

    drop(guard);
    task.await.unwrap();
    assert!(
        w.b.state
            .last_join_outcomes
            .lock()
            .unwrap()
            .contains_key(&w.group),
        "Refused receipt must finalize once the membership lock is released"
    );

    // Also verify `Transition::restore_saved`: if `refuse_join` saved
    // `Phase::Withdrawing` and finalization later returns `NotApplicable`,
    // `restore_saved` restores `group-departures.json` to `before` without
    // clearing any terminal outcome recorded in `last_join_outcomes`.
    let w2 = unacknowledged(Plane::Public).await;
    let before = w2.entry().await;
    let key2 = join_result_key(&w2.group, &w2.b.hex());
    let attempt_id2 =
        w2.b.state
            .pending_join_attempts
            .lock()
            .unwrap()
            .get(&key2)
            .expect("pending attempt")
            .attempt_id
            .clone();
    {
        let membership = group_membership_lock(&w2.b.state, &w2.group).await;
        let _guard = membership.lock().await;
        let gave_up = rejoin::refuse_join(&w2.b.state, &w2.group, &attempt_id2)
            .await
            .expect("refuse_join succeeds")
            .expect("returns transition");
        assert_eq!(w2.entry().await.phase, Phase::Withdrawing);
        record_last_join_outcome(
            &w2.b.state,
            &w2.group,
            LastJoinOutcome {
                outcome: "timed_out",
                reason: None,
                rejected_reason: None,
                finished_at_ms: now_millis_u64(),
            },
        );
        gave_up.restore_saved(&w2.b.state).await;
    }
    assert_eq!(
        w2.entry().await,
        before,
        "restore_saved must restore the pre-refusal departure entry"
    );
    assert!(
        w2.b.state
            .last_join_outcomes
            .lock()
            .unwrap()
            .contains_key(&w2.group),
        "restore_saved must preserve terminal outcomes owned by the caller"
    );
}

/// Neon part 11 non-blocking note 1 (confirmed race): when transitioning from
/// `Seated, acknowledged` back to `Joining` (e.g. `Stored` followed by `Ended`),
/// `register_pending_join` must spawn a live poll task even if
/// `pending_join_attempts` still contains the `attempt_id` whose previous poll
/// task has already finished.
#[tokio::test(start_paused = true)]
async fn register_pending_join_spawns_poll_when_existing_poll_finished() {
    let w = unacknowledged(Plane::Public).await;
    let entry = w.entry().await;
    let attempt_key = join_result_key(&w.group, &w.b.hex());

    // Simulate `Stored` acknowledging the seat, and the old poll finishing
    // before its bookkeeping entry is removed.
    let stored = RejoinAnswer {
        query_id: None,
        reply: RejoinReply::Stored {
            seq: entry.last_seq,
            head_revision: w.head(&w.b).await.0,
        },
    };
    super::receive_answer(&w.b.state, &w.a.id(), &w.group, stored).await;
    assert!(w.entry().await.acknowledged);

    {
        let mut attempts = w.b.state.pending_join_attempts.lock().unwrap();
        let attempt = attempts
            .get_mut(&attempt_key)
            .expect("attempt entry still present");
        for poll in &attempt.polls {
            poll.abort();
        }
    }
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    {
        let attempts = w.b.state.pending_join_attempts.lock().unwrap();
        let attempt = attempts
            .get(&attempt_key)
            .expect("attempt entry still present");
        assert!(
            attempt
                .polls
                .iter()
                .all(tokio::task::JoinHandle::is_finished),
            "precondition: existing poll handles have finished"
        );
    }

    // Deliver `Ended`, moving `b` back to `Phase::Joining` and running
    // `Effect::RegisterPendingJoin`.
    let ended = RejoinAnswer {
        query_id: None,
        reply: RejoinReply::Ended {
            seq: entry.last_seq,
            leave_digest: entry.leaves[0].leave_digest.clone(),
        },
    };
    super::receive_answer(&w.b.state, &w.a.id(), &w.group, ended).await;
    assert_eq!(w.entry().await.phase, Phase::Joining);

    let has_live_poll = {
        let attempts = w.b.state.pending_join_attempts.lock().unwrap();
        attempts
            .get(&attempt_key)
            .is_some_and(|attempt| attempt.polls.iter().any(|h| !h.is_finished()))
    };
    assert!(
        has_live_poll,
        "register_pending_join must ensure a live result poll is running in Phase::Joining"
    );
}

/// Helium part 12 finding 1: if `drop_stub` succeeds inside `Effect::DropStub`
/// and `finish_drop` then fails (saving the cleared `pending_drop_head`),
/// `Transition::rollback` must still restore the dropped stub, pending join
/// attempt, listeners, and gossip rosters.
#[tokio::test(start_paused = true)]
async fn drop_stub_rollback_restores_stub_when_finish_drop_fails() {
    let w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    let leave = w.leave().await;
    w.deliver(&leave, &w.b, &w.a).await;
    let link = w.invite().await;
    w.isolate(&w.b);
    let (status, body) = w.use_invite(link).await;
    assert!(status.is_success(), "{status} {body}");

    let before_stub = w.info(&w.b).await.expect("stub installed");
    let before_entry = w.entry().await;
    assert_eq!(before_entry.phase, Phase::Joining);
    let attempt_key = join_result_key(&w.group, &w.b.hex());
    assert!(w
        .b
        .state
        .pending_join_attempts
        .lock()
        .unwrap()
        .contains_key(&attempt_key));

    let mut next_entry = before_entry.clone();
    next_entry.pending_drop_head = Some(before_stub.state_hash.clone());
    let mut transition =
        runtime::Transition::new_for_test(&before_entry, next_entry, vec![Effect::DropStub]);

    let saved = block_departures_file(w.b._dir.path());
    {
        let membership = group_membership_lock(&w.b.state, &w.group).await;
        let _guard = membership.lock().await;
        let res = transition.run_to(&w.b.state, |_| false).await;
        assert!(
            res.is_err(),
            "finish_drop must fail while group-departures.json is blocked"
        );
        assert!(
            w.info(&w.b).await.is_none(),
            "precondition: drop_stub removed the local stub before finish_drop failed"
        );
        assert!(
            !w.b.state
                .pending_join_attempts
                .lock()
                .unwrap()
                .contains_key(&attempt_key),
            "precondition: drop_stub cleared pending_join_attempts"
        );
        assert!(
            !w.b.state
                .group_roster_gossip_lock
                .lock()
                .await
                .contains_key(&w.group),
            "precondition: drop_stub refreshed gossip rosters without the stub"
        );
        w.b.state
            .named_group_test_recorders
            .listener_steps
            .store(0, std::sync::atomic::Ordering::SeqCst);
        transition.rollback(&w.b.state).await;
    }
    unblock_departures_file(w.b._dir.path(), saved);

    assert_eq!(
        w.info(&w.b).await,
        Some(before_stub),
        "rollback must restore the stub dropped before finish_drop failed"
    );
    assert!(
        w.b.state
            .pending_join_attempts
            .lock()
            .unwrap()
            .contains_key(&attempt_key),
        "rollback must re-register the pending join after restoring the stub"
    );
    assert!(
        w.b.state
            .group_roster_gossip_lock
            .lock()
            .await
            .get(&w.group)
            .is_some_and(Option::is_some),
        "rollback must refresh gossip rosters for the restored stub"
    );
    assert!(
        w.b.state
            .named_group_test_recorders
            .listener_steps
            .load(std::sync::atomic::Ordering::SeqCst)
            > 0,
        "rollback must reconcile listeners for the restored stub"
    );
}

/// Helium part 12 finding 1: when `drop_stub` drops a stub that was marked in
/// `state.pending_join_stubs` and `Effect::Save` then fails, `Transition::rollback`
/// must restore `prev_key` into `state.pending_join_stubs` (without persisting
/// the pending stub to disk) and refresh gossip rosters.
#[tokio::test(start_paused = true)]
async fn drop_stub_rollback_restores_pending_join_stubs_and_gossip_rosters() {
    let w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    let leave = w.leave().await;
    w.deliver(&leave, &w.b, &w.a).await;
    let link = w.invite().await;
    w.isolate(&w.b);
    let (status, body) = w.use_invite(link).await;
    assert!(status.is_success(), "{status} {body}");

    let before_stub = w.info(&w.b).await.expect("stub installed");
    let attempt_key = join_result_key(&w.group, &w.b.hex());
    w.b.state
        .pending_join_stubs
        .lock()
        .unwrap()
        .insert(w.group.clone());

    let saved = block_departures_file(w.b._dir.path());
    let dm = JoinResultMessage::OpenJoinRequest {
        group_id: w.group.clone(),
        member_agent_id: w.b.hex(),
        display_name: None,
        rejoin: None,
    };
    let open = rejoin::begin_open_join(&w.b.state, &w.group, &dm, w.a.hex()).await;
    assert!(matches!(open, rejoin::OpenJoinStart::NotSaved));
    unblock_departures_file(w.b._dir.path(), saved);

    assert_eq!(w.info(&w.b).await, Some(before_stub));
    assert!(
        w.b.state
            .pending_join_stubs
            .lock()
            .unwrap()
            .contains(&w.group),
        "rollback must restore prev_key into state.pending_join_stubs"
    );
    let on_disk = std::fs::read_to_string(&w.b.state.named_groups_path).unwrap_or_default();
    assert!(
        !on_disk.contains(&w.group),
        "rollback of a pending join stub must not durably persist it to named_groups.json"
    );
    assert!(
        w.b.state
            .pending_join_attempts
            .lock()
            .unwrap()
            .contains_key(&attempt_key),
        "rollback must restore pending_join_attempts"
    );
    assert!(
        w.b.state
            .group_roster_gossip_lock
            .lock()
            .await
            .get(&w.group)
            .is_some_and(Option::is_some),
        "rollback must refresh gossip rosters for the restored stub"
    );
}

/// Helium part 12 finding 1: rolling back a dropped stub must reconcile
/// listeners and refresh gossip rosters even when `before` is not an invite
/// `Joining` entry (so `register_pending_join` does not run).
#[tokio::test(start_paused = true)]
async fn drop_stub_rollback_reconciles_listeners_without_invite_reregistration() {
    let w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    let leave = w.leave().await;
    w.deliver(&leave, &w.b, &w.a).await;
    let link = w.invite().await;
    w.isolate(&w.b);
    let (status, body) = w.use_invite(link).await;
    assert!(status.is_success(), "{status} {body}");

    let before_stub = w.info(&w.b).await.expect("stub installed");
    let mut non_invite_before = w.entry().await;
    non_invite_before.phase = Phase::Left;
    non_invite_before.join = None;
    let mut transition = runtime::Transition::new_for_test(
        &non_invite_before,
        non_invite_before.clone(),
        vec![Effect::DropStub, Effect::Save],
    );

    let saved = block_departures_file(w.b._dir.path());
    {
        let membership = group_membership_lock(&w.b.state, &w.group).await;
        let _guard = membership.lock().await;
        let res = transition.run_to(&w.b.state, |_| false).await;
        assert!(
            res.is_err(),
            "Effect::Save must fail while group-departures.json is blocked"
        );
        assert!(
            w.info(&w.b).await.is_none(),
            "precondition: drop_stub removed the stub"
        );
        assert!(
            !w.b.state
                .group_roster_gossip_lock
                .lock()
                .await
                .contains_key(&w.group),
            "precondition: drop_stub cleared the group from gossip rosters"
        );
        w.b.state
            .named_group_test_recorders
            .listener_steps
            .store(0, std::sync::atomic::Ordering::SeqCst);
        transition.rollback(&w.b.state).await;
    }
    unblock_departures_file(w.b._dir.path(), saved);

    assert_eq!(w.info(&w.b).await, Some(before_stub));
    assert!(
        w.b.state
            .named_group_test_recorders
            .listener_steps
            .load(std::sync::atomic::Ordering::SeqCst)
            > 0,
        "rollback must reconcile listeners for the restored stub"
    );
    assert!(
        w.b.state
            .group_roster_gossip_lock
            .lock()
            .await
            .get(&w.group)
            .is_some_and(Option::is_some),
        "rollback must refresh gossip rosters for the restored stub"
    );
}
