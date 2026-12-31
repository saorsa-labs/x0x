#![cfg(test)]
//! Work that overlaps: several holds, several groups, busy slots, a seat lost
//! late in an attempt, and a crash that leaves a stub.

use super::super::*;
use super::authority::QuerySlot;
use super::departures::Phase;
use super::driver;
use super::link::receive;
use super::machine::{Ask, Effect, Event};
use super::runtime;
use super::wire::{RejoinAnswer, RejoinQuery, RejoinReply, RejoinWant};
use super::world::*;
use crate::groups::GroupRole;
use serde_json::Value;

fn is_page(message: &Value) -> bool {
    message["message_type"] == "treekem_catchup_response" && answer(message).is_none()
}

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

/// Two members rejoined through `d` and are offline. `a` holds a displaced
/// leave of each, so it asks `d` about both on one schedule.
#[tokio::test(start_paused = true)]
async fn two_holds_at_once_do_not_remove_members_that_rejoined() {
    let w = World::new(Plane::Public).await;
    let m = w.m.hex();
    w.m.state
        .rejoin
        .link
        .deliver_only(move |_, message| !is_leave_of(message, &m));
    let leave_b = w.leave().await;
    let status = leave_group(
        State(Arc::clone(&w.m.state)),
        owner(),
        Path(w.group.clone()),
    )
    .await
    .into_response()
    .status();
    assert_eq!(status, StatusCode::OK);
    let entry_m = w.m.state.rejoin.entry(&w.group).await.unwrap();
    let leave_m = entry_m.leaves.last().unwrap().event().clone();

    w.rename(&w.a).await;
    w.sync(&w.a, &w.d).await;
    wait(10).await;
    w.isolate(&w.a);
    for node in [&w.b, &w.m] {
        let (status, body) = w.open_join_as(node, &w.d).await;
        assert!(status.is_success(), "{status} {body}");
    }
    wait(30).await;
    let held = w.info(&w.d).await.unwrap().member_rejoins;
    assert!(held.contains_key(&w.b.hex()) && held.contains_key(&w.m.hex()));

    w.isolate(&w.b);
    w.isolate(&w.m);
    w.join_up(&w.a, &w.d);
    let head = w.head(&w.a).await;
    w.deliver(&leave_b, &w.b, &w.a).await;
    w.deliver(&leave_m, &w.m, &w.a).await;
    wait(120).await;
    let asked: HashSet<String> = w
        .sent(&w.a, |message| want(message) == Some("status"))
        .iter()
        .map(|sent| sent.message["rejoin_query"]["member_agent_id"].to_string())
        .collect();
    assert_eq!(asked.len(), 2, "both leaves were held");
    assert_eq!(w.head(&w.a).await, head, "a removed nobody");
    assert_eq!(w.role_of_b(&w.a).await, Some(GroupRole::Admin));
    assert!(w.info(&w.a).await.unwrap().has_active_member(&w.m.hex()));
}

/// A question that finds no slot would read as silence.
#[tokio::test(start_paused = true)]
async fn a_question_is_answered_while_every_page_slot_is_busy() {
    let w = World::new(Plane::Public).await;
    let slots = u32::try_from(TREEKEM_CATCHUP_SERVE_SLOTS).unwrap();
    let _busy = Arc::clone(&w.d.state.treekem_catchup_serve_slots)
        .try_acquire_many_owned(slots)
        .unwrap();
    let query = RejoinQuery {
        query_id: driver::new_query_id(),
        member_agent_id: w.b.hex(),
        want: RejoinWant::Status {
            leave_digest: "ab".repeat(32),
        },
    };
    let mut request = query.into_request(&w.group, &w.a.hex());
    for with_query in [false, true] {
        if !with_query {
            request.from_revision = 0;
        }
        let mut sent = request.clone();
        if !with_query {
            sent.rejoin_query = None;
        }
        let payload = serde_json::to_vec(&sent).unwrap();
        let machine = w.a.state.agent.machine_id();
        dispatch_treekem_catchup_message(&w.d.state, &w.a.id(), &machine, true, &payload).await;
        wait(2).await;
        let answers = w.sent(&w.d, |message| answer(message) == Some("unknown"));
        assert_eq!(answers.len(), usize::from(with_query));
        assert!(w.sent(&w.d, is_page).is_empty(), "pages keep their limit");
    }
}

#[tokio::test(start_paused = true)]
async fn one_agent_cannot_take_every_question_slot() {
    let w = World::new(Plane::Public).await;
    let state = &w.a.state;
    let mut held = Vec::new();
    while let Some(slot) = QuerySlot::take(state, w.b.id()) {
        held.push(slot);
        assert!(held.len() < 1_000, "no limit");
    }
    assert!(QuerySlot::take(state, w.d.id()).is_some());
    held.pop();
    assert!(QuerySlot::take(state, w.b.id()).is_some());
}

/// Any verified peer can name any group in these messages.
#[tokio::test(start_paused = true)]
async fn messages_about_unknown_groups_leave_no_lock_behind() {
    let w = World::new(Plane::Public).await;
    let to = &w.a;
    let about = to.hex();
    let digest = "ab".repeat(32);
    let before = to.state.group_membership_locks.read().await.len();
    for n in 0..20 {
        let group = format!("unknown-{n}");
        let queries = [
            (
                about.clone(),
                RejoinWant::Status {
                    leave_digest: digest.clone(),
                },
            ),
            (
                about.clone(),
                RejoinWant::GoAhead {
                    action: super::wire::GoAheadAction::Admit,
                    seq: 1,
                    leave_digest: None,
                },
            ),
            (
                w.m.hex(),
                RejoinWant::Withdraw {
                    seq: 1,
                    min_revision: 1,
                    leave: None,
                },
            ),
        ];
        let mut messages: Vec<Value> = queries
            .into_iter()
            .map(|(member_agent_id, want)| {
                let query = RejoinQuery {
                    query_id: driver::new_query_id(),
                    member_agent_id,
                    want,
                };
                assert!(query.is_valid(&group));
                serde_json::to_value(query.into_request(&group, &w.m.hex())).unwrap()
            })
            .collect();
        for reply in [
            RejoinReply::Stored {
                seq: 1,
                head_revision: 1,
            },
            RejoinReply::Ended {
                seq: 1,
                leave_digest: digest.clone(),
            },
            RejoinReply::Refused {
                seq: 1,
                event: None,
            },
        ] {
            let reply = RejoinAnswer {
                query_id: None,
                reply,
            };
            assert!(reply.is_valid(&group, &about));
            messages.push(serde_json::to_value(reply.into_response(&group)).unwrap());
        }
        for message in messages {
            let machine = w.m.state.agent.machine_id();
            receive(&to.state, w.m.id(), machine, message).await;
        }
    }
    wait(1).await;
    let locks = to.state.group_membership_locks.read().await;
    assert!(!locks.keys().any(|id| id.starts_with("unknown-")));
    assert_eq!(locks.len(), before);
}

/// The inviter returns late in the first window. The seat goes, the add is
/// lost, and the result can be fetched only after that window has closed.
#[tokio::test(start_paused = true)]
async fn a_seat_lost_late_gets_a_new_window_for_its_result() {
    for plane in PLANES {
        let w = World::new(plane).await;
        w.isolate(&w.d);
        let link = w.invite().await;
        let leave = w.leave().await;
        w.isolate(&w.b);
        let (status, body) = w.use_invite(link).await;
        assert!(status.is_success(), "{status} {body}");
        w.deliver(&leave, &w.b, &w.a).await;
        wait(450).await;
        assert_eq!(w.entry().await.phase, Phase::Seated, "{plane:?}");

        let lost = |message: &Value| message["event"] == "member_added" || is_page(message);
        w.a.state.rejoin.link.deliver_only(move |_, message| {
            !lost(message)
                && message["type"] != "result"
                && message["event"] != "secure_share_delivered"
        });
        w.join_up(&w.a, &w.b);
        wait(270).await;
        assert!(w.lists_b(&w.a).await, "{plane:?}: a sealed the add");
        assert_eq!(w.entry().await.phase, Phase::Joining, "{plane:?}");

        w.a.state
            .rejoin
            .link
            .deliver_only(move |_, message| !lost(message));
        wait(200).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
        assert_eq!(w.invites_used().await, 1, "{plane:?}");
    }
}

/// The admin seals as soon as it has the `go`, and its snapshot is refused if
/// the join is not registered by then.
#[tokio::test(start_paused = true)]
async fn an_open_join_is_registered_before_the_go() {
    let w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    let leave = w.leave().await;
    w.join(Via::Open).await;
    wait(30).await;
    w.assert_converged(&w.a, GroupRole::Admin).await;
    w.a.state
        .rejoin
        .link
        .deliver_only(|_, message| answer(message) != Some("ended"));
    w.deliver(&leave, &w.b, &w.a).await;
    w.b.state.pending_open_joins.lock().unwrap().clear();

    let registered = Arc::new(StdMutex::new(Vec::new()));
    let seen = Arc::clone(&registered);
    let state = Arc::downgrade(&w.b.state);
    let key = (w.group.clone(), w.a.id());
    w.b.state.rejoin.link.deliver_only(move |_, message| {
        if answer(message) == Some("go") {
            let state = state.upgrade().unwrap();
            let held = state.pending_open_joins.lock().unwrap().contains_key(&key);
            seen.lock().unwrap().push(held);
        }
        true
    });
    driver::start_check(&w.b.state, &w.group);
    wait(60).await;
    assert_eq!(*registered.lock().unwrap(), [true]);
    w.assert_converged(&w.a, GroupRole::Member).await;
}

/// A newer key moves the binding past the signed head that the leave extends.
#[tokio::test(start_paused = true)]
async fn a_newer_key_that_comes_first_does_not_block_the_own_leave() {
    let w = unacknowledged(Plane::Gss).await;
    let mut info = w.info(&w.b).await.unwrap();
    info.secret_epoch += 1;
    info.security_binding = Some(format!("gss:epoch={}", info.secret_epoch));
    info.shared_secret = Some(vec![7; 32]);
    w.put(&w.b, info).await;

    let entry = w.entry().await;
    let leave = entry.leaves.last().unwrap();
    let event = Event::Ended {
        admin: w.a.hex(),
        seq: entry.last_seq,
        leave_digest: leave.leave_digest.clone(),
    };
    {
        let membership = group_membership_lock(&w.b.state, &w.group).await;
        let _guard = membership.lock().await;
        runtime::handle(&w.b.state, &w.group, &event).await.unwrap();
    }
    let commit = leave.commit().unwrap();
    let head = w.head(&w.b).await;
    assert_eq!(head, (commit.revision, commit.state_hash.clone()));
    let entry = w.entry().await;
    assert_eq!(entry.phase, Phase::Joining);
    assert_eq!(entry.pending_drop_head, None);
}

/// The attempt has a stub and no seat. The phase is saved and the stub is
/// still there when the process stops.
#[tokio::test(start_paused = true)]
async fn a_restart_drops_the_stub_of_an_attempt_that_ended() {
    for by_user in [true, false] {
        let mut w = unacknowledged(Plane::Public).await;
        let admit = Event::GoAhead {
            admin: w.a.hex(),
            seq: w.entry().await.last_seq,
            ask: Ask::Admit { ended_by: None },
        };
        let end = if by_user {
            Event::UserDelete { leave: None }
        } else {
            Event::JoinRefused { next_admin: None }
        };
        {
            let membership = group_membership_lock(&w.b.state, &w.group).await;
            let _guard = membership.lock().await;
            runtime::handle(&w.b.state, &w.group, &admit).await.unwrap();
            assert_eq!(w.entry().await.phase, Phase::Joining);
            let mut transition = runtime::begin(&w.b.state, &w.group, &end)
                .await
                .unwrap()
                .unwrap();
            let drop = transition
                .run_to(&w.b.state, |effect| matches!(effect, Effect::DropGroup))
                .await
                .unwrap();
            assert!(drop.is_some());
        }
        assert!(w.info(&w.b).await.is_some(), "the stub is still there");

        w.stop_and_open(w.b.id()).await;
        runtime::resume_all(&w.b.state).await;
        wait(3).await;
        assert!(w.info(&w.b).await.is_none(), "by user {by_user}");
        let entry = w.entry().await;
        assert_eq!(entry.phase, Phase::Withdrawing);
        assert_eq!(entry.pending_drop_head, None);
    }
}

/// A result from an earlier seat is still staged when the member asks for the
/// result of its new one.
#[tokio::test(start_paused = true)]
async fn an_older_staged_result_is_replaced() {
    let w = World::new(Plane::Public).await;
    w.isolate(&w.d);
    let leave = w.leave().await;
    w.deliver(&leave, &w.b, &w.a).await;
    w.a.state.rejoin.link.deliver_only(|_, message| {
        message["event"] != "member_added" && message["type"] != "result" && !is_page(message)
    });
    w.join(Via::Invite).await;
    wait(45).await;
    assert!(w.lists_b(&w.a).await);
    assert_eq!(w.entry().await.phase, Phase::Joining);
    let key = join_result_key(&w.group, &w.b.hex());
    {
        let mut results = w.a.state.pending_join_results.write().await;
        let held = results.get_mut(&key).unwrap();
        let NamedGroupMetadataEvent::MemberAdded {
            commit: Some(commit),
            ..
        } = &mut held.event
        else {
            panic!("no add is staged");
        };
        commit.state_hash = "ab".repeat(32);
    }
    w.a.state
        .rejoin
        .link
        .deliver_only(|_, message| message["event"] != "member_added" && !is_page(message));
    wait(240).await;
    w.assert_converged(&w.a, GroupRole::Member).await;
}

/// Two invites can name the same two group IDs in opposite places.
#[tokio::test(start_paused = true)]
async fn opposite_lock_pairs_do_not_deadlock() {
    let (x, y) = (Arc::new(Mutex::new(())), Arc::new(Mutex::new(())));
    let (held_x, held_y) = (x.lock().await, y.lock().await);
    let pair = |first: &Arc<Mutex<()>>, second: &Arc<Mutex<()>>| {
        let (first, second) = (Arc::clone(first), Arc::clone(second));
        tokio::spawn(async move {
            let (_first, second) = lock_both_memberships(&first, &second).await;
            assert!(second.is_some());
        })
    };
    let joins = [pair(&x, &y), pair(&y, &x)];
    wait(1).await;
    drop((held_x, held_y));
    for join in joins {
        let done = tokio::time::timeout(Duration::from_secs(5), join).await;
        done.expect("deadlock").unwrap();
    }
    let (_only, second) = lock_both_memberships(&x, &x).await;
    assert!(second.is_none());
}
