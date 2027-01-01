//! Signed rejoin on the daemon. The member's side is `departures`, `machine`,
//! `runtime` and `driver`; the admin's side is `authority`; `wire` holds the
//! message forms. The signed statement and the admin rules are in
//! `crate::groups::rejoin`.

mod authority;
mod departures;
mod driver;
mod machine;
mod runtime;
pub(in crate::server) mod wire;

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod hold_scenarios;
#[cfg(test)]
pub(in crate::server) mod link;
#[cfg(test)]
mod overlap_scenarios;
#[cfg(test)]
mod recovery_scenarios;
#[cfg(test)]
mod scenarios;
#[cfg(test)]
mod state_table;
#[cfg(test)]
mod withdraw_scenarios;
#[cfg(test)]
pub(super) mod world;

#[cfg(test)]
pub(in crate::server) use authority::note_admit_lock_wait;
pub(in crate::server) use authority::{
    admission_may_seal, covering_seq, gate_join, leave_may_apply, push_ended, receive_answer,
    receive_query, start_hold, HeadReporter, JoinGate, JoinSource, QuerySlot,
};
pub(in crate::server) use driver::{maintain, run_maintenance};
pub(in crate::server) use runtime::{
    abandon_join, apply_leave_named_by_add, begin_invite_join, begin_open_join, invite_path,
    invite_start, known_group_lock, load, own_leave_seen, refuse_join, refuses_snapshot,
    remember_leave, removal_applies, rollback_first_leave, seat_granted, unique_leave_time,
    without_early_key, Failed, InviteStart, OpenJoinStart, RejoinRuntime, SelfRemoval,
};
