//! Signed rejoin on the daemon: wire forms, the member's saved departures,
//! and the member's phases. The signed statement and the admin rules are in
//! `crate::groups::rejoin`.

pub(super) mod departures;
pub(super) mod machine;
pub(in crate::server) mod wire;

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod state_table;
