//! Signed rejoin: a member's signed statement cancels its own earlier leaves.
//!
//! The statement never seats anyone. If a listed leave did end the member's
//! seat, an admin admits the member again with the ordinary admission checks.
//! This module holds the statement and the rules an admin applies. The
//! member's own phases live with the daemon's group routes.

pub(crate) mod admin;
pub(crate) mod hold;
mod records;
mod statement;

pub(crate) use records::MemberRejoin;
pub(crate) use statement::{
    commit_digest, is_canonical_hex, next_seq, LeaveRef, RejoinStatementV1, MAX_STATEMENT_LEAVES,
};

/// Absolute limit on every stored rejoin record: 30 days.
pub(crate) const REJOIN_RECORD_MAX_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

/// Time a rejoin record is kept after the head has passed the listed leaves.
pub(crate) const REJOIN_RECORD_SETTLE_MS: u64 = 60 * 60 * 1_000;

/// One reading of both clocks.
///
/// Saved records use `wall_ms`. Waits that authorise a commit use `mono_ms`,
/// because a wall-clock step must not shorten them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Clock {
    /// Unix milliseconds.
    pub(crate) wall_ms: u64,
    /// Milliseconds since this process started.
    pub(crate) mono_ms: u64,
}
