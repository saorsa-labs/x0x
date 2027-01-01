//! Per-human allow/block core (#2472).
//!
//! This module implements the deterministic record rules of the #2472
//! design ("allow or block a whole human, synced across the owner's
//! machines"): the `UserTrustState` value, its clock formula
//! `version = 3*t_ms + rank` (Allowed 0, Removed 1, Blocked 2),
//! key/label/owner shape checks, the future-timestamp bound, the local mint
//! clock, the 512 soft cap on active allows, and gate evaluation over
//! verified certificate evidence.
//!
//! Owner-sync carriage (#2472, David's ruling of 21 Dec 2026: owner-sync
//! kind `0x08` and sync protocol `5 -> 6`): `SyncKind::UserTrust = 0x08` and
//! `SyncValue::UserTrust` are carried only at protocol 6 and stored in
//! `user_trust_records.json` (see `crate::owner_sync`). Runtime enforcement
//! runs through `OwnerTrust::evaluate_user_trust_dm`, the inbound DM and
//! contact-request gates, and the `/trust/users` HTTP routes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The owner-sync kind byte the design assigns to user-trust records.
/// Not registered in `SyncKind` by this module.
pub const USER_TRUST_KIND_BYTE: u8 = 0x08;

/// Largest label, in UTF-8 bytes.
pub const USER_TRUST_MAX_LABEL_BYTES: usize = 128;

/// Soft cap on active `Allowed` humans for local mints. Blocks, removals
/// and updates to existing keys are never refused by it.
pub const USER_TRUST_ACTIVE_ALLOW_SOFT_CAP: usize = 512;

/// Future-timestamp bound, matching the DeviceEnrollment bound
/// (`ENROLL_EXPIRY_SKEW_MS`, 5 minutes).
pub const USER_TRUST_FUTURE_BOUND_MS: u64 = 300_000;

/// A human-level trust state. Every variant embeds `user_id` so the shape
/// check can verify key <-> value uniformly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum UserTrustState {
    /// The human is allowed: their verified agents count as accepted.
    Allowed {
        /// The human's `user_id`.
        user_id: [u8; 32],
        /// Optional owner-facing label.
        label: Option<String>,
        /// When allowed, Unix milliseconds.
        allowed_at_ms: u64,
    },
    /// The human is blocked: beats every accept path for their agents.
    Blocked {
        /// The human's `user_id`.
        user_id: [u8; 32],
        /// Optional owner-facing label.
        label: Option<String>,
        /// When blocked, Unix milliseconds.
        blocked_at_ms: u64,
    },
    /// Tombstone: the human is neither allowed nor blocked. Retained so a
    /// stale record cannot resurrect an earlier state.
    Removed {
        /// The human's `user_id`.
        user_id: [u8; 32],
        /// When removed, Unix milliseconds.
        deleted_at_ms: u64,
    },
}

impl UserTrustState {
    /// The human this state is about.
    #[must_use]
    pub fn user_id(&self) -> [u8; 32] {
        match self {
            Self::Allowed { user_id, .. }
            | Self::Blocked { user_id, .. }
            | Self::Removed { user_id, .. } => *user_id,
        }
    }

    /// The state's time `t_ms`.
    #[must_use]
    pub fn t_ms(&self) -> u64 {
        match self {
            Self::Allowed { allowed_at_ms, .. } => *allowed_at_ms,
            Self::Blocked { blocked_at_ms, .. } => *blocked_at_ms,
            Self::Removed { deleted_at_ms, .. } => *deleted_at_ms,
        }
    }

    /// Tie rank: Allowed 0, Removed 1, Blocked 2.
    #[must_use]
    pub fn rank(&self) -> u64 {
        match self {
            Self::Allowed { .. } => 0,
            Self::Removed { .. } => 1,
            Self::Blocked { .. } => 2,
        }
    }

    /// The label, if the state carries one.
    #[must_use]
    pub fn label(&self) -> Option<&str> {
        match self {
            Self::Allowed { label, .. } | Self::Blocked { label, .. } => label.as_deref(),
            Self::Removed { .. } => None,
        }
    }
}

/// Why a user-trust record or mint was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserTrustError {
    /// The key is not the 64-character lowercase hex of a `user_id`.
    BadKey,
    /// The key does not match the `user_id` inside the value.
    KeyMismatch,
    /// The record names the local owner.
    SelfUser,
    /// The label is longer than 128 bytes or contains a control character.
    BadLabel,
    /// The clock version is not `3*t_ms + rank`, or the formula overflows.
    BadVersion,
    /// The state's time is too far in the future.
    FromFuture,
    /// The mint clock cannot advance.
    ClockExhausted,
}

impl std::fmt::Display for UserTrustError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::BadKey => "user trust key is not a lowercase user id hex",
            Self::KeyMismatch => "user trust key does not match the value's user id",
            Self::SelfUser => "user trust record names the local owner",
            Self::BadLabel => "user trust label is too long or has control characters",
            Self::BadVersion => "user trust version does not follow its state and time",
            Self::FromFuture => "user trust record is from the future",
            Self::ClockExhausted => "user trust clock cannot advance",
        };
        f.write_str(text)
    }
}

impl std::error::Error for UserTrustError {}

/// `3*t_ms + rank` with checked arithmetic; `None` on overflow.
#[must_use]
pub fn user_trust_version(state: &UserTrustState) -> Option<u64> {
    state.t_ms().checked_mul(3)?.checked_add(state.rank())
}

/// The record key for a human: lowercase hex of `user_id`.
#[must_use]
pub fn user_trust_key(user_id: &[u8; 32]) -> String {
    hex::encode(user_id)
}

/// Parse a record key. Refuses wrong length, non-hex and uppercase.
///
/// # Errors
///
/// Returns [`UserTrustError::BadKey`] if `key` is not canonical.
pub fn parse_user_trust_key(key: &str) -> Result<[u8; 32], UserTrustError> {
    let mut id = [0u8; 32];
    if key.len() != 64 || hex::decode_to_slice(key, &mut id).is_err() || hex::encode(id) != key {
        return Err(UserTrustError::BadKey);
    }
    Ok(id)
}

fn check_label(label: Option<&str>) -> Result<(), UserTrustError> {
    if let Some(label) = label {
        if label.len() > USER_TRUST_MAX_LABEL_BYTES || label.chars().any(char::is_control) {
            return Err(UserTrustError::BadLabel);
        }
    }
    Ok(())
}

/// Structural checks of a user-trust record: canonical key, key matches the
/// embedded `user_id`, `user_id` is not the owner, label rules, clock
/// version equals `3*t_ms + rank`, and the time is not more than
/// [`USER_TRUST_FUTURE_BOUND_MS`] after `now_ms`.
///
/// # Errors
///
/// Returns the matching [`UserTrustError`].
pub fn check_user_trust_shape(
    key: &str,
    state: &UserTrustState,
    clock_version: u64,
    owner_user_id: &[u8; 32],
    now_ms: u64,
) -> Result<(), UserTrustError> {
    let key_id = parse_user_trust_key(key)?;
    if key_id != state.user_id() {
        return Err(UserTrustError::KeyMismatch);
    }
    if key_id == *owner_user_id {
        return Err(UserTrustError::SelfUser);
    }
    check_label(state.label())?;
    match user_trust_version(state) {
        Some(v) if v == clock_version => {}
        _ => return Err(UserTrustError::BadVersion),
    }
    if state.t_ms() > now_ms.saturating_add(USER_TRUST_FUTURE_BOUND_MS) {
        return Err(UserTrustError::FromFuture);
    }
    Ok(())
}

/// Local mint time: `max(now_ms, prev_t_ms + 1)`, so same-millisecond edits
/// and small backward clock steps strictly outrank the previous record.
///
/// # Errors
///
/// Returns [`UserTrustError::ClockExhausted`] if `prev_t_ms + 1` overflows.
pub fn mint_t_ms(now_ms: u64, prev_t_ms: Option<u64>) -> Result<u64, UserTrustError> {
    match prev_t_ms {
        None => Ok(now_ms),
        Some(prev) => {
            let next = prev.checked_add(1).ok_or(UserTrustError::ClockExhausted)?;
            Ok(now_ms.max(next))
        }
    }
}

/// The winning state per human, projected for gate evaluation.
#[derive(Debug, Default, Clone)]
pub struct UserTrustIndex {
    states: BTreeMap<[u8; 32], UserTrustState>,
}

impl UserTrustIndex {
    /// An empty index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Build from the winning record per key (one state per human).
    #[must_use]
    pub fn from_winners<'a>(states: impl IntoIterator<Item = &'a UserTrustState>) -> Self {
        let mut index = Self::new();
        for s in states {
            index.states.insert(s.user_id(), s.clone());
        }
        index
    }

    /// Set the winning state for its human.
    pub fn set(&mut self, state: UserTrustState) {
        self.states.insert(state.user_id(), state);
    }

    /// The winning state for a human, if any.
    #[must_use]
    pub fn get(&self, user_id: &[u8; 32]) -> Option<&UserTrustState> {
        self.states.get(user_id)
    }

    /// Iterate over all winning states in ascending `user_id` order.
    pub fn values(&self) -> impl Iterator<Item = &UserTrustState> {
        self.states.values()
    }

    /// Whether the human is allowed.
    #[must_use]
    pub fn is_allowed(&self, user_id: &[u8; 32]) -> bool {
        matches!(
            self.states.get(user_id),
            Some(UserTrustState::Allowed { .. })
        )
    }

    /// Whether the human is blocked.
    #[must_use]
    pub fn is_blocked(&self, user_id: &[u8; 32]) -> bool {
        matches!(
            self.states.get(user_id),
            Some(UserTrustState::Blocked { .. })
        )
    }

    /// Number of active allows (the soft-cap count).
    #[must_use]
    pub fn active_allows(&self) -> usize {
        self.states
            .values()
            .filter(|s| matches!(s, UserTrustState::Allowed { .. }))
            .count()
    }

    /// Whether a local mint of `new_state` for its human is within the soft
    /// cap. Only a new active allow counts: blocks, removals and updates to
    /// a human that is already allowed always pass.
    #[must_use]
    pub fn mint_within_soft_cap(&self, new_state: &UserTrustState) -> bool {
        if !matches!(new_state, UserTrustState::Allowed { .. }) {
            return true;
        }
        if self.is_allowed(&new_state.user_id()) {
            return true;
        }
        self.active_allows() < USER_TRUST_ACTIVE_ALLOW_SOFT_CAP
    }
}

/// Existing per-agent trust of the sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerAgentTrust {
    /// The agent itself is blocked.
    Blocked,
    /// The agent itself is trusted/allowed.
    Allowed,
    /// No per-agent decision.
    Unknown,
}

/// Certificate evidence about the sender's human, re-checked by the caller
/// on every evaluation. `None` (or evidence that failed verification) can
/// never match a human.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedCertEvidence {
    /// `cert.user_id()` of a verified certificate that binds the attested
    /// sender, is unexpired and whose sender is not revoked.
    pub user_id: [u8; 32],
}

/// Gate decision contributed by human-level trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserTrustDecision {
    /// Refuse the sender.
    Reject,
    /// Admit the sender as accepted (skip the requests queue).
    Accept,
    /// Human-level trust has no opinion; existing rules decide.
    FallThrough,
}

/// Evaluate human-level trust for a sender.
///
/// Precedence: a per-agent block beats everything here; a blocked human
/// beats every accept path, including a per-agent allow; an allowed human
/// accepts; otherwise fall through.
#[must_use]
pub fn evaluate(
    per_agent: PerAgentTrust,
    evidence: Option<&VerifiedCertEvidence>,
    index: &UserTrustIndex,
) -> UserTrustDecision {
    if per_agent == PerAgentTrust::Blocked {
        return UserTrustDecision::Reject;
    }
    if let Some(ev) = evidence {
        if index.is_blocked(&ev.user_id) {
            return UserTrustDecision::Reject;
        }
        if index.is_allowed(&ev.user_id) {
            return UserTrustDecision::Accept;
        }
    }
    UserTrustDecision::FallThrough
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    fn allowed(u: u8, t: u64) -> UserTrustState {
        UserTrustState::Allowed {
            user_id: [u; 32],
            label: None,
            allowed_at_ms: t,
        }
    }
    fn blocked(u: u8, t: u64) -> UserTrustState {
        UserTrustState::Blocked {
            user_id: [u; 32],
            label: None,
            blocked_at_ms: t,
        }
    }
    fn removed(u: u8, t: u64) -> UserTrustState {
        UserTrustState::Removed {
            user_id: [u; 32],
            deleted_at_ms: t,
        }
    }

    #[test]
    fn version_formula_and_ranks() {
        assert_eq!(allowed(1, 10).rank(), 0);
        assert_eq!(removed(1, 10).rank(), 1);
        assert_eq!(blocked(1, 10).rank(), 2);
        assert_eq!(user_trust_version(&allowed(1, 10)), Some(30));
        assert_eq!(user_trust_version(&removed(1, 10)), Some(31));
        assert_eq!(user_trust_version(&blocked(1, 10)), Some(32));
        assert_eq!(user_trust_version(&allowed(1, 0)), Some(0));
        assert_eq!(USER_TRUST_KIND_BYTE, 0x08);
    }

    #[test]
    fn version_overflow_is_rejected() {
        assert_eq!(user_trust_version(&allowed(1, u64::MAX)), None);
        assert_eq!(
            user_trust_version(&allowed(1, u64::MAX / 3)),
            Some(u64::MAX)
        );
        assert_eq!(user_trust_version(&blocked(1, u64::MAX / 3)), None);
        assert_eq!(user_trust_version(&blocked(1, u64::MAX / 3 + 1)), None);
        let key = user_trust_key(&[0xab; 32]);
        assert_eq!(
            check_user_trust_shape(&key, &allowed(0xab, u64::MAX), 0, &[2; 32], u64::MAX),
            Err(UserTrustError::BadVersion)
        );
    }

    #[test]
    fn later_time_always_beats_earlier_block() {
        // 3*(t+1) + 0 > 3*t + 2
        let later_allow = user_trust_version(&allowed(1, NOW + 1)).unwrap();
        let block = user_trust_version(&blocked(1, NOW)).unwrap();
        assert!(later_allow > block);
    }

    #[test]
    fn same_ms_block_beats_remove_beats_allow() {
        let a = user_trust_version(&allowed(1, NOW)).unwrap();
        let r = user_trust_version(&removed(1, NOW)).unwrap();
        let b = user_trust_version(&blocked(1, NOW)).unwrap();
        assert!(b > r && r > a);
        let clock = |version| crate::owner_sync::RecordClock {
            version,
            signed_at_ms: NOW,
            writer_machine: [0; 32],
        };
        assert!(clock(b).beats(&clock(r)));
        assert!(clock(r).beats(&clock(a)));
        assert!(!clock(a).beats(&clock(b)));
    }

    #[test]
    fn shape_checks() {
        let key = user_trust_key(&[0xab; 32]);
        let owner = [2u8; 32];
        let ok = UserTrustState::Allowed {
            user_id: [0xab; 32],
            label: Some("Ben".into()),
            allowed_at_ms: NOW,
        };
        assert_eq!(
            check_user_trust_shape(&key, &ok, 3 * NOW, &owner, NOW),
            Ok(())
        );
        assert_eq!(
            check_user_trust_shape(&key, &ok, 3 * NOW + 1, &owner, NOW),
            Err(UserTrustError::BadVersion)
        );
        assert_eq!(
            check_user_trust_shape(&user_trust_key(&[3; 32]), &ok, 3 * NOW, &owner, NOW),
            Err(UserTrustError::KeyMismatch)
        );
        assert_eq!(
            check_user_trust_shape(&key, &ok, 3 * NOW, &[0xab; 32], NOW),
            Err(UserTrustError::SelfUser)
        );
        assert_eq!(
            check_user_trust_shape(&key.to_uppercase(), &ok, 3 * NOW, &owner, NOW),
            Err(UserTrustError::BadKey)
        );
        assert_eq!(parse_user_trust_key("abc"), Err(UserTrustError::BadKey));
        assert_eq!(parse_user_trust_key(&key).unwrap(), [0xabu8; 32]);
    }

    #[test]
    fn label_rules() {
        let key = user_trust_key(&[0xab; 32]);
        let with = |label: String| UserTrustState::Blocked {
            user_id: [0xab; 32],
            label: Some(label),
            blocked_at_ms: NOW,
        };
        let v = 3 * NOW + 2;
        assert_eq!(
            check_user_trust_shape(&key, &with("x".repeat(128)), v, &[2; 32], NOW),
            Ok(())
        );
        // 64 two-byte chars = 128 bytes: ok; one more byte: refused.
        assert_eq!(
            check_user_trust_shape(&key, &with("\u{e9}".repeat(64)), v, &[2; 32], NOW),
            Ok(())
        );
        assert_eq!(
            check_user_trust_shape(
                &key,
                &with(format!("{}x", "\u{e9}".repeat(64))),
                v,
                &[2; 32],
                NOW
            ),
            Err(UserTrustError::BadLabel)
        );
        assert_eq!(
            check_user_trust_shape(&key, &with("x".repeat(129)), v, &[2; 32], NOW),
            Err(UserTrustError::BadLabel)
        );
        assert_eq!(
            check_user_trust_shape(&key, &with("a\nb".into()), v, &[2; 32], NOW),
            Err(UserTrustError::BadLabel)
        );
    }

    #[test]
    fn future_bound() {
        let key = user_trust_key(&[0xab; 32]);
        let edge = NOW + USER_TRUST_FUTURE_BOUND_MS;
        assert_eq!(
            check_user_trust_shape(&key, &allowed(0xab, edge), 3 * edge, &[2; 32], NOW),
            Ok(())
        );
        let past = edge + 1;
        assert_eq!(
            check_user_trust_shape(&key, &allowed(0xab, past), 3 * past, &[2; 32], NOW),
            Err(UserTrustError::FromFuture)
        );
    }

    #[test]
    fn mint_clock() {
        assert_eq!(mint_t_ms(NOW, None), Ok(NOW));
        assert_eq!(mint_t_ms(NOW, Some(NOW)), Ok(NOW + 1));
        assert_eq!(mint_t_ms(NOW, Some(NOW + 50)), Ok(NOW + 51));
        assert_eq!(mint_t_ms(NOW, Some(NOW - 50)), Ok(NOW));
        assert_eq!(
            mint_t_ms(NOW, Some(u64::MAX)),
            Err(UserTrustError::ClockExhausted)
        );
    }

    #[test]
    fn tombstone_does_not_resurrect() {
        // Removed at t beats Allowed at t (rank); a later Allowed needs a newer t.
        assert!(
            user_trust_version(&removed(1, NOW)).unwrap()
                > user_trust_version(&allowed(1, NOW)).unwrap()
        );
        let r = removed(1, NOW);
        let index = UserTrustIndex::from_winners([&r]);
        assert!(!index.is_allowed(&[1; 32]));
        assert!(!index.is_blocked(&[1; 32]));
        assert!(index.get(&[1; 32]).is_some());
    }

    #[test]
    fn soft_cap_counts_only_active_allows() {
        let mut index = UserTrustIndex::new();
        for i in 0..USER_TRUST_ACTIVE_ALLOW_SOFT_CAP as u64 {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&i.to_le_bytes());
            id[8] = 1;
            index.set(UserTrustState::Allowed {
                user_id: id,
                label: None,
                allowed_at_ms: NOW,
            });
        }
        index.set(blocked(0xEE, NOW));
        index.set(removed(0xEF, NOW));
        assert_eq!(index.active_allows(), USER_TRUST_ACTIVE_ALLOW_SOFT_CAP);
        assert!(!index.mint_within_soft_cap(&allowed(0xAA, NOW)));
        assert!(index.mint_within_soft_cap(&blocked(0xAA, NOW)));
        assert!(index.mint_within_soft_cap(&removed(0xAA, NOW)));
        let mut id = [0u8; 32];
        id[8] = 1;
        assert!(index.is_allowed(&id));
        assert!(index.mint_within_soft_cap(&UserTrustState::Allowed {
            user_id: id,
            label: Some("edit".into()),
            allowed_at_ms: NOW + 5,
        }));
    }

    #[test]
    fn precedence() {
        let mut index = UserTrustIndex::new();
        index.set(allowed(1, NOW));
        index.set(blocked(2, NOW));
        index.set(removed(3, NOW));
        let ev = |u: u8| VerifiedCertEvidence { user_id: [u; 32] };

        // Per-agent block beats human allow.
        assert_eq!(
            evaluate(PerAgentTrust::Blocked, Some(&ev(1)), &index),
            UserTrustDecision::Reject
        );
        // Blocked human beats per-agent allow.
        assert_eq!(
            evaluate(PerAgentTrust::Allowed, Some(&ev(2)), &index),
            UserTrustDecision::Reject
        );
        // Allowed human accepts an unknown agent.
        assert_eq!(
            evaluate(PerAgentTrust::Unknown, Some(&ev(1)), &index),
            UserTrustDecision::Accept
        );
        // No verified evidence never matches a human.
        assert_eq!(
            evaluate(PerAgentTrust::Unknown, None, &index),
            UserTrustDecision::FallThrough
        );
        // Removed or unknown human falls through.
        assert_eq!(
            evaluate(PerAgentTrust::Unknown, Some(&ev(3)), &index),
            UserTrustDecision::FallThrough
        );
        assert_eq!(
            evaluate(PerAgentTrust::Allowed, Some(&ev(4)), &index),
            UserTrustDecision::FallThrough
        );
        // A later winning state replaces the earlier one.
        index.set(blocked(1, NOW + 1));
        assert_eq!(
            evaluate(PerAgentTrust::Unknown, Some(&ev(1)), &index),
            UserTrustDecision::Reject
        );
    }

    #[test]
    fn state_bincode_roundtrip() {
        for s in [allowed(1, NOW), blocked(2, NOW), removed(3, NOW)] {
            let bytes = bincode::serialize(&s).unwrap();
            let back: UserTrustState = bincode::deserialize(&bytes).unwrap();
            assert_eq!(back, s);
        }
    }
}
