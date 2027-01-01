//! The answer of the DM allow ladder: the trust decision and, for an
//! `Accept`, which rule gave it.

use crate::trust::TrustDecision;

/// The rule that let a sender's direct messages in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DmAcceptReason {
    /// An agent certified by this daemon's own owner.
    SameOwner,
    /// A `Trusted` contact, or a pinned contact on a pinned machine.
    Trusted,
    /// The holder of a current `Dm` ShareGrant.
    ShareGrant,
    /// A synced per-human allow decision ([`crate::user_trust::UserTrustState::Allowed`]).
    AllowedHuman,
    /// A local DM-allow record ([`crate::contacts::DmAllowRecord`]).
    LocalDmAllow,
}

/// One run of the DM allow ladder for an `(agent, machine)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DmAdmission {
    /// The decision for a direct message.
    pub(crate) decision: TrustDecision,
    /// Set exactly when `decision` is `Accept`.
    pub(crate) reason: Option<DmAcceptReason>,
    /// The evidence runtime was busy, so the decision is not final. The
    /// caller must retry or withhold, not refuse.
    pub(crate) evidence_busy: bool,
    without_local_allow: TrustDecision,
}

impl DmAdmission {
    pub(crate) fn accepted(reason: DmAcceptReason) -> Self {
        Self {
            decision: TrustDecision::Accept,
            reason: Some(reason),
            evidence_busy: false,
            without_local_allow: TrustDecision::Accept,
        }
    }

    /// Accepted for direct messages only via synced per-human trust (#2472);
    /// `standing` is what the sender has without human-level allow.
    pub(crate) fn allowed_human(standing: TrustDecision) -> Self {
        Self {
            decision: TrustDecision::Accept,
            reason: Some(DmAcceptReason::AllowedHuman),
            evidence_busy: false,
            without_local_allow: standing,
        }
    }

    /// Accepted for direct messages only; `standing` is what the sender has
    /// without the local record.
    pub(crate) fn local_dm_allow(standing: TrustDecision) -> Self {
        Self {
            decision: TrustDecision::Accept,
            reason: Some(DmAcceptReason::LocalDmAllow),
            evidence_busy: false,
            without_local_allow: standing,
        }
    }

    pub(crate) fn not_accepted(decision: TrustDecision) -> Self {
        Self {
            decision,
            reason: None,
            evidence_busy: false,
            without_local_allow: decision,
        }
    }

    pub(crate) fn busy(decision: TrustDecision) -> Self {
        Self {
            evidence_busy: true,
            ..Self::not_accepted(decision)
        }
    }

    /// The decision for anything other than reading a direct message.
    ///
    /// Neither a local DM-allow record (`LocalDmAllow`) nor a synced per-human
    /// allow (`AllowedHuman`) grants standing for pubsub publishers, rider
    /// targets or typed protocol frames. Exec in particular reads the
    /// decision that arrives with its frame.
    pub(crate) fn beyond_dm(&self) -> TrustDecision {
        self.without_local_allow
    }

    #[cfg(test)]
    pub(crate) fn parts(&self) -> (TrustDecision, bool) {
        (self.decision, self.evidence_busy)
    }
}

#[cfg(test)]
mod tests;
