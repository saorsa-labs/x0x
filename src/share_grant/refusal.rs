//! A recipient's final refusal of a share grant (XX-312 G4).
//!
//! The recipient answers a grant it will never store with
//! [`crate::dm::DmAckOutcome::PayloadRefused`] and one of the codes here. The
//! sender then stops: the delivery is not retried and leaves the redelivery
//! outbox, because the same bytes would get the same answer.
//!
//! Only a sender the recipient accepts is told. A stranger (`Unknown` or
//! `AcceptWithFlag`, the store's own stranger class) gets no ACK for any
//! refusal, so it cannot probe how full the store is.

use crate::dm::DmError;
use crate::dm_inbox::{DmTypedPayloadCompletion, DmTypedPayloadCompletionResult};
use crate::identity::AgentId;
use crate::trust::TrustDecision;

/// Longest code accepted from a peer.
const MAX_CODE_BYTES: usize = 64;

/// Why a recipient refused a grant for good.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GrantRefusal {
    /// The recipient's store is full of grants that are still in force.
    RecipientStoreFull,
    /// The recipient knows the grant is revoked.
    Revoked,
    /// The recipient holds a different grant with this id.
    Conflict,
    /// The grant breaks a grant rule or its signature does not verify.
    Invalid,
    /// `supersedes` names a grant of another issuer or another grantee.
    SupersedesInvalid,
    /// A code this version does not know, from a newer recipient.
    Other(String),
}

impl GrantRefusal {
    /// The wire and API code. `Other` reports a fixed code, so this can be
    /// `'static`; [`Self::code`] has the peer's own text.
    const fn wire_code(&self) -> &'static str {
        match self {
            Self::RecipientStoreFull => "recipient_store_full",
            Self::Revoked => "grant_revoked",
            Self::Conflict => "grant_conflict",
            Self::Invalid => "grant_invalid",
            Self::SupersedesInvalid => "supersedes_invalid",
            Self::Other(_) => "grant_refused",
        }
    }

    /// The machine-readable code.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::Other(code) => code,
            known => known.wire_code(),
        }
    }

    /// Read a peer's code. The text reaches logs and API clients, so anything
    /// but a short `[a-z0-9_]` token becomes `grant_refused`.
    #[must_use]
    pub fn from_code(code: &str) -> Self {
        for known in [
            Self::RecipientStoreFull,
            Self::Revoked,
            Self::Conflict,
            Self::Invalid,
            Self::SupersedesInvalid,
        ] {
            if known.wire_code() == code {
                return known;
            }
        }
        let is_token = !code.is_empty()
            && code.len() <= MAX_CODE_BYTES
            && code
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        Self::Other(if is_token { code } else { "grant_refused" }.to_string())
    }
}

impl std::fmt::Display for GrantRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl serde::Serialize for GrantRefusal {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.code())
    }
}

/// Why one grant send did not end in a durable ACK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantSendError {
    /// The recipient refused the grant for good. Final: never retried.
    Refused(GrantRefusal),
    /// Anything else (offline, timeout, capability wait). Retried.
    Failed(String),
}

impl std::fmt::Display for GrantSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusal) => write!(f, "recipient refused the grant: {refusal}"),
            Self::Failed(reason) => f.write_str(reason),
        }
    }
}

impl From<String> for GrantSendError {
    fn from(reason: String) -> Self {
        Self::Failed(reason)
    }
}

impl From<DmError> for GrantSendError {
    fn from(error: DmError) -> Self {
        match error {
            DmError::RecipientRefusedPayload { code } => {
                Self::Refused(GrantRefusal::from_code(&code))
            }
            other => Self::Failed(other.to_string()),
        }
    }
}

/// One queued delivery that ended in a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedGrantDelivery {
    /// The refused grant.
    pub grant_id: [u8; 32],
    /// The agent that refused it.
    pub recipient: AgentId,
    /// Why.
    pub refusal: GrantRefusal,
}

/// The receiving handler's failure: the reason for the log, and the final
/// refusal when a retry cannot help.
#[derive(Debug)]
pub(crate) struct GrantReceiveError {
    pub(crate) reason: String,
    pub(crate) refusal: Option<GrantRefusal>,
}

impl GrantReceiveError {
    pub(crate) fn refused(refusal: GrantRefusal, reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            refusal: Some(refusal),
        }
    }
}

impl From<String> for GrantReceiveError {
    /// A failure that a later retry could still turn into a delivery.
    fn from(reason: String) -> Self {
        Self {
            reason,
            refusal: None,
        }
    }
}

/// The completion a handler reports: a final refusal is told only to a sender
/// this install accepts; every other failure withholds the ACK.
pub(crate) fn receive_completion(
    result: Result<DmTypedPayloadCompletion, GrantReceiveError>,
    trust: Option<TrustDecision>,
) -> DmTypedPayloadCompletionResult {
    result.or_else(|error| match error.refusal {
        Some(refusal) if trust == Some(TrustDecision::Accept) => {
            Ok(DmTypedPayloadCompletion::Refused(refusal.wire_code()))
        }
        _ => Err(error.reason),
    })
}

#[cfg(test)]
mod tests;
