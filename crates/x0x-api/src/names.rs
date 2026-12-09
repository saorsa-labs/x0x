use serde::{Deserialize, Serialize};

/// The owner label that names this install's owner.
pub const LOCAL_OWNER_LABEL: &str = "me";

/// Labels that can never be bound as an agent, machine or owner petname.
pub const RESERVED_LABELS: [&str; 3] = ["me", "agent", "machine"];

/// Longest label (DNS-label rule).
pub const MAX_LABEL_LEN: usize = 63;

/// Which kind of target a name addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameKind {
    /// An agent (`AgentId`).
    Agent,
    /// A machine (`MachineId`).
    Machine,
}

impl NameKind {
    /// The name prefix (`agent` / `machine`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Machine => "machine",
        }
    }
}

/// Why a name was refused. Every variant is a refusal: nothing resolves.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    /// The input does not follow the grammar.
    #[error("invalid name: {0}")]
    Invalid(String),
    /// A reserved label (`me`, `agent`, `machine`) was used as a label.
    #[error("reserved label: {0}")]
    Reserved(String),
    /// No owner petname, agent or machine by that name.
    #[error("unknown name: {0}")]
    UnknownName(String),
    /// Something claims the name, but without a valid certificate chain,
    /// enrollment or grant.
    #[error("unverified owner: {0}")]
    UnverifiedOwner(String),
    /// Two candidates of one kind carry the name.
    #[error("ambiguous name {name}: candidates {}", candidates.join(", "))]
    AmbiguousName {
        /// The name as given.
        name: String,
        /// Hex ids of every candidate.
        candidates: Vec<String>,
    },
    /// A bare label names both an agent and a machine.
    #[error(
        "ambiguous kind: {0} names both an agent and a machine; retry with agent: or machine:"
    )]
    AmbiguousKind(String),
    /// The name is pinned to a different key than it now resolves to.
    #[error("pin mismatch: {name} is pinned to {pinned} but now resolves to {current}")]
    PinMismatch {
        /// The canonical name (or owner label).
        name: String,
        /// The pinned id (hex).
        pinned: String,
        /// The id it resolves to now (hex).
        current: String,
    },
    /// A machine name was given where only agent targets are accepted.
    ///
    /// `POST /forwards` does not use this: a machine name is a valid forward
    /// target and is pinned (ADR-0074 slice 2). Agent-only resolution still
    /// returns it, and does so before any pin is written.
    #[error("machine names are not accepted here: {0}")]
    MachineTargetUnsupported(String),
    /// The store could not be read or written (fail closed).
    #[error("name store: {0}")]
    Store(String),
}

impl NameError {
    /// Stable machine-readable code for REST bodies.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid_name",
            Self::Reserved(_) => "reserved_label",
            Self::UnknownName(_) => "unknown_name",
            Self::UnverifiedOwner(_) => "unverified_owner",
            Self::AmbiguousName { .. } => "ambiguous_name",
            Self::AmbiguousKind(_) => "ambiguous_kind",
            Self::PinMismatch { .. } => "pin_mismatch",
            Self::MachineTargetUnsupported(_) => "machine_target_unsupported",
            Self::Store(_) => "name_store",
        }
    }
}

/// Validate one DNS label (`[a-z0-9-]`, 1–63, no edge hyphen).
///
/// # Errors
/// [`NameError::Invalid`] naming the rule broken.
pub fn validate_label(label: &str) -> Result<(), NameError> {
    if label.is_empty() {
        return Err(NameError::Invalid("empty label".into()));
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(NameError::Invalid(format!(
            "label longer than {MAX_LABEL_LEN} characters"
        )));
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(NameError::Invalid(format!(
            "{label:?}: labels are lowercase [a-z0-9-]"
        )));
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(NameError::Invalid(format!(
            "{label:?}: a label cannot start or end with '-'"
        )));
    }
    Ok(())
}

fn is_reserved(label: &str) -> bool {
    RESERVED_LABELS.contains(&label)
}

/// A parsed `[agent:|machine:]<label>.<owner>` name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameRef {
    /// Explicit kind prefix, if any.
    pub kind: Option<NameKind>,
    /// The agent or machine label.
    pub label: String,
    /// The owner label (`me` or a local petname).
    pub owner: String,
}

impl NameRef {
    /// Parse a name. No trimming or case folding: anything outside the
    /// grammar is refused.
    ///
    /// # Errors
    /// [`NameError::Invalid`] or [`NameError::Reserved`].
    pub fn parse(raw: &str) -> Result<Self, NameError> {
        let (kind, rest) = if let Some(rest) = raw.strip_prefix("agent:") {
            (Some(NameKind::Agent), rest)
        } else if let Some(rest) = raw.strip_prefix("machine:") {
            (Some(NameKind::Machine), rest)
        } else {
            (None, raw)
        };
        if rest.contains(':') {
            return Err(NameError::Invalid(format!(
                "{raw:?}: the only prefixes are agent: and machine:"
            )));
        }
        let mut parts = rest.split('.');
        let (Some(label), Some(owner), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(NameError::Invalid(format!(
                "{raw:?}: expected [agent:|machine:]<label>.<owner>"
            )));
        };
        validate_label(label)?;
        validate_label(owner)?;
        if is_reserved(label) {
            return Err(NameError::Reserved(label.to_string()));
        }
        if owner != LOCAL_OWNER_LABEL && is_reserved(owner) {
            return Err(NameError::Reserved(owner.to_string()));
        }
        Ok(Self {
            kind,
            label: label.to_string(),
            owner: owner.to_string(),
        })
    }

    /// Whether the owner part is `me`.
    #[must_use]
    pub fn is_local_owner(&self) -> bool {
        self.owner == LOCAL_OWNER_LABEL
    }

    /// The canonical, kind-prefixed spelling used as the pin key.
    #[must_use]
    pub fn canonical(&self, kind: NameKind) -> String {
        format!("{}:{}.{}", kind.as_str(), self.label, self.owner)
    }
}

impl std::fmt::Display for NameRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            Some(kind) => write!(f, "{}:{}.{}", kind.as_str(), self.label, self.owner),
            None => write!(f, "{}.{}", self.label, self.owner),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_validate_name_refs() {
        let bare = NameRef::parse("alice.me").unwrap();
        assert_eq!(bare.kind, None);
        assert_eq!(bare.label, "alice");
        assert_eq!(bare.owner, "me");
        assert!(bare.is_local_owner());
        assert_eq!(bare.canonical(NameKind::Agent), "agent:alice.me");
        assert_eq!(bare.to_string(), "alice.me");

        let explicit = NameRef::parse("machine:box-1.bob").unwrap();
        assert_eq!(explicit.kind, Some(NameKind::Machine));
        assert!(!explicit.is_local_owner());
        assert_eq!(explicit.to_string(), "machine:box-1.bob");

        assert!(matches!(
            NameRef::parse("me.bob"),
            Err(NameError::Reserved(_))
        ));
        assert!(matches!(
            NameRef::parse("box.agent"),
            Err(NameError::Reserved(_))
        ));
        assert!(matches!(
            NameRef::parse("Bad.me"),
            Err(NameError::Invalid(_))
        ));
        assert!(matches!(validate_label("-bad"), Err(NameError::Invalid(_))));
        assert!(matches!(
            validate_label(&"a".repeat(64)),
            Err(NameError::Invalid(_))
        ));
    }
}
