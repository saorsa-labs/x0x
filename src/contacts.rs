//! Contact store with trust levels for message filtering.
//!
//! The contact store maintains a local database of known agents with
//! associated trust levels. When integrated with [`crate::gossip::PubSubManager`],
//! messages from blocked senders are dropped and messages from unknown
//! senders are tagged with their trust level.
//!
//! ## Key Revocation
//!
//! When a peer's key is compromised, the `ContactStore::revoke` method
//! permanently marks that key as revoked. Revoked keys are persisted to disk
//! alongside contacts and cannot be un-revoked by calling `ContactStore::set_trust`.
//! The gossip layer checks revocation status before delivering messages.
//!
//! # Machine Records and Identity Pinning
//!
//! Each contact can have one or more `MachineRecord` entries that track the
//! machines an agent has been observed running on. When an agent's
//! `IdentityType` is set to `Pinned`, messages are only
//! accepted from machine IDs that appear in the contact's machine list.
//!
//! # Who becomes a contact
//!
//! An identity announcement does not create a contact (#2384). A stranger
//! stays in the discovery caches, which are bounded and expire. An agent
//! becomes a contact when the owner adds, trusts, blocks, revokes or pins
//! it, or when this daemon sends it a direct message or the owner accepts
//! one from it. An announcement refreshes the machine records of an agent
//! that is already a contact.

use crate::identity::{AgentId, MachineId, UserId};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Trust level assigned to a contact.
///
/// Controls how messages from this agent are handled:
/// - `Blocked`: Silently dropped, never rebroadcast; DMs refused
/// - `Unknown`: Gossip delivered with unknown flag; DMs held as a request or refused
/// - `Known`: Evaluates to `AcceptWithFlag` (gossip delivered with flag, **not**
///   DMs — the DM inbox delivers only `Trusted`, a verified same-owner agent,
///   or a current `Dm` share grant; `Known` is held as a DM request when the
///   sender has a verified owner certificate, and refused otherwise)
/// - `Trusted`: Full delivery (gossip and DMs), can trigger actions
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustLevel {
    /// Messages silently dropped, never rebroadcast.
    Blocked,
    /// Default for new senders — gossip delivered with unknown flag; DMs held or refused.
    #[default]
    Unknown,
    /// Seen before — evaluates to `AcceptWithFlag`; not enough to deliver DMs directly.
    Known,
    /// Friend — full message delivery (gossip and DMs), can trigger actions.
    Trusted,
}

impl std::fmt::Display for TrustLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Blocked => write!(f, "blocked"),
            Self::Unknown => write!(f, "unknown"),
            Self::Known => write!(f, "known"),
            Self::Trusted => write!(f, "trusted"),
        }
    }
}

impl std::str::FromStr for TrustLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "blocked" => Ok(Self::Blocked),
            "unknown" => Ok(Self::Unknown),
            "known" => Ok(Self::Known),
            "trusted" => Ok(Self::Trusted),
            _ => Err(format!(
                "invalid trust level: {s} (valid values: blocked, unknown, known, trusted)"
            )),
        }
    }
}

impl TrustLevel {
    /// Numeric rank for ordering: Blocked(0) < Unknown(1) < Known(2) < Trusted(3).
    ///
    /// Used by `IntroductionCard` trust gating to decide whether a peer's
    /// trust level meets or exceeds a service's `min_trust` requirement.
    #[must_use]
    pub fn rank(self) -> u8 {
        match self {
            Self::Blocked => 0,
            Self::Unknown => 1,
            Self::Known => 2,
            Self::Trusted => 3,
        }
    }
}

/// How strongly we identify and constrain this contact's machine.
///
/// Controls whether machine identity is taken into account when accepting
/// messages from this contact:
///
/// - `Anonymous`: No machine constraint — agent is trusted regardless of machine.
/// - `Known`: Machine seen but not pinned — accepted from any known machine.
/// - `Trusted`: Trusted identity; accepted from any machine.
/// - `Pinned`: Messages only accepted from machine IDs that appear in the
///   contact's machine list with `pinned: true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityType {
    /// No machine information — agent is trusted regardless of machine.
    #[default]
    Anonymous,
    /// Machine seen but not pinned — accepted from any known machine.
    Known,
    /// Trusted identity; accepted from any machine.
    Trusted,
    /// Pinned to specific machine(s) — only those machine_ids are accepted.
    Pinned,
}

impl std::fmt::Display for IdentityType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Anonymous => write!(f, "anonymous"),
            Self::Known => write!(f, "known"),
            Self::Trusted => write!(f, "trusted"),
            Self::Pinned => write!(f, "pinned"),
        }
    }
}

impl std::str::FromStr for IdentityType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "anonymous" => Ok(Self::Anonymous),
            "known" => Ok(Self::Known),
            "trusted" => Ok(Self::Trusted),
            "pinned" => Ok(Self::Pinned),
            _ => Err(format!("invalid identity type: {s}")),
        }
    }
}

/// A record of a known machine for a contact.
///
/// Tracks the machines an agent has been observed running on.
/// When the contact's [`IdentityType`] is [`IdentityType::Pinned`],
/// only machines with `pinned: true` will have their messages accepted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineRecord {
    /// Machine identity (SHA-256 of ML-DSA-65 public key).
    pub machine_id: MachineId,
    /// Human-readable label for this machine.
    pub label: Option<String>,
    /// Unix timestamp when first seen.
    pub first_seen: u64,
    /// Unix timestamp when last seen.
    pub last_seen: u64,
    /// Whether to reject messages from other machines for this contact.
    pub pinned: bool,
}

impl MachineRecord {
    /// Create a new `MachineRecord` with the current time as both `first_seen` and `last_seen`.
    #[must_use]
    pub fn new(machine_id: MachineId, label: Option<String>) -> Self {
        let now = now_secs();
        Self {
            machine_id,
            label,
            first_seen: now,
            last_seen: now,
            pinned: false,
        }
    }
}

/// A contact entry in the store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contact {
    /// The agent's unique identifier.
    pub agent_id: AgentId,
    /// Trust level for this contact.
    pub trust_level: TrustLevel,
    /// Human-readable label (e.g., "David's Fae").
    pub label: Option<String>,
    /// Unix timestamp when the contact was added.
    pub added_at: u64,
    /// Unix timestamp of last message seen from this contact.
    pub last_seen: Option<u64>,
    /// How machine identity is applied to this contact.
    #[serde(default)]
    pub identity_type: IdentityType,
    /// Known machines for this contact.
    #[serde(default)]
    pub machines: Vec<MachineRecord>,
    /// Last imported direct-message capability for this contact.
    ///
    /// Mesh capability adverts are transient. Persisting card-imported
    /// capabilities lets senders keep using a verified out-of-band card when
    /// the advert cache misses after restart or under gossip pressure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_capabilities: Option<crate::dm::DmCapabilities>,
}

/// A record of a key revocation event.
///
/// Revocations are permanent — once a key is revoked it cannot be
/// un-revoked. The record captures who revoked the key, when, and why.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationRecord {
    /// The revoked agent's identifier.
    pub agent_id: AgentId,
    /// Human-readable reason for the revocation.
    pub reason: String,
    /// Unix timestamp when the revocation was issued.
    pub timestamp: u64,
    /// The agent that issued the revocation (for audit trails).
    pub revoker_id: Option<AgentId>,
}

/// A record that this daemon exchanged a direct message with an agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct InteractionRecord {
    agent_id: AgentId,
    /// Unix timestamp of the first recorded interaction.
    at: u64,
}

/// A local decision to accept direct messages from one agent.
///
/// It is unsigned and never leaves this daemon, so it works without a
/// `user.key`. It admits direct messages only: the contact's trust level does
/// not change, and [`crate::trust::TrustEvaluator`] does not read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmAllowRecord {
    /// The agent whose direct messages are accepted.
    pub agent_id: AgentId,
    /// The verified owner of the agent when it was allowed. The record has no
    /// effect while the agent's verified owner is anyone else, or cannot be
    /// verified. `None` when the agent had no verified owner: the record then
    /// names the agent key alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<UserId>,
    /// Unix timestamp when the agent was allowed.
    pub allowed_at: u64,
}

/// Why [`ContactStore::allow_dm`] stored nothing.
#[derive(Debug, thiserror::Error)]
pub enum DmAllowError {
    /// The contact is `Blocked` or its key is revoked.
    #[error("the agent is blocked or revoked")]
    Blocked,
    /// The contacts file could not be written.
    #[error("cannot save the contacts file: {0}")]
    Storage(#[from] std::io::Error),
}

/// What [`ContactStore::admit_from_card`] changed, so that it can be undone.
#[derive(Debug)]
pub struct CardAdmission {
    allow: DmAllowRecord,
    previous_allow: Option<DmAllowRecord>,
    admitted: Contact,
    previous: Option<Contact>,
    previous_card_time: Option<u64>,
    previous_card_label: bool,
    admitted_card_label: bool,
}

impl CardAdmission {
    #[must_use]
    pub(crate) fn agent_id(&self) -> AgentId {
        self.allow.agent_id
    }
}

/// When the card that last set a contact's card fields was created.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CardTimeRecord {
    agent_id: AgentId,
    /// Unix seconds, from the signed card.
    created_at: u64,
}

/// Shortest time between two saves that only an identity announcement caused.
const ANNOUNCE_SAVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Persistent contact store backed by a JSON file.
///
/// Thread-safe access is managed externally (e.g., via `Arc<RwLock<ContactStore>>`).
#[derive(Debug)]
pub struct ContactStore {
    contacts: HashMap<[u8; 32], Contact>,
    revoked_keys: HashSet<[u8; 32]>,
    revocations: Vec<RevocationRecord>,
    /// Agents this daemon sent a direct message to, or accepted one from,
    /// with the time of the first one. An entry keeps its contact out of
    /// [`Self::prune_candidates`].
    interactions: HashMap<[u8; 32], u64>,
    /// Contacts whose label the local user set. A label without an entry may
    /// be a name the peer chose, for example from an imported card.
    local_labels: HashSet<[u8; 32]>,
    /// Contacts whose current label was written by a card import or
    /// [`Self::admit_from_card`]. Additive provenance separating card labels
    /// from legacy pre-provenance labels (#2977).
    card_labels: HashSet<[u8; 32]>,
    /// Local DM-allow records. Never holds a blocked or revoked agent.
    dm_allows: HashMap<[u8; 32], DmAllowRecord>,
    /// `created_at` of the card each contact's label and capabilities come
    /// from. A contact stored by an older daemon has no entry.
    card_times: HashMap<[u8; 32], u64>,
    /// Whether the one-time removal of announce-created contacts has run.
    announce_prune_done: bool,
    storage_path: PathBuf,
    /// ADR-0074 §4: woken on every persisted change so live tailnet streams
    /// are re-checked promptly after a trust change. `None` wakes nothing.
    change_notify: Option<std::sync::Arc<tokio::sync::Notify>>,
    /// When the file was last written. Limits the saves that identity
    /// announcements cause ([`ANNOUNCE_SAVE_INTERVAL`]).
    last_save: Option<std::time::Instant>,
}

/// Serializable format for the contacts file.
#[derive(Serialize, Deserialize)]
struct ContactsFile {
    contacts: Vec<Contact>,
    #[serde(default)]
    revocations: Vec<RevocationRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    interactions: Vec<InteractionRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    local_labels: Vec<AgentId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    card_labels: Vec<AgentId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dm_allows: Vec<DmAllowRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    card_times: Vec<CardTimeRecord>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    announce_prune_done: bool,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Maximum UTF-8 byte length for a local contact label.
pub const MAX_CONTACT_LABEL_BYTES: usize = 128;

/// Validate and normalize a local contact label.
///
/// Trims surrounding whitespace. Empty or whitespace-only input returns
/// `Ok(None)` (clear). Rejects labels longer than [`MAX_CONTACT_LABEL_BYTES`]
/// bytes or containing control characters.
///
/// # Errors
///
/// Returns an error string when the trimmed label exceeds
/// [`MAX_CONTACT_LABEL_BYTES`] bytes or contains control characters.
pub fn validate_contact_label(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_CONTACT_LABEL_BYTES {
        return Err(format!(
            "label exceeds maximum length of {MAX_CONTACT_LABEL_BYTES} bytes"
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err("label must not contain control characters".to_string());
    }
    Ok(Some(trimmed.to_string()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LabelProvenance {
    Local,
    Card,
    Unproven,
}

impl ContactStore {
    /// Create a new contact store backed by the given file path.
    ///
    /// If the file exists, contacts are loaded from it. Otherwise,
    /// an empty store is created.
    pub fn new(storage_path: PathBuf) -> Self {
        let mut store = Self {
            contacts: HashMap::new(),
            revoked_keys: HashSet::new(),
            revocations: Vec::new(),
            interactions: HashMap::new(),
            local_labels: HashSet::new(),
            card_labels: HashSet::new(),
            dm_allows: HashMap::new(),
            card_times: HashMap::new(),
            announce_prune_done: false,
            storage_path,
            change_notify: None,
            last_save: None,
        };
        // Best-effort load from disk
        let _ = store.load();
        store
    }

    /// Add or update a contact.
    ///
    /// If the agent's key has been revoked, the contact is added with
    /// trust level forced to `Blocked`.
    ///
    /// The label is not treated as set by the local user. Use
    /// [`Self::add_with_local_label`] for a label the local user chose, or
    /// [`Self::add_with_card_label`] for a label written from an agent card.
    pub fn add(&mut self, contact: Contact) {
        self.insert_contact(contact, LabelProvenance::Unproven);
    }

    /// Add or update a contact whose label the local user chose, so that
    /// [`Self::local_label`] returns it. Otherwise the same as [`Self::add`].
    pub fn add_with_local_label(&mut self, contact: Contact) {
        self.insert_contact(contact, LabelProvenance::Local);
    }

    /// Add or update a contact whose label was written from an imported card,
    /// recording it in `card_labels` so it is distinguished from legacy labels.
    pub fn add_with_card_label(&mut self, contact: Contact) {
        self.insert_contact(contact, LabelProvenance::Card);
    }

    fn insert_contact(&mut self, mut contact: Contact, provenance: LabelProvenance) {
        if self.revoked_keys.contains(&contact.agent_id.0) {
            contact.trust_level = TrustLevel::Blocked;
        }
        // Auto-upgrade identity_type from Anonymous when trust is elevated,
        // so the UI doesn't show a contradictory "Anonymous + Trusted" state.
        if matches!(contact.trust_level, TrustLevel::Known | TrustLevel::Trusted)
            && contact.identity_type == IdentityType::Anonymous
        {
            contact.identity_type = IdentityType::Known;
        }
        let has_label = contact
            .label
            .as_deref()
            .is_some_and(|label| !label.trim().is_empty());
        match (provenance, has_label) {
            (LabelProvenance::Local, true) => {
                self.local_labels.insert(contact.agent_id.0);
                self.card_labels.remove(&contact.agent_id.0);
            }
            (LabelProvenance::Card, true) => {
                self.card_labels.insert(contact.agent_id.0);
                self.local_labels.remove(&contact.agent_id.0);
            }
            _ => {
                self.local_labels.remove(&contact.agent_id.0);
                self.card_labels.remove(&contact.agent_id.0);
            }
        }
        if contact.trust_level == TrustLevel::Blocked {
            self.dm_allows.remove(&contact.agent_id.0);
        }
        self.contacts.insert(contact.agent_id.0, contact);
        let _ = self.save();
    }

    /// The contact's label, only when the local user set it.
    ///
    /// A label that cannot be proven local returns `None`: one from an
    /// imported card, or one stored before this provenance was recorded.
    #[must_use]
    pub fn local_label(&self, agent_id: &AgentId) -> Option<&str> {
        if !self.local_labels.contains(&agent_id.0) {
            return None;
        }
        self.get(agent_id)?.label.as_deref()
    }

    /// Whether the contact's label is proven to have been set by the local user.
    #[must_use]
    pub fn is_local_label(&self, agent_id: &AgentId) -> bool {
        self.local_labels.contains(&agent_id.0)
            && self
                .get(agent_id)
                .and_then(|c| c.label.as_deref())
                .is_some()
    }

    /// The contact's label, only when it was written by a card import or
    /// [`Self::admit_from_card`].
    #[must_use]
    pub fn card_label(&self, agent_id: &AgentId) -> Option<&str> {
        if !self.card_labels.contains(&agent_id.0) || self.local_labels.contains(&agent_id.0) {
            return None;
        }
        self.get(agent_id)?.label.as_deref()
    }

    /// Whether the contact's label was written by a card import or
    /// [`Self::admit_from_card`].
    #[must_use]
    pub fn is_card_label(&self, agent_id: &AgentId) -> bool {
        self.card_label(agent_id).is_some()
    }

    /// Remove a contact by agent ID.
    ///
    /// Returns the removed contact, if it existed.
    /// Note: removing a contact does NOT remove a revocation.
    pub fn remove(&mut self, agent_id: &AgentId) -> Option<Contact> {
        let result = self.contacts.remove(&agent_id.0);
        if result.is_some() {
            self.interactions.remove(&agent_id.0);
            self.local_labels.remove(&agent_id.0);
            self.card_labels.remove(&agent_id.0);
            self.dm_allows.remove(&agent_id.0);
            self.card_times.remove(&agent_id.0);
            let _ = self.save();
        }
        result
    }

    /// Accept direct messages from `agent_id`, bound to its verified `owner`.
    ///
    /// Creates an `Unknown` contact when there is none, and replaces an
    /// earlier record. Returns the new record and the one it replaced.
    ///
    /// # Errors
    ///
    /// [`DmAllowError::Blocked`] for a blocked or revoked agent, and
    /// [`DmAllowError::Storage`] when the record cannot be saved. Neither
    /// changes the store.
    pub fn allow_dm(
        &mut self,
        agent_id: &AgentId,
        owner: Option<UserId>,
    ) -> Result<(DmAllowRecord, Option<DmAllowRecord>), DmAllowError> {
        if self.is_blocked(agent_id) || self.is_revoked(agent_id) {
            return Err(DmAllowError::Blocked);
        }
        let now = now_secs();
        let created = !self.contains(agent_id);
        if created {
            self.contacts.insert(
                agent_id.0,
                Contact {
                    agent_id: *agent_id,
                    trust_level: TrustLevel::Unknown,
                    label: None,
                    added_at: now,
                    last_seen: None,
                    identity_type: IdentityType::default(),
                    machines: Vec::new(),
                    dm_capabilities: None,
                },
            );
        }
        let record = DmAllowRecord {
            agent_id: *agent_id,
            owner,
            allowed_at: now,
        };
        let previous = self.dm_allows.insert(agent_id.0, record);
        if let Err(error) = self.save() {
            self.restore_dm_allow(agent_id, previous);
            if created {
                self.contacts.remove(&agent_id.0);
            }
            return Err(error.into());
        }
        Ok((record, previous))
    }

    /// Undo [`Self::allow_dm`]: put `previous` back if `written` is still the
    /// stored record. A later change, such as a block, stays.
    ///
    /// # Errors
    ///
    /// When the contacts file cannot be written.
    pub fn undo_allow_dm(
        &mut self,
        written: &DmAllowRecord,
        previous: Option<DmAllowRecord>,
    ) -> std::io::Result<()> {
        if self.dm_allow(&written.agent_id) != Some(*written) {
            return Ok(());
        }
        self.restore_dm_allow(&written.agent_id, previous);
        self.save()
    }

    /// Add the contact of an approved contact request: at most `Known`, with a
    /// local DM-allow bound to `owner`. The caller has verified `card`, and
    /// that it is the card of `agent_id`.
    ///
    /// An existing trust level is never lowered, and a label the local user set
    /// stays. The card replaces a stored label or capability only if it is newer
    /// than the card that one came from. When that is unknown, it only fills in
    /// what is missing.
    ///
    /// # Errors
    ///
    /// [`DmAllowError::Blocked`] for a blocked or revoked agent, and
    /// [`DmAllowError::Storage`] when the contacts file cannot be written.
    /// Neither changes the store.
    pub fn admit_from_card(
        &mut self,
        agent_id: &AgentId,
        card: &crate::groups::card::AgentCard,
        owner: Option<UserId>,
    ) -> Result<CardAdmission, DmAllowError> {
        if self.is_blocked(agent_id) || self.is_revoked(agent_id) {
            return Err(DmAllowError::Blocked);
        }
        let now = now_secs();
        let previous = self.get(agent_id).cloned();
        let previous_card_time = self.card_times.get(&agent_id.0).copied();
        let previous_card_label = self.card_labels.contains(&agent_id.0);
        let is_newer =
            previous.is_none() || previous_card_time.is_some_and(|time| card.created_at > time);
        let mut contact = previous.clone().unwrap_or_else(|| Contact {
            agent_id: *agent_id,
            trust_level: TrustLevel::Unknown,
            label: None,
            added_at: now,
            last_seen: None,
            identity_type: IdentityType::default(),
            machines: Vec::new(),
            dm_capabilities: None,
        });
        if contact.trust_level == TrustLevel::Unknown {
            contact.trust_level = TrustLevel::Known;
        }
        if contact.identity_type == IdentityType::Anonymous {
            contact.identity_type = IdentityType::Known;
        }
        let may_label = is_newer && !self.local_labels.contains(&agent_id.0);
        if (may_label || contact.label.is_none()) && !card.display_name.trim().is_empty() {
            contact.label = Some(card.display_name.clone());
            self.local_labels.remove(&agent_id.0);
            self.card_labels.insert(agent_id.0);
        }
        if (is_newer || contact.dm_capabilities.is_none()) && card.dm_capabilities.is_some() {
            contact.dm_capabilities.clone_from(&card.dm_capabilities);
        }
        if is_newer {
            self.card_times.insert(agent_id.0, card.created_at);
        }
        let allow = DmAllowRecord {
            agent_id: *agent_id,
            owner,
            allowed_at: now,
        };
        let admitted_card_label = self.card_labels.contains(&agent_id.0);
        let admission = CardAdmission {
            allow,
            previous_allow: self.dm_allows.insert(agent_id.0, allow),
            admitted: contact.clone(),
            previous,
            previous_card_time,
            previous_card_label,
            admitted_card_label,
        };
        self.contacts.insert(agent_id.0, contact);
        if let Err(error) = self.save() {
            self.revert_admission(admission);
            return Err(error.into());
        }
        Ok(admission)
    }

    /// Undo [`Self::admit_from_card`]. Does nothing if the DM-allow, the trust
    /// level or the label changed since: a later decision, such as a block, stays.
    ///
    /// # Errors
    ///
    /// When the contacts file cannot be written.
    pub fn undo_admission(&mut self, admission: CardAdmission) -> std::io::Result<()> {
        let agent_id = admission.allow.agent_id;
        let untouched = self.dm_allow(&agent_id) == Some(admission.allow)
            && self.card_labels.contains(&agent_id.0) == admission.admitted_card_label
            && self.get(&agent_id).is_some_and(|contact| {
                contact.trust_level == admission.admitted.trust_level
                    && contact.label == admission.admitted.label
            });
        if !untouched {
            return Ok(());
        }
        self.revert_admission(admission);
        self.save()
    }

    fn revert_admission(&mut self, admission: CardAdmission) {
        let agent_id = admission.allow.agent_id;
        self.restore_dm_allow(&agent_id, admission.previous_allow);
        match admission.previous_card_time {
            Some(time) => self.card_times.insert(agent_id.0, time),
            None => self.card_times.remove(&agent_id.0),
        };
        if admission.previous_card_label {
            self.card_labels.insert(agent_id.0);
        } else {
            self.card_labels.remove(&agent_id.0);
        }
        match (admission.previous, self.contacts.get_mut(&agent_id.0)) {
            (Some(previous), Some(contact)) => {
                contact.trust_level = previous.trust_level;
                contact.identity_type = previous.identity_type;
                contact.label = previous.label;
                contact.dm_capabilities = previous.dm_capabilities;
            }
            _ => {
                self.contacts.remove(&agent_id.0);
            }
        }
    }

    /// Record that the card fields of `agent_id` come from a card created at
    /// `created_at`. The next save writes it.
    pub fn set_card_time(&mut self, agent_id: &AgentId, created_at: u64) {
        self.card_times.insert(agent_id.0, created_at);
    }

    fn restore_dm_allow(&mut self, agent_id: &AgentId, previous: Option<DmAllowRecord>) {
        match previous {
            Some(previous) => self.dm_allows.insert(agent_id.0, previous),
            None => self.dm_allows.remove(&agent_id.0),
        };
    }

    /// Remove the DM-allow record of `agent_id`. Returns whether there was one.
    ///
    /// # Errors
    ///
    /// When the contacts file cannot be written. The record is then gone from
    /// memory but comes back at the next start.
    pub fn remove_dm_allow(&mut self, agent_id: &AgentId) -> std::io::Result<bool> {
        let removed = self.dm_allows.remove(&agent_id.0).is_some();
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    /// The DM-allow record of `agent_id`; never one for a blocked or revoked
    /// agent.
    ///
    /// The record alone admits nothing: its owner binding must still hold.
    #[must_use]
    pub fn dm_allow(&self, agent_id: &AgentId) -> Option<DmAllowRecord> {
        if self.is_blocked(agent_id) || self.is_revoked(agent_id) {
            return None;
        }
        self.dm_allows.get(&agent_id.0).copied()
    }

    /// Set the trust level for an existing contact, or create a new entry.
    ///
    /// If the agent's key has been revoked, the trust level is forced to
    /// `Blocked` regardless of the requested level.
    pub fn set_trust(&mut self, agent_id: &AgentId, trust_level: TrustLevel) {
        let effective_trust = if self.revoked_keys.contains(&agent_id.0) {
            TrustLevel::Blocked
        } else {
            trust_level
        };
        let entry = self.contacts.entry(agent_id.0).or_insert_with(|| Contact {
            agent_id: *agent_id,
            trust_level: effective_trust,
            label: None,
            added_at: now_secs(),
            last_seen: None,
            identity_type: IdentityType::default(),
            machines: Vec::new(),
            dm_capabilities: None,
        });
        entry.trust_level = effective_trust;
        if effective_trust == TrustLevel::Blocked {
            self.dm_allows.remove(&agent_id.0);
        }
        // When elevating trust to Known or Trusted, auto-upgrade identity_type
        // from the default Anonymous so the UI doesn't show a contradictory state.
        if matches!(effective_trust, TrustLevel::Known | TrustLevel::Trusted)
            && entry.identity_type == IdentityType::Anonymous
        {
            entry.identity_type = IdentityType::Known;
        }
        let _ = self.save();
    }

    /// Revoke an agent's key permanently.
    ///
    /// This adds the key to the revoked set, sets the contact's trust
    /// level to `Blocked`, and persists a [`RevocationRecord`] to disk.
    /// Once revoked, the key cannot be un-revoked via [`set_trust`](Self::set_trust).
    pub fn revoke(&mut self, agent_id: &AgentId, reason: &str) {
        if self.revoked_keys.contains(&agent_id.0) {
            return;
        }
        self.revoked_keys.insert(agent_id.0);
        self.revocations.push(RevocationRecord {
            agent_id: *agent_id,
            reason: reason.to_string(),
            timestamp: now_secs(),
            revoker_id: None,
        });
        self.set_trust(agent_id, TrustLevel::Blocked);
    }

    /// Revoke an agent's key with an explicit revoker identity.
    ///
    /// Same as [`revoke`](Self::revoke) but also records who issued the
    /// revocation, useful for audit trails.
    pub fn revoke_with_revoker(&mut self, agent_id: &AgentId, reason: &str, revoker_id: &AgentId) {
        if self.revoked_keys.contains(&agent_id.0) {
            return;
        }
        self.revoked_keys.insert(agent_id.0);
        self.revocations.push(RevocationRecord {
            agent_id: *agent_id,
            reason: reason.to_string(),
            timestamp: now_secs(),
            revoker_id: Some(*revoker_id),
        });
        self.set_trust(agent_id, TrustLevel::Blocked);
    }

    /// Check if an agent's key has been revoked.
    pub fn is_revoked(&self, agent_id: &AgentId) -> bool {
        self.revoked_keys.contains(&agent_id.0)
    }

    /// Get all revocation records.
    pub fn revocations(&self) -> &[RevocationRecord] {
        &self.revocations
    }

    /// Get a contact by agent ID.
    pub fn get(&self, agent_id: &AgentId) -> Option<&Contact> {
        self.contacts.get(&agent_id.0)
    }

    /// Get a mutable reference to a contact by agent ID.
    ///
    /// Wakes ADR-0074 §4 reauth when `change_notify` is set. A `&mut Contact`
    /// cannot report which fields change, so every mutable access is a
    /// conservative recheck. Callers typically hold an external `RwLock`
    /// across the mutation, so reauth that reads contacts waits until unlock
    /// (after e.g. `Blocked` is set). Persisting mutators such as
    /// [`Self::set_trust`] / [`Self::remove`] also notify via `save`.
    pub fn get_mut(&mut self, agent_id: &AgentId) -> Option<&mut Contact> {
        if let Some(notify) = &self.change_notify {
            notify.notify_one();
        }
        self.contacts.get_mut(&agent_id.0)
    }

    /// Wake `notify` on every future change to the store (ADR-0074 §4
    /// open-stream re-check). Replaces any previously installed notifier.
    pub(crate) fn set_change_notify(&mut self, notify: std::sync::Arc<tokio::sync::Notify>) {
        self.change_notify = Some(notify);
    }

    /// List all contacts.
    pub fn list(&self) -> Vec<&Contact> {
        self.contacts.values().collect()
    }

    /// Check if an agent is trusted (trust level `Trusted`).
    pub fn is_trusted(&self, agent_id: &AgentId) -> bool {
        self.contacts
            .get(&agent_id.0)
            .map(|c| c.trust_level == TrustLevel::Trusted)
            .unwrap_or(false)
    }

    /// Check if an agent is blocked.
    pub fn is_blocked(&self, agent_id: &AgentId) -> bool {
        self.contacts
            .get(&agent_id.0)
            .map(|c| c.trust_level == TrustLevel::Blocked)
            .unwrap_or(false)
    }

    /// Get the trust level for an agent, defaulting to `Unknown`.
    pub fn trust_level(&self, agent_id: &AgentId) -> TrustLevel {
        self.contacts
            .get(&agent_id.0)
            .map(|c| c.trust_level)
            .unwrap_or(TrustLevel::Unknown)
    }

    /// Update the last_seen timestamp for a contact.
    pub fn touch(&mut self, agent_id: &AgentId) {
        if let Some(contact) = self.contacts.get_mut(&agent_id.0) {
            contact.last_seen = Some(now_secs());
            let _ = self.save();
        }
    }

    /// Refresh a contact from an authenticated identity announcement.
    ///
    /// Returns `true` if the announced machine is new for the contact. An
    /// agent that is not a contact is not added: it stays in the discovery
    /// caches (#2384).
    ///
    /// For a contact, a known machine gets a new `last_seen` in memory, and
    /// no write. A machine that is new gets a record, and the file is
    /// written at most once per 60 seconds for such records.
    /// A record that falls inside the interval stays in memory, and the next
    /// save of any kind writes it. A lost one comes back with the agent's
    /// next announcement.
    pub fn refresh_from_announcement(&mut self, agent_id: &AgentId, machine_id: MachineId) -> bool {
        let Some(contact) = self.contacts.get_mut(&agent_id.0) else {
            return false;
        };
        if let Some(existing) = contact
            .machines
            .iter_mut()
            .find(|m| m.machine_id == machine_id)
        {
            existing.last_seen = now_secs();
            return false;
        }
        contact.machines.push(MachineRecord::new(machine_id, None));
        if self
            .last_save
            .is_none_or(|at| at.elapsed() >= ANNOUNCE_SAVE_INTERVAL)
        {
            let _ = self.save();
        }
        true
    }

    /// Whether `agent_id` has a contact entry.
    #[must_use]
    pub fn contains(&self, agent_id: &AgentId) -> bool {
        self.contacts.contains_key(&agent_id.0)
    }

    /// Record that this daemon sent a direct message to `agent_id`, or that
    /// the owner accepted one from it.
    ///
    /// Creates an `Unknown` contact when there is none (`Blocked` for a
    /// revoked key). A contact with this record is never a prune candidate.
    /// Returns `true` if this is the first recorded interaction.
    pub fn note_interaction(&mut self, agent_id: &AgentId) -> bool {
        let known = self.contacts.contains_key(&agent_id.0);
        if known && self.interactions.contains_key(&agent_id.0) {
            return false;
        }
        let now = now_secs();
        if !known {
            let trust_level = if self.revoked_keys.contains(&agent_id.0) {
                TrustLevel::Blocked
            } else {
                TrustLevel::Unknown
            };
            self.contacts.insert(
                agent_id.0,
                Contact {
                    agent_id: *agent_id,
                    trust_level,
                    label: None,
                    added_at: now,
                    last_seen: None,
                    identity_type: IdentityType::default(),
                    machines: Vec::new(),
                    dm_capabilities: None,
                },
            );
        }
        let first = self.interactions.insert(agent_id.0, now).is_none();
        let _ = self.save();
        first
    }

    /// Whether an interaction with `agent_id` is recorded
    /// ([`Self::note_interaction`]).
    #[must_use]
    pub fn has_interaction(&self, agent_id: &AgentId) -> bool {
        self.interactions.contains_key(&agent_id.0)
    }

    /// Whether `contact` holds nothing that the owner or a direct message
    /// put there: trust `Unknown`, no label, an identity type that was never
    /// changed, no pinned or labelled machine, no imported card, no
    /// revocation, no recorded interaction and no DM-allow record. A daemon
    /// older than #2384 left such a contact for every agent that announced
    /// itself.
    fn is_prune_candidate(&self, contact: &Contact, min_age_secs: Option<u64>, now: u64) -> bool {
        contact.trust_level == TrustLevel::Unknown
            && contact.label.is_none()
            && contact.identity_type == IdentityType::Anonymous
            && contact.dm_capabilities.is_none()
            && contact
                .machines
                .iter()
                .all(|machine| !machine.pinned && machine.label.is_none())
            && !self.revoked_keys.contains(&contact.agent_id.0)
            && !self.interactions.contains_key(&contact.agent_id.0)
            && !self.dm_allows.contains_key(&contact.agent_id.0)
            && min_age_secs.is_none_or(|age| now.saturating_sub(contact.added_at) >= age)
    }

    /// The contacts that [`Self::prune`] would remove.
    ///
    /// `min_age_secs` keeps a contact that was added more recently.
    #[must_use]
    pub fn prune_candidates(&self, min_age_secs: Option<u64>) -> Vec<AgentId> {
        let now = now_secs();
        self.contacts
            .values()
            .filter(|contact| self.is_prune_candidate(contact, min_age_secs, now))
            .map(|contact| contact.agent_id)
            .collect()
    }

    /// Remove each of `agents` that is still a prune candidate, with one
    /// save. Returns the number removed.
    ///
    /// The caller takes `agents` from [`Self::prune_candidates`] and may
    /// drop some, for example those with direct-message history. The check
    /// runs again here, so a contact that the owner trusted or labelled in
    /// between stays.
    pub fn prune(&mut self, agents: &[AgentId], min_age_secs: Option<u64>) -> usize {
        let now = now_secs();
        let doomed: Vec<[u8; 32]> = agents
            .iter()
            .filter(|agent| {
                self.contacts
                    .get(&agent.0)
                    .is_some_and(|contact| self.is_prune_candidate(contact, min_age_secs, now))
            })
            .map(|agent| agent.0)
            .collect();
        for agent in &doomed {
            self.card_times.remove(agent);
            self.card_labels.remove(agent);
            self.contacts.remove(agent);
        }
        if !doomed.is_empty() {
            let _ = self.save();
        }
        doomed.len()
    }

    /// The number of contacts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.contacts.len()
    }

    /// Whether the store has no contact.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.contacts.is_empty()
    }

    /// Whether the one-time removal of announce-created contacts has run.
    #[must_use]
    pub fn announce_prune_done(&self) -> bool {
        self.announce_prune_done
    }

    /// Record that the one-time removal of announce-created contacts ran.
    pub fn mark_announce_prune_done(&mut self) {
        if !self.announce_prune_done {
            self.announce_prune_done = true;
            let _ = self.save();
        }
    }

    /// Add or update a machine record for a contact.
    ///
    /// Returns `true` if this is the first time this machine was recorded.
    /// If the machine already exists, its `last_seen` timestamp is updated.
    /// Creates the contact entry if it does not exist yet.
    pub fn add_machine(&mut self, agent_id: &AgentId, record: MachineRecord) -> bool {
        let contact = self.contacts.entry(agent_id.0).or_insert_with(|| Contact {
            agent_id: *agent_id,
            trust_level: TrustLevel::Unknown,
            label: None,
            added_at: now_secs(),
            last_seen: None,
            identity_type: IdentityType::default(),
            machines: Vec::new(),
            dm_capabilities: None,
        });

        if let Some(existing) = contact
            .machines
            .iter_mut()
            .find(|m| m.machine_id == record.machine_id)
        {
            existing.last_seen = now_secs();
            let mut changed = false;
            if let Some(label) = record.label {
                if existing.label.as_ref() != Some(&label) {
                    existing.label = Some(label);
                    changed = true;
                }
            }
            if changed {
                let _ = self.save();
            }
            false
        } else {
            contact.machines.push(record);
            let _ = self.save();
            true
        }
    }

    /// Remove a machine record from a contact.
    ///
    /// Returns `true` if the machine was found and removed.
    pub fn remove_machine(&mut self, agent_id: &AgentId, machine_id: &MachineId) -> bool {
        if let Some(contact) = self.contacts.get_mut(&agent_id.0) {
            let before = contact.machines.len();
            contact.machines.retain(|m| m.machine_id != *machine_id);
            let removed = contact.machines.len() < before;
            if removed {
                if contact.identity_type == IdentityType::Pinned
                    && !contact.machines.iter().any(|m| m.pinned)
                {
                    contact.identity_type = IdentityType::Known;
                }
                let _ = self.save();
            }
            removed
        } else {
            false
        }
    }

    /// Return the machine records for a contact.
    pub fn machines(&self, agent_id: &AgentId) -> &[MachineRecord] {
        self.contacts
            .get(&agent_id.0)
            .map(|c| c.machines.as_slice())
            .unwrap_or(&[])
    }

    /// Pin a machine for a contact.
    ///
    /// Sets `pinned: true` for the machine record with the given ID and
    /// sets `identity_type` to `Pinned` on the contact.
    /// Returns `true` if the machine was found.
    pub fn pin_machine(&mut self, agent_id: &AgentId, machine_id: &MachineId) -> bool {
        if let Some(contact) = self.contacts.get_mut(&agent_id.0) {
            if let Some(record) = contact
                .machines
                .iter_mut()
                .find(|m| m.machine_id == *machine_id)
            {
                record.pinned = true;
                contact.identity_type = IdentityType::Pinned;
                let _ = self.save();
                return true;
            }
        }
        false
    }

    /// Unpin a machine for a contact.
    ///
    /// Sets `pinned: false` for the machine record with the given ID.
    /// If no machines remain pinned, resets `identity_type` to `Known`.
    /// Returns `true` if the machine was found.
    pub fn unpin_machine(&mut self, agent_id: &AgentId, machine_id: &MachineId) -> bool {
        if let Some(contact) = self.contacts.get_mut(&agent_id.0) {
            if let Some(record) = contact
                .machines
                .iter_mut()
                .find(|m| m.machine_id == *machine_id)
            {
                record.pinned = false;
                // If no machines are still pinned, downgrade identity type
                if !contact.machines.iter().any(|m| m.pinned) {
                    contact.identity_type = IdentityType::Known;
                }
                let _ = self.save();
                return true;
            }
        }
        false
    }

    /// Set the identity type for a contact.
    ///
    /// Creates the contact entry (with `Unknown` trust) if it does not exist.
    pub fn set_identity_type(&mut self, agent_id: &AgentId, identity_type: IdentityType) {
        let contact = self.contacts.entry(agent_id.0).or_insert_with(|| Contact {
            agent_id: *agent_id,
            trust_level: TrustLevel::Unknown,
            label: None,
            added_at: now_secs(),
            last_seen: None,
            identity_type: IdentityType::default(),
            machines: Vec::new(),
            dm_capabilities: None,
        });
        contact.identity_type = identity_type;
        let _ = self.save();
    }

    /// Set or clear the local user's label for a contact without modifying
    /// any other field. An empty or whitespace-only label clears it without
    /// creating a phantom contact when `agent_id` is absent.
    ///
    /// # Errors
    ///
    /// Returns an error string when the trimmed label exceeds
    /// [`MAX_CONTACT_LABEL_BYTES`] bytes or contains control characters.
    pub fn set_label(&mut self, agent_id: &AgentId, label: Option<String>) -> Result<(), String> {
        let cleaned = match label.as_deref() {
            Some(raw) => validate_contact_label(raw)?,
            None => None,
        };
        if cleaned.is_none() && !self.contacts.contains_key(&agent_id.0) {
            return Ok(());
        }
        let contact = self.contacts.entry(agent_id.0).or_insert_with(|| Contact {
            agent_id: *agent_id,
            trust_level: TrustLevel::Unknown,
            label: None,
            added_at: now_secs(),
            last_seen: None,
            identity_type: IdentityType::default(),
            machines: Vec::new(),
            dm_capabilities: None,
        });
        if cleaned.is_some() {
            self.local_labels.insert(agent_id.0);
            self.card_labels.remove(&agent_id.0);
        } else {
            self.local_labels.remove(&agent_id.0);
            self.card_labels.remove(&agent_id.0);
        }
        contact.label = cleaned;
        let _ = self.save();
        Ok(())
    }

    /// Persist contacts and revocations to disk.
    fn save(&mut self) -> std::io::Result<()> {
        if let Some(notify) = &self.change_notify {
            notify.notify_one();
        }
        self.last_save = Some(std::time::Instant::now());
        let file = ContactsFile {
            contacts: self.contacts.values().cloned().collect(),
            revocations: self.revocations.clone(),
            interactions: self
                .interactions
                .iter()
                .map(|(agent, at)| InteractionRecord {
                    agent_id: AgentId(*agent),
                    at: *at,
                })
                .collect(),
            local_labels: self.local_labels.iter().copied().map(AgentId).collect(),
            card_labels: self.card_labels.iter().copied().map(AgentId).collect(),
            dm_allows: self.dm_allows.values().copied().collect(),
            card_times: self
                .card_times
                .iter()
                .map(|(agent, created_at)| CardTimeRecord {
                    agent_id: AgentId(*agent),
                    created_at: *created_at,
                })
                .collect(),
            announce_prune_done: self.announce_prune_done,
        };
        let json = serde_json::to_string_pretty(&file)
            .map_err(|e| std::io::Error::other(format!("serialize: {e}")))?;

        x0x_identity::secret_file::write_secret_file(&self.storage_path, json.as_bytes())?;
        Ok(())
    }

    /// Load contacts and revocations from disk.
    fn load(&mut self) -> std::io::Result<()> {
        if !self.storage_path.exists() {
            return Ok(());
        }
        let json = std::fs::read_to_string(&self.storage_path)?;
        let file: ContactsFile = serde_json::from_str(&json)
            .map_err(|e| std::io::Error::other(format!("deserialize: {e}")))?;
        for contact in file.contacts {
            self.contacts.insert(contact.agent_id.0, contact);
        }
        for record in &file.revocations {
            self.revoked_keys.insert(record.agent_id.0);
        }
        self.revocations = file.revocations;
        for record in file.interactions {
            self.interactions.insert(record.agent_id.0, record.at);
        }
        self.local_labels = file.local_labels.into_iter().map(|agent| agent.0).collect();
        self.card_labels = file.card_labels.into_iter().map(|agent| agent.0).collect();
        self.dm_allows = file
            .dm_allows
            .into_iter()
            .map(|record| (record.agent_id.0, record))
            .collect();
        self.card_times = file
            .card_times
            .into_iter()
            .map(|record| (record.agent_id.0, record.created_at))
            .collect();
        self.announce_prune_done = file.announce_prune_done;
        Ok(())
    }

    /// Get the storage path.
    pub fn storage_path(&self) -> &Path {
        &self.storage_path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::AgentKeypair;

    fn test_agent_id() -> AgentId {
        AgentKeypair::generate().expect("keygen").agent_id()
    }

    fn test_machine_id() -> MachineId {
        // Use a random machine keypair to generate a unique machine id for tests
        let kp = crate::identity::MachineKeypair::generate().expect("keygen");
        kp.machine_id()
    }

    fn card(agent: AgentId, name: &str, created_at: u64) -> crate::groups::card::AgentCard {
        let mut card =
            crate::groups::card::AgentCard::new(name.to_string(), &agent, &hex::encode([7; 32]));
        card.created_at = created_at;
        card.dm_capabilities = Some(crate::dm::DmCapabilities::v1_gossip_ready(vec![1; 1184]));
        card
    }

    #[test]
    fn card_admission_makes_a_known_contact_and_survives_a_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("contacts.json");
        let agent = test_agent_id();
        let owner = Some(UserId([3; 32]));
        let mut store = ContactStore::new(path.clone());
        store
            .admit_from_card(&agent, &card(agent, "Alice", 100), owner)
            .expect("admit");

        let mut store = ContactStore::new(path);
        let contact = store.get(&agent).expect("contact");
        assert_eq!(contact.trust_level, TrustLevel::Known);
        assert_eq!(contact.label.as_deref(), Some("Alice"));
        assert_eq!(store.local_label(&agent), None);
        assert_eq!(store.dm_allow(&agent).map(|allow| allow.owner), Some(owner));

        // The card time was kept: an older card changes nothing, a newer one does.
        for (name, created_at, label) in [("Old", 99, "Alice"), ("New", 101, "New")] {
            store
                .admit_from_card(&agent, &card(agent, name, created_at), owner)
                .expect("admit");
            let contact = store.get(&agent).expect("contact");
            assert_eq!(contact.label.as_deref(), Some(label));
        }
    }

    #[test]
    fn card_admission_respects_local_decisions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));
        let trusted = test_agent_id();
        store.set_trust(&trusted, TrustLevel::Trusted);
        let mut contact = store.get(&trusted).cloned().expect("contact");
        contact.label = Some("My name for it".to_string());
        store.add_with_local_label(contact);
        store.set_card_time(&trusted, 1);
        store
            .admit_from_card(&trusted, &card(trusted, "Theirs", 100), None)
            .expect("admit");
        let contact = store.get(&trusted).expect("contact");
        assert_eq!(contact.trust_level, TrustLevel::Trusted);
        assert_eq!(store.local_label(&trusted), Some("My name for it"));

        // A contact without a card time only gets what it lacks.
        let undated = test_agent_id();
        store.set_trust(&undated, TrustLevel::Known);
        store.get_mut(&undated).expect("contact").label = Some("Stored".to_string());
        store
            .admit_from_card(&undated, &card(undated, "Theirs", 100), None)
            .expect("admit");
        let contact = store.get(&undated).expect("contact");
        assert_eq!(contact.label.as_deref(), Some("Stored"));
        assert!(contact.dm_capabilities.is_some());

        let blocked = test_agent_id();
        store.set_trust(&blocked, TrustLevel::Blocked);
        assert!(matches!(
            store.admit_from_card(&blocked, &card(blocked, "Theirs", 100), None),
            Err(DmAllowError::Blocked)
        ));
        assert!(store.is_blocked(&blocked));
    }

    #[test]
    fn undone_card_admission_leaves_a_later_decision() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));
        let agent = test_agent_id();
        let admit = |store: &mut ContactStore| {
            store
                .admit_from_card(&agent, &card(agent, "Alice", 100), None)
                .expect("admit")
        };
        let admission = admit(&mut store);
        store.undo_admission(admission).expect("undo");
        assert!(!store.contains(&agent));
        assert_eq!(store.dm_allow(&agent), None);

        let admission = admit(&mut store);
        store.set_trust(&agent, TrustLevel::Blocked);
        store.undo_admission(admission).expect("undo");
        assert!(store.is_blocked(&agent));

        store.set_trust(&agent, TrustLevel::Unknown);
        let admission = admit(&mut store);
        store.undo_admission(admission).expect("undo");
        assert_eq!(store.trust_level(&agent), TrustLevel::Unknown);
        assert_eq!(store.dm_allow(&agent), None);
    }

    #[test]
    fn test_trust_level_display_and_parse() {
        for level in [
            TrustLevel::Blocked,
            TrustLevel::Unknown,
            TrustLevel::Known,
            TrustLevel::Trusted,
        ] {
            let s = level.to_string();
            let parsed: TrustLevel = s.parse().expect("parse");
            assert_eq!(parsed, level);
        }
    }

    #[test]
    fn test_trust_level_parse_invalid() {
        assert!("invalid".parse::<TrustLevel>().is_err());
    }

    #[test]
    fn test_identity_type_display_and_parse() {
        for ty in [
            IdentityType::Anonymous,
            IdentityType::Known,
            IdentityType::Trusted,
            IdentityType::Pinned,
        ] {
            let s = ty.to_string();
            let parsed: IdentityType = s.parse().expect("parse");
            assert_eq!(parsed, ty);
        }
    }

    #[test]
    fn test_identity_type_parse_invalid() {
        assert!("invalid".parse::<IdentityType>().is_err());
    }

    #[test]
    fn test_identity_type_default() {
        assert_eq!(IdentityType::default(), IdentityType::Anonymous);
    }

    #[test]
    fn test_contact_store_add_get_remove() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let id = test_agent_id();
        store.add(Contact {
            agent_id: id,
            trust_level: TrustLevel::Trusted,
            label: Some("Test".to_string()),
            added_at: 1000,
            last_seen: None,
            identity_type: IdentityType::default(),
            machines: Vec::new(),
            dm_capabilities: None,
        });

        assert!(store.get(&id).is_some());
        assert!(store.is_trusted(&id));
        assert!(!store.is_blocked(&id));

        let removed = store.remove(&id);
        assert!(removed.is_some());
        assert!(store.get(&id).is_none());
    }

    #[test]
    fn test_contact_store_set_trust() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let id = test_agent_id();
        store.set_trust(&id, TrustLevel::Known);
        assert_eq!(store.trust_level(&id), TrustLevel::Known);

        store.set_trust(&id, TrustLevel::Blocked);
        assert!(store.is_blocked(&id));
    }

    #[test]
    fn dm_allow_persists_and_keeps_an_unknown_contact() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");
        let owner = UserId([7; 32]);
        let id = test_agent_id();
        let mut store = ContactStore::new(path.clone());
        let (record, previous) = store.allow_dm(&id, Some(owner)).expect("allow");
        assert_eq!(previous, None);
        assert_eq!(store.trust_level(&id), TrustLevel::Unknown);

        let mut store = ContactStore::new(path.clone());
        assert_eq!(store.dm_allow(&id), Some(record));
        assert!(store.prune_candidates(None).is_empty());

        assert!(store.remove_dm_allow(&id).expect("remove"));
        assert!(!store.remove_dm_allow(&id).expect("remove again"));
        assert_eq!(ContactStore::new(path).dm_allow(&id), None);
    }

    #[test]
    fn block_revoke_and_removal_clear_a_dm_allow() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");
        let mut store = ContactStore::new(path.clone());

        let blocked = test_agent_id();
        store.allow_dm(&blocked, None).expect("allow");
        store.set_trust(&blocked, TrustLevel::Blocked);
        assert!(matches!(
            store.allow_dm(&blocked, None),
            Err(DmAllowError::Blocked)
        ));
        store.set_trust(&blocked, TrustLevel::Unknown);
        assert_eq!(
            store.dm_allow(&blocked),
            None,
            "an unblock restores nothing"
        );

        let replaced = test_agent_id();
        store.allow_dm(&replaced, None).expect("allow");
        let mut contact = store.get(&replaced).expect("contact").clone();
        contact.trust_level = TrustLevel::Blocked;
        store.add(contact);
        store.set_trust(&replaced, TrustLevel::Unknown);
        assert_eq!(store.dm_allow(&replaced), None);

        let revoked = test_agent_id();
        store.allow_dm(&revoked, None).expect("allow");
        store.revoke(&revoked, "compromised");
        assert_eq!(store.dm_allow(&revoked), None);
        assert!(matches!(
            store.allow_dm(&revoked, None),
            Err(DmAllowError::Blocked)
        ));

        let removed = test_agent_id();
        store.allow_dm(&removed, None).expect("allow");
        store.remove(&removed);
        store.set_trust(&removed, TrustLevel::Unknown);
        assert_eq!(store.dm_allow(&removed), None);

        let reloaded = ContactStore::new(path);
        for id in [blocked, replaced, revoked, removed] {
            assert_eq!(reloaded.dm_allow(&id), None);
        }
    }

    #[test]
    fn undo_allow_dm_restores_the_earlier_record_unless_it_changed() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));
        let id = test_agent_id();
        let (first, none) = store.allow_dm(&id, None).expect("allow");
        let (second, previous) = store.allow_dm(&id, Some(UserId([8; 32]))).expect("allow");
        assert_eq!(previous, Some(first));
        store.undo_allow_dm(&second, previous).expect("undo");
        assert_eq!(store.dm_allow(&id), Some(first));

        store.set_trust(&id, TrustLevel::Blocked);
        store.undo_allow_dm(&first, none).expect("undo");
        store.set_trust(&id, TrustLevel::Unknown);
        assert_eq!(store.dm_allow(&id), None);
    }

    #[cfg(unix)]
    #[test]
    fn allow_dm_that_cannot_be_saved_changes_nothing() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");
        std::fs::create_dir(&path).expect("a directory where the file goes");
        let mut store = ContactStore::new(path);
        let id = test_agent_id();
        assert!(matches!(
            store.allow_dm(&id, None),
            Err(DmAllowError::Storage(_))
        ));
        assert_eq!(store.dm_allow(&id), None);
        assert!(!store.contains(&id));
    }

    #[test]
    fn test_contact_store_default_unknown() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let store = ContactStore::new(dir.path().join("contacts.json"));
        let id = test_agent_id();
        assert_eq!(store.trust_level(&id), TrustLevel::Unknown);
    }

    #[test]
    fn test_contact_store_list() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let id1 = test_agent_id();
        let id2 = test_agent_id();
        store.set_trust(&id1, TrustLevel::Trusted);
        store.set_trust(&id2, TrustLevel::Known);

        assert_eq!(store.list().len(), 2);
    }

    #[test]
    fn test_contact_store_persistence() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");

        let id = test_agent_id();
        {
            let mut store = ContactStore::new(path.clone());
            store.add(Contact {
                agent_id: id,
                trust_level: TrustLevel::Trusted,
                label: Some("Persistent".to_string()),
                added_at: 2000,
                last_seen: None,
                identity_type: IdentityType::default(),
                machines: Vec::new(),
                dm_capabilities: None,
            });
        }

        // Reload from disk
        let store = ContactStore::new(path);
        let contact = store.get(&id).expect("should exist after reload");
        assert_eq!(contact.trust_level, TrustLevel::Trusted);
        assert_eq!(contact.label.as_deref(), Some("Persistent"));
    }

    #[test]
    fn test_contact_store_touch() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let id = test_agent_id();
        store.set_trust(&id, TrustLevel::Known);
        assert!(store.get(&id).expect("exists").last_seen.is_none());

        store.touch(&id);
        assert!(store.get(&id).expect("exists").last_seen.is_some());
    }

    #[test]
    fn test_trust_level_serde() {
        let json = serde_json::to_string(&TrustLevel::Trusted).expect("ser");
        assert_eq!(json, "\"trusted\"");
        let parsed: TrustLevel = serde_json::from_str(&json).expect("de");
        assert_eq!(parsed, TrustLevel::Trusted);
    }

    #[test]
    fn test_machine_record_new() {
        let mid = test_machine_id();
        let rec = MachineRecord::new(mid, Some("laptop".to_string()));
        assert_eq!(rec.machine_id, mid);
        assert_eq!(rec.label.as_deref(), Some("laptop"));
        assert!(!rec.pinned);
        assert!(rec.first_seen > 0);
        assert_eq!(rec.first_seen, rec.last_seen);
    }

    #[test]
    fn test_add_machine_new() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let agent = test_agent_id();
        let machine = test_machine_id();
        let rec = MachineRecord::new(machine, None);
        let is_new = store.add_machine(&agent, rec);
        assert!(is_new);
        assert_eq!(store.machines(&agent).len(), 1);
    }

    #[test]
    fn test_add_machine_duplicate_updates_last_seen() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let agent = test_agent_id();
        let machine = test_machine_id();

        store.add_machine(&agent, MachineRecord::new(machine, None));
        let is_new = store.add_machine(&agent, MachineRecord::new(machine, Some("new".into())));
        assert!(!is_new);
        assert_eq!(store.machines(&agent).len(), 1);
        assert_eq!(store.machines(&agent)[0].label.as_deref(), Some("new"));
    }

    #[test]
    fn test_remove_machine() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let agent = test_agent_id();
        let machine = test_machine_id();

        store.add_machine(&agent, MachineRecord::new(machine, None));
        assert!(store.remove_machine(&agent, &machine));
        assert_eq!(store.machines(&agent).len(), 0);

        // Removing non-existent machine returns false
        assert!(!store.remove_machine(&agent, &machine));
    }

    #[test]
    fn test_pin_and_unpin_machine() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let agent = test_agent_id();
        let machine = test_machine_id();

        store.add_machine(&agent, MachineRecord::new(machine, None));
        assert!(store.pin_machine(&agent, &machine));
        assert_eq!(
            store.get(&agent).expect("exists").identity_type,
            IdentityType::Pinned
        );
        assert!(store.machines(&agent)[0].pinned);

        // Pinning unknown machine returns false
        let other = test_machine_id();
        assert!(!store.pin_machine(&agent, &other));

        // Unpin
        assert!(store.unpin_machine(&agent, &machine));
        assert!(!store.machines(&agent)[0].pinned);
        // identity_type downgraded to Known because no pinned machines remain
        assert_eq!(
            store.get(&agent).expect("exists").identity_type,
            IdentityType::Known
        );
    }

    #[test]
    fn test_set_identity_type() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let agent = test_agent_id();
        store.set_identity_type(&agent, IdentityType::Trusted);
        assert_eq!(
            store.get(&agent).expect("exists").identity_type,
            IdentityType::Trusted
        );
    }

    #[test]
    fn test_set_label_preserves_fields_and_clears() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));
        let agent = test_agent_id();
        let machine = test_machine_id();
        let caps = crate::dm::DmCapabilities::pending();
        store.add(Contact {
            agent_id: agent,
            trust_level: TrustLevel::Trusted,
            label: Some("card-name".to_string()),
            added_at: 1234,
            last_seen: Some(5678),
            identity_type: IdentityType::Pinned,
            machines: vec![MachineRecord::new(machine, Some("laptop".to_string()))],
            dm_capabilities: Some(caps.clone()),
        });

        store
            .set_label(&agent, Some("  Alice  ".to_string()))
            .expect("valid trimmed label");
        let after = store.get(&agent).expect("exists");
        assert_eq!(after.label.as_deref(), Some("Alice"));
        assert_eq!(store.local_label(&agent), Some("Alice"));
        assert_eq!(after.trust_level, TrustLevel::Trusted);
        assert_eq!(after.identity_type, IdentityType::Pinned);
        assert_eq!(after.added_at, 1234);
        assert_eq!(after.last_seen, Some(5678));
        assert_eq!(after.machines.len(), 1);
        assert_eq!(after.dm_capabilities.as_ref(), Some(&caps));

        store
            .set_label(&agent, Some("   ".to_string()))
            .expect("whitespace clears");
        let cleared = store.get(&agent).expect("exists");
        assert_eq!(cleared.label, None);
        assert_eq!(store.local_label(&agent), None);
        assert_eq!(cleared.machines.len(), 1);

        let absent = AgentId([0x99; 32]);
        store
            .set_label(&absent, Some(String::new()))
            .expect("clearing absent succeeds");
        assert!(store.get(&absent).is_none());
        store
            .set_label(&absent, Some("   ".to_string()))
            .expect("clearing absent with whitespace succeeds");
        assert!(store.get(&absent).is_none());

        assert!(store
            .set_label(&agent, Some("a".repeat(MAX_CONTACT_LABEL_BYTES + 1)))
            .is_err());
        assert!(store
            .set_label(&agent, Some("bad\nlabel".to_string()))
            .is_err());
        assert!(store
            .set_label(&agent, Some("bad\u{0000}label".to_string()))
            .is_err());
        assert_eq!(store.get(&agent).expect("exists").label, None);
    }

    #[test]
    fn test_machine_record_persistence() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");

        let agent = test_agent_id();
        let machine = test_machine_id();

        {
            let mut store = ContactStore::new(path.clone());
            store.add_machine(&agent, MachineRecord::new(machine, Some("desktop".into())));
            store.pin_machine(&agent, &machine);
        }

        let store = ContactStore::new(path);
        let machines = store.machines(&agent);
        assert_eq!(machines.len(), 1);
        assert_eq!(machines[0].machine_id, machine);
        assert_eq!(machines[0].label.as_deref(), Some("desktop"));
        assert!(machines[0].pinned);
        assert_eq!(
            store.get(&agent).expect("exists").identity_type,
            IdentityType::Pinned
        );
    }

    #[test]
    fn test_backward_compat_no_machines_field() {
        // Simulate loading an old-format JSON without machines/identity_type fields.
        // Build the JSON by first saving a contact, then removing the new fields via serde_json.
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");

        let agent_id = test_agent_id();
        {
            // Write the contact using the new format
            let mut store = ContactStore::new(path.clone());
            store.add(Contact {
                agent_id,
                trust_level: TrustLevel::Trusted,
                label: None,
                added_at: 1000,
                last_seen: None,
                identity_type: IdentityType::Anonymous,
                machines: Vec::new(),
                dm_capabilities: None,
            });
        }

        // Remove new fields from each contact entry to simulate an old-format file
        let json = std::fs::read_to_string(&path).expect("read");
        let mut root: serde_json::Value =
            serde_json::from_str(&json).expect("parse saved contacts");
        if let Some(contacts) = root.get_mut("contacts").and_then(|v| v.as_array_mut()) {
            for c in contacts.iter_mut() {
                if let Some(obj) = c.as_object_mut() {
                    obj.remove("identity_type");
                    obj.remove("machines");
                }
            }
        }
        let stripped = serde_json::to_string_pretty(&root).expect("serialize");
        std::fs::write(&path, &stripped).expect("write");

        let store = ContactStore::new(path);
        let contact = store.get(&agent_id).expect("should load");
        assert_eq!(contact.trust_level, TrustLevel::Trusted);
        assert_eq!(contact.identity_type, IdentityType::Anonymous);
        assert!(contact.machines.is_empty());
    }

    fn labelled_contact(agent_id: AgentId, label: &str) -> Contact {
        Contact {
            label: Some(label.to_string()),
            ..unknown_contact(agent_id)
        }
    }

    #[test]
    fn local_label_requires_recorded_provenance_and_survives_reload() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");
        let (manual, card) = (test_agent_id(), test_agent_id());
        {
            let mut store = ContactStore::new(path.clone());
            store.add_with_local_label(labelled_contact(manual, "Alice Mac"));
            store.add(labelled_contact(card, "Peer Chosen"));
        }

        let mut store = ContactStore::new(path.clone());
        assert_eq!(store.local_label(&manual), Some("Alice Mac"));
        assert_eq!(store.local_label(&card), None);

        store.set_trust(&manual, TrustLevel::Trusted);
        assert_eq!(store.local_label(&manual), Some("Alice Mac"));

        store.add(labelled_contact(manual, "Peer Chosen"));
        assert_eq!(store.local_label(&manual), None);

        store.add_with_local_label(labelled_contact(manual, "Alice Mac"));
        store.remove(&manual);
        store.add(labelled_contact(manual, "Peer Chosen"));
        assert_eq!(store.local_label(&manual), None);
    }

    #[test]
    fn label_from_file_without_provenance_is_not_local() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");
        let agent = test_agent_id();
        ContactStore::new(path.clone()).add_with_local_label(labelled_contact(agent, "Old"));

        let json = std::fs::read_to_string(&path).expect("read");
        let mut root: serde_json::Value = serde_json::from_str(&json).expect("parse");
        assert!(root
            .as_object_mut()
            .expect("object")
            .remove("local_labels")
            .is_some());
        std::fs::write(&path, root.to_string()).expect("write");

        let store = ContactStore::new(path);
        assert_eq!(
            store.get(&agent).expect("contact").label.as_deref(),
            Some("Old")
        );
        assert_eq!(store.local_label(&agent), None);
    }

    // -----------------------------------------------------------------------
    // Key revocation tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_revoke_blocks_future_messages() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let id = test_agent_id();
        store.set_trust(&id, TrustLevel::Trusted);
        assert!(store.is_trusted(&id));
        assert!(!store.is_revoked(&id));

        store.revoke(&id, "key compromised");

        assert!(store.is_revoked(&id));
        assert!(store.is_blocked(&id));
        assert!(!store.is_trusted(&id));
        assert_eq!(store.trust_level(&id), TrustLevel::Blocked);
    }

    #[test]
    fn test_revocations_persist_across_reload() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");

        let id = test_agent_id();
        {
            let mut store = ContactStore::new(path.clone());
            store.set_trust(&id, TrustLevel::Trusted);
            store.revoke(&id, "stolen key");
        }

        let store = ContactStore::new(path);
        assert!(store.is_revoked(&id));
        assert!(store.is_blocked(&id));
        assert_eq!(store.revocations().len(), 1);
        assert_eq!(store.revocations()[0].reason, "stolen key");
    }

    #[test]
    fn test_revoked_key_cannot_be_unrevoked_by_set_trust() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let id = test_agent_id();
        store.set_trust(&id, TrustLevel::Trusted);
        store.revoke(&id, "compromised");

        // Attempt to un-revoke by setting trust back to Trusted
        store.set_trust(&id, TrustLevel::Trusted);

        assert!(store.is_revoked(&id));
        assert!(store.is_blocked(&id));
        assert_eq!(store.trust_level(&id), TrustLevel::Blocked);
    }

    #[test]
    fn test_revoked_key_stays_blocked_after_add() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let id = test_agent_id();
        store.revoke(&id, "bad actor");

        store.add(Contact {
            agent_id: id,
            trust_level: TrustLevel::Trusted,
            label: Some("Sneaky".to_string()),
            added_at: 3000,
            last_seen: None,
            identity_type: IdentityType::default(),
            machines: Vec::new(),
            dm_capabilities: None,
        });

        assert!(store.is_revoked(&id));
        assert!(store.is_blocked(&id));
    }

    #[test]
    fn test_revoke_with_revoker() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let target = test_agent_id();
        let revoker = test_agent_id();

        store.revoke_with_revoker(&target, "audit finding", &revoker);

        assert!(store.is_revoked(&target));
        let record = &store.revocations()[0];
        assert_eq!(record.revoker_id, Some(revoker));
        assert_eq!(record.reason, "audit finding");
    }

    #[test]
    fn test_duplicate_revocation_ignored() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));

        let id = test_agent_id();
        store.revoke(&id, "first revocation");
        store.revoke(&id, "second revocation");

        assert_eq!(store.revocations().len(), 1);
        assert_eq!(store.revocations()[0].reason, "first revocation");
    }

    /// The contact that a daemon older than #2384 kept for an agent it had
    /// only heard announce itself.
    fn announce_only_contact(store: &mut ContactStore) -> AgentId {
        let id = test_agent_id();
        store.add_machine(&id, MachineRecord::new(test_machine_id(), None));
        id
    }

    fn unknown_contact(agent_id: AgentId) -> Contact {
        Contact {
            agent_id,
            trust_level: TrustLevel::Unknown,
            label: None,
            added_at: now_secs(),
            last_seen: None,
            identity_type: IdentityType::default(),
            machines: Vec::new(),
            dm_capabilities: None,
        }
    }

    #[test]
    fn an_announcement_does_not_add_a_stranger() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");
        let mut store = ContactStore::new(path.clone());

        let stranger = test_agent_id();
        assert!(!store.refresh_from_announcement(&stranger, test_machine_id()));

        assert!(!store.contains(&stranger));
        assert!(store.is_empty());
        assert!(store.machines(&stranger).is_empty());
        assert!(!path.exists(), "nothing changed, so nothing is written");
    }

    #[test]
    fn an_announcement_refreshes_the_machines_of_a_contact() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));
        let id = test_agent_id();
        let first = test_machine_id();
        let second = test_machine_id();
        store.set_trust(&id, TrustLevel::Known);

        assert!(store.refresh_from_announcement(&id, first));
        assert!(!store.refresh_from_announcement(&id, first));
        assert!(store.refresh_from_announcement(&id, second));

        let machines: Vec<MachineId> = store.machines(&id).iter().map(|m| m.machine_id).collect();
        assert_eq!(machines, vec![first, second]);
        assert!(store.machines(&id).iter().all(|m| !m.pinned));
        assert_eq!(store.trust_level(&id), TrustLevel::Known);
    }

    /// The announcements of a busy network must not rewrite the file once
    /// per announcement.
    #[test]
    fn announcements_write_the_file_at_most_once_per_interval() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");
        let mut store = ContactStore::new(path.clone());
        let id = test_agent_id();
        let machine = test_machine_id();
        store.set_trust(&id, TrustLevel::Known);
        std::fs::remove_file(&path).expect("remove the file that set_trust wrote");

        assert!(store.refresh_from_announcement(&id, machine));
        assert!(store.refresh_from_announcement(&id, test_machine_id()));
        assert!(
            !path.exists(),
            "a new machine inside the interval stays in memory"
        );
        assert_eq!(store.machines(&id).len(), 2);

        store.last_save = std::time::Instant::now().checked_sub(ANNOUNCE_SAVE_INTERVAL);
        assert!(!store.refresh_from_announcement(&id, machine));
        assert!(
            !path.exists(),
            "a machine that is already recorded never causes a write"
        );
        assert!(store.refresh_from_announcement(&id, test_machine_id()));
        let reloaded = ContactStore::new(path);
        assert_eq!(
            reloaded.machines(&id).len(),
            3,
            "the save after the interval carries the earlier records"
        );
    }

    #[test]
    fn an_interaction_makes_an_unknown_contact_once() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");
        let mut store = ContactStore::new(path.clone());
        let id = test_agent_id();

        assert!(store.note_interaction(&id));
        assert!(!store.note_interaction(&id), "the first one is recorded");
        assert_eq!(store.trust_level(&id), TrustLevel::Unknown);
        assert!(store.contains(&id));
        assert!(store.has_interaction(&id));
        assert!(store.prune_candidates(None).is_empty());

        let trusted = test_agent_id();
        store.set_trust(&trusted, TrustLevel::Trusted);
        assert!(store.note_interaction(&trusted));
        assert_eq!(
            store.trust_level(&trusted),
            TrustLevel::Trusted,
            "an interaction does not change trust"
        );

        let revoked = test_agent_id();
        store.revoke(&revoked, "compromised");
        store.remove(&revoked);
        store.note_interaction(&revoked);
        assert_eq!(store.trust_level(&revoked), TrustLevel::Blocked);

        let reloaded = ContactStore::new(path);
        assert!(reloaded.has_interaction(&id));
        assert!(reloaded.has_interaction(&trusted));
        assert!(reloaded.prune_candidates(None).is_empty());
    }

    #[test]
    fn removing_a_contact_forgets_its_interaction() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));
        let id = test_agent_id();
        store.note_interaction(&id);

        assert!(store.remove(&id).is_some());
        assert!(!store.has_interaction(&id));
        store.add(unknown_contact(id));
        assert_eq!(store.prune_candidates(None), vec![id]);
    }

    /// Each thing the owner or a direct message can put on a contact keeps
    /// it out of the prune.
    #[test]
    fn prune_candidates_are_only_what_an_announcement_left() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));
        let mut expected: Vec<AgentId> =
            (0..3).map(|_| announce_only_contact(&mut store)).collect();
        let bare = test_agent_id();
        store.add(unknown_contact(bare));
        expected.push(bare);

        let labelled = test_agent_id();
        store.add(Contact {
            label: Some("David's Fae".to_string()),
            ..unknown_contact(labelled)
        });
        let known = announce_only_contact(&mut store);
        store.set_trust(&known, TrustLevel::Known);
        let trusted = test_agent_id();
        store.set_trust(&trusted, TrustLevel::Trusted);
        let blocked = announce_only_contact(&mut store);
        store.set_trust(&blocked, TrustLevel::Blocked);
        let was_known = announce_only_contact(&mut store);
        store.set_trust(&was_known, TrustLevel::Known);
        store.set_trust(&was_known, TrustLevel::Unknown);
        let typed = test_agent_id();
        store.set_identity_type(&typed, IdentityType::Trusted);
        let pinned = test_agent_id();
        let pinned_machine = test_machine_id();
        store.add_machine(&pinned, MachineRecord::new(pinned_machine, None));
        assert!(store.pin_machine(&pinned, &pinned_machine));
        let was_pinned = test_agent_id();
        store.add_machine(&was_pinned, MachineRecord::new(pinned_machine, None));
        store.pin_machine(&was_pinned, &pinned_machine);
        store.unpin_machine(&was_pinned, &pinned_machine);
        let labelled_machine = test_agent_id();
        store.add_machine(
            &labelled_machine,
            MachineRecord::new(test_machine_id(), Some("laptop".to_string())),
        );
        let with_card = test_agent_id();
        store.add(Contact {
            dm_capabilities: Some(crate::dm::DmCapabilities::pending()),
            ..unknown_contact(with_card)
        });
        let revoked = test_agent_id();
        store.revoke(&revoked, "compromised");
        let messaged = announce_only_contact(&mut store);
        store.note_interaction(&messaged);

        let mut candidates = store.prune_candidates(None);
        candidates.sort_by_key(|id| id.0);
        expected.sort_by_key(|id| id.0);
        assert_eq!(candidates, expected);

        let total = store.len();
        assert_eq!(store.prune(&candidates, None), expected.len());
        assert_eq!(store.len(), total - expected.len());
        assert!(store.prune_candidates(None).is_empty());
        for kept in [
            labelled,
            known,
            trusted,
            blocked,
            was_known,
            typed,
            pinned,
            was_pinned,
            labelled_machine,
            with_card,
            revoked,
            messaged,
        ] {
            assert!(store.contains(&kept));
        }
    }

    #[test]
    fn prune_keeps_a_contact_younger_than_the_minimum_age() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));
        let fresh = test_agent_id();
        store.add(unknown_contact(fresh));
        let old = test_agent_id();
        store.add(Contact {
            added_at: now_secs() - 7_200,
            ..unknown_contact(old)
        });

        assert_eq!(store.prune_candidates(Some(3_600)), vec![old]);
        assert_eq!(store.prune_candidates(Some(86_400)), Vec::<AgentId>::new());
        assert_eq!(store.prune(&[fresh, old], Some(3_600)), 1);
        assert!(store.contains(&fresh));
        assert!(!store.contains(&old));
    }

    /// The caller reads the candidates, checks other evidence, and then
    /// removes. A contact that the owner changed in between must stay.
    #[test]
    fn prune_checks_each_contact_again_when_it_removes() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");
        let mut store = ContactStore::new(path.clone());
        let stale = announce_only_contact(&mut store);
        let trusted_meanwhile = announce_only_contact(&mut store);
        let messaged_meanwhile = announce_only_contact(&mut store);
        let candidates = store.prune_candidates(None);
        assert_eq!(candidates.len(), 3);

        store.set_trust(&trusted_meanwhile, TrustLevel::Trusted);
        store.note_interaction(&messaged_meanwhile);
        let never_a_contact = test_agent_id();
        let mut asked = candidates;
        asked.push(never_a_contact);

        assert_eq!(store.prune(&asked, None), 1);
        assert!(!store.contains(&stale));
        assert!(store.contains(&trusted_meanwhile));
        assert!(store.contains(&messaged_meanwhile));

        let reloaded = ContactStore::new(path);
        assert_eq!(reloaded.len(), 2);
    }

    #[test]
    fn the_announce_prune_mark_persists() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");
        let mut store = ContactStore::new(path.clone());
        assert!(!store.announce_prune_done());

        store.mark_announce_prune_done();
        assert!(store.announce_prune_done());
        assert!(ContactStore::new(path).announce_prune_done());
    }

    /// A contacts file from a daemon older than #2384 has neither new
    /// field. It loads, and the one-time prune has not run for it.
    #[test]
    fn a_file_without_the_new_fields_loads() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");
        let id = test_agent_id();
        let old_file = serde_json::json!({
            "contacts": [serde_json::to_value(unknown_contact(id)).expect("contact json")],
            "revocations": [],
        });
        std::fs::write(&path, old_file.to_string()).expect("write");

        let mut store = ContactStore::new(path.clone());
        assert!(store.contains(&id));
        assert!(!store.has_interaction(&id));
        assert!(!store.announce_prune_done());
        assert_eq!(store.prune_candidates(None), vec![id]);

        store.set_trust(&id, TrustLevel::Known);
        let written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        assert!(
            written.get("interactions").is_none() && written.get("announce_prune_done").is_none(),
            "a store with nothing to record keeps the old file shape: {written}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_contact_store_writes_contacts_json_with_0600_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tmpdir");
        let nested_dir = dir.path().join("store");
        let path = nested_dir.join("contacts.json");

        let mut store = ContactStore::new(path.clone());
        let id = test_agent_id();
        store.set_trust(&id, TrustLevel::Trusted);
        store.save().expect("save fresh contacts.json");

        let dir_mode = std::fs::metadata(&nested_dir)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "newly created parent dir must be 0700");
        let file_mode = std::fs::metadata(&path)
            .expect("file meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "contacts.json must be 0600");

        // Overwriting a pre-existing 0644 contacts.json must tighten it to 0600.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("seed 0644");
        store.set_trust(&id, TrustLevel::Known);
        store.save().expect("overwrite contacts.json");
        let updated_mode = std::fs::metadata(&path)
            .expect("updated meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            updated_mode, 0o600,
            "overwritten contacts.json must be 0600"
        );
        assert_eq!(ContactStore::new(path).trust_level(&id), TrustLevel::Known);
    }

    #[test]
    fn card_labels_provenance_tracks_card_writes_and_reverts() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("contacts.json");

        let legacy_agent = test_agent_id();
        let card_agent = test_agent_id();
        let unlabelled_existing = test_agent_id();
        {
            let mut store = ContactStore::new(path.clone());
            // Pre-provenance / unproven label has neither local nor card provenance.
            store.add(labelled_contact(legacy_agent, "Old Manual"));
            assert!(!store.is_local_label(&legacy_agent));
            assert!(!store.is_card_label(&legacy_agent));

            // Card-labelled contact records card_labels.
            store.add_with_card_label(labelled_contact(card_agent, "Card Name"));
            assert!(!store.is_local_label(&card_agent));
            assert_eq!(store.card_label(&card_agent), Some("Card Name"));

            // Existing unlabelled contact admitting from card records card_labels
            // even when `is_newer` is false (no prior `card_times`).
            store.set_trust(&unlabelled_existing, TrustLevel::Known);
            let admission = store
                .admit_from_card(
                    &unlabelled_existing,
                    &card(unlabelled_existing, "Accepted Card", 100),
                    None,
                )
                .expect("admit");
            assert_eq!(
                store.card_label(&unlabelled_existing),
                Some("Accepted Card")
            );

            // Undoing admission restores both label and card_labels.
            store.undo_admission(admission).expect("undo");
            assert!(!store.is_card_label(&unlabelled_existing));
            assert_eq!(
                store
                    .get(&unlabelled_existing)
                    .and_then(|c| c.label.as_deref()),
                None
            );

            // Re-admit to verify persistence across reload.
            store
                .admit_from_card(
                    &unlabelled_existing,
                    &card(unlabelled_existing, "Accepted Card", 100),
                    None,
                )
                .expect("re-admit");
        }

        let mut reloaded = ContactStore::new(path.clone());
        assert!(!reloaded.is_local_label(&legacy_agent));
        assert!(!reloaded.is_card_label(&legacy_agent));
        assert_eq!(reloaded.card_label(&card_agent), Some("Card Name"));
        assert_eq!(
            reloaded.card_label(&unlabelled_existing),
            Some("Accepted Card")
        );

        // Promoting via set_label moves provenance to local_labels and clears card_labels.
        reloaded
            .set_label(&card_agent, Some("Renamed By User".to_string()))
            .expect("set_label");
        assert_eq!(reloaded.local_label(&card_agent), Some("Renamed By User"));
        assert!(!reloaded.is_card_label(&card_agent));

        // Removing card_labels from JSON loads backward-compatibly with an empty set.
        let json = std::fs::read_to_string(&path).expect("read");
        let mut root: serde_json::Value = serde_json::from_str(&json).expect("parse");
        if let Some(obj) = root.as_object_mut() {
            obj.remove("card_labels");
        }
        std::fs::write(&path, serde_json::to_string_pretty(&root).unwrap()).expect("write");
        let compat = ContactStore::new(path);
        assert!(!compat.is_card_label(&unlabelled_existing));
    }
}
