//! Persisted per-peer certificate disclosure policy, prompt store, and
//! typed-DM dispatch runtime (#2477).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use x0x_identity::cert_disclosure::{
    sign_disclosure, verify_disclosure_with, DisclosedCertStore, DisclosureContext,
    DisclosureCrypto, DisclosureError, MlDsaDisclosureCrypto, VerifiedDisclosure,
    DISCLOSED_CERT_STORE_CAP,
};

use crate::dm_inbox::{DmTypedPayload, DmTypedPayloadCompletion};
use crate::identity::{AgentId, Identity, UserId};
use crate::succession::SuccessionStore;
use crate::trust::TrustDecision;
use x0x_identity::user_key_link::Stance;

/// File name for persisted disclosure state inside `data_dir`.
pub const DISCLOSURE_POLICY_FILE: &str = "disclosure_policy_v1.json";

/// Schema version stored in `disclosure_policy_v1.json`.
pub const DISCLOSURE_POLICY_VERSION: u32 = 1;

/// Maximum number of simultaneously pending disclosure prompts.
pub const MAX_PENDING_PROMPTS: usize = 64;

/// Time-to-live for a pending disclosure prompt (7 days).
pub const PROMPT_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// Cooldown after a deny decision before re-prompting the same peer (24 hours).
pub const DENY_COOLDOWN_MS: u64 = 24 * 60 * 60 * 1_000;

/// Default action for certificate disclosure when no explicit policy matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DisclosureDefault {
    #[default]
    Ask,
    Never,
}

/// Kind of identity a disclosure policy applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisclosureScope {
    PeerAgent,
    PeerUser,
}

impl DisclosureScope {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PeerAgent => "peer_agent",
            Self::PeerUser => "peer_user",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "peer_agent" => Ok(Self::PeerAgent),
            "peer_user" => Ok(Self::PeerUser),
            other => Err(format!(
                "invalid target_kind/scope '{other}'; expected 'peer_agent' or 'peer_user'"
            )),
        }
    }
}

/// Target of a disclosure policy rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "target_kind", content = "target_id", rename_all = "snake_case")]
pub enum DisclosureTarget {
    PeerAgent(String),
    PeerUser(String),
}

impl DisclosureTarget {
    #[must_use]
    pub fn kind(&self) -> DisclosureScope {
        match self {
            Self::PeerAgent(_) => DisclosureScope::PeerAgent,
            Self::PeerUser(_) => DisclosureScope::PeerUser,
        }
    }

    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::PeerAgent(id) | Self::PeerUser(id) => id,
        }
    }

    /// Canonical map key (`agent:<64-hex>` or `user:<64-hex>`).
    #[must_use]
    pub fn key_string(&self) -> String {
        match self {
            Self::PeerAgent(id) => format!("agent:{id}"),
            Self::PeerUser(id) => format!("user:{id}"),
        }
    }

    /// Parse `agent:<64-hex>`, `user:<64-hex>`, or bare `<64-hex>`.
    pub fn parse(raw: &str, explicit_kind: Option<DisclosureScope>) -> Result<Self, String> {
        let (prefix_kind, hex_part) = if let Some(rest) = raw.strip_prefix("agent:") {
            (Some(DisclosureScope::PeerAgent), rest)
        } else if let Some(rest) = raw.strip_prefix("user:") {
            (Some(DisclosureScope::PeerUser), rest)
        } else {
            (None, raw)
        };

        let kind = match (prefix_kind, explicit_kind) {
            (Some(p), Some(e)) if p != e => {
                return Err(format!(
                    "target prefix '{}' conflicts with target_kind '{}'",
                    p.as_str(),
                    e.as_str()
                ));
            }
            (Some(p), _) => p,
            (None, Some(e)) => e,
            (None, None) => DisclosureScope::PeerAgent,
        };

        let normalized = validate_hex_id(hex_part)?;
        Ok(match kind {
            DisclosureScope::PeerAgent => Self::PeerAgent(normalized),
            DisclosureScope::PeerUser => Self::PeerUser(normalized),
        })
    }
}

/// Policy decision for certificate disclosure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisclosureDecision {
    Allow,
    Deny,
}

impl DisclosureDecision {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            other => Err(format!(
                "invalid decision '{other}'; expected 'allow' or 'deny'"
            )),
        }
    }
}

/// Lifecycle state of a disclosure prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisclosurePromptStatus {
    Pending,
    Allowed,
    Denied,
    Expired,
}

/// One persisted policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisclosurePolicyEntry {
    pub target_kind: DisclosureScope,
    pub target_id: String,
    pub decision: DisclosureDecision,
    pub updated_at_ms: u64,
}

/// One persisted disclosure prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisclosurePrompt {
    pub prompt_id: String,
    pub peer_agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_user_id: Option<String>,
    pub status: DisclosurePromptStatus,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_scope: Option<DisclosureScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<DisclosureDecision>,
}

/// Persisted verified peer certificate disclosure (`disclosure_policy_v1.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedVerifiedDisclosure {
    sender: String,
    user_id: String,
    certificate_b64: String,
    disclosed_at_ms: u64,
    last_used: u64,
}

/// Persisted JSON document stored in `disclosure_policy_v1.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedDisclosureState {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    policies: BTreeMap<String, DisclosurePolicyEntry>,
    #[serde(default)]
    prompts: BTreeMap<String, DisclosurePrompt>,
    #[serde(default)]
    deny_cooldowns: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    received_certs: BTreeMap<String, PersistedVerifiedDisclosure>,
    #[serde(default)]
    received_certs_tick: u64,
}

fn default_version() -> u32 {
    DISCLOSURE_POLICY_VERSION
}

impl Default for PersistedDisclosureState {
    fn default() -> Self {
        Self {
            version: DISCLOSURE_POLICY_VERSION,
            policies: BTreeMap::new(),
            prompts: BTreeMap::new(),
            deny_cooldowns: BTreeMap::new(),
            received_certs: BTreeMap::new(),
            received_certs_tick: 0,
        }
    }
}

/// Errors returned by [`DisclosureStore::decide_prompt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecidePromptError {
    NotFound,
    Expired,
    AlreadyDecided,
    MissingVerifiedPeerCert,
    InvalidInput(String),
    Io(String),
}

/// Errors returned by [`DisclosureStore::enqueue_prompt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnqueuePromptError {
    PendingCapReached,
    PolicyAlreadyExists { decision: DisclosureDecision },
    InDenyCooldown { until_ms: u64 },
    InvalidInput(String),
    Io(String),
}

/// Errors returned by [`DisclosureStore::list_prompts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListPromptsError {
    InvalidInput(String),
    Io(String),
}

/// Thread-safe persisted store for certificate disclosure policies and prompts.
pub struct DisclosureStore {
    path: Option<PathBuf>,
    inner: Mutex<PersistedDisclosureState>,
}

impl DisclosureStore {
    /// Open or initialize `disclosure_policy_v1.json` at `path`.
    pub fn open(path: PathBuf) -> Result<Self, String> {
        let state = match std::fs::read(&path) {
            Ok(bytes) => {
                let parsed: PersistedDisclosureState = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("parse {}: {e}", path.display()))?;
                if parsed.version != DISCLOSURE_POLICY_VERSION {
                    return Err(format!(
                        "unsupported disclosure policy version {} in {}",
                        parsed.version,
                        path.display()
                    ));
                }
                parsed
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                PersistedDisclosureState::default()
            }
            Err(e) => return Err(format!("read {}: {e}", path.display())),
        };
        Ok(Self {
            path: Some(path),
            inner: Mutex::new(state),
        })
    }

    /// Create an in-memory store (for tests that do not need persistence).
    #[cfg(test)]
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            path: None,
            inner: Mutex::new(PersistedDisclosureState::default()),
        }
    }

    /// Path to the backing `disclosure_policy_v1.json`, if persisted.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Current Unix timestamp in milliseconds.
    #[must_use]
    pub fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0)
    }

    /// Enqueue a pending prompt if the peer has no active policy, is not in
    /// deny cooldown, and the pending-prompt cap (`MAX_PENDING_PROMPTS`) has
    /// room. If a pending prompt already exists for `peer_agent_id`, it is
    /// returned unchanged.
    pub fn enqueue_prompt(
        &self,
        peer_agent_id: &str,
        peer_user_id: Option<&str>,
        now_ms: u64,
    ) -> Result<DisclosurePrompt, EnqueuePromptError> {
        self.enqueue_prompt_with_succession(peer_agent_id, peer_user_id, now_ms, None)
    }

    pub(crate) fn enqueue_prompt_with_succession(
        &self,
        peer_agent_id: &str,
        peer_user_id: Option<&str>,
        now_ms: u64,
        succession: Option<&SuccessionStore>,
    ) -> Result<DisclosurePrompt, EnqueuePromptError> {
        let peer_agent_id =
            validate_hex_id(peer_agent_id).map_err(EnqueuePromptError::InvalidInput)?;
        let peer_user_id = match peer_user_id {
            Some(uid) => Some(validate_hex_id(uid).map_err(EnqueuePromptError::InvalidInput)?),
            None => None,
        };

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| EnqueuePromptError::Io("disclosure store lock poisoned".to_string()))?;
        let mut next = guard.clone();
        let swept = sweep_expired_locked(&mut next, now_ms);

        if let Some(decision) =
            decision_for_state(&next, &peer_agent_id, peer_user_id.as_deref(), succession)
        {
            if swept && persist_locked(self.path.as_deref(), &next).is_ok() {
                *guard = next;
            }
            return Err(EnqueuePromptError::PolicyAlreadyExists { decision });
        }

        if let Some(&until_ms) = next.deny_cooldowns.get(&peer_agent_id) {
            if now_ms < until_ms {
                if swept && persist_locked(self.path.as_deref(), &next).is_ok() {
                    *guard = next;
                }
                return Err(EnqueuePromptError::InDenyCooldown { until_ms });
            }
            next.deny_cooldowns.remove(&peer_agent_id);
        }

        if let Some(existing_id) = next
            .prompts
            .values()
            .find(|p| {
                p.status == DisclosurePromptStatus::Pending && p.peer_agent_id == peer_agent_id
            })
            .map(|p| p.prompt_id.clone())
        {
            let mut updated = false;
            if let Some(existing) = next.prompts.get_mut(&existing_id) {
                if existing.peer_user_id.is_none() && peer_user_id.is_some() {
                    existing.peer_user_id = peer_user_id;
                    updated = true;
                }
            }
            let existing = next
                .prompts
                .get(&existing_id)
                .cloned()
                .ok_or_else(|| EnqueuePromptError::Io("pending prompt vanished".to_string()))?;
            if updated {
                persist_locked(self.path.as_deref(), &next).map_err(EnqueuePromptError::Io)?;
                *guard = next;
            } else if swept && persist_locked(self.path.as_deref(), &next).is_ok() {
                *guard = next;
            }
            return Ok(existing);
        }

        let pending_count = next
            .prompts
            .values()
            .filter(|p| p.status == DisclosurePromptStatus::Pending)
            .count();
        if pending_count >= MAX_PENDING_PROMPTS {
            if swept && persist_locked(self.path.as_deref(), &next).is_ok() {
                *guard = next;
            }
            return Err(EnqueuePromptError::PendingCapReached);
        }

        let prompt_id = uuid::Uuid::new_v4().to_string();
        let prompt = DisclosurePrompt {
            prompt_id: prompt_id.clone(),
            peer_agent_id,
            peer_user_id,
            status: DisclosurePromptStatus::Pending,
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(PROMPT_TTL_MS),
            decided_at_ms: None,
            decided_scope: None,
            decision: None,
        };
        next.prompts.insert(prompt_id, prompt.clone());
        persist_locked(self.path.as_deref(), &next).map_err(EnqueuePromptError::Io)?;
        *guard = next;
        Ok(prompt)
    }

    /// Compare-and-swap decision on a pending prompt.
    pub fn decide_prompt(
        &self,
        prompt_id: &str,
        decision: DisclosureDecision,
        scope: Option<DisclosureScope>,
        now_ms: u64,
    ) -> Result<(DisclosurePrompt, DisclosurePolicyEntry), DecidePromptError> {
        let scope = scope.unwrap_or(DisclosureScope::PeerAgent);
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| DecidePromptError::Io("disclosure store lock poisoned".to_string()))?;
        let mut next = guard.clone();
        let swept = sweep_expired_locked(&mut next, now_ms);

        let Some(prompt) = next.prompts.get(prompt_id).cloned() else {
            if swept && persist_locked(self.path.as_deref(), &next).is_ok() {
                *guard = next;
            }
            return Err(DecidePromptError::NotFound);
        };
        match prompt.status {
            DisclosurePromptStatus::Allowed | DisclosurePromptStatus::Denied => {
                if swept && persist_locked(self.path.as_deref(), &next).is_ok() {
                    *guard = next;
                }
                return Err(DecidePromptError::AlreadyDecided);
            }
            DisclosurePromptStatus::Expired => {
                if swept && persist_locked(self.path.as_deref(), &next).is_ok() {
                    *guard = next;
                }
                return Err(DecidePromptError::Expired);
            }
            DisclosurePromptStatus::Pending => {}
        }

        let target = match scope {
            DisclosureScope::PeerAgent => DisclosureTarget::PeerAgent(prompt.peer_agent_id.clone()),
            DisclosureScope::PeerUser => {
                let Some(uid) = prompt.peer_user_id.clone() else {
                    if swept && persist_locked(self.path.as_deref(), &next).is_ok() {
                        *guard = next;
                    }
                    return Err(DecidePromptError::MissingVerifiedPeerCert);
                };
                DisclosureTarget::PeerUser(uid)
            }
        };

        let updated_prompt = DisclosurePrompt {
            status: match decision {
                DisclosureDecision::Allow => DisclosurePromptStatus::Allowed,
                DisclosureDecision::Deny => DisclosurePromptStatus::Denied,
            },
            decided_at_ms: Some(now_ms),
            decided_scope: Some(scope),
            decision: Some(decision),
            ..prompt
        };
        let policy = DisclosurePolicyEntry {
            target_kind: target.kind(),
            target_id: target.id().to_string(),
            decision,
            updated_at_ms: now_ms,
        };

        next.prompts
            .insert(prompt_id.to_string(), updated_prompt.clone());
        next.policies.insert(target.key_string(), policy.clone());
        match decision {
            DisclosureDecision::Deny => {
                next.deny_cooldowns.insert(
                    updated_prompt.peer_agent_id.clone(),
                    now_ms.saturating_add(DENY_COOLDOWN_MS),
                );
            }
            DisclosureDecision::Allow => {
                next.deny_cooldowns.remove(&updated_prompt.peer_agent_id);
            }
        }
        persist_locked(self.path.as_deref(), &next).map_err(DecidePromptError::Io)?;
        *guard = next;
        Ok((updated_prompt, policy))
    }

    /// List prompts filtered by status (`pending` or `all`), optional peer agent ID, and limit.
    pub fn list_prompts(
        &self,
        include_all: bool,
        peer_agent_id: Option<&str>,
        limit: usize,
        now_ms: u64,
    ) -> Result<Vec<DisclosurePrompt>, ListPromptsError> {
        let peer_filter = match peer_agent_id {
            Some(id) => Some(validate_hex_id(id).map_err(ListPromptsError::InvalidInput)?),
            None => None,
        };
        let cap = limit.min(MAX_PENDING_PROMPTS);
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ListPromptsError::Io("disclosure store lock poisoned".to_string()))?;
        let mut next = guard.clone();
        let swept = sweep_expired_locked(&mut next, now_ms);
        if swept && persist_locked(self.path.as_deref(), &next).is_ok() {
            *guard = next;
        }

        let mut items: Vec<DisclosurePrompt> = guard
            .prompts
            .values()
            .filter(|p| include_all || p.status == DisclosurePromptStatus::Pending)
            .filter(|p| {
                peer_filter
                    .as_deref()
                    .is_none_or(|peer| p.peer_agent_id == peer)
            })
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.prompt_id.cmp(&b.prompt_id))
        });
        items.truncate(cap);
        Ok(items)
    }

    /// List policy entries with optional `target_kind` and `decision` filters.
    pub fn list_policies(
        &self,
        target_kind: Option<DisclosureScope>,
        decision: Option<DisclosureDecision>,
    ) -> Result<Vec<DisclosurePolicyEntry>, String> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| "disclosure store lock poisoned".to_string())?;
        let mut entries: Vec<DisclosurePolicyEntry> = guard
            .policies
            .values()
            .filter(|p| target_kind.is_none_or(|k| p.target_kind == k))
            .filter(|p| decision.is_none_or(|d| p.decision == d))
            .cloned()
            .collect();
        entries.sort_by(|a, b| {
            a.target_kind
                .cmp(&b.target_kind)
                .then_with(|| a.target_id.cmp(&b.target_id))
        });
        Ok(entries)
    }

    /// Insert or update a disclosure policy rule and persist immediately.
    pub fn upsert_policy(
        &self,
        target: DisclosureTarget,
        decision: DisclosureDecision,
        now_ms: u64,
    ) -> Result<DisclosurePolicyEntry, String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "disclosure store lock poisoned".to_string())?;
        let mut next = guard.clone();
        let entry = DisclosurePolicyEntry {
            target_kind: target.kind(),
            target_id: target.id().to_string(),
            decision,
            updated_at_ms: now_ms,
        };
        next.policies.insert(target.key_string(), entry.clone());
        if let DisclosureTarget::PeerAgent(ref agent_id) = target {
            match decision {
                DisclosureDecision::Deny => {
                    next.deny_cooldowns
                        .insert(agent_id.clone(), now_ms.saturating_add(DENY_COOLDOWN_MS));
                }
                DisclosureDecision::Allow => {
                    next.deny_cooldowns.remove(agent_id);
                }
            }
        }
        persist_locked(self.path.as_deref(), &next)?;
        *guard = next;
        Ok(entry)
    }

    /// Delete a disclosure policy rule and persist if removed.
    pub fn delete_policy(&self, target: &DisclosureTarget) -> Result<bool, String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "disclosure store lock poisoned".to_string())?;
        let mut next = guard.clone();
        let removed_entry = next.policies.remove(&target.key_string());
        if let Some(entry) = removed_entry {
            if let DisclosureTarget::PeerAgent(agent_id) = target {
                if entry.decision == DisclosureDecision::Deny {
                    next.deny_cooldowns.remove(agent_id);
                }
            }
            persist_locked(self.path.as_deref(), &next)?;
            *guard = next;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Return whether `peer_agent_id` is currently within its 24 h deny cooldown.
    #[must_use]
    pub fn is_in_deny_cooldown(&self, peer_agent_id: &str, now_ms: u64) -> bool {
        let Ok(normalized) = validate_hex_id(peer_agent_id) else {
            return false;
        };
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        guard
            .deny_cooldowns
            .get(&normalized)
            .is_some_and(|&until_ms| now_ms < until_ms)
    }

    /// Atomically persist a verified peer disclosure alongside any prompt state
    /// transition under `default_action`, bounded to [`DISCLOSED_CERT_STORE_CAP`]
    /// senders (LRU eviction, latest-wins by `disclosed_at_ms`).
    pub fn ingest_verified_disclosure(
        &self,
        disclosure: &VerifiedDisclosure,
        default_action: DisclosureDefault,
        now_ms: u64,
    ) -> Result<(bool, DisclosurePolicyAction), String> {
        self.ingest_verified_disclosure_with_succession(disclosure, default_action, now_ms, None)
    }

    pub(crate) fn ingest_verified_disclosure_with_succession(
        &self,
        disclosure: &VerifiedDisclosure,
        default_action: DisclosureDefault,
        now_ms: u64,
        succession: Option<&SuccessionStore>,
    ) -> Result<(bool, DisclosurePolicyAction), String> {
        let sender_hex = hex::encode(disclosure.sender);
        let user_hex = hex::encode(disclosure.user_id);

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "disclosure store lock poisoned".to_string())?;
        let mut next = guard.clone();
        let swept = sweep_expired_locked(&mut next, now_ms);

        let (policy_action, prompt_changed) = evaluate_policy_on_state(
            &mut next,
            &sender_hex,
            Some(&user_hex),
            default_action,
            now_ms,
            succession,
        );

        let cert_inserted = insert_persisted_disclosure_locked(&mut next, disclosure, &sender_hex);

        if cert_inserted || prompt_changed || swept {
            persist_locked(self.path.as_deref(), &next)?;
            *guard = next;
        }
        Ok((cert_inserted, policy_action))
    }

    /// Load all persisted verified peer disclosures ordered from least to most
    /// recently used so an in-memory [`DisclosedCertStore`] preserves LRU order.
    pub fn load_verified_disclosures(&self) -> Result<Vec<VerifiedDisclosure>, String> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| "disclosure store lock poisoned".to_string())?;
        let mut entries: Vec<&PersistedVerifiedDisclosure> =
            guard.received_certs.values().collect();
        entries.sort_by_key(|e| e.last_used);
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let Ok(sender_bytes) = hex::decode(&entry.sender) else {
                continue;
            };
            let Ok(user_bytes) = hex::decode(&entry.user_id) else {
                continue;
            };
            let (Ok(sender), Ok(user_id)) = (
                <[u8; 32]>::try_from(sender_bytes.as_slice()),
                <[u8; 32]>::try_from(user_bytes.as_slice()),
            ) else {
                continue;
            };
            let Ok(certificate) =
                base64::engine::general_purpose::STANDARD.decode(&entry.certificate_b64)
            else {
                continue;
            };
            out.push(VerifiedDisclosure {
                sender,
                user_id,
                certificate,
                disclosed_at_ms: entry.disclosed_at_ms,
            });
        }
        Ok(out)
    }

    /// Effective policy decision for a peer (peer_agent overrides peer_user if both exist).
    #[must_use]
    pub fn decision_for(
        &self,
        peer_agent_id: &str,
        peer_user_id: Option<&str>,
    ) -> Option<DisclosureDecision> {
        self.decision_for_with_succession(peer_agent_id, peer_user_id, None)
    }

    pub(crate) fn decision_for_with_succession(
        &self,
        peer_agent_id: &str,
        peer_user_id: Option<&str>,
        succession: Option<&SuccessionStore>,
    ) -> Option<DisclosureDecision> {
        let guard = self.inner.lock().ok()?;
        let agent_id = validate_hex_id(peer_agent_id).ok();
        let user_id = peer_user_id.and_then(|uid| validate_hex_id(uid).ok());
        if let Some(ref aid) = agent_id {
            if let Some(entry) = guard.policies.get(&format!("agent:{aid}")) {
                return Some(entry.decision);
            }
        }
        let uid = user_id.as_deref()?;
        resolve_peer_user_decision(&guard.policies, uid, succession)
    }
}

/// Signed outbound `CertDisclosureV1` payload ready to send over gossip DM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedDisclosure {
    pub payload: Vec<u8>,
    pub cert_digest: [u8; 32],
}

/// Signed outbound disclosure paired with its RAII in-flight reservation.
pub struct ReservedDisclosure {
    pub disclosure: AuthorizedDisclosure,
    pub guard: OutboundDisclosureGuard,
}

/// Whether this daemon should register the `CERT_DISCLOSURE_V1_PREFIX` typed
/// DM route (and therefore advertise capability bit 29 once the DM inbox is
/// ready).
///
/// Under `DisclosureDefault::Ask`, the route is active while staying
/// fail-closed (no outbound disclosure without an explicit `Allow` policy).
/// Under `DisclosureDefault::Never`, bit 29 is withheld unless at least one
/// explicit `Allow` policy is already persisted.
#[must_use]
pub fn should_advertise_cert_disclosure(
    default: DisclosureDefault,
    store: &DisclosureStore,
) -> bool {
    match default {
        DisclosureDefault::Ask => true,
        DisclosureDefault::Never => store
            .list_policies(None, Some(DisclosureDecision::Allow))
            .is_ok_and(|policies| !policies.is_empty()),
    }
}

/// Fail-closed policy evaluation outcome for disclosing our certificate to a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisclosurePolicyAction {
    /// An explicit `allow` policy permits disclosing our certificate to this peer.
    Allow,
    /// An explicit `deny` policy forbids disclosing and suppresses prompts.
    Deny,
    /// No policy exists and `disclosure_default == Never`; do not disclose or prompt.
    NeverDefault,
    /// No policy exists and `disclosure_default == Ask`; a prompt is pending for owner decision.
    PromptQueued { prompt_id: String },
    /// No policy exists and `disclosure_default == Ask`, but the peer is in 24 h deny cooldown.
    SuppressedCooldown { until_ms: u64 },
    /// No policy exists and `disclosure_default == Ask`, but the pending prompt cap is full.
    SuppressedPendingCap,
}

/// Why an inbound `CERT_DISCLOSURE_V1_PREFIX` typed DM was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundDisclosureReject {
    /// Payload was not transport/signature-verified.
    Unverified,
    /// Sender is blocked or failed machine attribution.
    Blocked,
    /// Structural, temporal, revocation, or ML-DSA verification failed.
    VerifyFailed(DisclosureError),
    /// Persisting prompt state or acquiring internal state lock failed.
    StorageError(String),
}

impl InboundDisclosureReject {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unverified => "unverified_disclosure",
            Self::Blocked => "sender_blocked",
            Self::VerifyFailed(_) => "invalid_disclosure",
            Self::StorageError(_) => "disclosure_storage_error",
        }
    }
}

/// Outcome of handling one inbound `CERT_DISCLOSURE_V1_PREFIX` typed DM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundDisclosureOutcome {
    /// Peer disclosure verified, policy evaluated, and cert recorded.
    Accepted {
        disclosure: VerifiedDisclosure,
        inserted: bool,
        policy_action: DisclosurePolicyAction,
    },
    /// Rejected fail-closed; durable ACK withheld, no cert stored, no prompt queued.
    Rejected(InboundDisclosureReject),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct InFlightDisclosureKey {
    peer: [u8; 32],
    cert_digest: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
struct SentDisclosureEntry {
    cert_digest: [u8; 32],
    last_used: u64,
}

#[derive(Debug, Default)]
struct SentDisclosureCache {
    entries: HashMap<[u8; 32], SentDisclosureEntry>,
    in_flight: HashSet<InFlightDisclosureKey>,
    tick: u64,
}

impl SentDisclosureCache {
    fn has_sent_or_in_flight(&mut self, peer: &[u8; 32], cert_digest: &[u8; 32]) -> bool {
        if self.in_flight.contains(&InFlightDisclosureKey {
            peer: *peer,
            cert_digest: *cert_digest,
        }) {
            return true;
        }
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;
        let Some(entry) = self.entries.get_mut(peer) else {
            return false;
        };
        entry.last_used = tick;
        &entry.cert_digest == cert_digest
    }

    fn try_reserve(&mut self, peer: [u8; 32], cert_digest: [u8; 32]) -> bool {
        if self.has_sent_or_in_flight(&peer, &cert_digest) {
            return false;
        }
        if self.in_flight.len() >= DISCLOSED_CERT_STORE_CAP {
            return false;
        }
        self.in_flight
            .insert(InFlightDisclosureKey { peer, cert_digest })
    }

    fn release_in_flight(&mut self, peer: [u8; 32], cert_digest: [u8; 32]) {
        self.in_flight
            .remove(&InFlightDisclosureKey { peer, cert_digest });
    }

    fn record(&mut self, peer: [u8; 32], cert_digest: [u8; 32]) {
        self.in_flight
            .remove(&InFlightDisclosureKey { peer, cert_digest });
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;
        if let Some(entry) = self.entries.get_mut(&peer) {
            *entry = SentDisclosureEntry {
                cert_digest,
                last_used: tick,
            };
            return;
        }
        if self.entries.len() >= DISCLOSED_CERT_STORE_CAP {
            if let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| *k)
            {
                self.entries.remove(&victim);
            }
        }
        self.entries.insert(
            peer,
            SentDisclosureEntry {
                cert_digest,
                last_used: tick,
            },
        );
    }
}

/// RAII in-flight reservation preventing duplicate concurrent outbound
/// disclosures for the same `(peer, cert_digest)`. Automatically releases on
/// error, cancellation, or drop unless [`Self::commit`] is called after a
/// successful durable gossip send.
pub struct OutboundDisclosureGuard {
    runtime: Arc<DisclosureRuntime>,
    peer: [u8; 32],
    cert_digest: [u8; 32],
    committed: bool,
}

impl OutboundDisclosureGuard {
    /// Promote the reservation into the completed-send dedupe set.
    pub fn commit(mut self) {
        self.committed = true;
        if let Ok(mut guard) = self.runtime.sent_to_peers.lock() {
            guard.record(self.peer, self.cert_digest);
        }
    }
}

impl Drop for OutboundDisclosureGuard {
    fn drop(&mut self) {
        if !self.committed {
            if let Ok(mut guard) = self.runtime.sent_to_peers.lock() {
                guard.release_in_flight(self.peer, self.cert_digest);
            }
        }
    }
}

/// Runtime state for inbound `CERT_DISCLOSURE_V1_PREFIX` dispatch and
/// fail-closed outbound certificate disclosure gating (#2477 Slice 2).
pub struct DisclosureRuntime {
    store: Arc<DisclosureStore>,
    default_action: DisclosureDefault,
    succession: Option<Arc<std::sync::RwLock<SuccessionStore>>>,
    received_certs: Mutex<DisclosedCertStore>,
    sent_to_peers: Mutex<SentDisclosureCache>,
}

impl DisclosureRuntime {
    /// Construct a disclosure runtime backed by `store` and `default_action`,
    /// reloading any verified peer certificates persisted in `store`.
    #[must_use]
    pub fn new(store: Arc<DisclosureStore>, default_action: DisclosureDefault) -> Self {
        let mut received = DisclosedCertStore::new();
        if let Ok(persisted) = store.load_verified_disclosures() {
            for item in persisted {
                let _ = received.insert(item);
            }
        }
        Self {
            store,
            default_action,
            succession: None,
            received_certs: Mutex::new(received),
            sent_to_peers: Mutex::new(SentDisclosureCache::default()),
        }
    }

    /// Attach a shared user-key succession store for read-time `PeerUser`
    /// policy carry-over.
    #[must_use]
    pub fn with_succession_store(
        mut self,
        succession: Arc<std::sync::RwLock<SuccessionStore>>,
    ) -> Self {
        self.succession = Some(succession);
        self
    }

    fn read_succession(&self) -> Option<std::sync::RwLockReadGuard<'_, SuccessionStore>> {
        self.succession.as_ref().map(|slot| {
            slot.read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        })
    }

    /// Underlying persisted disclosure policy and prompt store.
    #[must_use]
    pub fn store(&self) -> &Arc<DisclosureStore> {
        &self.store
    }

    /// Configured default action when no explicit policy matches.
    #[must_use]
    pub fn default_action(&self) -> DisclosureDefault {
        self.default_action
    }

    /// Whether this runtime's config + persisted policies permit advertising
    /// capability bit 29 once the DM inbox is ready.
    #[must_use]
    pub fn should_advertise_capability(&self) -> bool {
        should_advertise_cert_disclosure(self.default_action, &self.store)
    }

    /// Latest verified disclosure received from `sender`, if any.
    #[must_use]
    pub fn verified_disclosure_for(&self, sender: &AgentId) -> Option<VerifiedDisclosure> {
        let mut guard = self.received_certs.lock().ok()?;
        guard.get(&sender.0).cloned()
    }

    /// Evaluate outbound disclosure policy for a peer. Fail-closed: returns
    /// [`DisclosurePolicyAction::Allow`] only when an explicit `Allow` policy
    /// matches; under `DisclosureDefault::Ask` with no policy, queues a
    /// pending prompt.
    pub fn evaluate_outbound_policy(
        &self,
        peer_agent_id: &AgentId,
        peer_user_id: Option<&UserId>,
        now_ms: u64,
    ) -> Result<DisclosurePolicyAction, String> {
        let peer_agent_hex = hex::encode(peer_agent_id.0);
        let peer_user_hex = peer_user_id.map(|u| hex::encode(u.0));
        let succession_guard = self.read_succession();
        let succession = succession_guard.as_deref();
        match self.store.decision_for_with_succession(
            &peer_agent_hex,
            peer_user_hex.as_deref(),
            succession,
        ) {
            Some(DisclosureDecision::Allow) => Ok(DisclosurePolicyAction::Allow),
            Some(DisclosureDecision::Deny) => Ok(DisclosurePolicyAction::Deny),
            None => match self.default_action {
                DisclosureDefault::Never => Ok(DisclosurePolicyAction::NeverDefault),
                DisclosureDefault::Ask => {
                    match self.store.enqueue_prompt_with_succession(
                        &peer_agent_hex,
                        peer_user_hex.as_deref(),
                        now_ms,
                        succession,
                    ) {
                        Ok(prompt) => Ok(DisclosurePolicyAction::PromptQueued {
                            prompt_id: prompt.prompt_id,
                        }),
                        Err(EnqueuePromptError::PolicyAlreadyExists {
                            decision: DisclosureDecision::Allow,
                        }) => Ok(DisclosurePolicyAction::Allow),
                        Err(EnqueuePromptError::PolicyAlreadyExists {
                            decision: DisclosureDecision::Deny,
                        }) => Ok(DisclosurePolicyAction::Deny),
                        Err(EnqueuePromptError::InDenyCooldown { until_ms }) => {
                            Ok(DisclosurePolicyAction::SuppressedCooldown { until_ms })
                        }
                        Err(EnqueuePromptError::PendingCapReached) => {
                            Ok(DisclosurePolicyAction::SuppressedPendingCap)
                        }
                        Err(EnqueuePromptError::InvalidInput(e) | EnqueuePromptError::Io(e)) => {
                            Err(e)
                        }
                    }
                }
            },
        }
    }

    /// Whether we already disclosed (or currently have an in-flight send for)
    /// `cert_digest` to `peer` in this session. Fails closed (`true`) if the
    /// internal mutex is poisoned.
    #[must_use]
    pub fn has_already_disclosed_cert(&self, peer: &AgentId, cert_digest: &[u8; 32]) -> bool {
        self.sent_to_peers
            .lock()
            .map(|mut guard| guard.has_sent_or_in_flight(&peer.0, cert_digest))
            .unwrap_or(true)
    }

    /// Record that we sent our certificate with `cert_digest` to `peer`.
    pub fn record_outbound_disclosure(&self, peer: &AgentId, cert_digest: [u8; 32]) {
        if let Ok(mut guard) = self.sent_to_peers.lock() {
            guard.record(peer.0, cert_digest);
        }
    }

    /// Acquire a bounded in-flight reservation for `(peer, cert_digest)` so
    /// concurrent triggers cannot both sign and send a duplicate disclosure.
    #[must_use]
    pub fn reserve_outbound_disclosure(
        self: &Arc<Self>,
        peer: AgentId,
        cert_digest: [u8; 32],
    ) -> Option<OutboundDisclosureGuard> {
        let reserved = self
            .sent_to_peers
            .lock()
            .map(|mut guard| guard.try_reserve(peer.0, cert_digest))
            .unwrap_or(false);
        reserved.then(|| OutboundDisclosureGuard {
            runtime: Arc::clone(self),
            peer: peer.0,
            cert_digest,
            committed: false,
        })
    }

    /// Build and sign a `CertDisclosureV1` payload for `audience` only when an
    /// explicit `Allow` policy matches, a local user certificate is bound, and
    /// the same certificate has not already been disclosed (or reserved in
    /// flight) for `audience`.
    pub fn build_authorized_disclosure(
        &self,
        identity: &Identity,
        audience: &AgentId,
        peer_user_id: Option<&UserId>,
        now_ms: u64,
    ) -> Result<Option<AuthorizedDisclosure>, String> {
        if *audience == identity.agent_id() {
            return Ok(None);
        }
        let peer_agent_hex = hex::encode(audience.0);
        let peer_user_hex = peer_user_id.map(|u| hex::encode(u.0));
        let decision = {
            let succession_guard = self.read_succession();
            self.store.decision_for_with_succession(
                &peer_agent_hex,
                peer_user_hex.as_deref(),
                succession_guard.as_deref(),
            )
        };
        if decision != Some(DisclosureDecision::Allow) {
            return Ok(None);
        }
        let (Some(user_id), Some(cert)) = (identity.user_id(), identity.agent_certificate()) else {
            return Ok(None);
        };
        let cert_bytes = cert
            .to_storage_bytes()
            .map_err(|e| format!("serialize agent certificate: {e}"))?;
        let cert_digest = *blake3::hash(&cert_bytes).as_bytes();
        if self.has_already_disclosed_cert(audience, &cert_digest) {
            return Ok(None);
        }
        let payload = sign_disclosure(
            identity.agent_keypair(),
            user_id.0,
            cert_bytes,
            audience.0,
            now_ms,
        )
        .map_err(|e| format!("sign certificate disclosure: {e}"))?;
        Ok(Some(AuthorizedDisclosure {
            payload,
            cert_digest,
        }))
    }

    /// Atomically reserve an in-flight slot for `(audience, cert_digest)` and
    /// then sign an authorized `CertDisclosureV1` payload. If signing fails or
    /// the caller drops the guard without calling [`OutboundDisclosureGuard::commit`],
    /// the in-flight reservation is automatically released.
    pub fn reserve_and_build_authorized_disclosure(
        self: &Arc<Self>,
        identity: &Identity,
        audience: &AgentId,
        peer_user_id: Option<&UserId>,
        now_ms: u64,
    ) -> Result<Option<ReservedDisclosure>, String> {
        if *audience == identity.agent_id() {
            return Ok(None);
        }
        let peer_agent_hex = hex::encode(audience.0);
        let peer_user_hex = peer_user_id.map(|u| hex::encode(u.0));
        let decision = {
            let succession_guard = self.read_succession();
            self.store.decision_for_with_succession(
                &peer_agent_hex,
                peer_user_hex.as_deref(),
                succession_guard.as_deref(),
            )
        };
        if decision != Some(DisclosureDecision::Allow) {
            return Ok(None);
        }
        let (Some(user_id), Some(cert)) = (identity.user_id(), identity.agent_certificate()) else {
            return Ok(None);
        };
        let cert_bytes = cert
            .to_storage_bytes()
            .map_err(|e| format!("serialize agent certificate: {e}"))?;
        let cert_digest = *blake3::hash(&cert_bytes).as_bytes();
        let Some(guard) = self.reserve_outbound_disclosure(*audience, cert_digest) else {
            return Ok(None);
        };
        let payload = sign_disclosure(
            identity.agent_keypair(),
            user_id.0,
            cert_bytes,
            audience.0,
            now_ms,
        )
        .map_err(|e| format!("sign certificate disclosure: {e}"))?;
        Ok(Some(ReservedDisclosure {
            disclosure: AuthorizedDisclosure {
                payload,
                cert_digest,
            },
            guard,
        }))
    }

    /// Handle an inbound `CERT_DISCLOSURE_V1_PREFIX` typed DM payload using
    /// real ML-DSA-65 verification.
    pub fn handle_inbound_payload(
        &self,
        local_agent_id: AgentId,
        typed: DmTypedPayload,
        sender_blocked: bool,
        sender_revoked: bool,
        now_ms: u64,
    ) -> InboundDisclosureOutcome {
        self.handle_inbound_payload_with_crypto(
            local_agent_id,
            typed,
            sender_blocked,
            sender_revoked,
            now_ms,
            &mut MlDsaDisclosureCrypto,
        )
    }

    /// [`Self::handle_inbound_payload`] with an injectable [`DisclosureCrypto`].
    pub fn handle_inbound_payload_with_crypto<C: DisclosureCrypto + ?Sized>(
        &self,
        local_agent_id: AgentId,
        typed: DmTypedPayload,
        sender_blocked: bool,
        sender_revoked: bool,
        now_ms: u64,
        crypto: &mut C,
    ) -> InboundDisclosureOutcome {
        let DmTypedPayload {
            sender,
            payload,
            verified,
            trust_decision,
            completion,
            ..
        } = typed;

        if !verified {
            if let Some(tx) = completion {
                let _ = tx.send(Err(InboundDisclosureReject::Unverified
                    .as_str()
                    .to_string()));
            }
            return InboundDisclosureOutcome::Rejected(InboundDisclosureReject::Unverified);
        }

        if sender_blocked
            || matches!(
                trust_decision,
                Some(TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch)
            )
        {
            if let Some(tx) = completion {
                let _ = tx.send(Err(InboundDisclosureReject::Blocked.as_str().to_string()));
            }
            return InboundDisclosureOutcome::Rejected(InboundDisclosureReject::Blocked);
        }

        if sender_revoked {
            let err = DisclosureError::Revoked;
            if let Some(tx) = completion {
                let _ = tx.send(Err(err.to_string()));
            }
            return InboundDisclosureOutcome::Rejected(InboundDisclosureReject::VerifyFailed(err));
        }

        let ctx = DisclosureContext {
            local_agent_id: local_agent_id.0,
            attested_sender: sender.0,
            now_ms,
            sender_revoked: false,
        };
        let verified_disclosure = match verify_disclosure_with(&payload, &ctx, crypto) {
            Ok(v) => v,
            Err(err) => {
                if let Some(tx) = completion {
                    let _ = tx.send(Err(err.to_string()));
                }
                return InboundDisclosureOutcome::Rejected(InboundDisclosureReject::VerifyFailed(
                    err,
                ));
            }
        };

        // Persist the verified disclosure and any prompt transition atomically
        // (`0600` via `write_secret_file`) before resolving the durable v2 ACK.
        let ingest_result = {
            let succession_guard = self.read_succession();
            self.store.ingest_verified_disclosure_with_succession(
                &verified_disclosure,
                self.default_action,
                now_ms,
                succession_guard.as_deref(),
            )
        };
        let (inserted, policy_action) = match ingest_result {
            Ok(result) => result,
            Err(err) => {
                if let Some(tx) = completion {
                    let _ = tx.send(Err(err.clone()));
                }
                return InboundDisclosureOutcome::Rejected(InboundDisclosureReject::StorageError(
                    err,
                ));
            }
        };

        if let Ok(mut guard) = self.received_certs.lock() {
            let _ = guard.insert(verified_disclosure.clone());
        } else {
            let msg = "disclosed cert store lock poisoned".to_string();
            if let Some(tx) = completion {
                let _ = tx.send(Err(msg.clone()));
            }
            return InboundDisclosureOutcome::Rejected(InboundDisclosureReject::StorageError(msg));
        }

        if let Some(tx) = completion {
            let status = if inserted {
                DmTypedPayloadCompletion::Inserted
            } else {
                DmTypedPayloadCompletion::Duplicate
            };
            let _ = tx.send(Ok(status));
        }

        InboundDisclosureOutcome::Accepted {
            disclosure: verified_disclosure,
            inserted,
            policy_action,
        }
    }
}

fn evaluate_policy_on_state(
    state: &mut PersistedDisclosureState,
    peer_agent_id: &str,
    peer_user_id: Option<&str>,
    default_action: DisclosureDefault,
    now_ms: u64,
    succession: Option<&SuccessionStore>,
) -> (DisclosurePolicyAction, bool) {
    if let Some(decision) = decision_for_state(state, peer_agent_id, peer_user_id, succession) {
        return (
            match decision {
                DisclosureDecision::Allow => DisclosurePolicyAction::Allow,
                DisclosureDecision::Deny => DisclosurePolicyAction::Deny,
            },
            false,
        );
    }

    match default_action {
        DisclosureDefault::Never => (DisclosurePolicyAction::NeverDefault, false),
        DisclosureDefault::Ask => {
            if let Some(&until_ms) = state.deny_cooldowns.get(peer_agent_id) {
                if now_ms < until_ms {
                    return (
                        DisclosurePolicyAction::SuppressedCooldown { until_ms },
                        false,
                    );
                }
                state.deny_cooldowns.remove(peer_agent_id);
            }

            if let Some(existing_id) = state
                .prompts
                .values()
                .find(|p| {
                    p.status == DisclosurePromptStatus::Pending && p.peer_agent_id == peer_agent_id
                })
                .map(|p| p.prompt_id.clone())
            {
                let mut changed = false;
                if let Some(existing) = state.prompts.get_mut(&existing_id) {
                    if existing.peer_user_id.is_none() && peer_user_id.is_some() {
                        existing.peer_user_id = peer_user_id.map(str::to_string);
                        changed = true;
                    }
                }
                return (
                    DisclosurePolicyAction::PromptQueued {
                        prompt_id: existing_id,
                    },
                    changed,
                );
            }

            let pending_count = state
                .prompts
                .values()
                .filter(|p| p.status == DisclosurePromptStatus::Pending)
                .count();
            if pending_count >= MAX_PENDING_PROMPTS {
                return (DisclosurePolicyAction::SuppressedPendingCap, false);
            }

            let prompt_id = uuid::Uuid::new_v4().to_string();
            let prompt = DisclosurePrompt {
                prompt_id: prompt_id.clone(),
                peer_agent_id: peer_agent_id.to_string(),
                peer_user_id: peer_user_id.map(str::to_string),
                status: DisclosurePromptStatus::Pending,
                created_at_ms: now_ms,
                expires_at_ms: now_ms.saturating_add(PROMPT_TTL_MS),
                decided_at_ms: None,
                decided_scope: None,
                decision: None,
            };
            state.prompts.insert(prompt_id.clone(), prompt);
            (DisclosurePolicyAction::PromptQueued { prompt_id }, true)
        }
    }
}

fn insert_persisted_disclosure_locked(
    state: &mut PersistedDisclosureState,
    disclosure: &VerifiedDisclosure,
    sender_hex: &str,
) -> bool {
    state.received_certs_tick = state.received_certs_tick.saturating_add(1);
    let tick = state.received_certs_tick;
    if let Some(existing) = state.received_certs.get_mut(sender_hex) {
        existing.last_used = tick;
        if disclosure.disclosed_at_ms > existing.disclosed_at_ms {
            existing.user_id = hex::encode(disclosure.user_id);
            existing.certificate_b64 =
                base64::engine::general_purpose::STANDARD.encode(&disclosure.certificate);
            existing.disclosed_at_ms = disclosure.disclosed_at_ms;
            return true;
        }
        return false;
    }

    if state.received_certs.len() >= DISCLOSED_CERT_STORE_CAP {
        if let Some(victim) = state
            .received_certs
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(k, _)| k.clone())
        {
            state.received_certs.remove(&victim);
        }
    }

    state.received_certs.insert(
        sender_hex.to_string(),
        PersistedVerifiedDisclosure {
            sender: sender_hex.to_string(),
            user_id: hex::encode(disclosure.user_id),
            certificate_b64: base64::engine::general_purpose::STANDARD
                .encode(&disclosure.certificate),
            disclosed_at_ms: disclosure.disclosed_at_ms,
            last_used: tick,
        },
    );
    true
}

fn decision_for_state(
    state: &PersistedDisclosureState,
    peer_agent_id: &str,
    peer_user_id: Option<&str>,
    succession: Option<&SuccessionStore>,
) -> Option<DisclosureDecision> {
    if let Some(entry) = state.policies.get(&format!("agent:{peer_agent_id}")) {
        return Some(entry.decision);
    }
    let uid = peer_user_id?;
    resolve_peer_user_decision(&state.policies, uid, succession)
}

fn resolve_peer_user_decision(
    policies: &BTreeMap<String, DisclosurePolicyEntry>,
    uid_hex: &str,
    succession: Option<&SuccessionStore>,
) -> Option<DisclosureDecision> {
    if let Some(store) = succession {
        if !store.is_user_ledger_empty() {
            let mut raw = [0u8; 32];
            if hex::decode_to_slice(uid_hex, &mut raw).is_ok() {
                let any_deny = policies.values().any(|entry| {
                    entry.target_kind == DisclosureScope::PeerUser
                        && entry.decision == DisclosureDecision::Deny
                });
                if let Some(resolved) =
                    store.resolve_user_stance_with(&UserId(raw), any_deny, || {
                        policies
                            .values()
                            .filter(|entry| entry.target_kind == DisclosureScope::PeerUser)
                            .filter_map(|entry| {
                                let mut id = [0u8; 32];
                                hex::decode_to_slice(&entry.target_id, &mut id).ok()?;
                                let stance = match entry.decision {
                                    DisclosureDecision::Allow => Stance::Disclose,
                                    DisclosureDecision::Deny => Stance::Block,
                                };
                                Some((UserId(id), stance))
                            })
                            .collect()
                    })
                {
                    return match resolved {
                        Some(Stance::Block) => Some(DisclosureDecision::Deny),
                        Some(Stance::Disclose | Stance::Allow) => Some(DisclosureDecision::Allow),
                        None => None,
                    };
                }
            }
        }
    }
    policies
        .get(&format!("user:{uid_hex}"))
        .map(|entry| entry.decision)
}

fn validate_hex_id(raw: &str) -> Result<String, String> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("expected 64-character hex id, got '{raw}'"));
    }
    Ok(raw.to_ascii_lowercase())
}

fn sweep_expired_locked(state: &mut PersistedDisclosureState, now_ms: u64) -> bool {
    let mut changed = false;
    for prompt in state.prompts.values_mut() {
        if prompt.status == DisclosurePromptStatus::Pending && now_ms >= prompt.expires_at_ms {
            prompt.status = DisclosurePromptStatus::Expired;
            changed = true;
        }
    }
    let before = state.deny_cooldowns.len();
    state.deny_cooldowns.retain(|_, &mut until| now_ms < until);
    if state.deny_cooldowns.len() != before {
        changed = true;
    }
    changed
}

fn persist_locked(path: Option<&Path>, state: &PersistedDisclosureState) -> Result<(), String> {
    let Some(path) = path else {
        return Ok(());
    };
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("serialize {}: {e}", path.display()))?;
    x0x_identity::secret_file::write_secret_file(path, &bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_id(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    #[test]
    fn round_trips_disclosure_policy_v1_json_with_private_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(DISCLOSURE_POLICY_FILE);
        let store = DisclosureStore::open(path.clone()).expect("open");

        let agent = hex_id(0x11);
        let user = hex_id(0x22);
        let now = 1_700_000_000_000u64;

        let p = store
            .enqueue_prompt(&agent, Some(&user), now)
            .expect("enqueue");
        store
            .upsert_policy(
                DisclosureTarget::PeerUser(user.clone()),
                DisclosureDecision::Allow,
                now,
            )
            .expect("upsert");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "disclosure_policy_v1.json must be 0600");
        }

        let reopened = DisclosureStore::open(path).expect("reopen");
        let prompts = reopened
            .list_prompts(false, None, 64, now)
            .expect("list prompts");
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0].prompt_id, p.prompt_id);

        let policies = reopened.list_policies(None, None).expect("list policies");
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].target_kind, DisclosureScope::PeerUser);
        assert_eq!(policies[0].target_id, user);
        assert_eq!(policies[0].decision, DisclosureDecision::Allow);
    }

    #[test]
    fn decide_prompt_cas_returns_already_decided_not_found_expired_and_missing_cert() {
        let store = DisclosureStore::in_memory();
        let agent = hex_id(0x33);
        let user = hex_id(0x44);
        let now = 1_700_000_000_000u64;

        // Unknown prompt -> NotFound
        assert_eq!(
            store.decide_prompt("missing", DisclosureDecision::Allow, None, now),
            Err(DecidePromptError::NotFound)
        );

        // peer_user without verified cert -> MissingVerifiedPeerCert
        let p_no_cert = store.enqueue_prompt(&agent, None, now).expect("enqueue");
        assert_eq!(
            store.decide_prompt(
                &p_no_cert.prompt_id,
                DisclosureDecision::Allow,
                Some(DisclosureScope::PeerUser),
                now
            ),
            Err(DecidePromptError::MissingVerifiedPeerCert)
        );

        // Decide allow -> second decide is AlreadyDecided
        let (decided, policy) = store
            .decide_prompt(
                &p_no_cert.prompt_id,
                DisclosureDecision::Allow,
                Some(DisclosureScope::PeerAgent),
                now,
            )
            .expect("first decide succeeds");
        assert_eq!(decided.status, DisclosurePromptStatus::Allowed);
        assert_eq!(policy.target_kind, DisclosureScope::PeerAgent);
        assert_eq!(
            store.decide_prompt(
                &p_no_cert.prompt_id,
                DisclosureDecision::Deny,
                Some(DisclosureScope::PeerAgent),
                now
            ),
            Err(DecidePromptError::AlreadyDecided)
        );

        // Expired prompt -> Expired
        let p_exp = store
            .enqueue_prompt(&hex_id(0x55), Some(&user), now)
            .expect("enqueue");
        assert_eq!(
            store.decide_prompt(
                &p_exp.prompt_id,
                DisclosureDecision::Allow,
                Some(DisclosureScope::PeerUser),
                now + PROMPT_TTL_MS
            ),
            Err(DecidePromptError::Expired)
        );
    }

    #[test]
    fn deny_sets_24h_cooldown_and_cap_is_64() {
        let store = DisclosureStore::in_memory();
        let now = 1_700_000_000_000u64;

        let peer = hex_id(0x66);
        let p = store.enqueue_prompt(&peer, None, now).expect("enqueue");
        store
            .decide_prompt(&p.prompt_id, DisclosureDecision::Deny, None, now)
            .expect("deny");
        assert!(store.is_in_deny_cooldown(&peer, now + DENY_COOLDOWN_MS - 1));
        assert!(!store.is_in_deny_cooldown(&peer, now + DENY_COOLDOWN_MS));
        assert!(matches!(
            store.enqueue_prompt(&peer, None, now + 1_000),
            Err(EnqueuePromptError::PolicyAlreadyExists {
                decision: DisclosureDecision::Deny
            })
        ));
        // A peer_user deny followed by an enqueue with no peer_user_id still hits cooldown.
        let cd_peer = hex_id(0x77);
        let cd_user = hex_id(0x88);
        let cd_p = store
            .enqueue_prompt(&cd_peer, Some(&cd_user), now)
            .expect("enqueue cd_peer");
        store
            .decide_prompt(
                &cd_p.prompt_id,
                DisclosureDecision::Deny,
                Some(DisclosureScope::PeerUser),
                now,
            )
            .expect("deny peer_user");
        assert!(matches!(
            store.enqueue_prompt(&cd_peer, None, now + 1_000),
            Err(EnqueuePromptError::InDenyCooldown { .. })
        ));

        for i in 0..MAX_PENDING_PROMPTS {
            store
                .enqueue_prompt(&hex_id((i as u8).wrapping_add(1)), None, now)
                .expect("enqueue up to cap");
        }
        assert_eq!(
            store.enqueue_prompt(&hex_id(0xfe), None, now),
            Err(EnqueuePromptError::PendingCapReached)
        );
    }

    #[test]
    fn policy_upsert_filter_and_delete() {
        let store = DisclosureStore::in_memory();
        let now = 1_700_000_000_000u64;
        let a = DisclosureTarget::parse(&format!("agent:{}", hex_id(0x01)), None).expect("agent");
        let u = DisclosureTarget::parse(&format!("user:{}", hex_id(0x02)), None).expect("user");

        store
            .upsert_policy(a.clone(), DisclosureDecision::Allow, now)
            .expect("upsert agent");
        store
            .upsert_policy(u.clone(), DisclosureDecision::Deny, now)
            .expect("upsert user");

        assert_eq!(store.list_policies(None, None).expect("all").len(), 2);
        assert_eq!(
            store
                .list_policies(Some(DisclosureScope::PeerAgent), None)
                .expect("agent only")
                .len(),
            1
        );
        assert_eq!(
            store
                .list_policies(None, Some(DisclosureDecision::Deny))
                .expect("deny only")
                .len(),
            1
        );
        assert!(store.delete_policy(&a).expect("delete agent"));
        assert!(!store.delete_policy(&a).expect("delete twice"));
        assert_eq!(store.list_policies(None, None).expect("remaining").len(), 1);
    }

    #[test]
    fn target_parse_handles_prefixes_and_conflicts() {
        let id = hex_id(0xab);
        assert_eq!(
            DisclosureTarget::parse(&id, None).unwrap(),
            DisclosureTarget::PeerAgent(id.clone())
        );
        assert_eq!(
            DisclosureTarget::parse(&id, Some(DisclosureScope::PeerUser)).unwrap(),
            DisclosureTarget::PeerUser(id.clone())
        );
        assert_eq!(
            DisclosureTarget::parse(&format!("user:{id}"), None).unwrap(),
            DisclosureTarget::PeerUser(id.clone())
        );
        assert!(
            DisclosureTarget::parse(&format!("agent:{id}"), Some(DisclosureScope::PeerUser))
                .is_err()
        );
        assert!(DisclosureTarget::parse("not-hex", None).is_err());
    }

    #[test]
    fn enqueue_dedupes_pending_and_skips_when_policy_exists() {
        let store = DisclosureStore::in_memory();
        let now = 1_700_000_000_000u64;
        let peer = hex_id(0xc1);
        let user = hex_id(0xc2);

        let first = store
            .enqueue_prompt(&peer, Some(&user), now)
            .expect("first enqueue");
        let second = store
            .enqueue_prompt(&peer, Some(&user), now + 10)
            .expect("deduped enqueue");
        assert_eq!(first.prompt_id, second.prompt_id);
        assert_eq!(
            store
                .list_prompts(false, None, 64, now)
                .expect("list")
                .len(),
            1
        );

        // limit=0 returns empty vec
        assert!(store
            .list_prompts(false, None, 0, now)
            .expect("limit 0")
            .is_empty());

        // Policy exists -> skip enqueue
        store
            .upsert_policy(
                DisclosureTarget::PeerAgent(peer.clone()),
                DisclosureDecision::Allow,
                now,
            )
            .expect("upsert allow");
        assert_eq!(
            store.enqueue_prompt(&peer, None, now + 20),
            Err(EnqueuePromptError::PolicyAlreadyExists {
                decision: DisclosureDecision::Allow
            })
        );
    }

    #[test]
    fn delete_peer_agent_deny_policy_clears_deny_cooldown() {
        let store = DisclosureStore::in_memory();
        let now = 1_700_000_000_000u64;
        let peer = hex_id(0xd1);
        let target = DisclosureTarget::PeerAgent(peer.clone());

        store
            .upsert_policy(target.clone(), DisclosureDecision::Deny, now)
            .expect("upsert deny");
        assert!(store.is_in_deny_cooldown(&peer, now + 1_000));

        assert!(store.delete_policy(&target).expect("delete deny"));
        assert!(!store.is_in_deny_cooldown(&peer, now + 1_000));
    }

    #[test]
    fn failing_persist_leaves_live_memory_unchanged() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocker = dir.path().join("not-a-dir");
        std::fs::write(&blocker, b"x").expect("write blocker");
        let bad_path = blocker.join(DISCLOSURE_POLICY_FILE);

        let now = 1_700_000_000_000u64;
        let peer_decide = hex_id(0xe1);
        let peer_delete = hex_id(0xe2);
        let target_upsert = DisclosureTarget::PeerAgent(hex_id(0xe3));
        let target_delete = DisclosureTarget::PeerAgent(peer_delete.clone());

        let mut initial = PersistedDisclosureState::default();
        let prompt_id = "p-fail-decide".to_string();
        initial.prompts.insert(
            prompt_id.clone(),
            DisclosurePrompt {
                prompt_id: prompt_id.clone(),
                peer_agent_id: peer_decide.clone(),
                peer_user_id: None,
                status: DisclosurePromptStatus::Pending,
                created_at_ms: now,
                expires_at_ms: now + PROMPT_TTL_MS,
                decided_at_ms: None,
                decided_scope: None,
                decision: None,
            },
        );
        initial.policies.insert(
            target_delete.key_string(),
            DisclosurePolicyEntry {
                target_kind: DisclosureScope::PeerAgent,
                target_id: peer_delete.clone(),
                decision: DisclosureDecision::Deny,
                updated_at_ms: now,
            },
        );
        initial
            .deny_cooldowns
            .insert(peer_delete.clone(), now + DENY_COOLDOWN_MS);

        let store = DisclosureStore {
            path: Some(bad_path),
            inner: Mutex::new(initial),
        };

        // decide_prompt failure leaves prompt pending and no policy added
        assert!(matches!(
            store.decide_prompt(&prompt_id, DisclosureDecision::Allow, None, now),
            Err(DecidePromptError::Io(_))
        ));
        let prompts = store.list_prompts(true, None, 64, now).expect("list");
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0].status, DisclosurePromptStatus::Pending);
        assert!(store.decision_for(&peer_decide, None).is_none());

        // upsert_policy failure leaves policy absent
        assert!(store
            .upsert_policy(target_upsert.clone(), DisclosureDecision::Allow, now)
            .is_err());
        assert!(store.decision_for(&hex_id(0xe3), None).is_none());

        // delete_policy failure keeps policy and cooldown intact
        assert!(store.delete_policy(&target_delete).is_err());
        assert_eq!(
            store.decision_for(&peer_delete, None),
            Some(DisclosureDecision::Deny)
        );
        assert!(store.is_in_deny_cooldown(&peer_delete, now + 1_000));
    }

    #[derive(Default)]
    struct CountingCrypto {
        cert_calls: u32,
        sig_calls: u32,
    }

    impl DisclosureCrypto for CountingCrypto {
        fn verify_cert(
            &mut self,
            cert: &crate::identity::AgentCertificate,
        ) -> Result<(), DisclosureError> {
            self.cert_calls += 1;
            MlDsaDisclosureCrypto.verify_cert(cert)
        }

        fn verify_countersignature(
            &mut self,
            agent_public_key: &[u8],
            preimage: &[u8],
            signature: &[u8],
        ) -> Result<(), DisclosureError> {
            self.sig_calls += 1;
            MlDsaDisclosureCrypto.verify_countersignature(agent_public_key, preimage, signature)
        }
    }

    fn make_local_identity_with_cert() -> Identity {
        let machine = crate::identity::MachineKeypair::generate().expect("machine");
        let agent = crate::identity::AgentKeypair::generate().expect("agent");
        let user = crate::identity::UserKeypair::generate().expect("user");
        let cert = crate::identity::AgentCertificate::issue(&user, &agent).expect("cert");
        Identity::new_with_user(machine, agent, user, cert)
    }

    fn make_ownerless_identity() -> Identity {
        let machine = crate::identity::MachineKeypair::generate().expect("machine");
        let agent = crate::identity::AgentKeypair::generate().expect("agent");
        Identity::new(machine, agent)
    }

    fn make_signed_peer_disclosure(
        audience: AgentId,
        now_ms: u64,
    ) -> (
        crate::identity::AgentKeypair,
        crate::identity::UserKeypair,
        Vec<u8>,
    ) {
        let user = crate::identity::UserKeypair::generate().expect("peer user");
        let agent = crate::identity::AgentKeypair::generate().expect("peer agent");
        let cert_bytes = crate::identity::AgentCertificate::issue(&user, &agent)
            .expect("peer cert")
            .to_storage_bytes()
            .expect("cert bytes");
        let payload = sign_disclosure(&agent, user.user_id().0, cert_bytes, audience.0, now_ms)
            .expect("sign");
        (agent, user, payload)
    }

    fn make_typed_payload(
        sender: AgentId,
        payload: Vec<u8>,
        verified: bool,
        trust_decision: Option<TrustDecision>,
        now_ms: u64,
    ) -> (
        DmTypedPayload,
        tokio::sync::oneshot::Receiver<crate::dm_inbox::DmTypedPayloadCompletionResult>,
    ) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let typed = DmTypedPayload {
            sender,
            machine_id: crate::identity::MachineId([0x21; 32]),
            payload,
            verified,
            trust_decision,
            received_at_unix_ms: now_ms,
            request_id: [0x31; 16],
            completion: Some(tx),
        };
        (typed, rx)
    }

    #[test]
    fn bit29_config_gating_respects_default_and_explicit_allow() {
        let store = Arc::new(DisclosureStore::in_memory());
        let now = 1_800_000_000_000u64;

        assert!(should_advertise_cert_disclosure(
            DisclosureDefault::Ask,
            &store
        ));
        assert!(!should_advertise_cert_disclosure(
            DisclosureDefault::Never,
            &store
        ));

        // Deny policy alone does not open bit 29 under `Never`.
        store
            .upsert_policy(
                DisclosureTarget::PeerAgent(hex_id(0x10)),
                DisclosureDecision::Deny,
                now,
            )
            .expect("upsert deny");
        assert!(!should_advertise_cert_disclosure(
            DisclosureDefault::Never,
            &store
        ));

        // An explicit Allow policy enables bit 29 even under `Never`.
        store
            .upsert_policy(
                DisclosureTarget::PeerUser(hex_id(0x20)),
                DisclosureDecision::Allow,
                now,
            )
            .expect("upsert allow");
        assert!(should_advertise_cert_disclosure(
            DisclosureDefault::Never,
            &store
        ));
    }

    #[test]
    fn first_contact_ask_queues_prompt_and_stays_fail_closed() {
        let store = Arc::new(DisclosureStore::in_memory());
        let runtime = DisclosureRuntime::new(Arc::clone(&store), DisclosureDefault::Ask);
        let local = make_local_identity_with_cert();
        let now = 1_800_000_000_000u64;
        let (peer_agent, peer_user, payload) = make_signed_peer_disclosure(local.agent_id(), now);

        let (typed, mut rx) = make_typed_payload(
            peer_agent.agent_id(),
            payload.clone(),
            true,
            Some(TrustDecision::Unknown),
            now,
        );
        let outcome = runtime.handle_inbound_payload(local.agent_id(), typed, false, false, now);
        let prompt_id = match outcome {
            InboundDisclosureOutcome::Accepted {
                disclosure,
                inserted,
                policy_action: DisclosurePolicyAction::PromptQueued { prompt_id },
            } => {
                assert!(inserted);
                assert_eq!(disclosure.sender, peer_agent.agent_id().0);
                assert_eq!(disclosure.user_id, peer_user.user_id().0);
                prompt_id
            }
            other => panic!("unexpected outcome: {other:?}"),
        };
        assert_eq!(
            rx.try_recv().expect("completion"),
            Ok(DmTypedPayloadCompletion::Inserted)
        );
        assert!(runtime
            .verified_disclosure_for(&peer_agent.agent_id())
            .is_some());

        // Fail-closed: no outbound disclosure without explicit allow policy.
        assert!(runtime
            .build_authorized_disclosure(
                &local,
                &peer_agent.agent_id(),
                Some(&peer_user.user_id()),
                now,
            )
            .expect("build")
            .is_none());

        // Replay of the same timestamp resolves Duplicate and reuses the prompt.
        let (replay, mut replay_rx) = make_typed_payload(
            peer_agent.agent_id(),
            payload,
            true,
            Some(TrustDecision::Unknown),
            now + 1_000,
        );
        let replay_outcome =
            runtime.handle_inbound_payload(local.agent_id(), replay, false, false, now + 1_000);
        assert!(matches!(
            replay_outcome,
            InboundDisclosureOutcome::Accepted {
                inserted: false,
                policy_action: DisclosurePolicyAction::PromptQueued { prompt_id: ref pid },
                ..
            } if pid == &prompt_id
        ));
        assert_eq!(
            replay_rx.try_recv().expect("replay completion"),
            Ok(DmTypedPayloadCompletion::Duplicate)
        );
    }

    #[test]
    fn never_default_suppresses_prompt_and_stays_fail_closed() {
        let store = Arc::new(DisclosureStore::in_memory());
        let runtime = DisclosureRuntime::new(Arc::clone(&store), DisclosureDefault::Never);
        let local = make_local_identity_with_cert();
        let now = 1_800_000_000_000u64;
        let (peer_agent, peer_user, payload) = make_signed_peer_disclosure(local.agent_id(), now);

        let (typed, mut rx) = make_typed_payload(
            peer_agent.agent_id(),
            payload,
            true,
            Some(TrustDecision::Unknown),
            now,
        );
        let outcome = runtime.handle_inbound_payload(local.agent_id(), typed, false, false, now);
        assert!(matches!(
            outcome,
            InboundDisclosureOutcome::Accepted {
                inserted: true,
                policy_action: DisclosurePolicyAction::NeverDefault,
                ..
            }
        ));
        assert_eq!(
            rx.try_recv().expect("completion"),
            Ok(DmTypedPayloadCompletion::Inserted)
        );
        assert!(store
            .list_prompts(true, None, 64, now)
            .expect("prompts")
            .is_empty());
        assert!(runtime
            .build_authorized_disclosure(
                &local,
                &peer_agent.agent_id(),
                Some(&peer_user.user_id()),
                now,
            )
            .expect("build")
            .is_none());
    }

    #[test]
    fn explicit_allow_authorizes_once_and_dedupes_ping_pong() {
        let store = Arc::new(DisclosureStore::in_memory());
        let runtime = DisclosureRuntime::new(Arc::clone(&store), DisclosureDefault::Never);
        let local = make_local_identity_with_cert();
        let now = 1_800_000_000_000u64;
        let (peer_agent, peer_user, payload) = make_signed_peer_disclosure(local.agent_id(), now);

        store
            .upsert_policy(
                DisclosureTarget::PeerUser(hex::encode(peer_user.user_id().0)),
                DisclosureDecision::Allow,
                now,
            )
            .expect("allow peer_user");

        let (typed, mut rx) = make_typed_payload(
            peer_agent.agent_id(),
            payload,
            true,
            Some(TrustDecision::Accept),
            now,
        );
        let outcome = runtime.handle_inbound_payload(local.agent_id(), typed, false, false, now);
        assert!(matches!(
            outcome,
            InboundDisclosureOutcome::Accepted {
                inserted: true,
                policy_action: DisclosurePolicyAction::Allow,
                ..
            }
        ));
        assert_eq!(
            rx.try_recv().expect("completion"),
            Ok(DmTypedPayloadCompletion::Inserted)
        );

        let AuthorizedDisclosure {
            payload: outbound,
            cert_digest: digest,
        } = runtime
            .build_authorized_disclosure(
                &local,
                &peer_agent.agent_id(),
                Some(&peer_user.user_id()),
                now,
            )
            .expect("build")
            .expect("authorized payload");

        let verified = x0x_identity::cert_disclosure::verify_disclosure(
            &outbound,
            &DisclosureContext {
                local_agent_id: peer_agent.agent_id().0,
                attested_sender: local.agent_id().0,
                now_ms: now,
                sender_revoked: false,
            },
        )
        .expect("peer verifies our disclosure");
        assert_eq!(verified.user_id, local.user_id().expect("user").0);

        // Recording outbound disclosure breaks reciprocal ping-pong loops.
        runtime.record_outbound_disclosure(&peer_agent.agent_id(), digest);
        assert!(runtime
            .build_authorized_disclosure(
                &local,
                &peer_agent.agent_id(),
                Some(&peer_user.user_id()),
                now + 500,
            )
            .expect("deduped build")
            .is_none());

        // Ownerless local identity never emits a disclosure even under Allow.
        let ownerless = make_ownerless_identity();
        let fresh_peer = AgentId([0x7a; 32]);
        store
            .upsert_policy(
                DisclosureTarget::PeerAgent(hex::encode(fresh_peer.0)),
                DisclosureDecision::Allow,
                now,
            )
            .expect("allow fresh_peer");
        assert!(runtime
            .build_authorized_disclosure(&ownerless, &fresh_peer, None, now)
            .expect("ownerless")
            .is_none());

        // Peer-agent Deny overrides peer-user Allow.
        let other_agent = AgentId([0x7b; 32]);
        store
            .upsert_policy(
                DisclosureTarget::PeerAgent(hex::encode(other_agent.0)),
                DisclosureDecision::Deny,
                now,
            )
            .expect("deny other_agent");
        assert_eq!(
            runtime
                .evaluate_outbound_policy(&other_agent, Some(&peer_user.user_id()), now)
                .expect("eval"),
            DisclosurePolicyAction::Deny
        );
        assert!(runtime
            .build_authorized_disclosure(&local, &other_agent, Some(&peer_user.user_id()), now)
            .expect("denied build")
            .is_none());
    }

    #[test]
    fn inbound_rejects_unverified_blocked_revoked_and_bad_audience_before_ml_dsa() {
        let store = Arc::new(DisclosureStore::in_memory());
        let runtime = DisclosureRuntime::new(Arc::clone(&store), DisclosureDefault::Ask);
        let local = make_local_identity_with_cert();
        let now = 1_800_000_000_000u64;
        let (peer_agent, _peer_user, payload) = make_signed_peer_disclosure(local.agent_id(), now);
        let mut crypto = CountingCrypto::default();

        // 1. Unverified frame
        let (t1, mut r1) = make_typed_payload(
            peer_agent.agent_id(),
            payload.clone(),
            false,
            Some(TrustDecision::Unknown),
            now,
        );
        assert_eq!(
            runtime.handle_inbound_payload_with_crypto(
                local.agent_id(),
                t1,
                false,
                false,
                now,
                &mut crypto
            ),
            InboundDisclosureOutcome::Rejected(InboundDisclosureReject::Unverified)
        );
        assert!(r1.try_recv().expect("r1").is_err());

        // 2. Blocked in contact store
        let (t2, mut r2) = make_typed_payload(
            peer_agent.agent_id(),
            payload.clone(),
            true,
            Some(TrustDecision::Unknown),
            now,
        );
        assert_eq!(
            runtime.handle_inbound_payload_with_crypto(
                local.agent_id(),
                t2,
                true,
                false,
                now,
                &mut crypto
            ),
            InboundDisclosureOutcome::Rejected(InboundDisclosureReject::Blocked)
        );
        assert!(r2.try_recv().expect("r2").is_err());

        // 3. TrustDecision::RejectMachineMismatch
        let (t3, mut r3) = make_typed_payload(
            peer_agent.agent_id(),
            payload.clone(),
            true,
            Some(TrustDecision::RejectMachineMismatch),
            now,
        );
        assert_eq!(
            runtime.handle_inbound_payload_with_crypto(
                local.agent_id(),
                t3,
                false,
                false,
                now,
                &mut crypto
            ),
            InboundDisclosureOutcome::Rejected(InboundDisclosureReject::Blocked)
        );
        assert!(r3.try_recv().expect("r3").is_err());

        // 4. Revoked sender
        let (t4, mut r4) = make_typed_payload(
            peer_agent.agent_id(),
            payload.clone(),
            true,
            Some(TrustDecision::Unknown),
            now,
        );
        assert_eq!(
            runtime.handle_inbound_payload_with_crypto(
                local.agent_id(),
                t4,
                false,
                true,
                now,
                &mut crypto
            ),
            InboundDisclosureOutcome::Rejected(InboundDisclosureReject::VerifyFailed(
                DisclosureError::Revoked
            ))
        );
        assert!(r4.try_recv().expect("r4").is_err());

        // 5. Wrong audience
        let (t5, mut r5) = make_typed_payload(
            peer_agent.agent_id(),
            payload,
            true,
            Some(TrustDecision::Unknown),
            now,
        );
        assert_eq!(
            runtime.handle_inbound_payload_with_crypto(
                AgentId([0xfe; 32]),
                t5,
                false,
                false,
                now,
                &mut crypto
            ),
            InboundDisclosureOutcome::Rejected(InboundDisclosureReject::VerifyFailed(
                DisclosureError::WrongAudience
            ))
        );
        assert!(r5.try_recv().expect("r5").is_err());

        assert_eq!(
            crypto.cert_calls, 0,
            "no ML-DSA cert check on cheap rejects"
        );
        assert_eq!(crypto.sig_calls, 0, "no ML-DSA sig check on cheap rejects");
        assert!(runtime
            .verified_disclosure_for(&peer_agent.agent_id())
            .is_none());
        assert!(store
            .list_prompts(true, None, 64, now)
            .expect("prompts")
            .is_empty());
    }

    #[test]
    fn pending_prompt_is_enriched_with_verified_peer_user_id() {
        let store = Arc::new(DisclosureStore::in_memory());
        let runtime = DisclosureRuntime::new(Arc::clone(&store), DisclosureDefault::Ask);
        let local = make_local_identity_with_cert();
        let now = 1_800_000_000_000u64;
        let (peer_agent, peer_user, payload) = make_signed_peer_disclosure(local.agent_id(), now);

        let peer_hex = hex::encode(peer_agent.agent_id().0);
        let initial = store
            .enqueue_prompt(&peer_hex, None, now)
            .expect("enqueue without user");
        assert!(initial.peer_user_id.is_none());

        let (typed, _rx) = make_typed_payload(
            peer_agent.agent_id(),
            payload,
            true,
            Some(TrustDecision::Unknown),
            now + 500,
        );
        let outcome =
            runtime.handle_inbound_payload(local.agent_id(), typed, false, false, now + 500);
        assert!(matches!(
            outcome,
            InboundDisclosureOutcome::Accepted {
                policy_action: DisclosurePolicyAction::PromptQueued { ref prompt_id },
                ..
            } if prompt_id == &initial.prompt_id
        ));

        // Now deciding with `PeerUser` scope succeeds because the prompt was enriched.
        let (decided, policy) = store
            .decide_prompt(
                &initial.prompt_id,
                DisclosureDecision::Allow,
                Some(DisclosureScope::PeerUser),
                now + 1_000,
            )
            .expect("decide peer_user");
        assert_eq!(decided.status, DisclosurePromptStatus::Allowed);
        assert_eq!(policy.target_kind, DisclosureScope::PeerUser);
        assert_eq!(policy.target_id, hex::encode(peer_user.user_id().0));
    }

    #[test]
    fn verified_disclosures_persist_across_restart_and_storage_failure_withholds_ack() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(DISCLOSURE_POLICY_FILE);
        let local = make_local_identity_with_cert();
        let now = 1_800_000_000_000u64;
        let (peer_agent, peer_user, payload) = make_signed_peer_disclosure(local.agent_id(), now);

        {
            let store = Arc::new(DisclosureStore::open(path.clone()).expect("open"));
            let runtime = DisclosureRuntime::new(Arc::clone(&store), DisclosureDefault::Ask);
            let (typed, mut rx) = make_typed_payload(
                peer_agent.agent_id(),
                payload.clone(),
                true,
                Some(TrustDecision::Unknown),
                now,
            );
            let outcome =
                runtime.handle_inbound_payload(local.agent_id(), typed, false, false, now);
            assert!(matches!(
                outcome,
                InboundDisclosureOutcome::Accepted { inserted: true, .. }
            ));
            assert_eq!(
                rx.try_recv().expect("completion"),
                Ok(DmTypedPayloadCompletion::Inserted)
            );
        }

        // Reopen on restart: verified peer disclosure survives and replay is Duplicate.
        let reopened_store = Arc::new(DisclosureStore::open(path).expect("reopen"));
        let reopened_runtime =
            DisclosureRuntime::new(Arc::clone(&reopened_store), DisclosureDefault::Ask);
        let recovered = reopened_runtime
            .verified_disclosure_for(&peer_agent.agent_id())
            .expect("persisted disclosure reloaded on restart");
        assert_eq!(recovered.user_id, peer_user.user_id().0);
        assert_eq!(recovered.disclosed_at_ms, now);

        let (replay, mut replay_rx) = make_typed_payload(
            peer_agent.agent_id(),
            payload.clone(),
            true,
            Some(TrustDecision::Unknown),
            now + 100,
        );
        let replay_outcome = reopened_runtime.handle_inbound_payload(
            local.agent_id(),
            replay,
            false,
            false,
            now + 100,
        );
        assert!(matches!(
            replay_outcome,
            InboundDisclosureOutcome::Accepted {
                inserted: false,
                ..
            }
        ));
        assert_eq!(
            replay_rx.try_recv().expect("replay completion"),
            Ok(DmTypedPayloadCompletion::Duplicate)
        );

        // Unwritable backing file: durable ACK is withheld and live state is untouched.
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        let bad_store = Arc::new(DisclosureStore {
            path: Some(blocker.join(DISCLOSURE_POLICY_FILE)),
            inner: Mutex::new(PersistedDisclosureState::default()),
        });
        let bad_runtime = DisclosureRuntime::new(Arc::clone(&bad_store), DisclosureDefault::Ask);
        let (typed_fail, mut rx_fail) = make_typed_payload(
            peer_agent.agent_id(),
            payload,
            true,
            Some(TrustDecision::Unknown),
            now,
        );
        let fail_outcome =
            bad_runtime.handle_inbound_payload(local.agent_id(), typed_fail, false, false, now);
        assert!(matches!(
            fail_outcome,
            InboundDisclosureOutcome::Rejected(InboundDisclosureReject::StorageError(_))
        ));
        assert!(rx_fail.try_recv().expect("fail completion").is_err());
        assert!(bad_runtime
            .verified_disclosure_for(&peer_agent.agent_id())
            .is_none());
        assert!(bad_store
            .list_prompts(true, None, 64, now)
            .expect("prompts")
            .is_empty());
    }

    #[test]
    fn outbound_in_flight_reservation_blocks_concurrent_duplicates_and_releases_on_drop() {
        let store = Arc::new(DisclosureStore::in_memory());
        let runtime = Arc::new(DisclosureRuntime::new(
            Arc::clone(&store),
            DisclosureDefault::Ask,
        ));
        let local = make_local_identity_with_cert();
        let peer = AgentId([0x61; 32]);
        let now = 1_800_000_000_000u64;

        store
            .upsert_policy(
                DisclosureTarget::PeerAgent(hex::encode(peer.0)),
                DisclosureDecision::Allow,
                now,
            )
            .expect("allow");

        // Self-loopback is never authorized.
        store
            .upsert_policy(
                DisclosureTarget::PeerAgent(hex::encode(local.agent_id().0)),
                DisclosureDecision::Allow,
                now,
            )
            .expect("allow self");
        assert!(runtime
            .reserve_and_build_authorized_disclosure(&local, &local.agent_id(), None, now)
            .expect("self")
            .is_none());

        // First reservation succeeds; second concurrent trigger is suppressed while in flight.
        let ReservedDisclosure {
            disclosure: built,
            guard,
        } = runtime
            .reserve_and_build_authorized_disclosure(&local, &peer, None, now)
            .expect("first reserve")
            .expect("authorized");
        assert!(runtime.has_already_disclosed_cert(&peer, &built.cert_digest));
        assert!(runtime
            .reserve_and_build_authorized_disclosure(&local, &peer, None, now + 1)
            .expect("concurrent reserve")
            .is_none());

        // Dropping without commit (error/cancel) releases the slot so retry succeeds.
        drop(guard);
        assert!(!runtime.has_already_disclosed_cert(&peer, &built.cert_digest));
        let ReservedDisclosure {
            disclosure: retry_built,
            guard: retry_guard,
        } = runtime
            .reserve_and_build_authorized_disclosure(&local, &peer, None, now + 2)
            .expect("retry reserve")
            .expect("retry authorized");
        retry_guard.commit();

        // After commit, further sends for the same cert digest are suppressed.
        assert!(runtime.has_already_disclosed_cert(&peer, &retry_built.cert_digest));
        assert!(runtime
            .reserve_and_build_authorized_disclosure(&local, &peer, None, now + 3)
            .expect("post-commit reserve")
            .is_none());

        // Poisoned sent_to_peers mutex fails closed (`true`).
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _lock = runtime.sent_to_peers.lock().expect("lock");
            panic!("poison sent_to_peers");
        }));
        assert!(runtime.has_already_disclosed_cert(&AgentId([0x62; 32]), &[0u8; 32]));
        assert!(runtime
            .reserve_outbound_disclosure(AgentId([0x62; 32]), [0u8; 32])
            .is_none());
    }

    #[test]
    fn peer_user_disclosure_policy_carries_over_across_succession_lineage() {
        use crate::identity::{AgentCertificate, AgentKeypair, UserKeypair};
        use x0x_identity::user_key_link::{NextKeyCommitment, UserKeyLink};

        let dir = tempfile::tempdir().expect("tempdir");
        let local = make_local_identity_with_cert();
        let old_user = UserKeypair::generate().expect("old user");
        let new_user = UserKeypair::generate().expect("new user");
        let peer_agent = AgentKeypair::generate().expect("peer agent");
        let now = 1_800_000_000_000u64;

        // Empty succession store preserves exact existing behavior (no carry-over).
        let store = Arc::new(DisclosureStore::in_memory());
        let empty_succession = Arc::new(std::sync::RwLock::new(SuccessionStore::new()));
        let runtime = Arc::new(
            DisclosureRuntime::new(Arc::clone(&store), DisclosureDefault::Ask)
                .with_succession_store(Arc::clone(&empty_succession)),
        );
        store
            .upsert_policy(
                DisclosureTarget::PeerUser(hex::encode(old_user.user_id().0)),
                DisclosureDecision::Allow,
                now,
            )
            .expect("allow old_user");
        assert!(runtime
            .build_authorized_disclosure(
                &local,
                &peer_agent.agent_id(),
                Some(&new_user.user_id()),
                now
            )
            .expect("build")
            .is_none());

        // Record valid O1 -> O2 link in the shared SuccessionStore.
        {
            let path = dir.path().join(crate::succession::USER_SUCCESSION_FILE);
            let mut s = empty_succession.write().expect("write");
            let c = NextKeyCommitment::issue(&old_user, new_user.public_key().as_bytes(), 1, 100)
                .expect("commitment");
            assert!(s.record_commitment(&path, c).expect("commit"));
            let link = UserKeyLink::issue(&old_user, &new_user, 2, 200).expect("link");
            assert!(s.record_link(&path, link, 1_000).expect("link"));
        }

        // Allow on old_user carries over to new_user without mutating stored policies.
        assert_eq!(
            runtime
                .evaluate_outbound_policy(&peer_agent.agent_id(), Some(&new_user.user_id()), now)
                .expect("eval"),
            DisclosurePolicyAction::Allow
        );
        assert!(runtime
            .build_authorized_disclosure(
                &local,
                &peer_agent.agent_id(),
                Some(&new_user.user_id()),
                now
            )
            .expect("build")
            .is_some());
        let reserved = runtime
            .reserve_and_build_authorized_disclosure(
                &local,
                &peer_agent.agent_id(),
                Some(&new_user.user_id()),
                now,
            )
            .expect("reserve")
            .expect("authorized");
        drop(reserved);

        // Inbound CertDisclosureV1 from peer_agent certified by new_user resolves to Allow.
        let cert_bytes = AgentCertificate::issue(&new_user, &peer_agent)
            .expect("cert")
            .to_storage_bytes()
            .expect("cert bytes");
        let payload = sign_disclosure(
            &peer_agent,
            new_user.user_id().0,
            cert_bytes,
            local.agent_id().0,
            now,
        )
        .expect("sign");
        let (typed, mut rx) = make_typed_payload(
            peer_agent.agent_id(),
            payload,
            true,
            Some(TrustDecision::Unknown),
            now,
        );
        let outcome = runtime.handle_inbound_payload(local.agent_id(), typed, false, false, now);
        assert!(matches!(
            outcome,
            InboundDisclosureOutcome::Accepted {
                policy_action: DisclosurePolicyAction::Allow,
                ..
            }
        ));
        assert!(rx.try_recv().expect("ack").is_ok());
        assert!(store
            .list_prompts(true, None, 64, now)
            .expect("prompts")
            .is_empty());
        assert_eq!(
            store.list_policies(None, None).expect("policies").len(),
            1,
            "read-time resolution must not mutate persisted policies"
        );

        // Deny on old_user beats Allow on new_user (no laundering via key rotation).
        store
            .upsert_policy(
                DisclosureTarget::PeerUser(hex::encode(old_user.user_id().0)),
                DisclosureDecision::Deny,
                now + 1,
            )
            .expect("deny old_user");
        store
            .upsert_policy(
                DisclosureTarget::PeerUser(hex::encode(new_user.user_id().0)),
                DisclosureDecision::Allow,
                now + 2,
            )
            .expect("allow new_user");
        assert_eq!(
            runtime
                .evaluate_outbound_policy(
                    &peer_agent.agent_id(),
                    Some(&new_user.user_id()),
                    now + 3,
                )
                .expect("eval"),
            DisclosurePolicyAction::Deny
        );
        assert!(runtime
            .build_authorized_disclosure(
                &local,
                &peer_agent.agent_id(),
                Some(&new_user.user_id()),
                now + 3,
            )
            .expect("build")
            .is_none());
    }
}
