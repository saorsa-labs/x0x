//! Persisted per-peer certificate disclosure policy and prompt store (#2477).
//!
//! Slice 1 provides the local policy file (`disclosure_policy_v1.json`),
//! pending-prompt queue, CAS decision handling, and CRUD helpers for the
//! durable-owner-only `/disclosure/*` API. Wire activation (typed DM route and
//! capability bit 29) lands in a later slice.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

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

        if let Some(decision) = decision_for_state(&next, &peer_agent_id, peer_user_id.as_deref()) {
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

        if let Some(existing) = next
            .prompts
            .values()
            .find(|p| {
                p.status == DisclosurePromptStatus::Pending && p.peer_agent_id == peer_agent_id
            })
            .cloned()
        {
            if swept && persist_locked(self.path.as_deref(), &next).is_ok() {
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

    /// Effective policy decision for a peer (peer_agent overrides peer_user if both exist).
    #[must_use]
    pub fn decision_for(
        &self,
        peer_agent_id: &str,
        peer_user_id: Option<&str>,
    ) -> Option<DisclosureDecision> {
        let guard = self.inner.lock().ok()?;
        let agent_id = validate_hex_id(peer_agent_id).ok();
        let user_id = peer_user_id.and_then(|uid| validate_hex_id(uid).ok());
        if let Some(ref aid) = agent_id {
            if let Some(entry) = guard.policies.get(&format!("agent:{aid}")) {
                return Some(entry.decision);
            }
        }
        if let Some(ref uid) = user_id {
            if let Some(entry) = guard.policies.get(&format!("user:{uid}")) {
                return Some(entry.decision);
            }
        }
        None
    }
}

fn decision_for_state(
    state: &PersistedDisclosureState,
    peer_agent_id: &str,
    peer_user_id: Option<&str>,
) -> Option<DisclosureDecision> {
    if let Some(entry) = state.policies.get(&format!("agent:{peer_agent_id}")) {
        return Some(entry.decision);
    }
    if let Some(uid) = peer_user_id {
        if let Some(entry) = state.policies.get(&format!("user:{uid}")) {
            return Some(entry.decision);
        }
    }
    None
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
}
