//! Persistent user-key and agent-key succession store (#2478 / #2750).
//!
//! Stores verified `NextKeyCommitment`, `UserKeyLink`, `UserKeyRecovery`,
//! `UserKeyRevocation`, and `AgentKeySuccession` records in
//! `user-succession.bin` (magic `b"X0US"`, atomic `0600` via
//! `write_secret_file`) without modifying `user.key` (`X0K2`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::Path;

use ant_quic::crypto::raw_public_keys::pqc::{verify_with_ml_dsa, MlDsaPublicKey, MlDsaSignature};
use serde::{Deserialize, Serialize};
use x0x_identity::agent_key_link::{AgentKeyLinkError, AgentKeySuccession};
use x0x_identity::identity::{AgentCertificate, AgentId, UserId};
use x0x_identity::user_key_link::{
    NextKeyCommitment, Stance, SuccessionLedger, UserKeyLink, UserKeyLinkError, UserKeyRecovery,
    UserKeyRevocation, MAX_LINEAGE_DEPTH, MAX_STATEMENTS_PER_KIND, USER_PUBLIC_KEY_LEN,
    USER_SIGNATURE_LEN,
};

pub const USER_SUCCESSION_FILE: &str = "user-succession.bin";
pub const USER_SUCCESSION_MAGIC: &[u8; 4] = b"X0US";
pub const USER_SUCCESSION_VERSION: u16 = 2;
const HEADER_LEN: usize = USER_SUCCESSION_MAGIC.len() + 2;

pub const REVOCATION_V4_WIRE_MAGIC: &[u8; 4] = b"X0R4";
pub const REVOCATION_V4_WIRE_VERSION: u16 = 1;
const REVOCATION_V4_HEADER_LEN: usize = REVOCATION_V4_WIRE_MAGIC.len() + 2;
/// Hard size cap for a single `x0x.revocation.v4` gossip payload.
/// Largest valid variant (`AgentSuccession` + `AgentCertificate`) is ~18.2 KiB.
pub const MAX_REVOCATION_V4_PAYLOAD_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SuccessionWireError {
    #[error("revocation v4 payload exceeds {MAX_REVOCATION_V4_PAYLOAD_BYTES} bytes")]
    Oversized,
    #[error("revocation v4 payload has truncated header")]
    TruncatedHeader,
    #[error("revocation v4 payload has bad magic")]
    BadMagic,
    #[error("revocation v4 payload has unsupported version {0}")]
    UnsupportedVersion(u16),
    #[error("revocation v4 bincode codec error: {0}")]
    Bincode(String),
}

/// Versioned wire record carried on [`crate::REVOCATION_V4_TOPIC`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SuccessionWireRecord {
    NextKeyCommitment(NextKeyCommitment),
    UserKeyLink(UserKeyLink),
    UserKeyRecovery(UserKeyRecovery),
    UserKeyRevocation(UserKeyRevocation),
    AgentSuccession {
        succession: AgentKeySuccession,
        owner_cert: AgentCertificate,
    },
}

fn parse_user_pk(bytes: &[u8], which: &'static str) -> Result<MlDsaPublicKey, UserKeyLinkError> {
    if bytes.len() != USER_PUBLIC_KEY_LEN {
        return Err(UserKeyLinkError::InvalidPublicKey(which));
    }
    MlDsaPublicKey::from_bytes(bytes).map_err(|_| UserKeyLinkError::InvalidPublicKey(which))
}

fn verify_ml_dsa_sig(
    pk: &MlDsaPublicKey,
    msg: &[u8],
    sig_bytes: &[u8],
    which: &'static str,
) -> Result<(), UserKeyLinkError> {
    if sig_bytes.len() != USER_SIGNATURE_LEN {
        return Err(UserKeyLinkError::InvalidSignature(which));
    }
    let sig = MlDsaSignature::from_bytes(sig_bytes)
        .map_err(|_| UserKeyLinkError::InvalidSignature(which))?;
    verify_with_ml_dsa(pk, msg, &sig).map_err(|_| UserKeyLinkError::InvalidSignature(which))
}

impl SuccessionWireRecord {
    /// Encode as `REVOCATION_V4_WIRE_MAGIC || version_le || strict_bincode(self)`.
    pub fn encode(&self) -> Result<Vec<u8>, SuccessionWireError> {
        use bincode::Options;
        let max_body = (MAX_REVOCATION_V4_PAYLOAD_BYTES - REVOCATION_V4_HEADER_LEN) as u64;
        let body = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(max_body)
            .reject_trailing_bytes()
            .serialize(self)
            .map_err(|e| SuccessionWireError::Bincode(e.to_string()))?;
        let mut out = Vec::with_capacity(REVOCATION_V4_HEADER_LEN + body.len());
        out.extend_from_slice(REVOCATION_V4_WIRE_MAGIC);
        out.extend_from_slice(&REVOCATION_V4_WIRE_VERSION.to_le_bytes());
        out.extend_from_slice(&body);
        if out.len() > MAX_REVOCATION_V4_PAYLOAD_BYTES {
            return Err(SuccessionWireError::Oversized);
        }
        Ok(out)
    }

    /// Strictly decode one `x0x.revocation.v4` payload with size cap and no
    /// trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, SuccessionWireError> {
        if bytes.len() > MAX_REVOCATION_V4_PAYLOAD_BYTES {
            return Err(SuccessionWireError::Oversized);
        }
        if bytes.len() < REVOCATION_V4_HEADER_LEN {
            return Err(SuccessionWireError::TruncatedHeader);
        }
        if &bytes[..4] != REVOCATION_V4_WIRE_MAGIC {
            return Err(SuccessionWireError::BadMagic);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != REVOCATION_V4_WIRE_VERSION {
            return Err(SuccessionWireError::UnsupportedVersion(version));
        }
        use bincode::Options;
        let max_body = (MAX_REVOCATION_V4_PAYLOAD_BYTES - REVOCATION_V4_HEADER_LEN) as u64;
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(max_body)
            .reject_trailing_bytes()
            .deserialize(&bytes[REVOCATION_V4_HEADER_LEN..])
            .map_err(|e| SuccessionWireError::Bincode(e.to_string()))
    }

    /// The subject [`UserId`] for user-key succession records, or `None` for
    /// [`Self::AgentSuccession`].
    pub fn subject_user_id(&self) -> Result<Option<UserId>, SuccessionError> {
        match self {
            Self::NextKeyCommitment(commitment) => Ok(Some(commitment.current_user_id()?)),
            Self::UserKeyLink(link) => Ok(Some(user_id_from_pk_bytes(&link.old_public_key)?)),
            Self::UserKeyRecovery(recovery) => {
                Ok(Some(user_id_from_pk_bytes(&recovery.old_public_key)?))
            }
            Self::UserKeyRevocation(revocation) => {
                Ok(Some(user_id_from_pk_bytes(&revocation.user_public_key)?))
            }
            Self::AgentSuccession { .. } => Ok(None),
        }
    }

    /// Stateless structural and cryptographic check without local ledger state.
    ///
    /// Used by the storm-control relay validator and as a pre-lock check on
    /// inbound gossip. Commitment matching, retirement, and lineage rules are
    /// still enforced by [`SuccessionStore`].
    pub fn verify_stateless(&self, now_secs: u64) -> Result<(), SuccessionError> {
        match self {
            Self::NextKeyCommitment(commitment) => {
                commitment.verify()?;
                if commitment.commits_to(&commitment.current_public_key) {
                    return Err(UserKeyLinkError::SameKey.into());
                }
                Ok(())
            }
            Self::UserKeyLink(link) => {
                link.verify()?;
                Ok(())
            }
            Self::UserKeyRecovery(recovery) => {
                let _old = parse_user_pk(&recovery.old_public_key, "old")?;
                let new_pk = parse_user_pk(&recovery.new_public_key, "new")?;
                if recovery.old_public_key == recovery.new_public_key {
                    return Err(UserKeyLinkError::SameKey.into());
                }
                verify_ml_dsa_sig(
                    &new_pk,
                    &recovery.signed_bytes(),
                    &recovery.new_signature,
                    "recovery new",
                )?;
                Ok(())
            }
            Self::UserKeyRevocation(revocation) => {
                let _user = parse_user_pk(&revocation.user_public_key, "revoked")?;
                match revocation.authority {
                    0 => {
                        revocation.verify(None)?;
                        Ok(())
                    }
                    1 => {
                        let signer_pk = parse_user_pk(&revocation.signer_public_key, "signer")?;
                        if revocation.signer_public_key == revocation.user_public_key {
                            return Err(UserKeyLinkError::SameKey.into());
                        }
                        verify_ml_dsa_sig(
                            &signer_pk,
                            &revocation.signed_bytes(),
                            &revocation.signature,
                            "revocation next",
                        )?;
                        Ok(())
                    }
                    _ => Err(UserKeyLinkError::UnknownAuthority.into()),
                }
            }
            Self::AgentSuccession {
                succession,
                owner_cert,
            } => {
                succession.verify()?;
                owner_cert
                    .verify()
                    .map_err(|e| SuccessionError::InvalidAgentCert(e.to_string()))?;
                if owner_cert.is_expired(now_secs) {
                    return Err(SuccessionError::InvalidAgentCert(
                        "certificate has expired".into(),
                    ));
                }
                if owner_cert.user_public_key_bytes() != succession.owner_public_key.as_slice() {
                    return Err(SuccessionError::InvalidAgentCert(
                        "certificate issuer does not match succession owner".into(),
                    ));
                }
                let cert_agent_id = owner_cert
                    .agent_id()
                    .map_err(|e| SuccessionError::InvalidAgentCert(e.to_string()))?;
                if *cert_agent_id.as_bytes() != succession.old_agent_id {
                    return Err(SuccessionError::InvalidAgentCert(
                        "certificate agent does not match succession old_agent_id".into(),
                    ));
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SuccessionError {
    #[error("user key succession error: {0}")]
    UserKey(#[from] UserKeyLinkError),
    #[error("agent key succession error: {0}")]
    AgentKey(#[from] AgentKeyLinkError),
    #[error("owner key {0} is retired or revoked")]
    OwnerRetiredOrRevoked(String),
    #[error("agent succession would create a cycle, duplicate, or exceed lineage depth")]
    InvalidAgentLineage,
    #[error("agent succession missing valid owner certificate: {0}")]
    InvalidAgentCert(String),
    #[error("agent succession ledger is full (max {MAX_STATEMENTS_PER_KIND})")]
    LedgerFull,
    #[error("persistence failed: {0}")]
    Io(#[from] io::Error),
    #[error("corrupt user-succession.bin: {0}")]
    Corrupt(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum UserSuccessionEvent {
    Commitment(NextKeyCommitment),
    Link(UserKeyLink),
    Recovery(UserKeyRecovery),
    Revocation(UserKeyRevocation),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedSuccession {
    user_events: Vec<UserSuccessionEvent>,
    retired_at_ms: BTreeMap<[u8; 32], u64>,
    revoked_at_ms: BTreeMap<[u8; 32], u64>,
    agent_successions: Vec<AgentKeySuccession>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserLineage {
    pub user_id: String,
    pub root: String,
    pub ancestors: Vec<String>,
    pub descendants: Vec<String>,
    pub successor: Option<String>,
    pub has_commitment: bool,
    pub retired: bool,
    pub revoked: bool,
    pub revoked_by_self: bool,
    pub revoked_by_next: bool,
    pub conflicted: bool,
    pub retired_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentSuccessionSummary {
    pub owner_user_id: String,
    pub old_agent_id: String,
    pub new_agent_id: String,
    pub seq: u64,
    pub issued_at: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentLineage {
    pub agent_id: String,
    pub root: String,
    pub ancestors: Vec<String>,
    pub descendants: Vec<String>,
    pub successor: Option<String>,
    pub conflicted: bool,
    pub successions: Vec<AgentSuccessionSummary>,
}

#[derive(Debug, Clone, Default)]
pub struct SuccessionStore {
    persisted: PersistedSuccession,
    ledger: SuccessionLedger,
    agent_successor: HashMap<[u8; 32], AgentKeySuccession>,
    agent_predecessors: HashMap<[u8; 32], Vec<[u8; 32]>>,
    poisoned_reason: Option<String>,
}

fn user_id_from_pk_bytes(bytes: &[u8]) -> Result<UserId, UserKeyLinkError> {
    if bytes.len() != USER_PUBLIC_KEY_LEN {
        return Err(UserKeyLinkError::InvalidPublicKey("user"));
    }
    let pk = MlDsaPublicKey::from_bytes(bytes)
        .map_err(|_| UserKeyLinkError::InvalidPublicKey("user"))?;
    Ok(UserId::from_public_key(&pk))
}

impl SuccessionStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Fail-closed placeholder returned when `user-succession.bin` cannot be
    /// loaded or decoded. All writes are refused without touching the file on
    /// disk, and signature checks fail closed.
    #[must_use]
    pub fn poisoned(reason: String) -> Self {
        Self {
            poisoned_reason: Some(reason),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn poisoned_reason(&self) -> Option<&str> {
        self.poisoned_reason.as_deref()
    }

    fn ensure_writable(&self) -> Result<(), SuccessionError> {
        if let Some(reason) = &self.poisoned_reason {
            return Err(SuccessionError::Corrupt(reason.clone()));
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, SuccessionError> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(err) => return Err(SuccessionError::Io(err)),
        };
        Self::decode(&bytes)
    }

    pub fn encode(&self) -> Result<Vec<u8>, SuccessionError> {
        let body = bincode::serialize(&self.persisted)
            .map_err(|e| SuccessionError::Corrupt(format!("serialize: {e}")))?;
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.extend_from_slice(USER_SUCCESSION_MAGIC);
        out.extend_from_slice(&USER_SUCCESSION_VERSION.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SuccessionError> {
        if bytes.len() < HEADER_LEN {
            return Err(SuccessionError::Corrupt("truncated header".into()));
        }
        if &bytes[..4] != USER_SUCCESSION_MAGIC {
            return Err(SuccessionError::Corrupt("bad magic".into()));
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != USER_SUCCESSION_VERSION {
            return Err(SuccessionError::Corrupt(format!(
                "unsupported version {version}"
            )));
        }
        let persisted: PersistedSuccession = bincode::deserialize(&bytes[HEADER_LEN..])
            .map_err(|e| SuccessionError::Corrupt(format!("deserialize: {e}")))?;

        let mut store = Self::new();
        for event in &persisted.user_events {
            match event {
                UserSuccessionEvent::Commitment(c) => {
                    store.ledger.insert_commitment(c.clone())?;
                }
                UserSuccessionEvent::Link(link) => {
                    store.ledger.insert_link(link)?;
                }
                UserSuccessionEvent::Recovery(rec) => {
                    store.ledger.insert_recovery(rec)?;
                }
                UserSuccessionEvent::Revocation(rev) => {
                    store.ledger.insert_revocation(rev)?;
                }
            }
        }
        if persisted.agent_successions.len() > MAX_STATEMENTS_PER_KIND {
            return Err(SuccessionError::LedgerFull);
        }
        for succ in &persisted.agent_successions {
            succ.verify()?;
            let new_id = *succ.new_agent_id()?.as_bytes();
            if store.agent_successor.contains_key(&succ.old_agent_id) {
                return Err(SuccessionError::Corrupt(
                    "duplicate agent succession old_agent_id".into(),
                ));
            }
            if store
                .agent_predecessors
                .get(&new_id)
                .is_some_and(|preds| !preds.is_empty())
            {
                return Err(SuccessionError::Corrupt(
                    "duplicate agent succession new_agent_id".into(),
                ));
            }
            if store.agent_would_cycle(succ.old_agent_id, new_id) {
                return Err(SuccessionError::Corrupt("agent succession cycle".into()));
            }
            if store.agent_chain_hops(succ.old_agent_id, new_id) > MAX_LINEAGE_DEPTH {
                return Err(SuccessionError::Corrupt(
                    "agent succession exceeds lineage depth".into(),
                ));
            }
            store
                .agent_successor
                .insert(succ.old_agent_id, succ.clone());
            store
                .agent_predecessors
                .entry(new_id)
                .or_default()
                .push(succ.old_agent_id);
        }
        store.persisted = persisted;
        Ok(store)
    }

    fn persist_candidate(candidate: &Self, path: &Path) -> Result<(), SuccessionError> {
        let bytes = candidate.encode()?;
        x0x_identity::secret_file::write_secret_file(path, &bytes)?;
        Ok(())
    }

    pub fn persist_to(&self, path: &Path) -> Result<(), SuccessionError> {
        self.ensure_writable()?;
        Self::persist_candidate(self, path)
    }

    /// Record a next-key commitment with persist-before-install.
    pub fn record_commitment(
        &mut self,
        path: &Path,
        commitment: NextKeyCommitment,
    ) -> Result<bool, SuccessionError> {
        self.ensure_writable()?;
        let old_id = commitment.current_user_id()?;
        let before = self.ledger.lineage(&old_id);
        let mut candidate = self.clone();
        let accepted = candidate.ledger.insert_commitment(commitment.clone())?;
        let after = candidate.ledger.lineage(&old_id);
        let newly_committed = !before.has_commitment && after.has_commitment;
        let became_conflicted = !before.conflicted && after.conflicted;
        let should_persist = newly_committed || became_conflicted;
        if should_persist {
            if !candidate.persisted.user_events.iter().any(|e| match e {
                UserSuccessionEvent::Commitment(c) => {
                    c.commitment_hash() == commitment.commitment_hash()
                }
                _ => false,
            }) {
                candidate
                    .persisted
                    .user_events
                    .push(UserSuccessionEvent::Commitment(commitment));
            }
            Self::persist_candidate(&candidate, path)?;
            *self = candidate;
        }
        Ok(accepted)
    }

    /// Record a dual-signed rotation link with persist-before-install.
    pub fn record_link(
        &mut self,
        path: &Path,
        link: UserKeyLink,
        accepted_at_ms: u64,
    ) -> Result<bool, SuccessionError> {
        self.ensure_writable()?;
        let old_id = user_id_from_pk_bytes(&link.old_public_key)?;
        let before = self.ledger.lineage(&old_id);
        let mut candidate = self.clone();
        let accepted = candidate.ledger.insert_link(&link)?;
        let after = candidate.ledger.lineage(&old_id);
        let newly_retired = !before.retired && after.retired;
        let became_conflicted = !before.conflicted && after.conflicted;
        let should_persist = newly_retired || became_conflicted;
        if should_persist {
            if !candidate
                .persisted
                .user_events
                .iter()
                .any(|e| matches!(e, UserSuccessionEvent::Link(l) if l == &link))
            {
                candidate
                    .persisted
                    .user_events
                    .push(UserSuccessionEvent::Link(link));
            }
            if newly_retired {
                candidate
                    .persisted
                    .retired_at_ms
                    .entry(old_id.0)
                    .or_insert(accepted_at_ms);
            }
            Self::persist_candidate(&candidate, path)?;
            *self = candidate;
        }
        Ok(accepted)
    }

    /// Record a commitment-backed recovery with persist-before-install.
    pub fn record_recovery(
        &mut self,
        path: &Path,
        recovery: UserKeyRecovery,
        accepted_at_ms: u64,
    ) -> Result<bool, SuccessionError> {
        self.ensure_writable()?;
        let old_id = user_id_from_pk_bytes(&recovery.old_public_key)?;
        let before = self.ledger.lineage(&old_id);
        let mut candidate = self.clone();
        let accepted = candidate.ledger.insert_recovery(&recovery)?;
        let after = candidate.ledger.lineage(&old_id);
        let newly_retired = !before.retired && after.retired;
        let became_conflicted = !before.conflicted && after.conflicted;
        let should_persist = newly_retired || became_conflicted;
        if should_persist {
            if !candidate
                .persisted
                .user_events
                .iter()
                .any(|e| matches!(e, UserSuccessionEvent::Recovery(r) if r == &recovery))
            {
                candidate
                    .persisted
                    .user_events
                    .push(UserSuccessionEvent::Recovery(recovery));
            }
            if newly_retired {
                candidate
                    .persisted
                    .retired_at_ms
                    .entry(old_id.0)
                    .or_insert(accepted_at_ms);
            }
            Self::persist_candidate(&candidate, path)?;
            *self = candidate;
        }
        Ok(accepted)
    }

    /// Record a user-level revocation with persist-before-install.
    pub fn record_revocation(
        &mut self,
        path: &Path,
        revocation: UserKeyRevocation,
        accepted_at_ms: u64,
    ) -> Result<(), SuccessionError> {
        self.ensure_writable()?;
        let id = user_id_from_pk_bytes(&revocation.user_public_key)?;
        let before = self.ledger.lineage(&id);
        let mut candidate = self.clone();
        candidate.ledger.insert_revocation(&revocation)?;
        let after = candidate.ledger.lineage(&id);
        let newly_revoked = (!before.revoked_by_self && after.revoked_by_self)
            || (!before.revoked_by_next && after.revoked_by_next);
        if newly_revoked {
            if !candidate
                .persisted
                .user_events
                .iter()
                .any(|e| matches!(e, UserSuccessionEvent::Revocation(r) if r == &revocation))
            {
                candidate
                    .persisted
                    .user_events
                    .push(UserSuccessionEvent::Revocation(revocation));
            }
            candidate
                .persisted
                .revoked_at_ms
                .entry(id.0)
                .and_modify(|ts| *ts = (*ts).min(accepted_at_ms))
                .or_insert(accepted_at_ms);
            Self::persist_candidate(&candidate, path)?;
            *self = candidate;
        }
        Ok(())
    }

    /// Record an owner-signed agent key succession with persist-before-install.
    pub fn record_agent_succession(
        &mut self,
        path: &Path,
        succession: AgentKeySuccession,
        owner_cert: &AgentCertificate,
        now_ms: u64,
    ) -> Result<bool, SuccessionError> {
        self.ensure_writable()?;
        succession.verify()?;
        owner_cert
            .verify()
            .map_err(|e| SuccessionError::InvalidAgentCert(e.to_string()))?;
        if owner_cert.is_expired(now_ms / 1000) {
            return Err(SuccessionError::InvalidAgentCert(
                "certificate has expired".into(),
            ));
        }
        if owner_cert.user_public_key_bytes() != succession.owner_public_key.as_slice() {
            return Err(SuccessionError::InvalidAgentCert(
                "certificate issuer does not match succession owner".into(),
            ));
        }
        let cert_agent_id = owner_cert
            .agent_id()
            .map_err(|e| SuccessionError::InvalidAgentCert(e.to_string()))?;
        if *cert_agent_id.as_bytes() != succession.old_agent_id {
            return Err(SuccessionError::InvalidAgentCert(
                "certificate agent does not match succession old_agent_id".into(),
            ));
        }
        let owner_id = succession.owner_user_id()?;
        let new_id = *succession.new_agent_id()?.as_bytes();
        if let Some(existing) = self.agent_successor.get(&succession.old_agent_id) {
            if existing == &succession {
                return Ok(true);
            }
            return Err(SuccessionError::InvalidAgentLineage);
        }
        if !self.is_new_owner_sig_allowed(&owner_id, now_ms) {
            return Err(SuccessionError::OwnerRetiredOrRevoked(hex::encode(
                owner_id.0,
            )));
        }
        if self.persisted.agent_successions.len() >= MAX_STATEMENTS_PER_KIND {
            return Err(SuccessionError::LedgerFull);
        }
        if self
            .agent_predecessors
            .get(&new_id)
            .is_some_and(|preds| !preds.is_empty())
        {
            return Err(SuccessionError::InvalidAgentLineage);
        }
        if self.agent_would_cycle(succession.old_agent_id, new_id) {
            return Err(SuccessionError::InvalidAgentLineage);
        }
        if self.agent_chain_hops(succession.old_agent_id, new_id) > MAX_LINEAGE_DEPTH {
            return Err(SuccessionError::InvalidAgentLineage);
        }

        let mut candidate = self.clone();
        candidate
            .agent_successor
            .insert(succession.old_agent_id, succession.clone());
        candidate
            .agent_predecessors
            .entry(new_id)
            .or_default()
            .push(succession.old_agent_id);
        candidate.persisted.agent_successions.push(succession);
        Self::persist_candidate(&candidate, path)?;
        *self = candidate;
        Ok(true)
    }

    fn agent_chain_hops(&self, old: [u8; 32], new: [u8; 32]) -> usize {
        let mut ancestor_hops = 0usize;
        let mut cursor = old;
        while let Some(preds) = self.agent_predecessors.get(&cursor) {
            let Some(prev) = preds.first().copied() else {
                break;
            };
            ancestor_hops += 1;
            if ancestor_hops > MAX_LINEAGE_DEPTH {
                return ancestor_hops;
            }
            cursor = prev;
        }
        let mut descendant_hops = 0usize;
        let mut cursor = new;
        while let Some(succ) = self.agent_successor.get(&cursor) {
            let Ok(next_id) = succ.new_agent_id() else {
                return MAX_LINEAGE_DEPTH + 1;
            };
            descendant_hops += 1;
            if ancestor_hops + 1 + descendant_hops > MAX_LINEAGE_DEPTH {
                return ancestor_hops + 1 + descendant_hops;
            }
            cursor = *next_id.as_bytes();
        }
        ancestor_hops + 1 + descendant_hops
    }

    fn agent_would_cycle(&self, old: [u8; 32], new: [u8; 32]) -> bool {
        let mut cursor = new;
        for _ in 0..=MAX_LINEAGE_DEPTH {
            if cursor == old {
                return true;
            }
            match self.agent_successor.get(&cursor) {
                Some(succ) => match succ.new_agent_id() {
                    Ok(id) => cursor = *id.as_bytes(),
                    Err(_) => return true,
                },
                None => return false,
            }
        }
        true
    }

    /// Whether `owner_id` has an accepted successor (retired) or is revoked.
    #[must_use]
    pub fn is_owner_retired_or_revoked(&self, owner_id: &UserId) -> bool {
        if self.poisoned_reason.is_some() {
            return true;
        }
        if self.ledger.is_empty() {
            return false;
        }
        self.ledger.is_retired(owner_id) || self.ledger.is_revoked(owner_id)
    }

    /// David's #2750 grace rule (2027-01-01):
    /// historical commits/certs signed by `O1` before `O1 -> O2` acceptance stay
    /// valid for replay/audit, while all *new* signatures from `O1` are rejected.
    /// When a key was revoked and subsequently recovered, the cutoff is the
    /// earlier of `revoked_at_ms` and `retired_at_ms` so signatures made after
    /// revocation are never re-allowed.
    #[must_use]
    pub fn is_new_owner_sig_allowed(&self, owner_id: &UserId, signed_at_ms: u64) -> bool {
        if self.poisoned_reason.is_some() {
            return false;
        }
        if self.ledger.is_empty() {
            return true;
        }
        if self.ledger.is_retired(owner_id) {
            let Some(retired) = self.persisted.retired_at_ms.get(&owner_id.0).copied() else {
                return false;
            };
            let lineage = self.ledger.lineage(owner_id);
            let revoked = self.persisted.revoked_at_ms.get(&owner_id.0).copied();
            if (lineage.revoked_by_self || lineage.revoked_by_next) && revoked.is_none() {
                return false;
            }
            let cutoff = match revoked {
                Some(rev) => retired.min(rev),
                None => retired,
            };
            return signed_at_ms < cutoff;
        }
        if self.ledger.is_revoked(owner_id) {
            return false;
        }
        true
    }

    /// Whether `cert` (whose `issued_at` is Unix seconds) is allowed under the
    /// `#2750` grace rule for `owner_id`.
    ///
    /// A certificate timestamped at second `t` could have been signed at any
    /// millisecond in `[t * 1000, t * 1000 + 999]`, so checking the upper bound
    /// fails closed whenever the cutoff falls in or before the issuance second
    /// while keeping strictly pre-cutoff certificates valid for replay/audit.
    #[must_use]
    pub fn is_owner_cert_allowed(&self, owner_id: &UserId, cert: &AgentCertificate) -> bool {
        if self.poisoned_reason.is_some() {
            return false;
        }
        if self.ledger.is_empty() {
            return true;
        }
        let upper_signed_at_ms = cert.issued_at().saturating_mul(1_000).saturating_add(999);
        self.is_new_owner_sig_allowed(owner_id, upper_signed_at_ms)
    }

    #[must_use]
    pub fn user_lineage(&self, user_id: &UserId) -> UserLineage {
        let l = self.ledger.lineage(user_id);
        UserLineage {
            user_id: hex::encode(l.user_id.0),
            root: hex::encode(l.root.0),
            ancestors: l.ancestors.iter().map(|id| hex::encode(id.0)).collect(),
            descendants: l.descendants.iter().map(|id| hex::encode(id.0)).collect(),
            successor: l.successor.map(|id| hex::encode(id.0)),
            has_commitment: l.has_commitment,
            retired: l.retired,
            revoked: l.revoked,
            revoked_by_self: l.revoked_by_self,
            revoked_by_next: l.revoked_by_next,
            conflicted: l.conflicted || self.poisoned_reason.is_some(),
            retired_at_ms: self.persisted.retired_at_ms.get(&user_id.0).copied(),
        }
    }

    #[must_use]
    pub fn agent_lineage(&self, agent_id: &AgentId) -> AgentLineage {
        let target = *agent_id.as_bytes();
        let mut ancestors = Vec::new();
        let mut conflicted = false;
        let mut cursor = target;
        let mut seen = HashSet::from([target]);
        while let Some(preds) = self.agent_predecessors.get(&cursor) {
            if preds.len() > 1 {
                conflicted = true;
            }
            let Some(prev) = preds.first().copied() else {
                break;
            };
            if !seen.insert(prev) || ancestors.len() >= MAX_LINEAGE_DEPTH {
                conflicted = true;
                break;
            }
            ancestors.push(prev);
            cursor = prev;
        }
        let root = cursor;

        let mut descendants = Vec::new();
        let mut cursor = target;
        let mut seen_fwd = HashSet::from([target]);
        while let Some(succ) = self.agent_successor.get(&cursor) {
            let Ok(next_id) = succ.new_agent_id() else {
                conflicted = true;
                break;
            };
            let next = *next_id.as_bytes();
            if !seen_fwd.insert(next) || descendants.len() >= MAX_LINEAGE_DEPTH {
                conflicted = true;
                break;
            }
            descendants.push(next);
            cursor = next;
        }

        let successor = self
            .agent_successor
            .get(&target)
            .and_then(|s| s.new_agent_id().ok())
            .map(|id| hex::encode(id.as_bytes()));

        let lineage_set: HashSet<[u8; 32]> = ancestors
            .iter()
            .copied()
            .chain(std::iter::once(target))
            .chain(descendants.iter().copied())
            .collect();
        let successions = self
            .persisted
            .agent_successions
            .iter()
            .filter(|s| {
                lineage_set.contains(&s.old_agent_id)
                    || s.new_agent_id()
                        .is_ok_and(|id| lineage_set.contains(id.as_bytes()))
            })
            .filter_map(|s| {
                Some(AgentSuccessionSummary {
                    owner_user_id: hex::encode(s.owner_user_id().ok()?.0),
                    old_agent_id: hex::encode(s.old_agent_id),
                    new_agent_id: hex::encode(s.new_agent_id().ok()?.as_bytes()),
                    seq: s.seq,
                    issued_at: s.issued_at,
                    reason: s.reason.clone(),
                })
            })
            .collect();

        AgentLineage {
            agent_id: hex::encode(target),
            root: hex::encode(root),
            ancestors: ancestors.iter().map(hex::encode).collect(),
            descendants: descendants.iter().map(hex::encode).collect(),
            successor,
            conflicted: conflicted || self.poisoned_reason.is_some(),
            successions,
        }
    }

    #[must_use]
    pub fn ledger(&self) -> &SuccessionLedger {
        &self.ledger
    }

    #[must_use]
    pub fn is_user_ledger_empty(&self) -> bool {
        self.poisoned_reason.is_none() && self.ledger.is_empty()
    }

    /// Whether `user_id` is already present in this store's verified user ledger.
    #[must_use]
    pub fn tracks_user(&self, user_id: &UserId) -> bool {
        self.poisoned_reason.is_none() && self.ledger.public_key_for(user_id).is_some()
    }

    /// Total number of persisted user-key and agent-key succession events.
    #[must_use]
    pub fn persisted_event_count(&self) -> usize {
        self.persisted.user_events.len() + self.persisted.agent_successions.len()
    }

    /// Verify and apply a gossiped [`SuccessionWireRecord`], persisting
    /// atomically to `path` only when the store state changes.
    ///
    /// Returns `Ok(true)` if the record changed and was persisted to the store,
    /// `Ok(false)` if it was a valid duplicate or inert no-op, and `Err(_)` if
    /// the store is poisoned, verification/lineage checks fail, or persistence
    /// fails.
    pub fn ingest_wire_record(
        &mut self,
        path: &Path,
        record: SuccessionWireRecord,
        now_ms: u64,
    ) -> Result<bool, SuccessionError> {
        self.ensure_writable()?;
        let before = self.persisted_event_count();
        match record {
            SuccessionWireRecord::NextKeyCommitment(commitment) => {
                self.record_commitment(path, commitment)?;
            }
            SuccessionWireRecord::UserKeyLink(link) => {
                self.record_link(path, link, now_ms)?;
            }
            SuccessionWireRecord::UserKeyRecovery(recovery) => {
                self.record_recovery(path, recovery, now_ms)?;
            }
            SuccessionWireRecord::UserKeyRevocation(revocation) => {
                self.record_revocation(path, revocation, now_ms)?;
            }
            SuccessionWireRecord::AgentSuccession {
                succession,
                owner_cert,
            } => {
                self.record_agent_succession(path, succession, &owner_cert, now_ms)?;
            }
        }
        Ok(self.persisted_event_count() != before)
    }

    /// Resolve a stance map for `user_id` via [`SuccessionLedger::resolve_stance`].
    ///
    /// Returns `None` without calling `build_stances` when the store is healthy
    /// and `user_id` has no entry in the ledger, letting callers take a direct
    /// zero-allocation lookup. When poisoned, fails closed (`Some(Some(Block))`
    /// if `any_block`, else `Some(None)`).
    #[must_use]
    pub fn resolve_user_stance_with<F>(
        &self,
        user_id: &UserId,
        any_block: bool,
        build_stances: F,
    ) -> Option<Option<Stance>>
    where
        F: FnOnce() -> HashMap<UserId, Stance>,
    {
        if self.poisoned_reason.is_some() {
            return Some(any_block.then_some(Stance::Block));
        }
        let pk = self.ledger.public_key_for(user_id)?;
        let stances = build_stances();
        match self.ledger.resolve_stance(pk, &stances) {
            Ok(resolved) => Some(resolved.stance),
            Err(_) => Some(Some(Stance::Block)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x0x_identity::identity::{AgentKeypair, UserKeypair};

    fn user() -> UserKeypair {
        UserKeypair::generate().expect("user keygen")
    }

    fn agent() -> AgentKeypair {
        AgentKeypair::generate().expect("agent keygen")
    }

    #[test]
    fn persist_atomic_0600_and_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(USER_SUCCESSION_FILE);
        let (o1, o2) = (user(), user());

        let mut store = SuccessionStore::new();
        let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        assert!(store.record_commitment(&path, c).unwrap());
        let link = UserKeyLink::issue(&o1, &o2, 2, 200).unwrap();
        assert!(store.record_link(&path, link, 50_000).unwrap());

        let raw = std::fs::read(&path).unwrap();
        assert!(raw.starts_with(USER_SUCCESSION_MAGIC));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let reloaded = SuccessionStore::load(&path).unwrap();
        let l = reloaded.user_lineage(&o1.user_id());
        assert!(l.retired);
        assert_eq!(l.retired_at_ms, Some(50_000));
        assert_eq!(l.successor, Some(hex::encode(o2.user_id().0)));
    }

    #[test]
    fn persist_before_install_leaves_memory_unchanged_on_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bad_path = dir.path().join("as_dir");
        std::fs::create_dir(&bad_path).unwrap();

        let (o1, o2) = (user(), user());
        let mut store = SuccessionStore::new();
        let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        assert!(store.record_commitment(&bad_path, c).is_err());
        assert!(!store.user_lineage(&o1.user_id()).has_commitment);
    }

    #[test]
    fn david_2750_grace_rule_historical_vs_new_signatures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(USER_SUCCESSION_FILE);
        let (o1, o2) = (user(), user());

        let mut store = SuccessionStore::new();
        let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        assert!(store.record_commitment(&path, c).unwrap());
        let link = UserKeyLink::issue(&o1, &o2, 2, 200).unwrap();
        assert!(store.record_link(&path, link, 10_000).unwrap());

        assert!(store.is_owner_retired_or_revoked(&o1.user_id()));
        assert!(!store.is_owner_retired_or_revoked(&o2.user_id()));
        // Historical signature strictly before acceptance stays valid for replay/audit.
        assert!(store.is_new_owner_sig_allowed(&o1.user_id(), 9_999));
        // Signatures at or after acceptance are rejected.
        assert!(!store.is_new_owner_sig_allowed(&o1.user_id(), 10_000));
        assert!(!store.is_new_owner_sig_allowed(&o1.user_id(), 10_001));
        // Successor O2 stays valid.
        assert!(store.is_new_owner_sig_allowed(&o2.user_id(), 10_001));

        // Revoked key is rejected unconditionally.
        let rev = UserKeyRevocation::issue_self(&o2, 3, 300).unwrap();
        store.record_revocation(&path, rev, 12_000).unwrap();
        assert!(store.is_owner_retired_or_revoked(&o2.user_id()));
        assert!(!store.is_new_owner_sig_allowed(&o2.user_id(), 1));
    }

    #[test]
    fn revoked_then_recovered_keeps_earliest_revocation_cutoff() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(USER_SUCCESSION_FILE);
        let (o1, o2) = (user(), user());

        let mut store = SuccessionStore::new();
        let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        assert!(store.record_commitment(&path, c.clone()).unwrap());
        let rev = UserKeyRevocation::issue_self(&o1, 2, 200).unwrap();
        store.record_revocation(&path, rev, 5_000).unwrap();
        assert!(!store.is_new_owner_sig_allowed(&o1.user_id(), 4_000));

        let recovery = UserKeyRecovery::issue(o1.public_key().as_bytes(), &o2, &c, 3, 300).unwrap();
        assert!(store.record_recovery(&path, recovery, 10_000).unwrap());

        assert!(store.is_new_owner_sig_allowed(&o1.user_id(), 4_000));
        assert!(!store.is_new_owner_sig_allowed(&o1.user_id(), 5_000));
        assert!(!store.is_new_owner_sig_allowed(&o1.user_id(), 7_000));

        let reloaded = SuccessionStore::load(&path).unwrap();
        assert!(reloaded.is_new_owner_sig_allowed(&o1.user_id(), 4_000));
        assert!(!reloaded.is_new_owner_sig_allowed(&o1.user_id(), 7_000));
    }

    #[test]
    fn conflicting_commitment_and_link_persist_across_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(USER_SUCCESSION_FILE);
        let (o1, o2, o3) = (user(), user(), user());

        let mut store = SuccessionStore::new();
        let c1 = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        let c2 = NextKeyCommitment::issue(&o1, o3.public_key().as_bytes(), 2, 110).unwrap();
        assert!(store.record_commitment(&path, c1).unwrap());
        assert!(!store.record_commitment(&path, c2).unwrap());
        assert!(store.user_lineage(&o1.user_id()).conflicted);

        let reloaded = SuccessionStore::load(&path).unwrap();
        assert!(reloaded.user_lineage(&o1.user_id()).conflicted);

        let path2 = dir.path().join("link-conflict.bin");
        let (x1, x2, shared) = (user(), user(), user());
        let mut s2 = SuccessionStore::new();
        let cx1 = NextKeyCommitment::issue(&x1, shared.public_key().as_bytes(), 1, 100).unwrap();
        let cx2 = NextKeyCommitment::issue(&x2, shared.public_key().as_bytes(), 1, 100).unwrap();
        assert!(s2.record_commitment(&path2, cx1).unwrap());
        assert!(s2.record_commitment(&path2, cx2).unwrap());
        let l1 = UserKeyLink::issue(&x1, &shared, 2, 200).unwrap();
        let l2 = UserKeyLink::issue(&x2, &shared, 2, 200).unwrap();
        assert!(s2.record_link(&path2, l1, 1_000).unwrap());
        assert!(!s2.record_link(&path2, l2, 2_000).unwrap());
        assert!(s2.user_lineage(&x2.user_id()).conflicted);

        let reloaded2 = SuccessionStore::load(&path2).unwrap();
        assert!(reloaded2.user_lineage(&x2.user_id()).conflicted);
    }

    #[test]
    fn recovery_then_conflicting_link_preserves_winner_across_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("recovery-then-link.bin");
        let (x1, x2, shared) = (user(), user(), user());

        let mut store = SuccessionStore::new();
        let cx1 = NextKeyCommitment::issue(&x1, shared.public_key().as_bytes(), 1, 100).unwrap();
        let cx2 = NextKeyCommitment::issue(&x2, shared.public_key().as_bytes(), 1, 100).unwrap();
        assert!(store.record_commitment(&path, cx1.clone()).unwrap());
        assert!(store.record_commitment(&path, cx2).unwrap());

        let recovery =
            UserKeyRecovery::issue(x1.public_key().as_bytes(), &shared, &cx1, 2, 200).unwrap();
        assert!(store.record_recovery(&path, recovery, 1_000).unwrap());

        let conflicting_link = UserKeyLink::issue(&x2, &shared, 2, 250).unwrap();
        assert!(!store.record_link(&path, conflicting_link, 2_000).unwrap());

        let reloaded = SuccessionStore::load(&path).unwrap();
        assert!(reloaded.user_lineage(&x1.user_id()).retired);
        assert!(!reloaded.is_new_owner_sig_allowed(&x1.user_id(), 1_001));
        assert!(reloaded.user_lineage(&x2.user_id()).conflicted);
        assert!(!reloaded.user_lineage(&x2.user_id()).retired);
    }

    #[test]
    fn poisoned_store_fails_closed_without_writing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(USER_SUCCESSION_FILE);
        std::fs::write(&path, b"corrupt-bytes").unwrap();
        let (o1, o2) = (user(), user());

        let mut store = SuccessionStore::poisoned("bad magic".into());
        let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        assert!(matches!(
            store.record_commitment(&path, c),
            Err(SuccessionError::Corrupt(_))
        ));
        assert!(store.is_owner_retired_or_revoked(&o1.user_id()));
        assert!(!store.is_new_owner_sig_allowed(&o1.user_id(), 0));
        assert!(store.user_lineage(&o1.user_id()).conflicted);
        assert_eq!(std::fs::read(&path).unwrap(), b"corrupt-bytes");
    }

    #[test]
    fn agent_succession_lineage_and_retired_owner_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(USER_SUCCESSION_FILE);
        let (o1, o2) = (user(), user());
        let (a1, a2, a3) = (agent(), agent(), agent());
        let cert_a1 = AgentCertificate::issue(&o1, &a1).unwrap();
        let cert_a2 = AgentCertificate::issue(&o1, &a2).unwrap();
        let cert_a3 = AgentCertificate::issue(&o1, &a3).unwrap();

        let mut store = SuccessionStore::new();
        let s1 = AgentKeySuccession::issue(&o1, a1.agent_id(), &a2, 1, 100, "hw upgrade".into())
            .unwrap();
        assert!(store
            .record_agent_succession(&path, s1.clone(), &cert_a1, 1_000)
            .unwrap());
        let s2 =
            AgentKeySuccession::issue(&o1, a2.agent_id(), &a3, 2, 200, "rotate".into()).unwrap();
        assert!(store
            .record_agent_succession(&path, s2, &cert_a2, 2_000)
            .unwrap());

        let lin = store.agent_lineage(&a2.agent_id());
        assert_eq!(lin.root, hex::encode(a1.agent_id().as_bytes()));
        assert_eq!(lin.ancestors, vec![hex::encode(a1.agent_id().as_bytes())]);
        assert_eq!(lin.descendants, vec![hex::encode(a3.agent_id().as_bytes())]);
        assert_eq!(lin.successor, Some(hex::encode(a3.agent_id().as_bytes())));
        assert_eq!(lin.successions.len(), 2);

        // Wrong owner certificate is rejected.
        let wrong_cert = AgentCertificate::issue(&o2, &a3).unwrap();
        let a4 = agent();
        let bad = AgentKeySuccession::issue(&o1, a3.agent_id(), &a4, 3, 300, "wrong cert".into())
            .unwrap();
        assert!(matches!(
            store.record_agent_succession(&path, bad, &wrong_cert, 3_000),
            Err(SuccessionError::InvalidAgentCert(_))
        ));

        // Duplicate old_agent_id with different succession is rejected.
        let dup_old =
            AgentKeySuccession::issue(&o1, a1.agent_id(), &a4, 3, 300, "dup old".into()).unwrap();
        assert!(matches!(
            store.record_agent_succession(&path, dup_old, &cert_a1, 3_000),
            Err(SuccessionError::InvalidAgentLineage)
        ));

        // Two old agents succeeding to the same new_agent_id is rejected.
        let a5 = agent();
        let cert_a5 = AgentCertificate::issue(&o1, &a5).unwrap();
        let dup_new =
            AgentKeySuccession::issue(&o1, a5.agent_id(), &a2, 3, 300, "dup new".into()).unwrap();
        assert!(matches!(
            store.record_agent_succession(&path, dup_new, &cert_a5, 3_000),
            Err(SuccessionError::InvalidAgentLineage)
        ));

        let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 3, 300).unwrap();
        store.record_commitment(&path, c).unwrap();
        let link = UserKeyLink::issue(&o1, &o2, 4, 400).unwrap();
        store.record_link(&path, link, 5_000).unwrap();

        // Idempotent replay stays Ok(true) even after the owner key is retired.
        assert!(store
            .record_agent_succession(&path, s1, &cert_a1, 5_000)
            .unwrap());

        let late =
            AgentKeySuccession::issue(&o1, a3.agent_id(), &a4, 5, 500, "too late".into()).unwrap();
        assert!(matches!(
            store.record_agent_succession(&path, late, &cert_a3, 5_000),
            Err(SuccessionError::OwnerRetiredOrRevoked(_))
        ));
    }

    #[test]
    fn revocation_v4_wire_codec_round_trip_all_variants() {
        let (o1, o2, o3) = (user(), user(), user());
        let (a1, a2) = (agent(), agent());

        let commitment = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        let link = UserKeyLink::issue(&o1, &o2, 2, 200).unwrap();
        let recovery =
            UserKeyRecovery::issue(o1.public_key().as_bytes(), &o2, &commitment, 3, 300).unwrap();
        let rev_self = UserKeyRevocation::issue_self(&o1, 4, 400).unwrap();
        let rev_next =
            UserKeyRevocation::issue_by_committed_next(&o2, &commitment, 5, 500).unwrap();
        let cert = AgentCertificate::issue_with_expiry(&o3, &a1, Some(10_000)).unwrap();
        let succ =
            AgentKeySuccession::issue(&o3, a1.agent_id(), &a2, 1, 100, "rotate".into()).unwrap();

        let records = [
            SuccessionWireRecord::NextKeyCommitment(commitment),
            SuccessionWireRecord::UserKeyLink(link),
            SuccessionWireRecord::UserKeyRecovery(recovery),
            SuccessionWireRecord::UserKeyRevocation(rev_self),
            SuccessionWireRecord::UserKeyRevocation(rev_next),
            SuccessionWireRecord::AgentSuccession {
                succession: succ,
                owner_cert: cert,
            },
        ];

        for record in records {
            let encoded = record.encode().expect("encode");
            assert!(encoded.starts_with(REVOCATION_V4_WIRE_MAGIC));
            assert!(encoded.len() <= MAX_REVOCATION_V4_PAYLOAD_BYTES);
            let decoded = SuccessionWireRecord::decode(&encoded).expect("decode");
            assert_eq!(decoded, record);
            decoded.verify_stateless(5_000).expect("stateless verify");
        }
    }

    #[test]
    fn revocation_v4_wire_codec_rejects_malformed_and_oversized() {
        let (o1, o2) = (user(), user());
        let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        let valid = SuccessionWireRecord::NextKeyCommitment(c).encode().unwrap();

        assert_eq!(
            SuccessionWireRecord::decode(&valid[..REVOCATION_V4_HEADER_LEN - 1]),
            Err(SuccessionWireError::TruncatedHeader)
        );

        let mut bad_magic = valid.clone();
        bad_magic[0] ^= 0xff;
        assert_eq!(
            SuccessionWireRecord::decode(&bad_magic),
            Err(SuccessionWireError::BadMagic)
        );

        let mut bad_version = valid.clone();
        bad_version[4..6].copy_from_slice(&99u16.to_le_bytes());
        assert_eq!(
            SuccessionWireRecord::decode(&bad_version),
            Err(SuccessionWireError::UnsupportedVersion(99))
        );

        let mut trailing = valid.clone();
        trailing.push(0x00);
        assert!(matches!(
            SuccessionWireRecord::decode(&trailing),
            Err(SuccessionWireError::Bincode(_))
        ));

        let truncated = &valid[..valid.len() - 5];
        assert!(matches!(
            SuccessionWireRecord::decode(truncated),
            Err(SuccessionWireError::Bincode(_))
        ));

        let oversized = vec![0u8; MAX_REVOCATION_V4_PAYLOAD_BYTES + 1];
        assert_eq!(
            SuccessionWireRecord::decode(&oversized),
            Err(SuccessionWireError::Oversized)
        );

        // Crafted bincode claiming a huge Vec length is rejected by the limit.
        let mut crafted = Vec::new();
        crafted.extend_from_slice(REVOCATION_V4_WIRE_MAGIC);
        crafted.extend_from_slice(&REVOCATION_V4_WIRE_VERSION.to_le_bytes());
        crafted.extend_from_slice(&0u32.to_le_bytes());
        crafted.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(
            SuccessionWireRecord::decode(&crafted),
            Err(SuccessionWireError::Bincode(_))
        ));
    }

    #[test]
    fn revocation_v4_verify_stateless_rejects_tampered_and_expired() {
        let (o1, o2) = (user(), user());
        let (a1, a2) = (agent(), agent());

        let mut bad_commit =
            NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        bad_commit.signature[0] ^= 0x01;
        assert!(SuccessionWireRecord::NextKeyCommitment(bad_commit)
            .verify_stateless(1_000)
            .is_err());

        let mut bad_link = UserKeyLink::issue(&o1, &o2, 2, 200).unwrap();
        bad_link.new_signature[0] ^= 0x01;
        assert!(SuccessionWireRecord::UserKeyLink(bad_link)
            .verify_stateless(1_000)
            .is_err());

        let commitment = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        let mut bad_recovery =
            UserKeyRecovery::issue(o1.public_key().as_bytes(), &o2, &commitment, 2, 200).unwrap();
        bad_recovery.new_signature[0] ^= 0x01;
        assert!(SuccessionWireRecord::UserKeyRecovery(bad_recovery)
            .verify_stateless(1_000)
            .is_err());

        let mut bad_rev_auth = UserKeyRevocation::issue_self(&o1, 2, 200).unwrap();
        bad_rev_auth.authority = 9;
        assert!(SuccessionWireRecord::UserKeyRevocation(bad_rev_auth)
            .verify_stateless(1_000)
            .is_err());

        let mut bad_rev_next =
            UserKeyRevocation::issue_by_committed_next(&o2, &commitment, 3, 300).unwrap();
        bad_rev_next.signature[0] ^= 0x01;
        assert!(SuccessionWireRecord::UserKeyRevocation(bad_rev_next)
            .verify_stateless(1_000)
            .is_err());

        let expired_cert = AgentCertificate::issue_with_expiry(&o1, &a1, Some(500)).unwrap();
        let succ =
            AgentKeySuccession::issue(&o1, a1.agent_id(), &a2, 1, 100, "rotate".into()).unwrap();
        assert!(SuccessionWireRecord::AgentSuccession {
            succession: succ.clone(),
            owner_cert: expired_cert,
        }
        .verify_stateless(1_000)
        .is_err());

        let wrong_owner_cert = AgentCertificate::issue(&o2, &a1).unwrap();
        assert!(SuccessionWireRecord::AgentSuccession {
            succession: succ,
            owner_cert: wrong_owner_cert,
        }
        .verify_stateless(1_000)
        .is_err());
    }

    #[test]
    fn revocation_v4_ingest_verify_persist_and_dedupe() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(USER_SUCCESSION_FILE);
        let (o1, o2, o3) = (user(), user(), user());
        let (a1, a2) = (agent(), agent());

        let mut store = SuccessionStore::new();

        let commitment = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        let link = UserKeyLink::issue(&o1, &o2, 2, 200).unwrap();

        // Link before commitment is rejected without persisting.
        assert!(store
            .ingest_wire_record(
                &path,
                SuccessionWireRecord::UserKeyLink(link.clone()),
                1_000
            )
            .is_err());
        assert!(!path.exists());

        // First commitment persists; replay is a no-op.
        assert!(store
            .ingest_wire_record(
                &path,
                SuccessionWireRecord::NextKeyCommitment(commitment.clone()),
                1_000,
            )
            .unwrap());
        assert_eq!(store.persisted_event_count(), 1);
        assert!(!store
            .ingest_wire_record(
                &path,
                SuccessionWireRecord::NextKeyCommitment(commitment),
                1_500,
            )
            .unwrap());
        assert_eq!(store.persisted_event_count(), 1);

        // Link now persists; replay is a no-op.
        assert!(store
            .ingest_wire_record(
                &path,
                SuccessionWireRecord::UserKeyLink(link.clone()),
                2_000
            )
            .unwrap());
        assert_eq!(store.persisted_event_count(), 2);
        assert!(!store
            .ingest_wire_record(&path, SuccessionWireRecord::UserKeyLink(link), 2_500)
            .unwrap());
        assert_eq!(store.persisted_event_count(), 2);

        // Revocation persists; replay is a no-op.
        let rev = UserKeyRevocation::issue_self(&o2, 3, 300).unwrap();
        assert!(store
            .ingest_wire_record(
                &path,
                SuccessionWireRecord::UserKeyRevocation(rev.clone()),
                3_000,
            )
            .unwrap());
        assert_eq!(store.persisted_event_count(), 3);
        assert!(!store
            .ingest_wire_record(&path, SuccessionWireRecord::UserKeyRevocation(rev), 3_500)
            .unwrap());
        assert_eq!(store.persisted_event_count(), 3);

        // Agent succession persists; replay is a no-op.
        let cert = AgentCertificate::issue(&o3, &a1).unwrap();
        let succ =
            AgentKeySuccession::issue(&o3, a1.agent_id(), &a2, 1, 100, "rotate".into()).unwrap();
        let agent_rec = SuccessionWireRecord::AgentSuccession {
            succession: succ,
            owner_cert: cert,
        };
        assert!(store
            .ingest_wire_record(&path, agent_rec.clone(), 4_000)
            .unwrap());
        assert_eq!(store.persisted_event_count(), 4);
        assert!(!store.ingest_wire_record(&path, agent_rec, 4_500).unwrap());
        assert_eq!(store.persisted_event_count(), 4);

        let reloaded = SuccessionStore::load(&path).unwrap();
        assert!(reloaded.user_lineage(&o1.user_id()).retired);
        assert!(reloaded.user_lineage(&o2.user_id()).revoked);
        assert_eq!(
            reloaded.agent_lineage(&a1.agent_id()).successor,
            Some(hex::encode(a2.agent_id().as_bytes()))
        );
    }

    #[test]
    fn grace_rule_owner_cert_pre_cutoff_post_cutoff_and_empty_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (o1, o2) = (user(), user());
        let a1 = agent();
        let cert = AgentCertificate::issue(&o1, &a1).expect("cert");
        let issued_ms = cert.issued_at().saturating_mul(1_000);

        let empty = SuccessionStore::new();
        assert!(empty.is_owner_cert_allowed(&o1.user_id(), &cert));

        let poisoned = SuccessionStore::poisoned("corrupt".into());
        assert!(!poisoned.is_owner_cert_allowed(&o1.user_id(), &cert));

        let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        let link = UserKeyLink::issue(&o1, &o2, 2, 200).unwrap();

        // Pre-cutoff: retirement accepted strictly after the issuance second.
        let mut pre = SuccessionStore::new();
        let pre_path = dir.path().join("pre.bin");
        assert!(pre.record_commitment(&pre_path, c.clone()).unwrap());
        assert!(pre
            .record_link(&pre_path, link.clone(), issued_ms + 1_000)
            .unwrap());
        assert!(pre.is_owner_cert_allowed(&o1.user_id(), &cert));

        // Exact upper-millisecond boundary of the issuance second fails closed.
        let mut upper_ms = SuccessionStore::new();
        let upper_path = dir.path().join("upper-ms.bin");
        assert!(upper_ms.record_commitment(&upper_path, c.clone()).unwrap());
        assert!(upper_ms
            .record_link(&upper_path, link.clone(), issued_ms + 999)
            .unwrap());
        assert!(!upper_ms.is_owner_cert_allowed(&o1.user_id(), &cert));

        // Same-second cutoff fails closed (1s cert granularity cannot prove order).
        let mut same_sec = SuccessionStore::new();
        let same_path = dir.path().join("same-sec.bin");
        assert!(same_sec.record_commitment(&same_path, c.clone()).unwrap());
        assert!(same_sec
            .record_link(&same_path, link.clone(), issued_ms + 500)
            .unwrap());
        assert!(!same_sec.is_owner_cert_allowed(&o1.user_id(), &cert));

        // At/post-cutoff rejected.
        let mut at_cut = SuccessionStore::new();
        let at_path = dir.path().join("at-cut.bin");
        assert!(at_cut.record_commitment(&at_path, c.clone()).unwrap());
        assert!(at_cut.record_link(&at_path, link, issued_ms).unwrap());
        assert!(!at_cut.is_owner_cert_allowed(&o1.user_id(), &cert));

        // Revoked-then-recovered uses min(retired_at_ms, revoked_at_ms).
        let rev = UserKeyRevocation::issue_self(&o1, 2, 200).unwrap();
        let rec = UserKeyRecovery::issue(o1.public_key().as_bytes(), &o2, &c, 3, 300).unwrap();

        let mut rev_before_cert = SuccessionStore::new();
        let r1_path = dir.path().join("rev-before.bin");
        assert!(rev_before_cert
            .record_commitment(&r1_path, c.clone())
            .unwrap());
        rev_before_cert
            .record_revocation(&r1_path, rev.clone(), issued_ms.saturating_sub(1_000))
            .unwrap();
        assert!(rev_before_cert
            .record_recovery(&r1_path, rec.clone(), issued_ms + 10_000)
            .unwrap());
        assert!(!rev_before_cert.is_owner_cert_allowed(&o1.user_id(), &cert));

        let mut rev_after_cert = SuccessionStore::new();
        let r2_path = dir.path().join("rev-after.bin");
        assert!(rev_after_cert.record_commitment(&r2_path, c).unwrap());
        rev_after_cert
            .record_revocation(&r2_path, rev, issued_ms + 5_000)
            .unwrap();
        assert!(rev_after_cert
            .record_recovery(&r2_path, rec, issued_ms + 10_000)
            .unwrap());
        assert!(rev_after_cert.is_owner_cert_allowed(&o1.user_id(), &cert));
    }

    #[test]
    fn grace_rule_missing_cutoff_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (o1, o2) = (user(), user());
        let a1 = agent();
        let cert = AgentCertificate::issue(&o1, &a1).expect("cert");
        let agent_hex = hex::encode(a1.agent_id().as_bytes());
        let now_unix = cert.issued_at() + 1;
        let future_ms = cert.issued_at().saturating_mul(1_000) + 60_000;

        let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        let link = UserKeyLink::issue(&o1, &o2, 2, 200).unwrap();

        // Missing retired_at_ms on a retired key must fail closed.
        let mut store = SuccessionStore::new();
        let path = dir.path().join("missing-retired.bin");
        assert!(store.record_commitment(&path, c.clone()).unwrap());
        assert!(store.record_link(&path, link, future_ms).unwrap());
        assert!(store.is_owner_cert_allowed(&o1.user_id(), &cert));
        store.persisted.retired_at_ms.remove(&o1.user_id().0);
        let reloaded = SuccessionStore::decode(&store.encode().unwrap()).unwrap();
        assert!(!reloaded.is_new_owner_sig_allowed(&o1.user_id(), 0));
        assert!(!reloaded.is_owner_cert_allowed(&o1.user_id(), &cert));
        assert!(
            !crate::owner_trust::certificate_chains_to_owner_with_succession(
                &o1.user_id(),
                &a1.agent_id(),
                &cert,
                false,
                now_unix,
                Some(&reloaded),
            )
        );
        assert_eq!(
            crate::groups::owner_cert::verify_cert_against_owner_with_succession(
                &o1.user_id(),
                &agent_hex,
                &cert,
                false,
                now_unix,
                Some(&reloaded),
            ),
            Err(crate::groups::owner_cert::OwnerCertFailure::OwnerRetiredOrRevoked)
        );

        // Missing retired_at_ms must also fail closed even when revoked_at_ms exists.
        let rev = UserKeyRevocation::issue_self(&o1, 2, 200).unwrap();
        let rec = UserKeyRecovery::issue(o1.public_key().as_bytes(), &o2, &c, 3, 300).unwrap();
        let mut rev_rec = SuccessionStore::new();
        let path2 = dir.path().join("missing-retired-with-revoked.bin");
        assert!(rev_rec.record_commitment(&path2, c).unwrap());
        rev_rec
            .record_revocation(&path2, rev, future_ms - 10_000)
            .unwrap();
        assert!(rev_rec.record_recovery(&path2, rec, future_ms).unwrap());
        assert!(rev_rec.is_owner_cert_allowed(&o1.user_id(), &cert));

        let mut missing_retired = rev_rec.clone();
        missing_retired
            .persisted
            .retired_at_ms
            .remove(&o1.user_id().0);
        assert!(!missing_retired.is_new_owner_sig_allowed(&o1.user_id(), 0));
        assert!(!missing_retired.is_owner_cert_allowed(&o1.user_id(), &cert));

        // Missing revoked_at_ms on a revoked-then-recovered key must also fail closed.
        let mut missing_revoked = rev_rec;
        missing_revoked
            .persisted
            .revoked_at_ms
            .remove(&o1.user_id().0);
        assert!(!missing_revoked.is_new_owner_sig_allowed(&o1.user_id(), 0));
        assert!(!missing_revoked.is_owner_cert_allowed(&o1.user_id(), &cert));
    }
}
