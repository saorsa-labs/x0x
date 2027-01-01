//! Persistent user-key and agent-key succession store (#2478 / #2750).
//!
//! Stores verified [`NextKeyCommitment`], [`UserKeyLink`], [`UserKeyRecovery`],
//! [`UserKeyRevocation`], and [`AgentKeySuccession`] records in
//! `user-succession.bin` (magic `b"X0US"`, atomic `0600` via
//! `write_secret_file`) without modifying `user.key` (`X0K2`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::Path;

use ant_quic::crypto::raw_public_keys::pqc::MlDsaPublicKey;
use serde::{Deserialize, Serialize};
use x0x_identity::agent_key_link::{AgentKeyLinkError, AgentKeySuccession};
use x0x_identity::identity::{AgentId, UserId};
use x0x_identity::user_key_link::{
    NextKeyCommitment, SuccessionLedger, UserKeyLink, UserKeyLinkError, UserKeyRecovery,
    UserKeyRevocation, MAX_LINEAGE_DEPTH, USER_PUBLIC_KEY_LEN,
};

pub const USER_SUCCESSION_FILE: &str = "user-succession.bin";
pub const USER_SUCCESSION_MAGIC: &[u8; 4] = b"X0US";
pub const USER_SUCCESSION_VERSION: u16 = 1;
const HEADER_LEN: usize = USER_SUCCESSION_MAGIC.len() + 2;

#[derive(Debug, thiserror::Error)]
pub enum SuccessionError {
    #[error("user key succession error: {0}")]
    UserKey(#[from] UserKeyLinkError),
    #[error("agent key succession error: {0}")]
    AgentKey(#[from] AgentKeyLinkError),
    #[error("owner key {0} is retired or revoked")]
    OwnerRetiredOrRevoked(String),
    #[error("agent succession would create a cycle or exceed lineage depth")]
    InvalidAgentLineage,
    #[error("persistence failed: {0}")]
    Io(#[from] io::Error),
    #[error("corrupt user-succession.bin: {0}")]
    Corrupt(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedSuccession {
    commitments: Vec<NextKeyCommitment>,
    links: Vec<UserKeyLink>,
    recoveries: Vec<UserKeyRecovery>,
    revocations: Vec<UserKeyRevocation>,
    retired_at_ms: BTreeMap<[u8; 32], u64>,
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
        for c in &persisted.commitments {
            store.ledger.insert_commitment(c.clone())?;
        }
        for link in &persisted.links {
            store.ledger.insert_link(link)?;
        }
        for rec in &persisted.recoveries {
            store.ledger.insert_recovery(rec)?;
        }
        for rev in &persisted.revocations {
            store.ledger.insert_revocation(rev)?;
        }
        for succ in &persisted.agent_successions {
            succ.verify()?;
            let new_id = *succ.new_agent_id()?.as_bytes();
            store
                .agent_successor
                .entry(succ.old_agent_id)
                .or_insert_with(|| succ.clone());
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
        Self::persist_candidate(self, path)
    }

    /// Record a next-key commitment with persist-before-install.
    pub fn record_commitment(
        &mut self,
        path: &Path,
        commitment: NextKeyCommitment,
    ) -> Result<bool, SuccessionError> {
        let mut candidate = self.clone();
        let accepted = candidate.ledger.insert_commitment(commitment.clone())?;
        if accepted
            && !candidate
                .persisted
                .commitments
                .iter()
                .any(|c| c.commitment_hash() == commitment.commitment_hash())
        {
            candidate.persisted.commitments.push(commitment);
        }
        Self::persist_candidate(&candidate, path)?;
        *self = candidate;
        Ok(accepted)
    }

    /// Record a dual-signed rotation link with persist-before-install.
    pub fn record_link(
        &mut self,
        path: &Path,
        link: UserKeyLink,
        accepted_at_ms: u64,
    ) -> Result<bool, SuccessionError> {
        let mut candidate = self.clone();
        let old_id = user_id_from_pk_bytes(&link.old_public_key)?;
        let accepted = candidate.ledger.insert_link(&link)?;
        if accepted {
            if !candidate.persisted.links.iter().any(|l| l == &link) {
                candidate.persisted.links.push(link);
            }
            candidate
                .persisted
                .retired_at_ms
                .entry(old_id.0)
                .or_insert(accepted_at_ms);
        }
        Self::persist_candidate(&candidate, path)?;
        *self = candidate;
        Ok(accepted)
    }

    /// Record a commitment-backed recovery with persist-before-install.
    pub fn record_recovery(
        &mut self,
        path: &Path,
        recovery: UserKeyRecovery,
        accepted_at_ms: u64,
    ) -> Result<bool, SuccessionError> {
        let mut candidate = self.clone();
        let old_id = user_id_from_pk_bytes(&recovery.old_public_key)?;
        let accepted = candidate.ledger.insert_recovery(&recovery)?;
        if accepted {
            if !candidate
                .persisted
                .recoveries
                .iter()
                .any(|r| r == &recovery)
            {
                candidate.persisted.recoveries.push(recovery);
            }
            candidate
                .persisted
                .retired_at_ms
                .entry(old_id.0)
                .or_insert(accepted_at_ms);
        }
        Self::persist_candidate(&candidate, path)?;
        *self = candidate;
        Ok(accepted)
    }

    /// Record a user-level revocation with persist-before-install.
    pub fn record_revocation(
        &mut self,
        path: &Path,
        revocation: UserKeyRevocation,
    ) -> Result<(), SuccessionError> {
        let mut candidate = self.clone();
        candidate.ledger.insert_revocation(&revocation)?;
        if !candidate
            .persisted
            .revocations
            .iter()
            .any(|r| r == &revocation)
        {
            candidate.persisted.revocations.push(revocation);
        }
        Self::persist_candidate(&candidate, path)?;
        *self = candidate;
        Ok(())
    }

    /// Record an owner-signed agent key succession with persist-before-install.
    pub fn record_agent_succession(
        &mut self,
        path: &Path,
        succession: AgentKeySuccession,
        now_ms: u64,
    ) -> Result<bool, SuccessionError> {
        succession.verify()?;
        let owner_id = succession.owner_user_id()?;
        if !self.is_new_owner_sig_allowed(&owner_id, now_ms) {
            return Err(SuccessionError::OwnerRetiredOrRevoked(hex::encode(
                owner_id.0,
            )));
        }
        let new_id = *succession.new_agent_id()?.as_bytes();
        if let Some(existing) = self.agent_successor.get(&succession.old_agent_id) {
            if existing == &succession {
                return Ok(true);
            }
            return Ok(false);
        }
        if self.agent_would_cycle(succession.old_agent_id, new_id) {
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
        self.ledger.is_retired(owner_id) || self.ledger.is_revoked(owner_id)
    }

    /// David's #2750 grace rule (2027-01-01):
    /// historical commits/certs signed by `O1` before `O1 -> O2` acceptance stay
    /// valid for replay/audit, while all *new* signatures from `O1` are rejected.
    #[must_use]
    pub fn is_new_owner_sig_allowed(&self, owner_id: &UserId, signed_at_ms: u64) -> bool {
        if self.ledger.is_revoked(owner_id) {
            return false;
        }
        if self.ledger.is_retired(owner_id) {
            return self
                .persisted
                .retired_at_ms
                .get(&owner_id.0)
                .is_some_and(|retired_ms| signed_at_ms < *retired_ms);
        }
        true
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
            conflicted: l.conflicted,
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
            conflicted,
            successions,
        }
    }

    #[must_use]
    pub fn ledger(&self) -> &SuccessionLedger {
        &self.ledger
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
        store.record_revocation(&path, rev).unwrap();
        assert!(store.is_owner_retired_or_revoked(&o2.user_id()));
        assert!(!store.is_new_owner_sig_allowed(&o2.user_id(), 1));
    }

    #[test]
    fn agent_succession_lineage_and_retired_owner_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(USER_SUCCESSION_FILE);
        let (o1, o2) = (user(), user());
        let (a1, a2, a3) = (agent(), agent(), agent());

        let mut store = SuccessionStore::new();
        let s1 = AgentKeySuccession::issue(&o1, a1.agent_id(), &a2, 1, 100, "hw upgrade".into())
            .unwrap();
        assert!(store.record_agent_succession(&path, s1, 1_000).unwrap());
        let s2 =
            AgentKeySuccession::issue(&o1, a2.agent_id(), &a3, 2, 200, "rotate".into()).unwrap();
        assert!(store.record_agent_succession(&path, s2, 2_000).unwrap());

        let lin = store.agent_lineage(&a2.agent_id());
        assert_eq!(lin.root, hex::encode(a1.agent_id().as_bytes()));
        assert_eq!(lin.ancestors, vec![hex::encode(a1.agent_id().as_bytes())]);
        assert_eq!(lin.descendants, vec![hex::encode(a3.agent_id().as_bytes())]);
        assert_eq!(lin.successor, Some(hex::encode(a3.agent_id().as_bytes())));
        assert_eq!(lin.successions.len(), 2);

        let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 3, 300).unwrap();
        store.record_commitment(&path, c).unwrap();
        let link = UserKeyLink::issue(&o1, &o2, 4, 400).unwrap();
        store.record_link(&path, link, 5_000).unwrap();

        let a4 = agent();
        let late =
            AgentKeySuccession::issue(&o1, a3.agent_id(), &a4, 5, 500, "too late".into()).unwrap();
        assert!(matches!(
            store.record_agent_succession(&path, late, 5_000),
            Err(SuccessionError::OwnerRetiredOrRevoked(_))
        ));
    }
}
