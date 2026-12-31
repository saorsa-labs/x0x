//! `group-departures.json`: what this node must remember after it leaves.
//!
//! The file can hold an invite secret, so it is written with private
//! permissions. A lost file never blocks a leave; it only costs the
//! protection that a statement gives.

use super::super::NamedGroupMetadataEvent;
use crate::groups::rejoin::{commit_digest, LeaveRef, RejoinStatementV1, MAX_STATEMENT_LEAVES};
use crate::groups::GroupStateCommit;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(in crate::server) const DEPARTURES_FILE: &str = "group-departures.json";
const DEPARTURES_VERSION: u32 = 1;

/// Entries kept before the oldest finished ones are evicted.
const MAX_DEPARTURES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::server) enum Phase {
    /// No attempt is running. The leaves are remembered.
    Left,
    /// An attempt is running and there is no local seat.
    Joining,
    /// There is a local seat. `acknowledged` tells if an admin confirmed it.
    Seated,
    /// The member gave up and asks admins to make sure it is not listed.
    Withdrawing,
}

/// One of this node's own sealed leaves.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(in crate::server) struct SavedLeave {
    /// The full `MemberRemoved` event.
    event: NamedGroupMetadataEvent,
    pub(in crate::server) leave_digest: String,
    /// Active admins at the leave's parent. They may ask `status`.
    pub(in crate::server) parent_admins: Vec<String>,
}

impl SavedLeave {
    /// Keep a leave. `None` unless the event is a removal with a commit.
    #[must_use]
    pub(in crate::server) fn new(
        event: NamedGroupMetadataEvent,
        parent_admins: Vec<String>,
    ) -> Option<Self> {
        let leave_digest = match &event {
            NamedGroupMetadataEvent::MemberRemoved {
                commit: Some(commit),
                ..
            } => commit_digest(commit),
            _ => return None,
        };
        Some(Self {
            event,
            leave_digest,
            parent_admins,
        })
    }

    pub(in crate::server) fn event(&self) -> &NamedGroupMetadataEvent {
        &self.event
    }

    pub(in crate::server) fn commit(&self) -> Option<&GroupStateCommit> {
        match &self.event {
            NamedGroupMetadataEvent::MemberRemoved { commit, .. } => commit.as_ref(),
            _ => None,
        }
    }

    pub(in crate::server) fn revision(&self) -> u64 {
        self.commit().map_or(0, |commit| commit.revision)
    }

    pub(in crate::server) fn parent_revision(&self) -> u64 {
        self.revision().saturating_sub(1)
    }

    pub(in crate::server) fn sealed_at_ms(&self) -> u64 {
        self.commit().map_or(0, |commit| commit.committed_at)
    }
}

/// How the saved join was made. Two joins with the same path are one attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "path", rename_all = "snake_case")]
pub(in crate::server) enum JoinPath {
    OpenJoin,
    Invite {
        inviter: String,
        /// BLAKE3 of the invite secret, to recognise the same invite.
        invite_digest: String,
    },
}

/// The exact join message, kept for resends and checks. For an invite it
/// contains the invite secret, so `Debug` never prints it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::server) struct SavedJoin {
    #[serde(flatten)]
    pub(in crate::server) path: JoinPath,
    pub(in crate::server) message: String,
}

impl std::fmt::Debug for SavedJoin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SavedJoin")
            .field("path", &self.path)
            .field("message_bytes", &self.message.len())
            .finish()
    }
}

/// An admin this node addressed in the current attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::server) struct ContactedAdmin {
    pub(in crate::server) agent_id: String,
    /// It sent a W2 answer, so a later check is safe to send to it.
    #[serde(default)]
    pub(in crate::server) answered: bool,
    /// It received a `go`.
    #[serde(default)]
    pub(in crate::server) go: bool,
    /// It answered `removed`.
    #[serde(default)]
    pub(in crate::server) removed: bool,
    /// The head it reported in `stored`, and when.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::server) stored: Option<StoredAnswer>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::server) struct StoredAnswer {
    pub(in crate::server) head_revision: u64,
    pub(in crate::server) at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::server) enum GoKind {
    Admit,
    Remove,
    Left,
}

/// The last go-ahead: a `go` to either action, or a `left`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::server) struct LastGo {
    pub(in crate::server) admin: String,
    pub(in crate::server) kind: GoKind,
    pub(in crate::server) at_ms: u64,
    /// Monotonic time of the go-ahead. It is not saved, so after a restart it
    /// reads as process start and every wait runs in full again.
    #[serde(skip)]
    pub(in crate::server) mono_ms: u64,
}

/// Everything remembered about one group this node left.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(in crate::server) struct DepartureEntry {
    /// Stable group ID.
    pub(in crate::server) group_id: String,
    #[serde(default)]
    pub(in crate::server) aliases: Vec<String>,
    pub(in crate::server) phase: Phase,
    /// Kept through `DELETE`, so an interrupted one can restore it.
    #[serde(default)]
    pub(in crate::server) acknowledged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::server) deadline_ms: Option<u64>,
    /// Hash of the local head whose seat is being dropped. Absent for
    /// `DELETE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::server) pending_drop_head: Option<String>,
    /// Oldest first, at most 8.
    pub(in crate::server) leaves: Vec<SavedLeave>,
    /// Highest revision at which this node knows it held a seat.
    pub(in crate::server) last_seat_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::server) statement: Option<RejoinStatementV1>,
    #[serde(default)]
    pub(in crate::server) last_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::server) join: Option<SavedJoin>,
    /// In the order they were first addressed.
    #[serde(default)]
    pub(in crate::server) admins: Vec<ContactedAdmin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::server) last_go: Option<LastGo>,
    /// The admin the last W1 or `withdraw` went to. A restart sends again.
    #[serde(skip)]
    pub(in crate::server) addressed: Option<String>,
}

impl DepartureEntry {
    /// Start an entry for an ordinary first leave.
    #[must_use]
    pub(in crate::server) fn first_leave(
        group_id: String,
        aliases: Vec<String>,
        leave: SavedLeave,
        head_revision: u64,
    ) -> Self {
        let mut entry = Self {
            group_id,
            aliases,
            phase: Phase::Left,
            acknowledged: false,
            deadline_ms: None,
            pending_drop_head: None,
            leaves: Vec::new(),
            last_seat_revision: head_revision,
            statement: None,
            last_seq: 0,
            join: None,
            admins: Vec::new(),
            last_go: None,
            addressed: None,
        };
        entry.remember_leave(leave);
        entry
    }

    /// Add a leave. The oldest is dropped past 8.
    pub(in crate::server) fn remember_leave(&mut self, leave: SavedLeave) {
        self.last_seat_revision = self.last_seat_revision.max(leave.parent_revision());
        self.leaves
            .retain(|held| held.leave_digest != leave.leave_digest);
        self.leaves.push(leave);
        let extra = self.leaves.len().saturating_sub(MAX_STATEMENT_LEAVES);
        self.leaves.drain(..extra);
    }

    #[must_use]
    pub(in crate::server) fn leave(&self, digest: &str) -> Option<&SavedLeave> {
        self.leaves
            .iter()
            .find(|leave| leave.leave_digest == digest)
    }

    /// The leaves to sign, in revision order. A member can leave a lower head
    /// after a higher one, so the order they were sealed in is not enough.
    #[must_use]
    pub(in crate::server) fn leave_refs(&self) -> Vec<LeaveRef> {
        let mut refs: Vec<LeaveRef> = self
            .leaves
            .iter()
            .map(|leave| LeaveRef {
                leave_digest: leave.leave_digest.clone(),
                leave_revision: leave.revision(),
            })
            .collect();
        refs.sort_by_key(|leave| leave.leave_revision);
        refs
    }

    /// The one leave worth sending: its parent is exactly the last revision
    /// at which this node held a seat. The latest sealed wins.
    #[must_use]
    pub(in crate::server) fn leave_to_send(&self) -> Option<&SavedLeave> {
        self.leaves
            .iter()
            .rev()
            .find(|leave| leave.parent_revision() == self.last_seat_revision)
    }

    #[must_use]
    pub(in crate::server) fn newest_leave_ms(&self) -> u64 {
        self.leaves
            .iter()
            .map(SavedLeave::sealed_at_ms)
            .max()
            .unwrap_or(0)
    }

    #[must_use]
    pub(in crate::server) fn highest_leave_revision(&self) -> u64 {
        self.leaves
            .iter()
            .map(SavedLeave::revision)
            .max()
            .unwrap_or(0)
    }

    #[must_use]
    pub(in crate::server) fn admin(&self, agent_id: &str) -> Option<&ContactedAdmin> {
        self.admins.iter().find(|admin| admin.agent_id == agent_id)
    }

    /// The record for an admin, added if this is the first contact.
    pub(in crate::server) fn admin_mut(&mut self, agent_id: &str) -> &mut ContactedAdmin {
        let index = match self
            .admins
            .iter()
            .position(|admin| admin.agent_id == agent_id)
        {
            Some(index) => index,
            None => {
                self.admins.push(ContactedAdmin {
                    agent_id: agent_id.to_string(),
                    answered: false,
                    go: false,
                    removed: false,
                    stored: None,
                });
                self.admins.len() - 1
            }
        };
        &mut self.admins[index]
    }

    fn matches(&self, id: &str) -> bool {
        self.group_id == id || self.aliases.iter().any(|alias| alias == id)
    }
}

#[derive(Serialize, Deserialize)]
struct DepartureFile<E> {
    version: u32,
    groups: Vec<E>,
}

/// The departure file and its entries in memory.
#[derive(Debug)]
pub(in crate::server) struct DepartureStore {
    path: PathBuf,
    entries: BTreeMap<String, DepartureEntry>,
}

impl DepartureStore {
    /// Load the file from the data directory. An unreadable file is moved
    /// aside and the store starts empty.
    pub(in crate::server) async fn load(data_dir: &Path, now_ms: u64) -> Self {
        let path = data_dir.join(DEPARTURES_FILE);
        let entries = match Self::read(&path).await {
            Ok(entries) => entries,
            Err(error) => {
                let aside = data_dir.join(format!("{DEPARTURES_FILE}.unreadable-{now_ms}"));
                let moved = tokio::fs::rename(&path, &aside).await;
                tracing::error!(
                    path = %path.display(),
                    aside = %aside.display(),
                    moved = moved.is_ok(),
                    %error,
                    "group departure file is unreadable; starting empty"
                );
                BTreeMap::new()
            }
        };
        Self { path, entries }
    }

    async fn read(path: &Path) -> Result<BTreeMap<String, DepartureEntry>, String> {
        let bytes = match tokio::fs::read(path).await {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(BTreeMap::new());
            }
            Err(error) => return Err(error.to_string()),
        };
        // A serde error can quote a value from the file, which may hold an
        // invite secret. Report only where it stopped.
        let file: DepartureFile<DepartureEntry> =
            serde_json::from_slice(&bytes).map_err(|error| {
                format!(
                    "invalid JSON at line {} column {}",
                    error.line(),
                    error.column()
                )
            })?;
        if file.version != DEPARTURES_VERSION {
            return Err(format!("unknown version {}", file.version));
        }
        Ok(file
            .groups
            .into_iter()
            .map(|entry| (entry.group_id.clone(), entry))
            .collect())
    }

    /// Find an entry by stable ID or alias.
    #[must_use]
    pub(in crate::server) fn get(&self, id: &str) -> Option<&DepartureEntry> {
        self.entries
            .get(id)
            .or_else(|| self.entries.values().find(|entry| entry.matches(id)))
    }

    /// The stable ID of every entry.
    #[must_use]
    pub(in crate::server) fn group_ids(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Replace an entry in memory when only its unsaved fields changed.
    pub(in crate::server) fn put_unsaved(&mut self, entry: DepartureEntry) {
        self.entries.insert(entry.group_id.clone(), entry);
    }

    /// Save an entry. Memory changes only after the file does.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be written.
    pub(in crate::server) async fn put(
        &mut self,
        entry: DepartureEntry,
    ) -> crate::error::Result<()> {
        let mut next = self.entries.clone();
        let id = entry.group_id.clone();
        next.insert(id.clone(), entry);
        while next.len() > MAX_DEPARTURES {
            let Some(oldest) = Self::evictable(&next, &id) else {
                break;
            };
            next.remove(&oldest);
        }
        self.save(next).await
    }

    /// Delete an entry.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be written.
    pub(in crate::server) async fn remove(&mut self, group_id: &str) -> crate::error::Result<()> {
        let mut next = self.entries.clone();
        if next.remove(group_id).is_none() {
            return Ok(());
        }
        self.save(next).await
    }

    /// The entry to evict: the oldest `left`, then the oldest acknowledged
    /// `seated`. Any other entry is still needed, so the file grows instead.
    fn evictable(entries: &BTreeMap<String, DepartureEntry>, keep: &str) -> Option<String> {
        let rank = |entry: &DepartureEntry| match entry.phase {
            Phase::Left => Some(0u8),
            Phase::Seated if entry.acknowledged => Some(1),
            Phase::Seated | Phase::Joining | Phase::Withdrawing => None,
        };
        entries
            .values()
            .filter(|entry| entry.group_id != keep)
            .filter_map(|entry| Some((rank(entry)?, entry.newest_leave_ms(), &entry.group_id)))
            .min()
            .map(|(_, _, id)| id.clone())
    }

    async fn save(&mut self, next: BTreeMap<String, DepartureEntry>) -> crate::error::Result<()> {
        let file = DepartureFile {
            version: DEPARTURES_VERSION,
            groups: next.values().collect(),
        };
        let bytes = serde_json::to_vec(&file)
            .map_err(|error| crate::error::IdentityError::Serialization(error.to_string()))?;
        crate::storage::save_private_bytes_to(&self.path, bytes).await?;
        self.entries = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{World, T0};
    use super::*;

    fn entry(w: &World, id: &str, phase: Phase, sealed_at: u64) -> DepartureEntry {
        let mut entry = w.entry(phase, false);
        entry.group_id = id.into();
        entry.leaves = vec![w.leave_sealed_at(sealed_at)];
        entry
    }

    #[tokio::test]
    async fn a_full_entry_survives_a_reload() {
        let dir = tempfile::tempdir().unwrap();
        let w = World::new();
        let mut store = DepartureStore::load(dir.path(), T0).await;
        assert!(store.get(&w.group_id()).is_none());
        let mut saved = w.entry(Phase::Seated, true);
        saved.aliases = vec!["alias".into()];
        saved.pending_drop_head = Some(w.head_hash());
        saved.last_go = Some(LastGo {
            admin: w.admin_id(),
            kind: GoKind::Admit,
            at_ms: T0,
            mono_ms: 77,
        });
        saved.addressed = Some(w.admin_id());
        store.put(saved.clone()).await.unwrap();

        let loaded = DepartureStore::load(dir.path(), T0).await;
        let got = loaded.get("alias").unwrap();
        saved.last_go.as_mut().unwrap().mono_ms = 0;
        saved.addressed = None;
        assert_eq!(*got, saved);
        assert!(got.join.as_ref().unwrap().message.contains("secret"));
        assert!(!format!("{got:?}").contains("secret-value"));

        store.remove(&saved.group_id).await.unwrap();
        store.remove("absent").await.unwrap();
        let loaded = DepartureStore::load(dir.path(), T0).await;
        assert!(loaded.get("alias").is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let w = World::new();
        let mut store = DepartureStore::load(dir.path(), T0).await;
        store.put(w.entry(Phase::Joining, false)).await.unwrap();
        let mode = std::fs::metadata(dir.path().join(DEPARTURES_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn an_unreadable_file_is_moved_aside() {
        for bytes in [&b"{not json"[..], b"", br#"{"version":99,"groups":[]}"#] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(DEPARTURES_FILE);
            std::fs::write(&path, bytes).unwrap();
            let mut store = DepartureStore::load(dir.path(), T0).await;
            assert!(store.entries.is_empty());
            assert!(!path.exists());
            let aside = dir
                .path()
                .join(format!("{DEPARTURES_FILE}.unreadable-{T0}"));
            assert_eq!(std::fs::read(aside).unwrap(), bytes);
            let w = World::new();
            store.put(w.entry(Phase::Left, false)).await.unwrap();
            assert!(path.exists());
        }
    }

    #[tokio::test]
    async fn a_failed_save_leaves_memory_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let w = World::new();
        let mut store = DepartureStore::load(dir.path(), T0).await;
        store.put(w.entry(Phase::Left, false)).await.unwrap();
        std::fs::remove_file(dir.path().join(DEPARTURES_FILE)).unwrap();
        std::fs::create_dir(dir.path().join(DEPARTURES_FILE)).unwrap();
        assert!(store.put(w.entry(Phase::Joining, false)).await.is_err());
        assert_eq!(store.get(&w.group_id()).unwrap().phase, Phase::Left);
        assert!(store.remove(&w.group_id()).await.is_err());
        assert!(store.get(&w.group_id()).is_some());
    }

    #[tokio::test]
    async fn the_cap_evicts_left_then_acknowledged_and_never_blocks_a_leave() {
        let dir = tempfile::tempdir().unwrap();
        let w = World::new();
        let mut store = DepartureStore::load(dir.path(), T0).await;
        let mut seated = entry(&w, "seated", Phase::Seated, T0);
        seated.acknowledged = true;
        let mut entries = vec![
            seated,
            entry(&w, "unconfirmed", Phase::Seated, T0),
            entry(&w, "left-old", Phase::Left, T0 + 1),
            entry(&w, "left-new", Phase::Left, T0 + 2),
        ];
        for n in 0..60 {
            entries.push(entry(&w, &format!("busy-{n}"), Phase::Withdrawing, T0));
        }
        for entry in entries {
            store.entries.insert(entry.group_id.clone(), entry);
        }
        assert_eq!(store.entries.len(), MAX_DEPARTURES);
        for (n, gone) in ["left-old", "left-new", "seated"].into_iter().enumerate() {
            assert!(store.get(gone).is_some());
            let new = entry(&w, &format!("new-{n}"), Phase::Joining, T0);
            store.put(new).await.unwrap();
            assert!(store.get(gone).is_none(), "{gone}");
            assert_eq!(store.entries.len(), MAX_DEPARTURES);
        }
        let new = entry(&w, "over", Phase::Left, T0);
        store.put(new).await.unwrap();
        assert_eq!(store.entries.len(), MAX_DEPARTURES + 1);
        assert!(store.get("over").is_some() && store.get("unconfirmed").is_some());
    }

    #[test]
    fn leaves_are_capped_and_signed_in_revision_order() {
        let w = World::new();
        let mut entry = w.entry(Phase::Left, false);
        entry.leaves.clear();
        for n in 0..9 {
            entry.remember_leave(w.leave_sealed_at(T0 + n));
        }
        assert_eq!(entry.leaves.len(), MAX_STATEMENT_LEAVES);
        assert_eq!(entry.leaves[0].sealed_at_ms(), T0 + 1);
        let latest = entry.leaves.last().unwrap().clone();
        assert_eq!(entry.leave_to_send(), Some(&latest), "latest of equals");
        entry.remember_leave(latest);
        assert_eq!(entry.leaves.len(), MAX_STATEMENT_LEAVES, "no repeat");

        entry.leaves = vec![w.later_leave(), w.leave_sealed_at(T0)];
        let revisions: Vec<u64> = entry
            .leave_refs()
            .iter()
            .map(|leave| leave.leave_revision)
            .collect();
        assert!(revisions.windows(2).all(|pair| pair[0] <= pair[1]));
        entry.last_seat_revision = u64::MAX;
        assert_eq!(entry.leave_to_send(), None);
        assert!(SavedLeave::new(w.member_joined(None), Vec::new()).is_none());
    }
}
