//! Owner-side durable redelivery outbox for share grants (#926, ADR-0070 §2).
//!
//! `POST /grants` delivers a grant by durable typed DM with
//! [`super::GRANT_DELIVERY_RETRIES`] send-layer retries. A recipient whose
//! daemon is offline through all of them used to stay without the grant
//! until the owner re-issued it. Here a failed delivery becomes an
//! *obligation*: it is written to `share-grant-outbox.bin` before the
//! `POST /grants` response returns, and a background worker retries it on
//! bounded backoff (and promptly when the recipient's machine connects again)
//! until the recipient's durable v2 ACK or its final refusal arrives.
//!
//! # Why an owner-side outbox and not the grantee-attached fetch
//!
//! ADR-0070 §2 also sketches a fetch: the grantee attaches grant ids when it
//! opens a DM/stream, and a daemon that missed delivery asks for the grant.
//! That needs a new wire carrier (old peers must ignore it) and a new typed
//! request/response. The outbox needs neither: it re-sends the exact
//! `x0x-sharegrant-v1\0` typed DM that #924 already sends, with the same
//! logical request id, so the receiver verifies and stores it on exactly the
//! #924 path ([`super::handle_share_grant_dm`]) and answers a replay as
//! `Duplicate`. Nothing changes on the wire or on the receiving side.
//!
//! # Lifecycle of an entry
//!
//! An entry `(grant_id, recipient)` is dropped when:
//! - the recipient's durable v2 ACK arrives (the grant is stored there);
//! - the recipient refuses the grant for good ([`super::refusal`]): the pass
//!   reports it in [`OutboxStepReport::refused`] and nothing retries it;
//! - the grant is revoked — [`crate::Agent::revoke_share_grant`] removes it at
//!   once, and every worker pass re-checks the revocation set before sending,
//!   which also covers revocations gossiped from another owner install and a
//!   crash between revoking and rewriting the outbox;
//! - its deadline passes: the grant's `expiry`, or [`OUTBOX_ENTRY_TTL_SECS`]
//!   after it was queued, whichever is earlier.
//!
//! # Bounds
//!
//! At most [`MAX_OUTBOX_ENTRIES_PER_GRANTEE`] entries across all grants to
//! one grantee (the grant's `Grantee::User` or `Grantee::Agent`, whichever
//! agents the entries are addressed to) and [`MAX_OUTBOX_ENTRIES`] in total. Past a bound a new entry is refused (the
//! `POST /grants` response then reports it as not queued) rather than
//! evicting an older obligation silently. Each pass sends at most
//! [`OUTBOX_MAX_SENDS_PER_STEP`] entries, so an offline peer cannot turn the
//! outbox into a hot send loop.
//!
//! # The revocation contract (#994 r2)
//!
//! Over a network nobody can promise that nothing lands after `DELETE
//! /grants/:id` returns: a DM already published may still be in transit, and
//! a send cut off by [`GRANT_SEND_DEADLINE`] may already have left. The
//! contract is therefore exactly:
//!
//! 1. **Owner side (enforced here):** once a revocation has been recorded,
//!    this install makes NO new send and NO new enqueue of that grant.
//! 2. **In-flight sends (enforced by the receiver):** the revocation reaches
//!    the recipient on the `x0x.revocation.v3` gossip carrier, and — since
//!    #1003 ([`crate::revocation_push`]) — as a best-effort direct push to
//!    each capable recipient. A receiver that already knows the revocation
//!    refuses to store the grant ([`super::handle_share_grant_dm_checked`]);
//!    one that stored it first stops honouring it the moment the revocation
//!    arrives — every access decision filters grants through the local
//!    revocation set ([`super::evaluate_grant_access`]).
//!
//!    **Window:** until a carrier arrives, a receiver that stored an
//!    in-flight grant still honours it. The push shrinks the window to one
//!    DM at capable hosts; at hosts without the capability bit, gossip
//!    alone closes it.
//!
//! # Revocation is serialized with sending
//!
//! A worker pass holds the outbox's send gate (shared) from its revocation
//! check until its sends have returned or hit the deadline. EVERY path that
//! makes a share-grant revocation effective — the local API revoke, the
//! `x0x.revocation.v3` gossip carrier, and a share-grant record arriving on
//! any other revocation carrier — takes the gate exclusively
//! ([`GrantRedeliveryOutbox::revocation_barrier`], reached through
//! [`crate::owner_trust::OwnerTrust::share_grant_revocation_barrier`]) before
//! it inserts the record. So once a revocation has been recorded no pass
//! can START a send of that grant (contract 1).
//!
//! The INITIAL delivery made by `POST /grants` takes the same gate shared
//! across its DMs ([`GrantRedeliveryOutbox::send_permit`], #994 r1), so a
//! `DELETE /grants/:id` racing a POST waits until the POST's sends have
//! returned (or timed out) and no send of the grant is started afterwards.
//! This orders the owner's own actions; it does not claim the remote side
//! has finished processing a DM already on the wire (contract 2 covers that).
//!
//! Every send made while the gate is held is bounded by
//! [`GRANT_SEND_DEADLINE`], so a revoke waits at most that long (plus the
//! local I/O of the pass) for the gate — a stuck send cannot hang DELETE.
//!
//! # Lock order
//!
//! Acquired in this order only, never the reverse, so no cycle is possible:
//!
//! 1. the outbox send gate (`tokio::sync::RwLock`; shared for sends and
//!    enqueue, exclusive for a revocation) — never re-entered while held:
//!    the POST releases its shared permit before it queues;
//! 2. the agent's revocation set (`tokio::sync::RwLock`);
//! 3. the `revocations-v3.bin` writer: its process-local `tokio` mutex,
//!    then the OS advisory file lock;
//! 4. the outbox `write_lock` (`tokio::sync::Mutex`);
//! 5. the outbox entry map (`std::sync::Mutex`, never held across `.await`).
//!
//! # Storage
//!
//! `X0GO` magic ‖ strict bincode, written durably (temp, fsync, rename, dir
//! fsync) with mode 0600, like the grant store. Every stored grant is
//! re-verified on load and must be signed by this install's owner. An
//! unreadable, malformed or over-bound file — including an entry that no
//! longer verifies or is not this owner's — yields an empty outbox that
//! refuses writes ([`GrantRedeliveryOutbox::load_error`]), so the file is
//! never silently truncated or replaced. Only entries past their deadline
//! are dropped on load, as the lifecycle rules say, and the pruned set is
//! written back at once (#1004) so they do not linger on disk. A failed write marks the
//! outbox dirty; the next mutation (including a retried revocation) rewrites
//! it even if it changes nothing in memory.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use super::{GrantSendError, Grantee, ShareGrant, ShareGrantError, WriteRefusal};
use crate::identity::{AgentId, UserId};
use crate::revocation::RevocationSet;

/// File name of the outbox, next to [`super::SHARE_GRANT_STORE_FILE`].
pub const SHARE_GRANT_OUTBOX_FILE: &str = "share-grant-outbox.bin";

const OUTBOX_MAGIC: &[u8; 4] = b"X0GO";
const OUTBOX_MAGIC_V2: &[u8; 4] = b"X0G2";

/// Hard bound on queued deliveries across all recipients.
pub const MAX_OUTBOX_ENTRIES: usize = 1024;

/// Hard bound on queued deliveries across all grants to one grantee. Large
/// enough for one grant's full fan-out (up to [`super::MAX_GRANT_AGENTS`]
/// shared agents plus the grantee's own agents).
pub const MAX_OUTBOX_ENTRIES_PER_GRANTEE: usize = 128;

/// An entry is dropped this long after it was queued even if its grant is
/// still valid (the owner can re-issue).
pub const OUTBOX_ENTRY_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// First retry delay; doubles per failed attempt up to
/// [`OUTBOX_RETRY_MAX_SECS`].
pub const OUTBOX_RETRY_BASE_SECS: u64 = 5;

/// Cap on the retry delay. The backoff bounds the INTERVAL, not the attempt
/// count: an entry lives until ACK, revocation or its deadline.
pub const OUTBOX_RETRY_MAX_SECS: u64 = 300;

/// Most deliveries attempted in one worker pass.
pub const OUTBOX_MAX_SENDS_PER_STEP: usize = 8;

/// Send-layer retries inside one outbox attempt (the outbox itself is the
/// outer retry loop).
pub const OUTBOX_SEND_RETRIES: u8 = 1;

/// Hard bound on any single grant send made while the send gate is held
/// (an initial `POST /grants` DM or a worker redelivery). It bounds how long
/// a revocation can wait for the gate. A send cut off here counts as not
/// delivered (the POST queues it; the worker reschedules it) — safe, since
/// every retry is the same idempotent logical request.
pub const GRANT_SEND_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// One queued grant delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingGrantDelivery {
    /// The agent the grant is owed to.
    pub recipient: AgentId,
    /// The exact signed grant (re-sent byte-for-byte).
    pub grant: ShareGrant,
    /// Unix seconds the entry was queued.
    pub queued_at: u64,
    /// Unix seconds after which the entry is dropped:
    /// `min(grant.expiry, queued_at + OUTBOX_ENTRY_TTL_SECS)`.
    pub deadline: u64,
    /// Unix seconds of the next attempt.
    pub next_attempt_at: u64,
    /// Outbox attempts made so far (the initial `POST /grants` delivery is
    /// not counted).
    pub attempts: u32,
    /// ADR 0079: the owner-signed names attachment of a failed v2
    /// delivery, recorded so every retry resends the SAME v2 bytes. `None`
    /// means the entry is (and resends) a plain v1 delivery.
    pub names: Option<super::names::SignedGrantNames>,
    /// The `supersedes` link of a failed v3 delivery, resent like `names`.
    /// Not part of the entry's own encoding: `OutboxFileV2` writes it next
    /// to the entries.
    #[serde(skip)]
    pub supersedes: Option<super::supersedes::SignedSupersedes>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct OutboxFile {
    entries: Vec<PendingGrantDelivery>,
}

/// The file (magic [`OUTBOX_MAGIC_V2`]) of an outbox that holds a link. An
/// outbox without one keeps the [`OUTBOX_MAGIC`] format, which older daemons
/// read; an older daemon refuses this one and leaves it as it is.
#[derive(Debug, Serialize, Deserialize)]
struct OutboxFileV2 {
    entries: Vec<PendingGrantDelivery>,
    /// Index into `entries`, and the link of that entry.
    links: Vec<(u32, super::supersedes::SignedSupersedes)>,
}

impl OutboxFileV2 {
    fn into_file(self) -> Result<OutboxFile, String> {
        let mut entries = self.entries;
        for (index, link) in self.links {
            let entry = usize::try_from(index)
                .ok()
                .and_then(|index| entries.get_mut(index))
                .ok_or("a supersedes link names no entry")?;
            entry.supersedes = Some(link);
        }
        Ok(OutboxFile { entries })
    }
}

/// The pre-ADR-0079 on-disk entry (no `names` field). The store is strict
/// positional bincode, so an upgraded daemon migrates an old file by
/// decoding this shape when the current one does not fit; the first
/// successful persist rewrites it in the current format.
#[derive(Debug, Deserialize)]
struct PendingGrantDeliveryLegacyV1 {
    recipient: AgentId,
    grant: ShareGrant,
    queued_at: u64,
    deadline: u64,
    next_attempt_at: u64,
    attempts: u32,
}

#[derive(Debug, Deserialize)]
struct OutboxFileLegacyV1 {
    entries: Vec<PendingGrantDeliveryLegacyV1>,
}

impl From<OutboxFileLegacyV1> for OutboxFile {
    fn from(legacy: OutboxFileLegacyV1) -> Self {
        Self {
            entries: legacy
                .entries
                .into_iter()
                .map(|e| PendingGrantDelivery {
                    recipient: e.recipient,
                    grant: e.grant,
                    queued_at: e.queued_at,
                    deadline: e.deadline,
                    next_attempt_at: e.next_attempt_at,
                    attempts: e.attempts,
                    names: None,
                    supersedes: None,
                })
                .collect(),
        }
    }
}

type EntryKey = ([u8; 32], [u8; 32]);

fn key_of(grant_id: &[u8; 32], recipient: &AgentId) -> EntryKey {
    (*grant_id, recipient.0)
}

/// Why a delivery could not be queued.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OutboxError {
    /// The grant is not this owner's, does not verify, or is past its
    /// deadline.
    #[error("grant not queueable: {0}")]
    NotQueueable(String),
    /// The grant's grantee already has [`MAX_OUTBOX_ENTRIES_PER_GRANTEE`]
    /// entries.
    #[error("redelivery outbox full for this grantee")]
    GranteeFull,
    /// The outbox holds [`MAX_OUTBOX_ENTRIES`] entries.
    #[error("redelivery outbox full")]
    Full,
    /// The outbox file could not be read or written.
    #[error("redelivery outbox store: {0}")]
    Store(String),
    /// The grant is revoked: it is never queued (#983 post-merge P1).
    #[error("grant is revoked")]
    Revoked,
}

/// What one worker pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OutboxStepReport {
    /// Entries whose recipient ACKed (dropped).
    pub delivered: usize,
    /// Entries attempted without an ACK (rescheduled).
    pub failed: usize,
    /// Entries dropped as revoked or past their deadline, never sent.
    pub dropped: usize,
    /// Entries whose recipient refused the grant for good (dropped).
    pub refused: Vec<super::RefusedGrantDelivery>,
}

/// `OUTBOX_RETRY_BASE_SECS << min(attempts, 6)`, clamped to
/// [`OUTBOX_RETRY_MAX_SECS`].
#[must_use]
pub fn retry_delay_secs(attempts: u32) -> u64 {
    OUTBOX_RETRY_BASE_SECS
        .checked_shl(attempts.min(6))
        .unwrap_or(OUTBOX_RETRY_MAX_SECS)
        .min(OUTBOX_RETRY_MAX_SECS)
}

/// The durable owner-side grant redelivery outbox. See the module docs.
#[derive(Debug)]
pub struct GrantRedeliveryOutbox {
    path: Option<PathBuf>,
    local_owner: Option<UserId>,
    entries: std::sync::Mutex<BTreeMap<EntryKey, PendingGrantDelivery>>,
    write_lock: tokio::sync::Mutex<()>,
    load_error: Option<String>,
    wake: tokio::sync::Notify,
    /// Shared by a worker pass from revocation check to send completion;
    /// exclusive for a local revocation (see the module docs).
    send_gate: std::sync::Arc<RwLock<()>>,
    /// The last write failed: the file may hold entries memory no longer
    /// has, so the next mutation must rewrite it.
    dirty: AtomicBool,
}

impl GrantRedeliveryOutbox {
    /// An empty in-memory outbox (tests, or no data dir).
    #[must_use]
    pub fn in_memory(local_owner: Option<UserId>) -> Self {
        Self {
            path: None,
            local_owner,
            entries: std::sync::Mutex::new(BTreeMap::new()),
            write_lock: tokio::sync::Mutex::new(()),
            load_error: None,
            wake: tokio::sync::Notify::new(),
            send_gate: std::sync::Arc::new(RwLock::new(())),
            dirty: AtomicBool::new(false),
        }
    }

    /// Load `path` (missing ⇒ empty). Entries whose deadline has passed at
    /// `now_unix` are dropped and the file is rewritten without them (a
    /// failed rewrite leaves the outbox dirty for the worker to retry).
    /// Anything else wrong — unreadable, malformed,
    /// a duplicate key, an entry that no longer verifies or is not signed
    /// by `local_owner`, or a total or per-grantee bound exceeded — yields
    /// an empty outbox that refuses writes ([`Self::load_error`]); nothing
    /// is ever silently dropped from a file that could then be rewritten.
    pub async fn load(path: PathBuf, local_owner: Option<UserId>, now_unix: u64) -> Self {
        let mut outbox = Self::in_memory(local_owner);
        outbox.path = Some(path.clone());
        let bytes = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return outbox,
            Err(e) => {
                outbox.load_error = Some(format!("read {}: {e}", path.display()));
                return outbox;
            }
        };
        let file =
            if bytes.len() >= OUTBOX_MAGIC.len() && &bytes[..OUTBOX_MAGIC.len()] == OUTBOX_MAGIC {
                let body = &bytes[OUTBOX_MAGIC.len()..];
                // Current format first; a pre-ADR-0079 file (entries with
                // no `names` field) is migrated in memory and rewritten in
                // the current format on the first successful persist.
                super::strict_decode::<OutboxFile>(body, body.len() as u64)
                    .or_else(|current_err| {
                        super::strict_decode::<OutboxFileLegacyV1>(body, body.len() as u64)
                            .map(OutboxFile::from)
                            .map_err(|_| current_err)
                    })
                    .map_err(|e| format!("decode {}: {e}", path.display()))
            } else if let Some(body) = bytes.strip_prefix(OUTBOX_MAGIC_V2.as_slice()) {
                super::strict_decode::<OutboxFileV2>(body, body.len() as u64)
                    .map_err(|e| e.to_string())
                    .and_then(OutboxFileV2::into_file)
                    .map_err(|e| format!("decode {}: {e}", path.display()))
            } else {
                Err(format!("{} missing X0GO magic", path.display()))
            };
        let file = match file {
            Ok(file) if file.entries.len() > MAX_OUTBOX_ENTRIES => Err(format!(
                "{} holds {} entries (bound {MAX_OUTBOX_ENTRIES})",
                path.display(),
                file.entries.len()
            )),
            other => other,
        };
        let file = file.and_then(|file| outbox.validate_loaded(file, now_unix, &path));
        match file {
            Ok((entries, expired)) => {
                outbox.entries = std::sync::Mutex::new(entries);
                // #1004: entries that expired while the daemon was down are
                // gone from memory; rewrite the file so they are gone from
                // disk too. Only a fully validated file reaches here, so a
                // fail-closed file is never rewritten. A failed write leaves
                // the outbox dirty and the first worker pass retries it.
                if expired > 0 {
                    let _write = outbox.write_lock.lock().await;
                    if let Err(e) = outbox.persist().await {
                        tracing::warn!(
                            "share-grant outbox: pruning expired entries not persisted: {e}"
                        );
                    }
                }
            }
            Err(e) => {
                tracing::warn!("share-grant outbox unreadable, holding no deliveries: {e}");
                outbox.load_error = Some(e);
            }
        }
        outbox
    }

    /// Check every loaded entry (see [`Self::load`]); only past-deadline
    /// entries are dropped. Returns the kept entries and how many expired.
    fn validate_loaded(
        &self,
        file: OutboxFile,
        now_unix: u64,
        path: &std::path::Path,
    ) -> Result<(BTreeMap<EntryKey, PendingGrantDelivery>, usize), String> {
        let mut entries = BTreeMap::new();
        let mut expired = 0usize;
        for entry in file.entries {
            if let Err(e) = self.queueable(&entry.grant) {
                return Err(format!("{}: {e}", path.display()));
            }
            if let Some(names) = &entry.names {
                if let Err(e) =
                    super::names::ShareGrantV2::from_parts(entry.grant.clone(), names.clone())
                        .verify()
                {
                    return Err(format!("{}: names attachment: {e}", path.display()));
                }
            }
            if let Some(link) = &entry.supersedes {
                if let Err(e) = link.verify(&entry.grant) {
                    return Err(format!("{}: supersedes link: {e}", path.display()));
                }
            }
            if entry.deadline > entry.grant.expiry {
                return Err(format!(
                    "{}: entry deadline beyond its grant's expiry",
                    path.display()
                ));
            }
            if now_unix >= entry.deadline {
                expired += 1;
                continue;
            }
            let key = key_of(&entry.grant.grant_id, &entry.recipient);
            if entries.insert(key, entry).is_some() {
                return Err(format!("{}: duplicate entry", path.display()));
            }
        }
        let mut per_grantee: std::collections::HashMap<Grantee, usize> =
            std::collections::HashMap::new();
        for entry in entries.values() {
            let n = per_grantee.entry(entry.grant.grantee).or_insert(0);
            *n += 1;
            if *n > MAX_OUTBOX_ENTRIES_PER_GRANTEE {
                return Err(format!(
                    "{}: more than {MAX_OUTBOX_ENTRIES_PER_GRANTEE} entries for one grantee",
                    path.display()
                ));
            }
        }
        if expired > 0 {
            tracing::info!(
                expired,
                "share-grant outbox: dropped expired entries on load"
            );
        }
        Ok((entries, expired))
    }

    /// Exclusive side of the send gate. Hold it while recording a local
    /// revocation and removing its entries: it waits for an in-flight pass
    /// to finish its sends and keeps a new pass from starting.
    pub async fn revocation_barrier(&self) -> tokio::sync::OwnedRwLockWriteGuard<()> {
        std::sync::Arc::clone(&self.send_gate).write_owned().await
    }

    /// Shared side of the send gate for a send made outside a worker pass
    /// (the initial `POST /grants` delivery). Hold it across the sends and
    /// release it before calling [`Self::enqueue`] (the gate is not
    /// re-entrant: a queued revocation would otherwise deadlock).
    pub async fn send_permit(&self) -> tokio::sync::OwnedRwLockReadGuard<()> {
        std::sync::Arc::clone(&self.send_gate).read_owned().await
    }

    /// Why the on-disk outbox is not in force, if it is not.
    #[must_use]
    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<EntryKey, PendingGrantDelivery>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Snapshot of every queued delivery.
    #[must_use]
    pub fn pending(&self) -> Vec<PendingGrantDelivery> {
        self.lock().values().cloned().collect()
    }

    /// Number of queued deliveries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether nothing is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Whether any delivery to `recipient` is queued.
    #[must_use]
    pub fn has_recipient(&self, recipient: &AgentId) -> bool {
        self.lock().keys().any(|(_, r)| *r == recipient.0)
    }

    /// Resolves when an entry was queued or nudged (the worker waits on it
    /// alongside its poll interval).
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.wake.notified()
    }

    fn queueable(&self, grant: &ShareGrant) -> Result<(), OutboxError> {
        if self.local_owner != Some(grant.owner) {
            return Err(OutboxError::NotQueueable(
                "only grants signed by this install's owner are redelivered".into(),
            ));
        }
        grant
            .verify()
            .map_err(|e: ShareGrantError| OutboxError::NotQueueable(e.to_string()))
    }

    /// Durably queue `grant` for `recipient`. Returns `Ok(true)` once the
    /// entry is on disk, `Ok(false)` if it was already queued.
    ///
    /// Runs under the send gate (shared) and re-checks `revocations` under
    /// it (#983 post-merge P1). Every revocation takes the gate exclusively
    /// before it becomes effective and then removes the grant's entries, so
    /// either the revocation is already visible here (refused: a revoked
    /// grant is NEVER queued) or it lands after this insert and removes it.
    /// A `DELETE /grants/:id` that completes while the `POST`'s initial DM is
    /// still pending therefore cannot be undone by the `POST` queueing the
    /// grant afterwards.
    ///
    /// # Errors
    /// Not queueable (foreign, forged or expired grant), revoked, a bound
    /// reached, or a store failure. A refused entry leaves the outbox
    /// unchanged — except a store failure AFTER the rename (issue #1101):
    /// the entry is already on disk, so it stays queued and the error says
    /// the write is not confirmed durable. `Ok` (also `Ok(false)` for an
    /// entry already queued) always means the entry is durably on disk: a
    /// duplicate of an unconfirmed entry first rewrites and syncs the
    /// outbox (#1322 review P2).
    pub async fn enqueue(
        &self,
        grant: &ShareGrant,
        recipient: AgentId,
        now_unix: u64,
        revocations: &RwLock<RevocationSet>,
    ) -> Result<bool, OutboxError> {
        let plain = super::GrantSections::default();
        self.enqueue_reporting(grant, &plain, recipient, now_unix, revocations)
            .await
            .map_err(|refusal| refusal.error)
    }

    /// [`Self::enqueue`], and on refusal also whether the entry is still
    /// queued in memory (#1322 review P3), so the caller never describes a
    /// queued entry as absent. `sections` are those of the failed
    /// delivery, so the retry resends the same bytes.
    pub(crate) async fn enqueue_reporting(
        &self,
        grant: &ShareGrant,
        sections: &super::GrantSections,
        recipient: AgentId,
        now_unix: u64,
        revocations: &RwLock<RevocationSet>,
    ) -> Result<bool, WriteRefusal<OutboxError>> {
        self.queueable(grant)?;
        if let Some(names) = &sections.names {
            super::names::ShareGrantV2::from_parts(grant.clone(), names.clone())
                .verify()
                .map_err(|e| OutboxError::NotQueueable(format!("names attachment: {e}")))?;
        }
        let deadline = grant
            .expiry
            .min(now_unix.saturating_add(OUTBOX_ENTRY_TTL_SECS));
        if now_unix == 0 || now_unix >= deadline {
            return Err(OutboxError::NotQueueable("grant has expired".into()).into());
        }
        if let Some(e) = &self.load_error {
            return Err(
                OutboxError::Store(format!("outbox not writable (unreadable file): {e}")).into(),
            );
        }
        let key = key_of(&grant.grant_id, &recipient);
        let _gate = self.send_gate.read().await;
        if revocations
            .read()
            .await
            .is_share_grant_revoked(&grant.grant_id, &grant.owner)
        {
            return Err(OutboxError::Revoked.into());
        }
        let _write = self.write_lock.lock().await;
        let duplicate = {
            let mut entries = self.lock();
            if entries.contains_key(&key) {
                true
            } else {
                entries.retain(|_, e| now_unix < e.deadline);
                let per_grantee = entries
                    .values()
                    .filter(|e| e.grant.grantee == grant.grantee)
                    .count();
                if per_grantee >= MAX_OUTBOX_ENTRIES_PER_GRANTEE {
                    return Err(OutboxError::GranteeFull.into());
                }
                if entries.len() >= MAX_OUTBOX_ENTRIES {
                    return Err(OutboxError::Full.into());
                }
                entries.insert(
                    key,
                    PendingGrantDelivery {
                        recipient,
                        grant: grant.clone(),
                        queued_at: now_unix,
                        deadline,
                        next_attempt_at: now_unix.saturating_add(retry_delay_secs(0)),
                        attempts: 0,
                        names: sections.names.clone(),
                        supersedes: sections.supersedes.clone(),
                    },
                );
                false
            }
        };
        if duplicate {
            // #1322 review P2: the entry may be one that a post-rename
            // failure kept, with no directory sync since. `dirty` is clear
            // only after a fully successful write, so a clean outbox holds
            // every entry durably. A dirty outbox is rewritten and synced
            // here, under `write_lock`, before the duplicate is reported
            // as queued. On failure the entry stays queued: it is in
            // memory and in the last renamed file.
            if self.dirty.load(Ordering::Acquire) {
                if let Err(e) = self.persist().await {
                    return Err(WriteRefusal {
                        error: OutboxError::Store(format!(
                            "already queued, but not confirmed durable: {e}"
                        )),
                        held: true,
                        refusal: None,
                    });
                }
            }
            return Ok(false);
        }
        match self.persist().await {
            Ok(()) => {}
            Err(e) if e.crossed_rename() => {
                // Issue #1101: the rename already happened — the entry IS
                // in the outbox file. Keep it (memory matches the
                // advanced disk; `persist` left the outbox dirty so the
                // next worker pass, or a retry of this enqueue, rewrites
                // and re-syncs it) and still report failure: durability
                // is unconfirmed, so `Ok(true)` ("on disk") would
                // overstate what happened.
                self.wake.notify_one();
                return Err(WriteRefusal {
                    error: OutboxError::Store(format!(
                        "applied, but durability is not confirmed (directory fsync failed): \
                         {e}; the change is in effect"
                    )),
                    held: true,
                    refusal: None,
                });
            }
            Err(e) => {
                // Roll back: an entry that is not durable must not be
                // reported as queued.
                self.lock().remove(&key);
                return Err(OutboxError::Store(format!("{e}")).into());
            }
        }
        self.wake.notify_one();
        Ok(true)
    }

    /// Drop every queued delivery of `grant_id` (the grant was revoked).
    /// Returns how many entries were removed.
    ///
    /// # Errors
    /// The outbox could not be rewritten (fatal for the caller: a revoke
    /// must not report success). The entries are gone from memory, the
    /// outbox stays dirty so a retry rewrites the file, and every worker
    /// pass re-checks revocation before sending.
    pub async fn remove_grant(&self, grant_id: &[u8; 32]) -> Result<usize, OutboxError> {
        let _write = self.write_lock.lock().await;
        let removed = {
            let mut entries = self.lock();
            let before = entries.len();
            entries.retain(|(id, _), _| id != grant_id);
            before - entries.len()
        };
        if removed > 0 || self.dirty.load(Ordering::Acquire) {
            self.persist()
                .await
                .map_err(|e| OutboxError::Store(format!("{e}")))?;
        }
        Ok(removed)
    }

    /// Make every delivery to one of `recipients` due at `now_unix` (the
    /// recipient's machine was seen again) and wake the worker. An entry
    /// that is already due is included too (#1004): it keeps its earlier
    /// schedule and still wakes the worker. Returns whether any delivery to
    /// `recipients` is queued. In memory only: the persisted schedule is
    /// merely later, which is safe.
    pub fn nudge(&self, recipients: &[AgentId], now_unix: u64) -> bool {
        let mut nudged = false;
        {
            let mut entries = self.lock();
            for entry in entries.values_mut() {
                if recipients.contains(&entry.recipient) {
                    entry.next_attempt_at = entry.next_attempt_at.min(now_unix);
                    nudged = true;
                }
            }
        }
        if nudged {
            self.wake.notify_one();
        }
        nudged
    }

    /// One worker pass at `now_unix`.
    ///
    /// Holds the send gate (shared) throughout, so a local revocation is
    /// ordered strictly before or after this pass's sends.
    ///
    /// 1. Drop entries that are revoked in `revocations` or past their
    ///    deadline — they are never sent.
    /// 2. Send at most [`OUTBOX_MAX_SENDS_PER_STEP`] due entries, oldest
    ///    schedule first, concurrently via `send(recipient, payload,
    ///    request_id)`, which must return `Ok` only on the recipient's
    ///    durable v2 ACK. `payload`/`request_id` are exactly those of the
    ///    original delivery ([`super::grant_delivery_request`]).
    /// 3. Drop ACKed and refused entries; reschedule the rest on bounded
    ///    backoff.
    ///
    /// A zero clock (failed read) does nothing: deadlines cannot be judged.
    pub async fn step<F, Fut, E>(
        &self,
        now_unix: u64,
        revocations: &RwLock<RevocationSet>,
        send: F,
    ) -> OutboxStepReport
    where
        F: Fn(AgentId, Vec<u8>, [u8; 16]) -> Fut,
        Fut: Future<Output = Result<(), E>>,
        E: Into<GrantSendError>,
    {
        let mut report = OutboxStepReport::default();
        if now_unix == 0 {
            return report;
        }
        let _gate = self.send_gate.read().await;
        // 0. A previous write failed and nothing has rewritten the file
        //    since: retry it now, even if the outbox is otherwise idle, so a
        //    stale entry does not linger on disk (#983 post-merge P2).
        if self.dirty.load(Ordering::Acquire) {
            let _write = self.write_lock.lock().await;
            if self.dirty.load(Ordering::Acquire) {
                if let Err(e) = self.persist().await {
                    tracing::warn!("share-grant outbox: dirty rewrite failed again: {e}");
                }
            }
        }
        // 1. One snapshot, judged once against the revocation set: the same
        //    snapshot supplies both the dead entries and the due ones, so no
        //    entry is ever sent without having been checked.
        let snapshot = self.pending();
        let (dead, live): (Vec<PendingGrantDelivery>, Vec<PendingGrantDelivery>) = {
            let revoked = revocations.read().await;
            snapshot.into_iter().partition(|e| {
                now_unix >= e.deadline
                    || revoked.is_share_grant_revoked(&e.grant.grant_id, &e.grant.owner)
            })
        };
        let dead: Vec<EntryKey> = dead
            .iter()
            .map(|e| key_of(&e.grant.grant_id, &e.recipient))
            .collect();
        if !dead.is_empty() {
            let _write = self.write_lock.lock().await;
            {
                let mut entries = self.lock();
                for key in &dead {
                    if entries.remove(key).is_some() {
                        report.dropped += 1;
                    }
                }
            }
            if let Err(e) = self.persist().await {
                tracing::warn!("share-grant outbox: dropping dead entries not persisted: {e}");
            }
        }
        // 2. Pick due entries from that SAME checked snapshot, and re-check
        //    each one against the revocation set right before sending
        //    (#983 post-merge P1; the gate keeps local and gossiped
        //    revocations out for the rest of this pass).
        if revocations.read().await.revocation_resync_required() {
            return report;
        }
        let mut due: Vec<PendingGrantDelivery> = live
            .into_iter()
            .filter(|e| e.next_attempt_at <= now_unix)
            .collect();
        due.sort_by_key(|e| (e.next_attempt_at, e.queued_at));
        due.truncate(OUTBOX_MAX_SENDS_PER_STEP);
        {
            let revoked = revocations.read().await;
            due.retain(|e| !revoked.is_share_grant_revoked(&e.grant.grant_id, &e.grant.owner));
        }
        if due.is_empty() {
            return report;
        }
        let sends = due.into_iter().map(|entry| {
            let request = super::GrantSections {
                names: entry.names.clone(),
                supersedes: entry.supersedes.clone(),
            }
            .request(&entry.grant);
            let fut =
                request.map(|(payload, request_id)| send(entry.recipient, payload, request_id));
            async move {
                let outcome = match fut {
                    Ok(fut) => bounded_send(fut).await,
                    Err(e) => Err(GrantSendError::Failed(e.to_string())),
                };
                (entry, outcome)
            }
        });
        let results = futures::future::join_all(sends).await;
        // 3. Settle.
        let _write = self.write_lock.lock().await;
        {
            let mut entries = self.lock();
            for (entry, outcome) in results {
                let key = key_of(&entry.grant.grant_id, &entry.recipient);
                match outcome {
                    Ok(()) => {
                        report.delivered += 1;
                        entries.remove(&key);
                        tracing::info!(
                            grant = %entry.grant.id_hex(),
                            recipient = %hex::encode(entry.recipient.as_bytes()),
                            "queued share grant delivered (durable ACK)"
                        );
                    }
                    Err(GrantSendError::Refused(refusal)) => {
                        entries.remove(&key);
                        tracing::warn!(
                            grant = %entry.grant.id_hex(),
                            recipient = %hex::encode(entry.recipient.as_bytes()),
                            %refusal,
                            "queued share grant refused by its recipient; not retried"
                        );
                        report.refused.push(super::RefusedGrantDelivery {
                            grant_id: entry.grant.grant_id,
                            recipient: entry.recipient,
                            refusal,
                        });
                    }
                    Err(GrantSendError::Failed(reason)) => {
                        report.failed += 1;
                        // Removed meanwhile (revoked) ⇒ stays removed.
                        if let Some(held) = entries.get_mut(&key) {
                            held.attempts = held.attempts.saturating_add(1);
                            held.next_attempt_at =
                                now_unix.saturating_add(retry_delay_secs(held.attempts));
                        }
                        tracing::debug!(
                            grant = %entry.grant.id_hex(),
                            recipient = %hex::encode(entry.recipient.as_bytes()),
                            %reason,
                            "queued share grant delivery failed; rescheduled"
                        );
                    }
                }
            }
        }
        if let Err(e) = self.persist().await {
            tracing::warn!("share-grant outbox: settled attempts not persisted: {e}");
        }
        report
    }

    /// Write the outbox atomically (mode 0600). Callers hold `write_lock`.
    /// The error says which half of the durable write failed (issue
    /// #1101): `BeforeRename` leaves the old file in place (callers may
    /// roll back), `AfterRename` means the new file is already there
    /// (callers keep the mutation and fail-stop).
    async fn persist(&self) -> Result<(), crate::storage::DurableWriteError> {
        let result = self.write_file().await;
        self.dirty.store(result.is_err(), Ordering::Release);
        result
    }

    async fn write_file(&self) -> Result<(), crate::storage::DurableWriteError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(e) = &self.load_error {
            return Err(crate::storage::DurableWriteError::BeforeRename(
                std::io::Error::other(format!("outbox not writable (unreadable file): {e}")),
            ));
        }
        let entries = self.pending();
        let links: Vec<_> = (0u32..)
            .zip(&entries)
            .filter_map(|(index, e)| Some((index, e.supersedes.clone()?)))
            .collect();
        let (magic, encoded) = if links.is_empty() {
            (OUTBOX_MAGIC, bincode::serialize(&OutboxFile { entries }))
        } else {
            let file = OutboxFileV2 { entries, links };
            (OUTBOX_MAGIC_V2, bincode::serialize(&file))
        };
        let body = encoded.map_err(|e| {
            crate::storage::DurableWriteError::BeforeRename(std::io::Error::other(format!(
                "encode: {e}"
            )))
        })?;
        let bytes = [magic.as_slice(), &body].concat();
        crate::storage::write_private_bytes_durable_typed(path, bytes)
            .await
            .map_err(|e| e.with_path(path))
    }
}

/// Run one grant send under [`GRANT_SEND_DEADLINE`]; a timeout is a failed
/// send.
pub(crate) async fn bounded_send<Fut, E>(send: Fut) -> Result<(), GrantSendError>
where
    Fut: Future<Output = Result<(), E>>,
    E: Into<GrantSendError>,
{
    match tokio::time::timeout(GRANT_SEND_DEADLINE, send).await {
        Ok(outcome) => outcome.map_err(Into::into),
        Err(_) => Err(GrantSendError::Failed(format!(
            "grant send timed out after {}s",
            GRANT_SEND_DEADLINE.as_secs()
        ))),
    }
}
