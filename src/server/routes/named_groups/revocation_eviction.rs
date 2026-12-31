//! ADR 0110 (slice S4 of ADR 0088): the daemon side of revocation
//! eviction, designated first.
//!
//! The pure model (rows, phases, typed waits, designation, timing, file
//! codecs) lives in [`x0x::groups::eviction`]. This module owns:
//!
//! - §1 intake: it drains the queue that the revocation choke point in
//!   `lib.rs` feeds after `verify_and_insert` returns `Ok(true)` (and the
//!   startup load), and it scans the loaded rosters for self-leave and
//!   certificate-expiry triggers. Each trigger becomes an obligation keyed
//!   by (stable group ID, target agent ID).
//! - §2: designation, ranked fallback and the typed waits, and the queue
//!   for a non-designated manual remove, ban or seal before its fallback
//!   time ([`s4_manual_request_gate`]).
//! - §3: the commit through the existing signed removal path, with the
//!   `.evjournal` prepare barrier before it and the `.evs` sidecar barrier
//!   after it, and restart resume.
//! - §5: the `revocation-evictions.evs` sidecar and the per-group
//!   `.evjournal` journals, with the ADR 0108 §5a quarantine and rebuild.
//! - Completion: a row completes only when the verified roster and crypto
//!   state exclude the target, and the saved event of a committed
//!   exclusion reached every eligible survivor (`removal_delivery`).
//!
//! The revocation-set lock is always released before this module takes a
//! group or persistence lock (§1). The S4 state lock is never held across
//! a call into a route handler.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use tokio::time::Instant;

use crate as x0x;
use crate::server::state::AppState;
use x0x::groups::crypto_exclusion as ce;
use x0x::groups::eviction::{
    self as s4, CommitPermission, EvJournal, EvJournalV1, EvJournalV2, EvictionKey,
    EvictionTrigger, EvsBodyV1, IntakeOutcome, ObligationRow, ObligationStore, Phase, QueuedBanV1,
    RowAction, RowBudget, RowContext, S4Timing, SidecarDecodeError, SidecarState, TerminationCause,
    VerifiedAgentRevocation, WaitingCause, WaitingState,
};
use x0x::groups::{GroupInfo, GroupMemberState, GroupRole};

pub(super) mod crypto_exclusion;
pub(super) mod displaced_certs;
mod frame_stash;
mod handoff_log;
mod mandate_store;
pub(super) mod owner_recovery;
pub(super) mod rebind;
mod removal_delivery;
pub(super) mod removal_journal;

pub(super) use removal_delivery::{record_committed_removal, removal_blob_serve_admitted};

/// The worker's idle re-check interval. Budgets and expiry checks run at
/// least this often; intake wakes the worker at once.
const S4_WORKER_TICK: Duration = Duration::from_secs(1);

/// After a failed commit attempt the worker retries no sooner than this.
const S4_COMMIT_RETRY: Duration = Duration::from_secs(5);

/// Retry interval of a queued ban held by `waiting_for_receiver_upgrade`:
/// the roster-only ban of a leafless target waits for every other Active
/// member's advert to carry `roster_only_ban_v1` (#1540).
const S4_RECEIVER_UPGRADE_BAN_RETRY: Duration = Duration::from_secs(60);

/// A manual request that §2 queued instead of rekeying early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::server) enum ManualRequestKind {
    /// `DELETE /groups/:id/members/:agent_id`.
    Remove,
    /// `POST /groups/:id/ban/:agent_id`.
    Ban,
    /// `POST /groups/:id/state/seal` that would evict the target.
    Seal,
}

impl ManualRequestKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Remove => "remove",
            Self::Ban => "ban",
            Self::Seal => "seal",
        }
    }
}

#[derive(Debug, Clone)]
struct QueuedManual {
    kind: ManualRequestKind,
    queued_at_unix_ms: u64,
}

/// The ADR 0108 §5a state of the `.evs` file, with its detail.
#[derive(Debug, Clone)]
struct SidecarStatus {
    state: SidecarState,
    /// `cause` for `sidecar_unavailable`, `version` for
    /// `sidecar_newer_format`, `step` for `sidecar_quarantine_failed`.
    detail: Option<String>,
}

impl Default for SidecarStatus {
    fn default() -> Self {
        Self {
            state: SidecarState::Ok,
            detail: None,
        }
    }
}

/// The last evaluation of an open row.
#[derive(Debug, Clone)]
struct StoredEvaluation {
    permission: Option<CommitPermission>,
    /// The cause this pass derived for the row, before the last refused
    /// attempt's cause is shown on it. A seal decision reads this one: an
    /// attempt's cause is a record of the past, and the seal re-checks the
    /// head live (#1508 review P1).
    cause: Option<WaitingCause>,
    action: RowAction,
    stable_group_key: String,
}

/// S4 runtime state held on [`AppState`].
pub(in crate::server) struct S4Runtime {
    /// The timing values (the measured defaults, see [`S4Timing`]).
    pub(in crate::server) timing: S4Timing,
    /// Random per-process boot identity (§2, §5).
    boot_id: [u8; 16],
    /// When this process started counting (restart sync wait, §2).
    boot_instant: Instant,
    inner: tokio::sync::Mutex<S4Inner>,
    /// ADR 0108 §5a writer lock for `revocation-evictions.evs`.
    evs_writer: tokio::sync::Mutex<()>,
    /// #1597 item 5c: the daemon has not read the `.evs` and `.evh` files
    /// of this boot yet. No writer replaces either file while this is set,
    /// so a change made before the load (a gossip receipt, an early API
    /// call) can never overwrite the obligations of the previous boot.
    /// [`S4Runtime::awaiting_startup_load`] sets it; the startup load
    /// clears it.
    awaiting_load: std::sync::atomic::AtomicBool,
    /// Test builds: whether `api.port` already existed when the last S4
    /// load began (#1597 item 5c ordering test).
    #[cfg(test)]
    port_published_at_load: std::sync::atomic::AtomicBool,
}

#[derive(Default)]
struct S4Inner {
    store: ObligationStore,
    /// In-boot monotonic budgets, keyed like the rows.
    budgets: HashMap<EvictionKey, RowBudget>,
    /// The revocation-set generation at the last full reconciliation.
    reconciled_generation: Option<u64>,
    /// [`revocation_seats`] at the last full reconciliation.
    reconciled_seats: Option<[u8; 32]>,
    /// The `.evs` file was read (or found absent) at startup.
    loaded: bool,
    sidecar: SidecarStatus,
    /// `rebuilt_from` of the current `.evs` (ADR 0108 §5a).
    rebuilt_from: Vec<[u8; 16]>,
    /// A rebuild is running: rows show `rebuilding_obligation_store`.
    rebuilding: bool,
    /// The last load ran inside an ADR 0094 trial, read-only (§5). The
    /// worker repeats it after host commit.
    trial_load: bool,
    /// The `.evs` file exists on disk.
    file_exists: bool,
    /// The store changed since the last snapshot a writer took. A writer
    /// clears it when it takes its snapshot, under this lock, and sets it
    /// again when its write fails, so a change made while the write is in
    /// flight is never cleared by that write.
    dirty: bool,
    /// Change counter for [`Self::not_durable`]: each material change of a
    /// row takes the next value.
    change_seq: u64,
    /// Rows whose latest material change is not durable yet, with the
    /// change counter of that change. A successful write retires only the
    /// changes its snapshot covered.
    not_durable: BTreeMap<EvictionKey, u64>,
    /// §2: per stable group ID, the current head catch-up round.
    head_rounds: HashMap<String, HeadRound>,
    /// #1581 (`s4_restart_stale_head`; David's rulings of 29 Oct 2026
    /// 00:15/00:40 GMT): the groups that had an unsealed (pending or
    /// prepared) row in the `.evs` this boot loaded, until a holder
    /// confirms a head of the group. For
    /// such a group the bounded restart sync wait does not end discovery
    /// while a holder exists: a node that restarted with pending work on
    /// a head loaded from disk seals nothing until a holder confirms it.
    restart_unconfirmed: BTreeSet<String>,
    /// §2: the last ask of each peer in the current round.
    head_round_asks: HeadRoundAsks,
    /// #1660 (Engineer ruling, 29 Oct 17:12 GMT): how many head asks
    /// this node has sent to each seat of each group. A delivery row's
    /// share record keeps the count at its seal; a report closes a GSS
    /// seat only after the count moved past that, so only answers that
    /// could answer an ask sent after the seal close the seat.
    head_ask_seq: HashMap<(String, [u8; 32]), u64>,
    /// #1660 (Engineer ruling, 30 Oct 05:10 GMT): the seat's share-seal
    /// generation. It advances only when a seal creates the seat's share
    /// record or changes its key (`crypto_exclusion::note_share_went_to`
    /// moves it). An ask task reads it before its request leaves and
    /// again at completion, so a completion whose send was in flight
    /// across such a seal never credits the count. The generation is
    /// monotonic for the daemon's life — the worker pass never drops it,
    /// so a group that leaves the open set and returns never reuses a
    /// value an in-flight ask still holds.
    share_seal_seq: HashMap<(String, [u8; 32]), u64>,
    /// §2: accepted `202 queued` manual bans, persisted in the `.evs` v2
    /// extension until the ban is applied.
    queued_bans: BTreeMap<EvictionKey, u64>,
    /// The earliest next attempt to apply a queued ban.
    ban_next_attempt: HashMap<EvictionKey, Instant>,
    /// §2: manual requests queued while this node waits for its rank.
    queued_manual: HashMap<EvictionKey, Vec<QueuedManual>>,
    /// The earliest next commit attempt per row.
    next_attempt: HashMap<EvictionKey, Instant>,
    /// A typed wait set by the last commit attempt (for example a missing
    /// KeyPackage); cleared when the evaluation changes.
    attempt_wait: HashMap<EvictionKey, WaitingState>,
    /// The last evaluation per open row.
    evaluations: HashMap<EvictionKey, StoredEvaluation>,
    /// §4: rows whose first hand-off dispatch is due.
    pending_dispatch: BTreeSet<EvictionKey>,
    /// §4: admins whose current verified advert lacks
    /// `eviction_handoff_v1`, per row (unsupported attempts).
    unsupported_handoff: HashMap<EvictionKey, BTreeSet<[u8; 32]>>,
    /// §4: crypto-only exclusion holds, deliveries, catch-up frames and
    /// restart fork evidence.
    ce: crypto_exclusion::CeState,
    /// §4b(1): owner-recovery mandates, held mandates and commit deliveries.
    orc: owner_recovery::OrcState,
    /// §3: committed seated-target removals whose saved event is still
    /// being delivered to the survivors.
    removals: HashMap<EvictionKey, removal_delivery::RemovalDelivery>,
    /// §4a, §4b(2): certificate rebind deliveries, renewals and waits.
    rebind: rebind::RebindState,
    /// §1a: verified expiry hand-offs kept until this node selects the
    /// same certificate and its clock passes the raw `not_after`.
    expiry_handoffs: BTreeMap<EvictionKey, ExpiryHandoff>,
    /// [`Self::expiry_handoffs`] changed since the last `.evh` write.
    expiry_handoffs_dirty: bool,
    /// The `.evh` file has a newer layout: it is never rewritten.
    expiry_handoffs_newer_file: bool,
}

/// A kept §1a expiry hand-off.
#[derive(Debug, Clone)]
struct ExpiryHandoff {
    /// The committed digest that the hand-off names.
    certificate_digest: String,
    /// When this node received it.
    received_unix_ms: u64,
}

impl S4Inner {
    /// Record a material change of `key` that is not durable yet.
    fn mark_not_durable(&mut self, key: &EvictionKey) {
        self.change_seq = self.change_seq.saturating_add(1);
        self.not_durable.insert(key.clone(), self.change_seq);
        self.dirty = true;
    }
}

impl Default for S4Runtime {
    fn default() -> Self {
        Self::new(S4Timing::default())
    }
}

impl S4Runtime {
    /// A runtime with the given timing values.
    pub(in crate::server) fn new(timing: S4Timing) -> Self {
        let mut boot_id = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut boot_id);
        Self {
            timing,
            boot_id,
            boot_instant: Instant::now(),
            inner: tokio::sync::Mutex::new(S4Inner::default()),
            evs_writer: tokio::sync::Mutex::new(()),
            awaiting_load: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            port_published_at_load: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The daemon runtime: no `.evs` or `.evh` write until
    /// [`load_revocation_eviction_store`] has read both files (#1597 item
    /// 5c). [`Self::new`] and [`Default`] start with nothing to read.
    pub(in crate::server) fn awaiting_startup_load() -> Self {
        let runtime = Self::default();
        runtime
            .awaiting_load
            .store(true, std::sync::atomic::Ordering::SeqCst);
        runtime
    }

    /// The startup load of this boot has not run yet.
    fn load_pending(&self) -> bool {
        self.awaiting_load.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// §2 restart rule, the minimum part only: the bounded restart sync
    /// wait from process start has elapsed (D73).
    ///
    /// This is necessary, not sufficient. ADR 0110 §2 says timeout alone
    /// must not authorize a seal: [`group_head_synced`] adds a completed
    /// current catch-up round for the group and no unresolved higher-head
    /// evidence. Every S4 seal decision uses that per-group check.
    ///
    /// The wait applies on every process start, including a first boot with
    /// no saved `.evs`. ADR 0110 §2 (L191) requires a current catch-up round
    /// before **every** seal, not only after a restart; L192 only adds that
    /// a saved, expired budget does not waive it. A missing `.evs` does not
    /// prove the local head is current: a node upgraded from a pre-S4
    /// binary loads its saved groups with no `.evs`. Harness arms that
    /// trigger within the wait therefore measure H from the wait's end.
    fn restart_wait_elapsed(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.boot_instant) >= self.timing.restart_sync_wait
    }
}

// ─── §2 head catch-up round ───────────────────────────────────────────────

/// Most peers one worker pass asks for a catch-up page, per group. The
/// pass runs every [`S4_WORKER_TICK`], so a round reaches more peers on
/// later passes.
const HEAD_ROUND_PEERS_PER_PASS: usize = 3;

/// A holder that has not answered this round is asked again after this
/// long (ADR 0110 §2: "failure to progress with an available holder is a
/// defect"). One lost request or answer must not hold a seal for the whole
/// restart sync wait: a designated admin that observes late has only the
/// rest of W before the ranked fallback may sign.
const HEAD_ROUND_REASK: Duration = Duration::from_secs(2);

/// §2: one head catch-up round of one group.
///
/// A round confirms one local head. It completes when an authenticated
/// holder answers a catch-up page, after that page is applied, with
/// exactly the local head (any holder; no quorum). If no holder answers,
/// the bounded restart sync wait from the round start ends discovery
/// (D73), except for a group whose open row this boot loaded from the
/// previous boot's `.evs`: there, while any holder exists, only a
/// holder's confirmation syncs, also past the wait (#1581,
/// `S4Inner::restart_unconfirmed`). A holder that reports a different head is unresolved head
/// evidence: the round cannot complete, and it restarts (asks again) after
/// the wait. A new local head starts a new round.
///
/// A retry or a new round never erases unresolved evidence (§2: "no known
/// higher/conflicting head ... may remain unresolved"). The evidence of a
/// holder clears only when that holder itself reports a head on the local
/// chain or a revision below the retained window
/// ([`HeadReport::BelowRetainedWindow`], #1597 item 5b), or when it is no
/// longer a holder. A new local head does not clear it either: the round
/// keeps only the holder, not the head it reported, so the new round asks
/// that holder again and classifies its new answer against the new local
/// chain.
#[derive(Debug, Clone)]
struct HeadRound {
    /// The local head this round confirms.
    head: String,
    started: Instant,
    /// Peers this round asked.
    asked: BTreeSet<[u8; 32]>,
    /// A verified holder reported `head` after its page was applied.
    confirmed: bool,
    /// Verified holders whose last report named a head this node does not
    /// have. Carried into each later round until resolved.
    conflicting: BTreeSet<[u8; 32]>,
}

impl HeadRound {
    fn new(head: &str, now: Instant) -> Self {
        Self {
            head: head.to_string(),
            started: now,
            asked: BTreeSet::new(),
            confirmed: false,
            conflicting: BTreeSet::new(),
        }
    }

    /// Start the next round for `head`: ask every holder again (the new
    /// start resets the [`RoundAsks`]), and keep the unresolved evidence
    /// of this round.
    fn restart(&mut self, head: &str, now: Instant) {
        let conflicting = std::mem::take(&mut self.conflicting);
        *self = Self {
            conflicting,
            ..Self::new(head, now)
        };
    }

    /// The §2 seal condition for this round. `holders` is the number of
    /// other members that could hold a later head; `unresolved` is the
    /// higher-head evidence from [`unresolved_head_evidence`].
    /// `wait_ends_discovery` is false for a group in
    /// `S4Inner::restart_unconfirmed` (#1581): then the elapsed wait
    /// alone never syncs while a holder exists.
    #[allow(clippy::too_many_arguments)]
    fn synced(
        &self,
        current_head: &str,
        holders: usize,
        unresolved: bool,
        restart_wait_elapsed: bool,
        wait_ends_discovery: bool,
        now: Instant,
        wait: Duration,
    ) -> bool {
        restart_wait_elapsed
            && !unresolved
            && self.head == current_head
            && self.conflicting.is_empty()
            && (self.confirmed
                || holders == 0
                || (wait_ends_discovery && now.saturating_duration_since(self.started) >= wait))
    }
}

/// Keep the round of one group current and return the peers to ask now.
/// A new local head starts a new round; a round that met a conflicting
/// report asks every holder again once the wait has passed. Both keep the
/// unresolved evidence ([`HeadRound::restart`]). Evidence of a peer that
/// is no longer a holder (it left, or it is now an open target) is
/// dropped: [`HeadRound::synced`] does not count that peer either.
fn refresh_head_round(
    rounds: &mut HashMap<String, HeadRound>,
    asks: &mut HeadRoundAsks,
    stable_group_id: &str,
    current_head: &str,
    holders: &[[u8; 32]],
    now: Instant,
    wait: Duration,
) -> Vec<[u8; 32]> {
    let round = rounds
        .entry(stable_group_id.to_string())
        .or_insert_with(|| HeadRound::new(current_head, now));
    round.conflicting.retain(|peer| holders.contains(peer));
    if round.head != current_head
        || (!round.conflicting.is_empty() && now.saturating_duration_since(round.started) >= wait)
    {
        round.restart(current_head, now);
    }
    if round.confirmed && round.conflicting.is_empty() {
        return Vec::new();
    }
    let round_asks = round_asks(asks, stable_group_id, round.started);
    // A peer that reported a head in this round is answered; a confirmed
    // round with no unresolved evidence returned above. A silent peer is
    // asked again after [`HEAD_ROUND_REASK`].
    let ask: Vec<[u8; 32]> = holders
        .iter()
        .filter(|peer| {
            !round_asks.answered.contains(*peer)
                && round_asks
                    .last_ask
                    .get(*peer)
                    .is_none_or(|at| now.saturating_duration_since(*at) >= HEAD_ROUND_REASK)
        })
        .take(HEAD_ROUND_PEERS_PER_PASS)
        .copied()
        .collect();
    round.asked.extend(ask.iter().copied());
    round_asks
        .last_ask
        .extend(ask.iter().map(|peer| (*peer, now)));
    ask
}

/// The ask bookkeeping of one round. It belongs to the round that started
/// at `started` only: a new round (a retry or a new local head) starts
/// with none, so it asks every holder again.
#[derive(Debug)]
struct RoundAsks {
    started: Instant,
    /// The last ask time of each peer in this round.
    last_ask: BTreeMap<[u8; 32], Instant>,
    /// Peers that answered this round; they are not asked again in it.
    /// This is separate from [`HeadRound::conflicting`], which a new
    /// round keeps.
    answered: BTreeSet<[u8; 32]>,
}

/// Per stable group ID: the asks of the group's current round.
type HeadRoundAsks = HashMap<String, RoundAsks>;

/// The asks of the round of `stable_group_id` that started at `started`.
fn round_asks<'a>(
    asks: &'a mut HeadRoundAsks,
    stable_group_id: &str,
    started: Instant,
) -> &'a mut RoundAsks {
    let fresh = || RoundAsks {
        started,
        last_ask: BTreeMap::new(),
        answered: BTreeSet::new(),
    };
    let entry = asks
        .entry(stable_group_id.to_string())
        .or_insert_with(fresh);
    if entry.started != started {
        *entry = fresh();
    }
    entry
}

/// How a holder's reported head relates to the local verified chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadReport {
    /// The local head itself, or a head on the local verified chain
    /// before it (the holder is behind, for example a survivor that has
    /// not yet received this node's own exclusion). The holder holds
    /// nothing this node lacks.
    OnLocalChain,
    /// #1597 item 5b (David's ruling, 7 Nov 2026 03:46 GMT, an approved
    /// change to ADR 0110 §2): a head this node cannot link, at a
    /// revision the holder reports (`responder_state_revision`) below the
    /// retained window ([`retained_window_floor`]). The holder is far
    /// behind. Its head is not conflicting-head evidence: the report adds
    /// none and clears the holder's earlier evidence. The revision is
    /// only the holder's claim, so the report does not confirm the round
    /// and is no §3 survivor convergence evidence. A sibling fork that
    /// split below the window is not detected this way; the ruling
    /// accepts that.
    BelowRetainedWindow,
    /// A head this node does not have: a later head, or a sibling. This
    /// is unresolved higher-head evidence (§2). A head this node cannot
    /// link with no reported revision (an old peer) stays here too.
    Unknown,
}

/// The lowest revision for which the local verified chain knows the head
/// hash: the parent of the oldest retained commit, or the current head
/// when the commit log is empty (capped at
/// [`x0x::groups::COMMIT_LOG_CAP`], or cleared). A report at this
/// revision or above, with a hash this node cannot link, is a later
/// head, a sibling or a revision in a gap of the log, and stays
/// [`HeadReport::Unknown`].
fn retained_window_floor(info: &GroupInfo) -> u64 {
    info.commit_log
        .iter()
        .map(|retained| {
            if retained.commit.prev_state_hash.is_some() {
                retained.commit.revision.saturating_sub(1)
            } else {
                retained.commit.revision
            }
        })
        .fold(info.state_revision, u64::min)
}

/// Classify `reported` against the local verified chain: the current head
/// and every head the retained commit log links (each commit's own hash
/// and its parent). A head older than the retained log cannot be proved
/// an ancestor. It is [`HeadReport::BelowRetainedWindow`] when the holder
/// reports a revision below [`retained_window_floor`], and otherwise
/// stays [`HeadReport::Unknown`] (ADR 0110 §2 as changed by David's
/// ruling of 7 Nov 2026).
fn classify_head_report(
    info: &GroupInfo,
    reported: &str,
    reported_revision: Option<u64>,
) -> HeadReport {
    let on_chain = reported == info.state_hash
        || info.commit_log.iter().any(|retained| {
            retained.commit.state_hash == reported
                || retained.commit.prev_state_hash.as_deref() == Some(reported)
        });
    if on_chain {
        HeadReport::OnLocalChain
    } else if reported_revision.is_some_and(|revision| revision < retained_window_floor(info)) {
        HeadReport::BelowRetainedWindow
    } else {
        HeadReport::Unknown
    }
}

/// The heads a responder that reports `reported` holds (§3 survivor
/// convergence): the reported head and its ancestors on the local
/// retained chain. A head off the local chain counts only for itself.
fn installed_heads(info: &GroupInfo, reported: &str) -> BTreeSet<String> {
    let mut heads = BTreeSet::from([reported.to_string()]);
    let mut at = reported;
    while let Some(prev) = info
        .commit_log
        .iter()
        .find(|retained| retained.commit.state_hash == at)
        .and_then(|retained| retained.commit.prev_state_hash.as_deref())
    {
        if !heads.insert(prev.to_string()) {
            break;
        }
        at = prev;
    }
    heads
}

/// Record one verified, applied, non-truncated catch-up page answer. A
/// holder at the local head or behind it on the local chain completes the
/// round: it answered and holds no later head. A holder at a head this
/// node does not have blocks the seal (the stale-replica protection).
/// Only a report about a later or sibling head is evidence; a survivor
/// that is behind must not block the delivery that brings it forward,
/// also when it is behind the retained commit log
/// ([`HeadReport::BelowRetainedWindow`], #1597 item 5b). A
/// report for a new local head starts the new round first, and keeps the
/// unresolved evidence ([`HeadRound::restart`]).
fn note_head_report(
    rounds: &mut HashMap<String, HeadRound>,
    asks: &mut HeadRoundAsks,
    stable_group_id: &str,
    current_head: &str,
    sender: [u8; 32],
    report: HeadReport,
    now: Instant,
) {
    let round = rounds
        .entry(stable_group_id.to_string())
        .or_insert_with(|| HeadRound::new(current_head, now));
    if round.head != current_head {
        round.restart(current_head, now);
    }
    round_asks(asks, stable_group_id, round.started)
        .answered
        .insert(sender);
    match report {
        HeadReport::OnLocalChain => {
            round.confirmed = true;
            round.conflicting.remove(&sender);
        }
        // #1597 item 5b: the holder's last report is far behind, so it no
        // longer holds a head this node lacks and its evidence clears. A
        // revision the holder only claims proves no head of the local
        // chain, so it does not confirm the round: with no proven holder
        // the bounded wait ends discovery (D73).
        HeadReport::BelowRetainedWindow => {
            round.conflicting.remove(&sender);
        }
        HeadReport::Unknown => {
            round.conflicting.insert(sender);
        }
    }
}

/// #1578 rc4 (Engineer ruling, 28 Oct 09:35 GMT; Codex P1, both PRs):
/// the catch-up answer of a keyless holder carries no
/// `responder_state_hash`. Only a sender that passed
/// [`hashless_answer_is_a_keyless_disclaimer`] reaches this: for every
/// other sender the caller keeps main's behavior and never calls. The
/// holder answered, so the re-ask loop stops counting it. It erases no
/// evidence. Becoming keyless does not invalidate the head the holder
/// reported, and its exclusion frames travel separately, so the
/// conflicting report persists until the holder itself reports a head
/// on the local chain — possible again once its seat is keyed (the
/// documented leave-and-re-join recovery, or the #1663 key
/// republication, David's 02:25 GMT ruling) — or it is no longer a
/// holder (ADR 0110 §2, the rule applied to head-sync retries on 22
/// Oct). Until then removals, bans and seals wait at
/// `waiting_for_head_sync`: expiry alone cannot authorize a known stale
/// seal.
fn note_head_disclaimed(
    rounds: &mut HashMap<String, HeadRound>,
    asks: &mut HeadRoundAsks,
    stable_group_id: &str,
    current_head: &str,
    sender: [u8; 32],
    now: Instant,
) {
    let Some(round) = rounds.get_mut(stable_group_id) else {
        return;
    };
    if round.head != current_head {
        round.restart(current_head, now);
    }
    round_asks(asks, stable_group_id, round.started)
        .answered
        .insert(sender);
}

/// #1657 (ADR 0110 §3; David's approval, 28 Oct 02:08 GMT): a peer's
/// typed refusal named this device's machine or binding revocation. The
/// peer answered, so the 2 s re-ask loop stops counting it — exactly
/// like the keyless disclaimer, it confirms no head and clears no
/// evidence, because a refusal proves nothing about any head. Only a
/// round that exists is touched (only groups with S4 work keep one).
fn note_head_refused(
    rounds: &mut HashMap<String, HeadRound>,
    asks: &mut HeadRoundAsks,
    stable_group_id: &str,
    sender: [u8; 32],
) {
    let Some(round) = rounds.get_mut(stable_group_id) else {
        return;
    };
    round_asks(asks, stable_group_id, round.started)
        .answered
        .insert(sender);
}

/// The asker-side entry point for a received #1657 typed refusal: mark
/// the refusing peer answered for its group's current head round, iff
/// this node asked that peer this round (review round 1,
/// forged-refusal hardening). Returns whether the refusal was honored.
/// See [`note_head_refused`].
pub(in crate::server) async fn note_catchup_refused_peer(
    state: &AppState,
    group_ids: &[String],
    sender: [u8; 32],
) -> bool {
    let stable = {
        let groups = state.named_groups.read().await;
        group_ids.iter().find_map(|id| {
            crate::server::resolve_group_entry_locked(&groups, id)
                .map(|(_, info)| info.stable_group_id().to_string())
        })
    };
    let Some(stable) = stable else {
        return false;
    };
    let mut inner = state.revocation_evictions.inner.lock().await;
    let Some(round) = inner.head_rounds.get(&stable) else {
        return false;
    };
    // Only a peer this node asked this round may answer it: an
    // unsolicited refusal — a peer this node never asked — changes
    // nothing, so no verified peer can stop a re-ask, warn, or note a
    // revocation it was not asked about.
    let asked = inner
        .head_round_asks
        .get(&stable)
        .is_some_and(|asks| asks.started == round.started && asks.last_ask.contains_key(&sender));
    if !asked {
        return false;
    }
    let state_inner = &mut *inner;
    note_head_refused(
        &mut state_inner.head_rounds,
        &mut state_inner.head_round_asks,
        &stable,
        sender,
    );
    true
}

/// #1578 rc10 (Engineer ruling (2), 28 Oct 23:34 GMT; Claude blocking
/// at 2e3d2f5): whether a catch-up answer that carries no
/// `responder_state_hash` comes from a keyless survivor — an
/// `MlsEncrypted`-group member on the GSS plane whose Active seat in
/// this node's roster view carries no KEM public key (David's ruling,
/// 28 Oct 02:09 GMT; the sender-side claim is
/// [`crypto_exclusion::own_seat_cannot_take_a_share`] with
/// `super::gss_share_hold::reported_head`). Only such a sender's hash-less
/// answer counts as answered; every other one — an old peer that never
/// served the field, a keyed seat, a joiner whose `MemberJoined`
/// published its KEM key, a member of another plane, a sender this
/// roster does not seat — is exactly main's reply: ignored, so the ask
/// cadence still counts the sender and asks it again. The seat's KEM
/// key is local data, not in the roster root, so this node's view of
/// the sender's seat can differ from the sender's own; a divergence
/// changes only the ask cadence: a view that lacks a key the sender
/// holds counts that sender's hash-less reply as answered and re-asks
/// it less (never more), and a view that seats a key the sender lacks
/// keeps main's ignored reply. No evidence rule changes either way
/// (the conflicting/confirmed sets are untouched by this predicate's
/// path).
fn hashless_answer_is_a_keyless_disclaimer(info: &GroupInfo, sender: [u8; 32]) -> bool {
    info.secure_plane == x0x::mls::SecureGroupPlane::Gss
        && info.policy.confidentiality == x0x::groups::GroupConfidentiality::MlsEncrypted
        && info.active_members().any(|member| {
            super::parse_agent_id_hex(&member.agent_id)
                .is_ok_and(|agent| *agent.as_bytes() == sender)
                && member.kem_public_key_b64.is_none()
        })
}

/// Other active members that could hold a later head of `info`: every
/// active member except this node and the targets of open rows.
fn head_holders(
    info: &GroupInfo,
    local: &[u8; 32],
    excluded: &BTreeSet<[u8; 32]>,
) -> Vec<[u8; 32]> {
    let mut holders: Vec<(bool, [u8; 32])> = info
        .active_members()
        .filter_map(|member| {
            super::parse_agent_id_hex(&member.agent_id)
                .ok()
                .map(|agent| (!member.role.at_least(GroupRole::Admin), *agent.as_bytes()))
        })
        .filter(|(_, id)| id != local && !excluded.contains(id))
        .collect();
    // Admins first: they sign membership commits.
    holders.sort();
    holders.dedup();
    holders.into_iter().map(|(_, id)| id).collect()
}

/// §2 "no known higher/conflicting head or incomplete replay may remain
/// unresolved": the existing catch-up machinery's open evidence for one
/// group. That is a queued membership event that waits for a missing
/// predecessor or replay, epoch-ahead traffic the epoch-ahead catch-up is
/// still chasing (#1427), or an open catch-up page stream or replay fence
/// (#1113).
///
/// #1508 rc15 (Codex P1): a verified GSS removal, ban or crypto-only
/// exclusion that waits for its share is open evidence too. It leaves the
/// local head at its parent, so a round confirmed on that head would let
/// this node seal another S4 commit from it: a sibling of the verified
/// transition, and a quarantine.
///
/// #1508 rc17 (Codex P1): so is a retained S4 frame (a rebind, a
/// crypto-only exclusion or an owner recovery) of a later revision, which
/// waits for a missing predecessor. It is known higher-head evidence.
/// #1508 rc18 (Codex P1): only a frame that passed every check this node
/// can make on its latest head counts, and it counts until a retry
/// resolves it, with no time limit ([`frame_stash`]).
async fn unresolved_head_evidence(
    state: &AppState,
    group_key: &str,
    info: &GroupInfo,
    local_epoch: u64,
) -> bool {
    super::gss_share_hold::ensure_loaded(state).await;
    if super::gss_share_hold::withholds(state, group_key, info) {
        return true;
    }
    let stashed = {
        let inner = state.revocation_evictions.inner.lock().await;
        let (stable, revision) = (info.stable_group_id(), info.state_revision);
        inner.rebind.stash_ahead(stable, revision)
            || inner.ce.stash_ahead(stable, revision)
            || inner.orc.stash_ahead(stable, revision)
    };
    if stashed {
        return true;
    }
    let ids = [
        group_key.to_string(),
        info.stable_group_id().to_string(),
        info.mls_group_id.clone(),
    ];
    let queued = {
        let pending = state.treekem_pending_events.read().await;
        ids.iter()
            .any(|id| pending.get(id).is_some_and(|queue| !queue.is_empty()))
    };
    if queued {
        return true;
    }
    let ahead = {
        let targets = state.treekem_epoch_ahead_targets.lock().await;
        ids.iter().any(|id| {
            targets
                .get(id)
                .is_some_and(|target| target.is_head_evidence(local_epoch))
        })
    };
    ahead || super::self_leave_rekey_fence_any_open(state, &ids)
}

/// The local TreeKEM epoch of a group, or its saved secret epoch.
async fn local_epoch_of(state: &AppState, group_key: &str, info: &GroupInfo) -> u64 {
    super::current_treekem_epoch(state, group_key)
        .await
        .unwrap_or(info.secret_epoch)
}

/// §2: whether this replica may seal in `group_key` now. Requires the
/// restart minimum, a completed current catch-up round for the current
/// local head, and no unresolved higher-head evidence. It re-reads the
/// head and the evidence on every call, so a caller can check just before
/// a seal.
pub(super) async fn group_head_synced(state: &AppState, group_key: &str) -> bool {
    group_head_synced_at(state, group_key, None).await
}

/// [`group_head_synced`] with the local TreeKEM epoch given by a caller
/// that already holds the group's TreeKEM lock (that lock is not
/// re-entrant).
async fn group_head_synced_at(state: &AppState, group_key: &str, tree_epoch: Option<u64>) -> bool {
    let runtime = &state.revocation_evictions;
    let now = Instant::now();
    if !runtime.restart_wait_elapsed(now) {
        return false;
    }
    let Some((key, info)) = ({
        let groups = state.named_groups.read().await;
        crate::server::resolve_group_entry_locked(&groups, group_key)
            .map(|(key, info)| (key.to_string(), info.clone()))
    }) else {
        return false;
    };
    let local_epoch = match tree_epoch {
        Some(epoch) => epoch,
        None => local_epoch_of(state, &key, &info).await,
    };
    let unresolved = unresolved_head_evidence(state, &key, &info, local_epoch).await;
    let local = *state.agent.agent_id().as_bytes();
    let inner = runtime.inner.lock().await;
    // The same excluded set the worker pass builds for its round: the open
    // rows' and queued bans' targets, and the owner-recovery exclusions
    // (the revoked admins of a held mandate, the removed seats of a
    // restored delivery). The rebind plane excludes no holder. Without the
    // owner-recovery part the gate and the pass disagree on the holders
    // exactly when no holders are left: the pass asks nobody, while the
    // gate still counts a revoked admin and waits the full restart sync
    // wait for an answer that cannot come (#1576).
    let excluded: BTreeSet<[u8; 32]> = inner
        .store
        .open_rows_for_group(info.stable_group_id())
        .map(|row| row.target)
        .chain(
            inner
                .queued_bans
                .keys()
                .filter(|key| key.stable_group_id == info.stable_group_id())
                .map(|key| key.target),
        )
        .chain(
            inner
                .orc
                .head_round_groups()
                .get(info.stable_group_id())
                .into_iter()
                .flatten()
                .copied(),
        )
        .collect();
    let holders = head_holders(&info, &local, &excluded).len();
    let wait_ends_discovery = !inner.restart_unconfirmed.contains(info.stable_group_id());
    inner
        .head_rounds
        .get(info.stable_group_id())
        .is_some_and(|round| {
            round.synced(
                &info.state_hash,
                holders,
                unresolved,
                true,
                wait_ends_discovery,
                now,
                runtime.timing.restart_sync_wait,
            )
        })
}

/// Test-only: one line of the S4 seal state of `target_hex` in
/// `group_key`, for a W3-H receipt (#1533 late-observation flake). It reads
/// every input of the seal decision: the row, the last evaluation, the
/// last attempt (wait and next time), the head round and each part of the
/// higher-head evidence. It changes nothing.
#[cfg(test)]
pub(in crate::server) async fn seal_probe_for_test(
    state: &AppState,
    group_key: &str,
    target_hex: &str,
) -> String {
    let Some((key_name, info)) = ({
        let groups = state.named_groups.read().await;
        crate::server::resolve_group_entry_locked(&groups, group_key)
            .map(|(key, info)| (key.to_string(), info.clone()))
    }) else {
        return "group not found".to_string();
    };
    let Ok(target) = super::parse_agent_id_hex(target_hex) else {
        return "bad target".to_string();
    };
    let stable = info.stable_group_id().to_string();
    let ids = [key_name.clone(), stable.clone(), info.mls_group_id.clone()];
    let local_epoch = local_epoch_of(state, &key_name, &info).await;
    let queued: usize = {
        let pending = state.treekem_pending_events.read().await;
        ids.iter()
            .map(|id| pending.get(id).map_or(0, std::collections::VecDeque::len))
            .sum()
    };
    // The epoch and the `observed` flag the §2 gate reads: a probe-only
    // target (`observed=false`) holds no seal.
    let ahead: Option<(u64, bool)> = {
        let targets = state.treekem_epoch_ahead_targets.lock().await;
        ids.iter()
            .filter_map(|id| {
                targets
                    .get(id)
                    .map(|target| (target.epoch, target.observed))
            })
            .max()
    };
    let fence = super::self_leave_rekey_fence_any_open(state, &ids);
    let synced = group_head_synced(state, &key_name).await;
    let key_package =
        super::holds_member_key_package_for_removal(state, &key_name, target_hex).await;
    let key = EvictionKey::new(stable, *target.as_bytes());
    let now = Instant::now();
    let inner = state.revocation_evictions.inner.lock().await;
    let row = inner.store.get(&key).map(|row| {
        format!(
            "phase={} waiting={:?}",
            row.phase.as_str(),
            row.waiting.as_ref().map(|waiting| waiting.cause.as_str())
        )
    });
    let evaluation = inner
        .evaluations
        .get(&key)
        .map(|evaluation| format!("{:?} {:?}", evaluation.action, evaluation.permission));
    let attempt_wait = inner
        .attempt_wait
        .get(&key)
        .map(|waiting| waiting.cause.as_str());
    let next_attempt_ms = inner
        .next_attempt
        .get(&key)
        .map(|at| s4::duration_ms(at.saturating_duration_since(now)));
    let elapsed_ms = inner
        .budgets
        .get(&key)
        .map(|budget| s4::duration_ms(budget.elapsed(now)));
    let round = inner.head_rounds.get(info.stable_group_id()).map(|round| {
        format!(
            "current_head={} confirmed={} asked={} conflicting={} age_ms={}",
            round.head == info.state_hash,
            round.confirmed,
            round.asked.len(),
            round.conflicting.len(),
            s4::duration_ms(now.saturating_duration_since(round.started))
        )
    });
    format!(
        "row={row:?} evaluation={evaluation:?} attempt_wait={attempt_wait:?} \
         next_attempt_in_ms={next_attempt_ms:?} elapsed_ms={elapsed_ms:?} \
         head_synced={synced} round={round:?} pending_events={queued} \
         epoch_ahead={ahead:?} local_epoch={local_epoch} fence_open={fence} \
         key_package={key_package}"
    )
}

/// W3-H (#1581, test builds only): the S4 commit gate's own inputs for
/// `target_hex` in `group_id`, read atomically under one `inner` lock
/// with one `now`: the row's phase and the live monotonic budget elapsed
/// since T_obs — the same elapsed the commit permission compares with the
/// rank's fallback offset. `None` when this node holds no row for the
/// target. Read-only; changes nothing.
#[cfg(test)]
pub(in crate::server) async fn s4_gate_probe_for_test(
    state: &AppState,
    group_key: &str,
    target_hex: &str,
) -> Option<(String, Option<u64>)> {
    let stable = {
        let groups = state.named_groups.read().await;
        crate::server::resolve_group_entry_locked(&groups, group_key)
            .map(|(_, info)| info.stable_group_id().to_string())
    }?;
    let target = super::parse_agent_id_hex(target_hex).ok()?;
    let key = EvictionKey::new(stable, *target.as_bytes());
    let inner = state.revocation_evictions.inner.lock().await;
    let now = Instant::now();
    let phase = inner
        .store
        .get(&key)
        .map(|row| row.phase.as_str().to_string())?;
    let elapsed_ms = inner
        .budgets
        .get(&key)
        .map(|budget| s4::duration_ms(budget.elapsed(now)));
    Some((phase, elapsed_ms))
}

/// §2: the catch-up response handler calls this for each verified,
/// applied, non-truncated catch-up page, with or without the responder's
/// saved head (`responder_state_hash`). The handler checked the sender
/// when the answer arrived — an active, unrevoked member. #1660 (ADR
/// 0110 §3: no mid-send exception) makes the delivery completion step
/// re-check the live roster before it closes a seat as delivered. The
/// handler's checks ran before the page applied, and a removal or
/// revocation can land inside that window.
///
/// A sender that is no longer an Active member, or that the revocation
/// verdict refuses, closes no seat. A GSS row's report closes a seat
/// only when a sealed share went to the key the sender's seat carries
/// now, and a head ask went to the seat after that seal (Engineer
/// ruling, 29 Oct 17:12 GMT).
/// The report itself is still a verified, applied page, so it keeps
/// counting for the §2 head round (chain agreement). Only the
/// seat-closing is gated.
///
/// §3: the same answer is the sender's survivor convergence evidence
/// for the S4 deliveries of the group
/// ([`crypto_exclusion::note_survivor_head`]).
///
/// An absent field is the #1578 keyless disclaimer (David's ruling,
/// 28 Oct 02:09 GMT) only from a keyless survivor
/// ([`hashless_answer_is_a_keyless_disclaimer`], Engineer ruling (2),
/// 28 Oct 23:34 GMT). No head is convergence evidence. That sender's
/// answer counts for the ask cadence only ([`note_head_disclaimed`]).
/// Its unresolved head evidence persists: a keyless reply does not
/// prove the head the sender reported reached the local chain
/// (ADR 0110 §2). Every other sender's hash-less answer is exactly
/// main's reply — ignored, so the ask cadence still counts the sender.
///
/// `reported_revision` is the responder's `responder_state_revision`
/// (#1597 item 5b), served with its head. `None` from an old peer keeps
/// main's classification.
pub(in crate::server) async fn note_catchup_head(
    state: &AppState,
    group_ids: &[String],
    sender_hex: &str,
    reported: Option<&str>,
    reported_revision: Option<u64>,
) {
    let Ok(sender) = super::parse_agent_id_hex(sender_hex) else {
        return;
    };
    let sender = *sender.as_bytes();
    let current = {
        let groups = state.named_groups.read().await;
        group_ids.iter().find_map(|id| {
            crate::server::resolve_group_entry_locked(&groups, id).map(|(_, info)| {
                // #1660: the sender's seat on the live roster, the one
                // this answer is judged against. `None` when the sender
                // is no Active member any more.
                let seat = info
                    .active_members()
                    .find(|member| member.agent_id == sender_hex)
                    .map(|member| crypto_exclusion::SenderSeat {
                        key: member.kem_public_key_b64.clone(),
                    });
                (
                    info.stable_group_id().to_string(),
                    info.state_hash.clone(),
                    reported.map(|reported| {
                        (
                            classify_head_report(info, reported, reported_revision),
                            installed_heads(info, reported),
                        )
                    }),
                    seat,
                    reported.is_none() && hashless_answer_is_a_keyless_disclaimer(info, sender),
                )
            })
        })
    };
    let Some((stable, head, classified, seat, keyless_disclaimer)) = current else {
        return;
    };
    // #1660: D60 entitlement is not fixed at commit — the completion step
    // re-runs the revocation verdict on the sender before any seat closes.
    // A disclaimed answer closes no seat, so it needs no verdict.
    let mut sender_seat = if classified.is_some() {
        match seat {
            Some(seat)
                if crypto_exclusion::write_allowed(state, &x0x::identity::AgentId(sender))
                    .await =>
            {
                Some(seat)
            }
            _ => None,
        }
    } else {
        None
    };
    let Some((report, installed)) = classified else {
        if !keyless_disclaimer {
            // Not a keyless survivor: main's reply. An old peer's or any
            // other sender's hash-less answer changes nothing.
            return;
        }
        // The keyless disclaimer: it names no head, so the survivor-head
        // pass gets nothing; the holder answered, and its unresolved
        // evidence stays (ADR 0110 §2).
        let mut inner = state.revocation_evictions.inner.lock().await;
        let state_inner = &mut *inner;
        note_head_disclaimed(
            &mut state_inner.head_rounds,
            &mut state_inner.head_round_asks,
            &stable,
            &head,
            sender,
            Instant::now(),
        );
        return;
    };
    let mut inner = state.revocation_evictions.inner.lock().await;
    // #1660 (Claude review; Codex P2): the seat facts and the verdict
    // above were read before this lock. A removal, revocation or re-key
    // that lands in that gap must still refuse. The seat is re-read here
    // in full — Active membership and the KEM key it carries now — and
    // the record matches only that fresh key, so a share sealed to a key
    // the seat no longer carries closes nothing. The re-checks take the
    // seam form: `try_*` locks that refuse on contention — a retryable
    // withhold, like every egress seam.
    if sender_seat.is_some() {
        // #1660 (Claude round 6): match the entry the first read judged
        // this answer against — the one whose stable id is `stable`, not
        // the first of `group_ids` that resolves.
        let fresh_seat = match state.named_groups.try_read() {
            Ok(groups) => group_ids.iter().find_map(|id| {
                crate::server::resolve_group_entry_locked(&groups, id)
                    .filter(|(_, info)| info.stable_group_id() == stable)
                    .and_then(|(_, info)| {
                        info.active_members()
                            .find(|member| member.agent_id == sender_hex)
                            .map(|member| crypto_exclusion::SenderSeat {
                                key: member.kem_public_key_b64.clone(),
                            })
                    })
            }),
            Err(_) => None,
        };
        sender_seat = match fresh_seat {
            Some(seat)
                if crypto_exclusion::write_allowed_at_seam(
                    state,
                    &x0x::identity::AgentId(sender),
                ) =>
            {
                Some(seat)
            }
            _ => None,
        };
    }
    // §3: the answer is also the sender's convergence evidence for the
    // S4 deliveries of this group whose result it holds.
    crypto_exclusion::note_survivor_head(&mut inner, &stable, &sender, &installed, sender_seat);
    // Only groups with S4 work keep a round (the worker pass creates it).
    if !inner.head_rounds.contains_key(&stable) {
        return;
    }
    let state_inner = &mut *inner;
    note_head_report(
        &mut state_inner.head_rounds,
        &mut state_inner.head_round_asks,
        &stable,
        &head,
        sender,
        report,
        Instant::now(),
    );
    // #1581: a holder confirmed this group's head since the boot.
    if report == HeadReport::OnLocalChain {
        state_inner.restart_unconfirmed.remove(&stable);
    }
}

/// ADR 0094 host-commit gate (§5). S4 creates or materially writes its
/// files only after host commit, never after instance health alone.
/// Read on every use, so the gate opens on the first pass after the
/// commit; with no record each read is one failed `lstat` per record name.
/// Closed rows show `waiting_for_host_commit`.
pub(super) fn host_commit_gate_open(state: &AppState) -> bool {
    host_commit_gate_open_at(&state.data_dir)
}

/// The shared ADR 0094 gate (`journal::host_commit_gate_open`, #1377):
/// no journal record or `host_committed` opens it; any other phase, or an
/// unreadable record, keeps it closed.
fn host_commit_gate_open_at(data_dir: &FsPath) -> bool {
    crate::upgrade::journal::host_commit_gate_open(data_dir)
}

// ─── Worker ────────────────────────────────────────────────────────────────

/// The S4 worker. Runs until the task is aborted at shutdown.
pub(in crate::server) async fn run_revocation_eviction_worker(state: Arc<AppState>) {
    let timing = state.revocation_evictions.timing;
    tracing::info!(
        designated_window_ms = s4::duration_ms(timing.designated_window),
        completion_bound_ms = s4::duration_ms(timing.completion_bound),
        fallback_stagger_ms = s4::duration_ms(timing.fallback_stagger),
        restart_sync_wait_ms = s4::duration_ms(timing.restart_sync_wait),
        "ADR 0110 S4 timing values"
    );
    // The daemon loads the store before it serves (#1597 item 5c); this
    // load only runs for a runtime that started without it.
    if state.revocation_evictions.load_pending() {
        load_persisted_obligations(&state).await;
    }
    let notify = state.agent.s4_revocation_intake().notified();
    loop {
        if state.shutdown_started.is_cancelled() {
            break;
        }
        // §5: re-scan on host commit; the load then does what the trial
        // load deferred.
        if state.revocation_evictions.inner.lock().await.trial_load && host_commit_gate_open(&state)
        {
            load_persisted_obligations(&state).await;
        }
        revocation_eviction_pass(&state).await;
        // The `.evh` drops a kept hand-off only after the `.evs` holds the
        // row it opened.
        if persist_obligations(&state).await {
            handoff_log::persist(&state).await;
        }
        dispatch_handoffs(&state).await;
        drive_exclusions(&state).await;
        drive_queued_bans(&state).await;
        crypto_exclusion::drive_deliveries(&state).await;
        removal_delivery::drive(&state).await;
        crypto_exclusion::retry_stash(&state).await;
        rebind::drive(&state).await;
        owner_recovery::drive(&state).await;
        tokio::select! {
            biased;
            () = state.shutdown_started.cancelled() => break,
            () = notify.notified() => {}
            () = tokio::time::sleep(S4_WORKER_TICK) => {}
        }
    }
}

/// One worker pass: intake, scan, reconcile, evaluate. It never commits.
pub(in crate::server) async fn revocation_eviction_pass(state: &Arc<AppState>) {
    let groups = snapshot_groups(state).await;
    // #1574 item 2: read AFTER the snapshot. A `ReplacedNotDurable`
    // roster rename leaves a visible state a power loss can revert, so
    // while this flag is set the pass must not end a group's local
    // retention on that snapshot. Read after the snapshot it is safe in
    // both orders: a clear means the confirming save made the visible
    // roster (any absence in it) durable.
    let roster_durability_confirmed = !state
        .named_groups_requires_durability_confirmation
        .load(std::sync::atomic::Ordering::Acquire);
    let leaves = snapshot_retained_leaves(state, &groups).await;
    let revocations =
        collect_verified_agent_revocations(state, revocation_seats(&groups, &leaves)).await;
    let revoked_admins = revoked_admins_in(state, &groups).await;
    // §2: the open higher-head evidence of each group, read before the S4
    // state lock (lock order: never hold it across these reads).
    let mut head_evidence: HashMap<String, bool> = HashMap::new();
    for (group_key, info) in &groups {
        if info.withdrawn {
            continue;
        }
        let local_epoch = leaves
            .epoch(info.stable_group_id())
            .unwrap_or(info.secret_epoch);
        head_evidence.insert(
            info.stable_group_id().to_string(),
            unresolved_head_evidence(state, group_key, info, local_epoch).await,
        );
    }
    let now_unix_ms = now_unix_ms();
    let now_unix = now_unix_ms / 1000;
    let local = *state.agent.agent_id().as_bytes();
    let runtime = &state.revocation_evictions;
    let now = Instant::now();
    let restart_wait_elapsed = runtime.restart_wait_elapsed(now);
    let mut inner = runtime.inner.lock().await;
    let boot_id = runtime.boot_id;
    let mut created =
        reopen_unproven_completions(&mut inner, &groups, &leaves, now_unix_ms, boot_id);
    for (key, trigger, incarnation) in derive_triggers(&groups, &leaves, &revocations, now_unix) {
        let outcome =
            inner
                .store
                .intake(&key, trigger, incarnation.as_deref(), now_unix_ms, boot_id);
        if outcome.changed() {
            inner.mark_not_durable(&key);
        }
        if matches!(outcome, IntakeOutcome::Created | IntakeOutcome::Reopened) {
            created.push(key);
        }
    }
    // §1a: a kept expiry hand-off opens the work once this node selects
    // the same certificate and its clock has passed the raw `not_after`;
    // T_obs is that moment, not the own trigger time `not_after + τ`.
    let kept_before = inner.expiry_handoffs.len();
    let handoff_triggers =
        expiry_handoff_triggers(&mut inner.expiry_handoffs, &groups, now_unix_ms);
    if inner.expiry_handoffs.len() != kept_before {
        inner.expiry_handoffs_dirty = true;
    }
    for (key, trigger, incarnation, observed_ms) in handoff_triggers {
        let outcome =
            inner
                .store
                .intake(&key, trigger, incarnation.as_deref(), now_unix_ms, boot_id);
        if outcome.changed() {
            inner.mark_not_durable(&key);
        }
        if matches!(outcome, IntakeOutcome::Created | IntakeOutcome::Reopened) {
            created.push(key.clone());
        }
        if let Some(row) = inner.store.get_mut(&key).filter(|row| row.phase.is_open()) {
            let earliest = row
                .earliest_handoff_receipt_unix_ms
                .map_or(observed_ms, |seen| seen.min(observed_ms));
            if row.earliest_handoff_receipt_unix_ms != Some(earliest) {
                row.earliest_handoff_receipt_unix_ms = Some(earliest);
                inner.dirty = true;
            }
        }
    }
    for key in created {
        inner
            .budgets
            .insert(key, RowBudget::resume(Duration::ZERO, now));
    }
    {
        let inner = &mut *inner;
        if removal_delivery::settle_forked_saves(
            &groups,
            &local,
            &mut inner.store,
            &mut inner.removals,
            &mut inner.ce,
        ) {
            inner.dirty = true;
        }
    }
    let mut delivering = inner.ce.delivering();
    delivering.extend(inner.removals.keys().cloned());
    let memory_only = !inner.sidecar.state.writable();
    reconcile_and_retain(
        &mut inner,
        &groups,
        &leaves,
        &delivering,
        now_unix_ms,
        memory_only,
        roster_durability_confirmed,
    );
    // Rows loaded from an earlier boot resume their saved budget.
    let rows: Vec<(EvictionKey, u64)> = inner
        .store
        .rows()
        .filter(|row| row.phase.is_open())
        .map(|row| (row.key(), row.elapsed_budget_ms))
        .collect();
    for (key, saved_ms) in &rows {
        inner
            .budgets
            .entry(key.clone())
            .or_insert_with(|| RowBudget::resume(Duration::from_millis(*saved_ms), now));
    }
    let open: BTreeSet<EvictionKey> = rows.into_iter().map(|(key, _)| key).collect();
    inner.budgets.retain(|key, _| open.contains(key));
    inner.queued_manual.retain(|key, _| open.contains(key));
    inner.next_attempt.retain(|key, _| open.contains(key));
    inner.attempt_wait.retain(|key, _| open.contains(key));
    // A `terminated` row keeps its entry until the `.evs` holds the end.
    let ended: BTreeSet<EvictionKey> = inner
        .store
        .rows()
        .filter(|row| row.phase == Phase::Terminated)
        .map(ObligationRow::key)
        .collect();
    inner
        .not_durable
        .retain(|key, _| open.contains(key) || ended.contains(key));
    let queued_bans: BTreeSet<EvictionKey> = inner.queued_bans.keys().cloned().collect();
    inner
        .ban_next_attempt
        .retain(|key, _| queued_bans.contains(key));
    inner.removals.retain(|key, _| open.contains(key));
    inner.pending_dispatch.retain(|key| open.contains(key));
    inner
        .unsupported_handoff
        .retain(|key, _| open.contains(key));
    inner.evaluations.clear();
    let gate_open = host_commit_gate_open(state);
    let by_stable: HashMap<&str, (&String, &GroupInfo)> = groups
        .iter()
        .map(|(key, info)| (info.stable_group_id(), (key, info)))
        .collect();
    // §2: one head catch-up round per group with open work. A seal needs
    // the round for the current head complete and no unresolved evidence;
    // elapsed time alone never authorizes it.
    let mut group_synced: HashMap<String, bool> = HashMap::new();
    let mut head_requests: Vec<(String, x0x::identity::AgentId)> = Vec::new();
    // A queued ban is a seal too, so its group keeps a round after its row
    // completed.
    let round_keys: BTreeSet<EvictionKey> = open
        .iter()
        .chain(inner.queued_bans.keys())
        .cloned()
        .collect();
    // Work that waits for `group_head_synced` with no open row also keeps
    // its group's round, or nothing would ask for the head and the work
    // would wait until it expires (#1508 Codex P1). Each plane names its
    // groups and the peers it excludes from the holders:
    // - §4b(1): a held owner-recovery mandate (its named admins) and a
    //   restored owner-recovery delivery;
    // - §2/§3: a restored rebind delivery and a held §4b(2) self-rebind.
    let mut extra_rounds = inner.orc.head_round_groups();
    for (stable, peers) in inner.rebind.head_round_groups() {
        extra_rounds.entry(stable).or_default().extend(peers);
    }
    let open_groups: BTreeSet<String> = round_keys
        .iter()
        .map(|key| key.stable_group_id.clone())
        .chain(extra_rounds.keys().cloned())
        .collect();
    // #1660 (Claude round 6): a live owner-recovery delivery keeps its
    // group's head-ask counts too — its rounds ask and seal again, and
    // the ask gate compares counts that must survive this pass. Only
    // the counts: the §2 head rounds stay with the open work above, so
    // a live delivery group gains no periodic round of catch-up asks to
    // every holder.
    let ask_count_groups: BTreeSet<String> = open_groups
        .iter()
        .cloned()
        .chain(inner.orc.delivery_groups().map(str::to_string))
        .collect();
    inner
        .head_rounds
        .retain(|stable, _| open_groups.contains(stable));
    inner
        .head_round_asks
        .retain(|stable, _| open_groups.contains(stable));
    inner
        .head_ask_seq
        .retain(|(stable, _), _| ask_count_groups.contains(stable));
    for stable in &open_groups {
        let Some((group_key, info)) = by_stable.get(stable.as_str()) else {
            continue;
        };
        let excluded: BTreeSet<[u8; 32]> = round_keys
            .iter()
            .filter(|key| &key.stable_group_id == stable)
            .map(|key| key.target)
            .chain(extra_rounds.get(stable).into_iter().flatten().copied())
            .collect();
        let holders = head_holders(info, &local, &excluded);
        let state_inner = &mut *inner;
        let ask = refresh_head_round(
            &mut state_inner.head_rounds,
            &mut state_inner.head_round_asks,
            stable,
            &info.state_hash,
            &holders,
            now,
            runtime.timing.restart_sync_wait,
        );
        head_requests.extend(
            ask.into_iter()
                .map(|peer| ((*group_key).clone(), x0x::identity::AgentId(peer))),
        );
        let unresolved = head_evidence.get(stable).copied().unwrap_or(true);
        let wait_ends_discovery = !inner.restart_unconfirmed.contains(stable);
        let synced = inner.head_rounds.get(stable).is_some_and(|round| {
            round.synced(
                &info.state_hash,
                holders.len(),
                unresolved,
                restart_wait_elapsed,
                wait_ends_discovery,
                now,
                runtime.timing.restart_sync_wait,
            )
        });
        group_synced.insert(stable.clone(), synced);
    }
    let mut treekem_pending_unseated: HashMap<String, Vec<[u8; 32]>> = HashMap::new();
    let mut treekem_pending_hashes: HashMap<String, BTreeSet<String>> = HashMap::new();
    for key in &open {
        let Some((_, info)) = by_stable.get(key.stable_group_id.as_str()) else {
            continue;
        };
        let target_hex = hex::encode(key.target);
        let Some(leaf_hash) = batchable_treekem_leaf_hash(info, &target_hex) else {
            continue;
        };
        if !seat_target(info, &target_hex)
            && !leaves.undecided(&key.stable_group_id, &key.target)
            && inner
                .store
                .get(key)
                .is_some_and(|row| row.phase == Phase::Pending)
            && treekem_pending_hashes
                .entry(key.stable_group_id.clone())
                .or_default()
                .insert(leaf_hash)
        {
            treekem_pending_unseated
                .entry(key.stable_group_id.clone())
                .or_default()
                .push(key.target);
        }
    }
    let intake = state.agent.s4_revocation_intake();
    for key in open {
        let Some((group_key, info)) = by_stable.get(key.stable_group_id.as_str()) else {
            continue;
        };
        let Some(row) = inner.store.get(&key).cloned() else {
            continue;
        };
        let elapsed = inner
            .budgets
            .get(&key)
            .map_or(Duration::ZERO, |budget| budget.elapsed(now));
        let active_admins = active_admins_of(info);
        let target_hex = hex::encode(key.target);
        let target_seated = seat_target(info, &target_hex);
        // §5 memory-only durability: a memory-only sidecar seals only a
        // trigger that is durable elsewhere. A self-leave (the verified
        // chain) and an expiry (a committed certificate) are; a revocation
        // is durable only once its revocation-store write succeeded
        // (#1765). A failed write of a writable sidecar holds the seal.
        let durable = row_durable(&inner, &row, &intake, memory_only);
        let head_synced = group_synced
            .get(&key.stable_group_id)
            .copied()
            .unwrap_or(false);
        let ctx = RowContext {
            local,
            active_admins: &active_admins,
            revoked_admins: &revoked_admins,
            quarantined: info.fork_quarantine.is_some(),
            target_seated,
            elapsed,
            head_synced,
            durable,
            now_unix,
            local_certificate_expired: local_certificate_expired(info, &local, now_unix),
        };
        let mut evaluation = s4::evaluate_row(&row, &ctx, &runtime.timing);
        // §3 (#1508 review P1): this node cannot read the target's leaf
        // without its committed KeyPackage. Every node asks for it through
        // the one evidence route, so the committer can exclude the leaf and
        // every survivor can complete the row from its own tree.
        if !target_seated && leaves.undecided(&key.stable_group_id, &key.target) {
            super::request_missing_leaf_evidence(state, group_key, &target_hex);
            if evaluation.action != RowAction::None && evaluation.waiting.is_none() {
                evaluation.waiting = Some(WaitingState::cause(
                    WaitingCause::WaitingForMemberKeyPackage,
                ));
            }
        }
        let derived_cause = evaluation.waiting.as_ref().map(|waiting| waiting.cause);
        if inner.rebuilding {
            evaluation.waiting = Some(WaitingState::cause(WaitingCause::RebuildingObligationStore));
            evaluation.action = RowAction::None;
        } else if !gate_open {
            evaluation.waiting = Some(WaitingState::cause(WaitingCause::WaitingForHostCommit));
            evaluation.action = RowAction::None;
        } else if evaluation.action != RowAction::None {
            if let Some(wait) = inner.attempt_wait.get(&key) {
                evaluation.waiting = Some(wait.clone());
            }
        } else {
            inner.attempt_wait.remove(&key);
        }
        // §4: a hand-off to an unsupported designated admin waits for W
        // with cause `designated_admin_unsupported`. L174 ties a result
        // to an attempt, so the first two sources are read only once the
        // row has dispatched; the live advert is re-read on every pass,
        // so that knowledge survives a restart (whose dispatch never
        // re-runs and whose in-memory set is empty) and follows a
        // designation change. The persisted §5 v3 outcome is itself
        // attempt-tied and also survives an expired advert. The
        // in-memory set is still never pruned when an advert later gains
        // the capability.
        if let (Some(waiting), Some(designation)) =
            (evaluation.waiting.as_mut(), evaluation.designation.as_ref())
        {
            let unsupported = row.first_dispatch_unix_ms.is_some()
                && (inner
                    .unsupported_handoff
                    .get(&key)
                    .is_some_and(|ids| ids.contains(&designation.designated))
                    || state.agent.capability_store().verified_registry_supports(
                        &x0x::identity::AgentId(designation.designated),
                        x0x::dm::CapabilityRegistry::EVICTION_HANDOFF_V1,
                    ) == Some(false)
                    || row.designated_handoff.is_some_and(|attempt| {
                        attempt.designated == designation.designated
                            && attempt.outcome == s4::DesignatedHandoffOutcome::Unsupported
                    }));
            if unsupported && waiting.designated_detail == Some(s4::DesignatedWaitDetail::Rank) {
                // §2 (L171): a definitive hand-off failure (the §4
                // unsupported advert) is never labelled an unresolved
                // route.
                if waiting.cause == WaitingCause::UnresolvedDesignatedAdmin {
                    waiting.cause = WaitingCause::WaitingForDesignatedAdmin;
                }
                waiting.designated_detail =
                    Some(s4::DesignatedWaitDetail::DesignatedAdminUnsupported);
            }
        }
        // §4 (D76): the crypto-only exclusion of an already-Removed target
        // is held while an Active survivor's current verified advert lacks
        // `crypto_exclusion_v1`; the state names each holder on every
        // upgraded member. §3: a saved frame that met a competing branch
        // waits for fork resolution and is never published.
        if inner.ce.fork.contains(&key) {
            // #2135: keep the competing signer that `settle_forked_saves`
            // stored, so the row is not rewritten on every pass.
            let mut waiting = WaitingState::cause(WaitingCause::WaitingForForkResolution);
            if let Some(stored) = row
                .waiting
                .as_ref()
                .filter(|stored| stored.cause == WaitingCause::WaitingForForkResolution)
            {
                waiting.named = stored.named.clone();
            }
            evaluation.waiting = Some(waiting);
            evaluation.action = RowAction::None;
        } else if !target_seated
            && row.phase == Phase::Pending
            && (info.secure_plane == x0x::mls::SecureGroupPlane::TreeKem
                || ce::is_gss_encrypted(info))
        {
            let batch_targets = treekem_pending_unseated
                .get(key.stable_group_id.as_str())
                .filter(|targets| {
                    info.secure_plane == x0x::mls::SecureGroupPlane::TreeKem
                        && targets.len() >= ce::CRYPTO_EXCLUSION_V2_MIN_TARGETS
                        && targets.contains(&key.target)
                        && !matches!(
                            evaluation.permission,
                            Some(CommitPermission::Fallback { .. })
                        )
                });
            let holders = match batch_targets {
                Some(targets) => crypto_exclusion::holders_for(
                    state,
                    info,
                    &local,
                    targets,
                    x0x::dm::CapabilityRegistry::CRYPTO_EXCLUSION_V2,
                ),
                None => crypto_exclusion::holders(state, info, &local, &key.target),
            };
            if holders.is_empty() {
                inner.ce.holders.remove(&key);
            } else {
                let mut waiting = WaitingState::cause(WaitingCause::WaitingForReceiverUpgrade);
                waiting.named = holders.clone();
                evaluation.waiting = Some(waiting);
                evaluation.action = RowAction::None;
                inner.ce.holders.insert(key.clone(), holders);
            }
        }
        // §1a, §4b(2): every admin other than the target is expired, or the
        // target is the sole admin and its own certificate is expired
        // (#1581); the row waits for an owner renewal and the admin's
        // self-rebind.
        if let Some(wait) = rebind::row_override(&inner.rebind, info, &row, target_seated, now_unix)
        {
            evaluation.waiting = Some(wait);
            evaluation.action = RowAction::None;
        }
        // §2: each observing admin forwards the trigger evidence to every
        // eligible admin once; the dispatch time is recorded before route
        // resolution (T_obs).
        let local_is_admin = active_admins.contains(&local) && key.target != local;
        if local_is_admin && row.first_dispatch_unix_ms.is_none() {
            if let Some(stored) = inner.store.get_mut(&key) {
                stored.first_dispatch_unix_ms = Some(now_unix_ms);
            }
            inner.pending_dispatch.insert(key.clone());
            inner.dirty = true;
        }
        let designation = evaluation.designation.clone();
        let changed_designation = designation.as_ref().is_some_and(|designation| {
            row.designated != Some(designation.designated) || row.ranks != designation.ranks
        });
        // §2 (L175, L194; #1508 r7, Codex P2 6): the consumed budget is
        // written while it still gates a fallback rank, so a restart
        // resumes it and cannot extend the window. One stagger past the
        // last rank's offset (and past the completion bound) it gates
        // nothing more, so a long wait does not rewrite the sidecar on
        // every tick.
        let ranks = designation
            .as_ref()
            .map_or(row.ranks.len(), |designation| designation.ranks.len());
        let budget_cap = s4::duration_ms(
            runtime
                .timing
                .fallback_offset(ranks.saturating_add(1))
                .max(runtime.timing.completion_bound),
        );
        let mut budget_moved = false;
        let mut handoff_retired = false;
        if let Some(row) = inner.store.get_mut(&key) {
            let elapsed_ms = s4::duration_ms(elapsed);
            budget_moved =
                elapsed_ms != row.elapsed_budget_ms && row.elapsed_budget_ms < budget_cap;
            row.elapsed_budget_ms = elapsed_ms;
            row.boot_id = boot_id;
            if let Some(designation) = &designation {
                row.designated = Some(designation.designated);
                row.ranks = designation.ranks.clone();
            }
            // §2 (L171) and §5 v3 (Engineer ruling, 4 Nov 2026 17:22
            // GMT): the hand-off record ends at W and when the
            // designated admin changes, so a stored `unresolved` or
            // `unsupported` outcome leaves the v3 extension and the file
            // returns to v1/v2 well before the row closes.
            handoff_retired = row.retire_designated_handoff(
                designation.as_ref().map(|current| current.designated),
                elapsed >= runtime.timing.designated_window,
            );
        }
        if changed_designation || budget_moved || handoff_retired {
            inner.dirty = true;
        }
        inner.store.set_waiting(&key, evaluation.waiting.clone());
        inner.evaluations.insert(
            key,
            StoredEvaluation {
                permission: evaluation.permission,
                cause: derived_cause,
                action: evaluation.action,
                stable_group_key: (*group_key).clone(),
            },
        );
    }
    if inner.rebuilding {
        // The rebuild source (§5) is the revocation store, the verified
        // chain and the committed certificates; this pass re-derived every
        // derivable row from them, so the rebuild is done.
        inner.rebuilding = false;
        inner.dirty = true;
    }
    inner.loaded = true;
    drop(inner);
    // §2: ask the round's holders for a catch-up page on the existing
    // request path. The response handler applies the page with all its
    // usual checks and then reports the responder's head
    // ([`note_catchup_head`]). Sends run detached: an offline peer must
    // not hold the worker.
    for (group_key, peer) in head_requests {
        let task_state = Arc::clone(state);
        let _admitted = state.spawn_detached(async move {
            super::request_treekem_catchup_page(&task_state, &group_key, &peer).await;
        });
    }
}

/// Drain the intake queue and, when needed, rescan the whole revocation
/// set. Only records that this node's own set holds are kept: the hook
/// already verified them, and the check guards against a stale queue.
///
/// `seats` is [`revocation_seats`] of this pass's snapshot. §1 (#1508 r7,
/// Codex P1 4): a revocation creates work only where its target has a
/// seat or a retained leaf, so a record consumed before a delayed
/// `MemberAdded` or a catch-up seats its target must be read again when
/// the seats change, although the set's generation did not.
async fn collect_verified_agent_revocations(
    state: &AppState,
    seats: [u8; 32],
) -> Vec<VerifiedAgentRevocation> {
    let intake = state.agent.s4_revocation_intake();
    let (mut items, reconcile_all) = intake.drain();
    let revocation_set = state.agent.revocation_set();
    let set = revocation_set.read().await;
    let generation = set.generation();
    let full = {
        let inner = state.revocation_evictions.inner.lock().await;
        reconcile_all
            || inner.reconciled_generation != Some(generation)
            || inner.reconciled_seats != Some(seats)
    };
    if full {
        for record in set.all_records() {
            if let x0x::revocation::RevokedSubject::Agent(agent) = &record.subject {
                items.push(VerifiedAgentRevocation {
                    target: *agent.as_bytes(),
                    record_hash: record.record_hash(),
                    record_bytes: bincode::serialize(&record).unwrap_or_default(),
                    from_startup_load: false,
                });
            }
        }
    }
    items.retain(|item| set.contains_hash(&item.record_hash));
    drop(set);
    if full {
        let mut inner = state.revocation_evictions.inner.lock().await;
        inner.reconciled_generation = Some(generation);
        inner.reconciled_seats = Some(seats);
    }
    items
}

/// A digest of the seats that a revocation can create work on: per group,
/// each roster entry with its seat state, retained leaf and incarnation,
/// the inputs that [`derive_triggers`] reads besides the revocations.
fn revocation_seats(groups: &[(String, GroupInfo)], leaves: &RetainedLeaves) -> [u8; 32] {
    let mut sorted: Vec<&GroupInfo> = groups.iter().map(|(_, info)| info).collect();
    sorted.sort_by(|a, b| a.stable_group_id().cmp(b.stable_group_id()));
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"x0x.s4.revocation-seats.v1");
    for info in sorted {
        let stable = info.stable_group_id();
        hasher.update(&(stable.len() as u64).to_le_bytes());
        hasher.update(stable.as_bytes());
        hasher.update(&[u8::from(info.withdrawn)]);
        for member in info.members_v2.values() {
            let target = super::parse_agent_id_hex(&member.agent_id)
                .map(|agent| *agent.as_bytes())
                .unwrap_or_default();
            hasher.update(&target);
            hasher.update(&[
                // #1578 rc11 (audit): the join's key-only marker row
                // hashes as an unseated entry — exactly main's roster,
                // which holds no row for the pre-admission joiner.
                u8::from(
                    is_seated(member.state) && !info.join_seat_key_marker_only(&member.agent_id),
                ),
                match leaves.tracks(stable, &target) {
                    Some(true) => 1,
                    Some(false) => 0,
                    None => 2,
                },
            ]);
            let incarnation = ce::seat_incarnation(info, &member.agent_id).unwrap_or_default();
            hasher.update(&(incarnation.len() as u64).to_le_bytes());
            hasher.update(incarnation.as_bytes());
        }
    }
    *hasher.finalize().as_bytes()
}

/// Every group with its roster map key. Withdrawn groups are kept so
/// that their rows terminate (`group_deleted`).
///
/// These are the committed group records. The copy runs under the persistence lock
/// (#1508 review P1): `persist_named_group_info` shows its candidate in
/// the map before the write and restores the map when the write fails, so
/// a read without the lock can see a roster that is never durable. A row
/// that completed, or a ban that dropped, on that roster would stay done
/// after the rollback. Call it with no S4 lock held.
async fn snapshot_groups(state: &AppState) -> Vec<(String, GroupInfo)> {
    let _committed = state.named_groups_persistence_lock.lock().await;
    state
        .named_groups
        .read()
        .await
        .iter()
        .map(|(key, info)| (key.clone(), info.clone()))
        .collect()
}

/// The admins of every group that hold a verified Agent-subject
/// revocation. Takes the revocation-set read lock alone.
async fn revoked_admins_in(state: &AppState, groups: &[(String, GroupInfo)]) -> BTreeSet<[u8; 32]> {
    let admins: BTreeSet<[u8; 32]> = groups
        .iter()
        .flat_map(|(_, info)| active_admins_of(info))
        .collect();
    let revocation_set = state.agent.revocation_set();
    let set = revocation_set.read().await;
    admins
        .into_iter()
        .filter(|id| set.is_agent_revoked(&x0x::identity::AgentId(*id)))
        .collect()
}

/// Admin-or-higher Active seats (legacy `Owner` is Admin-equivalent).
fn active_admins_of(info: &GroupInfo) -> Vec<[u8; 32]> {
    info.active_members()
        .filter(|member| member.role.at_least(GroupRole::Admin))
        .filter_map(|member| super::parse_agent_id_hex(&member.agent_id).ok())
        .map(|agent| *agent.as_bytes())
        .collect()
}

/// §1a: an admin whose own selected certificate is expired on its clock
/// may not seal.
fn local_certificate_expired(info: &GroupInfo, local: &[u8; 32], now_unix: u64) -> bool {
    if !owner_certified(info) {
        return false;
    }
    info.members_v2
        .get(&hex::encode(local))
        .and_then(selected_certificate_expiry)
        .is_some_and(|(_, not_after)| s4::own_expiry_trigger_due(not_after, now_unix))
}

/// The agents with a leaf in one tree, and the tree epoch.
type TrackedLeaves = (Vec<[u8; 32]>, u64);

/// Retained TreeKEM leaves per stable group ID: the agent IDs whose leaf
/// is still in this node's ratchet tree, with the tree epoch. A group whose
/// tree is busy, or not here, is skipped for this pass (`None`), never read
/// as empty.
///
/// A GSS `MlsEncrypted` group has no tree. Its entry holds the Removed
/// members that still hold the current secret
/// ([`ce::gss_secret_retained`], #1508 review P1), with the secret epoch.
///
/// A TreeKEM member whose leaf this node cannot decide from the tree (no
/// committed KeyPackage here, and not in the local leaf map) is in
/// `undecided`. It is neither retained nor excluded: a trigger on it opens
/// an evidence-waiting row, the pass asks for the KeyPackage, and the row
/// stays open until the tree decides (#1508 review P1).
#[derive(Default)]
struct RetainedLeaves {
    by_group: HashMap<String, Option<TrackedLeaves>>,
    undecided: HashMap<String, BTreeSet<[u8; 32]>>,
}

impl RetainedLeaves {
    fn tracks(&self, stable_group_id: &str, agent: &[u8; 32]) -> Option<bool> {
        if self
            .undecided
            .get(stable_group_id)
            .is_some_and(|agents| agents.contains(agent))
        {
            return None;
        }
        match self.by_group.get(stable_group_id) {
            Some(Some((tracked, _))) => Some(tracked.contains(agent)),
            Some(None) => None,
            None => Some(false),
        }
    }

    /// Whether `agent`'s leaf is undecided: this node has a tree for the
    /// group but not the evidence to read the leaf.
    fn undecided(&self, stable_group_id: &str, agent: &[u8; 32]) -> bool {
        self.undecided
            .get(stable_group_id)
            .is_some_and(|agents| agents.contains(agent))
    }

    fn epoch(&self, stable_group_id: &str) -> Option<u64> {
        match self.by_group.get(stable_group_id) {
            Some(Some((_, epoch))) => Some(*epoch),
            _ => None,
        }
    }

    fn known(&self, stable_group_id: &str) -> bool {
        !matches!(self.by_group.get(stable_group_id), Some(None))
    }
}

async fn snapshot_retained_leaves(
    state: &AppState,
    groups: &[(String, GroupInfo)],
) -> RetainedLeaves {
    let mut leaves = RetainedLeaves::default();
    let trees = state.treekem_groups.read().await;
    for (key, info) in groups {
        if info.withdrawn {
            continue;
        }
        if ce::is_gss_encrypted(info) {
            let retained = info
                .members_v2
                .keys()
                .filter(|member| ce::gss_secret_retained(info, member))
                .filter_map(|member| super::parse_agent_id_hex(member).ok())
                .map(|agent| *agent.as_bytes())
                .collect();
            leaves.by_group.insert(
                info.stable_group_id().to_string(),
                Some((retained, info.secret_epoch)),
            );
            continue;
        }
        if info.secure_plane != x0x::mls::SecureGroupPlane::TreeKem {
            continue;
        }
        let stable = info.stable_group_id().to_string();
        let tree = trees
            .get(key)
            .or_else(|| trees.get(&info.mls_group_id))
            .or_else(|| trees.get(&stable))
            .cloned();
        // #1508 rc15 (Codex P2): a TreeKEM group with no tree here is
        // unknown, as a busy tree is, never known-empty: absence proves
        // nothing about a target's leaf.
        let Some(tree) = tree else {
            leaves.by_group.insert(stable, None);
            continue;
        };
        let entry = match tree.try_lock() {
            Ok(group) => {
                let mut tracked = Vec::new();
                let presence = super::roster_treekem_leaf_presence(&group, info);
                for (member, present) in presence {
                    let Ok(agent) = super::parse_agent_id_hex(&member) else {
                        continue;
                    };
                    match present {
                        Some(true) => tracked.push(*agent.as_bytes()),
                        Some(false) => {}
                        None => {
                            leaves
                                .undecided
                                .entry(stable.clone())
                                .or_default()
                                .insert(*agent.as_bytes());
                        }
                    }
                }
                Some((tracked, group.epoch()))
            }
            Err(_) => None,
        };
        leaves.by_group.insert(stable, entry);
    }
    leaves
}

fn is_seated(state: GroupMemberState) -> bool {
    matches!(state, GroupMemberState::Active | GroupMemberState::Pending)
}

/// #1578 rc11 (Claude blocking 1, audit): the seat gate for a named
/// target. The join's key-only marker row
/// (`GroupInfo::join_seat_key_marker_only`) is not a seat — the
/// pre-admission joiner is unseated, exactly main's roster, where it
/// holds no row before its `MemberAdded` lands.
fn seat_target(info: &GroupInfo, agent_hex: &str) -> bool {
    info.members_v2
        .get(agent_hex)
        .is_some_and(|member| is_seated(member.state))
        && !info.join_seat_key_marker_only(agent_hex)
}

fn owner_certified(info: &GroupInfo) -> bool {
    matches!(
        info.policy.admission,
        x0x::groups::policy::GroupAdmission::OwnerCertified(_)
    )
}

/// §1 and §1a: the triggers this pass observes, with the target's current
/// incarnation ([`ce::seat_incarnation`]).
fn derive_triggers(
    groups: &[(String, GroupInfo)],
    leaves: &RetainedLeaves,
    revocations: &[VerifiedAgentRevocation],
    now_unix: u64,
) -> Vec<(EvictionKey, EvictionTrigger, Option<String>)> {
    let mut out = Vec::new();
    let mut revoked_by_target: HashMap<[u8; 32], Vec<&VerifiedAgentRevocation>> = HashMap::new();
    for item in revocations {
        revoked_by_target.entry(item.target).or_default().push(item);
    }
    for (_, info) in groups {
        if info.withdrawn {
            continue;
        }
        let stable = info.stable_group_id();
        for member in info.members_v2.values() {
            let Ok(agent) = super::parse_agent_id_hex(&member.agent_id) else {
                continue;
            };
            let target = *agent.as_bytes();
            // An undecided leaf may still be retained: it opens the work
            // like a retained one, so the designated or a fallback admin
            // fetches the KeyPackage and excludes the leaf. A miss is never
            // read as an absent leaf (§3, #1508 review P1).
            let retained_leaf = leaves.tracks(stable, &target).unwrap_or(false)
                || leaves.undecided(stable, &target);
            // #1578 rc11 (audit): the join's key-only marker row does
            // not open work — the pre-admission joiner holds no seat.
            let seated =
                is_seated(member.state) && !info.join_seat_key_marker_only(&member.agent_id);
            let incarnation = ce::seat_incarnation(info, &member.agent_id);
            // §1: an Agent-subject revocation creates work where the target
            // has a seat or a retained cryptographic leaf.
            if seated || retained_leaf {
                if let Some(records) = revoked_by_target.get(&target) {
                    for record in records {
                        out.push((
                            EvictionKey::new(stable, target),
                            EvictionTrigger::AgentRevocation {
                                record_hash: record.record_hash,
                                record_bytes: record.record_bytes.clone(),
                            },
                            incarnation.clone(),
                        ));
                    }
                }
            }
            // §1: a verified, chained self-leave applied to the roster
            // (including through catch-up) whose leaf is still retained.
            let self_left = member.state == GroupMemberState::Removed
                && member.removed_by.as_deref() == Some(member.agent_id.as_str());
            if self_left && retained_leaf {
                out.push((
                    EvictionKey::new(stable, target),
                    EvictionTrigger::SelfLeave {
                        commit_hash: info.state_hash.clone(),
                    },
                    incarnation.clone(),
                ));
            }
            // §1a: expiry of the committed certificate of an Active seat in
            // an OwnerCertified group, on this node's own clock + τ. The
            // CREATOR seat is exempt (Engineer ruling 1 Nov 2026 02:36
            // GMT): it must never become eviction-eligible from its own
            // expired certificate alone, and the matching hold in
            // `GroupInfo::owner_cert_verdict` keeps it out of every seal's
            // eviction set, so no expiry row may target it either.
            if member.state == GroupMemberState::Active
                && owner_certified(info)
                && member.agent_id != hex::encode(info.creator.as_bytes())
            {
                if let Some((digest, not_after)) = selected_certificate_expiry(member) {
                    if s4::own_expiry_trigger_due(not_after, now_unix) {
                        out.push((
                            EvictionKey::new(stable, target),
                            EvictionTrigger::CertificateExpiry {
                                certificate_digest: digest,
                                not_after,
                            },
                            incarnation.clone(),
                        ));
                    }
                }
            }
        }
    }
    out
}

/// §1a: the selected certificate is the one the committed roster binds to
/// the seat — its embedded bytes when they match the committed digest.
/// Returns its digest and `not_after`; `None` when it never expires or the
/// bytes are missing.
fn selected_certificate_expiry(member: &x0x::groups::GroupMember) -> Option<(String, u64)> {
    let cert = member.certificate.as_ref()?;
    let digest = x0x::groups::owner_cert::certificate_digest_hex(cert);
    if member
        .certificate_digest
        .as_deref()
        .is_some_and(|committed| committed != digest)
    {
        return None;
    }
    cert.not_after().map(|not_after| (digest, not_after))
}

/// Reconcile completion, then apply §5 retention. §1a: a renewal moves
/// the row to `terminated` with cause `certificate_valid`; §5: "Drop
/// `terminated` rows once the deletion or cancellation is durable". A row
/// this pass ended is marked not durable, and retention waits until a
/// `.evs` write holds every ended row, so the end is durable and visible
/// before the row goes. A memory-only sidecar never becomes durable, so
/// it does not hold retention.
fn reconcile_and_retain(
    inner: &mut S4Inner,
    groups: &[(String, GroupInfo)],
    leaves: &RetainedLeaves,
    delivering: &BTreeSet<EvictionKey>,
    now_unix_ms: u64,
    memory_only: bool,
    roster_durability_confirmed: bool,
) {
    let open_before: Vec<EvictionKey> = inner
        .store
        .rows()
        .filter(|row| row.phase.is_open())
        .map(ObligationRow::key)
        .collect();
    if reconcile_completion(
        &mut inner.store,
        groups,
        leaves,
        delivering,
        now_unix_ms,
        roster_durability_confirmed,
    ) {
        inner.dirty = true;
    }
    for key in open_before {
        if inner
            .store
            .get(&key)
            .is_some_and(|row| row.phase == Phase::Terminated)
        {
            inner.mark_not_durable(&key);
        }
    }
    let end_not_durable = !memory_only
        && inner.store.rows().any(|row| {
            row.phase == Phase::Terminated && inner.not_durable.contains_key(&row.key())
        });
    if !end_not_durable && inner.store.apply_retention(now_unix_ms) {
        inner.dirty = true;
    }
}

/// #1508 rc15 (Codex P2): reopen each completed TreeKEM row whose target
/// this node's tree retains again (a restored tree): it has lost its
/// proof ([`completed_with_retained_leaf`]). Returns the reopened rows.
fn reopen_unproven_completions(
    inner: &mut S4Inner,
    groups: &[(String, GroupInfo)],
    leaves: &RetainedLeaves,
    now_unix_ms: u64,
    boot_id: [u8; 16],
) -> Vec<EvictionKey> {
    let mut reopened = Vec::new();
    for key in completed_with_retained_leaf(&inner.store, groups, leaves) {
        if inner.store.reopen_complete(&key, now_unix_ms, boot_id) {
            inner.mark_not_durable(&key);
            reopened.push(key);
        }
    }
    reopened
}

/// The completed rows of TreeKEM groups whose target's leaf this node's
/// tree holds. A TreeKEM row completes only when
/// the tree is known and does not hold the leaf
/// ([`reconcile_completion`]), so these rows have lost their proof, such as
/// after a tree that was missing is restored. The two conditions exclude
/// each other, so a row does not swing between them.
fn completed_with_retained_leaf(
    store: &ObligationStore,
    groups: &[(String, GroupInfo)],
    leaves: &RetainedLeaves,
) -> Vec<EvictionKey> {
    let treekem: BTreeSet<&str> = groups
        .iter()
        .filter(|(_, info)| {
            !info.withdrawn && info.secure_plane == x0x::mls::SecureGroupPlane::TreeKem
        })
        .map(|(_, info)| info.stable_group_id())
        .collect();
    store
        .rows()
        .filter(|row| row.phase == Phase::Complete)
        .map(ObligationRow::key)
        .filter(|key| {
            treekem.contains(key.stable_group_id.as_str())
                && leaves.tracks(&key.stable_group_id, &key.target) == Some(true)
        })
        .collect()
}

/// Re-derive completion from the verified roster and crypto state (§1,
/// D128). A row completes only when the target holds no seat and, in a
/// TreeKEM group, no retained leaf, or, in a GSS `MlsEncrypted` group,
/// the retained commits prove a rotation after its departure
/// ([`ce::gss_secret_excluded`]). A withdrawn group terminates its rows
/// (`group_deleted`); a group this node no longer holds ends local
/// retention — only when `roster_durability_confirmed` says the snapshot
/// reflects a durable roster (see [`revocation_eviction_pass`]). Returns
/// whether the store changed.
fn reconcile_completion(
    store: &mut ObligationStore,
    groups: &[(String, GroupInfo)],
    leaves: &RetainedLeaves,
    delivering: &BTreeSet<EvictionKey>,
    now_unix_ms: u64,
    roster_durability_confirmed: bool,
) -> bool {
    let by_stable: HashMap<&str, &GroupInfo> = groups
        .iter()
        .map(|(_, info)| (info.stable_group_id(), info))
        .collect();
    let open: Vec<EvictionKey> = store
        .rows()
        .filter(|row| row.phase.is_open())
        .map(ObligationRow::key)
        .collect();
    let mut changed = false;
    let mut gone_groups = BTreeSet::new();
    let mut withdrawn_groups = BTreeSet::new();
    for key in open {
        let Some(info) = by_stable.get(key.stable_group_id.as_str()) else {
            gone_groups.insert(key.stable_group_id.clone());
            continue;
        };
        if info.withdrawn {
            withdrawn_groups.insert(key.stable_group_id.clone());
            continue;
        }
        let target_hex = hex::encode(key.target);
        let member = info.members_v2.get(&target_hex);
        let seated = seat_target(info, &target_hex);
        let stable = key.stable_group_id.as_str();
        if seated {
            // §1a/D135: an expiry-only row ends when the committed
            // certificate changed to an unexpired one (a rebind).
            if let Some(member) = member {
                let row_digests = store
                    .get(&key)
                    .map(|row| row.expiry_only().then(|| row.expired_certificates.clone()));
                if let Some(Some(expired)) = row_digests {
                    // #1023 (Engineer ruling 1 Nov 2026 02:36 GMT): the
                    // creator seat never opens expiry work (the §1a guard
                    // in `derive_triggers` and the hand-off filter above).
                    // A row persisted by an earlier build that names the
                    // creator ends here — the exemption is permanent.
                    if target_hex == hex::encode(info.creator.as_bytes()) {
                        changed |= store.terminate(&key, TerminationCause::CreatorSeatExempt);
                        continue;
                    }
                    let now_unix = now_unix_ms / 1000;
                    let renewed = selected_certificate_expiry(member).map_or(
                        member.certificate.is_some(),
                        |(digest, not_after)| {
                            !expired.contains_key(&digest)
                                && !s4::own_expiry_trigger_due(not_after, now_unix)
                        },
                    );
                    if renewed {
                        changed |= store.terminate(&key, TerminationCause::CertificateValid);
                    }
                }
            }
            // #2986: a member that left and was admitted again holds the
            // current secret by right, so its old departure must not remove
            // its new seat. A TreeKEM row completes from the tree instead.
            let incarnation = ce::seat_incarnation(info, &target_hex);
            if ce::is_gss_encrypted(info)
                && !delivering.contains(&key)
                && store.get(&key).is_some_and(|row| {
                    row.phase == Phase::Pending
                        && row.only_an_earlier_seat_left(incarnation.as_deref())
                })
            {
                changed |= store.complete(
                    &key,
                    Some(info.state_hash.clone()),
                    Some(info.secret_epoch),
                    now_unix_ms,
                );
            }
            continue;
        }
        if delivering.contains(&key) {
            // §3: a committed crypto-only exclusion stays
            // `committed_delivery_pending` while its delivery runs.
            continue;
        }
        if info.fork_quarantine.is_some() {
            // #2135 (§3): this node's chain may be the branch the group
            // did not take, so it proves nothing until the marker clears.
            continue;
        }
        // A GSS group completes only on proof that a rotation excluded the
        // target (#1508 review P1), never because bounded commit history
        // lost the commit that seated it.
        if ce::is_gss_encrypted(info) {
            if !ce::gss_secret_excluded(info, &target_hex) {
                continue;
            }
        } else if info.secure_plane == x0x::mls::SecureGroupPlane::TreeKem {
            if !leaves.known(stable) {
                // The tree was busy; decide on a later pass.
                continue;
            }
            if leaves.tracks(stable, &key.target).unwrap_or(true) {
                continue;
            }
        }
        changed |= store.complete(
            &key,
            Some(info.state_hash.clone()),
            leaves.epoch(stable).or(Some(info.secret_epoch)),
            now_unix_ms,
        );
    }
    for stable in withdrawn_groups {
        changed |= store.terminate_group(&stable) > 0;
    }
    // #1574 item 2: `forget_group` ends a group's local retention on the
    // snapshot's absence, but a `ReplacedNotDurable` roster rename leaves
    // a visible absence a power loss can revert, and the `.evs` rewrite
    // that drops these rows is an independent write. While the flag is
    // set the rows stay; a later pass forgets them. No tombstone is
    // needed: the drop is re-derivable, so a crash between the durable
    // absence and the `.evs` rewrite only resurrects rows the next pass
    // forgets again.
    if roster_durability_confirmed {
        for stable in gone_groups {
            changed |= store.forget_group(&stable) > 0;
        }
    }
    changed
}

// ─── §2 manual-request queue ───────────────────────────────────────────────

/// §2 amendment to ADR 0016 §6: a non-designated admin that asks to
/// remove, ban or seal an S4 target before its ranked fallback time queues
/// and hands off the request and gets `waiting_for_designated_admin`; it
/// must not rekey that target early. A designated or fallback admin obeys
/// the rest of the same evaluation as the worker (#1508 review P1): while
/// the row needs `waiting_for_head_sync` or `waiting_for_durable_intake`,
/// or this node may not seal (`local_committer_ineligible`), the request is
/// queued with that cause and nothing seals from stale state. Returns the
/// `202` response to send, or `None` when the request may proceed.
pub(in crate::server) async fn s4_manual_request_gate(
    state: &Arc<AppState>,
    group_key: &str,
    target_hex: &str,
    kind: ManualRequestKind,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    // Bring intake up to date first, so a request that races the worker
    // still sees a just-verified revocation.
    // The intake that pass took is written now, as the worker would, so a
    // writable sidecar does not hold the request on
    // `waiting_for_durable_intake` only because the next tick has not run.
    revocation_eviction_pass(state).await;
    persist_obligations(state).await;
    manual_request_gate(state, group_key, target_hex, kind).await
}

/// [`s4_manual_request_gate`] again under the group's membership lock,
/// just before the route mutates anything: the head or the intake may have
/// changed since the first check. It does not run a pass (the pass takes
/// the membership lock).
pub(in crate::server) async fn s4_manual_request_recheck_under_lock(
    state: &Arc<AppState>,
    group_key: &str,
    target_hex: &str,
    kind: ManualRequestKind,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    manual_request_gate(state, group_key, target_hex, kind).await
}

/// The causes that stop a designated or fallback admin's manual request.
fn blocks_manual_request(cause: WaitingCause) -> bool {
    matches!(
        cause,
        WaitingCause::WaitingForHeadSync | WaitingCause::LocalCommitterIneligible
    )
}

/// W3-H diagnostics: [`rebind::delivery_report`].
#[cfg(test)]
pub(super) async fn rebind_delivery_report(state: &Arc<AppState>) -> String {
    rebind::delivery_report(state).await
}

/// §2: list a queued manual request on its row, at most one entry per
/// kind (the earliest), so a repeated request does not grow the list
/// (ZCode MINOR at 7441b7a).
fn queue_manual(
    queued: &mut HashMap<EvictionKey, Vec<QueuedManual>>,
    key: EvictionKey,
    kind: ManualRequestKind,
    now_ms: u64,
) {
    let requests = queued.entry(key).or_default();
    if !requests.iter().any(|request| request.kind == kind) {
        requests.push(QueuedManual {
            kind,
            queued_at_unix_ms: now_ms,
        });
    }
}

async fn manual_request_gate(
    state: &Arc<AppState>,
    group_key: &str,
    target_hex: &str,
    kind: ManualRequestKind,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let target = super::parse_agent_id_hex(target_hex).ok()?;
    let stable = {
        let groups = state.named_groups.read().await;
        let info = groups.get(group_key).or_else(|| {
            groups
                .values()
                .find(|info| info.stable_group_id() == group_key)
        })?;
        info.stable_group_id().to_string()
    };
    let key = EvictionKey::new(stable.clone(), *target.as_bytes());
    // §1a/D135 (#1508 review): the reconciliation can end the row of the
    // worker's own prepared removal (a rebind landed while the journal was
    // written). That removal stops; it never continues as an ordinary
    // removal of the renewed seat. A still-prepared removal takes the same
    // §2 re-check as every other seal, plus its own parent head (#1508
    // review P1): it never skips the gate.
    if s4_prepared_removal_of(&key) {
        return prepared_removal_recheck(state, group_key, &key).await;
    }
    let (status, waiting) = seal_wait(state, group_key, &key, SealMode::Manual).await?;
    let now_ms = now_unix_ms();
    {
        let mut inner = state.revocation_evictions.inner.lock().await;
        if kind == ManualRequestKind::Ban {
            // §2: an accepted ban must be applied as a ban, after the
            // designated removal or at this node's fallback time, and must
            // survive a restart (the `.evs` v2 extension).
            inner.queued_bans.entry(key.clone()).or_insert(now_ms);
            inner.dirty = true;
        }
        queue_manual(&mut inner.queued_manual, key, kind, now_ms);
    }
    if kind == ManualRequestKind::Ban && !persist_obligations(state).await {
        tracing::warn!(
            group_id = %super::LogHexId::group(&stable),
            "ADR 0110 S4: a queued manual ban is not durable yet; the worker retries the write"
        );
    }
    Some((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "ok": true,
            "queued": true,
            "status": status.as_str(),
            "group_id": stable,
            "target": target_hex.to_ascii_lowercase(),
            "request": kind.as_str(),
            "waiting": waiting,
        })),
    ))
}

/// Whether `row`'s latest material change is durable (ADR 0110 §5).
/// A writable sidecar answers for its own rows. A memory-only sidecar
/// answers only for evidence that is durable elsewhere: a revocation
/// counts once its revocation-store write succeeded (#1765).
fn row_durable(
    inner: &S4Inner,
    row: &ObligationRow,
    intake: &s4::RevocationIntake,
    memory_only: bool,
) -> bool {
    if memory_only {
        intake.all_durable(&row.revocation_hashes)
    } else {
        !inner.not_durable.contains_key(&row.key())
    }
}

/// The §2 seal decision for one S4 target, read now: `None` when this node
/// may seal, otherwise the cause it waits for and the `waiting` JSON. It
/// reads the last evaluation (designation and rank), the stored blocking
/// cause, live intake durability and a live [`group_head_synced`].
/// `mode` says what a missing row and an ineligible node mean.
async fn seal_wait(
    state: &Arc<AppState>,
    group_key: &str,
    key: &EvictionKey,
    mode: SealMode,
) -> Option<(WaitingCause, serde_json::Value)> {
    let ineligible = || {
        let cause = WaitingCause::LocalCommitterIneligible;
        (cause, serde_json::json!({ "cause": cause.as_str() }))
    };
    let permission = {
        let inner = state.revocation_evictions.inner.lock().await;
        let row = inner.store.get(key).filter(|row| row.phase.is_open());
        let evaluation = row.and_then(|_| inner.evaluations.get(key));
        let permission = evaluation.and_then(|evaluation| evaluation.permission.clone());
        let (Some(evaluation), Some(permission)) = (evaluation, permission) else {
            return (mode != SealMode::Manual).then(ineligible);
        };
        let stored = evaluation
            .cause
            .filter(|cause| blocks_manual_request(*cause))
            // Durability is read live, as the evaluation computes it.
            .or_else(|| {
                let intake = state.agent.s4_revocation_intake();
                let memory_only = !inner.sidecar.state.writable();
                row.is_some_and(|row| !row_durable(&inner, row, &intake, memory_only))
                    .then_some(WaitingCause::WaitingForDurableIntake)
            });
        match permission {
            CommitPermission::Wait {
                designated,
                remaining,
            } => Err((designated, remaining)),
            CommitPermission::Designated | CommitPermission::Fallback { .. } => Ok(stored),
            CommitPermission::NotEligible => {
                return (mode != SealMode::Manual).then(ineligible);
            }
        }
    };
    Some(match permission {
        Err((designated, remaining)) => {
            let inner = state.revocation_evictions.inner.lock().await;
            let rank = inner
                .store
                .get(key)
                .and_then(|row| {
                    row.ranks
                        .iter()
                        .position(|id| id == state.agent.agent_id().as_bytes())
                })
                .map(|index| index.saturating_add(1));
            drop(inner);
            let now_ms = now_unix_ms();
            (
                WaitingCause::WaitingForDesignatedAdmin,
                serde_json::json!({
                    "cause": WaitingCause::WaitingForDesignatedAdmin.as_str(),
                    "designated_admin": hex::encode(designated),
                    "detail": "rank",
                    "local_rank": rank,
                    "remaining_ms": s4::duration_ms(remaining),
                    "fallback_at_unix_ms": now_ms.saturating_add(s4::duration_ms(remaining)),
                }),
            )
        }
        Ok(stored) => {
            // §2: re-read the head just before the seal, as the worker does
            // (`commit_removal`); the stored evaluation may be a pass old.
            let cause = match stored {
                Some(cause) => cause,
                None if !group_head_synced_at(state, group_key, mode.tree_epoch()).await => {
                    WaitingCause::WaitingForHeadSync
                }
                None => return None,
            };
            (cause, serde_json::json!({ "cause": cause.as_str() }))
        }
    })
}

/// ADR 0110 §2 (#1508 review P1): the one re-check before every S4-owned
/// seal, run under the group's membership lock just before the seal: the
/// worker's prepared removal or ban, the crypto-only exclusion (TreeKEM
/// and GSS) and, through [`s4_seal_request_recheck_under_lock`], the
/// explicit seal. Manual remove and ban run the same [`seal_wait`] through
/// [`s4_manual_request_recheck_under_lock`]. Returns the cause to wait
/// for, also kept as the row's attempt state, or `None` to seal.
pub(super) async fn s4_seal_recheck_locked(
    state: &Arc<AppState>,
    group_key: &str,
    key: &EvictionKey,
    mode: SealMode,
) -> Option<WaitingCause> {
    let (cause, _) = seal_wait(state, group_key, key, mode).await?;
    record_attempt_wait(state, key, cause).await;
    Some(cause)
}

/// #1427: whether S4 holds a row, in any phase, for `target` in the group
/// with `stable_group_id`. S4 owns the delivery of that exclusion: an open
/// row still delivers it, and a closed row may hold a sibling that lost to
/// another admin's commit (the 1581e fork).
pub(in crate::server) async fn s4_has_row_for(
    state: &AppState,
    stable_group_id: &str,
    target: [u8; 32],
) -> bool {
    let key = EvictionKey::new(stable_group_id.to_string(), target);
    let inner = state.revocation_evictions.inner.lock().await;
    inner.store.get(&key).is_some()
}

/// Whether `key` has an open S4 row.
pub(super) async fn s4_row_open(state: &AppState, key: &EvictionKey) -> bool {
    let inner = state.revocation_evictions.inner.lock().await;
    inner.store.get(key).is_some_and(|row| row.phase.is_open())
}

/// Whether `target_hex` in `info` satisfies the shared TreeKEM V2 batchability
/// predicate (TreeKEM plane, Removed seat, local KeyPackage bytes present,
/// committed KeyPackage hash, and removal proof). Returns the committed leaf
/// hash when batchable so pass-side D76 holds and sender-side batch selection
/// agree on the exact same rows.
pub(in crate::server) fn batchable_treekem_leaf_hash(
    info: &GroupInfo,
    target_hex: &str,
) -> Option<String> {
    if info.secure_plane != x0x::mls::SecureGroupPlane::TreeKem {
        return None;
    }
    let member = info.members_v2.get(target_hex)?;
    if member.state != GroupMemberState::Removed {
        return None;
    }
    super::current_member_treekem_key_package(member)?;
    ce::removal_proof_for(info, target_hex)?;
    member.treekem_key_package_hash.clone()
}

/// Whether `key` is an open `Pending` S4 row whose current evaluation designates
/// this node (never fallback-only, never wait/ineligible).
pub(super) async fn s4_is_designated_pending_row(state: &AppState, key: &EvictionKey) -> bool {
    let inner = state.revocation_evictions.inner.lock().await;
    inner
        .store
        .get(key)
        .is_some_and(|row| row.phase == Phase::Pending)
        && inner.evaluations.get(key).is_some_and(|evaluation| {
            matches!(evaluation.permission, Some(CommitPermission::Designated))
        })
}

/// Whether `key` is an open `Pending` S4 crypto-exclusion row where this node
/// is the designated admin (never fallback-only) and passes the locked seal
/// re-check.
pub(super) async fn s4_designated_crypto_exclusion_ready(
    state: &Arc<AppState>,
    group_key: &str,
    key: &EvictionKey,
    mode: SealMode,
) -> bool {
    if !s4_is_designated_pending_row(state, key).await {
        return false;
    }
    s4_seal_recheck_locked(state, group_key, key, mode)
        .await
        .is_none()
}

/// Keep a refused seal's cause as the row's attempt state. A seal with no
/// open row records nothing: there is no row to show it on, and a later
/// row must not inherit it.
async fn record_attempt_wait(state: &AppState, key: &EvictionKey, cause: WaitingCause) {
    let mut inner = state.revocation_evictions.inner.lock().await;
    if !inner.store.get(key).is_some_and(|row| row.phase.is_open()) {
        return;
    }
    inner
        .attempt_wait
        .insert(key.clone(), WaitingState::cause(cause));
}

/// The worker's own prepared removal or ban, under the membership lock:
/// cancelled when its row ended, and otherwise refused while the head is
/// not the one its `.evjournal` names or [`s4_seal_recheck_locked`]
/// waits. A refusal returns the row to `pending` ([`commit_removal`]).
async fn prepared_removal_recheck(
    state: &Arc<AppState>,
    group_key: &str,
    key: &EvictionKey,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let (head, seat) = {
        let groups = state.named_groups.read().await;
        let info = groups.get(group_key);
        (
            info.map(|info| info.state_hash.clone()),
            // #1578 rc11 (audit): the join's key-only marker row reads
            // as no seat, exactly main's roster.
            info.and_then(|info| {
                info.members_v2
                    .get(&hex::encode(key.target))
                    .filter(|member| !info.join_seat_key_marker_only(&member.agent_id))
                    .cloned()
            }),
        )
    };
    // A rebind that changed the seat's certificate cancels the removal
    // first (§1a/D135); a moved head only defers it.
    if locked_removal_state(state, key, seat.as_ref()).await != LockedRemoval::Prepared {
        return Some(s4_exclusion_cancelled_response());
    }
    let parent_head = {
        let inner = state.revocation_evictions.inner.lock().await;
        inner.store.get(key).and_then(|row| row.parent_head.clone())
    };
    let cause = if parent_head.is_none() || head != parent_head {
        let cause = WaitingCause::WaitingForHeadSync;
        record_attempt_wait(state, key, cause).await;
        cause
    } else {
        s4_seal_recheck_locked(state, group_key, key, SealMode::S4Work).await?
    };
    Some((
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "ok": false,
            "error": S4_SEAL_RECHECK_WAIT,
            "waiting": { "cause": cause.as_str() },
        })),
    ))
}

/// What [`seal_wait`] does when there is no open row, or when this node is
/// not an eligible committer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SealMode {
    /// A manual remove, ban or seal: with no S4 work, or with no S4 rank
    /// here, the route's own checks decide.
    Manual,
    /// S4 work (the worker's removal, a GSS crypto-only exclusion): a
    /// missing row or evaluation, or an ineligible node, waits.
    S4Work,
    /// The responsive self-leave rekey (#1337), as [`Self::S4Work`]: it
    /// seals only with the target's own open row and current evaluation,
    /// never before the pass opened them (#1508 review P1). The caller
    /// holds the TreeKEM lock, so it gives the tree epoch.
    SelfLeaveRekey { tree_epoch: u64 },
}

impl SealMode {
    fn tree_epoch(self) -> Option<u64> {
        match self {
            Self::SelfLeaveRekey { tree_epoch } => Some(tree_epoch),
            Self::Manual | Self::S4Work => None,
        }
    }
}

/// The worker's refused prepared removal ([`prepared_removal_recheck`]).
const S4_SEAL_RECHECK_WAIT: &str = "s4_seal_recheck_wait";

/// §2: an explicit seal in an `OwnerCertified` group would evict a pending
/// S4 target as a side effect (ADR-0038 seal-time re-check). Before this
/// node's fallback time it defers the seal. Returns the `202` response, or
/// `None` when the seal may proceed.
pub(in crate::server) async fn s4_seal_request_gate(
    state: &Arc<AppState>,
    group_key: &str,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    // As [`s4_manual_request_gate`]: bring intake up to date and write it.
    revocation_eviction_pass(state).await;
    persist_obligations(state).await;
    seal_request_gate(state, group_key).await
}

/// [`s4_seal_request_gate`] again under the group's membership lock, just
/// before the explicit seal evicts anything: the head, the designation or
/// the intake may have changed since the first check (ADR 0110 §2, #1508
/// review P1). It does not run a pass (the pass takes the membership
/// lock).
pub(in crate::server) async fn s4_seal_request_recheck_under_lock(
    state: &Arc<AppState>,
    group_key: &str,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    seal_request_gate(state, group_key).await
}

async fn seal_request_gate(
    state: &Arc<AppState>,
    group_key: &str,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let (stable, seated_targets) = {
        let groups = state.named_groups.read().await;
        let info = groups.get(group_key).or_else(|| {
            groups
                .values()
                .find(|info| info.stable_group_id() == group_key)
        })?;
        if !owner_certified(info) {
            return None;
        }
        let seated: Vec<String> = info
            .members_v2
            .values()
            // #1578 rc11 (audit): the join's key-only marker row is
            // not a seated target.
            .filter(|member| {
                is_seated(member.state) && !info.join_seat_key_marker_only(&member.agent_id)
            })
            .map(|member| member.agent_id.clone())
            .collect();
        (info.stable_group_id().to_string(), seated)
    };
    let pending: Vec<String> = {
        let inner = state.revocation_evictions.inner.lock().await;
        inner
            .store
            .open_rows_for_group(&stable)
            .map(|row| hex::encode(row.target))
            .filter(|target| seated_targets.iter().any(|seated| seated == target))
            .collect()
    };
    for target in pending {
        if let Some(resp) =
            manual_request_gate(state, group_key, &target, ManualRequestKind::Seal).await
        {
            return Some(resp);
        }
    }
    None
}

// ─── §4 and §4b: no eligible admin (D75, D126) ─────────────────────────────

/// Public status string of the §4b(3) definitive refusal.
pub(in crate::server) const GROUP_ADMIN_REVOKED: &str = "group_admin_revoked";

/// The derived no-eligible-admin state of one group, when it applies.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NoEligibleAdmin {
    /// §4, §4b(1)/(2): every member waits (D75); the exit names the
    /// owner-held path (`owner_recovery`) or, for an ordinary group before
    /// its catch-up round, the deletion exit.
    Waiting {
        revoked_admins: Vec<String>,
        exit: &'static str,
    },
    /// §4b(3): an ordinary group ends locally (D126).
    GroupAdminRevoked {
        revoked_admins: Vec<String>,
        recreate_members: Vec<String>,
        name: String,
        policy: serde_json::Value,
    },
}

/// The revoked seats of a group whose verified revocations cover every
/// Admin-or-higher Active seat.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RevokedAdminCover {
    /// Every Admin-or-higher Active seat, sorted. All are revoked.
    admins: Vec<[u8; 32]>,
    /// Every revoked Active seat.
    members: BTreeSet<[u8; 32]>,
}

/// §4 (D75): the cover test. `is_revoked` answers for one agent from the
/// verified revocation set. Returns `None` for a withdrawn group, for a
/// genuinely admin-empty roster (ADR 0088 §2 item 3), or when one admin
/// seat is not revoked.
fn revoked_admin_cover(
    info: &GroupInfo,
    is_revoked: impl Fn(&[u8; 32]) -> bool,
) -> Option<RevokedAdminCover> {
    if info.withdrawn {
        return None;
    }
    let mut admins = active_admins_of(info);
    if admins.is_empty() || !admins.iter().all(&is_revoked) {
        return None;
    }
    admins.sort();
    admins.dedup();
    let members: BTreeSet<[u8; 32]> = info
        .active_members()
        .filter_map(|member| super::parse_agent_id_hex(&member.agent_id).ok())
        .map(|agent| *agent.as_bytes())
        .filter(&is_revoked)
        .collect();
    Some(RevokedAdminCover { admins, members })
}

/// The cover of `info` under this node's verified revocation set. It takes
/// only the revocation-set read lock.
async fn revoked_admin_cover_now(state: &AppState, info: &GroupInfo) -> Option<RevokedAdminCover> {
    let revocation_set = state.agent.revocation_set();
    let set = revocation_set.read().await;
    revoked_admin_cover(info, |id| {
        set.is_agent_revoked(&x0x::identity::AgentId(*id))
    })
}

/// §4 (D75) and §4b(3) (D126) at the ciphertext boundary: true while
/// verified Agent-subject revocations cover every Admin-or-higher Active
/// seat of `info`. Every seal and publication path asks this through
/// `group_ciphertext_withheld`, just before it makes ciphertext.
///
/// Both derived states (`Waiting` and `GroupAdminRevoked`) refuse, so this
/// does not derive which one applies. That needs the head-sync check,
/// which locks the group's TreeKEM mutex (`local_epoch_of`). A seal holds
/// that mutex, so the boundary must not call it. This function takes only
/// the revocation-set read lock. No path holds the revocation-set write
/// lock while it waits for a group, membership or TreeKEM lock.
pub(in crate::server) async fn s4_withholds_ciphertext(state: &AppState, info: &GroupInfo) -> bool {
    revoked_admin_cover_now(state, info).await.is_some()
}

/// The worker steps that open, evaluate and drive S4 work, run a few
/// times (test builds only): the self-leave rekey seals only from the
/// row they open (#1508 review P1).
#[cfg(test)]
pub(in crate::server) async fn run_worker_steps_for_test(state: &Arc<AppState>) {
    for _ in 0..3 {
        open_rows_for_test(state).await;
        drive_exclusions(state).await;
    }
}

/// Only the per-group head round holds an S4 seal, not the boot wait
/// (test builds only; ADR 0110 §2). A shared state is left unchanged.
#[cfg(test)]
pub(in crate::server) fn zero_restart_wait_for_test(state: &mut Arc<AppState>) {
    if let Some(fresh) = Arc::get_mut(state) {
        fresh.revocation_evictions = S4Runtime::new(S4Timing {
            restart_sync_wait: Duration::ZERO,
            ..S4Timing::default()
        });
    }
}

/// One pass and its `.evs` write (test builds only): the S4 rows of the
/// current rosters are open and durable.
#[cfg(test)]
pub(in crate::server) async fn open_rows_for_test(state: &Arc<AppState>) {
    revocation_eviction_pass(state).await;
    persist_obligations(state).await;
}

/// An open self-leave row of `target` whose evaluation lets this node
/// seal at its rank-1 fallback time (test builds only): an older
/// departure whose fallback time has passed.
#[cfg(test)]
pub(in crate::server) async fn open_fallback_row_for_test(
    state: &AppState,
    stable_group_id: &str,
    target: [u8; 32],
    group_key: &str,
) {
    let key = EvictionKey::new(stable_group_id.to_string(), target);
    let mut inner = state.revocation_evictions.inner.lock().await;
    inner.store.intake(
        &key,
        EvictionTrigger::SelfLeave {
            commit_hash: "older-departure".to_string(),
        },
        None,
        now_unix_ms(),
        state.revocation_evictions.boot_id,
    );
    inner.evaluations.insert(
        key,
        StoredEvaluation {
            permission: Some(CommitPermission::Fallback { rank: 1 }),
            cause: None,
            action: RowAction::SelfLeaveRekey { rank: 1 },
            stable_group_key: group_key.to_string(),
        },
    );
}

#[cfg(test)]
mod revoked_admin_cover_tests {
    use super::*;
    use x0x::identity::AgentId;

    /// Creator `[1; 32]` (Owner), Admin `[2; 32]`, Member `[3; 32]`.
    fn group() -> GroupInfo {
        let mut info = GroupInfo::new(
            "g".to_string(),
            String::new(),
            AgentId([1; 32]),
            "ab".repeat(16),
        );
        info.migrate_from_v1();
        info.add_member(
            hex::encode([2; 32]),
            GroupRole::Admin,
            Some(hex::encode([1; 32])),
            None,
        );
        info.add_member(
            hex::encode([3; 32]),
            GroupRole::Member,
            Some(hex::encode([1; 32])),
            None,
        );
        info
    }

    #[test]
    fn every_admin_seat_revoked_is_a_cover() {
        let revoked: BTreeSet<[u8; 32]> = [[2; 32], [1; 32], [3; 32]].into();
        let cover = revoked_admin_cover(&group(), |id| revoked.contains(id))
            .expect("Owner and Admin are both revoked");
        assert_eq!(cover.admins, vec![[1; 32], [2; 32]]);
        assert_eq!(cover.members, revoked);
    }

    #[test]
    fn one_unrevoked_admin_seat_is_no_cover() {
        let revoked: BTreeSet<[u8; 32]> = [[1; 32], [3; 32]].into();
        assert_eq!(
            revoked_admin_cover(&group(), |id| revoked.contains(id)),
            None
        );
        assert_eq!(revoked_admin_cover(&group(), |_| false), None);
    }

    #[test]
    fn a_withdrawn_group_is_no_cover() {
        let mut info = group();
        info.withdrawn = true;
        assert_eq!(revoked_admin_cover(&info, |_| true), None);
    }
}

/// Derive the state from the verified revocation records and the verified
/// head. It is not signed: a later head with an eligible admin clears it
/// (§4b(3) "late evidence").
async fn no_eligible_admin_state(state: &AppState, info: &GroupInfo) -> Option<NoEligibleAdmin> {
    let RevokedAdminCover {
        admins: revoked,
        members: revoked_members,
    } = revoked_admin_cover_now(state, info).await?;
    let revoked_admins: Vec<String> = revoked.iter().map(hex::encode).collect();
    if owner_certified(info) {
        return Some(NoEligibleAdmin::Waiting {
            revoked_admins,
            exit: "owner_recovery",
        });
    }
    // §4b(3): derive the end only after a current catch-up round (§2).
    if !group_head_synced(state, info.stable_group_id()).await {
        return Some(NoEligibleAdmin::Waiting {
            revoked_admins,
            exit: GROUP_ADMIN_REVOKED,
        });
    }
    let mut recreate_members: Vec<String> = info
        .active_members()
        .filter_map(|member| super::parse_agent_id_hex(&member.agent_id).ok())
        .filter(|agent| !revoked_members.contains(agent.as_bytes()))
        .map(|agent| hex::encode(agent.as_bytes()))
        .collect();
    recreate_members.sort();
    Some(NoEligibleAdmin::GroupAdminRevoked {
        revoked_admins,
        recreate_members,
        name: info.name.clone(),
        policy: serde_json::to_value(&info.policy).unwrap_or(serde_json::Value::Null),
    })
}

fn no_eligible_admin_json(state: &NoEligibleAdmin) -> serde_json::Value {
    match state {
        NoEligibleAdmin::Waiting {
            revoked_admins,
            exit,
        } => serde_json::json!({
            "state": WaitingCause::WaitingForEligibleAdminRevocation.as_str(),
            "revoked_admins": revoked_admins,
            "exit": exit,
        }),
        NoEligibleAdmin::GroupAdminRevoked {
            revoked_admins,
            recreate_members,
            name,
            policy,
        } => serde_json::json!({
            "state": GROUP_ADMIN_REVOKED,
            "revoked_admins": revoked_admins,
            "exit": GROUP_ADMIN_REVOKED,
            "recreate_offer": {
                "members": recreate_members,
                "name": name,
                "policy": policy,
            },
        }),
    }
}

/// §4 (D75) and §4b(3) (D126): while verified Agent-subject revocations
/// cover every Admin-or-higher Active seat, member sends, admission,
/// invites, seals and key delivery are refused with the typed state, so no
/// new message reaches a revoked key. Returns the refusal, or `None`.
pub(in crate::server) async fn s4_no_eligible_admin_refusal(
    state: &AppState,
    group_key: &str,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let info = {
        let groups = state.named_groups.read().await;
        groups
            .get(group_key)
            .or_else(|| {
                groups.values().find(|info| {
                    info.stable_group_id() == group_key || info.mls_group_id == group_key
                })
            })?
            .clone()
    };
    let derived = no_eligible_admin_state(state, &info).await?;
    let (status, reason) = match &derived {
        NoEligibleAdmin::Waiting { .. } => (
            StatusCode::CONFLICT,
            WaitingCause::WaitingForEligibleAdminRevocation.as_str(),
        ),
        NoEligibleAdmin::GroupAdminRevoked { .. } => (StatusCode::GONE, GROUP_ADMIN_REVOKED),
    };
    let mut body = no_eligible_admin_json(&derived);
    if let Some(object) = body.as_object_mut() {
        object.insert("ok".into(), serde_json::Value::Bool(false));
        object.insert("error".into(), serde_json::Value::String(reason.into()));
        object.insert("reason".into(), serde_json::Value::String(reason.into()));
        object.insert(
            "group_id".into(),
            serde_json::Value::String(info.stable_group_id().to_string()),
        );
    }
    Some((status, Json(body)))
}

// ─── §4 EvictionHandoffV1 ──────────────────────────────────────────────────

/// Send one sealed §4 hand-off to `recipient` and, when the row's
/// designated admin matches the carried attempt, record the send
/// outcome against that attempt (§2 L174). The caller runs this in a
/// detached task, so a slow recipient never holds the dispatch loop.
async fn send_one_handoff(
    state: Arc<AppState>,
    recipient: [u8; 32],
    bytes: Vec<u8>,
    designated_attempt: Option<(EvictionKey, u64)>,
) {
    let agent = x0x::identity::AgentId(recipient);
    let result = state.agent.send_direct(&agent, bytes).await;
    if let Err(error) = &result {
        tracing::debug!(%error, "ADR 0110 S4: hand-off send failed");
    }
    if let Some((key, attempt)) = designated_attempt {
        record_designated_handoff(
            &state,
            &key,
            attempt,
            recipient,
            designated_send_outcome(&result),
        )
        .await;
    }
}

/// Send the first hand-off of every due row to every other eligible admin
/// whose current verified advert sets `eviction_handoff_v1` (§2, §4). A
/// known lacking advert is an unsupported attempt. An unknown or expired
/// advert (ADR 0093: unknown support never implies support) sends nothing
/// from the dispatch loop itself; its detached task awaits the bounded
/// single-flight advert refresh (ADR 0110 §4, about 3 s), re-reads the
/// advert and sends the hand-off only on `Some(true)`. A `Some(false)`
/// after the refresh records the same unsupported attempt as the
/// synchronous read; a still-unknown advert sends nothing and is logged
/// ([`refreshed_handoff_dispatch`]). The dispatch is not retried (one
/// attempt per row). The
/// designated admin's own dispatch outcome is recorded against its
/// attempt (L174), and the outcome-bearing records persist (§2
/// L170–L173, §5 v3), so `unresolved_designated_admin` and the §4
/// downgrade survive a restart; a routine reached exchange stays in
/// memory (Engineer ruling, 4 Nov 2026 08:25 GMT).
async fn dispatch_handoffs(state: &Arc<AppState>) {
    let due: Vec<(EvictionKey, ObligationRow)> = {
        let mut inner = state.revocation_evictions.inner.lock().await;
        let keys: Vec<EvictionKey> = std::mem::take(&mut inner.pending_dispatch)
            .into_iter()
            .collect();
        keys.into_iter()
            .filter_map(|key| inner.store.get(&key).cloned().map(|row| (key, row)))
            .collect()
    };
    if due.is_empty() {
        return;
    }
    let local = *state.agent.agent_id().as_bytes();
    let capabilities = state.agent.capability_store();
    for (key, row) in due {
        let Some((recipients, handoff)) = build_handoff(state, &row).await else {
            continue;
        };
        let payload = match s4::encode_handoff(&handoff) {
            Ok(payload) if payload.len() <= x0x::dm::BASELINE_MAX_PAYLOAD_BYTES => payload,
            // An oversized proof waits for the existing authorized evidence
            // route (§4); the receiver's own observation still applies.
            _ => continue,
        };
        let designated = row.designated;
        // L174: the first-dispatch time is the attempt marker. The row
        // was queued with it set; a reopen that raced before this drain
        // leaves `None`, and its fresh attempt re-queues on the next
        // pass — this dispatch then records nothing.
        let attempt = row.first_dispatch_unix_ms;
        let mut unsupported = BTreeSet::new();
        let mut unsupported_outcome: Option<[u8; 32]> = None;
        for recipient in recipients
            .into_iter()
            .filter(|id| *id != local && *id != key.target)
        {
            let agent = x0x::identity::AgentId(recipient);
            match capabilities.verified_registry_supports(
                &agent,
                x0x::dm::CapabilityRegistry::EVICTION_HANDOFF_V1,
            ) {
                Some(true) => {
                    let designated_attempt = attempt
                        .filter(|_| Some(recipient) == designated)
                        .map(|attempt| (key.clone(), attempt));
                    let _spawned = state.spawn_detached(send_one_handoff(
                        Arc::clone(state),
                        recipient,
                        payload.clone(),
                        designated_attempt,
                    ));
                }
                Some(false) => {
                    unsupported.insert(recipient);
                    if Some(recipient) == designated {
                        unsupported_outcome = Some(recipient);
                    }
                }
                None => {
                    // ADR 0110 §4 (ADR 0093): unknown or expired support
                    // first requests an authenticated advert refresh, and
                    // unknown support never implies support. The dispatch
                    // is one attempt per row — the queue was drained and
                    // the attempt marker is set, so nothing re-queues it —
                    // which makes this detached task the hand-off's last
                    // chance: it awaits the bounded single-flight refresh
                    // (about 3 s, no lock held across the await), re-reads
                    // the advert and sends only on `Some(true)`; a
                    // `Some(false)` records the unsupported attempt and a
                    // still-unknown advert sends nothing. The dispatch is
                    // not retried.
                    let designated_attempt = attempt
                        .filter(|_| Some(recipient) == designated)
                        .map(|attempt| (key.clone(), attempt));
                    let send_state = Arc::clone(state);
                    let bytes = payload.clone();
                    let row_key = key.clone();
                    let _spawned = state.spawn_detached(async move {
                        send_state
                            .agent
                            .refresh_application_capability(
                                agent,
                                x0x::dm::CapabilityRegistry::EVICTION_HANDOFF_V1,
                            )
                            .await;
                        let support = send_state
                            .agent
                            .capability_store()
                            .verified_registry_supports(
                                &agent,
                                x0x::dm::CapabilityRegistry::EVICTION_HANDOFF_V1,
                            );
                        refreshed_handoff_dispatch(
                            send_state,
                            row_key,
                            recipient,
                            support,
                            bytes,
                            designated_attempt,
                        )
                        .await;
                    });
                }
            }
        }
        if !unsupported.is_empty() {
            state
                .revocation_evictions
                .inner
                .lock()
                .await
                .unsupported_handoff
                .entry(key.clone())
                .or_default()
                .extend(unsupported);
        }
        if let (Some(designated), Some(attempt)) = (unsupported_outcome, attempt) {
            record_designated_handoff(
                state,
                &key,
                attempt,
                designated,
                s4::DesignatedHandoffOutcome::Unsupported,
            )
            .await;
        }
    }
}

/// #1581 (#1881 review): the dispatch of one hand-off after its advert
/// refresh. `Some(true)` sends it. `Some(false)` is the same definitive
/// lack the synchronous arm of [`dispatch_handoffs`] records: the
/// recipient joins the row's `unsupported_handoff` set and, for the
/// designated admin, its attempt records `Unsupported` (ADR 0110 §4).
/// `None` (the refresh brought no current advert) sends nothing and is
/// logged; the dispatch is not retried.
async fn refreshed_handoff_dispatch(
    state: Arc<AppState>,
    key: EvictionKey,
    recipient: [u8; 32],
    support: Option<bool>,
    payload: Vec<u8>,
    designated_attempt: Option<(EvictionKey, u64)>,
) {
    match support {
        Some(true) => {
            send_one_handoff(state, recipient, payload, designated_attempt).await;
        }
        Some(false) => {
            state
                .revocation_evictions
                .inner
                .lock()
                .await
                .unsupported_handoff
                .entry(key)
                .or_default()
                .insert(recipient);
            if let Some((key, attempt)) = designated_attempt {
                record_designated_handoff(
                    &state,
                    &key,
                    attempt,
                    recipient,
                    s4::DesignatedHandoffOutcome::Unsupported,
                )
                .await;
            }
        }
        None => {
            tracing::info!(
                group_id = %super::LogHexId::group(&key.stable_group_id),
                recipient = %x0x::logging::LogAgentId::from(&x0x::identity::AgentId(recipient)),
                designated = designated_attempt.is_some(),
                "ADR 0110 S4: the advert refresh brought no current eviction_handoff_v1 advert; the hand-off is not sent"
            );
        }
    }
}

/// Map one `send_direct` result of a designated-admin hand-off to its
/// §2 (L170–L173) outcome. Every `DmError` variant is matched by name,
/// so a new variant must be classified here before the code builds.
///
/// - `Ok` reached an authenticated exchange: `ExchangeReached`. Since
///   #2187 `send_direct` tries raw QUIC first for a connected peer, so `Ok`
///   can be a transport-only receive-pipeline ACK (the recipient's reader
///   drained the bytes), with no application ACK and no
///   `RecipientRejected` refusal possible on that path.
/// - `RecipientUpgradeRequired` is a definitive current eligibility
///   failure — the recipient's current verified advert lacks
///   `eviction_handoff_v1`, the same evidence as the pre-send
///   `Some(false)` read — so it is `Unsupported`.
/// - `RecipientRejected` (the designated admin's own acknowledgement that
///   its trust policy refused this sender) and the ADR-0043 pairing
///   denial (`RecipientPairingDenied`, `RecipientMachineRevoked`, or the legacy
///   `EnvelopeConstruction` with the `RECIPIENT_PAIRING_DENIED` prefix:
///   this node's policy refused the designated admin's machine) are
///   definitive policy refusals under
///   L171: `PolicyRefused`, the plain designated wait, never stored
///   (Engineer ruling, 4 Nov 2026 18:15 GMT).
/// - Every other error leaves the route unresolved: the missing-binding,
///   key-material, timeout, offline, disconnect and connectivity shapes
///   are transient or unknown-support, `ReceiverBackpressured` is a
///   transient "retry later" with nothing delivered, and the local
///   build, payload and idempotency failures are no answer from the
///   route at all — none is a definitive refusal by the designated
///   admin or by policy.
fn designated_send_outcome(
    result: &Result<x0x::dm::DmReceipt, x0x::dm::DmError>,
) -> s4::DesignatedHandoffOutcome {
    use s4::DesignatedHandoffOutcome as Outcome;
    use x0x::dm::DmError;
    let Err(error) = result else {
        return Outcome::ExchangeReached;
    };
    match error {
        DmError::RecipientUpgradeRequired { .. } => Outcome::Unsupported,
        DmError::RecipientRejected { .. } => Outcome::PolicyRefused,
        DmError::RecipientPairingDenied { .. } => Outcome::PolicyRefused,
        // #1597 item 4 (D70): this node's revocation set denies the
        // designated admin's machine, the same local policy refusal.
        DmError::RecipientMachineRevoked { .. } => Outcome::PolicyRefused,
        DmError::EnvelopeConstruction(message)
            if message.starts_with(x0x::dm::RECIPIENT_PAIRING_DENIED) =>
        {
            Outcome::PolicyRefused
        }
        // #1158: these two hold only share-grant and predecessor-offer
        // payloads, never this hand-off; unknown support is unresolved.
        DmError::EnvelopeConstruction(_)
        | DmError::RecipientCapabilityPending { .. }
        | DmError::RecipientCapabilityUnavailable { .. }
        | DmError::RecipientUndiscovered(_)
        | DmError::RecipientMachineChanged { .. }
        | DmError::RecipientKeyUnavailable(_)
        | DmError::RecipientKeyInvalid(_)
        | DmError::AckSemanticsUnavailable(_)
        | DmError::IdempotencyConflict(_)
        | DmError::RecipientRefusedPayload { .. }
        | DmError::Timeout { .. }
        | DmError::PeerLikelyOffline { .. }
        | DmError::PeerDisconnected { .. }
        | DmError::ReceiverBackpressured { .. }
        | DmError::LocalGossipUnavailable(_)
        | DmError::PayloadTooLarge { .. }
        | DmError::NoConnectivity(_)
        | DmError::PublishFailed(_)
        | DmError::NoRelayCandidate
        | DmError::RelayBuildFailed(_) => Outcome::Unresolved,
    }
}

/// Write one designated-admin hand-off outcome onto its row (§2,
/// L170–L173). `attempt` is the first-dispatch time of the attempt that
/// produced the outcome (L174): the write lands only while the row is
/// open and still runs that attempt. A send task that finishes after
/// the row completed or terminated never puts back the record the close
/// dropped, and a send task left over from before a reopen never labels
/// the fresh attempt. The outcome-bearing records persist in the `.evs`
/// v3 extension (§5); a routine `exchange_reached` stays in memory, so
/// it rewrites the sidecar only when it replaces a stored record.
async fn record_designated_handoff(
    state: &Arc<AppState>,
    key: &EvictionKey,
    attempt: u64,
    designated: [u8; 32],
    outcome: s4::DesignatedHandoffOutcome,
) {
    let recorded = {
        let mut inner = state.revocation_evictions.inner.lock().await;
        // A send that completes at or after W, or after the designation
        // moved to another admin, records nothing that lasts: the pass
        // would drop it at once (Engineer ruling, 4 Nov 2026 17:22 GMT),
        // so it never moves the file to v3 for one pass.
        let past_window = inner
            .budgets
            .get(key)
            .map_or(Duration::ZERO, |budget| budget.elapsed(Instant::now()))
            >= state.revocation_evictions.timing.designated_window;
        match inner.store.get_mut(key) {
            // An open row only: a send that completes after the row
            // completed or terminated must not put back the record that
            // the close dropped.
            Some(row) if row.phase.is_open() && row.first_dispatch_unix_ms == Some(attempt) => {
                let replaced = row.designated_handoff;
                row.designated_handoff = Some(s4::DesignatedHandoffRecord {
                    designated,
                    outcome,
                });
                row.retire_designated_handoff(row.designated, past_window);
                // The stored file changes only when the new or the
                // replaced record is an outcome-bearing one.
                let changes_file = [replaced, row.designated_handoff]
                    .into_iter()
                    .flatten()
                    .any(|record| record.outcome.persists());
                if changes_file {
                    inner.dirty = true;
                }
                changes_file
            }
            _ => false,
        }
    };
    if recorded {
        persist_obligations(state).await;
    }
}

/// Build the hand-off body of one row and its recipients (the eligible
/// admins of the current roster).
async fn build_handoff(
    state: &AppState,
    row: &ObligationRow,
) -> Option<(Vec<[u8; 32]>, s4::EvictionHandoffV1)> {
    let groups = state.named_groups.read().await;
    let info = groups
        .values()
        .find(|info| info.stable_group_id() == row.stable_group_id)?;
    let recipients = active_admins_of(info);
    let target_hex = hex::encode(row.target);
    let expired_certificate = row.expired_certificates.keys().next().map(|digest| {
        let certificate_bytes = info
            .members_v2
            .get(&target_hex)
            .and_then(|member| member.certificate.as_ref())
            .filter(|cert| x0x::groups::owner_cert::certificate_digest_hex(cert) == *digest)
            .and_then(|cert| bincode::serialize(cert).ok());
        s4::HandoffExpiredCertificate {
            certificate_digest: digest.clone(),
            certificate_bytes,
        }
    });
    let handoff = s4::EvictionHandoffV1 {
        stable_group_id: row.stable_group_id.clone(),
        target: row.target,
        observed_parent_head: info.state_hash.clone(),
        revocation_records: row
            .revocation_records
            .values()
            .take(s4::MAX_HANDOFF_REVOCATION_RECORDS)
            .cloned()
            .collect(),
        self_leave_commit: row.self_leave_commits.iter().next().cloned(),
        expired_certificate,
        renewed_certificate: None,
    };
    handoff.has_evidence().then_some((recipients, handoff))
}

/// The direct-message listener hands every `X0XEVH1` payload here.
pub(in crate::server) fn spawn_handoff_receipt(
    state: &Arc<AppState>,
    sender: x0x::identity::AgentId,
    verified: bool,
    payload: Vec<u8>,
) {
    if !verified {
        // The carrier could not bind the claimed agent to its machine.
        return;
    }
    let task_state = Arc::clone(state);
    let _spawned = state.spawn_detached(async move {
        receive_handoff(&task_state, sender, &payload).await;
    });
}

/// Verify a hand-off independently (§4): the sender is an Active member
/// of the group, this node is an Active admin, and every revocation record
/// verifies through the §1 choke point. Only a verified trigger schedules
/// work; the receipt time can only make T_obs earlier, never later.
async fn receive_handoff(state: &Arc<AppState>, sender: x0x::identity::AgentId, payload: &[u8]) {
    let handoff = match s4::decode_handoff(payload) {
        Ok(handoff) => handoff,
        Err(error) => {
            tracing::debug!(?error, "ADR 0110 S4: hand-off refused at decode");
            return;
        }
    };
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let sender_hex = hex::encode(sender.as_bytes());
    let target_hex = hex::encode(handoff.target);
    let target_cert = {
        let groups = state.named_groups.read().await;
        let Some(info) = groups
            .values()
            .find(|info| info.stable_group_id() == handoff.stable_group_id && !info.withdrawn)
        else {
            return;
        };
        let local_admin = info
            .active_members()
            .any(|member| member.agent_id == local_hex && member.role.at_least(GroupRole::Admin));
        let sender_member = info
            .active_members()
            .any(|member| member.agent_id == sender_hex);
        if !local_admin || !sender_member {
            return;
        }
        info.members_v2
            .get(&target_hex)
            .and_then(|member| member.certificate.clone())
    };
    let mut verified_any = false;
    for bytes in &handoff.revocation_records {
        let Ok(record) = bincode::deserialize::<x0x::revocation::RevocationRecord>(bytes) else {
            continue;
        };
        let names_target = matches!(
            &record.subject,
            x0x::revocation::RevokedSubject::Agent(agent) if agent.as_bytes() == &handoff.target
        );
        if !names_target {
            continue;
        }
        match state
            .agent
            .ingest_eviction_handoff_revocation(record, target_cert.as_ref())
            .await
        {
            Ok(true) => verified_any = true,
            Ok(false) => {}
            Err(error) => {
                tracing::debug!(%error, "ADR 0110 S4: hand-off revocation record refused");
            }
        }
    }
    // §4a (D155): a renewal from the seat's own agent after its cutoff.
    if let Some(bytes) = &handoff.renewed_certificate {
        if rebind::note_handoff_renewal(
            state,
            &handoff.stable_group_id,
            handoff.target,
            sender,
            bytes,
        )
        .await
        {
            verified_any = true;
        }
    }
    // §1a: verify and install the carried certificate, and keep the
    // hand-off until this node's own clock passes the raw `not_after`.
    if let Some(expired) = &handoff.expired_certificate {
        note_expiry_handoff(state, &handoff.stable_group_id, handoff.target, expired).await;
    }
    // Self-leave and expiry evidence is re-derived from this node's own
    // chain and clock (§1a: a hand-off never shortens another node's
    // expiry budget); the pass below picks it up.
    if verified_any || handoff.self_leave_commit.is_some() || handoff.expired_certificate.is_some()
    {
        revocation_eviction_pass(state).await;
        let key = EvictionKey::new(handoff.stable_group_id, handoff.target);
        let mut inner = state.revocation_evictions.inner.lock().await;
        if let Some(row) = inner.store.get_mut(&key) {
            let now_ms = now_unix_ms();
            let earliest = row
                .earliest_handoff_receipt_unix_ms
                .map_or(now_ms, |seen| seen.min(now_ms));
            if row.earliest_handoff_receipt_unix_ms != Some(earliest) {
                row.earliest_handoff_receipt_unix_ms = Some(earliest);
                inner.dirty = true;
            }
        }
    }
}

/// §1a hand-off evidence: the hand-off must name the seat's committed
/// digest. When this node lacks the bytes of that digest-only seat, the
/// carried bytes must hash to the digest and pass the existing owner
/// certificate check (signature, owner chain, agent binding; expiry is the
/// expected result). They are installed through the digest-anchored seat
/// hydrate. The hand-off is then kept for [`expiry_handoff_triggers`].
async fn note_expiry_handoff(
    state: &AppState,
    stable_group_id: &str,
    target: [u8; 32],
    expired: &s4::HandoffExpiredCertificate,
) {
    let target_hex = hex::encode(target);
    let (group_key, install) = {
        let groups = state.named_groups.read().await;
        let Some((group_key, info)) = groups
            .iter()
            .find(|(_, info)| info.stable_group_id() == stable_group_id)
        else {
            return;
        };
        let Some(owner) = info.policy.admission.owner_certified_user_id() else {
            return;
        };
        let Some(member) = info.members_v2.get(&target_hex) else {
            return;
        };
        let committed = member.certificate_digest.clone().or_else(|| {
            member
                .certificate
                .as_ref()
                .map(x0x::groups::owner_cert::certificate_digest_hex)
        });
        if committed.as_deref() != Some(expired.certificate_digest.as_str()) {
            return;
        }
        let install = if member.certificate.is_none() {
            let Some(cert) = verified_handoff_certificate(owner, &target_hex, expired) else {
                return;
            };
            Some(cert)
        } else {
            None
        };
        (group_key.clone(), install)
    };
    if let Some(cert) = install {
        let membership = super::group_membership_lock(state, &group_key).await;
        let _serialized = membership.lock().await;
        let pairs = vec![(target_hex.clone(), cert)];
        let outcome = super::persist_named_groups_mutation(state, |groups| {
            groups
                .get_mut(&group_key)
                .is_some_and(|info| info.hydrate_member_certificates(&pairs) > 0)
        })
        .await;
        if let Err(error) = outcome {
            tracing::warn!(%error, "ADR 0110 S4: hand-off certificate install failed");
            return;
        }
    }
    let key = EvictionKey::new(stable_group_id.to_string(), target);
    {
        let mut inner = state.revocation_evictions.inner.lock().await;
        if inner.expiry_handoffs.contains_key(&key) {
            return;
        }
        inner.expiry_handoffs.insert(
            key,
            ExpiryHandoff {
                certificate_digest: expired.certificate_digest.clone(),
                received_unix_ms: now_unix_ms(),
            },
        );
        inner.expiry_handoffs_dirty = true;
    }
    // §2: the verified receipt time is persisted before it is used.
    handoff_log::persist(state).await;
}

/// The carried certificate of an expiry hand-off, when its bytes hash to
/// the named digest and it verifies against the owner for `target_hex`.
fn verified_handoff_certificate(
    owner: &x0x::identity::UserId,
    target_hex: &str,
    expired: &s4::HandoffExpiredCertificate,
) -> Option<x0x::identity::AgentCertificate> {
    let bytes = expired.certificate_bytes.as_deref()?;
    let cert: x0x::identity::AgentCertificate = bincode::deserialize(bytes).ok()?;
    if x0x::groups::owner_cert::certificate_digest_hex(&cert) != expired.certificate_digest {
        return None;
    }
    let now_unix = now_unix_ms() / 1000;
    match x0x::groups::owner_cert::verify_cert_against_owner(
        owner, target_hex, &cert, false, now_unix,
    ) {
        Ok(()) | Err(x0x::groups::owner_cert::OwnerCertFailure::Expired) => Some(cert),
        Err(_) => None,
    }
}

/// §1a hand-off timing. A kept hand-off becomes a trigger once this node
/// selects the certificate it names and its clock has passed the raw
/// `not_after`; the returned time is T_obs (the later of the receipt and
/// that moment). A hand-off whose seat or committed certificate changed is
/// dropped; one still waiting for the clock or for the seat's bytes stays.
fn expiry_handoff_triggers(
    kept: &mut BTreeMap<EvictionKey, ExpiryHandoff>,
    groups: &[(String, GroupInfo)],
    now_unix_ms: u64,
) -> Vec<(EvictionKey, EvictionTrigger, Option<String>, u64)> {
    let now_unix = now_unix_ms / 1000;
    let mut out = Vec::new();
    kept.retain(|key, handoff| {
        let Some((info, member)) = groups
            .iter()
            .map(|(_, info)| info)
            .find(|info| {
                info.stable_group_id() == key.stable_group_id
                    && !info.withdrawn
                    && owner_certified(info)
            })
            .and_then(|info| {
                info.members_v2
                    .get(&hex::encode(key.target))
                    .map(|member| (info, member))
            })
            // Engineer ruling 1 Nov 2026 02:36 GMT: the creator seat never
            // opens expiry work (see `derive_triggers` §1a) — a hand-off
            // naming it is dropped, like one whose seat changed.
            .filter(|(info, member)| {
                member.state == GroupMemberState::Active
                    && member.agent_id != hex::encode(info.creator.as_bytes())
            })
        else {
            return false;
        };
        let Some((digest, not_after)) = selected_certificate_expiry(member) else {
            // Keep a digest-only seat that still waits for its bytes.
            return member.certificate.is_none()
                && member.certificate_digest.as_deref()
                    == Some(handoff.certificate_digest.as_str());
        };
        if digest != handoff.certificate_digest {
            return false;
        }
        if !s4::raw_expiry_passed(not_after, now_unix) {
            return true;
        }
        let observed_ms = handoff
            .received_unix_ms
            .max(not_after.saturating_add(1).saturating_mul(1000));
        out.push((
            key.clone(),
            EvictionTrigger::CertificateExpiry {
                certificate_digest: digest,
                not_after,
            },
            ce::seat_incarnation(info, &member.agent_id),
            observed_ms,
        ));
        false
    });
    out
}

// ─── §3 commit ─────────────────────────────────────────────────────────────

/// Run every commit the last evaluation allows (§3). Each runs through the
/// existing signed removal path, which takes the membership lock and
/// re-reads the head under it before it seals.
async fn drive_exclusions(state: &Arc<AppState>) {
    let now = Instant::now();
    let candidates: Vec<(EvictionKey, String, RowAction)> = {
        let inner = state.revocation_evictions.inner.lock().await;
        inner
            .evaluations
            .iter()
            .filter(|(key, evaluation)| {
                evaluation.action != RowAction::None
                    && inner
                        .store
                        .get(key)
                        .is_some_and(|row| row.phase == Phase::Pending)
                    && inner.next_attempt.get(*key).is_none_or(|at| *at <= now)
            })
            .map(|(key, evaluation)| {
                (
                    key.clone(),
                    evaluation.stable_group_key.clone(),
                    evaluation.action,
                )
            })
            .collect()
    };
    for (key, group_key, action) in candidates {
        match action {
            RowAction::CommitRemoval { rank } => {
                // §4a: with a verified renewal and every member capable,
                // the expiry worker rebinds instead of removing.
                if !rebind::try_admin_rebind(state, &key, &group_key).await {
                    commit_removal(state, &key, &group_key, rank).await;
                }
            }
            RowAction::SelfLeaveRekey { rank } => {
                // The responsive self-leave rekey (#1113, PR #1337) already
                // runs the crypto exclusion of a self-leaver's retained
                // leaf through its own durable outbox; S4 schedules it and
                // completes the row from the chain.
                tracing::debug!(
                    group_id = %super::LogHexId::group(&group_key),
                    rank,
                    "ADR 0110 S4: scheduling the responsive self-leave rekey"
                );
                if crypto_exclusion::gss_group(state, &group_key).await {
                    // #1508 review P1: a GSS group has no #1337 rekey
                    // pass; S4 commits the GSS `CryptoExclusionV1` itself.
                    crypto_exclusion::commit_gss(state, &key, &group_key).await;
                } else {
                    super::schedule_self_leave_rekey_if_idle(state, &group_key).await;
                }
                state
                    .revocation_evictions
                    .inner
                    .lock()
                    .await
                    .next_attempt
                    .insert(key, Instant::now() + S4_COMMIT_RETRY);
            }
            RowAction::None => {}
        }
    }
}

async fn commit_removal(state: &Arc<AppState>, key: &EvictionKey, group_key: &str, rank: usize) {
    let target_hex = hex::encode(key.target);
    // §2: re-read the head and the evidence just before every seal. The
    // evaluation that allowed this commit may be one pass old.
    if !group_head_synced(state, group_key).await {
        let mut inner = state.revocation_evictions.inner.lock().await;
        inner.attempt_wait.insert(
            key.clone(),
            WaitingState::cause(WaitingCause::WaitingForHeadSync),
        );
        inner
            .next_attempt
            .insert(key.clone(), Instant::now() + S4_WORKER_TICK);
        return;
    }
    // §5 transaction order: fsync a prepared `.evjournal` with the
    // evidence and the parent head, then run the unchanged legacy
    // roster/crypto transaction, then fsync the reconciled `.evs`.
    let (parent_head, next_revision) = {
        let groups = state.named_groups.read().await;
        match groups.get(group_key) {
            Some(info) => (
                info.state_hash.clone(),
                info.state_revision.saturating_add(1),
            ),
            None => return,
        }
    };
    let prepared = {
        let mut inner = state.revocation_evictions.inner.lock().await;
        // §2: an accepted queued ban is applied as a ban by this commit.
        let kind = if inner.queued_bans.contains_key(key) {
            ManualRequestKind::Ban
        } else {
            ManualRequestKind::Remove
        };
        let Some(row) = inner.store.get_mut(key) else {
            return;
        };
        if row.phase != Phase::Pending {
            return;
        }
        row.phase = Phase::Prepared;
        row.parent_head = Some(parent_head.clone());
        let journal = prepared_journal(row, parent_head, next_revision);
        // The row is `prepared` now, so the scope marks this run as the
        // worker's own removal (§1a/D135 cancellation).
        let scope = eviction_seal_scope(&inner.store, key);
        inner.dirty = true;
        Some((journal, kind, scope))
    };
    let Some((journal, kind, scope)) = prepared else {
        return;
    };
    let journal_path = evjournal_path(state, &key.stable_group_id);
    let journal_written = write_evjournal(&journal_path, &journal).await;
    let evs_durable = persist_obligations(state).await;
    if !journal_written || !evs_durable {
        let mut inner = state.revocation_evictions.inner.lock().await;
        if let Some(row) = inner.store.get_mut(key) {
            row.phase = Phase::Pending;
            row.parent_head = None;
        }
        inner.mark_not_durable(key);
        inner
            .next_attempt
            .insert(key.clone(), Instant::now() + S4_COMMIT_RETRY);
        drop(inner);
        remove_file_durably(&journal_path).await;
        return;
    }
    tracing::info!(
        group_id = %super::LogHexId::group(group_key),
        target = %super::LogHexId::agent(&target_hex),
        rank,
        "ADR 0110 S4: excluding a revoked or expired member"
    );
    let (status, body) = run_member_route(state, group_key, &target_hex, kind, scope).await;
    {
        let mut inner = state.revocation_evictions.inner.lock().await;
        if status == StatusCode::OK {
            if let Some(row) = inner.store.get_mut(key) {
                row.phase = Phase::CommittedDeliveryPending;
                // §5: the removal barrier saved the exact event's epoch; the
                // reply's `epoch` is the legacy MLS epoch (GSS) or absent
                // (bans), so it only fills a row the barrier left empty.
                if row.result_epoch.is_none() {
                    row.result_epoch = body.get("epoch").and_then(serde_json::Value::as_u64);
                }
            }
            inner.attempt_wait.remove(key);
            inner.queued_manual.remove(key);
            if kind == ManualRequestKind::Ban {
                inner.queued_bans.remove(key);
                inner.ban_next_attempt.remove(key);
            }
        } else {
            // §1a/D135: a rebind that landed meanwhile ended the row; a
            // refused attempt never reopens it.
            let mut cancelled = true;
            if let Some(row) = inner.store.get_mut(key) {
                if row.phase == Phase::Prepared {
                    row.phase = Phase::Pending;
                    row.parent_head = None;
                    cancelled = false;
                }
            }
            let error = body
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if error == "member_key_package_pending" {
                // §3: a miss never counts as an absent leaf; the existing
                // member-keyed catch-up was requested by the removal path.
                inner.attempt_wait.insert(
                    key.clone(),
                    WaitingState::cause(WaitingCause::WaitingForMemberKeyPackage),
                );
            } else if unexpected_refusal(status, cancelled, error) {
                tracing::warn!(
                    group_id = %super::LogHexId::group(group_key),
                    target = %super::LogHexId::agent(&target_hex),
                    %status,
                    error,
                    "ADR 0110 S4: exclusion attempt refused; retrying"
                );
            }
            inner
                .next_attempt
                .insert(key.clone(), Instant::now() + S4_COMMIT_RETRY);
        }
        inner.dirty = true;
    }
    // The legacy transaction is durable (or refused): reconcile the `.evs`
    // and only then retire the S4 journal. While the `.evs` is not durable
    // the journal is the only durable copy of a committed event (#1508
    // review P1); a restart adopts it.
    if persist_obligations(state).await {
        remove_file_durably(&journal_path).await;
    }
}

/// Whether a refused worker exclusion is worth a warning. A missing
/// group, a cancelled row and a `S4_SEAL_RECHECK_WAIT` refusal (its cause
/// is already the attempt state, [`prepared_removal_recheck`]) are not.
fn unexpected_refusal(status: StatusCode, cancelled: bool, error: &str) -> bool {
    status != StatusCode::NOT_FOUND && !cancelled && error != S4_SEAL_RECHECK_WAIT
}

tokio::task_local! {
    /// §3: set while the S4 worker runs one removal or ban through the
    /// existing route, so that route's `OwnerCertified` seal knows which
    /// other failing seats are open S4 work (see
    /// [`s4_eviction_seal_tolerates`]).
    static S4_EVICTION_SEAL: EvictionSealScope;

    /// #1973 (ADR 0110 §4b(1)): set while the promoted member seals its
    /// owner-recovery commit, so that seal tolerates the seated revoked
    /// non-admin members (see [`s4_eviction_seal_tolerates`]).
    static OWNER_RECOVERY_SEAL: RecoverySealScope;
}

/// The owner-recovery commit the current task seals (#1973).
#[derive(Debug, Clone)]
struct RecoverySealScope {
    stable_group_id: String,
    /// Lowercase hex of the Active, below-Admin seats of the working
    /// copy whose verified agent revocations this node holds.
    revoked_members: BTreeSet<String>,
    /// #2004: lowercase hex of the Active, below-Admin seats whose
    /// committed certificate's S4 expiry is due.
    expired_members: BTreeSet<String>,
}

/// #1973: the seats the owner-recovery seal tolerates. The recovery
/// commit removes only the revoked admins (ADR 0110 §4b(1)); a seated
/// revoked non-admin keeps its seat, and its own S4 row can only commit
/// under the eligible admin this recovery seats, so an all-clean
/// refusal would leave the two waits on each other forever. The
/// promoted member is verified not revoked by the mandate
/// (`recovery_member_ineligible`), and the mandate names every revoked
/// admin, so neither class can appear in this set.
///
/// #2004: the same holds for a below-Admin seat whose committed
/// certificate's expiry is due (the rule of its own S4 expiry row): its
/// expiry row also waits for an eligible admin. The creator seat is
/// exempt from expiry rows, so it is not collected. Such a seat keeps its
/// leaf for one epoch, and the owner-recovery egress refuses it
/// (`owner_recovery::recovery_write_allowed`), so the recovery epoch's
/// key never reaches it.
async fn owner_recovery_seal_scope(state: &AppState, next: &GroupInfo) -> RecoverySealScope {
    let revoked: BTreeSet<String> = {
        let set = state.agent.revocation_set();
        let revoked = set.read().await;
        next.active_members()
            .filter(|member| !member.role.at_least(GroupRole::Admin))
            .filter_map(|member| hex::decode(&member.agent_id).ok())
            .filter_map(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
            .filter(|id| revoked.is_agent_revoked(&x0x::identity::AgentId(*id)))
            .map(hex::encode)
            .collect()
    };
    let now_unix = x0x::groups::owner_cert::restore_clock_now();
    let creator_hex = hex::encode(next.creator.as_bytes());
    // The creator seat is exempt, as from its own S4 expiry row: no row
    // would ever remove it, so it is not tolerated as one.
    let expired: BTreeSet<String> = next
        .active_members()
        .filter(|member| !member.role.at_least(GroupRole::Admin))
        .filter(|member| member.agent_id != creator_hex)
        .filter(|member| x0x::groups::cert_rebind::seat_expiry_due(member, now_unix))
        .map(|member| member.agent_id.to_ascii_lowercase())
        .collect();
    RecoverySealScope {
        stable_group_id: next.stable_group_id().to_string(),
        revoked_members: revoked,
        expired_members: expired,
    }
}

/// Seal `seal` inside the owner-recovery seal scope (#1973).
async fn within_owner_recovery_seal_scope<R>(
    scope: RecoverySealScope,
    seal: impl std::future::Future<Output = R>,
) -> R {
    OWNER_RECOVERY_SEAL.scope(scope, seal).await
}

/// The S4 removal or ban that the current task runs.
#[derive(Debug, Clone)]
struct EvictionSealScope {
    stable_group_id: String,
    /// The lowercase hex of the excluded target.
    target_hex: String,
    /// Lowercase hex of the targets of the group's other open rows.
    pending_targets: BTreeSet<String>,
    /// The worker's own removal or ban of a `prepared` row
    /// ([`commit_removal`]), not a queued ban of an ended row.
    prepared_removal: bool,
}

fn eviction_seal_scope(store: &ObligationStore, key: &EvictionKey) -> EvictionSealScope {
    EvictionSealScope {
        stable_group_id: key.stable_group_id.clone(),
        target_hex: hex::encode(key.target),
        pending_targets: store
            .open_rows_for_group(&key.stable_group_id)
            .filter(|row| row.target != key.target)
            .map(|row| hex::encode(row.target))
            .collect(),
        prepared_removal: store
            .get(key)
            .is_some_and(|row| row.phase == Phase::Prepared),
    }
}

/// §3 and ADR-0038 B3: an `OwnerCertified` seal normally needs an
/// all-clean roster. When two or more seats of one group are revoked or
/// expired, the removal of the first leaves the others failing, and that
/// seal is refused, so no removal could ever land. ADR 0110 §3 lets Home
/// and other `OwnerCertified` groups use the `OwnerCertified` engine,
/// which evicts one member per sealed transition and seals each
/// transition while the later failing members are still seated
/// (`seal_commit_evicting`). This returns true, and the caller seals the
/// same way, only inside an S4 removal or ban whose working copy has
/// already excluded its target and when every remaining failing seat is
/// the target of another open S4 row of the same group. Each of those
/// rows then gets its own transition under its own designation and
/// timing. Any other failing seat keeps the all-clean refusal.
///
/// #1973 (ADR 0110 §4b(1)): the same tolerance answers inside an
/// owner-recovery commit for the failing seats that are Active,
/// below-Admin members with a verified revocation — their own S4 rows
/// can only commit under the admin the recovery seats, so the recovery
/// is the one transition that ends the group's no-admin wait.
pub(in crate::server) fn s4_eviction_seal_tolerates(info: &GroupInfo, failed: &[String]) -> bool {
    S4_EVICTION_SEAL
        .try_with(|scope| eviction_seal_tolerates(scope, info, failed))
        .unwrap_or(false)
        || OWNER_RECOVERY_SEAL
            .try_with(|scope| recovery_seal_tolerates(scope, info, failed))
            .unwrap_or(false)
}

/// #1023 (Engineer ruling 1 Nov 2026 02:36 GMT): inside an S4 removal or
/// ban, a HELD creator — its own expired certificate, reported
/// `DigestPending` — must not block the removal's seal. The pending
/// refusal exists for evidence convergence, and no fetch can renew the
/// creator's COMMITTED certificate, so the refusal would leave a revoked
/// member seated until a renewal that may never come. True only inside
/// an S4 seal of this group whose working copy has already excluded its
/// target and whose every digest-pending seat is a held creator;
/// ordinary seals keep the typed refusal (fail closed until the renewal
/// lands).
pub(in crate::server) fn s4_eviction_seal_passes_a_held_creator(
    info: &GroupInfo,
    digest_pending: &[String],
    now_unix: u64,
) -> bool {
    S4_EVICTION_SEAL
        .try_with(|scope| {
            scope.stable_group_id == info.stable_group_id()
                && !seat_target(info, &scope.target_hex)
                && !digest_pending.is_empty()
                && digest_pending
                    .iter()
                    .all(|hex| info.creator_expired_certificate_hold(hex, now_unix))
        })
        .unwrap_or(false)
}

fn eviction_seal_tolerates(scope: &EvictionSealScope, info: &GroupInfo, failed: &[String]) -> bool {
    scope.stable_group_id == info.stable_group_id()
        && !seat_target(info, &scope.target_hex)
        && !failed.is_empty()
        && failed
            .iter()
            .all(|hex| scope.pending_targets.contains(&hex.to_ascii_lowercase()))
}

/// #1973: an owner-recovery seal of this group tolerates every failing
/// seat that is one of its verified-revoked, below-Admin seats.
fn recovery_seal_tolerates(scope: &RecoverySealScope, info: &GroupInfo, failed: &[String]) -> bool {
    scope.stable_group_id == info.stable_group_id()
        && !failed.is_empty()
        && failed.iter().all(|hex| {
            let hex = hex.to_ascii_lowercase();
            scope.revoked_members.contains(&hex) || scope.expired_members.contains(&hex)
        })
}

/// Whether the current task runs the worker's own removal or ban of the
/// `prepared` row `key` ([`commit_removal`]).
fn s4_prepared_removal_of(key: &EvictionKey) -> bool {
    S4_EVICTION_SEAL
        .try_with(|scope| {
            scope.prepared_removal
                && scope.stable_group_id == key.stable_group_id
                && scope.target_hex == hex::encode(key.target)
        })
        .unwrap_or(false)
}

/// The typed reply to the worker's cancelled removal or ban (§1a/D135).
pub(in crate::server) fn s4_exclusion_cancelled_response() -> (StatusCode, Json<serde_json::Value>)
{
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({ "ok": false, "error": "s4_exclusion_cancelled" })),
    )
}

/// The S4 state of a removal or ban of `key`, read under the caller's
/// membership lock against the current committed `seat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockedRemoval {
    /// Not the worker's prepared removal: the legacy path runs unchanged.
    NotS4,
    /// The worker's prepared removal, still eligible.
    Prepared,
    /// The worker's removal, cancelled: the row ended or a rebind changed
    /// the seat's committed certificate.
    Cancelled,
}

async fn locked_removal_state(
    state: &AppState,
    key: &EvictionKey,
    seat: Option<&x0x::groups::GroupMember>,
) -> LockedRemoval {
    let now_unix = now_unix_ms() / 1000;
    let inner = state.revocation_evictions.inner.lock().await;
    match inner.store.get(key) {
        Some(row) if row.phase == Phase::Prepared && row.parent_head.is_some() => {
            if exclusion_still_eligible(row, seat, now_unix) {
                LockedRemoval::Prepared
            } else {
                LockedRemoval::Cancelled
            }
        }
        _ if s4_prepared_removal_of(key) => LockedRemoval::Cancelled,
        _ => LockedRemoval::NotS4,
    }
}

/// §1a/D135 (#1508 review): the remove and ban routes call this right
/// after they take the group's membership lock, on every plane. A rebind
/// commit takes the same lock, so none can land between this check and
/// the commit. Returns the `409` reply when the worker's removal or ban
/// is cancelled.
pub(in crate::server) async fn s4_exclusion_cancelled_under_lock(
    state: &AppState,
    group_key: &str,
    target_hex: &str,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let target = super::parse_agent_id_hex(target_hex).ok()?;
    let (stable, seat) = {
        let groups = state.named_groups.read().await;
        let info = groups.get(group_key)?;
        (
            info.stable_group_id().to_string(),
            // #1578 rc11 (audit): the join's key-only marker row reads
            // as no seat, exactly main's roster.
            info.members_v2
                .get(&hex::encode(target.as_bytes()))
                .filter(|member| !info.join_seat_key_marker_only(&member.agent_id))
                .cloned(),
        )
    };
    let key = EvictionKey::new(stable, *target.as_bytes());
    (locked_removal_state(state, &key, seat.as_ref()).await == LockedRemoval::Cancelled).then(
        || {
            tracing::info!(
                group_id = %super::LogHexId::group(group_key),
                target = %super::LogHexId::agent(target_hex),
                "ADR 0110 S4: the expiry removal is cancelled by a renewal; the seat stays"
            );
            s4_exclusion_cancelled_response()
        },
    )
}

/// §1a/D135 pre-seal re-check of a prepared row against the current
/// committed seat, run under the membership lock just before the removal
/// commits. An expiry-only row stays eligible only while the seat's
/// committed certificate is one that the row names and this node's clock
/// is past its raw `not_after`. A rebind (a new committed certificate)
/// cancels it. A renewal never cancels revocation or self-leave work.
fn exclusion_still_eligible(
    row: &ObligationRow,
    member: Option<&x0x::groups::GroupMember>,
    now_unix: u64,
) -> bool {
    let Some(member) = member.filter(|member| row.expiry_only() && is_seated(member.state)) else {
        return true;
    };
    let digest = match (&member.certificate, &member.certificate_digest) {
        (Some(cert), committed) => {
            let digest = x0x::groups::owner_cert::certificate_digest_hex(cert);
            if committed
                .as_deref()
                .is_some_and(|committed| committed != digest)
            {
                return false;
            }
            digest
        }
        (None, Some(committed)) => committed.clone(),
        (None, None) => return false,
    };
    row.expired_certificates
        .get(&digest)
        .is_some_and(|not_after| s4::raw_expiry_passed(*not_after, now_unix))
}

/// Run the existing signed remove or ban route for an S4 exclusion, under
/// the S4 eviction scope. Returns the status and the JSON body.
async fn run_member_route(
    state: &Arc<AppState>,
    group_key: &str,
    target_hex: &str,
    kind: ManualRequestKind,
    scope: EvictionSealScope,
) -> (StatusCode, serde_json::Value) {
    let actor =
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true });
    let path = Path((group_key.to_string(), target_hex.to_string()));
    let route = async {
        if kind == ManualRequestKind::Ban {
            super::ban_group_member(State(Arc::clone(state)), actor, path)
                .await
                .into_response()
        } else {
            super::remove_named_group_member(State(Arc::clone(state)), actor, path)
                .await
                .into_response()
        }
    };
    let response = S4_EVICTION_SEAL.scope(scope, route).await;
    let status = response.status();
    let body: serde_json::Value = match axum::body::to_bytes(response.into_body(), 1 << 20).await {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        Err(_) => serde_json::Value::Null,
    };
    (status, body)
}

/// §2: apply each accepted queued ban whose row no longer has open work:
/// the designated (or another) admin's removal landed, or the row ended.
/// The ban runs through the existing ban route, so the target cannot
/// renew and rejoin. A ban that this node cannot apply yet (not an admin,
/// head not synced, route refused) stays queued and durable.
async fn drive_queued_bans(state: &Arc<AppState>) {
    // §5: a queued ban is S4 work; it waits for host commit.
    if !host_commit_gate_open(state) {
        return;
    }
    let now = Instant::now();
    let due: Vec<EvictionKey> = {
        let inner = state.revocation_evictions.inner.lock().await;
        inner
            .queued_bans
            .keys()
            .filter(|key| {
                inner.store.get(key).is_none_or(|row| !row.phase.is_open())
                    && inner.ban_next_attempt.get(*key).is_none_or(|at| *at <= now)
            })
            .cloned()
            .collect()
    };
    if due.is_empty() {
        return;
    }
    let groups = snapshot_groups(state).await;
    let local = *state.agent.agent_id().as_bytes();
    let mut changed = false;
    for key in due {
        let found = groups
            .iter()
            .find(|(_, info)| info.stable_group_id() == key.stable_group_id);
        let target_hex = hex::encode(key.target);
        let settled = found.is_none_or(|(_, info)| {
            info.withdrawn
                || info
                    .members_v2
                    .get(&target_hex)
                    .is_some_and(|member| member.state == GroupMemberState::Banned)
        });
        if settled {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner.queued_bans.remove(&key);
            inner.ban_next_attempt.remove(&key);
            inner.dirty = true;
            changed = true;
            continue;
        }
        let Some((group_key, info)) = found else {
            continue;
        };
        let ready =
            active_admins_of(info).contains(&local) && group_head_synced(state, group_key).await;
        if !ready {
            state
                .revocation_evictions
                .inner
                .lock()
                .await
                .ban_next_attempt
                .insert(key.clone(), Instant::now() + S4_COMMIT_RETRY);
            continue;
        }
        let scope = {
            let inner = state.revocation_evictions.inner.lock().await;
            eviction_seal_scope(&inner.store, &key)
        };
        let (status, body) =
            run_member_route(state, group_key, &target_hex, ManualRequestKind::Ban, scope).await;
        let mut inner = state.revocation_evictions.inner.lock().await;
        if status == StatusCode::OK {
            inner.queued_bans.remove(&key);
            inner.ban_next_attempt.remove(&key);
            inner.dirty = true;
            changed = true;
        } else {
            tracing::warn!(
                group_id = %super::LogHexId::group(group_key),
                target = %super::LogHexId::agent(&target_hex),
                %status,
                error = body.get("error").and_then(serde_json::Value::as_str).unwrap_or_default(),
                "ADR 0110 S4: a queued manual ban could not be applied yet; retrying"
            );
            // #1540: a TreeKEM ban of a target with no leaf is roster-only
            // and runs through the same route. It waits only while an
            // Active member's advert lacks `roster_only_ban_v1`, which an
            // upgrade ends, so that refusal retries slowly.
            let upgrade_wait = body.get("error").and_then(serde_json::Value::as_str)
                == Some(super::ROSTER_ONLY_BAN_UPGRADE_WAIT);
            let retry = if upgrade_wait {
                S4_RECEIVER_UPGRADE_BAN_RETRY
            } else {
                S4_COMMIT_RETRY
            };
            inner
                .ban_next_attempt
                .insert(key.clone(), Instant::now() + retry);
        }
    }
    if changed {
        persist_obligations(state).await;
    }
}

fn prepared_journal(row: &ObligationRow, parent_head: String, next_revision: u64) -> EvJournalV1 {
    let mut txid = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut txid);
    let mut evidence: Vec<[u8; 32]> = row.revocation_hashes.iter().copied().collect();
    evidence.extend(
        row.self_leave_commits
            .iter()
            .chain(row.expired_certificates.keys())
            .map(|text| *blake3::hash(text.as_bytes()).as_bytes()),
    );
    EvJournalV1 {
        txid,
        stable_group_id: row.stable_group_id.clone(),
        target: row.target,
        parent_head,
        next_revision,
        result_epoch: None,
        evidence,
        // The legacy removal path adds its exact event before it commits
        // (`removal_journal::prepare_committed_removal`).
        outgoing_event: Vec::new(),
        result_head: None,
    }
}

// ─── §4 crypto-only exclusion: S4 row transitions ──────────────────────────

/// §2 for the responsive self-leave rekey: whether this node's ranked
/// fallback time for an open crypto-only row of `stable_group_id` has
/// passed. The #1337 pass lets only the lowest active admin commit; S4
/// adds the ranked fallback after W. With `target`, only that target's
/// own row counts (#1508 review P1): the fallback time of an older
/// departure never authorizes a fresh one. Without it, the answer only
/// lets the pass look for the leaf; the seal asks again for its target.
pub(super) async fn s4_self_leave_fallback_allowed(
    state: &AppState,
    stable_group_id: &str,
    target: Option<&[u8; 32]>,
) -> bool {
    let inner = state.revocation_evictions.inner.lock().await;
    inner.evaluations.iter().any(|(key, evaluation)| {
        key.stable_group_id == stable_group_id
            && target.is_none_or(|target| &key.target == target)
            && inner
                .store
                .get(key)
                .is_some_and(|row| row.phase == Phase::Pending)
            && matches!(evaluation.action, RowAction::SelfLeaveRekey { rank } if rank > 0)
            && matches!(
                evaluation.permission,
                Some(CommitPermission::Fallback { .. })
            )
    })
}

/// Record the D76 holders of one row (empty clears the hold).
async fn note_receiver_upgrade_hold(state: &AppState, key: &EvictionKey, holders: Vec<[u8; 32]>) {
    let mut inner = state.revocation_evictions.inner.lock().await;
    if holders.is_empty() {
        inner.ce.holders.remove(key);
        return;
    }
    let mut waiting = WaitingState::cause(WaitingCause::WaitingForReceiverUpgrade);
    waiting.named = holders.clone();
    inner.ce.holders.insert(key.clone(), holders);
    if inner.store.set_waiting(key, Some(waiting)) {
        inner.dirty = true;
    }
}

/// §5 step 1 of a crypto-only exclusion: make sure the row exists, move it
/// to `prepared` with the exact outgoing frame, fsync the `.evjournal`,
/// then the `.evs`. Returns whether both are durable; on failure the row
/// returns to `pending` and the journal is removed.
async fn prepare_crypto_exclusion(
    state: &AppState,
    key: &EvictionKey,
    journal: &EvJournalV1,
    incarnation: Option<String>,
) -> bool {
    let now_ms = now_unix_ms();
    {
        let runtime = &state.revocation_evictions;
        let mut inner = runtime.inner.lock().await;
        let outcome = inner.store.intake(
            key,
            EvictionTrigger::SelfLeave {
                commit_hash: journal.parent_head.clone(),
            },
            incarnation.as_deref(),
            now_ms,
            runtime.boot_id,
        );
        if matches!(outcome, IntakeOutcome::Created | IntakeOutcome::Reopened) {
            inner.budgets.insert(
                key.clone(),
                RowBudget::resume(Duration::ZERO, Instant::now()),
            );
        }
        let Some(row) = inner.store.get_mut(key) else {
            return false;
        };
        row.phase = Phase::Prepared;
        row.termination = None;
        row.completed_at_unix_ms = None;
        row.parent_head = Some(journal.parent_head.clone());
        row.result_head = journal.result_head.clone();
        row.result_epoch = journal.result_epoch;
        row.outgoing_event = Some(journal.outgoing_event.clone());
        inner.dirty = true;
    }
    let path = evjournal_path(state, &key.stable_group_id);
    let written = write_evjournal(&path, journal).await;
    let durable = written && persist_obligations(state).await;
    if !durable {
        abandon_crypto_exclusion(state, key).await;
    }
    durable
}

/// The legacy transaction did not commit: the row returns to `pending`,
/// the speculative preparation is abandoned and the journal retired.
async fn abandon_crypto_exclusion(state: &AppState, key: &EvictionKey) {
    {
        let mut inner = state.revocation_evictions.inner.lock().await;
        if let Some(row) = inner.store.get_mut(key) {
            row.phase = Phase::Pending;
            row.parent_head = None;
            row.result_head = None;
            row.result_epoch = None;
            row.outgoing_event = None;
        }
        inner.mark_not_durable(key);
        inner
            .next_attempt
            .insert(key.clone(), Instant::now() + S4_COMMIT_RETRY);
    }
    // The journal goes only after the `.evs` holds the change (#1508
    // review P1); a restart reconciles a kept journal with the chain.
    if persist_obligations(state).await {
        remove_file_durably(&evjournal_path(state, &key.stable_group_id)).await;
    }
}

/// §5 last steps: the legacy transaction is durable. The row moves to
/// `committed_delivery_pending`, its delivery starts, the `.evs` is
/// reconciled and only then is the journal retired.
#[allow(clippy::too_many_arguments)]
async fn committed_crypto_exclusion(
    state: &AppState,
    key: &EvictionKey,
    result_head: &str,
    result_epoch: u64,
    next_revision: u64,
    bytes: Vec<u8>,
    recipients: Vec<[u8; 32]>,
) {
    {
        let mut inner = state.revocation_evictions.inner.lock().await;
        if let Some(row) = inner.store.get_mut(key) {
            row.phase = Phase::CommittedDeliveryPending;
            row.result_head = Some(result_head.to_string());
            row.result_epoch = Some(result_epoch);
            row.waiting = None;
        }
        inner.ce.holders.remove(key);
        inner.attempt_wait.remove(key);
        inner.queued_manual.remove(key);
        crypto_exclusion::new_delivery(
            &mut inner.ce,
            key,
            result_head,
            next_revision,
            Arc::new(bytes),
            recipients,
            false,
        );
        inner.dirty = true;
    }
    // As in `commit_removal`: the journal is the durable copy of the
    // committed frame until the `.evs` holds `committed_delivery_pending`.
    if persist_obligations(state).await {
        remove_file_durably(&evjournal_path(state, &key.stable_group_id)).await;
    }
}

/// §5 step 1 of a multi-target `CryptoExclusionV2` batch: move every target row
/// to `prepared` with the shared `X0XCE2` frame, fsync the v2 `.evjournal`
/// (`X0XEVJ2\0`), then `.evs`. On failure all batch rows return to `pending`
/// and the journal is retired.
async fn prepare_crypto_exclusion_batch(
    state: &AppState,
    targets: &[(EvictionKey, Option<String>)],
    journal: &EvJournalV2,
) -> bool {
    let Some((first_key, _)) = targets.first() else {
        return false;
    };
    let now_ms = now_unix_ms();
    {
        let runtime = &state.revocation_evictions;
        let mut inner = runtime.inner.lock().await;
        for (key, incarnation) in targets {
            let outcome = inner.store.intake(
                key,
                EvictionTrigger::SelfLeave {
                    commit_hash: journal.parent_head.clone(),
                },
                incarnation.as_deref(),
                now_ms,
                runtime.boot_id,
            );
            if matches!(outcome, IntakeOutcome::Created | IntakeOutcome::Reopened) {
                inner.budgets.insert(
                    key.clone(),
                    RowBudget::resume(Duration::ZERO, Instant::now()),
                );
            }
        }
        if !targets
            .iter()
            .all(|(key, _)| inner.store.get(key).is_some())
        {
            return false;
        }
        for (key, _) in targets {
            if let Some(row) = inner.store.get_mut(key) {
                row.phase = Phase::Prepared;
                row.termination = None;
                row.completed_at_unix_ms = None;
                row.parent_head = Some(journal.parent_head.clone());
                row.result_head = journal.result_head.clone();
                row.result_epoch = journal.result_epoch;
                row.outgoing_event = Some(journal.outgoing_event.clone());
            }
        }
        inner.dirty = true;
    }
    let path = evjournal_path(state, &first_key.stable_group_id);
    let written = write_evjournal_any(&path, &EvJournal::V2(journal.clone())).await;
    let durable = written && persist_obligations(state).await;
    if !durable {
        let keys: Vec<EvictionKey> = targets.iter().map(|(key, _)| key.clone()).collect();
        abandon_crypto_exclusion_batch(state, &keys).await;
    }
    durable
}

async fn abandon_crypto_exclusion_batch(state: &AppState, keys: &[EvictionKey]) {
    let Some(first_key) = keys.first() else {
        return;
    };
    {
        let mut inner = state.revocation_evictions.inner.lock().await;
        let retry_at = Instant::now() + S4_COMMIT_RETRY;
        for key in keys {
            if let Some(row) = inner.store.get_mut(key) {
                row.phase = Phase::Pending;
                row.parent_head = None;
                row.result_head = None;
                row.result_epoch = None;
                row.outgoing_event = None;
            }
            inner.mark_not_durable(key);
            inner.next_attempt.insert(key.clone(), retry_at);
        }
    }
    if persist_obligations(state).await {
        remove_file_durably(&evjournal_path(state, &first_key.stable_group_id)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn committed_crypto_exclusion_batch(
    state: &AppState,
    keys: &[EvictionKey],
    result_head: &str,
    result_epoch: u64,
    next_revision: u64,
    bytes: Vec<u8>,
    recipients: Vec<[u8; 32]>,
) {
    let Some(first_key) = keys.first() else {
        return;
    };
    let shared_bytes = Arc::new(bytes);
    {
        let mut inner = state.revocation_evictions.inner.lock().await;
        for key in keys {
            if let Some(row) = inner.store.get_mut(key) {
                row.phase = Phase::CommittedDeliveryPending;
                row.result_head = Some(result_head.to_string());
                row.result_epoch = Some(result_epoch);
                row.waiting = None;
            }
            inner.ce.holders.remove(key);
            inner.attempt_wait.remove(key);
            inner.queued_manual.remove(key);
            crypto_exclusion::new_delivery(
                &mut inner.ce,
                key,
                result_head,
                next_revision,
                Arc::clone(&shared_bytes),
                recipients.clone(),
                false,
            );
        }
        inner.dirty = true;
    }
    if persist_obligations(state).await {
        remove_file_durably(&evjournal_path(state, &first_key.stable_group_id)).await;
    }
}

/// §3 restart: reconcile every row that holds a saved crypto-only frame
/// (from the `.evs` or a prepared `.evjournal`) against the loaded,
/// verified chain. Never publish a saved frame over a competing branch.
async fn resume_crypto_exclusions(
    state: &AppState,
    store: &mut ObligationStore,
    journals: &HashMap<EvictionKey, Arc<EvJournal>>,
    ce_state: &mut crypto_exclusion::CeState,
) {
    let groups = snapshot_groups(state).await;
    let local = *state.agent.agent_id().as_bytes();
    // Adopt landed journal frames whose rows were absent from `.evs` (e.g. crash
    // after journal + legacy commit before `.evs` was rewritten, or rebuilt `.evs`).
    let now_ms = now_unix_ms();
    let boot_id = state.revocation_evictions.boot_id;
    for (key, journal) in journals {
        if store.get(key).is_some() {
            continue;
        }
        let frame = journal.outgoing_event();
        if frame.is_empty() {
            continue;
        }
        let Some((parent_head, result_head, _)) = crypto_exclusion::saved_frame_heads(frame) else {
            continue;
        };
        let Some((_, info)) = groups
            .iter()
            .find(|(_, info)| info.stable_group_id() == key.stable_group_id)
        else {
            continue;
        };
        if matches!(
            crypto_exclusion::classify_saved_frame(info, &parent_head, &result_head),
            crypto_exclusion::SavedFrameState::CurrentHead
                | crypto_exclusion::SavedFrameState::Superseded
        ) {
            let incarnation = info
                .members_v2
                .get(&hex::encode(key.target))
                .and_then(|member| member.treekem_key_package_hash.clone());
            store.intake(
                key,
                EvictionTrigger::SelfLeave {
                    commit_hash: parent_head,
                },
                incarnation.as_deref(),
                now_ms,
                boot_id,
            );
        }
    }
    let saved: Vec<(EvictionKey, Vec<u8>)> = store
        .rows()
        .filter(|row| row.phase.is_open())
        .filter_map(|row| {
            let key = row.key();
            let journal_frame = journals
                .get(&key)
                .map(|journal| journal.outgoing_event().to_vec())
                .filter(|frame| !frame.is_empty());
            journal_frame
                .or_else(|| row.outgoing_event.clone())
                .filter(|frame| !frame.is_empty())
                .map(|frame| (key, frame))
        })
        .collect();
    for (key, frame) in saved {
        let Some((parent_head, result_head, next_revision)) =
            crypto_exclusion::saved_frame_heads(&frame)
        else {
            continue;
        };
        let frame_targets: BTreeSet<[u8; 32]> = ce::decode_any_frame(&frame)
            .ok()
            .map(|decoded| decoded.target_ids().into_iter().collect())
            .unwrap_or_else(|| BTreeSet::from([key.target]));
        let Some(info) = groups
            .iter()
            .map(|(_, info)| info)
            .find(|info| info.stable_group_id() == key.stable_group_id)
        else {
            continue;
        };
        let classified = crypto_exclusion::classify_saved_frame(info, &parent_head, &result_head);
        let Some(row) = store.get_mut(&key) else {
            continue;
        };
        // The recipients of a resumed delivery: the Active members other
        // than this node and every target excluded by this frame.
        let recipients_of = |info: &GroupInfo| -> Vec<[u8; 32]> {
            info.active_members()
                .filter_map(|member| super::parse_agent_id_hex(&member.agent_id).ok())
                .map(|agent| *agent.as_bytes())
                .filter(|id| *id != local && !frame_targets.contains(id))
                .collect()
        };
        match classified {
            crypto_exclusion::SavedFrameState::CurrentHead => {
                row.phase = Phase::CommittedDeliveryPending;
                row.result_head = Some(result_head.clone());
                row.outgoing_event = Some(frame.clone());
                let recipients = recipients_of(info);
                crypto_exclusion::new_delivery(
                    ce_state,
                    &key,
                    &result_head,
                    next_revision,
                    Arc::new(frame),
                    recipients.clone(),
                    true,
                );
                // #1663 review round 4 (Claude, 30 Oct): the in-memory
                // share debt died with the process; re-arm it for the
                // republished seats so the resumed delivery still can not
                // complete on a restored head.
                crypto_exclusion::arm_resumed_share_debts(ce_state, &key, info, &recipients);
            }
            crypto_exclusion::SavedFrameState::Superseded => {
                // #1574 item 3: a later commit that kept the rotated
                // secret did not end this delivery in the live rule
                // (`drive_deliveries` keeps it while the secret is
                // current, because a GSS survivor installs the frame only
                // with its sealed share). Restart the delivery the same
                // way: its first synced round seals the share again, and
                // the row completes on survivor convergence like every
                // committed exclusion, not on the chain proof alone.
                if crypto_exclusion::superseded_gss_delivery_kept(
                    info,
                    crypto_exclusion::frame_gss_epoch(&frame),
                ) {
                    row.phase = Phase::CommittedDeliveryPending;
                    row.result_head = Some(result_head.clone());
                    row.outgoing_event = Some(frame.clone());
                    let recipients = recipients_of(info);
                    crypto_exclusion::new_delivery(
                        ce_state,
                        &key,
                        &result_head,
                        next_revision,
                        Arc::new(frame),
                        recipients.clone(),
                        true,
                    );
                    // As CurrentHead above (#1663 review round 4).
                    crypto_exclusion::arm_resumed_share_debts(ce_state, &key, info, &recipients);
                } else {
                    // A later epoch change ended it (the live rule drops
                    // the delivery on the same condition): the frame is
                    // old crypto material, never resent. The evidence is
                    // enough — the result commit is on the verified chain,
                    // the frame stays in the row as §4 catch-up evidence
                    // (a catch-up ask serves it and re-seals the current
                    // secret), and completion still needs the verified
                    // rotation proof. The next pass re-derives it.
                    row.phase = Phase::CommittedDeliveryPending;
                    row.result_head = Some(result_head);
                    row.outgoing_event = Some(frame);
                }
            }
            crypto_exclusion::SavedFrameState::Abandoned => {
                row.phase = Phase::Pending;
                row.parent_head = None;
                row.result_head = None;
                row.result_epoch = None;
                row.outgoing_event = None;
            }
            crypto_exclusion::SavedFrameState::Fork => {
                // Keep the frame as fork evidence; never publish it.
                row.outgoing_event = Some(frame);
                ce_state.fork.insert(key.clone());
                tracing::warn!(
                    group_id = %super::LogHexId::group(&key.stable_group_id),
                    target = %super::LogHexId::agent(&hex::encode(key.target)),
                    "ADR 0110 S4: a saved crypto-only exclusion meets a competing branch; waiting for fork resolution"
                );
            }
            crypto_exclusion::SavedFrameState::Unknown => {
                // Keep the frame; the head-sync wait decides later.
                row.outgoing_event = Some(frame);
                let mut waiting = WaitingState::cause(WaitingCause::WaitingForHeadSync);
                waiting.named = Vec::new();
                row.waiting = Some(waiting);
            }
        }
    }
}

// ─── §5 persistence ────────────────────────────────────────────────────────

fn evs_path(state: &AppState) -> PathBuf {
    state.data_dir.join(s4::EVS_FILE_NAME)
}

/// `<data_dir>/treekem/<stable-group-id>.evjournal`. A stable ID that is
/// not a plain file stem is hashed so it can never escape the directory.
fn evjournal_path(state: &AppState, stable_group_id: &str) -> PathBuf {
    let stem_ok = !stable_group_id.is_empty()
        && stable_group_id.len() <= 128
        && stable_group_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let stem = if stem_ok {
        stable_group_id.to_string()
    } else {
        hex::encode(blake3::hash(stable_group_id.as_bytes()).as_bytes())
    };
    state
        .treekem_dir
        .join(format!("{stem}.{}", s4::EVJOURNAL_EXTENSION))
}

/// Write the `.evs` sidecar when the store changed (§5). Returns whether
/// the store is durable afterwards (memory-only counts as durable for
/// evidence held elsewhere).
///
/// Writers are serialized by `evs_writer`, and the state lock is not held
/// across the disk I/O, so other tasks change rows while a write runs.
/// [`begin_persist`] takes the snapshot and clears `dirty` under the state
/// lock; [`finish_persist`] retires only the changes that snapshot covered.
/// A change made during the write keeps `dirty` set and stays in
/// `not_durable`, so it is never reported durable before a later write
/// covers it.
async fn persist_obligations(state: &AppState) -> bool {
    let runtime = &state.revocation_evictions;
    let _writer = runtime.evs_writer.lock().await;
    // #1597 item 5c: before the startup load the file still holds the
    // previous boot's rows, which memory does not, so nothing is written
    // and the answer is "not durable". The load then replaces the store
    // (rows and queued bans) with the file: a change made before it is not
    // carried. The daemon awaits the load before it serves the API, so no
    // request can make one; a trigger re-derives from its durable source
    // on the next pass. Only the `.evh` load merges memory with the file.
    if runtime.load_pending() {
        return false;
    }
    let snapshot = {
        let mut inner = runtime.inner.lock().await;
        match begin_persist(&mut inner, host_commit_gate_open(state)) {
            Ok(snapshot) => snapshot,
            Err(durable) => return durable,
        }
    };
    let path = evs_path(state);
    let result = write_bytes_durably(&path, &snapshot.bytes, None).await;
    if let Err(error) = &result {
        tracing::warn!(
            %error,
            path = %path.display(),
            "ADR 0110 S4: obligation sidecar write failed (waiting_for_durable_intake)"
        );
    }
    let mut inner = runtime.inner.lock().await;
    finish_persist(&mut inner, snapshot.change_seq, result.is_ok())
}

/// The bytes one `.evs` write puts on disk, and the change counter they
/// cover.
struct PersistSnapshot {
    bytes: Vec<u8>,
    change_seq: u64,
}

/// Take the snapshot of one `.evs` write under the state lock. `Err`
/// carries the durability answer when no write is needed or possible.
fn begin_persist(inner: &mut S4Inner, gate_open: bool) -> Result<PersistSnapshot, bool> {
    if !inner.dirty {
        return Err(inner.not_durable.is_empty());
    }
    if !inner.sidecar.state.writable() {
        // Memory-only (ADR 0108 §5a): never rewrite a newer or
        // unreadable file.
        inner.dirty = false;
        return Err(true);
    }
    if !gate_open {
        return Err(false);
    }
    if inner.store.is_empty() && inner.queued_bans.is_empty() && !inner.file_exists {
        // Created lazily on the first verified trigger persist.
        inner.dirty = false;
        return Err(true);
    }
    let rows = inner.store.to_rows();
    // §5 v3 (Engineer rulings, 4 Nov 2026 08:25 and 17:22 GMT): only
    // the outcome-bearing records ride the extension. A routine
    // `exchange_reached` (every successful designated send) and a
    // `policy_refused` never reach the file, and the pass drops a
    // record at W and on a designation change, as a completion,
    // termination or reopen does. So the store is v3 only while some
    // open row is inside W with an `unresolved` or `unsupported`
    // outcome against its current designated admin. That is not rare:
    // it is the usual state while a designated admin is offline (most
    // send failures record `unresolved`). An older binary that starts
    // on a v3 file reads it as a newer format and runs S4 memory-only
    // (ADR 0108 §5a): it never rewrites a newer file, so the file stays
    // v3, byte-identical, and that binary stays memory-only for its
    // whole run, until a v3-reading binary runs again and returns the
    // file to v1/v2 (no later than the next pass past W).
    let handoffs: Vec<s4::DesignatedHandoffV3> = rows
        .iter()
        .filter_map(|row| {
            row.designated_handoff
                .filter(|record| record.outcome.persists())
                .map(|record| s4::DesignatedHandoffV3 {
                    stable_group_id: row.stable_group_id.clone(),
                    target: row.target,
                    record,
                })
        })
        .collect();
    let body = EvsBodyV1 {
        rebuilt_from: inner.rebuilt_from.clone(),
        rows,
    };
    let queued_bans: Vec<QueuedBanV1> = inner
        .queued_bans
        .iter()
        .map(|(key, queued_at_unix_ms)| QueuedBanV1 {
            stable_group_id: key.stable_group_id.clone(),
            target: key.target,
            queued_at_unix_ms: *queued_at_unix_ms,
        })
        .collect();
    match s4::encode_evs_with_extensions(&body, &queued_bans, &handoffs) {
        Ok(bytes) => {
            inner.dirty = false;
            Ok(PersistSnapshot {
                bytes,
                change_seq: inner.change_seq,
            })
        }
        Err(error) => {
            tracing::error!(%error, "ADR 0110 S4: cannot encode the obligation sidecar");
            Err(false)
        }
    }
}

/// Record the result of the write that `begin_persist` prepared. Only the
/// changes up to `covered_seq` become durable; a failed write leaves the
/// store dirty for the next writer.
fn finish_persist(inner: &mut S4Inner, covered_seq: u64, written: bool) -> bool {
    if !written {
        inner.dirty = true;
        return false;
    }
    inner.file_exists = true;
    inner.not_durable.retain(|_, seq| *seq > covered_seq);
    true
}

/// Temp write, fsync, atomic rename and directory fsync (§5).
///
/// The temp file is created owner-only (`0600`) before any byte goes in,
/// whatever the umask: S3/S4 sidecars can hold private key material
/// (ADR 0012). The rename keeps that mode.
pub(super) async fn write_bytes_durably(
    path: &FsPath,
    bytes: &[u8],
    temp_txid: Option<&[u8; 16]>,
) -> std::io::Result<()> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("s4");
    let suffix = match temp_txid {
        Some(txid) => hex::encode(txid),
        None => {
            if crate::w3h_inline::shim_active() {
                // `thread_rng` is one stream for the whole thread. Which
                // task draws first would move later bytes (#1245).
                static TEMP_SUFFIX: std::sync::atomic::AtomicU64 =
                    std::sync::atomic::AtomicU64::new(1);
                let n = TEMP_SUFFIX.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                hex::encode(n.to_le_bytes())
            } else {
                let mut random = [0u8; 8];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut random);
                hex::encode(random)
            }
        }
    };
    let temp = path.with_file_name(format!("{file_name}.tmp-{suffix}"));
    crate::secret_file::write_staged_secret_file(&temp, bytes).await?;
    if let Err(error) = crate::w3h_inline::fs::rename(&temp, path).await {
        let _ = crate::w3h_inline::fs::remove_file(&temp).await;
        return Err(error);
    }
    sync_dir_of(path).await
}

pub(super) async fn sync_dir_of(path: &FsPath) -> std::io::Result<()> {
    let path = path.to_path_buf();
    if crate::w3h_inline::shim_active() {
        return super::sync_parent_dir_for_path(&path);
    }
    tokio::task::spawn_blocking(move || super::sync_parent_dir_for_path(&path))
        .await
        .map_err(std::io::Error::other)?
}

async fn write_evjournal(path: &FsPath, journal: &EvJournalV1) -> bool {
    let bytes = match s4::encode_evjournal(journal) {
        Ok(bytes) => bytes,
        Err(error) => {
            tracing::error!(%error, "ADR 0110 S4: cannot encode the prepare journal");
            return false;
        }
    };
    match write_bytes_durably(path, &bytes, None).await {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "ADR 0110 S4: prepare journal write failed");
            false
        }
    }
}

async fn write_evjournal_any(path: &FsPath, journal: &EvJournal) -> bool {
    let bytes = match s4::encode_evjournal_any(journal) {
        Ok(bytes) => bytes,
        Err(error) => {
            tracing::error!(%error, "ADR 0110 S4: cannot encode the prepare journal");
            return false;
        }
    };
    match write_bytes_durably(path, &bytes, None).await {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "ADR 0110 S4: prepare journal write failed");
            false
        }
    }
}

async fn remove_file_durably(path: &FsPath) {
    match crate::w3h_inline::fs::remove_file(path).await {
        Ok(()) => {
            if let Err(error) = sync_dir_of(path).await {
                tracing::warn!(%error, path = %path.display(), "ADR 0110 S4: directory fsync after journal retire failed");
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "ADR 0110 S4: cannot retire the prepare journal");
        }
    }
}

/// ADR 0108 §5a steps 1 to 3: move a damaged file aside under its pending
/// name, fsync the directory and verify the copy. Returns the `txid` and
/// the pending path, or the failed step.
pub(super) async fn quarantine_file(
    path: &FsPath,
    bytes: &[u8],
) -> Result<([u8; 16], PathBuf), &'static str> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("rename")?;
    let mut txid = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut txid);
    let pending = path.with_file_name(s4::quarantine_pending_name(file_name, &txid, bytes));
    crate::w3h_inline::fs::rename(path, &pending)
        .await
        .map_err(|_| "rename")?;
    sync_dir_of(path).await.map_err(|_| "fsync")?;
    let copy = crate::w3h_inline::fs::read(&pending)
        .await
        .map_err(|_| "verify")?;
    if s4::quarantine_hash_hex(&copy) != s4::quarantine_hash_hex(bytes) {
        return Err("verify");
    }
    Ok((txid, pending))
}

/// ADR 0108 §5a step 5: mark a pending copy as history.
pub(super) async fn finalize_quarantine(pending: &FsPath) -> bool {
    let Some(name) = pending.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let Some(history) = s4::quarantine_history_name(name) else {
        return false;
    };
    let history = pending.with_file_name(history);
    if crate::w3h_inline::fs::rename(pending, &history)
        .await
        .is_err()
    {
        return false;
    }
    sync_dir_of(&history).await.is_ok()
}

/// ADR 0108 §5a resume: the verified pending copies of `file` (set `V`) in
/// `txid` order. A copy that fails verification stays pending. A scan of
/// the directory that fails reports no copies and the failure, so callers
/// fail closed instead of replacing a file whose pending evidence they
/// could not read (#1672 review).
pub(super) async fn verified_pending_copies(path: &FsPath) -> (Vec<([u8; 16], PathBuf)>, bool) {
    let Some(dir) = path.parent() else {
        return (Vec::new(), false);
    };
    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return (Vec::new(), false);
    };
    let Ok(mut entries) = crate::w3h_inline::fs::read_dir(dir).await else {
        return (Vec::new(), true);
    };
    let mut found = Vec::new();
    let mut failed = false;
    loop {
        let entry = match entries.next_entry().await {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            Err(_) => {
                failed = true;
                break;
            }
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some((txid, h)) = s4::parse_quarantine_pending_name(file_name, name) else {
            continue;
        };
        match crate::w3h_inline::fs::read(entry.path()).await {
            Ok(copy) if s4::quarantine_hash_hex(&copy) == h => found.push((txid, entry.path())),
            _ => failed = true,
        }
    }
    found.sort_by_key(|entry| entry.0);
    (found, failed)
}

/// Load the `.evs` sidecar and reconcile leftover `.evjournal` files at
/// worker start (§5). Never touches legacy files.
async fn load_persisted_obligations(state: &AppState) {
    let runtime = &state.revocation_evictions;
    let _writer = runtime.evs_writer.lock().await;
    #[cfg(test)]
    runtime.port_published_at_load.store(
        state.data_dir.join("api.port").exists(),
        std::sync::atomic::Ordering::SeqCst,
    );
    let path = evs_path(state);
    // §5 and "ADR 0094 trial": inside an uncommitted trial the load only
    // reads. It starts no quarantine transaction, writes no replacement
    // and retires no copy or journal; a damaged file runs memory-only. The
    // worker repeats the load after host commit.
    let gate_open = host_commit_gate_open(state);
    let (pending, verify_failed) = match sync_dir_of(&path).await {
        Ok(()) => verified_pending_copies(&path).await,
        Err(_) => (Vec::new(), true),
    };
    let mut sidecar = SidecarStatus::default();
    let mut store = ObligationStore::new();
    let mut rebuilt_from = Vec::new();
    let mut rebuilding = false;
    let mut file_exists = false;
    let mut queued_bans = BTreeMap::new();
    let mut covered: Vec<([u8; 16], PathBuf)> = Vec::new();
    let mut finalize: Vec<PathBuf> = Vec::new();
    match crate::w3h_inline::fs::read(&path).await {
        Ok(bytes) => match s4::decode_evs_with_queued_bans(&bytes) {
            Ok((body, bans)) => {
                store = ObligationStore::from_rows(body.rows);
                queued_bans = bans
                    .into_iter()
                    .map(|ban| {
                        (
                            EvictionKey::new(ban.stable_group_id, ban.target),
                            ban.queued_at_unix_ms,
                        )
                    })
                    .collect();
                rebuilt_from = body.rebuilt_from;
                file_exists = true;
                finalize.extend(pending.into_iter().map(|(_, copy)| copy));
            }
            Err(SidecarDecodeError::NewerFormat(version)) => {
                sidecar.state = SidecarState::SidecarNewerFormat;
                sidecar.detail = Some(format!("version {version}"));
            }
            Err(SidecarDecodeError::Damaged(reason)) if !gate_open => {
                tracing::warn!(reason, path = %path.display(), "ADR 0110 S4: damaged obligation sidecar inside an ADR 0094 trial; memory-only until host commit");
                sidecar.state = SidecarState::SidecarUnavailable;
                sidecar.detail = Some("cause waiting_for_host_commit".to_string());
            }
            Err(SidecarDecodeError::Damaged(reason)) => {
                tracing::warn!(reason, path = %path.display(), "ADR 0110 S4: damaged obligation sidecar; quarantining (ADR 0108 §5a)");
                covered = pending;
                match quarantine_file(&path, &bytes).await {
                    Ok(entry) => covered.push(entry),
                    Err(step) => {
                        sidecar.state = SidecarState::SidecarQuarantineFailed;
                        sidecar.detail = Some(format!("step {step}"));
                    }
                }
            }
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Inside a trial `covered` stays empty, so no replacement is
            // written.
            if gate_open {
                covered = pending;
            }
        }
        Err(_) => {
            sidecar.state = SidecarState::SidecarUnavailable;
            sidecar.detail = Some("cause read_error".to_string());
        }
    }
    if verify_failed && sidecar.state == SidecarState::Ok && covered.is_empty() && !file_exists {
        sidecar.state = SidecarState::SidecarQuarantineFailed;
        sidecar.detail = Some("step verify".to_string());
    }
    if !covered.is_empty() && sidecar.state == SidecarState::Ok {
        // ADR 0108 §5a step 4: one empty replacement that covers `V`; the
        // next pass refills it from the rebuild source (§5).
        covered.sort_by_key(|entry| entry.0);
        let txids: Vec<[u8; 16]> = covered.iter().map(|(txid, _)| *txid).collect();
        let body = EvsBodyV1 {
            rebuilt_from: txids.clone(),
            rows: Vec::new(),
        };
        let written = match (s4::encode_evs(&body), txids.first()) {
            (Ok(bytes), Some(first)) => write_bytes_durably(&path, &bytes, Some(first))
                .await
                .is_ok(),
            _ => false,
        };
        if written {
            sidecar.state = SidecarState::Rebuilt;
            rebuilt_from = txids;
            rebuilding = true;
            file_exists = true;
            finalize.extend(covered.into_iter().map(|(_, copy)| copy));
        } else {
            sidecar.state = SidecarState::SidecarQuarantineFailed;
            sidecar.detail = Some("step replace".to_string());
        }
    }
    if gate_open {
        for copy in finalize {
            if !finalize_quarantine(&copy).await {
                tracing::warn!(path = %copy.display(), "ADR 0110 S4: cannot finalize a quarantined copy");
            }
        }
    }
    // Speculative preparation never survives a restart on its own (§5).
    let (journals, journal_paths) = reconcile_evjournals(state, gate_open).await;
    for row in store.to_rows() {
        if row.phase == Phase::Prepared && !journals.contains_key(&row.key()) {
            if let Some(stored) = store.get_mut(&row.key()) {
                stored.phase = Phase::Pending;
                stored.parent_head = None;
            }
        }
    }
    let mut ce_state = crypto_exclusion::CeState::default();
    let mut removals = HashMap::new();
    let loaded_groups = snapshot_groups(state).await;
    // #2135 (§3): a saved event that met a fork marker cleared before this
    // restart is dropped before any resume can deliver it.
    let fork_settled = removal_delivery::settle_forked_saves(
        &loaded_groups,
        state.agent.agent_id().as_bytes(),
        &mut store,
        &mut removals,
        &mut ce_state,
    );
    resume_crypto_exclusions(state, &mut store, &journals, &mut ce_state).await;
    removal_journal::adopt_journal_removals(&mut store, &journals);
    removal_delivery::resume_after_load(
        &loaded_groups,
        state.agent.agent_id().as_bytes(),
        &mut store,
        &mut removals,
        &mut ce_state,
    );
    // §4: the catch-up log survives the restart from the rows' frames.
    crypto_exclusion::rebuild_catchup_log(&loaded_groups, &store, &mut ce_state);
    for key in journals.keys() {
        if let Some(stored) = store.get_mut(key) {
            if stored.phase == Phase::Prepared {
                // An unchanged parent with no legacy commit evidence returns
                // to pending; a landed commit is recognised from the chain
                // by the next reconciliation.
                stored.phase = Phase::Pending;
                stored.parent_head = None;
            }
        }
    }
    let mut inner = runtime.inner.lock().await;
    // Only unsealed work: a committed row's delivery resends its saved
    // event and seals nothing new.
    inner.restart_unconfirmed = store
        .rows()
        .filter(|row| matches!(row.phase, Phase::Pending | Phase::Prepared))
        .map(|row| row.stable_group_id.clone())
        .collect();
    inner.store = store;
    inner.sidecar = sidecar;
    inner.rebuilt_from = rebuilt_from;
    inner.rebuilding = rebuilding;
    inner.file_exists = file_exists;
    // A receipt that ran before this load keeps its held frames.
    ce_state.keep_live_held_log(&mut inner.ce);
    inner.ce = ce_state;
    inner.removals = removals;
    inner.queued_bans = queued_bans;
    inner.dirty = !journals.is_empty() || fork_settled;
    inner.trial_load = !gate_open;
    drop(inner);
    // §5 (#1508 review P1): a journal is the only durable copy of its
    // prepared or committed transition until the `.evs` holds the row this
    // load adopted from it. Write that `.evs` now (this load holds the
    // writer lock) and retire the journals only after the write.
    if !journal_paths.is_empty() {
        let (snapshot, writable) = {
            let mut inner = runtime.inner.lock().await;
            let writable = inner.sidecar.state.writable();
            (begin_persist(&mut inner, gate_open), writable)
        };
        let held = match snapshot {
            Ok(snapshot) => {
                let written = write_bytes_durably(&path, &snapshot.bytes, None)
                    .await
                    .is_ok();
                let mut inner = runtime.inner.lock().await;
                finish_persist(&mut inner, snapshot.change_seq, written);
                written
            }
            // Nothing to write: the journals adopted no row. A memory-only
            // `.evs` holds nothing, so its journals stay.
            Err(durable) => durable && writable,
        };
        if held {
            for journal in &journal_paths {
                remove_file_durably(journal).await;
            }
        }
    }
    handoff_log::load(state, gate_open).await;
    // Both files are read; writers may replace them from now on. This load
    // holds the writer lock, so no writer runs between the read and here.
    runtime
        .awaiting_load
        .store(false, std::sync::atomic::Ordering::SeqCst);
}

/// #1597 item 5c: the daemon's startup load of the S4 store, awaited
/// before the API port is published, so no request, worker pass or
/// receipt write can replace the `.evs` or `.evh` before they are read.
pub(in crate::server) async fn load_revocation_eviction_store(state: &AppState) {
    load_persisted_obligations(state).await;
}

/// Read every `.evjournal` in the TreeKEM directory and classify it (§5).
/// Damaged journals are quarantined with no replacement (ADR 0110 §5 "a
/// missing journal is the normal state"). Returns the keys of the prepared
/// transitions found and the paths of the decoded journals; the caller
/// retires those after the `.evs` holds what it adopted from them.
async fn reconcile_evjournals(
    state: &AppState,
    gate_open: bool,
) -> (
    HashMap<EvictionKey, Arc<EvJournal>>,
    Vec<std::path::PathBuf>,
) {
    let mut keys = HashMap::new();
    let mut decoded = Vec::new();
    let Ok(mut entries) = crate::w3h_inline::fs::read_dir(&state.treekem_dir).await else {
        return (keys, decoded);
    };
    let mut paths = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) == Some(s4::EVJOURNAL_EXTENSION) {
            paths.push(path);
        }
    }
    for path in paths {
        let Ok(bytes) = crate::w3h_inline::fs::read(&path).await else {
            continue;
        };
        let decoded_journal = match s4::decode_evjournal_any(&bytes) {
            Ok(EvJournal::V2(v2)) if !v2.outgoing_event.is_empty() => {
                match ce::decode_any_frame(&v2.outgoing_event) {
                    Ok(ce::CryptoExclusionFrame::V2(ref frame))
                        if frame.body.stable_group_id == v2.stable_group_id
                            && frame
                                .body
                                .targets
                                .iter()
                                .map(|entry| entry.target)
                                .eq(v2.targets.iter().copied()) =>
                    {
                        Ok(EvJournal::V2(v2))
                    }
                    _ => Err(SidecarDecodeError::Damaged("v2_journal_frame_mismatch")),
                }
            }
            other => other,
        };
        match decoded_journal {
            Ok(journal) => {
                let stable_group_id = journal.stable_group_id().to_string();
                let targets = journal.target_list();
                let shared = Arc::new(journal);
                for target in targets {
                    keys.insert(
                        EvictionKey::new(stable_group_id.clone(), target),
                        Arc::clone(&shared),
                    );
                }
                decoded.push(path);
            }
            Err(SidecarDecodeError::NewerFormat(_)) => {}
            // An ADR 0094 trial starts no quarantine (§5).
            Err(SidecarDecodeError::Damaged(reason)) if !gate_open => {
                tracing::warn!(reason, path = %path.display(), "ADR 0110 S4: damaged prepare journal inside an ADR 0094 trial; quarantine waits for host commit");
            }
            Err(SidecarDecodeError::Damaged(reason)) => {
                tracing::warn!(reason, path = %path.display(), "ADR 0110 S4: damaged prepare journal; quarantining (ADR 0108 §5a)");
                match quarantine_file(&path, &bytes).await {
                    Ok((_, pending)) => {
                        finalize_quarantine(&pending).await;
                    }
                    Err(step) => {
                        tracing::warn!(step, path = %path.display(), "ADR 0110 S4: prepare journal quarantine failed");
                    }
                }
            }
        }
    }
    (keys, decoded)
}

// ─── Public status (D64) ───────────────────────────────────────────────────

fn waiting_json(waiting: &WaitingState) -> serde_json::Value {
    let named: Vec<String> = waiting.named.iter().map(hex::encode).collect();
    let designated = (waiting.cause == WaitingCause::WaitingForDesignatedAdmin
        || waiting.cause == WaitingCause::UnresolvedDesignatedAdmin
        || waiting.cause == WaitingCause::LocalCommitterIneligible)
        .then(|| named.first().cloned())
        .flatten();
    serde_json::json!({
        "cause": waiting.cause.as_str(),
        "named": named,
        "designated_admin": designated,
        "detail": waiting.designated_detail,
        "remaining_ms": waiting.remaining_ms,
    })
}

/// The S4 public status of one group for `GET /groups/:id`.
pub(in crate::server) struct GroupS4Status {
    /// `revocation_evictions`: one entry per obligation row.
    pub(in crate::server) rows: serde_json::Value,
    /// `revocation_eviction_store`: the `.evs` sidecar state.
    pub(in crate::server) store: serde_json::Value,
    /// `admin_availability`: the derived §4/§4b state, `null` while an
    /// eligible admin exists.
    pub(in crate::server) admin_availability: serde_json::Value,
    /// `certificate_evidence_waits`: §1a `waiting_for_certificate_evidence`
    /// for each Active digest-only seat of an `OwnerCertified` group whose
    /// committed certificate bytes this node lacks.
    pub(in crate::server) certificate_evidence_waits: serde_json::Value,
    /// `certificate_rebind`: §4a `waiting_for_admin_rebind`, §4b(2) held
    /// self-rebinds and the renewals this admin holds.
    pub(in crate::server) certificate_rebind: serde_json::Value,
}

/// §1a: Active seats whose committed digest has no matching bytes here.
fn certificate_evidence_waits(info: &GroupInfo) -> serde_json::Value {
    if !owner_certified(info) || info.withdrawn {
        return serde_json::Value::Array(Vec::new());
    }
    let waits: Vec<serde_json::Value> = info
        .active_members()
        .filter_map(|member| {
            let digest = member.certificate_digest.as_deref()?;
            let held = member.certificate.as_ref().is_some_and(|cert| {
                x0x::groups::owner_cert::certificate_digest_hex(cert) == digest
            });
            (!held).then(|| {
                serde_json::json!({
                    "cause": WaitingCause::WaitingForCertificateEvidence.as_str(),
                    "agent_id": member.agent_id,
                    "certificate_digest": digest,
                })
            })
        })
        .collect();
    serde_json::Value::Array(waits)
}

/// The S4 rows of one group, the sidecar state and the §4 admin state.
pub(in crate::server) async fn group_status_json(
    state: &AppState,
    info: &GroupInfo,
) -> GroupS4Status {
    let mut admin_availability = no_eligible_admin_state(state, info)
        .await
        .map_or(serde_json::Value::Null, |derived| {
            no_eligible_admin_json(&derived)
        });
    if let Some(object) = admin_availability.as_object_mut() {
        // §4b(1): the owner-recovery progress behind exit `owner_recovery`.
        object.insert(
            "owner_recovery".into(),
            owner_recovery::status_json(state, info.stable_group_id()).await,
        );
    }
    let (rows, store) = group_rows_json(state, info).await;
    let certificate_rebind =
        rebind::status_json(&state.revocation_evictions.inner.lock().await.rebind, info);
    GroupS4Status {
        rows,
        store,
        admin_availability,
        certificate_evidence_waits: certificate_evidence_waits(info),
        certificate_rebind,
    }
}

async fn group_rows_json(
    state: &AppState,
    info: &GroupInfo,
) -> (serde_json::Value, serde_json::Value) {
    let stable = info.stable_group_id();
    let inner = state.revocation_evictions.inner.lock().await;
    let rows: Vec<serde_json::Value> = inner
        .store
        .rows_for_group(stable)
        .map(|row| {
            let key = row.key();
            let mut queued: Vec<serde_json::Value> = inner
                .queued_manual
                .get(&key)
                .map(|requests| {
                    requests
                        .iter()
                        .map(|request| {
                            serde_json::json!({
                                "request": request.kind.as_str(),
                                "queued_at_unix_ms": request.queued_at_unix_ms,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            // A queued ban survives a restart; the in-memory list does not.
            let listed_ban = inner.queued_manual.get(&key).is_some_and(|requests| {
                requests
                    .iter()
                    .any(|request| request.kind == ManualRequestKind::Ban)
            });
            if let (false, Some(queued_at)) = (listed_ban, inner.queued_bans.get(&key)) {
                queued.push(serde_json::json!({
                    "request": ManualRequestKind::Ban.as_str(),
                    "queued_at_unix_ms": queued_at,
                }));
            }
            serde_json::json!({
                "target": hex::encode(row.target),
                "phase": row.phase.as_str(),
                "triggers": row.trigger_kinds(),
                "termination_cause": row.termination.map(TerminationCause::as_str),
                "designated_admin": row.designated.map(hex::encode),
                "fallback_ranks": row.ranks.iter().map(hex::encode).collect::<Vec<_>>(),
                "waiting": row.waiting.as_ref().map(waiting_json),
                "queued_requests": queued,
                "observed_at_unix_ms": row.observed_at_unix_ms,
                "result_head": row.result_head,
                "result_epoch": row.result_epoch,
                "receiver_upgrade_members": inner.ce.stranded_json(&key),
            })
        })
        .collect();
    let store = serde_json::json!({
        "state": inner.sidecar.state,
        "file": s4::EVS_FILE_NAME,
        "detail": inner.sidecar.detail,
        "rebuilt_from": inner.rebuilt_from.iter().map(hex::encode).collect::<Vec<_>>(),
    });
    (serde_json::Value::Array(rows), store)
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod head_window_tests;

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    // ─── #1427: a catch-up probe is not higher-head evidence ───────────

    /// A09 fifth amendment of 16 Nov 2026: the §2 gate's
    /// `unresolved_head_evidence` ignores a #1427 start or reconnect
    /// probe target, and holds for epoch-ahead traffic, also when a
    /// probe later joins the same entry (`observed` is sticky).
    #[tokio::test]
    async fn issue1427_probe_target_holds_no_seal_but_traffic_does() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = "1427".repeat(16);
        let info = x0x::groups::GroupInfo::new(
            "probe-gate".to_string(),
            String::new(),
            state.agent.agent_id(),
            group_id.clone(),
        );
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info.clone());
        let local_epoch = 2;
        assert!(
            !unresolved_head_evidence(&state, &group_id, &info, local_epoch).await,
            "no target: no evidence"
        );
        // A start or reconnect cycle's probe for the next epoch.
        assert!(super::super::note_epoch_ahead(
            &mut *state.treekem_epoch_ahead_targets.lock().await,
            &group_id,
            local_epoch + 1,
            false,
        ));
        assert!(
            !unresolved_head_evidence(&state, &group_id, &info, local_epoch).await,
            "a probe-only target holds no seal"
        );
        // Traffic first, then a probe on the same entry.
        state.treekem_epoch_ahead_targets.lock().await.clear();
        assert!(super::super::note_epoch_ahead(
            &mut *state.treekem_epoch_ahead_targets.lock().await,
            &group_id,
            local_epoch + 1,
            true,
        ));
        assert!(!super::super::note_epoch_ahead(
            &mut *state.treekem_epoch_ahead_targets.lock().await,
            &group_id,
            local_epoch + 2,
            false,
        ));
        assert!(
            unresolved_head_evidence(&state, &group_id, &info, local_epoch).await,
            "epoch-ahead traffic holds the seal, and a later probe keeps it"
        );
        Ok(())
    }

    // ─── Codex round 1, item 2: persistence generation ─────────────────

    #[test]
    fn a_change_made_during_a_write_stays_dirty_and_not_durable() {
        let mut inner = S4Inner {
            file_exists: true,
            ..S4Inner::default()
        };
        let first = EvictionKey::new("g".to_string(), [1; 32]);
        let second = EvictionKey::new("g".to_string(), [2; 32]);
        inner.mark_not_durable(&first);
        let snapshot = begin_persist(&mut inner, true).expect("a write is due");
        // Another task changes rows while the disk write is in flight.
        inner.mark_not_durable(&first);
        inner.mark_not_durable(&second);
        assert!(finish_persist(&mut inner, snapshot.change_seq, true));
        assert!(inner.dirty, "the newer change still needs a write");
        assert!(inner.not_durable.contains_key(&first));
        assert!(inner.not_durable.contains_key(&second));
        let next = begin_persist(&mut inner, true).expect("the newer change is written");
        assert!(finish_persist(&mut inner, next.change_seq, true));
        assert!(!inner.dirty);
        assert!(inner.not_durable.is_empty());
        assert_eq!(begin_persist(&mut inner, true).err(), Some(true));
    }

    #[test]
    fn a_failed_write_keeps_the_store_dirty() {
        let mut inner = S4Inner {
            file_exists: true,
            ..S4Inner::default()
        };
        let key = EvictionKey::new("g".to_string(), [1; 32]);
        inner.mark_not_durable(&key);
        let snapshot = begin_persist(&mut inner, true).expect("a write is due");
        assert!(!finish_persist(&mut inner, snapshot.change_seq, false));
        assert!(inner.dirty);
        assert!(inner.not_durable.contains_key(&key));
        assert_eq!(begin_persist(&mut inner, false).err(), Some(false));
    }

    // ─── Codex round 1, item 4: queued bans survive a restart ──────────

    #[test]
    fn a_queued_ban_is_written_and_read_back() {
        let mut inner = S4Inner::default();
        let key = EvictionKey::new("g".to_string(), [3; 32]);
        inner.queued_bans.insert(key.clone(), 77);
        inner.dirty = true;
        // The store has no row and no file yet: the ban alone creates it.
        let snapshot = begin_persist(&mut inner, true).expect("the ban is written");
        let (body, bans) = s4::decode_evs_with_queued_bans(&snapshot.bytes).expect("decode");
        assert!(body.rows.is_empty());
        assert_eq!(
            bans,
            vec![QueuedBanV1 {
                stable_group_id: "g".into(),
                target: [3; 32],
                queued_at_unix_ms: 77,
            }]
        );
    }

    /// #1581 review r7 (Engineer ruling, 4 Nov 08:25 GMT): only the
    /// outcome-bearing records (`unresolved`, `unsupported`) ride the
    /// v3 extension. A routine `exchange_reached` — the outcome of
    /// every successful designated send — and the record a completion
    /// clears keep the store at the old header, so a store without an
    /// unresolved or unsupported row stays readable by a pre-#1785
    /// binary and a rollback never meets a v3 file for routine traffic.
    #[test]
    fn begin_persist_omits_routine_and_cleared_handoff_outcomes() {
        let mut inner = S4Inner {
            file_exists: true,
            ..S4Inner::default()
        };
        let trigger = |hash: u8| s4::EvictionTrigger::AgentRevocation {
            record_hash: [hash; 32],
            record_bytes: vec![hash],
        };
        let open = EvictionKey::new("g".to_string(), [1; 32]);
        let done = EvictionKey::new("g".to_string(), [2; 32]);
        inner.store.intake(&open, trigger(1), None, 1, [0; 16]);
        inner.store.intake(&done, trigger(2), None, 1, [0; 16]);
        let record = |outcome| s4::DesignatedHandoffRecord {
            designated: [7; 32],
            outcome,
        };
        inner.store.get_mut(&open).expect("row").designated_handoff =
            Some(record(s4::DesignatedHandoffOutcome::ExchangeReached));
        inner.store.get_mut(&done).expect("row").designated_handoff =
            Some(record(s4::DesignatedHandoffOutcome::Unresolved));
        assert!(inner.store.complete(&done, Some("head".into()), None, 2));

        inner.dirty = true;
        let snapshot = begin_persist(&mut inner, true).expect("a write is due");
        assert_eq!(
            &snapshot.bytes[..10],
            s4::EVS_HEADER_V1,
            "a routine exchange outcome and a completed row keep the v1 header"
        );
        inner.queued_bans.insert(open.clone(), 77);
        inner.dirty = true;
        let snapshot = begin_persist(&mut inner, true).expect("a write is due");
        assert_eq!(
            &snapshot.bytes[..10],
            s4::EVS_HEADER_V2,
            "a queued ban alone raises the header to v2"
        );

        // An outcome-bearing record is the one thing that raises it to
        // v3, and it rides for its own row only.
        inner.store.get_mut(&open).expect("row").designated_handoff =
            Some(record(s4::DesignatedHandoffOutcome::Unresolved));
        inner.dirty = true;
        let snapshot = begin_persist(&mut inner, true).expect("a write is due");
        assert_eq!(&snapshot.bytes[..10], s4::EVS_HEADER_V3);
        let (body, _) = s4::decode_evs_with_queued_bans(&snapshot.bytes).expect("decode");
        let open_row = body
            .rows
            .iter()
            .find(|row| row.target == [1; 32])
            .expect("the open row");
        assert_eq!(
            open_row.designated_handoff,
            Some(record(s4::DesignatedHandoffOutcome::Unresolved))
        );
        let done_row = body
            .rows
            .iter()
            .find(|row| row.target == [2; 32])
            .expect("the completed row");
        assert_eq!(done_row.designated_handoff, None);
    }

    // ─── Codex round 1, item 3: head sync is not elapsed time ──────────

    /// #1581 (`s4_restart_stale_head`, David's rulings of 29 Oct 2026
    /// 00:15/00:40 GMT): for a group whose open row this boot loaded from
    /// the previous boot's `.evs`, the elapsed wait alone never syncs while
    /// a holder exists, inside the wait or past it. A holder's
    /// confirmation does, and with no holder nothing can hold a later
    /// head. FAIL-BEFORE: `synced` took the elapsed wait as a usable head,
    /// so the restarted node sealed its stale head at about the wait
    /// (`ci.yml` pinned `w3h_1581c_red_restart_stale_head_no_sync_past_wait=RED`).
    #[test]
    fn a_restarted_group_needs_a_holder_confirmation_past_the_wait() {
        let wait = Duration::from_secs(13);
        let start = Instant::now();
        let mut rounds = HashMap::new();
        let mut asks = HeadRoundAsks::new();
        let holders = [[9; 32]];
        refresh_head_round(&mut rounds, &mut asks, "g", "h1", &holders, start, wait);
        let later = start + wait * 10;
        let round = rounds.get("g").expect("round");
        assert!(!round.synced("h1", 1, false, true, false, start, wait));
        assert!(!round.synced("h1", 1, false, true, false, later, wait));
        assert!(round.synced("h1", 0, false, true, false, later, wait));
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h1",
            [9; 32],
            HeadReport::OnLocalChain,
            later,
        );
        let round = rounds.get("g").expect("round");
        assert!(round.synced("h1", 1, false, true, false, later, wait));
    }

    #[test]
    fn elapsed_time_alone_does_not_sync_a_head_with_unresolved_evidence() {
        let wait = Duration::from_secs(13);
        let start = Instant::now();
        let mut rounds = HashMap::new();
        let mut asks = HeadRoundAsks::new();
        let holders = [[9; 32]];
        let asked = refresh_head_round(&mut rounds, &mut asks, "g", "h1", &holders, start, wait);
        assert_eq!(asked, holders.to_vec());
        let later = start + wait * 10;
        let round = rounds.get("g").expect("round");
        // A stale replica: queued higher-head evidence is still open.
        assert!(!round.synced("h1", 1, true, true, true, later, wait));
        // The restart minimum is necessary.
        assert!(!round.synced("h1", 1, false, false, true, later, wait));
        // No evidence and no answer: the bounded wait ends discovery (D73).
        assert!(!round.synced("h1", 1, false, true, true, start, wait));
        assert!(round.synced("h1", 1, false, true, true, later, wait));
        // The round confirms one head only.
        assert!(!round.synced("h2", 1, false, true, true, later, wait));
    }

    /// CI DIAG #1546 W3-H `s4_designated_late_observation` (iteration 11):
    /// the designated admin observes at about W/2 and must seal within the
    /// rest of W. A round asked each holder once, so one lost request or
    /// answer left it waiting for the 13 s restart sync wait, longer than
    /// the time left, and the ranked fallback signed instead. ADR 0110 §2:
    /// "failure to progress with an available holder is a defect". A holder
    /// that has not answered is asked again, well inside the wait.
    #[test]
    fn a_holder_that_did_not_answer_is_asked_again_inside_the_wait() {
        let wait = Duration::from_secs(13);
        let start = Instant::now();
        let mut rounds = HashMap::new();
        let mut asks = HeadRoundAsks::new();
        let holders = [[8; 32], [9; 32]];
        assert_eq!(
            refresh_head_round(&mut rounds, &mut asks, "g", "h1", &holders, start, wait),
            holders.to_vec()
        );
        assert!(
            refresh_head_round(&mut rounds, &mut asks, "g", "h1", &holders, start, wait).is_empty(),
            "no second ask in the same instant"
        );
        // [9; 32] reports a head this node does not have; [8; 32] is silent.
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h1",
            [9; 32],
            HeadReport::Unknown,
            start,
        );
        let later = start + Duration::from_secs(3);
        assert_eq!(
            refresh_head_round(&mut rounds, &mut asks, "g", "h1", &holders, later, wait),
            vec![[8; 32]],
            "the silent holder is asked again; the one that answered is not"
        );
    }

    /// #1508 Codex P1: a retry asks every holder again, but it must not
    /// erase the unresolved report. ADR 0110 §2: "no known
    /// higher/conflicting head ... may remain unresolved". Only the
    /// reporting holder's own later report on the local chain resolves it.
    #[test]
    fn a_conflicting_head_report_blocks_the_seal_until_resolved() {
        let wait = Duration::from_secs(13);
        let start = Instant::now();
        let mut rounds = HashMap::new();
        let mut asks = HeadRoundAsks::new();
        let (a, b) = ([8; 32], [9; 32]);
        let holders = [a, b];
        refresh_head_round(&mut rounds, &mut asks, "g", "h1", &holders, start, wait);
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h1",
            a,
            HeadReport::Unknown,
            start,
        );
        let later = start + wait * 10;
        assert!(!rounds
            .get("g")
            .expect("round")
            .synced("h1", 2, false, true, true, later, wait));
        // After the wait the round asks every holder again, A included.
        let again = refresh_head_round(&mut rounds, &mut asks, "g", "h1", &holders, later, wait);
        assert_eq!(again, holders.to_vec());
        // B confirms the local head. A's report is still unresolved.
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h1",
            b,
            HeadReport::OnLocalChain,
            later,
        );
        assert!(
            !rounds
                .get("g")
                .expect("round")
                .synced("h1", 2, false, true, true, later, wait),
            "the retry kept A's unknown-head report"
        );
        // A itself now reports a head on the local chain: resolved.
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h1",
            a,
            HeadReport::OnLocalChain,
            later,
        );
        assert!(rounds
            .get("g")
            .expect("round")
            .synced("h1", 2, false, true, true, later, wait));
        // A new local head needs a new round.
        refresh_head_round(&mut rounds, &mut asks, "g", "h2", &holders, later, wait);
        assert!(!rounds
            .get("g")
            .expect("round")
            .synced("h2", 2, false, true, true, later, wait));
    }

    /// #1578 rc4 (Engineer ruling, 28 Oct 09:35 GMT; Codex P1): a
    /// holder reported a head this node does not have, then went
    /// keyless — its catch-up answers carry no `responder_state_hash`
    /// for as long as it holds no key. That answer is a disclaimer, not
    /// silence: the round stops re-asking the holder. It is not a
    /// resolution: becoming keyless does not invalidate the head the
    /// holder reported (its exclusion frames travel separately), so the
    /// conflicting report persists until the holder itself reports a
    /// head on the local chain — possible again once its seat is keyed
    /// (the leave-and-re-join recovery, or the #1663 key republication)
    /// — or it is no longer a
    /// holder (ADR 0110 §2). The rc3 code erased the entry on the
    /// disclaimer; this test fails if that comes back.
    #[test]
    fn a_keyless_disclaimer_keeps_the_conflicting_head_evidence() {
        let wait = Duration::from_secs(13);
        let start = Instant::now();
        let mut rounds = HashMap::new();
        let mut asks = HeadRoundAsks::new();
        let (a, b) = ([8; 32], [9; 32]);
        let holders = [a, b];
        refresh_head_round(&mut rounds, &mut asks, "g", "h1", &holders, start, wait);
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h1",
            a,
            HeadReport::Unknown,
            start,
        );
        let later = start + Duration::from_secs(3);
        // The keyless answer: no head at all. A answered this round, and
        // its conflicting report stays.
        note_head_disclaimed(&mut rounds, &mut asks, "g", "h1", a, later);
        assert!(
            rounds.get("g").expect("round").conflicting.contains(&a),
            "the disclaimer erases no evidence: a keyless reply does not prove the reported head reached the local chain"
        );
        assert_eq!(
            refresh_head_round(&mut rounds, &mut asks, "g", "h1", &holders, later, wait),
            vec![b],
            "the keyless holder answered this round: only the silent one is re-asked"
        );
        // B confirms and the full wait elapses. The stale-head seal must
        // not follow: A's reported head is still unresolved evidence.
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h1",
            b,
            HeadReport::OnLocalChain,
            later,
        );
        let settled = start + wait * 10;
        assert!(
            !rounds
                .get("g")
                .expect("round")
                .synced("h1", 2, false, true, true, settled, wait),
            "another confirmation plus the elapsed wait must not seal from the stale head"
        );
        // The liveness path the ruling names: the seat is keyed again
        // (the leave-and-re-join recovery), the holder catches up and
        // reports a head on the local chain — only now does the round
        // sync.
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h1",
            a,
            HeadReport::OnLocalChain,
            settled,
        );
        assert!(
            rounds
                .get("g")
                .expect("round")
                .synced("h1", 2, false, true, true, settled, wait),
            "the holder's own on-chain report resolves its entry"
        );
    }

    /// #1578 rc4 (Claude test gap): the disclaimer's two side branches.
    /// A report for a new local head restarts the round first and keeps
    /// the conflicting evidence; a group with no round creates none —
    /// the disclaimer is an answer, not a new obligation.
    #[test]
    fn a_keyless_disclaimer_restarts_on_a_new_head_and_creates_no_round() {
        let wait = Duration::from_secs(13);
        let start = Instant::now();
        let mut rounds = HashMap::new();
        let mut asks = HeadRoundAsks::new();
        let a = [8; 32];
        let holders = [a];
        refresh_head_round(&mut rounds, &mut asks, "g", "h1", &holders, start, wait);
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h1",
            a,
            HeadReport::Unknown,
            start,
        );
        let later = start + Duration::from_secs(3);
        note_head_disclaimed(&mut rounds, &mut asks, "g", "h2", a, later);
        let round = rounds.get("g").expect("round");
        assert_eq!(
            round.head, "h2",
            "the disclaimer restarts the round on the new head"
        );
        assert!(
            round.conflicting.contains(&a),
            "the restart carries the unresolved evidence"
        );
        // No round, no ask: nothing is created for a group the worker
        // never opened a round for.
        let before = rounds.len();
        note_head_disclaimed(&mut rounds, &mut asks, "other", "h9", a, later);
        assert_eq!(rounds.len(), before, "the disclaimer creates no round");
        assert!(
            !asks.contains_key("other"),
            "the disclaimer opens no ask round either"
        );
    }

    /// #1508 Codex P1, the head-change path: a new local head starts a new
    /// round, in [`refresh_head_round`] and in [`note_head_report`]. The
    /// new round keeps A's unresolved report and asks A again; another
    /// holder's confirmation does not resolve it.
    #[test]
    fn a_new_local_head_keeps_an_unresolved_head_report() {
        let wait = Duration::from_secs(13);
        let start = Instant::now();
        let (a, b) = ([8; 32], [9; 32]);
        let holders = [a, b];
        // The worker pass sees the new head first.
        let mut rounds = HashMap::new();
        let mut asks = HeadRoundAsks::new();
        refresh_head_round(&mut rounds, &mut asks, "g", "h1", &holders, start, wait);
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h1",
            a,
            HeadReport::Unknown,
            start,
        );
        let next = start + Duration::from_millis(1);
        let asked = refresh_head_round(&mut rounds, &mut asks, "g", "h2", &holders, next, wait);
        assert_eq!(asked, holders.to_vec(), "the new round asks A again");
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h2",
            b,
            HeadReport::OnLocalChain,
            next,
        );
        let round = rounds.get("g").expect("round");
        assert!(!round.synced("h2", 2, false, true, true, next, wait));
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h2",
            a,
            HeadReport::OnLocalChain,
            next,
        );
        let round = rounds.get("g").expect("round");
        assert!(round.synced("h2", 2, false, true, true, next, wait));
        // A report arrives first for the new head.
        let mut rounds = HashMap::new();
        let mut asks = HeadRoundAsks::new();
        refresh_head_round(&mut rounds, &mut asks, "g", "h1", &holders, start, wait);
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h1",
            a,
            HeadReport::Unknown,
            start,
        );
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h2",
            b,
            HeadReport::OnLocalChain,
            start,
        );
        let round = rounds.get("g").expect("round");
        assert!(
            !round.synced("h2", 2, false, true, true, start, wait),
            "the head change in the report path kept A's report"
        );
        // A holder that is no longer a holder (it left, or it is now an
        // open target) no longer blocks.
        refresh_head_round(&mut rounds, &mut asks, "g", "h2", &[b], start, wait);
        let round = rounds.get("g").expect("round");
        assert!(round.synced("h2", 1, false, true, true, start, wait));
    }

    /// CI W3-H `w3h_1357_red_s4_restart_intake_prepare`: the committer is
    /// at r+1 after its own removal; the survivor that missed it is still
    /// at r. Its report must not block the resend that brings it forward.
    #[test]
    fn a_holder_behind_on_the_local_chain_does_not_block_the_seal() -> anyhow::Result<()> {
        let kp = x0x::identity::AgentKeypair::generate()?;
        let admin = *kp.agent_id().as_bytes();
        let mut info = group_with(admin, [2; 32]);
        info.seal_commit(&kp, 1)?;
        let parent = info.state_hash.clone();
        let mut sibling = info.clone();
        info.seal_commit(&kp, 2)?;
        let head = info.state_hash.clone();
        sibling.add_member(hex::encode([5; 32]), GroupRole::Member, None, None);
        sibling.seal_commit(&kp, 3)?;
        assert_ne!(sibling.state_hash, head);
        let mut later = info.clone();
        later.seal_commit(&kp, 4)?;

        assert_eq!(
            classify_head_report(&info, &head, None),
            HeadReport::OnLocalChain
        );
        assert_eq!(
            classify_head_report(&info, &parent, None),
            HeadReport::OnLocalChain
        );
        assert_eq!(
            classify_head_report(&info, &later.state_hash, None),
            HeadReport::Unknown
        );
        assert_eq!(
            classify_head_report(&info, &sibling.state_hash, None),
            HeadReport::Unknown
        );

        let wait = Duration::from_secs(13);
        let now = Instant::now();
        let holder = [8; 32];
        let synced_after = |reported: &str| {
            let mut rounds = HashMap::new();
            let mut asks = HeadRoundAsks::new();
            refresh_head_round(&mut rounds, &mut asks, "g", &head, &[holder], now, wait);
            let report = classify_head_report(&info, reported, None);
            note_head_report(&mut rounds, &mut asks, "g", &head, holder, report, now);
            rounds
                .get("g")
                .is_some_and(|round| round.synced(&head, 1, false, true, true, now, wait))
        };
        // Behind at r (our parent): synced at once.
        assert!(synced_after(&parent));
        // r+2, which this node does not have: not synced.
        assert!(!synced_after(&later.state_hash));
        // A sibling at r+1: not synced.
        assert!(!synced_after(&sibling.state_hash));
        Ok(())
    }

    #[test]
    fn a_confirmed_round_or_no_holder_syncs_at_once() {
        let wait = Duration::from_secs(13);
        let now = Instant::now();
        let mut rounds = HashMap::new();
        let mut asks = HeadRoundAsks::new();
        refresh_head_round(&mut rounds, &mut asks, "g", "h1", &[[8; 32]], now, wait);
        assert!(!rounds
            .get("g")
            .expect("round")
            .synced("h1", 1, false, true, true, now, wait));
        note_head_report(
            &mut rounds,
            &mut asks,
            "g",
            "h1",
            [8; 32],
            HeadReport::OnLocalChain,
            now,
        );
        assert!(rounds
            .get("g")
            .expect("round")
            .synced("h1", 1, false, true, true, now, wait));
        let alone = HeadRound::new("h1", now);
        assert!(alone.synced("h1", 0, false, true, true, now, wait));
        assert!(!alone.synced("h1", 0, true, true, true, now, wait));
    }

    // ─── Codex round 1, item 1: several revoked OwnerCertified seats ───

    #[test]
    fn an_s4_removal_seal_tolerates_only_other_open_s4_targets() {
        let (admin, first, second, other) = ([1; 32], [2; 32], [3; 32], [4; 32]);
        let mut info = group_with(admin, first);
        info.add_member(hex::encode(second), GroupRole::Member, None, None);
        info.add_member(hex::encode(other), GroupRole::Member, None, None);
        let stable = info.stable_group_id().to_string();
        let mut store = ObligationStore::new();
        for (target, hash) in [(first, 7), (second, 8)] {
            store.intake(
                &EvictionKey::new(stable.clone(), target),
                EvictionTrigger::AgentRevocation {
                    record_hash: [hash; 32],
                    record_bytes: vec![hash],
                },
                None,
                0,
                [0; 16],
            );
        }
        let scope = eviction_seal_scope(&store, &EvictionKey::new(stable.clone(), first));
        let failed_second = vec![hex::encode(second)];
        // The working copy still seats the target: no tolerance.
        assert!(!eviction_seal_tolerates(&scope, &info, &failed_second));
        info.remove_member(&hex::encode(first), Some(hex::encode(admin)));
        // The second revoked seat is open S4 work: the first removal seals.
        assert!(eviction_seal_tolerates(&scope, &info, &failed_second));
        // Any failing seat that is not open S4 work keeps the refusal.
        let with_other = vec![hex::encode(second), hex::encode(other)];
        assert!(!eviction_seal_tolerates(&scope, &info, &with_other));
        assert!(!eviction_seal_tolerates(&scope, &info, &[]));
        // Outside an S4 removal nothing is tolerated.
        assert!(!s4_eviction_seal_tolerates(&info, &failed_second));
        // The second removal then needs no tolerance: its seal is clean.
        let second_scope = eviction_seal_scope(&store, &EvictionKey::new(stable, second));
        assert!(second_scope.pending_targets.contains(&hex::encode(first)));
    }

    /// #1973: the owner-recovery seal tolerates exactly this group's
    /// verified-revoked, below-Admin seats — nothing else. The
    /// below-Admin filter itself lives in the scope builder
    /// ([`owner_recovery_seal_scope`]); the daemon tests of
    /// `issue1973_revoked_member_seal` run it end to end.
    #[test]
    fn an_owner_recovery_seal_tolerates_only_its_collected_revoked_and_expired_seats() {
        let (admin, member, revoked, expired) = ([1; 32], [2; 32], [3; 32], [4; 32]);
        let mut info = group_with(admin, member);
        info.add_member(hex::encode(revoked), GroupRole::Member, None, None);
        info.add_member(hex::encode(expired), GroupRole::Member, None, None);
        let scope = RecoverySealScope {
            stable_group_id: info.stable_group_id().to_string(),
            revoked_members: BTreeSet::from([hex::encode(revoked)]),
            expired_members: BTreeSet::new(),
        };
        let failed_revoked = vec![hex::encode(revoked)];
        // The scope's own revoked member seat is tolerated.
        assert!(recovery_seal_tolerates(&scope, &info, &failed_revoked));
        // A failing id is matched case-insensitively.
        assert!(recovery_seal_tolerates(
            &scope,
            &info,
            &[hex::encode(revoked).to_uppercase()]
        ));
        // An empty failing set keeps the refusal.
        assert!(!recovery_seal_tolerates(&scope, &info, &[]));
        // A mixed set — a tolerated revoked seat plus a failing seat the
        // builder did not collect — keeps the all-clean refusal.
        let mixed = vec![hex::encode(revoked), hex::encode(expired)];
        assert!(!recovery_seal_tolerates(&scope, &info, &mixed));
        // #2004: once the builder collects the seat as due-expired, the
        // same set is tolerated.
        let with_expired = RecoverySealScope {
            expired_members: BTreeSet::from([hex::encode(expired)]),
            ..scope.clone()
        };
        assert!(recovery_seal_tolerates(&with_expired, &info, &mixed));
        // An Admin-or-higher seat the builder never collects keeps the
        // refusal.
        assert!(!recovery_seal_tolerates(
            &scope,
            &info,
            &[hex::encode(admin)]
        ));
        // Another group's scope tolerates nothing here.
        let other = RecoverySealScope {
            stable_group_id: "other".into(),
            revoked_members: BTreeSet::from([hex::encode(revoked)]),
            expired_members: BTreeSet::new(),
        };
        assert!(!recovery_seal_tolerates(&other, &info, &failed_revoked));
        // Outside an owner-recovery scope nothing is tolerated.
        assert!(!s4_eviction_seal_tolerates(&info, &failed_revoked));
    }

    #[test]
    fn retained_leaves_unknown_group_is_not_tracked() {
        let leaves = RetainedLeaves::default();
        assert_eq!(leaves.tracks("g", &[1; 32]), Some(false));
        assert!(leaves.known("g"));
    }

    #[test]
    fn busy_tree_is_unknown_not_empty() {
        let mut leaves = RetainedLeaves::default();
        leaves.by_group.insert("g".into(), None);
        assert_eq!(leaves.tracks("g", &[1; 32]), None);
        assert!(!leaves.known("g"));
    }

    fn group_with(admin: [u8; 32], member: [u8; 32]) -> GroupInfo {
        let mut info = GroupInfo::new(
            "g".into(),
            String::new(),
            x0x::identity::AgentId(admin),
            "mls-g".into(),
        );
        info.add_member(hex::encode(admin), GroupRole::Admin, None, None);
        info.add_member(hex::encode(member), GroupRole::Member, None, None);
        info
    }

    fn revocation_of(target: [u8; 32], hash: u8) -> VerifiedAgentRevocation {
        VerifiedAgentRevocation {
            target,
            record_hash: [hash; 32],
            record_bytes: vec![hash],
            from_startup_load: false,
        }
    }

    #[test]
    fn revocation_of_a_seated_member_creates_work_and_removal_completes_it() {
        let admin_kp = x0x::identity::AgentKeypair::generate().expect("keypair");
        let (admin, member) = (*admin_kp.agent_id().as_bytes(), [2; 32]);
        let mut info = group_with(admin, member);
        info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
        info.seal_commit(&admin_kp, 1).expect("seat");
        let groups = vec![("k".to_string(), info.clone())];
        let leaves = RetainedLeaves::default();
        let triggers = derive_triggers(&groups, &leaves, &[revocation_of(member, 7)], 0);
        assert_eq!(triggers.len(), 1);
        let (key, trigger, _) = triggers.into_iter().next().expect("trigger");
        assert_eq!(key.target, member);
        let mut store = ObligationStore::new();
        store.intake(&key, trigger, None, 0, [0; 16]);
        // Still seated: nothing completes.
        assert!(!reconcile_completion(
            &mut store,
            &groups,
            &leaves,
            &BTreeSet::new(),
            1,
            true
        ));
        info.remove_member(&hex::encode(member), Some(hex::encode(admin)));
        // A GSS admin removal rotates the secret in its own commit: that
        // rotation is the proof that completes the row (#1508 review).
        let _ = info.rotate_shared_secret();
        info.seal_commit(&admin_kp, 2).expect("remove");
        let removed = vec![("k".to_string(), info)];
        // A running crypto-only delivery keeps the row open (§3).
        let delivering: BTreeSet<EvictionKey> = [key.clone()].into_iter().collect();
        assert!(!reconcile_completion(
            &mut store,
            &removed,
            &leaves,
            &delivering,
            2,
            true
        ));
        assert_eq!(store.get(&key).expect("row").phase, Phase::Pending);
        assert!(reconcile_completion(
            &mut store,
            &removed,
            &leaves,
            &BTreeSet::new(),
            2,
            true
        ));
        assert_eq!(store.get(&key).expect("row").phase, Phase::Complete);
    }

    /// #2135 (ADR 0110 §3): while the group holds a fork-quarantine marker,
    /// the exclusion on this node's chain may be on the branch the group did
    /// not take, so the row stays open (`waiting_for_fork_resolution`).
    /// Once the marker is cleared the same chain completes it.
    #[test]
    fn a_fork_quarantined_group_completes_no_row_until_the_marker_clears() {
        let admin_kp = x0x::identity::AgentKeypair::generate().expect("keypair");
        let (admin, member) = (*admin_kp.agent_id().as_bytes(), [2; 32]);
        let mut info = group_with(admin, member);
        info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
        info.seal_commit(&admin_kp, 1).expect("seat");
        let leaves = RetainedLeaves::default();
        let groups = vec![("k".to_string(), info.clone())];
        let triggers = derive_triggers(&groups, &leaves, &[revocation_of(member, 7)], 0);
        let (key, trigger, _) = triggers.into_iter().next().expect("trigger");
        let mut store = ObligationStore::new();
        store.intake(&key, trigger, None, 0, [0; 16]);
        info.remove_member(&hex::encode(member), Some(hex::encode(admin)));
        let _ = info.rotate_shared_secret();
        info.seal_commit(&admin_kp, 2).expect("remove");
        let mut marked = info.clone();
        let head = marked.terminal_commit_header();
        marked.fork_quarantine = Some(x0x::groups::ForkQuarantine {
            revision: head.revision,
            state_hash: "sibling".to_string(),
            committed_by: hex::encode([3; 32]),
            observed_at_ms: 1,
            snapshot: x0x::groups::ForkSnapshot {
                terminal_commit: head.clone(),
                conflicting_commit: head,
                classification: None,
            },
            no_anchor: true,
        });
        let quarantined = vec![("k".to_string(), marked)];
        assert!(!reconcile_completion(
            &mut store,
            &quarantined,
            &leaves,
            &BTreeSet::new(),
            2,
            true
        ));
        assert_eq!(store.get(&key).expect("row").phase, Phase::Pending);
        let cleared = vec![("k".to_string(), info)];
        assert!(reconcile_completion(
            &mut store,
            &cleared,
            &leaves,
            &BTreeSet::new(),
            2,
            true
        ));
        assert_eq!(store.get(&key).expect("row").phase, Phase::Complete);
    }

    #[test]
    fn a_self_leaver_without_a_retained_leaf_creates_no_work() {
        let (admin, member) = ([1; 32], [2; 32]);
        let mut info = group_with(admin, member);
        info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
        info.remove_member(&hex::encode(member), Some(hex::encode(member)));
        let stable = info.stable_group_id().to_string();
        let groups = vec![("k".to_string(), info)];
        let mut leaves = RetainedLeaves::default();
        leaves
            .by_group
            .insert(stable.clone(), Some((Vec::new(), 3)));
        assert!(derive_triggers(&groups, &leaves, &[revocation_of(member, 7)], 0).is_empty());
        // With the leaf still in the tree, the leave and the revocation
        // both open the one (group, target) row.
        leaves.by_group.insert(stable, Some((vec![member], 3)));
        let triggers = derive_triggers(&groups, &leaves, &[revocation_of(member, 7)], 0);
        assert_eq!(triggers.len(), 2);
        assert!(triggers.iter().all(|(key, _, _)| key.target == member));
    }

    #[test]
    fn a_withdrawn_group_terminates_its_rows() {
        let (admin, member) = ([1; 32], [2; 32]);
        let mut info = group_with(admin, member);
        let key = EvictionKey::new(info.stable_group_id(), member);
        let mut store = ObligationStore::new();
        store.intake(
            &key,
            EvictionTrigger::AgentRevocation {
                record_hash: [7; 32],
                record_bytes: vec![7],
            },
            None,
            0,
            [0; 16],
        );
        info.withdrawn = true;
        let groups = vec![("k".to_string(), info)];
        assert!(reconcile_completion(
            &mut store,
            &groups,
            &RetainedLeaves::default(),
            &BTreeSet::new(),
            1,
            true
        ));
        let row = store.get(&key).expect("row");
        assert_eq!(row.phase, Phase::Terminated);
        assert_eq!(row.termination, Some(TerminationCause::GroupDeleted));
    }

    /// #1574 item 2: a group missing from the committed snapshot ends its
    /// rows' local retention only when the roster durability is confirmed.
    /// A `ReplacedNotDurable` absence can be reverted by power loss, and
    /// the `.evs` rewrite that drops the rows is an independent write, so
    /// before the fix the rows were dropped on absence evidence a power
    /// loss could undo, with no tombstone to recover them.
    #[test]
    fn a_gone_group_keeps_its_rows_while_the_roster_durability_is_unconfirmed() {
        let (admin, member) = ([1; 32], [2; 32]);
        let info = group_with(admin, member);
        let key = EvictionKey::new(info.stable_group_id(), member);
        let mut store = ObligationStore::new();
        store.intake(
            &key,
            EvictionTrigger::AgentRevocation {
                record_hash: [7; 32],
                record_bytes: vec![7],
            },
            None,
            0,
            [0; 16],
        );
        // The snapshot holds no group: this node no longer belongs to it,
        // but the roster write that removed it has not confirmed durability.
        let groups: Vec<(String, GroupInfo)> = Vec::new();
        assert!(
            !reconcile_completion(
                &mut store,
                &groups,
                &RetainedLeaves::default(),
                &BTreeSet::new(),
                1,
                false
            ),
            "an unconfirmed roster ends no retention"
        );
        assert!(
            store.get(&key).is_some_and(|row| row.phase.is_open()),
            "the rows survive until the roster absence is durable"
        );
        // The confirming save landed: the absence is durable, the rows go.
        assert!(reconcile_completion(
            &mut store,
            &groups,
            &RetainedLeaves::default(),
            &BTreeSet::new(),
            2,
            true
        ));
        assert!(
            store.get(&key).is_none(),
            "the durable absence forgets the rows"
        );
    }

    // ─── #1574 item 3: restart of a superseded crypto-only exclusion ─────

    /// One GSS `MlsEncrypted` group whose verified chain superseded a
    /// saved crypto-only exclusion of `target` (parent `p`, result `r`):
    /// a seated parent commit binding epoch 1, the exclusion's result
    /// commit binding `result_epoch`, and a later head `c` binding
    /// `head_epoch`. Returns the info and the saved exclusion frame.
    fn gss_group_past_exclusion(
        admin: x0x::identity::AgentId,
        target: [u8; 32],
        result_epoch: u64,
        head_epoch: u64,
    ) -> anyhow::Result<(GroupInfo, Vec<u8>)> {
        let target_hex = hex::encode(target);
        let admin_hex = hex::encode(admin.as_bytes());
        let mut info = GroupInfo::new(
            "s4-resume-gss".into(),
            String::new(),
            admin,
            "e1".repeat(16),
        );
        info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
        info.policy.confidentiality = x0x::groups::GroupConfidentiality::MlsEncrypted;
        info.add_member(admin_hex.clone(), GroupRole::Admin, None, None);
        info.add_member("f".repeat(32), GroupRole::Member, None, None);
        info.add_member(target_hex.clone(), GroupRole::Member, None, None);
        info.remove_member(&target_hex, Some(admin_hex));
        let seated = |epoch: u64| {
            let mut roster = BTreeMap::new();
            roster.insert(
                target_hex.clone(),
                x0x::groups::state_commit::RosterMemberSnapshot {
                    role: GroupRole::Member,
                    state: x0x::groups::GroupMemberState::Active,
                    treekem_key_package_hash: None,
                    certificate_digest: None,
                    certificate: None,
                },
            );
            (roster, epoch)
        };
        let empty = |epoch: u64| (BTreeMap::new(), epoch);
        let stable = info.stable_group_id().to_string();
        let state_commit = |prev: &str, hash: &str, epoch: u64, revision: u64| {
            x0x::groups::state_commit::GroupStateCommit {
                group_id: stable.clone(),
                revision,
                prev_state_hash: Some(prev.to_string()),
                roster_root: String::new(),
                policy_hash: String::new(),
                public_meta_hash: String::new(),
                security_binding: Some(ce::gss_binding(epoch)),
                state_hash: hash.to_string(),
                withdrawn: false,
                committed_by: String::new(),
                committed_at: 0,
                signer_public_key: String::new(),
                signature: String::new(),
            }
        };
        for (prev, hash, (roster, epoch)) in [
            ("q", "p", seated(1)),
            ("p", "r", empty(result_epoch)),
            ("r", "c", empty(head_epoch)),
        ] {
            info.commit_log
                .push(x0x::groups::state_commit::RetainedCommit {
                    commit: state_commit(prev, hash, epoch, 1),
                    roster,
                    meta: None,
                });
        }
        info.state_hash = "c".to_string();
        info.security_binding = Some(ce::gss_binding(head_epoch));
        info.secret_epoch = head_epoch;
        // The saved exclusion frame `p` → `r` rotating to `result_epoch`.
        // The resume only decodes it; the signature needs no standing.
        let kp = x0x::identity::AgentKeypair::generate()?;
        let body = ce::CryptoExclusionBodyV1 {
            stable_group_id: stable.clone(),
            actor: *kp.agent_id().as_bytes(),
            target,
            prior_head: "p".to_string(),
            prior_revision: 4,
            next_revision: 5,
            roster_revision: 5,
            removal_proof_hash: [3; 32],
            crypto: ce::CryptoExclusionCryptoV1::Gss {
                next_secret_epoch: result_epoch,
            },
            commit: ce::CommitHeaderV1::from(&state_commit("p", "r", result_epoch, 5)),
        };
        let frame = ce::sign(body, &kp).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok((
            info,
            ce::encode_frame(&frame).map_err(|e| anyhow::anyhow!("{e}"))?,
        ))
    }

    /// The `.evs` row of a saved exclusion this restart classifies.
    fn row_past_exclusion(info: &GroupInfo, frame: Vec<u8>) -> (EvictionKey, ObligationStore) {
        let key = EvictionKey::new(info.stable_group_id().to_string(), [0x6e; 32]);
        let mut store = ObligationStore::new();
        store.intake(
            &key,
            EvictionTrigger::SelfLeave {
                commit_hash: "p".to_string(),
            },
            None,
            0,
            [0; 16],
        );
        let row = store.get_mut(&key).expect("row");
        row.phase = Phase::CommittedDeliveryPending;
        row.outgoing_event = Some(frame);
        (key, store)
    }

    /// #2986: a member of an encrypted GSS group leaves and is admitted
    /// again before an admin has rotated the secret. The leave's row must not
    /// remove the new seat, and a second leave must open the work again.
    #[test]
    fn a_member_that_left_and_came_back_is_not_removed_for_its_old_leave() -> anyhow::Result<()> {
        let target = [0x6e; 32];
        let target_hex = hex::encode(target);
        let (mut info, _) =
            gss_group_past_exclusion(x0x::identity::AgentId([1; 32]), target, 1, 1)?;
        let seated = info.commit_log[0].roster.clone();
        info.remove_member(&target_hex, Some(target_hex.clone()));
        let key = EvictionKey::new(info.stable_group_id().to_string(), target);
        let mut store = ObligationStore::new();
        let observe = |store: &mut ObligationStore, info: &GroupInfo| {
            let mut leaves = RetainedLeaves::default();
            let retained = ce::gss_secret_retained(info, &target_hex);
            leaves.by_group.insert(
                info.stable_group_id().to_string(),
                Some((retained.then_some(target).into_iter().collect(), 1)),
            );
            let groups = vec![("g".to_string(), info.clone())];
            for (key, trigger, incarnation) in derive_triggers(&groups, &leaves, &[], 0) {
                store.intake(&key, trigger, incarnation.as_deref(), 0, [0; 16]);
            }
            reconcile_completion(store, &groups, &leaves, &BTreeSet::new(), 0, true);
            store.get(&key).map(|row| row.phase)
        };
        assert_eq!(observe(&mut store, &info), Some(Phase::Pending));

        let push = |info: &mut GroupInfo, hash: &str, roster| {
            let mut next = info.commit_log[2].clone();
            next.commit.state_hash = hash.to_string();
            next.roster = roster;
            info.commit_log.push(next);
            info.state_hash = hash.to_string();
        };
        info.add_member(target_hex.clone(), GroupRole::Member, None, None);
        push(&mut info, "back", seated);
        let mut revoked = store.clone();
        assert_eq!(observe(&mut store, &info), Some(Phase::Complete));

        // Revocation work on the same row still removes the new seat.
        revoked.intake(
            &key,
            EvictionTrigger::AgentRevocation {
                record_hash: [7; 32],
                record_bytes: Vec::new(),
            },
            None,
            0,
            [0; 16],
        );
        assert_eq!(observe(&mut revoked, &info), Some(Phase::Pending));

        info.remove_member(&target_hex, Some(target_hex.clone()));
        push(&mut info, "left again", BTreeMap::new());
        assert_eq!(observe(&mut store, &info), Some(Phase::Pending));
        Ok(())
    }

    /// #1574 item 3: the exclusion's result is on the chain and a later
    /// roster-only commit superseded it, but the rotated secret is still
    /// the current committed one. The live rule keeps that delivery (a GSS
    /// survivor installs the frame only with its sealed share), so the
    /// restart resumes it; the row then completes on survivor
    /// convergence, not on the chain proof alone. Before the fix the row
    /// had no delivery and the next pass completed it with no survivor
    /// converged and no share re-sealed.
    #[tokio::test]
    async fn a_superseded_exclusion_of_the_current_secret_resumes_its_delivery(
    ) -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let (info, frame) = gss_group_past_exclusion(state.agent.agent_id(), [0x6e; 32], 2, 2)?;
        state
            .named_groups
            .write()
            .await
            .insert("e1".repeat(16), info.clone());
        let (key, mut store) = row_past_exclusion(&info, frame);
        let mut ce_state = crypto_exclusion::CeState::default();
        resume_crypto_exclusions(&state, &mut store, &HashMap::new(), &mut ce_state).await;
        assert!(
            ce_state.delivering().contains(&key),
            "the superseded frame of the current secret resumes its delivery"
        );
        assert_eq!(
            store.get(&key).expect("row").phase,
            Phase::CommittedDeliveryPending
        );
        // The resumed delivery holds the completion: the rotation proof
        // alone must not complete the row while no survivor converged.
        let groups = snapshot_groups(&state).await;
        let delivering = ce_state.delivering();
        reconcile_completion(
            &mut store,
            &groups,
            &RetainedLeaves::default(),
            &delivering,
            now_unix_ms(),
            true,
        );
        assert_eq!(
            store.get(&key).expect("row").phase,
            Phase::CommittedDeliveryPending,
            "no completion while the delivery runs"
        );
        // Without the delivery (the pre-fix shape) the same proof did
        // complete the row — the failure this fix closes.
        reconcile_completion(
            &mut store,
            &groups,
            &RetainedLeaves::default(),
            &BTreeSet::new(),
            now_unix_ms(),
            true,
        );
        assert_eq!(
            store.get(&key).expect("row").phase,
            Phase::Complete,
            "the pre-fix shape completed on the chain proof alone"
        );
        // The control: a later rekey moved the committed epoch past the
        // frame's rotation. The frame is old crypto material, so the
        // restart keeps no delivery; the row keeps the frame as §4
        // catch-up evidence.
        let (info, frame) = gss_group_past_exclusion(state.agent.agent_id(), [0x6e; 32], 2, 3)?;
        state
            .named_groups
            .write()
            .await
            .insert("e1".repeat(16), info.clone());
        let (key, mut store) = row_past_exclusion(&info, frame);
        let mut ce_state = crypto_exclusion::CeState::default();
        resume_crypto_exclusions(&state, &mut store, &HashMap::new(), &mut ce_state).await;
        assert!(
            ce_state.delivering().is_empty(),
            "old crypto material is never delivered again"
        );
        let row = store.get(&key).expect("row");
        assert_eq!(row.phase, Phase::CommittedDeliveryPending);
        assert!(
            row.outgoing_event.is_some(),
            "the frame stays as catch-up evidence"
        );
        Ok(())
    }

    #[tokio::test]
    async fn durable_write_replaces_atomically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(s4::EVS_FILE_NAME);
        write_bytes_durably(&path, b"one", None)
            .await
            .expect("write one");
        write_bytes_durably(&path, b"two", None)
            .await
            .expect("write two");
        assert_eq!(
            crate::w3h_inline::fs::read(&path).await.expect("read"),
            b"two"
        );
        let leftovers = std::fs::read_dir(dir.path())
            .expect("dir")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .count();
        assert_eq!(leftovers, 0);
    }

    /// ADR 0012 (#1533 review): every S3/S4 sidecar can hold private key
    /// material (the re-seat journal holds a TreeKEM snapshot), so a durable
    /// write is owner-only under the common umask 022, also when it replaces
    /// an older world-readable file.
    #[cfg(unix)]
    #[tokio::test]
    async fn durable_write_is_owner_only_under_umask_022() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: `umask` only swaps the process file-mode mask. nextest
        // runs each test in its own process.
        let previous = unsafe { libc::umask(0o022) };
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("group.grecov");
        std::fs::write(&path, b"old").expect("seed");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let written = write_bytes_durably(&path, b"secret", None).await;
        // SAFETY: as above.
        unsafe { libc::umask(previous) };
        written.expect("write");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "sidecar bytes are private");
    }

    #[tokio::test]
    async fn quarantine_moves_damage_aside_and_finalizes_history() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(s4::EVS_FILE_NAME);
        crate::w3h_inline::fs::write(&path, b"X0XEVICT1")
            .await
            .expect("seed");
        let (txid, pending) = quarantine_file(&path, b"X0XEVICT1")
            .await
            .expect("quarantine");
        assert!(!path.exists());
        let (copies, failed) = verified_pending_copies(&path).await;
        assert!(!failed);
        assert_eq!(copies, vec![(txid, pending.clone())]);
        assert!(finalize_quarantine(&pending).await);
        assert!(!pending.exists());
        let history = std::fs::read_dir(dir.path())
            .expect("dir")
            .filter_map(Result::ok)
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.starts_with("revocation-evictions.evs.q-") && !name.ends_with(".pending")
            })
            .count();
        assert_eq!(history, 1);
    }

    /// #1672 review (Codex P2): a scan of the directory that fails must
    /// report the failure, not "no copies" — with the live file absent,
    /// `(empty, no failure)` let a replacement land while unverified
    /// pending copies existed, against §5a step 4. A directory the
    /// process cannot list (mode `0o000`) reports `(empty, failed)`, so
    /// the caller fails closed.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_directory_scan_failure_fails_the_pending_copies_report() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(s4::EVS_FILE_NAME);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o000))
            .expect("the directory is unscannable");
        let (copies, failed) = verified_pending_copies(&path).await;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .expect("the directory is scannable again");
        assert!(
            copies.is_empty() && failed,
            "a scan failure reports no copies and the failure"
        );
    }

    /// An `OwnerCertified` group whose seat `target` commits `cert`.
    fn certified_group(cert: &x0x::identity::AgentCertificate, target: [u8; 32]) -> GroupInfo {
        let mut info = group_with([1; 32], target);
        let owner = cert.user_id().expect("owner");
        info.policy.admission = x0x::groups::policy::GroupAdmission::OwnerCertified(owner);
        info.set_member_certificate(&hex::encode(target), cert.clone())
            .expect("certificate");
        info
    }

    fn expiring(not_after: u64) -> (x0x::identity::AgentCertificate, [u8; 32]) {
        let owner = x0x::identity::UserKeypair::generate().expect("owner");
        let agent = x0x::identity::AgentKeypair::generate().expect("agent");
        let cert =
            x0x::identity::AgentCertificate::issue_with_expiry(&owner, &agent, Some(not_after))
                .expect("cert");
        (cert, *agent.agent_id().as_bytes())
    }

    /// #1508 review P1 #2 (CI DIAG #1547, #1548): every S4 route run for a
    /// `prepared` row is the worker's own removal, so the gate and the
    /// under-lock check cancel it once a rebind ends the row. The mark
    /// comes from the row, not from a flag that each caller must set.
    #[test]
    fn the_seal_scope_of_a_prepared_row_marks_the_workers_removal() {
        let key = EvictionKey::new("g", [2; 32]);
        let mut store = ObligationStore::new();
        let expiry = EvictionTrigger::CertificateExpiry {
            certificate_digest: "d".into(),
            not_after: 1,
        };
        store.intake(&key, expiry, None, 0, [0; 16]);
        assert!(
            !eviction_seal_scope(&store, &key).prepared_removal,
            "pending"
        );
        store.get_mut(&key).expect("row").phase = Phase::Prepared;
        assert!(
            eviction_seal_scope(&store, &key).prepared_removal,
            "prepared"
        );
        store.terminate(&key, TerminationCause::CertificateValid);
        assert!(
            !eviction_seal_scope(&store, &key).prepared_removal,
            "a queued ban of an ended row is not the worker's removal"
        );
    }

    /// CI on 05d1ecc (`a_rebind_during_the_expiry_prepare_keeps_the_renewed_seat`):
    /// the pass ended the row and dropped it in the same step, so the end
    /// (`terminated`, `certificate_valid`) was never durable or visible.
    /// ADR 0110 §5: drop a `terminated` row once the end is durable.
    #[test]
    fn an_ended_row_stays_terminated_until_the_evs_holds_it() {
        let now = now_unix_ms() / 1000;
        let (renewed, target) = expiring(now + 86_400);
        let info = certified_group(&renewed, target);
        let key = EvictionKey::new(info.stable_group_id(), target);
        let groups = vec![("k".to_string(), info)];
        let leaves = RetainedLeaves::default();
        let fresh = || {
            let mut inner = S4Inner::default();
            let expiry = EvictionTrigger::CertificateExpiry {
                certificate_digest: "ab".repeat(32),
                not_after: now - 1_000,
            };
            inner.store.intake(&key, expiry, None, 0, [0; 16]);
            inner
        };
        let mut inner = fresh();
        let at = now * 1000;
        reconcile_and_retain(
            &mut inner,
            &groups,
            &leaves,
            &BTreeSet::new(),
            at,
            false,
            true,
        );
        let row = inner.store.get(&key).expect("the ended row is kept");
        assert_eq!(row.phase, Phase::Terminated);
        assert_eq!(row.termination, Some(TerminationCause::CertificateValid));
        assert!(inner.not_durable.contains_key(&key));
        // A later pass before the `.evs` write still keeps it.
        reconcile_and_retain(
            &mut inner,
            &groups,
            &leaves,
            &BTreeSet::new(),
            at,
            false,
            true,
        );
        assert!(inner.store.get(&key).is_some());
        // The `.evs` write covered it: the next pass drops it.
        inner.not_durable.clear();
        reconcile_and_retain(
            &mut inner,
            &groups,
            &leaves,
            &BTreeSet::new(),
            at,
            false,
            true,
        );
        assert!(inner.store.get(&key).is_none());
        // A memory-only sidecar never becomes durable: no hold.
        let mut memory_only = fresh();
        reconcile_and_retain(
            &mut memory_only,
            &groups,
            &leaves,
            &BTreeSet::new(),
            at,
            true,
            true,
        );
        assert!(memory_only.store.get(&key).is_none());
    }

    #[test]
    fn a_rebind_cancels_only_expiry_work_under_the_lock() {
        let now = 1_000_000;
        let (old, target) = expiring(now - 10);
        let info = certified_group(&old, target);
        let key = EvictionKey::new(info.stable_group_id(), target);
        let mut store = ObligationStore::new();
        let expiry = EvictionTrigger::CertificateExpiry {
            certificate_digest: x0x::groups::owner_cert::certificate_digest_hex(&old),
            not_after: now - 10,
        };
        store.intake(&key, expiry, None, 0, [0; 16]);
        let seat = info.members_v2.get(&hex::encode(target));
        let row = store.get(&key).expect("row").clone();
        assert!(exclusion_still_eligible(&row, seat, now));
        assert!(
            !exclusion_still_eligible(&row, seat, now - 20),
            "raw not_after"
        );
        // The rebind commits a renewed certificate into the seat.
        let mut renewed = seat.expect("seat").clone();
        renewed.certificate_digest = Some("ab".repeat(32));
        renewed.certificate = None;
        assert!(!exclusion_still_eligible(&row, Some(&renewed), now));
        // A renewal never cancels revocation work on the same key.
        store.intake(
            &key,
            EvictionTrigger::AgentRevocation {
                record_hash: [3; 32],
                record_bytes: vec![3],
            },
            None,
            0,
            [0; 16],
        );
        let row = store.get(&key).expect("row");
        assert!(exclusion_still_eligible(row, Some(&renewed), now));
    }

    #[test]
    fn an_expiry_handoff_triggers_at_the_raw_not_after_not_at_tau() {
        let now = now_unix_ms() / 1000;
        let (cert, target) = expiring(now - 10);
        let info = certified_group(&cert, target);
        let digest = x0x::groups::owner_cert::certificate_digest_hex(&cert);
        let key = EvictionKey::new(info.stable_group_id(), target);
        let groups = vec![("k".to_string(), info)];
        let leaves = RetainedLeaves::default();
        assert!(
            derive_triggers(&groups, &leaves, &[], now).is_empty(),
            "the own trigger waits for not_after + τ"
        );
        let handoff = ExpiryHandoff {
            certificate_digest: digest.clone(),
            received_unix_ms: (now - 5) * 1000,
        };
        let mut kept = BTreeMap::from([(key.clone(), handoff.clone())]);
        let before = expiry_handoff_triggers(&mut kept, &groups, (now - 20) * 1000);
        assert!(
            before.is_empty() && kept.contains_key(&key),
            "kept until not_after"
        );
        let triggers = expiry_handoff_triggers(&mut kept, &groups, now * 1000);
        assert_eq!(triggers.len(), 1);
        assert_eq!(triggers[0].0, key);
        assert_eq!(triggers[0].3, (now - 5) * 1000, "T_obs is the receipt");
        assert!(kept.is_empty());
        let mut other = BTreeMap::from([(
            key.clone(),
            ExpiryHandoff {
                certificate_digest: "cd".repeat(32),
                ..handoff
            },
        )]);
        assert!(expiry_handoff_triggers(&mut other, &groups, now * 1000).is_empty());
        assert!(
            other.is_empty(),
            "a hand-off for another certificate is dropped"
        );
    }

    /// #1023 (Engineer ruling 1 Nov 2026 02:36 GMT): the creator seat
    /// never opens expiry work from its own expired certificate — not by
    /// its own trigger, not by a kept hand-off, and a row persisted by an
    /// earlier build ends at the reconcile pass. RED without the §1a
    /// guard: the creator's own expired committed certificate derived a
    /// `CertificateExpiry` trigger for the creator seat, while an ordinary
    /// member's still does.
    #[test]
    fn the_expiry_trigger_skips_the_creator_seat() {
        let now = now_unix_ms() / 1000;
        let owner = x0x::identity::UserKeypair::generate().expect("owner");
        let creator_kp = x0x::identity::AgentKeypair::generate().expect("creator");
        let creator = *creator_kp.agent_id().as_bytes();
        let expired = x0x::identity::AgentCertificate::issue_with_expiry(
            &owner,
            &creator_kp,
            Some(now - 3_600),
        )
        .expect("expired creator cert");
        let mut info = group_with(creator, [2; 32]);
        info.policy.admission =
            x0x::groups::policy::GroupAdmission::OwnerCertified(owner.user_id());
        info.set_member_certificate(&hex::encode(creator), expired.clone())
            .expect("the creator's seat binds its certificate");
        // An ordinary member with an equally expired certificate.
        let member_kp = x0x::identity::AgentKeypair::generate().expect("member");
        let member = *member_kp.agent_id().as_bytes();
        let member_expired = x0x::identity::AgentCertificate::issue_with_expiry(
            &owner,
            &member_kp,
            Some(now - 3_600),
        )
        .expect("expired member cert");
        info.add_member(hex::encode(member), GroupRole::Member, None, None);
        info.set_member_certificate(&hex::encode(member), member_expired)
            .expect("the member's seat binds its certificate");
        let stable = info.stable_group_id().to_string();
        let groups = vec![("k".to_string(), info)];
        let leaves = RetainedLeaves::default();
        let triggers = derive_triggers(&groups, &leaves, &[], now);
        assert!(
            triggers.iter().all(|(key, _, _)| key.target != creator),
            "no expiry row may target the creator seat"
        );
        assert!(
            triggers.iter().any(|(key, trigger, _)| key.target == member
                && matches!(trigger, EvictionTrigger::CertificateExpiry { .. })),
            "an ordinary member's expired certificate still opens the work"
        );

        // A kept hand-off naming the creator is dropped, not converted
        // into a trigger.
        let digest = x0x::groups::owner_cert::certificate_digest_hex(&expired);
        let key = EvictionKey::new(stable.clone(), creator);
        let mut kept = BTreeMap::from([(
            key.clone(),
            ExpiryHandoff {
                certificate_digest: digest.clone(),
                received_unix_ms: now * 1000,
            },
        )]);
        assert!(expiry_handoff_triggers(&mut kept, &groups, now * 1000).is_empty());
        assert!(
            kept.is_empty(),
            "a hand-off naming the creator seat is dropped"
        );

        // A row persisted by an earlier build that names the creator ends
        // at the reconcile pass, like a renewed row ends.
        let mut inner = S4Inner::default();
        inner.store.intake(
            &key,
            EvictionTrigger::CertificateExpiry {
                certificate_digest: digest,
                not_after: now - 3_600,
            },
            None,
            0,
            [0; 16],
        );
        reconcile_and_retain(
            &mut inner,
            &groups,
            &leaves,
            &BTreeSet::new(),
            now * 1000,
            false,
            true,
        );
        let row = inner.store.get(&key).expect("the ended row is kept");
        assert_eq!(row.phase, Phase::Terminated);
        assert_eq!(row.termination, Some(TerminationCause::CreatorSeatExempt));
    }

    /// #1023 (Claude review 2 Nov 2026 16:49, blocking finding; Engineer
    /// ruling 1 Nov 02:36 GMT): the creator's expired, held certificate
    /// must not block the S4 eviction of a revoked member. The hold
    /// reports the creator `DigestPending`, and before the fix the S4
    /// removal seal (`seal_commit_owner_certified` →
    /// `seal_owner_certified_unbounded`) refused with
    /// `OwnerCertMemberPending [creator]`: no fetch can renew the
    /// creator's COMMITTED certificate, so the revoked member stayed
    /// seated until the creator renewed. An ordinary seal outside the S4
    /// scope keeps the typed refusal, and an S4 seal whose working copy
    /// still seats its target is not let through.
    ///
    /// The creator holds a Member seat here (the hold is identity-based,
    /// not role-based) so this node, a clean admin, signs the seal.
    #[tokio::test]
    async fn a_revoked_member_is_evicted_while_the_creators_certificate_is_expired(
    ) -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let now_ms = now_unix_ms();
        let owner = x0x::identity::UserKeypair::generate()?;
        // The remote creator's OWN certificate is expired: byte-bearing
        // and committed to its seat.
        let creator_kp = x0x::identity::AgentKeypair::generate()?;
        let creator_hex = hex::encode(creator_kp.agent_id().as_bytes());
        let expired_creator = x0x::identity::AgentCertificate::issue_with_expiry(
            &owner,
            &creator_kp,
            Some(now_ms / 1000 - 3_600),
        )?;
        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        let local_cert =
            x0x::identity::AgentCertificate::issue(&owner, state.agent.identity().agent_keypair())?;
        let target = x0x::identity::AgentKeypair::generate()?;
        let target_hex = hex::encode(target.agent_id().as_bytes());
        let target_cert = x0x::identity::AgentCertificate::issue(&owner, &target)?;

        let mut info = GroupInfo::new(
            "s4-hold".into(),
            String::new(),
            creator_kp.agent_id(),
            "a7".repeat(16),
        );
        info.policy.admission =
            x0x::groups::policy::GroupAdmission::OwnerCertified(owner.user_id());
        info.set_member_certificate(&creator_hex, expired_creator)
            .expect("the creator's seat binds its certificate");
        info.members_v2
            .get_mut(&creator_hex)
            .expect("creator seat")
            .role = GroupRole::Member;
        info.add_member(local_hex.clone(), GroupRole::Admin, None, None);
        info.set_member_certificate(&local_hex, local_cert)
            .expect("the admin's seat binds its certificate");
        info.add_member(
            target_hex.clone(),
            GroupRole::Member,
            Some(local_hex.clone()),
            None,
        );
        info.set_member_certificate(&target_hex, target_cert)
            .expect("the target's seat binds its certificate");
        info.recompute_state_hash();
        assert!(
            info.creator_expired_certificate_hold(&creator_hex, now_ms / 1000),
            "premise: the creator seat is held"
        );
        let signing_kp = state.agent.identity().agent_keypair();
        let scope = EvictionSealScope {
            stable_group_id: info.stable_group_id().to_string(),
            target_hex: target_hex.clone(),
            pending_targets: BTreeSet::new(),
            prepared_removal: true,
        };

        // The S4 removal before its working copy excludes the target: the
        // held creator does not let the seal through.
        let mut seated = info.clone();
        let refused = S4_EVICTION_SEAL
            .scope(
                scope.clone(),
                crate::server::routes::named_groups::seal_commit_owner_certified(
                    &state,
                    &mut seated,
                    signing_kp,
                    now_ms,
                ),
            )
            .await;
        assert!(
            matches!(
                refused,
                Err(x0x::groups::state_commit::ApplyError::OwnerCertMemberPending { .. })
            ),
            "the target is still seated: {refused:?}"
        );

        // The removal's working copy: the revoked target is excluded.
        info.remove_member(&target_hex, Some(local_hex.clone()));

        // An ordinary seal keeps the typed refusal for the held creator.
        let mut ordinary = info.clone();
        let ordinary_seal = crate::server::routes::named_groups::seal_commit_owner_certified(
            &state,
            &mut ordinary,
            signing_kp,
            now_ms,
        )
        .await;
        match ordinary_seal {
            Err(x0x::groups::state_commit::ApplyError::OwnerCertMemberPending {
                members, ..
            }) => assert_eq!(members, vec![creator_hex.clone()]),
            other => panic!("an ordinary seal refuses on the held creator: {other:?}"),
        }

        // A held creator alongside a genuinely digest-pending seat: the S4
        // pass needs EVERY pending seat to be a held creator, so this
        // still refuses (red if the check were weakened to "any").
        let mut with_pending = info.clone();
        let other = x0x::identity::AgentKeypair::generate()?;
        let other_hex = hex::encode(other.agent_id().as_bytes());
        let other_cert = x0x::identity::AgentCertificate::issue(&owner, &other)?;
        with_pending.add_member(other_hex.clone(), GroupRole::Member, None, None);
        with_pending
            .members_v2
            .get_mut(&other_hex)
            .expect("pending seat")
            .certificate_digest =
            Some(x0x::groups::owner_cert::certificate_digest_hex(&other_cert));
        let mixed = S4_EVICTION_SEAL
            .scope(
                scope.clone(),
                crate::server::routes::named_groups::seal_commit_owner_certified(
                    &state,
                    &mut with_pending,
                    signing_kp,
                    now_ms,
                ),
            )
            .await;
        match mixed {
            Err(x0x::groups::state_commit::ApplyError::OwnerCertMemberPending {
                members, ..
            }) => assert!(
                members.contains(&other_hex),
                "the digest-pending seat is named: {members:?}"
            ),
            other => panic!("a non-creator pending seat keeps the refusal: {other:?}"),
        }

        // The S4 removal seals: the revoked member is evicted while the
        // creator is held. RED before the fix: `OwnerCertMemberPending`.
        let sealed = S4_EVICTION_SEAL
            .scope(
                scope,
                crate::server::routes::named_groups::seal_commit_owner_certified(
                    &state, &mut info, signing_kp, now_ms,
                ),
            )
            .await;
        assert!(
            sealed.is_ok(),
            "the S4 removal seals past the held creator: {sealed:?}"
        );
        assert_eq!(
            info.members_v2[&target_hex].state,
            GroupMemberState::Removed
        );
        assert_eq!(
            info.members_v2[&creator_hex].state,
            GroupMemberState::Active,
            "the creator stays seated"
        );
        state.agent.shutdown().await;
        Ok(())
    }

    /// Claude review of PR #1753/#1755 (2 Nov 2026), blocking finding 2:
    /// the eviction arm of the explicit seal lifted the restore quarantine
    /// when the ONLY pending seats left were DigestPending — a held
    /// creator. The 409 refusal that keeps `owner_cert_reverify_required`
    /// set was unreachable, so the flag (and the fork marker) cleared
    /// while the creator still waited for its renewal. RED before the
    /// fix: `Ok` with the flag cleared on the live record.
    #[tokio::test]
    async fn an_evicting_seal_keeps_the_restore_quarantine_while_a_held_creator_pends(
    ) -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let owner = x0x::identity::UserKeypair::generate()?;
        let target = x0x::identity::AgentKeypair::generate()?;
        let target_hex = hex::encode(target.agent_id().as_bytes());
        let target_cert = x0x::identity::AgentCertificate::issue(&owner, &target)?;
        // A verified self-revocation puts the target in the verdict's
        // Failed set (ADR-0018: self-revocation is authority-verifiable
        // from the record alone).
        self_revoke(&state, &owner, &target).await?;
        let (mut info, creator_hex, local_hex) = held_creator_group(
            &state,
            &owner,
            "9d",
            GroupRole::Member,
            &[(target, Some(target_cert))],
        )
        .await?;
        let group_id = info.stable_group_id().to_string();
        assert!(
            info.creator_expired_certificate_hold(&creator_hex, now_unix_ms() / 1000),
            "premise: the creator seat is held"
        );
        info.owner_cert_reverify_required = true;
        info.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info);

        let result =
            super::super::owner_certified_seal_with_eviction(&state, &group_id, &local_hex).await;
        let Some(Err((code, Json(body)))) = result else {
            panic!("pending seats remain: the seal must refuse")
        };
        assert_eq!(code, StatusCode::CONFLICT);
        let error = body["error"].as_str().unwrap_or_default();
        assert!(
            error.contains("members pending certificate resolution"),
            "the typed refusal names the pending seats: {error}"
        );
        assert!(
            error.contains(&creator_hex),
            "the pending list names the held creator: {error}"
        );
        let groups = state.named_groups.read().await;
        let live = groups.get(&group_id).expect("group");
        assert_eq!(
            live.members_v2[&target_hex].state,
            GroupMemberState::Removed,
            "the revoked member's eviction still committed"
        );
        assert!(
            live.owner_cert_reverify_required,
            "the restore quarantine stays set while the creator pends"
        );
        drop(groups);
        state.agent.shutdown().await;
        Ok(())
    }

    /// An OwnerCertified, plaintext (SignedPublic) policy — the #1023
    /// review-round fixture shape. The seal under test is the quarantine
    /// and pending logic, not the survivor-envelope preflight a GSS
    /// rotation adds.
    fn owner_certified_signed_public(
        owner: &x0x::identity::UserId,
    ) -> x0x::groups::policy::GroupPolicy {
        x0x::groups::policy::GroupPolicy {
            discoverability: x0x::groups::policy::GroupDiscoverability::Hidden,
            admission: x0x::groups::policy::GroupAdmission::OwnerCertified(*owner),
            confidentiality: x0x::groups::GroupConfidentiality::SignedPublic,
            read_access: x0x::groups::policy::GroupReadAccess::MembersOnly,
            write_access: x0x::groups::policy::GroupWriteAccess::MembersOnly,
        }
    }

    /// The #1023 review-round fixture: an OwnerCertified group built by a
    /// remote creator whose OWN certificate is expired (a held creator at
    /// `creator_role`), this local node as a clean admin, and one extra
    /// seat per `extras` entry — `Some(cert)` seats the bytes, `None`
    /// leaves a committed digest with no bytes (a digest-only seat).
    /// Returns the info, the creator hex and the local hex.
    async fn held_creator_group(
        state: &Arc<AppState>,
        owner: &x0x::identity::UserKeypair,
        mls_id: &str,
        creator_role: GroupRole,
        extras: &[(
            x0x::identity::AgentKeypair,
            Option<x0x::identity::AgentCertificate>,
        )],
    ) -> anyhow::Result<(GroupInfo, String, String)> {
        let creator_kp = x0x::identity::AgentKeypair::generate()?;
        let creator_hex = hex::encode(creator_kp.agent_id().as_bytes());
        let expired_creator = x0x::identity::AgentCertificate::issue_with_expiry(
            owner,
            &creator_kp,
            Some(now_unix_ms() / 1000 - 3_600),
        )?;
        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        let local_cert =
            x0x::identity::AgentCertificate::issue(owner, state.agent.identity().agent_keypair())?;
        let mut info = GroupInfo::with_policy(
            format!("s4-{mls_id}"),
            String::new(),
            creator_kp.agent_id(),
            mls_id.repeat(16),
            owner_certified_signed_public(&owner.user_id()),
        );
        info.set_member_certificate(&creator_hex, expired_creator)
            .expect("the creator's seat binds its certificate");
        info.members_v2
            .get_mut(&creator_hex)
            .expect("creator seat")
            .role = creator_role;
        info.add_member(local_hex.clone(), GroupRole::Admin, None, None);
        info.set_member_certificate(&local_hex, local_cert)
            .expect("the admin's seat binds its certificate");
        for (kp, cert) in extras {
            let hex_id = hex::encode(kp.agent_id().as_bytes());
            info.add_member(
                hex_id.clone(),
                GroupRole::Member,
                Some(local_hex.clone()),
                None,
            );
            match cert {
                Some(cert) => info
                    .set_member_certificate(&hex_id, cert.clone())
                    .expect("the seat binds its certificate"),
                None => {
                    info.members_v2
                        .get_mut(&hex_id)
                        .expect("seat")
                        .certificate_digest = Some("6e".repeat(32))
                }
            }
        }
        info.recompute_state_hash();
        Ok((info, creator_hex, local_hex))
    }

    /// A verified self-revocation of `kp` in `state`'s set (ADR-0018:
    /// self-revocation is authority-verifiable from the record alone).
    async fn self_revoke(
        state: &Arc<AppState>,
        owner: &x0x::identity::UserKeypair,
        kp: &x0x::identity::AgentKeypair,
    ) -> anyhow::Result<()> {
        let cert = x0x::identity::AgentCertificate::issue(owner, kp)?;
        let record = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::Agent(kp.agent_id()),
            kp.public_key(),
            kp.secret_key(),
            now_unix_ms() / 1000,
            Some("#1023 regression".to_string()),
        )?;
        state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(record, Some(&cert))?;
        Ok(())
    }

    /// #1023 finding 6a (Claude review, 2 Nov 2026): the S4 held-creator
    /// pass is an `.all`, not an `.any`. A held creator PLUS a second,
    /// genuinely digest-pending seat (a non-creator seat with a committed
    /// digest and no bytes) must still refuse — that seat is evidence
    /// convergence the seal waits for. A weakening to `.any` lets the
    /// removal seal and must fail here.
    #[tokio::test]
    async fn an_s4_seal_refuses_a_digest_pending_seat_beside_the_held_creator() -> anyhow::Result<()>
    {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let owner = x0x::identity::UserKeypair::generate()?;
        let target = x0x::identity::AgentKeypair::generate()?;
        let target_hex = hex::encode(target.agent_id().as_bytes());
        let target_cert = x0x::identity::AgentCertificate::issue(&owner, &target)?;
        let digest_only = x0x::identity::AgentKeypair::generate()?;
        let digest_hex = hex::encode(digest_only.agent_id().as_bytes());
        let (mut info, creator_hex, local_hex) = held_creator_group(
            &state,
            &owner,
            "aa",
            GroupRole::Member,
            &[(target, Some(target_cert)), (digest_only, None)],
        )
        .await?;
        info.remove_member(&target_hex, Some(local_hex.clone()));
        let scope = EvictionSealScope {
            stable_group_id: info.stable_group_id().to_string(),
            target_hex: target_hex.clone(),
            pending_targets: BTreeSet::new(),
            prepared_removal: true,
        };
        let refused = S4_EVICTION_SEAL
            .scope(
                scope,
                crate::server::routes::named_groups::seal_commit_owner_certified(
                    &state,
                    &mut info,
                    state.agent.identity().agent_keypair(),
                    now_unix_ms(),
                ),
            )
            .await;
        match refused {
            Err(x0x::groups::state_commit::ApplyError::OwnerCertMemberPending {
                members, ..
            }) => {
                assert!(
                    members.contains(&creator_hex),
                    "names the held creator: {members:?}"
                );
                assert!(
                    members.contains(&digest_hex),
                    "names the digest-only seat: {members:?}"
                );
            }
            other => panic!("the digest-only seat keeps the gate: {other:?}"),
        }
        state.agent.shutdown().await;
        Ok(())
    }

    /// #1023 finding 6b: the failed-members arm of the seal. A revoked or
    /// expired seat plus a NON-creator digest-pending seat is
    /// `OwnerCertifiedEvictionRequired` — not `MemberPending` — even inside
    /// an S4 scope whose tolerance would otherwise cover the failing seat
    /// (`pending_blocks_seal` stays true).
    #[tokio::test]
    async fn a_digest_pending_non_creator_keeps_the_eviction_required_refusal() -> anyhow::Result<()>
    {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let now_ms = now_unix_ms();
        let owner = x0x::identity::UserKeypair::generate()?;
        let target = x0x::identity::AgentKeypair::generate()?;
        let target_hex = hex::encode(target.agent_id().as_bytes());
        let target_cert = x0x::identity::AgentCertificate::issue(&owner, &target)?;
        let failing = x0x::identity::AgentKeypair::generate()?;
        let failing_hex = hex::encode(failing.agent_id().as_bytes());
        // An expired NON-creator certificate: a definitive failure.
        let failing_cert = x0x::identity::AgentCertificate::issue_with_expiry(
            &owner,
            &failing,
            Some(now_ms / 1000 - 3_600),
        )?;
        let digest_only = x0x::identity::AgentKeypair::generate()?;
        let (mut info, _creator_hex, local_hex) = held_creator_group(
            &state,
            &owner,
            "ab",
            GroupRole::Member,
            &[
                (target, Some(target_cert)),
                (failing, Some(failing_cert)),
                (digest_only, None),
            ],
        )
        .await?;
        info.remove_member(&target_hex, Some(local_hex.clone()));
        let scope = EvictionSealScope {
            stable_group_id: info.stable_group_id().to_string(),
            target_hex: target_hex.clone(),
            // The failing seat is another open row: tolerance alone would
            // let this removal seal (ADR 0110 §3).
            pending_targets: BTreeSet::from([failing_hex.clone()]),
            prepared_removal: true,
        };
        let tolerated = S4_EVICTION_SEAL
            .scope(scope.clone(), async {
                s4_eviction_seal_tolerates(&info, std::slice::from_ref(&failing_hex))
            })
            .await;
        assert!(
            tolerated,
            "premise: the scope tolerates the other failing seat"
        );
        let refused = S4_EVICTION_SEAL
            .scope(
                scope,
                crate::server::routes::named_groups::seal_commit_owner_certified(
                    &state,
                    &mut info,
                    state.agent.identity().agent_keypair(),
                    now_unix_ms(),
                ),
            )
            .await;
        match refused {
            Err(x0x::groups::state_commit::ApplyError::OwnerCertifiedEvictionRequired {
                members,
                ..
            }) => assert_eq!(members, vec![failing_hex]),
            other => panic!("the digest-only seat keeps the eviction gate: {other:?}"),
        }
        state.agent.shutdown().await;
        Ok(())
    }

    /// #1023 finding 6c: the hold is identity-based, not role-based. The
    /// existing test demotes the creator to Member; here the creator keeps
    /// the Owner role and the S4 eviction of the revoked member still
    /// seals.
    #[tokio::test]
    async fn an_s4_eviction_seals_while_the_held_creator_keeps_the_owner_role() -> anyhow::Result<()>
    {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let owner = x0x::identity::UserKeypair::generate()?;
        let target = x0x::identity::AgentKeypair::generate()?;
        let target_hex = hex::encode(target.agent_id().as_bytes());
        let target_cert = x0x::identity::AgentCertificate::issue(&owner, &target)?;
        self_revoke(&state, &owner, &target).await?;
        let (mut info, creator_hex, local_hex) = held_creator_group(
            &state,
            &owner,
            "ad",
            GroupRole::Owner,
            &[(target, Some(target_cert))],
        )
        .await?;
        info.remove_member(&target_hex, Some(local_hex.clone()));
        let scope = EvictionSealScope {
            stable_group_id: info.stable_group_id().to_string(),
            target_hex: target_hex.clone(),
            pending_targets: BTreeSet::new(),
            prepared_removal: true,
        };
        let sealed = S4_EVICTION_SEAL
            .scope(
                scope,
                crate::server::routes::named_groups::seal_commit_owner_certified(
                    &state,
                    &mut info,
                    state.agent.identity().agent_keypair(),
                    now_unix_ms(),
                ),
            )
            .await;
        assert!(
            sealed.is_ok(),
            "the S4 removal seals past the held Owner: {sealed:?}"
        );
        assert_eq!(
            info.members_v2[&creator_hex].state,
            GroupMemberState::Active
        );
        state.agent.shutdown().await;
        Ok(())
    }

    /// #1023 findings 6d/6e: the same scenario through the real route
    /// handler (`POST /groups/:id/state/seal`). The revoked member is
    /// evicted, and the response is the typed 409 — "members pending
    /// certificate resolution" — naming the held creator, so the restore
    /// quarantine stays set.
    #[tokio::test]
    async fn the_seal_route_evicts_a_revoked_member_and_refuses_on_the_held_creator(
    ) -> anyhow::Result<()> {
        let (mut state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        // ADR 0110 §2: the route's seal gate waits for head sync like the
        // worker; start past the restart wait so the seal is not deferred.
        Arc::get_mut(&mut state)
            .expect("the fresh test state is not shared yet")
            .revocation_evictions = S4Runtime::new(s4::S4Timing {
            restart_sync_wait: Duration::ZERO,
            ..s4::S4Timing::default()
        });
        let owner = x0x::identity::UserKeypair::generate()?;
        let target = x0x::identity::AgentKeypair::generate()?;
        let target_hex = hex::encode(target.agent_id().as_bytes());
        let target_cert = x0x::identity::AgentCertificate::issue(&owner, &target)?;
        self_revoke(&state, &owner, &target).await?;
        let (info, creator_hex, _local_hex) = held_creator_group(
            &state,
            &owner,
            "ae",
            GroupRole::Member,
            &[(target, Some(target_cert))],
        )
        .await?;
        let group_id = info.stable_group_id().to_string();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info);

        let response = super::super::seal_group_state(
            State(Arc::clone(&state)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Path(group_id.clone()),
        )
        .await
        .into_response();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
        let body: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(status, StatusCode::CONFLICT, "the route refuses: {body}");
        let error = body["error"].as_str().unwrap_or_default();
        assert!(
            error.contains("members pending certificate resolution"),
            "the typed refusal names the pending seats: {error}"
        );
        assert!(
            error.contains(&creator_hex),
            "the pending list names the held creator: {error}"
        );
        let groups = state.named_groups.read().await;
        let live = groups.get(&group_id).expect("group");
        assert_eq!(
            live.members_v2[&target_hex].state,
            GroupMemberState::Removed,
            "the revoked member's eviction committed"
        );
        drop(groups);
        state.agent.shutdown().await;
        Ok(())
    }

    /// #1023 finding 7 (decision, 2 Nov 2026): the hold protects the
    /// creator's SEAT from eviction; it does not grant an expired creator
    /// seal AUTHORITY. ADR 0110 §1a stands: an admin whose own selected
    /// (committed) certificate is expired may not seal. The eligibility
    /// check is certificate-direct — `local_certificate_expired` reads the
    /// seat's committed bytes, never the verdict's Failed set — so the
    /// hold's DigestPending classification of the creator seat does not
    /// make this node an eligible S4 committer.
    #[test]
    fn an_expired_creator_still_may_not_be_the_local_s4_committer() {
        let now = now_unix_ms() / 1000;
        let owner = x0x::identity::UserKeypair::generate().expect("owner");
        let creator_kp = x0x::identity::AgentKeypair::generate().expect("creator");
        let local = *creator_kp.agent_id().as_bytes();
        let expired = x0x::identity::AgentCertificate::issue_with_expiry(
            &owner,
            &creator_kp,
            Some(now - 48 * 3_600),
        )
        .expect("expired creator cert");
        let mut info = group_with(local, [2; 32]);
        info.policy = owner_certified_signed_public(&owner.user_id());
        info.set_member_certificate(&hex::encode(local), expired)
            .expect("the creator's seat binds its certificate");
        let verdict =
            info.owner_cert_verdict(&x0x::groups::owner_cert::OwnerCertEvidence::new(now));
        assert_eq!(
            verdict.digest_pending(),
            vec![hex::encode(local)],
            "premise: the hold reports the local creator DigestPending"
        );
        assert!(
            verdict.failed().is_empty(),
            "the hold keeps the creator out of the Failed set"
        );
        assert!(
            local_certificate_expired(&info, &local, now),
            "the certificate-direct check still refuses the expired creator as committer"
        );
    }

    /// #1023 finding 6f: carried bytes that hash to the committed digest
    /// but are EXPIRED on a NON-creator seat are `Failed` — not Clean, not
    /// held. Only the creator's own expired certificate holds, so the seal
    /// takes the eviction path for this seat, never the pending path.
    #[test]
    fn an_expired_non_creator_certificate_is_failed_not_held() {
        let now = now_unix_ms() / 1000;
        let owner = x0x::identity::UserKeypair::generate().expect("owner");
        let creator_kp = x0x::identity::AgentKeypair::generate().expect("creator");
        let member_kp = x0x::identity::AgentKeypair::generate().expect("member");
        let member_hex = hex::encode(member_kp.agent_id().as_bytes());
        let mut info = GroupInfo::with_policy(
            "expired-member".into(),
            String::new(),
            creator_kp.agent_id(),
            "af".repeat(16),
            owner_certified_signed_public(&owner.user_id()),
        );
        info.set_member_certificate(
            &hex::encode(creator_kp.agent_id().as_bytes()),
            x0x::identity::AgentCertificate::issue(&owner, &creator_kp)
                .expect("valid creator cert"),
        )
        .expect("the creator's seat binds its certificate");
        info.add_member(member_hex.clone(), GroupRole::Member, None, None);
        info.set_member_certificate(
            &member_hex,
            x0x::identity::AgentCertificate::issue_with_expiry(
                &owner,
                &member_kp,
                Some(now - 3_600),
            )
            .expect("expired member cert"),
        )
        .expect("the member's seat binds its certificate");
        let verdict =
            info.owner_cert_verdict(&x0x::groups::owner_cert::OwnerCertEvidence::new(now));
        assert_eq!(
            verdict.failed(),
            vec![(
                member_hex.clone(),
                x0x::groups::owner_cert::OwnerCertFailure::Expired
            )],
            "an expired non-creator certificate is a definitive failure"
        );
        assert!(
            !info.creator_expired_certificate_hold(&member_hex, now),
            "the hold is the creator's alone"
        );
        assert!(
            verdict.digest_pending().is_empty(),
            "the seal must not wait on this seat"
        );
    }

    /// #1023 (Claude review at 8adc863e, blocking; ADR 0110 §1a: an admin
    /// whose own certificate is expired may not seal): the held-creator S4
    /// pass lets OTHER admins seal past a held creator, never the held
    /// creator itself. A held creator is `DigestPending`, not `Failed`, so
    /// without the signer check the queued-ban drain (which checks only
    /// admin rank and head sync) let an expired creator seal a ban.
    #[tokio::test]
    async fn a_held_creator_cannot_sign_an_s4_seal() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let now_ms = now_unix_ms();
        let owner = x0x::identity::UserKeypair::generate()?;
        let signing_kp = state.agent.identity().agent_keypair();
        // THIS node is the creator, and its own certificate is expired.
        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        let expired_local = x0x::identity::AgentCertificate::issue_with_expiry(
            &owner,
            signing_kp,
            Some(now_ms / 1000 - 3_600),
        )?;
        let other_admin = x0x::identity::AgentKeypair::generate()?;
        let other_hex = hex::encode(other_admin.agent_id().as_bytes());
        let other_cert = x0x::identity::AgentCertificate::issue(&owner, &other_admin)?;
        let target = x0x::identity::AgentKeypair::generate()?;
        let target_hex = hex::encode(target.agent_id().as_bytes());
        let target_cert = x0x::identity::AgentCertificate::issue(&owner, &target)?;

        let mut info = GroupInfo::new(
            "s4-held-signer".into(),
            String::new(),
            state.agent.agent_id(),
            "a8".repeat(16),
        );
        info.policy.admission =
            x0x::groups::policy::GroupAdmission::OwnerCertified(owner.user_id());
        info.set_member_certificate(&local_hex, expired_local)
            .expect("the creator's seat binds its certificate");
        info.add_member(other_hex.clone(), GroupRole::Admin, None, None);
        info.set_member_certificate(&other_hex, other_cert)
            .expect("the admin's seat binds its certificate");
        info.add_member(target_hex.clone(), GroupRole::Member, None, None);
        info.set_member_certificate(&target_hex, target_cert)
            .expect("the target's seat binds its certificate");
        info.recompute_state_hash();
        assert!(
            info.creator_expired_certificate_hold(&local_hex, now_ms / 1000),
            "premise: this node is the held creator"
        );
        info.remove_member(&target_hex, Some(local_hex.clone()));
        let scope = EvictionSealScope {
            stable_group_id: info.stable_group_id().to_string(),
            target_hex: target_hex.clone(),
            pending_targets: BTreeSet::new(),
            prepared_removal: false,
        };
        let sealed = S4_EVICTION_SEAL
            .scope(
                scope,
                crate::server::routes::named_groups::seal_commit_owner_certified(
                    &state, &mut info, signing_kp, now_ms,
                ),
            )
            .await;
        match sealed {
            Err(x0x::groups::state_commit::ApplyError::OwnerCertMemberPending {
                members, ..
            }) => assert_eq!(members, vec![local_hex.clone()]),
            other => panic!("a held creator may not sign the S4 seal: {other:?}"),
        }
        state.agent.shutdown().await;
        Ok(())
    }

    /// ADR 0110 §1a hand-off evidence (#1508 review P2 #5): a verified
    /// expiry hand-off carries the bytes of a digest-only seat's committed
    /// certificate. The receiver verifies and installs them, and its
    /// observation starts once its clock passes the raw `not_after`, not
    /// only at its own trigger time `not_after + τ`.
    #[tokio::test]
    async fn an_expiry_handoff_installs_its_certificate_and_starts_at_raw_not_after(
    ) -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let owner = x0x::identity::UserKeypair::generate()?;
        let target_kp = x0x::identity::AgentKeypair::generate()?;
        let target_hex = hex::encode(target_kp.agent_id().as_bytes());
        let sender = x0x::identity::AgentKeypair::generate()?.agent_id();
        let now_unix = now_unix_ms() / 1000;
        // Past the raw `not_after`, but not past `not_after + τ`.
        let not_after = now_unix - 10;
        let cert = x0x::identity::AgentCertificate::issue_with_expiry(
            &owner,
            &target_kp,
            Some(not_after),
        )?;
        let digest = x0x::groups::owner_cert::certificate_digest_hex(&cert);
        let group_id = "a1".repeat(16);
        let stable = {
            let local = state.agent.agent_id();
            let mut info =
                GroupInfo::new("s4-handoff".into(), String::new(), local, group_id.clone());
            info.policy.admission =
                x0x::groups::policy::GroupAdmission::OwnerCertified(owner.user_id());
            let local_hex = hex::encode(local.as_bytes());
            info.add_member(
                target_hex.clone(),
                GroupRole::Member,
                Some(local_hex.clone()),
                None,
            );
            info.add_member(
                hex::encode(sender.as_bytes()),
                GroupRole::Admin,
                Some(local_hex),
                None,
            );
            // A digest-only seat: the roster commits the digest only.
            info.members_v2
                .get_mut(&target_hex)
                .expect("seat")
                .certificate_digest = Some(digest.clone());
            info.recompute_state_hash();
            let stable = info.stable_group_id().to_string();
            state
                .named_groups
                .write()
                .await
                .insert(group_id.clone(), info);
            stable
        };
        let handoff = s4::EvictionHandoffV1 {
            stable_group_id: stable.clone(),
            target: *target_kp.agent_id().as_bytes(),
            observed_parent_head: String::new(),
            revocation_records: Vec::new(),
            self_leave_commit: None,
            expired_certificate: Some(s4::HandoffExpiredCertificate {
                certificate_digest: digest.clone(),
                certificate_bytes: Some(bincode::serialize(&cert)?),
            }),
            renewed_certificate: None,
        };
        let payload = s4::encode_handoff(&handoff)?;
        receive_handoff(&state, sender, &payload).await;

        let installed = state
            .named_groups
            .read()
            .await
            .get(&group_id)
            .and_then(|info| info.members_v2.get(&target_hex))
            .and_then(|member| member.certificate.clone());
        assert_eq!(
            installed.as_ref(),
            Some(&cert),
            "the carried bytes are installed"
        );
        let key = EvictionKey::new(stable, *target_kp.agent_id().as_bytes());
        let inner = state.revocation_evictions.inner.lock().await;
        let row = inner
            .store
            .get(&key)
            .expect("the hand-off opens expiry work at the raw not_after");
        assert_eq!(row.expired_certificates.get(&digest), Some(&not_after));
        assert!(row.earliest_handoff_receipt_unix_ms.is_some());
        Ok(())
    }

    /// ADR 0110 §1a and §2 (L175) restart (#1508 review gap 3): a verified
    /// expiry hand-off kept before this node's clock passes the raw
    /// `not_after` survives a restart. After the restart, T_obs still
    /// starts at the raw `not_after`, not at the own trigger `not_after + τ`.
    #[tokio::test]
    async fn a_kept_expiry_handoff_survives_a_restart() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let owner = x0x::identity::UserKeypair::generate()?;
        let target_kp = x0x::identity::AgentKeypair::generate()?;
        let target_hex = hex::encode(target_kp.agent_id().as_bytes());
        let sender = x0x::identity::AgentKeypair::generate()?.agent_id();
        let not_after = now_unix_ms() / 1000 + 2;
        let cert = x0x::identity::AgentCertificate::issue_with_expiry(
            &owner,
            &target_kp,
            Some(not_after),
        )?;
        let digest = x0x::groups::owner_cert::certificate_digest_hex(&cert);
        let group_id = "a5".repeat(16);
        let local = state.agent.agent_id();
        let mut info = GroupInfo::new("s4-kept".into(), String::new(), local, group_id.clone());
        info.policy.admission =
            x0x::groups::policy::GroupAdmission::OwnerCertified(owner.user_id());
        let local_hex = hex::encode(local.as_bytes());
        info.add_member(
            target_hex.clone(),
            GroupRole::Member,
            Some(local_hex.clone()),
            None,
        );
        info.add_member(
            hex::encode(sender.as_bytes()),
            GroupRole::Admin,
            Some(local_hex),
            None,
        );
        info.set_member_certificate(&target_hex, cert)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        info.recompute_state_hash();
        let stable = info.stable_group_id().to_string();
        state.named_groups.write().await.insert(group_id, info);
        let handoff = s4::EvictionHandoffV1 {
            stable_group_id: stable.clone(),
            target: *target_kp.agent_id().as_bytes(),
            observed_parent_head: String::new(),
            revocation_records: Vec::new(),
            self_leave_commit: None,
            expired_certificate: Some(s4::HandoffExpiredCertificate {
                certificate_digest: digest,
                certificate_bytes: None,
            }),
            renewed_certificate: None,
        };
        receive_handoff(&state, sender, &s4::encode_handoff(&handoff)?).await;
        let key = EvictionKey::new(stable, *target_kp.agent_id().as_bytes());
        assert!(
            state
                .revocation_evictions
                .inner
                .lock()
                .await
                .store
                .get(&key)
                .is_none(),
            "before the raw not_after the hand-off is only kept"
        );

        // Restart: the S4 state is reloaded from disk.
        *state.revocation_evictions.inner.lock().await = S4Inner::default();
        load_persisted_obligations(&state).await;
        while now_unix_ms() / 1000 <= not_after {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        revocation_eviction_pass(&state).await;

        let inner = state.revocation_evictions.inner.lock().await;
        let row = inner
            .store
            .get(&key)
            .expect("the kept hand-off survives the restart and opens the work");
        assert_eq!(
            row.earliest_handoff_receipt_unix_ms,
            Some((not_after + 1) * 1000),
            "T_obs is the raw not_after"
        );
        Ok(())
    }

    /// The [`uda_state_after_restart`] result: the state, the group ID,
    /// the row key, the designated admin, the sidecar bytes and the data
    /// directory guard.
    type UdaRestart = (
        Arc<AppState>,
        String,
        EvictionKey,
        [u8; 32],
        Vec<u8>,
        tempfile::TempDir,
    );

    /// #1581 (ADR 0110 §2, L170–L173, David 4 Nov 2026): the restart-test
    /// shape. Open one revocation row where the local admin waits as
    /// rank 1 under a lower designated admin, attach the given outbound
    /// hand-off outcome against that designated admin (`None` for no
    /// record), persist the sidecar and reload the whole S4 state from
    /// disk. Returns the state, the group ID, the row key, the
    /// designated admin, the bytes the sidecar write put on disk, and
    /// the data directory guard: the caller holds it, so a later
    /// sidecar write still finds the directory.
    async fn uda_state_after_restart(
        outcome: Option<s4::DesignatedHandoffOutcome>,
    ) -> anyhow::Result<UdaRestart> {
        let (state, dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let (state, group_id, key, designated, bytes) =
            uda_open_row_over_state(state, outcome).await?;
        Ok((state, group_id, key, designated, bytes, dir))
    }

    /// #1581: the [`uda_state_after_restart`] row shape over a caller's
    /// state, so a hermetic loopback agent can drive the §4 dispatch.
    async fn uda_open_row_over_state(
        state: Arc<AppState>,
        outcome: Option<s4::DesignatedHandoffOutcome>,
    ) -> anyhow::Result<(Arc<AppState>, String, EvictionKey, [u8; 32], Vec<u8>)> {
        let local = *state.agent.agent_id().as_bytes();
        // The designated admin is the lowest raw-ID eligible admin, so
        // generate one lower than the local admin: the local node waits
        // as rank 1 and never dispatches to itself.
        let designated_kp = loop {
            let candidate = x0x::identity::AgentKeypair::generate()?;
            if candidate.agent_id().as_bytes() < &local {
                break candidate;
            }
        };
        let designated = *designated_kp.agent_id().as_bytes();
        let target = *x0x::identity::AgentKeypair::generate()?
            .agent_id()
            .as_bytes();
        let target_hex = hex::encode(target);
        let local_hex = hex::encode(local);
        let group_id = "b7".repeat(16);
        let mut info = GroupInfo::new(
            "s4-uda".into(),
            String::new(),
            state.agent.agent_id(),
            group_id.clone(),
        );
        info.add_member(
            hex::encode(designated),
            GroupRole::Admin,
            Some(local_hex.clone()),
            None,
        );
        info.add_member(target_hex.clone(), GroupRole::Member, Some(local_hex), None);
        info.recompute_state_hash();
        let stable = info.stable_group_id().to_string();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info);

        // The row: observed, dispatched, and this node's dispatch
        // against the designated admin completed with `outcome`.
        let key = EvictionKey::new(stable, target);
        let boot_id = state.revocation_evictions.boot_id;
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner.store.intake(
                &key,
                s4::EvictionTrigger::AgentRevocation {
                    record_hash: [7; 32],
                    record_bytes: vec![7],
                },
                None,
                now_unix_ms(),
                boot_id,
            );
            let row = inner.store.get_mut(&key).expect("the row opens");
            row.first_dispatch_unix_ms = Some(now_unix_ms());
            row.designated_handoff = outcome.map(|outcome| s4::DesignatedHandoffRecord {
                designated,
                outcome,
            });
            inner.dirty = true;
        }
        assert!(persist_obligations(&state).await, "the row is durable");
        let bytes = std::fs::read(evs_path(&state))?;

        // Restart: the whole S4 state is reloaded from disk.
        *state.revocation_evictions.inner.lock().await = S4Inner::default();
        load_persisted_obligations(&state).await;
        Ok((state, group_id, key, designated, bytes))
    }

    /// One pass over the [`uda_state_after_restart`] shape, then the
    /// row's waiting state through the public group status
    /// (`GET /groups/:id` shape), the sidecar bytes and the designated
    /// admin.
    async fn uda_row_waiting_after_restart(
        outcome: Option<s4::DesignatedHandoffOutcome>,
    ) -> anyhow::Result<(serde_json::Value, Vec<u8>, [u8; 32])> {
        let (state, group_id, key, designated, bytes, _dir) =
            uda_state_after_restart(outcome).await?;
        revocation_eviction_pass(&state).await;
        let target_hex = hex::encode(key.target);
        let info = state
            .named_groups
            .read()
            .await
            .get(&group_id)
            .cloned()
            .expect("the group");
        let status = group_status_json(&state, &info).await;
        let row = status
            .rows
            .as_array()
            .expect("rows")
            .iter()
            .find(|row| row["target"].as_str() == Some(target_hex.as_str()))
            .cloned()
            .expect("the row is shown");
        Ok((row["waiting"].clone(), bytes, designated))
    }

    /// The recorded unresolved outcome against the designated admin
    /// survives the restart (the §5 v3 extension), so the public status
    /// still shows `unresolved_designated_admin` naming that admin.
    #[tokio::test]
    async fn an_unresolved_designated_handoff_survives_a_restart() -> anyhow::Result<()> {
        let (waiting, bytes, designated) =
            uda_row_waiting_after_restart(Some(s4::DesignatedHandoffOutcome::Unresolved)).await?;
        assert_eq!(
            &bytes[..10],
            s4::EVS_HEADER_V3,
            "a row with an outcome persists as v3"
        );
        assert_eq!(
            waiting["cause"].as_str(),
            Some("unresolved_designated_admin")
        );
        let designated_hex = hex::encode(designated);
        assert_eq!(
            waiting["designated_admin"].as_str(),
            Some(designated_hex.as_str()),
            "the cause names the designated admin the attempt targeted"
        );
        assert_eq!(waiting["detail"].as_str(), Some("rank"));
        assert!(waiting["remaining_ms"].as_u64().is_some());
        Ok(())
    }

    /// A definitive §4 unsupported outcome (L173) is never an unresolved
    /// route: after the restart the public status shows the plain
    /// designated wait with the `designated_admin_unsupported` detail.
    #[tokio::test]
    async fn an_unsupported_designated_handoff_downgrades_through_public_status(
    ) -> anyhow::Result<()> {
        let (waiting, bytes, _designated) =
            uda_row_waiting_after_restart(Some(s4::DesignatedHandoffOutcome::Unsupported)).await?;
        assert_eq!(
            &bytes[..10],
            s4::EVS_HEADER_V3,
            "a row with an outcome persists as v3"
        );
        assert_eq!(
            waiting["cause"].as_str(),
            Some("waiting_for_designated_admin")
        );
        assert_eq!(
            waiting["detail"].as_str(),
            Some("designated_admin_unsupported")
        );
        Ok(())
    }

    /// #1581 review r7 (Engineer ruling, 4 Nov 08:25 GMT): a routine
    /// `exchange_reached` — the outcome of every successful designated
    /// send — is memory state of its attempt and never rides the file,
    /// so the sidecar keeps the old header and the restart loads no
    /// record: the row shows the plain designated wait.
    #[tokio::test]
    async fn an_exchange_reached_outcome_keeps_the_old_header_and_the_plain_wait(
    ) -> anyhow::Result<()> {
        let (waiting, bytes, _designated) =
            uda_row_waiting_after_restart(Some(s4::DesignatedHandoffOutcome::ExchangeReached))
                .await?;
        assert_eq!(
            &bytes[..10],
            s4::EVS_HEADER_V1,
            "a routine exchange outcome never moves the file to v3"
        );
        assert_eq!(
            waiting["cause"].as_str(),
            Some("waiting_for_designated_admin")
        );
        assert_eq!(waiting["detail"].as_str(), Some("rank"));
        Ok(())
    }

    /// The row's stored hand-off record and the sidecar header after
    /// one pass and one sidecar write.
    async fn uda_record_and_header_after_pass(
        state: &Arc<AppState>,
        key: &EvictionKey,
    ) -> anyhow::Result<(Option<s4::DesignatedHandoffRecord>, Vec<u8>)> {
        revocation_eviction_pass(state).await;
        assert!(persist_obligations(state).await, "the row is durable");
        let record = state
            .revocation_evictions
            .inner
            .lock()
            .await
            .store
            .get(key)
            .expect("the row")
            .designated_handoff;
        let header = std::fs::read(evs_path(state))?[..10].to_vec();
        Ok((record, header))
    }

    /// Set the row's consumed budget to `consumed`, as a restart with
    /// that saved budget would.
    async fn uda_set_budget(state: &AppState, key: &EvictionKey, consumed: Duration) {
        state
            .revocation_evictions
            .inner
            .lock()
            .await
            .budgets
            .insert(key.clone(), RowBudget::resume(consumed, Instant::now()));
    }

    /// #1581 (Engineer ruling, 4 Nov 2026 17:22 GMT): the stored
    /// hand-off record ends at W — L171 keeps an unresolved route's
    /// priority "through W, not forever", and the §4 unsupported wait
    /// also lasts for W — so the pass drops it and the sidecar returns
    /// from v3 to the old header. Just inside W it stays.
    #[tokio::test]
    async fn the_stored_handoff_record_is_dropped_at_w() -> anyhow::Result<()> {
        for outcome in [
            s4::DesignatedHandoffOutcome::Unresolved,
            s4::DesignatedHandoffOutcome::Unsupported,
        ] {
            let (state, _group_id, key, designated, bytes, _dir) =
                uda_state_after_restart(Some(outcome)).await?;
            assert_eq!(&bytes[..10], s4::EVS_HEADER_V3, "{outcome:?} rides v3");
            let window = state.revocation_evictions.timing.designated_window;
            // Inside W the record and the v3 file stay.
            // A 5 s margin below W (18 s by default) keeps a loaded runner
            // from crossing W between this set and the pass.
            uda_set_budget(&state, &key, window.saturating_sub(Duration::from_secs(5))).await;
            let (record, header) = uda_record_and_header_after_pass(&state, &key).await?;
            assert_eq!(
                record,
                Some(s4::DesignatedHandoffRecord {
                    designated,
                    outcome
                }),
                "{outcome:?}: inside W the record stays"
            );
            assert_eq!(header, s4::EVS_HEADER_V3.to_vec());
            // At W the pass drops it and the file returns to v1.
            uda_set_budget(&state, &key, window).await;
            let (record, header) = uda_record_and_header_after_pass(&state, &key).await?;
            assert_eq!(record, None, "{outcome:?}: the record ends at W");
            assert_eq!(
                header,
                s4::EVS_HEADER_V1.to_vec(),
                "{outcome:?}: the sidecar leaves v3 at W"
            );
        }
        Ok(())
    }

    /// #1581 (Engineer ruling, 4 Nov 2026 17:22 GMT): a send that
    /// completes at or after W records nothing that lasts, so it never
    /// moves the sidecar to v3.
    #[tokio::test]
    async fn an_outcome_completed_after_w_is_not_stored() -> anyhow::Result<()> {
        let (state, _group_id, key, designated, _bytes, _dir) =
            uda_state_after_restart(None).await?;
        let window = state.revocation_evictions.timing.designated_window;
        uda_set_budget(&state, &key, window).await;
        let attempt = state
            .revocation_evictions
            .inner
            .lock()
            .await
            .store
            .get(&key)
            .and_then(|row| row.first_dispatch_unix_ms)
            .expect("the row has dispatched");
        record_designated_handoff(
            &state,
            &key,
            attempt,
            designated,
            s4::DesignatedHandoffOutcome::Unresolved,
        )
        .await;
        assert_eq!(
            state
                .revocation_evictions
                .inner
                .lock()
                .await
                .store
                .get(&key)
                .expect("the row")
                .designated_handoff,
            None,
            "a result past W is not kept"
        );
        assert_eq!(&std::fs::read(evs_path(&state))?[..10], s4::EVS_HEADER_V1);
        Ok(())
    }

    /// #1581 (Engineer ruling, 4 Nov 2026 17:22 GMT): a designation
    /// change voids the record (it names an admin that is no longer
    /// designated), so the pass drops it and the sidecar returns from
    /// v3 to the old header; the row then waits on the new designated
    /// admin with the plain cause.
    #[tokio::test]
    async fn a_designation_change_drops_the_stored_handoff_record() -> anyhow::Result<()> {
        let (state, group_id, key, designated, bytes, _dir) =
            uda_state_after_restart(Some(s4::DesignatedHandoffOutcome::Unresolved)).await?;
        assert_eq!(&bytes[..10], s4::EVS_HEADER_V3);
        // A new admin below the designated one becomes the designated
        // admin (the lowest raw-ID eligible admin).
        let newcomer = loop {
            let candidate = *x0x::identity::AgentKeypair::generate()?
                .agent_id()
                .as_bytes();
            if candidate < designated {
                break candidate;
            }
        };
        {
            let local_hex = hex::encode(state.agent.agent_id().as_bytes());
            let mut groups = state.named_groups.write().await;
            let info = groups.get_mut(&group_id).expect("the group");
            info.add_member(
                hex::encode(newcomer),
                GroupRole::Admin,
                Some(local_hex),
                None,
            );
            info.recompute_state_hash();
        }
        let (record, header) = uda_record_and_header_after_pass(&state, &key).await?;
        assert_eq!(
            state
                .revocation_evictions
                .inner
                .lock()
                .await
                .store
                .get(&key)
                .expect("the row")
                .designated,
            Some(newcomer),
            "the designation moved"
        );
        assert_eq!(record, None, "the old admin's record is dropped");
        assert_eq!(
            header,
            s4::EVS_HEADER_V1.to_vec(),
            "the sidecar leaves v3 on a designation change"
        );
        Ok(())
    }

    /// #1581 (Engineer ruling, 4 Nov 2026 18:15 GMT): a pairing denial
    /// of the designated admin and the designated admin's own
    /// `RecipientRejected` are definitive policy refusals (L171). The
    /// row keeps the plain `waiting_for_designated_admin` through the
    /// public status, and the outcome is never stored, so the sidecar
    /// stays at the old header. `ReceiverBackpressured` is transient and
    /// stays an unresolved route.
    #[tokio::test]
    async fn a_policy_refusal_is_the_plain_wait_and_never_stored() -> anyhow::Result<()> {
        let refusals = [
            x0x::dm::DmError::EnvelopeConstruction(format!(
                "{} (ADR-0043 B/P): denied",
                x0x::dm::RECIPIENT_PAIRING_DENIED
            )),
            x0x::dm::DmError::EnvelopeConstruction(format!(
                "{} (ADR-0043 B/P, capability binding): denied",
                x0x::dm::RECIPIENT_PAIRING_DENIED
            )),
            x0x::dm::DmError::RecipientRejected {
                reason: "trust policy".into(),
            },
        ];
        for refusal in refusals {
            let (state, group_id, key, designated, _bytes, _dir) =
                uda_state_after_restart(None).await?;
            let attempt = state
                .revocation_evictions
                .inner
                .lock()
                .await
                .store
                .get(&key)
                .and_then(|row| row.first_dispatch_unix_ms)
                .expect("the row has dispatched");
            record_designated_handoff(
                &state,
                &key,
                attempt,
                designated,
                designated_send_outcome(&Err(refusal)),
            )
            .await;
            let (record, header) = uda_record_and_header_after_pass(&state, &key).await?;
            assert_eq!(
                record,
                Some(s4::DesignatedHandoffRecord {
                    designated,
                    outcome: s4::DesignatedHandoffOutcome::PolicyRefused,
                }),
                "the refusal is held in memory as a policy refusal"
            );
            assert_eq!(header, s4::EVS_HEADER_V1.to_vec(), "never stored");
            let info = state
                .named_groups
                .read()
                .await
                .get(&group_id)
                .cloned()
                .expect("the group");
            let status = group_status_json(&state, &info).await;
            let target_hex = hex::encode(key.target);
            let row = status
                .rows
                .as_array()
                .expect("rows")
                .iter()
                .find(|row| row["target"].as_str() == Some(target_hex.as_str()))
                .cloned()
                .expect("the row is shown");
            assert_eq!(
                row["waiting"]["cause"].as_str(),
                Some("waiting_for_designated_admin"),
                "a policy refusal is not an unresolved route"
            );
            assert_eq!(row["waiting"]["detail"].as_str(), Some("rank"));
        }
        Ok(())
    }

    /// Seed a current verified advert for `agent` whose application
    /// registry clears every bit, so `verified_registry_supports`
    /// answers `Some(false)` for `eviction_handoff_v1`.
    fn seed_advert_without_handoff_support(state: &AppState, agent: [u8; 32]) {
        let mut caps = x0x::dm::DmCapabilities::v1_gossip_ready(vec![42; 1184]);
        caps.application_registry = x0x::dm::CapabilityRegistry {
            version: 1,
            bits: 0,
        };
        assert!(
            state.agent.capability_store().insert(
                x0x::identity::AgentId(agent),
                x0x::identity::MachineId([5; 32]),
                caps,
                now_unix_ms(),
            ),
            "the advert is fresh"
        );
        assert_eq!(
            state.agent.capability_store().verified_registry_supports(
                &x0x::identity::AgentId(agent),
                x0x::dm::CapabilityRegistry::EVICTION_HANDOFF_V1
            ),
            Some(false)
        );
    }

    /// #1581 review r7 (blocking finding 1): an outcome lands only on
    /// the attempt that produced it (L174). A send task left over from
    /// before a reopen — the row no longer runs its first-dispatch
    /// time — cannot write its result onto the fresh attempt.
    #[tokio::test]
    async fn a_stale_attempt_outcome_never_lands_on_the_row() -> anyhow::Result<()> {
        let (state, _group_id, key, designated, _bytes, _dir) =
            uda_state_after_restart(None).await?;
        let record = |outcome| s4::DesignatedHandoffRecord {
            designated,
            outcome,
        };
        // The row now runs the attempt that first dispatched at 500 and
        // holds its in-memory `exchange_reached` (a routine outcome is
        // never on disk, so it is set here after the reload); a task
        // from the superseded attempt (400) completes.
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            let row = inner.store.get_mut(&key).expect("the row");
            row.first_dispatch_unix_ms = Some(500);
            row.designated_handoff = Some(record(s4::DesignatedHandoffOutcome::ExchangeReached));
        }
        record_designated_handoff(
            &state,
            &key,
            400,
            designated,
            s4::DesignatedHandoffOutcome::Unresolved,
        )
        .await;
        {
            let inner = state.revocation_evictions.inner.lock().await;
            assert_eq!(
                inner.store.get(&key).expect("the row").designated_handoff,
                Some(record(s4::DesignatedHandoffOutcome::ExchangeReached)),
                "the superseded attempt's result is refused"
            );
        }
        // The current attempt's own result still lands.
        record_designated_handoff(
            &state,
            &key,
            500,
            designated,
            s4::DesignatedHandoffOutcome::Unresolved,
        )
        .await;
        let inner = state.revocation_evictions.inner.lock().await;
        assert_eq!(
            inner.store.get(&key).expect("the row").designated_handoff,
            Some(record(s4::DesignatedHandoffOutcome::Unresolved))
        );
        Ok(())
    }

    /// #1581 rc7 review (Low 2): a routine `exchange_reached` never
    /// rides the file, so recording it over no record leaves the store
    /// clean (no sidecar rewrite); replacing a stored `unresolved`
    /// record with it does change the file, so that write is due.
    #[tokio::test]
    async fn a_routine_exchange_outcome_rewrites_the_sidecar_only_over_a_stored_record(
    ) -> anyhow::Result<()> {
        let (state, _group_id, key, designated, _bytes, _dir) =
            uda_state_after_restart(None).await?;
        let attempt = {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner.dirty = false;
            inner
                .store
                .get(&key)
                .and_then(|row| row.first_dispatch_unix_ms)
                .expect("the row has dispatched")
        };
        // The probe: remove the sidecar, so any rewrite puts it back.
        std::fs::remove_file(evs_path(&state))?;
        record_designated_handoff(
            &state,
            &key,
            attempt,
            designated,
            s4::DesignatedHandoffOutcome::ExchangeReached,
        )
        .await;
        {
            let inner = state.revocation_evictions.inner.lock().await;
            assert!(!inner.dirty, "a routine outcome marks nothing dirty");
            assert_eq!(
                inner.store.get(&key).expect("the row").designated_handoff,
                Some(s4::DesignatedHandoffRecord {
                    designated,
                    outcome: s4::DesignatedHandoffOutcome::ExchangeReached,
                }),
                "the routine outcome is still held in memory"
            );
        }
        assert!(
            !evs_path(&state).exists(),
            "a routine outcome over no record rewrites no sidecar"
        );
        // Over a stored record the file changes: v3 back to v1.
        record_designated_handoff(
            &state,
            &key,
            attempt,
            designated,
            s4::DesignatedHandoffOutcome::Unresolved,
        )
        .await;
        assert_eq!(&std::fs::read(evs_path(&state))?[..10], s4::EVS_HEADER_V3);
        record_designated_handoff(
            &state,
            &key,
            attempt,
            designated,
            s4::DesignatedHandoffOutcome::ExchangeReached,
        )
        .await;
        assert_eq!(&std::fs::read(evs_path(&state))?[..10], s4::EVS_HEADER_V1);
        Ok(())
    }

    /// #1581 rc7 (Engineer ruling, 4 Nov 08:25 GMT): completion clears
    /// the record, so the send task of the completed attempt — it still
    /// carries the row's first-dispatch time — must not put an
    /// `unresolved` record back when it finishes late. Otherwise the
    /// closed row would hold the sidecar at v3 for as long as it is kept.
    #[tokio::test]
    async fn a_late_outcome_never_lands_on_a_completed_row() -> anyhow::Result<()> {
        let (state, _group_id, key, designated, _bytes, _dir) =
            uda_state_after_restart(None).await?;
        let attempt = {
            let mut inner = state.revocation_evictions.inner.lock().await;
            let attempt = inner
                .store
                .get(&key)
                .and_then(|row| row.first_dispatch_unix_ms)
                .expect("the row has dispatched");
            assert!(inner
                .store
                .complete(&key, Some("head".into()), Some(3), now_unix_ms()));
            inner.dirty = true;
            attempt
        };
        record_designated_handoff(
            &state,
            &key,
            attempt,
            designated,
            s4::DesignatedHandoffOutcome::Unresolved,
        )
        .await;
        {
            let inner = state.revocation_evictions.inner.lock().await;
            assert_eq!(
                inner.store.get(&key).expect("the row").designated_handoff,
                None,
                "a late result does not reopen the record on a closed row"
            );
        }
        assert!(persist_obligations(&state).await, "the row is durable");
        let bytes = std::fs::read(evs_path(&state))?;
        assert_eq!(
            &bytes[..10],
            s4::EVS_HEADER_V1,
            "the completed row keeps the old header"
        );
        Ok(())
    }

    /// #1581 review r7 (finding 7): the dispatch's `Some(false)` arm
    /// records `unsupported` against the designated admin's attempt,
    /// the same definitive evidence the §4 advert read carries.
    #[tokio::test]
    async fn a_lacking_advert_records_the_unsupported_outcome() -> anyhow::Result<()> {
        let (state, _group_id, key, designated, bytes, _dir) =
            uda_state_after_restart(None).await?;
        assert_eq!(&bytes[..10], s4::EVS_HEADER_V1, "no record rode the file");
        seed_advert_without_handoff_support(&state, designated);
        // One pass derives the designation onto the row (`row.designated`
        // is what the dispatch compares each recipient against); the row
        // has already dispatched, so the pass queues nothing itself.
        revocation_eviction_pass(&state).await;
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            assert_eq!(
                inner.store.get(&key).expect("the row").designated,
                Some(designated)
            );
            inner.pending_dispatch.insert(key.clone());
        }
        dispatch_handoffs(&state).await;
        let inner = state.revocation_evictions.inner.lock().await;
        assert_eq!(
            inner.store.get(&key).expect("the row").designated_handoff,
            Some(s4::DesignatedHandoffRecord {
                designated,
                outcome: s4::DesignatedHandoffOutcome::Unsupported,
            })
        );
        assert!(inner
            .unsupported_handoff
            .get(&key)
            .is_some_and(|ids| ids.contains(&designated)));
        Ok(())
    }

    /// #1581 (#1881 review items 1 and 3): after the advert refresh, a
    /// `Some(false)` read is the same definitive lack as the synchronous
    /// arm — the designated admin joins `unsupported_handoff` and its
    /// attempt records `Unsupported` — while a still-unknown read records
    /// nothing. Red on main, where the post-refresh read only returned.
    #[tokio::test]
    async fn a_lacking_advert_after_the_refresh_records_the_unsupported_outcome(
    ) -> anyhow::Result<()> {
        let (state, _group_id, key, designated, _bytes, _dir) =
            uda_state_after_restart(None).await?;
        revocation_eviction_pass(&state).await;
        let attempt = {
            let inner = state.revocation_evictions.inner.lock().await;
            let row = inner.store.get(&key).expect("the row");
            assert_eq!(row.designated, Some(designated));
            row.first_dispatch_unix_ms.expect("the row has dispatched")
        };

        // Still unknown after the refresh: nothing is recorded.
        refreshed_handoff_dispatch(
            Arc::clone(&state),
            key.clone(),
            designated,
            None,
            Vec::new(),
            Some((key.clone(), attempt)),
        )
        .await;
        {
            let inner = state.revocation_evictions.inner.lock().await;
            assert_eq!(
                inner.store.get(&key).expect("the row").designated_handoff,
                None,
                "an unknown advert is not an outcome"
            );
            assert!(!inner.unsupported_handoff.contains_key(&key));
        }

        // A lacking advert after the refresh: the unsupported attempt.
        refreshed_handoff_dispatch(
            Arc::clone(&state),
            key.clone(),
            designated,
            Some(false),
            Vec::new(),
            Some((key.clone(), attempt)),
        )
        .await;
        let inner = state.revocation_evictions.inner.lock().await;
        assert_eq!(
            inner.store.get(&key).expect("the row").designated_handoff,
            Some(s4::DesignatedHandoffRecord {
                designated,
                outcome: s4::DesignatedHandoffOutcome::Unsupported,
            })
        );
        assert!(inner
            .unsupported_handoff
            .get(&key)
            .is_some_and(|ids| ids.contains(&designated)));
        Ok(())
    }

    /// #1581: the dispatch's `None` arm for an unknown or expired
    /// advert (a card-only binding, which carries no verified advert,
    /// reads the same) sends no hand-off and asks exactly once per
    /// recipient for a fresh advert through the shared single-flight
    /// registry — a second dispatch of the same row makes no further
    /// request. Once the flight's convergence window closes with no
    /// advert (still-unknown support), nothing is sent and no outcome
    /// lands on the attempt: the dispatch is not retried.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unknown_or_expired_advert_asks_once_and_sends_nothing() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        // Hermetic plane (the 1575 pattern): loopback bind, no bootstrap,
        // no mDNS, no port mapping, a network id unique to this run — the
        // node has nothing to dial and nothing to discover, and the §4
        // dispatch runs over a real gossip runtime.
        let network_id = format!(
            "1581-evict-refresh-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default()
        );
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key_path(dir.path().join("agent.key"))
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_peer_cache_disabled()
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_network_config(x0x::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse()?),
                    bootstrap_nodes: Vec::new(),
                    port_mapping_enabled: false,
                    mdns_enabled: false,
                    network_id: Some(network_id),
                    ..x0x::network::NetworkConfig::default()
                })
                .build()
                .await?,
        );
        agent.join_network().await?;
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::clone(&agent),
        )
        .await?;
        let (state, group_id, key, designated, _bytes) =
            uda_open_row_over_state(state, None).await?;

        // A second eligible admin whose advert sets the bit but was
        // signed 500 ms inside its TTL, so it ages out on its own with
        // a 1.5 s margin at the read: the dispatch's advert read must
        // answer `None` for it exactly as for the helper's designated
        // admin, which has no advert at all. A third admin holds only a
        // machine card (no verified advert), the card-only binding the
        // doc comment names. Which of the three the pass designates is
        // immaterial — every unknown-support recipient takes the same
        // arm.
        let expired = *x0x::identity::AgentKeypair::generate()?
            .agent_id()
            .as_bytes();
        let card_only = *x0x::identity::AgentKeypair::generate()?
            .agent_id()
            .as_bytes();
        {
            let mut groups = state.named_groups.write().await;
            let info = groups.get_mut(&group_id).expect("the group");
            info.add_member(
                hex::encode(expired),
                GroupRole::Admin,
                Some(hex::encode(*state.agent.agent_id().as_bytes())),
                None,
            );
            info.add_member(
                hex::encode(card_only),
                GroupRole::Admin,
                Some(hex::encode(*state.agent.agent_id().as_bytes())),
                None,
            );
            info.recompute_state_hash();
        }
        // Real KEM keys, so the inbox check below can unseal anything sent
        // to these two recipients and tell a hand-off from other traffic.
        let expired_kem = crate::groups::kem_envelope::AgentKemKeypair::generate()
            .expect("a KEM keypair for the expired advert");
        let card_only_kem = crate::groups::kem_envelope::AgentKemKeypair::generate()
            .expect("a KEM keypair for the card");
        let nearly_stale = now_unix_ms() - (x0x::dm_capability::ADVERT_CACHE_TTL_SECS * 1000 - 500);
        let mut caps = x0x::dm::DmCapabilities::v1_gossip_ready(expired_kem.public_bytes.to_vec());
        caps.application_registry = x0x::dm::CapabilityRegistry {
            version: 1,
            bits: u64::MAX,
        };
        assert!(
            state.agent.capability_store().insert(
                x0x::identity::AgentId(expired),
                x0x::identity::MachineId([6; 32]),
                caps,
                nearly_stale,
            ),
            "the advert is inside its signed lifetime when seeded"
        );
        assert!(
            state.agent.capability_store().insert_from_card(
                x0x::identity::AgentId(card_only),
                x0x::identity::MachineId([7; 32]),
                x0x::dm::DmCapabilities::v1_gossip_ready(card_only_kem.public_bytes.to_vec()),
                now_unix_ms(),
            ),
            "the card-only binding is seeded"
        );
        tokio::time::sleep(Duration::from_millis(2_000)).await;
        assert_eq!(
            state.agent.capability_store().verified_registry_supports(
                &x0x::identity::AgentId(expired),
                x0x::dm::CapabilityRegistry::EVICTION_HANDOFF_V1
            ),
            None,
            "the expired advert reads as unknown support"
        );
        assert_eq!(
            state.agent.capability_store().verified_registry_supports(
                &x0x::identity::AgentId(card_only),
                x0x::dm::CapabilityRegistry::EVICTION_HANDOFF_V1
            ),
            None,
            "a card-only binding reads as unknown support"
        );
        let mut requests = state
            .agent
            .subscribe(crate::dm_capability::DM_CAPABILITY_TARGETED_REQUEST_TOPIC)
            .await?;
        // #1881 review item 2: every recipient's DM inbox topic, subscribed
        // the way the inbox service does, so "sends nothing" is checked
        // per recipient on the wire and not only by the designated
        // admin's recorded outcome. The designated admin has no advert,
        // so nothing can be sealed to it; the other two hold real keys.
        let mut inboxes = Vec::new();
        for (id, kem) in [
            (designated, None),
            (expired, Some(&expired_kem)),
            (card_only, Some(&card_only_kem)),
        ] {
            let recipient_id = x0x::identity::AgentId(id);
            let inbox = state
                .agent
                .pubsub()
                .expect("the hermetic plane runs a gossip runtime")
                .subscribe_topic_id(
                    crate::dm_inbox::DmInboxService::inbox_topic_name(&recipient_id),
                    x0x::dm::dm_inbox_topic(&recipient_id),
                )
                .await;
            inboxes.push((id, kem, inbox));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        // One pass derives the designation onto the row; the row has
        // already dispatched, so the pass queues nothing itself.
        revocation_eviction_pass(&state).await;
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner.pending_dispatch.insert(key.clone());
        }
        dispatch_handoffs(&state).await;

        // Exactly one targeted refresh request per unknown-support admin.
        let mut asked = BTreeSet::new();
        for _ in 0..3 {
            let message = tokio::time::timeout(Duration::from_secs(3), requests.recv())
                .await
                .expect("one refresh request per unknown-support admin")
                .expect("the subscription stays live");
            let asked_id = crate::dm_capability_service::decode_targeted_capability_request(
                &message.topic,
                &message.payload,
            )
            .expect("a targeted capability request");
            asked.insert(*asked_id.as_bytes());
        }
        assert_eq!(
            asked,
            BTreeSet::from([designated, expired, card_only]),
            "each unknown-support admin is asked exactly once"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(1_500), requests.recv())
                .await
                .is_err(),
            "no admin is asked a second time inside the flight window"
        );
        // A second dispatch of the same row still makes only that one
        // request per admin: the registry is single-flight per recipient
        // and purpose while the flight runs (and its 10 s cooldown
        // refuses a new one after it completes).
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner.pending_dispatch.insert(key.clone());
        }
        dispatch_handoffs(&state).await;
        assert!(
            tokio::time::timeout(Duration::from_secs(2), requests.recv())
                .await
                .is_err(),
            "a second dispatch makes no further refresh request"
        );
        // The flight's 3 s convergence window (counted from the first
        // dispatch) has now closed with no advert; the re-read still
        // answers `None`, so nothing is sent. An erroneous send would
        // land an outcome on the attempt either way (a fast failure or
        // a gossip-inbox publish) — these assertions hold only because
        // no send ran.
        tokio::time::sleep(Duration::from_millis(2_000)).await;
        for (id, kem, inbox) in &mut inboxes {
            // Drain what the topic holds. Other DM traffic (the head-sync
            // catch-up asks) may ride it; no frame may unseal to an
            // `X0XEVH1` hand-off body.
            while let Ok(Some(message)) =
                tokio::time::timeout(Duration::from_millis(200), inbox.recv()).await
            {
                let Some(envelope) = x0x::dm::DmEnvelope::from_wire_bytes(&message.payload).ok()
                else {
                    continue;
                };
                let x0x::dm::DmBody::Payload(sealed) = &envelope.body else {
                    continue;
                };
                let Some(kem) = kem else {
                    panic!(
                        "nothing can be sealed to {} (no advert)",
                        hex::encode(&id[..4])
                    );
                };
                let Ok(plaintext) = x0x::dm::decrypt_payload(kem, sealed, &envelope.aead_aad())
                else {
                    continue;
                };
                assert!(
                    s4::decode_handoff(&plaintext.payload).is_err(),
                    "no hand-off reaches the inbox of {}",
                    hex::encode(&id[..4])
                );
            }
        }
        let inner = state.revocation_evictions.inner.lock().await;
        assert_eq!(
            inner.store.get(&key).expect("the row").designated_handoff,
            None,
            "a still-unknown advert sends nothing, so no outcome lands"
        );
        assert!(
            !inner.unsupported_handoff.contains_key(&key),
            "an unknown advert is not a definitive refusal"
        );
        Ok(())
    }

    /// #1581 r1: the dispatch's `None` arm must not drop the hand-off.
    /// The row dispatches exactly once — the pass sets the attempt
    /// marker and queues it, `dispatch_handoffs` drains the queue, and
    /// nothing re-queues it — so the detached task that asks for the
    /// advert refresh is the hand-off's last chance: it awaits the
    /// bounded single-flight refresh, re-reads the advert and sends
    /// only on `Some(true)`. Here the advert arrives with the bit
    /// only after the dispatch's targeted refresh request has been
    /// seen on the request topic (the designated admin is the only
    /// recipient, and a flight that found the bit at its initial
    /// cache check publishes nothing), so the advert lands inside the
    /// refresh flight's convergence window and the send can pass only
    /// through the wait: a dispatch that stops waiting for the
    /// refresh re-reads before the advert and sends nothing. The
    /// proof is the §4 hand-off
    /// itself, not just any inbox frame: the received envelope must
    /// unseal with the recipient's own KEM secret and carry an
    /// `X0XEVH1` body naming this row. The row goes through the real
    /// queue (no manual `pending_dispatch` insert). Red on the r0
    /// head, whose `None` arm only refreshed and never sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_advert_arriving_inside_the_refresh_window_still_gets_the_handoff(
    ) -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        // Hermetic plane (the 1575 pattern): loopback bind, no
        // bootstrap, no mDNS, no port mapping, a network id unique to
        // this run, so the send cannot leave this node.
        let network_id = format!(
            "1581-evict-refresh-window-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default()
        );
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key_path(dir.path().join("agent.key"))
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_peer_cache_disabled()
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_network_config(x0x::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse()?),
                    bootstrap_nodes: Vec::new(),
                    port_mapping_enabled: false,
                    mdns_enabled: false,
                    network_id: Some(network_id),
                    ..x0x::network::NetworkConfig::default()
                })
                .build()
                .await?,
        );
        agent.join_network().await?;
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::clone(&agent),
        )
        .await?;
        let (state, _group_id, key, designated, _bytes) =
            uda_open_row_over_state(state, None).await?;
        // A fresh row: with the attempt marker cleared, the pass itself
        // must set the marker and queue the dispatch — the test never
        // touches `pending_dispatch`.
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner
                .store
                .get_mut(&key)
                .expect("the row")
                .first_dispatch_unix_ms = None;
        }
        // The recipient's DM inbox topic, subscribed the way the real
        // inbox service does — by its BLAKE3-derived TopicId, not the
        // name string — so a local subscription sees the sealed
        // envelope the gossip leg publishes, with no second node.
        let recipient_id = x0x::identity::AgentId(designated);
        let mut inbox = state
            .agent
            .pubsub()
            .expect("the hermetic plane runs a gossip runtime")
            .subscribe_topic_id(
                crate::dm_inbox::DmInboxService::inbox_topic_name(&recipient_id),
                x0x::dm::dm_inbox_topic(&recipient_id),
            )
            .await;
        // The targeted-request topic the refresh flight publishes its
        // one request on. The wait below for the designated admin's
        // request orders the advert seed after the flight has started.
        let mut refresh_requests = state
            .agent
            .subscribe(crate::dm_capability::DM_CAPABILITY_TARGETED_REQUEST_TOPIC)
            .await?;
        tokio::time::sleep(Duration::from_millis(300)).await;

        revocation_eviction_pass(&state).await;
        {
            let inner = state.revocation_evictions.inner.lock().await;
            assert!(
                inner.pending_dispatch.contains(&key),
                "the pass queued the row for dispatch"
            );
        }
        // The same order the worker loop uses (pass, then dispatch).
        dispatch_handoffs(&state).await;

        // The dispatch returned, but its detached task may not have
        // started yet: seeding the advert now would let the flight
        // answer at its initial cache check, and the send would pass
        // with no wait exercised. So first wait for the designated
        // admin's targeted refresh request — only a flight that found
        // no bit publishes one — and only then seed the advert. A
        // dispatch that stops waiting for the refresh re-reads before
        // that seed and sends nothing, so this wait is what the send
        // below must pass through.
        let message = tokio::time::timeout(Duration::from_secs(3), refresh_requests.recv())
            .await
            .expect("the dispatch asks the designated admin for an advert refresh")
            .expect("the subscription stays live");
        let asked = crate::dm_capability_service::decode_targeted_capability_request(
            &message.topic,
            &message.payload,
        )
        .expect("a targeted capability request");
        assert_eq!(
            *asked.as_bytes(),
            designated,
            "the designated admin is the one recipient asked"
        );

        // The advert arrives with the bit only now — after the
        // refresh request was seen, inside the flight's convergence
        // window. Its KEM key is real, so the send can seal the
        // envelope to it. The flight returns as soon as the store
        // satisfies the bit (a 50 ms poll), so the 8 s bound also
        // covers the full 3 s convergence wait.
        let recipient_kem = crate::groups::kem_envelope::AgentKemKeypair::generate()
            .expect("a real KEM keypair the send can seal to");
        let mut caps =
            x0x::dm::DmCapabilities::v1_gossip_ready(recipient_kem.public_bytes.to_vec());
        caps.application_registry = x0x::dm::CapabilityRegistry {
            version: 1,
            bits: u64::MAX,
        };
        assert!(
            state.agent.capability_store().insert(
                x0x::identity::AgentId(designated),
                x0x::identity::MachineId([6; 32]),
                caps,
                now_unix_ms(),
            ),
            "the advert is fresh when seeded"
        );
        assert_eq!(
            state.agent.capability_store().verified_registry_supports(
                &x0x::identity::AgentId(designated),
                x0x::dm::CapabilityRegistry::EVICTION_HANDOFF_V1
            ),
            Some(true),
            "the arrived advert sets the bit"
        );
        // The topic may carry other frames to this recipient, so loop
        // until one is the hand-off: a wire envelope that unseals with
        // the recipient's own KEM secret (only the real send sealed to
        // the advert's key) and decodes as an `X0XEVH1` body naming
        // this row. On the r0 head no send runs, so the bound expires.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        loop {
            let message = tokio::time::timeout_at(deadline, inbox.recv())
                .await
                .expect("the hand-off is sent after the refresh answers Some(true)")
                .expect("the subscription stays live");
            let Some(envelope) = x0x::dm::DmEnvelope::from_wire_bytes(&message.payload).ok() else {
                eprintln!(
                    "skipped a non-envelope inbox frame ({} bytes)",
                    message.payload.len()
                );
                continue;
            };
            let x0x::dm::DmBody::Payload(sealed) = &envelope.body else {
                eprintln!("skipped a non-payload inbox envelope");
                continue;
            };
            let Ok(plaintext) =
                x0x::dm::decrypt_payload(&recipient_kem, sealed, &envelope.aead_aad())
            else {
                eprintln!("skipped an envelope not sealed to the recipient's key");
                continue;
            };
            let Ok(handoff) = s4::decode_handoff(&plaintext.payload) else {
                eprintln!("skipped a non-hand-off payload DM");
                continue;
            };
            assert_eq!(envelope.sender_agent_id, *state.agent.agent_id().as_bytes());
            assert_eq!(envelope.recipient_agent_id, designated);
            assert_eq!(handoff.stable_group_id, key.stable_group_id);
            assert_eq!(handoff.target, key.target);
            break;
        }
        Ok(())
    }

    /// #1581 review r7 (finding 7): the §4 downgrade's live advert read
    /// — re-read on every pass once the row has dispatched, so it needs
    /// no record and no in-memory set — downgrades a rank-1 wait
    /// through the public status.
    #[tokio::test]
    async fn a_lacking_live_advert_downgrades_the_wait_through_public_status() -> anyhow::Result<()>
    {
        let (state, group_id, key, designated, _bytes, _dir) =
            uda_state_after_restart(None).await?;
        seed_advert_without_handoff_support(&state, designated);
        revocation_eviction_pass(&state).await;
        let info = state
            .named_groups
            .read()
            .await
            .get(&group_id)
            .cloned()
            .expect("the group");
        let status = group_status_json(&state, &info).await;
        let target_hex = hex::encode(key.target);
        let row = status
            .rows
            .as_array()
            .expect("rows")
            .iter()
            .find(|row| row["target"].as_str() == Some(target_hex.as_str()))
            .cloned()
            .expect("the row is shown");
        assert_eq!(
            row["waiting"]["cause"].as_str(),
            Some("waiting_for_designated_admin")
        );
        assert_eq!(
            row["waiting"]["detail"].as_str(),
            Some("designated_admin_unsupported")
        );
        Ok(())
    }

    /// #1581 review r7 (finding 6): the `send_direct` result maps to
    /// the §2 (L170–L173) outcomes — a definitive capability refusal
    /// is `unsupported`, never an unresolved route (L171), while the
    /// missing-binding and timeout shapes stay `unresolved`.
    #[test]
    fn designated_send_outcome_classifies_every_refusal() {
        let receipt = x0x::dm::DmReceipt {
            request_id: [0; 16],
            accepted_at: std::time::Instant::now(),
            retries_used: 0,
            path: x0x::dm::DmPath::GossipInbox,
        };
        assert_eq!(
            designated_send_outcome(&Ok(receipt)),
            s4::DesignatedHandoffOutcome::ExchangeReached
        );
        assert_eq!(
            designated_send_outcome(&Err(x0x::dm::DmError::RecipientUpgradeRequired {
                capability: "eviction_handoff_v1"
            })),
            s4::DesignatedHandoffOutcome::Unsupported
        );
        // The missing-binding and timeout shapes: absence of knowledge
        // and no answer, never a definitive refusal (L171).
        assert_eq!(
            designated_send_outcome(&Err(x0x::dm::DmError::RecipientKeyUnavailable(
                "no known DM capability advert".into()
            ))),
            s4::DesignatedHandoffOutcome::Unresolved
        );
        assert_eq!(
            designated_send_outcome(&Err(x0x::dm::DmError::Timeout {
                retries: 3,
                elapsed: std::time::Duration::from_secs(9),
                reason: x0x::dm::TimeoutReason::AckTimeout,
                stages: None,
            })),
            s4::DesignatedHandoffOutcome::Unresolved
        );
        assert_eq!(
            designated_send_outcome(&Err(x0x::dm::DmError::PeerDisconnected {
                reason: "closed".into()
            })),
            s4::DesignatedHandoffOutcome::Unresolved
        );
        // The designated admin's own policy refusal and this node's
        // pairing denial: definitive policy refusals, never unresolved
        // (L171; Engineer ruling, 4 Nov 2026 18:15 GMT).
        assert_eq!(
            designated_send_outcome(&Err(x0x::dm::DmError::RecipientRejected {
                reason: "trust policy".into()
            })),
            s4::DesignatedHandoffOutcome::PolicyRefused
        );
        assert_eq!(
            designated_send_outcome(&Err(x0x::dm::DmError::RecipientPairingDenied {
                denial: x0x::key_move::PairingDenial::BindingRevoked,
            })),
            s4::DesignatedHandoffOutcome::PolicyRefused
        );
        assert_eq!(
            designated_send_outcome(&Err(x0x::dm::DmError::RecipientMachineRevoked {
                machine: x0x::identity::MachineId([7; 32]),
            })),
            s4::DesignatedHandoffOutcome::PolicyRefused
        );
        assert_eq!(
            designated_send_outcome(&Err(x0x::dm::DmError::EnvelopeConstruction(format!(
                "{} (ADR-0043 B/P): denied",
                x0x::dm::RECIPIENT_PAIRING_DENIED
            )))),
            s4::DesignatedHandoffOutcome::PolicyRefused
        );
        // Any other envelope failure is a local failure, not an answer
        // from the route.
        assert_eq!(
            designated_send_outcome(&Err(x0x::dm::DmError::EnvelopeConstruction(
                "AEAD encryption failed".into()
            ))),
            s4::DesignatedHandoffOutcome::Unresolved
        );
        // Backpressure is a transient "retry later": nothing was
        // delivered and nothing definitive came back.
        assert_eq!(
            designated_send_outcome(&Err(x0x::dm::DmError::ReceiverBackpressured {
                reason: "busy".into()
            })),
            s4::DesignatedHandoffOutcome::Unresolved
        );
    }

    /// ADR 0115 §3 (#1508 review r8 P1): a roster certificate is not
    /// provenance. An attacker that owns a group certifies a victim's key
    /// under its own user key, seats the victim, and hands off an issuer
    /// revocation signed by that user key. The receiver must not accept it
    /// as authority to revoke the victim globally. The control: a verified
    /// self-revocation on the same hand-off path is accepted.
    #[tokio::test]
    async fn a_handoff_revocation_needs_certificate_provenance_not_a_roster_seat(
    ) -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let attacker = x0x::identity::UserKeypair::generate()?;
        let victim = x0x::identity::AgentKeypair::generate()?;
        let victim_hex = hex::encode(victim.agent_id().as_bytes());
        let sender = x0x::identity::AgentKeypair::generate()?.agent_id();
        let forged = x0x::identity::AgentCertificate::issue(&attacker, &victim)?;
        let group_id = "a7".repeat(16);
        let local = state.agent.agent_id();
        let local_hex = hex::encode(local.as_bytes());
        let mut info = GroupInfo::new("s4-prov".into(), String::new(), local, group_id.clone());
        info.policy.admission =
            x0x::groups::policy::GroupAdmission::OwnerCertified(attacker.user_id());
        info.add_member(
            victim_hex.clone(),
            GroupRole::Member,
            Some(local_hex.clone()),
            None,
        );
        info.add_member(
            hex::encode(sender.as_bytes()),
            GroupRole::Admin,
            Some(local_hex),
            None,
        );
        info.set_member_certificate(&victim_hex, forged)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        info.recompute_state_hash();
        let stable = info.stable_group_id().to_string();
        state.named_groups.write().await.insert(group_id, info);

        let now = now_unix_ms() / 1000;
        let subject = x0x::revocation::RevokedSubject::Agent(victim.agent_id());
        let issuer_revocation = x0x::revocation::RevocationRecord::sign(
            subject.clone(),
            attacker.public_key(),
            attacker.secret_key(),
            now,
            None,
        )?;
        let self_revocation = x0x::revocation::RevocationRecord::sign(
            subject,
            victim.public_key(),
            victim.secret_key(),
            now,
            None,
        )?;
        let handoff = |record: &x0x::revocation::RevocationRecord| -> anyhow::Result<Vec<u8>> {
            Ok(s4::encode_handoff(&s4::EvictionHandoffV1 {
                stable_group_id: stable.clone(),
                target: *victim.agent_id().as_bytes(),
                observed_parent_head: String::new(),
                revocation_records: vec![bincode::serialize(record)?],
                self_leave_commit: None,
                expired_certificate: None,
                renewed_certificate: None,
            })?)
        };
        let holds = |record: &x0x::revocation::RevocationRecord| {
            let set = state.agent.revocation_set();
            let hash = record.record_hash();
            async move { set.read().await.contains_hash(&hash) }
        };

        receive_handoff(&state, sender, &handoff(&issuer_revocation)?).await;
        assert!(
            !holds(&issuer_revocation).await,
            "a roster certificate issued by a foreign owner authorized a global revocation"
        );
        receive_handoff(&state, sender, &handoff(&self_revocation)?).await;
        assert!(
            holds(&self_revocation).await,
            "control: a self-revocation on the hand-off path is accepted"
        );
        Ok(())
    }

    /// A `GSS` group of a remote admin with `target` seated as a Member,
    /// or not yet seated, held by `state` under `group_id`.
    async fn hold_remote_admin_group(
        state: &AppState,
        group_id: &str,
        target: &x0x::identity::AgentId,
        seated: bool,
    ) -> anyhow::Result<GroupInfo> {
        let admin = x0x::identity::AgentKeypair::generate()?.agent_id();
        let mut info = GroupInfo::new("s4-r7".into(), String::new(), admin, group_id.to_string());
        info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
        if seated {
            info.add_member(
                hex::encode(target.as_bytes()),
                GroupRole::Member,
                Some(hex::encode(admin.as_bytes())),
                None,
            );
        }
        info.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.to_string(), info.clone());
        Ok(info)
    }

    /// A verified Agent-subject revocation of `target` in `state`'s set.
    async fn revoke_agent(
        state: &AppState,
        target: &x0x::identity::AgentKeypair,
    ) -> anyhow::Result<()> {
        let record = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::Agent(target.agent_id()),
            target.public_key(),
            target.secret_key(),
            1,
            None,
        )?;
        let inserted = state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(record, None)?;
        anyhow::ensure!(inserted, "the revocation is held");
        Ok(())
    }

    /// #1508 r7 (Codex P1 4, ADR 0110 §1): a revocation that this node
    /// consumed before a delayed `MemberAdded` seats its target still
    /// opens the work once the roster catch-up lands. The revocation
    /// generation does not change and nothing requests a reconcile.
    #[tokio::test]
    async fn a_revocation_before_its_target_is_seated_opens_work_on_catch_up() -> anyhow::Result<()>
    {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let target = x0x::identity::AgentKeypair::generate()?;
        let group_id = "a6".repeat(16);
        let info = hold_remote_admin_group(&state, &group_id, &target.agent_id(), false).await?;
        let key = EvictionKey::new(info.stable_group_id(), *target.agent_id().as_bytes());
        revoke_agent(&state, &target).await?;
        revocation_eviction_pass(&state).await;
        assert!(
            state
                .revocation_evictions
                .inner
                .lock()
                .await
                .store
                .get(&key)
                .is_none(),
            "no seat yet: no work"
        );
        revocation_eviction_pass(&state).await;

        // The roster catch-up seats the revoked member.
        hold_remote_admin_group(&state, &group_id, &target.agent_id(), true).await?;
        revocation_eviction_pass(&state).await;
        assert!(
            state
                .revocation_evictions
                .inner
                .lock()
                .await
                .store
                .get(&key)
                .is_some(),
            "the seated revoked member gets eviction work"
        );
        Ok(())
    }

    /// #1508 review P1 (ADR 0110 §5): a restart reads each `.evjournal` and
    /// adopts its transition into the store. The journal stays until the
    /// `.evs` holds that row: here the `.evs` write fails, so the journal
    /// must still be on disk for the next start.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_loaded_journal_stays_until_the_evs_holds_its_row() -> anyhow::Result<()> {
        use anyhow::Context as _;
        use std::os::unix::fs::PermissionsExt;
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        // A prepared removal of a revoked member: its row is in the `.evs`
        // and its journal beside it, as a crash after the prepare leaves.
        let target = x0x::identity::AgentKeypair::generate()?;
        let group_id = "b9".repeat(16);
        let info = hold_remote_admin_group(&state, &group_id, &target.agent_id(), true).await?;
        let stable = info.stable_group_id().to_string();
        let key = EvictionKey::new(stable.clone(), *target.agent_id().as_bytes());
        revoke_agent(&state, &target).await?;
        revocation_eviction_pass(&state).await;
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            let row = inner.store.get_mut(&key).context("row")?;
            row.phase = Phase::Prepared;
            row.parent_head = Some(info.state_hash.clone());
            inner.dirty = true;
        }
        assert!(
            persist_obligations(&state).await,
            "the prepared row is durable"
        );
        let journal = EvJournalV1 {
            txid: [7; 16],
            stable_group_id: stable.clone(),
            target: key.target,
            parent_head: info.state_hash.clone(),
            next_revision: 2,
            result_epoch: None,
            evidence: vec![[1; 32]],
            outgoing_event: Vec::new(),
            result_head: None,
        };
        let path = evjournal_path(&state, &stable);
        crate::w3h_inline::fs::write(&path, s4::encode_evjournal(&journal)?).await?;
        // The `.evs` cannot be written: its directory is read-only.
        let data_dir = state.data_dir.clone();
        let before = crate::w3h_inline::fs::metadata(&data_dir)
            .await?
            .permissions();
        crate::w3h_inline::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o500))
            .await?;
        *state.revocation_evictions.inner.lock().await = S4Inner::default();
        load_persisted_obligations(&state).await;
        crate::w3h_inline::fs::set_permissions(&data_dir, before).await?;
        assert!(
            crate::w3h_inline::fs::try_exists(&path).await?,
            "the journal is the only durable copy until the .evs holds its row"
        );
        // With a writable `.evs` the next start writes it and retires the
        // journal.
        *state.revocation_evictions.inner.lock().await = S4Inner::default();
        load_persisted_obligations(&state).await;
        assert!(
            !crate::w3h_inline::fs::try_exists(&path).await?,
            "retired after the write"
        );
        Ok(())
    }

    /// #1576: a restored removal delivery keeps a head round through its
    /// open row. The restart adopts the saved `MemberRemoved` whose
    /// commit is the group's head; the `reconcile_and_retain` delivering
    /// set holds the row open on the next pass (the roster alone would
    /// complete it in a `SignedPublic` group), and the open row keeps the
    /// group's §2 head round, which the restored event's resends wait
    /// for. No dedicated restart test proved this before.
    #[tokio::test]
    async fn a_restored_removal_delivery_keeps_the_head_round_through_its_open_row(
    ) -> anyhow::Result<()> {
        use anyhow::Context as _;
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let target = x0x::identity::AgentKeypair::generate()?;
        let target_hex = hex::encode(target.agent_id().as_bytes());
        let survivor = x0x::identity::AgentKeypair::generate()?;
        let admin_hex = hex::encode(state.agent.agent_id().as_bytes());
        let group_id = "cd".repeat(16);
        // A SignedPublic group: no crypto proof holds a removed target's
        // row open, so only the delivering set can.
        let mut info = GroupInfo::new(
            "s4-c".into(),
            String::new(),
            state.agent.agent_id(),
            group_id.clone(),
        );
        info.policy.confidentiality = x0x::groups::policy::GroupConfidentiality::SignedPublic;
        info.add_member(
            target_hex.clone(),
            GroupRole::Member,
            Some(admin_hex.clone()),
            None,
        );
        info.add_member(
            hex::encode(survivor.agent_id().as_bytes()),
            GroupRole::Member,
            Some(admin_hex.clone()),
            None,
        );
        info.recompute_state_hash();
        // The removal head: the target's removal, committed by the admin.
        let mut removed = info.clone();
        removed.roster_revision = removed.roster_revision.saturating_add(1);
        let revision = removed.roster_revision;
        removed.remove_member(&target_hex, Some(admin_hex.clone()));
        let commit = removed.seal_commit(state.agent.identity().agent_keypair(), now_unix_ms())?;
        let saved = super::super::NamedGroupMetadataEvent::MemberRemoved {
            target_key_package_b64: None,
            group_id: group_id.clone(),
            revision,
            actor: admin_hex,
            agent_id: target_hex.clone(),
            treekem_commit_b64: None,
            treekem_epoch: None,
            secret_epoch: None,
            commit: Some(commit),
        };
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), removed.clone());
        let stable = removed.stable_group_id().to_string();
        let key = EvictionKey::new(stable.clone(), *target.agent_id().as_bytes());

        // A committed removal row, durable in the `.evs`, as a crash after
        // the commit leaves it.
        revoke_agent(&state, &target).await?;
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner.store.intake(
                &key,
                EvictionTrigger::AgentRevocation {
                    record_hash: [1; 32],
                    record_bytes: Vec::new(),
                },
                None,
                0,
                [0; 16],
            );
            let row = inner.store.get_mut(&key).context("row")?;
            row.phase = Phase::CommittedDeliveryPending;
            row.outgoing_event = Some(serde_json::to_vec(&saved)?);
            inner.mark_not_durable(&key);
        }
        assert!(
            persist_obligations(&state).await,
            "the committed removal row is durable"
        );

        // The restart: the `.evs` loads and the saved removal resumes as
        // a delivery.
        *state.revocation_evictions.inner.lock().await = S4Inner::default();
        load_persisted_obligations(&state).await;
        {
            let inner = state.revocation_evictions.inner.lock().await;
            assert_eq!(
                inner.store.get(&key).map(|row| row.phase),
                Some(Phase::CommittedDeliveryPending)
            );
            assert!(inner.removals.contains_key(&key), "the delivery resumes");
        }

        // The pass after the restart: the delivering set keeps the row
        // open, and the open row keeps the group's head round.
        revocation_eviction_pass(&state).await;
        {
            let inner = state.revocation_evictions.inner.lock().await;
            assert_eq!(
                inner.store.get(&key).map(|row| row.phase),
                Some(Phase::CommittedDeliveryPending),
                "the delivering set holds the row open"
            );
            assert!(
                inner.head_rounds.contains_key(&stable),
                "the open row keeps the group's head round"
            );
        }

        // The negative control: without the delivery the same pass
        // completes the row from the roster, and the group's round goes.
        state
            .revocation_evictions
            .inner
            .lock()
            .await
            .removals
            .remove(&key);
        revocation_eviction_pass(&state).await;
        let inner = state.revocation_evictions.inner.lock().await;
        assert_eq!(
            inner.store.get(&key).map(|row| row.phase),
            Some(Phase::Complete),
            "no delivering set: the roster completes the row"
        );
        assert!(
            !inner.head_rounds.contains_key(&stable),
            "no open row: no head round"
        );
        Ok(())
    }

    /// An ADR 0094 upgrade journal record in `phase`, in the fixed record
    /// name of `data_dir`. Raw JSON on purpose, so a test can also write a
    /// phase the reader does not know.
    pub(in crate::server) fn write_upgrade_journal(
        data_dir: &FsPath,
        phase: &str,
    ) -> anyhow::Result<()> {
        let artifact = |name: &str| {
            serde_json::json!({
                "target_path": data_dir.join(name),
                "staged_path": data_dir.join(format!("{name}.staged")),
                "backup_path": data_dir.join(format!("{name}.backup")),
                "previous_sha256": vec![1_u8; 32],
                "candidate_sha256": vec![2_u8; 32],
            })
        };
        let record = serde_json::json!({
            "schema_version": 1,
            "record_kind": "journal",
            "transaction_id": "transaction-a",
            "sequence": 1,
            "generation": 1,
            "plan": {
                "previous_version": "0.48.1",
                "candidate_version": "0.48.2",
                "manifest_sha256": vec![3_u8; 32],
                "daemon": artifact("x0xd"),
                "cli": artifact("x0x"),
                "participants": [{
                    "instance_id": "alice",
                    "executable": data_dir.join("x0xd"),
                    "data_root": data_dir,
                    "identity_root": data_dir,
                    "argv": ["x0xd"],
                    "cwd": data_dir,
                    "env": {},
                    "restart": {
                        "mode": "TransactionalHandoff",
                        "supervised_exit_code": null,
                        "supervision_signal": null,
                        "launchd_verified": null,
                        "systemd_verified": null,
                        "launcher": null
                    },
                    "old_pid": 1234,
                    "process_start": 100,
                    "boot_id": "boot-a",
                    "was_running": true
                }]
            },
            "phase": phase,
            "cause": null,
            "daemon_progress": {"swapped": true, "restored": false, "observed_sha256": null},
            "cli_progress": {"swapped": true, "restored": false, "observed_sha256": null}
        });
        std::fs::write(
            data_dir.join(crate::upgrade::journal::JOURNAL_FILE_NAME),
            serde_json::to_vec(&record)?,
        )?;
        Ok(())
    }

    /// ZCode MINOR at 7441b7a: a client that repeats a manual request
    /// while the row waits does not grow the queued list; each kind is
    /// listed once, with its earliest time.
    #[test]
    fn a_repeated_manual_request_is_listed_once() {
        let key = EvictionKey::new("g", [9; 32]);
        let mut queued = HashMap::new();
        for at in 0..1000 {
            queue_manual(&mut queued, key.clone(), ManualRequestKind::Remove, at);
            queue_manual(&mut queued, key.clone(), ManualRequestKind::Ban, 5000 + at);
        }
        let listed: Vec<(ManualRequestKind, u64)> = queued[&key]
            .iter()
            .map(|request| (request.kind, request.queued_at_unix_ms))
            .collect();
        assert_eq!(
            listed,
            vec![
                (ManualRequestKind::Remove, 0),
                (ManualRequestKind::Ban, 5000)
            ]
        );
    }

    /// ZCode MAJOR-1 at 7441b7a (ADR 0110 §5): the host-commit gate reads
    /// the ADR 0094 upgrade journal. No record or `host_committed` opens
    /// it; any other phase is an uncommitted trial; a corrupt record fails
    /// closed.
    #[test]
    fn the_host_commit_gate_follows_the_upgrade_journal() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        assert!(host_commit_gate_open_at(dir.path()), "no record: open");
        for phase in ["staged", "swapped_daemon", "booting", "health_committed"] {
            write_upgrade_journal(dir.path(), phase)?;
            assert!(
                !host_commit_gate_open_at(dir.path()),
                "an uncommitted trial in {phase} closes the gate"
            );
        }
        write_upgrade_journal(dir.path(), "host_committed")?;
        assert!(host_commit_gate_open_at(dir.path()), "host committed: open");
        let path = dir.path().join(crate::upgrade::journal::JOURNAL_FILE_NAME);
        std::fs::write(&path, b"{\"schema_version\": 1, \"record_kind\": \"jour")?;
        assert!(!host_commit_gate_open_at(dir.path()), "corrupt: closed");
        write_upgrade_journal(dir.path(), "a_future_phase")?;
        assert!(!host_commit_gate_open_at(dir.path()), "unknown: closed");
        Ok(())
    }

    /// ZCode MAJOR-1 at 7441b7a (ADR 0110 §5): inside an uncommitted
    /// ADR 0094 trial a revoked member's row waits as
    /// `waiting_for_host_commit` and no `.evs` is written. After host
    /// commit the next pass releases the row and the `.evs` is written.
    #[tokio::test]
    async fn an_upgrade_trial_holds_s4_work_until_host_commit() -> anyhow::Result<()> {
        use anyhow::Context as _;
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let target = x0x::identity::AgentKeypair::generate()?;
        let group_id = "c3".repeat(16);
        let info = hold_remote_admin_group(&state, &group_id, &target.agent_id(), true).await?;
        let key = EvictionKey::new(
            info.stable_group_id().to_string(),
            *target.agent_id().as_bytes(),
        );
        write_upgrade_journal(&state.data_dir, "health_committed")?;
        revoke_agent(&state, &target).await?;
        revocation_eviction_pass(&state).await;
        {
            let inner = state.revocation_evictions.inner.lock().await;
            let row = inner.store.get(&key).context("row")?;
            assert_eq!(
                row.waiting.as_ref().map(|waiting| waiting.cause),
                Some(WaitingCause::WaitingForHostCommit),
                "the trial holds the row"
            );
            let evaluation = inner.evaluations.get(&key).context("evaluated")?;
            assert_eq!(evaluation.action, RowAction::None);
        }
        assert!(
            !persist_obligations(&state).await,
            "the row is not durable inside the trial"
        );
        assert!(
            !crate::w3h_inline::fs::try_exists(evs_path(&state)).await?,
            "no S4 file is created before host commit"
        );
        write_upgrade_journal(&state.data_dir, "host_committed")?;
        revocation_eviction_pass(&state).await;
        {
            let inner = state.revocation_evictions.inner.lock().await;
            let row = inner.store.get(&key).context("row")?;
            assert_ne!(
                row.waiting.as_ref().map(|waiting| waiting.cause),
                Some(WaitingCause::WaitingForHostCommit),
                "host commit releases the row"
            );
        }
        assert!(persist_obligations(&state).await, "durable after commit");
        assert!(crate::w3h_inline::fs::try_exists(evs_path(&state)).await?);
        Ok(())
    }

    /// ZCode MAJOR-1 at 7441b7a (ADR 0110 §5, "ADR 0094 trial"): a damaged
    /// `.evs` found inside a trial is not quarantined. It stays on disk
    /// unchanged and the store runs memory-only; the load after host
    /// commit quarantines it.
    #[tokio::test]
    async fn a_trial_load_starts_no_quarantine_until_host_commit() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let path = evs_path(&state);
        let mut damaged = s4::EVS_HEADER_V1.to_vec();
        damaged.extend_from_slice(b"not a body");
        crate::w3h_inline::fs::write(&path, &damaged).await?;
        write_upgrade_journal(&state.data_dir, "booting")?;
        *state.revocation_evictions.inner.lock().await = S4Inner::default();
        load_persisted_obligations(&state).await;
        {
            let inner = state.revocation_evictions.inner.lock().await;
            assert!(inner.trial_load, "the worker repeats the load");
            assert!(!inner.sidecar.state.writable(), "memory-only");
        }
        assert_eq!(
            crate::w3h_inline::fs::read(&path).await?,
            damaged,
            "the damaged file is not rewritten inside the trial"
        );
        write_upgrade_journal(&state.data_dir, "host_committed")?;
        *state.revocation_evictions.inner.lock().await = S4Inner::default();
        load_persisted_obligations(&state).await;
        assert!(!state.revocation_evictions.inner.lock().await.trial_load);
        assert_ne!(
            crate::w3h_inline::fs::read(&path).await.ok(),
            Some(damaged),
            "after host commit the damaged file is quarantined and replaced"
        );
        Ok(())
    }

    /// #1508 review P1 (ADR 0110 §1, §5): a pass that runs while
    /// `persist_named_group_info` shows a candidate roster must not
    /// complete a row from it. Here the candidate removes the revoked
    /// target and then rolls back (the write failed): the row stays open,
    /// so the eviction still runs.
    #[tokio::test]
    async fn a_pass_never_completes_a_row_from_a_rolled_back_roster() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let target = x0x::identity::AgentKeypair::generate()?;
        let group_id = "a8".repeat(16);
        let mut committed =
            hold_remote_admin_group(&state, &group_id, &target.agent_id(), true).await?;
        // A `SignedPublic` group: no seat is the whole completion proof.
        committed.policy.confidentiality = x0x::groups::policy::GroupConfidentiality::SignedPublic;
        committed.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), committed.clone());
        let key = EvictionKey::new(committed.stable_group_id(), *target.agent_id().as_bytes());
        revoke_agent(&state, &target).await?;
        revocation_eviction_pass(&state).await;
        assert!(s4_row_open(&state, &key).await, "work opens");

        // A writer holds the persistence lock and shows its candidate.
        let persistence = state.named_groups_persistence_lock.lock().await;
        let mut candidate = committed.clone();
        candidate.remove_member(&hex::encode(target.agent_id().as_bytes()), None);
        candidate.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), candidate);
        let pass_state = Arc::clone(&state);
        let pass = tokio::spawn(async move { revocation_eviction_pass(&pass_state).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        // The write fails: the map is restored, then the lock released.
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), committed);
        drop(persistence);
        pass.await?;
        assert!(
            s4_row_open(&state, &key).await,
            "a rolled-back removal must not complete the row"
        );
        Ok(())
    }

    /// #1508 r7 (Codex P2 6, ADR 0110 §2 L175/L194): the fallback budget
    /// that a waiting row consumes is written to the `.evs`, so a restart
    /// resumes it and cannot extend the window.
    #[tokio::test]
    async fn a_consumed_budget_survives_a_restart() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let target = x0x::identity::AgentKeypair::generate()?;
        let group_id = "a7".repeat(16);
        let info = hold_remote_admin_group(&state, &group_id, &target.agent_id(), true).await?;
        let key = EvictionKey::new(info.stable_group_id(), *target.agent_id().as_bytes());
        revoke_agent(&state, &target).await?;
        revocation_eviction_pass(&state).await;
        assert!(persist_obligations(&state).await, "the intake is durable");
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        revocation_eviction_pass(&state).await;
        assert!(persist_obligations(&state).await);

        // Restart: the S4 state is reloaded from disk.
        *state.revocation_evictions.inner.lock().await = S4Inner::default();
        load_persisted_obligations(&state).await;
        revocation_eviction_pass(&state).await;
        let inner = state.revocation_evictions.inner.lock().await;
        let row = inner
            .store
            .get(&key)
            .ok_or_else(|| anyhow::anyhow!("the row survives"))?;
        assert!(row.phase.is_open(), "the row still waits");
        assert!(
            row.elapsed_budget_ms >= 1_200,
            "the consumed budget is resumed, not restarted: {} ms",
            row.elapsed_budget_ms
        );
        Ok(())
    }

    /// #1508 review P1: a survivor that joined through a Welcome has only
    /// its own leaf in its local leaf map. A self-leaver's retained leaf
    /// must still count, read from the tree against the committed
    /// KeyPackage, and a member with no committed KeyPackage is undecided,
    /// never "no leaf".
    #[tokio::test]
    async fn a_welcome_joiner_sees_a_self_leavers_retained_leaf() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = "e4".repeat(16);
        let group_id_bytes = hex::decode(&group_id)?;
        let creator = x0x::identity::AgentKeypair::generate()?.agent_id();
        let mut creator_group =
            x0x::mls::TreeKemMlsGroup::create(group_id_bytes, creator, &[3u8; 32])?;
        let leaver = x0x::identity::AgentKeypair::generate()?.agent_id();
        let leaver_kp = x0x::mls::TreeKemMlsGroup::prepare_member(leaver, &[4u8; 32])?
            .key_package_bytes()
            .to_vec();
        creator_group.add_member(leaver, &leaver_kp)?;
        let local = state.agent.agent_id();
        let prepared = x0x::mls::TreeKemMlsGroup::prepare_member(local, &[5u8; 32])?;
        let local_kp = prepared.key_package_bytes().to_vec();
        let added = creator_group.add_member(local, &local_kp)?;
        let local_group = x0x::mls::TreeKemMlsGroup::join_from_welcome(prepared, &added.welcome)?;
        assert!(
            !local_group.tracks_member(&leaver),
            "premise: a Welcome joiner's leaf map lacks the leaver"
        );

        let mut info = GroupInfo::new("welcome".into(), String::new(), creator, group_id.clone());
        info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
        let creator_hex = hex::encode(creator.as_bytes());
        let leaver_hex = hex::encode(leaver.as_bytes());
        for (member, kp) in [
            (&leaver_hex, &leaver_kp),
            (&hex::encode(local.as_bytes()), &local_kp),
        ] {
            info.add_member(
                member.clone(),
                GroupRole::Member,
                Some(creator_hex.clone()),
                None,
            );
            info.set_member_treekem_key_package(
                member,
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, kp),
            );
        }
        info.remove_member(&leaver_hex, Some(leaver_hex.clone()));
        let stable = info.stable_group_id().to_string();
        state.treekem_groups.write().await.insert(
            group_id.clone(),
            Arc::new(tokio::sync::Mutex::new(local_group)),
        );

        let groups = vec![(group_id.clone(), info.clone())];
        let leaves = snapshot_retained_leaves(&state, &groups).await;
        assert_eq!(leaves.tracks(&stable, leaver.as_bytes()), Some(true));
        let triggers = derive_triggers(&groups, &leaves, &[], 0);
        assert!(
            triggers
                .iter()
                .any(|(key, trigger, _)| key.target == *leaver.as_bytes()
                    && matches!(trigger, EvictionTrigger::SelfLeave { .. })),
            "the retained leaf opens the self-leave work"
        );

        // Without the committed KeyPackage there is no evidence either way.
        if let Some(member) = info.members_v2.get_mut(&leaver_hex) {
            member.treekem_key_package_b64 = None;
        }
        let groups = vec![(group_id.clone(), info.clone())];
        let leaves = snapshot_retained_leaves(&state, &groups).await;
        assert_eq!(leaves.tracks(&stable, leaver.as_bytes()), None);
        // #1508 review P1: the undecided leaf still opens the work, so a
        // fallback admin can pass its gate and fetch the KeyPackage when
        // the designated admin is offline.
        let triggers = derive_triggers(&groups, &leaves, &[], 0);
        assert!(
            triggers
                .iter()
                .any(|(key, trigger, _)| key.target == *leaver.as_bytes()
                    && matches!(trigger, EvictionTrigger::SelfLeave { .. })),
            "an undecided leaf opens evidence-waiting self-leave work"
        );
        // The pass opens the row and asks for the evidence through the one
        // route (the leaver's inviter first).
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info);
        state.treekem_catchup_throttle.write().await.clear();
        revocation_eviction_pass(&state).await;
        let key = EvictionKey::new(stable, *leaver.as_bytes());
        assert!(
            state
                .revocation_evictions
                .inner
                .lock()
                .await
                .store
                .get(&key)
                .is_some_and(|row| row.phase.is_open()),
            "the evidence-waiting row is open"
        );
        let asked = format!("{group_id}:member:{leaver_hex}:{creator_hex}");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !state
            .treekem_catchup_throttle
            .read()
            .await
            .contains_key(&asked)
        {
            assert!(
                Instant::now() < deadline,
                "the pass asks for the KeyPackage"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    }

    /// #1508 review P1: an old self-leaver whose KeyPackage this node never
    /// held is decided from the tree when every active leaf belongs to a
    /// member this node can identify. No leaf is left for it, so it opens
    /// no work and does not wait for evidence forever.
    #[tokio::test]
    async fn a_fully_accounted_tree_decides_a_hash_only_leaver() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = "e6".repeat(16);
        let local = state.agent.agent_id();
        let mut local_group =
            x0x::mls::TreeKemMlsGroup::create(hex::decode(&group_id)?, local, &[3u8; 32])?;
        let member = x0x::identity::AgentKeypair::generate()?.agent_id();
        let member_kp = x0x::mls::TreeKemMlsGroup::prepare_member(member, &[4u8; 32])?
            .key_package_bytes()
            .to_vec();
        local_group.add_member(member, &member_kp)?;
        let leaver = x0x::identity::AgentKeypair::generate()?.agent_id();
        let leaver_kp = x0x::mls::TreeKemMlsGroup::prepare_member(leaver, &[5u8; 32])?
            .key_package_bytes()
            .to_vec();

        let mut info = GroupInfo::new("accounted".into(), String::new(), local, group_id.clone());
        info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
        let local_hex = hex::encode(local.as_bytes());
        let leaver_hex = hex::encode(leaver.as_bytes());
        info.add_member(
            hex::encode(member.as_bytes()),
            GroupRole::Member,
            Some(local_hex.clone()),
            None,
        );
        info.add_member(leaver_hex.clone(), GroupRole::Member, Some(local_hex), None);
        info.set_member_treekem_key_package(
            &leaver_hex,
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &leaver_kp),
        );
        info.remove_member(&leaver_hex, Some(leaver_hex.clone()));
        if let Some(seat) = info.members_v2.get_mut(&leaver_hex) {
            seat.treekem_key_package_b64 = None;
        }
        let stable = info.stable_group_id().to_string();
        state.treekem_groups.write().await.insert(
            group_id.clone(),
            Arc::new(tokio::sync::Mutex::new(local_group)),
        );
        let groups = vec![(group_id, info)];
        let leaves = snapshot_retained_leaves(&state, &groups).await;
        assert_eq!(leaves.tracks(&stable, leaver.as_bytes()), Some(false));
        assert!(
            derive_triggers(&groups, &leaves, &[], 0).is_empty(),
            "an accounted tree leaves no leaf for the old self-leaver"
        );
        Ok(())
    }

    /// #1508 review P1: a designated (or fallback) admin's manual remove
    /// or ban obeys the full evaluation. While the head is not synced or
    /// the intake is not durable it is queued with that cause; it never
    /// seals from stale state.
    #[tokio::test]
    async fn a_designated_manual_request_waits_for_head_sync_and_intake() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let target = x0x::identity::AgentKeypair::generate()?.agent_id();
        let target_hex = hex::encode(target.as_bytes());
        let group_id = "e5".repeat(16);
        let mut info = group_with(*state.agent.agent_id().as_bytes(), *target.as_bytes());
        info.mls_group_id = group_id.clone();
        let stable = info.stable_group_id().to_string();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info);
        let key = EvictionKey::new(stable.clone(), *target.as_bytes());
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner.store.intake(
                &key,
                EvictionTrigger::AgentRevocation {
                    record_hash: [1; 32],
                    record_bytes: vec![1],
                },
                None,
                0,
                [0; 16],
            );
            inner.evaluations.insert(
                key.clone(),
                StoredEvaluation {
                    permission: Some(CommitPermission::Designated),
                    cause: None,
                    action: RowAction::None,
                    stable_group_key: group_id.clone(),
                },
            );
        }
        let status_of = |resp: Option<(StatusCode, Json<serde_json::Value>)>| {
            resp.map(|(code, Json(body))| (code, body["status"].as_str().map(str::to_string)))
        };

        // The restart sync wait has not passed: the head is not synced.
        let resp = s4_manual_request_recheck_under_lock(
            &state,
            &group_id,
            &target_hex,
            ManualRequestKind::Remove,
        )
        .await;
        assert_eq!(
            status_of(resp),
            Some((
                StatusCode::ACCEPTED,
                Some("waiting_for_head_sync".to_string())
            ))
        );

        // A non-durable intake waits too.
        state
            .revocation_evictions
            .inner
            .lock()
            .await
            .mark_not_durable(&key);
        let resp = s4_manual_request_recheck_under_lock(
            &state,
            &group_id,
            &target_hex,
            ManualRequestKind::Ban,
        )
        .await;
        assert_eq!(
            status_of(resp),
            Some((
                StatusCode::ACCEPTED,
                Some("waiting_for_durable_intake".to_string())
            ))
        );
        assert!(
            state
                .revocation_evictions
                .inner
                .lock()
                .await
                .queued_bans
                .contains_key(&key),
            "the accepted ban is queued"
        );
        Ok(())
    }

    /// #1765 (ADR 0110 §5 "Memory-only durability"): under a memory-only
    /// sidecar a designated admin's seal waits with
    /// `waiting_for_durable_intake` until the revocation-store write for
    /// the row's record succeeds, then no longer waits for it.
    #[tokio::test]
    async fn a_memory_only_seal_waits_for_the_revocation_store_write() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let target_kp = x0x::identity::AgentKeypair::generate()?;
        let target = target_kp.agent_id();
        let record = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::Agent(target),
            target_kp.public_key(),
            target_kp.secret_key(),
            1,
            None,
        )?;
        let group_id = "e6".repeat(16);
        let mut info = group_with(*state.agent.agent_id().as_bytes(), *target.as_bytes());
        info.mls_group_id = group_id.clone();
        let stable = info.stable_group_id().to_string();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info);
        let key = EvictionKey::new(stable, *target.as_bytes());
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner.sidecar.state = SidecarState::SidecarNewerFormat;
            inner.store.intake(
                &key,
                EvictionTrigger::AgentRevocation {
                    record_hash: record.record_hash(),
                    record_bytes: vec![1],
                },
                None,
                0,
                [0; 16],
            );
            inner.evaluations.insert(
                key.clone(),
                StoredEvaluation {
                    permission: Some(CommitPermission::Designated),
                    cause: None,
                    action: RowAction::None,
                    stable_group_key: group_id.clone(),
                },
            );
        }
        let intake = state.agent.s4_revocation_intake();
        intake.note_verified(&record);
        let wait = seal_wait(&state, &group_id, &key, SealMode::Manual).await;
        assert_eq!(
            wait.map(|(cause, _)| cause),
            Some(WaitingCause::WaitingForDurableIntake),
            "a record not yet in the revocation store holds the seal"
        );
        intake.note_durable(&intake.not_durable_hashes());
        let wait = seal_wait(&state, &group_id, &key, SealMode::Manual).await;
        assert_ne!(
            wait.map(|(cause, _)| cause),
            Some(WaitingCause::WaitingForDurableIntake),
            "the written record no longer holds the seal"
        );
        Ok(())
    }

    /// One open S4 row on `target` in a group where the local node is the
    /// designated admin, with its evaluation. The restart sync wait of a
    /// fresh state has not passed, so the head is not synced.
    async fn designated_row(
        state: &Arc<AppState>,
        group_id: &str,
        info: GroupInfo,
        target: [u8; 32],
    ) -> EvictionKey {
        let key = EvictionKey::new(info.stable_group_id(), target);
        state
            .named_groups
            .write()
            .await
            .insert(group_id.to_string(), info);
        let mut inner = state.revocation_evictions.inner.lock().await;
        inner.store.intake(
            &key,
            EvictionTrigger::AgentRevocation {
                record_hash: [1; 32],
                record_bytes: vec![1],
            },
            None,
            0,
            [0; 16],
        );
        inner.evaluations.insert(
            key.clone(),
            StoredEvaluation {
                permission: Some(CommitPermission::Designated),
                cause: None,
                action: RowAction::CommitRemoval { rank: 0 },
                stable_group_key: group_id.to_string(),
            },
        );
        key
    }

    /// #1508 review P1 (ADR 0110 §2): the worker's prepared removal checked
    /// the head before it wrote its journal and took the membership lock.
    /// Under the lock it is checked again like every seal: a head that
    /// moved since the journal, or a head that is not synced, stops it
    /// (the row returns to `pending`). Red before: the prepared removal
    /// skipped the gate.
    #[tokio::test]
    async fn a_prepared_removal_is_rechecked_under_the_lock() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let target = x0x::identity::AgentKeypair::generate()?.agent_id();
        let target_hex = hex::encode(target.as_bytes());
        let group_id = "e7".repeat(16);
        let mut info = group_with(*state.agent.agent_id().as_bytes(), *target.as_bytes());
        info.mls_group_id = group_id.clone();
        let head = info.state_hash.clone();
        let key = designated_row(&state, &group_id, info, *target.as_bytes()).await;
        let recheck = |parent_head: &str| {
            let state = Arc::clone(&state);
            let (group_id, target_hex, key) = (group_id.clone(), target_hex.clone(), key.clone());
            let parent_head = parent_head.to_string();
            async move {
                let scope = {
                    let mut inner = state.revocation_evictions.inner.lock().await;
                    let row = inner.store.get_mut(&key).expect("row");
                    row.phase = Phase::Prepared;
                    row.parent_head = Some(parent_head);
                    eviction_seal_scope(&inner.store, &key)
                };
                assert!(scope.prepared_removal, "premise: the worker's own removal");
                S4_EVICTION_SEAL
                    .scope(
                        scope,
                        s4_manual_request_recheck_under_lock(
                            &state,
                            &group_id,
                            &target_hex,
                            ManualRequestKind::Remove,
                        ),
                    )
                    .await
                    .map(|(code, Json(body))| {
                        (
                            code,
                            body["error"].as_str().map(str::to_string),
                            body["waiting"]["cause"].as_str().map(str::to_string),
                        )
                    })
            }
        };
        let refused = Some((
            StatusCode::CONFLICT,
            Some(S4_SEAL_RECHECK_WAIT.to_string()),
            Some("waiting_for_head_sync".to_string()),
        ));
        // An intervening commit moved the head after the journal named it.
        assert_eq!(recheck("an older head").await, refused);
        // The journal's head is current, but the head is not synced.
        assert_eq!(recheck(&head).await, refused);
        assert_eq!(
            state
                .revocation_evictions
                .inner
                .lock()
                .await
                .attempt_wait
                .get(&key)
                .map(|wait| wait.cause),
            Some(WaitingCause::WaitingForHeadSync),
            "the row shows what it waits for"
        );
        Ok(())
    }

    /// #1508 review P1 (ADR 0110 §2): the explicit seal of an
    /// `OwnerCertified` group re-checks the S4 gate under the membership
    /// lock, just before it evicts. A designated admin whose head is not
    /// synced does not seal (red before: the seal checked only before it
    /// took the lock).
    #[tokio::test]
    async fn the_explicit_seal_is_rechecked_under_the_lock() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let owner = x0x::identity::UserKeypair::generate()?;
        let target = x0x::identity::AgentKeypair::generate()?.agent_id();
        let group_id = "e8".repeat(16);
        let local = *state.agent.agent_id().as_bytes();
        let mut info = group_with(local, *target.as_bytes());
        info.mls_group_id = group_id.clone();
        info.policy.admission =
            x0x::groups::policy::GroupAdmission::OwnerCertified(owner.user_id());
        designated_row(&state, &group_id, info, *target.as_bytes()).await;
        let local_hex = hex::encode(local);
        let result =
            super::super::owner_certified_seal_with_eviction(&state, &group_id, &local_hex).await;
        let Some(Err((code, Json(body)))) = result else {
            panic!("the explicit seal must wait under the lock");
        };
        assert_eq!(code, StatusCode::ACCEPTED);
        assert_eq!(body["status"].as_str(), Some("waiting_for_head_sync"));
        assert_eq!(body["request"].as_str(), Some("seal"));
        Ok(())
    }

    /// #1508 rc15 (Codex P1): a verified GSS removal that waits for its
    /// share leaves the head at its parent. A round that already confirmed
    /// that parent must not let this node seal another S4 commit from it
    /// (a sibling, then a quarantine). Before the fix the parked removal
    /// was not head evidence, so the head stayed synced.
    #[tokio::test]
    async fn rc15_a_parked_gss_removal_unsyncs_a_confirmed_head() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = "b5".repeat(16);
        let mut info = GroupInfo::new(
            "rc15-parked".into(),
            String::new(),
            state.agent.agent_id(),
            group_id.clone(),
        );
        info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
        info.secret_epoch = 3;
        info.shared_secret = Some(vec![7; 32]);
        info.security_binding = Some("gss:epoch=3".to_string());
        info.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info.clone());
        tokio::time::pause();
        tokio::time::advance(state.revocation_evictions.timing.restart_sync_wait).await;
        state
            .revocation_evictions
            .inner
            .lock()
            .await
            .head_rounds
            .insert(
                info.stable_group_id().to_string(),
                HeadRound {
                    head: info.state_hash.clone(),
                    started: Instant::now(),
                    asked: BTreeSet::new(),
                    confirmed: true,
                    conflicting: BTreeSet::new(),
                },
            );
        assert!(group_head_synced(&state, &group_id).await, "no false hold");
        super::super::park_pending_gss_removal_for_test(&state, &group_id, &info);
        assert!(
            !group_head_synced(&state, &group_id).await,
            "a removal waiting for its share is unresolved head evidence"
        );
        Ok(())
    }

    /// #1578 rc4 (Engineer ruling, 28 Oct 09:35 GMT; Codex P1): the
    /// same case through the real entry point. The keyless survivor
    /// first reported a head this node does not have (a conflicting
    /// entry), then its catch-up answers lost `responder_state_hash`
    /// (the keyless disclaimer, David's ruling 28 Oct 02:09 GMT). The
    /// absent field must reach the round and count as the survivor's
    /// answer — and it must NOT resolve the entry: a keyless reply does
    /// not prove the reported head reached the local chain, so another
    /// confirmer plus the elapsed restart wait leaves the group at
    /// `waiting_for_head_sync` (ADR 0110 §2: expiry alone cannot
    /// authorize a known stale seal). The rc3 code cleared the entry;
    /// this test fails if that comes back. rc10 seats the survivor as
    /// the ruling's keyless survivor — an Active seat of the encrypted
    /// GSS group with no KEM key — because rc10's gate
    /// ([`super::hashless_answer_is_a_keyless_disclaimer`], Engineer
    /// ruling (2), 28 Oct 23:34 GMT) counts the hash-less answer only
    /// from such a sender.
    #[tokio::test]
    async fn a_served_keyless_answer_keeps_the_conflicting_entry() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = "c7".repeat(16);
        let survivor = [5; 32];
        let mut info = GroupInfo::new(
            "keyless-disclaimer".into(),
            String::new(),
            state.agent.agent_id(),
            group_id.clone(),
        );
        info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
        info.secret_epoch = 4;
        info.shared_secret = Some(vec![7; 32]);
        info.security_binding = Some("gss:epoch=4".to_string());
        info.add_member(hex::encode(survivor), GroupRole::Member, None, None);
        info.recompute_state_hash();
        let stable = info.stable_group_id().to_string();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info.clone());
        let survivor_hex = hex::encode(survivor);
        let confirmer = [6; 32];
        let confirmer_hex = hex::encode(confirmer);
        state
            .revocation_evictions
            .inner
            .lock()
            .await
            .head_rounds
            .insert(
                stable.clone(),
                HeadRound {
                    head: info.state_hash.clone(),
                    started: Instant::now(),
                    asked: BTreeSet::new(),
                    confirmed: false,
                    conflicting: BTreeSet::from([survivor]),
                },
            );
        // The served answer of a keyless survivor: the field is absent.
        note_catchup_head(
            &state,
            std::slice::from_ref(&group_id),
            &survivor_hex,
            None,
            None,
        )
        .await;
        {
            let inner = state.revocation_evictions.inner.lock().await;
            assert!(
                inner
                    .head_rounds
                    .get(&stable)
                    .expect("the round")
                    .conflicting
                    .contains(&survivor),
                "the keyless disclaimer keeps the conflicting entry"
            );
            assert!(
                inner
                    .head_round_asks
                    .values()
                    .any(|asks| asks.answered.contains(&survivor)),
                "the keyless survivor answered: the round does not re-ask it every 2 s"
            );
        }
        // Another confirmer plus the elapsed restart wait: still
        // waiting_for_head_sync — the stale-head seal cannot follow.
        note_catchup_head(
            &state,
            std::slice::from_ref(&group_id),
            &confirmer_hex,
            Some(&info.state_hash),
            None,
        )
        .await;
        tokio::time::pause();
        tokio::time::advance(state.revocation_evictions.timing.restart_sync_wait * 10).await;
        assert!(
            !group_head_synced(&state, &group_id).await,
            "another confirmation plus the elapsed wait must not seal from the stale head"
        );
        // The liveness path the ruling names: the seat is keyed again
        // (the leave-and-re-join recovery), the survivor catches up and
        // reports the local head — only now does the round sync.
        note_catchup_head(
            &state,
            std::slice::from_ref(&group_id),
            &survivor_hex,
            Some(&info.state_hash),
            None,
        )
        .await;
        assert!(
            group_head_synced(&state, &group_id).await,
            "the survivor's own on-chain report resolves its entry"
        );
        Ok(())
    }

    #[tokio::test]
    async fn head_bearing_empty_catchup_response_is_not_swallowed_by_key_package_wait(
    ) -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = "2231a1".repeat(5) + "01";
        let survivor = [0x71; 32];
        let survivor_agent = x0x::identity::AgentId(survivor);
        let survivor_machine = x0x::identity::MachineId([0x72; 32]);
        let survivor_hex = hex::encode(survivor);
        let mut info = GroupInfo::new(
            "kp-wait-head-sync".into(),
            String::new(),
            state.agent.agent_id(),
            group_id.clone(),
        );
        info.add_member(survivor_hex.clone(), GroupRole::Member, None, None);
        info.recompute_state_hash();
        let stable = info.stable_group_id().to_string();
        let expected_head = info.state_hash.clone();
        let fence_ids = [group_id.clone(), info.mls_group_id.clone(), stable.clone()];
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info);

        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner.head_rounds.insert(
                stable.clone(),
                HeadRound {
                    head: expected_head.clone(),
                    started: Instant::now(),
                    asked: BTreeSet::from([survivor]),
                    confirmed: false,
                    conflicting: BTreeSet::new(),
                },
            );
            inner.restart_unconfirmed.insert(stable.clone());
        }

        super::super::self_leave_rekey_note_key_package_wait(&state, &fence_ids, &survivor_hex);

        super::super::handle_treekem_catchup_response(
            &state,
            &survivor_agent,
            &survivor_machine,
            true,
            super::super::TreeKemCatchupResponse {
                message_type: "treekem_catchup_response".to_string(),
                group_id: group_id.clone(),
                events: Vec::new(),
                truncated: false,
                responder_state_hash: Some(expected_head),
                responder_state_revision: Some(0),
                rejoin_answer: None,
            },
        )
        .await;

        {
            let inner = state.revocation_evictions.inner.lock().await;
            assert!(
                inner
                    .head_rounds
                    .get(&stable)
                    .expect("head round present")
                    .confirmed,
                "a head-bearing empty catch-up response must confirm the head round even with a KeyPackage wait"
            );
            assert!(
                inner
                    .head_round_asks
                    .get(&stable)
                    .is_some_and(|asks| asks.answered.contains(&survivor)),
                "responder must be recorded in head_round_asks.answered"
            );
            assert!(
                !inner.restart_unconfirmed.contains(&stable),
                "restart_unconfirmed must clear on matching head report"
            );
        }
        tokio::time::pause();
        tokio::time::advance(state.revocation_evictions.timing.restart_sync_wait * 2).await;
        assert!(group_head_synced(&state, &group_id).await);
        assert!(
            super::super::self_leave_rekey_take_key_package_wait(&state, &fence_ids, &survivor_hex),
            "head-bearing membership response must not consume the unrelated KeyPackage wait"
        );
        Ok(())
    }

    #[tokio::test]
    async fn self_leave_rekey_fences_are_isolated_per_daemon_state() -> anyhow::Result<()> {
        let (state_a, _dir_a) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let (state_b, _dir_b) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = "2231b2".repeat(5) + "02";
        let peer_hex = hex::encode([0x81; 32]);
        let fence_ids = [group_id.clone()];

        super::super::self_leave_rekey_fence_catchup_peer(&state_a, &fence_ids, &peer_hex, true);
        super::super::self_leave_rekey_note_key_package_wait(&state_a, &fence_ids, &peer_hex);

        assert!(super::super::self_leave_rekey_fence_peer_open(
            &state_a, &fence_ids, &peer_hex
        ));
        assert!(
            !super::super::self_leave_rekey_fence_peer_open(&state_b, &fence_ids, &peer_hex),
            "daemon A's open catch-up fence must not leak into daemon B"
        );
        assert!(
            !super::super::self_leave_rekey_take_key_package_wait(&state_b, &fence_ids, &peer_hex),
            "daemon A's KeyPackage wait must not leak into daemon B"
        );

        super::super::treekem_page_stopped_peers_drop_group(&state_a, &fence_ids);
        assert!(!super::super::self_leave_rekey_fence_any_open(
            &state_a, &fence_ids
        ));
        assert!(
            !super::super::self_leave_rekey_take_key_package_wait(&state_a, &fence_ids, &peer_hex),
            "withdrawing a group must clear pending KeyPackage waits too"
        );
        Ok(())
    }

    #[tokio::test]
    async fn treekem_page_bookkeeping_is_isolated_per_daemon_state() -> anyhow::Result<()> {
        let (state_a, _dir_a) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let (state_b, _dir_b) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = "2231c3".repeat(5) + "03";
        let peer_hex = hex::encode([0x82; 32]);
        let machine = x0x::identity::MachineId([0x83; 32]);
        let fence_ids = [group_id.clone()];
        let cursor_a = (3, 2, "hash-a".to_string());
        let cursor_other = (4, 3, "hash-other".to_string());

        super::super::treekem_page_stopped_peers_note(&state_a, &fence_ids, &peer_hex, &machine);
        super::super::treekem_page_ask_cursor_note(
            &state_a,
            &fence_ids,
            &peer_hex,
            cursor_a.clone(),
        );
        super::super::treekem_page_rearm_baseline_note(&state_a, &fence_ids, cursor_a.clone());
        assert!(super::super::treekem_page_rearm_claim(
            &state_a, &group_id, &peer_hex
        ));

        assert_eq!(
            super::super::treekem_page_stopped_peers(&state_a, &fence_ids),
            vec![peer_hex.clone()]
        );
        assert!(
            super::super::treekem_page_stopped_peers(&state_b, &fence_ids).is_empty(),
            "daemon A's stopped peers must not leak into daemon B"
        );
        assert!(
            !super::super::treekem_page_ask_cursor_permits_stop(
                &state_a,
                &fence_ids,
                &peer_hex,
                &cursor_other
            ),
            "daemon A's recorded ask cursor blocks stop on a different cursor"
        );
        assert!(
            super::super::treekem_page_ask_cursor_permits_stop(
                &state_b,
                &fence_ids,
                &peer_hex,
                &cursor_other
            ),
            "daemon B has no recorded ask cursor for this peer"
        );
        assert!(
            !super::super::treekem_page_rearm_inflight(&state_b, &group_id, &peer_hex),
            "daemon A's in-flight re-arm slot must not block daemon B"
        );
        assert!(super::super::treekem_page_rearm_claim(
            &state_b, &group_id, &peer_hex
        ));

        super::super::treekem_page_stopped_peers_drop_group(&state_a, &fence_ids);
        assert!(super::super::treekem_page_stopped_peers(&state_a, &fence_ids).is_empty());
        assert!(
            super::super::treekem_page_ask_cursor_permits_stop(
                &state_a,
                &fence_ids,
                &peer_hex,
                &cursor_other
            ),
            "withdrawing a group must clear its ask cursors"
        );
        assert!(
            state_a
                .treekem_page_bookkeeping
                .rearm_baselines
                .lock()
                .expect("baselines lock")
                .is_empty(),
            "withdrawing a group must clear its rearm baselines"
        );
        assert!(
            super::super::treekem_page_rearm_inflight(&state_b, &group_id, &peer_hex),
            "daemon A withdrawing the group must not touch daemon B's state"
        );
        Ok(())
    }

    /// #1660 (Claude review): a report the completion step refuses still
    /// counts for the §2 head round. The sender was removed mid-send, so
    /// its report closes no delivery seat. But the report itself is a
    /// verified, applied page, so the round counts it: it confirms the
    /// local head and clears the sender's conflicting evidence. Only the
    /// seat-closing is gated.
    #[tokio::test]
    async fn a_refused_senders_report_still_counts_for_the_head_round() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = "c9".repeat(16);
        let survivor = [9; 32];
        let survivor_hex = hex::encode(survivor);
        let mut info = GroupInfo::new(
            "refused-head-round".into(),
            String::new(),
            state.agent.agent_id(),
            group_id.clone(),
        );
        info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
        info.secret_epoch = 4;
        info.shared_secret = Some(vec![7; 32]);
        info.security_binding = Some("gss:epoch=4".to_string());
        info.add_member(survivor_hex.clone(), GroupRole::Member, None, None);
        // Removed mid-send: the completion step refuses the sender.
        info.members_v2
            .get_mut(&survivor_hex)
            .expect("the sender's seat")
            .state = GroupMemberState::Removed;
        info.recompute_state_hash();
        let stable = info.stable_group_id().to_string();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info.clone());
        state
            .revocation_evictions
            .inner
            .lock()
            .await
            .head_rounds
            .insert(
                stable.clone(),
                HeadRound {
                    head: info.state_hash.clone(),
                    started: Instant::now(),
                    asked: BTreeSet::new(),
                    confirmed: false,
                    conflicting: BTreeSet::from([survivor]),
                },
            );
        note_catchup_head(
            &state,
            std::slice::from_ref(&group_id),
            &survivor_hex,
            Some(&info.state_hash),
            None,
        )
        .await;
        let inner = state.revocation_evictions.inner.lock().await;
        let round = inner.head_rounds.get(&stable).expect("the round");
        assert!(
            round.confirmed,
            "the refused sender's report still confirms the local head (§2)"
        );
        assert!(
            !round.conflicting.contains(&survivor),
            "the refused sender's on-chain report clears its conflicting entry (§2)"
        );
        assert!(
            inner
                .head_round_asks
                .values()
                .any(|asks| asks.answered.contains(&survivor)),
            "the refused sender answered: the round does not re-ask it every 2 s"
        );
        Ok(())
    }

    /// #1578 rc10 (Engineer ruling (2), 28 Oct 23:34 GMT; Claude
    /// blocking at 2e3d2f5): a hash-less catch-up answer counts as the
    /// sender's answer only from a keyless survivor. Three members of
    /// one encrypted GSS group answer without `responder_state_hash`:
    /// one whose Active seat in this node's roster carries the KEM key
    /// its `MemberJoined` published (rc7), one this roster does not
    /// seat at all (the shape of an old peer), and the keyless
    /// survivor. The first two are exactly main's reply — ignored, so
    /// the ask cadence still counts them and asks them again; only the
    /// survivor's counts. rc9 counted all three; this test fails if
    /// that comes back.
    #[tokio::test]
    async fn rc10_a_hashless_answer_counts_only_from_a_keyless_survivor() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = "d4".repeat(16);
        let keyed = [8; 32];
        let unseated = [0x0a; 32];
        let keyless = [9; 32];
        let mut info = GroupInfo::new(
            "rc10-keyless-gate".into(),
            String::new(),
            state.agent.agent_id(),
            group_id.clone(),
        );
        info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
        info.secret_epoch = 4;
        info.shared_secret = Some(vec![7; 32]);
        info.security_binding = Some("gss:epoch=4".to_string());
        info.add_member_with_kem(
            hex::encode(keyed),
            GroupRole::Member,
            None,
            None,
            Some("published-by-member-joined".to_string()),
        );
        info.add_member(hex::encode(keyless), GroupRole::Member, None, None);
        info.recompute_state_hash();
        let stable = info.stable_group_id().to_string();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info.clone());
        state
            .revocation_evictions
            .inner
            .lock()
            .await
            .head_rounds
            .insert(
                stable.clone(),
                HeadRound {
                    head: info.state_hash.clone(),
                    started: Instant::now(),
                    asked: BTreeSet::new(),
                    confirmed: false,
                    conflicting: BTreeSet::new(),
                },
            );
        for sender in [keyed, unseated, keyless] {
            note_catchup_head(
                &state,
                std::slice::from_ref(&group_id),
                &hex::encode(sender),
                None,
                None,
            )
            .await;
        }
        let inner = state.revocation_evictions.inner.lock().await;
        let answered = |sender: [u8; 32]| {
            inner
                .head_round_asks
                .values()
                .any(|asks| asks.answered.contains(&sender))
        };
        assert!(
            !answered(keyed),
            "a keyed seat's hash-less reply is main's ignored reply: it is asked again"
        );
        assert!(
            !answered(unseated),
            "a sender this roster does not seat is main's ignored reply: it is asked again"
        );
        assert!(
            answered(keyless),
            "the keyless survivor answered: the round does not re-ask it every 2 s"
        );
        Ok(())
    }

    /// #1657 (ADR 0110 §3; David's approval, 28 Oct 02:08 GMT): the
    /// asker's side of the typed refusal. A peer answers this node's
    /// catch-up ask with the typed refusal naming this device's machine
    /// revocation: the peer counts as answered — the 2 s head-round
    /// re-ask stops asking it — the reason is kept per group on
    /// `AppState`, and nothing is confirmed or cleared (a refusal is no
    /// head evidence, exactly like the keyless disclaimer). A refusal
    /// from a sender this node holds revoked, a refusal whose reason
    /// this node does not know (#1604 G5), an unsolicited refusal from
    /// a peer this node did not ask, an unverified or misaddressed one,
    /// a refusal during a revocation resync, and one for a group this
    /// node does not hold, all change nothing. The test drives the real
    /// dispatch arm, so it also pins the wire plug-in.
    #[tokio::test]
    async fn a_typed_catchup_refusal_stops_that_peers_reask_and_surfaces_the_reason(
    ) -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = "d6".repeat(16);
        let refuser = [0x0b; 32];
        let other = [0x0c; 32];
        let mut info = GroupInfo::new(
            "1657-typed-refusal".into(),
            String::new(),
            state.agent.agent_id(),
            group_id.clone(),
        );
        info.add_member(hex::encode(refuser), GroupRole::Member, None, None);
        info.add_member(hex::encode(other), GroupRole::Member, None, None);
        info.recompute_state_hash();
        let stable = info.stable_group_id().to_string();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info.clone());
        // The round asked `refuser` (review round 1: only an asked peer's
        // refusal is honored); `other` is a holder this node did not ask.
        let round_started = Instant::now();
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner.head_rounds.insert(
                stable.clone(),
                HeadRound {
                    head: info.state_hash.clone(),
                    started: round_started,
                    asked: BTreeSet::new(),
                    confirmed: false,
                    conflicting: BTreeSet::new(),
                },
            );
            inner.head_round_asks.insert(
                stable.clone(),
                RoundAsks {
                    started: round_started,
                    last_ask: BTreeMap::from([(refuser, round_started)]),
                    answered: BTreeSet::new(),
                },
            );
        }
        let requester_hex = hex::encode(state.agent.agent_id().as_bytes());
        async fn dispatch_refusal(
            state: &Arc<AppState>,
            group_id: &str,
            requester_hex: &str,
            sender: [u8; 32],
            reason: &str,
            verified: bool,
        ) -> bool {
            let payload = serde_json::json!({
                "message_type": "treekem_catchup_refusal",
                "group_id": group_id,
                "requester_agent_id": requester_hex,
                "reason": reason,
            })
            .to_string()
            .into_bytes();
            super::super::dispatch_treekem_catchup_message(
                state,
                &x0x::identity::AgentId(sender),
                &x0x::identity::MachineId([0x16; 32]),
                verified,
                &payload,
            )
            .await
        }
        let refusal_received_at = std::time::Instant::now();
        assert!(
            dispatch_refusal(
                &state,
                &group_id,
                &requester_hex,
                refuser,
                "machine_revoked",
                true
            )
            .await,
            "the dispatch arm reports the refusal consumed, not a shutdown"
        );
        {
            let inner = state.revocation_evictions.inner.lock().await;
            let answered = |sender: [u8; 32]| {
                inner
                    .head_round_asks
                    .values()
                    .any(|asks| asks.answered.contains(&sender))
            };
            assert!(
                answered(refuser),
                "the refusing peer answered: the round does not re-ask it every 2 s"
            );
            assert!(
                !answered(other),
                "a peer that did not refuse is still counted by the ask cadence"
            );
        }
        {
            let notes = state
                .treekem_catchup_refusals
                .lock()
                .expect("refusal notes");
            let note = notes
                .get(&group_id)
                .expect("the refusal reason is kept for the group");
            assert_eq!(
                note.reason,
                super::super::TreeKemCatchupRefusalReason::MachineRevoked
            );
            assert_eq!(note.peer, refuser, "the note names the refusing peer");
            assert!(
                note.at >= refusal_received_at,
                "the note is stamped when the refusal arrived"
            );
        }

        // A refusal from a sender this node holds revoked changes
        // nothing: a revoked peer must not be able to forge a silence.
        let revoked_sender = x0x::identity::AgentKeypair::generate()?;
        let record = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::Agent(revoked_sender.agent_id()),
            revoked_sender.public_key(),
            revoked_sender.secret_key(),
            crate::server::routes::named_groups::now_millis_u64() / 1_000,
            Some("test".to_string()),
        )
        .expect("sign revocation");
        assert!(state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(record, None)
            .expect("self-revocation verifies"));
        dispatch_refusal(
            &state,
            &group_id,
            &requester_hex,
            revoked_sender.agent_id().0,
            "machine_revoked",
            true,
        )
        .await;
        {
            let inner = state.revocation_evictions.inner.lock().await;
            assert!(
                !inner
                    .head_round_asks
                    .values()
                    .any(|asks| asks.answered.contains(&revoked_sender.agent_id().0)),
                "a revoked sender's refusal marks no peer answered"
            );
        }
        assert_eq!(
            state
                .treekem_catchup_refusals
                .lock()
                .expect("refusal notes")
                .get(&group_id)
                .expect("the earlier note stands")
                .peer,
            refuser,
            "a revoked sender's refusal overwrites no note"
        );

        // Review round 1 (forged-refusal hardening) + review round 3,
        // finding 3: an unsolicited refusal — from a clean holder this
        // node did NOT ask — stops no re-ask (only a peer asked this
        // round may close its unanswered slot), but it IS surfaced: the
        // note records the latest refusal that passed the gates, so a
        // gap/page ask gets its reason too. The note map stays bounded
        // by the groups this node holds.
        dispatch_refusal(
            &state,
            &group_id,
            &requester_hex,
            other,
            "machine_revoked",
            true,
        )
        .await;
        {
            let inner = state.revocation_evictions.inner.lock().await;
            assert!(
                !inner
                    .head_round_asks
                    .values()
                    .any(|asks| asks.answered.contains(&other)),
                "a peer this node did not ask is not marked answered by its refusal"
            );
        }
        assert_eq!(
            state
                .treekem_catchup_refusals
                .lock()
                .expect("refusal notes")
                .get(&group_id)
                .expect("the unsolicited refusal is surfaced")
                .peer,
            other,
            "an unsolicited refusal refreshes the note (the surface) while stopping no re-ask"
        );

        // An unverified refusal, and one addressed to another requester,
        // change nothing (review round 1, test gaps).
        dispatch_refusal(
            &state,
            &group_id,
            &requester_hex,
            refuser,
            "binding_revoked",
            false,
        )
        .await;
        dispatch_refusal(
            &state,
            &group_id,
            &hex::encode([0x0e; 32]),
            refuser,
            "binding_revoked",
            true,
        )
        .await;
        assert_eq!(
            state
                .treekem_catchup_refusals
                .lock()
                .expect("refusal notes")
                .get(&group_id)
                .expect("the earlier note stands")
                .reason,
            super::super::TreeKemCatchupRefusalReason::MachineRevoked,
            "an unverified or misaddressed refusal overwrites no note"
        );

        // #1604 G5: a refusal reason this node does not know is refused
        // at the dispatch arm, before any asker state changes — sent
        // here from the asked peer, so only that gate can stop it.
        dispatch_refusal(
            &state,
            &group_id,
            &requester_hex,
            refuser,
            "some_future_reason",
            true,
        )
        .await;
        assert_eq!(
            state
                .treekem_catchup_refusals
                .lock()
                .expect("refusal notes")
                .get(&group_id)
                .expect("the earlier note stands")
                .reason,
            super::super::TreeKemCatchupRefusalReason::MachineRevoked,
            "an unknown refusal reason overwrites no note"
        );

        // #1657 review (Claude, REQUEST-CHANGES 2): a refusal for a
        // group this node does not hold records nothing — the note map
        // is bounded by the groups this node holds, so no verified peer
        // can grow it without limit.
        dispatch_refusal(
            &state,
            &"99".repeat(16),
            &requester_hex,
            refuser,
            "machine_revoked",
            true,
        )
        .await;
        assert_eq!(
            state
                .treekem_catchup_refusals
                .lock()
                .expect("refusal notes")
                .len(),
            1,
            "a refusal for a group this node does not hold records no note"
        );

        // A pending revocation resync fails closed: no refusal is
        // honored while the local revocation set is unverified (the
        // #1577 fabric's quarantined carrier).
        *state.agent.revocation_set().write().await =
            x0x::revocation::RevocationSet::quarantined_carrier(
                x0x::revocation::REVOCATION_CARRIER_V3,
            );
        dispatch_refusal(
            &state,
            &group_id,
            &requester_hex,
            refuser,
            "binding_revoked",
            true,
        )
        .await;
        assert_eq!(
            state
                .treekem_catchup_refusals
                .lock()
                .expect("refusal notes")
                .get(&group_id)
                .expect("the earlier note stands")
                .reason,
            super::super::TreeKemCatchupRefusalReason::MachineRevoked,
            "a refusal during a revocation resync overwrites no note"
        );
        Ok(())
    }

    /// #1578 rc11 (Claude non-blocking 3): the plane check of
    /// [`hashless_answer_is_a_keyless_disclaimer`] pinned. A TreeKEM
    /// group holds no GSS secret and seats no KEM key by design, so
    /// its keyless Active member is not a keyless survivor: the
    /// hash-less answer stays main's ignored reply, and the ask
    /// cadence keeps counting the sender. Delete the
    /// `secure_plane == Gss` check and this test fails: the predicate
    /// matches, `note_catchup_head` records the sender answered, and
    /// it is never asked again.
    #[tokio::test]
    async fn rc11_a_treekem_plane_keyless_seat_is_not_a_keyless_survivor() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = "d5".repeat(16);
        let keyless = [10; 32];
        let mut info = GroupInfo::new(
            "rc11-treekem-plane".into(),
            String::new(),
            state.agent.agent_id(),
            group_id.clone(),
        );
        info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
        info.policy.confidentiality = x0x::groups::GroupConfidentiality::MlsEncrypted;
        info.add_member(hex::encode(keyless), GroupRole::Member, None, None);
        info.recompute_state_hash();
        let stable = info.stable_group_id().to_string();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info.clone());
        state
            .revocation_evictions
            .inner
            .lock()
            .await
            .head_rounds
            .insert(
                stable.clone(),
                HeadRound {
                    head: info.state_hash.clone(),
                    started: Instant::now(),
                    asked: BTreeSet::new(),
                    confirmed: false,
                    conflicting: BTreeSet::new(),
                },
            );
        note_catchup_head(
            &state,
            std::slice::from_ref(&group_id),
            &hex::encode(keyless),
            None,
            None,
        )
        .await;
        let inner = state.revocation_evictions.inner.lock().await;
        let answered = |sender: [u8; 32]| {
            inner
                .head_round_asks
                .values()
                .any(|asks| asks.answered.contains(&sender))
        };
        assert!(
            !answered(keyless),
            "a TreeKEM keyless seat's hash-less reply is main's ignored reply: it is asked again"
        );
        Ok(())
    }

    /// #1578 rc11 (Claude non-blocking 3): the confidentiality check of
    /// [`hashless_answer_is_a_keyless_disclaimer`] pinned. A
    /// SignedPublic group is GSS-plane and seats no KEM key by design,
    /// so its keyless Active member is not a keyless survivor: the
    /// hash-less answer stays main's ignored reply, and the ask
    /// cadence keeps counting the sender (rc4 pinned the same gate on
    /// the claim side). Delete the `policy.confidentiality ==
    /// MlsEncrypted` check and this test fails: the predicate matches,
    /// `note_catchup_head` records the sender answered, and it is
    /// never asked again.
    #[tokio::test]
    async fn rc11_a_signed_public_group_keyless_seat_is_not_a_keyless_survivor(
    ) -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = "d6".repeat(16);
        let keyless = [11; 32];
        let mut info = GroupInfo::new(
            "rc11-signed-public".into(),
            String::new(),
            state.agent.agent_id(),
            group_id.clone(),
        );
        info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
        info.policy.confidentiality = x0x::groups::GroupConfidentiality::SignedPublic;
        info.add_member(hex::encode(keyless), GroupRole::Member, None, None);
        info.recompute_state_hash();
        let stable = info.stable_group_id().to_string();
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info.clone());
        state
            .revocation_evictions
            .inner
            .lock()
            .await
            .head_rounds
            .insert(
                stable.clone(),
                HeadRound {
                    head: info.state_hash.clone(),
                    started: Instant::now(),
                    asked: BTreeSet::new(),
                    confirmed: false,
                    conflicting: BTreeSet::new(),
                },
            );
        note_catchup_head(
            &state,
            std::slice::from_ref(&group_id),
            &hex::encode(keyless),
            None,
            None,
        )
        .await;
        let inner = state.revocation_evictions.inner.lock().await;
        let answered = |sender: [u8; 32]| {
            inner
                .head_round_asks
                .values()
                .any(|asks| asks.answered.contains(&sender))
        };
        assert!(
            !answered(keyless),
            "a SignedPublic member's hash-less reply is main's ignored reply: it is asked again"
        );
        Ok(())
    }

    /// #1508 rc15 (Codex P2): a TreeKEM group with no tree here proves
    /// nothing about a target's leaf. A removed target's row stays open,
    /// and a row that completed while the tree was missing reopens once
    /// the restored tree shows the leaf. Before the fix the missing tree
    /// read as known-empty, the row completed, and a restored tree never
    /// reopened it.
    #[tokio::test]
    async fn rc15_a_missing_tree_never_completes_and_a_restored_leaf_reopens() -> anyhow::Result<()>
    {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let creator = state.agent.agent_id();
        let target = [0x5a; 32];
        let target_hex = hex::encode(target);
        let group_id = "c6".repeat(16);
        let mut info = GroupInfo::new("rc15-tree".into(), String::new(), creator, group_id.clone());
        info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
        info.add_member(
            target_hex.clone(),
            GroupRole::Member,
            Some(hex::encode(creator.as_bytes())),
            None,
        );
        info.remove_member(&target_hex, Some(hex::encode(creator.as_bytes())));
        let stable = info.stable_group_id().to_string();
        let key = EvictionKey::new(stable.clone(), target);
        let groups = vec![(group_id, info)];
        let mut inner = S4Inner::default();
        inner.store.intake(
            &key,
            EvictionTrigger::AgentRevocation {
                record_hash: [1; 32],
                record_bytes: Vec::new(),
            },
            None,
            0,
            [0; 16],
        );

        // No tree in `treekem_groups`.
        let leaves = snapshot_retained_leaves(&state, &groups).await;
        assert!(!leaves.known(&stable), "a missing tree is unknown");
        reconcile_completion(
            &mut inner.store,
            &groups,
            &leaves,
            &BTreeSet::new(),
            1,
            true,
        );
        assert!(
            inner.store.get(&key).is_some_and(|row| row.phase.is_open()),
            "no completion without the tree"
        );

        // A completion made without proof, then the tree is back with the
        // target's leaf.
        inner.store.complete(&key, None, None, 1);
        let mut restored = RetainedLeaves::default();
        restored
            .by_group
            .insert(stable.clone(), Some((vec![target], 4)));
        let reopened = reopen_unproven_completions(&mut inner, &groups, &restored, 2, [0; 16]);
        assert_eq!(reopened, vec![key.clone()]);
        assert!(inner.store.get(&key).is_some_and(|row| row.phase.is_open()));
        assert!(inner.not_durable.contains_key(&key));
        // The reopened row does not complete while the leaf is retained.
        reconcile_completion(
            &mut inner.store,
            &groups,
            &restored,
            &BTreeSet::new(),
            3,
            true,
        );
        assert!(inner.store.get(&key).is_some_and(|row| row.phase.is_open()));
        Ok(())
    }

    /// #1660 (Claude round 8 review): the share-seal generation is
    /// monotonic for the daemon's life. The worker pass keeps a group's
    /// entry even when the group owns no open work: a group that drops out
    /// of the open set and returns must never restart the counter at a
    /// value an ask that is still in flight read before the drop, or that
    /// ask's late completion credits a count against the new record's bar.
    #[tokio::test]
    async fn a_groups_share_seal_generation_survives_the_worker_pass() {
        let (state, _dir) = super::super::tests::secure_endpoint_test_state()
            .await
            .unwrap();
        // The group "gone" owns no open work — no row, no mandate, no
        // delivery — so it sits outside `ask_count_groups`.
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner
                .share_seal_seq
                .insert(("gone".to_string(), [0x5e; 32]), 7);
        }
        super::revocation_eviction_pass(&state).await;
        let kept = {
            let inner = state.revocation_evictions.inner.lock().await;
            inner
                .share_seal_seq
                .get(&("gone".to_string(), [0x5e; 32]))
                .copied()
        };
        assert_eq!(
            kept,
            Some(7),
            "a group outside the open set keeps its share-seal generation"
        );
        state.agent.shutdown().await;
    }

    /// #1597 item 5c: a write asked for before the startup load (an early
    /// manual ban, a verified expiry hand-off receipt) never replaces the
    /// previous boot's `.evs` or `.evh`. The load reads both files, keeps
    /// the receipt, and the first write after it carries the receipt with
    /// the kept hand-off.
    #[tokio::test]
    async fn a_write_before_the_startup_load_keeps_the_previous_boot_files() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let kept = EvictionKey::new("1597".to_string(), [1; 32]);
        let early = EvictionKey::new("1597".to_string(), [2; 32]);
        let handoff = |received_unix_ms| ExpiryHandoff {
            certificate_digest: "ab".repeat(32),
            received_unix_ms,
        };
        let boot_id = state.revocation_evictions.boot_id;
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner.store.intake(
                &kept,
                s4::EvictionTrigger::AgentRevocation {
                    record_hash: [7; 32],
                    record_bytes: vec![7],
                },
                None,
                now_unix_ms(),
                boot_id,
            );
            inner.dirty = true;
            inner.expiry_handoffs.insert(kept.clone(), handoff(42));
            inner.expiry_handoffs_dirty = true;
        }
        assert!(persist_obligations(&state).await, "the row is durable");
        handoff_log::persist(&state).await;
        let evs_before = std::fs::read(evs_path(&state))?;
        let evh_before = std::fs::read(handoff_log::path(&state))?;

        // Restart: memory is empty and the files are not read yet.
        *state.revocation_evictions.inner.lock().await = S4Inner::default();
        state
            .revocation_evictions
            .awaiting_load
            .store(true, std::sync::atomic::Ordering::SeqCst);
        {
            let mut inner = state.revocation_evictions.inner.lock().await;
            inner.queued_bans.insert(early.clone(), now_unix_ms());
            inner.dirty = true;
            inner.expiry_handoffs.insert(early.clone(), handoff(43));
            inner.expiry_handoffs_dirty = true;
        }
        assert!(
            !persist_obligations(&state).await,
            "a change before the load is not durable"
        );
        handoff_log::persist(&state).await;
        assert_eq!(
            std::fs::read(evs_path(&state))?,
            evs_before,
            "the .evs of the previous boot is not replaced before the load"
        );
        assert_eq!(
            std::fs::read(handoff_log::path(&state))?,
            evh_before,
            "the .evh of the previous boot is not replaced before the load"
        );

        load_revocation_eviction_store(&state).await;
        assert!(!state.revocation_evictions.load_pending());
        {
            let inner = state.revocation_evictions.inner.lock().await;
            assert!(inner.store.get(&kept).is_some(), "the kept row is loaded");
            assert!(inner.expiry_handoffs.contains_key(&kept));
            assert!(
                inner.expiry_handoffs.contains_key(&early),
                "the receipt made before the load is kept"
            );
        }
        handoff_log::persist(&state).await;
        let written = handoff_log::decode(&std::fs::read(handoff_log::path(&state))?)
            .map_err(|error| anyhow::anyhow!("{error:?}"))?;
        assert!(written.contains_key(&kept) && written.contains_key(&early));
        state.agent.shutdown().await;
        Ok(())
    }

    /// #1597 item 5c: the daemon reads the S4 store before it publishes
    /// `api.port`, so no API request can run before the load. A real
    /// daemon starts on a data dir that holds an `.evs` row; when `serve`
    /// returns, the startup load has run, it began while `api.port` did
    /// not exist yet, and it read the file. Red with the `mod.rs` load
    /// removed: the worker loads after the port is published.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_daemon_loads_the_s4_store_before_it_publishes_the_api_port() -> anyhow::Result<()>
    {
        let root = tempfile::tempdir()?;
        let data = root.path().join("data");
        std::fs::create_dir_all(&data)?;
        let mut store = ObligationStore::new();
        store.intake(
            &EvictionKey::new("1597".to_string(), [5; 32]),
            s4::EvictionTrigger::AgentRevocation {
                record_hash: [7; 32],
                record_bytes: vec![7],
            },
            None,
            now_unix_ms(),
            [0; 16],
        );
        let bytes = s4::encode_evs(&s4::EvsBodyV1 {
            rebuilt_from: Vec::new(),
            rows: store.to_rows(),
        })?;
        std::fs::write(data.join(s4::EVS_FILE_NAME), bytes)?;
        let config: crate::server::DaemonConfig = serde_json::from_value(serde_json::json!({
            "bind_address": "127.0.0.1:0",
            "api_address": "127.0.0.1:0",
            "data_dir": data,
            "identity_dir": root.path().join("identity"),
            "bootstrap_peers": [],
            "mdns_enabled": false,
            "port_mapping_enabled": false,
            "network_id": format!(
                "x0x.test.1597.s4load.{}.{:08x}",
                std::process::id(),
                rand::random::<u32>()
            )
        }))?;
        let options = crate::server::ServeOptions {
            skip_update_check: true,
            cli_no_port_mapping: true,
            cli_disable_peer_cache: true,
            self_update_enabled: false,
            ..crate::server::ServeOptions::default()
        };
        let handle = tokio::time::timeout(
            Duration::from_secs(60),
            crate::server::serve_with_options(config, options),
        )
        .await??;
        let state = handle
            .test_state
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("live daemon state"))?;
        assert!(data.join("api.port").exists(), "the port is published");
        assert!(
            !state.revocation_evictions.load_pending(),
            "the startup load ran before serve returned"
        );
        assert!(
            !state
                .revocation_evictions
                .port_published_at_load
                .load(std::sync::atomic::Ordering::SeqCst),
            "the load began before api.port was written"
        );
        assert!(
            state.revocation_evictions.inner.lock().await.file_exists,
            "the load read the previous boot's .evs"
        );
        drop(state);
        tokio::time::timeout(Duration::from_secs(60), handle.shutdown_and_wait()).await??;
        Ok(())
    }
}
