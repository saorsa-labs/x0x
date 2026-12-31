//! KvStore synchronization using anti-entropy gossip.
//!
//! Wraps a KvStore in `Arc<RwLock<>>` for concurrent access and
//! synchronizes it via gossip pub/sub delta propagation.
//!
//! On-disk snapshots are not encrypted: they hold decrypted keys, values, and
//! metadata even for encrypted stores. At-rest confidentiality relies only on
//! owner-only permissions, set on Unix: `0600` files in a `0700` directory.

use crate::gossip::wire::{decode_delta, encode_delta};
use crate::gossip::PubSubManager;
use crate::identity::AgentId;
#[cfg(test)]
use crate::kv::encrypted::{bind_public_payload, sign_mutation_with_snapshot};
use crate::kv::encrypted::{
    open_mutation, open_public_payload, open_signed_mutation, open_signed_mutation_bound,
    public_control_revision_skew, AuthorSigning, EncryptedKvStoreRecordV1, KvMutationKind,
    PublicAuthorizationVersion, SharedKvSecureContext, SignedKvMutation,
};
use crate::kv::retained_paging::{
    decode_page, RetainedPageBinding, RetainedPagePool, RetainedPageV1,
};
use crate::kv::store::{AccessPolicy, KvStoreV1SnapshotShape, MergeOutcome};
use crate::kv::treekem::{SharedTreeKemKvProtector, TreeKemKvStoreRecordV1};
use crate::kv::{KvError, KvStore, KvStoreDelta, KvStoreId, Result};
use saorsa_gossip_types::PeerId;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;

/// Where a store content change came from (#1094 `kv:changed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KvChangeOrigin {
    /// A write or delete through this daemon's own handle.
    Local,
    /// A peer's record or delta that merged into the local replica.
    Remote,
}

/// One change notice for an open store (#1094). It carries no keys and no
/// values: a subscriber reads the store through its own authorised path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvStoreChanged {
    /// The store's topic (the id the REST API uses).
    pub topic: String,
    /// Where the change came from.
    pub origin: KvChangeOrigin,
}

/// The agent-wide channel a store sends its change notices to.
#[derive(Debug, Clone)]
struct KvChangeSink {
    tx: tokio::sync::broadcast::Sender<KvStoreChanged>,
    topic: String,
}

/// Local, process-lifetime counters for one open store. Snapshots are not
/// atomic across fields and do not establish a causal per-request receipt.
#[derive(Default)]
struct StateSyncCounters {
    requests_sent: AtomicU64,
    request_seal_failed: AtomicU64,
    requests_received: AtomicU64,
    requests_answered: AtomicU64,
    retained_pages_served: AtomicU64,
    refused_store_full_serves: AtomicU64,
    incomplete_retained_images_pruned: AtomicU64,
    rejected_verify: AtomicU64,
    rejected_unauthorized_request: AtomicU64,
    rejected_unauthorized_control: AtomicU64,
    rejected_authorization_version: AtomicU64,
    rejected_cooldown: AtomicU64,
    rejected_no_retained: AtomicU64,
    rejected_other: AtomicU64,
    incoming_record_merges: AtomicU64,
    refused_store_full_merges: AtomicU64,
    digest_beacons_sent: AtomicU64,
    digest_beacon_divergences: AtomicU64,
    digest_beacon_wakes_deferred: AtomicU64,
    /// #1094: where change notices go; set once before the loops start.
    change_sink: std::sync::OnceLock<KvChangeSink>,
}

/// Cumulative state-sync activity for one currently open local store.
///
/// `#[non_exhaustive]`: this diagnostics surface gains fields as counters
/// are added (for example the #1970 `StoreFull` refusals); consumers read
/// the fields they know and tolerate new ones in the JSON.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct StateSyncSnapshot {
    pub requests_sent: u64,
    pub request_seal_failed: u64,
    pub requests_received: u64,
    pub requests_answered: u64,
    pub retained_pages_served: u64,
    /// Retained-image serve attempts refused with `StoreFull` because the
    /// holder's complete image is already past the retained-image limit
    /// (#1970): the reactive state response and the authoritative history
    /// publication both stop before publishing an unservable image.
    pub refused_store_full_serves: u64,
    /// Incomplete paged retained images discarded after the inflight TTL.
    pub incomplete_retained_images_pruned: u64,
    pub rejected_verify: u64,
    pub rejected_unauthorized_request: u64,
    pub rejected_unauthorized_control: u64,
    pub rejected_authorization_version: u64,
    pub rejected_cooldown: u64,
    pub rejected_no_retained: u64,
    pub rejected_other: u64,
    pub incoming_record_merges: u64,
    /// Incoming group merges (delta or retained image) refused with
    /// `StoreFull` because the merged image would grow past the
    /// retained-image limit (#1970). Complements
    /// `incoming_record_merges`: what arrived versus what the bound
    /// turned away.
    pub refused_store_full_merges: u64,
    /// Post-convergence digest beacons this replica published (#1117).
    pub digest_beacons_sent: u64,
    /// Peer digest beacons that disagreed with local state (#1117) — each
    /// one re-arms the bounded state-request tail.
    pub digest_beacon_divergences: u64,
    /// Divergent peer beacons whose wake the gate damped (#1601): pair
    /// suppression, the per-author rate cap, or the per-group wake budget
    /// deferred it. Added to `digest_beacon_divergences`, this is the
    /// store's total beacon-divergence pressure.
    pub digest_beacon_wakes_deferred: u64,
}

impl StateSyncCounters {
    /// Send a change notice if a sink is attached. A send with no
    /// subscriber is not an error: nobody is listening.
    fn note_change(&self, origin: KvChangeOrigin) {
        if let Some(sink) = self.change_sink.get() {
            let _ = sink.tx.send(KvStoreChanged {
                topic: sink.topic.clone(),
                origin,
            });
        }
    }

    /// One counted remote merge: the counter and the change notice.
    fn note_remote_merge(&self) {
        self.incoming_record_merges.fetch_add(1, Ordering::Relaxed);
        self.note_change(KvChangeOrigin::Remote);
    }

    /// #1970: an incoming group merge (delta or retained image) the
    /// retained-image bound refused with `StoreFull`. Counted only on the
    /// typed refusal, beside the receive path's existing warn.
    fn note_refused_store_full_merge(&self) {
        self.refused_store_full_merges
            .fetch_add(1, Ordering::Relaxed);
    }

    /// #1970: a retained-image serve attempt refused with `StoreFull`
    /// because this holder's complete image is already past the limit.
    fn note_refused_store_full_serve(&self) {
        self.refused_store_full_serves
            .fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> StateSyncSnapshot {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        StateSyncSnapshot {
            requests_sent: get(&self.requests_sent),
            request_seal_failed: get(&self.request_seal_failed),
            requests_received: get(&self.requests_received),
            requests_answered: get(&self.requests_answered),
            retained_pages_served: get(&self.retained_pages_served),
            refused_store_full_serves: get(&self.refused_store_full_serves),
            incomplete_retained_images_pruned: get(&self.incomplete_retained_images_pruned),
            rejected_verify: get(&self.rejected_verify),
            rejected_unauthorized_request: get(&self.rejected_unauthorized_request),
            rejected_unauthorized_control: get(&self.rejected_unauthorized_control),
            rejected_authorization_version: get(&self.rejected_authorization_version),
            rejected_cooldown: get(&self.rejected_cooldown),
            rejected_no_retained: get(&self.rejected_no_retained),
            rejected_other: get(&self.rejected_other),
            incoming_record_merges: get(&self.incoming_record_merges),
            refused_store_full_merges: get(&self.refused_store_full_merges),
            digest_beacons_sent: get(&self.digest_beacons_sent),
            digest_beacon_divergences: get(&self.digest_beacon_divergences),
            digest_beacon_wakes_deferred: get(&self.digest_beacon_wakes_deferred),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlOpenFailure {
    Verify,
    UnauthorizedRequest,
    UnauthorizedControl,
    AuthorizationVersion,
}

impl StateSyncCounters {
    fn record_control_failure(&self, reason: ControlOpenFailure) {
        let counter = match reason {
            ControlOpenFailure::Verify => &self.rejected_verify,
            ControlOpenFailure::UnauthorizedRequest => &self.rejected_unauthorized_request,
            ControlOpenFailure::UnauthorizedControl => &self.rejected_unauthorized_control,
            ControlOpenFailure::AuthorizationVersion => &self.rejected_authorization_version,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// Suffix appended to a store topic to form its state-sync side channel.
///
/// State requests travel on a separate topic so the main topic keeps its
/// existing `(PeerId, KvStoreDelta)` wire format — pre-#96 nodes simply
/// never subscribe to the side channel and are unaffected.
const STATE_SYNC_TOPIC_SUFFIX: &str = "/state-sync";

fn trace_group_signed_record(
    stage: &'static str,
    record_kind: &'static str,
    store_id: &KvStoreId,
    wire: &[u8],
) {
    if !tracing::enabled!(target: "x0x.kv.gss_trace", tracing::Level::DEBUG) {
        return;
    }
    let record_hash = blake3::hash(wire).to_hex();
    let signed_revision = decode_delta::<SignedKvMutation>(wire)
        .ok()
        .map(|(_, mutation)| mutation.epoch);
    tracing::debug!(
        target: "x0x.kv.gss_trace",
        stage,
        record_kind,
        store_id = %store_id,
        record_hash = %record_hash,
        ?signed_revision,
        "group-signed KV convergence trace"
    );
}

/// An async hook that refreshes the sync's
/// [`KvSecureContext`](crate::kv::encrypted::KvSecureContext) snapshot
/// before cryptographic or membership decisions.
///
/// Encrypted stores (#341 Phase B) bind to a context whose authoritative
/// state (group secret, epoch, active membership) lives in async daemon
/// state, while the trait itself is synchronous. The daemon supplies this
/// hook — typically [`crate::groups::GssKvSecureContext::refresh_hook`] —
/// and every encrypted publish/receive path awaits it first, so a rekey or
/// roster change takes effect on the very next record.
pub type SecureRefreshFn = std::sync::Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync,
>;

/// Shared with the daemon's authoritative GSS roster commits. A publisher
/// holds a read permit from before refresh through the pub/sub publish call;
/// the roster writer takes the exclusive permit through commit or rollback.
pub type GssPublicationGate = Arc<tokio::sync::RwLock<()>>;

#[cfg(test)]
type SealedBeforePublishTestHook =
    Arc<std::sync::Mutex<Option<(tokio::sync::oneshot::Sender<()>, Arc<tokio::sync::Notify>)>>>;

// A stalled pub/sub topic/admission lock has no whole-call deadline in the
// pinned gossip runtime. Bound the time a GSS publication can hold the shared
// roster gate; cancellation drops the publish future before releasing G.
const GSS_PUBLISH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

fn gss_deadline(guard_held: bool) -> Option<tokio::time::Instant> {
    guard_held.then(|| tokio::time::Instant::now() + GSS_PUBLISH_DEADLINE)
}

async fn within_gss_deadline<F: std::future::Future>(
    future: F,
    deadline: Option<tokio::time::Instant>,
) -> Option<F::Output> {
    match deadline {
        Some(deadline) => match tokio::time::timeout_at(deadline, future).await {
            Ok(output) => Some(output),
            Err(_) => {
                tracing::warn!(target: "x0x::kv", "GSS encrypted KV seal exceeded 30 seconds");
                None
            }
        },
        None => Some(future.await),
    }
}

async fn publish_with_gss_deadline(
    pubsub: &PubSubManager,
    topic: String,
    wire: bytes::Bytes,
    deadline: Option<tokio::time::Instant>,
) -> crate::error::NetworkResult<()> {
    let publish = pubsub.publish(topic, wire);
    if let Some(deadline) = deadline {
        tokio::time::timeout_at(deadline, publish)
            .await
            .map_err(|_| {
                crate::error::NetworkError::ConnectionFailed(
                    "GSS encrypted KV publish exceeded 30 seconds".to_string(),
                )
            })?
    } else {
        publish.await
    }
}

struct GroupHistorySeal<'a> {
    store: &'a Arc<RwLock<KvStore>>,
    treekem: Option<&'a SharedTreeKemKvProtector>,
    secure: Option<&'a SharedKvSecureContext>,
    refresh: Option<&'a SecureRefreshFn>,
    signing: &'a Arc<AuthorSigning>,
    encrypted: bool,
    local_peer_id: PeerId,
}

struct RetainedHistoryPublish<'a> {
    seal: GroupHistorySeal<'a>,
    gate: Option<&'a GssPublicationGate>,
    pubsub: &'a PubSubManager,
    topic: &'a str,
    counters: Option<&'a StateSyncCounters>,
    #[cfg(test)]
    test_state: Option<&'a std::sync::Mutex<RetainedPublishTestState>>,
}

/// Delays between state-request retries for a first-time joiner whose
/// store is still empty. Spread out so a slow mesh (peer discovery,
/// subscription propagation) still converges without flooding.
const STATE_REQUEST_RETRY_SECS: [u64; 8] = [1, 5, 15, 15, 15, 15, 15, 15];

/// One holder can answer before the owner or another complete holder is
/// discovered. Preserve the original four-request discovery window before
/// accepting any served marker or digest as convergence evidence.
const STATE_REQUEST_DISCOVERY_MIN_SLOTS: usize = 4;

/// First persistent-tail delay after the front-loaded schedule exhausts.
const STATE_REQUEST_TAIL_START_SECS: u64 = 30;

/// Ceiling for the persistent tail's exponential backoff. While a replica
/// is still empty it keeps requesting at most this often — the steady-state
/// cost is one ~50-byte side-topic message per store per 5 minutes.
const STATE_REQUEST_TAIL_CAP_SECS: u64 = 300;

/// The complete state-request delay schedule: the front-loaded burst, then
/// an infinite exponential tail (30s doubling to a 300s ceiling). The
/// 15-second retries nominally span the first 96 seconds. Their jittered waits are
/// clamped to the responder cooldown so a suppressed request gets another slot.
///
/// Infinite BY DESIGN (issue #238): the owner answers state requests only
/// reactively and never volunteers state to late subscribers, so a finite
/// schedule left a replica that rehydrated while the owner was offline
/// permanently un-synced (a "zombie subscription" — even the owner
/// returning did not revive it; only a full daemon restart did, by minting
/// a fresh schedule). Convergence — `StateServed` evidence matched against
/// local state, see [`bootstrap_converged`] — is the only legitimate stop
/// condition, and the requester loop owns that check.
#[cfg(test)]
fn state_request_delays() -> impl Iterator<Item = u64> {
    let tail = std::iter::successors(Some(STATE_REQUEST_TAIL_START_SECS), |d| {
        Some(d.saturating_mul(2).min(STATE_REQUEST_TAIL_CAP_SECS))
    });
    STATE_REQUEST_RETRY_SECS.into_iter().chain(tail)
}

/// Minimum spacing between full-state responses from ONE holder for ONE
/// store. Every empty replica's request would otherwise make every holder
/// republish its complete state — after a fleet restart N replicas × M
/// holders align on the same schedule and the amplification is N×M full
/// publications per cadence. One response per window per holder serves all
/// concurrently-bootstrapping replicas (the response is a broadcast on the
/// main topic); a request that lands inside the window is served by the
/// requester's next scheduled attempt.
const STATE_RESPONSE_COOLDOWN_SECS: u64 = 15;

/// A key-gap repair (#1266) sends one request and exactly one retry.
const KEY_GAP_REPAIR_ATTEMPTS: u8 = 2;

/// The retry waits out the holders' response cooldown, plus a margin.
const KEY_GAP_REPAIR_RETRY_AFTER: std::time::Duration =
    std::time::Duration::from_secs(STATE_RESPONSE_COOLDOWN_SECS + 1);

/// An incomplete retained image is re-requested once, then once more after
/// every holder's response cooldown. The second attempt covers a holder that
/// suppressed the first. Seal and publish failures use that same retry.
const RETAINED_IMAGE_REPAIR_ATTEMPTS: u8 = 2;

/// Same spacing as a key-gap repair: past `STATE_RESPONSE_COOLDOWN_SECS`.
const RETAINED_IMAGE_REPAIR_RETRY_AFTER: std::time::Duration = KEY_GAP_REPAIR_RETRY_AFTER;

/// Spacing between `StateDigestBeacon` publications (#1117, #2502). The
/// beacon piggybacks on the requester's existing liveness tick (no separate
/// timer).
const DIGEST_BEACON_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Idle back-off schedule (seconds) for digest beacons while the local
/// served digest is unchanged: plain `AccessPolicy::Signed` owner beacons
/// (#2502) and every sealed replica's beacons (#2522).
/// Stays inside the 150 s convergence gate (120 s + 5 s tick + slot 0).
const PLAIN_SIGNED_BEACON_BACKOFF_SECS: [u64; 3] = [30, 60, 120];

const MAX_RETAINED_GROUP_IMAGE_BYTES: usize = crate::kv::retained_paging::MAX_RETAINED_IMAGE_BYTES;

fn serialize_retained_group_image(store: &KvStore) -> Result<Vec<u8>> {
    // #1970: encoded in place, refused typed `StoreFull` above the hard limit.
    store.encode_retained_image()
}

fn assemble_retained_group_image(
    payload: &[u8],
    store_id: &KvStoreId,
    endorser: &AgentId,
    authorization: [u8; 32],
    pool: &Arc<std::sync::Mutex<RetainedPagePool>>,
) -> Result<Option<Vec<u8>>> {
    let Some(frame) = decode_page(payload)? else {
        return Ok(Some(payload.to_vec()));
    };
    let image_id = match &frame {
        RetainedPageV1::Manifest { image_id, .. } | RetainedPageV1::Page { image_id, .. } => {
            *image_id
        }
    };
    let binding = RetainedPageBinding {
        store_id: *store_id.as_bytes(),
        endorser: *endorser.as_bytes(),
        authorization,
        image_id,
    };
    pool.lock()
        .map_err(|_| KvError::Gossip("retained page pool lock poisoned".to_string()))?
        .push(binding, frame)
}

fn treekem_page_authorization(binding: [u8; 32], epoch: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"x0x.kv.treekem-retained-pages.v1");
    hasher.update(&binding);
    hasher.update(&epoch.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Pieces the listener needs to count a pruned retained image and ask for
/// the full state again. ADR 0047 already republishes full state on
/// `StateRequest`. This uses that recovery when the inflight TTL discards a
/// partial image. It is not a post-convergence digest beacon.
struct RetainedPruneRepair<'a> {
    pages: &'a Arc<std::sync::Mutex<RetainedPagePool>>,
    counters: &'a StateSyncCounters,
    repair_state: &'a std::sync::Mutex<RetainedImageRepair>,
    pubsub: &'a PubSubManager,
    state_sync_topic: &'a str,
    local_peer_id: PeerId,
    store_id: &'a KvStoreId,
    secure: Option<&'a SharedKvSecureContext>,
    treekem: Option<&'a SharedTreeKemKvProtector>,
    refresh: Option<&'a SecureRefreshFn>,
    gate: Option<&'a GssPublicationGate>,
    signing: Option<&'a Arc<AuthorSigning>>,
    encrypted: bool,
    parked_converged: &'a std::sync::atomic::AtomicBool,
    cancel: &'a tokio_util::sync::CancellationToken,
    #[cfg(test)]
    retry_override: &'a AtomicU64,
    #[cfg(test)]
    fail_publishes: &'a AtomicU64,
    #[cfg(test)]
    repair_started: &'a tokio::sync::Notify,
}

/// One bounded re-request left after the inflight TTL drops a partial image.
///
/// Shared by the listener and a direct reap. The dropped page itself is
/// already gone, so this is the only record that a holder may still owe us
/// the image.
#[derive(Debug, Default)]
struct RetainedImageRepair {
    /// Attempts still owed, including one that may be in flight.
    remaining: u8,
    /// Earliest time the next attempt may publish. `None` means immediately.
    not_before: Option<std::time::Instant>,
    /// A publish is in progress. A second reap must not send a duplicate.
    in_flight: bool,
}

impl RetainedImageRepair {
    fn note_drop(&mut self) {
        self.remaining = RETAINED_IMAGE_REPAIR_ATTEMPTS;
        if !self.in_flight {
            self.not_before = None;
        }
    }

    /// `true` when this caller owns the next publish.
    fn claim(&mut self) -> bool {
        if self.in_flight || self.remaining == 0 {
            return false;
        }
        if self
            .not_before
            .is_some_and(|at| std::time::Instant::now() < at)
        {
            return false;
        }
        self.in_flight = true;
        true
    }

    fn finish(&mut self, retry_after: std::time::Duration) {
        self.in_flight = false;
        self.remaining = self.remaining.saturating_sub(1);
        if self.remaining == 0 {
            self.not_before = None;
        } else {
            self.not_before = Some(std::time::Instant::now() + retry_after);
        }
    }

    fn release(&mut self) {
        self.in_flight = false;
    }

    fn clear(&mut self) {
        self.remaining = 0;
        self.not_before = None;
    }

    fn retry_deadline(&self) -> Option<std::time::Instant> {
        if self.remaining == 0 || self.in_flight {
            None
        } else {
            self.not_before
        }
    }
}

fn lock_retained_repair(
    state: &std::sync::Mutex<RetainedImageRepair>,
) -> std::sync::MutexGuard<'_, RetainedImageRepair> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

enum RetainedRepairPoll {
    Continue,
    Cancelled,
}

enum RepairAttempt {
    Published,
    SealFailed,
    PublishFailed(String),
}

/// Count incomplete retained images the inflight TTL dropped, and publish
/// one owed `StateRequest` when its attempt is due.
///
/// The dropped count is cleared by the pool, so the pending repair is what
/// survives a holder that suppresses the request and a seal or publish that
/// fails. Two attempts, the second after the holder cooldown. `Cancelled`
/// means the sync token fired during the gate, seal, or publish wait.
async fn reap_pruned_retained_images(repair: &RetainedPruneRepair<'_>) -> RetainedRepairPoll {
    let dropped = {
        let Ok(mut pool) = repair.pages.lock() else {
            return RetainedRepairPoll::Continue;
        };
        pool.take_pruned_incomplete()
    };
    if dropped > 0 {
        repair
            .counters
            .incomplete_retained_images_pruned
            .fetch_add(dropped, Ordering::Relaxed);
        if repair
            .parked_converged
            .load(std::sync::atomic::Ordering::Acquire)
        {
            tracing::debug!(
                store_id = %repair.store_id,
                dropped,
                "pruned incomplete retained image on parked store; skipping re-request (beacons own repair)"
            );
            lock_retained_repair(repair.repair_state).clear();
            return RetainedRepairPoll::Continue;
        }
        tracing::warn!(
            store_id = %repair.store_id,
            dropped,
            "pruned incomplete retained image after the inflight TTL; re-requesting full state"
        );
        lock_retained_repair(repair.repair_state).note_drop();
    }
    if repair
        .parked_converged
        .load(std::sync::atomic::Ordering::Acquire)
    {
        lock_retained_repair(repair.repair_state).clear();
        return RetainedRepairPoll::Continue;
    }
    if repair.cancel.is_cancelled() {
        return RetainedRepairPoll::Cancelled;
    }
    if !lock_retained_repair(repair.repair_state).claim() {
        return RetainedRepairPoll::Continue;
    }
    let attempt = publish_retained_image_repair(repair);
    tokio::pin!(attempt);
    // Cancel drops the gate wait and a TreeKEM seal that is still acquiring
    // its group locks. After `encrypt_message` advances the send ratchet,
    // `TreeKemGroupStoreProtector::seal_record` keeps those locks until the
    // snapshot write or its rollback finishes, even if this select drops.
    tokio::select! {
        biased;
        () = repair.cancel.cancelled() => {
            lock_retained_repair(repair.repair_state).release();
            RetainedRepairPoll::Cancelled
        }
        result = &mut attempt => {
            match &result {
                RepairAttempt::Published => {
                    repair.counters.requests_sent.fetch_add(1, Ordering::Relaxed);
                }
                RepairAttempt::SealFailed => {
                    repair
                        .counters
                        .request_seal_failed
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        store_id = %repair.store_id,
                        "retained-image re-request could not be sealed"
                    );
                }
                RepairAttempt::PublishFailed(error) => {
                    tracing::warn!(
                        store_id = %repair.store_id,
                        %error,
                        "retained-image re-request publish failed"
                    );
                }
            }
            lock_retained_repair(repair.repair_state).finish(retained_repair_retry_after(repair));
            RetainedRepairPoll::Continue
        }
    }
}

fn retained_repair_retry_after(repair: &RetainedPruneRepair<'_>) -> std::time::Duration {
    #[cfg(test)]
    {
        let millis = repair.retry_override.load(Ordering::Relaxed);
        if millis > 0 {
            return std::time::Duration::from_millis(millis);
        }
    }
    #[cfg(not(test))]
    let _ = repair;
    RETAINED_IMAGE_REPAIR_RETRY_AFTER
}

/// Sleep long enough for `deadline` to pass without spinning when it is due.
fn wake_after(deadline: std::time::Instant) -> std::time::Duration {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        std::time::Duration::from_millis(1)
    } else {
        remaining
    }
}

/// Gate acquire, seal, and publish for one retained-image re-request.
///
/// The caller selects this future against cancellation. Dropping it aborts
/// `gate.read()`, which otherwise cannot be cancelled.
async fn publish_retained_image_repair(repair: &RetainedPruneRepair<'_>) -> RepairAttempt {
    #[cfg(test)]
    repair.repair_started.notify_one();
    #[cfg(test)]
    if repair
        .fail_publishes
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_sub(1)
        })
        .is_ok()
    {
        return RepairAttempt::PublishFailed("test publish failure".to_string());
    }
    let request = KvSyncMessage::StateRequest {
        requester: repair.local_peer_id,
    };
    let _publication_guard = if repair.encrypted {
        match repair.gate {
            Some(gate) => Some(gate.read().await),
            None => None,
        }
    } else {
        None
    };
    let publication_deadline = gss_deadline(_publication_guard.is_some());
    let serialized = if let (Some(protector), Some(signing)) = (repair.treekem, repair.signing) {
        KvStoreSync::seal_treekem_control(
            protector,
            signing,
            repair.store_id,
            repair.local_peer_id,
            &request,
        )
        .await
    } else if let (Some(ctx), Some(signing)) = (repair.secure, repair.signing) {
        if repair.encrypted {
            within_gss_deadline(
                KvStoreSync::seal_control_message(
                    ctx,
                    repair.refresh,
                    signing,
                    repair.store_id,
                    repair.local_peer_id,
                    &request,
                ),
                publication_deadline,
            )
            .await
            .flatten()
        } else {
            KvStoreSync::sign_public_control_message(
                ctx,
                repair.refresh,
                signing,
                repair.store_id,
                repair.local_peer_id,
                &request,
            )
            .await
        }
    } else {
        bincode::serialize(&request).ok()
    };
    let Some(serialized) = serialized else {
        return RepairAttempt::SealFailed;
    };
    let wire = bytes::Bytes::from(serialized);
    if repair.secure.is_some() && repair.treekem.is_none() && !repair.encrypted {
        trace_group_signed_record(
            "state_request_publish_attempted",
            "control",
            repair.store_id,
            &wire,
        );
    }
    let result = publish_with_gss_deadline(
        repair.pubsub,
        repair.state_sync_topic.to_string(),
        wire.clone(),
        publication_deadline,
    )
    .await;
    if repair.secure.is_some() && repair.treekem.is_none() && !repair.encrypted {
        trace_group_signed_record(
            if result.is_ok() {
                "state_request_publish_api_ok"
            } else {
                "state_request_publish_failed"
            },
            "control",
            repair.store_id,
            &wire,
        );
    }
    match result {
        Ok(()) => RepairAttempt::Published,
        Err(error) => RepairAttempt::PublishFailed(error.to_string()),
    }
}

/// Random pre-serve hold-off ceiling (microseconds) so one holder answers a
/// `StateRequest` and peer holders cancel on its `StateServedV2`.
const STATE_SERVE_HOLDOFF_MAX_MICROS: u64 = 2_000_000;

fn state_serve_holdoff() -> std::time::Duration {
    let micros = (rand::random::<f64>() * STATE_SERVE_HOLDOFF_MAX_MICROS as f64) as u64;
    std::time::Duration::from_micros(micros.min(STATE_SERVE_HOLDOFF_MAX_MICROS))
}

/// Sleep duration for a scheduled delay with ±20% jitter, so a fleet of
/// replicas restarted together does not phase-lock its request (and thus
/// full-state response) schedule. Mirrors the reconnect-backoff jitter in
/// `lib.rs`.
fn jittered_secs(secs: u64) -> std::time::Duration {
    let factor = 0.8 + rand::random::<f64>() * 0.4;
    std::time::Duration::from_secs_f64(secs as f64 * factor)
}

fn state_request_wait(attempt: usize) -> std::time::Duration {
    let wait = jittered_secs(state_request_delay_at(attempt));
    if attempt >= 2 {
        wait.max(std::time::Duration::from_secs(STATE_RESPONSE_COOLDOWN_SECS))
    } else {
        wait
    }
}

/// Message exchanged on the state-sync side topic.
///
/// Wire compatibility: `StateRequest` keeps its variant index and shape, so
/// v0.30.1 peers decode it unchanged. Older peers receiving the newer
/// `OwnerAnnounce` variant fail to deserialize it and skip the message
/// (their receive loop tolerates undecodable payloads), so the addition is
/// purely additive.
#[derive(Debug, Serialize, Deserialize)]
#[non_exhaustive]
enum KvSyncMessage {
    /// A peer with no local state for the store asks holders to republish
    /// their full state (as a regular delta) on the main topic.
    StateRequest { requester: PeerId },
    /// The store owner's self-attestation of the store's authoritative
    /// metadata, published in response to a `StateRequest`.
    ///
    /// Trust model: the pub/sub layer verifies the ML-DSA-65 signature of
    /// every delivered v2 message and exposes the verified sender `AgentId`.
    /// The verified sender must equal the claimed `owner` — an owner can only
    /// attest to its own stores, and no third party can assign ownership.
    ///
    /// **Ownership is never established from this message.** A receiver's
    /// owner is anchored only at construction (see `KvStore::new_replica`).
    /// The announce can solely refresh policy (when the owner matches AND
    /// `policy_version` is strictly newer, blocking a replayed stale announce
    /// from downgrading policy) or record a conflict.
    OwnerAnnounce {
        /// The owning agent (must equal the verified message sender).
        owner: AgentId,
        /// The store's access policy as set by the owner.
        policy: AccessPolicy,
        /// Monotonic freshness counter — a refresh applies only when this is
        /// strictly greater than the receiver's current `policy_version`.
        policy_version: u64,
    },
    /// A holder's declaration that it has answered a `StateRequest`: its
    /// full state either was republished on the main topic (possibly
    /// earlier, within the response cooldown) or there is nothing to serve.
    /// Requesters match this against their OWN state to decide whether the
    /// bootstrap tail may stop — mere non-emptiness is not convergence
    /// evidence (a single incremental delta must not silence recovery).
    ///
    /// Wire compatibility: additive variant, same precedent as
    /// `OwnerAnnounce` — v0.33.0 peers fail to deserialize it and skip the
    /// message. Against a fleet of only-older responders no markers arrive
    /// and the requester keeps its capped-cadence tail (bounded chatter,
    /// never a zombie).
    StateServed {
        /// The declaring holder (receivers skip their own echo).
        responder: PeerId,
        /// True when the holder's store is empty. Only the OWNER ever
        /// declares emptiness (an empty non-owner replica stays silent) —
        /// otherwise two empty bootstrapping replicas would convince each
        /// other the store is legitimately empty and re-create the zombie.
        empty: bool,
        /// The holder's owner-signed checkpoint high-water mark, when it
        /// holds one. A requester whose own mark has reached this value has
        /// provably absorbed at least this much owner history — the exact
        /// convergence gate for checkpoint-bearing stores.
        checkpoint_seq: Option<u64>,
    },
    /// A holder's digest-committed declaration that it has answered a
    /// `StateRequest` (issue #240): `digest` commits to the FULL served
    /// entry set (see `served_content_digest`), so a requester can verify
    /// "served us, completely" against its OWN state instead of trusting
    /// that the full delta and the marker both arrived (the v1 cross-topic
    /// loss window). A requester stops only when its local digest matches a
    /// declared digest — a lost full delta leaves the local digest
    /// different, so it keeps asking.
    ///
    /// Empty holders (owner or not) declare the digest of the empty set,
    /// which any empty requester can compute locally — authoritative
    /// emptiness without an owner, terminating the genuinely-empty chatter
    /// tail (v1 behavior for old peers is unchanged: only the OWNER declares
    /// emptiness there). Because the digest is self-verifying, an empty
    /// declaration needs no full-delta broadcast to witness.
    ///
    /// Wire compatibility: additive variant, same precedent as
    /// `OwnerAnnounce`/`StateServed` — older peers fail to deserialize it
    /// and skip the message; new peers treat v1 markers as weaker evidence
    /// when no v2 digest has been seen. The marker rides along with the
    /// full-state broadcast (never separately) when there is state to serve.
    StateServedV2 {
        /// The declaring holder (receivers skip their own echo).
        responder: PeerId,
        /// Canonical BLAKE3 digest over the served entry set.
        digest: [u8; 32],
        /// Number of entries in the served set — a cheap shape check for the
        /// verified full-replace adopt path (and useful in logs).
        entry_count: u32,
    },
    /// Periodic digest declaration (#1117, #2502) piggybacked on the
    /// requester's existing liveness tick.
    ///
    /// Published on sealed stores (encrypted or TreeKEM, by every converged
    /// replica, sign-then-encrypt sealed) and on plain `AccessPolicy::Signed`
    /// stores (by the anchored owner only, authenticated via the PubSub V2
    /// envelope). Never published on `GroupSigned`, `AppendOnly`,
    /// `Allowlisted`, or unanchored stores. Wake-only: receivers whose served
    /// digest differs re-enter the bounded `StateRequest` tail damped by
    /// `BeaconWakeGate`.
    ///
    /// Wire compatibility: v0.62/v0.63 peers decode this variant cleanly on
    /// plain stores and drop it into `rejected_unauthorized_control` without
    /// logging.
    StateDigestBeacon {
        /// Canonical BLAKE3 digest over the declaring replica's full entry
        /// set (same computation as `StateServedV2`).
        digest: [u8; 32],
        /// Number of entries in the declaring replica's set.
        entry_count: u32,
        /// The declaring replica's [`KvStore::orset_digest`] (#2110).
        ///
        /// Wire compatibility: it is the last field of the last item in the
        /// payload. An older receiver decodes with `bincode::deserialize`,
        /// which allows trailing bytes, so it reads the two fields above and
        /// ignores this one. An older sender's beacon ends before it;
        /// bincode then fails at EOF and `de_tolerant` gives `None`.
        #[serde(default, deserialize_with = "crate::kv::store::de_tolerant")]
        orset_digest: Option<[u8; 32]>,
    },
}

/// #1604: main-era wire bytes of every `KvSyncMessage` variant still match.
#[cfg(test)]
#[test]
fn kv_sync_message_wire_matches_main() {
    crate::wire_golden_tests::check::<KvSyncMessage>(
        "KvSyncMessage",
        &[(
            crate::wire_golden_tests::Codec::Bincode,
            crate::wire_golden_tests::Mode::RoundTrip,
        )],
        &[
            "StateRequest",
            "OwnerAnnounce",
            "StateServed",
            "StateServedV2",
            "StateDigestBeacon",
        ],
    );
}

#[cfg(test)]
#[path = "beacon_orset_digest_tests.rs"]
mod beacon_orset_digest_tests;

/// One responder's latest v2 digest declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ServedState {
    /// The declared content digest.
    digest: [u8; 32],
    /// The declared number of entries.
    entry_count: u32,
}

/// Aggregated `StateServed`/`StateServedV2` evidence observed by one
/// replica's responder loop, consumed by its bootstrap requester to decide
/// convergence.
#[derive(Debug, Default, Clone)]
struct ServedEvidence {
    /// Signed-public markers belong to exactly one authorization snapshot.
    authorization: Option<PublicAuthorizationVersion>,
    /// A holder declared non-empty state.
    saw_nonempty: bool,
    /// The OWNER declared the store legitimately empty.
    saw_owner_empty: bool,
    /// Highest checkpoint sequence any holder declared.
    max_checkpoint_seq: u64,
    /// Latest digest declaration per responder (bounded by mesh size — a
    /// responder's newer declaration REPLACES its older one, so a replayed
    /// stale serve can never roll a verified full-replace adopt backwards).
    digests: std::collections::HashMap<PeerId, ServedState>,
}

fn reset_public_served_evidence(
    evidence: &Arc<std::sync::Mutex<ServedEvidence>>,
    authorization: Option<PublicAuthorizationVersion>,
) {
    *evidence
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = ServedEvidence {
        authorization,
        ..ServedEvidence::default()
    };
}

/// Returns `None` when the context became invalid, otherwise whether a new
/// authorization generation needs a fresh fast request schedule.
fn observe_public_authorization_change(
    changes: &mut tokio::sync::watch::Receiver<PublicAuthorizationVersion>,
    version: &mut Option<PublicAuthorizationVersion>,
    evidence: &Arc<std::sync::Mutex<ServedEvidence>>,
) -> Option<bool> {
    let next = *changes.borrow_and_update();
    if Some(next) == *version {
        return Some(false);
    }
    if !next.valid {
        return None;
    }
    *version = Some(next);
    reset_public_served_evidence(evidence, *version);
    Some(true)
}

fn served_evidence_for_authorization<'a>(
    evidence: &'a Arc<std::sync::Mutex<ServedEvidence>>,
    current: Option<&tokio::sync::watch::Receiver<PublicAuthorizationVersion>>,
    verified: Option<PublicAuthorizationVersion>,
) -> Option<std::sync::MutexGuard<'a, ServedEvidence>> {
    if verified.is_some_and(|version| current.is_none_or(|changes| *changes.borrow() != version)) {
        return None;
    }
    let guard = evidence
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    (guard.authorization == verified).then_some(guard)
}

fn state_request_delay_at(attempt: usize) -> u64 {
    if let Some(delay) = STATE_REQUEST_RETRY_SECS.get(attempt) {
        *delay
    } else {
        match attempt - STATE_REQUEST_RETRY_SECS.len() {
            0 => STATE_REQUEST_TAIL_START_SECS,
            1 => 60,
            2 => 120,
            3 => 240,
            _ => STATE_REQUEST_TAIL_CAP_SECS,
        }
    }
}

/// Publishes one `StateDigestBeacon` for the parked requester (#1117, #2502).
/// The scheduler owns cadence; the hook owns framing and publication so
/// scheduler unit tests can observe calls without wire I/O.
type DigestBeaconHook = std::sync::Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync,
>;

#[derive(Default)]
struct DigestBeaconBackoff {
    last_sent_at: Option<tokio::time::Instant>,
    last_sent_digest: Option<[u8; 32]>,
    cached_digest: Option<(u64, [u8; 32])>,
    step: usize,
}

/// Digest-beacon state for the requester (#1117, #2502). Piggybacks on the
/// requester's existing liveness tick (no timer of its own). Either `hook`
/// (emitter, e.g. sealed replica or plain `Signed` owner) or `divergence`
/// (watcher, e.g. sealed replica or plain `Signed` non-owner) may be omitted.
struct DigestBeaconPlan {
    hook: Option<DigestBeaconHook>,
    divergence: Option<tokio::sync::watch::Receiver<u64>>,
    next_at: Option<tokio::time::Instant>,
    armed: bool,
    idle_backoff: Option<DigestBeaconBackoff>,
}

/// Damps beacon-divergence wakes per VERIFIED author (#1117). One wake per
/// distinct (declared digest, local digest) pair per repeat window: a
/// difference the repair cannot close — pruning off under `Allowlisted`,
/// or a checkpointed store where the prune-adopt never runs — recurs with
/// both digests fixed, so it costs at most one bounded tail per window.
/// Keyed by the sealed author, never a wire claim, so rotating identities
/// buys nothing. A suppressed pair RE-earns its wake after the window: a
/// repair can fail (the sole holder went offline, or two stale replicas
/// parked on each other's matching digests and the ahead replica's
/// unchanged beacon returns later), and the #238 rule applies — infinite
/// patience at capped cadence, never permanent suppression. A per-author
/// rate cap covers beacons that merely cross an in-flight delta under
/// write load; a wake it defers is not consumed. Both maps are capped;
/// at the cap they are cleared and re-learned — memory stays bounded
/// even under a beacon flood.
///
/// A per-GROUP budget (#1601) bounds the aggregate across authors. The
/// gate lives inside one store's responder loop, so the budget caps that
/// store's granted wakes per rate-cap window however many sealed members
/// churn: per-author damping alone let K churning authors (every local
/// write mints a fresh declared digest, so pair suppression never
/// applied) wake a parked replica about K times per window — about
/// K × M tails across M parked replicas. A granted wake only re-arms ONE
/// bounded request tail whose next verified serve repairs every
/// divergence, so distinct authors' wakes inside one window are largely
/// redundant; budget excess defers exactly like the per-author cap (not
/// consumed, re-earned next window) and the #238 patience rule still
/// holds. The wake log below is bounded by the budget itself, so the map
/// cap never needs to clear it.
#[derive(Default)]
struct BeaconWakeGate {
    woken_for: std::collections::HashMap<AgentId, ([u8; 32], [u8; 32], tokio::time::Instant)>,
    last_wake: std::collections::HashMap<AgentId, tokio::time::Instant>,
    /// Granted-wake instants still inside the rate-cap window, oldest
    /// first. Never longer than [`BEACON_WAKE_GROUP_BUDGET`].
    group_wakes: std::collections::VecDeque<tokio::time::Instant>,
}

/// How long one (author, declared, local) divergence stays suppressed.
const BEACON_WAKE_REPEAT_AFTER: std::time::Duration =
    std::time::Duration::from_secs(STATE_REQUEST_TAIL_CAP_SECS);

/// Map ceiling before the gate re-learns from scratch.
const BEACON_WAKE_GATE_CAP: usize = 1024;

/// Most wakes one gate (one open store, one parked replica) grants per
/// rate-cap interval across ALL authors (#1601). One granted wake re-arms
/// one bounded tail, so four re-arms per 16 s — regardless of group size
/// or churn — keeps post-divergence repair latency small while capping
/// the aggregate wake cost at a per-store constant.
const BEACON_WAKE_GROUP_BUDGET: usize = 4;

impl BeaconWakeGate {
    /// Whether [`Self::should_wake`] would grant this wake now. It changes
    /// nothing.
    fn would_wake(&self, author: AgentId, declared: [u8; 32], local: [u8; 32]) -> bool {
        let now = tokio::time::Instant::now();
        if let Some((prior_declared, prior_local, at)) = self.woken_for.get(&author) {
            if (*prior_declared, *prior_local) == (declared, local)
                && now < *at + BEACON_WAKE_REPEAT_AFTER
            {
                return false;
            }
        }
        if self
            .last_wake
            .get(&author)
            .is_some_and(|at| now < *at + KEY_GAP_REPAIR_RETRY_AFTER)
        {
            return false;
        }
        // Per-group budget (#1601): a sliding rate-cap window across
        // authors. A full budget defers the wake without consuming
        // anything, exactly like the per-author cap above — the same beacon
        // re-earns its wake next window.
        let live = self
            .group_wakes
            .iter()
            .filter(|at| now < **at + KEY_GAP_REPAIR_RETRY_AFTER)
            .count();
        live < BEACON_WAKE_GROUP_BUDGET
    }

    fn should_wake(&mut self, author: AgentId, declared: [u8; 32], local: [u8; 32]) -> bool {
        if !self.would_wake(author, declared, local) {
            return false;
        }
        let now = tokio::time::Instant::now();
        while self
            .group_wakes
            .front()
            .is_some_and(|at| now >= *at + KEY_GAP_REPAIR_RETRY_AFTER)
        {
            self.group_wakes.pop_front();
        }
        if self.woken_for.len() >= BEACON_WAKE_GATE_CAP
            || self.last_wake.len() >= BEACON_WAKE_GATE_CAP
        {
            self.woken_for.clear();
            self.last_wake.clear();
        }
        self.woken_for.insert(author, (declared, local, now));
        self.last_wake.insert(author, now);
        self.group_wakes.push_back(now);
        true
    }
}

/// What a verified peer beacon asks of this replica.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BeaconWake {
    /// The content digests match: nothing to repair.
    InStep,
    /// The digests differ, but this replica refused the author's image
    /// merge at the image limit and its retry window is open (#1970).
    Deferred,
    /// The digests differ: offer the wake to the beacon wake gate.
    Wake,
    /// The digests differ inside the image back-off, and the beacon's
    /// OR-Set digest equals the local one: wake only if the author's one
    /// skip for this window is unused.
    SkipBackoff,
}

/// The receiver rule for a peer beacon. A difference waits for the image
/// back-off, except that a beacon whose OR-Set digest equals the local one
/// may skip it once per window (#2110). The digest is the sender's claim
/// and equal OR-Sets do not mean the merge fits, since values count in the
/// measure; the merge is still measured, so this never admits anything.
/// `local_orset` runs only inside the back-off with a declared digest.
fn beacon_wake(
    local_digest: [u8; 32],
    digest: [u8; 32],
    retry_due: bool,
    orset_digest: Option<[u8; 32]>,
    local_orset: impl FnOnce() -> Option<[u8; 32]>,
) -> BeaconWake {
    if local_digest == digest {
        BeaconWake::InStep
    } else if retry_due {
        BeaconWake::Wake
    } else if orset_digest.is_some_and(|theirs| local_orset() == Some(theirs)) {
        BeaconWake::SkipBackoff
    } else {
        BeaconWake::Deferred
    }
}

/// Count one verified divergent beacon and, when the gate grants it, wake
/// the parked requester (#1601).
///
/// A granted wake increments `digest_beacon_divergences` and bumps
/// `divergence`, which is the only signal that re-arms the bounded
/// `StateRequest` tail. A damped wake — pair suppression, the per-author
/// cap, or the per-group budget — increments `digest_beacon_wakes_deferred`
/// and leaves the requester parked. Both counters are what
/// [`StateSyncCounters::snapshot`] reports on `/diagnostics/state-sync`.
fn record_divergent_beacon(
    gate: &mut BeaconWakeGate,
    counters: &StateSyncCounters,
    divergence: Option<&tokio::sync::watch::Sender<u64>>,
    author: AgentId,
    declared: [u8; 32],
    local: [u8; 32],
) -> bool {
    if gate.should_wake(author, declared, local) {
        counters
            .digest_beacon_divergences
            .fetch_add(1, Ordering::Relaxed);
        if let Some(divergence) = divergence {
            divergence.send_if_modified(|epoch| {
                *epoch += 1;
                true
            });
        }
        true
    } else {
        counters
            .digest_beacon_wakes_deferred
            .fetch_add(1, Ordering::Relaxed);
        false
    }
}

/// Owns the request cadence shared by production and socket-free tests.
/// Returning `true` grants one publication slot; `false` ends the task.
struct RequestSlotScheduler {
    changes: Option<tokio::sync::watch::Receiver<PublicAuthorizationVersion>>,
    membership_changes: Option<tokio::sync::watch::Receiver<u64>>,
    reader: Option<(SharedKvSecureContext, AgentId)>,
    waiting_for_membership: bool,
    version: Option<PublicAuthorizationVersion>,
    attempt: usize,
    published_requests: usize,
    converged: bool,
    initialized: bool,
    refresh_tick: tokio::time::Interval,
    digest_beacon: Option<DigestBeaconPlan>,
    parked_converged: Option<Arc<std::sync::atomic::AtomicBool>>,
    initial_sync_tx: Option<Arc<tokio::sync::watch::Sender<bool>>>,
}

struct RequestSlotContext<'a> {
    cancel: &'a tokio_util::sync::CancellationToken,
    bootstrap_cancel: &'a tokio_util::sync::CancellationToken,
    stopped: &'a std::sync::atomic::AtomicBool,
    refresh: Option<&'a SecureRefreshFn>,
    evidence: &'a Arc<std::sync::Mutex<ServedEvidence>>,
    store: &'a std::sync::Weak<RwLock<KvStore>>,
    bootstrap_active: &'a std::sync::atomic::AtomicBool,
}

impl RequestSlotScheduler {
    fn new(changes: Option<tokio::sync::watch::Receiver<PublicAuthorizationVersion>>) -> Self {
        let version = changes.as_ref().map(|changes| *changes.borrow());
        let mut refresh_tick = tokio::time::interval(std::time::Duration::from_secs(5));
        refresh_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        Self {
            changes,
            membership_changes: None,
            reader: None,
            waiting_for_membership: false,
            version,
            attempt: 0,
            published_requests: 0,
            converged: false,
            initialized: false,
            refresh_tick,
            digest_beacon: None,
            parked_converged: None,
            initial_sync_tx: None,
        }
    }

    fn with_parked_converged(mut self, parked: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.parked_converged = Some(parked);
        self
    }

    fn with_initial_sync(mut self, tx: Arc<tokio::sync::watch::Sender<bool>>) -> Self {
        self.initial_sync_tx = Some(tx);
        self
    }

    fn with_encrypted_reader(mut self, ctx: SharedKvSecureContext, reader: AgentId) -> Self {
        self.membership_changes = ctx.encrypted_authorization_changes();
        self.reader = Some((ctx, reader));
        self
    }

    /// Attach a digest-beacon plan (#1117, #2502). A scheduler with a beacon
    /// plan parks after convergence instead of exiting so it can emit digests
    /// (when `hook` is `Some`) and/or wake on divergence (when `divergence` is
    /// `Some`).
    fn with_digest_beacon(
        mut self,
        hook: Option<DigestBeaconHook>,
        divergence: Option<tokio::sync::watch::Receiver<u64>>,
    ) -> Self {
        self.digest_beacon = Some(DigestBeaconPlan {
            hook,
            divergence,
            next_at: None,
            armed: false,
            idle_backoff: None,
        });
        self
    }

    /// Enable 30 s -> 60 s -> 120 s idle back-off on unchanged local digest
    /// (plain `AccessPolicy::Signed` owner beacons, #2502; sealed replica
    /// beacons, #2522). A local digest change brings the next beacon back
    /// to at most `DIGEST_BEACON_INTERVAL` after the last one sent.
    fn with_digest_beacon_idle_backoff(mut self) -> Self {
        if let Some(plan) = self.digest_beacon.as_mut() {
            plan.idle_backoff = Some(DigestBeaconBackoff::default());
        }
        self
    }

    /// Start directly in the parked state with beacons armed (used by a
    /// non-empty plain `Signed` owner that needs zero startup `StateRequest`s).
    fn start_parked(mut self) -> Self {
        self.converged = true;
        if let Some(plan) = self.digest_beacon.as_mut() {
            plan.armed = true;
            plan.next_at = None;
        }
        self
    }

    fn has_beacon_hook(&self) -> bool {
        self.digest_beacon
            .as_ref()
            .is_some_and(|plan| plan.hook.is_some())
    }

    async fn take_digest_beacon_if_due(
        &mut self,
        store: &std::sync::Weak<RwLock<KvStore>>,
    ) -> Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>> {
        let plan = self.digest_beacon.as_mut()?;
        if !plan.armed || plan.hook.is_none() {
            return None;
        }
        let now = tokio::time::Instant::now();
        if let Some(backoff) = plan.idle_backoff.as_mut() {
            let needs_check = plan.next_at.is_none_or(|at| now >= at) || backoff.step > 0;
            if !needs_check {
                return None;
            }
            let strong = store.upgrade()?;
            let current_digest = {
                let s = strong.read().await;
                let ver = saorsa_gossip_crdt_sync::DeltaCrdt::version(&*s);
                match backoff.cached_digest {
                    Some((cached_ver, digest)) if cached_ver == ver => digest,
                    _ => {
                        let digest = s.served_digest();
                        backoff.cached_digest = Some((ver, digest));
                        digest
                    }
                }
            };
            let digest_changed = backoff
                .last_sent_digest
                .is_some_and(|prev| prev != current_digest);
            if digest_changed && backoff.step > 0 {
                backoff.step = 0;
                if let Some(last_sent) = backoff.last_sent_at {
                    plan.next_at = Some(last_sent + DIGEST_BEACON_INTERVAL);
                }
            }
            if plan.next_at.is_some_and(|at| now < at) {
                return None;
            }
            let next_interval = match backoff.last_sent_digest {
                Some(prev) if prev == current_digest => {
                    backoff.step =
                        (backoff.step + 1).min(PLAIN_SIGNED_BEACON_BACKOFF_SECS.len() - 1);
                    std::time::Duration::from_secs(PLAIN_SIGNED_BEACON_BACKOFF_SECS[backoff.step])
                }
                _ => {
                    backoff.last_sent_digest = Some(current_digest);
                    backoff.step = 0;
                    std::time::Duration::from_secs(PLAIN_SIGNED_BEACON_BACKOFF_SECS[0])
                }
            };
            backoff.last_sent_at = Some(now);
            plan.next_at = Some(now + next_interval);
            let hook = plan.hook.as_ref()?;
            return Some(hook());
        }
        if plan.next_at.is_some_and(|at| now < at) {
            return None;
        }
        plan.next_at = Some(now + DIGEST_BEACON_INTERVAL);
        let hook = plan.hook.as_ref()?;
        Some(hook())
    }

    fn digest_beacon_declares_while_tailing(&self) -> bool {
        self.digest_beacon
            .as_ref()
            .is_some_and(|plan| plan.hook.is_some() && plan.armed)
    }

    fn request_unavailable(&mut self) {
        self.waiting_for_membership = true;
        self.published_requests = 0;
        // A denied slot is not a broadcast. Continue checking membership at
        // the bounded front cadence instead of drifting into the 300s tail.
        self.attempt = self.attempt.min(2);
    }

    fn request_published(&mut self) {
        self.published_requests = self.published_requests.saturating_add(1);
    }

    fn observe_change(&mut self, evidence: &Arc<std::sync::Mutex<ServedEvidence>>) -> Option<bool> {
        let changed = observe_public_authorization_change(
            self.changes.as_mut()?,
            &mut self.version,
            evidence,
        )?;
        if changed {
            self.attempt = 0;
            self.published_requests = 0;
            self.converged = false;
        }
        Some(changed)
    }

    async fn next_slot(&mut self, context: RequestSlotContext<'_>) -> bool {
        let RequestSlotContext {
            cancel,
            bootstrap_cancel,
            stopped,
            refresh,
            evidence,
            store,
            bootstrap_active,
        } = context;
        if !self.initialized && self.version.is_some() {
            reset_public_served_evidence(evidence, self.version);
        }
        self.initialized = true;
        'schedule: loop {
            if stopped.load(std::sync::atomic::Ordering::Relaxed) {
                return false;
            }
            if self.converged {
                loop {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return false,
                        () = bootstrap_cancel.cancelled() => return false,
                        changed = async {
                            match self.changes.as_mut() {
                                Some(changes) => changes.changed().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            if changed.is_err() { return false; }
                            match self.observe_change(evidence) {
                                Some(true) => {
                                    if let Some(parked) = self.parked_converged.as_ref() {
                                        parked.store(false, std::sync::atomic::Ordering::Release);
                                    }
                                    continue 'schedule;
                                }
                                Some(false) => {},
                                None => return false,
                            }
                        },
                        changed = async {
                            match self
                                .digest_beacon
                                .as_mut()
                                .and_then(|plan| plan.divergence.as_mut())
                            {
                                Some(divergence) => divergence.changed().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            if changed.is_err() { return false; }
                            // An authorized peer's beacon disagreed with local
                            // state (#1117, #2502). Re-run the bounded discovery
                            // tail and reset served evidence so stale digests
                            // cannot retire the repair before a fresh serve.
                            if let Some(divergence) = self
                                .digest_beacon
                                .as_mut()
                                .and_then(|plan| plan.divergence.as_mut())
                            {
                                let _ = divergence.borrow_and_update();
                            }
                            reset_public_served_evidence(evidence, self.version);
                            if let Some(parked) = self.parked_converged.as_ref() {
                                parked.store(false, std::sync::atomic::Ordering::Release);
                            }
                            bootstrap_active.store(true, std::sync::atomic::Ordering::Relaxed);
                            self.attempt = 0;
                            self.published_requests = 0;
                            self.converged = false;
                            continue 'schedule;
                        },
                        _ = self.refresh_tick.tick(),
                            if refresh.is_some() || self.has_beacon_hook() =>
                        {
                            if stopped.load(std::sync::atomic::Ordering::Relaxed) { return false; }
                            if let Some(refresh) = refresh {
                                tokio::select! {
                                    biased;
                                    () = cancel.cancelled() => return false,
                                    () = bootstrap_cancel.cancelled() => return false,
                                    () = refresh() => {},
                                }
                            }
                            let publish = tokio::select! {
                                biased;
                                () = cancel.cancelled() => return false,
                                () = bootstrap_cancel.cancelled() => return false,
                                publish = self.take_digest_beacon_if_due(store) => publish,
                            };
                            if let Some(publish) = publish {
                                tokio::select! {
                                    biased;
                                    () = cancel.cancelled() => return false,
                                    () = bootstrap_cancel.cancelled() => return false,
                                    () = publish => {},
                                }
                            }
                        },
                    }
                }
            }
            let wait = tokio::time::sleep(state_request_wait(self.attempt));
            tokio::pin!(wait);
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return false,
                    () = bootstrap_cancel.cancelled() => return false,
                    changed = async {
                        match self.changes.as_mut() {
                            Some(changes) => changes.changed().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if changed.is_err() { return false; }
                        match self.observe_change(evidence) {
                            Some(true) => continue 'schedule,
                            Some(false) => {},
                            None => return false,
                        }
                    },
                    changed = async {
                        match self.membership_changes.as_mut() {
                            Some(changes) => changes.changed().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if changed.is_err() {
                            self.membership_changes = None;
                        } else if self.waiting_for_membership
                            && self.reader.as_ref().is_some_and(|(ctx, reader)|
                                ctx.is_authorized_reader(reader))
                        {
                            // Only a previously denied requester gets the
                            // immediate slot. Ordinary epoch changes add no
                            // traffic, and subsequent retries use cooldown.
                            self.waiting_for_membership = false;
                            self.attempt = 2;
                            self.published_requests = 0;
                            break;
                        }
                    },
                    _ = self.refresh_tick.tick(),
                        if self.changes.is_some()
                            || self.digest_beacon_declares_while_tailing() =>
                    {
                        if let Some(refresh) = refresh {
                            tokio::select! {
                                biased;
                                () = cancel.cancelled() => return false,
                                () = bootstrap_cancel.cancelled() => return false,
                                () = refresh() => {},
                            }
                        }
                        let publish = tokio::select! {
                            biased;
                            () = cancel.cancelled() => return false,
                            () = bootstrap_cancel.cancelled() => return false,
                            publish = self.take_digest_beacon_if_due(store) => publish,
                        };
                        if let Some(publish) = publish {
                            tokio::select! {
                                biased;
                                () = cancel.cancelled() => return false,
                                () = bootstrap_cancel.cancelled() => return false,
                                () = publish => {},
                            }
                        }
                    },
                    () = &mut wait => break,
                }
            }
            if stopped.load(std::sync::atomic::Ordering::Relaxed) {
                return false;
            }
            // An empty holder's v2 digest is universal; a matching non-empty
            // digest can still describe only partial state. Either can arrive
            // before the owner or a complete holder is discovered. Keep the
            // original four requests, then stop promptly when local state
            // matches the strongest available evidence.
            if self.published_requests >= STATE_REQUEST_DISCOVERY_MIN_SLOTS {
                let Some(store) = store.upgrade() else {
                    return false;
                };
                let ev = evidence
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let (is_empty, has_content, cp_hwm, local_digest) = {
                    let s = store.read().await;
                    let empty = s.is_empty();
                    (
                        empty,
                        !empty || s.has_retained_group_history(),
                        s.highest_checkpoint_seq,
                        s.served_digest(),
                    )
                };
                // Arm the digest declaration for a lone holder (#1117): a
                // replica with content — live keys OR retained tombstone
                // history, so a writer that deleted its last key still
                // declares — this deep in the tail has asked everything
                // askable and nobody could answer, typically because its
                // peers are read-only and cannot publish serve markers.
                // It may never converge (and so never park), but its
                // digest is exactly what its stale peers need to wake.
                if has_content && self.attempt >= STATE_REQUEST_RETRY_SECS.len() {
                    if let Some(plan) = self.digest_beacon.as_mut() {
                        plan.armed = true;
                    }
                }
                if bootstrap_converged(&ev, is_empty, cp_hwm, local_digest) {
                    if let Some(tx) = self.initial_sync_tx.as_ref() {
                        mark_initial_sync_arrived(tx);
                    }
                    // Schedulers with a beacon plan (sealed stores and plain
                    // Signed stores, #1117/#2502) park instead of exiting;
                    // other plain stores keep the legacy exit.
                    if self.changes.is_some() || self.digest_beacon.is_some() {
                        bootstrap_active.store(false, std::sync::atomic::Ordering::Relaxed);
                        if let Some(parked) = self.parked_converged.as_ref() {
                            parked.store(true, std::sync::atomic::Ordering::Release);
                        }
                        if let Some(plan) = self.digest_beacon.as_mut() {
                            if let Some(divergence) = plan.divergence.as_mut() {
                                // Divergence heard before parking was handled
                                // by the active tail; do not fire immediately.
                                let _ = divergence.borrow_and_update();
                            }
                            plan.next_at = None;
                            plan.armed = true;
                        }
                        self.converged = true;
                        continue 'schedule;
                    }
                    if let Some(parked) = self.parked_converged.as_ref() {
                        parked.store(true, std::sync::atomic::Ordering::Release);
                    }
                    return false;
                }
            }
            self.attempt = self.attempt.saturating_add(1);
            return true;
        }
    }
}

/// Disarms the bootstrap-active flag on ANY requester exit path (converged,
/// silenced, cancelled, torn down) so the listener's digest-verified
/// full-replace adopt can never fire outside the bootstrap or
/// beacon-repair (#1117) windows.
struct BootstrapGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for BootstrapGuard {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

fn mark_initial_sync_arrived(tx: &tokio::sync::watch::Sender<bool>) {
    tx.send_if_modified(|synced| {
        if *synced {
            false
        } else {
            *synced = true;
            true
        }
    });
}

/// Convergence rule for the bootstrap tail (pure for unit-testing).
///
/// Strongest available evidence wins:
/// - a declared checkpoint sequence must be matched by this replica's own
///   high-water mark (exact, survives partial/lost responses);
/// - otherwise, when any v2 digest declarations exist, the local digest
///   must match one of them — with the data-bearing-claim-wins rule: if any
///   declaration is non-empty, only a non-empty match converges (an empty
///   holder's declaration must not retire a requester while a full holder
///   advertised content);
/// - otherwise (only v1 markers seen — old peers) the legacy weak rules:
///   declared non-empty requires local non-emptiness; emptiness counts only
///   when the owner declared it.
///
/// No evidence at all (`ServedEvidence::default()`) is NEVER convergence.
fn bootstrap_converged(
    ev: &ServedEvidence,
    is_empty: bool,
    highest_checkpoint_seq: u64,
    local_digest: [u8; 32],
) -> bool {
    if ev.max_checkpoint_seq > 0 {
        return highest_checkpoint_seq >= ev.max_checkpoint_seq;
    }
    if !ev.digests.is_empty() {
        let mut declared = ev.digests.values();
        let any_nonempty = declared.clone().any(|d| d.entry_count > 0);
        return declared.any(|d| d.digest == local_digest && (d.entry_count > 0 || !any_nonempty));
    }
    if ev.saw_nonempty {
        !is_empty
    } else {
        ev.saw_owner_empty
    }
}

/// Synchronization wrapper for a KvStore.
///
/// Manages automatic background synchronization using anti-entropy gossip.
/// Changes are propagated via deltas published to a gossip topic.
pub struct KvStoreSync {
    state_sync_counters: Arc<StateSyncCounters>,
    /// The store being synchronized.
    store: Arc<RwLock<KvStore>>,

    /// Pub/sub manager for topic-based messaging.
    pubsub: Arc<PubSubManager>,

    /// Topic name for this store.
    topic: String,

    /// This node's gossip peer id — identifies our deltas and state
    /// requests on the wire.
    local_peer_id: PeerId,

    /// This node's agent id, when known. Used to decide whether this node
    /// is the store owner (and should answer state requests with an
    /// [`KvSyncMessage::OwnerAnnounce`]) and to ignore its own announces.
    local_agent_id: Option<AgentId>,

    /// Peers (`AgentId`) known to have joined this plain KV store (#2436).
    ///
    /// Populated from the anchored owner (when this replica joined an
    /// owner-anchored store) and from verified senders of valid messages on
    /// the store's main/state-sync topics or direct-delta DMs.
    joined_peers: Arc<std::sync::Mutex<HashSet<AgentId>>>,

    registration_id: std::sync::atomic::AtomicU64,

    /// Optional persistence context. When armed (see
    /// [`set_persist_path`](Self::set_persist_path)), the full store state is
    /// snapshotted atomically after every local mutation and every merged
    /// remote delta, so a restart restores policy, keyset, entry contents,
    /// the latest adopted checkpoint, the checkpoint high-water mark, and the
    /// OR-Set sequence-counter ceiling instead of coming back as an empty
    /// replica. This is what makes `AppendOnly` immutability survive a
    /// restart: an owner (or replica) with amnesia would otherwise accept
    /// rewrites of keys it no longer remembers holding.
    persist: std::sync::Mutex<Option<Arc<PersistCtx>>>,

    /// The #760 open lease of the open that committed THIS sync (#765).
    /// Adopted by the agent's commit step (see
    /// [`KvStoreSync::adopt_committed_open_lease`]) so the lease is owned
    /// by the sync itself, never by a registry: it is released exactly when
    /// the last strong `KvStoreSync` reference drops, which is what keeps
    /// last-handle-drop semantics intact (structural loop-cancellation
    /// request via [`Drop`]) while an agent shutdown can still reach the
    /// retirement path through a weak reference. Note the two stages of
    /// that teardown: the LEASE drops synchronously with the sync, but the
    /// fence entry only becomes prunable once the cancelled loop futures
    /// drop their captured `PersistCtx` (its `PersistOwner` is the last
    /// `PathFence` reference) as the executor polls them to termination —
    /// see the `loop_exits` test instrument. A leaf lock, like `persist`.
    open_lease: std::sync::Mutex<Option<super::snapshot_fence::StoreOpenLease>>,

    /// Set by [`silence_bootstrap`](Self::silence_bootstrap). The bootstrap
    /// requester checks it every iteration: its schedule is infinite (issue
    /// #238), so a sync that should stop generating traffic — but keep
    /// serving (e.g. the deletion-test harness) — arms this without ending
    /// the listener/responder loops.
    stopped: Arc<std::sync::atomic::AtomicBool>,
    /// Wakes a resident public requester immediately when bootstrap is
    /// explicitly silenced; the atomic remains the pre-publish guard.
    bootstrap_cancel: tokio_util::sync::CancellationToken,

    /// Cancelled by [`cancel_sync`](Self::cancel_sync) / [`stop`](Self::stop).
    /// ALL background loops (delta listener, responder, requester) select on
    /// it, so a discarded sync tears down completely without the topic-wide
    /// `unsubscribe` that would kill unrelated subscribers sharing the topic
    /// string (round-4 review: flag-only teardown left ghost listeners and a
    /// live responder until daemon shutdown).
    cancel: tokio_util::sync::CancellationToken,

    /// Receive-path lifecycle fence (#757). The listener holds it across one
    /// whole `[cancel check -> merge -> persist]` iteration and the responder
    /// across its owner-announce arm `[cancel check -> learn_ownership ->
    /// persist]`. [`cancel_sync_and_drain`](Self::cancel_sync_and_drain)
    /// takes it once AFTER cancelling, so when that returns none of those
    /// sections is in flight or can start.
    ///
    /// NOT covered: the responder's state-serve arms and the bootstrap
    /// requester. They only read the store and publish, run outside this
    /// lock (it is never held across a network await), and may still be
    /// finishing when a drain returns.
    ///
    /// Lock order — `lifecycle` is the OUTERMOST lock of a section:
    /// `lifecycle` -> `named_groups` / `kv_stores` (secure-refresh hook) ->
    /// TreeKEM protector (group membership guard, live ratchet) -> `store`
    /// write guard (the mutation). The mutation guard is RELEASED before
    /// persisting; `persist_snapshot` then takes `PersistCtx::gate` ->
    /// `store` read guard, in that order.
    lifecycle: Arc<tokio::sync::Mutex<()>>,

    /// Group secure context for an [`AccessPolicy::Encrypted`] store
    /// (#341 Phase B). `None` for every plaintext policy. When set, ALL
    /// publications (deltas, full-state serves, side-topic control
    /// messages) are sign-then-encrypt sealed and every receipt is opened,
    /// author-verified, and membership-checked before merge.
    secure: Option<SharedKvSecureContext>,

    /// Async real-TreeKEM record protector. Mutually exclusive with `secure`;
    /// the daemon adapter owns the live ratchet and durable snapshot.
    treekem_secure: Option<SharedTreeKemKvProtector>,

    /// Async hook refreshing `secure` before each seal/open decision (see
    /// [`SecureRefreshFn`]). Optional: contexts that cannot go stale (test
    /// fixtures) need no refresh.
    secure_refresh: Option<SecureRefreshFn>,
    gss_publication_gate: Option<GssPublicationGate>,

    /// The local agent's ML-DSA-65 signing material, REQUIRED for encrypted
    /// stores (every member signs its own mutations; the design doc's
    /// sign-then-encrypt flow).
    author_signing: Option<std::sync::Arc<AuthorSigning>>,
    retained_pages: Arc<std::sync::Mutex<RetainedPagePool>>,
    /// Bounded re-request still owed after an incomplete retained image is
    /// pruned. The listener and a direct reap share it.
    retained_image_repair: Arc<std::sync::Mutex<RetainedImageRepair>>,
    /// `true` once the requester has converged/parked and no divergence wake
    /// is active. Used by `reap_pruned_retained_images` to suppress post-heal
    /// repair requests (beacons own post-convergence repair).
    parked_converged: Arc<std::sync::atomic::AtomicBool>,
    /// Set to `true` once initial sync state has arrived (either via remote
    /// merge, verified served-evidence convergence, or immediate readiness
    /// when bootstrap is not required). Drives `POST /stores/:id/join`
    /// `wait_ms` without polling.
    initial_sync_tx: Arc<tokio::sync::watch::Sender<bool>>,
    unsubscribe_on_cancel: Arc<std::sync::atomic::AtomicBool>,
    started_sub_loops: std::sync::atomic::AtomicUsize,
    sub_loops_released: Arc<tokio::sync::watch::Sender<usize>>,
    #[cfg(test)]
    retained_publish_test: Arc<std::sync::Mutex<RetainedPublishTestState>>,
    #[cfg(test)]
    sealed_before_publish_test: SealedBeforePublishTestHook,
    /// Deterministic barrier fired after a plaintext remote merge and before
    /// its snapshot write. Tests use the stored permit; production has no hook.
    #[cfg(test)]
    receive_merged_test: Arc<tokio::sync::Notify>,
    /// #1266 test barrier fired when the listener drops a sealed main-topic
    /// record of an encrypted store without merging it.
    #[cfg(test)]
    receive_rejected_test: Arc<tokio::sync::Notify>,
    #[cfg(test)]
    responder_state_served_test: Arc<tokio::sync::Notify>,
    /// #765 test instrument: termination counter for the background loop
    /// futures `start_with_spawner` spawns for this sync. Dropping the
    /// last `KvStoreSync` reference (or a shutdown sweep's `cancel_sync`)
    /// only REQUESTS loop exit; each future still holds its captured
    /// `Arc<PersistCtx>` — and with it the fence's `PersistOwner` — until
    /// the executor polls it to termination (or drops it whole). Every
    /// spawned loop is wrapped in `TrackedLoopFuture`, which records an
    /// exit only AFTER the whole inner future is destroyed, so awaiting a
    /// count here is a terminal resource-release proof. Tests that must
    /// observe a prunable fence entry, or prove the sweep's cancel already
    /// ran, await the exact loop-exit count here instead of sleeping or
    /// racing the executor.
    #[cfg(test)]
    loop_exits: Arc<LoopExitTracker>,
    /// #976 test hook: force the NEXT publish_delta to fail deterministically.
    #[cfg(test)]
    fail_next_publish: std::sync::atomic::AtomicBool,
    /// Milliseconds. Zero uses the real inflight deadline.
    #[cfg(test)]
    retained_prune_wait_override: Arc<AtomicU64>,
    /// Milliseconds. Zero uses `RETAINED_IMAGE_REPAIR_RETRY_AFTER`.
    #[cfg(test)]
    retained_repair_retry_override: Arc<AtomicU64>,
    /// How many retained-image repair publishes to fail before a real one.
    #[cfg(test)]
    fail_retained_repair_publishes: Arc<AtomicU64>,
    /// Fired when a retained-image repair publish future starts.
    #[cfg(test)]
    retained_repair_started: Arc<tokio::sync::Notify>,
    #[cfg(test)]
    state_serve_holdoff_override: Arc<std::sync::Mutex<Option<std::time::Duration>>>,
}

#[cfg(test)]
#[derive(Debug, Default)]
struct RetainedPublishTestState {
    fail_after: Option<usize>,
    accepted: usize,
}

/// #765: counts terminated background-loop futures of one sync (see
/// `KvStoreSync::loop_exits`). A future "terminates" when it returns OR is
/// dropped — including a drop that never polled it (the drop-spawner
/// tests) — because the count is recorded by the `TrackedLoopFuture`
/// WRAPPER, which exists from construction. An exit is recorded only
/// after the whole inner future (and every capture it holds) is
/// destroyed, so the count is exact per `start_with_spawner` call AND
/// terminal: reaching `n` proves those `n` futures' resources are
/// released. `wait_for` needs no missable-wakeup reasoning:
/// `notify_one` stores a permit when no waiter is registered, and the
/// count is re-checked after every wake.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct LoopExitTracker {
    exited: std::sync::atomic::AtomicUsize,
    progressed: tokio::sync::Notify,
}

#[cfg(test)]
impl LoopExitTracker {
    fn record_exit(&self) {
        self.exited
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.progressed.notify_one();
    }

    /// Wait until at least `n` of this sync's loop futures terminated.
    pub(crate) async fn wait_for(&self, n: usize) {
        loop {
            if self.exited.load(std::sync::atomic::Ordering::SeqCst) >= n {
                return;
            }
            self.progressed.notified().await;
        }
    }
}

#[cfg(test)]
use std::future::Future;
/// #765 r4: wraps one WHOLE background-loop future so the sync's
/// [`LoopExitTracker`] counts its termination — return, cancellation, or a
/// drop that never polled it — only AFTER the inner future is destroyed.
///
/// The r3 instrument was a guard constructed INSIDE the async body, so a
/// future dropped before its first poll never created one (undercounting),
/// and its `Drop` fired while the future's remaining fields — including
/// the captured `Arc<PersistCtx>` and its fence `PersistOwner` — were
/// still alive: `wait_for` was therefore not a terminal resource-release
/// barrier. Owning the inner future here makes the record strictly
/// terminal for every exit path, polled or not.
#[cfg(test)]
struct TrackedLoopFuture<F> {
    /// Pre-pinned so the wrapper is unconditionally `Unpin` and `poll`
    /// needs no structural pinning of its own.
    inner: Option<std::pin::Pin<Box<F>>>,
    tracker: Arc<LoopExitTracker>,
}

#[cfg(test)]
impl<F> TrackedLoopFuture<F> {
    fn wrap(tracker: Arc<LoopExitTracker>, inner: F) -> Self {
        Self {
            inner: Some(Box::pin(inner)),
            tracker,
        }
    }
}

#[cfg(test)]
impl<F: Future<Output = ()>> Future for TrackedLoopFuture<F> {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        let this = self.get_mut();
        match this.inner.as_mut() {
            // `None` is constructed only by this wrapper's own `Drop`,
            // which never polls.
            Some(inner) => inner.as_mut().poll(cx),
            None => std::task::Poll::Ready(()),
        }
    }
}

#[cfg(test)]
impl<F> Drop for TrackedLoopFuture<F> {
    fn drop(&mut self) {
        // Destroy the inner future FIRST — releasing its captured persist
        // contexts — then record. A `Drop` body runs before the struct's
        // fields drop, so the sequencing has to be this explicit.
        self.inner.take();
        self.tracker.record_exit();
    }
}

/// Structural teardown (parallel-review finding): the background loops hold
/// clones of the token, the store, and the pubsub — never the sync itself —
/// so when the last `KvStoreSync` reference drops, every loop (including the
/// INFINITE bootstrap requester, issue #238) is cancelled without any caller
/// having to remember `cancel_sync()`. The explicit rollback calls remain as
/// belt-and-braces.
impl Drop for KvStoreSync {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Shared persistence context for one store's snapshot file.
struct PersistCtx {
    /// Snapshot-fence ownership retained for this context's whole lifetime.
    /// A write only renames while this generation still owns the path; the
    /// retained path entry also prevents registry pruning before first use.
    owner: super::snapshot_fence::PersistOwner,
    /// Serializes snapshot commits AND records the last durably-persisted
    /// store version. `(version, bytes)` are captured under this lock, so
    /// commit order equals capture order — a concurrent persist burst can
    /// never rename an older snapshot over a newer one — and the version
    /// gate skips writes that would not advance durable state.
    gate: tokio::sync::Mutex<Option<u64>>,
    /// True after a failed snapshot write; cleared by the next success.
    /// While set, LOCAL writes are refused (fail-closed for what this node
    /// controls); remote-delta merges continue (replication is not wedged).
    degraded: std::sync::atomic::AtomicBool,
}

fn record_joined_peer(
    joined_peers: &std::sync::Mutex<HashSet<AgentId>>,
    local_agent_id: Option<AgentId>,
    peer: AgentId,
) {
    if local_agent_id.is_some_and(|me| me == peer) {
        return;
    }
    joined_peers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(peer);
}

impl KvStoreSync {
    /// Create a new KvStore synchronization manager.
    ///
    /// # Arguments
    ///
    /// * `store` - The KvStore to synchronize.
    /// * `pubsub` - Pub/sub manager for gossip messaging.
    /// * `topic` - Topic name for pub/sub.
    /// * `local_peer_id` - This node's gossip peer id.
    /// * `local_agent_id` - This node's agent id, if available. Required for
    ///   the owner to answer state requests with an ownership announcement;
    ///   `None` disables announcing (joined replicas can still adopt).
    pub fn new(
        store: KvStore,
        pubsub: Arc<PubSubManager>,
        topic: String,
        local_peer_id: PeerId,
        local_agent_id: Option<AgentId>,
    ) -> Result<Self> {
        let mut initial_joined = HashSet::new();
        if !store.is_encrypted() && !store.is_group_signed() {
            if let Some(owner) = store.owner().copied() {
                if local_agent_id.is_some_and(|me| me != owner) {
                    initial_joined.insert(owner);
                }
            }
        }
        let store = Arc::new(RwLock::new(store));

        Ok(Self {
            state_sync_counters: Arc::new(StateSyncCounters::default()),
            store,
            pubsub,
            topic,
            local_peer_id,
            local_agent_id,
            joined_peers: Arc::new(std::sync::Mutex::new(initial_joined)),
            registration_id: std::sync::atomic::AtomicU64::new(0),
            persist: std::sync::Mutex::new(None),
            open_lease: std::sync::Mutex::new(None),
            stopped: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            bootstrap_cancel: tokio_util::sync::CancellationToken::new(),
            cancel: tokio_util::sync::CancellationToken::new(),
            lifecycle: Arc::new(tokio::sync::Mutex::new(())),
            secure: None,
            treekem_secure: None,
            secure_refresh: None,
            gss_publication_gate: None,
            author_signing: None,
            retained_pages: Arc::new(std::sync::Mutex::new(RetainedPagePool::default())),
            retained_image_repair: Arc::new(std::sync::Mutex::new(RetainedImageRepair::default())),
            parked_converged: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            initial_sync_tx: Arc::new(tokio::sync::watch::Sender::new(false)),
            unsubscribe_on_cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            started_sub_loops: std::sync::atomic::AtomicUsize::new(0),
            sub_loops_released: Arc::new(tokio::sync::watch::channel(0).0),
            #[cfg(test)]
            retained_publish_test: Arc::new(std::sync::Mutex::new(
                RetainedPublishTestState::default(),
            )),
            #[cfg(test)]
            sealed_before_publish_test: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(test)]
            receive_merged_test: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            receive_rejected_test: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            responder_state_served_test: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            loop_exits: Arc::new(LoopExitTracker::default()),
            #[cfg(test)]
            fail_next_publish: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            retained_prune_wait_override: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            retained_repair_retry_override: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            fail_retained_repair_publishes: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            retained_repair_started: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            state_serve_holdoff_override: Arc::new(std::sync::Mutex::new(None)),
        })
    }

    /// Local counters reset when this open store is released or the process restarts.
    pub fn state_sync_snapshot(&self) -> StateSyncSnapshot {
        self.state_sync_counters.snapshot()
    }

    /// Record a remote agent known to have joined this plain KV store (#2436).
    pub(crate) fn note_joined_peer(&self, peer: AgentId) {
        record_joined_peer(&self.joined_peers, self.local_agent_id, peer);
        let reg_id = self
            .registration_id
            .load(std::sync::atomic::Ordering::Acquire);
        if reg_id != 0 {
            self.pubsub.reconnect_partners().record(reg_id, peer);
        }
    }

    /// Snapshot the remote agents known to have joined this store (#2436).
    pub(crate) fn joined_peers(&self) -> HashSet<AgentId> {
        self.joined_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Send this store's change notices (#1094 `kv:changed`) to `tx`. Set
    /// once, before [`Self::start`]; a second call is ignored. Without a
    /// sink the store sends nothing.
    pub fn set_change_sink(&self, tx: tokio::sync::broadcast::Sender<KvStoreChanged>) {
        let _ = self.state_sync_counters.change_sink.set(KvChangeSink {
            tx,
            topic: self.topic.clone(),
        });
    }

    /// Send a change notice for a change this daemon made or merged outside
    /// the sync loops (a local write, or a direct-delivery delta). Call it
    /// once the content has changed, whatever persist and publish then do.
    pub fn note_change(&self, origin: KvChangeOrigin) {
        self.state_sync_counters.note_change(origin);
    }

    pub fn note_initial_sync_arrived(&self) {
        mark_initial_sync_arrived(&self.initial_sync_tx);
    }

    /// Wait up to `timeout` for initial sync state to arrive on this store.
    ///
    /// Returns `true` if a verified remote state/delta merge (`Applied` or
    /// verified owner `SubsumedCheckpoint`) has already arrived, if the
    /// anchored owner confirms the store is empty with a verified
    /// `StateServed { empty: true }` marker (with no contradictory non-empty
    /// evidence), or if the bootstrap requester converges after its discovery
    /// window, before `timeout` elapses. Rejected deltas and unverified or
    /// non-owner empty markers never mark sync. Returns `false` if the
    /// deadline passes or the sync is cancelled first.
    pub async fn wait_for_initial_sync(&self, timeout: std::time::Duration) -> bool {
        let mut rx = self.initial_sync_tx.subscribe();
        if *rx.borrow_and_update() {
            return true;
        }
        if timeout.is_zero() {
            return false;
        }
        tokio::select! {
            biased;
            res = tokio::time::timeout(timeout, rx.wait_for(|&synced| synced)) => {
                matches!(res, Ok(Ok(_)))
            }
            () = self.cancel.cancelled() => *self.initial_sync_tx.borrow(),
        }
    }

    /// Attach the group security/authorization context and refresh hook.
    ///
    /// MUST be called before [`start`](Self::start): the loops capture the
    /// context once. [`start_with_spawner`](Self::start_with_spawner) fails
    /// at startup when an encrypted store runs without one — a sync that
    /// could only ever fail-open (plaintext publication) must never start.
    ///
    /// # Panics
    ///
    /// Debug-asserts the store is actually `Encrypted`: the context drives
    /// the SEALED publish/receive branch, so attaching one to a plaintext
    /// store would silently flip its wire format. A mismatch is a wiring
    /// bug, not a runtime condition.
    pub fn set_secure_context(
        &mut self,
        ctx: SharedKvSecureContext,
        refresh: Option<SecureRefreshFn>,
    ) {
        debug_assert!(self.secure.is_none(), "secure context attached twice");
        if let Ok(store) = self.store.try_read() {
            debug_assert!(
                store.is_encrypted() || store.is_group_signed(),
                "set_secure_context requires an encrypted or group-signed store"
            );
        }
        self.secure = Some(ctx);
        self.secure_refresh = refresh;
    }

    /// Install the authoritative GSS publication gate before sync loops start.
    pub fn set_gss_publication_gate(&mut self, gate: GssPublicationGate) {
        self.gss_publication_gate = Some(gate);
    }

    /// Attach a real-TreeKEM protector before starting an encrypted store.
    pub fn set_treekem_context(&mut self, protector: SharedTreeKemKvProtector) {
        debug_assert!(self.secure.is_none(), "group protector attached twice");
        debug_assert!(
            self.treekem_secure.is_none(),
            "TreeKEM protector attached twice"
        );
        if let Ok(store) = self.store.try_read() {
            debug_assert!(
                store.is_treekem_encrypted(),
                "TreeKEM protector requires a TreeKemEncrypted store"
            );
        }
        self.treekem_secure = Some(protector);
    }

    /// Attach the local agent's signing material, required to publish to an
    /// encrypted store. MUST be called before
    /// [`start`](Self::start) for encrypted stores.
    pub fn set_author_signing(&mut self, signing: AuthorSigning) {
        self.author_signing = Some(std::sync::Arc::new(signing));
    }

    /// Invalidate this sync's secure context (group lifecycle: leave,
    /// removal, withdrawal — see
    /// [`KvSecureContext::invalidate`](crate::kv::encrypted::KvSecureContext::invalidate)).
    ///
    /// After this, LOCAL authorization fails closed (the store consults the
    /// same context for membership) and every seal/open refuses. Pair with
    /// [`cancel_sync`](Self::cancel_sync) — that is what
    /// `KvStoreHandle::retire` does.
    pub fn invalidate_secure_context(&self) {
        if let Some(ctx) = self.secure.as_ref() {
            ctx.invalidate();
        }
        if let Some(ctx) = self.treekem_secure.as_ref() {
            ctx.invalidate();
        }
    }

    /// Seal a delta publication for an encrypted store into gossip bytes.
    ///
    /// Used by [`publish_delta`](Self::publish_delta) (incremental) and the
    /// responder's full-state serve — the design doc requires that NO
    /// plaintext `KvStoreDelta` can leave the process for an encrypted
    /// store, so both paths go through the same sealer.
    async fn seal_publication(
        store: &Arc<RwLock<KvStore>>,
        ctx: &SharedKvSecureContext,
        refresh: Option<&SecureRefreshFn>,
        signing: &Arc<AuthorSigning>,
        kind: KvMutationKind,
        local_peer_id: PeerId,
        delta: &KvStoreDelta,
    ) -> Result<Vec<u8>> {
        if let Some(refresh) = refresh {
            refresh().await;
        }
        let store_id = { *store.read().await.id() };
        let payload = bincode::serialize(delta)
            .map_err(|e| KvError::Gossip(format!("sealed delta serialize failed: {e}")))?;
        let record = ctx.seal_authorized(signing.as_ref(), kind, &store_id, &payload)?;
        encode_delta(local_peer_id, &record)
            .map_err(|e| KvError::Gossip(format!("sealed delta encode failed: {e}")))
    }

    async fn seal_treekem_payload(
        store: &Arc<RwLock<KvStore>>,
        protector: &SharedTreeKemKvProtector,
        signing: &Arc<AuthorSigning>,
        kind: KvMutationKind,
        local_peer_id: PeerId,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let store_id = { *store.read().await.id() };
        let record = protector
            .seal_record(signing, kind, &store_id, payload, false)
            .await?;
        encode_delta(local_peer_id, &record)
            .map_err(|e| KvError::Gossip(format!("TreeKEM record encode failed: {e}")))
    }

    #[cfg(test)]
    async fn merge_treekem_record(
        protector: &SharedTreeKemKvProtector,
        store: &Arc<RwLock<KvStore>>,
        store_id: &KvStoreId,
        local_peer: PeerId,
        payload: &[u8],
        pages: &Arc<std::sync::Mutex<RetainedPagePool>>,
    ) -> bool {
        Self::merge_treekem_record_counted(
            protector, store, store_id, local_peer, payload, pages, None,
        )
        .await
    }

    async fn merge_treekem_record_counted(
        protector: &SharedTreeKemKvProtector,
        store: &Arc<RwLock<KvStore>>,
        store_id: &KvStoreId,
        local_peer: PeerId,
        payload: &[u8],
        pages: &Arc<std::sync::Mutex<RetainedPagePool>>,
        counters: Option<&StateSyncCounters>,
    ) -> bool {
        let (sender_peer, record) = match decode_delta::<TreeKemKvStoreRecordV1>(payload) {
            Ok(decoded) => decoded,
            Err(error) => {
                tracing::warn!("rejected malformed TreeKEM record for store {store_id}: {error}");
                return false;
            }
        };
        let opened = match protector.open_record(store_id, &record).await {
            Ok(opened) => opened,
            Err(error) => {
                tracing::warn!("rejected TreeKEM record for store {store_id}: {error}");
                return false;
            }
        };
        if opened.reader_only {
            tracing::warn!("rejected read-only TreeKEM record on main store topic");
            return false;
        }
        let retained_image = if opened.mutation.kind == KvMutationKind::RetainedState {
            match assemble_retained_group_image(
                &opened.mutation.payload,
                store_id,
                &opened.mutation.author_id,
                treekem_page_authorization(opened.authorization_binding, opened.epoch),
                pages,
            ) {
                Ok(Some(image)) => Some(image),
                Ok(None) => return false,
                Err(error) => {
                    tracing::warn!(%error, "rejected retained TreeKEM page");
                    return false;
                }
            }
        } else {
            None
        };
        let merged = protector
            .merge_main_record_with_outcome(opened, sender_peer, local_peer, store, retained_image)
            .await;
        if let Err(e) = merged.as_ref() {
            // #1970: the wrapper surfaces the store's typed retained-image
            // bound refusal; every other error keeps its silent drop.
            if matches!(e, KvError::StoreFull { .. }) {
                if let Some(counters) = counters {
                    counters.note_refused_store_full_merge();
                }
            }
        }
        if matches!(merged, Ok(Some(true))) {
            if let Some(counters) = counters {
                counters.note_remote_merge();
            }
        }
        merged.is_ok()
    }

    async fn seal_treekem_control(
        protector: &SharedTreeKemKvProtector,
        signing: &Arc<AuthorSigning>,
        store_id: &KvStoreId,
        local_peer_id: PeerId,
        msg: &KvSyncMessage,
    ) -> Option<Vec<u8>> {
        let authorized = match msg {
            KvSyncMessage::StateRequest { .. } | KvSyncMessage::StateDigestBeacon { .. } => {
                protector.is_authorized_reader(&signing.agent_id).await
            }
            KvSyncMessage::StateServed { .. } | KvSyncMessage::StateServedV2 { .. } => {
                protector.is_authorized_writer(&signing.agent_id).await
            }
            KvSyncMessage::OwnerAnnounce { .. } => false,
        };
        if !authorized {
            return None;
        }
        let payload = bincode::serialize(msg).ok()?;
        let record = protector
            .seal_record(
                signing,
                KvMutationKind::Control,
                store_id,
                &payload,
                matches!(
                    msg,
                    KvSyncMessage::StateRequest { .. } | KvSyncMessage::StateDigestBeacon { .. }
                ),
            )
            .await
            .ok()?;
        encode_delta(local_peer_id, &record).ok()
    }

    async fn open_treekem_control(
        protector: &SharedTreeKemKvProtector,
        store_id: &KvStoreId,
        payload: &[u8],
    ) -> std::result::Result<(AgentId, KvSyncMessage), ControlOpenFailure> {
        let (_, record) = decode_delta::<TreeKemKvStoreRecordV1>(payload)
            .map_err(|_| ControlOpenFailure::Verify)?;
        let opened = protector
            .open_record(store_id, &record)
            .await
            .map_err(|_| ControlOpenFailure::Verify)?;
        let mutation = opened.mutation;
        if mutation.kind != KvMutationKind::Control {
            return Err(ControlOpenFailure::Verify);
        }
        let msg =
            crate::wire_compat::decode_bincode::<KvSyncMessage>("KvSyncMessage", &mutation.payload)
                .map_err(|_| ControlOpenFailure::Verify)?;
        let authorized = match msg {
            KvSyncMessage::StateRequest { .. } | KvSyncMessage::StateDigestBeacon { .. } => {
                opened.reader_only && protector.is_authorized_reader(&mutation.author_id).await
            }
            KvSyncMessage::StateServed { .. } | KvSyncMessage::StateServedV2 { .. } => {
                !opened.reader_only && protector.is_authorized_writer(&mutation.author_id).await
            }
            KvSyncMessage::OwnerAnnounce { .. } => false,
        };
        if authorized {
            Ok((mutation.author_id, msg))
        } else {
            Err(match msg {
                KvSyncMessage::StateRequest { .. } => ControlOpenFailure::UnauthorizedRequest,
                _ => ControlOpenFailure::UnauthorizedControl,
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn publish_state_served_markers(
        markers: Vec<KvSyncMessage>,
        has_payload: bool,
        is_encrypted: bool,
        local_peer_id: PeerId,
        store_id: &KvStoreId,
        sync_topic: &str,
        pubsub: &PubSubManager,
        counters: &StateSyncCounters,
        gate: Option<&GssPublicationGate>,
        treekem: Option<&SharedTreeKemKvProtector>,
        secure: Option<&SharedKvSecureContext>,
        refresh: Option<&SecureRefreshFn>,
        signing: Option<&Arc<AuthorSigning>>,
    ) {
        for marker in markers {
            let _publication_guard = if is_encrypted {
                match gate {
                    Some(gate) => Some(gate.read().await),
                    None => None,
                }
            } else {
                None
            };
            let publication_deadline = gss_deadline(_publication_guard.is_some());
            let serialized = if let (Some(protector), Some(signing)) = (treekem, signing) {
                Self::seal_treekem_control(protector, signing, store_id, local_peer_id, &marker)
                    .await
                    .ok_or_else(|| "TreeKEM control seal failed".to_string())
            } else if let (Some(ctx), Some(signing)) = (secure, signing) {
                if is_encrypted {
                    within_gss_deadline(
                        Self::seal_control_message(
                            ctx,
                            refresh,
                            signing,
                            store_id,
                            local_peer_id,
                            &marker,
                        ),
                        publication_deadline,
                    )
                    .await
                    .flatten()
                } else {
                    Self::sign_public_control_message(
                        ctx,
                        refresh,
                        signing,
                        store_id,
                        local_peer_id,
                        &marker,
                    )
                    .await
                }
                .ok_or_else(|| "seal failed".to_string())
            } else {
                bincode::serialize(&marker).map_err(|e| e.to_string())
            };
            match serialized {
                Ok(serialized) => {
                    if let Err(e) = publish_with_gss_deadline(
                        pubsub,
                        sync_topic.to_string(),
                        bytes::Bytes::from(serialized),
                        publication_deadline,
                    )
                    .await
                    {
                        if !has_payload && matches!(marker, KvSyncMessage::StateServedV2 { .. }) {
                            counters.rejected_other.fetch_add(1, Ordering::Relaxed);
                        }
                        tracing::warn!("KvStore state-served marker publish failed: {e}");
                    } else if !has_payload && matches!(marker, KvSyncMessage::StateServedV2 { .. })
                    {
                        counters.requests_answered.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(e) => {
                    if !has_payload && matches!(marker, KvSyncMessage::StateServedV2 { .. }) {
                        counters.rejected_other.fetch_add(1, Ordering::Relaxed);
                    }
                    tracing::warn!("KvStore state-served marker serialize failed: {e}");
                }
            }
        }
    }

    async fn sign_publication(
        store: &Arc<RwLock<KvStore>>,
        ctx: &SharedKvSecureContext,
        refresh: Option<&SecureRefreshFn>,
        signing: &Arc<AuthorSigning>,
        kind: KvMutationKind,
        local_peer_id: PeerId,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>> {
        if let Some(refresh) = refresh {
            refresh().await;
        }
        let store_id = { *store.read().await.id() };
        let record = ctx.sign_authorized(signing, kind, &store_id, &payload)?;
        encode_delta(local_peer_id, &record)
            .map_err(|e| KvError::Gossip(format!("signed mutation encode failed: {e}")))
    }

    async fn seal_group_history_payload(
        seal: GroupHistorySeal<'_>,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>> {
        if let Some(protector) = seal.treekem {
            return Self::seal_treekem_payload(
                seal.store,
                protector,
                seal.signing,
                KvMutationKind::RetainedState,
                seal.local_peer_id,
                &payload,
            )
            .await;
        }
        let ctx = seal.secure.ok_or_else(|| {
            KvError::SecureRecord("group history requires a security context".to_string())
        })?;
        if seal.encrypted {
            if let Some(refresh) = seal.refresh {
                refresh().await;
            }
            let store_id = { *seal.store.read().await.id() };
            let record = ctx.seal_authorized(
                seal.signing,
                KvMutationKind::RetainedState,
                &store_id,
                &payload,
            )?;
            encode_delta(seal.local_peer_id, &record)
                .map_err(|e| KvError::Gossip(format!("sealed retained image encode failed: {e}")))
        } else {
            Self::sign_publication(
                seal.store,
                ctx,
                seal.refresh,
                seal.signing,
                KvMutationKind::RetainedState,
                seal.local_peer_id,
                payload,
            )
            .await
        }
    }

    async fn publish_retained_history_frames(
        publish: RetainedHistoryPublish<'_>,
        retained: &[u8],
    ) -> Result<()> {
        let max_wire = crate::gossip::pubsub::max_signed_v3_payload_bytes(publish.topic)
            .ok_or_else(|| {
                KvError::Gossip("group history topic is too large for signed V3".to_string())
            })?;
        let max_payload = max_wire.saturating_sub(16 * 1024);
        let (frames, is_paged) = if retained.len() <= max_payload
            && !crate::kv::retained_paging::has_paged_magic(retained)
        {
            (vec![retained.to_vec()], false)
        } else {
            (
                crate::kv::retained_paging::split_image(retained, max_payload)?,
                true,
            )
        };
        let trace_store_id = if tracing::enabled!(
            target: "x0x.kv.gss_trace",
            tracing::Level::DEBUG
        ) && publish.seal.treekem.is_none()
            && publish.seal.secure.is_some()
            && !publish.seal.encrypted
        {
            Some(*publish.seal.store.read().await.id())
        } else {
            None
        };
        for (frame_index, frame) in frames.into_iter().enumerate() {
            let _publication_guard = if publish.seal.encrypted {
                match publish.gate {
                    Some(gate) => Some(gate.read().await),
                    None => None,
                }
            } else {
                None
            };
            let publication_deadline = gss_deadline(_publication_guard.is_some());
            #[cfg(test)]
            if let Some(state) = publish.test_state {
                let state = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.fail_after == Some(state.accepted) {
                    return Err(KvError::Gossip(
                        "injected retained image publication failure".to_string(),
                    ));
                }
            }
            let serialized = within_gss_deadline(
                Self::seal_group_history_payload(
                    GroupHistorySeal {
                        store: publish.seal.store,
                        treekem: publish.seal.treekem,
                        secure: publish.seal.secure,
                        refresh: publish.seal.refresh,
                        signing: publish.seal.signing,
                        encrypted: publish.seal.encrypted,
                        local_peer_id: publish.seal.local_peer_id,
                    },
                    frame,
                ),
                publication_deadline,
            )
            .await
            .ok_or_else(|| {
                KvError::Gossip("GSS retained page seal exceeded 30 seconds".to_string())
            })??;
            if serialized.len() > max_wire {
                return Err(KvError::Gossip(
                    "sealed retained image frame exceeds signed V3 wire limit".to_string(),
                ));
            }
            let wire = bytes::Bytes::from(serialized);
            if let Some(store_id) = trace_store_id.as_ref() {
                trace_group_signed_record(
                    "state_serve_publish_attempted",
                    "retained_state",
                    store_id,
                    &wire,
                );
            }
            let result = publish_with_gss_deadline(
                publish.pubsub,
                publish.topic.to_string(),
                wire.clone(),
                publication_deadline,
            )
            .await;
            if let Some(store_id) = trace_store_id.as_ref() {
                trace_group_signed_record(
                    if result.is_ok() {
                        "state_serve_publish_api_ok"
                    } else {
                        "state_serve_publish_failed"
                    },
                    "retained_state",
                    store_id,
                    &wire,
                );
            }
            result.map_err(|error| {
                KvError::Gossip(format!("retained image publish failed: {error}"))
            })?;
            if !is_paged || frame_index > 0 {
                if let Some(counters) = publish.counters {
                    counters
                        .retained_pages_served
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            #[cfg(test)]
            if let Some(state) = publish.test_state {
                state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .accepted += 1;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    async fn merge_group_signed_record(
        ctx: &SharedKvSecureContext,
        refresh: Option<&SecureRefreshFn>,
        store: &Arc<RwLock<KvStore>>,
        store_id: &KvStoreId,
        local_peer: PeerId,
        payload: &[u8],
        pages: &Arc<std::sync::Mutex<RetainedPagePool>>,
    ) -> bool {
        Self::merge_group_signed_record_counted(
            ctx, refresh, store, store_id, local_peer, payload, pages, None,
        )
        .await
    }

    /// The group-signed receive flow with its diagnostics counters attached
    /// (#1970): the listener always passes them; the wrapper above keeps
    /// the pre-counter call shape for tests.
    #[allow(clippy::too_many_arguments)]
    async fn merge_group_signed_record_counted(
        ctx: &SharedKvSecureContext,
        refresh: Option<&SecureRefreshFn>,
        store: &Arc<RwLock<KvStore>>,
        store_id: &KvStoreId,
        local_peer: PeerId,
        payload: &[u8],
        pages: &Arc<std::sync::Mutex<RetainedPagePool>>,
        counters: Option<&StateSyncCounters>,
    ) -> bool {
        if let Some(refresh) = refresh {
            refresh().await;
        }
        let (sender_peer, record) = match decode_delta::<SignedKvMutation>(payload) {
            Ok(decoded) => decoded,
            Err(e) => {
                trace_group_signed_record("receive_rejected_decode", "unknown", store_id, payload);
                tracing::warn!("rejected malformed group-signed record: {e}");
                return false;
            }
        };
        // Capture before verification: even an A -> B -> A roster cycle
        // during a later store-lock wait must invalidate this admission.
        let verified_authorization = ctx
            .public_authorization_changes()
            .map(|changes| *changes.borrow());
        let mutation = match open_signed_mutation(ctx.as_ref(), store_id, record) {
            Ok(mutation) => mutation,
            Err(e) => {
                trace_group_signed_record(
                    "receive_rejected_signed_record",
                    "unknown",
                    store_id,
                    payload,
                );
                tracing::warn!("rejected group-signed record: {e}");
                return false;
            }
        };
        let mutation_payload = match open_public_payload(ctx.as_ref(), &mutation.payload) {
            Ok(payload) => payload,
            Err(e) => {
                trace_group_signed_record(
                    "receive_rejected_authorization",
                    "unknown",
                    store_id,
                    payload,
                );
                tracing::warn!("rejected group-signed authorization binding: {e}");
                return false;
            }
        };
        let record_kind = match mutation.kind {
            KvMutationKind::Delta => "delta",
            KvMutationKind::RetainedState => "retained_state",
            KvMutationKind::FullState => "full_state",
            KvMutationKind::Control => "control",
        };
        let retained_image = if mutation.kind == KvMutationKind::RetainedState {
            let authorization = ctx.authorization_binding().unwrap_or_else(|| {
                let mut hasher = blake3::Hasher::new();
                hasher.update(&ctx.group_id());
                hasher.update(&ctx.current_epoch().to_le_bytes());
                *hasher.finalize().as_bytes()
            });
            match assemble_retained_group_image(
                mutation_payload,
                store_id,
                &mutation.author_id,
                authorization,
                pages,
            ) {
                Ok(Some(image)) => Some(image),
                Ok(None) => {
                    trace_group_signed_record(
                        "receive_page_buffered",
                        record_kind,
                        store_id,
                        payload,
                    );
                    return false;
                }
                Err(error) => {
                    trace_group_signed_record(
                        "receive_rejected_page",
                        record_kind,
                        store_id,
                        payload,
                    );
                    tracing::warn!(%error, "rejected retained group page");
                    return false;
                }
            }
        } else {
            None
        };
        let mut target = store.write().await;
        let mut merge_applied = true;
        let result = match mutation.kind {
            KvMutationKind::Delta => bincode::deserialize::<KvStoreDelta>(mutation_payload)
                .map_err(|e| KvError::Gossip(format!("bad signed delta: {e}")))
                .and_then(|delta| {
                    target
                        .merge_delta_with_outcome(&delta, sender_peer, Some(&mutation.author_id))
                        .and_then(|outcome| match outcome {
                            crate::kv::store::MergeOutcome::Applied => Ok(()),
                            crate::kv::store::MergeOutcome::MetadataOnly
                            | crate::kv::store::MergeOutcome::SubsumedCheckpoint => {
                                merge_applied = false;
                                Ok(())
                            }
                            crate::kv::store::MergeOutcome::Rejected(reason) => {
                                Err(KvError::Merge(format!(
                                    "group-signed delta rejected by content admission: {reason:?}"
                                )))
                            }
                        })
                }),
            KvMutationKind::RetainedState => {
                let mutation_payload = retained_image.as_deref().unwrap_or_default();
                if mutation_payload.len() > MAX_RETAINED_GROUP_IMAGE_BYTES {
                    Err(KvError::Gossip(
                        "retained group image exceeds size limit".to_string(),
                    ))
                } else {
                    bincode::deserialize::<KvStore>(mutation_payload)
                        .map_err(|e| KvError::Gossip(format!("bad retained group image: {e}")))
                        .and_then(|image| {
                            let verified = verified_authorization.ok_or_else(|| {
                                KvError::Unauthorized(
                                    "retained public image lacks authorization version".to_string(),
                                )
                            })?;
                            ctx.apply_if_public_authorized(
                                &mutation.author_id,
                                verified,
                                &mut || {
                                    target.merge_group_retained_image(
                                        &image,
                                        mutation.author_id,
                                        local_peer,
                                    )
                                },
                            )
                        })
                }
            }
            _ => Err(KvError::Gossip(
                "wrong mutation kind on group-signed main topic".to_string(),
            )),
        };
        match result {
            Ok(()) if !merge_applied => {
                trace_group_signed_record(
                    "receive_checkpoint_subsumed",
                    record_kind,
                    store_id,
                    payload,
                );
                false
            }
            Ok(()) => {
                trace_group_signed_record("receive_applied", record_kind, store_id, payload);
                true
            }
            Err(e) => {
                // #1970: a merge the retained-image bound refused surfaces
                // in this store's diagnostics — the trace, warn, and drop
                // below are unchanged.
                if matches!(e, KvError::StoreFull { .. }) {
                    if let Some(counters) = counters {
                        counters.note_refused_store_full_merge();
                    }
                }
                trace_group_signed_record("receive_rejected_merge", record_kind, store_id, payload);
                tracing::warn!("failed to merge group-signed record: {e}");
                false
            }
        }
    }

    /// Open and merge one encrypted record received on the main topic.
    ///
    /// Implements the design doc's receive flow: decrypt → verify author
    /// binding + signature → membership check → merge with the VERIFIED
    /// author identity preserved at the merge decision point. Returns true
    /// when the store mutated (callers persist after merge).
    #[cfg(test)]
    async fn merge_encrypted_record(
        ctx: &SharedKvSecureContext,
        refresh: Option<&SecureRefreshFn>,
        store: &Arc<RwLock<KvStore>>,
        store_id: &KvStoreId,
        local_peer: PeerId,
        payload: &[u8],
        pages: &Arc<std::sync::Mutex<RetainedPagePool>>,
    ) -> bool {
        Self::merge_encrypted_record_counted(
            ctx, refresh, store, store_id, local_peer, payload, pages, None,
        )
        .await
    }

    /// The sealed receive flow with its diagnostics counters attached
    /// (#1970): the listener always passes them; the wrapper above keeps
    /// the pre-counter call shape for tests.
    #[allow(clippy::too_many_arguments)]
    async fn merge_encrypted_record_counted(
        ctx: &SharedKvSecureContext,
        refresh: Option<&SecureRefreshFn>,
        store: &Arc<RwLock<KvStore>>,
        store_id: &KvStoreId,
        local_peer: PeerId,
        payload: &[u8],
        pages: &Arc<std::sync::Mutex<RetainedPagePool>>,
        counters: Option<&StateSyncCounters>,
    ) -> bool {
        if let Some(refresh) = refresh {
            refresh().await;
        }
        // Envelope decode: a plaintext delta arriving on an encrypted
        // store's topic fails to decode as an envelope and is dropped here
        // — it can never reach the merge. The envelope's sender peer tags
        // the OR-Set merge (the same role the plaintext path's tuple
        // sender plays); AUTHORITY comes from the inner signature.
        let (sender_peer, record) = match decode_delta::<EncryptedKvStoreRecordV1>(payload) {
            Ok(decoded) => decoded,
            Err(e) => {
                tracing::warn!("rejected malformed sealed record for store {store_id}: {e}");
                return false;
            }
        };
        let verified_generation = ctx.encrypted_authorization_generation();
        let mutation = match open_mutation(ctx.as_ref(), store_id, &record) {
            Ok(m) => m,
            Err(e) => {
                // Reason is safe to log: never contains decrypted content.
                tracing::warn!(store_id = %store_id, sender_peer = %sender_peer, reason = %e,
                    "rejected sealed record before author verification");
                return false;
            }
        };
        if !matches!(
            mutation.kind,
            KvMutationKind::Delta | KvMutationKind::FullState | KvMutationKind::RetainedState
        ) {
            tracing::warn!(store_id = %store_id, sender_peer = %sender_peer,
                verified_author = %hex::encode(mutation.author_id.as_bytes()),
                kind = ?mutation.kind, "rejected sealed main-topic record with wrong kind");
            return false;
        }
        if !ctx.is_authorized_writer(&mutation.author_id) {
            tracing::warn!(store_id = %store_id, sender_peer = %sender_peer,
                verified_author = %hex::encode(mutation.author_id.as_bytes()),
                "rejected sealed record: author is not a current authorized writer");
            return false;
        }
        let retained_image = if mutation.kind == KvMutationKind::RetainedState {
            let mut hasher = blake3::Hasher::new();
            hasher.update(&ctx.group_id());
            hasher.update(&ctx.current_epoch().to_le_bytes());
            let authorization = *hasher.finalize().as_bytes();
            match assemble_retained_group_image(
                &mutation.payload,
                store_id,
                &mutation.author_id,
                authorization,
                pages,
            ) {
                Ok(Some(image)) => Some(image),
                Ok(None) => {
                    tracing::debug!(
                        store_id = %store_id,
                        sender_peer = %sender_peer,
                        verified_author = %hex::encode(mutation.author_id.as_bytes()),
                        "buffering incomplete retained encrypted page"
                    );
                    return false;
                }
                Err(error) => {
                    tracing::warn!(store_id = %store_id, sender_peer = %sender_peer,
                        verified_author = %hex::encode(mutation.author_id.as_bytes()),
                        reason = %error, "rejected retained encrypted page");
                    return false;
                }
            }
        } else {
            None
        };
        let mut s = store.write().await;
        let mut merge_outcome = MergeOutcome::Applied;
        let result = verified_generation
            .ok_or_else(|| {
                KvError::Unauthorized("encrypted context lacks authorization version".to_string())
            })
            .and_then(|generation| {
                ctx.apply_if_encrypted_authorized(
                    &mutation.author_id,
                    mutation.epoch,
                    generation,
                    &mut || {
                        if mutation.kind == KvMutationKind::RetainedState {
                            let payload = retained_image.as_deref().unwrap_or_default();
                            if !matches!(
                                s.policy(),
                                crate::kv::store::AccessPolicy::Encrypted { .. }
                            ) || !s
                                .secure_context()
                                .is_some_and(|attached| Arc::ptr_eq(attached, ctx))
                            {
                                Err(KvError::Unauthorized(
                                    "guarded retained merge requires its attached encrypted context"
                                        .to_string(),
                                ))
                            } else if payload.len() > MAX_RETAINED_GROUP_IMAGE_BYTES {
                                Err(KvError::Gossip(
                                    "retained encrypted group image exceeds size limit".to_string(),
                                ))
                            } else {
                                bincode::deserialize::<KvStore>(payload)
                                    .map_err(|e| {
                                        KvError::Gossip(format!(
                                            "bad retained encrypted image: {e}"
                                        ))
                                    })
                                    .and_then(|image| {
                                        s.merge_group_retained_image(
                                            &image,
                                            mutation.author_id,
                                            local_peer,
                                        )
                                    })
                            }
                        } else {
                            bincode::deserialize::<KvStoreDelta>(&mutation.payload)
                                .map_err(|e| {
                                    KvError::Gossip(format!("bad sealed delta payload: {e}"))
                                })
                                .and_then(|delta| {
                                    s.merge_guarded_encrypted_delta(
                                        &delta,
                                        sender_peer,
                                        &mutation.author_id,
                                        ctx,
                                    )
                                    .map(|outcome| merge_outcome = outcome)
                                })
                        }
                    },
                )
            });
        match result {
            Ok(()) if merge_outcome == MergeOutcome::Applied => true,
            Ok(())
                if matches!(
                    merge_outcome,
                    MergeOutcome::MetadataOnly | MergeOutcome::SubsumedCheckpoint
                ) =>
            {
                tracing::debug!(
                    store_id = %store_id,
                    sender_peer = %sender_peer,
                    verified_author = %hex::encode(mutation.author_id.as_bytes()),
                    "ignored checkpoint-subsumed sealed delta"
                );
                false
            }
            Ok(()) => {
                let MergeOutcome::Rejected(reason) = merge_outcome else {
                    return false;
                };
                tracing::warn!(
                    store_id = %store_id,
                    sender_peer = %sender_peer,
                    verified_author = %hex::encode(mutation.author_id.as_bytes()),
                    ?reason,
                    "rejected sealed delta by content admission"
                );
                false
            }
            Err(e) => {
                // #1970: a merge the retained-image bound refused surfaces
                // in this store's diagnostics — the warn and drop below are
                // unchanged.
                if matches!(e, KvError::StoreFull { .. }) {
                    if let Some(counters) = counters {
                        counters.note_refused_store_full_merge();
                    }
                }
                tracing::warn!(
                    store_id = %store_id,
                    sender_peer = %sender_peer,
                    verified_author = %hex::encode(mutation.author_id.as_bytes()),
                    reason = %e,
                    "failed to merge sealed delta"
                );
                false
            }
        }
    }

    /// Seal a state-sync control message for an encrypted store. Returns
    /// ready-to-publish gossip bytes, or `None` (logged) on any failure.
    async fn seal_control_message(
        ctx: &SharedKvSecureContext,
        refresh: Option<&SecureRefreshFn>,
        signing: &Arc<AuthorSigning>,
        store_id: &KvStoreId,
        local_peer_id: PeerId,
        msg: &KvSyncMessage,
    ) -> Option<Vec<u8>> {
        if let Some(refresh) = refresh {
            refresh().await;
        }
        let authorized = match msg {
            KvSyncMessage::StateRequest { .. } => ctx.is_authorized_reader(&signing.agent_id),
            KvSyncMessage::StateDigestBeacon { .. } => ctx.is_authorized_reader(&signing.agent_id),
            KvSyncMessage::StateServed { .. } | KvSyncMessage::StateServedV2 { .. } => {
                ctx.is_authorized_writer(&signing.agent_id)
            }
            KvSyncMessage::OwnerAnnounce { .. } => false,
        };
        if !authorized {
            return None;
        }
        let payload = bincode::serialize(msg).ok()?;
        let record = ctx
            .seal_authorized(
                signing.as_ref(),
                KvMutationKind::Control,
                store_id,
                &payload,
            )
            .map_err(|e| tracing::warn!("failed to seal control message: {e}"))
            .ok()?;
        encode_delta(local_peer_id, &record).ok()
    }

    /// Open a sealed state-sync control message.
    ///
    /// Returns the message AND the verified inner author (the pubsub
    /// transport sender may be a relay; for sealed control traffic the
    /// author signature inside the envelope is the trusted identity —
    /// exactly the "author binding" of the design doc applied to control
    /// messages such as `OwnerAnnounce`).
    #[cfg(test)]
    async fn open_control_message(
        ctx: &SharedKvSecureContext,
        refresh: Option<&SecureRefreshFn>,
        store_id: &KvStoreId,
        payload: &[u8],
    ) -> Option<(AgentId, KvSyncMessage)> {
        Self::open_control_message_classified(ctx, refresh, store_id, payload)
            .await
            .ok()
    }

    async fn open_control_message_classified(
        ctx: &SharedKvSecureContext,
        refresh: Option<&SecureRefreshFn>,
        store_id: &KvStoreId,
        payload: &[u8],
    ) -> std::result::Result<(AgentId, KvSyncMessage), ControlOpenFailure> {
        if let Some(refresh) = refresh {
            refresh().await;
        }
        let (_, record) = decode_delta::<EncryptedKvStoreRecordV1>(payload)
            .map_err(|_| ControlOpenFailure::Verify)?;
        let mutation = open_mutation(ctx.as_ref(), store_id, &record)
            .map_err(|e| {
                tracing::warn!("rejected sealed control message for store {store_id}: {e}")
            })
            .map_err(|_| ControlOpenFailure::Verify)?;
        if mutation.kind != KvMutationKind::Control {
            tracing::warn!(
                "rejected sealed control message for store {store_id}: wrong kind {:?}",
                mutation.kind
            );
            return Err(ControlOpenFailure::Verify);
        }
        let msg =
            crate::wire_compat::decode_bincode::<KvSyncMessage>("KvSyncMessage", &mutation.payload)
                .map_err(|_| ControlOpenFailure::Verify)?;
        let authorized = match &msg {
            KvSyncMessage::StateRequest { .. } => ctx.is_authorized_reader(&mutation.author_id),
            KvSyncMessage::StateDigestBeacon { .. } => {
                ctx.is_authorized_reader(&mutation.author_id)
            }
            KvSyncMessage::StateServed { .. } | KvSyncMessage::StateServedV2 { .. } => {
                ctx.is_authorized_writer(&mutation.author_id)
            }
            KvSyncMessage::OwnerAnnounce { .. } => false,
        };
        if !authorized {
            tracing::warn!(
                "rejected sealed control message for store {store_id}: author {} is not authorized for this control kind",
                hex::encode(mutation.author_id.as_bytes())
            );
            return Err(match msg {
                KvSyncMessage::StateRequest { .. } => ControlOpenFailure::UnauthorizedRequest,
                _ => ControlOpenFailure::UnauthorizedControl,
            });
        }
        Ok((mutation.author_id, msg))
    }

    async fn sign_public_control_message(
        ctx: &SharedKvSecureContext,
        refresh: Option<&SecureRefreshFn>,
        signing: &Arc<AuthorSigning>,
        store_id: &KvStoreId,
        local_peer_id: PeerId,
        msg: &KvSyncMessage,
    ) -> Option<Vec<u8>> {
        if let Some(refresh) = refresh {
            refresh().await;
        }
        let payload = bincode::serialize(msg).ok()?;
        let record = ctx
            .sign_control_authorized(
                signing,
                store_id,
                &payload,
                matches!(msg, KvSyncMessage::StateRequest { .. }),
            )
            .ok()?;
        encode_delta(local_peer_id, &record).ok()
    }

    #[cfg(test)]
    async fn open_public_control_message(
        ctx: &SharedKvSecureContext,
        refresh: Option<&SecureRefreshFn>,
        store_id: &KvStoreId,
        payload: &[u8],
    ) -> Option<(AgentId, KvSyncMessage, Option<PublicAuthorizationVersion>)> {
        Self::open_public_control_message_classified(ctx, refresh, store_id, payload)
            .await
            .ok()
    }

    async fn open_public_control_message_classified(
        ctx: &SharedKvSecureContext,
        refresh: Option<&SecureRefreshFn>,
        store_id: &KvStoreId,
        payload: &[u8],
    ) -> std::result::Result<
        (AgentId, KvSyncMessage, Option<PublicAuthorizationVersion>),
        ControlOpenFailure,
    > {
        if let Some(refresh) = refresh {
            refresh().await;
        }
        let changes = ctx.public_authorization_changes();
        let authorization = changes.as_ref().map(|changes| *changes.borrow());
        if authorization.is_some_and(|version| !version.valid) {
            return Err(ControlOpenFailure::AuthorizationVersion);
        }
        let (_, record) =
            decode_delta::<SignedKvMutation>(payload).map_err(|_| ControlOpenFailure::Verify)?;
        if let Some((signed_revision, author)) =
            public_control_revision_skew(ctx.as_ref(), store_id, &record)
        {
            ctx.note_public_revision_skew(signed_revision, &author);
            return Err(ControlOpenFailure::Verify);
        }
        let mutation = open_signed_mutation_bound(ctx.as_ref(), store_id, record)
            .map_err(|_| ControlOpenFailure::Verify)?;
        if mutation.kind != KvMutationKind::Control {
            return Err(ControlOpenFailure::Verify);
        }
        let payload = open_public_payload(ctx.as_ref(), &mutation.payload)
            .map_err(|_| ControlOpenFailure::Verify)?;
        let msg: KvSyncMessage = crate::wire_compat::decode_bincode("KvSyncMessage", payload)
            .map_err(|_| ControlOpenFailure::Verify)?;
        if matches!(msg, KvSyncMessage::OwnerAnnounce { .. }) {
            return Err(ControlOpenFailure::UnauthorizedControl);
        }
        // Signed-public (GroupSigned) stores never publish digest beacons
        // (#1117, #2502), so reject them rather than trusting a writer check.
        if matches!(msg, KvSyncMessage::StateDigestBeacon { .. }) {
            return Err(ControlOpenFailure::UnauthorizedControl);
        }
        if matches!(msg, KvSyncMessage::StateRequest { .. })
            && !ctx.is_authorized_reader(&mutation.author_id)
        {
            return Err(ControlOpenFailure::UnauthorizedRequest);
        }
        if !matches!(msg, KvSyncMessage::StateRequest { .. })
            && !ctx.is_authorized_writer(&mutation.author_id)
        {
            return Err(ControlOpenFailure::UnauthorizedControl);
        }
        if changes.as_ref().map(|changes| *changes.borrow()) != authorization {
            return Err(ControlOpenFailure::AuthorizationVersion);
        }
        Ok((mutation.author_id, msg, authorization))
    }

    /// Enable on-disk snapshot persistence at `path`.
    ///
    /// Call before [`start`](Self::start) so no merged delta can land
    /// unpersisted. The caller is responsible for loading any existing
    /// snapshot BEFORE constructing this sync (see
    /// [`load_snapshot`]); this method only arms writes — and claims the
    /// path's youngest persist generation for THIS sync (#760): any older
    /// sync's still-admitted write over the same file is fenced out from
    /// this moment on.
    pub fn set_persist_path(&self, path: PathBuf) {
        if let Ok(mut guard) = self.persist.lock() {
            let owner = super::snapshot_fence::arm_persist(&path);
            *guard = Some(Arc::new(PersistCtx {
                owner,
                gate: tokio::sync::Mutex::new(None),
                degraded: std::sync::atomic::AtomicBool::new(false),
            }));
        }
    }

    /// Arm persistence through the lifecycle lease held by a high-level
    /// persistent-store constructor. A predecessor-backed or trampled lease
    /// is refused before it can supersede the current file owner.
    pub(crate) fn set_persist_path_for_open(
        &self,
        lease: &super::snapshot_fence::StoreOpenLease,
    ) -> Result<()> {
        let mut guard = self.persist.lock().map_err(|_| {
            KvError::Io(std::io::Error::other(
                "kv persistence context lock poisoned",
            ))
        })?;
        let owner = lease.arm_persist().ok_or(KvError::SnapshotSuperseded)?;
        *guard = Some(Arc::new(PersistCtx {
            owner,
            gate: tokio::sync::Mutex::new(None),
            degraded: std::sync::atomic::AtomicBool::new(false),
        }));
        Ok(())
    }

    /// Adopt the #760 open lease of a CONSTRUCTED and COMMITTED open (#765).
    ///
    /// Called by the agent's commit step — under its snapshot-lease registry
    /// lock and only after the lease's fence commit succeeded — so a sync
    /// never owns a lease whose open did not commit. Ownership lives HERE,
    /// not in any registry: the lease is released exactly when the last
    /// strong `KvStoreSync` reference drops, keeping last-handle-drop
    /// semantics intact — the [`Drop`] impl cancels the loops, and the
    /// fence entry becomes prunable once those cancelled futures drop
    /// their captured persist contexts (an asynchronous stage; the r3
    /// tests await the sync's loop exits before asserting a re-open) —
    /// while a later agent shutdown can still reach the retirement path
    /// through a weak reference to this sync.
    pub(crate) fn adopt_committed_open_lease(&self, lease: super::snapshot_fence::StoreOpenLease) {
        *self
            .open_lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(lease);
    }

    /// #765 agent-shutdown retirement for this sync's snapshot path: mark it
    /// `Retiring` through the adopted open lease and invalidate the secure
    /// context — both synchronous leaf calls, safe under any lock. The
    /// caller still cancels the loops ([`cancel_sync`](Self::cancel_sync))
    /// and completes the returned token only after its drain. `None` means
    /// there is nothing this sync may retire: an in-memory store never
    /// adopted a lease, and a lease whose lineage a successor already owns
    /// can never retire it.
    pub(crate) fn begin_shutdown_retirement(
        &self,
    ) -> Option<super::snapshot_fence::RetirementToken> {
        let lease = self
            .open_lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()?;
        let token = lease.begin_retire();
        self.invalidate_secure_context();
        token
    }

    /// Refresh and enforce the current group read policy before exposing
    /// locally cached group content. Plain stores have no group context and
    /// remain readable through their existing API.
    pub(crate) async fn authorize_local_read(&self, reader: &AgentId) -> Result<()> {
        if let Some(refresh) = self.secure_refresh.as_ref() {
            refresh().await;
        }
        if let Some(ctx) = self.secure.as_ref() {
            if !ctx.is_authorized_reader(reader) {
                return Err(KvError::Unauthorized(
                    "current group read policy denies access".to_string(),
                ));
            }
        }
        if let Some(ctx) = self.treekem_secure.as_ref() {
            if !ctx.is_authorized_reader(reader).await {
                return Err(KvError::Unauthorized(
                    "current TreeKEM group read policy denies access".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Refresh and enforce the current group writer policy before a local
    /// mutation changes in-memory or persisted state.
    pub(crate) async fn authorize_local_write(&self, writer: &AgentId) -> Result<()> {
        if let Some(refresh) = self.secure_refresh.as_ref() {
            refresh().await;
        }
        if let Some(ctx) = self.secure.as_ref() {
            if !ctx.is_authorized_writer(writer) {
                return Err(KvError::Unauthorized(
                    "current group writer policy denies mutation".to_string(),
                ));
            }
        }
        if let Some(ctx) = self.treekem_secure.as_ref() {
            if !ctx.is_authorized_writer(writer).await {
                return Err(KvError::Unauthorized(
                    "current TreeKEM group writer policy denies mutation".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Clone the armed persistence context, if any.
    fn persist_ctx(&self) -> Option<Arc<PersistCtx>> {
        self.persist.lock().ok().and_then(|g| g.clone())
    }

    /// Snapshot the store to the configured persist path (`Ok` no-op when
    /// persistence is not armed).
    ///
    /// Durability contract:
    /// - Commits are serialized per store and version-gated, so concurrent
    ///   persists can never regress durable state.
    /// - On failure the store is flagged **durability-degraded**
    ///   ([`durability_degraded`](Self::durability_degraded)): callers on the
    ///   LOCAL write path must propagate the error to the writer and MUST NOT
    ///   publish the mutation (durability before announcement); callers on
    ///   the REMOTE merge path log and continue (replication is not wedged —
    ///   peers hold the data; only this node's disk is behind).
    /// - The next successful persist (including via
    ///   [`ensure_durable`](Self::ensure_durable)) clears the flag.
    /// - #760: if a YOUNGER generation owns the snapshot path (this sync was
    ///   retired and the store re-opened), the write is refused with
    ///   [`KvError::SnapshotSuperseded`] and the degraded flag is set —
    ///   success would acknowledge bytes that were never made durable.
    ///
    /// # Errors
    ///
    /// I/O or serialization failure writing the snapshot, or
    /// [`KvError::SnapshotSuperseded`] when a younger generation owns the
    /// path.
    pub async fn persist(&self) -> Result<()> {
        match self.persist_ctx() {
            Some(ctx) => match persist_snapshot(&self.store, &ctx).await {
                Ok(PersistOutcome::Superseded) => {
                    // Caller-driven durability: fail closed (#760). The
                    // receive-path callers of `persist_snapshot` suppress
                    // this outcome instead (their merge belongs to a
                    // discarded generation).
                    ctx.degraded
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                    Err(KvError::SnapshotSuperseded)
                }
                Ok(_) => Ok(()),
                Err(e) => Err(e),
            },
            None => Ok(()),
        }
    }

    /// Permanently revoke snapshot persistence for this sync.
    ///
    /// Any in-flight write inside `write_if_owner` finishes before this
    /// returns; every later `persist()` or `ensure_durable()` fails closed
    /// with [`KvError::SnapshotSuperseded`] without touching disk.
    pub fn revoke_persistence(&self) {
        if let Some(ctx) = self.persist_ctx() {
            ctx.owner.revoke();
            ctx.degraded
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    /// True while the last snapshot attempt failed and no retry has
    /// succeeded. Local writes are refused in this state (fail-closed).
    pub fn durability_degraded(&self) -> bool {
        self.persist_ctx()
            .is_some_and(|c| c.degraded.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// If the store is durability-degraded, retry persisting the CURRENT
    /// state before any new mutation is accepted. `Ok` when not degraded,
    /// not persistent, or the retry succeeded.
    ///
    /// # Errors
    ///
    /// The retry failed — the caller must refuse the local write —
    /// including [`KvError::SnapshotSuperseded`] when a younger generation
    /// owns the path (#760).
    pub async fn ensure_durable(&self) -> Result<()> {
        match self.persist_ctx() {
            Some(ctx) if ctx.degraded.load(std::sync::atomic::Ordering::Relaxed) => {
                self.persist().await
            }
            _ => Ok(()),
        }
    }

    /// The state-sync side topic for this store.
    fn state_sync_topic(&self) -> String {
        format!("{}{}", self.topic, STATE_SYNC_TOPIC_SUFFIX)
    }

    /// Start background synchronization.
    ///
    /// Subscribes to the gossip topic and begins receiving remote deltas.
    /// Also joins the state-sync side channel: holders answer state
    /// requests by republishing their full state, and — issue #96 — a
    /// first-time joiner (empty local store) requests that state so it
    /// bootstraps keys written before it joined. Without this, only
    /// deltas published *after* subscribing ever arrive.
    pub async fn start(&self) -> Result<()> {
        self.start_with_spawner(|fut| {
            tokio::spawn(fut);
        })
        .await
    }

    /// Start background synchronization with a caller-supplied spawner.
    ///
    /// Identical to [`start`](Self::start), but routes the background loops
    /// (delta-merge listener, state-request responder, and the bounded
    /// bootstrap requester) through `spawn` instead of detaching them with
    /// `tokio::spawn`. The `Agent` passes its tracked-task spawner so these
    /// loops are registered with the `Agent::shutdown()` drain and aborted on
    /// teardown (issue #126); callers without an `Agent` use
    /// [`start`](Self::start), which detaches via `tokio::spawn` as before.
    pub async fn start_with_spawner<S>(&self, spawn: S) -> Result<()>
    where
        S: Fn(std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>>)
            + Send
            + Sync,
    {
        let mut sub = self.pubsub.subscribe(self.topic.clone()).await;
        let store = Arc::clone(&self.store);
        // #341 Phase B fail-closed startup: an encrypted store syncs ONLY
        // through the sealed path, which requires the secure context and the
        // author signing material. Refusing to start here can never degrade
        // into plaintext publication.
        let (store_is_encrypted, store_is_group_signed, store_is_treekem) = {
            let store = store.read().await;
            (
                store.is_encrypted(),
                store.is_group_signed(),
                store.is_treekem_encrypted(),
            )
        };
        let backend_mismatch = if store_is_treekem {
            self.treekem_secure.is_none() || self.secure.is_some()
        } else {
            self.secure.is_none() || self.treekem_secure.is_some()
        };
        if (store_is_encrypted || store_is_group_signed)
            && (backend_mismatch || self.author_signing.is_none())
        {
            return Err(KvError::SecureRecord(
                "encrypted store sync requires an attached secure context and author \
                 signing material (set_secure_context + set_author_signing) before start"
                    .to_string(),
            ));
        }
        if store_is_encrypted
            && self.secure_refresh.is_some()
            && self.gss_publication_gate.is_none()
        {
            return Err(KvError::SecureRecord(
                "authoritative GSS refresh requires a publication gate".to_string(),
            ));
        }
        // Capture the encrypted-path handles once: the policy is
        // creation-fixed, so a stale snapshot cannot drift mid-life.
        let listener_secure = self.secure.clone();
        let listener_treekem = self.treekem_secure.clone();
        let listener_pages = Arc::clone(&self.retained_pages);
        let listener_refresh = self.secure_refresh.clone();
        let listener_is_encrypted = store_is_encrypted;
        // Capture the bootstrap decision BEFORE any listener can merge a
        // cached delta. Otherwise a partial cache replay landing between
        // subscribe and this check could make the store non-empty and skip
        // the bootstrap state-request schedule — aged/pruned keys would
        // never arrive.
        //
        // Non-owner replicas ALWAYS bootstrap: a snapshot-restored replica
        // may have missed deltas while it was offline, and emptiness cannot
        // distinguish "fresh join" from "restored but stale" (the gossip
        // cache only replays ~60s of history). Owners are authoritative and
        // request only when EMPTY — that is snapshot-loss recovery from
        // their replicas.
        let (bootstrap_needed, is_plain_signed, local_is_owner, had_content) = {
            let s = store.read().await;
            let local_is_owner =
                self.local_agent_id.is_some() && s.owner() == self.local_agent_id.as_ref();
            let is_plain_signed = !store_is_encrypted
                && !store_is_treekem
                && !store_is_group_signed
                && matches!(s.policy(), AccessPolicy::Signed)
                && s.owner().is_some();
            let bootstrap_needed =
                store_is_encrypted || store_is_group_signed || !local_is_owner || s.is_empty();
            (
                bootstrap_needed,
                is_plain_signed,
                local_is_owner,
                !s.is_empty(),
            )
        };
        let is_plain_reconnect_topic = !store_is_encrypted
            && !store_is_treekem
            && !store_is_group_signed
            && self.secure.is_none()
            && self.treekem_secure.is_none();
        let reg_guard = is_plain_reconnect_topic
            .then(|| self.pubsub.reconnect_partners().register(had_content));
        self.registration_id.store(
            reg_guard.as_ref().map_or(0, |g| g.id()),
            std::sync::atomic::Ordering::Release,
        );
        if let Some(guard) = &reg_guard {
            guard.seed(self.joined_peers());
        }
        let public_changes = if store_is_group_signed {
            self.secure
                .as_ref()
                .and_then(|ctx| ctx.public_authorization_changes())
        } else {
            None
        };
        let public_version = public_changes.as_ref().map(|changes| *changes.borrow());
        // Defense in depth against cross-topic replay: the v2 signature covers
        // the embedded topic, but pub/sub delivery does not re-check it against
        // this subscription, so a raw-mesh participant could place a valid
        // owner-signed envelope from store A under topic B. Each listener binds
        // to the exact topic it subscribed to.
        let main_topic = self.topic.clone();
        // Snapshot the persist context once: it is armed before start() by
        // construction (set_persist_path docs), so the loops never observe a
        // late change.
        let persist_ctx = self.persist_ctx();

        let loop_persist_ctx = persist_ctx.clone();
        let listener_cancel = self.cancel.clone();
        let listener_unsubscribe = Arc::clone(&self.unsubscribe_on_cancel);
        let listener_sub_released = Arc::clone(&self.sub_loops_released);
        let listener_lifecycle = Arc::clone(&self.lifecycle);
        #[cfg(test)]
        let listener_receive_merged_test = Arc::clone(&self.receive_merged_test);
        #[cfg(test)]
        let listener_receive_rejected_test = Arc::clone(&self.receive_rejected_test);
        #[cfg(test)]
        let listener_loop_exits = Arc::clone(&self.loop_exits);
        let listener_local_peer_id = self.local_peer_id;
        // Store id snapshot for the encrypted receive path (static for the
        // store's life).
        let listener_store_id = { *store.read().await.id() };
        // StateServed evidence: written by the responder loop (which owns
        // the side-topic subscription), read by the listener (verified
        // full-replace adopt, issue #240) and the bootstrap requester
        // (convergence). Created BEFORE the loops so all three share it.
        let served_evidence = Arc::new(std::sync::Mutex::new(ServedEvidence {
            authorization: public_version,
            ..ServedEvidence::default()
        }));
        // Armed while the bootstrap requester runs or while a verified
        // divergent beacon (#1117) has it repairing: the verified
        // full-replace adopt fires exclusively in those windows. The
        // beacon re-open is reader-triggerable, but the adopt itself still
        // demands an owner-authored serve whose declared digest and entry
        // count match the served content, so a beacon alone can never
        // truncate state a converged replica legitimately holds.
        let bootstrap_active = Arc::new(std::sync::atomic::AtomicBool::new(bootstrap_needed));
        self.parked_converged
            .store(!bootstrap_needed, std::sync::atomic::Ordering::Release);
        if !bootstrap_needed {
            mark_initial_sync_arrived(&self.initial_sync_tx);
        }
        let store_is_sealed = store_is_encrypted || store_is_treekem;
        // Sealed stores watch peer beacons on all replicas; plain Signed stores
        // watch owner beacons on non-owner replicas only (#2502).
        let watch_digest_divergence = store_is_sealed || (is_plain_signed && !local_is_owner);
        let (responder_digest_divergence, requester_digest_divergence) = if watch_digest_divergence
        {
            let (tx, rx) = tokio::sync::watch::channel(0u64);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let digest_beacon_hook: Option<DigestBeaconHook> = if store_is_sealed {
            let pubsub = Arc::clone(&self.pubsub);
            let secure = self.secure.clone();
            let treekem = self.treekem_secure.clone();
            let refresh = self.secure_refresh.clone();
            let gate = self.gss_publication_gate.clone();
            let signing = self.author_signing.clone();
            // Weak like the requester's handle: a parked beacon publisher
            // must not keep the store alive past teardown.
            let store = Arc::downgrade(&self.store);
            let counters = Arc::clone(&self.state_sync_counters);
            let store_id = { *self.store.read().await.id() };
            let sync_topic = self.state_sync_topic();
            let encrypted = store_is_encrypted;
            let local_peer_id = self.local_peer_id;
            Some(Arc::new(move || {
                let (pubsub, secure, treekem, refresh, gate, signing) = (
                    Arc::clone(&pubsub),
                    secure.clone(),
                    treekem.clone(),
                    refresh.clone(),
                    gate.clone(),
                    signing.clone(),
                );
                let (store, counters) = (store.clone(), Arc::clone(&counters));
                let sync_topic = sync_topic.clone();
                Box::pin(async move {
                    let Some(store) = store.upgrade() else {
                        return;
                    };
                    let (digest, entry_count, orset_digest) = {
                        let s = store.read().await;
                        (
                            s.served_digest(),
                            s.checkpoint_pairs().len() as u32,
                            s.orset_digest().ok(),
                        )
                    };
                    let beacon = KvSyncMessage::StateDigestBeacon {
                        digest,
                        entry_count,
                        orset_digest,
                    };
                    // Same gate + deadline discipline as every other sealed
                    // control publication.
                    let _publication_guard = if encrypted {
                        match gate.as_ref() {
                            Some(gate) => Some(gate.read().await),
                            None => None,
                        }
                    } else {
                        None
                    };
                    let publication_deadline = gss_deadline(_publication_guard.is_some());
                    let serialized = if let (Some(protector), Some(signing)) =
                        (treekem.as_ref(), signing.as_ref())
                    {
                        KvStoreSync::seal_treekem_control(
                            protector,
                            signing,
                            &store_id,
                            local_peer_id,
                            &beacon,
                        )
                        .await
                    } else if let (Some(ctx), Some(signing)) = (secure.as_ref(), signing.as_ref()) {
                        within_gss_deadline(
                            KvStoreSync::seal_control_message(
                                ctx,
                                refresh.as_ref(),
                                signing,
                                &store_id,
                                local_peer_id,
                                &beacon,
                            ),
                            publication_deadline,
                        )
                        .await
                        .flatten()
                    } else {
                        None
                    };
                    let Some(serialized) = serialized else {
                        return;
                    };
                    let published = publish_with_gss_deadline(
                        pubsub.as_ref(),
                        sync_topic.clone(),
                        bytes::Bytes::from(serialized),
                        publication_deadline,
                    )
                    .await
                    .is_ok();
                    if published {
                        counters.digest_beacons_sent.fetch_add(1, Ordering::Relaxed);
                    }
                })
            }))
        } else if is_plain_signed && local_is_owner {
            let pubsub = Arc::clone(&self.pubsub);
            // Weak handle: must not retain store or persist state past teardown (#765).
            let store = Arc::downgrade(&self.store);
            let counters = Arc::clone(&self.state_sync_counters);
            let sync_topic = self.state_sync_topic();
            let local_agent_id = self.local_agent_id;
            Some(Arc::new(move || {
                let (pubsub, store, counters) =
                    (Arc::clone(&pubsub), store.clone(), Arc::clone(&counters));
                let sync_topic = sync_topic.clone();
                Box::pin(async move {
                    let Some(store) = store.upgrade() else {
                        return;
                    };
                    let (digest, entry_count) = {
                        let s = store.read().await;
                        if !matches!(s.policy(), AccessPolicy::Signed)
                            || s.owner() != local_agent_id.as_ref()
                        {
                            return;
                        }
                        (s.served_digest(), s.checkpoint_pairs().len() as u32)
                    };
                    let beacon = KvSyncMessage::StateDigestBeacon {
                        digest,
                        entry_count,
                        orset_digest: None,
                    };
                    let Ok(serialized) = bincode::serialize(&beacon) else {
                        return;
                    };
                    if pubsub
                        .publish(sync_topic, bytes::Bytes::from(serialized))
                        .await
                        .is_ok()
                    {
                        counters.digest_beacons_sent.fetch_add(1, Ordering::Relaxed);
                    }
                })
            }))
        } else {
            None
        };
        let listener_served = Arc::clone(&served_evidence);
        let listener_counters = Arc::clone(&self.state_sync_counters);
        let listener_bootstrap_active = Arc::clone(&bootstrap_active);
        let listener_pubsub = Arc::clone(&self.pubsub);
        let listener_signing = self.author_signing.clone();
        let listener_gate = self.gss_publication_gate.clone();
        let listener_state_topic = self.state_sync_topic();
        let listener_repair = Arc::clone(&self.retained_image_repair);
        let listener_parked_converged = Arc::clone(&self.parked_converged);
        let listener_initial_sync = Arc::clone(&self.initial_sync_tx);
        let listener_joined_peers = Arc::clone(&self.joined_peers);
        let listener_local_agent_id = self.local_agent_id;
        let listener_reg = reg_guard.clone();
        #[cfg(test)]
        let listener_prune_wait_override = Arc::clone(&self.retained_prune_wait_override);
        #[cfg(test)]
        let listener_retry_override = Arc::clone(&self.retained_repair_retry_override);
        #[cfg(test)]
        let listener_fail_publishes = Arc::clone(&self.fail_retained_repair_publishes);
        #[cfg(test)]
        let listener_repair_started = Arc::clone(&self.retained_repair_started);
        // #765 r4: the loop-exit tracker wraps the WHOLE loop future, so
        // termination is recorded only after this future — and every
        // capture it holds, including the persist context — is destroyed
        // (see `TrackedLoopFuture`).
        let listener_loop = async move {
            loop {
                // #1117: a partial retained image that ages out is counted
                // and re-requested here, before the next recv wait. The
                // same reap runs when the inflight deadline fires with no
                // further page. A second attempt waits out the holder
                // cooldown. This is not the ADR 0092 digest beacon.
                if listener_cancel.is_cancelled() {
                    break;
                }
                if matches!(
                    reap_pruned_retained_images(&RetainedPruneRepair {
                        pages: &listener_pages,
                        counters: &listener_counters,
                        repair_state: &listener_repair,
                        pubsub: listener_pubsub.as_ref(),
                        state_sync_topic: &listener_state_topic,
                        local_peer_id: listener_local_peer_id,
                        store_id: &listener_store_id,
                        secure: listener_secure.as_ref(),
                        treekem: listener_treekem.as_ref(),
                        refresh: listener_refresh.as_ref(),
                        gate: listener_gate.as_ref(),
                        signing: listener_signing.as_ref(),
                        encrypted: listener_is_encrypted,
                        parked_converged: listener_parked_converged.as_ref(),
                        cancel: &listener_cancel,
                        #[cfg(test)]
                        retry_override: listener_retry_override.as_ref(),
                        #[cfg(test)]
                        fail_publishes: listener_fail_publishes.as_ref(),
                        #[cfg(test)]
                        repair_started: listener_repair_started.as_ref(),
                    })
                    .await,
                    RetainedRepairPoll::Cancelled
                ) {
                    break;
                }
                let retry_at = lock_retained_repair(&listener_repair).retry_deadline();
                let prune_at = listener_pages
                    .lock()
                    .ok()
                    .and_then(|pool| pool.next_prune_deadline());
                #[cfg(test)]
                let prune_override = {
                    let millis = listener_prune_wait_override.load(Ordering::Relaxed);
                    (millis > 0 && prune_at.is_some())
                        .then_some(std::time::Duration::from_millis(millis))
                };
                let retry_wait = async {
                    match retry_at {
                        Some(deadline) => tokio::time::sleep(wake_after(deadline)).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                let prune_wait = async {
                    #[cfg(test)]
                    if let Some(wait) = prune_override {
                        tokio::time::sleep(wait).await;
                        return;
                    }
                    match prune_at {
                        Some(deadline) => tokio::time::sleep(wake_after(deadline)).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::pin!(retry_wait);
                tokio::pin!(prune_wait);
                let msg = tokio::select! {
                    // Cancel-first (#757): an unbiased select picks at
                    // random when a queued message and the cancel are both
                    // ready, so a retired sync still merged and persisted.
                    biased;
                    // cancel_sync tears down every loop (round-4 review) —
                    // recv alone would keep this listener alive until
                    // daemon shutdown.
                    () = listener_cancel.cancelled() => break,
                    () = &mut retry_wait, if retry_at.is_some() => continue,
                    () = &mut prune_wait, if prune_at.is_some() => continue,
                    msg = sub.recv() => msg,
                };
                let Some(msg) = msg else {
                    // The main-topic subscription is gone: this sync can no
                    // longer replicate, so it is half-dead — self-cancel so
                    // the sibling loops (in particular the INFINITE
                    // bootstrap requester) never outlive it (parallel-review
                    // finding: a dead sibling must not leave the requester
                    // chattering at capped cadence forever).
                    listener_cancel.cancel();
                    break;
                };
                if msg.topic != main_topic {
                    // Cross-topic replay defense: ignore envelopes not on our
                    // subscribed topic (see start_with_spawner).
                    continue;
                }
                // #757 lifecycle fence: held to the end of this iteration, so
                // the merge AND its snapshot write are one section a draining
                // retire waits out. The cancel check is under the lock: once
                // cancelled, no new section can start. Nothing below is ever
                // dropped mid-flight — the TreeKEM path advances a receive
                // ratchet that must reach its persist/rollback.
                let _lifecycle = listener_lifecycle.lock().await;
                if listener_cancel.is_cancelled() {
                    break;
                }
                // #341 Phase B: an encrypted store takes the SEALED path —
                // the payload is an EncryptedKvStoreRecordV1, and a plaintext
                // delta can never decode, verify, or merge here.
                if let Some(protector) = listener_treekem.as_ref() {
                    let merged = Self::merge_treekem_record_counted(
                        protector,
                        &store,
                        &listener_store_id,
                        listener_local_peer_id,
                        &msg.payload,
                        &listener_pages,
                        Some(&listener_counters),
                    )
                    .await;
                    if merged {
                        mark_initial_sync_arrived(&listener_initial_sync);
                        if let Some(ctx) = loop_persist_ctx.as_ref() {
                            let _ = persist_snapshot(&store, ctx).await;
                        }
                    }
                    #[cfg(test)]
                    if !merged {
                        listener_receive_rejected_test.notify_one();
                    }
                    continue;
                } else if let Some(ctx) = listener_secure.as_ref() {
                    let merged = if listener_is_encrypted {
                        Self::merge_encrypted_record_counted(
                            ctx,
                            listener_refresh.as_ref(),
                            &store,
                            &listener_store_id,
                            listener_local_peer_id,
                            &msg.payload,
                            &listener_pages,
                            Some(&listener_counters),
                        )
                        .await
                    } else {
                        trace_group_signed_record(
                            "receive_before_verification",
                            "unknown",
                            &listener_store_id,
                            &msg.payload,
                        );
                        Self::merge_group_signed_record_counted(
                            ctx,
                            listener_refresh.as_ref(),
                            &store,
                            &listener_store_id,
                            listener_local_peer_id,
                            &msg.payload,
                            &listener_pages,
                            Some(&listener_counters),
                        )
                        .await
                    };
                    if merged {
                        listener_counters.note_remote_merge();
                        mark_initial_sync_arrived(&listener_initial_sync);
                        if let Some(ctx) = loop_persist_ctx.as_ref() {
                            let _ = persist_snapshot(&store, ctx).await;
                        }
                    }
                    #[cfg(test)]
                    if !merged && listener_is_encrypted {
                        listener_receive_rejected_test.notify_one();
                    }
                    continue;
                }
                let decoded = decode_delta::<KvStoreDelta>(&msg.payload);
                match decoded {
                    Ok((peer_id, delta)) => {
                        let (merged, initial_sync_arrived) = {
                            let mut s = store.write().await;
                            // `sender` is only a claim until the envelope
                            // signature verifies. An unverified delta merges
                            // as anonymous, so it holds no write authority.
                            let writer = msg.sender.as_ref().filter(|_| msg.verified);
                            match s.merge_delta_with_outcome(&delta, peer_id, writer) {
                                Ok(MergeOutcome::Rejected(_)) => {
                                    #[cfg(test)]
                                    listener_receive_rejected_test.notify_one();
                                    (false, false)
                                }
                                Ok(MergeOutcome::MetadataOnly) => (true, false),
                                Ok(MergeOutcome::SubsumedCheckpoint) => {
                                    if msg.verified {
                                        if let Some(sender) = msg.sender {
                                            record_joined_peer(
                                                &listener_joined_peers,
                                                listener_local_agent_id,
                                                sender,
                                            );
                                            if let Some(guard) = &listener_reg {
                                                guard.record(sender);
                                            }
                                        }
                                    }
                                    (false, true)
                                }
                                Ok(MergeOutcome::Applied) => {
                                    if msg.verified {
                                        if let Some(sender) = msg.sender {
                                            record_joined_peer(
                                                &listener_joined_peers,
                                                listener_local_agent_id,
                                                sender,
                                            );
                                            if let Some(guard) = &listener_reg {
                                                guard.record(sender);
                                            }
                                        }
                                    }
                                    // Digest-verified full-replace adopt
                                    // (issue #240, checkpoint-less deletion
                                    // cold-sync): while bootstrapping, when
                                    // the sender's latest v2 declaration
                                    // matches this delta's served content
                                    // (digest AND entry count), the delta IS
                                    // that holder's complete state — prune
                                    // local keys it does not carry. Gated on
                                    // the sender being an AUTHORIZED writer:
                                    // merge_delta silently ignores
                                    // unauthorized deltas, and the prune
                                    // must not apply what the merge would
                                    // not. Without verification any holder
                                    // could truncate local state at will.
                                    // Checkpointed replacement is handled atomically by
                                    // merge_delta_with_outcome. A digest declaration
                                    // carries no freshness and must never override that
                                    // checkpoint/HWM (including a stale rejected serve).
                                    // Keep this decision, merge and prune under `s`.
                                    if delta.owner_checkpoint.is_none()
                                        && s.highest_checkpoint_seq == 0
                                        && listener_bootstrap_active
                                            .load(std::sync::atomic::Ordering::Relaxed)
                                    {
                                        let declared = listener_served
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                                            .digests
                                            .get(&peer_id)
                                            .copied();
                                        if let Some(declared) = declared {
                                            // Prune authority (F2,
                                            // fix-loop): absence from a
                                            // verified serve proves
                                            // deletion ONLY when the
                                            // sender is the SOLE possible
                                            // content author. Under
                                            // Signed that is the anchored
                                            // owner — and every key this
                                            // replica can hold was
                                            // admitted under that same
                                            // auth (or an owner-signed
                                            // checkpoint), so the owner's
                                            // serve is complete about all
                                            // of them. Under Allowlisted
                                            // the owner's serve can be
                                            // legitimately incomplete
                                            // about co-writers' keys (an
                                            // owner that has not merged
                                            // an allowlisted write would
                                            // otherwise TRUNCATE it), so
                                            // pruning is disabled there —
                                            // deletions still propagate
                                            // via live `removed` deltas,
                                            // and the digest mismatch
                                            // resolves when the owner
                                            // absorbs the co-write and
                                            // re-serves. (The review's
                                            // alternative count guard —
                                            // prune only when local-count
                                            // <= declared-count — was
                                            // rejected: the residual-2
                                            // stale replica is exactly a
                                            // local SUPERSET of the serve,
                                            // so that rule disables
                                            // pruning precisely where
                                            // deletion cold-sync needs
                                            // it.)
                                            let sole_author =
                                                matches!(s.policy(), AccessPolicy::Signed)
                                                    && writer.is_some()
                                                    && s.owner() == writer;
                                            if sole_author
                                                && delta.added.len()
                                                    == declared.entry_count as usize
                                                && delta
                                                    .served_digest(s.id())
                                                    .is_some_and(|dg| dg == declared.digest)
                                            {
                                                let pruned = s.prune_to_served_set(&delta);
                                                if pruned > 0 {
                                                    tracing::info!(
                                                        "pruned {pruned} stale key(s) after \
                                                         digest-verified full serve for store {}",
                                                        s.id()
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    (true, true)
                                }
                                Err(e) => {
                                    // #1970: counted for parity with the
                                    // sealed receive paths — only
                                    // group-image stores raise the typed
                                    // bound, so a plain store never hits it.
                                    if matches!(e, KvError::StoreFull { .. }) {
                                        listener_counters.note_refused_store_full_merge();
                                    }
                                    tracing::warn!("Failed to merge KvStore delta: {e}");
                                    (false, false)
                                }
                            }
                        };
                        if initial_sync_arrived {
                            mark_initial_sync_arrived(&listener_initial_sync);
                        }
                        // Persist OUTSIDE the write guard so disk latency
                        // never blocks other writers. A failure flags the
                        // store durability-degraded (persist_snapshot logs);
                        // remote merges continue — replication must not
                        // wedge on this node's disk.
                        if merged {
                            listener_counters.note_remote_merge();
                            #[cfg(test)]
                            listener_receive_merged_test.notify_one();
                            if let Some(ctx) = loop_persist_ctx.as_ref() {
                                let _ = persist_snapshot(&store, ctx).await;
                            }
                        }
                    }
                    Err(e) => {
                        // #1604: an unknown variant (for example a newer
                        // `AccessPolicy`) is counted as well as logged.
                        let e = crate::wire_compat::classify_bincode("KvStoreDelta", &e);
                        tracing::warn!("Failed to deserialize KvStore delta: {e}");
                    }
                }
            }
            if listener_unsubscribe.load(Ordering::Acquire) {
                sub.close_and_unsubscribe().await;
            }
            listener_sub_released.send_modify(|n| *n += 1);
        };
        self.started_sub_loops.fetch_add(1, Ordering::AcqRel);
        #[cfg(test)]
        let listener_loop = TrackedLoopFuture::wrap(listener_loop_exits, listener_loop);
        spawn(Box::pin(listener_loop));

        // Responder + ownership listener on the state-sync side topic.
        //
        // StateRequest: holders with non-empty state answer by republishing
        // their full state as a regular delta on the main topic. CRDT merge
        // makes duplicate responses from multiple holders harmless
        // (idempotent), so no response suppression is needed at current mesh
        // sizes. Additionally, if this node is the store OWNER it publishes
        // an OwnerAnnounce (regardless of emptiness) so joined replicas can
        // learn the authoritative owner and policy.
        //
        // OwnerAnnounce: a replica with an unknown owner adopts the owner
        // and policy — but only when the announcement's pub/sub-verified
        // sender is the claimed owner itself (see KvSyncMessage docs).
        let mut sync_sub = self.pubsub.subscribe(self.state_sync_topic()).await;
        let responder_store = Arc::clone(&self.store);
        let responder_counters = Arc::clone(&self.state_sync_counters);
        let responder_persist_ctx = persist_ctx.clone();
        let responder_pubsub = Arc::clone(&self.pubsub);
        let responder_topic = self.topic.clone();
        let sync_topic = self.state_sync_topic();
        let local_peer_id = self.local_peer_id;
        let responder_joined_peers = Arc::clone(&self.joined_peers);
        let responder_reg = reg_guard.clone();
        let local_agent_id = self.local_agent_id;
        let responder_served = Arc::clone(&served_evidence);
        let responder_cancel = self.cancel.clone();
        let responder_unsubscribe = Arc::clone(&self.unsubscribe_on_cancel);
        let responder_sub_released = Arc::clone(&self.sub_loops_released);
        let responder_parked_converged = Arc::clone(&self.parked_converged);
        let responder_initial_sync = Arc::clone(&self.initial_sync_tx);
        let responder_lifecycle = Arc::clone(&self.lifecycle);
        // Encrypted-path handles (#341 Phase B): Some together whenever the
        // store is encrypted (enforced by the startup guard above).
        let responder_secure = self.secure.clone();
        let responder_public_changes = public_changes.clone();
        let responder_treekem = self.treekem_secure.clone();
        let responder_refresh = self.secure_refresh.clone();
        let responder_gss_publication_gate = self.gss_publication_gate.clone();
        let responder_signing = self.author_signing.clone();
        let responder_is_encrypted = store_is_encrypted;
        let responder_is_group_signed = store_is_group_signed;
        let responder_uses_retained = responder_is_encrypted || responder_is_group_signed;
        let responder_store_id = { *self.store.read().await.id() };
        #[cfg(test)]
        let responder_loop_exits = Arc::clone(&self.loop_exits);
        #[cfg(test)]
        let responder_holdoff_override = Arc::clone(&self.state_serve_holdoff_override);
        #[cfg(test)]
        let responder_state_served_test = Arc::clone(&self.responder_state_served_test);
        // #765 r4: the loop-exit tracker wraps the WHOLE loop future, so
        // termination is recorded only after this future — and every
        // capture it holds, including the persist context — is destroyed
        // (see `TrackedLoopFuture`).
        let responder_loop = async move {
            // Response-storm damping (issue #238 review): one full-state
            // response per cooldown window, regardless of how many replicas
            // are requesting — the response is a broadcast, so it serves
            // them all.
            let mut last_full_response: Option<tokio::time::Instant> = None;
            let mut pending_serve: Option<tokio::time::Instant> = None;
            // Beacon-wake damping (#1117): a lasting difference that this
            // replica's repair cannot close (pruning off, or a checkpointed
            // store where the prune-adopt never runs) must not re-arm the
            // request tail forever.
            let mut beacon_wakes = BeaconWakeGate::default();
            loop {
                enum ResponderEvent {
                    Message(Option<crate::gossip::PubSubMessage>),
                    ServeDue,
                }
                let serve_deadline = pending_serve;
                let serve_wait = async move {
                    match serve_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::pin!(serve_wait);
                let event = tokio::select! {
                    // Cancel-first (#757), as in the listener above.
                    biased;
                    // cancel_sync tears down every loop (round-4 review).
                    () = responder_cancel.cancelled() => break,
                    msg = sync_sub.recv() => ResponderEvent::Message(msg),
                    () = &mut serve_wait, if serve_deadline.is_some() => ResponderEvent::ServeDue,
                };
                let msg = match event {
                    ResponderEvent::Message(msg) => msg,
                    ResponderEvent::ServeDue => {
                        pending_serve = None;
                        let cooled_down = last_full_response.is_some_and(|t| {
                            t.elapsed()
                                < std::time::Duration::from_secs(STATE_RESPONSE_COOLDOWN_SECS)
                        });
                        let (
                            full,
                            retained,
                            is_empty,
                            is_owner,
                            checkpoint_seq,
                            has_payload,
                            no_retained,
                            served,
                        ) = {
                            let s = responder_store.read().await;
                            let is_owner =
                                local_agent_id.is_some() && s.owner() == local_agent_id.as_ref();
                            let cp =
                                (s.highest_checkpoint_seq > 0).then_some(s.highest_checkpoint_seq);
                            let has_payload = if responder_uses_retained {
                                s.has_retained_group_history()
                            } else {
                                !s.is_empty() || s.latest_checkpoint.is_some()
                            };
                            let no_retained = responder_uses_retained
                                && !has_payload
                                && (!s.is_empty() || s.latest_checkpoint.is_some());
                            let full = if has_payload && !cooled_down && !responder_uses_retained {
                                match s.full_delta() {
                                    Ok(delta) => Some(delta),
                                    Err(error) => {
                                        tracing::warn!(%error, "cannot allocate full-state delta tags");
                                        None
                                    }
                                }
                            } else {
                                None
                            };
                            let retained = if has_payload && !cooled_down && responder_uses_retained
                            {
                                match serialize_retained_group_image(&s) {
                                    Ok(bytes) => Some(bytes),
                                    Err(error) => {
                                        if matches!(error, KvError::StoreFull { .. }) {
                                            responder_counters.note_refused_store_full_serve();
                                        }
                                        tracing::warn!(%error, "cannot serve complete group history");
                                        None
                                    }
                                }
                            } else {
                                None
                            };
                            let served = (s.served_digest(), s.checkpoint_pairs().len() as u32);
                            (
                                full,
                                retained,
                                s.is_empty(),
                                is_owner,
                                cp,
                                has_payload,
                                no_retained,
                                served,
                            )
                        };
                        if cooled_down && has_payload {
                            responder_counters
                                .rejected_cooldown
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if no_retained {
                            responder_counters
                                .rejected_no_retained
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let mut markers: Vec<KvSyncMessage> = Vec::new();
                        if let Some(retained) = retained {
                            let Some(signing) = responder_signing.as_ref() else {
                                responder_counters
                                    .rejected_other
                                    .fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            let published = Self::publish_retained_history_frames(
                                RetainedHistoryPublish {
                                    gate: responder_gss_publication_gate.as_ref(),
                                    seal: GroupHistorySeal {
                                        store: &responder_store,
                                        treekem: responder_treekem.as_ref(),
                                        secure: responder_secure.as_ref(),
                                        refresh: responder_refresh.as_ref(),
                                        signing,
                                        encrypted: responder_is_encrypted,
                                        local_peer_id,
                                    },
                                    pubsub: responder_pubsub.as_ref(),
                                    topic: &responder_topic,
                                    counters: Some(&responder_counters),
                                    #[cfg(test)]
                                    test_state: None,
                                },
                                &retained,
                            )
                            .await;
                            if published.is_ok() {
                                responder_counters
                                    .requests_answered
                                    .fetch_add(1, Ordering::Relaxed);
                                last_full_response = Some(tokio::time::Instant::now());
                                markers.push(KvSyncMessage::StateServedV2 {
                                    responder: local_peer_id,
                                    digest: served.0,
                                    entry_count: served.1,
                                });
                            } else if let Err(error) = published {
                                responder_counters
                                    .rejected_other
                                    .fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(%error, "cannot publish complete group history");
                            }
                        } else if let Some(full) = full {
                            let _publication_guard = if responder_is_encrypted {
                                match responder_gss_publication_gate.as_ref() {
                                    Some(gate) => Some(gate.read().await),
                                    None => None,
                                }
                            } else {
                                None
                            };
                            let publication_deadline = gss_deadline(_publication_guard.is_some());
                            let serialized = if let (Some(ctx), Some(signing)) =
                                (responder_secure.as_ref(), responder_signing.as_ref())
                            {
                                within_gss_deadline(
                                    Self::seal_publication(
                                        &responder_store,
                                        ctx,
                                        responder_refresh.as_ref(),
                                        signing,
                                        KvMutationKind::FullState,
                                        local_peer_id,
                                        &full,
                                    ),
                                    publication_deadline,
                                )
                                .await
                                .map(|result| result.map_err(|e| e.to_string()))
                                .unwrap_or_else(|| {
                                    Err("GSS full-state seal exceeded 30 seconds".to_string())
                                })
                            } else {
                                encode_delta(local_peer_id, &full).map_err(|e| e.to_string())
                            };
                            if let Ok(serialized) = serialized {
                                if let Err(e) = publish_with_gss_deadline(
                                    responder_pubsub.as_ref(),
                                    responder_topic.clone(),
                                    bytes::Bytes::from(serialized),
                                    publication_deadline,
                                )
                                .await
                                {
                                    responder_counters
                                        .rejected_other
                                        .fetch_add(1, Ordering::Relaxed);
                                    tracing::warn!("KvStore state-response publish failed: {e}");
                                } else {
                                    responder_counters
                                        .requests_answered
                                        .fetch_add(1, Ordering::Relaxed);
                                    last_full_response = Some(tokio::time::Instant::now());
                                    markers.push(KvSyncMessage::StateServed {
                                        responder: local_peer_id,
                                        empty: is_empty,
                                        checkpoint_seq,
                                    });
                                    markers.push(KvSyncMessage::StateServedV2 {
                                        responder: local_peer_id,
                                        digest: served.0,
                                        entry_count: served.1,
                                    });
                                }
                            } else {
                                responder_counters
                                    .rejected_other
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        } else if has_payload {
                            responder_counters
                                .rejected_other
                                .fetch_add(1, Ordering::Relaxed);
                        } else {
                            markers.push(KvSyncMessage::StateServedV2 {
                                responder: local_peer_id,
                                digest: served.0,
                                entry_count: 0,
                            });
                            if is_owner {
                                markers.push(KvSyncMessage::StateServed {
                                    responder: local_peer_id,
                                    empty: true,
                                    checkpoint_seq: None,
                                });
                            }
                        }
                        Self::publish_state_served_markers(
                            markers,
                            has_payload,
                            responder_is_encrypted,
                            local_peer_id,
                            &responder_store_id,
                            &sync_topic,
                            responder_pubsub.as_ref(),
                            responder_counters.as_ref(),
                            responder_gss_publication_gate.as_ref(),
                            responder_treekem.as_ref(),
                            responder_secure.as_ref(),
                            responder_refresh.as_ref(),
                            responder_signing.as_ref(),
                        )
                        .await;
                        continue;
                    }
                };
                let Some(msg) = msg else {
                    // The side-topic subscription is gone: this sync can no
                    // longer receive StateServed evidence, so the requester
                    // could never legitimately stop — self-cancel so it
                    // (and the sibling loops) never outlive the responder.
                    responder_cancel.cancel();
                    break;
                };
                if msg.topic != sync_topic {
                    // Cross-topic replay defense (see start_with_spawner).
                    continue;
                }
                // #341 Phase B: encrypted stores seal their control traffic
                // too. The verified identity is then the INNER signature's
                // author (a relay's transport sender proves nothing); the
                // plaintext path keeps the pub/sub-verified sender.
                let (sync_msg, verified_sender, verified_authorization) = if let Some(protector) =
                    responder_treekem.as_ref()
                {
                    match Self::open_treekem_control(protector, &responder_store_id, &msg.payload)
                        .await
                    {
                        Ok((author, message)) => (message, Some(author), None),
                        Err(reason) => {
                            responder_counters.record_control_failure(reason);
                            continue;
                        }
                    }
                } else if let Some(ctx) = responder_secure.as_ref() {
                    if responder_is_encrypted {
                        match Self::open_control_message_classified(
                            ctx,
                            responder_refresh.as_ref(),
                            &responder_store_id,
                            &msg.payload,
                        )
                        .await
                        {
                            Ok((author, message)) => (message, Some(author), None),
                            Err(reason) => {
                                responder_counters.record_control_failure(reason);
                                continue;
                            }
                        }
                    } else {
                        match Self::open_public_control_message_classified(
                            ctx,
                            responder_refresh.as_ref(),
                            &responder_store_id,
                            &msg.payload,
                        )
                        .await
                        {
                            Ok((author, message, version)) => (message, Some(author), version),
                            Err(reason) => {
                                responder_counters.record_control_failure(reason);
                                continue;
                            }
                        }
                    }
                } else {
                    match crate::wire_compat::decode_bincode::<KvSyncMessage>(
                        "KvSyncMessage",
                        &msg.payload,
                    ) {
                        Ok(m) => {
                            if msg.verified {
                                if let Some(sender) = msg.sender {
                                    record_joined_peer(
                                        &responder_joined_peers,
                                        local_agent_id,
                                        sender,
                                    );
                                    if let Some(guard) = &responder_reg {
                                        guard.record(sender);
                                    }
                                }
                            }
                            (m, msg.sender.filter(|_| msg.verified), None)
                        }
                        Err(_) => {
                            responder_counters
                                .rejected_verify
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                };
                match sync_msg {
                    KvSyncMessage::StateRequest { requester } => {
                        if requester == local_peer_id {
                            continue;
                        }
                        responder_counters
                            .requests_received
                            .fetch_add(1, Ordering::Relaxed);
                        if responder_is_group_signed {
                            trace_group_signed_record(
                                "state_request_received",
                                "control",
                                &responder_store_id,
                                &msg.payload,
                            );
                        }
                        // Owner: announce authoritative metadata so anchored
                        // joiners can refresh policy / confirm ownership.
                        // (Ownership itself is never learned from this — a
                        // joiner anchors its owner at construction.)
                        let announce = if responder_secure.is_some() || responder_treekem.is_some()
                        {
                            None
                        } else {
                            let s = responder_store.read().await;
                            match (local_agent_id, s.owner()) {
                                (Some(me), Some(owner)) if me == *owner => {
                                    Some(KvSyncMessage::OwnerAnnounce {
                                        owner: me,
                                        policy: s.policy().clone(),
                                        policy_version: s.policy_version(),
                                    })
                                }
                                _ => None,
                            }
                        };
                        if let Some(announce) = announce {
                            let _publication_guard = if responder_is_encrypted {
                                match responder_gss_publication_gate.as_ref() {
                                    Some(gate) => Some(gate.read().await),
                                    None => None,
                                }
                            } else {
                                None
                            };
                            let publication_deadline = gss_deadline(_publication_guard.is_some());
                            let serialized = if let (Some(ctx), Some(signing)) =
                                (responder_secure.as_ref(), responder_signing.as_ref())
                            {
                                if responder_is_encrypted {
                                    within_gss_deadline(
                                        Self::seal_control_message(
                                            ctx,
                                            responder_refresh.as_ref(),
                                            signing,
                                            &responder_store_id,
                                            local_peer_id,
                                            &announce,
                                        ),
                                        publication_deadline,
                                    )
                                    .await
                                    .flatten()
                                } else {
                                    Self::sign_public_control_message(
                                        ctx,
                                        responder_refresh.as_ref(),
                                        signing,
                                        &responder_store_id,
                                        local_peer_id,
                                        &announce,
                                    )
                                    .await
                                }
                                .ok_or_else(|| "seal failed".to_string())
                            } else {
                                bincode::serialize(&announce).map_err(|e| e.to_string())
                            };
                            match serialized {
                                Ok(serialized) => {
                                    if let Err(e) = publish_with_gss_deadline(
                                        responder_pubsub.as_ref(),
                                        sync_topic.clone(),
                                        bytes::Bytes::from(serialized),
                                        publication_deadline,
                                    )
                                    .await
                                    {
                                        tracing::warn!(
                                            "KvStore owner-announce publish failed: {e}"
                                        );
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!("KvStore owner-announce serialize failed: {e}");
                                }
                            }
                        }
                        let cooled_down = last_full_response.is_some_and(|t| {
                            t.elapsed()
                                < std::time::Duration::from_secs(STATE_RESPONSE_COOLDOWN_SECS)
                        });
                        let (is_owner, has_payload, no_retained, empty_digest) = {
                            let s = responder_store.read().await;
                            let is_owner =
                                local_agent_id.is_some() && s.owner() == local_agent_id.as_ref();
                            let has_payload = if responder_uses_retained {
                                s.has_retained_group_history()
                            } else {
                                !s.is_empty() || s.latest_checkpoint.is_some()
                            };
                            let no_retained = responder_uses_retained
                                && !has_payload
                                && (!s.is_empty() || s.latest_checkpoint.is_some());
                            (is_owner, has_payload, no_retained, s.served_digest())
                        };
                        if cooled_down && has_payload {
                            responder_counters
                                .rejected_cooldown
                                .fetch_add(1, Ordering::Relaxed);
                        } else if no_retained {
                            responder_counters
                                .rejected_no_retained
                                .fetch_add(1, Ordering::Relaxed);
                        } else if has_payload {
                            if pending_serve.is_none() {
                                #[cfg(test)]
                                let holdoff = responder_holdoff_override
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .unwrap_or_else(state_serve_holdoff);
                                #[cfg(not(test))]
                                let holdoff = state_serve_holdoff();
                                pending_serve = Some(tokio::time::Instant::now() + holdoff);
                            }
                        } else {
                            let mut markers = vec![KvSyncMessage::StateServedV2 {
                                responder: local_peer_id,
                                digest: empty_digest,
                                entry_count: 0,
                            }];
                            if is_owner {
                                markers.push(KvSyncMessage::StateServed {
                                    responder: local_peer_id,
                                    empty: true,
                                    checkpoint_seq: None,
                                });
                            }
                            Self::publish_state_served_markers(
                                markers,
                                false,
                                responder_is_encrypted,
                                local_peer_id,
                                &responder_store_id,
                                &sync_topic,
                                responder_pubsub.as_ref(),
                                responder_counters.as_ref(),
                                responder_gss_publication_gate.as_ref(),
                                responder_treekem.as_ref(),
                                responder_secure.as_ref(),
                                responder_refresh.as_ref(),
                                responder_signing.as_ref(),
                            )
                            .await;
                        }
                    }
                    KvSyncMessage::StateServed {
                        responder,
                        empty,
                        checkpoint_seq,
                    } => {
                        if responder == local_peer_id {
                            continue; // our own marker echoed back
                        }
                        // Trust note: markers steer only WHEN the bootstrap
                        // requester stops asking — never store content, and
                        // convergence is re-checked against local state
                        // (`bootstrap_converged`), so a forged marker cannot
                        // inject state. A forged NON-EMPTY marker at worst
                        // stops the tail no earlier than a real holder could
                        // (the any-holder-answers trust the protocol already
                        // has). The two evidence classes that could do real
                        // damage are trusted only from the pub/sub-verified
                        // anchored owner:
                        // - EMPTY would stop an empty replica's recovery
                        //   outright;
                        // - CHECKPOINT_SEQ is the exact convergence gate,
                        //   and a forged u64::MAX would pin the requester
                        //   at capped cadence forever while a forged low
                        //   value could retire a stale replica early
                        //   (round-3 review).
                        // Owner-marker checkpoints also self-correlate: the
                        // local high-water mark only rises by MERGING the
                        // checkpoint-bearing full delta, so satisfying the
                        // gate proves the state actually arrived. For sealed
                        // control traffic the verified identity is the INNER
                        // author (`verified_sender`), never a relay's
                        // transport sender.
                        let (owner_verified, local_empty) = {
                            let s = responder_store.read().await;
                            let anchored = s.owner().copied();
                            let owner_ok =
                                anchored.is_some() && verified_sender.as_ref() == anchored.as_ref();
                            let empty_local = if responder_uses_retained {
                                !s.has_retained_group_history()
                            } else {
                                s.is_empty()
                            };
                            (owner_ok, empty_local)
                        };
                        let Some(mut ev) = served_evidence_for_authorization(
                            &responder_served,
                            responder_public_changes.as_ref(),
                            verified_authorization,
                        ) else {
                            continue;
                        };
                        if empty {
                            if owner_verified {
                                ev.saw_owner_empty = true;
                            }
                        } else {
                            ev.saw_nonempty = true;
                        }
                        if let Some(seq) = checkpoint_seq.filter(|_| owner_verified) {
                            ev.max_checkpoint_seq = ev.max_checkpoint_seq.max(seq);
                        }
                        // An empty owner answers StateRequest with verified
                        // StateServed { empty: true } rather than a delta.
                        // Unblock join wait promptly while the scheduler keeps
                        // its full 4-slot discovery window in the background.
                        let verified_owner_empty = empty
                            && owner_verified
                            && local_empty
                            && !ev.saw_nonempty
                            && ev.max_checkpoint_seq == 0
                            && !ev.digests.values().any(|d| d.entry_count > 0);
                        drop(ev);
                        if verified_owner_empty {
                            mark_initial_sync_arrived(&responder_initial_sync);
                        }
                        #[cfg(test)]
                        responder_state_served_test.notify_one();
                    }
                    KvSyncMessage::StateServedV2 {
                        responder,
                        digest,
                        entry_count,
                    } => {
                        if responder == local_peer_id {
                            continue; // our own marker echoed back
                        }
                        // Trust note: the digest is SELF-VERIFYING — a
                        // forged declaration can only match local state
                        // that actually equals the declared content, so a
                        // forgery's worst case is the requester keeps
                        // asking (the same bound as a forged v1 marker).
                        // The verified full-replace adopt additionally
                        // requires the full-delta SENDER to be an
                        // authorized writer (see the listener), so a
                        // marker alone can never truncate anything.
                        {
                            let Some(mut ev) = served_evidence_for_authorization(
                                &responder_served,
                                responder_public_changes.as_ref(),
                                verified_authorization,
                            ) else {
                                continue;
                            };
                            ev.digests.insert(
                                responder,
                                ServedState {
                                    digest,
                                    entry_count,
                                },
                            );
                        }
                        if pending_serve.is_some() && entry_count > 0 {
                            let (local_digest, local_entries) = {
                                let s = responder_store.read().await;
                                (s.served_digest(), s.checkpoint_pairs().len() as u32)
                            };
                            if digest == local_digest && entry_count == local_entries {
                                pending_serve = None;
                                tracing::debug!(
                                    store_id = %responder_store_id,
                                    %responder,
                                    "cancelling pending StateRequest serve after matching StateServedV2"
                                );
                            }
                        }
                        #[cfg(test)]
                        responder_state_served_test.notify_one();
                    }
                    KvSyncMessage::StateDigestBeacon {
                        digest,
                        entry_count: _,
                        orset_digest,
                    } => {
                        let is_sealed = responder_treekem.is_some() || responder_is_encrypted;
                        if !is_sealed && responder_is_group_signed {
                            responder_counters
                                .rejected_unauthorized_control
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let Some(author) = verified_sender else {
                            if !is_sealed {
                                responder_counters
                                    .rejected_unauthorized_control
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        };
                        if local_agent_id.is_some_and(|me| me == author) {
                            continue; // our own beacon echoed back
                        }
                        // Wake-only by design: a beacon never feeds
                        // convergence evidence. For plain stores, only the
                        // anchored owner of an AccessPolicy::Signed store is
                        // authorized to wake replicas (#2502).
                        let (local_digest, wake) = {
                            let store = responder_store.read().await;
                            if !is_sealed
                                && (!matches!(store.policy(), AccessPolicy::Signed)
                                    || store.owner() != Some(&author))
                            {
                                responder_counters
                                    .rejected_unauthorized_control
                                    .fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            let local_digest = store.served_digest();
                            let wake = beacon_wake(
                                local_digest,
                                digest,
                                store.image_retry_due(&author),
                                orset_digest,
                                || store.orset_digest().ok(),
                            );
                            (local_digest, wake)
                        };
                        let wake = match wake {
                            // The window's one skip is spent only on a
                            // wake the gate grants.
                            BeaconWake::SkipBackoff => {
                                if beacon_wakes.would_wake(author, digest, local_digest)
                                    && responder_store.write().await.take_image_orset_skip(&author)
                                {
                                    BeaconWake::Wake
                                } else {
                                    BeaconWake::Deferred
                                }
                            }
                            other => other,
                        };
                        if wake == BeaconWake::Deferred {
                            responder_counters
                                .digest_beacon_wakes_deferred
                                .fetch_add(1, Ordering::Relaxed);
                        } else if wake == BeaconWake::Wake
                            && record_divergent_beacon(
                                &mut beacon_wakes,
                                responder_counters.as_ref(),
                                responder_digest_divergence.as_ref(),
                                author,
                                digest,
                                local_digest,
                            )
                        {
                            responder_parked_converged
                                .store(false, std::sync::atomic::Ordering::Release);
                            tracing::debug!(
                                store_id = %responder_store_id,
                                "peer digest beacon disagrees with local state; \
                                 re-entering the bounded repair tail"
                            );
                        }
                    }
                    KvSyncMessage::OwnerAnnounce {
                        owner,
                        policy,
                        policy_version,
                    } => {
                        // Only a signature-verified sender is trusted. On the
                        // plaintext path that is the pub/sub layer's verified
                        // transport sender; on the sealed path (#341 Phase B)
                        // it is the inner mutation's verified author (and the
                        // message was additionally membership-gated).
                        let Some(sender) = verified_sender else {
                            tracing::warn!(
                                "ignoring unsigned KvStore ownership announcement on {}",
                                msg.topic
                            );
                            continue;
                        };
                        if local_agent_id.is_some_and(|me| me == sender) {
                            continue; // our own announce echoed back
                        }
                        // Validate BEFORE the receive section (#757 r3): an
                        // announce that would be rejected, or change
                        // nothing, must not queue behind the listener's
                        // merge + snapshot write — it would stall the state
                        // requests behind it in this loop. `learn_ownership`
                        // re-validates under the lock below.
                        let effect = responder_store.read().await.check_ownership_announce(
                            owner,
                            &policy,
                            policy_version,
                            &sender,
                        );
                        match effect {
                            Err(e) => {
                                tracing::warn!(
                                    "rejected KvStore ownership announcement from {}: {e}",
                                    hex::encode(sender.as_bytes())
                                );
                                continue;
                            }
                            Ok(crate::kv::store::OwnershipAnnounceEffect::Stale) => continue,
                            Ok(_) => {}
                        }
                        // #757 lifecycle fence — see the listener. Scoped to
                        // this arm only: the state-serve arms publish on the
                        // network and never mutate the store.
                        let _lifecycle = responder_lifecycle.lock().await;
                        if responder_cancel.is_cancelled() {
                            break;
                        }
                        let learned = {
                            let mut s = responder_store.write().await;
                            // learn_ownership can only refresh policy (when the
                            // owner matches and policy_version is forward) or
                            // record a conflict; it never establishes ownership.
                            // AppendOnly is terminal: a downgrade announce is
                            // rejected inside learn_ownership regardless of
                            // policy_version.
                            match s.learn_ownership(owner, policy, policy_version, &sender) {
                                Ok(()) => {
                                    tracing::info!(
                                        "KvStore {} processed owner announce from {} (policy {}, version {})",
                                        s.id(),
                                        hex::encode(owner.as_bytes()),
                                        s.policy(),
                                        s.policy_version()
                                    );
                                    true
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        "rejected KvStore ownership announcement from {}: {e}",
                                        hex::encode(sender.as_bytes())
                                    );
                                    false
                                }
                            }
                        };
                        // A policy refresh mutates durable state — persist it
                        // (outside the write guard).
                        if learned {
                            if let Some(ctx) = responder_persist_ctx.as_ref() {
                                let _ = persist_snapshot(&responder_store, ctx).await;
                            }
                        }
                    }
                }
            }
            if responder_unsubscribe.load(Ordering::Acquire) {
                sync_sub.close_and_unsubscribe().await;
            }
            responder_sub_released.send_modify(|n| *n += 1);
        };
        self.started_sub_loops.fetch_add(1, Ordering::AcqRel);
        #[cfg(test)]
        let responder_loop = TrackedLoopFuture::wrap(responder_loop_exits, responder_loop);
        spawn(Box::pin(responder_loop));

        // Bootstrap requester: a first-time joiner starts with an empty
        // store and has no other way to learn keys written before it
        // subscribed (the gossip message cache only replays ~60s, and
        // pruning on busy topics removes older deltas entirely). Ask
        // holders to republish. The requester stops only after verified
        // served evidence matches local state; a partial cache replay cannot
        // satisfy that gate. After the cold retry window, an infinite
        // backoff tail keeps
        // asking while the store is STILL EMPTY (issue #238): holders
        // answer only reactively, so a replica whose requests all fired
        // while the owner was offline would otherwise stay a zombie
        // forever. The tail self-terminates the moment any state merges
        // (the owner's full-delta response also carries its checkpoint,
        // so policy converges with the data). Requests and the full-delta
        // responses they trigger are idempotent CRDT merges, so the
        // chatter is harmless; a genuinely-new empty store costs one tiny
        // side-topic message per backoff interval until its first write.
        if bootstrap_needed || (is_plain_signed && local_is_owner) {
            let requester_pubsub = Arc::clone(&self.pubsub);
            let _requester_reg = reg_guard.clone();
            let requester_counters = Arc::clone(&self.state_sync_counters);
            let sync_topic = self.state_sync_topic();
            // Weak: the requester must not keep the store alive on its own.
            // (Belt-and-braces — the sibling loops hold strong Arcs, so the
            // authoritative kill switch is `stopped` + `bootstrap_cancel` below.)
            let requester_store = Arc::downgrade(&self.store);
            let stopped = Arc::clone(&self.stopped);
            let bootstrap_cancel = self.bootstrap_cancel.clone();
            let requester_cancel = self.cancel.clone();
            let requester_served = Arc::clone(&served_evidence);
            let requester_bootstrap_active = Arc::clone(&bootstrap_active);
            // Encrypted-path handles: StateRequest is SEALED for encrypted
            // stores, so only members can trigger full-state broadcasts.
            let requester_secure = self.secure.clone();
            let requester_treekem = self.treekem_secure.clone();
            let requester_refresh = self.secure_refresh.clone();
            let requester_gss_publication_gate = self.gss_publication_gate.clone();
            let requester_signing = self.author_signing.clone();
            let requester_store_id = { *self.store.read().await.id() };
            let requester_is_encrypted = store_is_encrypted;
            let requester_public_changes = public_changes;
            let requester_digest_beacon = digest_beacon_hook;
            // #2522: every replica of a sealed store declares its digest, so
            // without the idle back-off an idle store of N replicas costs N
            // sealed, ML-DSA-signed beacons per 30 s for as long as it is
            // open. A replica whose digest has not moved since its last
            // beacon has nothing new to declare; one whose digest moved is
            // back on the 30 s cadence at its next tick.
            let requester_beacon_idle_backoff =
                store_is_sealed || (is_plain_signed && local_is_owner);
            let requester_send_immediate = is_plain_reconnect_topic && !local_is_owner;
            let requester_start_parked = !bootstrap_needed;
            let requester_parked_converged = Arc::clone(&self.parked_converged);
            let requester_initial_sync = Arc::clone(&self.initial_sync_tx);
            #[cfg(test)]
            let requester_loop_exits = Arc::clone(&self.loop_exits);
            // #765 r4: the loop-exit tracker wraps the WHOLE loop future,
            // so termination is recorded only after this future — and
            // every capture it holds — is destroyed (see
            // `TrackedLoopFuture`).
            let requester_loop = async move {
                let _requester_reg = _requester_reg;
                // Disarms the adopt window on ANY exit (converged, silenced,
                // cancelled, torn down) — the listener's verified
                // full-replace adopt must never fire outside bootstrap.
                let _guard = BootstrapGuard(Arc::clone(&requester_bootstrap_active));
                // Plain non-owner joiners can converge initial keys via PlumTree
                // IHAVE/GRAFT before the ~1 s slot-0 delay elapses; send one
                // immediate StateRequest so the holder records the read-only
                // partner before a fast disconnect.
                if requester_send_immediate
                    && !stopped.load(Ordering::Relaxed)
                    && !requester_cancel.is_cancelled()
                    && !bootstrap_cancel.is_cancelled()
                {
                    let request = KvSyncMessage::StateRequest {
                        requester: local_peer_id,
                    };
                    if let Ok(serialized) = bincode::serialize(&request) {
                        let wire = bytes::Bytes::from(serialized);
                        let result = tokio::select! {
                            biased;
                            () = requester_cancel.cancelled() => return,
                            () = bootstrap_cancel.cancelled() => return,
                            result = requester_pubsub.publish(sync_topic.clone(), wire) => result,
                        };
                        if let Err(e) = result {
                            tracing::debug!("KvStore initial state-request publish failed: {e}");
                        } else {
                            requester_counters
                                .requests_sent
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                let mut schedule = RequestSlotScheduler::new(requester_public_changes)
                    .with_parked_converged(requester_parked_converged)
                    .with_initial_sync(requester_initial_sync);
                if requester_digest_beacon.is_some() || requester_digest_divergence.is_some() {
                    schedule = schedule
                        .with_digest_beacon(requester_digest_beacon, requester_digest_divergence);
                    if requester_beacon_idle_backoff {
                        schedule = schedule.with_digest_beacon_idle_backoff();
                    }
                }
                if requester_start_parked {
                    schedule = schedule.start_parked();
                }
                if requester_is_encrypted {
                    if let (Some(ctx), Some(signing)) =
                        (requester_secure.as_ref(), requester_signing.as_ref())
                    {
                        schedule =
                            schedule.with_encrypted_reader(Arc::clone(ctx), signing.agent_id);
                    }
                }
                while schedule
                    .next_slot(RequestSlotContext {
                        cancel: &requester_cancel,
                        bootstrap_cancel: &bootstrap_cancel,
                        stopped: &stopped,
                        refresh: requester_refresh.as_ref(),
                        evidence: &requester_served,
                        store: &requester_store,
                        bootstrap_active: &requester_bootstrap_active,
                    })
                    .await
                {
                    let request = KvSyncMessage::StateRequest {
                        requester: local_peer_id,
                    };
                    let _publication_guard = if requester_is_encrypted {
                        match requester_gss_publication_gate.as_ref() {
                            Some(gate) => Some(gate.read().await),
                            None => None,
                        }
                    } else {
                        None
                    };
                    let publication_deadline = gss_deadline(_publication_guard.is_some());
                    let serialized = if let (Some(protector), Some(signing)) =
                        (requester_treekem.as_ref(), requester_signing.as_ref())
                    {
                        Self::seal_treekem_control(
                            protector,
                            signing,
                            &requester_store_id,
                            local_peer_id,
                            &request,
                        )
                        .await
                    } else if let (Some(ctx), Some(signing)) =
                        (requester_secure.as_ref(), requester_signing.as_ref())
                    {
                        // #341 Phase B: sealed state request — non-members
                        // cannot even trigger a full-state broadcast.
                        if requester_is_encrypted {
                            within_gss_deadline(
                                Self::seal_control_message(
                                    ctx,
                                    requester_refresh.as_ref(),
                                    signing,
                                    &requester_store_id,
                                    local_peer_id,
                                    &request,
                                ),
                                publication_deadline,
                            )
                            .await
                            .flatten()
                        } else {
                            Self::sign_public_control_message(
                                ctx,
                                requester_refresh.as_ref(),
                                signing,
                                &requester_store_id,
                                local_peer_id,
                                &request,
                            )
                            .await
                        }
                    } else {
                        bincode::serialize(&request).ok()
                    };
                    let Some(serialized) = serialized else {
                        requester_counters
                            .request_seal_failed
                            .fetch_add(1, Ordering::Relaxed);
                        // The store can open before its group membership is
                        // learned. A failed seal uses this slot, but the next
                        // slot must retry against the refreshed context.
                        tracing::debug!(
                            store_id = %requester_store_id,
                            requester = %local_peer_id,
                            "state request unavailable; waiting for reader authorization or sealing context"
                        );
                        schedule.request_unavailable();
                        continue;
                    };
                    schedule.waiting_for_membership = false;
                    let wire = bytes::Bytes::from(serialized);
                    if requester_secure.is_some()
                        && requester_treekem.is_none()
                        && !requester_is_encrypted
                    {
                        trace_group_signed_record(
                            "state_request_publish_attempted",
                            "control",
                            &requester_store_id,
                            &wire,
                        );
                    }
                    let result = tokio::select! {
                        biased;
                        () = requester_cancel.cancelled() => return,
                        () = bootstrap_cancel.cancelled() => return,
                        result = publish_with_gss_deadline(requester_pubsub.as_ref(), sync_topic.clone(), wire.clone(), publication_deadline) => result,
                    };
                    if requester_secure.is_some()
                        && requester_treekem.is_none()
                        && !requester_is_encrypted
                    {
                        trace_group_signed_record(
                            if result.is_ok() {
                                "state_request_publish_api_ok"
                            } else {
                                "state_request_publish_failed"
                            },
                            "control",
                            &requester_store_id,
                            &wire,
                        );
                    }
                    if let Err(e) = result {
                        tracing::debug!("KvStore state-request publish failed: {e}");
                    } else {
                        requester_counters
                            .requests_sent
                            .fetch_add(1, Ordering::Relaxed);
                        schedule.request_published();
                    }
                }
            };
            #[cfg(test)]
            let requester_loop = TrackedLoopFuture::wrap(requester_loop_exits, requester_loop);
            spawn(Box::pin(requester_loop));
        }

        Ok(())
    }

    /// Silence ONLY this sync's bootstrap requester (its schedule is
    /// infinite while unconverged — issue #238), leaving the listener and
    /// responder loops serving.
    ///
    /// Use when the replica should keep replicating but never generate
    /// bootstrap chatter (e.g. an authoritative holder in a single-identity
    /// test harness). Discarded handles want [`cancel_sync`](Self::cancel_sync).
    pub fn silence_bootstrap(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.bootstrap_cancel.cancel();
    }

    /// Ask the group for current state after this GSS-encrypted store's key
    /// re-armed (#1266), outside the bootstrap schedule.
    ///
    /// A sealed record that arrives while this replica has no secret for the
    /// current epoch cannot be opened, so the listener drops it. Once the
    /// bootstrap requester has converged, nothing asks for that record
    /// again. The daemon calls this once when the store's key re-arms. It
    /// sends the existing sealed `StateRequest`; holders answer with their
    /// existing sealed full-state serve at the current epoch.
    ///
    /// Bounded: exactly `KEY_GAP_REPAIR_ATTEMPTS` requests. A holder that
    /// served a full state less than `STATE_RESPONSE_COOLDOWN_SECS` ago
    /// suppresses a request, and nothing on the side topic proves that this
    /// replica received the state: a `StateServed` marker can be late, can
    /// describe a serve this replica dropped while keyless, and an empty
    /// holder sends one without serving anything. So the retry is
    /// unconditional: `KEY_GAP_REPAIR_RETRY_AFTER` after the first request
    /// (past every holder's cooldown), this re-authorizes, re-seals and
    /// sends exactly one more. Every wait ends when the sync is cancelled
    /// (retire, shutdown).
    ///
    /// Returns the number of requests published.
    ///
    /// # Errors
    ///
    /// Returns an error for a store that is not GSS-encrypted, or when a
    /// publish fails.
    pub(crate) async fn request_state_repair(&self) -> Result<u8> {
        let cancel = self.cancel.clone();
        tokio::select! {
            biased;
            () = cancel.cancelled() => Ok(0),
            result = self.request_state_repair_attempts() => result,
        }
    }

    async fn request_state_repair_attempts(&self) -> Result<u8> {
        let (Some(ctx), Some(signing)) = (self.secure.as_ref(), self.author_signing.as_ref())
        else {
            return Err(KvError::Unauthorized(
                "state repair needs a GSS-encrypted store".to_string(),
            ));
        };
        let (encrypted, store_id) = {
            let store = self.store.read().await;
            (store.is_encrypted(), *store.id())
        };
        if !encrypted || self.treekem_secure.is_some() {
            return Err(KvError::Unauthorized(
                "state repair needs a GSS-encrypted store".to_string(),
            ));
        }
        let mut published = 0u8;
        for attempt in 0..KEY_GAP_REPAIR_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(KEY_GAP_REPAIR_RETRY_AFTER).await;
            }
            if !self
                .publish_state_repair_request(ctx, signing, &store_id)
                .await?
            {
                break;
            }
            published = published.saturating_add(1);
        }
        Ok(published)
    }

    /// Authorize, seal and publish one `StateRequest` under the GSS
    /// publication gate. `Ok(false)` when it cannot be sealed (the local
    /// agent is no current reader, or holds no key).
    async fn publish_state_repair_request(
        &self,
        ctx: &SharedKvSecureContext,
        signing: &Arc<AuthorSigning>,
        store_id: &KvStoreId,
    ) -> Result<bool> {
        let request = KvSyncMessage::StateRequest {
            requester: self.local_peer_id,
        };
        let _publication_guard = match self.gss_publication_gate.as_ref() {
            Some(gate) => Some(gate.read().await),
            None => None,
        };
        let deadline = gss_deadline(_publication_guard.is_some());
        let sealed = within_gss_deadline(
            Self::seal_control_message(
                ctx,
                self.secure_refresh.as_ref(),
                signing,
                store_id,
                self.local_peer_id,
                &request,
            ),
            deadline,
        )
        .await
        .flatten();
        let Some(sealed) = sealed else {
            self.state_sync_counters
                .request_seal_failed
                .fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        };
        publish_with_gss_deadline(
            self.pubsub.as_ref(),
            self.state_sync_topic(),
            bytes::Bytes::from(sealed),
            deadline,
        )
        .await
        .map_err(|e| KvError::Gossip(format!("state repair request publish failed: {e}")))?;
        self.state_sync_counters
            .requests_sent
            .fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    /// Tear down ALL of this sync's background loops (delta listener,
    /// state-request responder, bootstrap requester) WITHOUT touching topic
    /// subscriptions.
    ///
    /// This is the correct teardown for a discarded handle inside a daemon:
    /// `PubSubManager::unsubscribe` (what [`stop`](Self::stop) does) removes
    /// the ENTIRE topic — including subscriptions owned by other components
    /// that legally share the topic string. Ending the loops drops their
    /// `Subscription` receivers, so the pub/sub layer prunes the closed
    /// senders on its next delivery.
    pub fn cancel_sync(&self) {
        self.cancel.cancel();
    }

    /// Whether receive sections of THIS sync run a TreeKEM protector. Such a
    /// section can wait on locks the protector takes (in the daemon: the
    /// group membership guard) while holding the lifecycle lock, so a caller
    /// holding one of those must not drain it (#757).
    pub fn has_treekem_protector(&self) -> bool {
        self.treekem_secure.is_some()
    }

    /// [`cancel_sync`](Self::cancel_sync), then wait out any receive-path
    /// section already running (#757).
    ///
    /// When this returns, no background merge, ownership update or snapshot
    /// write for this store is in flight, and none can start. (Read-only
    /// state serves and the requester's publish are outside the fence — see
    /// the `lifecycle` field.) `cancel_sync` alone is only a request: ONE
    /// section that already passed its cancel check still completes,
    /// including its snapshot write, possibly after `cancel_sync` returned.
    ///
    /// Must NOT be awaited while holding any lock a section takes — the
    /// group membership guard (TreeKEM stores), `named_groups`, `kv_stores`,
    /// this store's own guard, or its persist gate — nor from inside the
    /// secure-refresh hook, which runs within a section. Either deadlocks;
    /// those callers use `cancel_sync` and accept the residual (#760).
    pub async fn cancel_sync_and_drain(&self) {
        self.cancel.cancel();
        drop(self.lifecycle.lock().await);
    }

    /// Cancel sync loops, drain any in-flight receive section, and wait for
    /// this sync's topic subscriptions to unsubscribe if no other local
    /// subscriber remains on those topics.
    pub async fn cancel_sync_drain_and_unsubscribe(&self) {
        self.unsubscribe_on_cancel.store(true, Ordering::Release);
        self.cancel_sync_and_drain().await;
        let target = self.started_sub_loops.load(Ordering::Acquire);
        if target > 0 {
            let mut rx = self.sub_loops_released.subscribe();
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                rx.wait_for(|count| *count >= target),
            )
            .await;
        }
        self.pubsub.unsubscribe_if_unused(&self.topic).await;
        self.pubsub
            .unsubscribe_if_unused(&self.state_sync_topic())
            .await;
    }

    /// Wait until the plaintext listener has merged one remote delta and is
    /// about to persist it. `Notify` retains one permit, so the test cannot
    /// miss the barrier if the merge wins the race to this call.
    #[cfg(test)]
    pub(crate) async fn wait_receive_merged_for_test(&self) {
        self.receive_merged_test.notified().await;
    }

    /// Wait until the listener has dropped a sealed record of this encrypted
    /// store without merging it (#1266). One permit is retained, as above.
    #[cfg(test)]
    pub(crate) async fn wait_receive_rejected_for_test(&self) {
        self.receive_rejected_test.notified().await;
    }

    #[cfg(test)]
    pub(crate) async fn wait_state_served_for_test(&self) {
        self.responder_state_served_test.notified().await;
    }

    /// Publish the sealed `StateServedV2` marker this holder's responder
    /// sends after a serve, on its own (#1266 r3): models a marker that
    /// reaches a requester late, separated from the state it describes.
    #[cfg(test)]
    pub(crate) async fn publish_served_marker_for_test(&self) -> Result<()> {
        let (Some(ctx), Some(signing)) = (self.secure.as_ref(), self.author_signing.as_ref())
        else {
            return Err(KvError::SecureRecord(
                "marker needs a sealed store".to_string(),
            ));
        };
        let (store_id, digest, entry_count) = {
            let store = self.store.read().await;
            (
                *store.id(),
                store.served_digest(),
                store.checkpoint_pairs().len() as u32,
            )
        };
        let marker = KvSyncMessage::StateServedV2 {
            responder: self.local_peer_id,
            digest,
            entry_count,
        };
        let sealed = Self::seal_control_message(
            ctx,
            self.secure_refresh.as_ref(),
            signing,
            &store_id,
            self.local_peer_id,
            &marker,
        )
        .await
        .ok_or_else(|| KvError::SecureRecord("marker seal failed".to_string()))?;
        self.pubsub
            .publish(self.state_sync_topic(), bytes::Bytes::from(sealed))
            .await
            .map_err(|e| KvError::Gossip(format!("marker publish failed: {e}")))
    }

    /// This sync's background-loop termination counter (#765): the
    /// deterministic signal that every loop future `start_with_spawner`
    /// spawned has been DESTROYED — each exit is recorded only after the
    /// whole wrapped future (captured persist context included) drops, so
    /// reaching the full count means the fence entry is prunable — or, at
    /// a lower count, that a shutdown sweep's `cancel_sync` already ended
    /// the sibling loops.
    #[cfg(test)]
    pub(crate) fn loop_exit_tracker(&self) -> Arc<LoopExitTracker> {
        Arc::clone(&self.loop_exits)
    }

    /// Stop background synchronization.
    ///
    /// Topic-wide: unsubscribes the main and state-sync topics for the
    /// WHOLE process (every subscriber of those topic strings), which is
    /// only appropriate when this sync is the topics' sole consumer.
    /// In-process daemons discarding one handle should use
    /// [`cancel_sync`](Self::cancel_sync) — or simply drop every handle
    /// clone: the [`Drop`] impl cancels structurally.
    pub async fn stop(&self) -> Result<()> {
        // End the loops FIRST: the bootstrap requester's schedule is
        // infinite while the store is empty (issue #238), and unsubscribing
        // does not end that loop (it holds no subscription).
        self.cancel_sync();
        self.pubsub.unsubscribe(&self.topic).await;
        self.pubsub.unsubscribe(&self.state_sync_topic()).await;
        Ok(())
    }

    /// #976 test hook: the next publish_delta fails deterministically.
    #[cfg(test)]
    pub(crate) fn fail_next_publish_for_test(&self) {
        self.fail_next_publish
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Publish an incremental delta on the store's topic.
    ///
    /// #341 Phase B: encrypted, TreeKEM and group-signed stores are sealed
    /// or signed here — plaintext publication is unreachable by
    /// construction for encrypted stores. The #973 GSS publication gate
    /// bounds concurrent publications.
    pub async fn publish_delta(&self, local_peer_id: PeerId, delta: KvStoreDelta) -> Result<()> {
        #[cfg(test)]
        if self
            .fail_next_publish
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return Err(KvError::Gossip(
                "publish delta failed: forced failure (test hook)".to_string(),
            ));
        }
        // Policy check at the PUBLIC boundary (the start() guard only covers
        // the background loops): a sync constructed for an encrypted store
        // but never configured (or not yet started) must hard-error here —
        // falling through to the plaintext branch would leak the delta.
        let (store_is_encrypted, store_is_group_signed, store_is_treekem) = {
            let store = self.store.read().await;
            (
                store.is_encrypted(),
                store.is_group_signed(),
                store.is_treekem_encrypted(),
            )
        };
        if store_is_encrypted
            && self.secure_refresh.is_some()
            && self.gss_publication_gate.is_none()
        {
            return Err(KvError::SecureRecord(
                "authoritative GSS refresh requires a publication gate".to_string(),
            ));
        }
        let _publication_guard = if store_is_encrypted {
            match self.gss_publication_gate.as_ref() {
                Some(gate) => Some(gate.read().await),
                None => None,
            }
        } else {
            None
        };
        let publication_deadline = gss_deadline(_publication_guard.is_some());
        if (store_is_encrypted || store_is_group_signed)
            && self.secure.is_none()
            && self.treekem_secure.is_none()
        {
            return Err(KvError::SecureRecord(
                "encrypted store publish refused: no secure context attached                  (set_secure_context) — plaintext publication is unreachable for encrypted stores"
                    .to_string(),
            ));
        }
        let serialized = if store_is_treekem {
            let payload = bincode::serialize(&delta)
                .map_err(|e| KvError::Gossip(format!("TreeKEM delta serialize failed: {e}")))?;
            Self::seal_treekem_payload(
                &self.store,
                self.treekem_secure.as_ref().ok_or_else(|| {
                    KvError::SecureRecord("encrypted store has no TreeKEM protector".to_string())
                })?,
                self.author_signing.as_ref().ok_or_else(|| {
                    KvError::SecureRecord(
                        "TreeKEM store publish requires author signing material".to_string(),
                    )
                })?,
                KvMutationKind::Delta,
                local_peer_id,
                &payload,
            )
            .await?
        } else if store_is_encrypted {
            let ctx = self.secure.as_ref().ok_or_else(|| {
                KvError::SecureRecord("encrypted store has no context".to_string())
            })?;
            within_gss_deadline(
                Self::seal_publication(
                    &self.store,
                    ctx,
                    self.secure_refresh.as_ref(),
                    self.author_signing.as_ref().ok_or_else(|| {
                        KvError::SecureRecord(
                            "encrypted store publish requires author signing material".to_string(),
                        )
                    })?,
                    KvMutationKind::Delta,
                    local_peer_id,
                    &delta,
                ),
                publication_deadline,
            )
            .await
            .ok_or_else(|| KvError::Gossip("GSS delta seal exceeded 30 seconds".to_string()))??
        } else if store_is_group_signed {
            let ctx = self.secure.as_ref().ok_or_else(|| {
                KvError::SecureRecord("group-signed store has no context".to_string())
            })?;
            let payload = bincode::serialize(&delta)
                .map_err(|e| KvError::Gossip(format!("signed delta serialize failed: {e}")))?;
            Self::sign_publication(
                &self.store,
                ctx,
                self.secure_refresh.as_ref(),
                self.author_signing.as_ref().ok_or_else(|| {
                    KvError::SecureRecord(
                        "group-signed store publish requires author signing material".to_string(),
                    )
                })?,
                KvMutationKind::Delta,
                local_peer_id,
                payload,
            )
            .await?
        } else {
            encode_delta(local_peer_id, &delta)
                .map_err(|e| KvError::Gossip(format!("serialize delta failed: {e}")))?
        };

        let wire = bytes::Bytes::from(serialized);
        #[cfg(test)]
        {
            let pause = self
                .sealed_before_publish_test
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some((reached, resume)) = pause {
                let _ = reached.send(());
                resume.notified().await;
            }
        }
        let trace_store_id = if store_is_group_signed
            && tracing::enabled!(target: "x0x.kv.gss_trace", tracing::Level::DEBUG)
        {
            Some(*self.store.read().await.id())
        } else {
            None
        };
        if let Some(store_id) = trace_store_id.as_ref() {
            trace_group_signed_record("publish_attempted", "delta", store_id, &wire);
        }
        let result = publish_with_gss_deadline(
            self.pubsub.as_ref(),
            self.topic.clone(),
            wire.clone(),
            publication_deadline,
        )
        .await;
        if let Some(store_id) = trace_store_id.as_ref() {
            trace_group_signed_record(
                if result.is_ok() {
                    "publish_api_ok"
                } else {
                    "publish_failed"
                },
                "delta",
                store_id,
                &wire,
            );
        }
        result.map_err(|e| KvError::Gossip(format!("publish delta failed: {e}")))?;

        Ok(())
    }

    /// Publish the current complete retained group history through the same
    /// authenticated, bounded frame path used by reactive state responses.
    pub(crate) async fn publish_retained_group_history(&self) -> Result<()> {
        let (retained, encrypted, group_policy) = {
            let store = self.store.read().await;
            let retained = match serialize_retained_group_image(&store) {
                Ok(bytes) => bytes,
                Err(error) => {
                    // #1970: serving an already-over-limit image is refused
                    // typed at this boundary; surface the refusal in this
                    // store's diagnostics before the error propagates.
                    if matches!(error, KvError::StoreFull { .. }) {
                        self.state_sync_counters.note_refused_store_full_serve();
                    }
                    return Err(error);
                }
            };
            (
                retained,
                store.is_encrypted(),
                store.is_encrypted() || store.is_group_signed(),
            )
        };
        if !group_policy {
            return Err(KvError::SecureRecord(
                "retained group history publication requires a group store".to_string(),
            ));
        }
        if encrypted && self.secure_refresh.is_some() && self.gss_publication_gate.is_none() {
            return Err(KvError::SecureRecord(
                "authoritative GSS refresh requires a publication gate".to_string(),
            ));
        }
        let signing = self.author_signing.as_ref().ok_or_else(|| {
            KvError::SecureRecord(
                "retained group history publication requires author signing material".to_string(),
            )
        })?;
        Self::publish_retained_history_frames(
            RetainedHistoryPublish {
                gate: self.gss_publication_gate.as_ref(),
                seal: GroupHistorySeal {
                    store: &self.store,
                    treekem: self.treekem_secure.as_ref(),
                    secure: self.secure.as_ref(),
                    refresh: self.secure_refresh.as_ref(),
                    signing,
                    encrypted,
                    local_peer_id: self.local_peer_id,
                },
                pubsub: &self.pubsub,
                topic: &self.topic,
                counters: None,
                #[cfg(test)]
                test_state: Some(&self.retained_publish_test),
            },
            &retained,
        )
        .await
    }

    /// Age every incomplete retained image past the inflight TTL and run the
    /// production prune repair. Tests use this instead of sleeping 120s.
    #[cfg(test)]
    pub(crate) async fn expire_and_reap_retained_images_for_test(&self) {
        if let Ok(mut pool) = self.retained_pages.lock() {
            pool.expire_pending_for_test();
        }
        self.reap_pruned_retained_images_now().await;
    }

    #[cfg(test)]
    async fn reap_pruned_retained_images_now(&self) {
        let (store_id, encrypted) = {
            let store = self.store.read().await;
            (*store.id(), store.is_encrypted())
        };
        let state_sync_topic = self.state_sync_topic();
        reap_pruned_retained_images(&RetainedPruneRepair {
            pages: &self.retained_pages,
            counters: &self.state_sync_counters,
            repair_state: &self.retained_image_repair,
            pubsub: self.pubsub.as_ref(),
            state_sync_topic: &state_sync_topic,
            local_peer_id: self.local_peer_id,
            store_id: &store_id,
            secure: self.secure.as_ref(),
            treekem: self.treekem_secure.as_ref(),
            refresh: self.secure_refresh.as_ref(),
            gate: self.gss_publication_gate.as_ref(),
            signing: self.author_signing.as_ref(),
            encrypted,
            parked_converged: self.parked_converged.as_ref(),
            cancel: &self.cancel,
            #[cfg(test)]
            retry_override: self.retained_repair_retry_override.as_ref(),
            #[cfg(test)]
            fail_publishes: self.fail_retained_repair_publishes.as_ref(),
            #[cfg(test)]
            repair_started: self.retained_repair_started.as_ref(),
        })
        .await;
    }

    /// Shorten the listener's prune sleep while an image is still pending.
    #[cfg(test)]
    fn set_retained_prune_wait_override_for_test(&self, wait: std::time::Duration) {
        self.retained_prune_wait_override
            .store(wait.as_millis() as u64, Ordering::Relaxed);
    }

    /// Shorten the gap before the second retained-image re-request.
    #[cfg(test)]
    fn set_retained_repair_retry_override_for_test(&self, wait: std::time::Duration) {
        self.retained_repair_retry_override
            .store(wait.as_millis() as u64, Ordering::Relaxed);
    }

    /// Override the responder's random pre-serve hold-off in tests.
    #[cfg(test)]
    fn set_state_serve_holdoff_for_test(&self, holdoff: Option<std::time::Duration>) {
        *self
            .state_serve_holdoff_override
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = holdoff;
    }

    /// Fail the next `count` retained-image repair publishes.
    #[cfg(test)]
    fn fail_next_retained_repair_publishes_for_test(&self, count: u64) {
        self.fail_retained_repair_publishes
            .store(count, Ordering::Relaxed);
    }

    /// Age every incomplete retained image past the inflight TTL. Does not
    /// publish the repair; the listener's prune deadline does that.
    #[cfg(test)]
    fn expire_pending_retained_images_for_test(&self) {
        if let Ok(mut pool) = self.retained_pages.lock() {
            pool.expire_pending_for_test();
        }
    }

    #[cfg(test)]
    async fn seed_incomplete_retained_page_for_test(&self) {
        let store_id = *self.store.read().await.id();
        let image_id = [9u8; 32];
        self.retained_pages
            .lock()
            .expect("retained page pool")
            .push(
                RetainedPageBinding {
                    store_id: *store_id.as_bytes(),
                    endorser: [4u8; 32],
                    authorization: [5u8; 32],
                    image_id,
                },
                RetainedPageV1::Page {
                    image_id,
                    index: 0,
                    bytes: vec![1, 2, 3, 4],
                },
            )
            .expect("seed incomplete retained page");
    }

    #[cfg(test)]
    pub(crate) fn pending_retained_page_count_for_test(&self) -> usize {
        self.retained_pages
            .lock()
            .map(|pool| pool.pending_page_count_for_test())
            .unwrap_or(0)
    }

    /// True while a background receive section holds the lifecycle lock.
    #[cfg(test)]
    pub(crate) fn receive_section_active_for_test(&self) -> bool {
        self.lifecycle.try_lock().is_err()
    }

    /// Run `during` while this store's snapshot gate is held, so any
    /// receive-path persist that starts meanwhile parks in flight (#757).
    #[cfg(test)]
    pub(crate) async fn with_persist_gate_held_for_test<F: std::future::Future>(
        &self,
        during: F,
    ) -> F::Output {
        let ctx = self.persist_ctx();
        let _gate = match ctx.as_ref() {
            Some(ctx) => Some(ctx.gate.lock().await),
            None => None,
        };
        during.await
    }

    #[cfg(test)]
    pub(crate) fn fail_retained_publish_after_for_test(&self, accepted_frames: usize) {
        let mut state = self
            .retained_publish_test
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.fail_after = Some(accepted_frames);
        state.accepted = 0;
    }

    #[cfg(test)]
    pub(crate) fn retained_publish_accepted_for_test(&self) -> usize {
        self.retained_publish_test
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .accepted
    }

    #[cfg(test)]
    pub(crate) fn clear_retained_publish_failure_for_test(&self) {
        let mut state = self
            .retained_publish_test
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.fail_after = None;
        state.accepted = 0;
    }

    /// Get a read-only reference to the store.
    pub async fn read(&self) -> tokio::sync::RwLockReadGuard<'_, KvStore> {
        self.store.read().await
    }

    /// Get a mutable reference to the store.
    pub async fn write(&self) -> tokio::sync::RwLockWriteGuard<'_, KvStore> {
        self.store.write().await
    }

    /// Get the topic name.
    #[must_use]
    pub fn topic(&self) -> &str {
        &self.topic
    }
}

/// Monotonic counter for unique snapshot temp-file names — concurrent
/// persists (receive loop vs. local write) must never clobber each other's
/// temp file mid-rename.
static SNAPSHOT_TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Magic prefix of the v1 snapshot file format (read-only since v0.46).
///
/// Format: `MAGIC(8) || bincode(store: <v0.45.0 KvStore shape>) || u64 seq_counter`.
/// Written by every release up to and including v0.45.0. Because the store
/// is followed by `seq_counter`, the store is NOT at stream end, so no field
/// can ever be appended to its v1 shape: v1 bodies are decoded through the
/// frozen [`KvStoreV1SnapshotShape`] and never written again.
const SNAPSHOT_MAGIC_V1: &[u8; 8] = b"X0XKVS1\0";

/// Magic prefix of the v2 snapshot file format (written since v0.46).
///
/// Format: `MAGIC(8) || bincode(SnapshotBodyV2 { seq_counter, store })`.
/// `seq_counter` comes FIRST so the store's bytes run to the true end of the
/// stream — the only position where `KvStore`'s trailing `de_tolerant`
/// fields can default at EOF. The envelope exists so the OR-Set
/// sequence-counter ceiling (which is `serde(skip)` on `KvStore` for
/// wire/legacy-layout reasons) survives a restart exactly.
///
/// Downgrade: v0.45.0 (and older) only accept the v1 magic; a v2 file makes
/// their `load_snapshot` return an error, which every caller treats as
/// fail-closed ("refusing to start with amnesia") without rewriting or
/// deleting the file. See `docs/design/persisted-format-compat.md`.
const SNAPSHOT_MAGIC_V2: &[u8; 8] = b"X0XKVS2\0";

/// Owned v2 snapshot body (decode side).
#[derive(Deserialize)]
struct SnapshotBodyV2 {
    seq_counter: u64,
    store: KvStore,
}

/// Borrowing v2 snapshot body (encode side — avoids cloning the store).
#[derive(Serialize)]
struct SnapshotBodyV2Ref<'a> {
    seq_counter: u64,
    store: &'a KvStore,
}

/// Owned v1 snapshot body, decoded through the frozen v0.45.0 store shape.
#[derive(Deserialize)]
struct SnapshotBodyV1 {
    store: KvStoreV1SnapshotShape,
    seq_counter: u64,
}

/// Pre-release v1 body: the v1 magic in front of the CURRENT `KvStore`
/// shape. Only unreleased v0.46 candidate builds (after `last_history_endorser`
/// was added, before this format bump) could have written it; accepted
/// solely as an exact-length fallback when the v0.45.0 shape does not fit.
#[derive(Deserialize)]
struct SnapshotBodyV1PreRelease {
    store: KvStore,
    seq_counter: u64,
}

/// bincode options identical to `bincode::serialize`/`deserialize`
/// (little-endian, fixed-width ints, no limit) except that trailing bytes
/// are REJECTED: a snapshot body must be consumed exactly, which is what
/// makes the v1 layout discrimination unambiguous.
fn snapshot_bincode() -> impl bincode::Options {
    use bincode::Options;
    bincode::DefaultOptions::new().with_fixint_encoding()
}

/// Encode a store into v2 snapshot bytes (magic + body).
fn encode_snapshot(store: &KvStore) -> Result<Vec<u8>> {
    let body = SnapshotBodyV2Ref {
        seq_counter: store.seq_counter_value(),
        store,
    };
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(SNAPSHOT_MAGIC_V2);
    out.extend_from_slice(&bincode::serialize(&body)?);
    Ok(out)
}

/// Decode a v1 body: the exact v0.45.0 layout first, then (only if that does
/// not consume the body exactly) the pre-release current-shape layout.
fn decode_snapshot_body_v1(body_bytes: &[u8]) -> Result<(KvStore, u64)> {
    use bincode::Options;
    match snapshot_bincode().deserialize::<SnapshotBodyV1>(body_bytes) {
        Ok(body) => Ok((
            KvStore::from_v1_snapshot_shape(body.store),
            body.seq_counter,
        )),
        Err(v045_err) => {
            match snapshot_bincode().deserialize::<SnapshotBodyV1PreRelease>(body_bytes) {
                Ok(body) => Ok((body.store, body.seq_counter)),
                Err(_) => Err(v045_err.into()),
            }
        }
    }
}

/// Outcome of one snapshot commit attempt.
enum PersistOutcome {
    /// Bytes captured and renamed into place.
    Written,
    /// Skipped: durable state is already at (or beyond) the captured
    /// version AND this generation still owns the snapshot path (#760) —
    /// a stale equal-version handle reports [`PersistOutcome::Superseded`]
    /// instead.
    Current,
    /// Suppressed: a younger generation owns the snapshot path (#760).
    /// Policy is caller-dependent — receive paths skip (the merge belongs
    /// to a discarded generation), caller-driven persistence escalates to
    /// [`KvError::SnapshotSuperseded`] + durability-degraded.
    Superseded,
}

/// Snapshot the store to the persistence context's path.
///
/// Serialized per store via `ctx.gate`: `(version, bytes)` are captured
/// under the gate, so commit order equals capture order and a slow persist
/// can never rename an older snapshot over a newer one; the recorded
/// last-persisted version additionally skips writes that would not advance
/// durable state — and that skip is ownership-fenced like the write itself
/// (#760): `Current` is answered only while this generation still owns the
/// path, so a stale handle at an unchanged version reports
/// [`PersistOutcome::Superseded`] instead of success. The rename itself
/// runs under the snapshot path's fence
/// mutex with an ownership check on `ctx.owner` (#760): once a younger
/// sync arms the same path, this ctx's writes are suppressed —
/// [`PersistOutcome::Superseded`] — so an older admitted write can never
/// land after a younger generation's. Success clears the degraded flag;
/// failure sets it and is error-logged here (callers decide whether to
/// propagate — local writes must, remote merges must not); a superseded
/// write touches neither the flag nor the file.
///
/// # Errors
///
/// Serialization or I/O failure writing the snapshot.
async fn persist_snapshot(
    store: &Arc<RwLock<KvStore>>,
    ctx: &PersistCtx,
) -> Result<PersistOutcome> {
    let result: Result<PersistOutcome> = async {
        let mut last = ctx.gate.lock().await;
        let (version, bytes) = {
            let s = store.read().await;
            (s.current_version(), encode_snapshot(&s)?)
        };
        if last.is_some_and(|l| l >= version) {
            // Durable state already at (or beyond) this version. The skip
            // is ownership-fenced (#760): the query takes the same leaf
            // mutex `arm_persist` uses, so it linearizes exactly like a
            // write — a pre-arm residual stays `Current`, while a handle
            // whose successor has already armed is typed `Superseded` and
            // must not clear the degraded flag on bytes it no longer owns.
            // Neither path rewrites the file.
            return Ok(if ctx.owner.is_current_owner() {
                PersistOutcome::Current
            } else {
                PersistOutcome::Superseded
            });
        }
        match super::snapshot_fence::write_if_owner(&ctx.owner, &bytes, write_snapshot_atomic)? {
            true => {
                *last = Some(version);
                Ok(PersistOutcome::Written)
            }
            false => {
                tracing::debug!(
                    "kv snapshot persist suppressed for {}: superseded generation {} (#760)",
                    ctx.owner.path().display(),
                    ctx.owner.generation()
                );
                Ok(PersistOutcome::Superseded)
            }
        }
    }
    .await;
    match &result {
        Ok(PersistOutcome::Written) | Ok(PersistOutcome::Current) => {
            ctx.degraded
                .store(false, std::sync::atomic::Ordering::Relaxed);
        }
        // Suppressed is the retire protocol working, not a disk failure:
        // neither clear nor set the flag here.
        Ok(PersistOutcome::Superseded) => {}
        Err(e) => {
            ctx.degraded
                .store(true, std::sync::atomic::Ordering::Relaxed);
            tracing::error!(
                "kv snapshot persist failed for {}: {e} — store is durability-degraded; \
                 local writes are refused until a snapshot succeeds",
                ctx.owner.path().display()
            );
        }
    }
    result
}

/// Create the snapshot directory `0700`, and remove group/other access from
/// one that already exists.
///
/// Owner bits are left alone: a directory the operator made read-only must
/// keep failing the persist. A failed chmod (for example, a directory owned
/// by another user) is only logged, because the `0600` snapshot files are
/// already private.
#[cfg(unix)]
fn prepare_snapshot_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let mut perms = std::fs::metadata(dir)?.permissions();
    if perms.mode() & 0o077 != 0 {
        perms.set_mode(perms.mode() & !0o077);
        if let Err(e) = std::fs::set_permissions(dir, perms) {
            tracing::warn!(
                "could not restrict kv snapshot dir {} to its owner: {e}",
                dir.display()
            );
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn prepare_snapshot_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// Durable atomic file write: unique temp file in the same directory,
/// fsync, rename over the destination, then (Unix) fsync the parent
/// directory so the rename itself survives power loss.
///
/// Snapshots hold plaintext store contents, so on Unix the temp file is
/// `0600` from creation and the rename carries that mode to the destination.
///
/// Platform note: on non-Unix targets the parent-directory fsync is skipped
/// (std cannot fsync a directory handle there); the rename is still atomic,
/// but its durability across power loss is not guaranteed. SIGKILL/power
/// loss beyond the parent fsync (e.g. hardware write caches) is out of
/// scope.
fn write_snapshot_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        prepare_snapshot_dir(parent)?;
    }
    let n = SNAPSHOT_TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{n}", std::process::id()));
    crate::secret_file::write_staged_secret_file_sync(&tmp, bytes)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Load a previously persisted store snapshot from `path`.
///
/// Returns:
/// - `Ok(Some(store))` — snapshot present and valid.
/// - `Ok(None)` — no snapshot at `path` (first run).
/// - `Err(_)` — snapshot present but unreadable, undecodable, or not in the
///   v1/v2 format. Callers MUST fail closed on this (refuse to start an empty
///   replica over a corrupt snapshot): silently discarding it would reopen
///   the restart-amnesia window (an `AppendOnly` owner that forgets its keys
///   will re-accept rewrites of them).
///
/// The restored store's in-memory `seq_counter` is set to the persisted
/// counter (floored by `version` as defense in depth), so freshly minted
/// OR-Set `(peer, seq)` tags can never collide with tags issued before the
/// restart — including the extra per-put delta tag minted by
/// `KvStoreHandle::put_with_delta`.
///
/// # Errors
///
/// [`crate::kv::KvError::Io`]/[`crate::kv::KvError::Serialization`] as above.
pub fn load_snapshot(path: &Path) -> Result<Option<KvStore>> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    load_snapshot_bytes(&bytes).map(Some)
}

/// Decode one already-bounded snapshot buffer.
///
/// This is used by explicit import paths that must hash and validate the
/// exact bytes they decode, without reopening a mutable filesystem path.
pub(crate) fn load_snapshot_bytes(bytes: &[u8]) -> Result<KvStore> {
    let (mut store, seq_counter) =
        if let Some(body_bytes) = bytes.strip_prefix(SNAPSHOT_MAGIC_V2.as_slice()) {
            use bincode::Options;
            let body: SnapshotBodyV2 = snapshot_bincode().deserialize(body_bytes)?;
            (body.store, body.seq_counter)
        } else if let Some(body_bytes) = bytes.strip_prefix(SNAPSHOT_MAGIC_V1.as_slice()) {
            decode_snapshot_body_v1(body_bytes)?
        } else {
            return Err(std::io::Error::other(
                "unrecognized kv snapshot format (missing v1/v2 magic) — corrupt or foreign file; \
             refusing to start with amnesia",
            )
            .into());
        };
    // #341: a snapshot carrying the Encrypted policy opens fail-closed
    // (the secure context is `serde(skip)` and must be re-attached by the
    // caller — see `KvStore::set_secure_context`) unless/until that happens:
    // no authorized writer, no local writes, no delta application. Surface
    // that loudly at open time, not only on first rejected use.
    if let AccessPolicy::Encrypted { group_id } = store.policy() {
        tracing::warn!(
            target: "x0x::kv",
            "opened snapshot of encrypted store {} (group_id {}) WITHOUT a secure context — replica is fail-closed until a context is re-attached (set_secure_context)",
            store.id(),
            hex::encode(group_id)
        );
    }
    store.restore_seq_counter(seq_counter.max(store.current_version()));
    store.settle_loaded();
    // #1970: an image saved above the hard limit by an earlier version loads
    // whole; it reports `over_limit` and is not served until it shrinks.
    if let Some(status) = store.image_status() {
        if status.state == crate::kv::ImageState::OverLimit {
            tracing::warn!(
                target: "x0x::kv",
                store = %store.id(),
                image = status.image_bytes,
                max = status.hard_limit_bytes,
                "opened a group store whose retained image is above the hard limit; remove entries to serve it again"
            );
        }
    }
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::AgentId;
    use crate::kv::encrypted::seal_mutation;
    use crate::kv::store::AccessPolicy;
    use crate::kv::TreeKemKvProtector;
    use crate::kv::{KvEntry, KvStoreId};
    use crate::network::{NetworkConfig, NetworkNode};
    use std::time::Duration;

    struct TestTreeKemProtector {
        group_id: Vec<u8>,
        group: tokio::sync::Mutex<crate::mls::TreeKemMlsGroup>,
        readers: std::collections::HashSet<AgentId>,
        writers: std::sync::Mutex<std::collections::HashSet<AgentId>>,
        authorization: [u8; 32],
    }

    #[async_trait::async_trait]
    impl crate::kv::TreeKemKvProtector for TestTreeKemProtector {
        fn group_id(&self) -> Vec<u8> {
            self.group_id.clone()
        }

        async fn seal_record(
            &self,
            signing: &AuthorSigning,
            kind: KvMutationKind,
            store_id: &KvStoreId,
            payload: &[u8],
            reader_only: bool,
        ) -> Result<TreeKemKvStoreRecordV1> {
            let admitted = if reader_only {
                self.readers.contains(&signing.agent_id)
            } else {
                self.writers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains(&signing.agent_id)
            };
            if !admitted {
                return Err(KvError::Unauthorized("test TreeKEM role denied".into()));
            }
            let mut group = self.group.lock().await;
            let epoch = group.epoch();
            let inner = crate::kv::treekem::sign_inner_mutation(
                signing,
                kind,
                payload,
                crate::kv::treekem::TreeKemInnerBinding {
                    group_id: self.group_id.clone(),
                    epoch,
                    store_id,
                    authorization_binding: self.authorization,
                    reader_only,
                },
            )?;
            let ciphertext = group
                .encrypt_message(&inner)
                .map_err(|error| KvError::SecureRecord(error.to_string()))?;
            Ok(TreeKemKvStoreRecordV1 {
                version: 1,
                group_id: self.group_id.clone(),
                store_id: *store_id.as_bytes(),
                epoch,
                reader_only,
                ciphertext,
            })
        }

        async fn open_record(
            &self,
            store_id: &KvStoreId,
            record: &TreeKemKvStoreRecordV1,
        ) -> Result<crate::kv::treekem::OpenedTreeKemKvRecord> {
            if record.group_id != self.group_id || record.store_id != *store_id.as_bytes() {
                return Err(KvError::SecureRecord(
                    "test TreeKEM binding mismatch".into(),
                ));
            }
            let mut group = self.group.lock().await;
            let plaintext = group
                .decrypt_message(&record.ciphertext)
                .map_err(|error| KvError::SecureRecord(error.to_string()))?;
            let opened = crate::kv::treekem::open_inner_mutation(
                &self.group_id,
                record.epoch,
                store_id,
                &plaintext,
                self.authorization,
            )?;
            let admitted = if opened.reader_only {
                self.readers.contains(&opened.mutation.author_id)
            } else {
                self.writers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains(&opened.mutation.author_id)
            };
            if !admitted {
                return Err(KvError::Unauthorized("test TreeKEM role denied".into()));
            }
            Ok(opened)
        }

        async fn is_authorized_reader(&self, agent: &AgentId) -> bool {
            self.readers.contains(agent)
        }

        async fn is_authorized_writer(&self, agent: &AgentId) -> bool {
            self.writers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(agent)
        }

        async fn merge_main_record(
            &self,
            opened: crate::kv::treekem::OpenedTreeKemKvRecord,
            sender_peer: PeerId,
            local_peer: PeerId,
            store: &Arc<RwLock<KvStore>>,
            retained_image: Option<Vec<u8>>,
        ) -> Result<()> {
            self.merge_main_record_with_outcome(
                opened,
                sender_peer,
                local_peer,
                store,
                retained_image,
            )
            .await
            .map(|_| ())
        }

        async fn merge_main_record_with_outcome(
            &self,
            opened: crate::kv::treekem::OpenedTreeKemKvRecord,
            sender_peer: PeerId,
            local_peer: PeerId,
            store: &Arc<RwLock<KvStore>>,
            retained_image: Option<Vec<u8>>,
        ) -> Result<Option<bool>> {
            if !self.is_authorized_writer(&opened.mutation.author_id).await
                || opened.authorization_binding != self.authorization
            {
                return Err(KvError::Unauthorized("test TreeKEM merge denied".into()));
            }
            let mut store = store.write().await;
            match opened.mutation.kind {
                KvMutationKind::RetainedState => {
                    let image: KvStore = bincode::deserialize(
                        retained_image
                            .as_deref()
                            .ok_or_else(|| KvError::Gossip("missing retained image".into()))?,
                    )?;
                    let before = store.current_version();
                    store.merge_group_retained_image(
                        &image,
                        opened.mutation.author_id,
                        local_peer,
                    )?;
                    Ok(Some(store.current_version() != before))
                }
                KvMutationKind::Delta | KvMutationKind::FullState => {
                    let delta: KvStoreDelta = bincode::deserialize(&opened.mutation.payload)?;
                    store
                        .merge_delta_with_outcome(
                            &delta,
                            sender_peer,
                            Some(&opened.mutation.author_id),
                        )
                        .map(|outcome| Some(matches!(outcome, MergeOutcome::Applied)))
                }
                KvMutationKind::Control => {
                    Err(KvError::Unauthorized("control on main topic".into()))
                }
            }
        }

        fn invalidate(&self) {
            self.writers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
    }

    fn agent(n: u8) -> AgentId {
        AgentId([n; 32])
    }

    fn peer(n: u8) -> PeerId {
        PeerId::new([n; 32])
    }

    fn store_id(n: u8) -> KvStoreId {
        KvStoreId::new([n; 32])
    }

    #[test]
    fn snapshot_roundtrip_missing_and_corrupt() {
        // WHY: snapshot restore is what makes AppendOnly immutability
        // survive a restart. Missing file = clean first run (Ok(None));
        // a valid snapshot must round-trip policy, entries, and the
        // checkpoint high-water mark; a corrupt file must be an Err so
        // callers FAIL CLOSED instead of silently starting empty (amnesia).
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("kv").join("snap.bin");

        assert!(
            matches!(load_snapshot(&path), Ok(None)),
            "missing snapshot is a clean first run"
        );

        let mut store = KvStore::new(
            store_id(7),
            "log".to_string(),
            agent(1),
            AccessPolicy::AppendOnly,
        )
        .expect("kv store");
        store
            .put(
                "k1".to_string(),
                b"v1".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
        store.highest_checkpoint_seq = 5;
        // Simulate the handle-layer double seq mint: the counter can run
        // ahead of `version`. The persisted counter — not a version-derived
        // floor — must be the restore ceiling.
        let _ = store.next_seq().expect("sequence");
        let _ = store.next_seq().expect("sequence");
        let counter_before = store.seq_counter_value();
        let bytes = encode_snapshot(&store).expect("encode");
        write_snapshot_atomic(&path, &bytes).expect("atomic write");

        let restored = load_snapshot(&path)
            .expect("load ok")
            .expect("snapshot present");
        assert_eq!(*restored.policy(), AccessPolicy::AppendOnly);
        assert_eq!(
            restored.get("k1").map(|e| e.value.clone()),
            Some(b"v1".to_vec())
        );
        assert_eq!(restored.highest_checkpoint_seq, 5);
        // Exact tag ceiling restored: the next minted seq is strictly above
        // every pre-restart seq (no OR-Set (peer, seq) tag reuse).
        assert!(
            restored.next_seq().expect("sequence") > counter_before,
            "restored seq counter must exceed every pre-restart seq"
        );

        // A file without a v1/v2 magic (e.g. a bare-bincode or foreign file)
        // fails closed.
        std::fs::write(&path, bincode::serialize(&store).expect("serialize")).expect("write bare");
        assert!(
            load_snapshot(&path).is_err(),
            "missing-magic snapshot must be an error (fail closed)"
        );

        std::fs::write(&path, b"not a snapshot").expect("corrupt");
        assert!(
            load_snapshot(&path).is_err(),
            "corrupt snapshot must be an error (fail closed), not a silent fresh start"
        );

        // Truncated/garbage body AFTER a valid magic also fails closed.
        for magic in [SNAPSHOT_MAGIC_V1, SNAPSHOT_MAGIC_V2] {
            let mut evil = magic.to_vec();
            evil.extend_from_slice(b"\x01\x02\x03");
            std::fs::write(&path, evil).expect("write garbage body");
            assert!(
                load_snapshot(&path).is_err(),
                "garbage body must be an error (fail closed)"
            );
        }
        // An unknown future magic fails closed too (never guessed at).
        let mut future = b"X0XKVS9\0".to_vec();
        future.extend_from_slice(&bytes[SNAPSHOT_MAGIC_V2.len()..]);
        std::fs::write(&path, future).expect("write future magic");
        assert!(
            load_snapshot(&path).is_err(),
            "unknown magic must be an error (fail closed)"
        );
    }

    /// A real v0.45.0 snapshot: generated by v0.45.0's own `encode_snapshot`
    /// (throwaway example against a `v0.45.0` worktree; generator recorded in
    /// `docs/design/persisted-format-compat.md`). Store: Allowlisted (owner
    /// refresh at policy_version 3, +1 by `allow_writer`), owner `[1;32]`,
    /// allowlisted writer `[2;32]`, live
    /// `alpha`/`beta`, tombstoned `gamma`, renamed, an ownership conflict
    /// (`[1;32]` anchored vs `[9;32]` claimed), a checkpoint at seq 7, and a
    /// seq counter (13) that runs ahead of `version` (8).
    const V045_SNAPSHOT: &[u8] = include_bytes!("../../tests/fixtures/kv_snapshot_v0_45_0.bin");

    fn assert_v045_fixture_contents(store: &KvStore) {
        let owner = AgentId([1; 32]);
        assert_eq!(
            store.id(),
            &KvStoreId::for_topic_owner("fixture-topic-v045", &owner)
        );
        assert_eq!(store.name(), "fixture-v045-renamed");
        assert_eq!(*store.policy(), AccessPolicy::Allowlisted);
        // 3 from the owner refresh, +1 from `allow_writer`.
        assert_eq!(store.policy_version(), 4);
        assert_eq!(store.current_version(), 8);
        assert_eq!(store.owner(), Some(&owner));
        assert!(store.allowed_writers().contains(&AgentId([2; 32])));
        assert_eq!(
            store.get("alpha").map(|e| e.value.clone()),
            Some(b"one".to_vec())
        );
        assert_eq!(
            store.get("beta").map(|e| e.value.clone()),
            Some(b"two".to_vec())
        );
        assert!(store.get("gamma").is_none(), "tombstone must survive");
        let mut keys: Vec<_> = store.active_keys().into_iter().cloned().collect();
        keys.sort();
        assert_eq!(keys, vec!["alpha".to_string(), "beta".to_string()]);
        assert_eq!(
            store.ownership_source(),
            crate::kv::store::OwnershipSource::Conflict {
                anchored: owner,
                announced: AgentId([9; 32]),
            },
            "recorded ownership conflict must survive"
        );
        assert_eq!(store.highest_checkpoint_seq, 7);
        assert_eq!(
            store.latest_checkpoint.as_ref().map(|cp| cp.checkpoint_seq),
            Some(7)
        );
        assert_eq!(store.last_history_endorser(), None, "new field defaults");
    }

    #[test]
    fn v045_snapshot_fixture_loads() {
        // WHY (v0.46 release blocker): v0.45.0 wrote `X0XKVS1 || store ||
        // seq_counter`; the post-0.45 `last_history_endorser` field consumed
        // the head of `seq_counter`, so every 0.45 snapshot hit UnexpectedEof.
        assert!(V045_SNAPSHOT.starts_with(SNAPSHOT_MAGIC_V1));
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("kv").join("v045.bin");
        write_snapshot_atomic(&path, V045_SNAPSHOT).expect("write fixture");
        let restored = load_snapshot(&path)
            .expect("a v0.45.0 snapshot must load")
            .expect("present");
        assert_v045_fixture_contents(&restored);
        // Seq-counter ceiling: 0.45 persisted counter 13 (version 8). The
        // exact persisted value — not a version-derived floor — must be the
        // restore ceiling, or OR-Set (peer, seq) tags would be reused.
        assert_eq!(restored.seq_counter_value(), 13);
        assert_eq!(restored.next_seq().expect("sequence"), 14);
    }

    #[test]
    fn v045_snapshot_resaves_as_v2_and_round_trips() {
        let v1 = load_snapshot_bytes(V045_SNAPSHOT).expect("v0.45.0 snapshot loads");
        let counter = v1.seq_counter_value();
        let v2 = encode_snapshot(&v1).expect("encode");
        assert!(
            v2.starts_with(SNAPSHOT_MAGIC_V2),
            "v1 -> load -> save writes v2"
        );
        let again = load_snapshot_bytes(&v2).expect("v2 loads");
        assert_v045_fixture_contents(&again);
        assert_eq!(
            again.seq_counter_value(),
            counter,
            "seq counter round-trips"
        );
        // v2 -> load -> save stays v2 and loses nothing. (Bytes are not
        // compared: HashMap/HashSet iteration order varies per instance.)
        let v2_again = encode_snapshot(&again).expect("re-encode");
        assert!(v2_again.starts_with(SNAPSHOT_MAGIC_V2));
        assert_eq!(v2_again.len(), v2.len());
        let third = load_snapshot_bytes(&v2_again).expect("v2 reloads");
        assert_v045_fixture_contents(&third);
        assert_eq!(third.seq_counter_value(), counter);
    }

    #[test]
    fn v2_snapshot_round_trips_new_fields() {
        let owner = agent(1);
        let mut store = KvStore::new(store_id(8), "v2".to_string(), owner, AccessPolicy::Signed)
            .expect("kv store");
        store
            .put(
                "k".to_string(),
                b"v".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
        store.set_last_history_endorser_for_test(Some(agent(5)));
        store.highest_checkpoint_seq = 11;
        let _ = store.next_seq().expect("sequence");
        let counter = store.seq_counter_value();
        let bytes = encode_snapshot(&store).expect("encode");
        assert!(bytes.starts_with(SNAPSHOT_MAGIC_V2));
        let restored = load_snapshot_bytes(&bytes).expect("v2 loads");
        assert_eq!(restored.last_history_endorser(), Some(&agent(5)));
        assert_eq!(restored.highest_checkpoint_seq, 11);
        assert_eq!(restored.seq_counter_value(), counter);
        assert_eq!(
            restored.get("k").map(|e| e.value.clone()),
            Some(b"v".to_vec())
        );
        // Trailing bytes after a v2 body are rejected (exact consumption).
        let mut long = bytes.clone();
        long.push(0);
        assert!(load_snapshot_bytes(&long).is_err());
    }

    #[test]
    fn prerelease_v1_current_shape_snapshot_still_loads() {
        // Unreleased v0.46 candidates wrote the v1 magic in front of the
        // current `KvStore` shape; the exact-length fallback keeps them.
        #[derive(Serialize)]
        struct PreRelease<'a> {
            store: &'a KvStore,
            seq_counter: u64,
        }
        for endorser in [None, Some(agent(6))] {
            let mut store = KvStore::new(
                store_id(9),
                "pre".to_string(),
                agent(1),
                AccessPolicy::Signed,
            )
            .expect("kv store");
            store
                .put(
                    "k".to_string(),
                    b"v".to_vec(),
                    "text/plain".to_string(),
                    peer(1),
                )
                .expect("put");
            store.set_last_history_endorser_for_test(endorser);
            let _ = store.next_seq().expect("sequence");
            let counter = store.seq_counter_value();
            let mut bytes = SNAPSHOT_MAGIC_V1.to_vec();
            bytes.extend(
                bincode::serialize(&PreRelease {
                    store: &store,
                    seq_counter: counter,
                })
                .expect("encode"),
            );
            let restored = load_snapshot_bytes(&bytes).expect("pre-release v1 loads");
            assert_eq!(restored.last_history_endorser(), endorser.as_ref());
            assert_eq!(restored.seq_counter_value(), counter);
        }
    }

    #[test]
    fn retained_import_sequence_floor_survives_snapshot_restart() {
        let owner = agent(1);
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "09".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let group_id = group.stable_group_id().as_bytes().to_vec();
        let id = store_id(19);
        let local_peer = peer(4);
        let ctx = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("public context"),
        );
        let mut source =
            KvStore::new_group_signed(id, "Wiki".to_string(), owner, group_id.clone(), ctx.clone())
                .expect("source");
        source
            .put(
                "page".to_string(),
                b"old".to_vec(),
                "text/plain".to_string(),
                local_peer,
            )
            .expect("source put");
        source.remove("page").expect("source remove");
        let source: KvStore =
            bincode::deserialize(&bincode::serialize(&source).expect("retained image encode"))
                .expect("retained image decode");

        let mut target = KvStore::new_group_signed(id, "Wiki".to_string(), owner, group_id, ctx)
            .expect("fresh target");
        target
            .merge_group_retained_image(&source, owner, local_peer)
            .expect("authenticated import");
        target
            .put(
                "page".to_string(),
                b"first".to_vec(),
                "text/plain".to_string(),
                local_peer,
            )
            .expect("first re-add");

        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("kv").join("retained.bin");
        write_snapshot_atomic(&path, &encode_snapshot(&target).expect("snapshot encode"))
            .expect("snapshot write");
        let mut restored = load_snapshot(&path)
            .expect("snapshot load")
            .expect("snapshot present");
        restored.remove("page").expect("remove after restart");
        restored
            .put(
                "page".to_string(),
                b"second".to_vec(),
                "text/plain".to_string(),
                local_peer,
            )
            .expect("second re-add after restart");
        assert_eq!(
            restored.get("page").expect("visible re-add").value,
            b"second"
        );
    }

    #[test]
    fn snapshot_with_reserved_encrypted_policy_opens_fail_closed() {
        // WHY (#341 Phase A): a snapshot written before the reservation
        // guard can carry the reserved Encrypted policy. Restoring it must
        // neither error (that would lose the data) nor silently downgrade
        // to Signed (that would invent write authority): the replica
        // restores as-is and the store's fail-closed arms apply.
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("kv").join("enc.bin");
        let store = KvStore::new_encrypted_unchecked(
            store_id(7),
            "enc".to_string(),
            agent(1),
            vec![1, 2, 3],
        );
        let bytes = encode_snapshot(&store).expect("encode");
        write_snapshot_atomic(&path, &bytes).expect("write");

        let restored = load_snapshot(&path).expect("load").expect("present");
        assert!(
            matches!(restored.policy(), AccessPolicy::Encrypted { .. }),
            "policy restores verbatim — never silently downgraded"
        );
        assert!(
            !restored.is_authorized(&agent(1)),
            "restored reserved replica is fail-closed, even for its owner"
        );
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    #[cfg(unix)]
    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    #[cfg(unix)]
    #[test]
    fn encrypted_snapshot_is_created_owner_only() {
        let root = tempfile::tempdir().expect("tmpdir");
        let dir = root.path().join("state").join("kv");
        let path = dir.join("enc.bin");
        let store = KvStore::new_encrypted_unchecked(
            store_id(7),
            "enc".to_string(),
            agent(1),
            vec![1, 2, 3],
        );
        write_snapshot_atomic(&path, &encode_snapshot(&store).expect("encode")).expect("write");

        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(mode_of(&dir), 0o700);
        assert_eq!(mode_of(&root.path().join("state")), 0o700);
        assert_eq!(
            std::fs::read_dir(&dir).expect("read dir").count(),
            1,
            "no temp file is left behind"
        );
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_write_tightens_existing_dir_and_file() {
        let root = tempfile::tempdir().expect("tmpdir");
        let dir = root.path().join("kv");
        std::fs::create_dir(&dir).expect("mkdir");
        let path = dir.join("snap.bin");
        std::fs::write(&path, b"old").expect("old snapshot");
        chmod(&path, 0o644);
        chmod(&dir, 0o755);

        write_snapshot_atomic(&path, b"new").expect("write");

        assert_eq!(std::fs::read(&path).expect("read"), b"new");
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(mode_of(&dir), 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_dir_hardening_does_not_grant_owner_write() {
        let root = tempfile::tempdir().expect("tmpdir");
        let dir = root.path().join("kv");
        std::fs::create_dir(&dir).expect("mkdir");
        chmod(&dir, 0o555);

        prepare_snapshot_dir(&dir).expect("prepare");

        assert_eq!(mode_of(&dir), 0o500);
        chmod(&dir, 0o700);
    }

    /// The pubsub guard normally drops unverified messages, so this injects
    /// past it to prove the listener does not rely on that guard alone.
    #[tokio::test]
    async fn unverified_plaintext_delta_cannot_spoof_the_owner() {
        let topic = "kv-unverified-writer";
        let (sync, pubsub) = make_sync_with_pubsub(topic, AccessPolicy::Signed).await;
        sync.start().await.expect("start");

        let message = |key: &str, verified: bool| {
            let mut delta = KvStoreDelta::new(1);
            delta.added.insert(
                key.to_string(),
                (
                    KvEntry::new(key.to_string(), b"v".to_vec(), "text/plain".to_string()),
                    (peer(2), 1),
                ),
            );
            crate::gossip::PubSubMessage {
                topic: topic.to_string(),
                payload: encode_delta(peer(2), &delta).expect("encode").into(),
                sender: Some(agent(1)),
                sender_public_key: None,
                verified,
                trust_level: None,
                raw_envelope: None,
            }
        };
        assert_eq!(
            pubsub.deliver_unguarded_for_test(message("spoofed", false)),
            1
        );
        // Same channel, so this merge proves the spoofed delta was handled.
        assert_eq!(
            pubsub.deliver_unguarded_for_test(message("genuine", true)),
            1
        );
        tokio::time::timeout(Duration::from_secs(5), sync.wait_receive_merged_for_test())
            .await
            .expect("the verified owner delta merges");

        // A merged spoof would also have fired the notify above; wait for the
        // second message before checking that the first was refused.
        tokio::time::timeout(Duration::from_secs(5), async {
            while sync.read().await.get("genuine").is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the verified owner delta is applied");
        assert!(sync.read().await.get("spoofed").is_none());
    }

    /// Construct an isolated network node (mirrors the helper in
    /// `src/gossip/pubsub.rs` tests). `PubSubManager` is fully constructable
    /// in tests, so `KvStoreSync` is testable end-to-end without a live mesh.
    async fn make_node() -> Arc<NetworkNode> {
        Arc::new(
            NetworkNode::new(
                NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..NetworkConfig::default()
                },
                Some(ant_quic::BootstrapCacheConfig {
                    persist: false,
                    ..ant_quic::BootstrapCacheConfig::default()
                }),
                None,
            )
            .await
            .expect("network node"),
        )
    }

    /// Build a `KvStoreSync` around a fresh node + pubsub, with
    /// `owner = agent(1)` and `local_peer_id = peer(1)`.
    async fn make_sync(topic: &str, policy: AccessPolicy) -> KvStoreSync {
        let node = make_node().await;
        let pubsub = Arc::new(
            PubSubManager::new(node, crate::gossip::pubsub::test_support::signing_context())
                .expect("pubsub"),
        );
        let store =
            KvStore::new(store_id(1), "Test".to_string(), agent(1), policy).expect("kv store");
        KvStoreSync::new(store, pubsub, topic.to_string(), peer(1), Some(agent(1)))
            .expect("kv sync")
    }

    /// Build a `KvStoreSync` that shares its pubsub with the caller (so the
    /// caller can subscribe before the sync publishes).
    async fn make_sync_with_pubsub(
        topic: &str,
        policy: AccessPolicy,
    ) -> (KvStoreSync, Arc<PubSubManager>) {
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let store =
            KvStore::new(store_id(1), "Test".to_string(), agent(1), policy).expect("kv store");
        let sync = KvStoreSync::new(
            store,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(agent(1)),
        )
        .expect("kv sync");
        (sync, pubsub)
    }

    /// A fresh pubsub signer. Production pubsub always signs, and since #1114
    /// nothing unsigned is delivered, so a fixture whose test reads the topic
    /// (or relies on a started sync's own listener) must sign.
    fn test_signing() -> Arc<crate::gossip::SigningContext> {
        crate::gossip::pubsub::test_support::signing_context()
    }

    #[tokio::test]
    async fn group_signed_responder_serves_tombstone_only_history() {
        let _ = tracing_subscriber::fmt::try_init();
        let node = make_node().await;
        let keypair = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner = keypair.agent_id();
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "ab".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let context = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("public context"),
        );
        assert!(context.is_authorized_writer(&owner));
        let id = store_id(1);
        let mut store = KvStore::new_group_signed(
            id,
            "Wiki".to_string(),
            owner,
            group.stable_group_id().as_bytes().to_vec(),
            context.clone(),
        )
        .expect("group store");
        store
            .put(
                "gone".to_string(),
                b"old".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
        store.remove("gone").expect("remove");
        assert!(store.is_empty());
        assert!(store.has_retained_group_history());

        let mut sync = KvStoreSync::new(
            store,
            Arc::clone(&pubsub),
            "group/public/wiki".to_string(),
            peer(1),
            Some(owner),
        )
        .expect("sync");
        sync.set_secure_context(context.clone(), None);
        let signing = Arc::new(AuthorSigning::from_keypair(&keypair).expect("signing"));
        sync.set_author_signing((*signing).clone());
        let mut main_probe = pubsub.subscribe("group/public/wiki".to_string()).await;
        sync.start().await.expect("start");
        tokio::time::sleep(Duration::from_millis(100)).await;

        let request = KvSyncMessage::StateRequest { requester: peer(9) };
        let request_bytes = KvStoreSync::sign_public_control_message(
            &(context.clone() as SharedKvSecureContext),
            None,
            &signing,
            &id,
            peer(9),
            &request,
        )
        .await
        .expect("signed request");
        let (_, request_record) =
            decode_delta::<SignedKvMutation>(&request_bytes).expect("decode request");
        let request_record = open_signed_mutation_bound(context.as_ref(), &id, request_record)
            .expect("request signature and binding");
        let request_payload = open_public_payload(context.as_ref(), &request_record.payload)
            .expect("request roster binding");
        assert!(matches!(
            bincode::deserialize::<KvSyncMessage>(request_payload).expect("request message"),
            KvSyncMessage::StateRequest { .. }
        ));
        let authority_message = KvSyncMessage::OwnerAnnounce {
            owner,
            policy: AccessPolicy::Signed,
            policy_version: u64::MAX,
        };
        let authority_bytes = KvStoreSync::sign_public_control_message(
            &(context.clone() as SharedKvSecureContext),
            None,
            &signing,
            &id,
            peer(9),
            &authority_message,
        )
        .await
        .expect("signed authority message");
        assert!(
            KvStoreSync::open_public_control_message(
                &(context.clone() as SharedKvSecureContext),
                None,
                &id,
                &authority_bytes,
            )
            .await
            .is_none(),
            "group-signed control must never import owner policy authority"
        );
        pubsub
            .publish(
                "group/public/wiki/state-sync".to_string(),
                bytes::Bytes::from(request_bytes.clone()),
            )
            .await
            .expect("publish request");

        let authorization = context.authorization_binding().expect("roster binding");
        let pages = Arc::new(std::sync::Mutex::new(RetainedPagePool::default()));
        let image_bytes = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let response = main_probe.recv().await.expect("retained response");
                let (_, mutation) =
                    decode_delta::<SignedKvMutation>(&response.payload).expect("decode");
                assert_eq!(mutation.kind, KvMutationKind::RetainedState);
                let mutation =
                    open_signed_mutation(context.as_ref(), &id, mutation).expect("verify");
                let payload =
                    open_public_payload(context.as_ref(), &mutation.payload).expect("binding");
                if let Some(image) = assemble_retained_group_image(
                    payload,
                    &id,
                    &mutation.author_id,
                    authorization,
                    &pages,
                )
                .expect("assemble retained image")
                {
                    break image;
                }
            }
        })
        .await
        .expect("retained response timeout");
        let image: KvStore = bincode::deserialize(&image_bytes).expect("image");
        assert!(image.is_empty());
        assert!(image.has_retained_group_history());
        let counters = sync.state_sync_snapshot();
        assert_eq!(counters.requests_received, 1);
        assert_eq!(counters.requests_answered, 1);
        assert!(counters.retained_pages_served > 0);
        pubsub
            .publish(
                "group/public/wiki/state-sync".to_string(),
                bytes::Bytes::from(authority_bytes),
            )
            .await
            .expect("publish signed owner-announcement control");
        tokio::time::timeout(Duration::from_secs(5), async {
            while sync.state_sync_snapshot().rejected_unauthorized_control == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("owner-announcement rejection counter timeout");
        assert_eq!(sync.state_sync_snapshot().rejected_verify, 0);
        // A currently bound request from a nonmember reaches decode/signature
        // verification, then fails reader admission in its own bucket.
        group.policy.read_access = crate::groups::GroupReadAccess::MembersOnly;
        group.state_revision += 1;
        context.update_from_group(&group);
        let outsider = crate::identity::AgentKeypair::generate().expect("outsider keypair");
        let outsider_signing = AuthorSigning::from_keypair(&outsider).expect("outsider signing");
        let bound = bind_public_payload(
            context.authorization_binding().expect("current binding"),
            &bincode::serialize(&request).expect("request"),
        );
        let record = sign_mutation_with_snapshot(
            context.group_id(),
            context.current_epoch(),
            &outsider_signing,
            KvMutationKind::Control,
            &id,
            &bound,
        )
        .expect("outsider control record");
        pubsub
            .publish(
                "group/public/wiki/state-sync".to_string(),
                bytes::Bytes::from(encode_delta(peer(9), &record).expect("wire record")),
            )
            .await
            .expect("publish outsider request");
        tokio::time::timeout(Duration::from_secs(5), async {
            while sync.state_sync_snapshot().rejected_unauthorized_request == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("unauthorized-request counter timeout");
        let marker = KvSyncMessage::StateServedV2 {
            responder: peer(9),
            digest: [0; 32],
            entry_count: 0,
        };
        let bound = bind_public_payload(
            context.authorization_binding().expect("current binding"),
            &bincode::serialize(&marker).expect("marker"),
        );
        let record = sign_mutation_with_snapshot(
            context.group_id(),
            context.current_epoch(),
            &outsider_signing,
            KvMutationKind::Control,
            &id,
            &bound,
        )
        .expect("outsider marker record");
        let unauthorized_controls = sync.state_sync_snapshot().rejected_unauthorized_control;
        pubsub
            .publish(
                "group/public/wiki/state-sync".to_string(),
                bytes::Bytes::from(encode_delta(peer(9), &record).expect("wire marker")),
            )
            .await
            .expect("publish outsider marker");
        tokio::time::timeout(Duration::from_secs(5), async {
            while sync.state_sync_snapshot().rejected_unauthorized_control <= unauthorized_controls
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("unauthorized-control counter timeout");
        context.invalidate();
        pubsub
            .publish(
                "group/public/wiki/state-sync".to_string(),
                bytes::Bytes::from(request_bytes),
            )
            .await
            .expect("publish against invalid authorization");
        tokio::time::timeout(Duration::from_secs(5), async {
            while sync.state_sync_snapshot().rejected_authorization_version == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("authorization-version counter timeout");
        sync.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn group_signed_responder_reports_missing_retained_history() {
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let keypair = AgentKeypair::generate().expect("owner keypair");
        let owner = keypair.agent_id();
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "ef".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let context =
            Arc::new(crate::groups::PublicGroupKvContext::from_group(&group).expect("context"));
        let id = store_id(36);
        let topic = "group/public/no-retained";
        let mut store = KvStore::new_group_signed(
            id,
            "Wiki".to_string(),
            owner,
            group.stable_group_id().as_bytes().to_vec(),
            context.clone(),
        )
        .expect("store");
        let checkpoint =
            crate::kv::store::make_owner_checkpoint(crate::kv::store::OwnerCheckpointParams {
                topic,
                store_id: &id,
                secret_key: keypair.secret_key(),
                public_key: keypair.public_key(),
                policy: store.policy(),
                policy_version: store.policy_version(),
                checkpoint_seq: 1,
                content_root: crate::kv::store::content_root(
                    &id,
                    store.name(),
                    &store.checkpoint_pairs(),
                ),
                timestamp: 0,
            })
            .expect("checkpoint");
        store.latest_checkpoint = Some(checkpoint);
        assert!(!store.has_retained_group_history());
        let mut sync = KvStoreSync::new(
            store,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(owner),
        )
        .expect("sync");
        sync.set_secure_context(context.clone(), None);
        let signing = Arc::new(AuthorSigning::from_keypair(&keypair).expect("signing"));
        sync.set_author_signing((*signing).clone());
        sync.start().await.expect("start");
        let request = KvSyncMessage::StateRequest { requester: peer(9) };
        let wire = KvStoreSync::sign_public_control_message(
            &(context as SharedKvSecureContext),
            None,
            &signing,
            &id,
            peer(9),
            &request,
        )
        .await
        .expect("request wire");
        pubsub
            .publish(
                format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}"),
                bytes::Bytes::from(wire),
            )
            .await
            .expect("publish request");
        tokio::time::timeout(Duration::from_secs(5), async {
            while sync.state_sync_snapshot().rejected_no_retained == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("missing-retained counter timeout");
        let counters = sync.state_sync_snapshot();
        assert_eq!(counters.requests_received, 1);
        assert_eq!(counters.requests_answered, 0);
        assert_eq!(counters.rejected_other, 0);
        sync.stop().await.expect("stop");
    }

    /// Holder and reader with one page of a multi-page retained image missing.
    /// `prepare_reader` runs after bootstrap is silenced and before start, so
    /// a test can arm the listener's prune-wait override first.
    async fn start_partial_retained_image(
        prepare_reader: impl FnOnce(&KvStoreSync),
    ) -> (KvStoreSync, KvStoreSync) {
        let node = make_node().await;
        let keypair = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner = keypair.agent_id();
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "11".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let context = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("public context"),
        );
        let secure = context.clone() as SharedKvSecureContext;
        let id = store_id(17);
        let mut source = KvStore::new_group_signed(
            id,
            "Wiki".to_string(),
            owner,
            group.stable_group_id().as_bytes().to_vec(),
            context.clone(),
        )
        .expect("holder store");
        source
            .put(
                "kept".to_string(),
                b"yes".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed");
        for index in 0..17 {
            source
                .put(
                    format!("large-{index}"),
                    vec![index as u8; crate::kv::entry::MAX_INLINE_SIZE],
                    "application/octet-stream".to_string(),
                    peer(1),
                )
                .expect("large entry");
        }
        source.remove("kept").expect("tombstone");
        source
            .put(
                "kept".to_string(),
                b"yes".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("restore kept");
        let target = KvStore::new_group_signed(
            id,
            "Wiki".to_string(),
            owner,
            group.stable_group_id().as_bytes().to_vec(),
            context.clone(),
        )
        .expect("reader store");
        let topic = "group/1117-retained-prune";
        let signing = Arc::new(AuthorSigning::from_keypair(&keypair).expect("signing"));
        let mut holder = KvStoreSync::new(
            source,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(owner),
        )
        .expect("holder sync");
        holder.set_secure_context(secure.clone(), None);
        holder.set_author_signing((*signing).clone());
        let mut reader = KvStoreSync::new(
            target,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(owner),
        )
        .expect("reader sync");
        reader.set_secure_context(secure.clone(), None);
        reader.set_author_signing((*signing).clone());
        // The repair request is the only state request in this test. Both
        // stores are group-signed, so each would otherwise bootstrap.
        holder.silence_bootstrap();
        reader.silence_bootstrap();
        prepare_reader(&reader);
        holder.start().await.expect("start holder");
        reader.start().await.expect("start reader");

        let retained = {
            let store = holder.read().await;
            serialize_retained_group_image(&store).expect("retained image")
        };
        let max_wire =
            crate::gossip::pubsub::max_signed_v3_payload_bytes(topic).expect("wire budget");
        let frames =
            crate::kv::retained_paging::split_image(&retained, max_wire.saturating_sub(16 * 1024))
                .expect("paged frames");
        assert!(
            frames.len() > 2,
            "history must span a manifest and more than one data page, got {}",
            frames.len()
        );
        let expected_buffered_pages = frames.len() - 2;
        for (index, frame) in frames.iter().enumerate() {
            if index == 1 {
                continue;
            }
            let wire = KvStoreSync::sign_publication(
                &holder.store,
                &secure,
                None,
                &signing,
                KvMutationKind::RetainedState,
                peer(1),
                frame.clone(),
            )
            .await
            .expect("sign retained frame");
            pubsub
                .publish(topic.to_string(), bytes::Bytes::from(wire))
                .await
                .expect("publish retained frame");
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while reader.pending_retained_page_count_for_test() < expected_buffered_pages {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("partial retained image was not buffered");
        assert!(
            reader.read().await.get("large-0").is_none(),
            "a missing page must not apply the image"
        );
        assert_eq!(
            reader
                .state_sync_snapshot()
                .incomplete_retained_images_pruned,
            0
        );
        assert_eq!(reader.state_sync_snapshot().requests_sent, 0);
        (holder, reader)
    }

    /// #1117 prune half: one dropped page of a multi-page retained image is
    /// counted when the inflight TTL discards it, and that drop re-requests
    /// the full state so the replica converges. The post-convergence digest
    /// beacon is ADR 0092 and is not this path.
    #[tokio::test]
    async fn incomplete_retained_image_prune_counts_the_drop_and_rerequests() {
        let (holder, reader) = start_partial_retained_image(|_| {}).await;
        reader.expire_and_reap_retained_images_for_test().await;

        let after = reader.state_sync_snapshot();
        assert_eq!(
            after.incomplete_retained_images_pruned, 1,
            "the TTL drop must be counted"
        );
        assert_eq!(
            after.requests_sent, 1,
            "the drop must re-request the full retained state"
        );
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if reader.read().await.get("large-0").is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("re-requested retained image did not converge");
        assert_eq!(
            reader.read().await.get("large-0").expect("converged").value,
            vec![0; crate::kv::entry::MAX_INLINE_SIZE]
        );
        assert!(holder.state_sync_snapshot().requests_received >= 1);
        assert!(holder.state_sync_snapshot().requests_answered >= 1);
    }

    /// The listener's prune-deadline arm must reap with no further page.
    /// Calling repair directly would still pass if that arm were removed.
    #[tokio::test]
    async fn incomplete_retained_image_prune_wakes_the_listener_on_the_deadline() {
        let (holder, reader) = start_partial_retained_image(|reader| {
            reader.set_retained_prune_wait_override_for_test(Duration::from_millis(20));
        })
        .await;
        reader.expire_pending_retained_images_for_test();
        tokio::time::timeout(Duration::from_secs(5), async {
            while reader.state_sync_snapshot().requests_sent == 0
                || reader
                    .state_sync_snapshot()
                    .incomplete_retained_images_pruned
                    == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("listener did not wake on the prune deadline");
        let after = reader.state_sync_snapshot();
        assert_eq!(after.incomplete_retained_images_pruned, 1);
        assert_eq!(after.requests_sent, 1);
        tokio::time::timeout(Duration::from_secs(5), async {
            while holder.state_sync_snapshot().requests_received == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("holder did not see the listener's re-request");
    }

    /// The listener retry arm must publish the second attempt after the
    /// first publish fails. No further page arrives, and nothing calls
    /// `reap_pruned_retained_images_now`. Removing the retry select arm
    /// leaves the listener blocked on recv, so this times out.
    #[tokio::test]
    async fn retained_image_repair_listener_retries_after_a_failed_publish() {
        let retry_after = Duration::from_millis(400);
        let (holder, reader) = start_partial_retained_image(|reader| {
            reader.set_retained_prune_wait_override_for_test(Duration::from_millis(20));
            reader.set_retained_repair_retry_override_for_test(retry_after);
            reader.fail_next_retained_repair_publishes_for_test(1);
        })
        .await;
        let started = Arc::clone(&reader.retained_repair_started);
        reader.expire_pending_retained_images_for_test();
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("listener did not attempt the first re-request");
        let failed = reader.state_sync_snapshot();
        assert_eq!(
            failed.incomplete_retained_images_pruned, 1,
            "the TTL drop must be counted before the retry"
        );
        assert_eq!(
            failed.requests_sent, 0,
            "the failed first publish must not count as sent"
        );
        assert_eq!(
            holder.state_sync_snapshot().requests_received,
            0,
            "the holder must not see the failed first publish"
        );

        tokio::time::timeout(retry_after + Duration::from_secs(2), async {
            while reader.state_sync_snapshot().requests_sent == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("listener retry arm did not publish the second request");
        assert_eq!(reader.state_sync_snapshot().requests_sent, 1);
        tokio::time::timeout(Duration::from_secs(5), async {
            while holder.state_sync_snapshot().requests_received == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("holder did not receive the listener retry");
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if reader.read().await.get("large-0").is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("retried retained image did not converge");
        assert_eq!(
            reader.read().await.get("large-0").expect("converged").value,
            vec![0; crate::kv::entry::MAX_INLINE_SIZE]
        );
        tokio::time::sleep(retry_after + Duration::from_millis(200)).await;
        assert_eq!(
            reader.state_sync_snapshot().requests_sent,
            1,
            "a failed first attempt plus one retry must not send a third"
        );
        assert_eq!(
            holder.state_sync_snapshot().requests_received,
            1,
            "the holder must see only the retry"
        );
        assert!(holder.state_sync_snapshot().requests_answered >= 1);
    }

    /// A published re-request can still be suppressed by the holder's
    /// cooldown. The repair stays pending and sends one more attempt after
    /// that window, then stops.
    #[tokio::test]
    async fn retained_image_repair_retries_after_the_holder_cooldown() {
        let sync = make_sync("1117-repair-cooldown", AccessPolicy::Signed).await;
        sync.set_retained_repair_retry_override_for_test(Duration::from_millis(80));
        sync.seed_incomplete_retained_page_for_test().await;
        sync.expire_and_reap_retained_images_for_test().await;
        assert_eq!(
            sync.state_sync_snapshot().incomplete_retained_images_pruned,
            1
        );
        assert_eq!(sync.state_sync_snapshot().requests_sent, 1);
        sync.reap_pruned_retained_images_now().await;
        assert_eq!(
            sync.state_sync_snapshot().requests_sent,
            1,
            "the cooldown retry must not publish immediately"
        );
        tokio::time::sleep(Duration::from_millis(160)).await;
        sync.reap_pruned_retained_images_now().await;
        assert_eq!(sync.state_sync_snapshot().requests_sent, 2);
        assert_eq!(
            sync.state_sync_snapshot().incomplete_retained_images_pruned,
            1
        );
        sync.reap_pruned_retained_images_now().await;
        assert_eq!(sync.state_sync_snapshot().requests_sent, 2);
    }

    /// A failed publish keeps the pending repair and retries after the
    /// holder cooldown.
    #[tokio::test]
    async fn retained_image_repair_retries_when_publish_fails() {
        let sync = make_sync("1117-repair-fail", AccessPolicy::Signed).await;
        sync.set_retained_repair_retry_override_for_test(Duration::from_millis(80));
        sync.fail_next_retained_repair_publishes_for_test(1);
        sync.seed_incomplete_retained_page_for_test().await;
        sync.expire_and_reap_retained_images_for_test().await;
        assert_eq!(
            sync.state_sync_snapshot().incomplete_retained_images_pruned,
            1
        );
        assert_eq!(sync.state_sync_snapshot().requests_sent, 0);
        sync.reap_pruned_retained_images_now().await;
        assert_eq!(sync.state_sync_snapshot().requests_sent, 0);
        tokio::time::sleep(Duration::from_millis(160)).await;
        sync.reap_pruned_retained_images_now().await;
        assert_eq!(sync.state_sync_snapshot().requests_sent, 1);
        assert_eq!(
            sync.state_sync_snapshot().incomplete_retained_images_pruned,
            1
        );
    }

    /// Cancel during the publication-gate wait must end the repair. The
    /// gate read itself cannot be cancelled unless the whole wait is inside
    /// `select`.
    #[tokio::test]
    async fn retained_image_repair_wait_ends_when_sync_is_cancelled() {
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let owner_kp = crate::identity::AgentKeypair::generate().expect("owner");
        let owner = owner_kp.agent_id();
        let (_info, mut contexts, group_id) = encrypted_group(&[owner]);
        let ctx = contexts.remove(0);
        let mut sync = make_encrypted_sync(
            "group/1117-repair-cancel",
            pubsub,
            21,
            owner,
            owner,
            &owner_kp,
            ctx,
            group_id,
            peer(1),
        )
        .await;
        let gate: GssPublicationGate = Arc::new(tokio::sync::RwLock::new(()));
        sync.set_gss_publication_gate(Arc::clone(&gate));
        sync.seed_incomplete_retained_page_for_test().await;
        let _held = gate.write().await;
        let started = Arc::clone(&sync.retained_repair_started);
        let cancel = sync.cancel.clone();
        let repair = tokio::spawn(async move {
            sync.expire_and_reap_retained_images_for_test().await;
        });
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("repair did not reach the gate wait");
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), repair)
            .await
            .expect("cancel did not end the retained-image repair wait")
            .expect("repair task");
    }

    #[tokio::test]
    async fn group_signed_retained_recovery_requires_fresh_revision_without_sockets() {
        let keypair = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner = keypair.agent_id();
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "ab".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let source_ctx = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("source context"),
        );
        let target_ctx = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("target context"),
        );
        let id = store_id(91);
        let source = Arc::new(RwLock::new(
            KvStore::new_group_signed(
                id,
                "Wiki".to_string(),
                owner,
                group.stable_group_id().as_bytes().to_vec(),
                source_ctx.clone(),
            )
            .expect("source store"),
        ));
        let target = Arc::new(RwLock::new(
            KvStore::new_group_signed(
                id,
                "Wiki".to_string(),
                owner,
                group.stable_group_id().as_bytes().to_vec(),
                target_ctx.clone(),
            )
            .expect("target store"),
        ));
        source
            .write()
            .await
            .put(
                "barrier".to_string(),
                b"fresh".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("local durable candidate");
        let image = bincode::serialize(&*source.read().await).expect("retained image");
        let signing = Arc::new(AuthorSigning::from_keypair(&keypair).expect("signing"));
        let source_secure = source_ctx.clone() as SharedKvSecureContext;
        let target_secure = target_ctx.clone() as SharedKvSecureContext;
        let old_wire = KvStoreSync::sign_publication(
            &source,
            &source_secure,
            None,
            &signing,
            KvMutationKind::RetainedState,
            peer(1),
            image.clone(),
        )
        .await
        .expect("old signed image");

        group.state_revision += 1;
        source_ctx.update_from_group(&group);
        target_ctx.update_from_group(&group);
        let pages = Arc::new(std::sync::Mutex::new(RetainedPagePool::default()));
        assert!(
            !KvStoreSync::merge_group_signed_record(
                &target_secure,
                None,
                &target,
                &id,
                peer(2),
                &old_wire,
                &pages,
            )
            .await,
            "old signed image must not pass a new revision"
        );
        assert!(target.read().await.get("barrier").is_none());

        let fresh_wire = KvStoreSync::sign_publication(
            &source,
            &source_secure,
            None,
            &signing,
            KvMutationKind::RetainedState,
            peer(1),
            image,
        )
        .await
        .expect("fresh signed image");
        assert!(
            KvStoreSync::merge_group_signed_record(
                &target_secure,
                None,
                &target,
                &id,
                peer(2),
                &fresh_wire,
                &pages,
            )
            .await,
            "freshly signed retained history must merge"
        );
        assert_eq!(
            target.read().await.get("barrier").expect("recovered").value,
            b"fresh"
        );
    }

    #[tokio::test]
    async fn group_signed_retained_revocation_while_waiting_for_store_write_rejects() {
        let owner_keypair = crate::identity::AgentKeypair::generate().expect("owner keypair");
        let writer_keypair = crate::identity::AgentKeypair::generate().expect("writer keypair");
        let owner = owner_keypair.agent_id();
        let writer = writer_keypair.agent_id();
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "cd".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        group.add_member(
            hex::encode(writer.as_bytes()),
            crate::groups::GroupRole::Member,
            Some(hex::encode(owner.as_bytes())),
            None,
        );
        let context = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("public context"),
        );
        assert!(context.is_authorized_writer(&writer));
        let secure = context.clone() as SharedKvSecureContext;
        let id = store_id(94);
        let source = Arc::new(RwLock::new(
            KvStore::new_group_signed(
                id,
                "Wiki".to_string(),
                owner,
                group.stable_group_id().as_bytes().to_vec(),
                context.clone(),
            )
            .expect("source store"),
        ));
        let target = Arc::new(RwLock::new(
            KvStore::new_group_signed(
                id,
                "Wiki".to_string(),
                owner,
                group.stable_group_id().as_bytes().to_vec(),
                context.clone(),
            )
            .expect("target store"),
        ));
        source
            .write()
            .await
            .put(
                "revoked-image".to_string(),
                b"must-not-merge".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("source put");
        let image = bincode::serialize(&*source.read().await).expect("retained image");
        let writer_signing =
            Arc::new(AuthorSigning::from_keypair(&writer_keypair).expect("writer"));
        let old_wire = KvStoreSync::sign_publication(
            &source,
            &secure,
            None,
            &writer_signing,
            KvMutationKind::RetainedState,
            peer(1),
            image.clone(),
        )
        .await
        .expect("valid old-revision writer image");
        let pages = Arc::new(std::sync::Mutex::new(RetainedPagePool::default()));

        // This is the real merge future, not a recreated authorization
        // helper. With no refresh hook, its first await is store.write(): a
        // Pending poll while we hold that guard means old-revision signature,
        // membership, payload binding, and page admission already passed.
        let merge = KvStoreSync::merge_group_signed_record(
            &secure,
            None,
            &target,
            &id,
            peer(2),
            &old_wire,
            &pages,
        );
        tokio::pin!(merge);
        {
            let _held_write = target.write().await;
            assert!(futures::poll!(merge.as_mut()).is_pending());

            group.remove_member(
                &hex::encode(writer.as_bytes()),
                Some(hex::encode(owner.as_bytes())),
            );
            group.state_revision += 1;
            context.update_from_group(&group);
            assert!(!context.is_authorized_writer(&writer));
        }

        assert!(
            !tokio::time::timeout(Duration::from_secs(2), merge.as_mut())
                .await
                .expect("blocked merge completion"),
            "retained image from a now-revoked endorser must be rejected"
        );
        {
            let after = target.read().await;
            assert!(after.get("revoked-image").is_none());
            assert_eq!(after.last_history_endorser(), None);
        }

        // Positive control: the same image, freshly signed by the still
        // authorized owner at the current revision, remains mergeable.
        let owner_signing = Arc::new(AuthorSigning::from_keypair(&owner_keypair).expect("owner"));
        let current_wire = KvStoreSync::sign_publication(
            &source,
            &secure,
            None,
            &owner_signing,
            KvMutationKind::RetainedState,
            peer(1),
            image,
        )
        .await
        .expect("current authorized image");
        assert!(tokio::time::timeout(
            Duration::from_secs(2),
            KvStoreSync::merge_group_signed_record(
                &secure,
                None,
                &target,
                &id,
                peer(2),
                &current_wire,
                &pages,
            ),
        )
        .await
        .expect("positive merge completion"));
        let after = target.read().await;
        assert_eq!(
            after.get("revoked-image").expect("current image").value,
            b"must-not-merge"
        );
        assert_eq!(after.last_history_endorser(), Some(&owner));
    }

    #[tokio::test(start_paused = true)]
    async fn public_revision_wake_discards_old_serve_and_cancel_wins_without_sockets() {
        let old = PublicAuthorizationVersion {
            generation: 0,
            revision: 2,
            binding: [2; 32],
            valid: true,
        };
        let (sender, mut changes) = tokio::sync::watch::channel(old);
        let evidence = Arc::new(std::sync::Mutex::new(ServedEvidence {
            authorization: Some(old),
            saw_nonempty: true,
            ..ServedEvidence::default()
        }));
        let mut observed = Some(old);
        let mut delays = state_request_delays();
        for _ in 0..STATE_REQUEST_RETRY_SECS.len() + 4 {
            let _ = delays.next();
        }
        assert_eq!(delays.next(), Some(300), "pre-change capped tail");
        assert!(!changes.has_changed().expect("watch open"));
        let current = PublicAuthorizationVersion {
            generation: 1,
            revision: 3,
            binding: [3; 32],
            valid: true,
        };
        sender.send_replace(current);
        tokio::time::timeout(Duration::from_secs(2), changes.changed())
            .await
            .expect("revision wake timeout")
            .expect("revision wake");
        assert_eq!(
            observe_public_authorization_change(&mut changes, &mut observed, &evidence),
            Some(true)
        );
        assert_eq!(observed, Some(current));
        delays = state_request_delays();
        assert_eq!(delays.next(), Some(1), "new revision restarts fast cadence");
        assert!(served_evidence_for_authorization(&evidence, Some(&changes), Some(old)).is_none());
        {
            let current_evidence =
                served_evidence_for_authorization(&evidence, Some(&changes), Some(current))
                    .expect("new generation admitted");
            assert!(
                !current_evidence.saw_nonempty,
                "old served proof was cleared"
            );
        }

        sender.send_replace(current);
        tokio::time::timeout(Duration::from_secs(2), changes.changed())
            .await
            .expect("same-value wake timeout")
            .expect("same-value wake");
        assert_eq!(
            observe_public_authorization_change(&mut changes, &mut observed, &evidence),
            Some(false),
            "unchanged authorization cannot restart wire requests"
        );

        // The same cancellation token used by the resident requester must
        // end a parked watch wait, even if no subsequent revision arrives.
        let cancel = tokio_util::sync::CancellationToken::new();
        let child = cancel.clone();
        let parked = tokio::spawn(async move {
            tokio::select! {
                biased;
                () = child.cancelled() => true,
                _ = changes.changed() => false,
            }
        });
        tokio::task::yield_now().await;
        cancel.cancel();
        assert!(tokio::time::timeout(Duration::from_secs(2), parked)
            .await
            .expect("parked cancel timeout")
            .expect("parked task reaped"));
    }

    #[tokio::test(start_paused = true)]
    async fn public_request_slot_loop_restarts_after_convergence_and_silences_without_sockets() {
        let old = PublicAuthorizationVersion {
            generation: 0,
            revision: 2,
            binding: [2; 32],
            valid: true,
        };
        let (changes_tx, changes_rx) = tokio::sync::watch::channel(old);
        let store = Arc::new(RwLock::new(
            KvStore::new(
                store_id(92),
                "Wiki".to_string(),
                agent(1),
                AccessPolicy::Signed,
            )
            .expect("in-memory store"),
        ));
        let empty_digest = store.read().await.served_digest();
        let weak_store = Arc::downgrade(&store);
        let evidence = Arc::new(std::sync::Mutex::new(ServedEvidence {
            authorization: Some(old),
            ..ServedEvidence::default()
        }));
        let active = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel = tokio_util::sync::CancellationToken::new();
        let bootstrap_cancel = tokio_util::sync::CancellationToken::new();
        let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
        let worker_evidence = Arc::clone(&evidence);
        let worker_active = Arc::clone(&active);
        let worker_stopped = Arc::clone(&stopped);
        let worker_cancel = cancel.clone();
        let worker_bootstrap_cancel = bootstrap_cancel.clone();
        let worker = tokio::spawn(async move {
            let mut schedule = RequestSlotScheduler::new(Some(changes_rx));
            while schedule
                .next_slot(RequestSlotContext {
                    cancel: &worker_cancel,
                    bootstrap_cancel: &worker_bootstrap_cancel,
                    stopped: &worker_stopped,
                    refresh: None,
                    evidence: &worker_evidence,
                    store: &weak_store,
                    bootstrap_active: &worker_active,
                })
                .await
            {
                sent.send(schedule.version.expect("public version").revision)
                    .expect("in-memory publication");
                schedule.request_published();
            }
        });

        // The first request is necessary to discover an owner. A matching
        // empty v2 digest still leaves the original four-request discovery
        // window open for another holder with content.
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), received.recv())
                .await
                .expect("first request timeout"),
            Some(2)
        );
        evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .digests
            .insert(
                peer(1),
                ServedState {
                    digest: empty_digest,
                    entry_count: 0,
                },
            );
        for _ in 1..STATE_REQUEST_DISCOVERY_MIN_SLOTS {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(25), received.recv())
                    .await
                    .expect("discovery request timeout"),
                Some(2)
            );
        }
        tokio::time::sleep(Duration::from_secs(25)).await;
        tokio::task::yield_now().await;
        assert!(!active.load(std::sync::atomic::Ordering::Relaxed));
        tokio::time::sleep(Duration::from_secs(25)).await;
        tokio::task::yield_now().await;
        assert!(received.try_recv().is_err(), "no wire while unchanged");

        changes_tx.send_replace(PublicAuthorizationVersion {
            generation: 1,
            revision: 3,
            binding: [3; 32],
            valid: true,
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), received.recv())
                .await
                .expect("new fast request timeout"),
            Some(3),
            "new fast request slot"
        );
        assert!(received.try_recv().is_err());
        assert!(!active.load(std::sync::atomic::Ordering::Relaxed));
        evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .digests
            .insert(
                peer(1),
                ServedState {
                    digest: empty_digest,
                    entry_count: 0,
                },
            );
        for _ in 1..STATE_REQUEST_DISCOVERY_MIN_SLOTS {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(25), received.recv())
                    .await
                    .expect("recovery discovery request timeout"),
                Some(3)
            );
        }
        tokio::time::sleep(Duration::from_secs(25)).await;
        tokio::task::yield_now().await;
        assert!(!active.load(std::sync::atomic::Ordering::Relaxed));
        assert!(received.try_recv().is_err(), "re-converged and parked");
        // Silence only AFTER the second convergence has parked the real
        // scheduler, so this covers the reviewed task-retention defect.
        stopped.store(true, std::sync::atomic::Ordering::Relaxed);
        bootstrap_cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("parked silence timeout")
            .expect("silenced requester reaped");
        assert!(received.try_recv().is_err());
        cancel.cancel();
    }

    #[tokio::test(start_paused = true)]
    async fn request_slots_keep_four_request_discovery_window_for_v1_and_v2() {
        assert_eq!(STATE_REQUEST_DISCOVERY_MIN_SLOTS, 4);
        let mut partial = KvStore::new(
            store_id(94),
            "Wiki".to_string(),
            agent(1),
            AccessPolicy::Signed,
        )
        .expect("local store");
        partial
            .put(
                "cached-only".to_string(),
                b"partial".to_vec(),
                "text/plain".to_string(),
                peer(2),
            )
            .expect("partial cache replay");
        let store = Arc::new(RwLock::new(partial));
        let weak_store = Arc::downgrade(&store);
        let evidence = Arc::new(std::sync::Mutex::new(ServedEvidence::default()));
        let active = std::sync::atomic::AtomicBool::new(true);
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let cancel = tokio_util::sync::CancellationToken::new();
        let bootstrap_cancel = tokio_util::sync::CancellationToken::new();
        let context = || RequestSlotContext {
            cancel: &cancel,
            bootstrap_cancel: &bootstrap_cancel,
            stopped: &stopped,
            refresh: None,
            evidence: &evidence,
            store: &weak_store,
            bootstrap_active: &active,
        };

        let mut legacy = RequestSlotScheduler::new(None);
        assert!(legacy.next_slot(context()).await, "initial request");
        legacy.request_published();
        evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .saw_nonempty = true;
        for slot in 1..STATE_REQUEST_DISCOVERY_MIN_SLOTS {
            assert!(
                legacy.next_slot(context()).await,
                "v1 marker and partial local state must not stop request {slot}"
            );
            legacy.request_published();
        }
        assert!(
            !legacy.next_slot(context()).await,
            "v1 fallback can retire only after the original four requests"
        );

        *evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = ServedEvidence::default();
        let mut matching_partial_v2 = RequestSlotScheduler::new(None);
        assert!(
            matching_partial_v2.next_slot(context()).await,
            "initial v2 request"
        );
        matching_partial_v2.request_published();
        let digest = store.read().await.served_digest();
        evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .digests
            .insert(
                peer(1),
                ServedState {
                    digest,
                    entry_count: 1,
                },
            );
        for slot in 1..STATE_REQUEST_DISCOVERY_MIN_SLOTS {
            assert!(
                matching_partial_v2.next_slot(context()).await,
                "partial holder's matching v2 digest cannot stop request {slot}"
            );
            matching_partial_v2.request_published();
        }
        assert!(
            !matching_partial_v2.next_slot(context()).await,
            "matching v2 digest stops before request five"
        );

        let empty_store = Arc::new(RwLock::new(
            KvStore::new(
                store_id(95),
                "Empty".to_string(),
                agent(1),
                AccessPolicy::Signed,
            )
            .expect("empty local store"),
        ));
        let empty_digest = empty_store.read().await.served_digest();
        let empty_weak_store = Arc::downgrade(&empty_store);
        let empty_evidence = Arc::new(std::sync::Mutex::new(ServedEvidence::default()));
        let empty_context = || RequestSlotContext {
            cancel: &cancel,
            bootstrap_cancel: &bootstrap_cancel,
            stopped: &stopped,
            refresh: None,
            evidence: &empty_evidence,
            store: &empty_weak_store,
            bootstrap_active: &active,
        };
        let mut matching_empty_v2 = RequestSlotScheduler::new(None);
        assert!(matching_empty_v2.next_slot(empty_context()).await);
        matching_empty_v2.request_published();
        empty_evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .digests
            .insert(
                peer(3),
                ServedState {
                    digest: empty_digest,
                    entry_count: 0,
                },
            );
        for slot in 1..STATE_REQUEST_DISCOVERY_MIN_SLOTS {
            assert!(
                matching_empty_v2.next_slot(empty_context()).await,
                "empty non-owner's v2 digest cannot stop request {slot}"
            );
            matching_empty_v2.request_published();
        }
        assert!(
            !matching_empty_v2.next_slot(empty_context()).await,
            "matching empty v2 digest stops before request five"
        );
    }

    /// #1117 beacon half, scheduler behaviour without sockets: a sealed
    /// beacon scheduler PARKS after convergence (it must not exit — the
    /// parked loop is the beacon carrier), declares its digest on the
    /// existing liveness tick, ignores divergence heard before parking, and
    /// a later divergent beacon grants a fresh request slot with the adopt
    /// window re-armed and the served evidence cleared.
    #[tokio::test(start_paused = true)]
    async fn sealed_parked_scheduler_beacons_on_liveness_and_wakes_on_digest_divergence() {
        let owner = agent(1);
        let mut store = KvStore::new(
            store_id(73),
            "sealed".to_string(),
            owner,
            AccessPolicy::Signed,
        )
        .expect("store");
        store
            .put(
                "held".to_string(),
                b"v".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed");
        let store = Arc::new(RwLock::new(store));
        let weak_store = Arc::downgrade(&store);
        let digest = store.read().await.served_digest();
        let evidence = Arc::new(std::sync::Mutex::new(ServedEvidence::default()));
        evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .digests
            .insert(
                peer(1),
                ServedState {
                    digest,
                    entry_count: 1,
                },
            );
        let active = std::sync::atomic::AtomicBool::new(true);
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let cancel = tokio_util::sync::CancellationToken::new();
        let bootstrap_cancel = tokio_util::sync::CancellationToken::new();
        let (divergence_tx, divergence_rx) = tokio::sync::watch::channel(0u64);
        let beacon_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&beacon_calls);
        let hook: DigestBeaconHook = Arc::new(move || {
            counted.fetch_add(1, Ordering::Relaxed);
            Box::pin(std::future::ready(()))
        });
        let context = || RequestSlotContext {
            cancel: &cancel,
            bootstrap_cancel: &bootstrap_cancel,
            stopped: &stopped,
            refresh: None,
            evidence: &evidence,
            store: &weak_store,
            bootstrap_active: &active,
        };
        let mut schedule =
            RequestSlotScheduler::new(None).with_digest_beacon(Some(hook), Some(divergence_rx));
        for slot in 0..STATE_REQUEST_DISCOVERY_MIN_SLOTS {
            assert!(
                schedule.next_slot(context()).await,
                "discovery slot {slot} must still publish"
            );
            schedule.request_published();
        }
        // Divergence heard while the tail was still active is that tail's
        // business; it must not fire the moment this replica parks.
        assert!(divergence_tx.send_if_modified(|epoch| {
            *epoch += 1;
            true
        }));
        // Scope the pinned parked future: its hidden stack slot must drop
        // before the scheduler can be borrowed for the repair-tail checks.
        let woke =
            {
                let parked = schedule.next_slot(context());
                tokio::pin!(parked);
                assert!(
                    matches!(
                        std::future::poll_fn(|cx| std::task::Poll::Ready(
                            std::future::Future::poll(parked.as_mut(), cx)
                        ))
                        .await,
                        std::task::Poll::Pending
                    ),
                    "a beacon scheduler parks at convergence instead of exiting"
                );
                let beacon_wait = std::future::poll_fn(|cx| {
                    if beacon_calls.load(Ordering::Relaxed) >= 1 {
                        return std::task::Poll::Ready(());
                    }
                    match std::future::Future::poll(parked.as_mut(), cx) {
                        std::task::Poll::Ready(true) => {
                            panic!("parked scheduler left its park before any divergence")
                        }
                        std::task::Poll::Ready(false) => panic!("parked scheduler ended"),
                        std::task::Poll::Pending => {
                            if beacon_calls.load(Ordering::Relaxed) >= 1 {
                                std::task::Poll::Ready(())
                            } else {
                                std::task::Poll::Pending
                            }
                        }
                    }
                });
                tokio::time::timeout(Duration::from_secs(60), beacon_wait)
                    .await
                    .expect("the parked liveness tick must carry a digest beacon");
                assert!(
                    !active.load(std::sync::atomic::Ordering::Relaxed),
                    "parking disarms the adopt window"
                );
                assert!(
                    matches!(
                        std::future::poll_fn(|cx| std::task::Poll::Ready(
                            std::future::Future::poll(parked.as_mut(), cx)
                        ))
                        .await,
                        std::task::Poll::Pending
                    ),
                    "pre-park divergence must stay swallowed"
                );
                assert!(divergence_tx.send_if_modified(|epoch| {
                    *epoch += 1;
                    true
                }));
                tokio::time::timeout(Duration::from_secs(5), &mut parked)
                    .await
                    .expect("divergence must wake the parked scheduler")
            };
        assert!(
            active.load(std::sync::atomic::Ordering::Relaxed),
            "the wake re-arms the adopt window for the repair serve"
        );
        assert!(
            evidence
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .digests
                .is_empty(),
            "the wake clears served evidence — the digests that retired the \
             previous tail describe the old local state"
        );
        assert!(woke, "a divergent beacon grants a fresh request slot");
        // The woken scheduler is now in its repair tail. It must KEEP
        // declaring its digest on the tick: an ahead replica that went
        // silent while repairing would leave a stale peer with no wake-up
        // (#1117 lost-update deadlock). The granted slot's wait runs while
        // ticks pass, so more beacons must leave during it.
        let before = beacon_calls.load(Ordering::Relaxed);
        // Drive the tail to its long (15 s) wait: two granted slots, then
        // the third wait spans several liveness ticks, so a beacon must
        // leave before that wait can expire.
        for slot in 0..2 {
            assert!(
                schedule.next_slot(context()).await,
                "repair-tail slot {slot} must publish"
            );
            schedule.request_published();
        }
        let tail_wait = schedule.next_slot(context());
        tokio::pin!(tail_wait);
        let more_beacons = std::future::poll_fn(|cx| {
            if beacon_calls.load(Ordering::Relaxed) > before {
                return std::task::Poll::Ready(());
            }
            match std::future::Future::poll(tail_wait.as_mut(), cx) {
                std::task::Poll::Ready(true) => {
                    panic!("slot granted without fresh served evidence")
                }
                std::task::Poll::Ready(false) => panic!("repair-tail scheduler ended"),
                std::task::Poll::Pending => {
                    if beacon_calls.load(Ordering::Relaxed) > before {
                        std::task::Poll::Ready(())
                    } else {
                        std::task::Poll::Pending
                    }
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(60), more_beacons)
            .await
            .expect("a repairing post-convergence scheduler keeps beaconing");
    }

    /// #1117: a difference the repair cannot close (pruning off under
    /// `Allowlisted`, or a checkpointed store where the prune-adopt never
    /// runs) recurs forever with BOTH digests fixed — it must cost at most
    /// one bounded tail per repeat window, never a 30-second re-request
    /// cycle. A genuinely new (declared, local) pair wakes sooner,
    /// rate-capped per verified author, and a cap-deferred pair is not
    /// consumed. The repeat window also un-suppresses a pair whose earlier
    /// repair could not run (the holder was offline): suppression is
    /// never permanent.
    #[tokio::test(start_paused = true)]
    async fn beacon_wake_gate_bounds_wakes_for_a_lasting_difference() {
        let mut gate = BeaconWakeGate::default();
        let member = agent(3);
        let declared = [7u8; 32];
        let local = [9u8; 32];
        assert!(
            gate.should_wake(member, declared, local),
            "a new divergence wakes"
        );
        for _ in 0..10 {
            assert!(
                !gate.should_wake(member, declared, local),
                "the identical recurring pair must stay suppressed"
            );
        }
        // A new declared digest is new information, but the per-author cap
        // defers it while the first wake's repair interval still runs —
        // without consuming it.
        let next_declared = [8u8; 32];
        assert!(
            !gate.should_wake(member, next_declared, local),
            "the per-author cap defers a fresh pair inside the repair interval"
        );
        tokio::time::sleep(KEY_GAP_REPAIR_RETRY_AFTER).await;
        assert!(
            gate.should_wake(member, next_declared, local),
            "a deferred fresh pair earns its wake once the cap lapses"
        );
        // Still inside the repeat window, the first pair stays suppressed.
        assert!(
            !gate.should_wake(member, declared, local),
            "a recorded pair stays suppressed inside the repeat window"
        );
        // A changed local digest makes the ORIGINAL declared digest a new
        // pair again: this replica merged state since that pair was seen.
        tokio::time::sleep(KEY_GAP_REPAIR_RETRY_AFTER).await;
        let moved_local = [1u8; 32];
        assert!(
            gate.should_wake(member, declared, moved_local),
            "a moved local digest re-opens the original pair"
        );
        // The window lapses: a repair that never ran (the holder was
        // offline) earns its retry — #238 patience at capped cadence.
        tokio::time::sleep(BEACON_WAKE_REPEAT_AFTER).await;
        assert!(
            gate.should_wake(member, declared, local),
            "the repeat window must re-open a recorded pair for retry"
        );
        // Authors are damped independently.
        assert!(
            gate.should_wake(agent(4), declared, local),
            "another author's divergence is not damped by this author's history"
        );
    }

    /// Above the jittered 15 s discovery wait (at most 18 s) and below the
    /// jittered 30 s tail start (at least 24 s). A slot still pending at
    /// this ceiling has parked; a discovery-prefix slot has returned.
    const DISCOVERY_SLOT_CEILING: Duration = Duration::from_secs(22);

    /// One parked sealed replica and its real [`RequestSlotScheduler`].
    /// Socket-free: the beacon hook does not publish, and the wake path is
    /// [`record_divergent_beacon`] — the same function the responder uses
    /// to move the diagnostic counters and the divergence watch.
    struct ChurnReplica {
        schedule: RequestSlotScheduler,
        evidence: Arc<std::sync::Mutex<ServedEvidence>>,
        store: Arc<RwLock<KvStore>>,
        weak_store: std::sync::Weak<RwLock<KvStore>>,
        active: std::sync::atomic::AtomicBool,
        stopped: std::sync::atomic::AtomicBool,
        cancel: tokio_util::sync::CancellationToken,
        bootstrap_cancel: tokio_util::sync::CancellationToken,
        digest: [u8; 32],
        divergence: tokio::sync::watch::Sender<u64>,
    }

    impl ChurnReplica {
        fn new() -> Self {
            let owner = agent(1);
            let mut store = KvStore::new(
                store_id(76),
                "churn".to_string(),
                owner,
                AccessPolicy::Signed,
            )
            .expect("store");
            store
                .put(
                    "held".to_string(),
                    b"v".to_vec(),
                    "text/plain".to_string(),
                    peer(1),
                )
                .expect("seed");
            let digest = store.served_digest();
            let store = Arc::new(RwLock::new(store));
            let weak_store = Arc::downgrade(&store);
            let (divergence, divergence_rx) = tokio::sync::watch::channel(0u64);
            let hook: DigestBeaconHook = Arc::new(|| Box::pin(std::future::ready(())));
            let schedule =
                RequestSlotScheduler::new(None).with_digest_beacon(Some(hook), Some(divergence_rx));
            Self {
                schedule,
                evidence: Arc::new(std::sync::Mutex::new(ServedEvidence::default())),
                store,
                weak_store,
                active: std::sync::atomic::AtomicBool::new(true),
                stopped: std::sync::atomic::AtomicBool::new(false),
                cancel: tokio_util::sync::CancellationToken::new(),
                bootstrap_cancel: tokio_util::sync::CancellationToken::new(),
                digest,
                divergence,
            }
        }

        fn restore_evidence(&self) {
            self.evidence
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .digests
                .insert(
                    peer(1),
                    ServedState {
                        digest: self.digest,
                        entry_count: 1,
                    },
                );
        }

        async fn take_grant(&mut self) -> Option<bool> {
            let ChurnReplica {
                schedule,
                evidence,
                weak_store,
                active,
                stopped,
                cancel,
                bootstrap_cancel,
                ..
            } = self;
            let context = RequestSlotContext {
                cancel,
                bootstrap_cancel,
                stopped,
                refresh: None,
                evidence,
                store: weak_store,
                bootstrap_active: active,
            };
            let slot = schedule.next_slot(context);
            tokio::pin!(slot);
            tokio::time::timeout(DISCOVERY_SLOT_CEILING, &mut slot)
                .await
                .ok()
        }

        /// Grant slots until the scheduler parks. Each `Some(true)` is one
        /// `StateRequest` publication.
        async fn publications_until_park(&mut self) -> u64 {
            let mut publications = 0u64;
            loop {
                match self.take_grant().await {
                    Some(true) => {
                        publications += 1;
                        self.schedule.request_published();
                        self.restore_evidence();
                        assert!(
                            publications <= STATE_REQUEST_DISCOVERY_MIN_SLOTS as u64,
                            "{publications} StateRequests before parking; one wake re-arms \
                             only the {STATE_REQUEST_DISCOVERY_MIN_SLOTS}-slot discovery prefix"
                        );
                    }
                    Some(false) => panic!("repair scheduler ended"),
                    None => return publications,
                }
            }
        }
    }

    /// #1601: twelve sealed members each churn a fresh digest, so pair
    /// suppression never applies. The per-group budget grants 4 wakes per
    /// rate-cap window — that 4 is hard-coded below, so raising
    /// `BEACON_WAKE_GROUP_BUDGET` fails this test — and the deferred
    /// remainder is read from [`StateSyncSnapshot`], not from a test-local
    /// tally. One burst wakes the real parked scheduler once; it publishes
    /// the discovery prefix of the state-request tail
    /// ([`STATE_REQUEST_DISCOVERY_MIN_SLOTS`] slots) and parks again.
    /// Twelve authors do not publish twelve tails.
    #[tokio::test(start_paused = true)]
    async fn beacon_wake_group_budget_bounds_scheduler_under_multi_author_churn() {
        // The issue's per-store cap. Not `BEACON_WAKE_GROUP_BUDGET`: a
        // looser constant must fail these asserts rather than move them.
        const GROUP_WAKE_BUDGET: u64 = 4;
        const CHURNING_AUTHORS: u8 = 12;
        const ROUNDS: u8 = 3;

        let mut replica = ChurnReplica::new();
        replica.restore_evidence();
        let discovery = replica.publications_until_park().await;
        assert_eq!(
            discovery, STATE_REQUEST_DISCOVERY_MIN_SLOTS as u64,
            "the parked replica converges on the discovery prefix before churn"
        );

        let counters = StateSyncCounters::default();
        let mut gate = BeaconWakeGate::default();
        let mut state_requests = 0u64;
        let mut deferred_pair = None;
        for round in 1..=ROUNDS {
            let before = counters.snapshot();
            for member in 2..=(CHURNING_AUTHORS + 1) {
                let mut declared = [0u8; 32];
                declared[0] = round;
                declared[1] = member;
                declared[2] = 0xA5;
                assert_ne!(declared, replica.digest, "a churn digest must diverge");
                let granted = record_divergent_beacon(
                    &mut gate,
                    &counters,
                    Some(&replica.divergence),
                    agent(member),
                    declared,
                    replica.digest,
                );
                if !granted {
                    deferred_pair = Some((member, declared));
                }
            }
            let after = counters.snapshot();
            let wakes = after.digest_beacon_divergences - before.digest_beacon_divergences;
            let deferred = after.digest_beacon_wakes_deferred - before.digest_beacon_wakes_deferred;
            assert_eq!(
                wakes, GROUP_WAKE_BUDGET,
                "round {round}: {wakes} granted wakes for {CHURNING_AUTHORS} churning authors"
            );
            assert_eq!(
                deferred,
                u64::from(CHURNING_AUTHORS) - GROUP_WAKE_BUDGET,
                "round {round}: the production deferred counter must record every damped beacon"
            );
            assert_eq!(wakes + deferred, u64::from(CHURNING_AUTHORS));

            let published = replica.publications_until_park().await;
            assert_eq!(
                published, STATE_REQUEST_DISCOVERY_MIN_SLOTS as u64,
                "round {round}: {CHURNING_AUTHORS} authors published {published} StateRequests; \
                 one burst re-arms one discovery prefix of the tail, not one tail per author"
            );
            state_requests += published;
        }

        let snap = counters.snapshot();
        assert_eq!(
            snap.digest_beacon_divergences,
            u64::from(ROUNDS) * GROUP_WAKE_BUDGET
        );
        assert_eq!(
            snap.digest_beacon_wakes_deferred,
            u64::from(ROUNDS) * (u64::from(CHURNING_AUTHORS) - GROUP_WAKE_BUDGET)
        );
        assert!(
            state_requests < u64::from(ROUNDS) * u64::from(CHURNING_AUTHORS),
            "StateRequest publications stayed inside the tail-schedule bound: {state_requests}"
        );

        // A budget-deferred beacon is not consumed (#238). The repair tail
        // above already ran longer than the rate-cap window, so the same
        // pair earns one wake and one tail.
        let (member, declared) = deferred_pair.expect("a full budget defers someone");
        let before = counters.snapshot();
        assert!(
            record_divergent_beacon(
                &mut gate,
                &counters,
                Some(&replica.divergence),
                agent(member),
                declared,
                replica.digest,
            ),
            "a budget-deferred pair earns its wake once the window slides"
        );
        let after = counters.snapshot();
        assert_eq!(
            after.digest_beacon_wakes_deferred, before.digest_beacon_wakes_deferred,
            "re-earning a deferred wake must not count as another deferral"
        );
        assert_eq!(
            after.digest_beacon_divergences,
            before.digest_beacon_divergences + 1
        );
        assert_eq!(
            replica.publications_until_park().await,
            STATE_REQUEST_DISCOVERY_MIN_SLOTS as u64,
            "the re-earned wake re-arms one discovery prefix"
        );
        assert_eq!(
            replica.store.read().await.served_digest(),
            replica.digest,
            "churn wakes the requester and does not rewrite local state"
        );
    }

    /// #1117: a NON-EMPTY lone holder that cannot converge (its peers
    /// cannot publish serve markers, so no evidence ever arrives) must
    /// still declare its digest — armed from the persistent tail. A
    /// holder left with ONLY tombstones (its last live key deleted, or a
    /// restart with just retained history) counts as content: the
    /// deletion must still reach a parked peer that missed it. A truly
    /// empty tailer stays silent; the empty-holder markers already speak
    /// for it.
    #[tokio::test(start_paused = true)]
    async fn lone_holder_scheduler_declares_from_the_persistent_tail() {
        let owner = agent(1);
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "13".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let context = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("public context"),
        );
        let mut store = KvStore::new_group_signed(
            store_id(74),
            "lone".to_string(),
            owner,
            group.stable_group_id().as_bytes().to_vec(),
            context,
        )
        .expect("store");
        store
            .put(
                "held".to_string(),
                b"v".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed");
        // Delete it again: the store ends live-empty with retained
        // tombstone history, exactly the deletion a parked peer could
        // have missed.
        store.remove("held").expect("tombstone");
        assert!(store.is_empty());
        assert!(store.has_retained_group_history());
        let store = Arc::new(RwLock::new(store));
        let weak_store = Arc::downgrade(&store);
        // No declarations at all: nobody can answer this holder.
        let evidence = Arc::new(std::sync::Mutex::new(ServedEvidence::default()));
        let active = std::sync::atomic::AtomicBool::new(true);
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let cancel = tokio_util::sync::CancellationToken::new();
        let bootstrap_cancel = tokio_util::sync::CancellationToken::new();
        let (_divergence_tx, divergence_rx) = tokio::sync::watch::channel(0u64);
        let beacon_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&beacon_calls);
        let hook: DigestBeaconHook = Arc::new(move || {
            counted.fetch_add(1, Ordering::Relaxed);
            Box::pin(std::future::ready(()))
        });
        let context = || RequestSlotContext {
            cancel: &cancel,
            bootstrap_cancel: &bootstrap_cancel,
            stopped: &stopped,
            refresh: None,
            evidence: &evidence,
            store: &weak_store,
            bootstrap_active: &active,
        };
        let mut schedule =
            RequestSlotScheduler::new(None).with_digest_beacon(Some(hook), Some(divergence_rx));
        // Drive past the front-loaded schedule into the persistent tail.
        for slot in 0..=STATE_REQUEST_RETRY_SECS.len() {
            assert!(
                schedule.next_slot(context()).await,
                "slot {slot}: an unanswered holder keeps asking"
            );
            schedule.request_published();
        }
        let tail_wait = schedule.next_slot(context());
        tokio::pin!(tail_wait);
        let declared = std::future::poll_fn(|cx| {
            if beacon_calls.load(Ordering::Relaxed) >= 1 {
                return std::task::Poll::Ready(());
            }
            match std::future::Future::poll(tail_wait.as_mut(), cx) {
                std::task::Poll::Ready(true) => panic!("slot granted without evidence"),
                std::task::Poll::Ready(false) => panic!("tail scheduler ended"),
                std::task::Poll::Pending => {
                    if beacon_calls.load(Ordering::Relaxed) >= 1 {
                        std::task::Poll::Ready(())
                    } else {
                        std::task::Poll::Pending
                    }
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(60), declared)
            .await
            .expect("a lone holder must declare its digest from the tail");
    }

    #[tokio::test(start_paused = true)]
    async fn public_request_slot_loop_resets_capped_tail_without_sockets() {
        let old = PublicAuthorizationVersion {
            generation: 0,
            revision: 2,
            binding: [2; 32],
            valid: true,
        };
        let (changes_tx, changes_rx) = tokio::sync::watch::channel(old);
        let store = Arc::new(RwLock::new(
            KvStore::new(
                store_id(93),
                "Wiki".to_string(),
                agent(1),
                AccessPolicy::Signed,
            )
            .expect("in-memory store"),
        ));
        let evidence = Arc::new(std::sync::Mutex::new(ServedEvidence::default()));
        let active = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel = tokio_util::sync::CancellationToken::new();
        let bootstrap_cancel = tokio_util::sync::CancellationToken::new();
        let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
        let worker_cancel = cancel.clone();
        let worker_bootstrap_cancel = bootstrap_cancel.clone();
        let worker = tokio::spawn(async move {
            let mut schedule = RequestSlotScheduler::new(Some(changes_rx));
            let weak_store = Arc::downgrade(&store);
            while schedule
                .next_slot(RequestSlotContext {
                    cancel: &worker_cancel,
                    bootstrap_cancel: &worker_bootstrap_cancel,
                    stopped: &stopped,
                    refresh: None,
                    evidence: &evidence,
                    store: &weak_store,
                    bootstrap_active: &active,
                })
                .await
            {
                sent.send(schedule.version.expect("public version").revision)
                    .expect("in-memory publication");
                schedule.request_published();
            }
        });
        for _ in 0..9 {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(370), received.recv())
                    .await
                    .expect("capped tail request timeout"),
                Some(2)
            );
        }
        tokio::task::yield_now().await;
        let changed_at = tokio::time::Instant::now();
        changes_tx.send_replace(PublicAuthorizationVersion {
            generation: 1,
            revision: 3,
            binding: [3; 32],
            valid: true,
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), received.recv())
                .await
                .expect("tail reset request timeout"),
            Some(3)
        );
        assert!(
            changed_at.elapsed() < Duration::from_secs(3),
            "revision change must reset the 300-second tail"
        );
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("requester cancel timeout")
            .expect("cancelled requester reaped");
    }

    #[test]
    fn group_signed_history_uses_actual_inner_and_outer_wire_bounds() {
        let topic = "group/public/wiki";
        let max_payload =
            crate::gossip::pubsub::max_signed_v3_payload_bytes(topic).expect("valid topic bound");
        let mutation = SignedKvMutation {
            group_id: b"group".to_vec(),
            store_id: [1; 32],
            epoch: 1,
            author_id: agent(1),
            author_pubkey: vec![0; 1952],
            algorithm: 0,
            kind: KvMutationKind::RetainedState,
            payload: Vec::new(),
            signature: vec![0; 3309],
        };
        let fixed_overhead = encode_delta(peer(1), &mutation).expect("encode").len();
        let fitting_len = max_payload.checked_sub(fixed_overhead).expect("wire room");
        let mut fitting = mutation.clone();
        fitting.payload = vec![0; fitting_len];
        assert_eq!(
            encode_delta(peer(1), &fitting)
                .expect("encode at bound")
                .len(),
            max_payload
        );
        fitting.payload.push(0);
        assert!(
            encode_delta(peer(1), &fitting)
                .expect("encode beyond bound")
                .len()
                > max_payload
        );
    }

    #[tokio::test]
    async fn authenticated_group_signed_delta_cannot_import_owner_checkpoint_authority() {
        let owner_keypair = crate::identity::AgentKeypair::generate().expect("owner keypair");
        let owner = owner_keypair.agent_id();
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "de".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let context = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("public context"),
        );
        let id = store_id(3);
        let group_id = group.stable_group_id().as_bytes().to_vec();
        let mut source = KvStore::new_group_signed(
            id,
            "Wiki".to_string(),
            owner,
            group_id.clone(),
            context.clone(),
        )
        .expect("source");
        source
            .put(
                "remote".to_string(),
                b"replacement".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("remote put");
        let pairs = source.checkpoint_pairs();
        let checkpoint =
            crate::kv::store::make_owner_checkpoint(crate::kv::store::OwnerCheckpointParams {
                topic: "group/public/fenced",
                store_id: &id,
                secret_key: owner_keypair.secret_key(),
                public_key: owner_keypair.public_key(),
                policy: &AccessPolicy::Signed,
                policy_version: u64::MAX,
                checkpoint_seq: 1,
                content_root: crate::kv::store::content_root(&id, source.name(), &pairs),
                timestamp: 0,
            })
            .expect("genuine creator checkpoint");
        let mut hostile = source.full_delta().expect("full delta");
        hostile.owner_checkpoint = Some(checkpoint);

        let mut target = KvStore::new_group_signed(
            id,
            "Wiki".to_string(),
            owner,
            group_id.clone(),
            context.clone(),
        )
        .expect("target");
        target
            .put(
                "concurrent".to_string(),
                b"local".to_vec(),
                "text/plain".to_string(),
                peer(2),
            )
            .expect("concurrent put");
        let target = Arc::new(RwLock::new(target));
        let signing = Arc::new(AuthorSigning::from_keypair(&owner_keypair).expect("signing"));
        let encoded = KvStoreSync::sign_publication(
            &target,
            &(context.clone() as SharedKvSecureContext),
            None,
            &signing,
            KvMutationKind::Delta,
            peer(1),
            bincode::serialize(&hostile).expect("delta bytes"),
        )
        .await
        .expect("authenticated group delta");

        assert!(
            !KvStoreSync::merge_group_signed_record(
                &(context as SharedKvSecureContext),
                None,
                &target,
                &id,
                peer(1),
                &encoded,
                &Arc::new(std::sync::Mutex::new(RetainedPagePool::default())),
            )
            .await,
            "non-content authority rejects the whole authenticated delta"
        );
        let target = target.read().await;
        assert!(
            target.get("concurrent").is_some(),
            "concurrent content survives"
        );
        assert!(
            target.get("remote").is_none(),
            "replacement content is not imported"
        );
        assert_eq!(target.name(), "Wiki");
        assert_eq!(target.owner(), Some(&owner));
        assert!(matches!(
            target.policy(),
            AccessPolicy::GroupSigned { group_id: current } if current == &group_id
        ));
    }

    #[tokio::test]
    async fn public_state_requests_follow_bound_current_read_policy() {
        let owner = agent(1);
        let outsider_keypair = crate::identity::AgentKeypair::generate().expect("outsider keypair");
        let outsider_signing =
            Arc::new(AuthorSigning::from_keypair(&outsider_keypair).expect("outsider signing"));
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "bc".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let context = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("public context"),
        );
        let shared = context.clone() as SharedKvSecureContext;
        let id = store_id(5);
        let request = KvSyncMessage::StateRequest { requester: peer(9) };
        let public_bytes = KvStoreSync::sign_public_control_message(
            &shared,
            None,
            &outsider_signing,
            &id,
            peer(9),
            &request,
        )
        .await
        .expect("public read permits a nonmember request");
        assert!(
            KvStoreSync::open_public_control_message(&shared, None, &id, &public_bytes)
                .await
                .is_some()
        );

        group.policy.read_access = crate::groups::GroupReadAccess::MembersOnly;
        group.state_revision += 1;
        context.update_from_group(&group);
        assert!(
            KvStoreSync::open_public_control_message(&shared, None, &id, &public_bytes)
                .await
                .is_none(),
            "the signed payload is bound to the old read policy"
        );
        assert!(
            KvStoreSync::sign_public_control_message(
                &shared,
                None,
                &outsider_signing,
                &id,
                peer(9),
                &request,
            )
            .await
            .is_none(),
            "a local nonmember cannot request members-only history"
        );

        // Bypass the local helper to model a malicious nonmember that signs
        // a correctly bound current-policy request. Receive admission still
        // rejects the author before the responder serves history.
        let payload = bind_public_payload(
            shared.authorization_binding().expect("binding"),
            &bincode::serialize(&request).expect("request bytes"),
        );
        let record = sign_mutation_with_snapshot(
            shared.group_id(),
            shared.current_epoch(),
            &outsider_signing,
            KvMutationKind::Control,
            &id,
            &payload,
        )
        .expect("malicious signed request");
        let bytes = encode_delta(peer(9), &record).expect("wire request");
        assert!(
            KvStoreSync::open_public_control_message(&shared, None, &id, &bytes)
                .await
                .is_none(),
            "members-only receive rejects a current-policy nonmember"
        );
        assert!(matches!(
            KvStoreSync::open_public_control_message_classified(&shared, None, &id, &bytes).await,
            Err(ControlOpenFailure::UnauthorizedRequest)
        ));
        assert!(matches!(
            KvStoreSync::open_public_control_message_classified(&shared, None, &id, b"bad control")
                .await,
            Err(ControlOpenFailure::Verify)
        ));

        group.add_member(
            hex::encode(outsider_signing.agent_id.as_bytes()),
            crate::groups::GroupRole::Member,
            Some(hex::encode(owner.as_bytes())),
            None,
        );
        group.policy.write_access = crate::groups::GroupWriteAccess::AdminOnly;
        group.state_revision += 1;
        context.update_from_group(&group);
        assert!(shared.is_authorized_reader(&outsider_signing.agent_id));
        assert!(!shared.is_authorized_writer(&outsider_signing.agent_id));
        let member_request = KvStoreSync::sign_public_control_message(
            &shared,
            None,
            &outsider_signing,
            &id,
            peer(9),
            &request,
        )
        .await
        .expect("members-only reader need not be a writer");
        assert!(
            KvStoreSync::open_public_control_message(&shared, None, &id, &member_request)
                .await
                .is_some()
        );
    }

    #[test]
    fn group_history_above_single_frame_serializes_and_pages_losslessly() {
        let owner = agent(1);
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "fa".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let ctx = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("public context"),
        );
        let mut store = KvStore::new_group_signed(
            store_id(4),
            "Wiki".to_string(),
            owner,
            group.stable_group_id().as_bytes().to_vec(),
            ctx,
        )
        .expect("store");
        for index in 0..17 {
            store
                .put(
                    format!("large-{index}"),
                    vec![7; crate::kv::entry::MAX_INLINE_SIZE],
                    "application/octet-stream".to_string(),
                    peer(1),
                )
                .expect("large value");
        }
        let image = serialize_retained_group_image(&store).expect("bounded retained image");
        let max_wire = crate::gossip::pubsub::max_signed_v3_payload_bytes("store/public-paged")
            .expect("signed wire budget");
        assert!(
            image.len() > max_wire,
            "fixture must exceed one signed gossip frame"
        );
        let encoded_pages = crate::kv::retained_paging::split_image(&image, max_wire)
            .expect("large retained image must page");
        assert!(encoded_pages.len() > 2, "manifest plus multiple pages");

        let manifest = crate::kv::retained_paging::decode_page(&encoded_pages[0])
            .expect("decode manifest")
            .expect("framed manifest");
        let mut assembler =
            crate::kv::retained_paging::RetainedPageAssembler::from_manifest(&manifest)
                .expect("valid manifest");
        let mut reassembled = None;
        for encoded in encoded_pages.iter().skip(1) {
            let page = crate::kv::retained_paging::decode_page(encoded)
                .expect("decode page")
                .expect("framed page");
            reassembled = assembler.push(page).expect("valid page");
        }
        assert!(
            reassembled.as_deref() == Some(image.as_slice()),
            "reassembled retained image must match source bytes"
        );
    }

    /// One group-signed store filled to within one 60 KB entry of the
    /// retained-image limit — the shape of the store-layer
    /// `store_within_two_entries_of_the_limit` fixture, rebuilt here
    /// against a `PublicGroupKvContext` store the sync receive/serve paths
    /// can take. A fixed bulk count of puts runs unmeasured; the fixture
    /// needs at most two corrective puts with measurements (one here to
    /// derive the per-entry cost, one in the caller to cross the limit —
    /// the #1970 review flagged a measure-per-put fixture as quadratic).
    /// Returns the store and the measured per-entry cost.
    fn group_store_within_one_entry_of_the_limit(
        owner: AgentId,
        group_id: Vec<u8>,
        ctx: Arc<crate::groups::PublicGroupKvContext>,
        id: KvStoreId,
    ) -> (KvStore, u64) {
        let mut s =
            KvStore::new_group_signed(id, "Wiki".to_string(), owner, group_id, ctx).expect("store");
        let max = crate::kv::retained_paging::MAX_RETAINED_IMAGE_BYTES as u64;
        let value = vec![b'v'; 60_000];
        // Fixed bulk: ~15.6 MB of the 16 MiB limit, chosen like the
        // store-layer fixture — no measurement inside the loop.
        for i in 0..260u32 {
            s.put(
                format!("k{i:05}"),
                value.clone(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
        }
        // Corrective put 1: two measurements derive the uniform per-entry
        // cost (fixed-width keys keep it constant).
        let size_260 = bincode::serialized_size(&s).expect("size");
        s.put(
            "k00260".to_string(),
            value.clone(),
            "text/plain".to_string(),
            peer(1),
        )
        .expect("put");
        let per_entry = bincode::serialized_size(&s).expect("size") - size_260;
        assert!(per_entry > 0, "per-entry cost measured: {per_entry}");
        // Measurement-free fill: whole entries up to (never past) the limit.
        let fits = (max - size_260 - per_entry) / per_entry;
        for i in 261..(261 + fits) as u32 {
            s.put(
                format!("k{i:05}"),
                value.clone(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
        }
        // Corrective put 2's measurement: the fixture sits under the limit
        // with less than one entry of headroom.
        let size = bincode::serialized_size(&s).expect("size");
        assert!(size <= max, "fixture stays under the limit: {size}");
        assert!(
            max - size < per_entry,
            "fixture sits within one entry of the limit: {}",
            max - size
        );
        assert!(
            261 + fits > 1,
            "fixture is built from many puts: {}",
            261 + fits
        );
        (s, per_entry)
    }

    /// #1970: a holder whose complete image passes the retained-image limit
    /// (state that merges could build before the merge bound) fails typed
    /// at serve time — [`KvError::StoreFull`], not a stringly gossip error
    /// the responder can only log and drop.
    #[test]
    fn an_over_cap_group_image_fails_typed_at_serve() {
        let owner = agent(1);
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "fa".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let ctx = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("public context"),
        );
        let (mut store, _per_entry) = group_store_within_one_entry_of_the_limit(
            owner,
            group.stable_group_id().as_bytes().to_vec(),
            ctx,
            store_id(4),
        );
        let max = crate::kv::retained_paging::MAX_RETAINED_IMAGE_BYTES as u64;
        // One crossing put: the fixture sat within one entry of the limit,
        // so this lands the complete image past it (no measurement here —
        // the assert below is the only walk).
        store
            .put(
                "over".to_string(),
                vec![b'v'; 60_000],
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
        assert!(
            bincode::serialized_size(&store).expect("size") > max,
            "fixture crossed the limit"
        );

        match serialize_retained_group_image(&store) {
            Err(KvError::StoreFull { image, .. }) => assert!(image > max),
            other => panic!("expected a typed StoreFull refusal, got {other:?}"),
        }
    }

    /// #1970 point 6 (load from disk): a group image saved above the hard
    /// limit by an earlier version loads whole and reports `over_limit`; it
    /// refuses puts and serves, and admits only merges whose result fits.
    /// Removing entries brings it back: it serves again at or below the
    /// hard limit and takes puts again at or below the soft limit.
    #[test]
    fn an_over_limit_group_image_loads_whole_and_heals_by_removal() {
        let owner = agent(1);
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "fb".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let ctx = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("public context"),
        );
        let mut store = KvStore::new_group_signed(
            store_id(5),
            "Wiki".to_string(),
            owner,
            group.stable_group_id().as_bytes().to_vec(),
            ctx,
        )
        .expect("store");
        for i in 0..300u32 {
            store
                .put(
                    format!("k{i:05}"),
                    vec![b'v'; 60_000],
                    "text/plain".to_string(),
                    peer(1),
                )
                .expect("put");
        }
        let hard = crate::kv::image_admission::HARD_IMAGE_LIMIT_BYTES as u64;
        let soft = crate::kv::image_admission::SOFT_IMAGE_LIMIT_BYTES as u64;
        let saved = store.retained_image_len().expect("size");
        assert!(saved > hard, "fixture is above the hard limit: {saved}");

        let mut loaded =
            load_snapshot_bytes(&encode_snapshot(&store).expect("encode")).expect("load");
        assert_eq!(loaded.len(), 300, "the image loads whole");
        let status = loaded.image_status().expect("group store");
        assert_eq!(status.state, crate::kv::ImageState::OverLimit);
        assert_eq!(status.image_bytes, saved);
        assert!(matches!(
            serialize_retained_group_image(&loaded),
            Err(KvError::StoreFull { .. })
        ));
        assert!(loaded.check_image_room("new", 10, 10, true).is_err());

        let mut k = 0u32;
        while loaded.retained_image_len().expect("size") > hard {
            loaded.remove(&format!("k{k:05}")).expect("remove");
            k += 1;
        }
        assert_eq!(
            loaded.image_status().expect("status").state,
            crate::kv::ImageState::Full
        );
        serialize_retained_group_image(&loaded).expect("serves again under the hard limit");
        assert!(loaded.check_image_room("new", 10, 10, true).is_err());
        while loaded.retained_image_len().expect("size") + 70_000 > soft {
            loaded.remove(&format!("k{k:05}")).expect("remove");
            k += 1;
        }
        loaded
            .check_image_room("new", 10, 10, true)
            .expect("takes puts again under the soft limit");
    }

    /// #1970: the over-cap refusals must surface, not just log and drop —
    /// after a serve refusal and a refused merge, the store's state-sync
    /// snapshot (what GET /diagnostics/state-sync serves) carries both
    /// `StoreFull` counters. Each receive arm increments the merge
    /// counter at its own refusal site: the group-signed arm is exercised
    /// directly here through its counted receive helper, the encrypted
    /// and TreeKEM arms by their own tests below, and the store-layer
    /// tests own the merge-bound semantics itself.
    #[tokio::test]
    async fn store_full_refusals_surface_in_state_sync_snapshot() {
        let keypair = crate::identity::AgentKeypair::generate().expect("owner keypair");
        let owner = keypair.agent_id();
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "fa".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let ctx = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("public context"),
        );
        let secure = ctx.clone() as SharedKvSecureContext;
        let group_id = group.stable_group_id().as_bytes().to_vec();

        // Serve refusal: an over-cap holder cannot publish its retained
        // history, and the refusal lands in that store's snapshot.
        let (mut over_cap, _) = group_store_within_one_entry_of_the_limit(
            owner,
            group_id.clone(),
            ctx.clone(),
            store_id(6),
        );
        over_cap
            .put(
                "over".to_string(),
                vec![b'v'; 60_000],
                "text/plain".to_string(),
                peer(1),
            )
            .expect("crossing put");
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let sync = KvStoreSync::new(
            over_cap,
            pubsub,
            "group/public/serve".to_string(),
            peer(1),
            Some(owner),
        )
        .expect("kv sync");
        assert!(
            matches!(
                sync.publish_retained_group_history().await,
                Err(KvError::StoreFull { .. })
            ),
            "an over-cap holder refuses its own history publication typed"
        );
        let snap = sync.state_sync_snapshot();
        assert_eq!(snap.refused_store_full_serves, 1, "serve refusal surfaced");
        assert_eq!(
            snap.refused_store_full_merges, 0,
            "a serve refusal is not a merge refusal"
        );

        // Merge refusal: a near-limit target refuses a retained-image merge
        // that would grow its image past the limit, counted by the counted
        // group-signed receive helper on the crafted record.
        let counters = StateSyncCounters::default();
        let source = Arc::new(RwLock::new(
            KvStore::new_group_signed(
                store_id(8),
                "Wiki".to_string(),
                owner,
                group_id.clone(),
                ctx.clone(),
            )
            .expect("source store"),
        ));
        source
            .write()
            .await
            .put(
                "extra".to_string(),
                vec![b'v'; 60_000],
                "text/plain".to_string(),
                peer(1),
            )
            .expect("source put");
        let image = bincode::serialize(&*source.read().await).expect("retained image");
        let signing = Arc::new(AuthorSigning::from_keypair(&keypair).expect("signing"));
        let wire = KvStoreSync::sign_publication(
            &source,
            &secure,
            None,
            &signing,
            KvMutationKind::RetainedState,
            peer(1),
            image,
        )
        .await
        .expect("signed retained image");
        let (near_limit, _) =
            group_store_within_one_entry_of_the_limit(owner, group_id, ctx, store_id(8));
        let target = Arc::new(RwLock::new(near_limit));
        let pages = Arc::new(std::sync::Mutex::new(RetainedPagePool::default()));
        assert!(
            !KvStoreSync::merge_group_signed_record_counted(
                &secure,
                None,
                &target,
                &store_id(8),
                peer(2),
                &wire,
                &pages,
                Some(&counters),
            )
            .await,
            "a merge that would grow the image past the limit is refused"
        );
        assert!(
            target.read().await.get("extra").is_none(),
            "the refused merge applied nothing"
        );
        let snap = counters.snapshot();
        assert_eq!(snap.refused_store_full_merges, 1, "merge refusal surfaced");
        assert_eq!(
            snap.refused_store_full_serves, 0,
            "a merge refusal is not a serve refusal"
        );
    }

    /// #1970 review round 2 (nit): the encrypted receive arm counts its
    /// own `StoreFull` refusals — a sealed over-cap delta refused on an
    /// encrypted store increments that store's merge counter, exercising
    /// the arm's separate refusal site (not the group-signed arm's).
    #[tokio::test]
    async fn an_encrypted_record_refused_store_full_increments_the_merge_counter() {
        let keypair = AgentKeypair::generate().expect("admin keypair");
        let admin = keypair.agent_id();
        let (mut group, mut contexts, group_id) = encrypted_group(&[admin]);
        group.policy.write_access = crate::groups::GroupWriteAccess::AdminOnly;
        let context = contexts.pop().expect("context");
        context.update_from_group(&group);
        let secure = context.clone() as SharedKvSecureContext;
        let id = store_id(31);

        // Target: an encrypted store filled to within one entry of the
        // retained-image limit, so one more 60 KB entry crosses it.
        let mut target = KvStore::new_encrypted(id, "Enc".to_string(), admin, group_id, context)
            .expect("target store");
        let max = crate::kv::retained_paging::MAX_RETAINED_IMAGE_BYTES as u64;
        let value = vec![b'v'; 60_000];
        for i in 0..260u32 {
            target
                .put(
                    format!("k{i:05}"),
                    value.clone(),
                    "text/plain".to_string(),
                    peer(1),
                )
                .expect("put");
        }
        let size_260 = bincode::serialized_size(&target).expect("size");
        target
            .put(
                "k00260".to_string(),
                value,
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
        let per_entry = bincode::serialized_size(&target).expect("size") - size_260;
        let fits = (max - size_260) / per_entry;
        for i in 261..(261 + fits) as u32 {
            target
                .put(
                    format!("k{i:05}"),
                    vec![b'v'; 60_000],
                    "text/plain".to_string(),
                    peer(1),
                )
                .expect("put");
        }
        let target = Arc::new(RwLock::new(target));

        let over = KvStoreDelta::for_put(
            "over".to_string(),
            KvEntry::new(
                "over".to_string(),
                vec![b'v'; 60_000],
                "text/plain".to_string(),
            ),
            (peer(1), 1),
            1,
        );
        let signing = Arc::new(AuthorSigning::from_keypair(&keypair).expect("admin signer"));
        let record = secure
            .seal_authorized(
                &signing,
                KvMutationKind::Delta,
                &id,
                &bincode::serialize(&over).expect("over-cap delta"),
            )
            .expect("sealed over-cap delta");
        let wire = encode_delta(peer(1), &record).expect("wire record");
        let pages = Arc::new(std::sync::Mutex::new(RetainedPagePool::default()));
        let counters = StateSyncCounters::default();
        assert!(
            !KvStoreSync::merge_encrypted_record_counted(
                &secure,
                None,
                &target,
                &id,
                peer(2),
                &wire,
                &pages,
                Some(&counters),
            )
            .await,
            "the over-cap encrypted record is refused"
        );
        assert!(
            target.read().await.get("over").is_none(),
            "the refused record applied nothing"
        );
        let snap = counters.snapshot();
        assert_eq!(
            snap.refused_store_full_merges, 1,
            "the encrypted arm counts its refusal"
        );
        assert_eq!(
            snap.refused_store_full_serves, 0,
            "a merge refusal is not a serve refusal"
        );
        assert_eq!(
            snap.incoming_record_merges, 0,
            "a refused record is not an applied merge"
        );
    }

    /// #1970 review round 2 (nit): the TreeKEM receive arm counts its own
    /// `StoreFull` refusals — an over-cap delta opened from a sealed
    /// TreeKEM record increments the store's merge counter through the
    /// arm's separate refusal site.
    #[tokio::test]
    async fn a_treekem_record_refused_store_full_increments_the_merge_counter() {
        let owner_kp = AgentKeypair::generate().expect("owner kp");
        let writer_kp = AgentKeypair::generate().expect("writer kp");
        let reader_kp = AgentKeypair::generate().expect("reader kp");
        let owner = owner_kp.agent_id();
        let writer = writer_kp.agent_id();
        let reader = reader_kp.agent_id();
        let (group_info, mut contexts, group_id) = encrypted_group(&[owner, writer, reader]);
        let reader_ctx = contexts.pop().expect("reader context");
        let writer_ctx = contexts.pop().expect("writer context");
        let _owner_ctx = contexts.pop().expect("owner context");
        drop(group_info);

        let mut owner_group =
            crate::mls::TreeKemMlsGroup::create(group_id.clone(), owner, &[1; 32])
                .expect("owner group");
        let writer_prepared =
            crate::mls::TreeKemMlsGroup::prepare_member(writer, &[2; 32]).expect("writer kp");
        let writer_add = owner_group
            .add_member(writer, writer_prepared.key_package_bytes())
            .expect("add writer");
        let mut writer_group =
            crate::mls::TreeKemMlsGroup::join_from_welcome(writer_prepared, &writer_add.welcome)
                .expect("writer join");
        let reader_prepared =
            crate::mls::TreeKemMlsGroup::prepare_member(reader, &[3; 32]).expect("reader kp");
        let reader_add = owner_group
            .add_member(reader, reader_prepared.key_package_bytes())
            .expect("add reader");
        writer_group
            .process_commit(&reader_add.commit)
            .expect("writer advances");
        let reader_group =
            crate::mls::TreeKemMlsGroup::join_from_welcome(reader_prepared, &reader_add.welcome)
                .expect("reader join");
        drop(owner_group);

        let readers = std::collections::HashSet::from([owner, writer, reader]);
        let writers = std::collections::HashSet::from([owner, writer]);
        let authorization = *blake3::hash(b"current roster and AdminOnly policy").as_bytes();
        let writer_protector = Arc::new(TestTreeKemProtector {
            group_id: group_id.clone(),
            group: tokio::sync::Mutex::new(writer_group),
            readers: readers.clone(),
            writers: std::sync::Mutex::new(writers.clone()),
            authorization,
        });
        let reader_protector = Arc::new(TestTreeKemProtector {
            group_id: group_id.clone(),
            group: tokio::sync::Mutex::new(reader_group),
            readers,
            writers: std::sync::Mutex::new(writers),
            authorization,
        });
        let reader_trait: SharedTreeKemKvProtector = reader_protector.clone();

        // Target: a TreeKEM-encrypted store filled to within one entry of
        // the retained-image limit, held under the reader's context.
        let id = store_id(32);
        let mut target =
            KvStore::new_treekem_encrypted(id, "Home".to_string(), owner, group_id, writer_ctx)
                .expect("target store");
        let max = crate::kv::retained_paging::MAX_RETAINED_IMAGE_BYTES as u64;
        for i in 0..260u32 {
            target
                .put(
                    format!("k{i:05}"),
                    vec![b'v'; 60_000],
                    "text/plain".to_string(),
                    peer(1),
                )
                .expect("put");
        }
        let size_260 = bincode::serialized_size(&target).expect("size");
        target
            .put(
                "k00260".to_string(),
                vec![b'v'; 60_000],
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
        let per_entry = bincode::serialized_size(&target).expect("size") - size_260;
        let fits = (max - size_260) / per_entry;
        for i in 261..(261 + fits) as u32 {
            target
                .put(
                    format!("k{i:05}"),
                    vec![b'v'; 60_000],
                    "text/plain".to_string(),
                    peer(1),
                )
                .expect("put");
        }
        target
            .set_secure_context(reader_ctx)
            .expect("reader context");
        let target = Arc::new(RwLock::new(target));

        let over = KvStoreDelta::for_put(
            "over".to_string(),
            KvEntry::new(
                "over".to_string(),
                vec![b'v'; 60_000],
                "text/plain".to_string(),
            ),
            (peer(2), 1),
            1,
        );
        let record = writer_protector
            .seal_record(
                &AuthorSigning::from_keypair(&writer_kp).expect("writer signing"),
                KvMutationKind::Delta,
                &id,
                &bincode::serialize(&over).expect("over-cap delta"),
                false,
            )
            .await
            .expect("sealed over-cap TreeKEM record");
        let wire = encode_delta(peer(2), &record).expect("wire record");
        let pages = Arc::new(std::sync::Mutex::new(RetainedPagePool::default()));
        let counters = StateSyncCounters::default();
        assert!(
            !KvStoreSync::merge_treekem_record_counted(
                &reader_trait,
                &target,
                &id,
                peer(3),
                &wire,
                &pages,
                Some(&counters),
            )
            .await,
            "the over-cap TreeKEM record is refused"
        );
        assert!(
            target.read().await.get("over").is_none(),
            "the refused record applied nothing"
        );
        let snap = counters.snapshot();
        assert_eq!(
            snap.refused_store_full_merges, 1,
            "the TreeKEM arm counts its refusal"
        );
        assert_eq!(
            snap.refused_store_full_serves, 0,
            "a merge refusal is not a serve refusal"
        );
        assert_eq!(
            snap.incoming_record_merges, 0,
            "a refused record is not an applied merge"
        );
    }

    /// #1970 review round 2: a store whose raw serialized bytes pass the
    /// limit through OR-Set changelog bookkeeping — gossip replays —
    /// still serves. The served image is the canonical one, so
    /// re-delivery history cannot make a holder unservable, and the
    /// served bytes are exactly what the merge bound measures.
    #[test]
    fn replays_do_not_make_a_store_unservable() {
        let keypair = crate::identity::AgentKeypair::generate().expect("owner keypair");
        let owner = keypair.agent_id();
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "fa".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let ctx = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("public context"),
        );
        let group_id = group.stable_group_id().as_bytes().to_vec();
        let (mut s, _) =
            group_store_within_one_entry_of_the_limit(owner, group_id, ctx, store_id(9));
        let max = crate::kv::retained_paging::MAX_RETAINED_IMAGE_BYTES as u64;

        // Land the raw bytes within ~80 bytes of the limit — closer than
        // whole entries reach: probe one put on a clone for its fixed
        // cost, then size the real put's value to close the gap.
        let key = "zzz-land".to_string();
        let mut probe = s.clone();
        let before = bincode::serialized_size(&probe).expect("size before probe");
        probe
            .put(
                key.clone(),
                vec![b'p'; 1],
                "text/plain".to_string(),
                peer(1),
            )
            .expect("probe put");
        let overhead = bincode::serialized_size(&probe).expect("size after probe") - before;
        let current = bincode::serialized_size(&s).expect("size");
        let max_admitted = max - crate::kv::image_admission::LOCAL_IMAGE_ALLOWANCE;
        let value_len = (max_admitted - 400 - current - overhead + 1) as usize;
        s.put(
            key,
            vec![b'l'; value_len],
            "text/plain".to_string(),
            peer(1),
        )
        .expect("landing put");
        assert!(bincode::serialized_size(&s).expect("size") <= max);

        // A put-shaped delta for keys the store already holds; its
        // re-deliveries retain nothing new (#1970: the OR-Set changelog is
        // cleared), so the image does not move.
        let mut delta = KvStoreDelta::new(s.current_version());
        for i in 0..3u32 {
            let dk = format!("k{i:05}");
            let entry = s.get(&dk).expect("entry").clone();
            delta.added.insert(dk, (entry, (peer(1), 9_000_000_000)));
        }
        for _ in 0..6 {
            s.merge_delta(&delta, peer(1), Some(&owner))
                .expect("delivery and replays merge");
        }
        assert!(
            bincode::serialized_size(&s).expect("raw size") <= max,
            "the replays retained no bookkeeping"
        );
        let image = serialize_retained_group_image(&s).expect("the store still serves its image");
        assert!(
            image.len() as u64 <= max,
            "the canonical image is servable: {}",
            image.len()
        );
        assert_eq!(
            image.len() as u64,
            s.retained_image_len().expect("canonical len"),
            "serve and merge measure the same canonical bytes"
        );
    }

    #[test]
    fn treekem_retained_pages_are_isolated_by_epoch() {
        let roster_policy = [7; 32];
        assert_ne!(
            treekem_page_authorization(roster_policy, 3),
            treekem_page_authorization(roster_policy, 4),
            "identical roster policy at a later TreeKEM epoch must not share an assembler"
        );
    }

    #[tokio::test]
    async fn nonempty_group_creator_bootstraps_other_writer_history() {
        let node = make_node().await;
        let owner_keypair = crate::identity::AgentKeypair::generate().expect("owner keypair");
        let writer_keypair = crate::identity::AgentKeypair::generate().expect("writer keypair");
        let owner = owner_keypair.agent_id();
        let writer = writer_keypair.agent_id();
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let mut group = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "cd".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        group.add_member(
            hex::encode(writer.as_bytes()),
            crate::groups::GroupRole::Member,
            Some(hex::encode(owner.as_bytes())),
            None,
        );
        let owner_context = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("owner context"),
        );
        let writer_context = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&group).expect("writer context"),
        );
        let id = store_id(2);
        let mut stale = KvStore::new_group_signed(
            id,
            "Wiki".to_string(),
            owner,
            group.stable_group_id().as_bytes().to_vec(),
            owner_context.clone(),
        )
        .expect("stale store");
        stale
            .put(
                "base".to_string(),
                b"base".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("base");
        let mut holder = stale.clone();
        holder
            .set_secure_context(writer_context.clone())
            .expect("writer context");
        holder
            .put(
                "offline".to_string(),
                b"writer".to_vec(),
                "text/plain".to_string(),
                peer(2),
            )
            .expect("offline edit");

        let mut holder_sync = KvStoreSync::new(
            holder,
            Arc::clone(&pubsub),
            "group/public/catchup".to_string(),
            peer(2),
            Some(writer),
        )
        .expect("holder sync");
        holder_sync.set_secure_context(writer_context, None);
        holder_sync.set_author_signing(
            AuthorSigning::from_keypair(&writer_keypair).expect("writer signing"),
        );
        let mut creator_sync = KvStoreSync::new(
            stale,
            Arc::clone(&pubsub),
            "group/public/catchup".to_string(),
            peer(1),
            Some(owner),
        )
        .expect("creator sync");
        creator_sync.set_secure_context(owner_context, None);
        creator_sync.set_author_signing(
            AuthorSigning::from_keypair(&owner_keypair).expect("owner signing"),
        );
        holder_sync.start().await.expect("start holder");
        creator_sync.start().await.expect("start creator");

        assert!(
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if creator_sync.read().await.get("offline").is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .is_ok(),
            "a nonempty creator must request and merge another writer's offline edit"
        );
        assert!(creator_sync.state_sync_snapshot().incoming_record_merges > 0);
        assert!(holder_sync.state_sync_snapshot().requests_answered > 0);
        creator_sync.stop().await.expect("stop creator");
        holder_sync.stop().await.expect("stop holder");
    }

    /// #1105: a one-revision SignedPublic skew rejects every state request.
    /// Applying that commit on the lagging context is what lets both sides
    /// receive requests and merge. The public authorization watch already
    /// restarts the requester after `update_from_group`.
    #[tokio::test]
    async fn public_revision_skew_rejects_until_the_lagging_commit() {
        let node = make_node().await;
        let owner_keypair = crate::identity::AgentKeypair::generate().expect("owner keypair");
        let reader_keypair = crate::identity::AgentKeypair::generate().expect("reader keypair");
        let owner = owner_keypair.agent_id();
        let reader = reader_keypair.agent_id();
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let mut behind = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "ce".repeat(16),
        );
        behind.migrate_from_v1();
        behind.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        behind.policy.read_access = crate::groups::GroupReadAccess::Public;
        behind.add_member(
            hex::encode(reader.as_bytes()),
            crate::groups::GroupRole::Member,
            Some(hex::encode(owner.as_bytes())),
            None,
        );
        let mut ahead = behind.clone();
        ahead.state_revision = behind.state_revision.saturating_add(1);
        let seen = Arc::new(std::sync::Mutex::new(behind.clone()));
        let holder_ctx = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&ahead).expect("holder context"),
        );
        let reader_ctx = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&behind).expect("reader context"),
        );
        let reader_refresh: SecureRefreshFn = {
            let seen = Arc::clone(&seen);
            let reader_ctx = Arc::clone(&reader_ctx);
            Arc::new(move || {
                let seen = Arc::clone(&seen);
                let reader_ctx = Arc::clone(&reader_ctx);
                Box::pin(async move {
                    let info = seen.lock().expect("group view").clone();
                    reader_ctx.update_from_group(&info);
                })
            })
        };
        let id = store_id(5);
        let group_bytes = behind.stable_group_id().as_bytes().to_vec();
        let mut holder_store = KvStore::new_group_signed(
            id,
            "Wiki".to_string(),
            owner,
            group_bytes.clone(),
            holder_ctx.clone(),
        )
        .expect("holder store");
        holder_store
            .put(
                "barrier".to_string(),
                b"caught-up".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("holder put");
        let reader_store = KvStore::new_group_signed(
            id,
            "Wiki".to_string(),
            owner,
            group_bytes,
            reader_ctx.clone(),
        )
        .expect("reader store");
        let mut holder_sync = KvStoreSync::new(
            holder_store,
            Arc::clone(&pubsub),
            "group/public/skew".to_string(),
            peer(1),
            Some(owner),
        )
        .expect("holder sync");
        holder_sync.set_secure_context(holder_ctx, None);
        holder_sync
            .set_author_signing(AuthorSigning::from_keypair(&owner_keypair).expect("owner sign"));
        let mut reader_sync = KvStoreSync::new(
            reader_store,
            pubsub,
            "group/public/skew".to_string(),
            peer(2),
            Some(reader),
        )
        .expect("reader sync");
        reader_sync.set_secure_context(reader_ctx.clone(), Some(reader_refresh));
        reader_sync
            .set_author_signing(AuthorSigning::from_keypair(&reader_keypair).expect("reader sign"));
        holder_sync.start().await.expect("start holder");
        reader_sync.start().await.expect("start reader");

        let skewed = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                let holder = holder_sync.state_sync_snapshot();
                let reader = reader_sync.state_sync_snapshot();
                if holder.rejected_verify > 0 && reader.rejected_verify > 0 {
                    break (holder, reader);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("both sides reject the other revision");
        let (holder, reader) = skewed;
        assert_eq!(holder.requests_received, 0);
        assert_eq!(reader.requests_received, 0);

        {
            let mut guard = seen.lock().expect("group view");
            *guard = ahead.clone();
        }
        reader_ctx.update_from_group(&ahead);
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let merged = reader_sync.read().await.get("barrier").is_some();
                let holder = holder_sync.state_sync_snapshot();
                let reader = reader_sync.state_sync_snapshot();
                if merged && holder.requests_received > 0 && reader.requests_received > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("applying the lagging commit converges state sync");
        holder_sync.stop().await.expect("stop holder");
        reader_sync.stop().await.expect("stop reader");
    }

    /// #1105: the ahead context reports the skew. The hook applies the missing
    /// commit, which is what the daemon's group catch-up does, and both sides
    /// then receive requests.
    #[tokio::test]
    async fn public_revision_skew_hook_applies_the_lagging_commit() {
        let node = make_node().await;
        let owner_keypair = crate::identity::AgentKeypair::generate().expect("owner keypair");
        let reader_keypair = crate::identity::AgentKeypair::generate().expect("reader keypair");
        let owner = owner_keypair.agent_id();
        let reader = reader_keypair.agent_id();
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let mut behind = crate::groups::GroupInfo::new(
            "public".to_string(),
            String::new(),
            owner,
            "cf".repeat(16),
        );
        behind.migrate_from_v1();
        behind.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        behind.policy.read_access = crate::groups::GroupReadAccess::Public;
        behind.add_member(
            hex::encode(reader.as_bytes()),
            crate::groups::GroupRole::Member,
            Some(hex::encode(owner.as_bytes())),
            None,
        );
        let mut ahead = behind.clone();
        ahead.state_revision = behind.state_revision.saturating_add(1);
        let seen = Arc::new(std::sync::Mutex::new(behind.clone()));
        let holder_ctx = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&ahead).expect("holder context"),
        );
        let reader_ctx = Arc::new(
            crate::groups::PublicGroupKvContext::from_group(&behind).expect("reader context"),
        );
        holder_ctx.set_revision_skew_hook({
            let seen = Arc::clone(&seen);
            let reader_ctx = Arc::clone(&reader_ctx);
            let ahead = ahead.clone();
            Arc::new(move |skew| {
                if skew.signed_revision.saturating_add(1) != skew.local_revision {
                    return;
                }
                *seen.lock().expect("group view") = ahead.clone();
                reader_ctx.update_from_group(&ahead);
            })
        });
        let reader_refresh: SecureRefreshFn = {
            let seen = Arc::clone(&seen);
            let reader_ctx = Arc::clone(&reader_ctx);
            Arc::new(move || {
                let seen = Arc::clone(&seen);
                let reader_ctx = Arc::clone(&reader_ctx);
                Box::pin(async move {
                    let info = seen.lock().expect("group view").clone();
                    reader_ctx.update_from_group(&info);
                })
            })
        };
        let id = store_id(6);
        let group_bytes = behind.stable_group_id().as_bytes().to_vec();
        let mut holder_store = KvStore::new_group_signed(
            id,
            "Wiki".to_string(),
            owner,
            group_bytes.clone(),
            holder_ctx.clone(),
        )
        .expect("holder store");
        holder_store
            .put(
                "barrier".to_string(),
                b"caught-up".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("holder put");
        let reader_store = KvStore::new_group_signed(
            id,
            "Wiki".to_string(),
            owner,
            group_bytes,
            reader_ctx.clone(),
        )
        .expect("reader store");
        let mut holder_sync = KvStoreSync::new(
            holder_store,
            Arc::clone(&pubsub),
            "group/public/skew-hook".to_string(),
            peer(1),
            Some(owner),
        )
        .expect("holder sync");
        holder_sync.set_secure_context(holder_ctx, None);
        holder_sync
            .set_author_signing(AuthorSigning::from_keypair(&owner_keypair).expect("owner sign"));
        let mut reader_sync = KvStoreSync::new(
            reader_store,
            pubsub,
            "group/public/skew-hook".to_string(),
            peer(2),
            Some(reader),
        )
        .expect("reader sync");
        reader_sync.set_secure_context(reader_ctx, Some(reader_refresh));
        reader_sync
            .set_author_signing(AuthorSigning::from_keypair(&reader_keypair).expect("reader sign"));
        holder_sync.start().await.expect("start holder");
        reader_sync.start().await.expect("start reader");

        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let merged = reader_sync.read().await.get("barrier").is_some();
                let holder = holder_sync.state_sync_snapshot();
                let reader = reader_sync.state_sync_snapshot();
                if merged && holder.requests_received > 0 && reader.requests_received > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the skew hook applies the lagging commit and state sync converges");
        holder_sync.stop().await.expect("stop holder");
        reader_sync.stop().await.expect("stop reader");
    }

    #[tokio::test]
    async fn test_kv_store_sync_creation() {
        let owner = agent(1);
        let store = KvStore::new(store_id(1), "Test".to_string(), owner, AccessPolicy::Signed)
            .expect("kv store");
        let _store_for_sync = store;
    }

    #[tokio::test]
    async fn test_apply_delta_directly() {
        let owner = agent(1);
        let writer = agent(2);
        let p2 = peer(2);

        let mut store = KvStore::new(
            store_id(1),
            "Test".to_string(),
            owner,
            AccessPolicy::Allowlisted,
        )
        .expect("kv store");
        store.allow_writer(writer, &owner).expect("allow");
        let store_arc = Arc::new(RwLock::new(store));

        let entry = KvEntry::new(
            "newkey".to_string(),
            b"value".to_vec(),
            "text/plain".to_string(),
        );
        let mut delta = KvStoreDelta::new(1);
        delta.added.insert("newkey".to_string(), (entry, (p2, 1)));

        {
            let mut s = store_arc.write().await;
            s.merge_delta(&delta, p2, Some(&writer)).expect("merge");
        }

        {
            let s = store_arc.read().await;
            assert!(s.get("newkey").is_some());
        }
    }

    #[tokio::test]
    async fn test_concurrent_reads() {
        let owner = agent(1);
        let store = KvStore::new(store_id(1), "Test".to_string(), owner, AccessPolicy::Signed)
            .expect("kv store");
        let store_arc = Arc::new(RwLock::new(store));

        let s1 = store_arc.read().await;
        let s2 = store_arc.read().await;

        assert_eq!(s1.name(), "Test");
        assert_eq!(s2.name(), "Test");
    }

    // ------------------------------------------------------------------
    // new() / topic() / read() / write()
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn new_sets_topic_and_yields_accessible_guards() {
        let sync = make_sync("store/A", AccessPolicy::Signed).await;

        // topic() reports exactly the topic handed to new().
        assert_eq!(sync.topic(), "store/A");

        // read() exposes the underlying store unchanged.
        {
            let s = sync.read().await;
            assert_eq!(s.name(), "Test");
            assert!(s.is_empty());
        }

        // write() returns a mutable guard; verify it is usable by merging
        // an owner-authored delta into the Signed store, then observe it via
        // read(). This also exercises the read/write guard pair end-to-end.
        let owner = agent(1);
        let entry = KvEntry::new(
            "owner-key".to_string(),
            b"v".to_vec(),
            "text/plain".to_string(),
        );
        let mut delta = KvStoreDelta::new(1);
        delta
            .added
            .insert("owner-key".to_string(), (entry, (peer(1), 1)));
        {
            let mut s = sync.write().await;
            s.merge_delta(&delta, peer(1), Some(&owner))
                .expect("owner merge");
        }

        let s = sync.read().await;
        assert!(s.get("owner-key").is_some(), "owner write must be visible");
    }

    // ------------------------------------------------------------------
    // state_sync_topic() (private helper exercised from the test module)
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn state_sync_topic_appends_side_channel_suffix() {
        let sync = make_sync("store/B", AccessPolicy::Signed).await;
        // The private helper forms the side channel by appending the suffix.
        assert_eq!(sync.state_sync_topic(), "store/B/state-sync");

        // Suffix is appended exactly once, regardless of slashes in topic.
        let sync2 = make_sync("store/B/nested", AccessPolicy::Signed).await;
        assert_eq!(sync2.state_sync_topic(), "store/B/nested/state-sync");
    }

    #[tokio::test]
    async fn responder_counters_distinguish_answer_cooldown_and_bad_control() {
        let topic = "store/state-sync-counters";
        let (sync, pubsub) = make_sync_with_pubsub(topic, AccessPolicy::Signed).await;
        sync.write()
            .await
            .put(
                "present".to_string(),
                b"value".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed holder");
        let mut main = pubsub.subscribe(topic.to_string()).await;
        sync.start().await.expect("start responder");
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let request = bincode::serialize(&KvSyncMessage::StateRequest { requester: peer(9) })
            .expect("request");
        pubsub
            .publish(side.clone(), bytes::Bytes::from(request.clone()))
            .await
            .expect("first request");
        tokio::time::timeout(std::time::Duration::from_secs(5), main.recv())
            .await
            .expect("full-state answer timeout")
            .expect("full-state answer");
        pubsub
            .publish(side.clone(), bytes::Bytes::from(request))
            .await
            .expect("second request");
        pubsub
            .publish(side, bytes::Bytes::from_static(b"bad control"))
            .await
            .expect("malformed control");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let counters = sync.state_sync_snapshot();
                if counters.requests_received == 2 && counters.rejected_verify == 1 {
                    assert_eq!(counters.requests_answered, 1);
                    assert_eq!(counters.rejected_cooldown, 1);
                    assert_eq!(counters.rejected_other, 0);
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("responder counters timeout");
    }

    #[tokio::test]
    async fn responder_counts_full_state_allocation_failure_as_other() {
        let topic = "store/state-sync-allocation-failure";
        let (sync, pubsub) = make_sync_with_pubsub(topic, AccessPolicy::Signed).await;
        {
            let mut store = sync.write().await;
            store
                .put(
                    "present".to_string(),
                    b"value".to_vec(),
                    "text/plain".to_string(),
                    peer(1),
                )
                .expect("seed holder");
            store.restore_seq_counter(u64::MAX);
        }
        sync.start().await.expect("start responder");
        pubsub
            .publish(
                format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}"),
                bytes::Bytes::from(
                    bincode::serialize(&KvSyncMessage::StateRequest { requester: peer(9) })
                        .expect("request"),
                ),
            )
            .await
            .expect("publish request");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while sync.state_sync_snapshot().rejected_other == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("rejected-other timeout");
        let counters = sync.state_sync_snapshot();
        assert_eq!(counters.requests_received, 1);
        assert_eq!(counters.requests_answered, 0);
        assert_eq!(counters.rejected_cooldown, 0);
    }

    // ------------------------------------------------------------------
    // publish_delta(): wire round-trip observed by a subscriber
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn publish_delta_delivers_encoded_pair_to_subscriber() {
        let (sync, pubsub) = make_sync_with_pubsub("store/C", AccessPolicy::Signed).await;

        // Subscribe to the main topic BEFORE publishing so we observe the
        // exact bytes KvStoreSync places on the wire.
        let mut sub = pubsub.subscribe("store/C".to_string()).await;

        let sender = peer(7);
        let entry = KvEntry::new(
            "remote".to_string(),
            b"payload".to_vec(),
            "application/octet-stream".to_string(),
        );
        let mut delta = KvStoreDelta::new(9);
        delta
            .added
            .insert("remote".to_string(), (entry, (sender, 3)));

        sync.publish_delta(sender, delta)
            .await
            .expect("publish_delta");

        let msg = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .expect("timed out waiting for published delta")
            .expect("subscriber stream closed");

        // The published payload must decode back to the (sender, delta) pair
        // that publish_delta encoded — proving the wire format is correct.
        let (observed_sender, observed_delta) =
            decode_delta::<KvStoreDelta>(&msg.payload).expect("wire decode");
        assert_eq!(observed_sender, sender);
        assert_eq!(observed_delta.version, 9);
        assert!(observed_delta.added.contains_key("remote"));
        assert_eq!(msg.topic, "store/C");
        // Sanity: the same delta also round-trips through encode_delta alone.
        let reencoded = encode_delta(sender, &observed_delta).expect("re-encode");
        let (s2, d2) = decode_delta::<KvStoreDelta>(&reencoded).expect("re-decode");
        assert_eq!(s2, sender);
        assert_eq!(d2.version, 9);
    }

    // ------------------------------------------------------------------
    // start_with_spawner(): subscribes + returns Ok with a drop-spawner
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn start_with_spawner_subscribes_and_returns_ok() {
        // Unique value vs `start_default_spawner_merges_remote_delta`: this
        // routes the background futures through a *custom* (non-`tokio::spawn`)
        // spawner closure — a drop-spawner — exercising that generic code path
        // and asserting `start_with_spawner` returns `Ok` without panicking.
        //
        // It deliberately does NOT assert that a subscription or merge
        // occurred: a drop-spawner makes subscription unobservable, so this
        // would still pass against a no-op `Ok(())` impl. The real
        // subscribe->merge behaviour is asserted end-to-end by
        // `start_default_spawner_merges_remote_delta`, which drives
        // `start_with_spawner(tokio::spawn)` and verifies the key lands.
        let sync = make_sync("store/D", AccessPolicy::Signed).await;
        sync.start_with_spawner(|_fut| {
            // intentionally drop the future
        })
        .await
        .expect("start_with_spawner");
    }

    // ------------------------------------------------------------------
    // #765 r4: TrackedLoopFuture — exit recorded only after inner
    // destruction (structural, inert control)
    // ------------------------------------------------------------------

    /// Inert inner future whose `Drop` proves it was destroyed while the
    /// tracker had NOT yet recorded this wrapper's exit.
    struct InnerProbe {
        tracker: Arc<LoopExitTracker>,
        dropped: Arc<std::sync::Mutex<Vec<&'static str>>>,
    }

    impl Future for InnerProbe {
        type Output = ();

        fn poll(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<()> {
            std::task::Poll::Pending
        }
    }

    impl Drop for InnerProbe {
        fn drop(&mut self) {
            assert_eq!(
                self.tracker
                    .exited
                    .load(std::sync::atomic::Ordering::SeqCst),
                0,
                "exit recorded before the inner future was destroyed"
            );
            self.dropped
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push("inner");
        }
    }

    fn inner_probe(
        tracker: &Arc<LoopExitTracker>,
        dropped: &Arc<std::sync::Mutex<Vec<&'static str>>>,
    ) -> InnerProbe {
        InnerProbe {
            tracker: Arc::clone(tracker),
            dropped: Arc::clone(dropped),
        }
    }

    #[tokio::test]
    async fn tracked_loop_records_exit_only_after_inner_future_destruction() {
        // Case 1 — dropped WITHOUT EVER BEING POLLED: the r3 guard was
        // constructed inside the async body and never existed here, so an
        // unpolled drop recorded nothing. The wrapper exists from
        // construction and must record exactly one exit, strictly after
        // the inner future is destroyed (InnerProbe::drop asserts the
        // not-yet-recorded half of that ordering).
        let tracker = Arc::new(LoopExitTracker::default());
        let dropped = Arc::new(std::sync::Mutex::new(Vec::new()));
        let wrapper =
            TrackedLoopFuture::wrap(Arc::clone(&tracker), inner_probe(&tracker, &dropped));
        drop(wrapper);
        assert_eq!(
            tracker.exited.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a never-polled dropped wrapper records exactly one exit"
        );
        assert_eq!(
            *dropped
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec!["inner"],
            "the inner future was destroyed exactly once"
        );

        // Case 2 — polled once (Pending), then dropped: same ordering.
        let tracker = Arc::new(LoopExitTracker::default());
        let dropped = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut wrapper = Box::pin(TrackedLoopFuture::wrap(
            Arc::clone(&tracker),
            inner_probe(&tracker, &dropped),
        ));
        assert!(
            futures::poll!(&mut wrapper).is_pending(),
            "the probe future never completes"
        );
        drop(wrapper);
        assert_eq!(
            tracker.exited.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a polled-then-dropped wrapper records exactly one exit"
        );
        assert_eq!(
            *dropped
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec!["inner"]
        );

        // Case 3 — inner completes: the wrapper returns Ready, and the
        // exit is still recorded exactly once on drop.
        let tracker = Arc::new(LoopExitTracker::default());
        let mut wrapper = Box::pin(TrackedLoopFuture::wrap(
            Arc::clone(&tracker),
            futures::future::ready(()),
        ));
        assert!(futures::poll!(&mut wrapper).is_ready());
        drop(wrapper);
        assert_eq!(
            tracker.exited.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a completed wrapper records exactly one exit"
        );
    }

    // ------------------------------------------------------------------
    // start(): default spawner merges a remotely-published delta
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn start_default_spawner_merges_remote_delta() {
        // End-to-end exercise of the delta-merge listener: a delta published
        // on the topic is received by the background loop spawned by start()
        // and merged into the local store. The publish goes out through a
        // SigningContext for the store owner so the delivered v2 message
        // carries a verified sender — the only writer a Signed store accepts.
        // (#341 Phase A: anonymous deltas apply nothing under every policy;
        // the reserved Encrypted policy is no longer an unsigned-publish
        // escape hatch.)
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        let store = KvStore::new(store_id(1), "Test".to_string(), owner, AccessPolicy::Signed)
            .expect("kv store");
        let sync = KvStoreSync::new(store, pubsub, "store/E".to_string(), peer(1), Some(owner))
            .expect("kv sync");

        sync.start().await.expect("start");

        // Let the spawned subscribe-forwarder register before we publish.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let entry = KvEntry::new(
            "merged-key".to_string(),
            b"hello".to_vec(),
            "text/plain".to_string(),
        );
        let mut delta = KvStoreDelta::new(1);
        delta
            .added
            .insert("merged-key".to_string(), (entry, (peer(2), 1)));
        sync.publish_delta(peer(2), delta).await.expect("publish");

        // The merge is asynchronous; poll the store until it lands.
        let landed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let present = {
                    let s = sync.read().await;
                    s.get("merged-key").is_some()
                };
                if present {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
        assert!(
            landed.is_ok(),
            "remote delta was not merged by start() loop"
        );
    }

    // ------------------------------------------------------------------
    // #757: a retired sync must not merge or persist a queued delta
    // ------------------------------------------------------------------

    type HeldLoops =
        Arc<std::sync::Mutex<Vec<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>>>;

    /// One #757 scenario. The background loops are HELD (never polled) by a
    /// gated spawner while a valid delta is published and observed to reach
    /// the listener's channel, so when the loops are finally driven the
    /// queued delta and (if `retire`) the cancellation are ready in the same
    /// poll — the exact ordering an unbiased `select!` resolved at random.
    /// Returns `(key merged, snapshot bytes changed)`.
    /// A persistent owner-signed sync with a baseline snapshot on disk.
    struct RetireFixture {
        sync: KvStoreSync,
        pubsub: Arc<PubSubManager>,
        _dir: tempfile::TempDir,
        snapshot: PathBuf,
        before: Vec<u8>,
    }

    async fn retire_fixture(topic: &str) -> RetireFixture {
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        let store = KvStore::new(store_id(1), "Test".to_string(), owner, AccessPolicy::Signed)
            .expect("kv store");
        let sync = KvStoreSync::new(
            store,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(owner),
        )
        .expect("kv sync");
        let dir = tempfile::tempdir().expect("tempdir");
        let snapshot = dir.path().join("store.bin");
        sync.set_persist_path(snapshot.clone());
        sync.persist().await.expect("baseline snapshot");
        let before = std::fs::read(&snapshot).expect("baseline bytes");
        RetireFixture {
            sync,
            pubsub,
            _dir: dir,
            snapshot,
            before,
        }
    }

    #[tokio::test]
    async fn superseded_local_persist_is_typed_and_never_reports_durable() {
        let fx = retire_fixture("store/760-stale-local").await;
        let owner = fx.sync.local_agent_id.expect("owner identity");
        fx.sync
            .authorize_local_write(&owner)
            .await
            .expect("local authorization passes before mutation");
        fx.sync
            .write()
            .await
            .put(
                "stale-local".to_string(),
                b"must-not-land".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("in-memory mutation");

        // A direct replacement sync retains the new path owner even though
        // no lifecycle handle owns it. This is the low-level call path that
        // motivated PersistOwner retaining the exact registry entry.
        let replacement_store = KvStore::new(
            store_id(1),
            "replacement".into(),
            owner,
            AccessPolicy::Signed,
        )
        .expect("replacement store");
        let replacement = KvStoreSync::new(
            replacement_store,
            Arc::clone(&fx.pubsub),
            "store/760-replacement".into(),
            peer(3),
            Some(owner),
        )
        .expect("replacement sync");
        replacement.set_persist_path(fx.snapshot.clone());

        let error = fx
            .sync
            .persist()
            .await
            .expect_err("old owner must fail closed");
        assert!(matches!(error, KvError::SnapshotSuperseded));
        assert!(fx.sync.durability_degraded());
        assert_eq!(
            std::fs::read(&fx.snapshot).expect("snapshot remains readable"),
            fx.before,
            "superseded caller must not touch the snapshot or report success"
        );
    }

    #[tokio::test]
    async fn superseded_equal_version_persist_is_typed_and_keeps_degraded() {
        // WHY (#760): the version-gated `Current` fast path must be
        // ownership-fenced like the write path. A stale handle whose
        // durable version already matches the store (no mutation since
        // its own last successful persist) must not report durable — or
        // clear the degraded flag — once a successor has armed the same
        // canonical path.
        let fx = retire_fixture("store/760-stale-equal").await;
        let owner = fx.sync.local_agent_id.expect("owner identity");
        let ctx = fx.sync.persist_ctx().expect("persist armed");
        let set_degraded = |v: bool| ctx.degraded.store(v, std::sync::atomic::Ordering::Relaxed);

        // Transient snapshot failure at the unchanged version: degraded,
        // but durable bytes and store version are untouched.
        set_degraded(true);

        // Pre-arm control: while this generation owns the path, the
        // residual no-op is legitimately `Current` — it succeeds,
        // repairs the flag, and does not rewrite the file.
        fx.sync
            .persist()
            .await
            .expect("pre-arm unchanged-version persist is current");
        assert!(
            !fx.sync.durability_degraded(),
            "legitimately current persist clears the degraded flag"
        );
        assert_eq!(
            std::fs::read(&fx.snapshot).expect("snapshot remains readable"),
            fx.before,
            "current fast path must not rewrite the snapshot"
        );

        // Re-degrade, then arm a replacement owner on the exact same path.
        set_degraded(true);
        let replacement_store = KvStore::new(
            store_id(1),
            "replacement".into(),
            owner,
            AccessPolicy::Signed,
        )
        .expect("replacement store");
        let replacement = KvStoreSync::new(
            replacement_store,
            Arc::clone(&fx.pubsub),
            "store/760-replacement-equal".into(),
            peer(4),
            Some(owner),
        )
        .expect("replacement sync");
        replacement.set_persist_path(fx.snapshot.clone());

        // The discriminator: unchanged version, stale generation.
        let error = fx
            .sync
            .persist()
            .await
            .expect_err("stale equal-version persist must fail closed");
        assert!(matches!(error, KvError::SnapshotSuperseded));
        assert!(
            fx.sync.durability_degraded(),
            "superseded must not clear the degraded flag"
        );
        assert_eq!(
            std::fs::read(&fx.snapshot).expect("snapshot remains readable"),
            fx.before,
            "superseded equal-version persist must not touch the file"
        );

        // Repeat: the failure is stable — never a degraded reset.
        let again = fx
            .sync
            .persist()
            .await
            .expect_err("repeat stays typed-superseded");
        assert!(matches!(again, KvError::SnapshotSuperseded));
        assert!(fx.sync.durability_degraded());
        assert_eq!(
            std::fs::read(&fx.snapshot).expect("snapshot remains readable"),
            fx.before
        );
    }

    #[tokio::test]
    async fn reopen_waits_for_admitted_delta_then_preserves_it_with_new_write() {
        let fx = retire_fixture("store/760-admitted-reopen").await;
        let lease = crate::kv::snapshot_fence::claim_open(&fx.snapshot).await;
        assert!(lease.commit());
        let loops = start_joinable(&fx.sync).await;
        let ctx = fx.sync.persist_ctx().expect("persist armed");
        let gate = ctx.gate.lock().await;

        publish_late_delta(&fx).await;
        tokio::time::timeout(
            Duration::from_secs(10),
            fx.sync.wait_receive_merged_for_test(),
        )
        .await
        .expect("A merged before its persist");

        let retirement = lease.begin_retire().expect("old handle marks retirement");
        let mut drain = Box::pin(fx.sync.cancel_sync_and_drain());
        assert!(futures::poll!(drain.as_mut()).is_pending());
        let mut reopen = Box::pin(crate::kv::snapshot_fence::claim_open(&fx.snapshot));
        assert!(
            futures::poll!(reopen.as_mut()).is_pending(),
            "reopen must wait while A's admitted persist is outstanding"
        );

        drop(gate);
        tokio::time::timeout(Duration::from_secs(10), drain)
            .await
            .expect("old receive section drains");
        retirement.complete();
        let successor = tokio::time::timeout(Duration::from_secs(10), reopen)
            .await
            .expect("reopen proceeds after drain");

        let restored = load_snapshot(&fx.snapshot)
            .expect("snapshot decodes")
            .expect("snapshot exists");
        assert!(restored.get("late-key").is_some(), "raw snapshot retains A");
        let successor_sync = KvStoreSync::new(
            restored,
            Arc::clone(&fx.pubsub),
            "store/760-successor".into(),
            peer(3),
            fx.sync.local_agent_id,
        )
        .expect("successor sync");
        successor_sync.set_persist_path(fx.snapshot.clone());
        successor_sync
            .write()
            .await
            .put(
                "successor-x".into(),
                b"x".to_vec(),
                "text/plain".into(),
                peer(3),
            )
            .expect("successor writes X");
        successor_sync.persist().await.expect("X persists");
        assert!(successor.commit());

        let raw = load_snapshot(&fx.snapshot)
            .expect("final snapshot decodes")
            .expect("final snapshot exists");
        assert!(raw.get("late-key").is_some(), "A survives reopen");
        assert!(raw.get("successor-x").is_some(), "X lands after reopen");
        join_loops(loops).await;
    }

    #[tokio::test]
    async fn trampled_predecessor_open_cannot_suppress_or_clobber_admitted_delta() {
        let fx = retire_fixture("store/760-trampled-open").await;
        let old = crate::kv::snapshot_fence::claim_open(&fx.snapshot).await;
        assert!(old.commit());
        // Selector: B claims while old is Active, before retirement begins.
        let stale_open = crate::kv::snapshot_fence::claim_open(&fx.snapshot).await;
        let loops = start_joinable(&fx.sync).await;
        let ctx = fx.sync.persist_ctx().expect("old persist armed");
        let gate = ctx.gate.lock().await;
        publish_late_delta(&fx).await;
        tokio::time::timeout(
            Duration::from_secs(10),
            fx.sync.wait_receive_merged_for_test(),
        )
        .await
        .expect("A is admitted and parked before persist");

        // B loaded the pre-A snapshot. If it can arm, it can either suppress
        // A or later overwrite A with this stale image.
        let stale_image = load_snapshot(&fx.snapshot)
            .expect("baseline snapshot decodes")
            .expect("baseline snapshot exists");
        assert!(stale_image.get("late-key").is_none());
        let stale_sync = KvStoreSync::new(
            stale_image,
            Arc::clone(&fx.pubsub),
            "store/760-trampled-successor".into(),
            peer(3),
            fx.sync.local_agent_id,
        )
        .expect("stale successor sync");

        let retirement = old.begin_retire().expect("predecessor tramples B");
        let mut drain = Box::pin(fx.sync.cancel_sync_and_drain());
        assert!(futures::poll!(drain.as_mut()).is_pending());
        let error = stale_sync
            .set_persist_path_for_open(&stale_open)
            .expect_err("trampled B cannot arm or write its stale image");
        assert!(matches!(error, KvError::SnapshotSuperseded));

        drop(gate);
        tokio::time::timeout(Duration::from_secs(10), drain)
            .await
            .expect("old admitted A drains");
        retirement.complete();
        assert!(
            !stale_open.commit(),
            "trampled B cannot become the active successor"
        );
        let after_a = load_snapshot(&fx.snapshot)
            .expect("A snapshot decodes")
            .expect("A snapshot exists");
        assert!(after_a.get("late-key").is_some(), "A was not suppressed");

        // Positive control: a retry claimed from Idle can arm, preserve A,
        // and persist X. This also proves the failed B left no ownership.
        let retry = crate::kv::snapshot_fence::claim_open(&fx.snapshot).await;
        let restored = load_snapshot(&fx.snapshot)
            .expect("retry snapshot decodes")
            .expect("retry snapshot exists");
        let retry_sync = KvStoreSync::new(
            restored,
            Arc::clone(&fx.pubsub),
            "store/760-retry".into(),
            peer(4),
            fx.sync.local_agent_id,
        )
        .expect("retry sync");
        retry_sync
            .set_persist_path_for_open(&retry)
            .expect("fresh retry owns persistence");
        retry_sync
            .write()
            .await
            .put(
                "successor-x".into(),
                b"x".to_vec(),
                "text/plain".into(),
                peer(4),
            )
            .expect("retry writes X");
        retry_sync.persist().await.expect("retry persists A plus X");
        assert!(retry.commit());
        let final_image = load_snapshot(&fx.snapshot)
            .expect("final snapshot decodes")
            .expect("final snapshot exists");
        assert!(final_image.get("late-key").is_some());
        assert!(final_image.get("successor-x").is_some());
        join_loops(loops).await;
    }

    /// Publish one admissible delta and wait (barrier, not oracle) until it
    /// sits in the listener's channel.
    async fn publish_late_delta(fx: &RetireFixture) {
        let entry = KvEntry::new(
            "late-key".to_string(),
            b"late".to_vec(),
            "text/plain".to_string(),
        );
        let mut delta = KvStoreDelta::new(1);
        delta
            .added
            .insert("late-key".to_string(), (entry, (peer(2), 1)));
        let delivered_before = fx.pubsub.stats().delivered_to_subscriber;
        fx.sync
            .publish_delta(peer(2), delta)
            .await
            .expect("publish");
        tokio::time::timeout(Duration::from_secs(10), async {
            while fx.pubsub.stats().delivered_to_subscriber == delivered_before {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("delta must reach the listener's channel");
    }

    /// Start the loops on the runtime, keeping their join handles so a test
    /// can prove they have fully exited.
    async fn start_joinable(sync: &KvStoreSync) -> Vec<tokio::task::JoinHandle<()>> {
        let handles = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&handles);
        sync.start_with_spawner(move |fut| {
            sink.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(tokio::spawn(fut));
        })
        .await
        .expect("start_with_spawner");
        let mut guard = handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *guard)
    }

    /// WHY (#1094 `kv:changed`): a remote delta that the listener merges
    /// sends exactly one change notice, with the store topic and origin
    /// `Remote`; `note_change` sends a `Local` one; a store with no sink
    /// sends nothing and does not fail.
    #[tokio::test]
    async fn issue1094_a_merged_remote_delta_sends_one_change_notice() {
        let fx = retire_fixture("store/1094-change").await;
        let (tx, mut rx) = tokio::sync::broadcast::channel(16);
        fx.sync.set_change_sink(tx);
        let loops = start_joinable(&fx.sync).await;
        publish_late_delta(&fx).await;
        let change = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("a merged delta sends a notice")
            .expect("notice");
        assert_eq!(
            change,
            KvStoreChanged {
                topic: "store/1094-change".to_string(),
                origin: KvChangeOrigin::Remote,
            }
        );
        assert!(fx.sync.read().await.get("late-key").is_some());
        assert!(
            matches!(
                rx.try_recv(),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            ),
            "one merge, one notice"
        );
        fx.sync.note_change(KvChangeOrigin::Local);
        assert_eq!(
            rx.try_recv().expect("local notice").origin,
            KvChangeOrigin::Local
        );
        fx.sync.cancel_sync_and_drain().await;
        join_loops(loops).await;

        let quiet = retire_fixture("store/1094-no-sink").await;
        quiet.sync.note_change(KvChangeOrigin::Local);
    }

    async fn join_loops(loops: Vec<tokio::task::JoinHandle<()>>) {
        for handle in loops {
            tokio::time::timeout(Duration::from_secs(10), handle)
                .await
                .expect("a cancelled loop must exit")
                .expect("loop must not panic");
        }
    }

    async fn queued_delta_outcome(topic: &str, retire: bool) -> (bool, bool) {
        let fx = retire_fixture(topic).await;
        let (sync, snapshot, before) = (&fx.sync, &fx.snapshot, &fx.before);

        let held: HeldLoops = Arc::new(std::sync::Mutex::new(Vec::new()));
        let gate = Arc::clone(&held);
        sync.start_with_spawner(move |fut| {
            gate.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(fut);
        })
        .await
        .expect("start_with_spawner");

        publish_late_delta(&fx).await;

        if retire {
            sync.cancel_sync();
        }
        let loops = std::mem::take(
            &mut *held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if retire {
            // Cancelled loops must run to completion on their own.
            for fut in loops {
                tokio::time::timeout(Duration::from_secs(10), fut)
                    .await
                    .expect("a cancelled loop must exit");
            }
        } else {
            for fut in loops {
                tokio::spawn(fut);
            }
            tokio::time::timeout(Duration::from_secs(10), async {
                while sync.read().await.get("late-key").is_none()
                    || std::fs::read(snapshot).expect("snapshot bytes") == *before
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("control: a live listener merges and persists the queued delta");
        }
        let merged = sync.read().await.get("late-key").is_some();
        let persisted = std::fs::read(snapshot).expect("snapshot bytes") != *before;
        sync.cancel_sync();
        (merged, persisted)
    }

    #[tokio::test]
    async fn retired_sync_never_merges_or_persists_a_queued_delta() {
        // Control: the identical queued delta IS merged and persisted by a
        // live listener, so the retired assertions below cannot pass merely
        // because the delta was undeliverable or inadmissible.
        assert_eq!(
            queued_delta_outcome("store/757-live", false).await,
            (true, true)
        );
        // WHY (#757): retire()/cancel_sync() is the fence callers rely on
        // when a group store goes away or its snapshot path is being
        // replaced. A listener that still takes a queued delta after the
        // fence mutates a retired replica and writes its snapshot behind the
        // caller's back (in CI: a rename onto a directory, latching the
        // store durability-degraded). The unbiased select lost this race
        // about half the time, so repeat: 16 clean runs cannot happen by
        // luck (p = 2^-16) if the select is ever made unbiased again.
        for round in 0..16 {
            assert_eq!(
                queued_delta_outcome(&format!("store/757-retired-{round}"), true).await,
                (false, false),
                "round {round}: retired sync merged/persisted a queued delta"
            );
        }
    }

    #[tokio::test]
    async fn delta_pulled_before_cancel_is_dropped_under_the_lifecycle_lock() {
        // WHY (#757 r2): cancel-first selects only cover a delta still in the
        // channel. A listener that already PULLED the delta when the cancel
        // lands must not merge it either, and a bare flag check cannot fence
        // that across threads — the check has to sit under the lifecycle
        // lock the draining retire takes. Holding that lock here parks the
        // listener after its recv and before its check, then cancels.
        // (With the loops held and hand-polled, the queued message cannot be
        // dropped by the cancel-first select instead: the cancel is set only
        // after the listener has consumed it.)
        let fx = retire_fixture("store/757-pulled").await;
        let held: HeldLoops = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&held);
        fx.sync
            .start_with_spawner(move |fut| {
                sink.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(fut);
            })
            .await
            .expect("start_with_spawner");
        let parked = fx.sync.lifecycle.clone().lock_owned().await;
        publish_late_delta(&fx).await;
        let mut loops = std::mem::take(
            &mut *held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        // Barrier by construction: the delta is in the channel and no cancel
        // is set, so ONE poll takes the listener through `recv` and leaves
        // it Pending on the lifecycle lock held above.
        for fut in &mut loops {
            assert!(futures::poll!(fut.as_mut()).is_pending());
        }
        fx.sync.cancel_sync();
        drop(parked);
        for fut in loops {
            tokio::time::timeout(Duration::from_secs(10), fut)
                .await
                .expect("a cancelled loop must exit");
        }
        assert!(
            fx.sync.read().await.get("late-key").is_none(),
            "a delta pulled before the cancel was merged after it"
        );
        assert_eq!(
            std::fs::read(&fx.snapshot).expect("snapshot bytes"),
            fx.before,
            "a retired listener wrote the snapshot"
        );
    }

    #[tokio::test]
    async fn draining_retire_waits_for_an_in_flight_persist() {
        // WHY (#757 r2): a merge admitted before the cancel still owes its
        // snapshot write, and that write can start arbitrarily late (here:
        // parked on the persist gate). "Retired" must therefore mean the
        // write has FINISHED, or a caller that replaces the snapshot path
        // next gets a rename onto its directory and a store latched
        // durability-degraded — the CI failure this issue is about.
        let fx = retire_fixture("store/757-inflight").await;
        let loops = start_joinable(&fx.sync).await;
        let ctx = fx.sync.persist_ctx().expect("persist armed");
        let gate = ctx.gate.lock().await;
        publish_late_delta(&fx).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while fx.sync.read().await.get("late-key").is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("listener must merge the delta");
        // Merged in memory, snapshot write parked on the gate: in flight.
        let mut drain = Box::pin(fx.sync.cancel_sync_and_drain());
        for _ in 0..64 {
            assert!(
                futures::poll!(drain.as_mut()).is_pending(),
                "drain completed while a snapshot write was still in flight"
            );
            tokio::task::yield_now().await;
        }
        assert_eq!(
            std::fs::read(&fx.snapshot).expect("snapshot bytes"),
            fx.before
        );
        drop(gate);
        tokio::time::timeout(Duration::from_secs(10), drain)
            .await
            .expect("drain must complete once the write finishes");
        // No yield since the drain returned: the write is already on disk.
        assert_ne!(
            std::fs::read(&fx.snapshot).expect("snapshot bytes"),
            fx.before,
            "drain returned before the in-flight snapshot write landed"
        );
        // The caller now owns the path. Block it the way the stores
        // legacy-import test does; nothing may touch it again.
        std::fs::remove_file(&fx.snapshot).expect("remove snapshot");
        std::fs::create_dir(&fx.snapshot).expect("block snapshot path");
        join_loops(loops).await;
        assert!(
            !fx.sync.durability_degraded(),
            "a retired loop wrote to the snapshot path after the drain"
        );
        assert_eq!(
            std::fs::read_dir(&fx.snapshot)
                .expect("still a directory")
                .count(),
            0
        );
    }

    // ------------------------------------------------------------------
    // #341 Phase B: encrypted store sync (sealed publish/receive paths)
    // ------------------------------------------------------------------

    use crate::groups::{GroupInfo, GssKvSecureContext};
    use crate::identity::AgentKeypair;
    use crate::kv::encrypted::{AuthorSigning, KvSecureContext};

    /// Build a minimal MlsEncrypted group whose active members are `members`
    /// (member[0] is the creator) with a rotated shared secret (epoch >= 1),
    /// plus one INDEPENDENT context per member — the same shape as two
    /// daemons each holding their own snapshot of the same group.
    fn encrypted_group(members: &[AgentId]) -> (GroupInfo, Vec<Arc<GssKvSecureContext>>, Vec<u8>) {
        let mut info = GroupInfo::new(
            "kv-group".to_string(),
            String::new(),
            members[0],
            "ab".repeat(16),
        );
        info.migrate_from_v1();
        for m in &members[1..] {
            info.members_v2.insert(
                hex::encode(m.as_bytes()),
                crate::groups::GroupMember::new_member(
                    hex::encode(m.as_bytes()),
                    None,
                    Some(hex::encode(members[0].as_bytes())),
                    0,
                ),
            );
        }
        let _ = info.rotate_shared_secret();
        let group_id = info.stable_group_id().as_bytes().to_vec();
        let ctxs = members
            .iter()
            .map(|_| {
                Arc::new(
                    GssKvSecureContext::from_group(&info).expect("group holds a shared secret"),
                )
            })
            .collect();
        (info, ctxs, group_id)
    }

    /// Build an encrypted-store sync bound to `ctx`, signed as `local_kp`.
    #[allow(clippy::too_many_arguments)]
    async fn make_encrypted_sync(
        topic: &str,
        pubsub: Arc<PubSubManager>,
        id_byte: u8,
        creator: AgentId,
        local: AgentId,
        local_kp: &AgentKeypair,
        ctx: Arc<GssKvSecureContext>,
        group_id: Vec<u8>,
        gossip_peer: PeerId,
    ) -> KvStoreSync {
        let store = KvStore::new_encrypted(
            store_id(id_byte),
            "Enc".to_string(),
            creator,
            group_id,
            ctx.clone() as Arc<dyn KvSecureContext>,
        )
        .expect("encrypted store");
        let mut sync = KvStoreSync::new(store, pubsub, topic.to_string(), gossip_peer, Some(local))
            .expect("kv sync");
        sync.set_secure_context(ctx, None);
        sync.set_author_signing(AuthorSigning::from_keypair(local_kp).expect("author signing"));
        sync
    }

    #[tokio::test]
    async fn encrypted_controls_separate_reader_requests_from_writer_evidence() {
        let owner_keypair = AgentKeypair::generate().expect("owner keypair");
        let reader_keypair = AgentKeypair::generate().expect("reader keypair");
        let owner = owner_keypair.agent_id();
        let reader = reader_keypair.agent_id();
        let (mut info, contexts, _) = encrypted_group(&[owner, reader]);
        info.policy.write_access = crate::groups::GroupWriteAccess::AdminOnly;
        for context in &contexts {
            context.update_from_group(&info);
        }
        let context = contexts[1].clone() as SharedKvSecureContext;
        let signing = Arc::new(AuthorSigning::from_keypair(&reader_keypair).expect("signing"));
        let id = store_id(12);
        let request = KvSyncMessage::StateRequest { requester: peer(2) };
        let request_bytes =
            KvStoreSync::seal_control_message(&context, None, &signing, &id, peer(2), &request)
                .await
                .expect("active nonwriter may request encrypted state");
        assert!(
            KvStoreSync::open_control_message(&context, None, &id, &request_bytes)
                .await
                .is_some()
        );

        let evidence = KvSyncMessage::StateServedV2 {
            responder: peer(2),
            digest: [0; 32],
            entry_count: 0,
        };
        assert!(
            KvStoreSync::seal_control_message(&context, None, &signing, &id, peer(2), &evidence,)
                .await
                .is_none(),
            "nonwriter cannot endorse retained state"
        );
        let owner_announce = KvSyncMessage::OwnerAnnounce {
            owner,
            policy: AccessPolicy::Signed,
            policy_version: u64::MAX,
        };
        assert!(
            KvStoreSync::seal_control_message(
                &context,
                None,
                &signing,
                &id,
                peer(2),
                &owner_announce,
            )
            .await
            .is_none(),
            "group stores never publish legacy owner authority"
        );

        // A current member can bypass the local semantic helper and produce
        // a cryptographically valid Control record. Receive admission still
        // rejects writer evidence and legacy authority by decoded kind.
        for message in [evidence, owner_announce] {
            let payload = bincode::serialize(&message).expect("control payload");
            let record = context
                .seal_authorized(&signing, KvMutationKind::Control, &id, &payload)
                .expect("valid member control envelope");
            let bytes = encode_delta(peer(2), &record).expect("control wire");
            assert!(
                KvStoreSync::open_control_message(&context, None, &id, &bytes)
                    .await
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn encrypted_responder_serves_tombstone_only_retained_history() {
        let node = make_node().await;
        let keypair = AgentKeypair::generate().expect("keypair");
        let owner = keypair.agent_id();
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let (_, contexts, group_id) = encrypted_group(&[owner]);
        let context = contexts[0].clone();
        let id = store_id(13);
        let mut store = KvStore::new_encrypted(
            id,
            "Home".to_string(),
            owner,
            group_id,
            context.clone() as SharedKvSecureContext,
        )
        .expect("encrypted store");
        store
            .put(
                "gone".to_string(),
                b"old".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
        store.remove("gone").expect("remove");
        assert!(store.is_empty());
        assert!(store.has_retained_group_history());

        let mut sync = KvStoreSync::new(
            store,
            Arc::clone(&pubsub),
            "group/private/home".to_string(),
            peer(1),
            Some(owner),
        )
        .expect("sync");
        sync.set_secure_context(context.clone(), None);
        let signing = Arc::new(AuthorSigning::from_keypair(&keypair).expect("signing"));
        sync.set_author_signing((*signing).clone());
        let mut main_probe = pubsub.subscribe("group/private/home".to_string()).await;
        sync.start().await.expect("start");
        tokio::time::sleep(Duration::from_millis(100)).await;

        let request = KvSyncMessage::StateRequest { requester: peer(9) };
        let request_bytes = KvStoreSync::seal_control_message(
            &(context.clone() as SharedKvSecureContext),
            None,
            &signing,
            &id,
            peer(9),
            &request,
        )
        .await
        .expect("sealed request");
        pubsub
            .publish(
                "group/private/home/state-sync".to_string(),
                bytes::Bytes::from(request_bytes),
            )
            .await
            .expect("publish request");

        let mut hasher = blake3::Hasher::new();
        hasher.update(&context.group_id());
        hasher.update(&context.current_epoch().to_le_bytes());
        let authorization = *hasher.finalize().as_bytes();
        let pages = Arc::new(std::sync::Mutex::new(RetainedPagePool::default()));
        let image_bytes = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let response = main_probe.recv().await.expect("retained response");
                let (_, record) = decode_delta::<EncryptedKvStoreRecordV1>(&response.payload)
                    .expect("decode envelope");
                let mutation =
                    open_mutation(context.as_ref(), &id, &record).expect("open response");
                assert_eq!(mutation.kind, KvMutationKind::RetainedState);
                if let Some(image) = assemble_retained_group_image(
                    &mutation.payload,
                    &id,
                    &mutation.author_id,
                    authorization,
                    &pages,
                )
                .expect("assemble retained image")
                {
                    break image;
                }
            }
        })
        .await
        .expect("retained response timeout");
        let image: KvStore = bincode::deserialize(&image_bytes).expect("retained image");
        assert!(image.is_empty());
        assert!(image.has_retained_group_history());
        sync.stop().await.expect("stop");
    }

    async fn wait_for_key(sync: &KvStoreSync, key: &str) -> bool {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let present = { sync.read().await.get(key).is_some() };
                if present {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .is_ok()
    }

    /// A fresh, authorized sealed publication must pass through the same
    /// subscription and serial listener as the adversarial message. Never put
    /// the marker locally: observing it must prove the listener merged it.
    async fn encrypted_listener_barrier(sync: &KvStoreSync, key: &str, seq: u64) {
        assert!(sync.read().await.get(key).is_none(), "marker must be fresh");
        let entry = KvEntry::new(
            key.to_string(),
            b"barrier".to_vec(),
            "text/plain".to_string(),
        );
        let delta = KvStoreDelta::for_put(key.to_string(), entry, (peer(99), seq), seq);
        sync.publish_delta(peer(99), delta)
            .await
            .expect("publish authorized sealed barrier");
        assert!(
            wait_for_key(sync, key).await,
            "encrypted listener did not consume sealed barrier {key}"
        );
    }

    #[tokio::test]
    async fn encrypted_publication_rejects_removed_signer_before_encoding() {
        // The public sync seam must fail closed even when a removed signer
        // still has the old usable group secret. This avoids emitting an
        // authenticated record that every receiver would have to discard.
        let kp_a = AgentKeypair::generate().expect("kp a");
        let kp_b = AgentKeypair::generate().expect("kp b");
        let (a, b) = (kp_a.agent_id(), kp_b.agent_id());
        let (mut info, mut ctxs, group_id) = encrypted_group(&[a, b]);
        let ctx_a = ctxs.remove(0);
        info.remove_member(&hex::encode(a.as_bytes()), Some(hex::encode(b.as_bytes())));
        ctx_a.update_from_group(&info);
        assert!(!ctx_a.is_active_member(&a));

        let store = KvStore::new_encrypted(
            store_id(9),
            "Enc".to_string(),
            a,
            group_id,
            ctx_a.clone() as Arc<dyn KvSecureContext>,
        )
        .expect("encrypted store");
        let store = Arc::new(RwLock::new(store));
        let signing = Arc::new(AuthorSigning::from_keypair(&kp_a).expect("author signing"));
        let err = KvStoreSync::seal_publication(
            &store,
            &(ctx_a.clone() as SharedKvSecureContext),
            None,
            &signing,
            KvMutationKind::Delta,
            peer(1),
            &KvStoreDelta::new(1),
        )
        .await
        .expect_err("removed signer must not produce a sealed payload");
        assert!(
            matches!(err, KvError::SecureRecord(message) if message.contains("current member/write policy"))
        );
    }

    #[tokio::test]
    async fn encrypted_publication_rechecks_membership_after_refresh() {
        // The refresh hook is authoritative and runs before sealing. This
        // control makes the signer active in the initial context, then
        // removes it only from the state returned by that hook.
        let kp_a = AgentKeypair::generate().expect("kp a");
        let kp_b = AgentKeypair::generate().expect("kp b");
        let (a, b) = (kp_a.agent_id(), kp_b.agent_id());
        let (info, mut ctxs, group_id) = encrypted_group(&[a, b]);
        let ctx_a = ctxs.remove(0);
        assert!(ctx_a.is_active_member(&a));
        let mut refreshed_info = info.clone();
        refreshed_info.remove_member(&hex::encode(a.as_bytes()), Some(hex::encode(b.as_bytes())));
        let refreshed_info = Arc::new(refreshed_info);
        let refresh_ctx = Arc::clone(&ctx_a);
        let refresh: SecureRefreshFn = Arc::new(move || {
            let ctx = Arc::clone(&refresh_ctx);
            let info = Arc::clone(&refreshed_info);
            Box::pin(async move {
                ctx.update_from_group(&info);
            })
        });

        let store = KvStore::new_encrypted(
            store_id(12),
            "Enc".to_string(),
            a,
            group_id,
            ctx_a.clone() as Arc<dyn KvSecureContext>,
        )
        .expect("encrypted store");
        let store = Arc::new(RwLock::new(store));
        let signing = Arc::new(AuthorSigning::from_keypair(&kp_a).expect("author signing"));
        let shared: SharedKvSecureContext = ctx_a;
        let err = KvStoreSync::seal_publication(
            &store,
            &shared,
            Some(&refresh),
            &signing,
            KvMutationKind::Delta,
            peer(1),
            &KvStoreDelta::new(1),
        )
        .await
        .expect_err("refresh-removal must block the publication");
        assert!(
            matches!(err, KvError::SecureRecord(message) if message.contains("current member/write policy"))
        );
        assert!(!shared.is_active_member(&a));
    }

    #[tokio::test]
    async fn encrypted_publication_rejects_removal_during_store_wait() {
        // The publication reaches its store read after the refresh and must
        // not carry the old membership decision across that await.  Rotate
        // the real GSS snapshot while the read is held; atomic admission must
        // reject the removed author rather than sealing under the new epoch.
        use std::future::Future;
        use std::task::Poll;

        let kp_a = AgentKeypair::generate().expect("kp a");
        let kp_b = AgentKeypair::generate().expect("kp b");
        let (a, b) = (kp_a.agent_id(), kp_b.agent_id());
        let (mut info, mut ctxs, group_id) = encrypted_group(&[a, b]);
        let ctx = ctxs.remove(0);
        let old_epoch = ctx.current_epoch();
        let shared: SharedKvSecureContext = ctx.clone();
        let store = Arc::new(RwLock::new(
            KvStore::new_encrypted(
                store_id(14),
                "race".to_string(),
                a,
                group_id,
                shared.clone(),
            )
            .expect("store"),
        ));
        let signing = Arc::new(AuthorSigning::from_keypair(&kp_a).expect("signer"));
        let delta = KvStoreDelta::new(1);
        let store_guard = store.write().await;
        let future = KvStoreSync::seal_publication(
            &store,
            &shared,
            None,
            &signing,
            KvMutationKind::Delta,
            peer(1),
            &delta,
        );
        tokio::pin!(future);
        std::future::poll_fn(|cx| {
            assert!(
                future.as_mut().poll(cx).is_pending(),
                "publication must reach the held store read"
            );
            Poll::Ready(())
        })
        .await;

        info.remove_member(&hex::encode(a.as_bytes()), Some(hex::encode(b.as_bytes())));
        info.secret_epoch = old_epoch + 1;
        info.shared_secret = Some(vec![0x57; 32]);
        ctx.update_from_group(&info);
        assert!(!ctx.is_active_member(&a));
        assert_eq!(ctx.current_epoch(), old_epoch + 1);
        drop(store_guard);

        let result = future.await;
        assert!(
            result.is_err(),
            "an author absent throughout the new epoch must not encode a publication"
        );
    }

    #[tokio::test]
    async fn encrypted_publication_cannot_seal_pre_removal_epoch_after_commit() {
        // Freeze the real encrypted-store publisher after authoritative
        // refresh. The writer may commit first on the old code; with the
        // publication gate it waits until the pending publish is enqueued.
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let topic = "group/private/epoch-race".to_string();
        let mut captured = pubsub.subscribe(topic.clone()).await;
        let owner_keypair = AgentKeypair::generate().expect("owner");
        let removed_keypair = AgentKeypair::generate().expect("removed member");
        let owner = owner_keypair.agent_id();
        let removed = removed_keypair.agent_id();
        let (info, mut contexts, group_id) = encrypted_group(&[owner, removed]);
        let context = contexts.remove(0);
        let removed_context = contexts.remove(0);
        let old_epoch = info.secret_epoch;
        let authoritative = Arc::new(RwLock::new(info));
        let gate: GssPublicationGate = Arc::new(RwLock::new(()));
        let (refreshed_tx, refreshed_rx) = tokio::sync::oneshot::channel();
        let refreshed_tx = Arc::new(std::sync::Mutex::new(Some(refreshed_tx)));
        let resume = Arc::new(tokio::sync::Notify::new());
        let refresh: SecureRefreshFn = {
            let authoritative = Arc::clone(&authoritative);
            let context = Arc::clone(&context);
            let refreshed_tx = Arc::clone(&refreshed_tx);
            let resume = Arc::clone(&resume);
            Arc::new(move || {
                let authoritative = Arc::clone(&authoritative);
                let context = Arc::clone(&context);
                let refreshed_tx = Arc::clone(&refreshed_tx);
                let resume = Arc::clone(&resume);
                Box::pin(async move {
                    context.update_from_group(&*authoritative.read().await);
                    let signal = { refreshed_tx.lock().expect("signal lock").take() };
                    if let Some(tx) = signal {
                        let _ = tx.send(());
                        resume.notified().await;
                    }
                })
            })
        };
        let shared: SharedKvSecureContext = context;
        let store_id = store_id(14);
        let store = KvStore::new_encrypted(
            store_id,
            "race".to_string(),
            owner,
            group_id,
            shared.clone(),
        )
        .expect("store");
        let mut sync = KvStoreSync::new(store, pubsub, topic, peer(1), Some(owner)).expect("sync");
        sync.set_secure_context(shared, Some(refresh));
        sync.set_author_signing(AuthorSigning::from_keypair(&owner_keypair).expect("signing"));
        sync.set_gss_publication_gate(Arc::clone(&gate));
        let publisher =
            tokio::spawn(async move { sync.publish_delta(peer(1), KvStoreDelta::new(1)).await });
        refreshed_rx.await.expect("publisher refreshed E");
        let commit_before_resume = gate.try_write().ok();
        let committed_before_resume = commit_before_resume.is_some();
        if let Some(_guard) = commit_before_resume {
            let mut group = authoritative.write().await;
            group.remove_member(
                &hex::encode(removed.as_bytes()),
                Some(hex::encode(owner.as_bytes())),
            );
            let _ = group.rotate_shared_secret();
            assert_eq!(group.secret_epoch, old_epoch + 1);
        }
        resume.notify_one();
        publisher
            .await
            .expect("publisher task")
            .expect("publication");
        let wire = tokio::time::timeout(Duration::from_secs(2), captured.recv())
            .await
            .expect("publish delivered")
            .expect("frame");
        let (_, record) = decode_delta::<EncryptedKvStoreRecordV1>(&wire.payload).expect("record");
        if !committed_before_resume {
            let _guard = gate.write().await;
            let mut group = authoritative.write().await;
            group.remove_member(
                &hex::encode(removed.as_bytes()),
                Some(hex::encode(owner.as_bytes())),
            );
            let _ = group.rotate_shared_secret();
            assert_eq!(group.secret_epoch, old_epoch + 1);
        }
        if committed_before_resume {
            assert!(
                record.epoch > old_epoch,
                "post-commit publication used stale epoch {} (current {})",
                record.epoch,
                old_epoch + 1
            );
        } else {
            assert_eq!(record.epoch, old_epoch, "publication preceded commit");
            assert!(
                crate::kv::encrypted::open_mutation(removed_context.as_ref(), &store_id, &record)
                    .is_ok(),
                "precommit publication should be readable with the old secret"
            );
        }
    }

    #[tokio::test]
    async fn encrypted_publication_cannot_enqueue_pre_removal_sealed_wire_after_commit() {
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let topic = "group/private/queued-epoch-race".to_string();
        let mut captured = pubsub.subscribe(topic.clone()).await;
        let owner_keypair = AgentKeypair::generate().expect("owner");
        let removed_keypair = AgentKeypair::generate().expect("removed member");
        let owner = owner_keypair.agent_id();
        let removed = removed_keypair.agent_id();
        let (info, mut contexts, group_id) = encrypted_group(&[owner, removed]);
        let context = contexts.remove(0);
        let old_epoch = info.secret_epoch;
        let authoritative = Arc::new(RwLock::new(info));
        let gate: GssPublicationGate = Arc::new(RwLock::new(()));
        let refresh = GssKvSecureContext::refresh_hook(Arc::clone(&context), {
            let authoritative = Arc::clone(&authoritative);
            move || {
                let authoritative = Arc::clone(&authoritative);
                async move { Some(authoritative.read().await.clone()) }
            }
        });
        let shared: SharedKvSecureContext = context;
        let store = KvStore::new_encrypted(
            store_id(15),
            "queued".to_string(),
            owner,
            group_id,
            shared.clone(),
        )
        .expect("store");
        let mut sync = KvStoreSync::new(store, pubsub, topic, peer(1), Some(owner)).expect("sync");
        sync.set_secure_context(shared, Some(refresh));
        sync.set_author_signing(AuthorSigning::from_keypair(&owner_keypair).expect("signing"));
        sync.set_gss_publication_gate(Arc::clone(&gate));
        let (sealed_tx, sealed_rx) = tokio::sync::oneshot::channel();
        let resume = Arc::new(tokio::sync::Notify::new());
        *sync.sealed_before_publish_test.lock().expect("pause lock") =
            Some((sealed_tx, Arc::clone(&resume)));
        let publisher =
            tokio::spawn(async move { sync.publish_delta(peer(1), KvStoreDelta::new(1)).await });
        sealed_rx.await.expect("old wire sealed and queued");
        let commit_before_resume = gate.try_write().ok();
        let committed_before_resume = commit_before_resume.is_some();
        if let Some(_guard) = commit_before_resume {
            let mut group = authoritative.write().await;
            group.remove_member(
                &hex::encode(removed.as_bytes()),
                Some(hex::encode(owner.as_bytes())),
            );
            let _ = group.rotate_shared_secret();
            assert_eq!(group.secret_epoch, old_epoch + 1);
        }
        resume.notify_one();
        publisher
            .await
            .expect("publisher task")
            .expect("publication");
        let wire = tokio::time::timeout(Duration::from_secs(2), captured.recv())
            .await
            .expect("publish delivered")
            .expect("frame");
        let (_, record) = decode_delta::<EncryptedKvStoreRecordV1>(&wire.payload).expect("record");
        if !committed_before_resume {
            let _guard = gate.write().await;
            let mut group = authoritative.write().await;
            group.remove_member(
                &hex::encode(removed.as_bytes()),
                Some(hex::encode(owner.as_bytes())),
            );
            let _ = group.rotate_shared_secret();
            assert_eq!(group.secret_epoch, old_epoch + 1);
        }
        assert!(
            !committed_before_resume || record.epoch > old_epoch,
            "already-sealed old epoch {} enqueued after committed epoch {}",
            record.epoch,
            old_epoch + 1
        );
    }

    #[tokio::test]
    async fn encrypted_main_topic_rejects_authenticated_control_kind() {
        // A valid encrypted Control payload must not be interpreted as a
        // main-topic delta. The payload is deliberately a valid delta so the
        // assertion exercises the kind gate rather than deserialization.
        let kp = AgentKeypair::generate().expect("kp");
        let a = kp.agent_id();
        let (_info, mut ctxs, group_id) = encrypted_group(&[a]);
        let ctx = ctxs.pop().expect("ctx");
        let shared: SharedKvSecureContext = ctx.clone();
        let store = KvStore::new_encrypted(
            store_id(10),
            "Enc".to_string(),
            a,
            group_id,
            ctx.clone() as Arc<dyn KvSecureContext>,
        )
        .expect("encrypted store");
        let store = Arc::new(RwLock::new(store));
        let delta = KvStoreDelta::for_put(
            "wrong-kind".to_string(),
            KvEntry::new(
                "wrong-kind".to_string(),
                b"must-not-merge".to_vec(),
                "text/plain".to_string(),
            ),
            (peer(1), 1),
            1,
        );
        let signing = AuthorSigning::from_keypair(&kp).expect("author signing");
        let record = seal_mutation(
            shared.as_ref(),
            &signing,
            KvMutationKind::Control,
            &store_id(10),
            &bincode::serialize(&delta).expect("delta bytes"),
        )
        .expect("control envelope");
        let encoded = encode_delta(peer(1), &record).expect("encoded envelope");
        assert!(
            !KvStoreSync::merge_encrypted_record(
                &shared,
                None,
                &store,
                &store_id(10),
                peer(1),
                &encoded,
                &Arc::new(std::sync::Mutex::new(RetainedPagePool::default())),
            )
            .await
        );
        assert!(store.read().await.get("wrong-kind").is_none());
    }

    /// #836 (the #847 reviewer's synchronous pin, part 2 — the CONTEXT
    /// half): a withdrawal must drop writer authorization COMPLETELY —
    /// the role map cleared, the shared secret dropped and the
    /// authorization generation bumped — and a live group that has lost
    /// its secret must not authorize either. Pre-fix, withdrawal cleared
    /// only the active-member set (an AdminOnly writer rode the stale
    /// role map) and `authorizes_writer` had no secret requirement.
    #[test]
    fn gss_withdrawal_drops_writer_authorization_completely() {
        let admin_kp = AgentKeypair::generate().expect("admin keypair");
        let admin = admin_kp.agent_id();
        let (mut group, mut contexts, group_id) = encrypted_group(&[admin]);
        group.policy.write_access = crate::groups::GroupWriteAccess::AdminOnly;
        let context = contexts.pop().expect("context");
        context.update_from_group(&group);
        assert!(
            context.is_authorized_writer(&admin),
            "an active admin is authorized while the group is live"
        );
        let epoch0 = context.current_epoch();
        let generation0 = context
            .encrypted_authorization_generation()
            .expect("gss context reports its authorization generation");

        // WITHDRAWAL: no role-map residue, no secret, new generation.
        group.withdrawn = true;
        context.update_from_group(&group);
        assert!(
            !context.is_authorized_writer(&admin),
            "#836: a withdrawn admin is NOT an authorized writer (role map cleared, secret dropped)"
        );
        assert!(
            !context.is_active_member(&admin),
            "membership fails closed too"
        );
        assert_ne!(
            context
                .encrypted_authorization_generation()
                .expect("generation"),
            generation0,
            "#836: withdrawal bumps the authorization generation (the merge-path fence)"
        );
        let store_id = store_id(97);
        assert!(
            context.seal(&store_id, b"withdrawn").is_err(),
            "#836: sealing fails closed without the shared secret"
        );

        // A PRE-withdrawal verified (generation, epoch) authorization is
        // refused at merge time: the generation fence inside
        // `apply_if_encrypted_authorized` is what the merge path re-checks
        // under the store lock.
        let mut applied = false;
        let refused =
            context.apply_if_encrypted_authorized(&admin, epoch0, generation0, &mut || {
                applied = true;
                Ok(())
            });
        assert!(
            refused.is_err(),
            "#836: a generation taken before the withdrawal must not authorize after it"
        );
        assert!(!applied, "the merge closure never runs");

        // A LIVE group that has lost its secret (a member-removal rotation
        // this device has not caught up with) cannot authorize writers:
        // pre-fix `authorizes_writer` had no secret requirement.
        let member_kp = AgentKeypair::generate().expect("second keypair");
        let member = member_kp.agent_id();
        let (mut live, mut live_contexts, _) = encrypted_group(&[admin, member]);
        live.policy.write_access = crate::groups::GroupWriteAccess::AdminOnly;
        let live_context = live_contexts.pop().expect("live context");
        live_context.update_from_group(&live);
        assert!(live_context.is_authorized_writer(&admin));
        live.shared_secret = None;
        live_context.update_from_group(&live);
        assert!(
            !live_context.is_authorized_writer(&admin),
            "#836: a secret-less live group must not authorize writers (no secret, no seal)"
        );
        let _ = group_id;
    }

    /// #836 (the #847 reviewer's synchronous pin, part 1 — the MERGE
    /// half): the guarded encrypted merge runs ONLY for the store's own
    /// attached context (the `Arc::ptr_eq` fence `merge_guarded_encrypted_delta`
    /// enforces), and the composition the merge path performs —
    /// `apply_if_encrypted_authorized` re-checking (generation, epoch,
    /// writer) around the guarded merge — applies for a CURRENT admin at
    /// the CURRENT epoch.
    #[test]
    fn guarded_encrypted_merge_requires_its_own_attached_context() {
        let admin_kp = AgentKeypair::generate().expect("admin keypair");
        let admin = admin_kp.agent_id();
        let (mut group, mut contexts, group_id) = encrypted_group(&[admin]);
        group.policy.write_access = crate::groups::GroupWriteAccess::AdminOnly;
        let context = contexts.pop().expect("context");
        // A SECOND context arc for the SAME group (a second open handle).
        let other_context = std::sync::Arc::new(
            GssKvSecureContext::from_group(&group).expect("group holds a shared secret"),
        );
        context.update_from_group(&group);
        other_context.update_from_group(&group);
        let epoch = context.current_epoch();
        let generation = context
            .encrypted_authorization_generation()
            .expect("generation");

        let id = store_id(98);
        let mut store =
            KvStore::new_encrypted(id, "Enc".to_string(), admin, group_id, context.clone())
                .expect("encrypted store bound to the context");
        let delta = |key: &str, seq: u64| {
            KvStoreDelta::for_put(
                key.to_string(),
                KvEntry::new(key.to_string(), b"v".to_vec(), "text/plain".to_string()),
                (peer(1), seq),
                seq,
            )
        };
        let as_err = |outcome: crate::kv::Result<crate::kv::store::MergeOutcome>| match outcome {
            Ok(crate::kv::store::MergeOutcome::Rejected(reason)) => Err(KvError::Merge(format!(
                "group-signed delta rejected by content admission: {reason:?}"
            ))),
            other => other.map(|_| ()),
        };
        let attached: std::sync::Arc<dyn crate::kv::encrypted::KvSecureContext> = context.clone();

        // The composition the production merge path performs: re-checked
        // authorization around the guarded merge, at the current epoch and
        // generation, for a current admin — applies.
        let mut merged = false;
        let outcome = context.apply_if_encrypted_authorized(&admin, epoch, generation, &mut || {
            merged = true;
            as_err(store.merge_guarded_encrypted_delta(
                &delta("sync-pin", 1),
                peer(1),
                &admin,
                &attached,
            ))
        });
        assert!(
            outcome.is_ok(),
            "current admin at current epoch merges: {outcome:?}"
        );
        assert!(merged, "the guarded merge ran");
        assert!(store.get("sync-pin").is_some());

        // The ptr_eq fence: the SAME group, but a DIFFERENT context arc —
        // the guarded merge must refuse to run for a context the store did
        // not attach (fail closed, never a cross-context merge).
        let foreign: std::sync::Arc<dyn crate::kv::encrypted::KvSecureContext> =
            other_context.clone();
        let refused = store.merge_guarded_encrypted_delta(
            &delta("foreign-pin", 2),
            peer(1),
            &admin,
            &foreign,
        );
        assert!(
            refused.is_err(),
            "#836: the guarded merge requires the store's OWN attached context"
        );
        assert!(store.get("foreign-pin").is_none());
    }

    /// #836 (the #847 reviewer's pin of the MERGE-WIRING half, which the
    /// synchronous tests cannot reach): a record sealed under the CURRENT
    /// epoch by a STILL-AUTHORIZED writer, whose merge is already past
    /// every pre-lock check and parked on the store lock, must be refused
    /// when the group epoch rotates while it waits — the epoch and
    /// generation fences `apply_if_encrypted_authorized` re-checks under
    /// the store lock. With the merge path reverted to a plain
    /// writer-checked merge (the pre-fix shape), the writer is still
    /// authorized and the STALE-EPOCH record merges.
    #[tokio::test]
    async fn encrypted_epoch_rotation_during_store_lock_wait_refuses_stale_record() {
        let keypair = AgentKeypair::generate().expect("admin keypair");
        let admin = keypair.agent_id();
        let (mut group, mut contexts, group_id) = encrypted_group(&[admin]);
        group.policy.write_access = crate::groups::GroupWriteAccess::AdminOnly;
        let context = contexts.pop().expect("context");
        context.update_from_group(&group);
        let epoch_before = context.current_epoch();
        let secure = context.clone() as SharedKvSecureContext;
        let id = store_id(99);
        let target = Arc::new(RwLock::new(
            KvStore::new_encrypted(id, "Enc".to_string(), admin, group_id, context.clone())
                .expect("target store"),
        ));
        let signing = AuthorSigning::from_keypair(&keypair).expect("admin signer");
        let pages = Arc::new(std::sync::Mutex::new(RetainedPagePool::default()));

        let stale_delta = KvStoreDelta::for_put(
            "epoch-race".to_string(),
            KvEntry::new(
                "epoch-race".to_string(),
                b"stale-epoch".to_vec(),
                "text/plain".to_string(),
            ),
            (peer(1), 1),
            1,
        );
        let stale_record = secure
            .seal_authorized(
                &signing,
                KvMutationKind::Delta,
                &id,
                &bincode::serialize(&stale_delta).expect("stale delta"),
            )
            .expect("record sealed under the current epoch");
        let stale_wire = encode_delta(peer(1), &stale_record).expect("stale wire");

        // Park the real receive future just past its pre-lock checks.
        let merge = KvStoreSync::merge_encrypted_record(
            &secure,
            None,
            &target,
            &id,
            peer(2),
            &stale_wire,
            &pages,
        );
        tokio::pin!(merge);
        {
            let _held_write = target.write().await;
            assert!(futures::poll!(&mut merge).is_pending());
            // The epoch rotates while the merge waits on the store lock.
            let _ = group.rotate_shared_secret();
            context.update_from_group(&group);
            assert_ne!(
                context.current_epoch(),
                epoch_before,
                "the group's secret epoch advanced"
            );
            assert!(
                context.is_authorized_writer(&admin),
                "the writer itself is STILL authorized (only the epoch moved)"
            );
        }
        assert!(
            !tokio::time::timeout(Duration::from_secs(2), merge.as_mut())
                .await
                .expect("blocked merge completion"),
            "#836: a record sealed under the pre-rotation epoch must be refused after the rotation"
        );
        let after = target.read().await;
        assert!(after.get("epoch-race").is_none());
    }

    #[tokio::test]
    async fn encrypted_admin_withdrawn_during_store_lock_wait_cannot_merge() {
        let keypair = AgentKeypair::generate().expect("admin keypair");
        let admin = keypair.agent_id();
        let (mut group, mut contexts, group_id) = encrypted_group(&[admin]);
        group.policy.write_access = crate::groups::GroupWriteAccess::AdminOnly;
        let context = contexts.pop().expect("context");
        context.update_from_group(&group);
        assert!(context.is_authorized_writer(&admin));
        let secure = context.clone() as SharedKvSecureContext;
        let id = store_id(95);
        let target = Arc::new(RwLock::new(
            KvStore::new_encrypted(id, "Enc".to_string(), admin, group_id, context.clone())
                .expect("target store"),
        ));
        let signing = AuthorSigning::from_keypair(&keypair).expect("admin signer");
        let pages = Arc::new(std::sync::Mutex::new(RetainedPagePool::default()));

        let current_delta = KvStoreDelta::for_put(
            "current-admin".to_string(),
            KvEntry::new(
                "current-admin".to_string(),
                b"accepted".to_vec(),
                "text/plain".to_string(),
            ),
            (peer(1), 1),
            1,
        );
        let current_record = secure
            .seal_authorized(
                &signing,
                KvMutationKind::Delta,
                &id,
                &bincode::serialize(&current_delta).expect("current delta"),
            )
            .expect("current admin record");
        let current_wire = encode_delta(peer(1), &current_record).expect("current wire");
        assert!(
            KvStoreSync::merge_encrypted_record(
                &secure,
                None,
                &target,
                &id,
                peer(2),
                &current_wire,
                &pages,
            )
            .await
        );
        assert!(target.read().await.get("current-admin").is_some());

        let old_delta = KvStoreDelta::for_put(
            "withdrawn-admin".to_string(),
            KvEntry::new(
                "withdrawn-admin".to_string(),
                b"must-not-merge".to_vec(),
                "text/plain".to_string(),
            ),
            (peer(1), 2),
            2,
        );
        let old_record = secure
            .seal_authorized(
                &signing,
                KvMutationKind::Delta,
                &id,
                &bincode::serialize(&old_delta).expect("old delta"),
            )
            .expect("pre-withdrawal admin record");
        let old_wire = encode_delta(peer(1), &old_record).expect("old wire");

        // Poll the real receive future through opening, signature verification,
        // and its first writer check, stopping only at the held store lock.
        let merge = KvStoreSync::merge_encrypted_record(
            &secure,
            None,
            &target,
            &id,
            peer(2),
            &old_wire,
            &pages,
        );
        tokio::pin!(merge);
        {
            let _held_write = target.write().await;
            assert!(futures::poll!(merge.as_mut()).is_pending());
            group.withdrawn = true;
            context.update_from_group(&group);
            assert!(!context.is_active_member(&admin));
        }
        assert!(
            !tokio::time::timeout(Duration::from_secs(2), merge.as_mut())
                .await
                .expect("blocked merge completion"),
            "withdrawn admin's already-opened delta must be rejected"
        );
        let after = target.read().await;
        assert!(after.get("current-admin").is_some());
        assert!(after.get("withdrawn-admin").is_none());
    }

    #[tokio::test]
    async fn encrypted_retained_revocation_and_reauthorization_cycle_reject() {
        let owner_keypair = AgentKeypair::generate().expect("owner keypair");
        let writer_keypair = AgentKeypair::generate().expect("writer keypair");
        let owner = owner_keypair.agent_id();
        let writer = writer_keypair.agent_id();
        let (mut group, mut contexts, group_id) = encrypted_group(&[owner, writer]);
        let original_group = group.clone();
        let context = contexts.pop().expect("context");
        let secure = context.clone() as SharedKvSecureContext;
        let id = store_id(96);
        let make_store = || {
            Arc::new(RwLock::new(
                KvStore::new_encrypted(
                    id,
                    "Enc".to_string(),
                    owner,
                    group_id.clone(),
                    context.clone(),
                )
                .expect("encrypted store"),
            ))
        };
        let source = make_store();
        source
            .write()
            .await
            .put(
                "retained".to_string(),
                b"current".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("source put");
        let image = bincode::serialize(&*source.read().await).expect("retained image");
        let writer_signing = AuthorSigning::from_keypair(&writer_keypair).expect("writer signer");
        let old_record = secure
            .seal_authorized(&writer_signing, KvMutationKind::RetainedState, &id, &image)
            .expect("writer image");
        let old_wire = encode_delta(peer(1), &old_record).expect("writer wire");
        let pages = Arc::new(std::sync::Mutex::new(RetainedPagePool::default()));
        let target = make_store();
        let merge = KvStoreSync::merge_encrypted_record(
            &secure,
            None,
            &target,
            &id,
            peer(2),
            &old_wire,
            &pages,
        );
        tokio::pin!(merge);
        {
            let _held_write = target.write().await;
            assert!(futures::poll!(merge.as_mut()).is_pending());
            group.remove_member(
                &hex::encode(writer.as_bytes()),
                Some(hex::encode(owner.as_bytes())),
            );
            let _ = group.rotate_shared_secret();
            context.update_from_group(&group);
            assert!(!context.is_authorized_writer(&writer));
        }
        assert!(
            !tokio::time::timeout(Duration::from_secs(2), merge.as_mut())
                .await
                .expect("revoked merge completion"),
            "revoked retained-image writer must be rejected"
        );
        assert!(target.read().await.get("retained").is_none());

        let owner_signing = AuthorSigning::from_keypair(&owner_keypair).expect("owner signer");
        let current_record = secure
            .seal_authorized(&owner_signing, KvMutationKind::RetainedState, &id, &image)
            .expect("current owner image");
        let current_wire = encode_delta(peer(1), &current_record).expect("owner wire");
        assert!(
            KvStoreSync::merge_encrypted_record(
                &secure,
                None,
                &target,
                &id,
                peer(2),
                &current_wire,
                &pages,
            )
            .await
        );
        let after = target.read().await;
        assert!(after.get("retained").is_some());
        assert_eq!(after.last_history_endorser(), Some(&owner));
        drop(after);

        // Restore the identical authorization bytes, then cycle away and
        // back while another old record waits. The generation must still
        // reject it even though the final secret, epoch, and roster match.
        context.update_from_group(&original_group);
        let aba_target = make_store();
        let aba_merge = KvStoreSync::merge_encrypted_record(
            &secure,
            None,
            &aba_target,
            &id,
            peer(2),
            &old_wire,
            &pages,
        );
        tokio::pin!(aba_merge);
        {
            let _held_write = aba_target.write().await;
            assert!(futures::poll!(aba_merge.as_mut()).is_pending());
            context.update_from_group(&group);
            context.update_from_group(&original_group);
            assert!(context.is_authorized_writer(&writer));
        }
        assert!(
            !tokio::time::timeout(Duration::from_secs(2), aba_merge.as_mut())
                .await
                .expect("ABA merge completion"),
            "authorization A-B-A during the lock wait must reject"
        );
        assert!(aba_target.read().await.get("retained").is_none());
    }

    #[tokio::test]
    async fn encrypted_publication_allows_active_delta_and_full_state() {
        // Positive controls retain both legitimate main-topic mutation kinds.
        let kp = AgentKeypair::generate().expect("kp");
        let a = kp.agent_id();
        let (_info, mut ctxs, group_id) = encrypted_group(&[a]);
        let ctx = ctxs.pop().expect("ctx");
        let shared: SharedKvSecureContext = ctx.clone();
        let store = KvStore::new_encrypted(
            store_id(11),
            "Enc".to_string(),
            a,
            group_id,
            ctx.clone() as Arc<dyn KvSecureContext>,
        )
        .expect("encrypted store");
        let store = Arc::new(RwLock::new(store));
        let signing = Arc::new(AuthorSigning::from_keypair(&kp).expect("author signing"));
        for kind in [KvMutationKind::Delta, KvMutationKind::FullState] {
            let encoded = KvStoreSync::seal_publication(
                &store,
                &shared,
                None,
                &signing,
                kind,
                peer(1),
                &KvStoreDelta::new(1),
            )
            .await
            .expect("active member publication");
            let (_, record) =
                decode_delta::<EncryptedKvStoreRecordV1>(&encoded).expect("sealed envelope");
            let opened = open_mutation(shared.as_ref(), &store_id(11), &record)
                .expect("open sealed envelope");
            assert_eq!(opened.kind, kind);
        }
    }

    #[tokio::test]
    async fn encrypted_store_sealed_delta_round_trip() {
        // WHY (#341 Phase B): the core end-to-end property — a member's put
        // on an encrypted store is published as a SEALED record, and a peer
        // member's listener opens it, verifies the author, checks group
        // membership, and merges. No plaintext delta is involved at any
        // point on the wire.
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let kp_a = AgentKeypair::generate().expect("kp");
        let kp_b = AgentKeypair::generate().expect("kp");
        let (a, b) = (kp_a.agent_id(), kp_b.agent_id());
        let (_info, mut ctxs, group_id) = encrypted_group(&[a, b]);
        let ctx_b = ctxs.pop().expect("ctx b");
        let ctx_a = ctxs.pop().expect("ctx a");

        let topic = "store/enc-rt";
        let sync_a = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            1,
            a,
            a,
            &kp_a,
            ctx_a,
            group_id.clone(),
            peer(1),
        )
        .await;
        let sync_b = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            1,
            a,
            b,
            &kp_b,
            ctx_b,
            group_id,
            peer(2),
        )
        .await;
        sync_a.start().await.expect("start a");
        sync_b.start().await.expect("start b");
        tokio::time::sleep(Duration::from_millis(100)).await;

        // A mutates locally and publishes through the SEALED path.
        let delta = {
            let mut s = sync_a.write().await;
            s.put(
                "secret-key".to_string(),
                b"hush".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
            let entry = s.get("secret-key").cloned().expect("entry");
            KvStoreDelta::for_put(
                "secret-key".to_string(),
                entry,
                (peer(1), s.next_seq().expect("sequence")),
                s.current_version(),
            )
        };
        sync_a.publish_delta(peer(1), delta).await.expect("publish");

        assert!(
            wait_for_key(&sync_b, "secret-key").await,
            "peer member must decrypt, verify, and merge the sealed delta"
        );
        let value = sync_b
            .read()
            .await
            .get("secret-key")
            .map(|e| e.value.clone());
        assert_eq!(value, Some(b"hush".to_vec()));
    }

    /// #1117 beacon half (ruled 20 Oct 2026, option A): a converged sealed
    /// replica still repairs a live delta whose publication was lost. Both
    /// replicas hold pre-seeded state, bootstrap each other, and reach
    /// digest convergence; then A writes "dropped" locally without
    /// publishing it (a lost live update). The post-convergence digest
    /// beacon must surface the divergence and repair B within a bound,
    /// without a restart.
    #[tokio::test(start_paused = true)]
    async fn digest_beacon_repairs_a_dropped_live_delta_after_convergence() {
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let kp_a = AgentKeypair::generate().expect("kp");
        let kp_b = AgentKeypair::generate().expect("kp");
        let (a, b) = (kp_a.agent_id(), kp_b.agent_id());
        let (_info, mut ctxs, group_id) = encrypted_group(&[a, b]);
        let ctx_b = ctxs.pop().expect("ctx b");
        let ctx_a = ctxs.pop().expect("ctx a");
        let topic = "store/1117-beacon";
        let sync_a = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            7,
            a,
            a,
            &kp_a,
            ctx_a,
            group_id.clone(),
            peer(1),
        )
        .await;
        let sync_b = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            7,
            a,
            b,
            &kp_b,
            ctx_b,
            group_id,
            peer(2),
        )
        .await;
        // Each replica seeds its own key first, so both sides serve
        // non-empty state and both can reach digest convergence.
        sync_a
            .write()
            .await
            .put(
                "a-base".to_string(),
                b"a".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed a");
        sync_b
            .write()
            .await
            .put(
                "b-base".to_string(),
                b"b".to_vec(),
                "text/plain".to_string(),
                peer(2),
            )
            .expect("seed b");
        sync_a.start().await.expect("start a");
        sync_b.start().await.expect("start b");
        tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                let (digest_a, digest_b) = (
                    sync_a.read().await.served_digest(),
                    sync_b.read().await.served_digest(),
                );
                if digest_a == digest_b {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("both sealed replicas must converge to one digest");
        // Let both requesters pass their organic convergence checks, so the
        // dropped delta lands strictly after convergence, never during a
        // bootstrap tail.
        tokio::time::sleep(Duration::from_secs(120)).await;
        let b_requests_before = sync_b.state_sync_snapshot().requests_sent;
        let a_received_before = sync_a.state_sync_snapshot().requests_received;
        // The lost live update: A merges "dropped" locally and its delta
        // publication never reaches the topic.
        sync_a
            .write()
            .await
            .put(
                "dropped".to_string(),
                b"lost".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("dropped put");
        tokio::time::timeout(Duration::from_secs(300), async {
            loop {
                if sync_b.read().await.get("dropped").is_some() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the digest beacon must repair the dropped live delta");
        assert!(
            sync_b.state_sync_snapshot().digest_beacons_sent >= 1,
            "both replicas parked and declared their digests"
        );
        assert!(
            sync_b.state_sync_snapshot().digest_beacon_divergences >= 1,
            "B observed A's divergent beacon"
        );
        assert!(
            sync_b.state_sync_snapshot().requests_sent > b_requests_before,
            "the repair must re-request state, not merge a stray delivery"
        );
        assert!(
            sync_a.state_sync_snapshot().requests_received > a_received_before,
            "A must have answered the repair request"
        );
        assert!(
            sync_b.read().await.get("a-base").is_some(),
            "the repair keeps the merged history"
        );
    }

    /// Two converged sealed replicas, both seeded, both parked.
    async fn converged_sealed_pair(topic: &str, id_byte: u8) -> (KvStoreSync, KvStoreSync) {
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let kp_a = AgentKeypair::generate().expect("kp");
        let kp_b = AgentKeypair::generate().expect("kp");
        let (a, b) = (kp_a.agent_id(), kp_b.agent_id());
        let (_info, mut ctxs, group_id) = encrypted_group(&[a, b]);
        let ctx_b = ctxs.pop().expect("ctx b");
        let ctx_a = ctxs.pop().expect("ctx a");
        let sync_a = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            id_byte,
            a,
            a,
            &kp_a,
            ctx_a,
            group_id.clone(),
            peer(1),
        )
        .await;
        let sync_b = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            id_byte,
            a,
            b,
            &kp_b,
            ctx_b,
            group_id,
            peer(2),
        )
        .await;
        for (sync, key, who) in [(&sync_a, "a-base", peer(1)), (&sync_b, "b-base", peer(2))] {
            sync.write()
                .await
                .put(
                    key.to_string(),
                    b"seed".to_vec(),
                    "text/plain".to_string(),
                    who,
                )
                .expect("seed");
        }
        sync_a.start().await.expect("start a");
        sync_b.start().await.expect("start b");
        tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                let (digest_a, digest_b) = (
                    sync_a.read().await.served_digest(),
                    sync_b.read().await.served_digest(),
                );
                if digest_a == digest_b {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("both sealed replicas must converge to one digest");
        // Past both requesters' organic convergence checks: parked.
        tokio::time::sleep(Duration::from_secs(120)).await;
        (sync_a, sync_b)
    }

    /// #2522: an idle sealed store must not cost one sealed beacon per
    /// replica every 30 s for ever. With an unchanged digest each replica
    /// backs off 30 s -> 60 s -> 120 s, so an idle hour costs at most
    /// 3600 / 120 beacons (plus the tick slack), not 3600 / 30.
    #[tokio::test(start_paused = true)]
    async fn issue2522_idle_sealed_replicas_back_off_their_digest_beacons() {
        let (sync_a, sync_b) = converged_sealed_pair("store/2522-idle", 31).await;
        // Let the schedule reach its ceiling before measuring.
        tokio::time::sleep(Duration::from_secs(600)).await;
        let before = (
            sync_a.state_sync_snapshot().digest_beacons_sent,
            sync_b.state_sync_snapshot().digest_beacons_sent,
        );
        tokio::time::sleep(Duration::from_secs(3600)).await;
        for (name, sync, before) in [("a", &sync_a, before.0), ("b", &sync_b, before.1)] {
            let sent = sync.state_sync_snapshot().digest_beacons_sent - before;
            assert!(
                sent >= 20,
                "replica {name} keeps declaring its digest while idle (sent {sent} in 1 h)"
            );
            assert!(
                sent <= 32,
                "replica {name} sent {sent} beacons in an idle hour; the 120 s \
                 ceiling allows about 30, the fixed 30 s cadence sends about 120"
            );
        }
        assert_eq!(
            sync_a.read().await.served_digest(),
            sync_b.read().await.served_digest(),
            "the idle store stays converged"
        );
    }

    /// #2522: the back-off must not slow a repair. After a long idle spell
    /// (both replicas at the 120 s ceiling) A takes a write whose delta is
    /// lost. A's digest moved, so its next beacon is due at once — it was
    /// last sent more than 30 s ago — and B repairs from it well inside the
    /// 30 s the fixed cadence guaranteed, plus the request round trip.
    #[tokio::test(start_paused = true)]
    async fn issue2522_backed_off_sealed_replica_still_repairs_a_lost_delta_promptly() {
        let (sync_a, sync_b) = converged_sealed_pair("store/2522-repair", 32).await;
        tokio::time::sleep(Duration::from_secs(900)).await;
        // Land the write just after one of A's ceiling-cadence beacons, the
        // worst case for a schedule that did not reset on a digest change.
        let sent = sync_a.state_sync_snapshot().digest_beacons_sent;
        tokio::time::timeout(Duration::from_secs(130), async {
            while sync_a.state_sync_snapshot().digest_beacons_sent == sent {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("A beacons at its ceiling cadence");
        tokio::time::sleep(Duration::from_secs(31)).await;
        sync_a
            .write()
            .await
            .put(
                "dropped".to_string(),
                b"lost".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("dropped put");
        let wrote_at = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(300), async {
            loop {
                if sync_b.read().await.get("dropped").is_some() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the digest beacon must repair the dropped live delta");
        let took = wrote_at.elapsed();
        assert!(
            took <= Duration::from_secs(60),
            "repair took {took:?}; a changed digest must not wait out the idle back-off"
        );
    }

    /// #1117 in an `AdminOnly` group with ONE writer: the writer's only
    /// peer is a reader, which can never publish writer-tier
    /// `StateServedV2` evidence — so the writer never converges and never
    /// parks (its infinite capped tail is pre-existing behaviour for this
    /// topology). It still must DECLARE its digest, arming from the
    /// persistent tail as a non-empty lone holder, or a dropped live
    /// delta to the parked reader would be unrepaired forever — and a
    /// restarted writer holding a missed update would deadlock recovery
    /// the same way.
    #[tokio::test(start_paused = true)]
    async fn sole_admin_writer_declares_from_the_tail_and_repairs_its_reader() {
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let kp_a = AgentKeypair::generate().expect("kp");
        let kp_b = AgentKeypair::generate().expect("kp");
        let (a, b) = (kp_a.agent_id(), kp_b.agent_id());
        let (mut info, mut ctxs, group_id) = encrypted_group(&[a, b]);
        info.policy.write_access = crate::groups::GroupWriteAccess::AdminOnly;
        for context in &ctxs {
            context.update_from_group(&info);
        }
        let ctx_b = ctxs.pop().expect("ctx b");
        let ctx_a = ctxs.pop().expect("ctx a");
        let topic = "store/1117-beacon-adminonly";
        let sync_a = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            8,
            a,
            a,
            &kp_a,
            ctx_a,
            group_id.clone(),
            peer(1),
        )
        .await;
        let sync_b = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            8,
            a,
            b,
            &kp_b,
            ctx_b,
            group_id,
            peer(2),
        )
        .await;
        // Only the writer (and owner) holds state; the reader starts empty.
        sync_a
            .write()
            .await
            .put(
                "a-base".to_string(),
                b"a".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed a");
        sync_a.start().await.expect("start a");
        sync_b.start().await.expect("start b");
        tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                let (digest_a, digest_b) = (
                    sync_a.read().await.served_digest(),
                    sync_b.read().await.served_digest(),
                );
                if digest_a == digest_b {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the reader must converge to the writer's digest");
        // The writer can never converge here; it must still arm its
        // digest declaration from the persistent tail.
        tokio::time::timeout(Duration::from_secs(600), async {
            loop {
                if sync_a.state_sync_snapshot().digest_beacons_sent >= 1 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the lone writer must declare its digest from the tail");
        let b_requests_before = sync_b.state_sync_snapshot().requests_sent;
        // A lost live update from the sole writer to its reader.
        sync_a
            .write()
            .await
            .put(
                "dropped".to_string(),
                b"lost".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("dropped put");
        tokio::time::timeout(Duration::from_secs(300), async {
            loop {
                if sync_b.read().await.get("dropped").is_some() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the beacon must repair the reader after the writer beacons");
        assert!(
            sync_b.state_sync_snapshot().requests_sent > b_requests_before,
            "the reader re-requested state rather than merging a stray delivery"
        );
    }

    /// #976 r4 (T1c): the ONLY publish path (put_with_delta →
    /// publish_delta) never puts unsealed delta bytes on an encrypted
    /// store's topic. A RAW subscription — no member context, exactly
    /// what a rogue peer on the mesh would see — receives the wire
    /// bytes; they must decode as an `EncryptedKvStoreRecordV1` and
    /// must not contain the plaintext key or value anywhere.
    #[tokio::test]
    async fn encrypted_put_publishes_no_unsealed_bytes_on_the_topic() {
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let kp_a = AgentKeypair::generate().expect("kp");
        let kp_b = AgentKeypair::generate().expect("kp");
        let (a, b) = (kp_a.agent_id(), kp_b.agent_id());
        let (_info, mut ctxs, group_id) = encrypted_group(&[a, b]);
        let ctx_b = ctxs.pop().expect("ctx b");
        let ctx_a = ctxs.pop().expect("ctx a");
        let topic = "store/enc-976-t1c";
        let sync_a = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            1,
            a,
            a,
            &kp_a,
            ctx_a,
            group_id,
            peer(1),
        )
        .await;
        sync_a.start().await.expect("start a");
        // A raw eavesdropper subscription (no secure context of any kind).
        let mut raw = pubsub.subscribe(topic.to_string()).await;
        let _ = ctx_b; // member b is irrelevant to the eavesdrop assertion
        let marker = b"976-plaintext-marker-hush";
        let delta = {
            let mut s = sync_a.write().await;
            s.put(
                "secret-key".to_string(),
                marker.to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
            let entry = s.get("secret-key").cloned().expect("entry");
            KvStoreDelta::for_put(
                "secret-key".to_string(),
                entry,
                (peer(1), s.next_seq().expect("sequence")),
                s.current_version(),
            )
        };
        sync_a.publish_delta(peer(1), delta).await.expect("publish");

        let msg = tokio::time::timeout(Duration::from_secs(5), raw.recv())
            .await
            .expect("the raw subscriber sees the publication")
            .expect("subscription alive");
        assert_eq!(msg.topic, topic);
        let wire = &msg.payload[..];
        // (1) Not plaintext: neither the value marker nor the key name
        // appears anywhere in the published bytes.
        assert!(
            !wire.windows(marker.len()).any(|w| w == marker),
            "the plaintext VALUE must not appear on the topic"
        );
        assert!(
            !wire.windows("secret-key".len()).any(|w| w == b"secret-key"),
            "the plaintext KEY must not appear on the topic"
        );
        // (2) It IS the sealed envelope (a failed publish alone would
        // also satisfy (1)).
        let (_, record) = decode_delta::<EncryptedKvStoreRecordV1>(wire).expect("sealed envelope");
        assert!(
            !record.ciphertext.windows(marker.len()).any(|w| w == marker),
            "the AEAD ciphertext is not the plaintext (defense in depth)"
        );
        assert!(!record.ciphertext.is_empty());
    }

    #[tokio::test]
    async fn rejected_owner_announce_does_not_wait_behind_a_receive_section() {
        // WHY (#757 r3, Codex P2): the responder serves state requests from
        // the same loop that handles owner announces. If an announce that
        // will be REJECTED first queued for the lifecycle lock, any peer
        // could stall this replica's state serving for as long as the
        // listener's merge + snapshot write takes (here: parked forever).
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let sender = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        // Anchored owner is NOT the pub/sub signer, so the signer's control
        // messages are a remote peer's, not our own echo.
        let mut store = KvStore::new(
            store_id(1),
            "Test".to_string(),
            agent(1),
            AccessPolicy::Allowlisted,
        )
        .expect("kv store");
        store.allow_writer(sender, &agent(1)).expect("allow signer");
        let sync = KvStoreSync::new(
            store,
            Arc::clone(&pubsub),
            "store/757-announce".to_string(),
            peer(1),
            Some(agent(1)),
        )
        .expect("kv sync");
        let dir = tempfile::tempdir().expect("tempdir");
        sync.set_persist_path(dir.path().join("store.bin"));
        sync.persist().await.expect("baseline snapshot");
        let mut side = pubsub.subscribe(sync.state_sync_topic()).await;
        let loops = start_joinable(&sync).await;

        let served = sync
            .with_persist_gate_held_for_test(async {
                let entry = KvEntry::new(
                    "late-key".to_string(),
                    b"late".to_vec(),
                    "text/plain".to_string(),
                );
                let mut delta = KvStoreDelta::new(1);
                delta
                    .added
                    .insert("late-key".to_string(), (entry, (peer(2), 1)));
                sync.publish_delta(peer(2), delta).await.expect("publish");
                // Barrier: merged, so the listener now sits in its receive
                // section with the snapshot write parked on the gate.
                tokio::time::timeout(Duration::from_secs(10), async {
                    while sync.read().await.get("late-key").is_none() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("listener must merge the delta");

                // Rejected: the verified sender is not the claimed owner.
                let announce = KvSyncMessage::OwnerAnnounce {
                    owner: agent(9),
                    policy: AccessPolicy::Signed,
                    policy_version: 7,
                };
                for message in [announce, KvSyncMessage::StateRequest { requester: peer(3) }] {
                    pubsub
                        .publish(
                            sync.state_sync_topic(),
                            bytes::Bytes::from(bincode::serialize(&message).expect("control")),
                        )
                        .await
                        .expect("publish control");
                }
                // Safety net, not a sleep oracle: success is the served
                // marker arriving; the bound only turns a stall into a FAIL.
                tokio::time::timeout(Duration::from_secs(10), async {
                    while let Some(msg) = side.recv().await {
                        if matches!(
                            bincode::deserialize::<KvSyncMessage>(&msg.payload),
                            Ok(KvSyncMessage::StateServed { .. }
                                | KvSyncMessage::StateServedV2 { .. })
                        ) {
                            return true;
                        }
                    }
                    false
                })
                .await
            })
            .await;
        assert_eq!(
            served,
            Ok(true),
            "state request stalled behind a rejected owner announce"
        );
        assert_eq!(sync.read().await.owner(), Some(&agent(1)));
        sync.cancel_sync_and_drain().await;
        join_loops(loops).await;
    }

    /// Delegating protector whose `merge_main_record` parks on a gate AFTER
    /// `open_record` has already advanced the real receive ratchet (#757).
    struct GatedTreeKemProtector {
        inner: Arc<TestTreeKemProtector>,
        gate: tokio::sync::Semaphore,
        entered: std::sync::atomic::AtomicUsize,
        settled: std::sync::atomic::AtomicUsize,
    }

    #[test]
    fn legacy_treekem_protector_inherits_outcome_method() {
        // GatedTreeKemProtector implements the original Result<()> method
        // only; downstream implementations must compile unchanged.
        fn assert_legacy_impl<T: crate::kv::TreeKemKvProtector>() {}
        assert_legacy_impl::<GatedTreeKemProtector>();
        let _ = <GatedTreeKemProtector as crate::kv::TreeKemKvProtector>::merge_main_record_with_outcome;
    }

    #[async_trait::async_trait]
    impl crate::kv::TreeKemKvProtector for GatedTreeKemProtector {
        fn group_id(&self) -> Vec<u8> {
            self.inner.group_id()
        }

        async fn seal_record(
            &self,
            signing: &AuthorSigning,
            kind: KvMutationKind,
            store_id: &KvStoreId,
            payload: &[u8],
            reader_only: bool,
        ) -> Result<TreeKemKvStoreRecordV1> {
            self.inner
                .seal_record(signing, kind, store_id, payload, reader_only)
                .await
        }

        async fn open_record(
            &self,
            store_id: &KvStoreId,
            record: &TreeKemKvStoreRecordV1,
        ) -> Result<crate::kv::treekem::OpenedTreeKemKvRecord> {
            self.inner.open_record(store_id, record).await
        }

        async fn is_authorized_reader(&self, agent: &AgentId) -> bool {
            self.inner.is_authorized_reader(agent).await
        }

        async fn is_authorized_writer(&self, agent: &AgentId) -> bool {
            self.inner.is_authorized_writer(agent).await
        }

        async fn merge_main_record(
            &self,
            opened: crate::kv::treekem::OpenedTreeKemKvRecord,
            sender_peer: PeerId,
            local_peer: PeerId,
            store: &Arc<RwLock<KvStore>>,
            retained_image: Option<Vec<u8>>,
        ) -> Result<()> {
            use std::sync::atomic::Ordering::SeqCst;
            self.entered.fetch_add(1, SeqCst);
            self.gate
                .acquire()
                .await
                .map_err(|e| KvError::Gossip(format!("test gate closed: {e}")))?
                .forget();
            let merged = self
                .inner
                .merge_main_record(opened, sender_peer, local_peer, store, retained_image)
                .await;
            self.settled.fetch_add(1, SeqCst);
            merged
        }

        fn invalidate(&self) {
            self.inner.invalidate();
        }
    }

    #[tokio::test]
    async fn draining_retire_lets_an_opened_treekem_record_settle() {
        // WHY (#757 r2, Codex P2): `open_record` advances the shared TreeKEM
        // receive ratchet. A retire that cancelled the receive future after
        // that point (r1's `unless_cancelled`) stranded the ratchet ahead of
        // the store and its snapshot. A record that has been opened must run
        // through merge AND persist, and a draining retire must wait for it.
        use std::sync::atomic::Ordering::SeqCst;
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let owner_kp = AgentKeypair::generate().expect("owner kp");
        let reader_kp = AgentKeypair::generate().expect("reader kp");
        let owner = owner_kp.agent_id();
        let reader = reader_kp.agent_id();
        let (_info, mut contexts, group_id) = encrypted_group(&[owner, reader]);
        let reader_ctx = contexts.pop().expect("reader context");
        let owner_ctx = contexts.pop().expect("owner context");
        let mut owner_group =
            crate::mls::TreeKemMlsGroup::create(group_id.clone(), owner, &[1; 32])
                .expect("owner group");
        let prepared =
            crate::mls::TreeKemMlsGroup::prepare_member(reader, &[2; 32]).expect("reader kp");
        let add = owner_group
            .add_member(reader, prepared.key_package_bytes())
            .expect("add reader");
        let reader_group = crate::mls::TreeKemMlsGroup::join_from_welcome(prepared, &add.welcome)
            .expect("reader join");
        let members = std::collections::HashSet::from([owner, reader]);
        let authorization = *blake3::hash(b"757 roster").as_bytes();
        let owner_protector = Arc::new(TestTreeKemProtector {
            group_id: group_id.clone(),
            group: tokio::sync::Mutex::new(owner_group),
            readers: members.clone(),
            writers: std::sync::Mutex::new(members.clone()),
            authorization,
        });
        let gated = Arc::new(GatedTreeKemProtector {
            inner: Arc::new(TestTreeKemProtector {
                group_id: group_id.clone(),
                group: tokio::sync::Mutex::new(reader_group),
                readers: members.clone(),
                writers: std::sync::Mutex::new(members),
                authorization,
            }),
            gate: tokio::sync::Semaphore::new(0),
            entered: std::sync::atomic::AtomicUsize::new(0),
            settled: std::sync::atomic::AtomicUsize::new(0),
        });
        let source = KvStore::new_treekem_encrypted(
            store_id(57),
            "Home".to_string(),
            owner,
            group_id,
            owner_ctx,
        )
        .expect("owner store");
        let mut target = source.clone();
        target
            .set_secure_context(reader_ctx)
            .expect("reader context");

        let topic = "store/757-treekem";
        let mut owner_sync = KvStoreSync::new(
            source,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(owner),
        )
        .expect("owner sync");
        owner_sync.set_treekem_context(owner_protector);
        owner_sync
            .set_author_signing(AuthorSigning::from_keypair(&owner_kp).expect("owner signing"));
        let mut reader_sync = KvStoreSync::new(
            target,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(reader),
        )
        .expect("reader sync");
        reader_sync.set_treekem_context(gated.clone());
        reader_sync
            .set_author_signing(AuthorSigning::from_keypair(&reader_kp).expect("reader signing"));
        let dir = tempfile::tempdir().expect("tempdir");
        let snapshot = dir.path().join("store.bin");
        reader_sync.set_persist_path(snapshot.clone());
        reader_sync.persist().await.expect("baseline snapshot");
        let before = std::fs::read(&snapshot).expect("baseline bytes");
        let loops = start_joinable(&reader_sync).await;

        let delta = {
            let mut s = owner_sync.write().await;
            s.put(
                "sealed-key".to_string(),
                b"hush".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
            let entry = s.get("sealed-key").cloned().expect("entry");
            KvStoreDelta::for_put(
                "sealed-key".to_string(),
                entry,
                (peer(1), s.next_seq().expect("sequence")),
                s.current_version(),
            )
        };
        owner_sync
            .publish_delta(peer(1), delta)
            .await
            .expect("publish");
        // Barrier: the record is OPENED (ratchet advanced) and its merge is
        // parked on the gate, inside the listener's section.
        tokio::time::timeout(Duration::from_secs(10), async {
            while gated.entered.load(SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reader must open the sealed record");

        let mut drain = Box::pin(reader_sync.cancel_sync_and_drain());
        for _ in 0..64 {
            assert!(
                futures::poll!(drain.as_mut()).is_pending(),
                "retire completed with an opened TreeKEM record unsettled"
            );
            tokio::task::yield_now().await;
        }
        assert_eq!(gated.settled.load(SeqCst), 0);
        gated.gate.add_permits(1);
        tokio::time::timeout(Duration::from_secs(10), drain)
            .await
            .expect("drain must complete once the record settles");
        assert_eq!(
            (gated.entered.load(SeqCst), gated.settled.load(SeqCst)),
            (1, 1),
            "an opened record was abandoned mid-flight"
        );
        assert!(reader_sync.read().await.get("sealed-key").is_some());
        assert_ne!(
            std::fs::read(&snapshot).expect("snapshot bytes"),
            before,
            "ratchet and store advanced but the snapshot did not"
        );
        join_loops(loops).await;
    }

    #[tokio::test]
    async fn treekem_responder_pages_large_history_and_receiver_reassembles_out_of_order() {
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let owner_kp = AgentKeypair::generate().expect("owner kp");
        let writer_kp = AgentKeypair::generate().expect("writer kp");
        let reader_kp = AgentKeypair::generate().expect("reader kp");
        let owner = owner_kp.agent_id();
        let writer = writer_kp.agent_id();
        let reader = reader_kp.agent_id();
        let (group_info, mut contexts, group_id) = encrypted_group(&[owner, writer, reader]);
        let reader_ctx = contexts.pop().expect("reader context");
        let writer_ctx = contexts.pop().expect("writer context");
        let _owner_ctx = contexts.pop().expect("owner context");

        let mut owner_group =
            crate::mls::TreeKemMlsGroup::create(group_id.clone(), owner, &[1; 32])
                .expect("owner group");
        let writer_prepared =
            crate::mls::TreeKemMlsGroup::prepare_member(writer, &[2; 32]).expect("writer kp");
        let writer_add = owner_group
            .add_member(writer, writer_prepared.key_package_bytes())
            .expect("add writer");
        let mut writer_group =
            crate::mls::TreeKemMlsGroup::join_from_welcome(writer_prepared, &writer_add.welcome)
                .expect("writer join");
        let reader_prepared =
            crate::mls::TreeKemMlsGroup::prepare_member(reader, &[3; 32]).expect("reader kp");
        let reader_add = owner_group
            .add_member(reader, reader_prepared.key_package_bytes())
            .expect("add reader");
        writer_group
            .process_commit(&reader_add.commit)
            .expect("writer advances");
        let reader_group =
            crate::mls::TreeKemMlsGroup::join_from_welcome(reader_prepared, &reader_add.welcome)
                .expect("reader join");
        drop(owner_group); // the canonical owner is offline while the writer serves.

        let readers = std::collections::HashSet::from([owner, writer, reader]);
        let writers = std::collections::HashSet::from([owner, writer]);
        let authorization = *blake3::hash(b"current roster and AdminOnly policy").as_bytes();
        let writer_protector = Arc::new(TestTreeKemProtector {
            group_id: group_id.clone(),
            group: tokio::sync::Mutex::new(writer_group),
            readers: readers.clone(),
            writers: std::sync::Mutex::new(writers.clone()),
            authorization,
        });
        let reader_protector = Arc::new(TestTreeKemProtector {
            group_id: group_id.clone(),
            group: tokio::sync::Mutex::new(reader_group),
            readers,
            writers: std::sync::Mutex::new(writers),
            authorization,
        });
        let id = store_id(44);
        let mut source = KvStore::new_treekem_encrypted(
            id,
            "Home".to_string(),
            owner,
            group_id.clone(),
            writer_ctx,
        )
        .expect("writer store");
        source
            .put(
                "removed".to_string(),
                b"old".to_vec(),
                "text/plain".to_string(),
                peer(2),
            )
            .expect("seed removal");
        for index in 0..17 {
            source
                .put(
                    format!("large-{index}"),
                    vec![index as u8; crate::kv::entry::MAX_INLINE_SIZE],
                    "application/octet-stream".to_string(),
                    peer(2),
                )
                .expect("large entry");
        }
        let mut target = source.clone();
        target
            .set_secure_context(reader_ctx)
            .expect("reader context");
        source.remove("removed").expect("retained tombstone");
        target
            .put(
                "concurrent".to_string(),
                b"local".to_vec(),
                "text/plain".to_string(),
                peer(3),
            )
            .expect("concurrent target write");

        let topic = "store/treekem-paged-history";
        let mut main_probe = pubsub.subscribe(topic.to_string()).await;
        let mut writer_sync = KvStoreSync::new(
            source,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(writer),
        )
        .expect("writer sync");
        writer_sync.set_treekem_context(writer_protector.clone());
        writer_sync
            .set_author_signing(AuthorSigning::from_keypair(&writer_kp).expect("writer signing"));
        writer_sync.start().await.expect("start responder");
        let retained = {
            let store = writer_sync.read().await;
            serialize_retained_group_image(&store).expect("retained image")
        };
        let max_wire =
            crate::gossip::pubsub::max_signed_v3_payload_bytes(topic).expect("wire budget");
        let expected_frames =
            crate::kv::retained_paging::split_image(&retained, max_wire.saturating_sub(16 * 1024))
                .expect("paged frames")
                .len();
        assert!(
            expected_frames > 2,
            "history must span multiple data frames"
        );

        let request = KvSyncMessage::StateRequest { requester: peer(3) };
        let reader_signing =
            Arc::new(AuthorSigning::from_keypair(&reader_kp).expect("reader signing"));
        let reader_trait: SharedTreeKemKvProtector = reader_protector.clone();
        let request_bytes = KvStoreSync::seal_treekem_control(
            &reader_trait,
            &reader_signing,
            &id,
            peer(3),
            &request,
        )
        .await
        .expect("reader state request");
        pubsub
            .publish(
                format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}"),
                bytes::Bytes::from(request_bytes),
            )
            .await
            .expect("publish request");

        let mut wire_frames = Vec::with_capacity(expected_frames);
        for _ in 0..expected_frames {
            let message = tokio::time::timeout(Duration::from_secs(5), main_probe.recv())
                .await
                .expect("responder frame timeout")
                .expect("responder frame");
            assert!(message.payload.len() <= max_wire);
            wire_frames.push(message.payload);
        }
        assert_eq!(
            writer_sync.state_sync_snapshot().retained_pages_served,
            (expected_frames - 1) as u64,
            "the manifest is not a retained data page"
        );
        wire_frames.reverse();
        let target = Arc::new(RwLock::new(target));
        let pages = Arc::new(std::sync::Mutex::new(RetainedPagePool::default()));
        let applied_counters = StateSyncCounters::default();
        for payload in wire_frames {
            let _ = KvStoreSync::merge_treekem_record_counted(
                &reader_trait,
                &target,
                &id,
                peer(3),
                &payload,
                &pages,
                Some(&applied_counters),
            )
            .await;
        }
        assert_eq!(applied_counters.snapshot().incoming_record_merges, 1);
        let merged = target.read().await;
        assert!(merged.get("removed").is_none());
        assert_eq!(
            merged.get("concurrent").expect("concurrent").value,
            b"local"
        );
        assert_eq!(merged.last_history_endorser(), Some(&writer));
        drop(merged);

        // The adapter can accept an authenticated record whose KV delta is
        // rejected by the store. It must not inflate applied-merge metrics.
        let mut ambiguous = KvStoreDelta::new(99);
        let entry = KvEntry::new(
            "ambiguous".to_string(),
            b"value".to_vec(),
            "text/plain".to_string(),
        );
        ambiguous
            .added
            .insert("ambiguous".to_string(), (entry.clone(), (peer(2), 99)));
        ambiguous.updated.insert("ambiguous".to_string(), entry);
        let wire = writer_protector
            .seal_record(
                &AuthorSigning::from_keypair(&writer_kp).expect("writer signing"),
                KvMutationKind::Delta,
                &id,
                &bincode::serialize(&ambiguous).expect("ambiguous delta"),
                false,
            )
            .await
            .expect("authenticated ambiguous delta");
        let wire = encode_delta(peer(2), &wire).expect("wire record");
        let counters = StateSyncCounters::default();
        let before = target.read().await.current_version();
        assert!(
            KvStoreSync::merge_treekem_record_counted(
                &reader_trait,
                &target,
                &id,
                peer(3),
                &wire,
                &pages,
                Some(&counters),
            )
            .await,
            "authenticated but rejected delta keeps the existing persistence decision"
        );
        assert_eq!(target.read().await.current_version(), before);
        assert_eq!(counters.snapshot().incoming_record_merges, 0);

        reader_protector
            .writers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&writer);
        let hostile = writer_protector
            .seal_record(
                &AuthorSigning::from_keypair(&writer_kp).expect("writer signing"),
                KvMutationKind::Delta,
                &id,
                &bincode::serialize(&KvStoreDelta::new(99)).expect("delta"),
                false,
            )
            .await
            .expect("stale writer record");
        let hostile = encode_delta(peer(2), &hostile).expect("wire record");
        assert!(
            !KvStoreSync::merge_treekem_record(
                &reader_trait,
                &target,
                &id,
                peer(3),
                &hostile,
                &pages,
            )
            .await
        );
        let _ = group_info;
    }

    #[tokio::test]
    async fn treekem_retained_publisher_retries_partial_frames_and_receiver_reassembles() {
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let owner_kp = AgentKeypair::generate().expect("owner kp");
        let writer_kp = AgentKeypair::generate().expect("writer kp");
        let reader_kp = AgentKeypair::generate().expect("reader kp");
        let owner = owner_kp.agent_id();
        let writer = writer_kp.agent_id();
        let reader = reader_kp.agent_id();
        let (group_info, mut contexts, group_id) = encrypted_group(&[owner, writer, reader]);
        let reader_ctx = contexts.pop().expect("reader context");
        let writer_ctx = contexts.pop().expect("writer context");
        let _owner_ctx = contexts.pop().expect("owner context");

        let mut owner_group =
            crate::mls::TreeKemMlsGroup::create(group_id.clone(), owner, &[1; 32])
                .expect("owner group");
        let writer_prepared =
            crate::mls::TreeKemMlsGroup::prepare_member(writer, &[2; 32]).expect("writer kp");
        let writer_add = owner_group
            .add_member(writer, writer_prepared.key_package_bytes())
            .expect("add writer");
        let mut writer_group =
            crate::mls::TreeKemMlsGroup::join_from_welcome(writer_prepared, &writer_add.welcome)
                .expect("writer join");
        let reader_prepared =
            crate::mls::TreeKemMlsGroup::prepare_member(reader, &[3; 32]).expect("reader kp");
        let reader_add = owner_group
            .add_member(reader, reader_prepared.key_package_bytes())
            .expect("add reader");
        writer_group
            .process_commit(&reader_add.commit)
            .expect("writer advances");
        let reader_group =
            crate::mls::TreeKemMlsGroup::join_from_welcome(reader_prepared, &reader_add.welcome)
                .expect("reader join");
        drop(owner_group); // the canonical owner is offline while the writer serves.

        let readers = std::collections::HashSet::from([owner, writer, reader]);
        let writers = std::collections::HashSet::from([owner, writer]);
        let authorization = *blake3::hash(b"current roster and AdminOnly policy").as_bytes();
        let writer_protector = Arc::new(TestTreeKemProtector {
            group_id: group_id.clone(),
            group: tokio::sync::Mutex::new(writer_group),
            readers: readers.clone(),
            writers: std::sync::Mutex::new(writers.clone()),
            authorization,
        });
        let reader_protector = Arc::new(TestTreeKemProtector {
            group_id: group_id.clone(),
            group: tokio::sync::Mutex::new(reader_group),
            readers,
            writers: std::sync::Mutex::new(writers),
            authorization,
        });
        let id = store_id(44);
        let mut source = KvStore::new_treekem_encrypted(
            id,
            "Home".to_string(),
            owner,
            group_id.clone(),
            writer_ctx,
        )
        .expect("writer store");
        source
            .put(
                "removed".to_string(),
                b"old".to_vec(),
                "text/plain".to_string(),
                peer(2),
            )
            .expect("seed removal");
        for index in 0..17 {
            source
                .put(
                    format!("large-{index}"),
                    vec![index as u8; crate::kv::entry::MAX_INLINE_SIZE],
                    "application/octet-stream".to_string(),
                    peer(2),
                )
                .expect("large entry");
        }
        let mut target = source.clone();
        target
            .set_secure_context(reader_ctx)
            .expect("reader context");
        source.remove("removed").expect("retained tombstone");
        target
            .put(
                "concurrent".to_string(),
                b"local".to_vec(),
                "text/plain".to_string(),
                peer(3),
            )
            .expect("concurrent target write");

        let topic = "store/treekem-paged-history";
        let mut main_probe = pubsub.subscribe(topic.to_string()).await;
        let mut writer_sync = KvStoreSync::new(
            source,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(writer),
        )
        .expect("writer sync");
        writer_sync.set_treekem_context(writer_protector.clone());
        writer_sync
            .set_author_signing(AuthorSigning::from_keypair(&writer_kp).expect("writer signing"));
        writer_sync.start().await.expect("start responder");
        let retained = {
            let store = writer_sync.read().await;
            serialize_retained_group_image(&store).expect("retained image")
        };
        let max_wire =
            crate::gossip::pubsub::max_signed_v3_payload_bytes(topic).expect("wire budget");
        let expected_frames =
            crate::kv::retained_paging::split_image(&retained, max_wire.saturating_sub(16 * 1024))
                .expect("paged frames")
                .len();
        assert!(
            expected_frames > 2,
            "history must span multiple data frames"
        );

        let reader_trait: SharedTreeKemKvProtector = reader_protector.clone();
        writer_sync.fail_retained_publish_after_for_test(1);
        assert!(
            writer_sync.publish_retained_group_history().await.is_err(),
            "injected failure must stop after one actually accepted frame"
        );
        assert_eq!(writer_sync.retained_publish_accepted_for_test(), 1);
        let partial = tokio::time::timeout(Duration::from_secs(5), main_probe.recv())
            .await
            .expect("partial frame timeout")
            .expect("partial frame");
        assert!(partial.payload.len() <= max_wire);
        let target = Arc::new(RwLock::new(target));
        let pages = Arc::new(std::sync::Mutex::new(RetainedPagePool::default()));
        assert!(
            !KvStoreSync::merge_treekem_record(
                &reader_trait,
                &target,
                &id,
                peer(3),
                &partial.payload,
                &pages,
            )
            .await,
            "one accepted frame cannot partially mutate the receiver"
        );

        writer_sync.clear_retained_publish_failure_for_test();
        writer_sync
            .publish_retained_group_history()
            .await
            .expect("retry complete retained publication");
        assert_eq!(
            writer_sync.retained_publish_accepted_for_test(),
            expected_frames
        );

        let mut wire_frames = Vec::with_capacity(expected_frames);
        for _ in 0..expected_frames {
            let message = tokio::time::timeout(Duration::from_secs(5), main_probe.recv())
                .await
                .expect("responder frame timeout")
                .expect("responder frame");
            assert!(message.payload.len() <= max_wire);
            wire_frames.push(message.payload);
        }
        wire_frames.reverse();
        for payload in wire_frames {
            let _ = KvStoreSync::merge_treekem_record(
                &reader_trait,
                &target,
                &id,
                peer(3),
                &payload,
                &pages,
            )
            .await;
        }
        let merged = target.read().await;
        assert!(merged.get("removed").is_none());
        assert_eq!(
            merged.get("concurrent").expect("concurrent").value,
            b"local"
        );
        assert_eq!(merged.last_history_endorser(), Some(&writer));
        drop(merged);

        reader_protector
            .writers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&writer);
        let hostile = writer_protector
            .seal_record(
                &AuthorSigning::from_keypair(&writer_kp).expect("writer signing"),
                KvMutationKind::Delta,
                &id,
                &bincode::serialize(&KvStoreDelta::new(99)).expect("delta"),
                false,
            )
            .await
            .expect("stale writer record");
        let hostile = encode_delta(peer(2), &hostile).expect("wire record");
        assert!(
            !KvStoreSync::merge_treekem_record(
                &reader_trait,
                &target,
                &id,
                peer(3),
                &hostile,
                &pages,
            )
            .await
        );
        let _ = group_info;
    }

    #[tokio::test]
    async fn encrypted_store_rejects_nonmember_author() {
        // WHY (#341 Phase B): AEAD alone proves only "a key holder sealed
        // this". A peer holding the group secret but NOT in the roster (the
        // removed-before-rekey case) must fail the membership gate at every
        // receiver — even though its record decrypts and its signature is
        // valid.
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let kp_a = AgentKeypair::generate().expect("kp");
        let kp_b = AgentKeypair::generate().expect("kp");
        let kp_c = AgentKeypair::generate().expect("kp"); // holds a context, NOT a member
        let (a, b, c) = (kp_a.agent_id(), kp_b.agent_id(), kp_c.agent_id());
        let (_info, mut ctxs, group_id) = encrypted_group(&[a, b]);
        let ctx_c = ctxs.pop().expect("ctx outsider");
        let ctx_b = ctxs.pop().expect("ctx b");
        let hostile_ctx = Arc::clone(&ctx_c);

        let topic = "store/enc-nonmember";
        let sync_c = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            1,
            a,
            c,
            &kp_c,
            ctx_c,
            group_id.clone(),
            peer(3),
        )
        .await;
        let sync_b = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            1,
            a,
            b,
            &kp_b,
            ctx_b,
            group_id,
            peer(2),
        )
        .await;
        sync_b.start().await.expect("start b");
        sync_c.start().await.expect("start c");
        encrypted_listener_barrier(&sync_b, "nonmember-ready", 1001).await;

        let delta = {
            let mut s = sync_c.write().await;
            s.put(
                "intruder-key".to_string(),
                b"x".to_vec(),
                "text/plain".to_string(),
                peer(3),
            )
            .expect("put");
            let entry = s.get("intruder-key").cloned().expect("entry");
            KvStoreDelta::for_put(
                "intruder-key".to_string(),
                entry,
                (peer(3), s.next_seq().expect("sequence")),
                s.current_version(),
            )
        };
        // Deliberately bypass the public publisher: it must reject a
        // non-member before encoding.  The receiver control still needs an
        // authenticated hostile envelope, so construct it through the
        // low-level sealer using the retained group key and publish the
        // resulting bytes directly.
        let hostile_signing = AuthorSigning::from_keypair(&kp_c).expect("hostile signing");
        let hostile_record = seal_mutation(
            hostile_ctx.as_ref(),
            &hostile_signing,
            KvMutationKind::Delta,
            &store_id(1),
            &bincode::serialize(&delta).expect("delta bytes"),
        )
        .expect("low-level hostile envelope");
        let hostile_bytes = encode_delta(peer(3), &hostile_record).expect("hostile envelope");
        pubsub
            .publish(topic.to_string(), bytes::Bytes::from(hostile_bytes))
            .await
            .expect("publish hostile envelope");

        // Sequential local publishes enter the same FIFO subscription. The
        // marker proves the earlier adversarial record reached the listener.
        encrypted_listener_barrier(&sync_b, "nonmember-processed", 1002).await;
        assert!(
            sync_b.read().await.get("intruder-key").is_none(),
            "non-member author's sealed record must never merge"
        );
    }

    #[tokio::test]
    async fn encrypted_store_rejects_plaintext_delta() {
        // WHY (#341 Phase B, hard requirement 1): a plaintext KvStoreDelta
        // injected onto an encrypted store's topic must not decode as a
        // sealed envelope and must never reach the merge.
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let kp_a = AgentKeypair::generate().expect("kp");
        let a = kp_a.agent_id();
        let (_info, ctxs, group_id) = encrypted_group(&[a]);
        let topic = "store/enc-plain";
        let sync_a = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            1,
            a,
            a,
            &kp_a,
            ctxs.into_iter().next().expect("ctx"),
            group_id,
            peer(1),
        )
        .await;
        sync_a.start().await.expect("start");
        encrypted_listener_barrier(&sync_a, "plaintext-ready", 1001).await;

        let mut delta = KvStoreDelta::new(1);
        delta.added.insert(
            "plaintext-key".to_string(),
            (
                KvEntry::new(
                    "plaintext-key".to_string(),
                    b"leak".to_vec(),
                    "text/plain".to_string(),
                ),
                (peer(9), 1),
            ),
        );
        let raw = encode_delta(peer(9), &delta).expect("encode plaintext delta");
        pubsub
            .publish(topic.to_string(), bytes::Bytes::from(raw))
            .await
            .expect("publish plaintext");

        // The post-publication barrier must merge before absence is checked;
        // a scheduler delay cannot masquerade as a plaintext ingestion failure.
        encrypted_listener_barrier(&sync_a, "plaintext-processed", 1002).await;
        assert!(
            sync_a.read().await.get("plaintext-key").is_none(),
            "plaintext delta must never apply to an encrypted store"
        );
    }

    #[tokio::test]
    async fn treekem_store_listener_dispatch_is_terminal() {
        let owner_kp = AgentKeypair::generate().expect("owner kp");
        let reader_kp = AgentKeypair::generate().expect("reader kp");
        let owner = owner_kp.agent_id();
        let reader = reader_kp.agent_id();
        let (_group_info, mut contexts, group_id) = encrypted_group(&[owner, reader]);
        let reader_ctx = contexts.pop().expect("reader context");

        let mut owner_group =
            crate::mls::TreeKemMlsGroup::create(group_id.clone(), owner, &[1; 32])
                .expect("owner group");
        let reader_prepared =
            crate::mls::TreeKemMlsGroup::prepare_member(reader, &[2; 32]).expect("reader kp");
        let reader_add = owner_group
            .add_member(reader, reader_prepared.key_package_bytes())
            .expect("add reader");
        let reader_group =
            crate::mls::TreeKemMlsGroup::join_from_welcome(reader_prepared, &reader_add.welcome)
                .expect("reader join");

        let members = HashSet::from([owner, reader]);
        let authorization = *blake3::hash(b"treekem-listener-dispatch-test").as_bytes();
        let owner_protector = Arc::new(TestTreeKemProtector {
            group_id: group_id.clone(),
            group: tokio::sync::Mutex::new(owner_group),
            readers: members.clone(),
            writers: std::sync::Mutex::new(members.clone()),
            authorization,
        });
        let reader_protector = Arc::new(TestTreeKemProtector {
            group_id: group_id.clone(),
            group: tokio::sync::Mutex::new(reader_group),
            readers: members.clone(),
            writers: std::sync::Mutex::new(members),
            authorization,
        });

        let id = store_id(77);
        let topic = "store/treekem-plain-dispatch";
        let store =
            KvStore::new_treekem_encrypted(id, "TreeKem".to_string(), owner, group_id, reader_ctx)
                .expect("treekem store");
        // Verify the publisher is authorized at the store layer so any
        // fallthrough to the plaintext merge path would accept the delta.
        assert!(store.is_authorized(&owner));

        // Sign pubsub deliveries as `owner` so the listener sees a verified,
        // authorized gossip sender on the unsealed KvStoreDelta frame.
        let node = make_node().await;
        let pubsub = Arc::new(
            PubSubManager::new(
                node,
                Arc::new(crate::gossip::SigningContext::from_keypair(&owner_kp)),
            )
            .expect("pubsub"),
        );
        let mut reader_sync = KvStoreSync::new(
            store,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(reader),
        )
        .expect("reader sync");
        reader_sync.set_treekem_context(reader_protector);
        reader_sync
            .set_author_signing(AuthorSigning::from_keypair(&reader_kp).expect("reader signing"));
        reader_sync.silence_bootstrap();
        reader_sync.start().await.expect("start reader sync");

        let plaintext_delta = KvStoreDelta::for_put(
            "plaintext-key".to_string(),
            KvEntry::new(
                "plaintext-key".to_string(),
                b"unsealed".to_vec(),
                "text/plain".to_string(),
            ),
            (peer(1), 1),
            1,
        );
        let raw_plaintext = encode_delta(peer(1), &plaintext_delta).expect("encode plaintext");
        pubsub
            .publish(topic.to_string(), bytes::Bytes::from(raw_plaintext))
            .await
            .expect("publish plaintext");

        tokio::time::timeout(
            Duration::from_secs(5),
            reader_sync.wait_receive_rejected_for_test(),
        )
        .await
        .expect("listener must reject plaintext delta");

        let sealed_delta = KvStoreDelta::for_put(
            "sealed-key".to_string(),
            KvEntry::new(
                "sealed-key".to_string(),
                b"sealed".to_vec(),
                "text/plain".to_string(),
            ),
            (peer(1), 2),
            2,
        );
        let sealed_record = owner_protector
            .seal_record(
                &AuthorSigning::from_keypair(&owner_kp).expect("owner signing"),
                KvMutationKind::Delta,
                &id,
                &bincode::serialize(&sealed_delta).expect("serialize sealed delta"),
                false,
            )
            .await
            .expect("seal TreeKEM record");
        let raw_sealed = encode_delta(peer(1), &sealed_record).expect("encode sealed record");
        pubsub
            .publish(topic.to_string(), bytes::Bytes::from(raw_sealed))
            .await
            .expect("publish sealed");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if reader_sync.read().await.get("sealed-key").is_some()
                && reader_sync.state_sync_snapshot().incoming_record_merges >= 1
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "sealed TreeKEM record must merge through the listener"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let guard = reader_sync.read().await;
        assert!(
            guard.get("plaintext-key").is_none(),
            "authorized plaintext delta must not merge into a TreeKemEncrypted store"
        );
        assert_eq!(
            guard.get("sealed-key").expect("sealed key").value,
            b"sealed"
        );
        drop(guard);
        assert_eq!(reader_sync.state_sync_snapshot().incoming_record_merges, 1);

        reader_sync.stop().await.expect("stop reader sync");
    }

    #[tokio::test]
    async fn unconfigured_encrypted_sync_never_publishes_plaintext() {
        // WHY (PR #508 review P1): publish_delta is a PUBLIC method callable
        // before start()/configuration — the startup guard does not cover
        // direct calls. An encrypted store's sync with no secure context
        // must hard-error at this boundary instead of falling into the
        // plaintext branch, and a subscribed observer must receive NOTHING.
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let kp = AgentKeypair::generate().expect("kp");
        let a = kp.agent_id();
        let (_info, mut ctxs, group_id) = encrypted_group(&[a]);
        let store = KvStore::new_encrypted(
            store_id(1),
            "Enc".to_string(),
            a,
            group_id,
            ctxs.pop().expect("ctx") as Arc<dyn KvSecureContext>,
        )
        .expect("encrypted store");
        // NOTE: no set_secure_context / set_author_signing, no start().
        let sync = KvStoreSync::new(
            store,
            Arc::clone(&pubsub),
            "store/enc-unpub".to_string(),
            peer(1),
            Some(a),
        )
        .expect("kv sync");

        // Observer watches the topic from BEFORE the publish attempt.
        let mut observer = pubsub.subscribe("store/enc-unpub".to_string()).await;

        let mut delta = KvStoreDelta::new(1);
        delta.added.insert(
            "confidential-key".to_string(),
            (
                KvEntry::new(
                    "confidential-key".to_string(),
                    b"secret".to_vec(),
                    "text/plain".to_string(),
                ),
                (peer(1), 1),
            ),
        );
        let err = sync
            .publish_delta(peer(1), delta)
            .await
            .expect_err("unconfigured encrypted publish must hard-error");
        assert!(
            matches!(err, crate::kv::KvError::SecureRecord(ref m) if m.contains("no secure context")),
            "got {err:?}"
        );

        // The observer heard nothing: no plaintext ever left the process.
        let leak = tokio::time::timeout(Duration::from_millis(300), observer.recv()).await;
        assert!(leak.is_err(), "plaintext delta was published to the topic");

        // Liveness control (#1114): the observer does hear this pubsub's
        // signed publishes, so the silence above is not a delivery failure.
        pubsub
            .publish(
                "store/enc-unpub".to_string(),
                bytes::Bytes::from_static(b"sentinel"),
            )
            .await
            .expect("sentinel publish");
        let sentinel = tokio::time::timeout(Duration::from_secs(5), observer.recv())
            .await
            .expect("observer must hear the sentinel")
            .expect("observer open");
        assert_eq!(sentinel.payload.as_ref(), b"sentinel");
    }

    #[tokio::test]
    async fn encrypted_sync_requires_context_and_signing() {
        // WHY (#341 Phase B): an encrypted store sync without its secure
        // context or author signing material must REFUSE TO START — the
        // only alternative would be a plaintext-capable sync window.
        let node = make_node().await;
        let pubsub = Arc::new(
            PubSubManager::new(node, crate::gossip::pubsub::test_support::signing_context())
                .expect("pubsub"),
        );
        let kp = AgentKeypair::generate().expect("kp");
        let a = kp.agent_id();
        let (_info, mut ctxs, group_id) = encrypted_group(&[a]);
        let store = KvStore::new_encrypted(
            store_id(1),
            "Enc".to_string(),
            a,
            group_id,
            // Satisfy the store constructor; the SYNC is what must refuse.
            ctxs.pop().expect("ctx") as Arc<dyn KvSecureContext>,
        )
        .expect("encrypted store");
        let sync = KvStoreSync::new(
            store,
            pubsub,
            "store/enc-guard".to_string(),
            peer(1),
            Some(a),
        )
        .expect("kv sync");
        // NOTE: no set_secure_context / set_author_signing.
        let err = sync
            .start_with_spawner(|fut| {
                tokio::spawn(fut);
            })
            .await
            .expect_err("encrypted sync must refuse to start unconfigured");
        assert!(
            matches!(err, crate::kv::KvError::SecureRecord(_)),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn encrypted_bootstrap_converges_via_sealed_state_request() {
        // WHY (#341 Phase B): late joiners bootstrap from current state —
        // the state request, the full-state serve, and the evidence markers
        // ALL travel sealed. B joins after A's write and must still receive
        // the pre-join key.
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let kp_a = AgentKeypair::generate().expect("kp");
        let kp_b = AgentKeypair::generate().expect("kp");
        let (a, b) = (kp_a.agent_id(), kp_b.agent_id());
        let (_info, mut ctxs, group_id) = encrypted_group(&[a, b]);
        let ctx_b = ctxs.pop().expect("ctx b");
        let ctx_a = ctxs.pop().expect("ctx a");

        let topic = "store/enc-bootstrap";
        let sync_a = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            1,
            a,
            a,
            &kp_a,
            ctx_a,
            group_id.clone(),
            peer(1),
        )
        .await;
        sync_a.start().await.expect("start a");
        tokio::time::sleep(Duration::from_millis(100)).await;

        // The owner writes BEFORE B ever joins (B misses this delta).
        {
            let mut s = sync_a.write().await;
            s.put(
                "early-key".to_string(),
                b"early".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
        }

        let sync_b = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            1,
            a,
            b,
            &kp_b,
            ctx_b,
            group_id,
            peer(2),
        )
        .await;
        sync_b.start().await.expect("start b");

        assert!(
            wait_for_key(&sync_b, "early-key").await,
            "late joiner must converge via the sealed state-request path"
        );
    }

    #[tokio::test]
    async fn encrypted_bootstrap_recovers_when_membership_arrives_after_open() {
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let owner_kp = AgentKeypair::generate().expect("owner keypair");
        let joiner_kp = AgentKeypair::generate().expect("joiner keypair");
        let owner = owner_kp.agent_id();
        let joiner = joiner_kp.agent_id();
        let (mut group, mut contexts, group_id) = encrypted_group(&[owner]);
        let owner_ctx = contexts.pop().expect("owner context");
        let joiner_ctx =
            Arc::new(GssKvSecureContext::from_group(&group).expect("pre-membership group context"));
        assert!(!joiner_ctx.is_active_member(&joiner));

        let topic = "store/enc-late-membership";
        let owner_sync = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            71,
            owner,
            owner,
            &owner_kp,
            Arc::clone(&owner_ctx),
            group_id.clone(),
            peer(1),
        )
        .await;
        // Seed the holder before starting either subscription. The joiner's
        // only path to this key is a new sealed state request.
        owner_sync
            .write()
            .await
            .put(
                "before-join".to_string(),
                b"history".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed owner state");
        owner_sync.start().await.expect("start owner");
        // The holder serves joiner requests, but must not self-request and
        // broadcast the key before the joiner's membership arrives.
        owner_sync.silence_bootstrap();
        let joiner_sync = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            71,
            owner,
            joiner,
            &joiner_kp,
            Arc::clone(&joiner_ctx),
            group_id,
            peer(2),
        )
        .await;
        joiner_sync.start().await.expect("open joiner store");
        // The first request slot has fired while sealing is denied.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(joiner_sync.read().await.get("before-join").is_none());
        let counters = joiner_sync.state_sync_snapshot();
        assert!(counters.request_seal_failed > 0);
        assert_eq!(counters.rejected_other, 0);

        group.add_member(
            hex::encode(joiner.as_bytes()),
            crate::groups::GroupRole::Member,
            Some(hex::encode(owner.as_bytes())),
            None,
        );
        let _ = group.rotate_shared_secret();
        owner_ctx.update_from_group(&group);
        joiner_ctx.update_from_group(&group);
        assert!(joiner_ctx.is_active_member(&joiner));

        assert!(
            tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    if joiner_sync.read().await.get("before-join").is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .is_ok(),
            "late membership must restart sealed requests and converge within 30 seconds"
        );
        joiner_sync.stop().await.expect("stop joiner");
        owner_sync.stop().await.expect("stop owner");
    }

    #[tokio::test(start_paused = true)]
    async fn encrypted_membership_wakes_pending_request_before_backoff_tail() {
        let owner = agent(1);
        let joiner = agent(2);
        let (mut group, _, _) = encrypted_group(&[owner]);
        let ctx = Arc::new(GssKvSecureContext::from_group(&group).expect("group context"));
        let shared: SharedKvSecureContext = ctx.clone();
        let store = Arc::new(RwLock::new(
            KvStore::new(
                store_id(72),
                "cold".to_string(),
                owner,
                AccessPolicy::Signed,
            )
            .expect("store"),
        ));
        let weak = Arc::downgrade(&store);
        let evidence = Arc::new(std::sync::Mutex::new(ServedEvidence::default()));
        let active = std::sync::atomic::AtomicBool::new(true);
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let cancel = tokio_util::sync::CancellationToken::new();
        let bootstrap_cancel = tokio_util::sync::CancellationToken::new();
        let mut schedule = RequestSlotScheduler::new(None).with_encrypted_reader(shared, joiner);
        schedule.attempt = 100;
        schedule.waiting_for_membership = true;

        let pending = schedule.next_slot(RequestSlotContext {
            cancel: &cancel,
            bootstrap_cancel: &bootstrap_cancel,
            stopped: &stopped,
            refresh: None,
            evidence: &evidence,
            store: &weak,
            bootstrap_active: &active,
        });
        tokio::pin!(pending);
        assert!(matches!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(std::future::Future::poll(
                pending.as_mut(),
                cx
            )))
            .await,
            std::task::Poll::Pending
        ));
        group.add_member(
            hex::encode(joiner.as_bytes()),
            crate::groups::GroupRole::Member,
            Some(hex::encode(owner.as_bytes())),
            None,
        );
        let _ = group.rotate_shared_secret();
        ctx.update_from_group(&group);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), pending)
                .await
                .expect("membership must wake before the 300s backoff tail"),
            "a newly authorized reader gets a request slot"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn late_membership_keeps_four_published_requests_for_multiple_holders() {
        let owner = agent(1);
        let joiner = agent(2);
        let (mut group, _, _) = encrypted_group(&[owner]);
        let ctx = Arc::new(GssKvSecureContext::from_group(&group).expect("group context"));
        let shared: SharedKvSecureContext = ctx.clone();
        let mut partial = KvStore::new(
            store_id(73),
            "cold".to_string(),
            owner,
            AccessPolicy::Signed,
        )
        .expect("partial store");
        partial
            .put(
                "cached".to_string(),
                b"partial".to_vec(),
                "text/plain".to_string(),
                peer(2),
            )
            .expect("partial entry");
        let partial_digest = partial.served_digest();
        let mut complete = partial.clone();
        complete
            .put(
                "history".to_string(),
                b"complete".to_vec(),
                "text/plain".to_string(),
                peer(3),
            )
            .expect("complete holder entry");
        let complete_digest = complete.served_digest();
        let store = Arc::new(RwLock::new(partial));
        let weak = Arc::downgrade(&store);
        let evidence = Arc::new(std::sync::Mutex::new(ServedEvidence::default()));
        let active = std::sync::atomic::AtomicBool::new(true);
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let cancel = tokio_util::sync::CancellationToken::new();
        let bootstrap_cancel = tokio_util::sync::CancellationToken::new();
        let context = || RequestSlotContext {
            cancel: &cancel,
            bootstrap_cancel: &bootstrap_cancel,
            stopped: &stopped,
            refresh: None,
            evidence: &evidence,
            store: &weak,
            bootstrap_active: &active,
        };
        let mut schedule = RequestSlotScheduler::new(None).with_encrypted_reader(shared, joiner);

        for _ in 0..2 {
            assert!(schedule.next_slot(context()).await, "denied seal slot");
            schedule.request_unavailable();
        }
        assert_eq!(schedule.published_requests, 0);
        group.add_member(
            hex::encode(joiner.as_bytes()),
            crate::groups::GroupRole::Member,
            Some(hex::encode(owner.as_bytes())),
            None,
        );
        let _ = group.rotate_shared_secret();
        ctx.update_from_group(&group);

        for publication in 1..=STATE_REQUEST_DISCOVERY_MIN_SLOTS {
            assert!(
                schedule.next_slot(context()).await,
                "partial holder must not close discovery before publication {publication}"
            );
            // Model a successful publish API call. The preceding denied
            // slots never enter this count.
            schedule.request_published();
            assert_eq!(schedule.published_requests, publication);
            if publication == 1 {
                evidence
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .digests
                    .insert(
                        peer(1),
                        ServedState {
                            digest: partial_digest,
                            entry_count: 1,
                        },
                    );
            }
            if publication == 3 {
                evidence
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .digests
                    .insert(
                        peer(3),
                        ServedState {
                            digest: complete_digest,
                            entry_count: 2,
                        },
                    );
            }
        }
        *store.write().await = complete;
        assert!(
            !schedule.next_slot(context()).await,
            "matching complete holder evidence may close only after four real publications"
        );
    }

    // ------------------------------------------------------------------
    // stop(): returns Ok and is idempotent
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn stop_returns_ok_and_is_idempotent() {
        let sync = make_sync("store/F", AccessPolicy::Signed).await;
        sync.stop().await.expect("first stop");
        // stop() unsubscribes both the main and the state-sync topic;
        // unsubscribe is infallible and tolerant of already-removed topics,
        // so a second stop() must remain Ok.
        sync.stop().await.expect("second stop (idempotent)");
    }

    /// WHY (rounds 1+4 review): the requester's schedule is INFINITE while
    /// the store is empty, and the sibling loops hold strong `Arc`s to the
    /// store — so the cancellation token (all loops) and the
    /// silence_bootstrap flag (requester only) are the only things that end
    /// a discarded sync's background work before daemon shutdown.
    #[tokio::test]
    async fn stop_and_silence_arm_their_kill_switches() {
        let sync = make_sync("store/stopflag", AccessPolicy::Signed).await;
        assert!(
            !sync.cancel.is_cancelled() && !sync.stopped.load(std::sync::atomic::Ordering::Relaxed),
            "both switches must start disarmed"
        );
        sync.silence_bootstrap();
        assert!(
            sync.stopped.load(std::sync::atomic::Ordering::Relaxed),
            "silence_bootstrap() arms the requester-only flag"
        );
        assert!(
            !sync.cancel.is_cancelled(),
            "silence_bootstrap() must NOT cancel the listener/responder loops"
        );
        sync.stop().await.expect("stop");
        assert!(
            sync.cancel.is_cancelled(),
            "stop() must cancel ALL background loops via the token"
        );
    }

    /// WHY (parallel-review finding): teardown must be STRUCTURAL — a
    /// caller that discards its last reference without remembering
    /// cancel_sync() must still end all background loops (the requester is
    /// infinite while unconverged), so Drop cancels the token.
    #[tokio::test]
    async fn dropping_the_sync_cancels_all_loops() {
        let sync = make_sync("store/dropcancel", AccessPolicy::Signed).await;
        let token = sync.cancel.clone();
        assert!(!token.is_cancelled());
        drop(sync);
        assert!(
            token.is_cancelled(),
            "dropping the last sync reference must cancel every loop"
        );
    }

    // ------------------------------------------------------------------
    // Issue #238: the bootstrap requester must never give up while empty
    // ------------------------------------------------------------------

    /// WHY: the request schedule is the ONLY trigger for state recovery —
    /// holders answer reactively and never volunteer state to a late
    /// subscriber. A finite schedule therefore turned "owner offline while
    /// the schedule ran" into a permanent zombie: the replica stayed empty
    /// forever, even after the owner returned. The schedule must be
    /// front-loaded (a fast mesh converges in seconds) and then an
    /// infinite capped tail (bounded chatter, unbounded patience).
    #[test]
    fn state_request_schedule_never_terminates_while_unconverged() {
        for (attempt, delay) in state_request_delays().take(16).enumerate() {
            assert_eq!(state_request_delay_at(attempt), delay);
        }
        let front: Vec<u64> = state_request_delays()
            .take(STATE_REQUEST_RETRY_SECS.len())
            .collect();
        assert_eq!(front, STATE_REQUEST_RETRY_SECS);
        assert_eq!(front.iter().sum::<u64>(), 96);
        assert!(
            front
                .iter()
                .skip(2)
                .all(|delay| *delay >= STATE_RESPONSE_COOLDOWN_SECS),
            "cold retries cannot demand more full responses than the responder cooldown"
        );
        for attempt in 2..STATE_REQUEST_RETRY_SECS.len() + 8 {
            for _ in 0..100 {
                assert!(
                    state_request_wait(attempt)
                        >= Duration::from_secs(STATE_RESPONSE_COOLDOWN_SECS),
                    "jitter must never shrink a retry below the responder cooldown"
                );
            }
        }
        let tail: Vec<u64> = state_request_delays()
            .skip(STATE_REQUEST_RETRY_SECS.len())
            .take(8)
            .collect();
        assert_eq!(
            tail,
            [30, 60, 120, 240, 300, 300, 300, 300],
            "tail doubles to the cap, then holds it"
        );
        assert_eq!(
            state_request_delays().nth(10_000),
            Some(STATE_REQUEST_TAIL_CAP_SECS),
            "the schedule is infinite — convergence, not the schedule, \
             is what ends the requester"
        );
    }

    /// WHY (round-2 review): the convergence rule must weigh evidence
    /// correctly — checkpoint match is exact; declared-non-empty requires
    /// local state; emptiness counts only when the owner declared it; and
    /// NO evidence is NEVER convergence (a replica that heard nothing keeps
    /// asking, whatever its local state looks like). Issue #240 adds the
    /// digest gate: when v2 declarations exist they OUTRANK the weak v1
    /// rules, and a data-bearing declaration outranks an empty one.
    #[test]
    fn bootstrap_convergence_rule() {
        const D1: [u8; 32] = [1u8; 32];
        const D2: [u8; 32] = [2u8; 32];
        const D_EMPTY: [u8; 32] = [9u8; 32];
        let none = ServedEvidence::default();
        // No evidence: never converged, empty or not.
        assert!(!bootstrap_converged(&none, true, 0, D1));
        assert!(!bootstrap_converged(&none, false, 9, D1));

        // Checkpoint evidence is exact: local HWM must reach it.
        let cp = ServedEvidence {
            authorization: None,
            saw_nonempty: true,
            saw_owner_empty: false,
            max_checkpoint_seq: 5,
            digests: std::collections::HashMap::new(),
        };
        assert!(
            !bootstrap_converged(&cp, false, 4, D1),
            "behind the served HWM"
        );
        assert!(bootstrap_converged(&cp, false, 5, D1));
        assert!(bootstrap_converged(&cp, false, 7, D1));

        // Non-empty holder, no checkpoint: local non-emptiness required.
        let nonempty = ServedEvidence {
            authorization: None,
            saw_nonempty: true,
            saw_owner_empty: false,
            max_checkpoint_seq: 0,
            digests: std::collections::HashMap::new(),
        };
        assert!(!bootstrap_converged(&nonempty, true, 0, D1));
        assert!(bootstrap_converged(&nonempty, false, 0, D1));

        // Owner-declared empty (and nothing stronger): converged even empty.
        let owner_empty = ServedEvidence {
            authorization: None,
            saw_nonempty: false,
            saw_owner_empty: true,
            max_checkpoint_seq: 0,
            digests: std::collections::HashMap::new(),
        };
        assert!(bootstrap_converged(&owner_empty, true, 0, D1));
        // A non-empty holder claim outranks owner-empty when both were seen.
        let mixed = ServedEvidence {
            authorization: None,
            saw_nonempty: true,
            saw_owner_empty: true,
            max_checkpoint_seq: 0,
            digests: std::collections::HashMap::new(),
        };
        assert!(
            !bootstrap_converged(&mixed, true, 0, D1),
            "divergent holders: the data-bearing claim must win, keep asking"
        );

        // ---- v2 digest evidence (issue #240) ----
        let digest_ev = |decls: &[(&[u8; 32], u32)]| ServedEvidence {
            authorization: None,
            saw_nonempty: false,
            saw_owner_empty: false,
            max_checkpoint_seq: 0,
            digests: decls
                .iter()
                .enumerate()
                .map(|(i, (d, c))| {
                    (
                        peer(i as u8 + 10),
                        ServedState {
                            digest: **d,
                            entry_count: *c,
                        },
                    )
                })
                .collect(),
        };
        // Match stops: local digest equals a declared non-empty digest.
        let ev = digest_ev(&[(&D1, 3)]);
        assert!(bootstrap_converged(&ev, false, 0, D1));
        // Mismatch keeps asking — the lost-full-delta window is closed.
        assert!(!bootstrap_converged(&ev, false, 0, D2));
        // Weak v1 evidence must NOT rescue a digest mismatch.
        let mut ev_v1_too = digest_ev(&[(&D1, 3)]);
        ev_v1_too.saw_nonempty = true;
        assert!(
            !bootstrap_converged(&ev_v1_too, false, 0, D2),
            "v2 declarations outrank weak v1 evidence"
        );
        // Empty-holder declarations converge an empty requester (and ONLY
        // when every declaration is empty).
        let ev_empty = digest_ev(&[(&D_EMPTY, 0)]);
        assert!(bootstrap_converged(&ev_empty, true, 0, D_EMPTY));
        let ev_divergent = digest_ev(&[(&D_EMPTY, 0), (&D1, 2)]);
        assert!(
            !bootstrap_converged(&ev_divergent, true, 0, D_EMPTY),
            "a data-bearing declaration outranks the empty one — keep asking"
        );
        assert!(bootstrap_converged(&ev_divergent, false, 0, D1));
    }

    /// WHY (round-2 review — P1: restored non-empty replicas still became
    /// zombies): round 1 made non-owner replicas run the front burst, but
    /// the tail still exited on mere non-emptiness — a restored replica
    /// whose owner stayed offline through the burst exited on its first
    /// tail check and never asked again. Convergence now requires
    /// StateServed evidence: the replica must keep asking until a holder
    /// actually answers, however long the owner is away.
    #[tokio::test(start_paused = true)]
    async fn restored_replica_keeps_asking_until_a_holder_serves() {
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner_id = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        let topic = "kv-238-restored-late-owner";

        // Snapshot-restored replica: non-empty, owner OFFLINE.
        let mut replica = KvStore::new_replica(
            store_id(1),
            String::new(),
            Some(owner_id),
            crate::kv::store::AnchorChannel::Persistence,
        );
        replica
            .put(
                "k_old".to_string(),
                b"v_old".to_vec(),
                "text/plain".to_string(),
                peer(2),
            )
            .expect("seed restored key");
        let joiner = KvStoreSync::new(
            replica,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(agent(2)),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");

        // The entire front burst fires with the owner away. The round-1
        // code exited the tail right here (non-empty ⇒ "converged").
        tokio::time::sleep(Duration::from_secs(90)).await;

        // Owner returns much later, holding a key the replica missed.
        let mut owned = KvStore::new(
            store_id(1),
            "log".to_string(),
            owner_id,
            AccessPolicy::Signed,
        )
        .expect("kv store");
        owned
            .put(
                "k_old".to_string(),
                b"v_old".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("owner k_old");
        owned
            .put(
                "k_new".to_string(),
                b"v_new".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("owner k_new");
        let owner_sync = KvStoreSync::new(
            owned,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(owner_id),
        )
        .expect("owner sync");
        owner_sync.start().await.expect("start owner");

        let mut recovered = false;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if joiner.read().await.get("k_new").is_some() {
                recovered = true;
                break;
            }
        }
        assert!(
            recovered,
            "a restored non-empty replica must keep requesting until a \
             holder serves it — non-emptiness alone is not convergence"
        );
    }

    /// WHY (round-3 review — deleted-to-empty must cold-sync): an owner
    /// whose store is legitimately empty but checkpointed (everything
    /// deleted) must still serve state requests: the checkpoint-adopt merge
    /// path is a full REPLACE, so its checkpoint-bearing EMPTY full delta
    /// is exactly what removes a stale replica's obsolete keys. Before this
    /// fix the empty owner was silent while stale holders kept advertising
    /// old state; convergence was also unreachable (the marker declared a
    /// checkpoint the replica could never adopt).
    #[tokio::test(start_paused = true)]
    async fn checkpointed_empty_owner_deletes_stale_replica_state() {
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner_id = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        let topic = "kv-238-deleted-to-empty";

        // Owner: EMPTY store carrying an owner-signed checkpoint over the
        // empty set (the state after deleting everything).
        let mut owned = KvStore::new(
            store_id(1),
            "log".to_string(),
            owner_id,
            AccessPolicy::Signed,
        )
        .expect("kv store");
        let (pub_bytes, sec_bytes) = kp.to_bytes();
        let public_key =
            ant_quic::MlDsaPublicKey::from_bytes(&pub_bytes).expect("public key bytes");
        let secret_key =
            ant_quic::MlDsaSecretKey::from_bytes(&sec_bytes).expect("secret key bytes");
        let pairs = owned.checkpoint_pairs();
        let root = crate::kv::store::content_root(owned.id(), owned.name(), &pairs);
        let cp = crate::kv::store::make_owner_checkpoint(crate::kv::store::OwnerCheckpointParams {
            topic,
            store_id: &store_id(1),
            secret_key: &secret_key,
            public_key: &public_key,
            policy: &AccessPolicy::Signed,
            policy_version: owned.policy_version(),
            checkpoint_seq: 3,
            content_root: root,
            timestamp: 1,
        })
        .expect("sign empty checkpoint");
        owned.latest_checkpoint = Some(cp);
        owned.highest_checkpoint_seq = 3;
        // Stale replica: still holds a key the owner deleted (hwm 0).
        // Started FIRST so its subscriptions are fully registered before
        // any response can be published (in-process paused-time harness:
        // a response racing the main-topic registration is silently
        // missed; production requesters simply retry, but the poll loop
        // below burns virtual time much faster than real deliveries).
        let mut replica = KvStore::new_replica(
            store_id(1),
            String::new(),
            Some(owner_id),
            crate::kv::store::AnchorChannel::Persistence,
        );
        replica
            .put(
                "k_stale".to_string(),
                b"obsolete".to_vec(),
                "text/plain".to_string(),
                peer(2),
            )
            .expect("seed stale key");
        let joiner = KvStoreSync::new(
            replica,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(agent(2)),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");

        let owner_sync = KvStoreSync::new(
            owned,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(owner_id),
        )
        .expect("owner sync");
        // Harness artifact: both syncs share ONE signing identity (the
        // pubsub ctx), so the stale joiner's responses arrive signed AS THE
        // OWNER — the empty owner's own bootstrap requester (empty ⇒
        // snapshot-loss recovery) would adopt the stale key back and its
        // checkpoint root would never match again. Production daemons have
        // distinct identities (a stale replica's response is not
        // owner-authorized), so silence the owner's requester: it is not
        // the machinery under test.
        owner_sync.silence_bootstrap();
        owner_sync.start().await.expect("start owner");

        // The replica's request must be answered with the checkpoint-bearing
        // empty full delta; adopting it removes the stale key and raises the
        // high-water mark to the served checkpoint (convergence reachable).
        // Poll generously: virtual time advances the requester schedule, but
        // the signing/delivery pipeline runs in REAL time (blocking-pool
        // ML-DSA ops) — each iteration donates a real scheduling window, so
        // under CPU contention more iterations are needed, not more virtual
        // seconds.
        let mut cleaned = false;
        for _ in 0..400 {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let s = joiner.read().await;
            if s.get("k_stale").is_none() && s.highest_checkpoint_seq == 3 {
                cleaned = true;
                break;
            }
        }
        assert!(
            cleaned,
            "the checkpointed empty owner's response must full-replace the \
             stale replica (key removed, checkpoint HWM adopted)"
        );
        assert!(
            joiner.read().await.is_empty(),
            "replica converges to the owner's (empty) state"
        );
        let requester = joiner.state_sync_snapshot();
        let responder = owner_sync.state_sync_snapshot();
        assert!(requester.requests_sent > 0);
        assert!(requester.incoming_record_merges > 0);
        assert!(responder.requests_received > 0);
        assert!(responder.requests_answered > 0);
    }

    /// WHY (round-1 review — missed-delta recovery): a snapshot-restored
    /// NON-OWNER replica is non-empty, but may have missed deltas written
    /// while it was offline, and the gossip cache only replays ~60s. The
    /// old `is_empty()` bootstrap gate meant such a replica NEVER requested
    /// state — the missed keys were unrecoverable without another restart
    /// race. Non-owner replicas must always run the front burst.
    #[tokio::test(start_paused = true)]
    async fn restored_non_empty_replica_still_requests_missed_state() {
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner_id = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        let topic = "kv-238-missed-delta";

        // Owner holds k_old AND k_new (k_new written while the replica was
        // "offline" — i.e. absent from the replica's restored snapshot).
        let mut owned = KvStore::new(
            store_id(1),
            "log".to_string(),
            owner_id,
            AccessPolicy::Signed,
        )
        .expect("kv store");
        owned
            .put(
                "k_old".to_string(),
                b"v_old".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("owner put k_old");
        owned
            .put(
                "k_new".to_string(),
                b"v_new".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("owner put k_new");
        let owner_sync = KvStoreSync::new(
            owned,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(owner_id),
        )
        .expect("owner sync");
        owner_sync.start().await.expect("start owner");

        // Snapshot-restored replica: NON-empty (has k_old), anchored on the
        // owner, local agent is NOT the owner. Under the old gate this
        // replica never requested anything.
        let mut replica = KvStore::new_replica(
            store_id(1),
            String::new(),
            Some(owner_id),
            crate::kv::store::AnchorChannel::Persistence,
        );
        replica
            .put(
                "k_old".to_string(),
                b"v_old".to_vec(),
                "text/plain".to_string(),
                peer(2),
            )
            .expect("seed restored key");
        let joiner = KvStoreSync::new(
            replica,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(agent(2)),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");

        // The front burst must fire despite the replica being non-empty,
        // and the owner's full-state response must deliver the missed key.
        let mut recovered = false;
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if joiner.read().await.get("k_new").is_some() {
                recovered = true;
                break;
            }
        }
        assert!(
            recovered,
            "a restored non-empty non-owner replica must still request \
             state and recover deltas it missed while offline"
        );
    }

    /// WHY (issue #238 — zombie subscription + transient policy misreport):
    /// a replica that joins while the store owner is offline must still
    /// converge when the owner returns AFTER the front-loaded request
    /// schedule has exhausted. Before the fix the requester died at ~51s
    /// and nothing ever asked again; the replica stayed permanently empty
    /// (and permanently reported the `signed` replica-default policy) until
    /// a full daemon restart minted a fresh schedule. Paused time drives
    /// the virtual clock, so the multi-minute scenario runs in moments.
    #[tokio::test(start_paused = true)]
    async fn requester_tail_recovers_when_owner_returns_after_front_schedule() {
        let node = make_node().await;
        // Sign as the owner so the OwnerAnnounce path (policy refresh) is
        // exercised: v2 delivery exposes the verified sender AgentId, which
        // learn_ownership requires to equal the claimed owner.
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner_id = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        let topic = "kv-238-zombie";

        // Empty replica anchored on the (offline) owner — exactly what the
        // daemon's rehydration path builds for a joined store.
        let replica = KvStore::new_replica(
            store_id(1),
            String::new(),
            Some(owner_id),
            crate::kv::store::AnchorChannel::RestParam,
        );
        let joiner = KvStoreSync::new(
            replica,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(agent(2)),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");

        // The entire front schedule (~51s) fires into the void.
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(
            joiner.read().await.is_empty(),
            "nobody was online to answer the front schedule"
        );
        assert_eq!(
            *joiner.read().await.policy(),
            AccessPolicy::Signed,
            "replica still reports its construction-default policy while \
             the owner is away (the transient misreport under test)"
        );

        // The owner comes online only AFTER the front schedule exhausted —
        // the window in which the old requester was already dead.
        let mut owned = KvStore::new(
            store_id(1),
            "log".to_string(),
            owner_id,
            AccessPolicy::AppendOnly,
        )
        .expect("kv store");
        owned
            .put(
                "k1".to_string(),
                b"v1".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("owner put");
        let owner_sync = KvStoreSync::new(
            owned,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(owner_id),
        )
        .expect("owner sync");
        owner_sync.start().await.expect("start owner");

        // The persistent tail must ask again and converge the data.
        let mut converged = false;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if !joiner.read().await.is_empty() {
                converged = true;
                break;
            }
        }
        assert!(
            converged,
            "the tail requester must recover the store once the owner \
             returns (zombie subscription, issue #238)"
        );
        assert_eq!(
            joiner.read().await.get("k1").map(|e| e.value.clone()),
            Some(b"v1".to_vec()),
            "the owner's key must arrive via the state response"
        );

        // Defect 3: the owner's announce rides the same recovery, so the
        // policy misreport heals with the data (poll — the announce and the
        // full-delta response are separate messages).
        let mut policy_ok = false;
        for _ in 0..60 {
            if *joiner.read().await.policy() == AccessPolicy::AppendOnly {
                policy_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(
            policy_ok,
            "the owner announce must refresh the replica policy \
             (transient `signed` misreport, issue #238)"
        );
    }

    // ------------------------------------------------------------------
    // Issue #240: digest-verified convergence evidence
    // ------------------------------------------------------------------

    /// Drain every side-topic `StateRequest` from `from` already queued on
    /// `probe` without blocking (the 1ms virtual timeout yields immediately
    /// under the paused clock when the queue is empty).
    async fn drain_state_requests(probe: &mut crate::gossip::Subscription, from: PeerId) -> usize {
        let mut n = 0;
        while let Ok(Some(msg)) = tokio::time::timeout(Duration::from_millis(1), probe.recv()).await
        {
            if let Ok(KvSyncMessage::StateRequest { requester }) =
                bincode::deserialize::<KvSyncMessage>(&msg.payload)
            {
                if requester == from {
                    n += 1;
                }
            }
        }
        n
    }

    /// WHY: the v2 digest commits to the served entry set so a requester
    /// can verify completeness LOCALLY. It must be deterministic across
    /// replicas, sensitive to content, insensitive to the (placeholder)
    /// name, and bound to the store id; a full delta's carried digest must
    /// equal the serving store's local digest.
    #[test]
    fn served_digest_is_deterministic_content_bound_and_name_independent() {
        let owner = agent(1);
        let mut a = KvStore::new(
            store_id(1),
            "alpha".to_string(),
            owner,
            AccessPolicy::Signed,
        )
        .expect("kv store");
        let mut b = KvStore::new(store_id(1), "beta".to_string(), owner, AccessPolicy::Signed)
            .expect("kv store");
        // Empty stores: same id ⇒ same digest; the name is not content.
        assert_eq!(a.served_digest(), b.served_digest());
        let c = KvStore::new(
            store_id(2),
            "alpha".to_string(),
            owner,
            AccessPolicy::Signed,
        )
        .expect("kv store");
        assert_ne!(
            a.served_digest(),
            c.served_digest(),
            "the store id binds the digest (cross-store replay defense)"
        );

        // The same entry bytes in both stores ⇒ the same digest, however
        // they got there (writer tags are transport, not content).
        let entry = KvEntry::new("k".to_string(), b"v".to_vec(), "text/plain".to_string());
        let mut d1 = KvStoreDelta::new(1);
        d1.added.insert("k".to_string(), (entry, (peer(1), 1)));
        a.merge_delta(&d1, peer(1), Some(&owner)).expect("merge a");
        b.merge_delta(&d1, peer(1), Some(&owner)).expect("merge b");
        assert_eq!(a.served_digest(), b.served_digest());

        // A delta's served digest exists only for full-state shapes
        // (name_update present), and then equals the local digest.
        assert_eq!(
            d1.served_digest(&store_id(1)),
            None,
            "incremental shape must not impersonate a full serve"
        );
        d1.name_update = Some(a.name_register().clone());
        assert_eq!(d1.served_digest(&store_id(1)), Some(a.served_digest()));

        // Different membership ⇒ different digest.
        let entry2 = KvEntry::new("k2".to_string(), b"w".to_vec(), "text/plain".to_string());
        let mut d2 = KvStoreDelta::new(2);
        d2.added.insert("k2".to_string(), (entry2, (peer(1), 2)));
        b.merge_delta(&d2, peer(1), Some(&owner)).expect("merge b2");
        assert_ne!(a.served_digest(), b.served_digest());
    }

    /// WHY (issue #240, residual 1 — the cross-topic loss window): the full
    /// delta travels on the main topic, its marker on the side topic, with
    /// no delivery coupling. If the delta is lost while the marker
    /// survives, the v1 rule stopped a non-empty requester with incomplete
    /// history. With the v2 digest the requester detects the mismatch
    /// (local {k2} vs declared {k1,k2}) and keeps asking until the real
    /// state arrives.
    #[tokio::test(start_paused = true)]
    async fn lost_full_delta_with_surviving_marker_keeps_requester_asking() {
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner_id = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        let topic = "kv-240-lost-broadcast";
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");

        // The full holder state (owner offline for now): {k1, k2}.
        let mut owned = KvStore::new(
            store_id(1),
            "log".to_string(),
            owner_id,
            AccessPolicy::Signed,
        )
        .expect("kv store");
        owned
            .put(
                "k1".to_string(),
                b"v1".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("k1");
        owned
            .put(
                "k2".to_string(),
                b"v2".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("k2");

        // The joiner holds only k2 — "one live incremental delta" — with
        // entry bytes IDENTICAL to the holder's (merged out of the holder's
        // own full delta), so the post-recovery digests can match exactly.
        let mut replica = KvStore::new_replica(
            store_id(1),
            String::new(),
            Some(owner_id),
            crate::kv::store::AnchorChannel::RestParam,
        );
        let k2_only = {
            let full = owned.full_delta().expect("full delta");
            let (key, (entry, tag)) = full
                .added
                .iter()
                .find(|(k, _)| k.as_str() == "k2")
                .expect("k2 in full delta");
            let mut d = KvStoreDelta::new(1);
            d.added.insert(key.clone(), (entry.clone(), *tag));
            d
        };
        replica
            .merge_delta(&k2_only, peer(1), Some(&owner_id))
            .expect("seed k2");
        let joiner = KvStoreSync::new(
            replica,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(agent(2)),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");
        let mut probe = pubsub.subscribe(side.clone()).await;

        // The loss window: the marker survives, the full delta does not.
        // Publish ONLY the v2 marker the holder would have sent.
        let marker = KvSyncMessage::StateServedV2 {
            responder: peer(1),
            digest: owned.served_digest(),
            entry_count: 2,
        };
        let bytes = bincode::serialize(&marker).expect("serialize marker");
        pubsub
            .publish(side.clone(), bytes::Bytes::from(bytes))
            .await
            .expect("publish marker");

        // Well past the front burst the requester must STILL be asking —
        // its local digest ({k2}) does not match the declaration ({k1,k2}).
        let mut requests = 0;
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_secs(30)).await;
            requests += drain_state_requests(&mut probe, peer(2)).await;
        }
        assert!(
            requests > 0,
            "a requester whose full delta was lost must keep asking (digest mismatch)"
        );
        assert!(
            joiner.read().await.get("k1").is_none(),
            "the lost broadcast never arrived"
        );

        // The real holder returns: the next serve delivers {k1,k2}, the
        // local digest then matches the declaration, and the tail stops.
        let owner_sync = KvStoreSync::new(
            owned,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(owner_id),
        )
        .expect("owner sync");
        owner_sync.start().await.expect("start owner");

        let mut recovered = false;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if joiner.read().await.get("k1").is_some() {
                recovered = true;
                break;
            }
        }
        assert!(
            recovered,
            "the still-alive requester must recover the lost key"
        );

        // Convergence is terminal: no further requests.
        tokio::time::sleep(Duration::from_secs(160)).await;
        drain_state_requests(&mut probe, peer(2)).await;
        let mut relapse = 0;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_secs(30)).await;
            relapse += drain_state_requests(&mut probe, peer(2)).await;
        }
        assert_eq!(relapse, 0, "a digest-matched requester must fall silent");
    }

    /// WHY (issue #240, residual 2 — deletion cold-sync): a checkpoint-less
    /// full delta carries only live entries, so a plain merge could never
    /// delete a stale replica's obsolete keys. The digest-verified
    /// full-replace adopt closes that: the serve's delta content is bound
    /// to the holder's declared digest, so pruning local keys it omits is
    /// safe. A plain v1-era merge leaves the stale key in place (the
    /// pre-#240 behavior the issue describes).
    #[tokio::test(start_paused = true)]
    async fn digest_verified_full_serve_prunes_stale_keys() {
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner_id = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        let topic = "kv-240-prune-stale";
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");

        // Owner: checkpoint-less, holding only k_live.
        let mut owned = KvStore::new(
            store_id(1),
            "log".to_string(),
            owner_id,
            AccessPolicy::Signed,
        )
        .expect("kv store");
        owned
            .put(
                "k_live".to_string(),
                b"v".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("owner put");

        // Stale replica: k_live (byte-identical, from the owner's own full
        // delta) PLUS k_stale, an obsolete key the owner deleted while the
        // replica was away. Started FIRST so its subscriptions are fully
        // registered before any response can be published (in-process
        // paused-time harness).
        let mut replica = KvStore::new_replica(
            store_id(1),
            String::new(),
            Some(owner_id),
            crate::kv::store::AnchorChannel::Persistence,
        );
        let live_only = {
            let full = owned.full_delta().expect("full delta");
            let (key, (entry, tag)) = full
                .added
                .iter()
                .find(|(k, _)| k.as_str() == "k_live")
                .expect("k_live in full delta");
            let mut d = KvStoreDelta::new(1);
            d.added.insert(key.clone(), (entry.clone(), *tag));
            d
        };
        replica
            .merge_delta(&live_only, peer(1), Some(&owner_id))
            .expect("seed k_live");
        replica
            .put(
                "k_stale".to_string(),
                b"obsolete".to_vec(),
                "text/plain".to_string(),
                peer(2),
            )
            .expect("seed stale key");
        let joiner = KvStoreSync::new(
            replica,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(agent(2)),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");
        let mut probe = pubsub.subscribe(side.clone()).await;

        let owner_sync = KvStoreSync::new(
            owned,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(owner_id),
        )
        .expect("owner sync");
        owner_sync.start().await.expect("start owner");

        // The verified adopt must remove the stale key while k_live stays.
        let mut pruned = false;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let s = joiner.read().await;
            if s.get("k_stale").is_none() && s.get("k_live").is_some() {
                pruned = true;
                break;
            }
        }
        assert!(
            pruned,
            "the digest-verified full serve must prune the stale key \
             (checkpoint-less deletion cold-sync)"
        );

        // And convergence follows: local state now equals the declared
        // digest, so the requester falls silent.
        tokio::time::sleep(Duration::from_secs(160)).await;
        drain_state_requests(&mut probe, peer(2)).await;
        let mut relapse = 0;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_secs(30)).await;
            relapse += drain_state_requests(&mut probe, peer(2)).await;
        }
        assert_eq!(relapse, 0, "the requester must stop once the digests match");
    }

    /// WHY (issue #240, residual 3 — genuinely-empty chatter): the v1 rule
    /// kept every empty checkpoint-less replica requesting forever (~1
    /// side-topic message per 5 minutes) because an empty non-owner holder
    /// had to stay silent. The v2 digest of the empty set is universally
    /// computable, so an empty holder can now declare authoritative
    /// emptiness ANY empty requester verifies locally — two empty replicas
    /// converging on empty is verifiably CORRECT, not false convergence.
    #[tokio::test(start_paused = true)]
    async fn empty_holder_v2_marker_terminates_empty_requester() {
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner_id = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        let topic = "kv-240-empty-silence";
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");

        // Both EMPTY non-owner replicas anchored on the (offline) owner.
        let joiner = KvStoreSync::new(
            KvStore::new_replica(
                store_id(1),
                String::new(),
                Some(owner_id),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(agent(2)),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");
        let holder = KvStoreSync::new(
            KvStore::new_replica(
                store_id(1),
                String::new(),
                Some(owner_id),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(agent(3)),
        )
        .expect("holder sync");
        holder.start().await.expect("start holder");
        let mut probe = pubsub.subscribe(side.clone()).await;

        // Warm-up: the front burst fires and the empty holder's v2
        // declarations arrive; convergence should follow within a few tail
        // checks.
        tokio::time::sleep(Duration::from_secs(160)).await;
        drain_state_requests(&mut probe, peer(2)).await;
        let mut late = 0;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_secs(30)).await;
            late += drain_state_requests(&mut probe, peer(2)).await;
        }
        assert_eq!(
            late, 0,
            "an empty holder's verifiable digest must terminate the empty \
             requester's tail (genuinely-empty stores converge silently)"
        );
        let counters = holder.state_sync_snapshot();
        assert!(counters.requests_received > 0);
        assert!(counters.requests_answered > 0);
        assert_eq!(counters.rejected_no_retained, 0);
    }

    /// WHY: wire compatibility is additive — a fleet with only v1 (older)
    /// responders must behave exactly as before: a v1 marker plus local
    /// state converges the requester. The v2 machinery must not require
    /// v2 markers to make progress against old peers.
    #[tokio::test(start_paused = true)]
    async fn v1_marker_from_old_peer_still_converges() {
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner_id = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        let topic = "kv-240-v1-compat";
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");

        let joiner = KvStoreSync::new(
            KvStore::new_replica(
                store_id(1),
                String::new(),
                Some(owner_id),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(agent(2)),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");
        let mut probe = pubsub.subscribe(side.clone()).await;

        // An "old peer" answers a request: full delta on the main topic,
        // v1 StateServed marker on the side topic — never a v2 marker.
        tokio::time::sleep(Duration::from_secs(20)).await;
        let mut owned = KvStore::new(
            store_id(1),
            "log".to_string(),
            owner_id,
            AccessPolicy::Signed,
        )
        .expect("kv store");
        owned
            .put(
                "k1".to_string(),
                b"v1".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("k1");
        let full = owned.full_delta().expect("full delta");
        let encoded = encode_delta(peer(1), &full).expect("encode full");
        pubsub
            .publish(topic.to_string(), bytes::Bytes::from(encoded))
            .await
            .expect("publish full delta");
        let marker = KvSyncMessage::StateServed {
            responder: peer(1),
            empty: false,
            checkpoint_seq: None,
        };
        let marker_bytes = bincode::serialize(&marker).expect("serialize v1 marker");
        pubsub
            .publish(side.clone(), bytes::Bytes::from(marker_bytes))
            .await
            .expect("publish v1 marker");

        let mut recovered = false;
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if joiner.read().await.get("k1").is_some() {
                recovered = true;
                break;
            }
        }
        assert!(recovered, "the old peer's full delta must merge");

        // Weak-evidence convergence: v1 marker + local state ⇒ the tail stops.
        tokio::time::sleep(Duration::from_secs(160)).await;
        drain_state_requests(&mut probe, peer(2)).await;
        let mut late = 0;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_secs(30)).await;
            late += drain_state_requests(&mut probe, peer(2)).await;
        }
        assert_eq!(
            late, 0,
            "v1 evidence from an old peer must still converge the requester"
        );
    }

    /// WHY: a v2 marker whose digest does not correspond to any state the
    /// requester can hold (forged or corrupt) must NEVER converge it — the
    /// digest is self-verifying, so a bad declaration can only delay, never
    /// cause, convergence. Nor may it wedge later recovery: a genuine
    /// holder's fresh declaration replaces the bad one (per-responder
    /// latest-wins).
    #[tokio::test(start_paused = true)]
    async fn tampered_digest_is_rejected_and_does_not_wedge_recovery() {
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner_id = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        let topic = "kv-240-tampered";
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");

        let joiner = KvStoreSync::new(
            KvStore::new_replica(
                store_id(1),
                String::new(),
                Some(owner_id),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(agent(2)),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");
        let mut probe = pubsub.subscribe(side.clone()).await;

        // The tampered marker: a random digest no real state can match.
        let marker = KvSyncMessage::StateServedV2 {
            responder: peer(1),
            digest: [0xAB; 32],
            entry_count: 2,
        };
        let bytes = bincode::serialize(&marker).expect("serialize marker");
        pubsub
            .publish(side.clone(), bytes::Bytes::from(bytes))
            .await
            .expect("publish tampered marker");

        // The requester keeps asking: its (empty) local digest can never
        // equal the forged declaration.
        let mut requests = 0;
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_secs(30)).await;
            requests += drain_state_requests(&mut probe, peer(2)).await;
        }
        assert!(
            requests > 0,
            "a tampered digest must not converge the requester"
        );
        assert!(
            joiner.read().await.is_empty(),
            "no state can have been adopted from a forged declaration"
        );

        // The genuine holder appears; its fresh declaration replaces the
        // tampered one (per-responder latest-wins) and recovery completes.
        let mut owned = KvStore::new(
            store_id(1),
            "log".to_string(),
            owner_id,
            AccessPolicy::Signed,
        )
        .expect("kv store");
        owned
            .put(
                "k1".to_string(),
                b"v1".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("k1");
        let owner_sync = KvStoreSync::new(
            owned,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(owner_id),
        )
        .expect("owner sync");
        owner_sync.start().await.expect("start owner");

        let mut recovered = false;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if joiner.read().await.get("k1").is_some() {
                recovered = true;
                break;
            }
        }
        assert!(
            recovered,
            "a tampered marker must not wedge recovery from a genuine holder"
        );
    }

    /// WHY (F1, fix-loop — delete+recreate wedge): `KvEntry::merge`
    /// preserves the EARLIEST `created_at`, so a replica holding the
    /// original entry and an owner that deleted+re-created the key
    /// permanently disagree on `created_at`. A served digest committing it
    /// could never match and the requester would wedge at capped cadence
    /// forever. The digest excludes `created_at` (merge-converged fields
    /// only), so the re-created key converges.
    #[tokio::test(start_paused = true)]
    async fn recreated_key_converges_after_owner_delete_and_recreate() {
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner_id = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        let topic = "kv-240-recreate";
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");

        // The ORIGINAL entry, as the replica synced it before going offline.
        let mut owned = KvStore::new(
            store_id(1),
            "log".to_string(),
            owner_id,
            AccessPolicy::Signed,
        )
        .expect("kv store");
        owned
            .put(
                "k".to_string(),
                b"v1".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("original put");
        // Age the replica's copy deterministically: even in the same
        // wall-clock millisecond, the replica's created/updated timestamps
        // are strictly older than the re-created entry's.
        let mut aged = owned.get("k").expect("original entry").clone();
        aged.created_at -= 10_000;
        aged.updated_at -= 10_000;

        // The owner DELETES and RE-CREATES the key while the replica is
        // away: the owner's entry now carries a fresh created_at.
        owned.remove("k").expect("owner delete");
        owned
            .put(
                "k".to_string(),
                b"v2".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("owner recreate");

        // The replica returns holding the ORIGINAL (aged) entry.
        let mut replica = KvStore::new_replica(
            store_id(1),
            String::new(),
            Some(owner_id),
            crate::kv::store::AnchorChannel::Persistence,
        );
        let mut seed = KvStoreDelta::new(1);
        seed.added.insert("k".to_string(), (aged, (peer(1), 1)));
        replica
            .merge_delta(&seed, peer(1), Some(&owner_id))
            .expect("seed original entry");
        let joiner = KvStoreSync::new(
            replica,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(agent(2)),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");
        let mut probe = pubsub.subscribe(side.clone()).await;
        let owner_sync = KvStoreSync::new(
            owned,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(owner_id),
        )
        .expect("owner sync");
        owner_sync.start().await.expect("start owner");

        // The re-created value must arrive…
        let mut recovered = false;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if joiner.read().await.get("k").map(|e| e.value.clone()) == Some(b"v2".to_vec()) {
                recovered = true;
                break;
            }
        }
        assert!(recovered, "the re-created entry must merge");

        // …and the requester must CONVERGE, not wedge on the created_at
        // mismatch (the pre-fix failure mode).
        tokio::time::sleep(Duration::from_secs(160)).await;
        drain_state_requests(&mut probe, peer(2)).await;
        let mut relapse = 0;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_secs(30)).await;
            relapse += drain_state_requests(&mut probe, peer(2)).await;
        }
        assert_eq!(
            relapse, 0,
            "a delete+recreate must not wedge the requester on created_at"
        );
    }

    /// WHY (F2, fix-loop — multi-writer truncation): absence from a
    /// verified serve proves deletion ONLY when the sender is the sole
    /// possible content author. In an Allowlisted store the owner's serve
    /// can be legitimately incomplete about co-writers' keys, so the adopt
    /// must NOT prune there — otherwise an owner-only serve truncates an
    /// allowlisted writer's legitimate key during the bootstrap window.
    #[tokio::test(start_paused = true)]
    async fn allowlisted_writer_key_survives_owner_only_serve() {
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner_id = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));
        let topic = "kv-240-allowlisted";
        let writer = agent(7);

        // Owner: Allowlisted, holding only k_owner.
        let mut owned = KvStore::new(
            store_id(1),
            "log".to_string(),
            owner_id,
            AccessPolicy::Allowlisted,
        )
        .expect("kv store");
        owned.allow_writer(writer, &owner_id).expect("allow writer");
        owned
            .put(
                "k_owner".to_string(),
                b"v".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("owner put");

        // Replica: anchored on the owner and already POLICY-AWARE (a
        // restored replica has the allowlist persisted; the merge below
        // requires it — under the Signed default the writer's key would be
        // rejected outright). It holds k_owner (aged copy from the owner's
        // own delta — the serve must refresh its updated_at, proving the
        // verified adopt path actually ran) and k_writer, written by the
        // allowlisted writer, which the owner has NOT merged.
        let mut replica = KvStore::new_replica(
            store_id(1),
            String::new(),
            Some(owner_id),
            crate::kv::store::AnchorChannel::Persistence,
        );
        replica
            .learn_ownership(
                owner_id,
                AccessPolicy::Allowlisted,
                owned.policy_version(),
                &owner_id,
            )
            .expect("learn policy");
        // The replica must also know the allowlist itself (learned via
        // owner-gated deltas in production) or the writer's key merge is
        // rejected by access control.
        replica
            .allow_writer(writer, &owner_id)
            .expect("learn allowlist");
        let k_owner_seed = {
            let full = owned.full_delta().expect("full delta");
            let (key, (entry, tag)) = full
                .added
                .iter()
                .find(|(k, _)| k.as_str() == "k_owner")
                .expect("k_owner in full delta");
            let mut aged = entry.clone();
            aged.created_at -= 10_000;
            aged.updated_at -= 10_000;
            let mut d = KvStoreDelta::new(1);
            d.added.insert(key.clone(), (aged, *tag));
            d
        };
        replica
            .merge_delta(&k_owner_seed, peer(1), Some(&owner_id))
            .expect("seed k_owner");
        let writer_entry = KvEntry::new(
            "k_writer".to_string(),
            b"w".to_vec(),
            "text/plain".to_string(),
        );
        let mut writer_delta = KvStoreDelta::new(2);
        writer_delta
            .added
            .insert("k_writer".to_string(), (writer_entry, (peer(7), 1)));
        replica
            .merge_delta(&writer_delta, peer(7), Some(&writer))
            .expect("seed k_writer");
        let owner_updated_at = owned.get("k_owner").expect("owner entry").updated_at;

        let joiner = KvStoreSync::new(
            replica,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(2),
            Some(agent(2)),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");
        let owner_sync = KvStoreSync::new(
            owned,
            Arc::clone(&pubsub),
            topic.to_string(),
            peer(1),
            Some(owner_id),
        )
        .expect("owner sync");
        owner_sync.start().await.expect("start owner");

        // Drive several serve windows (the requester keeps asking — its
        // digest {k_owner,k_writer} never matches the owner's {k_owner}
        // declaration until the owner absorbs the co-write).
        let mut serve_landed = false;
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let s = joiner.read().await;
            assert!(
                s.get("k_writer").is_some(),
                "an owner-only serve must NOT prune an allowlisted writer's key"
            );
            if s.get("k_owner").map(|e| e.updated_at) == Some(owner_updated_at) {
                serve_landed = true;
            }
        }
        assert!(
            serve_landed,
            "the owner's verified serve must have merged (aged entry refreshed)"
        );
    }

    /// WHY (F3, fix-loop — tombstone + hardcoded-tag deadlock): the adopt's
    /// prune is a local observe-remove, tombstoning the tags a previous
    /// full delta used. With a hardcoded synthetic tag, a later serve
    /// re-adding the same key would be silently rejected forever. Full
    /// deltas now mint FRESH tags, so a re-served key is accepted.
    #[test]
    fn pruned_key_is_accepted_when_re_served_with_fresh_tags() {
        let owner = agent(1);
        let mut holder = KvStore::new(store_id(1), "log".to_string(), owner, AccessPolicy::Signed)
            .expect("kv store");
        holder
            .put(
                "k_live".to_string(),
                b"v".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put live");
        holder
            .put(
                "k_doomed".to_string(),
                b"x".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put doomed");

        // The replica absorbs a first full serve (both keys).
        let mut replica = KvStore::new_replica(
            store_id(1),
            String::new(),
            Some(owner),
            crate::kv::store::AnchorChannel::RestParam,
        );
        let s1 = holder.full_delta().expect("full delta");
        replica
            .merge_delta(&s1, peer(1), Some(&owner))
            .expect("serve 1");
        assert!(replica.get("k_doomed").is_some());

        // The holder deletes the key; the next VERIFIED serve prunes it
        // (tombstoning the first serve's synthetic tag locally).
        holder.remove("k_doomed").expect("delete");
        let s2 = holder.full_delta().expect("full delta");
        assert_eq!(
            s2.served_digest(&store_id(1)),
            Some(holder.served_digest()),
            "the serve must carry the holder's declared digest"
        );
        replica
            .merge_delta(&s2, peer(1), Some(&owner))
            .expect("serve 2");
        assert_eq!(replica.prune_to_served_set(&s2), 1);
        assert!(replica.get("k_doomed").is_none());

        // The holder RE-ADDS the key: a later serve must be accepted —
        // pre-fix, its synthetic tag was tombstoned by the prune and the
        // re-add silently dropped.
        holder
            .put(
                "k_doomed".to_string(),
                b"y".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("re-add");
        let s3 = holder.full_delta().expect("full delta");
        replica
            .merge_delta(&s3, peer(1), Some(&owner))
            .expect("serve 3");
        let entry = replica
            .get("k_doomed")
            .expect("a re-served key must be accepted after a prune");
        assert_eq!(entry.value, b"y");
    }

    /// A replayed owner's old full serve must not prune an already adopted
    /// checkpoint, including after restart. Exercise BOTH pubsub listener loops:
    /// the side-topic declaration arrives before the main-topic stale snapshot.
    #[tokio::test(start_paused = true)]
    async fn stale_checkpoint_full_serve_cannot_prune_newer_state_across_restart() {
        use crate::kv::store::{
            content_root, make_owner_checkpoint, AnchorChannel, OwnerCheckpointParams,
        };

        fn checkpointed(
            store: &KvStore,
            kp: &crate::identity::AgentKeypair,
            seq: u64,
        ) -> KvStoreDelta {
            let mut delta = store.full_delta().expect("full delta");
            delta.owner_checkpoint = Some(
                make_owner_checkpoint(OwnerCheckpointParams {
                    topic: "kv-stale-checkpoint-prune",
                    store_id: store.id(),
                    secret_key: kp.secret_key(),
                    public_key: kp.public_key(),
                    policy: store.policy(),
                    policy_version: store.policy_version(),
                    checkpoint_seq: seq,
                    content_root: content_root(store.id(), store.name(), &store.checkpoint_pairs()),
                    timestamp: 0,
                })
                .expect("checkpoint"),
            );
            delta
        }

        async fn publish(pubsub: &PubSubManager, topic: &str, delta: &KvStoreDelta) {
            pubsub
                .publish(
                    topic.to_string(),
                    bytes::Bytes::from(encode_delta(peer(1), delta).expect("encode")),
                )
                .await
                .expect("publish delta");
        }

        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner = kp.agent_id();
        let signing = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, signing).expect("pubsub"));
        let topic = "kv-stale-checkpoint-prune";
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let mut origin = KvStore::new(store_id(1), "S".into(), owner, AccessPolicy::Signed)
            .expect("owner store");
        origin
            .put(
                "prejoin".into(),
                b"one".to_vec(),
                "text/plain".into(),
                peer(1),
            )
            .expect("prejoin");
        let mut stale = checkpointed(&origin, &kp, 1);
        for key in ["live", "offline"] {
            origin
                .put(
                    key.into(),
                    key.as_bytes().to_vec(),
                    "text/plain".into(),
                    peer(1),
                )
                .expect("put");
        }
        let mut current = checkpointed(&origin, &kp, 3);
        let temp = tempfile::tempdir().expect("snapshot directory");
        let snapshot = temp.path().join("replica.bin");
        let mut restored = None;

        for round in 0..2 {
            let replica = restored.take().unwrap_or_else(|| {
                KvStore::new_replica(
                    store_id(1),
                    String::new(),
                    Some(owner),
                    AnchorChannel::RestParam,
                )
            });
            let sync = KvStoreSync::new(
                replica,
                Arc::clone(&pubsub),
                topic.into(),
                peer(2),
                Some(agent(2)),
            )
            .expect("replica sync");
            sync.set_persist_path(snapshot.clone());
            sync.start().await.expect("start");
            current.version += 10; // fresh delivery, including same-checkpoint replay after restart
            publish(&pubsub, topic, &current).await;
            for _ in 0..100 {
                if sync.read().await.highest_checkpoint_seq == 3 + round {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(sync.read().await.highest_checkpoint_seq, 3 + round);

            // An authenticated OwnerAnnounce follows the marker on the SAME
            // side-topic queue. Observing its version proves the declaration
            // was consumed; no arbitrary sleep substitutes for that ordering.
            for message in [
                KvSyncMessage::StateServedV2 {
                    responder: peer(1),
                    digest: stale.served_digest(&store_id(1)).expect("full digest"),
                    entry_count: 1,
                },
                KvSyncMessage::OwnerAnnounce {
                    owner,
                    policy: AccessPolicy::Signed,
                    policy_version: 100 + round,
                },
            ] {
                pubsub
                    .publish(
                        side.clone(),
                        bytes::Bytes::from(bincode::serialize(&message).expect("side message")),
                    )
                    .await
                    .expect("publish side");
            }
            for _ in 0..100 {
                if sync.read().await.policy_version() == 100 + round {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(sync.read().await.policy_version(), 100 + round);
            stale.version += 1;
            publish(&pubsub, topic, &stale).await;
            // Current-checkpoint replay must also remain harmless.
            current.version += 10;
            publish(&pubsub, topic, &current).await;
            let barrier_key = format!("barrier-{round}");
            let mut barrier = KvStoreDelta::new(1000 + round);
            barrier.added.insert(
                barrier_key.clone(),
                (
                    KvEntry::new(
                        barrier_key.clone(),
                        b"barrier".to_vec(),
                        "text/plain".into(),
                    ),
                    (peer(1), 1000 + round),
                ),
            );
            publish(&pubsub, topic, &barrier).await;
            for _ in 0..100 {
                if sync.read().await.get(&barrier_key).is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            {
                let state = sync.read().await;
                assert!(
                    state.get(&barrier_key).is_some(),
                    "main-topic ordering barrier"
                );
                assert!(
                    state.get("live").is_some(),
                    "stale serve must not erase newer live data"
                );
                if round == 0 {
                    assert!(
                        state.get("offline").is_some(),
                        "stale serve must not erase recovered offline data"
                    );
                }
                assert_eq!(state.highest_checkpoint_seq, 3 + round);
            }

            // Positive control: a newer genuine owner checkpoint still performs
            // authoritative deletion, removing both the named key and barrier.
            let deleted = if round == 0 { "offline" } else { "live" };
            origin.remove(deleted).expect("owner deletion");
            current = checkpointed(&origin, &kp, 4 + round);
            publish(&pubsub, topic, &current).await;
            for _ in 0..100 {
                if sync.read().await.highest_checkpoint_seq == 4 + round {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            {
                let state = sync.read().await;
                assert_eq!(state.highest_checkpoint_seq, 4 + round);
                assert!(
                    state.get(deleted).is_none(),
                    "new checkpoint deletion must apply"
                );
                assert!(
                    state.get(&barrier_key).is_none(),
                    "new checkpoint replaces complete set"
                );
                assert!(state.get("prejoin").is_some());
            }
            sync.persist().await.expect("persist");
            sync.cancel_sync();
            restored = load_snapshot(&snapshot).expect("reload");
            assert_eq!(
                restored.as_ref().expect("snapshot").highest_checkpoint_seq,
                4 + round
            );
        }
    }

    /// #2110 item 2 responder-loop fixture: P holds `k = one` and has
    /// refused the images of Q and R, so their back-off windows are open.
    /// Q's store has the same OR-Set and `k = two`.
    struct BeaconFixture {
        pubsub: Arc<PubSubManager>,
        p_sync: KvStoreSync,
        q_store: KvStore,
        q_kp: AgentKeypair,
        r_kp: AgentKeypair,
        contexts: Vec<Arc<GssKvSecureContext>>,
        orset: [u8; 32],
    }

    const BEACON_TOPIC_2110: &str = "group/private/beacon-2110";

    async fn beacon_fixture() -> BeaconFixture {
        let node = make_node().await;
        let pubsub = Arc::new(PubSubManager::new(node, test_signing()).expect("pubsub"));
        let (p_kp, q_kp, r_kp) = (
            AgentKeypair::generate().expect("p"),
            AgentKeypair::generate().expect("q"),
            AgentKeypair::generate().expect("r"),
        );
        let (p, q, r) = (p_kp.agent_id(), q_kp.agent_id(), r_kp.agent_id());
        let (_, contexts, group_id) = encrypted_group(&[p, q, r]);
        let p_sync = make_encrypted_sync(
            BEACON_TOPIC_2110,
            Arc::clone(&pubsub),
            40,
            p,
            p,
            &p_kp,
            contexts[0].clone(),
            group_id,
            peer(1),
        )
        .await;
        p_sync
            .write()
            .await
            .put(
                "k".to_string(),
                b"one".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
        let mut q_store = p_sync.read().await.clone();
        q_store.entries_mut_for_test().insert(
            "k".to_string(),
            KvEntry::new("k".to_string(), b"two".to_vec(), "text/plain".to_string()),
        );
        {
            let mut store = p_sync.write().await;
            store.refuse_image_source_for_test(q);
            store.refuse_image_source_for_test(r);
        }
        let orset = p_sync.read().await.orset_digest().expect("orset");
        assert_eq!(q_store.orset_digest().expect("q orset"), orset);
        assert_ne!(q_store.served_digest(), p_sync.read().await.served_digest());
        BeaconFixture {
            pubsub,
            p_sync,
            q_store,
            q_kp,
            r_kp,
            contexts,
            orset,
        }
    }

    impl BeaconFixture {
        async fn beacon(&self, author: usize, digest: [u8; 32], orset_digest: [u8; 32]) {
            let kp = if author == 1 { &self.q_kp } else { &self.r_kp };
            let signing = Arc::new(AuthorSigning::from_keypair(kp).expect("signing"));
            let context = self.contexts[author].clone() as SharedKvSecureContext;
            let beacon = KvSyncMessage::StateDigestBeacon {
                digest,
                entry_count: 1,
                orset_digest: Some(orset_digest),
            };
            let bytes = KvStoreSync::seal_control_message(
                &context,
                None,
                &signing,
                &store_id(40),
                peer(3),
                &beacon,
            )
            .await
            .expect("sealed beacon");
            self.pubsub
                .publish(
                    format!("{BEACON_TOPIC_2110}{STATE_SYNC_TOPIC_SUFFIX}"),
                    bytes::Bytes::from(bytes),
                )
                .await
                .expect("publish beacon");
        }

        fn counters(&self) -> (u64, u64) {
            let snap = self.p_sync.state_sync_snapshot();
            (
                snap.digest_beacon_divergences,
                snap.digest_beacon_wakes_deferred,
            )
        }

        async fn wait_for(&self, want: (u64, u64)) {
            tokio::time::timeout(Duration::from_secs(10), async {
                while self.counters() != want {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("counters {:?}, want {want:?}", self.counters()));
        }
    }

    /// Through the real responder loop: Q's beacon with P's OR-Set digest
    /// and a different content digest wakes P's repair inside Q's back-off
    /// window, and P converges on Q's newer value; R's beacon with another
    /// OR-Set digest is deferred.
    #[tokio::test]
    async fn a_value_only_beacon_wakes_the_repair_and_the_values_converge() {
        let f = beacon_fixture().await;
        let mut q_sync = KvStoreSync::new(
            f.q_store.clone(),
            Arc::clone(&f.pubsub),
            BEACON_TOPIC_2110.to_string(),
            peer(2),
            Some(f.q_kp.agent_id()),
        )
        .expect("q sync");
        q_sync.set_secure_context(f.contexts[1].clone(), None);
        q_sync.set_author_signing(AuthorSigning::from_keypair(&f.q_kp).expect("q signing"));
        f.p_sync.start().await.expect("start p");
        q_sync.start().await.expect("start q");
        tokio::time::sleep(Duration::from_millis(100)).await;

        let base = f.counters();
        f.beacon(2, [0xB1; 32], [0xEE; 32]).await;
        f.wait_for((base.0, base.1 + 1)).await;
        f.beacon(1, f.q_store.served_digest(), f.orset).await;
        f.wait_for((base.0 + 1, base.1 + 1)).await;

        let converged = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let value = f.p_sync.read().await.get("k").map(|e| e.value.clone());
                if value.as_deref() == Some(b"two".as_slice()) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(
            converged.is_ok(),
            "P takes Q's newer value through the repair"
        );
        q_sync.stop().await.expect("stop q");
        f.p_sync.stop().await.expect("stop p");
    }

    /// Moves the tokio clock past the wake gate's per-author gap without a
    /// real-time wait. The back-off windows run on the wall clock, so they
    /// stay open.
    async fn pass_the_wake_gate_gap() {
        tokio::time::pause();
        tokio::time::advance(KEY_GAP_REPAIR_RETRY_AFTER + Duration::from_millis(500)).await;
        tokio::time::resume();
    }

    /// Through the real responder loop: a second OR-Set-matching beacon
    /// from Q in the same back-off window is deferred, even after the wake
    /// gate's per-author gap has passed. Q does not serve here, so nothing
    /// clears Q's back-off.
    #[tokio::test]
    async fn a_second_matching_beacon_in_one_backoff_window_is_deferred() {
        let f = beacon_fixture().await;
        f.p_sync.start().await.expect("start p");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let base = f.counters();
        f.beacon(1, [0xA1; 32], f.orset).await;
        f.wait_for((base.0 + 1, base.1)).await;
        pass_the_wake_gate_gap().await;
        assert!(
            !f.p_sync.read().await.image_retry_due(&f.q_kp.agent_id()),
            "precondition: still inside Q's back-off window"
        );
        f.beacon(1, [0xA2; 32], f.orset).await;
        f.wait_for((base.0 + 1, base.1 + 1)).await;
        f.p_sync.stop().await.expect("stop p");
    }

    /// Through the real responder loop: a matching beacon that the wake
    /// gate defers does not spend the window's one skip. Q wakes P once
    /// outside a back-off, then P refuses Q again: Q's matching beacon
    /// inside the gate's per-author gap is deferred, and the next one after
    /// the gap wakes.
    #[tokio::test]
    async fn a_gate_deferred_beacon_keeps_the_orset_skip() {
        let f = beacon_fixture().await;
        let q = f.q_kp.agent_id();
        f.p_sync.write().await.clear_image_source_for_test(&q);
        f.p_sync.start().await.expect("start p");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let base = f.counters();
        f.beacon(1, [0xC1; 32], [0xEE; 32]).await;
        f.wait_for((base.0 + 1, base.1)).await;
        f.p_sync.write().await.refuse_image_source_for_test(q);
        f.beacon(1, [0xC2; 32], f.orset).await;
        f.wait_for((base.0 + 1, base.1 + 1)).await;
        pass_the_wake_gate_gap().await;
        f.beacon(1, [0xC3; 32], f.orset).await;
        f.wait_for((base.0 + 2, base.1 + 1)).await;
        f.p_sync.stop().await.expect("stop p");
    }

    // ------------------------------------------------------------------
    // Issue #2502: post-convergence digest-beacon repair for plain Signed KV stores
    // ------------------------------------------------------------------

    /// Forward locally published frames (`raw_envelope.is_some()`) from `src`
    /// to `dst` while `partitioned` is false. Frames delivered via
    /// `deliver_terminal_local` have `raw_envelope == None`, so bidirectional
    /// bridges never echo-loop; frames published while partitioned are dropped
    /// without buffering (simulating a cut beyond idle and message-cache age).
    async fn spawn_partition_bridge(
        src: Arc<PubSubManager>,
        dst: Arc<PubSubManager>,
        topics: &[String],
        partitioned: Arc<std::sync::atomic::AtomicBool>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let mut handles = Vec::with_capacity(topics.len());
        let seq = Arc::new(std::sync::atomic::AtomicU64::new(1));
        for topic in topics {
            let mut sub = src.subscribe(topic.clone()).await;
            let dst = Arc::clone(&dst);
            let partitioned = Arc::clone(&partitioned);
            let cancel = cancel.clone();
            let seq = Arc::clone(&seq);
            let topic_id = saorsa_gossip_types::TopicId::from_entity(topic.as_bytes());
            handles.push(tokio::spawn(async move {
                loop {
                    let msg = tokio::select! {
                        biased;
                        () = cancel.cancelled() => return,
                        msg = sub.recv() => msg,
                    };
                    let Some(msg) = msg else {
                        return;
                    };
                    if msg.raw_envelope.is_none() || partitioned.load(Ordering::Relaxed) {
                        continue;
                    }
                    let (Some(sender), Some(pk)) = (msg.sender, msg.sender_public_key) else {
                        continue;
                    };
                    let n = seq.fetch_add(1, Ordering::Relaxed);
                    let mut msg_id = [0u8; 32];
                    msg_id[..8].copy_from_slice(&n.to_le_bytes());
                    let _ = dst
                        .deliver_terminal_local(topic_id, sender, pk, msg.payload, msg_id)
                        .await;
                }
            }));
        }
        handles
    }

    async fn put_and_publish(
        sync: &KvStoreSync,
        local_peer: PeerId,
        key: &str,
        value: Vec<u8>,
        seq: u64,
    ) {
        let delta = {
            let mut s = sync.write().await;
            s.put(key.to_string(), value, "text/plain".to_string(), local_peer)
                .expect("put");
            let entry = s.get(key).expect("entry").clone();
            KvStoreDelta::for_put(
                key.to_string(),
                entry,
                (local_peer, seq),
                saorsa_gossip_crdt_sync::DeltaCrdt::version(&*s),
            )
        };
        sync.publish_delta(local_peer, delta)
            .await
            .expect("publish_delta");
    }

    async fn remove_and_publish(sync: &KvStoreSync, local_peer: PeerId, key: &str) {
        let delta = {
            let mut s = sync.write().await;
            s.remove(key).expect("remove");
            let mut d = KvStoreDelta::new(saorsa_gossip_crdt_sync::DeltaCrdt::version(&*s));
            d.removed
                .insert(key.to_string(), std::collections::HashSet::new());
            d
        };
        sync.publish_delta(local_peer, delta)
            .await
            .expect("publish_delta");
    }

    #[tokio::test(start_paused = true)]
    async fn plain_signed_partition_reconverges_via_owner_digest_beacon() {
        let kp_w = AgentKeypair::generate().expect("kp_w");
        let kp_e = AgentKeypair::generate().expect("kp_e");
        let (id_w, id_e) = (kp_w.agent_id(), kp_e.agent_id());
        let pubsub_w = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_w)),
            )
            .expect("pubsub_w"),
        );
        let pubsub_e = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_e)),
            )
            .expect("pubsub_e"),
        );

        let topic_west = "kv-2502-west".to_string();
        let topic_east = "kv-2502-east".to_string();
        let all_topics = vec![
            topic_west.clone(),
            format!("{topic_west}{STATE_SYNC_TOPIC_SUFFIX}"),
            topic_east.clone(),
            format!("{topic_east}{STATE_SYNC_TOPIC_SUFFIX}"),
        ];
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut bridge_handles = spawn_partition_bridge(
            Arc::clone(&pubsub_w),
            Arc::clone(&pubsub_e),
            &all_topics,
            Arc::clone(&partitioned),
            bridge_cancel.clone(),
        )
        .await;
        bridge_handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_e),
                Arc::clone(&pubsub_w),
                &all_topics,
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );

        let west_owner = KvStoreSync::new(
            KvStore::new(
                store_id(251),
                "west".to_string(),
                id_w,
                AccessPolicy::Signed,
            )
            .expect("west owner store"),
            Arc::clone(&pubsub_w),
            topic_west.clone(),
            peer(1),
            Some(id_w),
        )
        .expect("west owner sync");
        let west_replica = KvStoreSync::new(
            KvStore::new_replica(
                store_id(251),
                String::new(),
                Some(id_w),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_e),
            topic_west,
            peer(2),
            Some(id_e),
        )
        .expect("west replica sync");
        let east_owner = KvStoreSync::new(
            KvStore::new(
                store_id(252),
                "east".to_string(),
                id_e,
                AccessPolicy::Signed,
            )
            .expect("east owner store"),
            Arc::clone(&pubsub_e),
            topic_east.clone(),
            peer(2),
            Some(id_e),
        )
        .expect("east owner sync");
        let east_replica = KvStoreSync::new(
            KvStore::new_replica(
                store_id(252),
                String::new(),
                Some(id_e),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_w),
            topic_east,
            peer(1),
            Some(id_w),
        )
        .expect("east replica sync");

        west_owner.start().await.expect("start west owner");
        west_replica.start().await.expect("start west replica");
        east_owner.start().await.expect("start east owner");
        east_replica.start().await.expect("start east replica");

        for (owner, p, prefix) in [(&west_owner, peer(1), "w"), (&east_owner, peer(2), "e")] {
            put_and_publish(owner, p, "init", format!("{prefix}-init").into_bytes(), 1).await;
            put_and_publish(
                owner,
                p,
                "to_delete",
                format!("{prefix}-del").into_bytes(),
                2,
            )
            .await;
        }

        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let w_ok = west_owner.read().await.served_digest()
                    == west_replica.read().await.served_digest()
                    && west_replica.read().await.get("to_delete").is_some();
                let e_ok = east_owner.read().await.served_digest()
                    == east_replica.read().await.served_digest()
                    && east_replica.read().await.get("to_delete").is_some();
                if w_ok && e_ok {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("initial convergence before partition");

        // Let bootstrap finish its discovery slots and park (on origin/main,
        // plain requesters exit permanently here).
        tokio::time::sleep(Duration::from_secs(120)).await;

        // Partition longer than connection idle (30 s) and message-cache window (60 s).
        partitioned.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(300)).await;

        for (owner, p, prefix) in [(&west_owner, peer(1), "w"), (&east_owner, peer(2), "e")] {
            for i in 0..10u64 {
                put_and_publish(
                    owner,
                    p,
                    &format!("post_{i}"),
                    format!("{prefix}-val-{i}").into_bytes(),
                    10 + i,
                )
                .await;
            }
            remove_and_publish(owner, p, "to_delete").await;
        }

        // Wait past the 60 s message-cache window after the writes before healing.
        tokio::time::sleep(Duration::from_secs(90)).await;
        assert!(west_replica.read().await.get("post_0").is_none());
        assert!(west_replica.read().await.get("to_delete").is_some());
        assert!(east_replica.read().await.get("post_0").is_none());
        assert!(east_replica.read().await.get("to_delete").is_some());

        // Heal the partition and assert both stores reconverge (including deletion pruning).
        partitioned.store(false, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(150), async {
            loop {
                let w_ok = {
                    let ow = west_owner.read().await;
                    let rw = west_replica.read().await;
                    ow.served_digest() == rw.served_digest()
                        && rw.get("to_delete").is_none()
                        && (0..10).all(|i| rw.get(&format!("post_{i}")).is_some())
                };
                let e_ok = {
                    let oe = east_owner.read().await;
                    let re = east_replica.read().await;
                    oe.served_digest() == re.served_digest()
                        && re.get("to_delete").is_none()
                        && (0..10).all(|i| re.get(&format!("post_{i}")).is_some())
                };
                if w_ok && e_ok {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("both plain Signed stores must reconverge after partition heal");

        assert!(west_owner.state_sync_snapshot().digest_beacons_sent >= 1);
        assert!(east_owner.state_sync_snapshot().digest_beacons_sent >= 1);
        assert_eq!(west_replica.state_sync_snapshot().digest_beacons_sent, 0);
        assert_eq!(east_replica.state_sync_snapshot().digest_beacons_sent, 0);
        assert!(west_replica.state_sync_snapshot().digest_beacon_divergences >= 1);
        assert!(east_replica.state_sync_snapshot().digest_beacon_divergences >= 1);

        // Allow the 4-slot repair tail to re-park, then verify zero steady-state
        // StateRequests over 180 s of idle time.
        tokio::time::sleep(Duration::from_secs(60)).await;
        let w_reqs_before = west_replica.state_sync_snapshot().requests_sent;
        let e_reqs_before = east_replica.state_sync_snapshot().requests_sent;
        tokio::time::sleep(Duration::from_secs(180)).await;
        assert_eq!(
            west_replica.state_sync_snapshot().requests_sent,
            w_reqs_before,
            "converged west replica must emit zero StateRequests at rest"
        );
        assert_eq!(
            east_replica.state_sync_snapshot().requests_sent,
            e_reqs_before,
            "converged east replica must emit zero StateRequests at rest"
        );

        bridge_cancel.cancel();
        for h in bridge_handles {
            let _ = h.await;
        }
        west_owner.stop().await.expect("stop west owner");
        west_replica.stop().await.expect("stop west replica");
        east_owner.stop().await.expect("stop east owner");
        east_replica.stop().await.expect("stop east replica");
    }

    #[tokio::test(start_paused = true)]
    async fn plain_signed_forged_non_owner_beacon_is_rejected() {
        let kp_w = AgentKeypair::generate().expect("kp_w");
        let kp_e = AgentKeypair::generate().expect("kp_e");
        let kp_rogue = AgentKeypair::generate().expect("kp_rogue");
        let (id_w, id_e) = (kp_w.agent_id(), kp_e.agent_id());
        let pubsub_w = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_w)),
            )
            .expect("pubsub_w"),
        );
        let pubsub_e = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_e)),
            )
            .expect("pubsub_e"),
        );
        let pubsub_rogue = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_rogue)),
            )
            .expect("pubsub_rogue"),
        );

        let topic = "kv-2502-forged".to_string();
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.clone(), side.clone()];
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_w),
            Arc::clone(&pubsub_e),
            &topics,
            Arc::clone(&partitioned),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_e),
                Arc::clone(&pubsub_w),
                &topics,
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_rogue),
                Arc::clone(&pubsub_e),
                std::slice::from_ref(&side),
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );

        let mut owner_store =
            KvStore::new(store_id(253), "w".to_string(), id_w, AccessPolicy::Signed)
                .expect("owner store");
        owner_store
            .put(
                "k1".to_string(),
                b"v1".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed");
        let owner = KvStoreSync::new(
            owner_store,
            Arc::clone(&pubsub_w),
            topic.clone(),
            peer(1),
            Some(id_w),
        )
        .expect("owner sync");
        let replica = KvStoreSync::new(
            KvStore::new_replica(
                store_id(253),
                String::new(),
                Some(id_w),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_e),
            topic,
            peer(2),
            Some(id_e),
        )
        .expect("replica sync");
        owner.start().await.expect("start owner");
        replica.start().await.expect("start replica");

        tokio::time::timeout(Duration::from_secs(60), async {
            while replica.read().await.get("k1").is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("initial convergence");
        tokio::time::sleep(Duration::from_secs(120)).await;

        let reqs_before = replica.state_sync_snapshot().requests_sent;
        let rej_before = replica.state_sync_snapshot().rejected_unauthorized_control;
        let forged = KvSyncMessage::StateDigestBeacon {
            digest: [0xDE; 32],
            entry_count: 99,
            orset_digest: None,
        };
        pubsub_rogue
            .publish(
                side,
                bytes::Bytes::from(bincode::serialize(&forged).expect("serialize forged")),
            )
            .await
            .expect("publish forged");

        tokio::time::timeout(Duration::from_secs(10), async {
            while replica.state_sync_snapshot().rejected_unauthorized_control <= rej_before {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("forged non-owner beacon must increment rejected_unauthorized_control");

        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(replica.state_sync_snapshot().digest_beacon_divergences, 0);
        assert_eq!(replica.state_sync_snapshot().requests_sent, reqs_before);

        bridge_cancel.cancel();
        for h in handles {
            let _ = h.await;
        }
        owner.stop().await.expect("stop owner");
        replica.stop().await.expect("stop replica");
    }

    #[tokio::test(start_paused = true)]
    async fn plain_signed_nonempty_owner_parks_immediately_and_beacons() {
        let kp_w = AgentKeypair::generate().expect("kp_w");
        let kp_e = AgentKeypair::generate().expect("kp_e");
        let (id_w, id_e) = (kp_w.agent_id(), kp_e.agent_id());
        let pubsub_w = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_w)),
            )
            .expect("pubsub_w"),
        );
        let pubsub_e = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_e)),
            )
            .expect("pubsub_e"),
        );
        let topic = "kv-2502-nonempty-owner".to_string();
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.clone(), side.clone()];
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_w),
            Arc::clone(&pubsub_e),
            &topics,
            Arc::clone(&partitioned),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_e),
                Arc::clone(&pubsub_w),
                &topics,
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );

        let mut owner_store = KvStore::new(
            store_id(254),
            "preseeded".to_string(),
            id_w,
            AccessPolicy::Signed,
        )
        .expect("owner store");
        owner_store
            .put(
                "pre_seeded".to_string(),
                b"v0".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("pre-seed");
        let owner = KvStoreSync::new(
            owner_store,
            Arc::clone(&pubsub_w),
            topic.clone(),
            peer(1),
            Some(id_w),
        )
        .expect("owner sync");
        let mut probe = pubsub_w.subscribe(side).await;
        owner.start().await.expect("start owner");

        tokio::time::sleep(Duration::from_secs(40)).await;
        assert_eq!(
            drain_state_requests(&mut probe, peer(1)).await,
            0,
            "non-empty plain Signed owner must send zero startup StateRequests"
        );
        assert_eq!(owner.state_sync_snapshot().requests_sent, 0);
        assert!(
            owner.state_sync_snapshot().digest_beacons_sent >= 1,
            "non-empty plain Signed owner must emit digest beacons within 40 s"
        );

        let replica = KvStoreSync::new(
            KvStore::new_replica(
                store_id(254),
                String::new(),
                Some(id_w),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_e),
            topic,
            peer(2),
            Some(id_e),
        )
        .expect("replica sync");
        replica.start().await.expect("start replica");
        tokio::time::timeout(Duration::from_secs(60), async {
            while replica.read().await.get("pre_seeded").is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("replica bootstrap");
        tokio::time::sleep(Duration::from_secs(120)).await;

        partitioned.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(90)).await;
        put_and_publish(&owner, peer(1), "after_cut", b"v1".to_vec(), 2).await;
        tokio::time::sleep(Duration::from_secs(90)).await;
        partitioned.store(false, Ordering::Relaxed);

        tokio::time::timeout(Duration::from_secs(150), async {
            while replica.read().await.get("after_cut").is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("non-empty owner's beacon must repair partitioned replica");

        bridge_cancel.cancel();
        for h in handles {
            let _ = h.await;
        }
        owner.stop().await.expect("stop owner");
        replica.stop().await.expect("stop replica");
    }

    #[tokio::test(start_paused = true)]
    async fn scheduler_watcher_only_plan_parks_without_emitting_beacons() {
        let mut store = KvStore::new(
            store_id(255),
            "watcher".to_string(),
            agent(1),
            AccessPolicy::Signed,
        )
        .expect("store");
        store
            .put(
                "k".to_string(),
                b"v".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
        let digest = store.served_digest();
        let store = Arc::new(RwLock::new(store));
        let weak_store = Arc::downgrade(&store);
        let evidence = Arc::new(std::sync::Mutex::new(ServedEvidence::default()));
        evidence.lock().expect("evidence").digests.insert(
            peer(1),
            ServedState {
                digest,
                entry_count: 1,
            },
        );
        let active = std::sync::atomic::AtomicBool::new(true);
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let cancel = tokio_util::sync::CancellationToken::new();
        let bootstrap_cancel = tokio_util::sync::CancellationToken::new();
        let (divergence_tx, divergence_rx) = tokio::sync::watch::channel(0u64);
        let context = || RequestSlotContext {
            cancel: &cancel,
            bootstrap_cancel: &bootstrap_cancel,
            stopped: &stopped,
            refresh: None,
            evidence: &evidence,
            store: &weak_store,
            bootstrap_active: &active,
        };

        let mut schedule =
            RequestSlotScheduler::new(None).with_digest_beacon(None, Some(divergence_rx));
        assert!(!schedule.has_beacon_hook());
        for _ in 0..STATE_REQUEST_DISCOVERY_MIN_SLOTS {
            assert!(schedule.next_slot(context()).await);
            schedule.request_published();
        }

        let woke = {
            let parked = schedule.next_slot(context());
            tokio::pin!(parked);
            // Advance past slot 4's delay so the scheduler checks convergence and parks,
            // then stays parked across the rest of the 120 s window.
            let stayed_parked = tokio::time::timeout(Duration::from_secs(120), parked.as_mut())
                .await
                .is_err();
            assert!(
                stayed_parked,
                "watcher-only parked scheduler must park and not emit slots"
            );
            assert!(
                !active.load(Ordering::Relaxed),
                "parking must disarm bootstrap_active"
            );

            // Prove zero periodic wakeups while parked: poll with a counting waker,
            // advance virtual time by 60 s (12 x 5 s refresh ticks), and assert 0 wakes.
            struct CountingWaker(std::sync::atomic::AtomicUsize);
            impl std::task::Wake for CountingWaker {
                fn wake(self: Arc<Self>) {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
                fn wake_by_ref(self: &Arc<Self>) {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
            let wake_counter = Arc::new(CountingWaker(std::sync::atomic::AtomicUsize::new(0)));
            let waker = std::task::Waker::from(Arc::clone(&wake_counter));
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(parked.as_mut().poll(&mut cx).is_pending());
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(
                wake_counter.0.load(Ordering::Relaxed),
                0,
                "parked watcher-only plain loop must suffer zero periodic timer wakeups"
            );

            assert!(divergence_tx.send_if_modified(|e| {
                *e += 1;
                true
            }));
            tokio::time::timeout(Duration::from_secs(5), parked)
                .await
                .expect("divergence signal must wake watcher-only scheduler")
        };
        assert!(woke);
        assert!(active.load(Ordering::Relaxed));
    }

    #[tokio::test(start_paused = true)]
    async fn sealed_parked_scheduler_keeps_fixed_30s_beacon_and_refresh_cadence() {
        let mut store = KvStore::new(
            store_id(230),
            "sealed-cadence".to_string(),
            agent(1),
            AccessPolicy::Signed,
        )
        .expect("store");
        store
            .put(
                "k".to_string(),
                b"v".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("put");
        let digest = store.served_digest();
        let store = Arc::new(RwLock::new(store));
        let weak_store = Arc::downgrade(&store);
        let evidence = Arc::new(std::sync::Mutex::new(ServedEvidence::default()));
        evidence.lock().expect("evidence").digests.insert(
            peer(1),
            ServedState {
                digest,
                entry_count: 1,
            },
        );
        let active = std::sync::atomic::AtomicBool::new(true);
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let cancel = tokio_util::sync::CancellationToken::new();
        let bootstrap_cancel = tokio_util::sync::CancellationToken::new();
        let (_divergence_tx, divergence_rx) = tokio::sync::watch::channel(0u64);
        let beacon_times = Arc::new(std::sync::Mutex::new(Vec::<tokio::time::Instant>::new()));
        let beacon_times_cb = Arc::clone(&beacon_times);
        let hook: DigestBeaconHook = Arc::new(move || {
            beacon_times_cb
                .lock()
                .expect("times")
                .push(tokio::time::Instant::now());
            Box::pin(std::future::ready(()))
        });
        let refresh_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let refresh_cb = Arc::clone(&refresh_calls);
        let refresh_fn: SecureRefreshFn = Arc::new(move || {
            refresh_cb.fetch_add(1, Ordering::Relaxed);
            Box::pin(std::future::ready(()))
        });

        let mut schedule =
            RequestSlotScheduler::new(None).with_digest_beacon(Some(hook), Some(divergence_rx));
        assert!(schedule.has_beacon_hook());
        let context = || RequestSlotContext {
            cancel: &cancel,
            bootstrap_cancel: &bootstrap_cancel,
            stopped: &stopped,
            refresh: Some(&refresh_fn),
            evidence: &evidence,
            store: &weak_store,
            bootstrap_active: &active,
        };
        for _ in 0..STATE_REQUEST_DISCOVERY_MIN_SLOTS {
            assert!(schedule.next_slot(context()).await);
            schedule.request_published();
        }

        let parked = schedule.next_slot(context());
        tokio::pin!(parked);
        let wait_4 = std::future::poll_fn(|cx| {
            if beacon_times.lock().expect("times").len() >= 4 {
                return std::task::Poll::Ready(());
            }
            match parked.as_mut().poll(cx) {
                std::task::Poll::Ready(_) => panic!("sealed parked scheduler exited unexpectedly"),
                std::task::Poll::Pending => {
                    if beacon_times.lock().expect("times").len() >= 4 {
                        std::task::Poll::Ready(())
                    } else {
                        std::task::Poll::Pending
                    }
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(160), wait_4)
            .await
            .expect("sealed scheduler must emit 4 beacons at fixed 30 s spacing");

        let times = beacon_times.lock().expect("times").clone();
        for pair in times.windows(2) {
            let gap = pair[1].duration_since(pair[0]);
            assert!(
                gap >= DIGEST_BEACON_INTERVAL && gap <= DIGEST_BEACON_INTERVAL + Duration::from_secs(5),
                "sealed beacon spacing must stay fixed at ~30 s (no plain idle back-off), got {gap:?}"
            );
        }
        // Once aligned to the 5 s refresh_tick grid, subsequent gaps are exact 30 s.
        for pair in times[1..].windows(2) {
            assert_eq!(
                pair[1].duration_since(pair[0]),
                DIGEST_BEACON_INTERVAL,
                "sealed beacon spacing must remain exact 30 s on the tick grid"
            );
        }
        assert!(
            refresh_calls.load(Ordering::Relaxed) >= 18,
            "sealed parked refresh_tick must keep invoking refresh every 5 s"
        );
    }

    /// Exercises `BeaconWakeGate` damping on repeated owner-attributed beacons
    /// injected via `deliver_terminal_local` (bypasses PubSub signature verification).
    #[tokio::test(start_paused = true)]
    async fn plain_signed_replayed_owner_beacons_are_damped_by_wake_gate() {
        let kp_w = AgentKeypair::generate().expect("kp_w");
        let kp_e = AgentKeypair::generate().expect("kp_e");
        let (id_w, id_e) = (kp_w.agent_id(), kp_e.agent_id());
        let pubsub_w = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_w)),
            )
            .expect("pubsub_w"),
        );
        let pubsub_e = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_e)),
            )
            .expect("pubsub_e"),
        );

        let topic = "kv-2502-replay".to_string();
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.clone(), side.clone()];
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_w),
            Arc::clone(&pubsub_e),
            &topics,
            Arc::clone(&partitioned),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_e),
                Arc::clone(&pubsub_w),
                &topics,
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );

        let mut owner_store = KvStore::new(
            store_id(231),
            "replay".to_string(),
            id_w,
            AccessPolicy::Signed,
        )
        .expect("owner store");
        owner_store
            .put(
                "k1".to_string(),
                b"v1".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed");
        let owner = KvStoreSync::new(
            owner_store,
            Arc::clone(&pubsub_w),
            topic.clone(),
            peer(1),
            Some(id_w),
        )
        .expect("owner sync");
        let replica = KvStoreSync::new(
            KvStore::new_replica(
                store_id(231),
                String::new(),
                Some(id_w),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_e),
            topic,
            peer(2),
            Some(id_e),
        )
        .expect("replica sync");
        owner.start().await.expect("start owner");
        replica.start().await.expect("start replica");

        tokio::time::timeout(Duration::from_secs(60), async {
            while replica.read().await.get("k1").is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("initial convergence");
        tokio::time::sleep(Duration::from_secs(120)).await;
        // Partition owner away so only our injected owner-attributed beacons arrive.
        partitioned.store(true, Ordering::Relaxed);

        let side_id = saorsa_gossip_types::TopicId::from_entity(side.as_bytes());
        let owner_pk = kp_w.public_key().as_bytes().to_vec();
        let deliver_owner_beacon = |digest: [u8; 32], seq: u64| {
            let pubsub_e = Arc::clone(&pubsub_e);
            let owner_pk = owner_pk.clone();
            async move {
                let wire = bincode::serialize(&KvSyncMessage::StateDigestBeacon {
                    digest,
                    entry_count: 1,
                    orset_digest: None,
                })
                .expect("serialize beacon");
                let mut msg_id = [0u8; 32];
                msg_id[..8].copy_from_slice(&seq.to_le_bytes());
                msg_id[31] = 0xEE;
                let _ = pubsub_e
                    .deliver_terminal_local(
                        side_id,
                        id_w,
                        owner_pk,
                        bytes::Bytes::from(wire),
                        msg_id,
                    )
                    .await;
            }
        };

        let before = replica.state_sync_snapshot();
        // 1) Inject the same old owner digest 10 times (past the 16 s
        //    per-author cap, still inside the 300 s pair-suppression window).
        let old_digest = [0x11; 32];
        for i in 0..10u64 {
            deliver_owner_beacon(old_digest, 100 + i).await;
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
        let after_same = replica.state_sync_snapshot();
        assert_eq!(
            after_same.digest_beacon_divergences - before.digest_beacon_divergences,
            1,
            "identical replayed owner beacon must wake at most once per 300 s window"
        );
        assert_eq!(
            after_same.digest_beacon_wakes_deferred - before.digest_beacon_wakes_deferred,
            9,
            "repeated identical replayed beacons must be deferred"
        );

        // 2) Rotate 6 distinct old owner digests inside one 16 s window:
        //    defeats pair damping, but per-author 1/16 s cap allows at most 1 wake.
        let before_rotate = replica.state_sync_snapshot();
        for i in 0..6u64 {
            let mut d = [0x20; 32];
            d[0] = i as u8;
            deliver_owner_beacon(d, 200 + i).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let after_rotate = replica.state_sync_snapshot();
        let rotate_wakes =
            after_rotate.digest_beacon_divergences - before_rotate.digest_beacon_divergences;
        let rotate_deferred =
            after_rotate.digest_beacon_wakes_deferred - before_rotate.digest_beacon_wakes_deferred;
        assert_eq!(
            rotate_wakes, 1,
            "cycling distinct replayed owner digests must be capped at 1 wake per 16 s"
        );
        assert_eq!(rotate_deferred, 5);
        assert_eq!(
            replica.read().await.get("k1").map(|e| e.value.as_slice()),
            Some(b"v1".as_slice()),
            "replayed beacons must never truncate local state"
        );

        bridge_cancel.cancel();
        for h in handles {
            let _ = h.await;
        }
        owner.stop().await.expect("stop owner");
        replica.stop().await.expect("stop replica");
    }

    #[tokio::test(start_paused = true)]
    async fn plain_signed_old_receiver_decodes_and_rejects_new_owner_beacon() {
        let kp_w = AgentKeypair::generate().expect("kp_w");
        let id_w = kp_w.agent_id();
        let pubsub_w = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_w)),
            )
            .expect("pubsub_w"),
        );
        let topic = "kv-2502-old-rx".to_string();
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let mut owner_store = KvStore::new(
            store_id(232),
            "oldrx".to_string(),
            id_w,
            AccessPolicy::Signed,
        )
        .expect("owner store");
        owner_store
            .put(
                "k1".to_string(),
                b"v1".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed");
        let expected_digest = owner_store.served_digest();
        let owner = KvStoreSync::new(
            owner_store,
            Arc::clone(&pubsub_w),
            topic,
            peer(1),
            Some(id_w),
        )
        .expect("owner sync");
        let mut sub = pubsub_w.subscribe(side).await;
        owner.start().await.expect("start owner");

        let unknown_before = crate::wire_compat::unknown_variant_count("KvSyncMessage");
        let payload = tokio::time::timeout(Duration::from_secs(40), async {
            loop {
                let msg = sub.recv().await.expect("sub msg");
                if let Ok(KvSyncMessage::StateDigestBeacon { .. }) =
                    crate::wire_compat::decode_bincode::<KvSyncMessage>(
                        "KvSyncMessage",
                        &msg.payload,
                    )
                {
                    return msg.payload;
                }
            }
        })
        .await
        .expect("new owner must emit a StateDigestBeacon");

        let decoded: KvSyncMessage = crate::wire_compat::decode_bincode("KvSyncMessage", &payload)
            .expect("v0.62/v0.63 decode_bincode must succeed without unknown-variant error");
        assert_eq!(
            crate::wire_compat::unknown_variant_count("KvSyncMessage"),
            unknown_before,
            "decoding a plain-store StateDigestBeacon must not increment wire_compat unknown-variant counter"
        );
        match decoded {
            KvSyncMessage::StateDigestBeacon {
                digest,
                entry_count,
                orset_digest,
            } => {
                assert_eq!(digest, expected_digest);
                assert_eq!(entry_count, 1);
                assert_eq!(orset_digest, None);
            }
            other => panic!("expected StateDigestBeacon, got {other:?}"),
        }

        owner.stop().await.expect("stop owner");
    }

    #[tokio::test(start_paused = true)]
    async fn plain_signed_new_replica_with_old_owner_parks_silently() {
        let kp_w = AgentKeypair::generate().expect("kp_w");
        let kp_e = AgentKeypair::generate().expect("kp_e");
        let (id_w, id_e) = (kp_w.agent_id(), kp_e.agent_id());
        let pubsub_w = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_w)),
            )
            .expect("pubsub_w"),
        );
        let pubsub_e = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_e)),
            )
            .expect("pubsub_e"),
        );

        let topic = "kv-2502-old-owner".to_string();
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.clone(), side.clone()];
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_w),
            Arc::clone(&pubsub_e),
            &topics,
            Arc::clone(&partitioned),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_e),
                Arc::clone(&pubsub_w),
                &topics,
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );

        // Simulated v0.62/v0.63 owner: silence_bootstrap() cancels the requester/beacon
        // loop before start so the owner answers StateRequest with full_delta + StateServedV2
        // while emitting zero StateDigestBeacons.
        let mut old_owner_store = KvStore::new(
            store_id(233),
            "old-owner".to_string(),
            id_w,
            AccessPolicy::Signed,
        )
        .expect("old owner store");
        old_owner_store
            .put(
                "k1".to_string(),
                b"v1".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed");
        let old_owner = KvStoreSync::new(
            old_owner_store,
            Arc::clone(&pubsub_w),
            topic.clone(),
            peer(1),
            Some(id_w),
        )
        .expect("old owner sync");
        old_owner.silence_bootstrap();
        old_owner.start().await.expect("start old owner");

        let replica = KvStoreSync::new(
            KvStore::new_replica(
                store_id(233),
                String::new(),
                Some(id_w),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_e),
            topic,
            peer(2),
            Some(id_e),
        )
        .expect("replica sync");
        replica.start().await.expect("start replica");

        tokio::time::timeout(Duration::from_secs(60), async {
            while replica.read().await.get("k1").is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("new replica must converge from old owner");
        // Allow discovery slots to complete and park.
        tokio::time::sleep(Duration::from_secs(90)).await;

        let snap_before = replica.state_sync_snapshot();
        tokio::time::sleep(Duration::from_secs(300)).await;
        let snap_after = replica.state_sync_snapshot();
        assert_eq!(
            old_owner.state_sync_snapshot().digest_beacons_sent,
            0,
            "simulated old owner must emit zero beacons"
        );
        assert_eq!(
            snap_after.requests_sent, snap_before.requests_sent,
            "new replica parked next to an old owner must send zero StateRequests"
        );
        assert_eq!(snap_after.digest_beacons_sent, 0);
        assert_eq!(snap_after.digest_beacon_divergences, 0);

        bridge_cancel.cancel();
        for h in handles {
            let _ = h.await;
        }
        old_owner.stop().await.expect("stop old owner");
        replica.stop().await.expect("stop replica");
    }

    #[tokio::test(start_paused = true)]
    async fn plain_signed_teardown_765_exits_parked_loops_and_drops_owner_hook() {
        let kp_w = AgentKeypair::generate().expect("kp_w");
        let kp_e = AgentKeypair::generate().expect("kp_e");
        let (id_w, id_e) = (kp_w.agent_id(), kp_e.agent_id());
        let pubsub_w = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_w)),
            )
            .expect("pubsub_w"),
        );
        let pubsub_e = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_e)),
            )
            .expect("pubsub_e"),
        );
        let topic = "kv-2502-teardown-765".to_string();
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.clone(), side];
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_w),
            Arc::clone(&pubsub_e),
            &topics,
            Arc::clone(&partitioned),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_e),
                Arc::clone(&pubsub_w),
                &topics,
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );

        let mut owner_store =
            KvStore::new(store_id(234), "td".to_string(), id_w, AccessPolicy::Signed)
                .expect("owner store");
        owner_store
            .put(
                "k".to_string(),
                b"v".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed");
        let owner = KvStoreSync::new(
            owner_store,
            Arc::clone(&pubsub_w),
            topic.clone(),
            peer(1),
            Some(id_w),
        )
        .expect("owner sync");
        let replica = KvStoreSync::new(
            KvStore::new_replica(
                store_id(234),
                String::new(),
                Some(id_w),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_e),
            topic,
            peer(2),
            Some(id_e),
        )
        .expect("replica sync");
        let owner_exits = owner.loop_exit_tracker();
        let replica_exits = replica.loop_exit_tracker();
        let owner_store_weak = Arc::downgrade(&owner.store);
        let replica_store_weak = Arc::downgrade(&replica.store);

        owner.start().await.expect("start owner");
        replica.start().await.expect("start replica");
        tokio::time::timeout(Duration::from_secs(60), async {
            while replica.read().await.get("k").is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("converge");
        // Advance so both non-empty owner (beacon hook) and non-owner replica (watcher) are parked.
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert!(owner.state_sync_snapshot().digest_beacons_sent >= 1);

        // silence_bootstrap() must immediately terminate the parked non-owner requester loop.
        replica.silence_bootstrap();
        tokio::time::timeout(Duration::from_secs(5), replica_exits.wait_for(1))
            .await
            .expect("silence_bootstrap must exit the parked plain requester loop");

        // Full teardown via stop() + drop must terminate all 3 loops on both sides and release
        // the stores (proving the owner's beacon hook holds no strong reference).
        replica.stop().await.expect("stop replica");
        owner.stop().await.expect("stop owner");
        tokio::time::timeout(Duration::from_secs(5), replica_exits.wait_for(3))
            .await
            .expect("all 3 replica loops must exit on teardown (#765)");
        tokio::time::timeout(Duration::from_secs(5), owner_exits.wait_for(3))
            .await
            .expect("all 3 owner loops must exit on teardown (#765)");

        drop(replica);
        drop(owner);
        assert!(
            owner_store_weak.upgrade().is_none(),
            "owner store must be released once owner sync and its beacon hook drop"
        );
        assert!(
            replica_store_weak.upgrade().is_none(),
            "replica store must be released once replica sync drops"
        );

        bridge_cancel.cancel();
        for h in handles {
            let _ = h.await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn plain_signed_non_plain_stores_get_no_beacon_hook() {
        let kp_w = AgentKeypair::generate().expect("kp_w");
        let kp_e = AgentKeypair::generate().expect("kp_e");
        let (id_w, id_e) = (kp_w.agent_id(), kp_e.agent_id());
        let pubsub_w = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_w)),
            )
            .expect("pubsub_w"),
        );
        let pubsub_e = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_e)),
            )
            .expect("pubsub_e"),
        );

        let beacon_wire = bytes::Bytes::from(
            bincode::serialize(&KvSyncMessage::StateDigestBeacon {
                digest: [0xAB; 32],
                entry_count: 1,
                orset_digest: None,
            })
            .expect("serialize beacon"),
        );
        let owner_pk = kp_w.public_key().as_bytes().to_vec();

        // 1) AppendOnly and 2) Allowlisted owners emit 0 beacons and their replicas reject beacons.
        for (idx, policy) in [
            (235u8, AccessPolicy::AppendOnly),
            (236u8, AccessPolicy::Allowlisted),
        ] {
            let topic = format!("kv-2502-nonplain-{idx}");
            let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
            let mut owner_store =
                KvStore::new(store_id(idx), "np".to_string(), id_w, policy.clone())
                    .expect("owner store");
            owner_store
                .put(
                    "k".to_string(),
                    b"v".to_vec(),
                    "text/plain".to_string(),
                    peer(1),
                )
                .expect("seed");
            let owner = KvStoreSync::new(
                owner_store,
                Arc::clone(&pubsub_w),
                topic.clone(),
                peer(1),
                Some(id_w),
            )
            .expect("owner sync");
            let mut replica_store =
                KvStore::new(store_id(idx), "np".to_string(), id_w, policy).expect("replica");
            replica_store
                .put(
                    "k".to_string(),
                    b"v".to_vec(),
                    "text/plain".to_string(),
                    peer(1),
                )
                .expect("seed replica");
            let replica = KvStoreSync::new(
                replica_store,
                Arc::clone(&pubsub_e),
                topic,
                peer(2),
                Some(id_e),
            )
            .expect("replica sync");
            owner.start().await.expect("start owner");
            replica.start().await.expect("start replica");

            tokio::time::sleep(Duration::from_secs(90)).await;
            assert_eq!(
                owner.state_sync_snapshot().digest_beacons_sent,
                0,
                "non-Signed policy store {idx} must get no beacon hook"
            );

            let side_id = saorsa_gossip_types::TopicId::from_entity(side.as_bytes());
            let mut msg_id = [0u8; 32];
            msg_id[0] = idx;
            let _ = pubsub_e
                .deliver_terminal_local(
                    side_id,
                    id_w,
                    owner_pk.clone(),
                    beacon_wire.clone(),
                    msg_id,
                )
                .await;
            tokio::time::timeout(Duration::from_secs(10), async {
                while replica.state_sync_snapshot().rejected_unauthorized_control == 0 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("non-Signed store must reject incoming StateDigestBeacon");
            assert_eq!(replica.state_sync_snapshot().digest_beacon_divergences, 0);

            owner.stop().await.expect("stop owner");
            replica.stop().await.expect("stop replica");
        }

        // 3) GroupSigned owner gets no beacon hook.
        let mut group =
            crate::groups::GroupInfo::new("pub".to_string(), String::new(), id_w, "26".repeat(16));
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let ctx =
            Arc::new(crate::groups::PublicGroupKvContext::from_group(&group).expect("public ctx"));
        let mut gs_store = KvStore::new_group_signed(
            store_id(237),
            "gs".to_string(),
            id_w,
            group.stable_group_id().as_bytes().to_vec(),
            ctx.clone() as Arc<dyn KvSecureContext>,
        )
        .expect("gs store");
        gs_store
            .put(
                "k".to_string(),
                b"v".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed gs");
        let mut gs_sync = KvStoreSync::new(
            gs_store,
            Arc::clone(&pubsub_w),
            "kv-2502-gs".to_string(),
            peer(1),
            Some(id_w),
        )
        .expect("gs sync");
        gs_sync.set_secure_context(ctx, None);
        gs_sync.set_author_signing(AuthorSigning::from_keypair(&kp_w).expect("signing"));
        gs_sync.start().await.expect("start gs");
        tokio::time::sleep(Duration::from_secs(90)).await;
        assert_eq!(
            gs_sync.state_sync_snapshot().digest_beacons_sent,
            0,
            "GroupSigned store must get no beacon hook"
        );
        gs_sync.stop().await.expect("stop gs");

        // 4) Unanchored replica (owner == None) gets no beacon hook and rejects beacons.
        let unanchored_topic = "kv-2502-unanchored".to_string();
        let unanchored_side = format!("{unanchored_topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let unanchored = KvStoreSync::new(
            KvStore::new_replica(
                store_id(238),
                String::new(),
                None,
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_e),
            unanchored_topic,
            peer(2),
            Some(id_e),
        )
        .expect("unanchored sync");
        unanchored.start().await.expect("start unanchored");
        tokio::time::sleep(Duration::from_secs(90)).await;
        assert_eq!(unanchored.state_sync_snapshot().digest_beacons_sent, 0);
        let side_id = saorsa_gossip_types::TopicId::from_entity(unanchored_side.as_bytes());
        let mut msg_id = [0u8; 32];
        msg_id[0] = 244;
        let _ = pubsub_e
            .deliver_terminal_local(side_id, id_w, owner_pk, beacon_wire, msg_id)
            .await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while unanchored
                .state_sync_snapshot()
                .rejected_unauthorized_control
                == 0
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("unanchored replica must reject incoming StateDigestBeacon");
        assert_eq!(
            unanchored.state_sync_snapshot().digest_beacon_divergences,
            0
        );
        unanchored.stop().await.expect("stop unanchored");
    }

    #[tokio::test(start_paused = true)]
    async fn plain_signed_owner_beacon_backs_off_to_120s_and_resets_on_digest_change() {
        let kp_w = AgentKeypair::generate().expect("kp_w");
        let id_w = kp_w.agent_id();
        let pubsub_w = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_w)),
            )
            .expect("pubsub_w"),
        );
        let topic = "kv-2502-backoff".to_string();
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let mut owner_store =
            KvStore::new(store_id(239), "bo".to_string(), id_w, AccessPolicy::Signed)
                .expect("owner store");
        owner_store
            .put(
                "k0".to_string(),
                b"v0".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed");
        let owner = KvStoreSync::new(
            owner_store,
            Arc::clone(&pubsub_w),
            topic,
            peer(1),
            Some(id_w),
        )
        .expect("owner sync");
        let mut sub = pubsub_w.subscribe(side).await;
        owner.start().await.expect("start owner");

        async fn next_beacon_at(
            sub: &mut crate::gossip::Subscription,
            timeout: Duration,
        ) -> (tokio::time::Instant, [u8; 32]) {
            tokio::time::timeout(timeout, async {
                loop {
                    let msg = sub.recv().await.expect("sub msg");
                    if let Ok(KvSyncMessage::StateDigestBeacon { digest, .. }) =
                        bincode::deserialize::<KvSyncMessage>(&msg.payload)
                    {
                        return (tokio::time::Instant::now(), digest);
                    }
                }
            })
            .await
            .expect("expected StateDigestBeacon within timeout")
        }

        // Unchanged digest: spacing must grow 30 s -> 60 s -> 120 s -> 120 s (capped).
        let (t0, d0) = next_beacon_at(&mut sub, Duration::from_secs(10)).await;
        let (t1, d1) = next_beacon_at(&mut sub, Duration::from_secs(40)).await;
        let (t2, d2) = next_beacon_at(&mut sub, Duration::from_secs(70)).await;
        let (t3, d3) = next_beacon_at(&mut sub, Duration::from_secs(130)).await;
        let (t4, d4) = next_beacon_at(&mut sub, Duration::from_secs(130)).await;
        assert_eq!(d0, d1);
        assert_eq!(d1, d2);
        assert_eq!(d2, d3);
        assert_eq!(d3, d4);
        assert_eq!(t1.duration_since(t0), Duration::from_secs(30));
        assert_eq!(t2.duration_since(t1), Duration::from_secs(60));
        assert_eq!(t3.duration_since(t2), Duration::from_secs(120));
        assert_eq!(t4.duration_since(t3), Duration::from_secs(120));

        // Local digest change 10 s into the 120 s idle window must reset spacing to 30 s
        // (next beacon at t4 + 30 s, then +30 s -> +60 s -> +120 s).
        tokio::time::sleep(Duration::from_secs(10)).await;
        put_and_publish(&owner, peer(1), "k1", b"v1".to_vec(), 2).await;
        let (t5, d5) = next_beacon_at(&mut sub, Duration::from_secs(30)).await;
        assert_ne!(d5, d4);
        assert_eq!(
            t5.duration_since(t4),
            Duration::from_secs(30),
            "digest change inside 120 s window must pull next beacon back to +30 s"
        );
        let (t6, d6) = next_beacon_at(&mut sub, Duration::from_secs(40)).await;
        let (t7, d7) = next_beacon_at(&mut sub, Duration::from_secs(70)).await;
        let (t8, d8) = next_beacon_at(&mut sub, Duration::from_secs(130)).await;
        assert_eq!(d5, d6);
        assert_eq!(d6, d7);
        assert_eq!(d7, d8);
        assert_eq!(t6.duration_since(t5), Duration::from_secs(30));
        assert_eq!(t7.duration_since(t6), Duration::from_secs(60));
        assert_eq!(t8.duration_since(t7), Duration::from_secs(120));

        // Local digest change 50 s into the 120 s window (> 30 s since last beacon) fires
        // on the very next 5 s tick, then restarts at +30 s.
        tokio::time::sleep(Duration::from_secs(50)).await;
        let write_at = tokio::time::Instant::now();
        put_and_publish(&owner, peer(1), "k2", b"v2".to_vec(), 3).await;
        let (t9, d9) = next_beacon_at(&mut sub, Duration::from_secs(10)).await;
        assert_ne!(d9, d8);
        assert!(
            t9.duration_since(write_at) <= Duration::from_secs(5),
            "digest change >30 s after last beacon must fire on next 5 s tick"
        );
        let (t10, _) = next_beacon_at(&mut sub, Duration::from_secs(40)).await;
        assert_eq!(t10.duration_since(t9), Duration::from_secs(30));

        owner.stop().await.expect("stop owner");
    }

    #[tokio::test(start_paused = true)]
    async fn plain_signed_owner_offline_replicas_do_not_repair_each_other() {
        let kp_owner = AgentKeypair::generate().expect("kp_owner");
        let kp_a = AgentKeypair::generate().expect("kp_a");
        let kp_b = AgentKeypair::generate().expect("kp_b");
        let (id_owner, id_a, id_b) = (kp_owner.agent_id(), kp_a.agent_id(), kp_b.agent_id());
        let pubsub_owner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_owner)),
            )
            .expect("pubsub_owner"),
        );
        let pubsub_a = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_a)),
            )
            .expect("pubsub_a"),
        );
        let pubsub_b = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_b)),
            )
            .expect("pubsub_b"),
        );

        let topic = "kv-2502-owner-offline".to_string();
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.clone(), side];
        let cut_b = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = Vec::new();
        for (src, dst, gate) in [
            (&pubsub_owner, &pubsub_a, &open),
            (&pubsub_a, &pubsub_owner, &open),
            (&pubsub_owner, &pubsub_b, &cut_b),
            (&pubsub_b, &pubsub_owner, &cut_b),
            (&pubsub_a, &pubsub_b, &cut_b),
            (&pubsub_b, &pubsub_a, &cut_b),
        ] {
            handles.extend(
                spawn_partition_bridge(
                    Arc::clone(src),
                    Arc::clone(dst),
                    &topics,
                    Arc::clone(gate),
                    bridge_cancel.clone(),
                )
                .await,
            );
        }

        let mut owner_store = KvStore::new(
            store_id(240),
            "offline".to_string(),
            id_owner,
            AccessPolicy::Signed,
        )
        .expect("owner store");
        owner_store
            .put(
                "k0".to_string(),
                b"v0".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed");
        let owner = KvStoreSync::new(
            owner_store,
            Arc::clone(&pubsub_owner),
            topic.clone(),
            peer(1),
            Some(id_owner),
        )
        .expect("owner sync");
        let replica_a = KvStoreSync::new(
            KvStore::new_replica(
                store_id(240),
                String::new(),
                Some(id_owner),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_a),
            topic.clone(),
            peer(2),
            Some(id_a),
        )
        .expect("replica_a");
        let replica_b = KvStoreSync::new(
            KvStore::new_replica(
                store_id(240),
                String::new(),
                Some(id_owner),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_b),
            topic,
            peer(3),
            Some(id_b),
        )
        .expect("replica_b");

        owner.start().await.expect("start owner");
        replica_a.start().await.expect("start a");
        replica_b.start().await.expect("start b");
        tokio::time::timeout(Duration::from_secs(60), async {
            while replica_a.read().await.get("k0").is_none()
                || replica_b.read().await.get("k0").is_none()
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("initial convergence");
        tokio::time::sleep(Duration::from_secs(120)).await;

        // Partition replica_b, owner writes k1 (reaches replica_a), then owner goes offline.
        cut_b.store(true, Ordering::Relaxed);
        put_and_publish(&owner, peer(1), "k1", b"v1".to_vec(), 2).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while replica_a.read().await.get("k1").is_none() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("replica_a gets k1");
        owner.stop().await.expect("owner goes offline");

        // Heal replica_a <-> replica_b while owner remains offline: neither beacons, so
        // replica_b does not repair from replica_a (documented A10 known limit).
        cut_b.store(false, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(180)).await;
        assert_eq!(replica_a.state_sync_snapshot().digest_beacons_sent, 0);
        assert_eq!(replica_b.state_sync_snapshot().digest_beacons_sent, 0);
        assert!(
            replica_b.read().await.get("k1").is_none(),
            "known limit: replicas do not beacon or repair each other while owner is offline"
        );

        bridge_cancel.cancel();
        for h in handles {
            let _ = h.await;
        }
        replica_a.stop().await.expect("stop a");
        replica_b.stop().await.expect("stop b");
    }

    async fn spawn_delayed_partition_bridge(
        src: Arc<PubSubManager>,
        dst: Arc<PubSubManager>,
        topics: &[String],
        partitioned: Arc<std::sync::atomic::AtomicBool>,
        link_delay: Duration,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let mut handles = Vec::with_capacity(topics.len());
        let seq = Arc::new(std::sync::atomic::AtomicU64::new(1));
        for topic in topics {
            let mut sub = src.subscribe(topic.clone()).await;
            let dst = Arc::clone(&dst);
            let partitioned = Arc::clone(&partitioned);
            let cancel = cancel.clone();
            let seq = Arc::clone(&seq);
            let topic_id = saorsa_gossip_types::TopicId::from_entity(topic.as_bytes());
            handles.push(tokio::spawn(async move {
                loop {
                    let msg = tokio::select! {
                        biased;
                        () = cancel.cancelled() => return,
                        msg = sub.recv() => msg,
                    };
                    let Some(msg) = msg else {
                        return;
                    };
                    if msg.raw_envelope.is_none() || partitioned.load(Ordering::Relaxed) {
                        continue;
                    }
                    let (Some(sender), Some(pk)) = (msg.sender, msg.sender_public_key) else {
                        continue;
                    };
                    if !link_delay.is_zero() {
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => return,
                            () = tokio::time::sleep(link_delay) => {},
                        }
                        if partitioned.load(Ordering::Relaxed) {
                            continue;
                        }
                    }
                    let n = seq.fetch_add(1, Ordering::Relaxed);
                    let mut msg_id = [0u8; 32];
                    msg_id[..8].copy_from_slice(&n.to_le_bytes());
                    let _ = dst
                        .deliver_terminal_local(topic_id, sender, pk, msg.payload, msg_id)
                        .await;
                }
            }));
        }
        handles
    }

    #[tokio::test(start_paused = true)]
    async fn sealed_post_heal_quiet_tail_has_no_repair_loop_and_bounded_serves() {
        const N: usize = 6;
        let kps: Vec<AgentKeypair> = (0..N)
            .map(|_| AgentKeypair::generate().expect("kp"))
            .collect();
        let ids: Vec<AgentId> = kps.iter().map(AgentKeypair::agent_id).collect();
        let (group_info, contexts, group_id) = encrypted_group(&ids);
        let group_hex = hex::encode(group_info.stable_group_id().as_bytes());
        let id = store_id(241);
        let store_hex = hex::encode(id.as_bytes());
        let topic = format!("x0x/group/{group_hex}/kv/{store_hex}");
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.clone(), side.clone()];

        let mut pubsubs = Vec::with_capacity(N);
        for kp in &kps {
            let ps = Arc::new(
                PubSubManager::new(
                    make_node().await,
                    Arc::new(crate::gossip::SigningContext::from_keypair(kp)),
                )
                .expect("pubsub"),
            );
            pubsubs.push(ps);
        }

        let always_open = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut bridge_handles = Vec::new();
        for i in 0..N {
            for j in 0..N {
                if i == j {
                    continue;
                }
                let same_side = (i < 3 && j < 3) || (i >= 3 && j >= 3);
                let gate = if same_side {
                    Arc::clone(&always_open)
                } else {
                    Arc::clone(&partitioned)
                };
                bridge_handles.extend(
                    spawn_delayed_partition_bridge(
                        Arc::clone(&pubsubs[i]),
                        Arc::clone(&pubsubs[j]),
                        &topics,
                        gate,
                        Duration::from_millis(5),
                        bridge_cancel.clone(),
                    )
                    .await,
                );
            }
        }

        let mut syncs = Vec::with_capacity(N);
        for i in 0..N {
            let sync = make_encrypted_sync(
                &topic,
                Arc::clone(&pubsubs[i]),
                241,
                ids[0],
                ids[i],
                &kps[i],
                Arc::clone(&contexts[i]),
                group_id.clone(),
                peer((i + 1) as u8),
            )
            .await;
            syncs.push(sync);
        }

        {
            let mut s = syncs[0].write().await;
            s.put(
                "init".to_string(),
                b"v0".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed");
        }
        for sync in &syncs {
            sync.start().await.expect("start");
        }

        tokio::time::timeout(Duration::from_secs(90), async {
            loop {
                let mut all_have = true;
                for sync in &syncs {
                    if sync.read().await.get("init").is_none() {
                        all_have = false;
                        break;
                    }
                }
                if all_have {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("initial 6-node convergence");
        tokio::time::sleep(Duration::from_secs(120)).await;

        // Partition West (0..3) from East (3..6) and write on both sides.
        partitioned.store(true, Ordering::Relaxed);
        put_and_publish(&syncs[0], peer(1), "west-key", b"west-val".to_vec(), 2).await;
        put_and_publish(&syncs[3], peer(4), "east-key", b"east-val".to_vec(), 2).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        for (idx, sync) in syncs.iter().enumerate() {
            let s = sync.read().await;
            if idx < 3 {
                assert!(s.get("west-key").is_some(), "west node {idx} has west-key");
                assert!(
                    s.get("east-key").is_none(),
                    "west node {idx} partitioned from east"
                );
            } else {
                assert!(s.get("east-key").is_some(), "east node {idx} has east-key");
                assert!(
                    s.get("west-key").is_none(),
                    "east node {idx} partitioned from west"
                );
            }
        }

        // Heal partition and wait for convergence + parking.
        partitioned.store(false, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                let mut converged = true;
                for sync in &syncs {
                    let s = sync.read().await;
                    if s.get("west-key").is_none() || s.get("east-key").is_none() {
                        converged = false;
                        break;
                    }
                }
                if converged {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("post-heal convergence");
        tokio::time::sleep(Duration::from_secs(90)).await;

        let snapshot_sum = |syncs: &[KvStoreSync]| -> (u64, u64, u64) {
            syncs.iter().fold((0, 0, 0), |(req, ans, pruned), s| {
                let snap = s.state_sync_snapshot();
                (
                    req + snap.requests_sent,
                    ans + snap.requests_answered,
                    pruned + snap.incomplete_retained_images_pruned,
                )
            })
        };

        let (start_req, start_ans, start_pruned) = snapshot_sum(&syncs);

        // Quiet tail past 3x INFLIGHT_TTL (390s) with no writes.
        for _ in 0..3 {
            for sync in &syncs {
                sync.expire_pending_retained_images_for_test();
            }
            tokio::time::sleep(Duration::from_secs(130)).await;
        }

        let (end_req, end_ans, end_pruned) = snapshot_sum(&syncs);
        let quiet_requests_sent = end_req - start_req;
        let quiet_requests_answered = end_ans - start_ans;
        let quiet_prunes = end_pruned - start_pruned;

        // Also send one fresh StateRequest from a probe peer to verify bounded serves.
        let before_probe_ans = end_ans;
        let probe_signing = Arc::new(AuthorSigning::from_keypair(&kps[0]).expect("probe signing"));
        let probe_ctx = contexts[0].clone() as SharedKvSecureContext;
        let probe_req = KvSyncMessage::StateRequest {
            requester: peer(99),
        };
        let probe_wire = bytes::Bytes::from(
            KvStoreSync::seal_control_message(
                &probe_ctx,
                None,
                &probe_signing,
                &id,
                peer(99),
                &probe_req,
            )
            .await
            .expect("seal probe request"),
        );
        let side_id = saorsa_gossip_types::TopicId::from_entity(side.as_bytes());
        let sender_pk = kps[0].public_key().as_bytes().to_vec();
        for (idx, ps) in pubsubs.iter().enumerate() {
            let mut msg_id = [0xEEu8; 32];
            msg_id[0] = idx as u8;
            let _ = ps
                .deliver_terminal_local(
                    side_id,
                    ids[0],
                    sender_pk.clone(),
                    probe_wire.clone(),
                    msg_id,
                )
                .await;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let (_, after_probe_ans, _) = snapshot_sum(&syncs);
        let probe_answers = after_probe_ans - before_probe_ans;

        assert_eq!(
            quiet_prunes, 0,
            "quiet tail must not prune incomplete retained images (quiet_prunes={quiet_prunes}, quiet_requests_sent={quiet_requests_sent}, quiet_requests_answered={quiet_requests_answered}, probe_answers={probe_answers})"
        );
        assert_eq!(
            quiet_requests_sent, 0,
            "quiet tail must send 0 StateRequests after convergence (quiet_requests_sent={quiet_requests_sent}, quiet_requests_answered={quiet_requests_answered}, probe_answers={probe_answers})"
        );
        assert_eq!(
            quiet_requests_answered, 0,
            "quiet tail must serve 0 images after convergence (quiet_requests_answered={quiet_requests_answered}, probe_answers={probe_answers})"
        );
        assert!(
            probe_answers <= 2,
            "a single StateRequest must be answered by at most 2 holders (got {probe_answers} of {N})"
        );

        bridge_cancel.cancel();
        for h in bridge_handles {
            let _ = h.await;
        }
        for sync in &syncs {
            sync.stop().await.expect("stop");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn parked_store_with_pruned_partial_sends_zero_requests() {
        let kp_holder = AgentKeypair::generate().expect("kp_holder");
        let kp_reader = AgentKeypair::generate().expect("kp_reader");
        let (id_holder, id_reader) = (kp_holder.agent_id(), kp_reader.agent_id());
        let (_info, mut ctxs, group_id) = encrypted_group(&[id_holder, id_reader]);
        let ctx_reader = ctxs.pop().expect("ctx_reader");
        let ctx_holder = ctxs.pop().expect("ctx_holder");

        let pubsub_holder = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_holder)),
            )
            .expect("pubsub_holder"),
        );
        let pubsub_reader = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_reader)),
            )
            .expect("pubsub_reader"),
        );
        let topic = "x0x/group/ab/kv/cd";
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.to_string(), side];
        let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_holder),
            Arc::clone(&pubsub_reader),
            &topics,
            Arc::clone(&open),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_reader),
                Arc::clone(&pubsub_holder),
                &topics,
                Arc::clone(&open),
                bridge_cancel.clone(),
            )
            .await,
        );

        let holder = make_encrypted_sync(
            topic,
            pubsub_holder,
            242,
            id_holder,
            id_holder,
            &kp_holder,
            ctx_holder,
            group_id.clone(),
            peer(1),
        )
        .await;
        holder
            .write()
            .await
            .put(
                "k".to_string(),
                b"v".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed");
        let reader = make_encrypted_sync(
            topic,
            pubsub_reader,
            242,
            id_holder,
            id_reader,
            &kp_reader,
            ctx_reader,
            group_id,
            peer(2),
        )
        .await;
        holder.start().await.expect("start holder");
        reader.start().await.expect("start reader");

        tokio::time::timeout(Duration::from_secs(60), async {
            while reader.read().await.get("k").is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("reader converged");
        tokio::time::sleep(Duration::from_secs(90)).await;
        assert!(
            reader.parked_converged.load(Ordering::Acquire),
            "reader must be parked after convergence"
        );

        reader.seed_incomplete_retained_page_for_test().await;
        let before = reader.state_sync_snapshot();
        reader.expire_and_reap_retained_images_for_test().await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        reader.reap_pruned_retained_images_now().await;
        let after = reader.state_sync_snapshot();

        assert_eq!(
            after.incomplete_retained_images_pruned - before.incomplete_retained_images_pruned,
            1,
            "prune must still be counted on parked store"
        );
        assert_eq!(
            after.requests_sent - before.requests_sent,
            0,
            "parked store must send 0 StateRequests after pruning a partial retained image"
        );

        bridge_cancel.cancel();
        for h in handles {
            let _ = h.await;
        }
        holder.stop().await.expect("stop holder");
        reader.stop().await.expect("stop reader");
    }

    #[tokio::test(start_paused = true)]
    async fn two_holders_one_request_produces_one_serve() {
        let kp_a = AgentKeypair::generate().expect("kp_a");
        let kp_b = AgentKeypair::generate().expect("kp_b");
        let kp_req = AgentKeypair::generate().expect("kp_req");
        let (id_a, id_b, id_req) = (kp_a.agent_id(), kp_b.agent_id(), kp_req.agent_id());
        let (_, mut ctxs, group_id) = encrypted_group(&[id_a, id_b, id_req]);
        let ctx_req = ctxs.pop().expect("ctx_req");
        let ctx_b = ctxs.pop().expect("ctx_b");
        let ctx_a = ctxs.pop().expect("ctx_a");

        let pubsub_a = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_a)),
            )
            .expect("pubsub_a"),
        );
        let pubsub_b = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_b)),
            )
            .expect("pubsub_b"),
        );

        let topic = "x0x/group/2522/kv/two-holders";
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.to_string(), side.clone()];
        let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_a),
            Arc::clone(&pubsub_b),
            &topics,
            Arc::clone(&open),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_b),
                Arc::clone(&pubsub_a),
                &topics,
                Arc::clone(&open),
                bridge_cancel.clone(),
            )
            .await,
        );

        let holder_a = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub_a),
            243,
            id_a,
            id_a,
            &kp_a,
            ctx_a,
            group_id.clone(),
            peer(1),
        )
        .await;
        let holder_b = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub_b),
            243,
            id_a,
            id_b,
            &kp_b,
            ctx_b,
            group_id,
            peer(2),
        )
        .await;
        for holder in [&holder_a, &holder_b] {
            holder
                .write()
                .await
                .put(
                    "shared".to_string(),
                    b"value".to_vec(),
                    "text/plain".to_string(),
                    peer(1),
                )
                .expect("seed");
            holder.silence_bootstrap();
        }
        // #2609: both holders put "shared" independently, and each put
        // stamps its own millisecond updated_at. The served digest commits
        // updated_at, so when the puts land in different milliseconds B's
        // digest differs from the one in A's StateServedV2, B does not
        // cancel its pending serve, and B serves too. Give B the exact
        // entry A stored so both holders declare the same digest and the
        // cancellation under test can happen.
        let seeded = holder_a
            .write()
            .await
            .get("shared")
            .expect("seeded entry")
            .clone();
        holder_b
            .write()
            .await
            .entries_mut_for_test()
            .insert("shared".to_string(), seeded);
        holder_a.set_state_serve_holdoff_for_test(Some(Duration::from_millis(50)));
        holder_b.set_state_serve_holdoff_for_test(Some(Duration::from_millis(500)));
        holder_a.start().await.expect("start a");
        holder_b.start().await.expect("start b");

        let req_signing = Arc::new(AuthorSigning::from_keypair(&kp_req).expect("req signing"));
        let req_ctx = ctx_req as SharedKvSecureContext;
        let request = KvSyncMessage::StateRequest {
            requester: peer(99),
        };
        let req_wire = bytes::Bytes::from(
            KvStoreSync::seal_control_message(
                &req_ctx,
                None,
                &req_signing,
                &store_id(243),
                peer(99),
                &request,
            )
            .await
            .expect("seal request"),
        );
        let side_id = saorsa_gossip_types::TopicId::from_entity(side.as_bytes());
        let req_pk = kp_req.public_key().as_bytes().to_vec();
        for (idx, ps) in [&pubsub_a, &pubsub_b].into_iter().enumerate() {
            let mut msg_id = [0xAAu8; 32];
            msg_id[0] = idx as u8;
            let _ = ps
                .deliver_terminal_local(side_id, id_req, req_pk.clone(), req_wire.clone(), msg_id)
                .await;
        }
        // Poll (paused clock) until both holders have received the request
        // and a holder has answered, instead of trusting one fixed sleep.
        let mut received = (0, 0);
        let both_received = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                received = (
                    holder_a.state_sync_snapshot().requests_received,
                    holder_b.state_sync_snapshot().requests_received,
                );
                if received.0 >= 1 && received.1 >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok();
        assert!(
            both_received,
            "both holders must receive the request (a={}, b={})",
            received.0, received.1
        );
        let _ = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let answered = holder_a.state_sync_snapshot().requests_answered
                    + holder_b.state_sync_snapshot().requests_answered;
                if answered >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        // Settle past B's 500 ms hold-off so a B that failed to cancel
        // would have served by the time the counts are judged.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let a1 = holder_a.state_sync_snapshot().requests_answered;
        let b1 = holder_b.state_sync_snapshot().requests_answered;
        assert_eq!(a1, 1, "earlier holder must answer (a={a1}, b={b1})");
        assert_eq!(
            b1, 0,
            "later holder must cancel on StateServedV2 (a={a1}, b={b1})"
        );

        // Also check with default random 0-2 s hold-off after cooldown elapses.
        holder_a.set_state_serve_holdoff_for_test(None);
        holder_b.set_state_serve_holdoff_for_test(None);
        tokio::time::sleep(Duration::from_secs(STATE_RESPONSE_COOLDOWN_SECS + 1)).await;
        // Snapshot before delivering: a fast holder can count the second
        // request before the delivery calls return.
        let recv_a = holder_a.state_sync_snapshot().requests_received;
        let recv_b = holder_b.state_sync_snapshot().requests_received;
        for (idx, ps) in [&pubsub_a, &pubsub_b].into_iter().enumerate() {
            let mut msg_id = [0xBBu8; 32];
            msg_id[0] = idx as u8;
            let _ = ps
                .deliver_terminal_local(side_id, id_req, req_pk.clone(), req_wire.clone(), msg_id)
                .await;
        }
        let mut received = (0, 0);
        let both_received = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                received = (
                    holder_a.state_sync_snapshot().requests_received,
                    holder_b.state_sync_snapshot().requests_received,
                );
                if received.0 > recv_a && received.1 > recv_b {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok();
        assert!(
            both_received,
            "both holders must receive the second request (a={}, b={}, before a={recv_a}, b={recv_b})",
            received.0, received.1
        );
        let second_answers = || {
            (holder_a.state_sync_snapshot().requests_answered - a1)
                + (holder_b.state_sync_snapshot().requests_answered - b1)
        };
        let _ = tokio::time::timeout(Duration::from_secs(30), async {
            while second_answers() < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        // Settle past the longest default hold-off (2 s) so a second serve
        // from the other holder would be counted before judging.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let second = second_answers();
        assert_eq!(
            second, 1,
            "two holders with random hold-off must produce 1 serve per request (got {second}; a={}, b={})",
            holder_a.state_sync_snapshot().requests_answered,
            holder_b.state_sync_snapshot().requests_answered
        );

        bridge_cancel.cancel();
        for h in handles {
            let _ = h.await;
        }
        holder_a.stop().await.expect("stop a");
        holder_b.stop().await.expect("stop b");
    }

    #[tokio::test(start_paused = true)]
    async fn single_frame_unpaged_retained_serve_roundtrips_without_paging() {
        let kp_holder = AgentKeypair::generate().expect("kp_holder");
        let kp_reader = AgentKeypair::generate().expect("kp_reader");
        let (id_holder, id_reader) = (kp_holder.agent_id(), kp_reader.agent_id());
        let (_, mut ctxs, group_id) = encrypted_group(&[id_holder, id_reader]);
        let ctx_reader = ctxs.pop().expect("ctx_reader");
        let ctx_holder = ctxs.pop().expect("ctx_holder");
        let pubsub = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_holder)),
            )
            .expect("pubsub"),
        );
        let topic = "x0x/group/2522/kv/unpaged";
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let mut main_probe = pubsub.subscribe(topic.to_string()).await;

        let holder = make_encrypted_sync(
            topic,
            Arc::clone(&pubsub),
            244,
            id_holder,
            id_holder,
            &kp_holder,
            ctx_holder,
            group_id.clone(),
            peer(1),
        )
        .await;
        holder
            .write()
            .await
            .put(
                "small".to_string(),
                b"payload".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed");
        holder.silence_bootstrap();
        holder.set_state_serve_holdoff_for_test(Some(Duration::ZERO));
        holder.start().await.expect("start holder");

        let reader_signing =
            Arc::new(AuthorSigning::from_keypair(&kp_reader).expect("reader signing"));
        let reader_ctx = ctx_reader.clone() as SharedKvSecureContext;
        let req = KvSyncMessage::StateRequest { requester: peer(2) };
        let req_bytes = KvStoreSync::seal_control_message(
            &reader_ctx,
            None,
            &reader_signing,
            &store_id(244),
            peer(2),
            &req,
        )
        .await
        .expect("seal request");
        pubsub
            .publish(side, bytes::Bytes::from(req_bytes))
            .await
            .expect("publish request");

        let frame = tokio::time::timeout(Duration::from_secs(2), main_probe.recv())
            .await
            .expect("serve frame timeout")
            .expect("serve frame");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), main_probe.recv())
                .await
                .is_err(),
            "small retained serve must emit 1 unpaged frame, not 2 paged frames"
        );
        let (_, record) = decode_delta::<EncryptedKvStoreRecordV1>(&frame.payload).expect("decode");
        let opened = open_mutation(reader_ctx.as_ref(), &store_id(244), &record).expect("open");
        assert_eq!(opened.kind, KvMutationKind::RetainedState);
        assert!(
            decode_page(&opened.payload).expect("decode_page").is_none(),
            "small retained serve payload must not carry PAGED_RETAINED_MAGIC"
        );
        assert_eq!(holder.state_sync_snapshot().retained_pages_served, 1);

        let replica_store = Arc::new(RwLock::new(
            KvStore::new_encrypted(
                store_id(244),
                "Enc".to_string(),
                id_holder,
                group_id,
                ctx_reader.clone() as Arc<dyn KvSecureContext>,
            )
            .expect("replica store"),
        ));
        let pages = Arc::new(std::sync::Mutex::new(RetainedPagePool::default()));
        assert!(
            KvStoreSync::merge_encrypted_record(
                &reader_ctx,
                None,
                &replica_store,
                &store_id(244),
                peer(2),
                &frame.payload,
                &pages,
            )
            .await
        );
        assert_eq!(
            replica_store
                .read()
                .await
                .get("small")
                .expect("merged key")
                .value,
            b"payload"
        );
        holder.stop().await.expect("stop holder");
    }

    #[tokio::test]
    async fn state_digest_beacon_encoded_frame_length() {
        let kp = AgentKeypair::generate().expect("kp");
        let id = kp.agent_id();
        let (_, mut ctxs, _) = encrypted_group(&[id]);
        let ctx = ctxs.pop().expect("ctx") as SharedKvSecureContext;
        let signing = Arc::new(AuthorSigning::from_keypair(&kp).expect("signing"));
        let store = store_id(245);
        let topic = format!(
            "x0x/group/{}/kv/{}/state-sync",
            "ab".repeat(32),
            "cd".repeat(32)
        );

        let beacon = KvSyncMessage::StateDigestBeacon {
            digest: [0x11; 32],
            entry_count: 42,
            orset_digest: Some([0x22; 32]),
        };
        let raw_bincode = bincode::serialize(&beacon).expect("raw beacon");
        assert_eq!(
            raw_bincode.len(),
            73,
            "StateDigestBeacon raw bincode length"
        );

        let sealed_delta =
            KvStoreSync::seal_control_message(&ctx, None, &signing, &store, peer(1), &beacon)
                .await
                .expect("sealed beacon");
        let (opened_author, opened_beacon) =
            KvStoreSync::open_control_message(&ctx, None, &store, &sealed_delta)
                .await
                .expect("open sealed beacon");
        assert_eq!(opened_author, id);
        assert!(matches!(
            opened_beacon,
            KvSyncMessage::StateDigestBeacon {
                digest,
                entry_count: 42,
                orset_digest: Some(orset),
            } if digest == [0x11; 32] && orset == [0x22; 32]
        ));

        let max_v3_payload =
            crate::gossip::pubsub::max_signed_v3_payload_bytes(&topic).expect("max v3 payload");
        assert!(sealed_delta.len() <= max_v3_payload);

        let pubsub = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp)),
            )
            .expect("pubsub"),
        );
        let mut sub = pubsub.subscribe(topic.clone()).await;
        pubsub
            .publish(topic.clone(), bytes::Bytes::from(sealed_delta.clone()))
            .await
            .expect("publish beacon");
        let delivered = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .expect("beacon recv timeout")
            .expect("beacon msg");
        let signed_v3_envelope_len = delivered
            .raw_envelope
            .as_ref()
            .expect("raw Signed V3 envelope")
            .len();

        println!(
            "StateDigestBeacon encoded lengths: raw_bincode={} bytes, sealed_delta={} bytes, signed_v3_envelope={} bytes (topic_len={})",
            raw_bincode.len(),
            sealed_delta.len(),
            signed_v3_envelope_len,
            topic.len()
        );
        assert!(signed_v3_envelope_len > sealed_delta.len());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn plain_store_tracks_joined_peers_without_unjoined_or_unauthorized_2436() {
        let kp_owner = AgentKeypair::generate().expect("owner kp");
        let kp_joiner = AgentKeypair::generate().expect("joiner kp");
        let kp_rogue = AgentKeypair::generate().expect("rogue kp");
        let id_owner = kp_owner.agent_id();
        let id_joiner = kp_joiner.agent_id();
        let id_rogue = kp_rogue.agent_id();

        let pubsub_owner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_owner)),
            )
            .expect("pubsub_owner"),
        );
        let pubsub_joiner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_joiner)),
            )
            .expect("pubsub_joiner"),
        );
        let pubsub_rogue = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_rogue)),
            )
            .expect("pubsub_rogue"),
        );

        let topic = "kv-2436-joined-peers".to_string();
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.clone(), side];
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_owner),
            Arc::clone(&pubsub_joiner),
            &topics,
            Arc::clone(&partitioned),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_joiner),
                Arc::clone(&pubsub_owner),
                &topics,
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_rogue),
                Arc::clone(&pubsub_owner),
                std::slice::from_ref(&topic),
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );

        let owner_store = KvStore::new(
            store_id(246),
            "plain".to_string(),
            id_owner,
            AccessPolicy::Signed,
        )
        .expect("owner store");
        let owner = KvStoreSync::new(
            owner_store,
            Arc::clone(&pubsub_owner),
            topic.clone(),
            peer(1),
            Some(id_owner),
        )
        .expect("owner sync");
        let joiner = KvStoreSync::new(
            KvStore::new_replica(
                store_id(246),
                String::new(),
                Some(id_owner),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_joiner),
            topic.clone(),
            peer(2),
            Some(id_joiner),
        )
        .expect("joiner sync");

        // Replica starts with its anchored owner already known; owner starts
        // with zero joined peers.
        assert_eq!(joiner.joined_peers(), HashSet::from([id_owner]));
        assert!(owner.joined_peers().is_empty());

        owner.start().await.expect("start owner");
        joiner.start().await.expect("start joiner");

        // Wait for joiner's StateRequest to reach owner.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if owner.joined_peers().contains(&id_joiner) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            owner.joined_peers(),
            HashSet::from([id_joiner]),
            "owner must record only the joined peer"
        );

        // An unauthorized delta on the main topic from a third party must be
        // rejected and must NOT add that agent to joined_peers.
        let mut rogue_store = KvStore::new(
            store_id(246),
            "rogue".to_string(),
            id_rogue,
            AccessPolicy::Signed,
        )
        .expect("rogue store");
        rogue_store
            .put(
                "forged".to_string(),
                b"bad".to_vec(),
                "text/plain".to_string(),
                peer(9),
            )
            .expect("rogue put");
        let rogue_delta = rogue_store.full_delta().expect("rogue delta");
        let rogue_wire = encode_delta(peer(9), &rogue_delta).expect("encode rogue delta");
        pubsub_rogue
            .publish(topic, bytes::Bytes::from(rogue_wire))
            .await
            .expect("publish rogue delta");
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !owner.joined_peers().contains(&id_rogue),
            "rejected main-topic delta must not record sender as a joined peer"
        );

        bridge_cancel.cancel();
        for handle in handles {
            handle.abort();
        }
        let _ = owner.stop().await;
        let _ = joiner.stop().await;
    }

    #[tokio::test]
    async fn k3_wait_for_initial_sync_already_synced_zero_timeout_and_cancel() {
        let node = make_node().await;
        let kp = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner_id = kp.agent_id();
        let ctx = Arc::new(crate::gossip::SigningContext::from_keypair(&kp));
        let pubsub = Arc::new(PubSubManager::new(node, ctx).expect("pubsub"));

        let sync = Arc::new(
            KvStoreSync::new(
                KvStore::new_replica(
                    store_id(251),
                    String::new(),
                    Some(owner_id),
                    crate::kv::store::AnchorChannel::RestParam,
                ),
                Arc::clone(&pubsub),
                "k3-wait-branches".to_string(),
                peer(1),
                Some(agent(2)),
            )
            .expect("sync"),
        );

        assert!(!sync.wait_for_initial_sync(Duration::ZERO).await);

        let waiter_sync = Arc::clone(&sync);
        let waiter = tokio::spawn(async move {
            waiter_sync
                .wait_for_initial_sync(Duration::from_secs(30))
                .await
        });
        tokio::task::yield_now().await;
        sync.cancel_sync();
        let cancelled_res = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("cancelled wait must return promptly")
            .expect("waiter task");
        assert!(!cancelled_res);

        sync.note_initial_sync_arrived();
        assert!(sync.wait_for_initial_sync(Duration::ZERO).await);
        assert!(sync.wait_for_initial_sync(Duration::from_secs(1)).await);
    }

    #[tokio::test(start_paused = true)]
    async fn k3_scheduler_initial_sync_respects_discovery_min_slots() {
        let store = Arc::new(RwLock::new(KvStore::new_replica(
            store_id(252),
            String::new(),
            Some(agent(1)),
            crate::kv::store::AnchorChannel::RestParam,
        )));
        let weak_store = Arc::downgrade(&store);
        let evidence = Arc::new(std::sync::Mutex::new(ServedEvidence::default()));
        let active = std::sync::atomic::AtomicBool::new(true);
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let cancel = tokio_util::sync::CancellationToken::new();
        let bootstrap_cancel = tokio_util::sync::CancellationToken::new();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let tx = Arc::new(tx);

        let context = || RequestSlotContext {
            cancel: &cancel,
            bootstrap_cancel: &bootstrap_cancel,
            stopped: &stopped,
            refresh: None,
            evidence: &evidence,
            store: &weak_store,
            bootstrap_active: &active,
        };

        let mut scheduler = RequestSlotScheduler::new(None).with_initial_sync(Arc::clone(&tx));
        assert!(scheduler.next_slot(context()).await, "initial slot");
        scheduler.request_published();

        let empty_digest = store.read().await.served_digest();
        evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .digests
            .insert(
                peer(9),
                ServedState {
                    digest: empty_digest,
                    entry_count: 0,
                },
            );

        for slot in 1..STATE_REQUEST_DISCOVERY_MIN_SLOTS {
            assert!(
                scheduler.next_slot(context()).await,
                "discovery slot {slot} must continue"
            );
            assert!(
                !*rx.borrow(),
                "initial_sync must stay false before STATE_REQUEST_DISCOVERY_MIN_SLOTS (slot {slot})"
            );
            scheduler.request_published();
        }

        assert!(
            !scheduler.next_slot(context()).await,
            "scheduler converges after STATE_REQUEST_DISCOVERY_MIN_SLOTS"
        );
        assert!(
            *rx.borrow(),
            "scheduler convergence must mark initial_sync true"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn k3_empty_non_owner_holder_marker_does_not_report_synced() {
        let kp_owner = crate::identity::AgentKeypair::generate().expect("owner kp");
        let kp_empty_holder = crate::identity::AgentKeypair::generate().expect("holder kp");
        let kp_joiner = crate::identity::AgentKeypair::generate().expect("joiner kp");
        let id_owner = kp_owner.agent_id();
        let id_joiner = kp_joiner.agent_id();

        let pubsub_holder = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(
                    &kp_empty_holder,
                )),
            )
            .expect("holder pubsub"),
        );
        let pubsub_joiner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_joiner)),
            )
            .expect("joiner pubsub"),
        );

        let topic = "k3-empty-non-owner-marker".to_string();
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.clone(), side.clone()];
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_holder),
            Arc::clone(&pubsub_joiner),
            &topics,
            Arc::clone(&partitioned),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_joiner),
                Arc::clone(&pubsub_holder),
                &topics,
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );

        let joiner = KvStoreSync::new(
            KvStore::new_replica(
                store_id(253),
                String::new(),
                Some(id_owner),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_joiner),
            topic.clone(),
            peer(2),
            Some(id_joiner),
        )
        .expect("joiner sync");
        let empty_digest = joiner.read().await.served_digest();
        joiner.start().await.expect("start joiner");

        let marker_v2 = KvSyncMessage::StateServedV2 {
            responder: peer(3),
            digest: empty_digest,
            entry_count: 0,
        };
        pubsub_holder
            .publish(
                side.clone(),
                bytes::Bytes::from(bincode::serialize(&marker_v2).expect("serialize v2")),
            )
            .await
            .expect("publish empty non-owner v2 marker");
        tokio::time::timeout(Duration::from_secs(3), joiner.wait_state_served_for_test())
            .await
            .expect("non-owner StateServedV2 must be processed");
        assert!(
            !joiner.wait_for_initial_sync(Duration::ZERO).await,
            "empty non-owner StateServedV2 must not mark synced"
        );

        let forged_owner_empty = KvSyncMessage::StateServed {
            responder: peer(3),
            empty: true,
            checkpoint_seq: None,
        };
        pubsub_holder
            .publish(
                side.clone(),
                bytes::Bytes::from(bincode::serialize(&forged_owner_empty).expect("serialize v1")),
            )
            .await
            .expect("publish non-owner empty marker");
        tokio::time::timeout(Duration::from_secs(3), joiner.wait_state_served_for_test())
            .await
            .expect("non-owner StateServed must be processed");
        assert!(
            !joiner.wait_for_initial_sync(Duration::from_secs(2)).await,
            "empty non-owner StateServed marker must not mark synced"
        );

        bridge_cancel.cancel();
        for handle in handles {
            handle.abort();
        }
        let _ = joiner.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn k3_empty_store_verified_owner_syncs_within_join_wait_clamp() {
        let kp_owner = crate::identity::AgentKeypair::generate().expect("owner kp");
        let kp_joiner = crate::identity::AgentKeypair::generate().expect("joiner kp");
        let id_owner = kp_owner.agent_id();
        let id_joiner = kp_joiner.agent_id();

        let pubsub_owner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_owner)),
            )
            .expect("owner pubsub"),
        );
        let pubsub_joiner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_joiner)),
            )
            .expect("joiner pubsub"),
        );

        let topic = "k3-empty-owner-real-budget".to_string();
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.clone(), side.clone()];
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_owner),
            Arc::clone(&pubsub_joiner),
            &topics,
            Arc::clone(&partitioned),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_joiner),
                Arc::clone(&pubsub_owner),
                &topics,
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );

        let owner = KvStoreSync::new(
            KvStore::new(
                store_id(246),
                "empty-owner".to_string(),
                id_owner,
                AccessPolicy::Signed,
            )
            .expect("owner store"),
            Arc::clone(&pubsub_owner),
            topic.clone(),
            peer(1),
            Some(id_owner),
        )
        .expect("owner sync");
        owner.start().await.expect("start owner");

        let joiner = KvStoreSync::new(
            KvStore::new_replica(
                store_id(246),
                String::new(),
                Some(id_owner),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_joiner),
            topic.clone(),
            peer(2),
            Some(id_joiner),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");

        // Real 30 s MAX_STORE_JOIN_WAIT_MS clamp with the real retry schedule.
        let synced = tokio::time::timeout(
            Duration::from_secs(5),
            joiner.wait_for_initial_sync(Duration::from_millis(30_000)),
        )
        .await
        .expect("expected sync on first StateRequest slot (~1 s), took 5 s or more");
        assert!(
            synced,
            "joining an empty store with a reachable owner must sync within the 30 s clamp"
        );
        assert!(joiner.read().await.is_empty());

        bridge_cancel.cancel();
        for handle in handles {
            handle.abort();
        }
        let _ = owner.stop().await;
        let _ = joiner.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn k3_owner_empty_marker_does_not_sync_when_nonempty_evidence_seen() {
        let kp_owner = crate::identity::AgentKeypair::generate().expect("owner kp");
        let kp_holder = crate::identity::AgentKeypair::generate().expect("holder kp");
        let kp_joiner = crate::identity::AgentKeypair::generate().expect("joiner kp");
        let id_owner = kp_owner.agent_id();
        let id_joiner = kp_joiner.agent_id();

        let pubsub_owner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_owner)),
            )
            .expect("owner pubsub"),
        );
        let pubsub_holder = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_holder)),
            )
            .expect("holder pubsub"),
        );
        let pubsub_joiner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_joiner)),
            )
            .expect("joiner pubsub"),
        );

        let topic = "k3-owner-empty-vs-nonempty".to_string();
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.clone(), side.clone()];
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_owner),
            Arc::clone(&pubsub_joiner),
            &topics,
            Arc::clone(&partitioned),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_holder),
                Arc::clone(&pubsub_joiner),
                &topics,
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );

        let joiner = KvStoreSync::new(
            KvStore::new_replica(
                store_id(247),
                String::new(),
                Some(id_owner),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_joiner),
            topic.clone(),
            peer(2),
            Some(id_joiner),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");

        let nonempty_marker = KvSyncMessage::StateServedV2 {
            responder: peer(3),
            digest: [0x42; 32],
            entry_count: 1,
        };
        pubsub_holder
            .publish(
                side.clone(),
                bytes::Bytes::from(bincode::serialize(&nonempty_marker).expect("serialize")),
            )
            .await
            .expect("publish nonempty marker");
        tokio::time::timeout(Duration::from_secs(3), joiner.wait_state_served_for_test())
            .await
            .expect("nonempty marker processed");

        let owner_empty = KvSyncMessage::StateServed {
            responder: peer(1),
            empty: true,
            checkpoint_seq: None,
        };
        pubsub_owner
            .publish(
                side.clone(),
                bytes::Bytes::from(bincode::serialize(&owner_empty).expect("serialize")),
            )
            .await
            .expect("publish owner empty");
        tokio::time::timeout(Duration::from_secs(3), joiner.wait_state_served_for_test())
            .await
            .expect("owner empty marker processed");

        assert!(
            !joiner.wait_for_initial_sync(Duration::ZERO).await,
            "data-bearing claim must block verified owner-empty from marking synced"
        );

        bridge_cancel.cancel();
        for handle in handles {
            handle.abort();
        }
        let _ = joiner.stop().await;
    }

    #[tokio::test]
    async fn k3_gossip_listener_rejected_delta_does_not_sync_and_verified_delta_syncs() {
        let kp_owner = crate::identity::AgentKeypair::generate().expect("owner kp");
        let kp_joiner = crate::identity::AgentKeypair::generate().expect("joiner kp");
        let kp_rogue = crate::identity::AgentKeypair::generate().expect("rogue kp");
        let id_owner = kp_owner.agent_id();
        let id_joiner = kp_joiner.agent_id();
        let id_rogue = kp_rogue.agent_id();

        let pubsub_owner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_owner)),
            )
            .expect("owner pubsub"),
        );
        let pubsub_joiner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_joiner)),
            )
            .expect("joiner pubsub"),
        );
        let pubsub_rogue = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_rogue)),
            )
            .expect("rogue pubsub"),
        );

        let topic = "k3-listener-signed".to_string();
        let sk_topic = "k3-listener-self-keyed".to_string();
        let topics = vec![topic.clone(), sk_topic.clone()];
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_owner),
            Arc::clone(&pubsub_joiner),
            &topics,
            Arc::clone(&partitioned),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_rogue),
                Arc::clone(&pubsub_joiner),
                &topics,
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );

        let signed_joiner = KvStoreSync::new(
            KvStore::new_replica(
                store_id(254),
                String::new(),
                Some(id_owner),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_joiner),
            topic.clone(),
            peer(2),
            Some(id_joiner),
        )
        .expect("signed joiner");
        signed_joiner.start().await.expect("start signed joiner");

        let mut rogue_store = KvStore::new(
            store_id(254),
            "rogue".to_string(),
            id_rogue,
            AccessPolicy::Signed,
        )
        .expect("rogue store");
        rogue_store
            .put(
                "bad".to_string(),
                b"nope".to_vec(),
                "text/plain".to_string(),
                peer(9),
            )
            .expect("rogue put");
        let rogue_wire =
            encode_delta(peer(9), &rogue_store.full_delta().expect("rogue delta")).expect("wire");
        pubsub_rogue
            .publish(topic.clone(), bytes::Bytes::from(rogue_wire))
            .await
            .expect("publish rogue");
        tokio::time::timeout(
            Duration::from_secs(3),
            signed_joiner.wait_receive_rejected_for_test(),
        )
        .await
        .expect("rogue delta must be processed by listener");
        assert!(
            !signed_joiner.wait_for_initial_sync(Duration::ZERO).await,
            "rejected signed delta must not mark initial_sync"
        );

        let mut owner_store = KvStore::new(
            store_id(254),
            "owner".to_string(),
            id_owner,
            AccessPolicy::Signed,
        )
        .expect("owner store");
        owner_store
            .put(
                "good".to_string(),
                b"yes".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("owner put");
        let owner_wire =
            encode_delta(peer(1), &owner_store.full_delta().expect("owner delta")).expect("wire");
        pubsub_owner
            .publish(topic.clone(), bytes::Bytes::from(owner_wire))
            .await
            .expect("publish owner");
        assert!(
            signed_joiner
                .wait_for_initial_sync(Duration::from_secs(3))
                .await,
            "verified owner delta on gossip listener must mark initial_sync"
        );

        let sk_joiner = KvStoreSync::new(
            KvStore::new_self_keyed(store_id(255), String::new()),
            Arc::clone(&pubsub_joiner),
            sk_topic.clone(),
            peer(2),
            Some(id_joiner),
        )
        .expect("sk joiner");
        sk_joiner.start().await.expect("start sk joiner");

        let foreign_key = format!("{}/forged", hex::encode(id_owner.as_bytes()));
        let mut foreign_delta = KvStoreDelta::new(1);
        foreign_delta.added.insert(
            foreign_key.clone(),
            (
                KvEntry::new(
                    foreign_key.clone(),
                    b"bad".to_vec(),
                    "text/plain".to_string(),
                ),
                (peer(9), 1),
            ),
        );
        let foreign_wire = encode_delta(peer(9), &foreign_delta).expect("foreign wire");
        pubsub_rogue
            .publish(sk_topic.clone(), bytes::Bytes::from(foreign_wire))
            .await
            .expect("publish foreign self_keyed");
        tokio::time::timeout(
            Duration::from_secs(3),
            sk_joiner.wait_receive_rejected_for_test(),
        )
        .await
        .expect("foreign-only delta must be processed by listener");
        assert!(
            !sk_joiner.wait_for_initial_sync(Duration::ZERO).await,
            "foreign-only self_keyed delta must not mark initial_sync"
        );

        // Real state-response shape: holder B holds only A's key and sends
        // full_delta() (which sets name_update). Name merges, entry drops,
        // and initial_sync must stay false.
        let mut holder_only_foreign = KvStore::new_self_keyed(store_id(255), String::new());
        holder_only_foreign.update_name("holder-directory".to_string(), peer(9));
        holder_only_foreign
            .put(
                foreign_key.clone(),
                b"from-a".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("holder receives A's key");
        let holder_full = holder_only_foreign.full_delta().expect("holder full delta");
        assert!(holder_full.name_update.is_some());
        let holder_wire = encode_delta(peer(9), &holder_full).expect("holder wire");
        pubsub_rogue
            .publish(sk_topic.clone(), bytes::Bytes::from(holder_wire))
            .await
            .expect("publish holder foreign full_delta");
        tokio::time::timeout(
            Duration::from_secs(3),
            sk_joiner.wait_receive_merged_for_test(),
        )
        .await
        .expect("foreign-only full_delta must be processed by listener");
        assert_eq!(sk_joiner.read().await.name(), "holder-directory");
        assert!(sk_joiner.read().await.get(&foreign_key).is_none());
        assert!(
            !sk_joiner.wait_for_initial_sync(Duration::ZERO).await,
            "foreign-only self_keyed full_delta must not mark initial_sync"
        );

        let own_key = format!("{}/ok", hex::encode(id_owner.as_bytes()));
        let mut owner_sk = KvStore::new_self_keyed(store_id(255), "holder-directory".to_string());
        owner_sk
            .put(
                own_key.clone(),
                b"real".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("owner put");
        let own_wire =
            encode_delta(peer(1), &owner_sk.full_delta().expect("own full delta")).expect("wire");
        pubsub_owner
            .publish(sk_topic.clone(), bytes::Bytes::from(own_wire))
            .await
            .expect("publish own self_keyed");
        assert!(
            sk_joiner
                .wait_for_initial_sync(Duration::from_secs(3))
                .await,
            "verified own-prefix self_keyed delta must mark initial_sync"
        );
        assert_eq!(
            sk_joiner
                .read()
                .await
                .get(&own_key)
                .expect("own key merged")
                .value,
            b"real"
        );

        bridge_cancel.cancel();
        for handle in handles {
            handle.abort();
        }
        let _ = signed_joiner.stop().await;
        let _ = sk_joiner.stop().await;
    }

    #[tokio::test]
    async fn k3_gossip_listener_subsumed_checkpoint_marks_initial_sync_without_mutating() {
        let kp_owner = crate::identity::AgentKeypair::generate().expect("owner kp");
        let kp_joiner = crate::identity::AgentKeypair::generate().expect("joiner kp");
        let kp_rogue = crate::identity::AgentKeypair::generate().expect("rogue kp");
        let id_owner = kp_owner.agent_id();
        let id_joiner = kp_joiner.agent_id();

        let pubsub_owner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_owner)),
            )
            .expect("owner pubsub"),
        );
        let pubsub_joiner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_joiner)),
            )
            .expect("joiner pubsub"),
        );
        let pubsub_rogue = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_rogue)),
            )
            .expect("rogue pubsub"),
        );

        let topic = "k3-listener-subsumed-cp".to_string();
        let id = KvStoreId::for_topic_owner(&topic, &id_owner);
        let topics = vec![topic.clone()];
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_owner),
            Arc::clone(&pubsub_joiner),
            &topics,
            Arc::clone(&partitioned),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_rogue),
                Arc::clone(&pubsub_joiner),
                &topics,
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );

        let sign_delta =
            |kp: &crate::identity::AgentKeypair, key: &str, val: &[u8], seq: u64| -> KvStoreDelta {
                let mut s = KvStore::new(
                    id,
                    "cp-store".to_string(),
                    kp.agent_id(),
                    AccessPolicy::Signed,
                )
                .expect("store");
                s.put(
                    key.to_string(),
                    val.to_vec(),
                    "text/plain".to_string(),
                    peer(1),
                )
                .expect("put");
                let (pub_bytes, sec_bytes) = kp.to_bytes();
                let public_key =
                    ant_quic::MlDsaPublicKey::from_bytes(&pub_bytes).expect("public key bytes");
                let secret_key =
                    ant_quic::MlDsaSecretKey::from_bytes(&sec_bytes).expect("secret key bytes");
                let pairs = s.checkpoint_pairs();
                let root = crate::kv::store::content_root(s.id(), s.name(), &pairs);
                let cp = crate::kv::store::make_owner_checkpoint(
                    crate::kv::store::OwnerCheckpointParams {
                        topic: &topic,
                        store_id: &id,
                        secret_key: &secret_key,
                        public_key: &public_key,
                        policy: &AccessPolicy::Signed,
                        policy_version: s.policy_version(),
                        checkpoint_seq: seq,
                        content_root: root,
                        timestamp: seq,
                    },
                )
                .expect("sign checkpoint");
                s.latest_checkpoint = Some(cp);
                s.full_delta().expect("full delta")
            };

        let current_delta = sign_delta(&kp_owner, "live", b"v2", 2);
        let stale_owner_delta = sign_delta(&kp_owner, "deleted", b"v1", 1);
        let forged_delta = sign_delta(&kp_rogue, "forged", b"bad", 2);

        let mut replica = KvStore::new_replica(
            id,
            String::new(),
            Some(id_owner),
            crate::kv::store::AnchorChannel::RestParam,
        );
        assert_eq!(
            replica
                .merge_delta_with_outcome(&current_delta, peer(1), Some(&id_owner))
                .expect("seed checkpoint 2"),
            MergeOutcome::Applied
        );
        let version_before = replica.current_version();

        let joiner = KvStoreSync::new(
            replica,
            Arc::clone(&pubsub_joiner),
            topic.clone(),
            peer(2),
            Some(id_joiner),
        )
        .expect("joiner");
        joiner.start().await.expect("start joiner");
        let merges_before = joiner.state_sync_snapshot().incoming_record_merges;

        let forged_wire = encode_delta(peer(9), &forged_delta).expect("forged wire");
        pubsub_rogue
            .publish(topic.clone(), bytes::Bytes::from(forged_wire))
            .await
            .expect("publish forged");
        tokio::time::timeout(
            Duration::from_secs(3),
            joiner.wait_receive_rejected_for_test(),
        )
        .await
        .expect("forged checkpoint delta must be processed");
        assert!(
            !joiner.wait_for_initial_sync(Duration::ZERO).await,
            "forged checkpoint must not mark initial_sync"
        );

        let stale_wire = encode_delta(peer(1), &stale_owner_delta).expect("stale wire");
        pubsub_owner
            .publish(topic.clone(), bytes::Bytes::from(stale_wire))
            .await
            .expect("publish stale owner checkpoint");
        assert!(
            joiner.wait_for_initial_sync(Duration::from_secs(3)).await,
            "verified owner SubsumedCheckpoint must mark initial_sync"
        );
        let state = joiner.read().await;
        assert_eq!(state.current_version(), version_before);
        assert!(state.get("deleted").is_none());
        assert_eq!(state.get("live").expect("live").value, b"v2");
        drop(state);
        assert_eq!(
            joiner.state_sync_snapshot().incoming_record_merges,
            merges_before
        );

        bridge_cancel.cancel();
        for handle in handles {
            handle.abort();
        }
        let _ = joiner.stop().await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn reconnect_partners_kv_plain_lifecycle_and_group_bound_never_register() {
        let node = make_node().await;
        let keypair = crate::identity::AgentKeypair::generate().expect("keypair");
        let owner = keypair.agent_id();
        let signing = Arc::new(crate::gossip::SigningContext::from_keypair(&keypair));
        let pubsub = Arc::new(PubSubManager::new(node, signing).expect("pubsub"));
        let partners = pubsub.reconnect_partners();

        // 1. Group-signed store never registers.
        let mut group = crate::groups::GroupInfo::new(
            "g-rp".to_string(),
            String::new(),
            owner,
            "ab".repeat(16),
        );
        group.migrate_from_v1();
        group.policy.confidentiality = crate::groups::GroupConfidentiality::SignedPublic;
        group.policy.read_access = crate::groups::GroupReadAccess::Public;
        let pub_ctx =
            Arc::new(crate::groups::PublicGroupKvContext::from_group(&group).expect("pub ctx"));
        let gs_store = KvStore::new_group_signed(
            store_id(31),
            "GroupSigned".to_string(),
            owner,
            group.stable_group_id().as_bytes().to_vec(),
            pub_ctx.clone(),
        )
        .expect("gs store");
        let mut gs_sync = KvStoreSync::new(
            gs_store,
            Arc::clone(&pubsub),
            "kv-rp-gs".to_string(),
            peer(1),
            Some(owner),
        )
        .expect("gs sync");
        gs_sync.set_secure_context(pub_ctx, None);
        gs_sync.set_author_signing(
            crate::kv::encrypted::AuthorSigning::from_keypair(&keypair).expect("author"),
        );
        gs_sync.start().await.expect("start gs");
        assert_eq!(partners.topic_count_for_test(), 0);
        gs_sync.cancel_sync();

        // 2. Encrypted store never registers.
        let (_enc_group, mut contexts, enc_group_id) = encrypted_group(&[owner]);
        let enc_ctx = contexts.pop().expect("enc ctx");
        let enc_store = KvStore::new_encrypted(
            store_id(32),
            "Encrypted".to_string(),
            owner,
            enc_group_id,
            enc_ctx.clone(),
        )
        .expect("enc store");
        let mut enc_sync = KvStoreSync::new(
            enc_store,
            Arc::clone(&pubsub),
            "kv-rp-enc".to_string(),
            peer(1),
            Some(owner),
        )
        .expect("enc sync");
        enc_sync.set_secure_context(enc_ctx, None);
        enc_sync.set_author_signing(
            crate::kv::encrypted::AuthorSigning::from_keypair(&keypair).expect("author"),
        );
        enc_sync.start().await.expect("start enc");
        assert_eq!(partners.topic_count_for_test(), 0);
        enc_sync.cancel_sync();

        // 3. Plain store: note_joined_peer before start (seed) and after start (record),
        //    self ignored, cancel_sync drops entry while handle lives, reopen race safe.
        let before_peer = agent(0x41);
        let after_peer = agent(0x42);
        let plain_store = KvStore::new(
            store_id(33),
            "Plain".to_string(),
            owner,
            AccessPolicy::Signed,
        )
        .expect("plain store");
        let plain_sync = KvStoreSync::new(
            plain_store,
            Arc::clone(&pubsub),
            "kv-rp-plain".to_string(),
            peer(1),
            Some(owner),
        )
        .expect("plain sync");
        plain_sync.note_joined_peer(before_peer);
        plain_sync.note_joined_peer(owner); // self ignored
        plain_sync.start().await.expect("start plain");
        assert_eq!(partners.topic_count_for_test(), 1);
        assert_eq!(
            partners.try_crdt_partner_now(&[before_peer]),
            Ok((true, false))
        );
        assert_eq!(partners.try_crdt_partner_now(&[owner]), Ok((false, false)));

        plain_sync.note_joined_peer(after_peer);
        assert_eq!(
            partners.try_crdt_partner_now(&[after_peer]),
            Ok((true, false))
        );

        // Reopen a second sync on the same topic before cancelling the first.
        let plain_store2 = KvStore::new(
            store_id(33),
            "Plain2".to_string(),
            owner,
            AccessPolicy::Signed,
        )
        .expect("plain store 2");
        let plain_sync2 = KvStoreSync::new(
            plain_store2,
            Arc::clone(&pubsub),
            "kv-rp-plain".to_string(),
            peer(1),
            Some(owner),
        )
        .expect("plain sync 2");
        plain_sync2.start().await.expect("start plain 2");
        assert_eq!(partners.topic_count_for_test(), 2);

        plain_sync.cancel_sync();
        for _ in 0..40 {
            if partners.topic_count_for_test() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(partners.topic_count_for_test(), 1);
        drop(plain_sync);
        assert_eq!(partners.topic_count_for_test(), 1);

        plain_sync2.cancel_sync();
        for _ in 0..40 {
            if partners.topic_count_for_test() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(partners.topic_count_for_test(), 0);
        drop(plain_sync2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_readonly_kv_joiner_announces_partner_before_slot_zero_wait() {
        let kp_owner = crate::identity::AgentKeypair::generate().expect("owner kp");
        let kp_joiner = crate::identity::AgentKeypair::generate().expect("joiner kp");
        let id_owner = kp_owner.agent_id();
        let id_joiner = kp_joiner.agent_id();

        let pubsub_owner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_owner)),
            )
            .expect("pubsub_owner"),
        );
        let pubsub_joiner = Arc::new(
            PubSubManager::new(
                make_node().await,
                Arc::new(crate::gossip::SigningContext::from_keypair(&kp_joiner)),
            )
            .expect("pubsub_joiner"),
        );

        let topic = "kv-2595-readonly-immediate-partner".to_string();
        let side = format!("{topic}{STATE_SYNC_TOPIC_SUFFIX}");
        let topics = vec![topic.clone(), side.clone()];
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bridge_cancel = tokio_util::sync::CancellationToken::new();
        let mut handles = spawn_partition_bridge(
            Arc::clone(&pubsub_owner),
            Arc::clone(&pubsub_joiner),
            &topics,
            Arc::clone(&partitioned),
            bridge_cancel.clone(),
        )
        .await;
        handles.extend(
            spawn_partition_bridge(
                Arc::clone(&pubsub_joiner),
                Arc::clone(&pubsub_owner),
                &topics,
                Arc::clone(&partitioned),
                bridge_cancel.clone(),
            )
            .await,
        );

        let mut owner_store = KvStore::new(
            store_id(255),
            "plain-ro".to_string(),
            id_owner,
            AccessPolicy::Signed,
        )
        .expect("owner store");
        owner_store
            .put(
                "k1".to_string(),
                b"v1".to_vec(),
                "text/plain".to_string(),
                peer(1),
            )
            .expect("seed k1");
        let owner = KvStoreSync::new(
            owner_store,
            Arc::clone(&pubsub_owner),
            topic.clone(),
            peer(1),
            Some(id_owner),
        )
        .expect("owner sync");
        let mut side_probe = pubsub_owner.subscribe(side).await;
        owner.start().await.expect("start owner");

        let joiner = KvStoreSync::new(
            KvStore::new_replica(
                store_id(255),
                String::new(),
                Some(id_owner),
                crate::kv::store::AnchorChannel::RestParam,
            ),
            Arc::clone(&pubsub_joiner),
            topic,
            peer(2),
            Some(id_joiner),
        )
        .expect("joiner sync");
        joiner.start().await.expect("start joiner");

        // OwnerAnnounce is published by the owner's responder loop strictly
        // after recording the verified StateRequest sender, so observing it
        // within 700 ms proves the read-only joiner announced itself before
        // the 800-1200 ms slot-0 StateRequest delay.
        tokio::time::timeout(Duration::from_millis(700), async {
            loop {
                let msg = side_probe.recv().await.expect("side probe open");
                if matches!(
                    bincode::deserialize::<KvSyncMessage>(&msg.payload),
                    Ok(KvSyncMessage::OwnerAnnounce {
                        owner: announced_owner,
                        ..
                    }) if announced_owner == id_owner
                ) {
                    break;
                }
            }
        })
        .await
        .expect("owner must observe read-only joiner before slot-0 StateRequest wait");

        assert_eq!(
            pubsub_owner
                .reconnect_partners()
                .try_crdt_partner_now(&[id_joiner]),
            Ok((true, false)),
            "owner must classify read-only joiner as crdt_partner immediately"
        );
        assert!(
            owner.joined_peers().contains(&id_joiner),
            "owner must record read-only joiner in joined_peers immediately"
        );
        assert_eq!(
            owner.state_sync_snapshot().requests_sent,
            0,
            "non-empty plain Signed owner must still send zero startup StateRequests"
        );

        bridge_cancel.cancel();
        for handle in handles {
            handle.abort();
        }
        let _ = owner.stop().await;
        let _ = joiner.stop().await;
    }
}
