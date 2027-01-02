//! Runtime service that consumes this agent's inbox topic, runs the
//! signature-first pipeline from `docs/design/dm-over-gossip.md`, and
//! bridges decrypted payloads into [`crate::direct::DirectMessaging`].

use crate::contacts::ContactStore;
use crate::direct::DirectMessaging;
use crate::dm::{
    ack_semantics, decrypt_envelope_payload, dm_inbox_topic, now_unix_ms,
    validate_timestamp_window, DmAckOutcome, DmBody, DmEnvelope, DmOriginAttestation,
    EnvelopeBuilder, InFlightAcks, RecentDeliveryCache, DM_PROTOCOL_DURABLE_ACK, DM_PROTOCOL_V1,
    DM_PROTOCOL_VERSION, MAX_ENVELOPE_BYTES,
};
use crate::dm_admission::{DmAcceptReason, DmAdmission};
use crate::error::{NetworkError, NetworkResult};
use crate::gossip::{PubSubManager, PubSubMessage, SigningContext, Subscription};
use crate::groups::kem_envelope::AgentKemKeypair;
use crate::identity::{AgentId, MachineId, MachineKeypair};
use crate::network::NetworkNode;
use crate::revocation::RevocationSet;
use crate::trust::{TrustContext, TrustDecision, TrustEvaluator};
use async_trait::async_trait;
use bytes::Bytes;
use saorsa_gossip_types::TopicId;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, RwLock};
use tokio::task::{JoinHandle, JoinSet};

const ACK_ENVELOPE_LIFETIME_MS: u64 = 60_000;
/// The pinned pubsub Critical-priority contract permits ten seconds waiting
/// at its FIFO gate plus ten seconds for the send itself. Keep each durable
/// ACK route alive for that complete healthy-congestion budget plus slack.
const DURABLE_ACK_ROUTE_TIMEOUT: Duration = Duration::from_secs(22);
/// ACK envelopes are small, but the queue is bounded so a disconnected mesh
/// cannot turn sender retries into unbounded retained work.
const DURABLE_ACK_QUEUE_CAPACITY: usize = 256;
/// Bound the number of ACK jobs simultaneously holding pubsub fan-out work.
const DURABLE_ACK_MAX_CONCURRENT: usize = 32;

/// Direct durable frames waiting for ingest. At the envelope cap this holds
/// about 18 MiB (decoded and wire copies). A full queue withholds the ACK and the sender uses gossip.
const DIRECT_DURABLE_QUEUE_CAPACITY: usize = 32;
/// How long an ACK to a directly connected sender may take to send before the
/// gossip routes are used.
const DIRECT_FIRST_ACK_TIMEOUT: Duration = Duration::from_secs(2);
/// Shared with the daemon's predecessor listener. A literal prefix alone is
/// ordinary DM text until the suffix is a verified signed pubsub envelope.
pub const GROUP_PREDECESSOR_RELAY_DM_PREFIX: &[u8] = b"X0X-GROUP-PREDECESSOR-RELAY-V1\n";

/// The byte prefixes production registers as typed-DM routes when the DM
/// inbox starts (`start_dm_inbox_when_gossip_ready`). The raw-QUIC dispatch
/// consults this table for UNVERIFIED frames even BEFORE the inbox exists
/// (N12: the raw listener starts earlier and passes an empty route list —
/// without this, the startup window would re-open the user-DM leak).
///
/// `PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX` is defined in the server layer; its
/// literal is repeated here and pinned equal by a server-side test.
pub(crate) const PRODUCTION_TYPED_DM_PREFIXES: [&[u8]; 25] = [
    crate::exec::EXEC_DM_PREFIX,
    GROUP_PREDECESSOR_RELAY_DM_PREFIX,
    crate::share_grant::SHARE_GRANT_DM_PREFIX,
    crate::share_grant::names::SHARE_GRANT_V2_DM_PREFIX,
    crate::share_grant::supersedes::SHARE_GRANT_V3_DM_PREFIX,
    crate::history::classify::GROUP_PUBLIC_MESSAGE_DM_PREFIX,
    crate::history::classify::KV_STORE_DELTA_DM_PREFIX,
    b"X0X-PUBLIC-GROUP-BOOTSTRAP-V2\n",
    crate::gui::remote::SHOW_REQUEST_PREFIX,
    crate::gui::remote::SHOW_RESULT_PREFIX,
    crate::gui::remote::ACTIVITY_PREFIX,
    crate::revocation_push::GRANT_REVOCATION_PUSH_PREFIX,
    crate::groups::join_outcome::JOIN_REQUEST_OUTCOME_DM_PREFIX,
    crate::share_grant::data_read::DATA_READ_REQUEST_DM_PREFIX,
    crate::share_grant::data_read::DATA_READ_REPLY_DM_PREFIX,
    crate::share_grant::data_read::DATA_WRITE_REQUEST_DM_PREFIX,
    crate::wire_v4::WIRE_V4_ENVELOPE_PREFIX,
    crate::wire_v4::WIRE_V4_BATCH_PREFIX,
    crate::negentropy_carrier::NEGENTROPY_SYNC_PREFIX,
    crate::leaf_protocol::LEAF_FILTER_PREFIX,
    crate::leaf_protocol::LEAF_LIGHTPUSH_PREFIX,
    x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX,
    crate::connect_requests::CONNECT_REQUEST_DM_PREFIX,
    crate::connect_requests::CONNECT_ACCEPT_DM_PREFIX,
    crate::typing::TYPING_DM_PREFIX,
];

/// Whether these bytes claim one of the production typed-DM protocols
/// (prefix match only — recognition, not validation).
pub(crate) fn recognized_production_typed_prefix(payload: &[u8]) -> bool {
    PRODUCTION_TYPED_DM_PREFIXES
        .iter()
        .any(|prefix| payload.starts_with(prefix))
}

/// Whether a payload must never become an ordinary DM, even when no typed route
/// claims it.
fn is_never_generic(payload: &[u8]) -> bool {
    payload.starts_with(crate::revocation_push::GRANT_REVOCATION_PUSH_PREFIX)
        || crate::connect_requests::is_connect_dm_payload(payload)
        || payload.starts_with(x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX)
}

/// Largest signed V2 envelope accepted in a predecessor relay frame
/// (512 KiB). This is a receive bound: a gossip DM can carry at most
/// [`crate::dm::MAX_PAYLOAD_BYTES`] of it.
pub(crate) const PREDECESSOR_RELAY_MAX_ENVELOPE_BYTES: usize = 512 * 1024;

/// Outcome of the C5 live Direct/typed ACK hedge.
///
/// Direct send-ok is never a sender receipt. The waiter completes only when
/// the same v2 envelope arrives and matches `acks_request_id`. Missing Direct
/// is fail-open so the inbox + compatibility-bus gossip hedges still count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectAckHedgeOutcome {
    Sent,
    SkippedNoDirect,
    Failed,
}

/// Send on a live Direct/typed path: an already-committed v2 ACK envelope, or
/// a direct durable frame offered by the send path.
///
/// Implementations must not treat a successful send as waiter completion and
/// must not fail the durable ACK when no Direct connection exists.
#[async_trait]
pub(crate) trait DirectAckHedge: Send + Sync {
    async fn hedge(&self, recipient: AgentId, encoded: Bytes) -> DirectAckHedgeOutcome;

    /// Send one frame to `machine` if it is connected now.
    async fn send_to_machine(&self, machine: MachineId, frame: Bytes) -> DirectAckHedgeOutcome;
}

/// Production C5 hedge: send the same v2 ACK envelope on live Direct/typed.
pub(crate) struct LiveDirectAckHedge {
    pub network: Arc<NetworkNode>,
    pub dm: Arc<DirectMessaging>,
    pub sender_agent_id: AgentId,
}

#[async_trait]
impl DirectAckHedge for LiveDirectAckHedge {
    async fn hedge(&self, recipient: AgentId, encoded: Bytes) -> DirectAckHedgeOutcome {
        let Some(machine) = self.dm.get_machine_id(&recipient).await else {
            return DirectAckHedgeOutcome::SkippedNoDirect;
        };
        self.send_to_machine(machine, encoded).await
    }

    async fn send_to_machine(&self, machine: MachineId, frame: Bytes) -> DirectAckHedgeOutcome {
        let peer = ant_quic::PeerId(machine.0);
        if !self.network.is_connected(&peer).await {
            return DirectAckHedgeOutcome::SkippedNoDirect;
        }
        match self
            .network
            .send_direct(&peer, self.sender_agent_id.as_bytes(), frame.as_ref())
            .await
        {
            Ok(()) => DirectAckHedgeOutcome::Sent,
            Err(_) => DirectAckHedgeOutcome::Failed,
        }
    }
}

/// How long the durable path waits for a typed-route handler to report
/// completion before withholding the ACK (ADR 0030 §7).
///
/// Deliberately shorter than the sender's per-attempt budget
/// (`DM_TIMEOUT_MAX_MS`, 30 s): waiting longer than the sender will wait can
/// only pin this receiver on an ACK nobody is still listening for. The
/// campaign draft instead waited out the envelope's remaining lifetime — up
/// to 120 s — inline on the serial inbox loop, which would stall every later
/// DM and ACK behind one slow handler. The budget is a receiver-side
/// liveness bound, not a correctness one: timing out withholds the ACK, and
/// the sender retries.
const DURABLE_TYPED_COMPLETION_TIMEOUT: Duration = Duration::from_secs(20);

const AUTHENTICATED_MACHINE_BINDING_CAPACITY: usize = 65_536;
/// #1659: verified machines remembered for one agent. One more marks that
/// agent overflowed and does not grow the set.
const ACCEPTED_MACHINES_PER_AGENT: usize = 8;
/// #1659: (agent, machine) pairs in one cache. The cap is three shares:
/// Trusted or Known contacts, protected non-contacts, and strangers.
const ACCEPTED_MACHINE_PAIR_CAPACITY: usize = 65_536;
/// Stranger share of [`ACCEPTED_MACHINE_PAIR_CAPACITY`]. A new stranger
/// pair evicts the least-recently used stranger pair that is not pinned.
/// A revoked machine is pinned, up to 2 per agent. The share also caps
/// those pins at [`STRANGER_REVOKED_PIN_CAP`], so a flood of self-issued
/// revocations cannot pin every slot. Eviction pins a revoked pair that
/// is not yet a pin when the cap and the per-agent limit both have room,
/// including a pair recorded clean and revoked later. A later revoked
/// pair does not replace a pin already held. A pin is never evicted to
/// make room. Leaving the stranger share releases that agent's pins.
/// A revoked pair that does not fit is remembered, up to this share's
/// size and 8 machines for one agent. The oldest of those records is
/// forgotten. A clean stranger pair can still be evicted. Those losses
/// are residuals. An unknown revocation answer is not evicted. It does
/// not evict a contact pair or a protected non-contact pair. This share
/// stays reserved when the other shares are full.
const ACCEPTED_MACHINE_STRANGER_PAIRS: usize = 4_096;
/// Confirmed revoked pairs that stay pinned in the stranger share.
/// Half of [`ACCEPTED_MACHINE_STRANGER_PAIRS`]. A smaller stranger share
/// uses half of that share. A revoked pair is pinned when this cap and
/// the per-agent limit both have room. The inbox never evicts a pin.
/// When the cap is full, an unattested DM or ACK is refused only for an
/// agent who still has a dropped or unpinned revoked pair. A sender with
/// no such record keeps ADR 0021 policy. A contact or a protected
/// non-contact is not refused for the cap. In-memory stranger pins and
/// dropped-pair records stay in process memory and drop on restart, while
/// `(agent, revoked_machine)` links captured when a machine revocation arrives
/// persist in `revoked-machine-links.bin` (#2535) within the same per-agent
/// and share bounds.
const STRANGER_REVOKED_PIN_CAP: usize = ACCEPTED_MACHINE_STRANGER_PAIRS / 2;
/// Protected non-contact share of [`ACCEPTED_MACHINE_PAIR_CAPACITY`].
/// A member of a group whose admission needs an invite or approval, or a
/// verified grantor or grantee, uses this share when that peer is not a
/// Trusted or Known contact. OpenJoin membership does not. An agent that
/// is only listed in a received grant does not. A new pair past this share
/// evicts the least-recently used pair in this share that is not a pinned
/// revoked machine. One protected agent can pin 2 revoked machines. It does not take
/// a contact pair.
const ACCEPTED_MACHINE_PROTECTED_PAIRS: usize = 16_384;
/// #1659: agents that can be named as overflowed. A further agent is
/// counted and is not a reason to refuse any other sender.
const ACCEPTED_MACHINE_OVERFLOW_AGENTS: usize = 4_096;
/// Minimum gap between unattested-drop and attribution-cap warnings.
/// A flood must not emit one `warn!` per DM. The gap is per sender, so
/// one sender cannot mask the warning for another. A sender past
/// [`UNATTESTED_WARN_SENDERS`] shares one interval.
const UNATTESTED_DROP_WARN_INTERVAL_MS: u64 = 60_000;
/// Senders remembered for that per-sender gap. A further sender shares
/// one interval while every remembered interval is still open. A slot
/// whose interval has expired is reused. A live slot is not taken.
const UNATTESTED_WARN_SENDERS: usize = 256;
/// Agents whose standing epoch is remembered. Each standing write takes
/// the next value from a process-wide clock. Eviction does not reuse that
/// generation. A further agent evicts the oldest stranger epoch, then the
/// oldest protected epoch. A contact epoch is evicted only when no other
/// epoch remains. Evicting an epoch does not drop machine attribution.
const RELATIONSHIP_EPOCH_CAPACITY: usize = 8_192;
/// Revoked machines one agent can pin in the protected share, the stranger
/// share, or a contact promotion. Eviction takes a non-revoked pair first
/// and does not drop a pinned pair. A further revoked machine for that
/// agent can be evicted. Two covers the machine just revoked and one
/// earlier revocation. The pin needs the revocation probe `x0xd` installs.
const PINNED_REVOKED_MACHINES_PER_AGENT: usize = 2;

#[derive(Debug, Clone, Copy)]
pub(crate) struct AuthenticatedMachineBinding {
    pub(crate) machine_id: MachineId,
    pub(crate) announced_at: u64,
    pub(crate) cert_not_after: Option<u64>,
    /// x0x #1150 (r7e): the certificate digest the recorded announcement
    /// committed to, in the announced-binding store; `cert_not_after` is that
    /// certificate's expiry. Always `None` in the authenticated-binding store.
    pub(crate) cert_digest: Option<[u8; 32]>,
    last_used: (std::time::Instant, u64),
}

/// Group, grant, or contact check for attribution.
///
/// `Some(true)` means the peer is a protected non-contact: a member of a
/// group whose admission needs an invite or approval, or a grant party.
/// OpenJoin membership is not protection. `Some(false)` means the peer is
/// a stranger unless the caller also has a Trusted or Known contact.
/// `None` means the check could not run; callers keep the standing already
/// stored. The closure must not lock this cache.
#[derive(Clone)]
pub(crate) struct AttributionRelationshipProbe {
    inner: std::sync::Arc<dyn Fn(AgentId) -> Option<bool> + Send + Sync>,
}

impl std::fmt::Debug for AttributionRelationshipProbe {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AttributionRelationshipProbe")
    }
}

impl AttributionRelationshipProbe {
    /// Test probe that always answers. Production installs [`Self::from_answer`].
    #[cfg(test)]
    pub(crate) fn from_fn(probe: impl Fn(AgentId) -> bool + Send + Sync + 'static) -> Self {
        Self::from_answer(move |agent_id| Some(probe(agent_id)))
    }

    pub(crate) fn from_answer(
        probe: impl Fn(AgentId) -> Option<bool> + Send + Sync + 'static,
    ) -> Self {
        Self {
            inner: std::sync::Arc::new(probe),
        }
    }

    fn answer(&self, agent_id: AgentId) -> Option<bool> {
        (self.inner)(agent_id)
    }
}

/// Whether a machine is revoked. Used only to pin protected-share pairs.
/// The closure must not lock this cache. `x0xd` installs it.
///
/// `Some(true)` is a confirmed revocation and counts toward the per-agent
/// pin. `Some(false)` is a confirmed clean machine and can be evicted.
/// `None` is an unknown answer, including a busy revocation lock. An
/// unknown pair cannot be evicted, and it does not count as a confirmed
/// newer revocation.
#[derive(Clone)]
struct RevokedMachineProbe {
    inner: std::sync::Arc<dyn Fn(MachineId) -> Option<bool> + Send + Sync>,
}

impl std::fmt::Debug for RevokedMachineProbe {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RevokedMachineProbe")
    }
}

/// Pin decision for one accepted pair.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RevocationPin {
    /// Confirmed revoked. Counts toward the two newer pins for this agent.
    Revoked,
    /// Confirmed not revoked. Eviction may drop the pair.
    Clean,
    /// The probe could not answer. Eviction must leave the pair in place,
    /// and the pair must not count as a confirmed revocation.
    Unknown,
}

impl RevokedMachineProbe {
    fn from_fn(probe: impl Fn(MachineId) -> Option<bool> + Send + Sync + 'static) -> Self {
        Self {
            inner: std::sync::Arc::new(probe),
        }
    }

    fn answer(&self, machine_id: &MachineId) -> Option<bool> {
        (self.inner)(*machine_id)
    }
}

/// Who pays for an attributed pair inside the 65,536 cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttributionStanding {
    /// Trusted or Known contact. Pairs use the contact share.
    Contact,
    /// Invite-or-approval group member, or a grant party, who is not a contact.
    /// Pairs use the protected share.
    Protected,
    /// Everyone else, including an OpenJoin co-member. Pairs use the stranger share.
    Stranger,
}

/// What the relationship probe returned before a standing is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttributionProbeView {
    /// No probe is installed. A library embedder without `x0xd` is this case.
    /// Only a Trusted or Known contact is protected.
    Absent,
    /// The probe could not answer. Keep the standing already stored.
    Unknown,
    /// Group admission needs an invite or approval, or a grant is live.
    Related,
    /// The probe ran and the peer is not a protected non-contact.
    Unrelated,
}

/// Contact trust wins. A definite probe answer is next. An unknown answer
/// keeps `current`, including contact protection that a busy lock must not clear.
pub(crate) fn standing_from_probe(
    contact: bool,
    probe: AttributionProbeView,
    current: AttributionStanding,
) -> AttributionStanding {
    if contact {
        return AttributionStanding::Contact;
    }
    match probe {
        AttributionProbeView::Related => AttributionStanding::Protected,
        AttributionProbeView::Unrelated | AttributionProbeView::Absent => {
            AttributionStanding::Stranger
        }
        AttributionProbeView::Unknown => current,
    }
}

pub(crate) fn probe_view(
    probe: Option<&AttributionRelationshipProbe>,
    agent_id: AgentId,
) -> AttributionProbeView {
    match probe {
        None => AttributionProbeView::Absent,
        Some(probe) => match probe.answer(agent_id) {
            Some(true) => AttributionProbeView::Related,
            Some(false) => AttributionProbeView::Unrelated,
            None => AttributionProbeView::Unknown,
        },
    }
}

/// Bounded LRU cache of authenticated agent→machine bindings.
///
/// Bindings survive reachability-cache eviction and are refreshed by accepted
/// identity announcements and inbound DMs. At the generous capacity ceiling,
/// the least-recently-used binding is evicted and every eviction is logged;
/// subsequent DMs from that agent degrade to the observable claim fallback.
///
/// When `set_change_notify` is installed, every mutation that changes
/// a retained machine, its expiry metadata, or drops a binding (clear /
/// eviction) wakes ADR-0074 §4 stream reauth — including the DM attestation
/// writer `record_authenticated_machine_binding`.
///
/// `accepted_machines` is the #1659 attribution memory. An identity
/// announcement records its machine when the announcement is accepted. A
/// DM records its machine only after decryption succeeds. An ACK records
/// its machine only after the trust check admits it and a waiter matches.
/// The set includes the retained binding, a machine a later binding
/// replaced, and a verified machine that lost timestamp selection. Evicting
/// a retained binding does not drop the set. The 65,536 pairs are three
/// shares. Trusted or Known contacts use the remainder after the other two
/// shares. Protected non-contacts (a group whose admission needs an invite
/// or approval, or a grant party) use 16,384 pairs. Strangers, including
/// OpenJoin co-members, use 4,096 pairs. A new pair past a non-contact
/// share evicts the least-recently used pair in that share. It does not
/// evict a contact pair. The stranger share stays reserved when the other
/// shares are full. A stranger flood that evicts a clean stranger pair, or
/// a revoked pair past the share pin cap, or a dropped-pair record past
/// the stranger share, is a residual. A revoked stranger pin stays, up to
/// 2 per agent and up to half the stranger share. Eviction pins a revoked
/// pair when both limits have room. Dropped-pair records are capped at
/// the stranger share, at most 8 machines for one agent.
/// Standing is chosen again on every record and on every contact
/// change. Dropping or downgrading a contact keeps protection that still
/// comes from a qualifying group or a grant. One agent can record 8
/// machines. A further machine is not recorded while the agent is at that
/// cap. After an eviction frees a slot, a later admitted machine is
/// recorded again. A machine past the per-agent cap is not recorded. That
/// loss of attribution is a residual. The set is process memory. A restart,
/// including a self-update restart, drops it. An undecryptable DM can move
/// the retained binding and does not admit that machine. A later DM or
/// ACK that is admitted through that retained binding records it.
/// Relationship epochs are capped at 8,192 agents. Each standing write
/// takes the next process-wide generation. Eviction does not reuse it.
/// A missing epoch reads the stored high-water mark of evicted epochs,
/// not the live clock. That mark is 0 until an epoch is evicted. A
/// protected peer is removed when its last accepted machine is gone and
/// its relationship epoch is gone. A protected agent's revoked machines
/// are pinned, up to 2 per agent, when the revocation probe confirms the
/// revocation. A stranger agent's revoked machines use the same per-agent
/// limit and a share cap of half the stranger share. A pin is never
/// evicted. Eviction pins a revoked pair when both limits have room.
/// A later revoked pair does not replace a pin. Leaving the stranger
/// share releases that agent's pins. A revoked pair that does not fit
/// is remembered only up to the stranger share size, and that agent is
/// refused only while the cap stays full and the record remains. A
/// restart drops the pins and those records. Contact
/// promotion and demotion keep the 2 newest revoked machines that fit.
/// An unknown answer does not evict
/// that pair and does not count as a confirmed revocation. Unknown pairs
/// that do not fit a contact promotion are dropped. A move into the
/// protected share that cannot fit those pairs is refused, and the pairs
/// stay in the share they already use.
#[derive(Debug)]
pub struct AuthenticatedMachineBindingCache {
    entries: std::collections::HashMap<AgentId, AuthenticatedMachineBinding>,
    by_machine: std::collections::BTreeSet<([u8; 32], [u8; 32])>,
    /// Machines accepted for each agent, including machines a later binding
    /// replaced (#1659). Not removed by LRU eviction. Bounded.
    accepted_machines: std::collections::HashMap<AgentId, std::collections::HashSet<MachineId>>,
    /// Agents whose verified history did not fit in the per-agent or pair cap.
    /// A machine past the cap is not in `accepted_machines`.
    overflowed_agents: std::collections::HashSet<AgentId>,
    /// Trusted or Known contacts. Their pairs use the contact share.
    contact_peers: std::collections::HashSet<AgentId>,
    /// Protected non-contacts. Their pairs use the protected share.
    protected_peers: std::collections::HashSet<AgentId>,
    /// Process-wide standing generation. A stale resolve does not overwrite it.
    /// A missing agent reads [`Self::evicted_epoch_high_water`], which is 0
    /// until an epoch is evicted. Bounded at 8,192 agents.
    relationship_epochs: std::collections::HashMap<AgentId, u64>,
    relationship_epoch_order: std::collections::BTreeSet<(u64, [u8; 32])>,
    relationship_epoch_index: std::collections::HashMap<AgentId, u64>,
    relationship_epoch_clock: u64,
    /// Clock value at the last epoch eviction. A missing epoch reads this,
    /// not [`Self::relationship_epoch_clock`]. It stays 0 until an eviction.
    evicted_epoch_high_water: u64,
    relationship_epoch_cap: usize,
    /// Group and grant check. Absent means only a contact is protected.
    relationship_probe: Option<AttributionRelationshipProbe>,
    /// Pre-decrypt rate-limit exemption for active admins/authorities of
    /// locally tracked groups (including pending join stubs and OpenJoin
    /// groups). Never used for #1659 attribution standing.
    group_authority_probe: Option<AttributionRelationshipProbe>,
    /// `Some` when `x0xd` has installed the revocation check used to pin
    /// revoked machines in the protected share. Absent means nothing is pinned.
    revoked_machine_probe: Option<RevokedMachineProbe>,
    attribution_pairs_len: usize,
    attribution_stranger_pairs_len: usize,
    attribution_protected_pairs_len: usize,
    attribution_per_agent: usize,
    attribution_pairs: usize,
    attribution_stranger_pairs: usize,
    attribution_protected_pairs: usize,
    attribution_overflow_agents: usize,
    /// Agents that overflowed after the name list was full.
    attribution_unnamed_overflows: u64,
    /// Stranger pairs the LRU dropped, plus an insert refused when no
    /// stranger pair could be dropped.
    attribution_stranger_overflows: u64,
    /// Last attribution-cap warning, monotonic milliseconds. One cache.
    attribution_overflow_warn_ms: u64,
    /// Least-recently used stranger pairs. Contacts and protected peers are not in this order.
    stranger_order: std::collections::BTreeSet<(u64, [u8; 32], [u8; 32])>,
    stranger_index: std::collections::HashMap<([u8; 32], [u8; 32]), u64>,
    stranger_clock: u64,
    /// Revoked stranger pairs that stay. Eviction does not remove one.
    stranger_revoked_pins: std::collections::HashSet<([u8; 32], [u8; 32])>,
    /// Pins grouped by agent. At most [`PINNED_REVOKED_MACHINES_PER_AGENT`].
    /// A count does not scan [`Self::stranger_revoked_pins`].
    stranger_pins_by_agent:
        std::collections::HashMap<AgentId, std::collections::HashSet<MachineId>>,
    /// Oldest-first records of revoked pairs that were dropped or could not
    /// be pinned. Capped at the stranger share size.
    revoked_unpinned_order: std::collections::BTreeSet<(u64, [u8; 32], [u8; 32])>,
    /// `(agent, machine)` to its order clock. Removal is one lookup.
    revoked_unpinned_index: std::collections::HashMap<([u8; 32], [u8; 32]), u64>,
    /// Machines in [`Self::revoked_unpinned_index`], grouped by agent.
    /// At most [`ACCEPTED_MACHINES_PER_AGENT`] per agent. An empty set is
    /// removed. The refusal check does not scan the whole index.
    revoked_unpinned_by_agent:
        std::collections::HashMap<AgentId, std::collections::HashSet<MachineId>>,
    revoked_unpinned_clock: u64,
    /// Accept order for every share, including contacts. Demotion and
    /// promotion use it so the newest revoked pairs stay.
    pair_recency: std::collections::HashMap<([u8; 32], [u8; 32]), u64>,
    pair_recency_clock: u64,
    /// Least-recently used protected non-contact pairs.
    protected_order: std::collections::BTreeSet<(u64, [u8; 32], [u8; 32])>,
    protected_index: std::collections::HashMap<([u8; 32], [u8; 32]), u64>,
    protected_clock: u64,
    capacity: usize,
    recency: std::collections::BTreeSet<(std::time::Instant, u64, [u8; 32])>,
    clock: u64,
    /// ADR-0074 §4: wake open-stream reauth after a retained-machine change.
    change_notify: Option<std::sync::Arc<tokio::sync::Notify>>,
    /// Broadcast `(AgentId, MachineId)` whenever an authenticated binding lands or updates.
    binding_events: Option<tokio::sync::broadcast::Sender<(AgentId, MachineId)>>,
    /// #901: roster members that had no retained binding at a roster
    /// resolve. Counts resolve-time misses, not distinct agents. Internal;
    /// the debug line in [`Self::note_roster_misses`] reports it.
    roster_members_without_binding: u64,
    /// #901: the part of [`Self::roster_members_without_binding`] where
    /// this cache still attributes a machine to the agent, so the capacity
    /// bound dropped the retained binding.
    roster_members_evicted: u64,
    /// Last roster-miss debug line, monotonic milliseconds.
    roster_miss_log_ms: u64,
    /// Test seam (#901): binding-resolve write-lock acquisitions.
    #[cfg(test)]
    resolve_lock_takes: u64,
}

impl Default for AuthenticatedMachineBindingCache {
    fn default() -> Self {
        Self {
            entries: std::collections::HashMap::new(),
            by_machine: Default::default(),
            accepted_machines: std::collections::HashMap::new(),
            overflowed_agents: std::collections::HashSet::new(),
            contact_peers: std::collections::HashSet::new(),
            protected_peers: std::collections::HashSet::new(),
            relationship_epochs: std::collections::HashMap::new(),
            relationship_epoch_order: std::collections::BTreeSet::new(),
            relationship_epoch_index: std::collections::HashMap::new(),
            relationship_epoch_clock: 0,
            evicted_epoch_high_water: 0,
            relationship_epoch_cap: RELATIONSHIP_EPOCH_CAPACITY,
            relationship_probe: None,
            group_authority_probe: None,
            revoked_machine_probe: None,
            attribution_pairs_len: 0,
            attribution_stranger_pairs_len: 0,
            attribution_protected_pairs_len: 0,
            attribution_per_agent: ACCEPTED_MACHINES_PER_AGENT,
            attribution_pairs: ACCEPTED_MACHINE_PAIR_CAPACITY,
            attribution_stranger_pairs: ACCEPTED_MACHINE_STRANGER_PAIRS,
            attribution_protected_pairs: ACCEPTED_MACHINE_PROTECTED_PAIRS,
            attribution_overflow_agents: ACCEPTED_MACHINE_OVERFLOW_AGENTS,
            attribution_unnamed_overflows: 0,
            attribution_stranger_overflows: 0,
            attribution_overflow_warn_ms: 0,
            stranger_order: std::collections::BTreeSet::new(),
            stranger_index: std::collections::HashMap::new(),
            stranger_clock: 0,
            stranger_revoked_pins: std::collections::HashSet::new(),
            stranger_pins_by_agent: std::collections::HashMap::new(),
            revoked_unpinned_order: std::collections::BTreeSet::new(),
            revoked_unpinned_index: std::collections::HashMap::new(),
            revoked_unpinned_by_agent: std::collections::HashMap::new(),
            revoked_unpinned_clock: 0,
            pair_recency: std::collections::HashMap::new(),
            pair_recency_clock: 0,
            protected_order: std::collections::BTreeSet::new(),
            protected_index: std::collections::HashMap::new(),
            protected_clock: 0,
            recency: std::collections::BTreeSet::new(),
            capacity: AUTHENTICATED_MACHINE_BINDING_CAPACITY,
            clock: 0,
            change_notify: None,
            binding_events: None,
            roster_members_without_binding: 0,
            roster_members_evicted: 0,
            roster_miss_log_ms: 0,
            #[cfg(test)]
            resolve_lock_takes: 0,
        }
    }
}

impl AuthenticatedMachineBindingCache {
    /// Indexed routing candidates only; authority is rechecked at point of use.
    pub(crate) fn agents_on_machine(&self, machine: MachineId, limit: usize) -> Vec<AgentId> {
        self.by_machine
            .range((machine.0, [0; 32])..=(machine.0, [255; 32]))
            .take(limit)
            .map(|(_, agent)| AgentId(*agent))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: std::collections::HashMap::new(),
            by_machine: Default::default(),
            accepted_machines: std::collections::HashMap::new(),
            overflowed_agents: std::collections::HashSet::new(),
            contact_peers: std::collections::HashSet::new(),
            protected_peers: std::collections::HashSet::new(),
            relationship_epochs: std::collections::HashMap::new(),
            relationship_epoch_order: std::collections::BTreeSet::new(),
            relationship_epoch_index: std::collections::HashMap::new(),
            relationship_epoch_clock: 0,
            evicted_epoch_high_water: 0,
            relationship_epoch_cap: RELATIONSHIP_EPOCH_CAPACITY,
            relationship_probe: None,
            group_authority_probe: None,
            revoked_machine_probe: None,
            attribution_pairs_len: 0,
            attribution_stranger_pairs_len: 0,
            attribution_protected_pairs_len: 0,
            attribution_per_agent: ACCEPTED_MACHINES_PER_AGENT,
            attribution_pairs: ACCEPTED_MACHINE_PAIR_CAPACITY,
            attribution_stranger_pairs: ACCEPTED_MACHINE_STRANGER_PAIRS,
            attribution_protected_pairs: ACCEPTED_MACHINE_PROTECTED_PAIRS,
            attribution_overflow_agents: ACCEPTED_MACHINE_OVERFLOW_AGENTS,
            attribution_unnamed_overflows: 0,
            attribution_stranger_overflows: 0,
            attribution_overflow_warn_ms: 0,
            stranger_order: std::collections::BTreeSet::new(),
            stranger_index: std::collections::HashMap::new(),
            stranger_clock: 0,
            stranger_revoked_pins: std::collections::HashSet::new(),
            stranger_pins_by_agent: std::collections::HashMap::new(),
            revoked_unpinned_order: std::collections::BTreeSet::new(),
            revoked_unpinned_index: std::collections::HashMap::new(),
            revoked_unpinned_by_agent: std::collections::HashMap::new(),
            revoked_unpinned_clock: 0,
            pair_recency: std::collections::HashMap::new(),
            pair_recency_clock: 0,
            protected_order: std::collections::BTreeSet::new(),
            protected_index: std::collections::HashMap::new(),
            protected_clock: 0,
            recency: std::collections::BTreeSet::new(),
            capacity: capacity.max(1),
            clock: 0,
            change_notify: None,
            binding_events: None,
            roster_members_without_binding: 0,
            roster_members_evicted: 0,
            roster_miss_log_ms: 0,
            #[cfg(test)]
            resolve_lock_takes: 0,
        }
    }

    #[cfg(test)]
    fn with_attribution_limits(
        mut self,
        per_agent: usize,
        pairs: usize,
        overflow_agents: usize,
    ) -> Self {
        self.set_attribution_limits_for_test(per_agent, pairs, overflow_agents);
        self
    }

    /// Lower the #1659 caps. Call this before any `record`. Limits below 1
    /// become 1.
    #[cfg(test)]
    pub(crate) fn set_attribution_limits_for_test(
        &mut self,
        per_agent: usize,
        pairs: usize,
        overflow_agents: usize,
    ) {
        self.attribution_per_agent = per_agent.max(1);
        self.attribution_pairs = pairs.max(1);
        self.attribution_overflow_agents = overflow_agents.max(1);
        // A lowered pair cap in tests is a contact-and-stranger budget.
        // The protected share is set with its own helper so it does not
        // consume the contact remainder.
        self.attribution_protected_pairs = 0;
    }

    /// Machines this cache has accepted for `agent_id`.
    ///
    /// The retained binding is one of them. A machine a later update replaced
    /// stays in the list. #1659 uses the list so a machine revocation remains
    /// attributable after the retained binding moves.
    pub(crate) fn machines_accepted_for(&self, agent_id: &AgentId) -> Vec<MachineId> {
        self.accepted_machines
            .get(agent_id)
            .map(|machines| machines.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Whether this agent's per-agent or pair cap refused another machine.
    ///
    /// A `true` result does not by itself refuse an unattested DM. Machines
    /// past the cap are absent from [`Self::machines_accepted_for`].
    pub(crate) fn attribution_requires_attestation(&self, agent_id: &AgentId) -> bool {
        self.overflowed_agents.contains(agent_id)
    }

    /// Mark or clear contact protection for `agent_id`.
    ///
    /// `true` is the contact share. `false` moves that agent's pairs into
    /// the stranger share, which may evict the least-recently used stranger
    /// pair. A group or grant that should survive a contact downgrade uses
    /// [`with_contact_standing`].
    pub(crate) fn set_relationship_peer(&mut self, agent_id: AgentId, relationship: bool) {
        self.set_standing(
            agent_id,
            if relationship {
                AttributionStanding::Contact
            } else {
                AttributionStanding::Stranger
            },
        );
    }

    pub(crate) fn standing_of(&self, agent_id: AgentId) -> AttributionStanding {
        if self.contact_peers.contains(&agent_id) {
            AttributionStanding::Contact
        } else if self.protected_peers.contains(&agent_id) {
            AttributionStanding::Protected
        } else {
            AttributionStanding::Stranger
        }
    }

    /// Standing generation for `agent_id`.
    ///
    /// A stored generation starts at 1. Eviction removes the entry and does
    /// not reset the clock. A missing entry reads
    /// [`Self::evicted_epoch_high_water`], not the live clock. That mark
    /// moves only when an epoch is evicted. A resolve that read an earlier
    /// value cannot match after a later write, including one that eviction
    /// then forgot. A standing write that does not evict leaves the mark
    /// unchanged, so a new contact can still be stored.
    pub(crate) fn relationship_epoch(&self, agent_id: AgentId) -> u64 {
        self.relationship_epochs
            .get(&agent_id)
            .copied()
            .unwrap_or(self.evicted_epoch_high_water)
    }

    /// Apply `standing` and mint a generation so an older resolve cannot overwrite it.
    pub(crate) fn set_standing(&mut self, agent_id: AgentId, standing: AttributionStanding) {
        self.apply_standing(agent_id, standing);
        self.mint_relationship_epoch(agent_id);
    }

    /// Apply `standing` only when no later write has bumped the epoch.
    pub(crate) fn set_standing_if_epoch(
        &mut self,
        agent_id: AgentId,
        standing: AttributionStanding,
        epoch: u64,
    ) -> bool {
        if self.relationship_epoch(agent_id) != epoch {
            return false;
        }
        self.set_standing(agent_id, standing);
        true
    }

    fn mint_relationship_epoch(&mut self, agent_id: AgentId) {
        if let Some(seq) = self.relationship_epoch_index.remove(&agent_id) {
            self.relationship_epoch_order.remove(&(seq, agent_id.0));
        }
        self.relationship_epoch_clock = self.relationship_epoch_clock.saturating_add(1);
        let generation = self.relationship_epoch_clock;
        self.relationship_epochs.insert(agent_id, generation);
        self.relationship_epoch_order
            .insert((generation, agent_id.0));
        self.relationship_epoch_index.insert(agent_id, generation);
        while self.relationship_epochs.len() > self.relationship_epoch_cap {
            if !self.evict_relationship_epoch(agent_id) {
                break;
            }
        }
    }

    /// Drop one epoch that is not `keep` when another candidate exists.
    /// Strangers go first, then protected peers, then contacts.
    fn evict_relationship_epoch(&mut self, keep: AgentId) -> bool {
        let victim = self
            .oldest_epoch(AttributionStanding::Stranger, Some(keep))
            .or_else(|| self.oldest_epoch(AttributionStanding::Stranger, None))
            .or_else(|| self.oldest_epoch(AttributionStanding::Protected, Some(keep)))
            .or_else(|| self.oldest_epoch(AttributionStanding::Protected, None))
            .or_else(|| self.oldest_epoch(AttributionStanding::Contact, Some(keep)))
            .or_else(|| self.oldest_epoch(AttributionStanding::Contact, None));
        let Some(agent_id) = victim else {
            return false;
        };
        self.forget_relationship_epoch(agent_id);
        self.release_idle_protected_peer(agent_id);
        true
    }

    fn oldest_epoch(
        &self,
        standing: AttributionStanding,
        skip: Option<AgentId>,
    ) -> Option<AgentId> {
        self.relationship_epoch_order.iter().find_map(|(_, agent)| {
            let agent_id = AgentId(*agent);
            if skip == Some(agent_id) || self.standing_of(agent_id) != standing {
                None
            } else {
                Some(agent_id)
            }
        })
    }

    fn forget_relationship_epoch(&mut self, agent_id: AgentId) {
        let removed = self.relationship_epochs.remove(&agent_id).is_some();
        if let Some(seq) = self.relationship_epoch_index.remove(&agent_id) {
            self.relationship_epoch_order.remove(&(seq, agent_id.0));
        }
        if removed {
            self.evicted_epoch_high_water = self
                .evicted_epoch_high_water
                .max(self.relationship_epoch_clock);
        }
    }

    /// Lower the epoch map cap. Call this before the writes under test.
    #[cfg(test)]
    pub(crate) fn set_relationship_epoch_limit_for_test(&mut self, agents: usize) {
        self.relationship_epoch_cap = agents.max(1);
    }

    fn apply_standing(&mut self, agent_id: AgentId, standing: AttributionStanding) {
        let current = self.standing_of(agent_id);
        if current == standing {
            return;
        }
        if standing == AttributionStanding::Protected {
            self.move_to_protected(agent_id, current);
            return;
        }
        let recency = self.machine_recency(agent_id);
        self.detach_pairs(agent_id, current);
        if standing == AttributionStanding::Contact {
            self.contact_peers.insert(agent_id);
            self.trim_contact_share(agent_id, &recency);
        } else {
            self.attach_stranger_pairs(agent_id, &recency);
        }
    }

    /// Move `agent_id` into the protected share without passing its cap.
    ///
    /// Confirmed revoked pairs and unknown pairs have to fit before the
    /// move. When they do not, the move is refused and the pairs stay in
    /// `current`. Clean pairs that still do not fit are dropped. They are
    /// not left outside a share, and they do not raise the protected count.
    fn move_to_protected(&mut self, agent_id: AgentId, current: AttributionStanding) {
        let machines = self.machines_accepted_for(&agent_id);
        let snapshot = self.snapshot_revocations(machines.iter().copied());
        let classified: Vec<(MachineId, RevocationPin)> = machines
            .into_iter()
            .map(|machine| {
                (
                    machine,
                    snapshot
                        .get(&machine)
                        .copied()
                        .unwrap_or(RevocationPin::Unknown),
                )
            })
            .collect();
        let (_, protected_cap, _) = self.share_caps();
        let must_keep = classified
            .iter()
            .filter(|(_, pin)| *pin != RevocationPin::Clean)
            .count();
        while self.attribution_protected_pairs_len + must_keep > protected_cap {
            if !self.evict_lru_protected() {
                return;
            }
        }
        self.detach_pairs(agent_id, current);
        self.protected_peers.insert(agent_id);
        let room = protected_cap.saturating_sub(self.attribution_protected_pairs_len);
        let mut ordered = Vec::with_capacity(classified.len());
        for (machine, pin) in &classified {
            if *pin != RevocationPin::Clean {
                ordered.push(*machine);
            }
        }
        for (machine, pin) in &classified {
            if *pin == RevocationPin::Clean {
                ordered.push(*machine);
            }
        }
        for (index, machine) in ordered.into_iter().enumerate() {
            if index >= room {
                self.drop_accepted_pair(agent_id, machine);
                continue;
            }
            self.touch_protected(agent_id, machine);
            self.attribution_protected_pairs_len += 1;
        }
    }

    fn detach_pairs(&mut self, agent_id: AgentId, current: AttributionStanding) {
        match current {
            AttributionStanding::Contact => {
                self.contact_peers.remove(&agent_id);
            }
            AttributionStanding::Protected => {
                self.protected_peers.remove(&agent_id);
                self.forget_protected(agent_id);
            }
            AttributionStanding::Stranger => self.forget_stranger(agent_id),
        }
    }

    fn machine_recency(&self, agent_id: AgentId) -> std::collections::HashMap<MachineId, u64> {
        let mut recency = std::collections::HashMap::new();
        for machine in self.machines_accepted_for(&agent_id) {
            let seq = self
                .pair_recency
                .get(&(agent_id.0, machine.0))
                .copied()
                .unwrap_or(0);
            recency.insert(machine, seq);
        }
        recency
    }

    fn note_pair_recency(&mut self, agent_id: AgentId, machine_id: MachineId) {
        self.pair_recency_clock = self.pair_recency_clock.saturating_add(1);
        self.pair_recency
            .insert((agent_id.0, machine_id.0), self.pair_recency_clock);
    }

    fn attach_stranger_pairs(
        &mut self,
        agent_id: AgentId,
        recency: &std::collections::HashMap<MachineId, u64>,
    ) {
        let (_, _, stranger_cap) = self.share_caps();
        let mut machines = self.machines_accepted_for(&agent_id);
        let mut probe_ids = machines.clone();
        probe_ids.extend(
            self.stranger_order
                .iter()
                .map(|(_, _, machine)| MachineId(*machine)),
        );
        let snapshot = self.snapshot_revocations(probe_ids);
        self.release_clean_stranger_pins(&snapshot);
        machines.sort_by_key(|machine| {
            let pinned = self
                .stranger_revoked_pins
                .contains(&(agent_id.0, machine.0));
            let class = if pinned {
                0u8
            } else {
                match snapshot
                    .get(machine)
                    .copied()
                    .unwrap_or(RevocationPin::Unknown)
                {
                    RevocationPin::Revoked => 1,
                    RevocationPin::Unknown => 2,
                    RevocationPin::Clean => 3,
                }
            };
            let newest = std::cmp::Reverse(recency.get(machine).copied().unwrap_or(0));
            (class, newest)
        });
        let incoming = machines.len();
        while self.attribution_stranger_pairs_len.saturating_add(incoming) > stranger_cap {
            if !self.evict_lru_stranger_with(&snapshot) {
                break;
            }
            self.warn_attribution_pressure(agent_id);
        }
        let mut room = stranger_cap.saturating_sub(self.attribution_stranger_pairs_len);
        for machine in machines {
            let key = (agent_id.0, machine.0);
            let pin = snapshot
                .get(&machine)
                .copied()
                .unwrap_or(RevocationPin::Unknown);
            let already_pinned = self.stranger_revoked_pins.contains(&key);
            if room == 0 && !already_pinned {
                if pin == RevocationPin::Revoked {
                    self.mark_revoked_unpinned(agent_id, machine);
                }
                self.drop_accepted_pair(agent_id, machine);
                self.mark_attribution_overflow(agent_id);
                continue;
            }
            self.touch_stranger(agent_id, machine);
            self.attribution_stranger_pairs_len += 1;
            if room > 0 {
                room = room.saturating_sub(1);
            }
            self.note_stranger_revocation(agent_id, machine, pin);
        }
    }

    /// Drop this agent's clean and unknown pairs until the contact remainder
    /// can hold them. Keep the 2 newest confirmed revoked machines. Those
    /// pins can sit above the remainder. An unknown answer that does not
    /// fit is dropped, so it cannot fill the global pair cap.
    fn trim_contact_share(
        &mut self,
        agent_id: AgentId,
        recency: &std::collections::HashMap<MachineId, u64>,
    ) {
        let (contact_cap, _, _) = self.share_caps();
        let mut machines = self.machines_accepted_for(&agent_id);
        let snapshot = self.snapshot_revocations(machines.iter().copied());
        machines.sort_by_key(|machine| recency.get(machine).copied().unwrap_or(0));
        let mut clean = Vec::new();
        let mut unknown = Vec::new();
        let mut revoked = Vec::new();
        for machine in machines {
            match snapshot
                .get(&machine)
                .copied()
                .unwrap_or(RevocationPin::Unknown)
            {
                RevocationPin::Clean => clean.push(machine),
                RevocationPin::Unknown => unknown.push(machine),
                RevocationPin::Revoked => revoked.push(machine),
            }
        }
        while self.contact_pairs_len() > contact_cap {
            let Some(machine) = clean.first().copied() else {
                break;
            };
            clean.remove(0);
            self.drop_accepted_pair(agent_id, machine);
        }
        while self.contact_pairs_len() > contact_cap {
            let Some(machine) = unknown.first().copied() else {
                break;
            };
            unknown.remove(0);
            self.drop_accepted_pair(agent_id, machine);
        }
        while self.contact_pairs_len() > contact_cap
            && revoked.len() > PINNED_REVOKED_MACHINES_PER_AGENT
        {
            let machine = revoked.remove(0);
            self.drop_accepted_pair(agent_id, machine);
        }
    }

    fn drop_accepted_pair(&mut self, agent_id: AgentId, machine_id: MachineId) {
        if self
            .stranger_revoked_pins
            .contains(&(agent_id.0, machine_id.0))
        {
            return;
        }
        let removed = self
            .accepted_machines
            .get_mut(&agent_id)
            .is_some_and(|machines| machines.remove(&machine_id));
        if self
            .accepted_machines
            .get(&agent_id)
            .is_some_and(|machines| machines.is_empty())
        {
            self.accepted_machines.remove(&agent_id);
        }
        if !removed {
            return;
        }
        self.pair_recency.remove(&(agent_id.0, machine_id.0));
        self.attribution_pairs_len = self.attribution_pairs_len.saturating_sub(1);
        let key = (agent_id.0, machine_id.0);
        if let Some(seq) = self.stranger_index.remove(&key) {
            self.stranger_order.remove(&(seq, key.0, key.1));
            self.attribution_stranger_pairs_len =
                self.attribution_stranger_pairs_len.saturating_sub(1);
        }
        if let Some(seq) = self.protected_index.remove(&key) {
            self.protected_order.remove(&(seq, key.0, key.1));
            self.attribution_protected_pairs_len =
                self.attribution_protected_pairs_len.saturating_sub(1);
        }
    }

    fn forget_stranger(&mut self, agent_id: AgentId) {
        for machine in self.machines_accepted_for(&agent_id) {
            let key = (agent_id.0, machine.0);
            if let Some(seq) = self.stranger_index.remove(&key) {
                self.stranger_order.remove(&(seq, key.0, key.1));
                self.attribution_stranger_pairs_len =
                    self.attribution_stranger_pairs_len.saturating_sub(1);
            }
        }
        self.release_agent_stranger_pins(agent_id);
        self.clear_revoked_unpinned_agent(agent_id);
    }

    fn forget_protected(&mut self, agent_id: AgentId) {
        for machine in self.machines_accepted_for(&agent_id) {
            let key = (agent_id.0, machine.0);
            if let Some(seq) = self.protected_index.remove(&key) {
                self.protected_order.remove(&(seq, key.0, key.1));
                self.attribution_protected_pairs_len =
                    self.attribution_protected_pairs_len.saturating_sub(1);
            }
        }
    }

    /// Contact remainder, protected limit, and stranger limit.
    ///
    /// The protected and stranger numbers are the class limits. A full class
    /// evicts inside itself. The contact number is what remains of the pair
    /// cap after those two shares are reserved, so a full contact share still
    /// leaves the stranger share available.
    ///
    /// A class limit larger than the pair cap is a test budget. It does not
    /// reserve the whole cap, so contacts still fit. The global pair cap
    /// refuses the extra pairs, and that class does not evict until it
    /// reaches its own limit.
    fn share_caps(&self) -> (usize, usize, usize) {
        let total = self.attribution_pairs.max(1);
        let stranger_limit = self.attribution_stranger_pairs.max(1);
        let protected_limit = self.attribution_protected_pairs;
        let shares_fit = stranger_limit.saturating_add(protected_limit) <= total;
        let stranger_reserved = if shares_fit { stranger_limit } else { 0 };
        let protected_reserved = if shares_fit { protected_limit } else { 0 };
        let contact = total
            .saturating_sub(stranger_reserved)
            .saturating_sub(protected_reserved);
        (contact, protected_limit, stranger_limit)
    }

    fn contact_pairs_len(&self) -> usize {
        self.attribution_pairs_len
            .saturating_sub(self.attribution_stranger_pairs_len)
            .saturating_sub(self.attribution_protected_pairs_len)
    }

    /// Lower the stranger-pair budget. Call this before any stranger `record`.
    #[cfg(test)]
    pub(crate) fn set_stranger_pair_limit_for_test(&mut self, pairs: usize) {
        self.attribution_stranger_pairs = pairs.max(1);
    }

    /// Lower the protected non-contact budget. Call this before any protected `record`.
    #[cfg(test)]
    pub(crate) fn set_protected_pair_limit_for_test(&mut self, pairs: usize) {
        self.attribution_protected_pairs = pairs;
    }

    /// Overflowed agents that could not be named because the name list was full.
    #[cfg(test)]
    pub(crate) fn attribution_unnamed_overflows(&self) -> u64 {
        self.attribution_unnamed_overflows
    }

    /// Stranger LRU evictions, plus inserts refused because nothing could be evicted.
    #[cfg(test)]
    pub(crate) fn attribution_stranger_overflows(&self) -> u64 {
        self.attribution_stranger_overflows
    }

    /// Stranger pairs currently stored.
    #[cfg(test)]
    pub(crate) fn attribution_stranger_pairs_len(&self) -> usize {
        self.attribution_stranger_pairs_len
    }

    /// Dropped or unpinned revoked pairs still remembered.
    #[cfg(test)]
    pub(crate) fn revoked_unpinned_len(&self) -> usize {
        self.revoked_unpinned_index.len()
    }

    /// True when this agent still has a dropped or unpinned revoked pair.
    #[cfg(test)]
    pub(crate) fn revoked_unpinned_contains(&self, agent_id: AgentId) -> bool {
        self.revoked_unpinned_by_agent.contains_key(&agent_id)
    }

    /// Apply a clean probe answer to this agent's dropped-pair records.
    #[cfg(test)]
    pub(crate) fn refresh_unpinned_agent_for_test(&mut self, agent_id: AgentId) {
        self.refresh_unpinned_agent(agent_id);
    }

    /// Install the group-member and grant-party check. Replaces any
    /// previous probe. The probe does not by itself move stored pairs.
    /// The next record, a contact change, or [`Self::reclassify_attribution`]
    /// applies it.
    pub(crate) fn install_relationship_probe(&mut self, probe: AttributionRelationshipProbe) {
        self.relationship_probe = Some(probe);
    }

    /// Install the group-authority check used only to exempt pending-join and
    /// OpenJoin group admins from the pre-decrypt stranger DM rate limit.
    pub(crate) fn install_group_authority_probe(&mut self, probe: AttributionRelationshipProbe) {
        self.group_authority_probe = Some(probe);
    }

    /// Install the revocation check that pins protected-share pairs.
    /// Replaces any previous probe. A missing probe pins nothing.
    ///
    /// `Some(true)` is confirmed revoked. `Some(false)` is confirmed clean.
    /// `None` is unknown: the pair stays, and it is not a confirmed revocation.
    pub(crate) fn install_revoked_machine_probe(
        &mut self,
        probe: impl Fn(MachineId) -> Option<bool> + Send + Sync + 'static,
    ) {
        self.revoked_machine_probe = Some(RevokedMachineProbe::from_fn(probe));
    }

    /// Agents that already have attribution standing or an accepted machine.
    pub(crate) fn attribution_agents(&self) -> Vec<AgentId> {
        let mut agents = std::collections::HashSet::new();
        agents.extend(self.accepted_machines.keys().copied());
        agents.extend(self.contact_peers.iter().copied());
        agents.extend(self.protected_peers.iter().copied());
        agents.into_iter().collect()
    }

    /// #2535: `(agent, is_protected)` pairs whose accepted-machine attribution
    /// set holds `machine_id`, ordered with protected/contact peers before
    /// strangers and newest-accepted first so caps retain the highest-priority
    /// links when a machine revocation arrives.
    pub(crate) fn agents_with_accepted_machine_for_revocation(
        &self,
        machine_id: &MachineId,
    ) -> Vec<(AgentId, bool)> {
        let mut out: Vec<(AgentId, bool, u64)> = self
            .accepted_machines
            .iter()
            .filter(|(_, machines)| machines.contains(machine_id))
            .map(|(&agent, _)| {
                let protected = self.standing_of(agent) != AttributionStanding::Stranger;
                let recency = self
                    .pair_recency
                    .get(&(agent.0, machine_id.0))
                    .copied()
                    .unwrap_or(0);
                (agent, protected, recency)
            })
            .collect();
        out.sort_unstable_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.0 .0.cmp(&b.0 .0))
        });
        out.into_iter()
            .map(|(agent, protected, _)| (agent, protected))
            .collect()
    }

    /// Apply the installed probe to agents already in this cache.
    ///
    /// Records made before the probe was installed resolved as strangers.
    /// `is_contact` is the Trusted or Known bit. The closure must not lock
    /// this cache.
    pub(crate) fn reclassify_attribution(&mut self, is_contact: impl Fn(AgentId) -> bool) {
        let agents = self.attribution_agents();
        for agent_id in agents {
            let standing = standing_from_probe(
                is_contact(agent_id),
                probe_view(self.relationship_probe.as_ref(), agent_id),
                self.standing_of(agent_id),
            );
            self.set_standing(agent_id, standing);
        }
    }

    /// Contact trust, or the probe, or the standing already stored when the
    /// probe cannot answer. A busy lock must not clear protection.
    #[cfg(test)]
    pub(crate) fn resolve_relationship(&self, agent_id: AgentId, contact: bool) -> bool {
        !matches!(
            self.resolve_standing(agent_id, contact),
            AttributionStanding::Stranger
        )
    }

    #[cfg(test)]
    pub(crate) fn resolve_standing(&self, agent_id: AgentId, contact: bool) -> AttributionStanding {
        standing_from_probe(
            contact,
            probe_view(self.relationship_probe.as_ref(), agent_id),
            self.standing_of(agent_id),
        )
    }

    fn remember_accepted_machine(&mut self, agent_id: AgentId, machine_id: MachineId) {
        let standing = self.standing_of(agent_id);
        if self
            .accepted_machines
            .get(&agent_id)
            .is_some_and(|machines| machines.contains(&machine_id))
        {
            self.note_pair_recency(agent_id, machine_id);
            self.touch_class(agent_id, machine_id, standing);
            if standing == AttributionStanding::Stranger {
                let snapshot = self.snapshot_revocations(std::iter::once(machine_id));
                let pin = snapshot
                    .get(&machine_id)
                    .copied()
                    .unwrap_or(RevocationPin::Unknown);
                self.note_stranger_revocation(agent_id, machine_id, pin);
            }
            return;
        }
        if self.agent_accepted_len(&agent_id) >= self.attribution_per_agent {
            self.mark_attribution_overflow(agent_id);
            return;
        }
        let (contact_cap, protected_cap, stranger_cap) = self.share_caps();
        let class_full = match standing {
            AttributionStanding::Contact => self.contact_pairs_len() >= contact_cap,
            AttributionStanding::Protected => self.attribution_protected_pairs_len >= protected_cap,
            AttributionStanding::Stranger => self.attribution_stranger_pairs_len >= stranger_cap,
        };
        if class_full {
            let freed = match standing {
                AttributionStanding::Stranger => self.evict_lru_stranger(),
                AttributionStanding::Protected => self.evict_lru_protected(),
                AttributionStanding::Contact => false,
            };
            if !freed {
                if standing == AttributionStanding::Stranger {
                    self.attribution_stranger_overflows =
                        self.attribution_stranger_overflows.saturating_add(1);
                    let snapshot = self.snapshot_revocations(std::iter::once(machine_id));
                    if snapshot.get(&machine_id).copied() == Some(RevocationPin::Revoked) {
                        self.mark_revoked_unpinned(agent_id, machine_id);
                    }
                }
                self.warn_attribution_pressure(agent_id);
                self.mark_attribution_overflow(agent_id);
                return;
            }
            self.warn_attribution_pressure(agent_id);
        }
        if self.agent_accepted_len(&agent_id) >= self.attribution_per_agent
            || self.attribution_pairs_len >= self.attribution_pairs
        {
            self.mark_attribution_overflow(agent_id);
            return;
        }
        self.accepted_machines
            .entry(agent_id)
            .or_default()
            .insert(machine_id);
        self.attribution_pairs_len += 1;
        self.touch_class(agent_id, machine_id, standing);
        self.note_pair_recency(agent_id, machine_id);
        match standing {
            AttributionStanding::Stranger => {
                self.attribution_stranger_pairs_len += 1;
                let snapshot = self.snapshot_revocations(std::iter::once(machine_id));
                let pin = snapshot
                    .get(&machine_id)
                    .copied()
                    .unwrap_or(RevocationPin::Unknown);
                self.note_stranger_revocation(agent_id, machine_id, pin);
            }
            AttributionStanding::Protected => self.attribution_protected_pairs_len += 1,
            AttributionStanding::Contact => {}
        }
        // A slot was free, so this agent can record again. The next
        // machine past the cap sets the overflow flag once more.
        self.overflowed_agents.remove(&agent_id);
    }

    fn touch_class(
        &mut self,
        agent_id: AgentId,
        machine_id: MachineId,
        standing: AttributionStanding,
    ) {
        match standing {
            AttributionStanding::Stranger => self.touch_stranger(agent_id, machine_id),
            AttributionStanding::Protected => self.touch_protected(agent_id, machine_id),
            AttributionStanding::Contact => {}
        }
    }

    fn agent_accepted_len(&self, agent_id: &AgentId) -> usize {
        self.accepted_machines
            .get(agent_id)
            .map(|machines| machines.len())
            .unwrap_or(0)
    }

    fn touch_stranger(&mut self, agent_id: AgentId, machine_id: MachineId) {
        let key = (agent_id.0, machine_id.0);
        if let Some(seq) = self.stranger_index.get(&key).copied() {
            self.stranger_order.remove(&(seq, key.0, key.1));
        }
        self.stranger_clock = self.stranger_clock.saturating_add(1);
        let seq = self.stranger_clock;
        self.stranger_order.insert((seq, key.0, key.1));
        self.stranger_index.insert(key, seq);
    }

    /// Drop the least-recently used stranger pair that is not a revoked pin.
    ///
    /// The revocation probe is read once into `snapshot` when the caller did
    /// not already take one. A pin is never evicted. An unknown answer is
    /// not evicted. A revoked pair is pinned when the share cap and the
    /// per-agent limit both have room, and is then skipped. A revoked pair
    /// that still does not fit is dropped, and that agent is remembered so
    /// a full pin cap can refuse them. The snapshot covers the stranger
    /// share only.
    fn evict_lru_stranger(&mut self) -> bool {
        let machines: Vec<MachineId> = self
            .stranger_order
            .iter()
            .map(|(_, _, machine)| MachineId(*machine))
            .collect();
        let snapshot = self.snapshot_revocations(machines);
        self.evict_lru_stranger_with(&snapshot)
    }

    fn evict_lru_stranger_with(
        &mut self,
        snapshot: &std::collections::HashMap<MachineId, RevocationPin>,
    ) -> bool {
        self.release_clean_stranger_pins(snapshot);
        let order: Vec<(u64, [u8; 32], [u8; 32])> = self.stranger_order.iter().copied().collect();
        for (_, agent, machine) in order {
            if self.stranger_revoked_pins.contains(&(agent, machine)) {
                continue;
            }
            let agent_id = AgentId(agent);
            let machine_id = MachineId(machine);
            match snapshot
                .get(&machine_id)
                .copied()
                .unwrap_or(RevocationPin::Unknown)
            {
                RevocationPin::Clean => {
                    self.drop_accepted_pair(agent_id, machine_id);
                    self.attribution_stranger_overflows =
                        self.attribution_stranger_overflows.saturating_add(1);
                    return true;
                }
                RevocationPin::Unknown => continue,
                RevocationPin::Revoked => {
                    if self.try_pin_revoked_stranger(agent_id, machine_id) {
                        continue;
                    }
                    self.mark_revoked_unpinned(agent_id, machine_id);
                    self.drop_accepted_pair(agent_id, machine_id);
                    self.attribution_stranger_overflows =
                        self.attribution_stranger_overflows.saturating_add(1);
                    return true;
                }
            }
        }
        false
    }

    fn touch_protected(&mut self, agent_id: AgentId, machine_id: MachineId) {
        let key = (agent_id.0, machine_id.0);
        if let Some(seq) = self.protected_index.get(&key).copied() {
            self.protected_order.remove(&(seq, key.0, key.1));
        }
        self.protected_clock = self.protected_clock.saturating_add(1);
        let seq = self.protected_clock;
        self.protected_order.insert((seq, key.0, key.1));
        self.protected_index.insert(key, seq);
    }

    /// Drop the least-recently used protected pair that is not pinned.
    ///
    /// A confirmed revoked machine of a protected agent is pinned, up to 2
    /// of the most recently touched revoked pairs for that agent. An unknown
    /// answer is not evicted and does not count as a revocation. Eviction
    /// takes a clean pair first. When every remaining pair is pinned, this
    /// returns false and the caller does not record the new pair.
    fn evict_lru_protected(&mut self) -> bool {
        let machines: Vec<MachineId> = self
            .protected_order
            .iter()
            .map(|(_, _, machine)| MachineId(*machine))
            .collect();
        let snapshot = self.snapshot_revocations(machines);
        let Some((_, agent, machine)) =
            self.protected_order
                .iter()
                .copied()
                .find(|(seq, agent, machine)| {
                    self.protected_pair_evictable(*seq, *agent, *machine, &snapshot)
                })
        else {
            return false;
        };
        let agent_id = AgentId(agent);
        let machine_id = MachineId(machine);
        self.drop_accepted_pair(agent_id, machine_id);
        self.release_idle_protected_peer(agent_id);
        true
    }

    /// A clean pair can be evicted. An unknown pair cannot. A confirmed
    /// revoked pair can be evicted only when this agent already has 2 newer
    /// confirmed revocations. The count uses this agent's accepted machines
    /// (at most 8), not the whole protected share. Every answer comes from
    /// `snapshot`.
    fn protected_pair_evictable(
        &self,
        seq: u64,
        agent: [u8; 32],
        machine: [u8; 32],
        snapshot: &std::collections::HashMap<MachineId, RevocationPin>,
    ) -> bool {
        self.pinned_pair_evictable(seq, agent, machine, snapshot, |other| {
            self.protected_index.get(&(agent, other)).copied()
        })
    }

    fn stranger_pin_cap(&self) -> usize {
        if self.attribution_stranger_pairs == ACCEPTED_MACHINE_STRANGER_PAIRS {
            STRANGER_REVOKED_PIN_CAP
        } else {
            self.attribution_stranger_pairs / 2
        }
    }

    fn stranger_pin_cap_full(&self) -> bool {
        let cap = self.stranger_pin_cap();
        cap > 0 && self.stranger_revoked_pins.len() >= cap
    }

    /// Full pin cap, and this agent has a revoked pair that was dropped or
    /// could not be pinned. An agent with no such pair is not refused.
    fn stranger_pin_cap_refuses_unattested(&self, agent_id: AgentId) -> bool {
        self.stranger_pin_cap_full() && self.revoked_unpinned_by_agent.contains_key(&agent_id)
    }

    /// A clean pair can be evicted. An unknown pair cannot. A confirmed
    /// revoked pair can be evicted only when this agent already has 2 newer
    /// confirmed revocations in `index_of`. Answers come from `snapshot`.
    fn pinned_pair_evictable(
        &self,
        seq: u64,
        agent: [u8; 32],
        machine: [u8; 32],
        snapshot: &std::collections::HashMap<MachineId, RevocationPin>,
        index_of: impl Fn([u8; 32]) -> Option<u64>,
    ) -> bool {
        match snapshot
            .get(&MachineId(machine))
            .copied()
            .unwrap_or(RevocationPin::Unknown)
        {
            RevocationPin::Clean => return true,
            RevocationPin::Unknown => return false,
            RevocationPin::Revoked => {}
        }
        let newer_revoked = self
            .accepted_machines
            .get(&AgentId(agent))
            .map(|machines| {
                machines
                    .iter()
                    .filter(|other| {
                        if other.0 == machine {
                            return false;
                        }
                        let Some(other_seq) = index_of(other.0) else {
                            return false;
                        };
                        other_seq > seq
                            && snapshot.get(other).copied() == Some(RevocationPin::Revoked)
                    })
                    .take(PINNED_REVOKED_MACHINES_PER_AGENT)
                    .count()
            })
            .unwrap_or(0);
        newer_revoked >= PINNED_REVOKED_MACHINES_PER_AGENT
    }

    /// One probe call per machine. Later decisions in the same operation
    /// read the map. A machine that is absent reads as unknown.
    fn snapshot_revocations(
        &self,
        machines: impl IntoIterator<Item = MachineId>,
    ) -> std::collections::HashMap<MachineId, RevocationPin> {
        let mut snapshot = std::collections::HashMap::new();
        for machine in machines {
            snapshot
                .entry(machine)
                .or_insert_with(|| self.revocation_pin(&machine));
        }
        snapshot
    }

    fn release_clean_stranger_pins(
        &mut self,
        snapshot: &std::collections::HashMap<MachineId, RevocationPin>,
    ) {
        let expired_pins: Vec<([u8; 32], [u8; 32])> = self
            .stranger_revoked_pins
            .iter()
            .copied()
            .filter(|(_, machine)| {
                snapshot.get(&MachineId(*machine)).copied() == Some(RevocationPin::Clean)
            })
            .collect();
        for (agent, machine) in expired_pins {
            self.release_stranger_pin(AgentId(agent), MachineId(machine));
        }
        let expired_unpinned: Vec<([u8; 32], [u8; 32])> = self
            .stranger_index
            .keys()
            .copied()
            .filter(|(agent, machine)| {
                snapshot.get(&MachineId(*machine)).copied() == Some(RevocationPin::Clean)
                    && self
                        .revoked_unpinned_index
                        .contains_key(&(*agent, *machine))
            })
            .collect();
        for (agent, machine) in expired_unpinned {
            self.clear_revoked_unpinned_machine(AgentId(agent), MachineId(machine));
        }
    }

    fn unpinned_record_cap(&self) -> usize {
        self.attribution_stranger_pairs.max(1)
    }

    fn mark_revoked_unpinned(&mut self, agent_id: AgentId, machine_id: MachineId) {
        let key = (agent_id.0, machine_id.0);
        if self.revoked_unpinned_index.contains_key(&key) {
            return;
        }
        if self
            .revoked_unpinned_by_agent
            .get(&agent_id)
            .is_some_and(|machines| machines.len() >= ACCEPTED_MACHINES_PER_AGENT)
        {
            return;
        }
        let cap = self.unpinned_record_cap();
        while self.revoked_unpinned_index.len() >= cap {
            if !self.forget_oldest_unpinned() {
                return;
            }
        }
        self.revoked_unpinned_clock = self.revoked_unpinned_clock.saturating_add(1);
        let seq = self.revoked_unpinned_clock;
        self.revoked_unpinned_order.insert((seq, key.0, key.1));
        self.revoked_unpinned_index.insert(key, seq);
        self.revoked_unpinned_by_agent
            .entry(agent_id)
            .or_default()
            .insert(machine_id);
    }

    fn forget_oldest_unpinned(&mut self) -> bool {
        let Some(&(seq, agent, machine)) = self.revoked_unpinned_order.iter().next() else {
            return false;
        };
        self.remove_unpinned_entry(AgentId(agent), MachineId(machine), seq);
        true
    }

    fn clear_revoked_unpinned_machine(&mut self, agent_id: AgentId, machine_id: MachineId) {
        let key = (agent_id.0, machine_id.0);
        let Some(seq) = self.revoked_unpinned_index.get(&key).copied() else {
            return;
        };
        self.remove_unpinned_entry(agent_id, machine_id, seq);
    }

    fn remove_unpinned_entry(&mut self, agent_id: AgentId, machine_id: MachineId, seq: u64) {
        let key = (agent_id.0, machine_id.0);
        self.revoked_unpinned_index.remove(&key);
        self.revoked_unpinned_order.remove(&(seq, key.0, key.1));
        if let Some(machines) = self.revoked_unpinned_by_agent.get_mut(&agent_id) {
            machines.remove(&machine_id);
            if machines.is_empty() {
                self.revoked_unpinned_by_agent.remove(&agent_id);
            }
        }
    }

    fn clear_revoked_unpinned_agent(&mut self, agent_id: AgentId) {
        let Some(machines) = self.revoked_unpinned_by_agent.get(&agent_id).cloned() else {
            return;
        };
        for machine in machines {
            self.clear_revoked_unpinned_machine(agent_id, machine);
        }
    }

    /// Apply a clean probe answer for this agent's remembered machines.
    /// A missing probe is not a clean answer. At most 8 machines are read.
    fn refresh_unpinned_agent(&mut self, agent_id: AgentId) {
        if self.revoked_machine_probe.is_none() {
            return;
        }
        let Some(machines) = self.revoked_unpinned_by_agent.get(&agent_id).cloned() else {
            return;
        };
        let clean: Vec<MachineId> = machines
            .into_iter()
            .filter(|machine| self.revocation_pin(machine) == RevocationPin::Clean)
            .collect();
        for machine in clean {
            self.clear_revoked_unpinned_machine(agent_id, machine);
        }
    }

    fn release_stranger_pin(&mut self, agent_id: AgentId, machine_id: MachineId) {
        let key = (agent_id.0, machine_id.0);
        if !self.stranger_revoked_pins.remove(&key) {
            return;
        }
        if let Some(pins) = self.stranger_pins_by_agent.get_mut(&agent_id) {
            pins.remove(&machine_id);
            if pins.is_empty() {
                self.stranger_pins_by_agent.remove(&agent_id);
            }
        }
    }

    fn release_agent_stranger_pins(&mut self, agent_id: AgentId) {
        let Some(pins) = self.stranger_pins_by_agent.remove(&agent_id) else {
            return;
        };
        for machine in pins {
            self.stranger_revoked_pins.remove(&(agent_id.0, machine.0));
        }
    }

    /// Pin when the share cap and the per-agent limit both have room.
    /// An existing pin stays. A later revoked pair does not replace one.
    /// Another agent's pin is never removed. A pair that does not fit is
    /// remembered on the agent.
    fn note_stranger_revocation(
        &mut self,
        agent_id: AgentId,
        machine_id: MachineId,
        pin: RevocationPin,
    ) {
        match pin {
            RevocationPin::Clean => {
                self.release_stranger_pin(agent_id, machine_id);
                self.clear_revoked_unpinned_machine(agent_id, machine_id);
            }
            RevocationPin::Unknown => {}
            RevocationPin::Revoked => {
                if !self.try_pin_revoked_stranger(agent_id, machine_id) {
                    self.mark_revoked_unpinned(agent_id, machine_id);
                }
            }
        }
    }

    /// Returns true when `machine_id` is a pin after this call.
    fn try_pin_revoked_stranger(&mut self, agent_id: AgentId, machine_id: MachineId) -> bool {
        let key = (agent_id.0, machine_id.0);
        if self.stranger_revoked_pins.contains(&key) {
            self.clear_revoked_unpinned_machine(agent_id, machine_id);
            return true;
        }
        let owned = self
            .stranger_pins_by_agent
            .get(&agent_id)
            .map(|pins| pins.len())
            .unwrap_or(0);
        if owned >= PINNED_REVOKED_MACHINES_PER_AGENT
            || self.stranger_revoked_pins.len() >= self.stranger_pin_cap()
        {
            return false;
        }
        self.stranger_revoked_pins.insert(key);
        self.stranger_pins_by_agent
            .entry(agent_id)
            .or_default()
            .insert(machine_id);
        self.clear_revoked_unpinned_machine(agent_id, machine_id);
        true
    }

    fn revocation_pin(&self, machine_id: &MachineId) -> RevocationPin {
        match self.revoked_machine_probe.as_ref() {
            None => RevocationPin::Clean,
            Some(probe) => match probe.answer(machine_id) {
                Some(true) => RevocationPin::Revoked,
                Some(false) => RevocationPin::Clean,
                None => RevocationPin::Unknown,
            },
        }
    }

    /// Drop protected-peer metadata once nothing keeps this agent in the share.
    fn release_idle_protected_peer(&mut self, agent_id: AgentId) {
        if self.standing_of(agent_id) != AttributionStanding::Protected {
            return;
        }
        if self.agent_accepted_len(&agent_id) > 0 {
            return;
        }
        if self.relationship_epochs.contains_key(&agent_id) {
            return;
        }
        self.protected_peers.remove(&agent_id);
    }

    fn warn_attribution_pressure(&mut self, agent_id: AgentId) {
        let now = monotonic_ms();
        if !warn_interval_open(self.attribution_overflow_warn_ms, now) {
            return;
        }
        self.attribution_overflow_warn_ms = now.max(1);
        tracing::warn!(
            agent = %hex::encode(agent_id.as_bytes()),
            unnamed = self.attribution_unnamed_overflows,
            stranger_overflows = self.attribution_stranger_overflows,
            stranger_pairs = self.attribution_stranger_pairs_len,
            pairs = self.attribution_pairs_len,
            "attribution cap reached; a machine past the per-agent cap is not recorded, and an evicted stranger machine is no longer attributed"
        );
    }

    fn mark_attribution_overflow(&mut self, agent_id: AgentId) {
        if self.overflowed_agents.contains(&agent_id) {
            return;
        }
        if self.overflowed_agents.len() >= self.attribution_overflow_agents {
            // The new agent cannot be named. Other senders keep their pairs.
            self.attribution_unnamed_overflows =
                self.attribution_unnamed_overflows.saturating_add(1);
            self.warn_attribution_pressure(agent_id);
            return;
        }
        self.overflowed_agents.insert(agent_id);
        self.warn_attribution_pressure(agent_id);
    }

    /// Wake `notify` on every future retained-machine / expiry / clear /
    /// eviction mutation (ADR-0074 §4). Replaces any previously installed
    /// notifier.
    pub(crate) fn set_change_notify(&mut self, notify: std::sync::Arc<tokio::sync::Notify>) {
        self.change_notify = Some(notify);
    }

    pub(crate) fn set_binding_events(
        &mut self,
        tx: tokio::sync::broadcast::Sender<(AgentId, MachineId)>,
    ) {
        self.binding_events = Some(tx);
    }

    fn emit_binding_event(&self, agent_id: AgentId, machine_id: MachineId) {
        if let Some(tx) = &self.binding_events {
            let _ = tx.send((agent_id, machine_id));
        }
    }

    fn notify_changed(&self) {
        if let Some(notify) = &self.change_notify {
            notify.notify_one();
        }
    }

    fn next_tick(&mut self) -> (std::time::Instant, u64) {
        self.clock = self.clock.wrapping_add(1);
        (std::time::Instant::now(), self.clock)
    }

    fn record(&mut self, agent_id: AgentId, machine_id: MachineId, announced_at: u64) {
        // ADR-0021 attestations carry no user certificate. Preserve any known
        // certificate expiry: a new machine attestation cannot renew a cert.
        let cert_not_after = self.entries.get(&agent_id).and_then(|b| b.cert_not_after);
        self.record_with_expiry(agent_id, machine_id, announced_at, cert_not_after);
    }

    fn record_with_expiry(
        &mut self,
        agent_id: AgentId,
        machine_id: MachineId,
        announced_at: u64,
        cert_not_after: Option<u64>,
    ) {
        let cert_digest = self.entries.get(&agent_id).and_then(|b| b.cert_digest);
        self.upsert_binding(
            agent_id,
            machine_id,
            announced_at,
            cert_digest,
            cert_not_after,
            true,
        );
    }

    /// Move the retained binding to a freshly verified origin without taking
    /// a new attribution slot. Grant evaluation reads this binding. The slot
    /// is recorded only after decryption succeeds.
    fn refresh_retained_origin(
        &mut self,
        agent_id: AgentId,
        machine_id: MachineId,
        announced_at: u64,
    ) {
        let existing = self.entries.get(&agent_id).copied();
        self.upsert_binding(
            agent_id,
            machine_id,
            announced_at,
            existing.and_then(|binding| binding.cert_digest),
            existing.and_then(|binding| binding.cert_not_after),
            false,
        );
    }

    /// x0x #1150 (r7e): the announced-binding store's write for one verified
    /// identity announcement (`cert_digest` is the digest it committed to,
    /// `cert_not_after` the expiry of an inline or already-landed
    /// certificate). The expiry stays coupled to its digest here, whether
    /// or not the discovery entry survives:
    /// - a certificate's known expiry is recorded with its digest;
    /// - an unchanged digest without a certificate keeps the known expiry;
    /// - a different (verified, signed) digest clears it until its
    ///   certificate lands ([`Self::record_certificate_landed`]), except
    ///   for an equal-second anonymous digest (below);
    /// - a digest-less legacy announcement keeps what is known.
    ///
    /// An older announcement never rolls the binding back.
    ///
    /// #1643, the same tie-break as the discovery merge
    /// (`upsert_discovered_agent`), a narrow exception to ADR 0115 §1's
    /// equal-or-newer replace rule: an announcement with an EQUAL
    /// `announced_at` that commits to the anonymous digest keeps the known
    /// digest and expiry. A one-second timestamp proves no order, so the
    /// beat may be a pre-consent build racing the disclosure. No blob ever
    /// fetches for the anonymous digest, so a clear has no repair path, and
    /// a cleared expiry fails open in [`crate::identity::is_expired`]. The
    /// machine still replaces. A strictly fresher anonymous beat, or a
    /// same-second beat for a different non-anonymous digest, still
    /// replaces as described above.
    pub(crate) fn record_announcement(
        &mut self,
        agent_id: AgentId,
        machine_id: MachineId,
        announced_at: u64,
        cert_digest: Option<[u8; 32]>,
        cert_not_after: Option<u64>,
    ) {
        let existing = self.entries.get(&agent_id).copied();
        let known_digest = existing.and_then(|b| b.cert_digest);
        let known_not_after = existing.and_then(|b| b.cert_not_after);
        let equal_second = existing.is_some_and(|b| b.announced_at == announced_at);
        let (digest, not_after) = match (cert_digest, cert_not_after) {
            (digest, Some(not_after)) => (digest.or(known_digest), Some(not_after)),
            (Some(digest), None) if known_digest == Some(digest) => (Some(digest), known_not_after),
            (Some(digest), None)
                if equal_second && digest == crate::announce_v3::anonymous_cert_digest() =>
            {
                (known_digest, known_not_after)
            }
            (Some(digest), None) => (Some(digest), None),
            (None, None) => (known_digest, known_not_after),
        };
        // The announced-binding store uses this writer. It keeps the
        // retained binding and does not take an attribution slot. The
        // authenticated store records a slot through `record`.
        self.upsert_binding(agent_id, machine_id, announced_at, digest, not_after, false);
    }

    /// x0x #1150 (r7e): a verified certificate blob for `digest` landed for
    /// `agent_id`. The binding whose announcement committed to that digest
    /// learns the certificate's expiry. The update is keyed on the digest
    /// only, not on the discovery entry (which may be gone). A binding for
    /// another digest is untouched. Returns whether it updated.
    pub(crate) fn record_certificate_landed(
        &mut self,
        agent_id: &AgentId,
        digest: [u8; 32],
        cert_not_after: Option<u64>,
    ) -> bool {
        match self.entries.get_mut(agent_id) {
            Some(binding) if binding.cert_digest == Some(digest) => {
                let changed = binding.cert_not_after != cert_not_after;
                binding.cert_not_after = cert_not_after;
                if changed {
                    self.notify_changed();
                }
                true
            }
            _ => false,
        }
    }

    fn upsert_binding(
        &mut self,
        agent_id: AgentId,
        machine_id: MachineId,
        announced_at: u64,
        cert_digest: Option<[u8; 32]>,
        cert_not_after: Option<u64>,
        remember_new: bool,
    ) {
        let tick = self.next_tick();
        if let Some(mut existing) = self.entries.get(&agent_id).copied() {
            self.recency
                .remove(&(existing.last_used.0, existing.last_used.1, agent_id.0));
            existing.last_used = tick;
            let mut authority_changed = false;
            if announced_at >= existing.announced_at {
                authority_changed = existing.machine_id != machine_id
                    || existing.cert_not_after != cert_not_after
                    || existing.cert_digest != cert_digest
                    || existing.announced_at != announced_at;
                // #1659: keep a machine this binding is about to replace
                // only when that machine was already admitted. A retained
                // binding left by an undecryptable DM is not admitted.
                // This write records the new machine only when the caller
                // is recording. A DM refresh does not take a slot until
                // decryption succeeds.
                let replaced_already = self
                    .accepted_machines
                    .get(&agent_id)
                    .is_some_and(|machines| machines.contains(&existing.machine_id));
                if replaced_already {
                    self.remember_accepted_machine(agent_id, existing.machine_id);
                }
                if remember_new {
                    self.remember_accepted_machine(agent_id, machine_id);
                }
                self.by_machine.remove(&(existing.machine_id.0, agent_id.0));
                self.by_machine.insert((machine_id.0, agent_id.0));
                existing.machine_id = machine_id;
                existing.announced_at = announced_at;
                existing.cert_not_after = cert_not_after;
                existing.cert_digest = cert_digest;
            } else {
                // Verified, and older than the retained binding. The retained
                // machine stays. #1659 attributes this machine when the
                // caller is recording, not when a DM is only refreshing
                // the retained binding ahead of decryption.
                if remember_new {
                    self.remember_accepted_machine(agent_id, machine_id);
                }
            }
            self.entries.insert(agent_id, existing);
            self.recency.insert((tick.0, tick.1, agent_id.0));
            if authority_changed {
                self.notify_changed();
                self.emit_binding_event(agent_id, machine_id);
            }
            return;
        }

        if self.entries.len() >= self.capacity {
            let oldest = self.recency.first().copied();
            if let Some(oldest_key) = oldest {
                self.recency.remove(&oldest_key);
                let evicted_agent = AgentId(oldest_key.2);
                if let Some(evicted_binding) = self.entries.remove(&evicted_agent) {
                    self.by_machine
                        .remove(&(evicted_binding.machine_id.0, evicted_agent.0));
                    tracing::warn!(
                        agent = %hex::encode(evicted_agent.as_bytes()),
                        machine = %hex::encode(evicted_binding.machine_id.as_bytes()),
                        capacity = self.capacity,
                        "authenticated machine binding evicted; future DMs degrade to claimed-machine fallback"
                    );
                }
            }
        }

        self.by_machine.insert((machine_id.0, agent_id.0));
        if remember_new {
            self.remember_accepted_machine(agent_id, machine_id);
        }
        self.entries.insert(
            agent_id,
            AuthenticatedMachineBinding {
                machine_id,
                announced_at,
                cert_not_after,
                cert_digest,
                last_used: tick,
            },
        );
        self.recency.insert((tick.0, tick.1, agent_id.0));
        // New retained binding (and any capacity eviction above) wakes reauth.
        self.notify_changed();
        self.emit_binding_event(agent_id, machine_id);
    }

    /// The retained binding for `agent_id`, without touching its recency
    /// (x0x #1150 r7b: the pinned send's point-of-use reads).
    pub(crate) fn peek(&self, agent_id: &AgentId) -> Option<AuthenticatedMachineBinding> {
        self.entries.get(agent_id).copied()
    }

    fn resolve(&mut self, agent_id: &AgentId) -> Option<MachineId> {
        self.resolve_evidence(agent_id)
            .map(|binding| binding.machine_id)
    }

    /// Drop every retained binding and the accepted-machine set. A process
    /// restart does this by exiting. Tests use it to empty the registry
    /// while a transport connection stays up.
    #[cfg(test)]
    pub(crate) fn clear_for_test(&mut self) {
        let had_state = !self.entries.is_empty() || !self.accepted_machines.is_empty();
        self.entries.clear();
        self.by_machine.clear();
        self.accepted_machines.clear();
        self.overflowed_agents.clear();
        self.contact_peers.clear();
        self.protected_peers.clear();
        self.relationship_epochs.clear();
        self.relationship_epoch_order.clear();
        self.relationship_epoch_index.clear();
        self.relationship_epoch_clock = 0;
        self.evicted_epoch_high_water = 0;
        self.attribution_pairs_len = 0;
        self.attribution_stranger_pairs_len = 0;
        self.attribution_protected_pairs_len = 0;
        self.attribution_unnamed_overflows = 0;
        self.attribution_stranger_overflows = 0;
        self.attribution_overflow_warn_ms = 0;
        self.stranger_order.clear();
        self.stranger_index.clear();
        self.stranger_clock = 0;
        self.stranger_revoked_pins.clear();
        self.stranger_pins_by_agent.clear();
        self.revoked_unpinned_order.clear();
        self.revoked_unpinned_index.clear();
        self.revoked_unpinned_by_agent.clear();
        self.revoked_unpinned_clock = 0;
        self.pair_recency.clear();
        self.pair_recency_clock = 0;
        self.protected_order.clear();
        self.protected_index.clear();
        self.protected_clock = 0;
        self.recency.clear();
        if had_state {
            self.notify_changed();
        }
    }

    fn resolve_evidence(&mut self, agent_id: &AgentId) -> Option<AuthenticatedMachineBinding> {
        let tick = self.next_tick();
        let mut binding = self.entries.get(agent_id).copied()?;
        self.recency
            .remove(&(binding.last_used.0, binding.last_used.1, agent_id.0));
        binding.last_used = tick;
        self.entries.insert(*agent_id, binding);
        self.recency.insert((tick.0, tick.1, agent_id.0));
        Some(binding)
    }

    /// Resolve every member of one group roster, in roster order (#901).
    ///
    /// Each member with a retained binding is touched in the LRU order, as
    /// one [`Self::resolve`] per member does. A member without a retained
    /// binding yields `None`: missing evidence gives no machine.
    ///
    /// The misses are counted. `local` is this daemon's own agent and is
    /// not counted, because its machine is never a roster peer.
    fn resolve_roster(&mut self, agents: &[AgentId], local: &AgentId) -> Vec<Option<MachineId>> {
        let mut machines = Vec::with_capacity(agents.len());
        let mut without_binding = 0u64;
        let mut evicted = 0u64;
        let mut evicted_sample = None;
        for agent in agents {
            let machine = self.resolve(agent);
            if machine.is_none() && agent != local {
                without_binding += 1;
                // Attribution outlives LRU eviction of the retained binding
                // (#1659), so it shows that a binding was held and dropped.
                // It is bounded too: when it is gone, the miss is counted
                // only in `without_binding`.
                if self.accepted_machines.contains_key(agent) {
                    evicted += 1;
                    evicted_sample.get_or_insert(*agent);
                }
            }
            machines.push(machine);
        }
        self.note_roster_misses(without_binding, evicted, evicted_sample);
        machines
    }

    /// Count roster members without a retained binding. At most one debug
    /// line per warning interval reports an evicted member.
    fn note_roster_misses(&mut self, without_binding: u64, evicted: u64, sample: Option<AgentId>) {
        self.roster_members_without_binding = self
            .roster_members_without_binding
            .saturating_add(without_binding);
        self.roster_members_evicted = self.roster_members_evicted.saturating_add(evicted);
        let Some(agent) = sample else {
            return;
        };
        let now = monotonic_ms();
        if !warn_interval_open(self.roster_miss_log_ms, now) {
            return;
        }
        self.roster_miss_log_ms = now.max(1);
        tracing::debug!(
            agent = %hex::encode(agent.as_bytes()),
            evicted_in_roster = evicted,
            evicted_total = self.roster_members_evicted,
            without_binding_total = self.roster_members_without_binding,
            capacity = self.capacity,
            "#901: roster member's authenticated binding was evicted; no eager preference until it announces again"
        );
    }

    /// `(without binding, of which evicted)` roster-resolve misses (#901).
    #[cfg(test)]
    pub(crate) fn roster_binding_misses(&self) -> (u64, u64) {
        (
            self.roster_members_without_binding,
            self.roster_members_evicted,
        )
    }

    /// Test seam (#901): binding-resolve write-lock acquisitions.
    #[cfg(test)]
    pub(crate) fn resolve_lock_takes(&self) -> u64 {
        self.resolve_lock_takes
    }

    #[cfg(test)]
    fn count_resolve_lock_take(&mut self) {
        self.resolve_lock_takes += 1;
    }

    #[cfg(not(test))]
    fn count_resolve_lock_take(&mut self) {}
}

/// Shared retained cache of authenticated agent→machine bindings.
pub type AuthenticatedMachineBindings = Arc<RwLock<AuthenticatedMachineBindingCache>>;

/// Move `agent_id` into or out of the contact attribution pool.
///
/// `false` clears protection, including group and grant protection. Revocation
/// and quarantine reblock use that. A contact downgrade that must keep a
/// group or grant uses [`with_contact_standing`].
pub(crate) async fn set_attribution_relationship(
    bindings: &AuthenticatedMachineBindings,
    agent_id: AgentId,
    relationship: bool,
) {
    bindings
        .write()
        .await
        .set_relationship_peer(agent_id, relationship);
}

/// Re-evaluate contact trust and the relationship probe, then store the standing.
///
/// The probe runs before the bindings write lock and without the contacts
/// lock. `contact` is the Trusted or Known bit the caller already read.
/// A concurrent resolve retries so an older snapshot does not keep the
/// standing. After four misses the newer standing stays and `body` still runs.
#[cfg(test)]
pub(crate) async fn set_resolved_attribution_standing(
    bindings: &AuthenticatedMachineBindings,
    agent_id: AgentId,
    contact: bool,
) {
    with_resolved_standing(bindings, agent_id, contact, |_| ()).await;
}

/// [`set_resolved_attribution_standing`], then `body` under the same write lock.
#[cfg(test)]
pub(crate) async fn with_resolved_standing<T>(
    bindings: &AuthenticatedMachineBindings,
    agent_id: AgentId,
    contact: bool,
    body: impl FnOnce(&mut AuthenticatedMachineBindingCache) -> T,
) -> T {
    for _ in 0..4 {
        let (probe, current, epoch) = {
            let cache = bindings.read().await;
            (
                cache.relationship_probe.clone(),
                cache.standing_of(agent_id),
                cache.relationship_epoch(agent_id),
            )
        };
        let standing = standing_from_probe(contact, probe_view(probe.as_ref(), agent_id), current);
        let mut cache = bindings.write().await;
        if cache.set_standing_if_epoch(agent_id, standing, epoch) {
            return body(&mut cache);
        }
    }
    let mut cache = bindings.write().await;
    body(&mut cache)
}

/// Trusted or Known contact bit. The contacts lock is not held across the probe.
fn contact_is_protected(store: &crate::contacts::ContactStore, agent_id: AgentId) -> bool {
    store.get(&agent_id).is_some_and(|contact| {
        matches!(
            contact.trust_level,
            crate::contacts::TrustLevel::Trusted | crate::contacts::TrustLevel::Known
        )
    })
}

/// Re-read the contact bit on each attempt, then run the probe without that lock.
///
/// The relationship epoch is read before and after the contact bit. The two
/// epochs must match, so a promotion that lands between them cannot pair a
/// stale contact bit with the new epoch.
pub(crate) async fn with_contact_standing<T>(
    bindings: &AuthenticatedMachineBindings,
    contacts: &RwLock<crate::contacts::ContactStore>,
    agent_id: AgentId,
    body: impl FnOnce(&mut AuthenticatedMachineBindingCache) -> T,
) -> T {
    for _ in 0..4 {
        let epoch_before = bindings.read().await.relationship_epoch(agent_id);
        let contact = {
            let store = contacts.read().await;
            contact_is_protected(&store, agent_id)
        };
        #[cfg(test)]
        pause_after_contact_snapshot(agent_id).await;
        let (probe, current, epoch) = {
            let cache = bindings.read().await;
            (
                cache.relationship_probe.clone(),
                cache.standing_of(agent_id),
                cache.relationship_epoch(agent_id),
            )
        };
        if epoch_before != epoch {
            continue;
        }
        let standing = standing_from_probe(contact, probe_view(probe.as_ref(), agent_id), current);
        let mut cache = bindings.write().await;
        if cache.set_standing_if_epoch(agent_id, standing, epoch) {
            return body(&mut cache);
        }
    }
    let mut cache = bindings.write().await;
    body(&mut cache)
}

/// Test gate between the contact snapshot and the second epoch read.
/// Only `agent` pauses, so other tests are unaffected.
#[cfg(test)]
struct ContactSnapshotGate {
    agent: AgentId,
    armed: std::sync::atomic::AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[cfg(test)]
static CONTACT_SNAPSHOT_GATE: std::sync::Mutex<Option<std::sync::Arc<ContactSnapshotGate>>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
async fn pause_after_contact_snapshot(agent_id: AgentId) {
    let gate = CONTACT_SNAPSHOT_GATE
        .lock()
        .expect("contact snapshot gate")
        .clone();
    if let Some(gate) = gate {
        if gate.agent == agent_id && gate.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
    }
}

/// Install the group-member and grant-party check on the authenticated
/// binding cache. The announced-binding store does not use it.
pub(crate) async fn install_attribution_relationship_probe(
    bindings: &AuthenticatedMachineBindings,
    probe: AttributionRelationshipProbe,
) {
    bindings.write().await.install_relationship_probe(probe);
}

/// Install the pre-decrypt rate-limit exemption check for active group
/// authorities (pending join stubs and OpenJoin group admins).
pub(crate) async fn install_rate_limit_group_authority_probe(
    bindings: &AuthenticatedMachineBindings,
    probe: AttributionRelationshipProbe,
) {
    bindings.write().await.install_group_authority_probe(probe);
}

/// Retain the freshest accepted, authenticated agent→machine announcement.
///
/// This security binding intentionally outlives discovery/reachability cache
/// eviction. A later authenticated announcement can still move a portable
/// agent, while a replayed older announcement cannot roll the binding back.
pub(crate) async fn record_authenticated_machine_binding(
    bindings: &AuthenticatedMachineBindings,
    agent_id: AgentId,
    machine_id: MachineId,
    announced_at: u64,
) {
    bindings
        .write()
        .await
        .record(agent_id, machine_id, announced_at);
}

/// Record the certificate lifetime from a verified identity announcement.
pub(crate) async fn record_authenticated_machine_binding_with_expiry(
    bindings: &AuthenticatedMachineBindings,
    agent_id: AgentId,
    machine_id: MachineId,
    announced_at: u64,
    cert_not_after: Option<u64>,
) {
    bindings
        .write()
        .await
        .record_with_expiry(agent_id, machine_id, announced_at, cert_not_after);
}

pub(crate) async fn authenticated_machine_binding_evidence(
    bindings: &AuthenticatedMachineBindings,
    agent_id: &AgentId,
) -> Option<AuthenticatedMachineBinding> {
    let mut cache = bindings.write().await;
    cache.count_resolve_lock_take();
    cache.resolve_evidence(agent_id)
}

pub(crate) async fn authenticated_machine_binding(
    bindings: &AuthenticatedMachineBindings,
    agent_id: &AgentId,
) -> Option<MachineId> {
    let mut cache = bindings.write().await;
    cache.count_resolve_lock_take();
    cache.resolve(agent_id)
}

/// The retained machine of each of `agents`, in order, under one read-lock
/// acquisition. Does not count as a use of the bindings.
pub(crate) async fn peek_authenticated_machine_bindings(
    bindings: &AuthenticatedMachineBindings,
    agents: impl Iterator<Item = &AgentId>,
) -> Vec<Option<MachineId>> {
    let cache = bindings.read().await;
    agents
        .map(|agent| cache.peek(agent).map(|binding| binding.machine_id))
        .collect()
}

/// The retained machine of every member of one group roster, in roster
/// order, under one write-lock acquisition (#901).
///
/// A `None` entry has no authenticated binding and must get no preference.
/// `local` is this daemon's own agent; see
/// `AuthenticatedMachineBindingCache::resolve_roster`.
pub(crate) async fn authenticated_roster_machine_bindings(
    bindings: &AuthenticatedMachineBindings,
    agents: &[AgentId],
    local: &AgentId,
) -> Vec<Option<MachineId>> {
    let mut cache = bindings.write().await;
    cache.count_resolve_lock_take();
    cache.resolve_roster(agents, local)
}

#[cfg(test)]
pub(crate) async fn authenticated_machine_binding_for_testing(
    bindings: &AuthenticatedMachineBindings,
    agent_id: &AgentId,
) -> Option<MachineId> {
    authenticated_machine_binding(bindings, agent_id).await
}

/// Wire `DmAckOutcome::RejectedByPolicy { reason }` string when a verified
/// non-trusted sender's DM was durably queued in `dm_requests.db`.
pub const DM_ACK_REASON_QUEUED_PENDING_APPROVAL: &str = "queued_pending_approval";
/// Wire `DmAckOutcome::RejectedByPolicy { reason }` string when a non-trusted
/// sender lacks a verified owner certificate (or exceeds the 48 KiB queue
/// payload limit) and is refused.
pub const DM_ACK_REASON_REJECT_UNVERIFIED_SENDER: &str = "reject_unverified_sender";

/// Callback installed by the daemon to validate server-owned internal protocol
/// plumbing frames (for example `WelcomeBlobMessage`, `JoinResultMessage`,
/// `ControlBlobMessage`, `NamedGroupMetadataEvent`, `PublicGroupBootstrap`, and
/// `TreeKemCatchup*`) by decoding their exact typed structs.
pub type InternalPlumbingValidator = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

#[derive(serde::Deserialize)]
struct DatagramAdvertProbe<'a> {
    #[serde(rename = "type", borrow)]
    kind: &'a str,
    #[allow(dead_code)]
    datagram: bool,
}

fn is_valid_voice_or_call_plumbing(payload: &[u8]) -> bool {
    if crate::calls::CallFrame::decode(payload).is_some() {
        return true;
    }
    let Some(body) = payload.strip_prefix(crate::history::classify::VOICE_SIGNALING_DM_PREFIX)
    else {
        return false;
    };
    if serde_json::from_slice::<DatagramAdvertProbe<'_>>(body)
        .is_ok_and(|probe| probe.kind == "x0x_datagram_cap")
    {
        return true;
    }
    #[cfg(feature = "voice")]
    if serde_json::from_slice::<saorsa_webrtc_core::signaling::SignalingMessage>(body).is_ok() {
        return true;
    }
    false
}

/// Whether `payload` decodes as a library-level internal protocol plumbing
/// frame.
///
/// Every binary family must pass its real decoder (never a bare `starts_with`
/// check) so a stranger cannot smuggle arbitrary text past the gate or into
/// durable history. User-facing content such as file offers and problem
/// reports is never exempt.
#[must_use]
pub fn is_internal_plumbing_payload(payload: &[u8]) -> bool {
    if crate::files::is_file_message_payload(payload) {
        return false;
    }
    if crate::groups::eviction::decode_handoff(payload).is_ok()
        || crate::groups::crypto_exclusion::decode_any_frame(payload).is_ok()
        || crate::groups::recovery::decode_message(payload).is_ok()
        || crate::groups::cert_rebind::decode_frame(payload).is_ok()
        || crate::groups::owner_recovery::decode_frame(payload).is_ok()
        || crate::groups::key_republish::decode_frame(payload).is_ok()
        || payload
            .strip_prefix(crate::history::classify::LTC_CARD_FRAME_PREFIX)
            .is_some_and(|body| crate::wire_compat::decode_group_card_wire(body).is_ok())
        || is_valid_voice_or_call_plumbing(payload)
    {
        return true;
    }
    if payload.first() == Some(&b'{')
        && serde_json::from_slice::<crate::direct::TreeKemCatchupRefusal>(payload)
            .is_ok_and(|r| r.message_type == crate::direct::TreeKemCatchupRefusal::MESSAGE_TYPE)
    {
        return true;
    }
    false
}

pub(crate) fn is_share_grant_typed_payload(payload: &[u8]) -> bool {
    payload.starts_with(crate::share_grant::SHARE_GRANT_DM_PREFIX)
        || payload.starts_with(crate::share_grant::names::SHARE_GRANT_V2_DM_PREFIX)
        || payload.starts_with(crate::share_grant::supersedes::SHARE_GRANT_V3_DM_PREFIX)
}

/// Whether `agent_id` is exempt from the pre-decrypt stranger DM rate limit
/// via active protected relationship standing (invite-only / request-access /
/// owner-certified group co-member or issued-grant party) or active admin /
/// authority role in a locally tracked group (pending join stub or OpenJoin
/// group). Clones probes out of the cache read lock so closures never run
/// while the cache is locked.
pub(crate) async fn is_relationship_peer_in(
    bindings: &AuthenticatedMachineBindings,
    agent_id: AgentId,
) -> bool {
    let (stored_protected, relationship_probe, group_authority_probe) = {
        let cache = bindings.read().await;
        (
            cache.standing_of(agent_id) == AttributionStanding::Protected,
            cache.relationship_probe.clone(),
            cache.group_authority_probe.clone(),
        )
    };
    if relationship_probe
        .as_ref()
        .and_then(|p| p.answer(agent_id))
        .unwrap_or(stored_protected)
    {
        return true;
    }
    group_authority_probe
        .as_ref()
        .and_then(|p| p.answer(agent_id))
        .unwrap_or(false)
}

#[derive(Clone, Default)]
pub struct DmInboxConfig {
    /// If true, trust-policy rejections do NOT emit an ACK.
    pub silent_reject: bool,
    /// Prefix-routed payloads that should bypass generic DirectMessaging fan-out.
    pub typed_payload_routes: Vec<DmTypedPayloadRoute>,
    /// ADR-0070 §2 DM-acceptance input: a sender holding a current `Dm`
    /// ShareGrant for this agent is promoted to `Accept`. `None` ⇒ no grants.
    pub share_grant_gate: Option<crate::share_grant::ShareGrantDmGate>,
    /// Owner-trust evaluator for same-owner admission (`with_owner_trust`) and
    /// verified-owner-certificate lookups for the requests queue.
    pub owner_trust: Option<crate::owner_trust::OwnerTrust>,
    /// Identity discovery cache paired with `owner_trust`.
    pub discovery_cache: Option<Arc<RwLock<HashMap<AgentId, crate::DiscoveredAgent>>>>,
    /// Local SQLite requests queue for verified non-trusted senders.
    pub dm_requests: Option<Arc<crate::dm_requests::DmRequestsStore>>,
    /// Pre-decrypt stranger rate limiter (shared with raw-QUIC when mounted on
    /// `Agent`). Defaults to production token-bucket bounds when `None`.
    pub stranger_rate_limiter: Option<Arc<crate::dm_requests::DualTokenBucketLimiter>>,
    /// Optional daemon-level strict decoder for server-owned internal plumbing
    /// frames.
    pub plumbing_validator: Option<InternalPlumbingValidator>,
}

impl std::fmt::Debug for DmInboxConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmInboxConfig")
            .field("silent_reject", &self.silent_reject)
            .field("typed_payload_routes", &self.typed_payload_routes.len())
            .field("share_grant_gate", &self.share_grant_gate.is_some())
            .field("owner_trust", &self.owner_trust.is_some())
            .field("discovery_cache", &self.discovery_cache.is_some())
            .field("dm_requests", &self.dm_requests.is_some())
            .field(
                "stranger_rate_limiter",
                &self.stranger_rate_limiter.is_some(),
            )
            .field("plumbing_validator", &self.plumbing_validator.is_some())
            .finish()
    }
}

impl DmInboxConfig {
    /// Install the ADR-0070 §2 share-grant DM-acceptance gate.
    #[must_use]
    pub fn with_share_grant_gate(mut self, gate: crate::share_grant::ShareGrantDmGate) -> Self {
        self.share_grant_gate = Some(gate);
        self
    }

    /// Install owner-trust and discovery cache for same-owner admission and
    /// verified-owner-certificate queueing.
    #[must_use]
    pub fn with_owner_trust(
        mut self,
        owner_trust: crate::owner_trust::OwnerTrust,
        discovery_cache: Arc<RwLock<HashMap<AgentId, crate::DiscoveredAgent>>>,
    ) -> Self {
        self.owner_trust = Some(owner_trust);
        self.discovery_cache = Some(discovery_cache);
        self
    }

    /// Install the local `dm_requests.db` store for verified non-trusted DMs.
    #[must_use]
    pub fn with_dm_requests(mut self, store: Arc<crate::dm_requests::DmRequestsStore>) -> Self {
        self.dm_requests = Some(store);
        self
    }

    /// Install the pre-decrypt stranger rate limiter.
    #[must_use]
    pub fn with_stranger_rate_limiter(
        mut self,
        limiter: Arc<crate::dm_requests::DualTokenBucketLimiter>,
    ) -> Self {
        self.stranger_rate_limiter = Some(limiter);
        self
    }

    /// Install a strict decoder for server-owned internal plumbing frames.
    #[must_use]
    pub fn with_plumbing_validator(mut self, validator: InternalPlumbingValidator) -> Self {
        self.plumbing_validator = Some(validator);
        self
    }

    /// Add a typed-payload route. Matching payloads are delivered to `sender`
    /// and are not emitted to generic `/direct/events` consumers.
    ///
    /// Routes registered this way cannot satisfy a durable (v2) receipt — see
    /// [`Self::with_durable_typed_payload_route`].
    #[must_use]
    pub fn with_typed_payload_route(
        mut self,
        prefix: impl Into<Vec<u8>>,
        sender: mpsc::Sender<DmTypedPayload>,
    ) -> Self {
        self.typed_payload_routes.push(DmTypedPayloadRoute {
            prefix: prefix.into(),
            sender,
            durable_completion: false,
            validator: None,
        });
        self
    }

    /// Add a typed-payload route whose handler reports durable completion
    /// (ADR 0030 §7).
    ///
    /// Opting in is a promise: the handler must resolve the payload's
    /// [`DmTypedPayload::completion`] channel once the payload is durably
    /// recorded in *its own* store, and only then. The inbox emits a v2 ACK
    /// solely on that signal, so a route that resolves optimistically converts
    /// a durable receipt into a lie. A v2 envelope for a route that did not opt
    /// in is refused with `AckSemanticsUnavailable`, not accepted.
    #[must_use]
    pub fn with_durable_typed_payload_route(
        mut self,
        prefix: impl Into<Vec<u8>>,
        sender: mpsc::Sender<DmTypedPayload>,
    ) -> Self {
        self.typed_payload_routes.push(DmTypedPayloadRoute {
            prefix: prefix.into(),
            sender,
            durable_completion: true,
            validator: None,
        });
        self
    }

    /// Add a typed route whose wire parser can distinguish a real protocol
    /// frame from an ordinary DM that begins with the same bytes.
    #[must_use]
    pub fn with_validated_typed_payload_route(
        mut self,
        prefix: impl Into<Vec<u8>>,
        sender: mpsc::Sender<DmTypedPayload>,
        validator: fn(&[u8]) -> bool,
    ) -> Self {
        self.typed_payload_routes.push(DmTypedPayloadRoute {
            prefix: prefix.into(),
            sender,
            durable_completion: false,
            validator: Some(validator),
        });
        self
    }

    /// Validated route with the same durable completion contract as
    /// [`Self::with_durable_typed_payload_route`].
    #[must_use]
    pub fn with_validated_durable_typed_payload_route(
        mut self,
        prefix: impl Into<Vec<u8>>,
        sender: mpsc::Sender<DmTypedPayload>,
        validator: fn(&[u8]) -> bool,
    ) -> Self {
        self.typed_payload_routes.push(DmTypedPayloadRoute {
            prefix: prefix.into(),
            sender,
            durable_completion: true,
            validator: Some(validator),
        });
        self
    }
}

/// Prefix route for decrypted DM payloads.
#[derive(Clone)]
pub struct DmTypedPayloadRoute {
    pub prefix: Vec<u8>,
    pub sender: mpsc::Sender<DmTypedPayload>,
    /// Whether this route's handler resolves [`DmTypedPayload::completion`],
    /// and may therefore back a durable v2 ACK (ADR 0030 §7).
    pub durable_completion: bool,
    /// Parser for this route's complete payload, including the prefix.
    /// Returning false leaves the bytes on the generic DM path.
    pub validator: Option<fn(&[u8]) -> bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TypedRouteOutcome {
    Recognized,
    RejectedPrefix,
    NoPrefix,
}

/// What a typed-route handler reports once it has decided on a payload.
///
/// `Inserted` and `Duplicate` mirror the history store's own vocabulary
/// deliberately: they are the two outcomes that prove exactly one durable
/// record exists for the request, and the only two that let the inbox emit an
/// accepting v2 ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmTypedPayloadCompletion {
    /// Newly recorded in the handler's durable store.
    Inserted,
    /// Already present — an idempotent replay of the same logical request.
    Duplicate,
    /// Refused for good and not recorded. The inbox answers
    /// [`DmAckOutcome::PayloadRefused`] with this code, and only when the
    /// sender's trust decision is `Accept` and `silent_reject` is off;
    /// otherwise the ACK is withheld. A handler reports a refusal that a
    /// later retry could reverse as `Err`, not as this.
    Refused(&'static str),
}

/// Outcome a handler sends back on [`DmTypedPayload::completion`]. `Err`
/// carries a reason for the trace; it withholds the ACK exactly like a
/// dropped channel does.
pub type DmTypedPayloadCompletionResult = Result<DmTypedPayloadCompletion, String>;

/// A decrypted, verified DM payload routed before generic direct-message fan-out.
///
/// Deliberately NOT `Clone`: `completion` holds a `oneshot::Sender`, which has
/// no meaningful copy — two clones could not both answer the receiver, and
/// cloning would silently drop one caller's receipt.
#[derive(Debug)]
pub struct DmTypedPayload {
    pub sender: AgentId,
    pub machine_id: MachineId,
    pub payload: Vec<u8>,
    pub verified: bool,
    pub trust_decision: Option<TrustDecision>,
    pub received_at_unix_ms: u64,
    /// Logical request id of the envelope that carried this payload, so a
    /// handler can dedupe on `(sender, request_id)` across restart.
    pub request_id: [u8; 16],
    /// Present only for a durable (v2) payload on a route that opted in.
    /// Resolving it with `Inserted`/`Duplicate` is what releases the v2 ACK;
    /// dropping it withholds the ACK, which is the safe default on any
    /// handler path that returns early.
    pub completion: Option<oneshot::Sender<DmTypedPayloadCompletionResult>>,
}

pub struct DmInboxService {
    handles: Vec<JoinHandle<()>>,
    topic: String,
    pipeline: InboxPipeline,
    direct_durable: mpsc::Sender<DirectDurableJob>,
}

/// One direct durable frame that passed the checks needing no signature
/// verification.
struct DirectDurableJob {
    sender: AgentId,
    sender_public_key: Vec<u8>,
    /// The machine QUIC authenticated on the connection that carried it.
    peer: MachineId,
    envelope: DmEnvelope,
    wire: Bytes,
}

/// What the direct listener did with one direct durable frame. Only `Queued`
/// can lead to an ACK; for the others the sender falls back to gossip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectDurableAdmission {
    Queued,
    QueueFull,
    Refused(&'static str),
}

/// One durable (v2) ACK envelope awaiting publication.
struct AckPublishJob {
    recipient: AgentId,
    acked_request_id: [u8; 16],
    protocol_version: u16,
    encoded: Bytes,
    /// #1964: the DM being acknowledged arrived on the compatibility bus,
    /// so the ACK must go back there too.
    arrived_on_bus: bool,
    /// The DM arrived on a direct stream from this machine: answer there, and
    /// use the gossip routes only when that send fails.
    direct_peer: Option<MachineId>,
}

#[derive(Clone)]
struct AckPublisherHandle {
    sender: mpsc::Sender<AckPublishJob>,
}

impl AckPublisherHandle {
    /// Hand a job to the worker without ever blocking the inbox loop. A full
    /// queue is reported, never awaited: the receiver has already committed
    /// and the sender will time out, which is the documented safe failure —
    /// whereas blocking here would stall every later DM behind one wedged ACK.
    fn try_publish(&self, job: AckPublishJob) -> NetworkResult<()> {
        self.sender.try_send(job).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => NetworkError::RemoteReceiveBackpressured(
                "durable ACK publisher queue is full".to_string(),
            ),
            mpsc::error::TrySendError::Closed(_) => {
                NetworkError::ChannelClosed("durable ACK publisher stopped".to_string())
            }
        })
    }
}

/// Legacy shared DM transport topic. New sends use per-recipient inbox
/// topics; this listener remains so rolling upgrades can still receive
/// envelopes from older daemons.
pub const DM_BUS_TOPIC: &str = "x0x/dm/v1/bus";
const DM_INBOX_TOPIC_NAME_PREFIX: &str = "x0x/dm/v1/inbox/";

/// Topic ids that may receive one Full/bootstrap eager prefer (C5b).
///
/// C0 stays: this list is inbox plus (unless opted out) the compatibility bus.
/// Unsubscribed pass-through / GRAFT piggyback is not re-enabled here.
pub(crate) fn ack_publish_eager_topics(recipient: &AgentId, skip_legacy_bus: bool) -> Vec<TopicId> {
    let mut topics = vec![dm_inbox_topic(recipient)];
    if !skip_legacy_bus {
        topics.push(TopicId::from_entity(DM_BUS_TOPIC.as_bytes()));
    }
    topics
}

impl DmInboxService {
    /// Human-readable name for the agent's raw derived DM inbox topic.
    #[must_use]
    pub fn inbox_topic_name(agent_id: &AgentId) -> String {
        format!(
            "{DM_INBOX_TOPIC_NAME_PREFIX}{}",
            hex::encode(dm_inbox_topic(agent_id).to_bytes())
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn spawn(
        pubsub: Arc<PubSubManager>,
        signing: Arc<SigningContext>,
        self_agent_id: AgentId,
        self_machine_id: MachineId,
        machine_keypair: Arc<MachineKeypair>,
        kem_keypair: Arc<AgentKemKeypair>,
        dm: Arc<DirectMessaging>,
        contacts: Arc<RwLock<ContactStore>>,
        inflight: Arc<InFlightAcks>,
        cache: Arc<RecentDeliveryCache>,
        config: DmInboxConfig,
        revocation_set: Arc<RwLock<RevocationSet>>,
        move_state: Arc<RwLock<crate::key_move::MoveState>>,
        authenticated_machine_bindings: AuthenticatedMachineBindings,
        history: Option<crate::history::HistoryHandle>,
    ) -> NetworkResult<Self> {
        Self::spawn_with_hedge(
            pubsub,
            signing,
            self_agent_id,
            self_machine_id,
            machine_keypair,
            kem_keypair,
            dm,
            contacts,
            inflight,
            cache,
            config,
            revocation_set,
            move_state,
            authenticated_machine_bindings,
            history,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn spawn_with_hedge(
        pubsub: Arc<PubSubManager>,
        signing: Arc<SigningContext>,
        self_agent_id: AgentId,
        self_machine_id: MachineId,
        machine_keypair: Arc<MachineKeypair>,
        kem_keypair: Arc<AgentKemKeypair>,
        dm: Arc<DirectMessaging>,
        contacts: Arc<RwLock<ContactStore>>,
        inflight: Arc<InFlightAcks>,
        cache: Arc<RecentDeliveryCache>,
        config: DmInboxConfig,
        revocation_set: Arc<RwLock<RevocationSet>>,
        move_state: Arc<RwLock<crate::key_move::MoveState>>,
        authenticated_machine_bindings: AuthenticatedMachineBindings,
        history: Option<crate::history::HistoryHandle>,
        direct_hedge: Option<Arc<dyn DirectAckHedge>>,
    ) -> NetworkResult<Self> {
        Self::spawn_with_hedge_options(
            pubsub,
            signing,
            self_agent_id,
            self_machine_id,
            machine_keypair,
            kem_keypair,
            dm,
            contacts,
            inflight,
            cache,
            config,
            revocation_set,
            move_state,
            authenticated_machine_bindings,
            history,
            direct_hedge,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn spawn_with_hedge_options(
        pubsub: Arc<PubSubManager>,
        signing: Arc<SigningContext>,
        self_agent_id: AgentId,
        self_machine_id: MachineId,
        machine_keypair: Arc<MachineKeypair>,
        kem_keypair: Arc<AgentKemKeypair>,
        dm: Arc<DirectMessaging>,
        contacts: Arc<RwLock<ContactStore>>,
        inflight: Arc<InFlightAcks>,
        cache: Arc<RecentDeliveryCache>,
        config: DmInboxConfig,
        revocation_set: Arc<RwLock<RevocationSet>>,
        move_state: Arc<RwLock<crate::key_move::MoveState>>,
        authenticated_machine_bindings: AuthenticatedMachineBindings,
        history: Option<crate::history::HistoryHandle>,
        direct_hedge: Option<Arc<dyn DirectAckHedge>>,
        skip_legacy_bus: bool,
    ) -> NetworkResult<Self> {
        let topic = Self::inbox_topic_name(&self_agent_id);
        let subscription = pubsub
            .subscribe_topic_id(topic.clone(), dm_inbox_topic(&self_agent_id))
            .await;
        pubsub.set_skip_legacy_dm_bus(skip_legacy_bus);
        let legacy_subscription = if skip_legacy_bus {
            None
        } else {
            Some(pubsub.subscribe(DM_BUS_TOPIC.to_string()).await)
        };
        let (ack_publisher, ack_worker) = spawn_durable_ack_publisher(
            Arc::clone(&pubsub),
            Arc::clone(&dm),
            direct_hedge,
            skip_legacy_bus,
            self_agent_id,
        );

        let pipeline = InboxPipeline {
            pubsub: Arc::clone(&pubsub),
            signing,
            self_agent_id,
            self_machine_id,
            machine_keypair,
            kem_keypair,
            dm,
            contacts,
            inflight,
            cache,
            silent_reject: config.silent_reject,
            typed_payload_routes: config.typed_payload_routes,
            share_grant_gate: config.share_grant_gate,
            owner_trust: config.owner_trust,
            discovery_cache: config.discovery_cache,
            dm_requests: config.dm_requests,
            stranger_rate_limiter: config.stranger_rate_limiter.unwrap_or_else(|| {
                Arc::new(crate::dm_requests::DualTokenBucketLimiter::stranger_dm_default())
            }),
            plumbing_validator: config.plumbing_validator,
            revocation_set,
            move_state,
            authenticated_machine_bindings,
            history,
            ack_publisher,
            direct_peer: None,
            unattested_revocation_warn: std::sync::Arc::new(std::sync::Mutex::new(
                UnattestedWarnLog::default(),
            )),
            unattested_overflow_warn: std::sync::Arc::new(std::sync::Mutex::new(
                UnattestedWarnLog::default(),
            )),
            #[cfg(test)]
            decrypt_attempts: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };

        let mut handles = vec![spawn_subscription_loop(
            topic.clone(),
            false,
            subscription,
            pipeline.clone(),
        )];
        if let Some(legacy_subscription) = legacy_subscription {
            handles.push(spawn_subscription_loop(
                DM_BUS_TOPIC.to_string(),
                true,
                legacy_subscription,
                pipeline.clone(),
            ));
        }

        let (direct_durable, direct_durable_rx) = mpsc::channel(DIRECT_DURABLE_QUEUE_CAPACITY);
        handles.push(spawn_direct_durable_worker(
            direct_durable_rx,
            pipeline.clone(),
        ));

        Ok(Self {
            // Aborting the worker drops its JoinSet, which aborts all owned
            // route publications. A graceful channel close drains them.
            handles: {
                handles.push(ack_worker);
                handles
            },
            topic,
            pipeline,
            direct_durable,
        })
    }

    /// Queue one direct durable frame for ingest. Never waits: the caller is
    /// the single direct listener loop, and a history commit or a typed
    /// handler would stall every direct message behind it.
    pub(crate) fn try_enqueue_direct_durable(
        &self,
        sender: AgentId,
        peer: MachineId,
        frame: &[u8],
    ) -> DirectDurableAdmission {
        enqueue_direct_durable(&self.direct_durable, sender, peer, frame)
    }

    /// Ingest a Direct/typed payload if it is the same v2 ACK envelope.
    ///
    /// Returns `true` when the bytes decoded as an ACK (whether or not a
    /// waiter was still registered). Direct send-ok is not a receipt; this
    /// is the request_id path the sender waiter actually completes on.
    pub async fn try_ingest_direct_ack(
        &self,
        sender: AgentId,
        sender_public_key: Vec<u8>,
        payload: Bytes,
    ) -> bool {
        self.pipeline
            .ingest_direct_ack_envelope(sender, sender_public_key, payload)
            .await
    }

    pub(crate) fn pipeline_handle(&self) -> InboxPipeline {
        self.pipeline.clone()
    }

    #[must_use]
    pub fn topic(&self) -> &str {
        &self.topic
    }

    pub(crate) fn typed_payload_routes(&self) -> &[DmTypedPayloadRoute] {
        &self.pipeline.typed_payload_routes
    }

    pub fn abort(&self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

impl Drop for DmInboxService {
    fn drop(&mut self) {
        self.abort();
    }
}

/// #461: production dispatch for a subscription-delivered message. The
/// ingress label is selected HERE, by production code — `spawn_subscription_loop`
/// and the #461 controls drive this same seam; callers never choose the
/// label, so a loop-label regression cannot hide behind a test-supplied one.
async fn dispatch_subscription_message(
    pipeline: &InboxPipeline,
    message: PubSubMessage,
    ack_legacy_bus: bool,
) {
    pipeline
        .handle_incoming(
            message,
            ack_legacy_bus,
            crate::dm::DmAckIngress::Subscription,
        )
        .await
}

fn spawn_subscription_loop(
    topic_for_task: String,
    ack_legacy_bus: bool,
    mut subscription: Subscription,
    pipeline: InboxPipeline,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        tracing::info!(topic = %topic_for_task, "DM inbox service subscribed");
        while let Some(message) = subscription.recv().await {
            dispatch_subscription_message(&pipeline, message, ack_legacy_bus).await;
        }
        tracing::debug!(topic = %topic_for_task, "DM inbox subscription closed");
    })
}

fn enqueue_direct_durable(
    queue: &mpsc::Sender<DirectDurableJob>,
    sender: AgentId,
    peer: MachineId,
    frame: &[u8],
) -> DirectDurableAdmission {
    let job = match admit_direct_durable(sender, peer, frame) {
        Ok(job) => job,
        Err(reason) => return DirectDurableAdmission::Refused(reason),
    };
    match queue.try_send(job) {
        Ok(()) => DirectDurableAdmission::Queued,
        Err(mpsc::error::TrySendError::Full(_)) => DirectDurableAdmission::QueueFull,
        Err(mpsc::error::TrySendError::Closed(_)) => {
            DirectDurableAdmission::Refused("inbox_stopped")
        }
    }
}

/// The checks a direct durable frame must pass before it takes a queue slot.
///
/// The frame's 32-byte sender prefix and its key are only claims here; the key
/// must hash to the sender, and the envelope signature is verified under it
/// later. The pipeline would fall back to a retained binding for an envelope
/// without an attestation, so that case is refused here.
fn admit_direct_durable(
    sender: AgentId,
    peer: MachineId,
    frame: &[u8],
) -> Result<DirectDurableJob, &'static str> {
    let (key, wire) = crate::direct::decode_direct_durable_dm(frame).ok_or("malformed_frame")?;
    let public_key = ant_quic::MlDsaPublicKey::from_bytes(key).map_err(|_| "malformed_key")?;
    if AgentId::from_public_key(&public_key) != sender {
        return Err("key_mismatch");
    }
    let envelope = DmEnvelope::from_wire_bytes_quiet(wire).map_err(|_| "malformed_envelope")?;
    if !matches!(envelope.body, DmBody::Payload(_))
        || !(DM_PROTOCOL_DURABLE_ACK..=DM_PROTOCOL_VERSION).contains(&envelope.protocol_version)
    {
        return Err("not_a_durable_payload");
    }
    if envelope.sender_agent_id != *sender.as_bytes() {
        return Err("sender_mismatch");
    }
    if envelope.origin_attestation.is_none() {
        return Err("unattested");
    }
    if envelope.sender_machine_id != *peer.as_bytes() {
        return Err("machine_mismatch");
    }
    Ok(DirectDurableJob {
        sender,
        sender_public_key: key.to_vec(),
        peer,
        wire: Bytes::copy_from_slice(wire),
        envelope,
    })
}

fn spawn_direct_durable_worker(
    mut queue: mpsc::Receiver<DirectDurableJob>,
    mut pipeline: InboxPipeline,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(job) = queue.recv().await {
            pipeline.ingest_direct_durable(job).await;
        }
    })
}

fn spawn_durable_ack_publisher(
    pubsub: Arc<PubSubManager>,
    dm: Arc<DirectMessaging>,
    direct_hedge: Option<Arc<dyn DirectAckHedge>>,
    skip_legacy_bus: bool,
    self_agent_id: AgentId,
) -> (AckPublisherHandle, JoinHandle<()>) {
    let (sender, receiver) = mpsc::channel(DURABLE_ACK_QUEUE_CAPACITY);
    let worker = spawn_ack_publish_worker(receiver, move |job| {
        let pubsub = Arc::clone(&pubsub);
        let dm = Arc::clone(&dm);
        let direct_hedge = direct_hedge.clone();
        async move {
            if let Some(peer) = job.direct_peer {
                if send_ack_direct_first(&dm, direct_hedge.as_deref(), peer, &job).await {
                    return;
                }
                // The direct ingest skipped this warm-up; without it a Leaf
                // has no gossip route back to the sender.
                pubsub.note_dm_inbox_owner(dm_inbox_topic(&job.recipient), peer);
                warm_reverse_ack_topics(&pubsub, &self_agent_id, &job.recipient).await;
            }
            publish_durable_ack_job(pubsub, dm, direct_hedge, skip_legacy_bus, job).await;
        }
    });
    (AckPublisherHandle { sender }, worker)
}

/// Whether the ACK went out on the connection its DM arrived on. A lost ACK
/// needs no handling here: the sender retries the same request over gossip and
/// is answered from the replay cache.
async fn send_ack_direct_first(
    dm: &DirectMessaging,
    transport: Option<&dyn DirectAckHedge>,
    peer: MachineId,
    job: &AckPublishJob,
) -> bool {
    let Some(transport) = transport else {
        return false;
    };
    let started = Instant::now();
    let send = transport.send_to_machine(peer, Bytes::clone(&job.encoded));
    if !matches!(
        tokio::time::timeout(DIRECT_FIRST_ACK_TIMEOUT, send).await,
        Ok(DirectAckHedgeOutcome::Sent)
    ) {
        return false;
    }
    dm.record_ack_publish_ms(crate::dm::millis_since(started));
    dm.record_ack_direct_hedge(crate::direct::AckDirectHedgeOutcomeRecord::Sent);
    true
}

/// Generic over the publish closure so the worker's queue and concurrency
/// behaviour can be tested without a live pubsub mesh.
fn spawn_ack_publish_worker<Publish, PublishFuture>(
    mut receiver: mpsc::Receiver<AckPublishJob>,
    publish: Publish,
) -> JoinHandle<()>
where
    Publish: Fn(AckPublishJob) -> PublishFuture + Send + Sync + 'static,
    PublishFuture: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        let publish = Arc::new(publish);
        let mut in_flight = JoinSet::new();

        loop {
            if in_flight.len() >= DURABLE_ACK_MAX_CONCURRENT {
                if let Some(result) = in_flight.join_next().await {
                    log_ack_publish_join_result(result);
                }
                continue;
            }

            tokio::select! {
                biased;
                Some(result) = in_flight.join_next(), if !in_flight.is_empty() => {
                    log_ack_publish_join_result(result);
                }
                job = receiver.recv() => {
                    let Some(job) = job else {
                        break;
                    };
                    let publish = Arc::clone(&publish);
                    in_flight.spawn(async move {
                        publish(job).await;
                    });
                }
            }
        }

        // Graceful closure drains accepted jobs. DmInboxService::abort aborts
        // this owner task; dropping JoinSet then aborts every child promptly.
        while let Some(result) = in_flight.join_next().await {
            log_ack_publish_join_result(result);
        }
    })
}

fn log_ack_publish_join_result(result: Result<(), tokio::task::JoinError>) {
    if let Err(error) = result {
        tracing::warn!(
            target: "dm.trace",
            stage = "ack_publish_worker_failed",
            %error,
            "durable ACK publisher task failed"
        );
    }
}

async fn publish_durable_ack_job(
    pubsub: Arc<PubSubManager>,
    dm: Arc<DirectMessaging>,
    direct_hedge: Option<Arc<dyn DirectAckHedge>>,
    skip_legacy_bus: bool,
    job: AckPublishJob,
) {
    // C5b: prefer one Full/bootstrap eager on inbox+bus only. Does not
    // re-enable unsubscribed pass-through / GRAFT piggyback (C0).
    pubsub
        .prefer_one_full_bootstrap_eager(&ack_publish_eager_topics(&job.recipient, skip_legacy_bus))
        .await;

    let topic = DmInboxService::inbox_topic_name(&job.recipient);
    let topic_id = dm_inbox_topic(&job.recipient);
    let encoded_primary = Bytes::clone(&job.encoded);
    let encoded_legacy = Bytes::clone(&job.encoded);
    let primary_pubsub = Arc::clone(&pubsub);
    let legacy_pubsub = Arc::clone(&pubsub);
    let primary = async move {
        primary_pubsub
            .publish_topic_id(topic, topic_id, encoded_primary)
            .await
    };
    // #1964: the compatibility bus is no longer an unconditional hedge. It
    // is published only when the DM arrived there, or when Direct cannot
    // carry this ACK (no path, failed, or slower than the grace period).
    // Opt-out never publishes on the bus.
    let legacy_dm = Arc::clone(&dm);
    let legacy_len = u64::try_from(job.encoded.len()).unwrap_or(u64::MAX);
    let legacy = move || async move {
        let res = legacy_pubsub
            .publish(DM_BUS_TOPIC.to_string(), encoded_legacy)
            .await;
        if res.is_ok() {
            legacy_dm.record_dm_bus_local_sent(crate::direct::DmBusPayloadKind::Ack, legacy_len);
        }
        res
    };
    // C5: same v2 ACK envelope on live Direct/typed. Missing Direct is
    // fail-open, and Direct send-ok is not a sender receipt.
    let direct = {
        let hedge = direct_hedge.clone();
        let recipient = job.recipient;
        let encoded = Bytes::clone(&job.encoded);
        async move {
            match hedge {
                Some(hedge) => hedge.hedge(recipient, encoded).await,
                None => DirectAckHedgeOutcome::SkippedNoDirect,
            }
        }
    };
    let publish_started = Instant::now();
    let routes = publish_durable_ack_routes(
        DurableAckRoutePlan {
            route_timeout: DURABLE_ACK_ROUTE_TIMEOUT,
            direct_grace: DURABLE_ACK_BUS_DIRECT_GRACE,
            arrived_on_bus: job.arrived_on_bus,
            skip_legacy_bus,
        },
        primary,
        direct,
        legacy,
    )
    .await;
    dm.record_ack_publish_ms(crate::dm::millis_since(publish_started));
    match routes.bus {
        AckBusRoute::OptedOut => {}
        AckBusRoute::SkippedDirectSent => dm.record_bus_ack_skipped_direct_sent(),
        AckBusRoute::Published(reason) => dm.record_bus_ack_publish(reason),
    }
    let gossip = routes.gossip;
    // #380 leaf-reverse-ACK fix (c): count gossip and Direct hedge outcomes
    // SEPARATELY so /diagnostics/dm distinguishes "gossip routes dead,
    // Direct saved it" from "all dead".
    let direct_sent = routes.direct == DirectAckHedgeOutcome::Sent;
    let direct_outcome: NetworkResult<()> = match routes.direct {
        DirectAckHedgeOutcome::Sent | DirectAckHedgeOutcome::SkippedNoDirect => Ok(()),
        DirectAckHedgeOutcome::Failed => Err(NetworkError::ConnectionFailed(
            "direct ACK hedge failed".to_string(),
        )),
    };
    match (gossip, direct_outcome) {
        (Ok(()), _) => {
            dm.record_ack_gossip_route_succeeded();
            if direct_sent {
                dm.record_ack_direct_hedge(crate::direct::AckDirectHedgeOutcomeRecord::Sent);
            }
        }
        (Err(error), Ok(())) => {
            // Gossip failed but the Direct hedge fired — the ACK still had a
            // route. Count the gossip failure for visibility; Direct carries
            // the receipt.
            dm.record_ack_gossip_route_failed();
            if direct_sent {
                dm.record_ack_direct_hedge(
                    crate::direct::AckDirectHedgeOutcomeRecord::SavedFailure,
                );
            } else {
                dm.record_ack_direct_hedge(
                    crate::direct::AckDirectHedgeOutcomeRecord::SkippedOrNoDirect,
                );
            }
            tracing::warn!(
                target: "dm.trace",
                stage = "ack_gossip_routes_failed_direct_hedge",
                acked_request_id = %hex::encode(job.acked_request_id),
                recipient = %hex::encode(job.recipient.as_bytes()),
                direct_sent,
                %error,
                "gossip ACK routes failed; Direct hedge state recorded separately"
            );
        }
        (Err(error), Err(direct_error)) => {
            // All routes dead — the ACK genuinely never left.
            dm.record_ack_gossip_route_failed();
            dm.record_ack_direct_hedge(crate::direct::AckDirectHedgeOutcomeRecord::Failed);
            tracing::warn!(
                target: "dm.trace",
                stage = "ack_publish_all_routes_failed",
                acked_request_id = %hex::encode(job.acked_request_id),
                recipient = %hex::encode(job.recipient.as_bytes()),
                protocol_version = job.protocol_version,
                gossip_error = %error,
                direct_error = %direct_error,
                "both gossip routes AND the Direct hedge failed; ACK never left this recipient"
            );
        }
    }
}

/// Choose Direct/typed hedge outcome without treating send-ok as a receipt.
#[cfg(test)]
pub(crate) fn direct_ack_hedge_outcome(
    connected: bool,
    send_ok: Option<bool>,
) -> DirectAckHedgeOutcome {
    match (connected, send_ok) {
        (false, _) => DirectAckHedgeOutcome::SkippedNoDirect,
        (true, Some(true)) => DirectAckHedgeOutcome::Sent,
        (true, _) => DirectAckHedgeOutcome::Failed,
    }
}

/// Pre-warm PlumTree membership for the reverse-ACK topics used by a
/// durable send to `peer`.
///
/// Joins (1) this agent's inbox (where ACKs land), (2) the peer's inbox,
/// and (unless the manager opted out) (3) the compatibility bus. C2 refreshes
/// those topic ids on the subscribed path. C4 also pre-subscribes the peer
/// inbox so the first durable POST is not a cold `publish_topic_id` join.
/// Does not walk pass-through topics (Leaf-safe; C0/#395 hygiene).
pub(crate) async fn warm_reverse_ack_topics(
    pubsub: &PubSubManager,
    self_agent: &AgentId,
    peer: &AgentId,
) {
    if !should_warm_reverse_ack(ReverseAckWarmEligibility::TrustedContact, self_agent, peer) {
        return;
    }
    pubsub
        .ensure_subscribed_topic_id(
            &DmInboxService::inbox_topic_name(self_agent),
            dm_inbox_topic(self_agent),
        )
        .await;
    // C4: peer inbox must be subscribed, not merely initialized, before
    // the first durable publish_topic_id.
    pubsub
        .ensure_subscribed_topic_id(
            &DmInboxService::inbox_topic_name(peer),
            dm_inbox_topic(peer),
        )
        .await;
    if pubsub.skip_legacy_dm_bus() {
        return;
    }
    pubsub
        .ensure_subscribed_topic_id(
            DM_BUS_TOPIC,
            saorsa_gossip_types::TopicId::from_entity(DM_BUS_TOPIC.as_bytes()),
        )
        .await;
}

pub(crate) const SAME_OWNER_WARM_DEDUPE_CAP: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReverseAckWarmEligibility {
    Ineligible,
    TrustedContact,
    VerifiedSameOwner,
}

#[derive(Debug)]
pub(crate) struct SameOwnerWarmDedupe {
    order: std::collections::VecDeque<AgentId>,
    members: std::collections::HashSet<AgentId>,
    cap: usize,
}

impl Default for SameOwnerWarmDedupe {
    fn default() -> Self {
        Self::new()
    }
}

impl SameOwnerWarmDedupe {
    pub(crate) fn new() -> Self {
        Self::with_cap(SAME_OWNER_WARM_DEDUPE_CAP)
    }

    pub(crate) fn with_cap(cap: usize) -> Self {
        Self {
            order: std::collections::VecDeque::with_capacity(cap.min(SAME_OWNER_WARM_DEDUPE_CAP)),
            members: std::collections::HashSet::with_capacity(cap.min(SAME_OWNER_WARM_DEDUPE_CAP)),
            cap,
        }
    }

    pub(crate) fn contains(&self, agent_id: &AgentId) -> bool {
        self.members.contains(agent_id)
    }

    pub(crate) fn record(&mut self, agent_id: AgentId) {
        if self.cap == 0 || self.members.contains(&agent_id) {
            return;
        }
        while self.members.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.members.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(agent_id);
        self.members.insert(agent_id);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.members.len()
    }
}

/// Reverse-ACK pre-warm is for a Trusted or verified same-owner *other* peer.
/// Self and ineligible peers must not join extra inbox topics on connect.
pub(crate) fn should_warm_reverse_ack(
    eligibility: ReverseAckWarmEligibility,
    self_agent: &AgentId,
    peer: &AgentId,
) -> bool {
    !matches!(eligibility, ReverseAckWarmEligibility::Ineligible) && self_agent != peer
}

pub(crate) struct ReverseAckWarmContext<'a> {
    pub(crate) pubsub: &'a PubSubManager,
    pub(crate) contact_store: &'a RwLock<ContactStore>,
    pub(crate) discovery_cache: &'a RwLock<HashMap<AgentId, crate::DiscoveredAgent>>,
    pub(crate) revocation_set: &'a RwLock<RevocationSet>,
    pub(crate) owner_trust: &'a crate::owner_trust::OwnerTrust,
    pub(crate) same_owner_dedupe: &'a std::sync::Mutex<SameOwnerWarmDedupe>,
    pub(crate) self_agent: &'a AgentId,
}

pub(crate) async fn maybe_warm_reverse_ack_for_peer(
    ctx: &ReverseAckWarmContext<'_>,
    peer: &AgentId,
    machine_id: Option<&MachineId>,
) -> bool {
    if ctx.self_agent == peer {
        return false;
    }
    let (trusted, blocked) = {
        let contacts = ctx.contact_store.read().await;
        (contacts.is_trusted(peer), contacts.is_blocked(peer))
    };
    let eligibility = if trusted {
        ReverseAckWarmEligibility::TrustedContact
    } else if blocked {
        ReverseAckWarmEligibility::Ineligible
    } else {
        let already_warmed = ctx
            .same_owner_dedupe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(peer);
        if already_warmed {
            return false;
        }
        let resolved_machine_id = match machine_id {
            Some(m) if m.0 != [0u8; 32] => Some(*m),
            _ => {
                let cache = ctx.discovery_cache.read().await;
                cache
                    .get(peer)
                    .map(|entry| entry.machine_id)
                    .filter(|m| m.0 != [0u8; 32])
            }
        };
        let same_owner = match resolved_machine_id {
            Some(mid) => {
                ctx.owner_trust
                    .is_cached_same_owner(
                        ctx.discovery_cache,
                        ctx.revocation_set,
                        peer,
                        &mid,
                        false,
                    )
                    .await
            }
            None => false,
        };
        if same_owner {
            ReverseAckWarmEligibility::VerifiedSameOwner
        } else {
            ReverseAckWarmEligibility::Ineligible
        }
    };
    if !should_warm_reverse_ack(eligibility, ctx.self_agent, peer) {
        return false;
    }
    warm_reverse_ack_topics(ctx.pubsub, ctx.self_agent, peer).await;
    if eligibility == ReverseAckWarmEligibility::VerifiedSameOwner {
        ctx.same_owner_dedupe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(*peer);
    }
    true
}

/// #1964: how long the bus waits for the Direct ACK send before it is
/// published anyway. A Direct send on a live connection returns in
/// milliseconds; one that has not returned by now is treated as slow.
const DURABLE_ACK_BUS_DIRECT_GRACE: Duration = Duration::from_secs(1);

/// #1964: what the compatibility-bus route did for one durable ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AckBusRoute {
    /// The node opted out of the bus (`skip_legacy_dm_bus`).
    OptedOut,
    /// Direct sent the ACK and the DM did not arrive on the bus.
    SkippedDirectSent,
    /// The ACK was published on the bus, for this reason.
    Published(crate::direct::AckBusHedgeReason),
}

/// #1964: whether a durable ACK also goes on the compatibility bus.
///
/// `direct` is the Direct hedge outcome, or `None` when it had not finished
/// within [`DURABLE_ACK_BUS_DIRECT_GRACE`]. Only a Direct send that
/// succeeded, for a DM that did not arrive on the bus, keeps the ACK off it.
fn ack_bus_hedge_reason(
    arrived_on_bus: bool,
    direct: Option<DirectAckHedgeOutcome>,
) -> Option<crate::direct::AckBusHedgeReason> {
    use crate::direct::AckBusHedgeReason;
    if arrived_on_bus {
        return Some(AckBusHedgeReason::ArrivedOnBus);
    }
    match direct {
        Some(DirectAckHedgeOutcome::Sent) => None,
        Some(DirectAckHedgeOutcome::SkippedNoDirect) => Some(AckBusHedgeReason::NoDirectPath),
        Some(DirectAckHedgeOutcome::Failed) => Some(AckBusHedgeReason::DirectFailed),
        None => Some(AckBusHedgeReason::DirectSlow),
    }
}

/// #1964: timing and inputs for [`publish_durable_ack_routes`].
#[derive(Debug, Clone, Copy)]
struct DurableAckRoutePlan {
    route_timeout: Duration,
    direct_grace: Duration,
    arrived_on_bus: bool,
    skip_legacy_bus: bool,
}

/// #1964: result of [`publish_durable_ack_routes`].
#[derive(Debug)]
struct DurableAckRoutes {
    /// Targeted inbox result, joined with the bus result when the bus ran.
    gossip: NetworkResult<()>,
    /// Direct hedge outcome; a Direct send past the route timeout is `Failed`.
    direct: DirectAckHedgeOutcome,
    bus: AckBusRoute,
}

/// Publish one durable ACK on the targeted inbox, on Direct and, when
/// [`ack_bus_hedge_reason`] says so, on the compatibility bus.
///
/// The targeted inbox and Direct always start at once. The bus starts at
/// once when the DM arrived on the bus; otherwise it waits for the Direct
/// outcome for at most `direct_grace`. Each route keeps its own
/// `route_timeout`, and a wedged route fails at its deadline instead of
/// pinning the worker. As before #1964, a bus route that ran and failed
/// fails the gossip result.
async fn publish_durable_ack_routes<Primary, Direct, Legacy, LegacyFuture>(
    plan: DurableAckRoutePlan,
    primary: Primary,
    direct: Direct,
    legacy: Legacy,
) -> DurableAckRoutes
where
    Primary: std::future::Future<Output = NetworkResult<()>>,
    Direct: std::future::Future<Output = DirectAckHedgeOutcome>,
    Legacy: FnOnce() -> LegacyFuture,
    LegacyFuture: std::future::Future<Output = NetworkResult<()>>,
{
    let primary = publish_ack_route_with_timeout("targeted", plan.route_timeout, primary);
    let direct_and_bus = async {
        let direct = async {
            tokio::time::timeout(plan.route_timeout, direct)
                .await
                .unwrap_or(DirectAckHedgeOutcome::Failed)
        };
        let mut direct = std::pin::pin!(direct);
        let (bus_reason, early_direct) = if plan.skip_legacy_bus {
            (None, None)
        } else if plan.arrived_on_bus {
            (ack_bus_hedge_reason(true, None), None)
        } else {
            match tokio::time::timeout(plan.direct_grace, &mut direct).await {
                Ok(outcome) => (ack_bus_hedge_reason(false, Some(outcome)), Some(outcome)),
                Err(_) => (ack_bus_hedge_reason(false, None), None),
            }
        };
        let bus = async {
            match bus_reason {
                Some(_) => Some(
                    publish_ack_route_with_timeout("legacy-bus", plan.route_timeout, legacy())
                        .await,
                ),
                None => None,
            }
        };
        let direct = async {
            match early_direct {
                Some(outcome) => outcome,
                None => direct.await,
            }
        };
        let (bus_result, direct_outcome) = tokio::join!(bus, direct);
        let bus_route = if plan.skip_legacy_bus {
            AckBusRoute::OptedOut
        } else {
            match bus_reason {
                Some(reason) => AckBusRoute::Published(reason),
                None => AckBusRoute::SkippedDirectSent,
            }
        };
        (bus_result, direct_outcome, bus_route)
    };
    let (primary_result, (bus_result, direct, bus)) = tokio::join!(primary, direct_and_bus);
    let gossip = match bus_result {
        Some(bus_result) => primary_result.and(bus_result),
        None => primary_result,
    };
    DurableAckRoutes {
        gossip,
        direct,
        bus,
    }
}

async fn publish_ack_route_with_timeout<Route>(
    route: &'static str,
    route_timeout: Duration,
    publish: Route,
) -> NetworkResult<()>
where
    Route: std::future::Future<Output = NetworkResult<()>>,
{
    match tokio::time::timeout(route_timeout, publish).await {
        Ok(result) => result,
        Err(_) => Err(NetworkError::BroadcastError(format!(
            "ACK {route} publish timed out after {route_timeout:?}"
        ))),
    }
}

#[derive(Clone)]
pub(crate) struct InboxPipeline {
    pubsub: Arc<PubSubManager>,
    signing: Arc<SigningContext>,
    self_agent_id: AgentId,
    self_machine_id: MachineId,
    /// This machine's keypair — signs the #213 origin attestation embedded
    /// in outbound ACK envelopes, so ACK receivers authenticate the
    /// acking machine exactly like payload-DM receivers do.
    machine_keypair: Arc<MachineKeypair>,
    kem_keypair: Arc<AgentKemKeypair>,
    dm: Arc<DirectMessaging>,
    contacts: Arc<RwLock<ContactStore>>,
    inflight: Arc<InFlightAcks>,
    cache: Arc<RecentDeliveryCache>,
    silent_reject: bool,
    typed_payload_routes: Vec<DmTypedPayloadRoute>,
    /// ADR-0070 §2 share-grant DM-acceptance gate (`None` ⇒ no grants).
    share_grant_gate: Option<crate::share_grant::ShareGrantDmGate>,
    /// Owner-trust evaluator for same-owner admission (`with_owner_trust`) and
    /// verified-owner-certificate lookups for the requests queue.
    owner_trust: Option<crate::owner_trust::OwnerTrust>,
    /// Identity discovery cache paired with `owner_trust`.
    discovery_cache: Option<Arc<RwLock<HashMap<AgentId, crate::DiscoveredAgent>>>>,
    /// Local SQLite requests queue for verified non-trusted senders.
    dm_requests: Option<Arc<crate::dm_requests::DmRequestsStore>>,
    /// Pre-decrypt stranger rate limiter (per-sender + global token buckets).
    stranger_rate_limiter: Arc<crate::dm_requests::DualTokenBucketLimiter>,
    /// Optional daemon-level strict decoder for server-owned internal plumbing frames.
    plumbing_validator: Option<InternalPlumbingValidator>,
    /// Shared revocation set for enforcement point 3.
    revocation_set: Arc<RwLock<RevocationSet>>,
    /// ADR-0043 derived move state — the B/P pairing gate reads the
    /// placement view beside the revocation set.
    move_state: Arc<RwLock<crate::key_move::MoveState>>,
    /// Authenticated origin-machine bindings retained across discovery eviction.
    authenticated_machine_bindings: AuthenticatedMachineBindings,
    /// ADR-0023 history handle. Recording is `try_send`-only — this loop
    /// must never block (see the typed-route comment below).
    history: Option<crate::history::HistoryHandle>,
    /// Bounded background publisher for durable (v2) ACK envelopes.
    ack_publisher: AckPublisherHandle,
    /// Set only in the direct durable worker's copy, to the machine whose
    /// connection carried the DM being ingested.
    direct_peer: Option<MachineId>,
    /// Per-sender rate limit for unattested revocation warnings.
    unattested_revocation_warn: std::sync::Arc<std::sync::Mutex<UnattestedWarnLog>>,
    /// Per-sender rate limit for unattested overflow warnings.
    unattested_overflow_warn: std::sync::Arc<std::sync::Mutex<UnattestedWarnLog>>,
    /// Test seam: counts KEM decapsulation attempts to verify pre-decrypt drops
    /// perform zero decrypts.
    #[cfg(test)]
    decrypt_attempts: Arc<std::sync::atomic::AtomicU64>,
}

/// Whether `payload` is a valid `GROUP_PREDECESSOR_RELAY_DM_PREFIX` frame:
/// prefix, bounded V2 pubsub envelope with verified signature and sender,
/// and inner JSON `"event": "join_request_created"`. Never calls
/// `wire_compat::note_unknown`.
pub(crate) fn is_valid_predecessor_relay_dm(payload: &[u8]) -> bool {
    let Some(suffix) = payload.strip_prefix(GROUP_PREDECESSOR_RELAY_DM_PREFIX) else {
        return false;
    };
    if suffix.len() > PREDECESSOR_RELAY_MAX_ENVELOPE_BYTES || suffix.first() != Some(&2) {
        return false;
    }
    let Ok(message) = crate::gossip::pubsub::decode_auto(Bytes::copy_from_slice(suffix)) else {
        return false;
    };
    if !message.verified || message.sender.is_none() {
        return false;
    }
    serde_json::from_slice::<serde_json::Value>(&message.payload)
        .ok()
        .is_some_and(|event| {
            event.get("event").and_then(serde_json::Value::as_str) == Some("join_request_created")
        })
}

impl InboxPipeline {
    /// Ingest one direct durable DM through the gates of the gossip inbox.
    async fn ingest_direct_durable(&mut self, job: DirectDurableJob) {
        // The pipeline has no QUIC peer to compare the attested machine with,
        // and it answers some cached requests before it reads the attestation.
        if job.envelope.verify_origin_attestation() != Ok(Some(job.peer)) {
            self.dm.record_incoming_trust_rejected(job.sender);
            tracing::info!(
                target: "dm.trace",
                stage = "inbound_direct_durable_refused",
                sender = %crate::logging::LogAgentId::from(&job.sender),
                reason = "attestation_invalid",
                "direct durable DM dropped without ACK"
            );
            return;
        }
        self.direct_peer = Some(job.peer);
        let message = PubSubMessage {
            topic: String::from("direct-durable-dm"),
            payload: job.wire,
            sender: Some(job.sender),
            sender_public_key: Some(job.sender_public_key),
            verified: true,
            trust_level: None,
            raw_envelope: None,
        };
        self.handle_incoming(message, false, crate::dm::DmAckIngress::DirectTyped)
            .await;
    }

    /// Ingest a Direct/typed payload only when it is an ACK envelope.
    ///
    /// Reuses the gossip ACK path so the waiter still keys on
    /// `acks_request_id`. Returns `true` iff the payload decoded as an ACK
    /// (callers must not fan it out as a user DM).
    async fn ingest_direct_ack_envelope(
        &self,
        sender: AgentId,
        sender_public_key: Vec<u8>,
        payload: Bytes,
    ) -> bool {
        let Ok(envelope) = DmEnvelope::from_wire_bytes_quiet(&payload) else {
            return false;
        };
        if !matches!(envelope.body, DmBody::Ack(_)) {
            return false;
        }
        if envelope.sender_agent_id != *sender.as_bytes() {
            return false;
        }
        let message = PubSubMessage {
            topic: String::from("direct-typed-ack-hedge"),
            payload,
            sender: Some(sender),
            sender_public_key: Some(sender_public_key),
            verified: true,
            trust_level: None,
            raw_envelope: None,
        };
        self.handle_incoming(message, false, crate::dm::DmAckIngress::DirectTyped)
            .await;
        true
    }
}

/// Re-ACK semantics for a logical request that already completed.
///
/// ADR 0030 §2: a request completed under weaker semantics is answered
/// `AckSemanticsUnavailable`, never re-ACKed as durable — otherwise a v2
/// sender racing a v1 delivery of the same request would be handed a durable
/// receipt nobody made.
fn cached_ack_for_protocol(
    cached: &crate::dm::CachedOutcome,
    requested_protocol: u16,
) -> DmAckOutcome {
    if ack_semantics(cached.protocol_version) >= ack_semantics(requested_protocol) {
        cached.outcome.clone()
    } else {
        DmAckOutcome::AckSemanticsUnavailable {
            reason: format!(
                "logical request already completed under v{} semantics",
                cached.protocol_version
            ),
        }
    }
}

/// Whether `handle_incoming`'s fast replay re-ACK must stand aside and let the
/// durable path decide.
///
/// True only for a v2 payload envelope replaying a completion that carries a
/// durable binding — the one case where the correct answer depends on bytes
/// this stage has not decrypted yet. Everything else (v1 replays, ACK
/// envelopes, completions with no binding) keeps the cheap path, so the cost
/// of a signature verification and a decrypt is paid only where it buys the
/// ADR 0030 §1 conflict check.
fn cached_completion_needs_binding_check(
    cached: Option<&crate::dm::CachedOutcome>,
    envelope: &DmEnvelope,
) -> bool {
    matches!(envelope.body, DmBody::Payload(_))
        && envelope.protocol_version >= DM_PROTOCOL_DURABLE_ACK
        && cached.is_some_and(|cached| cached.durable_binding.is_some())
}

/// A commit outcome that proves exactly one durable row exists for this
/// record. `Inserted` is the first commit; `Duplicate` is the idempotent
/// replay of an identical record (ADR 0030 validation: "exactly one durable
/// history row (`Duplicate` re-ACK)"). Anything else means the row we
/// promised is not the row that is there, so the ACK must be withheld.
fn exact_durable_history_outcome(outcome: crate::history::InsertOutcome) -> bool {
    matches!(
        outcome,
        crate::history::InsertOutcome::Inserted | crate::history::InsertOutcome::Duplicate
    )
}

/// Build the ADR-0023 history row for a verified inbound DM.
///
/// `Ok(None)` means the payload classifies `Ephemeral` — protocol plumbing
/// whose durable effect lives in its own store, never in DM history.
///
/// Schema v4 (`ingress_sender_agent`, `logical_request_id`) is populated here:
/// together they key the ADR 0030 §1 durable-history lookup, which is what
/// lets a receiver recognise a logical request it has already committed.
fn inbound_dm_history_record(
    envelope: &DmEnvelope,
    application_payload: &[u8],
    sender_machine_id: MachineId,
    sender_pubkey: &[u8],
    rejected_typed_prefix: bool,
) -> Result<Option<crate::history::HistoryRecord>, String> {
    let class = if rejected_typed_prefix {
        crate::history::classify::classify_ordinary_dm_payload(application_payload)
    } else {
        crate::history::classify::classify_dm_payload(application_payload)
    };
    let crate::history::classify::DmPayloadClass::Durable(content_type) = class else {
        return Ok(None);
    };
    let artifact = envelope.to_wire_bytes().map_err(|e| e.to_string())?;
    let seen_at_ms = i64::try_from(now_unix_ms()).unwrap_or(i64::MAX);
    let outer_sent_at_ms = i64::try_from(envelope.created_at_unix_ms).unwrap_or(i64::MAX);
    let sent_at_ms = crate::dm::effective_dm_history_sent_at_ms(
        application_payload,
        rejected_typed_prefix,
        outer_sent_at_ms,
        seen_at_ms,
    );
    Ok(Some(crate::history::HistoryRecord {
        msg_id: crate::history::HistoryRecord::compute_msg_id(Some(&artifact), application_payload),
        scope: crate::history::Scope::Dm(hex::encode(envelope.sender_agent_id)),
        author_agent: Some(hex::encode(envelope.sender_agent_id)),
        author_machine: Some(hex::encode(sender_machine_id.as_bytes())),
        author_pubkey: Some(sender_pubkey.to_vec()),
        sent_at_ms,
        seen_at_ms,
        direction: crate::history::Direction::Inbound,
        content_type: content_type.to_string(),
        payload: application_payload.to_vec(),
        signed_artifact: Some(artifact),
        signature: Some(envelope.signature.clone()),
        // Mirrors `DM_SIGN_DOMAIN` in `dm.rs`.
        sig_context: Some("x0x-dm-v1".to_string()),
        provenance: crate::history::Provenance::VerifiedEnvelope,
        replace_key: None,
        thread_root: None,
        thread_parent: None,
        ingress_sender_agent: Some(hex::encode(envelope.sender_agent_id)),
        logical_request_id: Some(envelope.request_id),
    }))
}

/// Outcome of the post-decrypt gate for a non-accepted inbound DM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonAcceptedGateOutcome {
    Queued { acked: bool },
    Refused { acked: bool },
    DroppedAtCap,
    WriteFailed,
    EvidenceBusy,
}

/// What the receiver durable path decided for one v2 envelope.
///
/// Returned rather than inferred from side effects so the commit-before-ACK
/// ordering is directly assertable: "no ACK when the commit fails" is the
/// central promise of ADR 0030 §1 and must not be tested by proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DurableAckDecision {
    /// An ACK was emitted with these semantics. `accepted` distinguishes a
    /// delivery receipt from a refusal; a refusal never claims durability.
    Acked {
        protocol_version: u16,
        accepted: bool,
    },
    /// No ACK was emitted — the sender times out. The stage names why.
    Withheld(&'static str),
}

/// Result of the ADR 0030 §1 durable-history lookup for one logical request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DurableLogicalRequestLookup {
    /// No durable row for this `(sender, request_id)` yet.
    Missing,
    /// A durable row exists and binds exactly the bytes now being accepted.
    Exact,
    /// A durable row exists under this logical request but binds different
    /// bytes — the sender reused a request id for different content.
    Conflict,
}

/// Durable-history lookup keyed on the schema v4 columns this path writes.
///
/// Runs on `spawn_blocking`: `Store` is synchronous SQLite and this is called
/// from the inbox task.
async fn durable_history_logical_request(
    history: &crate::history::HistoryHandle,
    sender: AgentId,
    request_id: [u8; 16],
    accepted_payload: Vec<u8>,
) -> crate::error::HistoryResult<DurableLogicalRequestLookup> {
    let store = Arc::clone(history.store());
    let ingress = hex::encode(sender.as_bytes());
    crate::history::run_blocking(move || {
        let rows = store.find_by_logical_request(&ingress, request_id)?;
        if rows.is_empty() {
            return Ok(DurableLogicalRequestLookup::Missing);
        }
        if rows
            .iter()
            .any(|row| row.record.payload != accepted_payload)
        {
            return Ok(DurableLogicalRequestLookup::Conflict);
        }
        Ok(DurableLogicalRequestLookup::Exact)
    })
    .await
    .map_err(|error| {
        crate::error::HistoryError::Database(format!("logical request lookup task failed: {error}"))
    })?
}

impl InboxPipeline {
    /// Hold no contacts lock across the probe. Re-read the contact bit if a
    /// concurrent resolve wins the epoch.
    async fn with_sender_standing<T>(
        &self,
        agent: AgentId,
        body: impl FnOnce(&mut AuthenticatedMachineBindingCache) -> T,
    ) -> T {
        with_contact_standing(
            &self.authenticated_machine_bindings,
            &self.contacts,
            agent,
            body,
        )
        .await
    }

    /// Move the retained binding so a share-grant check sees this origin.
    /// Does not take an attribution slot.
    async fn refresh_admitted_origin(&self, agent: AgentId, machine: MachineId, announced_at: u64) {
        self.with_sender_standing(agent, |cache| {
            cache.refresh_retained_origin(agent, machine, announced_at);
        })
        .await;
    }

    /// Record attribution after decryption succeeded, or after an admitted
    /// ACK matched a waiter. A refused or undecryptable DM does not take a slot.
    /// A retained origin that this call admits does take a slot.
    async fn remember_admitted_origin(&self, agent: AgentId, machine: MachineId) {
        self.with_sender_standing(agent, |cache| {
            cache.remember_accepted_machine(agent, machine);
        })
        .await;
    }

    /// Record a machine whose standing was resolved earlier in this DM.
    /// Does not run the relationship probe again.
    async fn remember_resolved_origin(&self, agent: AgentId, machine: MachineId) {
        self.authenticated_machine_bindings
            .write()
            .await
            .remember_accepted_machine(agent, machine);
    }

    /// Record the retained binding and attribution together. Used for an
    /// admitted ACK, which has no ciphertext of its own.
    async fn attribute_admitted_origin(
        &self,
        agent: AgentId,
        machine: MachineId,
        announced_at: u64,
    ) {
        self.with_sender_standing(agent, |cache| {
            cache.record(agent, machine, announced_at);
        })
        .await;
    }

    /// #1659: how an unattested DM from `agent` is treated.
    ///
    /// Attribution is every machine the authenticated-binding cache has
    /// accepted for the sender (the retained binding and any machine a
    /// later binding replaced), a contact machine, a binding tombstone, or
    /// the machine the envelope claims. Locks are taken one at a time.
    /// Overflow refuses only when this agent already holds a machine
    /// revocation. It does not refuse a sender with none.
    async fn unattested_sender_attribution(
        &self,
        agent: AgentId,
        retained: Option<MachineId>,
        claimed: MachineId,
    ) -> UnattestedAttribution {
        let refresh = {
            let cache = self.authenticated_machine_bindings.read().await;
            cache.stranger_pin_cap_full() && cache.revoked_unpinned_by_agent.contains_key(&agent)
        };
        if refresh {
            let mut cache = self.authenticated_machine_bindings.write().await;
            cache.refresh_unpinned_agent(agent);
        }
        let (
            accepted_machines,
            attribution_overflowed,
            stored_standing,
            dropped_or_unpinned,
            probe,
        ) = {
            let cache = self.authenticated_machine_bindings.read().await;
            (
                cache.machines_accepted_for(&agent),
                cache.attribution_requires_attestation(&agent),
                cache.standing_of(agent),
                cache.stranger_pin_cap_refuses_unattested(agent),
                cache.relationship_probe.clone(),
            )
        };
        let (contact, contact_machines): (bool, Vec<MachineId>) = {
            let store = self.contacts.read().await;
            let contact = contact_is_protected(&store, agent);
            let machines = store
                .machines(&agent)
                .iter()
                .map(|record| record.machine_id)
                .collect();
            (contact, machines)
        };
        let standing =
            standing_from_probe(contact, probe_view(probe.as_ref(), agent), stored_standing);
        let revoked = self.revocation_set.read().await;
        let decision = sender_unattested_attribution(
            &revoked,
            &agent,
            retained,
            claimed,
            &contact_machines,
            &accepted_machines,
            attribution_overflowed,
        );
        if standing == AttributionStanding::Stranger
            && dropped_or_unpinned
            && decision == UnattestedAttribution::Allow
        {
            UnattestedAttribution::DroppedRevokedPair
        } else {
            decision
        }
    }

    async fn handle_incoming(
        &self,
        msg: PubSubMessage,
        ack_legacy_bus: bool,
        ack_ingress: crate::dm::DmAckIngress,
    ) {
        let (pubsub_sender, sender_pubkey) = match (msg.sender, msg.sender_public_key.as_deref()) {
            (Some(s), Some(pk)) if msg.verified => (s, pk.to_vec()),
            _ => {
                // Real unverified-drop site (issue #296): count here before
                // discarding so the server-layer typed-payload handler never
                // sees these messages and does not need its own copy of this
                // check.
                self.dm.record_incoming_signature_failed();
                tracing::debug!(
                    target: "dm.trace",
                    stage = "inbound_unverified_drop",
                    "dropped unverified pubsub message before envelope decode"
                );
                return;
            }
        };

        let wire_len = msg.payload.len();
        if wire_len > MAX_ENVELOPE_BYTES {
            if ack_legacy_bus {
                self.dm.record_dm_bus_wire_observed(
                    crate::direct::DmBusWireKind::Undecodable,
                    u64::try_from(wire_len).unwrap_or(u64::MAX),
                );
            }
            self.dm.record_incoming_decode_failed();
            return;
        }

        let envelope = match DmEnvelope::from_wire_bytes(&msg.payload) {
            Ok(e) => e,
            Err(_) => {
                if ack_legacy_bus {
                    self.dm.record_dm_bus_wire_observed(
                        crate::direct::DmBusWireKind::Undecodable,
                        u64::try_from(wire_len).unwrap_or(u64::MAX),
                    );
                }
                self.dm.record_incoming_decode_failed();
                return;
            }
        };

        if ack_legacy_bus {
            let wire_kind = match &envelope.body {
                DmBody::Payload(_) => crate::direct::DmBusWireKind::Payload,
                DmBody::Ack(_) => crate::direct::DmBusWireKind::Ack,
            };
            self.dm.record_dm_bus_wire_observed(
                wire_kind,
                u64::try_from(wire_len).unwrap_or(u64::MAX),
            );
        }

        // ADR 0030 §2 receiver ceiling: an envelope above what this build
        // understands is dropped WITHOUT an ACK, so the sender times out
        // rather than being handed a receipt for semantics we cannot honour.
        if envelope.protocol_version > DM_PROTOCOL_VERSION {
            tracing::info!(
                target: "dm.trace",
                stage = "inbound_protocol_above_ceiling_dropped",
                sender = %hex::encode(envelope.sender_agent_id),
                protocol_version = envelope.protocol_version,
                ceiling = DM_PROTOCOL_VERSION,
                "DM dropped without ACK: envelope protocol version exceeds local ceiling"
            );
            return;
        }

        let now = now_unix_ms();
        if validate_timestamp_window(
            envelope.created_at_unix_ms,
            envelope.expires_at_unix_ms,
            now,
        )
        .is_err()
        {
            return;
        }

        if envelope.recipient_agent_id != *self.self_agent_id.as_bytes() {
            return;
        }

        tracing::info!(
            target: "dm.trace",
            stage = "inbound_envelope_received",
            request_id = %hex::encode(envelope.request_id),
            sender = %hex::encode(envelope.sender_agent_id),
            bytes = msg.payload.len(),
        );

        let dedupe = envelope.dedupe_key();
        // A v2 envelope replaying a logical request that already completed
        // durably must have its bytes compared against the committed binding
        // before anything is re-ACKed — otherwise a caller that reused a
        // `logical_id` for *different* content is told `Accepted` for bytes
        // nobody stored. That comparison needs the plaintext, which this fast
        // path does not have, so the durable path owns the whole replay
        // decision for these envelopes (it re-ACKs from the same cache entry
        // at step 2 without re-dispatching).
        let needs_durable_binding_check =
            cached_completion_needs_binding_check(self.cache.lookup(&dedupe).as_ref(), &envelope);
        if let Some(cached) = self
            .cache
            .lookup(&dedupe)
            .filter(|_| !needs_durable_binding_check)
        {
            if matches!(envelope.body, DmBody::Payload(_)) {
                // Only record cached-completion duplicates after verifying the
                // outer signature and matching pubsub sender.
                if matches!(cached.outcome, DmAckOutcome::Accepted)
                    && envelope.sender_agent_id == *pubsub_sender.as_bytes()
                    && verify_envelope_signature(&envelope, &sender_pubkey)
                {
                    self.note_legacy_bus_lane_payload(
                        dedupe,
                        ack_legacy_bus,
                        envelope.protocol_version,
                    );
                }
                // ADR 0030 §2: re-ACK under the semantics the completion was
                // actually made with. A v1 completion answers a v2 request
                // with a refusal, never with a durable-looking receipt.
                let outcome = cached_ack_for_protocol(&cached, envelope.protocol_version);
                // Accepted re-ACKs carry the semantics actually honoured;
                // refusals carry the requested version so they reach the
                // sender's exact-protocol waiter instead of timing out.
                let ack_protocol = if matches!(outcome, DmAckOutcome::Accepted) {
                    ack_semantics(cached.protocol_version)
                        .min(ack_semantics(envelope.protocol_version))
                        .max(DM_PROTOCOL_V1)
                } else {
                    envelope.protocol_version
                };
                let suppress_policy_ack =
                    self.silent_reject && matches!(outcome, DmAckOutcome::RejectedByPolicy { .. });
                if !suppress_policy_ack && !cached.ack_unused {
                    let _ = self
                        .publish_ack_for_protocol(
                            AgentId(envelope.sender_agent_id),
                            envelope.request_id,
                            outcome,
                            ack_protocol,
                            ack_legacy_bus,
                        )
                        .await;
                }
            }
            return;
        }

        if !verify_envelope_signature(&envelope, &sender_pubkey) {
            self.dm.record_incoming_signature_failed();
            tracing::info!(
                target: "dm.trace",
                stage = "inbound_signature_failed",
                request_id = %hex::encode(envelope.request_id),
                sender = %hex::encode(envelope.sender_agent_id),
            );
            return;
        }

        tracing::info!(
            target: "dm.trace",
            stage = "inbound_signature_verified",
            request_id = %hex::encode(envelope.request_id),
            sender = %hex::encode(envelope.sender_agent_id),
        );

        if envelope.sender_agent_id != *pubsub_sender.as_bytes() {
            self.dm.record_incoming_signature_failed();
            tracing::debug!(
                target: "dm.trace",
                stage = "inbound_sender_id_mismatch",
                "dropped DM: envelope sender_agent_id does not match gossip-layer sender"
            );
            return;
        }

        // Enforcement point 3 — authenticated-origin revocation gate.
        //
        // Issue #213: prefer the fresh per-DM origin-machine attestation —
        // a machine-key signature covering this envelope, verifiable with
        // ZERO prior cache state. When present and valid, and the later
        // checks admit the DM, it supersedes (and refreshes) the retained
        // binding. When present but invalid the DM is a hard drop (never
        // fall back — a bad attestation is an attack signal, not a legacy
        // peer). Only when the attestation is ABSENT
        // (pre-#213 peer) do we degrade to the #184 retained-binding check,
        // where the envelope machine claim is sender-controlled: prefer the
        // retained machine from an accepted, verified identity announcement;
        // the claim is only a best-effort fallback for agents with no
        // authenticated binding. See docs/design/adr-0021-mechanics.md.
        //
        // #1659 (David, 28 Oct 2026, 02:08 GMT, D283): when this receiver
        // can attribute a revoked machine to the sender, an absent
        // attestation is a refusal. The same rule covers an unattested
        // ACK on this lane. An ACK is delivery evidence. It is not
        // accepted from a device this receiver would refuse a DM from.
        // The trigger is the same for both: only once the agent has a
        // machine revocation. A DM records that machine only after
        // decryption succeeds. An announcement records it when the
        // announcement is accepted. An admitted ACK records it when a
        // waiter matches. A machine past the per-agent cap is not
        // recorded. Revoking that machine does not attribute it, so an
        // unattested DM or ACK that claims a different, clean machine
        // can still be accepted. A revoked stranger pin is never evicted.
        // When the stranger pin cap is full, an unattested DM or ACK is
        // refused only for an agent whose revoked pair was dropped or
        // could not be pinned. A sender this receiver cannot link to a
        // revoked machine keeps ADR 0021 policy. Stranger pairs are an
        // LRU of the pairs that are not pins. A Trusted or Known contact,
        // a group member, and a grant party are not evicted by that insert.
        let sender_agent_id = AgentId(envelope.sender_agent_id);
        let claimed_machine_id = MachineId(envelope.sender_machine_id);
        let mut fresh_attestation = false;
        //
        // #927: `origin_authenticated` records whether the resolved machine
        // came from an attestation or an authenticated binding. A bare
        // sender claim is still delivered (annotated unverified) but may
        // never mark connected or rebind DirectMessaging routing.
        let (sender_machine_id, origin_authenticated) = match envelope.verify_origin_attestation() {
            Ok(Some(attested_machine)) => {
                tracing::info!(
                    target: "dm.trace",
                    stage = "inbound_origin_attested",
                    sender = %hex::encode(envelope.sender_agent_id),
                    machine = %hex::encode(attested_machine.as_bytes()),
                    "DM origin machine authenticated by fresh machine-key attestation"
                );
                // The retained binding and the attribution set are updated
                // only after revocation, pairing, and trust checks admit
                // this DM. A refused attestation does not take a slot.
                fresh_attestation = true;
                (attested_machine, true)
            }
            Err(rejection) => {
                self.dm.record_incoming_trust_rejected(sender_agent_id);
                tracing::warn!(
                    target: "dm.trace",
                    stage = "inbound_origin_attestation_invalid",
                    sender = %hex::encode(envelope.sender_agent_id),
                    claimed_machine = %hex::encode(claimed_machine_id.as_bytes()),
                    rejection = %rejection,
                    "DM dropped: origin-machine attestation invalid"
                );
                return;
            }
            Ok(None) => {
                let authenticated_machine_id = self
                    .authenticated_machine_bindings
                    .write()
                    .await
                    .resolve(&sender_agent_id);
                // A claim that disagrees with the retained binding is already
                // a drop below. The refusal applies when this path would
                // otherwise accept the DM (credit the binding, or take the
                // claim fallback).
                let accepts_unattested = !matches!(
                    authenticated_machine_id,
                    Some(authenticated) if authenticated != claimed_machine_id
                );
                if accepts_unattested {
                    match self
                        .unattested_sender_attribution(
                            sender_agent_id,
                            authenticated_machine_id,
                            claimed_machine_id,
                        )
                        .await
                    {
                        UnattestedAttribution::Allow => {}
                        UnattestedAttribution::Revoked => {
                            self.dm.record_incoming_dropped_revoked();
                            warn_unattested_drop(
                                &self.unattested_revocation_warn,
                                "inbound_unattested_after_machine_revocation",
                                &envelope.sender_agent_id,
                                claimed_machine_id.as_bytes(),
                                "DM dropped: unattested after a machine revocation for this agent",
                            );
                            return;
                        }
                        UnattestedAttribution::Overflow => {
                            self.dm.record_incoming_dropped_revoked();
                            self.dm.record_incoming_dropped_attribution_overflow();
                            warn_unattested_drop(
                                &self.unattested_overflow_warn,
                                "inbound_unattested_attribution_overflow",
                                &envelope.sender_agent_id,
                                claimed_machine_id.as_bytes(),
                                "DM dropped: unattested sender has an attributed machine revocation and an overflowed attribution set",
                            );
                            return;
                        }
                        UnattestedAttribution::DroppedRevokedPair => {
                            self.dm.record_incoming_dropped_revoked();
                            self.dm.record_incoming_dropped_attribution_overflow();
                            warn_unattested_drop(
                                &self.unattested_overflow_warn,
                                "inbound_unattested_dropped_revoked_pair",
                                &envelope.sender_agent_id,
                                claimed_machine_id.as_bytes(),
                                "DM dropped: stranger pin cap is full and this sender's revoked pair was dropped or could not be pinned",
                            );
                            return;
                        }
                    }
                }
                match authenticated_machine_id {
                    Some(authenticated) if authenticated != claimed_machine_id => {
                        self.dm.record_incoming_trust_rejected(sender_agent_id);
                        tracing::warn!(
                            target: "dm.trace",
                            stage = "inbound_origin_machine_mismatch",
                            sender = %hex::encode(envelope.sender_agent_id),
                            claimed_machine = %hex::encode(claimed_machine_id.as_bytes()),
                            authenticated_machine = %hex::encode(authenticated.as_bytes()),
                            "DM dropped: envelope machine does not match authenticated origin"
                        );
                        return;
                    }
                    Some(authenticated) => (authenticated, true),
                    None => {
                        tracing::info!(
                            target: "dm.trace",
                            stage = "inbound_origin_machine_claim_fallback",
                            sender = %hex::encode(envelope.sender_agent_id),
                            claimed_machine = %hex::encode(claimed_machine_id.as_bytes()),
                            "DM origin has no attestation and no authenticated binding; checking sender claim only"
                        );
                        (claimed_machine_id, false)
                    }
                }
            }
        };

        {
            let revoked = self.revocation_set.read().await;
            if revoked.revocation_resync_required() {
                // Drop the frame. Do not queue it for delivery after resync.
                tracing::info!(
                    target: "dm.trace",
                    stage = "inbound_revocation_resync_withheld",
                    sender = %hex::encode(envelope.sender_agent_id),
                    "DM dropped during revocation resync"
                );
                return;
            }
            if drop_if_sender_revoked(&self.dm, &revoked, &sender_agent_id, &sender_machine_id) {
                tracing::info!(
                    target: "dm.trace",
                    stage = "inbound_revoked_sender_dropped",
                    sender = %hex::encode(envelope.sender_agent_id),
                    machine = %hex::encode(sender_machine_id.as_bytes()),
                    "DM dropped: sender is revoked"
                );
                return;
            }
        }

        // ADR-0043 §9: B and P on (sender, attested machine) — a moved
        // agent's late DM from the retired source pairing dies here even
        // with a fresh, valid attestation.
        {
            let revoked = self.revocation_set.read().await;
            let placements = self.move_state.read().await;
            if let Some(denial) = crate::key_move::enforce_pairing(
                &revoked,
                placements.placement_view(),
                &sender_agent_id,
                &sender_machine_id,
            ) {
                tracing::info!(
                    target: "dm.trace",
                    stage = "inbound_pairing_denied",
                    sender = %hex::encode(envelope.sender_agent_id),
                    machine = %hex::encode(sender_machine_id.as_bytes()),
                    reason = ?denial,
                    "DM dropped: ADR-0043 B/P pairing gate"
                );
                return;
            }
        }

        let admitted_at = envelope.created_at_unix_ms / 1000;
        match &envelope.body {
            DmBody::Ack(ack) => {
                let ack = ack.clone();
                // The ACK's own `protocol_version` names the receipt semantics
                // the recipient is claiming; the waiter accepts it only if
                // that matches what the send negotiated (ADR 0030 §2).
                // #461: stamp the ingress of the transport that actually
                // carried this authenticated ACK (first-valid winner only).
                let resolved = self.inflight.resolve_for_ingress(
                    &ack.acks_request_id,
                    envelope.protocol_version,
                    sender_agent_id,
                    sender_machine_id,
                    ack.outcome,
                    ack_ingress,
                );
                // An unsolicited ACK, or one the trust check rejects, does
                // not take an attribution slot. There is no ciphertext to
                // wait for: a matching admitted ACK records immediately.
                let trust_admits = {
                    let store = self.contacts.read().await;
                    !matches!(
                        TrustEvaluator::new(&store).evaluate(&TrustContext {
                            agent_id: &sender_agent_id,
                            machine_id: &sender_machine_id,
                        }),
                        TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch
                    )
                };
                if resolved && trust_admits {
                    if fresh_attestation {
                        self.attribute_admitted_origin(
                            sender_agent_id,
                            sender_machine_id,
                            admitted_at,
                        )
                        .await;
                    } else if origin_authenticated {
                        self.remember_admitted_origin(sender_agent_id, sender_machine_id)
                            .await;
                    }
                }
                if ack_legacy_bus {
                    self.dm.record_dm_bus_local_received(
                        crate::direct::DmBusPayloadKind::Ack,
                        u64::try_from(wire_len).unwrap_or(u64::MAX),
                    );
                }
                tracing::debug!(
                    acked = %hex::encode(ack.acks_request_id),
                    protocol_version = envelope.protocol_version,
                    resolved,
                    "DM ACK received"
                );
            }
            DmBody::Payload(_) => {
                let origin = if fresh_attestation {
                    PayloadOrigin::FreshAttestation
                } else if origin_authenticated {
                    PayloadOrigin::Retained
                } else {
                    PayloadOrigin::Claim
                };
                self.handle_payload_with_wire_len(
                    envelope,
                    sender_machine_id,
                    origin,
                    sender_pubkey,
                    ack_legacy_bus,
                    wire_len,
                )
                .await;
            }
        }
    }

    #[cfg(test)]
    async fn handle_payload(
        &self,
        envelope: DmEnvelope,
        _payload: crate::dm::DmPayload,
        sender_machine_id: MachineId,
        origin: PayloadOrigin,
        sender_pubkey: Vec<u8>,
        ack_legacy_bus: bool,
    ) {
        self.handle_payload_with_wire_len(
            envelope,
            sender_machine_id,
            origin,
            sender_pubkey,
            ack_legacy_bus,
            0,
        )
        .await;
    }

    fn is_internal_plumbing(&self, payload: &[u8]) -> bool {
        is_internal_plumbing_payload(payload)
            || self
                .plumbing_validator
                .as_ref()
                .is_some_and(|validator| validator(payload))
    }

    /// Exempt Trusted/pinned contacts, Known contacts, agents with a local
    /// DM-allow record, cached same-owner peers, and active protected group
    /// co-members / issued-grant parties from the stranger pre-decrypt rate
    /// limit. Grant holders without a contact or
    /// cached relationship still spend a stranger token pre-decrypt and resolve
    /// to `Accept` post-decrypt so pre-decrypt never blocks on an async grant scan.
    async fn is_pre_decrypt_rate_limit_exempt(
        &self,
        base_decision: TrustDecision,
        sender_agent_id: &AgentId,
        sender_machine_id: &MachineId,
    ) -> bool {
        if matches!(
            base_decision,
            TrustDecision::Accept | TrustDecision::AcceptWithFlag
        ) {
            return true;
        }
        if self
            .contacts
            .read()
            .await
            .dm_allow(sender_agent_id)
            .is_some()
            || is_relationship_peer_in(&self.authenticated_machine_bindings, *sender_agent_id).await
        {
            return true;
        }
        if let (Some(owner_trust), Some(discovery_cache)) =
            (&self.owner_trust, &self.discovery_cache)
        {
            return owner_trust
                .is_cached_same_owner_dm(
                    discovery_cache,
                    &self.revocation_set,
                    sender_agent_id,
                    sender_machine_id,
                )
                .await;
        }
        false
    }

    /// Post-decrypt allowlist evaluation: same-owner, `Trusted` / pinned-match,
    /// current issued `Dm` `ShareGrant`, synced per-human trust, or a local
    /// DM-allow record. When the result is `evidence_busy`, its decision is
    /// the fresh non-`Accept` contact-store base decision (never a stale
    /// Phase-A `Accept`).
    async fn evaluate_post_decrypt_trust(
        &self,
        sender_agent_id: &AgentId,
        sender_machine_id: &MachineId,
        origin_authenticated: bool,
    ) -> DmAdmission {
        let base = {
            let store = self.contacts.read().await;
            TrustEvaluator::new(&store).evaluate(&TrustContext {
                agent_id: sender_agent_id,
                machine_id: sender_machine_id,
            })
        };
        if matches!(
            base,
            TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch
        ) {
            return DmAdmission::not_accepted(base);
        }
        let user_trust_allowed = if let (Some(owner_trust), Some(discovery_cache)) =
            (&self.owner_trust, &self.discovery_cache)
        {
            let per_agent = match base {
                TrustDecision::Accept => crate::user_trust::PerAgentTrust::Allowed,
                TrustDecision::RejectBlocked => crate::user_trust::PerAgentTrust::Blocked,
                _ => crate::user_trust::PerAgentTrust::Unknown,
            };
            match owner_trust
                .evaluate_user_trust_dm(
                    discovery_cache,
                    &self.revocation_set,
                    sender_agent_id,
                    sender_machine_id,
                    per_agent,
                    origin_authenticated,
                )
                .await
            {
                crate::owner_trust::NonblockingEval::Done(
                    crate::user_trust::UserTrustDecision::Reject,
                ) => {
                    return DmAdmission::not_accepted(TrustDecision::RejectBlocked);
                }
                crate::owner_trust::NonblockingEval::Done(
                    crate::user_trust::UserTrustDecision::Accept,
                ) => true,
                crate::owner_trust::NonblockingEval::Done(
                    crate::user_trust::UserTrustDecision::FallThrough,
                ) => false,
                crate::owner_trust::NonblockingEval::Busy => {
                    let non_accept = if base == TrustDecision::Accept {
                        TrustDecision::Unknown
                    } else {
                        base
                    };
                    return DmAdmission::busy(non_accept);
                }
            }
        } else {
            false
        };
        if base == TrustDecision::Accept {
            return DmAdmission::accepted(DmAcceptReason::Trusted);
        }
        let decision = if let (Some(owner_trust), Some(discovery_cache)) =
            (&self.owner_trust, &self.discovery_cache)
        {
            match owner_trust
                .evaluate_pair_with_origin_eval(
                    &self.contacts,
                    discovery_cache,
                    &self.revocation_set,
                    sender_agent_id,
                    sender_machine_id,
                    origin_authenticated,
                )
                .await
            {
                crate::owner_trust::NonblockingEval::Done(pair) => {
                    if pair.owner_trusted && pair.decision == TrustDecision::Accept {
                        return DmAdmission::accepted(DmAcceptReason::SameOwner);
                    }
                    pair.decision
                }
                crate::owner_trust::NonblockingEval::Busy => {
                    return DmAdmission::busy(base);
                }
            }
        } else {
            base
        };
        match decision {
            TrustDecision::Accept => return DmAdmission::accepted(DmAcceptReason::Trusted),
            TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch => {
                return DmAdmission::not_accepted(decision);
            }
            TrustDecision::Unknown | TrustDecision::AcceptWithFlag => {}
        }
        if let (Some(owner_trust), Some(discovery_cache)) =
            (&self.owner_trust, &self.discovery_cache)
        {
            match owner_trust
                .is_same_owner_certified_dm_eval(
                    discovery_cache,
                    &self.revocation_set,
                    sender_agent_id,
                    sender_machine_id,
                    origin_authenticated,
                )
                .await
            {
                crate::owner_trust::NonblockingEval::Done(true) => {
                    let fresh = {
                        let store = self.contacts.read().await;
                        TrustEvaluator::new(&store).evaluate(&TrustContext {
                            agent_id: sender_agent_id,
                            machine_id: sender_machine_id,
                        })
                    };
                    if matches!(
                        fresh,
                        TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch
                    ) {
                        return DmAdmission::not_accepted(fresh);
                    }
                    return DmAdmission::accepted(DmAcceptReason::SameOwner);
                }
                crate::owner_trust::NonblockingEval::Done(false) => {}
                crate::owner_trust::NonblockingEval::Busy => {
                    return DmAdmission::busy(base);
                }
            }
        }
        if let Some(gate) = &self.share_grant_gate {
            if gate
                .dm_allowed(
                    &self.contacts,
                    &self.revocation_set,
                    sender_agent_id,
                    sender_machine_id,
                )
                .await
            {
                return DmAdmission::accepted(DmAcceptReason::ShareGrant);
            }
        }
        if user_trust_allowed {
            let fresh = {
                let store = self.contacts.read().await;
                TrustEvaluator::new(&store).evaluate(&TrustContext {
                    agent_id: sender_agent_id,
                    machine_id: sender_machine_id,
                })
            };
            if matches!(
                fresh,
                TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch
            ) {
                return DmAdmission::not_accepted(fresh);
            }
            {
                let revoked = self.revocation_set.read().await;
                if revoked.revocation_resync_required()
                    || revoked.is_agent_revoked(sender_agent_id)
                    || revoked.is_machine_revoked(sender_machine_id)
                    || revoked.is_binding_revoked(sender_agent_id, sender_machine_id)
                {
                    return DmAdmission::not_accepted(decision);
                }
            }
            return DmAdmission::allowed_human(decision);
        }
        if let (Some(owner_trust), Some(discovery_cache)) =
            (&self.owner_trust, &self.discovery_cache)
        {
            match owner_trust
                .local_dm_allow_eval(
                    &self.contacts,
                    discovery_cache,
                    &self.revocation_set,
                    sender_agent_id,
                    sender_machine_id,
                    origin_authenticated,
                )
                .await
            {
                crate::owner_trust::NonblockingEval::Done(true) => {
                    return DmAdmission::local_dm_allow(decision);
                }
                crate::owner_trust::NonblockingEval::Done(false) => {}
                crate::owner_trust::NonblockingEval::Busy => return DmAdmission::busy(decision),
            }
        }
        DmAdmission::not_accepted(decision)
    }

    async fn try_verified_sender_owner(
        &self,
        sender_agent_id: &AgentId,
        sender_machine_id: &MachineId,
    ) -> crate::owner_trust::NonblockingEval<Option<crate::identity::UserId>> {
        let (Some(owner_trust), Some(discovery_cache)) =
            (self.owner_trust.as_ref(), self.discovery_cache.as_ref())
        else {
            return crate::owner_trust::NonblockingEval::Done(None);
        };
        owner_trust
            .try_verified_sender_owner(
                discovery_cache,
                &self.revocation_set,
                sender_agent_id,
                sender_machine_id,
            )
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn gate_non_accepted_dm(
        &self,
        envelope: &DmEnvelope,
        application_payload: &[u8],
        sender_machine_id: MachineId,
        origin_authenticated: bool,
        sender_pubkey: &[u8],
        rejected_typed_prefix: bool,
        ack_legacy_bus: bool,
    ) -> NonAcceptedGateOutcome {
        let sender_agent_id = AgentId(envelope.sender_agent_id);
        let dedupe = envelope.dedupe_key();
        let protocol_version = envelope.protocol_version;

        let verified_owner = match self
            .try_verified_sender_owner(&sender_agent_id, &sender_machine_id)
            .await
        {
            crate::owner_trust::NonblockingEval::Done(owner) => owner,
            crate::owner_trust::NonblockingEval::Busy => {
                return NonAcceptedGateOutcome::EvidenceBusy;
            }
        };

        if let (Some(sender_user_id), Some(requests)) = (verified_owner, self.dm_requests.as_ref())
        {
            // Keep wire refusal reasons restricted to the two signed strings;
            // payloads above the queue bound fall through to refuse.
            if application_payload.len() <= crate::dm_requests::MAX_GOSSIP_REQUEST_PAYLOAD_BYTES {
                let content_type = match if rejected_typed_prefix {
                    crate::history::classify::classify_ordinary_dm_payload(application_payload)
                } else {
                    crate::history::classify::classify_dm_payload(application_payload)
                } {
                    crate::history::classify::DmPayloadClass::Durable(ct) => ct.to_string(),
                    crate::history::classify::DmPayloadClass::Ephemeral => {
                        "application/octet-stream".to_string()
                    }
                };
                let now_ms = now_unix_ms();
                let new_req = crate::dm_requests::NewDmRequest {
                    request_id: envelope.request_id,
                    sender_agent_id: hex::encode(sender_agent_id.as_bytes()),
                    sender_machine_id: hex::encode(sender_machine_id.as_bytes()),
                    sender_user_id: hex::encode(sender_user_id.as_bytes()),
                    origin_authenticated,
                    sender_pubkey: sender_pubkey.to_vec(),
                    payload: application_payload.to_vec(),
                    content_type,
                    received_at_ms: now_ms,
                    protocol_version,
                };
                match requests.enqueue_async(new_req, now_ms).await {
                    Ok(
                        crate::dm_requests::EnqueueOutcome::Inserted(_)
                        | crate::dm_requests::EnqueueOutcome::Duplicate(_),
                    ) => {
                        self.dm.record_incoming_queued_request();
                        let outcome = DmAckOutcome::RejectedByPolicy {
                            reason: DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
                        };
                        // Insert dedupe entry and emit ACK only after `dm_requests.db`
                        // committed so a crash or write failure never leaves an ACKed
                        // request absent from disk.
                        self.cache
                            .insert_for_protocol(dedupe, outcome.clone(), protocol_version);
                        if !self.silent_reject {
                            // ADR 0030 §2: refusal ACKs keep the requested protocol
                            // version so the sender's exact-protocol waiter receives them.
                            let _ = self
                                .publish_ack_for_protocol(
                                    sender_agent_id,
                                    envelope.request_id,
                                    outcome,
                                    protocol_version,
                                    ack_legacy_bus,
                                )
                                .await;
                        }
                        return NonAcceptedGateOutcome::Queued {
                            acked: !self.silent_reject,
                        };
                    }
                    Ok(crate::dm_requests::EnqueueOutcome::DroppedAtCap) => {
                        self.dm.record_incoming_queue_dropped_cap();
                        tracing::debug!(
                            target: "dm.trace",
                            stage = "inbound_request_dropped_at_cap",
                            request_id = %hex::encode(envelope.request_id),
                            sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                            "dm_requests queue at per-owner or global cap; dropped silently"
                        );
                        return NonAcceptedGateOutcome::DroppedAtCap;
                    }
                    Ok(crate::dm_requests::EnqueueOutcome::PayloadTooLarge) => {}
                    Err(err) => {
                        tracing::warn!(
                            target: "dm.trace",
                            stage = "inbound_request_write_failed",
                            request_id = %hex::encode(envelope.request_id),
                            sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                            error = %err,
                            "dm_requests.db write failed; withholding ACK without dedupe insert"
                        );
                        return NonAcceptedGateOutcome::WriteFailed;
                    }
                }
            }
        }

        self.dm.record_incoming_trust_rejected(sender_agent_id);
        let outcome = DmAckOutcome::RejectedByPolicy {
            reason: DM_ACK_REASON_REJECT_UNVERIFIED_SENDER.to_string(),
        };
        self.cache
            .insert_for_protocol(dedupe, outcome.clone(), protocol_version);
        if !self.silent_reject {
            let _ = self
                .publish_ack_for_protocol(
                    sender_agent_id,
                    envelope.request_id,
                    outcome,
                    protocol_version,
                    ack_legacy_bus,
                )
                .await;
        }
        NonAcceptedGateOutcome::Refused {
            acked: !self.silent_reject,
        }
    }

    /// #2467 (measure only): note a verified, post-gate payload copy on this lane.
    fn note_legacy_bus_lane_payload(
        &self,
        key: crate::dm::DedupeKey,
        ack_legacy_bus: bool,
        protocol_version: u16,
    ) {
        self.dm.observe_legacy_bus_lane_payload(
            key,
            if ack_legacy_bus {
                crate::dm_legacy_bus_delivery::DmArrivalLane::Bus
            } else {
                crate::dm_legacy_bus_delivery::DmArrivalLane::Inbox
            },
            protocol_version,
        );
    }

    /// #2467 (measure only): note that the copy on this lane completed the DM.
    fn note_legacy_bus_lane_completion(&self, key: crate::dm::DedupeKey, ack_legacy_bus: bool) {
        self.dm.record_legacy_bus_lane_completion(
            key,
            if ack_legacy_bus {
                crate::dm_legacy_bus_delivery::DmArrivalLane::Bus
            } else {
                crate::dm_legacy_bus_delivery::DmArrivalLane::Inbox
            },
        );
    }

    /// Whether the refusal ACK for a blocked sender would answer a contact
    /// request or an accept, and so tell the sender that it is blocked.
    ///
    /// Only the plaintext shows which kind of DM this is. A sender over the
    /// stranger limit, or an envelope that does not decrypt, therefore counts as
    /// one. Without a connect route there is no advert that invites a knock, and
    /// the refusal stays free of decapsulation.
    fn refusal_would_answer_a_knock(&self, envelope: &DmEnvelope) -> bool {
        if !self
            .typed_payload_routes
            .iter()
            .any(|route| crate::connect_requests::is_connect_dm_payload(&route.prefix))
        {
            return false;
        }
        if !self
            .stranger_rate_limiter
            .check_and_consume(AgentId(envelope.sender_agent_id))
        {
            return true;
        }
        #[cfg(test)]
        self.decrypt_attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        decrypt_envelope_payload(&self.kem_keypair, envelope).map_or(true, |plaintext| {
            crate::connect_requests::is_connect_dm_payload(&plaintext.payload)
        })
    }

    /// Hands a contact request to its route, or drops it. The sender is told
    /// nothing in either case.
    fn take_knock(&self, knock: DmTypedPayload) {
        let sender = knock.sender;
        let (route, _) = Self::matching_typed_route(&self.typed_payload_routes, &knock.payload);
        if route.is_some_and(|route| route.sender.try_send(knock).is_ok()) {
            return;
        }
        self.dm.record_incoming_typed_route_dropped();
        tracing::debug!(
            target: "dm.trace",
            stage = "inbound_knock_dropped",
            sender = %crate::logging::LogAgentId::from(&sender),
            "contact request dropped: its route is absent or full"
        );
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_payload_with_wire_len(
        &self,
        envelope: DmEnvelope,
        sender_machine_id: MachineId,
        origin: PayloadOrigin,
        sender_pubkey: Vec<u8>,
        ack_legacy_bus: bool,
        wire_len: usize,
    ) {
        let origin_authenticated = origin.authenticated();
        let sender_agent_id = AgentId(envelope.sender_agent_id);
        let admitted_at = envelope.created_at_unix_ms / 1000;

        // Explicit denials (Blocked / pinned-machine mismatch) win before the
        // retained binding moves. KEM decapsulation runs for them only in
        // `refusal_would_answer_a_knock`.
        let base_decision = {
            let store = self.contacts.read().await;
            TrustEvaluator::new(&store).evaluate(&TrustContext {
                agent_id: &sender_agent_id,
                machine_id: &sender_machine_id,
            })
        };
        if matches!(
            base_decision,
            TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch
        ) {
            self.dm.record_incoming_trust_rejected(sender_agent_id);
            if !self.silent_reject && self.refusal_would_answer_a_knock(&envelope) {
                return;
            }
            let outcome = DmAckOutcome::RejectedByPolicy {
                reason: base_decision.to_string(),
            };
            self.cache.insert_for_protocol(
                envelope.dedupe_key(),
                outcome.clone(),
                envelope.protocol_version,
            );
            if !self.silent_reject {
                // ADR 0030 §2: refusal ACKs keep the requested protocol version
                // so the sender's exact-protocol waiter receives them.
                let _ = self
                    .publish_ack_for_protocol(
                        sender_agent_id,
                        envelope.request_id,
                        outcome,
                        envelope.protocol_version,
                        ack_legacy_bus,
                    )
                    .await;
            }
            return;
        }

        // Bound KEM decapsulation CPU from untrusted strangers.
        let rate_exempt = self
            .is_pre_decrypt_rate_limit_exempt(base_decision, &sender_agent_id, &sender_machine_id)
            .await;
        if !rate_exempt
            && !self
                .stranger_rate_limiter
                .check_and_consume(sender_agent_id)
        {
            self.dm.record_incoming_stranger_rate_limited();
            tracing::debug!(
                target: "dm.trace",
                stage = "inbound_stranger_rate_limited",
                request_id = %hex::encode(envelope.request_id),
                sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                "stranger DM silently dropped pre-decrypt by rate limiter"
            );
            return;
        }

        // Envelope signature, origin attestation, revocation, pairing, explicit
        // denials, and rate limit have all passed; update the retained binding
        // without taking an attribution slot so a later grant check or retained
        // origin check sees the move even if decrypt fails.
        if matches!(origin, PayloadOrigin::FreshAttestation) {
            self.refresh_admitted_origin(sender_agent_id, sender_machine_id, admitted_at)
                .await;
        }

        #[cfg(test)]
        self.decrypt_attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let plaintext = match decrypt_envelope_payload(&self.kem_keypair, &envelope) {
            Ok(p) => p,
            Err(_) => {
                self.dm.record_incoming_decode_failed();
                return;
            }
        };
        if plaintext.request_id != envelope.request_id {
            self.dm.record_incoming_decode_failed();
            return;
        }
        // #2879: typing indicators are valid only on a live direct connection.
        // Dropped before the reverse-ACK warm-up, so nothing is acknowledged.
        if crate::typing::is_typing_payload(&plaintext.payload) {
            return;
        }
        if ack_legacy_bus {
            let kind = crate::direct::classify_dm_bus_payload_kind(&plaintext.payload);
            self.dm
                .record_dm_bus_local_received(kind, u64::try_from(wire_len).unwrap_or(u64::MAX));
        }
        // Ahead of the trust decision, the dedupe claim and the reverse-ACK
        // warm-up, so nothing a sender can observe depends on what becomes of
        // the knock.
        if plaintext
            .payload
            .starts_with(crate::connect_requests::CONNECT_REQUEST_DM_PREFIX)
        {
            self.take_knock(DmTypedPayload {
                sender: sender_agent_id,
                machine_id: sender_machine_id,
                payload: plaintext.payload,
                verified: origin_authenticated,
                trust_decision: Some(base_decision),
                received_at_unix_ms: now_unix_ms(),
                request_id: envelope.request_id,
                completion: None,
            });
            return;
        }
        if matches!(origin, PayloadOrigin::FreshAttestation) {
            self.remember_resolved_origin(sender_agent_id, sender_machine_id)
                .await;
        } else if matches!(origin, PayloadOrigin::Retained) {
            self.remember_admitted_origin(sender_agent_id, sender_machine_id)
                .await;
        }

        let admission = self
            .evaluate_post_decrypt_trust(&sender_agent_id, &sender_machine_id, origin_authenticated)
            .await;
        let DmAdmission {
            decision,
            evidence_busy,
            ..
        } = admission;
        if !evidence_busy
            && matches!(
                decision,
                TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch
            )
        {
            self.dm.record_incoming_trust_rejected(sender_agent_id);
            if crate::connect_requests::is_connect_dm_payload(&plaintext.payload) {
                return;
            }
            let outcome = DmAckOutcome::RejectedByPolicy {
                reason: decision.to_string(),
            };
            self.cache.insert_for_protocol(
                envelope.dedupe_key(),
                outcome.clone(),
                envelope.protocol_version,
            );
            if !self.silent_reject {
                let _ = self
                    .publish_ack_for_protocol(
                        sender_agent_id,
                        envelope.request_id,
                        outcome,
                        envelope.protocol_version,
                        ack_legacy_bus,
                    )
                    .await;
            }
            return;
        }

        tracing::info!(
            target: "dm.trace",
            stage = "inbound_trust_evaluated",
            request_id = %hex::encode(envelope.request_id),
            sender = %hex::encode(sender_agent_id.as_bytes()),
            decision = %decision,
        );

        // ADR 0030 §1/§2: a v2 envelope is answered by the durable path or not
        // at all. There is no silent v1 downgrade of a v2 request — if durable
        // history is unavailable the ACK is withheld and the sender times out,
        // which can only happen against a peer that believed a false v2
        // capability advert (this daemon advertises v2 iff history is on).
        if envelope.protocol_version >= DM_PROTOCOL_DURABLE_ACK {
            // #380 leaf-reverse-ACK fix (a): a signature-verified durable
            // envelope just arrived — this is the authoritative moment the
            // receiver owes a reverse route. On a Leaf receiver, the
            // sender's inbox topic is not in the subscribed set (C2/C4
            // pre-warm only fires on connect events with a resolvable
            // agent_id and a trusted contact — neither is guaranteed on a
            // fresh daemon or a first-ever message). Without a subscription
            // the targeted-inbox ACK publish finds zero peers and fails;
            // the compat bus has the same zero-peer problem in Leaf mode.
            // Subscribe the SENDER's inbox topic right now so the ACK that
            // follows has a gossip route. No trust gate and no
            // commit-success gate: the sender just delivered a
            // signature-verified envelope addressed to us — we owe them the
            // receipt, and the route must exist even if the commit below
            // withholds (the sender will retry). A DM from a direct stream is
            // answered there; the ACK publisher warms these topics if it must
            // fall back.
            if self.direct_peer.is_none() {
                let sender_agent = AgentId(envelope.sender_agent_id);
                // #1455: pin the sender's machine as the owner of THEIR
                // inbox topic BEFORE the warm pass below, so this receiver's
                // bounded EAGER set for the ACK publish carries the frame to
                // the sender itself instead of a bystander that refuses
                // unsubscribed pass-through (the send path records the same
                // ownership from the resolved recipient machine).
                // Origin-gated like the connected-map registration below
                // (#927): an unattested machine claim must not steer eager
                // selection.
                if origin_authenticated {
                    self.pubsub.note_dm_inbox_owner(
                        crate::dm::dm_inbox_topic(&sender_agent),
                        sender_machine_id,
                    );
                }
                crate::dm_inbox::warm_reverse_ack_topics(
                    self.pubsub.as_ref(),
                    &self.self_agent_id,
                    &sender_agent,
                )
                .await;
            }

            // #380 leaf-reverse-ACK fix (b): register the sender's
            // agent→machine mapping from the verified envelope itself. The
            // C5 Direct hedge's `get_machine_id` lookup was SkippedNoDirect
            // whenever the connected_agents map lacked the entry — which
            // happens on inbound connections where the PeerConnected
            // handler could not resolve the agent_id from the machine_id
            // (fresh cache, no DM history yet). The envelope carries both
            // identities and just passed signature verification. #927: the
            // agent signature does NOT cover the machine claim, so only an
            // attested origin or an authenticated binding may register it;
            // an unattested claim would let an agent rebind its own routing
            // entry (which `connect_to_agent` copies into discovery) to any
            // machine it names.
            mark_gossip_dm_sender_connected(
                &self.dm,
                sender_agent_id,
                sender_machine_id,
                origin_authenticated,
            )
            .await;

            let durable_dedupe = envelope.dedupe_key();
            let durable_protocol_version = envelope.protocol_version;
            let durable_decision = self
                .handle_payload_durable_with_busy(
                    envelope,
                    plaintext.payload,
                    admission,
                    sender_machine_id,
                    origin_authenticated,
                    sender_pubkey,
                    ack_legacy_bus,
                )
                .await;
            // #2467 (measure only): an accepted durable receipt means this
            // lane's copy completed (or durably re-acknowledged) the DM.
            // Only the first completion per logical DM is counted.
            if matches!(
                durable_decision,
                DurableAckDecision::Acked { accepted: true, .. }
            ) {
                self.note_legacy_bus_lane_payload(
                    durable_dedupe,
                    ack_legacy_bus,
                    durable_protocol_version,
                );
                self.note_legacy_bus_lane_completion(durable_dedupe, ack_legacy_bus);
            }
            return;
        }

        let (typed_route, typed_route_outcome) =
            Self::matching_typed_route(&self.typed_payload_routes, &plaintext.payload);
        // ADR 0080 §4: the prefixes of `is_never_generic` — and ONLY those —
        // are owned unconditionally on every DM ingress path. With
        // no route claiming it (the startup window, or a library embedder
        // that never wires the route) the payload reaches neither DM
        // history nor the generic subscribers, on the gossip path exactly
        // as on the raw path. Dropped BEFORE the dedupe claim and with the
        // ACK withheld, so a sender retry still lands once the route
        // exists. Every other prefix, and any frame a registered route's
        // validator refused, keeps the documented generic path (a
        // validator returning false leaves the bytes on the generic DM
        // path; the refusal is marked in the history row).
        if typed_route.is_none() && is_never_generic(&plaintext.payload) {
            tracing::debug!(
                target: "dm.trace",
                stage = "inbound_push_prefix_unrouted",
                reason = "not_ready",
                request_id = %hex::encode(envelope.request_id),
                sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                "gossip DM carries a grant-revocation push, connect, or certificate-disclosure frame no route claims; dropped"
            );
            return;
        }
        // Reserve bounded typed-route capacity before claiming dedupe. A full
        // predecessor channel cannot justify an Accepted ACK: the sender's
        // obligation must remain pending so it can retry. The permit makes
        // capacity admission atomic with the claim across the primary inbox
        // and legacy-bus subscription loops.
        let typed_permit = if let Some(route) = typed_route {
            if evidence_busy && is_share_grant_typed_payload(&plaintext.payload) {
                tracing::debug!(
                    target: "dm.trace",
                    stage = "inbound_evidence_busy_withheld",
                    request_id = %hex::encode(envelope.request_id),
                    sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                    "ShareGrant typed DM withheld without dedupe insert: evidence runtime busy"
                );
                return;
            }
            match route.sender.try_reserve() {
                Ok(permit) => Some(permit),
                Err(error) => {
                    self.dm.record_incoming_typed_route_dropped();
                    tracing::warn!(
                        target: "dm.trace",
                        request_id = %hex::encode(envelope.request_id),
                        sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                        "v1 ACK withheld: typed route could not reserve capacity ({error})"
                    );
                    return;
                }
            }
        } else {
            None
        };

        // Enforce allowlist and decoded internal-plumbing exemption for non-typed
        // v1 payloads before claiming an `Accepted` dedupe slot.
        if typed_permit.is_none()
            && (evidence_busy || decision != TrustDecision::Accept)
            && !self.is_internal_plumbing(&plaintext.payload)
        {
            if evidence_busy {
                tracing::debug!(
                    target: "dm.trace",
                    stage = "inbound_evidence_busy_withheld",
                    request_id = %hex::encode(envelope.request_id),
                    sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                    "DM withheld without dedupe insert: evidence runtime busy"
                );
                return;
            }
            let dedupe = envelope.dedupe_key();
            let _lock_guard = match self.cache.delivery_lock(dedupe) {
                Some(lock) => Some(lock.lock_owned().await),
                None => None,
            };
            if let Some(cached) = self.cache.lookup(&dedupe) {
                let suppress_policy_ack = self.silent_reject
                    && matches!(cached.outcome, DmAckOutcome::RejectedByPolicy { .. });
                if !suppress_policy_ack {
                    let _ = self
                        .publish_ack_for_protocol(
                            sender_agent_id,
                            envelope.request_id,
                            cached.outcome,
                            envelope.protocol_version,
                            ack_legacy_bus,
                        )
                        .await;
                }
                return;
            }
            let _ = self
                .gate_non_accepted_dm(
                    &envelope,
                    &plaintext.payload,
                    sender_machine_id,
                    origin_authenticated,
                    &sender_pubkey,
                    typed_route_outcome == TypedRouteOutcome::RejectedPrefix,
                    ack_legacy_bus,
                )
                .await;
            return;
        }

        // Atomic dedupe claim BEFORE delivery. The same envelope can arrive
        // twice — once on the primary per-recipient inbox and once on the
        // legacy bus (during a rolling upgrade), driven by two independent
        // subscription loops. The earlier `cache.lookup` in `handle_incoming`
        // is not sufficient: both tasks can miss it before either delivers.
        // Claiming the dedupe slot here (insert returns `true` only for the
        // task that inserted it) ensures exactly one task delivers to the
        // application; the loser re-ACKs the accepted outcome and returns.
        // The claim happens only after a successful decrypt, so a decrypt
        // failure above still leaves the slot unclaimed for a genuine retry.
        self.note_legacy_bus_lane_payload(
            envelope.dedupe_key(),
            ack_legacy_bus,
            envelope.protocol_version,
        );
        let ack_unused = typed_permit.is_some()
            && crate::exec::protocol::accepted_ack_is_unused(&plaintext.payload);
        if !self.cache.insert_entry(
            envelope.dedupe_key(),
            DmAckOutcome::Accepted,
            DM_PROTOCOL_V1,
            ack_unused,
        ) {
            drop(typed_permit);
            if !ack_unused {
                let _ = self
                    .publish_ack(
                        sender_agent_id,
                        envelope.request_id,
                        DmAckOutcome::Accepted,
                        ack_legacy_bus,
                    )
                    .await;
            }
            return;
        }
        // #2467 (measure only): this task won the dedupe claim and delivers
        // the DM, so the copy on this lane completed it.
        self.note_legacy_bus_lane_completion(envelope.dedupe_key(), ack_legacy_bus);

        let is_typed_payload = typed_permit.is_some();
        if let Some(permit) = typed_permit {
            permit.send(DmTypedPayload {
                sender: sender_agent_id,
                machine_id: sender_machine_id,
                payload: plaintext.payload.clone(),
                verified: origin_authenticated,
                trust_decision: Some(admission.beyond_dm()),
                received_at_unix_ms: now_unix_ms(),
                request_id: envelope.request_id,
                completion: None,
            });
        }

        if !is_typed_payload {
            let mut msg_id_hex = None;
            // Only `Accept` traffic enters DM history; exempt internal plumbing
            // from non-Trusted peers never lands in `history.db` (and SSE/WS/
            // webhooks filter non-`Accept` frames on the live bus).
            if !evidence_busy && decision == TrustDecision::Accept && self.history.is_some() {
                match inbound_dm_history_record(
                    &envelope,
                    &plaintext.payload,
                    sender_machine_id,
                    &sender_pubkey,
                    typed_route_outcome == TypedRouteOutcome::RejectedPrefix,
                ) {
                    Ok(Some(record)) => {
                        if let Some(history) = self.history.as_ref() {
                            // The replay cache is memory-only. A row under
                            // this `(sender, request_id)` with these bytes is
                            // a delivery already made before a restart or a
                            // cache eviction: acknowledge it and dispatch
                            // nothing (#2742, as #2733 does for v2). A failed
                            // lookup, or a row binding other bytes, delivers
                            // as before; v1 never withholds on history.
                            match durable_history_logical_request(
                                history,
                                sender_agent_id,
                                envelope.request_id,
                                plaintext.payload.clone(),
                            )
                            .await
                            {
                                Ok(DurableLogicalRequestLookup::Exact) => {
                                    tracing::debug!(
                                        target: "dm.trace",
                                        stage = "inbound_v1_exact_reacked",
                                        request_id = %hex::encode(envelope.request_id),
                                        sender = %hex::encode(sender_agent_id.as_bytes()),
                                    );
                                    let _ = self
                                        .publish_ack(
                                            sender_agent_id,
                                            envelope.request_id,
                                            DmAckOutcome::Accepted,
                                            ack_legacy_bus,
                                        )
                                        .await;
                                    return;
                                }
                                Ok(
                                    DurableLogicalRequestLookup::Missing
                                    | DurableLogicalRequestLookup::Conflict,
                                ) => {}
                                Err(error) => {
                                    tracing::debug!(
                                        target: "dm.trace",
                                        stage = "inbound_v1_history_lookup_failed",
                                        request_id = %hex::encode(envelope.request_id),
                                        %error,
                                        "v1 DM delivered without a durable-history duplicate check"
                                    );
                                }
                            }
                            if !history.policy().suppresses_ordinary_dms() {
                                msg_id_hex = Some(hex::encode(record.msg_id));
                            }
                            history.record(record);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::debug!(
                            "history: DM envelope wire encode failed, row skipped: {e}"
                        );
                    }
                }
            }
            self.dm
                .handle_incoming_classified(
                    sender_machine_id,
                    sender_agent_id,
                    plaintext.payload,
                    origin_authenticated,
                    Some(decision),
                    // Gossip-inbox deliveries carry no point-to-point
                    // transport observation (issue #120).
                    None,
                    Some(hex::encode(envelope.request_id)),
                    msg_id_hex,
                    false,
                )
                .await;

            tracing::info!(
                target: "dm.trace",
                stage = "inbound_broadcast_published",
                request_id = %hex::encode(envelope.request_id),
                sender = %hex::encode(sender_agent_id.as_bytes()),
            );
        }

        if ack_unused {
            return;
        }
        let _ = self
            .publish_ack(
                sender_agent_id,
                envelope.request_id,
                DmAckOutcome::Accepted,
                ack_legacy_bus,
            )
            .await;
    }

    /// Receiver durable path for a v2 envelope (ADR 0030 §1).
    ///
    /// Ordering is normative and implemented in exactly this order:
    /// per-logical-request lock → replay-cache binding check →
    /// durable-history lookup → `record_committed` awaited → dispatch → ACK.
    ///
    /// The commit precedes dispatch so a retry can never find a dispatched
    /// request without its row (#2742): a receiver that stops before the
    /// commit has dispatched nothing, and one that stops after it answers the
    /// retry from the row. A stop between the commit and the dispatch leaves
    /// the row with no live frame; `/history` and backfill are the recovery
    /// path, as for any consumer that was not connected.
    ///
    /// Every failure below withholds the ACK. A withheld ACK costs the sender
    /// a timeout; a premature ACK costs it a lost message it was told had
    /// arrived, which is the defect this protocol exists to remove. No branch
    /// here may fall back to a v1 ACK: that would answer a durable request
    /// with a weaker receipt the sender cannot distinguish (ADR 0030 §2).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    async fn handle_payload_durable(
        &self,
        envelope: DmEnvelope,
        application_payload: Vec<u8>,
        decision: TrustDecision,
        sender_machine_id: MachineId,
        origin_authenticated: bool,
        sender_pubkey: Vec<u8>,
        ack_legacy_bus: bool,
    ) -> DurableAckDecision {
        self.handle_payload_durable_with_busy(
            envelope,
            application_payload,
            match decision {
                TrustDecision::Accept => DmAdmission::accepted(DmAcceptReason::Trusted),
                other => DmAdmission::not_accepted(other),
            },
            sender_machine_id,
            origin_authenticated,
            sender_pubkey,
            ack_legacy_bus,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_payload_durable_with_busy(
        &self,
        envelope: DmEnvelope,
        application_payload: Vec<u8>,
        admission: DmAdmission,
        sender_machine_id: MachineId,
        origin_authenticated: bool,
        sender_pubkey: Vec<u8>,
        ack_legacy_bus: bool,
    ) -> DurableAckDecision {
        let DmAdmission {
            decision,
            evidence_busy,
            ..
        } = admission;
        let sender_agent_id = AgentId(envelope.sender_agent_id);
        let request_id = envelope.request_id;
        let dedupe = envelope.dedupe_key();

        let Some(history) = self.history.clone() else {
            tracing::warn!(
                target: "dm.trace",
                stage = "inbound_durable_history_unavailable",
                request_id = %hex::encode(request_id),
                sender = %hex::encode(sender_agent_id.as_bytes()),
                "v2 DM withheld: durable history is not enabled on this daemon"
            );
            return DurableAckDecision::Withheld("history_unavailable");
        };

        // ADR 0030 §7 — typed-route obligation, now discharged by the handler.
        //
        // Typed-prefix families classify `Ephemeral`: their durable effect
        // lives in their own store, not in DM history, so a DM-history commit
        // could never honestly back their receipt. Slice 2 therefore withheld
        // every v2 ACK on a typed route. Slice 3 replaces that blanket refusal
        // with a completion signal — the handler tells us when the payload is
        // durably recorded on ITS surface, and that signal, not a history row,
        // is what releases the ACK.
        //
        // Routes opt in via `with_durable_typed_payload_route`. A route that
        // has not opted in never gets an accepting v2 ACK: this daemon will not
        // certify durability for a handler that has not promised it. The sender
        // gets a typed refusal (#2618), or nothing under `silent_reject`.
        let typed_route_durable = self
            .typed_payload_routes
            .iter()
            .find(|route| Self::typed_route_matches(route, &application_payload))
            .map(|route| route.durable_completion);
        if typed_route_durable == Some(false) {
            tracing::info!(
                target: "dm.trace",
                stage = "inbound_durable_typed_route_not_opted_in",
                request_id = %hex::encode(request_id),
                sender = %hex::encode(sender_agent_id.as_bytes()),
                "v2 DM matched a typed route that does not report durable completion; not accepted (ADR 0030 §7)"
            );
            // #2618 (Option A): a withheld ACK makes the sender wait out its
            // whole ACK timeout and report 504 ack_timeout, which it cannot
            // tell apart from an offline or slow peer. Answer with the
            // existing typed refusal instead, which the sender maps to
            // 409 recipient_ack_semantics_unavailable. The refusal depends
            // only on the prefix, the route table and silent_reject, so it is
            // the same for strangers, Known and Trusted senders; blocked and
            // machine-mismatch senders were already refused above.
            //
            // silent_reject keeps the old silent withhold, and nothing is
            // cached then, so a later replay cannot be answered from cache.
            if self.silent_reject {
                return DurableAckDecision::Withheld("typed_route_not_durable");
            }
            let refusal = DmAckOutcome::AckSemanticsUnavailable {
                reason: "typed_route_not_durable".to_string(),
            };
            // Cache the refusal without a durable binding so a replay of the
            // same logical request is answered with the same refusal (from
            // the fast replay path, or from step 2 below on this path).
            self.cache
                .insert_for_protocol(dedupe, refusal.clone(), envelope.protocol_version);
            let _ = self
                .publish_ack_for_protocol(
                    sender_agent_id,
                    request_id,
                    refusal,
                    envelope.protocol_version,
                    ack_legacy_bus,
                )
                .await;
            return DurableAckDecision::Acked {
                protocol_version: envelope.protocol_version,
                accepted: false,
            };
        }
        let is_durable_typed_route = typed_route_durable == Some(true);

        // ADR 0080 §4: same prefix ownership as the v1 path — with no
        // route claiming a prefix of `is_never_generic`, the payload
        // reaches neither DM history nor the generic subscribers. The v2
        // ACK is withheld like any other refusal (a #1003 push sender never
        // waits for an ACK at all). ONLY those prefixes: every other payload,
        // including one a registered route's validator refused, keeps the
        // generic durable path.
        if typed_route_durable.is_none() && is_never_generic(&application_payload) {
            tracing::debug!(
                target: "dm.trace",
                stage = "inbound_durable_push_prefix_unrouted",
                reason = "not_ready",
                request_id = %hex::encode(request_id),
                sender = %hex::encode(sender_agent_id.as_bytes()),
                "durable gossip DM carries a grant-revocation push, connect, or certificate-disclosure frame no route claims; dropped"
            );
            return DurableAckDecision::Withheld("push_prefix_unrouted");
        }

        // 1. Per-logical-request lock. Serializes the primary inbox and the
        //    legacy-bus copy of the same envelope so neither can observe a
        //    provisional success from the other.
        let Some(lock) = self.cache.delivery_lock(dedupe) else {
            tracing::warn!(
                target: "dm.trace",
                stage = "inbound_durable_lock_unavailable",
                request_id = %hex::encode(request_id),
                "v2 DM withheld: no durable delivery lock slot available"
            );
            return DurableAckDecision::Withheld("lock_unavailable");
        };
        let _guard = lock.lock().await;

        // 2. Replay-cache binding check. A completion already exists ⇒ re-ACK
        //    it under its own semantics, never re-dispatch.
        let binding = crate::dm::DmDurableBindingDigest::accepted(
            envelope.protocol_version,
            &application_payload,
        );
        if let Some(cached) = self.cache.lookup(&dedupe) {
            let outcome = match cached.durable_binding {
                Some(stored) if stored == binding => {
                    cached_ack_for_protocol(&cached, envelope.protocol_version)
                }
                // ADR 0030 slice 4: the id is bound to other bytes, which is a
                // caller-side idempotency-key reuse, not a peer-capability
                // gap. It answered `AckSemanticsUnavailable` until the typed
                // error existed (#329 review).
                Some(_) => DmAckOutcome::IdempotencyConflict {
                    reason: "logical request already completed with different content".to_string(),
                },
                None => cached_ack_for_protocol(&cached, envelope.protocol_version),
            };
            let accepted_replay = matches!(outcome, DmAckOutcome::Accepted);
            // An accepted re-ACK is stamped with the semantics actually
            // honoured (never above what this request asked for). A refusal
            // makes no durability claim and is stamped with the requested
            // version instead, so it reaches the sender's exact-protocol
            // waiter and is answered rather than waited out.
            let ack_protocol = if accepted_replay {
                ack_semantics(cached.protocol_version)
                    .min(ack_semantics(envelope.protocol_version))
                    .max(DM_PROTOCOL_V1)
            } else {
                envelope.protocol_version
            };
            let suppress_policy_ack =
                self.silent_reject && matches!(outcome, DmAckOutcome::RejectedByPolicy { .. });
            if !suppress_policy_ack {
                let _ = self
                    .publish_ack_for_protocol(
                        sender_agent_id,
                        request_id,
                        outcome,
                        ack_protocol,
                        ack_legacy_bus,
                    )
                    .await;
            }
            return if suppress_policy_ack {
                DurableAckDecision::Withheld("silent_reject")
            } else {
                DurableAckDecision::Acked {
                    protocol_version: ack_protocol,
                    accepted: accepted_replay,
                }
            };
        }

        // 3a. Durable typed route: the handler's own store is the durable
        //     surface, so steps 3–5 are replaced by dispatch-and-await. The
        //     handler reports `Inserted | Duplicate` only once the payload is
        //     recorded, which is the same "exactly one durable record" proof
        //     `record_committed` gives the generic path.
        if is_durable_typed_route {
            if evidence_busy && is_share_grant_typed_payload(&application_payload) {
                tracing::debug!(
                    target: "dm.trace",
                    stage = "inbound_evidence_busy_withheld",
                    request_id = %hex::encode(request_id),
                    sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                    "v2 ShareGrant typed DM withheld without dedupe insert: evidence runtime busy"
                );
                return DurableAckDecision::Withheld("evidence_busy");
            }
            let decision = self
                .dispatch_durable_typed_route(
                    sender_agent_id,
                    sender_machine_id,
                    origin_authenticated,
                    request_id,
                    application_payload,
                    Some(admission.beyond_dm()),
                )
                .await;
            let completion = match decision {
                Ok(DmTypedPayloadCompletion::Refused(code)) => {
                    // Not cached: a replay asks the handler again, so it is
                    // judged under the sender's trust and the store's state
                    // at that time.
                    if self.silent_reject || admission.beyond_dm() != TrustDecision::Accept {
                        return DurableAckDecision::Withheld("typed_handler_refused");
                    }
                    tracing::info!(
                        target: "dm.trace",
                        stage = "inbound_durable_typed_refused",
                        request_id = %hex::encode(request_id),
                        sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                        code,
                        "typed-route handler refused the payload for good; refusal ACK sent"
                    );
                    let _ = self
                        .publish_ack_for_protocol(
                            sender_agent_id,
                            request_id,
                            DmAckOutcome::PayloadRefused {
                                code: code.to_string(),
                            },
                            envelope.protocol_version,
                            ack_legacy_bus,
                        )
                        .await;
                    return DurableAckDecision::Acked {
                        protocol_version: envelope.protocol_version,
                        accepted: false,
                    };
                }
                Ok(completion) => completion,
                Err(stage) => return DurableAckDecision::Withheld(stage),
            };
            tracing::info!(
                target: "dm.trace",
                stage = "inbound_durable_typed_completed",
                request_id = %hex::encode(request_id),
                ?completion,
            );
            if let Err(error) = self.cache.complete_durable(
                dedupe,
                DmAckOutcome::Accepted,
                envelope.protocol_version,
                binding,
            ) {
                tracing::warn!(
                    target: "dm.trace",
                    stage = "inbound_durable_typed_replay_publish_failed",
                    request_id = %hex::encode(request_id),
                    ?error,
                    "v2 ACK withheld: durable typed completion could not be made replay-safe"
                );
                return DurableAckDecision::Withheld("replay_publish_failed");
            }
            let _ = self
                .publish_ack_for_protocol(
                    sender_agent_id,
                    request_id,
                    DmAckOutcome::Accepted,
                    envelope.protocol_version,
                    ack_legacy_bus,
                )
                .await;
            return DurableAckDecision::Acked {
                protocol_version: envelope.protocol_version,
                accepted: true,
            };
        }

        // 3. Durable-history lookup before the allowlist gate: a logical
        //    request that is already committed (`Exact`, for any trust
        //    decision including `Accept` as well as prior `/direct/requests`
        //    accepts) replays `Accepted` without re-committing or re-emitting
        //    live (owner decision 2026-12-17, #2733).
        match durable_history_logical_request(
            &history,
            sender_agent_id,
            request_id,
            application_payload.clone(),
        )
        .await
        {
            Ok(DurableLogicalRequestLookup::Missing) => {}
            Ok(DurableLogicalRequestLookup::Exact) => {
                // Already committed; populate the replay cache and acknowledge
                // without re-queuing, re-committing, or re-emitting live.
                if let Err(error) = self.cache.complete_durable(
                    dedupe,
                    DmAckOutcome::Accepted,
                    envelope.protocol_version,
                    binding,
                ) {
                    tracing::warn!(
                        target: "dm.trace",
                        stage = "inbound_durable_replay_publish_failed",
                        request_id = %hex::encode(request_id),
                        ?error,
                        "v2 ACK withheld: durable completion could not be made replay-safe"
                    );
                    return DurableAckDecision::Withheld("replay_publish_failed");
                }
                let _ = self
                    .publish_ack_for_protocol(
                        sender_agent_id,
                        request_id,
                        DmAckOutcome::Accepted,
                        envelope.protocol_version,
                        ack_legacy_bus,
                    )
                    .await;
                tracing::debug!(
                    target: "dm.trace",
                    stage = "inbound_durable_exact_reacked",
                    request_id = %hex::encode(request_id),
                    sender = %hex::encode(sender_agent_id.as_bytes()),
                    protocol_version = envelope.protocol_version,
                );
                return DurableAckDecision::Acked {
                    protocol_version: envelope.protocol_version,
                    accepted: true,
                };
            }
            Ok(DurableLogicalRequestLookup::Conflict) => {
                tracing::warn!(
                    target: "dm.trace",
                    stage = "inbound_durable_logical_request_conflict",
                    request_id = %hex::encode(request_id),
                    sender = %hex::encode(sender_agent_id.as_bytes()),
                    "v2 DM rejected: logical request already committed with different content"
                );
                let _ = self
                    .publish_ack_for_protocol(
                        sender_agent_id,
                        request_id,
                        DmAckOutcome::IdempotencyConflict {
                            reason: "logical request already committed with different content"
                                .to_string(),
                        },
                        envelope.protocol_version,
                        ack_legacy_bus,
                    )
                    .await;
                return DurableAckDecision::Acked {
                    protocol_version: envelope.protocol_version,
                    accepted: false,
                };
            }
            Err(error) => {
                tracing::warn!(
                    target: "dm.trace",
                    stage = "inbound_durable_history_lookup_failed",
                    request_id = %hex::encode(request_id),
                    %error,
                    "v2 DM withheld: durable history lookup failed"
                );
                return DurableAckDecision::Withheld("history_lookup_failed");
            }
        }

        if evidence_busy || decision != TrustDecision::Accept {
            if self.is_internal_plumbing(&application_payload) {
                tracing::warn!(
                    target: "dm.trace",
                    stage = "inbound_durable_record_unbuildable",
                    request_id = %hex::encode(request_id),
                    "v2 DM withheld: non-Accept plumbing has no durable history representation"
                );
                return DurableAckDecision::Withheld("no_durable_representation");
            }
            if evidence_busy {
                tracing::debug!(
                    target: "dm.trace",
                    stage = "inbound_evidence_busy_withheld",
                    request_id = %hex::encode(request_id),
                    sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                    "v2 DM withheld without dedupe insert: evidence runtime busy"
                );
                return DurableAckDecision::Withheld("evidence_busy");
            }
            let rejected_typed_prefix =
                Self::matching_typed_route(&self.typed_payload_routes, &application_payload).1
                    == TypedRouteOutcome::RejectedPrefix;
            return match self
                .gate_non_accepted_dm(
                    &envelope,
                    &application_payload,
                    sender_machine_id,
                    origin_authenticated,
                    &sender_pubkey,
                    rejected_typed_prefix,
                    ack_legacy_bus,
                )
                .await
            {
                NonAcceptedGateOutcome::Queued { acked: true }
                | NonAcceptedGateOutcome::Refused { acked: true } => DurableAckDecision::Acked {
                    protocol_version: envelope.protocol_version,
                    accepted: false,
                },
                NonAcceptedGateOutcome::Queued { acked: false }
                | NonAcceptedGateOutcome::Refused { acked: false } => {
                    DurableAckDecision::Withheld("silent_reject")
                }
                NonAcceptedGateOutcome::DroppedAtCap => {
                    DurableAckDecision::Withheld("requests_queue_at_cap")
                }
                NonAcceptedGateOutcome::WriteFailed => {
                    DurableAckDecision::Withheld("requests_queue_write_failed")
                }
                NonAcceptedGateOutcome::EvidenceBusy => {
                    DurableAckDecision::Withheld("evidence_busy")
                }
            };
        }

        let Ok(Some(record)) = inbound_dm_history_record(
            &envelope,
            &application_payload,
            sender_machine_id,
            &sender_pubkey,
            Self::matching_typed_route(&self.typed_payload_routes, &application_payload).1
                == TypedRouteOutcome::RejectedPrefix,
        ) else {
            tracing::warn!(
                target: "dm.trace",
                stage = "inbound_durable_record_unbuildable",
                request_id = %hex::encode(request_id),
                "v2 DM withheld: payload has no durable history representation"
            );
            return DurableAckDecision::Withheld("no_durable_representation");
        };

        // ADR 0116 §3 / ADR 0030 §1: a generic durable DM is never
        // acknowledged without its commit. Under `dm_recording =
        // "ephemeral"` the commit is suppressed, so a missing request is
        // withheld here BEFORE dispatch (any pre-policy `Exact` request
        // already short-circuited at step 3 above). No typed refusal is sent,
        // no weaker ACK, and the v2 advert stays.
        if history.policy().suppresses_ordinary_dms() {
            history
                .counters()
                .policy_durable_receipt_withheld_total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tracing::info!(
                target: "dm.trace",
                stage = "inbound_durable_policy_ephemeral",
                request_id = %hex::encode(request_id),
                "v2 ACK withheld before dispatch: the local history policy does not record ordinary DMs (ADR 0116 §3)"
            );
            return DurableAckDecision::Withheld("history_policy_ephemeral");
        }

        let request_id_hex = hex::encode(request_id);
        let msg_id_hex = hex::encode(record.msg_id);

        // 4. Commit awaited, before any dispatch. The ACK below may not
        //    exist unless this returned, and neither may the live frame: a
        //    failed commit leaves nothing for a retry to duplicate.
        let committed = match history.record_committed(record).await {
            Ok(outcome) if exact_durable_history_outcome(outcome) => outcome,
            Ok(outcome) => {
                tracing::warn!(
                    target: "dm.trace",
                    stage = "inbound_durable_commit_inexact",
                    request_id = %request_id_hex,
                    ?outcome,
                    "v2 ACK withheld: history commit did not yield exactly one durable row"
                );
                return DurableAckDecision::Withheld("commit_inexact");
            }
            Err(error) => {
                tracing::warn!(
                    target: "dm.trace",
                    stage = "inbound_durable_commit_failed",
                    request_id = %request_id_hex,
                    %error,
                    "v2 ACK withheld: durable history commit failed"
                );
                return DurableAckDecision::Withheld("commit_failed");
            }
        };

        // 5. Dispatch, only for the row this call inserted. `Duplicate` means
        //    these envelope bytes were already committed by an earlier
        //    delivery whose row predates the logical-request columns, so the
        //    step-3 lookup could not see it; it is acknowledged from that row
        //    like any other committed request (#2733).
        if committed == crate::history::InsertOutcome::Inserted {
            self.dm
                .handle_incoming_classified(
                    sender_machine_id,
                    sender_agent_id,
                    application_payload,
                    origin_authenticated,
                    Some(decision),
                    // Gossip-inbox deliveries carry no point-to-point transport
                    // observation (issue #120).
                    None,
                    Some(request_id_hex),
                    Some(msg_id_hex),
                    false,
                )
                .await;
        } else {
            tracing::debug!(
                target: "dm.trace",
                stage = "inbound_durable_commit_duplicate_not_dispatched",
                request_id = %request_id_hex,
                msg_id = %msg_id_hex,
                sender = %hex::encode(sender_agent_id.as_bytes()),
            );
        }

        // Publish the completion into the replay cache before acknowledging,
        // so a concurrent copy of this envelope can never be dispatched twice
        // by a peer that has already been told the request completed.
        if let Err(error) = self.cache.complete_durable(
            dedupe,
            DmAckOutcome::Accepted,
            envelope.protocol_version,
            binding,
        ) {
            tracing::warn!(
                target: "dm.trace",
                stage = "inbound_durable_replay_publish_failed",
                request_id = %hex::encode(request_id),
                ?error,
                "v2 ACK withheld: durable completion could not be made replay-safe"
            );
            return DurableAckDecision::Withheld("replay_publish_failed");
        }

        // 6. ACK, stamped with the semantics actually honoured.
        let _ = self
            .publish_ack_for_protocol(
                sender_agent_id,
                request_id,
                DmAckOutcome::Accepted,
                envelope.protocol_version,
                ack_legacy_bus,
            )
            .await;

        tracing::info!(
            target: "dm.trace",
            stage = "inbound_durable_ack_published",
            request_id = %hex::encode(request_id),
            sender = %hex::encode(sender_agent_id.as_bytes()),
            protocol_version = envelope.protocol_version,
        );

        DurableAckDecision::Acked {
            protocol_version: envelope.protocol_version,
            accepted: true,
        }
    }

    /// Hand a durable (v2) payload to its typed route and wait for the
    /// handler's completion signal (ADR 0030 §7).
    ///
    /// `Err(stage)` names the reason the ACK must be withheld. Every failure
    /// mode lands there deliberately, because each one means the durable
    /// receipt would be unbacked:
    ///
    /// - the channel is full or closed — the handler never saw the payload;
    /// - the handler dropped the completion sender — including by returning
    ///   early on its own error path, so "forgot to answer" fails safe;
    /// - the handler reported an error;
    /// - the handler did not answer inside the budget.
    ///
    /// `Ok` is the handler's own answer: recorded, or refused for good.
    async fn dispatch_durable_typed_route(
        &self,
        sender_agent_id: AgentId,
        sender_machine_id: MachineId,
        origin_authenticated: bool,
        request_id: [u8; 16],
        payload: Vec<u8>,
        trust_decision: Option<TrustDecision>,
    ) -> Result<DmTypedPayloadCompletion, &'static str> {
        let Some(route) = self
            .typed_payload_routes
            .iter()
            .find(|route| Self::typed_route_matches(route, &payload))
        else {
            return Err("typed_route_vanished");
        };
        let (completion_tx, completion_rx) = oneshot::channel();
        let typed = DmTypedPayload {
            sender: sender_agent_id,
            machine_id: sender_machine_id,
            payload,
            verified: origin_authenticated,
            trust_decision,
            received_at_unix_ms: now_unix_ms(),
            request_id,
            completion: Some(completion_tx),
        };
        // Still `try_send`, still non-blocking: this runs inline on the serial
        // inbox loop, so a full channel must not stall unrelated DMs. The
        // difference from the v1 path is what a drop means — there it was a
        // tolerable loss of a redundant fallback, here it withholds the ACK
        // and the sender retries.
        if let Err(error) = route.sender.try_send(typed) {
            self.dm.record_incoming_typed_route_dropped();
            tracing::warn!(
                target: "dm.trace",
                stage = "inbound_durable_typed_route_unavailable",
                request_id = %hex::encode(request_id),
                sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                "v2 ACK withheld: typed route could not accept the payload ({error})"
            );
            return Err("typed_route_unavailable");
        }

        match tokio::time::timeout(DURABLE_TYPED_COMPLETION_TIMEOUT, completion_rx).await {
            Ok(Ok(Ok(completion))) => Ok(completion),
            Ok(Ok(Err(reason))) => {
                tracing::warn!(
                    target: "dm.trace",
                    stage = "inbound_durable_typed_handler_failed",
                    request_id = %hex::encode(request_id),
                    %reason,
                    "v2 ACK withheld: typed-route handler reported failure"
                );
                Err("typed_handler_failed")
            }
            Ok(Err(_)) => {
                tracing::warn!(
                    target: "dm.trace",
                    stage = "inbound_durable_typed_completion_dropped",
                    request_id = %hex::encode(request_id),
                    "v2 ACK withheld: typed-route handler dropped the completion channel"
                );
                Err("typed_completion_dropped")
            }
            Err(_) => {
                tracing::warn!(
                    target: "dm.trace",
                    stage = "inbound_durable_typed_completion_timeout",
                    request_id = %hex::encode(request_id),
                    timeout_secs = DURABLE_TYPED_COMPLETION_TIMEOUT.as_secs(),
                    "v2 ACK withheld: typed-route handler did not report completion in budget"
                );
                Err("typed_completion_timeout")
            }
        }
    }

    fn typed_route_matches(route: &DmTypedPayloadRoute, payload: &[u8]) -> bool {
        if !payload.starts_with(route.prefix.as_slice()) {
            return false;
        }
        if route.prefix == GROUP_PREDECESSOR_RELAY_DM_PREFIX
            && route.validator.is_none()
            && !is_valid_predecessor_relay_dm(payload)
        {
            return false;
        }
        route.validator.is_none_or(|validator| validator(payload))
    }

    fn matching_typed_route<'a>(
        routes: &'a [DmTypedPayloadRoute],
        payload: &[u8],
    ) -> (Option<&'a DmTypedPayloadRoute>, TypedRouteOutcome) {
        let mut rejected_prefix = false;
        for route in routes {
            if !payload.starts_with(&route.prefix) {
                continue;
            }
            if Self::typed_route_matches(route, payload) {
                return (Some(route), TypedRouteOutcome::Recognized);
            }
            rejected_prefix = true;
        }
        if rejected_prefix {
            (None, TypedRouteOutcome::RejectedPrefix)
        } else {
            (None, TypedRouteOutcome::NoPrefix)
        }
    }

    /// Whether these bytes are a COMPLETE match for a registered typed
    /// route (prefix and validator): a protocol frame, not a user DM.
    /// Non-consuming - the caller decides what to do with it (N12: an
    /// unverified typed frame must not fall through to the generic bus).
    pub(crate) fn typed_route_recognizes(routes: &[DmTypedPayloadRoute], payload: &[u8]) -> bool {
        Self::matching_typed_route(routes, payload).0.is_some()
    }

    /// Shared prefix dispatch for verified gossip and post-validation raw direct
    /// payloads. Recognition suppresses generic fan-out even if the bounded
    /// channel is unavailable; it does not establish handler acceptance.
    pub(crate) fn try_route_typed_payload(
        routes: &[DmTypedPayloadRoute],
        dm: &DirectMessaging,
        typed: DmTypedPayload,
    ) -> TypedRouteOutcome {
        let (route, outcome) = Self::matching_typed_route(routes, &typed.payload);
        let Some(route) = route else {
            return outcome;
        };
        let sender_agent_id = typed.sender;
        // Best-effort, NON-BLOCKING hand-off. Some routes have other delivery
        // paths; others, including predecessor relay, depend on this channel.
        // We must not `send().await`: this runs inline in the single DM-inbox
        // subscription loop that also publishes ACKs, so a slow or
        // lock-contended route consumer filling the bounded channel would block
        // ACK delivery for unrelated senders (surfacing as 504s now that
        // `require_gossip_ack` defaults true). Drop on a full channel and count
        // it rather than stalling the pipeline.
        match route.sender.try_send(typed) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                dm.record_incoming_typed_route_dropped();
                tracing::warn!(
                    sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                    "typed DM payload route channel full; dropping payload"
                );
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                tracing::warn!(
                    sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                    "typed DM payload route receiver is closed; dropping payload"
                );
            }
        }
        TypedRouteOutcome::Recognized
    }

    /// Emit a v1 ACK: verified and locally enqueued (receipt level 2).
    async fn publish_ack(
        &self,
        to: AgentId,
        acks_request_id: [u8; 16],
        outcome: DmAckOutcome,
        ack_legacy_bus: bool,
    ) -> NetworkResult<()> {
        self.publish_ack_for_protocol(to, acks_request_id, outcome, DM_PROTOCOL_V1, ack_legacy_bus)
            .await
    }

    /// Emit an ACK stamped with the semantics this receiver actually honoured.
    ///
    /// ADR 0030: `protocol_version` names the receipt the recipient is
    /// claiming, and the sender's waiter matches it exactly. Callers must pass
    /// [`DM_PROTOCOL_DURABLE_ACK`] only from the durable path, after
    /// `record_committed` has returned — never as an optimistic stamp.
    async fn publish_ack_for_protocol(
        &self,
        to: AgentId,
        acks_request_id: [u8; 16],
        outcome: DmAckOutcome,
        protocol_version: u16,
        ack_legacy_bus: bool,
    ) -> NetworkResult<()> {
        let body = EnvelopeBuilder::build_ack_body(acks_request_id, outcome);
        let created = now_unix_ms();
        let expires = created + ACK_ENVELOPE_LIFETIME_MS;
        let mut ack_rid = [0u8; 16];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut ack_rid);

        let mut envelope = DmEnvelope {
            // ADR 0030: an ACK is stamped with the semantics this receiver
            // actually honoured, not with the local ceiling. Only the durable
            // path passes v2, and only once the history commit has returned;
            // everything else stays v1 so a v2 waiter times out rather than
            // being handed a receipt no one made.
            protocol_version,
            request_id: ack_rid,
            sender_agent_id: *self.self_agent_id.as_bytes(),
            sender_machine_id: *self.self_machine_id.as_bytes(),
            recipient_agent_id: *to.as_bytes(),
            created_at_unix_ms: created,
            expires_at_unix_ms: expires,
            body,
            signature: Vec::new(),
            origin_attestation: None,
        };
        let signed = envelope
            .signed_bytes()
            .map_err(|e| NetworkError::SerializationError(format!("ack sign-bytes: {e}")))?;
        envelope.signature = self.signing.sign(&signed)?;
        // #213: attest the acking machine too — a fake `Accepted` ACK from
        // a revoked machine would otherwise forge a delivery receipt.
        let mut attestation = DmOriginAttestation::for_envelope(
            &envelope,
            self.machine_keypair.public_key().as_bytes().to_vec(),
        );
        attestation.sign(&self.machine_keypair).map_err(|e| {
            NetworkError::SerializationError(format!("ack origin attestation: {e}"))
        })?;
        envelope.origin_attestation = Some(attestation);
        let encoded = envelope
            .to_wire_bytes()
            .map_err(|e| NetworkError::SerializationError(format!("ack encode: {e}")))?;
        let result = if protocol_version >= DM_PROTOCOL_DURABLE_ACK {
            // Durable v2 owns both publications in the bounded background
            // worker. The inbox loop can immediately process a subsequent DM
            // while the target and compatibility-bus routes retain their full
            // healthy-congestion budgets. Ordering is unaffected: the history
            // commit is already awaited before we get here, so this only makes
            // the *publication* asynchronous, never the promise behind it.
            self.ack_publisher.try_publish(AckPublishJob {
                recipient: to,
                acked_request_id: acks_request_id,
                protocol_version,
                encoded: Bytes::from(encoded),
                arrived_on_bus: ack_legacy_bus,
                direct_peer: self.direct_peer,
            })
        } else {
            // Preserve v1 exactly: target first, and only publish back on the
            // compatibility bus when this payload itself arrived there. No
            // new deadline or background ownership changes legacy behavior.
            let topic = DmInboxService::inbox_topic_name(&to);
            let primary = self
                .pubsub
                .publish_topic_id(topic, dm_inbox_topic(&to), Bytes::from(encoded.clone()))
                .await;
            let legacy = if ack_legacy_bus && !self.pubsub.skip_legacy_dm_bus() {
                self.dm
                    .record_bus_ack_publish(crate::direct::AckBusHedgeReason::ArrivedOnBus);
                let encoded_len = u64::try_from(encoded.len()).unwrap_or(u64::MAX);
                let res = self
                    .pubsub
                    .publish(DM_BUS_TOPIC.to_string(), Bytes::from(encoded))
                    .await;
                if res.is_ok() {
                    self.dm.record_dm_bus_local_sent(
                        crate::direct::DmBusPayloadKind::Ack,
                        encoded_len,
                    );
                }
                res
            } else {
                Ok(())
            };
            primary.and(legacy)
        };
        if let Err(error) = &result {
            self.dm.record_ack_publish_route_failed();
            tracing::warn!(
                target: "dm.trace",
                stage = "ack_publish_route_failed",
                acked_request_id = %hex::encode(acks_request_id),
                recipient = %hex::encode(to.as_bytes()),
                protocol_version,
                %error,
                "ACK publication could not be scheduled or completed"
            );
        }
        result
    }

    /// The stored request is not evidence that the sender is online, so this
    /// never marks it connected. `inbox_owner` must come from a current
    /// authenticated binding. Topics already in `warmed` are not warmed again;
    /// the owner is part of the key because the warm applies its preference.
    pub(crate) async fn publish_accepted_request_durable_ack(
        &self,
        sender_agent_id: AgentId,
        inbox_owner: Option<MachineId>,
        request_id: [u8; 16],
        protocol_version: u16,
        binding: crate::dm::DmDurableBindingDigest,
        warmed: &mut std::collections::HashSet<(AgentId, Option<MachineId>)>,
    ) -> NetworkResult<bool> {
        if protocol_version < DM_PROTOCOL_DURABLE_ACK || sender_agent_id == self.self_agent_id {
            return Ok(false);
        }
        let dedupe = crate::dm::DedupeKey::new(*sender_agent_id.as_bytes(), request_id);
        {
            let _lock_guard = match self.cache.delivery_lock(dedupe) {
                Some(lock) => Some(lock.lock_owned().await),
                None => None,
            };
            self.cache
                .promote_queued_durable_accepted(dedupe, protocol_version, binding);
        }
        if let Some(owner) = inbox_owner {
            self.pubsub
                .note_dm_inbox_owner(crate::dm::dm_inbox_topic(&sender_agent_id), owner);
        }
        if warmed.insert((sender_agent_id, inbox_owner)) {
            crate::dm_inbox::warm_reverse_ack_topics(
                self.pubsub.as_ref(),
                &self.self_agent_id,
                &sender_agent_id,
            )
            .await;
        }
        let ack_protocol = ack_semantics(protocol_version);
        self.publish_ack_for_protocol(
            sender_agent_id,
            request_id,
            DmAckOutcome::Accepted,
            ack_protocol,
            false,
        )
        .await?;
        Ok(true)
    }
}

/// Enforcement point 3 decision (issue #130): if `sender` is revoked, record
/// the `incoming_dropped_revoked` counter and return `true` (the caller must
/// drop the DM). Returns `false` for a non-revoked sender without touching the
/// counter.
///
/// Pure revocation-gate predicate for the gossip DM path (EP3).
///
/// Drops (and counts) a DM whose sender agent OR originating machine is in
/// the local revocation set — matching the raw-QUIC direct path
/// (`direct::inbound_peer_revoked`) and EP1/EP2, so both DM paths are
/// fail-closed on a machine revocation even when the agent-id is clean
/// (issue #184). Extracted as a pure function of
/// `(DirectMessaging, RevocationSet, AgentId, MachineId)` so the gate can be
/// unit-tested without a live inbox pipeline, and so a future refactor of
/// `handle_incoming` cannot silently drop the counter side-effect.
fn drop_if_sender_revoked(
    dm: &DirectMessaging,
    revoked: &RevocationSet,
    sender: &AgentId,
    machine: &MachineId,
) -> bool {
    if revoked.is_agent_revoked(sender) || revoked.is_machine_revoked(machine) {
        dm.record_incoming_dropped_revoked();
        true
    } else {
        false
    }
}

/// How `handle_payload` should treat the machine it was given.
#[derive(Clone, Copy)]
enum PayloadOrigin {
    /// Sender claim only. Do not record attribution.
    Claim,
    /// Already authenticated by the retained binding. Record it when this
    /// DM is admitted.
    Retained,
    /// Fresh attestation. The retained binding moves before grant
    /// evaluation. Attribution waits until decryption succeeds.
    FreshAttestation,
}

impl PayloadOrigin {
    fn authenticated(self) -> bool {
        !matches!(self, Self::Claim)
    }
}

/// Why an unattested DM or ACK is dropped, or that it may continue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnattestedAttribution {
    /// No machine revocation is held for this sender. Overflow does not refuse.
    Allow,
    /// An attributed machine is revoked, and this sender's history still fits.
    Revoked,
    /// This sender overflowed, and a machine revocation for them is held.
    Overflow,
    /// The stranger pin cap is full and a revoked pair for this sender was
    /// dropped or could not be pinned. The sender is not linked to a
    /// revoked machine that this cache still holds.
    DroppedRevokedPair,
}

/// #1659: classify an unattested DM from `agent`.
///
/// A machine revocation counts when the inbox can attribute that machine to
/// the sender. Attribution is the claimed machine, the retained binding,
/// every machine the authenticated-binding cache has accepted for the
/// sender, a contact machine, or a binding tombstone. An unrelated machine
/// revocation does not count. A machine past the attribution cap is not in
/// the accepted set. Revoking that machine does not refuse an unattested
/// DM that claims a different clean machine. When an attributed machine is
/// revoked and the sender's set has also overflowed, the result is
/// [`UnattestedAttribution::Overflow`]. The caller counts that refusal in
/// `incoming_dropped_revoked` and in the internal overflow counter. A full
/// stranger pin cap refuses only a stranger whose revoked pair was dropped
/// or could not be pinned. That refusal is
/// [`UnattestedAttribution::DroppedRevokedPair`]. A sender this receiver
/// cannot link to a revoked machine, and who has no such dropped pair,
/// stays [`UnattestedAttribution::Allow`].
fn sender_unattested_attribution(
    revoked: &RevocationSet,
    agent: &AgentId,
    retained: Option<MachineId>,
    claimed: MachineId,
    contact_machines: &[MachineId],
    accepted_machines: &[MachineId],
    attribution_overflowed: bool,
) -> UnattestedAttribution {
    let holds = revoked.is_machine_revoked(&claimed)
        || retained.is_some_and(|machine| revoked.is_machine_revoked(&machine))
        || accepted_machines
            .iter()
            .any(|machine| revoked.is_machine_revoked(machine))
        || contact_machines
            .iter()
            .any(|machine| revoked.is_machine_revoked(machine))
        || revoked.any_tombstone_machine_revoked(agent)
        || revoked.any_revoked_machine_link(agent);
    if !holds {
        return UnattestedAttribution::Allow;
    }
    if attribution_overflowed {
        return UnattestedAttribution::Overflow;
    }
    UnattestedAttribution::Revoked
}

#[cfg(test)]
pub(crate) fn sender_unattested_attribution_refuses_for_testing(
    revoked: &RevocationSet,
    agent: &AgentId,
    retained: Option<MachineId>,
    claimed: MachineId,
    contact_machines: &[MachineId],
    accepted_machines: &[MachineId],
    attribution_overflowed: bool,
) -> bool {
    matches!(
        sender_unattested_attribution(
            revoked,
            agent,
            retained,
            claimed,
            contact_machines,
            accepted_machines,
            attribution_overflowed,
        ),
        UnattestedAttribution::Revoked
    )
}

/// Monotonic milliseconds since the first call in this process.
///
/// Rate limits use this clock. A step backwards in the wall clock must not
/// silence the next warning, and a step forwards must not emit one per DM.
fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(std::time::Instant::now);
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// True when a rate-limited warning may be emitted.
///
/// A stored timestamp of 0 means no warning has been emitted yet. The
/// first event in the process must not be dropped.
fn warn_interval_open(last_ms: u64, now: u64) -> bool {
    last_ms == 0 || now.saturating_sub(last_ms) >= UNATTESTED_DROP_WARN_INTERVAL_MS
}

/// One sender's warning clock. Bounded so a flood of senders cannot grow it.
#[derive(Debug, Default)]
struct UnattestedWarnLog {
    last_ms: std::collections::HashMap<[u8; 32], u64>,
    /// Shared interval for senders that do not fit in `last_ms`.
    overflow_warn_ms: u64,
}

impl UnattestedWarnLog {
    /// True when this sender may emit a warning now.
    fn allow(&mut self, sender: &[u8], now: u64) -> bool {
        let mut key = [0u8; 32];
        let len = sender.len().min(32);
        key[..len].copy_from_slice(&sender[..len]);
        if let Some(prev) = self.last_ms.get(&key).copied() {
            if !warn_interval_open(prev, now) {
                return false;
            }
            self.last_ms.insert(key, now.max(1));
            return true;
        }
        if self.last_ms.len() >= UNATTESTED_WARN_SENDERS {
            let expired = self
                .last_ms
                .iter()
                .find(|(_, prev)| warn_interval_open(**prev, now))
                .map(|(slot, _)| *slot);
            if let Some(expired) = expired {
                self.last_ms.remove(&expired);
            } else if !warn_interval_open(self.overflow_warn_ms, now) {
                return false;
            } else {
                // Do not take a slot whose interval is still open.
                self.overflow_warn_ms = now.max(1);
                return true;
            }
        }
        self.last_ms.insert(key, now.max(1));
        true
    }
}

/// Emit one unattested-drop warning per remembered sender per interval.
/// A sender past the remembered cap shares one interval while every
/// remembered interval is still open. An expired slot is reused. Later DMs
/// from that sender still increment their counter. A remembered sender is
/// not masked by another.
fn warn_unattested_drop(
    log: &std::sync::Mutex<UnattestedWarnLog>,
    stage: &'static str,
    sender: &[u8],
    claimed_machine: &[u8],
    message: &'static str,
) {
    let now = monotonic_ms();
    let allowed = log
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .allow(sender, now);
    if !allowed {
        return;
    }
    tracing::warn!(
        target: "dm.trace",
        stage,
        sender = %hex::encode(sender),
        claimed_machine = %hex::encode(claimed_machine),
        "{message}"
    );
}

/// Register a gossip-DM sender's agent→machine pairing in DirectMessaging —
/// but only when the machine was AUTHENTICATED (#927, mirroring #898).
///
/// `origin_authenticated` is true only for a fresh origin-machine
/// attestation or an `AuthenticatedMachineBindings` entry. A bare envelope
/// `sender_machine_id` claim is not covered by the agent signature's proof
/// of machine ownership, so recording it would let an agent rebind its own
/// connected-machine entry (which `connect_to_agent` copies into the
/// discovery cache) to any machine it names. Returns whether it marked.
async fn mark_gossip_dm_sender_connected(
    dm: &DirectMessaging,
    agent_id: AgentId,
    machine_id: MachineId,
    origin_authenticated: bool,
) -> bool {
    if !origin_authenticated {
        tracing::debug!(
            target: "dm.trace",
            stage = "inbound_unattested_machine_not_bound",
            sender = %hex::encode(agent_id.as_bytes()),
            claimed_machine = %hex::encode(machine_id.as_bytes()),
            "unattested gossip DM machine claim: routing left unchanged (#927)"
        );
        return false;
    }
    dm.mark_connected(agent_id, machine_id).await;
    true
}

pub fn verify_envelope_signature(envelope: &DmEnvelope, public_key_bytes: &[u8]) -> bool {
    let signed = match envelope.signed_bytes() {
        Ok(b) => b,
        Err(_) => return false,
    };
    let public_key = match ant_quic::MlDsaPublicKey::from_bytes(public_key_bytes) {
        Ok(pk) => pk,
        Err(_) => return false,
    };
    let derived = AgentId::from_public_key(&public_key);
    if derived.0 != envelope.sender_agent_id {
        return false;
    }
    let signature = match ant_quic::crypto::raw_public_keys::pqc::MlDsaSignature::from_bytes(
        &envelope.signature,
    ) {
        Ok(s) => s,
        Err(_) => return false,
    };
    ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(&public_key, &signed, &signature)
        .is_ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::contacts::TrustLevel;
    use crate::dm::MAX_ENVELOPE_BYTES;
    use crate::identity::{AgentKeypair, MachineKeypair};
    use crate::network::{NetworkConfig, NetworkNode};
    use std::time::Duration;

    /// Explicit test-only network config (#417/#337): loopback bind, no
    /// seeds, discovery/port-mapping off. Still a real socket constructor.
    fn test_network_config() -> NetworkConfig {
        NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().expect("loopback addr literal")),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        }
    }

    fn test_keypair() -> AgentKeypair {
        AgentKeypair::generate().expect("keygen")
    }

    fn make_unsigned_envelope(sender_kp: &AgentKeypair, recipient_id: &[u8; 32]) -> DmEnvelope {
        let now = now_unix_ms();
        DmEnvelope {
            protocol_version: DM_PROTOCOL_VERSION,
            request_id: [1u8; 16],
            sender_agent_id: *sender_kp.agent_id().as_bytes(),
            sender_machine_id: [2u8; 32],
            recipient_agent_id: *recipient_id,
            created_at_unix_ms: now,
            expires_at_unix_ms: now + 60_000,
            body: DmBody::Ack(crate::dm::DmAckBody {
                acks_request_id: [3u8; 16],
                outcome: crate::dm::DmAckOutcome::Accepted,
            }),
            signature: Vec::new(),
            origin_attestation: None,
        }
    }

    fn sign_envelope(envelope: &mut DmEnvelope, sender_kp: &AgentKeypair) {
        let signed = envelope.signed_bytes().expect("signed_bytes");
        let sig = ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(
            sender_kp.secret_key(),
            &signed,
        )
        .expect("sign");
        envelope.signature = sig.as_bytes().to_vec();
    }

    struct InboxHarness {
        /// Keeps the durable-ACK worker alive for the harness's lifetime.
        /// Dropping it closes the queue and every v2 ACK would fail to
        /// schedule, which would look like a protocol bug in every test.
        _ack_worker: JoinHandle<()>,
        pipeline: InboxPipeline,
        recipient_agent_id: AgentId,
        recipient_kem: Arc<AgentKemKeypair>,
        receiver: crate::direct::DirectMessageReceiver,
        _tempdir: tempfile::TempDir,
    }

    async fn make_inbox_harness(
        sender: &AgentKeypair,
        authenticated_machine: Option<MachineId>,
        revoked_machine: Option<&MachineKeypair>,
    ) -> InboxHarness {
        make_inbox_harness_with_hedge(sender, authenticated_machine, revoked_machine, None).await
    }

    async fn make_inbox_harness_with_hedge(
        sender: &AgentKeypair,
        authenticated_machine: Option<MachineId>,
        revoked_machine: Option<&MachineKeypair>,
        direct_hedge: Option<Arc<dyn DirectAckHedge>>,
    ) -> InboxHarness {
        make_inbox_harness_with_hedge_options(
            sender,
            authenticated_machine,
            revoked_machine,
            direct_hedge,
            false,
        )
        .await
    }

    async fn make_inbox_harness_with_hedge_options(
        sender: &AgentKeypair,
        authenticated_machine: Option<MachineId>,
        revoked_machine: Option<&MachineKeypair>,
        direct_hedge: Option<Arc<dyn DirectAckHedge>>,
        skip_legacy_bus: bool,
    ) -> InboxHarness {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let mut contacts = ContactStore::new(tempdir.path().join("contacts.json"));
        contacts.set_trust(&sender.agent_id(), TrustLevel::Trusted);

        let recipient = AgentKeypair::generate().expect("recipient keygen");
        let recipient_agent_id = recipient.agent_id();
        let recipient_machine_id = MachineId([0xCC; 32]);
        let recipient_kem = Arc::new(AgentKemKeypair::generate().expect("recipient KEM"));
        let dm = Arc::new(DirectMessaging::new());
        let receiver = dm.subscribe();
        let node = Arc::new(
            NetworkNode::new(test_network_config(), None, None)
                .await
                .expect("network node"),
        );
        // Production shape: the pubsub signs with the same agent key the
        // pipeline signs ACK envelopes with. The ACK-route tests read back
        // publications through the same verified sender path.
        let signing = Arc::new(SigningContext::from_keypair(&recipient));
        let pubsub = Arc::new(PubSubManager::new(node, Arc::clone(&signing)).expect("pubsub"));
        let authenticated_machine_bindings =
            Arc::new(RwLock::new(AuthenticatedMachineBindingCache::default()));
        if let Some(machine_id) = authenticated_machine {
            record_authenticated_machine_binding(
                &authenticated_machine_bindings,
                sender.agent_id(),
                machine_id,
                100,
            )
            .await;
        }

        let mut revocation_set = RevocationSet::new();
        if let Some(machine) = revoked_machine {
            let record = crate::revocation::RevocationRecord::sign(
                crate::revocation::RevokedSubject::Machine(machine.machine_id()),
                machine.public_key(),
                machine.secret_key(),
                now_unix_ms() / 1000,
                Some("compromised machine".to_string()),
            )
            .expect("sign machine revocation");
            revocation_set
                .verify_and_insert(record, None)
                .expect("insert machine revocation");
        }

        let (ack_publisher, ack_worker) = spawn_durable_ack_publisher(
            Arc::clone(&pubsub),
            Arc::clone(&dm),
            direct_hedge,
            skip_legacy_bus,
            recipient_agent_id,
        );
        let pipeline = InboxPipeline {
            pubsub,
            signing,
            self_agent_id: recipient_agent_id,
            self_machine_id: recipient_machine_id,
            machine_keypair: Arc::new(
                MachineKeypair::generate().expect("recipient machine keygen"),
            ),
            kem_keypair: Arc::clone(&recipient_kem),
            dm,
            contacts: Arc::new(RwLock::new(contacts)),
            inflight: Arc::new(InFlightAcks::new()),
            cache: Arc::new(RecentDeliveryCache::with_defaults()),
            silent_reject: true,
            typed_payload_routes: Vec::new(),
            share_grant_gate: None,
            owner_trust: None,
            discovery_cache: None,
            dm_requests: None,
            stranger_rate_limiter: Arc::new(
                crate::dm_requests::DualTokenBucketLimiter::stranger_dm_default(),
            ),
            plumbing_validator: None,
            revocation_set: Arc::new(RwLock::new(revocation_set)),
            move_state: Arc::new(RwLock::new(crate::key_move::MoveState::new())),
            authenticated_machine_bindings,
            history: None,
            ack_publisher,
            direct_peer: None,
            unattested_revocation_warn: std::sync::Arc::new(std::sync::Mutex::new(
                UnattestedWarnLog::default(),
            )),
            unattested_overflow_warn: std::sync::Arc::new(std::sync::Mutex::new(
                UnattestedWarnLog::default(),
            )),
            #[cfg(test)]
            decrypt_attempts: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };

        InboxHarness {
            _ack_worker: ack_worker,
            pipeline,
            recipient_agent_id,
            recipient_kem,
            receiver,
            _tempdir: tempdir,
        }
    }

    struct SpawnedInboxService {
        pubsub: Arc<PubSubManager>,
        self_agent_id: AgentId,
        service: DmInboxService,
        _tempdir: tempfile::TempDir,
    }

    async fn spawn_inbox_service_for_bus_control(skip_legacy_bus: bool) -> SpawnedInboxService {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let recipient = AgentKeypair::generate().expect("recipient keygen");
        let self_agent_id = recipient.agent_id();
        let node = Arc::new(
            NetworkNode::new(test_network_config(), None, None)
                .await
                .expect("network node"),
        );
        let signing = Arc::new(SigningContext::from_keypair(&recipient));
        let pubsub = Arc::new(PubSubManager::new(node, Arc::clone(&signing)).expect("pubsub"));
        let service = DmInboxService::spawn_with_hedge_options(
            Arc::clone(&pubsub),
            signing,
            self_agent_id,
            MachineId([0xEE; 32]),
            Arc::new(MachineKeypair::generate().expect("machine keygen")),
            Arc::new(AgentKemKeypair::generate().expect("recipient KEM")),
            Arc::new(DirectMessaging::new()),
            Arc::new(RwLock::new(ContactStore::new(
                tempdir.path().join("contacts.json"),
            ))),
            Arc::new(InFlightAcks::new()),
            Arc::new(RecentDeliveryCache::with_defaults()),
            DmInboxConfig::default(),
            Arc::new(RwLock::new(RevocationSet::new())),
            Arc::new(RwLock::new(crate::key_move::MoveState::new())),
            Arc::new(RwLock::new(AuthenticatedMachineBindingCache::default())),
            None,
            None,
            skip_legacy_bus,
        )
        .await
        .expect("inbox service spawns");
        SpawnedInboxService {
            pubsub,
            self_agent_id,
            service,
            _tempdir: tempdir,
        }
    }

    /// Build a signed-but-unattested payload envelope, simulating a
    /// pre-#213 (legacy) sender: agent signature only, no origin attestation.
    /// The trust/origin/revocation regression suite below is about the gates
    /// that run before any protocol version matters, so it builds v1
    /// envelopes: these tests predate DM v2 and only became v2 incidentally
    /// when slice 1 raised `DM_PROTOCOL_VERSION` to the durable-ACK ceiling.
    /// The durable path has its own envelopes via `durable_payload_message`.
    fn craft_unsigned_payload_envelope(
        harness: &InboxHarness,
        sender: &AgentKeypair,
        claimed_machine: MachineId,
        request_byte: u8,
    ) -> DmEnvelope {
        craft_unsigned_payload_envelope_versioned(
            harness,
            sender,
            claimed_machine,
            request_byte,
            DM_PROTOCOL_V1,
            b"security regression payload".to_vec(),
        )
    }

    fn craft_unsigned_payload_envelope_versioned(
        harness: &InboxHarness,
        sender: &AgentKeypair,
        claimed_machine: MachineId,
        request_byte: u8,
        protocol_version: u16,
        application_payload: Vec<u8>,
    ) -> DmEnvelope {
        let created_at = now_unix_ms();
        let expires_at = created_at + 60_000;
        let body = EnvelopeBuilder::build_payload_body_versioned_ref(
            protocol_version,
            &[request_byte; 16],
            sender.agent_id().as_bytes(),
            claimed_machine.as_bytes(),
            harness.recipient_agent_id.as_bytes(),
            created_at,
            expires_at,
            &application_payload,
            None,
            &harness.recipient_kem.public_bytes,
        )
        .expect("build payload body");
        DmEnvelope {
            protocol_version,
            request_id: [request_byte; 16],
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *claimed_machine.as_bytes(),
            recipient_agent_id: *harness.recipient_agent_id.as_bytes(),
            created_at_unix_ms: created_at,
            expires_at_unix_ms: expires_at,
            body,
            signature: Vec::new(),
            origin_attestation: None,
        }
    }

    fn sign_envelope_with_agent(envelope: &mut DmEnvelope, sender: &AgentKeypair) {
        let signed = envelope.signed_bytes().expect("signed_bytes");
        let sig =
            ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(sender.secret_key(), &signed)
                .expect("agent sign");
        envelope.signature = sig.as_bytes().to_vec();
    }

    fn wrap_in_pubsub(
        harness: &InboxHarness,
        sender: &AgentKeypair,
        envelope: &DmEnvelope,
    ) -> PubSubMessage {
        PubSubMessage {
            topic: DmInboxService::inbox_topic_name(&harness.recipient_agent_id),
            payload: Bytes::from(envelope.to_wire_bytes().expect("encode envelope")),
            sender: Some(sender.agent_id()),
            sender_public_key: Some(sender.public_key().as_bytes().to_vec()),
            verified: true,
            trust_level: Some(TrustLevel::Trusted),
            raw_envelope: None,
        }
    }

    /// Legacy (pre-#213) sender: signed envelope, NO origin attestation.
    fn payload_message(
        harness: &InboxHarness,
        sender: &AgentKeypair,
        claimed_machine: MachineId,
        request_byte: u8,
    ) -> PubSubMessage {
        let mut envelope =
            craft_unsigned_payload_envelope(harness, sender, claimed_machine, request_byte);
        sign_envelope_with_agent(&mut envelope, sender);
        wrap_in_pubsub(harness, sender, &envelope)
    }

    /// Legacy ACK: agent-signed, no origin attestation.
    fn unattested_ack_message(
        harness: &InboxHarness,
        sender: &AgentKeypair,
        claimed_machine: MachineId,
        request_byte: u8,
    ) -> PubSubMessage {
        let created_at_unix_ms = now_unix_ms();
        let mut envelope = DmEnvelope {
            protocol_version: DM_PROTOCOL_V1,
            request_id: [request_byte; 16],
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *claimed_machine.as_bytes(),
            recipient_agent_id: *harness.recipient_agent_id.as_bytes(),
            created_at_unix_ms,
            expires_at_unix_ms: created_at_unix_ms + 60_000,
            body: DmBody::Ack(crate::dm::DmAckBody {
                acks_request_id: [request_byte; 16],
                outcome: DmAckOutcome::Accepted,
            }),
            signature: Vec::new(),
            origin_attestation: None,
        };
        sign_envelope_with_agent(&mut envelope, sender);
        wrap_in_pubsub(harness, sender, &envelope)
    }

    /// Attested ACK. `machine` signs the origin. No waiter is registered here.
    fn attested_ack_message(
        harness: &InboxHarness,
        sender: &AgentKeypair,
        machine: &MachineKeypair,
        request_byte: u8,
    ) -> PubSubMessage {
        let created_at_unix_ms = now_unix_ms();
        let mut envelope = DmEnvelope {
            protocol_version: DM_PROTOCOL_V1,
            request_id: [request_byte; 16],
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *machine.machine_id().as_bytes(),
            recipient_agent_id: *harness.recipient_agent_id.as_bytes(),
            created_at_unix_ms,
            expires_at_unix_ms: created_at_unix_ms + 60_000,
            body: DmBody::Ack(crate::dm::DmAckBody {
                acks_request_id: [request_byte; 16],
                outcome: DmAckOutcome::Accepted,
            }),
            signature: Vec::new(),
            origin_attestation: None,
        };
        sign_envelope_with_agent(&mut envelope, sender);
        let mut attestation =
            DmOriginAttestation::for_envelope(&envelope, machine.public_key().as_bytes().to_vec());
        attestation.sign(machine).expect("machine attest");
        envelope.origin_attestation = Some(attestation);
        wrap_in_pubsub(harness, sender, &envelope)
    }

    /// #213 sender: signed envelope WITH a valid origin attestation from
    /// `machine` (which therefore owns `sender_machine_id`).
    fn attested_payload_message(
        harness: &InboxHarness,
        sender: &AgentKeypair,
        machine: &MachineKeypair,
        request_byte: u8,
    ) -> PubSubMessage {
        attested_payload_message_at(harness, sender, machine, request_byte, now_unix_ms())
    }

    /// Same as [`attested_payload_message`], with an explicit `created_at`.
    /// The binding cache orders updates by `created_at / 1000`.
    fn attested_payload_message_at(
        harness: &InboxHarness,
        sender: &AgentKeypair,
        machine: &MachineKeypair,
        request_byte: u8,
        created_at_unix_ms: u64,
    ) -> PubSubMessage {
        let body = EnvelopeBuilder::build_payload_body(
            &[request_byte; 16],
            sender.agent_id().as_bytes(),
            harness.recipient_agent_id.as_bytes(),
            created_at_unix_ms,
            b"security regression payload".to_vec(),
            None,
            &harness.recipient_kem.public_bytes,
        )
        .expect("build payload body");
        let mut envelope = DmEnvelope {
            protocol_version: DM_PROTOCOL_V1,
            request_id: [request_byte; 16],
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *machine.machine_id().as_bytes(),
            recipient_agent_id: *harness.recipient_agent_id.as_bytes(),
            created_at_unix_ms,
            expires_at_unix_ms: created_at_unix_ms + 60_000,
            body,
            signature: Vec::new(),
            origin_attestation: None,
        };
        sign_envelope_with_agent(&mut envelope, sender);
        let mut attestation =
            DmOriginAttestation::for_envelope(&envelope, machine.public_key().as_bytes().to_vec());
        attestation.sign(machine).expect("machine attest");
        envelope.origin_attestation = Some(attestation);
        wrap_in_pubsub(harness, sender, &envelope)
    }

    // ── ADR 0030 §1 receiver durable path ─────────────────────────────

    /// Start a real history service in the harness tempdir and attach its
    /// handle to the pipeline. The service is returned so a test can shut the
    /// writer down mid-flight to force a commit failure.
    fn attach_history(harness: &mut InboxHarness) -> crate::history::HistoryService {
        let config = crate::history::HistoryConfig {
            db_path: Some(harness._tempdir.path().join("history.db")),
            ..crate::history::HistoryConfig::daemon_default()
        };
        let service = crate::history::HistoryService::start(&config, harness._tempdir.path())
            .expect("history service");
        harness.pipeline.history = Some(service.handle());
        service
    }

    /// A signed v2 (durable) payload envelope carrying `application_payload`.
    fn durable_payload_message(
        harness: &InboxHarness,
        sender: &AgentKeypair,
        claimed_machine: MachineId,
        request_byte: u8,
        application_payload: &[u8],
    ) -> PubSubMessage {
        let mut envelope = craft_unsigned_payload_envelope_versioned(
            harness,
            sender,
            claimed_machine,
            request_byte,
            DM_PROTOCOL_DURABLE_ACK,
            application_payload.to_vec(),
        );
        sign_envelope_with_agent(&mut envelope, sender);
        wrap_in_pubsub(harness, sender, &envelope)
    }

    /// #1109: the real durable receiver path, for sender-side tests
    /// outside this module (the queued direct-send worker).
    pub(crate) struct DurableReceiverFixture {
        harness: InboxHarness,
        _history: crate::history::HistoryService,
        sender: AgentKeypair,
        machine: MachineId,
    }

    impl DurableReceiverFixture {
        pub(crate) async fn new() -> Self {
            let sender = test_keypair();
            let machine = MachineId([0xE1; 32]);
            let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
            let history = attach_history(&mut harness);
            Self {
                harness,
                _history: history,
                sender,
                machine,
            }
        }

        /// Run `payload` under `request_id` through the receiver's durable
        /// path (replay binding check, history commit, dispatch, ACK). True
        /// when the receiver ACKs it as accepted.
        pub(crate) async fn deliver(&self, request_id: [u8; 16], payload: &[u8]) -> bool {
            self.deliver_with_created_at(request_id, payload, now_unix_ms())
                .await
        }

        pub(crate) async fn deliver_with_created_at(
            &self,
            request_id: [u8; 16],
            payload: &[u8],
            created_at_unix_ms: u64,
        ) -> bool {
            let mut envelope = craft_unsigned_payload_envelope_versioned(
                &self.harness,
                &self.sender,
                self.machine,
                0,
                DM_PROTOCOL_DURABLE_ACK,
                payload.to_vec(),
            );
            envelope.request_id = request_id;
            envelope.created_at_unix_ms = created_at_unix_ms;
            sign_envelope_with_agent(&mut envelope, &self.sender);
            let decision = self
                .harness
                .pipeline
                .handle_payload_durable(
                    envelope,
                    payload.to_vec(),
                    TrustDecision::Accept,
                    self.machine,
                    true,
                    self.sender.public_key().as_bytes().to_vec(),
                    false,
                )
                .await;
            matches!(decision, DurableAckDecision::Acked { accepted: true, .. })
        }

        pub(crate) fn committed_records(
            &self,
            request_id: [u8; 16],
        ) -> Vec<crate::history::StoredRecord> {
            self._history
                .handle()
                .store()
                .find_by_logical_request(
                    &hex::encode(self.sender.agent_id().as_bytes()),
                    request_id,
                )
                .expect("logical request lookup")
        }

        /// Messages the receiver dispatched to its subscribers so far.
        pub(crate) fn drain_dispatched(&mut self) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            while let Some(message) = self.harness.receiver.try_recv() {
                out.push(message.payload);
            }
            out
        }
    }

    pub(crate) fn build_inbound_dm_history_record_for_test(
        sender: &AgentKeypair,
        sender_machine_id: MachineId,
        request_id: [u8; 16],
        outer_created_at_unix_ms: u64,
        application_payload: &[u8],
    ) -> crate::history::HistoryRecord {
        let recipient_kp = test_keypair();
        let recipient_kem =
            crate::groups::kem_envelope::AgentKemKeypair::generate().expect("kem keypair");
        let expires_at = outer_created_at_unix_ms + 60_000;
        let body = EnvelopeBuilder::build_payload_body_versioned_ref(
            DM_PROTOCOL_DURABLE_ACK,
            &request_id,
            sender.agent_id().as_bytes(),
            sender_machine_id.as_bytes(),
            recipient_kp.agent_id().as_bytes(),
            outer_created_at_unix_ms,
            expires_at,
            application_payload,
            None,
            &recipient_kem.public_bytes,
        )
        .expect("build payload body");
        let mut envelope = DmEnvelope {
            protocol_version: DM_PROTOCOL_DURABLE_ACK,
            request_id,
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *sender_machine_id.as_bytes(),
            recipient_agent_id: *recipient_kp.agent_id().as_bytes(),
            created_at_unix_ms: outer_created_at_unix_ms,
            expires_at_unix_ms: expires_at,
            body,
            signature: Vec::new(),
            origin_attestation: None,
        };
        sign_envelope_with_agent(&mut envelope, sender);
        inbound_dm_history_record(
            &envelope,
            application_payload,
            sender_machine_id,
            sender.public_key().as_bytes(),
            false,
        )
        .expect("history record ok")
        .expect("durable payload")
    }

    fn committed_rows(
        history: &crate::history::HistoryHandle,
        sender: &AgentKeypair,
        request_byte: u8,
    ) -> Vec<crate::history::StoredRecord> {
        history
            .store()
            .find_by_logical_request(
                &hex::encode(sender.agent_id().as_bytes()),
                [request_byte; 16],
            )
            .expect("logical request lookup")
    }

    /// ADR 0030 §1: the ACK exists only because the commit succeeded. With the
    /// writer stopped the commit cannot succeed, so no ACK may be emitted —
    /// and crucially it must NOT degrade to a v1 ACK, which would hand the
    /// sender a weaker receipt it cannot tell apart from the durable one.
    #[tokio::test]
    async fn durable_ack_is_withheld_when_history_commit_fails() {
        let sender = test_keypair();
        let machine = MachineId([0xD1; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let service = attach_history(&mut harness);
        let history = harness.pipeline.history.clone().expect("history handle");

        // Stop the writer thread; the retained handle now fails every commit.
        service.shutdown().await;

        let message = durable_payload_message(&harness, &sender, machine, 0x51, b"durable hello");
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        assert!(
            committed_rows(&history, &sender, 0x51).is_empty(),
            "a failed commit must leave no durable row"
        );
        assert!(
            harness
                .pipeline
                .cache
                .lookup(&crate::dm::DedupeKey::new(
                    *sender.agent_id().as_bytes(),
                    [0x51; 16]
                ))
                .is_none(),
            "a withheld ACK must not publish a completion into the replay cache"
        );
    }

    /// The same ordering asserted directly on the durable path's decision, so
    /// "no ACK" is a checked outcome rather than an absence inferred from
    /// side effects.
    #[tokio::test]
    async fn durable_path_reports_withheld_ack_on_commit_failure() {
        let sender = test_keypair();
        let machine = MachineId([0xD2; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let service = attach_history(&mut harness);
        service.shutdown().await;

        let mut envelope = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x52,
            DM_PROTOCOL_DURABLE_ACK,
            b"durable hello".to_vec(),
        );
        sign_envelope_with_agent(&mut envelope, &sender);

        let decision = harness
            .pipeline
            .handle_payload_durable(
                envelope,
                b"durable hello".to_vec(),
                TrustDecision::Accept,
                machine,
                true,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;

        assert_eq!(decision, DurableAckDecision::Withheld("commit_failed"));
    }

    /// ADR 0080 §4 on the GOSSIP v1 path: a #1003 grant-revocation push on
    /// a daemon with the DEFAULT inbox config — no typed routes, as in a
    /// library embedder or the startup window — must reach neither the
    /// generic subscribers nor the dedupe/ACK path. RED without the
    /// gossip-path push-prefix drop: the payload is broadcast as an
    /// ordinary DM.
    #[tokio::test]
    async fn gossip_v1_production_prefix_without_route_is_dropped() {
        let sender = test_keypair();
        let machine = MachineId([0xE1; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        assert!(
            harness.pipeline.typed_payload_routes.is_empty(),
            "default config: no routes"
        );

        let mut payload = crate::revocation_push::GRANT_REVOCATION_PUSH_PREFIX.to_vec();
        payload.extend_from_slice(b"push-record-bytes");
        let mut envelope = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x81,
            DM_PROTOCOL_V1,
            payload.clone(),
        );
        sign_envelope_with_agent(&mut envelope, &sender);
        let key = envelope.dedupe_key();
        let body = match envelope.body.clone() {
            DmBody::Payload(p) => p,
            _ => panic!("payload body"),
        };
        harness
            .pipeline
            .handle_payload(
                envelope,
                body,
                machine,
                PayloadOrigin::Retained,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert!(
            harness.pipeline.cache.lookup(&key).is_none(),
            "dropped before the dedupe claim: a retry still lands once the route exists"
        );

        // Control: an ordinary payload through the same inbox IS delivered.
        let ordinary = b"ordinary gossip DM".to_vec();
        let mut envelope = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x82,
            DM_PROTOCOL_V1,
            ordinary.clone(),
        );
        sign_envelope_with_agent(&mut envelope, &sender);
        let body = match envelope.body.clone() {
            DmBody::Payload(p) => p,
            _ => panic!("payload body"),
        };
        harness
            .pipeline
            .handle_payload(
                envelope,
                body,
                machine,
                PayloadOrigin::Retained,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;
        let shown = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("delivery wait")
            .expect("ordinary DM delivered");
        assert_eq!(shown.payload, ordinary);
    }

    /// #2879: a typing indicator that arrives over gossip is dropped on both
    /// protocol versions: no delivery, no typing event, no dedupe or ACK
    /// state, and no history row.
    #[tokio::test]
    async fn gossip_typing_indicator_is_dropped_without_ack_or_history() {
        let sender = test_keypair();
        let machine = MachineId([0xE7; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        let history = harness.pipeline.history.clone().expect("history handle");
        let mut typing = harness.pipeline.dm.subscribe_typing();

        for (seed, version) in [(0x91, DM_PROTOCOL_V1), (0x92, DM_PROTOCOL_DURABLE_ACK)] {
            let mut envelope = craft_unsigned_payload_envelope_versioned(
                &harness,
                &sender,
                machine,
                seed,
                version,
                crate::typing::encode_typing(true),
            );
            sign_envelope_with_agent(&mut envelope, &sender);
            let key = envelope.dedupe_key();
            let body = match envelope.body.clone() {
                DmBody::Payload(p) => p,
                _ => panic!("payload body"),
            };
            harness
                .pipeline
                .handle_payload(
                    envelope,
                    body,
                    machine,
                    PayloadOrigin::Retained,
                    sender.public_key().as_bytes().to_vec(),
                    false,
                )
                .await;
            assert_no_delivery(&mut harness.receiver).await;
            assert!(typing.try_recv().is_err());
            assert!(harness.pipeline.cache.lookup(&key).is_none());
            assert!(committed_rows(&history, &sender, seed).is_empty());
        }
    }

    /// ADR 0080 §4 on the GOSSIP v2-durable path: the same ownership — with
    /// no registered route the push payload is withheld before DM history
    /// and the generic subscribers, like any other refusal (the sender
    /// keeps its bounded retry). RED without the durable-path drop: a
    /// committed DM-history row and a generic broadcast. ONLY the push
    /// prefix is owned this way; see the validator-refused tests below.
    #[tokio::test]
    async fn gossip_v2_production_prefix_without_route_is_withheld() {
        let sender = test_keypair();
        let machine = MachineId([0xE2; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        let history = harness.pipeline.history.clone().expect("history handle");
        assert!(harness.pipeline.typed_payload_routes.is_empty());

        let mut payload = crate::revocation_push::GRANT_REVOCATION_PUSH_PREFIX.to_vec();
        payload.extend_from_slice(b"push-record-bytes");
        let mut envelope = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x83,
            DM_PROTOCOL_DURABLE_ACK,
            payload.clone(),
        );
        sign_envelope_with_agent(&mut envelope, &sender);
        let decision = harness
            .pipeline
            .handle_payload_durable(
                envelope,
                payload,
                TrustDecision::Accept,
                machine,
                true,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;
        assert_eq!(
            decision,
            DurableAckDecision::Withheld("push_prefix_unrouted")
        );
        assert_no_delivery(&mut harness.receiver).await;
        assert!(
            committed_rows(&history, &sender, 0x83).is_empty(),
            "no DM-history row for an unrouted production typed frame"
        );
    }

    /// #2477 Slice 2: an unrouted `CERT_DISCLOSURE_V1_PREFIX` durable gossip DM
    /// is withheld before DM history and generic subscribers; registering the
    /// durable typed route advertises bit 29 and delivers the payload to the
    /// handler without touching DM history or generic subscribers.
    #[tokio::test]
    async fn gossip_v2_cert_disclosure_without_route_is_withheld_and_with_route_dispatches() {
        let sender = test_keypair();
        let machine = MachineId([0xE4; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        let history = harness.pipeline.history.clone().expect("history handle");
        assert!(harness.pipeline.typed_payload_routes.is_empty());

        let mut payload = x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX.to_vec();
        payload.extend_from_slice(b"cert-disclosure-wire-bytes");
        let mut env_unrouted = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x84,
            DM_PROTOCOL_DURABLE_ACK,
            payload.clone(),
        );
        sign_envelope_with_agent(&mut env_unrouted, &sender);
        let decision = harness
            .pipeline
            .handle_payload_durable(
                env_unrouted,
                payload.clone(),
                TrustDecision::Unknown,
                machine,
                true,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;
        assert_eq!(
            decision,
            DurableAckDecision::Withheld("push_prefix_unrouted")
        );
        assert_no_delivery(&mut harness.receiver).await;
        assert!(committed_rows(&history, &sender, 0x84).is_empty());

        // Now register the durable typed route and confirm dispatch + bit 29.
        let (tx, mut rx) = mpsc::channel::<DmTypedPayload>(4);
        let cfg = DmInboxConfig::default().with_durable_typed_payload_route(
            x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX,
            tx,
        );
        let advertised = crate::dm::CapabilityRegistry::advertised(
            cfg.typed_payload_routes.iter().map(|r| r.prefix.as_slice()),
        );
        assert!(advertised.supports(crate::dm::CapabilityRegistry::CERT_DISCLOSURE_V1));
        harness.pipeline.typed_payload_routes = cfg.typed_payload_routes;

        let expected_sender = sender.agent_id();
        let consumer = tokio::spawn(async move {
            let typed = rx.recv().await.expect("routed disclosure");
            assert_eq!(typed.sender, expected_sender);
            assert!(typed.verified);
            typed
                .completion
                .expect("durable completion")
                .send(Ok(DmTypedPayloadCompletion::Inserted))
                .expect("send completion");
        });

        let mut env_routed = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x85,
            DM_PROTOCOL_DURABLE_ACK,
            payload.clone(),
        );
        sign_envelope_with_agent(&mut env_routed, &sender);
        let routed_decision = harness
            .pipeline
            .handle_payload_durable(
                env_routed,
                payload,
                TrustDecision::Unknown,
                machine,
                true,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;
        consumer.await.expect("consumer task");
        assert_eq!(
            routed_decision,
            DurableAckDecision::Acked {
                protocol_version: DM_PROTOCOL_DURABLE_ACK,
                accepted: true,
            }
        );
        assert_no_delivery(&mut harness.receiver).await;
        assert!(committed_rows(&history, &sender, 0x85).is_empty());
    }

    /// Round 6 (David: "Fold into #1829"): the gossip drop owns ONLY the
    /// push prefix. A frame that a registered VALIDATED route refused —
    /// here a production prefix whose validator returns false, e.g. a
    /// signed non-predecessor event — keeps the documented generic path on
    /// gossip v1: delivered to subscribers (the history row marks the
    /// refused prefix). RED against the round-5 drop, which swallowed every
    /// production prefix and silently dropped such user DMs.
    #[tokio::test]
    async fn gossip_v1_validator_refused_production_frame_still_delivered() {
        let sender = test_keypair();
        let machine = MachineId([0xE3; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let (tx, mut typed_rx) = mpsc::channel::<DmTypedPayload>(4);
        harness.pipeline.typed_payload_routes = vec![DmTypedPayloadRoute {
            prefix: b"X0X-GROUP-PREDECESSOR-RELAY-V1\n".to_vec(),
            sender: tx,
            durable_completion: false,
            validator: Some(|_| false),
        }];

        let payload = b"X0X-GROUP-PREDECESSOR-RELAY-V1\nnot-a-predecessor-event".to_vec();
        let mut envelope = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x84,
            DM_PROTOCOL_V1,
            payload.clone(),
        );
        sign_envelope_with_agent(&mut envelope, &sender);
        let body = match envelope.body.clone() {
            DmBody::Payload(p) => p,
            _ => panic!("payload body"),
        };
        harness
            .pipeline
            .handle_payload(
                envelope,
                body,
                machine,
                PayloadOrigin::Retained,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;
        assert!(
            typed_rx.try_recv().is_err(),
            "the validator refused it: never on the typed route"
        );
        let shown = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("delivery wait")
            .expect("validator-refused frame stays on the generic DM path");
        assert_eq!(shown.payload, payload);
    }

    /// Round 6: the v2-durable twin — a validator-refused production-prefix
    /// frame keeps the generic durable path (dispatched to subscribers,
    /// committed, Acked), instead of being withheld until the sender's
    /// retries expire. RED against the round-5 drop.
    #[tokio::test]
    async fn gossip_v2_validator_refused_production_frame_still_delivered() {
        let sender = test_keypair();
        let machine = MachineId([0xE4; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        let (tx, mut typed_rx) = mpsc::channel::<DmTypedPayload>(4);
        harness.pipeline.typed_payload_routes = vec![DmTypedPayloadRoute {
            prefix: b"X0X-GROUP-PREDECESSOR-RELAY-V1\n".to_vec(),
            sender: tx,
            durable_completion: false,
            validator: Some(|_| false),
        }];

        let payload = b"X0X-GROUP-PREDECESSOR-RELAY-V1\nnot-a-predecessor-event".to_vec();
        let mut envelope = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x85,
            DM_PROTOCOL_DURABLE_ACK,
            payload.clone(),
        );
        sign_envelope_with_agent(&mut envelope, &sender);
        let decision = harness
            .pipeline
            .handle_payload_durable(
                envelope,
                payload.clone(),
                TrustDecision::Accept,
                machine,
                true,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;
        assert_eq!(
            decision,
            DurableAckDecision::Acked {
                protocol_version: DM_PROTOCOL_DURABLE_ACK,
                accepted: true,
            },
            "a validator-refused frame keeps the generic durable path"
        );
        assert!(typed_rx.try_recv().is_err());
        let shown = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("delivery wait")
            .expect("validator-refused frame delivered to subscribers");
        assert_eq!(shown.payload, payload);
    }

    /// Happy path: commit lands first, then a v2-stamped ACK, and the schema
    /// v4 columns are populated — they are what makes the restart-spanning
    /// lookup in step 3 possible at all.
    #[tokio::test]
    async fn durable_path_commits_before_acking_and_stamps_v2() {
        let sender = test_keypair();
        let machine = MachineId([0xD3; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        let history = harness.pipeline.history.clone().expect("history handle");

        let mut envelope = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x53,
            DM_PROTOCOL_DURABLE_ACK,
            b"durable hello".to_vec(),
        );
        sign_envelope_with_agent(&mut envelope, &sender);

        let decision = harness
            .pipeline
            .handle_payload_durable(
                envelope,
                b"durable hello".to_vec(),
                TrustDecision::Accept,
                machine,
                true,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;

        assert_eq!(
            decision,
            DurableAckDecision::Acked {
                protocol_version: DM_PROTOCOL_DURABLE_ACK,
                accepted: true,
            }
        );

        let rows = committed_rows(&history, &sender, 0x53);
        assert_eq!(rows.len(), 1, "exactly one durable row per logical request");
        assert_eq!(rows[0].record.payload, b"durable hello".to_vec());
        assert_eq!(
            rows[0].record.ingress_sender_agent.as_deref(),
            Some(hex::encode(sender.agent_id().as_bytes()).as_str()),
            "schema v4 ingress_sender_agent must be written"
        );
        assert_eq!(
            rows[0].record.logical_request_id,
            Some([0x53; 16]),
            "schema v4 logical_request_id must be written"
        );
    }

    /// ADR 0030 §1 step 2: a replayed logical request is re-ACKed from the
    /// binding, never dispatched or committed a second time.
    #[tokio::test]
    async fn durable_replay_rebinds_instead_of_committing_twice() {
        let sender = test_keypair();
        let machine = MachineId([0xD4; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        let history = harness.pipeline.history.clone().expect("history handle");

        for _ in 0..2 {
            let message =
                durable_payload_message(&harness, &sender, machine, 0x54, b"durable hello");
            harness
                .pipeline
                .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
                .await;
        }

        let rows = committed_rows(&history, &sender, 0x54);
        assert_eq!(
            rows.len(),
            1,
            "a replayed logical request must not commit a second durable row"
        );
    }

    /// ADR 0030 §1 step 2: the binding is over the accepted bytes, so the
    /// same request id carrying different content is refused rather than
    /// re-ACKed as the original delivery.
    #[tokio::test]
    async fn durable_replay_with_different_bytes_is_refused() {
        let sender = test_keypair();
        let machine = MachineId([0xD5; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);

        let first = durable_payload_message(&harness, &sender, machine, 0x55, b"original bytes");
        harness
            .pipeline
            .handle_incoming(first, false, crate::dm::DmAckIngress::Subscription)
            .await;

        let mut envelope = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x55,
            DM_PROTOCOL_DURABLE_ACK,
            b"different bytes".to_vec(),
        );
        sign_envelope_with_agent(&mut envelope, &sender);
        let decision = harness
            .pipeline
            .handle_payload_durable(
                envelope,
                b"different bytes".to_vec(),
                TrustDecision::Accept,
                machine,
                true,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;

        assert_eq!(
            decision,
            DurableAckDecision::Acked {
                protocol_version: DM_PROTOCOL_DURABLE_ACK,
                accepted: false,
            },
            "a rebound logical request must be refused, not accepted"
        );
    }

    /// Subscribe to the topic ACKs for `sender` land on, so a test can assert
    /// the outcome the receiver actually put on the wire. `DurableAckDecision`
    /// records only *that* a refusal was ACKed; which refusal it was is the
    /// whole product contract, and it is only observable here.
    async fn watch_acks_to(harness: &InboxHarness, sender: &AgentKeypair) -> Subscription {
        harness
            .pipeline
            .pubsub
            .subscribe_topic_id(
                DmInboxService::inbox_topic_name(&sender.agent_id()),
                dm_inbox_topic(&sender.agent_id()),
            )
            .await
    }

    async fn next_ack_outcome(subscription: &mut Subscription) -> DmAckOutcome {
        let message = tokio::time::timeout(Duration::from_secs(5), subscription.recv())
            .await
            .expect("an ACK must be published within the timeout")
            .expect("ACK subscription closed before an ACK arrived");
        let envelope =
            DmEnvelope::from_wire_bytes(&message.payload).expect("ACK envelope should decode");
        match envelope.body {
            DmBody::Ack(ack) => ack.outcome,
            other => panic!("expected an ACK envelope, got {other:?}"),
        }
    }

    /// ADR 0030 slice 4 rebind. Both binding-conflict sites answered
    /// `AckSemanticsUnavailable` until `IdempotencyConflict` existed, which
    /// told a product "the peer needs upgrading" when the truth was "your
    /// client reused an idempotency key for different bytes". The two errors
    /// prescribe opposite repairs — retry-later versus never-retry-these-bytes
    /// — so conflating them is a user-visible defect, not a naming quibble.
    #[tokio::test]
    async fn a_rebound_logical_request_is_answered_idempotency_conflict() {
        let sender = test_keypair();
        let machine = MachineId([0xD6; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        let mut acks = watch_acks_to(&harness, &sender).await;

        let first = durable_payload_message(&harness, &sender, machine, 0x56, b"original bytes");
        harness
            .pipeline
            .handle_incoming(first, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_eq!(
            next_ack_outcome(&mut acks).await,
            DmAckOutcome::Accepted,
            "the first delivery is a normal durable acceptance"
        );

        // Replay-cache binding check: the id is still hot in memory.
        let rebound = durable_payload_message(&harness, &sender, machine, 0x56, b"different bytes");
        harness
            .pipeline
            .handle_incoming(rebound, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let hot = next_ack_outcome(&mut acks).await;
        assert!(
            matches!(hot, DmAckOutcome::IdempotencyConflict { .. }),
            "a hot rebind must be an idempotency conflict, not a capability gap: {hot:?}"
        );

        // Restart: the replay cache is memory-only (ADR 0030 §1), so the same
        // rebind must now be caught by the durable-history lookup instead —
        // the site that has to reach the same verdict for the guarantee to
        // survive a crash.
        harness.pipeline.cache = Arc::new(RecentDeliveryCache::with_defaults());
        let after_restart =
            durable_payload_message(&harness, &sender, machine, 0x56, b"different bytes");
        harness
            .pipeline
            .handle_incoming(after_restart, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert!(
            matches!(
                next_ack_outcome(&mut acks).await,
                DmAckOutcome::IdempotencyConflict { .. }
            ),
            "the durable-history conflict path must agree with the replay-cache path"
        );
    }

    /// ADR 0030 §2 mixed version: a 0.37 peer's v1 envelope keeps exactly its
    /// old behaviour on a durable-capable receiver — delivered, and ACKed with
    /// v1 semantics. Enabling durable history must not silently upgrade the
    /// receipt an old sender is handed.
    #[tokio::test]
    async fn v1_envelope_receives_v1_ack_even_with_durable_history_enabled() {
        let sender = test_keypair();
        let machine = MachineId([0xD6; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);

        let message = payload_message(&harness, &sender, machine, 0x56);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("v1 delivery timeout")
            .expect("v1 delivery stream closed");
        assert_eq!(delivered.sender, sender.agent_id());

        let cached = harness
            .pipeline
            .cache
            .lookup(&crate::dm::DedupeKey::new(
                *sender.agent_id().as_bytes(),
                [0x56; 16],
            ))
            .expect("v1 completion is cached");
        assert_eq!(
            cached.protocol_version, DM_PROTOCOL_V1,
            "a v1 envelope must complete under v1 semantics"
        );
        assert!(
            cached.durable_binding.is_none(),
            "the v1 path must not publish a durable binding"
        );
    }

    /// ADR 0030 §2: a v2 request is never silently downgraded. Without a
    /// history handle there is nothing to commit to, so the ACK is withheld
    /// rather than answered at v1.
    #[tokio::test]
    async fn v2_envelope_without_history_is_never_downgraded_to_v1() {
        let sender = test_keypair();
        let machine = MachineId([0xD7; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        assert!(harness.pipeline.history.is_none());

        let message = durable_payload_message(&harness, &sender, machine, 0x57, b"durable hello");
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        assert_no_delivery(&mut harness.receiver).await;
        assert!(
            harness
                .pipeline
                .cache
                .lookup(&crate::dm::DedupeKey::new(
                    *sender.agent_id().as_bytes(),
                    [0x57; 16]
                ))
                .is_none(),
            "a withheld v2 request must leave no completion behind"
        );
    }

    /// Drive one v2 typed payload through the durable path with `route`
    /// installed, returning the decision. `respond` receives the payload the
    /// handler would see and decides what (if anything) to report back.
    async fn durable_typed_decision<F>(
        request_byte: u8,
        durable_completion: bool,
        silent_reject: bool,
        respond: F,
    ) -> DurableAckDecision
    where
        F: FnOnce(DmTypedPayload) + Send + 'static,
    {
        let sender = test_keypair();
        let machine = MachineId([0xD8; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        harness.pipeline.silent_reject = silent_reject;
        let (tx, mut rx) = mpsc::channel::<DmTypedPayload>(8);
        harness.pipeline.typed_payload_routes = vec![DmTypedPayloadRoute {
            durable_completion,
            prefix: b"X0X-KV-DELTA-V1\n".to_vec(),
            sender: tx,
            validator: None,
        }];
        let handler = tokio::spawn(async move {
            if let Some(typed) = rx.recv().await {
                respond(typed);
            }
        });

        let mut payload = b"X0X-KV-DELTA-V1\n".to_vec();
        payload.extend_from_slice(b"{\"k\":1}");
        let mut envelope = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            request_byte,
            DM_PROTOCOL_DURABLE_ACK,
            payload.clone(),
        );
        sign_envelope_with_agent(&mut envelope, &sender);

        let decision = harness
            .pipeline
            .handle_payload_durable(
                envelope,
                payload,
                TrustDecision::Accept,
                machine,
                true,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;
        handler.abort();
        decision
    }

    /// ADR 0030 §7 obligation upgrade — this is the slice-2 lock, deliberately
    /// changed. Slice 2 withheld every v2 ACK on a typed route; slice 3 lets a
    /// handler earn one by reporting that the payload is durably recorded on
    /// its own surface. `Inserted` and `Duplicate` are the only signals that
    /// release the ACK, mirroring the history store's proof that exactly one
    /// durable record exists.
    #[tokio::test]
    async fn durable_typed_route_acks_on_handler_completion() {
        for completion in [
            DmTypedPayloadCompletion::Inserted,
            DmTypedPayloadCompletion::Duplicate,
        ] {
            let decision = durable_typed_decision(0x58, true, false, move |typed| {
                assert_eq!(
                    typed.request_id, [0x58; 16],
                    "handler must receive the logical request id it dedupes on"
                );
                if let Some(tx) = typed.completion {
                    let _ = tx.send(Ok(completion));
                }
            })
            .await;
            assert_eq!(
                decision,
                DurableAckDecision::Acked {
                    protocol_version: DM_PROTOCOL_DURABLE_ACK,
                    accepted: true,
                },
                "{completion:?} must release the durable ACK"
            );
        }
    }

    /// A route that has not opted in still gets no v2 ACK. This daemon will
    /// not certify durability for a handler that never promised it — stated
    /// policy, which is why it has its own distinct stage.
    #[tokio::test]
    async fn durable_typed_route_without_opt_in_is_refused_not_accepted() {
        // #2618 (Option A): deliberately changed from
        // `Withheld("typed_route_not_durable")`. A route that has not opted in
        // still never gets a durable ACK, but the sender is now told so with a
        // typed refusal (409) instead of being left to time out (504).
        let decision = durable_typed_decision(0x59, false, false, |_typed| {}).await;
        assert_eq!(
            decision,
            DurableAckDecision::Acked {
                protocol_version: DM_PROTOCOL_DURABLE_ACK,
                accepted: false,
            }
        );
    }

    /// #2618 (Option A): the refusal is published as
    /// `AckSemanticsUnavailable { reason: "typed_route_not_durable" }`, cached
    /// without a durable binding, and a replay through the real inbound path
    /// gets the same refusal.
    #[tokio::test]
    async fn issue2618_non_durable_typed_route_refuses_with_ack_semantics_unavailable() {
        let sender = test_keypair();
        let machine = MachineId([0xD8; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        // The test harness defaults silent_reject to true; production default is false.
        harness.pipeline.silent_reject = false;
        let (tx, _rx) = mpsc::channel::<DmTypedPayload>(8);
        harness.pipeline.typed_payload_routes = vec![DmTypedPayloadRoute {
            durable_completion: false,
            prefix: b"X0X-KV-DELTA-V1\n".to_vec(),
            sender: tx,
            validator: None,
        }];
        let mut acks = watch_acks_to(&harness, &sender).await;
        let mut payload = b"X0X-KV-DELTA-V1\n".to_vec();
        payload.extend_from_slice(b"{\"k\":1}");
        let refusal = DmAckOutcome::AckSemanticsUnavailable {
            reason: "typed_route_not_durable".to_string(),
        };

        let msg = durable_payload_message(&harness, &sender, machine, 0x61, &payload);
        harness
            .pipeline
            .handle_incoming(msg, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_eq!(next_ack_outcome(&mut acks).await, refusal);

        let envelope = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x61,
            DM_PROTOCOL_DURABLE_ACK,
            payload.clone(),
        );
        let cached = harness
            .pipeline
            .cache
            .lookup(&envelope.dedupe_key())
            .expect("refusal must be cached for replay");
        assert_eq!(cached.outcome, refusal);
        assert!(
            cached.durable_binding.is_none(),
            "a refusal must not claim a durable binding"
        );

        // Replay of the same logical request: same refusal, not a timeout.
        let msg = durable_payload_message(&harness, &sender, machine, 0x61, &payload);
        harness
            .pipeline
            .handle_incoming(msg, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_eq!(next_ack_outcome(&mut acks).await, refusal);
        assert!(harness.receiver.try_recv().is_none());
    }

    /// #2618 (Option A): with `silent_reject` set the refusal stays withheld
    /// and is not cached, so a replay is withheld too.
    #[tokio::test]
    async fn issue2618_silent_reject_keeps_non_durable_typed_route_withheld() {
        let sender = test_keypair();
        let machine = MachineId([0xD8; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        harness.pipeline.silent_reject = true;
        let (tx, _rx) = mpsc::channel::<DmTypedPayload>(8);
        harness.pipeline.typed_payload_routes = vec![DmTypedPayloadRoute {
            durable_completion: false,
            prefix: b"X0X-KV-DELTA-V1\n".to_vec(),
            sender: tx,
            validator: None,
        }];
        let mut acks = watch_acks_to(&harness, &sender).await;
        let mut payload = b"X0X-KV-DELTA-V1\n".to_vec();
        payload.extend_from_slice(b"{\"k\":1}");

        for _ in 0..2 {
            let msg = durable_payload_message(&harness, &sender, machine, 0x62, &payload);
            harness
                .pipeline
                .handle_incoming(msg, false, crate::dm::DmAckIngress::Subscription)
                .await;
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(300), acks.recv())
                .await
                .is_err(),
            "silent_reject must keep the typed-route refusal withheld"
        );
        let envelope = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x62,
            DM_PROTOCOL_DURABLE_ACK,
            payload.clone(),
        );
        assert!(
            harness
                .pipeline
                .cache
                .lookup(&envelope.dedupe_key())
                .is_none(),
            "silent_reject must not cache the refusal"
        );
    }

    /// #2618 (Option A): `silent_reject` keeps the old withhold for a typed
    /// route that has not opted in.
    #[tokio::test]
    async fn durable_typed_route_without_opt_in_is_withheld_under_silent_reject() {
        let decision = durable_typed_decision(0x63, false, true, |_typed| {}).await;
        assert_eq!(
            decision,
            DurableAckDecision::Withheld("typed_route_not_durable")
        );
    }

    /// Every way a handler can fail to confirm withholds the ACK. Each of
    /// these would otherwise hand the sender a durable receipt for a payload
    /// that was never durably recorded.
    #[tokio::test]
    async fn durable_typed_route_withholds_on_every_non_completion() {
        // Handler reports failure.
        assert_eq!(
            durable_typed_decision(0x5A, true, false, |typed| {
                if let Some(tx) = typed.completion {
                    let _ = tx.send(Err("store write failed".to_string()));
                }
            })
            .await,
            DurableAckDecision::Withheld("typed_handler_failed")
        );

        // Handler drops the completion sender — the "forgot to answer" case,
        // including any early return on the handler's own error path.
        assert_eq!(
            durable_typed_decision(0x5B, true, false, |typed| {
                drop(typed.completion);
            })
            .await,
            DurableAckDecision::Withheld("typed_completion_dropped")
        );
    }

    /// Deliver one share-grant typed DM whose handler always refuses.
    /// Returns the decision and the ACK that reached the sender's topic.
    async fn refused_grant_delivery(
        trust: TrustDecision,
        silent_reject: bool,
    ) -> (DurableAckDecision, Option<DmAckOutcome>) {
        let sender = test_keypair();
        let machine = MachineId([0xD9; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        harness.pipeline.silent_reject = silent_reject;
        let (tx, mut rx) = mpsc::channel::<DmTypedPayload>(8);
        harness.pipeline.typed_payload_routes = vec![DmTypedPayloadRoute {
            durable_completion: true,
            prefix: crate::share_grant::SHARE_GRANT_DM_PREFIX.to_vec(),
            sender: tx,
            validator: None,
        }];
        let handler = tokio::spawn(async move {
            while let Some(typed) = rx.recv().await {
                if let Some(done) = typed.completion {
                    let _ = done.send(Ok(DmTypedPayloadCompletion::Refused(
                        "recipient_store_full",
                    )));
                }
            }
        });
        let mut acks = watch_acks_to(&harness, &sender).await;
        let payload = [crate::share_grant::SHARE_GRANT_DM_PREFIX, b"grant"].concat();
        let envelope = signed_durable_envelope(&harness, &sender, machine, 0x5C, &payload);
        let key = envelope.dedupe_key();
        let decision = harness
            .pipeline
            .handle_payload_durable(
                envelope,
                payload,
                trust,
                machine,
                true,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;
        assert!(
            harness.pipeline.cache.lookup(&key).is_none(),
            "a refusal is judged again on a replay"
        );
        handler.abort();
        let ack = if matches!(decision, DurableAckDecision::Acked { .. }) {
            Some(next_ack_outcome(&mut acks).await)
        } else {
            assert_no_ack(&mut acks).await;
            None
        };
        (decision, ack)
    }

    /// XX-312 G4: an accepted sender gets the typed refusal, which its send
    /// maps to `RecipientRefusedPayload`, not to "peer blocked you".
    #[tokio::test]
    async fn a_typed_refusal_reaches_an_accepted_sender() {
        let (decision, ack) = refused_grant_delivery(TrustDecision::Accept, false).await;
        assert_eq!(
            decision,
            DurableAckDecision::Acked {
                protocol_version: DM_PROTOCOL_DURABLE_ACK,
                accepted: false,
            }
        );
        assert_eq!(
            ack,
            Some(DmAckOutcome::PayloadRefused {
                code: "recipient_store_full".to_string()
            })
        );
    }

    /// Even if a handler reports a refusal, the inbox tells nobody but an
    /// accepted sender, and nobody at all under `silent_reject`.
    #[tokio::test]
    async fn a_typed_refusal_is_never_told_to_strangers_or_under_silent_reject() {
        for (trust, silent_reject) in [
            (TrustDecision::Unknown, false),
            (TrustDecision::AcceptWithFlag, false),
            (TrustDecision::Accept, true),
        ] {
            assert_eq!(
                refused_grant_delivery(trust, silent_reject).await,
                (DurableAckDecision::Withheld("typed_handler_refused"), None),
                "{trust:?} silent_reject={silent_reject}"
            );
        }
    }

    #[test]
    fn cached_v1_completion_refuses_a_v2_request() {
        let cached = crate::dm::CachedOutcome {
            outcome: DmAckOutcome::Accepted,
            protocol_version: DM_PROTOCOL_V1,
            durable_binding: None,
            first_seen: std::time::Instant::now(),
            ack_unused: false,
        };
        // ADR 0030 §2 names this outcome explicitly. It must NOT be
        // `RejectedByPolicy`: nothing about the trust relationship failed,
        // and the sender maps that variant to `RecipientRejected`, which
        // would tell a product UI "peer blocked you" instead of "you cannot
        // have a durable receipt for this request".
        assert!(matches!(
            cached_ack_for_protocol(&cached, DM_PROTOCOL_DURABLE_ACK),
            DmAckOutcome::AckSemanticsUnavailable { .. }
        ));
        assert!(matches!(
            cached_ack_for_protocol(&cached, DM_PROTOCOL_V1),
            DmAckOutcome::Accepted
        ));
    }

    /// Wire safety for the appended `AckSemanticsUnavailable` variant: a
    /// v1-only 0.37 peer can never be sent it, because it asks for at most v1
    /// and any cached completion is at least v1. If this ever regresses, an
    /// 0.37 receiver would fail to postcard-decode the ACK and the send would
    /// degrade to a timeout.
    #[test]
    fn a_v1_request_is_never_answered_with_the_new_ack_variant() {
        for cached_version in [DM_PROTOCOL_V1, DM_PROTOCOL_DURABLE_ACK] {
            for outcome in [
                DmAckOutcome::Accepted,
                DmAckOutcome::RejectedByPolicy {
                    reason: "blocked".to_string(),
                },
            ] {
                let cached = crate::dm::CachedOutcome {
                    outcome,
                    protocol_version: cached_version,
                    durable_binding: None,
                    first_seen: std::time::Instant::now(),
                    ack_unused: false,
                };
                assert!(
                    !matches!(
                        cached_ack_for_protocol(&cached, DM_PROTOCOL_V1),
                        DmAckOutcome::AckSemanticsUnavailable { .. }
                    ),
                    "a v1 request must never be answered with a variant 0.37 cannot decode"
                );
            }
        }
    }

    /// ADR 0030 ACK liveness: the durable publisher must never make the inbox
    /// loop wait. A saturated queue is reported to the caller rather than
    /// awaited — the receiver has already committed, so the sender timing out
    /// is the documented safe failure, whereas blocking here would stall every
    /// later DM behind one wedged ACK route.
    #[tokio::test]
    async fn a_saturated_ack_queue_is_reported_rather_than_awaited() {
        let (sender, mut receiver) = mpsc::channel(DURABLE_ACK_QUEUE_CAPACITY);
        let handle = AckPublisherHandle { sender };
        let job = || AckPublishJob {
            recipient: AgentId([7; 32]),
            acked_request_id: [1; 16],
            protocol_version: DM_PROTOCOL_DURABLE_ACK,
            encoded: Bytes::from_static(b"ack"),
            arrived_on_bus: false,
            direct_peer: None,
        };

        for _ in 0..DURABLE_ACK_QUEUE_CAPACITY {
            handle
                .try_publish(job())
                .expect("queue accepts up to its capacity");
        }
        assert!(
            matches!(
                handle.try_publish(job()),
                Err(NetworkError::RemoteReceiveBackpressured(_))
            ),
            "the job past capacity must be refused, not block the inbox loop"
        );

        receiver.close();
        while receiver.try_recv().is_ok() {}
        assert!(
            matches!(
                handle.try_publish(job()),
                Err(NetworkError::ChannelClosed(_))
            ),
            "a stopped worker must surface as an error, never a silent drop"
        );
    }

    fn route_plan(arrived_on_bus: bool, skip_legacy_bus: bool) -> DurableAckRoutePlan {
        DurableAckRoutePlan {
            route_timeout: DURABLE_ACK_ROUTE_TIMEOUT,
            direct_grace: DURABLE_ACK_BUS_DIRECT_GRACE,
            arrived_on_bus,
            skip_legacy_bus,
        }
    }

    /// Both gossip routes failing is still an error; the caller records
    /// `ack_publish_route_failed` so gates can tell ACK never left.
    #[tokio::test]
    async fn both_failed_ack_routes_are_an_error() {
        let primary = async { Err(NetworkError::BroadcastError("targeted".into())) };
        let legacy = || async { Err(NetworkError::BroadcastError("legacy-bus".into())) };
        let direct = async { DirectAckHedgeOutcome::SkippedNoDirect };
        let routes =
            publish_durable_ack_routes(route_plan(false, false), primary, direct, legacy).await;
        assert!(
            matches!(routes.gossip, Err(NetworkError::BroadcastError(_))),
            "both-fail must remain Err + ack_publish_route_failed at the caller: {:?}",
            routes.gossip
        );
    }

    /// #1964 decision table. RED before #1964: the bus was an unconditional
    /// hedge, so a Direct `Sent` for a DM that came on the inbox still
    /// published on the bus.
    #[test]
    fn ack_bus_hedge_reason_follows_the_1964_table() {
        use crate::direct::AckBusHedgeReason as R;
        assert_eq!(
            ack_bus_hedge_reason(false, Some(DirectAckHedgeOutcome::Sent)),
            None,
            "healthy Direct path and an inbox DM: the ACK stays off the bus"
        );
        assert_eq!(
            ack_bus_hedge_reason(true, Some(DirectAckHedgeOutcome::Sent)),
            Some(R::ArrivedOnBus),
            "a DM that came on the bus is answered on the bus"
        );
        assert_eq!(
            ack_bus_hedge_reason(false, Some(DirectAckHedgeOutcome::SkippedNoDirect)),
            Some(R::NoDirectPath)
        );
        assert_eq!(
            ack_bus_hedge_reason(false, Some(DirectAckHedgeOutcome::Failed)),
            Some(R::DirectFailed)
        );
        assert_eq!(ack_bus_hedge_reason(false, None), Some(R::DirectSlow));
    }

    /// Counts calls of the bus route factory, so a test can prove the bus
    /// was or was not published.
    fn counting_bus(
        calls: &Arc<std::sync::atomic::AtomicUsize>,
    ) -> impl FnOnce() -> std::future::Ready<NetworkResult<()>> {
        let calls = Arc::clone(calls);
        move || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::ready(Ok(()))
        }
    }

    /// #1964: a durable ACK on a healthy Direct path, for a DM that came on
    /// the inbox, is not published on the bus. RED before #1964 (the bus
    /// route always ran).
    #[tokio::test(start_paused = true)]
    async fn durable_ack_is_not_hedged_on_the_bus_when_direct_sent() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let routes = publish_durable_ack_routes(
            route_plan(false, false),
            async { Ok(()) },
            async { DirectAckHedgeOutcome::Sent },
            counting_bus(&calls),
        )
        .await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(routes.bus, AckBusRoute::SkippedDirectSent);
        assert_eq!(routes.direct, DirectAckHedgeOutcome::Sent);
        assert!(routes.gossip.is_ok());
    }

    /// #1964: every case that still needs the bus publishes on it.
    #[tokio::test(start_paused = true)]
    async fn durable_ack_is_hedged_on_the_bus_in_each_needed_case() {
        use crate::direct::AckBusHedgeReason as R;
        for (arrived_on_bus, direct, want) in [
            (true, DirectAckHedgeOutcome::Sent, R::ArrivedOnBus),
            (
                false,
                DirectAckHedgeOutcome::SkippedNoDirect,
                R::NoDirectPath,
            ),
            (false, DirectAckHedgeOutcome::Failed, R::DirectFailed),
        ] {
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let routes = publish_durable_ack_routes(
                route_plan(arrived_on_bus, false),
                async { Ok(()) },
                async move { direct },
                counting_bus(&calls),
            )
            .await;
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "{want:?}: the bus must be published"
            );
            assert_eq!(routes.bus, AckBusRoute::Published(want));
            assert_eq!(routes.direct, direct);
        }
    }

    /// #1964: a Direct send that has not finished within the grace period
    /// does not hold the bus back; the bus goes at the grace, and the Direct
    /// outcome is still collected.
    #[tokio::test(start_paused = true)]
    async fn durable_ack_bus_goes_at_the_grace_when_direct_is_slow() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bus_calls = Arc::clone(&calls);
        let started = tokio::time::Instant::now();
        let bus_at = Arc::new(std::sync::Mutex::new(None));
        let bus_at_set = Arc::clone(&bus_at);
        let routes = publish_durable_ack_routes(
            route_plan(false, false),
            async { Ok(()) },
            async {
                tokio::time::sleep(DURABLE_ACK_BUS_DIRECT_GRACE * 3).await;
                DirectAckHedgeOutcome::Sent
            },
            move || {
                bus_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let Ok(mut at) = bus_at_set.lock() {
                    *at = Some(started.elapsed());
                }
                std::future::ready(Ok(()))
            },
        )
        .await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            routes.bus,
            AckBusRoute::Published(crate::direct::AckBusHedgeReason::DirectSlow)
        );
        assert_eq!(routes.direct, DirectAckHedgeOutcome::Sent);
        let at = bus_at.lock().ok().and_then(|at| *at);
        assert_eq!(at, Some(DURABLE_ACK_BUS_DIRECT_GRACE));
    }

    /// #1964: a node that opted out of the bus never publishes there, even
    /// for the cases that would otherwise need it.
    #[tokio::test(start_paused = true)]
    async fn durable_ack_never_uses_the_bus_when_opted_out() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let routes = publish_durable_ack_routes(
            route_plan(true, true),
            async { Ok(()) },
            async { DirectAckHedgeOutcome::SkippedNoDirect },
            counting_bus(&calls),
        )
        .await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(routes.bus, AckBusRoute::OptedOut);
    }

    /// #1964: a bus route that ran and failed still fails the gossip
    /// result, as before (the existing gossip-route counters keep meaning).
    #[tokio::test(start_paused = true)]
    async fn durable_ack_bus_failure_still_fails_the_gossip_result() {
        let routes = publish_durable_ack_routes(
            route_plan(false, false),
            async { Ok(()) },
            async { DirectAckHedgeOutcome::SkippedNoDirect },
            || async { Err(NetworkError::BroadcastError("legacy-bus".into())) },
        )
        .await;
        assert!(matches!(
            routes.gossip,
            Err(NetworkError::BroadcastError(_))
        ));
    }

    #[test]
    fn reverse_ack_prewarm_is_only_for_a_trusted_other_peer() {
        let self_id = AgentId([1; 32]);
        let peer = AgentId([2; 32]);
        assert!(
            should_warm_reverse_ack(ReverseAckWarmEligibility::TrustedContact, &self_id, &peer),
            "a Trusted other peer is eligible for reverse-ACK pre-warm"
        );
        assert!(
            should_warm_reverse_ack(
                ReverseAckWarmEligibility::VerifiedSameOwner,
                &self_id,
                &peer
            ),
            "a verified same-owner other peer is eligible for reverse-ACK pre-warm"
        );
        assert!(
            !should_warm_reverse_ack(ReverseAckWarmEligibility::Ineligible, &self_id, &peer),
            "ineligible peers must not join extra inbox topics on connect"
        );
        assert!(
            !should_warm_reverse_ack(
                ReverseAckWarmEligibility::TrustedContact,
                &self_id,
                &self_id
            ),
            "self-connect must not pre-warm"
        );
        assert!(
            !should_warm_reverse_ack(
                ReverseAckWarmEligibility::VerifiedSameOwner,
                &self_id,
                &self_id
            ),
            "self-connect must not pre-warm even as verified same-owner"
        );
    }

    #[test]
    fn same_owner_warm_dedupe_bounds_and_evicts_oldest() {
        assert_eq!(SAME_OWNER_WARM_DEDUPE_CAP, 256);
        let mut dedupe = SameOwnerWarmDedupe::with_cap(3);
        let a = AgentId([1; 32]);
        let b = AgentId([2; 32]);
        let c = AgentId([3; 32]);
        let d = AgentId([4; 32]);
        dedupe.record(a);
        dedupe.record(b);
        dedupe.record(a);
        dedupe.record(c);
        assert_eq!(dedupe.len(), 3);
        assert!(dedupe.contains(&a));
        assert!(dedupe.contains(&b));
        assert!(dedupe.contains(&c));

        dedupe.record(d);
        assert_eq!(dedupe.len(), 3);
        assert!(!dedupe.contains(&a));
        assert!(dedupe.contains(&b));
        assert!(dedupe.contains(&c));
        assert!(dedupe.contains(&d));
    }

    #[tokio::test]
    async fn reverse_ack_prewarm_warms_verified_same_owner_not_in_contacts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let node = Arc::new(
            NetworkNode::new(test_network_config(), None, None)
                .await
                .expect("network node"),
        );
        let pubsub =
            PubSubManager::new(node, crate::gossip::pubsub::test_support::signing_context())
                .expect("pubsub");

        let local_owner = crate::identity::UserKeypair::generate().expect("owner");
        let self_id = AgentId([0xE1; 32]);
        let peer_agent = test_keypair();
        let peer_id = peer_agent.agent_id();
        let peer_machine = MachineKeypair::generate().expect("machine");
        let peer_machine_id = peer_machine.machine_id();
        let peer2_agent = test_keypair();
        let peer2_id = peer2_agent.agent_id();
        let peer2_machine = MachineKeypair::generate().expect("machine 2");
        let peer2_machine_id = peer2_machine.machine_id();

        let now_secs = now_unix_ms() / 1000;
        let now_ms = now_secs.saturating_mul(1000);
        let cert1 =
            crate::identity::AgentCertificate::issue(&local_owner, &peer_agent).expect("cert1");
        let cert2 =
            crate::identity::AgentCertificate::issue(&local_owner, &peer2_agent).expect("cert2");

        let devices = Arc::new(
            crate::owner_sync::OwnerSyncStore::load(dir.path())
                .await
                .expect("device store"),
        );
        devices
            .enroll(
                crate::owner_sync::OwnerEnrollment::sign(
                    peer_machine_id,
                    &local_owner,
                    now_ms,
                    None,
                )
                .expect("enroll 1"),
            )
            .await
            .expect("store enroll 1");
        devices
            .enroll(
                crate::owner_sync::OwnerEnrollment::sign(
                    peer2_machine_id,
                    &local_owner,
                    now_ms,
                    None,
                )
                .expect("enroll 2"),
            )
            .await
            .expect("store enroll 2");

        let bindings = Arc::new(RwLock::new(AuthenticatedMachineBindingCache::default()));
        record_authenticated_machine_binding(&bindings, peer_id, peer_machine_id, now_secs).await;
        record_authenticated_machine_binding(&bindings, peer2_id, peer2_machine_id, now_secs).await;

        let owner_trust =
            crate::owner_trust::OwnerTrust::new(Some(local_owner.user_id()), bindings);
        owner_trust.install_device_store(devices);

        let discovery_cache = Arc::new(RwLock::new(HashMap::new()));
        {
            let mut cache = discovery_cache.write().await;
            cache.insert(
                peer_id,
                make_discovered_agent(&peer_agent, peer_machine_id, Some(cert1)),
            );
            cache.insert(
                peer2_id,
                make_discovered_agent(&peer2_agent, peer2_machine_id, Some(cert2)),
            );
        }

        let contacts = Arc::new(RwLock::new(ContactStore::new(
            dir.path().join("contacts.json"),
        )));
        let revocation_set = Arc::new(RwLock::new(RevocationSet::new()));
        let dedupe = std::sync::Mutex::new(SameOwnerWarmDedupe::new());
        let ctx = ReverseAckWarmContext {
            pubsub: &pubsub,
            contact_store: &contacts,
            discovery_cache: &discovery_cache,
            revocation_set: &revocation_set,
            owner_trust: &owner_trust,
            same_owner_dedupe: &dedupe,
            self_agent: &self_id,
        };

        assert!(
            !contacts.read().await.is_trusted(&peer_id),
            "peer must not be a trusted contact"
        );
        assert!(
            maybe_warm_reverse_ack_for_peer(&ctx, &peer_id, Some(&peer_machine_id)).await,
            "verified same-owner non-contact must warm"
        );
        assert!(
            pubsub
                .is_topic_subscribed(&DmInboxService::inbox_topic_name(&peer_id))
                .await,
            "sender must subscribe to dm_inbox_topic(peer) after warm"
        );
        assert!(
            pubsub
                .plumtree_topic_ids()
                .await
                .contains(&dm_inbox_topic(&peer_id)),
            "plumtree topics must contain dm_inbox_topic(peer)"
        );
        assert!(
            !maybe_warm_reverse_ack_for_peer(&ctx, &peer_id, Some(&peer_machine_id)).await,
            "repeat warm for same verified same-owner peer must be deduplicated"
        );
        assert!(
            pubsub
                .is_topic_subscribed(&DmInboxService::inbox_topic_name(&peer_id))
                .await
        );

        assert!(
            maybe_warm_reverse_ack_for_peer(&ctx, &peer2_id, None).await,
            "verified same-owner non-contact must also warm when machine_id resolves from cache"
        );
        assert!(
            pubsub
                .is_topic_subscribed(&DmInboxService::inbox_topic_name(&peer2_id))
                .await
        );
        assert!(pubsub
            .plumtree_topic_ids()
            .await
            .contains(&dm_inbox_topic(&peer2_id)));
    }

    #[tokio::test]
    async fn reverse_ack_prewarm_skips_unenrolled_foreign_unauthenticated_and_revoked_peers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let node = Arc::new(
            NetworkNode::new(test_network_config(), None, None)
                .await
                .expect("network node"),
        );
        let pubsub =
            PubSubManager::new(node, crate::gossip::pubsub::test_support::signing_context())
                .expect("pubsub");

        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let self_id = AgentId([0xE2; 32]);
        let now_secs = now_unix_ms() / 1000;
        let now_ms = now_secs.saturating_mul(1000);

        let devices = Arc::new(
            crate::owner_sync::OwnerSyncStore::load(dir.path())
                .await
                .expect("device store"),
        );
        let bindings = Arc::new(RwLock::new(AuthenticatedMachineBindingCache::default()));
        let discovery_cache = Arc::new(RwLock::new(HashMap::new()));
        let contacts = Arc::new(RwLock::new(ContactStore::new(
            dir.path().join("contacts.json"),
        )));
        let revocation_set = Arc::new(RwLock::new(RevocationSet::new()));

        let unenrolled_agent = test_keypair();
        let unenrolled_machine = MachineKeypair::generate().expect("unenrolled machine");
        let unenrolled_cert =
            crate::identity::AgentCertificate::issue(&local_owner, &unenrolled_agent)
                .expect("unenrolled cert");
        record_authenticated_machine_binding(
            &bindings,
            unenrolled_agent.agent_id(),
            unenrolled_machine.machine_id(),
            now_secs,
        )
        .await;
        discovery_cache.write().await.insert(
            unenrolled_agent.agent_id(),
            make_discovered_agent(
                &unenrolled_agent,
                unenrolled_machine.machine_id(),
                Some(unenrolled_cert),
            ),
        );

        let foreign_agent = test_keypair();
        let foreign_machine = MachineKeypair::generate().expect("foreign machine");
        let foreign_cert = crate::identity::AgentCertificate::issue(&foreign_owner, &foreign_agent)
            .expect("foreign cert");
        devices
            .enroll(
                crate::owner_sync::OwnerEnrollment::sign(
                    foreign_machine.machine_id(),
                    &local_owner,
                    now_ms,
                    None,
                )
                .expect("enroll foreign machine"),
            )
            .await
            .expect("store enroll");
        record_authenticated_machine_binding(
            &bindings,
            foreign_agent.agent_id(),
            foreign_machine.machine_id(),
            now_secs,
        )
        .await;
        discovery_cache.write().await.insert(
            foreign_agent.agent_id(),
            make_discovered_agent(
                &foreign_agent,
                foreign_machine.machine_id(),
                Some(foreign_cert),
            ),
        );

        let unauth_agent = test_keypair();
        let unauth_machine = MachineKeypair::generate().expect("unauth machine");
        let unauth_cert =
            crate::identity::AgentCertificate::issue(&local_owner, &unauth_agent).expect("cert");
        devices
            .enroll(
                crate::owner_sync::OwnerEnrollment::sign(
                    unauth_machine.machine_id(),
                    &local_owner,
                    now_ms,
                    None,
                )
                .expect("enroll unauth"),
            )
            .await
            .expect("store enroll");
        discovery_cache.write().await.insert(
            unauth_agent.agent_id(),
            make_discovered_agent(
                &unauth_agent,
                unauth_machine.machine_id(),
                Some(unauth_cert),
            ),
        );

        let revoked_agent = test_keypair();
        let revoked_machine = MachineKeypair::generate().expect("revoked machine");
        let revoked_cert =
            crate::identity::AgentCertificate::issue(&local_owner, &revoked_agent).expect("cert");
        devices
            .enroll(
                crate::owner_sync::OwnerEnrollment::sign(
                    revoked_machine.machine_id(),
                    &local_owner,
                    now_ms,
                    None,
                )
                .expect("enroll revoked"),
            )
            .await
            .expect("store enroll");
        record_authenticated_machine_binding(
            &bindings,
            revoked_agent.agent_id(),
            revoked_machine.machine_id(),
            now_secs,
        )
        .await;
        discovery_cache.write().await.insert(
            revoked_agent.agent_id(),
            make_discovered_agent(
                &revoked_agent,
                revoked_machine.machine_id(),
                Some(revoked_cert),
            ),
        );
        let rev_rec = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(revoked_agent.agent_id()),
            revoked_agent.public_key(),
            revoked_agent.secret_key(),
            now_secs,
            Some("revoked".to_string()),
        )
        .expect("revocation sign");
        revocation_set
            .write()
            .await
            .verify_and_insert(rev_rec, None)
            .expect("insert revocation");

        let blocked_agent = test_keypair();
        let blocked_machine = MachineKeypair::generate().expect("blocked machine");
        let blocked_cert =
            crate::identity::AgentCertificate::issue(&local_owner, &blocked_agent).expect("cert");
        devices
            .enroll(
                crate::owner_sync::OwnerEnrollment::sign(
                    blocked_machine.machine_id(),
                    &local_owner,
                    now_ms,
                    None,
                )
                .expect("enroll blocked"),
            )
            .await
            .expect("store enroll");
        record_authenticated_machine_binding(
            &bindings,
            blocked_agent.agent_id(),
            blocked_machine.machine_id(),
            now_secs,
        )
        .await;
        discovery_cache.write().await.insert(
            blocked_agent.agent_id(),
            make_discovered_agent(
                &blocked_agent,
                blocked_machine.machine_id(),
                Some(blocked_cert),
            ),
        );
        contacts
            .write()
            .await
            .set_trust(&blocked_agent.agent_id(), TrustLevel::Blocked);

        let owner_trust =
            crate::owner_trust::OwnerTrust::new(Some(local_owner.user_id()), bindings);
        owner_trust.install_device_store(devices);
        let dedupe = std::sync::Mutex::new(SameOwnerWarmDedupe::new());
        let ctx = ReverseAckWarmContext {
            pubsub: &pubsub,
            contact_store: &contacts,
            discovery_cache: &discovery_cache,
            revocation_set: &revocation_set,
            owner_trust: &owner_trust,
            same_owner_dedupe: &dedupe,
            self_agent: &self_id,
        };

        for (label, agent_id, machine_id) in [
            (
                "unenrolled",
                unenrolled_agent.agent_id(),
                unenrolled_machine.machine_id(),
            ),
            (
                "foreign owner",
                foreign_agent.agent_id(),
                foreign_machine.machine_id(),
            ),
            (
                "unauthenticated binding",
                unauth_agent.agent_id(),
                unauth_machine.machine_id(),
            ),
            (
                "revoked",
                revoked_agent.agent_id(),
                revoked_machine.machine_id(),
            ),
            (
                "blocked",
                blocked_agent.agent_id(),
                blocked_machine.machine_id(),
            ),
        ] {
            assert!(
                !maybe_warm_reverse_ack_for_peer(&ctx, &agent_id, Some(&machine_id)).await,
                "{label} peer must not warm reverse-ACK topics"
            );
            assert!(
                !pubsub
                    .is_topic_subscribed(&DmInboxService::inbox_topic_name(&agent_id))
                    .await,
                "{label} peer inbox topic must stay unsubscribed"
            );
            assert!(
                !pubsub
                    .plumtree_topic_ids()
                    .await
                    .contains(&dm_inbox_topic(&agent_id)),
                "{label} peer inbox TopicId must not be joined"
            );
            assert!(
                !dedupe.lock().expect("dedupe lock").contains(&agent_id),
                "{label} peer must not enter dedupe cache"
            );
        }
    }

    /// Invariant: first durable send to a Direct-connected peer must not be
    /// the event that joins self inbox, peer inbox, or the compatibility bus.
    /// Warm uses the real inbox `TopicId`s (Leaf-safe subscribed path), not
    /// the name-derived ids `refresh_topic_peers` would invent.
    #[tokio::test]
    async fn reverse_ack_prewarm_joins_inbox_and_bus_before_any_publish() {
        let node = Arc::new(
            NetworkNode::new(test_network_config(), None, None)
                .await
                .expect("network node"),
        );
        let pubsub =
            PubSubManager::new(node, crate::gossip::pubsub::test_support::signing_context())
                .expect("pubsub");
        let self_id = AgentId([0xA1; 32]);
        let peer = AgentId([0xB2; 32]);
        let self_inbox = dm_inbox_topic(&self_id);
        let peer_inbox = dm_inbox_topic(&peer);
        let bus = saorsa_gossip_types::TopicId::from_entity(DM_BUS_TOPIC.as_bytes());
        let name_derived = saorsa_gossip_types::TopicId::from_entity(
            DmInboxService::inbox_topic_name(&self_id).as_bytes(),
        );
        assert_ne!(
            self_inbox, name_derived,
            "inbox TopicId is domain-separated; a name-derived id is the pass-through trap"
        );

        let before = pubsub.plumtree_topic_ids().await;
        assert!(
            !before.contains(&self_inbox)
                && !before.contains(&peer_inbox)
                && !before.contains(&bus),
            "pre-warm must be what joins these topics, not PubSubManager construction"
        );

        warm_reverse_ack_topics(&pubsub, &self_id, &peer).await;

        let warmed = pubsub.plumtree_topic_ids().await;
        assert!(
            warmed.contains(&self_inbox),
            "self inbox (where ACKs land) must be joined before first durable POST: {warmed:?}"
        );
        assert!(
            warmed.contains(&peer_inbox),
            "peer inbox must be joined before first durable POST: {warmed:?}"
        );
        assert!(
            warmed.contains(&bus),
            "compatibility bus must be joined before first durable POST: {warmed:?}"
        );
        assert!(
            !warmed.contains(&name_derived),
            "must not create a name-derived pass-through topic id (Leaf hygiene)"
        );

        pubsub
            .publish_topic_id(
                DmInboxService::inbox_topic_name(&peer),
                peer_inbox,
                Bytes::from_static(b"not-the-join"),
            )
            .await
            .expect("publish after pre-warm");
        let after_publish = pubsub.plumtree_topic_ids().await;
        assert!(
            after_publish.contains(&peer_inbox),
            "publish must reuse the pre-warmed peer inbox membership"
        );
    }

    /// #396 race regression: concurrent warmers (outbound Direct connect vs
    /// inbound PeerConnected) must converge to exactly ONE membership hold
    /// per topic. The original check-then-insert read the refcount, then
    /// subscribed, then inserted the hold under three separate lock
    /// acquisitions — both warmers observed "not subscribed", both spawned
    /// permanent drain holds, leaking a duplicate subscription per topic
    /// forever. The fix linearizes creation under the holds write guard.
    #[tokio::test]
    async fn concurrent_reverse_ack_warmers_create_a_single_membership_hold() {
        let node = Arc::new(
            NetworkNode::new(test_network_config(), None, None)
                .await
                .expect("network node"),
        );
        let pubsub = Arc::new(
            PubSubManager::new(node, crate::gossip::pubsub::test_support::signing_context())
                .expect("pubsub"),
        );
        let peer = AgentId([0xC4; 32]);
        let peer_inbox_topic_id = dm_inbox_topic(&peer);
        let peer_inbox_name = DmInboxService::inbox_topic_name(&peer);

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let mut warmers = Vec::new();
        for _ in 0..2 {
            let pubsub = Arc::clone(&pubsub);
            let barrier = Arc::clone(&barrier);
            let name = peer_inbox_name.clone();
            warmers.push(tokio::spawn(async move {
                barrier.wait().await;
                pubsub
                    .ensure_subscribed_topic_id(&name, peer_inbox_topic_id)
                    .await;
            }));
        }
        for warmer in warmers {
            warmer.await.expect("concurrent warmers must not panic");
        }

        let holds = pubsub.membership_hold_count().await;
        assert_eq!(
            holds, 1,
            "two concurrent warmers for one topic must create exactly one hold, got {holds}"
        );
        assert!(
            pubsub.is_topic_subscribed(&peer_inbox_name).await,
            "the winning warmer's subscription must be live"
        );
    }

    /// C4: Direct-connect pre-warm must pre-subscribe the peer inbox so the
    /// first durable POST is not the cold `publish_topic_id` that joins it.
    #[tokio::test]
    async fn reverse_ack_prewarm_presubscribes_peer_inbox_before_first_publish() {
        let node = Arc::new(
            NetworkNode::new(test_network_config(), None, None)
                .await
                .expect("network node"),
        );
        let pubsub =
            PubSubManager::new(node, crate::gossip::pubsub::test_support::signing_context())
                .expect("pubsub");
        let self_id = AgentId([0xC3; 32]);
        let peer = AgentId([0xD4; 32]);
        let peer_name = DmInboxService::inbox_topic_name(&peer);
        let peer_inbox = dm_inbox_topic(&peer);

        assert!(
            !pubsub.is_topic_subscribed(&peer_name).await,
            "peer inbox must be unsubscribed before Direct-connect pre-warm"
        );

        warm_reverse_ack_topics(&pubsub, &self_id, &peer).await;

        assert!(
            pubsub.is_topic_subscribed(&peer_name).await,
            "C4: peer inbox must be subscribed before the first durable POST"
        );
        assert!(
            pubsub.plumtree_topic_ids().await.contains(&peer_inbox),
            "C4 pre-subscribe must join the real inbox TopicId, not wait for publish"
        );

        let subscribed_before_publish = pubsub.subscription_count().await;
        pubsub
            .publish_topic_id(
                peer_name.clone(),
                peer_inbox,
                Bytes::from_static(b"first-durable-must-not-join"),
            )
            .await
            .expect("publish after C4 pre-subscribe");
        assert_eq!(
            pubsub.subscription_count().await,
            subscribed_before_publish,
            "first publish_topic_id must not be the subscribe/join event"
        );
        assert!(
            pubsub.is_topic_subscribed(&peer_name).await,
            "peer inbox membership hold must survive the first durable publish"
        );
    }

    /// The v1 publish path must be untouched by the hedging work: a v1 ACK
    /// still goes to the targeted topic only, and reaches the compatibility
    /// bus only when the payload itself arrived there. Hedging every v1 ACK
    /// onto the shared bus would add gossip traffic for every 0.37 peer in the
    /// mesh, which is not what this change is for.
    #[tokio::test]
    async fn a_v1_ack_is_not_hedged_onto_the_compatibility_bus() {
        let sender = test_keypair();
        let machine = MachineId([0xD8; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        let mut bus = harness
            .pipeline
            .pubsub
            .subscribe(DM_BUS_TOPIC.to_string())
            .await;

        harness
            .pipeline
            .publish_ack_for_protocol(
                sender.agent_id(),
                [0x59; 16],
                DmAckOutcome::Accepted,
                DM_PROTOCOL_V1,
                false,
            )
            .await
            .expect("v1 ACK publishes");

        assert!(
            tokio::time::timeout(Duration::from_millis(300), bus.recv())
                .await
                .is_err(),
            "a v1 ACK with ack_legacy_bus=false must not reach the shared bus"
        );
    }

    /// The other half of the hedge contract: a durable v2 ACK reaches the
    /// compatibility bus even when the payload itself never arrived there
    /// (`ack_legacy_bus = false`) when no Direct path exists (this harness
    /// has no Direct hedge). The bus route is what rescues a sender whose
    /// targeted-topic delivery is wedged — the "committed but never acked"
    /// 504. #1964 removed the bus only when Direct sent the ACK.
    #[tokio::test]
    async fn a_v2_ack_is_hedged_onto_the_compatibility_bus_without_direct() {
        let sender = test_keypair();
        let machine = MachineId([0xD9; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        let mut bus = harness
            .pipeline
            .pubsub
            .subscribe(DM_BUS_TOPIC.to_string())
            .await;

        harness
            .pipeline
            .publish_ack_for_protocol(
                sender.agent_id(),
                [0x60; 16],
                DmAckOutcome::Accepted,
                DM_PROTOCOL_DURABLE_ACK,
                false,
            )
            .await
            .expect("v2 ACK schedules in the background publisher");

        let message = tokio::time::timeout(Duration::from_secs(5), bus.recv())
            .await
            .expect("a v2 ACK with no Direct path must reach the shared bus")
            .expect("bus subscription stays open");
        let envelope = DmEnvelope::from_wire_bytes(&message.payload)
            .expect("bus payload decodes as a DM envelope");
        assert_eq!(envelope.protocol_version, DM_PROTOCOL_DURABLE_ACK);
        assert_eq!(envelope.recipient_agent_id, *sender.agent_id().as_bytes());
    }

    struct RecordingDirectHedge {
        tx: mpsc::UnboundedSender<(AgentId, Bytes)>,
        outcome: DirectAckHedgeOutcome,
    }

    #[async_trait]
    impl DirectAckHedge for RecordingDirectHedge {
        async fn hedge(&self, recipient: AgentId, encoded: Bytes) -> DirectAckHedgeOutcome {
            let _ = self.tx.send((recipient, encoded));
            self.outcome
        }

        async fn send_to_machine(&self, _: MachineId, _: Bytes) -> DirectAckHedgeOutcome {
            DirectAckHedgeOutcome::SkippedNoDirect
        }
    }

    /// C5: after history commit the same v2 ACK envelope is handed to a live
    /// Direct/typed hedge. This is not prefer_raw_quic on the durable SEND
    /// path — the payload remains the gossip_inbox ACK envelope.
    #[tokio::test]
    async fn durable_ack_is_hedged_on_direct_typed_after_history_commit() {
        let sender = test_keypair();
        let machine = MachineId([0xC5; 32]);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let hedge = Arc::new(RecordingDirectHedge {
            tx,
            outcome: DirectAckHedgeOutcome::Sent,
        });
        let mut harness =
            make_inbox_harness_with_hedge(&sender, Some(machine), None, Some(hedge)).await;
        let _service = attach_history(&mut harness);
        let history = harness.pipeline.history.clone().expect("history handle");

        let message = durable_payload_message(&harness, &sender, machine, 0xC5, b"c5 hedge");
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        let rows = committed_rows(&history, &sender, 0xC5);
        assert_eq!(
            rows.len(),
            1,
            "Direct hedge must run only after the durable row exists"
        );

        let (recipient, encoded) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("C5 Direct hedge must fire after commit")
            .expect("hedge channel stays open");
        assert_eq!(recipient, sender.agent_id());
        let envelope =
            DmEnvelope::from_wire_bytes(&encoded).expect("Direct hedge carries the ACK envelope");
        assert_eq!(envelope.protocol_version, DM_PROTOCOL_DURABLE_ACK);
        match envelope.body {
            DmBody::Ack(ack) => assert_eq!(ack.acks_request_id, [0xC5; 16]),
            other => panic!("Direct hedge must carry the ACK envelope, got {other:?}"),
        }
    }

    /// C5 fail-open: missing Direct must not fail the ACK. Gossip hedges
    /// still publish the same envelope.
    #[tokio::test]
    async fn durable_ack_fail_opens_when_direct_is_missing() {
        let sender = test_keypair();
        let machine = MachineId([0xC6; 32]);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let hedge = Arc::new(RecordingDirectHedge {
            tx,
            outcome: DirectAckHedgeOutcome::SkippedNoDirect,
        });
        let mut harness =
            make_inbox_harness_with_hedge(&sender, Some(machine), None, Some(hedge)).await;
        let _service = attach_history(&mut harness);
        let mut bus = harness
            .pipeline
            .pubsub
            .subscribe(DM_BUS_TOPIC.to_string())
            .await;

        harness
            .pipeline
            .publish_ack_for_protocol(
                sender.agent_id(),
                [0xC6; 16],
                DmAckOutcome::Accepted,
                DM_PROTOCOL_DURABLE_ACK,
                false,
            )
            .await
            .expect("missing Direct must not fail the ACK schedule");

        let _ = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("fail-open hedge is still invoked")
            .expect("hedge channel stays open");
        let message = tokio::time::timeout(Duration::from_secs(5), bus.recv())
            .await
            .expect("gossip compatibility-bus hedge must still deliver")
            .expect("bus subscription stays open");
        let envelope = DmEnvelope::from_wire_bytes(&message.payload).expect("bus ACK decodes");
        assert_eq!(envelope.protocol_version, DM_PROTOCOL_DURABLE_ACK);
    }

    struct DirectTransport {
        tx: mpsc::UnboundedSender<(MachineId, Bytes)>,
        outcome: DirectAckHedgeOutcome,
    }

    #[async_trait]
    impl DirectAckHedge for DirectTransport {
        async fn hedge(&self, _: AgentId, _: Bytes) -> DirectAckHedgeOutcome {
            DirectAckHedgeOutcome::SkippedNoDirect
        }

        async fn send_to_machine(&self, machine: MachineId, frame: Bytes) -> DirectAckHedgeOutcome {
            let _ = self.tx.send((machine, frame));
            self.outcome
        }
    }

    struct DirectDurableFixture {
        harness: InboxHarness,
        history_service: crate::history::HistoryService,
        history: crate::history::HistoryHandle,
        sender: AgentKeypair,
        machine: MachineKeypair,
        sent: mpsc::UnboundedReceiver<(MachineId, Bytes)>,
        queue: mpsc::Sender<DirectDurableJob>,
        worker: JoinHandle<()>,
    }

    impl Drop for DirectDurableFixture {
        fn drop(&mut self) {
            self.worker.abort();
        }
    }

    impl DirectDurableFixture {
        async fn new(outcome: DirectAckHedgeOutcome) -> Self {
            let sender = test_keypair();
            let machine = MachineKeypair::generate().expect("machine");
            let (tx, sent) = mpsc::unbounded_channel();
            let transport = Arc::new(DirectTransport { tx, outcome });
            let mut harness =
                make_inbox_harness_with_hedge(&sender, None, None, Some(transport)).await;
            let history_service = attach_history(&mut harness);
            let history = harness.pipeline.history.clone().expect("history handle");
            let (queue, rx) = mpsc::channel(DIRECT_DURABLE_QUEUE_CAPACITY);
            let worker = spawn_direct_durable_worker(rx, harness.pipeline.clone());
            Self {
                harness,
                history_service,
                history,
                sender,
                machine,
                sent,
                queue,
                worker,
            }
        }

        fn envelope(&self, request_byte: u8, payload: &[u8]) -> DmEnvelope {
            let mut envelope = craft_unsigned_payload_envelope_versioned(
                &self.harness,
                &self.sender,
                self.machine.machine_id(),
                request_byte,
                DM_PROTOCOL_DURABLE_ACK,
                payload.to_vec(),
            );
            sign_envelope_with_agent(&mut envelope, &self.sender);
            let mut attestation = DmOriginAttestation::for_envelope(
                &envelope,
                self.machine.public_key().as_bytes().to_vec(),
            );
            attestation.sign(&self.machine).expect("attest");
            envelope.origin_attestation = Some(attestation);
            envelope
        }

        fn frame(&self, envelope: &DmEnvelope) -> Vec<u8> {
            crate::direct::encode_direct_durable_dm(
                self.sender.public_key().as_bytes(),
                &envelope.to_wire_bytes().expect("encode"),
            )
            .expect("frame")
        }

        fn enqueue(&self, peer: MachineId, frame: &[u8]) -> DirectDurableAdmission {
            enqueue_direct_durable(&self.queue, self.sender.agent_id(), peer, frame)
        }

        async fn next_direct_ack(&mut self) -> (MachineId, [u8; 16], DmAckOutcome) {
            let (machine, wire) = tokio::time::timeout(Duration::from_secs(5), self.sent.recv())
                .await
                .expect("a direct ACK in time")
                .expect("transport open");
            let envelope = DmEnvelope::from_wire_bytes(&wire).expect("ACK decodes");
            assert_eq!(envelope.protocol_version, DM_PROTOCOL_DURABLE_ACK);
            match envelope.body {
                DmBody::Ack(ack) => (machine, ack.acks_request_id, ack.outcome),
                other => panic!("expected an ACK, got {other:?}"),
            }
        }

        async fn assert_nothing_stored_or_acked(&mut self, request_byte: u8) {
            assert_no_delivery(&mut self.harness.receiver).await;
            assert!(self.sent.try_recv().is_err(), "no ACK may be sent");
            assert!(committed_rows(&self.history, &self.sender, request_byte).is_empty());
        }
    }

    #[tokio::test]
    async fn a_direct_durable_dm_is_committed_then_acked_on_its_own_connection() {
        let mut fx = DirectDurableFixture::new(DirectAckHedgeOutcome::Sent).await;
        let mut gossip_acks = watch_acks_to(&fx.harness, &fx.sender).await;
        let machine = fx.machine.machine_id();
        let frame = fx.frame(&fx.envelope(0xA1, b"direct hello"));

        assert_eq!(fx.enqueue(machine, &frame), DirectDurableAdmission::Queued);
        assert_eq!(
            fx.next_direct_ack().await,
            (machine, [0xA1; 16], DmAckOutcome::Accepted)
        );
        assert_eq!(
            committed_rows(&fx.history, &fx.sender, 0xA1).len(),
            1,
            "the row exists by the time the ACK is sent"
        );
        let delivered = fx.harness.receiver.recv().await.expect("delivery");
        assert_eq!(delivered.payload, b"direct hello");
        assert!(
            tokio::time::timeout(Duration::from_millis(300), gossip_acks.recv())
                .await
                .is_err(),
            "a sent direct ACK is not repeated over gossip"
        );
    }

    #[tokio::test]
    async fn a_direct_durable_ack_falls_back_to_gossip_when_the_connection_fails() {
        let mut fx = DirectDurableFixture::new(DirectAckHedgeOutcome::Failed).await;
        let mut gossip_acks = watch_acks_to(&fx.harness, &fx.sender).await;
        let frame = fx.frame(&fx.envelope(0xA2, b"direct hello"));

        assert_eq!(
            fx.enqueue(fx.machine.machine_id(), &frame),
            DirectDurableAdmission::Queued
        );
        assert_eq!(
            next_ack_outcome(&mut gossip_acks).await,
            DmAckOutcome::Accepted
        );
        assert!(fx.sent.try_recv().is_ok(), "the connection is tried first");
    }

    #[tokio::test]
    async fn a_direct_durable_dm_is_not_acked_when_the_commit_fails() {
        let mut fx = DirectDurableFixture::new(DirectAckHedgeOutcome::Sent).await;
        let frame = fx.frame(&fx.envelope(0xA3, b"direct hello"));
        let (stopped, _dir) = {
            let dir = tempfile::tempdir().expect("tempdir");
            let config = crate::history::HistoryConfig {
                db_path: Some(dir.path().join("history.db")),
                ..crate::history::HistoryConfig::daemon_default()
            };
            (
                crate::history::HistoryService::start(&config, dir.path()).expect("history"),
                dir,
            )
        };
        std::mem::replace(&mut fx.history_service, stopped)
            .shutdown()
            .await;

        assert_eq!(
            fx.enqueue(fx.machine.machine_id(), &frame),
            DirectDurableAdmission::Queued
        );
        fx.assert_nothing_stored_or_acked(0xA3).await;
    }

    /// The dropped frame costs nothing: the sender's gossip copy carries the
    /// same request id and is stored and acknowledged as usual.
    #[tokio::test]
    async fn a_full_direct_queue_withholds_the_ack_and_gossip_still_delivers() {
        let mut fx = DirectDurableFixture::new(DirectAckHedgeOutcome::Sent).await;
        let machine = fx.machine.machine_id();
        let (full_queue, _undrained) = mpsc::channel(1);
        let first = fx.frame(&fx.envelope(0xA4, b"first"));
        let second = fx.envelope(0xA5, b"second");
        let second_frame = fx.frame(&second);
        let sender = fx.sender.agent_id();

        assert_eq!(
            enqueue_direct_durable(&full_queue, sender, machine, &first),
            DirectDurableAdmission::Queued
        );
        assert_eq!(
            enqueue_direct_durable(&full_queue, sender, machine, &second_frame),
            DirectDurableAdmission::QueueFull
        );
        fx.assert_nothing_stored_or_acked(0xA5).await;

        let mut gossip_acks = watch_acks_to(&fx.harness, &fx.sender).await;
        dispatch_subscription_message(
            &fx.harness.pipeline,
            wrap_in_pubsub(&fx.harness, &fx.sender, &second),
            false,
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut gossip_acks).await,
            DmAckOutcome::Accepted
        );
        assert_eq!(committed_rows(&fx.history, &fx.sender, 0xA5).len(), 1);
    }

    #[tokio::test]
    async fn a_direct_durable_dm_from_another_machine_is_refused() {
        let mut fx = DirectDurableFixture::new(DirectAckHedgeOutcome::Sent).await;
        let carrier = MachineId([0x77; 32]);
        let frame = fx.frame(&fx.envelope(0xA6, b"carried by another peer"));
        assert_eq!(
            fx.enqueue(carrier, &frame),
            DirectDurableAdmission::Refused("machine_mismatch")
        );

        // The carrier rewrites the claim to its own machine. The attestation
        // no longer covers it, so the worker drops the frame.
        let mut forged = fx.envelope(0xA6, b"carried by another peer");
        forged.sender_machine_id = *carrier.as_bytes();
        let forged = fx.frame(&forged);
        assert_eq!(fx.enqueue(carrier, &forged), DirectDurableAdmission::Queued);
        fx.assert_nothing_stored_or_acked(0xA6).await;
    }

    #[tokio::test]
    async fn a_direct_durable_dm_needs_the_senders_own_key() {
        let mut fx = DirectDurableFixture::new(DirectAckHedgeOutcome::Sent).await;
        let machine = fx.machine.machine_id();
        let wire = fx.envelope(0xA7, b"hello").to_wire_bytes().expect("encode");
        let other = test_keypair();
        let wrong_key =
            crate::direct::encode_direct_durable_dm(other.public_key().as_bytes(), &wire)
                .expect("frame");

        assert_eq!(
            fx.enqueue(machine, &wrong_key),
            DirectDurableAdmission::Refused("key_mismatch")
        );
        assert_eq!(
            enqueue_direct_durable(&fx.queue, other.agent_id(), machine, &wrong_key),
            DirectDurableAdmission::Refused("sender_mismatch"),
            "a valid key for another agent does not carry this sender's envelope"
        );
        fx.assert_nothing_stored_or_acked(0xA7).await;
    }

    #[tokio::test]
    async fn a_direct_durable_frame_takes_only_attested_durable_payloads() {
        let fx = DirectDurableFixture::new(DirectAckHedgeOutcome::Sent).await;
        let machine = fx.machine.machine_id();
        let mut unattested = fx.envelope(0xA8, b"hello");
        unattested.origin_attestation = None;
        let mut v1 = fx.envelope(0xA8, b"hello");
        v1.protocol_version = DM_PROTOCOL_V1;
        for (envelope, reason) in [(unattested, "unattested"), (v1, "not_a_durable_payload")] {
            assert_eq!(
                fx.enqueue(machine, &fx.frame(&envelope)),
                DirectDurableAdmission::Refused(reason)
            );
        }
        assert_eq!(
            fx.enqueue(machine, crate::direct::DIRECT_DURABLE_DM_PREFIX),
            DirectDurableAdmission::Refused("malformed_frame")
        );
    }

    /// A sender that missed the direct ACK retries over gossip with the same
    /// request id: one row, one delivery, and an ACK each time.
    #[tokio::test]
    async fn a_gossip_retry_of_a_direct_durable_dm_is_acked_but_not_delivered_again() {
        let mut fx = DirectDurableFixture::new(DirectAckHedgeOutcome::Sent).await;
        let machine = fx.machine.machine_id();
        let envelope = fx.envelope(0xA9, b"once");
        let frame = fx.frame(&envelope);
        for _ in 0..2 {
            assert_eq!(fx.enqueue(machine, &frame), DirectDurableAdmission::Queued);
            assert_eq!(fx.next_direct_ack().await.2, DmAckOutcome::Accepted);
        }

        let mut gossip_acks = watch_acks_to(&fx.harness, &fx.sender).await;
        dispatch_subscription_message(
            &fx.harness.pipeline,
            wrap_in_pubsub(&fx.harness, &fx.sender, &envelope),
            false,
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut gossip_acks).await,
            DmAckOutcome::Accepted
        );
        assert_eq!(
            fx.harness.receiver.recv().await.expect("delivery").payload,
            b"once"
        );
        assert_no_delivery(&mut fx.harness.receiver).await;
        assert_eq!(committed_rows(&fx.history, &fx.sender, 0xA9).len(), 1);
    }

    /// The exec sender publishes every frame twice, so a skipped ACK must
    /// stay skipped for the second copy.
    #[tokio::test]
    async fn exec_control_frames_get_no_accepted_ack_and_bulk_frames_keep_it() {
        use crate::exec::protocol::{encode_frame_payload, ExecFrame, ExecRequestId};
        let sender = test_keypair();
        let machine = MachineId([0xB1; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let (route_tx, mut routed) = mpsc::channel(4);
        harness.pipeline.typed_payload_routes = DmInboxConfig::default()
            .with_typed_payload_route(crate::exec::EXEC_DM_PREFIX.to_vec(), route_tx)
            .typed_payload_routes;
        let mut acks = watch_acks_to(&harness, &sender).await;
        let request_id = ExecRequestId([0xB1; 16]);
        let message = |frame: &ExecFrame, request_byte: u8| {
            let mut envelope = craft_unsigned_payload_envelope_versioned(
                &harness,
                &sender,
                machine,
                request_byte,
                DM_PROTOCOL_V1,
                encode_frame_payload(frame).expect("encode frame"),
            );
            sign_envelope_with_agent(&mut envelope, &sender);
            wrap_in_pubsub(&harness, &sender, &envelope)
        };

        let renewal = message(&ExecFrame::LeaseRenew { request_id }, 0xB1);
        for _ in 0..2 {
            dispatch_subscription_message(&harness.pipeline, renewal.clone(), false).await;
        }
        assert!(routed.try_recv().is_ok(), "the renewal reaches the route");
        assert!(routed.try_recv().is_err(), "the second copy does not");
        assert!(
            tokio::time::timeout(Duration::from_millis(300), acks.recv())
                .await
                .is_err(),
            "neither copy is acknowledged"
        );

        let output = ExecFrame::Stdout {
            request_id,
            seq: 0,
            data: vec![7; 64],
        };
        dispatch_subscription_message(&harness.pipeline, message(&output, 0xB2), false).await;
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
    }

    /// C5: the sender waiter completes on the envelope request_id only.
    /// Direct send-ok is not a receipt.
    #[tokio::test]
    async fn waiter_completes_on_envelope_request_id_not_direct_send_ok() {
        let inflight = InFlightAcks::new();
        let request_id = [0xC7; 16];
        let ack_sender = AgentId([0x11; 32]);
        let ack_machine = MachineId([0x22; 32]);
        let mut rx = inflight.register_for_protocol(
            request_id,
            DM_PROTOCOL_DURABLE_ACK,
            ack_sender,
            Some(ack_machine),
        );

        assert_eq!(
            direct_ack_hedge_outcome(true, Some(true)),
            DirectAckHedgeOutcome::Sent,
            "a live Direct send-ok is only a hedge, not a receipt"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut rx)
                .await
                .is_err(),
            "Direct send-ok must not complete the waiter"
        );

        assert!(
            inflight.resolve_for_protocol(
                &request_id,
                DM_PROTOCOL_DURABLE_ACK,
                ack_sender,
                ack_machine,
                DmAckOutcome::Accepted,
            ),
            "the waiter is keyed on the ACK envelope request_id"
        );
        assert_eq!(
            rx.await.expect("oneshot"),
            DmAckOutcome::Accepted,
            "only the matching request_id envelope completes the waiter"
        );
    }

    /// #380 leaf-reverse-ACK: the failing fleet case, end-to-end at the
    /// PubSubManager level. A Leaf receiver with ZERO prior subscription
    /// state (no C2/C4 connect-event warm) receives a durable DM. The fix
    /// pre-subscribes the sender's inbox topic ON RECEIPT (the authoritative
    /// moment), so the ACK publish that follows has a gossip route. Also
    /// verifies the agent→machine registration for the C5 Direct hedge.
    #[tokio::test]
    async fn leaf_receiver_of_durable_dm_pre_subscribes_sender_inbox_on_receipt() {
        let sender = test_keypair();
        let machine_kp = MachineKeypair::generate().expect("machine");
        let machine = machine_kp.machine_id();
        let harness = make_inbox_harness(&sender, Some(machine), None).await;

        // Zero prior subscription state: prove the sender's inbox topic is
        // NOT in PlumTree before the DM arrives (the leaf fleet condition).
        let sender_inbox_topic_id = dm_inbox_topic(&sender.agent_id());
        let sender_inbox_name = DmInboxService::inbox_topic_name(&sender.agent_id());
        let before = harness.pipeline.pubsub.plumtree_topic_ids().await;
        assert!(
            !before.contains(&sender_inbox_topic_id),
            "precondition: sender inbox topic NOT subscribed (the leaf zero-state case)"
        );

        // Build a real durable v2 envelope using the production builder.
        let request_id = [0xE1; 16];
        let created = now_unix_ms();
        let envelope = EnvelopeBuilder::build_payload_envelope_with_version(
            DM_PROTOCOL_DURABLE_ACK,
            request_id,
            &sender.agent_id(),
            &machine,
            &machine_kp,
            &harness.recipient_agent_id,
            &harness.recipient_kem.public_bytes,
            created,
            created + ACK_ENVELOPE_LIFETIME_MS,
            b"leaf-reverse-ack-proof".to_vec(),
            |bytes| {
                ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(sender.secret_key(), bytes)
                    .map(|sig| sig.as_bytes().to_vec())
                    .map_err(|e| e.to_string())
            },
        )
        .expect("build durable envelope");
        let encoded = Bytes::from(envelope.to_wire_bytes().expect("encode"));

        let msg = PubSubMessage {
            topic: sender_inbox_name.clone(),
            payload: encoded,
            sender: Some(sender.agent_id()),
            sender_public_key: Some(sender.public_key().as_bytes().to_vec()),
            verified: true,
            trust_level: None,
            raw_envelope: None,
        };
        harness
            .pipeline
            .handle_incoming(msg, false, crate::dm::DmAckIngress::Subscription)
            .await;

        // The fix: the sender's inbox topic is now subscribed (the receipt
        // is the trigger), so the ACK publish has peers.
        let after = harness.pipeline.pubsub.plumtree_topic_ids().await;
        assert!(
            after.contains(&sender_inbox_topic_id),
            "receipt of a durable DM must pre-subscribe the sender's inbox for the reverse ACK: {after:?}"
        );
        assert!(
            harness
                .pipeline
                .pubsub
                .is_topic_subscribed(&sender_inbox_name)
                .await,
            "the subscription must be live (membership hold), not a one-shot refresh"
        );

        // The agent→machine mapping is registered from the envelope (fix b),
        // so the C5 Direct hedge can look up the sender.
        assert_eq!(
            harness.pipeline.dm.get_machine_id(&sender.agent_id()).await,
            Some(machine),
            "the verified envelope must register the sender's agent→machine binding for the C5 Direct hedge"
        );
    }

    fn signed_v1_ack_envelope_bytes(
        sender: &AgentKeypair,
        machine_kp: &MachineKeypair,
        recipient_agent_id: &AgentId,
        request_id: [u8; 16],
    ) -> Bytes {
        let created = now_unix_ms();
        let mut envelope = DmEnvelope {
            protocol_version: DM_PROTOCOL_V1,
            request_id,
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *machine_kp.machine_id().as_bytes(),
            recipient_agent_id: *recipient_agent_id.as_bytes(),
            created_at_unix_ms: created,
            expires_at_unix_ms: created + ACK_ENVELOPE_LIFETIME_MS,
            body: EnvelopeBuilder::build_ack_body(request_id, DmAckOutcome::Accepted),
            signature: Vec::new(),
            origin_attestation: None,
        };
        sign_envelope(&mut envelope, sender);
        let mut attestation = DmOriginAttestation::for_envelope(
            &envelope,
            machine_kp.public_key().as_bytes().to_vec(),
        );
        attestation.sign(machine_kp).expect("attest v1 ACK");
        envelope.origin_attestation = Some(attestation);
        Bytes::from(envelope.to_wire_bytes().expect("encode v1 ACK"))
    }

    fn signed_ack_envelope_bytes(
        sender: &AgentKeypair,
        machine_kp: &MachineKeypair,
        recipient_agent_id: &AgentId,
        request_id: [u8; 16],
    ) -> Bytes {
        let created = now_unix_ms();
        let mut envelope = DmEnvelope {
            protocol_version: DM_PROTOCOL_DURABLE_ACK,
            request_id,
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *machine_kp.machine_id().as_bytes(),
            recipient_agent_id: *recipient_agent_id.as_bytes(),
            created_at_unix_ms: created,
            expires_at_unix_ms: created + ACK_ENVELOPE_LIFETIME_MS,
            body: EnvelopeBuilder::build_ack_body(request_id, DmAckOutcome::Accepted),
            signature: Vec::new(),
            origin_attestation: None,
        };
        sign_envelope(&mut envelope, sender);
        let mut attestation = DmOriginAttestation::for_envelope(
            &envelope,
            machine_kp.public_key().as_bytes().to_vec(),
        );
        attestation.sign(machine_kp).expect("attest ACK");
        envelope.origin_attestation = Some(attestation);
        Bytes::from(envelope.to_wire_bytes().expect("encode ACK"))
    }

    /// C5 receive path: ingesting the same ACK envelope via Direct/typed
    /// completes the waiter. Fan-out as a user DM must not happen.
    #[tokio::test]
    async fn direct_typed_ack_envelope_completes_waiter_on_request_id() {
        let sender = test_keypair();
        let machine_kp = MachineKeypair::generate().expect("machine");
        let machine = machine_kp.machine_id();
        let harness = make_inbox_harness(&sender, Some(machine), None).await;
        let request_id = [0xC8; 16];
        let (waiter, ingress_cell) = harness
            .pipeline
            .inflight
            .register_for_protocol_with_provenance(
                request_id,
                DM_PROTOCOL_DURABLE_ACK,
                sender.agent_id(),
                Some(machine),
            );

        let created = now_unix_ms();
        let mut envelope = DmEnvelope {
            protocol_version: DM_PROTOCOL_DURABLE_ACK,
            request_id: [0xC8; 16],
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *machine.as_bytes(),
            recipient_agent_id: *harness.recipient_agent_id.as_bytes(),
            created_at_unix_ms: created,
            expires_at_unix_ms: created + ACK_ENVELOPE_LIFETIME_MS,
            body: EnvelopeBuilder::build_ack_body(request_id, DmAckOutcome::Accepted),
            signature: Vec::new(),
            origin_attestation: None,
        };
        sign_envelope(&mut envelope, &sender);
        let mut attestation = DmOriginAttestation::for_envelope(
            &envelope,
            machine_kp.public_key().as_bytes().to_vec(),
        );
        attestation.sign(&machine_kp).expect("attest ACK");
        envelope.origin_attestation = Some(attestation);
        let encoded = Bytes::from(envelope.to_wire_bytes().expect("encode ACK"));

        assert!(
            harness
                .pipeline
                .ingest_direct_ack_envelope(
                    sender.agent_id(),
                    sender.public_key().as_bytes().to_vec(),
                    encoded,
                )
                .await,
            "the Direct/typed payload is the ACK envelope"
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("waiter must complete from the Direct-ingested envelope")
                .expect("oneshot"),
            DmAckOutcome::Accepted
        );
        assert_eq!(
            *ingress_cell.lock().expect("cell"),
            Some(crate::dm::DmAckIngress::DirectTyped),
            "#461: the direct-typed hedge that carried the winning ACK must be reported"
        );
    }

    /// #563 P2: an authenticated V1 (non-durable) ACK resolves its v1 waiter
    /// NORMALLY — no failure, no negotiation change — but must NOT stamp
    /// provenance: `observed_ack_ingress` describes the DURABLE-ACK
    /// transport, and the HTTP mapper omits the field when it is None. The
    /// envelope is fully signed/attested and flows through the REAL
    /// subscription dispatch seam, exactly like a v1 gossip ACK would.
    #[tokio::test]
    async fn v1_ack_resolves_waiter_but_stamps_no_durable_ingress() {
        let sender = test_keypair();
        let machine_kp = MachineKeypair::generate().expect("machine");
        let machine = machine_kp.machine_id();
        let harness = make_inbox_harness(&sender, Some(machine), None).await;
        let request_id = [0xCB; 16];
        let (waiter, ingress_cell) = harness
            .pipeline
            .inflight
            .register_for_protocol_with_provenance(
                request_id,
                DM_PROTOCOL_V1,
                sender.agent_id(),
                Some(machine),
            );
        let encoded = signed_v1_ack_envelope_bytes(
            &sender,
            &machine_kp,
            &harness.recipient_agent_id,
            request_id,
        );
        let message = PubSubMessage {
            topic: String::from("dm-inbox"),
            payload: encoded,
            sender: Some(sender.agent_id()),
            sender_public_key: Some(sender.public_key().as_bytes().to_vec()),
            verified: true,
            trust_level: None,
            raw_envelope: None,
        };
        dispatch_subscription_message(&harness.pipeline, message, false).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("v1 waiter must complete NORMALLY (no v1 failure)")
                .expect("oneshot"),
            DmAckOutcome::Accepted,
            "v1 ACKs keep their existing semantics"
        );
        assert_eq!(
            *ingress_cell.lock().expect("cell"),
            None,
            "#563: a v1 ACK must not populate durable-ACK provenance; the HTTP mapper omits the field on None"
        );
    }

    /// #461: an authenticated ACK delivered through the subscription-labelled
    /// ingress (the exact `handle_incoming` call `spawn_subscription_loop`
    /// makes) stamps `Subscription`. The literal loop wrapper itself needs
    /// transport-signed gossip frames and is not hermetically drivable; this
    /// exercises its precise stamping call site.
    #[tokio::test]
    async fn subscription_labelled_ack_stamps_subscription_ingress() {
        let sender = test_keypair();
        let machine_kp = MachineKeypair::generate().expect("machine");
        let machine = machine_kp.machine_id();
        let harness = make_inbox_harness(&sender, Some(machine), None).await;
        let request_id = [0xC9; 16];
        let (waiter, ingress_cell) = harness
            .pipeline
            .inflight
            .register_for_protocol_with_provenance(
                request_id,
                DM_PROTOCOL_DURABLE_ACK,
                sender.agent_id(),
                Some(machine),
            );
        let encoded = signed_ack_envelope_bytes(
            &sender,
            &machine_kp,
            &harness.recipient_agent_id,
            request_id,
        );
        let message = PubSubMessage {
            topic: String::from("dm-inbox"),
            payload: encoded,
            sender: Some(sender.agent_id()),
            sender_public_key: Some(sender.public_key().as_bytes().to_vec()),
            verified: true,
            trust_level: None,
            raw_envelope: None,
        };
        // Production-selected label: the test drives the SAME dispatch seam
        // the subscription loop uses and cannot choose the ingress itself.
        dispatch_subscription_message(&harness.pipeline, message, false).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("waiter must complete from the subscription-labelled ACK")
                .expect("oneshot"),
            DmAckOutcome::Accepted
        );
        assert_eq!(
            *ingress_cell.lock().expect("cell"),
            Some(crate::dm::DmAckIngress::Subscription)
        );
    }

    /// #461: an INVALID-signature ACK leaves the waiter pending and the
    /// provenance cell `None`; the subsequent VALID ACK wins and stamps its
    /// own ingress. Unknown is never fabricated.
    #[tokio::test]
    async fn invalid_signature_ack_leaves_none_then_valid_wins() {
        let sender = test_keypair();
        let machine_kp = MachineKeypair::generate().expect("machine");
        let machine = machine_kp.machine_id();
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let request_id = [0xCA; 16];
        let (mut waiter, ingress_cell) = harness
            .pipeline
            .inflight
            .register_for_protocol_with_provenance(
                request_id,
                DM_PROTOCOL_DURABLE_ACK,
                sender.agent_id(),
                Some(machine),
            );
        let mut corrupted = signed_ack_envelope_bytes(
            &sender,
            &machine_kp,
            &harness.recipient_agent_id,
            request_id,
        )
        .to_vec();
        // Corrupt the trailing signature bytes.
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xFF;
        let bad = Bytes::from(corrupted);
        let bad_message = PubSubMessage {
            topic: String::from("dm-inbox"),
            payload: bad,
            sender: Some(sender.agent_id()),
            sender_public_key: Some(sender.public_key().as_bytes().to_vec()),
            verified: true,
            trust_level: None,
            raw_envelope: None,
        };
        dispatch_subscription_message(&harness.pipeline, bad_message, false).await;
        assert_eq!(*ingress_cell.lock().expect("cell"), None);
        assert!(
            waiter.try_recv().is_err(),
            "an invalid-signature ACK must not resolve the waiter"
        );

        let valid = signed_ack_envelope_bytes(
            &sender,
            &machine_kp,
            &harness.recipient_agent_id,
            request_id,
        );
        let good_message = PubSubMessage {
            topic: String::from("dm-inbox"),
            payload: valid,
            sender: Some(sender.agent_id()),
            sender_public_key: Some(sender.public_key().as_bytes().to_vec()),
            verified: true,
            trust_level: None,
            raw_envelope: None,
        };
        dispatch_subscription_message(&harness.pipeline, good_message, false).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("valid ACK must resolve the waiter after the invalid one")
                .expect("oneshot"),
            DmAckOutcome::Accepted
        );
        assert_eq!(
            *ingress_cell.lock().expect("cell"),
            Some(crate::dm::DmAckIngress::Subscription),
            "the winner's ingress is the SEAM-selected label, not a test-supplied one"
        );
        assert_no_delivery(&mut harness.receiver).await;
    }

    #[test]
    fn ack_publish_eager_topics_are_inbox_and_bus_only() {
        let recipient = AgentId([0xC5; 32]);
        let topics = ack_publish_eager_topics(&recipient, false);
        assert_eq!(topics[0], dm_inbox_topic(&recipient));
        assert_eq!(topics[1], TopicId::from_entity(DM_BUS_TOPIC.as_bytes()));
        assert_eq!(
            topics.len(),
            2,
            "C5b must not prefer eager on any topic except inbox+bus"
        );
    }

    #[test]
    fn ack_publish_eager_topics_leave_only_targeted_inbox_when_opted_out() {
        let recipient = AgentId([0xC6; 32]);
        let topics = ack_publish_eager_topics(&recipient, true);
        assert_eq!(topics, vec![dm_inbox_topic(&recipient)]);
    }

    #[test]
    fn missing_direct_is_skipped_not_failed() {
        assert_eq!(
            direct_ack_hedge_outcome(false, None),
            DirectAckHedgeOutcome::SkippedNoDirect
        );
        assert_eq!(
            direct_ack_hedge_outcome(false, Some(true)),
            DirectAckHedgeOutcome::SkippedNoDirect
        );
    }

    /// The two pre-existing variants must keep their postcard discriminants,
    /// or every 0.37 peer stops decoding our ACKs.
    #[test]
    fn appending_the_new_ack_variant_preserves_legacy_discriminants() {
        let accepted = postcard::to_stdvec(&DmAckOutcome::Accepted).expect("encode accepted");
        assert_eq!(accepted.first(), Some(&0u8), "Accepted must stay variant 0");
        let rejected = postcard::to_stdvec(&DmAckOutcome::RejectedByPolicy {
            reason: String::new(),
        })
        .expect("encode rejected");
        assert_eq!(
            rejected.first(),
            Some(&1u8),
            "RejectedByPolicy must stay variant 1"
        );
        let unavailable = postcard::to_stdvec(&DmAckOutcome::AckSemanticsUnavailable {
            reason: String::new(),
        })
        .expect("encode unavailable");
        assert_eq!(
            unavailable.first(),
            Some(&2u8),
            "AckSemanticsUnavailable must keep the index slice 1 assigned it"
        );
        let conflict = postcard::to_stdvec(&DmAckOutcome::IdempotencyConflict {
            reason: String::new(),
        })
        .expect("encode conflict");
        assert_eq!(
            conflict.first(),
            Some(&3u8),
            "IdempotencyConflict must stay variant 3"
        );
        let refused = postcard::to_stdvec(&DmAckOutcome::PayloadRefused {
            code: String::new(),
        })
        .expect("encode refused");
        assert_eq!(
            refused.first(),
            Some(&4u8),
            "PayloadRefused must be appended last"
        );
    }

    async fn assert_no_delivery(receiver: &mut crate::direct::DirectMessageReceiver) {
        assert!(
            tokio::time::timeout(Duration::from_millis(200), receiver.recv())
                .await
                .is_err(),
            "inbox unexpectedly delivered a rejected message"
        );
    }

    // ── Signature verification ────────────────────────────────────────

    #[test]
    fn verify_envelope_signature_accepts_valid_signature() {
        let sender_kp = test_keypair();
        let recipient_id: [u8; 32] = [4u8; 32];
        let mut envelope = make_unsigned_envelope(&sender_kp, &recipient_id);
        sign_envelope(&mut envelope, &sender_kp);

        assert!(verify_envelope_signature(
            &envelope,
            sender_kp.public_key().as_bytes()
        ));
    }

    #[test]
    fn verify_envelope_signature_rejects_empty_signature() {
        let sender_kp = test_keypair();
        let recipient_id: [u8; 32] = [4u8; 32];
        let envelope = make_unsigned_envelope(&sender_kp, &recipient_id);

        assert!(!verify_envelope_signature(
            &envelope,
            sender_kp.public_key().as_bytes()
        ));
    }

    #[test]
    fn verify_envelope_signature_rejects_wrong_key() {
        let sender_kp = test_keypair();
        let wrong_kp = test_keypair();
        let recipient_id: [u8; 32] = [4u8; 32];
        let mut envelope = make_unsigned_envelope(&sender_kp, &recipient_id);
        sign_envelope(&mut envelope, &sender_kp);

        // Verify with a different public key — must fail because the
        // derived AgentId won't match sender_agent_id in the envelope.
        assert!(!verify_envelope_signature(
            &envelope,
            wrong_kp.public_key().as_bytes()
        ));
    }

    #[test]
    fn verify_envelope_signature_rejects_tampered_body() {
        let sender_kp = test_keypair();
        let recipient_id: [u8; 32] = [4u8; 32];
        let mut envelope = make_unsigned_envelope(&sender_kp, &recipient_id);
        sign_envelope(&mut envelope, &sender_kp);

        // Tamper with the body after signing
        envelope.body = DmBody::Ack(crate::dm::DmAckBody {
            acks_request_id: [99u8; 16],
            outcome: crate::dm::DmAckOutcome::Accepted,
        });

        assert!(!verify_envelope_signature(
            &envelope,
            sender_kp.public_key().as_bytes()
        ));
    }

    #[test]
    fn verify_envelope_signature_rejects_tampered_timestamp() {
        let sender_kp = test_keypair();
        let recipient_id: [u8; 32] = [4u8; 32];
        let mut envelope = make_unsigned_envelope(&sender_kp, &recipient_id);
        sign_envelope(&mut envelope, &sender_kp);

        // Tamper with timestamp after signing
        envelope.created_at_unix_ms = 0;

        assert!(!verify_envelope_signature(
            &envelope,
            sender_kp.public_key().as_bytes()
        ));
    }

    #[test]
    fn verify_envelope_signature_rejects_garbage_public_key() {
        let sender_kp = test_keypair();
        let recipient_id: [u8; 32] = [4u8; 32];
        let mut envelope = make_unsigned_envelope(&sender_kp, &recipient_id);
        sign_envelope(&mut envelope, &sender_kp);

        let garbage_key = [0xFFu8; 3200]; // ML-DSA-65 public keys are 807 bytes
        assert!(!verify_envelope_signature(&envelope, &garbage_key));
    }

    #[test]
    fn verify_envelope_signature_rejects_empty_public_key() {
        let sender_kp = test_keypair();
        let recipient_id: [u8; 32] = [4u8; 32];
        let mut envelope = make_unsigned_envelope(&sender_kp, &recipient_id);
        sign_envelope(&mut envelope, &sender_kp);

        assert!(!verify_envelope_signature(&envelope, &[]));
    }

    #[test]
    fn verify_envelope_signature_rejects_tampered_sender_id() {
        let sender_kp = test_keypair();
        let recipient_id: [u8; 32] = [4u8; 32];
        let mut envelope = make_unsigned_envelope(&sender_kp, &recipient_id);
        sign_envelope(&mut envelope, &sender_kp);

        // Tamper with sender_agent_id after signing
        envelope.sender_agent_id = [0xFFu8; 32];

        assert!(!verify_envelope_signature(
            &envelope,
            sender_kp.public_key().as_bytes()
        ));
    }

    // ── Enforcement point 3: revocation gate ──────────────────────────

    /// A DM from a revoked sender MUST be dropped and counted in
    /// `incoming_dropped_revoked` (issue #130, EP3). The revocation is applied
    /// via the real `verify_and_insert` receive path with a valid
    /// self-revocation, and the assertion reads the real production counter —
    /// so this fails if the drop or the counter side-effect regresses.
    #[test]
    fn revoked_sender_dm_is_dropped_and_counted() {
        let dm = DirectMessaging::new();
        // A machine that is NOT revoked — isolates the drop to the agent revocation.
        let clean_machine = MachineId([0xAB; 32]);

        // A foreign sender self-revokes its own agent-id (valid authority).
        let sender_kp = test_keypair();
        let sender = sender_kp.agent_id();
        let now = now_unix_ms() / 1000;
        let record = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(sender),
            sender_kp.public_key(),
            sender_kp.secret_key(),
            now,
            Some("compromised".to_string()),
        )
        .expect("sign self-revocation");
        let mut set = RevocationSet::new();
        set.verify_and_insert(record, None)
            .expect("self-revocation verifies and inserts");

        // A revoked sender's DM is dropped and increments the counter.
        let before = dm.diagnostics_snapshot().stats.incoming_dropped_revoked;
        assert!(
            drop_if_sender_revoked(&dm, &set, &sender, &clean_machine),
            "a DM from a revoked sender must be dropped"
        );
        let after = dm.diagnostics_snapshot().stats.incoming_dropped_revoked;
        assert_eq!(
            after,
            before + 1,
            "dropping a revoked DM must increment incoming_dropped_revoked"
        );

        // A non-revoked sender is NOT dropped and does NOT move the counter —
        // proving the gate is precise, not a blanket drop.
        let other = test_keypair().agent_id();
        assert!(
            !drop_if_sender_revoked(&dm, &set, &other, &clean_machine),
            "a DM from a non-revoked sender must pass the gate"
        );
        assert_eq!(
            dm.diagnostics_snapshot().stats.incoming_dropped_revoked,
            after,
            "a passing DM must not touch incoming_dropped_revoked"
        );
    }

    #[tokio::test]
    async fn trusted_sender_cannot_bypass_revoked_authenticated_machine_with_clean_claim() {
        let sender = test_keypair();
        let revoked_machine = MachineKeypair::generate().expect("revoked machine keygen");
        let clean_claim = MachineId([0xB2; 32]);
        let mut harness = make_inbox_harness(
            &sender,
            Some(revoked_machine.machine_id()),
            Some(&revoked_machine),
        )
        .await;

        let message = payload_message(&harness, &sender, clean_claim, 0x11);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_trust_rejected,
            1,
            "authenticated-machine mismatch must be an observable policy rejection"
        );
    }

    #[tokio::test]
    async fn trusted_sender_matching_clean_authenticated_machine_is_delivered() {
        let sender = test_keypair();
        let clean_machine = MachineId([0xC3; 32]);
        let mut harness = make_inbox_harness(&sender, Some(clean_machine), None).await;

        let message = payload_message(&harness, &sender, clean_machine, 0x22);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("delivery timeout")
            .expect("delivery stream closed");
        assert_eq!(delivered.sender, sender.agent_id());
        assert_eq!(delivered.machine_id, clean_machine);
        assert_eq!(delivered.trust_decision, Some(TrustDecision::Accept));
    }

    #[tokio::test]
    async fn unknown_binding_fallback_checks_claimed_machine_revocation() {
        let sender = test_keypair();
        let revoked_machine = MachineKeypair::generate().expect("revoked machine keygen");
        let mut harness = make_inbox_harness(&sender, None, Some(&revoked_machine)).await;

        let message = payload_message(&harness, &sender, revoked_machine.machine_id(), 0x33);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            1
        );
    }

    #[tokio::test]
    async fn unknown_binding_fallback_allows_clean_claimed_machine() {
        let sender = test_keypair();
        let clean_claim = MachineId([0xD4; 32]);
        let mut harness = make_inbox_harness(&sender, None, None).await;

        let message = payload_message(&harness, &sender, clean_claim, 0x44);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("delivery timeout")
            .expect("delivery stream closed");
        assert_eq!(delivered.machine_id, clean_claim);
        assert_eq!(delivered.trust_decision, Some(TrustDecision::Accept));
    }

    // ── Issue #213: origin-machine attestation acceptance tests ─────────────

    /// #213 SPOOF: an attacker holding the agent key (but NOT machine B's
    /// key) claims unrevoked machine B in the envelope. The attestation they
    /// can produce (signed by their own machine A's key) fails the
    /// key↔machine-id hash binding — hard drop, even with NO retained
    /// binding and B unrevoked. This is the core #213 acceptance criterion:
    /// a revoked origin cannot hide behind an unrevoked claim.
    #[tokio::test]
    async fn spoof_agent_key_holder_claiming_unrevoked_machine_is_rejected() {
        let sender = test_keypair();
        let attacker_machine = MachineKeypair::generate().expect("attacker machine keygen");
        let unrevoked_b = MachineId([0xB9; 32]);
        // No retained binding, no revocations: ONLY the attestation gate can
        // catch this (the #184 fallback alone would accept the claim).
        let mut harness = make_inbox_harness(&sender, None, None).await;

        let mut envelope = craft_unsigned_payload_envelope(&harness, &sender, unrevoked_b, 0x51);
        sign_envelope_with_agent(&mut envelope, &sender);
        // Attacker attaches the best attestation they can mint: their OWN
        // machine key over fields claiming machine B.
        let mut attestation = DmOriginAttestation::for_envelope(
            &envelope,
            attacker_machine.public_key().as_bytes().to_vec(),
        );
        attestation
            .sign(&attacker_machine)
            .expect("attacker attest");
        envelope.origin_attestation = Some(attestation);
        assert_eq!(
            envelope.verify_origin_attestation(),
            Err(crate::dm::OriginAttestationError::KeyBindingMismatch)
        );

        let message = wrap_in_pubsub(&harness, &sender, &envelope);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_trust_rejected,
            1,
            "an invalid attestation must be an observable hard rejection"
        );
    }

    /// #213 SPOOF (variant): a forged/garbage attestation signature is a
    /// hard drop, never a fallback to the claimed machine.
    #[tokio::test]
    async fn spoof_forged_attestation_signature_is_rejected() {
        let sender = test_keypair();
        let machine = MachineKeypair::generate().expect("machine keygen");
        let mut harness = make_inbox_harness(&sender, None, None).await;

        let mut envelope =
            craft_unsigned_payload_envelope(&harness, &sender, machine.machine_id(), 0x52);
        sign_envelope_with_agent(&mut envelope, &sender);
        let mut attestation =
            DmOriginAttestation::for_envelope(&envelope, machine.public_key().as_bytes().to_vec());
        // Garbage signature of the right length class: parses or not, it
        // must never verify.
        attestation.signature = vec![0xAB; 3309];
        envelope.origin_attestation = Some(attestation);

        let message = wrap_in_pubsub(&harness, &sender, &envelope);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_trust_rejected,
            1
        );
    }

    /// #213 strip residual, after #1659. The receiver has no retained binding
    /// and does not attribute revoked origin A to the sender: A is not a
    /// contact machine and not a binding tombstone. ADR 0021 still accepts
    /// the clean claim of B. #1659 refuses the same strip once a machine
    /// revocation is known for the sender
    /// (`issue1659_unattested_pre213_claim_is_refused_when_agent_machine_is_revoked`).
    #[tokio::test]
    async fn strip_downgrade_residual_delivered_under_transition_policy() {
        let sender = test_keypair();
        let true_origin_a = MachineKeypair::generate().expect("origin machine keygen");
        let unrevoked_b = MachineId([0xB8; 32]);
        // Cold receiver: NO retained binding. True origin A IS revoked.
        let mut harness = make_inbox_harness(&sender, None, Some(&true_origin_a)).await;

        // Stripped envelope: agent-signed, no attestation, claims B.
        let stripped = payload_message(&harness, &sender, unrevoked_b, 0x53);
        harness
            .pipeline
            .handle_incoming(stripped, false, crate::dm::DmAckIngress::Subscription)
            .await;

        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("ADR 0021 still accepts this unattributed strip")
            .expect("delivery stream closed");
        assert_eq!(
            delivered.machine_id, unrevoked_b,
            "strip residual: the unattested claim of B is accepted (ADR 0021 residual)"
        );
    }

    async fn record_contact_machine(harness: &InboxHarness, agent: &AgentId, machine: MachineId) {
        harness
            .pipeline
            .contacts
            .write()
            .await
            .add_machine(agent, crate::contacts::MachineRecord::new(machine, None));
    }

    async fn insert_machine_revocation(harness: &InboxHarness, machine: &MachineKeypair) {
        let record = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Machine(machine.machine_id()),
            machine.public_key(),
            machine.secret_key(),
            now_unix_ms() / 1000,
            Some("compromised machine".to_string()),
        )
        .expect("sign machine revocation");
        harness
            .pipeline
            .revocation_set
            .write()
            .await
            .verify_and_insert(record, None)
            .expect("insert machine revocation");
    }

    /// #1659: the absent-attestation path credits a DM to the retained clean
    /// binding. A second machine of the same agent is revoked and still
    /// recorded on the contact (announcements keep that record). An
    /// unattested DM that names the clean binding must be refused on both
    /// subscription loops (per-agent inbox topic and the compatibility bus).
    /// Both loops call `handle_incoming`; `ack_legacy_bus` is the only
    /// difference between them.
    #[tokio::test]
    async fn issue1659_unattested_dm_naming_clean_binding_is_refused() {
        let sender = test_keypair();
        let clean = MachineKeypair::generate().expect("clean machine keygen");
        let revoked = MachineKeypair::generate().expect("revoked machine keygen");
        let mut harness = make_inbox_harness(&sender, Some(clean.machine_id()), None).await;
        record_contact_machine(&harness, &sender.agent_id(), revoked.machine_id()).await;
        insert_machine_revocation(&harness, &revoked).await;

        for (ack_legacy_bus, request_byte) in [(false, 0x71u8), (true, 0x72u8)] {
            let message = payload_message(&harness, &sender, clean.machine_id(), request_byte);
            harness
                .pipeline
                .handle_incoming(
                    message,
                    ack_legacy_bus,
                    crate::dm::DmAckIngress::Subscription,
                )
                .await;
        }

        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            2,
            "each unattested DM must hit the machine-revocation refusal"
        );
    }

    /// #1659, pre-#213 peer: no retained binding, so today's code accepts the
    /// clean claim. The sender's contact still names a revoked machine, so
    /// the unattested DM is refused.
    #[tokio::test]
    async fn issue1659_unattested_pre213_claim_is_refused_when_agent_machine_is_revoked() {
        let sender = test_keypair();
        let revoked = MachineKeypair::generate().expect("revoked machine keygen");
        let clean_claim = MachineId([0xE5; 32]);
        let mut harness = make_inbox_harness(&sender, None, None).await;
        record_contact_machine(&harness, &sender.agent_id(), revoked.machine_id()).await;
        insert_machine_revocation(&harness, &revoked).await;

        let message = payload_message(&harness, &sender, clean_claim, 0x73);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            1
        );
    }

    /// #1659 control: a machine revocation for some other device does not
    /// belong to this agent. The absent-attestation path still delivers.
    #[tokio::test]
    async fn issue1659_unattested_dm_accepted_when_agent_has_no_machine_revocation() {
        let sender = test_keypair();
        let clean = MachineId([0xC6; 32]);
        let unrelated = MachineKeypair::generate().expect("unrelated machine keygen");
        let mut harness = make_inbox_harness(&sender, Some(clean), None).await;
        record_contact_machine(&harness, &sender.agent_id(), clean).await;
        insert_machine_revocation(&harness, &unrelated).await;

        let message = payload_message(&harness, &sender, clean, 0x74);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("an agent with no machine revocation still accepts an unattested DM")
            .expect("delivery stream closed");
        assert_eq!(delivered.sender, sender.agent_id());
        assert_eq!(delivered.machine_id, clean);
        assert_eq!(delivered.trust_decision, Some(TrustDecision::Accept));
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            0
        );
    }

    /// #1659: a fresh origin attestation still authenticates the current
    /// machine after another machine of the same agent was revoked.
    #[tokio::test]
    async fn issue1659_attested_dm_accepted_when_another_machine_is_revoked() {
        let sender = test_keypair();
        let clean = MachineKeypair::generate().expect("clean machine keygen");
        let revoked = MachineKeypair::generate().expect("revoked machine keygen");
        let mut harness = make_inbox_harness(&sender, Some(clean.machine_id()), None).await;
        record_contact_machine(&harness, &sender.agent_id(), revoked.machine_id()).await;
        insert_machine_revocation(&harness, &revoked).await;

        let message = attested_payload_message(&harness, &sender, &clean, 0x75);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("a valid origin attestation is still accepted")
            .expect("delivery stream closed");
        assert_eq!(delivered.machine_id, clean.machine_id());
        assert_eq!(delivered.trust_decision, Some(TrustDecision::Accept));
    }

    /// #1659: machine A is known only through a DM attestation. Revoking A
    /// blocks an unattested DM. A valid attested DM from clean machine B
    /// then replaces the retained binding. The sender has no contact-machine
    /// entry and no binding tombstone for A. An unattested DM that claims B
    /// is still refused: the origin-attestation requirement stays after the
    /// binding update.
    #[tokio::test]
    async fn issue1659_revocation_survives_binding_update_without_contact() {
        let sender = test_keypair();
        let machine_a = MachineKeypair::generate().expect("machine A keygen");
        let machine_b = MachineKeypair::generate().expect("machine B keygen");
        let mut harness = make_inbox_harness(&sender, None, None).await;

        let attested_a = attested_payload_message(&harness, &sender, &machine_a, 0x81);
        harness
            .pipeline
            .handle_incoming(attested_a, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered_a = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("the attested DM from A must be delivered")
            .expect("delivery stream closed");
        assert_eq!(delivered_a.machine_id, machine_a.machine_id());

        insert_machine_revocation(&harness, &machine_a).await;
        assert!(
            harness
                .pipeline
                .contacts
                .read()
                .await
                .machines(&sender.agent_id())
                .is_empty(),
            "A must be known only through the DM attestation, not a contact"
        );
        assert!(
            harness
                .pipeline
                .revocation_set
                .read()
                .await
                .binding_tombstone_machines(&sender.agent_id())
                .is_empty(),
            "this sequence has no binding tombstone for A"
        );

        let unattested_a = payload_message(&harness, &sender, machine_a.machine_id(), 0x82);
        harness
            .pipeline
            .handle_incoming(unattested_a, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            1,
            "revoking A must block an unattested DM while the binding still names A"
        );

        let attested_b = attested_payload_message(&harness, &sender, &machine_b, 0x83);
        harness
            .pipeline
            .handle_incoming(attested_b, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered_b = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("a valid attestation from clean machine B must be accepted")
            .expect("delivery stream closed");
        assert_eq!(delivered_b.machine_id, machine_b.machine_id());
        assert_eq!(
            authenticated_machine_binding_for_testing(
                &harness.pipeline.authenticated_machine_bindings,
                &sender.agent_id(),
            )
            .await,
            Some(machine_b.machine_id()),
            "B's attestation must replace the retained binding"
        );
        assert!(harness
            .pipeline
            .contacts
            .read()
            .await
            .machines(&sender.agent_id())
            .is_empty());
        assert!(harness
            .pipeline
            .revocation_set
            .read()
            .await
            .binding_tombstone_machines(&sender.agent_id())
            .is_empty());

        let unattested_b = payload_message(&harness, &sender, machine_b.machine_id(), 0x84);
        harness
            .pipeline
            .handle_incoming(unattested_b, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            2,
            "an unattested DM claiming B must stay refused after the binding leaves revoked A"
        );
        assert_no_delivery(&mut harness.receiver).await;
    }

    /// #1659: binding B at time t2 is retained before a valid A attestation
    /// at t1 arrives. A must still be attributed. Revoking A then refuses an
    /// unattested DM that claims B. There is no contact and no tombstone.
    #[tokio::test]
    async fn issue1659_older_attestation_attributes_when_newer_binding_arrived_first() {
        let sender = test_keypair();
        let machine_a = MachineKeypair::generate().expect("machine A keygen");
        let machine_b = MachineKeypair::generate().expect("machine B keygen");
        let mut harness = make_inbox_harness(&sender, None, None).await;
        let now = now_unix_ms();
        let newer_at = now.saturating_sub(2_000);
        let older_at = now.saturating_sub(8_000);

        let attested_b = attested_payload_message_at(&harness, &sender, &machine_b, 0x85, newer_at);
        harness
            .pipeline
            .handle_incoming(attested_b, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered_b = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("the newer attested DM from B must be delivered")
            .expect("delivery stream closed");
        assert_eq!(delivered_b.machine_id, machine_b.machine_id());

        let attested_a = attested_payload_message_at(&harness, &sender, &machine_a, 0x86, older_at);
        harness
            .pipeline
            .handle_incoming(attested_a, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered_a = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("the older attested DM from A must still be delivered")
            .expect("delivery stream closed");
        assert_eq!(delivered_a.machine_id, machine_a.machine_id());
        assert_eq!(
            authenticated_machine_binding_for_testing(
                &harness.pipeline.authenticated_machine_bindings,
                &sender.agent_id(),
            )
            .await,
            Some(machine_b.machine_id()),
            "the older attestation must not roll the retained binding back to A"
        );

        insert_machine_revocation(&harness, &machine_a).await;
        let unattested_b = payload_message(&harness, &sender, machine_b.machine_id(), 0x87);
        harness
            .pipeline
            .handle_incoming(unattested_b, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            1,
            "revoking A must refuse an unattested DM that claims B"
        );
        assert_no_delivery(&mut harness.receiver).await;
    }

    /// #1659: a real binding tombstone attributes revoked machine A. The
    /// sender has no contact and no retained binding. An unattested DM that
    /// claims clean machine B is refused.
    #[tokio::test]
    async fn issue1659_binding_tombstone_attributes_revoked_machine() {
        let owner = crate::identity::UserKeypair::generate().expect("owner keygen");
        let sender = test_keypair();
        let machine_a = MachineKeypair::generate().expect("machine A keygen");
        let claim_b = MachineId([0xB4; 32]);
        let cert = crate::identity::AgentCertificate::issue(&owner, &sender).expect("cert");
        let mut harness = make_inbox_harness(&sender, None, None).await;
        let binding = crate::revocation::AgentMachineBinding {
            agent: sender.agent_id(),
            machine: machine_a.machine_id(),
            move_epoch: 1,
        };
        let record = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::AgentMachineBinding(binding),
            owner.public_key(),
            owner.secret_key(),
            now_unix_ms() / 1000,
            Some("retired pairing".to_string()),
        )
        .expect("sign binding tombstone");
        assert!(harness
            .pipeline
            .revocation_set
            .write()
            .await
            .verify_and_insert(record, Some(&cert))
            .expect("insert binding tombstone"));
        insert_machine_revocation(&harness, &machine_a).await;
        assert!(
            harness
                .pipeline
                .revocation_set
                .read()
                .await
                .binding_tombstone_machines(&sender.agent_id())
                .contains(&machine_a.machine_id()),
            "the inserted tombstone must name A"
        );
        assert!(harness
            .pipeline
            .contacts
            .read()
            .await
            .machines(&sender.agent_id())
            .is_empty());

        let message = payload_message(&harness, &sender, claim_b, 0x91);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            1,
            "a tombstone for revoked A must refuse an unattested claim of B"
        );
        assert_no_delivery(&mut harness.receiver).await;
    }

    /// A claim that disagrees with the retained binding stays
    /// `incoming_trust_rejected`. It is not counted as a revocation drop.
    #[tokio::test]
    async fn binding_claim_mismatch_is_trust_rejected() {
        let sender = test_keypair();
        let bound = MachineId([0xA1; 32]);
        let claimed = MachineId([0xB2; 32]);
        let mut harness = make_inbox_harness(&sender, Some(bound), None).await;
        let message = payload_message(&harness, &sender, claimed, 0x93);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        let stats = harness.pipeline.dm.diagnostics_snapshot().stats;
        assert_eq!(stats.incoming_trust_rejected, 1);
        assert_eq!(stats.incoming_dropped_revoked, 0);
    }

    /// #1659: a machine past the per-agent cap is not recorded. Revoking that
    /// machine does not refuse an unattested DM that claims a later clean
    /// machine. Overflow does not add a refusal.
    #[tokio::test]
    async fn issue1659_past_cap_machine_revocation_does_not_block_clean_claim() {
        let sender = test_keypair();
        let machine_a = MachineKeypair::generate().expect("machine A keygen");
        let machine_b = MachineKeypair::generate().expect("machine B keygen");
        let machine_c = MachineKeypair::generate().expect("machine C keygen");
        let mut harness = make_inbox_harness(&sender, None, None).await;
        harness
            .pipeline
            .authenticated_machine_bindings
            .write()
            .await
            .set_attribution_limits_for_test(1, 64, 8);
        let now = now_unix_ms();

        for (machine, byte, at) in [
            (&machine_a, 0x94_u8, now),
            (&machine_b, 0x95, now.saturating_add(5_000)),
            (&machine_c, 0x96, now.saturating_add(10_000)),
        ] {
            let message = attested_payload_message_at(&harness, &sender, machine, byte, at);
            harness
                .pipeline
                .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
                .await;
            let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
                .await
                .expect("a valid attestation is delivered even past the cap")
                .expect("delivery stream closed");
            assert_eq!(delivered.machine_id, machine.machine_id());
        }

        let accepted = harness
            .pipeline
            .authenticated_machine_bindings
            .read()
            .await
            .machines_accepted_for(&sender.agent_id());
        assert!(accepted.contains(&machine_a.machine_id()));
        assert!(
            !accepted.contains(&machine_b.machine_id()),
            "the machine past the per-agent cap must stay unrecorded"
        );
        assert!(!accepted.contains(&machine_c.machine_id()));

        insert_machine_revocation(&harness, &machine_b).await;
        let unattested = payload_message(&harness, &sender, machine_c.machine_id(), 0x97);
        harness
            .pipeline
            .handle_incoming(unattested, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("an unrecorded machine revocation must not block the clean claim")
            .expect("delivery stream closed");
        assert_eq!(delivered.machine_id, machine_c.machine_id());
        let stats = harness.pipeline.dm.diagnostics_snapshot().stats;
        assert_eq!(stats.incoming_dropped_revoked, 0);
        assert_eq!(
            harness
                .pipeline
                .dm
                .incoming_dropped_attribution_overflow_for_test(),
            0
        );
    }

    /// #1659: attacker overflow must not refuse an unrelated sender who holds
    /// no machine revocation. A sender who holds one stays refused. The
    /// unrelated ACK takes the same unattested gate.
    #[tokio::test]
    async fn issue1659_attacker_overflow_keeps_unrelated_legacy_dm() {
        let unrelated = test_keypair();
        let clean = MachineId([0x44; 32]);
        let mut harness = make_inbox_harness(&unrelated, Some(clean), None).await;
        harness
            .pipeline
            .authenticated_machine_bindings
            .write()
            .await
            .set_attribution_limits_for_test(1, 1, 1);

        let attacker_a = test_keypair();
        let attacker_b = test_keypair();
        let machine_a = MachineKeypair::generate().expect("attacker machine A");
        let machine_b = MachineKeypair::generate().expect("attacker machine B");
        for (sender, machine, byte) in [
            (&attacker_a, &machine_a, 0xA1_u8),
            (&attacker_b, &machine_b, 0xA2_u8),
        ] {
            let message = attested_payload_message(&harness, sender, machine, byte);
            harness
                .pipeline
                .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
                .await;
            assert_no_delivery(&mut harness.receiver).await;
        }
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            0
        );
        {
            let cache = harness.pipeline.authenticated_machine_bindings.read().await;
            assert!(cache.attribution_requires_attestation(&attacker_a.agent_id()));
            assert!(!cache.attribution_requires_attestation(&attacker_b.agent_id()));
            assert!(!cache.attribution_requires_attestation(&unrelated.agent_id()));
            assert!(cache.attribution_unnamed_overflows() >= 1);
        }

        let ack = unattested_ack_message(&harness, &unrelated, clean, 0xA3);
        harness
            .pipeline
            .handle_incoming(ack, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let stats = harness.pipeline.dm.diagnostics_snapshot().stats;
        assert_eq!(stats.incoming_dropped_revoked, 0);
        assert_eq!(
            harness
                .pipeline
                .dm
                .incoming_dropped_attribution_overflow_for_test(),
            0
        );

        let legacy = payload_message(&harness, &unrelated, clean, 0xA4);
        harness
            .pipeline
            .handle_incoming(legacy, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("an unrelated unattested DM must be accepted after overflow")
            .expect("delivery stream closed");
        assert_eq!(delivered.sender, unrelated.agent_id());
        assert_eq!(delivered.machine_id, clean);

        insert_machine_revocation(&harness, &machine_a).await;
        let overflowed = payload_message(&harness, &attacker_a, machine_a.machine_id(), 0xA5);
        harness
            .pipeline
            .handle_incoming(overflowed, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        let stats = harness.pipeline.dm.diagnostics_snapshot().stats;
        assert_eq!(
            stats.incoming_dropped_revoked, 1,
            "an overflow refusal with a revoked machine counts as incoming_dropped_revoked"
        );
        assert_eq!(
            harness
                .pipeline
                .dm
                .incoming_dropped_attribution_overflow_for_test(),
            1
        );

        let revoked_sender = test_keypair();
        let revoked_machine = MachineKeypair::generate().expect("revoked sender machine");
        insert_machine_revocation(&harness, &revoked_machine).await;
        let refused = payload_message(
            &harness,
            &revoked_sender,
            revoked_machine.machine_id(),
            0xA6,
        );
        harness
            .pipeline
            .handle_incoming(refused, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        let stats = harness.pipeline.dm.diagnostics_snapshot().stats;
        assert_eq!(
            stats.incoming_dropped_revoked, 2,
            "a sender with a revoked machine stays refused after attacker overflow"
        );
        assert_eq!(
            harness
                .pipeline
                .dm
                .incoming_dropped_attribution_overflow_for_test(),
            1
        );
    }

    /// A DM that the revocation check refuses does not take an attribution
    /// slot. Machine A is revoked before any admitted attestation, so the
    /// dropped attestation does not link A to the sender. A later admitted
    /// attestation from clean machine B is recorded. An unattested claim of
    /// B is accepted: A was never attributed.
    #[tokio::test]
    async fn issue1659_refused_attestation_does_not_take_an_attribution_slot() {
        let sender = test_keypair();
        let machine_a = MachineKeypair::generate().expect("machine A keygen");
        let machine_b = MachineKeypair::generate().expect("machine B keygen");
        let mut harness = make_inbox_harness(&sender, None, None).await;
        insert_machine_revocation(&harness, &machine_a).await;

        let attested = attested_payload_message(&harness, &sender, &machine_a, 0xB1);
        harness
            .pipeline
            .handle_incoming(attested, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert!(
            harness
                .pipeline
                .authenticated_machine_bindings
                .read()
                .await
                .machines_accepted_for(&sender.agent_id())
                .is_empty(),
            "a refused attestation must not enter the attribution set"
        );

        let attested_b = attested_payload_message_at(
            &harness,
            &sender,
            &machine_b,
            0xB2,
            now_unix_ms().saturating_add(5_000),
        );
        harness
            .pipeline
            .handle_incoming(attested_b, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("a valid attestation from clean machine B must be accepted")
            .expect("delivery stream closed");
        assert_eq!(delivered.machine_id, machine_b.machine_id());

        let unattested = payload_message(&harness, &sender, machine_b.machine_id(), 0xB3);
        harness
            .pipeline
            .handle_incoming(unattested, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered_b = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("B was admitted and A was never attributed")
            .expect("delivery stream closed");
        assert_eq!(delivered_b.machine_id, machine_b.machine_id());
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            1,
            "only the refused attestation of revoked machine A is counted"
        );
    }

    /// Strangers share a small pair budget. A Trusted contact still records
    /// after that budget is full. A blocked sender does not take a slot.
    #[tokio::test]
    async fn issue1659_strangers_cannot_exhaust_relationship_attribution() {
        let contact = test_keypair();
        let mut harness = make_inbox_harness(&contact, None, None).await;
        {
            let mut cache = harness
                .pipeline
                .authenticated_machine_bindings
                .write()
                .await;
            cache.set_attribution_limits_for_test(8, 64, 8);
            cache.set_stranger_pair_limit_for_test(1);
        }

        let blocked = test_keypair();
        harness
            .pipeline
            .contacts
            .write()
            .await
            .set_trust(&blocked.agent_id(), TrustLevel::Blocked);
        let blocked_machine = MachineKeypair::generate().expect("blocked machine");
        let blocked_dm = attested_payload_message(&harness, &blocked, &blocked_machine, 0xC1);
        harness
            .pipeline
            .handle_incoming(blocked_dm, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        {
            let cache = harness.pipeline.authenticated_machine_bindings.read().await;
            assert!(cache.machines_accepted_for(&blocked.agent_id()).is_empty());
            assert_eq!(cache.attribution_stranger_pairs_len(), 0);
        }

        let stranger_a = test_keypair();
        let stranger_b = test_keypair();
        let machine_a = MachineKeypair::generate().expect("stranger A machine");
        let machine_b = MachineKeypair::generate().expect("stranger B machine");
        for (sender, machine, byte) in [
            (&stranger_a, &machine_a, 0xC2_u8),
            (&stranger_b, &machine_b, 0xC3),
        ] {
            let message = attested_payload_message(&harness, sender, machine, byte);
            harness
                .pipeline
                .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
                .await;
            assert_no_delivery(&mut harness.receiver).await;
        }
        {
            let cache = harness.pipeline.authenticated_machine_bindings.read().await;
            assert!(cache
                .machines_accepted_for(&stranger_a.agent_id())
                .is_empty());
            assert!(
                cache
                    .machines_accepted_for(&stranger_b.agent_id())
                    .contains(&machine_b.machine_id()),
                "a later stranger evicts the least-recent stranger pair"
            );
            assert!(cache.attribution_stranger_overflows() >= 1);
            assert_eq!(cache.attribution_stranger_pairs_len(), 1);
        }

        let contact_a = MachineKeypair::generate().expect("contact machine A");
        let contact_b = MachineKeypair::generate().expect("contact machine B");
        for (machine, byte, at) in [
            (&contact_a, 0xC4_u8, now_unix_ms()),
            (&contact_b, 0xC5, now_unix_ms().saturating_add(5_000)),
        ] {
            let message = attested_payload_message_at(&harness, &contact, machine, byte, at);
            harness
                .pipeline
                .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
                .await;
            let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
                .await
                .expect("a Trusted contact still records after the stranger budget fills")
                .expect("delivery stream closed");
            assert_eq!(delivered.machine_id, machine.machine_id());
        }
        let accepted = harness
            .pipeline
            .authenticated_machine_bindings
            .read()
            .await
            .machines_accepted_for(&contact.agent_id());
        assert!(accepted.contains(&contact_a.machine_id()));
        assert!(accepted.contains(&contact_b.machine_id()));
    }

    /// Throwaway announcements fill the stranger LRU. A later stranger still
    /// has a slot, so revoking that machine refuses an unattested clean claim.
    /// A contact recorded first is still attributed.
    #[tokio::test]
    async fn issue1659_announcements_do_not_switch_off_later_stranger_protection() {
        let later = test_keypair();
        let mut harness = make_inbox_harness(&later, None, None).await;
        harness
            .pipeline
            .contacts
            .write()
            .await
            .remove(&later.agent_id());
        let contact = AgentId([0xC4; 32]);
        let contact_machine = MachineId([0xC4; 32]);
        let bindings = Arc::clone(&harness.pipeline.authenticated_machine_bindings);
        {
            let mut cache = bindings.write().await;
            cache.set_stranger_pair_limit_for_test(2);
            cache.set_relationship_peer(contact, true);
            cache.record(contact, contact_machine, 1);
        }
        let early_a = AgentId([0x11; 32]);
        let early_b = AgentId([0x22; 32]);
        record_authenticated_machine_binding_with_expiry(
            &bindings,
            early_a,
            MachineId([0x11; 32]),
            2,
            None,
        )
        .await;
        record_authenticated_machine_binding_with_expiry(
            &bindings,
            early_b,
            MachineId([0x22; 32]),
            3,
            None,
        )
        .await;
        let machine_r = MachineKeypair::generate().expect("revoked machine");
        let machine_c = MachineKeypair::generate().expect("clean machine");
        record_authenticated_machine_binding_with_expiry(
            &bindings,
            later.agent_id(),
            machine_r.machine_id(),
            10,
            None,
        )
        .await;
        record_authenticated_machine_binding_with_expiry(
            &bindings,
            later.agent_id(),
            machine_c.machine_id(),
            11,
            None,
        )
        .await;
        {
            let cache = bindings.read().await;
            let accepted = cache.machines_accepted_for(&later.agent_id());
            assert!(accepted.contains(&machine_r.machine_id()));
            assert!(accepted.contains(&machine_c.machine_id()));
            assert!(cache.machines_accepted_for(&early_a).is_empty());
            assert!(cache
                .machines_accepted_for(&contact)
                .contains(&contact_machine));
        }
        insert_machine_revocation(&harness, &machine_r).await;
        let unattested = payload_message(&harness, &later, machine_c.machine_id(), 0xE1);
        harness
            .pipeline
            .handle_incoming(unattested, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked
                >= 1,
            "the later stranger stays protected after the announcement flood"
        );
    }

    /// An undecryptable attested DM moves no attribution slot.
    #[tokio::test]
    async fn issue1659_undecryptable_dm_does_not_take_an_attribution_slot() {
        let sender = test_keypair();
        let machine = MachineKeypair::generate().expect("machine");
        let mut harness = make_inbox_harness(&sender, None, None).await;
        let wrong_kem = AgentKemKeypair::generate().expect("wrong kem");
        let created_at = now_unix_ms();
        let body = EnvelopeBuilder::build_payload_body(
            &[0xE2; 16],
            sender.agent_id().as_bytes(),
            harness.recipient_agent_id.as_bytes(),
            created_at,
            b"not for this recipient".to_vec(),
            None,
            &wrong_kem.public_bytes,
        )
        .expect("build body");
        let mut envelope = DmEnvelope {
            protocol_version: DM_PROTOCOL_V1,
            request_id: [0xE2; 16],
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *machine.machine_id().as_bytes(),
            recipient_agent_id: *harness.recipient_agent_id.as_bytes(),
            created_at_unix_ms: created_at,
            expires_at_unix_ms: created_at + 60_000,
            body,
            signature: Vec::new(),
            origin_attestation: None,
        };
        sign_envelope_with_agent(&mut envelope, &sender);
        let mut attestation =
            DmOriginAttestation::for_envelope(&envelope, machine.public_key().as_bytes().to_vec());
        attestation.sign(&machine).expect("attest");
        envelope.origin_attestation = Some(attestation);
        let message = wrap_in_pubsub(&harness, &sender, &envelope);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        let cache = harness.pipeline.authenticated_machine_bindings.read().await;
        assert!(
            cache.machines_accepted_for(&sender.agent_id()).is_empty(),
            "decryption failure must not take an attribution slot"
        );
        assert_eq!(
            cache
                .peek(&sender.agent_id())
                .map(|binding| binding.machine_id),
            Some(machine.machine_id()),
            "the retained binding still moves so a later grant check can see it"
        );
    }

    /// Undecryptable attested DM leaves A retained and unrecorded. A later
    /// valid unattested DM through that binding records A. After a move to
    /// B and a revocation of A, an unattested DM from B is refused. No
    /// contact machine and no tombstone name A.
    #[tokio::test]
    async fn issue1659_admitted_retained_origin_survives_a_later_move() {
        let sender = test_keypair();
        let machine_a = MachineKeypair::generate().expect("machine A");
        let machine_b = MachineKeypair::generate().expect("machine B");
        let mut harness = make_inbox_harness(&sender, None, None).await;
        let wrong_kem = AgentKemKeypair::generate().expect("wrong kem");
        let created_at = now_unix_ms();
        let body = EnvelopeBuilder::build_payload_body(
            &[0xE5; 16],
            sender.agent_id().as_bytes(),
            harness.recipient_agent_id.as_bytes(),
            created_at,
            b"not for this recipient".to_vec(),
            None,
            &wrong_kem.public_bytes,
        )
        .expect("build body");
        let mut envelope = DmEnvelope {
            protocol_version: DM_PROTOCOL_V1,
            request_id: [0xE5; 16],
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *machine_a.machine_id().as_bytes(),
            recipient_agent_id: *harness.recipient_agent_id.as_bytes(),
            created_at_unix_ms: created_at,
            expires_at_unix_ms: created_at + 60_000,
            body,
            signature: Vec::new(),
            origin_attestation: None,
        };
        sign_envelope_with_agent(&mut envelope, &sender);
        let mut attestation = DmOriginAttestation::for_envelope(
            &envelope,
            machine_a.public_key().as_bytes().to_vec(),
        );
        attestation.sign(&machine_a).expect("attest");
        envelope.origin_attestation = Some(attestation);
        harness
            .pipeline
            .handle_incoming(
                wrap_in_pubsub(&harness, &sender, &envelope),
                false,
                crate::dm::DmAckIngress::Subscription,
            )
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        {
            let cache = harness.pipeline.authenticated_machine_bindings.read().await;
            assert!(
                cache.machines_accepted_for(&sender.agent_id()).is_empty(),
                "an undecryptable DM must not record A"
            );
            assert_eq!(
                cache
                    .peek(&sender.agent_id())
                    .map(|binding| binding.machine_id),
                Some(machine_a.machine_id())
            );
        }

        let unattested_a = payload_message(&harness, &sender, machine_a.machine_id(), 0xE6);
        harness
            .pipeline
            .handle_incoming(unattested_a, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered_a = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("the unattested DM through the retained binding is delivered")
            .expect("delivery stream closed");
        assert_eq!(delivered_a.machine_id, machine_a.machine_id());
        assert!(
            harness
                .pipeline
                .authenticated_machine_bindings
                .read()
                .await
                .machines_accepted_for(&sender.agent_id())
                .contains(&machine_a.machine_id()),
            "an admitted retained origin must be recorded"
        );

        let attested_b = attested_payload_message(&harness, &sender, &machine_b, 0xE7);
        harness
            .pipeline
            .handle_incoming(attested_b, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered_b = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("the move to B is delivered")
            .expect("delivery stream closed");
        assert_eq!(delivered_b.machine_id, machine_b.machine_id());
        insert_machine_revocation(&harness, &machine_a).await;
        assert!(
            harness
                .pipeline
                .contacts
                .read()
                .await
                .machines(&sender.agent_id())
                .is_empty(),
            "this sequence has no contact machine"
        );
        assert!(
            harness
                .pipeline
                .revocation_set
                .read()
                .await
                .binding_tombstone_machines(&sender.agent_id())
                .is_empty(),
            "this sequence has no binding tombstone"
        );
        let unattested_b = payload_message(&harness, &sender, machine_b.machine_id(), 0xE8);
        harness
            .pipeline
            .handle_incoming(unattested_b, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked
                >= 1,
            "revoking A must still refuse an unattested DM from B"
        );
    }

    /// A protected-share flood after a revocation must not drop the revoked
    /// machine. The next unattested DM stays refused.
    #[tokio::test]
    async fn issue1659_protected_flood_after_revocation_still_refuses_unattested() {
        let sender = test_keypair();
        let machine_a = MachineKeypair::generate().expect("machine A");
        let machine_b = MachineKeypair::generate().expect("machine B");
        let mut harness = make_inbox_harness(&sender, None, None).await;
        harness
            .pipeline
            .contacts
            .write()
            .await
            .remove(&sender.agent_id());
        let sender_id = sender.agent_id();
        let revoked_set = Arc::clone(&harness.pipeline.revocation_set);
        let bindings = Arc::clone(&harness.pipeline.authenticated_machine_bindings);
        {
            let mut cache = bindings.write().await;
            cache.set_protected_pair_limit_for_test(2);
            cache.install_relationship_probe(AttributionRelationshipProbe::from_fn(move |agent| {
                agent == sender_id
            }));
            cache.install_revoked_machine_probe(move |machine| match revoked_set.try_read() {
                Ok(set) => Some(set.is_machine_revoked(&machine)),
                Err(_) => None,
            });
        }

        let attested_a = attested_payload_message(&harness, &sender, &machine_a, 0xE9);
        harness
            .pipeline
            .handle_incoming(attested_a, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            0
        );
        insert_machine_revocation(&harness, &machine_a).await;
        let attested_b = attested_payload_message(&harness, &sender, &machine_b, 0xEA);
        harness
            .pipeline
            .handle_incoming(attested_b, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            0
        );

        for offset in 1..6u8 {
            let mut bytes = [0xA0; 32];
            bytes[1] = offset;
            let agent = AgentId(bytes);
            let machine = MachineId(bytes);
            {
                let mut cache = bindings.write().await;
                cache.set_standing(agent, AttributionStanding::Protected);
            }
            record_authenticated_machine_binding(&bindings, agent, machine, u64::from(offset) + 30)
                .await;
        }
        assert!(
            harness
                .pipeline
                .authenticated_machine_bindings
                .read()
                .await
                .machines_accepted_for(&sender.agent_id())
                .contains(&machine_a.machine_id()),
            "the revoked machine stays attributed"
        );
        let unattested_b = payload_message(&harness, &sender, machine_b.machine_id(), 0xEB);
        harness
            .pipeline
            .handle_incoming(unattested_b, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked
                >= 1,
            "an unattested DM stays refused after the protected-share flood"
        );
    }

    /// Revoked machine A, then newer clean B and C. A busy revocation lock
    /// answers unknown for B and C. That unknown must not count as two newer
    /// revocations, so A stays attributed. An unattested DM that claims C
    /// stays refused.
    #[tokio::test]
    async fn issue1659_unknown_revocation_does_not_evict_revoked_machine_for_clean_claim() {
        let sender = test_keypair();
        let machine_a = MachineKeypair::generate().expect("machine A");
        let machine_b = MachineKeypair::generate().expect("machine B");
        let machine_c = MachineKeypair::generate().expect("machine C");
        let mut harness = make_inbox_harness(&sender, None, None).await;
        harness
            .pipeline
            .contacts
            .write()
            .await
            .remove(&sender.agent_id());
        let sender_id = sender.agent_id();
        let id_a = machine_a.machine_id();
        let id_b = machine_b.machine_id();
        let id_c = machine_c.machine_id();
        let bindings = Arc::clone(&harness.pipeline.authenticated_machine_bindings);
        {
            let mut cache = bindings.write().await;
            cache.set_protected_pair_limit_for_test(3);
            cache.install_relationship_probe(AttributionRelationshipProbe::from_fn(move |agent| {
                agent == sender_id
            }));
            cache.install_revoked_machine_probe(move |machine| {
                if machine == id_a {
                    Some(true)
                } else if machine == id_b || machine == id_c {
                    None
                } else {
                    Some(false)
                }
            });
        }

        let attested_a = attested_payload_message(&harness, &sender, &machine_a, 0xF1);
        harness
            .pipeline
            .handle_incoming(attested_a, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            0
        );
        insert_machine_revocation(&harness, &machine_a).await;
        for (machine, marker) in [(&machine_b, 0xF2), (&machine_c, 0xF3)] {
            let attested = attested_payload_message(&harness, &sender, machine, marker);
            harness
                .pipeline
                .handle_incoming(attested, false, crate::dm::DmAckIngress::Subscription)
                .await;
            assert_no_delivery(&mut harness.receiver).await;
        }
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            0
        );

        for offset in 1..5u8 {
            let mut bytes = [0xB0; 32];
            bytes[1] = offset;
            let agent = AgentId(bytes);
            let machine = MachineId(bytes);
            {
                let mut cache = bindings.write().await;
                cache.set_standing(agent, AttributionStanding::Protected);
            }
            record_authenticated_machine_binding(&bindings, agent, machine, u64::from(offset) + 40)
                .await;
        }

        let accepted = harness
            .pipeline
            .authenticated_machine_bindings
            .read()
            .await
            .machines_accepted_for(&sender.agent_id());
        assert!(
            accepted.contains(&id_a),
            "unknown status on B and C must not evict revoked machine A"
        );
        assert!(accepted.contains(&id_b));
        assert!(accepted.contains(&id_c));
        let unattested_c = payload_message(&harness, &sender, id_c, 0xF4);
        harness
            .pipeline
            .handle_incoming(unattested_c, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked
                >= 1,
            "unattested traffic claiming C must stay refused while A is attributed"
        );
    }

    /// An unsolicited attested ACK, and a blocked attested ACK, take no slot.
    #[tokio::test]
    async fn issue1659_unsolicited_or_blocked_ack_takes_no_attribution_slot() {
        let sender = test_keypair();
        let machine = MachineKeypair::generate().expect("machine");
        let harness = make_inbox_harness(&sender, None, None).await;
        let unsolicited = attested_ack_message(&harness, &sender, &machine, 0xE3);
        harness
            .pipeline
            .handle_incoming(unsolicited, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert!(harness
            .pipeline
            .authenticated_machine_bindings
            .read()
            .await
            .machines_accepted_for(&sender.agent_id())
            .is_empty());

        harness
            .pipeline
            .contacts
            .write()
            .await
            .set_trust(&sender.agent_id(), TrustLevel::Blocked);
        let request_id = [0xE4; 16];
        let _waiter = harness.pipeline.inflight.register(
            request_id,
            sender.agent_id(),
            Some(machine.machine_id()),
        );
        let blocked = attested_ack_message(&harness, &sender, &machine, 0xE4);
        harness
            .pipeline
            .handle_incoming(blocked, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert!(
            harness
                .pipeline
                .authenticated_machine_bindings
                .read()
                .await
                .machines_accepted_for(&sender.agent_id())
                .is_empty(),
            "a blocked ACK must not take an attribution slot"
        );
    }

    /// A legitimate A→B move with a live `Dm` grant is delivered as Accept.
    /// The grant reads the binding after it moves. The harness gate starts off.
    #[tokio::test]
    async fn issue1659_share_grant_sees_machine_after_move() {
        let sender = test_keypair();
        let machine_a = MachineKeypair::generate().expect("machine A");
        let machine_b = MachineKeypair::generate().expect("machine B");
        let mut harness = make_inbox_harness(&sender, None, None).await;
        harness
            .pipeline
            .contacts
            .write()
            .await
            .remove(&sender.agent_id());
        let bindings = Arc::clone(&harness.pipeline.authenticated_machine_bindings);
        record_authenticated_machine_binding(
            &bindings,
            sender.agent_id(),
            machine_a.machine_id(),
            1,
        )
        .await;

        let owner = crate::identity::UserKeypair::generate().expect("owner");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0)
            .max(2);
        let store = Arc::new(crate::share_grant::ShareGrantStore::in_memory(
            harness.recipient_agent_id,
            Some(owner.user_id()),
        ));
        let grant = crate::share_grant::ShareGrant::sign(
            &owner,
            [0x71; 32],
            crate::share_grant::Grantee::Agent(sender.agent_id()),
            vec![harness.recipient_agent_id],
            vec![crate::share_grant::ShareCap::Dm],
            now.saturating_sub(1),
            now.saturating_add(3_600),
        )
        .expect("sign grant");
        store.accept(grant, now).await.expect("store grant");
        let owner_trust =
            crate::owner_trust::OwnerTrust::new(Some(owner.user_id()), Arc::clone(&bindings));
        owner_trust.install_share_grant_store(store);
        harness.pipeline.share_grant_gate = Some(crate::share_grant::ShareGrantDmGate::new(
            owner_trust,
            Arc::new(RwLock::new(std::collections::HashMap::new())),
        ));

        let message = attested_payload_message_at(
            &harness,
            &sender,
            &machine_b,
            0xE5,
            now_unix_ms().saturating_add(5_000),
        );
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("the granted move must be delivered")
            .expect("delivery stream closed");
        assert_eq!(delivered.machine_id, machine_b.machine_id());
        assert_eq!(
            delivered.trust_decision,
            Some(TrustDecision::Accept),
            "the Dm grant must see machine B, not the stale binding A"
        );
    }

    /// #2877: a local DM-allow record admits a stranger's gossip DM on a daemon
    /// without an owner. A revoked machine and a block win.
    #[tokio::test]
    async fn issue2877_local_dm_allow_admits_until_revoked_or_blocked() {
        let sender = test_keypair();
        let machine = MachineKeypair::generate().expect("machine");
        let mut harness = make_inbox_harness(&sender, None, None).await;
        harness.pipeline.owner_trust = Some(crate::owner_trust::OwnerTrust::new(
            None,
            Arc::clone(&harness.pipeline.authenticated_machine_bindings),
        ));
        harness.pipeline.discovery_cache =
            Some(Arc::new(RwLock::new(std::collections::HashMap::new())));
        {
            let mut contacts = harness.pipeline.contacts.write().await;
            contacts.remove(&sender.agent_id());
            contacts.allow_dm(&sender.agent_id(), None).expect("allow");
        }

        let message = attested_payload_message_at(
            &harness,
            &sender,
            &machine,
            0xE6,
            now_unix_ms().saturating_add(5_000),
        );
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("the allowed DM must be delivered")
            .expect("delivery stream closed");
        assert_eq!(delivered.trust_decision, Some(TrustDecision::Accept));

        let admission = harness
            .pipeline
            .evaluate_post_decrypt_trust(&sender.agent_id(), &machine.machine_id(), true)
            .await;
        assert_eq!(admission.reason, Some(DmAcceptReason::LocalDmAllow));
        assert_eq!(admission.beyond_dm(), TrustDecision::Unknown);
        let unproven = harness
            .pipeline
            .evaluate_post_decrypt_trust(&sender.agent_id(), &MachineId([0x5c; 32]), false)
            .await;
        assert_eq!(unproven, DmAdmission::not_accepted(TrustDecision::Unknown));

        insert_machine_revocation(&harness, &machine).await;
        let revoked = harness
            .pipeline
            .evaluate_post_decrypt_trust(&sender.agent_id(), &machine.machine_id(), true)
            .await;
        assert_eq!(revoked, DmAdmission::not_accepted(TrustDecision::Unknown));

        harness
            .pipeline
            .contacts
            .write()
            .await
            .set_trust(&sender.agent_id(), TrustLevel::Blocked);
        let blocked = harness
            .pipeline
            .evaluate_post_decrypt_trust(&sender.agent_id(), &machine.machine_id(), true)
            .await;
        assert_eq!(blocked.decision, TrustDecision::RejectBlocked);
    }

    /// An unattested ACK from a sender with a revoked machine must not
    /// resolve a waiter. A counter staying at zero is not that proof.
    #[tokio::test]
    async fn issue1659_unattested_ack_stays_pending_when_machine_is_revoked() {
        let sender = test_keypair();
        let clean = MachineId([0xC6; 32]);
        let revoked = MachineKeypair::generate().expect("revoked machine");
        let harness = make_inbox_harness(&sender, Some(clean), None).await;
        record_contact_machine(&harness, &sender.agent_id(), revoked.machine_id()).await;
        insert_machine_revocation(&harness, &revoked).await;
        let request_id = [0xA7; 16];
        let mut waiter =
            harness
                .pipeline
                .inflight
                .register(request_id, sender.agent_id(), Some(clean));
        let ack = unattested_ack_message(&harness, &sender, clean, 0xA7);
        harness
            .pipeline
            .handle_incoming(ack, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert!(
            matches!(
                waiter.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ),
            "the unattested ACK must leave the waiter pending"
        );
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            1
        );
    }

    /// #1659: a present but invalid attestation is a hard drop. It must not
    /// fall through to the absent-attestation path, even when a machine
    /// revocation is held for the sender.
    #[tokio::test]
    async fn issue1659_invalid_attestation_is_a_hard_drop() {
        let sender = test_keypair();
        let clean = MachineKeypair::generate().expect("clean machine");
        let revoked = MachineKeypair::generate().expect("revoked machine");
        let mut harness = make_inbox_harness(&sender, Some(clean.machine_id()), None).await;
        record_contact_machine(&harness, &sender.agent_id(), revoked.machine_id()).await;
        insert_machine_revocation(&harness, &revoked).await;

        let first = attested_payload_message(&harness, &sender, &clean, 0xD1);
        let first_envelope = DmEnvelope::from_wire_bytes(&first.payload).expect("decode");
        let captured = first_envelope
            .origin_attestation
            .clone()
            .expect("attestation");
        let mut envelope =
            craft_unsigned_payload_envelope(&harness, &sender, clean.machine_id(), 0xD2);
        sign_envelope_with_agent(&mut envelope, &sender);
        envelope.origin_attestation = Some(captured);
        assert!(envelope.verify_origin_attestation().is_err());
        let message = wrap_in_pubsub(&harness, &sender, &envelope);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        let stats = harness.pipeline.dm.diagnostics_snapshot().stats;
        assert_eq!(stats.incoming_trust_rejected, 1);
        assert_eq!(stats.incoming_dropped_revoked, 0);
        assert_eq!(
            harness
                .pipeline
                .dm
                .incoming_dropped_attribution_overflow_for_test(),
            0
        );
    }

    /// #213 REPLAY: an attestation captured from DM-1 (request R1) is
    /// re-presented inside DM-2 (request R2) — the attacker re-signs the
    /// envelope with the (stolen) agent key but cannot mint a fresh machine
    /// attestation. The request-id field match fails → hard drop.
    #[tokio::test]
    async fn replay_captured_attestation_with_new_request_id_is_rejected() {
        let sender = test_keypair();
        let machine = MachineKeypair::generate().expect("machine keygen");
        let mut harness = make_inbox_harness(&sender, None, None).await;

        // Capture: a valid attested DM (request 0x61).
        let first = attested_payload_message(&harness, &sender, &machine, 0x61);
        let first_envelope =
            DmEnvelope::from_wire_bytes(&first.payload).expect("decode first envelope");
        let captured = first_envelope
            .origin_attestation
            .clone()
            .expect("first envelope attested");

        // Replay: same agent, NEW request id, envelope re-signed by the
        // agent key — but the captured attestation still names request 0x61.
        let mut envelope =
            craft_unsigned_payload_envelope(&harness, &sender, machine.machine_id(), 0x62);
        sign_envelope_with_agent(&mut envelope, &sender);
        envelope.origin_attestation = Some(captured);
        assert_eq!(
            envelope.verify_origin_attestation(),
            Err(crate::dm::OriginAttestationError::EnvelopeMismatch)
        );

        let message = wrap_in_pubsub(&harness, &sender, &envelope);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_trust_rejected,
            1
        );
    }

    /// #213 REPLAY (variant): an attestation re-presented past its expiry
    /// window is dropped — the envelope timestamp window covers the
    /// attestation because the fields must match exactly.
    #[tokio::test]
    async fn replay_expired_attestation_is_rejected() {
        let sender = test_keypair();
        let machine = MachineKeypair::generate().expect("machine keygen");
        let mut harness = make_inbox_harness(&sender, None, None).await;

        // Build an honestly-signed envelope + attestation whose window
        // already closed (created 10 min ago, 60 s lifetime).
        let created = now_unix_ms().saturating_sub(600_000);
        let body = EnvelopeBuilder::build_payload_body(
            &[0x63; 16],
            sender.agent_id().as_bytes(),
            harness.recipient_agent_id.as_bytes(),
            created,
            b"stale replay".to_vec(),
            None,
            &harness.recipient_kem.public_bytes,
        )
        .expect("build payload body");
        let mut envelope = DmEnvelope {
            protocol_version: DM_PROTOCOL_VERSION,
            request_id: [0x63; 16],
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *machine.machine_id().as_bytes(),
            recipient_agent_id: *harness.recipient_agent_id.as_bytes(),
            created_at_unix_ms: created,
            expires_at_unix_ms: created + 60_000,
            body,
            signature: Vec::new(),
            origin_attestation: None,
        };
        sign_envelope_with_agent(&mut envelope, &sender);
        let mut attestation =
            DmOriginAttestation::for_envelope(&envelope, machine.public_key().as_bytes().to_vec());
        attestation.sign(&machine).expect("machine attest");
        envelope.origin_attestation = Some(attestation);
        // The attestation itself verifies — only the expiry window rejects.
        assert!(envelope.verify_origin_attestation().is_ok());

        let message = wrap_in_pubsub(&harness, &sender, &envelope);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        assert_no_delivery(&mut harness.receiver).await;
    }

    /// #213 REVOCATION: the origin machine is revoked mid-flight — the
    /// envelope + attestation are both honestly signed by machine A, but A
    /// enters the receiver's revocation set before the DM arrives. EP3 drops
    /// on the ATTESTED machine id (not the claim).
    #[tokio::test]
    async fn revocation_of_origin_machine_mid_flight_is_rejected() {
        let sender = test_keypair();
        let machine = MachineKeypair::generate().expect("machine keygen");
        // Harness revocation set already holds machine A's self-revocation.
        let mut harness = make_inbox_harness(&sender, None, Some(&machine)).await;

        let message = attested_payload_message(&harness, &sender, &machine, 0x64);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            1,
            "a validly-attested DM from a revoked origin machine must hit EP3"
        );
    }

    /// #213 OFFLINE RECEIVER: a completely cold receiver — no retained
    /// binding, no discovery cache, nothing — authenticates the DM's origin
    /// machine purely from envelope-carried material and delivers.
    #[tokio::test]
    async fn offline_cold_receiver_authenticates_origin_with_zero_cache_state() {
        let sender = test_keypair();
        let machine = MachineKeypair::generate().expect("machine keygen");
        let mut harness = make_inbox_harness(&sender, None, None).await;

        let message = attested_payload_message(&harness, &sender, &machine, 0x65);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("delivery timeout")
            .expect("delivery stream closed");
        assert_eq!(delivered.sender, sender.agent_id());
        assert_eq!(
            delivered.machine_id,
            machine.machine_id(),
            "delivery must carry the ATTESTED machine, not just the claim"
        );
        assert_eq!(delivered.trust_decision, Some(TrustDecision::Accept));
    }

    /// #213 A→B MOVE: the agent legitimately moves from machine A to
    /// machine B. The retained binding still says A, but B's fresh
    /// attestation supersedes it — the DM is delivered with machine B and
    /// the binding refreshes. A later A-attested DM (stale origin, A now
    /// revoked) is rejected. Revoking A does NOT block the valid move.
    #[tokio::test]
    async fn portable_move_fresh_b_attestation_accepted_stale_revoked_a_rejected() {
        let sender = test_keypair();
        let machine_a = MachineKeypair::generate().expect("machine A keygen");
        let machine_b = MachineKeypair::generate().expect("machine B keygen");
        // Retained binding says A (stale announcement); A is then revoked
        // (compromised) — the move to B must still authenticate.
        let mut harness =
            make_inbox_harness(&sender, Some(machine_a.machine_id()), Some(&machine_a)).await;

        // 1. Fresh B attestation: accepted even though the binding says A.
        let message = attested_payload_message(&harness, &sender, &machine_b, 0x66);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("delivery timeout")
            .expect("delivery stream closed");
        assert_eq!(
            delivered.machine_id,
            machine_b.machine_id(),
            "a valid fresh attestation from B supersedes the stale A binding"
        );

        // 2. The retained binding refreshes to B (seconds-granularity
        //    ordering: the fresh attestation outranks the old announcement).
        assert_eq!(
            authenticated_machine_binding_for_testing(
                &harness.pipeline.authenticated_machine_bindings,
                &sender.agent_id(),
            )
            .await,
            Some(machine_b.machine_id()),
            "the attested move must refresh the retained binding to B"
        );

        // 3. Stale A attestation: A is revoked → EP3 rejects.
        let stale = attested_payload_message(&harness, &sender, &machine_a, 0x67);
        harness
            .pipeline
            .handle_incoming(stale, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            1,
            "a stale attestation from revoked machine A must hit EP3"
        );
        assert_no_delivery(&mut harness.receiver).await;
    }

    #[tokio::test]
    async fn authenticated_binding_allows_portable_move_and_rejects_stale_replay() {
        let sender = test_keypair().agent_id();
        let machine_a = MachineId([0xA5; 32]);
        let machine_b = MachineId([0xB6; 32]);
        let bindings = Arc::new(RwLock::new(AuthenticatedMachineBindingCache::default()));

        record_authenticated_machine_binding(&bindings, sender, machine_a, 100).await;
        record_authenticated_machine_binding(&bindings, sender, machine_b, 200).await;
        record_authenticated_machine_binding(&bindings, sender, machine_a, 150).await;

        let binding = bindings.write().await.resolve(&sender).expect("binding");
        assert_eq!(binding, machine_b);
        assert!(bindings
            .read()
            .await
            .agents_on_machine(machine_a, 16)
            .is_empty());
        assert_eq!(
            bindings.read().await.agents_on_machine(machine_b, 16),
            vec![sender]
        );
    }

    #[test]
    fn authenticated_binding_cache_evicts_least_recently_used_at_capacity() {
        let mut bindings = AuthenticatedMachineBindingCache::with_capacity(2);
        let agent_a = AgentId([0xA1; 32]);
        let agent_b = AgentId([0xB2; 32]);
        let agent_c = AgentId([0xC3; 32]);

        bindings.record(agent_a, MachineId([0x01; 32]), 1);
        bindings.record(agent_b, MachineId([0x02; 32]), 2);
        assert!(bindings.resolve(&agent_a).is_some());
        bindings.record(agent_c, MachineId([0x03; 32]), 3);

        assert!(bindings.resolve(&agent_a).is_some());
        assert!(bindings.resolve(&agent_b).is_none());
        assert!(bindings.resolve(&agent_c).is_some());
        assert!(bindings
            .agents_on_machine(MachineId([0x02; 32]), 16)
            .is_empty());
        assert_eq!(
            bindings.agents_on_machine(MachineId([0x01; 32]), 16),
            vec![agent_a]
        );
    }

    /// #1659: LRU eviction drops the retained entry and keeps attribution.
    #[test]
    fn accepted_machine_attribution_survives_lru_eviction() {
        let mut bindings = AuthenticatedMachineBindingCache::with_capacity(1);
        let agent = AgentId([0xA1; 32]);
        let replaced = MachineId([0x11; 32]);
        let current = MachineId([0x22; 32]);
        bindings.record(agent, replaced, 1);
        bindings.record(agent, current, 2);
        bindings.record(AgentId([0xB2; 32]), MachineId([0x33; 32]), 3);

        assert!(bindings.peek(&agent).is_none());
        let machines = bindings.machines_accepted_for(&agent);
        assert!(machines.contains(&replaced));
        assert!(machines.contains(&current));
    }

    /// A verified machine that loses timestamp selection is still attributed
    /// when the caller is recording. `record` is that writer. An
    /// announced-binding `record_announcement` moves the retained binding
    /// and does not take a slot.
    #[test]
    fn older_verified_machine_stays_attributed_when_newer_binding_wins() {
        let mut bindings = AuthenticatedMachineBindingCache::default();
        let agent = AgentId([0xA5; 32]);
        let newer = MachineId([0xB6; 32]);
        let older = MachineId([0xC7; 32]);
        bindings.record(agent, newer, 200);
        bindings.record(agent, older, 100);
        assert_eq!(
            bindings.peek(&agent).map(|binding| binding.machine_id),
            Some(newer)
        );
        let machines = bindings.machines_accepted_for(&agent);
        assert!(machines.contains(&older));
        assert!(machines.contains(&newer));

        let mut announced = AuthenticatedMachineBindingCache::default();
        announced.record_announcement(agent, older, 100, None, None);
        assert!(
            announced.machines_accepted_for(&agent).is_empty(),
            "the announced-binding store does not take an attribution slot"
        );
        assert_eq!(
            announced.peek(&agent).map(|binding| binding.machine_id),
            Some(older)
        );
    }

    /// The pair cap refuses one more agent and does not drop a stored pair.
    #[test]
    fn accepted_machine_pair_cap_keeps_stored_pairs() {
        let mut bindings =
            AuthenticatedMachineBindingCache::with_capacity(8).with_attribution_limits(8, 2, 4);
        let agent_a = AgentId([0xA1; 32]);
        let agent_b = AgentId([0xB2; 32]);
        let agent_c = AgentId([0xC3; 32]);
        let machine_a = MachineId([0x01; 32]);
        let machine_b = MachineId([0x02; 32]);
        bindings.record(agent_a, machine_a, 1);
        bindings.record(agent_b, machine_b, 1);
        bindings.record(agent_c, MachineId([0x03; 32]), 1);

        assert!(bindings
            .machines_accepted_for(&agent_a)
            .contains(&machine_a));
        assert!(bindings
            .machines_accepted_for(&agent_b)
            .contains(&machine_b));
        assert!(bindings.machines_accepted_for(&agent_c).is_empty());
        assert!(!bindings.attribution_requires_attestation(&agent_a));
        assert!(bindings.attribution_requires_attestation(&agent_c));
        assert!(!bindings.attribution_requires_attestation(&AgentId([0xD4; 32])));
    }

    /// One agent cannot grow its set past the per-agent cap. The extra
    /// machine is not recorded. That is not a refusal of a later DM.
    #[test]
    fn accepted_machine_per_agent_cap_stops_recording() {
        let mut bindings =
            AuthenticatedMachineBindingCache::default().with_attribution_limits(2, 100, 10);
        let agent = AgentId([0x11; 32]);
        bindings.record(agent, MachineId([1; 32]), 10);
        bindings.record(agent, MachineId([2; 32]), 20);
        bindings.record(agent, MachineId([3; 32]), 30);
        assert_eq!(bindings.machines_accepted_for(&agent).len(), 2);
        assert!(bindings.attribution_requires_attestation(&agent));
        assert!(!bindings.attribution_requires_attestation(&AgentId([0x22; 32])));
    }

    /// A full overflow-name list does not mark every agent. The stored pair
    /// stays. The unnamed agent is counted.
    #[test]
    fn accepted_machine_overflow_name_list_does_not_mark_every_agent() {
        let mut bindings =
            AuthenticatedMachineBindingCache::with_capacity(8).with_attribution_limits(1, 1, 1);
        let agent_a = AgentId([0xA1; 32]);
        let agent_b = AgentId([0xB2; 32]);
        let agent_c = AgentId([0xC3; 32]);
        let machine_a = MachineId([1; 32]);
        bindings.record(agent_a, machine_a, 1);
        assert!(!bindings.attribution_requires_attestation(&agent_a));
        bindings.record(agent_b, MachineId([2; 32]), 1);
        assert!(bindings.attribution_requires_attestation(&agent_b));
        assert!(!bindings.attribution_requires_attestation(&agent_a));
        bindings.record(agent_c, MachineId([3; 32]), 1);
        assert!(!bindings.attribution_requires_attestation(&agent_a));
        assert!(!bindings.attribution_requires_attestation(&agent_c));
        assert_eq!(bindings.attribution_unnamed_overflows(), 1);
        assert!(bindings
            .machines_accepted_for(&agent_a)
            .contains(&machine_a));
    }

    /// The production caps are 8, 65,536 and 4,096. Filling the stranger LRU
    /// through `record` (the authenticated announcement writer) leaves a
    /// later stranger protected and a contact in place. The check passes a
    /// clean retained machine, so it fails if the revoked machine was
    /// evicted from the accepted set.
    #[test]
    fn issue1659_real_caps_keep_a_later_stranger_after_announcements() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        assert_eq!(cache.attribution_per_agent, ACCEPTED_MACHINES_PER_AGENT);
        assert_eq!(ACCEPTED_MACHINES_PER_AGENT, 8);
        assert_eq!(cache.attribution_pairs, ACCEPTED_MACHINE_PAIR_CAPACITY);
        assert_eq!(ACCEPTED_MACHINE_PAIR_CAPACITY, 65_536);
        assert_eq!(
            cache.attribution_stranger_pairs,
            ACCEPTED_MACHINE_STRANGER_PAIRS
        );
        assert_eq!(ACCEPTED_MACHINE_STRANGER_PAIRS, 4_096);

        let contact = AgentId([0xC0; 32]);
        let contact_machine = MachineId([0xC0; 32]);
        cache.set_relationship_peer(contact, true);
        cache.record(contact, contact_machine, 1);

        let capped = AgentId([0xCA; 32]);
        cache.set_relationship_peer(capped, true);
        for i in 0..8u8 {
            cache.record(capped, MachineId([i; 32]), u64::from(i) + 1);
        }
        let ninth = MachineId([0xFF; 32]);
        cache.record(capped, ninth, 100);
        assert_eq!(cache.machines_accepted_for(&capped).len(), 8);
        assert!(!cache.machines_accepted_for(&capped).contains(&ninth));
        assert!(cache.attribution_requires_attestation(&capped));

        for i in 0..ACCEPTED_MACHINE_STRANGER_PAIRS {
            let index = u32::try_from(i).unwrap_or(u32::MAX);
            let mut agent = [0xA1; 32];
            let mut machine = [0xB1; 32];
            agent[..4].copy_from_slice(&index.to_le_bytes());
            machine[..4].copy_from_slice(&index.to_le_bytes());
            cache.record(AgentId(agent), MachineId(machine), 1);
        }
        assert_eq!(
            cache.attribution_stranger_pairs_len(),
            ACCEPTED_MACHINE_STRANGER_PAIRS
        );
        assert!(cache
            .machines_accepted_for(&contact)
            .contains(&contact_machine));

        let later = AgentId([0xD2; 32]);
        let machine_r_kp = MachineKeypair::generate().expect("machine R");
        let machine_r = machine_r_kp.machine_id();
        let machine_c = MachineId([0xD3; 32]);
        cache.record(later, machine_r, 2);
        assert!(cache.machines_accepted_for(&later).contains(&machine_r));
        assert_eq!(
            cache.attribution_stranger_pairs_len(),
            ACCEPTED_MACHINE_STRANGER_PAIRS
        );
        let mut first = [0xA1; 32];
        first[..4].copy_from_slice(&0u32.to_le_bytes());
        assert!(cache.machines_accepted_for(&AgentId(first)).is_empty());
        assert!(cache
            .machines_accepted_for(&contact)
            .contains(&contact_machine));

        let now = now_unix_ms() / 1000;
        let record = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Machine(machine_r),
            machine_r_kp.public_key(),
            machine_r_kp.secret_key(),
            now,
            Some("revoked".to_string()),
        )
        .expect("sign machine revocation");
        let mut revoked = RevocationSet::new();
        revoked
            .verify_and_insert(record, None)
            .expect("insert machine revocation");
        let accepted = cache.machines_accepted_for(&later);
        assert_eq!(
            sender_unattested_attribution(
                &revoked,
                &later,
                Some(machine_c),
                machine_c,
                &[],
                &accepted,
                false,
            ),
            UnattestedAttribution::Revoked,
            "a later stranger is still protected after the announcement flood"
        );
    }

    /// Downgrading a contact moves its pairs into the stranger LRU. A later
    /// stranger can evict them. A contact that stays Trusted cannot.
    #[test]
    fn issue1659_contact_downgrade_returns_pairs_to_the_stranger_pool() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_stranger_pair_limit_for_test(1);
        let former = AgentId([0x11; 32]);
        let kept = AgentId([0x22; 32]);
        let former_machine = MachineId([0x01; 32]);
        let kept_machine = MachineId([0x02; 32]);
        cache.set_relationship_peer(former, true);
        cache.set_relationship_peer(kept, true);
        cache.record(former, former_machine, 1);
        cache.record(kept, kept_machine, 1);
        assert_eq!(cache.attribution_stranger_pairs_len(), 0);

        cache.set_relationship_peer(former, false);
        assert_eq!(cache.attribution_stranger_pairs_len(), 1);
        cache.record(AgentId([0x33; 32]), MachineId([0x03; 32]), 2);
        assert!(cache.machines_accepted_for(&former).is_empty());
        assert!(cache.machines_accepted_for(&kept).contains(&kept_machine));
        assert_eq!(cache.attribution_stranger_pairs_len(), 1);
    }

    /// A new empty cache models a process restart of this set. It does not
    /// reload contacts or tombstones. Those records are separate. This
    /// shows only that a machine known solely from the previous accepted
    /// set is absent, so an unattested claim of a different clean machine
    /// is accepted.
    #[test]
    fn issue1659_restart_drops_cache_only_machine_attribution() {
        let agent = AgentId([0xA1; 32]);
        let machine_b = MachineId([0x22; 32]);
        let machine_kp = MachineKeypair::generate().expect("machine keygen");
        let machine_a = machine_kp.machine_id();
        let mut live = AuthenticatedMachineBindingCache::default();
        live.set_relationship_peer(agent, true);
        live.record(agent, machine_a, 1);
        live.record(agent, machine_b, 2);
        let now = now_unix_ms() / 1000;
        let record = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Machine(machine_a),
            machine_kp.public_key(),
            machine_kp.secret_key(),
            now,
            Some("compromised hardware".to_string()),
        )
        .expect("sign machine self-revocation");
        let mut revoked = RevocationSet::new();
        revoked
            .verify_and_insert(record, None)
            .expect("machine self-revocation verifies and inserts");
        let accepted = live.machines_accepted_for(&agent);
        assert_eq!(
            sender_unattested_attribution(
                &revoked,
                &agent,
                Some(machine_b),
                machine_b,
                &[],
                &accepted,
                false,
            ),
            UnattestedAttribution::Revoked,
            "before restart the live cache attributes revoked machine A"
        );
        let restarted = AuthenticatedMachineBindingCache::default();
        assert!(restarted.machines_accepted_for(&agent).is_empty());
        assert!(restarted.peek(&agent).is_none());
        assert_eq!(
            sender_unattested_attribution(&revoked, &agent, None, machine_b, &[], &[], false),
            UnattestedAttribution::Allow,
            "after restart a machine known only from the previous cache is not attributed"
        );
    }

    /// #2535: end-to-end DM inbox check for a non-contact `Dm` grant holder
    /// observed on machines A and B, where A is revoked before restart and
    /// `(agent, A)` is persisted in the revocation store. After restart (empty
    /// binding cache, no contact entry), an unattested DM claiming clean machine
    /// B is refused at the attribution gate (`incoming_dropped_revoked`) instead
    /// of being delivered by the grant gate.
    #[tokio::test]
    async fn issue2535_non_contact_grant_holder_restart_refuses_unattested_clean_machine_dm() {
        let sender = test_keypair();
        let machine_a = MachineKeypair::generate().expect("machine A");
        let machine_b = MachineKeypair::generate().expect("machine B");
        let dir = tempfile::tempdir().expect("tempdir");

        // Phase 1: pre-restart daemon observes sender on A and B, then A is revoked.
        {
            let mut live_bindings = AuthenticatedMachineBindingCache::default();
            live_bindings.record(sender.agent_id(), machine_a.machine_id(), 1);
            live_bindings.record(sender.agent_id(), machine_b.machine_id(), 2);

            let revoke_a = crate::revocation::RevocationRecord::sign(
                crate::revocation::RevokedSubject::Machine(machine_a.machine_id()),
                machine_a.public_key(),
                machine_a.secret_key(),
                now_unix_ms() / 1000,
                Some("compromised hardware".to_string()),
            )
            .expect("sign machine revocation");
            let mut revoked = RevocationSet::new();
            revoked
                .verify_and_insert(revoke_a, None)
                .expect("insert machine revocation");
            let linked =
                live_bindings.agents_with_accepted_machine_for_revocation(&machine_a.machine_id());
            assert!(revoked.note_revoked_machine_links(machine_a.machine_id(), linked));
            crate::storage::save_revocation_set(&revoked, Some(dir.path()))
                .await
                .expect("persist revocation set and links");
        }

        // Phase 2: restarted inbox with empty binding cache and no contact for sender,
        // but with a valid Dm share grant that would deliver if attribution allowed it.
        let mut harness = make_inbox_harness(&sender, None, None).await;
        harness
            .pipeline
            .contacts
            .write()
            .await
            .remove(&sender.agent_id());
        let reloaded = crate::storage::load_revocation_set(Some(dir.path())).await;
        *harness.pipeline.revocation_set.write().await = reloaded;

        let owner = crate::identity::UserKeypair::generate().expect("owner");
        let now = (now_unix_ms() / 1000).max(2);
        let store = Arc::new(crate::share_grant::ShareGrantStore::in_memory(
            harness.recipient_agent_id,
            Some(owner.user_id()),
        ));
        let grant = crate::share_grant::ShareGrant::sign(
            &owner,
            [0x73; 32],
            crate::share_grant::Grantee::Agent(sender.agent_id()),
            vec![harness.recipient_agent_id],
            vec![crate::share_grant::ShareCap::Dm],
            now.saturating_sub(1),
            now.saturating_add(3_600),
        )
        .expect("sign Dm grant");
        store.accept(grant, now).await.expect("store grant");
        let owner_trust = crate::owner_trust::OwnerTrust::new(
            Some(owner.user_id()),
            Arc::clone(&harness.pipeline.authenticated_machine_bindings),
        );
        owner_trust.install_share_grant_store(store);
        harness.pipeline.share_grant_gate = Some(crate::share_grant::ShareGrantDmGate::new(
            owner_trust,
            Arc::new(RwLock::new(std::collections::HashMap::new())),
        ));

        let unattested = payload_message(&harness, &sender, machine_b.machine_id(), 0x55);
        harness
            .pipeline
            .handle_incoming(unattested, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            1,
            "unattested DM claiming clean machine B must be refused on revoked-machine ground"
        );
    }

    /// After the per-agent cap, a stranger eviction frees a slot and a later
    /// admitted machine is recorded. The overflow flag does not stick.
    #[test]
    fn issue1659_overflow_then_eviction_readmits() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_stranger_pair_limit_for_test(8);
        let agent = AgentId([0xA9; 32]);
        for index in 0..8u8 {
            cache.record(agent, MachineId([index; 32]), u64::from(index) + 1);
        }
        let refused = MachineId([0x09; 32]);
        cache.record(agent, refused, 20);
        assert!(!cache.machines_accepted_for(&agent).contains(&refused));
        assert!(cache.attribution_requires_attestation(&agent));
        assert_eq!(cache.machines_accepted_for(&agent).len(), 8);

        let refreshed = MachineId([0x00; 32]);
        cache.remember_accepted_machine(agent, refreshed);
        assert!(cache.attribution_requires_attestation(&agent));

        let other = AgentId([0xB9; 32]);
        cache.record(other, MachineId([0xB9; 32]), 30);
        let admitted = MachineId([0x0A; 32]);
        cache.record(agent, admitted, 40);
        let accepted = cache.machines_accepted_for(&agent);
        assert!(
            accepted.contains(&admitted),
            "a freed slot records the next admitted machine"
        );
        assert!(
            accepted.contains(&refreshed),
            "a refreshed pair is not the first stranger evicted"
        );
        assert!(!accepted.contains(&MachineId([0x01; 32])));
        assert!(!cache.attribution_requires_attestation(&agent));
    }

    /// An undecryptable DM leaves machine A in the retained binding only.
    /// A later matching ACK from machine B records B and does not record A.
    #[tokio::test]
    async fn issue1659_undecryptable_dm_then_ack_records_only_the_admitted_machine() {
        let sender = test_keypair();
        let machine_a = MachineKeypair::generate().expect("machine A");
        let machine_b = MachineKeypair::generate().expect("machine B");
        let mut harness = make_inbox_harness(&sender, None, None).await;
        let wrong_kem = AgentKemKeypair::generate().expect("wrong kem");
        let created_at = now_unix_ms();
        let body = EnvelopeBuilder::build_payload_body(
            &[0xE4; 16],
            sender.agent_id().as_bytes(),
            harness.recipient_agent_id.as_bytes(),
            created_at,
            b"not for this recipient".to_vec(),
            None,
            &wrong_kem.public_bytes,
        )
        .expect("build body");
        let mut envelope = DmEnvelope {
            protocol_version: DM_PROTOCOL_V1,
            request_id: [0xE4; 16],
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *machine_a.machine_id().as_bytes(),
            recipient_agent_id: *harness.recipient_agent_id.as_bytes(),
            created_at_unix_ms: created_at,
            expires_at_unix_ms: created_at + 60_000,
            body,
            signature: Vec::new(),
            origin_attestation: None,
        };
        sign_envelope_with_agent(&mut envelope, &sender);
        let mut attestation = DmOriginAttestation::for_envelope(
            &envelope,
            machine_a.public_key().as_bytes().to_vec(),
        );
        attestation.sign(&machine_a).expect("attest A");
        envelope.origin_attestation = Some(attestation);
        let message = wrap_in_pubsub(&harness, &sender, &envelope);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;

        let request_id = [0xE6; 16];
        let _waiter = harness.pipeline.inflight.register(
            request_id,
            sender.agent_id(),
            Some(machine_b.machine_id()),
        );
        let ack = attested_ack_message(&harness, &sender, &machine_b, 0xE6);
        harness
            .pipeline
            .handle_incoming(ack, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let accepted = harness
            .pipeline
            .authenticated_machine_bindings
            .read()
            .await
            .machines_accepted_for(&sender.agent_id());
        assert!(
            accepted.contains(&machine_b.machine_id()),
            "a matched admitted ACK records its machine"
        );
        assert!(
            !accepted.contains(&machine_a.machine_id()),
            "the undecryptable machine must not take a slot when B is admitted"
        );
    }

    /// A group member and a grant party stay attributed when strangers fill
    /// the LRU. Neither peer is a Trusted or Known contact.
    #[tokio::test]
    async fn issue1659_group_member_and_grant_party_survive_stranger_flood() {
        let harness_sender = test_keypair();
        let member = test_keypair();
        let party = test_keypair();
        let member_id = member.agent_id();
        let party_id = party.agent_id();
        let member_machine = MachineKeypair::generate().expect("member machine");
        let party_machine = MachineKeypair::generate().expect("party machine");
        let mut harness = make_inbox_harness(&harness_sender, None, None).await;
        {
            let mut cache = harness
                .pipeline
                .authenticated_machine_bindings
                .write()
                .await;
            cache.set_stranger_pair_limit_for_test(1);
            cache.install_relationship_probe(AttributionRelationshipProbe::from_fn(move |agent| {
                agent == member_id || agent == party_id
            }));
        }
        for (sender, machine, byte) in [
            (&member, &member_machine, 0x71_u8),
            (&party, &party_machine, 0x72),
        ] {
            let message = attested_payload_message(&harness, sender, machine, byte);
            harness
                .pipeline
                .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
                .await;
            assert_no_delivery(&mut harness.receiver).await;
        }
        let stranger_a = test_keypair();
        let stranger_b = test_keypair();
        let machine_a = MachineKeypair::generate().expect("stranger A");
        let machine_b = MachineKeypair::generate().expect("stranger B");
        for (sender, machine, byte) in [
            (&stranger_a, &machine_a, 0x73_u8),
            (&stranger_b, &machine_b, 0x74),
        ] {
            let message = attested_payload_message(&harness, sender, machine, byte);
            harness
                .pipeline
                .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
                .await;
            assert_no_delivery(&mut harness.receiver).await;
        }
        let cache = harness.pipeline.authenticated_machine_bindings.read().await;
        assert!(cache
            .machines_accepted_for(&member_id)
            .contains(&member_machine.machine_id()));
        assert!(cache
            .machines_accepted_for(&party_id)
            .contains(&party_machine.machine_id()));
        assert_eq!(cache.attribution_stranger_pairs_len(), 1);
        assert!(cache
            .machines_accepted_for(&stranger_a.agent_id())
            .is_empty());
        assert!(cache
            .machines_accepted_for(&stranger_b.agent_id())
            .contains(&machine_b.machine_id()));
    }

    #[test]
    fn issue1659_unknown_relationship_probe_keeps_protection() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        let agent = AgentId([0xC1; 32]);
        let machine = MachineId([0xC2; 32]);
        cache.set_relationship_peer(agent, true);
        cache.record(agent, machine, 1);
        cache.install_relationship_probe(AttributionRelationshipProbe::from_answer(|_| None));
        let keep = cache.resolve_relationship(agent, false);
        assert!(keep, "a probe that cannot answer must not clear protection");
        cache.set_relationship_peer(agent, keep);
        cache.set_stranger_pair_limit_for_test(1);
        let stranger = AgentId([0xC3; 32]);
        cache.record(stranger, MachineId([0xC4; 32]), 2);
        cache.record(stranger, MachineId([0xC5; 32]), 3);
        assert!(
            cache.machines_accepted_for(&agent).contains(&machine),
            "a protected pair survives a stranger flood while the probe is unknown"
        );
        cache.install_relationship_probe(AttributionRelationshipProbe::from_fn(|_| false));
        assert!(
            !cache.resolve_relationship(agent, false),
            "a definite negative answer clears protection"
        );
    }

    /// Dropping contact trust keeps a probe that still says the peer is protected.
    /// A later stranger flood does not evict that pair.
    #[tokio::test]
    async fn issue1659_contact_downgrade_keeps_probe_protection_through_stranger_flood() {
        let member = AgentId([0x51; 32]);
        let machine = MachineId([0x52; 32]);
        let bindings = Arc::new(tokio::sync::RwLock::new(
            AuthenticatedMachineBindingCache::default(),
        ));
        {
            let mut cache = bindings.write().await;
            cache.set_stranger_pair_limit_for_test(1);
            cache.install_relationship_probe(AttributionRelationshipProbe::from_fn(move |agent| {
                agent == member
            }));
        }
        set_resolved_attribution_standing(&bindings, member, true).await;
        record_authenticated_machine_binding(&bindings, member, machine, 1).await;
        set_resolved_attribution_standing(&bindings, member, false).await;
        record_authenticated_machine_binding(
            &bindings,
            AgentId([0x53; 32]),
            MachineId([0x53; 32]),
            2,
        )
        .await;
        record_authenticated_machine_binding(
            &bindings,
            AgentId([0x54; 32]),
            MachineId([0x54; 32]),
            3,
        )
        .await;
        let cache = bindings.read().await;
        assert_eq!(cache.standing_of(member), AttributionStanding::Protected);
        assert!(
            cache.machines_accepted_for(&member).contains(&machine),
            "group or grant protection survives a contact downgrade and a stranger flood"
        );
    }

    /// Protected non-contacts have their own share. Filling it does not drop a contact.
    /// The stranger share still accepts a pair after the contact share is full.
    #[test]
    fn issue1659_protected_share_cannot_take_contact_slots() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_attribution_limits_for_test(8, 4, 4);
        cache.set_stranger_pair_limit_for_test(1);
        cache.set_protected_pair_limit_for_test(1);
        let contact = AgentId([0x11; 32]);
        cache.set_relationship_peer(contact, true);
        cache.record(contact, MachineId([0x11; 32]), 1);
        cache.record(contact, MachineId([0x12; 32]), 2);
        let protected = AgentId([0x21; 32]);
        cache.set_standing(protected, AttributionStanding::Protected);
        cache.record(protected, MachineId([0x21; 32]), 3);
        let sybil = AgentId([0x31; 32]);
        cache.set_standing(sybil, AttributionStanding::Protected);
        cache.record(sybil, MachineId([0x31; 32]), 4);
        assert!(cache
            .machines_accepted_for(&contact)
            .contains(&MachineId([0x11; 32])));
        assert!(cache
            .machines_accepted_for(&contact)
            .contains(&MachineId([0x12; 32])));
        assert_eq!(cache.machines_accepted_for(&contact).len(), 2);
        let stranger = AgentId([0x41; 32]);
        cache.record(stranger, MachineId([0x41; 32]), 5);
        assert!(
            cache
                .machines_accepted_for(&stranger)
                .contains(&MachineId([0x41; 32])),
            "the stranger share stays available when the contact share is full"
        );
        assert_eq!(cache.machines_accepted_for(&contact).len(), 2);
        assert!(
            cache.machines_accepted_for(&protected).is_empty(),
            "the protected share evicts its own pair"
        );
        assert!(cache
            .machines_accepted_for(&sybil)
            .contains(&MachineId([0x31; 32])));
        assert_eq!(cache.attribution_protected_pairs_len, 1);
        assert_eq!(cache.machines_accepted_for(&contact).len(), 2);
    }

    /// A full contact share must not drop a revoked machine while the clean
    /// machine stays the retained binding.
    #[test]
    fn issue1659_contact_promotion_keeps_revoked_machine_when_share_is_full() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_attribution_limits_for_test(8, 4, 4);
        cache.set_stranger_pair_limit_for_test(2);
        cache.install_revoked_machine_probe(|machine| Some(machine.0[0] == 0xA1));
        let filler = AgentId([0x01; 32]);
        cache.set_relationship_peer(filler, true);
        cache.record(filler, MachineId([0x01; 32]), 1);
        cache.record(filler, MachineId([0x02; 32]), 2);
        assert_eq!(cache.contact_pairs_len(), 2);
        let peer = AgentId([0x10; 32]);
        let revoked = MachineId([0xA1; 32]);
        let clean = MachineId([0xB1; 32]);
        cache.record(peer, revoked, 3);
        cache.record(peer, clean, 4);
        cache.set_relationship_peer(peer, true);
        assert_eq!(
            cache.entries.get(&peer).map(|binding| binding.machine_id),
            Some(clean),
            "the clean machine stays the retained binding"
        );
        assert!(
            cache.machines_accepted_for(&peer).contains(&revoked),
            "promotion must keep the revoked machine when the contact share is full"
        );
        assert!(
            !cache.machines_accepted_for(&peer).contains(&clean),
            "a clean pair is the one promotion drops"
        );
        assert_eq!(cache.machines_accepted_for(&filler).len(), 2);
    }

    /// Sybil identity churn must not evict a stranger's revoked pair.
    #[test]
    fn issue1659_stranger_revocation_pin_survives_identity_churn() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_stranger_pair_limit_for_test(2);
        cache.install_revoked_machine_probe(|machine| Some(machine.0[0] == 0x11));
        let victim = AgentId([0x21; 32]);
        let revoked = MachineId([0x11; 32]);
        let clean = MachineId([0x12; 32]);
        cache.record(victim, revoked, 1);
        cache.record(victim, clean, 2);
        for offset in 1..8u8 {
            let agent = AgentId([0x30 + offset; 32]);
            cache.record(
                agent,
                MachineId([0x40 + offset; 32]),
                u64::from(offset) + 10,
            );
        }
        assert!(
            cache.machines_accepted_for(&victim).contains(&revoked),
            "a revoked stranger pair stays attributed through identity churn"
        );
        assert!(
            !cache.machines_accepted_for(&victim).contains(&clean),
            "a clean stranger pair is evicted before a pinned revocation"
        );
    }

    /// A one-time flood of self-issued revocations must not pin every
    /// stranger slot. Later strangers stay recordable. The oldest pins stay.
    #[test]
    fn issue1659_stranger_pin_cap_keeps_room_for_a_later_stranger() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_stranger_pair_limit_for_test(4);
        cache.install_revoked_machine_probe(|_| Some(true));
        let mut flood = Vec::new();
        for index in 0..4u8 {
            let agent = AgentId([0x10 + index; 32]);
            let machine = MachineId([0x40 + index; 32]);
            cache.record(agent, machine, u64::from(index) + 1);
            flood.push((agent, machine));
        }
        assert_eq!(cache.attribution_stranger_pairs_len(), 4);
        let later = AgentId([0x90; 32]);
        let later_machine = MachineId([0x90; 32]);
        cache.record(later, later_machine, 10);
        assert!(
            cache.machines_accepted_for(&later).contains(&later_machine),
            "a share-level pin cap must leave a slot for a later stranger"
        );
        assert_eq!(cache.attribution_stranger_pairs_len(), 4);
        assert!(
            cache
                .machines_accepted_for(&flood[0].0)
                .contains(&flood[0].1),
            "eviction must not drop a revoked pin to make room"
        );
        assert!(
            cache
                .machines_accepted_for(&flood[1].0)
                .contains(&flood[1].1),
            "the oldest revoked pins stay"
        );
    }

    /// Contact promotion keeps the newest revoked pairs, not HashSet order.
    #[test]
    fn issue1659_contact_promotion_keeps_the_newest_revoked_pairs() {
        for pattern in 0..12u8 {
            let mut cache = AuthenticatedMachineBindingCache::default();
            cache.set_attribution_limits_for_test(8, 8, 8);
            cache.set_stranger_pair_limit_for_test(4);
            let oldest = MachineId(tagged_id(0xA0, pattern, 1));
            let middle = MachineId(tagged_id(0xA0, pattern, 2));
            let newest = MachineId(tagged_id(0xA0, pattern, 3));
            cache.install_revoked_machine_probe(move |machine| {
                Some(machine == oldest || machine == middle || machine == newest)
            });
            let filler = AgentId(tagged_id(0x01, pattern, 0));
            cache.set_relationship_peer(filler, true);
            for index in 0..4u8 {
                cache.record(
                    filler,
                    MachineId(tagged_id(0x10, pattern, index)),
                    u64::from(index) + 1,
                );
            }
            let peer = AgentId(tagged_id(0x50, pattern, 0));
            cache.record(peer, oldest, 10);
            cache.record(peer, middle, 11);
            cache.record(peer, newest, 12);
            cache.set_relationship_peer(peer, true);
            let kept = cache.machines_accepted_for(&peer);
            assert!(
                kept.contains(&middle) && kept.contains(&newest),
                "pattern {pattern} must keep the newest revoked pairs"
            );
            assert!(
                !kept.contains(&oldest),
                "pattern {pattern} must drop the oldest revoked pair"
            );
        }
    }

    /// Unknown revocation answers must not sit above the contact remainder.
    /// That overshoot fills the global pair cap and refuses a later stranger.
    #[test]
    fn issue1659_contact_promotion_drops_unknown_pairs_that_do_not_fit() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_attribution_limits_for_test(8, 6, 8);
        cache.set_stranger_pair_limit_for_test(3);
        cache.install_revoked_machine_probe(|_| None);
        let filler = AgentId([0x01; 32]);
        cache.set_relationship_peer(filler, true);
        for index in 0..3u8 {
            cache.record(filler, MachineId([0x10 + index; 32]), u64::from(index) + 1);
        }
        let peer = AgentId([0x02; 32]);
        for index in 0..3u8 {
            cache.record(peer, MachineId([0x20 + index; 32]), 10 + u64::from(index));
        }
        cache.set_relationship_peer(peer, true);
        assert!(
            cache.contact_pairs_len() <= 3,
            "unknown pairs must fit the contact remainder"
        );
        let stranger = AgentId([0x03; 32]);
        let stranger_machine = MachineId([0x30; 32]);
        cache.record(stranger, stranger_machine, 20);
        assert!(
            cache
                .machines_accepted_for(&stranger)
                .contains(&stranger_machine),
            "unknown pairs must not consume the reserved stranger slot"
        );
    }

    /// Demotion must not push the stranger share past its cap when every
    /// stored pair is unevictable.
    #[test]
    fn issue1659_demotion_does_not_pass_the_stranger_cap() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_stranger_pair_limit_for_test(2);
        cache.install_revoked_machine_probe(|_| Some(true));
        let oldest = AgentId([0x01; 32]);
        let oldest_machine = MachineId([0x11; 32]);
        cache.record(oldest, oldest_machine, 1);
        cache.record(AgentId([0x02; 32]), MachineId([0x22; 32]), 2);
        assert_eq!(cache.attribution_stranger_pairs_len(), 2);
        let contact = AgentId([0x03; 32]);
        cache.set_relationship_peer(contact, true);
        cache.record(contact, MachineId([0x33; 32]), 3);
        cache.set_relationship_peer(contact, false);
        assert!(
            cache.attribution_stranger_pairs_len() <= 2,
            "demotion must not push the stranger share past its cap"
        );
        assert!(
            cache
                .machines_accepted_for(&oldest)
                .contains(&oldest_machine),
            "demotion must not evict a revoked pin to make room"
        );

        let mut unknowns = AuthenticatedMachineBindingCache::default();
        unknowns.set_stranger_pair_limit_for_test(2);
        unknowns.install_revoked_machine_probe(|machine| {
            if machine.0[0] == 0x33 {
                Some(true)
            } else {
                None
            }
        });
        unknowns.record(AgentId([0x11; 32]), MachineId([0x21; 32]), 1);
        unknowns.record(AgentId([0x12; 32]), MachineId([0x22; 32]), 2);
        let revoked_contact = AgentId([0x13; 32]);
        unknowns.set_relationship_peer(revoked_contact, true);
        unknowns.record(revoked_contact, MachineId([0x33; 32]), 3);
        unknowns.set_relationship_peer(revoked_contact, false);
        assert!(
            unknowns.attribution_stranger_pairs_len() <= 2,
            "demotion onto unevictable pairs must not pass the stranger cap"
        );
    }

    /// A forgotten removal epoch must not compare equal to generation 0.
    /// Stranger churn that evicts the removal would otherwise let a resolve
    /// which read 0, with contact true, promote the removed contact again.
    #[test]
    fn issue1659_evicted_removal_epoch_does_not_match_a_generation_zero_resolve() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_relationship_epoch_limit_for_test(2);
        let agent = AgentId([0x11; 32]);
        assert_eq!(cache.relationship_epoch(agent), 0);
        cache.set_standing(agent, AttributionStanding::Contact);
        cache.set_standing(agent, AttributionStanding::Stranger);
        cache.set_standing(AgentId([0x21; 32]), AttributionStanding::Stranger);
        cache.set_standing(AgentId([0x22; 32]), AttributionStanding::Stranger);
        cache.set_standing(AgentId([0x23; 32]), AttributionStanding::Stranger);
        assert!(
            !cache.set_standing_if_epoch(agent, AttributionStanding::Contact, 0),
            "a resolve that read generation 0 must not undo the contact removal"
        );
        assert_eq!(cache.standing_of(agent), AttributionStanding::Stranger);
    }

    #[test]
    fn issue1659_stale_epoch_does_not_overwrite_standing() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        let agent = AgentId([0x71; 32]);
        cache.set_standing(agent, AttributionStanding::Stranger);
        let epoch = cache.relationship_epoch(agent);
        cache.set_standing(agent, AttributionStanding::Contact);
        assert!(
            !cache.set_standing_if_epoch(agent, AttributionStanding::Stranger, epoch),
            "a resolve that read the old epoch must not apply"
        );
        assert_eq!(cache.standing_of(agent), AttributionStanding::Contact);
    }

    #[test]
    fn issue1659_relationship_epochs_evict_cycling_strangers() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_relationship_epoch_limit_for_test(2);
        let contact = AgentId([0x11; 32]);
        cache.set_standing(contact, AttributionStanding::Contact);
        let contact_epoch = cache.relationship_epoch(contact);
        let first = AgentId([0x21; 32]);
        let second = AgentId([0x22; 32]);
        cache.set_standing(first, AttributionStanding::Stranger);
        let first_epoch = cache.relationship_epoch(first);
        cache.set_standing(second, AttributionStanding::Stranger);
        assert_eq!(
            cache.relationship_epoch(contact),
            contact_epoch,
            "a contact epoch stays while stranger epochs cycle"
        );
        assert_ne!(
            cache.relationship_epoch(first),
            first_epoch,
            "the oldest stranger epoch is evicted"
        );
        let second_epoch = cache.relationship_epoch(second);
        assert_ne!(second_epoch, 0);
        assert_ne!(
            second_epoch, first_epoch,
            "the stored stranger epoch is the one just written"
        );
    }

    /// A missing epoch is the stored high-water mark of evicted epochs.
    /// Another standing write that does not evict must not move it, or
    /// `with_contact_standing` retries until it gives up and skips the write.
    #[test]
    fn issue1659_missing_epoch_reads_the_evicted_high_water_mark() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        let missing = AgentId([0x91; 32]);
        assert_eq!(cache.relationship_epoch(missing), 0);
        cache.set_standing(AgentId([0x92; 32]), AttributionStanding::Stranger);
        assert_eq!(
            cache.relationship_epoch(missing),
            0,
            "a missing epoch does not follow the live clock"
        );

        cache.set_relationship_epoch_limit_for_test(1);
        cache.set_standing(AgentId([0x93; 32]), AttributionStanding::Stranger);
        let after_eviction = cache.relationship_epoch(missing);
        assert_ne!(after_eviction, 0, "eviction publishes a high-water mark");
        cache.set_relationship_epoch_limit_for_test(8);
        cache.set_standing(AgentId([0x94; 32]), AttributionStanding::Stranger);
        assert_eq!(
            cache.relationship_epoch(missing),
            after_eviction,
            "a later standing write must not move the evicted-epoch high-water mark"
        );
    }

    #[test]
    fn issue1659_attach_pairs_evicts_down_to_the_protected_cap() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_protected_pair_limit_for_test(1);
        cache.set_stranger_pair_limit_for_test(4);
        let agent = AgentId([0x81; 32]);
        cache.record(agent, MachineId([1; 32]), 1);
        cache.record(agent, MachineId([2; 32]), 2);
        cache.record(agent, MachineId([3; 32]), 3);
        cache.set_standing(agent, AttributionStanding::Protected);
        assert_eq!(cache.machines_accepted_for(&agent).len(), 1);
        assert_eq!(cache.attribution_protected_pairs_len, 1);
    }

    #[test]
    fn issue1659_contact_promotion_leaves_the_stranger_share() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_attribution_limits_for_test(8, 4, 4);
        cache.set_stranger_pair_limit_for_test(1);
        let contact = AgentId([1; 32]);
        cache.set_relationship_peer(contact, true);
        cache.record(contact, MachineId([1; 32]), 1);
        cache.record(contact, MachineId([2; 32]), 2);
        cache.record(contact, MachineId([3; 32]), 3);
        let promoted = AgentId([4; 32]);
        cache.record(promoted, MachineId([4; 32]), 4);
        cache.set_relationship_peer(promoted, true);
        let stranger = AgentId([5; 32]);
        cache.record(stranger, MachineId([5; 32]), 5);
        assert!(
            cache
                .machines_accepted_for(&stranger)
                .contains(&MachineId([5; 32])),
            "a contact promotion must not consume the stranger share"
        );
    }

    #[test]
    fn issue1659_revoked_protected_pair_survives_a_share_flood() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_protected_pair_limit_for_test(2);
        cache.install_revoked_machine_probe(|machine| Some(machine.0[0] == 0x11));
        let victim = AgentId([0x21; 32]);
        let revoked = MachineId([0x11; 32]);
        let clean = MachineId([0x12; 32]);
        cache.set_standing(victim, AttributionStanding::Protected);
        cache.record(victim, revoked, 1);
        cache.record(victim, clean, 2);
        for offset in 1..6u8 {
            let agent = AgentId([0x30 + offset; 32]);
            cache.set_standing(agent, AttributionStanding::Protected);
            cache.record(
                agent,
                MachineId([0x40 + offset; 32]),
                u64::from(offset) + 10,
            );
        }
        assert!(
            cache.machines_accepted_for(&victim).contains(&revoked),
            "a revoked protected pair stays attributed through a share flood"
        );
        assert!(
            !cache.machines_accepted_for(&victim).contains(&clean),
            "a non-revoked pair in the same share is evicted first"
        );
    }

    #[test]
    fn issue1659_pin_cap_lets_an_older_revoked_machine_be_evicted() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_protected_pair_limit_for_test(4);
        cache.install_revoked_machine_probe(|_| Some(true));
        let agent = AgentId([0x91; 32]);
        cache.set_standing(agent, AttributionStanding::Protected);
        let oldest = MachineId([1; 32]);
        cache.record(agent, oldest, 1);
        cache.record(agent, MachineId([2; 32]), 2);
        cache.record(agent, MachineId([3; 32]), 3);
        cache.record(agent, MachineId([4; 32]), 4);
        cache.record(agent, MachineId([5; 32]), 5);
        assert!(
            !cache.machines_accepted_for(&agent).contains(&oldest),
            "a third revoked machine is past the per-agent pin cap"
        );
        assert!(cache
            .machines_accepted_for(&agent)
            .contains(&MachineId([2; 32])));
        assert!(cache
            .machines_accepted_for(&agent)
            .contains(&MachineId([4; 32])));
    }

    #[test]
    fn issue1659_unknown_revocation_does_not_count_toward_the_pin() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_protected_pair_limit_for_test(3);
        let agent = AgentId([0xA1; 32]);
        let revoked = MachineId([0x11; 32]);
        let clean_b = MachineId([0x12; 32]);
        let clean_c = MachineId([0x13; 32]);
        cache.install_revoked_machine_probe(move |machine| {
            if machine == revoked {
                Some(true)
            } else if machine == clean_b || machine == clean_c {
                None
            } else {
                Some(false)
            }
        });
        cache.set_standing(agent, AttributionStanding::Protected);
        cache.record(agent, revoked, 1);
        cache.record(agent, clean_b, 2);
        cache.record(agent, clean_c, 3);
        for offset in 1..5u8 {
            let other = AgentId([0xB0 + offset; 32]);
            cache.set_standing(other, AttributionStanding::Protected);
            cache.record(
                other,
                MachineId([0xC0 + offset; 32]),
                u64::from(offset) + 10,
            );
        }
        assert!(
            cache.machines_accepted_for(&agent).contains(&revoked),
            "unknown newer machines must not make the revoked machine evictable"
        );
        assert!(cache.machines_accepted_for(&agent).contains(&clean_b));
        assert!(cache.machines_accepted_for(&agent).contains(&clean_c));
        assert_eq!(cache.attribution_protected_pairs_len, 3);
    }

    #[test]
    fn issue1659_pinned_reclassification_does_not_pass_the_protected_cap() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_protected_pair_limit_for_test(2);
        cache.install_revoked_machine_probe(|_| Some(true));
        let first = AgentId([0x11; 32]);
        let second = AgentId([0x12; 32]);
        cache.set_standing(first, AttributionStanding::Protected);
        cache.record(first, MachineId([0x11; 32]), 1);
        cache.set_standing(second, AttributionStanding::Protected);
        cache.record(second, MachineId([0x12; 32]), 2);
        let incoming = AgentId([0x13; 32]);
        cache.record(incoming, MachineId([0x13; 32]), 3);
        cache.record(incoming, MachineId([0x14; 32]), 4);
        cache.set_standing(incoming, AttributionStanding::Protected);
        assert_eq!(cache.attribution_protected_pairs_len, 2);
        assert_eq!(cache.standing_of(incoming), AttributionStanding::Stranger);
        assert_eq!(cache.machines_accepted_for(&incoming).len(), 2);
        for offset in 1..5u8 {
            let agent = AgentId([0x30 + offset; 32]);
            cache.record(
                agent,
                MachineId([0x40 + offset; 32]),
                20 + u64::from(offset),
            );
            cache.set_standing(agent, AttributionStanding::Protected);
        }
        assert_eq!(cache.attribution_protected_pairs_len, 2);
        let stranger = AgentId([0x21; 32]);
        cache.record(stranger, MachineId([0x21; 32]), 30);
        assert!(
            cache
                .machines_accepted_for(&stranger)
                .contains(&MachineId([0x21; 32])),
            "a refused protected transfer must leave the stranger share available"
        );
        assert!(cache
            .machines_accepted_for(&first)
            .contains(&MachineId([0x11; 32])));
        assert!(cache
            .machines_accepted_for(&second)
            .contains(&MachineId([0x12; 32])));
    }

    #[test]
    fn issue1659_protected_peer_metadata_leaves_with_the_last_machine_and_epoch() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_relationship_epoch_limit_for_test(1);
        cache.set_protected_pair_limit_for_test(1);
        let churned = AgentId([0x51; 32]);
        cache.set_standing(churned, AttributionStanding::Protected);
        cache.record(churned, MachineId([0x51; 32]), 1);
        let keeper = AgentId([0x52; 32]);
        cache.set_standing(keeper, AttributionStanding::Protected);
        assert_eq!(
            cache.standing_of(churned),
            AttributionStanding::Protected,
            "a protected peer with a machine stays after its epoch is evicted"
        );
        cache.record(keeper, MachineId([0x52; 32]), 2);
        assert!(
            !cache
                .machines_accepted_for(&churned)
                .contains(&MachineId([0x51; 32])),
            "the keeper takes the only protected slot"
        );
        assert_eq!(
            cache.standing_of(churned),
            AttributionStanding::Stranger,
            "a protected peer leaves when its last machine and its epoch are gone"
        );
        assert_eq!(cache.standing_of(keeper), AttributionStanding::Protected);

        cache.set_relationship_epoch_limit_for_test(1);
        let mut previous = None;
        for offset in 0..4u8 {
            let agent = AgentId([0x60 + offset; 32]);
            cache.set_standing(agent, AttributionStanding::Protected);
            if let Some(old) = previous {
                assert_eq!(
                    cache.standing_of(old),
                    AttributionStanding::Stranger,
                    "epoch churn must drop a protected peer that has no machine"
                );
            }
            previous = Some(agent);
        }
        assert_eq!(
            cache.standing_of(previous.expect("last agent")),
            AttributionStanding::Protected
        );
    }

    #[tokio::test]
    async fn issue1659_stale_contact_snapshot_cannot_demote_a_promoted_contact() {
        let dir = tempfile::tempdir().expect("tempdir");
        let contacts = Arc::new(RwLock::new(ContactStore::new(
            dir.path().join("contacts.json"),
        )));
        let bindings = Arc::new(RwLock::new(AuthenticatedMachineBindingCache::default()));
        let agent = AgentId([0xA9; 32]);
        bindings
            .write()
            .await
            .set_standing(agent, AttributionStanding::Stranger);
        let gate = Arc::new(ContactSnapshotGate {
            agent,
            armed: std::sync::atomic::AtomicBool::new(true),
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        *CONTACT_SNAPSHOT_GATE.lock().expect("gate") = Some(Arc::clone(&gate));
        struct ClearGate;
        impl Drop for ClearGate {
            fn drop(&mut self) {
                if let Ok(mut slot) = CONTACT_SNAPSHOT_GATE.lock() {
                    *slot = None;
                }
            }
        }
        let _clear = ClearGate;
        let contacts_task = Arc::clone(&contacts);
        let bindings_task = Arc::clone(&bindings);
        let task = tokio::spawn(async move {
            with_contact_standing(&bindings_task, &contacts_task, agent, |_| ()).await;
        });
        tokio::time::timeout(Duration::from_secs(2), gate.entered.notified())
            .await
            .expect("the contact snapshot must pause");
        contacts
            .write()
            .await
            .set_trust(&agent, TrustLevel::Trusted);
        {
            let mut cache = bindings.write().await;
            let held = cache.relationship_epoch(agent);
            cache.set_relationship_epoch_limit_for_test(1);
            cache.set_standing(AgentId([0xB1; 32]), AttributionStanding::Stranger);
            assert_ne!(
                cache.relationship_epoch(agent),
                held,
                "epoch eviction must not leave the generation the paused resolve holds"
            );
            cache.set_standing(agent, AttributionStanding::Contact);
            let promoted = cache.relationship_epoch(agent);
            assert_ne!(
                promoted, held,
                "a promotion after eviction must not reuse the generation the resolve holds"
            );
            assert_ne!(promoted, 0);
        }
        gate.release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("standing resolve finishes")
            .expect("standing task");
        assert_eq!(
            bindings.read().await.standing_of(agent),
            AttributionStanding::Contact,
            "a stale contact snapshot must not demote a promotion that already bumped the epoch"
        );
    }

    #[test]
    fn issue1659_probe_install_reclassifies_existing_pairs() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_stranger_pair_limit_for_test(1);
        let member = AgentId([0x51; 32]);
        let machine = MachineId([0x52; 32]);
        cache.record(member, machine, 1);
        assert_eq!(cache.standing_of(member), AttributionStanding::Stranger);
        cache.install_relationship_probe(AttributionRelationshipProbe::from_fn(move |agent| {
            agent == member
        }));
        cache.reclassify_attribution(|_| false);
        assert_eq!(cache.standing_of(member), AttributionStanding::Protected);
        cache.record(AgentId([0x53; 32]), MachineId([0x53; 32]), 2);
        cache.record(AgentId([0x54; 32]), MachineId([0x54; 32]), 3);
        assert!(
            cache.machines_accepted_for(&member).contains(&machine),
            "a pair recorded before the probe is installed moves out of the stranger share"
        );
    }

    #[test]
    fn issue1659_unattested_warning_is_per_sender() {
        let log = std::sync::Mutex::new(UnattestedWarnLog::default());
        let now = monotonic_ms();
        assert!(log.lock().expect("warn log").allow(&[1; 32], now));
        assert!(!log.lock().expect("warn log").allow(&[1; 32], now));
        assert!(
            log.lock().expect("warn log").allow(&[2; 32], now),
            "one sender must not mask another sender's warning"
        );
    }

    /// Senders past the remembered cap share one interval. A new identity
    /// must not take a slot and warn on every DM.
    #[test]
    fn issue1659_warn_limiter_shares_one_interval_past_the_cap() {
        let mut log = UnattestedWarnLog::default();
        let now = monotonic_ms();
        for index in 0..UNATTESTED_WARN_SENDERS {
            assert!(
                log.allow(&warn_sender(index), now),
                "each remembered sender may warn once"
            );
        }
        let first = warn_sender(0);
        assert!(
            log.allow(&warn_sender(UNATTESTED_WARN_SENDERS), now),
            "the first sender past the cap may warn once in the interval"
        );
        assert!(
            !log.allow(&warn_sender(UNATTESTED_WARN_SENDERS + 1), now),
            "a further sender in the same interval must not warn"
        );
        assert!(
            !log.allow(&first, now),
            "a remembered sender keeps its interval when new senders arrive"
        );
    }

    /// A full limiter reuses a slot whose interval has expired. It does not
    /// keep every later sender on one shared interval for the process life.
    #[test]
    fn issue1659_warn_limiter_reuses_an_expired_slot() {
        let mut log = UnattestedWarnLog::default();
        let now = 5_000u64;
        for index in 0..UNATTESTED_WARN_SENDERS {
            assert!(log.allow(&warn_sender(index), now));
        }
        assert!(log.allow(&warn_sender(UNATTESTED_WARN_SENDERS), now));
        let later = now + UNATTESTED_DROP_WARN_INTERVAL_MS;
        let reused = warn_sender(UNATTESTED_WARN_SENDERS + 1);
        assert!(
            log.allow(&reused, later),
            "an expired remembered slot must be free for a new sender"
        );
        assert!(
            !log.allow(&reused, later),
            "the reused slot keeps its own interval"
        );
        let another = warn_sender(UNATTESTED_WARN_SENDERS + 2);
        assert!(
            log.allow(&another, later),
            "a second new sender must reuse another expired slot in the same interval"
        );
    }

    fn tagged_id(tag: u8, pattern: u8, slot: u8) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[0] = tag;
        bytes[1] = pattern;
        bytes[2] = slot;
        bytes
    }

    fn warn_sender(index: usize) -> [u8; 32] {
        let mut sender = [0u8; 32];
        let value = u16::try_from(index).expect("sender index");
        sender[30] = u8::try_from(value >> 8).expect("high byte");
        sender[31] = u8::try_from(value & 0xff).expect("low byte");
        sender
    }

    #[test]
    fn issue1659_stranger_share_stays_when_the_contact_share_is_full() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_attribution_limits_for_test(8, 3, 4);
        cache.set_stranger_pair_limit_for_test(1);
        let contact = AgentId([0x61; 32]);
        cache.set_relationship_peer(contact, true);
        cache.record(contact, MachineId([1; 32]), 1);
        cache.record(contact, MachineId([2; 32]), 2);
        cache.record(contact, MachineId([3; 32]), 3);
        assert_eq!(cache.machines_accepted_for(&contact).len(), 2);
        let stranger = AgentId([0x62; 32]);
        cache.record(stranger, MachineId([4; 32]), 4);
        assert!(cache
            .machines_accepted_for(&stranger)
            .contains(&MachineId([4; 32])));
        assert_eq!(cache.attribution_stranger_pairs_len(), 1);
        assert!(cache
            .machines_accepted_for(&contact)
            .contains(&MachineId([1; 32])));
    }

    /// A full stranger pin cap does not refuse an unlinked stranger. It
    /// refuses a stranger whose revoked pair was dropped, and that refusal
    /// is counted exactly once. While the cap is not full, neither sender
    /// is refused for the cap.
    #[test]
    fn issue1659_full_pin_cap_refuses_only_a_dropped_revoked_pair() {
        let mut open = AuthenticatedMachineBindingCache::default();
        open.set_stranger_pair_limit_for_test(4);
        open.install_revoked_machine_probe(|_| Some(true));
        open.record(AgentId([0x01; 32]), MachineId([0x01; 32]), 1);
        let unlinked = AgentId([0x44; 32]);
        assert!(
            !open.stranger_pin_cap_full(),
            "one revoked pair must leave the pin cap open"
        );
        assert!(
            !open.stranger_pin_cap_refuses_unattested(unlinked),
            "an open pin cap must not refuse an unlinked stranger"
        );

        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_stranger_pair_limit_for_test(2);
        let pinned_agent = AgentId([0x11; 32]);
        let pinned_machine = MachineId([0xA1; 32]);
        let dropped_agent = AgentId([0x22; 32]);
        let dropped_machine = MachineId([0xA2; 32]);
        cache.install_revoked_machine_probe(move |machine| {
            Some(machine == pinned_machine || machine == dropped_machine)
        });
        cache.record(pinned_agent, pinned_machine, 1);
        cache.record(dropped_agent, dropped_machine, 2);
        cache.record(AgentId([0x33; 32]), MachineId([0x33; 32]), 3);
        assert!(
            cache.stranger_pin_cap_full(),
            "the first revoked pair fills a cap of one"
        );
        assert!(
            cache
                .machines_accepted_for(&pinned_agent)
                .contains(&pinned_machine),
            "a revoked pin stays when a later stranger needs a slot"
        );
        assert!(
            !cache
                .machines_accepted_for(&dropped_agent)
                .contains(&dropped_machine),
            "a revoked pair that could not be pinned is the one eviction drops"
        );
        assert!(
            cache.stranger_pin_cap_refuses_unattested(dropped_agent),
            "a dropped revoked pair is refused while the pin cap is full"
        );
        assert!(
            !cache.stranger_pin_cap_refuses_unattested(unlinked),
            "an unlinked stranger is accepted while the pin cap is full"
        );
    }

    /// Seen while clean, revoked later, then a stranger flood. The pair
    /// must be pinned when eviction reaches it and the pin cap still has
    /// room. It must not be dropped first.
    #[test]
    fn issue1659_late_revocation_stays_pinned_while_the_cap_has_room() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_stranger_pair_limit_for_test(4);
        let victim = AgentId([0x21; 32]);
        let revoked = MachineId([0x11; 32]);
        let clean = MachineId([0x12; 32]);
        let revoked_now = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&revoked_now);
        cache.install_revoked_machine_probe(move |machine| {
            if machine == revoked {
                Some(flag.load(std::sync::atomic::Ordering::SeqCst))
            } else {
                Some(false)
            }
        });
        cache.record(victim, revoked, 1);
        cache.record(victim, clean, 2);
        revoked_now.store(true, std::sync::atomic::Ordering::SeqCst);
        for offset in 0..8u8 {
            cache.record(
                AgentId([0x30 + offset; 32]),
                MachineId([0x40 + offset; 32]),
                10 + u64::from(offset),
            );
        }
        assert!(
            cache.machines_accepted_for(&victim).contains(&revoked),
            "a pair seen clean and revoked later stays while the pin cap has room"
        );
        assert!(
            !cache.stranger_pin_cap_refuses_unattested(victim),
            "a late revocation that fit the pin cap is not a dropped pair"
        );
        assert!(
            !cache.stranger_pin_cap_full(),
            "one late pin must leave a cap of two open"
        );
    }

    /// Dropped-pair records stay within the stranger share. The oldest
    /// record is forgotten. A later dropped agent is still refused while
    /// the pin cap is full.
    #[test]
    fn issue1659_revoked_unpinned_records_stay_within_the_stranger_share() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_stranger_pair_limit_for_test(2);
        cache.install_revoked_machine_probe(|_| Some(true));
        let pinned = AgentId([0x01; 32]);
        cache.record(pinned, MachineId([0x01; 32]), 1);
        let mut dropped = Vec::new();
        for index in 0..6u8 {
            let agent = AgentId([0x50 + index; 32]);
            cache.record(agent, MachineId([0x80 + index; 32]), 10 + u64::from(index));
            dropped.push(agent);
        }
        assert!(cache.stranger_pin_cap_full());
        assert!(
            cache
                .machines_accepted_for(&pinned)
                .contains(&MachineId([0x01; 32])),
            "the pin stays while later revoked pairs are dropped"
        );
        assert!(
            !cache.stranger_pin_cap_refuses_unattested(dropped[0]),
            "an unpinned record past the stranger share is forgotten"
        );
        assert!(!cache.stranger_pin_cap_refuses_unattested(dropped[3]));
        assert!(cache.stranger_pin_cap_refuses_unattested(dropped[4]));
        assert!(cache.stranger_pin_cap_refuses_unattested(dropped[5]));
        assert!(cache.revoked_unpinned_len() <= 2);
    }

    /// Promoting an agent out of the stranger share releases that agent's
    /// pin. A clean pair that no longer fits is dropped, not left accepted
    /// outside every share.
    #[test]
    fn issue1659_leaving_the_stranger_share_releases_the_pin() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_stranger_pair_limit_for_test(2);
        cache.set_protected_pair_limit_for_test(0);
        let agent = AgentId([0x21; 32]);
        let machine = MachineId([0x11; 32]);
        let revoked_now = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = std::sync::Arc::clone(&revoked_now);
        cache.install_revoked_machine_probe(move |_| {
            Some(flag.load(std::sync::atomic::Ordering::SeqCst))
        });
        cache.record(agent, machine, 1);
        assert!(
            cache.stranger_pin_cap_full(),
            "one revoked pair fills a pin cap of one"
        );
        revoked_now.store(false, std::sync::atomic::Ordering::SeqCst);
        cache.set_standing(agent, AttributionStanding::Protected);
        assert!(
            cache.machines_accepted_for(&agent).is_empty(),
            "a clean pair that does not fit the protected share is dropped"
        );
        assert!(
            !cache.stranger_pin_cap_full(),
            "leaving the stranger share releases the pin"
        );
        assert_eq!(cache.attribution_protected_pairs_len, 0);
        assert_eq!(cache.attribution_stranger_pairs_len(), 0);
    }

    /// A clean probe answer removes the agent from the refused set while the
    /// pin cap stays full. Freeing the cap stops the refusal and leaves the
    /// dropped-pair record in place.
    #[test]
    fn issue1659_clean_answer_and_a_free_cap_leave_the_refused_set() {
        let mut clean_cache = AuthenticatedMachineBindingCache::default();
        clean_cache.set_stranger_pair_limit_for_test(2);
        let pinned_agent = AgentId([0x11; 32]);
        let pinned_machine = MachineId([0xA1; 32]);
        let dropped_agent = AgentId([0x22; 32]);
        let dropped_machine = MachineId([0xA2; 32]);
        let mode = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));
        let mode_probe = std::sync::Arc::clone(&mode);
        clean_cache.install_revoked_machine_probe(move |machine| {
            match mode_probe.load(std::sync::atomic::Ordering::SeqCst) {
                0 => Some(machine == pinned_machine || machine == dropped_machine),
                _ => Some(machine == pinned_machine),
            }
        });
        clean_cache.record(pinned_agent, pinned_machine, 1);
        clean_cache.record(dropped_agent, dropped_machine, 2);
        clean_cache.record(AgentId([0x33; 32]), MachineId([0x33; 32]), 3);
        assert!(clean_cache.stranger_pin_cap_refuses_unattested(dropped_agent));
        mode.store(1, std::sync::atomic::Ordering::SeqCst);
        clean_cache.refresh_unpinned_agent_for_test(dropped_agent);
        assert!(
            clean_cache.stranger_pin_cap_full(),
            "a clean answer does not have to free the pin cap"
        );
        assert!(
            !clean_cache.revoked_unpinned_contains(dropped_agent),
            "a clean answer removes the dropped-pair record"
        );
        assert!(
            !clean_cache.stranger_pin_cap_refuses_unattested(dropped_agent),
            "a clean answer leaves the refused set while the cap is full"
        );

        let mut open_cache = AuthenticatedMachineBindingCache::default();
        open_cache.set_stranger_pair_limit_for_test(2);
        let open_mode = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));
        let open_probe = std::sync::Arc::clone(&open_mode);
        open_cache.install_revoked_machine_probe(move |machine| {
            match open_probe.load(std::sync::atomic::Ordering::SeqCst) {
                0 => Some(machine == pinned_machine || machine == dropped_machine),
                _ => Some(false),
            }
        });
        open_cache.record(pinned_agent, pinned_machine, 1);
        open_cache.record(dropped_agent, dropped_machine, 2);
        open_cache.record(AgentId([0x33; 32]), MachineId([0x33; 32]), 3);
        assert!(open_cache.stranger_pin_cap_refuses_unattested(dropped_agent));
        open_mode.store(1, std::sync::atomic::Ordering::SeqCst);
        open_cache.record(AgentId([0x44; 32]), MachineId([0x44; 32]), 4);
        assert!(
            !open_cache.stranger_pin_cap_full(),
            "a clean pin is released and the cap opens"
        );
        assert!(
            open_cache.revoked_unpinned_contains(dropped_agent),
            "opening the cap does not delete the dropped-pair record"
        );
        assert!(
            !open_cache.stranger_pin_cap_refuses_unattested(dropped_agent),
            "an open pin cap does not refuse a remembered dropped pair"
        );
    }

    /// Demotion keeps the newest revoked pairs. Contact recency is the
    /// accept order, not HashSet order.
    #[test]
    fn issue1659_demotion_keeps_the_newest_revoked_pairs() {
        for pattern in 0..12u8 {
            let mut cache = AuthenticatedMachineBindingCache::default();
            cache.set_stranger_pair_limit_for_test(2);
            let oldest = MachineId(tagged_id(0xA0, pattern, 1));
            let middle = MachineId(tagged_id(0xA0, pattern, 2));
            let newest = MachineId(tagged_id(0xA0, pattern, 3));
            cache.install_revoked_machine_probe(move |machine| {
                Some(machine == oldest || machine == middle || machine == newest)
            });
            let peer = AgentId(tagged_id(0x50, pattern, 0));
            cache.set_relationship_peer(peer, true);
            cache.record(peer, oldest, 1);
            cache.record(peer, middle, 2);
            cache.record(peer, newest, 3);
            cache.set_relationship_peer(peer, false);
            let kept = cache.machines_accepted_for(&peer);
            assert!(
                kept.contains(&middle) && kept.contains(&newest),
                "pattern {pattern} must keep the newest revoked pairs on demotion"
            );
            assert!(
                !kept.contains(&oldest),
                "pattern {pattern} must drop the oldest revoked pair on demotion"
            );
            assert!(
                cache.attribution_stranger_pairs_len() <= 2,
                "demotion must not pass the stranger cap"
            );
        }
    }

    /// One revocation snapshot per eviction. A probe that answers unknown
    /// and then revoked must not evict the pair on the second answer.
    #[test]
    fn issue1659_eviction_uses_one_revocation_snapshot() {
        let mut cache = AuthenticatedMachineBindingCache::default();
        cache.set_stranger_pair_limit_for_test(2);
        let target = MachineId([0x11; 32]);
        let victim = AgentId([0x21; 32]);
        cache.record(victim, target, 1);
        cache.record(AgentId([0x22; 32]), MachineId([0x22; 32]), 2);
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_probe = std::sync::Arc::clone(&calls);
        cache.install_revoked_machine_probe(move |machine| {
            if machine != target {
                return Some(false);
            }
            let seen = calls_probe.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if seen == 0 {
                None
            } else {
                Some(true)
            }
        });
        cache.record(AgentId([0x23; 32]), MachineId([0x23; 32]), 3);
        assert!(
            cache.machines_accepted_for(&victim).contains(&target),
            "an unknown answer in the eviction snapshot must keep the pair"
        );
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "eviction probes each machine once"
        );
    }

    /// When the stranger pin cap is full, an unlinked stranger DM is still
    /// accepted. A stranger whose revoked pair was dropped is refused and
    /// counted, and that sender's unattested ACK leaves a registered waiter
    /// pending. An unattested ACK from an unlinked stranger completes its
    /// waiter. A Trusted contact who has a revoked pair that could not be
    /// pinned is still accepted.
    #[tokio::test]
    async fn issue1659_full_stranger_pin_cap_refuses_unattested_stranger() {
        let contact = test_keypair();
        let mut harness = make_inbox_harness(&contact, None, None).await;
        let unlinked = test_keypair();
        let open = payload_message(&harness, &unlinked, MachineId([0xE0; 32]), 0xE0);
        harness
            .pipeline
            .handle_incoming(open, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            0,
            "an open pin cap must not count a revocation refusal"
        );
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_trust_rejected,
            1,
            "an ownerless stranger DM is refused by the trust gate rather than pin-cap revocation"
        );

        let dropped = test_keypair();
        let pinned_machine = MachineId([0xA0; 32]);
        let dropped_machine = MachineId([0xB0; 32]);
        {
            let mut cache = harness
                .pipeline
                .authenticated_machine_bindings
                .write()
                .await;
            cache.set_stranger_pair_limit_for_test(2);
            let dropped_id = dropped.agent_id();
            cache.install_revoked_machine_probe(move |machine| {
                Some(machine == pinned_machine || machine == dropped_machine)
            });
            cache.record(AgentId([0x40; 32]), pinned_machine, 1);
            cache.record(dropped_id, dropped_machine, 2);
            cache.record(AgentId([0x41; 32]), MachineId([0x41; 32]), 3);
            assert!(
                cache.stranger_pin_cap_refuses_unattested(dropped_id),
                "the dropped revoked pair must be the refusal"
            );
            assert!(!cache.stranger_pin_cap_refuses_unattested(unlinked.agent_id()));
        }
        let again = payload_message(&harness, &unlinked, MachineId([0xE1; 32]), 0xE1);
        harness
            .pipeline
            .handle_incoming(again, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            0,
            "an unlinked stranger must not move incoming_dropped_revoked"
        );
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_trust_rejected,
            2,
            "the unlinked stranger reaches the trust gate even when the pin cap is full"
        );
        {
            let mut cache = harness
                .pipeline
                .authenticated_machine_bindings
                .write()
                .await;
            cache.record(dropped.agent_id(), MachineId([0xEE; 32]), 40);
            assert!(
                cache.stranger_pin_cap_refuses_unattested(dropped.agent_id()),
                "a clean retained machine must not clear the dropped revoked pair"
            );
        }
        let dropped_message = payload_message(&harness, &dropped, MachineId([0xEE; 32]), 0xE2);
        harness
            .pipeline
            .handle_incoming(
                dropped_message,
                false,
                crate::dm::DmAckIngress::Subscription,
            )
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            1,
            "a dropped revoked pair must count one unattested refusal"
        );
        assert_eq!(
            harness
                .pipeline
                .dm
                .incoming_dropped_attribution_overflow_for_test(),
            1,
            "the refusal also increments the internal overflow counter"
        );
        let mut dropped_waiter = harness.pipeline.inflight.register(
            [0xE3; 16],
            dropped.agent_id(),
            Some(MachineId([0xEE; 32])),
        );
        let dropped_ack = unattested_ack_message(&harness, &dropped, MachineId([0xEE; 32]), 0xE3);
        harness
            .pipeline
            .handle_incoming(dropped_ack, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert!(
            matches!(
                dropped_waiter.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ),
            "a full-cap ACK from the dropped pair must leave the waiter pending"
        );
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            2,
            "an unattested ACK from the dropped pair is counted the same way"
        );
        let mut unlinked_waiter = harness.pipeline.inflight.register(
            [0xE5; 16],
            unlinked.agent_id(),
            Some(MachineId([0xE5; 32])),
        );
        let unlinked_ack = unattested_ack_message(&harness, &unlinked, MachineId([0xE5; 32]), 0xE5);
        harness
            .pipeline
            .handle_incoming(unlinked_ack, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert!(
            unlinked_waiter.try_recv().is_ok(),
            "an unattested ACK from an unlinked stranger completes its waiter while the cap is full"
        );
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            2,
            "an unlinked stranger ACK must not move incoming_dropped_revoked"
        );
        let contact_revoked = MachineId([0xC0; 32]);
        let contact_claim = MachineId([0xC1; 32]);
        {
            let mut cache = harness
                .pipeline
                .authenticated_machine_bindings
                .write()
                .await;
            cache.install_revoked_machine_probe(move |machine| {
                Some(
                    machine == pinned_machine
                        || machine == dropped_machine
                        || machine == contact_revoked,
                )
            });
            cache.record(contact.agent_id(), contact_revoked, 50);
            cache.record(contact.agent_id(), contact_claim, 51);
            assert!(
                cache.stranger_pin_cap_full(),
                "the contact's revoked pair must not open the pin cap"
            );
            assert!(
                cache.revoked_unpinned_contains(contact.agent_id()),
                "the trusted contact has a revoked pair that could not be pinned"
            );
            assert_eq!(
                cache
                    .peek(&contact.agent_id())
                    .map(|binding| binding.machine_id),
                Some(contact_claim),
                "the contact DM claims the retained clean machine"
            );
        }
        let contact_message = payload_message(&harness, &contact, contact_claim, 0xE4);
        harness
            .pipeline
            .handle_incoming(
                contact_message,
                false,
                crate::dm::DmAckIngress::Subscription,
            )
            .await;
        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("a contact unattested DM is still accepted")
            .expect("delivery stream closed");
        assert_eq!(delivered.sender, contact.agent_id());
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_dropped_revoked,
            2,
            "a trusted contact with a revoked pair is not refused for the pin cap"
        );
    }

    /// A DM whose originating MACHINE is revoked (but whose agent-id is clean)
    /// MUST be dropped and counted — issue #184, bringing EP3 to machine-id
    /// parity with the raw-QUIC direct path (`direct::inbound_peer_revoked`)
    /// and EP1/EP2. The revocation is applied via the real `verify_and_insert`
    /// receive path with a valid machine self-revocation, so this fails if the
    /// machine-revocation half of the EP3 gate regresses.
    #[test]
    fn machine_revoked_sender_dm_is_dropped_and_counted() {
        let dm = DirectMessaging::new();

        // A foreign machine self-revokes its own machine-id (valid authority).
        let machine_kp = MachineKeypair::generate().expect("machine keygen");
        let revoked_machine = machine_kp.machine_id();
        let now = now_unix_ms() / 1000;
        let record = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Machine(revoked_machine),
            machine_kp.public_key(),
            machine_kp.secret_key(),
            now,
            Some("compromised hardware".to_string()),
        )
        .expect("sign machine self-revocation");
        let mut set = RevocationSet::new();
        set.verify_and_insert(record, None)
            .expect("machine self-revocation verifies and inserts");

        // A clean (non-revoked) agent on the revoked machine is still dropped —
        // the machine revocation is decisive, not the agent revocation.
        let clean_agent = test_keypair().agent_id();
        let before = dm.diagnostics_snapshot().stats.incoming_dropped_revoked;
        assert!(
            drop_if_sender_revoked(&dm, &set, &clean_agent, &revoked_machine),
            "a DM from a machine-revoked (agent-clean) sender must be dropped (#184)"
        );
        let after = dm.diagnostics_snapshot().stats.incoming_dropped_revoked;
        assert_eq!(
            after,
            before + 1,
            "dropping a machine-revoked DM must increment incoming_dropped_revoked"
        );
    }

    // ── Envelope size limits ──────────────────────────────────────────

    #[test]
    fn envelope_from_wire_bytes_rejects_oversized() {
        let oversized = vec![0u8; MAX_ENVELOPE_BYTES + 1];
        let result = DmEnvelope::from_wire_bytes(&oversized);
        assert!(result.is_err());
    }

    #[test]
    fn envelope_from_wire_bytes_rejects_garbage() {
        let garbage = vec![0xFF, 0xFE, 0xFD];
        let result = DmEnvelope::from_wire_bytes(&garbage);
        assert!(result.is_err());
    }

    #[test]
    fn envelope_from_wire_bytes_rejects_empty() {
        let result = DmEnvelope::from_wire_bytes(&[]);
        assert!(result.is_err());
    }

    // ── Wire round-trip ───────────────────────────────────────────────

    #[test]
    fn envelope_wire_roundtrip() {
        let sender_kp = test_keypair();
        let recipient_id: [u8; 32] = [4u8; 32];
        let mut envelope = make_unsigned_envelope(&sender_kp, &recipient_id);
        sign_envelope(&mut envelope, &sender_kp);

        let wire = envelope.to_wire_bytes().expect("to_wire_bytes");
        let decoded = DmEnvelope::from_wire_bytes(&wire).expect("from_wire_bytes");
        assert_eq!(decoded.sender_agent_id, envelope.sender_agent_id);
        assert_eq!(decoded.recipient_agent_id, envelope.recipient_agent_id);
        assert_eq!(decoded.request_id, envelope.request_id);
        assert_eq!(decoded.protocol_version, envelope.protocol_version);
    }

    // ── Dedupe key uniqueness ─────────────────────────────────────────

    #[test]
    fn dedupe_key_differs_for_different_request_ids() {
        let sender_kp = test_keypair();
        let recipient_id: [u8; 32] = [4u8; 32];
        let e1 = make_unsigned_envelope(&sender_kp, &recipient_id);
        let mut e2 = make_unsigned_envelope(&sender_kp, &recipient_id);
        e2.request_id = [99u8; 16];

        assert_ne!(e1.dedupe_key(), e2.dedupe_key());
    }

    #[test]
    fn dedupe_key_same_for_same_request_id() {
        let sender_kp = test_keypair();
        let recipient_id: [u8; 32] = [4u8; 32];
        let e1 = make_unsigned_envelope(&sender_kp, &recipient_id);
        let e2 = make_unsigned_envelope(&sender_kp, &recipient_id);

        assert_eq!(e1.dedupe_key(), e2.dedupe_key());
    }

    #[test]
    fn dedupe_key_differs_for_different_senders() {
        let sender1 = test_keypair();
        let sender2 = test_keypair();
        let recipient_id: [u8; 32] = [4u8; 32];
        let e1 = make_unsigned_envelope(&sender1, &recipient_id);
        let e2 = make_unsigned_envelope(&sender2, &recipient_id);

        assert_ne!(e1.dedupe_key(), e2.dedupe_key());
    }

    // ── Protocol version enforcement ──────────────────────────────────

    #[test]
    fn envelope_future_version_detected() {
        let sender_kp = test_keypair();
        let recipient_id: [u8; 32] = [4u8; 32];
        let mut envelope = make_unsigned_envelope(&sender_kp, &recipient_id);
        envelope.protocol_version = DM_PROTOCOL_VERSION + 10;

        assert!(envelope.protocol_version > DM_PROTOCOL_VERSION);
    }

    // ── Inbox topic name consistency ──────────────────────────────────

    #[test]
    fn inbox_topic_is_agent_specific_and_matches_raw_topic_id() {
        let id1: [u8; 32] = [1u8; 32];
        let id2: [u8; 32] = [2u8; 32];
        let agent1 = AgentId(id1);
        let agent2 = AgentId(id2);

        let topic1 = DmInboxService::inbox_topic_name(&agent1);
        let topic2 = DmInboxService::inbox_topic_name(&agent2);

        assert_ne!(topic1, topic2);
        assert!(topic1.starts_with(DM_INBOX_TOPIC_NAME_PREFIX));
        assert_eq!(
            topic1,
            format!(
                "{DM_INBOX_TOPIC_NAME_PREFIX}{}",
                hex::encode(dm_inbox_topic(&agent1).to_bytes())
            )
        );
    }

    // ── Typed payload route matching ──────────────────────────────────

    #[test]
    fn typed_payload_route_matches_prefix() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<DmTypedPayload>(1);
        let route = DmTypedPayloadRoute {
            durable_completion: false,
            prefix: b"x0x-exec-v1\0".to_vec(),
            sender: tx,
            validator: None,
        };
        let payload = b"x0x-exec-v1\0some-command".to_vec();
        assert!(payload.starts_with(&route.prefix));
    }

    #[test]
    fn typed_payload_route_no_match_for_different_prefix() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<DmTypedPayload>(1);
        let route = DmTypedPayloadRoute {
            durable_completion: false,
            prefix: b"x0x-exec-v1\0".to_vec(),
            sender: tx,
            validator: None,
        };
        let payload = b"x0x-other-stuff".to_vec();
        assert!(!payload.starts_with(&route.prefix));
    }

    #[tokio::test]
    async fn full_typed_route_leaves_v1_request_unclaimed_for_retry() {
        let sender = test_keypair();
        let machine = MachineId([0xD9; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let (tx, mut rx) = mpsc::channel::<DmTypedPayload>(1);
        harness.pipeline.typed_payload_routes = vec![DmTypedPayloadRoute {
            durable_completion: false,
            prefix: b"test-route\n".to_vec(),
            sender: tx.clone(),
            validator: None,
        }];
        tx.try_send(DmTypedPayload {
            sender: sender.agent_id(),
            machine_id: machine,
            payload: b"occupied".to_vec(),
            verified: true,
            trust_decision: Some(TrustDecision::Accept),
            received_at_unix_ms: now_unix_ms(),
            request_id: [0; 16],
            completion: None,
        })
        .expect("fill route");

        let payload = b"test-route\npredecessor".to_vec();
        let mut envelope = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x73,
            DM_PROTOCOL_V1,
            payload.clone(),
        );
        sign_envelope_with_agent(&mut envelope, &sender);
        let key = envelope.dedupe_key();
        let mut ack_subscription = watch_acks_to(&harness, &sender).await;
        harness
            .pipeline
            .handle_payload(
                envelope.clone(),
                match envelope.body.clone() {
                    DmBody::Payload(p) => p,
                    _ => panic!("payload"),
                },
                machine,
                PayloadOrigin::Retained,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;
        assert!(
            harness.pipeline.cache.lookup(&key).is_none(),
            "a full route must not be cached as Accepted or ACKed"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(200), ack_subscription.recv())
                .await
                .is_err(),
            "a full route must withhold its application ACK"
        );
        assert_eq!(rx.try_recv().expect("occupied slot").request_id, [0; 16]);
        harness
            .pipeline
            .handle_payload(
                envelope.clone(),
                match envelope.body {
                    DmBody::Payload(p) => p,
                    _ => panic!("payload"),
                },
                machine,
                PayloadOrigin::Retained,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;
        assert_eq!(rx.try_recv().expect("retry delivered").payload, payload);
        assert!(harness.pipeline.cache.lookup(&key).is_some());
        assert!(matches!(
            next_ack_outcome(&mut ack_subscription).await,
            DmAckOutcome::Accepted
        ));
    }

    #[tokio::test]
    async fn predecessor_relay_accepts_envelopes_up_to_512_kib() {
        assert_eq!(PREDECESSOR_RELAY_MAX_ENVELOPE_BYTES, 512 * 1024);
        let signer = test_keypair();
        let node = Arc::new(
            NetworkNode::new(test_network_config(), None, None)
                .await
                .expect("network node"),
        );
        let pubsub = PubSubManager::new(node, Arc::new(SigningContext::from_keypair(&signer)))
            .expect("signed pubsub");
        let frame = |message_len: usize| {
            let event = serde_json::json!({
                "event": "join_request_created",
                "group_id": "g",
                "request_id": "r",
                "requester_agent_id": hex::encode(signer.agent_id().as_bytes()),
                "message": "m".repeat(message_len),
                "ts": 1,
            });
            let pubsub = &pubsub;
            async move {
                let wire = pubsub
                    .publish_and_get_envelope(
                        "x0x.test.predecessor".to_string(),
                        Bytes::from(serde_json::to_vec(&event).expect("event JSON")),
                    )
                    .await
                    .expect("publish signed envelope")
                    .expect("v2 wire bytes");
                let mut payload = GROUP_PREDECESSOR_RELAY_DM_PREFIX.to_vec();
                payload.extend_from_slice(&wire);
                (wire.len(), payload)
            }
        };
        let (empty_len, _) = frame(0).await;
        let fill = PREDECESSOR_RELAY_MAX_ENVELOPE_BYTES - empty_len;

        let (at_cap_len, at_cap) = frame(fill).await;
        assert_eq!(at_cap_len, PREDECESSOR_RELAY_MAX_ENVELOPE_BYTES);
        assert!(is_valid_predecessor_relay_dm(&at_cap));
        assert!(crate::server::valid_predecessor_relay_typed_dm(&at_cap));

        let (_, over_cap) = frame(fill + 1).await;
        assert!(!is_valid_predecessor_relay_dm(&over_cap));
        assert!(!crate::server::valid_predecessor_relay_typed_dm(&over_cap));
    }

    #[tokio::test]
    async fn signed_predecessor_envelope_still_matches_typed_route() {
        let signer = test_keypair();
        let node = Arc::new(
            NetworkNode::new(test_network_config(), None, None)
                .await
                .expect("network node"),
        );
        let pubsub = PubSubManager::new(node, Arc::new(SigningContext::from_keypair(&signer)))
            .expect("signed pubsub");
        let event = serde_json::json!({
            "event": "join_request_created",
            "group_id": "g",
            "request_id": "r",
            "requester_agent_id": hex::encode(signer.agent_id().as_bytes()),
            "message": null,
            "ts": 1,
        });
        let wire = pubsub
            .publish_and_get_envelope(
                "x0x.test.predecessor".to_string(),
                Bytes::from(serde_json::to_vec(&event).expect("event JSON")),
            )
            .await
            .expect("publish signed envelope")
            .expect("v2 wire bytes");
        let mut payload = GROUP_PREDECESSOR_RELAY_DM_PREFIX.to_vec();
        payload.extend_from_slice(&wire);
        let (tx, mut rx) = mpsc::channel(1);
        let routes = vec![DmTypedPayloadRoute {
            prefix: GROUP_PREDECESSOR_RELAY_DM_PREFIX.to_vec(),
            sender: tx,
            durable_completion: false,
            validator: Some(crate::server::valid_predecessor_relay_typed_dm),
        }];
        assert_eq!(
            InboxPipeline::try_route_typed_payload(
                &routes,
                &DirectMessaging::new(),
                DmTypedPayload {
                    sender: signer.agent_id(),
                    machine_id: MachineId([0x74; 32]),
                    payload: payload.clone(),
                    verified: true,
                    trust_decision: Some(TrustDecision::Accept),
                    received_at_unix_ms: now_unix_ms(),
                    request_id: [0x74; 16],
                    completion: None,
                },
            ),
            TypedRouteOutcome::Recognized
        );
        assert_eq!(
            rx.try_recv().expect("signed predecessor routed").payload,
            payload
        );

        let wrong_event = pubsub
            .publish_and_get_envelope(
                "x0x.test.predecessor".to_string(),
                Bytes::from_static(br#"{"event":"member_added","group_id":"g","revision":1,"actor":"a","agent_id":"b","display_name":null}"#),
            )
            .await
            .expect("publish signed non-predecessor")
            .expect("v2 wire bytes");
        let mut ordinary = GROUP_PREDECESSOR_RELAY_DM_PREFIX.to_vec();
        ordinary.extend_from_slice(&wrong_event);
        assert_eq!(
            InboxPipeline::try_route_typed_payload(
                &routes,
                &DirectMessaging::new(),
                DmTypedPayload {
                    sender: signer.agent_id(),
                    machine_id: MachineId([0x74; 32]),
                    payload: ordinary,
                    verified: true,
                    trust_decision: Some(TrustDecision::Accept),
                    received_at_unix_ms: now_unix_ms(),
                    request_id: [0x75; 16],
                    completion: None,
                },
            ),
            TypedRouteOutcome::RejectedPrefix,
            "signed non-predecessor event must remain an ordinary DM"
        );
        assert!(rx.try_recv().is_err());
    }

    // ── DmInboxConfig ─────────────────────────────────────────────────

    #[test]
    fn dm_inbox_config_default_has_empty_routes() {
        let config = DmInboxConfig::default();
        assert!(!config.silent_reject, "silent_reject defaults to false");
        assert!(config.typed_payload_routes.is_empty());
    }

    #[test]
    fn dm_inbox_config_with_route_adds_entry() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<DmTypedPayload>(8);
        let config = DmInboxConfig::default().with_typed_payload_route(b"x0x-exec-v1\x00", tx);
        assert_eq!(config.typed_payload_routes.len(), 1);
        assert_eq!(config.typed_payload_routes[0].prefix, b"x0x-exec-v1\x00");
    }

    #[test]
    fn dm_inbox_config_with_multiple_routes() {
        let (tx1, _rx1) = tokio::sync::mpsc::channel::<DmTypedPayload>(8);
        let (tx2, _rx2) = tokio::sync::mpsc::channel::<DmTypedPayload>(8);
        let config = DmInboxConfig::default()
            .with_typed_payload_route(b"prefix-a\x00", tx1)
            .with_typed_payload_route(b"prefix-b\x00", tx2);
        assert_eq!(config.typed_payload_routes.len(), 2);
    }

    #[test]
    fn dm_inbox_config_debug_does_not_panic() {
        let config = DmInboxConfig::default();
        let debug = format!("{:?}", config);
        assert!(debug.contains("silent_reject"));
        assert!(debug.contains("typed_payload_routes"));
    }

    #[tokio::test]
    async fn production_optout_service_joins_inbox_but_not_legacy_bus() {
        let inbox = spawn_inbox_service_for_bus_control(true).await;
        assert!(
            inbox
                .pubsub
                .is_topic_subscribed(inbox.service.topic())
                .await
        );
        assert!(!inbox.pubsub.is_topic_subscribed(DM_BUS_TOPIC).await);
        assert!(inbox.pubsub.skip_legacy_dm_bus());
    }

    #[tokio::test]
    async fn production_default_service_keeps_legacy_bus_subscription() {
        let inbox = spawn_inbox_service_for_bus_control(false).await;
        assert!(
            inbox
                .pubsub
                .is_topic_subscribed(inbox.service.topic())
                .await
        );
        assert!(inbox.pubsub.is_topic_subscribed(DM_BUS_TOPIC).await);
        assert!(!inbox.pubsub.skip_legacy_dm_bus());
    }

    #[tokio::test]
    async fn production_optout_reverse_ack_prewarm_keeps_bus_unsubscribed() {
        let inbox = spawn_inbox_service_for_bus_control(true).await;
        let peer = AgentId([0xAB; 32]);
        warm_reverse_ack_topics(&inbox.pubsub, &inbox.self_agent_id, &peer).await;
        assert!(
            inbox
                .pubsub
                .is_topic_subscribed(&DmInboxService::inbox_topic_name(&peer))
                .await
        );
        assert!(!inbox.pubsub.is_topic_subscribed(DM_BUS_TOPIC).await);
    }

    #[tokio::test]
    async fn production_optout_durable_ack_keeps_targeted_and_direct_routes() {
        let sender = test_keypair();
        let machine = MachineId([0xDB; 32]);
        let (tx, mut direct_rx) = mpsc::unbounded_channel();
        let hedge = Arc::new(RecordingDirectHedge {
            tx,
            outcome: DirectAckHedgeOutcome::Sent,
        });
        let mut harness =
            make_inbox_harness_with_hedge_options(&sender, Some(machine), None, Some(hedge), true)
                .await;
        let _history = attach_history(&mut harness);
        let mut bus = harness
            .pipeline
            .pubsub
            .subscribe(DM_BUS_TOPIC.to_string())
            .await;
        let mut targeted = harness
            .pipeline
            .pubsub
            .subscribe_topic_id(
                DmInboxService::inbox_topic_name(&sender.agent_id()),
                dm_inbox_topic(&sender.agent_id()),
            )
            .await;

        harness
            .pipeline
            .publish_ack_for_protocol(
                sender.agent_id(),
                [0xDB; 16],
                DmAckOutcome::Accepted,
                DM_PROTOCOL_DURABLE_ACK,
                false,
            )
            .await
            .expect("optout durable ACK schedules");

        let targeted_message = tokio::time::timeout(Duration::from_secs(5), targeted.recv())
            .await
            .expect("targeted ACK route must receive the envelope")
            .expect("targeted subscription stays open");
        let targeted_envelope = DmEnvelope::from_wire_bytes(&targeted_message.payload)
            .expect("targeted payload decodes");
        assert_eq!(targeted_envelope.protocol_version, DM_PROTOCOL_DURABLE_ACK);
        let (_, direct_bytes) = tokio::time::timeout(Duration::from_secs(5), direct_rx.recv())
            .await
            .expect("Direct hedge must be called")
            .expect("Direct hedge channel stays open");
        let direct_envelope =
            DmEnvelope::from_wire_bytes(&direct_bytes).expect("Direct payload decodes");
        assert_eq!(direct_envelope.protocol_version, DM_PROTOCOL_DURABLE_ACK);
        assert!(
            tokio::time::timeout(Duration::from_millis(300), bus.recv())
                .await
                .is_err(),
            "optout durable ACK must not publish on the compatibility bus"
        );
    }

    // ── Unverified drop path instrumentation (issue #296) ─────────────

    /// The REAL drop site for unverified pubsub messages is dm_inbox.rs, NOT
    /// server/mod.rs. The typed-payload handler in server/mod.rs only fires
    /// after the inbox pipeline has already verified and dispatched the message
    /// — typed.verified is hardcoded to true there, so any !typed.verified
    /// check in server/mod.rs is unreachable dead code. This test is the
    /// revert-guard: if the counter call is removed from handle_incoming the
    /// test fails even though the dead server-layer check is still in place.
    #[tokio::test]
    async fn unverified_pubsub_message_increments_signature_failed_counter() {
        let sender = test_keypair();
        let harness = make_inbox_harness(&sender, None, None).await;
        let dm = Arc::clone(&harness.pipeline.dm);

        let msg = PubSubMessage {
            topic: "test-inbox-topic".to_string(),
            payload: bytes::Bytes::new(),
            sender: None,
            sender_public_key: None,
            verified: false,
            trust_level: None,
            raw_envelope: None,
        };

        let before = dm.diagnostics_snapshot().stats.incoming_signature_failed;
        harness
            .pipeline
            .handle_incoming(msg, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let after = dm.diagnostics_snapshot().stats.incoming_signature_failed;

        assert_eq!(
            after - before,
            1,
            "unverified PubSubMessage must increment incoming_signature_failed \
             at the real drop site in dm_inbox (issue #296)"
        );
    }

    // ── #927: an unattested gossip DM machine claim never rebinds ─────────

    /// A signed v2 envelope WITH a valid origin attestation from `machine`.
    fn attested_durable_payload_message(
        harness: &InboxHarness,
        sender: &AgentKeypair,
        machine: &MachineKeypair,
        request_byte: u8,
    ) -> PubSubMessage {
        let mut envelope = craft_unsigned_payload_envelope_versioned(
            harness,
            sender,
            machine.machine_id(),
            request_byte,
            DM_PROTOCOL_DURABLE_ACK,
            b"927 attested".to_vec(),
        );
        sign_envelope_with_agent(&mut envelope, sender);
        let mut attestation =
            DmOriginAttestation::for_envelope(&envelope, machine.public_key().as_bytes().to_vec());
        attestation.sign(machine).expect("machine attest");
        envelope.origin_attestation = Some(attestation);
        wrap_in_pubsub(harness, sender, &envelope)
    }

    /// #927: agent A (holding its own key, no attestation, no authenticated
    /// binding) claims machine M2. The v2 path is the one that registers the
    /// sender in DirectMessaging, which `connect_to_agent` copies into the
    /// discovery cache — so the claim must leave A's connected machine
    /// exactly as it was, whether A was bound to M1 or not bound at all.
    /// The message itself is still delivered, annotated unverified, so a
    /// legacy (pre-#213) sender is not black-holed.
    #[tokio::test]
    async fn unattested_claim_never_rebinds_but_is_delivered_unverified() {
        let m1 = MachineId([0x91; 32]);
        let m2 = MachineId([0x92; 32]);
        for bound_to_m1 in [true, false] {
            let sender = test_keypair();
            // No authenticated binding: only the sender claim is available.
            let mut harness = make_inbox_harness(&sender, None, None).await;
            let _service = attach_history(&mut harness);
            if bound_to_m1 {
                harness
                    .pipeline
                    .dm
                    .mark_connected(sender.agent_id(), m1)
                    .await;
            }
            let before = harness.pipeline.dm.get_machine_id(&sender.agent_id()).await;
            assert_eq!(before, bound_to_m1.then_some(m1));

            let message = durable_payload_message(&harness, &sender, m2, 0x27, b"927 claim");
            harness
                .pipeline
                .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
                .await;

            let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
                .await
                .expect("unattested DM must still be delivered")
                .expect("delivery stream closed");
            assert_eq!(delivered.sender, sender.agent_id());
            assert_eq!(delivered.payload, b"927 claim".to_vec());
            assert!(
                !delivered.verified,
                "an unattested machine claim must be annotated unverified"
            );
            assert_eq!(
                harness.pipeline.dm.get_machine_id(&sender.agent_id()).await,
                before,
                "an unattested claim must not move A's connected machine \
                 (bound_to_m1 = {bound_to_m1})"
            );
            assert_eq!(
                harness.pipeline.dm.lookup_agent(&m2).await,
                None,
                "the claimed machine must not be mapped to A"
            );
        }
    }

    /// #927 counterpart: an ATTESTED move from M1 to M2 still updates A's
    /// connected machine, and is delivered verified. Without this the gate
    /// could pass by never registering anyone.
    #[tokio::test]
    async fn attested_move_still_rebinds_and_is_delivered_verified() {
        let sender = test_keypair();
        let m1 = MachineId([0x93; 32]);
        let m2 = MachineKeypair::generate().expect("machine keygen");
        let mut harness = make_inbox_harness(&sender, None, None).await;
        let _service = attach_history(&mut harness);
        harness
            .pipeline
            .dm
            .mark_connected(sender.agent_id(), m1)
            .await;

        let message = attested_durable_payload_message(&harness, &sender, &m2, 0x28);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("attested DM delivery timeout")
            .expect("delivery stream closed");
        assert!(delivered.verified, "an attested origin is verified");
        assert_eq!(
            harness.pipeline.dm.get_machine_id(&sender.agent_id()).await,
            Some(m2.machine_id()),
            "an attested move must update A's connected machine"
        );
    }

    // ── ADR 0116 slice C: the ADR 0030 receipt rule under dm_recording ────

    use crate::history::DmRecording;

    fn attach_history_with(
        harness: &mut InboxHarness,
        dm_recording: DmRecording,
    ) -> crate::history::HistoryService {
        let config = crate::history::HistoryConfig {
            db_path: Some(harness._tempdir.path().join("history.db")),
            dm_recording,
            ..crate::history::HistoryConfig::daemon_default()
        };
        let service = crate::history::HistoryService::start(&config, harness._tempdir.path())
            .expect("history service");
        harness.pipeline.history = Some(service.handle());
        service
    }

    /// An inbox process restart: the in-memory replay cache is lost and
    /// history reopens over the same database, under `dm_recording`.
    async fn restart_inbox(
        harness: &mut InboxHarness,
        service: crate::history::HistoryService,
        dm_recording: DmRecording,
    ) -> crate::history::HistoryService {
        harness.pipeline.history = None;
        service.shutdown().await;
        harness.pipeline.cache = Arc::new(crate::dm::RecentDeliveryCache::with_defaults());
        attach_history_with(harness, dm_recording)
    }

    /// One signed v2 envelope, reused for every retry so the retry carries
    /// the same bytes, as a real sender's resend does.
    fn signed_durable_envelope(
        harness: &InboxHarness,
        sender: &AgentKeypair,
        machine: MachineId,
        request_byte: u8,
        payload: &[u8],
    ) -> DmEnvelope {
        let mut envelope = craft_unsigned_payload_envelope_versioned(
            harness,
            sender,
            machine,
            request_byte,
            DM_PROTOCOL_DURABLE_ACK,
            payload.to_vec(),
        );
        sign_envelope_with_agent(&mut envelope, sender);
        envelope
    }

    async fn deliver_durable(
        harness: &InboxHarness,
        envelope: DmEnvelope,
        payload: &[u8],
        machine: MachineId,
        sender: &AgentKeypair,
    ) -> DurableAckDecision {
        harness
            .pipeline
            .handle_payload_durable(
                envelope,
                payload.to_vec(),
                TrustDecision::Accept,
                machine,
                true,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await
    }

    async fn assert_no_ack(acks: &mut Subscription) {
        assert!(
            tokio::time::timeout(Duration::from_millis(300), acks.recv())
                .await
                .is_err(),
            "no ACK of any kind (durable, downgraded v1 or typed refusal) may be published"
        );
    }

    fn counter(harness: &InboxHarness, pick: fn(&crate::history::HistoryCounters) -> u64) -> u64 {
        pick(
            &harness
                .pipeline
                .history
                .as_ref()
                .expect("history handle")
                .counters(),
        )
    }

    fn receipts_withheld(c: &crate::history::HistoryCounters) -> u64 {
        c.policy_durable_receipt_withheld_total
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn dms_suppressed(c: &crate::history::HistoryCounters) -> u64 {
        c.policy_suppressed_dm_total
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// ADR 0116 §3 / ADR 0030 (Validation "Receipts"): with `dm_recording =
    /// "ephemeral"` a NEW generic durable DM gets no durable ACK, no
    /// downgraded v1 ACK and no typed refusal, and it is not dispatched.
    /// The local reason is counted and nothing is committed or cached.
    #[tokio::test]
    async fn adr0116_c_new_durable_dm_is_withheld_before_dispatch() {
        let sender = test_keypair();
        let machine = MachineId([0xE1; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history_with(&mut harness, DmRecording::Ephemeral);
        let mut acks = watch_acks_to(&harness, &sender).await;
        let envelope = signed_durable_envelope(&harness, &sender, machine, 0xE1, b"durable hello");

        let decision =
            deliver_durable(&harness, envelope, b"durable hello", machine, &sender).await;

        assert_eq!(
            decision,
            DurableAckDecision::Withheld("history_policy_ephemeral")
        );
        assert_no_delivery(&mut harness.receiver).await;
        assert_no_ack(&mut acks).await;
        let history = harness.pipeline.history.clone().expect("history handle");
        assert!(committed_rows(&history, &sender, 0xE1).is_empty());
        assert_eq!(counter(&harness, receipts_withheld), 1);
        assert!(
            harness
                .pipeline
                .cache
                .lookup(&crate::dm::DedupeKey::new(
                    *sender.agent_id().as_bytes(),
                    [0xE1; 16]
                ))
                .is_none(),
            "a withheld request leaves no completion behind"
        );
    }

    /// The same, through the full inbox entry point: no other branch of the
    /// pipeline delivers or acknowledges the suppressed DM.
    #[tokio::test]
    async fn adr0116_c_full_inbox_path_withholds_a_new_durable_dm() {
        let sender = test_keypair();
        let machine = MachineId([0xE2; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history_with(&mut harness, DmRecording::Ephemeral);
        let mut acks = watch_acks_to(&harness, &sender).await;
        let message = durable_payload_message(&harness, &sender, machine, 0xE2, b"durable hello");
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
        assert_no_ack(&mut acks).await;
        assert_eq!(counter(&harness, receipts_withheld), 1);
    }

    /// Validation "Receipts": retries and a restart do not turn a
    /// suppressed DM into a receipt or a dispatch.
    #[tokio::test]
    async fn adr0116_c_withheld_dm_stays_withheld_on_retry_and_restart() {
        let sender = test_keypair();
        let machine = MachineId([0xE3; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let service = attach_history_with(&mut harness, DmRecording::Ephemeral);
        let envelope = signed_durable_envelope(&harness, &sender, machine, 0xE3, b"durable hello");
        for attempt in 0..2 {
            let decision = deliver_durable(
                &harness,
                envelope.clone(),
                b"durable hello",
                machine,
                &sender,
            )
            .await;
            assert_eq!(
                decision,
                DurableAckDecision::Withheld("history_policy_ephemeral"),
                "attempt {attempt}"
            );
        }
        assert_eq!(counter(&harness, receipts_withheld), 2);
        let _service = restart_inbox(&mut harness, service, DmRecording::Ephemeral).await;
        let decision =
            deliver_durable(&harness, envelope, b"durable hello", machine, &sender).await;
        assert_eq!(
            decision,
            DurableAckDecision::Withheld("history_policy_ephemeral"),
            "after restart"
        );
        assert_no_delivery(&mut harness.receiver).await;
        let history = harness.pipeline.history.clone().expect("history handle");
        assert!(committed_rows(&history, &sender, 0xE3).is_empty());
    }

    /// Ruling Q4, amended by owner decision 2026-12-17 (#2733): a DM
    /// committed before the policy was set already has its required commit,
    /// so it is not "suppressed". After a restart under `ephemeral`, its
    /// retry takes the `Exact` short-circuit: re-ACKed `Accepted` v2 from
    /// the existing row without re-emitting live, writing a new row, or
    /// attempting a new commit.
    #[tokio::test]
    async fn adr0116_c_pre_policy_committed_duplicate_acks_without_live_reemit() {
        let sender = test_keypair();
        let machine = MachineId([0xE4; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let service = attach_history_with(&mut harness, DmRecording::Inherit);
        let envelope = signed_durable_envelope(&harness, &sender, machine, 0xE4, b"durable hello");
        let acked = DurableAckDecision::Acked {
            protocol_version: DM_PROTOCOL_DURABLE_ACK,
            accepted: true,
        };
        assert_eq!(
            deliver_durable(
                &harness,
                envelope.clone(),
                b"durable hello",
                machine,
                &sender
            )
            .await,
            acked,
            "committed before the policy"
        );
        tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("first dispatch")
            .expect("delivery stream");

        let _service = restart_inbox(&mut harness, service, DmRecording::Ephemeral).await;
        let mut acks = watch_acks_to(&harness, &sender).await;
        assert_eq!(
            deliver_durable(&harness, envelope, b"durable hello", machine, &sender).await,
            acked,
            "the pre-policy commit still backs a v2 receipt"
        );
        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        let history = harness.pipeline.history.clone().expect("history handle");
        assert_eq!(
            committed_rows(&history, &sender, 0xE4).len(),
            1,
            "no new row"
        );
        assert_eq!(counter(&harness, receipts_withheld), 0);
        assert_eq!(
            counter(&harness, dms_suppressed),
            0,
            "no commit was attempted"
        );
    }

    /// Issue #2733 (owner decision 2026-12-17): after committing a durable DM
    /// and replacing the in-memory `RecentDeliveryCache` with a cold one,
    /// redelivering the identical envelope must ACK `Accepted`, emit no live
    /// delivery, keep exactly one history row, and repopulate the cache.
    #[tokio::test]
    async fn durable_exact_replay_after_cold_cache_acks_without_live_reemit() {
        let sender = test_keypair();
        let machine = MachineId([0xE7; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history_with(&mut harness, DmRecording::Inherit);
        let envelope = signed_durable_envelope(&harness, &sender, machine, 0xE7, b"durable hello");
        let acked = DurableAckDecision::Acked {
            protocol_version: DM_PROTOCOL_DURABLE_ACK,
            accepted: true,
        };
        assert_eq!(
            deliver_durable(
                &harness,
                envelope.clone(),
                b"durable hello",
                machine,
                &sender
            )
            .await,
            acked
        );
        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("initial dispatch")
            .expect("delivery stream");
        let history = harness.pipeline.history.clone().expect("history handle");
        let rows = committed_rows(&history, &sender, 0xE7);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            delivered.request_id(),
            Some(hex::encode([0xE7; 16]).as_str())
        );
        assert_eq!(
            delivered.msg_id(),
            Some(hex::encode(rows[0].record.msg_id).as_str())
        );

        harness.pipeline.cache = Arc::new(crate::dm::RecentDeliveryCache::with_defaults());
        let mut acks = watch_acks_to(&harness, &sender).await;
        assert_eq!(
            deliver_durable(&harness, envelope, b"durable hello", machine, &sender).await,
            acked
        );
        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        assert_eq!(committed_rows(&history, &sender, 0xE7).len(), 1);
        assert!(harness
            .pipeline
            .cache
            .lookup(&crate::dm::DedupeKey::new(
                *sender.agent_id().as_bytes(),
                [0xE7; 16]
            ))
            .is_some());
    }

    /// Issue #2733 side-bug check: a sender retry using a fresh signed
    /// envelope (distinct wire bytes / `msg_id`, same `request_id` and
    /// payload) against a cold cache hits `DurableLogicalRequestLookup::Exact`
    /// and short-circuits before `history.record_committed`, so no second
    /// history row is inserted.
    #[tokio::test]
    async fn durable_fresh_envelope_retry_after_cold_cache_keeps_single_history_row() {
        let sender = test_keypair();
        let machine = MachineId([0xE8; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history_with(&mut harness, DmRecording::Inherit);
        let envelope1 = signed_durable_envelope(&harness, &sender, machine, 0xE8, b"durable retry");
        let wire1 = envelope1.to_wire_bytes().expect("wire1");
        let acked = DurableAckDecision::Acked {
            protocol_version: DM_PROTOCOL_DURABLE_ACK,
            accepted: true,
        };
        assert_eq!(
            deliver_durable(&harness, envelope1, b"durable retry", machine, &sender).await,
            acked
        );
        tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("initial dispatch")
            .expect("delivery stream");

        harness.pipeline.cache = Arc::new(crate::dm::RecentDeliveryCache::with_defaults());
        let envelope2 = signed_durable_envelope(&harness, &sender, machine, 0xE8, b"durable retry");
        let wire2 = envelope2.to_wire_bytes().expect("wire2");
        assert_ne!(
            blake3::hash(&wire1),
            blake3::hash(&wire2),
            "fresh envelope must produce distinct signed-artifact msg_id"
        );

        let mut acks = watch_acks_to(&harness, &sender).await;
        assert_eq!(
            deliver_durable(&harness, envelope2, b"durable retry", machine, &sender).await,
            acked
        );
        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        let history = harness.pipeline.history.clone().expect("history handle");
        assert_eq!(committed_rows(&history, &sender, 0xE8).len(), 1);
    }

    // ── #2742: receiver crash boundaries on the durable (v2) path ─────────

    fn drain_live(
        receiver: &mut crate::direct::DirectMessageReceiver,
    ) -> Vec<crate::direct::DirectMessage> {
        let mut frames = Vec::new();
        while let Some(frame) = receiver.try_recv() {
            frames.push(frame);
        }
        frames
    }

    /// Live dispatches counted per `(request_id, msg_id)`; a count above one
    /// is a duplicate dispatch of one logical request.
    fn classify_dispatches(
        label: &str,
        frames: &[crate::direct::DirectMessage],
    ) -> std::collections::BTreeMap<(String, String), usize> {
        let mut counts = std::collections::BTreeMap::new();
        for frame in frames {
            let key = (
                frame.request_id().unwrap_or("-").to_string(),
                frame.msg_id().unwrap_or("-").to_string(),
            );
            *counts.entry(key).or_insert(0_usize) += 1;
        }
        for ((request_id, msg_id), count) in &counts {
            let class = if *count == 1 { "single" } else { "DUPLICATE" };
            println!(
                "issue2742 classify [{label}] request_id={request_id} msg_id={msg_id} dispatches={count} class={class}"
            );
        }
        if counts.is_empty() {
            println!("issue2742 classify [{label}] no live dispatch");
        }
        counts
    }

    fn accepted_v2() -> DurableAckDecision {
        DurableAckDecision::Acked {
            protocol_version: DM_PROTOCOL_DURABLE_ACK,
            accepted: true,
        }
    }

    /// The receiver stops between dispatch and commit and the commit is lost:
    /// the retry after the restart finds no row. Across both attempts the
    /// request must reach subscribers exactly once, and never before its row.
    #[tokio::test]
    async fn issue2742_durable_stop_with_lost_commit_dispatches_exactly_once_across_restart() {
        let sender = test_keypair();
        let machine = MachineId([0xF1; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let service = attach_history_with(&mut harness, DmRecording::Inherit);
        let envelope = signed_durable_envelope(&harness, &sender, machine, 0xF1, b"crash window");
        let mut acks = watch_acks_to(&harness, &sender).await;

        // The writer is gone, as it is for a process killed before the row
        // reaches SQLite: this attempt can never commit.
        service.shutdown().await;
        assert_eq!(
            deliver_durable(
                &harness,
                envelope.clone(),
                b"crash window",
                machine,
                &sender
            )
            .await,
            DurableAckDecision::Withheld("commit_failed")
        );
        let before_restart = drain_live(&mut harness.receiver);
        assert_no_ack(&mut acks).await;

        harness.pipeline.history = None;
        harness.pipeline.cache = Arc::new(crate::dm::RecentDeliveryCache::with_defaults());
        let _service = attach_history_with(&mut harness, DmRecording::Inherit);
        let history = harness.pipeline.history.clone().expect("history handle");
        assert!(committed_rows(&history, &sender, 0xF1).is_empty());

        assert_eq!(
            deliver_durable(&harness, envelope, b"crash window", machine, &sender).await,
            accepted_v2(),
            "the retry commits and is acknowledged"
        );
        let after_restart = drain_live(&mut harness.receiver);
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        let rows = committed_rows(&history, &sender, 0xF1);
        assert_eq!(rows.len(), 1);

        let mut all = before_restart.clone();
        all.extend(after_restart);
        let counts = classify_dispatches("v2 lost commit", &all);
        let key = (hex::encode([0xF1; 16]), hex::encode(rows[0].record.msg_id));
        assert_eq!(
            counts.get(&key).copied(),
            Some(1),
            "one logical request must be dispatched exactly once across the restart: {counts:?}"
        );
        assert_eq!(counts.len(), 1, "no other dispatch: {counts:?}");
        assert!(
            before_restart.is_empty(),
            "nothing may be dispatched for a request whose commit failed"
        );
    }

    /// Drive one durable delivery until its history row is committed and stop
    /// there, before the delivery is polled again: the receiver "dies" between
    /// the commit and whatever follows it. Returns the envelope when the stop
    /// was reached, or `None` when the delivery finished first.
    async fn stop_durable_delivery_once_committed(
        harness: &InboxHarness,
        live: &mut crate::direct::DirectMessageReceiver,
        sender: &AgentKeypair,
        machine: MachineId,
        request_byte: u8,
    ) -> Option<DmEnvelope> {
        let history = harness.pipeline.history.clone().expect("history handle");
        let envelope =
            signed_durable_envelope(harness, sender, machine, request_byte, b"mid commit");
        let mut in_flight = Box::pin(deliver_durable(
            harness,
            envelope.clone(),
            b"mid commit",
            machine,
            sender,
        ));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while committed_rows(&history, sender, request_byte).is_empty() {
            let uncommitted = drain_live(live);
            classify_dispatches("v2 stop at commit, row not yet committed", &uncommitted);
            assert!(
                uncommitted.is_empty(),
                "a request must not be dispatched before its history row is committed"
            );
            assert!(
                tokio::time::Instant::now() < deadline,
                "the durable commit never landed"
            );
            if futures::poll!(in_flight.as_mut()).is_ready() {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let at_stop = drain_live(live);
        classify_dispatches("v2 stop at commit, at the stop", &at_stop);
        assert!(
            at_stop.is_empty(),
            "a request must not be dispatched before the durable path resumes from its commit"
        );
        drop(in_flight);
        Some(envelope)
    }

    /// The receiver stops after the commit landed and before the durable
    /// path resumed from it. Nothing was dispatched by then. The retry after
    /// the restart is acknowledged from the row with no live frame, and the
    /// message is readable from history.
    #[tokio::test]
    async fn issue2742_durable_stop_between_commit_and_dispatch_keeps_row_and_emits_nothing() {
        let sender = test_keypair();
        let machine = MachineId([0xF2; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let service = attach_history_with(&mut harness, DmRecording::Inherit);
        let mut live = harness.pipeline.dm.subscribe();

        // The writer thread can, rarely, commit before the delivery first
        // waits on it; that delivery completes normally and the next one is
        // probed instead.
        let mut stopped = None;
        for request_byte in [0xF2_u8, 0xE2, 0xD2] {
            let reached = stop_durable_delivery_once_committed(
                &harness,
                &mut live,
                &sender,
                machine,
                request_byte,
            )
            .await;
            if let Some(envelope) = reached {
                stopped = Some((request_byte, envelope));
                break;
            }
            drain_live(&mut live);
        }
        let (request_byte, envelope) =
            stopped.expect("no durable delivery was observed waiting on its commit");

        let _service = restart_inbox(&mut harness, service, DmRecording::Inherit).await;
        let history = harness.pipeline.history.clone().expect("history handle");
        let rows = committed_rows(&history, &sender, request_byte);
        assert_eq!(rows.len(), 1, "the commit survived the stop");
        assert_eq!(rows[0].record.payload, b"mid commit");

        let mut acks = watch_acks_to(&harness, &sender).await;
        assert_eq!(
            deliver_durable(&harness, envelope, b"mid commit", machine, &sender).await,
            accepted_v2()
        );
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        let after_restart = drain_live(&mut live);
        classify_dispatches("v2 stop at commit, retry after restart", &after_restart);
        assert!(
            after_restart.is_empty(),
            "a committed request is not re-emitted live (#2733)"
        );
        assert_eq!(committed_rows(&history, &sender, request_byte).len(), 1);
    }

    /// A row holding these envelope bytes without the logical-request
    /// columns is invisible to the logical-request lookup. The commit
    /// reports it as a duplicate, and the request is acknowledged from that
    /// row without a second live frame.
    #[tokio::test]
    async fn issue2742_durable_commit_duplicate_is_acked_without_dispatch() {
        let sender = test_keypair();
        let machine = MachineId([0xF3; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history_with(&mut harness, DmRecording::Inherit);
        let history = harness.pipeline.history.clone().expect("history handle");
        let envelope = signed_durable_envelope(&harness, &sender, machine, 0xF3, b"legacy row");
        let mut legacy = inbound_dm_history_record(
            &envelope,
            b"legacy row",
            machine,
            sender.public_key().as_bytes(),
            false,
        )
        .expect("record")
        .expect("durable class");
        legacy.ingress_sender_agent = None;
        legacy.logical_request_id = None;
        assert_eq!(
            history.record_committed(legacy).await.expect("legacy row"),
            crate::history::InsertOutcome::Inserted
        );
        assert!(committed_rows(&history, &sender, 0xF3).is_empty());

        let mut acks = watch_acks_to(&harness, &sender).await;
        assert_eq!(
            deliver_durable(&harness, envelope, b"legacy row", machine, &sender).await,
            accepted_v2()
        );
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        let frames = drain_live(&mut harness.receiver);
        classify_dispatches("v2 duplicate msg_id", &frames);
        assert!(
            frames.is_empty(),
            "an already-committed envelope must not be dispatched again"
        );
    }

    /// Evidence-busy withholds before the commit: no row, no live frame, no
    /// ACK and no replay-cache entry. The retry is delivered exactly once.
    #[tokio::test]
    async fn issue2742_durable_evidence_busy_leaves_no_state_and_retry_dispatches_once() {
        let sender = test_keypair();
        let machine = MachineId([0xF4; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history_with(&mut harness, DmRecording::Inherit);
        let history = harness.pipeline.history.clone().expect("history handle");
        let envelope = signed_durable_envelope(&harness, &sender, machine, 0xF4, b"busy then ok");
        let mut acks = watch_acks_to(&harness, &sender).await;

        let busy = harness
            .pipeline
            .handle_payload_durable_with_busy(
                envelope.clone(),
                b"busy then ok".to_vec(),
                DmAdmission::busy(TrustDecision::Unknown),
                machine,
                true,
                sender.public_key().as_bytes().to_vec(),
                false,
            )
            .await;
        assert_eq!(busy, DurableAckDecision::Withheld("evidence_busy"));
        assert!(drain_live(&mut harness.receiver).is_empty());
        assert!(committed_rows(&history, &sender, 0xF4).is_empty());
        assert!(harness
            .pipeline
            .cache
            .lookup(&envelope.dedupe_key())
            .is_none());
        assert_no_ack(&mut acks).await;

        assert_eq!(
            deliver_durable(&harness, envelope, b"busy then ok", machine, &sender).await,
            accepted_v2()
        );
        let frames = drain_live(&mut harness.receiver);
        let counts = classify_dispatches("v2 evidence busy then retry", &frames);
        assert_eq!(counts.values().copied().collect::<Vec<_>>(), [1]);
        assert_eq!(committed_rows(&history, &sender, 0xF4).len(), 1);
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
    }

    /// A durable typed route that cannot take the payload withholds and
    /// leaves no replay-cache entry, so the retry reaches the handler, and
    /// the handler sees the request exactly once.
    #[tokio::test]
    async fn issue2742_durable_typed_route_unavailable_withholds_and_retry_reaches_handler_once() {
        let sender = test_keypair();
        let machine = MachineId([0xF5; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history_with(&mut harness, DmRecording::Inherit);
        let mut payload = b"X0X-KV-DELTA-V1\n".to_vec();
        payload.extend_from_slice(b"{\"k\":2742}");
        let envelope = signed_durable_envelope(&harness, &sender, machine, 0xF5, &payload);

        let (closed_tx, closed_rx) = mpsc::channel::<DmTypedPayload>(1);
        drop(closed_rx);
        harness.pipeline.typed_payload_routes = vec![DmTypedPayloadRoute {
            durable_completion: true,
            prefix: b"X0X-KV-DELTA-V1\n".to_vec(),
            sender: closed_tx,
            validator: None,
        }];
        assert_eq!(
            deliver_durable(&harness, envelope.clone(), &payload, machine, &sender).await,
            DurableAckDecision::Withheld("typed_route_unavailable")
        );
        assert!(harness
            .pipeline
            .cache
            .lookup(&envelope.dedupe_key())
            .is_none());

        let (tx, mut rx) = mpsc::channel::<DmTypedPayload>(8);
        harness.pipeline.typed_payload_routes = vec![DmTypedPayloadRoute {
            durable_completion: true,
            prefix: b"X0X-KV-DELTA-V1\n".to_vec(),
            sender: tx,
            validator: None,
        }];
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handler_seen = Arc::clone(&seen);
        let handler = tokio::spawn(async move {
            while let Some(typed) = rx.recv().await {
                handler_seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let Some(done) = typed.completion {
                    let _ = done.send(Ok(DmTypedPayloadCompletion::Inserted));
                }
            }
        });
        assert_eq!(
            deliver_durable(&harness, envelope.clone(), &payload, machine, &sender).await,
            accepted_v2()
        );
        assert_eq!(
            deliver_durable(&harness, envelope, &payload, machine, &sender).await,
            accepted_v2(),
            "a further retry is answered from the replay cache"
        );
        handler.abort();
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(drain_live(&mut harness.receiver).is_empty());
    }

    // ── #2742: the v1 receive path consults durable history ───────────────

    fn v1_payload_message(
        harness: &InboxHarness,
        sender: &AgentKeypair,
        machine: MachineId,
        request_byte: u8,
        payload: &[u8],
    ) -> PubSubMessage {
        let mut envelope = craft_unsigned_payload_envelope_versioned(
            harness,
            sender,
            machine,
            request_byte,
            DM_PROTOCOL_V1,
            payload.to_vec(),
        );
        sign_envelope_with_agent(&mut envelope, sender);
        wrap_in_pubsub(harness, sender, &envelope)
    }

    async fn deliver_v1(harness: &InboxHarness, message: PubSubMessage) {
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;
    }

    /// A v1 retry after a receiver restart: the replay cache is cold and the
    /// history row from the first delivery is the only record of it. The
    /// retry, with the same bytes or re-signed, is acknowledged `Accepted`
    /// and reaches no subscriber.
    #[tokio::test]
    async fn issue2742_v1_retry_after_restart_is_acked_without_redispatch() {
        let sender = test_keypair();
        let machine = MachineId([0xF6; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let service = attach_history_with(&mut harness, DmRecording::Inherit);
        let first = v1_payload_message(&harness, &sender, machine, 0xF6, b"v1 once");
        deliver_v1(&harness, first.clone()).await;
        let mut all = drain_live(&mut harness.receiver);
        assert_eq!(all.len(), 1, "first delivery reaches the subscriber");

        let _service = restart_inbox(&mut harness, service, DmRecording::Inherit).await;
        let history = harness.pipeline.history.clone().expect("history handle");
        assert_eq!(committed_rows(&history, &sender, 0xF6).len(), 1);

        let mut acks = watch_acks_to(&harness, &sender).await;
        deliver_v1(&harness, first).await;
        all.extend(drain_live(&mut harness.receiver));
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);

        // A re-signed retry carries new wire bytes under the same request id.
        harness.pipeline.cache = Arc::new(crate::dm::RecentDeliveryCache::with_defaults());
        let resigned = v1_payload_message(&harness, &sender, machine, 0xF6, b"v1 once");
        deliver_v1(&harness, resigned).await;
        all.extend(drain_live(&mut harness.receiver));
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);

        let counts = classify_dispatches("v1 restart replay", &all);
        assert_eq!(
            counts.values().copied().collect::<Vec<_>>(),
            [1],
            "a v1 request already in history must not be dispatched again: {counts:?}"
        );
        assert_eq!(
            committed_rows(&history, &sender, 0xF6).len(),
            1,
            "no second history row"
        );
        assert!(harness
            .pipeline
            .cache
            .lookup(&crate::dm::DedupeKey::new(
                *sender.agent_id().as_bytes(),
                [0xF6; 16]
            ))
            .is_some_and(|cached| cached.protocol_version == DM_PROTOCOL_V1));
    }

    /// Replay-cache expiry or eviction without a restart is the same gap:
    /// once the row is written, a retry that misses the cache is answered
    /// from history.
    #[tokio::test]
    async fn issue2742_v1_retry_after_replay_cache_eviction_is_acked_without_redispatch() {
        let sender = test_keypair();
        let machine = MachineId([0xF7; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history_with(&mut harness, DmRecording::Inherit);
        let history = harness.pipeline.history.clone().expect("history handle");
        let message = v1_payload_message(&harness, &sender, machine, 0xF7, b"v1 evicted");
        deliver_v1(&harness, message.clone()).await;
        let mut all = drain_live(&mut harness.receiver);
        assert_eq!(all.len(), 1);

        // The v1 row is written by the background writer; wait for it.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while committed_rows(&history, &sender, 0xF7).is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "v1 history row was not written"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        harness.pipeline.cache = Arc::new(crate::dm::RecentDeliveryCache::with_defaults());
        let mut acks = watch_acks_to(&harness, &sender).await;
        deliver_v1(&harness, message).await;
        all.extend(drain_live(&mut harness.receiver));
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        let counts = classify_dispatches("v1 cache eviction replay", &all);
        assert_eq!(
            counts.values().copied().collect::<Vec<_>>(),
            [1],
            "{counts:?}"
        );
        assert_eq!(committed_rows(&history, &sender, 0xF7).len(), 1);
    }

    /// A request committed under the durable protocol and retried as v1
    /// after a restart is the same logical request.
    #[tokio::test]
    async fn issue2742_v1_retry_of_a_durably_committed_request_is_not_redispatched() {
        let sender = test_keypair();
        let machine = MachineId([0xF8; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let service = attach_history_with(&mut harness, DmRecording::Inherit);
        let durable = signed_durable_envelope(&harness, &sender, machine, 0xF8, b"v2 then v1");
        assert_eq!(
            deliver_durable(&harness, durable, b"v2 then v1", machine, &sender).await,
            accepted_v2()
        );
        let mut all = drain_live(&mut harness.receiver);
        assert_eq!(all.len(), 1);

        let _service = restart_inbox(&mut harness, service, DmRecording::Inherit).await;
        let mut acks = watch_acks_to(&harness, &sender).await;
        let retry = v1_payload_message(&harness, &sender, machine, 0xF8, b"v2 then v1");
        deliver_v1(&harness, retry).await;
        all.extend(drain_live(&mut harness.receiver));
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        let counts = classify_dispatches("v1 retry of v2 commit", &all);
        assert_eq!(
            counts.values().copied().collect::<Vec<_>>(),
            [1],
            "{counts:?}"
        );
        let history = harness.pipeline.history.clone().expect("history handle");
        assert_eq!(committed_rows(&history, &sender, 0xF8).len(), 1);
    }

    /// A row under the same request id that binds other bytes is not this
    /// message. v1 has no conflict refusal, so it is delivered, as before.
    #[tokio::test]
    async fn issue2742_v1_same_request_id_with_other_bytes_is_still_delivered() {
        let sender = test_keypair();
        let machine = MachineId([0xF9; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let service = attach_history_with(&mut harness, DmRecording::Inherit);
        deliver_v1(
            &harness,
            v1_payload_message(&harness, &sender, machine, 0xF9, b"first bytes"),
        )
        .await;
        assert_eq!(drain_live(&mut harness.receiver).len(), 1);

        let _service = restart_inbox(&mut harness, service, DmRecording::Inherit).await;
        deliver_v1(
            &harness,
            v1_payload_message(&harness, &sender, machine, 0xF9, b"other bytes"),
        )
        .await;
        let frames = drain_live(&mut harness.receiver);
        classify_dispatches("v1 other bytes", &frames);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, b"other bytes");
    }

    /// The boundary that remains: with no history row (here, the local
    /// policy records no ordinary DMs) v1 has only the memory-only replay
    /// cache, so a retry after a restart is dispatched again.
    #[tokio::test]
    async fn issue2742_v1_without_a_history_row_is_redispatched_after_restart() {
        let sender = test_keypair();
        let machine = MachineId([0xFA; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let service = attach_history_with(&mut harness, DmRecording::Ephemeral);
        let message = v1_payload_message(&harness, &sender, machine, 0xFA, b"no row");
        deliver_v1(&harness, message.clone()).await;
        let mut all = drain_live(&mut harness.receiver);

        let _service = restart_inbox(&mut harness, service, DmRecording::Ephemeral).await;
        deliver_v1(&harness, message).await;
        all.extend(drain_live(&mut harness.receiver));
        let counts = classify_dispatches("v1 no history row (documented boundary)", &all);
        assert_eq!(
            counts.values().copied().collect::<Vec<_>>(),
            [2],
            "{counts:?}"
        );
    }

    /// Validation "Receipts": a typed durable route keeps its own receipt
    /// contract under the policy. Its durable effect lives in its own store.
    #[tokio::test]
    async fn adr0116_c_typed_durable_route_keeps_its_own_receipt() {
        let sender = test_keypair();
        let machine = MachineId([0xE5; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history_with(&mut harness, DmRecording::Ephemeral);
        let (tx, mut rx) = mpsc::channel::<DmTypedPayload>(8);
        harness.pipeline.typed_payload_routes = vec![DmTypedPayloadRoute {
            durable_completion: true,
            prefix: b"X0X-KV-DELTA-V1\n".to_vec(),
            sender: tx,
            validator: None,
        }];
        let handler = tokio::spawn(async move {
            if let Some(typed) = rx.recv().await {
                if let Some(done) = typed.completion {
                    let _ = done.send(Ok(DmTypedPayloadCompletion::Inserted));
                }
            }
        });
        let mut payload = b"X0X-KV-DELTA-V1\n".to_vec();
        payload.extend_from_slice(b"{\"k\":1}");
        let envelope = signed_durable_envelope(&harness, &sender, machine, 0xE5, &payload);
        let decision = deliver_durable(&harness, envelope, &payload, machine, &sender).await;
        handler.abort();
        assert_eq!(
            decision,
            DurableAckDecision::Acked {
                protocol_version: DM_PROTOCOL_DURABLE_ACK,
                accepted: true,
            }
        );
        assert_eq!(counter(&harness, receipts_withheld), 0);
    }

    /// Validation "Ephemeral paths": a non-durable (v1) DM is still
    /// delivered live and completes under v1, but nothing reaches history:
    /// no row, no FTS document and no projection after a restart.
    #[tokio::test]
    async fn adr0116_c_v1_dm_is_delivered_live_without_a_history_row() {
        let sender = test_keypair();
        let machine = MachineId([0xE6; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let service = attach_history_with(&mut harness, DmRecording::Ephemeral);
        let message = payload_message(&harness, &sender, machine, 0xE6);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("v1 delivery timeout")
            .expect("v1 delivery stream closed");
        assert_eq!(delivered.sender, sender.agent_id());
        assert_eq!(
            delivered.request_id(),
            Some(hex::encode([0xE6; 16]).as_str())
        );
        assert_eq!(delivered.msg_id(), None);
        assert!(harness
            .pipeline
            .cache
            .lookup(&crate::dm::DedupeKey::new(
                *sender.agent_id().as_bytes(),
                [0xE6; 16]
            ))
            .is_some_and(|cached| cached.protocol_version == DM_PROTOCOL_V1));
        let suppressed = counter(&harness, dms_suppressed);
        let _service = restart_inbox(&mut harness, service, DmRecording::Ephemeral).await;
        let history = harness.pipeline.history.clone().expect("history handle");
        assert_eq!(history.store().table_counts_for_tests(), (0, 0, 0));
        assert_eq!(suppressed, 1, "the suppressed DM is counted");
    }

    #[tokio::test]
    async fn v1_dm_delivers_live_with_request_id_and_matching_history_msg_id() {
        let sender = test_keypair();
        let machine = MachineId([0xE9; 32]);
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let service = attach_history_with(&mut harness, DmRecording::Inherit);
        let message = payload_message(&harness, &sender, machine, 0xE9);
        harness
            .pipeline
            .handle_incoming(message, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("v1 delivery timeout")
            .expect("v1 delivery stream closed");
        assert_eq!(delivered.sender, sender.agent_id());
        assert_eq!(
            delivered.request_id(),
            Some(hex::encode([0xE9; 16]).as_str())
        );
        let _service = restart_inbox(&mut harness, service, DmRecording::Inherit).await;
        let history = harness.pipeline.history.clone().expect("history handle");
        let rows = committed_rows(&history, &sender, 0xE9);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            delivered.msg_id(),
            Some(hex::encode(rows[0].record.msg_id).as_str())
        );
    }

    /// ADR 0116 §3: the ADR 0030 capability advert is unchanged. A node with
    /// history enabled advertises durable-ACK v2 even while its policy
    /// suppresses generic durable commits, so a strict v2 sender sees a
    /// timeout, not the 409 `recipient_ack_semantics_unavailable` refusal.
    #[tokio::test]
    async fn adr0116_c_v2_advert_is_unchanged_under_dm_ephemeral() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = crate::Agent::builder()
            .with_machine_key(dir.path().join("machine"))
            .with_agent_key_path(dir.path().join("agent"))
            .with_contact_store_path(dir.path().join("contacts.json"))
            .with_peer_cache_disabled()
            .with_network_config(NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                bootstrap_nodes: vec![],
                port_mapping_enabled: false,
                mdns_enabled: false,
                ..Default::default()
            })
            .with_history(crate::history::HistoryConfig {
                enabled: true,
                db_path: Some(dir.path().join("history.db")),
                dm_recording: DmRecording::Ephemeral,
                ..crate::history::HistoryConfig::default()
            })
            .build()
            .await
            .expect("agent with an ephemeral DM policy");
        agent
            .start_dm_inbox(
                Arc::new(AgentKemKeypair::generate().expect("kem")),
                DmInboxConfig::default(),
            )
            .await
            .expect("inbox");
        let caps = agent.current_dm_capabilities();
        agent.shutdown().await;
        assert!(caps.gossip_inbox);
        assert_eq!(caps.max_protocol_version, crate::dm::DM_PROTOCOL_V3_KDF);
    }

    #[tokio::test]
    async fn bus_incoming_records_wire_observed_and_local_received() {
        let sender = test_keypair();
        let machine = MachineId([0xB4; 32]);
        let harness = make_inbox_harness(&sender, Some(machine), None).await;

        let push_payload = crate::leaf_protocol::LeafFilterMessage::Push {
            topic_id: [0x11; 32],
            payload: vec![0x22; 48],
        }
        .encode()
        .expect("encode leaf filter push");

        let mut envelope = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x71,
            DM_PROTOCOL_V1,
            push_payload,
        );
        sign_envelope_with_agent(&mut envelope, &sender);
        let mut bus_message = wrap_in_pubsub(&harness, &sender, &envelope);
        bus_message.topic = DM_BUS_TOPIC.to_string();
        let bus_wire_len = bus_message.payload.len() as u64;

        harness
            .pipeline
            .handle_incoming(bus_message, true, crate::dm::DmAckIngress::Subscription)
            .await;

        let bad_payload = Bytes::from_static(b"not-a-dm-envelope");
        let bad_len = bad_payload.len() as u64;
        let bad_message = PubSubMessage {
            topic: DM_BUS_TOPIC.to_string(),
            payload: bad_payload,
            sender: Some(sender.agent_id()),
            sender_public_key: Some(sender.public_key().as_bytes().to_vec()),
            verified: true,
            trust_level: Some(TrustLevel::Trusted),
            raw_envelope: None,
        };
        harness
            .pipeline
            .handle_incoming(bad_message, true, crate::dm::DmAckIngress::Subscription)
            .await;

        let mut inbox_env = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine,
            0x72,
            DM_PROTOCOL_V1,
            b"direct-inbox-only".to_vec(),
        );
        sign_envelope_with_agent(&mut inbox_env, &sender);
        let inbox_message = wrap_in_pubsub(&harness, &sender, &inbox_env);
        harness
            .pipeline
            .handle_incoming(inbox_message, false, crate::dm::DmAckIngress::Subscription)
            .await;

        let snap = harness.pipeline.dm.dm_bus_payload_kinds_snapshot();
        assert_eq!(
            snap.wire_observed["payload"],
            crate::direct::DmBusKindCount {
                msgs: 1,
                bytes: bus_wire_len,
            }
        );
        assert_eq!(
            snap.wire_observed["undecodable"],
            crate::direct::DmBusKindCount {
                msgs: 1,
                bytes: bad_len,
            }
        );
        assert_eq!(
            snap.local_received["leaf_filter_push"],
            crate::direct::DmBusKindCount {
                msgs: 1,
                bytes: bus_wire_len,
            }
        );
        assert_eq!(
            snap.local_received["text"],
            crate::direct::DmBusKindCount { msgs: 0, bytes: 0 }
        );
    }

    async fn next_ack_envelope(subscription: &mut Subscription) -> (u16, DmAckOutcome) {
        let message = tokio::time::timeout(Duration::from_secs(5), subscription.recv())
            .await
            .expect("an ACK must be published within the timeout")
            .expect("ACK subscription closed before an ACK arrived");
        let envelope =
            DmEnvelope::from_wire_bytes(&message.payload).expect("ACK envelope should decode");
        let version = envelope.protocol_version;
        match envelope.body {
            DmBody::Ack(ack) => (version, ack.outcome),
            other => panic!("expected an ACK envelope, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn d6_inbox_v3_round_trip_and_v2_v1_compat() {
        let sender = test_keypair();
        let machine_kp = MachineKeypair::generate().expect("machine keygen");
        let machine = machine_kp.machine_id();
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        let history = harness.pipeline.history.clone().expect("history handle");
        let mut acks = watch_acks_to(&harness, &sender).await;

        let now = now_unix_ms();
        let env_v3 = EnvelopeBuilder::build_payload_envelope_with_version(
            crate::dm::DM_PROTOCOL_V3_KDF,
            [0xA1; 16],
            &sender.agent_id(),
            &machine,
            &machine_kp,
            &harness.recipient_agent_id,
            &harness.recipient_kem.public_bytes,
            now,
            now + 60_000,
            b"v3 inbox round trip".to_vec(),
            |bytes| {
                ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(sender.secret_key(), bytes)
                    .map(|sig| sig.as_bytes().to_vec())
                    .map_err(|e| e.to_string())
            },
        )
        .expect("build v3 envelope");
        let msg_v3 = wrap_in_pubsub(&harness, &sender, &env_v3);
        harness
            .pipeline
            .handle_incoming(msg_v3, false, crate::dm::DmAckIngress::Subscription)
            .await;

        let delivered_v3 = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("v3 delivery wait")
            .expect("v3 delivered");
        assert_eq!(delivered_v3.payload, b"v3 inbox round trip");
        assert_eq!(committed_rows(&history, &sender, 0xA1).len(), 1);
        let (ack_v3_proto, ack_v3_outcome) = next_ack_envelope(&mut acks).await;
        assert_eq!(ack_v3_proto, crate::dm::DM_PROTOCOL_V3_KDF);
        assert!(matches!(ack_v3_outcome, DmAckOutcome::Accepted));

        let env_v2 = EnvelopeBuilder::build_payload_envelope_with_version(
            DM_PROTOCOL_DURABLE_ACK,
            [0xA2; 16],
            &sender.agent_id(),
            &machine,
            &machine_kp,
            &harness.recipient_agent_id,
            &harness.recipient_kem.public_bytes,
            now,
            now + 60_000,
            b"v2 compat payload".to_vec(),
            |bytes| {
                ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(sender.secret_key(), bytes)
                    .map(|sig| sig.as_bytes().to_vec())
                    .map_err(|e| e.to_string())
            },
        )
        .expect("build v2 envelope");
        let msg_v2 = wrap_in_pubsub(&harness, &sender, &env_v2);
        harness
            .pipeline
            .handle_incoming(msg_v2, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered_v2 = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("v2 delivery wait")
            .expect("v2 delivered");
        assert_eq!(delivered_v2.payload, b"v2 compat payload");
        let (ack_v2_proto, ack_v2_outcome) = next_ack_envelope(&mut acks).await;
        assert_eq!(ack_v2_proto, DM_PROTOCOL_DURABLE_ACK);
        assert!(matches!(ack_v2_outcome, DmAckOutcome::Accepted));

        let env_v1 = EnvelopeBuilder::build_payload_envelope_with_version(
            DM_PROTOCOL_V1,
            [0xA3; 16],
            &sender.agent_id(),
            &machine,
            &machine_kp,
            &harness.recipient_agent_id,
            &harness.recipient_kem.public_bytes,
            now,
            now + 60_000,
            b"v1 compat payload".to_vec(),
            |bytes| {
                ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(sender.secret_key(), bytes)
                    .map(|sig| sig.as_bytes().to_vec())
                    .map_err(|e| e.to_string())
            },
        )
        .expect("build v1 envelope");
        let msg_v1 = wrap_in_pubsub(&harness, &sender, &env_v1);
        harness
            .pipeline
            .handle_incoming(msg_v1, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let delivered_v1 = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("v1 delivery wait")
            .expect("v1 delivered");
        assert_eq!(delivered_v1.payload, b"v1 compat payload");
    }

    #[tokio::test]
    async fn d6_inbox_v3_rejects_tampered_and_legacy_key_without_fallback() {
        let sender = test_keypair();
        let machine_kp = MachineKeypair::generate().expect("machine keygen");
        let machine = machine_kp.machine_id();
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);

        let now = now_unix_ms();
        let mut tampered = EnvelopeBuilder::build_payload_envelope_with_version(
            crate::dm::DM_PROTOCOL_V3_KDF,
            [0xB1; 16],
            &sender.agent_id(),
            &machine,
            &machine_kp,
            &harness.recipient_agent_id,
            &harness.recipient_kem.public_bytes,
            now,
            now + 60_000,
            b"tamper target".to_vec(),
            |bytes| {
                ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(sender.secret_key(), bytes)
                    .map(|sig| sig.as_bytes().to_vec())
                    .map_err(|e| e.to_string())
            },
        )
        .expect("build v3");
        tampered.request_id[0] ^= 0x01;
        sign_envelope_with_agent(&mut tampered, &sender);
        let mut att = DmOriginAttestation::for_envelope(
            &tampered,
            machine_kp.public_key().as_bytes().to_vec(),
        );
        att.sign(&machine_kp).expect("attest");
        tampered.origin_attestation = Some(att);

        let msg_tampered = wrap_in_pubsub(&harness, &sender, &tampered);
        harness
            .pipeline
            .handle_incoming(msg_tampered, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;

        let legacy_body = EnvelopeBuilder::build_payload_body(
            &[0xB2; 16],
            sender.agent_id().as_bytes(),
            harness.recipient_agent_id.as_bytes(),
            now,
            b"raw key spoofed as v3".to_vec(),
            None,
            &harness.recipient_kem.public_bytes,
        )
        .expect("build legacy body");
        let mut spoofed_v3 = DmEnvelope {
            protocol_version: crate::dm::DM_PROTOCOL_V3_KDF,
            request_id: [0xB2; 16],
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *machine.as_bytes(),
            recipient_agent_id: *harness.recipient_agent_id.as_bytes(),
            created_at_unix_ms: now,
            expires_at_unix_ms: now + 60_000,
            body: legacy_body,
            signature: Vec::new(),
            origin_attestation: None,
        };
        sign_envelope_with_agent(&mut spoofed_v3, &sender);
        let mut att2 = DmOriginAttestation::for_envelope(
            &spoofed_v3,
            machine_kp.public_key().as_bytes().to_vec(),
        );
        att2.sign(&machine_kp).expect("attest");
        spoofed_v3.origin_attestation = Some(att2);

        let msg_spoofed = wrap_in_pubsub(&harness, &sender, &spoofed_v3);
        harness
            .pipeline
            .handle_incoming(msg_spoofed, false, crate::dm::DmAckIngress::Subscription)
            .await;
        assert_no_delivery(&mut harness.receiver).await;
    }

    #[tokio::test]
    async fn d6_cross_version_retry_v2_to_v3_and_v3_to_v2() {
        let sender = test_keypair();
        let machine_kp = MachineKeypair::generate().expect("machine keygen");
        let machine = machine_kp.machine_id();
        let mut harness = make_inbox_harness(&sender, Some(machine), None).await;
        let _service = attach_history(&mut harness);
        let history = harness.pipeline.history.clone().expect("history handle");
        let mut acks = watch_acks_to(&harness, &sender).await;

        let recipient_id = harness.recipient_agent_id;
        let recipient_kem_pub = harness.recipient_kem.public_bytes.clone();
        let recipient_machine = harness.pipeline.self_machine_id;
        let inbox_topic = DmInboxService::inbox_topic_name(&recipient_id);
        let build = |version: u16, req_byte: u8, payload: &[u8]| {
            let now = now_unix_ms();
            let env = EnvelopeBuilder::build_payload_envelope_with_version(
                version,
                [req_byte; 16],
                &sender.agent_id(),
                &machine,
                &machine_kp,
                &recipient_id,
                &recipient_kem_pub,
                now,
                now + 60_000,
                payload.to_vec(),
                |bytes| {
                    ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(
                        sender.secret_key(),
                        bytes,
                    )
                    .map(|sig| sig.as_bytes().to_vec())
                    .map_err(|e| e.to_string())
                },
            )
            .expect("build envelope");
            PubSubMessage {
                topic: inbox_topic.clone(),
                payload: Bytes::from(env.to_wire_bytes().expect("encode")),
                sender: Some(sender.agent_id()),
                sender_public_key: Some(sender.public_key().as_bytes().to_vec()),
                verified: true,
                trust_level: None,
                raw_envelope: None,
            }
        };

        let sender_inflight = InFlightAcks::new();

        harness
            .pipeline
            .handle_incoming(
                build(DM_PROTOCOL_DURABLE_ACK, 0xD6, b"same-obligation-1"),
                false,
                crate::dm::DmAckIngress::Subscription,
            )
            .await;
        let first_delivery = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("first v2 delivery")
            .expect("delivered");
        assert_eq!(first_delivery.payload, b"same-obligation-1");
        let (first_proto, first_outcome) = next_ack_envelope(&mut acks).await;
        assert_eq!(first_proto, DM_PROTOCOL_DURABLE_ACK);
        assert!(matches!(first_outcome, DmAckOutcome::Accepted));

        let mut v3_waiter = sender_inflight.register_for_protocol(
            [0xD6; 16],
            crate::dm::DM_PROTOCOL_V3_KDF,
            recipient_id,
            Some(recipient_machine),
        );
        harness
            .pipeline
            .handle_incoming(
                build(crate::dm::DM_PROTOCOL_V3_KDF, 0xD6, b"same-obligation-1"),
                false,
                crate::dm::DmAckIngress::Subscription,
            )
            .await;
        let (retry_proto, retry_outcome) = next_ack_envelope(&mut acks).await;
        assert_eq!(retry_proto, DM_PROTOCOL_DURABLE_ACK);
        assert!(matches!(retry_outcome, DmAckOutcome::Accepted));
        assert!(sender_inflight.resolve_for_protocol(
            &[0xD6; 16],
            retry_proto,
            recipient_id,
            recipient_machine,
            retry_outcome,
        ));
        assert!(matches!(v3_waiter.try_recv(), Ok(DmAckOutcome::Accepted)));
        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(committed_rows(&history, &sender, 0xD6).len(), 1);

        harness
            .pipeline
            .handle_incoming(
                build(crate::dm::DM_PROTOCOL_V3_KDF, 0xD6, b"different-bytes"),
                false,
                crate::dm::DmAckIngress::Subscription,
            )
            .await;
        let (conflict_proto, conflict_outcome) = next_ack_envelope(&mut acks).await;
        assert_eq!(conflict_proto, crate::dm::DM_PROTOCOL_V3_KDF);
        assert!(matches!(
            conflict_outcome,
            DmAckOutcome::IdempotencyConflict { .. }
        ));

        harness
            .pipeline
            .handle_incoming(
                build(crate::dm::DM_PROTOCOL_V3_KDF, 0xD7, b"same-obligation-2"),
                false,
                crate::dm::DmAckIngress::Subscription,
            )
            .await;
        let second_delivery = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("first v3 delivery")
            .expect("delivered");
        assert_eq!(second_delivery.payload, b"same-obligation-2");
        let (first_v3_proto, first_v3_outcome) = next_ack_envelope(&mut acks).await;
        assert_eq!(first_v3_proto, crate::dm::DM_PROTOCOL_V3_KDF);
        assert!(matches!(first_v3_outcome, DmAckOutcome::Accepted));

        let mut v2_waiter = sender_inflight.register_for_protocol(
            [0xD7; 16],
            DM_PROTOCOL_DURABLE_ACK,
            recipient_id,
            Some(recipient_machine),
        );
        harness
            .pipeline
            .handle_incoming(
                build(DM_PROTOCOL_DURABLE_ACK, 0xD7, b"same-obligation-2"),
                false,
                crate::dm::DmAckIngress::Subscription,
            )
            .await;
        let (retry2_proto, retry2_outcome) = next_ack_envelope(&mut acks).await;
        assert_eq!(retry2_proto, DM_PROTOCOL_DURABLE_ACK);
        assert!(matches!(retry2_outcome, DmAckOutcome::Accepted));
        assert!(sender_inflight.resolve_for_protocol(
            &[0xD7; 16],
            retry2_proto,
            recipient_id,
            recipient_machine,
            retry2_outcome,
        ));
        assert!(matches!(v2_waiter.try_recv(), Ok(DmAckOutcome::Accepted)));
        assert_no_delivery(&mut harness.receiver).await;
        assert_eq!(committed_rows(&history, &sender, 0xD7).len(), 1);

        harness
            .pipeline
            .handle_incoming(
                build(DM_PROTOCOL_DURABLE_ACK, 0xD7, b"different-bytes-2"),
                false,
                crate::dm::DmAckIngress::Subscription,
            )
            .await;
        let (conflict2_proto, conflict2_outcome) = next_ack_envelope(&mut acks).await;
        assert_eq!(conflict2_proto, DM_PROTOCOL_DURABLE_ACK);
        assert!(matches!(
            conflict2_outcome,
            DmAckOutcome::IdempotencyConflict { .. }
        ));

        let cached_v1 = crate::dm::CachedOutcome {
            outcome: DmAckOutcome::Accepted,
            protocol_version: DM_PROTOCOL_V1,
            durable_binding: None,
            first_seen: Instant::now(),
            ack_unused: false,
        };
        assert!(matches!(
            cached_ack_for_protocol(&cached_v1, crate::dm::DM_PROTOCOL_V3_KDF),
            DmAckOutcome::AckSemanticsUnavailable { .. }
        ));
    }

    // ─── DM two-phase gate behaviour tests ───────────────────────────────

    fn make_discovered_agent(
        agent: &AgentKeypair,
        machine_id: MachineId,
        cert: Option<crate::identity::AgentCertificate>,
    ) -> crate::DiscoveredAgent {
        crate::DiscoveredAgent {
            agent_id: agent.agent_id(),
            machine_id,
            user_id: cert.as_ref().and_then(|c| c.user_id().ok()),
            addresses: Vec::new(),
            announced_at: now_unix_ms() / 1000,
            last_seen: now_unix_ms() / 1000,
            machine_public_key: Vec::new(),
            agent_public_key: agent.public_key().0.to_vec(),
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            cert_not_after: cert.as_ref().and_then(|c| c.not_after()),
            cert_digest: None,
            agent_certificate: cert,
            self_name: None,
        }
    }

    async fn setup_2470_harness(
        local_owner: &crate::identity::UserKeypair,
        sender: &AgentKeypair,
        sender_machine: &MachineKeypair,
        trust_level: Option<TrustLevel>,
        enable_history: bool,
    ) -> (
        InboxHarness,
        Arc<RwLock<HashMap<AgentId, crate::DiscoveredAgent>>>,
        Arc<crate::owner_sync::OwnerSyncStore>,
        Arc<crate::dm_requests::DmRequestsStore>,
        Option<crate::history::HistoryService>,
    ) {
        let mut harness = make_inbox_harness(sender, Some(sender_machine.machine_id()), None).await;
        // Override default make_inbox_harness trust + silent_reject so tests
        // observe actual ACKs and exact trust posture.
        harness.pipeline.silent_reject = false;
        {
            let mut contacts = harness.pipeline.contacts.write().await;
            contacts.remove(&sender.agent_id());
            if let Some(level) = trust_level {
                contacts.set_trust(&sender.agent_id(), level);
            }
        }
        let discovery_cache = Arc::new(RwLock::new(HashMap::new()));
        let owner_trust = crate::owner_trust::OwnerTrust::new(
            Some(local_owner.user_id()),
            Arc::clone(&harness.pipeline.authenticated_machine_bindings),
        );
        let devices = Arc::new(
            crate::owner_sync::OwnerSyncStore::load(harness._tempdir.path())
                .await
                .expect("owner sync store"),
        );
        owner_trust.install_device_store(Arc::clone(&devices));
        let dm_requests = Arc::new(
            crate::dm_requests::DmRequestsStore::open_in_memory().expect("dm_requests store"),
        );
        harness.pipeline.owner_trust = Some(owner_trust.clone());
        harness.pipeline.discovery_cache = Some(Arc::clone(&discovery_cache));
        harness.pipeline.dm_requests = Some(Arc::clone(&dm_requests));
        harness.pipeline.share_grant_gate = Some(crate::share_grant::ShareGrantDmGate::new(
            owner_trust,
            Arc::clone(&discovery_cache),
        ));
        let history_service = if enable_history {
            let cfg = crate::history::HistoryConfig::daemon_default();
            let svc = crate::history::HistoryService::start(&cfg, harness._tempdir.path())
                .expect("start history service");
            harness.pipeline.history = Some(svc.handle());
            Some(svc)
        } else {
            None
        };
        (
            harness,
            discovery_cache,
            devices,
            dm_requests,
            history_service,
        )
    }

    async fn send_payload(
        harness: &InboxHarness,
        sender: &AgentKeypair,
        sender_machine: &MachineKeypair,
        req_byte: u8,
        protocol_version: u16,
        payload: Vec<u8>,
    ) {
        let mut env = craft_unsigned_payload_envelope_versioned(
            harness,
            sender,
            sender_machine.machine_id(),
            req_byte,
            protocol_version,
            payload,
        );
        sign_envelope_with_agent(&mut env, sender);
        let msg = wrap_in_pubsub(harness, sender, &env);
        harness
            .pipeline
            .handle_incoming(msg, false, crate::dm::DmAckIngress::Subscription)
            .await;
    }

    /// The `request_id` that the next ACK to the sender answers.
    async fn next_acked_request(subscription: &mut Subscription) -> [u8; 16] {
        let message = tokio::time::timeout(Duration::from_secs(5), subscription.recv())
            .await
            .expect("an ACK in time")
            .expect("stream open");
        match DmEnvelope::from_wire_bytes(&message.payload)
            .expect("ACK envelope")
            .body
        {
            DmBody::Ack(ack) => ack.acks_request_id,
            other => panic!("expected an ACK envelope, got {other:?}"),
        }
    }

    /// The states of the knock route that a sender must not tell apart.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum KnockRoute {
        Open,
        Full,
        Absent,
    }

    /// A knock gets no ACK in any state. The ordinary DM after it is the control:
    /// its ACK is the first one the sender sees.
    #[tokio::test]
    async fn knock_is_never_acknowledged() {
        use crate::connect_requests::{CONNECT_ACCEPT_DM_PREFIX, CONNECT_REQUEST_DM_PREFIX};
        let owner = crate::identity::UserKeypair::generate().expect("owner");
        for version in [DM_PROTOCOL_V1, DM_PROTOCOL_DURABLE_ACK] {
            for (trust, route, delivered) in [
                (TrustLevel::Trusted, KnockRoute::Open, true),
                (TrustLevel::Trusted, KnockRoute::Full, false),
                (TrustLevel::Trusted, KnockRoute::Absent, false),
                (TrustLevel::Blocked, KnockRoute::Open, false),
                (TrustLevel::Blocked, KnockRoute::Full, false),
            ] {
                let case = format!("v{version} {trust:?} {route:?}");
                let sender = test_keypair();
                let machine = MachineKeypair::generate().expect("machine");
                let (mut harness, _cache, _devices, requests, _history) =
                    setup_2470_harness(&owner, &sender, &machine, Some(trust), true).await;
                let (knock_tx, mut knock_rx) = mpsc::channel(1);
                let (accept_tx, _accept_rx) = mpsc::channel(1);
                if route != KnockRoute::Absent {
                    for (prefix, tx) in [
                        (CONNECT_REQUEST_DM_PREFIX, knock_tx.clone()),
                        (CONNECT_ACCEPT_DM_PREFIX, accept_tx),
                    ] {
                        harness
                            .pipeline
                            .typed_payload_routes
                            .push(DmTypedPayloadRoute {
                                prefix: prefix.to_vec(),
                                sender: tx,
                                durable_completion: prefix == CONNECT_ACCEPT_DM_PREFIX,
                                validator: None,
                            });
                    }
                }
                let filler = (route == KnockRoute::Full)
                    .then(|| knock_tx.try_reserve().expect("one free slot"));
                let mut acks = watch_acks_to(&harness, &sender).await;

                let knock = [CONNECT_REQUEST_DM_PREFIX, b"{}"].concat();
                for _ in 0..2 {
                    send_payload(&harness, &sender, &machine, 0x61, version, knock.clone()).await;
                }
                let ordinary = b"an ordinary message".to_vec();
                send_payload(&harness, &sender, &machine, 0x62, version, ordinary.clone()).await;
                let control = craft_unsigned_payload_envelope_versioned(
                    &harness,
                    &sender,
                    machine.machine_id(),
                    0x62,
                    version,
                    Vec::new(),
                );
                let acked = next_acked_request(&mut acks).await;
                assert_eq!(acked, control.request_id, "{case}");

                assert_eq!(requests.count(now_unix_ms()).expect("count"), 0, "{case}");
                if trust == TrustLevel::Trusted {
                    let shown = harness.receiver.recv().await.expect("ordinary DM");
                    assert_eq!(shown.payload, ordinary, "{case}");
                }
                assert!(harness.receiver.try_recv().is_none(), "{case}");
                drop(filler);
                match knock_rx.try_recv() {
                    Ok(typed) => {
                        assert!(delivered, "{case}");
                        assert_eq!(typed.payload, knock, "{case}");
                        assert!(typed.completion.is_none(), "{case}");
                    }
                    Err(_) => assert!(!delivered, "{case}"),
                }
            }
        }
    }

    /// A refusal of an accept would tell the accepter that it is blocked.
    #[tokio::test]
    async fn accept_from_a_blocked_sender_is_not_refused_aloud() {
        use crate::connect_requests::CONNECT_ACCEPT_DM_PREFIX;
        let owner = crate::identity::UserKeypair::generate().expect("owner");
        let sender = test_keypair();
        let machine = MachineKeypair::generate().expect("machine");
        let (mut harness, _cache, _devices, _requests, _history) =
            setup_2470_harness(&owner, &sender, &machine, Some(TrustLevel::Blocked), true).await;
        let (tx, mut rx) = mpsc::channel(1);
        harness
            .pipeline
            .typed_payload_routes
            .push(DmTypedPayloadRoute {
                prefix: CONNECT_ACCEPT_DM_PREFIX.to_vec(),
                sender: tx,
                durable_completion: true,
                validator: None,
            });
        let mut acks = watch_acks_to(&harness, &sender).await;
        let version = DM_PROTOCOL_DURABLE_ACK;
        let accept = [CONNECT_ACCEPT_DM_PREFIX, b"{}"].concat();
        send_payload(&harness, &sender, &machine, 0x63, version, accept).await;
        send_payload(&harness, &sender, &machine, 0x64, version, b"hi".to_vec()).await;
        let control = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            machine.machine_id(),
            0x64,
            version,
            Vec::new(),
        );
        assert_eq!(next_acked_request(&mut acks).await, control.request_id);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn gossip_dm_of_256_kib_is_accepted_on_receive() {
        let owner = crate::identity::UserKeypair::generate().expect("owner");
        let sender = test_keypair();
        let machine = MachineKeypair::generate().expect("sender machine");
        let (mut harness, _cache, _devices, _requests, _history) =
            setup_2470_harness(&owner, &sender, &machine, Some(TrustLevel::Trusted), true).await;
        let mut acks = watch_acks_to(&harness, &sender).await;
        for (id, version) in [(0x21, DM_PROTOCOL_V1), (0x22, DM_PROTOCOL_DURABLE_ACK)] {
            let payload = vec![id; crate::dm::MAX_PAYLOAD_BYTES];
            send_payload(&harness, &sender, &machine, id, version, payload.clone()).await;
            assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
            let delivered = tokio::time::timeout(Duration::from_secs(5), harness.receiver.recv())
                .await
                .expect("delivered")
                .expect("stream open");
            assert_eq!(delivered.payload, payload);
        }
    }

    #[tokio::test]
    async fn stranger_gossip_dm_queue_stays_at_48_kib() {
        let owner = crate::identity::UserKeypair::generate().expect("owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let stranger = test_keypair();
        let machine = MachineKeypair::generate().expect("stranger machine");
        let (harness, cache, _devices, requests, _history) =
            setup_2470_harness(&owner, &stranger, &machine, None, true).await;
        let cert =
            crate::identity::AgentCertificate::issue(&foreign_owner, &stranger).expect("cert");
        cache.write().await.insert(
            stranger.agent_id(),
            make_discovered_agent(&stranger, machine.machine_id(), Some(cert)),
        );
        let cap = 48 * 1024;
        assert_eq!(crate::dm_requests::MAX_GOSSIP_REQUEST_PAYLOAD_BYTES, cap);
        assert_eq!(crate::dm_requests::MAX_REQUEST_PAYLOAD_BYTES, 64 * 1024);

        let mut acks = watch_acks_to(&harness, &stranger).await;
        for (id, len, reason) in [
            (0x31, cap, DM_ACK_REASON_QUEUED_PENDING_APPROVAL),
            (0x32, cap + 1, DM_ACK_REASON_REJECT_UNVERIFIED_SENDER),
        ] {
            send_payload(
                &harness,
                &stranger,
                &machine,
                id,
                DM_PROTOCOL_V1,
                vec![b'a'; len],
            )
            .await;
            assert_eq!(
                next_ack_outcome(&mut acks).await,
                DmAckOutcome::RejectedByPolicy {
                    reason: reason.to_string()
                }
            );
            assert_eq!(requests.count(now_unix_ms()).expect("count"), 1);
        }
    }

    #[tokio::test]
    async fn issue2470_same_owner_no_contact_accepted_v1_and_v2() {
        let owner = crate::identity::UserKeypair::generate().expect("owner");
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");
        let (mut harness, discovery_cache, devices, dm_requests, _hist) =
            setup_2470_harness(&owner, &sender, &sender_machine, None, true).await;

        let cert = crate::identity::AgentCertificate::issue(&owner, &sender).expect("cert");
        discovery_cache.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(&sender, sender_machine.machine_id(), Some(cert)),
        );
        let now_ms = now_unix_ms();
        devices
            .enroll(
                crate::owner_sync::OwnerEnrollment::sign(
                    sender_machine.machine_id(),
                    &owner,
                    now_ms.saturating_sub(1_000),
                    None,
                )
                .expect("enroll"),
            )
            .await
            .expect("enroll device");

        let mut acks = watch_acks_to(&harness, &sender).await;
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0x11,
            DM_PROTOCOL_DURABLE_ACK,
            b"hello from own agent v2".to_vec(),
        )
        .await;
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("same-owner v2 delivered")
            .expect("stream open");
        assert_eq!(delivered.payload, b"hello from own agent v2");
        assert_eq!(delivered.trust_decision, Some(TrustDecision::Accept));
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 0);

        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0x12,
            DM_PROTOCOL_V1,
            b"hello from own agent v1".to_vec(),
        )
        .await;
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        let delivered_v1 = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("same-owner v1 delivered")
            .expect("stream open");
        assert_eq!(delivered_v1.payload, b"hello from own agent v1");
        assert_eq!(delivered_v1.trust_decision, Some(TrustDecision::Accept));
    }

    #[tokio::test]
    async fn issue2470_trusted_and_dm_grant_accepted_while_known_queued_or_refused() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");

        // 1. Trusted -> Accepted.
        let (mut harness, _cache, _devices, dm_requests, _hist) = setup_2470_harness(
            &local_owner,
            &sender,
            &sender_machine,
            Some(TrustLevel::Trusted),
            true,
        )
        .await;
        let mut acks = watch_acks_to(&harness, &sender).await;
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0x21,
            DM_PROTOCOL_DURABLE_ACK,
            b"trusted dm".to_vec(),
        )
        .await;
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        assert!(harness.receiver.try_recv().is_some());
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 0);

        // 2. Known (AcceptWithFlag) with verified foreign owner cert -> QUEUED (does NOT skip!).
        let (mut harness_known, cache_known, _devices, dm_requests_known, _hist2) =
            setup_2470_harness(
                &local_owner,
                &sender,
                &sender_machine,
                Some(TrustLevel::Known),
                true,
            )
            .await;
        let foreign_cert =
            crate::identity::AgentCertificate::issue(&foreign_owner, &sender).expect("cert");
        cache_known.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(&sender, sender_machine.machine_id(), Some(foreign_cert)),
        );
        let mut acks_known = watch_acks_to(&harness_known, &sender).await;
        send_payload(
            &harness_known,
            &sender,
            &sender_machine,
            0x22,
            DM_PROTOCOL_DURABLE_ACK,
            b"known contact dm".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks_known).await,
            DmAckOutcome::RejectedByPolicy {
                reason: DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
            }
        );
        assert!(
            harness_known.receiver.try_recv().is_none(),
            "Known contact DM must not reach live subscribers"
        );
        assert_eq!(dm_requests_known.count(now_unix_ms()).expect("count"), 1);
        let history_rows = harness_known
            .pipeline
            .history
            .as_ref()
            .expect("history")
            .store()
            .query(&crate::history::HistoryQuery::default())
            .expect("query");
        assert!(
            history_rows.is_empty(),
            "queued DM must never enter history.db"
        );

        // 3. Dm ShareGrant holder (no contact entry) -> Accepted post-decrypt.
        let (mut harness_grant, _cache_g, _devices_g, dm_requests_g, _hist3) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;
        let grant_store = Arc::new(crate::share_grant::ShareGrantStore::in_memory(
            harness_grant.recipient_agent_id,
            Some(local_owner.user_id()),
        ));
        let now_secs = now_unix_ms() / 1000;
        let grant = crate::share_grant::ShareGrant::sign(
            &local_owner,
            [0x44; 32],
            crate::share_grant::Grantee::Agent(sender.agent_id()),
            vec![harness_grant.recipient_agent_id],
            vec![crate::share_grant::ShareCap::Dm],
            now_secs.saturating_sub(10),
            now_secs + 3_600,
        )
        .expect("sign grant");
        grant_store
            .accept(grant, now_secs)
            .await
            .expect("accept grant");
        harness_grant
            .pipeline
            .owner_trust
            .as_ref()
            .expect("owner_trust")
            .install_share_grant_store(grant_store);
        let mut acks_g = watch_acks_to(&harness_grant, &sender).await;
        send_payload(
            &harness_grant,
            &sender,
            &sender_machine,
            0x23,
            DM_PROTOCOL_DURABLE_ACK,
            b"dm from grant holder".to_vec(),
        )
        .await;
        assert_eq!(next_ack_outcome(&mut acks_g).await, DmAckOutcome::Accepted);
        let delivered = harness_grant
            .receiver
            .try_recv()
            .expect("grant holder delivered");
        assert_eq!(delivered.payload, b"dm from grant holder");
        assert_eq!(delivered.trust_decision, Some(TrustDecision::Accept));
        assert_eq!(dm_requests_g.count(now_unix_ms()).expect("count"), 0);
    }

    #[tokio::test]
    async fn issue2470_commit_before_ack_and_write_error_withholds_v2_and_silences_v1() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");
        let (harness, discovery_cache, _devices, dm_requests, _hist) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;

        let foreign_cert =
            crate::identity::AgentCertificate::issue(&foreign_owner, &sender).expect("cert");
        discovery_cache.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(&sender, sender_machine.machine_id(), Some(foreign_cert)),
        );

        let mut acks = watch_acks_to(&harness, &sender).await;

        // Simulate DB write failure: v2 ACK must be withheld and dedupe slot NOT inserted.
        dm_requests.set_fail_writes_for_test(true);
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0x31,
            DM_PROTOCOL_DURABLE_ACK,
            b"retryable stranger dm".to_vec(),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(200), acks.recv())
                .await
                .is_err(),
            "v2 ACK must be withheld when dm_requests.db write fails"
        );
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 0);

        // Once DB recovers, retrying the SAME request_id succeeds, commits, and emits queued ACK.
        dm_requests.set_fail_writes_for_test(false);
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0x31,
            DM_PROTOCOL_DURABLE_ACK,
            b"retryable stranger dm".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks).await,
            DmAckOutcome::RejectedByPolicy {
                reason: DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
            }
        );
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 1);

        // Same check for v1: write failure stays silent and leaves dedupe open.
        dm_requests.set_fail_writes_for_test(true);
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0x32,
            DM_PROTOCOL_V1,
            b"retryable v1 stranger dm".to_vec(),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(200), acks.recv())
                .await
                .is_err(),
            "v1 must stay silent when dm_requests.db write fails"
        );
        dm_requests.set_fail_writes_for_test(false);
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0x32,
            DM_PROTOCOL_V1,
            b"retryable v1 stranger dm".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks).await,
            DmAckOutcome::RejectedByPolicy {
                reason: DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
            }
        );
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 2);
    }

    #[tokio::test]
    async fn issue2470_ownerless_refused_and_silent_reject_suppresses_all_reasons() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");
        let (mut harness, _cache, _devices, dm_requests, _hist) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;

        let mut acks = watch_acks_to(&harness, &sender).await;
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0x41,
            DM_PROTOCOL_DURABLE_ACK,
            b"ownerless stranger".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks).await,
            DmAckOutcome::RejectedByPolicy {
                reason: DM_ACK_REASON_REJECT_UNVERIFIED_SENDER.to_string(),
            }
        );
        assert!(harness.receiver.try_recv().is_none());
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 0);

        // silent_reject = true suppresses policy rejection ACKs (initial AND replay).
        harness.pipeline.silent_reject = true;
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0x42,
            DM_PROTOCOL_DURABLE_ACK,
            b"silent reject stranger".to_vec(),
        )
        .await;
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0x42,
            DM_PROTOCOL_DURABLE_ACK,
            b"silent reject stranger".to_vec(),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(200), acks.recv())
                .await
                .is_err(),
            "silent_reject must suppress both initial and replayed policy ACKs"
        );
    }

    #[tokio::test]
    async fn issue2470_non_trusted_plumbing_prefix_exempt_while_plain_v1_dm_gated() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let co_member = test_keypair();
        let co_machine = MachineKeypair::generate().expect("co_member machine");
        let (mut harness, discovery_cache, _devices, dm_requests, history_handle) =
            setup_2470_harness(&local_owner, &co_member, &co_machine, None, true).await;

        // Mark `co_member` as a non-Trusted group co-member via the relationship
        // probe, keeping the DEFAULT production stranger rate limiter (burst 5).
        // Also install a server-like plumbing validator for WelcomeBlob chunks.
        let co_id = co_member.agent_id();
        harness
            .pipeline
            .authenticated_machine_bindings
            .write()
            .await
            .install_relationship_probe(AttributionRelationshipProbe::from_fn(move |agent| {
                agent == co_id
            }));
        harness.pipeline.plumbing_validator = Some(Arc::new(|payload: &[u8]| {
            #[derive(serde::Deserialize)]
            struct WelcomeChunk {
                #[serde(rename = "type")]
                kind: String,
                welcome_id: String,
                sequence: u64,
                data: String,
            }
            serde_json::from_slice::<WelcomeChunk>(payload).is_ok_and(|c| {
                c.kind == "chunk"
                    && !c.welcome_id.is_empty()
                    && c.sequence < 1_000
                    && !c.data.is_empty()
            })
        }));

        let cert =
            crate::identity::AgentCertificate::issue(&foreign_owner, &co_member).expect("cert");
        discovery_cache.write().await.insert(
            co_member.agent_id(),
            make_discovered_agent(&co_member, co_machine.machine_id(), Some(cert)),
        );

        // Drain the global stranger bucket with an unrelated flooding stranger
        // so we prove non-Trusted co-member plumbing is never starved by strangers.
        let flooder = test_keypair();
        let flooder_machine = MachineKeypair::generate().expect("flooder machine");
        for i in 0..40u8 {
            send_payload(
                &harness,
                &flooder,
                &flooder_machine,
                0x10 + i,
                DM_PROTOCOL_V1,
                b"stranger flood".to_vec(),
            )
            .await;
        }

        // Send a 10-frame multi-chunk burst (> stranger burst 5) plus valid
        // library-level binary plumbing frames (eviction handoff, LTC card,
        // call invite) through the real InboxPipeline with default limiter.
        let handoff = crate::groups::eviction::EvictionHandoffV1 {
            stable_group_id: "g1".to_string(),
            target: [1; 32],
            observed_parent_head: "h1".to_string(),
            revocation_records: Vec::new(),
            self_leave_commit: Some("h1".to_string()),
            expired_certificate: None,
            renewed_certificate: None,
        };
        let handoff_bytes = crate::groups::eviction::encode_handoff(&handoff).expect("encode");
        let ltc_card = crate::groups::GroupCard {
            group_id: "g1".to_string(),
            name: "ltc".to_string(),
            description: String::new(),
            avatar_url: None,
            banner_url: None,
            tags: Vec::new(),
            policy_summary: crate::groups::GroupPolicySummary::from(
                &crate::groups::GroupPolicy::default(),
            ),
            owner_agent_id: hex::encode(co_member.agent_id().as_bytes()),
            admin_count: 1,
            member_count: 1,
            created_at: now_unix_ms(),
            updated_at: now_unix_ms(),
            request_access_enabled: false,
            metadata_topic: None,
            revision: 1,
            state_hash: "h1".to_string(),
            prev_state_hash: None,
            issued_at: now_unix_ms(),
            expires_at: now_unix_ms() + 60_000,
            authority_agent_id: hex::encode(co_member.agent_id().as_bytes()),
            authority_public_key: hex::encode(co_member.public_key().as_bytes()),
            withdrawn: false,
            signature: String::new(),
            delegation: None,
            delegation_floor: None,
            creation_nonce: None,
        };
        let mut ltc_frame = crate::history::classify::LTC_CARD_FRAME_PREFIX.to_vec();
        ltc_frame.extend_from_slice(&serde_json::to_vec(&ltc_card).expect("card json"));

        let mut plumbing_frames: Vec<Vec<u8>> = (0..8u64)
            .map(|seq| {
                serde_json::to_vec(&serde_json::json!({
                    "type": "chunk",
                    "welcome_id": "w1",
                    "sequence": seq,
                    "data": "AAAA",
                }))
                .expect("chunk json")
            })
            .collect();
        plumbing_frames.push(handoff_bytes);
        plumbing_frames.push(ltc_frame);
        plumbing_frames.push(
            b"x0x-voice-sig-v1\n{\"type\":\"x0x_call_invite\",\"call_id\":\"00112233445566778899aabbccddeeff\",\"media\":{\"audio\":true,\"video\":false}}"
                .to_vec(),
        );

        for (idx, frame) in plumbing_frames.iter().enumerate() {
            send_payload(
                &harness,
                &co_member,
                &co_machine,
                0x50 + idx as u8,
                DM_PROTOCOL_V1,
                frame.clone(),
            )
            .await;
            let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
                .await
                .expect("co-member plumbing frame delivered at line rate")
                .expect("stream open");
            assert_eq!(delivered.payload, *frame);
            assert_eq!(delivered.trust_decision, Some(TrustDecision::Unknown));
        }
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 0);
        assert!(
            history_handle
                .as_ref()
                .expect("history enabled")
                .handle()
                .store()
                .query(&crate::history::HistoryQuery::default())
                .expect("query")
                .is_empty(),
            "non-Accept plumbing frames must never enter history.db"
        );

        // Plain v1 text, malformed binary prefixes, bare JSON tags, file offers,
        // and reports from the SAME co-member MUST NOT bypass the gate.
        let mut acks = watch_acks_to(&harness, &co_member).await;
        for (idx, blocked_payload) in [
            b"hello plain v1 dm".as_slice(),
            b"X0XEVH1 arbitrary spam text".as_slice(),
            b"X0XCE1 arbitrary spam text".as_slice(),
            b"X0X-LTC-CARD-V1\n{\"anything\":1}".as_slice(),
            br#"{"type":"offer","text":"stranger spam"}"#.as_slice(),
            br#"{"event":"member_added","text":"stranger spam"}"#.as_slice(),
            br#"{"type":"file-offer","transfer_id":"t1","filename":"spam.txt","size":1}"#
                .as_slice(),
            br#"{"schema":"x0x-report-bundle","body":"spam"}"#.as_slice(),
        ]
        .iter()
        .enumerate()
        {
            send_payload(
                &harness,
                &co_member,
                &co_machine,
                0x80 + idx as u8,
                DM_PROTOCOL_V1,
                blocked_payload.to_vec(),
            )
            .await;
            assert_eq!(
                next_ack_outcome(&mut acks).await,
                DmAckOutcome::RejectedByPolicy {
                    reason: DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
                }
            );
            assert!(
                harness.receiver.try_recv().is_none(),
                "non-plumbing v1 payload must be queued, not delivered"
            );
        }
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 8);
    }

    #[tokio::test]
    async fn polyglot_file_offer_routes_to_gate_non_accepted_dm_on_gossip_v1() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let stranger = test_keypair();
        let stranger_machine = MachineKeypair::generate().expect("stranger machine");
        let (mut harness, discovery_cache, _devices, dm_requests, _history) =
            setup_2470_harness(&local_owner, &stranger, &stranger_machine, None, true).await;

        let validator = crate::server::is_server_internal_plumbing_payload_for_test;
        harness.pipeline.plumbing_validator = Some(Arc::new(validator));

        let cert =
            crate::identity::AgentCertificate::issue(&foreign_owner, &stranger).expect("cert");
        discovery_cache.write().await.insert(
            stranger.agent_id(),
            make_discovered_agent(&stranger, stranger_machine.machine_id(), Some(cert)),
        );

        let genuine_refusal = serde_json::to_vec(&crate::direct::TreeKemCatchupRefusal::new(
            "group-poly".to_string(),
            "aa".repeat(32),
            crate::direct::TreeKemCatchupRefusalReason::MachineRevoked,
        ))
        .expect("genuine refusal");
        let genuine_server_catchup = serde_json::to_vec(&serde_json::json!({
            "message_type": "treekem_catchup_request",
            "group_id": "group-poly",
            "requester_agent_id": "aa".repeat(32),
            "from_revision": 0,
            "from_treekem_epoch": 0,
            "current_state_hash": "00".repeat(32),
            "missing_prev_state_hash": null,
            "limit": 10,
        }))
        .expect("genuine catchup");
        let polyglot_refusal = serde_json::to_vec(&serde_json::json!({
            "type": "file-offer",
            "transfer_id": "11111111-1111-4111-8111-111111111111",
            "filename": "refusal.bin",
            "size": 16,
            "sha256": "00",
            "chunk_size": crate::files::DEFAULT_CHUNK_SIZE,
            "total_chunks": 1,
            "message_type": "treekem_catchup_refusal",
            "group_id": "group-poly",
            "requester_agent_id": "aa".repeat(32),
            "reason": "machine_revoked",
        }))
        .expect("polyglot refusal");
        let polyglot_server_catchup = serde_json::to_vec(&serde_json::json!({
            "type": "file-offer",
            "transfer_id": "22222222-2222-4222-8222-222222222222",
            "filename": "catchup.bin",
            "size": 16,
            "sha256": "00",
            "chunk_size": crate::files::DEFAULT_CHUNK_SIZE,
            "total_chunks": 1,
            "message_type": "treekem_catchup_request",
            "group_id": "group-poly",
            "requester_agent_id": "aa".repeat(32),
            "from_revision": 0,
            "from_treekem_epoch": 0,
            "current_state_hash": "00".repeat(32),
            "missing_prev_state_hash": null,
            "limit": 10,
        }))
        .expect("polyglot catchup");
        let polyglot_server_metadata = serde_json::to_vec(&serde_json::json!({
            "type": "file-offer",
            "transfer_id": "33333333-3333-4333-8333-333333333333",
            "filename": "metadata.bin",
            "size": 16,
            "sha256": "00",
            "chunk_size": crate::files::DEFAULT_CHUNK_SIZE,
            "total_chunks": 1,
            "event": "member_added",
            "group_id": "group-poly",
            "revision": 2,
            "actor": "aa".repeat(32),
            "agent_id": "bb".repeat(32),
        }))
        .expect("polyglot metadata");

        assert!(is_internal_plumbing_payload(&genuine_refusal));
        assert!(validator(&genuine_server_catchup));
        for polyglot in [
            &polyglot_refusal,
            &polyglot_server_catchup,
            &polyglot_server_metadata,
        ] {
            assert!(!is_internal_plumbing_payload(polyglot));
            assert!(!validator(polyglot));
        }

        // Send 2 genuine plumbing frames + 3 polyglots (5 total == stranger burst).
        for (req_byte, frame) in [
            (0x10u8, &genuine_refusal),
            (0x11u8, &genuine_server_catchup),
        ] {
            send_payload(
                &harness,
                &stranger,
                &stranger_machine,
                req_byte,
                DM_PROTOCOL_V1,
                frame.clone(),
            )
            .await;
            let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
                .await
                .expect("genuine plumbing delivered on gossip v1")
                .expect("stream open");
            assert_eq!(delivered.payload, *frame);
            assert_eq!(delivered.trust_decision, Some(TrustDecision::Unknown));
        }
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 0);

        let mut acks = watch_acks_to(&harness, &stranger).await;
        for (req_byte, polyglot) in [
            (0x20u8, &polyglot_refusal),
            (0x21u8, &polyglot_server_catchup),
            (0x22u8, &polyglot_server_metadata),
        ] {
            send_payload(
                &harness,
                &stranger,
                &stranger_machine,
                req_byte,
                DM_PROTOCOL_V1,
                polyglot.clone(),
            )
            .await;
            assert_eq!(
                next_ack_outcome(&mut acks).await,
                DmAckOutcome::RejectedByPolicy {
                    reason: DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
                }
            );
            assert!(
                harness.receiver.try_recv().is_none(),
                "polyglot file offer must be routed to gate_non_accepted_dm"
            );
        }
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 3);
    }

    #[tokio::test]
    async fn issue2470_pre_decrypt_rate_limit_drops_over_cap_without_affecting_trusted() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let stranger = test_keypair();
        let stranger_machine = MachineKeypair::generate().expect("stranger machine");
        let trusted = test_keypair();
        let trusted_machine = MachineKeypair::generate().expect("trusted machine");
        let (mut harness, _cache, _devices, _dm_requests, _hist) =
            setup_2470_harness(&local_owner, &stranger, &stranger_machine, None, true).await;
        harness
            .pipeline
            .contacts
            .write()
            .await
            .set_trust(&trusted.agent_id(), TrustLevel::Trusted);
        // Tight per-sender burst = 2, global burst = 2 so stranger saturates BOTH.
        harness.pipeline.stranger_rate_limiter = Arc::new(
            crate::dm_requests::DualTokenBucketLimiter::new(crate::dm_requests::RateLimitConfig {
                per_sender_per_sec: 0.0,
                per_sender_burst: 2.0,
                global_per_sec: 0.0,
                global_burst: 2.0,
                max_senders: 4,
            }),
        );

        // First 2 stranger DMs spend tokens and reach decrypt (then refused as ownerless).
        for i in 0..2u8 {
            send_payload(
                &harness,
                &stranger,
                &stranger_machine,
                0x70 + i,
                DM_PROTOCOL_V1,
                b"stranger within burst".to_vec(),
            )
            .await;
        }
        assert_eq!(
            harness
                .pipeline
                .decrypt_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            2
        );

        let mut stranger_acks = watch_acks_to(&harness, &stranger).await;
        for i in 2..4u8 {
            send_payload(
                &harness,
                &stranger,
                &stranger_machine,
                0x70 + i,
                DM_PROTOCOL_V1,
                b"stranger over cap".to_vec(),
            )
            .await;
        }
        assert_eq!(
            harness
                .pipeline
                .decrypt_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            2,
            "over-limit stranger frames must drop BEFORE KEM decrypt"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(150), stranger_acks.recv())
                .await
                .is_err(),
            "rate-limited stranger frames must drop silently with no ACK"
        );
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_stranger_rate_limited,
            2
        );

        let mut trusted_acks = watch_acks_to(&harness, &trusted).await;
        send_payload(
            &harness,
            &trusted,
            &trusted_machine,
            0x7F,
            DM_PROTOCOL_V1,
            b"trusted still passes".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut trusted_acks).await,
            DmAckOutcome::Accepted
        );
        let delivered = harness.receiver.try_recv().expect("trusted delivered");
        assert_eq!(delivered.payload, b"trusted still passes");
    }

    #[tokio::test]
    async fn issue2470_stranger_typed_share_grant_routes_post_decrypt_never_hits_queue_or_dm() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let stranger = test_keypair();
        let stranger_machine = MachineKeypair::generate().expect("stranger machine");
        let (mut harness, _cache, _devices, dm_requests, _hist) =
            setup_2470_harness(&local_owner, &stranger, &stranger_machine, None, true).await;

        let (grant_tx, mut grant_rx) = mpsc::channel(4);
        harness
            .pipeline
            .typed_payload_routes
            .push(DmTypedPayloadRoute {
                prefix: crate::share_grant::SHARE_GRANT_DM_PREFIX.to_vec(),
                sender: grant_tx,
                durable_completion: false,
                validator: None,
            });

        let now_secs = now_unix_ms() / 1000;
        let foreign_grant = crate::share_grant::ShareGrant::sign(
            &foreign_owner,
            [0x99; 32],
            crate::share_grant::Grantee::Agent(harness.recipient_agent_id),
            vec![stranger.agent_id()],
            vec![crate::share_grant::ShareCap::Dm],
            now_secs.saturating_sub(5),
            now_secs + 3_600,
        )
        .expect("foreign grant");
        let grant_payload = foreign_grant.to_dm_payload().expect("encode grant");

        send_payload(
            &harness,
            &stranger,
            &stranger_machine,
            0x81,
            DM_PROTOCOL_V1,
            grant_payload.clone(),
        )
        .await;

        let routed = grant_rx
            .try_recv()
            .expect("stranger ShareGrant must dispatch to typed route post-decrypt");
        assert_eq!(routed.payload, grant_payload);
        assert_eq!(routed.trust_decision, Some(TrustDecision::Unknown));
        assert!(harness.receiver.try_recv().is_none());
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 0);
    }

    #[tokio::test]
    async fn issue2470_verified_cert_from_peer_evidence_queues_when_discovery_cache_empty() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");
        let (mut harness, _discovery_cache, _devices, dm_requests, _hist) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;

        let now_ms = now_unix_ms();
        let foreign_cert =
            crate::identity::AgentCertificate::issue(&foreign_owner, &sender).expect("cert");
        let mut evidence_record =
            crate::peer_evidence::record_for_test(&sender, &sender_machine, now_ms, now_ms);
        evidence_record.certificate = Some(foreign_cert.to_storage_bytes().expect("cert bytes"));
        let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
            harness.recipient_agent_id,
            harness
                .pipeline
                .owner_trust
                .as_ref()
                .expect("owner_trust")
                .clone(),
            Arc::clone(&harness.pipeline.revocation_set),
        ));
        policy.set_groups(Arc::new(|_| Some(true)));
        let evidence_store = Arc::new(
            crate::peer_evidence::PeerEvidenceStore::open(
                harness._tempdir.path(),
                crate::peer_evidence::EvidenceConfig::default(),
                policy,
                now_ms,
            )
            .expect("open evidence store"),
        );
        evidence_store
            .ingest(
                evidence_record,
                crate::peer_evidence::IngestSource::Hello,
                now_ms,
            )
            .expect("ingest evidence");
        let (evidence_runtime, ready) =
            crate::peer_evidence::EvidenceRuntime::loading_store_for_test(evidence_store);
        ready.cancel();
        harness
            .pipeline
            .owner_trust
            .as_ref()
            .expect("owner_trust")
            .install_evidence(&evidence_runtime);

        let mut acks = watch_acks_to(&harness, &sender).await;
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0x91,
            DM_PROTOCOL_DURABLE_ACK,
            b"evidence-backed stranger dm".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks).await,
            DmAckOutcome::RejectedByPolicy {
                reason: DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
            }
        );
        assert!(harness.receiver.try_recv().is_none());
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 1);
    }

    #[tokio::test]
    async fn issue2470_per_owner_cap_withholds_v2_without_dedupe_entry() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");
        let (harness, discovery_cache, _devices, dm_requests, _hist) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;
        let cert = crate::identity::AgentCertificate::issue(&foreign_owner, &sender).expect("cert");
        discovery_cache.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(&sender, sender_machine.machine_id(), Some(cert)),
        );

        let now_ms = now_unix_ms();
        let owner_hex = hex::encode(foreign_owner.user_id().as_bytes());
        // Pre-fill 64 rows for `foreign_owner` across 4 distinct sibling agents.
        for sibling in 1..=4u8 {
            let sibling_hex = hex::encode([sibling; 32]);
            let mach_hex = hex::encode([sibling + 10; 32]);
            for i in 0..crate::dm_requests::MAX_PER_SENDER_REQUESTS as u8 {
                let mut req_id = [0u8; 16];
                req_id[0] = sibling;
                req_id[1] = i;
                dm_requests
                    .enqueue(
                        crate::dm_requests::NewDmRequest {
                            request_id: req_id,
                            sender_agent_id: sibling_hex.clone(),
                            sender_machine_id: mach_hex.clone(),
                            sender_user_id: owner_hex.clone(),
                            origin_authenticated: true,
                            sender_pubkey: vec![0xAA; 32],
                            payload: b"fill".to_vec(),
                            content_type: "text/plain".to_string(),
                            received_at_ms: now_ms + u64::from(sibling) * 100 + u64::from(i),
                            protocol_version: DM_PROTOCOL_DURABLE_ACK,
                        },
                        now_ms + u64::from(sibling) * 100 + u64::from(i),
                    )
                    .expect("fill");
            }
        }
        assert_eq!(
            dm_requests.count(now_ms + 1000).expect("count"),
            crate::dm_requests::MAX_PER_OWNER_REQUESTS
        );

        let mut acks = watch_acks_to(&harness, &sender).await;
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0xA1,
            DM_PROTOCOL_DURABLE_ACK,
            b"over per-owner cap".to_vec(),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(150), acks.recv())
                .await
                .is_err(),
            "per-owner cap must withhold v2 ACK silently"
        );
        assert!(
            harness
                .pipeline
                .cache
                .lookup(&crate::dm::DedupeKey::new(
                    *sender.agent_id().as_bytes(),
                    [0xA1; 16],
                ))
                .is_none(),
            "per-owner cap drop must not insert a dedupe cache entry"
        );
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_queue_dropped_cap,
            1
        );
    }

    #[tokio::test]
    async fn issue2470_v2_retry_after_accept_without_trust_replays_accepted_without_requeue() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");
        let (mut harness, discovery_cache, _devices, dm_requests, history_handle) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;
        let cert = crate::identity::AgentCertificate::issue(&foreign_owner, &sender).expect("cert");
        discovery_cache.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(&sender, sender_machine.machine_id(), Some(cert)),
        );

        // Simulate a request that was already accepted with `trust_sender=false`
        // (committed to history.db and deleted from dm_requests.db) before restart,
        // so the in-memory replay cache is cold and the sender is still Unknown.
        let payload = b"accepted once without trust".to_vec();
        let req_id = [0xB7; 16];
        let sender_hex = hex::encode(sender.agent_id().as_bytes());
        let record = crate::history::HistoryRecord {
            msg_id: crate::history::HistoryRecord::compute_msg_id(None, &payload),
            scope: crate::history::Scope::Dm(sender_hex.clone()),
            author_agent: Some(sender_hex.clone()),
            author_machine: Some(hex::encode(sender_machine.machine_id().as_bytes())),
            author_pubkey: Some(sender.public_key().0.to_vec()),
            sent_at_ms: i64::try_from(now_unix_ms()).unwrap_or(i64::MAX),
            seen_at_ms: i64::try_from(now_unix_ms()).unwrap_or(i64::MAX),
            direction: crate::history::Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload: payload.clone(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: Some(sender_hex),
            logical_request_id: Some(req_id),
        };
        history_handle
            .as_ref()
            .expect("history enabled")
            .handle()
            .record_committed(record)
            .await
            .expect("commit history");

        let mut acks = watch_acks_to(&harness, &sender).await;
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0xB7,
            DM_PROTOCOL_DURABLE_ACK,
            payload,
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks).await,
            DmAckOutcome::Accepted,
            "post-restart retry of an already-committed request must replay Accepted"
        );
        assert_eq!(
            dm_requests.count(now_unix_ms()).expect("count"),
            0,
            "already-committed retry must not re-queue into dm_requests.db"
        );
        assert!(
            harness.receiver.try_recv().is_none(),
            "already-committed retry from non-Trusted sender must not double-deliver live"
        );
    }

    #[tokio::test]
    async fn issue2470_contended_evidence_runtime_withholds_without_caching_refusal() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");
        let (harness, _discovery_cache, _devices, dm_requests, _hist) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;

        let now_ms = now_unix_ms();
        let foreign_cert =
            crate::identity::AgentCertificate::issue(&foreign_owner, &sender).expect("cert");
        let mut evidence_record =
            crate::peer_evidence::record_for_test(&sender, &sender_machine, now_ms, now_ms);
        evidence_record.certificate = Some(foreign_cert.to_storage_bytes().expect("cert bytes"));
        let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
            harness.recipient_agent_id,
            harness
                .pipeline
                .owner_trust
                .as_ref()
                .expect("owner_trust")
                .clone(),
            Arc::clone(&harness.pipeline.revocation_set),
        ));
        policy.set_groups(Arc::new(|_| Some(true)));
        let evidence_store = Arc::new(
            crate::peer_evidence::PeerEvidenceStore::open(
                harness._tempdir.path(),
                crate::peer_evidence::EvidenceConfig::default(),
                policy,
                now_ms,
            )
            .expect("open evidence store"),
        );
        evidence_store
            .ingest(
                evidence_record,
                crate::peer_evidence::IngestSource::Hello,
                now_ms,
            )
            .expect("ingest evidence");
        // Keep `ready` uncancelled so `try_usable` returns `Err(())` (Busy).
        let (evidence_runtime, ready) =
            crate::peer_evidence::EvidenceRuntime::loading_store_for_test(evidence_store);
        harness
            .pipeline
            .owner_trust
            .as_ref()
            .expect("owner_trust")
            .install_evidence(&evidence_runtime);

        let mut acks = watch_acks_to(&harness, &sender).await;
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0xC8,
            DM_PROTOCOL_DURABLE_ACK,
            b"arrived while evidence busy".to_vec(),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(150), acks.recv())
                .await
                .is_err(),
            "Busy evidence runtime must withhold ACK rather than refuse as unverified"
        );
        assert!(
            harness
                .pipeline
                .cache
                .lookup(&crate::dm::DedupeKey::new(
                    *sender.agent_id().as_bytes(),
                    [0xC8; 16],
                ))
                .is_none(),
            "Busy evidence runtime must not poison the dedupe cache"
        );

        // Once the evidence runtime finishes loading, the sender's retry queues cleanly.
        ready.cancel();
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0xC8,
            DM_PROTOCOL_DURABLE_ACK,
            b"arrived while evidence busy".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks).await,
            DmAckOutcome::RejectedByPolicy {
                reason: DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
            }
        );
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 1);
    }

    #[tokio::test]
    async fn issue2470_busy_evidence_does_not_drop_trusted_revocation_push_or_plumbing_but_withholds_share_grant(
    ) {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let trusted_sender = test_keypair();
        let trusted_machine = MachineKeypair::generate().expect("trusted machine");
        let same_owner_sender = test_keypair();
        let same_owner_machine = MachineKeypair::generate().expect("same owner machine");
        let stranger = test_keypair();
        let stranger_machine = MachineKeypair::generate().expect("stranger machine");

        let (mut harness, _discovery_cache, devices, _dm_requests, history_handle) =
            setup_2470_harness(&local_owner, &stranger, &stranger_machine, None, true).await;

        harness
            .pipeline
            .contacts
            .write()
            .await
            .set_trust(&trusted_sender.agent_id(), TrustLevel::Trusted);

        let now_ms = now_unix_ms();
        let enrollment = crate::owner_sync::OwnerEnrollment::sign(
            same_owner_machine.machine_id(),
            &local_owner,
            now_ms.saturating_sub(1_000),
            None,
        )
        .expect("enroll");
        devices.enroll(enrollment).await.expect("enroll");

        let same_owner_cert =
            crate::identity::AgentCertificate::issue(&local_owner, &same_owner_sender)
                .expect("cert");
        let mut evidence_record = crate::peer_evidence::record_for_test(
            &same_owner_sender,
            &same_owner_machine,
            now_ms,
            now_ms,
        );
        evidence_record.certificate = Some(same_owner_cert.to_storage_bytes().expect("cert bytes"));
        let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
            harness.recipient_agent_id,
            harness
                .pipeline
                .owner_trust
                .as_ref()
                .expect("owner_trust")
                .clone(),
            Arc::clone(&harness.pipeline.revocation_set),
        ));
        policy.set_groups(Arc::new(|_| Some(true)));
        let evidence_store = Arc::new(
            crate::peer_evidence::PeerEvidenceStore::open(
                harness._tempdir.path(),
                crate::peer_evidence::EvidenceConfig::default(),
                policy,
                now_ms,
            )
            .expect("open evidence store"),
        );
        evidence_store
            .ingest(
                evidence_record,
                crate::peer_evidence::IngestSource::Hello,
                now_ms,
            )
            .expect("ingest evidence");
        let (evidence_runtime, ready) =
            crate::peer_evidence::EvidenceRuntime::loading_store_for_test(evidence_store);
        harness
            .pipeline
            .owner_trust
            .as_ref()
            .expect("owner_trust")
            .install_evidence(&evidence_runtime);

        let (rev_tx, mut rev_rx) = mpsc::channel(4);
        harness
            .pipeline
            .typed_payload_routes
            .push(DmTypedPayloadRoute {
                prefix: crate::revocation_push::GRANT_REVOCATION_PUSH_PREFIX.to_vec(),
                sender: rev_tx,
                durable_completion: false,
                validator: None,
            });
        let (grant_tx, mut grant_rx) = mpsc::channel(4);
        harness
            .pipeline
            .typed_payload_routes
            .push(DmTypedPayloadRoute {
                prefix: crate::share_grant::SHARE_GRANT_DM_PREFIX.to_vec(),
                sender: grant_tx,
                durable_completion: true,
                validator: None,
            });

        // 1. Trusted contact DM delivers immediately despite Busy evidence.
        let mut trusted_acks = watch_acks_to(&harness, &trusted_sender).await;
        send_payload(
            &harness,
            &trusted_sender,
            &trusted_machine,
            0xD1,
            DM_PROTOCOL_DURABLE_ACK,
            b"trusted during busy".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut trusted_acks).await,
            DmAckOutcome::Accepted
        );
        let delivered = harness.receiver.try_recv().expect("trusted delivered");
        assert_eq!(delivered.payload, b"trusted during busy");

        // 2. RevocationPush typed route from a stranger delivers despite Busy evidence.
        let mut rev_payload = crate::revocation_push::GRANT_REVOCATION_PUSH_PREFIX.to_vec();
        rev_payload.extend_from_slice(b"push-body");
        send_payload(
            &harness,
            &stranger,
            &stranger_machine,
            0xD2,
            DM_PROTOCOL_V1,
            rev_payload.clone(),
        )
        .await;
        let routed_rev = rev_rx
            .try_recv()
            .expect("RevocationPush must not be dropped on Busy evidence");
        assert_eq!(routed_rev.payload, rev_payload);

        // 3. Valid v1 internal plumbing from a stranger delivers despite Busy evidence
        //    without entering history.db.
        let handoff = crate::groups::eviction::EvictionHandoffV1 {
            stable_group_id: "g-busy".to_string(),
            target: [1; 32],
            observed_parent_head: "h1".to_string(),
            revocation_records: Vec::new(),
            self_leave_commit: Some("h1".to_string()),
            expired_certificate: None,
            renewed_certificate: None,
        };
        let handoff_bytes = crate::groups::eviction::encode_handoff(&handoff).expect("encode");
        send_payload(
            &harness,
            &stranger,
            &stranger_machine,
            0xD3,
            DM_PROTOCOL_V1,
            handoff_bytes.clone(),
        )
        .await;
        let delivered_plumbing = harness
            .receiver
            .try_recv()
            .expect("v1 internal plumbing must not be dropped on Busy evidence");
        assert_eq!(delivered_plumbing.payload, handoff_bytes);
        assert_eq!(
            delivered_plumbing.trust_decision,
            Some(TrustDecision::Unknown)
        );
        let history_rows = history_handle
            .as_ref()
            .expect("history")
            .handle()
            .store()
            .query(&crate::history::HistoryQuery::default())
            .expect("query");
        assert_eq!(
            history_rows.len(),
            1,
            "only the Trusted DM enters history.db; Busy plumbing must not"
        );

        let mut grant_payload = crate::share_grant::SHARE_GRANT_DM_PREFIX.to_vec();
        grant_payload.extend_from_slice(b"grant-body");
        send_payload(
            &harness,
            &same_owner_sender,
            &same_owner_machine,
            0xD4,
            DM_PROTOCOL_DURABLE_ACK,
            grant_payload.clone(),
        )
        .await;
        assert!(
            grant_rx.try_recv().is_err(),
            "ShareGrant must withhold while evidence runtime is !ready_now()"
        );

        ready.cancel();
        let grant_task = tokio::spawn(async move {
            let received = grant_rx
                .recv()
                .await
                .expect("ShareGrant delivered once evidence is ready");
            let td = received.trust_decision;
            if let Some(tx) = received.completion {
                let _ = tx.send(Ok(DmTypedPayloadCompletion::Inserted));
            }
            td
        });
        send_payload(
            &harness,
            &same_owner_sender,
            &same_owner_machine,
            0xD4,
            DM_PROTOCOL_DURABLE_ACK,
            grant_payload,
        )
        .await;
        let routed_td = tokio::time::timeout(Duration::from_secs(2), grant_task)
            .await
            .expect("grant task finished")
            .expect("join");
        assert_eq!(
            routed_td,
            Some(TrustDecision::Accept),
            "same-owner ShareGrant must resolve to Accept once evidence finishes loading"
        );
    }

    #[tokio::test]
    async fn issue2470_v2_non_accept_plumbing_withholds_no_durable_representation() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let stranger = test_keypair();
        let stranger_machine = MachineKeypair::generate().expect("stranger machine");
        let (mut harness, _discovery_cache, _devices, dm_requests, history_handle) =
            setup_2470_harness(&local_owner, &stranger, &stranger_machine, None, true).await;

        let handoff = crate::groups::eviction::EvictionHandoffV1 {
            stable_group_id: "g-v2".to_string(),
            target: [2; 32],
            observed_parent_head: "h2".to_string(),
            revocation_records: Vec::new(),
            self_leave_commit: Some("h2".to_string()),
            expired_certificate: None,
            renewed_certificate: None,
        };
        let handoff_bytes = crate::groups::eviction::encode_handoff(&handoff).expect("encode");

        let mut acks = watch_acks_to(&harness, &stranger).await;
        send_payload(
            &harness,
            &stranger,
            &stranger_machine,
            0xE1,
            DM_PROTOCOL_DURABLE_ACK,
            handoff_bytes,
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(150), acks.recv())
                .await
                .is_err(),
            "v2 non-Accept unpersisted plumbing must withhold ACK rather than emit durable Accepted"
        );
        assert!(
            harness
                .pipeline
                .cache
                .lookup(&crate::dm::DedupeKey::new(
                    *stranger.agent_id().as_bytes(),
                    [0xE1; 16],
                ))
                .is_none(),
            "withheld v2 plumbing must not populate durable replay cache"
        );
        assert!(harness.receiver.try_recv().is_none());
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 0);
        assert!(history_handle
            .as_ref()
            .expect("history")
            .handle()
            .store()
            .query(&crate::history::HistoryQuery::default())
            .expect("query")
            .is_empty());
    }

    #[tokio::test]
    async fn issue2470_group_authority_probe_exempts_pending_join_and_open_join_admin_pre_decrypt()
    {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let admin = test_keypair();
        let admin_machine = MachineKeypair::generate().expect("admin machine");
        let flooder = test_keypair();
        let flooder_machine = MachineKeypair::generate().expect("flooder machine");

        let (mut harness, discovery_cache, _devices, dm_requests, _hist) =
            setup_2470_harness(&local_owner, &admin, &admin_machine, None, true).await;
        let cert = crate::identity::AgentCertificate::issue(&foreign_owner, &admin).expect("cert");
        discovery_cache.write().await.insert(
            admin.agent_id(),
            make_discovered_agent(&admin, admin_machine.machine_id(), Some(cert)),
        );
        harness.pipeline.plumbing_validator = Some(Arc::new(|payload| {
            payload.first() == Some(&b'{')
                && serde_json::from_slice::<serde_json::Value>(payload)
                    .ok()
                    .and_then(|v| {
                        let t = v.get("type")?.as_str()?;
                        let _ = v.get("welcome_id")?.as_str()?;
                        let _ = v.get("sequence")?.as_u64()?;
                        let _ = v.get("data")?.as_str()?;
                        Some(t == "chunk")
                    })
                    .unwrap_or(false)
        }));
        let admin_id = admin.agent_id();
        // Install group_authority_probe only (NOT relationship_probe / #1659 standing).
        harness
            .pipeline
            .authenticated_machine_bindings
            .write()
            .await
            .install_group_authority_probe(AttributionRelationshipProbe::from_fn(move |agent| {
                agent == admin_id
            }));

        // Saturate global stranger rate-limit bucket (burst 30) with flooders.
        for s in 0..8u8 {
            let f = test_keypair();
            let fm = MachineKeypair::generate().expect("fm");
            for i in 0..5u8 {
                send_payload(
                    &harness,
                    &f,
                    &fm,
                    s.wrapping_mul(10).wrapping_add(i),
                    DM_PROTOCOL_V1,
                    b"flood".to_vec(),
                )
                .await;
            }
        }
        send_payload(
            &harness,
            &flooder,
            &flooder_machine,
            0xFE,
            DM_PROTOCOL_V1,
            b"flooder dropped".to_vec(),
        )
        .await;
        assert!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_stranger_rate_limited
                >= 1
        );

        // Multi-chunk (>5) welcome burst from the non-contact group authority passes
        // pre-decrypt at line rate despite the saturated global stranger bucket.
        for seq in 0..8u64 {
            let chunk = serde_json::to_vec(&serde_json::json!({
                "type": "chunk",
                "welcome_id": "w-open-join",
                "sequence": seq,
                "data": "AAAA",
            }))
            .expect("chunk");
            send_payload(
                &harness,
                &admin,
                &admin_machine,
                0x60 + seq as u8,
                DM_PROTOCOL_V1,
                chunk.clone(),
            )
            .await;
            let delivered = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
                .await
                .expect("authority welcome chunk delivered")
                .expect("stream open");
            assert_eq!(delivered.payload, chunk);
        }

        send_payload(
            &harness,
            &admin,
            &admin_machine,
            0x70,
            DM_PROTOCOL_V1,
            b"plain text from group admin".to_vec(),
        )
        .await;
        assert!(harness.receiver.try_recv().is_none());
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 1);
    }

    #[tokio::test]
    async fn issue2470_trusted_demoted_between_phase_a_and_b_with_busy_evidence_withholds_v1_and_v2(
    ) {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");
        let (mut harness, _discovery_cache, _devices, dm_requests, history_handle) =
            setup_2470_harness(
                &local_owner,
                &sender,
                &sender_machine,
                Some(TrustLevel::Trusted),
                true,
            )
            .await;

        harness.pipeline.stranger_rate_limiter = Arc::new(
            crate::dm_requests::DualTokenBucketLimiter::new(crate::dm_requests::RateLimitConfig {
                per_sender_per_sec: 0.0,
                per_sender_burst: 0.0,
                global_per_sec: 0.0,
                global_burst: 0.0,
                max_senders: 4,
            }),
        );

        let now_ms = now_unix_ms();
        let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
            harness.recipient_agent_id,
            harness
                .pipeline
                .owner_trust
                .as_ref()
                .expect("owner_trust")
                .clone(),
            Arc::clone(&harness.pipeline.revocation_set),
        ));
        let evidence_store = Arc::new(
            crate::peer_evidence::PeerEvidenceStore::open(
                harness._tempdir.path(),
                crate::peer_evidence::EvidenceConfig::default(),
                policy,
                now_ms,
            )
            .expect("open evidence store"),
        );
        let (evidence_runtime, _ready) =
            crate::peer_evidence::EvidenceRuntime::loading_store_for_test(evidence_store);
        harness
            .pipeline
            .owner_trust
            .as_ref()
            .expect("owner_trust")
            .install_evidence(&evidence_runtime);

        let mut acks = watch_acks_to(&harness, &sender).await;
        let cases = [
            (DM_PROTOCOL_V1, 0xF1u8, None),
            (DM_PROTOCOL_DURABLE_ACK, 0xF2u8, Some(TrustLevel::Known)),
        ];
        for (idx, (proto, req_byte, demoted)) in cases.into_iter().enumerate() {
            harness
                .pipeline
                .contacts
                .write()
                .await
                .set_trust(&sender.agent_id(), TrustLevel::Trusted);
            let mut env = craft_unsigned_payload_envelope_versioned(
                &harness,
                &sender,
                sender_machine.machine_id(),
                req_byte,
                proto,
                format!("demoted-during-busy-{idx}").into_bytes(),
            );
            sign_envelope_with_agent(&mut env, &sender);
            let dm_payload = match &env.body {
                DmBody::Payload(p) => p.clone(),
                DmBody::Ack(_) => panic!("expected payload body"),
            };

            let bind_guard = harness
                .pipeline
                .authenticated_machine_bindings
                .write()
                .await;
            let pipeline = harness.pipeline.clone();
            let sender_machine_id = sender_machine.machine_id();
            let sender_pubkey = sender.public_key().0.to_vec();
            let task = tokio::spawn(async move {
                pipeline
                    .handle_payload(
                        env,
                        dm_payload,
                        sender_machine_id,
                        PayloadOrigin::FreshAttestation,
                        sender_pubkey,
                        false,
                    )
                    .await;
            });
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            {
                let mut contacts = harness.pipeline.contacts.write().await;
                contacts.remove(&sender.agent_id());
                if let Some(level) = demoted {
                    contacts.set_trust(&sender.agent_id(), level);
                }
            }
            drop(bind_guard);
            task.await.expect("handle_payload join");

            assert_eq!(
                harness
                    .pipeline
                    .decrypt_attempts
                    .load(std::sync::atomic::Ordering::Relaxed),
                (idx + 1) as u64,
                "Phase A must have snapshotted Trusted before demotion"
            );
            assert!(
                harness.receiver.try_recv().is_none(),
                "demoted sender with Busy evidence must not reach live subscribers (proto={proto})"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(120), acks.recv())
                    .await
                    .is_err(),
                "demoted sender with Busy evidence must not receive any ACK (proto={proto})"
            );
            assert!(
                harness
                    .pipeline
                    .cache
                    .lookup(&crate::dm::DedupeKey::new(
                        *sender.agent_id().as_bytes(),
                        [req_byte; 16],
                    ))
                    .is_none(),
                "withheld Busy frame must not populate dedupe cache (proto={proto})"
            );
        }

        let mut env = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            sender_machine.machine_id(),
            0xF3,
            DM_PROTOCOL_DURABLE_ACK,
            b"stale-accept-clamped".to_vec(),
        );
        sign_envelope_with_agent(&mut env, &sender);
        let outcome = harness
            .pipeline
            .handle_payload_durable_with_busy(
                env,
                b"stale-accept-clamped".to_vec(),
                DmAdmission::busy(TrustDecision::Unknown),
                sender_machine.machine_id(),
                true,
                sender.public_key().0.to_vec(),
                false,
            )
            .await;
        assert_eq!(outcome, DurableAckDecision::Withheld("evidence_busy"));
        assert!(harness.receiver.try_recv().is_none());
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 0);
        assert!(history_handle
            .as_ref()
            .expect("history")
            .handle()
            .store()
            .query(&crate::history::HistoryQuery::default())
            .expect("query")
            .is_empty());
    }

    #[tokio::test]
    async fn same_owner_autolink_first_dm_accepted_without_enrollment_v1_and_v2() {
        let owner = crate::identity::UserKeypair::generate().expect("owner");
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");
        let (mut harness, discovery_cache, devices, dm_requests, _hist) =
            setup_2470_harness(&owner, &sender, &sender_machine, None, true).await;

        assert!(
            !devices
                .is_enrolled(&sender_machine.machine_id(), &owner.user_id())
                .await,
            "precondition: sender machine is NOT enrolled"
        );
        let cert = crate::identity::AgentCertificate::issue(&owner, &sender).expect("cert");
        discovery_cache.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(&sender, sender_machine.machine_id(), Some(cert)),
        );

        // Exhaust stranger rate limiter completely to prove same-owner cert bypasses it.
        harness.pipeline.stranger_rate_limiter = Arc::new(
            crate::dm_requests::DualTokenBucketLimiter::new(crate::dm_requests::RateLimitConfig {
                per_sender_per_sec: 0.0,
                per_sender_burst: 0.0,
                global_per_sec: 0.0,
                global_burst: 0.0,
                max_senders: 4,
            }),
        );

        let mut acks = watch_acks_to(&harness, &sender).await;
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0xE1,
            DM_PROTOCOL_DURABLE_ACK,
            b"first same-owner v2".to_vec(),
        )
        .await;
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        let delivered_v2 = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("v2 delivered")
            .expect("stream open");
        assert_eq!(delivered_v2.payload, b"first same-owner v2");
        assert_eq!(delivered_v2.trust_decision, Some(TrustDecision::Accept));

        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0xE2,
            DM_PROTOCOL_V1,
            b"first same-owner v1".to_vec(),
        )
        .await;
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        let delivered_v1 = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("v1 delivered")
            .expect("stream open");
        assert_eq!(delivered_v1.payload, b"first same-owner v1");
        assert_eq!(delivered_v1.trust_decision, Some(TrustDecision::Accept));
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 0);
    }

    #[tokio::test]
    async fn same_owner_autolink_cert_only_receiver_accepts_same_owner_dm_and_rejects_expired_local_cert(
    ) {
        let owner = crate::identity::UserKeypair::generate().expect("owner");
        let local_agent = test_keypair();
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");
        let (mut harness, discovery_cache, _devices, dm_requests, _hist) =
            setup_2470_harness(&owner, &sender, &sender_machine, None, true).await;

        let valid_local_cert =
            crate::identity::AgentCertificate::issue(&owner, &local_agent).expect("local cert");
        let cert_only_trust = crate::owner_trust::OwnerTrust::new(
            None,
            Arc::clone(&harness.pipeline.authenticated_machine_bindings),
        );
        cert_only_trust.install_local_owner_cert(valid_local_cert);
        harness.pipeline.owner_trust = Some(cert_only_trust.clone());

        let sender_cert = crate::identity::AgentCertificate::issue(&owner, &sender).expect("cert");
        discovery_cache.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(&sender, sender_machine.machine_id(), Some(sender_cert)),
        );

        let mut acks = watch_acks_to(&harness, &sender).await;
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0xE3,
            DM_PROTOCOL_DURABLE_ACK,
            b"to cert-only daemon".to_vec(),
        )
        .await;
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        assert!(harness.receiver.try_recv().is_some());
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 0);

        // Expired local agent.cert must stop accepting same-owner DMs.
        let expired_local_cert =
            crate::identity::AgentCertificate::issue_with_expiry(&owner, &local_agent, Some(1))
                .expect("expired local cert");
        cert_only_trust.install_local_owner_cert(expired_local_cert);
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0xE4,
            DM_PROTOCOL_DURABLE_ACK,
            b"expired local cert".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks).await,
            DmAckOutcome::RejectedByPolicy {
                reason: DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
            }
        );
        assert!(harness.receiver.try_recv().is_none());
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 1);
    }

    #[tokio::test]
    async fn same_owner_autolink_foreign_gated_and_blocked_tombstoned_unattested_same_owner_rejected(
    ) {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");

        // 1. Foreign valid cert -> queued_pending_approval.
        let (mut h_foreign, cache_f, _dev_f, reqs_f, _hist_f) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;
        let f_cert =
            crate::identity::AgentCertificate::issue(&foreign_owner, &sender).expect("f cert");
        cache_f.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(&sender, sender_machine.machine_id(), Some(f_cert)),
        );
        let mut acks_f = watch_acks_to(&h_foreign, &sender).await;
        send_payload(
            &h_foreign,
            &sender,
            &sender_machine,
            0xE5,
            DM_PROTOCOL_DURABLE_ACK,
            b"foreign dm".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks_f).await,
            DmAckOutcome::RejectedByPolicy {
                reason: DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
            }
        );
        assert!(h_foreign.receiver.try_recv().is_none());
        assert_eq!(reqs_f.count(now_unix_ms()).expect("count"), 1);

        // 2. Stranger without cert -> reject_unverified_sender.
        let (mut h_none, _cache_n, _dev_n, reqs_n, _hist_n) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;
        let mut acks_n = watch_acks_to(&h_none, &sender).await;
        send_payload(
            &h_none,
            &sender,
            &sender_machine,
            0xE6,
            DM_PROTOCOL_DURABLE_ACK,
            b"no cert dm".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks_n).await,
            DmAckOutcome::RejectedByPolicy {
                reason: DM_ACK_REASON_REJECT_UNVERIFIED_SENDER.to_string(),
            }
        );
        assert!(h_none.receiver.try_recv().is_none());
        assert_eq!(reqs_n.count(now_unix_ms()).expect("count"), 0);

        // 3. Blocked same-owner -> refused (RejectBlocked).
        let (mut h_blk, cache_b, _dev_b, reqs_b, _hist_b) = setup_2470_harness(
            &local_owner,
            &sender,
            &sender_machine,
            Some(TrustLevel::Blocked),
            true,
        )
        .await;
        let same_cert =
            crate::identity::AgentCertificate::issue(&local_owner, &sender).expect("same cert");
        cache_b.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(
                &sender,
                sender_machine.machine_id(),
                Some(same_cert.clone()),
            ),
        );
        let mut acks_b = watch_acks_to(&h_blk, &sender).await;
        send_payload(
            &h_blk,
            &sender,
            &sender_machine,
            0xE7,
            DM_PROTOCOL_DURABLE_ACK,
            b"blocked same-owner".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks_b).await,
            DmAckOutcome::RejectedByPolicy {
                reason: TrustDecision::RejectBlocked.to_string(),
            }
        );
        assert!(h_blk.receiver.try_recv().is_none());
        assert_eq!(reqs_b.count(now_unix_ms()).expect("count"), 0);

        // 3b. Pinned-machine mismatch on same-owner contact -> refused (RejectMachineMismatch).
        let (mut h_pin, cache_p, _dev_p, reqs_p, _hist_p) = setup_2470_harness(
            &local_owner,
            &sender,
            &sender_machine,
            Some(TrustLevel::Known),
            true,
        )
        .await;
        {
            let mut contacts = h_pin.pipeline.contacts.write().await;
            let pinned_machine = MachineId([0x99; 32]);
            contacts.add_machine(
                &sender.agent_id(),
                crate::contacts::MachineRecord::new(pinned_machine, None),
            );
            assert!(contacts.pin_machine(&sender.agent_id(), &pinned_machine));
        }
        cache_p.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(
                &sender,
                sender_machine.machine_id(),
                Some(same_cert.clone()),
            ),
        );
        let mut acks_p = watch_acks_to(&h_pin, &sender).await;
        send_payload(
            &h_pin,
            &sender,
            &sender_machine,
            0xEF,
            DM_PROTOCOL_DURABLE_ACK,
            b"pinned mismatch same-owner".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks_p).await,
            DmAckOutcome::RejectedByPolicy {
                reason: TrustDecision::RejectMachineMismatch.to_string(),
            }
        );
        assert!(h_pin.receiver.try_recv().is_none());
        assert_eq!(reqs_p.count(now_unix_ms()).expect("count"), 0);

        // 4. Tombstoned same-owner machine -> not accepted.
        let (mut h_tomb, cache_t, dev_t, _reqs_t, _hist_t) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;
        cache_t.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(
                &sender,
                sender_machine.machine_id(),
                Some(same_cert.clone()),
            ),
        );
        dev_t
            .unenroll(&sender_machine.machine_id())
            .await
            .expect("tombstone");
        let mut acks_t = watch_acks_to(&h_tomb, &sender).await;
        send_payload(
            &h_tomb,
            &sender,
            &sender_machine,
            0xE8,
            DM_PROTOCOL_DURABLE_ACK,
            b"tombstoned same-owner".to_vec(),
        )
        .await;
        assert_ne!(next_ack_outcome(&mut acks_t).await, DmAckOutcome::Accepted);
        assert!(h_tomb.receiver.try_recv().is_none());

        // 5. Unattested raw claim (no binding, no attestation, no evidence) -> not accepted.
        let (mut h_unatt, cache_u, _dev_u, _reqs_u, _hist_u) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;
        h_unatt
            .pipeline
            .authenticated_machine_bindings
            .write()
            .await
            .clear_for_test();
        cache_u.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(&sender, sender_machine.machine_id(), Some(same_cert)),
        );
        let mut acks_u = watch_acks_to(&h_unatt, &sender).await;
        send_payload(
            &h_unatt,
            &sender,
            &sender_machine,
            0xE9,
            DM_PROTOCOL_DURABLE_ACK,
            b"unattested same-owner".to_vec(),
        )
        .await;
        assert_ne!(next_ack_outcome(&mut acks_u).await, DmAckOutcome::Accepted);
        assert!(h_unatt.receiver.try_recv().is_none());
    }

    #[tokio::test]
    async fn same_owner_autolink_revoked_and_expired_same_owner_not_accepted() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");

        // 1. Expired same-owner cert -> refused (not accepted).
        let (mut h_exp, cache_e, _dev_e, _reqs_e, _hist_e) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;
        let exp_cert =
            crate::identity::AgentCertificate::issue_with_expiry(&local_owner, &sender, Some(1))
                .expect("expired cert");
        cache_e.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(&sender, sender_machine.machine_id(), Some(exp_cert)),
        );
        let mut acks_e = watch_acks_to(&h_exp, &sender).await;
        send_payload(
            &h_exp,
            &sender,
            &sender_machine,
            0xEA,
            DM_PROTOCOL_DURABLE_ACK,
            b"expired cert".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks_e).await,
            DmAckOutcome::RejectedByPolicy {
                reason: DM_ACK_REASON_REJECT_UNVERIFIED_SENDER.to_string(),
            }
        );
        assert!(h_exp.receiver.try_recv().is_none());

        // 2. Revoked agent, machine, and binding -> dropped/not accepted.
        let valid_cert =
            crate::identity::AgentCertificate::issue(&local_owner, &sender).expect("cert");
        for kind in 0..3u8 {
            let (mut h_rev, cache_r, _dev_r, _reqs_r, _hist_r) =
                setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;
            cache_r.write().await.insert(
                sender.agent_id(),
                make_discovered_agent(
                    &sender,
                    sender_machine.machine_id(),
                    Some(valid_cert.clone()),
                ),
            );
            let record = match kind {
                0 => crate::revocation::RevocationRecord::sign(
                    crate::revocation::RevokedSubject::Agent(sender.agent_id()),
                    sender.public_key(),
                    sender.secret_key(),
                    now_unix_ms() / 1000,
                    None,
                )
                .expect("agent rev"),
                1 => crate::revocation::RevocationRecord::sign(
                    crate::revocation::RevokedSubject::Machine(sender_machine.machine_id()),
                    sender_machine.public_key(),
                    sender_machine.secret_key(),
                    now_unix_ms() / 1000,
                    None,
                )
                .expect("machine rev"),
                _ => crate::revocation::RevocationRecord::sign(
                    crate::revocation::RevokedSubject::AgentMachineBinding(
                        crate::revocation::AgentMachineBinding {
                            agent: sender.agent_id(),
                            machine: sender_machine.machine_id(),
                            move_epoch: 1,
                        },
                    ),
                    local_owner.public_key(),
                    local_owner.secret_key(),
                    now_unix_ms() / 1000,
                    None,
                )
                .expect("binding rev"),
            };
            h_rev
                .pipeline
                .revocation_set
                .write()
                .await
                .verify_and_insert(record, Some(&valid_cert))
                .expect("insert rev");
            send_payload(
                &h_rev,
                &sender,
                &sender_machine,
                0xEB + kind,
                DM_PROTOCOL_DURABLE_ACK,
                b"revoked same-owner".to_vec(),
            )
            .await;
            assert!(
                h_rev.receiver.try_recv().is_none(),
                "revocation kind {kind} must never accept"
            );
        }

        // 3. Revocation resync hold -> dropped/not accepted.
        let (mut h_hold, cache_h, _dev_h, _reqs_h, _hist_h) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;
        cache_h.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(&sender, sender_machine.machine_id(), Some(valid_cert)),
        );
        *h_hold.pipeline.revocation_set.write().await =
            crate::revocation::RevocationSet::quarantined_carrier(
                crate::revocation::REVOCATION_CARRIER_V1,
            );
        send_payload(
            &h_hold,
            &sender,
            &sender_machine,
            0xED,
            DM_PROTOCOL_DURABLE_ACK,
            b"resync hold same-owner".to_vec(),
        )
        .await;
        assert!(h_hold.receiver.try_recv().is_none());
    }

    #[tokio::test]
    async fn same_owner_autolink_busy_evidence_withholds_ack_never_accepts() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");
        let (mut harness, _discovery_cache, _devices, dm_requests, _hist) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;

        let now_ms = now_unix_ms();
        let same_cert =
            crate::identity::AgentCertificate::issue(&local_owner, &sender).expect("cert");
        let mut evidence_record =
            crate::peer_evidence::record_for_test(&sender, &sender_machine, now_ms, now_ms);
        evidence_record.certificate = Some(same_cert.to_storage_bytes().expect("cert bytes"));
        let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
            harness.recipient_agent_id,
            harness
                .pipeline
                .owner_trust
                .as_ref()
                .expect("owner_trust")
                .clone(),
            Arc::clone(&harness.pipeline.revocation_set),
        ));
        policy.set_groups(Arc::new(|_| Some(true)));
        let evidence_store = Arc::new(
            crate::peer_evidence::PeerEvidenceStore::open(
                harness._tempdir.path(),
                crate::peer_evidence::EvidenceConfig::default(),
                policy,
                now_ms,
            )
            .expect("open evidence store"),
        );
        evidence_store
            .ingest(
                evidence_record,
                crate::peer_evidence::IngestSource::Hello,
                now_ms,
            )
            .expect("ingest evidence");
        let (evidence_runtime, ready) =
            crate::peer_evidence::EvidenceRuntime::loading_store_for_test(evidence_store);
        harness
            .pipeline
            .owner_trust
            .as_ref()
            .expect("owner_trust")
            .install_evidence(&evidence_runtime);

        let mut acks = watch_acks_to(&harness, &sender).await;
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0xEE,
            DM_PROTOCOL_DURABLE_ACK,
            b"same-owner busy".to_vec(),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(150), acks.recv())
                .await
                .is_err(),
            "Busy evidence runtime must withhold ACK rather than accept or refuse"
        );
        assert!(harness.receiver.try_recv().is_none());
        assert!(harness
            .pipeline
            .cache
            .lookup(&crate::dm::DedupeKey::new(
                *sender.agent_id().as_bytes(),
                [0xEE; 16],
            ))
            .is_none());

        ready.cancel();
        send_payload(
            &harness,
            &sender,
            &sender_machine,
            0xEE,
            DM_PROTOCOL_DURABLE_ACK,
            b"same-owner busy".to_vec(),
        )
        .await;
        assert_eq!(next_ack_outcome(&mut acks).await, DmAckOutcome::Accepted);
        assert!(harness.receiver.try_recv().is_some());
        assert_eq!(dm_requests.count(now_unix_ms()).expect("count"), 0);
    }

    #[tokio::test]
    async fn same_owner_autolink_spoofed_agent_without_binding_spends_stranger_tokens() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let sender = test_keypair();
        let spoofed_machine = MachineKeypair::generate().expect("spoofed machine");
        let (mut harness, discovery_cache, _devices, _dm_requests, _hist) =
            setup_2470_harness(&local_owner, &sender, &spoofed_machine, None, false).await;

        harness
            .pipeline
            .authenticated_machine_bindings
            .write()
            .await
            .clear_for_test();
        let cert = crate::identity::AgentCertificate::issue(&local_owner, &sender).expect("cert");
        discovery_cache.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(&sender, spoofed_machine.machine_id(), Some(cert)),
        );

        harness.pipeline.stranger_rate_limiter = Arc::new(
            crate::dm_requests::DualTokenBucketLimiter::new(crate::dm_requests::RateLimitConfig {
                per_sender_per_sec: 0.0,
                per_sender_burst: 0.0,
                global_per_sec: 0.0,
                global_burst: 0.0,
                max_senders: 4,
            }),
        );

        send_payload(
            &harness,
            &sender,
            &spoofed_machine,
            0xEF,
            DM_PROTOCOL_DURABLE_ACK,
            b"spoofed same-owner".to_vec(),
        )
        .await;

        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_stranger_rate_limited,
            1,
            "spoofed same-owner agent_id without binding or evidence must spend stranger tokens"
        );
        assert_eq!(
            harness
                .pipeline
                .decrypt_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "rate-limited frame must be dropped pre-decrypt"
        );
        assert!(harness.receiver.try_recv().is_none());

        // Exercise `origin_authenticated == true` with no binding.
        let mut auth_env = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            spoofed_machine.machine_id(),
            0xF0,
            DM_PROTOCOL_DURABLE_ACK,
            b"spoofed auth origin no binding".to_vec(),
        );
        sign_envelope_with_agent(&mut auth_env, &sender);
        harness
            .pipeline
            .handle_payload_with_wire_len(
                auth_env,
                spoofed_machine.machine_id(),
                PayloadOrigin::FreshAttestation,
                sender.public_key().0.to_vec(),
                false,
                128,
            )
            .await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_stranger_rate_limited,
            2,
            "origin_authenticated without binding must still spend stranger tokens"
        );
        assert_eq!(
            harness
                .pipeline
                .decrypt_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );

        // Exercise mismatched retained binding: agent bound to real_machine, frame claims spoofed_machine.
        let real_machine = MachineKeypair::generate().expect("real machine");
        record_authenticated_machine_binding(
            &harness.pipeline.authenticated_machine_bindings,
            sender.agent_id(),
            real_machine.machine_id(),
            now_unix_ms() / 1000,
        )
        .await;
        let mut mismatch_env = craft_unsigned_payload_envelope_versioned(
            &harness,
            &sender,
            spoofed_machine.machine_id(),
            0xF1,
            DM_PROTOCOL_DURABLE_ACK,
            b"spoofed auth origin mismatched binding".to_vec(),
        );
        sign_envelope_with_agent(&mut mismatch_env, &sender);
        harness
            .pipeline
            .handle_payload_with_wire_len(
                mismatch_env,
                spoofed_machine.machine_id(),
                PayloadOrigin::FreshAttestation,
                sender.public_key().0.to_vec(),
                false,
                128,
            )
            .await;
        assert_eq!(
            harness
                .pipeline
                .dm
                .diagnostics_snapshot()
                .stats
                .incoming_stranger_rate_limited,
            3,
            "mismatched retained binding must spend stranger tokens"
        );
        assert_eq!(
            harness
                .pipeline
                .decrypt_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }

    /// #2467: the receive pipeline records which lane carried each payload
    /// copy and which lane completed the DM (measure only).
    #[tokio::test]
    async fn issue2467_legacy_bus_delivery_lanes_recorded_by_pipeline() {
        let sender = test_keypair();
        let mut harness = make_inbox_harness(&sender, None, None).await;
        let machine = MachineId([0xC1; 32]);

        // DM 1: inbox copy first, then the same DM on the legacy bus.
        let inbox_first = payload_message(&harness, &sender, machine, 0xA1);
        harness
            .pipeline
            .handle_incoming(
                inbox_first.clone(),
                false,
                crate::dm::DmAckIngress::Subscription,
            )
            .await;
        harness
            .pipeline
            .handle_incoming(inbox_first, true, crate::dm::DmAckIngress::Subscription)
            .await;

        // DM 2: legacy bus copy only.
        let bus_only = payload_message(&harness, &sender, machine, 0xA2);
        harness
            .pipeline
            .handle_incoming(bus_only, true, crate::dm::DmAckIngress::Subscription)
            .await;

        let delivered_first = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("DM 1 delivered")
            .expect("delivery stream closed");
        let delivered_second =
            tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
                .await
                .expect("DM 2 delivered")
                .expect("delivery stream closed");
        assert_ne!(delivered_first.payload, Vec::<u8>::new());
        assert_ne!(delivered_second.payload, Vec::<u8>::new());

        let tracker = harness.pipeline.dm.legacy_bus_delivery_tracker();
        tracker.set_settle_window_for_test(Duration::from_millis(0));
        let s = harness.pipeline.dm.legacy_bus_delivery_snapshot();
        assert_eq!(s.payload_copies_inbox, 1, "{s:?}");
        assert_eq!(s.payload_copies_bus, 2, "{s:?}");
        assert_eq!(s.completed_on_inbox, 1, "{s:?}");
        assert_eq!(s.completed_on_bus, 1, "{s:?}");
        // DM 1 completed on the inbox and a bus copy also arrived.
        assert_eq!(s.bus_and_inbox, 1, "{s:?}");
        // DM 2 completed on the bus; the sender was seen on the inbox lane,
        // and the zero settle window settles it at once.
        assert_eq!(s.bus_only_settled, 1, "{s:?}");
        assert_eq!(s.bus_only_sender_inbox_observed, 1, "{s:?}");
        assert_eq!(s.per_peer.len(), 1, "{s:?}");
        assert_eq!(
            s.per_peer[0].sender,
            hex::encode(sender.agent_id().as_bytes())
        );
    }

    #[tokio::test]
    async fn issue2467_unverified_and_stranger_frames_do_not_poison_legacy_bus_tracker() {
        let trusted = test_keypair();
        let stranger = test_keypair();
        let mut harness = make_inbox_harness(&trusted, None, None).await;
        let machine = MachineId([0xC2; 32]);

        // Unsigned payload envelope from the trusted sender.
        let unsigned_env = craft_unsigned_payload_envelope(&harness, &trusted, machine, 0xB0);
        let unsigned_msg = wrap_in_pubsub(&harness, &trusted, &unsigned_env);
        harness
            .pipeline
            .handle_incoming(unsigned_msg, true, crate::dm::DmAckIngress::Subscription)
            .await;

        // Signed envelope whose sender_agent_id disagrees with pubsub_sender.
        let mut spoofed_env = craft_unsigned_payload_envelope(&harness, &trusted, machine, 0xB2);
        spoofed_env.sender_agent_id = [0xEE; 32];
        sign_envelope_with_agent(&mut spoofed_env, &trusted);
        let spoofed_msg = wrap_in_pubsub(&harness, &trusted, &spoofed_env);
        harness
            .pipeline
            .handle_incoming(spoofed_msg, true, crate::dm::DmAckIngress::Subscription)
            .await;

        // Properly signed payload from an untrusted stranger on both lanes.
        let stranger_msg = payload_message(&harness, &stranger, machine, 0xB3);
        harness
            .pipeline
            .handle_incoming(
                stranger_msg.clone(),
                false,
                crate::dm::DmAckIngress::Subscription,
            )
            .await;
        harness
            .pipeline
            .handle_incoming(stranger_msg, true, crate::dm::DmAckIngress::Subscription)
            .await;

        let s = harness.pipeline.dm.legacy_bus_delivery_snapshot();
        assert_eq!(s.payload_copies_inbox, 0, "{s:?}");
        assert_eq!(s.payload_copies_bus, 0, "{s:?}");
        assert_eq!(s.completed_on_inbox, 0, "{s:?}");
        assert_eq!(s.completed_on_bus, 0, "{s:?}");
        assert_eq!(s.tracked_dms, 0, "{s:?}");
        assert_eq!(s.tracked_senders, 0, "{s:?}");
        assert!(s.per_peer.is_empty(), "{s:?}");

        // Valid DM completes on the inbox; an unsigned duplicate on the legacy
        // bus must not increment payload_copies_bus or bus_and_inbox.
        let mut valid_env = craft_unsigned_payload_envelope(&harness, &trusted, machine, 0xB1);
        let forged_dup = wrap_in_pubsub(&harness, &trusted, &valid_env);
        sign_envelope_with_agent(&mut valid_env, &trusted);
        let valid_msg = wrap_in_pubsub(&harness, &trusted, &valid_env);
        harness
            .pipeline
            .handle_incoming(valid_msg, false, crate::dm::DmAckIngress::Subscription)
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), harness.receiver.recv())
            .await
            .expect("valid DM delivered")
            .expect("delivery stream open");
        harness
            .pipeline
            .handle_incoming(forged_dup, true, crate::dm::DmAckIngress::Subscription)
            .await;

        let after = harness.pipeline.dm.legacy_bus_delivery_snapshot();
        assert_eq!(after.payload_copies_inbox, 1, "{after:?}");
        assert_eq!(after.payload_copies_bus, 0, "{after:?}");
        assert_eq!(after.completed_on_inbox, 1, "{after:?}");
        assert_eq!(after.bus_and_inbox, 0, "{after:?}");
    }

    #[tokio::test]
    async fn issue2472_user_trust_dm_gate_allowed_blocked_removed_and_unverified() {
        let local_owner = crate::identity::UserKeypair::generate().expect("local owner");
        let foreign_owner = crate::identity::UserKeypair::generate().expect("foreign owner");
        let writer_machine = MachineKeypair::generate().expect("writer").machine_id();
        let sender = test_keypair();
        let sender_machine = MachineKeypair::generate().expect("sender machine");
        let valid_cert =
            crate::identity::AgentCertificate::issue(&foreign_owner, &sender).expect("cert");

        // 1. Allowed human + verified owner cert -> delivered directly (skips requests queue).
        let (mut h_allow, cache_a, dev_a, reqs_a, _hist_a) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;
        cache_a.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(
                &sender,
                sender_machine.machine_id(),
                Some(valid_cert.clone()),
            ),
        );
        dev_a
            .mint_user_trust(
                &crate::user_trust::UserTrustState::Allowed {
                    user_id: foreign_owner.user_id().0,
                    label: Some("Allowed".into()),
                    allowed_at_ms: 0,
                },
                &local_owner,
                writer_machine,
            )
            .await
            .expect("mint allow");
        let mut acks_a = watch_acks_to(&h_allow, &sender).await;
        send_payload(
            &h_allow,
            &sender,
            &sender_machine,
            0xC1,
            DM_PROTOCOL_DURABLE_ACK,
            b"allowed human dm".to_vec(),
        )
        .await;
        assert_eq!(next_ack_outcome(&mut acks_a).await, DmAckOutcome::Accepted);
        let delivered = tokio::time::timeout(Duration::from_secs(2), h_allow.receiver.recv())
            .await
            .expect("allowed human DM must be delivered")
            .expect("delivery stream open");
        assert_eq!(delivered.payload, b"allowed human dm");
        assert_eq!(delivered.trust_decision, Some(TrustDecision::Accept));
        assert_eq!(reqs_a.count(now_unix_ms()).expect("count"), 0);

        // 2. Blocked human beats a Trusted contact -> reject_blocked, not delivered, not queued.
        let (mut h_block, cache_b, dev_b, reqs_b, _hist_b) = setup_2470_harness(
            &local_owner,
            &sender,
            &sender_machine,
            Some(TrustLevel::Trusted),
            true,
        )
        .await;
        cache_b.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(
                &sender,
                sender_machine.machine_id(),
                Some(valid_cert.clone()),
            ),
        );
        dev_b
            .mint_user_trust(
                &crate::user_trust::UserTrustState::Blocked {
                    user_id: foreign_owner.user_id().0,
                    label: Some("Blocked".into()),
                    blocked_at_ms: 0,
                },
                &local_owner,
                writer_machine,
            )
            .await
            .expect("mint block");
        let mut acks_b = watch_acks_to(&h_block, &sender).await;
        send_payload(
            &h_block,
            &sender,
            &sender_machine,
            0xC2,
            DM_PROTOCOL_DURABLE_ACK,
            b"blocked human dm".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks_b).await,
            DmAckOutcome::RejectedByPolicy {
                reason: TrustDecision::RejectBlocked.to_string(),
            }
        );
        assert!(h_block.receiver.try_recv().is_none());
        assert_eq!(reqs_b.count(now_unix_ms()).expect("count"), 0);

        // 3. Removed tombstone falls through to per-agent trust (unknown -> queued_pending_approval,
        //    Trusted -> delivered).
        let (mut h_rem, cache_r, dev_r, reqs_r, _hist_r) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;
        cache_r.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(
                &sender,
                sender_machine.machine_id(),
                Some(valid_cert.clone()),
            ),
        );
        dev_r
            .mint_user_trust(
                &crate::user_trust::UserTrustState::Allowed {
                    user_id: foreign_owner.user_id().0,
                    label: None,
                    allowed_at_ms: 0,
                },
                &local_owner,
                writer_machine,
            )
            .await
            .expect("mint allow");
        dev_r
            .mint_user_trust(
                &crate::user_trust::UserTrustState::Removed {
                    user_id: foreign_owner.user_id().0,
                    deleted_at_ms: 0,
                },
                &local_owner,
                writer_machine,
            )
            .await
            .expect("mint removed");
        let mut acks_r = watch_acks_to(&h_rem, &sender).await;
        send_payload(
            &h_rem,
            &sender,
            &sender_machine,
            0xC3,
            DM_PROTOCOL_DURABLE_ACK,
            b"removed human unknown agent".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks_r).await,
            DmAckOutcome::RejectedByPolicy {
                reason: DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
            }
        );
        assert!(h_rem.receiver.try_recv().is_none());
        assert_eq!(reqs_r.count(now_unix_ms()).expect("count"), 1);

        // Promote to Trusted contact under Removed tombstone -> falls through to Trusted accept.
        h_rem
            .pipeline
            .contacts
            .write()
            .await
            .set_trust(&sender.agent_id(), TrustLevel::Trusted);
        send_payload(
            &h_rem,
            &sender,
            &sender_machine,
            0xC4,
            DM_PROTOCOL_DURABLE_ACK,
            b"removed human trusted agent".to_vec(),
        )
        .await;
        assert_eq!(next_ack_outcome(&mut acks_r).await, DmAckOutcome::Accepted);
        let delivered = tokio::time::timeout(Duration::from_secs(2), h_rem.receiver.recv())
            .await
            .expect("trusted agent under removed tombstone delivered")
            .expect("delivery stream open");
        assert_eq!(delivered.payload, b"removed human trusted agent");

        // 4. Unverified / missing owner cert must not bypass even when human is Allowed.
        let (mut h_unv, cache_u, dev_u, reqs_u, _hist_u) =
            setup_2470_harness(&local_owner, &sender, &sender_machine, None, true).await;
        dev_u
            .mint_user_trust(
                &crate::user_trust::UserTrustState::Allowed {
                    user_id: foreign_owner.user_id().0,
                    label: None,
                    allowed_at_ms: 0,
                },
                &local_owner,
                writer_machine,
            )
            .await
            .expect("mint allow");
        let mut acks_u = watch_acks_to(&h_unv, &sender).await;
        send_payload(
            &h_unv,
            &sender,
            &sender_machine,
            0xC5,
            DM_PROTOCOL_DURABLE_ACK,
            b"missing cert dm".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks_u).await,
            DmAckOutcome::RejectedByPolicy {
                reason: DM_ACK_REASON_REJECT_UNVERIFIED_SENDER.to_string(),
            }
        );
        assert!(h_unv.receiver.try_recv().is_none());
        assert_eq!(reqs_u.count(now_unix_ms()).expect("count"), 0);

        // Wrong-agent cert also must not bypass.
        let other_agent = test_keypair();
        let wrong_cert =
            crate::identity::AgentCertificate::issue(&foreign_owner, &other_agent).expect("cert");
        cache_u.write().await.insert(
            sender.agent_id(),
            make_discovered_agent(&sender, sender_machine.machine_id(), Some(wrong_cert)),
        );
        send_payload(
            &h_unv,
            &sender,
            &sender_machine,
            0xC6,
            DM_PROTOCOL_DURABLE_ACK,
            b"wrong cert dm".to_vec(),
        )
        .await;
        assert_eq!(
            next_ack_outcome(&mut acks_u).await,
            DmAckOutcome::RejectedByPolicy {
                reason: DM_ACK_REASON_REJECT_UNVERIFIED_SENDER.to_string(),
            }
        );
        assert!(h_unv.receiver.try_recv().is_none());
        assert_eq!(reqs_u.count(now_unix_ms()).expect("count"), 0);
    }
}
