//! #2475: sender standing of group message rows delivered to agents and riders.
//!
//! Open-join groups, groups with `read_access = public`, and groups with
//! `write_access = moderated_public` accept posts from strangers. Group
//! membership never raises DM trust, so a reader cannot tell an allowed
//! person's post from a stranger's by membership alone. Each group message
//! row delivered through `GET /rider/inbox`, `GET /rider/events`,
//! `GET /groups/:id/messages`, and the history reads therefore carries a
//! derived `sender_standing` so a harness can filter or ignore strangers.
//!
//! The tag is derived at read time from local trust state and never stored
//! or sent on the wire.

use super::publisher_policy::EVIDENCE_POLL;
#[cfg(test)]
use super::publisher_policy::EVIDENCE_WAIT;
use super::standing_cache::{Evaluated, StandingCache};
use super::state::AppState;
use crate::history::{HistoryRecord, Provenance, Scope};
use crate::identity::AgentId;
use crate::owner_trust::NonblockingEval;
use std::time::Duration;

/// Standing of a group message sender relative to the local owner, in
/// priority order (the first matching level wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::server) enum SenderStanding {
    /// The local daemon itself, or another agent of the local owner on an
    /// enrolled machine (owner trust, as the harness wake path decides it).
    SameOwner,
    /// A `Trusted` contact (the sender daemon or its rider sub-agent).
    Trusted,
    /// Holds an active DM `ShareGrant` from the local owner covering the
    /// reading rider (or the local daemon for owner reads).
    Grant,
    /// An agent of a human the owner allowed by `user_id`. Reserved for the
    /// per-human allow list (#2472), whose wire format is not yet agreed;
    /// until #2472 lands no row is tagged `allowed_human`.
    #[allow(dead_code)]
    AllowedHuman,
    /// Anyone else, including senders whose evidence could not be checked.
    Stranger,
}

impl SenderStanding {
    /// JSON spelling of the standing.
    pub(in crate::server) fn as_str(self) -> &'static str {
        match self {
            Self::SameOwner => "same_owner",
            Self::Trusted => "trusted",
            Self::Grant => "grant",
            Self::AllowedHuman => "allowed_human",
            Self::Stranger => "stranger",
        }
    }

    /// Picks the highest standing among the evaluated facts.
    fn classify(same_owner: bool, trusted: bool, grant: bool, allowed_human: bool) -> Self {
        if same_owner {
            Self::SameOwner
        } else if trusted {
            Self::Trusted
        } else if grant {
            Self::Grant
        } else if allowed_human {
            Self::AllowedHuman
        } else {
            Self::Stranger
        }
    }
}

/// The sender of a group history row: the signing daemon and, for a rider
/// send, the rider sub-agent named by verified rider provenance.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(in crate::server) struct GroupRowSender {
    pub daemon_hex: String,
    pub sub_hex: Option<String>,
    /// The row's author could not be tied to a verified signature, so the
    /// standing is `stranger` without consulting trust state.
    pub unverified: bool,
}

fn now_unix_secs() -> u64 {
    crate::dm::now_unix_ms() / 1_000
}

/// Rider provenance carried by a row.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RiderSub {
    /// The row carries no rider provenance: the daemon posted for itself.
    None,
    /// Rider provenance is present and verifies against the signing daemon
    /// and the group.
    Verified(String),
    /// Rider provenance is present but does not verify. The row must fail
    /// closed to `stranger` instead of falling back to the daemon sender.
    Failed,
}

fn check_rider_sub(
    rp: Option<&crate::groups::RiderProvenance>,
    daemon_hex: &str,
    gid: &str,
) -> RiderSub {
    let Some(rp) = rp else {
        return RiderSub::None;
    };
    match crate::groups::verify_rider_provenance(rp, daemon_hex, gid, false, now_unix_secs()) {
        Ok(sub) => RiderSub::Verified(sub.to_ascii_lowercase()),
        Err(_) => RiderSub::Failed,
    }
}

fn unverified_sender() -> GroupRowSender {
    GroupRowSender {
        daemon_hex: String::new(),
        sub_hex: None,
        unverified: true,
    }
}

fn secure_envelope(
    record: &HistoryRecord,
) -> Option<super::routes::named_groups::SecureGroupMessageEnvelope> {
    if record.provenance != Provenance::LocalAppDecrypt {
        return None;
    }
    serde_json::from_slice::<super::routes::named_groups::SecureGroupMessageEnvelope>(
        &record.payload,
    )
    .ok()
    .filter(|e| {
        e.version == 1
            && e.content_type == super::routes::named_groups::SECURE_GROUP_MSG_CONTENT_TYPE
    })
}

/// Sender of a group row. `None` for rows outside a group scope.
///
/// A public message counts only when its signature verifies and binds
/// `author_agent_id` to the signing key, and its rider provenance (if any)
/// verifies. A secure-envelope row counts only when it was decrypted locally
/// and its recorded author matches the envelope's authenticated sender.
/// Any other group row is reported as unverified and tagged `stranger`.
pub(in crate::server) fn group_row_sender(record: &HistoryRecord) -> Option<GroupRowSender> {
    let Scope::Group(gid) = &record.scope else {
        return None;
    };
    if let Some(artifact) = record.signed_artifact.as_deref() {
        if let Ok(msg) = crate::groups::GroupPublicMessage::decode_wire(artifact) {
            if msg.group_id == *gid
                && msg.body.as_bytes() == record.payload
                && msg.verify_signature().is_ok()
            {
                return Some(public_message_sender(&msg));
            }
            return Some(unverified_sender());
        }
    }
    if let Some(env) = secure_envelope(record) {
        let recorded = record.author_agent.as_deref().filter(|s| !s.is_empty());
        if recorded.is_some_and(|a| !a.eq_ignore_ascii_case(&env.sender_daemon_id)) {
            return Some(unverified_sender());
        }
        let sub_hex =
            match check_rider_sub(env.rider_provenance.as_ref(), &env.sender_daemon_id, gid) {
                RiderSub::None => None,
                RiderSub::Verified(sub) => Some(sub),
                RiderSub::Failed => return Some(unverified_sender()),
            };
        return Some(GroupRowSender {
            daemon_hex: env.sender_daemon_id.to_ascii_lowercase(),
            sub_hex,
            unverified: false,
        });
    }
    Some(unverified_sender())
}

/// Sender of a public group message; unverified when its signature does not
/// verify.
pub(in crate::server) fn public_message_sender(
    msg: &crate::groups::GroupPublicMessage,
) -> GroupRowSender {
    if msg.verify_signature().is_err() {
        return unverified_sender();
    }
    let sub_hex = match check_rider_sub(
        msg.rider_provenance.as_ref(),
        &msg.author_agent_id,
        &msg.group_id,
    ) {
        RiderSub::None => None,
        RiderSub::Verified(sub) => Some(sub),
        RiderSub::Failed => return unverified_sender(),
    };
    GroupRowSender {
        daemon_hex: msg.author_agent_id.to_ascii_lowercase(),
        sub_hex,
        unverified: false,
    }
}

/// Returns (refused, trusted) for one contact: refused when it is blocked,
/// revoked, or pinned to other machines (or its machine is unknown).
fn contact_standing(
    contacts: &crate::contacts::ContactStore,
    agent: &AgentId,
    machine: Option<&crate::identity::MachineId>,
) -> (bool, bool) {
    if contacts.is_revoked(agent) {
        return (true, false);
    }
    let Some(contact) = contacts.get(agent) else {
        return (false, false);
    };
    if contact.trust_level == crate::contacts::TrustLevel::Blocked {
        return (true, false);
    }
    if contact.identity_type == crate::contacts::IdentityType::Pinned {
        let pinned_ok = machine.is_some_and(|m| {
            contact
                .machines
                .iter()
                .any(|rec| rec.machine_id == *m && rec.pinned)
        });
        if !pinned_ok {
            return (true, false);
        }
    }
    (
        false,
        contact.trust_level == crate::contacts::TrustLevel::Trusted,
    )
}

/// Whether `machine`, or the binding of `daemon` or `sub` to it, is revoked.
fn machine_refused(
    revoked: &crate::revocation::RevocationSet,
    daemon: &AgentId,
    sub: Option<&AgentId>,
    machine: &crate::identity::MachineId,
) -> bool {
    revoked.is_machine_revoked(machine)
        || revoked.is_binding_revoked(daemon, machine)
        || sub.is_some_and(|sub| revoked.is_binding_revoked(sub, machine))
}

/// The machine an authority store names for `agent`, waiting at most `wait`
/// for an evidence store that is still loading after a start. `Busy` when it
/// stays busy.
async fn authority_machine(
    owner_trust: &crate::owner_trust::OwnerTrust,
    agent: &AgentId,
    wait: Duration,
) -> NonblockingEval<Option<crate::identity::MachineId>> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let machine = owner_trust.try_authority_machine(agent).await;
        let now = tokio::time::Instant::now();
        if matches!(machine, NonblockingEval::Done(_)) || now >= deadline {
            return machine;
        }
        tokio::time::sleep(EVIDENCE_POLL.min(deadline.saturating_duration_since(now))).await;
    }
}

/// Standing when no authority store names a machine for `daemon`.
///
/// A restart empties the authenticated bindings, and the evidence store does
/// not keep peers that are only contacts (ADR 0089). The machine records in
/// `contacts.json` do survive. They are not authority, so they can only keep
/// the owner's own `Trusted` decision, never give `same_owner` or `grant`,
/// and every recorded machine must pass the revocation and pin checks that
/// the live machine would. A contact with no machine record stays a stranger.
async fn standing_from_contact_records(
    contacts: &tokio::sync::RwLock<crate::contacts::ContactStore>,
    revoked: &tokio::sync::RwLock<crate::revocation::RevocationSet>,
    daemon: &AgentId,
    sub: Option<&AgentId>,
) -> SenderStanding {
    let author = sub.unwrap_or(daemon);
    let machines: Vec<crate::identity::MachineId> = {
        let contacts = contacts.read().await;
        let machines: Vec<_> = contacts
            .machines(daemon)
            .iter()
            .map(|record| record.machine_id)
            .collect();
        let trusted = !machines.is_empty()
            && machines.iter().all(|machine| {
                let (daemon_refused, _) = contact_standing(&contacts, daemon, Some(machine));
                let (_, author_trusted) = contact_standing(&contacts, author, Some(machine));
                !daemon_refused && author_trusted
            });
        if !trusted {
            return SenderStanding::Stranger;
        }
        machines
    };
    let revoked = revoked.read().await;
    if machines
        .iter()
        .any(|machine| machine_refused(&revoked, daemon, sub, machine))
    {
        return SenderStanding::Stranger;
    }
    SenderStanding::Trusted
}

/// Standing of `sender` as seen by `target` (a rider sub-agent, or the local
/// daemon for owner reads). Fails closed to `stranger` whenever evidence is
/// unavailable, busy, revoked, blocked, or pin-mismatched. The one exception
/// is a `Trusted` contact that no authority store names a machine for: see
/// [`standing_from_contact_records`].
///
/// Waits at most `wait` for an evidence store that is still loading. The
/// result is [`Evaluated::Transient`] when a busy read or a pending revocation
/// resync may have lowered it.
pub(in crate::server) async fn evaluate_sender_standing(
    state: &AppState,
    sender: &GroupRowSender,
    target: Option<&AgentId>,
    wait: Duration,
) -> Evaluated<SenderStanding> {
    if sender.unverified {
        return Evaluated::Definitive(SenderStanding::Stranger);
    }
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    if sender.daemon_hex == local_hex {
        return Evaluated::Definitive(SenderStanding::SameOwner);
    }
    let Ok(daemon) = super::parse_agent_id_hex(&sender.daemon_hex) else {
        return Evaluated::Definitive(SenderStanding::Stranger);
    };
    let sub = match sender.sub_hex.as_deref().filter(|s| !s.is_empty()) {
        Some(hex) => match super::parse_agent_id_hex(hex) {
            Ok(id) => Some(id),
            Err(_) => return Evaluated::Definitive(SenderStanding::Stranger),
        },
        None => None,
    };

    let owner_trust = state.agent.owner_trust();
    // Resolved first: it can wait, and the checks below must be current.
    let machine = authority_machine(owner_trust, &daemon, wait).await;

    let revoked_set = state.agent.revocation_set();
    {
        let r = revoked_set.read().await;
        if r.revocation_resync_required() {
            return Evaluated::Transient(SenderStanding::Stranger);
        }
        if r.is_agent_revoked(&daemon) || sub.is_some_and(|s| r.is_agent_revoked(&s)) {
            return Evaluated::Definitive(SenderStanding::Stranger);
        }
    }

    let contacts_lock = state.agent.contacts();
    let cache = state.agent.identity_discovery_cache();

    // Without any machine for the sender, machine and binding revocation
    // cannot be checked, so no raised standing is granted.
    let machine = match machine {
        NonblockingEval::Done(Some(machine)) => machine,
        NonblockingEval::Done(None) => {
            return Evaluated::Definitive(
                standing_from_contact_records(
                    contacts_lock.as_ref(),
                    revoked_set.as_ref(),
                    &daemon,
                    sub.as_ref(),
                )
                .await,
            );
        }
        NonblockingEval::Busy => return Evaluated::Transient(SenderStanding::Stranger),
    };
    let machine = Some(machine);
    if let Some(machine) = machine.as_ref() {
        let r = revoked_set.read().await;
        if machine_refused(&r, &daemon, sub.as_ref(), machine) {
            return Evaluated::Definitive(SenderStanding::Stranger);
        }
    }

    let trusted = {
        let contacts = contacts_lock.read().await;
        let (daemon_refused, daemon_trusted) =
            contact_standing(&contacts, &daemon, machine.as_ref());
        let (sub_refused, sub_trusted) = sub
            .map(|s| contact_standing(&contacts, &s, machine.as_ref()))
            .unwrap_or((false, false));
        if daemon_refused || sub_refused {
            return Evaluated::Definitive(SenderStanding::Stranger);
        }
        // A rider post is judged by the rider that posted it: a stranger
        // rider must not inherit `trusted` from the daemon that relayed it.
        if sub.is_some() {
            sub_trusted
        } else {
            daemon_trusted
        }
    };

    // Same owner: owner trust of the signing daemon, as the wake path decides.
    let mut same_owner = false;
    let mut busy = false;
    if let Some(machine) = machine.as_ref() {
        match owner_trust
            .evaluate_pair_nonblocking(
                contacts_lock.as_ref(),
                cache.as_ref(),
                revoked_set.as_ref(),
                &daemon,
                machine,
            )
            .await
        {
            NonblockingEval::Done(pair) => same_owner = pair.owner_trusted,
            NonblockingEval::Busy => busy = true,
        }
    }
    if same_owner {
        return Evaluated::Definitive(SenderStanding::SameOwner);
    }
    if trusted {
        return Evaluated::new(SenderStanding::Trusted, busy);
    }

    let mut grant = false;
    // No grant target (a rider whose id does not parse) means no grant match.
    if let (Some(target), Some(machine)) = (target, machine.as_ref()) {
        match owner_trust
            .grant_access_for_agent_nonblocking(
                contacts_lock.as_ref(),
                cache.as_ref(),
                revoked_set.as_ref(),
                &daemon,
                sub.as_ref(),
                target,
                machine,
            )
            .await
        {
            NonblockingEval::Done(eval) => grant = eval.access.dm,
            NonblockingEval::Busy => busy = true,
        }
    }
    // #2475: a rider post is judged by the rider that posted it. The grant
    // evaluation above matches a grant to the host daemon or to the rider,
    // so a stranger rider could otherwise inherit `grant` from its host
    // daemon's grant. Keep `grant` only when a DM grant names the rider.
    if grant {
        if let (Some(sub), Some(target)) = (sub.as_ref(), target) {
            match rider_holds_dm_grant(state, sub, target).await {
                NonblockingEval::Done(held) => grant = held,
                NonblockingEval::Busy => {
                    grant = false;
                    busy = true;
                }
            }
        }
    }
    // `allowed_human` waits on the per-human allow list (#2472).
    Evaluated::new(SenderStanding::classify(false, false, grant, false), busy)
}

/// One evaluation outside any page.
#[cfg(test)]
async fn sender_standing(
    state: &AppState,
    sender: &GroupRowSender,
    target: Option<&AgentId>,
) -> SenderStanding {
    evaluate_sender_standing(state, sender, target, EVIDENCE_WAIT)
        .await
        .into_inner()
}

/// Whether an active DM `ShareGrant` issued by the local owner and covering
/// `target` names `sub` as grantee, either directly (`Grantee::Agent`) or
/// through the owner that certified `sub` (`Grantee::User`). `false` when the
/// store is missing or the rider's certificate is unavailable, `Busy` when the
/// store read is contended or a revocation resync is pending.
async fn rider_holds_dm_grant(
    state: &AppState,
    sub: &AgentId,
    target: &AgentId,
) -> NonblockingEval<bool> {
    let owner_trust = state.agent.owner_trust();
    let Some(store) = owner_trust.share_grant_store() else {
        return NonblockingEval::Done(false);
    };
    let now = now_unix_secs();
    let deadline = tokio::time::Instant::now() + crate::share_grant::EVIDENCE_READ_BUDGET;
    let Ok(candidates) = store
        .candidates_for_agent_before(*target, now, deadline)
        .await
    else {
        return NonblockingEval::Busy;
    };
    let revoked_set = state.agent.revocation_set();
    let live: Vec<crate::share_grant::ShareGrant> = {
        let revoked = revoked_set.read().await;
        if revoked.revocation_resync_required() {
            return NonblockingEval::Busy;
        }
        candidates
            .into_iter()
            .filter(|g| {
                g.caps.contains(&crate::share_grant::ShareCap::Dm)
                    && !revoked.is_share_grant_revoked(&g.grant_id, &g.owner)
            })
            .collect()
    };
    let sub_cert = if live
        .iter()
        .any(|g| matches!(g.grantee, crate::share_grant::Grantee::User(_)))
    {
        state
            .agent
            .identity_discovery_cache()
            .read()
            .await
            .get(sub)
            .and_then(|entry| entry.agent_certificate.clone())
    } else {
        None
    };
    NonblockingEval::Done(live.iter().any(|g| match g.grantee {
        crate::share_grant::Grantee::Agent(agent) => agent == *sub,
        crate::share_grant::Grantee::User(user) => sub_cert.as_ref().is_some_and(|cert| {
            crate::owner_trust::certificate_chains_to_owner(&user, sub, cert, false, now)
        }),
    }))
}

/// Grant target for a read: the reading rider's sub-agent, or the local
/// daemon for owner reads. `None` when the actor is a rider whose id does
/// not parse: such a read matches no grant (fail closed) and never falls
/// back to the local daemon's grants.
pub(in crate::server) fn target_for_actor(
    state: &AppState,
    actor: &super::rider_auth::ActorContext,
) -> Option<AgentId> {
    match actor {
        super::rider_auth::ActorContext::Rider { sub_agent_id, .. } => {
            super::parse_agent_id_hex(sub_agent_id).ok()
        }
        super::rider_auth::ActorContext::Owner { .. } => Some(state.agent.agent_id()),
    }
}

fn insert_standing(item: &mut serde_json::Value, standing: SenderStanding) {
    if let Some(map) = item.as_object_mut() {
        map.insert(
            "sender_standing".to_string(),
            serde_json::Value::String(standing.as_str().to_string()),
        );
    }
}

/// Adds `sender_standing` to history rows in group scopes. `items[i]` must be
/// the JSON of `rows[i]`. A group row whose sender cannot be resolved is
/// tagged `stranger`.
pub(in crate::server) async fn tag_history_rows(
    state: &AppState,
    rows: &[crate::history::StoredRecord],
    items: &mut [serde_json::Value],
    target: Option<&AgentId>,
) {
    let mut cache = StandingCache::default();
    for (row, item) in rows.iter().zip(items.iter_mut()) {
        if !matches!(&row.record.scope, Scope::Group(_)) {
            continue;
        }
        let standing = match group_row_sender(&row.record) {
            Some(sender) => cache.sender_standing(state, &sender, target).await,
            None => SenderStanding::Stranger,
        };
        insert_standing(item, standing);
    }
}

/// Adds `sender_standing` to the single history row `item`.
pub(in crate::server) async fn tag_history_row(
    state: &AppState,
    row: &crate::history::StoredRecord,
    item: &mut serde_json::Value,
    target: Option<&AgentId>,
) {
    tag_history_rows(
        state,
        std::slice::from_ref(row),
        std::slice::from_mut(item),
        target,
    )
    .await;
}

/// Adds `sender_standing` to `GET /groups/:id/messages` items.
///
/// Each item is matched back to its message by `msg_id`, so the tag stays
/// on the right message even if an item failed to serialize. An item that
/// matches no message is tagged `stranger`.
pub(in crate::server) async fn tag_public_messages(
    state: &AppState,
    msgs: &[crate::groups::GroupPublicMessage],
    items: &mut [serde_json::Value],
    target: Option<&AgentId>,
) {
    let mut cache = StandingCache::default();
    let by_id: std::collections::HashMap<String, &crate::groups::GroupPublicMessage> =
        msgs.iter().map(|m| (m.msg_id(), m)).collect();
    for item in items.iter_mut() {
        let standing = match item
            .get("msg_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|id| by_id.get(id).copied())
        {
            Some(msg) => {
                let sender = public_message_sender(msg);
                cache.sender_standing(state, &sender, target).await
            }
            None => SenderStanding::Stranger,
        };
        insert_standing(item, standing);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standing_spellings_match_issue_2475() {
        assert_eq!(SenderStanding::SameOwner.as_str(), "same_owner");
        assert_eq!(SenderStanding::Trusted.as_str(), "trusted");
        assert_eq!(SenderStanding::Grant.as_str(), "grant");
        assert_eq!(SenderStanding::AllowedHuman.as_str(), "allowed_human");
        assert_eq!(SenderStanding::Stranger.as_str(), "stranger");
    }

    #[test]
    fn standing_priority_order_is_same_owner_trusted_grant_allowed_human_stranger() {
        use SenderStanding::*;
        assert_eq!(SenderStanding::classify(true, true, true, true), SameOwner);
        assert_eq!(SenderStanding::classify(false, true, true, true), Trusted);
        assert_eq!(SenderStanding::classify(false, false, true, true), Grant);
        assert_eq!(
            SenderStanding::classify(false, false, false, true),
            AllowedHuman
        );
        assert_eq!(
            SenderStanding::classify(false, false, false, false),
            Stranger
        );
    }
}

// ---------------------------------------------------------------------------
// #2475 standing evaluation tests.

#[cfg(test)]
mod issue2475_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::contacts::TrustLevel;
    use crate::identity::{
        AgentCertificate, AgentId, AgentKeypair, MachineId, MachineKeypair, UserKeypair,
    };
    use crate::server::routes::named_groups::tests::secure_endpoint_test_state_at;
    use crate::share_grant::{Grantee, ShareCap, ShareGrant, ShareGrantStore};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Rig {
        _dir: tempfile::TempDir,
        state: Arc<crate::server::state::AppState>,
        owner: UserKeypair,
        grants: Arc<ShareGrantStore>,
    }

    struct Peer {
        user: UserKeypair,
        daemon_kp: AgentKeypair,
        daemon_id: AgentId,
        daemon_hex: String,
        machine_id: MachineId,
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    impl Rig {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let data_dir = dir.path();
            let owner = UserKeypair::generate().unwrap();
            let (pub_bytes, sec_bytes) = owner.to_bytes();
            let agent = Arc::new(
                crate::Agent::builder()
                    .with_identity_dir(data_dir)
                    .with_machine_key(data_dir.join("machine.key"))
                    .with_agent_key(AgentKeypair::generate().unwrap())
                    .with_agent_cert_path(data_dir.join("agent.cert"))
                    .with_user_key(UserKeypair::from_bytes(&pub_bytes, &sec_bytes).unwrap())
                    .with_peer_cache_disabled()
                    .with_contact_store_path(data_dir.join("contacts.json"))
                    .build()
                    .await
                    .unwrap(),
            );
            let state = secure_endpoint_test_state_at(data_dir, agent)
                .await
                .unwrap();
            let grants = Arc::new(ShareGrantStore::in_memory(
                state.agent.agent_id(),
                Some(owner.user_id()),
            ));
            state
                .agent
                .owner_trust()
                .install_share_grant_store(Arc::clone(&grants));
            Self {
                _dir: dir,
                state,
                owner,
                grants,
            }
        }

        fn peer(&self) -> Peer {
            let user = UserKeypair::generate().unwrap();
            let daemon_kp = AgentKeypair::generate().unwrap();
            let daemon_id = daemon_kp.agent_id();
            let daemon_hex = hex::encode(daemon_id.as_bytes());
            let machine_id = MachineKeypair::generate().unwrap().machine_id();
            Peer {
                user,
                daemon_kp,
                daemon_id,
                daemon_hex,
                machine_id,
            }
        }

        async fn announce_and_bind(&self, peer: &Peer) {
            let now = now_secs();
            let cert = AgentCertificate::issue(&peer.user, &peer.daemon_kp).unwrap();
            let mut seen = crate::discovered_agent_fixture(0, now, &[], Some(peer.user.user_id()));
            seen.agent_id = peer.daemon_id;
            seen.machine_id = peer.machine_id;
            seen.agent_public_key = peer.daemon_kp.public_key().as_bytes().to_vec();
            seen.agent_certificate = Some(cert);
            self.state
                .agent
                .identity_discovery_cache()
                .write()
                .await
                .insert(peer.daemon_id, seen);
            crate::dm_inbox::record_authenticated_machine_binding(
                &self.state.agent.authenticated_machine_bindings(),
                peer.daemon_id,
                peer.machine_id,
                now,
            )
            .await;
        }

        async fn set_trust(&self, agent_id: AgentId, trust: TrustLevel) {
            self.state
                .agent
                .contacts()
                .write()
                .await
                .set_trust(&agent_id, trust);
        }

        async fn standing(&self, daemon_hex: &str) -> SenderStanding {
            let sender = GroupRowSender {
                daemon_hex: daemon_hex.to_ascii_lowercase(),
                sub_hex: None,
                unverified: false,
            };
            let target = self.state.agent.agent_id();
            sender_standing(&self.state, &sender, Some(&target)).await
        }
    }

    #[tokio::test]
    async fn issue2475_local_daemon_author_is_same_owner() {
        let rig = Rig::new().await;
        let local = hex::encode(rig.state.agent.agent_id().as_bytes());
        assert_eq!(rig.standing(&local).await, SenderStanding::SameOwner);
    }

    #[tokio::test]
    async fn issue2475_unknown_foreign_author_is_stranger() {
        let rig = Rig::new().await;
        let peer = rig.peer();
        rig.announce_and_bind(&peer).await;
        assert_eq!(
            rig.standing(&peer.daemon_hex).await,
            SenderStanding::Stranger
        );
        // A sender never seen at all is also a stranger.
        let unseen = rig.peer();
        assert_eq!(
            rig.standing(&unseen.daemon_hex).await,
            SenderStanding::Stranger
        );
        assert_eq!(rig.standing("not-hex").await, SenderStanding::Stranger);
    }

    #[tokio::test]
    async fn issue2475_known_contact_is_still_stranger_but_trusted_contact_is_trusted() {
        let rig = Rig::new().await;
        let peer = rig.peer();
        rig.announce_and_bind(&peer).await;
        rig.set_trust(peer.daemon_id, TrustLevel::Known).await;
        assert_eq!(
            rig.standing(&peer.daemon_hex).await,
            SenderStanding::Stranger
        );
        rig.set_trust(peer.daemon_id, TrustLevel::Trusted).await;
        assert_eq!(
            rig.standing(&peer.daemon_hex).await,
            SenderStanding::Trusted
        );
    }

    #[tokio::test]
    async fn issue2475_blocked_contact_is_stranger() {
        let rig = Rig::new().await;
        let peer = rig.peer();
        rig.announce_and_bind(&peer).await;
        rig.set_trust(peer.daemon_id, TrustLevel::Blocked).await;
        assert_eq!(
            rig.standing(&peer.daemon_hex).await,
            SenderStanding::Stranger
        );
    }

    #[tokio::test]
    async fn issue2475_dm_grant_holder_is_grant() {
        let rig = Rig::new().await;
        let peer = rig.peer();
        rig.announce_and_bind(&peer).await;
        let now = now_secs();
        let grant = ShareGrant::sign(
            &rig.owner,
            [0x47; 32],
            Grantee::Agent(peer.daemon_id),
            vec![rig.state.agent.agent_id()],
            vec![ShareCap::Dm],
            now.saturating_sub(10),
            now + 3_600,
        )
        .unwrap();
        rig.grants.accept(grant, now).await.unwrap();
        assert_eq!(rig.standing(&peer.daemon_hex).await, SenderStanding::Grant);

        // A grant covering only another agent does not raise standing for
        // the local daemon.
        let other = rig.peer();
        rig.announce_and_bind(&other).await;
        let other_target = rig.peer().daemon_id;
        let grant = ShareGrant::sign(
            &rig.owner,
            [0x48; 32],
            Grantee::Agent(other.daemon_id),
            vec![other_target],
            vec![ShareCap::Dm],
            now.saturating_sub(10),
            now + 3_600,
        )
        .unwrap();
        rig.grants.accept(grant, now).await.unwrap();
        assert_eq!(
            rig.standing(&other.daemon_hex).await,
            SenderStanding::Stranger
        );
    }

    #[tokio::test]
    async fn issue2475_trusted_outranks_grant() {
        let rig = Rig::new().await;
        let peer = rig.peer();
        rig.announce_and_bind(&peer).await;
        let now = now_secs();
        let grant = ShareGrant::sign(
            &rig.owner,
            [0x49; 32],
            Grantee::Agent(peer.daemon_id),
            vec![rig.state.agent.agent_id()],
            vec![ShareCap::Dm],
            now.saturating_sub(10),
            now + 3_600,
        )
        .unwrap();
        rig.grants.accept(grant, now).await.unwrap();
        rig.set_trust(peer.daemon_id, TrustLevel::Trusted).await;
        assert_eq!(
            rig.standing(&peer.daemon_hex).await,
            SenderStanding::Trusted
        );
    }

    #[tokio::test]
    async fn issue2475_history_rows_tagged_only_in_group_scopes() {
        let rig = Rig::new().await;
        let peer = rig.peer();
        let group_payload = b"hello group".to_vec();
        let group_row = crate::history::StoredRecord {
            id: 1,
            record: crate::history::HistoryRecord {
                msg_id: crate::history::HistoryRecord::compute_msg_id(None, &group_payload),
                scope: Scope::Group("g1".to_string()),
                author_agent: Some(peer.daemon_hex.clone()),
                author_machine: None,
                author_pubkey: None,
                sent_at_ms: 1,
                seen_at_ms: 1,
                direction: crate::history::Direction::Inbound,
                content_type: "text/plain".to_string(),
                payload: group_payload,
                signed_artifact: None,
                signature: None,
                sig_context: None,
                provenance: Provenance::VerifiedEnvelope,
                replace_key: None,
                thread_root: None,
                thread_parent: None,
                ingress_sender_agent: None,
                logical_request_id: None,
            },
        };
        let mut dm_row = group_row.clone();
        dm_row.record.scope = Scope::Dm(peer.daemon_hex.clone());
        let rows = vec![group_row, dm_row];
        let mut items = vec![serde_json::json!({}), serde_json::json!({})];
        let target = rig.state.agent.agent_id();
        tag_history_rows(&rig.state, &rows, &mut items, Some(&target)).await;
        assert_eq!(items[0]["sender_standing"], "stranger");
        assert!(items[1].get("sender_standing").is_none());
    }

    fn signed_row(peer: &Peer, body: &str, tamper: bool) -> crate::history::StoredRecord {
        let mut msg = crate::groups::GroupPublicMessage::sign(
            "g1".to_string(),
            "00".repeat(32),
            1,
            &peer.daemon_kp,
            None,
            crate::groups::GroupPublicMessageKind::Chat,
            body.to_string(),
            42,
            None,
            None,
            None,
        )
        .expect("sign public message");
        if tamper {
            msg.body = format!("{body} tampered");
        }
        let artifact = serde_json::to_vec(&msg).expect("artifact");
        let payload = msg.body.as_bytes().to_vec();
        crate::history::StoredRecord {
            id: 1,
            record: crate::history::HistoryRecord {
                msg_id: crate::history::HistoryRecord::compute_msg_id(Some(&artifact), &payload),
                scope: Scope::Group("g1".to_string()),
                author_agent: Some(peer.daemon_hex.clone()),
                author_machine: None,
                author_pubkey: None,
                sent_at_ms: 42,
                seen_at_ms: 42,
                direction: crate::history::Direction::Inbound,
                content_type: "text/plain".to_string(),
                payload,
                signed_artifact: Some(artifact),
                signature: None,
                sig_context: None,
                provenance: Provenance::VerifiedEnvelope,
                replace_key: None,
                thread_root: None,
                thread_parent: None,
                ingress_sender_agent: None,
                logical_request_id: None,
            },
        }
    }

    async fn tag_one(rig: &Rig, row: crate::history::StoredRecord) -> serde_json::Value {
        let target = rig.state.agent.agent_id();
        let rows = vec![row];
        let mut items = vec![serde_json::json!({})];
        tag_history_rows(&rig.state, &rows, &mut items, Some(&target)).await;
        items.remove(0)
    }

    #[tokio::test]
    async fn issue2475_signed_rows_carry_the_verified_authors_standing() {
        let rig = Rig::new().await;
        let trusted = rig.peer();
        rig.announce_and_bind(&trusted).await;
        rig.set_trust(trusted.daemon_id, TrustLevel::Trusted).await;
        let item = tag_one(&rig, signed_row(&trusted, "hello", false)).await;
        assert_eq!(item["sender_standing"], "trusted");

        let stranger = rig.peer();
        rig.announce_and_bind(&stranger).await;
        let item = tag_one(&rig, signed_row(&stranger, "hi", false)).await;
        assert_eq!(item["sender_standing"], "stranger");
    }

    #[tokio::test]
    async fn issue2475_tampered_or_unsigned_rows_from_a_trusted_author_are_strangers() {
        let rig = Rig::new().await;
        let trusted = rig.peer();
        rig.announce_and_bind(&trusted).await;
        rig.set_trust(trusted.daemon_id, TrustLevel::Trusted).await;

        // Body changed after signing: signature no longer verifies.
        let item = tag_one(&rig, signed_row(&trusted, "hello", true)).await;
        assert_eq!(item["sender_standing"], "stranger");

        // No signed artifact and not a locally decrypted secure envelope:
        // the recorded author alone is not trusted.
        let mut unsigned = signed_row(&trusted, "hello", false);
        unsigned.record.signed_artifact = None;
        let item = tag_one(&rig, unsigned).await;
        assert_eq!(item["sender_standing"], "stranger");

        // A trusted author's id claimed by a row signed by someone else.
        let other = rig.peer();
        let mut forged = signed_row(&other, "hello", false);
        forged.record.author_agent = Some(trusted.daemon_hex.clone());
        let item = tag_one(&rig, forged).await;
        assert_eq!(item["sender_standing"], "stranger");
    }

    #[tokio::test]
    async fn issue2475_sender_without_resolvable_machine_is_stranger_even_if_trusted() {
        let rig = Rig::new().await;
        let peer = rig.peer();
        // Trusted contact, but never announced or bound: no machine evidence.
        rig.set_trust(peer.daemon_id, TrustLevel::Trusted).await;
        assert_eq!(
            rig.standing(&peer.daemon_hex).await,
            SenderStanding::Stranger
        );
    }

    #[tokio::test]
    async fn issue2475_allowed_human_is_reserved_and_never_emitted() {
        let rig = Rig::new().await;
        let local = hex::encode(rig.state.agent.agent_id().as_bytes());
        let peer = rig.peer();
        rig.announce_and_bind(&peer).await;
        for hex_id in [local, peer.daemon_hex.clone()] {
            assert_ne!(rig.standing(&hex_id).await, SenderStanding::AllowedHuman);
        }
    }

    fn provenance_for(
        certifier: &UserKeypair,
        sub: &AgentKeypair,
        daemon_hex: &str,
        group: &str,
    ) -> crate::groups::RiderProvenance {
        use base64::Engine as _;
        let cert = AgentCertificate::issue(certifier, sub).unwrap();
        let (payload_b64, signature) = crate::groups::sign_rider_delegation_v2(
            sub,
            daemon_hex,
            &[group.to_string()],
            &["inbox:read".to_string()],
            1,
            0,
            0,
            now_secs() + 3_600,
        )
        .unwrap();
        crate::groups::RiderProvenance {
            sub_agent_id: hex::encode(sub.agent_id().as_bytes()),
            rider_token_id: 7,
            rider_token_hash: "cc".repeat(32),
            scope: group.to_string(),
            delegation: crate::groups::RiderDelegation {
                cert_b64: base64::engine::general_purpose::STANDARD
                    .encode(cert.to_storage_bytes().unwrap()),
                payload_b64,
                signature,
            },
        }
    }

    fn rider_signed_row(
        peer: &Peer,
        body: &str,
        provenance: crate::groups::RiderProvenance,
    ) -> crate::history::StoredRecord {
        let msg = crate::groups::GroupPublicMessage::sign(
            "g1".to_string(),
            "00".repeat(32),
            1,
            &peer.daemon_kp,
            None,
            crate::groups::GroupPublicMessageKind::Chat,
            body.to_string(),
            42,
            None,
            None,
            Some(provenance),
        )
        .expect("sign public message");
        let artifact = serde_json::to_vec(&msg).expect("artifact");
        let payload = msg.body.as_bytes().to_vec();
        let mut row = signed_row(peer, body, false);
        row.record.msg_id =
            crate::history::HistoryRecord::compute_msg_id(Some(&artifact), &payload);
        row.record.signed_artifact = Some(artifact);
        row
    }

    fn secure_rider_row(
        peer: &Peer,
        body: &str,
        provenance: Option<crate::groups::RiderProvenance>,
    ) -> crate::history::StoredRecord {
        let env = crate::server::routes::named_groups::SecureGroupMessageEnvelope {
            version: 1,
            content_type: crate::server::routes::named_groups::SECURE_GROUP_MSG_CONTENT_TYPE
                .to_string(),
            body: body.to_string(),
            mentions: Vec::new(),
            sender_daemon_id: peer.daemon_hex.clone(),
            sent_at_ms: 42,
            rider_provenance: provenance,
        };
        let payload = serde_json::to_vec(&env).unwrap();
        let mut row = signed_row(peer, body, false);
        row.record.signed_artifact = None;
        row.record.payload = payload;
        row.record.provenance = Provenance::LocalAppDecrypt;
        row
    }

    async fn announce_sub(rig: &Rig, sub: &AgentKeypair, user: &UserKeypair, machine: MachineId) {
        let now = now_secs();
        let cert = AgentCertificate::issue(user, sub).unwrap();
        let mut seen = crate::discovered_agent_fixture(0, now, &[], Some(user.user_id()));
        seen.agent_id = sub.agent_id();
        seen.machine_id = machine;
        seen.agent_public_key = sub.public_key().as_bytes().to_vec();
        seen.agent_certificate = Some(cert);
        rig.state
            .agent
            .identity_discovery_cache()
            .write()
            .await
            .insert(sub.agent_id(), seen);
        crate::dm_inbox::record_authenticated_machine_binding(
            &rig.state.agent.authenticated_machine_bindings(),
            sub.agent_id(),
            machine,
            now,
        )
        .await;
    }

    #[tokio::test]
    async fn issue2475_failed_rider_provenance_is_stranger_not_the_daemon() {
        let rig = Rig::new().await;
        let trusted = rig.peer();
        rig.announce_and_bind(&trusted).await;
        rig.set_trust(trusted.daemon_id, TrustLevel::Trusted).await;
        // Sanity: the daemon posting for itself is trusted.
        let item = tag_one(&rig, signed_row(&trusted, "plain", false)).await;
        assert_eq!(item["sender_standing"], "trusted");

        let sub = AgentKeypair::generate().unwrap();
        // Provenance whose delegation names a different daemon.
        let other = rig.peer();
        let wrong_daemon = provenance_for(&trusted.user, &sub, &other.daemon_hex, "g1");
        let item = tag_one(&rig, rider_signed_row(&trusted, "rider", wrong_daemon)).await;
        assert_eq!(item["sender_standing"], "stranger");

        // Provenance for a different group.
        let wrong_group = provenance_for(&trusted.user, &sub, &trusted.daemon_hex, "g2");
        let item = tag_one(
            &rig,
            rider_signed_row(&trusted, "rider", wrong_group.clone()),
        )
        .await;
        assert_eq!(item["sender_standing"], "stranger");

        // Garbage delegation signature.
        let mut garbage = provenance_for(&trusted.user, &sub, &trusted.daemon_hex, "g1");
        garbage.delegation.signature = "00".repeat(16);
        let item = tag_one(&rig, rider_signed_row(&trusted, "rider", garbage.clone())).await;
        assert_eq!(item["sender_standing"], "stranger");

        // Same on the locally decrypted secure-envelope path, including the
        // local daemon, which would otherwise short-circuit to same_owner.
        let item = tag_one(
            &rig,
            secure_rider_row(&trusted, "enc", Some(garbage.clone())),
        )
        .await;
        assert_eq!(item["sender_standing"], "stranger");
        let local_hex = hex::encode(rig.state.agent.agent_id().as_bytes());
        let mut local_row = secure_rider_row(&trusted, "enc", Some(garbage));
        let mut env: crate::server::routes::named_groups::SecureGroupMessageEnvelope =
            serde_json::from_slice(&local_row.record.payload).unwrap();
        env.sender_daemon_id = local_hex.clone();
        local_row.record.payload = serde_json::to_vec(&env).unwrap();
        local_row.record.author_agent = Some(local_hex);
        let item = tag_one(&rig, local_row).await;
        assert_eq!(item["sender_standing"], "stranger");

        // GET /groups/:id/messages path.
        let msg = crate::groups::GroupPublicMessage::sign(
            "g1".to_string(),
            "00".repeat(32),
            1,
            &trusted.daemon_kp,
            None,
            crate::groups::GroupPublicMessageKind::Chat,
            "pub".to_string(),
            42,
            None,
            None,
            Some(wrong_group),
        )
        .unwrap();
        let mut items = vec![serde_json::json!({ "msg_id": msg.msg_id() })];
        let target = rig.state.agent.agent_id();
        tag_public_messages(
            &rig.state,
            std::slice::from_ref(&msg),
            &mut items,
            Some(&target),
        )
        .await;
        assert_eq!(items[0]["sender_standing"], "stranger");
    }

    #[tokio::test]
    async fn issue2475_stranger_rider_on_trusted_daemon_is_not_trusted() {
        let rig = Rig::new().await;
        let trusted = rig.peer();
        rig.announce_and_bind(&trusted).await;
        rig.set_trust(trusted.daemon_id, TrustLevel::Trusted).await;

        // A stranger rider posting through the trusted daemon.
        let rider_user = UserKeypair::generate().unwrap();
        let stranger_sub = AgentKeypair::generate().unwrap();
        announce_sub(&rig, &stranger_sub, &rider_user, trusted.machine_id).await;
        let prov = provenance_for(&rider_user, &stranger_sub, &trusted.daemon_hex, "g1");
        let item = tag_one(&rig, rider_signed_row(&trusted, "rider", prov.clone())).await;
        assert_eq!(item["sender_standing"], "stranger");
        let item = tag_one(&rig, secure_rider_row(&trusted, "enc", Some(prov))).await;
        assert_eq!(item["sender_standing"], "stranger");

        // A trusted rider posting through an untrusted daemon is trusted:
        // standing follows the rider that posted.
        let untrusted = rig.peer();
        rig.announce_and_bind(&untrusted).await;
        let trusted_sub = AgentKeypair::generate().unwrap();
        let sub_user = UserKeypair::generate().unwrap();
        announce_sub(&rig, &trusted_sub, &sub_user, untrusted.machine_id).await;
        rig.set_trust(trusted_sub.agent_id(), TrustLevel::Trusted)
            .await;
        let prov = provenance_for(&sub_user, &trusted_sub, &untrusted.daemon_hex, "g1");
        let item = tag_one(&rig, rider_signed_row(&untrusted, "rider", prov)).await;
        assert_eq!(item["sender_standing"], "trusted");
    }

    #[tokio::test]
    async fn issue2475_unparsable_rider_actor_matches_no_grant() {
        let rig = Rig::new().await;
        let rider = crate::server::rider_auth::ActorContext::Rider {
            sub_agent_id: "not-hex".to_string(),
            token_id: 1,
            token_hash: "00".repeat(32),
            groups: Vec::new(),
            scopes: Vec::new(),
            stores: Vec::new(),
        };
        assert_eq!(target_for_actor(&rig.state, &rider), None);
        let owner = crate::server::rider_auth::ActorContext::Owner { durable: true };
        assert_eq!(
            target_for_actor(&rig.state, &owner),
            Some(rig.state.agent.agent_id())
        );

        // A daemon holding a DM grant covering the local daemon is grant
        // for the owner read, but matches no grant without a target.
        let peer = rig.peer();
        rig.announce_and_bind(&peer).await;
        let now = now_secs();
        let grant = ShareGrant::sign(
            &rig.owner,
            [0x4a; 32],
            Grantee::Agent(peer.daemon_id),
            vec![rig.state.agent.agent_id()],
            vec![ShareCap::Dm],
            now.saturating_sub(10),
            now + 3_600,
        )
        .unwrap();
        rig.grants.accept(grant, now).await.unwrap();
        let item = tag_one(&rig, signed_row(&peer, "hello", false)).await;
        assert_eq!(item["sender_standing"], "grant");

        let rows = vec![signed_row(&peer, "hello", false)];
        let mut items = vec![serde_json::json!({})];
        tag_history_rows(&rig.state, &rows, &mut items, None).await;
        assert_eq!(items[0]["sender_standing"], "stranger");
    }

    #[tokio::test]
    async fn issue2475_stranger_rider_does_not_inherit_host_daemon_grant() {
        let rig = Rig::new().await;
        let peer = rig.peer();
        rig.announce_and_bind(&peer).await;
        let now = now_secs();
        let grant = ShareGrant::sign(
            &rig.owner,
            [0x4b; 32],
            Grantee::Agent(peer.daemon_id),
            vec![rig.state.agent.agent_id()],
            vec![ShareCap::Dm],
            now.saturating_sub(10),
            now + 3_600,
        )
        .unwrap();
        rig.grants.accept(grant, now).await.unwrap();
        // Sanity: the daemon posting for itself is grant.
        let item = tag_one(&rig, signed_row(&peer, "plain", false)).await;
        assert_eq!(item["sender_standing"], "grant");

        // A stranger rider posting through the granted daemon is stranger.
        let rider_user = UserKeypair::generate().unwrap();
        let stranger_sub = AgentKeypair::generate().unwrap();
        announce_sub(&rig, &stranger_sub, &rider_user, peer.machine_id).await;
        let prov = provenance_for(&rider_user, &stranger_sub, &peer.daemon_hex, "g1");
        let item = tag_one(&rig, rider_signed_row(&peer, "rider", prov.clone())).await;
        assert_eq!(item["sender_standing"], "stranger");
        let item = tag_one(&rig, secure_rider_row(&peer, "enc", Some(prov))).await;
        assert_eq!(item["sender_standing"], "stranger");

        // A rider that holds its own DM grant is grant, even through a
        // daemon without one.
        let other = rig.peer();
        rig.announce_and_bind(&other).await;
        let granted_sub = AgentKeypair::generate().unwrap();
        let sub_user = UserKeypair::generate().unwrap();
        announce_sub(&rig, &granted_sub, &sub_user, other.machine_id).await;
        let grant = ShareGrant::sign(
            &rig.owner,
            [0x4c; 32],
            Grantee::Agent(granted_sub.agent_id()),
            vec![rig.state.agent.agent_id()],
            vec![ShareCap::Dm],
            now.saturating_sub(10),
            now + 3_600,
        )
        .unwrap();
        rig.grants.accept(grant, now).await.unwrap();
        let prov = provenance_for(&sub_user, &granted_sub, &other.daemon_hex, "g1");
        let item = tag_one(&rig, rider_signed_row(&other, "rider", prov.clone())).await;
        assert_eq!(item["sender_standing"], "grant");
        let item = tag_one(&rig, secure_rider_row(&other, "enc", Some(prov))).await;
        assert_eq!(item["sender_standing"], "grant");
        // The other daemon posting for itself holds no grant.
        let item = tag_one(&rig, signed_row(&other, "plain", false)).await;
        assert_eq!(item["sender_standing"], "stranger");
    }

    fn daemon_sender(peer: &Peer) -> GroupRowSender {
        GroupRowSender {
            daemon_hex: peer.daemon_hex.clone(),
            sub_hex: None,
            unverified: false,
        }
    }

    /// Install an evidence store that stays busy until the token is cancelled.
    /// The runtime is held weakly, so the caller keeps it alive.
    fn install_loading_evidence(
        rig: &Rig,
        dir: &std::path::Path,
    ) -> (
        Arc<crate::peer_evidence::EvidenceRuntime>,
        tokio_util::sync::CancellationToken,
    ) {
        let owner_trust = rig.state.agent.owner_trust();
        let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
            rig.state.agent.agent_id(),
            owner_trust.clone(),
            rig.state.agent.revocation_set(),
        ));
        policy.set_groups(Arc::new(|_| Some(true)));
        let store = Arc::new(
            crate::peer_evidence::PeerEvidenceStore::open(
                dir,
                crate::peer_evidence::EvidenceConfig::default(),
                policy,
                crate::dm::now_unix_ms(),
            )
            .unwrap(),
        );
        let (runtime, ready) = crate::peer_evidence::EvidenceRuntime::loading_store_for_test(store);
        owner_trust.install_evidence(&runtime);
        (runtime, ready)
    }

    #[tokio::test]
    async fn standing_cache_keeps_domains_and_readers_apart() {
        let rig = Rig::new().await;
        let rider = rig.peer().daemon_id;
        let local = rig.state.agent.agent_id();

        // A DM grant that covers only the rider: grant for that rider, nothing
        // for the local daemon, and no trust as a topic publisher.
        let peer = rig.peer();
        rig.announce_and_bind(&peer).await;
        let now = now_secs();
        let grant = ShareGrant::sign(
            &rig.owner,
            [0x4d; 32],
            Grantee::Agent(peer.daemon_id),
            vec![rider],
            vec![ShareCap::Dm],
            now.saturating_sub(10),
            now + 3_600,
        )
        .unwrap();
        rig.grants.accept(grant, now).await.unwrap();

        let mut cache = StandingCache::default();
        let sender = daemon_sender(&peer);
        assert_eq!(
            cache
                .sender_standing(&rig.state, &sender, Some(&rider))
                .await,
            SenderStanding::Grant
        );
        assert!(
            !cache
                .publisher_is_trusted(&rig.state, &peer.daemon_id)
                .await,
            "a DM-only standing must not answer the publisher question"
        );
        assert_eq!(
            cache
                .sender_standing(&rig.state, &sender, Some(&local))
                .await,
            SenderStanding::Stranger,
            "another reader's grant must not be reused"
        );

        // The other way round: a Trusted contact with no known machine is a
        // trusted publisher and still a stranger as a group sender.
        let contact = rig.peer();
        rig.set_trust(contact.daemon_id, TrustLevel::Trusted).await;
        assert!(
            cache
                .publisher_is_trusted(&rig.state, &contact.daemon_id)
                .await
        );
        assert_eq!(
            cache
                .sender_standing(&rig.state, &daemon_sender(&contact), Some(&local))
                .await,
            SenderStanding::Stranger
        );
    }

    #[tokio::test]
    async fn standing_cache_retries_a_sender_whose_evidence_was_busy() {
        let rig = Rig::new().await;
        let peer = rig.peer();
        rig.set_trust(peer.daemon_id, TrustLevel::Trusted).await;
        rig.state.agent.contacts().write().await.add_machine(
            &peer.daemon_id,
            crate::contacts::MachineRecord::new(peer.machine_id, None),
        );
        let dir = tempfile::tempdir().unwrap();
        let (_runtime, ready) = install_loading_evidence(&rig, dir.path());
        let local = rig.state.agent.agent_id();
        let sender = daemon_sender(&peer);
        let mut cache = StandingCache::default();
        tokio::time::pause();

        assert_eq!(
            cache
                .sender_standing(&rig.state, &sender, Some(&local))
                .await,
            SenderStanding::Stranger
        );
        assert!(
            !cache
                .publisher_is_trusted(&rig.state, &peer.daemon_id)
                .await
        );

        // The page has used up its wait: more rows do not wait again.
        let started = tokio::time::Instant::now();
        for _ in 0..20 {
            assert_eq!(
                cache
                    .sender_standing(&rig.state, &sender, Some(&local))
                    .await,
                SenderStanding::Stranger
            );
        }
        assert!(started.elapsed() < EVIDENCE_WAIT);

        ready.cancel();
        assert_eq!(
            cache
                .sender_standing(&rig.state, &sender, Some(&local))
                .await,
            SenderStanding::Trusted
        );
        assert!(
            cache
                .publisher_is_trusted(&rig.state, &peer.daemon_id)
                .await
        );
    }
}

// ---------------------------------------------------------------------------
// Standing after a daemon restart: a fresh `Agent` and `AppState` over the
// same data directory, before any announcement arrives.

#[cfg(test)]
mod restart_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::contacts::{IdentityType, MachineRecord, TrustLevel};
    use crate::identity::{AgentCertificate, AgentKeypair, MachineId, MachineKeypair, UserKeypair};
    use crate::revocation::{AgentMachineBinding, RevocationRecord, RevokedSubject};
    use crate::server::routes::named_groups::tests::secure_endpoint_test_state_at;
    use axum::response::IntoResponse as _;
    use std::path::Path;
    use std::sync::Arc;

    struct Peer {
        agent: AgentKeypair,
        machine: MachineKeypair,
    }

    impl Peer {
        fn new() -> Self {
            Self {
                agent: AgentKeypair::generate().unwrap(),
                machine: MachineKeypair::generate().unwrap(),
            }
        }

        fn id(&self) -> AgentId {
            self.agent.agent_id()
        }

        fn machine_id(&self) -> MachineId {
            self.machine.machine_id()
        }
    }

    /// Start a daemon state on `dir`. Every call reads the identity and
    /// `contacts.json` from disk, so a second call is a restart.
    async fn start(dir: &Path) -> Arc<AppState> {
        let agent = Arc::new(
            crate::Agent::builder()
                .with_identity_dir(dir)
                .with_machine_key(dir.join("machine.key"))
                .with_agent_key_path(dir.join("agent.key"))
                .with_agent_cert_path(dir.join("agent.cert"))
                .with_peer_cache_disabled()
                .with_contact_store_path(dir.join("contacts.json"))
                .build()
                .await
                .unwrap(),
        );
        secure_endpoint_test_state_at(dir, agent).await.unwrap()
    }

    /// Import the peer's signed card as `Trusted` through the REST handler.
    async fn import_trusted(state: &Arc<AppState>, peer: &Peer) {
        let mut card = crate::groups::card::AgentCard::new(
            "Peer".to_string(),
            &peer.id(),
            &hex::encode(peer.machine_id().as_bytes()),
        );
        card.sign(&peer.agent).unwrap();
        let req = serde_json::from_value(serde_json::json!({
            "card": card.to_link(),
            "trust_level": "trusted",
        }))
        .unwrap();
        let response = crate::server::routes::import_agent_card(
            axum::extract::State(Arc::clone(state)),
            None,
            axum::Json(req),
        )
        .await
        .into_response();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }

    async fn standing_of(state: &AppState, peer: &Peer, sub: Option<&AgentId>) -> SenderStanding {
        let sender = GroupRowSender {
            daemon_hex: hex::encode(peer.id().as_bytes()),
            sub_hex: sub.map(|sub| hex::encode(sub.as_bytes())),
            unverified: false,
        };
        sender_standing(state, &sender, Some(&state.agent.agent_id())).await
    }

    async fn standing(state: &AppState, peer: &Peer) -> SenderStanding {
        standing_of(state, peer, None).await
    }

    /// Import `peers`, check that each is `trusted`, and restart.
    async fn restarted_with(dir: &Path, peers: &[&Peer]) -> Arc<AppState> {
        let state = start(dir).await;
        let local = state.agent.agent_id();
        for peer in peers {
            import_trusted(&state, peer).await;
            assert_eq!(standing(&state, peer).await, SenderStanding::Trusted);
        }
        state.agent.shutdown().await;
        drop(state);

        let state = start(dir).await;
        assert_eq!(state.agent.agent_id(), local, "same daemon identity");
        for peer in peers {
            assert!(
                matches!(
                    state
                        .agent
                        .owner_trust()
                        .try_authority_machine(&peer.id())
                        .await,
                    NonblockingEval::Done(None)
                ),
                "no authority store names the peer's machine after the restart"
            );
        }
        state
    }

    #[tokio::test]
    async fn sender_standing_of_an_imported_trusted_contact_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let peer = Peer::new();
        let state = restarted_with(dir.path(), &[&peer]).await;
        assert_eq!(standing(&state, &peer).await, SenderStanding::Trusted);

        // A pin to the recorded machine agrees with the record.
        assert!(state
            .contacts
            .write()
            .await
            .pin_machine(&peer.id(), &peer.machine_id()));
        assert_eq!(standing(&state, &peer).await, SenderStanding::Trusted);

        // Strangers stay strangers, on their own or as a rider of the
        // trusted daemon, and so does a contact that is only `Known`.
        assert_eq!(
            standing(&state, &Peer::new()).await,
            SenderStanding::Stranger
        );
        let rider = AgentKeypair::generate().unwrap().agent_id();
        assert_eq!(
            standing_of(&state, &peer, Some(&rider)).await,
            SenderStanding::Stranger
        );
        state
            .contacts
            .write()
            .await
            .set_trust(&peer.id(), TrustLevel::Known);
        assert_eq!(standing(&state, &peer).await, SenderStanding::Stranger);
    }

    #[tokio::test]
    async fn sender_standing_after_restart_fails_closed_on_block_and_pin_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let blocked = Peer::new();
        let mismatched = Peer::new();
        let pinned_to_none = Peer::new();
        let state = restarted_with(dir.path(), &[&blocked, &mismatched, &pinned_to_none]).await;
        {
            let other = MachineKeypair::generate().unwrap().machine_id();
            let mut contacts = state.contacts.write().await;
            contacts.set_trust(&blocked.id(), TrustLevel::Blocked);
            contacts.add_machine(&mismatched.id(), MachineRecord::new(other, None));
            assert!(contacts.pin_machine(&mismatched.id(), &other));
            contacts.set_identity_type(&pinned_to_none.id(), IdentityType::Pinned);
        }
        for peer in [&blocked, &mismatched, &pinned_to_none] {
            assert_eq!(standing(&state, peer).await, SenderStanding::Stranger);
        }
    }

    #[tokio::test]
    async fn sender_standing_after_restart_fails_closed_on_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let agent_revoked = Peer::new();
        let machine_revoked = Peer::new();
        let binding_revoked = Peer::new();
        let state = restarted_with(
            dir.path(),
            &[&agent_revoked, &machine_revoked, &binding_revoked],
        )
        .await;

        let now = now_unix_secs();
        let owner = UserKeypair::generate().unwrap();
        let cert = AgentCertificate::issue(&owner, &binding_revoked.agent).unwrap();
        let agent_record = RevocationRecord::sign(
            RevokedSubject::Agent(agent_revoked.id()),
            agent_revoked.agent.public_key(),
            agent_revoked.agent.secret_key(),
            now,
            None,
        )
        .unwrap();
        let machine_record = RevocationRecord::sign(
            RevokedSubject::Machine(machine_revoked.machine_id()),
            machine_revoked.machine.public_key(),
            machine_revoked.machine.secret_key(),
            now,
            None,
        )
        .unwrap();
        let binding_record = RevocationRecord::sign(
            RevokedSubject::AgentMachineBinding(AgentMachineBinding {
                agent: binding_revoked.id(),
                machine: binding_revoked.machine_id(),
                move_epoch: 1,
            }),
            owner.public_key(),
            owner.secret_key(),
            now,
            None,
        )
        .unwrap();
        {
            let revoked = state.agent.revocation_set();
            let mut revoked = revoked.write().await;
            revoked.verify_and_insert(agent_record, None).unwrap();
            revoked.verify_and_insert(machine_record, None).unwrap();
            revoked
                .verify_and_insert(binding_record, Some(&cert))
                .unwrap();
        }
        for peer in [&agent_revoked, &machine_revoked, &binding_revoked] {
            assert_eq!(standing(&state, peer).await, SenderStanding::Stranger);
        }
    }

    /// The evidence store is still loading right after a start. The standing
    /// waits for it, and is `stranger` when it stays busy.
    #[tokio::test]
    async fn sender_standing_waits_for_the_evidence_store_to_load() {
        let dir = tempfile::tempdir().unwrap();
        let peer = Peer::new();
        let state = restarted_with(dir.path(), &[&peer]).await;
        let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
            state.agent.agent_id(),
            state.agent.owner_trust().clone(),
            state.agent.revocation_set(),
        ));
        let evidence_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            crate::peer_evidence::PeerEvidenceStore::open(
                evidence_dir.path(),
                crate::peer_evidence::EvidenceConfig::default(),
                policy,
                crate::dm::now_unix_ms(),
            )
            .unwrap(),
        );
        let (runtime, ready) = crate::peer_evidence::EvidenceRuntime::loading_store_for_test(store);
        state.agent.owner_trust().install_evidence(&runtime);

        assert_eq!(standing(&state, &peer).await, SenderStanding::Stranger);

        let (standing, ()) = tokio::join!(standing(&state, &peer), async {
            tokio::time::sleep(EVIDENCE_POLL).await;
            ready.cancel();
        });
        assert_eq!(standing, SenderStanding::Trusted);
    }
}
