//! W3-H case for #1427: a TreeKEM member that is offline past the
//! metadata redelivery schedule misses a removal commit and must still
//! reach the new epoch when it returns.
//!
//! The group is `private_secure` (TreeKEM). Every member opens the same
//! group store. The returning member V is crash-stopped. The signer
//! removes R while V is down, which advances the TreeKEM epoch from e to
//! e+1. V stays down for ten virtual minutes, far past the last metadata
//! resend, and then starts again at epoch e. V is a plain member, so the
//! startup self-leave catch-up does not apply to it. No later membership
//! event follows. Metadata-topic frames toward V are dropped from the
//! removal on, so the removal cannot reach V by topic redelivery. The only
//! signal V gets is store traffic from epoch e+1: the signer writes one
//! key, then nothing more. A removal whose binding is the legacy
//! `treekem:epoch=<n>` form can only be delivered by its signer
//! (`catchup_may_apply_removed_as_author`).
//!
//! Three arms, the same scenario:
//! - plain: nodes O (owner, the signer), B, V and R, all reachable. This
//!   is the shape the issue reports.
//! - rotation: nodes O, P, Q, S (owner and three admins), V and R. The
//!   signer is the admin or owner with the highest agent id, so on V's
//!   candidate order it ranks after the other three admins. Those three go
//!   off the fabric after V is back and connected to the signer, so the
//!   first catch-up round reaches nobody. The single write gives one
//!   observation, so that observation must move on to the signer.
//! - silent: the plain nodes. After V is back, V stays silent for a quiet
//!   window with non-DM pubsub blocked and no writes (R5: no blind start
//!   catch-up probe is sent), then a single later-epoch store write triggers
//!   observed epoch-ahead catch-up.
//! - silent after a signer restart: as silent, and the signer crash-restarts
//!   while V is down, so its in-memory catch-up log is gone. After the quiet
//!   window (R5: V stays at e with zero blind catch-up pages), a later-epoch
//!   write triggers catch-up served from the signer's durable log on disk.
//! - up through an outage: as silent, but V does not stop. It stays up and
//!   off the fabric for the outage, with no connected peer, and then
//!   connects again. After the quiet window (R5: reconnect skips the blind
//!   probe and V stays at e), a later-epoch write moves V to the new epoch.
//!
//! From V's restart until the preconditions are witnessed, every
//! application frame toward V is held (dropped). Only transport links form.
//! While held, the case reads the epoch V loaded from disk, waits for V to
//! connect to the signer, takes the decoys off the fabric, and reads V's
//! epoch again. Both reads must be e. Then the hold ends and the signer
//! writes. The case records the first poll at which V is past e.
//!
//! GREEN: V's live TreeKEM epoch reaches the signer's, then V reads a
//! value the signer writes and the signer reads a value V writes. RED (the
//! issue on `main`): V stays at epoch e for the whole bound and the signer
//! serves no catch-up page. Receipts use `w3h.receipt/1`. The D196 receipt
//! is 20 verdict-stable reruns on the existing W3-H gate.

#![cfg(test)]

use super::control::{
    create_group, invite, join, local_membership, members, mesh, open_store, put_value, read_value,
    try_open_store,
};
use super::receipt::{Receipt, Verdict};
use super::*;
use crate::network::sim::{Fault, LaneClass, Write};
use anyhow::ensure;
use serde_json::json;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

const SETUP: Duration = Duration::from_secs(180);
/// V stays down this long. The issue reports ten minutes. The last metadata
/// resend is 60 s after the removal (`GROUP_CONTROL_REDELIVERY_SCHEDULE`).
const OFFLINE: Duration = Duration::from_secs(600);
/// Quiet window after start/reconnect to verify R5 skips blind catch-up
/// before later-epoch group traffic arrives (past isolation check + jitter).
const QUIET_WINDOW: Duration = Duration::from_secs(20);
/// Bound for V to reach the signer's epoch after it starts again.
const CATCHUP: Duration = Duration::from_secs(120);
/// Bound for each data-plane check after V caught up.
const DATA: Duration = Duration::from_secs(60);
const KEY: &str = "w3h-1427-before";
const FINAL: &str = "returning_member_reaches_the_new_epoch_and_reads_and_writes";
const DM_TOPIC_MARKER: &[u8] = b"x0x/dm/v1/";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arm {
    /// Every other member stays reachable.
    Plain,
    /// The three admins that rank before the signer are down.
    SignerAfterThreeOfflineAdmins,
    /// The plain nodes. After V is back, a quiet window verifies R5 skips the
    /// blind start probe before a later-epoch write triggers catch-up.
    Silent,
    /// As `Silent`, and the signer restarts while V is down.
    SilentAfterSignerRestart,
    /// As `Silent`, but V does not stop: it stays up and is off the fabric
    /// for the outage, then connects again.
    StaysUpThroughOutage,
}

impl Arm {
    fn labels(self) -> &'static [&'static str] {
        match self {
            Self::Plain
            | Self::Silent
            | Self::SilentAfterSignerRestart
            | Self::StaysUpThroughOutage => &["O", "B", "V", "R"],
            Self::SignerAfterThreeOfflineAdmins => &["O", "P", "Q", "S", "V", "R"],
        }
    }

    /// Labels promoted to admin by O.
    fn promoted(self) -> &'static [&'static str] {
        match self {
            Self::Plain
            | Self::Silent
            | Self::SilentAfterSignerRestart
            | Self::StaysUpThroughOutage => &[],
            Self::SignerAfterThreeOfflineAdmins => &["P", "Q", "S"],
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn on_topic(write: &Write, topic: &str) -> bool {
    write.lane.class == LaneClass::PubSub
        && !contains(&write.bytes, DM_TOPIC_MARKER)
        && contains(&write.bytes, topic.as_bytes())
}

/// Drops application frames (direct, relayed DM, pubsub, bulk, stream)
/// toward `target` while held, and counts them. Transport links still form.
struct InboundHold {
    held: Arc<AtomicBool>,
    dropped: Arc<AtomicUsize>,
}

impl InboundHold {
    fn install(sim: &Sim, target: &str) -> Result<Self> {
        let machine = sim.peer(target)?.0;
        let held = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicUsize::new(0));
        let (rule_held, rule_dropped) = (Arc::clone(&held), Arc::clone(&dropped));
        sim.fabric().add_rule(move |write| {
            let application = matches!(
                write.lane.class,
                LaneClass::Direct
                    | LaneClass::RelayedDm
                    | LaneClass::PubSub
                    | LaneClass::Bulk
                    | LaneClass::Stream(_)
            );
            if rule_held.load(Ordering::SeqCst) && write.lane.dst == machine && application {
                rule_dropped.fetch_add(1, Ordering::SeqCst);
                Fault::Drop
            } else {
                Fault::Pass
            }
        });
        Ok(Self { held, dropped })
    }

    fn set(&self, held: bool) {
        self.held.store(held, Ordering::SeqCst);
    }

    fn dropped(&self) -> usize {
        self.dropped.load(Ordering::SeqCst)
    }
}

/// Drops pubsub frames toward `target` while held, except gossip DMs, and
/// counts them. The silent arm uses it so no later-epoch traffic (store
/// sync, metadata) reaches the returning member while direct messages do.
struct PubSubBlock {
    held: Arc<AtomicBool>,
    dropped: Arc<AtomicUsize>,
}

impl PubSubBlock {
    fn install(sim: &Sim, target: &str) -> Result<Self> {
        let machine = sim.peer(target)?.0;
        let held = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicUsize::new(0));
        let (rule_held, rule_dropped) = (Arc::clone(&held), Arc::clone(&dropped));
        sim.fabric().add_rule(move |write| {
            if rule_held.load(Ordering::SeqCst)
                && write.lane.dst == machine
                && write.lane.class == LaneClass::PubSub
                && !contains(&write.bytes, DM_TOPIC_MARKER)
            {
                rule_dropped.fetch_add(1, Ordering::SeqCst);
                Fault::Drop
            } else {
                Fault::Pass
            }
        });
        Ok(Self { held, dropped })
    }

    fn set(&self, held: bool) {
        self.held.store(held, Ordering::SeqCst);
    }

    fn dropped(&self) -> usize {
        self.dropped.load(Ordering::SeqCst)
    }
}

/// Drops metadata-topic frames toward `target` while held, and counts them.
struct TopicBlock {
    held: Arc<AtomicBool>,
    dropped: Arc<AtomicUsize>,
}

impl TopicBlock {
    fn install(sim: &Sim, target: &str, topic: &str) -> Result<Self> {
        let machine = sim.peer(target)?.0;
        let topic = topic.to_string();
        let held = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicUsize::new(0));
        let (rule_held, rule_dropped) = (Arc::clone(&held), Arc::clone(&dropped));
        sim.fabric().add_rule(move |write| {
            if rule_held.load(Ordering::SeqCst)
                && write.lane.dst == machine
                && on_topic(write, &topic)
            {
                rule_dropped.fetch_add(1, Ordering::SeqCst);
                Fault::Drop
            } else {
                Fault::Pass
            }
        });
        Ok(Self { held, dropped })
    }

    fn set(&self, held: bool) {
        self.held.store(held, Ordering::SeqCst);
    }

    fn dropped(&self) -> usize {
        self.dropped.load(Ordering::SeqCst)
    }
}

async fn metadata_topic(sim: &Sim, label: &str, group: &str) -> Result<String> {
    let state = sim.state(label)?;
    let groups = state.named_groups.read().await;
    crate::server::resolve_group_entry_locked(&groups, group)
        .map(|(_, info)| info.metadata_topic.clone())
        .with_context(|| format!("{label} has no record of {group}"))
}

/// Whether `label` has a live fabric link to `other`.
async fn connected_to(sim: &Sim, label: &str, other: &str) -> bool {
    let (Ok(state), Ok(other)) = (sim.state(label), sim.peer(other)) else {
        return false;
    };
    match state.agent.network() {
        Some(network) => network.connected_peers().await.contains(&other),
        None => false,
    }
}

/// How many peers `label` has a live link to (`usize::MAX` when unknown).
async fn connected_peer_count(sim: &Sim, label: &str) -> usize {
    let Ok(state) = sim.state(label) else {
        return usize::MAX;
    };
    match state.agent.network() {
        Some(network) => network.connected_peers().await.len(),
        None => usize::MAX,
    }
}

/// `label`'s group-map key for `group`.
async fn group_key(sim: &Sim, label: &str, group: &str) -> Result<String> {
    let state = sim.state(label)?;
    let groups = state.named_groups.read().await;
    crate::server::resolve_group_entry_locked(&groups, group)
        .map(|(key, _)| key.to_string())
        .with_context(|| format!("{label} has no record of {group}"))
}

/// `label`'s live TreeKEM epoch for `group`.
async fn epoch_now(sim: &Sim, label: &str, group: &str) -> Result<u64> {
    let key = group_key(sim, label, group).await?;
    let state = sim.state(label)?;
    let live = state.treekem_groups.read().await.get(&key).cloned();
    let live = live.with_context(|| format!("{label} has no live TreeKEM group"))?;
    let epoch = live.lock().await.epoch();
    Ok(epoch)
}

async fn epoch(sim: &Sim, label: &str, group: &str) -> Result<u64> {
    sim.at_instant(
        &format!("read {label} TreeKEM epoch"),
        epoch_now(sim, label, group),
    )
    .await?
}

/// Whether `observer` lists `subject` as an active admin or owner.
async fn sees_admin(sim: &Sim, observer: &str, group: &str, subject: &str) -> Result<bool> {
    let subject = sim.agent_hex(subject)?;
    let state = sim.state(observer)?;
    let groups = state.named_groups.read().await;
    let (_, info) = crate::server::resolve_group_entry_locked(&groups, group)
        .with_context(|| format!("{observer} has no record of {group}"))?;
    let admin = info.active_members().any(|member| {
        member.agent_id.eq_ignore_ascii_case(&subject)
            && member.role.at_least(crate::groups::GroupRole::Admin)
    });
    Ok(admin)
}

/// Catch-up pages with at least one event that `label` built so far.
fn served_pages(sim: &Sim, label: &str) -> Result<usize> {
    let state = sim.state(label)?;
    let recorded = state
        .named_group_test_recorders
        .catchup_responses
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Ok(recorded
        .iter()
        .filter_map(|page| serde_json::from_slice::<serde_json::Value>(page).ok())
        .filter(|page| {
            page["events"]
                .as_array()
                .is_some_and(|events| !events.is_empty())
        })
        .count())
}

async fn open_everywhere(sim: &Sim, labels: &[&str], group: &str, store: &str) -> Result<()> {
    for label in labels {
        let mut opened = None;
        let mut last = String::new();
        sim.until(
            &format!("{label} opens the group store"),
            secs(60),
            async |s: &Sim| match try_open_store(s, label, group).await {
                Ok(id) => {
                    opened = Some(id);
                    true
                }
                Err(error) => {
                    last = format!("{error:#}");
                    false
                }
            },
        )
        .await
        .with_context(|| format!("{label} last store-open error: {last}"))?;
        ensure!(
            opened.as_deref() == Some(store),
            "{label} opened a different store id: {opened:?}"
        );
    }
    Ok(())
}

async fn scenario(sim: &mut Sim, arm: Arm, receipt: &mut Receipt) -> Result<()> {
    let at = |sim: &Sim| sim.fabric().now().as_micros();
    let labels = arm.labels();
    mesh(sim, labels).await?;
    let group = create_group(sim, "O").await?;
    let joiners: Vec<&str> = labels.iter().copied().filter(|l| *l != "O").collect();
    for joiner in &joiners {
        let link = invite(sim, "O", &group).await?;
        join(sim, joiner, &link).await?;
        let hex = sim.agent_hex(joiner)?;
        sim.until(&format!("{joiner} seated"), SETUP, async |s: &Sim| {
            let listed = members(s, "O", &group)
                .await
                .is_ok_and(|listed| listed.contains(&hex));
            listed && local_membership(s, joiner, &group).await.as_deref() == Some("active")
        })
        .await?;
    }
    for admin in arm.promoted() {
        let hex = sim.agent_hex(admin)?;
        let (status, body) = sim
            .api(
                "O",
                Method::PATCH,
                &format!("/groups/{group}/members/{hex}/role"),
                Some(json!({"role": "admin"})),
            )
            .await?;
        ensure!(status.is_success(), "promote {admin}: {status} {body}");
    }
    sim.until("V sees every promotion", SETUP, async |s: &Sim| {
        for admin in arm.promoted() {
            if !sees_admin(s, "V", &group, admin).await.unwrap_or(false) {
                return false;
            }
        }
        true
    })
    .await?;

    // V's catch-up candidates rank owner and admins first, by agent id.
    let mut admins: Vec<(String, &str)> = std::iter::once("O")
        .chain(arm.promoted().iter().copied())
        .map(|label| sim.agent_hex(label).map(|hex| (hex, label)))
        .collect::<Result<_>>()?;
    admins.sort();
    let ((_, signer), rest) = admins.split_last().context("no admin")?;
    let signer: &str = signer;
    let decoys: Vec<&str> = rest.iter().map(|(_, label)| *label).collect();
    let r_hex = sim.agent_hex("R")?;

    let store = open_store(sim, "O", &group).await?;
    open_everywhere(sim, &joiners, &group, &store).await?;
    put_value(sim, signer, &store, KEY, "e").await?;
    sim.until(
        "V reads the signer's write at epoch e",
        SETUP,
        async |s: &Sim| read_value(s, "V", &store, KEY).await.as_deref() == Some("e"),
    )
    .await?;
    let e = epoch(sim, "V", &group).await?;
    let signer_e = epoch(sim, signer, &group).await?;
    ensure!(
        signer_e == e,
        "INFRA: V at {e} and {signer} at {signer_e} before the removal"
    );

    let topic = sim
        .at_instant("read metadata topic", metadata_topic(sim, "O", &group))
        .await??;
    let metadata = TopicBlock::install(sim, "V", &topic)?;
    let hold = InboundHold::install(sim, "V")?;
    let quiet = PubSubBlock::install(sim, "V")?;
    let stays_up = arm == Arm::StaysUpThroughOutage;
    if stays_up {
        // V keeps running. Going off the fabric closes every link, so V has
        // no connected peer for the whole outage.
        sim.set_online("V", false)?;
    } else {
        sim.stop("V", RestartMode::Crash).await?;
    }
    metadata.set(true);
    let (status, removed) = sim
        .api(
            signer,
            Method::DELETE,
            &format!("/groups/{group}/members/{r_hex}"),
            None,
        )
        .await?;
    ensure!(
        status.is_success(),
        "{signer} removes R: {status} {removed}"
    );
    sim.until("the removal advances the epoch", SETUP, async |s: &Sim| {
        epoch_now(s, signer, &group).await.is_ok_and(|now| now > e)
    })
    .await?;
    let ahead = epoch(sim, signer, &group).await?;
    let silent = matches!(
        arm,
        Arm::Silent | Arm::SilentAfterSignerRestart | Arm::StaysUpThroughOutage
    );
    if arm == Arm::SilentAfterSignerRestart {
        // The signer's in-memory catch-up log goes with the restart. Only
        // what it saved can serve V.
        sim.stop(signer, RestartMode::Crash).await?;
        sim.start_again(signer).await?;
        let reloaded = epoch(sim, signer, &group).await?;
        ensure!(
            reloaded == ahead,
            "INFRA: {signer} reloaded epoch {reloaded}, not {ahead}"
        );
        mesh(sim, &["O", "B"]).await?;
    }
    sim.within(
        "V stays down past the metadata resends",
        OFFLINE.saturating_add(Duration::from_secs(2)),
        async { tokio::time::sleep(OFFLINE).await },
    )
    .await?;
    // V measures its outage from the up time it last recorded, on the wall
    // clock. With the shim that clock is virtual, so the record is already
    // OFFLINE old. Without it (the default nextest profile) the ten virtual
    // minutes pass in moments of real time, so write the record V would
    // hold after a real ten-minute outage.
    let backdated = silent && !stays_up && !crate::w3h_inline::shim_active();
    if backdated {
        let alive = sim.data_dir("V")?.join("treekem-alive");
        let ago_ms = u64::try_from(OFFLINE.as_millis())?;
        let last_up = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis()
            .saturating_sub(u128::from(ago_ms));
        ensure!(
            alive.exists(),
            "INFRA: V left no up-time record at {}",
            alive.display()
        );
        std::fs::write(&alive, last_up.to_string())?;
    }
    // Hold V's application traffic until the preconditions are witnessed,
    // so nothing can move V past e before the deliberate write.
    hold.set(!silent);
    // In the silent arms, block non-DM pubsub during the R5 quiet window so
    // no later-epoch traffic arrives before the blind-probe skip is checked.
    quiet.set(silent);
    if stays_up {
        let peers = connected_peer_count(sim, "V").await;
        ensure!(
            peers == 0,
            "INFRA: V still has {peers} connected peers off the fabric"
        );
        sim.set_online("V", true)?;
        // Nothing redials a peer that went off the fabric, so the signer
        // dials V, as the network would once it is back. V sees an inbound
        // connection: the first peer after its isolation.
        let network = sim
            .state(signer)?
            .agent
            .network()
            .cloned()
            .context("the signer has no network")?;
        let addr = super::sim_addr(sim.node_index("V")?)?;
        sim.within(
            "the signer dials V",
            Duration::from_secs(10),
            network.connect_addr(addr),
        )
        .await?
        .map_err(|error| anyhow::anyhow!("the signer could not dial V: {error}"))?;
    } else {
        sim.start_again("V").await?;
    }
    let loaded = epoch(sim, "V", &group).await?;
    ensure!(
        loaded == e,
        "INFRA: V is at epoch {loaded} when it comes back, not the epoch {e} it held"
    );
    mesh(sim, labels).await?;
    sim.until("V is connected to the signer", SETUP, async |s: &Sim| {
        connected_to(s, "V", signer).await
    })
    .await?;
    // Empty in the plain arm: O is the only admin. The decoys go off the
    // fabric only now, so V still has its usual peers to come back to.
    for decoy in &decoys {
        sim.set_online(decoy, false)?;
    }
    for decoy in &decoys {
        let peer = sim.peer(decoy)?;
        ensure!(
            sim.fabric().is_online(&peer) == Some(false),
            "INFRA: decoy {decoy} is still on the fabric"
        );
        ensure!(
            sees_admin(sim, "V", &group, decoy).await?,
            "INFRA: V does not list decoy {decoy} as an admin candidate"
        );
    }
    let restarted = epoch(sim, "V", &group).await?;
    ensure!(
        silent || restarted == e,
        "INFRA: V left epoch {e} for {restarted} while its traffic was held"
    );
    let reopened = open_store(sim, "V", &group).await?;
    ensure!(reopened == store, "V reopened {reopened}, expected {store}");
    let held_frames = hold.dropped();
    hold.set(false);
    let linked_at_start = connected_to(sim, "V", signer).await;
    ensure!(
        linked_at_start,
        "INFRA: V lost its link to the signer during the hold"
    );
    let _ = sim
        .fabric()
        .mark_indexed("case: V is back at epoch e; the signer is at e+1");
    receipt.setup_done(at(sim));
    receipt.evidence(
        "returning_member_missed_the_removal",
        loaded == e && (silent || restarted == e) && ahead > e,
        format!(
            "V loaded={loaded} V before release={restarted} {signer}={ahead} e={e} \
             frames held toward V={held_frames}"
        ),
        at(sim),
    );
    if arm == Arm::SignerAfterThreeOfflineAdmins {
        let order: Vec<&str> = admins.iter().map(|(_, label)| *label).collect();
        receipt.evidence(
            "signer_ranks_after_three_offline_admins",
            decoys.len() == 3 && !decoys.contains(&signer),
            format!("admin order by agent id {order:?}; signer {signer}; down {decoys:?}"),
            at(sim),
        );
    }

    let served_before = served_pages(sim, signer)?;
    if silent {
        sim.within(
            "R5 quiet window before later-epoch traffic",
            QUIET_WINDOW.saturating_add(Duration::from_secs(2)),
            async { tokio::time::sleep(QUIET_WINDOW).await },
        )
        .await?;
        let served_during_quiet = served_pages(sim, signer)?.saturating_sub(served_before);
        let v_after_quiet = epoch(sim, "V", &group).await?;
        let quiet_dropped = quiet.dropped();
        quiet.set(false);
        let stayed_behind = match arm {
            Arm::SilentAfterSignerRestart | Arm::StaysUpThroughOutage => v_after_quiet == e,
            _ => true,
        };
        receipt.evidence(
            "no_blind_catchup_probe_while_silent",
            served_during_quiet == 0 && stayed_behind,
            format!(
                "V after quiet={v_after_quiet} e={e} pages served while quiet={served_during_quiet}"
            ),
            at(sim),
        );
        receipt.note(format!(
            "pubsub frames toward V dropped during quiet window={quiet_dropped}; \
             up-time record backdated (no shim)={backdated}"
        ));
    }
    let ticks: u32 = 1;
    let write_mark = sim
        .fabric()
        .mark_indexed("case: signer writes later-epoch store entry");
    let written_at = at(sim);
    put_value(sim, signer, &store, "w3h-1427-ahead", "e+1").await?;
    let mut seen = Observations::default();
    let mut first_move: Option<String> = None;
    let waited = sim
        .until("V reaches the signer's epoch", CATCHUP, async |s: &Sim| {
            let Some(v) = seen.observe(epoch_now(s, "V", &group)).await else {
                return true;
            };
            if v > e && first_move.is_none() {
                let pages: Vec<(&str, usize)> = admins
                    .iter()
                    .map(|(_, label)| (*label, served_pages(s, label).unwrap_or(0)))
                    .collect();
                first_move = Some(format!(
                    "first move of V past e={e}: to {v} at {} us, after the write \
                     at {written_at} us; pages served so far by admin {pages:?}",
                    s.fabric().now().as_micros()
                ));
            }
            let Some(now) = seen.observe(epoch_now(s, signer, &group)).await else {
                return true;
            };
            v == now
        })
        .await;
    if let Err(error) = waited {
        if !expired(&error) {
            return Err(error);
        }
    }
    seen.verify("V reaches the signer's epoch")?;
    let v_epoch = epoch(sim, "V", &group).await?;
    let signer_epoch = epoch(sim, signer, &group).await?;
    let served = served_pages(sim, signer)?.saturating_sub(served_before);
    let caught_up = v_epoch == signer_epoch;
    receipt.note(first_move.unwrap_or_else(|| format!("V never moved past e={e}")));

    let mut data_ok = false;
    if caught_up {
        put_value(sim, signer, &store, "w3h-1427-after", "seen").await?;
        let read = sim
            .until("V reads the signer's next write", DATA, async |s: &Sim| {
                read_value(s, "V", &store, "w3h-1427-after")
                    .await
                    .as_deref()
                    == Some("seen")
            })
            .await;
        put_value(sim, "V", &store, "w3h-1427-back", "heard").await?;
        let heard = sim
            .until("the signer reads V's write", DATA, async |s: &Sim| {
                read_value(s, signer, &store, "w3h-1427-back")
                    .await
                    .as_deref()
                    == Some("heard")
            })
            .await;
        for outcome in [&read, &heard] {
            if let Err(error) = outcome {
                if !expired(error) {
                    anyhow::bail!("{error:#}");
                }
            }
        }
        data_ok = read.is_ok() && heard.is_ok();
        receipt.note(format!(
            "data plane after catch-up: V read={} signer read={}",
            read.is_ok(),
            heard.is_ok()
        ));
    }

    let signer_peer = sim.peer(signer)?;
    let v_peer = sim.peer("V")?;
    let traffic = sim
        .fabric()
        .delivered_writes_after(&signer_peer, &v_peer, write_mark)
        .into_iter()
        .filter(|(write, _)| write.lane.class == LaneClass::PubSub)
        .count();
    receipt.request_delivered(
        "later_epoch_store_writes_reached_the_returning_member",
        ticks > 0 && traffic > 0,
        format!("signer writes={ticks} pubsub frames signer->V={traffic}"),
        at(sim),
    );
    receipt.note(format!(
        "metadata-topic frames toward V dropped={}",
        metadata.dropped()
    ));
    let passed = caught_up && data_ok;
    if !passed {
        receipt.cause(
            "returning member stays at epoch e and the signer serves it no catch-up page",
            Some(format!(
                "V={v_epoch} {signer}={signer_epoch} e={e} pages served by {signer}={served}"
            )),
            v_epoch == e && served == 0,
            at(sim),
        );
    }
    receipt.note(format!(
        "arm={arm:?} signer={signer} V={v_epoch} {signer}={signer_epoch} e={e} \
         pages served={served} writes={ticks}"
    ));
    receipt.finish(FINAL, passed, at(sim));
    Ok(())
}

async fn run(case: &str, seed: u64, arm: Arm) -> Receipt {
    let mut receipt = Receipt::new(case, seed);
    receipt.note(
        "#1427. V crash-stops at TreeKEM epoch e. A removal moves the group \
         to e+1 while V is down for ten virtual minutes. V starts again with \
         no later membership event; only store traffic from e+1 reaches it.",
    );
    match Sim::start(case, seed, arm.labels()).await {
        Ok(mut sim) => {
            if let Err(error) = scenario(&mut sim, arm, &mut receipt).await {
                receipt.infra(format!("{error:#}"), sim.fabric().now().as_micros());
            }
            if let Err(error) = sim.finish().await {
                receipt.infra(format!("finish: {error:#}"), 0);
            }
        }
        Err(error) => receipt.infra(format!("sim: {error:#}"), 0),
    }
    if receipt.verdict().is_none() || receipt.has_infra() {
        receipt.reclassify(FINAL);
    }
    receipt.emit();
    receipt
}

async fn expect(case: &str, seed: u64, arm: Arm, want: Verdict) -> Result<()> {
    let receipt = run(case, seed, arm).await;
    ensure!(
        receipt.verdict() == Some(want),
        "{case}: expected {want:?}, got {:?}",
        receipt.verdict()
    );
    Ok(())
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "W3-H daemon cases run in the Linux isolated namespace only"
)]
fn w3h_1427_offline_member_reaches_the_epoch_it_missed() -> Result<()> {
    super::block_on_paused(async move {
        expect(
            "w3h_1427_offline_member_reaches_the_epoch_it_missed",
            0x1427_0001,
            Arm::Plain,
            Verdict::Green,
        )
        .await
    })
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "W3-H daemon cases run in the Linux isolated namespace only"
)]
fn w3h_1427_catchup_moves_past_three_offline_admins_to_the_signer() -> Result<()> {
    super::block_on_paused(async move {
        expect(
            "w3h_1427_catchup_moves_past_three_offline_admins_to_the_signer",
            0x1427_0002,
            Arm::SignerAfterThreeOfflineAdmins,
            Verdict::Green,
        )
        .await
    })
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "W3-H daemon cases run in the Linux isolated namespace only"
)]
fn w3h_1427_silent_return_reaches_the_epoch() -> Result<()> {
    super::block_on_paused(async move {
        expect(
            "w3h_1427_silent_return_reaches_the_epoch",
            0x1427_0003,
            Arm::Silent,
            Verdict::Green,
        )
        .await
    })
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "W3-H daemon cases run in the Linux isolated namespace only"
)]
fn w3h_1427_silent_return_after_signer_restart_reaches_the_epoch() -> Result<()> {
    super::block_on_paused(async move {
        expect(
            "w3h_1427_silent_return_after_signer_restart_reaches_the_epoch",
            0x1427_0004,
            Arm::SilentAfterSignerRestart,
            Verdict::Green,
        )
        .await
    })
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "W3-H daemon cases run in the Linux isolated namespace only"
)]
fn w3h_1427_member_up_through_an_outage_reaches_the_epoch() -> Result<()> {
    super::block_on_paused(async move {
        expect(
            "w3h_1427_member_up_through_an_outage_reaches_the_epoch",
            0x1427_0005,
            Arm::StaysUpThroughOutage,
            Verdict::Green,
        )
        .await
    })
}
