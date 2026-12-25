//! W3-H case for the mootstone report (10 Dec 2026): an admin and its
//! joiners with no direct QUIC path between them, as across two symmetric
//! NATs.
//!
//! Nodes O (every node's bootstrap peer, a Full gossip participant like the
//! deployment's relay seeds), A (the owner) and the joiners B and C.
//! The fabric partitions A from B and from C, so no side can open a
//! connection to the other, and drops every Direct and RelayedDm frame
//! between them. PubSub through O stays open, so gossip-inbox DMs still
//! flow both ways.
//!
//! 1. A creates a `private_secure` group and invites B.
//! 2. B redeems the invite. Its join volley reaches A over the topic mesh
//!    and A seats B.
//! 3. A sends the join result and the TreeKEM Welcome to B. The pinned
//!    raw-QUIC exchange has no connection to write on.
//! 4. B must report `active` and open the group store, which needs the
//!    group key the Welcome carries, and A must count inbox fallbacks.
//! 5. A invites C and then renames the group [`RENAMES`] times, so C's join
//!    result carries more than one direct message holds. A stages it as a
//!    control blob and sends C a reference; C pulls the chunks.
//! 6. C must report `active`, and A's reference and chunks to C must have
//!    gone on the admitted inbox leg.
//!
//! Baseline on main (7d3b34ef2): every admin-to-joiner join artifact is
//! pinned-only, so B never receives the result or the Welcome, never turns
//! `active`, and the case is RED. Fixed: after the transport failure, each
//! frame takes one admitted gossip-inbox publish and B and C install the
//! group.

use super::control::try_open_store;
use super::control::{create_group, invite, join, local_membership, members, mesh, open_store};
use super::receipt::{Receipt, Verdict};
use super::*;
use crate::network::sim::{Fault, LaneClass, Write};
use anyhow::{ensure, Context as _};
use serde_json::json;

const CASE: &str = "w3h_join_no_direct_path_completes_over_the_inbox";
const SEED: u64 = 0x10D1_0001;

/// Virtual-time budget for a joiner to report active membership.
const ACTIVE_BUDGET: Duration = secs(180);

/// Renames between C's invite and its join. Each carried metadata event
/// holds an ML-DSA-65 signature, so this many put C's join result over
/// `x0x::dm::BASELINE_MAX_PAYLOAD_BYTES`.
const RENAMES: usize = 24;

fn is_point_to_point(write: &Write) -> bool {
    matches!(write.lane.class, LaneClass::Direct | LaneClass::RelayedDm)
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "W3-H daemon cases run in the Linux isolated namespace only"
)]
fn w3h_join_no_direct_path_completes_over_the_inbox() -> Result<()> {
    super::block_on_paused(async move {
        let receipt = run(CASE, SEED).await;
        ensure!(
            receipt.verdict() == Some(Verdict::Green),
            "{CASE} verdict {:?}, expected GREEN",
            receipt.verdict()
        );
        Ok(())
    })
}

async fn run(case: &str, seed: u64) -> Receipt {
    let mut receipt = Receipt::new(case, seed);
    receipt.note(
        "A is partitioned from B and C and every Direct or RelayedDm frame \
         between them is dropped; PubSub through O is open. Welcome delivery \
         is observed on the joiners: active membership plus opening the \
         group store. C's join result is chunked.",
    );
    match Sim::empty(case, seed, &["O", "A", "B", "C"]) {
        Ok(mut sim) => {
            if let Err(error) = scenario(&mut sim, &mut receipt).await {
                receipt.infra(format!("{error:#}"), sim.fabric().now().as_micros());
            }
            if let Err(error) = sim.finish().await {
                receipt.infra(format!("finish: {error:#}"), 0);
            }
        }
        Err(error) => receipt.infra(format!("sim: {error:#}"), 0),
    }
    if receipt.verdict().is_none() || receipt.has_infra() {
        receipt.reclassify(CASE);
    }
    receipt.emit();
    receipt
}

fn at(sim: &Sim) -> u128 {
    sim.fabric().now().as_micros()
}

/// A's admin-to-joiner frames of `kind` to `joiner` that took the admitted
/// inbox leg.
fn inbox_frames(sim: &Sim, joiner_hex: &str, kind: &str) -> Result<usize> {
    let state = sim.state("A")?;
    let transports = state
        .named_group_test_recorders
        .join_artifact_transports
        .lock()
        .map_err(|_| anyhow::anyhow!("join artifact transport recorder poisoned"))?;
    Ok(transports
        .iter()
        .filter(|(recipient, frame, path)| {
            recipient == joiner_hex && *frame == kind && *path == "admitted_inbox"
        })
        .count())
}

async fn wait_active(sim: &Sim, joiner: &str, group: &str) -> bool {
    sim.until(
        &format!("{joiner} reports active membership"),
        ACTIVE_BUDGET,
        async |s: &Sim| local_membership(s, joiner, group).await.as_deref() == Some("active"),
    )
    .await
    .is_ok()
}

fn fail_undeliverable(sim: &Sim, receipt: &mut Receipt, joiner: &str, group: &str) -> Result<()> {
    let a_counters = sim
        .state("A")?
        .groups_diagnostics
        .counters_for_testing(group);
    receipt.cause(
        "join_artifacts_undeliverable_without_a_direct_path",
        Some(format!(
            "{joiner} never reported active membership inside the {} s budget; \
             the admin-to-joiner join artifacts had no path to {joiner} \
             (A: inbox_fallbacks={} sends_failed={})",
            ACTIVE_BUDGET.as_secs(),
            a_counters.join_artifact_inbox_fallbacks,
            a_counters.join_artifact_sends_failed,
        )),
        true,
        at(sim),
    );
    receipt.finish(CASE, false, at(sim));
    Ok(())
}

async fn scenario(sim: &mut Sim, receipt: &mut Receipt) -> Result<()> {
    let a = sim.ids("A")?.1 .0;
    let joiners = [sim.ids("B")?.1 .0, sim.ids("C")?.1 .0];
    for joiner in joiners {
        sim.fabric()
            .set_partitioned(&ant_quic::PeerId(a), &ant_quic::PeerId(joiner), true);
    }
    sim.fabric().add_rule(move |write: &Write| {
        let between = joiners.iter().any(|joiner| {
            (write.lane.src == a && write.lane.dst == *joiner)
                || (write.lane.src == *joiner && write.lane.dst == a)
        });
        let relayed = write.lane.class == LaneClass::RelayedDm
            && (write.lane.src == a || joiners.contains(&write.lane.src));
        if is_point_to_point(write) && (between || relayed) {
            Fault::Drop
        } else {
            Fault::Pass
        }
    });

    sim.start_node_with("O", Provision::default()).await?;
    // O stands for the deployment's seed, a relay node: Full gossip
    // participation forwards the inbox topics it does not subscribe to.
    sim.state("O")?
        .agent
        .pubsub()
        .context("O has no pubsub")?
        .set_participation(
            crate::gossip::ParticipationMode::Full,
            "w3h: O is the relay seed",
        )
        .await;
    sim.start_node_with("A", Provision::default()).await?;
    mesh(sim, &["O", "A"]).await?;
    sim.start_node_with("B", Provision::default()).await?;
    mesh(sim, &["O", "B"]).await?;
    sim.start_node_with("C", Provision::default()).await?;
    mesh(sim, &["O", "C"]).await?;
    let group = create_group(sim, "A").await?;
    let link = invite(sim, "A", &group).await?;
    receipt.setup_done(at(sim));

    join(sim, "B", &link).await?;

    let b_hex = sim.agent_hex("B")?;
    sim.until("A seats B", secs(180), async |s: &Sim| {
        members(s, "A", &group)
            .await
            .is_ok_and(|listed| listed.contains(&b_hex))
    })
    .await?;
    receipt.evidence(
        "a_seats_b_over_the_topic_mesh",
        true,
        b_hex.clone(),
        at(sim),
    );
    receipt.request_delivered(
        "b_join_volley_reaches_a_without_a_direct_path",
        true,
        "A seated B although A and B share no connection",
        at(sim),
    );
    sim.fabric().mark("checkpoint: A seated B");

    if !wait_active(sim, "B", &group).await {
        return fail_undeliverable(sim, receipt, "B", &group);
    }
    receipt.evidence(
        "b_installs_the_group_without_a_direct_path",
        true,
        "membership_state=active",
        at(sim),
    );
    sim.fabric().mark("checkpoint: B is active");

    let fallbacks = sim
        .state("A")?
        .groups_diagnostics
        .counters_for_testing(&group)
        .join_artifact_inbox_fallbacks;
    receipt.evidence(
        "a_counts_inbox_fallbacks_for_b",
        fallbacks > 0,
        format!("join_artifact_inbox_fallbacks={fallbacks}"),
        at(sim),
    );
    ensure!(
        fallbacks > 0,
        "B turned active with no inbox fallback counted on A"
    );

    let store = open_store(sim, "A", &group).await?;
    let mut opened = None;
    let mut last = String::new();
    sim.until(
        "B opens the group store",
        secs(60),
        async |s: &Sim| match try_open_store(s, "B", &group).await {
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
    .with_context(|| format!("B last store-open error: {last}"))?;
    ensure!(
        opened.as_deref() == Some(store.as_str()),
        "B opened a different store id: {opened:?}"
    );
    receipt.evidence(
        "b_opens_the_group_store_with_the_welcome_key",
        true,
        store,
        at(sim),
    );
    sim.fabric().mark("checkpoint: B holds the group key");

    let c_link = invite(sim, "A", &group).await?;
    for index in 0..RENAMES {
        let (code, body) = sim
            .api(
                "A",
                Method::PATCH,
                &format!("/groups/{group}"),
                Some(json!({"name": format!("w3h no direct path {index}")})),
            )
            .await?;
        ensure!(code.is_success(), "A renames: {code} {body}");
    }
    sim.fabric()
        .mark("checkpoint: A renamed the group after C's invite");
    join(sim, "C", &c_link).await?;
    if !wait_active(sim, "C", &group).await {
        return fail_undeliverable(sim, receipt, "C", &group);
    }
    let c_hex = sim.agent_hex("C")?;
    let references = inbox_frames(sim, &c_hex, "join_result_reference")?;
    let chunks = inbox_frames(sim, &c_hex, "join_result_chunk")?;
    let chunked = references > 0 && chunks > 0;
    receipt.evidence(
        "c_installs_a_chunked_join_result_over_the_inbox",
        chunked,
        format!("inbox references={references} chunks={chunks}"),
        at(sim),
    );
    ensure!(
        chunked,
        "C turned active without a chunked join result on the inbox leg \
         (references={references} chunks={chunks})"
    );
    sim.fabric().mark("checkpoint: C is active");
    receipt.finish(CASE, true, at(sim));
    Ok(())
}
