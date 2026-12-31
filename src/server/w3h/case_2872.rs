//! W3-H cases for #2872: `[gossip] group_delivery` on real daemons.
//!
//! O is every node's bootstrap peer and a Full relay that is never in the
//! group and never changes mode, as an older release would behave. A owns a
//! `private_secure` group and B joins it. The oracle reads the fabric's raw
//! writes: a frame counts when its bytes name the store topic id or the
//! `/state-sync` topic id, whatever its kind or lane, control batches
//! included. It cannot see inside a sealed DM, so the Leaf Filter paths rely on
//! their unit tests.
//!
//! - `open` is the positive control: O gets store frames.
//! - `observe` sends what `open` sends, and its counter moves.
//! - `roster` sends O nothing, while A and B converge directly, also after B
//!   restarts with an empty binding cache. After A removes B, B gets no store
//!   data; a frame that B still sends may be answered with a PRUNE.
//! - With no direct A-B path, `roster` reports `no_path` and neither member
//!   sends O a store frame. `open` converges.

#![cfg(test)]

use super::control::{
    create_group, invite, join, local_membership, mesh, open_store, put_value, read_value,
    try_open_store,
};
use super::*;
use crate::gossip::GroupDelivery;
use crate::network::sim::{Fault, LaneClass, Write};
use anyhow::ensure;

const SEED: u64 = 0x2872_0001;
const SEAT_BUDGET: Duration = secs(180);
const READ_BUDGET: Duration = secs(180);
/// Longer than one digest-beacon and one Leaf maintenance interval.
const QUIET: Duration = secs(90);

struct Group {
    id: String,
    store: String,
}

fn topic_ids(store: &str) -> [[u8; 32]; 2] {
    [store.to_string(), format!("{store}/state-sync")]
        .map(|name| *saorsa_gossip_types::TopicId::from_entity(name.as_bytes()).as_bytes())
}

/// Writes from `src` to `dst` after the first `skip` that name the store.
fn store_frames(
    sim: &Sim,
    store: &str,
    src: &str,
    dst: &str,
    skip: usize,
) -> Result<Vec<Arc<[u8]>>> {
    let (src, dst) = (sim.peer(src)?.0, sim.peer(dst)?.0);
    let ids = topic_ids(store);
    Ok(sim
        .fabric()
        .writes()
        .iter()
        .skip(skip)
        .filter(|write| write.lane.src == src && write.lane.dst == dst)
        .filter(|write| {
            ids.iter()
                .any(|id| write.bytes.windows(id.len()).any(|window| window == id))
        })
        .map(|write| Arc::clone(&write.bytes))
        .collect())
}

/// Whether a pubsub write is only a PRUNE for one topic: a signed frame, or an
/// unsigned control batch of one operation.
fn is_prune(bytes: &[u8]) -> bool {
    use crate::network::upload_cap::{
        decode_pubsub_message_header, strip_pubsub_priority_hint, SG_CONTROL_BATCH_MARKER,
    };
    const ONE_PRUNE: [u8; 2] = [1, 2];
    let Some(frame) = bytes.get(1..).and_then(strip_pubsub_priority_hint) else {
        return false;
    };
    match frame.strip_prefix(SG_CONTROL_BATCH_MARKER) {
        Some(batch) => batch.len() == ONE_PRUNE.len() + 32 && batch.starts_with(&ONE_PRUNE),
        None => decode_pubsub_message_header(frame)
            .is_some_and(|header| header.kind == saorsa_gossip_types::MessageKind::Prune),
    }
}

fn nothing_reached_the_relay(sim: &Sim, store: &str) -> Result<()> {
    for member in ["A", "B"] {
        let leaked = store_frames(sim, store, member, "O", 0)?.len();
        ensure!(leaked == 0, "{member} sent O {leaked} store frames");
    }
    Ok(())
}

async fn wait_value(sim: &Sim, label: &str, store: &str, key: &str, value: &str) -> Result<()> {
    sim.until(
        &format!("{label} reads {key}"),
        READ_BUDGET,
        async |s: &Sim| read_value(s, label, store, key).await.as_deref() == Some(value),
    )
    .await
}

async fn delivery(sim: &Sim, label: &str, store: &str) -> serde_json::Value {
    sim.request(label, Method::GET, "/diagnostics/state-sync", None)
        .await
        .map(|(_, body)| body["stores"][store]["delivery"].clone())
        .unwrap_or_default()
}

async fn counters(sim: &Sim, label: &str) -> Result<serde_json::Value> {
    let (status, body) = sim
        .api(label, Method::GET, "/diagnostics/gossip", None)
        .await?;
    ensure!(status.is_success(), "{label} diagnostics: {status}");
    Ok(body["group_delivery"].clone())
}

async fn would_refuse_frames(sim: &Sim, label: &str) -> u64 {
    sim.request(label, Method::GET, "/diagnostics/gossip", None)
        .await
        .ok()
        .filter(|(status, _)| status.is_success())
        .and_then(|(_, body)| body["group_delivery"]["would_refuse_frames"].as_u64())
        .unwrap_or_default()
}

async fn drain_match(
    sub: &mut crate::gossip::pubsub::Subscription,
    sender: crate::identity::AgentId,
    payload: &[u8],
) -> bool {
    loop {
        let next = tokio::select! {
            biased;
            msg = sub.recv() => msg,
            () = std::future::ready(()) => return false,
        };
        match next {
            Some(msg) if msg.sender == Some(sender) && msg.payload.as_ref() == payload => {
                return true;
            }
            Some(_) => {}
            None => return false,
        }
    }
}

async fn wait_path(sim: &Sim, label: &str, store: &str, path: &str) -> Result<()> {
    sim.until(
        &format!("{label} reports path {path}"),
        SEAT_BUDGET,
        async |s: &Sim| delivery(s, label, store).await["path"] == path,
    )
    .await
}

/// Start O, A and B, seat B in A's group and open the store on both.
async fn seat(sim: &mut Sim, mode: GroupDelivery, direct: bool) -> Result<Group> {
    for label in ["A", "B"] {
        sim.set_group_delivery(label, mode);
    }
    sim.set_group_delivery("O", GroupDelivery::Open);
    if !direct {
        let (a, b) = (sim.ids("A")?.1 .0, sim.ids("B")?.1 .0);
        sim.fabric()
            .set_partitioned(&ant_quic::PeerId(a), &ant_quic::PeerId(b), true);
        sim.fabric().add_rule(move |write: &Write| {
            let between = (write.lane.src == a && write.lane.dst == b)
                || (write.lane.src == b && write.lane.dst == a);
            let relayed = write.lane.class == LaneClass::RelayedDm
                && (write.lane.src == a || write.lane.src == b);
            if between || relayed {
                Fault::Drop
            } else {
                Fault::Pass
            }
        });
    }
    sim.start_node_with("O", Provision::default()).await?;
    sim.state("O")?
        .agent
        .pubsub()
        .context("O has no pubsub")?
        .set_participation(
            crate::gossip::ParticipationMode::Full,
            "w3h: O is the relay seed",
        )
        .await;
    for label in ["A", "B"] {
        sim.start_node_with(label, Provision::default()).await?;
        mesh(sim, &["O", label]).await?;
    }
    let id = create_group(sim, "A").await?;
    let link = invite(sim, "A", &id).await?;
    join(sim, "B", &link).await?;
    sim.until("B is active", SEAT_BUDGET, async |s: &Sim| {
        local_membership(s, "B", &id).await.as_deref() == Some("active")
    })
    .await?;
    let store = open_store(sim, "A", &id).await?;
    sim.until("B opens the store", SEAT_BUDGET, async |s: &Sim| {
        try_open_store(s, "B", &id).await.is_ok()
    })
    .await?;
    if direct {
        connect(sim).await?;
    }
    Ok(Group { id, store })
}

/// The peers' own dial may win; otherwise A dials B.
async fn connect(sim: &Sim) -> Result<()> {
    let b = sim.peer("B")?;
    let address = sim_addr(sim.node_index("B")?)?;
    let network = sim
        .state("A")?
        .agent
        .network()
        .cloned()
        .context("A has no network")?;
    sim.until("A and B are linked", SEAT_BUDGET, async |_: &Sim| {
        if !network.is_connected(&b).await {
            let _ = network.connect_addr(address).await;
        }
        network.is_connected(&b).await
    })
    .await
}

async fn quiet(sim: &Sim, what: &str) -> Result<()> {
    sim.within(what, QUIET + secs(1), async {
        tokio::time::sleep(QUIET).await;
    })
    .await
}

async fn relayed(sim: &mut Sim, mode: GroupDelivery) -> Result<()> {
    let group = seat(sim, mode, true).await?;
    put_value(sim, "A", &group.store, "k1", "v1").await?;
    wait_value(sim, "B", &group.store, "k1", "v1").await?;
    quiet(sim, "beacons and Leaf maintenance run").await?;

    let to_relay = store_frames(sim, &group.store, "A", "O", 0)?.len()
        + store_frames(sim, &group.store, "B", "O", 0)?.len();
    let stats = counters(sim, "A").await?;
    ensure!(stats["mode"] == serde_json::json!(mode), "{stats}");
    if mode != GroupDelivery::Roster {
        ensure!(to_relay > 0, "positive control: O got no store frame");
        let before = stats["would_refuse_frames"].as_u64().unwrap_or_default()
            + counters(sim, "B").await?["would_refuse_frames"]
                .as_u64()
                .unwrap_or_default();
        const PROBE: &[u8] = b"w3h-2872-relay-probe";
        let o_agent = sim.ids("O")?.0;
        let a_peer = saorsa_gossip_types::PeerId::new(sim.peer("A")?.0);
        let pubsub_o = sim.state("O")?.agent.pubsub().context("O has no pubsub")?;
        let pubsub_a = sim.state("A")?.agent.pubsub().context("A has no pubsub")?;
        let pubsub_b = sim.state("B")?.agent.pubsub().context("B has no pubsub")?;
        let (mut sub_a, mut sub_b) = sim
            .within("subscribe to store for relay probe", SEAT_BUDGET, async {
                (
                    pubsub_a.subscribe(group.store.clone()).await,
                    pubsub_b.subscribe(group.store.clone()).await,
                )
            })
            .await?;
        let outcome = sim
            .within("O publishes an ordinary store frame", READ_BUDGET, async {
                pubsub_o
                    .publish_with_target(
                        group.store.clone(),
                        bytes::Bytes::from_static(PROBE),
                        a_peer,
                        READ_BUDGET,
                    )
                    .await
            })
            .await??;
        ensure!(
            outcome == saorsa_gossip_pubsub::TargetedPublishOutcome::Sent,
            "O publish_with_target: {outcome:?}"
        );
        let mut received = false;
        let wait_result = sim
            .until(
                "A or B receives O's store frame",
                READ_BUDGET,
                async |s: &Sim| {
                    if !received {
                        received = drain_match(&mut sub_a, o_agent, PROBE).await
                            || drain_match(&mut sub_b, o_agent, PROBE).await;
                    }
                    if !received {
                        return false;
                    }
                    mode != GroupDelivery::Observe
                        || would_refuse_frames(s, "A").await + would_refuse_frames(s, "B").await
                            > before
                },
            )
            .await;
        let _ = sim
            .within("close store probe subscriptions", SEAT_BUDGET, async {
                sub_a.close_and_unsubscribe().await;
                sub_b.close_and_unsubscribe().await;
            })
            .await;
        wait_result?;

        let stats_a = counters(sim, "A").await?;
        let stats_b = counters(sim, "B").await?;
        let counted = stats_a["would_refuse_frames"].as_u64().unwrap_or_default()
            + stats_b["would_refuse_frames"].as_u64().unwrap_or_default();
        ensure!(
            (counted > 0) == (mode == GroupDelivery::Observe),
            "{counted}"
        );
        ensure!(stats_a["refused_inbound"] == 0, "{stats_a}");
        ensure!(stats_b["refused_inbound"] == 0, "{stats_b}");
        return Ok(());
    }
    nothing_reached_the_relay(sim, &group.store)?;
    wait_path(sim, "A", &group.store, "direct").await?;

    sim.restart("B", RestartMode::Graceful).await?;
    mesh(sim, &["O", "B"]).await?;
    sim.until("B reopens the store", SEAT_BUDGET, async |s: &Sim| {
        try_open_store(s, "B", &group.id).await.is_ok()
    })
    .await?;
    connect(sim).await?;
    wait_path(sim, "B", &group.store, "direct").await?;
    put_value(sim, "A", &group.store, "k2", "v2").await?;
    wait_value(sim, "B", &group.store, "k2", "v2").await?;

    let b_hex = sim.agent_hex("B")?;
    let (status, body) = sim
        .api(
            "A",
            Method::DELETE,
            &format!("/groups/{}/members/{b_hex}", group.id),
            None,
        )
        .await?;
    ensure!(status.is_success(), "A removes B: {status} {body}");
    wait_path(sim, "A", &group.store, "not_applicable").await?;
    let removed_at = sim.fabric().writes().len();
    put_value(sim, "A", &group.store, "k3", "v3").await?;
    quiet(sim, "frames after the removal").await?;
    let leaked = store_frames(sim, &group.store, "A", "B", removed_at)?
        .iter()
        .filter(|bytes| !is_prune(bytes))
        .count();
    ensure!(leaked == 0, "removed B got {leaked} store frames");
    nothing_reached_the_relay(sim, &group.store)
}

async fn unlinked(sim: &mut Sim, mode: GroupDelivery) -> Result<()> {
    let group = seat(sim, mode, false).await?;
    put_value(sim, "A", &group.store, "k1", "v1").await?;
    if mode != GroupDelivery::Roster {
        return wait_value(sim, "B", &group.store, "k1", "v1").await;
    }
    wait_path(sim, "A", &group.store, "no_path").await?;
    quiet(sim, "no relay path is used").await?;
    ensure!(read_value(sim, "B", &group.store, "k1").await.is_none());
    nothing_reached_the_relay(sim, &group.store)
}

#[test]
fn only_a_lone_prune_counts_as_one() {
    use crate::network::upload_cap::{SG_CONTROL_BATCH_MARKER, SG_KEY_CACHE_V3_MARKER};
    use saorsa_gossip_types::{MessageHeader, MessageKind, TopicId};
    let topic = TopicId::from_entity(b"store");
    let signed = |marker: &[u8], kind| {
        let header = postcard::to_stdvec(&MessageHeader::new(topic, kind, 1)).expect("header");
        [&[0], marker, &header].concat()
    };
    let batch = |ops: &[&[u8]]| {
        let count = [ops.len() as u8];
        [&[0], SG_CONTROL_BATCH_MARKER, &count, &ops.concat()].concat()
    };
    let prune = [&[2], topic.as_bytes().as_slice()].concat();
    let ihave = [&[0], topic.as_bytes().as_slice(), &[1], &[7; 32]].concat();
    assert!(is_prune(&signed(b"", MessageKind::Prune)));
    assert!(is_prune(&batch(&[&prune])));
    for other in [
        signed(b"", MessageKind::Eager),
        signed(SG_KEY_CACHE_V3_MARKER, MessageKind::IHave),
        batch(&[&ihave]),
        batch(&[&prune, &ihave]),
        Vec::new(),
    ] {
        assert!(!is_prune(&other));
    }
}

macro_rules! cases {
    ($($name:ident: $scenario:ident($mode:ident);)*) => {$(
        #[test]
        #[cfg_attr(
            not(target_os = "linux"),
            ignore = "W3-H daemon cases run in the Linux isolated namespace only"
        )]
        fn $name() -> Result<()> {
            super::block_on_paused(async move {
                let mut sim = Sim::empty(stringify!($name), SEED, &["O", "A", "B"])?;
                let outcome = $scenario(&mut sim, GroupDelivery::$mode).await;
                sim.conclude(outcome).await
            })
        }
    )*};
}

cases! {
    w3h_2872_open_relay_gets_store_frames: relayed(Open);
    w3h_2872_observe_counts_and_changes_nothing: relayed(Observe);
    w3h_2872_roster_relay_gets_no_store_frame: relayed(Roster);
    w3h_2872_open_converges_through_the_relay: unlinked(Open);
    w3h_2872_roster_reports_no_path: unlinked(Roster);
}
