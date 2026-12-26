//! `x0x-hostile-peer` — a wire-level fault injector for the x0x resilience soak.
//!
//! It speaks the ant-quic transport directly (same crate and version x0x
//! pins) and deliberately breaks the rules x0x's receive pump, plane gate and
//! the ant-quic reader expect:
//!
//! - `malformed_frames` — frames on every x0x stream-type byte carrying
//!   truncated / random / wrong-shaped bodies, plus unknown type bytes and
//!   empty frames.
//! - `oversized_frames` — DM and gossip frames at and beyond x0x's size caps.
//! - `stalled_streams` — open many uni-streams, write a type byte, never
//!   finish; hold them open (ant-quic READER_STREAM_BUDGET / stream_read_deadline).
//! - `id_churn` — reconnect over and over, each time with a fresh ML-DSA
//!   identity (new machine id), to pressure discovery / connection retention.
//! - `connect_flood` — many rapid short-lived connections from one identity.
//! - `plane_mismatch` — high-rate plane-hello frames with wrong / garbage
//!   plane ids.
//!
//! It never dials anything but the lab bootstrap address it is given, and it
//! only ever sends — it authenticates nothing and claims no identity it could
//! use off the lab. One JSON object is printed per action-summary line so the
//! Python orchestrator can record what it did.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ant_quic::{generate_ml_dsa_keypair, Node, NodeConfig, PeerId};
use anyhow::{anyhow, Context, Result};
use clap::Parser;
use rand::RngCore;

// x0x stream-type bytes (src/network.rs). Gossip 0/1/2 are saorsa-gossip's
// GossipStreamType; 0x10/0x11 are x0x DM / relayed-DM; 0x20 is the plane hello.
const ST_MEMBERSHIP: u8 = 0x00;
const ST_PUBSUB: u8 = 0x01;
const ST_BULK: u8 = 0x02;
const ST_DIRECT: u8 = 0x10;
const ST_RELAYED_DM: u8 = 0x11;
const ST_PLANE_HELLO: u8 = 0x20;

#[derive(Parser, Debug)]
#[command(name = "x0x-hostile-peer")]
struct Cli {
    /// Lab bootstrap address to dial (loopback or a private lab IP only).
    #[arg(long)]
    bootstrap: String,
    /// Fault mode.
    #[arg(long)]
    mode: String,
    /// x0x gossip plane id to present in the plane hello (clears the gate).
    #[arg(long)]
    plane: String,
    /// How long to run, seconds.
    #[arg(long, default_value_t = 60.0)]
    duration: f64,
    /// Our own bind address (loopback by default; a lab IP for multi-host).
    #[arg(long, default_value = "127.0.0.1:0")]
    bind: String,
    /// Label for the JSON action lines.
    #[arg(long, default_value = "hostile")]
    label: String,
}

fn emit(label: &str, action: &str, extra: serde_json::Value) {
    let mut obj = serde_json::json!({ "peer": label, "action": action });
    if let (Some(o), Some(e)) = (obj.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            o.insert(k.clone(), v.clone());
        }
    }
    println!("{obj}");
}

fn plane_hello_frame(plane: &str) -> Vec<u8> {
    // [0x20][len: u8][plane_id]
    let mut f = Vec::with_capacity(2 + plane.len());
    f.push(ST_PLANE_HELLO);
    f.push(plane.len().min(255) as u8);
    f.extend_from_slice(plane.as_bytes());
    f
}

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

async fn new_node(bind: SocketAddr, hub: SocketAddr) -> Result<Node> {
    let (pk, sk) = generate_ml_dsa_keypair().map_err(|e| anyhow!("keygen: {e:?}"))?;
    let cfg = NodeConfig::builder()
        .bind_addr(bind)
        .known_peer(hub)
        .keypair(pk, sk)
        .mdns_enabled(false)
        .port_mapping_enabled(false)
        .max_message_size(8 * 1024 * 1024)
        .build();
    Node::with_config(cfg)
        .await
        .map_err(|e| anyhow!("node: {e:?}"))
}

async fn connect(node: &Node, hub: SocketAddr) -> Result<PeerId> {
    let conn = tokio::time::timeout(Duration::from_secs(20), node.connect_addr(hub))
        .await
        .context("connect timeout")?
        .map_err(|e| anyhow!("connect: {e:?}"))?;
    Ok(conn.peer_id)
}

/// Raw uni-stream write that we can choose NOT to finish.
async fn open_write(node: &Node, peer: &PeerId, data: &[u8], finish: bool) -> Result<()> {
    let conn = node
        .inner_endpoint()
        .get_quic_connection(peer)
        .map_err(|e| anyhow!("get_connection: {e:?}"))?
        .ok_or_else(|| anyhow!("no live connection"))?;
    let mut uni = conn
        .open_uni()
        .await
        .map_err(|e| anyhow!("open_uni: {e:?}"))?;
    uni.write_all(data)
        .await
        .map_err(|e| anyhow!("write: {e:?}"))?;
    if finish {
        let _ = uni.finish();
    } else {
        // Leak the stream handle so the FIN is never sent; the victim's
        // reader task must bound this itself. Keep it alive by forgetting.
        std::mem::forget(uni);
    }
    Ok(())
}

fn deadline(duration: f64) -> Instant {
    Instant::now() + Duration::from_secs_f64(duration.clamp(1.0, 24.0 * 3600.0))
}

async fn mode_malformed(
    node: &Node,
    peer: PeerId,
    plane: &str,
    until: Instant,
    label: &str,
) -> Result<()> {
    // Clear the plane gate first so gossip frames reach the parser.
    let _ = node.send(&peer, &plane_hello_frame(plane)).await;
    let types = [
        ST_MEMBERSHIP,
        ST_PUBSUB,
        ST_BULK,
        ST_DIRECT,
        ST_RELAYED_DM,
        ST_PLANE_HELLO,
        0x7f,
        0xff,
    ];
    let mut sent = 0u64;
    let mut errors = 0u64;
    while Instant::now() < until {
        for &t in &types {
            // A mix of empty, 1-byte, truncated-header, and random bodies.
            for body in [
                vec![t], // type byte only
                {
                    let mut v = vec![t];
                    v.extend_from_slice(&rand_bytes(3));
                    v
                }, // tiny
                {
                    let mut v = vec![t];
                    v.extend_from_slice(&rand_bytes(64));
                    v
                },
                {
                    let mut v = vec![t];
                    v.extend_from_slice(&rand_bytes(4096));
                    v
                },
            ] {
                match node.send(&peer, &body).await {
                    Ok(()) => sent += 1,
                    Err(_) => errors += 1,
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    emit(
        label,
        "malformed_frames",
        serde_json::json!({ "sent": sent, "errors": errors }),
    );
    Ok(())
}

async fn mode_oversized(
    node: &Node,
    peer: PeerId,
    plane: &str,
    until: Instant,
    label: &str,
) -> Result<()> {
    let _ = node.send(&peer, &plane_hello_frame(plane)).await;
    let mut sent = 0u64;
    let mut errors = 0u64;
    // At and beyond x0x caps: DM payload cap is 16 MiB+32; gossip decode cap
    // 4 MiB; ant-quic max_message_size default 4 MiB. We send 1 MiB..6 MiB.
    let sizes = [1usize << 20, (4 << 20) - 16, (4 << 20) + 64, 6 << 20];
    for &sz in &sizes {
        if Instant::now() >= until {
            break;
        }
        for &t in &[ST_DIRECT, ST_PUBSUB, ST_BULK] {
            let mut body = vec![t];
            body.extend_from_slice(&rand_bytes(sz));
            match node.send(&peer, &body).await {
                Ok(()) => sent += 1,
                Err(_) => errors += 1,
            }
        }
    }
    emit(
        label,
        "oversized_frames",
        serde_json::json!({ "sent": sent, "errors": errors, "sizes": sizes }),
    );
    Ok(())
}

async fn mode_stalled(
    node: &Node,
    peer: PeerId,
    plane: &str,
    until: Instant,
    label: &str,
) -> Result<()> {
    let _ = node.send(&peer, &plane_hello_frame(plane)).await;
    let mut opened = 0u64;
    let mut errors = 0u64;
    // Open far more concurrent never-finished streams than the victim's
    // per-connection reader budget (ant-quic READER_STREAM_BUDGET = 64), each
    // with a type byte and a partial body, and hold them.
    while Instant::now() < until {
        for &t in &[ST_PUBSUB, ST_DIRECT, ST_BULK] {
            let mut body = vec![t];
            body.extend_from_slice(&rand_bytes(16)); // partial, never FIN
            match open_write(node, &peer, &body, false).await {
                Ok(()) => opened += 1,
                Err(_) => errors += 1,
            }
        }
        if opened.is_multiple_of(96) {
            emit(
                label,
                "stalled_progress",
                serde_json::json!({ "opened": opened, "errors": errors }),
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    emit(
        label,
        "stalled_streams",
        serde_json::json!({ "opened": opened, "errors": errors }),
    );
    Ok(())
}

async fn mode_id_churn(
    bind: SocketAddr,
    hub: SocketAddr,
    plane: &str,
    until: Instant,
    label: &str,
) -> Result<()> {
    let mut cycles = 0u64;
    let mut connect_errors = 0u64;
    while Instant::now() < until {
        match new_node(bind, hub).await {
            Ok(node) => match connect(&node, hub).await {
                Ok(peer) => {
                    let _ = node.send(&peer, &plane_hello_frame(plane)).await;
                    let mut body = vec![ST_PUBSUB];
                    body.extend_from_slice(&rand_bytes(256));
                    let _ = node.send(&peer, &body).await;
                    cycles += 1;
                    // Drop the node → fresh identity next loop.
                    node.shutdown().await;
                }
                Err(_) => connect_errors += 1,
            },
            Err(_) => connect_errors += 1,
        }
        if cycles.is_multiple_of(20) && cycles > 0 {
            emit(
                label,
                "id_churn_progress",
                serde_json::json!({ "cycles": cycles, "connect_errors": connect_errors }),
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    emit(
        label,
        "id_churn",
        serde_json::json!({ "cycles": cycles, "connect_errors": connect_errors }),
    );
    Ok(())
}

async fn mode_connect_flood(
    bind: SocketAddr,
    hub: SocketAddr,
    until: Instant,
    label: &str,
) -> Result<()> {
    // One stable identity, many short connections.
    let mut conns = 0u64;
    let mut errors = 0u64;
    while Instant::now() < until {
        match new_node(bind, hub).await {
            Ok(node) => {
                match connect(&node, hub).await {
                    Ok(_) => conns += 1,
                    Err(_) => errors += 1,
                }
                node.shutdown().await;
            }
            Err(_) => errors += 1,
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    emit(
        label,
        "connect_flood",
        serde_json::json!({ "connections": conns, "errors": errors }),
    );
    Ok(())
}

async fn mode_plane_mismatch(node: &Node, peer: PeerId, until: Instant, label: &str) -> Result<()> {
    let mut sent = 0u64;
    let long = "x".repeat(300);
    let planes: [&str; 5] = ["x0x.prod", "x0x.wrong", "", "\u{0}bad", long.as_str()];
    while Instant::now() < until {
        for p in &planes {
            let mut f = vec![ST_PLANE_HELLO, (p.len().min(255)) as u8];
            f.extend_from_slice(p.as_bytes());
            if node.send(&peer, &f).await.is_ok() {
                sent += 1;
            }
            // Also follow with a gossip frame that the gate should refuse.
            let mut g = vec![ST_PUBSUB];
            g.extend_from_slice(&rand_bytes(128));
            let _ = node.send(&peer, &g).await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    emit(
        label,
        "plane_mismatch",
        serde_json::json!({ "hellos_sent": sent }),
    );
    Ok(())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let hub: SocketAddr = cli.bootstrap.parse().context("bootstrap addr")?;
    let bind: SocketAddr = cli.bind.parse().context("bind addr")?;
    // Isolation: the peer refuses any bootstrap that is not loopback or a
    // private range — it must only ever reach a lab it was pointed at.
    if !is_lab_addr(&hub) {
        emit(
            &cli.label,
            "refused",
            serde_json::json!({ "reason": "non-lab bootstrap", "addr": hub.to_string() }),
        );
        return Err(anyhow!("refusing non-lab bootstrap {hub}"));
    }
    let until = deadline(cli.duration);
    emit(
        &cli.label,
        "start",
        serde_json::json!({ "mode": cli.mode, "bootstrap": hub.to_string() }),
    );

    let result = match cli.mode.as_str() {
        "id_churn" => mode_id_churn(bind, hub, &cli.plane, until, &cli.label).await,
        "connect_flood" => mode_connect_flood(bind, hub, until, &cli.label).await,
        other => {
            // Modes that reuse one connection.
            let node = new_node(bind, hub).await?;
            let peer = connect(&node, hub).await?;
            emit(
                &cli.label,
                "connected",
                serde_json::json!({ "peer": format!("{peer:?}") }),
            );
            let r = match other {
                "malformed_frames" => {
                    mode_malformed(&node, peer, &cli.plane, until, &cli.label).await
                }
                "oversized_frames" => {
                    mode_oversized(&node, peer, &cli.plane, until, &cli.label).await
                }
                "stalled_streams" => mode_stalled(&node, peer, &cli.plane, until, &cli.label).await,
                "plane_mismatch" => mode_plane_mismatch(&node, peer, until, &cli.label).await,
                m => Err(anyhow!("unknown mode {m}")),
            };
            node.shutdown().await;
            r
        }
    };
    match &result {
        Ok(()) => emit(&cli.label, "done", serde_json::json!({ "mode": cli.mode })),
        Err(e) => emit(
            &cli.label,
            "error",
            serde_json::json!({ "mode": cli.mode, "error": e.to_string() }),
        ),
    }
    result
}

fn is_lab_addr(addr: &SocketAddr) -> bool {
    let ip = addr.ip();
    if ip.is_loopback() {
        return true;
    }
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_private() || v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments()[0];
            (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}
