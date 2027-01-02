//! Route handlers (`category: "network"` in `src/api/mod.rs`).
//!
//! Extracted verbatim from `src/server/mod.rs` as part of the #125 / WS1.4
//! server decomposition. The router registrations stay in the parent module.

use super::super::state::AppState;
use super::super::{api_error, bad_request};
use crate as x0x;
use anyhow::Result;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

/// Peer entry.
#[derive(Debug, Serialize)]
pub(in crate::server) struct PeerEntry {
    id: String,
    /// `healthy`, or `degraded` when this peer's link is one-sided (#1419).
    link: &'static str,
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

/// GET /network/status — NAT traversal diagnostics and connection stats.
pub(in crate::server) async fn network_status(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let Some(network) = state.agent.network() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "network not initialized");
    };

    let Some(status) = network.node_status().await else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "node not available");
    };

    let nat_type_str = format!("{:?}", status.nat_type);

    let mut all_addrs: Vec<String> = status
        .external_addrs
        .iter()
        .map(|a| x0x::network::normalize_v4_mapped_addr(*a).to_string())
        .collect();
    let mut has_global_address = status.has_global_address;

    let port = status.local_addr.port();
    let bind_is_specific = x0x::is_specific_interface_bind(status.local_addr);
    let bind_is_v4_only_wildcard =
        status.local_addr.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
    for addr in x0x::collect_local_interface_addrs(port) {
        if bind_is_specific && addr.ip() != status.local_addr.ip() {
            continue;
        }
        if bind_is_v4_only_wildcard && !addr.is_ipv4() {
            continue;
        }
        if x0x::is_globally_routable(addr.ip()) {
            has_global_address = true;
            let addr_str = addr.to_string();
            if !all_addrs.contains(&addr_str) {
                all_addrs.push(addr_str);
            }
        }
    }

    let mut body = serde_json::json!({
            "ok": true,
            "local_addr": status.local_addr.to_string(),
            "external_addrs": all_addrs,
            "nat_type": nat_type_str,
            "has_global_address": has_global_address,
            "can_receive_direct": status.can_receive_direct,
            "connected_peers": status.connected_peers,
            "direct_connections": status.direct_connections,
            "relayed_connections": status.relayed_connections,
            "hole_punch_success_rate": status.hole_punch_success_rate,
            "is_relaying": status.is_relaying,
            "relay_sessions": status.relay_sessions,
            "is_coordinating": status.is_coordinating,
            "coordination_sessions": status.coordination_sessions,
            "avg_rtt_ms": status.avg_rtt.as_millis() as u64,
            "uptime_secs": status.uptime.as_secs(),
    });
    if let (Some(seed_links), Some(obj)) = (network.seed_links(), body.as_object_mut()) {
        if let Ok(value) = serde_json::to_value(seed_links) {
            obj.insert("seed_links".to_string(), value);
        }
    }
    (StatusCode::OK, Json(body))
}

/// GET /peers
pub(in crate::server) async fn peers(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let degraded = state.health_snapshot.one_sided_ids();
    match state.agent.peers().await {
        Ok(peer_list) => {
            let entries: Vec<PeerEntry> = peer_list
                .into_iter()
                .map(|p| {
                    let id = hex::encode(p.to_bytes());
                    let link = if degraded.iter().any(|peer| hex::encode(peer) == id) {
                        "degraded"
                    } else {
                        "healthy"
                    };
                    PeerEntry { id, link }
                })
                .collect();
            (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "peers": entries })),
            )
        }
        Err(e) => super::network_read_error(e),
    }
}

fn bootstrap_cache_stats_json(
    connection_count: usize,
    peer_addrs: Vec<String>,
    cached_peers: Option<&[ant_quic::CachedPeer]>,
) -> serde_json::Value {
    let Some(all) = cached_peers else {
        return serde_json::json!({
            "ok": true,
            "connection_count": connection_count,
            "connected_peers": peer_addrs,
            "cache_enabled": false
        });
    };

    let total_peers = all.len();
    let mut verified_direct = 0usize;
    let mut relay_peers = 0usize;
    let mut coordinator_peers = 0usize;
    let mut dual_stack_relay = 0usize;
    let mut ipv4_peers = 0usize;
    let mut ipv6_peers = 0usize;
    let mut dual_stack = 0usize;
    let mut untested = 0usize;
    let mut quality_sum = 0.0f64;
    for peer in all {
        let addrs = peer.preferred_addresses();
        let has_v4 = addrs.iter().any(|a| a.is_ipv4());
        let has_v6 = addrs.iter().any(|a| a.is_ipv6());
        if has_v4 {
            ipv4_peers += 1;
        }
        if has_v6 {
            ipv6_peers += 1;
        }
        if has_v4 && has_v6 {
            dual_stack += 1;
        }
        if peer.is_verified_tried() {
            verified_direct += 1;
        }
        if peer.capabilities.supports_relay {
            relay_peers += 1;
            if has_v4 && has_v6 {
                dual_stack_relay += 1;
            }
        }
        if peer.capabilities.supports_coordination {
            coordinator_peers += 1;
        }
        if peer.stats.success_count == 0 && peer.stats.failure_count == 0 {
            untested += 1;
        }
        quality_sum += peer.quality_score;
    }
    let average_quality = if total_peers > 0 {
        quality_sum / total_peers as f64
    } else {
        0.0
    };
    serde_json::json!({
        "ok": true,
        "connection_count": connection_count,
        "connected_peers": peer_addrs,
        "cache_enabled": true,
        "total_peers": total_peers,
        "verified_direct_peers": verified_direct,
        "relay_peers": relay_peers,
        "coordinator_peers": coordinator_peers,
        "dual_stack_relay_peers": dual_stack_relay,
        "ipv4_peers": ipv4_peers,
        "ipv6_peers": ipv6_peers,
        "dual_stack_peers": dual_stack,
        "untested_peers": untested,
        "average_quality": (average_quality * 1000.0).round() / 1000.0
    })
}

/// GET /network/bootstrap-cache — bootstrap peer cache statistics.
pub(in crate::server) async fn bootstrap_cache_stats(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    match state.agent.network() {
        Some(network) => {
            let connection_count = network.connection_count().await;
            let connected_peers = network.connected_peers().await;
            let peer_addrs: Vec<String> =
                connected_peers.iter().map(|a| format!("{a:?}")).collect();

            let resp = match network.bootstrap_cache() {
                Some(cache) => {
                    let all = cache.all_peers().await;
                    bootstrap_cache_stats_json(connection_count, peer_addrs, Some(&all))
                }
                None => bootstrap_cache_stats_json(connection_count, peer_addrs, None),
            };

            (StatusCode::OK, Json(resp))
        }
        None => api_error(StatusCode::SERVICE_UNAVAILABLE, "network not initialized"),
    }
}

fn duration_millis_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn value_string_field(value: &serde_json::Value, key: &str) -> Option<String> {
    value
        .as_object()
        .and_then(|obj| obj.get(key))
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
}

fn augment_pubsub_stage_diagnostics<T>(snapshot: Option<T>) -> serde_json::Value
where
    T: Serialize,
{
    let Ok(mut value) = serde_json::to_value(snapshot) else {
        return serde_json::Value::Null;
    };
    let Some(obj) = value.as_object_mut() else {
        return value;
    };

    if !obj.contains_key("suppressed_peers_by_topic") {
        let mut by_topic: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(rows) = obj.get("suppressed_peers").and_then(|v| v.as_array()) {
            for row in rows {
                let Some(topic) = value_string_field(row, "topic") else {
                    continue;
                };
                let Some(peer_id) = value_string_field(row, "peer_id") else {
                    continue;
                };
                by_topic.entry(topic).or_default().push(peer_id);
            }
        }
        for peers in by_topic.values_mut() {
            peers.sort();
            peers.dedup();
        }
        obj.insert(
            "suppressed_peers_by_topic".to_string(),
            serde_json::json!(by_topic),
        );
    }

    if !obj.contains_key("peer_scores_by_topic") {
        let mut suppression_by_topic_peer: BTreeMap<(String, String), serde_json::Value> =
            BTreeMap::new();
        if let Some(rows) = obj.get("suppressed_peers").and_then(|v| v.as_array()) {
            for row in rows {
                let Some(topic) = value_string_field(row, "topic") else {
                    continue;
                };
                let Some(peer_id) = value_string_field(row, "peer_id") else {
                    continue;
                };
                suppression_by_topic_peer.insert((topic, peer_id), row.clone());
            }
        }

        let mut by_topic: BTreeMap<String, BTreeMap<String, serde_json::Value>> = BTreeMap::new();
        if let Some(rows) = obj.get("peer_scores").and_then(|v| v.as_array()) {
            for row in rows {
                let Some(topic) = value_string_field(row, "topic") else {
                    continue;
                };
                let Some(peer_id) = value_string_field(row, "peer_id") else {
                    continue;
                };
                let suppressed = suppression_by_topic_peer.get(&(topic.clone(), peer_id.clone()));
                by_topic.entry(topic).or_default().insert(
                    peer_id,
                    serde_json::json!({
                        "role": row.get("role").cloned().unwrap_or(serde_json::Value::Null),
                        "score": row.get("score").cloned().unwrap_or(serde_json::Value::Null),
                        "send_health": row.get("send_health").cloned().unwrap_or(serde_json::Value::Null),
                        "outbound_send_timeouts": row
                            .get("outbound_send_timeouts")
                            .cloned()
                            .unwrap_or(serde_json::Value::Null),
                        "cooling_events": row
                            .get("cooling_events")
                            .cloned()
                            .unwrap_or(serde_json::Value::Null),
                        "eager_eligible": row
                            .get("eager_eligible")
                            .cloned()
                            .unwrap_or(serde_json::Value::Null),
                        "suppression_state": suppressed
                            .and_then(|s| s.get("state"))
                            .cloned()
                            .unwrap_or(serde_json::Value::Null),
                        "recent_timeout_count": suppressed
                            .and_then(|s| s.get("recent_timeout_count"))
                            .cloned()
                            .unwrap_or(serde_json::Value::Null),
                        "cooldown_ms": suppressed
                            .and_then(|s| s.get("cooldown_ms"))
                            .cloned()
                            .unwrap_or(serde_json::Value::Null),
                        "last_cool_at_unix_ms": suppressed
                            .and_then(|s| s.get("last_suppressed_unix_ms"))
                            .cloned()
                            .unwrap_or(serde_json::Value::Null),
                    }),
                );
            }
        }
        obj.insert(
            "peer_scores_by_topic".to_string(),
            serde_json::json!(by_topic),
        );
    }

    if !obj.contains_key("admission_state_by_peer") {
        #[derive(Default)]
        struct AdmissionCounts {
            suppressed: usize,
            cooled: usize,
            recovery_probe: usize,
            recovery_ready: usize,
        }

        let mut by_peer: BTreeMap<String, AdmissionCounts> = BTreeMap::new();
        if let Some(rows) = obj.get("suppressed_peers").and_then(|v| v.as_array()) {
            for row in rows {
                let Some(peer_id) = value_string_field(row, "peer_id") else {
                    continue;
                };
                let entry = by_peer.entry(peer_id).or_default();
                entry.suppressed += 1;
                match value_string_field(row, "state").as_deref() {
                    Some("recovery_probe") => entry.recovery_probe += 1,
                    Some("recovery_ready") => entry.recovery_ready += 1,
                    _ => entry.cooled += 1,
                }
            }
        }

        let mut admission: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        for (peer_id, counts) in by_peer {
            let state = if counts.cooled > 0 {
                "cooled"
            } else if counts.recovery_probe > 0 {
                "recovery_probe"
            } else if counts.recovery_ready > 0 {
                "recovery_ready"
            } else {
                "alive"
            };
            admission.insert(
                peer_id,
                serde_json::json!({
                    "state": state,
                    "suppressed_topics_count": counts.suppressed,
                    "cooled_topics_count": counts.cooled,
                    "recovery_probe_topics_count": counts.recovery_probe,
                    "recovery_ready_topics_count": counts.recovery_ready,
                    "priority_queue_depths": {},
                }),
            );
        }
        obj.insert(
            "admission_state_by_peer".to_string(),
            serde_json::json!(admission),
        );
    }

    value
}

const LOSS_WINDOW: Duration = Duration::from_secs(60);
const LOSS_SAMPLE_INTERVAL: Duration = if cfg!(test) {
    Duration::from_millis(50)
} else {
    Duration::from_secs(5)
};
const LOSS_MIN_SENT_PACKETS: u64 = 200;

#[derive(Debug, Clone, Copy)]
struct PathCounters {
    generation: Option<u64>,
    sent: u64,
    lost: u64,
}

impl From<&ant_quic::ConnectionTransportStats> for PathCounters {
    fn from(stats: &ant_quic::ConnectionTransportStats) -> Self {
        Self {
            generation: stats.generation,
            sent: stats.sent_packets,
            lost: stats.lost_packets,
        }
    }
}

impl PathCounters {
    /// ant-quic counts per connection, so the counters restart with the
    /// generation and run on across a QUIC path migration. The counter checks
    /// only keep the window subtraction from underflowing.
    fn continues(&self, earlier: &Self) -> bool {
        self.generation == earlier.generation
            && self.sent >= earlier.sent
            && self.lost >= earlier.lost
    }
}

#[derive(Debug, Default, PartialEq)]
struct WindowedLoss {
    rate: Option<f64>,
    sent: u64,
    lost: u64,
}

/// Samples of one peer's cumulative path counters over [`LOSS_WINDOW`].
#[derive(Debug, Default)]
struct PeerLossWindow {
    samples: VecDeque<(Instant, PathCounters)>,
}

impl PeerLossWindow {
    fn record(&mut self, now: Instant, counters: PathCounters) {
        if self
            .samples
            .back()
            .is_some_and(|(_, last)| !counters.continues(last))
        {
            self.samples.clear();
        }
        self.samples
            .retain(|(at, _)| now.saturating_duration_since(*at) <= LOSS_WINDOW);
        self.samples.push_back((now, counters));
    }

    /// Loss between the oldest and newest sample inside the window. Reads
    /// only the sampler's own samples: a caller's reading can be older than
    /// the newest sample, and would look like a counter restart. `generation`
    /// is the caller's live connection; a replaced one has no window yet.
    fn measure(&self, now: Instant, generation: Option<u64>) -> WindowedLoss {
        let base = self
            .samples
            .iter()
            .find(|(at, _)| now.saturating_duration_since(*at) <= LOSS_WINDOW);
        let (Some((_, base)), Some((_, newest))) = (base, self.samples.back()) else {
            return WindowedLoss::default();
        };
        if newest.generation != generation {
            return WindowedLoss::default();
        }
        let sent = newest.sent - base.sent;
        let lost = newest.lost - base.lost;
        WindowedLoss {
            rate: (sent >= LOSS_MIN_SENT_PACKETS)
                .then(|| (lost as f64 / sent as f64).clamp(0.0, 1.0)),
            sent,
            lost,
        }
    }
}

type LossWindows = HashMap<ant_quic::PeerId, PeerLossWindow>;

/// Forget disconnected peers and record `samples`. A connected peer whose
/// stats were unavailable for one tick keeps its window.
fn record_loss_samples(
    windows: &mut LossWindows,
    now: Instant,
    connected: &HashSet<ant_quic::PeerId>,
    samples: &[(ant_quic::PeerId, PathCounters)],
) {
    windows.retain(|peer, _| connected.contains(peer));
    for (peer, counters) in samples {
        windows.entry(*peer).or_default().record(now, *counters);
    }
}

struct LossSampler {
    /// Keeps the allocation, so its address cannot be reused by another node
    /// while this entry exists.
    network: Weak<x0x::network::NetworkNode>,
    task: tokio::task::JoinHandle<()>,
    windows: Arc<Mutex<LossWindows>>,
}

/// One sampler per `NetworkNode`, keyed by its address. A peer id would not
/// do: a node restarted in this process keeps it.
static LOSS_SAMPLERS: LazyLock<Mutex<HashMap<usize, LossSampler>>> = LazyLock::new(Mutex::default);

/// The loss windows of `network`, starting its sampler on first use so a
/// daemon nobody asks for diagnostics does no extra work.
fn loss_windows(network: &Arc<x0x::network::NetworkNode>) -> Arc<Mutex<LossWindows>> {
    let mut samplers = LOSS_SAMPLERS.lock().unwrap_or_else(PoisonError::into_inner);
    samplers.retain(|_, sampler| sampler.network.strong_count() > 0 && !sampler.task.is_finished());
    let sampler = samplers
        .entry(Arc::as_ptr(network) as usize)
        .or_insert_with(|| {
            let windows = Arc::new(Mutex::new(LossWindows::new()));
            LossSampler {
                network: Arc::downgrade(network),
                task: tokio::spawn(sample_loss(Arc::downgrade(network), Arc::clone(&windows))),
                windows,
            }
        });
    Arc::clone(&sampler.windows)
}

async fn sample_loss(network: Weak<x0x::network::NetworkNode>, windows: Arc<Mutex<LossWindows>>) {
    let mut tick = tokio::time::interval(LOSS_SAMPLE_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let Some(network) = network.upgrade() else {
            return;
        };
        let connected: HashSet<_> = network.connected_peers().await.into_iter().collect();
        let mut samples = Vec::new();
        for peer in &connected {
            if let Some(stats) = network.connection_transport_stats(*peer).await {
                samples.push((*peer, PathCounters::from(&stats)));
            }
        }
        record_loss_samples(
            &mut windows.lock().unwrap_or_else(PoisonError::into_inner),
            Instant::now(),
            &connected,
            &samples,
        );
    }
}

fn insert_windowed_loss(row: &mut serde_json::Value, loss: &WindowedLoss) {
    row["windowed_packet_loss_rate"] = serde_json::json!(loss.rate);
    row["window_sent_packets"] = loss.sent.into();
    row["window_lost_packets"] = loss.lost.into();
    row["window_secs"] = LOSS_WINDOW.as_secs().into();
}

/// GET /diagnostics/connectivity — ant-quic NodeStatus snapshot.
///
/// Returns the full connectivity state so we can answer:
/// - Is UPnP port mapping active?
/// - What external addresses have been observed?
/// - What NAT type has ant-quic detected?
/// - Direct vs relayed connection counts, hole-punch success rate, avg RTT.
/// - mDNS browsing/advertising state and discovered peer count.
///
/// This is the primary observability surface for the 100%-connectivity
/// guarantee ant-quic is responsible for.
pub(in crate::server) async fn connectivity_diagnostics(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let Some(network) = state.agent.network() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "network not initialized");
    };

    match network.node_status().await {
        Some(ns) => {
            // X0X-0039: real `data_tx` saturation snapshot from ant-quic 0.27.13.
            let data_tx = network.data_channel_diagnostics().await;
            // X0X-0043: real GSO bundle send snapshot from ant-quic 0.27.13.
            let gso = network.gso_diagnostics().await;
            let migration = network.migration_diagnostics().await;
            let connection_pool = network.connection_pool_diagnostics();
            let loss_windows = loss_windows(network);
            let now = Instant::now();
            let mut per_peer_transport = Vec::new();
            // ADR-0011 §4: accumulate path-quality signals across peers so the
            // transport-environment assessment can spot a constrained-MTU /
            // black-holed path even when only some peers are affected.
            let mut min_observed_mtu: Option<u16> = None;
            let mut lost_plpmtud_probes_total: u64 = 0;
            let mut black_holes_total: u64 = 0;
            for peer_id in network.connected_peers().await {
                let health = network.connection_health(peer_id).await;
                let transport_stats = network.connection_transport_stats(peer_id).await;
                let (
                    connected,
                    generation,
                    reader_task_active,
                    last_sent_ago_ms,
                    last_received_ago_ms,
                    idle_for_ms,
                    close_reason,
                ) = match health {
                    Some(health) => (
                        health.connected,
                        health.generation,
                        health.reader_task_active,
                        health.last_sent_at.map(|instant| {
                            duration_millis_u64(now.saturating_duration_since(instant))
                        }),
                        health.last_received_at.map(|instant| {
                            duration_millis_u64(now.saturating_duration_since(instant))
                        }),
                        health.idle_for.map(duration_millis_u64),
                        health.close_reason.map(|reason| format!("{reason:?}")),
                    ),
                    None => (false, None, None, None, None, None, None),
                };
                let windowed_loss = transport_stats
                    .as_ref()
                    .and_then(|stats| {
                        loss_windows
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .get(&peer_id)
                            .map(|window| window.measure(Instant::now(), stats.generation))
                    })
                    .unwrap_or_default();
                let mut row = match transport_stats {
                    Some(ts) => {
                        if let Some(mtu) = ts.current_mtu {
                            min_observed_mtu = Some(min_observed_mtu.map_or(mtu, |m| m.min(mtu)));
                        }
                        lost_plpmtud_probes_total += ts.lost_plpmtud_probes;
                        black_holes_total += ts.black_holes_detected;
                        serde_json::json!({
                        "peer_id": hex::encode(peer_id.0),
                        "transport": "quic",
                        "stats_available": true,
                        "connected": ts.connected || connected,
                        "generation": ts.generation.or(generation),
                        "reader_task_active": reader_task_active,
                        "rtt_ms": ts.rtt_ms,
                        "udp_tx_bytes": ts.udp_tx_bytes,
                        "udp_rx_bytes": ts.udp_rx_bytes,
                        "udp_tx_datagrams": ts.udp_tx_datagrams,
                        "udp_rx_datagrams": ts.udp_rx_datagrams,
                        "congestion_window": ts.congestion_window,
                        "congestion_events": ts.congestion_events,
                        "lost_packets": ts.lost_packets,
                        "lost_bytes": ts.lost_bytes,
                        "sent_packets": ts.sent_packets,
                        "sent_plpmtud_probes": ts.sent_plpmtud_probes,
                        "lost_plpmtud_probes": ts.lost_plpmtud_probes,
                        "black_holes_detected": ts.black_holes_detected,
                        "packet_loss_rate": ts.packet_loss_rate,
                        "current_mtu": ts.current_mtu,
                        "stream_open_blocked_events": ts.stream_open_blocked_events,
                        "data_blocked_events": ts.data_blocked_events,
                        "stream_data_blocked_events": ts.stream_data_blocked_events,
                        "last_sent_ago_ms": ts.last_sent_ago_ms.or(last_sent_ago_ms),
                        "last_received_ago_ms": ts.last_received_ago_ms.or(last_received_ago_ms),
                        "idle_for_ms": ts.idle_for_ms.or(idle_for_ms),
                        "close_reason": close_reason,
                        })
                    }
                    None => serde_json::json!({
                        "peer_id": hex::encode(peer_id.0),
                        "transport": "quic",
                        "stats_available": false,
                        "connected": connected,
                        "generation": generation,
                        "reader_task_active": reader_task_active,
                        "rtt_ms": null,
                        "udp_tx_bytes": null,
                        "udp_rx_bytes": null,
                        "udp_tx_datagrams": null,
                        "udp_rx_datagrams": null,
                        "congestion_window": null,
                        "congestion_events": null,
                        "lost_packets": null,
                        "lost_bytes": null,
                        "sent_packets": null,
                        "sent_plpmtud_probes": null,
                        "lost_plpmtud_probes": null,
                        "black_holes_detected": null,
                        "packet_loss_rate": null,
                        "current_mtu": null,
                        "stream_open_blocked_events": null,
                        "data_blocked_events": null,
                        "stream_data_blocked_events": null,
                        "last_sent_ago_ms": last_sent_ago_ms,
                        "last_received_ago_ms": last_received_ago_ms,
                        "idle_for_ms": idle_for_ms,
                        "close_reason": close_reason,
                    }),
                };
                insert_windowed_loss(&mut row, &windowed_loss);
                per_peer_transport.push(row);
            }
            // ADR-0011 §4: full-tunnel-VPN / constrained-MTU / CGNAT assessment.
            let transport_environment = x0x::connectivity::assess_transport_environment(
                &x0x::connectivity::TransportObservation {
                    external_addrs: ns.external_addrs.clone(),
                    can_receive_direct: Some(ns.can_receive_direct),
                    connected_peers: ns.connected_peers,
                    min_observed_mtu,
                    lost_plpmtud_probes: lost_plpmtud_probes_total,
                    black_holes_detected: black_holes_total,
                },
            );
            let snapshot = serde_json::json!({
                "ok": true,
                "peer_id": hex::encode(ns.peer_id.0),
                "local_addr": ns.local_addr.to_string(),
                "external_addrs": ns.external_addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                "nat_type": format!("{:?}", ns.nat_type),
                "can_receive_direct": ns.can_receive_direct,
                "direct_reachability_scope": format!("{:?}", ns.direct_reachability_scope),
                "has_global_address": ns.has_global_address,
                "port_mapping": {
                    "active": ns.port_mapping_active,
                    "external_addr": ns.port_mapping_addr.map(|a| a.to_string()),
                    "ipv6_pinhole": ns.port_mapping_ipv6_pinhole.map(|a| a.to_string()),
                },
                "mdns": {
                    "browsing": ns.mdns_browsing,
                    "advertising": ns.mdns_advertising,
                    "discovered_peers": ns.mdns_discovered_peers,
                },
                "services": {
                    "relay_enabled": ns.relay_service_enabled,
                    "coordinator_enabled": ns.coordinator_service_enabled,
                    "bootstrap_enabled": ns.bootstrap_service_enabled,
                },
                "connections": {
                    "connected_peers": ns.connected_peers,
                    "active": ns.active_connections,
                    "direct": ns.direct_connections,
                    "relayed": ns.relayed_connections,
                    "hole_punch_success_rate": ns.hole_punch_success_rate,
                },
                "per_peer_transport": per_peer_transport,
                "connection_pool": connection_pool,
                "relay": {
                    "is_relaying": ns.is_relaying,
                    "sessions": ns.relay_sessions,
                    "bytes_forwarded": ns.relay_bytes_forwarded,
                },
                "coordinator": {
                    "is_coordinating": ns.is_coordinating,
                    "sessions": ns.coordination_sessions,
                },
                "avg_rtt_ms": ns.avg_rtt.as_millis() as u64,
                "uptime_s": ns.uptime.as_secs(),
                // X0X-0039: `data_tx` channel saturation (ant-quic 0.27.13).
                "data_tx": {
                    "data_tx_depth": data_tx.as_ref().map(|d| d.data_tx_depth),
                    "data_tx_capacity": data_tx.as_ref().map(|d| d.data_tx_capacity),
                    "data_tx_high_water_count": data_tx.as_ref().map(|d| d.data_tx_high_water_count),
                },
                // X0X-0043: GSO bundle send counters (ant-quic 0.27.13). See
                // `docs/debug/gso-bundle-tail-drop-x0x-0030.md` for the
                // Quinn issue #2627 GSO-tail-drop hypothesis under test.
                "gso": {
                    "bundle_send_total": gso.as_ref().map(|g| g.bundle_send_total),
                    "bundle_partial_send": gso.as_ref().map(|g| g.bundle_partial_send),
                },
                "migration": {
                    "attempts": migration.as_ref().map(|m| m.attempts),
                    "successful": migration.as_ref().map(|m| m.successful),
                    "failed": migration.as_ref().map(|m| m.failed),
                    "paths_probed": migration.as_ref().map(|m| m.paths_probed),
                    "avg_migration_time_ms": migration.as_ref().map(|m| m.avg_migration_time_ms),
                    "relay_punch_coordinated": migration.as_ref().map(|m| m.relay_punch_coordinated),
                    "relay_punch_fallbacks": migration.as_ref().map(|m| m.relay_punch_fallbacks),
                },
                // ADR-0011 §4: structured full-tunnel-VPN / constrained-MTU signal.
                "transport_environment": transport_environment,
            });
            (StatusCode::OK, Json(snapshot))
        }
        None => api_error(StatusCode::SERVICE_UNAVAILABLE, "node status unavailable"),
    }
}

/// GET /diagnostics/ack — ACK-v2 per-stage latency and outcome diagnostics.
pub(in crate::server) async fn ack_diagnostics(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let Some(network) = state.agent.network() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "network not initialized");
    };

    match network.ack_diagnostics().await {
        Some(snapshot) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "ack": snapshot,
            })),
        ),
        None => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "ACK diagnostics unavailable",
        ),
    }
}

fn insert_named_gossip_topic(map: &mut std::collections::HashMap<String, String>, name: String) {
    let hex8 = saorsa_gossip_types::TopicId::from_entity(name.as_bytes()).to_string();
    map.entry(hex8).or_insert(name);
}

fn safe_group_topic_prefix(id: &str) -> &str {
    id.get(..16).unwrap_or(id)
}

fn insert_group_card_topic_names(
    map: &mut std::collections::HashMap<String, String>,
    card: &x0x::groups::GroupCard,
) {
    if let Some(meta) = card.metadata_topic.as_deref().filter(|s| !s.is_empty()) {
        insert_named_gossip_topic(map, meta.to_string());
        if let Some(mls_prefix) = meta
            .strip_prefix("x0x.group.")
            .and_then(|rest| rest.strip_suffix(".meta"))
            .filter(|s| !s.is_empty())
        {
            insert_named_gossip_topic(map, format!("x0x.group.{mls_prefix}.card"));
        }
    }
    let prefix = safe_group_topic_prefix(&card.group_id);
    if !prefix.is_empty() {
        insert_named_gossip_topic(map, format!("x0x.group.{prefix}.card"));
        insert_named_gossip_topic(map, format!("x0x.group.{prefix}.meta"));
    }
    if !card.group_id.is_empty() {
        insert_named_gossip_topic(map, format!("x0x.groups.public.{}", card.group_id));
    }
}

fn insert_group_info_topic_names(
    map: &mut std::collections::HashMap<String, String>,
    info: &x0x::groups::GroupInfo,
) {
    if !info.metadata_topic.is_empty() {
        insert_named_gossip_topic(map, info.metadata_topic.clone());
    }
    if let Some(card_topic) = info
        .discovery_card_topic
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        insert_named_gossip_topic(map, card_topic.to_string());
    }
    let mls_prefix = safe_group_topic_prefix(&info.mls_group_id);
    if !mls_prefix.is_empty() {
        insert_named_gossip_topic(map, format!("x0x.group.{mls_prefix}.card"));
        insert_named_gossip_topic(map, format!("x0x.group.{mls_prefix}.meta"));
    }
    let stable_id = info.stable_group_id();
    if !stable_id.is_empty() {
        insert_named_gossip_topic(map, format!("x0x.groups.public.{stable_id}"));
    }
}

/// #2468: Wave 2 negotiation summary for GET /diagnostics/gossip.
///
/// `confirmed_wave2_sessions` is saorsa-gossip's count of active peer
/// sessions with confirmed two-phase Wave 2 (Control::Capabilities)
/// negotiation. `confirmed_share` is that count over the transport's
/// connected-peer count, or null when there are no connected peers or
/// either count is unavailable. `per_peer_available` is false because
/// saorsa-gossip 0.7.12 exposes no per-peer negotiation outcome.
fn wave2_negotiation_diagnostics(
    confirmed: Option<usize>,
    connected_peers: Option<usize>,
) -> serde_json::Value {
    let share = match (confirmed, connected_peers) {
        (Some(confirmed), Some(peers)) if peers > 0 => {
            serde_json::json!(confirmed as f64 / peers as f64)
        }
        _ => serde_json::Value::Null,
    };
    serde_json::json!({
        "confirmed_wave2_sessions": confirmed,
        "connected_peers": connected_peers,
        "confirmed_share": share,
        "per_peer_available": false,
    })
}

/// Topic names in the `caps` inbound class (#2468 churn view).
const CAPS_CHURN_TOPICS: [&str; 4] = [
    crate::dm_capability::DM_CAPABILITY_TOPIC,
    crate::dm_capability::DM_CAPABILITY_TARGETED_REQUEST_TOPIC,
    crate::dm_capability::DM_CAPABILITY_TARGETED_RESPONSE_TOPIC,
    crate::dm_capability::DM_CAPABILITY_DIGEST_TOPIC,
];

/// #2468: `x0x/caps/v1*` message churn in one place.
///
/// Inbound reuses the `caps` class of `inbound_by_topic` (per kind).
/// Outbound picks the `outbound_by_topic_named` rows whose names include one
/// of the caps topics, keyed by topic name (one entry per row).
fn caps_churn_diagnostics(
    inbound_by_topic: &serde_json::Value,
    outbound_by_topic_named: &serde_json::Value,
) -> serde_json::Value {
    let mut outbound = serde_json::Map::new();
    if let Some(rows) = outbound_by_topic_named.as_array() {
        for row in rows {
            let names: Vec<&str> = row["names"]
                .as_array()
                .map(|names| names.iter().filter_map(serde_json::Value::as_str).collect())
                .unwrap_or_default();
            // Fall back to the row's name when names is empty, and list each
            // row once even if it carries several caps names.
            let matched = if names.is_empty() {
                row["name"]
                    .as_str()
                    .filter(|name| CAPS_CHURN_TOPICS.contains(name))
            } else {
                names
                    .iter()
                    .copied()
                    .find(|name| CAPS_CHURN_TOPICS.contains(name))
            };
            if let Some(name) = matched {
                outbound
                    .entry(name.to_string())
                    .or_insert_with(|| row["outbound"].clone());
            }
        }
    }
    serde_json::json!({
        "inbound": inbound_by_topic.get("caps").cloned().unwrap_or_else(|| serde_json::json!({})),
        "outbound": outbound,
    })
}

/// The `bandwidth` object of `GET /diagnostics/gossip`.
async fn bandwidth_diagnostics(
    state: &AppState,
    outbound_by_topic_named: &serde_json::Value,
    relay_fanout: &serde_json::Value,
) -> serde_json::Value {
    let mut bandwidth = crate::bandwidth_stats::stats().to_json();
    bandwidth["outbound_bytes_by_class"] = serde_json::json!(
        crate::bandwidth_stats::outbound_bytes_by_class(outbound_by_topic_named)
    );
    bandwidth["relay_passthrough_bytes_by_class"] = relay_fanout
        .get("relay_passthrough_bytes_by_class")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    bandwidth["gossip_lane_bytes_and_frames"] =
        serde_json::json!(state.agent.gossip_lane_snapshot().unwrap_or_default());
    bandwidth["spaces"] = super::named_groups::space_card_gauges(state).await;
    bandwidth["bootstrap_outbox"]["pending"] = state
        .public_group_bootstrap_outbox
        .read()
        .await
        .len()
        .into();
    bandwidth
}

/// Keeps the default response of a busy node (300 topics, 75 peers) under
/// 100 KB.
const GOSSIP_PAGE_DEFAULT_LIMIT: usize = 20;
const GOSSIP_PAGE_MAX_LIMIT: usize = 500;

/// Paging of the per-topic and per-peer collections; totals are never paged.
#[derive(Debug, Default, serde::Deserialize)]
pub(in crate::server) struct GossipDiagnosticsQuery {
    limit: Option<usize>,
    offset: Option<usize>,
}

type RowWeight = fn(&serde_json::Value) -> f64;

fn unweighted(_: &serde_json::Value) -> f64 {
    0.0
}

fn count(row: &serde_json::Value) -> f64 {
    row.as_f64().unwrap_or(0.0)
}

fn field_sum(row: &serde_json::Value, fields: &[&str]) -> f64 {
    fields.iter().filter_map(|field| row[*field].as_f64()).sum()
}

fn outbound_bytes(row: &serde_json::Value) -> f64 {
    ["eager", "ihave", "iwant", "anti_entropy"]
        .iter()
        .filter_map(|kind| row[*kind]["bytes"].as_f64())
        .sum()
}

/// Inbound counters of one class: `{ kind: { "bytes": n, .. } }`.
fn inbound_bytes(row: &serde_json::Value) -> f64 {
    row.as_object()
        .into_iter()
        .flat_map(|kinds| kinds.values())
        .filter_map(|kind| kind["bytes"].as_f64())
        .sum()
}

/// Sort key of an array row. A row with none of the known id fields, such as
/// a plain string, sorts by its whole value so its place never depends on the
/// order of the source collection.
fn row_label(row: &serde_json::Value) -> String {
    let label = [
        "name",
        "topic",
        "topic_id",
        "topic_id_hex8",
        "peer_id",
        "purpose",
    ]
    .iter()
    .filter_map(|field| row.get(*field))
    .map(ToString::to_string)
    .collect::<Vec<_>>()
    .join(" ");
    if label.is_empty() {
        row.to_string()
    } else {
        label
    }
}

/// Applies one `offset`/`limit` window to every collection of a response.
struct GossipPager {
    offset: usize,
    limit: usize,
    total: usize,
    truncated: bool,
    collections: serde_json::Map<String, serde_json::Value>,
}

impl GossipPager {
    fn new(query: &GossipDiagnosticsQuery) -> Self {
        Self {
            offset: query.offset.unwrap_or(0),
            limit: query
                .limit
                .unwrap_or(GOSSIP_PAGE_DEFAULT_LIMIT)
                .clamp(1, GOSSIP_PAGE_MAX_LIMIT),
            total: 0,
            truncated: false,
            collections: serde_json::Map::new(),
        }
    }

    /// Order `(label, row)` pairs by descending weight, then label, and keep
    /// the requested window.
    fn window<T>(
        &mut self,
        name: &str,
        mut rows: Vec<(String, T)>,
        weight: fn(&T) -> f64,
    ) -> Vec<(String, T)> {
        rows.sort_by(|(a_label, a), (b_label, b)| {
            weight(b)
                .total_cmp(&weight(a))
                .then_with(|| a_label.cmp(b_label))
        });
        let total = rows.len();
        let page: Vec<_> = rows
            .into_iter()
            .skip(self.offset)
            .take(self.limit)
            .collect();
        self.total = self.total.max(total);
        self.truncated |= page.len() < total;
        self.collections.insert(
            name.to_string(),
            serde_json::json!({ "total": total, "returned": page.len() }),
        );
        page
    }

    /// Page an object or array in place. Other values are left alone.
    fn page(&mut self, name: &str, value: &mut serde_json::Value, weight: RowWeight) {
        match value {
            serde_json::Value::Object(map) => {
                let rows = std::mem::take(map).into_iter().collect();
                *map = self.window(name, rows, weight).into_iter().collect();
            }
            serde_json::Value::Array(rows) => {
                let labelled = std::mem::take(rows)
                    .into_iter()
                    .map(|row| (row_label(&row), row))
                    .collect();
                *rows = self
                    .window(name, labelled, weight)
                    .into_iter()
                    .map(|(_, row)| row)
                    .collect();
            }
            _ => {}
        }
    }

    /// Page a `topic -> peers` object by its `(topic, peer)` pairs, because
    /// one topic can hold every peer.
    fn page_peers_by_topic(&mut self, name: &str, value: &mut serde_json::Value) {
        let Some(by_topic) = value.as_object_mut() else {
            return;
        };
        let mut rows = Vec::new();
        for (topic, peers) in std::mem::take(by_topic) {
            match peers {
                serde_json::Value::Object(peers) => {
                    rows.extend(peers.into_iter().map(|(peer, row)| {
                        (format!("{topic} {peer}"), (topic.clone(), Some(peer), row))
                    }))
                }
                serde_json::Value::Array(peers) => rows.extend(
                    peers
                        .into_iter()
                        .map(|peer| (format!("{topic} {peer}"), (topic.clone(), None, peer))),
                ),
                _ => {}
            }
        }
        for (_, (topic, key, value)) in self.window(name, rows, |_| 0.0) {
            let entry = by_topic.entry(topic);
            if let Some(peer) = key {
                entry.or_insert_with(|| serde_json::json!({}))[peer] = value;
            } else if let Some(peers) = entry
                .or_insert_with(|| serde_json::json!([]))
                .as_array_mut()
            {
                peers.push(value);
            }
        }
    }

    fn page_pubsub_stages(&mut self, stages: &mut serde_json::Value) {
        let collections: [(&str, RowWeight); 9] = [
            ("/outbound_by_topic", outbound_bytes),
            ("/ingress_by_topic", |row| {
                field_sum(row, &["accepted_unique", "payload_replay_dropped"])
            }),
            ("/validator/by_topic", |row| {
                field_sum(row, &["dropped", "deliver_only", "lazy_forward"])
            }),
            ("/zero_fanout_publishes_by_topic", count),
            ("/topic_caches", |row| {
                field_sum(&row["cache"], &["total_bytes"])
            }),
            ("/peer_scores", unweighted),
            ("/suppressed_peers", unweighted),
            ("/admission_state_by_peer", unweighted),
            // Worst peers first, the order saorsa-gossip documents.
            ("/peer_scores_v2", |row| {
                -row["score"].as_f64().unwrap_or(0.0)
            }),
        ];
        for (pointer, weight) in collections {
            self.page_at(stages, "pubsub_stages", pointer, weight);
        }
        for name in ["peer_scores_by_topic", "suppressed_peers_by_topic"] {
            if let Some(value) = stages.get_mut(name) {
                self.page_peers_by_topic(&format!("pubsub_stages.{name}"), value);
            }
        }
    }

    fn page_egress(&mut self, egress: &mut serde_json::Value) {
        self.page_at(egress, "", "/subscribed_topics", unweighted);
        self.page_at(egress, "", "/outbound_by_topic_named", |row| {
            outbound_bytes(&row["outbound"])
        });
        self.page_at(
            egress,
            "",
            "/egress_budget/leaf_egress/by_topic_and_purpose",
            |row| field_sum(row, &["demanded_bytes"]),
        );
    }

    /// Page the collection at `pointer`, reported under its response path.
    fn page_at(
        &mut self,
        root: &mut serde_json::Value,
        parent: &str,
        pointer: &str,
        weight: RowWeight,
    ) {
        if let Some(value) = root.pointer_mut(pointer) {
            let path = format!("{parent}{}", pointer.replace('/', "."));
            self.page(path.trim_start_matches('.'), value, weight);
        }
    }

    fn metadata(self) -> serde_json::Value {
        serde_json::json!({
            "offset": self.offset,
            "limit": self.limit,
            "total": self.total,
            "truncated": self.truncated,
            "collections": self.collections,
        })
    }
}

/// GET /diagnostics/gossip — PubSub drop-detection counters.
///
/// The delta between stages proves per-daemon 100% delivery (or surfaces
/// where drops occur). Used by e2e_full_audit / e2e_stress to assert zero
/// drops under load.
///
/// `limit` and `offset` page every per-topic and per-peer collection;
/// `pubsub_stages_paging` reports what was cut. Each request takes a new
/// snapshot, so rows can move between pages.
pub(in crate::server) async fn gossip_diagnostics(
    State(state): State<Arc<AppState>>,
    axum::extract::Query(query): axum::extract::Query<GossipDiagnosticsQuery>,
) -> impl IntoResponse {
    match state.agent.gossip_stats() {
        Some(snap) => {
            let mut pubsub_stages =
                augment_pubsub_stage_diagnostics(state.agent.gossip_pubsub_stage_stats());
            let participation_snapshot = state.agent.gossip_participation();
            let mut extra_topic_names = state.agent.known_gossip_topic_names().await;
            {
                let dir_cache = state.directory_cache.read().await;
                for card in dir_cache.iter_all() {
                    insert_group_card_topic_names(&mut extra_topic_names, card);
                }
            }
            {
                let card_cache = state.group_card_cache.read().await;
                for card in card_cache.values() {
                    insert_group_card_topic_names(&mut extra_topic_names, card);
                }
            }
            {
                let groups = state.named_groups.read().await;
                for info in groups.values() {
                    insert_group_info_topic_names(&mut extra_topic_names, info);
                }
            }
            let mut egress = state
                .agent
                .gossip_egress_diagnostics_with_extra_names(&extra_topic_names)
                .await
                .unwrap_or_default();
            let (agents, machines, users) = state.agent.discovery_cache_entry_counts().await;
            let identity_authority = state.agent.identity_authority_diagnostics().await;
            // #2468: connected transport peers, denominator of the Wave 2 share.
            let connected_peer_count = match state.agent.peers().await {
                Ok(peers) => Some(peers.len()),
                Err(_) => None,
            };
            let mut inbound_by_topic =
                serde_json::to_value(state.agent.gossip_inbound_by_topic().unwrap_or_default())
                    .unwrap_or_else(|_| serde_json::json!({}));
            let caps_churn =
                caps_churn_diagnostics(&inbound_by_topic, &egress["outbound_by_topic_named"]);
            let mut relay_fanout = state.agent.gossip_relay_fanout().unwrap_or_default();
            let bandwidth =
                bandwidth_diagnostics(&state, &egress["outbound_by_topic_named"], &relay_fanout)
                    .await;
            let mut leaf_protocol = state.leaf_protocol.snapshot(
                participation_snapshot
                    .as_ref()
                    .map_or(x0x::gossip::ParticipationMode::Leaf, |p| p.mode),
                std::time::Instant::now(),
            );
            if let Some(tap_skipped) = state.agent.gossip_leaf_push_skipped_by_reason() {
                leaf_protocol.leaf_push_skipped_by_reason = leaf_protocol
                    .leaf_push_skipped_by_reason
                    .merge(&tap_skipped);
            }
            let mut recv_pump =
                serde_json::to_value(state.agent.recv_pump_diagnostics()).unwrap_or_default();

            // Everything derived from the full collections is computed above.
            let mut pager = GossipPager::new(&query);
            pager.page_pubsub_stages(&mut pubsub_stages);
            pager.page_egress(&mut egress);
            pager.page("inbound_by_topic", &mut inbound_by_topic, inbound_bytes);
            pager.page_at(
                &mut relay_fanout,
                "relay_fanout",
                "/lazy_msgs_by_topic",
                count,
            );
            pager.page_at(&mut recv_pump, "recv_pump", "/per_peer", |row| {
                field_sum(
                    row,
                    &["pubsub_produced", "membership_produced", "bulk_produced"],
                )
            });
            (
                StatusCode::OK,
                Json(serde_json::json!({
                "ok": true,
                "uptime_secs": state.start_time.elapsed().as_secs(),
                // ADR 0115: class C announcements dropped,
                // bundles without an authenticated owner, far-future
                // revocations, and the D214 quarantine.
                "identity_authority": identity_authority,
                // #1135: publishes that reached zero eager peers — an
                // absent-message stall, not a slow one.
                "zero_fanout_publishes": state.agent.gossip_zero_fanout_publishes(),
                "stats": snap,
                // #945: one participation snapshot feeds both the
                // top-level field and leaf_egress — no torn reads under load.
                "participation": participation_snapshot,
                // #945 visibility (ADR 0078 precondition): the numbers that
                // say whether a default Leaf is over its egress budget,
                // first-class instead of nested. Purely additive; the deep
                // forms stay (`participation`, `egress_budget`).
                "leaf_egress": {
                    "byte_policy": egress["egress_budget"]["byte_policy"].clone(),
                    "applies_to_leaf": egress["egress_budget"]["applies_to_leaf"].clone(),
                    "soft_exceeded": egress["egress_budget"]["egress_budget_soft_exceeded"]
                        .clone(),
                    "hard_exceeded": egress["egress_budget"]["egress_budget_hard_exceeded"]
                        .clone(),
                    "subscribed_outbound_bytes_per_sec_60s": egress["egress_budget"]
                        ["subscribed_outbound_bytes_per_sec_60s"]
                        .clone(),
                    "epidemic_forward_bytes": participation_snapshot
                        .as_ref()
                        .map(|p| p.epidemic_forward_bytes),
                    "epidemic_forward_msgs": participation_snapshot
                        .as_ref()
                        .map(|p| p.epidemic_forward_msgs),
                    "leaf_egress_snapshot": egress["egress_budget"]["leaf_egress"].clone(),
                },
                "subscribed_topics": egress["subscribed_topics"],
                "outbound_by_topic_named": egress["outbound_by_topic_named"],
                "egress_budget": egress["egress_budget"],
                "upload_cap": state.agent.upload_cap_status(),
                // SG76 key-cache runtime witness (see PubSubManager::
                // egress_diagnostics); additive, diagnostics-only.
                "key_cache": egress["key_cache"],
                "outer_signature_policy": state.agent.gossip_outer_signature_policy(),
                "legacy_grants_enabled": false,
                "outer_v1_receipts": state.agent.gossip_outer_v1_receipts(),
                "gossip_publish_zero_fanout": snap.publish_zero_fanout,
                "pubsub_stages": pubsub_stages,
                "pubsub_stages_paging": pager.metadata(),
                "inbound_by_topic": inbound_by_topic,
                "inbound_hop_local_control": state
                    .agent
                    .gossip_inbound_hop_local_control()
                    .unwrap_or_default(),
                "wave2": state.agent.gossip_wave2_stats().unwrap_or_default(),
                // #2468: share of peers with confirmed Wave 2 negotiation.
                "wave2_negotiation": wave2_negotiation_diagnostics(
                    state.agent.gossip_confirmed_wave2_session_count(),
                    connected_peer_count,
                ),
                // #2468: `x0x/caps/v1*` churn, inbound and outbound.
                "caps_churn": caps_churn,
                "bandwidth": bandwidth,
                "relay_fanout": relay_fanout,
                "dispatcher": state.agent.gossip_dispatch_stats(),
                "inner_envelope_verify": x0x::gossip::inner_verify_stats(),
                // #1964: relay verdicts of the machine announce v3 guard.
                "storm_control": {
                    "machine_announce_v3": x0x::storm_control::machine_announce_v3_stats(),
                },
                // #1170 / Track E M1: per-MessageKind bus, delivered, and
                // published counters. `current` is the open interval.
                // `last_completed` is the previous finished interval, returned
                // to every reader. Per-kind verify CPU is not in this slice.
                "per_kind": x0x::gossip::per_kind_gossip_stats(),
                // #2487: sg refused-topic PRUNE (bus on skip nodes, unsubscribed
                // topics on a Leaf).
                "refused_topic": state.agent.gossip_refused_topic_stats().unwrap_or_default(),
                "group_delivery": state.agent.gossip_group_delivery_stats().unwrap_or_default(),
                "recv_pump": recv_pump,
                "discovery_cache_entries": {
                    "agents": agents,
                    "machines": machines,
                    "users": users,
                },
                "leaf_protocol": leaf_protocol,
                "dm_bus_payload_kinds": state.agent.direct_messaging().dm_bus_payload_kinds_snapshot(),
                })),
            )
        }
        None => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "gossip runtime not initialized",
        ),
    }
}

/// GET /diagnostics/state-sync — cumulative local activity for open stores.
pub(in crate::server) async fn state_sync_diagnostics(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let snapshots: std::collections::BTreeMap<_, _> = state
        .kv_stores
        .read()
        .await
        .iter()
        .map(|(topic, handle)| (topic.clone(), handle.state_sync_snapshot()))
        .collect();
    let pubsub = state.agent.pubsub();
    let mut stores = std::collections::BTreeMap::new();
    for (topic, snapshot) in snapshots {
        let mut store = serde_json::json!(snapshot);
        if let Some(pubsub) = &pubsub {
            store["delivery"] = serde_json::json!(pubsub.group_store_delivery(&topic).await);
        }
        stores.insert(topic, store);
    }
    Json(serde_json::json!({
        "ok": true,
        "scope": "local_open_stores",
        "reset": "store_close_or_process_restart",
        "stores": stores,
    }))
}

/// Domain-separation tag for the #1383 version/policy digest. Bumping this
/// changes every digest at once; field order below is frozen with it.
pub(in crate::server) const VERSION_POLICY_DIGEST_TAG: &str = "x0x-version-policy-digest-v1";

/// The exact digest preimage for #1383: the tag, the daemon version, then
/// every `DaemonUpdateConfig` field in declaration order, pipe-separated as
/// `key=value`. Reported verbatim in the response so a census can recompute
/// the digest without reverse-engineering the format.
pub(in crate::server) fn version_policy_digest_input(
    version: &str,
    cfg: &crate::server::state::DaemonUpdateConfig,
) -> String {
    format!(
        "{}|current_version={version}|enabled={}|rollout_window_minutes={}|stop_on_upgrade={}|fallback_check_interval_minutes={}|repo={}|include_prereleases={}|gossip_updates={}",
        VERSION_POLICY_DIGEST_TAG,
        cfg.enabled,
        cfg.rollout_window_minutes,
        cfg.stop_on_upgrade,
        cfg.fallback_check_interval_minutes,
        cfg.repo,
        cfg.include_prereleases,
        cfg.gossip_updates,
    )
}

/// SHA-256 of [`version_policy_digest_input`], lower-case hex. The #1167 M1
/// census compares this across machines; the preimage is local-only until an
/// approved announcement change carries it on the wire.
pub(in crate::server) fn version_policy_digest(
    version: &str,
    cfg: &crate::server::state::DaemonUpdateConfig,
) -> String {
    use sha2::{Digest, Sha256};
    let input = version_policy_digest_input(version, cfg);
    hex::encode(Sha256::digest(input.as_bytes()))
}

/// GET /diagnostics/upgrade — the local machine's version and update-policy
/// digest (#1383, David's 20 Oct 2026 option-B ruling: local only, no wire
/// change, no capability bit). Read-only view of what `GET /upgrade` would
/// act on; no network check is performed here.
///
/// #1381 (A14 amendment of 15 Nov 2026): it also reports the release
/// `channel`, the highest verified version seen on `x0x/release`, the last
/// release check, and the `pending_update`. These come from the in-memory
/// [`UpgradeObservations`](crate::server::routes::UpgradeObservations) and
/// reset when the daemon restarts.
///
/// #1384 (D35): `minimum_supported_version` and `support_window` ship as
/// explicit nulls — fleet-level policy David sets later; a null IS the
/// published state ("no fleet minimum published yet"), not a missing field.
/// They are deliberately outside the digest preimage: they are centrally
/// published values, not per-machine policy, so they add nothing to a
/// machine-to-machine census comparison.
pub(in crate::server) async fn upgrade_diagnostics(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let version = env!("CARGO_PKG_VERSION");
    let cfg = &state.update_config;
    let input = version_policy_digest_input(version, cfg);
    // #1381: what this daemon has seen and checked since it started.
    let background = state
        .background_submit
        .get()
        .and_then(|submit| submit.status());
    let observed = {
        let record = state
            .upgrade_observations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        record.diagnostics_json(version, background)
    };
    let mut body = serde_json::json!({
        "ok": true,
        "current_version": version,
        "update_policy": {
            "enabled": cfg.enabled,
            "rollout_window_minutes": cfg.rollout_window_minutes,
            "stop_on_upgrade": cfg.stop_on_upgrade,
            "fallback_check_interval_minutes": cfg.fallback_check_interval_minutes,
            "repo": cfg.repo,
            "include_prereleases": cfg.include_prereleases,
            "gossip_updates": cfg.gossip_updates,
        },
        "minimum_supported_version": serde_json::Value::Null,
        "support_window": serde_json::Value::Null,
        "version_policy_digest": version_policy_digest(version, cfg),
        "digest_input": input,
        "channel": if cfg.include_prereleases { "prerelease" } else { "stable" },
    });
    if let (Some(body), serde_json::Value::Object(observed)) = (body.as_object_mut(), observed) {
        body.extend(observed);
    }
    // #1381 M2 part: the upgrade records on disk. Resolve the install on this
    // task (the executable observation is per thread in tests), then read the
    // fixed record names off the async workers.
    let install = crate::upgrade::apply::current_binary_path()
        .ok()
        .and_then(|path| path.canonicalize().ok());
    let data_dir = state.data_dir.clone();
    let records = tokio::task::spawn_blocking(move || {
        super::upgrade_records::records_json(&data_dir, install.as_deref())
    })
    .await;
    if let Some(body) = body.as_object_mut() {
        match records {
            Ok(records) => body.extend(records),
            // Keep every field present, as the documented shape promises.
            Err(_) => {
                for key in ["plan", "last_attempt", "last_hold_clear"] {
                    body.insert(key.into(), serde_json::Value::Null);
                }
                for key in ["backups", "holds"] {
                    body.insert(key.into(), serde_json::json!([]));
                }
                body.insert(
                    "records_error".into(),
                    serde_json::Value::String("upgrade records read did not finish".into()),
                );
            }
        }
    }
    Json(body)
}

#[cfg(test)]
mod participation_diagnostics_tests {
    use super::*;
    use axum::{body::Body, http::Request, routing::get, Router};
    use tower::ServiceExt;

    #[tokio::test]
    async fn state_sync_route_exposes_bounded_open_store_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(dir.path().join("identity"))
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().unwrap())
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .with_network_config(x0x::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..Default::default()
                })
                .build()
                .await
                .unwrap(),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::clone(&agent),
        )
        .await
        .unwrap();
        let handle = agent
            .create_kv_store("Diagnostics", "diagnostics/state-sync-test")
            .await
            .unwrap();
        state
            .kv_stores
            .write()
            .await
            .insert("diagnostics/state-sync-test".to_string(), handle);
        let app = Router::new()
            .route("/diagnostics/state-sync", get(state_sync_diagnostics))
            .with_state(state);
        let response = app
            .oneshot(
                Request::get("/diagnostics/state-sync")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["scope"], "local_open_stores");
        assert_eq!(json["reset"], "store_close_or_process_restart");
        let counters = &json["stores"]["diagnostics/state-sync-test"];
        let keys = counters
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        assert_eq!(
            keys,
            [
                "delivery",
                "digest_beacon_divergences",
                "digest_beacon_wakes_deferred",
                "digest_beacons_sent",
                "incoming_record_merges",
                "incomplete_retained_images_pruned",
                "refused_store_full_merges",
                "refused_store_full_serves",
                "rejected_authorization_version",
                "rejected_cooldown",
                "rejected_no_retained",
                "rejected_other",
                "rejected_unauthorized_control",
                "rejected_unauthorized_request",
                "rejected_verify",
                "request_seal_failed",
                "requests_answered",
                "requests_received",
                "requests_sent",
                "retained_pages_served",
            ]
        );
        assert!(counters
            .as_object()
            .unwrap()
            .iter()
            .all(|(key, value)| key == "delivery" || value.is_u64()));
        assert_eq!(
            counters["delivery"],
            serde_json::json!({
                "state": "open",
                "path": "not_applicable",
                "roster_members": 0,
                "admitted_connected": 0,
                "without_binding": 0,
            })
        );
    }

    /// The C0 soak needs the subscription-aware relay meter, not the older
    /// origin-based counter that also includes subscribed-topic forwarding.
    #[tokio::test]
    async fn gossip_route_exposes_resolved_participation_and_c0_meters() {
        for relay in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let agent = Arc::new(
                x0x::Agent::builder()
                    .with_machine_key(dir.path().join("machine.key"))
                    .with_agent_key(x0x::identity::AgentKeypair::generate().unwrap())
                    .with_agent_cert_path(dir.path().join("agent.cert"))
                    .with_contact_store_path(dir.path().join("contacts.json"))
                    .with_peer_cache_disabled()
                    .with_network_config(x0x::network::NetworkConfig {
                        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                        bootstrap_nodes: Vec::new(),
                        mdns_enabled: false,
                        port_mapping_enabled: false,
                        ..Default::default()
                    })
                    .with_gossip_config(x0x::gossip::GossipConfig {
                        relay,
                        ..Default::default()
                    })
                    .build()
                    .await
                    .unwrap(),
            );
            let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
                dir.path(),
                Arc::clone(&agent),
            )
            .await
            .unwrap();
            let app = Router::new()
                .route("/diagnostics/gossip", get(gossip_diagnostics))
                .with_state(state);
            let response = app
                .oneshot(
                    Request::get("/diagnostics/gossip")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert!(body["subscribed_topics"].is_array());
            assert!(body["outbound_by_topic_named"].is_array());
            assert_eq!(body["egress_budget"]["leaf_max_eager_degree"], 2);
            assert_eq!(body["egress_budget"]["byte_policy"], "observe_only");
            assert_eq!(body["egress_budget"]["applies_to_leaf"], !relay);
            // SG76 key-cache witness: the additive object must be present at
            // the real route with the producer snapshot's counter types
            // (cumulative u64s; usize high-water fields serialize as u64).
            // Presence/type only — values are runtime evidence, asserted on
            // isolated Linux runs, not here.
            let key_cache = &body["key_cache"];
            assert!(key_cache.is_object(), "key_cache object present");
            for field in [
                "full_out_frames",
                "full_out_bytes",
                "ref_out_frames",
                "ref_out_bytes",
                "full_in_frames",
                "full_in_bytes",
                "ref_in_frames",
                "ref_in_bytes",
                "cache_hits",
                "cache_misses",
                "cache_evictions",
                "requests",
                "responses",
                "pending_frames_high_water",
                "pending_bytes_high_water",
                "pending_timeouts",
                "pending_peer_limit_drops",
                "pending_global_limit_drops",
                "malformed_controls",
                "hash_mismatches",
                "replay_success",
                "replay_failure",
            ] {
                assert!(key_cache[field].is_u64(), "key_cache.{field} is u64");
            }
            // #2487: additive Wave 2 and hop-local control witnesses.
            let wave2 = &body["wave2"];
            for field in [
                "unsigned_control_batches_sent",
                "unsigned_control_batches_received",
                "unsigned_control_ops_sent",
                "unsigned_control_ops_received",
                "unsigned_control_bytes_sent",
                "unsigned_control_bytes_received",
                "v3_egress_skipped_legacy",
            ] {
                assert!(wave2[field].is_u64(), "wave2.{field} is u64");
            }
            let hop_local = &body["inbound_hop_local_control"];
            assert!(hop_local["frames"].is_u64(), "hop-local frames is u64");
            assert!(hop_local["bytes"].is_u64(), "hop-local bytes is u64");
            // #2468: Wave 2 negotiation share and caps churn.
            let negotiation = &body["wave2_negotiation"];
            assert_eq!(negotiation["confirmed_wave2_sessions"], 0, "{negotiation}");
            assert!(negotiation["connected_peers"].is_u64(), "{negotiation}");
            if negotiation["connected_peers"] == 0 {
                assert!(negotiation["confirmed_share"].is_null(), "{negotiation}");
            } else {
                assert_eq!(negotiation["confirmed_share"], 0.0, "{negotiation}");
            }
            assert_eq!(negotiation["per_peer_available"], false);
            let caps_churn = &body["caps_churn"];
            let expected_inbound = body["inbound_by_topic"]
                .get("caps")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            assert_eq!(caps_churn["inbound"], expected_inbound, "{caps_churn}");
            assert!(caps_churn["outbound"].is_object(), "{caps_churn}");
            // #288 soak: cumulative counters are integrals, so the same
            // response must carry the daemon clock, the inner-envelope verify
            // cost (verify/s replaces co-tenant %CPU, #656) and the sub-second
            // lane bucket. The outer-frame verify lives in pubsub_stages.
            assert!(body["uptime_secs"].is_u64());
            for field in ["count", "failed", "total_ns"] {
                assert!(
                    body["inner_envelope_verify"][field].is_u64(),
                    "inner_envelope_verify.{field}"
                );
            }
            for field in ["count", "total_ns"] {
                assert!(
                    body["pubsub_stages"]["verify"][field].is_u64(),
                    "pubsub_stages.verify.{field}"
                );
            }
            let id_publishes = &body["bandwidth"]["identity_publishes"];
            for field in [
                "boot",
                "neighbour_gate",
                "owner_reconnect",
                "heartbeat",
                "change",
            ] {
                assert!(
                    id_publishes[field].is_u64(),
                    "bandwidth.identity_publishes.{field}"
                );
            }
            for reason in [
                "dm_excluded",
                "guard_drop_or_deliver_only",
                "withheld_by_roster",
                "queue_full",
                "semaphore_full",
                "oversize",
                "no_direct_conn",
            ] {
                assert!(
                    body["leaf_protocol"]["leaf_push_skipped_by_reason"][reason].is_u64(),
                    "leaf_protocol.leaf_push_skipped_by_reason.{reason}"
                );
                assert!(
                    body["relay_fanout"]["leaf_push_skipped_by_reason"][reason].is_u64(),
                    "relay_fanout.leaf_push_skipped_by_reason.{reason}"
                );
            }
            for class in [
                "dm_inbox",
                "dm_bus",
                "group_store",
                "group_card",
                "group_meta",
                "group_chat",
                "identity_machine",
                "caps",
                "revocation",
                "kv_crdt",
                "rendezvous",
                "key_move",
                "presence",
                "release",
                "other",
            ] {
                assert!(
                    body["relay_fanout"]["relay_passthrough_bytes_by_class"][class].is_u64(),
                    "relay_fanout.relay_passthrough_bytes_by_class.{class}"
                );
                assert!(
                    body["bandwidth"]["relay_passthrough_bytes_by_class"][class].is_u64(),
                    "bandwidth.relay_passthrough_bytes_by_class.{class}"
                );
            }
            for class in [
                "contact",
                "recent_dm",
                "group_partner",
                "crdt_partner",
                "join_seed",
                "other",
                "unknown",
            ] {
                assert!(
                    body["bandwidth"]["reconnect_would_skip_by_class"][class]["would_skip"]
                        .is_u64(),
                    "bandwidth.reconnect_would_skip_by_class.{class}.would_skip"
                );
                assert!(
                    body["bandwidth"]["reconnect_would_skip_by_class"][class]["would_dial"]
                        .is_u64(),
                    "bandwidth.reconnect_would_skip_by_class.{class}.would_dial"
                );
                assert!(
                    body["bandwidth"]["reconnect_would_skip_by_class"][class]["undecided"].is_u64(),
                    "bandwidth.reconnect_would_skip_by_class.{class}.undecided"
                );
            }
            for lane in ["pubsub", "membership", "bulk"] {
                assert!(
                    body["bandwidth"]["gossip_lane_bytes_and_frames"][lane]["bytes"].is_u64(),
                    "bandwidth.gossip_lane_bytes_and_frames.{lane}.bytes"
                );
                assert!(
                    body["bandwidth"]["gossip_lane_bytes_and_frames"][lane]["frames"].is_u64(),
                    "bandwidth.gossip_lane_bytes_and_frames.{lane}.frames"
                );
            }
            let paging = &body["pubsub_stages_paging"];
            assert_eq!(paging["offset"], 0, "{paging}");
            assert_eq!(paging["limit"], GOSSIP_PAGE_DEFAULT_LIMIT, "{paging}");
            assert!(paging["total"].is_u64(), "{paging}");
            assert_eq!(paging["truncated"], false, "{paging}");
            for collection in [
                "pubsub_stages.outbound_by_topic",
                "pubsub_stages.peer_scores",
                "pubsub_stages.peer_scores_v2",
                "pubsub_stages.peer_scores_by_topic",
                "outbound_by_topic_named",
                "subscribed_topics",
                "egress_budget.leaf_egress.by_topic_and_purpose",
                "relay_fanout.lazy_msgs_by_topic",
                "recv_pump.per_peer",
                "inbound_by_topic",
            ] {
                assert!(
                    paging["collections"][collection]["total"].is_u64(),
                    "{collection} is paged: {paging}"
                );
            }
            // #1170 Track E M1: per-kind bus, delivery, and publish counters.
            assert!(body["per_kind"]["current"]["since_ts"].is_u64());
            assert!(body["per_kind"]["current"]["window_secs"]
                .as_f64()
                .is_some());
            assert!(body["per_kind"]["current"]["kinds"].is_object());
            assert!(body["per_kind"]["current"]["health"]["bus_share_threshold"].is_f64());
            assert!(body["per_kind"]["current"]["health"]["bus_pressure_kinds"].is_array());
            assert!(body["per_kind"]["current"]["health"]
                .get("cpu_pressure_kinds")
                .is_none());
            assert!(
                body["per_kind"]["last_completed"].is_null()
                    || body["per_kind"]["last_completed"].is_object()
            );
            for lane in ["pubsub", "membership", "bulk"] {
                assert_eq!(
                    body["dispatcher"][lane]["over_100ms_count"].as_u64(),
                    Some(0),
                    "{lane}"
                );
            }
            for field in ["prune_sent", "dropped"] {
                assert!(
                    body["refused_topic"][field].is_u64(),
                    "refused_topic.{field}"
                );
            }
            let participation = &body["participation"];
            assert_eq!(participation["mode"], if relay { "full" } else { "leaf" });
            assert_eq!(
                participation["reason"],
                if relay {
                    "operator_relay"
                } else {
                    "default_leaf"
                }
            );
            assert_eq!(
                participation["relay_bytes_semantics"],
                "non_subscribed_forward_excluding_own_publish"
            );
            for counter in [
                "relay_bytes",
                "epidemic_forward_bytes",
                "own_publish_bytes",
                "own_publish_msgs",
                "repair_bytes",
                "repair_msgs",
                "unsubscribed_refused_frames",
                "unsubscribed_refused_graft_equiv",
                "passthrough_refresh_runs",
            ] {
                assert_eq!(participation[counter].as_u64(), Some(0), "{counter}");
            }
            assert_eq!(
                participation,
                &serde_json::to_value(agent.gossip_participation().unwrap()).unwrap()
            );
            agent.shutdown().await;
        }
    }

    /// #945 (ADR 0078 precondition): the first-class `leaf_egress` block —
    /// the four numbers an operator needs to see whether a default Leaf is
    /// over its budget — is present at the real route, typed as counters,
    /// and consistent with the deep forms (`participation`,
    /// `egress_budget`) it summarizes. Visibility only; no behaviour.
    #[tokio::test]
    async fn gossip_route_exposes_first_class_leaf_egress_block() {
        let dir = tempfile::tempdir().unwrap();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().unwrap())
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .with_network_config(x0x::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..Default::default()
                })
                .build()
                .await
                .unwrap(),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::clone(&agent),
        )
        .await
        .unwrap();
        let app = Router::new()
            .route("/diagnostics/gossip", get(gossip_diagnostics))
            .with_state(state);
        let response = app
            .oneshot(
                Request::get("/diagnostics/gossip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

        let leaf = &body["leaf_egress"];
        assert!(leaf.is_object(), "leaf_egress block present");
        // Default config: observe_only (the #504 default this visibility
        // ships alongside ADR 0078's proposal to change it).
        assert_eq!(leaf["byte_policy"], "observe_only");
        assert_eq!(leaf["applies_to_leaf"], true, "default node is a Leaf");
        for counter in [
            "soft_exceeded",
            "hard_exceeded",
            "epidemic_forward_bytes",
            "epidemic_forward_msgs",
        ] {
            assert!(
                leaf[counter].is_u64(),
                "leaf_egress.{counter} must be a u64 counter"
            );
            assert_eq!(leaf[counter].as_u64(), Some(0), "{counter} at startup");
        }
        assert!(
            leaf["subscribed_outbound_bytes_per_sec_60s"].is_number(),
            "the 60s rate is carried"
        );
        // Consistency with the deep forms it summarizes.
        assert_eq!(
            leaf["epidemic_forward_bytes"],
            body["participation"]["epidemic_forward_bytes"]
        );
        assert_eq!(
            leaf["epidemic_forward_msgs"],
            body["participation"]["epidemic_forward_msgs"]
        );
        assert_eq!(
            leaf["soft_exceeded"],
            body["egress_budget"]["egress_budget_soft_exceeded"]
        );
        assert_eq!(
            leaf["hard_exceeded"],
            body["egress_budget"]["egress_budget_hard_exceeded"]
        );
        // The saorsa-gossip snapshot rides along unmodified.
        assert_eq!(
            leaf["leaf_egress_snapshot"],
            body["egress_budget"]["leaf_egress"]
        );
        agent.shutdown().await;
    }

    #[tokio::test]
    async fn gossip_route_reports_reject_v1_and_receipt_increment() {
        let dir = tempfile::tempdir().unwrap();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().unwrap())
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .with_network_config(x0x::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..Default::default()
                })
                .with_gossip_config(x0x::gossip::GossipConfig {
                    relay: false,
                    ..Default::default()
                })
                .build()
                .await
                .unwrap(),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::clone(&agent),
        )
        .await
        .unwrap();
        let app = Router::new()
            .route("/diagnostics/gossip", get(gossip_diagnostics))
            .with_state(state);

        let response = app
            .clone()
            .oneshot(
                Request::get("/diagnostics/gossip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["outer_signature_policy"], "reject_v1");
        assert_eq!(body["legacy_grants_enabled"], false);
        assert_eq!(body["outer_v1_receipts"].as_u64(), Some(0));
        // Contract: no payload/key material in the diagnostics surface.
        let dumped = body.to_string();
        assert!(!dumped.contains("secret"));
        assert!(!dumped.contains("private_key"));

        // Egress diagnostics from main must remain on the surface (adapt, do not drop).
        assert!(body["subscribed_topics"].is_array());
        assert!(body["outbound_by_topic_named"].is_array());
        assert_eq!(body["egress_budget"]["byte_policy"], "observe_only");

        let topic = "adr014-diag-v1";
        let topic_id = saorsa_gossip_types::TopicId::from_entity(topic.as_bytes());
        // Leaf refuses unsubscribed Eager before signature verify; subscribe so
        // the frame reaches RejectV1 and increments outer_v1_receipts.
        let _sub = agent.subscribe(topic).await.unwrap();
        let signing_key = saorsa_gossip_identity::MlDsaKeyPair::generate().unwrap();
        let header = saorsa_gossip_types::MessageHeader {
            version: 1,
            payload_hash: None,
            topic: topic_id,
            msg_id: [11u8; 32],
            kind: saorsa_gossip_types::MessageKind::Eager,
            hop: 0,
            ttl: 10,
            created_at_secs: None,
        };
        let header_bytes = postcard::to_stdvec(&header).unwrap();
        let signature = signing_key.sign(&header_bytes).unwrap();
        let msg = saorsa_gossip_pubsub::GossipMessage {
            header,
            payload: Some(bytes::Bytes::from("diag-v1")),
            signature,
            public_key: signing_key.public_key().to_vec(),
        };
        let frame: bytes::Bytes = postcard::to_stdvec(&msg).unwrap().into();
        agent
            .handle_gossip_incoming_for_test(saorsa_gossip_types::PeerId::new([13; 32]), frame)
            .await;

        let response = app
            .oneshot(
                Request::get("/diagnostics/gossip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["outer_signature_policy"], "reject_v1");
        assert_eq!(body["legacy_grants_enabled"], false);
        assert_eq!(
            body["outer_v1_receipts"].as_u64(),
            Some(1),
            "valid outer V1 must increment receipt counter via diagnostics"
        );

        agent.shutdown().await;
    }

    /// #1383: the digest preimage is a frozen public format — a census
    /// recomputes the digest from these exact bytes. Any change here is a
    /// format change and must bump `VERSION_POLICY_DIGEST_TAG`.
    #[test]
    fn version_policy_digest_preimage_is_frozen() {
        let cfg = crate::server::state::DaemonUpdateConfig {
            rollout_window_minutes: 0,
            ..Default::default()
        };
        let input = version_policy_digest_input("0.48.1", &cfg);
        assert_eq!(
            input,
            "x0x-version-policy-digest-v1|current_version=0.48.1|enabled=true|\
             rollout_window_minutes=0|stop_on_upgrade=true|\
             fallback_check_interval_minutes=2880|repo=saorsa-labs/x0x|\
             include_prereleases=false|gossip_updates=true"
        );
        // Any policy drift must change the digest (the census point).
        let mut drifted = cfg.clone();
        drifted.rollout_window_minutes = 1440;
        assert_ne!(
            version_policy_digest("0.48.1", &drifted),
            version_policy_digest("0.48.1", &cfg)
        );
        assert_ne!(
            version_policy_digest("0.48.2", &cfg),
            version_policy_digest("0.48.1", &cfg)
        );
    }

    /// #1383: `GET /diagnostics/upgrade` reports the local version, the
    /// update policy, and the digest of both — local only, no wire change.
    #[tokio::test]
    async fn upgrade_diagnostics_reports_version_policy_digest() {
        let dir = tempfile::tempdir().unwrap();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(dir.path().join("identity"))
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().unwrap())
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .with_network_config(x0x::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..Default::default()
                })
                .with_gossip_config(x0x::gossip::GossipConfig {
                    relay: false,
                    ..Default::default()
                })
                .build()
                .await
                .unwrap(),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::clone(&agent),
        )
        .await
        .unwrap();
        let app = Router::new()
            .route("/diagnostics/upgrade", get(upgrade_diagnostics))
            .with_state(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::get("/diagnostics/upgrade")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["current_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(
            body["update_policy"]["repo"], "saorsa-labs/x0x",
            "default policy repo must be reported"
        );
        let digest = body["version_policy_digest"].as_str().unwrap();
        assert_eq!(digest.len(), 64, "SHA-256 hex digest");
        assert_eq!(
            digest,
            version_policy_digest(env!("CARGO_PKG_VERSION"), &state.update_config)
        );
        // The reported preimage must hash to the reported digest.
        use sha2::{Digest, Sha256};
        let input = body["digest_input"].as_str().unwrap();
        assert_eq!(hex::encode(Sha256::digest(input.as_bytes())), digest);

        // #1384: the D35 policy fields ship as explicit nulls — "set by
        // David later" is the published state — and stay out of the
        // preimage (fleet policy, not per-machine policy). The get()==Null
        // form distinguishes a present null from an absent key: removing
        // either field from the handler fails this test.
        assert_eq!(
            body.get("minimum_supported_version"),
            Some(&serde_json::Value::Null),
            "minimum_supported_version must be present and null"
        );
        assert_eq!(
            body.get("support_window"),
            Some(&serde_json::Value::Null),
            "support_window must be present and null"
        );
        assert!(
            !input.contains("minimum_supported_version"),
            "fleet policy must not churn the per-machine digest"
        );

        // #1381 M2 part: the record fields are always present; a fresh data
        // directory has no plan and no holds.
        for key in [
            "plan",
            "last_attempt",
            "backups",
            "holds",
            "last_hold_clear",
            "records_error",
        ] {
            assert!(body.get(key).is_some(), "{key} must be present");
        }
        assert_eq!(body["plan"], serde_json::Value::Null);
        assert_eq!(body["holds"], serde_json::json!([]));

        agent.shutdown().await;
    }

    #[test]
    fn wave2_negotiation_reports_share_and_null_without_peers() {
        // #2468: share of connected peers with confirmed Wave 2 negotiation.
        let v = wave2_negotiation_diagnostics(Some(3), Some(4));
        assert_eq!(v["confirmed_wave2_sessions"], 3);
        assert_eq!(v["connected_peers"], 4);
        assert_eq!(v["confirmed_share"], 0.75);
        assert_eq!(v["per_peer_available"], false);

        let none = wave2_negotiation_diagnostics(Some(0), Some(0));
        assert!(none["confirmed_share"].is_null(), "{none}");
        let unknown = wave2_negotiation_diagnostics(None, Some(2));
        assert!(unknown["confirmed_wave2_sessions"].is_null(), "{unknown}");
        assert!(unknown["confirmed_share"].is_null(), "{unknown}");
        let no_network = wave2_negotiation_diagnostics(Some(1), None);
        assert!(no_network["connected_peers"].is_null(), "{no_network}");
        assert!(no_network["confirmed_share"].is_null(), "{no_network}");
        let zero_confirmed = wave2_negotiation_diagnostics(Some(0), Some(3));
        assert_eq!(zero_confirmed["confirmed_share"], 0.0, "{zero_confirmed}");
    }

    #[tokio::test]
    async fn dm_diagnostics_exports_legacy_bus_delivery_counters() {
        // #2467: GET /diagnostics/dm carries the additive legacy_bus_delivery object.
        let dir = tempfile::tempdir().unwrap();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(dir.path().join("identity"))
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().unwrap())
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .with_network_config(x0x::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..Default::default()
                })
                .build()
                .await
                .unwrap(),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::clone(&agent),
        )
        .await
        .unwrap();
        let key = x0x::dm::DedupeKey {
            sender_agent_id: [0x46; 32],
            request_id: [0x67; 16],
        };
        let dm = agent.direct_messaging();
        dm.observe_legacy_bus_lane_payload(key, x0x::dm_legacy_bus_delivery::DmArrivalLane::Bus, 1);
        dm.record_legacy_bus_lane_completion(key, x0x::dm_legacy_bus_delivery::DmArrivalLane::Bus);

        let response = dm_diagnostics(
            State(Arc::clone(&state)),
            axum::extract::Query(Default::default()),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let legacy = &body["legacy_bus_delivery"];
        assert_eq!(legacy["payload_copies_bus"], 1, "{body}");
        assert_eq!(legacy["completed_on_bus"], 1, "{body}");
        assert_eq!(legacy["bus_completed_unsettled"], 1, "{body}");
        assert_eq!(legacy["settle_window_ms"], 30_000, "{body}");
        assert_eq!(legacy["per_peer"][0]["sender"], hex::encode([0x46u8; 32]));
        assert_eq!(legacy["per_peer"][0]["no_inbox_observed"], true, "{body}");
        assert_eq!(legacy["sender_fallback_publish_no_ack"], 0, "{body}");
        assert_eq!(
            legacy["sender_fallback_publish_primary_failed"], 0,
            "{body}"
        );
        // Existing fields are unchanged.
        assert_eq!(body["ok"], true);
        assert!(body["stats"].is_object(), "{body}");
        agent.shutdown().await;
    }

    #[test]
    fn caps_churn_topics_match_the_documented_names() {
        // #2468: the collector and the docs name the same four caps topics.
        assert_eq!(
            CAPS_CHURN_TOPICS,
            [
                "x0x/caps/v1",
                "x0x/caps/v1/request/targeted-v2",
                "x0x/caps/v1/response/targeted-v2",
                "x0x/caps/v2/digest",
            ]
        );
    }

    #[test]
    fn caps_churn_collects_inbound_caps_class_and_outbound_caps_topics() {
        // #2468: x0x/caps/v1* churn gathered from the existing counters.
        let inbound = serde_json::json!({
            "caps": { "eager": { "frames": 7, "bytes": 700 }, "ihave": { "frames": 9, "bytes": 90 } },
            "presence": { "eager": { "frames": 1, "bytes": 10 } },
        });
        let outbound = serde_json::json!([
            { "name": "x0x/caps/v1", "names": ["x0x/caps/v1"], "outbound": { "ihave": { "msgs": 5 } } },
            { "name": "x0x/caps/v1/request/targeted-v2", "names": ["x0x/caps/v1/request/targeted-v2"], "outbound": { "eager": { "msgs": 2 } } },
            { "name": "x0x/caps/v2/digest", "names": ["x0x/caps/v2/digest", "x0x/caps/v1"], "outbound": { "ihave": { "msgs": 3 } } },
            { "name": "x0x/caps/v1/response/targeted-v2", "names": [], "outbound": { "eager": { "msgs": 6 } } },
            { "name": "x0x/dm/v1/bus", "names": ["x0x/dm/v1/bus"], "outbound": { "eager": { "msgs": 4 } } },
            { "name": "unknown-hex", "names": [], "outbound": { "eager": { "msgs": 1 } } },
        ]);
        let v = caps_churn_diagnostics(&inbound, &outbound);
        assert_eq!(v["inbound"], inbound["caps"]);
        let out = v["outbound"].as_object().unwrap();
        assert_eq!(out.len(), 4, "{v}");
        // A multi-name row is listed once, under its first caps name.
        assert_eq!(v["outbound"]["x0x/caps/v2/digest"]["ihave"]["msgs"], 3);
        assert_eq!(v["outbound"]["x0x/caps/v1"]["ihave"]["msgs"], 5);
        // An empty names list falls back to the row's name.
        assert_eq!(
            v["outbound"]["x0x/caps/v1/response/targeted-v2"]["eager"]["msgs"],
            6
        );
        assert_eq!(v["outbound"]["x0x/caps/v1"]["ihave"]["msgs"], 5);
        assert_eq!(
            v["outbound"]["x0x/caps/v1/request/targeted-v2"]["eager"]["msgs"],
            2
        );

        let empty = caps_churn_diagnostics(&serde_json::json!({}), &serde_json::Value::Null);
        assert_eq!(empty, serde_json::json!({ "inbound": {}, "outbound": {} }));
    }
}

/// GET /diagnostics/transport — transport-layer connection accounting (#368).
///
/// ant-quic `EndpointStats` (active/successful/failed connections, NAT
/// traversal and relay counters) plus x0x's own connected-peer view and the
/// per-peer connection entries. The divergence between `active_connections`
/// and `x0x_visible_peers` is the zombie/duplicate-connection signal under
/// investigation for the desktop memory leak.
pub(in crate::server) async fn transport_diagnostics(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    match state.agent.transport_diagnostics().await {
        Some(snap) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "transport": snap })),
        ),
        None => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "network node not initialized",
        ),
    }
}

/// GET /diagnostics/relay — ADR-0035 relay-decentralization metering.
///
/// Advertised relay/coordinator census (bootstrap vs community split) plus
/// this node's own inbound-dialer evidence (`distinct_inbound_dialers_1h`
/// rides in `/diagnostics/transport`'s churn block; duplicated here so the
/// promotion signal and the pool it feeds read from one page), and the
/// selection-skew counters (chosen bootstrap vs community vs none) from
/// the coordinator-hint and connect-dial choice sites.
pub(in crate::server) async fn relay_diagnostics(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let census = state.agent.relay_census().await;
    let selection_skew = state.agent.selection_skew_snapshot();
    let inbound_dialers_1h = state
        .agent
        .transport_diagnostics()
        .await
        .and_then(|t| t.churn.map(|c| c.distinct_inbound_dialers_1h));
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "census": census,
            "selection_skew": selection_skew,
            "distinct_inbound_dialers_1h": inbound_dialers_1h,
        })),
    )
}

/// GET /diagnostics/groups — per-group ingest diagnostics.
///
/// Mirrors `/diagnostics/dm` and `/diagnostics/exec`. For each
/// locally-known group (or any group with non-zero counters) returns
/// `members_v2_size`, listener-state booleans, and the per-reason
/// drop buckets used by the public-message ingest pipeline.
///
/// `messages_dropped_write_policy_violation` is the receiver-side canary
/// for the join-roster-propagation regression: a non-zero value on the
/// `members_v2` is stale.
///
/// `sends_rejected_write_policy` is tracked separately and counts this
/// daemon's own outgoing sends rejected locally by a members-only policy;
/// a non-zero value means this daemon is absent from its own roster copy.
pub(in crate::server) async fn groups_diagnostics(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let metadata_keys: std::collections::HashSet<String> = state
        .group_metadata_tasks
        .read()
        .await
        .keys()
        .cloned()
        .collect();
    let public_keys: std::collections::HashSet<String> = state
        .public_message_tasks
        .read()
        .await
        .keys()
        .cloned()
        .collect();
    // Snapshot the named_groups under a single read lock to avoid
    // repeatedly contending with the metadata listener under load.
    let groups_view: HashMap<String, x0x::groups::GroupInfo> = {
        let groups = state.named_groups.read().await;
        groups.clone()
    };
    // ADR 0028: build per-group causal gauges from live queue/outbox state.
    let causal_gauges: HashMap<String, x0x::groups::CausalGauges> = {
        let queue = state.causal_approval_queue.read().await;
        let outbox = state.predecessor_relay_outbox.read().await;
        let mut gauges: HashMap<String, x0x::groups::CausalGauges> = HashMap::new();
        for (group_id, entries) in queue.iter() {
            let g = gauges.entry(group_id.clone()).or_default();
            g.queue_entries = entries.len();
            g.queue_bytes = entries.iter().map(|e| e.byte_size).sum();
        }
        for (group_id, obligations) in outbox.iter() {
            let g = gauges.entry(group_id.clone()).or_default();
            g.relay_obligations = obligations.len();
        }
        gauges
    };
    let snap = state.groups_diagnostics.snapshot(
        &groups_view,
        &metadata_keys,
        &public_keys,
        &causal_gauges,
        state.groups_config.mandate_grace_days,
    );
    let treekem_recovery_cache = state.treekem_member_key_packages.diagnostics().await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "groups": snap.groups,
            "treekem_recovery_cache": treekem_recovery_cache,
        })),
    )
}

/// Exact-agent selection for the bounded digest listing; old fields are unfiltered.
#[derive(serde::Deserialize, Default)]
pub(in crate::server) struct DmDiagnosticsQuery {
    agent: Option<String>,
}

/// GET /diagnostics/dm — direct-message send/receive diagnostics.
pub(in crate::server) async fn dm_diagnostics(
    State(state): State<Arc<AppState>>,
    axum::extract::Query(query): axum::extract::Query<DmDiagnosticsQuery>,
) -> impl IntoResponse {
    let agent = match query
        .agent
        .as_deref()
        .map(x0x::dm_digest_diagnostics::parse_agent_filter)
        .transpose()
    {
        Ok(agent) => agent,
        Err(message) => return bad_request(message),
    };
    let digest = x0x::dm_digest_diagnostics::snapshot(
        &state.agent.capability_store(),
        state.agent.peer_relay(),
        agent,
    );
    let x0x::direct::DmDiagnosticsSnapshot {
        stats,
        per_peer,
        subscriber_count,
        subscriber_capacity,
        last_durable_send,
        durable_sends,
        last_ack_publish_ms,
    } = state.agent.direct_messaging().diagnostics_snapshot();
    let mut body = serde_json::json!({
        "ok": true,
        "stats": stats,
        "per_peer": per_peer,
        "subscriber_count": subscriber_count,
        "subscriber_capacity": subscriber_capacity,
        "capability_store_entries": state.agent.capability_store().len(),
        "peer_evidence": state.agent.peer_evidence().diagnostics(),
        "caps_advert_prefiltered_stale": state
            .agent
            .capability_store()
            .prefiltered_stale_adverts(),
        "per_peer_digest": digest,
        "dm_bus_payload_kinds": state.agent.direct_messaging().dm_bus_payload_kinds_snapshot(),
        "durable_sends": durable_sends
            .iter()
            .map(x0x::direct::DurableSendRecord::to_export_json)
            .collect::<Vec<_>>(),
    });
    if let Some(record) = last_durable_send {
        body["last_durable_send"] = record.to_export_json();
    }
    // #2467 (0.64, measure only): legacy DM bus delivery-lane counters.
    // Sender-side fallback publishes are the existing #1964 stats counters.
    let mut legacy_bus_delivery = serde_json::to_value(
        state
            .agent
            .direct_messaging()
            .legacy_bus_delivery_snapshot(),
    )
    .unwrap_or(serde_json::Value::Null);
    if let Some(object) = legacy_bus_delivery.as_object_mut() {
        object.insert(
            "sender_fallback_publish_no_ack".to_string(),
            serde_json::json!(stats.bus_fallback_publish_no_ack),
        );
        object.insert(
            "sender_fallback_publish_primary_failed".to_string(),
            serde_json::json!(stats.bus_fallback_publish_primary_failed),
        );
    }
    body["legacy_bus_delivery"] = legacy_bus_delivery;
    // C5c: Tester captures these on every durable result (504 and 200).
    // Always present so absence is not confused with "ACK never scheduled".
    body["last_ack_publish_ms"] = serde_json::json!(last_ack_publish_ms);
    body["ack_publish_route_failed"] = serde_json::json!(stats.ack_publish_route_failed);
    (StatusCode::OK, Json(body))
}

/// Parse a hex `peer_id` path segment into an ant-quic `PeerId` (32 bytes).
fn parse_peer_id(hex_str: &str) -> Result<ant_quic::PeerId, (StatusCode, Json<serde_json::Value>)> {
    let bytes =
        hex::decode(hex_str).map_err(|e| bad_request(format!("invalid hex peer_id: {e}")))?;
    if bytes.len() != 32 {
        return Err(bad_request(format!(
            "peer_id must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(ant_quic::PeerId(arr))
}

/// #2659: body for a successful `POST /peers/:peer_id/probe`.
///
/// ant-quic answers `Ok(Duration::ZERO)` without probing when recent inbound
/// or ACK activity already proves liveness. That zero is a sentinel, so report
/// `rtt_ms`/`rtt_us` as `null` with `source: "recent_activity"` rather than 0.
fn probe_success_body(rtt: std::time::Duration, timeout_ms: u64) -> serde_json::Value {
    if rtt.is_zero() {
        serde_json::json!({
            "ok": true,
            "rtt_ms": null,
            "rtt_us": null,
            "source": "recent_activity",
            "timeout_ms": timeout_ms,
        })
    } else {
        serde_json::json!({
            "ok": true,
            "rtt_ms": rtt.as_millis() as u64,
            "rtt_us": rtt.as_micros() as u64,
            "source": "probe",
            "timeout_ms": timeout_ms,
        })
    }
}

/// Query for `POST /peers/:peer_id/probe` — optional timeout (default 2s).
#[derive(Debug, serde::Deserialize, Default)]
pub(in crate::server) struct ProbeQuery {
    /// Probe timeout in milliseconds; clamped to `[100, 30000]`.
    timeout_ms: Option<u64>,
}

/// POST /peers/:peer_id/probe — ant-quic 0.27.2 `probe_peer` active liveness.
///
/// Sends a lightweight probe envelope to the peer and waits for the remote
/// reader's ACK-v1 reply. Returns the measured round-trip time. Probe
/// traffic is invisible to the application recv pipeline.
pub(in crate::server) async fn probe_peer_handler(
    State(state): State<Arc<AppState>>,
    Path(peer_hex): Path<String>,
    axum::extract::Query(q): axum::extract::Query<ProbeQuery>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let peer_id = match parse_peer_id(&peer_hex) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let Some(network) = state.agent.network() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "network not initialized")
            .into_response();
    };
    let timeout_ms = q.timeout_ms.unwrap_or(2_000).clamp(100, 30_000);
    let timeout = std::time::Duration::from_millis(timeout_ms);

    match network.probe_peer(peer_id, timeout).await {
        Some(Ok(rtt)) => {
            (StatusCode::OK, Json(probe_success_body(rtt, timeout_ms))).into_response()
        }
        Some(Err(e)) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("probe failed: {e}"),
        )
        .into_response(),
        None => {
            api_error(StatusCode::SERVICE_UNAVAILABLE, "network node not running").into_response()
        }
    }
}

/// GET /peers/:peer_id/health — ant-quic 0.27.1 `connection_health` snapshot.
///
/// Returns the lifecycle state, generation, directional activity timestamps,
/// and most-recent close reason for a peer. The response carries:
///
/// - `health`: opaque Debug rendering of `ConnectionHealth` (legacy, kept
///   for backwards compatibility — older clients substring-matched this).
/// - `snapshot`: structured object new clients should prefer:
///   `{ connected, generation, reader_task_active, last_received_ms_ago,
///   last_sent_ms_ago, idle_ms, close_reason }`. `Instant`-typed fields
///   are converted to elapsed-millisecond deltas so the wire format
///   stays calendar-agnostic.
pub(in crate::server) async fn peer_health_handler(
    State(state): State<Arc<AppState>>,
    Path(peer_hex): Path<String>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let peer_id = match parse_peer_id(&peer_hex) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let Some(network) = state.agent.network() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "network not initialized")
            .into_response();
    };
    match network.connection_health(peer_id).await {
        Some(health) => {
            let now = std::time::Instant::now();
            let snapshot = serde_json::json!({
                "connected": health.connected,
                "generation": health.generation,
                "reader_task_active": health.reader_task_active,
                "last_received_ms_ago": health
                    .last_received_at
                    .map(|t| now.saturating_duration_since(t).as_millis() as u64),
                "last_sent_ms_ago": health
                    .last_sent_at
                    .map(|t| now.saturating_duration_since(t).as_millis() as u64),
                "idle_ms": health.idle_for.map(|d| d.as_millis() as u64),
                "close_reason": health.close_reason.as_ref().map(|r| format!("{r:?}")),
            });
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "peer_id": peer_hex,
                    // `health` is the legacy Debug rendering retained for
                    // backwards compatibility. New clients should consume
                    // `snapshot` (structured fields).
                    "health": format!("{health:?}"),
                    "snapshot": snapshot,
                })),
            )
                .into_response()
        }
        None => {
            api_error(StatusCode::SERVICE_UNAVAILABLE, "network node not running").into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// Shared helpers for new endpoints
// ---------------------------------------------------------------------------

#[cfg(test)]
mod bootstrap_cache_stats_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use ant_quic::bootstrap_cache::{CachedPeer, ConnectionStats, PeerSource};
    use std::net::SocketAddr;

    #[test]
    fn disabled_cache_returns_cache_enabled_false() {
        let json = bootstrap_cache_stats_json(2, vec!["PeerId(aa)".to_string()], None);
        assert_eq!(json["ok"], true);
        assert_eq!(json["connection_count"], 2);
        assert_eq!(json["cache_enabled"], false);
        assert!(json.get("total_peers").is_none());
    }

    #[test]
    fn populated_cache_reports_all_diagnostics_fields() {
        let v4: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::10]:443".parse().unwrap();

        // Peer 1: verified direct dual-stack relay + coordinator, tested.
        let mut p1 = CachedPeer::new(
            ant_quic::PeerId([1u8; 32]),
            vec![v4, v6],
            PeerSource::Connection,
        );
        p1.capabilities
            .record_direct_observation(v4, std::time::SystemTime::now());
        p1.stats = ConnectionStats {
            success_count: 3,
            failure_count: 0,
            ..ConnectionStats::default()
        };
        p1.quality_score = 0.9;

        // Peer 2: IPv4-only, untested hint.
        let mut p2 = CachedPeer::new(
            ant_quic::PeerId([2u8; 32]),
            vec!["198.51.100.20:5483".parse().unwrap()],
            PeerSource::Merge,
        );
        p2.quality_score = 0.5;

        // Peer 3: IPv6-only, tested, not relay.
        let mut p3 = CachedPeer::new(
            ant_quic::PeerId([3u8; 32]),
            vec!["[2001:db8::30]:5483".parse().unwrap()],
            PeerSource::Connection,
        );
        p3.stats.failure_count = 1;
        p3.quality_score = 0.4;

        let json =
            bootstrap_cache_stats_json(1, vec!["PeerId(01)".to_string()], Some(&[p1, p2, p3]));
        assert_eq!(json["ok"], true);
        assert_eq!(json["connection_count"], 1);
        assert_eq!(json["cache_enabled"], true);
        assert_eq!(json["total_peers"], 3);
        assert_eq!(json["verified_direct_peers"], 1);
        assert_eq!(json["relay_peers"], 1);
        assert_eq!(json["coordinator_peers"], 1);
        assert_eq!(json["dual_stack_relay_peers"], 1);
        assert_eq!(json["ipv4_peers"], 2);
        assert_eq!(json["ipv6_peers"], 2);
        assert_eq!(json["dual_stack_peers"], 1);
        assert_eq!(json["untested_peers"], 1);
        assert_eq!(json["average_quality"], 0.6);
    }
}

#[cfg(test)]
mod group_topic_label_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn sample_card(group_id: &str, metadata_topic: Option<&str>) -> x0x::groups::GroupCard {
        x0x::groups::GroupCard {
            group_id: group_id.to_string(),
            name: "test".to_string(),
            description: String::new(),
            avatar_url: None,
            banner_url: None,
            tags: Vec::new(),
            policy_summary: x0x::groups::GroupPolicySummary::from(
                &x0x::groups::GroupPolicy::default(),
            ),
            owner_agent_id: "aa".repeat(32),
            admin_count: 1,
            member_count: 1,
            created_at: 1,
            updated_at: 1,
            request_access_enabled: false,
            metadata_topic: metadata_topic.map(str::to_string),
            revision: 1,
            state_hash: String::new(),
            prev_state_hash: None,
            issued_at: 1,
            expires_at: 2,
            authority_agent_id: String::new(),
            authority_public_key: String::new(),
            withdrawn: false,
            signature: String::new(),
            delegation: None,
            delegation_floor: None,
            creation_nonce: None,
        }
    }

    fn topic_hex8(name: &str) -> String {
        saorsa_gossip_types::TopicId::from_entity(name.as_bytes()).to_string()
    }

    #[test]
    fn non_ascii_group_id_straddling_byte_16_does_not_panic_and_labels_topics() {
        let group_id = "0123456789abcde€tail";
        assert!(!group_id.is_char_boundary(16));
        let card = sample_card(group_id, None);
        let mut map = std::collections::HashMap::new();
        insert_group_card_topic_names(&mut map, &card);

        let expected_card = format!("x0x.group.{group_id}.card");
        let expected_meta = format!("x0x.group.{group_id}.meta");
        let expected_public = format!("x0x.groups.public.{group_id}");
        assert_eq!(map.get(&topic_hex8(&expected_card)), Some(&expected_card));
        assert_eq!(map.get(&topic_hex8(&expected_meta)), Some(&expected_meta));
        assert_eq!(
            map.get(&topic_hex8(&expected_public)),
            Some(&expected_public)
        );
    }

    #[test]
    fn group_card_derives_card_and_meta_labels_from_mls_metadata_topic() {
        let stable_id = "a".repeat(64);
        let mls_meta = "x0x.group.0123456789abcdef.meta";
        let mls_card = "x0x.group.0123456789abcdef.card";
        let card = sample_card(&stable_id, Some(mls_meta));
        let mut map = std::collections::HashMap::new();
        insert_group_card_topic_names(&mut map, &card);

        assert_eq!(
            map.get(&topic_hex8(mls_meta)).map(String::as_str),
            Some(mls_meta)
        );
        assert_eq!(
            map.get(&topic_hex8(mls_card)).map(String::as_str),
            Some(mls_card)
        );
        let expected_public = format!("x0x.groups.public.{stable_id}");
        assert_eq!(
            map.get(&topic_hex8(&expected_public)),
            Some(&expected_public)
        );
    }
}

#[cfg(test)]
mod peers_route_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use axum::{body::Body, http::Request, routing::get, Router};
    use tower::ServiceExt;

    async fn offline_state() -> (Arc<AppState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(dir.path())
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key_path(dir.path().join("agent.key"))
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .build()
                .await
                .unwrap(),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            agent,
        )
        .await
        .unwrap();
        (state, dir)
    }

    #[tokio::test]
    async fn peers_returns_503_when_network_not_initialized() {
        let (state, _dir) = offline_state().await;
        assert!(state.agent.network().is_none());

        let app = Router::new().route("/peers", get(peers)).with_state(state);
        let response = app
            .oneshot(Request::get("/peers").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            serde_json::json!({ "ok": false, "error": "network not initialized" })
        );
    }
}

#[cfg(test)]
mod probe_rtt_tests {
    /// #2659: recent-activity success must not report rtt 0.
    #[test]
    fn issue2659_probe_handler_recent_activity_reports_null_rtt() {
        let v = super::probe_success_body(std::time::Duration::ZERO, 2000);
        assert_eq!(v["ok"], serde_json::json!(true));
        assert!(v["rtt_ms"].is_null());
        assert!(v["rtt_us"].is_null());
        assert_eq!(v["source"], serde_json::json!("recent_activity"));
        assert_eq!(v["timeout_ms"], serde_json::json!(2000));
    }

    /// #2659: measured RTT is reported unchanged.
    #[test]
    fn issue2659_probe_handler_measured_reports_rtt() {
        let v = super::probe_success_body(std::time::Duration::from_micros(1500), 2000);
        assert_eq!(v["rtt_ms"], serde_json::json!(1));
        assert_eq!(v["rtt_us"], serde_json::json!(1500));
        assert_eq!(v["source"], serde_json::json!("probe"));
    }
}

#[cfg(test)]
mod windowed_loss_tests {
    use super::*;

    const PEER: ant_quic::PeerId = ant_quic::PeerId([7; 32]);

    fn counters(generation: u64, sent: u64, lost: u64) -> PathCounters {
        PathCounters {
            generation: Some(generation),
            sent,
            lost,
        }
    }

    fn at(secs: u64) -> Instant {
        static START: LazyLock<Instant> = LazyLock::new(Instant::now);
        *START + Duration::from_secs(secs)
    }

    fn window(samples: &[(u64, PathCounters)]) -> PeerLossWindow {
        let mut window = PeerLossWindow::default();
        for (secs, counters) in samples {
            window.record(at(*secs), *counters);
        }
        window
    }

    #[test]
    fn rate_needs_200_packets_in_the_window() {
        for (sent, rate) in [(199, None), (200, Some(0.05))] {
            let window = window(&[
                (0, counters(1, 1_000, 500)),
                (5, counters(1, 1_000 + sent, 510)),
            ]);
            assert_eq!(
                window.measure(at(5), Some(1)),
                WindowedLoss {
                    rate,
                    sent,
                    lost: 10
                }
            );
        }
    }

    #[test]
    fn late_loss_reports_clamp_the_rate_to_one() {
        let window = window(&[(0, counters(1, 1_000, 0)), (5, counters(1, 1_200, 300))]);
        let loss = window.measure(at(5), Some(1));
        assert_eq!((loss.rate, loss.lost), (Some(1.0), 300));
    }

    /// The handler reads a peer's stats, the sampler then records newer ones,
    /// and only then does the handler measure. Its older reading must not
    /// erase the window.
    #[test]
    fn a_sample_recorded_during_a_request_keeps_the_window() {
        let mut window = window(&[(0, counters(1, 1_000, 0)), (5, counters(1, 1_300, 3))]);
        let read_by_handler = counters(1, 1_350, 3);
        window.record(at(10), counters(1, 1_400, 4));
        assert_eq!(
            window.measure(at(10), read_by_handler.generation),
            WindowedLoss {
                rate: Some(0.01),
                sent: 400,
                lost: 4
            }
        );
    }

    #[test]
    fn restarted_counters_restart_the_window() {
        for restarted in [counters(2, 5_000, 900), counters(1, 10, 0)] {
            let mut window = window(&[(0, counters(1, 1_000, 500)), (5, counters(1, 2_000, 800))]);
            window.record(at(10), restarted);
            assert_eq!(
                window.measure(at(10), restarted.generation),
                WindowedLoss::default()
            );
            window.record(
                at(15),
                PathCounters {
                    sent: restarted.sent + 400,
                    lost: restarted.lost + 4,
                    ..restarted
                },
            );
            assert_eq!(
                window.measure(at(15), restarted.generation).rate,
                Some(0.01)
            );
        }
    }

    #[test]
    fn a_replaced_connection_does_not_inherit_the_window() {
        let window = window(&[(0, counters(1, 0, 0)), (5, counters(1, 1_000, 500))]);
        assert_eq!(window.measure(at(6), Some(2)), WindowedLoss::default());
    }

    #[test]
    fn an_old_burst_ages_out_of_the_window() {
        let mut window = window(&[(0, counters(1, 0, 0))]);
        for tick in 1..=12 {
            window.record(at(tick * 5), counters(1, 1_000 + tick * 100, 500));
        }
        assert_eq!(
            window.measure(at(60), Some(1)).rate,
            Some(500.0 / 2_200.0),
            "the burst is inside the window until it is 60 s old"
        );
        window.record(at(65), counters(1, 2_300, 500));
        let live = window.measure(at(65), Some(1));
        assert_eq!((live.rate, live.lost), (Some(0.0), 0));
        assert!(window.samples.len() <= 13, "samples stay bounded");
    }

    #[test]
    fn no_recent_sample_reports_nothing() {
        assert_eq!(
            PeerLossWindow::default().measure(at(0), Some(1)),
            WindowedLoss::default()
        );
        let window = window(&[(0, counters(1, 0, 0)), (1, counters(1, 9_000, 9))]);
        assert_eq!(window.measure(at(62), Some(1)), WindowedLoss::default());
    }

    #[test]
    fn only_disconnected_peers_are_pruned() {
        let other = ant_quic::PeerId([8; 32]);
        let both = HashSet::from([PEER, other]);
        let mut windows = LossWindows::new();
        record_loss_samples(
            &mut windows,
            at(0),
            &both,
            &[(PEER, counters(1, 1, 0)), (other, counters(1, 1, 0))],
        );
        record_loss_samples(&mut windows, at(5), &both, &[(PEER, counters(1, 2, 0))]);
        assert_eq!(windows.len(), 2, "one missed reading keeps the window");
        record_loss_samples(&mut windows, at(10), &HashSet::from([PEER]), &[]);
        assert_eq!(windows.keys().collect::<Vec<_>>(), [&PEER]);
    }

    #[test]
    fn row_carries_the_additive_fields() {
        let mut row = serde_json::json!({ "packet_loss_rate": 0.25 });
        insert_windowed_loss(&mut row, &WindowedLoss::default());
        assert_eq!(
            row,
            serde_json::json!({
                "packet_loss_rate": 0.25,
                "windowed_packet_loss_rate": null,
                "window_sent_packets": 0,
                "window_lost_packets": 0,
                "window_secs": 60,
            })
        );
    }

    async fn loopback_agent(dir: &std::path::Path) -> Arc<x0x::Agent> {
        Arc::new(
            x0x::Agent::builder()
                .with_machine_key(dir.join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().unwrap())
                .with_agent_cert_path(dir.join("agent.cert"))
                .with_contact_store_path(dir.join("contacts.json"))
                .with_peer_cache_disabled()
                .with_network_config(x0x::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..Default::default()
                })
                .build()
                .await
                .unwrap(),
        )
    }

    /// A node restarted in one process keeps its peer id. It must not read
    /// the windows of the node it replaced.
    #[tokio::test]
    async fn each_network_node_has_its_own_sampler() {
        let dir = tempfile::tempdir().unwrap();
        let first = loopback_agent(dir.path()).await;
        let second = loopback_agent(dir.path()).await;
        let (first_node, second_node) = (first.network().unwrap(), second.network().unwrap());
        assert_eq!(first_node.peer_id(), second_node.peer_id());

        let windows = loss_windows(first_node);
        assert!(Arc::ptr_eq(&windows, &loss_windows(first_node)));
        assert!(!Arc::ptr_eq(&windows, &loss_windows(second_node)));
        first.shutdown().await;
        second.shutdown().await;
    }

    #[tokio::test]
    async fn connectivity_route_measures_live_traffic() {
        use tower::ServiceExt;

        let (dir, peer_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let agent = loopback_agent(dir.path()).await;
        let peer = loopback_agent(peer_dir.path()).await;
        let network = agent.network().unwrap();
        let peer_network = peer.network().unwrap();
        let peer_id = peer_network.peer_id();
        let peer_addr = peer_network.node_status().await.unwrap().local_addr;
        network.connect_addr(peer_addr).await.unwrap();

        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::clone(&agent),
        )
        .await
        .unwrap();
        let app = axum::Router::new()
            .route(
                "/diagnostics/connectivity",
                axum::routing::get(connectivity_diagnostics),
            )
            .with_state(state);
        let peer_row = || async {
            let response = app
                .clone()
                .oneshot(
                    axum::http::Request::get("/diagnostics/connectivity")
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let rows = body["per_peer_transport"].as_array().unwrap();
            let id = hex::encode(peer_id.0);
            rows.iter().find(|row| row["peer_id"] == id).cloned()
        };

        // The first request starts the sampler, so it cannot have a rate.
        let first = peer_row().await.expect("the connected peer has a row");
        assert!(first["windowed_packet_loss_rate"].is_null(), "{first}");
        assert_eq!(first["window_secs"], 60);

        let payload = vec![0u8; 32 * 1024];
        let measured = tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                network
                    .send_direct(&peer_id, &agent.agent_id().0, &payload)
                    .await
                    .unwrap();
                let row = peer_row().await.expect("the peer stays connected");
                if !row["windowed_packet_loss_rate"].is_null() {
                    return row;
                }
            }
        })
        .await
        .expect("sent traffic must produce a windowed rate");
        let sent = measured["window_sent_packets"].as_u64().unwrap();
        let lost = measured["window_lost_packets"].as_u64().unwrap();
        assert!(sent >= LOSS_MIN_SENT_PACKETS, "{measured}");
        assert_eq!(
            measured["windowed_packet_loss_rate"].as_f64().unwrap(),
            (lost as f64 / sent as f64).min(1.0),
            "{measured}"
        );
        agent.shutdown().await;
        peer.shutdown().await;
    }
}

#[cfg(test)]
mod gossip_paging_tests {
    use super::*;
    use serde_json::json;

    fn pager(limit: Option<usize>, offset: Option<usize>) -> GossipPager {
        GossipPager::new(&GossipDiagnosticsQuery { limit, offset })
    }

    /// A busy node: 300 topics, 74 peers, 40 scored topics.
    fn busy_stages() -> serde_json::Value {
        let kind = |bytes: usize| json!({ "msgs": 1, "bytes": bytes });
        let mut stages = json!({
            "verify": { "count": 9, "total_ns": 99 },
            "outbound_by_kind": { "eager": kind(1), "ihave": kind(2) },
            "republish_per_peer_timeout": 3,
            "validator": { "dropped": 5, "by_topic": {} },
            "outbound_by_topic": {},
            "peer_scores": [],
            "peer_scores_by_topic": {},
            "suppressed_peers_by_topic": { "t1": ["p2", "p1"], "t0": ["p9"] },
            "admission_state_by_peer": {},
        });
        for topic in 0..300 {
            stages["outbound_by_topic"][format!("t{topic:03}")] = json!({
                "eager": kind(topic / 2),
                "ihave": kind(0),
            });
        }
        for peer in 0..74 {
            let peer_id = format!("{peer:016x}");
            stages["admission_state_by_peer"][&peer_id] = json!({ "state": "alive" });
            for topic in 0..40 {
                let topic = format!("t{topic:03}");
                let row = json!({ "topic": topic, "peer_id": peer_id, "score": 0.123_456_789 });
                stages["peer_scores_by_topic"][&topic][&peer_id] = row.clone();
                stages["peer_scores"].as_array_mut().unwrap().push(row);
            }
        }
        stages
    }

    fn keys(value: &serde_json::Value) -> Vec<String> {
        value.as_object().unwrap().keys().cloned().collect()
    }

    #[test]
    fn default_page_bounds_the_collections_and_keeps_the_totals() {
        let full = busy_stages();
        let mut stages = full.clone();
        let mut pager = pager(None, None);
        pager.page_pubsub_stages(&mut stages);

        assert_eq!(stages["outbound_by_topic"].as_object().unwrap().len(), 20);
        assert_eq!(stages["peer_scores"].as_array().unwrap().len(), 20);
        assert_eq!(
            stages["admission_state_by_peer"].as_object().unwrap().len(),
            20
        );
        let nested: usize = stages["peer_scores_by_topic"]
            .as_object()
            .unwrap()
            .values()
            .map(|peers| peers.as_object().unwrap().len())
            .sum();
        assert_eq!(nested, 20, "limit counts (topic, peer) pairs, not topics");
        assert!(stages.to_string().len() * 10 < full.to_string().len());
        for summary in ["verify", "outbound_by_kind", "republish_per_peer_timeout"] {
            assert_eq!(stages[summary], full[summary], "{summary}");
        }
        assert_eq!(stages["validator"]["dropped"], 5);

        let paging = pager.metadata();
        assert_eq!(paging["offset"], 0);
        assert_eq!(paging["limit"], 20);
        assert_eq!(paging["total"], 74 * 40);
        assert_eq!(paging["truncated"], true);
        assert_eq!(
            paging["collections"]["pubsub_stages.outbound_by_topic"],
            json!({ "total": 300, "returned": 20 })
        );
    }

    /// The default page keeps a busy node's response under 100 KB. The rows
    /// have the shape and size of a real Leaf with 325 topics and 73 peers;
    /// 10 KB are left for the counters that are never paged.
    #[test]
    fn default_page_of_a_busy_node_stays_small() {
        let topic = |i: usize| format!("{i:016x}");
        let peer = |i: usize| format!("{:016x}", i * 7_919);
        let kind = |label: &str| json!({ "label": label, "msgs": 109_999, "bytes": 1_786_856_123 });
        let outbound = json!({
            "eager": kind("eager"),
            "ihave": kind("ihave"),
            "iwant": kind("iwant"),
            "anti_entropy": kind("anti_entropy"),
        });
        let score = 0.818_700_143_666_666_7;
        let mut stages = json!({
            "outbound_by_topic": {}, "ingress_by_topic": {}, "peer_scores_by_topic": {},
            "admission_state_by_peer": {}, "validator": { "by_topic": {} },
            "peer_scores": [], "peer_scores_v2": [], "topic_caches": [],
        });
        let mut egress = json!({
            "subscribed_topics": [], "outbound_by_topic_named": [],
            "egress_budget": { "leaf_egress": { "by_topic_and_purpose": [] } },
        });
        let mut recv_pump = json!({ "per_peer": {} });
        let push = |rows: &mut serde_json::Value, row| rows.as_array_mut().unwrap().push(row);
        for i in 0..325 {
            stages["outbound_by_topic"][topic(i)] = outbound.clone();
            push(
                &mut egress["outbound_by_topic_named"],
                json!({ "name": "x0x/announce/v3/blob", "names": ["x0x/announce/v3/blob"],
                        "topic_id_hex8": topic(i), "outbound": outbound }),
            );
            for purpose in ["forward", "publish"] {
                push(
                    &mut egress["egress_budget"]["leaf_egress"]["by_topic_and_purpose"],
                    json!({ "topic": vec![199; 32], "purpose": purpose, "admitted_bytes": 1_786_856_123,
                            "demanded_bytes": 1_786_856_123, "refused_bytes": 0, "shed_bytes": 0 }),
                );
            }
        }
        for i in 0..43 {
            let signer = json!({ "signer": "a".repeat(64), "msgs": 3_174, "max_overcount": 0,
                                 "payload_replays": 0 });
            stages["ingress_by_topic"][topic(i)] = json!({
                "accepted_unique": 13_342, "distinct_signers_estimate": 128,
                "payload_replay_dropped": 507, "top_signers": vec![signer; 8],
            });
            stages["validator"]["by_topic"][topic(i)] =
                json!({ "deliver_only": 2_695, "dropped": 3_844, "lazy_forward": 1_263 });
            push(
                &mut stages["topic_caches"],
                json!({ "topic": topic(i), "cache": { "evicted_by_age": 13_580, "evicted_by_bytes": 0,
                        "evicted_by_count": 0, "msg_count": 8, "oldest_age_secs": 57,
                        "total_bytes": 168_370 } }),
            );
            push(
                &mut egress["subscribed_topics"],
                json!({ "name": "x0x/dm/v1/inbox/".to_owned() + &"a".repeat(64),
                        "topic_id_hex8": topic(i) }),
            );
        }
        for i in 0..73 {
            stages["admission_state_by_peer"][peer(i)] = json!({
                "cooled_topics_count": 0, "recovery_probe_topics_count": 0,
                "recovery_ready_topics_count": 0, "state": "alive", "suppressed_topics_count": 0,
                "priority_queue_depths": { "bulk": 0, "critical": 0, "normal": 0 },
            });
            recv_pump["per_peer"][peer(i)] = json!({
                "pubsub_produced": 109_999, "membership_produced": 109_999, "bulk_produced": 109_999,
                "pubsub_dropped_full": 0, "membership_dropped_full": 0, "bulk_dropped_full": 0,
                "last_seen_unix_ms": 1_798_000_000_000_u64,
            });
            for t in 0..25 {
                stages["peer_scores_by_topic"][topic(t)][peer(i)] = json!({
                    "cooldown_ms": null, "cooling_events": 0.0, "eager_eligible": true,
                    "last_cool_at_unix_ms": null, "outbound_send_timeouts": 0.0,
                    "recent_timeout_count": null, "role": "lazy", "score": score,
                    "send_health": 1.0, "suppression_state": null,
                });
                push(
                    &mut stages["peer_scores"],
                    json!({ "cooling_events": 0.0, "eager_eligible": true, "iwant_response_rate": 0.8,
                            "outbound_send_successes": score, "outbound_send_timeouts": 0.0,
                            "peer_id": peer(i), "recency": score, "recovery_probes": 0.0,
                            "recovery_successes": 0.0, "role": "lazy", "score": score,
                            "send_health": 1.0, "topic": topic(t) }),
                );
                push(
                    &mut stages["peer_scores_v2"],
                    json!({ "gossiped": true, "graylisted": false, "p1_time_in_mesh_secs": score,
                            "p2_first_deliveries": score, "p3b_delivery_deficit": score,
                            "p4_invalid_messages": 0.0, "p7_behavioral_penalty": 0.0,
                            "peer_id": peer(i), "publishable": true, "score": score,
                            "topic_id": topic(t) }),
                );
            }
        }
        let size =
            |stages: &serde_json::Value, egress: &serde_json::Value, pump: &serde_json::Value| {
                let leaf_copy = &egress["egress_budget"]["leaf_egress"];
                [stages, egress, leaf_copy, pump]
                    .map(|value| value.to_string().len())
                    .iter()
                    .sum::<usize>()
            };
        assert!(size(&stages, &egress, &recv_pump) > 1_500_000);

        let mut pager = pager(None, None);
        pager.page_pubsub_stages(&mut stages);
        pager.page_egress(&mut egress);
        pager.page_at(&mut recv_pump, "recv_pump", "/per_peer", unweighted);
        let paged = size(&stages, &egress, &recv_pump) + pager.metadata().to_string().len();
        assert!(paged < 90_000, "default page is {paged} bytes");
    }

    #[test]
    fn pages_partition_the_rows_heaviest_first() {
        let full = busy_stages();
        let mut seen = Vec::new();
        for offset in (0..300).step_by(120) {
            let mut stages = full.clone();
            pager(Some(120), Some(offset)).page_pubsub_stages(&mut stages);
            seen.push(keys(&stages["outbound_by_topic"]));
        }
        assert!(seen[0].contains(&"t299".to_string()));
        assert!(seen[2].contains(&"t000".to_string()));
        assert_eq!(
            seen.iter().map(Vec::len).collect::<Vec<_>>(),
            [120, 120, 60]
        );
        let mut all = seen.concat();
        all.sort();
        assert_eq!(all, keys(&full["outbound_by_topic"]));
    }

    #[test]
    fn equal_weights_page_by_key_whatever_the_input_order() {
        let mut forward = json!([{ "topic": "b" }, { "topic": "a" }, { "topic": "c" }]);
        let mut reverse = json!([{ "topic": "c" }, { "topic": "a" }, { "topic": "b" }]);
        for rows in [&mut forward, &mut reverse] {
            pager(Some(1), Some(1)).page("rows", rows, unweighted);
            assert_eq!(*rows, json!([{ "topic": "b" }]));
        }
    }

    #[test]
    fn rows_without_id_fields_page_in_one_order() {
        let mut forward = json!(["b", "a", "c"]);
        let mut reverse = json!(["c", "b", "a"]);
        for rows in [&mut forward, &mut reverse] {
            pager(Some(1), Some(1)).page("rows", rows, unweighted);
            assert_eq!(*rows, json!(["b"]));
        }
        let mut forward = json!([{ "port": 2 }, { "port": 1 }]);
        let mut reverse = json!([{ "port": 1 }, { "port": 2 }]);
        for rows in [&mut forward, &mut reverse] {
            pager(Some(1), Some(0)).page("rows", rows, unweighted);
            assert_eq!(*rows, json!([{ "port": 1 }]));
        }
    }

    #[test]
    fn inbound_classes_page_by_bytes() {
        let kind = |bytes: u64| json!({ "eager": { "frames": 1, "bytes": bytes } });
        let mut inbound = json!({ "caps": kind(5), "dm_bus": kind(9), "other": kind(7) });
        let mut pager = pager(Some(2), None);
        pager.page("inbound_by_topic", &mut inbound, inbound_bytes);
        assert_eq!(keys(&inbound), ["dm_bus", "other"]);
        assert_eq!(
            pager.metadata()["collections"]["inbound_by_topic"],
            json!({ "total": 3, "returned": 2 })
        );
    }

    /// `limit` and `offset` work through the real route: the pages cover the
    /// whole collection once, and derived objects still see all of it.
    #[tokio::test]
    async fn gossip_route_pages_every_topic_once() {
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().unwrap())
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .with_network_config(x0x::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..Default::default()
                })
                .build()
                .await
                .unwrap(),
        );
        let mut subscriptions = Vec::new();
        for topic in 0..25 {
            subscriptions.push(agent.subscribe(&format!("paging-{topic}")).await.unwrap());
        }
        let mut header = saorsa_gossip_types::MessageHeader::new(
            saorsa_gossip_types::TopicId::from_entity(b"x0x/caps/v1"),
            saorsa_gossip_types::MessageKind::Eager,
            10,
        );
        header.msg_id = [3; 32];
        let frame = postcard::to_stdvec(&saorsa_gossip_pubsub::GossipMessage {
            header,
            payload: Some(bytes::Bytes::from_static(b"caps")),
            // The header is only read from a frame with ML-DSA-65 lengths.
            signature: vec![0; 3309],
            public_key: vec![0; 1952],
        })
        .unwrap();
        agent
            .handle_gossip_incoming_for_test(
                saorsa_gossip_types::PeerId::new([13; 32]),
                frame.into(),
            )
            .await;

        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::clone(&agent),
        )
        .await
        .unwrap();
        let app = axum::Router::new()
            .route(
                "/diagnostics/gossip",
                axum::routing::get(gossip_diagnostics),
            )
            .with_state(state);
        let get = |query: &'static str| {
            let app = app.clone();
            async move {
                let request = axum::http::Request::get(format!("/diagnostics/gossip{query}"))
                    .body(axum::body::Body::empty())
                    .unwrap();
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
                (status, body)
            }
        };

        let (_, default_page) = get("").await;
        let topics = &default_page["pubsub_stages_paging"]["collections"]["subscribed_topics"];
        let total = topics["total"].as_u64().unwrap();
        assert!(total >= 25, "{topics}");
        assert_eq!(topics["returned"], 20);
        assert_eq!(default_page["pubsub_stages_paging"]["truncated"], true);

        let mut seen = Vec::new();
        for query in [
            "?limit=15",
            "?limit=15&offset=15",
            "?limit=15&offset=30",
            "?limit=15&offset=45",
        ] {
            let (status, page) = get(query).await;
            assert_eq!(status, StatusCode::OK);
            for row in page["subscribed_topics"].as_array().unwrap() {
                seen.push(row["topic_id_hex8"].as_str().unwrap().to_owned());
            }
        }
        assert_eq!(seen.len() as u64, total);
        assert_eq!(seen.iter().collect::<HashSet<_>>().len() as u64, total);

        let (_, past_end) = get("?offset=400").await;
        assert_eq!(past_end["inbound_by_topic"], json!({}));
        assert_eq!(
            past_end["caps_churn"]["inbound"]["eager"]["frames"], 1,
            "derived objects are computed before paging"
        );
        assert_eq!(get("?limit=many").await.0, StatusCode::BAD_REQUEST);
        agent.shutdown().await;
    }

    #[test]
    fn peer_arrays_keep_their_shape() {
        let mut stages = busy_stages();
        pager(Some(2), Some(0)).page_pubsub_stages(&mut stages);
        assert_eq!(
            stages["suppressed_peers_by_topic"],
            json!({ "t0": ["p9"], "t1": ["p1"] })
        );
    }

    #[test]
    fn limit_is_clamped_and_small_collections_are_not_truncated() {
        for (requested, effective) in [(0, 1), (500, 500), (9_999, 500)] {
            assert_eq!(pager(Some(requested), None).limit, effective);
        }
        let mut rows = json!([{ "name": "a" }, { "name": "b" }]);
        let mut whole = pager(None, None);
        whole.page("rows", &mut rows, unweighted);
        assert_eq!(whole.metadata()["truncated"], false);

        let mut past_end = pager(None, Some(10));
        past_end.page("rows", &mut rows, unweighted);
        assert_eq!(rows, json!([]));
        let paging = past_end.metadata();
        assert_eq!(
            (&paging["total"], &paging["truncated"]),
            (&json!(2), &json!(true))
        );
    }
}
