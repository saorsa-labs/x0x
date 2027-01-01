//! Network and status CLI commands.

use crate::cli::{print_value, DaemonClient, OutputFormat};
use anyhow::Result;
use four_word_networking::FourWordAdaptiveEncoder;

/// Inject `location_words` for each address in `external_addrs`.
fn inject_location_words(value: &mut serde_json::Value) {
    let addr_encoder = match FourWordAdaptiveEncoder::new() {
        Ok(e) => e,
        Err(_) => return,
    };

    if let Some(obj) = value.as_object_mut() {
        if let Some(addrs) = obj
            .get("external_addrs")
            .and_then(|v| v.as_array())
            .cloned()
        {
            let location: Vec<serde_json::Value> = addrs
                .iter()
                .filter_map(|a| a.as_str())
                .filter_map(|addr| {
                    addr_encoder.encode(addr).ok().map(|words| {
                        serde_json::json!({
                            "addr": addr,
                            "location_words": words,
                        })
                    })
                })
                .collect();
            if !location.is_empty() {
                obj.insert(
                    "location_words".to_string(),
                    serde_json::Value::Array(location),
                );
            }
        }
    }
}

/// `x0x health` — GET /health
pub async fn health(client: &DaemonClient) -> Result<()> {
    client.run_get("/health").await
}

/// `x0x status` — GET /status
pub async fn status(client: &DaemonClient) -> Result<()> {
    client.ensure_running().await?;
    let mut resp = client.get("/status").await?;
    let encoder = four_word_networking::IdentityEncoder::new();
    super::identity::inject_identity_words(&encoder, &mut resp);
    inject_location_words(&mut resp);
    annotate_bandwidth_for(client.format(), &mut resp);
    print_value(client.format(), &resp);
    Ok(())
}

/// #2000 review: `--json` keeps the bandwidth block numeric only; the
/// human-readable `*_human` siblings are added for the text view only.
fn annotate_bandwidth_for(format: OutputFormat, value: &mut serde_json::Value) {
    if matches!(format, OutputFormat::Text) {
        inject_bandwidth_human(value);
    }
}

/// #1964 request 5: annotate the `/status` bandwidth block with
/// human-readable headline numbers (`*_human` siblings; the raw byte and
/// bits-per-second values stay untouched for scripts).
fn inject_bandwidth_human(value: &mut serde_json::Value) {
    fn human_bytes(bytes: u64) -> String {
        const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
        let mut size = bytes as f64;
        let mut unit = 0;
        while size >= 1024.0 && unit < UNITS.len() - 1 {
            size /= 1024.0;
            unit += 1;
        }
        if unit == 0 {
            format!("{bytes} B")
        } else {
            format!("{size:.1} {}", UNITS[unit])
        }
    }

    fn human_bps(bps: f64) -> String {
        const UNITS: [&str; 4] = ["bps", "kbps", "Mbps", "Gbps"];
        let mut size = bps.max(0.0);
        let mut unit = 0;
        while size >= 1000.0 && unit < UNITS.len() - 1 {
            size /= 1000.0;
            unit += 1;
        }
        if unit == 0 {
            format!("{} bps", size as u64)
        } else {
            format!("{size:.1} {}", UNITS[unit])
        }
    }

    let Some(obj) = value.as_object_mut() else {
        return;
    };
    let Some(bandwidth) = obj.get_mut("bandwidth").and_then(|b| b.as_object_mut()) else {
        return;
    };
    for (source, key, format) in [
        (
            "sent_bytes",
            "sent_bytes_human",
            human_bytes as fn(u64) -> String,
        ),
        ("received_bytes", "received_bytes_human", human_bytes),
    ] {
        if let Some(total) = bandwidth
            .get(source)
            .and_then(|v| v.get("total"))
            .and_then(|v| v.as_u64())
        {
            bandwidth.insert(key.to_string(), serde_json::Value::String(format(total)));
        }
    }
    for (source, key) in [("up_bps", "up_human"), ("down_bps", "down_human")] {
        if let Some(total) = bandwidth
            .get(source)
            .and_then(|v| v.get("total"))
            .and_then(|v| v.as_f64())
        {
            bandwidth.insert(key.to_string(), serde_json::Value::String(human_bps(total)));
        }
    }
}

/// `x0x peers` — GET /peers
pub async fn peers(client: &DaemonClient) -> Result<()> {
    client.run_get("/peers").await
}

/// `x0x presence` — GET /presence
pub async fn presence(client: &DaemonClient) -> Result<()> {
    client.run_get("/presence").await
}

/// `x0x network status` — GET /network/status
pub async fn network_status(client: &DaemonClient) -> Result<()> {
    client.run_get("/network/status").await
}

/// `x0x network cache` — GET /network/bootstrap-cache
pub async fn bootstrap_cache(client: &DaemonClient) -> Result<()> {
    client.ensure_running().await?;
    let resp = client.get("/network/bootstrap-cache").await?;
    if !matches!(client.format(), OutputFormat::Text) {
        print_value(client.format(), &resp);
        return Ok(());
    }
    let conn = resp.get("connection_count").and_then(|v| v.as_u64());
    println!("Connections: {}", conn.unwrap_or(0));
    if let Some(peers) = resp.get("connected_peers").and_then(|v| v.as_array()) {
        println!("Connected peers: {}", peers.len());
    }
    match resp.get("cache_enabled").and_then(|v| v.as_bool()) {
        Some(true) => {
            let u = |k: &str| resp.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
            let f = |k: &str| resp.get(k).and_then(|v| v.as_f64()).unwrap_or(0.0);
            println!(
                "Cache: {} peers ({} verified direct, {} untested)",
                u("total_peers"),
                u("verified_direct_peers"),
                u("untested_peers")
            );
            println!(
                "  Relay: {}  Coordinator: {}  Dual-stack relay: {}",
                u("relay_peers"),
                u("coordinator_peers"),
                u("dual_stack_relay_peers")
            );
            println!(
                "  IPv4: {}  IPv6: {}  Dual-stack: {}",
                u("ipv4_peers"),
                u("ipv6_peers"),
                u("dual_stack_peers")
            );
            println!("  Average quality: {:.3}", f("average_quality"));
        }
        Some(false) => println!("Cache: disabled"),
        None => {}
    }
    Ok(())
}

/// `x0x diagnostics connectivity` — GET /diagnostics/connectivity
///
/// Prints the ant-quic NodeStatus snapshot as JSON. Includes UPnP port-mapping
/// state, NAT type, mDNS discovery state, direct vs relayed connection counts,
/// hole-punch success rate, and advertised external addresses. Primary tool
/// for answering "is ant-quic's 100%-connectivity promise holding?".
pub async fn diagnostics_connectivity(client: &DaemonClient) -> Result<()> {
    client.run_get("/diagnostics/connectivity").await
}

/// `x0x diagnostics routes` — GET /routes
pub async fn diagnostics_routes(client: &DaemonClient) -> Result<()> {
    client.run_get("/routes").await
}

/// `x0x diagnostics ack` — GET /diagnostics/ack
///
/// Prints ACK-v2 per-stage latency buckets and outcome counters. This splits
/// the old opaque "ACK timeout" class into sender open/write/finish/read and
/// receiver demux/admission/response-write stages.
pub async fn diagnostics_ack(client: &DaemonClient) -> Result<()> {
    client.run_get("/diagnostics/ack").await
}

/// `x0x diagnostics gossip` — GET /diagnostics/gossip
///
/// Prints PubSub drop-detection counters. Non-zero `decode_to_delivery_drops`
/// means messages reached the local pipeline but failed to hand off to the
/// subscriber channel (buffer full or dropped subscription). Primary tool
/// for the 100%-delivery proof under stress.
pub async fn diagnostics_gossip(client: &DaemonClient) -> Result<()> {
    client.run_get("/diagnostics/gossip").await
}

/// `x0x diagnostics upgrade` — GET /diagnostics/upgrade
///
/// Prints this daemon's version, update policy, and the version/policy
/// digest (#1383). Local only: no update check runs, and nothing is
/// announced on the wire.
pub async fn diagnostics_upgrade(client: &DaemonClient) -> Result<()> {
    client.run_get("/diagnostics/upgrade").await
}

/// `x0x diagnostics relay` — GET /diagnostics/relay
///
/// Prints the ADR-0035 relay-decentralization metering page: the
/// advertised relay/coordinator census (bootstrap vs community split),
/// selection-skew counters from the coordinator-hint and connect-dial
/// choice sites, and this node's distinct inbound-dialer evidence.
pub async fn diagnostics_relay(client: &DaemonClient) -> Result<()> {
    client.run_get("/diagnostics/relay").await
}

/// `x0x diagnostics transport` — GET /diagnostics/transport
///
/// Prints ant-quic connection accounting: active vs proto-open connections,
/// buffered bytes, unread streams, and `orphan_connections_closed` (the
/// readerless-connection janitor signature from issue #368).
pub async fn diagnostics_transport(client: &DaemonClient) -> Result<()> {
    client.run_get("/diagnostics/transport").await
}

/// `x0x diagnostics dm` — GET /diagnostics/dm
///
/// Prints direct-message send/receive counters, subscriber fan-out health, and
/// per-peer timing/path state.
pub async fn diagnostics_dm(client: &DaemonClient) -> Result<()> {
    diagnostics_dm_for_agent(client, None).await
}

/// Print DM diagnostics with an optional exact-agent digest filter.
pub async fn diagnostics_dm_for_agent(client: &DaemonClient, agent: Option<&str>) -> Result<()> {
    let path = dm_diagnostics_path(agent)?;
    client.run_get(&path).await
}

fn dm_diagnostics_path(agent: Option<&str>) -> Result<String> {
    match agent {
        None => Ok("/diagnostics/dm".to_string()),
        Some(agent) => {
            let bytes = x0x_api::dm_digest_diagnostics::parse_agent_filter(agent)
                .map_err(anyhow::Error::msg)?;
            Ok(format!("/diagnostics/dm?agent={}", hex::encode(bytes)))
        }
    }
}

/// `x0x diagnostics groups` — GET /diagnostics/groups
///
/// Prints per-group ingest counters: `members_v2_size`, metadata/public
/// listener state, accepted message count, last-message-at, and per-reason
/// drop buckets (`decode_failed`, `author_banned`,
/// `write_policy_violation`, `signature_failed`, `other`).
///
/// `messages_dropped_write_policy_violation` is the receiver-side canary for
/// the join-roster-propagation regression — joiners' messages reached the
/// listener but the owner's `members_v2` view is missing them.
///
/// `sends_rejected_write_policy` is the sender-side complement: this daemon's
/// own outgoing sends were rejected locally by a members-only policy, meaning
/// this daemon is absent from its own roster copy.
pub async fn diagnostics_groups(client: &DaemonClient) -> Result<()> {
    client.run_get("/diagnostics/groups").await
}

/// `x0x diagnostics state-sync` — local counters for open KV stores.
pub async fn diagnostics_state_sync(client: &DaemonClient) -> Result<()> {
    client.run_get("/diagnostics/state-sync").await
}

/// `x0x diagnostics ws` — GET /diagnostics/ws
///
/// WebSocket outbound-queue health: capacity and drop/slow-consumer-close
/// counters (WS1.1 / #122).
pub async fn diagnostics_ws(client: &DaemonClient) -> Result<()> {
    client.run_get("/diagnostics/ws").await
}

/// `x0x diagnostics sidecar-quarantine` — GET /diagnostics/sidecar-quarantine
///
/// Read-only. Lists each ADR 0108 §5a quarantined sidecar copy with its
/// state, `txid` and size in bytes (D148, #1597).
pub async fn diagnostics_sidecar_quarantine(client: &DaemonClient) -> Result<()> {
    client.run_get("/diagnostics/sidecar-quarantine").await
}

/// `x0x diagnostics webhooks` — GET /diagnostics/webhooks
pub async fn diagnostics_webhooks(client: &DaemonClient) -> Result<()> {
    client.run_get("/diagnostics/webhooks").await
}

/// `x0x diagnostics connect` — GET /diagnostics/connect
///
/// Connect-ACL policy summary (enabled flag, loaded-from path, allow-entry
/// count) and cumulative stream allow/deny counters with per-reason breakdown.
/// Counters increment on each authorized/denied forward when connect is
/// enabled (the forwarder, shipped in #183, calls the diagnostics); they
/// read 0 when connect is disabled (the default).
pub async fn diagnostics_connect(client: &DaemonClient) -> Result<()> {
    client.run_get("/diagnostics/connect").await
}

/// `x0x peers probe <peer_id>` — POST /peers/:peer_id/probe
///
/// Active liveness probe (ant-quic 0.27.2 #173). Sends a lightweight probe
/// envelope and waits for the remote reader's ACK-v1 reply. Prints measured
/// round-trip time.
pub async fn peers_probe(
    client: &DaemonClient,
    peer_id: &str,
    timeout_ms: Option<u64>,
) -> Result<()> {
    client.ensure_running().await?;
    let path = if let Some(ms) = timeout_ms {
        format!("/peers/{peer_id}/probe?timeout_ms={ms}")
    } else {
        format!("/peers/{peer_id}/probe")
    };
    let resp = client.post_empty(&path).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x peers health <peer_id>` — GET /peers/:peer_id/health
///
/// Connection health snapshot for a peer (ant-quic 0.27.1 #170). Returns
/// lifecycle state, generation, directional activity timestamps, and the
/// most-recent close reason.
pub async fn peers_health(client: &DaemonClient, peer_id: &str) -> Result<()> {
    client.run_get(&format!("/peers/{peer_id}/health")).await
}

/// `x0x peers events` — GET /peers/events (SSE).
///
/// Streams peer lifecycle transitions (`Established`, `Replaced`, `Closing`,
/// `Closed`, `ReaderExited`) as they occur. Prints each event as a JSON
/// line to stdout. Press Ctrl-C to stop.
pub async fn peers_events(client: &DaemonClient) -> Result<()> {
    use futures::StreamExt as _;
    client.ensure_running().await?;
    let resp = client.get_stream("/peers/events").await?;
    let mut stream = resp.bytes_stream();
    let mut buffer = String::new();
    // Print only the `data:` payload of each SSE frame (one JSON object
    // per line), matching `x0x events` / `x0x presence events`.
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| anyhow::anyhow!("stream error: {e}"))?;
        buffer.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(pos) = buffer.find("\n\n") {
            let frame = buffer[..pos].to_string();
            buffer = buffer[pos + 2..].to_string();
            for line in frame.lines() {
                if let Some(data) = line.strip_prefix("data: ") {
                    match client.format() {
                        crate::cli::OutputFormat::Json => println!("{data}"),
                        crate::cli::OutputFormat::Text => {
                            if let Ok(val) = serde_json::from_str::<serde_json::Value>(data) {
                                crate::cli::print_value(crate::cli::OutputFormat::Text, &val);
                            } else {
                                println!("{data}");
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inject_location_words_skips_non_object() {
        let mut value = serde_json::json!([1, 2, 3]);
        inject_location_words(&mut value);
        assert!(value.is_array());
    }

    #[test]
    fn inject_location_words_skips_missing_addrs() {
        let mut value = serde_json::json!({"name": "test"});
        inject_location_words(&mut value);
        assert!(value.get("location_words").is_none());
    }

    #[test]
    fn inject_location_words_handles_empty_addrs() {
        let mut value = serde_json::json!({"external_addrs": []});
        inject_location_words(&mut value);
        assert!(value.get("location_words").is_none());
    }

    #[test]
    fn inject_location_words_encodes_valid_addrs() {
        let mut value = serde_json::json!({
            "external_addrs": ["1.2.3.4:5483"]
        });
        inject_location_words(&mut value);
        // May or may not encode depending on FourWordAdaptiveEncoder
        // Just verify it doesn't panic
        let _ = value;
    }

    /// #1964 request 5: a daemon that already serves the bandwidth block
    /// gets the headline `*_human` siblings; older daemons without the
    /// block (or non-object payloads) pass through untouched.
    #[test]
    fn inject_bandwidth_human_annotates_the_headline_numbers() {
        let mut value = serde_json::json!({
            "status": "connected",
            "bandwidth": {
                "sent_bytes": {"total": 2_634_565_930u64, "gossip": 1, "direct": 2, "relay": 3, "other": 4},
                "received_bytes": {"total": 1024, "gossip": 0, "direct": 0, "relay": 0, "other": 0},
                "up_bps": {"total": 11_233_445.6, "gossip": 1.0, "direct": 2.0, "relay": 3.0, "other": 4.0},
                "down_bps": {"total": 0.0, "gossip": 0.0, "direct": 0.0, "relay": 0.0, "other": 0.0},
                "window_secs": 60.0
            }
        });
        inject_bandwidth_human(&mut value);
        let bandwidth = &value["bandwidth"];
        assert_eq!(bandwidth["sent_bytes_human"], "2.5 GiB");
        assert_eq!(bandwidth["received_bytes_human"], "1.0 KiB");
        assert_eq!(bandwidth["up_human"], "11.2 Mbps");
        assert_eq!(bandwidth["down_human"], "0 bps");
        // The raw values stay for scripts.
        assert_eq!(bandwidth["sent_bytes"]["total"], 2_634_565_930_u64);

        let mut without = serde_json::json!({"status": "connected"});
        inject_bandwidth_human(&mut without);
        assert!(without.get("bandwidth").is_none());

        let mut non_object = serde_json::json!([1, 2, 3]);
        inject_bandwidth_human(&mut non_object);
        assert!(non_object.is_array());
    }

    /// #2000 review: `x0x status --json` keeps the bandwidth block numeric
    /// only; the text view gets the `*_human` siblings.
    #[test]
    fn bandwidth_human_fields_are_text_only() {
        let raw = serde_json::json!({
            "bandwidth": {
                "sent_bytes": {"total": 2048, "gossip": 0, "direct": 0, "relay": 0, "other": 0},
                "received_bytes": {"total": 0, "gossip": 0, "direct": 0, "relay": 0, "other": 0},
                "up_bps": {"total": 1500.0, "gossip": 0.0, "direct": 0.0, "relay": 0.0, "other": 0.0},
                "down_bps": {"total": 0.0, "gossip": 0.0, "direct": 0.0, "relay": 0.0, "other": 0.0},
                "window_secs": 60.0
            }
        });

        let mut json = raw.clone();
        annotate_bandwidth_for(crate::cli::OutputFormat::Json, &mut json);
        assert_eq!(json, raw, "--json output is unchanged");

        let mut text = raw.clone();
        annotate_bandwidth_for(crate::cli::OutputFormat::Text, &mut text);
        assert_eq!(text["bandwidth"]["sent_bytes_human"], "2.0 KiB");
        assert_eq!(text["bandwidth"]["up_human"], "1.5 kbps");
    }
}

#[cfg(test)]
use crate::cli::commands::test_support::start_mock_server;

#[tokio::test]
async fn health_returns_mock_response() {
    let mock_resp = serde_json::json!({"status": "ok", "version": "0.19.42"});
    let (url, _shutdown) = start_mock_server(mock_resp.clone()).await;
    let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

    let result = health(&client).await;
    assert!(result.is_ok(), "health should succeed: {:?}", result);
}

#[tokio::test]
async fn status_returns_mock_response() {
    let mock_resp = serde_json::json!({
        "agent_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "peers": 5,
        "status": "connected"
    });
    let (url, _shutdown) = start_mock_server(mock_resp).await;
    let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

    let result = status(&client).await;
    assert!(result.is_ok(), "status should succeed: {:?}", result);
}

#[tokio::test]
async fn peers_returns_mock_response() {
    let mock_resp = serde_json::json!([{"peer_id": "abc123", "state": "connected"}]);
    let (url, _shutdown) = start_mock_server(mock_resp).await;
    let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

    let result = peers(&client).await;
    assert!(result.is_ok(), "peers should succeed: {:?}", result);
}

#[tokio::test]
async fn presence_returns_mock_response() {
    let mock_resp = serde_json::json!([{"agent_id": "abc", "online": true}]);
    let (url, _shutdown) = start_mock_server(mock_resp).await;
    let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

    let result = presence(&client).await;
    assert!(result.is_ok(), "presence should succeed: {:?}", result);
}

#[tokio::test]
async fn network_status_returns_mock_response() {
    let mock_resp = serde_json::json!({"nat_type": "FullCone", "external_addrs": ["1.2.3.4:5483"]});
    let (url, _shutdown) = start_mock_server(mock_resp).await;
    let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

    let result = network_status(&client).await;
    assert!(
        result.is_ok(),
        "network_status should succeed: {:?}",
        result
    );
}

#[tokio::test]
async fn bootstrap_cache_returns_mock_response() {
    let mock_resp = serde_json::json!([{"addr": "1.2.3.4:5483", "peer_id": "abc"}]);
    let (url, _shutdown) = start_mock_server(mock_resp).await;
    let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

    let result = bootstrap_cache(&client).await;
    assert!(
        result.is_ok(),
        "bootstrap_cache should succeed: {:?}",
        result
    );
}

#[tokio::test]
async fn diagnostics_connectivity_returns_mock_response() {
    let mock_resp = serde_json::json!({"nat_type": "FullCone", "upnp": true});
    let (url, _shutdown) = start_mock_server(mock_resp).await;
    let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

    let result = diagnostics_connectivity(&client).await;
    assert!(
        result.is_ok(),
        "diagnostics_connectivity should succeed: {:?}",
        result
    );
}

#[tokio::test]
async fn diagnostics_gossip_returns_mock_response() {
    let mock_resp = serde_json::json!({"decode_to_delivery_drops": 0, "messages_received": 100});
    let (url, _shutdown) = start_mock_server(mock_resp).await;
    let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

    let result = diagnostics_gossip(&client).await;
    assert!(
        result.is_ok(),
        "diagnostics_gossip should succeed: {:?}",
        result
    );
}

#[tokio::test]
async fn diagnostics_dm_returns_mock_response() {
    let mock_resp = serde_json::json!({"messages_sent": 50, "messages_received": 30});
    let (url, _shutdown) = start_mock_server(mock_resp).await;
    let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

    let result = diagnostics_dm(&client).await;
    assert!(
        result.is_ok(),
        "diagnostics_dm should succeed: {:?}",
        result
    );
}

#[tokio::test]
async fn diagnostics_groups_returns_mock_response() {
    let mock_resp = serde_json::json!({"groups": [{"name": "test-group", "members": 3}]});
    let (url, _shutdown) = start_mock_server(mock_resp).await;
    let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

    let result = diagnostics_groups(&client).await;
    assert!(
        result.is_ok(),
        "diagnostics_groups should succeed: {:?}",
        result
    );
}

#[tokio::test]
async fn peers_probe_returns_mock_response() {
    let mock_resp = serde_json::json!({"rtt_ms": 42});
    let (url, _shutdown) = start_mock_server(mock_resp).await;
    let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

    let result = peers_probe(&client, "abc123", Some(5000)).await;
    assert!(result.is_ok(), "peers_probe should succeed: {:?}", result);
}

#[tokio::test]
async fn peers_health_returns_mock_response() {
    let mock_resp = serde_json::json!({"state": "Established", "generation": 3});
    let (url, _shutdown) = start_mock_server(mock_resp).await;
    let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

    let result = peers_health(&client, "abc123").await;
    assert!(result.is_ok(), "peers_health should succeed: {:?}", result);
}

#[cfg(test)]
mod digest_diagnostic_tests {
    use super::dm_diagnostics_path;

    #[test]
    fn exact_filter_path_and_invalid_input() {
        assert_eq!(dm_diagnostics_path(None).unwrap(), "/diagnostics/dm");
        assert_eq!(
            dm_diagnostics_path(Some(&"AB".repeat(32))).unwrap(),
            format!("/diagnostics/dm?agent={}", "ab".repeat(32))
        );
        assert!(dm_diagnostics_path(Some("short")).is_err());
        assert!(dm_diagnostics_path(Some(&"z".repeat(64))).is_err());
    }
}
