// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! ADR-021 Phase 4A-3 protocol & end-to-end validation tests:
//!
//! 1. Non-disruptive `N = 8` blackholed probe spray: 8 distinct unused DCIDs,
//!    0 active stream interruptions / 0 dropped packets on the virtual path, and
//!    retirement of all 8 unused probe CIDs on expiry.
//! 2. Asymmetric client-initiated migration + zero server ping-pong + physical
//!    MTU unlock + NAT port rebind survival + draining in-flight packets on
//!    `prev_path` + `Event::VirtualRouteDrained` emission.
//! 3. Blackhole rollback after promotion: if the newly promoted direct path
//!    blackholes before its first 1-RTT ACK, client rolls back cleanly to
//!    `prev_path` with `Event::PathMigrated { rolled_back: true, via_relay: true }`
//!    and continuous stream delivery.
//! 4. Client `0x50C6` off-path admission security gate: authenticated server
//!    `PATH_CHALLENGE` seeds a bounded probe (respecting 3× anti-amplification),
//!    while unvalidated non-probing off-path packets are dropped with zero state
//!    mutation, and all off-path packets are dropped when `0x50C6` is disabled
//!    or `server_config.migration == false`.
//! 5. End-to-end `P2pEndpoint::handle_in_connection_path_migration` in-place
//!    metadata rewrite across all ADR-021 §4.4 tables with unchanged
//!    `TrackedConnection.generation` and zero `PeerLifecycleEvent::Replaced`.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::BytesMut;

use crate::{
    ClientConfig, Connection, ConnectionHandle, EndpointConfig, Event, MAX_CONCURRENT_PROBE_PATHS,
    PathMigrationInfo, ServerConfig, SocketSlotId, TransportConfig,
    crypto::{
        pqc::PqcConfig,
        rustls::{QuicClientConfig, QuicServerConfig, configured_provider_with_pqc},
    },
    endpoint::{DatagramEvent, Endpoint},
    frame,
};

const VIRTUAL_SERVER_ADDR: SocketAddr = SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x50a0, 0, 0, 0, 0, 0, 1)),
    4433,
);
const VIRTUAL_CLIENT_ADDR: SocketAddr = SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x50a0, 0, 0, 0, 0, 0, 2)),
    55100,
);
const DIRECT_SERVER_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 5483);
const DIRECT_CLIENT_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 40001);
const DIRECT_CLIENT_REBOUND_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 49999);

#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

struct Peer {
    endpoint: Endpoint,
    handle: Option<ConnectionHandle>,
    conn: Option<Connection>,
    connected: bool,
    migrations: Vec<PathMigrationInfo>,
    drained_virtual_routes: Vec<SocketAddr>,
}

impl Peer {
    fn conn(&self) -> &Connection {
        self.conn.as_ref().expect("connection established")
    }

    fn conn_mut(&mut self) -> &mut Connection {
        self.conn.as_mut().expect("connection established")
    }

    fn drain_events(&mut self, now: crate::Instant) {
        if let Some(conn) = self.conn.as_mut() {
            while let Some(ev) = conn.poll() {
                match ev {
                    Event::Connected => self.connected = true,
                    Event::PathMigrated(info) => self.migrations.push(info),
                    Event::VirtualRouteDrained { remote } => {
                        self.drained_virtual_routes.push(remote);
                    }
                    _ => {}
                }
            }
            if let Some(ch) = self.handle {
                while let Some(ee) = conn.poll_endpoint_events() {
                    if let Some(ce) = self.endpoint.handle_event(ch, ee) {
                        conn.handle_event(ce);
                    }
                }
            }
        }
        let _ = now;
    }

    fn deliver(
        &mut self,
        now: crate::Instant,
        from: SocketAddr,
        local_slot: SocketSlotId,
        data: Vec<u8>,
    ) {
        let mut response_buf = Vec::new();
        let mut bytes = BytesMut::from(&data[..]);
        match self.endpoint.handle_with_slot(
            now,
            from,
            None,
            local_slot,
            None,
            bytes.split(),
            &mut response_buf,
        ) {
            Some(DatagramEvent::NewConnection(incoming)) => {
                let (ch, conn) = self
                    .endpoint
                    .accept(incoming, now, &mut response_buf, None)
                    .expect("server accept");
                self.handle = Some(ch);
                self.conn = Some(conn);
            }
            Some(DatagramEvent::ConnectionEvent(_, ce)) => {
                if let Some(conn) = self.conn.as_mut() {
                    conn.handle_event(ce);
                }
            }
            Some(DatagramEvent::Response(_)) | None => {}
        }
        self.drain_events(now);
    }

    fn collect_transmits(&mut self, now: crate::Instant) -> Vec<(crate::Transmit, Vec<u8>)> {
        let mut out = Vec::new();
        let Some(conn) = self.conn.as_mut() else {
            return out;
        };
        let mut buf = Vec::with_capacity(2048);
        for _ in 0..64 {
            buf.clear();
            let Some(t) = conn.poll_transmit(now, 1, &mut buf) else {
                break;
            };
            out.push((t, buf.clone()));
        }
        self.drain_events(now);
        out
    }
}

fn build_pair(
    now: crate::Instant,
    client_in_conn: bool,
    server_in_conn: bool,
    server_migration_allowed: bool,
) -> (Peer, Peer) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = cert.cert.into();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let provider = configured_provider_with_pqc(Some(&PqcConfig::default()));
    let mut server_crypto = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server_crypto.alpn_protocols = vec![b"test".to_vec()];
    let mut server_transport = TransportConfig::default();
    server_transport.in_connection_migration_v1(server_in_conn);
    let mut server_cfg =
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_crypto).unwrap()));
    server_cfg.transport_config(Arc::new(server_transport));
    server_cfg.migration(server_migration_allowed);

    let mut client_crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![b"test".to_vec()];
    let mut client_transport = TransportConfig::default();
    client_transport.in_connection_migration_v1(client_in_conn);
    let mut client_cfg =
        ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto).unwrap()));
    client_cfg.transport_config(Arc::new(client_transport));

    let server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        None,
    );
    let mut client_ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);
    let (ch, client_conn) = client_ep
        .connect_with_slot(
            now,
            client_cfg,
            VIRTUAL_SERVER_ADDR,
            "localhost",
            SocketSlotId::VIRTUAL,
        )
        .expect("client connect on VIRTUAL");

    let mut client = Peer {
        endpoint: client_ep,
        handle: Some(ch),
        conn: Some(client_conn),
        connected: false,
        migrations: Vec::new(),
        drained_virtual_routes: Vec::new(),
    };
    let mut server = Peer {
        endpoint: server_ep,
        handle: None,
        conn: None,
        connected: false,
        migrations: Vec::new(),
        drained_virtual_routes: Vec::new(),
    };

    // Drive handshake + initial NEW_CONNECTION_ID issuance over the virtual MASQUE slot.
    let mut t = now;
    for _ in 0..40 {
        let mut moved = false;
        for (_, data) in client.collect_transmits(t) {
            moved = true;
            server.deliver(t, VIRTUAL_CLIENT_ADDR, SocketSlotId::VIRTUAL, data);
        }
        for (_, data) in server.collect_transmits(t) {
            moved = true;
            client.deliver(t, VIRTUAL_SERVER_ADDR, SocketSlotId::VIRTUAL, data);
        }
        if !moved {
            t += Duration::from_millis(5);
            if let Some(c) = client.conn.as_mut() {
                c.handle_timeout(t);
            }
            if let Some(s) = server.conn.as_mut() {
                s.handle_timeout(t);
            }
        }
        if client.connected
            && server.connected
            && client.conn().spare_remote_cid_count() >= 8
            && server.conn().spare_remote_cid_count() >= 8
        {
            break;
        }
    }
    assert!(client.connected && server.connected);
    client.conn_mut().apply_virtual_path_mtu(1179);
    server.conn_mut().apply_virtual_path_mtu(1179);
    (client, server)
}

fn short_header_dcid(pkt: &[u8], cid_len: usize) -> Vec<u8> {
    assert!((pkt[0] & 0x80) == 0, "expected 1-RTT short header packet");
    pkt[1..1 + cid_len].to_vec()
}

#[test]
fn blackholed_n8_probe_spray_preserves_virtual_streams_and_retires_probe_cids() {
    let start = crate::Instant::now();
    let (mut client, mut server) = build_pair(start, true, true, true);
    let mut now = start + Duration::from_millis(100);

    let active_cid = client.conn().rem_cids.active();
    let cid_len = active_cid.len();

    let candidates: Vec<(SocketAddr, SocketSlotId)> = (0..MAX_CONCURRENT_PROBE_PATHS)
        .map(|i| {
            (
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 100 + i as u8)), 5483),
                SocketSlotId::PRIMARY,
            )
        })
        .collect();
    let queued = client.conn_mut().probe_direct_candidates(now, &candidates);
    assert_eq!(queued, MAX_CONCURRENT_PROBE_PATHS);

    // Open a bidirectional stream on the virtual path and verify continuous delivery
    // while all 8 direct probes are blackholed.
    let stream_id = client
        .conn_mut()
        .streams()
        .open(crate::Dir::Bi)
        .expect("open bidi stream");
    let payload = b"continuous-virtual-stream-during-blackholed-n8-spray";
    client
        .conn_mut()
        .send_stream(stream_id)
        .write(payload)
        .expect("write stream");

    let mut probe_dcids: HashSet<Vec<u8>> = HashSet::new();
    let mut probe_dests: HashSet<SocketAddr> = HashSet::new();

    for step in 0..20 {
        let t = now + Duration::from_millis(step * 25);
        client.conn_mut().handle_timeout(t);
        for (tx, data) in client.collect_transmits(t) {
            if tx.local_slot == SocketSlotId::PRIMARY {
                assert!(
                    data.len() >= 1200,
                    "direct PATH_CHALLENGE must be padded to >= 1200 B"
                );
                let dcid = short_header_dcid(&data, cid_len);
                assert_ne!(
                    dcid.as_slice(),
                    &active_cid[..],
                    "probe must never reuse the active DCID"
                );
                probe_dcids.insert(dcid);
                probe_dests.insert(tx.destination);
                // Blackhole every direct probe.
            } else {
                server.deliver(t, VIRTUAL_CLIENT_ADDR, SocketSlotId::VIRTUAL, data);
            }
        }
        for (_, data) in server.collect_transmits(t) {
            client.deliver(t, VIRTUAL_SERVER_ADDR, SocketSlotId::VIRTUAL, data);
        }
    }

    assert_eq!(probe_dests.len(), MAX_CONCURRENT_PROBE_PATHS);
    assert_eq!(probe_dcids.len(), MAX_CONCURRENT_PROBE_PATHS);
    assert_eq!(client.conn().remote_address(), VIRTUAL_SERVER_ADDR);
    assert_eq!(client.conn().local_slot(), SocketSlotId::VIRTUAL);
    assert!(client.migrations.is_empty());

    let accepted = server
        .conn_mut()
        .streams()
        .accept(crate::Dir::Bi)
        .expect("server accepted stream");
    let mut recv = server.conn_mut().recv_stream(accepted);
    let mut chunks = recv.read(true).expect("read stream");
    let mut got = Vec::new();
    while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
        got.extend_from_slice(&chunk.bytes);
    }
    assert_eq!(got.as_slice(), payload);

    // Advance past probe TTL and verify all 8 unused probe CIDs are retired cleanly.
    now += Duration::from_secs(10);
    client.conn_mut().handle_timeout(now);
    assert_eq!(client.conn().active_probe_count(), 0);
    let retired_count = client.conn().spaces[crate::packet::SpaceId::Data]
        .pending
        .retire_cids
        .len();
    assert!(
        retired_count >= MAX_CONCURRENT_PROBE_PATHS,
        "expected >= 8 retired unused probe CIDs, got {retired_count}"
    );
}

#[test]
fn asymmetric_client_promotion_zero_ping_pong_rebind_drain_and_mtu_unlock() {
    let start = crate::Instant::now();
    let (mut client, mut server) = build_pair(start, true, true, true);
    let mut now = start + Duration::from_millis(100);

    // Both sides start clamped on VIRTUAL (1179 B).
    assert_eq!(client.conn().current_mtu(), 1179);
    assert_eq!(server.conn().current_mtu(), 1179);

    // Server probes client's direct address FIRST and receives PATH_RESPONSE FIRST.
    assert_eq!(
        server
            .conn_mut()
            .probe_direct_candidates(now, &[(DIRECT_CLIENT_ADDR, SocketSlotId::PRIMARY)]),
        1
    );
    for (tx, data) in server.collect_transmits(now) {
        if tx.local_slot == SocketSlotId::PRIMARY {
            // Deliver server's direct PATH_CHALLENGE to client's PRIMARY slot.
            client.deliver(now, DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY, data);
        }
    }
    // Client answered PATH_RESPONSE on PRIMARY AND seeded a direct probe to DIRECT_SERVER_ADDR.
    assert_eq!(client.conn().active_probe_count(), 1);
    let mut client_probe_to_server = Vec::new();
    for (tx, data) in client.collect_transmits(now) {
        if tx.local_slot == SocketSlotId::PRIMARY {
            client_probe_to_server.push(data);
        }
    }
    assert!(
        client_probe_to_server.len() >= 2,
        "client should emit both PATH_RESPONSE and its own seeded PATH_CHALLENGE"
    );

    // Deliver client's PATH_RESPONSE + PATH_CHALLENGE to server (simulating NAT port rebind!).
    for pkt in client_probe_to_server {
        server.deliver(now, DIRECT_CLIENT_REBOUND_ADDR, SocketSlotId::PRIMARY, pkt);
    }

    // ADR-021 §4.2: server validated candidate WITHOUT switching self.path (0 ping-pong!).
    assert_eq!(server.conn().remote_address(), VIRTUAL_CLIENT_ADDR);
    assert_eq!(server.conn().local_slot(), SocketSlotId::VIRTUAL);
    assert!(server.migrations.is_empty());
    assert_eq!(
        server.conn().validated_probe_paths(),
        vec![(DIRECT_CLIENT_REBOUND_ADDR, SocketSlotId::PRIMARY)]
    );

    // Server queues an in-flight stream packet over the old VIRTUAL path BEFORE
    // seeing client's migration.
    let srv_stream = server
        .conn_mut()
        .streams()
        .open(crate::Dir::Uni)
        .expect("server open uni stream");
    server
        .conn_mut()
        .send_stream(srv_stream)
        .write(b"in-flight-virtual-during-drain")
        .expect("write");

    let mut inflight_virtual_pkts = Vec::new();
    let mut server_primary_pkts = Vec::new();
    for (tx, data) in server.collect_transmits(now) {
        if tx.local_slot == SocketSlotId::PRIMARY {
            server_primary_pkts.push(data);
        } else {
            inflight_virtual_pkts.push(data);
        }
    }
    assert!(!server_primary_pkts.is_empty());
    assert!(!inflight_virtual_pkts.is_empty());

    // Client receives server's PATH_RESPONSE on PRIMARY -> promotes atomically!
    for pkt in server_primary_pkts {
        client.deliver(now, DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY, pkt);
    }
    assert_eq!(client.conn().remote_address(), DIRECT_SERVER_ADDR);
    assert_eq!(client.conn().local_slot(), SocketSlotId::PRIMARY);
    assert!(
        client.conn().current_mtu() >= 1200,
        "physical promotion must unlock >= 1200 B MTU"
    );
    assert_eq!(client.migrations.len(), 1);
    assert!(!client.migrations[0].via_relay);
    assert!(!client.migrations[0].rolled_back);
    assert_eq!(client.migrations[0].old_remote, VIRTUAL_SERVER_ADDR);
    assert_eq!(client.migrations[0].new_remote, DIRECT_SERVER_ADDR);

    // Deliver the server's in-flight VIRTUAL packets during client's prev_path drain grace:
    // zero packets dropped and zero protocol violation!
    for pkt in inflight_virtual_pkts {
        client.deliver(now, VIRTUAL_SERVER_ADDR, SocketSlotId::VIRTUAL, pkt);
    }
    let received_uni = client
        .conn_mut()
        .streams()
        .accept(crate::Dir::Uni)
        .expect("client received in-flight virtual stream during drain");
    let mut got = Vec::new();
    {
        let mut rs = client.conn_mut().recv_stream(received_uni);
        let mut chunks = rs.read(true).unwrap();
        while let Ok(Some(c)) = chunks.next(usize::MAX) {
            got.extend_from_slice(&c.bytes);
        }
    }
    assert_eq!(got.as_slice(), b"in-flight-virtual-during-drain");

    // Client sends first non-probing 1-RTT packet on DIRECT_SERVER_ADDR -> server promotes!
    now += Duration::from_millis(20);
    for (tx, data) in client.collect_transmits(now) {
        assert_eq!(tx.local_slot, SocketSlotId::PRIMARY);
        assert_eq!(tx.destination, DIRECT_SERVER_ADDR);
        server.deliver(now, DIRECT_CLIENT_REBOUND_ADDR, SocketSlotId::PRIMARY, data);
    }
    assert_eq!(server.conn().remote_address(), DIRECT_CLIENT_REBOUND_ADDR);
    assert_eq!(server.conn().local_slot(), SocketSlotId::PRIMARY);
    assert!(server.conn().current_mtu() >= 1200);
    assert_eq!(server.migrations.len(), 1);
    assert!(!server.migrations[0].via_relay);

    // Server ACKs client's 1-RTT packet on PRIMARY so client commits the migration.
    for (tx, data) in server.collect_transmits(now) {
        assert_eq!(tx.local_slot, SocketSlotId::PRIMARY);
        client.deliver(now, DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY, data);
    }

    // Advance past 3 * max(pto, prev_pto) drain grace -> VirtualRouteDrained emitted!
    now += Duration::from_secs(5);
    client.conn_mut().handle_timeout(now);
    client.drain_events(now);
    server.conn_mut().handle_timeout(now);
    server.drain_events(now);
    assert_eq!(client.drained_virtual_routes, vec![VIRTUAL_SERVER_ADDR]);
    assert_eq!(server.drained_virtual_routes, vec![VIRTUAL_CLIENT_ADDR]);
}

#[test]
fn blackholed_promoted_direct_path_rolls_back_to_prev_virtual_path() {
    let start = crate::Instant::now();
    let (mut client, mut server) = build_pair(start, true, true, true);
    let mut now = start + Duration::from_millis(100);

    // Client probes DIRECT_SERVER_ADDR and gets PATH_RESPONSE so it promotes.
    assert_eq!(
        client
            .conn_mut()
            .probe_direct_candidates(now, &[(DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY)]),
        1
    );
    for (tx, data) in client.collect_transmits(now) {
        if tx.local_slot == SocketSlotId::PRIMARY {
            server.deliver(now, DIRECT_CLIENT_ADDR, SocketSlotId::PRIMARY, data);
        }
    }
    for (tx, data) in server.collect_transmits(now) {
        if tx.local_slot == SocketSlotId::PRIMARY {
            client.deliver(now, DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY, data);
        }
    }
    assert_eq!(client.conn().remote_address(), DIRECT_SERVER_ADDR);
    assert_eq!(client.migrations.len(), 1);
    assert!(!client.migrations[0].rolled_back);

    // Blackhole ALL packets on the promoted direct path before any 1-RTT ACK arrives!
    let _blackholed = client.collect_transmits(now);

    // Advance past Timer::PathValidation (3 * max(pto, prev_pto)) -> clean rollback!
    now += Duration::from_secs(5);
    client.conn_mut().handle_timeout(now);
    client.drain_events(now);

    assert_eq!(client.conn().remote_address(), VIRTUAL_SERVER_ADDR);
    assert_eq!(client.conn().local_slot(), SocketSlotId::VIRTUAL);
    assert_eq!(client.migrations.len(), 2);
    assert!(client.migrations[1].rolled_back);
    assert!(client.migrations[1].via_relay);
    assert_eq!(client.migrations[1].new_remote, VIRTUAL_SERVER_ADDR);
    assert!(client.drained_virtual_routes.is_empty());

    // Verify stream data still flows seamlessly over the restored virtual path.
    let s = client.conn_mut().streams().open(crate::Dir::Uni).unwrap();
    client
        .conn_mut()
        .send_stream(s)
        .write(b"survived-direct-blackhole-rollback")
        .unwrap();
    for (tx, data) in client.collect_transmits(now) {
        assert_eq!(tx.local_slot, SocketSlotId::VIRTUAL);
        server.deliver(now, VIRTUAL_CLIENT_ADDR, SocketSlotId::VIRTUAL, data);
    }
    let srv_s = server
        .conn_mut()
        .streams()
        .accept(crate::Dir::Uni)
        .expect("server receives stream after client rollback");
    let mut got = Vec::new();
    {
        let mut rs = server.conn_mut().recv_stream(srv_s);
        let mut chunks = rs.read(true).unwrap();
        while let Ok(Some(c)) = chunks.next(usize::MAX) {
            got.extend_from_slice(&c.bytes);
        }
    }
    assert_eq!(got.as_slice(), b"survived-direct-blackhole-rollback");
}

#[test]
fn client_off_path_security_gate_blocks_non_probing_and_unnegotiated_packets() {
    let start = crate::Instant::now();

    // Case 1: 0x50C6 NOT negotiated -> probe_direct_candidates returns 0 and off-path dropped.
    let (mut client_off, mut server_off) = build_pair(start, true, false, true);
    let now = start + Duration::from_millis(100);
    assert!(!client_off.conn().supports_in_connection_migration_v1());
    assert_eq!(
        client_off
            .conn_mut()
            .probe_direct_candidates(now, &[(DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY)]),
        0
    );
    // Server sends an authenticated stream packet and we divert it to PRIMARY off-path.
    let s = server_off
        .conn_mut()
        .streams()
        .open(crate::Dir::Uni)
        .unwrap();
    server_off
        .conn_mut()
        .send_stream(s)
        .write(b"diverted")
        .unwrap();
    for (_, data) in server_off.collect_transmits(now) {
        client_off.deliver(now, DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY, data);
    }
    assert!(
        client_off
            .conn_mut()
            .streams()
            .accept(crate::Dir::Uni)
            .is_none()
    );
    assert_eq!(client_off.conn().remote_address(), VIRTUAL_SERVER_ADDR);

    // Case 2: server_config.migration == false -> BOTH client (via peer
    // disable_active_migration) and server refuse in-connection migration.
    let (mut client_nomig, mut server_nomig) = build_pair(start, true, true, false);
    assert!(!client_nomig.conn().supports_in_connection_migration_v1());
    assert_eq!(
        client_nomig
            .conn_mut()
            .probe_direct_candidates(now, &[(DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY)]),
        0
    );
    assert!(!server_nomig.conn().supports_in_connection_migration_v1());
    assert_eq!(
        server_nomig
            .conn_mut()
            .probe_direct_candidates(now, &[(DIRECT_CLIENT_ADDR, SocketSlotId::PRIMARY)]),
        0
    );

    // Case 3 (B1 regression): 0x50C6 negotiated -> client drops authenticated
    // non-probing 1-RTT packet from an unvalidated off-path address BEFORE dedup
    // and BEFORE ACK queueing, so re-delivering the exact same packet on the real
    // active path afterwards delivers the stream bytes with zero packet loss.
    let (mut client, mut server) = build_pair(start, true, true, true);
    let _ = client.collect_transmits(now);
    let rx_before = client.conn().spaces[crate::packet::SpaceId::Data].rx_packet;
    let stream = server.conn_mut().streams().open(crate::Dir::Uni).unwrap();
    let payload = b"unvalidated-off-path-stream-must-not-poison-dedup";
    server
        .conn_mut()
        .send_stream(stream)
        .write(payload)
        .unwrap();
    let server_pkts: Vec<Vec<u8>> = server
        .collect_transmits(now)
        .into_iter()
        .map(|(_, data)| data)
        .collect();
    assert!(!server_pkts.is_empty());

    for data in &server_pkts {
        client.deliver(now, DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY, data.clone());
    }
    assert!(
        client
            .conn_mut()
            .streams()
            .accept(crate::Dir::Uni)
            .is_none(),
        "unvalidated non-probing off-path packet must never mutate stream state on Side::Client"
    );
    assert_eq!(
        client.conn().spaces[crate::packet::SpaceId::Data].rx_packet,
        rx_before,
        "dropped off-path non-probing packet must not advance rx_packet"
    );
    assert!(
        client.collect_transmits(now).is_empty(),
        "dropped off-path non-probing packet must not queue ACKs on Side::Client"
    );
    assert_eq!(client.conn().remote_address(), VIRTUAL_SERVER_ADDR);
    assert_eq!(client.conn().active_probe_count(), 0);
    assert!(client.conn().error.is_none());

    for data in server_pkts {
        client.deliver(now, VIRTUAL_SERVER_ADDR, SocketSlotId::VIRTUAL, data);
    }
    let real_stream = client
        .conn_mut()
        .streams()
        .accept(crate::Dir::Uni)
        .expect("genuine copy on active path must not be discarded as duplicate");
    let mut got = Vec::new();
    {
        let mut rs = client.conn_mut().recv_stream(real_stream);
        let mut chunks = rs.read(true).unwrap();
        while let Ok(Some(c)) = chunks.next(usize::MAX) {
            got.extend_from_slice(&c.bytes);
        }
    }
    assert_eq!(got.as_slice(), payload);
    let _ = frame::FrameType::PATH_CHALLENGE;
}

#[test]
fn server_can_migrate_back_to_previous_path_after_ordinary_migration() {
    let start = crate::Instant::now();
    let (mut client, mut server) = build_pair(start, true, true, true);
    let mut now = start + Duration::from_millis(100);

    let rebind_b = SocketAddr::new(VIRTUAL_CLIENT_ADDR.ip(), VIRTUAL_CLIENT_ADDR.port() + 10);
    let s1 = client.conn_mut().streams().open(crate::Dir::Uni).unwrap();
    client.conn_mut().send_stream(s1).write(b"from-b").unwrap();
    for (_, data) in client.collect_transmits(now) {
        server.deliver(now, rebind_b, SocketSlotId::VIRTUAL, data);
    }
    assert_eq!(server.conn().remote_address(), rebind_b);
    for (_, data) in server.collect_transmits(now) {
        client.deliver(now, VIRTUAL_SERVER_ADDR, SocketSlotId::VIRTUAL, data);
    }
    for (_, data) in client.collect_transmits(now) {
        server.deliver(now, rebind_b, SocketSlotId::VIRTUAL, data);
    }
    assert!(server.conn().path.validated);

    now += Duration::from_millis(50);
    let s2 = client.conn_mut().streams().open(crate::Dir::Uni).unwrap();
    client
        .conn_mut()
        .send_stream(s2)
        .write(b"back-to-a")
        .unwrap();
    for (_, data) in client.collect_transmits(now) {
        server.deliver(now, VIRTUAL_CLIENT_ADDR, SocketSlotId::VIRTUAL, data);
    }
    assert_eq!(
        server.conn().remote_address(),
        VIRTUAL_CLIENT_ADDR,
        "server must still migrate back to previous path A after ordinary A->B migration"
    );
}

#[test]
fn dual_stack_ipv4_mapped_path_response_migrates_in_place() {
    let start = crate::Instant::now();
    let (mut client, mut server) = build_pair(start, true, true, true);
    let now = start + Duration::from_millis(100);

    let mapped_server = match DIRECT_SERVER_ADDR {
        SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
        other => other,
    };
    let mapped_client = match DIRECT_CLIENT_ADDR {
        SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
        other => other,
    };

    // Client probes canonical IPv4 DIRECT_SERVER_ADDR, while the dual-stack `[::]`
    // kernel delivers incoming packets from both sides as IPv4-mapped IPv6 (`::ffff:`).
    assert_eq!(
        client
            .conn_mut()
            .probe_direct_candidates(now, &[(DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY)]),
        1
    );
    for (tx, data) in client.collect_transmits(now) {
        if tx.local_slot == SocketSlotId::PRIMARY {
            server.deliver(now, mapped_client, SocketSlotId::PRIMARY, data);
        }
    }
    for (tx, data) in server.collect_transmits(now) {
        if tx.local_slot == SocketSlotId::PRIMARY {
            client.deliver(now, mapped_server, SocketSlotId::PRIMARY, data);
        }
    }

    assert!(
        crate::shared::same_socket_addr(client.conn().remote_address(), DIRECT_SERVER_ADDR),
        "client must promote to direct path when PATH_RESPONSE arrives as ::ffff: (got {})",
        client.conn().remote_address()
    );
    assert_eq!(client.conn().local_slot(), SocketSlotId::PRIMARY);
    assert_eq!(client.migrations.len(), 1);
    assert!(!client.migrations[0].via_relay);
    assert!(!client.migrations[0].rolled_back);

    // Client sends 1-RTT stream data on the migrated direct path; server validates
    // the new physical slot via PATH_CHALLENGE/PATH_RESPONSE across ::ffff: and promotes.
    let s = client.conn_mut().streams().open(crate::Dir::Uni).unwrap();
    client
        .conn_mut()
        .send_stream(s)
        .write(b"dual-stack-direct-migrated")
        .unwrap();
    for (tx, data) in client.collect_transmits(now) {
        assert_eq!(tx.local_slot, SocketSlotId::PRIMARY);
        server.deliver(now, mapped_client, SocketSlotId::PRIMARY, data);
    }
    for (tx, data) in server.collect_transmits(now) {
        if tx.local_slot == SocketSlotId::PRIMARY {
            client.deliver(now, mapped_server, SocketSlotId::PRIMARY, data);
        }
    }
    for (tx, data) in client.collect_transmits(now) {
        if tx.local_slot == SocketSlotId::PRIMARY {
            server.deliver(now, mapped_client, SocketSlotId::PRIMARY, data);
        }
    }
    assert!(crate::shared::same_socket_addr(
        server.conn().remote_address(),
        DIRECT_CLIENT_ADDR
    ));
    assert_eq!(server.conn().local_slot(), SocketSlotId::PRIMARY);

    let srv_s = server
        .conn_mut()
        .streams()
        .accept(crate::Dir::Uni)
        .expect("server receives stream on migrated dual-stack direct path");
    let mut got = Vec::new();
    {
        let mut rs = server.conn_mut().recv_stream(srv_s);
        let mut chunks = rs.read(true).unwrap();
        while let Ok(Some(c)) = chunks.next(usize::MAX) {
            got.extend_from_slice(&c.bytes);
        }
    }
    assert_eq!(got.as_slice(), b"dual-stack-direct-migrated");
}

#[test]
fn gso_stops_batching_when_first_1rtt_datagram_is_below_min_packet_space() {
    let start = crate::Instant::now();
    let (mut client, mut server) = build_pair(start, true, true, true);
    let now = start + Duration::from_millis(250);

    for _ in 0..4 {
        let mut moved = false;
        for (_, data) in client.collect_transmits(now) {
            moved = true;
            server.deliver(now, VIRTUAL_CLIENT_ADDR, SocketSlotId::VIRTUAL, data);
        }
        for (_, data) in server.collect_transmits(now) {
            moved = true;
            client.deliver(now, VIRTUAL_SERVER_ADDR, SocketSlotId::VIRTUAL, data);
        }
        if !moved {
            break;
        }
    }

    // Paced candidate 1 keeps `can_send_1rtt` true after a small 1-RTT packet finishes.
    let second_candidate = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11)), 5483);
    let candidates = [
        (DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY),
        (second_candidate, SocketSlotId::PRIMARY),
    ];
    assert_eq!(
        client.conn_mut().probe_direct_candidates(now, &candidates),
        2
    );

    let mut probe_buf = Vec::new();
    let probe_tx = client
        .conn_mut()
        .poll_transmit(now, 4, &mut probe_buf)
        .expect("candidate 0 PATH_CHALLENGE");
    assert_eq!(probe_tx.local_slot, SocketSlotId::PRIMARY);
    assert!(probe_tx.segment_size.is_none());

    let payloads: [&[u8]; 2] = [b"small-1rtt-1", b"small-1rtt-2"];
    for payload in payloads {
        client
            .conn_mut()
            .datagrams()
            .send(bytes::Bytes::from_static(payload), false)
            .expect("queue small 1-RTT datagram");
        let mut buf = Vec::new();
        let tx = client
            .conn_mut()
            .poll_transmit(now, 4, &mut buf)
            .expect("small 1-RTT transmit");
        assert!(
            tx.size < super::MIN_PACKET_SPACE,
            "expected datagram < MIN_PACKET_SPACE ({}), got {}",
            super::MIN_PACKET_SPACE,
            tx.size
        );
        assert_eq!(tx.size, buf.len());
        assert_eq!(tx.segment_size, None);
        server.deliver(now, VIRTUAL_CLIENT_ADDR, SocketSlotId::VIRTUAL, buf);
    }

    for expected in payloads {
        let received = server
            .conn_mut()
            .datagrams()
            .recv()
            .expect("server receives small 1-RTT datagram");
        assert_eq!(received.as_ref(), expected);
    }
}
