// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! MASQUE CONNECT-UDP Bind Protocol Implementation
//!
//! This module implements the MASQUE relay mechanism per
//! draft-ietf-masque-connect-udp-listen-10 for enabling
//! fully connectable P2P nodes.
//!
//! # Overview
//!
//! MASQUE (Multiplexed Application Substrate over QUIC Encryption) provides
//! a standardized mechanism for proxying UDP traffic over QUIC connections.
//! The CONNECT-UDP Bind extension allows nodes behind NATs to receive
//! inbound connections through a relay server.
//!
//! # Protocol Components
//!
//! ## Capsules
//!
//! HTTP Capsules are used for control plane operations:
//!
//! - **COMPRESSION_ASSIGN** (0x11): Register a Context ID for header compression
//! - **COMPRESSION_ACK** (0x12): Acknowledge context registration
//! - **COMPRESSION_CLOSE** (0x13): Close or reject a context
//!
//! ## Context IDs
//!
//! Context IDs enable header compression:
//!
//! - Clients allocate even Context IDs (starting at 2)
//! - Servers allocate odd Context IDs (starting at 1)
//! - Context ID 0 is reserved
//! - Only one uncompressed context is allowed per direction
//!
//! ## Datagrams
//!
//! Two datagram formats are supported:
//!
//! 1. **Uncompressed**: Includes full target address in each datagram
//! 2. **Compressed**: Target address is implicit from context registration
//!
//! # Example
//!
//! ```rust
//! use ant_quic::masque::{ContextManager, CompressionAssign, CompressedDatagram};
//! use ant_quic::VarInt;
//! use bytes::Bytes;
//! use std::net::{SocketAddr, IpAddr, Ipv4Addr};
//!
//! // Create a context manager for a client
//! let mut mgr = ContextManager::new(true);
//!
//! // Allocate a context ID for a specific target
//! let context_id = mgr.allocate_local().unwrap();
//! let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 8080);
//!
//! // Register the compressed context
//! mgr.register_compressed(context_id, target).unwrap();
//!
//! // Create a COMPRESSION_ASSIGN capsule to send to the relay
//! let assign = CompressionAssign::compressed_v4(
//!     context_id,
//!     Ipv4Addr::new(192, 168, 1, 100),
//!     8080
//! );
//!
//! // After receiving COMPRESSION_ACK, the context is active
//! mgr.handle_ack(context_id).unwrap();
//!
//! // Now we can send compressed datagrams
//! let datagram = CompressedDatagram::new(context_id, Bytes::from("Hello!"));
//! let encoded = datagram.encode();
//! ```
//!
//! # Security Considerations
//!
//! - All relay operations use ML-KEM-768 and ML-DSA-65 for authentication
//! - Rate limiting prevents abuse of relay resources
//! - Context IDs are validated to prevent spoofing
//! - Anti-replay protection is enforced on control messages
//!
//! # References
//!
//! - [draft-ietf-masque-connect-udp-listen-10](https://datatracker.ietf.org/doc/draft-ietf-masque-connect-udp-listen/)
//! - [RFC 9298 - CONNECT-UDP](https://datatracker.ietf.org/doc/rfc9298/)
//! - [RFC 9297 - HTTP Datagrams](https://datatracker.ietf.org/doc/rfc9297/)

pub mod capsule;
pub mod connect;
pub mod context;
pub mod datagram;
pub mod integration;
pub mod migration;
pub(crate) mod refusal_cache;
pub mod relay_client;
pub mod relay_server;
pub mod relay_session;
pub mod relay_socket;

// Re-export primary types for convenience
pub use capsule::{
    CAPSULE_COMPRESSION_ACK, CAPSULE_COMPRESSION_ASSIGN, CAPSULE_COMPRESSION_CLOSE,
    CAPSULE_ECN_COMPRESSION_ASSIGN, Capsule, CompressionAck, CompressionAssign, CompressionClose,
    STREAM_CAPSULE_MARKER,
};
pub use connect::{
    BIND_ANY_HOST, BIND_ANY_PORT, CONNECT_UDP_BIND_PROTOCOL, CONNECT_UDP_PROTOCOL, ConnectError,
    ConnectUdpRequest, ConnectUdpResponse, REQUEST_FLAG_DATAGRAM_MUX_V1,
    REQUEST_FLAG_HYBRID_DATAGRAM_LANE, RESPONSE_FLAG_DATAGRAM_MUX_V1,
    RESPONSE_FLAG_HYBRID_DATAGRAM_LANE,
};
pub use context::{ContextError, ContextInfo, ContextManager, ContextState};
pub use datagram::{CompressedDatagram, Datagram, UncompressedDatagram};
pub use integration::{
    RelayHealthStatus, RelayManager, RelayManagerConfig, RelayManagerStats, RelayOperationResult,
};
pub use migration::{MigrationConfig, MigrationCoordinator, MigrationState, MigrationStats};
pub use relay_client::{
    MasqueRelayClient, RelayClientConfig, RelayClientStats, RelayConnectionState,
};
pub use relay_server::{
    DatagramResult, MasqueRelayConfig, MasqueRelayServer, MasqueRelayStats, OutboundDatagram,
    RelayServiceQuota, SessionInfo,
};
pub use relay_session::{
    GlobalRelayRateLimiter, RelaySession, RelaySessionConfig, RelaySessionState, RelaySessionStats,
};
pub use relay_socket::{
    APP_DATAGRAM_CONTEXT_ID, DEFAULT_MAX_COMPRESSED_TARGETS, DEFAULT_RELAY_RECV_QUEUE_CAPACITY,
    DEFAULT_RELAY_SEND_QUEUE_CAPACITY, DatagramLaneClaim, DatagramLaneError, ECN_CONTEXT_STRIDE,
    MAX_INNER_RELAY_UDP_PAYLOAD_SIZE, MAX_MUX_ROUTES_PER_CONNECTION,
    MIN_RELAY_DATAGRAM_PAYLOAD_BUDGET, MasqueRelaySocket, MasqueRelaySocketStats,
    QUIC_INITIAL_MIN_SIZE, RELAY_DATAGRAM_BUDGET_MARGIN, RelayForwardMode, RelayLane,
    SIDE_BLOCK_STRIDE, compute_datagram_payload_budget,
    compute_datagram_payload_budget_with_overhead, compute_inner_virtual_path_mtu,
    decode_ecn_offset, ecn_context_id, is_quic_initial_packet, mux_app_rx_dropped,
    mux_registered_route_count, mux_unknown_ctx_dropped, select_relay_lane,
    select_relay_lane_with_overhead, uncompressed_datagram_header_overhead,
    uncompressed_datagram_header_overhead_for_ctx,
};
