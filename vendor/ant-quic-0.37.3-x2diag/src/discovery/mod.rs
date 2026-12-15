// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! Network Interface Discovery
//!
//! This module provides platform-specific network interface discovery implementations
//! for Windows, Linux, and macOS. It is used to discover local network interfaces
//! and their addresses for NAT traversal.

use std::net::SocketAddr;

// Re-export public discovery API
pub use crate::candidate_discovery::{
    DiscoveryError, DiscoveryEvent, NetworkInterface, ValidatedCandidate,
};

/// Common trait for platform-specific network discovery implementations
pub trait NetworkDiscovery {
    /// Discover network interfaces on the system
    fn discover_interfaces(&self) -> Result<Vec<NetworkInterface>, DiscoveryError>;

    /// Get the default route for outgoing connections
    fn get_default_route(&self) -> Result<Option<SocketAddr>, DiscoveryError>;
}

// Platform-specific implementations
#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "macos")]
pub mod macos;

// Mock implementation for testing
#[cfg(test)]
pub mod mock;

// X0X-0038: AddressLookup trait + parallel resolver registry.
// `lookup` provides the trait, the LookupRegistry, and three default impls
// (BootstrapCacheLookup, MdnsLookup, HardcodedLookup). `filter` provides an
// AddrFilter trait + a small library of stateless filters (drop loopback,
// dedup, prefer-ipv6, composite). Both are additive — existing
// `Endpoint::connect` callers are unchanged.
pub mod filter;
pub mod lookup;

pub use filter::{
    AddrFilter, CompositeFilter, DedupFilter, DropLoopbackFilter, DropSyntheticVirtualFilter,
    DropUnspecifiedFilter, PassThroughFilter, PreferIpv6Filter,
};
pub use lookup::{
    AddressLookup, BootstrapCacheLookup, HardcodedLookup, LookupError, LookupRegistry, MdnsLookup,
    ParallelLookupStream,
};
