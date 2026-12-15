// Copyright 2026 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! Reaction to OS network changes and sleep-wake (ADR-025 Pillar 3C).

use std::collections::HashSet;
use std::net::SocketAddr;

use tracing::{debug, info};

use super::{P2pEndpoint, P2pEvent};
use crate::network_monitor::{NetworkChangeEvent, network_change_channel, spawn_network_monitor};
use crate::port_mapping::is_globally_routable_advertise_address;
use crate::shared::normalize_socket_addr;
use crate::transport::TransportAddr;

impl P2pEndpoint {
    /// Global host addresses on our bound ports.
    fn global_host_addrs(&self) -> HashSet<SocketAddr> {
        let ips = crate::host_addrs::interface_ips();
        let mut out = HashSet::new();
        for bound in self.inner.physical_local_addrs() {
            let bound = normalize_socket_addr(bound);
            for ip in &ips {
                if bound.ip().is_unspecified() && ip.is_ipv4() != bound.is_ipv4() && bound.is_ipv4()
                {
                    continue;
                }
                if !bound.ip().is_unspecified() && *ip != bound.ip() {
                    continue;
                }
                let addr = SocketAddr::new(*ip, bound.port());
                if is_globally_routable_advertise_address(addr) {
                    out.insert(addr);
                }
            }
        }
        out
    }

    /// Watch for interface changes and sleep-wake on a non-loopback
    /// endpoint. Ends on endpoint shutdown.
    pub(super) fn spawn_network_monitor_task(&self) {
        if self.is_loopback_only() {
            return;
        }
        let (tx, mut rx) = network_change_channel();
        spawn_network_monitor(self.shutdown.clone(), tx);
        let endpoint = self.clone();
        tokio::spawn(async move {
            let mut known = endpoint.global_host_addrs();
            loop {
                tokio::select! {
                    _ = endpoint.shutdown.cancelled() => return,
                    changed = rx.changed() => if changed.is_err() {
                        return;
                    },
                }
                let Some((_, event)) = *rx.borrow_and_update() else {
                    continue;
                };
                info!(?event, "network change detected; refreshing reachability");
                // The re-probe can take as long as a dial-back; shutdown
                // must not wait for it.
                tokio::select! {
                    _ = endpoint.shutdown.cancelled() => return,
                    () = endpoint.handle_network_change(event, &mut known) => {}
                }
            }
        });
    }

    async fn handle_network_change(
        &self,
        event: NetworkChangeEvent,
        known: &mut HashSet<SocketAddr>,
    ) {
        self.nat64_cache.invalidate();
        self.port_mapping_wake.notify_one();
        // Reachability proven on the old network says nothing about the new
        // one; the re-probe below restores it where it still holds.
        self.clear_inbound_direct_verified();

        let current = self.global_host_addrs();
        for addr in current.difference(known) {
            if let Err(error) = self.event_tx.send(P2pEvent::ExternalAddressDiscovered {
                addr: TransportAddr::Udp(*addr),
            }) {
                debug!(%error, "no subscriber for ExternalAddressDiscovered");
            }
        }
        *known = current;

        if self.shutdown.is_cancelled() {
            return;
        }
        let report = self.probe_direct_reachability().await;
        debug!(?event, ?report, "dial-back re-probe after network change");
    }
}
