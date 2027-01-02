//! HTTP/WebSocket server for the x0x daemon.

use crate as x0x;

mod acl_admin;
pub use acl_admin::AclReloadTrigger;
mod api_watchdog;
pub(crate) use api_watchdog::ApiWatchdogConfig;
pub(crate) mod attribution_probe;
mod auth;
pub(crate) use auth::SESSION_TOKEN_TTL;
pub use auth::{gui_idle_timeout, DEFAULT_GUI_IDLE_TIMEOUT_MINUTES, MAX_GUI_IDLE_TIMEOUT_MINUTES};
pub mod config;
mod connect_requests;
mod crdt_subscriptions;
mod daemon_runtime;
pub use daemon_runtime::{
    run_cli_runtime, run_daemon_runtime, CLI_MAIN_THREAD_NAME, DAEMON_MAIN_THREAD_NAME,
    DAEMON_THREAD_STACK_BYTES,
};
mod data_read;
mod data_watch;
mod delegations;
mod delivery_gate;
mod disclosure;
mod group_access;
#[cfg(test)]
mod gui_show_pair;
mod gui_show_remote;
pub(crate) mod harness_supervisor;
/// M1 structured `/health` verdict (#1380). `pub` because the `x0xd`
/// binary installs [`health_verdict::ErrorCountLayer`] in its tracing
/// registry — the ERROR-event count is the verdict's log input.
pub mod health_verdict;
mod instance_lock;
pub(crate) use instance_lock::InstanceLock;
#[cfg(test)]
pub(crate) use instance_lock::{InstanceLockError, LockTarget};
mod kv_change_events;
mod legacy_store_migration;
pub(crate) mod local_api;
mod pairing;
pub(crate) mod publisher_policy;
mod report;
pub(crate) mod reseat_scope;
mod rider_auth;
mod rider_inbox;
mod routes;
mod sender_standing;
#[cfg(test)]
pub(crate) fn is_server_internal_plumbing_payload_for_test(payload: &[u8]) -> bool {
    routes::named_groups::is_server_internal_plumbing_payload(payload)
}
mod a2a_events;
mod sse;
mod standing_cache;
mod state;
mod sticky_capabilities;
mod stored_adverts;
mod system_events;
mod update_check;
#[cfg(any(unix, windows))]
pub(crate) mod upgrade_flush;
mod upgrade_health_commit;
#[cfg(windows)]
pub(crate) mod windows_pipe;
pub use update_check::run_update_check_and_report;
mod push_bridges;
mod w3h;
#[cfg(all(test, tokio_unstable))]
pub(crate) use w3h::counted_spawn_blocking;
mod webhook;
use webhook::webhooks_diagnostics;
pub use webhook::{NotifyConfig, WebhookBodyMode, WebhookConfig};
mod ws;

#[cfg(test)]
mod contract_sweep;
#[cfg(test)]
mod direct_pull_queue_tests;
#[cfg(test)]
mod issue1102;
#[cfg(test)]
mod issue1229_delivery;
#[cfg(test)]
mod issue1288_ws_shutdown;
#[cfg(test)]
mod restart_dm_tests;
#[cfg(test)]
mod shutdown_regression;
#[cfg(test)]
mod webhook_tests;

pub use config::{diagnose_section_placement, warn_section_misplacements, SectionMisplacement};
use routes::named_groups::CAUSAL_APPROVAL_RETENTION_MS;
use routes::public_group_bootstrap_outbox::{
    admit_public_group_bootstrap, handle_public_group_bootstrap_typed_payload,
    load_public_group_bootstrap_outbox, public_group_bootstrap_outbox_step,
    run_public_group_bootstrap_reconnect_nudges, PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX,
};
use routes::sidecar_quarantine_diagnostics;
use routes::{
    ack_diagnostics, acl_connect_add, acl_connect_list, acl_connect_remove, acl_exec_add,
    acl_exec_list, acl_exec_remove, acl_reload, add_contact, add_machine, add_mls_member,
    add_named_group_member, add_task, agent_info, agent_reachability, agent_sign,
    agent_user_id_handler, agent_verify, agents_by_user_handler, allow_contact_dm,
    announce_identity, apply_direct_kv_store_delta,
    apply_named_group_metadata_event_inner_serialized, apply_upgrade, approve_join_request,
    ban_group_member, bootstrap_cache_stats, broadcast_current_manifest, cancel_join_request,
    causal_relay_step, check_upgrade, clear_group_quarantine, connect_agent,
    connect_diagnostics_handler, connect_machine, connectivity_diagnostics,
    contact_requests_accept, contact_requests_dismiss, contact_requests_list,
    contact_requests_outbound, contact_requests_send, create_discovery_subscription,
    create_group_invite, create_group_kv_store, create_join_request, create_kv_store,
    create_mls_group, create_mls_welcome, create_named_group, create_task_list,
    daemon_shutdown_hook, delete_contact, delete_discovery_subscription, delete_kv_store,
    delete_kv_value, delete_machine, delete_task_list, delete_user_trust, direct_cancel,
    direct_connections, direct_message_send_config, direct_receipt, direct_requests_accept,
    direct_requests_drop, direct_requests_list, direct_send, direct_typing,
    disclosure_policies_list, disclosure_policy_delete, disclosure_policy_upsert,
    disclosure_prompt_decide, disclosure_prompts_list, discover_groups, discover_groups_nearby,
    discovered_agent, discovered_agents, discovered_machine, discovered_machines,
    dispatch_welcome_blob_message, dm_diagnostics, enroll_device, evaluate_trust, exec_cancel,
    exec_diagnostics, exec_result, exec_run, exec_sessions, file_accept_handler,
    file_reject_handler, file_request_accept_handler, file_request_decline_handler,
    file_requests_handler, file_send_handler, file_transfer_delete_handler,
    file_transfer_status_handler, file_transfers_handler, find_agent, forward_add, forward_list,
    forward_remove, get_a2a_agent_card, get_agent_card, get_constitution, get_constitution_json,
    get_group_card, get_group_join_status, get_group_public_messages, get_group_state,
    get_group_state_commits, get_kv_value, get_mls_group, get_named_group, get_named_group_members,
    get_onboard, get_profile, get_sync_devices, gossip_diagnostics, group_membership_lock,
    groups_diagnostics, handle_control_blob_message, handle_file_message, health,
    history_diagnostics, history_list, history_message, history_policy, history_purge,
    history_retain, history_scopes, history_search, history_stats, identity_revocations,
    identity_revoke, import_agent_card, import_group_card, ingest_public_message, introduction,
    join_group_via_invite, join_kv_store, leave_group, list_contacts, list_discovery_subscriptions,
    list_join_requests, list_kv_keys, list_kv_stores, list_machines, list_mls_groups,
    list_named_groups, list_revocations, list_task_lists, list_tasks, list_user_trust,
    listener_restart_context, load_causal_approval_queue, load_named_groups_merged,
    load_predecessor_relay_outbox, load_requester_offer_outbox, load_treekem_member_key_packages,
    machine_for_agent_handler, machines_by_user_handler,
    migrate_unsplit_home_suite_store_if_needed, mls_decrypt, mls_encrypt,
    named_group_metadata_event_group_id, network_status, now_millis_u64, open_join_named_group,
    owner_agents, owner_agents_issue, owner_agents_revoke, owner_device_lose,
    owner_group_recovery_mandate, owner_machines, owner_riders_clear_vetoes, owner_riders_issue,
    owner_riders_list, owner_riders_revoke, peer_health_handler, peers, pin_machine, presence,
    presence_find, presence_foaf, presence_online, presence_status, probe_peer_handler,
    prune_contacts, publish, publish_group_card_to_discovery, put_kv_value, put_user_trust,
    quick_trust, rebind_member_certificate, recover_home_suite_sidecar_journals,
    recover_treekem_named_journals, reject_join_request, reject_unverified_direct_public_message,
    relay_diagnostics, remove_mls_member, remove_named_group_member,
    replay_pending_causal_approvals, requester_offer_step, restore_treekem_groups, revoke_contact,
    revoke_contact_dm, rider_directory, rider_dm_send, rider_events_sse, rider_groups, rider_inbox,
    rider_inbox_ack, rider_node, rider_refresh, rider_status_update, rider_veto,
    run_direct_metadata_listener, run_fallback_github_poll, run_gossip_update_listener,
    run_join_result_listener, run_startup_update_check, save_named_groups_checked,
    save_named_groups_checked_unlocked, save_predecessor_relay_outbox_unlocked, seal_group_state,
    secure_group_decrypt, secure_group_encrypt, secure_group_reseal, secure_group_send,
    secure_open_envelope_adversarial, send_group_public_message, set_group_display_name,
    shutdown_handler, spawn_directory_resubscribe, spawn_global_discovery_listener,
    spawn_global_public_message_listener, spawn_listed_to_contacts_listener,
    spawn_secure_group_chat_listener, state_sync_diagnostics, status, store_named_group_info,
    streams_diagnostics, subscribe, transport_diagnostics, unban_group_member, unenroll_device,
    unpin_machine, unsubscribe, update_contact, update_group_policy, update_member_role,
    update_named_group, update_profile, update_task, upgrade_diagnostics, withdraw_group_state,
    AtomicWriteOutcome, ControlBlobMessage, ControlBlobState, KvStoreDirectDelta,
    NamedGroupMetadataEvent, PendingListenerAdmission, PredecessorRelayObligation,
    PublicGroupBootstrap, SelfPublishedReleaseManifests, StartupUpdateCheckRuntime,
    CAUSAL_RELAY_OUTBOX_PER_DAEMON_BYTE_CAP, CAUSAL_RELAY_OUTBOX_PER_DAEMON_CAP,
    CAUSAL_RELAY_OUTBOX_PER_GROUP_BYTE_CAP, CAUSAL_RELAY_OUTBOX_PER_GROUP_CAP,
    CAUSAL_RELAY_TARGETS_PER_DAEMON_CAP, DIRECTORY_DIGEST_INTERVAL_SECS,
    DIRECTORY_RESUBSCRIBE_JITTER_MS, GROUP_PREDECESSOR_RELAY_DM_PREFIX,
    GROUP_PUBLIC_MESSAGE_DM_PREFIX, HOME_SUITE_GROUPS_FILE, KV_STORE_DELTA_DM_PREFIX,
};
use sse::{direct_events_sse, events_sse, peer_events_handler, presence_events, SseEvent};
pub use state::{
    default_api_address, default_bind_address, default_data_dir, default_data_dir_for_instance,
    resolve_daemon_data_dir, validate_instance_name, DaemonConfig, DaemonGroupsConfig,
    DaemonReportConfig, InstanceName, ServeOptions, ServerHandle, DEFAULT_QUIC_PORT,
};
use state::{effective_self_update_enabled, AppState, FileRequestQueue, FileTransferTable};
pub(crate) use state::{resolve_daemon_data_dir_in, PROD_PLANE_ID};

/// Tear down what startup built after a startup error, and return the error.
///
/// #2083: a thin wrapper, so each of its many `.await` sites in
/// [`serve_with_options`] holds a small future. The teardown future itself is
/// built in [`boxed_future`]'s frame and lives on the heap.
async fn finish_startup_error(
    exec_service: &x0x::exec::ExecService,
    agent: &x0x::Agent,
    shutdown_notify: &watch::Sender<bool>,
    forward_service: Option<&x0x::forward::ForwardService>,
    socks: Option<&x0x::socks::SocksService>,
    background_tasks: &mut Vec<(&'static str, tokio::task::JoinHandle<()>)>,
    primary: anyhow::Error,
) -> anyhow::Error {
    boxed_future(|| {
        finish_startup_error_inner(
            exec_service,
            agent,
            shutdown_notify,
            forward_service,
            socks,
            background_tasks,
            primary,
        )
    })
    .await
}

async fn finish_startup_error_inner(
    exec_service: &x0x::exec::ExecService,
    agent: &x0x::Agent,
    shutdown_notify: &watch::Sender<bool>,
    forward_service: Option<&x0x::forward::ForwardService>,
    socks: Option<&x0x::socks::SocksService>,
    background_tasks: &mut Vec<(&'static str, tokio::task::JoinHandle<()>)>,
    primary: anyhow::Error,
) -> anyhow::Error {
    // Release the SOCKS listen port before exec, forward, and agent teardown.
    // A later startup error must not leave the accept loop holding the bind.
    if let Some(socks) = socks {
        socks.shutdown_and_wait().await;
    }
    exec_service.shutdown().await;
    if let Some(forward_service) = forward_service {
        forward_service.shutdown_and_release().await;
    }
    agent.begin_shutdown();
    let _ = shutdown_notify.send(true);
    let handles = std::mem::take(background_tasks);
    for (_, handle) in &handles {
        handle.abort();
    }
    for (_, handle) in handles {
        let _ = handle.await;
    }
    match agent.try_shutdown().await {
        Ok(()) => primary,
        Err(shutdown) => primary.context(format!(
            "agent shutdown also failed after startup rejection: {shutdown}"
        )),
    }
}

/// Drain the TCP HTTP server and the local API listener in parallel.
///
/// The combined flag is `true` only when BOTH listeners finished cleanly
/// within their drain budgets without aborting lingering connections.
pub(crate) async fn drain_tcp_and_local_http<F>(
    drain_tcp: F,
    local_api: Option<&mut local_api::LocalApi>,
) -> (anyhow::Result<()>, bool)
where
    F: std::future::Future<Output = (anyhow::Result<()>, bool)>,
{
    let drain_local = async move {
        match local_api {
            Some(api) => api.drain().await,
            None => true,
        }
    };
    let ((server_result, tcp_drained), local_drained) = tokio::join!(drain_tcp, drain_local);
    (server_result, tcp_drained && local_drained)
}

/// Drain the axum accept task with a 2 s bound. The returned result keeps
/// the ordinary-shutdown exit-0 contract (#261/#363): a drain that misses
/// the bound is aborted and joined, not turned into a process error. The
/// companion flag reports whether every HTTP producer finished on its own;
/// an abort does not join request-owned blocking writes (ADR 0094 §4), so
/// only the acknowledged-flush receipt consumes the flag, never the exit.
async fn drain_http_server(
    mut server: tokio::task::JoinHandle<std::io::Result<()>>,
) -> (anyhow::Result<()>, bool) {
    match tokio::time::timeout(Duration::from_secs(2), &mut server).await {
        Ok(Ok(Ok(()))) => (Ok(()), true),
        Ok(Ok(Err(error))) => (
            Err(anyhow::Error::new(error).context("API server error")),
            true,
        ),
        Ok(Err(error)) => (
            Err(anyhow::Error::new(error).context("API server task failed")),
            true,
        ),
        Err(_) => {
            tracing::warn!(
                "API server did not shut down within 2s; aborting lingering connections"
            );
            server.abort();
            let _ = server.await;
            (Ok(()), false)
        }
    }
}

/// True when `Agent::try_shutdown` failed *only* because ant-quic's
/// post-drop UDP rebind probe timed out with every observed socket already
/// released by this process (`weak_gone_but_address_in_use`).
///
/// ant-quic binds its UDP socket with `SO_REUSEADDR`, so startup succeeds
/// even when another local process holds an overlapping address (for example
/// a VM or container port forward on `127.0.0.1:5483` while x0xd binds
/// `[::]:5483`). Its shutdown probe is a bare bind without `SO_REUSEADDR`,
/// so that same external holder makes the probe fail with `EADDRINUSE` for
/// the whole settle timeout, although this process no longer owns the socket.
/// The standalone daemon exits right after shutdown, and the kernel closes
/// any descriptor it still held, so this probe-only conflict must not fail
/// the acknowledged upgrade flush and record a permanent release hold.
///
/// The match is deliberately narrow. Every observation in the timeout must be
/// `released_and_probe_bound` or `weak_gone_but_address_in_use`, with at
/// least one of the latter. A socket whose owner is still live, or one that
/// was never observed because an earlier socket timed out first, keeps the
/// failure. So does any other shutdown error reported alongside it
/// (unfinished peer evidence workers, a history writer that still owns the
/// store, a gossip runtime error, or a failed bootstrap cache save).
fn is_external_udp_socket_probe_conflict(error: &x0x::error::NetworkError) -> bool {
    use std::collections::BTreeSet;
    use std::net::SocketAddr;

    const OTHER_SHUTDOWN_FAILURES: [&str; 4] = [
        "peer evidence workers unfinished",
        "history writer still owns the store",
        "gossip runtime:",
        "bootstrap cache:",
    ];
    let msg = error.to_string();
    if OTHER_SHUTDOWN_FAILURES
        .iter()
        .any(|failure| msg.contains(failure))
    {
        return false;
    }
    if msg.matches("shutdown socket release timeout:").count() != 1
        || msg.matches("last_observations=[").count() != 1
    {
        return false;
    }
    let Some((_, after_timeout)) = msg.split_once("shutdown socket release timeout: [") else {
        return false;
    };
    let Some((addrs_str, after_addrs)) = after_timeout.split_once("]; last_observations=[") else {
        return false;
    };
    let Some(obs_str) = after_addrs.trim_end().strip_suffix(']') else {
        return false;
    };
    let mut expected = BTreeSet::new();
    for raw in addrs_str.split(',') {
        let Ok(addr) = raw.trim().parse::<SocketAddr>() else {
            return false;
        };
        if !expected.insert(addr) {
            return false;
        }
    }
    if expected.is_empty() {
        return false;
    }
    let Some(inner) = obs_str.strip_prefix('(').and_then(|s| s.strip_suffix(')')) else {
        return false;
    };
    let mut observed = BTreeSet::new();
    let mut saw_external_conflict = false;
    for entry in inner.split("), (") {
        let Some((raw_addr, status_quoted)) = entry.split_once(", ") else {
            return false;
        };
        let Ok(addr) = raw_addr.parse::<SocketAddr>() else {
            return false;
        };
        if !observed.insert(addr) {
            return false;
        }
        let Some(status) = status_quoted
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
        else {
            return false;
        };
        match status {
            "weak_gone_but_address_in_use" => saw_external_conflict = true,
            "released_and_probe_bound" => {}
            _ => return false,
        }
    }
    saw_external_conflict && observed == expected
}

fn combine_server_shutdown_results(
    server: anyhow::Result<()>,
    agent_shutdown: x0x::error::NetworkResult<()>,
) -> anyhow::Result<()> {
    let agent_shutdown = match agent_shutdown {
        Err(ref shutdown) if is_external_udp_socket_probe_conflict(shutdown) => {
            tracing::warn!(
                error = %shutdown,
                "agent released all owned UDP sockets, but the post-drop rebind probe \
                 observed an external address-in-use conflict; continuing daemon shutdown"
            );
            Ok(())
        }
        other => other,
    };
    match (server, agent_shutdown) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(shutdown)) => Err(anyhow::Error::new(shutdown)
            .context("agent shutdown did not fully release network resources")),
        (Err(server), Ok(())) => Err(server),
        (Err(server), Err(shutdown)) => Err(server.context(format!(
            "agent shutdown also failed while handling the server error: {shutdown}"
        ))),
    }
}

#[cfg(test)]
mod typed_shutdown_result_tests {
    use super::combine_server_shutdown_results;
    use crate::error::NetworkError;

    fn shutdown_error() -> NetworkError {
        NetworkError::NodeError("socket release failed".to_string())
    }

    #[test]
    fn combines_server_and_agent_shutdown_results_without_losing_either_error() {
        assert!(combine_server_shutdown_results(Ok(()), Ok(())).is_ok());

        let shutdown_only = combine_server_shutdown_results(Ok(()), Err(shutdown_error()))
            .expect_err("shutdown failure must propagate");
        assert!(format!("{shutdown_only:#}").contains("socket release failed"));

        let server_only =
            combine_server_shutdown_results(Err(anyhow::anyhow!("server failed")), Ok(()))
                .expect_err("server failure must propagate");
        assert!(format!("{server_only:#}").contains("server failed"));

        let both = combine_server_shutdown_results(
            Err(anyhow::anyhow!("server failed")),
            Err(shutdown_error()),
        )
        .expect_err("both failures must propagate");
        let chain = format!("{both:#}");
        assert!(chain.contains("server failed"));
        assert!(chain.contains("socket release failed"));
    }

    #[test]
    fn external_udp_socket_probe_conflict_does_not_fail_daemon_shutdown() {
        let probe_conflict = NetworkError::NodeError(
            "network shutdown failed: NAT traversal error: network error: \
             shutdown socket release timeout: [[::]:5483]; \
             last_observations=[([::]:5483, \"weak_gone_but_address_in_use\")]"
                .to_string(),
        );
        assert!(combine_server_shutdown_results(Ok(()), Err(probe_conflict)).is_ok());

        let still_live = NetworkError::NodeError(
            "network shutdown failed: NAT traversal error: network error: \
             shutdown socket release timeout: [[::]:5483]; \
             last_observations=[([::]:5483, \"weak_socket_owner_still_live\")]"
                .to_string(),
        );
        assert!(combine_server_shutdown_results(Ok(()), Err(still_live)).is_err());

        let mixed_with_history = NetworkError::NodeError(
            "history writer still owns the store after the shutdown grace; \
             network: weak_gone_but_address_in_use"
                .to_string(),
        );
        assert!(combine_server_shutdown_results(Ok(()), Err(mixed_with_history)).is_err());

        let second_timeout = NetworkError::NodeError(
            "network shutdown failed: shutdown socket release timeout: [[::]:5483]; \
             last_observations=[([::]:5483, \"weak_gone_but_address_in_use\")]; \
             shutdown socket release timeout: [[::]:5484]; last_observations=[]"
                .to_string(),
        );
        assert!(combine_server_shutdown_results(Ok(()), Err(second_timeout)).is_err());

        let count_mismatch = NetworkError::NodeError(
            "network shutdown failed: shutdown socket release timeout: [[::]:5483, [::]:5484]; \
             last_observations=[([::]:5483, \"weak_gone_but_address_in_use\")]"
                .to_string(),
        );
        assert!(combine_server_shutdown_results(Ok(()), Err(count_mismatch)).is_err());

        let odd_quote = NetworkError::NodeError(
            "network shutdown failed: shutdown socket release timeout: [[::]:5483]; \
             last_observations=[([::]:5483, \"weak_gone_but_address_in_use)]"
                .to_string(),
        );
        assert!(combine_server_shutdown_results(Ok(()), Err(odd_quote)).is_err());

        let trailing_error = NetworkError::NodeError(
            "network shutdown failed: shutdown socket release timeout: [[::]:5483]; \
             last_observations=[([::]:5483, \"weak_gone_but_address_in_use\")]; \
             unexpected failure"
                .to_string(),
        );
        assert!(combine_server_shutdown_results(Ok(()), Err(trailing_error)).is_err());

        for bad in [
            "network shutdown failed: shutdown socket release timeout: [[::]:5483, ]; last_observations=[([::]:5483, \"weak_gone_but_address_in_use\")]",
            "network shutdown failed: shutdown socket release timeout: [[::]:5483]; other failure; last_observations=[([::]:5483, \"weak_gone_but_address_in_use\")]",
            "network shutdown failed: shutdown socket release timeout: [[::]:5483, [::]:5484]; last_observations=[([::]:5483, \"weak_gone_but_address_in_use\"), ([::]:5483, \"released_and_probe_bound\")]",
            "network shutdown failed: shutdown socket release timeout: [[::]:5483]; last_observations=[([::]:5484, \"weak_gone_but_address_in_use\")]",
            "network shutdown failed: shutdown socket release timeout: [[::]:5483]; last_observations=[[::]:5483, \"weak_gone_but_address_in_use\"]",
            "network shutdown failed: shutdown socket release timeout: [[::]:5483]; last_observations=[(, \"weak_gone_but_address_in_use\")]",
            "network shutdown failed: last_observations=[]; shutdown socket release timeout: [[::]:5483]; last_observations=[([::]:5483, \"weak_gone_but_address_in_use\")]",
        ] {
            let err = NetworkError::NodeError(bad.to_string());
            assert!(
                combine_server_shutdown_results(Ok(()), Err(err)).is_err(),
                "must reject malformed error: {bad}"
            );
        }

        // A bootstrap cache save that failed next to the probe conflict is a
        // durability failure and must still fail shutdown.
        let mixed_with_cache = NetworkError::NodeError(
            "agent shutdown incomplete: network node: network shutdown failed: \
             shutdown socket release timeout: [[::]:5483]; \
             last_observations=[([::]:5483, \"weak_gone_but_address_in_use\")]; \
             bootstrap cache: cache save threshold would skip the final snapshot"
                .to_string(),
        );
        assert!(combine_server_shutdown_results(Ok(()), Err(mixed_with_cache)).is_err());

        // Several released sockets: one probed free, one blocked by an
        // external holder. Every socket was observed and none is still owned.
        let multi_released = NetworkError::NodeError(
            "agent shutdown incomplete: network node: network shutdown failed: \
             shutdown socket release timeout: [[::]:5483, [::]:5484]; \
             last_observations=[([::]:5483, \"released_and_probe_bound\"), \
             ([::]:5484, \"weak_gone_but_address_in_use\")]"
                .to_string(),
        );
        assert!(combine_server_shutdown_results(Ok(()), Err(multi_released)).is_ok());

        // The first socket hit the external conflict and timed out before the
        // second was observed; the second may still be owned. Fail closed.
        let unobserved = NetworkError::NodeError(
            "agent shutdown incomplete: network node: network shutdown failed: \
             shutdown socket release timeout: [[::]:5483, [::]:5484]; \
             last_observations=[([::]:5483, \"weak_gone_but_address_in_use\"), \
             ([::]:5484, \"not_yet_observed\")]"
                .to_string(),
        );
        assert!(combine_server_shutdown_results(Ok(()), Err(unobserved)).is_err());

        // A timeout without an observation list is not proof of release.
        let no_observations = NetworkError::NodeError(
            "shutdown socket release timeout: [[::]:5483] weak_gone_but_address_in_use".to_string(),
        );
        assert!(combine_server_shutdown_results(Ok(()), Err(no_observations)).is_err());

        // A server-side failure still fails shutdown even when the agent
        // error is only the external probe conflict.
        let probe_only = NetworkError::NodeError(
            "shutdown socket release timeout: [[::]:5483]; \
             last_observations=[([::]:5483, \"weak_gone_but_address_in_use\")]"
                .to_string(),
        );
        assert!(combine_server_shutdown_results(
            Err(anyhow::anyhow!("history writer still owns the store")),
            Err(probe_only)
        )
        .is_err());
    }
}
use ws::{serve_gui, ws_diagnostics, ws_direct_handler, ws_handler, ws_sessions, WsOutboundStats};

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use tokio::sync::{broadcast, mpsc, watch, Mutex, RwLock};
use tower_http::cors::CorsLayer;
use x0x::identity::AgentId;
use x0x::identity::MachineId;
use x0x::network::NetworkConfig;
use x0x::Agent;

fn parse_optional_json<T: serde::de::DeserializeOwned + Default>(
    headers: &HeaderMap,
    body: &Bytes,
) -> std::result::Result<T, (StatusCode, Json<serde_json::Value>)> {
    if body.is_empty() {
        return Ok(T::default());
    }
    let is_json = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.starts_with("application/json"))
        .unwrap_or(false);
    if !is_json {
        return Err(api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        ));
    }
    serde_json::from_slice(body).map_err(|e| bad_request(format!("invalid JSON: {e}")))
}

const DM_INBOX_START_MAX_ATTEMPTS: u32 = 120;
const DM_INBOX_START_RETRY_DELAY: Duration = Duration::from_millis(250);

/// Run the daemon HTTP/WebSocket server to completion.
///
/// Thin blocking wrapper over [`serve_with_options`]: performs all fallible
/// startup, then awaits run-to-completion. Shutdown is driven by the `/shutdown`
/// HTTP endpoint. This entrypoint does NOT install a Ctrl-C handler — a host
/// process that wants Ctrl-C must use [`serve_with_options`] and select over
/// [`ServerHandle::wait`] alongside its own signal handling (the daemon binary
/// does exactly that).
pub async fn run(config: DaemonConfig, options: ServeOptions) -> anyhow::Result<()> {
    serve_with_options(config, options).await?.wait().await
}

pub const EXIT_CODE_CONFIG_ERROR: u8 = 78;

#[derive(Debug)]
pub struct OwnerMismatchError {
    pub recorded_owner: String,
    pub key_path: PathBuf,
    pub loaded_user_id: String,
}

impl std::fmt::Display for OwnerMismatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "install is owned by user {} but {} resolves to {}; \
             run `x0x user-id adopt` to adopt the key on disk as this install's owner, \
             or run `x0x user-id create --rotate-owner` to generate a NEW key and overwrite user.key \
             (agent certificates are re-issued on the next start)",
            self.recorded_owner,
            self.key_path.display(),
            self.loaded_user_id
        )
    }
}

impl std::error::Error for OwnerMismatchError {}

pub fn is_owner_mismatch_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.is::<OwnerMismatchError>())
}

/// Process exit status for a fatal `x0xd` startup or runtime error.
///
/// Maps [`OwnerMismatchError`] (all platforms) and — on Linux when running
/// under `systemd` supervision — an `instance_lock::InstanceLockError::Held`
/// whose recorded holder PID is a live peer `x0xd` to
/// [`EXIT_CODE_CONFIG_ERROR`] (`78`), so `RestartPreventExitStatus=78` stops
/// the respawn loop without masking unrelated errors.
pub fn daemon_exit_status_for_error(err: &anyhow::Error) -> u8 {
    #[cfg(target_os = "linux")]
    {
        let supervised = crate::upgrade::restart::is_supervised(
            &crate::upgrade::restart::SupervisionSignals::sample(),
        );
        daemon_exit_status_for_error_with(
            err,
            true,
            supervised,
            std::process::id(),
            crate::lifecycle::supervisor::pid_is_live_x0xd,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        daemon_exit_status_for_error_with(err, false, false, std::process::id(), |_| false)
    }
}

pub(crate) fn daemon_exit_status_for_error_with(
    err: &anyhow::Error,
    is_linux: bool,
    supervised: bool,
    self_pid: u32,
    pid_is_live_x0xd: impl Fn(u32) -> bool,
) -> u8 {
    if is_owner_mismatch_error(err) {
        return EXIT_CODE_CONFIG_ERROR;
    }
    if is_linux
        && supervised
        && err.chain().any(|cause| {
            matches!(
                cause.downcast_ref::<instance_lock::InstanceLockError>(),
                Some(instance_lock::InstanceLockError::Held {
                    holder_pid: Some(pid),
                    ..
                }) if *pid != self_pid && pid_is_live_x0xd(*pid)
            )
        })
    {
        return EXIT_CODE_CONFIG_ERROR;
    }
    1
}

fn owner_profile_path(config: &DaemonConfig, identity_dir: &Option<PathBuf>) -> Option<PathBuf> {
    if let Some(ref key_path) = config.user_key_path {
        return Some(x0x::profile::OwnerProfile::path_for_key(key_path));
    }
    if let Some(dir) = identity_dir {
        return Some(dir.join(x0x::profile::OWNER_PROFILE_FILE));
    }
    // Default install (review P0): no explicit user_key_path and no identity
    // dir — the user key lives at ~/.x0x/user.key, so the owner record is
    // its sibling. Returning None here would silently disable enforcement
    // for every default install.
    crate::storage::x0x_home_dir().map(|dir| dir.join(x0x::profile::OWNER_PROFILE_FILE))
}

/// ADR-0036 owner singleton enforcement (daemon side).
///
/// Runs BEFORE `AgentBuilder::build()` (review R2 regression): by the time
/// the builder returns, a replacement user key has already re-issued and
/// SAVED `agent.cert` and the network/exec tasks exist — rejecting after
/// build would leave persisted state and spawned tasks behind a refused
/// key. This pre-build check resolves the user key exactly as the builder
/// will (explicit `user_key_path` > identity-dir `user.key` > default
/// `~/.x0x/user.key`), loads it directly (fail-closed on a corrupt key),
/// and compares against the recorded owner — so NOTHING persists or spawns
/// on a mismatched key. Replacing the owner is the explicit
/// `x0x user-id create --rotate-owner` act (which also causes the agent
/// certificates to be re-issued on the next start, because the existing
/// certs no longer bind to the new owner).
async fn enforce_owner_singleton_prebuild(
    config: &DaemonConfig,
    identity_dir: &Option<PathBuf>,
) -> anyhow::Result<()> {
    let Some(owner_path) = owner_profile_path(config, identity_dir) else {
        return Ok(());
    };
    let key_path = match (&config.user_key_path, identity_dir) {
        (Some(path), _) => Some(path.clone()),
        (None, Some(dir)) => Some(dir.join("user.key")),
        (None, None) => crate::storage::x0x_home_dir().map(|dir| dir.join("user.key")),
    };
    let owner = x0x::profile::OwnerProfile::load_from(&owner_path)
        .await
        .with_context(|| format!("failed to read owner profile at {}", owner_path.display()))?;

    let Some(key_path) = key_path else {
        return match owner {
            Some(owner) => Err(anyhow::anyhow!(
                "install is owned by user {} but no user key path is resolvable; \
                 restore the owner's user.key or run `x0x user-id create --rotate-owner`",
                owner.user_id
            )),
            None => Ok(()),
        };
    };
    match crate::w3h_inline::fs::try_exists(&key_path).await {
        Ok(true) => {}
        Ok(false) => {
            return match owner {
                Some(owner) => Err(anyhow::anyhow!(
                    "install is owned by user {} but the user key is missing at {}; \
                     restore the key or run `x0x user-id create --rotate-owner`",
                    owner.user_id,
                    key_path.display()
                )),
                None => Ok(()),
            };
        }
        Err(e) => {
            if owner.is_some() {
                return Err(anyhow::anyhow!(
                    "cannot determine whether the owner's user key exists at {}: {e}",
                    key_path.display()
                ));
            }
        }
    }
    let key = x0x::storage::load_user_keypair_from(&key_path)
        .await
        .with_context(|| format!("user key at {} is unreadable", key_path.display()))?;
    let loaded_id = hex::encode(key.user_id().as_bytes());
    match owner {
        Some(owner) if owner.user_id == loaded_id => Ok(()),
        Some(owner) => Err(anyhow::Error::new(OwnerMismatchError {
            recorded_owner: owner.user_id,
            key_path,
            loaded_user_id: loaded_id,
        })),
        None => {
            // Migration (review P0): an install from before ADR-0036 has a
            // user key but no owner record — adopt the resident identity as
            // the owner on first start so enforcement applies from now on.
            let adopted = x0x::profile::OwnerProfile {
                user_id: loaded_id,
                human_name: None,
                key_source: None,
            };
            adopted.save_to(&owner_path).await.with_context(|| {
                format!("failed to record adopted owner at {}", owner_path.display())
            })?;
            tracing::info!(
                owner = %adopted.user_id,
                "adopted existing user identity as install owner (ADR-0036 migration)"
            );
            Ok(())
        }
    }
}

/// Start the x0x server in-process and return a [`ServerHandle`].
///
/// Self-update install/restart is DISABLED and the startup update check is
/// skipped — an embedded library must never replace or restart the host
/// application. Supply an `identity_dir` (or `data_dir`) in `config` so no
/// state is written under `~/.x0x`. See [`serve_with_options`] for full
/// control over runtime options.
pub async fn serve(config: DaemonConfig) -> anyhow::Result<ServerHandle> {
    let options = ServeOptions {
        skip_update_check: true,
        self_update_enabled: false,
        ..ServeOptions::default()
    };
    serve_with_options(config, options).await
}

/// Write one startup-order line to stderr when `X0X_CHILD_DIAGNOSTICS` is set.
///
/// The line is `x0xd: {event} mono_ns={elapsed}`. `mono_ns` is nanoseconds
/// since the first call in this process, so two lines compare. The isolated
/// SIGTERM test reads them after a failed child. Normal runs leave the
/// variable unset and write nothing.
pub fn record_startup_diagnostic(event: &str) {
    if std::env::var_os("X0X_CHILD_DIAGNOSTICS").is_none() {
        return;
    }
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let mono_ns = START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_nanos();
    eprintln!("x0xd: {event} mono_ns={mono_ns}");
    let _ = std::io::Write::flush(&mut std::io::stderr());
}

/// #1863: the group check of "seen" that `x0xd` installs on its agent. The
/// rule is [`x0x::revocation_group_relationship`] over the named-group
/// live roster. The check waits for the roster lock (#1867). A locked
/// roster must not read as "not seen": the ingest and the local apply path
/// mark just before an eviction removes the member row. The check takes
/// the lock one time for all the agents of a call. No caller holds a
/// `named_groups` guard when it applies a revocation. The check holds a
/// `Weak`, so the agent does not keep `AppState` alive.
fn revocation_group_seen_check(state: &Arc<AppState>) -> x0x::RevocationGroupSeen {
    let roster_state = Arc::downgrade(state);
    Arc::new(move |mut agents| {
        let roster_state = roster_state.clone();
        Box::pin(async move {
            let Some(state) = roster_state.upgrade() else {
                return std::collections::HashSet::new();
            };
            let local = state.agent.agent_id();
            let groups = state.named_groups.live_read().await;
            agents
                .retain(|agent| x0x::revocation_group_relationship(groups.values(), &local, agent));
            agents.into_iter().collect()
        })
    })
}

/// Install the check that reopens a corrupt revocation carrier (#1116).
///
/// A trusted sender is a machine enrolled to the local owner, or an Active
/// owner or admin in a local group this node belongs to. An explicit
/// revocation of that agent, machine, or binding does not qualify. The
/// callback holds a `Weak` so the revocation set does not keep `AppState`
/// alive. It reads the set the caller already holds. A busy lock fails closed.
async fn install_revocation_snapshot_authority(state: &Arc<AppState>) {
    let weak = Arc::downgrade(state);
    let authority = x0x::revocation::SnapshotAuthority::new(move |sender, revoked| {
        let Some(state) = weak.upgrade() else {
            return false;
        };
        if state
            .agent
            .owner_trust()
            .snapshot_sender_explicitly_revoked(sender, revoked)
        {
            return false;
        }
        if state
            .agent
            .revocation_snapshot_from_enrolled_machine(sender, revoked)
        {
            return true;
        }
        let Ok(groups) = state.named_groups.try_read() else {
            return false;
        };
        let local = hex::encode(state.agent.agent_id().as_bytes());
        let sender_hex = hex::encode(sender.as_bytes());
        x0x::groups::sender_is_active_group_authority(groups.values(), &local, &sender_hex)
    });
    state
        .agent
        .revocation_set()
        .write()
        .await
        .set_snapshot_authority(authority);
}

/// Spawn the future that `build` returns, building it in this function's
/// stack frame and not in the caller's.
///
/// #2083: an unoptimised build gives every temporary of an `async fn` its own
/// slot in the frame of that function's `poll`. A `tokio::spawn(async move
/// { .. })` written inline in [`serve_with_options`] therefore kept a full
/// copy of each spawned task's state in the startup frame. Here the caller
/// keeps only the closure (its captures), and the task state lives in this
/// short frame, which has returned before the next spawn.
#[inline(never)]
#[track_caller]
fn spawn_built<F, Fut>(build: F) -> tokio::task::JoinHandle<Fut::Output>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    tokio::spawn(build())
}

/// Build the future that `build` returns in this function's stack frame and
/// move it to the heap.
///
/// #2083: in an unoptimised build, `.await` on a call keeps copies of the
/// callee's whole future in the frame of the caller's `poll`. Awaiting
/// `boxed_future(|| callee(..))` keeps only the closure and a `Box` there.
#[inline(never)]
fn boxed_future<F, Fut>(build: F) -> std::pin::Pin<Box<Fut>>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future,
{
    Box::pin(build())
}

pub(in crate::server) async fn load_delegation_floors_for_data_dir(
    data_dir: &std::path::Path,
) -> (PathBuf, x0x::groups::DelegationFloorRegister) {
    let path = data_dir.join("delegation-floors.json");
    let floors = x0x::groups::DelegationFloorRegister::load_from(&path).await;
    (path, floors)
}

pub(in crate::server) async fn remint_expiring_card_delegations_step(
    state: &Arc<AppState>,
    shutdown: &watch::Receiver<bool>,
) -> bool {
    if *shutdown.borrow() || state.shutdown_started.is_cancelled() {
        return false;
    }
    let caller_hex = hex::encode(state.agent.agent_id().as_bytes());
    let remint_ids: Vec<String> = {
        let groups = state.named_groups.read().await;
        routes::named_groups::group_ids_eligible_for_card_delegation_remint(&groups, &caller_hex)
    };
    for id in remint_ids {
        if *shutdown.borrow() || state.shutdown_started.is_cancelled() {
            return false;
        }
        let step_state = Arc::clone(state);
        if state
            .run_shielded(async move {
                routes::named_groups::remint_expiring_card_delegations(&step_state, &id).await;
            })
            .await
            .is_none()
        {
            return false;
        }
    }
    true
}

pub(in crate::server) async fn flush_delegation_floors_step(
    state: &Arc<AppState>,
    shutdown: &watch::Receiver<bool>,
) -> bool {
    if *shutdown.borrow() || state.shutdown_started.is_cancelled() {
        return false;
    }
    let step_state = Arc::clone(state);
    state
        .run_shielded(async move {
            routes::named_groups::flush_delegation_floors_if_dirty(&step_state).await;
        })
        .await
        .is_some()
}

/// Time between passes that renew card delegations and save the delegation
/// floors. A slower card publish must not slow these: a delegation renews at
/// half its life, and a crash loses the floors recorded since the last save.
const GROUP_CARD_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(600);

/// Default time between publishes of an unchanged Space card. A card lives
/// 24 h; a state change publishes at once.
const DEFAULT_GROUP_CARD_REPUBLISH_SECS: u64 = 3_600;

/// When the card worker wakes, and whether that pass also publishes cards.
struct GroupCardSchedule {
    publish_interval: Duration,
    next_maintenance: tokio::time::Instant,
    next_publish: tokio::time::Instant,
}

impl GroupCardSchedule {
    fn new(publish_interval: Duration, first: tokio::time::Instant) -> Self {
        Self {
            publish_interval,
            next_maintenance: first,
            next_publish: first,
        }
    }

    fn next_wake(&self) -> tokio::time::Instant {
        self.next_maintenance.min(self.next_publish)
    }

    /// Plan the passes after the one that starts at `now`. Returns whether
    /// this pass publishes. `jitter` (0 to 1) shortens the next publish
    /// interval by up to a tenth, so daemons that started together drift
    /// apart.
    fn begin_pass(&mut self, now: tokio::time::Instant, jitter: f64) -> bool {
        self.next_maintenance = now + GROUP_CARD_MAINTENANCE_INTERVAL;
        let publish = now >= self.next_publish;
        if publish {
            let factor = 1.0 - jitter.clamp(0.0, 1.0) / 10.0;
            self.next_publish = now + self.publish_interval.mul_f64(factor);
        }
        publish
    }
}

pub(in crate::server) async fn expire_withdrawn_group_tombstones_step(
    state: &Arc<AppState>,
    shutdown: &watch::Receiver<bool>,
) -> bool {
    if *shutdown.borrow() || state.shutdown_started.is_cancelled() {
        return false;
    }
    let step_state = Arc::clone(state);
    state
        .run_shielded(async move {
            routes::named_groups::expire_withdrawn_group_tombstones(&step_state).await;
        })
        .await
        .is_some()
}

pub(in crate::server) async fn run_group_card_republish_and_remint_step(
    state: &Arc<AppState>,
    shutdown: &mut watch::Receiver<bool>,
    publish: bool,
) -> bool {
    if !remint_expiring_card_delegations_step(state, shutdown).await {
        return false;
    }
    if !expire_withdrawn_group_tombstones_step(state, shutdown).await {
        return false;
    }
    if *shutdown.borrow() || state.shutdown_started.is_cancelled() {
        return false;
    }
    let current_ids = if publish {
        let groups = state.named_groups.read().await;
        routes::named_groups::group_keys_for_card_republish(
            &groups,
            routes::named_groups::now_millis_u64(),
        )
    } else {
        Vec::new()
    };
    for id in current_ids {
        if *shutdown.borrow() || state.shutdown_started.is_cancelled() {
            return false;
        }
        tokio::select! {
            biased;
            () = state.shutdown_started.cancelled() => return false,
            _ = shutdown.changed() => return false,
            () = publish_group_card_to_discovery(state, &id) => {}
        }
    }
    flush_delegation_floors_step(state, shutdown).await
}

/// One tick of the periodic group-card republish, delegation auto-remint,
/// and floor-register persistence flush worker.
#[cfg(test)]
pub(in crate::server) async fn run_group_card_republish_and_remint_tick(state: &Arc<AppState>) {
    let mut shutdown = state.shutdown_notify.subscribe();
    run_group_card_republish_and_remint_step(state, &mut shutdown, true).await;
}

/// Start the x0x server in-process with explicit runtime options.
///
/// All synchronous, fallible startup (data-dir create, identity load/gen,
/// API-token load, listener bind, state + router build, `api.port` write) runs
/// here and surfaces as `Err` BEFORE any long-lived task is spawned. On success
/// a single supervisor task is spawned and a [`ServerHandle`] is returned with
/// the bound address already readable.
///
/// The returned future is small: the startup future is built on the heap
/// (#2083), so a caller that awaits this on a small stack, such as a
/// test thread, does not hold its state in its own frame.
/// Bind the HTTP API listener, falling back to an OS-assigned loopback port
/// when the implicit default (`127.0.0.1:12700`) is already held by another
/// process or user (#2414).
///
/// Explicit or non-default addresses never silently drift; when held they
/// return a clear error naming the occupied port.
async fn bind_api_listener(
    addr: SocketAddr,
    fallback_default_api_port: bool,
) -> anyhow::Result<tokio::net::TcpListener> {
    match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => Ok(listener),
        Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
            if fallback_default_api_port && addr == default_api_address() {
                let fallback = SocketAddr::new(addr.ip(), 0);
                let listener = tokio::net::TcpListener::bind(fallback)
                    .await
                    .with_context(|| {
                        format!(
                            "default API address {addr} is in use and fallback bind on {fallback} failed"
                        )
                    })?;
                let actual = listener.local_addr()?;
                tracing::warn!(
                    target: "x0x::startup",
                    requested = %addr,
                    bound = %actual,
                    "default API port {} is held by another process or user; bound free port {} instead (written to api.port)",
                    addr.port(),
                    actual.port()
                );
                Ok(listener)
            } else {
                Err(anyhow::Error::new(err).context(format!(
                    "failed to bind API address {addr}: port {} is held by another process or user",
                    addr.port()
                )))
            }
        }
        Err(err) => {
            Err(anyhow::Error::new(err).context(format!("failed to bind API address {addr}")))
        }
    }
}

/// Detect `AddrInUse` across both typed `io::Error` source chains and
/// stringified transport errors (such as `NetworkError::NodeCreation`).
fn is_addr_in_use_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            if io_err.kind() == std::io::ErrorKind::AddrInUse {
                return true;
            }
        }
        let msg = e.to_string().to_ascii_lowercase();
        if msg.contains("address already in use")
            || msg.contains("addrinuse")
            || msg.contains("only one usage of each socket address")
            // The transport stringifies the OS error, whose text follows the
            // process locale; the "(os error N)" suffix does not. Match the
            // EADDRINUSE / WSAEADDRINUSE codes so a non-English locale still
            // falls back (#2414).
            || msg.contains("(os error 98)") // Linux EADDRINUSE
            || msg.contains("(os error 48)") // macOS/BSD EADDRINUSE
            || msg.contains("(os error 10048)")
        // Windows WSAEADDRINUSE
        {
            return true;
        }
        cur = e.source();
    }
    false
}

pub async fn serve_with_options(
    config: DaemonConfig,
    options: ServeOptions,
) -> anyhow::Result<ServerHandle> {
    boxed_future(|| serve_with_options_inner(config, options)).await
}

async fn serve_with_options_inner(
    config: DaemonConfig,
    options: ServeOptions,
) -> anyhow::Result<ServerHandle> {
    let ServeOptions {
        skip_update_check,
        cli_no_port_mapping,
        cli_disable_peer_cache,
        cli_relay,
        instance_name,
        exec_policy,
        connect_policy,
        self_update_enabled,
        daemon_config_path,
        gui_show_write_path,
        fallback_default_api_port,
        fallback_default_bind_port,
        #[cfg(test)]
        flush_exit,
    } = options;
    let self_update_enabled = effective_self_update_enabled(self_update_enabled, skip_update_check);
    crate::fs_private::ensure_private_dir(&config.data_dir)
        .context("failed to create data directory")?;

    // Issue #601: explicit single-instance guard on the data directory.
    // Taken BEFORE the API listener bind, identity load/generation, the
    // post-bind startup update check, or any other subsystem initialises —
    // and independent of `[history] enabled` (the previous implicit guard
    // was SQLite's EXCLUSIVE lock on history.db, which covered only that
    // file and surfaced as a history subsystem error). Held until the
    // spawned supervisor below has finished draining; process exit releases
    // it even on crash (#645 — the guard must outlive the ServerHandle's
    // Drop).
    let instance_lock =
        instance_lock::InstanceLock::acquire(&config.data_dir).map_err(anyhow::Error::new)?;
    let port_file = config.data_dir.join("api.port");
    // Remove any leftover API advertisements immediately after taking the
    // instance lock, before any fallible loader runs.
    match std::fs::remove_file(&port_file) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(anyhow::Error::new(error).context("failed to clear stale api.port"));
        }
    }
    if let Err(error) = local_api::clear_stale_socket(&config.data_dir) {
        tracing::warn!(%error, "failed to clear stale api.sock");
    }
    tracing::info!(
        version = %x0x::VERSION,
        binary = "x0xd",
        pid = std::process::id(),
        "x0xd started"
    );

    tracing::info!("Starting x0xd v{}", x0x::VERSION);
    if let Some(ref name) = instance_name {
        tracing::info!("Instance name: {name}");
    }
    tracing::info!("API address: {}", config.api_address);

    // Promote IPv4 unspecified (0.0.0.0) to IPv6 unspecified (::) for dual-stack.
    // An IPv6 socket with IPV6_V6ONLY=false accepts both IPv4 and IPv6 traffic,
    // avoiding port conflicts when multiple instances run on the same machine.
    let bind_address = if config.bind_address.ip().is_unspecified() && config.bind_address.is_ipv4()
    {
        let promoted = SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            config.bind_address.port(),
        );
        tracing::info!(
            "Bind address: {} (promoted to {} for dual-stack)",
            config.bind_address,
            promoted
        );
        promoted
    } else {
        tracing::info!("Bind address: {}", config.bind_address);
        config.bind_address
    };

    let identity_dir = match (&config.identity_dir, &instance_name) {
        (Some(dir), _) => {
            crate::secret_file::ensure_secret_dir(dir)
                .context("failed to create configured identity directory")?;
            tracing::info!("Identity directory: {} (configured)", dir.display());
            Some(dir.clone())
        }
        (None, Some(name)) => {
            let dir = crate::storage::x0x_instance_dir(name)
                .context("home directory required for instance identity directory")?;
            crate::secret_file::ensure_secret_dir(&dir)
                .context("failed to create instance identity directory")?;
            tracing::info!("Identity directory: {}", dir.display());
            Some(dir)
        }
        (None, None) => None,
    };
    #[cfg(unix)]
    crate::upgrade::producer::record_identity_root(
        identity_dir.clone().or_else(crate::storage::x0x_home_dir),
    );

    // #645: a CONFIGURED identity_dir shared across two different data dirs
    // still let two daemons load the same machine/agent keys and both sign
    // as one agent — the #601 hazard, one directory up. The identity dir
    // now carries its own instance lock, skipped when it is the same
    // directory as the data dir (that case is already guarded, and flock'ing
    // the same lockfile from two open file descriptions in one process
    // would self-contend). Derived identity dirs (`--name` instances, the
    // `~/.x0x` default) stay unguarded: they resolve through X0X_HOME,
    // which the #456 test harness shares across every test process —
    // locking it would make parallel hermetic servers refuse each other.
    let identity_lock = match config.identity_dir.as_ref() {
        Some(id_dir) if !same_directory(id_dir, &config.data_dir) => Some(
            instance_lock::InstanceLock::acquire_identity(id_dir).map_err(anyhow::Error::new)?,
        ),
        _ => None,
    };

    // Peer cache is strictly per-data-dir (issue #206): co-located daemons
    // must never share a bootstrap cache, or peers learned on one gossip
    // plane leak into another plane's restart redials (the #189
    // shared-default-path shape). The previous `shared_cache_dir()` arm
    // collapsed to the same path when data_dir was default, but made the
    // sharing explicit and silently reachable for embedders passing
    // `DaemonConfig::default()` — removed, not rehabilitated. Multi-process
    // collision on one cache dir is fenced by ant-quic's cache file locking.
    let cache_dir = {
        let dir = config.data_dir.join("peers");
        let _ = std::fs::create_dir_all(&dir);
        dir
    };
    let network_id = config.resolved_network_id();
    match &network_id {
        Some(id) => tracing::info!(network_id = %id, "Gossip plane isolation enabled"),
        None => tracing::warn!(
            "Gossip plane isolation DISABLED (network_id = \"\") — this daemon will \n             exchange gossip with every plane, including cross-plane mDNS peers"
        ),
    }
    let exe = std::env::current_exe().ok();
    // ADR-0034: `--relay` is ONE operator concept — "be a relay node". Any of
    // the three sources (CLI flag, `X0X_RELAY_OPT_IN=1`, TOML `gossip.relay`)
    // selects BOTH Full gossip participation here AND relay/coordinator
    // capability advertisement (#406's `relay_opt_in_explicit`, which reads
    // the flag/env itself). Normalise the env var so the announcement side's
    // process-wide check observes TOML/CLI opt-in too.
    let operator_relay = cli_relay
        || config.gossip.relay
        || std::env::var_os("X0X_RELAY_OPT_IN").is_some_and(|v| v == "1");
    if operator_relay {
        // Safe: single-threaded startup path, before any Agent tasks spawn.
        std::env::set_var("X0X_RELAY_OPT_IN", "1");
    }
    let participation = x0x::gossip::resolve_participation(x0x::gossip::ParticipationInputs {
        operator_relay,
        bind_addr: bind_address,
        local_addrs: &[],
        current_exe: exe.as_deref(),
    });
    tracing::info!(
        mode = %participation.mode,
        reason = participation.reason,
        operator_relay,
        bind_addr = %bind_address,
        "resolved gossip participation mode"
    );
    let mut gossip_config = config.gossip.clone();
    gossip_config.participation = participation.mode;
    gossip_config.participation_reason = participation.reason.to_string();
    let relay_service_enabled = x0x::network::resolve_relay_service_enabled(
        config.relay_service_enabled,
        participation.mode,
    );
    tracing::info!(
        relay_service_enabled,
        explicit = config.relay_service_enabled.is_some(),
        "resolved relay serving"
    );
    config
        .network
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid [network] configuration: {e}"))?;
    let max_upload_mbps = x0x::network::upload_cap::resolve_max_upload_mbps(
        config.network.max_upload_mbps,
        participation.mode,
    );
    let site_max_upload_mbps = config.network.resolved_site_max_upload_mbps();
    let site_max_upload_explicit = config.network.site_max_upload_mbps.is_some();
    let site_min_peers = config.network.resolved_site_min_peers();
    let site_observed_ip = config.network.resolved_site_observed_ip();
    tracing::info!(
        max_upload_mbps = ?max_upload_mbps,
        explicit = config.network.max_upload_mbps.is_some(),
        site_max_upload_mbps = ?site_max_upload_mbps,
        site_max_explicit = site_max_upload_explicit,
        site_min_peers,
        site_observed_ip = ?site_observed_ip,
        "resolved upload cap"
    );
    let relay_forward_mode = config.network.resolved_relay_forward_mode();
    let keep_alive_policy = config.network.resolved_keep_alive_policy();
    let (pinned_bootstrap_peers, inbound_allowlist) =
        validate_plane_admission_config(&config, network_id.as_deref())?;
    let network_config = NetworkConfig {
        bind_addr: Some(bind_address),
        bootstrap_nodes: config.resolved_bootstrap_peers(),
        max_connections: 50,
        connection_timeout: std::time::Duration::from_secs(30),
        stats_interval: std::time::Duration::from_secs(60),
        pinned_bootstrap_peers,
        inbound_allowlist,
        max_peers_per_ip: 3,
        port_mapping_enabled: config.port_mapping_enabled && !cli_no_port_mapping,
        mdns_enabled: config.mdns_enabled,
        peer_relay: config.peer_relay.clone(),
        network_id,
        require_plane_hello: config.require_plane_hello,
        observed_prefix_enabled: config.observed_prefix_enabled,
        relay_service_enabled,
        max_upload_mbps,
        relay_forward_mode,
        auto_migrate: config.network.auto_migrate,
        standby_relay_failover: config.network.standby_relay_failover,
        nat64_synthesis: config.network.nat64_synthesis,
        keep_alive_policy,
        force_advertise_public: config.network.force_advertise_public,
    };

    let contacts_path = config.data_dir.join("contacts.json");
    let mut history_config = config.history.clone();
    if history_config.db_path.is_none() {
        history_config.db_path = Some(config.data_dir.join("history.db"));
    }

    if cli_disable_peer_cache {
        tracing::info!("Peer cache disabled by --disable-peer-cache");
    }
    if let Some(ref user_key_path) = config.user_key_path {
        tracing::info!("User key path: {}", user_key_path.display());
    }
    let make_agent_builder = |quic_bind_addr: SocketAddr| {
        let mut net_cfg = network_config.clone();
        net_cfg.bind_addr = Some(quic_bind_addr);
        let mut builder = Agent::builder()
            .with_network_config(net_cfg)
            .with_gossip_config(gossip_config.clone())
            .with_skip_legacy_dm_bus(config.skip_legacy_dm_bus)
            .with_peer_cache_dir(cache_dir.clone())
            .with_contact_store_path(&contacts_path)
            .with_history(history_config.clone())
            .with_heartbeat_interval(config.heartbeat_interval_secs)
            .with_legacy_announce(config.legacy_announce)
            .with_identity_ttl(config.identity_ttl_secs)
            .with_move_ceremony(config.key_move.ceremony_enabled);

        if let Some(secs) = config.presence_beacon_interval_secs {
            builder = builder.with_presence_beacon_interval(secs);
        }
        if let Some(secs) = config.presence_event_poll_interval_secs {
            builder = builder.with_presence_event_poll_interval(secs);
        }
        if let Some(secs) = config.presence_offline_timeout_secs {
            builder = builder.with_presence_offline_timeout(secs);
        }
        if cli_disable_peer_cache {
            builder = builder.with_peer_cache_disabled();
        }

        if let Some(ref id_dir) = identity_dir {
            builder = builder
                .with_machine_key(id_dir.join("machine.key"))
                .with_agent_key_path(id_dir.join("agent.key"))
                .with_agent_cert_path(id_dir.join("agent.cert"))
                .with_identity_dir(id_dir);
        } else if let Some(home) = crate::storage::x0x_home_dir() {
            // #1860: a default install (no configured `identity_dir`, no named
            // instance) leaves `identity_dir` unset, yet its identity lives in
            // the default home (`~/.x0x`, or `$X0X_HOME`). A device with no user
            // key reads an owner-issued `agent.cert` only from an explicit
            // certificate path, so name the default one here. Only the
            // certificate path is scoped: keys, the user key and revocations
            // keep their existing default-home resolution. Library agents that
            // never go through x0xd still leave the path unset and do not pick
            // up a host-wide file.
            builder = builder.with_agent_cert_path(home.join("agent.cert"));
        }

        if let Some(ref user_key_path) = config.user_key_path {
            builder = builder.with_user_key_path(user_key_path);
        } else if let Some(ref id_dir) = identity_dir {
            // Storage boundary: with an explicit identity directory and no
            // configured user key, scope the (opt-in) user key lookup to that
            // directory so the builder never falls back to reading `~/.x0x/user.key`.
            // `with_user_key_path` loads only if the file exists and never
            // auto-generates, so this stays opt-in.
            builder = builder.with_user_key_path(id_dir.join("user.key"));
        }
        builder
    };

    // Fix A (Issue #110 Phase 2): perform every agent-independent fallible
    // startup step BEFORE building the agent. `Agent::builder().build()` spawns
    // the NetworkNode receiver/accept/eviction tasks (and binds the QUIC
    // socket), so any error AFTER it would leak those running tasks for an
    // embedder. The common failure — API port already in use — is caught here,
    // before the agent exists, so `serve_with_options()` returns Err having
    // started nothing.

    // MLS groups are session-scoped (saorsa-mls groups are not serializable)
    let mls_groups_path = config.data_dir.join("mls_groups.bin");
    let mls_groups: HashMap<String, x0x::mls::MlsGroup> = HashMap::new();

    let named_groups_path = config.data_dir.join("named_groups.json");
    let home_suite_groups_path = config.data_dir.join(HOME_SUITE_GROUPS_FILE);
    let causal_approval_queue_path = config.data_dir.join("causal_approval_queue.json");
    let predecessor_relay_outbox_path = config.data_dir.join("predecessor_relay_outbox.json");
    let requester_offer_outbox_path = config.data_dir.join("requester_offer_outbox.json");
    let public_group_bootstrap_outbox_path =
        config.data_dir.join("public_group_bootstrap_outbox.json");
    let treekem_dir = config.data_dir.join("treekem");
    if let Err(e) = crate::secret_file::ensure_secret_dir(&treekem_dir) {
        tracing::warn!(
            "failed to create TreeKEM snapshot dir {}: {e}",
            treekem_dir.display()
        );
    }
    boxed_future(|| {
        recover_treekem_named_journals(&named_groups_path, &home_suite_groups_path, &treekem_dir)
    })
    .await
    .map_err(|e| anyhow::anyhow!("failed to recover TreeKEM persistence journal: {e}"))?;
    // Review r2 (#451): replay leftover Home-Suite sidecar journals before
    // the merged load, so a crash inside the atomic TreeKEM persist
    // transaction heals before the roster is read.
    recover_home_suite_sidecar_journals(&home_suite_groups_path, &treekem_dir)
        .await
        .map_err(|e| anyhow::anyhow!("failed to recover Home-Suite sidecar journal: {e}"))?;
    let mut named_groups = load_named_groups_merged(&named_groups_path, &home_suite_groups_path)
        .await
        .map_err(|e| anyhow::anyhow!("failed to load named groups: {e}"))?;
    routes::named_groups::load_displaced_certs_sidecar(&mut named_groups, &config.data_dir).await;
    let migrated = routes::named_groups::migrate_member_timestamps_to_millis(&mut named_groups);
    if migrated > 0 {
        tracing::info!(
            migrated,
            "member join timestamps stored in seconds were read as milliseconds"
        );
    }
    let compacted_tombstones =
        routes::named_groups::compact_loaded_withdrawn_tombstones(&mut named_groups);
    if compacted_tombstones > 0 {
        tracing::info!(
            compacted_tombstones,
            "compacted loaded withdrawn group tombstones to their final withdrawal commit"
        );
    }
    let treekem_member_key_packages = load_treekem_member_key_packages(
        &treekem_dir.join("member-key-packages.json"),
        &named_groups,
    )
    .await?;

    let api_token = auth::load_or_generate_api_token(&config.data_dir).await?;

    let listener = bind_api_listener(config.api_address, fallback_default_api_port).await?;
    let actual_api_addr = listener.local_addr()?;

    if !actual_api_addr.ip().is_loopback() {
        tracing::warn!(
            target: "x0x::startup",
            api_address = %actual_api_addr,
            "API listener bound on a NON-LOOPBACK address — the control plane is reachable \
             off-host, protected only by the bearer token (no auth rate-limiting). Bind \
             127.0.0.1 (the default) unless you intentionally want remote control-plane access."
        );
    }

    let (broadcast_tx, _) = broadcast::channel::<SseEvent>(push_bridges::EVENT_CHANNEL_CAPACITY);
    let (presence_sse_tx, _) =
        broadcast::channel::<push_bridges::PresenceSseFrame>(push_bridges::PRESENCE_SSE_CAPACITY);
    let mut harness_registry = harness_supervisor::HarnessRegistry::load(
        config.data_dir.join(harness_supervisor::HARNESSES_FILE),
    )
    .await
    .with_wake_notifications(config.notify.wake_notifications);
    harness_registry.set_owner_events(broadcast_tx.clone());
    // This keypair is the root of trust for `SecureShareDelivered`: only the
    // holder of the secret half can open group-shared-secret envelopes.
    let agent_kem_path = config.data_dir.join("agent_kem.key");
    let agent_kem_keypair = Arc::new(
        x0x::groups::kem_envelope::AgentKemKeypair::load_or_generate(&agent_kem_path)
            .await
            .map_err(|e| anyhow::anyhow!("failed to load/generate agent KEM keypair: {e}"))?,
    );
    tracing::info!(
        "agent KEM-768 public key loaded ({} bytes)",
        agent_kem_keypair.public_bytes.len()
    );

    // ADR-0036: enforce the owner singleton BEFORE the builder runs — a
    // mismatched key must not re-issue and persist agent.cert.
    enforce_owner_singleton_prebuild(&config, &identity_dir).await?;

    let acl_admin =
        Arc::new(acl_admin::AclAdmin::load(&config.data_dir, connect_policy, exec_policy).await);
    let exec_policy = (*acl_admin.effective_exec().await).clone();
    let connect_policy = (*acl_admin.effective_connect().await).clone();

    // All agent-independent fallible startup has succeeded. Build the agent now
    // (this spawns the network tasks and binds the QUIC socket). From here on,
    // any fallible step must run typed Agent shutdown on the error path so a
    // failure does not leak the agent/network/tasks or hide socket-release
    // failure from the startup error.
    let agent = match boxed_future(|| make_agent_builder(bind_address).build()).await {
        Ok(agent) => agent,
        Err(err) if is_addr_in_use_error(&err) => {
            if fallback_default_bind_port && bind_address == default_bind_address() {
                let fallback = SocketAddr::new(bind_address.ip(), 0);
                tracing::warn!(
                    target: "x0x::startup",
                    requested = %bind_address,
                    fallback = %fallback,
                    "default QUIC port {} is held by another process or user; falling back to an OS-assigned port",
                    bind_address.port()
                );
                boxed_future(|| make_agent_builder(fallback).build())
                    .await
                    .with_context(|| {
                        format!(
                            "default QUIC bind address {bind_address} is in use and fallback bind on {fallback} failed"
                        )
                    })?
            } else {
                return Err(anyhow::Error::new(err).context(format!(
                    "failed to bind QUIC address {bind_address}: port {} is held by another process or user",
                    bind_address.port()
                )));
            }
        }
        Err(err) => return Err(anyhow::Error::new(err).context("failed to create agent")),
    };
    agent.close_direct_pull_queue();

    tracing::info!("Agent ID: {}", agent.agent_id());
    tracing::info!("Machine ID: {}", agent.machine_id());
    if let Some(uid) = agent.user_id() {
        tracing::info!("User ID: {}", uid);
    }

    let self_machine_id = *agent.machine_id().as_bytes();
    let self_promotable = participation.mode == x0x::gossip::ParticipationMode::Leaf
        && config.network.auto_promote_public
        && x0x::network::should_auto_enable_community_relay(
            config.relay_service_enabled,
            config.network.auto_promote_public,
            true,
            x0x::network::compute_community_relay_quota(config.network.max_upload_mbps),
        );
    let site_leases_dir = x0x::network::site_budget::resolve_site_leases_dir(&config.data_dir);
    let site_lease_guard = if participation.mode == x0x::gossip::ParticipationMode::Leaf {
        match x0x::network::site_budget::SiteLeaseGuard::acquire(
            &site_leases_dir,
            self_machine_id,
            self_promotable,
        ) {
            Ok(guard) => {
                tracing::debug!(
                    lease = %guard.path().display(),
                    promotable = self_promotable,
                    "acquired per-site lease"
                );
                Some(guard)
            }
            Err(err) => {
                tracing::warn!(
                    dir = %site_leases_dir.display(),
                    error = %err,
                    "failed to acquire per-site lease; will retry on census ticks"
                );
                None
            }
        }
    } else {
        None
    };

    let contacts = Arc::clone(agent.contacts());
    agent.set_contacts(Arc::clone(&contacts));
    tracing::info!("Contact store loaded from {}", contacts_path.display());

    let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
    let (shutdown_notify, _) = watch::channel(false);
    let agent = Arc::new(agent);
    // Invite-auth #468/#469 (design v6 E2d / v7 F1): subscribe to the
    // verified-certificate stream BEFORE the AppState group state exists,
    // so no certificate landing can be missed. The bridge task below
    // consumes this receiver and never relies on channel history — every
    // (re)start additionally reconciles the full discovery cache.
    let cert_events_rx = agent.subscribe_verified_certificates();
    let (exec_dm_tx, exec_dm_rx) = mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(1024);
    let (group_public_dm_tx, mut group_public_dm_rx) =
        mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(1024);
    let (kv_store_delta_dm_tx, mut kv_store_delta_dm_rx) =
        mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(1024);
    let (public_group_bootstrap_dm_tx, mut public_group_bootstrap_dm_rx) =
        mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(1024);
    let (predecessor_relay_dm_tx, mut predecessor_relay_dm_rx) =
        mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(1024);
    let (share_grant_dm_tx, mut share_grant_dm_rx) =
        mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(256);
    let (gui_show_dm_tx, mut gui_show_dm_rx) = mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(256);
    let (revocation_push_dm_tx, mut revocation_push_dm_rx) =
        mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(256);
    let (data_read_dm_tx, data_read_dm_rx) = mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(256);
    let (wire_v4_dm_tx, mut wire_v4_dm_rx) = mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(256);
    let (leaf_protocol_dm_tx, mut leaf_protocol_dm_rx) =
        mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(256);
    let (connect_request_dm_tx, connect_request_dm_rx) =
        mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(64);
    let (connect_accept_dm_tx, connect_accept_dm_rx) =
        mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(64);
    let (cert_disclosure_dm_tx, cert_disclosure_dm_rx) =
        mpsc::channel::<x0x::dm_inbox::DmTypedPayload>(64);
    connect_requests::install(&agent, &config)?;
    let exec_service = x0x::exec::ExecService::spawn(Arc::clone(&agent), exec_policy, exec_dm_rx);
    let mut startup_tasks: Vec<(&'static str, tokio::task::JoinHandle<()>)> = Vec::new();

    if let Some(window) = config.zero_peer_restart_secs {
        let watchdog_agent = Arc::clone(&agent);
        let watchdog_shutdown = shutdown_tx.clone();
        let mut watchdog_stop = shutdown_notify.subscribe();
        startup_tasks.push((
            "zero_peer_watchdog",
            spawn_built(move || async move {
                if *watchdog_stop.borrow() {
                    return;
                }
                let window = std::time::Duration::from_secs(window.max(60));
                let mut zero_since: Option<std::time::Instant> = None;
                tokio::select! {
                    biased;
                    _ = watchdog_stop.changed() => return,
                    _ = tokio::time::sleep(window) => {}
                }
                loop {
                    tokio::select! {
                        biased;
                        _ = watchdog_stop.changed() => return,
                        _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {}
                    }
                    if *watchdog_stop.borrow() {
                        return;
                    }
                    let peers = watchdog_agent
                        .peers()
                        .await
                        .map(|p| p.len())
                        .unwrap_or(usize::MAX);
                    if peers == 0 {
                        let since = *zero_since.get_or_insert_with(std::time::Instant::now);
                        if since.elapsed() >= window {
                            tracing::error!(
                                window_secs = window.as_secs(),
                                "zero-peer watchdog tripped (issue #262): no peers for the \
                             full window — transport presumed wedged; exiting for \
                             supervisor restart"
                            );
                            let _ = watchdog_shutdown.send(()).await;
                            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                            std::process::exit(86);
                        }
                    } else {
                        zero_since = None;
                    }
                }
            }),
        ));
    }

    // API-unserved watchdog (issue #384): a dedicated OS thread probing the
    // daemon's own /health over loopback, so a wedged async runtime (TCP
    // accepted, HTTP never answered) is detected and — under a supervisor —
    // aborted for restart with a core dump. Runs on std::thread
    // deliberately: a tokio task cannot report on a runtime that stopped
    // polling it. Never fires inside the startup grace or after shutdown
    // begins (the shutdown watch disarms it). The probe sleeps on the wall
    // clock. W3-H already leaves the watchdog off (`Sim::daemon_config`).
    // `shim_active()` is false outside tests, so this guard does not change
    // a production daemon (#1245).
    if config.api_watchdog.enabled && !crate::w3h_inline::shim_active() {
        api_watchdog::spawn_api_watchdog(
            &config.api_watchdog,
            actual_api_addr,
            Arc::clone(&agent),
            shutdown_notify.subscribe(),
        );
    }

    agent.set_connect_policy(Arc::new(connect_policy.clone()));
    let connect_diagnostics = Arc::new(x0x::connect::ConnectDiagnostics::new(
        connect_policy.summary(),
    ));
    connect_diagnostics.attach_reconnector(agent.reconnect_diagnostics());
    let forward_service = if connect_policy.enabled() {
        if let Some(warning) =
            x0x::forward::legacy_forward_v1_deprecation_warning(config.forward.require_attestation)
        {
            tracing::warn!(target: "x0x::forward", "{warning}");
        }
        let fs = match x0x::forward::ForwardService::new(
            Arc::clone(&agent),
            Arc::new(connect_policy.clone()),
            Arc::clone(&connect_diagnostics),
            config.forward.require_attestation,
        )
        .context("failed to register forwarder stream acceptors")
        {
            Ok(service) => Arc::new(service.with_tunnel_limits(&config.forward)),
            Err(primary) => {
                return Err(finish_startup_error(
                    &exec_service,
                    &agent,
                    &shutdown_notify,
                    None,
                    None,
                    &mut startup_tasks,
                    primary,
                )
                .await);
            }
        };
        fs.spawn_inbound();
        Some(fs)
    } else {
        None
    };

    let socks_cancel = tokio_util::sync::CancellationToken::new();
    let socks_service = if config.socks.enabled() {
        match &forward_service {
            Some(fs) => {
                let connector = std::sync::Arc::new(x0x::socks::ForwardSocksConnector::new(
                    std::sync::Arc::clone(fs),
                ));
                match x0x::socks::SocksService::spawn(
                    &config.socks,
                    std::sync::Arc::new(api_token.clone()),
                    connector,
                    socks_cancel.clone(),
                )
                .await
                {
                    Ok(svc) => {
                        if let Some(listen) = config.socks.listen {
                            tracing::info!(
                                listen = %listen,
                                "SOCKS5 listener started (ADR-0074 §3)"
                            );
                        }
                        Some(svc)
                    }
                    Err(e) => {
                        return Err(finish_startup_error(
                            &exec_service,
                            &agent,
                            &shutdown_notify,
                            forward_service.as_deref(),
                            None,
                            &mut startup_tasks,
                            anyhow::anyhow!("failed to bind SOCKS5 listener: {e}"),
                        )
                        .await);
                    }
                }
            }
            None => {
                tracing::warn!(
                    "socks.listen is set but connect ACL is disabled — SOCKS5 not started"
                );
                None
            }
        }
    } else {
        None
    };

    let treekem_groups = restore_treekem_groups(&named_groups, agent.as_ref(), &treekem_dir).await;

    let profile_path = x0x::profile::SelfProfile::path_in(&config.data_dir);
    let profile = match x0x::profile::SelfProfile::load_from(&profile_path)
        .await
        .context("failed to load self-profile from data dir")
    {
        Ok(profile) => profile.unwrap_or_default(),
        Err(primary) => {
            return Err(finish_startup_error(
                &exec_service,
                &agent,
                &shutdown_notify,
                forward_service.as_deref(),
                socks_service.as_ref(),
                &mut startup_tasks,
                primary,
            )
            .await);
        }
    };
    agent.set_self_name(profile.display_name.clone());

    let owner_sync = if agent.identity().user_keypair().is_some() {
        let service =
            match x0x::owner_sync::OwnerSyncService::new(Arc::clone(&agent), &config.data_dir)
                .await
                .context("failed to start owner sync")
            {
                Ok(service) => service,
                Err(primary) => {
                    return Err(finish_startup_error(
                        &exec_service,
                        &agent,
                        &shutdown_notify,
                        forward_service.as_deref(),
                        socks_service.as_ref(),
                        &mut startup_tasks,
                        primary,
                    )
                    .await);
                }
            };
        agent.install_owner_device_store(Arc::clone(service.store()));
        Some(service)
    } else {
        None
    };

    let share_grant_store = Arc::new(
        x0x::share_grant::ShareGrantStore::load(
            config
                .data_dir
                .join(x0x::share_grant::SHARE_GRANT_STORE_FILE),
            agent.agent_id(),
            agent.identity().user_keypair().map(|kp| kp.user_id()),
        )
        .await,
    );
    {
        let contacts_guard = contacts.read().await;
        let discovery_arc = agent.identity_discovery_cache();
        let revocations_arc = agent.revocation_set();
        let discovery_guard = discovery_arc.read().await;
        let revocations_guard = revocations_arc.read().await;
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        share_grant_store.reclassify_stranger_received(
            &contacts_guard,
            &discovery_guard,
            &revocations_guard,
            now_secs,
        );
    }
    agent.install_share_grant_store(share_grant_store);
    agent.install_share_grant_outbox(Arc::new(
        x0x::share_grant::outbox::GrantRedeliveryOutbox::load(
            config
                .data_dir
                .join(x0x::share_grant::outbox::SHARE_GRANT_OUTBOX_FILE),
            agent.identity().user_keypair().map(|kp| kp.user_id()),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        )
        .await,
    ));

    acl_admin
        .attach(acl_admin::AclSink {
            agent: Arc::clone(&agent),
            exec_service: Arc::clone(&exec_service),
            connect_diagnostics: Arc::clone(&connect_diagnostics),
            daemon_ports: x0x::connect::acl::warnings::DaemonPorts {
                api: actual_api_addr.port(),
                socks: config.socks.listen.map(|addr| addr.port()),
            },
        })
        .await;

    #[cfg(unix)]
    let upgrade_staging = if self_update_enabled && config.update.enabled {
        match async {
            let identity_root = match identity_dir.clone() {
                Some(path) => path,
                None => crate::storage::x0x_dir().await?,
            };
            Ok::<_, anyhow::Error>(routes::StartupStagingContext {
                install: crate::upgrade::apply::current_binary_path()?.canonicalize()?,
                identity_root: identity_root.canonicalize()?,
                machine_id: *agent.machine_id().as_bytes(),
                #[cfg(test)]
                clock: None,
                #[cfg(test)]
                observed: None,
            })
        }
        .await
        {
            Ok(context) => Some(context),
            Err(error) => {
                tracing::warn!(%error, "HTTP upgrade staging identity is unavailable");
                None
            }
        }
    } else {
        None
    };

    let (delegation_floors_path, delegation_floors) =
        load_delegation_floors_for_data_dir(&config.data_dir).await;
    let succession_path = config.data_dir.join(x0x::succession::USER_SUCCESSION_FILE);
    let succession = Arc::new(std::sync::RwLock::new(
        match x0x::succession::SuccessionStore::load(&succession_path) {
            Ok(store) => store,
            Err(err) => {
                tracing::error!(
                    %err,
                    path = %succession_path.display(),
                    "failed to load user-succession.bin; failing closed without modifying file"
                );
                x0x::succession::SuccessionStore::poisoned(err.to_string())
            }
        },
    ));
    agent.install_succession_store_with_path(Arc::clone(&succession), succession_path.clone());
    let disclosure_store = Arc::new(
        x0x::disclosure::DisclosureStore::open(
            config
                .data_dir
                .join(x0x::disclosure::DISCLOSURE_POLICY_FILE),
        )
        .map_err(|e| anyhow::anyhow!("failed to open disclosure store: {e}"))?,
    );
    let disclosure_runtime = Arc::new(
        x0x::disclosure::DisclosureRuntime::new(
            Arc::clone(&disclosure_store),
            config.identity.disclosure_default,
        )
        .with_succession_store(Arc::clone(&succession)),
    );
    let state = Arc::new(AppState {
        agent: Arc::clone(&agent),
        instance_name,
        inference: std::sync::RwLock::new(None),
        key_move_ceremony_enabled: config.key_move.ceremony_enabled,
        history_record_topics: config.history.record_topics.clone(),
        history_config: config.history.clone(),
        last_owner_read_ms: std::sync::atomic::AtomicU64::new(state::unix_now_ms()),
        groups_config: config.groups.clone(),
        report_config: config.report.clone(),
        a2a_tracker: Arc::new(a2a_events::A2aEventTracker::new()),
        subscriptions: RwLock::new(HashMap::new()),
        task_lists: RwLock::new(HashMap::new()),
        kv_stores: RwLock::new(HashMap::new()),
        crdt_subscriptions: RwLock::new(crdt_subscriptions::CrdtSubscriptionManifest::default()),
        crdt_subscriptions_path: config.data_dir.join("crdt-subscriptions.json"),
        kv_store_state_dir: config.data_dir.join("kv-stores"),
        task_list_state_dir: config.data_dir.join("task-lists"),
        crdt_subscriptions_persistence_lock: Mutex::new(()),
        crdt_handle_locks: RwLock::new(HashMap::new()),
        named_groups: reseat_scope::ScopedGroupMap::new(named_groups),
        gss_publication_gate: Arc::new(RwLock::new(())),
        group_roster_gossip_lock: Mutex::new(std::collections::BTreeMap::new()),
        named_groups_path,
        home_suite_groups_path,
        named_groups_persistence_lock: Mutex::new(()),
        named_groups_requires_durability_confirmation: AtomicBool::new(false),
        causal_approval_queue_persistence_lock: Mutex::new(()),
        predecessor_relay_outbox_persistence_lock: Mutex::new(()),
        requester_offer_outbox_persistence_lock: Mutex::new(()),
        public_group_bootstrap_outbox_persistence_lock: Mutex::new(()),
        cert_fetch_requested: StdMutex::new(std::collections::HashMap::new()),
        cert_fetch_answered: StdMutex::new(std::collections::HashMap::new()),
        cert_unresolvable_since: StdMutex::new(std::collections::HashMap::new()),
        pending_b8_compensation: Mutex::new(None),
        pending_listener_admission: Mutex::new(None),
        join_sequencer: Mutex::new(Default::default()),
        group_metadata_tasks: RwLock::new(HashMap::new()),
        group_card_cache: RwLock::new(HashMap::new()),
        group_card_trust: RwLock::new(HashMap::new()),
        delegation_floors: RwLock::new(delegation_floors),
        delegation_floors_path,
        delegation_floors_persistence_lock: Mutex::new(
            state::DelegationFloorsPersistenceState::default(),
        ),
        succession,
        succession_path,
        directory_cache: RwLock::new(x0x::groups::DirectoryShardCache::default()),
        directory_subscriptions: RwLock::new(x0x::groups::SubscriptionSet::default()),
        directory_subscriptions_path: config.data_dir.join("directory-subscriptions.json"),
        directory_tasks: RwLock::new(HashMap::new()),
        directory_digest_interval_secs: config
            .directory_digest_interval_secs
            .unwrap_or(DIRECTORY_DIGEST_INTERVAL_SECS),
        directory_resubscribe_jitter_ms: config
            .directory_resubscribe_jitter_ms
            .unwrap_or(DIRECTORY_RESUBSCRIBE_JITTER_MS),
        public_messages: RwLock::new(HashMap::new()),
        public_message_tasks: RwLock::new(HashMap::new()),
        directory_pull_cooldown: std::sync::Mutex::new(Default::default()),
        delegation_index: RwLock::new(HashMap::new()),
        delegation_ids: RwLock::new(std::collections::HashMap::new()),
        agent_kem_keypair: Arc::clone(&agent_kem_keypair),
        contacts,
        mls_groups: reseat_scope::ScopedGroupMap::new(mls_groups),
        profile: RwLock::new(profile),
        profile_path,
        mls_groups_path,
        pending_join_results: RwLock::new(HashMap::new()),
        base_roster_fetch_slots: StdMutex::new(HashMap::new()),
        base_roster_chunk_buffers: StdMutex::new(HashMap::new()),
        pending_open_joins: StdMutex::new(HashMap::new()),
        rejoin: routes::named_groups::RejoinRuntime::new(&config.data_dir),
        expected_join_result_inviters: StdMutex::new(HashMap::new()),
        pending_welcomes: RwLock::new(HashMap::new()),
        authority_key_resend: StdMutex::new(routes::named_groups::AuthorityKeyResendLimiter::new()),
        pending_welcome_receives: RwLock::new(HashMap::new()),
        pending_welcome_waiters: RwLock::new(HashMap::new()),
        pending_welcome_acks: RwLock::new(HashMap::new()),
        pending_welcome_streams: Mutex::new(Some(HashMap::new())),
        detached_tasks: StdMutex::new(Some(Vec::new())),
        detached_task_labels: StdMutex::new(HashMap::new()),
        shielded_tasks: StdMutex::new(Some(Vec::new())),
        shutdown_started: tokio_util::sync::CancellationToken::new(),
        join_artifact_egress: StdMutex::new(HashMap::new()),
        join_artifact_egress_owners: StdMutex::new(Vec::new()),
        welcome_ack_sends: Arc::new(tokio::sync::Semaphore::new(
            crate::server::routes::named_groups::WELCOME_ACK_SEND_PERMITS,
        )),
        welcome_fetch_admission: crate::server::routes::named_groups::FairAdmission::new(
            crate::server::routes::named_groups::WELCOME_FETCH_PER_GROUP_CAP,
            crate::server::routes::named_groups::WELCOME_FETCH_HANDLER_CAP,
        ),
        join_result_fetch_admission: crate::server::routes::named_groups::FairAdmission::new(
            crate::server::routes::named_groups::JOIN_RESULT_FETCH_PER_GROUP_CAP,
            crate::server::routes::named_groups::JOIN_RESULT_FETCH_HANDLER_CAP,
        ),
        base_roster_serve_admission: crate::server::routes::named_groups::FairAdmission::new(
            crate::server::routes::named_groups::BASE_ROSTER_SERVE_PER_GROUP_CAP,
            crate::server::routes::named_groups::BASE_ROSTER_SERVE_HANDLER_CAP,
        ),
        join_result_chunk_admission: crate::server::routes::named_groups::FairAdmission::new(
            crate::server::routes::named_groups::JOIN_RESULT_CHUNK_PER_GROUP_CAP,
            crate::server::routes::named_groups::JOIN_RESULT_CHUNK_TASK_CAP,
        ),
        join_result_egress_admission: crate::server::routes::named_groups::FairAdmission::new(
            crate::server::routes::named_groups::JOIN_RESULT_EGRESS_PER_GROUP_CAP,
            crate::server::routes::named_groups::JOIN_RESULT_EGRESS_CAP,
        ),
        control_blobs: ControlBlobState::default(),
        treekem_pending_events: RwLock::new(HashMap::new()),
        parked_role_updates: StdMutex::new(HashMap::new()),
        parked_gss_removals: StdMutex::new(HashMap::new()),
        gss_share_holds: crate::server::routes::named_groups::GssShareHolds::default(),
        key_republish_pending: StdMutex::new(std::collections::BTreeMap::new()),
        key_republish_sweep_armed: std::sync::atomic::AtomicBool::new(false),
        join_result_staging_guards: StdMutex::new(HashMap::new()),
        owner_cert_pending_joins: RwLock::new(HashMap::new()),
        pending_join_stubs: StdMutex::new(std::collections::HashSet::new()),
        home_provisioning_deferred: std::sync::atomic::AtomicBool::new(false),
        pending_join_refusals: StdMutex::new(HashMap::new()),
        pending_join_notices: StdMutex::new(HashMap::new()),
        join_pending_notice_sign_limiter: StdMutex::new(Default::default()),
        pending_join_attempts: StdMutex::new(HashMap::new()),
        last_join_outcomes: StdMutex::new(HashMap::new()),
        join_refusal_sign_limiter: StdMutex::new(Default::default()),
        pending_adoption_chains: StdMutex::new(HashMap::new()),
        pending_head_attestations: StdMutex::new(HashMap::new()),
        pending_join_result_processing: StdMutex::new(HashMap::new()),
        causal_approval_queue: RwLock::new(HashMap::new()),
        predecessor_relay_outbox: RwLock::new(HashMap::new()),
        requester_offer_outbox: RwLock::new(HashMap::new()),
        public_group_bootstrap_outbox: RwLock::new(HashMap::new()),
        causal_conflict_tombstones: RwLock::new(HashMap::new()),
        completed_relay_tombstones: RwLock::new(HashMap::new()),
        causal_approval_queue_path,
        predecessor_relay_outbox_path,
        requester_offer_outbox_path,
        direct_send_outbox: routes::direct_outbox::DirectSendOutbox::new(
            config
                .data_dir
                .join(routes::direct_outbox::DIRECT_SEND_OUTBOX_FILE),
        ),
        public_group_bootstrap_outbox_path,
        treekem_event_log: RwLock::new(HashMap::new()),
        treekem_member_key_packages,
        treekem_catchup_throttle: RwLock::new(HashMap::new()),
        treekem_catchup_serve_slots: Arc::new(tokio::sync::Semaphore::new(
            routes::named_groups::TREEKEM_CATCHUP_SERVE_SLOTS,
        )),
        treekem_epoch_ahead_targets: Mutex::new(HashMap::new()),
        treekem_start_catchup_pending: Default::default(),
        treekem_reconnect_gate: Default::default(),
        treekem_network_join_ended: tokio::sync::watch::channel(false).0,
        treekem_start_catchup_passes: Default::default(),
        treekem_reconnect_catchup_passes: Default::default(),
        treekem_catchup_record_lock: Default::default(),
        treekem_catchup_refusals: StdMutex::new(HashMap::new()),
        join_request_outcome_sends: StdMutex::new(HashMap::new()),
        data_read_waiters: StdMutex::new(HashMap::new()),
        data_read_serve_limits: StdMutex::new(Default::default()),
        data_watch_registry: StdMutex::new(
            data_watch::DataWatchRegistry::load(&config.data_dir).await,
        ),
        data_changed_tracker: StdMutex::new(Default::default()),
        group_membership_locks: RwLock::new(HashMap::new()),
        left_group_clock: Default::default(),
        reseat_stagings: Default::default(),
        treekem_groups: reseat_scope::ScopedGroupMap::new(treekem_groups),
        treekem_dir,
        revocation_evictions: routes::named_groups::S4Runtime::awaiting_startup_load(),
        group_recovery: routes::named_groups::S3Runtime::awaiting_restore(),
        ws_sessions: RwLock::new(HashMap::new()),
        ws_topics: RwLock::new(HashMap::new()),
        ws_outbound_stats: Arc::new(WsOutboundStats::default()),
        #[cfg(feature = "voice")]
        ws_webrtc_sessions: Arc::new(tokio::sync::Semaphore::new(routes::ws_webrtc::MAX_SESSIONS)),
        ws_slow_close_flush: Duration::from_millis(config.ws.slow_close_flush_ms),
        typing_indicators_enabled: config.typing_indicators_enabled,
        legacy_group_discovery_publish: config.legacy_group_discovery_publish,
        api_address: actual_api_addr,
        data_dir: config.data_dir.clone(),
        start_time: Instant::now(),
        health_snapshot: {
            let snap = Arc::new(health_verdict::initial_health_snapshot(&config.data_dir));
            #[cfg(unix)]
            {
                let probe = Arc::clone(&snap);
                crate::upgrade::producer::record_send_ready_peers(Arc::new(move || probe.load().1));
            }
            snap
        },
        broadcast_tx,
        presence_sse_tx,
        secure_group_listener_notify: Arc::new(tokio::sync::Notify::new()),
        join_status_tracker: StdMutex::new(HashMap::new()),
        calls: routes::calls::new_registry(),
        file_transfers: FileTransferTable::new(),
        file_requests: FileRequestQueue::new(),
        receive_hashers: RwLock::new(HashMap::new()),
        pending_file_chunks: RwLock::new(HashMap::new()),
        file_chunk_acks: RwLock::new(HashMap::new()),
        file_dup_accept_acks: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
        file_ack_permits: Arc::new(tokio::sync::Semaphore::new(routes::FILE_ACK_MAX_IN_FLIGHT)),
        file_control_ack_permits: Arc::new(tokio::sync::Semaphore::new(
            routes::FILE_CONTROL_ACK_MAX_IN_FLIGHT,
        )),
        pending_file_chunk_acks: std::sync::Mutex::new(routes::PendingChunkAckQueue::default()),
        transfers_dir: config.data_dir.join("transfers"),
        shutdown_tx,
        shutdown_notify,
        update_config: config.update.clone(),
        self_update_enabled,
        upgrade_check_cache: Mutex::new(None),
        upgrade_apply_lock: Arc::new(Mutex::new(())),
        http_upgrade_wait_lock: Arc::new(Mutex::new(())),
        self_published_release_manifests: Arc::new(std::sync::Mutex::new(
            SelfPublishedReleaseManifests::default(),
        )),
        upgrade_observations: Default::default(),
        background_submit: std::sync::OnceLock::new(),
        #[cfg(unix)]
        upgrade_staging,
        api_token,
        sessions: auth::SessionStore::load_persistent(
            config.data_dir.join(auth::GUI_SESSIONS_FILE),
            auth::SESSION_TOKEN_TTL,
            auth::gui_idle_timeout(config.gui_idle_timeout_minutes)
                .map_err(|e| anyhow::anyhow!("invalid daemon config: {e}"))?,
        ),
        pairings: pairing::PairingStore::default(),
        rider_tokens: tokio::sync::Mutex::new(
            rider_auth::RiderTokenStore::load(config.data_dir.join(rider_auth::RIDER_TOKENS_FILE))
                .await,
        ),
        rider_inbox: Arc::new(
            rider_inbox::RiderInboxStore::open(
                &config.data_dir.join(rider_inbox::RIDER_INBOX_DB_FILE),
            )
            .map_err(|e| anyhow::anyhow!("failed to open rider inbox store: {e}"))?,
        ),
        dm_requests: {
            let store = Arc::new(
                x0x::dm_requests::DmRequestsStore::open(
                    &config.data_dir.join(x0x::dm_requests::DM_REQUESTS_DB_FILE),
                )
                .map_err(|e| anyhow::anyhow!("failed to open dm_requests store: {e}"))?,
            );
            agent.set_dm_requests_store(Arc::clone(&store));
            agent.set_plumbing_validator(Arc::new(
                routes::named_groups::is_server_internal_plumbing_payload,
            ));
            store
        },
        disclosure_store,
        disclosure_runtime,
        rider_sse_counts: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        rider_wake_tx: tokio::sync::broadcast::channel(256).0,
        harness_registry: Arc::new(tokio::sync::Mutex::new(harness_registry)),
        cert_journal_lock: tokio::sync::Mutex::new(()),
        exec_service: Arc::clone(&exec_service),
        groups_diagnostics: Arc::new(x0x::groups::GroupsDiagnostics::new()),
        acl_admin: Arc::clone(&acl_admin),
        gui_show: {
            let runtime =
                x0x::gui::GuiShowRuntime::with_defaults(config.gui_show.clone(), &config.data_dir);
            runtime.set_config_path(daemon_config_path);
            runtime.set_write_path(gui_show_write_path);
            // `with_defaults` applies a side-file stop before the config path
            // is known. Apply again once the path is attached. The marker
            // still forces show off when the loaded file already says
            // `local_enabled = true`.
            runtime.apply_persisted_local_stop();
            runtime
        },
        show_parked: config.show_parked,
        connect_diagnostics,
        forward_service,
        socks_service,
        webhook_service: webhook::WebhookService::new(&config.notify, &config.data_dir),
        owner_sync,
        names: Arc::new(
            x0x::names::NameStore::load(x0x::names::NameStore::path_in(&config.data_dir)).await,
        ),
        forwards: Arc::new(
            x0x::forward::store::ForwardStore::load(x0x::forward::store::ForwardStore::path_in(
                &config.data_dir,
            ))
            .await,
        ),
        leaf_protocol: Arc::new(x0x::leaf_protocol::LeafProtocolHandle::new()),
        local_published_secure_frames: std::sync::Mutex::new(
            state::LocalSecureFrameDigests::default(),
        ),
        startup_catchup_obligations: std::sync::Mutex::new(std::collections::HashMap::new()),
        self_leave_rekey_fences: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        treekem_page_bookkeeping: routes::named_groups::TreeKemPageBookkeeping::default(),
        startup_catchup_gates_ready: std::sync::atomic::AtomicBool::new(true),
        startup_catchup_backoff_owner: std::sync::atomic::AtomicU64::new(0),
        #[cfg(test)]
        startup_catchup_backoff_abort: std::sync::Mutex::new(None),
        #[cfg(test)]
        named_groups_save_fault: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0)),
        #[cfg(test)]
        named_groups_save_after_snapshot_notify: std::sync::Mutex::new(None),
        #[cfg(test)]
        named_group_test_recorders: state::NamedGroupTestRecorders::default(),
    });

    install_revocation_snapshot_authority(&state).await;
    state
        .direct_send_outbox
        .emit_events_to(state.broadcast_tx.clone());
    state
        .direct_send_outbox
        .set_local_agent_id(hex::encode(state.agent.agent_id().as_bytes()));

    if routes::history::ReaperQuarantinePins::install(&state) {
        tracing::debug!("[history] fork-quarantine pin source installed (ADR-0068 D1)");
    }
    if routes::history::ReaperReaderPresence::install(&state) {
        tracing::debug!("[history] reader-presence source installed");
    }

    if let Err(error) = migrate_unsplit_home_suite_store_if_needed(&state).await {
        let primary = anyhow::anyhow!("failed to migrate unsplit Home-Suite store: {error}");
        return Err(finish_startup_error(
            &exec_service,
            &agent,
            &state.shutdown_notify,
            state.forward_service.as_deref(),
            state.socks_service.as_ref(),
            &mut startup_tasks,
            primary,
        )
        .await);
    }

    // ADR 0109 §2 "Conflict" and §4 (#1533 r8): restore the S3
    // containment from disk before any listener, worker or route can apply
    // or seal a commit. A recorded attestation conflict then bounds the
    // first commit after a restart.
    boxed_future(|| routes::named_groups::restore_group_recovery_containment(&state)).await;
    routes::named_groups::lifecycle_events::seed_join_status_tracker(&state).await;

    // Startup recovery (engineer ruling 23 Oct 2026): a receipt-less
    // upgrade-flush.json or an upgrade-flush-rollback.json whose owning
    // process is gone is debris from a failed or interrupted flush. The
    // instance lock taken above proves that owner exited (it held the lock
    // for its whole flush); clear the debris, log the cause and leave that
    // upgrade failed so a later apply is not refused forever.
    #[cfg(any(unix, windows))]
    crate::upgrade::shutdown_flush::clear_stale_records(&config.data_dir);

    #[cfg(any(unix, windows))]
    let upgrade_flush = if self_update_enabled {
        let setup = async {
            let identity_root = match identity_dir.clone() {
                Some(root) => root,
                None => crate::storage::x0x_dir().await?,
            };
            #[cfg(test)]
            let exit: std::sync::Arc<dyn Fn(i32) + Send + Sync> = flush_exit
                .clone()
                .unwrap_or_else(|| std::sync::Arc::new(|code| std::process::exit(code)));
            #[cfg(not(test))]
            let exit: std::sync::Arc<dyn Fn(i32) + Send + Sync> =
                std::sync::Arc::new(|code| std::process::exit(code));
            upgrade_flush::FlushOwner::start(&state, &config.data_dir, &identity_root, exit)
                .map_err(anyhow::Error::from)
        }
        .await;
        match setup {
            Ok(owner) => Some(owner),
            Err(error) => {
                tracing::warn!(%error, "Acknowledged flush unavailable; supervised apply disabled");
                None
            }
        }
    } else {
        None
    };

    let mut bg_tasks = startup_tasks;

    {
        let index = state.file_transfers.correlation_index();
        state
            .agent
            .set_file_continuation_correlator(Arc::new(move |sender, data| {
                x0x::files::correlate_file_continuation(
                    &index,
                    sender,
                    data,
                    std::time::Instant::now(),
                )
            }));
    }

    if state.forward_service.is_some() {
        let restore_state = Arc::clone(&state);
        let mut shutdown_rx = state.shutdown_notify.subscribe();
        let mut cert_rx = state.agent.subscribe_verified_certificates();
        bg_tasks.push((
            "restore_forwards",
            spawn_built(move || async move {
                let mut next = tokio::time::Instant::now();
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep_until(next) => {}
                        recv = cert_rx.recv() => {
                            match recv {
                                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                    restore_state.forwards.wake_transient_retries().await;
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => {}
                            }
                        }
                        _ = shutdown_rx.changed() => return,
                    }
                    if *shutdown_rx.borrow() {
                        return;
                    }
                    let Some(deadline) = routes::connect::restore_forwards(&restore_state).await else {
                        return;
                    };
                    next = deadline;
                }
            }),
        ));
    }

    // Issue #600: keep the peer-table traversal that `/health` used to do
    // inline OFF the request path. The watchdog probes `/health` with a 3 s
    // budget and aborts the process after 3 misses; walking ant-quic's peer
    // table takes its `connection_lifecycle` parking_lot write lock per peer,
    // which is exactly the lock a gossip storm keeps hot. Do the walk here,
    // once every HEALTH_SNAPSHOT_REFRESH_SECS, and let the handler read
    // atomics. If this task is itself starved, `/health` still answers with
    // a slightly stale count instead of hanging — which is the correct failure
    // mode for a liveness probe.
    //
    // #1380: the same tick gathers every M1 verdict input that needs more
    // than an atomic read (seed counts, recv-pump shed counters, publish
    // totals, disk stats, upgrade artifacts) into the snapshot's verdict
    // sample. The handler still touches no transport state.
    {
        let snapshot_state = Arc::clone(&state);
        let mut shutdown_rx = state.shutdown_notify.subscribe();
        let resolved_plane = config.resolved_network_id();
        let mut verdict_windows = health_verdict::VerdictWindows::default();
        let mut system_events = system_events::SystemEventTracker::default();
        let health_candidate = upgrade_health_commit::detect(
            &state.data_dir,
            identity_dir.clone().or_else(crate::storage::x0x_home_dir),
        );
        let mut health_tracker = upgrade_health_commit::Tracker::default();
        bg_tasks.push((
            "health_snapshot_refresh",
            spawn_built(move || async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(
                    routes::status::HEALTH_SNAPSHOT_REFRESH_SECS,
                ));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {}
                        _ = shutdown_rx.changed() => return,
                    }
                    if *shutdown_rx.borrow() {
                        return;
                    }
                    let peers = snapshot_state
                        .agent
                        .peers()
                        .await
                        .map(|p| p.len())
                        .unwrap_or(0);
                    match snapshot_state.agent.network() {
                        Some(network) => {
                            routes::status::publish_one_sided_health(
                                network,
                                &snapshot_state.health_snapshot,
                                peers,
                            )
                            .await;
                        }
                        None => {
                            snapshot_state.health_snapshot.store(peers, 0, 0);
                            snapshot_state.health_snapshot.clear_one_sided_ids();
                        }
                    };
                    let sample = health_verdict::sample_verdict_inputs(
                        &snapshot_state,
                        resolved_plane.clone(),
                        &mut verdict_windows,
                    )
                    .await;
                    if let Some(candidate) = &health_candidate {
                        let (_, send_ready, _) = snapshot_state.health_snapshot.load();
                        let observation = upgrade_health_commit::Observation {
                            stores_initialized: true,
                            local_verdict: upgrade_health_commit::candidate_local_verdict(
                                &snapshot_state.health_snapshot,
                                &sample,
                            ),
                            send_ready_peers: send_ready,
                        };
                        if let Err(error) =
                            health_tracker.commit(candidate, observation, std::time::Instant::now())
                        {
                            tracing::warn!("upgrade health commit not written: {error}");
                        }
                    }
                    snapshot_state.health_snapshot.store_verdict_sample(sample);
                    system_events::emit_changes(&snapshot_state, &mut system_events);
                }
            }),
        ));
    }

    {
        let probe_agent = Arc::clone(&state.agent);
        let probe_snapshot = Arc::clone(&state.health_snapshot);
        let shutdown_rx = state.shutdown_notify.subscribe();
        bg_tasks.push((
            "delivery_probe",
            spawn_built(move || async move {
                health_verdict::run_delivery_probe(probe_agent, probe_snapshot, shutdown_rx).await;
            }),
        ));
    }

    agent.set_revocation_group_seen(revocation_group_seen_check(&state));

    let context_state = Arc::downgrade(&state);
    agent
        .peer_evidence()
        .set_group_context(Arc::new(move |a, b| {
            let state = context_state.upgrade()?;
            let groups = state.named_groups.try_read().ok()?;
            let local = hex::encode(state.agent.agent_id().as_bytes());
            let a = hex::encode(a.as_bytes());
            let b = hex::encode(b.as_bytes());
            Some(groups.values().any(|g| {
                !g.withdrawn
                    && [&local, &a, &b]
                        .iter()
                        .all(|id| g.members_v2.get(*id).is_some_and(|m| m.is_active()))
            }))
        }));
    agent.peer_evidence().wire_limits.ready_hello.store(
        std::env::var("X0X_EVIDENCE_READY_HELLO").as_deref() == Ok("1"),
        std::sync::atomic::Ordering::Release,
    );
    let evidence_state = Arc::downgrade(&state);
    if let Err(error) = agent.start_peer_evidence(
        config.data_dir.clone(),
        config.evidence.clone(),
        Arc::new(move |peer| {
            let state = evidence_state.upgrade()?;
            let Ok(groups) = state.named_groups.try_read() else {
                return None;
            };
            let local = hex::encode(state.agent.agent_id().as_bytes());
            let peer = hex::encode(peer.as_bytes());
            Some(groups.values().any(|g| {
                !g.withdrawn
                    && g.members_v2.get(&local).is_some_and(|m| m.is_active())
                    && g.members_v2.get(&peer).is_some_and(|m| m.is_active())
            }))
        }),
    ) {
        let primary = anyhow::Error::new(error);
        return Err(finish_startup_error(
            &exec_service,
            &agent,
            &state.shutdown_notify,
            state.forward_service.as_deref(),
            state.socks_service.as_ref(),
            &mut bg_tasks,
            primary,
        )
        .await);
    }

    let grants = agent.owner_trust.share_grant_store();
    let revoked_for_probe = std::sync::Arc::clone(&agent.revocation_set);
    let discovery_for_probe = std::sync::Arc::clone(&agent.identity_discovery_cache);
    let evidence_for_probe = std::sync::Arc::clone(agent.peer_evidence());
    let groups_for_probe = std::sync::Arc::downgrade(&state);
    crate::dm_inbox::install_attribution_relationship_probe(
        &agent.authenticated_machine_bindings(),
        crate::dm_inbox::AttributionRelationshipProbe::from_answer(move |peer| {
            let upgraded = groups_for_probe.upgrade();
            let groups = upgraded
                .as_ref()
                .and_then(|state| state.named_groups.try_read().ok());
            let local = upgraded
                .as_ref()
                .map(|state| state.agent.agent_id())
                .unwrap_or(x0x::identity::AgentId([0; 32]));
            let discovery = match discovery_for_probe.try_read() {
                Ok(cache) => Some(
                    cache
                        .get(&peer)
                        .and_then(|found| found.agent_certificate.clone()),
                ),
                Err(_) => None,
            };
            let revoked = revoked_for_probe.try_read().ok();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0);
            attribution_probe::answer(attribution_probe::AttributionProbeInput {
                groups: groups.as_deref(),
                local,
                peer,
                grants: grants.as_deref(),
                revoked: revoked.as_deref(),
                discovery_cert: discovery.as_ref().map(|cert| cert.as_ref()),
                evidence: Some(evidence_for_probe.as_ref()),
                now_secs: now,
            })
        }),
    )
    .await;
    let groups_for_authority_probe = std::sync::Arc::downgrade(&state);
    crate::dm_inbox::install_rate_limit_group_authority_probe(
        &agent.authenticated_machine_bindings(),
        crate::dm_inbox::AttributionRelationshipProbe::from_answer(move |peer| {
            let upgraded = groups_for_authority_probe.upgrade();
            let groups = upgraded
                .as_ref()
                .and_then(|state| state.named_groups.try_read().ok());
            attribution_probe::is_group_authority_for_rate_limit(groups.as_deref(), peer)
        }),
    )
    .await;
    let revoked_for_pin = std::sync::Arc::clone(&agent.revocation_set);
    agent
        .authenticated_machine_bindings()
        .write()
        .await
        .install_revoked_machine_probe(move |machine| match revoked_for_pin.try_read() {
            Ok(set) => Some(set.is_machine_revoked(&machine)),
            // Unknown: do not evict the pair, and do not count it as revoked.
            Err(_) => None,
        });
    let known_agents = agent
        .authenticated_machine_bindings()
        .read()
        .await
        .attribution_agents();
    if !known_agents.is_empty() {
        let protected: std::collections::HashSet<crate::identity::AgentId> = {
            let contacts = state.contacts.read().await;
            known_agents
                .iter()
                .copied()
                .filter(|peer| {
                    contacts.get(peer).is_some_and(|contact| {
                        matches!(
                            contact.trust_level,
                            crate::contacts::TrustLevel::Trusted
                                | crate::contacts::TrustLevel::Known
                        )
                    })
                })
                .collect()
        };
        let bindings = agent.authenticated_machine_bindings();
        let mut cache = bindings.write().await;
        cache.reclassify_attribution(|peer| protected.contains(&peer));
    }

    {
        let bridge_state = Arc::clone(&state);
        let shutdown_rx = state.shutdown_notify.subscribe();
        bg_tasks.push((
            "presence_discovery_bridge",
            boxed_future(|| {
                push_bridges::spawn_presence_discovery_bridge(bridge_state, shutdown_rx)
            })
            .await,
        ));
    }
    {
        let bridge_state = Arc::clone(&state);
        let shutdown_rx = state.shutdown_notify.subscribe();
        bg_tasks.push((
            "revocation_bridge",
            boxed_future(|| push_bridges::spawn_revocation_bridge(bridge_state, shutdown_rx)).await,
        ));
    }
    {
        let bridge_state = Arc::clone(&state);
        let shutdown_rx = state.shutdown_notify.subscribe();
        bg_tasks.push((
            "names_and_moves_bridge",
            boxed_future(|| push_bridges::spawn_names_and_moves_bridge(bridge_state, shutdown_rx))
                .await,
        ));
    }

    if let Some(sync) = state.owner_sync.as_ref() {
        routes::DaemonView::attach(sync, &state).await;
        let bridge_state = Arc::clone(&state);
        let bridge_sync = Arc::clone(sync);
        let bridge_shutdown_rx = state.shutdown_notify.subscribe();
        bg_tasks.push((
            "owner_sync_bridge",
            boxed_future(|| {
                push_bridges::spawn_owner_sync_bridge(bridge_state, bridge_sync, bridge_shutdown_rx)
            })
            .await,
        ));
        let service = Arc::clone(sync);
        let shutdown_rx = state.shutdown_notify.subscribe();
        bg_tasks.push((
            "owner_sync_periodic",
            spawn_built(move || async move {
                service.spawn_periodic(shutdown_rx).await;
            }),
        ));
    }

    // A prior process may have renamed a roster replacement whose parent-dir
    // fsync then failed. Re-save the exact loaded roster and require a fresh
    // Durable outcome before any causal loader or listener can inspect it as
    // authority state. This is the supervisor-retry fence for ordinary roster
    // transitions, including an evidence-free visible replacement.
    if !matches!(
        save_named_groups_checked(&state).await,
        Ok(AtomicWriteOutcome::Durable)
    ) {
        let primary =
            anyhow::anyhow!("ADR 0028 startup: named-groups roster is not directory-durable");
        return Err(finish_startup_error(
            &exec_service,
            &agent,
            &state.shutdown_notify,
            state.forward_service.as_deref(),
            state.socks_service.as_ref(),
            &mut bg_tasks,
            primary,
        )
        .await);
    }

    // ADR 0028 / Watson ruling: load durable causal approval queue and
    // predecessor relay outbox from sidecar files BEFORE starting listeners.
    // If either loader rejects its sidecar (live exceeds governed caps),
    // propagate the error so the daemon does not report successful startup
    // with missing causal work. Sam finding 4: loaders must run before
    // listener spawn so a loader error exits before listeners self-register.
    if let Err(error) = load_causal_approval_queue(&state).await {
        let primary = anyhow::anyhow!("ADR 0028 startup: {error}");
        return Err(finish_startup_error(
            &exec_service,
            &agent,
            &state.shutdown_notify,
            state.forward_service.as_deref(),
            state.socks_service.as_ref(),
            &mut bg_tasks,
            primary,
        )
        .await);
    }
    if let Err(error) = boxed_future(|| load_predecessor_relay_outbox(&state)).await {
        let primary = anyhow::anyhow!("ADR 0028 startup: {error}");
        return Err(finish_startup_error(
            &exec_service,
            &agent,
            &state.shutdown_notify,
            state.forward_service.as_deref(),
            state.socks_service.as_ref(),
            &mut bg_tasks,
            primary,
        )
        .await);
    }
    if let Err(error) = load_requester_offer_outbox(&state).await {
        tracing::error!("#908 startup: requester offer outbox not loaded: {error}");
    }
    // #2454: before the load, so no outcome can settle unmirrored.
    if let Some(history) = state.agent.history() {
        state.direct_send_outbox.mirror_outcomes_to(history.clone());
    }
    if let Err(error) = state
        .direct_send_outbox
        .load_at(routes::direct_outbox::DirectSendNow::current())
        .await
    {
        tracing::error!("#1109 startup: direct send outbox not loaded: {error}");
    }
    if let Err(error) = load_public_group_bootstrap_outbox(&state).await {
        let primary = anyhow::anyhow!("public-group bootstrap outbox startup: {error}");
        return Err(finish_startup_error(
            &exec_service,
            &agent,
            &state.shutdown_notify,
            state.forward_service.as_deref(),
            state.socks_service.as_ref(),
            &mut bg_tasks,
            primary,
        )
        .await);
    }

    routes::named_groups::load_revocation_eviction_store(&state).await;
    // #1427: the catch-up commits this node held before the restart. After
    // the S4 store, so a commit S4 still delivers is not served from it.
    routes::named_groups::restore_treekem_catchup_logs(&state).await;
    routes::named_groups::load_group_departures(&state).await;

    // Bind the per-instance local API socket / named pipe just before
    // publishing `api.port`. Accepted connections wait for the router, closing
    // the startup gap. On bind failure, log an error and keep serving TCP so
    // the browser and `--api` continue to work.
    let mut local_api = match local_api::LocalApi::bind_with_retry(
        &config.data_dir,
        state.shutdown_notify.subscribe(),
    )
    .await
    {
        Ok(api) => Some(api),
        Err(error) => {
            tracing::error!(
                error = %error,
                data_dir = %config.data_dir.display(),
                "Local API bind failed; serving loopback TCP only"
            );
            None
        }
    };

    // Publish the API port only after every fallible causal-state loader has
    // completed. A rejected sidecar therefore leaves no listener task and no
    // API advertisement, and the agent/exec loops above are explicitly torn
    // down before returning the startup error.
    if let Err(error) = crate::w3h_inline::fs::write(&port_file, actual_api_addr.to_string()).await
    {
        if let Some(mut api) = local_api.take() {
            api.shutdown_and_join().await;
        }
        let primary = anyhow::Error::new(error).context("failed to write api.port");
        return Err(finish_startup_error(
            &exec_service,
            &agent,
            &state.shutdown_notify,
            state.forward_service.as_deref(),
            state.socks_service.as_ref(),
            &mut bg_tasks,
            primary,
        )
        .await);
    }
    tracing::info!(
        "API server listening on {actual_api_addr} (port file: {})",
        port_file.display()
    );

    routes::named_groups::refresh_group_rosters_for_gossip(&state).await;
    let roster_refresh_state = Arc::clone(&state);
    bg_tasks.push((
        "group_roster_refresh",
        spawn_built(move || async move {
            loop {
                tokio::select! {
                    biased;
                    () = roster_refresh_state.shutdown_started.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
                routes::named_groups::refresh_group_rosters_for_gossip(&roster_refresh_state).await;
            }
        }),
    ));

    routes::named_groups::restore_named_group_listeners(Arc::clone(&state)).await;

    // ADR-0038: auto-provision the Home space for an owned install. Runs
    // AFTER restore so an existing Home is adopted (marker + roster scan)
    // instead of duplicated; best-effort — never fails startup.
    // #824: creating a FRESH Home with no canonical pointer known is deferred
    // to a background task that first waits for owner sync, so the API
    // stays up while it waits.
    if let Some(task) = boxed_future(|| {
        routes::home::provision_home_at_startup(&state, routes::home::HOME_POINTER_SYNC_WAIT)
    })
    .await
    {
        bg_tasks.push(("provision_home_at_startup", task));
    }

    {
        let queue_groups: Vec<String> = {
            let queue = state.causal_approval_queue.read().await;
            queue.keys().cloned().collect()
        };
        for group_id in queue_groups {
            // #759 item 1: consume any durable-clear the post-restore replay
            // carried — here, with no membership/roster/persistence guard
            // held, so the task-ingest drain can take its documented
            // `TaskList` → `named_groups` order.
            let mut cleared_quarantine = std::collections::BTreeSet::new();
            boxed_future(|| {
                replay_pending_causal_approvals(&state, &group_id, &mut cleared_quarantine)
            })
            .await;
            routes::named_groups::resume_task_ingest_after_durable_clear(
                &state,
                &cleared_quarantine,
            )
            .await;
        }
    }

    bg_tasks.extend(
        spawn_global_discovery_listener(Arc::clone(&state))
            .await
            .into_iter()
            .map(|h| ("global_discovery_listener", h)),
    );
    bg_tasks.extend(
        spawn_directory_resubscribe(Arc::clone(&state))
            .await
            .into_iter()
            .map(|h| ("directory_resubscribe", h)),
    );
    crdt_subscriptions::load(&state).await;
    bg_tasks.extend(
        spawn_listed_to_contacts_listener(Arc::clone(&state))
            .await
            .into_iter()
            .map(|h| ("listed_to_contacts_listener", h)),
    );
    bg_tasks.extend(
        spawn_global_public_message_listener(Arc::clone(&state))
            .await
            .into_iter()
            .map(|h| ("global_public_message_listener", h)),
    );
    bg_tasks.extend(
        spawn_secure_group_chat_listener(Arc::clone(&state))
            .await
            .into_iter()
            .map(|h| ("secure_group_chat_listener", h)),
    );
    bg_tasks.extend(
        kv_change_events::spawn(Arc::clone(&state))
            .into_iter()
            .map(|h| ("kv_change_events", h)),
    );

    bg_tasks.push((
        "member_certificate_bridge",
        tokio::spawn(supervise_member_certificate_bridge(
            Arc::clone(&state),
            cert_events_rx,
        )),
    ));

    delegations::rebuild_global_delegation_registry(&state).await;
    let republish_interval_secs = config
        .group_card_republish_interval_secs
        .unwrap_or(DEFAULT_GROUP_CARD_REPUBLISH_SECS);
    if republish_interval_secs > 0 {
        let state_for_republish = Arc::clone(&state);
        bg_tasks.push((
            "group_card_republish",
            spawn_built(move || async move {
                let mut shutdown = state_for_republish.shutdown_notify.subscribe();
                if *shutdown.borrow() || state_for_republish.shutdown_started.is_cancelled() {
                    return;
                }
                let mut schedule = GroupCardSchedule::new(
                    Duration::from_secs(republish_interval_secs),
                    tokio::time::Instant::now() + Duration::from_secs(2),
                );
                loop {
                    tokio::select! {
                        biased;
                        () = state_for_republish.shutdown_started.cancelled() => break,
                        _ = shutdown.changed() => break,
                        () = tokio::time::sleep_until(schedule.next_wake()) => {}
                    }
                    let publish =
                        schedule.begin_pass(tokio::time::Instant::now(), rand::random::<f64>());
                    if !run_group_card_republish_and_remint_step(
                        &state_for_republish,
                        &mut shutdown,
                        publish,
                    )
                    .await
                    {
                        break;
                    }
                }
            }),
        ));
    }

    let join_agent = Arc::clone(&agent);
    let rendezvous_enabled = config.rendezvous_enabled;
    let rendezvous_validity_ms = config.rendezvous_validity_ms;

    let dm_inbox_agent = Arc::clone(&agent);
    let dm_inbox_kem = Arc::clone(&agent_kem_keypair);
    let dm_inbox_exec_route_tx = exec_dm_tx.clone();
    let dm_inbox_group_public_route_tx = group_public_dm_tx.clone();
    let dm_inbox_kv_store_delta_route_tx = kv_store_delta_dm_tx.clone();
    let dm_inbox_public_group_bootstrap_route_tx = public_group_bootstrap_dm_tx.clone();
    let dm_inbox_predecessor_relay_route_tx = predecessor_relay_dm_tx.clone();
    let dm_inbox_share_grant_route_tx = share_grant_dm_tx.clone();
    let dm_inbox_gui_show_route_tx = gui_show_dm_tx.clone();
    let dm_inbox_revocation_push_route_tx = revocation_push_dm_tx.clone();
    let dm_inbox_data_read_route_tx = data_read_dm_tx.clone();
    let dm_inbox_wire_v4_route_tx = wire_v4_dm_tx.clone();
    let dm_inbox_leaf_protocol_route_tx = leaf_protocol_dm_tx.clone();
    let dm_inbox_leaf_protocol_handle = Arc::clone(&state.leaf_protocol);
    let advertise_cert_disclosure = state.disclosure_runtime.should_advertise_capability();
    let dm_inbox_cert_disclosure_route_tx =
        advertise_cert_disclosure.then_some(cert_disclosure_dm_tx);
    bg_tasks.push((
        "dm_inbox_starter",
        tokio::spawn(start_dm_inbox_when_gossip_ready(
            dm_inbox_agent,
            dm_inbox_kem,
            dm_inbox_exec_route_tx,
            dm_inbox_group_public_route_tx,
            dm_inbox_public_group_bootstrap_route_tx,
            dm_inbox_kv_store_delta_route_tx,
            dm_inbox_predecessor_relay_route_tx,
            dm_inbox_share_grant_route_tx,
            dm_inbox_gui_show_route_tx,
            dm_inbox_revocation_push_route_tx,
            dm_inbox_data_read_route_tx,
            dm_inbox_wire_v4_route_tx,
            dm_inbox_leaf_protocol_route_tx,
            dm_inbox_leaf_protocol_handle,
            connect_request_dm_tx,
            connect_accept_dm_tx,
            dm_inbox_cert_disclosure_route_tx,
            state.shutdown_started.clone(),
        )),
    ));

    // Before `join_network` and `axum::serve`, so durable sends right after
    // a restart already see persisted contact capability adverts.
    bg_tasks.push(("stored_adverts", stored_adverts::start(&state).await));

    // Restart-amnesia fix: re-register every persisted task-list/kv-store
    // subscription via the same Agent create/join paths the REST handlers
    // use, so the topic subscription + empty-replica state-request happen
    // and offline mutations arrive from peers.
    //
    // Runs CONCURRENTLY with join_network (issue #238): rehydration needs
    // only the local gossip runtime, which exists at Agent build time —
    // subscriptions register locally and the per-CRDT state-request tail
    // keeps re-requesting until peers appear, so nothing here depends on
    // the mesh being formed. Sequencing rehydration AFTER join_network
    // wedged the daemon's OWN stores (restored from local snapshots, no
    // network needed) behind an unreachable bootstrap peer's full dial
    // schedule (~70s of "store not found").
    let rehydrate_ready_guard = state.agent.begin_crdt_rehydrate_readiness();
    let crdt_rehydrate_state = Arc::clone(&state);
    bg_tasks.push((
        "crdt_rehydrate",
        spawn_built(move || async move {
            let _ready_guard = rehydrate_ready_guard;
            crdt_subscriptions::rehydrate(crdt_rehydrate_state).await;
        }),
    ));
    let join_rekey_state = Arc::clone(&state);
    bg_tasks.push((
        "join_network",
        spawn_built(move || async move {
            match join_agent.join_network().await {
                Ok(()) => {
                    tracing::info!("Network joined");
                    if let Some(sync) = join_rekey_state.owner_sync.as_ref() {
                        sync.kick();
                    }
                    routes::named_groups::retry_startup_self_leave_catchup(&join_rekey_state).await;
                    if rendezvous_enabled {
                        if let Err(e) = join_agent.advertise_identity(rendezvous_validity_ms).await
                        {
                            tracing::warn!("Initial rendezvous advertisement failed: {e}");
                        } else {
                            tracing::info!("Rendezvous advertisement published");
                        }
                    }
                }
                Err(e) => {
                    tracing::error!("Failed to join network: {e}");
                }
            }
            routes::named_groups::retry_treekem_start_catchup(&join_rekey_state);
        }),
    ));

    let self_published_release_manifests = Arc::clone(&state.self_published_release_manifests);

    // Reclaim upgrade debris left by previous failed/interrupted attempts:
    // orphaned `.x0x-upgrade-*` temp dirs and `*.x0xold-*` sidelined binaries.
    // Independent of self_update_enabled, but pending or unknown recovery
    // records prevent cleanup. A validated legacy-only handoff can permit it.
    // Never delete recovery material merely to make configured startup succeed.
    let upgrade_record_root = config.data_dir.clone();
    bg_tasks.push((
        "sweep_stale_upgrade_artifacts",
        spawn_built(move || async move {
            let removed = x0x::history::run_blocking(move || {
                let exe = x0x::upgrade::apply::current_binary_path().ok()?;
                let dir = exe.parent()?.to_path_buf();
                Some(crate::upgrade::journal::sweep_if_no_pending_records(
                    &upgrade_record_root,
                    || x0x::upgrade::sweep_stale_upgrade_artifacts(&dir, Duration::from_secs(3600)),
                ))
            })
            .await
            .ok()
            .flatten()
            .unwrap_or(0);
            if removed > 0 {
                tracing::info!(removed, "Reclaimed stale upgrade artifacts at startup");
            }
        }),
    ));

    if self_update_enabled && config.update.enabled {
        let startup_check_config = config.clone();
        let startup_api_addr = state.api_address;
        let startup_shutdown = daemon_shutdown_hook(&state.shutdown_notify, &state.shutdown_tx);
        let startup_apply_lock = Arc::clone(&state.upgrade_apply_lock);
        let startup_shutdown_watch = state.shutdown_notify.subscribe();
        let startup_observations = Arc::clone(&state.upgrade_observations);
        #[cfg(unix)]
        let startup_identity_dir = identity_dir.clone();
        #[cfg(unix)]
        let startup_machine_id = *state.agent.machine_id().as_bytes();
        bg_tasks.push((
            "startup_update_check",
            spawn_built(move || async move {
                let data_dir = startup_check_config.data_dir.clone();
                #[cfg(unix)]
                let staging = match async {
                    let identity_root = match startup_identity_dir {
                        Some(path) => path,
                        None => crate::storage::x0x_dir().await?,
                    };
                    Ok::<_, anyhow::Error>(routes::StartupStagingContext {
                        install: crate::upgrade::apply::current_binary_path()?.canonicalize()?,
                        identity_root: identity_root.canonicalize()?,
                        machine_id: startup_machine_id,
                        #[cfg(test)]
                        clock: None,
                        #[cfg(test)]
                        observed: None,
                    })
                }
                .await
                {
                    Ok(context) => context,
                    Err(error) => {
                        tracing::warn!(%error, "Startup upgrade staging identity is unavailable");
                        return;
                    }
                };
                if let Err(e) = run_startup_update_check(
                    &startup_check_config,
                    Some(StartupUpdateCheckRuntime {
                        restart_context: listener_restart_context(
                            &data_dir,
                            startup_api_addr,
                            startup_shutdown,
                        ),
                        upgrade_apply_lock: startup_apply_lock,
                        shutdown_watch: startup_shutdown_watch,
                        #[cfg(unix)]
                        staging,
                        observations: Some(startup_observations),
                    }),
                )
                .await
                {
                    tracing::warn!(error = %e, "Startup update check failed: {e}");
                }
            }),
        ));
    }

    let background_submit = if self_update_enabled
        && config.update.enabled
        && (config.update.gossip_updates || config.update.fallback_check_interval_minutes > 0)
    {
        let runtime = routes::BackgroundRuntime::from_boot(
            &config,
            state.api_address,
            (
                daemon_shutdown_hook(&state.shutdown_notify, &state.shutdown_tx),
                state.shutdown_notify.subscribe(),
            ),
            Arc::clone(&state.upgrade_apply_lock),
            #[cfg(unix)]
            identity_dir.clone(),
            #[cfg(unix)]
            *state.agent.machine_id().as_bytes(),
        )
        .await;
        match runtime {
            Ok(runtime) => {
                let (submit, owner) = routes::background_channel(runtime);
                let _ = state.background_submit.set(submit.clone());
                bg_tasks.push(("upgrade_background_owner", tokio::spawn(owner.run())));
                Some(submit)
            }
            Err(error) => {
                tracing::warn!(%error, "Background upgrade apply disabled: staging identity is unavailable; release discovery remains enabled");
                None
            }
        }
    } else {
        None
    };

    // Gossip-based release subscription (primary update mechanism). This
    // listener can download + install + restart, so it is gated on
    // `self_update_enabled` — embedders never replace the host binary.
    bg_tasks.extend(
        routes::BackgroundRuntime::spawn_source(
            self_update_enabled && config.update.enabled && config.update.gossip_updates,
            background_submit.clone(),
            |submit| {
                let agent_for_gossip = Arc::clone(&state.agent);
                let self_published_for_gossip = Arc::clone(&self_published_release_manifests);
                let observations_for_gossip = Arc::clone(&state.upgrade_observations);
                let gossip_shutdown_watch = state.shutdown_notify.subscribe();
                async move {
                    run_gossip_update_listener(
                        agent_for_gossip,
                        submit,
                        self_published_for_gossip,
                        observations_for_gossip,
                        gossip_shutdown_watch,
                    )
                    .await;
                }
            },
        )
        .into_iter()
        .map(|h| ("gossip_update_listener", h)),
    );

    if self_update_enabled && config.update.enabled {
        let agent_for_broadcast = Arc::clone(&state.agent);
        let update_config = config.update.clone();
        let data_dir_for_broadcast = config.data_dir.clone();
        let self_published_for_broadcast = Arc::clone(&self_published_release_manifests);
        bg_tasks.push((
            "broadcast_current_manifest",
            spawn_built(move || async move {
                broadcast_current_manifest(
                    &agent_for_broadcast,
                    &update_config.repo,
                    update_config.include_prereleases,
                    &data_dir_for_broadcast,
                    self_published_for_broadcast,
                )
                .await;
            }),
        ));
    }

    bg_tasks.extend(
        routes::BackgroundRuntime::spawn_source(
            self_update_enabled
                && config.update.enabled
                && config.update.fallback_check_interval_minutes > 0,
            background_submit,
            |submit| {
                let update_config = config.update.clone();
                let agent_for_poll = Arc::clone(&state.agent);
                let self_published_for_poll = Arc::clone(&self_published_release_manifests);
                let observations_for_poll = Arc::clone(&state.upgrade_observations);
                let poll_shutdown_watch = state.shutdown_notify.subscribe();
                async move {
                    run_fallback_github_poll(
                        agent_for_poll,
                        update_config,
                        submit,
                        self_published_for_poll,
                        observations_for_poll,
                        poll_shutdown_watch,
                    )
                    .await;
                }
            },
        )
        .into_iter()
        .map(|h| ("fallback_github_poll", h)),
    );

    if config.rendezvous_enabled && config.rendezvous_validity_ms > 0 {
        let rendezvous_agent = Arc::clone(&state.agent);
        let validity_ms = config.rendezvous_validity_ms;
        let mut shutdown_rx = state.shutdown_notify.subscribe();
        bg_tasks.push((
            "rendezvous_readvertise",
            spawn_built(move || async move {
                let interval_secs = (validity_ms / 2).max(60_000) / 1000;
                let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = ticker.tick() => {}
                    }
                    if let Err(e) = rendezvous_agent.advertise_identity(validity_ms).await {
                        tracing::warn!("Periodic rendezvous re-advertisement failed: {e}");
                    } else {
                        tracing::debug!("Rendezvous re-advertisement published");
                    }
                }
            }),
        ));
    }

    {
        let diag_state = Arc::clone(&state);
        let mut shutdown_rx = state.shutdown_notify.subscribe();
        bg_tasks.push((
            "connectivity_diag",
            spawn_built(move || async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(60));
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = ticker.tick() => {}
                    }
                    let Some(network) = diag_state.agent.network() else {
                        continue;
                    };
                    let Some(ns) = network.node_status().await else {
                        continue;
                    };
                    tracing::info!(
                        target: "x0x::diag::connectivity",
                        nat_type = ?ns.nat_type,
                        can_receive_direct = ?ns.can_receive_direct,
                        has_global_address = ns.has_global_address,
                        external_addrs = ns.external_addrs.len(),
                        port_mapping_active = ns.port_mapping_active,
                        port_mapping_addr = ?ns.port_mapping_addr,
                        mdns_browsing = ns.mdns_browsing,
                        mdns_advertising = ns.mdns_advertising,
                        mdns_discovered = ns.mdns_discovered_peers,
                        connected_peers = ns.connected_peers,
                        direct_connections = ns.direct_connections,
                        relayed_connections = ns.relayed_connections,
                        hole_punch_success_rate = ns.hole_punch_success_rate,
                        avg_rtt_ms = ns.avg_rtt.as_millis() as u64,
                        uptime_s = ns.uptime.as_secs(),
                        "connectivity snapshot"
                    );
                }
            }),
        ));
    }

    {
        let auto_promote_enabled = config.network.auto_promote_public;
        let force_advertise_public = config.network.force_advertise_public;
        let participation_mode = participation.mode;
        let static_backbone = participation_mode == x0x::gossip::ParticipationMode::Full;
        let explicit_upload_mbps = config.network.max_upload_mbps;
        let explicit_relay_service = config.relay_service_enabled;
        let resolved_site_max = site_max_upload_mbps;
        let site_max_explicit = site_max_upload_explicit;
        let resolved_site_min_peers = site_min_peers;
        let resolved_site_observed_ip = site_observed_ip;
        let leases_dir = site_leases_dir.clone();
        let loopback_env = std::env::var("X0X_TEST_AUTO_PROMOTE_LOOPBACK").ok();
        let interval_env = std::env::var("X0X_TEST_AUTO_PROMOTE_INTERVAL_SECS").ok();
        let loopback_auto_promote =
            loopback_auto_promote_enabled(bind_address, loopback_env.as_deref());
        let auto_promote_interval = resolve_auto_promote_interval(
            bind_address,
            loopback_env.as_deref(),
            interval_env.as_deref(),
        );
        let promote_state = Arc::clone(&state);
        let mut shutdown_rx = state.shutdown_notify.subscribe();
        bg_tasks.push((
            "public_auto_promote",
            spawn_built(move || async move {
            // Kept in the census task so it lives for the daemon's lifetime
            // and can be populated on retry if startup acquisition contended.
            let mut site_lease_guard = site_lease_guard;
            for _ in 0..60 {
                if let Some(pubsub) = promote_state.agent.pubsub() {
                    pubsub.set_auto_promote_state(auto_promote_enabled, false);
                    break;
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => return,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
            }
            if static_backbone {
                return;
            }
            let mut tracker =
                x0x::gossip::PublicAutoPromoteTracker::new(auto_promote_enabled, static_backbone);
            let mut ticks_since_start: u32 = 0;

            let run_site_census = |site_lease_guard: &mut Option<
                x0x::network::site_budget::SiteLeaseGuard,
            >,
                                   ns: Option<&ant_quic::NodeStatus>,
                                   mdns: Option<ant_quic::mdns::MdnsSnapshot>,
                                   origins: Vec<x0x::network::site_budget::SitePeerOrigin>,
                                   ticks_since_start: u32,
                                   network: &x0x::network::NetworkNode,
                                   pubsub: &x0x::gossip::PubSubManager| {
                if site_lease_guard.is_none()
                    && participation_mode == x0x::gossip::ParticipationMode::Leaf
                {
                    match x0x::network::site_budget::SiteLeaseGuard::ensure_acquired(
                        site_lease_guard,
                        participation_mode,
                        &leases_dir,
                        self_machine_id,
                        self_promotable,
                    ) {
                        Ok(true) => {
                            if let Some(guard) = site_lease_guard.as_ref() {
                                tracing::info!(
                                    lease = %guard.path().display(),
                                    promotable = self_promotable,
                                    "acquired per-site lease on census retry"
                                );
                            }
                        }
                        Ok(false) => {}
                        Err(err) => {
                            tracing::debug!(
                                dir = %leases_dir.display(),
                                error = %err,
                                "per-site lease retry failed; will retry on next census tick"
                            );
                        }
                    }
                }
                let host_leases =
                    x0x::network::site_budget::scan_host_lease_peers(&leases_dir, self_machine_id);
                let (mdns_browsing, mdns_advertising, mdns_peer_ids) = mdns.as_ref().map_or_else(
                    || (false, false, Vec::new()),
                    |snap| {
                        (
                            snap.browsing,
                            snap.advertising,
                            x0x::network::site_budget::mdns_discovered_peer_ids(snap),
                        )
                    },
                );
                let observed_addrs: &[SocketAddr] = ns.map_or(&[], |s| s.external_addrs.as_slice());
                let census = x0x::network::site_budget::collect_site_peers(
                    &x0x::network::site_budget::SiteCensusInput {
                        mode: participation_mode,
                        self_machine_id,
                        self_promotable,
                        host_leases: &host_leases,
                        mdns_browsing,
                        mdns_advertising,
                        ticks_since_start,
                        site_observed_ip: resolved_site_observed_ip,
                        mdns_peer_ids: &mdns_peer_ids,
                        connected_origins: &origins,
                        self_observed_addrs: observed_addrs,
                    },
                );
                let effective_site_peers = census.site_peer_count.max(resolved_site_min_peers);
                let plan = x0x::network::site_budget::resolve_site_effective_mbps(
                    explicit_upload_mbps,
                    participation_mode,
                    resolved_site_max,
                    site_max_explicit,
                    effective_site_peers,
                );
                network.upload_cap().apply_site_budget(
                    x0x::network::upload_cap::SiteBudgetUpdate {
                        effective_mbps: plan.effective_mbps,
                        site_max_upload_mbps: resolved_site_max,
                        site_max_explicit,
                        site_peer_count: census.site_peer_count,
                        site_min_peers: resolved_site_min_peers,
                        site_effective_peers: effective_site_peers,
                        site_cap_active: plan.site_cap_active,
                    },
                );
                pubsub.sync_leaf_egress_to_upload_cap(network.upload_cap().site_egress_clamp_bps());
                pubsub.set_site_promoter_state(
                    census.site_promoter_elected,
                    self_promotable && !census.site_promoter_elected,
                );
                census
            };

            if let (Some(pubsub), Some(network)) =
                (promote_state.agent.pubsub(), promote_state.agent.network())
            {
                let ns = network.node_status().await;
                let mdns = network.mdns_snapshot().await;
                let origins: Vec<x0x::network::site_budget::SitePeerOrigin> = network
                    .connected_peer_origins()
                    .await
                    .iter()
                    .map(Into::into)
                    .collect();
                let _ = run_site_census(
                    &mut site_lease_guard,
                    ns.as_ref(),
                    mdns,
                    origins,
                    ticks_since_start,
                    network,
                    &pubsub,
                );
            }

            let mut ticker = tokio::time::interval(auto_promote_interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = ticker.tick() => {}
                }
                ticks_since_start = ticks_since_start.saturating_add(1);
                let Some(pubsub) = promote_state.agent.pubsub() else {
                    continue;
                };
                let Some(network) = promote_state.agent.network() else {
                    continue;
                };
                let ns = network.node_status().await;
                let mdns = network.mdns_snapshot().await;
                let origins: Vec<x0x::network::site_budget::SitePeerOrigin> = network
                    .connected_peer_origins()
                    .await
                    .iter()
                    .map(Into::into)
                    .collect();
                let census = run_site_census(
                    &mut site_lease_guard,
                    ns.as_ref(),
                    mdns,
                    origins,
                    ticks_since_start,
                    network,
                    &pubsub,
                );
                if !auto_promote_enabled {
                    continue;
                }
                let Some(ns) = ns else {
                    continue;
                };
                let is_global_direct =
                    x0x::network::is_plausibly_public(&ns, force_advertise_public)
                        || (loopback_auto_promote && ns.connected_peers > 0);
                let transition = tracker.tick(is_global_direct && census.site_promoter_elected);
                if !pubsub
                    .apply_auto_promote_transition(
                        transition,
                        auto_promote_enabled,
                        explicit_relay_service,
                        explicit_upload_mbps,
                    )
                    .await
                {
                    if transition == x0x::gossip::AutoPromoteTransition::Promote {
                        tracker.revert_promote();
                    }
                    continue;
                }
                match transition {
                    x0x::gossip::AutoPromoteTransition::Promote => {
                        tracing::info!(
                            target: "x0x::auto_promote",
                            "auto-promoted to bounded relay duty, gossip stays Leaf (sustained global direct reachability)"
                        );
                        tokio::select! {
                            _ = shutdown_rx.changed() => break,
                            res = tokio::time::timeout(
                                Duration::from_secs(5),
                                promote_state.agent.reannounce_identity_lightweight(),
                            ) => {
                                match res {
                                    Ok(Ok(())) => {}
                                    Ok(Err(err)) => tracing::debug!(
                                        target: "x0x::auto_promote",
                                        error = %err,
                                        "post-promotion identity re-announcement failed"
                                    ),
                                    Err(_) => tracing::debug!(
                                        target: "x0x::auto_promote",
                                        "post-promotion identity re-announcement timed out"
                                    ),
                                }
                            }
                        }
                    }
                    x0x::gossip::AutoPromoteTransition::Demote => {
                        tracing::info!(
                            target: "x0x::auto_promote",
                            site_promoter_elected = census.site_promoter_elected,
                            "auto-demoted from bounded relay duty (lost global direct reachability or site-promoter election)"
                        );
                        tokio::select! {
                            _ = shutdown_rx.changed() => break,
                            res = tokio::time::timeout(
                                Duration::from_secs(5),
                                promote_state.agent.reannounce_identity_lightweight(),
                            ) => {
                                match res {
                                    Ok(Ok(())) => {}
                                    Ok(Err(err)) => tracing::debug!(
                                        target: "x0x::auto_promote",
                                        error = %err,
                                        "post-demotion identity re-announcement failed"
                                    ),
                                    Err(_) => tracing::debug!(
                                        target: "x0x::auto_promote",
                                        "post-demotion identity re-announcement timed out"
                                    ),
                                }
                            }
                        }
                    }
                    x0x::gossip::AutoPromoteTransition::None => {}
                }
            }
        }),
        ));
    }

    {
        let file_state = Arc::clone(&state);
        bg_tasks.push((
            "file_transfer_listener",
            spawn_built(move || async move {
                if let Err(e) = crate::fs_private::ensure_private_dir(&file_state.transfers_dir) {
                    tracing::error!("Failed to create transfers dir: {e}");
                }
                let mut rx = file_state.agent.subscribe_direct();
                loop {
                    let msg = tokio::select! {
                        biased;
                        () = file_state.shutdown_started.cancelled() => break,
                        msg = rx.recv() => msg,
                    };
                    let Some(msg) = msg else { break };
                    let Some((sender, file_msg)) = routes::decode_file_message(&msg) else {
                        continue;
                    };
                    handle_file_message(
                        &file_state,
                        sender,
                        Some(msg.machine_id),
                        file_msg,
                        msg.trust_decision,
                        msg.stranger_file_offer,
                    )
                    .await;
                }
            }),
        ));
    }

    routes::contacts::prune_announce_contacts_once(&state).await;

    bg_tasks.push((
        "call_listener",
        tokio::spawn(routes::calls::run_call_listener(Arc::clone(&state))),
    ));
    bg_tasks.push((
        "call_sweeper",
        tokio::spawn(routes::calls::run_call_sweeper(Arc::clone(&state))),
    ));
    bg_tasks.push((
        "left_group_sweeper",
        tokio::spawn(routes::named_groups::run_left_group_sweeper(Arc::clone(
            &state,
        ))),
    ));
    {
        let sweep_state = Arc::clone(&state);
        bg_tasks.push((
            "dm_requests_sweeper",
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(600));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                interval.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        () = sweep_state.shutdown_started.cancelled() => break,
                        _ = interval.tick() => {}
                    }
                    let store = Arc::clone(&sweep_state.dm_requests);
                    let now_ms = x0x::dm::now_unix_ms();
                    let _ = x0x::history::run_blocking(move || store.sweep_expired(now_ms)).await;
                }
            }),
        ));
    }

    bg_tasks.push((
        "join_result_listener",
        tokio::spawn(run_join_result_listener(
            Arc::clone(&state),
            state.agent.subscribe_direct(),
        )),
    ));

    bg_tasks.push((
        "received_report_listener",
        tokio::spawn(report::run_received_report_listener(Arc::clone(&state))),
    ));
    bg_tasks.push((
        "a2a_event_listener",
        tokio::spawn(a2a_events::run_a2a_event_listener(Arc::clone(&state))),
    ));

    {
        let welcome_state = Arc::clone(&state);
        bg_tasks.push((
            "welcome_blob_listener",
            spawn_built(move || async move {
                let mut rx = welcome_state.agent.subscribe_direct();
                loop {
                    let msg = tokio::select! {
                        biased;
                        () = welcome_state.shutdown_started.cancelled() => break,
                        msg = rx.recv() => msg,
                    };
                    let Some(msg) = msg else { break };
                    let Some((sender, welcome_msg)) =
                        routes::named_groups::decode_welcome_blob_message(&msg)
                    else {
                        continue;
                    };
                    tracing::debug!(
                        target: "treekem.trace",
                        stage = "direct_classified_welcome_blob",
                        sender = %hex::encode(msg.sender.as_bytes()),
                        len = msg.payload.len(),
                        verified = msg.verified,
                    );
                    dispatch_welcome_blob_message(&welcome_state, sender, welcome_msg).await;
                }
            }),
        ));
    }

    // Large named-group controls use a reference and an exact-byte pull.
    // The handler only dispatches bounded transfer tasks; this reader must
    // stay free to receive their fetches and chunks.
    {
        let control_state = Arc::clone(&state);
        bg_tasks.push((
            "control_blob_listener",
            spawn_built(move || async move {
                let mut rx = control_state.agent.subscribe_direct();
                loop {
                    let msg = tokio::select! {
                        biased;
                        () = control_state.shutdown_started.cancelled() => break,
                        msg = rx.recv() => msg,
                    };
                    let Some(msg) = msg else { break };
                    let Ok(control_msg) = crate::wire_compat::decode_json::<ControlBlobMessage>(
                        "ControlBlobMessage",
                        "control_blob_",
                        &msg.payload,
                    ) else {
                        continue;
                    };
                    handle_control_blob_message(
                        &control_state,
                        &msg.sender,
                        &msg.machine_id,
                        msg.verified,
                        control_msg,
                    )
                    .await;
                }
            }),
        ));
    }

    {
        let catchup_state = Arc::clone(&state);
        bg_tasks.push((
            "treekem_catchup_listener",
            spawn_built(move || async move {
                let mut rx = catchup_state.agent.subscribe_direct();
                loop {
                    let msg = tokio::select! {
                        biased;
                        () = catchup_state.shutdown_started.cancelled() => break,
                        msg = rx.recv() => msg,
                    };
                    let Some(msg) = msg else { break };
                    if !routes::named_groups::dispatch_treekem_catchup_message(
                        &catchup_state,
                        &msg.sender,
                        &msg.machine_id,
                        msg.verified,
                        &msg.payload,
                    )
                    .await
                    {
                        break;
                    }
                }
            }),
        ));
    }

    {
        let bootstrap_state = Arc::clone(&state);
        bg_tasks.push((
            "public_group_bootstrap_listener",
            spawn_built(move || async move {
                let mut rx = bootstrap_state.agent.subscribe_direct();
                loop {
                    let msg = tokio::select! {
                        biased;
                        () = bootstrap_state.shutdown_started.cancelled() => break,
                        msg = rx.recv() => msg,
                    };
                    let Some(msg) = msg else { break };
                    let Ok(bootstrap) =
                        serde_json::from_slice::<PublicGroupBootstrap>(&msg.payload)
                    else {
                        continue;
                    };
                    // Installing a group persists state and spawns listener tasks,
                    // so require the transport-verified AgentId→MachineId binding
                    // before the consent gate consults contact trust for `sender`.
                    if !msg.verified {
                        tracing::warn!(
                            sender = %hex::encode(msg.sender.as_bytes()),
                            "dropping signed-public group bootstrap from unverified direct sender"
                        );
                        continue;
                    }
                    tracing::debug!(
                        sender = %hex::encode(msg.sender.as_bytes()),
                        len = msg.payload.len(),
                        verified = msg.verified,
                        "direct classified signed-public group bootstrap"
                    );
                    let apply_state = Arc::clone(&bootstrap_state);
                    let sender = msg.sender;
                    let machine_id = msg.machine_id;
                    let admitted = bootstrap_state
                        .run_shielded(Box::pin(async move {
                            let _ = admit_public_group_bootstrap(
                                &apply_state,
                                sender,
                                Some(machine_id),
                                bootstrap,
                            )
                            .await;
                        }))
                        .await;
                    if admitted.is_none() {
                        break;
                    }
                }
            }),
        ));
    }

    // Install startup self-leave gates before this listener can schedule a
    // rekey. `startup_self_leave_rekey` clears the hold after the gates exist.
    routes::named_groups::self_leave_startup_hold_for_gate_install(&state);
    bg_tasks.push((
        "direct_metadata_listener",
        tokio::spawn(run_direct_metadata_listener(
            Arc::clone(&state),
            state.agent.subscribe_direct(),
        )),
    ));

    // ADR 0014 / ADR 0016: a self-leave that landed while this daemon was
    // offline still has the leaver's ratchet leaf. The lowest active admin
    // commits that removal only after each other active member reports the
    // same saved head, when one of them can still be ahead. The pass persists,
    // so it runs shielded (#1269): shutdown must not abort it between the
    // journal commit and the publish.
    {
        let rekey_state = Arc::clone(&state);
        bg_tasks.push((
            "startup_self_leave_rekey",
            spawn_built(move || async move {
                let shielded = Arc::clone(&rekey_state);
                let _ = rekey_state
                    .run_shielded(async move {
                        routes::named_groups::startup_self_leave_rekey(&shielded).await;
                    })
                    .await;
            }),
        ));
    }

    bg_tasks.push((
        "treekem_start_catchup",
        tokio::spawn(routes::named_groups::run_treekem_start_catchup(Arc::clone(
            &state,
        ))),
    ));
    bg_tasks.push((
        "rejoin_maintenance",
        tokio::spawn(routes::named_groups::run_rejoin_maintenance(Arc::clone(
            &state,
        ))),
    ));
    bg_tasks.push((
        "treekem_reconnect_catchup",
        tokio::spawn(routes::named_groups::run_treekem_reconnect_catchup(
            Arc::clone(&state),
        )),
    ));

    {
        let republish_state = Arc::clone(&state);
        bg_tasks.push((
            "republish_outstanding_keyless_seats",
            spawn_built(move || async move {
                routes::named_groups::republish_outstanding_keyless_seats(&republish_state).await;
            }),
        ));
    }

    // #2135: the removal-binding gate reads the sticky record, so it is
    // loaded before the workers that seal removals start.
    bg_tasks.push((
        "sticky_capabilities",
        sticky_capabilities::start(&state).await,
    ));
    bg_tasks.push((
        "revocation_eviction_worker",
        tokio::spawn(routes::named_groups::run_revocation_eviction_worker(
            Arc::clone(&state),
        )),
    ));

    bg_tasks.push((
        "group_recovery_worker",
        tokio::spawn(routes::named_groups::run_group_recovery_worker(Arc::clone(
            &state,
        ))),
    ));

    {
        let public_dm_state = Arc::clone(&state);
        bg_tasks.push((
            "group_public_dm_listener",
            spawn_built(move || async move {
                loop {
                    let typed = tokio::select! {
                        biased;
                        () = public_dm_state.shutdown_started.cancelled() => break,
                        typed = group_public_dm_rx.recv() => typed,
                    };
                    let Some(typed) = typed else { break };
                    let Some(payload) = typed.payload.strip_prefix(GROUP_PUBLIC_MESSAGE_DM_PREFIX)
                    else {
                        continue;
                    };

                    let Ok(msg) = crate::wire_compat::decode_group_public_message_wire(payload)
                    else {
                        tracing::debug!(
                            sender = %hex::encode(typed.sender.as_bytes()),
                            "typed group-public DM payload was not a GroupPublicMessage"
                        );
                        continue;
                    };
                    let group_id = msg.group_id.clone();
                    if !typed.verified {
                        reject_unverified_direct_public_message(
                            &public_dm_state.groups_diagnostics,
                            &group_id,
                            &hex::encode(typed.sender.as_bytes()),
                        );
                        continue;
                    }
                    tracing::debug!(
                        group_id = %group_id,
                        sender = %hex::encode(typed.sender.as_bytes()),
                        "direct-delivered public group message received"
                    );
                    ingest_public_message(&public_dm_state, msg, &group_id).await;
                }
            }),
        ));
    }

    {
        let relay_state = Arc::clone(&state);
        let local_agent_hex = hex::encode(relay_state.agent.agent_id().as_bytes());
        bg_tasks.push((
            "predecessor_relay_dm_listener",
            spawn_built(move || async move {
                loop {
                    let typed = tokio::select! {
                        biased;
                        () = relay_state.shutdown_started.cancelled() => break,
                        typed = predecessor_relay_dm_rx.recv() => typed,
                    };
                    let Some(typed) = typed else { break };
                    let apply_state = Arc::clone(&relay_state);
                    let local_agent_hex = local_agent_hex.clone();
                    let handled = relay_state
                        .run_shielded(Box::pin(async move {
                            handle_predecessor_relay_typed_payload(
                                &apply_state,
                                &local_agent_hex,
                                typed,
                            )
                            .await;
                        }))
                        .await;
                    if handled.is_none() {
                        break;
                    }
                }
            }),
        ));
    }

    {
        let kv_delta_state = Arc::clone(&state);
        bg_tasks.push((
            "kv_store_delta_dm_listener",
            spawn_built(move || async move {
                loop {
                    let typed = tokio::select! {
                        biased;
                        () = kv_delta_state.shutdown_started.cancelled() => break,
                        typed = kv_store_delta_dm_rx.recv() => typed,
                    };
                    let Some(typed) = typed else { break };
                    if !typed.verified {
                        continue;
                    }
                    let Some(payload) = typed.payload.strip_prefix(KV_STORE_DELTA_DM_PREFIX) else {
                        continue;
                    };
                    // #1041: the payload is BINCODE (a serde_json payload
                    // cannot carry the delta's PeerId-keyed maps). A JSON
                    // payload from an r1 sender is still accepted — the r1
                    // shape serialized only when it had no non-string keys.
                    let delta_msg = bincode::deserialize::<KvStoreDirectDelta>(payload)
                        .or_else(|_| serde_json::from_slice::<KvStoreDirectDelta>(payload));
                    let Ok(delta_msg) = delta_msg else {
                        tracing::debug!(
                            sender = %hex::encode(typed.sender.as_bytes()),
                            "typed kv-store DM payload was not a KvStoreDirectDelta"
                        );
                        continue;
                    };
                    let apply_state = Arc::clone(&kv_delta_state);
                    let sender = typed.sender;
                    let applied = kv_delta_state
                        .run_shielded(Box::pin(async move {
                            apply_direct_kv_store_delta(&apply_state, sender, delta_msg).await;
                        }))
                        .await;
                    if applied.is_none() {
                        break;
                    }
                }
            }),
        ));
    }

    {
        let relay_step_state = Arc::clone(&state);
        bg_tasks.push((
            "causal_relay_outbox",
            spawn_built(move || async move {
                let mut shutdown_rx = relay_step_state.shutdown_notify.subscribe();
                loop {
                    if *shutdown_rx.borrow() || relay_step_state.shutdown_started.is_cancelled() {
                        break;
                    }
                    let now_ms = now_millis_u64();
                    let next_deadline_ms = {
                        let outbox = relay_step_state.predecessor_relay_outbox.read().await;
                        outbox
                            .values()
                            .flatten()
                            .filter(|o| o.completed_at_ms.is_none())
                            .map(|o| o.next_retry_at_ms)
                            .min()
                    };
                    let sleep_dur = match next_deadline_ms {
                        Some(deadline) if deadline > now_ms => {
                            std::time::Duration::from_millis((deadline - now_ms).min(30_000))
                        }
                        _ => std::time::Duration::from_millis(500),
                    };
                    tokio::select! {
                        biased;
                        () = relay_step_state.shutdown_started.cancelled() => break,
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(sleep_dur) => {
                            causal_relay_step(&relay_step_state).await;
                        }
                    }
                }
            }),
        ));
    }

    {
        let offer_state = Arc::clone(&state);
        bg_tasks.push((
            "requester_offer_outbox",
            spawn_built(move || async move {
                let mut shutdown_rx = offer_state.shutdown_notify.subscribe();
                let mut adverts = offer_state
                    .agent
                    .capability_store()
                    .subscribe_obligation_adverts();
                loop {
                    if *shutdown_rx.borrow() || offer_state.shutdown_started.is_cancelled() {
                        break;
                    }
                    tokio::select! {
                        biased;
                        () = offer_state.shutdown_started.cancelled() => break,
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {
                            requester_offer_step(&offer_state).await;
                        }
                        advert = adverts.recv() => match advert {
                            Ok(authority) => {
                                if crate::server::routes::named_groups::nudge_requester_offers_for(&offer_state, &authority).await {
                                    requester_offer_step(&offer_state).await;
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                adverts = offer_state
                                    .agent
                                    .capability_store()
                                    .subscribe_obligation_adverts();
                                tokio::select! {
                                    biased;
                                    () = offer_state.shutdown_started.cancelled() => break,
                                    _ = shutdown_rx.changed() => break,
                                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                                }
                            }
                        },
                    }
                }
            }),
        ));
    }

    {
        use routes::direct_outbox::{
            forward_late_and_orphan_acks, run_direct_send_worker, AgentDirectSendTransport,
            DirectSendNow, DirectSendWake, LedgerReceipt,
        };
        use tokio::sync::broadcast::error::RecvError;
        let (wake_tx, wake_rx) = tokio::sync::mpsc::channel::<DirectSendWake>(256);
        let acks = state.agent.dm_inflight_acks();
        let orphan_acks = acks.subscribe_orphan_acks();
        let late_acks = acks.subscribe_late_acks();
        let ack_tx = wake_tx.clone();
        let orphan_shutdown = state.shutdown_started.clone();
        bg_tasks.push((
            "direct_send_orphan_acks",
            spawn_built(move || async move {
                forward_late_and_orphan_acks(orphan_acks, late_acks, ack_tx, orphan_shutdown).await;
            }),
        ));
        let mut adverts = state.agent.capability_store().subscribe_durable_adverts();
        let advert_tx = wake_tx.clone();
        let advert_shutdown = state.shutdown_started.clone();
        bg_tasks.push((
            "direct_send_adverts",
            spawn_built(move || async move {
                loop {
                    let recv = tokio::select! {
                        biased;
                        () = advert_shutdown.cancelled() => break,
                        recv = adverts.recv() => recv,
                    };
                    match recv {
                        Ok(recipient) => {
                            if advert_tx
                                .send(DirectSendWake::Advert(recipient))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(RecvError::Lagged(_)) => {}
                        Err(RecvError::Closed) => break,
                    }
                }
            }),
        ));
        if let Some(network) = state.agent.network() {
            let mut net_events = network.subscribe();
            let peer_tx = wake_tx.clone();
            let peer_shutdown = state.shutdown_started.clone();
            bg_tasks.push((
                "direct_send_peer_events",
                spawn_built(move || async move {
                    loop {
                        let recv = tokio::select! {
                            biased;
                            () = peer_shutdown.cancelled() => break,
                            recv = net_events.recv() => recv,
                        };
                        match recv {
                            Ok(x0x::network::NetworkEvent::PeerConnected { peer_id, .. }) => {
                                if peer_tx
                                    .send(DirectSendWake::PeerConnected(x0x::identity::MachineId(
                                        peer_id,
                                    )))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ok(_) | Err(RecvError::Lagged(_)) => {}
                            Err(RecvError::Closed) => break,
                        }
                    }
                }),
            ));
        } else {
            tracing::debug!(
                "direct-send worker: network unavailable, PeerConnected wakes disabled"
            );
        }
        match state.agent.subscribe_presence().await {
            Ok(mut presence_events) => {
                let presence_tx = wake_tx.clone();
                let presence_shutdown = state.shutdown_started.clone();
                bg_tasks.push((
                    "direct_send_presence_events",
                    spawn_built(move || async move {
                        loop {
                            let recv = tokio::select! {
                                biased;
                                () = presence_shutdown.cancelled() => break,
                                recv = presence_events.recv() => recv,
                            };
                            match recv {
                                Ok(x0x::presence::PresenceEvent::AgentOnline {
                                    agent_id, ..
                                }) => {
                                    if presence_tx
                                        .send(DirectSendWake::AgentOnline(agent_id))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                Ok(x0x::presence::PresenceEvent::AgentOffline { .. })
                                | Err(RecvError::Lagged(_)) => {}
                                Err(RecvError::Closed) => break,
                            }
                        }
                    }),
                ));
            }
            Err(error) => {
                tracing::debug!(
                    %error,
                    "direct-send worker: presence subscription unavailable, AgentOnline wakes disabled"
                );
            }
        }
        {
            let mut resume_events = state.agent.subscribe_network_resume();
            state
                .agent
                .spawn_network_resume_watcher(x0x::connect::resume::NetworkResumeConfig {
                    resume_detect_jump_secs: config.network.resume_detect_jump_secs,
                    interface_poll_secs: config.network.interface_poll_secs,
                    debounce: x0x::connect::resume::DEFAULT_RESUME_DEBOUNCE,
                    resume_sweep_cooldown_secs: config.network.resume_sweep_cooldown_secs,
                });
            let resume_wake_tx = wake_tx.clone();
            let resume_broadcast_tx = state.broadcast_tx.clone();
            let resume_shutdown = state.shutdown_started.clone();
            bg_tasks.push((
                "network_resume_events",
                spawn_built(move || async move {
                    loop {
                        let recv = tokio::select! {
                            biased;
                            () = resume_shutdown.cancelled() => break,
                            recv = resume_events.recv() => recv,
                        };
                        match recv {
                            Ok(event) => {
                                let _ = resume_broadcast_tx
                                    .send(system_events::network_resume_event(event));
                                if resume_wake_tx
                                    .send(DirectSendWake::SystemResume)
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(RecvError::Lagged(_)) => {}
                            Err(RecvError::Closed) => break,
                        }
                    }
                }),
            ));
        }
        drop(wake_tx);
        let send_state = Arc::clone(&state);
        bg_tasks.push((
            "direct_send_worker",
            spawn_built(move || async move {
                let mut shutdown_rx = send_state.shutdown_notify.subscribe();
                let worker_shutdown = send_state.shutdown_started.clone();
                let transport = AgentDirectSendTransport(send_state.as_ref());
                let ledger = |request_id: &[u8; 16]| LedgerReceipt::of(&acks, request_id);
                run_direct_send_worker(
                    &send_state.direct_send_outbox,
                    &ledger,
                    &transport,
                    &DirectSendNow::current,
                    wake_rx,
                    async move {
                        if *shutdown_rx.borrow() || worker_shutdown.is_cancelled() {
                            return;
                        }
                        tokio::select! {
                            biased;
                            () = worker_shutdown.cancelled() => {}
                            _ = shutdown_rx.changed() => {}
                        }
                    },
                )
                .await;
            }),
        ));
    }

    {
        let bootstrap_state = Arc::clone(&state);
        bg_tasks.push((
            "public_group_bootstrap_dm_listener",
            spawn_built(move || async move {
                loop {
                    let typed = tokio::select! {
                        biased;
                        () = bootstrap_state.shutdown_started.cancelled() => break,
                        typed = public_group_bootstrap_dm_rx.recv() => typed,
                    };
                    let Some(typed) = typed else { break };
                    let apply_state = Arc::clone(&bootstrap_state);
                    let admitted = bootstrap_state
                        .run_shielded(Box::pin(async move {
                            handle_public_group_bootstrap_typed_payload(&apply_state, typed).await;
                        }))
                        .await;
                    if admitted.is_none() {
                        break;
                    }
                }
            }),
        ));
    }

    {
        let grant_state = Arc::clone(&state);
        bg_tasks.push((
            "share_grant_dm_listener",
            spawn_built(move || async move {
                loop {
                    let typed = tokio::select! {
                        biased;
                        () = grant_state.shutdown_started.cancelled() => break,
                        typed = share_grant_dm_rx.recv() => typed,
                    };
                    let Some(typed) = typed else { break };
                    let _ = dispatch_share_grant_typed(&grant_state, typed).await;
                }
            }),
        ));
    }

    {
        let push_agent = Arc::clone(&agent);
        let push_shutdown = state.shutdown_started.clone();
        bg_tasks.push((
            "revocation_push_dm_listener",
            spawn_built(move || async move {
                let limiter = tokio::sync::Mutex::new(x0x::revocation_push::PushRateLimiter::new());
                loop {
                    let typed = tokio::select! {
                        biased;
                        () = push_shutdown.cancelled() => break,
                        typed = revocation_push_dm_rx.recv() => typed,
                    };
                    let Some(typed) = typed else { break };
                    let _ = push_agent
                        .handle_grant_revocation_push_delivery(&limiter, typed)
                        .await;
                }
            }),
        ));
    }

    bg_tasks.extend(connect_requests::spawn(
        &state,
        connect_request_dm_rx,
        connect_accept_dm_rx,
    ));

    if advertise_cert_disclosure {
        bg_tasks.push(disclosure::spawn(&state, cert_disclosure_dm_rx));
    }

    bg_tasks.push((
        "data_read_consumer",
        tokio::spawn(crate::server::data_read::run_data_read_consumer(
            Arc::clone(&state),
            data_read_dm_rx,
        )),
    ));

    {
        let wire_v4_agent = Arc::clone(&agent);
        let wire_v4_shutdown = state.shutdown_started.clone();
        bg_tasks.push((
            "wire_v4_dm_listener",
            spawn_built(move || async move {
                let receiver = x0x::wire_v4::WireV4Receiver::default();
                loop {
                    let typed = tokio::select! {
                        biased;
                        () = wire_v4_shutdown.cancelled() => break,
                        typed = wire_v4_dm_rx.recv() => typed,
                    };
                    let Some(typed) = typed else { break };
                    let sender = typed.sender;
                    if let Err(err) = wire_v4_agent
                        .handle_wire_v4_typed_delivery(&receiver, typed)
                        .await
                    {
                        tracing::debug!(
                            sender = %hex::encode(sender.as_bytes()),
                            %err,
                            "wire v4 typed DM delivery rejected"
                        );
                    }
                }
            }),
        ));
    }

    {
        const LEAF_DIRECT_SEND_TIMEOUT: Duration = Duration::from_secs(5);
        const LEAF_CONCURRENT_SENDS: usize = 16;

        let leaf_agent = Arc::clone(&agent);
        let leaf_shutdown = state.shutdown_started.clone();
        let leaf_handle = Arc::clone(&state.leaf_protocol);
        let leaf_registry = Arc::clone(&leaf_handle.registry);
        let leaf_metrics = Arc::clone(&leaf_handle.metrics);
        let leaf_not_full_cooldown = Arc::new(std::sync::Mutex::new(
            x0x::leaf_protocol::NotFullRelayCooldown::new(),
        ));
        let leaf_preverify_limiter = Arc::new(std::sync::Mutex::new(
            x0x::leaf_protocol::PreVerifyLightPushLimiter::new(),
        ));

        let control_send_sem = Arc::new(tokio::sync::Semaphore::new(LEAF_CONCURRENT_SENDS));
        let push_send_sem = Arc::new(tokio::sync::Semaphore::new(LEAF_CONCURRENT_SENDS));

        let spawn_control_send = |send_agent: Arc<x0x::Agent>,
                                  sem: Arc<tokio::sync::Semaphore>,
                                  target: x0x::identity::AgentId,
                                  bytes: Vec<u8>|
         -> bool {
            let Ok(permit) = sem.try_acquire_owned() else {
                tracing::debug!(
                    target_agent = %hex::encode(target.as_bytes()),
                    "leaf protocol control send semaphore saturated, dropping frame"
                );
                return false;
            };
            tokio::spawn(async move {
                let _permit = permit;
                let _ = tokio::time::timeout(
                    LEAF_DIRECT_SEND_TIMEOUT,
                    send_agent.send_direct(&target, bytes),
                )
                .await;
            });
            true
        };

        let (leaf_tap_tx, mut leaf_tap_rx) =
            tokio::sync::mpsc::channel::<([u8; 32], bytes::Bytes, Option<x0x::identity::AgentId>)>(
                256,
            );

        {
            let tap_agent = Arc::clone(&leaf_agent);
            let tap_install_tx = leaf_tap_tx.clone();
            let tap_dropped = Arc::clone(&leaf_metrics.push_dropped_full);
            let tap_has_subs = Arc::clone(&leaf_handle.has_leaf_subscribers);
            let tap_registry = Arc::clone(&leaf_registry);
            let tap_metrics = Arc::clone(&leaf_metrics);
            let tap_sem = Arc::clone(&push_send_sem);
            let tap_shutdown = leaf_shutdown.clone();
            bg_tasks.push((
                "leaf_push_tap",
                spawn_built(move || async move {
                    let mut tap_installed = false;
                    for _ in 0..60 {
                        if let Some(pubsub) = tap_agent.pubsub() {
                            pubsub.install_leaf_push_tap(tap_install_tx, tap_dropped, tap_has_subs);
                            tap_installed = true;
                            break;
                        }
                        tokio::select! {
                            biased;
                            () = tap_shutdown.cancelled() => return,
                            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                        }
                    }
                    if !tap_installed {
                        tracing::warn!("leaf push tap skipped: pubsub not ready within 30s");
                    }
                    loop {
                        let item = tokio::select! {
                            biased;
                            () = tap_shutdown.cancelled() => break,
                            item = leaf_tap_rx.recv() => item,
                        };
                        let Some((topic_id, payload, exclude_sender)) = item else {
                            break;
                        };
                        let participation = tap_agent
                            .pubsub()
                            .map(|ps| ps.participation())
                            .unwrap_or(x0x::gossip::ParticipationMode::Leaf);
                        if participation != x0x::gossip::ParticipationMode::Full {
                            continue;
                        }
                        if tap_agent
                            .pubsub()
                            .is_some_and(|ps| ps.withholds_from_leaf_filter(&topic_id))
                        {
                            tap_metrics
                                .push_skipped_by_reason
                                .withheld_by_roster
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            continue;
                        }
                        let now = std::time::Instant::now();
                        let leaves: Vec<_> = tap_registry
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .matching_leaves(&topic_id, now)
                            .into_iter()
                            .filter(|leaf| exclude_sender != Some(*leaf))
                            .collect();
                        if leaves.is_empty() {
                            continue;
                        }
                        let push_frame = x0x::leaf_protocol::LeafFilterMessage::Push {
                            topic_id,
                            payload: payload.to_vec(),
                        };
                        let encoded = match push_frame.encode() {
                            Ok(b) => b,
                            Err(err) => {
                                let count = leaves.len() as u64;
                                tap_metrics
                                    .push_dropped_full
                                    .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
                                if matches!(
                                    err,
                                    x0x::leaf_protocol::LeafProtocolError::FrameTooLarge(_)
                                ) {
                                    tap_metrics
                                        .push_skipped_by_reason
                                        .oversize
                                        .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
                                }
                                continue;
                            }
                        };
                        for leaf in leaves {
                            let Ok(permit) = Arc::clone(&tap_sem).try_acquire_owned() else {
                                tap_metrics
                                    .push_dropped_full
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                tap_metrics
                                    .push_skipped_by_reason
                                    .semaphore_full
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                continue;
                            };
                            let send_agent = Arc::clone(&tap_agent);
                            let send_metrics = Arc::clone(&tap_metrics);
                            let frame = encoded.clone();
                            tokio::spawn(async move {
                                use x0x::leaf_protocol::LeafPushSendOutcome;
                                let _permit = permit;
                                let counter = match tokio::time::timeout(
                                    LEAF_DIRECT_SEND_TIMEOUT,
                                    send_agent.send_leaf_filter_push(&leaf, frame),
                                )
                                .await
                                {
                                    Ok(LeafPushSendOutcome::Sent) => &send_metrics.push_forwarded,
                                    Ok(LeafPushSendOutcome::NoDirectConnection) => {
                                        &send_metrics.push_skipped_no_direct
                                    }
                                    Ok(_) | Err(_) => &send_metrics.push_send_failed,
                                };
                                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            });
                        }
                    }
                }),
            ));
        }

        let handler_agent = Arc::clone(&leaf_agent);
        let handler_handle = Arc::clone(&leaf_handle);
        let handler_cooldown = Arc::clone(&leaf_not_full_cooldown);
        let handler_preverify = Arc::clone(&leaf_preverify_limiter);
        let handler_control_sem = Arc::clone(&control_send_sem);
        let handler_tap_tx = leaf_tap_tx;
        let handler_shutdown = leaf_shutdown.clone();
        bg_tasks.push((
            "leaf_protocol_dm_listener",
            spawn_built(move || async move {
                loop {
                    let typed = tokio::select! {
                        biased;
                        () = handler_shutdown.cancelled() => break,
                        typed = leaf_protocol_dm_rx.recv() => typed,
                    };
                    let Some(typed) = typed else { break };
                    let sender = typed.sender;
                    let pubsub = handler_agent.pubsub();
                    if let Some(reply) = handle_leaf_protocol_inbound(
                        sender,
                        &typed.payload,
                        pubsub.as_deref(),
                        &handler_handle,
                        &handler_cooldown,
                        &handler_preverify,
                        &handler_tap_tx,
                        std::time::Instant::now(),
                    )
                    .await
                    {
                        let _ = spawn_control_send(
                            Arc::clone(&handler_agent),
                            Arc::clone(&handler_control_sem),
                            sender,
                            reply,
                        );
                    }
                }
            }),
        ));

        let maint_agent = Arc::clone(&leaf_agent);
        let maint_handle = Arc::clone(&leaf_handle);
        let maint_cooldown = Arc::clone(&leaf_not_full_cooldown);
        let maint_control_sem = Arc::clone(&control_send_sem);
        let maint_shutdown = leaf_shutdown.clone();
        let maint_request_counter = std::sync::atomic::AtomicU64::new(1);
        bg_tasks.push((
            "leaf_maintenance",
            spawn_built(move || async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(30));
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = maint_shutdown.cancelled() => break,
                        _ = ticker.tick() => {}
                    }
                    let now = std::time::Instant::now();
                    let Some(pubsub) = maint_agent.pubsub() else {
                        continue;
                    };
                    let participation = pubsub.participation();
                    let connected = maint_agent.connected_agents().await;
                    let subscribed_topics = pubsub.leaf_filter_topic_ids();
                    let eligible_relays = if participation == x0x::gossip::ParticipationMode::Leaf
                        && !connected.is_empty()
                    {
                        collect_eligible_leaf_relays(&maint_agent, &connected).await
                    } else {
                        std::collections::HashSet::new()
                    };
                    let cap_store = maint_agent.capability_store();
                    let planned = plan_leaf_maintenance_ops(
                        participation,
                        &subscribed_topics,
                        &connected,
                        |id| {
                            cap_store.lookup_binding(id).is_some_and(|b| {
                                b.capabilities
                                    .application_registry
                                    .supports(x0x::dm::CapabilityRegistry::LEAF_FILTER_LIGHTPUSH_V1)
                            })
                        },
                        |id| eligible_relays.contains(id),
                        &maint_handle,
                        &maint_cooldown,
                        &maint_request_counter,
                        now,
                    );
                    for (relay, pending_req_id, bytes) in planned {
                        if !spawn_control_send(
                            Arc::clone(&maint_agent),
                            Arc::clone(&maint_control_sem),
                            relay,
                            bytes,
                        ) {
                            if let Some(req_id) = pending_req_id {
                                maint_handle
                                    .client
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .cancel_pending_request(req_id);
                            }
                        }
                    }
                }
            }),
        ));
    }

    {
        let gui_show_state = Arc::clone(&state);
        bg_tasks.push((
            "gui_show_dm_listener",
            spawn_built(move || async move {
                loop {
                    let typed = tokio::select! {
                        biased;
                        () = gui_show_state.shutdown_started.cancelled() => break,
                        typed = gui_show_dm_rx.recv() => typed,
                    };
                    let Some(typed) = typed else { break };
                    crate::server::gui_show_remote::handle_gui_show_typed(&gui_show_state, typed)
                        .await;
                }
            }),
        ));
    }

    if let Some(grant_outbox) = agent.share_grant_outbox() {
        let grant_agent = Arc::clone(&agent);
        let grant_events = Arc::clone(&state);
        let mut shutdown_rx = state.shutdown_notify.subscribe();
        bg_tasks.push((
            "share_grant_outbox",
            spawn_built(move || async move {
                let mut adverts = grant_agent
                    .capability_store()
                    .subscribe_obligation_adverts();
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = grant_outbox.notified() => {}
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                        advert = adverts.recv() => match advert {
                            Ok(recipient) => {
                                grant_agent.nudge_share_grant_outbox_for_agent(&recipient);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                adverts = grant_agent
                                    .capability_store()
                                    .subscribe_obligation_adverts();
                                tokio::time::sleep(Duration::from_secs(5)).await;
                            }
                        },
                    }
                    if let Some(report) = grant_agent.share_grant_outbox_step().await {
                        for refused in &report.refused {
                            routes::emit_grant_refused(&grant_events, refused);
                        }
                    }
                }
            }),
        ));
        if let Some(network) = agent.network() {
            let mut events = network.subscribe();
            let nudge_agent = Arc::clone(&agent);
            let mut shutdown_rx = state.shutdown_notify.subscribe();
            bg_tasks.push((
                "share_grant_peer_nudge",
                spawn_built(move || async move {
                    loop {
                        tokio::select! {
                            _ = shutdown_rx.changed() => break,
                            event = events.recv() => match event {
                                Ok(x0x::network::NetworkEvent::PeerConnected { peer_id, .. }) => {
                                    let machine = x0x::identity::MachineId(peer_id);
                                    nudge_agent.nudge_share_grant_outbox_for_machine(&machine).await;
                                }
                                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                            },
                        }
                    }
                }),
            ));
        }
    }

    {
        let nudge_state = Arc::clone(&state);
        let network_events = state.agent.network().map(|network| network.subscribe());
        let presence_events = state.agent.subscribe_presence().await.ok();
        bg_tasks.push((
            "public_group_bootstrap_reconnect_nudge",
            spawn_built(move || {
                run_public_group_bootstrap_reconnect_nudges(
                    nudge_state,
                    network_events,
                    presence_events,
                )
            }),
        ));
        let bootstrap_state = Arc::clone(&state);
        bg_tasks.push((
            "public_group_bootstrap_outbox",
            spawn_built(move || async move {
                let mut shutdown_rx = bootstrap_state.shutdown_notify.subscribe();
                loop {
                    if *shutdown_rx.borrow() || bootstrap_state.shutdown_started.is_cancelled() {
                        break;
                    }
                    tokio::select! {
                        biased;
                        () = bootstrap_state.shutdown_started.cancelled() => break,
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {
                            // #1288: the step persists the outbox around its send.
                            // Run that pass shielded so the drain awaits the
                            // write. `None` means admission has closed.
                            let step_state = Arc::clone(&bootstrap_state);
                            if bootstrap_state
                                .run_shielded(async move {
                                    public_group_bootstrap_outbox_step(&step_state).await;
                                })
                                .await
                                .is_none()
                            {
                                break;
                            }
                        }
                    }
                }
            }),
        ));
    }

    if let Some(ref webhooks) = state.webhook_service {
        webhooks.start(Arc::clone(&state)).await;
    }

    bg_tasks.push((
        "harness_supervisor",
        harness_supervisor::spawn_harness_supervisor(
            Arc::clone(&state),
            Arc::clone(&state.harness_registry),
        ),
    ));

    bg_tasks.push((
        "dm_request_notifier",
        harness_supervisor::spawn_dm_request_notifier(
            Arc::clone(&state),
            Arc::clone(&state.harness_registry),
        ),
    ));

    let app = build_api_router(&state);
    // Before either the local socket or TCP listener can serve a request.
    // A `/health` success cannot precede this line, so a child log can show
    // whether SIGTERM was registered first.
    record_startup_diagnostic("http server accepting");
    if let Some(ref api) = local_api {
        api.publish_router(app.clone());
    }

    // Lifecycle: a CancellationToken drives library-initiated shutdown
    // (ServerHandle::shutdown / Drop). The mpsc `/shutdown` HTTP path still
    // works — the supervisor selects on both. Ctrl-C is deliberately NOT
    // handled here: a library must not steal the host's signal. The daemon
    // binary installs its own Ctrl-C handler around `ServerHandle::wait`.
    let cancel = tokio_util::sync::CancellationToken::new();
    let supervisor_cancel = cancel.clone();
    #[cfg(test)]
    let test_state = Arc::downgrade(&state);
    #[cfg(test)]
    let test_router = app.clone();

    // Fields drop in declaration order so `local_api` always unlinks `api.sock`
    // while the instance locks are still held, even if the supervisor future is
    // dropped before its first poll.
    struct InstanceGuards {
        local_api: Option<local_api::LocalApi>,
        _identity_lock: Option<instance_lock::InstanceLock>,
        _instance_lock: instance_lock::InstanceLock,
    }
    impl Drop for InstanceGuards {
        fn drop(&mut self) {
            // Unlink `api.sock` while the locks are still held, and force
            // Rust 2021 closures to capture the whole struct.
            std::mem::drop(self.local_api.take());
        }
    }
    let guards = InstanceGuards {
        local_api,
        _identity_lock: identity_lock,
        _instance_lock: instance_lock,
    };

    let task = spawn_built(move || async move {
        // #645: the single-instance guards live HERE, in the supervisor
        // task — not in the ServerHandle. Dropping the handle cancels this
        // task, but the locks are only released once it has finished
        // draining, so an embedded caller that drops and immediately
        // re-serves the same data/identity dirs is refused rather than
        // overlapping two servers on them.
        let mut guards = guards;
        let mut server_shutdown_rx = state.shutdown_notify.subscribe();
        let mut server = spawn_built(move || async move {
            // Served with connect info so handlers can read the real peer
            // address (`ConnectInfo<SocketAddr>`) — the /health detail gate
            // decides loopback from it (David's 20 Oct 2026 ruling on
            // #1480 Finding 3). Proxy headers are never consulted.
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = server_shutdown_rx.changed().await;
            })
            .await
        });

        let mut server_result: Option<anyhow::Result<()>> = None;
        tokio::select! {
            _ = supervisor_cancel.cancelled() => {
                tracing::info!("Received shutdown request (cancellation)");
            }
            _ = shutdown_rx.recv() => {
                tracing::info!("Received API shutdown request");
            }
            res = &mut server => {
                server_result = Some(match res {
                    Ok(Ok(())) => {
                        tracing::info!("API server task ended on its own");
                        Ok(())
                    }
                    Ok(Err(e)) => {
                        tracing::error!("API server exited with error: {e}");
                        Err(anyhow::Error::new(e).context("API server error"))
                    }
                    Err(e) => {
                        tracing::error!("API server task failed: {e}");
                        Err(anyhow::Error::new(e).context("API server task failed"))
                    }
                });
            }
        }

        let _ = state.shutdown_notify.send(true);

        let drain_tcp = async move {
            match server_result {
                Some(res) => (res, true),
                None => drain_http_server(server).await,
            }
        };
        let (server_result, _http_drained) =
            drain_tcp_and_local_http(drain_tcp, guards.local_api.as_mut()).await;

        // Fix C (Issue #110 Phase 2 + 2b): tear down the server-owned tasks, the
        // ExecService loops, the Agent listeners, and the QUIC node so that when
        // this supervisor returns, the HTTP/SSE server, the server-owned
        // background tasks, the ExecService loops, the Agent-internal listeners,
        // the gossip runtime, and the QUIC NetworkNode are all stopped/closed.
        //
        // 0. `ExecService::shutdown()` first (issue #116): stop the exec inbound,
        //    peer-lifecycle, and session-idle loops while the Agent transport is
        //    still alive, so in-flight sessions can cancel cleanly before the
        //    network goes away.
        state.exec_service.shutdown().await;
        if let Some(forwarder) = &state.forward_service {
            // Drain add/remove/restore before cancelling listeners. A
            // transaction still inside bind publishes its accept loop
            // before it returns; the release below then waits for that
            // socket to drop. A bind that resumes after this cancel is
            // refused.
            forwarder.shutdown_and_release().await;
        }
        if let Some(socks) = &state.socks_service {
            socks.shutdown_and_wait().await;
        }
        if let Some(webhooks) = &state.webhook_service {
            webhooks.shutdown_and_wait().await;
        }
        // 1. `Agent::begin_shutdown()` (issue #116 Codex finding 1): cancel the
        //    Agent's shutdown token and close its tracked-task registry NOW,
        //    BEFORE draining the server bg_tasks. A still-bootstrapping
        //    `join_network` is one of those bg_tasks; cancelling first makes its
        //    in-flight `start_identity_heartbeat`/`start_discovery_cache_reaper`/
        //    presence-start/`start_capability_advert_service`/delayed-reannounce
        //    no-op (each checks `is_cancelled()` under its handle lock), so it
        //    cannot leak a dedicated-handle service past Agent shutdown.
        state.agent.begin_shutdown();
        // 2. Grace-await then abort every server background task, INCLUDING
        //    join_network. Tasks tracked in the AppState handle maps (metadata /
        //    public-message / directory shard listeners spawned at startup AND
        //    by request handlers) are included so nothing leaks. The grace
        //    window is a single bounded 2s budget across all tasks (not 2s each)
        //    so shutdown stays prompt regardless of task count; any task still
        //    running after the window is aborted. A cancelled/aborted task
        //    returns a `JoinError`; that is expected, never unwrap it. Draining
        //    here (after begin_shutdown, before Agent shutdown) guarantees
        //    join_network has fully stopped before the Agent stops are run.
        let _server_tasks_finished = drain_server_tasks_labeled(&state, bg_tasks).await;
        let backfill_release_incomplete = ws::backfill_release_incomplete(&state.ws_outbound_stats);
        // 3. Now that join_network is stopped (and the token cancelled so any
        //    in-flight start_* no-ops), tear the Agent down: stop heartbeat /
        //    reaper / DM-inbox / advert / presence, drain the Agent's own
        //    tracked listener tasks, shut down the gossip runtime, and use the
        //    typed QUIC shutdown path. A successful result proves ant-quic
        //    released its socket; a failure is returned only after the rest of
        //    this supervisor cleanup completes.
        // #1288: a backfill still inside `Store::query` holds the connection
        // mutex. This await drains the history writer. The writer's join is
        // the drain grace, not an open-ended thread join: a write waiting on
        // that mutex stays on the writer thread, and the await returns.
        let agent_shutdown_result = state.agent.try_shutdown().await;
        // A writer blocked in SQLite past the drain grace is not a finished
        // shutdown, even when no WebSocket backfill is outstanding. The
        // thread stays in custody and still holds `history.db`. Read the
        // flag before dropping `state`: the agent's history handle shares it
        // with the writer that just timed out.
        let writer_shutdown_incomplete = state
            .agent
            .history()
            .is_some_and(|history| history.writer_shutdown_incomplete());

        let _ = crate::w3h_inline::fs::remove_file(&port_file).await;
        std::mem::drop(guards.local_api.take());

        // #661 r2: drop the captured AppState NOW, as the last statement,
        // instead of leaving it to generator teardown. `state` holds the
        // Agent, whose `history_handle` (and the DM-inbox clones) keep an
        // `Arc<Store>` — the exclusive SQLite connection — open. As a task
        // *capture*, `state` would otherwise drop only when the runtime
        // tears the completed generator down, AFTER this body's locals —
        // including the instance locks above — have already released. A
        // restart that wins the lock in that gap would then fail its
        // `history.db` open. With the drain having joined/aborted every
        // server and agent task above, this is typically the last
        // `Arc<AppState>`, so the Agent (and its exclusive handles) is
        // destroyed here, deterministically BEFORE the locks drop. If some
        // leaked holder outlives the drain, this degrades to the previous
        // behaviour rather than anything worse.
        std::mem::drop(state);
        tracing::info!("Shutdown complete");
        let server_result = if writer_shutdown_incomplete {
            let writer = anyhow::anyhow!(
                "history writer still owns the store after the shutdown grace; the write was left running"
            );
            Err(match server_result {
                Ok(()) => writer,
                Err(server) => server.context(format!("history writer also remained: {writer}")),
            })
        } else {
            server_result
        };
        let server_result = if backfill_release_incomplete {
            let backfill = anyhow::anyhow!(
                "websocket history backfill still owns the store after the shutdown grace; the read was left running"
            );
            Err(match server_result {
                Ok(()) => backfill,
                Err(server) => server.context(format!(
                    "websocket history backfill also remained: {backfill}"
                )),
            })
        } else {
            server_result
        };
        let result = combine_server_shutdown_results(server_result, agent_shutdown_result);
        #[cfg(any(unix, windows))]
        if let Some(owner) = &upgrade_flush {
            owner
                .finish(
                    &result,
                    _server_tasks_finished && _http_drained,
                    &supervisor_cancel,
                )
                .await;
        }
        result
    });

    Ok(ServerHandle {
        local_addr: actual_api_addr,
        cancel,
        acl_admin,
        task: Some(task),
        #[cfg(test)]
        test_state,
        #[cfg(test)]
        test_router,
    })
}

/// The daemon API router: every route, the body limit, CORS and the auth
/// layer.
///
/// #2083: built out of line so the temporaries of the route chain (one
/// `MethodRouter` and handler value per route, each with its own slot in an
/// unoptimised build) live in this short frame and not in the frame of the
/// [`serve_with_options`] future's `poll`.
#[inline(never)]
fn build_api_router(state: &Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/status", get(status))
        .route("/routes", get(routes::list_routes))
        .route("/agent", get(agent_info))
        .route("/introduction", get(introduction))
        .route("/agent/card", get(get_agent_card))
        .route("/onboard", get(get_onboard))
        .route("/sync/devices", get(get_sync_devices))
        .route("/sync/devices/enroll", post(enroll_device))
        .route(
            "/sync/devices/:machine_id",
            axum::routing::delete(unenroll_device),
        )
        .route("/profile", get(get_profile).put(update_profile))
        .route("/home", get(routes::home::get_home))
        .route("/home/rename", post(routes::home::rename_home))
        .route("/home/seat", post(routes::home::seat_home))
        .route("/owner/agents", get(owner_agents))
        .route("/owner/machines", get(owner_machines))
        .route("/owner/agents/issue", post(owner_agents_issue))
        .route("/owner/agents/:id", delete(owner_agents_revoke))
        .route("/owner/devices/:machine_id/lose", post(owner_device_lose))
        .route(
            "/owner/riders",
            post(owner_riders_issue).get(owner_riders_list),
        )
        .route("/owner/riders/:id", delete(owner_riders_revoke))
        .route(
            "/owner/riders/:id/vetoes",
            delete(owner_riders_clear_vetoes),
        )
        .route(
            "/owner/groups/:id/recovery-mandate",
            post(owner_group_recovery_mandate),
        )
        .route("/.well-known/agent-card.json", get(get_a2a_agent_card))
        .route("/agent/card/import", post(import_agent_card))
        .route("/agent/sign", post(agent_sign))
        .route("/agent/verify", post(agent_verify))
        .route("/identity/revoke", post(identity_revoke))
        .route("/agent/move", post(routes::agent_move_authorize))
        .route("/agent/move/export", post(routes::agent_move_export))
        .route("/agent/move/import", post(routes::agent_move_import))
        .route("/agent/move/activate", post(routes::agent_move_activate))
        .route("/agent/move/abort", post(routes::agent_move_abort))
        .route("/agent/move/retire", post(routes::agent_move_retire))
        .route("/agent/moves", get(routes::agent_moves))
        .route("/owner/placement", get(routes::owner_placement))
        .route(
            "/owner/agents/:id/placement",
            get(routes::owner_agent_placement),
        )
        .route("/identity/revocations", get(identity_revocations))
        .route(
            "/identity/user-key/commitment",
            post(routes::user_key_commitment),
        )
        .route("/identity/user-key/rotate", post(routes::user_key_rotate))
        .route("/identity/user-key/recover", post(routes::user_key_recover))
        .route("/identity/user-key/revoke", post(routes::user_key_revoke))
        .route("/users/:user_id/lineage", get(routes::user_lineage))
        .route(
            "/owner/agents/:id/succeed",
            post(routes::owner_agent_succeed),
        )
        .route("/agents/:agent_id/lineage", get(routes::agent_lineage))
        .route("/announce", post(announce_identity))
        .route("/peers", get(peers))
        .route("/network/status", get(network_status))
        .route("/publish", post(publish))
        .route("/subscribe", post(subscribe))
        .route("/subscribe/:id", delete(unsubscribe))
        .route("/events", get(events_sse))
        .route("/presence", get(presence))
        .route("/presence/online", get(presence_online))
        .route("/presence/foaf", get(presence_foaf))
        .route("/presence/find/:id", get(presence_find))
        .route("/presence/status/:id", get(presence_status))
        .route("/presence/events", get(presence_events))
        .route("/agents/discovered", get(discovered_agents))
        .route("/agents/discovered/:agent_id", get(discovered_agent))
        .route("/agents/:agent_id/machine", get(machine_for_agent_handler))
        .route("/machines/discovered", get(discovered_machines))
        .route("/machines/discovered/:machine_id", get(discovered_machine))
        .route("/machines/connect", post(connect_machine))
        .route("/users/:user_id/agents", get(agents_by_user_handler))
        .route("/users/:user_id/machines", get(machines_by_user_handler))
        .route("/agent/user-id", get(agent_user_id_handler))
        .route(
            "/agent/user-id",
            post(routes::identity::create_agent_user_id),
        )
        .route("/contacts", get(list_contacts))
        .route("/contacts", post(add_contact))
        .route("/contacts/trust", post(quick_trust))
        .route("/contacts/prune", post(prune_contacts))
        .route("/contacts/:agent_id", patch(update_contact))
        .route("/contacts/:agent_id", delete(delete_contact))
        .route(
            "/contacts/:agent_id/machines",
            get(list_machines).post(add_machine),
        )
        .route(
            "/contacts/:agent_id/machines/:machine_id",
            delete(delete_machine),
        )
        .route("/task-lists", get(list_task_lists))
        .route("/task-lists", post(create_task_list))
        .route("/task-lists/:id", delete(delete_task_list))
        .route("/task-lists/:id/tasks", get(list_tasks))
        .route("/task-lists/:id/tasks", post(add_task))
        .route("/task-lists/:id/tasks/:tid", patch(update_task))
        .route("/groups", post(create_named_group))
        .route("/groups", get(list_named_groups))
        .route("/groups/discover", get(discover_groups))
        .route("/groups/discover/nearby", get(discover_groups_nearby))
        .route(
            "/groups/discover/subscriptions",
            get(list_discovery_subscriptions),
        )
        .route(
            "/groups/discover/subscribe",
            post(create_discovery_subscription),
        )
        .route(
            "/groups/discover/subscribe/:kind/:shard",
            delete(delete_discovery_subscription),
        )
        .route("/groups/cards/import", post(import_group_card))
        .route("/groups/cards/:id", get(get_group_card))
        .route("/groups/join", post(join_group_via_invite))
        .route("/groups/:id/open-join", post(open_join_named_group))
        .route("/groups/:id/join-status", get(get_group_join_status))
        .route("/groups/:id", get(get_named_group))
        .route("/groups/:id/quarantine/clear", post(clear_group_quarantine))
        .route("/groups/:id", patch(update_named_group))
        .route("/groups/:id/policy", patch(update_group_policy))
        .route("/groups/:id/members", get(get_named_group_members))
        .route("/groups/:id/members", post(add_named_group_member))
        .route(
            "/groups/:id/members/:agent_id",
            delete(remove_named_group_member),
        )
        .route(
            "/groups/:id/members/:agent_id/role",
            patch(update_member_role),
        )
        .route(
            "/groups/:id/members/:agent_id/reseat",
            post(routes::named_groups::reseat_group_member),
        )
        .route(
            "/groups/:id/recovery",
            get(routes::named_groups::get_group_recovery),
        )
        .route(
            "/groups/:id/members/:agent_id/certificate/rebind",
            post(rebind_member_certificate),
        )
        .route("/groups/:id/ban/:agent_id", post(ban_group_member))
        .route("/groups/:id/ban/:agent_id", delete(unban_group_member))
        .route("/groups/:id/requests", get(list_join_requests))
        .route("/groups/:id/requests", post(create_join_request))
        .route(
            "/groups/:id/requests/:request_id/approve",
            post(approve_join_request),
        )
        .route(
            "/groups/:id/requests/:request_id/reject",
            post(reject_join_request),
        )
        .route(
            "/groups/:id/requests/:request_id",
            delete(cancel_join_request),
        )
        .route("/groups/:id/secure/encrypt", post(secure_group_encrypt))
        .route("/groups/:id/secure/send", post(secure_group_send))
        .route("/groups/:id/secure/decrypt", post(secure_group_decrypt))
        .route("/groups/:id/secure/reseal", post(secure_group_reseal))
        .route(
            "/groups/secure/open-envelope",
            post(secure_open_envelope_adversarial),
        )
        .route("/groups/:id/send", post(send_group_public_message))
        .route("/groups/:id/messages", get(get_group_public_messages))
        .route(
            "/groups/:id/delegate",
            post(delegations::delegate_group_authority),
        )
        .route(
            "/groups/:id/delegations",
            get(delegations::list_group_delegations),
        )
        .route("/groups/:id/invite", post(create_group_invite))
        .route("/groups/:id/display-name", put(set_group_display_name))
        .route("/groups/:id/state", get(get_group_state))
        .route("/groups/:id/state/commits", get(get_group_state_commits))
        .route("/groups/:id/state/seal", post(seal_group_state))
        .route("/groups/:id/state/withdraw", post(withdraw_group_state))
        .route("/groups/:id", delete(leave_group))
        .route("/groups/:id/stores", post(create_group_kv_store))
        .route(
            "/groups/:id/stores/:app/legacy-imports",
            get(routes::stores::list_legacy_page_imports),
        )
        .route(
            "/groups/:id/stores/:app/legacy-imports/:source_id",
            get(routes::stores::download_legacy_page_import)
                .post(routes::stores::import_legacy_page_store),
        )
        .route("/stores", get(list_kv_stores))
        .route("/stores", post(create_kv_store))
        .route("/stores/:id", delete(delete_kv_store))
        .route("/stores/:id/join", post(join_kv_store))
        .route("/stores/:id/keys", get(list_kv_keys))
        .route("/stores/:id/:key", get(get_kv_value))
        .route("/stores/:id/:key", put(put_kv_value))
        .route("/stores/:id/:key", delete(delete_kv_value))
        .route("/agents/connect", post(connect_agent))
        .route("/direct/send", post(direct_send))
        .route("/direct/typing", post(direct_typing))
        .route("/direct/connections", get(direct_connections))
        .route(
            "/direct/receipts/:logical_id",
            get(direct_receipt).delete(direct_cancel),
        )
        .route("/direct/events", get(direct_events_sse))
        .route("/direct/requests", get(direct_requests_list))
        .route("/direct/requests/:id/accept", post(direct_requests_accept))
        .route("/direct/requests/:id", delete(direct_requests_drop))
        .route("/disclosure/prompts", get(disclosure_prompts_list))
        .route(
            "/disclosure/prompts/:id/decide",
            post(disclosure_prompt_decide),
        )
        .route("/disclosure/policies", get(disclosure_policies_list))
        .route(
            "/disclosure/policies/:target",
            axum::routing::put(disclosure_policy_upsert).delete(disclosure_policy_delete),
        )
        .route("/mls/groups", post(create_mls_group))
        .route("/mls/groups", get(list_mls_groups))
        .route("/mls/groups/:id", get(get_mls_group))
        .route("/mls/groups/:id/members", post(add_mls_member))
        .route(
            "/mls/groups/:id/members/:agent_id",
            delete(remove_mls_member),
        )
        .route("/mls/groups/:id/encrypt", post(mls_encrypt))
        .route("/mls/groups/:id/decrypt", post(mls_decrypt))
        .route("/agents/find/:agent_id", post(find_agent))
        .route("/agents/reachability/:agent_id", get(agent_reachability))
        .route("/contacts/:agent_id/revoke", post(revoke_contact))
        .route("/contacts/:agent_id/revocations", get(list_revocations))
        .route(
            "/contacts/:agent_id/dm-allow",
            post(allow_contact_dm).delete(revoke_contact_dm),
        )
        .route(
            "/contact-requests",
            get(contact_requests_list).post(contact_requests_send),
        )
        .route("/contact-requests/outbound", get(contact_requests_outbound))
        .route(
            "/contact-requests/:agent_id/accept",
            post(contact_requests_accept),
        )
        .route(
            "/contact-requests/:agent_id",
            delete(contact_requests_dismiss),
        )
        .route(
            "/contacts/:agent_id/machines/:machine_id/pin",
            post(pin_machine).delete(unpin_machine),
        )
        .route("/trust/evaluate", post(evaluate_trust))
        .route("/trust/users", get(list_user_trust))
        .route(
            "/trust/users/:user_id",
            put(put_user_trust).delete(delete_user_trust),
        )
        .route("/mls/groups/:id/welcome", post(create_mls_welcome))
        .route("/upgrade", get(check_upgrade))
        .route("/upgrade/apply", post(apply_upgrade))
        .route("/upgrade/announce", post(routes::announce_upgrade))
        .route("/upgrade/clear-hold", post(routes::clear_upgrade_hold))
        .route("/network/bootstrap-cache", get(bootstrap_cache_stats))
        .route("/diagnostics/connectivity", get(connectivity_diagnostics))
        .route("/diagnostics/history", get(history_diagnostics))
        .route("/history", get(history_list).delete(history_purge))
        .route("/history/message/:msg_id", get(history_message))
        .route("/history/scopes", get(history_scopes))
        .route("/history/search", get(history_search))
        .route("/history/stats", get(history_stats))
        .route("/history/policy", get(history_policy))
        .route("/rider/directory", get(rider_directory))
        .route("/rider/inbox", get(rider_inbox))
        .route("/rider/inbox/ack", post(rider_inbox_ack))
        .route("/rider/events", get(rider_events_sse))
        .route("/rider/status", post(rider_status_update))
        .route("/rider/refresh", post(rider_refresh))
        .route("/rider/veto", post(rider_veto))
        .route("/rider/dm/send", post(rider_dm_send))
        .route("/rider/node", get(rider_node))
        .route("/rider/groups", get(rider_groups))
        .route(
            "/owner/harnesses",
            get(harness_supervisor::owner_harnesses_list)
                .post(harness_supervisor::owner_harnesses_register),
        )
        .route(
            "/owner/harnesses/:label",
            delete(harness_supervisor::owner_harnesses_remove),
        )
        .route(
            "/history/retain",
            post(history_retain).layer(axum::extract::DefaultBodyLimit::max(
                routes::HISTORY_RETAIN_BODY_LIMIT,
            )),
        )
        .route("/diagnostics/ack", get(ack_diagnostics))
        .route("/diagnostics/gossip", get(gossip_diagnostics))
        .route("/diagnostics/state-sync", get(state_sync_diagnostics))
        .route("/diagnostics/transport", get(transport_diagnostics))
        .route("/diagnostics/upgrade", get(upgrade_diagnostics))
        .route("/diagnostics/relay", get(relay_diagnostics))
        .route("/diagnostics/dm", get(dm_diagnostics))
        .route("/diagnostics/groups", get(groups_diagnostics))
        .route("/diagnostics/exec", get(exec_diagnostics))
        .route("/diagnostics/connect", get(connect_diagnostics_handler))
        .route("/diagnostics/ws", get(ws_diagnostics))
        .route(
            "/diagnostics/sidecar-quarantine",
            get(sidecar_quarantine_diagnostics),
        )
        .route("/diagnostics/webhooks", get(webhooks_diagnostics))
        .route("/exec/run", post(exec_run))
        .route("/exec/run/:request_id", get(exec_result))
        .route("/exec/cancel", post(exec_cancel))
        .route("/exec/sessions", get(exec_sessions))
        .route(
            "/calls",
            post(routes::calls::call_create).get(routes::calls::call_list),
        )
        .route("/calls/:id", get(routes::calls::call_get))
        .route("/calls/:id/accept", post(routes::calls::call_accept))
        .route("/calls/:id/reject", post(routes::calls::call_reject))
        .route("/calls/:id/hangup", post(routes::calls::call_hangup))
        .route("/calls/:id/media", get(routes::call_media::call_media))
        .route("/forwards", post(forward_add).get(forward_list))
        .route("/forwards/:local_addr", delete(forward_remove))
        .route("/streams", get(streams_diagnostics))
        .route("/acl/connect", get(acl_connect_list).post(acl_connect_add))
        .route("/acl/connect/:id", delete(acl_connect_remove))
        .route("/acl/exec", get(acl_exec_list).post(acl_exec_add))
        .route("/acl/exec/:id", delete(acl_exec_remove))
        .route("/acl/reload", post(acl_reload))
        .route(
            "/grants",
            get(routes::grants_list).post(routes::grants_issue),
        )
        .route("/grants/received", get(routes::grants_received))
        .route("/grants/:id", delete(routes::grants_revoke))
        .route("/grants/:id/renew", post(routes::grants_renew))
        .route(
            "/grants/data/:agent/:group/:store",
            get(data_read::get_granted_store_keys),
        )
        .route(
            "/grants/data/:agent/:group/:store/:key",
            get(data_read::get_granted_store_value),
        )
        .route(
            "/grants/data/:agent/:group/:store/:key",
            put(data_read::put_granted_store_value),
        )
        .route(
            "/grants/data/:agent/:group/:store/:key",
            delete(data_read::delete_granted_store_value),
        )
        .route("/names", get(routes::names_list))
        .route("/names/resolve", post(routes::names_resolve))
        .route("/names/owners", post(routes::names_owner_bind))
        .route("/names/owners/:label", delete(routes::names_owner_unbind))
        .route("/names/machines", post(routes::names_machine_label))
        .route("/names/pins/:name", delete(routes::names_unpin))
        .route("/names/accept", post(routes::names_accept))
        .route("/names/suggestions/:label", delete(routes::names_dismiss))
        .route("/peers/:peer_id/probe", post(probe_peer_handler))
        .route("/peers/:peer_id/health", get(peer_health_handler))
        .route("/peers/events", get(peer_events_handler))
        .route("/ws", get(ws_handler))
        .route("/ws/direct", get(ws_direct_handler))
        .route("/ws/webrtc", get(routes::ws_webrtc::ws_webrtc))
        .route("/ws/sessions", get(ws_sessions))
        .route("/shutdown", post(shutdown_handler))
        .route("/report", post(report::create_report))
        .route("/reports", get(report::list_reports))
        .route("/reports/:id", get(report::get_report))
        .route("/files/send", post(file_send_handler))
        .route("/files/transfers", get(file_transfers_handler))
        .route(
            "/files/transfers/:id",
            get(file_transfer_status_handler).delete(file_transfer_delete_handler),
        )
        .route("/files/accept/:id", post(file_accept_handler))
        .route("/files/reject/:id", post(file_reject_handler))
        .route("/files/requests", get(file_requests_handler))
        .route(
            "/files/requests/:id/accept",
            post(file_request_accept_handler),
        )
        .route("/files/requests/:id", delete(file_request_decline_handler))
        .route("/constitution", get(get_constitution))
        .route("/constitution/json", get(get_constitution_json))
        .route("/gui", get(serve_gui))
        .route("/gui/", get(serve_gui))
        .route("/gui/show", post(routes::gui_show))
        .route("/auth/session", post(auth::create_session))
        .route("/auth/session/refresh", post(auth::refresh_session))
        .route("/auth/session/revoke", post(auth::revoke_session))
        .route("/auth/pair", post(pairing::start_pairing))
        .route("/auth/pair/claim", post(pairing::claim_pairing))
        .route("/auth/pair/approve", post(pairing::approve_pairing))
        .route("/v1/models", get(routes::ai_v1::v1_models))
        .route(
            "/v1/chat/completions",
            post(routes::ai_v1::v1_chat_completions).layer(axum::extract::DefaultBodyLimit::max(
                x0x_api::ai_openai::MAX_BODY_BYTES,
            )),
        )
        .route(
            "/v1/messages",
            post(routes::ai_v1::v1_messages).layer(axum::extract::DefaultBodyLimit::max(
                x0x_api::ai_openai::MAX_BODY_BYTES,
            )),
        )
        .route(
            "/v1/embeddings",
            post(routes::ai_v1::v1_embeddings).layer(axum::extract::DefaultBodyLimit::max(
                x0x_api::ai_openai::MAX_BODY_BYTES,
            )),
        )
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .layer({
            // Restrict CORS to exact loopback origins only.
            // The daemon API is a local control plane — external origins must not access it.
            use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin};
            CorsLayer::new()
                .allow_origin(AllowOrigin::predicate(|origin, _| {
                    auth::is_allowed_loopback_origin(origin)
                }))
                .allow_methods(AllowMethods::any())
                .allow_headers(AllowHeaders::any())
        })
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(state),
            auth::auth_middleware,
        ))
        .with_state(Arc::clone(state))
}

const SHIELDED_APPLY_DRAIN_BOUND: Duration = Duration::from_secs(10);

const SERVER_TASK_GRACE: Duration = Duration::from_secs(2);

const JOIN_ARTIFACT_EGRESS_ABORT_BOUND: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
enum TaskLabel {
    Static(&'static str),
    Location(&'static std::panic::Location<'static>),
}

impl std::fmt::Display for TaskLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Static(name) => f.write_str(name),
            Self::Location(loc) => std::fmt::Display::fmt(loc, f),
        }
    }
}

struct DrainedTask {
    label: TaskLabel,
    handle: tokio::task::JoinHandle<()>,
}

/// Step 2 of the serve supervisor's shutdown: grace-await, then abort, every
/// server-owned task (the startup tasks in `bg_tasks`, the AppState handle
/// maps, the REST `/subscribe` forwarders, the detached registry, the
/// join-attempt registry and, in place, the join-artifact egress registry),
/// then await, never abort, the shielded group-state applies.
#[cfg(test)]
async fn drain_server_tasks(state: &AppState, bg_tasks: Vec<tokio::task::JoinHandle<()>>) -> bool {
    let labeled = bg_tasks.into_iter().map(|h| ("bg_task", h)).collect();
    drain_server_tasks_labeled(state, labeled).await
}

async fn drain_server_tasks_labeled(
    state: &AppState,
    bg_tasks: Vec<(&'static str, tokio::task::JoinHandle<()>)>,
) -> bool {
    let mut complete = true;
    state.shutdown_started.cancel();
    // Browser launches sit on the blocking pool, which abort does not stop.
    // Tell them to return before the join below. The launch task does not
    // hold `AppState`.
    state.gui_show.stop_opening();
    let mut strict_tasks: Vec<DrainedTask> = bg_tasks
        .into_iter()
        .map(|(label, handle)| DrainedTask {
            label: TaskLabel::Static(label),
            handle,
        })
        .collect();
    // #1288 row 2: REST `/subscribe` forwarders. A topic in
    // `[history] record_topics` makes the forwarder clone `HistoryHandle`,
    // which holds `history.db`. Dropping the map would detach that task and
    // leave the database locked after `shutdown_and_wait`. Admission is
    // `shutdown_started`, cancelled above and checked under this lock by
    // `subscribe`. Forwarders select on `shutdown_started` and exit cleanly
    // within the grace window (#2228).
    strict_tasks.extend(
        routes::take_rest_subscribe_forwarders(state)
            .await
            .into_iter()
            .map(|handle| DrainedTask {
                label: TaskLabel::Static("rest_subscribe_forwarder"),
                handle,
            }),
    );
    strict_tasks.extend(
        std::mem::take(&mut *state.group_metadata_tasks.write().await)
            .into_values()
            .map(|reg| DrainedTask {
                label: TaskLabel::Static("group_metadata_listener"),
                handle: reg.handle,
            }),
    );
    strict_tasks.extend(
        std::mem::take(&mut *state.public_message_tasks.write().await)
            .into_values()
            .map(|handle| DrainedTask {
                label: TaskLabel::Static("public_message_listener"),
                handle,
            }),
    );
    // Taking `Some` closes admission under the same mutex used by
    // FetchRequest replacement. A handler waiting here cannot spawn a
    // stream after this shutdown drain.
    let welcome_streams = state
        .pending_welcome_streams
        .lock()
        .await
        .take()
        .unwrap_or_default();
    strict_tasks.extend(welcome_streams.into_values().map(|handle| DrainedTask {
        label: TaskLabel::Static("pending_welcome_stream"),
        handle,
    }));
    strict_tasks.extend(
        std::mem::take(&mut *state.directory_tasks.write().await)
            .into_values()
            .map(|handle| DrainedTask {
                label: TaskLabel::Static("directory_listener"),
                handle,
            }),
    );
    // #1269: keep detached best-effort tasks and join-attempt polls/sends
    // separate from `strict_tasks` so an aborted straggler does not mark
    // shutdown producers unfinished. Persisting group-state work runs shielded
    // below. Two detached TreeKEM tasks touch the outage-record file on a
    // blocking thread an abort does not stop (ADR 0094 §4):
    // `mark_treekem_reconnect_pass` writes it via `write_atomically`
    // (tmp+rename) and `treekem_start_catchup_done` removes it via
    // `remove_file`. Both are safe to leave racing the flush: the write is
    // atomic and the remove idempotent, so a successor sees either state and
    // at worst repeats a catch-up.
    let mut detached_tasks: Vec<DrainedTask> = Vec::new();
    {
        let mut detached_guard = state
            .detached_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let detached_handles = detached_guard.take().unwrap_or_default();
        let mut detached_labels = std::mem::take(
            &mut *state
                .detached_task_labels
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        drop(detached_guard);
        for handle in detached_handles {
            let label = detached_labels
                .remove(&handle.id())
                .map_or(TaskLabel::Static("detached_task"), TaskLabel::Location);
            detached_tasks.push(DrainedTask { label, handle });
        }
    }
    {
        let mut attempts = state
            .pending_join_attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for attempt in attempts.values_mut() {
            for handle in std::mem::take(&mut attempt.polls) {
                detached_tasks.push(DrainedTask {
                    label: TaskLabel::Static("pending_join_attempt_poll"),
                    handle,
                });
            }
            for handle in std::mem::take(&mut attempt.tasks) {
                detached_tasks.push(DrainedTask {
                    label: TaskLabel::Static("pending_join_attempt_task"),
                    handle,
                });
            }
        }
    }
    // #1269 r2: close shielded admission at the same moment: an apply that
    // has not started is refused from here on (as if it had arrived after
    // the stop), and one that has started is awaited below, never aborted.
    let shielded = state
        .shielded_tasks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .unwrap_or_default();
    let (strict_meta, strict_handles): (Vec<_>, Vec<_>) = strict_tasks
        .into_iter()
        .map(|task| ((task.label, task.handle.abort_handle()), task.handle))
        .unzip();
    let (detached_meta, detached_handles): (Vec<_>, Vec<_>) = detached_tasks
        .into_iter()
        .map(|task| ((task.label, task.handle.abort_handle()), task.handle))
        .unzip();
    let grace_end = tokio::time::Instant::now() + SERVER_TASK_GRACE;
    let join = futures::future::join(
        futures::future::join_all(strict_handles),
        futures::future::join_all(detached_handles),
    );
    tokio::pin!(join);
    tokio::select! {
        (strict_results, detached_results) = &mut join => {
            for ((label, _), res) in strict_meta.iter().zip(&strict_results) {
                match res {
                    Ok(()) => {}
                    Err(err) if err.is_cancelled() => {}
                    Err(err) => {
                        tracing::warn!(
                            target: "x0x::server",
                            task = %label,
                            best_effort = false,
                            error = %err,
                            "server task panicked before shutdown drain"
                        );
                        complete = false;
                    }
                }
            }
            for ((label, _), res) in detached_meta.iter().zip(&detached_results) {
                match res {
                    Ok(()) => {}
                    Err(err) if err.is_cancelled() => {}
                    Err(err) => {
                        tracing::warn!(
                            target: "x0x::server",
                            task = %label,
                            best_effort = true,
                            error = %err,
                            "detached server task panicked before shutdown drain"
                        );
                        complete = false;
                    }
                }
            }
        }
        _ = tokio::time::sleep_until(grace_end) => {
            tracing::warn!("background tasks did not stop within grace; aborting stragglers");
            let mut strict_missed = Vec::with_capacity(strict_meta.len());
            for (label, handle) in &strict_meta {
                let missed = !handle.is_finished();
                strict_missed.push(missed);
                if missed {
                    tracing::warn!(
                        target: "x0x::server",
                        task = %label,
                        best_effort = false,
                        "server task missed the shutdown grace"
                    );
                }
            }
            for (label, handle) in &detached_meta {
                if !handle.is_finished() {
                    tracing::warn!(
                        target: "x0x::server",
                        task = %label,
                        best_effort = true,
                        "detached task missed the shutdown grace"
                    );
                }
            }
            for (_, handle) in &strict_meta {
                handle.abort();
            }
            for (_, handle) in &detached_meta {
                handle.abort();
            }
            let (strict_results, detached_results) = join.await;
            // ADR 0094 §4: an abort cancels a task's next await; it does not
            // stop blocking work the task already started. A strict straggler
            // that missed the grace window is never a finished producer.
            for (((label, _), missed), res) in strict_meta
                .iter()
                .zip(strict_missed)
                .zip(&strict_results)
            {
                match res {
                    Ok(()) => {}
                    Err(err) if !err.is_cancelled() => {
                        tracing::warn!(
                            target: "x0x::server",
                            task = %label,
                            best_effort = false,
                            error = %err,
                            "server task panicked during shutdown drain"
                        );
                        complete = false;
                    }
                    Err(_) if missed => {
                        complete = false;
                    }
                    Err(_) => {}
                }
            }
            for ((label, _), res) in detached_meta.iter().zip(&detached_results) {
                match res {
                    Ok(()) => {}
                    Err(err) if err.is_cancelled() => {}
                    Err(err) => {
                        tracing::warn!(
                            target: "x0x::server",
                            task = %label,
                            best_effort = true,
                            error = %err,
                            "detached server task panicked during shutdown drain"
                        );
                        complete = false;
                    }
                }
            }
        }
    }
    // #1288: history backfills outlive the session that started them. The
    // session join above drops its wait; the blocking query still owns the
    // store. `Store::query` cannot be cancelled here. The wait is a fresh
    // `SERVER_TASK_GRACE`, not the session grace that may already have
    // elapsed. A read still running stays registered (its task holds
    // `WsOutboundStats`). The supervisor then reports that the owner was
    // not released. This wait does not drop that handle.
    if !ws::await_ws_backfill_reads(state, SERVER_TASK_GRACE).await {
        ws::note_backfill_release_incomplete(&state.ws_outbound_stats);
    }
    // #1274: the ADR 0107 join-artifact egress tasks (join-result and
    // control-blob sends, secure shares) hold this AppState up to their
    // artifact deadline: a secure share to an unavailable member retries for
    // up to `PENDING_JOIN_RESULT_TTL` (10 min). They only send, and a removal
    // or ban already aborts them at any await point, so they are abortable
    // by design. They stay in their registry, which that quiesce uses, so
    // they are not taken here: they share the grace window above, and any
    // still running at its end is aborted in place and awaited (bounded).
    // Both waits read the owners fence, which lists a task until it is
    // finished and has so dropped every owner it captured (#1274 r3: an
    // empty registry does not prove that). `shutdown_started` (cancelled
    // above) closes their admission under the registry lock.
    if tokio::time::timeout_at(
        grace_end,
        routes::named_groups::join_artifact_egress_idle(state),
    )
    .await
    .is_err()
    {
        routes::named_groups::abort_join_artifact_egress(state);
        if tokio::time::timeout(
            JOIN_ARTIFACT_EGRESS_ABORT_BOUND,
            routes::named_groups::join_artifact_egress_idle(state),
        )
        .await
        .is_err()
        {
            complete = false;
            tracing::warn!(
                bound_secs = JOIN_ARTIFACT_EGRESS_ABORT_BOUND.as_secs(),
                "a join-artifact egress task did not end after its abort"
            );
        }
    }
    // #1269 r2: admitted applies that persist group state (a pulled control
    // blob's apply, the owner-certificate join retry, since #1275 the
    // listeners' event applies, and since #1288 the public-group bootstrap
    // outbox step) run to completion. An
    // abort inside an atomic write or its journal step would leave the
    // persisted state torn, or leave a blocking write running after the
    // instance locks are released. They are awaited before the Agent stops,
    // bounded; one still running after the bound is left to finish (never
    // aborted), and the AppState it holds then outlives this supervisor.
    if !shielded.is_empty() {
        let applies = futures::future::join_all(shielded);
        match tokio::time::timeout(SHIELDED_APPLY_DRAIN_BOUND, applies).await {
            Ok(results) => complete &= results.iter().all(Result::is_ok),
            Err(_) => {
                complete = false;
                tracing::warn!(
                    bound_secs = SHIELDED_APPLY_DRAIN_BOUND.as_secs(),
                    "a group-state apply is still running at shutdown; it is left to finish, not aborted"
                );
            }
        }
    }
    // #1545: the owner-sync store runs each durable write in its own task,
    // so an abort above stops only the wait of its caller. Wait for those
    // writes, and refuse new ones, before the instance locks are released:
    // a daemon restarted on this data dir must not see a late write land
    // over its own state. The issuance journal writer runs each write in
    // its own task too; wait for one in flight from any other caller.
    routes::named_groups::flush_delegation_floors_if_dirty(state).await;
    if let Some(sync) = state.owner_sync.as_ref() {
        sync.store().release_write_custody().await;
    }
    crate::profile::IssuedCertRecord::wait_for_writes().await;
    complete
}

/// Whether two directory paths refer to the same directory, tolerating
/// alias spellings (e.g. macOS `/var` vs `/private/var`). Falls back to
/// literal comparison when canonicalisation fails (both paths exist by the
/// time this is consulted, so the fallback only covers exotic races).
fn same_directory(a: &std::path::Path, b: &std::path::Path) -> bool {
    let canonical =
        |p: &std::path::Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canonical(a) == canonical(b)
}

pub async fn list_instances() -> Result<()> {
    let data_base = dirs::data_dir().context("cannot determine data directory")?;

    let mut instances: Vec<(String, PathBuf)> = Vec::new();

    let default_port_file = data_base.join("x0x").join("api.port");
    if default_port_file.exists() {
        instances.push(("(default)".to_string(), default_port_file));
    }

    if let Ok(mut entries) = crate::w3h_inline::fs::read_dir(&data_base).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if let Some(instance) = name_str.strip_prefix("x0x-") {
                let port_file = entry.path().join("api.port");
                if port_file.exists() {
                    instances.push((instance.to_string(), port_file));
                }
            }
        }
    }

    if instances.is_empty() {
        println!("No running instances found.");
        return Ok(());
    }

    let name_width = instances
        .iter()
        .map(|(n, _)| n.len())
        .max()
        .unwrap_or(4)
        .max(4);
    println!("{:<name_width$}  {:<21}  {:<10}", "NAME", "API", "STATUS");
    for (name, port_file) in &instances {
        let addr = crate::w3h_inline::fs::read_to_string(port_file)
            .await
            .unwrap_or_default();
        let addr = addr.trim().to_string();

        let status = if !addr.is_empty() {
            match reqwest::Client::new()
                .get(format!("http://{addr}/health"))
                .timeout(Duration::from_secs(2))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => "running",
                _ => "stale",
            }
        } else {
            "stale"
        };
        println!("{:<name_width$}  {:<21}  {:<10}", name, addr, status);
    }
    Ok(())
}

pub(crate) fn valid_exec_typed_dm(payload: &[u8]) -> bool {
    x0x::exec::decode_frame_payload(payload).is_ok()
}

pub(crate) fn valid_group_public_typed_dm(payload: &[u8]) -> bool {
    payload
        .strip_prefix(GROUP_PUBLIC_MESSAGE_DM_PREFIX)
        .is_some_and(|bytes| x0x::groups::GroupPublicMessage::decode_wire(bytes).is_ok())
}

pub(crate) fn valid_public_group_bootstrap_typed_dm(payload: &[u8]) -> bool {
    payload
        .strip_prefix(PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX)
        .is_some_and(|bytes| {
            routes::public_group_bootstrap_outbox::decode_public_group_bootstrap(bytes).is_ok()
        })
}

pub(crate) fn valid_kv_store_delta_typed_dm(payload: &[u8]) -> bool {
    payload
        .strip_prefix(KV_STORE_DELTA_DM_PREFIX)
        .is_some_and(|bytes| {
            // #1041: bincode is the encoding (a JSON payload cannot carry
            // PeerId-keyed maps); a legacy r1 JSON payload stays valid.
            bincode::deserialize::<KvStoreDirectDelta>(bytes).is_ok()
                || serde_json::from_slice::<KvStoreDirectDelta>(bytes).is_ok()
        })
}

pub(crate) fn valid_predecessor_relay_typed_dm(payload: &[u8]) -> bool {
    let Some(bytes) = payload.strip_prefix(GROUP_PREDECESSOR_RELAY_DM_PREFIX) else {
        return false;
    };
    bytes.len() <= x0x::dm_inbox::PREDECESSOR_RELAY_MAX_ENVELOPE_BYTES
        && bytes.first() == Some(&2)
        && routes::named_groups::decode_and_verify_v2(bytes).is_ok_and(|(event, _, _)| {
            matches!(event, NamedGroupMetadataEvent::JoinRequestCreated { .. })
        })
}

/// Route one share-grant typed DM (ADR-0070 §2). A payload with the ADR
/// 0079 `x0x-sharegrant-v2\0` prefix goes to the names-carrying v2 handler:
/// the owner-signed names go into the name store as ADR-0074 §1 defaults,
/// gated on the owner being a Known or Trusted contact and on local hosting
/// evidence for each machine. The `x0x-sharegrant-v3\0` envelope (v1 grant,
/// optional names, `supersedes` link) goes the same way. Every other payload
/// is a v1 delivery.
pub(in crate::server) async fn dispatch_share_grant_typed(
    state: &Arc<AppState>,
    typed: x0x::dm_inbox::DmTypedPayload,
) -> x0x::dm_inbox::DmTypedPayloadCompletionResult {
    use x0x::share_grant::{names::ShareGrantV2, supersedes::ShareGrantV3, ShareGrant};
    let sender = typed.sender;
    let grant = ShareGrantV3::from_dm_payload_quiet(&typed.payload)
        .map(|envelope| envelope.grant)
        .or_else(|_| {
            ShareGrantV2::from_dm_payload_quiet(&typed.payload).map(|envelope| envelope.grant)
        })
        .or_else(|_| ShareGrant::from_dm_payload_quiet(&typed.payload));
    let outcome = store_share_grant_typed(state, typed).await;
    if let (Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Inserted), Ok(grant)) = (&outcome, grant) {
        routes::emit_grant_received(state, &grant, &sender);
    }
    outcome
}

async fn store_share_grant_typed(
    state: &Arc<AppState>,
    typed: x0x::dm_inbox::DmTypedPayload,
) -> x0x::dm_inbox::DmTypedPayloadCompletionResult {
    let carries_sections = typed
        .payload
        .starts_with(x0x::share_grant::names::SHARE_GRANT_V2_DM_PREFIX)
        || typed
            .payload
            .starts_with(x0x::share_grant::supersedes::SHARE_GRANT_V3_DM_PREFIX);
    if !carries_sections {
        return state.agent.handle_share_grant_delivery(typed).await;
    }
    let store = state.agent.share_grant_store();
    let revocations = state.agent.revocation_set();
    x0x::share_grant::names::handle_share_grant_v2_dm(
        store.as_deref(),
        Some(&revocations),
        &state.names,
        state.agent.user_id(),
        |owner| routes::owner_is_known_or_trusted_contact(state, owner),
        |grant| {
            let agent = Arc::clone(&state.agent);
            async move { agent.verified_grant_hosts(&grant).await }
        },
        typed,
    )
    .await
}

const LEAF_LEASE_RENEW_BEFORE: Duration = Duration::from_secs(90);

#[allow(clippy::too_many_arguments)]
async fn handle_leaf_protocol_inbound(
    sender: AgentId,
    payload: &[u8],
    pubsub: Option<&x0x::gossip::PubSubManager>,
    handle: &x0x::leaf_protocol::LeafProtocolHandle,
    cooldown: &std::sync::Mutex<x0x::leaf_protocol::NotFullRelayCooldown>,
    preverify: &std::sync::Mutex<x0x::leaf_protocol::PreVerifyLightPushLimiter>,
    tap_tx: &tokio::sync::mpsc::Sender<([u8; 32], bytes::Bytes, Option<AgentId>)>,
    now: std::time::Instant,
) -> Option<Vec<u8>> {
    if payload.starts_with(x0x::leaf_protocol::LEAF_FILTER_PREFIX) {
        let msg = match x0x::leaf_protocol::LeafFilterMessage::decode(payload) {
            Ok(m) => m,
            Err(e) => {
                tracing::debug!(%e, "leaf filter decode error");
                return None;
            }
        };
        match msg {
            x0x::leaf_protocol::LeafFilterMessage::Request { request_id, op } => {
                let participation = pubsub
                    .map(x0x::gossip::PubSubManager::participation)
                    .unwrap_or(x0x::gossip::ParticipationMode::Leaf);
                let response = handle
                    .registry
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .handle_filter_request(participation, sender, request_id, op, now);
                handle.sync_has_subscribers(now);
                return response.encode().ok();
            }
            x0x::leaf_protocol::LeafFilterMessage::Response {
                request_id,
                status,
                active_topic_count,
                lease_secs,
            } => {
                let accepted = handle
                    .client
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .handle_response(
                        sender,
                        request_id,
                        status,
                        active_topic_count,
                        lease_secs,
                        now,
                    );
                if status == x0x::leaf_protocol::LeafFilterStatus::NotFullRelay {
                    cooldown
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .record(sender, now);
                }
                if accepted {
                    tracing::debug!(
                        relay = %hex::encode(sender.as_bytes()),
                        "leaf filter relay lease accepted"
                    );
                }
                return None;
            }
            x0x::leaf_protocol::LeafFilterMessage::Push {
                topic_id,
                payload: push_payload,
            } => {
                let is_attached = handle
                    .client
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .active_relays(now)
                    .contains(&sender);
                if !is_attached {
                    return None;
                }
                let ps = pubsub?;
                if !ps.is_topic_subscribed_by_id(&topic_id)
                    || !ps.admits_leaf_push(&topic_id, &sender)
                {
                    return None;
                }
                let decoded =
                    x0x::gossip::pubsub::decode_verified_signed_envelope(&push_payload).ok()?;
                if *saorsa_gossip_types::TopicId::from_entity(decoded.topic.as_bytes()).as_bytes()
                    != topic_id
                {
                    return None;
                }
                let origin = decoded.sender?;
                if !ps.claim_leaf_push_delivery(&push_payload, now) {
                    handle
                        .metrics
                        .push_deduped
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return None;
                }
                let msg_id = *blake3::hash(&push_payload).as_bytes();
                let origin_pk = decoded.sender_public_key.unwrap_or_default();
                let outcome = ps
                    .deliver_terminal_local(
                        saorsa_gossip_types::TopicId::new(topic_id),
                        origin,
                        origin_pk,
                        bytes::Bytes::from(decoded.payload.to_vec()),
                        msg_id,
                    )
                    .await;
                if matches!(
                    outcome,
                    x0x::gossip::pubsub::TerminalLocalDelivery::Delivered(_)
                ) {
                    handle
                        .metrics
                        .push_received
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                } else {
                    ps.release_leaf_push_claim(&push_payload);
                }
                return None;
            }
        }
    }

    if payload.starts_with(x0x::leaf_protocol::LEAF_LIGHTPUSH_PREFIX) {
        let msg = match x0x::leaf_protocol::LeafLightPushMessage::decode(payload) {
            Ok(m) => m,
            Err(e) => {
                tracing::debug!(%e, "leaf lightpush decode error");
                return None;
            }
        };
        match msg {
            x0x::leaf_protocol::LeafLightPushMessage::Request {
                request_id,
                topic,
                payload: ltp_payload,
            } => {
                let participation = pubsub
                    .map(x0x::gossip::PubSubManager::participation)
                    .unwrap_or(x0x::gossip::ParticipationMode::Leaf);
                if participation != x0x::gossip::ParticipationMode::Full {
                    handle
                        .metrics
                        .lightpush_rejected
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return x0x::leaf_protocol::LeafLightPushMessage::Response {
                        request_id,
                        status: x0x::leaf_protocol::LeafLightPushStatus::NotFullRelay,
                    }
                    .encode()
                    .ok();
                }
                let pre_allowed = preverify
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .allow(sender, now);
                if !pre_allowed {
                    handle
                        .metrics
                        .lightpush_rejected
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return x0x::leaf_protocol::LeafLightPushMessage::Response {
                        request_id,
                        status: x0x::leaf_protocol::LeafLightPushStatus::RateLimited,
                    }
                    .encode()
                    .ok();
                }
                let topic_id = x0x::leaf_protocol::leaf_topic_id(&topic);
                let decoded =
                    match x0x::gossip::pubsub::decode_verified_signed_envelope(&ltp_payload) {
                        Ok(d)
                            if d.topic == topic
                                && *saorsa_gossip_types::TopicId::from_entity(
                                    d.topic.as_bytes(),
                                )
                                .as_bytes()
                                    == topic_id
                                && pubsub.is_none_or(|ps| ps.admits_lightpush(&topic, &sender)) =>
                        {
                            d
                        }
                        _ => {
                            handle
                                .metrics
                                .lightpush_rejected
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            return x0x::leaf_protocol::LeafLightPushMessage::Response {
                                request_id,
                                status: x0x::leaf_protocol::LeafLightPushStatus::PayloadRejected,
                            }
                            .encode()
                            .ok();
                        }
                    };
                let admit = handle
                    .registry
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .admit_lightpush(participation, sender, request_id, &topic, &ltp_payload, now);
                let response = match admit {
                    Ok(resp) => {
                        if let Some(ps) = pubsub {
                            let raw_bytes = bytes::Bytes::from(ltp_payload);
                            match ps
                                .inject_verified(
                                    &topic_id,
                                    &decoded,
                                    raw_bytes.clone(),
                                    Some(&sender),
                                )
                                .await
                            {
                                Ok(()) => {
                                    handle
                                        .metrics
                                        .lightpush_admitted
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    if tap_tx
                                        .try_send((topic_id, raw_bytes, Some(sender)))
                                        .is_err()
                                    {
                                        handle
                                            .metrics
                                            .push_dropped_full
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        handle
                                            .metrics
                                            .push_skipped_by_reason
                                            .queue_full
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    }
                                    resp
                                }
                                Err(e) => {
                                    tracing::debug!(%e, "lightpush inject rejected");
                                    handle
                                        .metrics
                                        .lightpush_rejected
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    x0x::leaf_protocol::LeafLightPushMessage::Response {
                                        request_id,
                                        status:
                                            x0x::leaf_protocol::LeafLightPushStatus::PayloadRejected,
                                    }
                                }
                            }
                        } else {
                            handle
                                .metrics
                                .lightpush_rejected
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            x0x::leaf_protocol::LeafLightPushMessage::Response {
                                request_id,
                                status: x0x::leaf_protocol::LeafLightPushStatus::PayloadRejected,
                            }
                        }
                    }
                    Err(resp) => {
                        handle
                            .metrics
                            .lightpush_rejected
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        resp
                    }
                };
                return response.encode().ok();
            }
            x0x::leaf_protocol::LeafLightPushMessage::Response { request_id, status } => {
                tracing::debug!(request_id, ?status, "leaf lightpush response received");
                return None;
            }
        }
    }

    None
}

/// Direct-connected configured seed machines (`direct == false` is excluded because
/// its `remote_addr` names the intermediate relay rather than the peer).
fn connected_seed_machines(
    bootstrap_nodes: &[std::net::SocketAddr],
    pinned_bootstrap_peers: &std::collections::HashSet<[u8; 32]>,
    origins: &[x0x::network::PeerOrigin],
) -> std::collections::HashSet<x0x::identity::MachineId> {
    let configured_seeds: std::collections::HashSet<std::net::SocketAddr> = bootstrap_nodes
        .iter()
        .copied()
        .map(x0x::network::normalize_v4_mapped_addr)
        .collect();
    if configured_seeds.is_empty() {
        return std::collections::HashSet::new();
    }
    origins
        .iter()
        .filter_map(|origin| {
            if !origin.direct {
                return None;
            }
            let addr = origin
                .remote_addr
                .map(x0x::network::normalize_v4_mapped_addr)?;
            if !configured_seeds.contains(&addr) {
                return None;
            }
            if !pinned_bootstrap_peers.is_empty()
                && !pinned_bootstrap_peers.contains(&origin.peer_id.0)
            {
                return None;
            }
            if matches!(
                x0x::network::seed_pin_gate(addr, origin.peer_id.0),
                x0x::network::SeedPinVerdict::Mismatch { .. }
            ) {
                return None;
            }
            Some(x0x::identity::MachineId(origin.peer_id.0))
        })
        .collect()
}

/// Explicit denials (`RejectBlocked`, `RejectMachineMismatch`) override seed and same-owner status.
fn leaf_relay_decision_eligible(
    decision: x0x::trust::TrustDecision,
    is_configured_seed: bool,
) -> bool {
    match decision {
        x0x::trust::TrustDecision::Accept => true,
        x0x::trust::TrustDecision::RejectBlocked
        | x0x::trust::TrustDecision::RejectMachineMismatch => false,
        x0x::trust::TrustDecision::AcceptWithFlag | x0x::trust::TrustDecision::Unknown => {
            is_configured_seed
        }
    }
}

async fn evaluate_leaf_relay_eligibility(
    owner_trust: &x0x::owner_trust::OwnerTrust,
    contacts: &tokio::sync::RwLock<x0x::contacts::ContactStore>,
    discovery_cache: &tokio::sync::RwLock<std::collections::HashMap<AgentId, x0x::DiscoveredAgent>>,
    revocations: &tokio::sync::RwLock<x0x::revocation::RevocationSet>,
    seed_machines: &std::collections::HashSet<x0x::identity::MachineId>,
    connected: &[AgentId],
) -> std::collections::HashSet<AgentId> {
    let machines: Vec<(AgentId, x0x::identity::MachineId)> = {
        let cache = discovery_cache.read().await;
        connected
            .iter()
            .filter_map(|id| cache.get(id).map(|entry| (*id, entry.machine_id)))
            .collect()
    };
    let mut eligible = std::collections::HashSet::new();
    for (agent_id, machine_id) in machines {
        let pair = owner_trust
            .evaluate_pair(
                contacts,
                discovery_cache,
                revocations,
                &agent_id,
                &machine_id,
            )
            .await;
        if leaf_relay_decision_eligible(pair.decision, seed_machines.contains(&machine_id)) {
            eligible.insert(agent_id);
        }
    }
    eligible
}

async fn collect_eligible_leaf_relays(
    agent: &x0x::Agent,
    connected: &[AgentId],
) -> std::collections::HashSet<AgentId> {
    if connected.is_empty() {
        return std::collections::HashSet::new();
    }
    let seed_machines = match agent.network() {
        Some(network) => {
            let cfg = network.config();
            let origins = network.connected_peer_origins().await;
            connected_seed_machines(&cfg.bootstrap_nodes, &cfg.pinned_bootstrap_peers, &origins)
        }
        None => std::collections::HashSet::new(),
    };
    let discovery_cache = agent.identity_discovery_cache();
    let revocations = agent.revocation_set();
    evaluate_leaf_relay_eligibility(
        agent.owner_trust(),
        agent.contacts().as_ref(),
        discovery_cache.as_ref(),
        revocations.as_ref(),
        &seed_machines,
        connected,
    )
    .await
}

/// Plan `X0XFLT` lease maintenance frames for the leaf protocol task.
/// Both new candidates and active relays must pass `is_eligible_relay`; ineligible active relays are detached.
#[allow(clippy::too_many_arguments)]
fn plan_leaf_maintenance_ops<F, E>(
    participation: x0x::gossip::ParticipationMode,
    subscribed_topics: &[[u8; 32]],
    connected: &[AgentId],
    supports_bit27: F,
    is_eligible_relay: E,
    handle: &x0x::leaf_protocol::LeafProtocolHandle,
    cooldown: &std::sync::Mutex<x0x::leaf_protocol::NotFullRelayCooldown>,
    request_counter: &std::sync::atomic::AtomicU64,
    now: std::time::Instant,
) -> Vec<(AgentId, Option<u64>, Vec<u8>)>
where
    F: Fn(&AgentId) -> bool,
    E: Fn(&AgentId) -> bool,
{
    handle
        .registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .evict_expired(now);
    handle.sync_has_subscribers(now);
    handle
        .client
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .prune_expired(now);
    cooldown
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .prune(now);

    let mut out = Vec::new();
    let push_unsubscribe_all =
        |relays: Vec<AgentId>, out: &mut Vec<(AgentId, Option<u64>, Vec<u8>)>| {
            for relay in relays {
                let req_id = request_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let msg = x0x::leaf_protocol::LeafFilterMessage::Request {
                    request_id: req_id,
                    op: x0x::leaf_protocol::LeafFilterOp::UnsubscribeAll,
                };
                if let Ok(bytes) = msg.encode() {
                    out.push((relay, None, bytes));
                }
            }
        };

    if participation != x0x::gossip::ParticipationMode::Leaf {
        let old_relays = handle
            .client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_relays();
        push_unsubscribe_all(old_relays, &mut out);
        return out;
    }

    let mut detached_connected = Vec::new();
    {
        let mut client = handle
            .client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = client.active_relays(now);
        for relay in &active {
            if !connected.contains(relay) {
                client.remove_relay(relay);
            } else if !is_eligible_relay(relay) {
                client.remove_relay(relay);
                detached_connected.push(*relay);
            }
        }
        client.retain_pending_relays(|relay| connected.contains(relay) && is_eligible_relay(relay));
    }
    push_unsubscribe_all(detached_connected, &mut out);

    let mut topic_hashes: Vec<[u8; 32]> = subscribed_topics.to_vec();
    topic_hashes.sort_unstable();
    topic_hashes.dedup();
    topic_hashes.truncate(x0x::leaf_protocol::MAX_TOPICS_PER_LEAF);

    if topic_hashes.is_empty() {
        let old_relays = handle
            .client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_relays();
        push_unsubscribe_all(old_relays, &mut out);
        return out;
    }

    let active_relays = handle
        .client
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .active_relays(now);

    for relay in &active_relays {
        let op = handle
            .client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .next_sync_op(relay, &topic_hashes, now, LEAF_LEASE_RENEW_BEFORE);
        let Some(op) = op else {
            continue;
        };
        let req_id = request_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let msg = x0x::leaf_protocol::LeafFilterMessage::Request {
            request_id: req_id,
            op: op.clone(),
        };
        let Ok(bytes) = msg.encode() else {
            continue;
        };
        handle
            .client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_pending_op(req_id, *relay, &op, now);
        out.push((*relay, Some(req_id), bytes));
    }

    let needed = x0x::leaf_protocol::TARGET_LEAF_FILTER_RELAYS.saturating_sub(active_relays.len());
    if needed == 0 {
        return out;
    }

    let candidates: Vec<_> = connected
        .iter()
        .copied()
        .filter(|id| !active_relays.contains(id))
        .filter(|id| {
            !cooldown
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_cooled_down(id, now)
        })
        .filter(|id| supports_bit27(id))
        .filter(|id| is_eligible_relay(id))
        .take(needed)
        .collect();

    for relay in candidates {
        let req_id = request_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let op = x0x::leaf_protocol::LeafFilterOp::Subscribe {
            topics: topic_hashes.clone(),
            lease_secs: x0x::leaf_protocol::DEFAULT_LEAF_LEASE_SECS,
        };
        let msg = x0x::leaf_protocol::LeafFilterMessage::Request {
            request_id: req_id,
            op: op.clone(),
        };
        let Ok(bytes) = msg.encode() else {
            continue;
        };
        handle
            .client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_pending_op(req_id, relay, &op, now);
        out.push((relay, Some(req_id), bytes));
    }

    out
}

#[allow(clippy::too_many_arguments)]
async fn start_dm_inbox_when_gossip_ready(
    agent: Arc<x0x::Agent>,
    kem_keypair: Arc<x0x::groups::kem_envelope::AgentKemKeypair>,
    exec_route_tx: mpsc::Sender<x0x::dm_inbox::DmTypedPayload>,
    group_public_route_tx: mpsc::Sender<x0x::dm_inbox::DmTypedPayload>,
    public_group_bootstrap_route_tx: mpsc::Sender<x0x::dm_inbox::DmTypedPayload>,
    kv_store_delta_route_tx: mpsc::Sender<x0x::dm_inbox::DmTypedPayload>,
    predecessor_relay_route_tx: mpsc::Sender<x0x::dm_inbox::DmTypedPayload>,
    share_grant_route_tx: mpsc::Sender<x0x::dm_inbox::DmTypedPayload>,
    gui_show_route_tx: mpsc::Sender<x0x::dm_inbox::DmTypedPayload>,
    revocation_push_route_tx: mpsc::Sender<x0x::dm_inbox::DmTypedPayload>,
    data_read_route_tx: mpsc::Sender<x0x::dm_inbox::DmTypedPayload>,
    wire_v4_route_tx: mpsc::Sender<x0x::dm_inbox::DmTypedPayload>,
    leaf_protocol_route_tx: mpsc::Sender<x0x::dm_inbox::DmTypedPayload>,
    leaf_protocol_handle: Arc<x0x::leaf_protocol::LeafProtocolHandle>,
    connect_request_route_tx: mpsc::Sender<x0x::dm_inbox::DmTypedPayload>,
    connect_accept_route_tx: mpsc::Sender<x0x::dm_inbox::DmTypedPayload>,
    cert_disclosure_route_tx: Option<mpsc::Sender<x0x::dm_inbox::DmTypedPayload>>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    for attempt in 1..=DM_INBOX_START_MAX_ATTEMPTS {
        if shutdown.is_cancelled() {
            return;
        }
        let dm_inbox_config = x0x::dm_inbox::DmInboxConfig::default()
            .with_validated_typed_payload_route(
                x0x::exec::EXEC_DM_PREFIX,
                exec_route_tx.clone(),
                valid_exec_typed_dm,
            )
            .with_validated_typed_payload_route(
                GROUP_PUBLIC_MESSAGE_DM_PREFIX,
                group_public_route_tx.clone(),
                valid_group_public_typed_dm,
            )
            // ADR 0030 §5/§7: durable, not plain. The outbox only clears an
            // obligation on a v2 ACK, and a v2 ACK is released only by this
            // route's completion signal — registering it as a plain typed
            // route would withhold every ACK and livelock the outbox.
            .with_validated_durable_typed_payload_route(
                PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX,
                public_group_bootstrap_route_tx.clone(),
                valid_public_group_bootstrap_typed_dm,
            )
            .with_validated_typed_payload_route(
                KV_STORE_DELTA_DM_PREFIX,
                kv_store_delta_route_tx.clone(),
                valid_kv_store_delta_typed_dm,
            )
            // #942 B2/M5: durable, not plain. A plain typed route ACKs on
            // recognition even when its bounded channel is FULL and the
            // payload is dropped — a full authority channel would then
            // silently discharge the requester's outbox obligation (the
            // exact loss #908 exists to prevent). Durable registration
            // withholds the v2 ACK on a failed enqueue, so a full channel
            // is a RETRY; the handler resolves the completion below on
            // every path, so the ACK never livelocks.
            .with_validated_durable_typed_payload_route(
                GROUP_PREDECESSOR_RELAY_DM_PREFIX,
                predecessor_relay_route_tx.clone(),
                valid_predecessor_relay_typed_dm,
            )
            // #1840: the join-request outcome (the authority's typed
            // refusal of an offer) shares the predecessor channel: one
            // consumer, two prefixes, and the handler branches on the
            // prefix. Not validated: a malformed outcome must end in the
            // handler, never be shown as a generic DM.
            .with_durable_typed_payload_route(
                x0x::groups::join_outcome::JOIN_REQUEST_OUTCOME_DM_PREFIX,
                predecessor_relay_route_tx.clone(),
            );
        // ADR-0070 §2: durable, never validated-and-fallthrough — a
        // malformed grant must fail the handler (ACK withheld), never be
        // shown as a generic DM.
        let dm_inbox_config = dm_inbox_config
            .with_durable_typed_payload_route(
                x0x::share_grant::SHARE_GRANT_DM_PREFIX,
                share_grant_route_tx.clone(),
            )
            .with_durable_typed_payload_route(
                x0x::share_grant::names::SHARE_GRANT_V2_DM_PREFIX,
                share_grant_route_tx.clone(),
            )
            .with_durable_typed_payload_route(
                x0x::share_grant::supersedes::SHARE_GRANT_V3_DM_PREFIX,
                share_grant_route_tx.clone(),
            )
            // ADR 0083 slice 3: durable, not validated. A validator would
            // parse the body before owner trust.
            .with_durable_typed_payload_route(
                x0x::gui::remote::SHOW_REQUEST_PREFIX,
                gui_show_route_tx.clone(),
            )
            .with_durable_typed_payload_route(
                x0x::gui::remote::SHOW_RESULT_PREFIX,
                gui_show_route_tx.clone(),
            )
            .with_durable_typed_payload_route(
                x0x::gui::remote::ACTIVITY_PREFIX,
                gui_show_route_tx.clone(),
            )
            // #1003: plain (non-durable) — the push sender waits for no
            // ACK. This route owns the prefix once the inbox runs; before
            // that, the raw dispatcher drops a verified push (logged
            // `not_ready`)
            // and the static production-prefix table an unverified one, so
            // the payload reaches DM history and generic subscribers on NO
            // path (ADR 0080 §4).
            .with_typed_payload_route(
                x0x::revocation_push::GRANT_REVOCATION_PUSH_PREFIX,
                revocation_push_route_tx.clone(),
            )
            .with_typed_payload_route(
                x0x::share_grant::data_read::DATA_READ_REQUEST_DM_PREFIX,
                data_read_route_tx.clone(),
            )
            .with_typed_payload_route(
                x0x::share_grant::data_read::DATA_READ_REPLY_DM_PREFIX,
                data_read_route_tx.clone(),
            )
            .with_typed_payload_route(
                x0x::share_grant::data_read::DATA_WRITE_REQUEST_DM_PREFIX,
                data_read_route_tx.clone(),
            )
            .with_durable_typed_payload_route(
                x0x::wire_v4::WIRE_V4_ENVELOPE_PREFIX,
                wire_v4_route_tx.clone(),
            )
            .with_durable_typed_payload_route(
                x0x::wire_v4::WIRE_V4_BATCH_PREFIX,
                wire_v4_route_tx.clone(),
            )
            .with_typed_payload_route(
                x0x::leaf_protocol::LEAF_FILTER_PREFIX,
                leaf_protocol_route_tx.clone(),
            )
            .with_typed_payload_route(
                x0x::leaf_protocol::LEAF_LIGHTPUSH_PREFIX,
                leaf_protocol_route_tx.clone(),
            )
            // Not durable: a knock is never acknowledged. Its own channel, so a
            // flood of knocks cannot hold up an accept.
            .with_typed_payload_route(
                x0x::connect_requests::CONNECT_REQUEST_DM_PREFIX,
                connect_request_route_tx.clone(),
            )
            .with_durable_typed_payload_route(
                x0x::connect_requests::CONNECT_ACCEPT_DM_PREFIX,
                connect_accept_route_tx.clone(),
            );
        // #2477 Slice 2: route-gated behind config/policy readiness; adding
        // this durable route causes `CapabilityRegistry::advertised` to set
        // bit 29 once `start_dm_inbox` succeeds.
        let dm_inbox_config = if let Some(ref tx) = cert_disclosure_route_tx {
            dm_inbox_config.with_durable_typed_payload_route(
                x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX,
                tx.clone(),
            )
        } else {
            dm_inbox_config
        };
        match agent
            .start_dm_inbox(Arc::clone(&kem_keypair), dm_inbox_config)
            .await
        {
            Ok(()) => {
                leaf_protocol_handle
                    .capability_advertised
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                if let Err(e) = agent.start_capability_advert_service().await {
                    tracing::warn!(
                        attempt,
                        "Capability advert service not ready after DM inbox start: {e}"
                    );
                }
                tracing::info!(
                    attempt,
                    "DM inbox service started independently of network join completion"
                );
                return;
            }
            Err(e) if attempt < DM_INBOX_START_MAX_ATTEMPTS => {
                tracing::debug!(attempt, "DM inbox not ready yet: {e}");
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => return,
                    _ = tokio::time::sleep(DM_INBOX_START_RETRY_DELAY) => {}
                }
            }
            Err(e) => {
                tracing::warn!(
                    attempts = DM_INBOX_START_MAX_ATTEMPTS,
                    "Failed to start DM inbox service: {e}"
                );
                return;
            }
        }
    }
}

fn parse_agent_id_hex(hex_str: &str) -> Result<AgentId, String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "expected 32 bytes (64 hex chars), got {}",
            bytes.len()
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(AgentId(arr))
}

fn parse_machine_id_hex(hex_str: &str) -> Result<MachineId, String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "expected 32 bytes (64 hex chars), got {}",
            bytes.len()
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(MachineId(arr))
}

fn parse_machine_id_set(
    ids: &[String],
    field: &str,
) -> anyhow::Result<std::collections::HashSet<[u8; 32]>> {
    let mut set = std::collections::HashSet::with_capacity(ids.len());
    for raw in ids {
        let machine_id = parse_machine_id_hex(raw)
            .map_err(|e| anyhow::anyhow!("invalid {field} entry `{raw}`: {e}"))?;
        set.insert(machine_id.0);
    }
    Ok(set)
}

pub type PlaneAdmissionSets = (
    std::collections::HashSet<[u8; 32]>,
    std::collections::HashSet<[u8; 32]>,
);

pub fn validate_plane_admission_config(
    config: &DaemonConfig,
    network_id: Option<&str>,
) -> anyhow::Result<PlaneAdmissionSets> {
    if config.require_plane_hello && network_id.is_none() {
        return Err(anyhow::anyhow!(
            "invalid configuration: `require_plane_hello = true` requires a non-empty `network_id`"
        ));
    }
    let pinned_bootstrap_peers =
        parse_machine_id_set(&config.pinned_bootstrap_peers, "pinned_bootstrap_peers")?;
    let inbound_allowlist = parse_machine_id_set(&config.inbound_allowlist, "inbound_allowlist")?;
    Ok((pinned_bootstrap_peers, inbound_allowlist))
}

/// #732 both-spellings resolution for a MUTABLE roster entry (the mut
/// sibling of [`resolve_group_entry_locked`]): the exact map key first,
/// else the entry whose STABLE id matches.
pub(in crate::server) fn resolve_group_entry_mut_locked<'a>(
    groups: &'a mut HashMap<String, x0x::groups::GroupInfo>,
    group_id: &str,
) -> Option<&'a mut x0x::groups::GroupInfo> {
    let key: String = if groups.contains_key(group_id) {
        group_id.to_string()
    } else {
        groups
            .iter()
            .find(|(_, info)| info.stable_group_id() == group_id)
            .map(|(k, _)| k.clone())?
    };
    groups.get_mut(&key)
}

/// ADR-0066/ADR-0067: resolve under both spellings — exact map key first,
/// then stable-id scan, so callers with a stable id never miss the record.
pub(in crate::server) fn resolve_group_entry_locked<'a>(
    groups: &'a HashMap<String, x0x::groups::GroupInfo>,
    group_id: &str,
) -> Option<(&'a str, &'a x0x::groups::GroupInfo)> {
    if let Some((key, info)) = groups.get_key_value(group_id) {
        return Some((key.as_str(), info));
    }
    groups
        .iter()
        .find(|(_, info)| info.stable_group_id() == group_id)
        .map(|(key, info)| (key.as_str(), info))
}

/// ADR-0067 + #732 r8: the lifecycle epoch token for one group, IDENTICAL for
/// every spelling of it. `None` when this node holds no record for the id — a
/// caller re-checking a token MUST treat that as a mismatch, never as
/// "unchanged".
///
/// `resolve_group_entry_locked` answers an exact key match first, so a
/// per-entry token could disagree across alias spellings and make an
/// epoch-checked persist succeed or abort depending on which spelling asked.
/// The token is therefore folded over EVERY entry sharing the resolved
/// record's stable id, in sorted-key order:
///
/// - the marker half converges (under the #732 containment invariant every
///   spelling carries the same marker; [`x0x::groups::LifecycleEpochToken::spanning_aliases`]
///   picks deterministically for a pre-invariant divergent record);
/// - the revision half is an order-independent MIX of every spelling's
///   revision, so ANY one spelling's advance moves the whole token — a `max`
///   fold would hide a lagging spelling's advance (4 and 9: the 4 advancing
///   to 5 leaves `max` at 9), and this token's contract is that a lifecycle
///   advance is DETECTED.
pub(in crate::server) fn lifecycle_epoch_token_locked(
    groups: &HashMap<String, x0x::groups::GroupInfo>,
    group_id: &str,
) -> Option<x0x::groups::LifecycleEpochToken> {
    let (_, resolved) = resolve_group_entry_locked(groups, group_id)?;
    let stable = resolved.stable_group_id().to_string();
    // BTreeMap: the fold must visit spellings in a deterministic key order
    // (ties on the marker keep the incumbent, so hash order would leak in).
    let tokens: std::collections::BTreeMap<String, x0x::groups::LifecycleEpochToken> = groups
        .iter()
        .filter(|(_, info)| info.stable_group_id() == stable)
        .map(|(key, info)| (key.clone(), info.lifecycle_epoch_token()))
        .collect();
    x0x::groups::LifecycleEpochToken::spanning_aliases(tokens.into_values())
}

fn api_error(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<serde_json::Value>) {
    (
        status,
        Json(serde_json::json!({ "ok": false, "error": msg.into() })),
    )
}

fn api_error_with_reason(
    status: StatusCode,
    msg: impl Into<String>,
    reason: &str,
) -> (StatusCode, Json<serde_json::Value>) {
    (
        status,
        Json(serde_json::json!({ "ok": false, "error": msg.into(), "reason": reason })),
    )
}

fn bad_request(msg: impl Into<String>) -> (StatusCode, Json<serde_json::Value>) {
    api_error(StatusCode::BAD_REQUEST, msg)
}

fn not_found(msg: impl Into<String>) -> (StatusCode, Json<serde_json::Value>) {
    api_error(StatusCode::NOT_FOUND, msg)
}

fn forbidden(msg: impl Into<String>) -> (StatusCode, Json<serde_json::Value>) {
    api_error(StatusCode::FORBIDDEN, msg)
}

fn decode_base64_payload(encoded: &str) -> Result<Vec<u8>, (StatusCode, Json<serde_json::Value>)> {
    BASE64
        .decode(encoded)
        .map_err(|e| bad_request(format!("invalid base64: {e}")))
}

/// Handle a single predecessor-relay typed-DM payload: decode/authenticate
/// the signed V2 envelope, enforce carrier/direction, classify admission,
/// persist the journal/roster/obligation, and clear the marker on success.
pub(in crate::server) async fn handle_predecessor_relay_typed_payload(
    relay_state: &Arc<AppState>,
    local_agent_hex: &str,
    mut typed: x0x::dm_inbox::DmTypedPayload,
) {
    // #942 B2/M5: the route is durable — resolve the completion on every
    // path so the v2 ACK reflects the AUTHORITY's disposition, never a
    // bare enqueue. Ok(Inserted): newly applied/recorded (the common
    // admit + witness-apply tails). Ok(Duplicate): a deliberate
    // authority rejection (bad signature, wrong direction, unknown
    // group…) — durably decided, the sender may stop offering; the join
    // itself stays pending on the requester. Err: the authority stayed
    // unavailable on purpose (indurable journal transitions) — the
    // sender's retry schedule re-offers.
    let completion = typed.completion.take();
    let outcome = if typed
        .payload
        .starts_with(x0x::groups::join_outcome::JOIN_REQUEST_OUTCOME_DM_PREFIX)
    {
        routes::named_groups::handle_join_request_outcome_typed_payload(relay_state, &typed).await
    } else {
        handle_predecessor_relay_typed_payload_inner(relay_state, local_agent_hex, typed).await
    };
    if let Some(tx) = completion {
        let _ = tx.send(outcome);
    }
}

async fn handle_predecessor_relay_typed_payload_inner(
    relay_state: &Arc<AppState>,
    local_agent_hex: &str,
    typed: x0x::dm_inbox::DmTypedPayload,
) -> x0x::dm_inbox::DmTypedPayloadCompletionResult {
    // #942 r3 (B3): fail-closed default — the durable-route contract
    // resolves Ok ONLY once the payload is durably recorded or is an
    // idempotent replay of such a record. Every not-durable / transient
    // 'admission true' break below inherits this Err (the sender's
    // retry schedule re-offers); the durable tails set Ok explicitly.
    let mut ack: x0x::dm_inbox::DmTypedPayloadCompletionResult =
        Err("predecessor admission did not reach a durable outcome; retry".to_string());
    if !typed.verified {
        return Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
    }
    let Some(envelope_bytes) = typed
        .payload
        .strip_prefix(GROUP_PREDECESSOR_RELAY_DM_PREFIX)
    else {
        return Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
    };
    if envelope_bytes.len() > x0x::dm_inbox::PREDECESSOR_RELAY_MAX_ENVELOPE_BYTES {
        tracing::warn!(
            sender = %hex::encode(typed.sender.as_bytes()),
            size = envelope_bytes.len(),
            "ADR 0028: predecessor relay envelope exceeds 512 KiB bound, rejecting"
        );
        return Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
    }
    let Ok(msg) = x0x::gossip::pubsub::decode_auto(Bytes::copy_from_slice(envelope_bytes)) else {
        tracing::warn!(
            sender = %hex::encode(typed.sender.as_bytes()),
            "ADR 0028: failed to decode predecessor relay V2 envelope"
        );
        return Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
    };
    if !msg.verified {
        tracing::warn!(
            sender = %hex::encode(typed.sender.as_bytes()),
            "ADR 0028: predecessor relay V2 envelope signature verification failed"
        );
        return Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
    }
    let Some(sender) = msg.sender else {
        return Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
    };
    let Ok(event) = crate::wire_compat::decode_json::<NamedGroupMetadataEvent>(
        "NamedGroupMetadataEvent",
        "",
        &msg.payload,
    ) else {
        return Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
    };

    if !matches!(event, NamedGroupMetadataEvent::JoinRequestCreated { .. }) {
        tracing::warn!(
            sender = %hex::encode(typed.sender.as_bytes()),
            "ADR 0028: predecessor relay envelope is not JoinRequestCreated, rejecting"
        );
        return Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
    }

    let group_id_str = named_group_metadata_event_group_id(&event).to_string();
    let dm_sender_hex = hex::encode(typed.sender.as_bytes());
    let v2_sender_hex = hex::encode(sender.as_bytes());

    // ADR 0028: carrier authorization + relay direction enforcement
    // (Kimi blocker 3). Two directions are allowed:
    //   1. requester→authority offer: carrier == signed requester
    //      AND local receiver is the current authority (active admin+).
    //   2. authority→witness relay: carrier is an active admin/authority
    //      for the group, local receiver is a witness (not authority).
    // The signed V2 envelope author is always the requester.
    // Every other combination rejects before ordinary apply.
    let (requester_agent_id_str, _) = match &event {
        NamedGroupMetadataEvent::JoinRequestCreated {
            request_id,
            requester_agent_id,
            ..
        } => (requester_agent_id.clone(), request_id.clone()),
        _ => return Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate),
    };
    if v2_sender_hex != requester_agent_id_str {
        tracing::warn!(
            v2_sender = %v2_sender_hex,
            requester = %requester_agent_id_str,
            "ADR 0028: V2 envelope signer does not match JoinRequestCreated requester, rejecting"
        );
        return Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
    }

    let (is_local_authority, metadata_topic, carrier_is_admin, group_exists_active) = {
        let groups = relay_state.named_groups.read().await;
        groups
            .get(&group_id_str)
            .map(|info| {
                let local_is_auth = hex::encode(info.creator.as_bytes()) == local_agent_hex;
                let carrier_admin = info
                    .caller_role(&dm_sender_hex)
                    .is_some_and(|r| r.at_least(x0x::groups::GroupRole::Admin));
                let exists_active = !info.withdrawn;
                (
                    local_is_auth,
                    info.metadata_topic.clone(),
                    carrier_admin,
                    exists_active,
                )
            })
            .unwrap_or((false, String::new(), false, false))
    };

    // ADR 0028: group must exist and be active (Kimi blocker 3).
    // #942 r3 (M8): a locally unknown/withdrawn group is usually a STALE
    // VIEW (roster lag, admin change), not a permanent property of the
    // offer — withhold the ACK so the sender retries after convergence.
    if !group_exists_active {
        tracing::warn!(
            group_id = %group_id_str,
            "ADR 0028: predecessor relay for unknown or withdrawn group, rejecting"
        );
        return Err("predecessor relay for unknown or withdrawn group; retry".to_string());
    }

    // ADR 0028: bind signed V2 topic to the group's metadata topic
    // exactly — empty topic is a rejection, not a bypass (Kimi
    // blocker 3).
    if msg.topic != metadata_topic {
        tracing::warn!(
            v2_topic = %msg.topic,
            expected = %metadata_topic,
            "ADR 0028: predecessor relay V2 topic does not match group metadata topic, rejecting"
        );
        return Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
    }

    let is_requester_offer = dm_sender_hex == v2_sender_hex;
    let is_authority_relay = !is_requester_offer && carrier_is_admin;

    if is_requester_offer && !is_local_authority {
        // Requester offered directly to a non-authority witness —
        // reject. Only the authority accepts offers. #942 r3 (M8): the
        // requester's authority view may be stale (admin change), so
        // this is a RETRY, not a terminal discharge.
        tracing::warn!(
            carrier = %dm_sender_hex,
            "ADR 0028: requester offer to non-authority, rejecting"
        );
        return Err("requester offer to non-authority; retry".to_string());
    }
    if is_authority_relay && is_local_authority {
        tracing::warn!(
            carrier = %dm_sender_hex,
            "ADR 0028: authority→authority relay, rejecting"
        );
        return Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
    }
    if !is_requester_offer && !is_authority_relay {
        tracing::warn!(
            carrier = %dm_sender_hex,
            "ADR 0028: predecessor relay carrier is neither requester nor active admin, rejecting"
        );
        return Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
    }

    // Apply through the normal apply path so local state advances.
    // B8: the typed ApplyMetadataResult separates `accepted`
    // (was the event durably applied?) from `should_exit`
    // (should the subscriber break?). The relay listener gates
    // obligation creation on `.accepted` — a JoinRequestCreated
    // returns ACCEPTED_CONTINUE (accepted: true, should_exit:
    // false) so real requester offers now reach obligation
    // admission. An invalid offer must not manufacture the
    // later obligation predicate.
    //
    // Finding 1 (Watson 32c2d3a): hold the membership lock from
    // apply through obligation admission + rollback, closing the
    // unlocked interval where replay or a concurrent mutation
    // could be erased by a stale-snapshot rollback. Replay is
    // deferred until after the lock is released.
    let mut replay_after: Option<String> = None;
    // #759 item 1: durable-clear spellings from the apply(s) below — both
    // run under the membership guard, so their notification is consumed at
    // the guard-free tail (`replay_after`'s consumption point), never here.
    let mut cleared_after: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let _skip_iteration = 'admission: {
        let membership_lock = group_membership_lock(relay_state, &group_id_str).await;
        let _membership_guard = membership_lock.lock().await;

        let mut replay_group_id: Option<String> = None;
        enum AdmissionState {
            Complete,
            New,
            Repair(u64),
            PubsubFirst,
            Inconsistent,
        }

        if !is_local_authority || !is_requester_offer {
            let apply_result = Box::pin(apply_named_group_metadata_event_inner_serialized(
                relay_state,
                event.clone(),
                sender,
                msg.verified,
                true,
                Some(envelope_bytes),
                None,
                &mut replay_group_id,
                &mut cleared_after,
                None,
                true,
                false,
                None,
            ))
            .await;
            replay_after = replay_group_id;
            if apply_result.accepted {
                ack = Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Inserted);
            } else {
                // #942 r4 (B6): a witness that ALREADY holds the request
                // via pubsub rejects the relayed copy as a duplicate. That
                // is SUCCESS for the relay — its goal is "the witness has
                // the request" — not a retry. Without this, the r3
                // fail-closed Err made the authority retry ten times, then
                // prune the obligation as never-completed.
                let already_held = {
                    let request_id = match &event {
                        NamedGroupMetadataEvent::JoinRequestCreated { request_id, .. } => {
                            request_id.clone()
                        }
                        _ => String::new(),
                    };
                    let digest: [u8; 32] = blake3::hash(envelope_bytes).into();
                    relay_state
                        .named_groups
                        .read()
                        .await
                        .get(&group_id_str)
                        .is_some_and(|info| {
                            info.join_requests
                                .get(&request_id)
                                .is_some_and(|r| r.predecessor_envelope_digest == Some(digest))
                        })
                };
                if already_held {
                    ack = Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
                }
            }
            break 'admission false;
        }

        let (request_id, requester_agent_id) = match &event {
            NamedGroupMetadataEvent::JoinRequestCreated {
                request_id,
                requester_agent_id,
                ..
            } => (request_id.clone(), requester_agent_id.clone()),
            _ => break 'admission false,
        };

        let digest = blake3::hash(envelope_bytes);
        let digest_bytes: [u8; 32] = digest.into();
        let byte_size = envelope_bytes.len();
        let now_ms = now_millis_u64();

        // A single unresolved marker makes this listener
        // unavailable until startup recovery (or an explicit
        // recovery loop) resolves it. Never overwrite recovery
        // evidence with a later admission.
        //
        // Issue #1840: a marker that can never complete (expired, or its
        // group is gone) is released first, its evidence kept, so it does
        // not block every later admission until a restart. A marker whose
        // release fails, or that startup would fail closed on, stays.
        routes::named_groups::release_unusable_listener_admission(relay_state, now_ms).await;
        let existing_admission = relay_state.pending_listener_admission.lock().await.clone();
        let marker_matches_event = existing_admission.as_ref().is_some_and(|marker| {
            marker.group_id == group_id_str
                && marker.request_id == request_id
                && marker.requester_agent_id == requester_agent_id
                && marker.digest == digest_bytes
                && marker.envelope_bytes.as_slice() == envelope_bytes
        });
        if existing_admission.as_ref().is_some_and(|marker| {
            marker
                .first_seen_ms
                .saturating_add(CAUSAL_APPROVAL_RETENTION_MS)
                <= now_ms
        }) {
            tracing::error!(
                group_id = %group_id_str,
                request_id = %request_id,
                "ADR 0028: expired listener-admission journal cannot refresh predecessor retention"
            );
            replay_after = None;
            break 'admission true;
        }
        if existing_admission.is_some() && !marker_matches_event {
            tracing::error!(
                group_id = %group_id_str,
                request_id = %request_id,
                "ADR 0028: unresolved listener-admission journal blocks new admission"
            );
            replay_after = None;
            break 'admission true;
        }
        if marker_matches_event {
            // A matching in-memory marker is not proof that its
            // prior write reached directory durability. A
            // pre-rename failure leaves the marker in memory, and
            // a post-rename fsync failure leaves it merely visible.
            // Re-write the exact marker and require `Durable`
            // before using it as the transaction fence.
            let _journal_guard = relay_state
                .predecessor_relay_outbox_persistence_lock
                .lock()
                .await;
            if !matches!(
                save_predecessor_relay_outbox_unlocked(relay_state).await,
                Ok(AtomicWriteOutcome::Durable)
            ) {
                tracing::error!(
                    group_id = %group_id_str,
                    request_id = %request_id,
                    "ADR 0028: matching listener-admission marker is not directory-durable"
                );
                replay_after = None;
                break 'admission true;
            }
        }

        let request_info = {
            let groups = relay_state.named_groups.read().await;
            groups.get(&group_id_str).and_then(|info| {
                info.join_requests.get(&request_id).map(|jr| {
                    (
                        jr.requester_agent_id.clone(),
                        jr.predecessor_envelope_digest,
                        jr.predecessor_first_seen_ms,
                        jr.is_pending(),
                    )
                })
            })
        };

        let obligation_first_seen_ms = {
            let outbox = relay_state.predecessor_relay_outbox.read().await;
            outbox.get(&group_id_str).and_then(|list| {
                list.iter().find_map(|o| {
                    (o.group_id == group_id_str
                        && o.request_id == request_id
                        && o.requester_agent_id == requester_agent_id
                        && o.digest == digest_bytes)
                        .then_some(o.first_seen_ms)
                })
            })
        };
        let completion_receipt_first_seen_ms = {
            let tombstones = relay_state.completed_relay_tombstones.read().await;
            tombstones.get(&group_id_str).and_then(|list| {
                list.iter().find_map(|receipt| {
                    (receipt.group_id == group_id_str
                        && receipt.request_id == request_id
                        && receipt.requester_agent_id == requester_agent_id
                        && receipt.digest == digest_bytes)
                        .then_some(receipt.first_seen_ms)
                })
            })
        };
        let predecessor_receipt_exists =
            obligation_first_seen_ms.is_some() || completion_receipt_first_seen_ms.is_some();

        let admission_state =
            if let Some((req_agent, stored_digest, stored_first_seen_ms, is_pending)) =
                &request_info
            {
                let request_matches = *req_agent == requester_agent_id
                    && *stored_digest == Some(digest_bytes)
                    && *is_pending;
                let first_seen_is_live = stored_first_seen_ms.is_some_and(|first_seen| {
                    first_seen.saturating_add(CAUSAL_APPROVAL_RETENTION_MS) > now_ms
                });
                let receipt_matches_clock = stored_first_seen_ms.is_some_and(|expected| {
                    obligation_first_seen_ms == Some(expected)
                        || completion_receipt_first_seen_ms == Some(expected)
                });
                let marker_matches_clock = existing_admission
                    .as_ref()
                    .is_none_or(|marker| *stored_first_seen_ms == Some(marker.first_seen_ms));
                if request_matches
                    && first_seen_is_live
                    && receipt_matches_clock
                    && marker_matches_clock
                {
                    AdmissionState::Complete
                } else if request_matches
                    && first_seen_is_live
                    && !predecessor_receipt_exists
                    && marker_matches_clock
                {
                    AdmissionState::Repair(stored_first_seen_ms.unwrap_or_default())
                } else if *req_agent == requester_agent_id
                    && *stored_digest == Some(digest_bytes)
                    && stored_first_seen_ms.is_none()
                    && *is_pending
                    && !predecessor_receipt_exists
                {
                    // Compatibility path for intermediate-build
                    // state: the durable request carries the
                    // byte-identical predecessor digest but no
                    // first-seen clock. The live apply path writes
                    // digest and clock together —
                    // observed_predecessor_at_ms defaults to now
                    // whenever an envelope is present — so this
                    // state survives only in rosters persisted by
                    // intermediate development/testnet builds, not
                    // from a transport race. Backfill only the
                    // clock.
                    AdmissionState::PubsubFirst
                } else {
                    AdmissionState::Inconsistent
                }
            } else if predecessor_receipt_exists {
                AdmissionState::Inconsistent
            } else {
                AdmissionState::New
            };

        let admission_first_seen_ms;

        let is_new_request = match admission_state {
            AdmissionState::Complete => {
                // If this exact pair is completing a journaled
                // admission, first re-establish directory
                // durability for both files, then durably clear
                // the marker. A merely visible prior replacement
                // is never promoted to success by inspection.
                if marker_matches_event {
                    {
                        let _roster_persistence_guard =
                            relay_state.named_groups_persistence_lock.lock().await;
                        if !matches!(
                            save_named_groups_checked_unlocked(relay_state).await,
                            Ok(AtomicWriteOutcome::Durable)
                        ) {
                            replay_after = None;
                            break 'admission true;
                        }
                    }
                    let _relay_persistence_guard = relay_state
                        .predecessor_relay_outbox_persistence_lock
                        .lock()
                        .await;
                    if !matches!(
                        save_predecessor_relay_outbox_unlocked(relay_state).await,
                        Ok(AtomicWriteOutcome::Durable)
                    ) {
                        replay_after = None;
                        break 'admission true;
                    }
                    *relay_state.pending_listener_admission.lock().await = None;
                    if !matches!(
                        save_predecessor_relay_outbox_unlocked(relay_state).await,
                        Ok(AtomicWriteOutcome::Durable)
                    ) {
                        *relay_state.pending_listener_admission.lock().await =
                            existing_admission.clone();
                        replay_after = None;
                        break 'admission true;
                    }
                }
                ack = Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Inserted);
                replay_after = None;
                break 'admission false;
            }
            AdmissionState::Inconsistent => {
                tracing::warn!(
                    group_id = %group_id_str,
                    request_id = %request_id,
                    "ADR 0028: inconsistent durable state — request does not match this envelope binding"
                );
                ack = Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Duplicate);
                replay_after = None;
                break 'admission false;
            }
            AdmissionState::New => {
                // Watson item 5: write the pending-admission journal
                // DURABLE before applying JoinRequestCreated.
                admission_first_seen_ms = existing_admission
                    .as_ref()
                    .map_or(now_ms, |marker| marker.first_seen_ms);
                let admission = PendingListenerAdmission {
                    group_id: group_id_str.clone(),
                    request_id: request_id.clone(),
                    requester_agent_id: requester_agent_id.clone(),
                    envelope_bytes: envelope_bytes.to_vec(),
                    digest: digest_bytes,
                    byte_size,
                    first_seen_ms: admission_first_seen_ms,
                };
                if !marker_matches_event {
                    *relay_state.pending_listener_admission.lock().await = Some(admission);
                    let _journal_guard = relay_state
                        .predecessor_relay_outbox_persistence_lock
                        .lock()
                        .await;
                    match save_predecessor_relay_outbox_unlocked(relay_state).await {
                        Ok(AtomicWriteOutcome::Durable) => {}
                        _ => {
                            tracing::error!(
                                group_id = %group_id_str,
                                "ADR 0028: listener admission journal save not durable — not proceeding"
                            );
                            break 'admission true;
                        }
                    }
                }
                true
            }
            AdmissionState::Repair(stored_first_seen_ms) => {
                admission_first_seen_ms = stored_first_seen_ms;
                let admission = PendingListenerAdmission {
                    group_id: group_id_str.clone(),
                    request_id: request_id.clone(),
                    requester_agent_id: requester_agent_id.clone(),
                    envelope_bytes: envelope_bytes.to_vec(),
                    digest: digest_bytes,
                    byte_size,
                    first_seen_ms: admission_first_seen_ms,
                };
                if !marker_matches_event {
                    *relay_state.pending_listener_admission.lock().await = Some(admission);
                    let _journal_guard = relay_state
                        .predecessor_relay_outbox_persistence_lock
                        .lock()
                        .await;
                    match save_predecessor_relay_outbox_unlocked(relay_state).await {
                        Ok(AtomicWriteOutcome::Durable) => {}
                        _ => {
                            tracing::error!(
                                group_id = %group_id_str,
                                "ADR 0028: listener repair journal save not durable — not proceeding"
                            );
                            break 'admission true;
                        }
                    }
                }
                // A repair may be resuming a request whose roster
                // replacement was visible but not directory-
                // durable. Re-write the exact current roster and
                // require Durable before creating or acknowledging
                // its relay obligation.
                let _roster_persistence_guard =
                    relay_state.named_groups_persistence_lock.lock().await;
                match save_named_groups_checked_unlocked(relay_state).await {
                    Ok(AtomicWriteOutcome::Durable) => {}
                    _ => {
                        tracing::error!(
                            group_id = %group_id_str,
                            request_id = %request_id,
                            "ADR 0028: listener repair could not make the roster directory-durable"
                        );
                        break 'admission true;
                    }
                }
                false
            }
            AdmissionState::PubsubFirst => {
                admission_first_seen_ms = existing_admission
                    .as_ref()
                    .map_or(now_ms, |marker| marker.first_seen_ms);
                let admission = PendingListenerAdmission {
                    group_id: group_id_str.clone(),
                    request_id: request_id.clone(),
                    requester_agent_id: requester_agent_id.clone(),
                    envelope_bytes: envelope_bytes.to_vec(),
                    digest: digest_bytes,
                    byte_size,
                    first_seen_ms: admission_first_seen_ms,
                };
                if !marker_matches_event {
                    *relay_state.pending_listener_admission.lock().await = Some(admission);
                    let _journal_guard = relay_state
                        .predecessor_relay_outbox_persistence_lock
                        .lock()
                        .await;
                    match save_predecessor_relay_outbox_unlocked(relay_state).await {
                        Ok(AtomicWriteOutcome::Durable) => {}
                        _ => {
                            tracing::error!(
                                group_id = %group_id_str,
                                "ADR 0028: pubsub-first admission journal save not durable — not proceeding"
                            );
                            break 'admission true;
                        }
                    }
                }
                // Backfill only the first-seen clock — the digest
                // is already byte-identical from the
                // intermediate-build roster.
                // Hold the roster persistence lock across mutation
                // + save so a concurrent writer cannot snapshot
                // the pre-backfill state.
                let _roster_persistence_guard =
                    relay_state.named_groups_persistence_lock.lock().await;
                {
                    let mut groups = relay_state.named_groups.write().await;
                    if let Some(info) = groups.get_mut(&group_id_str) {
                        if let Some(request) = info.join_requests.get_mut(&request_id) {
                            if request.requester_agent_id == requester_agent_id
                                && request.is_pending()
                                && request.predecessor_envelope_digest == Some(digest_bytes)
                                && request.predecessor_first_seen_ms.is_none()
                            {
                                request.predecessor_first_seen_ms = Some(admission_first_seen_ms);
                            }
                        }
                    }
                }
                match save_named_groups_checked_unlocked(relay_state).await {
                    Ok(AtomicWriteOutcome::Durable) => {}
                    _ => {
                        tracing::error!(
                            group_id = %group_id_str,
                            request_id = %request_id,
                            "ADR 0028: pubsub-first roster clock backfill not directory-durable — not proceeding"
                        );
                        break 'admission true;
                    }
                }
                false
            }
        };

        let group_snapshot = if is_new_request {
            let mut apply_result = Box::pin(apply_named_group_metadata_event_inner_serialized(
                relay_state,
                event.clone(),
                sender,
                msg.verified,
                true,
                Some(envelope_bytes),
                Some(admission_first_seen_ms),
                &mut replay_group_id,
                &mut cleared_after,
                None,
                true, // lock_already_held
                false,
                None,
            ))
            .await;
            replay_after = replay_group_id;
            if !apply_result.accepted && apply_result.refused_without_mutation {
                // Issue #1840: validation refused the request before any
                // roster write, so durable state holds "neither" half and
                // the journal has nothing to recover. Release the marker,
                // durably, so this refusal cannot block other admissions
                // or the next startup. The ACK stays `Err`: the refusal
                // is judged against the current frontier only.
                let _journal_guard = relay_state
                    .predecessor_relay_outbox_persistence_lock
                    .lock()
                    .await;
                let marker = relay_state.pending_listener_admission.lock().await.take();
                if matches!(
                    save_predecessor_relay_outbox_unlocked(relay_state).await,
                    Ok(AtomicWriteOutcome::Durable)
                ) {
                    tracing::warn!(
                        group_id = %group_id_str,
                        request_id = %request_id,
                        requester = %requester_agent_id,
                        outcome = "refused",
                        "ADR 0028: request refused by validation without mutation; admission journal released"
                    );
                    drop(_journal_guard);
                    // #1840 ask 4: tell the requester, once the release
                    // is durable. Had the marker stayed, the requester's
                    // re-offer is what retries the release, so no outcome
                    // is sent then. The turn holder's outcome may carry
                    // the head (A08 amendment of 15 Nov 2026). An early
                    // gate (revoked or unverified sender, withdrawn group
                    // and similar) has no reason: it sends nothing and
                    // does not queue, and the requester's offer stays live.
                    if let Some(reason) = apply_result.refusal_reason {
                        let turn = crate::server::routes::named_groups::join_sequence::note_refused_request(
                            relay_state,
                            &group_id_str,
                            &event,
                            now_ms,
                        )
                        .await;
                        routes::named_groups::send_join_request_refusal(
                            relay_state,
                            &group_id_str,
                            &request_id,
                            typed.sender,
                            digest_bytes,
                            reason,
                            turn.as_ref(),
                        )
                        .await;
                    }
                } else {
                    *relay_state.pending_listener_admission.lock().await = marker;
                    tracing::error!(
                        group_id = %group_id_str,
                        request_id = %request_id,
                        "ADR 0028: refused request's journal release is not durable; keeping admission journal"
                    );
                }
                break 'admission true;
            }
            if !apply_result.accepted {
                tracing::error!(
                    group_id = %group_id_str,
                    request_id = %request_id,
                    "ADR 0028: request apply did not become durable; keeping admission journal and stopping"
                );
                break 'admission true;
            }
            apply_result.pre_mutation_group.take()
        } else {
            replay_after = None;
            None
        };

        let relay_targets = {
            let groups = relay_state.named_groups.read().await;
            groups
                .get(&group_id_str)
                .map(|info| {
                    info.members_v2
                        .iter()
                        .filter(|(id, m)| m.is_active() && **id != local_agent_hex)
                        .map(|(id, _)| id.clone())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        let obligation = PredecessorRelayObligation {
            envelope_bytes: envelope_bytes.to_vec(),
            digest: digest.into(),
            byte_size,
            first_seen_ms: admission_first_seen_ms,
            next_retry_at_ms: admission_first_seen_ms,
            retry_count: 0,
            group_id: group_id_str.clone(),
            request_id: request_id.clone(),
            requester_agent_id: requester_agent_id.clone(),
            relay_targets,
            completed_at_ms: None,
        };
        // Global lock order P→Q: persistence FIRST, then outbox
        // write. Held through mutation and durable save.
        let _relay_persistence_guard = relay_state
            .predecessor_relay_outbox_persistence_lock
            .lock()
            .await;
        let mut admission_failed = false;
        {
            let mut outbox = relay_state.predecessor_relay_outbox.write().await;
            let (daemon_count, daemon_bytes, total_targets): (usize, usize, usize) =
                outbox.values().flatten().fold((0, 0, 0), |(c, b, t), o| {
                    (c + 1, b + o.byte_size, t + o.relay_targets.len())
                });
            let (completed_count, completed_bytes): (usize, usize) = {
                let tombstones = relay_state.completed_relay_tombstones.read().await;
                tombstones
                    .values()
                    .flatten()
                    .fold((0, 0), |(c, b), t| (c + 1, b + t.envelope_bytes.len()))
            };
            let combined_count = daemon_count + completed_count;
            let combined_bytes = daemon_bytes + completed_bytes;
            let group_outbox = outbox.entry(group_id_str.clone()).or_default();
            if group_outbox.iter().any(|o| o.digest == obligation.digest) {
                ack = Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Inserted);
                break 'admission false;
            }
            let group_completed_count = {
                let tombstones = relay_state.completed_relay_tombstones.read().await;
                tombstones.get(&group_id_str).map(|l| l.len()).unwrap_or(0)
            };
            if group_outbox.len() + group_completed_count >= CAUSAL_RELAY_OUTBOX_PER_GROUP_CAP {
                tracing::warn!(
                    group_id = %group_id_str,
                    "ADR 0028: per-group combined count capacity, rejecting"
                );
                admission_failed = true;
            }
            if !admission_failed {
                let group_live_bytes: usize = group_outbox.iter().map(|o| o.byte_size).sum();
                let group_completed_bytes: usize = {
                    let tombstones = relay_state.completed_relay_tombstones.read().await;
                    tombstones
                        .get(&group_id_str)
                        .map(|l| l.iter().map(|t| t.envelope_bytes.len()).sum())
                        .unwrap_or(0)
                };
                if group_live_bytes + group_completed_bytes + byte_size
                    > CAUSAL_RELAY_OUTBOX_PER_GROUP_BYTE_CAP
                {
                    tracing::warn!(
                        group_id = %group_id_str,
                        "ADR 0028: per-group combined byte capacity, rejecting"
                    );
                    admission_failed = true;
                }
            }
            if !admission_failed && combined_count >= CAUSAL_RELAY_OUTBOX_PER_DAEMON_CAP {
                tracing::warn!(
                    "ADR 0028: combined relay state at daemon count capacity, rejecting"
                );
                admission_failed = true;
            }
            if !admission_failed
                && combined_bytes + byte_size > CAUSAL_RELAY_OUTBOX_PER_DAEMON_BYTE_CAP
            {
                tracing::warn!("ADR 0028: combined relay state at daemon byte capacity, rejecting");
                admission_failed = true;
            }
            if !admission_failed
                && total_targets + obligation.relay_targets.len()
                    > CAUSAL_RELAY_TARGETS_PER_DAEMON_CAP
            {
                tracing::warn!(
                    "ADR 0028: predecessor relay outbox at 4096 total relay-target cap, rejecting"
                );
                admission_failed = true;
            }
            if !admission_failed {
                group_outbox.push(obligation);
            }
        }
        if admission_failed {
            // Finding B: roll back the request if this was a new
            // apply, so request state + obligation are "neither".
            // For repair (request already existed), just skip.
            // The pre-mutation snapshot is the state BEFORE the
            // durable apply, so this actually removes the request.
            // Finding 1: membership lock is already held — no need
            // to reacquire. The rollback is atomic with the apply.
            //
            // Residual (Kimi e2431e2): if the rollback save itself
            // fails, durable retains the applied JoinRequestCreated
            // but memory has the pre-request snapshot — a divergence
            // the repair path cannot service. Fix: capture the
            // post-apply state BEFORE reverting memory, and on save
            // failure restore it so memory matches durable. The
            // state degrades to "request present, obligation absent"
            // which the repair path (is_repair) services on
            // re-delivery.
            let mut request_rollback_durable = false;
            if is_new_request {
                if let Some(snapshot) = group_snapshot {
                    let post_apply_state = {
                        let groups = relay_state.named_groups.read().await;
                        groups.get(&group_id_str).cloned()
                    };
                    tracing::warn!(
                        group_id = %group_id_str,
                        "ADR 0028: rolling back JoinRequestCreated after obligation admission failure"
                    );
                    // Finding 1 (Sam 4ea68a9): hold the named_groups
                    // persistence lock across mutation + save + failure
                    // restore so another group's concurrent save cannot
                    // durably snapshot our pre-revert state. Without this,
                    // B saves the roster while A has the pre-request
                    // snapshot in memory, A's save then fails and
                    // restores the post-apply state — disk has no
                    // request, memory has it — the opposite of the claim.
                    let _roster_persistence_guard =
                        relay_state.named_groups_persistence_lock.lock().await;
                    store_named_group_info(relay_state, &group_id_str, snapshot).await;
                    match save_named_groups_checked_unlocked(relay_state).await {
                        Ok(AtomicWriteOutcome::Durable) => {
                            request_rollback_durable = true;
                        }
                        Ok(AtomicWriteOutcome::ReplacedNotDurable) => {
                            tracing::warn!(
                                group_id = %group_id_str,
                                "ADR 0028: rollback is visible but not directory-durable after admission failure"
                            );
                        }
                        Ok(
                            AtomicWriteOutcome::NotReplaced
                            | AtomicWriteOutcome::PreflightRefusedAfterRename,
                        )
                        | Err(_) => {
                            tracing::error!(
                                group_id = %group_id_str,
                                "ADR 0028: rollback was not replaced after admission failure"
                            );
                            // Watson ruling: NotReplaced — rollback did
                            // not persist. Disk has the applied state.
                            // Restore post-apply to match durable.
                            if let Some(post_apply) = post_apply_state {
                                store_named_group_info(relay_state, &group_id_str, post_apply)
                                    .await;
                            }
                        }
                    }
                }
            }
            if request_rollback_durable {
                // Capacity rejection completed as durable
                // both-or-neither. Clear the admission marker only
                // after the roster rollback is directory-durable.
                let marker = relay_state.pending_listener_admission.lock().await.clone();
                *relay_state.pending_listener_admission.lock().await = None;
                if !matches!(
                    save_predecessor_relay_outbox_unlocked(relay_state).await,
                    Ok(AtomicWriteOutcome::Durable)
                ) {
                    *relay_state.pending_listener_admission.lock().await = marker;
                }
            }
            break 'admission true;
        }
        match save_predecessor_relay_outbox_unlocked(relay_state).await {
            Ok(AtomicWriteOutcome::Durable) => {}
            Ok(AtomicWriteOutcome::ReplacedNotDurable) => {
                // Watson ruling: outbox IS on disk but not dir-fsync'd.
                // The obligation is durable but not directory-durable.
                // Do NOT proceed/succeed/fan out. Keep the listener
                // admission journal marker — the operation is not
                // fully durable. Return unavailable for retry.
                tracing::error!(
                    group_id = %group_id_str,
                    "ADR 0028: relay outbox replaced but not directory-durable after admission — keeping journal, not proceeding"
                );
                break 'admission true;
            }
            _ => {
                let e = std::io::Error::other("not replaced or pre-rename failure");
                tracing::error!(
                    "ADR 0028: relay outbox save failed after admission, rolling back: {e}"
                );
                let mut outbox = relay_state.predecessor_relay_outbox.write().await;
                if let Some(group_outbox) = outbox.get_mut(&group_id_str) {
                    group_outbox.retain(|o| o.digest != digest_bytes);
                }
                // Finding B: also roll back the request if new.
                // Finding 1: membership lock is already held.
                // Residual (Kimi e2431e2): same rollback-save-failure
                // fix as the admission-failure path — capture post-apply
                // state before reverting, restore on save failure.
                // Drop the outbox write lock first to respect P→Q
                // ordering — no Q lock held during named_groups read.
                let mut request_rollback_durable = false;
                if is_new_request {
                    if let Some(snapshot) = group_snapshot {
                        drop(outbox);
                        let post_apply_state = {
                            let groups = relay_state.named_groups.read().await;
                            groups.get(&group_id_str).cloned()
                        };
                        tracing::warn!(
                            group_id = %group_id_str,
                            "ADR 0028: rolling back JoinRequestCreated after outbox save failure"
                        );
                        let _roster_persistence_guard =
                            relay_state.named_groups_persistence_lock.lock().await;
                        store_named_group_info(relay_state, &group_id_str, snapshot).await;
                        match save_named_groups_checked_unlocked(relay_state).await {
                            Ok(AtomicWriteOutcome::Durable) => {
                                request_rollback_durable = true;
                            }
                            Ok(AtomicWriteOutcome::ReplacedNotDurable) => {
                                tracing::warn!(
                                    group_id = %group_id_str,
                                    "ADR 0028: rollback is visible but not directory-durable after outbox save failure"
                                );
                            }
                            Ok(
                                AtomicWriteOutcome::NotReplaced
                                | AtomicWriteOutcome::PreflightRefusedAfterRename,
                            )
                            | Err(_) => {
                                tracing::error!(
                                    group_id = %group_id_str,
                                    "ADR 0028: rollback was not replaced after outbox save failure"
                                );
                                if let Some(post_apply) = post_apply_state {
                                    store_named_group_info(relay_state, &group_id_str, post_apply)
                                        .await;
                                }
                            }
                        }
                    }
                }
                if request_rollback_durable {
                    let marker = relay_state.pending_listener_admission.lock().await.clone();
                    *relay_state.pending_listener_admission.lock().await = None;
                    if !matches!(
                        save_predecessor_relay_outbox_unlocked(relay_state).await,
                        Ok(AtomicWriteOutcome::Durable)
                    ) {
                        *relay_state.pending_listener_admission.lock().await = marker;
                    }
                }
                ack = Err("predecessor admission rolled back (not durable); retry".to_string());
                break 'admission true;
            }
        }

        // Watson item 5: both request apply and obligation admission succeeded.
        // Clear the listener admission journal — but only if the
        // clear save itself is Durable. For ReplacedNotDurable,
        // the visible destination has ALREADY been replaced with a
        // sidecar lacking the marker. We must re-persist the marker
        // to Durable before proceeding. Never acknowledge from an
        // in-memory-only restore.
        let clear_outcome = {
            *relay_state.pending_listener_admission.lock().await = None;
            save_predecessor_relay_outbox_unlocked(relay_state).await
        };
        match clear_outcome {
            Ok(AtomicWriteOutcome::Durable) => {}
            _ => {
                tracing::error!(
                    group_id = %group_id_str,
                    "ADR 0028: listener admission journal clear not durable — re-persisting marker, not proceeding"
                );
                let marker = PendingListenerAdmission {
                    group_id: group_id_str.clone(),
                    request_id: request_id.clone(),
                    requester_agent_id: requester_agent_id.clone(),
                    envelope_bytes: envelope_bytes.to_vec(),
                    digest: digest_bytes,
                    byte_size,
                    // Preserve the authority's original local
                    // observation clock. Re-persisting a marker
                    // after an indeterminate journal-clear must
                    // never refresh the five-minute validity
                    // window.
                    first_seen_ms: admission_first_seen_ms,
                };
                *relay_state.pending_listener_admission.lock().await = Some(marker);
                match save_predecessor_relay_outbox_unlocked(relay_state).await {
                    Ok(AtomicWriteOutcome::Durable) => {}
                    _ => {
                        tracing::error!(
                            group_id = %group_id_str,
                            "ADR 0028: listener admission marker re-persist failed — keeping in-memory marker, staying unavailable"
                        );
                    }
                }
                ack = Err("listener admission clear not durable; retry".to_string());
                break 'admission true;
            }
        }

        // B6: no fire-and-forget sibling — the background
        // causal_relay_step timer owns all sends through the
        // single relay engine. The obligation's next_retry_at_ms
        // is set to now, so the timer picks it up immediately.
        // #942 r3 (B3): the success tail — the request was applied
        // durably and the obligation admitted; ACK the delivery.
        ack = Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Inserted);
        break 'admission false;
    };

    // Finding 1: replay deferred until after lock release. The
    // replay acquires its own membership lock via _inner_serialized.
    // #759 item 1: the relay path's durable-clear consumption — the
    // membership lock is released above, so this is the guard-free point.
    if let Some(gid) = replay_after {
        let mut replay_cleared = std::collections::BTreeSet::new();
        replay_pending_causal_approvals(relay_state, &gid, &mut replay_cleared).await;
        cleared_after.extend(replay_cleared);
    }
    // Consumed unconditionally: a witness apply can clear durably with no
    // replayable approvals at all (`replay_after` is None), and the resume
    // must still fire.
    routes::named_groups::resume_task_ingest_after_durable_clear(relay_state, &cleared_after).await;
    ack
}

async fn reconcile_member_certificates_from_cache(state: &AppState) -> usize {
    let cached: Vec<(String, x0x::identity::AgentCertificate)> = state
        .agent
        .cached_verified_certificates()
        .await
        .into_iter()
        .map(|(agent_id, cert)| (hex::encode(agent_id.as_bytes()), cert))
        .collect();
    if cached.is_empty() {
        return 0;
    }
    let group_ids: Vec<String> = state.named_groups.read().await.keys().cloned().collect();
    let mut hydrated_total = 0usize;
    for group_id in group_ids {
        let pending: Vec<(String, x0x::identity::AgentCertificate)> = {
            let groups = state.named_groups.read().await;
            let Some(info) = groups.get(&group_id) else {
                continue;
            };
            info.members_v2
                .iter()
                .filter(|(_, m)| m.certificate.is_none() && m.certificate_digest.is_some())
                .filter_map(|(agent_hex, _)| {
                    cached.iter().find(|(hex, _)| hex == agent_hex).cloned()
                })
                .collect()
        };
        if pending.is_empty() {
            continue;
        }
        let membership = routes::named_groups::group_membership_lock(state, &group_id).await;
        let _serialized = membership.lock().await;
        let mut hydrated = 0usize;
        let group_key = group_id.clone();
        let outcome = routes::named_groups::persist_named_groups_mutation(state, |groups| {
            let count = groups
                .get_mut(&group_key)
                .map_or(0, |info| info.hydrate_member_certificates(&pending));
            hydrated = count;
            count > 0
        })
        .await;
        match outcome {
            Ok(_) => hydrated_total += hydrated,
            Err(e) => tracing::warn!(
                group_id = %group_id,
                "member-certificate reconcile: roster persist failed: {e}"
            ),
        }
    }
    hydrated_total
}

async fn apply_verified_certificate_event(state: &AppState, event: &x0x::VerifiedCertificate) {
    let agent_hex = hex::encode(event.agent_id.as_bytes());
    let digest_hex = event.digest_hex();
    let candidate_groups: Vec<String> = {
        let groups = state.named_groups.read().await;
        groups
            .iter()
            .filter(|(_, info)| {
                info.members_v2.get(&agent_hex).is_some_and(|m| {
                    m.certificate.is_none()
                        && m.certificate_digest.as_deref() == Some(digest_hex.as_str())
                })
            })
            .map(|(id, _)| id.clone())
            .collect()
    };
    for group_id in candidate_groups {
        let membership = routes::named_groups::group_membership_lock(state, &group_id).await;
        let _serialized = membership.lock().await;
        let pairs = vec![(agent_hex.clone(), event.certificate.clone())];
        let group_key = group_id.clone();
        let outcome = routes::named_groups::persist_named_groups_mutation(state, |groups| {
            groups
                .get_mut(&group_key)
                .is_some_and(|info| info.hydrate_member_certificates(&pairs) > 0)
        })
        .await;
        if let Err(e) = outcome {
            tracing::warn!(
                group_id = %group_id,
                member = %agent_hex,
                "member-certificate bridge: roster persist failed: {e}"
            );
        }
    }
}

/// F1: one bridge run — a full cache reconcile, then event consumption.
/// `RecvError::Lagged` (the subscriber fell more than the 256-slot event
/// ring behind) logs and re-runs the FULL reconcile — mirroring the
/// network gatekeeper's Lagged handling (network.rs) — so backpressure can
/// never silently drop a hydration. Exits when shutdown is requested or
/// the event ring closes.
async fn run_member_certificate_bridge(
    state: Arc<AppState>,
    mut events: broadcast::Receiver<x0x::VerifiedCertificate>,
) {
    if !reconcile_member_certificates_shielded(&state).await {
        return;
    }
    let mut shutdown = state.shutdown_notify.subscribe();
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            received = events.recv() => match received {
                Ok(event) => {
                    let apply_state = Arc::clone(&state);
                    let applied = state
                        .run_shielded(Box::pin(async move {
                            apply_verified_certificate_event(&apply_state, &event).await;
                        }))
                        .await;
                    if applied.is_none() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!(
                        skipped,
                        "verified-certificate ring overflowed; re-running full member-certificate reconcile"
                    );
                    if !reconcile_member_certificates_shielded(&state).await {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }
}

/// #1275: run the full reconcile as a shielded apply. A hydration persists
/// the roster, and the supervisor aborts this worker as soon as shutdown is
/// signalled; shielded, that abort only ends the wait, the write completes
/// and the shutdown drain waits for it. The worker awaits each hydration
/// before it reads the next event, so they still run one at a time.
/// `false` (shutdown refused it, or it panicked) ends the worker; the
/// supervisor then exits on shutdown or restarts it, as after a panic.
async fn reconcile_member_certificates_shielded(state: &Arc<AppState>) -> bool {
    let apply_state = Arc::clone(state);
    state
        .run_shielded(Box::pin(async move {
            reconcile_member_certificates_from_cache(&apply_state).await;
        }))
        .await
        .is_some()
}

async fn supervise_member_certificate_bridge(
    state: Arc<AppState>,
    initial_events: broadcast::Receiver<x0x::VerifiedCertificate>,
) {
    let mut pending_events = Some(initial_events);
    let mut shutdown = state.shutdown_notify.subscribe();
    let mut backoff = Duration::from_secs(1);
    loop {
        if *state.shutdown_notify.borrow() {
            break;
        }
        let events = pending_events
            .take()
            .unwrap_or_else(|| state.agent.subscribe_verified_certificates());
        let mut worker = tokio::spawn(run_member_certificate_bridge(Arc::clone(&state), events));
        tokio::select! {
            _ = shutdown.changed() => {
                worker.abort();
                let _ = worker.await;
                break;
            }
            joined = &mut worker => {
                if *state.shutdown_notify.borrow() {
                    break;
                }
                if joined.is_ok() {
                    tracing::warn!(
                        "member-certificate bridge worker exited early; restarting with a full reconcile"
                    );
                } else {
                    tracing::warn!(
                        "member-certificate bridge worker panicked; restarting with a full reconcile"
                    );
                }
                tokio::time::sleep(backoff).await;
                backoff = std::cmp::min(backoff * 2, Duration::from_secs(60));
            }
        }
    }
}

const DEFAULT_AUTO_PROMOTE_INTERVAL_SECS: u64 = 30;

fn loopback_auto_promote_enabled(bind_address: SocketAddr, loopback_env: Option<&str>) -> bool {
    bind_address.ip().is_loopback() && loopback_env == Some("1")
}

fn resolve_auto_promote_interval(
    bind_address: SocketAddr,
    loopback_env: Option<&str>,
    interval_override_env: Option<&str>,
) -> Duration {
    if loopback_auto_promote_enabled(bind_address, loopback_env) {
        interval_override_env
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&s| s >= 1)
            .map(Duration::from_secs)
            .unwrap_or(Duration::from_secs(DEFAULT_AUTO_PROMOTE_INTERVAL_SECS))
    } else {
        Duration::from_secs(DEFAULT_AUTO_PROMOTE_INTERVAL_SECS)
    }
}

#[cfg(test)]
mod group_card_schedule_tests {
    use super::*;

    #[test]
    fn cards_publish_hourly_while_maintenance_runs_every_ten_minutes() {
        let start = tokio::time::Instant::now();
        let mut schedule = GroupCardSchedule::new(
            Duration::from_secs(DEFAULT_GROUP_CARD_REPUBLISH_SECS),
            start,
        );
        let mut passes = Vec::new();
        while schedule.next_wake() <= start + Duration::from_secs(7_200) {
            let now = schedule.next_wake();
            passes.push(((now - start).as_secs(), schedule.begin_pass(now, 0.0)));
        }
        assert_eq!(passes.len(), 13);
        assert!(passes
            .iter()
            .enumerate()
            .all(|(index, (at, _))| *at == index as u64 * 600));
        let published: Vec<u64> = passes
            .iter()
            .filter_map(|(at, publish)| publish.then_some(*at))
            .collect();
        assert_eq!(published, [0, 3_600, 7_200]);
    }

    #[test]
    fn jitter_only_brings_the_next_publish_forward_by_up_to_a_tenth() {
        let start = tokio::time::Instant::now();
        let interval = Duration::from_secs(DEFAULT_GROUP_CARD_REPUBLISH_SECS);
        for (jitter, expected) in [(0.0, 3_600), (0.5, 3_420), (1.0, 3_240)] {
            let mut schedule = GroupCardSchedule::new(interval, start);
            assert!(schedule.begin_pass(start, jitter));
            assert_eq!(schedule.next_publish - start, Duration::from_secs(expected));
        }
    }

    #[test]
    fn a_configured_short_publish_interval_is_kept() {
        let start = tokio::time::Instant::now();
        let mut schedule = GroupCardSchedule::new(Duration::from_secs(5), start);
        assert!(schedule.begin_pass(start, 0.0));
        assert_eq!(schedule.next_wake(), start + Duration::from_secs(5));
    }
}

#[cfg(test)]
mod auto_promote_gating_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn auto_promote_interval_override_requires_loopback_and_opt_in() {
        let default_interval = Duration::from_secs(DEFAULT_AUTO_PROMOTE_INTERVAL_SECS);
        let loopback_v4: SocketAddr = "127.0.0.1:5483".parse().expect("v4 loopback");
        let loopback_v6: SocketAddr = "[::1]:5483".parse().expect("v6 loopback");

        assert!(loopback_auto_promote_enabled(loopback_v4, Some("1")));
        assert!(loopback_auto_promote_enabled(loopback_v6, Some("1")));
        assert_eq!(
            resolve_auto_promote_interval(loopback_v4, Some("1"), Some("1")),
            Duration::from_secs(1)
        );
        assert_eq!(
            resolve_auto_promote_interval(loopback_v6, Some("1"), Some("5")),
            Duration::from_secs(5)
        );

        // Zero, invalid, or absent overrides fall back to 30 s even on loopback.
        for bad in [None, Some(""), Some("0"), Some("-1"), Some("abc")] {
            assert_eq!(
                resolve_auto_promote_interval(loopback_v4, Some("1"), bad),
                default_interval
            );
        }

        // Loopback without X0X_TEST_AUTO_PROMOTE_LOOPBACK=1 stays at 30 s.
        for flag in [None, Some(""), Some("0"), Some("true")] {
            assert!(!loopback_auto_promote_enabled(loopback_v4, flag));
            assert_eq!(
                resolve_auto_promote_interval(loopback_v4, flag, Some("1")),
                default_interval
            );
        }

        // Non-loopback binds never allow shortening the 15-minute gate.
        for raw in [
            "0.0.0.0:5483",
            "[::]:5483",
            "198.52.3.10:5483",
            "10.0.0.5:5483",
            "192.168.1.10:5483",
        ] {
            let addr: SocketAddr = raw.parse().expect("non-loopback addr");
            assert!(!loopback_auto_promote_enabled(addr, Some("1")));
            assert_eq!(
                resolve_auto_promote_interval(addr, Some("1"), Some("1")),
                default_interval
            );
        }
    }
}

#[cfg(test)]
mod owner_singleton_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn owner_profile_path_resolves_default_install() {
        let config = DaemonConfig {
            user_key_path: None,
            ..DaemonConfig::default()
        };
        let path = owner_profile_path(&config, &None).expect("default install must resolve");
        let expected_home =
            crate::storage::x0x_home_dir().expect("default identity dir resolvable");
        assert!(path.starts_with(&expected_home));
        assert!(path.ends_with("owner.json"));

        let custom = PathBuf::from("/custom/dir/user.key");
        let config = DaemonConfig {
            user_key_path: Some(custom.clone()),
            ..DaemonConfig::default()
        };
        assert_eq!(
            owner_profile_path(&config, &None),
            Some(x0x::profile::OwnerProfile::path_for_key(&custom))
        );

        let dir = PathBuf::from("/instance/data");
        assert_eq!(
            owner_profile_path(&DaemonConfig::default(), &Some(dir.clone())),
            Some(dir.join(x0x::profile::OWNER_PROFILE_FILE))
        );
    }

    #[tokio::test]
    async fn prebuild_enforcement_adopts_then_refuses_mismatch_without_building() {
        use x0x::storage::{load_user_keypair_from, save_user_keypair_to};

        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("user.key");
        let config = DaemonConfig {
            user_key_path: Some(key_path.clone()),
            ..DaemonConfig::default()
        };

        let first = x0x::identity::UserKeypair::generate().unwrap();
        save_user_keypair_to(&first, &key_path).await.unwrap();
        enforce_owner_singleton_prebuild(&config, &None)
            .await
            .unwrap();
        let owner_path = owner_profile_path(&config, &None).unwrap();
        let adopted = x0x::profile::OwnerProfile::load_from(&owner_path)
            .await
            .unwrap()
            .expect("adopted owner record exists");
        assert_eq!(
            adopted.user_id,
            hex::encode(
                load_user_keypair_from(&key_path)
                    .await
                    .unwrap()
                    .user_id()
                    .as_bytes()
            )
        );
        assert_eq!(adopted.key_source, None);

        // Prebuild check also loads owner.json carrying key_source ("phrase-v1").
        let with_source = x0x::profile::OwnerProfile {
            user_id: adopted.user_id.clone(),
            human_name: None,
            key_source: Some("phrase-v1".to_string()),
        };
        with_source.save_to(&owner_path).await.unwrap();
        enforce_owner_singleton_prebuild(&config, &None)
            .await
            .expect("x0xd prebuild must accept owner.json with key_source");

        let second = x0x::identity::UserKeypair::generate().unwrap();
        save_user_keypair_to(&second, &key_path).await.unwrap();
        let err = enforce_owner_singleton_prebuild(&config, &None)
            .await
            .expect_err("mismatched resident key must refuse pre-build");
        assert!(is_owner_mismatch_error(&err));
        let msg = err.to_string();
        let adopt_pos = msg.find("x0x user-id adopt").expect("error names adopt");
        let rotate_pos = msg
            .find("--rotate-owner")
            .expect("error must name the escape hatch");
        assert!(adopt_pos < rotate_pos, "adopt must precede rotate: {msg}");
        assert!(msg.contains("NEW") && msg.contains("overwrite"), "{msg}");
    }

    #[tokio::test]
    async fn prebuild_enforcement_refuses_missing_key_for_recorded_owner() {
        use x0x::storage::save_user_keypair_to;

        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("user.key");
        let config = DaemonConfig {
            user_key_path: Some(key_path.clone()),
            ..DaemonConfig::default()
        };
        let key = x0x::identity::UserKeypair::generate().unwrap();
        save_user_keypair_to(&key, &key_path).await.unwrap();
        enforce_owner_singleton_prebuild(&config, &None)
            .await
            .unwrap();
        crate::w3h_inline::fs::remove_file(&key_path).await.unwrap();

        let err = enforce_owner_singleton_prebuild(&config, &None)
            .await
            .expect_err("missing key for a recorded owner must refuse");
        assert!(!is_owner_mismatch_error(&err));
        assert!(
            err.to_string().contains("user key is missing"),
            "error names the reason: {err}"
        );
        assert!(
            err.to_string().contains("--rotate-owner"),
            "error names the escape hatch: {err}"
        );

        let clean_dir = tempfile::tempdir().unwrap();
        let clean = DaemonConfig {
            user_key_path: Some(clean_dir.path().join("user.key")),
            ..DaemonConfig::default()
        };
        enforce_owner_singleton_prebuild(&clean, &None)
            .await
            .expect("unrecorded install with no key starts anonymously");
    }

    #[tokio::test]
    async fn prebuild_enforcement_refuses_corrupt_user_key() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("user.key");
        crate::w3h_inline::fs::write(&key_path, b"garbage-not-a-key")
            .await
            .unwrap();
        let config = DaemonConfig {
            user_key_path: Some(key_path.clone()),
            ..DaemonConfig::default()
        };
        let err = enforce_owner_singleton_prebuild(&config, &None)
            .await
            .expect_err("corrupt user key must refuse pre-build");
        assert!(!is_owner_mismatch_error(&err));
        assert!(
            err.to_string().contains("unreadable"),
            "error names the reason: {err}"
        );
    }
}

#[cfg(test)]
mod certificate_only_default_install_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    /// #1860: a certificate-only device (owner-issued `agent.cert`, no
    /// `user.key`) on a DEFAULT daemon install — no configured
    /// `identity_dir`, no named instance — loads its certificate from the
    /// default identity home. FAIL-BEFORE: x0xd set the certificate path
    /// only when `identity_dir` was `Some`, so the certificate was never
    /// read and the device ran with no owner identity.
    ///
    /// The default home is pointed at a private temporary directory through
    /// `X0X_HOME`, set before any daemon thread starts. Run it under
    /// nextest (one process per test), as CI does.
    #[tokio::test]
    async fn certificate_only_device_loads_cert_on_default_install() {
        let private_home = tempfile::tempdir().unwrap();
        std::env::set_var("X0X_HOME", private_home.path());
        let home = crate::storage::x0x_home_dir().expect("default identity home resolvable");
        assert_eq!(home, private_home.path(), "default home is the private dir");
        assert!(
            !home.join("user.key").exists(),
            "precondition: the default home holds no user key"
        );

        let owner = crate::identity::UserKeypair::generate().unwrap();
        let device = crate::identity::AgentKeypair::generate().unwrap();
        let device_id = device.agent_id();
        crate::storage::save_agent_keypair_to(&device, home.join("agent.key"))
            .await
            .unwrap();
        let cert = crate::identity::AgentCertificate::issue(&owner, &device).unwrap();
        crate::storage::save_agent_certificate_to(&cert, home.join("agent.cert"))
            .await
            .unwrap();

        let root = tempfile::tempdir().unwrap();
        let config = DaemonConfig {
            data_dir: root.path().join("data"),
            identity_dir: None,
            user_key_path: None,
            api_address: "127.0.0.1:0".parse().unwrap(),
            bind_address: "127.0.0.1:0".parse().unwrap(),
            bootstrap_peers: Some(Vec::new()),
            mdns_enabled: false,
            port_mapping_enabled: false,
            network_id: Some(format!("x0x.test.certonly.{}", std::process::id())),
            ..DaemonConfig::default()
        };
        let handle = serve_with_options(
            config,
            ServeOptions {
                skip_update_check: true,
                cli_no_port_mapping: true,
                cli_disable_peer_cache: true,
                self_update_enabled: false,
                ..ServeOptions::default()
            },
        )
        .await
        .expect("default-install daemon starts");

        let state = handle.test_state.upgrade().expect("live daemon state");
        let identity = state.agent.identity();
        let loaded = identity.agent_certificate().cloned();
        let disclosed = identity.disclosed_user_id();
        let agent_id = state.agent.agent_id();
        let holds_user_key = identity.user_id();
        drop(state);
        handle.shutdown_and_wait().await.expect("clean shutdown");

        assert_eq!(
            agent_id, device_id,
            "the daemon runs as the certified agent"
        );
        assert_eq!(holds_user_key, None, "certificate-only: no user key");
        assert!(
            loaded.is_some(),
            "a certificate-only device on a default install must load ~/.x0x/agent.cert"
        );
        assert_eq!(
            disclosed,
            Some(owner.user_id()),
            "the loaded certificate names its issuing owner"
        );
    }
}

#[cfg(test)]
mod member_certificate_bridge_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{
        reconcile_member_certificates_from_cache, run_member_certificate_bridge,
        supervise_member_certificate_bridge, AppState,
    };
    use crate as x0x;
    use crate::server::routes::named_groups::tests::secure_endpoint_test_state;
    use std::sync::Arc;

    /// Zeroed machine id keeps the insert purely in the identity cache
    /// (no direct-messaging registration).
    fn cached_cert_entry(
        agent_id: x0x::identity::AgentId,
        cert: x0x::identity::AgentCertificate,
    ) -> x0x::DiscoveredAgent {
        x0x::DiscoveredAgent {
            agent_id,
            machine_id: x0x::identity::MachineId([0u8; 32]),
            user_id: None,
            addresses: vec![],
            announced_at: 1,
            last_seen: 1,
            machine_public_key: Vec::new(),
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: vec![],
            relay_candidates: vec![],
            cert_not_after: cert.not_after(),
            agent_certificate: Some(cert),
            agent_public_key: Vec::new(),
            cert_digest: None,
            self_name: None,
        }
    }

    fn group_with_digest_only_members(
        members: &[(x0x::identity::AgentId, x0x::identity::AgentCertificate)],
    ) -> (String, x0x::groups::GroupInfo) {
        let mut info = x0x::groups::GroupInfo::new(
            "bridge-test".to_string(),
            String::new(),
            x0x::identity::AgentId([0xB7; 32]),
            format!("bridge-{}-mls", members.len()),
        );
        for (agent_id, cert) in members {
            let agent_hex = hex::encode(agent_id.as_bytes());
            info.add_member(
                agent_hex.clone(),
                x0x::groups::GroupRole::Member,
                None,
                None,
            );
            let digest = x0x::groups::owner_cert::certificate_digest_hex(cert);
            if let Some(m) = info.members_v2.get_mut(&agent_hex) {
                m.certificate_digest = Some(digest);
            }
        }
        let stable_id = info.stable_group_id().to_string();
        (stable_id, info)
    }

    async fn member_of(
        state: &AppState,
        group_id: &str,
        agent_hex: &str,
    ) -> x0x::groups::GroupMember {
        let groups = state.named_groups.read().await;
        groups
            .get(group_id)
            .unwrap_or_else(|| panic!("group {group_id} present"))
            .members_v2
            .get(agent_hex)
            .cloned()
            .expect("member seat present")
    }

    #[tokio::test]
    async fn prepopulated_cache_reconciles_without_any_event() {
        let user = x0x::identity::UserKeypair::generate().unwrap();
        let member_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let cert = x0x::identity::AgentCertificate::issue(&user, &member_kp).unwrap();
        let agent_hex = hex::encode(member_kp.agent_id().as_bytes());

        let (state, _dir) = secure_endpoint_test_state().await.unwrap();
        let (group_id, info) =
            group_with_digest_only_members(&[(member_kp.agent_id(), cert.clone())]);
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info);

        state
            .agent
            .insert_discovered_agent_for_testing(cached_cert_entry(
                member_kp.agent_id(),
                cert.clone(),
            ))
            .await;

        let hydrated = reconcile_member_certificates_from_cache(&state).await;
        assert_eq!(hydrated, 1, "the digest-only seat must hydrate from cache");
        let m = member_of(&state, &group_id, &agent_hex).await;
        assert!(m.certificate.as_ref().is_some_and(|c| *c == cert));
        assert_eq!(
            m.certificate_digest.as_deref(),
            Some(x0x::groups::owner_cert::certificate_digest_hex(&cert).as_str()),
            "hydration keeps the committed digest"
        );

        let on_disk = crate::w3h_inline::fs::read_to_string(state.named_groups_path.clone())
            .await
            .unwrap();
        assert!(
            on_disk.contains(&agent_hex),
            "hydration must reach the persisted roster store"
        );
    }

    /// WHY (F1 (iii)): a slow consumer that falls more than the 256-slot
    /// event ring behind gets `RecvError::Lagged` — the missed events are
    /// GONE from the channel, so the bridge must re-run the full reconcile
    /// and hydrate from the cache. The flood below is serialized behind the
    /// worker's own `named_groups` read (the test holds the write lock
    /// while 300+ certificates land), making the overflow deterministic:
    /// the worker cannot poll while blocked in its first apply.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lagged_receiver_recovers_via_full_reconcile() {
        let user = x0x::identity::UserKeypair::generate().unwrap();
        let a_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let b_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let cert_a = x0x::identity::AgentCertificate::issue(&user, &a_kp).unwrap();
        let cert_b = x0x::identity::AgentCertificate::issue(&user, &b_kp).unwrap();
        let hex_a = hex::encode(a_kp.agent_id().as_bytes());
        let hex_b = hex::encode(b_kp.agent_id().as_bytes());

        let (state, _dir) = secure_endpoint_test_state().await.unwrap();
        let (group_id, info) = group_with_digest_only_members(&[
            (a_kp.agent_id(), cert_a.clone()),
            (b_kp.agent_id(), cert_b.clone()),
        ]);
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info);

        let rx = state.agent.subscribe_verified_certificates();
        let worker = tokio::spawn(run_member_certificate_bridge(Arc::clone(&state), rx));

        {
            let _roster_guard = state.named_groups.write().await;
            state
                .agent
                .insert_discovered_agent_for_testing(cached_cert_entry(
                    a_kp.agent_id(),
                    cert_a.clone(),
                ))
                .await;
            let filler_kp = x0x::identity::AgentKeypair::generate().unwrap();
            let filler_cert = x0x::identity::AgentCertificate::issue(&user, &filler_kp).unwrap();
            for i in 0u16..300 {
                let mut id = [0u8; 32];
                id[..2].copy_from_slice(&i.to_be_bytes());
                state
                    .agent
                    .insert_discovered_agent_for_testing(cached_cert_entry(
                        x0x::identity::AgentId(id),
                        filler_cert.clone(),
                    ))
                    .await;
            }
            state
                .agent
                .insert_discovered_agent_for_testing(cached_cert_entry(
                    b_kp.agent_id(),
                    cert_b.clone(),
                ))
                .await;
        }

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let b = member_of(&state, &group_id, &hex_b).await;
            if b.certificate.is_some() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "Lagged recovery must re-hydrate member B within the deadline"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }

        let a = member_of(&state, &group_id, &hex_a).await;
        let b = member_of(&state, &group_id, &hex_b).await;
        assert!(a.certificate.as_ref().is_some_and(|c| *c == cert_a));
        assert!(b.certificate.as_ref().is_some_and(|c| *c == cert_b));

        let _ = state.shutdown_notify.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(10), worker)
            .await
            .expect("bridge worker exits on shutdown")
            .expect("bridge worker exited cleanly");
    }

    #[tokio::test]
    async fn second_reconcile_run_hydrates_nothing() {
        let user = x0x::identity::UserKeypair::generate().unwrap();
        let member_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let cert = x0x::identity::AgentCertificate::issue(&user, &member_kp).unwrap();
        let agent_hex = hex::encode(member_kp.agent_id().as_bytes());

        let (state, _dir) = secure_endpoint_test_state().await.unwrap();
        let (group_id, info) =
            group_with_digest_only_members(&[(member_kp.agent_id(), cert.clone())]);
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info);
        state
            .agent
            .insert_discovered_agent_for_testing(cached_cert_entry(
                member_kp.agent_id(),
                cert.clone(),
            ))
            .await;

        assert_eq!(reconcile_member_certificates_from_cache(&state).await, 1);
        let first = member_of(&state, &group_id, &agent_hex).await;
        assert!(first.certificate.is_some());

        assert_eq!(
            reconcile_member_certificates_from_cache(&state).await,
            0,
            "the second sweep must find no digest-only seat to hydrate"
        );
        let second = member_of(&state, &group_id, &agent_hex).await;
        assert_eq!(
            second.updated_at, first.updated_at,
            "an idempotent sweep must not re-stamp the member"
        );
        assert_eq!(second.certificate, first.certificate);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn issue1275_hydration_is_not_aborted_mid_write_at_shutdown() {
        use crate::server::routes::named_groups::atomic_write_test_seam;
        use crate::server::routes::named_groups::tests::issue1275_listener_apply_shield::stop_while_write_parked;

        let user = x0x::identity::UserKeypair::generate().unwrap();
        let member_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let cert = x0x::identity::AgentCertificate::issue(&user, &member_kp).unwrap();
        let agent_hex = hex::encode(member_kp.agent_id().as_bytes());

        let (state, _dir) = secure_endpoint_test_state().await.unwrap();
        let (group_id, info) =
            group_with_digest_only_members(&[(member_kp.agent_id(), cert.clone())]);
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info);
        let path = state.named_groups_path.clone();
        let pause = atomic_write_test_seam::arm(&path);
        let rx = state.agent.subscribe_verified_certificates();
        let supervisor = tokio::spawn(supervise_member_certificate_bridge(Arc::clone(&state), rx));
        state
            .agent
            .insert_discovered_agent_for_testing(cached_cert_entry(
                member_kp.agent_id(),
                cert.clone(),
            ))
            .await;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        while !pause.reached() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the hydration parks in its roster write"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let _ = state.shutdown_notify.send(true);
        let outcome = stop_while_write_parked(&state, vec![supervisor], &pause, &path, &agent_hex)
            .await
            .unwrap();
        assert!(
            outcome.apply_completed(),
            "the hydration must finish its roster write at shutdown: {outcome:?}"
        );
        let member = member_of(&state, &group_id, &agent_hex).await;
        assert!(member.certificate.as_ref().is_some_and(|c| *c == cert));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn supervisor_respawns_worker_and_reconciles_after_death() {
        let user = x0x::identity::UserKeypair::generate().unwrap();
        let a_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let b_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let cert_a = x0x::identity::AgentCertificate::issue(&user, &a_kp).unwrap();
        let cert_b = x0x::identity::AgentCertificate::issue(&user, &b_kp).unwrap();
        let hex_a = hex::encode(a_kp.agent_id().as_bytes());
        let hex_b = hex::encode(b_kp.agent_id().as_bytes());

        let (state, _dir) = secure_endpoint_test_state().await.unwrap();
        let (group_id, info) = group_with_digest_only_members(&[
            (a_kp.agent_id(), cert_a.clone()),
            (b_kp.agent_id(), cert_b.clone()),
        ]);
        state
            .named_groups
            .write()
            .await
            .insert(group_id.clone(), info);

        let (event_tx, event_rx) = tokio::sync::broadcast::channel::<x0x::VerifiedCertificate>(8);
        let supervisor = tokio::spawn(supervise_member_certificate_bridge(
            std::sync::Arc::clone(&state),
            event_rx,
        ));

        let digest_a = *blake3::hash(bincode::serialize(&cert_a).unwrap().as_slice()).as_bytes();
        let _ = event_tx.send(x0x::VerifiedCertificate {
            agent_id: a_kp.agent_id(),
            certificate: cert_a.clone(),
            digest: digest_a,
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if member_of(&state, &group_id, &hex_a)
                .await
                .certificate
                .is_some()
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "worker 1 must apply the synthetic event (proof of life past its initial reconcile)"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }

        drop(event_tx);
        state.agent.identity_discovery_cache().write().await.insert(
            b_kp.agent_id(),
            cached_cert_entry(b_kp.agent_id(), cert_b.clone()),
        );

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if member_of(&state, &group_id, &hex_b)
                .await
                .certificate
                .is_some()
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the respawned worker's reconcile must hydrate the digest-only seat created while it was down"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let b = member_of(&state, &group_id, &hex_b).await;
        assert!(b.certificate.as_ref().is_some_and(|c| *c == cert_b));
        assert_eq!(
            b.certificate_digest.as_deref(),
            Some(x0x::groups::owner_cert::certificate_digest_hex(&cert_b).as_str())
        );

        let _ = state.shutdown_notify.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(10), supervisor)
            .await
            .expect("supervisor exits on shutdown")
            .expect("supervisor task completed cleanly");
    }
}

#[cfg(test)]
mod startup_update_check_tests {
    use crate::server::{serve_with_options, DaemonConfig, ServeOptions};
    use std::time::{Duration, Instant};

    struct ApiBaseOverrideGuard {
        previous: Option<String>,
    }

    impl ApiBaseOverrideGuard {
        fn set(base: String) -> Self {
            let mut slot = crate::upgrade::monitor::TEST_API_BASE_OVERRIDE
                .lock()
                .expect("TEST_API_BASE_OVERRIDE poisoned");
            let previous = slot.clone();
            *slot = Some(base);
            Self { previous }
        }
    }

    impl Drop for ApiBaseOverrideGuard {
        fn drop(&mut self) {
            if let Ok(mut slot) = crate::upgrade::monitor::TEST_API_BASE_OVERRIDE.lock() {
                *slot = self.previous.take();
            }
        }
    }

    /// #1086: the startup update check used to be awaited BEFORE the API
    /// listener bound, so on a host whose update endpoint is a black hole
    /// (firewalled TCP 443 egress) the API bind, `api.port`, and every
    /// later startup log line stalled for the monitor's 30 s HTTP timeout.
    /// The check now runs as a background task spawned after the bind.
    ///
    /// Observable contract: with `[update] enabled`, self-update not
    /// skipped, and an update source that accepts connections and never
    /// responds, the API answers `/health` within seconds while the check
    /// is still hung. With the pre-#1086 ordering restored (the check
    /// awaited before the bind), this test fails: the `serve_with_options`
    /// await itself stalls on the black hole for the 30 s client timeout,
    /// blowing the 20 s budget — deliberately below the stall, generous for
    /// slow CI startup.
    #[tokio::test]
    async fn api_readiness_does_not_wait_for_the_startup_update_check() {
        use std::io::Read;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let blackhole =
            std::net::TcpListener::bind("127.0.0.1:0").expect("bind black-hole listener");
        let blackhole_addr = blackhole.local_addr().expect("black-hole address");
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_counter = Arc::clone(&accepted);
        std::thread::spawn(move || {
            let mut held = Vec::new();
            while let Ok((mut stream, _)) = blackhole.accept() {
                let _ = stream.read(&mut [0u8; 1024]);
                accepted_counter.fetch_add(1, Ordering::SeqCst);
                held.push(stream);
            }
        });

        let _api_base = ApiBaseOverrideGuard::set(format!("http://{blackhole_addr}"));

        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            identity_dir: Some(dir.path().join("identity")),
            api_address: "127.0.0.1:0".parse().expect("loopback api address"),
            bind_address: "127.0.0.1:0".parse().expect("loopback quic address"),
            bootstrap_peers: Some(Vec::new()),
            network_id: Some("issue-1086.update-check-readiness".to_string()),
            mdns_enabled: false,
            ..DaemonConfig::default()
        };
        config.history.enabled = false;
        assert!(
            config.update.enabled,
            "`[update] enabled` must be the default for this test to mean anything"
        );
        let options = ServeOptions {
            skip_update_check: false,
            cli_no_port_mapping: true,
            cli_disable_peer_cache: true,
            self_update_enabled: true,
            ..ServeOptions::default()
        };

        let handle =
            tokio::time::timeout(Duration::from_secs(20), serve_with_options(config, options))
                .await
                .expect("serve must not wait on the startup update check (20 s budget)")
                .expect("hermetic serve");

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("http client");
        let health_url = format!("http://{}/health", handle.local_addr());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match client.get(&health_url).send().await {
                Ok(resp) if resp.status().is_success() => break,
                _ if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                other => panic!("`/health` must answer while the update check is hung: {other:?}"),
            }
        }

        // The checks must actually have engaged the update source — otherwise
        // the gates were off and the readiness assert above was vacuous.
        // Two distinct fetches go through the override — the startup check
        // and the startup manifest broadcast (`broadcast_current_manifest`)
        // — so `>= 1` would also pass on the broadcast alone with the
        // startup check never running.
        let deadline = Instant::now() + Duration::from_secs(5);
        while accepted.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            accepted.load(Ordering::SeqCst) >= 2,
            "the startup update check and the startup manifest broadcast must \
             both be fetching from the update source"
        );

        tokio::time::timeout(Duration::from_secs(30), handle.shutdown_and_wait())
            .await
            .expect("shutdown must complete despite the hung update check")
            .expect("clean shutdown");
    }
}

#[cfg(test)]
mod relay_serving_wiring_tests {
    use crate::server::{serve_with_options, DaemonConfig, ServeOptions};
    use std::time::Duration;

    /// RAII guard: removes `X0X_RELAY_OPT_IN` on construction and on drop so
    /// a daemon run that sets the flag cannot leak it into a later case in the
    /// same test.
    struct RelayOptInEnvGuard;
    impl RelayOptInEnvGuard {
        fn arm() -> Self {
            // SAFETY: test-only env mutation; Drop restores a clean state.
            std::env::remove_var("X0X_RELAY_OPT_IN");
            Self
        }
    }
    impl Drop for RelayOptInEnvGuard {
        fn drop(&mut self) {
            // SAFETY: paired with [`RelayOptInEnvGuard::arm`].
            std::env::remove_var("X0X_RELAY_OPT_IN");
        }
    }

    /// Returns `(relay_service_enabled, gossip_participation_mode)`.
    ///
    /// Clears `X0X_RELAY_OPT_IN` before and after the daemon run so each
    /// test case starts from a clean process environment regardless of what
    /// a previous case may have set via the startup normalisation at
    /// `serve_with_options`.
    async fn daemon_relay_state(toml_key: Option<bool>, cli_relay: bool) -> (bool, String) {
        let _guard = RelayOptInEnvGuard::arm();
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            identity_dir: Some(dir.path().join("identity")),
            api_address: "127.0.0.1:0".parse().expect("loopback api address"),
            bind_address: "127.0.0.1:0".parse().expect("loopback quic address"),
            bootstrap_peers: Some(Vec::new()),
            network_id: Some("issue-1642.relay-serving-wiring".to_string()),
            mdns_enabled: false,
            relay_service_enabled: toml_key,
            ..DaemonConfig::default()
        };
        config.history.enabled = false;
        let options = ServeOptions {
            skip_update_check: true,
            cli_no_port_mapping: true,
            cli_disable_peer_cache: true,
            cli_relay,
            ..ServeOptions::default()
        };
        let handle =
            tokio::time::timeout(Duration::from_secs(30), serve_with_options(config, options))
                .await
                .expect("serve within 30 s")
                .expect("hermetic serve");
        let token = std::fs::read_to_string(dir.path().join("api-token")).expect("api token");
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("http client");
        let addr = handle.local_addr();
        let connectivity: serde_json::Value = client
            .get(format!("http://{addr}/diagnostics/connectivity"))
            .bearer_auth(token.trim())
            .send()
            .await
            .expect("connectivity request")
            .json()
            .await
            .expect("connectivity json");
        let gossip: serde_json::Value = client
            .get(format!("http://{addr}/diagnostics/gossip"))
            .bearer_auth(token.trim())
            .send()
            .await
            .expect("gossip request")
            .json()
            .await
            .expect("gossip json");
        tokio::time::timeout(Duration::from_secs(30), handle.shutdown_and_wait())
            .await
            .expect("shutdown within 30 s")
            .expect("clean shutdown");
        let relay_enabled = connectivity["services"]["relay_enabled"]
            .as_bool()
            .expect("services.relay_enabled is a bool");
        let mode = gossip["participation"]["mode"]
            .as_str()
            .expect("participation.mode is a string")
            .to_owned();
        (relay_enabled, mode)
    }

    /// #1642: the value read back is the ant-quic node status, so this fails
    /// when either the daemon resolution or the ant-quic builder call is lost.
    #[tokio::test]
    async fn daemon_relay_serving_follows_participation_and_explicit_key() {
        let (relay, _) = daemon_relay_state(None, false).await;
        assert!(!relay, "Leaf default");

        let (relay, _) = daemon_relay_state(None, true).await;
        assert!(relay, "Full default");

        let (relay, mode) = daemon_relay_state(Some(true), false).await;
        assert!(relay, "Leaf opt-in");
        assert_eq!(
            mode, "leaf",
            "Leaf opt-in: participation must be Leaf, not Full \
             (a Full result means X0X_RELAY_OPT_IN leaked from a prior case)"
        );

        let (relay, _) = daemon_relay_state(Some(false), true).await;
        assert!(!relay, "Full opt-out");
    }
}

#[cfg(test)]
mod socks_startup_port_release_tests {
    use std::time::Duration;

    use crate::server::{serve_with_options, DaemonConfig, ServeOptions};

    /// The first port the kernel hands to a port-0 bind.
    fn ephemeral_range_start() -> u16 {
        #[cfg(target_os = "linux")]
        if let Ok(range) = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range") {
            if let Some(start) = range.split_whitespace().next().and_then(|p| p.parse().ok()) {
                return start;
            }
        }
        // macOS and Windows start at 49152.
        49_152
    }

    /// A free loopback port below the ephemeral range (#2145). The test has
    /// to free the port before startup binds it, and startup takes seconds.
    /// A port from a port-0 bind could be handed in that gap to any other
    /// port-0 bind (this daemon's API listener, or a test running beside
    /// it); one below the range can only collide with an explicit bind.
    fn free_port_below_the_ephemeral_range() -> u16 {
        let hi = ephemeral_range_start().min(32_000);
        let lo = hi.saturating_sub(2_000).max(1_024);
        let span = hi - lo;
        assert!(span > 0, "no ports below the ephemeral range start {hi}");
        let offset = (std::process::id() % u32::from(span)) as u16;
        (0..span)
            .map(|i| lo + (offset + i) % span)
            .find(|&port| std::net::TcpListener::bind(("127.0.0.1", port)).is_ok())
            .expect("a free loopback port below the ephemeral range")
    }

    #[tokio::test]
    async fn startup_failure_after_socks_bind_releases_the_port() {
        let port = free_port_below_the_ephemeral_range();

        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            identity_dir: Some(dir.path().join("identity")),
            api_address: "127.0.0.1:0".parse().expect("loopback api address"),
            bind_address: "127.0.0.1:0".parse().expect("loopback quic address"),
            bootstrap_peers: Some(Vec::new()),
            network_id: Some("socks.startup-port-release".to_string()),
            mdns_enabled: false,
            ..DaemonConfig::default()
        };
        config.history.enabled = false;
        config.socks.listen = Some(
            format!("127.0.0.1:{port}")
                .parse()
                .expect("loopback socks address"),
        );

        let profile_path = crate::profile::SelfProfile::path_in(&config.data_dir);
        std::fs::create_dir_all(&config.data_dir).expect("data dir");
        // `{}` parses as an empty profile. Non-JSON is what `load_from` rejects.
        std::fs::write(&profile_path, b"not-json").expect("corrupt self-profile");

        let acl = "\
[connect]
enabled = true

[[connect.allow]]
agent_id = \"abababababababababababababababababababababababababababababababab\"
machine_id = \"abababababababababababababababababababababababababababababababab\"
targets = [\"127.0.0.1:22\"]
";
        let connect_policy =
            crate::connect::parse_connect_policy(std::path::Path::new("connect-acl.toml"), 0, acl)
                .expect("minimal loopback connect acl");
        let options = ServeOptions {
            skip_update_check: true,
            cli_no_port_mapping: true,
            cli_disable_peer_cache: true,
            self_update_enabled: false,
            connect_policy,
            ..ServeOptions::default()
        };

        let started =
            tokio::time::timeout(Duration::from_secs(45), serve_with_options(config, options))
                .await
                .expect("startup failure must not hang");
        let err = match started {
            Err(err) => err,
            Ok(_handle) => panic!("corrupt self-profile must fail startup"),
        };
        let chain = format!("{err:#}");
        assert!(
            chain.contains("self-profile"),
            "startup must fail at self-profile load after SOCKS bind, got: {chain}"
        );

        let rebound = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match std::net::TcpListener::bind(("127.0.0.1", port)) {
                    Ok(listener) => return listener,
                    Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            }
        })
        .await
        .expect("SOCKS port must be free after startup failure");
        drop(rebound);
    }
}

#[cfg(all(test, unix))]
mod connect_acl_warning_tests {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use crate::connect::{load_connect_policy, LoadMode};
    use crate::server::{serve_with_options, DaemonConfig, ServeOptions};

    const RISKY_ACL: &str = "[connect]\nenabled = true\n[[connect.allow]]\n\
         principal = \"owner\"\ntargets = [\"127.0.0.1:1-65535\"]\n";
    const NARROW_ACL: &str = "[connect]\nenabled = true\n[[connect.allow]]\n\
         principal = \"owner\"\ntargets = [\"127.0.0.1:22\"]\n";

    /// A risky ACL still loads and starts the daemon; its findings are in
    /// `/diagnostics/connect` and go away on reload once the file is fixed.
    #[tokio::test]
    async fn risky_acl_starts_with_warnings_that_clear_on_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let acl_path = dir.path().join("connect-acl.toml");
        std::fs::write(&acl_path, RISKY_ACL).expect("write acl");
        std::fs::set_permissions(&acl_path, std::fs::Permissions::from_mode(0o666))
            .expect("chmod acl");
        let mut config = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            identity_dir: Some(dir.path().join("identity")),
            api_address: "127.0.0.1:0".parse().expect("loopback api address"),
            bind_address: "127.0.0.1:0".parse().expect("loopback quic address"),
            bootstrap_peers: Some(Vec::new()),
            network_id: Some("connect-acl.warnings".to_string()),
            mdns_enabled: false,
            ..DaemonConfig::default()
        };
        config.history.enabled = false;
        let options = ServeOptions {
            skip_update_check: true,
            cli_no_port_mapping: true,
            cli_disable_peer_cache: true,
            self_update_enabled: false,
            connect_policy: load_connect_policy(Some(&acl_path), LoadMode::ExplicitPath)
                .await
                .expect("risky ACL is still accepted"),
            ..ServeOptions::default()
        };
        let handle =
            tokio::time::timeout(Duration::from_secs(30), serve_with_options(config, options))
                .await
                .expect("serve within 30 s")
                .expect("hermetic serve");
        let addr = handle.local_addr();
        let token = std::fs::read_to_string(dir.path().join("api-token")).expect("api token");
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("http client");
        let warnings = || async {
            let body: serde_json::Value = client
                .get(format!("http://{addr}/diagnostics/connect"))
                .bearer_auth(token.trim())
                .send()
                .await
                .expect("diagnostics request")
                .json()
                .await
                .expect("diagnostics json");
            serde_json::from_value::<Vec<String>>(body["acl_warnings"].clone())
                .expect("acl_warnings is a list of strings")
        };

        let before = warnings().await;
        assert_eq!(before.len(), 3, "{before:?}");
        assert!(before[0].contains("spans 65535 ports"), "{before:?}");
        assert!(
            before[1].contains(&format!("REST API port {}", addr.port())),
            "the bound port is used, not the configured 0: {before:?}"
        );
        assert!(before[2].contains("mode 0666"), "{before:?}");

        std::fs::write(&acl_path, NARROW_ACL).expect("narrow acl");
        std::fs::set_permissions(&acl_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod acl");
        let reload = client
            .post(format!("http://{addr}/acl/reload"))
            .bearer_auth(token.trim())
            .send()
            .await
            .expect("reload request");
        assert!(reload.status().is_success(), "{}", reload.status());
        let after = warnings().await;
        assert!(after.is_empty(), "{after:?}");

        tokio::time::timeout(Duration::from_secs(30), handle.shutdown_and_wait())
            .await
            .expect("shutdown within 30 s")
            .expect("clean shutdown");
    }
}

// GHSA-rr9m-cvx5-pmv9 (fixed in v0.46.5): regression tests for ADR 0115
// (Accepted), identity discovery authority. Test builds only.
#[cfg(test)]
mod identity_ingest_authority_tests;

#[cfg(test)]
mod revocation_group_seen_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::revocation_group_seen_check;
    use crate as x0x;
    use crate::server::routes::named_groups::tests::secure_endpoint_test_state;

    fn self_revocation(kp: &x0x::identity::AgentKeypair) -> x0x::revocation::RevocationRecord {
        x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::Agent(kp.agent_id()),
            kp.public_key(),
            kp.secret_key(),
            1_000,
            None,
        )
        .expect("sign")
    }

    #[tokio::test]
    async fn the_roster_check_publishes_an_active_member_and_not_a_removed_one() {
        let (state, _dir) = secure_endpoint_test_state().await.expect("state");
        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        let active = x0x::identity::AgentKeypair::generate().expect("keypair");
        let removed = x0x::identity::AgentKeypair::generate().expect("keypair");
        let removed_hex = hex::encode(removed.agent_id().as_bytes());
        let mut info = x0x::groups::GroupInfo::with_policy(
            "g".to_string(),
            String::new(),
            x0x::identity::AgentId([0x33; 32]),
            "00112233445566778899aabbccddeeff".to_string(),
            x0x::groups::policy::GroupPolicy {
                admission: x0x::groups::policy::GroupAdmission::InviteOnly,
                ..x0x::groups::policy::GroupPolicy::default()
            },
        );
        for hex_id in [
            local_hex,
            hex::encode(active.agent_id().as_bytes()),
            removed_hex.clone(),
        ] {
            info.add_member(hex_id, x0x::groups::GroupRole::Member, None, None);
        }
        info.remove_member(&removed_hex, Some(hex::encode([0x33u8; 32])));
        state
            .named_groups
            .write()
            .await
            .insert("g".to_string(), info);
        state
            .agent
            .set_revocation_group_seen(revocation_group_seen_check(&state));

        let set = state.agent.revocation_set();
        let active_record = self_revocation(&active);
        {
            let mut guard = set.write().await;
            assert!(guard
                .verify_and_insert(active_record.clone(), None)
                .expect("insert"));
            assert!(guard
                .verify_and_insert(self_revocation(&removed), None)
                .expect("insert"));
            assert!(guard.published_records().is_empty());
        }
        assert!(
            x0x::mark_seen_revocation_subjects(&set, &state.agent.revocation_seen_sources()).await
        );
        let guard = set.read().await;
        assert_eq!(
            guard
                .published_records()
                .iter()
                .map(x0x::revocation::RevocationRecord::record_hash)
                .collect::<Vec<_>>(),
            vec![active_record.record_hash()],
            "an active member is published; a removed one is not"
        );
        assert!(
            guard.is_agent_revoked(&removed.agent_id()),
            "held, unpublished"
        );
    }

    #[tokio::test]
    async fn a_held_roster_lock_still_publishes_an_active_member_1867() {
        use std::sync::Arc;
        use std::time::Duration;

        let (state, _dir) = secure_endpoint_test_state().await.expect("state");
        let active = x0x::identity::AgentKeypair::generate().expect("keypair");
        let mut info = x0x::groups::GroupInfo::with_policy(
            "g".to_string(),
            String::new(),
            x0x::identity::AgentId([0x33; 32]),
            "00112233445566778899aabbccddeeff".to_string(),
            x0x::groups::policy::GroupPolicy {
                admission: x0x::groups::policy::GroupAdmission::InviteOnly,
                ..x0x::groups::policy::GroupPolicy::default()
            },
        );
        for agent in [state.agent.agent_id(), active.agent_id()] {
            let hex_id = hex::encode(agent.as_bytes());
            info.add_member(hex_id, x0x::groups::GroupRole::Member, None, None);
        }
        state
            .named_groups
            .write()
            .await
            .insert("g".to_string(), info);
        let inner = revocation_group_seen_check(&state);
        let reached = Arc::new(tokio::sync::Notify::new());
        let signal = Arc::clone(&reached);
        state
            .agent
            .set_revocation_group_seen(Arc::new(move |agent| {
                signal.notify_one();
                inner(agent)
            }));

        let record = self_revocation(&active);
        let roster = state.named_groups.write().await;
        let task_state = Arc::clone(&state);
        let task_record = record.clone();
        let apply = tokio::spawn(async move {
            task_state
                .agent
                .ingest_eviction_handoff_revocation(task_record, None)
                .await
        });
        tokio::time::timeout(Duration::from_secs(60), reached.notified())
            .await
            .expect("the apply path reaches the group check");
        drop(roster);
        let held = tokio::time::timeout(Duration::from_secs(60), apply)
            .await
            .expect("the apply path finishes")
            .expect("join")
            .expect("apply");
        assert!(held);
        let published = state
            .agent
            .revocation_set()
            .read()
            .await
            .published_records()
            .iter()
            .map(x0x::revocation::RevocationRecord::record_hash)
            .collect::<Vec<_>>();
        assert_eq!(
            published,
            vec![record.record_hash()],
            "a member seen behind a held roster lock is published"
        );
    }

    #[tokio::test]
    async fn the_roster_is_read_one_time_for_all_held_strangers_1867() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let (state, _dir) = secure_endpoint_test_state().await.expect("state");
        let members: Vec<_> = (0..3)
            .map(|_| x0x::identity::AgentKeypair::generate().expect("keypair"))
            .collect();
        let mut info = x0x::groups::GroupInfo::with_policy(
            "g".to_string(),
            String::new(),
            x0x::identity::AgentId([0x33; 32]),
            "00112233445566778899aabbccddeeff".to_string(),
            x0x::groups::policy::GroupPolicy {
                admission: x0x::groups::policy::GroupAdmission::InviteOnly,
                ..x0x::groups::policy::GroupPolicy::default()
            },
        );
        info.add_member(
            hex::encode(state.agent.agent_id().as_bytes()),
            x0x::groups::GroupRole::Member,
            None,
            None,
        );
        let set = state.agent.revocation_set();
        for member in &members {
            let hex_id = hex::encode(member.agent_id().as_bytes());
            info.add_member(hex_id, x0x::groups::GroupRole::Member, None, None);
            assert!(set
                .write()
                .await
                .verify_and_insert(self_revocation(member), None)
                .expect("insert"));
        }
        state
            .named_groups
            .write()
            .await
            .insert("g".to_string(), info);
        let inner = revocation_group_seen_check(&state);
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        state
            .agent
            .set_revocation_group_seen(Arc::new(move |agents| {
                count.fetch_add(1, Ordering::SeqCst);
                inner(agents)
            }));

        assert!(
            x0x::mark_seen_revocation_subjects(&set, &state.agent.revocation_seen_sources()).await
        );
        // The test home can hold strangers' records of other tests, so
        // the proof is by record, not by count.
        let published: Vec<_> = set
            .read()
            .await
            .published_records()
            .iter()
            .map(x0x::revocation::RevocationRecord::record_hash)
            .collect();
        for member in &members {
            assert!(published.contains(&self_revocation(member).record_hash()));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one roster read");
    }

    #[tokio::test]
    async fn leaf_protocol_daemon_handlers_and_maintenance_end_to_end() {
        use super::{handle_leaf_protocol_inbound, plan_leaf_maintenance_ops};
        use std::sync::atomic::AtomicU64;
        use std::sync::Arc;
        use x0x::gossip::{ParticipationMode, PubSubManager, SigningContext};
        use x0x::leaf_protocol::{
            leaf_topic_id, LeafFilterMessage, LeafFilterOp, LeafLightPushMessage,
            LeafLightPushStatus, LeafProtocolHandle, NotFullRelayCooldown,
            PreVerifyLightPushLimiter,
        };
        use x0x::network::{NetworkConfig, NetworkNode};

        let loopback_node = || async {
            Arc::new(
                NetworkNode::new(
                    NetworkConfig {
                        bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                        bootstrap_nodes: Vec::new(),
                        mdns_enabled: false,
                        port_mapping_enabled: false,
                        ..NetworkConfig::default()
                    },
                    None,
                    None,
                )
                .await
                .expect("loopback node"),
            )
        };

        let relay_kp = x0x::identity::AgentKeypair::generate().expect("relay kp");
        let leaf_kp = x0x::identity::AgentKeypair::generate().expect("leaf kp");
        let other_leaf_kp = x0x::identity::AgentKeypair::generate().expect("other leaf kp");

        let relay_ps = PubSubManager::new_with_participation(
            loopback_node().await,
            Arc::new(SigningContext::from_keypair(&relay_kp)),
            None,
            ParticipationMode::Full,
            "operator_relay",
        )
        .expect("relay ps");
        let leaf_ps = PubSubManager::new_with_participation(
            loopback_node().await,
            Arc::new(SigningContext::from_keypair(&leaf_kp)),
            None,
            ParticipationMode::Leaf,
            "default_leaf",
        )
        .expect("leaf ps");

        let topic_a = "daemon.leaf.topic.a";
        let topic_b = "daemon.leaf.topic.b";
        let tid_a = leaf_topic_id(topic_a);
        let tid_b = leaf_topic_id(topic_b);
        let mut leaf_sub_a = leaf_ps.subscribe(topic_a.to_string()).await;

        let relay_handle = LeafProtocolHandle::new();
        let leaf_handle = LeafProtocolHandle::new();
        let relay_cooldown = std::sync::Mutex::new(NotFullRelayCooldown::new());
        let leaf_cooldown = std::sync::Mutex::new(NotFullRelayCooldown::new());
        let relay_preverify = std::sync::Mutex::new(PreVerifyLightPushLimiter::new());
        let leaf_preverify = std::sync::Mutex::new(PreVerifyLightPushLimiter::new());
        let (relay_tap_tx, mut relay_tap_rx) = tokio::sync::mpsc::channel(16);
        let (leaf_tap_tx, _leaf_tap_rx) = tokio::sync::mpsc::channel(16);
        let req_counter = AtomicU64::new(1);
        let now = super::leaf_group_delivery_tests::real_now();

        let planned = plan_leaf_maintenance_ops(
            ParticipationMode::Leaf,
            &[tid_a],
            &[other_leaf_kp.agent_id(), relay_kp.agent_id()],
            |id| *id == relay_kp.agent_id() || *id == other_leaf_kp.agent_id(),
            |_| true,
            &leaf_handle,
            &leaf_cooldown,
            &req_counter,
            now,
        );
        assert_eq!(planned.len(), 2);

        for (target, _req_id, frame) in planned {
            if target == other_leaf_kp.agent_id() {
                let resp = handle_leaf_protocol_inbound(
                    leaf_kp.agent_id(),
                    &frame,
                    Some(&leaf_ps),
                    &LeafProtocolHandle::new(),
                    &relay_cooldown,
                    &leaf_preverify,
                    &leaf_tap_tx,
                    now,
                )
                .await
                .expect("not full reply");
                assert!(handle_leaf_protocol_inbound(
                    other_leaf_kp.agent_id(),
                    &resp,
                    Some(&leaf_ps),
                    &leaf_handle,
                    &leaf_cooldown,
                    &leaf_preverify,
                    &leaf_tap_tx,
                    now,
                )
                .await
                .is_none());
                assert!(leaf_cooldown
                    .lock()
                    .expect("cd")
                    .is_cooled_down(&other_leaf_kp.agent_id(), now));
            } else {
                let resp = handle_leaf_protocol_inbound(
                    leaf_kp.agent_id(),
                    &frame,
                    Some(&relay_ps),
                    &relay_handle,
                    &relay_cooldown,
                    &relay_preverify,
                    &relay_tap_tx,
                    now,
                )
                .await
                .expect("accepted reply");
                assert!(relay_handle
                    .has_leaf_subscribers
                    .load(std::sync::atomic::Ordering::Relaxed));
                assert!(handle_leaf_protocol_inbound(
                    relay_kp.agent_id(),
                    &resp,
                    Some(&leaf_ps),
                    &leaf_handle,
                    &leaf_cooldown,
                    &leaf_preverify,
                    &leaf_tap_tx,
                    now,
                )
                .await
                .is_none());
            }
        }
        assert_eq!(
            leaf_handle
                .client
                .lock()
                .expect("client")
                .active_relays(now),
            vec![relay_kp.agent_id()]
        );

        let diff_ops = plan_leaf_maintenance_ops(
            ParticipationMode::Leaf,
            &[tid_b],
            &[other_leaf_kp.agent_id(), relay_kp.agent_id()],
            |_| true,
            |_| true,
            &leaf_handle,
            &leaf_cooldown,
            &req_counter,
            now,
        );
        assert_eq!(diff_ops.len(), 1);
        assert_eq!(diff_ops[0].0, relay_kp.agent_id());
        let decoded_diff = LeafFilterMessage::decode(&diff_ops[0].2).expect("decode diff");
        assert!(matches!(
            decoded_diff,
            LeafFilterMessage::Request {
                op: LeafFilterOp::Unsubscribe { ref topics },
                ..
            } if topics == &vec![tid_a]
        ));

        let valid_v2_env = relay_ps
            .publish_topic_id_with_envelope(
                topic_a.to_string(),
                saorsa_gossip_types::TopicId::new(tid_a),
                bytes::Bytes::from_static(b"daemon-push-msg"),
            )
            .await
            .expect("publish")
            .expect("signed envelope");
        let push_frame = LeafFilterMessage::Push {
            topic_id: tid_a,
            payload: valid_v2_env.to_vec(),
        }
        .encode()
        .expect("encode push");

        assert!(handle_leaf_protocol_inbound(
            relay_kp.agent_id(),
            &push_frame,
            Some(&leaf_ps),
            &leaf_handle,
            &leaf_cooldown,
            &leaf_preverify,
            &leaf_tap_tx,
            now,
        )
        .await
        .is_none());
        let delivered = leaf_sub_a.recv().await.expect("leaf received push");
        assert_eq!(delivered.payload.as_ref(), b"daemon-push-msg");
        assert_eq!(
            leaf_handle
                .metrics
                .push_received
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );

        assert!(handle_leaf_protocol_inbound(
            relay_kp.agent_id(),
            &push_frame,
            Some(&leaf_ps),
            &leaf_handle,
            &leaf_cooldown,
            &leaf_preverify,
            &leaf_tap_tx,
            now,
        )
        .await
        .is_none());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), leaf_sub_a.recv())
                .await
                .is_err()
        );
        assert_eq!(
            leaf_handle
                .metrics
                .push_deduped
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );

        let wrong_topic_push = LeafFilterMessage::Push {
            topic_id: tid_b,
            payload: valid_v2_env.to_vec(),
        }
        .encode()
        .expect("encode wrong topic push");
        assert!(handle_leaf_protocol_inbound(
            relay_kp.agent_id(),
            &wrong_topic_push,
            Some(&leaf_ps),
            &leaf_handle,
            &leaf_cooldown,
            &leaf_preverify,
            &leaf_tap_tx,
            now,
        )
        .await
        .is_none());
        assert_eq!(
            leaf_handle
                .metrics
                .push_received
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );

        let ltp_req = LeafLightPushMessage::Request {
            request_id: 10,
            topic: topic_a.to_string(),
            payload: valid_v2_env.to_vec(),
        }
        .encode()
        .expect("encode ltp");
        let ltp_reply_bytes = handle_leaf_protocol_inbound(
            leaf_kp.agent_id(),
            &ltp_req,
            Some(&relay_ps),
            &relay_handle,
            &relay_cooldown,
            &relay_preverify,
            &relay_tap_tx,
            now,
        )
        .await
        .expect("ltp reply");
        assert!(matches!(
            LeafLightPushMessage::decode(&ltp_reply_bytes).expect("decode ltp reply"),
            LeafLightPushMessage::Response {
                request_id: 10,
                status: LeafLightPushStatus::Accepted,
            }
        ));
        let (tap_tid, _, tap_excl) = relay_tap_rx.try_recv().expect("ltp tapped to other leaves");
        assert_eq!(tap_tid, tid_a);
        assert_eq!(tap_excl, Some(leaf_kp.agent_id()));

        let ltp_leaf_reply = handle_leaf_protocol_inbound(
            leaf_kp.agent_id(),
            &ltp_req,
            Some(&leaf_ps),
            &leaf_handle,
            &leaf_cooldown,
            &leaf_preverify,
            &leaf_tap_tx,
            now,
        )
        .await
        .expect("leaf rejects ltp");
        assert!(matches!(
            LeafLightPushMessage::decode(&ltp_leaf_reply).expect("decode"),
            LeafLightPushMessage::Response {
                status: LeafLightPushStatus::NotFullRelay,
                ..
            }
        ));

        let ltp_bad_req = LeafLightPushMessage::Request {
            request_id: 11,
            topic: topic_b.to_string(),
            payload: valid_v2_env.to_vec(),
        }
        .encode()
        .expect("encode bad ltp");
        let ltp_bad_reply = handle_leaf_protocol_inbound(
            leaf_kp.agent_id(),
            &ltp_bad_req,
            Some(&relay_ps),
            &relay_handle,
            &relay_cooldown,
            &relay_preverify,
            &relay_tap_tx,
            now,
        )
        .await
        .expect("reject reply");
        assert!(matches!(
            LeafLightPushMessage::decode(&ltp_bad_reply).expect("decode"),
            LeafLightPushMessage::Response {
                status: LeafLightPushStatus::PayloadRejected,
                ..
            }
        ));

        let promote_ops = plan_leaf_maintenance_ops(
            ParticipationMode::Full,
            &[tid_a],
            &[relay_kp.agent_id()],
            |_| true,
            |_| true,
            &leaf_handle,
            &leaf_cooldown,
            &req_counter,
            now,
        );
        assert_eq!(promote_ops.len(), 1);
        assert!(matches!(
            LeafFilterMessage::decode(&promote_ops[0].2).expect("decode unsuball"),
            LeafFilterMessage::Request {
                op: LeafFilterOp::UnsubscribeAll,
                ..
            }
        ));
    }
}

#[cfg(test)]
mod leaf_group_delivery_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::handle_leaf_protocol_inbound;
    use crate::gossip::{
        GossipConfig, GroupDelivery, GroupGossipRoster, ParticipationMode, PubSubManager,
        SigningContext,
    };
    use crate::identity::{AgentId, AgentKeypair};
    use crate::leaf_protocol::{
        leaf_topic_id, LeafFilterMessage, LeafFilterOp, LeafLightPushMessage, LeafLightPushStatus,
        LeafProtocolHandle, NotFullRelayCooldown, PreVerifyLightPushLimiter,
        DEFAULT_LEAF_LEASE_SECS,
    };
    use crate::network::{NetworkConfig, NetworkNode};
    use std::sync::{atomic::Ordering, Arc, Mutex};

    pub(super) fn real_now() -> std::time::Instant {
        std::time::Instant::now()
    }

    async fn manager(
        keypair: &AgentKeypair,
        participation: ParticipationMode,
        group_delivery: GroupDelivery,
    ) -> PubSubManager {
        let network = NetworkNode::new(
            NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            },
            None,
            None,
        )
        .await
        .unwrap();
        let mut manager = PubSubManager::new_with_participation(
            Arc::new(network),
            Arc::new(SigningContext::from_keypair(keypair)),
            None,
            participation,
            "leaf_group_delivery_tests",
        )
        .unwrap();
        manager
            .configure_egress(&GossipConfig {
                group_delivery,
                ..GossipConfig::default()
            })
            .await
            .unwrap();
        manager
    }

    async fn sealed_envelope(author: &PubSubManager, topic: &str) -> bytes::Bytes {
        author
            .publish_topic_id_with_envelope(
                topic.to_string(),
                saorsa_gossip_types::TopicId::new(leaf_topic_id(topic)),
                bytes::Bytes::from_static(b"sealed"),
            )
            .await
            .unwrap()
            .unwrap()
    }

    fn lightpush(topic: &str, envelope: &[u8]) -> Vec<u8> {
        LeafLightPushMessage::Request {
            request_id: 3,
            topic: topic.to_string(),
            payload: envelope.to_vec(),
        }
        .encode()
        .unwrap()
    }

    fn lightpush_status(reply: Option<Vec<u8>>) -> LeafLightPushStatus {
        let LeafLightPushMessage::Response { status, .. } =
            LeafLightPushMessage::decode(&reply.unwrap()).unwrap()
        else {
            panic!("not a response");
        };
        status
    }

    #[tokio::test]
    async fn observe_carries_a_non_members_lightpush_and_records_only_a_members_topic() {
        let now = real_now();
        let (member, stranger, local) = (
            AgentKeypair::generate().unwrap(),
            AgentKeypair::generate().unwrap(),
            AgentKeypair::generate().unwrap(),
        );
        let group = "ab".repeat(32);
        let author = manager(&member, ParticipationMode::Full, GroupDelivery::Open).await;
        let relay = manager(&local, ParticipationMode::Full, GroupDelivery::Observe).await;
        relay
            .replace_group_rosters_with_policy(vec![GroupGossipRoster {
                stable_group_id: group.clone(),
                metadata_topic: String::new(),
                active_agents: vec![member.agent_id(), local.agent_id()],
                restricted: true,
            }])
            .await;

        let handle = LeafProtocolHandle::new();
        let cooldown = Mutex::new(NotFullRelayCooldown::new());
        let preverify = Mutex::new(PreVerifyLightPushLimiter::new());
        let (tap_tx, mut tap_rx) = tokio::sync::mpsc::channel(4);
        for (store, sender, admitted, recorded) in [("01", &stranger, 1, 0), ("02", &member, 2, 1)]
        {
            let topic = format!("x0x/group/{group}/kv/{store}");
            let envelope = sealed_envelope(&author, &topic).await;
            let reply = handle_leaf_protocol_inbound(
                sender.agent_id(),
                &lightpush(&topic, &envelope),
                Some(&relay),
                &handle,
                &cooldown,
                &preverify,
                &tap_tx,
                now,
            )
            .await;
            assert_eq!(lightpush_status(reply), LeafLightPushStatus::Accepted);
            assert_eq!(
                handle.metrics.lightpush_admitted.load(Ordering::Relaxed),
                admitted
            );
            assert!(tap_rx.try_recv().is_ok());
            let stats = relay.group_delivery_stats();
            assert_eq!(
                (stats.restricted_topics, stats.lightpush_refused),
                (recorded, 0)
            );
        }
    }

    #[tokio::test]
    async fn push_and_lightpush_on_a_restricted_topic_need_a_roster_sender() {
        let now = real_now();
        let (member, stranger, local) = (
            AgentKeypair::generate().unwrap(),
            AgentKeypair::generate().unwrap(),
            AgentKeypair::generate().unwrap(),
        );
        let group = "ab".repeat(32);
        let topic = format!("x0x/group/{group}/kv/01");
        let roster = vec![GroupGossipRoster {
            stable_group_id: group,
            metadata_topic: String::new(),
            active_agents: vec![member.agent_id(), local.agent_id()],
            restricted: true,
        }];
        let leaf = manager(&local, ParticipationMode::Leaf, GroupDelivery::Roster).await;
        let relay = manager(&local, ParticipationMode::Full, GroupDelivery::Roster).await;
        for node in [&leaf, &relay] {
            node.replace_group_rosters_with_policy(roster.clone()).await;
        }
        let mut subscription = leaf.subscribe(topic.clone()).await;
        let envelope = sealed_envelope(&relay, &topic).await;

        let handle = LeafProtocolHandle::new();
        let cooldown = Mutex::new(NotFullRelayCooldown::new());
        let preverify = Mutex::new(PreVerifyLightPushLimiter::new());
        let (tap_tx, mut tap_rx) = tokio::sync::mpsc::channel(4);
        let send = async |node: &PubSubManager, sender: AgentId, frame: Vec<u8>| {
            handle_leaf_protocol_inbound(
                sender,
                &frame,
                Some(node),
                &handle,
                &cooldown,
                &preverify,
                &tap_tx,
                now,
            )
            .await
        };

        for (request_id, relay_agent) in [(1, &stranger), (2, &member)] {
            let topics = vec![leaf_topic_id(&topic)];
            let op = LeafFilterOp::Subscribe {
                topics,
                lease_secs: DEFAULT_LEAF_LEASE_SECS,
            };
            handle.client.lock().unwrap().register_pending_op(
                request_id,
                relay_agent.agent_id(),
                &op,
                now,
            );
            let accept = LeafFilterMessage::Response {
                request_id,
                status: crate::leaf_protocol::LeafFilterStatus::Accepted,
                active_topic_count: 1,
                lease_secs: DEFAULT_LEAF_LEASE_SECS,
            };
            send(&leaf, relay_agent.agent_id(), accept.encode().unwrap()).await;
        }
        let push = LeafFilterMessage::Push {
            topic_id: leaf_topic_id(&topic),
            payload: envelope.to_vec(),
        }
        .encode()
        .unwrap();
        send(&leaf, stranger.agent_id(), push.clone()).await;
        assert_eq!(handle.metrics.push_received.load(Ordering::Relaxed), 0);
        assert_eq!(leaf.group_delivery_stats().leaf_push_refused, 1);
        send(&leaf, member.agent_id(), push).await;
        assert_eq!(handle.metrics.push_received.load(Ordering::Relaxed), 1);
        assert_eq!(
            subscription.recv().await.unwrap().payload.as_ref(),
            b"sealed"
        );

        let known = relay.group_delivery_stats().restricted_topics;
        let invented = format!("{topic}-invented");
        let invented_envelope = sealed_envelope(&leaf, &invented).await;
        for (sender, named, envelope, expected, injected, refused) in [
            (
                &stranger,
                &invented,
                &invented_envelope,
                LeafLightPushStatus::PayloadRejected,
                0,
                1,
            ),
            (
                &stranger,
                &topic,
                &envelope,
                LeafLightPushStatus::PayloadRejected,
                0,
                2,
            ),
            (
                &member,
                &topic,
                &envelope,
                LeafLightPushStatus::Accepted,
                1,
                2,
            ),
        ] {
            let reply = send(&relay, sender.agent_id(), lightpush(named, envelope)).await;
            assert_eq!(lightpush_status(reply), expected);
            assert_eq!(
                handle.metrics.lightpush_admitted.load(Ordering::Relaxed),
                injected
            );
            assert_eq!(tap_rx.try_recv().is_ok(), injected == 1);
            let stats = relay.group_delivery_stats();
            assert_eq!(stats.lightpush_refused, refused);
            if injected == 0 {
                assert_eq!(stats.restricted_topics, known, "a refusal records no topic");
            }
        }
    }
}

#[cfg(test)]
mod leaf_relay_eligibility_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use crate as x0x;
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;

    struct LeafRelayHarness {
        _dir: tempfile::TempDir,
        owner: x0x::identity::UserKeypair,
        owner_trust: x0x::owner_trust::OwnerTrust,
        devices: Arc<x0x::owner_sync::OwnerSyncStore>,
        bindings: x0x::dm_inbox::AuthenticatedMachineBindings,
        contacts: tokio::sync::RwLock<x0x::contacts::ContactStore>,
        cache: tokio::sync::RwLock<HashMap<x0x::identity::AgentId, x0x::DiscoveredAgent>>,
        revocations: tokio::sync::RwLock<x0x::revocation::RevocationSet>,
    }

    impl LeafRelayHarness {
        async fn new() -> Self {
            let dir = tempfile::tempdir().expect("tmpdir");
            let owner = x0x::identity::UserKeypair::generate().expect("owner kp");
            let devices = Arc::new(
                x0x::owner_sync::OwnerSyncStore::load(dir.path())
                    .await
                    .expect("load device store"),
            );
            let bindings = x0x::dm_inbox::AuthenticatedMachineBindings::default();
            let owner_trust =
                x0x::owner_trust::OwnerTrust::new(Some(owner.user_id()), bindings.clone());
            owner_trust.install_device_store(Arc::clone(&devices));
            let contacts = tokio::sync::RwLock::new(x0x::contacts::ContactStore::new(
                dir.path().join("contacts.json"),
            ));
            Self {
                _dir: dir,
                owner,
                owner_trust,
                devices,
                bindings,
                contacts,
                cache: tokio::sync::RwLock::new(HashMap::new()),
                revocations: tokio::sync::RwLock::new(x0x::revocation::RevocationSet::new()),
            }
        }

        async fn register_peer(
            &self,
            same_owner_cert: bool,
            enroll_machine: bool,
            record_binding: bool,
        ) -> (x0x::identity::AgentId, x0x::identity::MachineId) {
            let agent_kp = x0x::identity::AgentKeypair::generate().expect("agent kp");
            let machine_kp = x0x::identity::MachineKeypair::generate().expect("machine kp");
            let agent_id = agent_kp.agent_id();
            let machine_id = machine_kp.machine_id();
            let cert = same_owner_cert.then(|| {
                x0x::identity::AgentCertificate::issue(&self.owner, &agent_kp).expect("cert")
            });
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if enroll_machine {
                let record = x0x::owner_sync::OwnerEnrollment::sign(
                    machine_id,
                    &self.owner,
                    now_secs.saturating_mul(1000),
                    None,
                )
                .expect("enroll sign");
                self.devices.enroll(record).await.expect("enroll");
            }
            if record_binding {
                x0x::dm_inbox::record_authenticated_machine_binding(
                    &self.bindings,
                    agent_id,
                    machine_id,
                    now_secs,
                )
                .await;
            }
            let user_id = cert.as_ref().and_then(|c| c.user_id().ok());
            let cert_not_after = cert
                .as_ref()
                .and_then(x0x::identity::AgentCertificate::not_after);
            self.cache.write().await.insert(
                agent_id,
                x0x::DiscoveredAgent {
                    agent_id,
                    machine_id,
                    user_id,
                    addresses: Vec::new(),
                    announced_at: now_secs,
                    last_seen: now_secs,
                    machine_public_key: Vec::new(),
                    nat_type: None,
                    can_receive_direct: None,
                    is_relay: None,
                    is_coordinator: None,
                    reachable_via: Vec::new(),
                    relay_candidates: Vec::new(),
                    cert_not_after,
                    agent_certificate: cert,
                    cert_digest: None,
                    agent_public_key: agent_kp.public_key().as_bytes().to_vec(),
                    self_name: None,
                },
            );
            (agent_id, machine_id)
        }

        async fn add_contact(
            &self,
            agent_id: x0x::identity::AgentId,
            trust_level: x0x::contacts::TrustLevel,
            identity_type: x0x::contacts::IdentityType,
        ) {
            self.contacts.write().await.add(x0x::contacts::Contact {
                agent_id,
                trust_level,
                label: None,
                added_at: 0,
                last_seen: None,
                identity_type,
                machines: Vec::new(),
                dm_capabilities: None,
            });
        }

        async fn eligible_relays(
            &self,
            seed_machines: &HashSet<x0x::identity::MachineId>,
            connected: &[x0x::identity::AgentId],
        ) -> HashSet<x0x::identity::AgentId> {
            super::evaluate_leaf_relay_eligibility(
                &self.owner_trust,
                &self.contacts,
                &self.cache,
                &self.revocations,
                seed_machines,
                connected,
            )
            .await
        }
    }

    #[tokio::test]
    async fn leaf_maintenance_relay_eligibility_trusted_peer_gets_subscribe() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use x0x::contacts::{IdentityType, TrustLevel};
        use x0x::gossip::ParticipationMode;
        use x0x::leaf_protocol::{
            leaf_topic_id, LeafFilterMessage, LeafFilterOp, LeafFilterStatus, LeafProtocolHandle,
            NotFullRelayCooldown,
        };

        let harness = LeafRelayHarness::new().await;
        let (trusted_id, _) = harness.register_peer(false, false, false).await;
        harness
            .add_contact(trusted_id, TrustLevel::Trusted, IdentityType::Trusted)
            .await;

        let tid = leaf_topic_id("leaf.eligibility.trusted");
        let connected = [trusted_id];
        let eligible = harness.eligible_relays(&HashSet::new(), &connected).await;
        assert!(eligible.contains(&trusted_id));

        let handle = LeafProtocolHandle::new();
        let cooldown = std::sync::Mutex::new(NotFullRelayCooldown::new());
        let req_counter = AtomicU64::new(1);
        let now = std::time::Instant::now();

        let planned = super::plan_leaf_maintenance_ops(
            ParticipationMode::Leaf,
            &[tid],
            &connected,
            |_| true,
            |id| eligible.contains(id),
            &handle,
            &cooldown,
            &req_counter,
            now,
        );
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].0, trusted_id);
        let req_id = planned[0].1.expect("pending request id");
        assert!(matches!(
            LeafFilterMessage::decode(&planned[0].2).expect("decode subscribe"),
            LeafFilterMessage::Request {
                op: LeafFilterOp::Subscribe { ref topics, .. },
                ..
            } if topics == &vec![tid]
        ));
        assert_eq!(req_counter.load(Ordering::Relaxed), 2);
        assert!(handle.client.lock().expect("client").handle_response(
            trusted_id,
            req_id,
            LeafFilterStatus::Accepted,
            1,
            300,
            now
        ));
    }

    #[tokio::test]
    async fn leaf_maintenance_relay_eligibility_stranger_gets_no_subscribe_or_pending() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use x0x::contacts::{IdentityType, TrustLevel};
        use x0x::gossip::ParticipationMode;
        use x0x::leaf_protocol::{
            leaf_topic_id, LeafFilterStatus, LeafProtocolHandle, NotFullRelayCooldown,
        };

        let harness = LeafRelayHarness::new().await;
        let (stranger_id, _) = harness.register_peer(false, false, false).await;
        let (known_id, _) = harness.register_peer(false, false, false).await;
        harness
            .add_contact(known_id, TrustLevel::Known, IdentityType::Known)
            .await;

        let tid = leaf_topic_id("leaf.eligibility.stranger");
        let connected = [stranger_id, known_id];
        let eligible = harness.eligible_relays(&HashSet::new(), &connected).await;
        assert!(eligible.is_empty());

        let handle = LeafProtocolHandle::new();
        let cooldown = std::sync::Mutex::new(NotFullRelayCooldown::new());
        let req_counter = AtomicU64::new(1);
        let now = std::time::Instant::now();

        let planned = super::plan_leaf_maintenance_ops(
            ParticipationMode::Leaf,
            &[tid],
            &connected,
            |_| true,
            |id| eligible.contains(id),
            &handle,
            &cooldown,
            &req_counter,
            now,
        );
        assert!(planned.is_empty());
        assert_eq!(req_counter.load(Ordering::Relaxed), 1);
        let mut client = handle.client.lock().expect("client");
        assert!(!client.handle_response(stranger_id, 1, LeafFilterStatus::Accepted, 1, 300, now));
        assert!(!client.handle_response(known_id, 1, LeafFilterStatus::Accepted, 1, 300, now));
    }

    #[tokio::test]
    async fn leaf_maintenance_relay_eligibility_configured_seed_gets_subscribe_without_contact() {
        use std::sync::atomic::AtomicU64;
        use x0x::gossip::ParticipationMode;
        use x0x::leaf_protocol::{
            leaf_topic_id, LeafFilterMessage, LeafFilterOp, LeafProtocolHandle,
            NotFullRelayCooldown,
        };
        use x0x::network::PeerOrigin;

        let harness = LeafRelayHarness::new().await;
        let (seed_agent_id, seed_machine_id) = harness.register_peer(false, false, false).await;
        let (relayed_agent_id, relayed_machine_id) =
            harness.register_peer(false, false, false).await;

        let seed_addr: std::net::SocketAddr = "203.0.113.10:5483".parse().expect("seed addr");
        let origins = vec![
            PeerOrigin {
                peer_id: ant_quic::PeerId(seed_machine_id.0),
                remote_addr: Some(seed_addr),
                direct: true,
            },
            PeerOrigin {
                peer_id: ant_quic::PeerId(relayed_machine_id.0),
                remote_addr: Some(seed_addr),
                direct: false,
            },
        ];
        let seed_machines = super::connected_seed_machines(&[seed_addr], &HashSet::new(), &origins);
        assert!(seed_machines.contains(&seed_machine_id));
        assert!(!seed_machines.contains(&relayed_machine_id));

        let tid = leaf_topic_id("leaf.eligibility.seed");
        let connected = [relayed_agent_id, seed_agent_id];
        let eligible = harness.eligible_relays(&seed_machines, &connected).await;
        assert!(eligible.contains(&seed_agent_id));
        assert!(!eligible.contains(&relayed_agent_id));

        let handle = LeafProtocolHandle::new();
        let cooldown = std::sync::Mutex::new(NotFullRelayCooldown::new());
        let req_counter = AtomicU64::new(1);
        let now = std::time::Instant::now();

        let planned = super::plan_leaf_maintenance_ops(
            ParticipationMode::Leaf,
            &[tid],
            &connected,
            |_| true,
            |id| eligible.contains(id),
            &handle,
            &cooldown,
            &req_counter,
            now,
        );
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].0, seed_agent_id);
        assert!(matches!(
            LeafFilterMessage::decode(&planned[0].2).expect("decode subscribe"),
            LeafFilterMessage::Request {
                op: LeafFilterOp::Subscribe { ref topics, .. },
                ..
            } if topics == &vec![tid]
        ));
    }

    #[tokio::test]
    async fn leaf_maintenance_relay_eligibility_same_owner_gets_subscribe_and_blocked_never_does() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use x0x::contacts::{IdentityType, TrustLevel};
        use x0x::gossip::ParticipationMode;
        use x0x::leaf_protocol::{
            leaf_topic_id, LeafFilterMessage, LeafFilterOp, LeafFilterStatus, LeafProtocolHandle,
            NotFullRelayCooldown,
        };
        use x0x::network::PeerOrigin;

        let harness = LeafRelayHarness::new().await;
        let (same_owner_id, _) = harness.register_peer(true, true, true).await;
        let (blocked_id, blocked_machine_id) = harness.register_peer(true, true, true).await;
        harness
            .add_contact(blocked_id, TrustLevel::Blocked, IdentityType::Anonymous)
            .await;

        let seed_addr: std::net::SocketAddr = "203.0.113.20:5483".parse().expect("seed addr");
        let seed_machines = super::connected_seed_machines(
            &[seed_addr],
            &HashSet::new(),
            &[PeerOrigin {
                peer_id: ant_quic::PeerId(blocked_machine_id.0),
                remote_addr: Some(seed_addr),
                direct: true,
            }],
        );
        assert!(seed_machines.contains(&blocked_machine_id));

        let tid = leaf_topic_id("leaf.eligibility.owner");
        let connected = [blocked_id, same_owner_id];
        let eligible = harness.eligible_relays(&seed_machines, &connected).await;
        assert!(eligible.contains(&same_owner_id));
        assert!(!eligible.contains(&blocked_id));

        let handle = LeafProtocolHandle::new();
        let cooldown = std::sync::Mutex::new(NotFullRelayCooldown::new());
        let req_counter = AtomicU64::new(1);
        let now = std::time::Instant::now();

        let planned = super::plan_leaf_maintenance_ops(
            ParticipationMode::Leaf,
            &[tid],
            &connected,
            |_| true,
            |id| eligible.contains(id),
            &handle,
            &cooldown,
            &req_counter,
            now,
        );
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].0, same_owner_id);
        assert!(matches!(
            LeafFilterMessage::decode(&planned[0].2).expect("decode subscribe"),
            LeafFilterMessage::Request {
                op: LeafFilterOp::Subscribe { ref topics, .. },
                ..
            } if topics == &vec![tid]
        ));
        assert_eq!(req_counter.load(Ordering::Relaxed), 2);
        assert!(!handle.client.lock().expect("client").handle_response(
            blocked_id,
            1,
            LeafFilterStatus::Accepted,
            1,
            300,
            now
        ));
    }

    #[tokio::test]
    async fn leaf_maintenance_relay_eligibility_active_relay_revoked_detaches_and_unsubscribes() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use x0x::contacts::{IdentityType, TrustLevel};
        use x0x::gossip::ParticipationMode;
        use x0x::leaf_protocol::{
            leaf_topic_id, LeafFilterMessage, LeafFilterOp, LeafFilterStatus, LeafProtocolHandle,
            NotFullRelayCooldown,
        };

        let harness = LeafRelayHarness::new().await;
        let (revoked_id, _) = harness.register_peer(false, false, false).await;
        let (keeper_id, _) = harness.register_peer(false, false, false).await;
        harness
            .add_contact(revoked_id, TrustLevel::Trusted, IdentityType::Trusted)
            .await;
        harness
            .add_contact(keeper_id, TrustLevel::Trusted, IdentityType::Trusted)
            .await;

        let tid_a = leaf_topic_id("leaf.eligibility.revoke.a");
        let tid_b = leaf_topic_id("leaf.eligibility.revoke.b");
        let tid_c = leaf_topic_id("leaf.eligibility.revoke.c");
        let connected = [revoked_id, keeper_id];
        let eligible = harness.eligible_relays(&HashSet::new(), &connected).await;
        assert!(eligible.contains(&revoked_id));
        assert!(eligible.contains(&keeper_id));

        let handle = LeafProtocolHandle::new();
        let cooldown = std::sync::Mutex::new(NotFullRelayCooldown::new());
        let req_counter = AtomicU64::new(1);
        let now = std::time::Instant::now();

        let tick1 = super::plan_leaf_maintenance_ops(
            ParticipationMode::Leaf,
            &[tid_a],
            &connected,
            |_| true,
            |id| eligible.contains(id),
            &handle,
            &cooldown,
            &req_counter,
            now,
        );
        assert_eq!(tick1.len(), 2);
        for (relay, req_id, bytes) in tick1 {
            let req_id = req_id.expect("tick1 pending req");
            assert!(matches!(
                LeafFilterMessage::decode(&bytes).expect("decode tick1"),
                LeafFilterMessage::Request {
                    op: LeafFilterOp::Subscribe { ref topics, .. },
                    ..
                } if topics == &vec![tid_a]
            ));
            assert!(handle.client.lock().expect("client").handle_response(
                relay,
                req_id,
                LeafFilterStatus::Accepted,
                1,
                300,
                now
            ));
        }

        let tick2 = super::plan_leaf_maintenance_ops(
            ParticipationMode::Leaf,
            &[tid_a, tid_b],
            &connected,
            |_| true,
            |id| eligible.contains(id),
            &handle,
            &cooldown,
            &req_counter,
            now,
        );
        assert_eq!(tick2.len(), 2);
        let mut revoked_stale_req_id = None;
        for (relay, req_id, bytes) in tick2 {
            let req_id = req_id.expect("tick2 pending req");
            assert!(matches!(
                LeafFilterMessage::decode(&bytes).expect("decode tick2"),
                LeafFilterMessage::Request {
                    op: LeafFilterOp::Subscribe { ref topics, .. },
                    ..
                } if topics == &vec![tid_b]
            ));
            if relay == revoked_id {
                revoked_stale_req_id = Some(req_id);
            } else {
                assert!(handle.client.lock().expect("client").handle_response(
                    relay,
                    req_id,
                    LeafFilterStatus::Accepted,
                    2,
                    300,
                    now
                ));
            }
        }
        let revoked_stale_req_id = revoked_stale_req_id.expect("revoked pending req");

        harness
            .add_contact(revoked_id, TrustLevel::Blocked, IdentityType::Anonymous)
            .await;
        let eligible = harness.eligible_relays(&HashSet::new(), &connected).await;
        assert!(!eligible.contains(&revoked_id));
        assert!(eligible.contains(&keeper_id));

        let tick3 = super::plan_leaf_maintenance_ops(
            ParticipationMode::Leaf,
            &[tid_a, tid_b, tid_c],
            &connected,
            |_| true,
            |id| eligible.contains(id),
            &handle,
            &cooldown,
            &req_counter,
            now,
        );
        assert_eq!(tick3.len(), 2);
        let revoked_op = tick3
            .iter()
            .find(|(relay, _, _)| *relay == revoked_id)
            .expect("unsubscribe for revoked relay");
        assert!(revoked_op.1.is_none());
        assert!(matches!(
            LeafFilterMessage::decode(&revoked_op.2).expect("decode unsuball"),
            LeafFilterMessage::Request {
                op: LeafFilterOp::UnsubscribeAll,
                ..
            }
        ));

        let keeper_op = tick3
            .iter()
            .find(|(relay, _, _)| *relay == keeper_id)
            .expect("sync for keeper relay");
        let keeper_pending_req_id = keeper_op.1.expect("keeper pending req");
        assert!(matches!(
            LeafFilterMessage::decode(&keeper_op.2).expect("decode keeper sync"),
            LeafFilterMessage::Request {
                op: LeafFilterOp::Subscribe { ref topics, .. },
                ..
            } if topics == &vec![tid_c]
        ));

        {
            let mut client = handle.client.lock().expect("client");
            assert_eq!(client.active_relays(now), vec![keeper_id]);
            assert!(!client.handle_response(
                revoked_id,
                revoked_stale_req_id,
                LeafFilterStatus::Accepted,
                2,
                300,
                now
            ));
            assert_eq!(client.active_relays(now), vec![keeper_id]);
        }

        harness
            .add_contact(keeper_id, TrustLevel::Known, IdentityType::Known)
            .await;
        let eligible_disconnected = harness.eligible_relays(&HashSet::new(), &[]).await;
        let tick4 = super::plan_leaf_maintenance_ops(
            ParticipationMode::Leaf,
            &[tid_a, tid_b, tid_c],
            &[],
            |_| true,
            |id| eligible_disconnected.contains(id),
            &handle,
            &cooldown,
            &req_counter,
            now,
        );
        assert!(tick4.is_empty());
        {
            let mut client = handle.client.lock().expect("client");
            assert!(client.active_relays(now).is_empty());
            assert!(!client.handle_response(
                keeper_id,
                keeper_pending_req_id,
                LeafFilterStatus::Accepted,
                3,
                300,
                now
            ));
            assert!(client.active_relays(now).is_empty());
        }
        assert!(req_counter.load(Ordering::Relaxed) > 1);
    }

    #[tokio::test]
    async fn leaf_maintenance_relay_eligibility_pinned_machine_mismatch_ineligible_even_as_seed() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use x0x::contacts::{Contact, IdentityType, MachineRecord, TrustLevel};
        use x0x::gossip::ParticipationMode;
        use x0x::leaf_protocol::{leaf_topic_id, LeafProtocolHandle, NotFullRelayCooldown};
        use x0x::network::PeerOrigin;

        let harness = LeafRelayHarness::new().await;
        let (mismatch_id, actual_machine_id) = harness.register_peer(true, true, true).await;
        let pinned_machine_id = x0x::identity::MachineKeypair::generate()
            .expect("pinned machine kp")
            .machine_id();
        harness.contacts.write().await.add(Contact {
            agent_id: mismatch_id,
            trust_level: TrustLevel::Trusted,
            label: None,
            added_at: 0,
            last_seen: None,
            identity_type: IdentityType::Pinned,
            machines: vec![MachineRecord {
                machine_id: pinned_machine_id,
                label: None,
                first_seen: 0,
                last_seen: 0,
                pinned: true,
            }],
            dm_capabilities: None,
        });

        let seed_addr: std::net::SocketAddr = "203.0.113.30:5483".parse().expect("seed addr");
        let seed_machines = super::connected_seed_machines(
            &[seed_addr],
            &HashSet::new(),
            &[PeerOrigin {
                peer_id: ant_quic::PeerId(actual_machine_id.0),
                remote_addr: Some(seed_addr),
                direct: true,
            }],
        );
        assert!(seed_machines.contains(&actual_machine_id));

        let tid = leaf_topic_id("leaf.eligibility.mismatch");
        let connected = [mismatch_id];
        let eligible = harness.eligible_relays(&seed_machines, &connected).await;
        assert!(!eligible.contains(&mismatch_id));

        let handle = LeafProtocolHandle::new();
        let cooldown = std::sync::Mutex::new(NotFullRelayCooldown::new());
        let req_counter = AtomicU64::new(1);
        let now = std::time::Instant::now();

        let planned = super::plan_leaf_maintenance_ops(
            ParticipationMode::Leaf,
            &[tid],
            &connected,
            |_| true,
            |id| eligible.contains(id),
            &handle,
            &cooldown,
            &req_counter,
            now,
        );
        assert!(planned.is_empty());
        assert_eq!(req_counter.load(Ordering::Relaxed), 1);
    }
}

#[cfg(test)]
mod drain_server_tasks_tests {
    use super::{drain_server_tasks, SERVER_TASK_GRACE, SHIELDED_APPLY_DRAIN_BOUND};
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn drain_aborted_detached_task_still_reports_complete() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        assert!(state.spawn_detached(std::future::pending::<()>()));
        tokio::task::yield_now().await;

        let started = tokio::time::Instant::now();
        let complete = drain_server_tasks(&state, Vec::new()).await;

        assert!(
            complete,
            "an aborted best-effort detached task must not mark the shutdown drain incomplete"
        );
        assert!(
            started.elapsed() >= SERVER_TASK_GRACE,
            "the drain must wait out the grace window before aborting the parked detached task"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn drain_stuck_bg_task_reports_incomplete() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let stuck_bg = tokio::spawn(std::future::pending::<()>());
        tokio::task::yield_now().await;

        let started = tokio::time::Instant::now();
        let complete = drain_server_tasks(&state, vec![stuck_bg]).await;

        assert!(
            !complete,
            "a strict background task aborted at the grace window must mark the drain incomplete"
        );
        assert!(started.elapsed() >= SERVER_TASK_GRACE);
    }

    #[tokio::test(start_paused = true)]
    async fn drain_stuck_shielded_apply_reports_incomplete() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let release = Arc::new(tokio::sync::Notify::new());
        let wait = Arc::clone(&release);
        assert!(state.spawn_shielded(async move {
            wait.notified().await;
        }));
        tokio::task::yield_now().await;

        let started = tokio::time::Instant::now();
        let complete = drain_server_tasks(&state, Vec::new()).await;
        release.notify_one();

        assert!(
            !complete,
            "a shielded apply missing its drain bound must mark the drain incomplete"
        );
        assert!(started.elapsed() >= SHIELDED_APPLY_DRAIN_BOUND);
    }

    #[tokio::test(start_paused = true)]
    async fn drain_treekem_epoch_ahead_catchup_exits_before_grace() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let group_id = "treekem-catchup-shutdown-test";
        let creator = state.agent.agent_id();
        let mut info = crate::groups::GroupInfo::new(
            "catchup-shutdown".to_string(),
            String::new(),
            creator,
            group_id.to_string(),
        );
        info.secure_plane = crate::mls::SecureGroupPlane::TreeKem;
        state
            .named_groups
            .write()
            .await
            .insert(group_id.to_string(), info);
        let group =
            crate::mls::TreeKemMlsGroup::create(group_id.as_bytes().to_vec(), creator, &[0x42; 32])
                .expect("treekem group");
        let target_epoch = group.epoch() + 1;
        state.treekem_groups.write().await.insert(
            group_id.to_string(),
            Arc::new(tokio::sync::Mutex::new(group)),
        );

        crate::server::routes::named_groups::spawn_treekem_epoch_ahead_catchup(
            &state,
            group_id,
            target_epoch,
        );
        tokio::time::advance(Duration::from_millis(10)).await;

        assert!(
            state
                .treekem_epoch_ahead_targets
                .lock()
                .await
                .contains_key(group_id),
            "catch-up task must register its target and park in the throttle sleep"
        );
        let live_detached = state
            .detached_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .expect("detached admission open")
            .iter()
            .filter(|handle| !handle.is_finished())
            .count();
        assert_eq!(
            live_detached, 1,
            "catch-up task must still be parked in detached_tasks before shutdown"
        );

        let started = tokio::time::Instant::now();
        let complete = drain_server_tasks(&state, Vec::new()).await;

        assert!(
            complete,
            "a TreeKEM catch-up task cancelled during its throttle sleep must drain cleanly"
        );
        assert!(
            started.elapsed() < SERVER_TASK_GRACE,
            "request_treekem_catchup_for_epoch_ahead must exit on shutdown_started before the grace window"
        );
        assert!(
            state.treekem_epoch_ahead_targets.lock().await.is_empty(),
            "clean cancellation must clear the in-memory epoch-ahead target"
        );
    }
}

#[cfg(test)]
mod network_resume_and_expiry_sse_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{serve_with_options, DaemonConfig, ServeOptions};
    use std::time::Duration;

    #[tokio::test]
    async fn events_sse_delivers_network_resume_and_direct_send_expired_through_serve_with_options()
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            identity_dir: Some(dir.path().join("identity")),
            api_address: "127.0.0.1:0".parse().expect("loopback api address"),
            bind_address: "127.0.0.1:0".parse().expect("loopback quic address"),
            bootstrap_peers: Some(Vec::new()),
            network_id: Some(format!("x0x.test.events.{}", std::process::id())),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..DaemonConfig::default()
        };
        config.history.enabled = false;
        let options = ServeOptions {
            skip_update_check: true,
            cli_no_port_mapping: true,
            cli_disable_peer_cache: true,
            self_update_enabled: false,
            ..ServeOptions::default()
        };
        let handle =
            tokio::time::timeout(Duration::from_secs(30), serve_with_options(config, options))
                .await
                .expect("serve within 30 s")
                .expect("hermetic serve");

        let token = std::fs::read_to_string(dir.path().join("api-token")).expect("api token");
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .build()
            .expect("http client");
        let addr = handle.local_addr();

        let mut sse_resp = client
            .get(format!("http://{addr}/events"))
            .bearer_auth(token.trim())
            .send()
            .await
            .expect("GET /events");
        assert_eq!(sse_resp.status(), axum::http::StatusCode::OK);

        let state = handle.test_state.upgrade().expect("live daemon state");
        let _ = state
            .agent
            .handle_network_resume(
                crate::connect::resume::NetworkResumeEvent {
                    reason: crate::connect::resume::NetworkResumeReason::SleepWake {
                        jump_secs: 25,
                    },
                    at_unix: 1_800_000_025,
                },
                false,
            )
            .await;

        let peer = crate::identity::AgentId([0xab; 32]);
        let logical_id = "sse-expire-rest-1";
        let request_id = crate::dm::DmLogicalId::parse(logical_id)
            .expect("valid logical id")
            .request_id(state.agent.agent_id(), peer);
        let request_id_hex = hex::encode(request_id);
        let secret_marker = b"secret-rest-sse-body";
        let obligation = crate::server::routes::direct_outbox::DirectSendObligation {
            recipient: hex::encode(peer.as_bytes()),
            logical_id: logical_id.to_string(),
            request_id: request_id_hex.clone(),
            payload: secret_marker.to_vec(),
            deliver_until_ms: 1_000_000_000_000,
            first_seen_ms: 999_999_999_000,
            retry_count: 0,
            next_retry_at_ms: 0,
            last_error: None,
            options: crate::server::routes::direct_outbox::DirectSendOptions::default(),
        };
        let enqueue_res = state
            .direct_send_outbox
            .enqueue(
                obligation,
                crate::server::routes::direct_outbox::LedgerReceipt {
                    status: crate::dm::DmReceiptStatus::Unknown,
                    digest: None,
                    machine: None,
                },
            )
            .await;
        assert_eq!(
            enqueue_res,
            crate::server::routes::direct_outbox::EnqueueOutcome::Queued
        );
        drop(state);

        let mut buffer = String::new();
        let mut saw_resume: Option<serde_json::Value> = None;
        let mut saw_expired: Option<serde_json::Value> = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while saw_resume.is_none() || saw_expired.is_none() {
            let remaining = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .expect("timed out waiting for SSE events on GET /events");
            let chunk = tokio::time::timeout(remaining, sse_resp.chunk())
                .await
                .expect("SSE chunk timeout")
                .expect("SSE stream read")
                .expect("SSE stream closed prematurely");
            buffer.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(sep) = buffer.find("\n\n") {
                let frame = buffer[..sep].to_string();
                buffer.drain(..sep + 2);
                let mut event_name: Option<String> = None;
                let mut data_lines: Vec<&str> = Vec::new();
                for line in frame.lines() {
                    if let Some(rest) = line.strip_prefix("event:") {
                        event_name = Some(rest.trim().to_string());
                    } else if let Some(rest) = line.strip_prefix("data:") {
                        data_lines.push(rest.trim());
                    }
                }
                if data_lines.is_empty() {
                    continue;
                }
                let raw_data = data_lines.join("\n");
                assert!(
                    !raw_data.contains("secret-rest-sse-body"),
                    "SSE frame leaked payload bytes: {raw_data}"
                );
                let parsed: serde_json::Value =
                    serde_json::from_str(&raw_data).expect("valid SSE json");
                match event_name.as_deref() {
                    Some("system.network_resume") => saw_resume = Some(parsed),
                    Some("direct_send.expired") => saw_expired = Some(parsed),
                    _ => {}
                }
            }
        }

        let resume_ev = saw_resume.expect("system.network_resume");
        assert_eq!(resume_ev["type"], "system.network_resume");
        assert_eq!(resume_ev["data"]["reason"], "sleep_wake");
        assert_eq!(resume_ev["data"]["jump_secs"], 25);
        assert_eq!(resume_ev["data"]["at_unix"], 1_800_000_025u64);

        let expired_ev = saw_expired.expect("direct_send.expired");
        assert_eq!(expired_ev["type"], "direct_send.expired");
        assert_eq!(expired_ev["data"]["logical_id"], logical_id);
        assert_eq!(expired_ev["data"]["request_id"], request_id_hex);
        assert_eq!(expired_ev["data"]["agent_id"], hex::encode(peer.as_bytes()));
        assert_eq!(expired_ev["data"]["retry_count"], 0);
        assert!(expired_ev["data"]["expired_at_ms"].is_u64());
        assert!(expired_ev["data"].get("payload").is_none());

        drop(sse_resp);
        tokio::time::timeout(Duration::from_secs(30), handle.shutdown_and_wait())
            .await
            .expect("shutdown within 30 s")
            .expect("clean shutdown");
    }
}

#[cfg(test)]
mod issue2414_tests {
    use super::*;

    /// Serialize tests that occupy the host-wide default ports (`12700`/`5483`)
    /// so parallel test threads never steal or release each other's blockers.
    static DEFAULT_PORT_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    async fn hold_tcp_port_or_confirm_in_use(addr: SocketAddr) -> Option<tokio::net::TcpListener> {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => Some(listener),
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => None,
            Err(err) => panic!("unexpected error holding TCP {addr}: {err}"),
        }
    }

    fn hold_udp_port_or_confirm_in_use(addr: SocketAddr) -> Option<std::net::UdpSocket> {
        match std::net::UdpSocket::bind(addr) {
            Ok(sock) => Some(sock),
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => None,
            Err(err) => panic!("unexpected error holding UDP {addr}: {err}"),
        }
    }

    #[tokio::test]
    async fn issue2414_bind_api_listener_falls_back_only_for_implicit_default() {
        let _guard = DEFAULT_PORT_TEST_LOCK.lock().await;
        let custom_blocker = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind custom blocker");
        let custom_addr = custom_blocker.local_addr().expect("custom local_addr");
        let err = bind_api_listener(custom_addr, true)
            .await
            .expect_err("non-default occupied port must fail closed");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("held by another process or user"),
            "expected clear occupied-port error, got: {msg}"
        );
        drop(custom_blocker);

        let _default_blocker = hold_tcp_port_or_confirm_in_use(default_api_address()).await;

        let err = bind_api_listener(default_api_address(), false)
            .await
            .expect_err("explicitly pinned default port must fail when occupied");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("held by another process or user"),
            "expected clear occupied-port error, got: {msg}"
        );

        let listener = bind_api_listener(default_api_address(), true)
            .await
            .expect("implicit default port must fall back to a free loopback port");
        let actual = listener.local_addr().expect("fallback local_addr");
        assert!(actual.ip().is_loopback(), "fallback must stay on loopback");
        assert_ne!(
            actual.port(),
            default_api_address().port(),
            "fallback must pick a different free port"
        );
    }

    #[test]
    fn issue2414_is_addr_in_use_error_recognizes_io_and_stringified_errors() {
        let io_in_use = std::io::Error::new(std::io::ErrorKind::AddrInUse, "busy");
        assert!(is_addr_in_use_error(&io_in_use));

        let linux = crate::error::NetworkError::NodeCreation(
            "Failed to create ant-quic node: Address already in use (os error 98)".to_string(),
        );
        assert!(is_addr_in_use_error(&linux));

        let macos = crate::error::NetworkError::NodeCreation(
            "Failed to create ant-quic node: Address already in use (os error 48)".to_string(),
        );
        assert!(is_addr_in_use_error(&macos));

        let windows = crate::error::NetworkError::NodeCreation(
            "Failed to create ant-quic node: Only one usage of each socket address (protocol/network address/port) is normally permitted. (os error 10048)".to_string(),
        );
        assert!(is_addr_in_use_error(&windows));

        // Wrapped outer error (e.g. AgentError -> NetworkError::NodeCreation) must also match.
        let wrapped = std::io::Error::other(linux);
        assert!(is_addr_in_use_error(&wrapped));

        // Localized strerror text: only the OS error code identifies the conflict.
        for localized in [
            "Failed to create ant-quic node: Die Adresse wird bereits verwendet (os error 98)",
            "Failed to create ant-quic node: Adresse deja utilisee (os error 48)",
        ] {
            let err = crate::error::NetworkError::NodeCreation(localized.to_string());
            assert!(
                is_addr_in_use_error(&err),
                "missed localized conflict: {localized}"
            );
        }

        let other = crate::error::NetworkError::NodeCreation("permission denied".to_string());
        assert!(!is_addr_in_use_error(&other));
        let other_code =
            crate::error::NetworkError::NodeCreation("permission denied (os error 13)".to_string());
        assert!(!is_addr_in_use_error(&other_code));
    }

    #[tokio::test]
    async fn issue2414_default_daemon_starts_on_free_ports_when_defaults_are_held() {
        let _guard = DEFAULT_PORT_TEST_LOCK.lock().await;
        let _api_blocker = hold_tcp_port_or_confirm_in_use(default_api_address()).await;
        let _quic_blocker = hold_udp_port_or_confirm_in_use(default_bind_address());

        let dir = tempfile::tempdir().expect("tempdir");
        let id_dir = dir.path().join("id");
        let data_dir = dir.path().join("data");

        let config = DaemonConfig {
            bind_address: default_bind_address(),
            api_address: default_api_address(),
            data_dir: data_dir.clone(),
            identity_dir: Some(id_dir),
            bootstrap_peers: Some(Vec::new()),
            mdns_enabled: false,
            port_mapping_enabled: false,
            network_id: Some("issue-2414-test".to_string()),
            ..DaemonConfig::default()
        };

        let err = match serve_with_options(
            config.clone(),
            ServeOptions {
                skip_update_check: true,
                cli_disable_peer_cache: true,
                fallback_default_api_port: false,
                fallback_default_bind_port: false,
                ..ServeOptions::default()
            },
        )
        .await
        {
            Ok(handle) => {
                let _ = handle.shutdown_and_wait().await;
                panic!("without fallback, occupied default ports must fail");
            }
            Err(err) => err,
        };
        assert!(
            format!("{err:#}").contains("held by another process or user"),
            "unexpected error: {err:#}"
        );

        // Only the default QUIC port held (API fallback on, QUIC fallback off):
        // startup must fail closed on the QUIC bind, proving the QUIC conflict is
        // detected independently of the API port.
        drop(_api_blocker);
        let err = match serve_with_options(
            config.clone(),
            ServeOptions {
                skip_update_check: true,
                cli_disable_peer_cache: true,
                fallback_default_api_port: true,
                fallback_default_bind_port: false,
                ..ServeOptions::default()
            },
        )
        .await
        {
            Ok(handle) => {
                let _ = handle.shutdown_and_wait().await;
                panic!("without QUIC fallback, an occupied default QUIC port must fail");
            }
            Err(err) => err,
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("failed to bind QUIC address")
                && msg.contains("held by another process or user"),
            "expected QUIC occupied-port error, got: {msg}"
        );

        let _api_blocker = hold_tcp_port_or_confirm_in_use(default_api_address()).await;
        let handle = serve_with_options(
            config,
            ServeOptions {
                skip_update_check: true,
                cli_disable_peer_cache: true,
                fallback_default_api_port: true,
                fallback_default_bind_port: true,
                ..ServeOptions::default()
            },
        )
        .await
        .expect("default daemon must start on free ports when defaults are held");

        let quic = {
            let state = handle.test_state.upgrade().expect("live daemon state");
            state
                .agent
                .bound_addr()
                .await
                .expect("daemon has a bound QUIC address")
        };
        assert_ne!(
            quic.port(),
            default_bind_address().port(),
            "QUIC must have moved off the held default port, got {quic}"
        );

        let bound_api = handle.local_addr();
        assert!(bound_api.ip().is_loopback());
        assert_ne!(bound_api.port(), default_api_address().port());

        let port_file_contents = std::fs::read_to_string(data_dir.join("api.port"))
            .expect("api.port written on fallback startup");
        assert_eq!(port_file_contents.trim(), bound_api.to_string());

        handle
            .shutdown_and_wait()
            .await
            .expect("clean shutdown after fallback startup");
    }

    #[test]
    fn issue2528_validate_plane_admission_config_cases() {
        let valid_a = "11".repeat(32);
        let valid_b = "22".repeat(32);

        let ok_cfg = DaemonConfig {
            network_id: Some("x0x.private".to_string()),
            inbound_allowlist: vec![valid_a.clone()],
            pinned_bootstrap_peers: vec![valid_b.clone()],
            require_plane_hello: true,
            ..DaemonConfig::default()
        };
        let (pinned, allowlist) =
            validate_plane_admission_config(&ok_cfg, ok_cfg.resolved_network_id().as_deref())
                .expect("valid plane admission config passes");
        assert!(pinned.contains(&[0x22u8; 32]));
        assert!(allowlist.contains(&[0x11u8; 32]));

        let empty_plane = DaemonConfig {
            network_id: Some(String::new()),
            require_plane_hello: true,
            ..DaemonConfig::default()
        };
        let err = validate_plane_admission_config(
            &empty_plane,
            empty_plane.resolved_network_id().as_deref(),
        )
        .expect_err("require_plane_hello with empty network_id must fail closed");
        assert!(err.to_string().contains("require_plane_hello"));

        let bad_hex = DaemonConfig {
            inbound_allowlist: vec!["not-hex".to_string()],
            ..DaemonConfig::default()
        };
        let err = validate_plane_admission_config(&bad_hex, Some("x0x.private"))
            .expect_err("malformed hex in inbound_allowlist must fail closed");
        assert!(err.to_string().contains("inbound_allowlist"));

        let short_hex = DaemonConfig {
            pinned_bootstrap_peers: vec!["aa".repeat(16)],
            ..DaemonConfig::default()
        };
        let err = validate_plane_admission_config(&short_hex, Some("x0x.private"))
            .expect_err("wrong-length hex in pinned_bootstrap_peers must fail closed");
        assert!(err.to_string().contains("pinned_bootstrap_peers"));
    }
}
