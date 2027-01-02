//! Route-handler modules for the x0x daemon, grouped by the `category`
//! field of the shared endpoint registry (`src/api/mod.rs`).
//!
//! Part of the `server/mod.rs` decomposition (#125 / WS1.4). Each submodule
//! holds the verbatim handler bodies and request/response DTOs for one
//! registry category; the router wiring stays in the parent module.

mod acl;
pub(in crate::server) mod ai_v1;
pub(super) mod call_media;
pub(super) mod calls;
pub(super) mod connect;
mod contact_requests;
pub(in crate::server) mod contacts;
pub(in crate::server) mod direct;
pub(in crate::server) mod disclosure;
#[cfg(test)]
pub(in crate::server) use direct::release_queued_dms_for_grant;
pub(in crate::server) mod direct_outbox;
pub(in crate::server) mod discovery;
mod exec;
mod files;
mod grants;
mod groups;
pub(super) mod gui_show;
pub(in crate::server) mod history;
pub mod home;
pub(in crate::server) mod identity;
mod key_move;
mod machines;
mod media_ws;
mod messaging;
pub(crate) mod named_groups;
pub(in crate::server) mod names;
mod network;
mod onboard;
mod owed_late_acks;
mod owner;
mod presence;
mod profile;
pub(crate) mod public_group_bootstrap_outbox;
pub(in crate::server) mod rider;
pub(in crate::server) mod rider_info;
mod sidecar_quarantine;
pub(super) mod status;
pub(super) mod stores;
pub(in crate::server) mod succession;
mod sync;
pub(in crate::server) mod tasks;
mod trust;
mod upgrade;
mod upgrade_records;
#[cfg(test)]
mod wire_golden_tests;
pub(super) mod ws_webrtc;

pub(super) use acl::{
    acl_connect_add, acl_connect_list, acl_connect_remove, acl_exec_add, acl_exec_list,
    acl_exec_remove, acl_reload,
};
pub(super) use connect::{
    connect_diagnostics_handler, forward_add, forward_list, forward_remove, streams_diagnostics,
};
pub(super) use contact_requests::{
    contact_requests_accept, contact_requests_dismiss, contact_requests_list,
    contact_requests_outbound, contact_requests_send,
};
pub(super) use contacts::{
    add_contact, allow_contact_dm, delete_contact, list_contacts, list_revocations, prune_contacts,
    quick_trust, revoke_contact, revoke_contact_dm, update_contact,
};
pub(super) use direct::{
    connect_agent, connect_machine, direct_cancel, direct_connections, direct_message_send_config,
    direct_receipt, direct_requests_accept, direct_requests_drop, direct_requests_list,
    direct_send, direct_typing, DIRECT_REQUEST_ACCEPTED_EVENT, DIRECT_REQUEST_DROPPED_EVENT,
};
pub(super) use disclosure::{
    disclosure_policies_list, disclosure_policy_delete, disclosure_policy_upsert,
    disclosure_prompt_decide, disclosure_prompts_list,
};
pub(super) use discovery::{
    agent_reachability, agents_by_user_handler, discovered_agent, discovered_agent_entry,
    discovered_agents, find_agent, machine_for_agent_handler, DiscoveredAgentEntry,
};
pub(super) use exec::{
    exec_cancel, exec_diagnostics, exec_result, exec_run, exec_sessions, EXEC_RESYNC_STREAM,
};
#[cfg(test)]
pub(super) use files::unverified_file_frame_drops;
pub(super) use files::{
    decode_file_message, file_accept_handler, file_reject_handler, file_request_accept_handler,
    file_request_decline_handler, file_requests_handler, file_send_handler,
    file_transfer_delete_handler, file_transfer_status_handler, file_transfers_handler,
    handle_file_message, FileChunkAckSlot, PendingChunkAckQueue, FILE_ACK_MAX_IN_FLIGHT,
    FILE_CONTROL_ACK_MAX_IN_FLIGHT, FILE_PROGRESS_EVENT,
};
pub(super) use grants::{
    emit_grant_received, emit_grant_refused, emit_grant_revoked, grants_issue, grants_list,
    grants_received, grants_renew, grants_revoke,
};
pub(super) use groups::{
    add_mls_member, create_mls_group, create_mls_welcome, get_mls_group, list_mls_groups,
    mls_decrypt, mls_encrypt, remove_mls_member,
};
pub(super) use gui_show::gui_show;
pub(super) use history::{
    history_diagnostics, history_list, history_message, history_policy, history_purge,
    history_retain, history_scopes, history_search, history_stats, HISTORY_RETAIN_BODY_LIMIT,
};
pub(super) use identity::{
    agent_info, agent_sign, agent_user_id_handler, agent_verify, announce_identity,
    get_a2a_agent_card, get_agent_card, identity_revocations, identity_revoke, import_agent_card,
    introduction,
};
pub(super) use key_move::{
    agent_move_abort, agent_move_activate, agent_move_authorize, agent_move_export,
    agent_move_import, agent_move_retire, agent_moves, emit_move_activated, owner_agent_placement,
    owner_placement,
};
pub(super) use machines::{
    add_machine, delete_machine, discovered_machine, discovered_machines, list_machines,
    machines_by_user_handler, pin_machine, unpin_machine,
};
pub(super) use messaging::{
    publish, subscribe, take_rest_subscribe_forwarders, unsubscribe, RestSubscription,
};
pub(super) use named_groups::{
    add_named_group_member, apply_named_group_metadata_event_inner_serialized,
    approve_join_request, ban_group_member, cancel_join_request, causal_relay_step,
    clear_group_quarantine, create_discovery_subscription, create_group_invite,
    create_join_request, create_named_group, delete_discovery_subscription, discover_groups,
    discover_groups_nearby, dispatch_welcome_blob_message, get_group_card, get_group_join_status,
    get_group_public_messages, get_group_state, get_group_state_commits, get_named_group,
    get_named_group_members, group_membership_lock, handle_control_blob_message, import_group_card,
    ingest_public_message, join_group_via_invite, leave_group, list_discovery_subscriptions,
    list_join_requests, list_named_groups, load_causal_approval_queue, load_named_groups_merged,
    load_predecessor_relay_outbox, load_requester_offer_outbox, load_treekem_member_key_packages,
    migrate_unsplit_home_suite_store_if_needed, named_group_metadata_event_group_id,
    now_millis_u64, open_join_named_group, publish_group_card_to_discovery,
    rebind_member_certificate, recover_home_suite_sidecar_journals, recover_treekem_named_journals,
    reject_join_request, reject_unverified_direct_public_message, remove_named_group_member,
    replay_pending_causal_approvals, requester_offer_step, restore_treekem_groups,
    run_direct_metadata_listener, run_join_result_listener, save_named_groups_checked,
    save_named_groups_checked_unlocked, save_predecessor_relay_outbox_unlocked, seal_group_state,
    secure_group_decrypt, secure_group_encrypt, secure_group_reseal, secure_group_send,
    secure_open_envelope_adversarial, send_group_public_message, set_group_display_name,
    spawn_directory_resubscribe, spawn_global_discovery_listener,
    spawn_global_public_message_listener, spawn_listed_to_contacts_listener,
    spawn_secure_group_chat_listener, store_named_group_info, unban_group_member,
    update_group_policy, update_member_role, update_named_group, withdraw_group_state,
    AtomicWriteOutcome, AuthorityKeyResendLimiter, ControlBlobMessage, ControlBlobState,
    ExpectedJoinResultInviter, JoinRefusalSignLimiter, LastJoinOutcome, ListenerRegistration,
    NamedGroupMetadataEvent, ParkedRoleUpdate, PendingCausalApproval, PendingJoinAttempt,
    PendingJoinRefusal, PendingJoinResult, PendingListenerAdmission, PendingTreeKemMetadataEvent,
    PendingWelcome, PendingWelcomeReceive, PredecessorRelayObligation, PublicGroupBootstrap,
    TreeKemMemberKeyPackageCache, WelcomeFetchWaiter, CAUSAL_RELAY_OUTBOX_PER_DAEMON_BYTE_CAP,
    CAUSAL_RELAY_OUTBOX_PER_DAEMON_CAP, CAUSAL_RELAY_OUTBOX_PER_GROUP_BYTE_CAP,
    CAUSAL_RELAY_OUTBOX_PER_GROUP_CAP, CAUSAL_RELAY_TARGETS_PER_DAEMON_CAP,
    DIRECTORY_DIGEST_INTERVAL_SECS, DIRECTORY_RESUBSCRIBE_JITTER_MS,
    GROUP_PREDECESSOR_RELAY_DM_PREFIX, GROUP_PUBLIC_MESSAGE_DM_PREFIX, HOME_SUITE_GROUPS_FILE,
};
pub(super) use names::{
    names_accept, names_dismiss, names_list, names_machine_label, names_owner_bind,
    names_owner_unbind, names_resolve, names_unpin, owner_is_known_or_trusted_contact,
};
pub(super) use network::{
    ack_diagnostics, bootstrap_cache_stats, connectivity_diagnostics, dm_diagnostics,
    gossip_diagnostics, groups_diagnostics, network_status, peer_health_handler, peers,
    probe_peer_handler, relay_diagnostics, state_sync_diagnostics, transport_diagnostics,
    upgrade_diagnostics,
};
pub(super) use onboard::get_onboard;
pub(super) use owner::{
    owner_agents_issue, owner_agents_revoke, owner_device_lose, owner_group_recovery_mandate,
    owner_machines, owner_riders_clear_vetoes, owner_riders_issue, owner_riders_list,
    owner_riders_revoke,
};
pub(super) use presence::{
    presence, presence_find, presence_foaf, presence_online, presence_status,
};
pub(super) use profile::{get_profile, owner_agents, update_profile};
pub(super) use rider::{
    rider_directory, rider_dm_send, rider_events_sse, rider_inbox, rider_inbox_ack, rider_refresh,
    rider_status_update, rider_veto,
};
pub(super) use rider_info::{rider_groups, rider_node};
pub(super) use sidecar_quarantine::sidecar_quarantine_diagnostics;
pub(super) use status::{
    get_constitution, get_constitution_json, health, list_routes, shutdown_handler, status,
};
pub(super) use stores::{
    apply_direct_kv_store_delta, create_group_kv_store, create_kv_store, delete_kv_store,
    delete_kv_value, get_kv_value, join_kv_store, list_kv_keys, list_kv_stores, put_kv_value,
    restore_bound_gss_store, retire_group_kv_stores, KvStoreDirectDelta, KV_STORE_DELTA_DM_PREFIX,
};
pub(super) use succession::{
    agent_lineage, owner_agent_succeed, user_key_commitment, user_key_recover, user_key_revoke,
    user_key_rotate, user_lineage,
};
pub(super) use sync::{enroll_device, get_sync_devices, unenroll_device, DaemonView};
pub(super) use tasks::{
    add_task, apply_group_authorization, create_task_list, delete_task_list,
    group_task_list_binding, legacy_space_board_retired, list_task_lists, list_tasks, update_task,
};
pub(super) use trust::{
    delete_user_trust, evaluate_trust, list_user_trust, put_user_trust, user_trust_sync_error,
};
#[cfg(unix)]
pub(super) use upgrade::StartupStagingContext;
pub(super) use upgrade::{
    announce_upgrade, apply_upgrade, background_channel, broadcast_current_manifest, check_upgrade,
    clear_upgrade_hold, daemon_shutdown_hook, listener_restart_context, run_fallback_github_poll,
    run_gossip_update_listener, run_startup_update_check, BackgroundRuntime,
    SelfPublishedReleaseManifests, StartupUpdateCheckRuntime,
};
pub(super) use upgrade::{BackgroundSubmit, UpgradeObservations};

fn network_read_error(
    err: crate::error::IdentityError,
) -> (axum::http::StatusCode, axum::Json<serde_json::Value>) {
    use axum::http::StatusCode;
    use std::io::ErrorKind;

    let not_ready_msg = match &err {
        crate::error::IdentityError::Storage(io_err) if io_err.kind() == ErrorKind::Other => {
            let msg = io_err.to_string();
            if msg.starts_with("network not initialized") {
                Some("network not initialized")
            } else if msg.starts_with("gossip runtime not initialized") {
                Some("gossip runtime not initialized")
            } else {
                None
            }
        }
        _ => None,
    };
    match not_ready_msg {
        Some(msg) => super::api_error(StatusCode::SERVICE_UNAVAILABLE, msg),
        None => super::api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{err}")),
    }
}

#[cfg(test)]
mod network_read_error_tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::Json;

    #[test]
    fn maps_network_not_initialized_to_503() {
        let err = crate::error::IdentityError::Storage(std::io::Error::other(
            "network not initialized - configure agent with network first",
        ));
        let (status, Json(body)) = network_read_error(err);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            serde_json::json!({ "ok": false, "error": "network not initialized" })
        );
    }

    #[test]
    fn maps_gossip_not_initialized_to_503() {
        let err = crate::error::IdentityError::Storage(std::io::Error::other(
            "gossip runtime not initialized - configure agent with network first",
        ));
        let (status, Json(body)) = network_read_error(err);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            serde_json::json!({ "ok": false, "error": "gossip runtime not initialized" })
        );
    }

    #[test]
    fn keeps_500_for_unexpected_errors() {
        let other_io =
            crate::error::IdentityError::Storage(std::io::Error::other("unexpected disk failure"));
        let (status, Json(body)) = network_read_error(other_io);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["ok"], false);
        assert!(body["error"]
            .as_str()
            .is_some_and(|s| s.contains("unexpected disk failure")));

        let wrong_kind = crate::error::IdentityError::Storage(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "network not initialized",
        ));
        let (status, Json(body)) = network_read_error(wrong_kind);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["ok"], false);

        let non_storage = crate::error::IdentityError::Serialization("corrupt payload".to_string());
        let (status, Json(body)) = network_read_error(non_storage);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["ok"], false);
        assert!(body["error"]
            .as_str()
            .is_some_and(|s| s.contains("corrupt payload")));
    }
}
