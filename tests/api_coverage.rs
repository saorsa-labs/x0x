//! API coverage guardian tests.
//!
//! These tests ensure every endpoint in the ENDPOINTS registry has a corresponding
//! test, every route in x0xd is in the registry, and CLI names are unique.
//!
//! Runs in normal `cargo nextest run` — no daemon needed, no `--ignored` flag.
//! When a developer adds a new EndpointDef to ENDPOINTS, this test immediately
//! fails, forcing them to add coverage.

use std::collections::HashSet;
use x0x::api::{Method, ENDPOINTS};

#[derive(Clone, Copy)]
struct CoveredEndpoint {
    method: Method,
    path: &'static str,
    marker: &'static str,
}

macro_rules! covered {
    ($method:ident, $path:literal, $marker:ident) => {
        CoveredEndpoint {
            method: Method::$method,
            path: $path,
            marker: stringify!($marker),
        }
    };
    ($method:ident, $path:literal, $marker:literal) => {
        CoveredEndpoint {
            method: Method::$method,
            path: $path,
            marker: $marker,
        }
    };
}

/// Every endpoint (method, path) that has a marker in the test suite.
///
/// When you add a new endpoint to `src/api/mod.rs:ENDPOINTS`, you MUST add a
/// corresponding entry here AND set `marker` to the test function or external
/// probe label that exercises it.
///
/// This is deliberately manual, but the marker must exist outside this file so
/// a tuple alone cannot claim coverage.
const COVERED: &[CoveredEndpoint] = &[
    // ── Status ──────────────────────────────────────────────────────────
    covered!(Get, "/health", daemon_api_health),
    covered!(Get, "/status", daemon_api_status),
    covered!(
        Get,
        "/routes",
        routes_endpoint_requires_bearer_and_returns_served_routes
    ),
    covered!(Post, "/shutdown", daemon_api_shutdown_with_sse_client),
    covered!(
        Post,
        "/report",
        post_report_route_writes_a_redacted_local_bundle
    ),
    covered!(Get, "/reports", received_report_routes_list_and_get),
    covered!(Get, "/reports/:id", received_report_routes_list_and_get),
    covered!(Post, "/auth/session", daemon_api_auth_session_exchange),
    covered!(
        Post,
        "/auth/session/refresh",
        daemon_api_auth_session_refresh
    ),
    covered!(Post, "/auth/session/revoke", daemon_api_auth_session_revoke),
    covered!(Post, "/auth/pair", gui_pairing_start_claim_approve),
    covered!(Post, "/auth/pair/claim", gui_pairing_start_claim_approve),
    covered!(Post, "/auth/pair/approve", gui_pairing_start_claim_approve),
    // ── ADR-0043 agent key-move ceremony + placement ledger ────────────
    covered!(Post, "/agent/move", move_routes_wired),
    covered!(Post, "/agent/move/export", move_routes_wired),
    covered!(Post, "/agent/move/import", move_routes_wired),
    covered!(Post, "/agent/move/activate", move_routes_wired),
    covered!(Post, "/agent/move/abort", move_routes_wired),
    covered!(Post, "/agent/move/retire", move_routes_wired),
    covered!(Get, "/agent/moves", move_routes_wired),
    covered!(Get, "/owner/placement", move_routes_wired),
    covered!(Get, "/owner/agents/:id/placement", move_routes_wired),
    // ── Identity ────────────────────────────────────────────────────────
    covered!(Get, "/agent", daemon_api_agent),
    covered!(Post, "/announce", daemon_api_announce),
    covered!(Get, "/agent/user-id", "GET /agent/user-id"),
    covered!(
        Post,
        "/agent/user-id",
        "issue2416_create_user_id_returns_201_then_200_idempotent"
    ),
    covered!(Get, "/agent/card", "GET /agent/card"),
    covered!(Get, "/onboard", daemon_api_onboard_recipe),
    covered!(Get, "/introduction", "GET /introduction"),
    covered!(
        Post,
        "/agent/card/import",
        daemon_api_import_card_invalid_trust_level_rejected
    ),
    covered!(Post, "/agent/sign", daemon_api_agent_sign_roundtrip),
    covered!(Post, "/agent/verify", daemon_api_agent_verify_roundtrip),
    covered!(Post, "/identity/revoke", revocation_self_issue_own_agent_id),
    covered!(
        Get,
        "/identity/revocations",
        revocation_list_contains_issued_record
    ),
    covered!(
        Post,
        "/identity/user-key/commitment",
        user_key_commitment_route_and_lineage
    ),
    covered!(
        Post,
        "/identity/user-key/rotate",
        user_key_rotate_route_and_grace_rule
    ),
    covered!(
        Post,
        "/identity/user-key/recover",
        user_key_recover_route_round_trip
    ),
    covered!(
        Post,
        "/identity/user-key/revoke",
        user_key_revoke_route_round_trip
    ),
    covered!(
        Get,
        "/users/:user_id/lineage",
        user_key_commitment_route_and_lineage
    ),
    covered!(
        Post,
        "/owner/agents/:id/succeed",
        owner_agent_succeed_and_lineage_routes
    ),
    covered!(
        Get,
        "/agents/:agent_id/lineage",
        owner_agent_succeed_and_lineage_routes
    ),
    covered!(Get, "/profile", daemon_api_profile_round_trip),
    covered!(Put, "/profile", daemon_api_profile_round_trip),
    covered!(Get, "/home", home_routes_wired),
    covered!(Post, "/home/rename", home_rename_round_trips),
    covered!(
        Post,
        "/home/seat",
        home_seat_mints_addressed_invite_for_named_device
    ),
    covered!(Get, "/sync/devices", sync_routes_wired),
    covered!(Post, "/sync/devices/enroll", sync_routes_wired),
    covered!(Delete, "/sync/devices/:machine_id", sync_routes_wired),
    covered!(Get, "/owner/agents", daemon_api_profile_round_trip),
    covered!(
        Get,
        "/owner/machines",
        owner_machines_lists_enrolled_devices_and_local_digest
    ),
    covered!(
        Post,
        "/owner/devices/:machine_id/lose",
        lose_device_stops_owner_agents_on_that_machine
    ),
    covered!(
        Post,
        "/owner/agents/issue",
        rider_issuance_journals_and_roster_lists
    ),
    covered!(
        Delete,
        "/owner/agents/:id",
        rider_revoked_token_fails_on_next_request
    ),
    covered!(
        Post,
        "/owner/riders",
        rider_scope_matrix_ungranted_verbs_forbidden
    ),
    covered!(
        Get,
        "/owner/riders",
        rider_revoked_token_fails_on_next_request
    ),
    covered!(
        Delete,
        "/owner/riders/:id",
        rider_revoked_token_fails_on_next_request
    ),
    covered!(
        Delete,
        "/owner/riders/:id/vetoes",
        native_harness_end_to_end_soak_and_security_gates
    ),
    covered!(
        Get,
        "/owner/harnesses",
        native_harness_end_to_end_soak_and_security_gates
    ),
    covered!(
        Post,
        "/owner/harnesses",
        native_harness_end_to_end_soak_and_security_gates
    ),
    covered!(
        Delete,
        "/owner/harnesses/:label",
        native_harness_end_to_end_soak_and_security_gates
    ),
    covered!(
        Get,
        "/rider/directory",
        native_harness_end_to_end_soak_and_security_gates
    ),
    covered!(
        Get,
        "/rider/inbox",
        native_harness_end_to_end_soak_and_security_gates
    ),
    covered!(
        Post,
        "/rider/inbox/ack",
        native_harness_end_to_end_soak_and_security_gates
    ),
    covered!(
        Get,
        "/rider/events",
        native_harness_end_to_end_soak_and_security_gates
    ),
    covered!(
        Post,
        "/rider/status",
        native_harness_end_to_end_soak_and_security_gates
    ),
    covered!(
        Post,
        "/rider/refresh",
        native_harness_end_to_end_soak_and_security_gates
    ),
    covered!(
        Post,
        "/rider/veto",
        native_harness_end_to_end_soak_and_security_gates
    ),
    covered!(
        Post,
        "/rider/dm/send",
        native_harness_end_to_end_soak_and_security_gates
    ),
    covered!(
        Get,
        "/rider/node",
        rider_node_returns_exact_key_set_without_leaked_fields
    ),
    covered!(
        Get,
        "/rider/groups",
        rider_groups_lists_only_active_granted_groups
    ),
    covered!(
        Post,
        "/owner/groups/:id/recovery-mandate",
        owner_group_recovery_mandate_signs_only_when_every_admin_is_revoked
    ),
    covered!(Get, "/peers", daemon_api_peers),
    // ── Presence ────────────────────────────────────────────────────────
    covered!(Get, "/presence", "GET /presence"),
    covered!(Get, "/presence/online", "GET /presence/online"),
    covered!(Get, "/presence/foaf", "presence/foaf body shape"),
    covered!(Get, "/presence/find/:id", "GET /presence/find/:id"),
    covered!(Get, "/presence/status/:id", "GET /presence/status/:id"),
    covered!(Get, "/presence/events", "GET /presence/events"),
    // ── Network (cont.) ─────────────────────────────────────────────────
    covered!(Get, "/network/status", daemon_api_network_status),
    covered!(Get, "/network/bootstrap-cache", daemon_api_bootstrap_cache),
    covered!(
        Get,
        "/diagnostics/connectivity",
        daemon_api_diagnostics_connectivity
    ),
    covered!(Get, "/diagnostics/ack", daemon_api_diagnostics_ack),
    covered!(
        Get,
        "/diagnostics/gossip",
        "/diagnostics/gossip endpoint proves"
    ),
    covered!(
        Get,
        "/diagnostics/transport",
        daemon_api_diagnostics_transport
    ),
    covered!(
        Get,
        "/diagnostics/upgrade",
        upgrade_diagnostics_reports_version_policy_digest
    ),
    covered!(Get, "/diagnostics/relay", daemon_api_diagnostics_relay),
    covered!(Get, "/diagnostics/dm", daemon_api_diagnostics_dm),
    covered!(
        Get,
        "/diagnostics/groups",
        member_joined_event_propagates_to_inviter
    ),
    covered!(
        Get,
        "/diagnostics/history",
        rest_history_list_search_stats_purge_roundtrip
    ),
    covered!(
        Get,
        "/diagnostics/state-sync",
        state_sync_route_exposes_bounded_open_store_snapshot
    ),
    covered!(
        Get,
        "/history",
        rest_history_list_search_stats_purge_roundtrip
    ),
    covered!(
        Get,
        "/history/message/:msg_id",
        history_message_point_lookup_serves_group_row_by_canonical_id
    ),
    covered!(
        Get,
        "/history/scopes",
        owner_scopes_enumerates_and_pages_by_canonical_cursor
    ),
    covered!(
        Get,
        "/history/search",
        rest_history_list_search_stats_purge_roundtrip
    ),
    covered!(
        Get,
        "/history/stats",
        rest_history_list_search_stats_purge_roundtrip
    ),
    covered!(Get, "/history/policy", adr0116_policy_token_matrix),
    covered!(Post, "/history/retain", adr0116_retain_token_matrix),
    covered!(
        Delete,
        "/history",
        rest_history_list_search_stats_purge_roundtrip
    ),
    covered!(Get, "/diagnostics/exec", daemon_api_diagnostics_exec),
    covered!(Get, "/diagnostics/connect", daemon_api_diagnostics_connect),
    covered!(Get, "/diagnostics/ws", daemon_api_diagnostics_ws),
    covered!(
        Get,
        "/diagnostics/sidecar-quarantine",
        sidecar_quarantine_diagnostics_lists_each_copy_with_its_size
    ),
    covered!(
        Get,
        "/diagnostics/webhooks",
        webhook_diagnostics_enforces_owner_auth_and_redacts_secrets
    ),
    covered!(
        Post,
        "/peers/:peer_id/probe",
        peer_probe_reports_rtt_or_recent_activity_against_live_peer
    ),
    covered!(
        Get,
        "/peers/:peer_id/health",
        peer_health_snapshot_observable_for_live_peer
    ),
    covered!(
        Get,
        "/peers/events",
        peer_events_sse_emits_established_on_new_connection
    ),
    // ── Messaging ───────────────────────────────────────────────────────
    covered!(Post, "/publish", daemon_api_subscribe_publish),
    covered!(Post, "/subscribe", daemon_api_subscribe_publish),
    covered!(Delete, "/subscribe/:id", daemon_api_unsubscribe),
    covered!(Get, "/events", daemon_api_events_sse),
    // ── Discovery ───────────────────────────────────────────────────────
    covered!(Get, "/agents/discovered", daemon_api_discovered_agents),
    covered!(
        Get,
        "/agents/discovered/:agent_id",
        "GET /agents/discovered/:id"
    ),
    covered!(
        Get,
        "/agents/:agent_id/machine",
        machine_for_agent_returns_linked_endpoint
    ),
    covered!(Get, "/machines/discovered", gui_api_paths_exist_in_registry),
    covered!(
        Get,
        "/machines/discovered/:machine_id",
        gui_api_paths_exist_in_registry
    ),
    covered!(
        Get,
        "/agents/reachability/:agent_id",
        daemon_api_reachability_unknown
    ),
    covered!(
        Post,
        "/agents/find/:agent_id",
        daemon_api_find_agent_unknown
    ),
    covered!(Get, "/users/:user_id/agents", daemon_api_agents_by_user),
    covered!(
        Get,
        "/users/:user_id/machines",
        gui_api_paths_exist_in_registry
    ),
    // ── Contacts ────────────────────────────────────────────────────────
    covered!(Get, "/contacts", daemon_api_list_contacts),
    covered!(Post, "/contacts", daemon_api_add_contact),
    covered!(Post, "/contacts/trust", daemon_api_quick_trust),
    covered!(
        Post,
        "/contacts/prune",
        contacts_prune_lists_then_removes_announce_only_contacts
    ),
    covered!(Patch, "/contacts/:agent_id", daemon_api_update_contact),
    covered!(Delete, "/contacts/:agent_id", daemon_api_delete_contact),
    covered!(
        Post,
        "/contacts/:agent_id/revoke",
        daemon_api_revoke_contact
    ),
    covered!(
        Get,
        "/contacts/:agent_id/revocations",
        daemon_api_list_revocations
    ),
    covered!(
        Post,
        "/contacts/:agent_id/dm-allow",
        dm_allow_routes_work_without_a_user_key
    ),
    covered!(
        Delete,
        "/contacts/:agent_id/dm-allow",
        dm_allow_routes_work_without_a_user_key
    ),
    covered!(
        Get,
        "/contact-requests",
        contact_requests_are_listed_accepted_and_dismissed_over_http
    ),
    covered!(
        Post,
        "/contact-requests",
        contact_request_to_a_peer_without_the_capability_is_409_and_not_recorded
    ),
    covered!(
        Get,
        "/contact-requests/outbound",
        outbound_lists_only_requests_that_an_accept_can_still_answer
    ),
    covered!(
        Post,
        "/contact-requests/:agent_id/accept",
        contact_requests_are_listed_accepted_and_dismissed_over_http
    ),
    covered!(
        Delete,
        "/contact-requests/:agent_id",
        contact_requests_are_listed_accepted_and_dismissed_over_http
    ),
    // ── Machines ────────────────────────────────────────────────────────
    covered!(Get, "/contacts/:agent_id/machines", "machines GET"),
    covered!(Post, "/contacts/:agent_id/machines", daemon_api_add_machine),
    covered!(
        Delete,
        "/contacts/:agent_id/machines/:machine_id",
        "DELETE /contacts/:id/machines/:mid"
    ),
    covered!(
        Post,
        "/contacts/:agent_id/machines/:machine_id/pin",
        daemon_api_pin_unpin_machine
    ),
    covered!(
        Delete,
        "/contacts/:agent_id/machines/:machine_id/pin",
        daemon_api_pin_unpin_machine
    ),
    // ── Trust ───────────────────────────────────────────────────────────
    covered!(Post, "/trust/evaluate", daemon_api_evaluate_trust),
    covered!(
        Get,
        "/trust/users",
        user_trust_crud_validation_auth_idempotency_and_tombstone
    ),
    covered!(
        Put,
        "/trust/users/:user_id",
        user_trust_crud_validation_auth_idempotency_and_tombstone
    ),
    covered!(
        Delete,
        "/trust/users/:user_id",
        user_trust_crud_validation_auth_idempotency_and_tombstone
    ),
    // ── Direct messaging ────────────────────────────────────────────────
    covered!(Post, "/agents/connect", daemon_api_connect_unknown),
    covered!(Post, "/machines/connect", gui_api_paths_exist_in_registry),
    covered!(Post, "/direct/send", daemon_api_direct_send_not_found),
    covered!(
        Post,
        "/direct/typing",
        direct_typing_requires_the_sender_opt_in
    ),
    covered!(Get, "/direct/connections", daemon_api_direct_connections),
    covered!(
        Get,
        "/direct/receipts/:logical_id",
        daemon_api_direct_receipt_unknown_and_invalid
    ),
    covered!(
        Delete,
        "/direct/receipts/:logical_id",
        issue1109_cancel_removes_a_queued_send_and_404s_when_none
    ),
    covered!(Get, "/direct/events", daemon_api_direct_events_sse),
    covered!(
        Get,
        "/direct/requests",
        direct_requests_owner_routes_accept_drop_and_rider_403
    ),
    covered!(
        Post,
        "/direct/requests/:id/accept",
        direct_requests_owner_routes_accept_drop_and_rider_403
    ),
    covered!(
        Delete,
        "/direct/requests/:id",
        direct_requests_owner_routes_accept_drop_and_rider_403
    ),
    // ── Exec ───────────────────────────────────────────────────────────
    covered!(Post, "/exec/run", daemon_api_exec_run_bad_agent_id),
    covered!(
        Get,
        "/exec/run/:request_id",
        daemon_api_exec_result_unknown_id_is_404
    ),
    covered!(Post, "/exec/cancel", daemon_api_exec_cancel_bad_request_id),
    covered!(Get, "/exec/sessions", daemon_api_exec_sessions),
    // ── Calls (ADR-0073 slice 1) ────────────────────────────────────────
    covered!(
        Post,
        "/calls",
        daemon_api_calls_create_unverified_callee_refused
    ),
    covered!(Get, "/calls", daemon_api_calls_list),
    covered!(Get, "/calls/:id", daemon_api_calls_unknown_id_is_404),
    covered!(
        Post,
        "/calls/:id/accept",
        daemon_api_calls_unknown_id_is_404
    ),
    covered!(
        Post,
        "/calls/:id/reject",
        daemon_api_calls_unknown_id_is_404
    ),
    covered!(
        Post,
        "/calls/:id/hangup",
        daemon_api_calls_unknown_id_is_404
    ),
    covered!(
        Get,
        "/calls/:id/media",
        media_requires_the_durable_owner_token
    ),
    // ── MLS groups ──────────────────────────────────────────────────────
    covered!(Post, "/mls/groups", daemon_api_create_group),
    covered!(Get, "/mls/groups", daemon_api_list_groups),
    covered!(Get, "/mls/groups/:id", daemon_api_get_group),
    covered!(Post, "/mls/groups/:id/members", daemon_api_add_member),
    covered!(
        Delete,
        "/mls/groups/:id/members/:agent_id",
        daemon_api_remove_member
    ),
    covered!(Post, "/mls/groups/:id/encrypt", daemon_api_encrypt_decrypt),
    covered!(Post, "/mls/groups/:id/decrypt", daemon_api_encrypt_decrypt),
    covered!(Post, "/mls/groups/:id/welcome", daemon_api_mls_welcome),
    // ── Named groups ────────────────────────────────────────────────────
    covered!(
        Post,
        "/groups",
        d4_stateful_events_converge_via_signed_commits
    ),
    covered!(Get, "/groups", "GET /groups"),
    covered!(
        Get,
        "/groups/:id",
        d4_join_request_events_converge_via_signed_commits
    ),
    covered!(
        Get,
        "/groups/:id/members",
        d4_stateful_events_converge_via_signed_commits
    ),
    covered!(
        Post,
        "/groups/:id/members",
        d4_stateful_events_converge_via_signed_commits
    ),
    covered!(
        Delete,
        "/groups/:id/members/:agent_id",
        d4_stateful_events_converge_via_signed_commits
    ),
    // ── Phase E: public-group messaging ─────────────────────────────────
    covered!(
        Post,
        "/groups/:id/send",
        e_moderated_public_positive_cross_daemon_receive
    ),
    covered!(
        Get,
        "/groups/:id/messages",
        e_moderated_public_positive_cross_daemon_receive
    ),
    covered!(
        Post,
        "/groups/:id/delegate",
        delegation_sendas_positive_and_forges_cross_daemon
    ),
    covered!(
        Get,
        "/groups/:id/delegations",
        delegation_survives_restart_via_history
    ),
    covered!(
        Post,
        "/groups/:id/invite",
        d4_stateful_events_converge_via_signed_commits
    ),
    covered!(
        Post,
        "/groups/join",
        d4_stateful_events_converge_via_signed_commits
    ),
    covered!(
        Post,
        "/groups/:id/open-join",
        "open_join_authority_commits_member_added_and_rejects_banned"
    ),
    // #477: the join-status route is covered by the wp_b_477 T-matrix
    // (T7 drives the live terminal path; T10 the refused outcome shape).
    covered!(
        Get,
        "/groups/:id/join-status",
        "wp_b_t7_live_timeout_finalizes"
    ),
    covered!(
        Put,
        "/groups/:id/display-name",
        "PUT /groups/:id/display-name"
    ),
    covered!(
        Delete,
        "/groups/:id",
        d4_stateful_events_converge_via_signed_commits
    ),
    // ── Named groups: policy/roles/requests/discovery ───────────────────
    covered!(
        Patch,
        "/groups/:id",
        d4_stateful_events_converge_via_signed_commits
    ),
    covered!(
        Patch,
        "/groups/:id/policy",
        d4_stateful_events_converge_via_signed_commits
    ),
    covered!(
        Patch,
        "/groups/:id/members/:agent_id/role",
        d4_stateful_events_converge_via_signed_commits
    ),
    covered!(
        Post,
        "/groups/:id/members/:agent_id/certificate/rebind",
        self_rebind_route_refuses_another_agents_seat
    ),
    covered!(
        Post,
        "/groups/:id/ban/:agent_id",
        d4_stateful_events_converge_via_signed_commits
    ),
    covered!(
        Delete,
        "/groups/:id/ban/:agent_id",
        d4_stateful_events_converge_via_signed_commits
    ),
    covered!(
        Get,
        "/groups/:id/requests",
        d4_join_request_events_converge_via_signed_commits
    ),
    covered!(
        Post,
        "/groups/:id/requests",
        d4_join_request_events_converge_via_signed_commits
    ),
    covered!(
        Post,
        "/groups/:id/requests/:request_id/approve",
        d4_join_request_events_converge_via_signed_commits
    ),
    covered!(
        Post,
        "/groups/:id/requests/:request_id/reject",
        d4_join_request_events_converge_via_signed_commits
    ),
    covered!(
        Delete,
        "/groups/:id/requests/:request_id",
        d4_join_request_events_converge_via_signed_commits
    ),
    covered!(
        Get,
        "/groups/discover",
        c2_publicdirectory_discovered_via_shard_only_nearby_witness
    ),
    // ── Phase C.2: shard discovery ──────────────────────────────────────
    covered!(
        Get,
        "/groups/discover/nearby",
        c2_publicdirectory_discovered_via_shard_only_nearby_witness
    ),
    covered!(
        Get,
        "/groups/discover/subscriptions",
        c2_publicdirectory_discovered_via_shard_only_nearby_witness
    ),
    covered!(
        Post,
        "/groups/discover/subscribe",
        c2_publicdirectory_discovered_via_shard_only_nearby_witness
    ),
    covered!(
        Delete,
        "/groups/discover/subscribe/:kind/:shard",
        "BDEL /groups/discover/subscribe/tag/$SUB_SHARD"
    ),
    covered!(
        Get,
        "/groups/cards/:id",
        c2_publicdirectory_discovered_via_shard_only_nearby_witness
    ),
    covered!(
        Post,
        "/groups/cards/import",
        d4_stateful_events_converge_via_signed_commits
    ),
    covered!(
        Post,
        "/groups/:id/secure/encrypt",
        "/groups/$GID_D2/secure/encrypt"
    ),
    covered!(
        Post,
        "/groups/:id/secure/send",
        native_harness_end_to_end_soak_and_security_gates
    ),
    covered!(
        Post,
        "/groups/:id/secure/decrypt",
        "/groups/$GID_D2_REMOTE/secure/decrypt"
    ),
    covered!(
        Post,
        "/groups/:id/secure/reseal",
        "/groups/$GID_ADV/secure/reseal"
    ),
    covered!(
        Post,
        "/groups/secure/open-envelope",
        "/groups/secure/open-envelope rejects random-bytes envelope"
    ),
    // ── Phase D.3: state-commit chain ───────────────────────────────────
    covered!(
        Get,
        "/groups/:id/state",
        d4_stateful_events_converge_via_signed_commits
    ),
    covered!(
        Get,
        "/groups/:id/state/commits",
        state_commits_endpoint_serves_retained_history
    ),
    covered!(
        Post,
        "/groups/:id/state/seal",
        d4_stateful_events_converge_via_signed_commits
    ),
    covered!(
        Post,
        "/groups/:id/quarantine/clear",
        quarantine_clear_route_through_real_middleware
    ),
    covered!(
        Post,
        "/groups/:id/members/:agent_id/reseat",
        reseat_and_recovery_routes_through_real_middleware
    ),
    covered!(
        Get,
        "/groups/:id/recovery",
        reseat_and_recovery_routes_through_real_middleware
    ),
    covered!(
        Post,
        "/groups/:id/state/withdraw",
        c2_late_subscriber_recovers_via_digest_pull_without_republish
    ),
    // ── Task lists ──────────────────────────────────────────────────────
    covered!(Get, "/task-lists", daemon_api_list_tasks),
    covered!(Post, "/task-lists", daemon_api_create_task_list),
    covered!(
        Delete,
        "/task-lists/:id",
        delete_task_list_removes_state_files_and_unsubscribes
    ),
    covered!(Get, "/task-lists/:id/tasks", "GET /task-lists/:id/tasks"),
    covered!(Post, "/task-lists/:id/tasks", daemon_api_add_task),
    covered!(Patch, "/task-lists/:id/tasks/:tid", daemon_api_claim_task),
    // ── Key-value stores ────────────────────────────────────────────────
    covered!(Get, "/stores", "GET /stores"),
    covered!(Post, "/stores", "POST /stores"),
    covered!(
        Delete,
        "/stores/:id",
        delete_kv_store_removes_state_files_and_unsubscribes
    ),
    covered!(
        Post,
        "/groups/:id/stores",
        create_group_kv_store_route_creates_encrypted_store
    ),
    covered!(
        Get,
        "/groups/:id/stores/:app/legacy-imports",
        legacy_import_endpoint_discovery_authority_digest_and_stale_writer
    ),
    covered!(
        Get,
        "/groups/:id/stores/:app/legacy-imports/:source_id",
        legacy_import_endpoint_discovery_authority_digest_and_stale_writer
    ),
    covered!(
        Post,
        "/groups/:id/stores/:app/legacy-imports/:source_id",
        legacy_import_endpoint_discovery_authority_digest_and_stale_writer
    ),
    covered!(Post, "/stores/:id/join", "POST /stores/:id/join"),
    covered!(Get, "/stores/:id/keys", "GET /stores/:id/keys"),
    covered!(Put, "/stores/:id/:key", "PUT /stores/:id/:key"),
    covered!(Get, "/stores/:id/:key", "GET /stores/:id/:key"),
    covered!(Delete, "/stores/:id/:key", "DELETE /stores/:id/:key"),
    // ── Files ───────────────────────────────────────────────────────────
    covered!(Post, "/files/send", "POST /files/send"),
    covered!(Get, "/files/transfers", "GET /files/transfers"),
    covered!(Get, "/files/transfers/:id", "GET /files/transfers/:id"),
    covered!(
        Delete,
        "/files/transfers/:id",
        issue2967_delete_transfer_and_file_exists_behaviour
    ),
    covered!(Post, "/files/accept/:id", "POST /files/accept/:id"),
    covered!(Post, "/files/reject/:id", "POST /files/reject/:id"),
    covered!(
        Get,
        "/files/requests",
        issue2581_stranger_file_requests_queue_and_routes
    ),
    covered!(
        Post,
        "/files/requests/:id/accept",
        issue2581_stranger_file_requests_queue_and_routes
    ),
    covered!(
        Delete,
        "/files/requests/:id",
        issue2581_stranger_file_requests_queue_and_routes
    ),
    // ── Constitution ────────────────────────────────────────────────────
    covered!(Get, "/constitution", "GET /constitution"),
    covered!(Get, "/constitution/json", "GET /constitution/json"),
    // ── Upgrade ─────────────────────────────────────────────────────────
    covered!(Get, "/upgrade", daemon_api_upgrade_check),
    covered!(Post, "/upgrade/apply", "gui-upgrade-apply"),
    covered!(
        Post,
        "/upgrade/announce",
        announce_route_publishes_a_verified_release
    ),
    covered!(
        Post,
        "/upgrade/clear-hold",
        clear_upgrade_hold_route_records_and_removes_a_failed_hold
    ),
    // ── WebSocket ───────────────────────────────────────────────────────
    covered!(Get, "/ws", daemon_api_ws_connect),
    covered!(Get, "/ws/direct", ws_direct_endpoint),
    covered!(
        Get,
        "/ws/webrtc",
        ws_webrtc_requires_the_durable_owner_token
    ),
    covered!(Get, "/ws/sessions", daemon_api_ws_sessions),
    covered!(Get, "/gui", gui_html_contains_brand),
    covered!(Post, "/gui/show", registry_lists_gui_show),
    // ── Tailnet forwarding (#132 T6) ────────────────────────────────────
    covered!(Post, "/forwards", daemon_api_forwards_add_disabled),
    covered!(Get, "/forwards", daemon_api_forwards_list),
    covered!(
        Delete,
        "/forwards/:local_addr",
        daemon_api_forwards_remove_disabled
    ),
    covered!(Get, "/streams", daemon_api_streams),
    // ── ACL management (ADR-0070 §3) ────────────────────────────────────
    covered!(Get, "/acl/connect", acl_routes_wired),
    covered!(Post, "/acl/connect", acl_routes_wired),
    covered!(Delete, "/acl/connect/:id", acl_routes_wired),
    covered!(Get, "/acl/exec", acl_routes_wired),
    covered!(Post, "/acl/exec", acl_routes_wired),
    covered!(Delete, "/acl/exec/:id", acl_routes_wired),
    covered!(Post, "/acl/reload", acl_routes_wired),
    // ── Share grants (ADR-0070 §2) ──────────────────────────────────────
    covered!(Get, "/grants", grant_routes_wired),
    covered!(Post, "/grants", grant_routes_wired),
    covered!(Delete, "/grants/:id", grant_routes_wired),
    covered!(Get, "/grants/received", grant_routes_wired),
    covered!(
        Post,
        "/grants/:id/renew",
        issue1350_renew_issues_a_new_grant_with_no_gap
    ),
    covered!(
        Get,
        "/grants/data/:agent/:group/:store",
        issue1094_grantee_route_waits_for_the_granted_agents_reply
    ),
    covered!(
        Get,
        "/grants/data/:agent/:group/:store/:key",
        issue1094_data_grantee_reads_keys_and_values
    ),
    covered!(
        Put,
        "/grants/data/:agent/:group/:store/:key",
        issue1094_d2_grantee_write_routes
    ),
    covered!(
        Delete,
        "/grants/data/:agent/:group/:store/:key",
        issue1094_d2_grantee_write_routes
    ),
    // ── Names (ADR-0074 §1) ─────────────────────────────────────────────
    covered!(Get, "/names", names_routes_wired),
    covered!(Post, "/names/resolve", names_routes_wired),
    covered!(Post, "/names/owners", names_routes_wired),
    covered!(Delete, "/names/owners/:label", names_routes_wired),
    covered!(Post, "/names/machines", names_routes_wired),
    covered!(Delete, "/names/pins/:name", names_routes_wired),
    covered!(Post, "/names/accept", grant_names_routes_wired),
    covered!(
        Delete,
        "/names/suggestions/:label",
        grant_names_routes_wired
    ),
    covered!(
        Get,
        "/disclosure/prompts",
        disclosure_handlers_cover_cas_409_404_400_and_policy_crud
    ),
    covered!(
        Post,
        "/disclosure/prompts/:id/decide",
        disclosure_handlers_cover_cas_409_404_400_and_policy_crud
    ),
    covered!(
        Get,
        "/disclosure/policies",
        disclosure_handlers_cover_cas_409_404_400_and_policy_crud
    ),
    covered!(
        Put,
        "/disclosure/policies/:target",
        disclosure_handlers_cover_cas_409_404_400_and_policy_crud
    ),
    covered!(
        Delete,
        "/disclosure/policies/:target",
        disclosure_handlers_cover_cas_409_404_400_and_policy_crud
    ),
];

const COVERAGE_MARKER_SOURCES: &[(&str, &str)] = &[
    (
        "src/server/routes/call_media.rs",
        include_str!("../src/server/routes/call_media.rs"),
    ),
    (
        "src/server/routes/ws_webrtc.rs",
        include_str!("../src/server/routes/ws_webrtc.rs"),
    ),
    // #1354 slice 2: the problem-report route's coverage lives in the
    // report lib tests.
    (
        "src/server/report_tests.rs",
        include_str!("../src/server/report_tests.rs"),
    ),
    // Open-join authority admission + pagination + tag tests live in
    // named_groups/tests/issue646_base_roster_fetch.rs.
    (
        "src/server/routes/named_groups/tests/issue646_base_roster_fetch.rs",
        include_str!("../src/server/routes/named_groups/tests/issue646_base_roster_fetch.rs"),
    ),
    // #2384: the contact prune route's coverage lives in the contacts
    // route lib tests.
    (
        "src/server/routes/contacts/tests.rs",
        include_str!("../src/server/routes/contacts/tests.rs"),
    ),
    (
        "src/server/routes/contact_requests/tests.rs",
        include_str!("../src/server/routes/contact_requests/tests.rs"),
    ),
    // #1109: the queued-send cancel route's coverage lives in the direct
    // route lib tests.
    (
        "src/server/routes/direct.rs",
        include_str!("../src/server/routes/direct.rs"),
    ),
    (
        "src/server/routes/trust.rs",
        include_str!("../src/server/routes/trust.rs"),
    ),
    // #1094 D1/D2: the granted-store read and write routes' coverage lives
    // in the data-read lib tests.
    (
        "src/server/data_read_tests.rs",
        include_str!("../src/server/data_read_tests.rs"),
    ),
    (
        "src/server/routes/network.rs",
        include_str!("../src/server/routes/network.rs"),
    ),
    (
        "src/server/routes/tasks.rs",
        include_str!("../src/server/routes/tasks.rs"),
    ),
    (
        "src/server/routes/upgrade.rs",
        include_str!("../src/server/routes/upgrade.rs"),
    ),
    (
        "src/server/routes/succession.rs",
        include_str!("../src/server/routes/succession.rs"),
    ),
    // #1383: the owner machine census route's coverage lives in the
    // owner route lib tests.
    // #2416: the POST /agent/user-id coverage lives in the identity
    // route lib tests.
    (
        "src/server/routes/identity.rs",
        include_str!("../src/server/routes/identity.rs"),
    ),
    (
        "src/server/routes/owner.rs",
        include_str!("../src/server/routes/owner.rs"),
    ),
    // D148 (#1597): the sidecar-quarantine route's coverage lives in its
    // route lib tests.
    (
        "src/server/routes/sidecar_quarantine.rs",
        include_str!("../src/server/routes/sidecar_quarantine.rs"),
    ),
    (
        "src/server/routes/disclosure.rs",
        include_str!("../src/server/routes/disclosure.rs"),
    ),
    (
        "src/server/routes/status.rs",
        include_str!("../src/server/routes/status.rs"),
    ),
    (
        "src/server/webhook_tests.rs",
        include_str!("../src/server/webhook_tests.rs"),
    ),
    (
        "tests/daemon_api_integration.rs",
        include_str!("daemon_api_integration.rs"),
    ),
    ("tests/history_api.rs", include_str!("history_api.rs")),
    ("tests/rider_harness.rs", include_str!("rider_harness.rs")),
    (
        "tests/history_point_lookup_wiring.rs",
        include_str!("history_point_lookup_wiring.rs"),
    ),
    ("tests/profile_api.rs", include_str!("profile_api.rs")),
    (
        "src/server/routes/history.rs",
        include_str!("../src/server/routes/history.rs"),
    ),
    (
        "src/server/routes/home.rs",
        include_str!("../src/server/routes/home.rs"),
    ),
    // ADR-0064 slice 3: the manual quarantine-clear route's coverage lives
    // in the named_groups lib tests (router + auth middleware).
    (
        "src/server/routes/named_groups/tests/owner_mandate.rs",
        include_str!("../src/server/routes/named_groups/tests/owner_mandate.rs"),
    ),
    // ADR 0109: the re-seat and recovery routes' coverage lives in the
    // group_recovery lib tests (router + auth middleware).
    (
        "src/server/routes/named_groups/group_recovery.rs",
        include_str!("../src/server/routes/named_groups/group_recovery.rs"),
    ),
    // ADR 0110 §4a: the self-rebind route's coverage lives in the
    // named_groups lib tests.
    (
        "src/server/routes/named_groups/tests/adr0110_certificate_rebind.rs",
        include_str!("../src/server/routes/named_groups/tests/adr0110_certificate_rebind.rs"),
    ),
    // #477: the join-status route's coverage lives in the named_groups
    // lib tests (the wp_b_477 T-matrix: T7 drives the live terminal path).
    (
        "src/server/routes/files.rs",
        include_str!("../src/server/routes/files.rs"),
    ),
    (
        "src/server/routes/named_groups.rs",
        include_str!("../src/server/routes/named_groups.rs"),
    ),
    (
        "src/server/routes/key_move.rs",
        include_str!("../src/server/routes/key_move.rs"),
    ),
    // #341 Phase B: the group-scoped encrypted-store route's coverage lives
    // in the stores route lib tests.
    (
        "src/server/routes/stores.rs",
        include_str!("../src/server/routes/stores.rs"),
    ),
    (
        "src/server/routes/rider_info.rs",
        include_str!("../src/server/routes/rider_info.rs"),
    ),
    (
        "src/server/routes/sync.rs",
        include_str!("../src/server/routes/sync.rs"),
    ),
    (
        "src/server/routes/acl.rs",
        include_str!("../src/server/routes/acl.rs"),
    ),
    (
        "src/server/routes/grants.rs",
        include_str!("../src/server/routes/grants.rs"),
    ),
    // ADR 0083 slice 1: POST /gui/show coverage lives in the route lib tests.
    (
        "src/server/routes/gui_show.rs",
        include_str!("../src/server/routes/gui_show.rs"),
    ),
    (
        "src/server/routes/names/tests.rs",
        include_str!("../src/server/routes/names/tests.rs"),
    ),
    (
        "tests/peer_lifecycle_integration.rs",
        include_str!("peer_lifecycle_integration.rs"),
    ),
    (
        "tests/named_group_d4_apply.rs",
        include_str!("named_group_d4_apply.rs"),
    ),
    (
        "tests/named_group_c2_live.rs",
        include_str!("named_group_c2_live.rs"),
    ),
    (
        "tests/named_group_e_live.rs",
        include_str!("named_group_e_live.rs"),
    ),
    (
        "tests/named_group_join_metadata_event.rs",
        include_str!("named_group_join_metadata_event.rs"),
    ),
    (
        "tests/connectivity_test.rs",
        include_str!("connectivity_test.rs"),
    ),
    ("tests/gui_smoke.rs", include_str!("gui_smoke.rs")),
    (
        "src/server/pairing.rs",
        include_str!("../src/server/pairing.rs"),
    ),
    ("tests/ws_integration.rs", include_str!("ws_integration.rs")),
    ("tests/e2e_full_audit.sh", include_str!("e2e_full_audit.sh")),
    (
        "tests/e2e_comprehensive.sh",
        include_str!("e2e_comprehensive.sh"),
    ),
    (
        "tests/e2e_named_groups.sh",
        include_str!("e2e_named_groups.sh"),
    ),
    (
        "tests/e2e_stress_gossip.sh",
        include_str!("e2e_stress_gossip.sh"),
    ),
    (
        "tests/e2e_gui_chrome.mjs",
        include_str!("e2e_gui_chrome.mjs"),
    ),
    (
        "tests/revocation_integration.rs",
        include_str!("revocation_integration.rs"),
    ),
    (
        "tests/delegation_spaces.rs",
        include_str!("delegation_spaces.rs"),
    ),
    (
        "tests/harness_native_soak.rs",
        include_str!("harness_native_soak.rs"),
    ),
];

const INTEGRATION_WORKFLOW: &str = include_str!("../.github/workflows/integration.yml");

/// Verifies every endpoint in the ENDPOINTS registry has a corresponding
/// entry in the COVERED list. Fails with a clear message listing missing
/// endpoints when a new endpoint is added without test coverage.
#[test]
fn all_endpoints_covered() {
    let covered: HashSet<(String, &str)> = COVERED
        .iter()
        .map(|entry| (format!("{}", entry.method), entry.path))
        .collect();

    let mut missing = Vec::new();
    for ep in ENDPOINTS {
        let key = (format!("{}", ep.method), ep.path);
        if !covered.contains(&key) {
            missing.push(format!(
                "  {} {} (cli: {}, category: {})",
                ep.method, ep.path, ep.cli_name, ep.category
            ));
        }
    }

    assert!(
        missing.is_empty(),
        "\n\nEndpoints missing test coverage ({} missing):\n{}\n\n\
         To fix: add the endpoint to COVERED in tests/api_coverage.rs\n\
         AND point it at a real test marker outside tests/api_coverage.rs\n",
        missing.len(),
        missing.join("\n")
    );
}

// This is deliberately the reviewed command contract, not a general shell
// parser. Requiring an active run line rejects comment-only coverage claims.
const REQUIRED_NAMED_GROUP_RUN: &str = "run: bash scripts/ci/nextest-isolated.sh \
    --all-features --test named_group_integration -- --run-ignored ignored-only";
const NEXTEST_ISOLATED_HELPER: &str = include_str!("../scripts/ci/nextest-isolated.sh");
const NEXTEST_REUSE: &str = include_str!("../scripts/ci/nextest-reuse.py");

fn named_group_ci_contract_is_active(workflow: &str, helper: &str, reuse: &str) -> bool {
    let active_run = workflow
        .lines()
        .any(|line| line.trim() == REQUIRED_NAMED_GROUP_RUN);
    let helper_lines: Vec<_> = helper.lines().map(str::trim).collect();
    let metadata = helper_lines
        .iter()
        .position(|line| *line == r#"cargo metadata "${metadata[@]}" > "$scratch/cargo.json""#);
    let binaries = helper_lines.windows(2).position(|lines| {
        lines == [
            r#"cargo nextest list "${build[@]}" --locked --cargo-metadata "$scratch/cargo.json" \"#,
            r#"--list-type binaries-only --message-format json > "$scratch/binaries.json""#,
        ]
    });
    let custody = helper_lines
        .iter()
        .position(|line| *line == r#"python3 scripts/ci/nextest-reuse.py record "$scratch""#);
    // The custody receipt must describe the same scratch graph that is run.
    let isolated_run = helper_lines.iter().position(|line| {
        *line == r#"X0X_CUSTODY_SCRATCH="$scratch" python3 scripts/ci/isolated-runtime.py python3 scripts/ci/nextest-reuse.py run "$scratch" "$@""#
    });
    let reuse_lines: Vec<_> = reuse.lines().map(str::trim).collect();
    let verified = reuse_lines
        .iter()
        .position(|line| *line == "verify(scratch)");
    let reuse_args = reuse_lines.windows(2).position(|lines| {
        lines
            == [
                "reuse = ['--binaries-metadata', str(scratch / 'binaries.json'),",
                "'--cargo-metadata', str(scratch / 'cargo.json')]",
            ]
    });
    let execute = reuse_lines.iter().position(|line| {
        *line == "os.execvp('cargo', ['cargo', 'nextest', 'run', *reuse, *arguments])"
    });
    active_run
        && matches!((verified, reuse_args, execute), (Some(check), Some(args), Some(run)) if check < args && args < run)
        && matches!((metadata, binaries, custody, isolated_run),
        (Some(graph), Some(build), Some(record), Some(run)) if graph < build && build < record && record < run)
}

/// Verifies daemon-backed named-group behavior is required by the CI-visible
/// validation path, not only claimed by the daemon-free COVERED list.
#[test]
fn named_group_ignored_integration_suite_is_required_by_ci() {
    assert!(
        named_group_ci_contract_is_active(
            INTEGRATION_WORKFLOW,
            NEXTEST_ISOLATED_HELPER,
            NEXTEST_REUSE
        ),
        "\n\nThe named-group REST endpoints in COVERED rely on \
         tests/named_group_integration.rs for daemon-backed behavior. \
         Keep an active CI step with:\n  {REQUIRED_NAMED_GROUP_RUN}\n\
         and keep the helper's binary-metadata-to-isolated-runtime execution contract.\n"
    );
}

#[test]
fn named_group_ci_contract_rejects_missing_or_inert_execution() {
    for broken_workflow in [
        INTEGRATION_WORKFLOW.replace("--test named_group_integration ", ""),
        INTEGRATION_WORKFLOW.replace("--run-ignored ignored-only", "--run-ignored default"),
        INTEGRATION_WORKFLOW.replace("bash scripts/ci/nextest-isolated.sh", "cargo nextest run"),
        INTEGRATION_WORKFLOW.replace(
            REQUIRED_NAMED_GROUP_RUN,
            &format!("# {REQUIRED_NAMED_GROUP_RUN}"),
        ),
    ] {
        assert!(
            !named_group_ci_contract_is_active(
                &broken_workflow,
                NEXTEST_ISOLATED_HELPER,
                NEXTEST_REUSE
            ),
            "missing target, ignored-only selection, isolation, or active step must fail"
        );
    }
    for broken_helper in [
        NEXTEST_ISOLATED_HELPER.replace("cargo nextest list", "# cargo nextest list"),
        NEXTEST_ISOLATED_HELPER.replace("--list-type binaries-only", "--list-type full"),
        NEXTEST_ISOLATED_HELPER.replace("--cargo-metadata", "--different-metadata"),
        NEXTEST_ISOLATED_HELPER.replace("nextest-reuse.py record", "nextest-reuse.py ignored"),
        NEXTEST_ISOLATED_HELPER.replace(r#"X0X_CUSTODY_SCRATCH="$scratch" "#, ""),
        NEXTEST_ISOLATED_HELPER.replace(
            r#"X0X_CUSTODY_SCRATCH="$scratch" "#,
            r#"X0X_CUSTODY_SCRATCH="$other_scratch" "#,
        ),
        NEXTEST_ISOLATED_HELPER.replace("python3 scripts/ci/isolated-runtime.py ", ""),
        NEXTEST_ISOLATED_HELPER.replace(
            "python3 scripts/ci/isolated-runtime.py",
            "# python3 scripts/ci/isolated-runtime.py",
        ),
    ] {
        assert!(
            !named_group_ci_contract_is_active(INTEGRATION_WORKFLOW, &broken_helper, NEXTEST_REUSE),
            "binary-only preparation, matching graph/custody and isolated execution must remain active"
        );
    }
    for broken_reuse in [
        NEXTEST_REUSE.replace("verify(scratch)", "# verify(scratch)"),
        NEXTEST_REUSE.replace("--binaries-metadata", "--missing-binaries"),
        NEXTEST_REUSE.replace("--cargo-metadata", "--missing-graph"),
        NEXTEST_REUSE.replace(", *arguments])", "])"),
    ] {
        assert!(!named_group_ci_contract_is_active(INTEGRATION_WORKFLOW, NEXTEST_ISOLATED_HELPER, &broken_reuse),
            "runtime must verify custody and forward both metadata files and every runtime argument");
    }
}

/// Verifies every COVERED entry points at a real test function or probe label
/// outside this file, so a tuple in this guardian cannot claim coverage alone.
#[test]
fn covered_entries_reference_real_test_markers() {
    let missing = missing_coverage_markers(COVERED, COVERAGE_MARKER_SOURCES);

    assert!(
        missing.is_empty(),
        "\n\nCoverage entries without real test markers ({} missing):\n{}\n\n\
         To fix: add or rename the endpoint's marker in the actual test/probe \
         source, not only in tests/api_coverage.rs\n",
        missing.len(),
        missing.join("\n")
    );
}

/// Verifies the COVERED list doesn't contain stale entries that are no
/// longer in ENDPOINTS (i.e., endpoints that were removed but not cleaned
/// up from the coverage list).
#[test]
fn no_stale_coverage_entries() {
    let endpoints: HashSet<(String, &str)> = ENDPOINTS
        .iter()
        .map(|ep| (format!("{}", ep.method), ep.path))
        .collect();

    let mut stale = Vec::new();
    for entry in COVERED {
        let key = (format!("{}", entry.method), entry.path);
        if !endpoints.contains(&key) {
            stale.push(format!("  {} {}", entry.method, entry.path));
        }
    }

    assert!(
        stale.is_empty(),
        "\n\nStale entries in COVERED (no longer in ENDPOINTS):\n{}\n\n\
         To fix: remove these from COVERED in tests/api_coverage.rs\n",
        stale.join("\n")
    );
}

/// Verifies the COVERED list has no duplicates.
#[test]
fn no_duplicate_coverage_entries() {
    let mut seen = HashSet::new();
    let mut dupes = Vec::new();
    for entry in COVERED {
        let key = (format!("{}", entry.method), entry.path);
        if !seen.insert(key.clone()) {
            dupes.push(format!("  {} {}", entry.method, entry.path));
        }
    }

    assert!(
        dupes.is_empty(),
        "\n\nDuplicate entries in COVERED:\n{}\n",
        dupes.join("\n")
    );
}

/// Verifies COVERED count matches ENDPOINTS count exactly.
#[test]
fn coverage_count_matches_endpoint_count() {
    assert_eq!(
        COVERED.len(),
        ENDPOINTS.len(),
        "COVERED has {} entries but ENDPOINTS has {} — they must match exactly",
        COVERED.len(),
        ENDPOINTS.len()
    );
}

#[test]
fn missing_marker_detection_rejects_tuple_without_test_marker() {
    let declared = [covered!(Get, "/health", missing_health_marker)];
    let sources = [(
        "tests/fake_endpoint_test.rs",
        "#[test]\nfn real_test() {}\n",
    )];

    assert_eq!(
        missing_coverage_markers(&declared, &sources),
        vec![String::from(
            r#"  GET /health -> marker "missing_health_marker""#
        )]
    );
}

fn missing_coverage_markers(covered: &[CoveredEndpoint], sources: &[(&str, &str)]) -> Vec<String> {
    let rust_test_symbols = collect_rust_test_symbols(sources);

    covered
        .iter()
        .filter(|entry| !coverage_marker_exists(entry.marker, sources, &rust_test_symbols))
        .map(|entry| {
            format!(
                r#"  {} {} -> marker "{}""#,
                entry.method, entry.path, entry.marker
            )
        })
        .collect()
}

fn coverage_marker_exists(
    marker: &str,
    sources: &[(&str, &str)],
    rust_test_symbols: &HashSet<String>,
) -> bool {
    if is_rust_identifier(marker) {
        return rust_test_symbols.contains(marker);
    }

    sources.iter().any(|(_, source)| source.contains(marker))
}

fn collect_rust_test_symbols(sources: &[(&str, &str)]) -> HashSet<String> {
    let mut symbols = HashSet::new();

    for (path, source) in sources {
        if !path.ends_with(".rs") {
            continue;
        }

        let mut pending_test_attr = false;
        for line in source.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("#[test]") || trimmed.starts_with("#[tokio::test]") {
                pending_test_attr = true;
                continue;
            }

            if pending_test_attr && trimmed.starts_with("#[") {
                continue;
            }

            if pending_test_attr {
                if let Some(symbol) = extract_test_fn_name(trimmed) {
                    symbols.insert(symbol.to_string());
                }
                pending_test_attr = false;
            }
        }
    }

    symbols
}

fn extract_test_fn_name(line: &str) -> Option<&str> {
    let line = line.strip_prefix("async ").unwrap_or(line);
    let rest = line.strip_prefix("fn ")?;
    let end = rest.find('(')?;
    Some(&rest[..end])
}

fn is_rust_identifier(marker: &str) -> bool {
    let mut chars = marker.chars();
    let Some(first) = chars.next() else {
        return false;
    };

    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// Verifies all cli_name values in ENDPOINTS are unique.
#[test]
fn cli_names_unique() {
    let mut seen = HashSet::new();
    let mut dupes = Vec::new();
    for ep in ENDPOINTS {
        if !seen.insert(ep.cli_name) {
            dupes.push(format!(
                "  cli_name={:?} used by {} {} AND another endpoint",
                ep.cli_name, ep.method, ep.path
            ));
        }
    }

    assert!(
        dupes.is_empty(),
        "\n\nDuplicate cli_name values in ENDPOINTS:\n{}\n",
        dupes.join("\n")
    );
}

/// Verifies the route set in `src/server/mod.rs` matches the ENDPOINTS registry
/// exactly, excluding documented aliases. The router was relocated from the
/// `x0xd` binary into the library `server` module in Issue #110 Phase 1.
#[test]
fn route_set_matches_registry() {
    let source = include_str!("../src/server/mod.rs");
    let routes = extract_route_defs(source);

    let endpoints: HashSet<(String, String)> = ENDPOINTS
        .iter()
        .map(|ep| (format!("{}", ep.method), ep.path.to_string()))
        .collect();

    // Routes intentionally outside the CLI-mapped ENDPOINTS registry:
    // `/gui/` (static UI), the A2A well-known discovery URI (ADR-0017),
    // which is a standards-mandated discovery path, and the `/v1`
    // inference gateway, whose shapes follow external client APIs.
    let known_extras: HashSet<(String, String)> = x0x::api::NON_REGISTRY_ROUTES
        .iter()
        .map(|nr| (nr.method.to_string(), nr.path.to_string()))
        .collect();

    let v1_routes: HashSet<(String, String)> = x0x_api::ai_openai::V1_ROUTES
        .iter()
        .map(|(method, path)| (method.to_string(), path.to_string()))
        .collect();
    assert!(
        v1_routes.is_subset(&known_extras),
        "NON_REGISTRY_ROUTES must contain every route in V1_ROUTES"
    );

    let all_listed: HashSet<(String, String)> = endpoints.union(&known_extras).cloned().collect();

    let missing_from_listed: Vec<String> = routes
        .difference(&all_listed)
        .map(|(method, path)| format!("  {} {}", method, path))
        .collect();

    let missing_from_router: Vec<String> = all_listed
        .difference(&routes)
        .map(|(method, path)| format!("  {} {}", method, path))
        .collect();

    assert!(
        missing_from_listed.is_empty() && missing_from_router.is_empty(),
        "\n\nRegistry/router drift detected.\n\
         Routes in server::mod missing from ENDPOINTS + NON_REGISTRY_ROUTES:\n{}\n\n\
         ENDPOINTS + NON_REGISTRY_ROUTES entries missing from server::mod:\n{}\n",
        if missing_from_listed.is_empty() {
            String::from("  <none>")
        } else {
            missing_from_listed.join("\n")
        },
        if missing_from_router.is_empty() {
            String::from("  <none>")
        } else {
            missing_from_router.join("\n")
        }
    );
}

/// Verifies every category in ENDPOINTS is non-empty and recognized.
#[test]
fn categories_are_valid() {
    let valid_categories = [
        "status",
        "identity",
        "network",
        "presence",
        "messaging",
        "discovery",
        "contacts",
        "machines",
        "trust",
        "direct",
        "groups",
        "named-groups",
        "tasks",
        "stores",
        "files",
        "exec",
        "calls",
        "connect",
        "upgrade",
        "websocket",
        "history",
        "acl",
        "grants",
        "gui",
        "names",
        "disclosure",
    ];

    for ep in ENDPOINTS {
        assert!(
            !ep.category.is_empty(),
            "Endpoint {} {} has empty category",
            ep.method,
            ep.path
        );
        assert!(
            valid_categories.contains(&ep.category),
            "Endpoint {} {} has unknown category {:?}. \
             Valid categories: {:?}",
            ep.method,
            ep.path,
            ep.category,
            valid_categories
        );
    }
}

/// Verifies the GUI HTML calls only endpoints that exist in ENDPOINTS.
#[test]
fn gui_api_calls_match_endpoints() {
    let gui_html = x0x_gui::INDEX_HTML;
    let endpoints: HashSet<(String, &str)> = ENDPOINTS
        .iter()
        .map(|e| (format!("{}", e.method), e.path))
        .collect();
    let unknown = unknown_gui_api_calls(gui_html, &endpoints);

    assert!(
        unknown.is_empty(),
        "\nGUI calls {} API endpoints not found in ENDPOINTS:\n{}\n",
        unknown.len(),
        unknown.join("\n")
    );
}

const REVIEWED_GUI_DYNAMIC_METHODS: &[(&str, &str)] = &[(
    "/contacts/:/machines/:/pin",
    "togglePin chooses POST or DELETE, and both methods are registered",
)];

#[derive(Debug, PartialEq, Eq)]
enum GuiPathSegment {
    Literal(String),
    Dynamic,
}

#[derive(Debug, PartialEq, Eq)]
enum GuiApiMethod {
    Static(String),
    Dynamic(String),
}

#[derive(Debug, PartialEq, Eq)]
struct GuiApiCall {
    path_expr: String,
    normalized_path: String,
    method: GuiApiMethod,
}

fn unknown_gui_api_calls(gui_html: &str, endpoints: &HashSet<(String, &str)>) -> Vec<String> {
    extract_gui_api_calls(gui_html)
        .into_iter()
        .filter_map(|call| match &call.method {
            GuiApiMethod::Static(method) => {
                if matches_any_endpoint(method, &call.normalized_path, endpoints) {
                    None
                } else {
                    Some(format_gui_api_error(&call, endpoints))
                }
            }
            GuiApiMethod::Dynamic(_) => {
                if is_reviewed_dynamic_method_call(&call.normalized_path)
                    && matching_endpoint_methods(&call.normalized_path, endpoints).len() > 1
                {
                    None
                } else {
                    Some(format_gui_api_error(&call, endpoints))
                }
            }
        })
        .collect()
}

fn extract_gui_api_calls(gui_html: &str) -> Vec<GuiApiCall> {
    let bytes = gui_html.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i + 4 <= bytes.len() {
        if &bytes[i..i + 4] == b"api(" {
            let start = i + 4;
            let Some(end) = find_api_args_end(bytes, start) else {
                i += 4;
                continue;
            };
            let args = &gui_html[start..end];
            let (expr, options) = split_top_level_comma(args);
            let expr = expr.trim();
            if looks_like_path_arg(expr) {
                out.push(GuiApiCall {
                    path_expr: expr.to_string(),
                    normalized_path: normalize_gui_api_expr(expr),
                    method: extract_gui_api_method(options),
                });
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }

    out
}

fn extract_gui_api_method(options: &str) -> GuiApiMethod {
    let trimmed = options.trim_start();
    if trimmed.is_empty() {
        return GuiApiMethod::Static(String::from("GET"));
    }

    let trimmed = trimmed
        .strip_prefix(',')
        .map(str::trim_start)
        .unwrap_or(trimmed);

    if trimmed.is_empty() {
        return GuiApiMethod::Static(String::from("GET"));
    }

    if !trimmed.starts_with('{') {
        return GuiApiMethod::Dynamic(trimmed.to_string());
    }

    let Some(method_value) = find_top_level_object_property(trimmed, "method") else {
        return GuiApiMethod::Static(String::from("GET"));
    };
    let method_value = method_value.trim();
    let bytes = method_value.as_bytes();

    if let Some(quote) = bytes
        .first()
        .copied()
        .filter(|q| matches!(q, b'\'' | b'"' | b'`'))
    {
        let mut method = String::new();
        append_literal_until_quote(method_value, quote, &mut method);
        GuiApiMethod::Static(method.to_ascii_uppercase())
    } else {
        GuiApiMethod::Dynamic(method_value.to_string())
    }
}

fn find_top_level_object_property<'a>(source: &'a str, property: &str) -> Option<&'a str> {
    let bytes = source.as_bytes();
    let property_bytes = property.as_bytes();
    let mut depth = 0usize;
    let mut in_str: Option<u8> = None;
    let mut i = 0usize;

    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                in_str = None;
            }
        } else {
            match c {
                b'\'' | b'"' | b'`' => in_str = Some(c),
                b'{' => depth += 1,
                b'}' => {
                    if depth == 1 {
                        return None;
                    }
                    depth = depth.saturating_sub(1);
                }
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth = depth.saturating_sub(1),
                _ if depth == 1 && source[i..].starts_with(property) => {
                    let after = i + property_bytes.len();
                    if is_identifier_boundary(bytes, i, after) {
                        let value = source[after..].trim_start();
                        if let Some(value) = value.strip_prefix(':') {
                            return Some(read_property_value(value));
                        }
                        if value.starts_with(',') || value.starts_with('}') {
                            return Some(&source[i..after]);
                        }
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }

    None
}

fn is_identifier_boundary(bytes: &[u8], start: usize, end: usize) -> bool {
    let before = start.checked_sub(1).and_then(|index| bytes.get(index));
    let after = bytes.get(end);
    !before.is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
        && !after.is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn read_property_value(source: &str) -> &str {
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut in_str: Option<u8> = None;
    let mut i = 0usize;

    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                in_str = None;
            }
        } else {
            match c {
                b'\'' | b'"' | b'`' => in_str = Some(c),
                b'(' | b'{' | b'[' => depth += 1,
                b')' | b'}' | b']' => {
                    if depth == 0 {
                        return source[..i].trim();
                    }
                    depth -= 1;
                }
                b',' if depth == 0 => return source[..i].trim(),
                _ => {}
            }
        }
        i += 1;
    }

    source.trim()
}

fn append_literal_until_quote(source: &str, quote: u8, out: &mut String) {
    let bytes = source.as_bytes();
    let mut i = 1usize;

    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\\' {
            if let Some(next) = bytes.get(i + 1) {
                out.push(*next as char);
                i += 2;
                continue;
            }
            return;
        }
        if c == quote {
            return;
        }
        out.push(c as char);
        i += 1;
    }
}

fn find_api_args_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut i = start;
    let mut in_str: Option<u8> = None;

    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                in_str = None;
            }
        } else {
            match c {
                b'\'' | b'"' | b'`' => in_str = Some(c),
                b'(' | b'{' | b'[' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(i);
                    }
                }
                b'}' | b']' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        i += 1;
    }

    None
}

fn split_top_level_comma(args: &str) -> (&str, &str) {
    let bytes = args.as_bytes();
    let mut depth = 0usize;
    let mut in_str: Option<u8> = None;
    let mut i = 0usize;

    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                in_str = None;
            }
        } else {
            match c {
                b'\'' | b'"' | b'`' => in_str = Some(c),
                b'(' | b'{' | b'[' => depth += 1,
                b')' | b'}' | b']' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => return (&args[..i], &args[i..]),
                _ => {}
            }
        }
        i += 1;
    }

    (args, "")
}

fn looks_like_path_arg(expr: &str) -> bool {
    let trimmed = expr.trim_start();
    let bytes = trimmed.as_bytes();
    bytes.len() >= 3 && matches!(bytes[0], b'\'' | b'"' | b'`') && bytes[1] == b'/'
}

fn normalize_gui_api_expr(expr: &str) -> String {
    let bytes = expr.as_bytes();
    let mut normalized = String::new();
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' => i = append_quoted_literal(expr, i, &mut normalized),
            b'`' => i = append_template_literal(expr, i, &mut normalized),
            b'+' | b' ' | b'\n' | b'\r' | b'\t' => i += 1,
            _ => {
                normalized.push(':');
                i = skip_dynamic_operand(bytes, i);
            }
        }
    }

    if let Some(index) = normalized.find('?') {
        normalized.truncate(index);
    }
    normalized
}

fn append_quoted_literal(expr: &str, start: usize, normalized: &mut String) -> usize {
    let bytes = expr.as_bytes();
    let quote = bytes[start];
    let mut i = start + 1;

    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\\' {
            if let Some(next) = bytes.get(i + 1) {
                normalized.push(*next as char);
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if c == quote {
            return i + 1;
        }
        if c == b'$' && bytes.get(i + 1) == Some(&b'{') {
            normalized.push(':');
            i = skip_template_placeholder(bytes, i + 2);
            continue;
        }
        normalized.push(c as char);
        i += 1;
    }

    i
}

fn append_template_literal(expr: &str, start: usize, normalized: &mut String) -> usize {
    let bytes = expr.as_bytes();
    let mut i = start + 1;

    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if let Some(next) = bytes.get(i + 1) {
                    normalized.push(*next as char);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'`' => return i + 1,
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                normalized.push(':');
                i = skip_template_placeholder(bytes, i + 2);
            }
            c => {
                normalized.push(c as char);
                i += 1;
            }
        }
    }

    i
}

fn skip_dynamic_operand(bytes: &[u8], start: usize) -> usize {
    let mut depth = 0usize;
    let mut in_str: Option<u8> = None;
    let mut i = start;

    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                in_str = None;
            }
        } else {
            match c {
                b'\'' | b'"' | b'`' => in_str = Some(c),
                b'(' | b'{' | b'[' => depth += 1,
                b')' | b'}' | b']' => depth = depth.saturating_sub(1),
                b'+' if depth == 0 => return i,
                _ => {}
            }
        }
        i += 1;
    }

    i
}

fn skip_template_placeholder(bytes: &[u8], start: usize) -> usize {
    let mut depth = 1usize;
    let mut in_str: Option<u8> = None;
    let mut i = start;

    while i < bytes.len() && depth > 0 {
        let c = bytes[i];
        if let Some(q) = in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                in_str = None;
            }
        } else {
            match c {
                b'\'' | b'"' | b'`' => in_str = Some(c),
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => {}
            }
        }
        i += 1;
    }

    i
}

fn path_segments(path: &str) -> Vec<GuiPathSegment> {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            if segment == ":" || segment.starts_with(':') {
                GuiPathSegment::Dynamic
            } else {
                GuiPathSegment::Literal(segment.to_string())
            }
        })
        .collect()
}

fn matches_any_endpoint(method: &str, path: &str, endpoints: &HashSet<(String, &str)>) -> bool {
    let path_parts = path_segments(path);
    endpoints.iter().any(|(ep_method, ep_path)| {
        ep_method.as_str() == method && endpoint_path_matches(&path_parts, ep_path)
    })
}

fn matching_endpoint_methods(path: &str, endpoints: &HashSet<(String, &str)>) -> Vec<String> {
    let path_parts = path_segments(path);
    let mut methods: Vec<String> = endpoints
        .iter()
        .filter(|(_, ep_path)| endpoint_path_matches(&path_parts, ep_path))
        .map(|(method, _)| method.to_string())
        .collect();
    methods.sort();
    methods.dedup();
    methods
}

fn endpoint_path_matches(path_parts: &[GuiPathSegment], ep_path: &str) -> bool {
    let ep_parts = path_segments(ep_path);
    path_parts.len() == ep_parts.len()
        && path_parts
            .iter()
            .zip(ep_parts.iter())
            .all(|(path_part, ep_part)| match ep_part {
                GuiPathSegment::Dynamic => true,
                GuiPathSegment::Literal(ep_literal) => {
                    matches!(path_part, GuiPathSegment::Literal(path_literal) if path_literal == ep_literal)
                }
            })
}

fn is_reviewed_dynamic_method_call(path: &str) -> bool {
    REVIEWED_GUI_DYNAMIC_METHODS
        .iter()
        .any(|(reviewed_path, _reason)| *reviewed_path == path)
}

fn format_gui_api_error(call: &GuiApiCall, endpoints: &HashSet<(String, &str)>) -> String {
    let methods = matching_endpoint_methods(&call.normalized_path, endpoints);
    let api_args = format_gui_api_args(call);
    if methods.is_empty() {
        format!(
            "  {} {} (from api({api_args}); no matching path in ENDPOINTS)",
            format_gui_method(&call.method),
            call.normalized_path,
        )
    } else {
        format!(
            "  {} {} (from api({api_args}); registered methods: {})",
            format_gui_method(&call.method),
            call.normalized_path,
            methods.join(", ")
        )
    }
}

fn format_gui_method(method: &GuiApiMethod) -> &str {
    match method {
        GuiApiMethod::Static(method) => method,
        GuiApiMethod::Dynamic(_) => "<dynamic method>",
    }
}

fn format_gui_api_args(call: &GuiApiCall) -> String {
    match &call.method {
        GuiApiMethod::Static(method) if method == "GET" => call.path_expr.clone(),
        GuiApiMethod::Static(method) => format!("{}, {{method:'{}'}}", call.path_expr, method),
        GuiApiMethod::Dynamic(method) => format!("{}, {{method:{method}}}", call.path_expr),
    }
}

#[test]
fn gui_api_path_checker_rejects_unknown_static_path() {
    let endpoints: HashSet<(String, &str)> =
        [(String::from("GET"), "/health")].into_iter().collect();
    let unknown = unknown_gui_api_calls(
        r#"
        api('/health');
        api("/not-in-ENDPOINTS");
        "#,
        &endpoints,
    );

    assert_eq!(
        unknown,
        vec![String::from(
            r#"  GET /not-in-ENDPOINTS (from api("/not-in-ENDPOINTS"); no matching path in ENDPOINTS)"#
        )]
    );
}

#[test]
fn gui_api_path_checker_accepts_dynamic_endpoint_shapes() {
    let endpoints: HashSet<(String, &str)> = [(String::from("GET"), "/stores/:id/:key")]
        .into_iter()
        .collect();
    let unknown = unknown_gui_api_calls(
        "api('/stores/'+storeId+'/channels_index'); api(`/stores/${storeId}/${key}`);",
        &endpoints,
    );

    assert!(
        unknown.is_empty(),
        "dynamic GUI paths should match parameterized endpoints: {unknown:?}"
    );
}

#[test]
fn gui_api_path_checker_rejects_dynamic_suffixes() {
    let endpoints: HashSet<(String, &str)> =
        [(String::from("GET"), "/groups/:id")].into_iter().collect();
    let unknown = unknown_gui_api_calls("api('/groups/'+gid+'/bogus');", &endpoints);

    assert_eq!(
        unknown,
        vec![String::from(
            "  GET /groups/:/bogus (from api('/groups/'+gid+'/bogus'); no matching path in ENDPOINTS)"
        )]
    );
}

#[test]
fn gui_api_path_checker_rejects_method_mismatches() {
    let endpoints: HashSet<(String, &str)> =
        [(String::from("GET"), "/groups/:id")].into_iter().collect();
    let unknown = unknown_gui_api_calls("api('/groups/'+gid,{method:'POST'});", &endpoints);

    assert_eq!(
        unknown,
        vec![String::from(
            "  POST /groups/: (from api('/groups/'+gid, {method:'POST'}); registered methods: GET)"
        )]
    );
}

#[test]
fn gui_api_path_checker_allows_reviewed_dynamic_methods() {
    let endpoints: HashSet<(String, &str)> = [
        (
            String::from("DELETE"),
            "/contacts/:agent_id/machines/:machine_id/pin",
        ),
        (
            String::from("POST"),
            "/contacts/:agent_id/machines/:machine_id/pin",
        ),
    ]
    .into_iter()
    .collect();
    let unknown = unknown_gui_api_calls(
        "api('/contacts/'+agentId+'/machines/'+machineId+'/pin',{method});",
        &endpoints,
    );

    assert!(
        unknown.is_empty(),
        "reviewed dynamic method call should pass: {unknown:?}"
    );
}

fn extract_route_defs(source: &str) -> HashSet<(String, String)> {
    let flat = source.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut routes = HashSet::new();
    let marker = ".route(";
    let mut i = 0usize;

    while let Some(pos) = flat[i..].find(marker) {
        let start = i + pos + marker.len();
        let mut depth = 1usize;
        let mut j = start;
        let bytes = flat.as_bytes();
        while j < flat.len() && depth > 0 {
            match bytes[j] as char {
                '"' => {
                    j += 1;
                    while j < flat.len() {
                        match bytes[j] as char {
                            '\\' => j += 2,
                            '"' => {
                                j += 1;
                                break;
                            }
                            _ => j += 1,
                        }
                    }
                    continue;
                }
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            j += 1;
        }

        if j <= start {
            break;
        }

        let inner = flat[start..j - 1].trim();
        i = j;

        let Some(path_start) = inner.find('"') else {
            continue;
        };
        let rest = &inner[path_start + 1..];
        let Some(path_end) = rest.find('"') else {
            continue;
        };
        let path = &rest[..path_end];
        let methods_src = &rest[path_end + 1..];

        for (needle, method) in [
            ("get(", "GET"),
            ("post(", "POST"),
            ("put(", "PUT"),
            ("patch(", "PATCH"),
            ("delete(", "DELETE"),
        ] {
            if methods_src.contains(needle) {
                routes.insert((method.to_string(), path.to_string()));
            }
        }
    }

    routes
}
