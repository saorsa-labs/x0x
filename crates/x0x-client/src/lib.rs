#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]
#![allow(missing_docs)]

//! HTTP, SSE, and rider client library for the `x0xd` daemon.

pub mod daemon;
pub mod events;
pub mod redact;
pub mod rider;

pub use daemon::{
    build_http_client, direct_send_timeout_for, is_loopback_url, print_value, read_api_token_in,
    DaemonClient, DirectSendDeliveredEvent, DirectSendExpiredEvent, DmGrantGrantee, DmGrantOptions,
    GrantIssueResponse, NewerOperation, OutputFormat, OwnerHarnessView, ResolvedHarness,
    SkippedOwnAgent, StatusResponse, SystemNetworkResumeEvent, DIRECT_SEND_ACK_TIMEOUT_CLI_TIMEOUT,
    DIRECT_SEND_TIMEOUT, MAX_SHARE_GRANT_LIFETIME_SECS,
};
pub use events::{
    DaemonEvent, DirectMessageEvent, DirectSendCancelledEvent, DirectSendFailedEvent, EventStream,
    EventStreamOptions, ExecCompletedEvent, GossipMessageEvent, KvChangedEvent, OwnerSyncedEvent,
    Resync, StreamItem, TaskChangedEvent,
};
pub use x0x_api::harness::{RIDER_INBOX_DEFAULT_LIMIT, RIDER_INBOX_MAX_LIMIT};

pub use rider::{
    harness_dir, load_local_state, load_or_generate_keypair, load_rider_token,
    resolve_daemon_base_url, resolve_data_dir, save_local_state, save_rider_token, validate_label,
    write_secret_file, HarnessLocalState, RiderClient,
};
