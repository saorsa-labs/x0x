#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]
#![allow(missing_docs)]

//! HTTP, SSE, and rider client library for the `x0xd` daemon.

pub mod daemon;
pub mod rider;

pub use daemon::{
    build_http_client, direct_send_timeout_for, is_loopback_url, print_value, read_api_token_in,
    DaemonClient, NewerOperation, OutputFormat, DIRECT_SEND_ACK_TIMEOUT_CLI_TIMEOUT,
    DIRECT_SEND_TIMEOUT,
};
pub use rider::{
    harness_dir, load_local_state, load_or_generate_keypair, load_rider_token,
    resolve_daemon_base_url, resolve_data_dir, save_local_state, save_rider_token, validate_label,
    write_secret_file, AuthRecoveryAction, EventStreamError, HarnessLocalState, RiderAuthSnapshot,
    RiderClient, RiderHttpStatusError, RiderStreamConnector, STREAM_CONNECT_TIMEOUT,
    STREAM_READ_TIMEOUT,
};
