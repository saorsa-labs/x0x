//! `x0xd` never reads the direct-message pull queue, so it must hold nothing.

#![cfg(test)]

use super::issue1102::{daemon_config, serve_options};
use super::serve_with_options;
use crate::identity::{AgentId, MachineId};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_retains_no_direct_messages_in_the_pull_queue() {
    let root = tempfile::tempdir().expect("tempdir");
    let plane = format!("x0x.test.pull-queue.{:032x}", rand::random::<u128>());
    let daemon = serve_with_options(
        daemon_config(root.path(), "daemon", &plane),
        serve_options(),
    )
    .await
    .expect("serve");
    let state = daemon.test_state.upgrade().expect("daemon state");
    let dm = state.agent.direct_messaging_for_test();
    let mut rx = state.agent.subscribe_direct();

    for idx in 0_u32..10_000 {
        let mut payload = vec![b'a'; 40 * 1024];
        payload[..4].copy_from_slice(&idx.to_be_bytes());
        dm.handle_incoming(
            MachineId([6; 32]),
            AgentId([5; 32]),
            payload,
            true,
            None,
            None,
        )
        .await;
        let got = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("subscriber receives every DM")
            .expect("subscription stays open");
        assert_eq!(got.payload[..4], idx.to_be_bytes());
        assert_eq!(dm.pull_queue_usage_for_test(), (0, 0));
    }

    drop(rx);
    drop(state);
    tokio::time::timeout(Duration::from_secs(60), daemon.shutdown_and_wait())
        .await
        .expect("daemon stops")
        .expect("clean stop");
}
