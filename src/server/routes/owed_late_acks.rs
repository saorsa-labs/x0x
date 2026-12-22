//! Late `Accepted` ACKs owed to the senders of approved DM requests.
//!
//! An approval often comes while the sender is offline, and the wire has no
//! receipt for an ACK. The owed ACK is stored in `dm_requests.db` before the
//! first publication, and the direct-send worker publishes it again when the
//! sender comes back (`PeerConnected`, `AgentOnline` or a capability advert).
//! The sender settles a repeat as a no-op.

use std::collections::HashSet;
use std::sync::Arc;

use crate::dm::DM_PROTOCOL_DURABLE_ACK;
use crate::dm_requests::{DeferredOwedAck, OwedAckPeer, OwedLateAck};
use crate::identity::{AgentId, MachineId};
use crate::server::state::AppState;
use crate::LateAckPublish;

use super::direct_outbox::DIRECT_SEND_RETRY_SECS;

/// Publications over a live connection after which the ACK is not repeated.
const CONNECTED_PUBLISHES_TO_RETIRE: u32 = 8;

/// Attempts after which the ACK is not repeated, connected or not. This
/// bounds the work for a sender that is only ever reached through gossip, and
/// for an ACK that a signing or pairing gate keeps refusing.
const ATTEMPTS_TO_RETIRE: u32 = 64;

/// The longest a reconnect waits after the previous publication. Without
/// this, a sender back after days could wait out the full 30-minute delay.
const RECONNECT_DELAY_CAP_MS: u64 = 15_000;

fn next_publish_ms(ack: &OwedLateAck, reconnected: bool, now_ms: u64) -> u64 {
    if ack.attempts == 0 || ack.last_attempt_ms > now_ms {
        return now_ms;
    }
    let delay_ms = crate::storage::outbox::retry_delay_secs(DIRECT_SEND_RETRY_SECS, ack.attempts)
        .saturating_mul(1000);
    let delay_ms = if reconnected {
        delay_ms.min(RECONNECT_DELAY_CAP_MS)
    } else {
        delay_ms
    };
    ack.last_attempt_ms.saturating_add(delay_ms)
}

async fn with_store<T: Send + 'static>(
    state: &AppState,
    op: &'static str,
    run: impl FnOnce(&crate::dm_requests::DmRequestsStore) -> Result<T, String> + Send + 'static,
) -> Option<T> {
    let store = Arc::clone(&state.dm_requests);
    let error = match crate::history::run_blocking(move || run(&store)).await {
        Ok(Ok(value)) => return Some(value),
        Ok(Err(error)) => error,
        Err(error) => error.to_string(),
    };
    tracing::warn!(op, %error, "owed late ACK store operation failed");
    None
}

/// Persist `ack`, then publish it. A failed write still publishes once.
pub(super) async fn record_and_publish(state: &AppState, ack: OwedLateAck) {
    let row = ack.clone();
    with_store(state, "record", move |store| {
        store.record_owed_late_ack(&row, crate::dm::now_unix_ms())
    })
    .await;
    publish(state, ack, false, &mut HashSet::new()).await;
}

/// The sender side came back: publish what is owed to `peer`. A row inside
/// its retry delay is deferred to a later [`flush_deferred`].
pub(super) async fn wake(state: &AppState, peer: OwedAckPeer, reconnected: bool) {
    if !state.dm_requests.has_owed_late_acks() {
        return;
    }
    let now_ms = crate::dm::now_unix_ms();
    let owed = with_store(state, "read", move |store| {
        store.owed_late_acks_for(peer, now_ms)
    })
    .await
    .unwrap_or_default();
    let mut warmed = HashSet::new();
    for ack in owed {
        let due_ms = next_publish_ms(&ack, reconnected, now_ms);
        if due_ms > now_ms {
            state.dm_requests.defer_owed_late_acks(
                ack.sender_agent_id,
                DeferredOwedAck {
                    due_ms,
                    reconnected,
                },
            );
        } else {
            publish(state, ack, reconnected, &mut warmed).await;
        }
    }
}

pub(super) async fn flush_deferred(state: &AppState) {
    for (sender, reconnected) in state
        .dm_requests
        .take_due_owed_wakes(crate::dm::now_unix_ms())
    {
        wake(state, OwedAckPeer::Agent(sender), reconnected).await;
    }
}

async fn sender_is_revoked_or_blocked(state: &AppState, ack: &OwedLateAck) -> bool {
    let revoked = {
        let revocations = state.agent.revocation_set();
        let set = revocations.read().await;
        set.is_agent_revoked(&ack.sender_agent_id)
            || set.is_machine_revoked(&ack.sender_machine_id)
            || set.is_binding_revoked(&ack.sender_agent_id, &ack.sender_machine_id)
    };
    revoked
        || state
            .contacts
            .read()
            .await
            .trust_level(&ack.sender_agent_id)
            == crate::contacts::TrustLevel::Blocked
}

fn is_retired(ack: &OwedLateAck) -> bool {
    ack.connected_publishes >= CONNECTED_PUBLISHES_TO_RETIRE || ack.attempts >= ATTEMPTS_TO_RETIRE
}

fn can_never_publish(state: &AppState, ack: &OwedLateAck) -> bool {
    ack.protocol_version < DM_PROTOCOL_DURABLE_ACK || ack.sender_agent_id == state.agent.agent_id()
}

async fn publish(
    state: &AppState,
    mut ack: OwedLateAck,
    reconnected: bool,
    warmed: &mut HashSet<(AgentId, Option<MachineId>)>,
) {
    if can_never_publish(state, &ack) || sender_is_revoked_or_blocked(state, &ack).await {
        with_store(state, "forget", move |store| {
            store.forget_owed_late_ack(&ack)
        })
        .await;
        return;
    }
    let connected = match state.agent.network() {
        Some(network) => {
            network
                .is_connected(&ant_quic::PeerId(ack.sender_machine_id.0))
                .await
        }
        None => false,
    };
    let outcome = state
        .agent
        .publish_accepted_request_durable_ack(
            ack.sender_agent_id,
            ack.sender_machine_id,
            ack.request_id,
            ack.protocol_version,
            ack.binding,
            warmed,
        )
        .await;
    let unavailable = outcome == LateAckPublish::Unavailable;
    let now_ms = crate::dm::now_unix_ms();
    ack.attempts = ack.attempts.saturating_add(1);
    ack.last_attempt_ms = now_ms;
    if unavailable {
        state.dm_requests.defer_owed_late_acks(
            ack.sender_agent_id,
            DeferredOwedAck {
                due_ms: next_publish_ms(&ack, reconnected, now_ms),
                reconnected,
            },
        );
    } else if connected && outcome == LateAckPublish::Scheduled {
        ack.connected_publishes = ack.connected_publishes.saturating_add(1);
    }
    with_store(state, "update", move |store| {
        if !unavailable && is_retired(&ack) {
            store.forget_owed_late_ack(&ack)
        } else {
            store.update_owed_late_ack(&ack)
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reconnect_shortens_the_retry_delay_but_keeps_a_floor() {
        let mut ack = OwedLateAck {
            sender_agent_id: AgentId([1; 32]),
            sender_machine_id: MachineId([2; 32]),
            request_id: [3; 16],
            protocol_version: 2,
            binding: crate::dm::DmDurableBindingDigest::accepted(2, b"x"),
            expires_at_ms: u64::MAX,
            attempts: 0,
            connected_publishes: 0,
            last_attempt_ms: 0,
        };
        assert_eq!(next_publish_ms(&ack, false, 10_000), 10_000);
        ack.attempts = 1;
        ack.last_attempt_ms = 10_000;
        assert_eq!(next_publish_ms(&ack, true, 10_500), 12_000);
        ack.attempts = 20;
        assert_eq!(next_publish_ms(&ack, false, 10_500), 1_810_000);
        assert_eq!(next_publish_ms(&ack, true, 10_500), 25_000);
        assert_eq!(
            next_publish_ms(&ack, false, 9_000),
            9_000,
            "a clock that went back must not strand the ACK"
        );
    }
}
