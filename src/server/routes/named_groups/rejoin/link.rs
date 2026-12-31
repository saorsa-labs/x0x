#![cfg(test)]
//! Carries rejoin messages between daemon states in one process.
//!
//! Real transport needs a network. With peers registered here, each message
//! goes to the same handler that a verified direct message reaches.

use super::super::*;
use super::runtime::lock;
use crate::server::routes::public_group_bootstrap_outbox::{
    admit_public_group_bootstrap, decode_public_group_bootstrap, PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX,
};
use std::future::Future;
use std::sync::Mutex as StdMutex;
use std::sync::Weak;

type Filter = Arc<dyn Fn(&AgentId, &serde_json::Value) -> bool + Send + Sync>;

pub(in crate::server) struct TestLink {
    started: tokio::time::Instant,
    peers: StdMutex<HashMap<AgentId, Weak<AppState>>>,
    /// Messages for which this returns `false` are lost.
    filter: StdMutex<Option<Filter>>,
    sent: StdMutex<Vec<Sent>>,
    /// This node drops the optional rejoin fields, as v0.73.0 does.
    old: AtomicBool,
}

/// One message, lost or not, and when it was sent.
#[derive(Clone)]
pub(in crate::server) struct Sent {
    pub(in crate::server) at: tokio::time::Instant,
    pub(in crate::server) to: AgentId,
    pub(in crate::server) message: serde_json::Value,
}

impl TestLink {
    pub(in crate::server) fn new(started: tokio::time::Instant) -> Self {
        Self {
            started,
            peers: StdMutex::default(),
            filter: StdMutex::default(),
            sent: StdMutex::default(),
            old: AtomicBool::new(false),
        }
    }

    /// Tokio's clock, which the tests pause.
    pub(in crate::server) fn now(&self) -> tokio::time::Instant {
        self.started + self.started.elapsed()
    }

    pub(in crate::server) fn connect(&self, peer: &Arc<AppState>) {
        lock(&self.peers).insert(peer.agent.agent_id(), Arc::downgrade(peer));
    }

    pub(in crate::server) fn disconnect(&self, peer: &AgentId) {
        lock(&self.peers).insert(*peer, Weak::new());
    }

    pub(in crate::server) fn deliver_only(
        &self,
        filter: impl Fn(&AgentId, &serde_json::Value) -> bool + Send + Sync + 'static,
    ) {
        *lock(&self.filter) = Some(Arc::new(filter));
    }

    pub(in crate::server) fn deliver_all(&self) {
        *lock(&self.filter) = None;
    }

    pub(in crate::server) fn sent(&self) -> Vec<(AgentId, serde_json::Value)> {
        self.sent_log()
            .into_iter()
            .map(|sent| (sent.to, sent.message))
            .collect()
    }

    pub(in crate::server) fn sent_log(&self) -> Vec<Sent> {
        lock(&self.sent).clone()
    }

    pub(in crate::server) fn act_as_old_peer(&self) {
        self.old.store(true, Ordering::Relaxed);
    }

    pub(in crate::server) fn is_active(&self) -> bool {
        !lock(&self.peers).is_empty()
    }

    /// Take a message if any peer is registered. Returns `false` to leave it
    /// to the real transport.
    pub(in crate::server) fn carry(&self, from: &Agent, to: &AgentId, payload: &[u8]) -> bool {
        if !self.is_active() {
            return false;
        }
        let Ok(mut message) = serde_json::from_slice::<serde_json::Value>(payload) else {
            return true;
        };
        let Some(peer) = self.route(to, &mut message) else {
            return true;
        };
        let sender = from.agent_id();
        let machine = from.machine_id();
        let run: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> =
            Box::pin(async move { receive(&peer, sender, machine, message).await });
        tokio::spawn(run);
        true
    }

    /// Whether the peer installed the snapshot, or `None` to leave it to the
    /// real transport.
    pub(in crate::server) async fn carry_snapshot(
        &self,
        from: &Agent,
        to: &AgentId,
        payload: &[u8],
    ) -> Option<bool> {
        if !self.is_active() {
            return None;
        }
        let encoded = payload.strip_prefix(PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX)?;
        let mut message = serde_json::from_slice(encoded).ok()?;
        let Some(peer) = self.route(to, &mut message) else {
            return Some(false);
        };
        let sender = from.agent_id();
        let machine = from.machine_id();
        let run: std::pin::Pin<Box<dyn Future<Output = bool> + Send>> =
            Box::pin(async move { receive_snapshot(&peer, sender, machine, &message).await });
        Some(tokio::spawn(run).await.unwrap_or(false))
    }

    /// Record the message and find its receiver, unless it is lost.
    fn route(&self, to: &AgentId, message: &mut serde_json::Value) -> Option<Arc<AppState>> {
        if self.old.load(Ordering::Relaxed) {
            let new_message = ["rejoin_query", "rejoin_answer"]
                .iter()
                .any(|name| message.get(name).is_some());
            if new_message {
                return None;
            }
            if let Some(fields) = message.as_object_mut() {
                fields.remove("rejoin");
            }
        }
        lock(&self.sent).push(Sent {
            at: self.now(),
            to: *to,
            message: message.clone(),
        });
        let filter = lock(&self.filter).clone();
        if filter.is_some_and(|deliver| !deliver(to, message)) {
            return None;
        }
        lock(&self.peers).get(to).and_then(Weak::upgrade)
    }
}

/// Hand one snapshot to its handler. Returns whether it was installed.
pub(in crate::server) async fn receive_snapshot(
    state: &Arc<AppState>,
    sender: AgentId,
    machine: MachineId,
    message: &serde_json::Value,
) -> bool {
    let Ok(encoded) = serde_json::to_vec(message) else {
        return false;
    };
    let Ok(bootstrap) = decode_public_group_bootstrap(&encoded) else {
        return false;
    };
    admit_public_group_bootstrap(state, sender, Some(machine), bootstrap)
        .await
        .is_ok()
}

/// Hand one message to the handler that a verified direct message reaches.
pub(in crate::server) async fn receive(
    state: &Arc<AppState>,
    sender: AgentId,
    machine: MachineId,
    mut message: serde_json::Value,
) {
    if state.rejoin.link.old.load(Ordering::Relaxed) {
        if let Some(fields) = message.as_object_mut() {
            for name in ["rejoin", "rejoin_query", "rejoin_answer"] {
                fields.remove(name);
            }
        }
    }
    match message["message_type"].as_str() {
        Some("treekem_catchup_request") => {
            if let Ok(request) = serde_json::from_value(message) {
                handle_treekem_catchup_request(state, &sender, &machine, true, request).await;
            }
            return;
        }
        Some("treekem_catchup_response") => {
            if let Ok(response) = serde_json::from_value(message) {
                handle_treekem_catchup_response(state, &sender, &machine, true, response).await;
            }
            return;
        }
        _ => {}
    }
    if let Ok(join) = serde_json::from_value::<JoinResultMessage>(message.clone()) {
        dispatch_join_result_message(state, &sender, true, join).await;
    } else if let Ok(event) = serde_json::from_value::<NamedGroupMetadataEvent>(message) {
        apply_named_group_metadata_event(state, event, sender, true, None).await;
    }
}
