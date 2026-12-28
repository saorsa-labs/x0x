//! [`SignalingTransport`] over x0x direct messages (saorsa-webrtc V1.1).
//!
//! QUIC-native call setup needs three messages
//! (`CapabilityExchange → ConnectionConfirm → ConnectionReady`), each a
//! small serde enum. They ride the existing DM path — ML-KEM-768 sealed,
//! ML-DSA-65 signed, trust- and revocation-gated — prefixed with
//! [`VOICE_SIGNALING_DM_PREFIX`] so the ADR-0023 taxonomy classifies them
//! Ephemeral (signaling is control traffic, not conversation history).

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use saorsa_webrtc_core::signaling::{SignalingMessage, SignalingTransport};
use tokio::sync::{mpsc, Mutex};

use crate::error::VoiceError;
use crate::identity::AgentId;
use crate::Agent;

use super::VOICE_SIGNALING_DM_PREFIX;

/// Depth of the inbound signaling queue. Signaling is three messages per
/// call setup plus teardown; 256 absorbs any realistic burst, and overflow
/// drops (counted via `tracing::warn!`) rather than blocking the DM
/// subscriber fan-out.
const SIGNALING_QUEUE_DEPTH: usize = 256;

/// Voice peer identity: an [`AgentId`] with a **round-trippable** textual
/// form (full 64-char lowercase hex).
///
/// `AgentId`'s own `Display` is a truncated debug form; the
/// [`SignalingTransport`] contract wants `Display`/`FromStr` to round-trip,
/// so this newtype provides the parseable encoding without touching core
/// identity types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VoicePeerId(pub AgentId);

impl std::fmt::Display for VoicePeerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.0 .0))
    }
}

impl FromStr for VoicePeerId {
    type Err = VoiceError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(s).map_err(|e| VoiceError::InvalidPeerId(e.to_string()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| VoiceError::InvalidPeerId(format!("expected 32 bytes, got {s:?}")))?;
        Ok(Self(AgentId(arr)))
    }
}

/// [`SignalingTransport`] implementation over x0x DMs.
///
/// A background task drains the agent's direct-message subscription,
/// filters for the voice prefix, and feeds parsed messages into a bounded
/// queue that [`SignalingTransport::receive_message`] drains. Non-voice
/// DMs are ignored (other subscribers receive their own clones — the DM
/// fan-out is per-subscriber).
///
/// The DM layer delivers unverified and untrusted messages with flags
/// rather than dropping them, so each frame must clear the inbound call
/// gate (verified sender, revocation, expiry, trust or a `Call` grant,
/// connect ACL) before it is queued. Refused frames are counted in
/// [`Self::unauthorized_frames_dropped`].
pub struct X0xSignaling {
    agent: Arc<Agent>,
    inbound: Mutex<mpsc::Receiver<(VoicePeerId, SignalingMessage)>>,
    reader: tokio::task::JoinHandle<()>,
    unauthorized_dropped: Arc<AtomicU64>,
}

impl X0xSignaling {
    /// Attach a signaling transport to a running agent.
    #[must_use]
    pub fn new(agent: Arc<Agent>) -> Self {
        let (tx, rx) = mpsc::channel(SIGNALING_QUEUE_DEPTH);
        let mut direct = agent.subscribe_direct();
        let unauthorized_dropped = Arc::new(AtomicU64::new(0));
        let gate_agent = Arc::clone(&agent);
        let dropped = Arc::clone(&unauthorized_dropped);
        let reader = tokio::spawn(async move {
            while let Some(msg) = direct.recv().await {
                let Some(body) = msg.payload.strip_prefix(VOICE_SIGNALING_DM_PREFIX) else {
                    continue;
                };
                // x0x transport-extension frames (`"type": "x0x_*"`, e.g.
                // the ADR-0042 datagram-capability advert) ride the same
                // prefix but are consumed by `X0xLinkTransport`'s own
                // subscriber — skip them silently here instead of logging
                // a decode warning per frame.
                if is_x0x_extension_frame(body) {
                    continue;
                }
                if let Err(refusal) = gate_agent
                    .call_gate_inbound(&msg.sender, &msg.machine_id, msg.verified)
                    .await
                {
                    dropped.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(
                        target: "voice",
                        sender = %hex::encode(msg.sender.as_bytes()),
                        reason = ?refusal,
                        "voice signaling frame refused at gate; dropped"
                    );
                    continue;
                }
                match serde_json::from_slice::<SignalingMessage>(body) {
                    Ok(parsed) => {
                        if tx.try_send((VoicePeerId(msg.sender), parsed)).is_err() {
                            tracing::warn!(
                                target: "voice",
                                "signaling queue full or closed; dropping inbound frame"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            target: "voice",
                            error = %e,
                            "undecodable voice signaling frame dropped"
                        );
                    }
                }
            }
        });
        Self {
            agent,
            inbound: Mutex::new(rx),
            reader,
            unauthorized_dropped,
        }
    }

    /// Signaling frames dropped because the sender did not clear the
    /// inbound call gate (observability).
    #[must_use]
    pub fn unauthorized_frames_dropped(&self) -> u64 {
        self.unauthorized_dropped.load(Ordering::Relaxed)
    }

    /// The local agent identity in voice-peer form.
    #[must_use]
    pub fn local_peer_id(&self) -> VoicePeerId {
        VoicePeerId(self.agent.agent_id())
    }
}

impl Drop for X0xSignaling {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

#[async_trait]
impl SignalingTransport for X0xSignaling {
    type PeerId = VoicePeerId;
    type Error = VoiceError;

    async fn send_message(
        &self,
        peer: &Self::PeerId,
        message: SignalingMessage,
    ) -> Result<(), Self::Error> {
        let body = serde_json::to_vec(&message)?;
        let mut payload = Vec::with_capacity(VOICE_SIGNALING_DM_PREFIX.len() + body.len());
        payload.extend_from_slice(VOICE_SIGNALING_DM_PREFIX);
        payload.extend_from_slice(&body);
        self.agent
            .send_direct(&peer.0, payload)
            .await
            .map_err(|e| VoiceError::SignalingSend(e.to_string()))?;
        Ok(())
    }

    async fn receive_message(&self) -> Result<(Self::PeerId, SignalingMessage), Self::Error> {
        self.inbound
            .lock()
            .await
            .recv()
            .await
            .ok_or(VoiceError::ChannelClosed)
    }

    async fn discover_peer_endpoint(
        &self,
        _peer: &Self::PeerId,
    ) -> Result<Option<std::net::SocketAddr>, Self::Error> {
        // QUIC-native flow: ant-quic owns NAT traversal and addressing; no
        // endpoint discovery is required at the signaling layer.
        Ok(None)
    }
}

/// Whether a voice-signaling DM body is an x0x transport-extension frame
/// (`"type"` starting with `x0x_`) rather than an upstream
/// [`SignalingMessage`].
///
/// The `x0x_` namespace is disjoint from upstream's snake_case tags, so
/// this never swallows a real signaling message. Extension frames have
/// their own consumers (e.g. the ADR-0042 datagram-capability advert is
/// consumed by `X0xLinkTransport`'s DM subscriber); this predicate lets
/// the signaling reader skip them silently instead of logging a decode
/// warning per frame. Undecodable bodies are NOT extensions (only a
/// decodable JSON object with a matching tag is).
fn is_x0x_extension_frame(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|value| {
        value
            .get("type")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|tag| tag.starts_with("x0x_"))
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::MachineId;
    use crate::revocation::{RevocationRecord, RevokedSubject};
    use crate::trust::TrustDecision;

    #[test]
    fn voice_peer_id_round_trips() {
        let id = VoicePeerId(AgentId([0xAB; 32]));
        let text = id.to_string();
        assert_eq!(text.len(), 64);
        let parsed: VoicePeerId = text.parse().expect("round trip");
        assert_eq!(parsed, id);
    }

    #[test]
    fn voice_peer_id_rejects_bad_input() {
        assert!(VoicePeerId::from_str("zz").is_err());
        assert!(VoicePeerId::from_str(&"ab".repeat(31)).is_err());
    }

    #[test]
    fn x0x_extension_frames_are_recognized_and_upstream_tags_are_not() {
        // The ADR-0042 datagram advert is an extension frame.
        assert!(is_x0x_extension_frame(
            br#"{"type":"x0x_datagram_cap","datagram":true}"#
        ));
        // Future x0x_ extensions too.
        assert!(is_x0x_extension_frame(br#"{"type":"x0x_anything"}"#));
        // Upstream SignalingMessage tags never match the namespace…
        assert!(!is_x0x_extension_frame(
            br#"{"type":"capability_exchange","session_id":"s"}"#
        ));
        // …and neither do undecodable bodies (they keep the decode-warn
        // path — an extension frame must be valid JSON by definition).
        assert!(!is_x0x_extension_frame(b"not json"));
    }

    /// ADR-0073 frame-compatibility test: interleaving `x0x_call_*`
    /// lifecycle frames with the upstream capability handshake must leave
    /// the handshake intact on BOTH an old and a current peer.
    ///
    /// * Old peer (pre-extension reader): tries `SignalingMessage` on every
    ///   prefixed body; a decode `Err` is logged and skipped (`continue`),
    ///   never fatal. So every call frame must FAIL that decode — if one
    ///   decoded, an old peer would feed a bogus message into its call
    ///   state — and every handshake frame must still decode.
    /// * Current peer: `is_x0x_extension_frame` skips call frames silently
    ///   before the decode, and never skips a handshake frame.
    #[test]
    fn call_frames_do_not_disturb_the_voice_handshake_on_old_or_new_peers() {
        use crate::calls::{CallFrame, MediaKinds};

        let media = MediaKinds {
            audio: true,
            video: true,
        };
        let call_id = "ab".repeat(16);
        let handshake = [
            SignalingMessage::CapabilityExchange {
                session_id: "s1".to_owned(),
                audio: true,
                video: true,
                data_channel: false,
                max_bandwidth_kbps: 2_000,
                quic_endpoint: None,
            },
            SignalingMessage::ConnectionConfirm {
                session_id: "s1".to_owned(),
                audio: true,
                video: true,
                data_channel: false,
                max_bandwidth_kbps: 2_000,
                quic_endpoint: None,
            },
            SignalingMessage::ConnectionReady {
                session_id: "s1".to_owned(),
            },
        ];
        let calls = [
            CallFrame::Invite {
                call_id: call_id.clone(),
                media,
                video_codecs: vec!["vp8".to_owned()],
            },
            CallFrame::Accept {
                call_id: call_id.clone(),
                media,
                video_codecs: vec!["vp8".to_owned()],
            },
            CallFrame::Reject {
                call_id: call_id.clone(),
                media,
            },
            CallFrame::Hangup {
                call_id,
                media,
                reason: Some("missed".to_owned()),
            },
        ];

        // Interleave: call frame, handshake frame, call frame, … — the
        // order a live channel could carry them in.
        let mut wire: Vec<Vec<u8>> = Vec::new();
        for (i, call) in calls.iter().enumerate() {
            wire.push(call.encode().expect("call frame encodes"));
            if let Some(msg) = handshake.get(i) {
                let mut payload = VOICE_SIGNALING_DM_PREFIX.to_vec();
                payload.extend_from_slice(&serde_json::to_vec(msg).expect("handshake encodes"));
                wire.push(payload);
            }
        }

        let mut old_peer_delivered = Vec::new();
        let mut new_peer_delivered = Vec::new();
        for payload in &wire {
            let body = payload
                .strip_prefix(VOICE_SIGNALING_DM_PREFIX)
                .expect("every frame carries the voice prefix");
            // Old peer: decode or skip.
            if let Ok(msg) = serde_json::from_slice::<SignalingMessage>(body) {
                old_peer_delivered.push(msg);
            }
            // Current peer: extension frames skipped before decoding.
            if !is_x0x_extension_frame(body) {
                if let Ok(msg) = serde_json::from_slice::<SignalingMessage>(body) {
                    new_peer_delivered.push(msg);
                }
            }
        }
        assert_eq!(old_peer_delivered, handshake.to_vec());
        assert_eq!(new_peer_delivered, handshake.to_vec());
    }

    #[test]
    fn prefix_literal_is_pinned() {
        // The wire prefix is protocol surface — changing it breaks live
        // calls between versions. Bump deliberately, never accidentally.
        assert_eq!(VOICE_SIGNALING_DM_PREFIX, b"x0x-voice-sig-v1\n");
    }

    async fn offline_agent(dir: &tempfile::TempDir) -> Arc<Agent> {
        Arc::new(
            Agent::builder()
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key_path(dir.path().join("agent.key"))
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .build()
                .await
                .expect("agent without a network"),
        )
    }

    async fn bind_agent(agent: &Agent, peer: AgentId, machine: MachineId) {
        agent
            .insert_discovered_agent_for_testing(crate::DiscoveredAgent {
                self_name: None,
                cert_digest: None,
                agent_id: peer,
                machine_id: machine,
                user_id: None,
                addresses: Vec::new(),
                announced_at: 1,
                last_seen: 1,
                machine_public_key: Vec::new(),
                nat_type: None,
                can_receive_direct: None,
                is_relay: None,
                is_coordinator: None,
                reachable_via: Vec::new(),
                relay_candidates: Vec::new(),
                cert_not_after: None,
                agent_certificate: None,
                agent_public_key: Vec::new(),
            })
            .await;
    }

    async fn deliver(
        agent: &Agent,
        sender: AgentId,
        machine: MachineId,
        verified: bool,
        session_id: &str,
    ) {
        let mut payload = VOICE_SIGNALING_DM_PREFIX.to_vec();
        payload.extend_from_slice(
            &serde_json::to_vec(&SignalingMessage::ConnectionReady {
                session_id: session_id.to_owned(),
            })
            .expect("handshake encodes"),
        );
        agent
            .direct_messaging()
            .handle_incoming(
                machine,
                sender,
                payload,
                verified,
                Some(TrustDecision::Accept),
                None,
            )
            .await;
    }

    /// The reader is sequential, so an admitted frame arriving next proves
    /// that everything delivered before it was dropped.
    async fn assert_next_is(signaling: &X0xSignaling, peer: AgentId, session: &str, dropped: u64) {
        let (from, message) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            signaling.receive_message(),
        )
        .await
        .expect("a trusted frame is delivered")
        .expect("reader is alive");
        assert_eq!(from, VoicePeerId(peer));
        assert_eq!(
            message,
            SignalingMessage::ConnectionReady {
                session_id: session.to_owned()
            }
        );
        assert_eq!(signaling.unauthorized_frames_dropped(), dropped);
    }

    // WHY: saorsa-webrtc trusts the PeerId this transport yields, and
    // `DirectMessage.sender` is self-asserted. A frame from an unverified,
    // unknown, untrusted or wrong-machine sender must never surface.
    #[tokio::test]
    async fn only_verified_trusted_senders_reach_receive_message() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let (trusted, trusted_machine) = (AgentId([1; 32]), MachineId([11; 32]));
        let (stranger, stranger_machine) = (AgentId([2; 32]), MachineId([12; 32]));
        bind_agent(&agent, trusted, trusted_machine).await;
        bind_agent(&agent, stranger, stranger_machine).await;
        agent.set_contact_trusted_for_testing(trusted).await;
        let signaling = X0xSignaling::new(Arc::clone(&agent));

        deliver(&agent, trusted, trusted_machine, false, "unverified").await;
        deliver(&agent, stranger, stranger_machine, true, "untrusted").await;
        deliver(&agent, trusted, stranger_machine, true, "wrong-machine").await;
        deliver(&agent, trusted, MachineId([99; 32]), true, "no-binding").await;
        deliver(&agent, trusted, trusted_machine, true, "good").await;

        assert_next_is(&signaling, trusted, "good", 4).await;
    }

    // WHY: the gate reads live state, so a peer revoked after the transport
    // attached is refused even though its DM still says verified + Accept.
    #[tokio::test]
    async fn revoked_sender_is_dropped_mid_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let alice_keys = crate::identity::AgentKeypair::generate().expect("alice keys");
        let (alice, alice_machine) = (alice_keys.agent_id(), MachineId([11; 32]));
        let (bob, bob_machine) = (AgentId([2; 32]), MachineId([12; 32]));
        for (peer, machine) in [(alice, alice_machine), (bob, bob_machine)] {
            bind_agent(&agent, peer, machine).await;
            agent.set_contact_trusted_for_testing(peer).await;
        }
        let signaling = X0xSignaling::new(Arc::clone(&agent));
        deliver(&agent, alice, alice_machine, true, "before").await;
        assert_next_is(&signaling, alice, "before", 0).await;

        let record = RevocationRecord::sign(
            RevokedSubject::Agent(alice),
            alice_keys.public_key(),
            alice_keys.secret_key(),
            2,
            None,
        )
        .expect("self-revocation signs");
        agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(record, None)
            .expect("self-revocation is valid");
        deliver(&agent, alice, alice_machine, true, "after").await;
        deliver(&agent, bob, bob_machine, true, "bob").await;
        assert_next_is(&signaling, bob, "bob", 1).await;
    }
}
