//! Optional, ephemeral typing indicators between two agents (#2879).
//!
//! A frame is [`crate::typing::TYPING_DM_PREFIX`] followed by exactly one state byte. It
//! travels only as a direct frame on a QUIC connection that is already open.
//! It is never published over gossip, relayed, queued, acknowledged or stored,
//! and a lost frame is never sent again. Receivers must therefore expire a
//! `true` state on their own.

use crate::identity::{AgentId, MachineId};

/// Prefix of a typing indicator frame.
pub const TYPING_DM_PREFIX: &[u8] = b"x0x-typing-v1\0";

/// Registry name of [`crate::dm::CapabilityRegistry::TYPING_INDICATORS_V1`].
pub const TYPING_CAPABILITY_NAME: &str = "typing_indicators_v1";

/// Why the generic direct-send surfaces refuse a [`crate::typing::TYPING_DM_PREFIX`] payload.
pub const GENERIC_SEND_REFUSAL: &str =
    "reserved typing indicator payloads are only sent by /direct/typing";

/// Bound on one send. Stream credit can stall behind peer backpressure, and a
/// late typing indicator is worthless.
pub(crate) const TYPING_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Buffered indicators per subscriber. A slow subscriber loses the oldest.
pub(crate) const TYPING_BROADCAST_CAPACITY: usize = 64;

const STATE_STOPPED: u8 = 0;
const STATE_ACTIVE: u8 = 1;

/// A typing indicator received from an admitted peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypingIndicator {
    /// The verified sending agent.
    pub sender: AgentId,
    /// The machine at the other end of the QUIC connection.
    pub machine_id: MachineId,
    /// `true` while the sender is typing, `false` when it stopped.
    pub active: bool,
    /// Local receive time in unix milliseconds.
    pub received_at_ms: u64,
}

/// Whether `payload` claims the typing indicator protocol.
#[must_use]
pub fn is_typing_payload(payload: &[u8]) -> bool {
    payload.starts_with(TYPING_DM_PREFIX)
}

/// Encode one typing indicator frame.
#[must_use]
pub fn encode_typing(active: bool) -> Vec<u8> {
    let mut frame = TYPING_DM_PREFIX.to_vec();
    frame.push(if active { STATE_ACTIVE } else { STATE_STOPPED });
    frame
}

/// Decode a typing indicator frame. `None` for any other bytes, including a
/// known prefix with an unknown state or trailing bytes.
#[must_use]
pub fn decode_typing(payload: &[u8]) -> Option<bool> {
    match payload.strip_prefix(TYPING_DM_PREFIX)? {
        [STATE_STOPPED] => Some(false),
        [STATE_ACTIVE] => Some(true),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typing_frame_bytes_are_pinned() {
        assert_eq!(encode_typing(true), b"x0x-typing-v1\0\x01");
        assert_eq!(encode_typing(false), b"x0x-typing-v1\0\x00");
        assert_eq!(decode_typing(&encode_typing(true)), Some(true));
        assert_eq!(decode_typing(&encode_typing(false)), Some(false));
    }

    #[test]
    fn malformed_typing_frames_do_not_decode() {
        for frame in [
            &b"x0x-typing-v1\0"[..],
            b"x0x-typing-v1\0\x02",
            b"x0x-typing-v1\0\x01\x00",
            b"x0x-typing-v2\0\x01",
            b"hello",
        ] {
            assert_eq!(decode_typing(frame), None, "{frame:?}");
        }
    }

    #[test]
    fn typing_frames_are_never_user_dms_or_history() {
        use crate::history::classify::{classify_dm_payload, DmPayloadClass};
        for frame in [
            encode_typing(true),
            encode_typing(false),
            b"x0x-typing-v1\0garbage".to_vec(),
        ] {
            assert_eq!(classify_dm_payload(&frame), DmPayloadClass::Ephemeral);
            assert!(!crate::direct::is_user_dm_payload(&frame));
        }
    }
}
