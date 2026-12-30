//! File transfer protocol for agent-to-agent file sharing.
//!
//! Transfers use direct messaging (QUIC streams) with chunked transfer
//! and SHA-256 integrity verification. Incoming offers pass the same
//! inbound DM gate as other user-facing DMs: offers from a `Blocked`
//! contact (or failing pin/revocation) are dropped, and offers from
//! senders not admitted as `Trusted`, same-owner, or `Dm` grant holders
//! follow the DM rule (#2476): senders with a verified owner certificate are
//! queued in `/direct/requests` for local approval, and senders without one
//! are refused, even when the agent identity itself is verified. Any admitted
//! offer waits as pending, and no bytes move until the receiver accepts it.

use serde::{Deserialize, Serialize};
use std::path::Path;

/// Default chunk size: 32 KiB raw.
///
/// Sized to fit every chunk inside a single DM envelope. Each chunk's
/// wire form is base64(payload) + JSON wrapper (`transfer_id` +
/// `chunk_index` + `sha256` + a few fields) — 32768 bytes base64-encodes
/// to ~43 691 bytes which, with the JSON wrapper and DM overhead, still
/// fits under `crate::dm::BASELINE_MAX_PAYLOAD_BYTES` (49 152). Using 64 KiB
/// previously caused `envelope construction failed: payload exceeds
/// MAX_PAYLOAD_BYTES (87481 > 49152)` and aborted every file transfer
/// on chunk 0 (regression evidence in git history under proofs/full-20260421-193705/).
pub const DEFAULT_CHUNK_SIZE: usize = 32768;

/// Maximum file transfer size: 1 GB.
pub const MAX_TRANSFER_SIZE: u64 = 1_073_741_824;

/// Maximum serialized byte length accepted for an inbound [`FileMessage`] frame (64 KiB).
///
/// A full [`DEFAULT_CHUNK_SIZE`] (32 KiB) chunk base64-encodes to 43,692 bytes
/// (~43.8 KiB with JSON framing, under `crate::dm::BASELINE_MAX_PAYLOAD_BYTES` = 49,152),
/// and control frames are under 1 KiB. Capping at 64 KiB matches
/// `dm_requests::MAX_REQUEST_PAYLOAD_BYTES` and stops oversized raw-QUIC frames
/// from entering JSON deserialization or file-continuation correlation.
pub const MAX_FILE_MESSAGE_PAYLOAD_BYTES: usize = 64 * 1024;

/// Compute the number of chunks needed for a transfer.
pub fn total_chunks_for_size(size: u64, chunk_size: usize) -> u64 {
    if size == 0 || chunk_size == 0 {
        0
    } else {
        size.div_ceil(chunk_size as u64)
    }
}

/// A file transfer offer sent to initiate transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileOffer {
    /// Unique transfer ID.
    pub transfer_id: String,
    /// Original filename.
    pub filename: String,
    /// File size in bytes.
    pub size: u64,
    /// SHA-256 hash of the complete file.
    pub sha256: String,
    /// Chunk size in bytes.
    pub chunk_size: usize,
    /// Total number of chunks.
    pub total_chunks: u64,
}

/// A single file chunk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChunk {
    /// Transfer ID this chunk belongs to.
    pub transfer_id: String,
    /// Chunk sequence number (0-indexed).
    pub sequence: u64,
    /// Base64-encoded chunk data.
    pub data: String,
}

/// Completion message sent after all chunks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileComplete {
    /// Transfer ID.
    pub transfer_id: String,
    /// SHA-256 hash (for verification).
    pub sha256: String,
}

/// Transfer direction.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum TransferDirection {
    /// Sending a file.
    Sending,
    /// Receiving a file.
    Receiving,
}

/// Transfer status.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum TransferStatus {
    /// Offer sent/received, waiting for acceptance.
    Pending,
    /// Transfer in progress.
    InProgress,
    /// Transfer complete and verified.
    Complete,
    /// Transfer failed.
    Failed,
    /// Transfer rejected by receiver.
    Rejected,
}

impl TransferStatus {
    /// Returns true once a transfer has reached a terminal state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Complete | Self::Failed | Self::Rejected)
    }
}

/// Tracks state of a file transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferState {
    /// Unique transfer ID.
    pub transfer_id: String,
    /// Direction (sending or receiving).
    pub direction: TransferDirection,
    /// Remote agent ID.
    pub remote_agent_id: String,
    /// Filename.
    pub filename: String,
    /// Total size in bytes.
    pub total_size: u64,
    /// Bytes transferred so far.
    pub bytes_transferred: u64,
    /// Current status.
    pub status: TransferStatus,
    /// SHA-256 hash of the file.
    pub sha256: String,
    /// Error message if failed.
    pub error: Option<String>,
    /// Timestamp when transfer started (unix seconds).
    pub started_at: u64,
    /// Timestamp when transfer started (unix milliseconds).
    #[serde(default)]
    pub started_at_unix_ms: u64,
    /// Timestamp when transfer reached a terminal state (unix milliseconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_unix_ms: Option<u64>,
    /// Local file path (sender side only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    /// Output path for received file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    /// Whether the received file still exists as a regular file on disk.
    /// Populated on read for completed receiving transfers with an `output_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_exists: Option<bool>,
    /// Chunk size used for this transfer.
    #[serde(default = "default_chunk_size")]
    pub chunk_size: usize,
    /// Total number of chunks.
    #[serde(default)]
    pub total_chunks: u64,
    /// The receiver has already sent Accept for this transfer.
    ///
    /// A missing control ack does not prove the sender ignored that accept.
    /// The flag stays set when the receive returns to pending, so a later
    /// chunk from the offering agent is still stored. It is process-local
    /// and is not part of the HTTP transfer object.
    #[serde(default, skip)]
    pub accept_dispatched: bool,
    /// A chunk has passed admission and has not yet updated
    /// `bytes_transferred`. Timeout recovery must not return this receive
    /// to pending while the flag is set. Process-local. Not part of the
    /// HTTP transfer object.
    #[serde(default, skip)]
    pub chunk_admit_held: bool,
}

/// Reason a received file chunk cannot be accepted for a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileChunkValidationError {
    /// Chunks can only be applied to receiving transfers.
    WrongDirection,
    /// Chunks can only be applied while the transfer is in progress.
    WrongStatus,
    /// Chunks must come from the agent that sent the original offer.
    WrongSender,
}

/// Return the next accepted chunk sequence for a receiving transfer.
pub fn receive_chunk_expected_sequence(
    transfer: &TransferState,
    sender_agent_id: &str,
) -> Result<u64, FileChunkValidationError> {
    if transfer.direction != TransferDirection::Receiving {
        return Err(FileChunkValidationError::WrongDirection);
    }
    if transfer.status != TransferStatus::InProgress {
        return Err(FileChunkValidationError::WrongStatus);
    }
    if transfer.remote_agent_id != sender_agent_id {
        return Err(FileChunkValidationError::WrongSender);
    }
    Ok(if transfer.chunk_size > 0 {
        transfer.bytes_transferred / transfer.chunk_size as u64
    } else {
        0
    })
}

/// Sanitize a received filename down to a single path component.
pub fn received_file_base_name(raw_filename: &str, fallback: &str) -> String {
    Path::new(raw_filename)
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

/// Build the final received filename used by the daemon.
///
/// A `transfer_id` that is empty or has characters other than ASCII letters,
/// digits, `-` and `_` is replaced by `transfer`, so the result is always a
/// single path component.
pub fn received_file_output_name(transfer_id: &str, raw_filename: &str) -> String {
    let id_is_safe = !transfer_id.is_empty()
        && transfer_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    let transfer_id = if id_is_safe { transfer_id } else { "transfer" };
    let base_name = received_file_base_name(raw_filename, transfer_id);
    let id_prefix = transfer_id.get(..8).unwrap_or(transfer_id);
    format!("{id_prefix}_{base_name}")
}

/// Default chunk size for serde deserialization.
fn default_chunk_size() -> usize {
    DEFAULT_CHUNK_SIZE
}

/// Which local side of a transfer receives a continuation frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileContinuationSide {
    /// Accept, reject and chunk ack are received by the node that sent the offer.
    Sender,
    /// Chunk and complete are received by the node that received the offer.
    Receiver,
    /// A control ack can be received by either side.
    Either,
}

/// Frame kind of a continuation, used to scope matching by transfer state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileContinuationKind {
    Accept,
    Reject,
    ChunkAck,
    Chunk,
    Complete,
    ControlAck,
}

/// Decode a file frame that continues an existing transfer, returning its
/// transfer id, receiving side, and kind. Offers and non-`FileMessage`
/// payloads return `None`.
#[must_use]
pub fn file_continuation_frame(
    payload: &[u8],
) -> Option<(String, FileContinuationSide, FileContinuationKind)> {
    if payload.len() > MAX_FILE_MESSAGE_PAYLOAD_BYTES || payload.first() != Some(&b'{') {
        return None;
    }
    match serde_json::from_slice::<FileMessage>(payload).ok()? {
        FileMessage::Accept { transfer_id } => Some((
            transfer_id,
            FileContinuationSide::Sender,
            FileContinuationKind::Accept,
        )),
        FileMessage::Reject { transfer_id, .. } => Some((
            transfer_id,
            FileContinuationSide::Sender,
            FileContinuationKind::Reject,
        )),
        FileMessage::ChunkAck { transfer_id, .. } => Some((
            transfer_id,
            FileContinuationSide::Sender,
            FileContinuationKind::ChunkAck,
        )),
        FileMessage::Chunk(chunk) => Some((
            chunk.transfer_id,
            FileContinuationSide::Receiver,
            FileContinuationKind::Chunk,
        )),
        FileMessage::Complete(complete) => Some((
            complete.transfer_id,
            FileContinuationSide::Receiver,
            FileContinuationKind::Complete,
        )),
        FileMessage::ControlAck { transfer_id, .. } => Some((
            transfer_id,
            FileContinuationSide::Either,
            FileContinuationKind::ControlAck,
        )),
        FileMessage::Offer(_) => None,
    }
}

/// How long after a transfer finishes its continuation frames still pass
/// the stranger gate, so late acks and retransmits are not refused.
pub const FILE_CONTINUATION_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// Entry in the daemon's file correlation index, kept separate from the
/// transfer table so the stranger gate never waits on the table's async lock.
#[derive(Debug, Clone)]
pub struct FileCorrelationEntry {
    /// Remote agent id, lowercase hex.
    pub remote_agent_id: String,
    pub direction: TransferDirection,
    pub status: TransferStatus,
    pub accept_dispatched: bool,
    pub terminal_since: Option<std::time::Instant>,
}

/// Correlation index keyed by lowercase transfer id.
pub type FileCorrelationIndex =
    std::sync::Arc<std::sync::RwLock<std::collections::HashMap<String, FileCorrelationEntry>>>;

/// Whether a continuation frame from `sender_hex` belongs to `entry`.
///
/// The entry must be with that sender and on the side that receives this
/// kind of frame. Chunk and complete need a receive that was accepted
/// (in progress, or returned to pending after its accept was dispatched).
/// A finished transfer matches only within the grace window.
#[must_use]
pub fn continuation_matches_entry(
    side: FileContinuationSide,
    kind: FileContinuationKind,
    entry: &FileCorrelationEntry,
    sender_hex: &str,
    now: std::time::Instant,
) -> bool {
    if !entry.remote_agent_id.eq_ignore_ascii_case(sender_hex) {
        return false;
    }
    let direction_ok = match side {
        FileContinuationSide::Sender => entry.direction == TransferDirection::Sending,
        FileContinuationSide::Receiver => entry.direction == TransferDirection::Receiving,
        FileContinuationSide::Either => true,
    };
    if !direction_ok {
        return false;
    }
    if entry.status.is_terminal() {
        return entry
            .terminal_since
            .is_some_and(|since| now.saturating_duration_since(since) <= FILE_CONTINUATION_GRACE);
    }
    if matches!(
        kind,
        FileContinuationKind::Chunk | FileContinuationKind::Complete
    ) && entry.direction == TransferDirection::Receiving
        && entry.status == TransferStatus::Pending
        && !entry.accept_dispatched
    {
        return false;
    }
    true
}

/// Returns true if `payload` decodes as any [`FileMessage`] within
/// [`MAX_FILE_MESSAGE_PAYLOAD_BYTES`].
#[must_use]
pub fn is_file_message_payload(payload: &[u8]) -> bool {
    if payload.len() > MAX_FILE_MESSAGE_PAYLOAD_BYTES || payload.first() != Some(&b'{') {
        return false;
    }
    serde_json::from_slice::<FileMessage>(payload).is_ok()
}

/// Returns true if `payload` strictly decodes as a `FileMessage::Offer`.
#[must_use]
pub fn is_strict_file_offer(payload: &[u8]) -> bool {
    if payload.len() > MAX_FILE_MESSAGE_PAYLOAD_BYTES || payload.first() != Some(&b'{') {
        return false;
    }
    matches!(
        serde_json::from_slice::<FileMessage>(payload),
        Ok(FileMessage::Offer(_))
    )
}

/// Shared correlation decision used by both the daemon stranger gate and tests.
#[must_use]
pub fn correlate_file_continuation(
    index: &std::sync::RwLock<std::collections::HashMap<String, FileCorrelationEntry>>,
    sender: &crate::identity::AgentId,
    payload: &[u8],
    now: std::time::Instant,
) -> bool {
    let Some((transfer_id, side, kind)) = file_continuation_frame(payload) else {
        return false;
    };
    let key = transfer_id.to_ascii_lowercase();
    let sender_hex = hex::encode(sender.as_bytes());
    let guard = index
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .get(&key)
        .is_some_and(|entry| continuation_matches_entry(side, kind, entry, &sender_hex, now))
}

/// Checks whether a verified inbound file frame continues a local transfer
/// with its sender. Installed by the daemon, which owns the transfer table.
pub type FileContinuationCorrelator =
    std::sync::Arc<dyn Fn(&crate::identity::AgentId, &[u8]) -> bool + Send + Sync>;

/// File transfer message types (sent over direct messaging).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
#[non_exhaustive]
pub enum FileMessage {
    /// Offer to send a file.
    #[serde(rename = "file-offer")]
    Offer(FileOffer),
    /// A chunk of file data.
    #[serde(rename = "file-chunk")]
    Chunk(FileChunk),
    /// Transfer complete.
    #[serde(rename = "file-complete")]
    Complete(FileComplete),
    /// Accept a transfer offer.
    #[serde(rename = "file-accept")]
    Accept {
        /// Transfer ID to accept.
        transfer_id: String,
    },
    /// Reject a transfer offer.
    #[serde(rename = "file-reject")]
    Reject {
        /// Transfer ID to reject.
        transfer_id: String,
        /// Reason for rejection.
        reason: String,
    },
    /// Acknowledge that a chunk was received and persisted to disk.
    ///
    /// Sent by the receiver after each successful chunk write. The sender
    /// waits for this before sending the next chunk, which throttles the
    /// sender to the receiver's actual disk + decode rate and prevents a
    /// `subscribe_direct` subscriber queue from filling and being dropped.
    #[serde(rename = "file-chunk-ack")]
    ChunkAck {
        /// Transfer ID this ack belongs to.
        transfer_id: String,
        /// Highest contiguous chunk sequence number successfully persisted.
        sequence: u64,
    },
    /// The peer committed an offer, accept, or reject.
    ///
    /// A raw QUIC receive-ACK only means the bytes were drained. The sender
    /// of an offer, accept, or reject waits for this frame before it reports
    /// success. The peer sends it only after it accepts the control frame.
    #[serde(rename = "file-control-ack")]
    ControlAck {
        /// Transfer this acknowledgement belongs to.
        transfer_id: String,
        /// `offer`, `accept`, or `reject`.
        op: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn default_chunk_size_value() {
        assert_eq!(default_chunk_size(), DEFAULT_CHUNK_SIZE);
        assert_eq!(DEFAULT_CHUNK_SIZE, 32768);
    }

    #[test]
    fn max_transfer_size_value() {
        assert_eq!(MAX_TRANSFER_SIZE, 1_073_741_824);
    }

    #[test]
    fn file_offer_roundtrip() {
        let offer = FileOffer {
            transfer_id: "transfer-123".to_string(),
            filename: "test.txt".to_string(),
            size: 1024,
            sha256: "abc123".to_string(),
            chunk_size: 32768,
            total_chunks: 1,
        };
        let json = serde_json::to_string(&offer).unwrap();
        let decoded: FileOffer = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.transfer_id, "transfer-123");
        assert_eq!(decoded.filename, "test.txt");
        assert_eq!(decoded.size, 1024);
    }

    #[test]
    fn file_chunk_roundtrip() {
        let chunk = FileChunk {
            transfer_id: "transfer-123".to_string(),
            sequence: 0,
            data: base64::engine::general_purpose::STANDARD.encode(b"hello world"),
        };
        let json = serde_json::to_string(&chunk).unwrap();
        let decoded: FileChunk = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.transfer_id, "transfer-123");
        assert_eq!(decoded.sequence, 0);
    }

    #[test]
    fn file_complete_roundtrip() {
        let complete = FileComplete {
            transfer_id: "transfer-123".to_string(),
            sha256: "abc123".to_string(),
        };
        let json = serde_json::to_string(&complete).unwrap();
        let decoded: FileComplete = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.transfer_id, "transfer-123");
    }

    #[test]
    fn transfer_direction_display() {
        assert_eq!(TransferDirection::Sending as u8, 0);
        assert_eq!(TransferDirection::Receiving as u8, 1);
    }

    #[test]
    fn transfer_status_variants() {
        assert_eq!(TransferStatus::Pending as u8, 0);
        assert_eq!(TransferStatus::InProgress as u8, 1);
        assert_eq!(TransferStatus::Complete as u8, 2);
        assert_eq!(TransferStatus::Failed as u8, 3);
        assert_eq!(TransferStatus::Rejected as u8, 4);
    }

    #[test]
    fn transfer_state_roundtrip() {
        let state = TransferState {
            transfer_id: "transfer-123".to_string(),
            direction: TransferDirection::Sending,
            remote_agent_id: "agent-456".to_string(),
            filename: "test.txt".to_string(),
            total_size: 1024,
            bytes_transferred: 512,
            status: TransferStatus::InProgress,
            sha256: "abc123".to_string(),
            error: None,
            started_at: 1000,
            started_at_unix_ms: 1_000_000,
            completed_at_unix_ms: None,
            source_path: Some("/tmp/test.txt".to_string()),
            output_path: None,
            file_exists: None,
            chunk_size: 32768,
            total_chunks: 1,
            accept_dispatched: false,
            chunk_admit_held: false,
        };
        let json = serde_json::to_string(&state).unwrap();
        assert!(!json.contains("file_exists"));
        let decoded: TransferState = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.transfer_id, "transfer-123");
        assert_eq!(decoded.direction, TransferDirection::Sending);
        assert_eq!(decoded.status, TransferStatus::InProgress);
        assert_eq!(decoded.chunk_size, 32768);
        assert_eq!(decoded.file_exists, None);
    }

    #[test]
    fn received_file_output_name_keeps_safe_transfer_ids() {
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        assert_eq!(received_file_output_name(uuid, "a.txt"), "550e8400_a.txt");
        assert_eq!(
            received_file_output_name(uuid, ".."),
            format!("550e8400_{uuid}")
        );
        assert_eq!(received_file_output_name("tx_1", "a.txt"), "tx_1_a.txt");
    }

    #[test]
    fn received_file_output_name_replaces_malformed_transfer_ids() {
        for id in [
            "",
            "..",
            "../../ab",
            "/etc/passwd",
            "..\\..\\ab",
            "ab\0cdefgh",
            "ab\ncdefgh",
            "abcdefgé",
            "ééééé",
            "日本語",
            "550e8400/../../x",
        ] {
            assert_eq!(
                received_file_output_name(id, "a.txt"),
                "transfer_a.txt",
                "{id:?}"
            );
            assert_eq!(
                received_file_output_name(id, ".."),
                "transfer_transfer",
                "the base-name fallback must not reuse {id:?}"
            );
        }
    }

    #[test]
    fn file_message_offer_roundtrip() {
        let offer = FileOffer {
            transfer_id: "t1".to_string(),
            filename: "f.txt".to_string(),
            size: 100,
            sha256: "hash".to_string(),
            chunk_size: 32768,
            total_chunks: 1,
        };
        let msg = FileMessage::Offer(offer);
        let json = serde_json::to_string(&msg).unwrap();
        let decoded: FileMessage = serde_json::from_str(&json).unwrap();
        assert!(matches!(decoded, FileMessage::Offer(_)));
    }

    #[test]
    fn file_message_accept_roundtrip() {
        let msg = FileMessage::Accept {
            transfer_id: "t1".to_string(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let decoded: FileMessage = serde_json::from_str(&json).unwrap();
        assert!(matches!(decoded, FileMessage::Accept { .. }));
    }

    #[test]
    fn file_message_reject_roundtrip() {
        let msg = FileMessage::Reject {
            transfer_id: "t1".to_string(),
            reason: "too big".to_string(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let decoded: FileMessage = serde_json::from_str(&json).unwrap();
        assert!(matches!(decoded, FileMessage::Reject { .. }));
    }

    #[test]
    fn file_message_control_ack_roundtrip() {
        let msg = FileMessage::ControlAck {
            transfer_id: "t1".to_string(),
            op: "offer".to_string(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"type\":\"file-control-ack\""));
        let decoded: FileMessage = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            decoded,
            FileMessage::ControlAck { op, .. } if op == "offer"
        ));
    }

    #[test]
    fn file_message_chunk_ack_roundtrip() {
        let msg = FileMessage::ChunkAck {
            transfer_id: "t1".to_string(),
            sequence: 5,
        };
        let json = serde_json::to_string(&msg).unwrap();
        let decoded: FileMessage = serde_json::from_str(&json).unwrap();
        assert!(matches!(decoded, FileMessage::ChunkAck { .. }));
    }

    #[test]
    fn is_strict_file_offer_accepts_only_valid_offers() {
        let valid = serde_json::to_vec(&FileMessage::Offer(FileOffer {
            transfer_id: "t1".to_string(),
            filename: "f.bin".to_string(),
            size: 10,
            sha256: "abc".to_string(),
            chunk_size: DEFAULT_CHUNK_SIZE,
            total_chunks: 1,
        }))
        .unwrap();
        assert!(is_strict_file_offer(&valid));

        let non_offers = [
            br#"{"type":"file-offer","filename":"x"}"#.as_slice(),
            br#"{"type":"chat","text":"hi"}"#.as_slice(),
            b"not json".as_slice(),
        ];
        for payload in non_offers {
            assert!(!is_strict_file_offer(payload));
        }
        for msg in [
            FileMessage::Accept {
                transfer_id: "t1".to_string(),
            },
            FileMessage::Reject {
                transfer_id: "t1".to_string(),
                reason: "no".to_string(),
            },
            FileMessage::ChunkAck {
                transfer_id: "t1".to_string(),
                sequence: 0,
            },
            FileMessage::Chunk(FileChunk {
                transfer_id: "t1".to_string(),
                sequence: 0,
                data: String::new(),
            }),
            FileMessage::Complete(FileComplete {
                transfer_id: "t1".to_string(),
                sha256: "abc".to_string(),
            }),
            FileMessage::ControlAck {
                transfer_id: "t1".to_string(),
                op: "offer".to_string(),
            },
        ] {
            let bytes = serde_json::to_vec(&msg).unwrap();
            assert!(!is_strict_file_offer(&bytes));
        }
    }

    #[test]
    fn correlate_file_continuation_covers_all_kinds_directions_and_grace() {
        let peer = crate::identity::AgentId([0xaa; 32]);
        let other = crate::identity::AgentId([0xbb; 32]);
        let peer_hex_upper = hex::encode(peer.as_bytes()).to_ascii_uppercase();
        let now = std::time::Instant::now();

        let make_entry =
            |direction, status, accept_dispatched, terminal_since| FileCorrelationEntry {
                remote_agent_id: peer_hex_upper.clone(),
                direction,
                status,
                accept_dispatched,
                terminal_since,
            };

        let index = FileCorrelationIndex::default();
        {
            let mut g = index.write().unwrap();
            g.insert(
                "send-active".to_string(),
                make_entry(
                    TransferDirection::Sending,
                    TransferStatus::InProgress,
                    false,
                    None,
                ),
            );
            g.insert(
                "recv-pending-unaccepted".to_string(),
                make_entry(
                    TransferDirection::Receiving,
                    TransferStatus::Pending,
                    false,
                    None,
                ),
            );
            g.insert(
                "recv-pending-accepted".to_string(),
                make_entry(
                    TransferDirection::Receiving,
                    TransferStatus::Pending,
                    true,
                    None,
                ),
            );
            g.insert(
                "recv-active".to_string(),
                make_entry(
                    TransferDirection::Receiving,
                    TransferStatus::InProgress,
                    true,
                    None,
                ),
            );
            g.insert(
                "send-complete".to_string(),
                make_entry(
                    TransferDirection::Sending,
                    TransferStatus::Complete,
                    false,
                    Some(now),
                ),
            );
            g.insert(
                "recv-failed".to_string(),
                make_entry(
                    TransferDirection::Receiving,
                    TransferStatus::Failed,
                    true,
                    Some(now),
                ),
            );
            g.insert(
                "send-rejected-notimestamp".to_string(),
                make_entry(
                    TransferDirection::Sending,
                    TransferStatus::Rejected,
                    false,
                    None,
                ),
            );
        }

        let enc = |m: FileMessage| serde_json::to_vec(&m).unwrap();
        let accept = |id: &str| {
            enc(FileMessage::Accept {
                transfer_id: id.to_string(),
            })
        };
        let reject = |id: &str| {
            enc(FileMessage::Reject {
                transfer_id: id.to_string(),
                reason: "no".to_string(),
            })
        };
        let chunk_ack = |id: &str| {
            enc(FileMessage::ChunkAck {
                transfer_id: id.to_string(),
                sequence: 0,
            })
        };
        let chunk = |id: &str| {
            enc(FileMessage::Chunk(FileChunk {
                transfer_id: id.to_string(),
                sequence: 0,
                data: String::new(),
            }))
        };
        let complete = |id: &str| {
            enc(FileMessage::Complete(FileComplete {
                transfer_id: id.to_string(),
                sha256: "00".to_string(),
            }))
        };
        let control_ack = |id: &str| {
            enc(FileMessage::ControlAck {
                transfer_id: id.to_string(),
                op: "accept".to_string(),
            })
        };
        let offer = |id: &str| {
            enc(FileMessage::Offer(FileOffer {
                transfer_id: id.to_string(),
                filename: "a.bin".to_string(),
                size: 1,
                sha256: "00".to_string(),
                chunk_size: DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }))
        };

        for payload in [
            accept("SEND-ACTIVE"),
            reject("send-active"),
            chunk_ack("send-active"),
            control_ack("send-active"),
            chunk("RECV-ACTIVE"),
            complete("recv-active"),
            control_ack("recv-active"),
            chunk("recv-pending-accepted"),
            complete("recv-pending-accepted"),
        ] {
            assert!(correlate_file_continuation(&index, &peer, &payload, now));
        }

        for payload in [
            accept("send-active"),
            reject("send-active"),
            chunk_ack("send-active"),
            control_ack("send-active"),
            chunk("recv-active"),
            complete("recv-active"),
            control_ack("recv-active"),
        ] {
            assert!(!correlate_file_continuation(&index, &other, &payload, now));
        }

        for payload in [
            accept("unknown"),
            reject("unknown"),
            chunk_ack("unknown"),
            chunk("unknown"),
            complete("unknown"),
            control_ack("unknown"),
        ] {
            assert!(!correlate_file_continuation(&index, &peer, &payload, now));
        }

        for payload in [
            chunk("send-active"),
            complete("send-active"),
            accept("recv-active"),
            reject("recv-active"),
            chunk_ack("recv-active"),
            chunk("recv-pending-unaccepted"),
            complete("recv-pending-unaccepted"),
            offer("send-active"),
            br#"{"type":"chat","text":"hi"}"#.to_vec(),
            b"not json".to_vec(),
        ] {
            assert!(!correlate_file_continuation(&index, &peer, &payload, now));
        }

        let within_grace = now + FILE_CONTINUATION_GRACE;
        let past_grace = now + FILE_CONTINUATION_GRACE + std::time::Duration::from_secs(1);
        assert!(correlate_file_continuation(
            &index,
            &peer,
            &control_ack("send-complete"),
            within_grace
        ));
        assert!(correlate_file_continuation(
            &index,
            &peer,
            &complete("recv-failed"),
            within_grace
        ));
        assert!(!correlate_file_continuation(
            &index,
            &peer,
            &control_ack("send-complete"),
            past_grace
        ));
        assert!(!correlate_file_continuation(
            &index,
            &peer,
            &complete("recv-failed"),
            past_grace
        ));
        assert!(!correlate_file_continuation(
            &index,
            &peer,
            &control_ack("send-rejected-notimestamp"),
            now
        ));
    }

    #[test]
    fn file_continuation_frame_and_offer_enforce_payload_size_ceiling() {
        let peer = crate::identity::AgentId([0xcc; 32]);
        let peer_hex = hex::encode(peer.as_bytes());
        let now = std::time::Instant::now();
        let index = FileCorrelationIndex::default();
        index.write().unwrap().insert(
            "xfer-full".to_string(),
            FileCorrelationEntry {
                remote_agent_id: peer_hex,
                direction: TransferDirection::Receiving,
                status: TransferStatus::InProgress,
                accept_dispatched: true,
                terminal_since: None,
            },
        );

        let full_chunk = serde_json::to_vec(&FileMessage::Chunk(FileChunk {
            transfer_id: "xfer-full".to_string(),
            sequence: 0,
            data: base64::engine::general_purpose::STANDARD.encode(vec![0x5a; DEFAULT_CHUNK_SIZE]),
        }))
        .unwrap();
        assert!(full_chunk.len() <= crate::dm::BASELINE_MAX_PAYLOAD_BYTES);
        assert!(full_chunk.len() <= MAX_FILE_MESSAGE_PAYLOAD_BYTES);
        assert!(file_continuation_frame(&full_chunk).is_some());
        assert!(correlate_file_continuation(&index, &peer, &full_chunk, now));

        let oversized_chunk = serde_json::to_vec(&FileMessage::Chunk(FileChunk {
            transfer_id: "xfer-full".to_string(),
            sequence: 0,
            data: "A".repeat(MAX_FILE_MESSAGE_PAYLOAD_BYTES),
        }))
        .unwrap();
        assert!(oversized_chunk.len() > MAX_FILE_MESSAGE_PAYLOAD_BYTES);
        assert!(file_continuation_frame(&oversized_chunk).is_none());
        assert!(!correlate_file_continuation(
            &index,
            &peer,
            &oversized_chunk,
            now
        ));

        let oversized_offer = serde_json::to_vec(&FileMessage::Offer(FileOffer {
            transfer_id: "xfer-offer".to_string(),
            filename: "a".repeat(MAX_FILE_MESSAGE_PAYLOAD_BYTES),
            size: 1,
            sha256: "00".to_string(),
            chunk_size: DEFAULT_CHUNK_SIZE,
            total_chunks: 1,
        }))
        .unwrap();
        assert!(oversized_offer.len() > MAX_FILE_MESSAGE_PAYLOAD_BYTES);
        assert!(!is_strict_file_offer(&oversized_offer));
    }

    #[test]
    fn is_file_message_payload_covers_polyglots_and_bounds() {
        let offer = serde_json::to_vec(&FileMessage::Offer(FileOffer {
            transfer_id: "xfer-offer".to_string(),
            filename: "a.bin".to_string(),
            size: 1,
            sha256: "00".to_string(),
            chunk_size: DEFAULT_CHUNK_SIZE,
            total_chunks: 1,
        }))
        .unwrap();
        let chunk = serde_json::to_vec(&FileMessage::Chunk(FileChunk {
            transfer_id: "xfer-chunk".to_string(),
            sequence: 0,
            data: "AAAA".to_string(),
        }))
        .unwrap();
        assert!(is_file_message_payload(&offer));
        assert!(is_file_message_payload(&chunk));

        let polyglot_refusal = serde_json::to_vec(&serde_json::json!({
            "type": "file-offer",
            "transfer_id": "11111111-1111-4111-8111-111111111111",
            "filename": "a.bin",
            "size": 1,
            "sha256": "00",
            "chunk_size": DEFAULT_CHUNK_SIZE,
            "total_chunks": 1,
            "message_type": "treekem_catchup_refusal",
            "group_id": "g1",
            "requester_agent_id": "aa".repeat(32),
            "reason": "machine_revoked",
        }))
        .unwrap();
        assert!(is_file_message_payload(&polyglot_refusal));

        let polyglot_catchup = serde_json::to_vec(&serde_json::json!({
            "type": "file-offer",
            "transfer_id": "22222222-2222-4222-8222-222222222222",
            "filename": "b.bin",
            "size": 1,
            "sha256": "00",
            "chunk_size": DEFAULT_CHUNK_SIZE,
            "total_chunks": 1,
            "message_type": "treekem_catchup_request",
            "group_id": "g1",
            "requester_agent_id": "aa".repeat(32),
            "from_revision": 0,
            "from_treekem_epoch": 0,
            "current_state_hash": "00".repeat(32),
            "missing_prev_state_hash": null,
            "limit": 10,
        }))
        .unwrap();
        assert!(is_file_message_payload(&polyglot_catchup));

        let mut leading_ws = b" ".to_vec();
        leading_ws.extend_from_slice(&offer);
        assert!(!is_file_message_payload(&leading_ws));

        let oversized_offer = serde_json::to_vec(&FileMessage::Offer(FileOffer {
            transfer_id: "xfer-offer".to_string(),
            filename: "a".repeat(MAX_FILE_MESSAGE_PAYLOAD_BYTES),
            size: 1,
            sha256: "00".to_string(),
            chunk_size: DEFAULT_CHUNK_SIZE,
            total_chunks: 1,
        }))
        .unwrap();
        assert!(oversized_offer.len() > MAX_FILE_MESSAGE_PAYLOAD_BYTES);
        assert!(!is_file_message_payload(&oversized_offer));

        let oversized_chunk = serde_json::to_vec(&FileMessage::Chunk(FileChunk {
            transfer_id: "xfer-chunk".to_string(),
            sequence: 0,
            data: "A".repeat(MAX_FILE_MESSAGE_PAYLOAD_BYTES),
        }))
        .unwrap();
        assert!(oversized_chunk.len() > MAX_FILE_MESSAGE_PAYLOAD_BYTES);
        assert!(!is_file_message_payload(&oversized_chunk));

        let genuine_refusal = serde_json::to_vec(&serde_json::json!({
            "message_type": "treekem_catchup_refusal",
            "group_id": "g1",
            "requester_agent_id": "aa".repeat(32),
            "reason": "machine_revoked",
        }))
        .unwrap();
        let genuine_catchup = serde_json::to_vec(&serde_json::json!({
            "message_type": "treekem_catchup_request",
            "group_id": "g1",
            "requester_agent_id": "aa".repeat(32),
            "from_revision": 0,
            "from_treekem_epoch": 0,
            "current_state_hash": "00".repeat(32),
            "missing_prev_state_hash": null,
            "limit": 10,
        }))
        .unwrap();
        assert!(!is_file_message_payload(&genuine_refusal));
        assert!(!is_file_message_payload(&genuine_catchup));
        assert!(!is_file_message_payload(b"not json"));
    }

    /// #2476 items 1 and 3: the file-offer trust docs must describe the DM
    /// rule. Non-admitted offers from senders with a verified owner
    /// certificate wait in /direct/requests; senders without one are refused.
    #[test]
    fn issue2476_file_offer_trust_docs_describe_ownerless_refusal() {
        let module_src = include_str!("mod.rs");
        // Only the module documentation, not this test module (whose comments
        // and assertions use the same words).
        let module_doc = module_src
            .split_once("#[cfg(test)]")
            .map_or(module_src, |(doc, _)| doc);
        let primer = include_str!("../../docs/primers/trust.md");
        for (name, text) in [
            ("src/files/mod.rs", module_doc),
            ("docs/primers/trust.md", primer),
        ] {
            assert!(
                !text.contains("/files/requests"),
                "{name} must not send ownerless strangers to a queue (#2476)"
            );
            assert!(
                text.contains("/direct/requests")
                    && text.contains("verified owner certificate")
                    && text.contains("without one"),
                "{name} must describe the owner-certificate split (#2476)"
            );
            let refusal = text
                .split_once("without one")
                .map(|(_, rest)| rest.replace("\n//!", "").trim_start().to_string())
                .unwrap_or_default();
            assert!(
                refusal.starts_with("are refused"),
                "{name} must say offers from ownerless strangers are refused (#2476): {refusal:.60}"
            );
            assert!(
                !text.contains(concat!("are queued in `/direct/requests`", " or refused")),
                "{name} still carries the stale pre-#2755 file-offer wording (#2476)"
            );
        }
    }
}
