//! DM payload classification for ADR-0023 §4.
//!
//! The DM plane carries user communication *and* protocol plumbing
//! (file/welcome chunks, catch-up frames, KV deltas, exec frames). History
//! records communication, not plumbing, so every DM payload is classified
//! once — by payload shape, not topic — at the wiring points in
//! `dm_inbox.rs` (inbound) and `Agent::send_direct_with_config` (outbound).
//!
//! The typed-prefix byte literals below mirror `pub(in crate::server)`
//! constants that cannot be imported from here; `tests/history_wiring.rs`
//! pins them so drift fails loudly.

use serde::Deserialize;

/// Group public-message DM direct-push frame
/// (`server::routes::named_groups::GROUP_PUBLIC_MESSAGE_DM_PREFIX`).
/// Recorded at the group ingest convergence point, not the DM layer.
pub const GROUP_PUBLIC_MESSAGE_DM_PREFIX: &[u8] = b"X0X-GROUP-PUBLIC-V1\n";
/// Group-card LTC frame (`named_groups::LTC_CARD_FRAME_PREFIX`).
pub const LTC_CARD_FRAME_PREFIX: &[u8] = b"X0X-LTC-CARD-V1\n";
/// KV-store delta DM fallback (`server::routes::stores::KV_STORE_DELTA_DM_PREFIX`).
/// The KV store is its own durable surface.
pub const KV_STORE_DELTA_DM_PREFIX: &[u8] = b"X0X-KV-DELTA-V1\n";
/// Voice signaling frames (`voice` feature, saorsa-webrtc V1.1). Call
/// setup/teardown control traffic — Ephemeral like all signaling; the
/// conversation itself is media, not DM history. The const lives here
/// (not in the feature-gated voice module) so classification and the
/// deny-test hold even when the `voice` feature is off.
pub const VOICE_SIGNALING_DM_PREFIX: &[u8] = b"x0x-voice-sig-v1\n";
/// Signed-public group bootstrap typed DM prefix
/// (`server::routes::public_group_bootstrap_outbox::PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX`).
pub const PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX: &[u8] = b"X0X-PUBLIC-GROUP-BOOTSTRAP-V2\n";

/// JSON `"type"` tag values for file-transfer chunk/ACK plumbing.
const FILE_CHUNK_TYPE_TAGS: &[&str] = &["file-chunk", "file-chunk-ack", "file-control-ack"];

/// JSON `"type"` tag values for oversized control-blob pull plumbing.
const CONTROL_BLOB_TYPE_TAGS: &[&str] = &[
    "control_blob_ref",
    "control_blob_fetch",
    "control_blob_chunk",
    "control_blob_release",
];

/// JSON `"type"` tag values recorded as the durable record of a transfer.
const DURABLE_FILE_TAGS: &[&str] = &["file-offer", "file-accept", "file-reject", "file-complete"];

/// `"message_type"` values for TreeKEM catch-up anti-entropy frames:
/// requests, responses, and the #1657 typed refusal that answers a
/// request from a revoked device. All are plumbing on the catch-up
/// lane, never DM history.
const TREEKEM_CATCHUP_MESSAGE_TYPES: &[&str] = &[
    "treekem_catchup_request",
    "treekem_catchup_response",
    "treekem_catchup_refusal",
];

const PUBLIC_GROUP_BOOTSTRAP_MESSAGE_TYPE: &str = "public_group_bootstrap";
const REPORT_BUNDLE_SCHEMA: &str = "x0x-report-bundle";
const REPORT_BUNDLE_VERSION: u64 = 1;

/// Stream-level content classification for one decrypted DM payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmContentClassification {
    /// Coarse stream content type: `"chat"`, `"file_transfer"`, `"binary"`, or
    /// `"protocol/<kind>"`.
    pub content_type: &'static str,
    /// Whether this payload is daemon-internal protocol traffic rather than
    /// user-facing communication.
    pub is_protocol: bool,
}

impl DmContentClassification {
    const fn protocol(content_type: &'static str) -> Self {
        Self {
            content_type,
            is_protocol: true,
        }
    }

    const fn user(content_type: &'static str) -> Self {
        Self {
            content_type,
            is_protocol: false,
        }
    }
}

/// Classification outcome for one DM payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmPayloadClass {
    /// Record with the given MIME content type.
    Durable(&'static str),
    /// Protocol plumbing — never recorded.
    Ephemeral,
}

#[derive(Deserialize)]
struct Probe {
    #[serde(rename = "type")]
    type_tag: Option<serde_json::Value>,
    message_type: Option<serde_json::Value>,
    event: Option<serde_json::Value>,
    group_id: Option<serde_json::Value>,
    welcome_id: Option<serde_json::Value>,
    receipt: Option<serde_json::Value>,
    notice: Option<serde_json::Value>,
    schema: Option<serde_json::Value>,
    version: Option<serde_json::Value>,
}

fn is_str_field(val: &Option<serde_json::Value>) -> bool {
    val.as_ref().and_then(serde_json::Value::as_str).is_some()
}

fn object_has_str_field(val: &Option<serde_json::Value>, key: &str) -> bool {
    val.as_ref()
        .and_then(serde_json::Value::as_object)
        .and_then(|obj| obj.get(key))
        .and_then(serde_json::Value::as_str)
        .is_some()
}

fn is_group_join_frame(probe: &Probe, tag: &str) -> bool {
    match tag {
        "offer" => is_str_field(&probe.group_id) && is_str_field(&probe.welcome_id),
        "chunk" | "chunk_ack" | "complete" => is_str_field(&probe.welcome_id),
        "result" => {
            object_has_str_field(&probe.event, "event")
                && object_has_str_field(&probe.event, "group_id")
        }
        "refused" => object_has_str_field(&probe.receipt, "group_id"),
        "pending" => object_has_str_field(&probe.notice, "group_id"),
        "fetch_request"
        | "base_roster_fetch"
        | "base_roster"
        | "base_roster_chunk"
        | "base_roster_unavailable"
        | "open_join_request" => is_str_field(&probe.group_id),
        _ => false,
    }
}

fn classify_dm_detailed(payload: &[u8]) -> (DmContentClassification, DmPayloadClass) {
    // ADR 0083 §6: gui-show typed DMs are daemon plumbing. They are not
    // inbox messages and they are not history.
    if payload.starts_with(crate::gui::remote::SHOW_REQUEST_PREFIX)
        || payload.starts_with(crate::gui::remote::SHOW_RESULT_PREFIX)
        || payload.starts_with(crate::gui::remote::ACTIVITY_PREFIX)
    {
        return (
            DmContentClassification::protocol("protocol/gui_remote"),
            DmPayloadClass::Ephemeral,
        );
    }

    // Typed byte-prefix frames: plumbing families with their own durable
    // surfaces (group ingest, KV store, exec audit log, card import).
    if payload
        .strip_prefix(GROUP_PUBLIC_MESSAGE_DM_PREFIX)
        .is_some_and(|bytes| crate::groups::GroupPublicMessage::decode_wire(bytes).is_ok())
    {
        return (
            DmContentClassification::protocol("protocol/group_public"),
            DmPayloadClass::Ephemeral,
        );
    }
    if payload
        .strip_prefix(KV_STORE_DELTA_DM_PREFIX)
        .is_some_and(|bytes| {
            // #1041: the payload is bincode; a legacy r1 JSON
            // payload stays recognized.
            bincode::deserialize::<crate::kv::KvStoreDirectDelta>(bytes).is_ok()
                || serde_json::from_slice::<crate::kv::KvStoreDirectDelta>(bytes).is_ok()
        })
    {
        return (
            DmContentClassification::protocol("protocol/kv_delta"),
            DmPayloadClass::Ephemeral,
        );
    }
    if payload
        .strip_prefix(PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX)
        .is_some_and(|bytes| {
            bytes.first() == Some(&b'{')
                && serde_json::from_slice::<Probe>(bytes)
                    .ok()
                    .is_some_and(|p| {
                        p.message_type.as_ref().and_then(serde_json::Value::as_str)
                            == Some(PUBLIC_GROUP_BOOTSTRAP_MESSAGE_TYPE)
                    })
        })
    {
        return (
            DmContentClassification::protocol("protocol/group_meta"),
            DmPayloadClass::Ephemeral,
        );
    }
    if crate::exec::protocol::decode_frame_payload(payload).is_ok() {
        return (
            DmContentClassification::protocol("protocol/exec"),
            DmPayloadClass::Ephemeral,
        );
    }
    if payload.starts_with(LTC_CARD_FRAME_PREFIX) {
        return (
            DmContentClassification::protocol("protocol/ltc_card"),
            DmPayloadClass::Ephemeral,
        );
    }
    if payload.starts_with(VOICE_SIGNALING_DM_PREFIX) {
        return (
            DmContentClassification::protocol("protocol/voice_signaling"),
            DmPayloadClass::Ephemeral,
        );
    }
    // ADR 0110 §4: S4 hand-off and crypto-only exclusion frames (`X0XCE1`
    // and `X0XCE2`, #2196) are protocol traffic. Only a frame that decodes
    // is claimed, so a user message that starts with the prefix stays
    // history.
    if crate::groups::eviction::decode_handoff(payload).is_ok()
        || crate::groups::crypto_exclusion::decode_any_frame(payload).is_ok()
    {
        return (
            DmContentClassification::protocol("protocol/group_eviction"),
            DmPayloadClass::Ephemeral,
        );
    }
    // ADR 0109 §5: S3 attestation requests and responses, likewise.
    if crate::groups::recovery::decode_message(payload).is_ok()
        || crate::groups::cert_rebind::decode_frame(payload).is_ok()
        || crate::groups::owner_recovery::decode_frame(payload).is_ok()
        || crate::groups::key_republish::decode_frame(payload).is_ok()
    {
        return (
            DmContentClassification::protocol("protocol/group_recovery"),
            DmPayloadClass::Ephemeral,
        );
    }
    // A Full relay sends one Leaf Filter push for each topic message it
    // forwards to each subscribed Leaf, and the push carries that message.
    if crate::leaf_protocol::LeafFilterMessage::decode_quiet(payload).is_ok()
        || crate::leaf_protocol::LeafLightPushMessage::decode_quiet(payload).is_ok()
    {
        return (
            DmContentClassification::protocol("protocol/leaf"),
            DmPayloadClass::Ephemeral,
        );
    }

    if crate::dm::decode_owner_rider_dm_envelope(payload).is_ok() {
        return (
            DmContentClassification::user("chat"),
            DmPayloadClass::Durable(crate::dm::OWNER_RIDER_DM_CONTENT_TYPE),
        );
    }

    if payload.first() == Some(&b'{') {
        if let Ok(probe) = serde_json::from_slice::<Probe>(payload) {
            if let Some(tag) = probe.type_tag.as_ref().and_then(serde_json::Value::as_str) {
                if FILE_CHUNK_TYPE_TAGS.contains(&tag) {
                    return (
                        DmContentClassification::protocol("protocol/file_chunk"),
                        DmPayloadClass::Ephemeral,
                    );
                }
                if CONTROL_BLOB_TYPE_TAGS.contains(&tag) {
                    return (
                        DmContentClassification::protocol("protocol/control_blob"),
                        DmPayloadClass::Ephemeral,
                    );
                }
                if is_group_join_frame(&probe, tag) {
                    return (
                        DmContentClassification::protocol("protocol/group_join"),
                        DmPayloadClass::Ephemeral,
                    );
                }
                if DURABLE_FILE_TAGS.contains(&tag) {
                    return (
                        DmContentClassification::user("file_transfer"),
                        DmPayloadClass::Durable("application/json"),
                    );
                }
            }
            if let Some(mt) = probe
                .message_type
                .as_ref()
                .and_then(serde_json::Value::as_str)
            {
                if TREEKEM_CATCHUP_MESSAGE_TYPES.contains(&mt) {
                    return (
                        DmContentClassification::protocol("protocol/treekem_catchup"),
                        DmPayloadClass::Ephemeral,
                    );
                }
                if mt == PUBLIC_GROUP_BOOTSTRAP_MESSAGE_TYPE {
                    return (
                        DmContentClassification::protocol("protocol/group_meta"),
                        DmPayloadClass::Ephemeral,
                    );
                }
            }
            // Named-group metadata events carry both `"event": "<kind>"` and
            // `"group_id": "<id>"` on every `NamedGroupMetadataEvent` variant;
            // requiring `group_id` keeps generic app JSON like
            // `{"event":"typing"}` as user chat.
            if is_str_field(&probe.event) && is_str_field(&probe.group_id) {
                return (
                    DmContentClassification::protocol("protocol/group_meta"),
                    DmPayloadClass::Ephemeral,
                );
            }
            if probe.schema.as_ref().and_then(serde_json::Value::as_str)
                == Some(REPORT_BUNDLE_SCHEMA)
                && probe.version.as_ref().and_then(serde_json::Value::as_u64)
                    == Some(REPORT_BUNDLE_VERSION)
            {
                return (
                    DmContentClassification::protocol("protocol/report"),
                    DmPayloadClass::Ephemeral,
                );
            }
            return (
                DmContentClassification::user("chat"),
                DmPayloadClass::Durable("application/json"),
            );
        }
    }

    if std::str::from_utf8(payload).is_ok() {
        (
            DmContentClassification::user("chat"),
            DmPayloadClass::Durable("text/plain"),
        )
    } else {
        (
            DmContentClassification::user("binary"),
            DmPayloadClass::Durable("application/octet-stream"),
        )
    }
}

/// Classify a decrypted DM payload into its stream `content_type` and whether
/// it is daemon-internal protocol traffic.
///
/// Unrecognized payloads default to non-protocol (`"chat"` for valid UTF-8,
/// `"binary"` otherwise).
#[must_use]
pub fn classify_dm_content(payload: &[u8]) -> DmContentClassification {
    classify_dm_detailed(payload).0
}

/// Classify a decrypted DM payload per the ADR-0023 §4 taxonomy.
///
/// Derived from [`classify_dm_content`]: every protocol payload is `Ephemeral`,
/// and every user-facing payload is `Durable` with its MIME type.
#[must_use]
pub fn classify_dm_payload(payload: &[u8]) -> DmPayloadClass {
    classify_dm_detailed(payload).1
}

/// Classify bytes after a registered typed route declined them. The literal
/// prefix belongs to the user's message and must not suppress its history.
#[must_use]
pub(crate) fn classify_ordinary_dm_payload(payload: &[u8]) -> DmPayloadClass {
    if std::str::from_utf8(payload).is_ok() {
        DmPayloadClass::Durable("text/plain")
    } else {
        DmPayloadClass::Durable("application/octet-stream")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_prefix_collision_is_durable_user_communication() {
        for prefix in [
            GROUP_PUBLIC_MESSAGE_DM_PREFIX,
            KV_STORE_DELTA_DM_PREFIX,
            crate::exec::protocol::EXEC_DM_PREFIX,
        ] {
            let mut payload = prefix.to_vec();
            payload.extend_from_slice(b"ordinary message");
            assert_eq!(
                classify_dm_payload(&payload),
                DmPayloadClass::Durable("text/plain")
            );
        }
        assert_eq!(
            classify_dm_payload(b"X0X-LTC-CARD-V1\n{\"anything\":1}"),
            DmPayloadClass::Ephemeral
        );
    }

    #[test]
    fn valid_exec_frame_remains_ephemeral() {
        let frame = crate::exec::ExecFrame::LeaseRenew {
            request_id: crate::exec::ExecRequestId([7; 16]),
        };
        let payload = crate::exec::encode_frame_payload(&frame).expect("encode exec frame");
        assert!(crate::server::valid_exec_typed_dm(&payload));
        assert_eq!(classify_dm_payload(&payload), DmPayloadClass::Ephemeral);
    }

    #[test]
    fn chunk_traffic_is_ephemeral_and_file_records_are_durable() {
        for tag in FILE_CHUNK_TYPE_TAGS {
            let payload = format!("{{\"type\":\"{tag}\",\"x\":1}}");
            assert_eq!(
                classify_dm_payload(payload.as_bytes()),
                DmPayloadClass::Ephemeral,
                "tag {tag} must be ephemeral"
            );
            assert_eq!(
                classify_dm_content(payload.as_bytes()),
                DmContentClassification::protocol("protocol/file_chunk"),
            );
        }
        for tag in CONTROL_BLOB_TYPE_TAGS {
            let payload = format!("{{\"type\":\"{tag}\",\"x\":1}}");
            assert_eq!(
                classify_dm_payload(payload.as_bytes()),
                DmPayloadClass::Ephemeral,
                "tag {tag} must be ephemeral"
            );
            assert_eq!(
                classify_dm_content(payload.as_bytes()),
                DmContentClassification::protocol("protocol/control_blob"),
            );
        }
        for payload in [
            r#"{"type":"fetch_request","group_id":"g","member_agent_id":"m"}"#,
            r#"{"type":"offer","group_id":"g","welcome_id":"w","byte_len":1,"chunk_size":1,"total_chunks":1,"blake3_hex":"00"}"#,
            r#"{"type":"chunk","welcome_id":"w","sequence":0,"data":"AAAA"}"#,
            r#"{"type":"chunk_ack","welcome_id":"w","sequence":0}"#,
            r#"{"type":"complete","welcome_id":"w"}"#,
            r#"{"type":"result","event":{"event":"member_added","group_id":"g","revision":1}}"#,
            r#"{"type":"refused","receipt":{"group_id":"g"}}"#,
            r#"{"type":"pending","notice":{"group_id":"g"}}"#,
            r#"{"type":"base_roster_fetch","group_id":"g","member_agent_id":"m","roster_root":"r","secret_hash":"s"}"#,
            r#"{"type":"base_roster","group_id":"g","roster_root":"r","roster":{}}"#,
            r#"{"type":"base_roster_chunk","group_id":"g","roster_root":"r","chunk_index":0,"total_chunks":1,"entries":{}}"#,
            r#"{"type":"base_roster_unavailable","group_id":"g","roster_root":"r"}"#,
            r#"{"type":"open_join_request","group_id":"g","member_agent_id":"m"}"#,
        ] {
            assert_eq!(
                classify_dm_payload(payload.as_bytes()),
                DmPayloadClass::Ephemeral,
                "payload {payload} must be ephemeral"
            );
            assert_eq!(
                classify_dm_content(payload.as_bytes()),
                DmContentClassification::protocol("protocol/group_join"),
                "payload {payload} must be protocol/group_join"
            );
        }
        for tag in DURABLE_FILE_TAGS {
            let payload = format!("{{\"type\":\"{tag}\",\"x\":1}}");
            assert_eq!(
                classify_dm_payload(payload.as_bytes()),
                DmPayloadClass::Durable("application/json"),
                "tag {tag} must be durable"
            );
            assert_eq!(
                classify_dm_content(payload.as_bytes()),
                DmContentClassification::user("file_transfer"),
            );
        }
    }

    #[test]
    fn catchup_bootstrap_report_and_metadata_events_are_ephemeral() {
        for mt in TREEKEM_CATCHUP_MESSAGE_TYPES {
            let payload = format!("{{\"message_type\":\"{mt}\",\"group_id\":\"g\"}}");
            assert_eq!(
                classify_dm_payload(payload.as_bytes()),
                DmPayloadClass::Ephemeral
            );
            assert_eq!(
                classify_dm_content(payload.as_bytes()),
                DmContentClassification::protocol("protocol/treekem_catchup")
            );
        }
        let legacy_bootstrap = br#"{"message_type":"public_group_bootstrap","group":{}}"#;
        assert_eq!(
            classify_dm_payload(legacy_bootstrap),
            DmPayloadClass::Ephemeral
        );
        assert_eq!(
            classify_dm_content(legacy_bootstrap),
            DmContentClassification::protocol("protocol/group_meta")
        );
        let mut typed_bootstrap = PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX.to_vec();
        typed_bootstrap.extend_from_slice(legacy_bootstrap);
        assert_eq!(
            classify_dm_payload(&typed_bootstrap),
            DmPayloadClass::Ephemeral
        );
        assert_eq!(
            classify_dm_content(&typed_bootstrap),
            DmContentClassification::protocol("protocol/group_meta")
        );
        let mut bad_typed_bootstrap = PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX.to_vec();
        bad_typed_bootstrap.extend_from_slice(b"not a bootstrap");
        assert_eq!(
            classify_dm_payload(&bad_typed_bootstrap),
            DmPayloadClass::Durable("text/plain")
        );
        assert_eq!(
            classify_dm_content(&bad_typed_bootstrap),
            DmContentClassification::user("chat")
        );
        assert_eq!(
            classify_dm_payload(br#"{"event":"member_added","group_id":"g","revision":1}"#),
            DmPayloadClass::Ephemeral
        );
        assert_eq!(
            classify_dm_content(br#"{"event":"member_added","group_id":"g","revision":1}"#),
            DmContentClassification::protocol("protocol/group_meta")
        );
        let report = br#"{"schema":"x0x-report-bundle","version":1,"created_unix":1}"#;
        assert_eq!(classify_dm_payload(report), DmPayloadClass::Ephemeral);
        assert_eq!(
            classify_dm_content(report),
            DmContentClassification::protocol("protocol/report")
        );
        let wrong_version_report = br#"{"schema":"x0x-report-bundle","version":2}"#;
        assert_eq!(
            classify_dm_payload(wrong_version_report),
            DmPayloadClass::Durable("application/json")
        );
        assert_eq!(
            classify_dm_content(wrong_version_report),
            DmContentClassification::user("chat")
        );
    }

    #[test]
    fn s4_protocol_frames_are_ephemeral_and_prefix_text_is_durable() {
        let handoff = crate::groups::eviction::EvictionHandoffV1 {
            stable_group_id: "g".to_string(),
            target: [1; 32],
            observed_parent_head: "h".to_string(),
            revocation_records: Vec::new(),
            self_leave_commit: Some("h".to_string()),
            expired_certificate: None,
            renewed_certificate: None,
        };
        let bytes = crate::groups::eviction::encode_handoff(&handoff).expect("encode");
        assert_eq!(classify_dm_payload(&bytes), DmPayloadClass::Ephemeral);
        assert_eq!(
            classify_dm_payload(b"X0XEVH1 is my favourite string"),
            DmPayloadClass::Durable("text/plain")
        );
        assert_eq!(
            classify_dm_payload(b"X0XCE1 hello"),
            DmPayloadClass::Durable("text/plain")
        );
        assert_eq!(
            classify_dm_payload(b"X0XCRB1 hello"),
            DmPayloadClass::Durable("text/plain")
        );
    }

    #[test]
    fn s3_recovery_frames_are_ephemeral_and_prefix_text_is_durable() {
        let message = crate::groups::recovery::GroupRecoveryMessageV1::Request(
            crate::groups::recovery::GroupAttestRequestV1 {
                group: "g".to_string(),
                requester: [1; 32],
                head_revision: 3,
                head_state_hash: "h".to_string(),
                refs: Vec::new(),
            },
        );
        let bytes = crate::groups::recovery::encode_message(&message).expect("encode");
        assert_eq!(classify_dm_payload(&bytes), DmPayloadClass::Ephemeral);
        assert_eq!(
            classify_dm_payload(b"X0XGRC1 hello"),
            DmPayloadClass::Durable("text/plain")
        );
    }

    #[test]
    fn leaf_frames_are_ephemeral_and_prefix_text_is_durable() {
        use crate::leaf_protocol::{
            LeafFilterMessage, LeafFilterOp, LeafFilterStatus, LeafLightPushMessage,
            LeafLightPushStatus,
        };

        let _guard = crate::wire_compat::unknown_variant_test_guard();
        let before_flt = crate::wire_compat::unknown_variant_count("LeafFilterMessage");
        let before_ltp = crate::wire_compat::unknown_variant_count("LeafLightPushMessage");

        let filter = [
            LeafFilterMessage::Request {
                request_id: 1,
                op: LeafFilterOp::Subscribe {
                    topics: vec![[7; 32]],
                    lease_secs: 300,
                },
            },
            LeafFilterMessage::Request {
                request_id: 2,
                op: LeafFilterOp::Ping,
            },
            LeafFilterMessage::Response {
                request_id: 1,
                status: LeafFilterStatus::Accepted,
                active_topic_count: 1,
                lease_secs: 300,
            },
            LeafFilterMessage::Push {
                topic_id: [7; 32],
                payload: b"a topic message a relay forwards".to_vec(),
            },
        ];
        let lightpush = [
            LeafLightPushMessage::Request {
                request_id: 3,
                topic: "t".to_string(),
                payload: b"a topic message a leaf publishes".to_vec(),
            },
            LeafLightPushMessage::Response {
                request_id: 3,
                status: LeafLightPushStatus::Accepted,
            },
        ];
        let frames = filter
            .iter()
            .map(|message| message.encode().expect("encode filter frame"))
            .chain(
                lightpush
                    .iter()
                    .map(|message| message.encode().expect("encode lightpush frame")),
            );
        for frame in frames {
            assert_eq!(classify_dm_payload(&frame), DmPayloadClass::Ephemeral);
            assert_eq!(
                classify_dm_content(&frame),
                DmContentClassification::protocol("protocol/leaf")
            );
        }

        for text in [&b"X0XFLT is how my message starts"[..], b"X0XLTP hello"] {
            assert_eq!(
                classify_dm_payload(text),
                DmPayloadClass::Durable("text/plain")
            );
            assert_eq!(
                classify_dm_content(text),
                DmContentClassification::user("chat")
            );
        }

        assert_eq!(
            crate::wire_compat::unknown_variant_count("LeafFilterMessage"),
            before_flt
        );
        assert_eq!(
            crate::wire_compat::unknown_variant_count("LeafLightPushMessage"),
            before_ltp
        );
    }

    #[test]
    fn leaf_prefix_text_classification_is_quiet() {
        let _guard = crate::wire_compat::unknown_variant_test_guard();
        let before_flt = crate::wire_compat::unknown_variant_count("LeafFilterMessage");
        let before_ltp = crate::wire_compat::unknown_variant_count("LeafLightPushMessage");

        for text in [
            &b"X0XFLT is how my message starts"[..],
            b"X0XLTP hello",
            b"X0XFLT\x01\x63",
            b"X0XLTP\x01\x63",
        ] {
            let _ = classify_dm_payload(text);
            let _ = classify_dm_content(text);
        }

        assert_eq!(
            classify_dm_payload(b"X0XFLT is how my message starts"),
            DmPayloadClass::Durable("text/plain")
        );
        assert_eq!(
            classify_dm_content(b"X0XFLT is how my message starts"),
            DmContentClassification::user("chat")
        );
        assert_eq!(
            classify_dm_payload(b"X0XLTP hello"),
            DmPayloadClass::Durable("text/plain")
        );
        assert_eq!(
            classify_dm_content(b"X0XLTP hello"),
            DmContentClassification::user("chat")
        );

        assert_eq!(
            crate::wire_compat::unknown_variant_count("LeafFilterMessage"),
            before_flt
        );
        assert_eq!(
            crate::wire_compat::unknown_variant_count("LeafLightPushMessage"),
            before_ltp
        );
    }

    #[test]
    fn gui_show_typed_dms_are_not_history() {
        for prefix in [
            crate::gui::remote::SHOW_REQUEST_PREFIX,
            crate::gui::remote::SHOW_RESULT_PREFIX,
            crate::gui::remote::ACTIVITY_PREFIX,
        ] {
            let mut payload = prefix.to_vec();
            payload.extend_from_slice(&[1, 2, 3, 4]);
            assert_eq!(classify_dm_payload(&payload), DmPayloadClass::Ephemeral);
        }
    }

    #[test]
    fn crypto_exclusion_v2_frames_are_ephemeral_and_prefix_text_is_durable() {
        let admin = crate::identity::AgentKeypair::generate().expect("admin");
        let commit = crate::groups::GroupStateCommit {
            group_id: "g".to_string(),
            revision: 2,
            prev_state_hash: Some("prev".to_string()),
            roster_root: "r".to_string(),
            policy_hash: "p".to_string(),
            public_meta_hash: "m".to_string(),
            security_binding: Some("treekem:epoch=2:commit=deadbeef".to_string()),
            state_hash: "next".to_string(),
            withdrawn: false,
            committed_by: hex::encode(admin.agent_id().as_bytes()),
            committed_at: 1,
            signer_public_key: hex::encode(admin.public_key().as_bytes()),
            signature: String::new(),
        };
        let body = crate::groups::crypto_exclusion::CryptoExclusionBodyV2 {
            stable_group_id: "g".to_string(),
            actor: *admin.agent_id().as_bytes(),
            targets: vec![
                crate::groups::crypto_exclusion::CryptoExclusionTargetV2 {
                    target: [1u8; 32],
                    removal_proof_hash: [1u8; 32],
                    leaf_key_package_hash: "kp1".to_string(),
                },
                crate::groups::crypto_exclusion::CryptoExclusionTargetV2 {
                    target: [2u8; 32],
                    removal_proof_hash: [2u8; 32],
                    leaf_key_package_hash: "kp2".to_string(),
                },
            ],
            prior_head: "prev".to_string(),
            prior_revision: 1,
            next_revision: 2,
            roster_revision: 2,
            treekem_commit: b"commit".to_vec(),
            next_epoch: 2,
            commit: crate::groups::crypto_exclusion::CommitHeaderV1::from(&commit),
        };
        let signed = crate::groups::crypto_exclusion::sign_v2(body, &admin).expect("sign v2");
        let bytes = crate::groups::crypto_exclusion::encode_frame_v2(&signed).expect("encode v2");
        assert_eq!(classify_dm_payload(&bytes), DmPayloadClass::Ephemeral);
        assert_eq!(
            classify_dm_payload(b"X0XCE2 hello"),
            DmPayloadClass::Durable("text/plain")
        );
    }

    #[test]
    fn user_communication_is_durable() {
        assert_eq!(
            classify_dm_payload(br#"{"jsonrpc":"2.0","method":"tasks/send","id":1}"#),
            DmPayloadClass::Durable("application/json")
        );
        assert_eq!(
            classify_dm_content(br#"{"jsonrpc":"2.0","method":"tasks/send","id":1}"#),
            DmContentClassification::user("chat")
        );
        assert_eq!(
            classify_dm_payload(b"hello over x0x"),
            DmPayloadClass::Durable("text/plain")
        );
        assert_eq!(
            classify_dm_content(b"hello over x0x"),
            DmContentClassification::user("chat")
        );
        assert_eq!(
            classify_dm_payload(&[0u8, 159, 146, 150]),
            DmPayloadClass::Durable("application/octet-stream")
        );
        assert_eq!(
            classify_dm_content(&[0u8, 159, 146, 150]),
            DmContentClassification::user("binary")
        );
        assert_eq!(
            classify_dm_payload(br#"{"note":"plain json chat","version":"1.0"}"#),
            DmPayloadClass::Durable("application/json")
        );
        assert_eq!(
            classify_dm_content(br#"{"note":"plain json chat","version":"1.0"}"#),
            DmContentClassification::user("chat")
        );
    }

    #[test]
    fn generic_app_json_tags_stay_chat() {
        for payload in [
            r#"{"type":"offer","sdp":"x"}"#,
            r#"{"type":"chunk","data":"abc"}"#,
            r#"{"type":"chunk_ack","seq":0}"#,
            r#"{"type":"complete","ok":true}"#,
            r#"{"type":"result","ok":true}"#,
            r#"{"type":"pending","status":"waiting"}"#,
            r#"{"type":"refused","reason":"busy"}"#,
            r#"{"type":"fetch_request","item":"doc"}"#,
            r#"{"event":"typing"}"#,
            r#"{"event":"typing","user":"alice"}"#,
        ] {
            assert_eq!(
                classify_dm_payload(payload.as_bytes()),
                DmPayloadClass::Durable("application/json"),
                "generic app JSON {payload} must remain durable"
            );
            assert_eq!(
                classify_dm_content(payload.as_bytes()),
                DmContentClassification::user("chat"),
                "generic app JSON {payload} must stay chat"
            );
        }
    }

    #[test]
    fn app_json_with_event_and_group_id_is_protocol_group_meta() {
        // Deliberate boundary: every NamedGroupMetadataEvent carries string
        // `"event"` and `"group_id"`, so app JSON with both strings is classed
        // as protocol/group_meta (filtered off default streams and history).
        let payload = br#"{"event":"typing","group_id":"g1"}"#;
        assert_eq!(classify_dm_payload(payload), DmPayloadClass::Ephemeral);
        assert_eq!(
            classify_dm_content(payload),
            DmContentClassification::protocol("protocol/group_meta")
        );
    }

    #[test]
    fn classify_dm_content_covers_all_protocol_kinds() {
        let mut voice = VOICE_SIGNALING_DM_PREFIX.to_vec();
        voice.extend_from_slice(br#"{"type":"offer"}"#);
        assert_eq!(
            classify_dm_content(&voice),
            DmContentClassification::protocol("protocol/voice_signaling")
        );

        let mut card = LTC_CARD_FRAME_PREFIX.to_vec();
        card.extend_from_slice(b"card");
        assert_eq!(
            classify_dm_content(&card),
            DmContentClassification::protocol("protocol/ltc_card")
        );

        let mut gui = crate::gui::remote::SHOW_REQUEST_PREFIX.to_vec();
        gui.extend_from_slice(&[1, 2, 3]);
        assert_eq!(
            classify_dm_content(&gui),
            DmContentClassification::protocol("protocol/gui_remote")
        );

        let exec_frame = crate::exec::ExecFrame::LeaseRenew {
            request_id: crate::exec::ExecRequestId([7; 16]),
        };
        let exec_bytes = crate::exec::encode_frame_payload(&exec_frame).expect("encode exec");
        assert_eq!(
            classify_dm_content(&exec_bytes),
            DmContentClassification::protocol("protocol/exec")
        );

        let mut kv = KV_STORE_DELTA_DM_PREFIX.to_vec();
        kv.extend_from_slice(
            &serde_json::to_vec(&serde_json::json!({
                "store_id": "s",
                "peer_id": saorsa_gossip_types::PeerId::new([1; 32]),
                "delta": crate::kv::KvStoreDelta::new(1),
            }))
            .expect("kv delta"),
        );
        assert_eq!(
            classify_dm_content(&kv),
            DmContentClassification::protocol("protocol/kv_delta")
        );

        let kp = crate::identity::AgentKeypair::generate().expect("kp");
        let pub_msg = crate::groups::GroupPublicMessage::sign(
            "g".into(),
            "h".into(),
            1,
            &kp,
            None,
            crate::groups::GroupPublicMessageKind::Chat,
            "hi".into(),
            1,
            None,
            None,
            None,
        )
        .expect("sign");
        let mut gp = GROUP_PUBLIC_MESSAGE_DM_PREFIX.to_vec();
        gp.extend_from_slice(&serde_json::to_vec(&pub_msg).expect("encode"));
        assert_eq!(
            classify_dm_content(&gp),
            DmContentClassification::protocol("protocol/group_public")
        );

        let handoff = crate::groups::eviction::EvictionHandoffV1 {
            stable_group_id: "g".to_string(),
            target: [1; 32],
            observed_parent_head: "h".to_string(),
            revocation_records: Vec::new(),
            self_leave_commit: Some("h".to_string()),
            expired_certificate: None,
            renewed_certificate: None,
        };
        let ev_bytes = crate::groups::eviction::encode_handoff(&handoff).expect("encode");
        assert_eq!(
            classify_dm_content(&ev_bytes),
            DmContentClassification::protocol("protocol/group_eviction")
        );

        let rec = crate::groups::recovery::GroupRecoveryMessageV1::Request(
            crate::groups::recovery::GroupAttestRequestV1 {
                group: "g".to_string(),
                requester: [1; 32],
                head_revision: 1,
                head_state_hash: "h".to_string(),
                refs: Vec::new(),
            },
        );
        let rec_bytes = crate::groups::recovery::encode_message(&rec).expect("encode");
        assert_eq!(
            classify_dm_content(&rec_bytes),
            DmContentClassification::protocol("protocol/group_recovery")
        );
    }
}
