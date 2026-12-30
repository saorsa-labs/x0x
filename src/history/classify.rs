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

const A2A_CONTENT_TYPE: &str = "protocol/a2a";

/// Whether `payload` starts a JSON object, past the leading whitespace that
/// `serde_json` skips. A stricter test would let a frame that its consumer
/// decodes be classified as chat.
pub(crate) fn starts_json_object(payload: &[u8]) -> bool {
    payload
        .iter()
        .find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        == Some(&b'{')
}

/// Whether `payload` is an `a2a/1` envelope, which may carry push tokens.
pub(crate) fn is_a2a_dm_payload(payload: &[u8]) -> bool {
    classify_dm_content(payload).content_type == A2A_CONTENT_TYPE
}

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
    // Every decoded a2a/1 envelope is binding plumbing, including unary
    // `request`/`response` kinds, so none of it is stored or shown as chat.
    // This is the A2A consumers' exact test, ahead of every other branch: a
    // frame they accept must never reach a session token as chat.
    if crate::a2a::binding::probe_binding_version(payload).as_deref()
        == Some(crate::a2a::binding::X0X_BINDING_VERSION)
        && crate::a2a::binding::decode_envelope(payload).is_ok()
    {
        return (
            DmContentClassification::protocol(A2A_CONTENT_TYPE),
            DmPayloadClass::Ephemeral,
        );
    }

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

    // #2879: typing indicators are never stored, malformed ones included.
    if crate::typing::is_typing_payload(payload) {
        return (
            DmContentClassification::protocol("protocol/typing"),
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
            starts_json_object(bytes)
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
    if crate::exec::protocol::decode_frame_payload_quiet(payload).is_ok() {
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
    // Predecessor relay carries a signed V2 join_request_created pubsub
    // envelope; text starting with the prefix stays Durable.
    if crate::dm_inbox::is_valid_predecessor_relay_dm(payload) {
        return (
            DmContentClassification::protocol("protocol/predecessor_relay"),
            DmPayloadClass::Ephemeral,
        );
    }
    // Share-grant v1/v2/v3 frames have their own durable grant store.
    if crate::share_grant::ShareGrant::from_dm_payload_quiet(payload).is_ok()
        || crate::share_grant::names::ShareGrantV2::from_dm_payload_quiet(payload).is_ok()
        || crate::share_grant::supersedes::ShareGrantV3::from_dm_payload_quiet(payload).is_ok()
    {
        return (
            DmContentClassification::protocol("protocol/share_grant"),
            DmPayloadClass::Ephemeral,
        );
    }
    // Direct share-grant revocation push feeds the revocation store.
    if crate::revocation_push::decode_grant_revocation_push(payload).is_ok() {
        return (
            DmContentClassification::protocol("protocol/grant_revocation"),
            DmPayloadClass::Ephemeral,
        );
    }
    // Authority join-request outcome replies are group join control traffic.
    if crate::groups::join_outcome::JoinRequestOutcome::decode(payload).is_some() {
        return (
            DmContentClassification::protocol("protocol/join_outcome"),
            DmPayloadClass::Ephemeral,
        );
    }
    // Share-grant data read/reply/write/invalidation RPC frames belong to KV/data access.
    if crate::share_grant::data_read::DataReadRequest::decode(payload).is_some()
        || crate::share_grant::data_read::DataReadReply::decode(payload).is_some()
        || crate::share_grant::data_read::DataWriteRequest::decode(payload).is_some()
        || crate::share_grant::data_read::DataChangedNotice::decode(payload).is_some()
    {
        return (
            DmContentClassification::protocol("protocol/data_access"),
            DmPayloadClass::Ephemeral,
        );
    }
    // Pure-PQC V4 single-origin and terminal Merkle-batched envelopes.
    if crate::wire_v4::V4Envelope::decode(payload).is_ok()
        || crate::wire_v4::V4BatchEnvelope::decode(payload).is_ok()
    {
        return (
            DmContentClassification::protocol("protocol/wire_v4"),
            DmPayloadClass::Ephemeral,
        );
    }
    // Negentropy range reconciliation carrier frames.
    if crate::negentropy_carrier::NegentropySyncPacket::decode_quiet(payload).is_ok() {
        return (
            DmContentClassification::protocol("protocol/negentropy_sync"),
            DmPayloadClass::Ephemeral,
        );
    }
    // #2477: a private per-peer certificate disclosure is identity control
    // traffic consumed by its typed route, never a user DM.
    if x0x_identity::cert_disclosure::decode_disclosure(payload).is_ok() {
        return (
            DmContentClassification::protocol("protocol/cert_disclosure"),
            DmPayloadClass::Ephemeral,
        );
    }
    // Matched on the bare prefix: a malformed knock comes from a stranger, so
    // it must not reach the chat history as text either.
    if crate::connect_requests::is_connect_dm_payload(payload) {
        return (
            DmContentClassification::protocol("protocol/connect_request"),
            DmPayloadClass::Ephemeral,
        );
    }

    if crate::dm::decode_owner_rider_dm_envelope(payload).is_ok() {
        return (
            DmContentClassification::user("chat"),
            DmPayloadClass::Durable(crate::dm::OWNER_RIDER_DM_CONTENT_TYPE),
        );
    }

    if starts_json_object(payload) {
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
    fn a2a_request_and_response_envelopes_are_protocol_ephemeral() {
        for payload in [
            br#"{"x0xBinding":"a2a/1","corrId":"r1","kind":"request","jsonrpc":{"jsonrpc":"2.0","method":"message/send","id":"r1","params":{}}}"#.as_slice(),
            br#"{"x0xBinding":"a2a/1","corrId":"r1","kind":"response","jsonrpc":{"jsonrpc":"2.0","result":{},"id":"r1"}}"#.as_slice(),
            br#"{"x0xBinding":"a2a/1","corrId":"r2","kind":"future-kind","jsonrpc":{}}"#.as_slice(),
        ] {
            assert_eq!(
                classify_dm_content(payload),
                DmContentClassification::protocol("protocol/a2a")
            );
            assert_eq!(classify_dm_payload(payload), DmPayloadClass::Ephemeral);
        }
        // Plain app JSON that merely mentions the kind stays chat.
        let chat = br#"{"kind":"request","text":"hello"}"#.as_slice();
        assert_eq!(
            classify_dm_content(chat),
            DmContentClassification::user("chat")
        );
    }

    #[test]
    fn a2a_stream_and_push_envelopes_are_protocol_ephemeral() {
        for payload in [
            br#"{"x0xBinding":"a2a/1","corrId":"c1","kind":"stream","seq":0,"taskId":"t1","jsonrpc":{"jsonrpc":"2.0","result":{},"id":"c1"}}"#.as_slice(),
            br#"{"x0xBinding":"a2a/1","corrId":"c1","kind":"stream-end","seq":1,"taskId":"t1","jsonrpc":{"jsonrpc":"2.0","result":{"end":true},"id":"c1"}}"#.as_slice(),
            br#"{"x0xBinding":"a2a/1","corrId":"c1","kind":"stream-cancel","taskId":"t1","jsonrpc":{}}"#.as_slice(),
            br#"{"x0xBinding":"a2a/1","corrId":"p1","kind":"push","seq":1,"taskId":"t1","jsonrpc":{}}"#.as_slice(),
            br#"{"x0xBinding":"a2a/1","corrId":"p1","kind":"push-receipt","jsonrpc":{}}"#.as_slice(),
        ] {
            assert_eq!(
                classify_dm_content(payload),
                DmContentClassification::protocol("protocol/a2a")
            );
            assert_eq!(classify_dm_payload(payload), DmPayloadClass::Ephemeral);
        }
    }

    #[test]
    fn leading_json_whitespace_does_not_change_the_class() {
        let a2a = br#"{"x0xBinding":"a2a/1","corrId":"p1","kind":"push","jsonrpc":{}}"#.as_slice();
        for whitespace in [" ", "\t", "\n", "\r", " \n\t\r "] {
            let led = |frame: &[u8]| [whitespace.as_bytes(), frame].concat();

            let payload = led(a2a);
            assert!(crate::a2a::binding::decode_envelope(&payload).is_ok());
            assert_eq!(
                classify_dm_content(&payload),
                DmContentClassification::protocol("protocol/a2a"),
                "{whitespace:?}"
            );
            assert_eq!(classify_dm_payload(&payload), DmPayloadClass::Ephemeral);
            assert!(is_a2a_dm_payload(&payload), "{whitespace:?}");

            let bootstrap = br#"{"message_type":"public_group_bootstrap"}"#.as_slice();
            for frame in [
                br#"{"type":"file-chunk"}"#.as_slice(),
                br#"{"message_type":"treekem_catchup_request"}"#.as_slice(),
                br#"{"event":"member_added","group_id":"g"}"#.as_slice(),
                bootstrap,
                br#"{"note":"plain json chat"}"#.as_slice(),
            ] {
                assert_eq!(
                    classify_dm_detailed(&led(frame)),
                    classify_dm_detailed(frame),
                    "{whitespace:?}"
                );
            }
            assert_eq!(
                classify_dm_content(&[PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX, &led(bootstrap)].concat()),
                DmContentClassification::protocol("protocol/group_meta"),
                "{whitespace:?}"
            );
        }

        // Form feed is ASCII whitespace but not JSON whitespace.
        let form_feed = [b"\x0c".as_slice(), a2a].concat();
        assert!(crate::a2a::binding::decode_envelope(&form_feed).is_err());
        assert!(!is_a2a_dm_payload(&form_feed));
    }

    #[test]
    fn a2a_class_matches_the_consumer_predicate_for_array_payloads() {
        use crate::a2a::binding::{decode_envelope, probe_binding_version, X0X_BINDING_VERSION};

        let object = r#"{"x0xBinding":"a2a/1","corrId":"p1","kind":"push","jsonrpc":{}}"#;
        let envelope_array = r#"["a2a/1","p1","push",1,null,"t1",{"token":"secret"}]"#;
        for (frame, probed, decodes) in [
            (object, Some(X0X_BINDING_VERSION), true),
            (envelope_array, None, true),
            (r#"["a2a/1"]"#, Some(X0X_BINDING_VERSION), false),
            (r#"["a2a/1","p1"]"#, None, false),
            (r#"[["a2a/1"]]"#, None, false),
            ("[]", None, false),
        ] {
            for whitespace in ["", " \n\t\r"] {
                let payload = format!("{whitespace}{frame}").into_bytes();
                assert_eq!(
                    probe_binding_version(&payload).as_deref(),
                    probed,
                    "{whitespace:?}{frame}"
                );
                assert_eq!(
                    decode_envelope(&payload).is_ok(),
                    decodes,
                    "{whitespace:?}{frame}"
                );

                let consumed = probed == Some(X0X_BINDING_VERSION) && decodes;
                let expected = if consumed {
                    (
                        DmContentClassification::protocol(A2A_CONTENT_TYPE),
                        DmPayloadClass::Ephemeral,
                    )
                } else {
                    (
                        DmContentClassification::user("chat"),
                        DmPayloadClass::Durable("text/plain"),
                    )
                };
                assert_eq!(
                    classify_dm_detailed(&payload),
                    expected,
                    "{whitespace:?}{frame}"
                );
                assert_eq!(
                    is_a2a_dm_payload(&payload),
                    consumed,
                    "{whitespace:?}{frame}"
                );
            }
        }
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

    fn build_signed_v2_predecessor_relay_payload(inner_json: &[u8]) -> Vec<u8> {
        let kp = crate::identity::AgentKeypair::generate().expect("kp");
        let ctx = crate::gossip::SigningContext::from_keypair(&kp);
        let topic = "x0x.test.predecessor";
        let mut signable = Vec::new();
        signable.extend_from_slice(b"x0x-msg-v2");
        signable.extend_from_slice(ctx.agent_id.as_bytes());
        signable.extend_from_slice(topic.as_bytes());
        signable.extend_from_slice(inner_json);
        let sig = ctx.sign(&signable).expect("sign v2 pubsub envelope");

        let mut env = Vec::new();
        env.push(0x02);
        env.extend_from_slice(ctx.agent_id.as_bytes());
        env.extend_from_slice(
            &u16::try_from(ctx.public_key_bytes.len())
                .expect("pk len")
                .to_be_bytes(),
        );
        env.extend_from_slice(&ctx.public_key_bytes);
        env.extend_from_slice(&u16::try_from(sig.len()).expect("sig len").to_be_bytes());
        env.extend_from_slice(&sig);
        env.extend_from_slice(&u16::try_from(topic.len()).expect("topic len").to_be_bytes());
        env.extend_from_slice(topic.as_bytes());
        env.extend_from_slice(inner_json);

        let mut out = crate::dm_inbox::GROUP_PREDECESSOR_RELAY_DM_PREFIX.to_vec();
        out.extend_from_slice(&env);
        out
    }

    #[test]
    fn every_production_typed_dm_prefix_has_history_rule() {
        use crate::dm_inbox::PRODUCTION_TYPED_DM_PREFIXES;
        use crate::groups::join_outcome::{JoinRequestOutcome, JoinRequestRefusalReason};
        use crate::identity::{AgentId, AgentKeypair, MachineId, UserKeypair};
        use crate::leaf_protocol::{
            LeafFilterMessage, LeafFilterOp, LeafLightPushMessage, LEAF_FILTER_PREFIX,
            LEAF_LIGHTPUSH_PREFIX,
        };
        use crate::negentropy::{NegentropySession, NegentropyStorage};
        use crate::negentropy_carrier::{
            NegentropyNamespace, NegentropyPacketKind, NegentropySyncPacket, NEGENTROPY_SYNC_PREFIX,
        };
        use crate::revocation::{RevocationRecord, RevokedSubject, ShareGrantRevocation};
        use crate::revocation_push::{encode_grant_revocation_push, GRANT_REVOCATION_PUSH_PREFIX};
        use crate::share_grant::data_read::{
            DataReadOp, DataReadReply, DataReadRequest, DataReadStatus, DataWriteOp,
            DataWriteRequest, DATA_READ_REPLY_DM_PREFIX, DATA_READ_REQUEST_DM_PREFIX,
            DATA_WRITE_REQUEST_DM_PREFIX,
        };
        use crate::share_grant::names::{
            GrantMachineName, GrantNames, ShareGrantV2, SHARE_GRANT_V2_DM_PREFIX,
        };
        use crate::share_grant::{Grantee, ShareCap, ShareGrant, SHARE_GRANT_DM_PREFIX};
        use crate::wire_v4::{
            V4BatchEnvelope, V4BatchInputItem, V4Envelope, WIRE_V4_BATCH_PREFIX,
            WIRE_V4_ENVELOPE_PREFIX,
        };

        let _guard = crate::wire_compat::unknown_variant_test_guard();
        let before_counts = [
            (
                "ExecFrame",
                crate::wire_compat::unknown_variant_count("ExecFrame"),
            ),
            (
                "ShareGrant",
                crate::wire_compat::unknown_variant_count("ShareGrant"),
            ),
            (
                "ShareGrantV2",
                crate::wire_compat::unknown_variant_count("ShareGrantV2"),
            ),
            (
                "NegentropySyncPacket",
                crate::wire_compat::unknown_variant_count("NegentropySyncPacket"),
            ),
            (
                "LeafFilterMessage",
                crate::wire_compat::unknown_variant_count("LeafFilterMessage"),
            ),
            (
                "LeafLightPushMessage",
                crate::wire_compat::unknown_variant_count("LeafLightPushMessage"),
            ),
            (
                "RevocationRecord",
                crate::wire_compat::unknown_variant_count("RevocationRecord"),
            ),
            (
                "GroupPublicMessage",
                crate::wire_compat::unknown_variant_count("GroupPublicMessage"),
            ),
        ];

        let kp = AgentKeypair::generate().expect("agent kp");
        let owner = UserKeypair::generate().expect("owner kp");
        let grant = ShareGrant::sign(
            &owner,
            [0x11; 32],
            Grantee::Agent(kp.agent_id()),
            vec![AgentId([0x22; 32])],
            vec![ShareCap::Dm],
            1_000,
            2_000,
        )
        .expect("sign grant");
        let grant_v1 = grant.to_dm_payload().expect("encode v1 grant");
        let grant_v2 = ShareGrantV2::sign(
            &owner,
            grant.clone(),
            GrantNames {
                owner_name: Some("Alice".to_string()),
                machines: vec![GrantMachineName {
                    machine_id: MachineId([0x22; 32]),
                    machine_name: "Laptop".to_string(),
                }],
            },
        )
        .expect("sign v2 grant")
        .to_dm_payload()
        .expect("encode v2 grant");
        let grant_v3 = crate::share_grant::supersedes::ShareGrantV3 {
            supersedes: crate::share_grant::supersedes::SignedSupersedes::sign(
                &owner, &grant, [0x12; 32],
            )
            .expect("sign link"),
            names: None,
            grant: grant.clone(),
        }
        .to_dm_payload()
        .expect("encode v3 grant");

        let rev_record = RevocationRecord::sign(
            RevokedSubject::ShareGrant(ShareGrantRevocation {
                grant_id: [0x33; 32],
                owner: owner.user_id(),
                grant_expiry: 2_000,
            }),
            owner.public_key(),
            owner.secret_key(),
            1_500,
            None,
        )
        .expect("sign revocation");
        let rev_push = encode_grant_revocation_push(&rev_record).expect("encode rev push");

        let exec_bytes = crate::exec::encode_frame_payload(&crate::exec::ExecFrame::LeaseRenew {
            request_id: crate::exec::ExecRequestId([7; 16]),
        })
        .expect("encode exec");
        let predecessor_bytes = build_signed_v2_predecessor_relay_payload(
            br#"{"event":"join_request_created","group_id":"g","revision":1}"#,
        );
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
        .expect("sign group public");
        let mut group_public = GROUP_PUBLIC_MESSAGE_DM_PREFIX.to_vec();
        group_public.extend_from_slice(&serde_json::to_vec(&pub_msg).expect("json"));

        let mut kv_delta = KV_STORE_DELTA_DM_PREFIX.to_vec();
        kv_delta.extend_from_slice(
            &serde_json::to_vec(&serde_json::json!({
                "store_id": "s",
                "peer_id": saorsa_gossip_types::PeerId::new([1; 32]),
                "delta": crate::kv::KvStoreDelta::new(1),
            }))
            .expect("kv delta"),
        );
        let mut bootstrap = PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX.to_vec();
        bootstrap.extend_from_slice(br#"{"message_type":"public_group_bootstrap","group":{}}"#);

        let join_outcome = JoinRequestOutcome {
            group_id: "g".to_string(),
            request_id: "req-1".to_string(),
            envelope_digest: "aa".repeat(32),
            reason: JoinRequestRefusalReason::Stale,
            head: None,
        }
        .encode()
        .expect("encode join outcome");

        let data_read_req = DataReadRequest {
            request_id: "req-1".to_string(),
            group: "g".to_string(),
            store: "s".to_string(),
            op: DataReadOp::Keys,
            watch: None,
        }
        .encode()
        .expect("encode data read request");
        let data_read_reply = DataReadReply::status("req-1", DataReadStatus::Ok)
            .encode()
            .expect("encode data read reply");
        let data_write_req = DataWriteRequest {
            request_id: "req-2".to_string(),
            group: "g".to_string(),
            store: "s".to_string(),
            op: DataWriteOp::Delete {
                key: "k".to_string(),
            },
            watch: None,
        }
        .encode()
        .expect("encode data write request");

        let v4_env = V4Envelope::seal(&kp, [0x44; 32], 1_700_000_000, b"v4 payload")
            .expect("seal v4")
            .encode()
            .expect("encode v4");
        let v4_batch = V4BatchEnvelope::seal(
            &kp,
            1_700_000_000,
            &[V4BatchInputItem {
                topic_id: [0x55; 32],
                item_created_at_secs: 1_700_000_000,
                payload: b"batch item",
            }],
        )
        .expect("seal v4 batch")
        .encode()
        .expect("encode v4 batch");

        let mut neg_session =
            NegentropySession::new_initiator(NegentropyStorage::from_items(Vec::new()), 4096)
                .expect("negentropy session");
        let neg_sync = NegentropySyncPacket {
            session_id: [0x66; 16],
            namespace: NegentropyNamespace::DirectoryCards,
            kind: NegentropyPacketKind::Request,
            frame: neg_session.initiate().expect("negentropy initiate"),
        }
        .encode()
        .expect("encode negentropy sync");

        let leaf_filter = LeafFilterMessage::Request {
            request_id: 1,
            op: LeafFilterOp::Ping,
        }
        .encode()
        .expect("encode leaf filter");
        let leaf_lightpush = LeafLightPushMessage::Request {
            request_id: 2,
            topic: "t".to_string(),
            payload: b"leaf publish".to_vec(),
        }
        .encode()
        .expect("encode leaf lightpush");
        let cert_disclosure = x0x_identity::cert_disclosure::encode_disclosure(
            &x0x_identity::cert_disclosure::CertDisclosureV1 {
                user_id: [1; 32],
                certificate: vec![2; 64],
                audience: [3; 32],
                disclosed_at_ms: 1,
                agent_signature: vec![4; x0x_identity::cert_disclosure::CERT_DISCLOSURE_SIG_BYTES],
            },
        )
        .expect("encode cert disclosure");

        let mut gui_req = crate::gui::remote::SHOW_REQUEST_PREFIX.to_vec();
        gui_req.extend_from_slice(&[1, 2, 3]);
        let mut gui_res = crate::gui::remote::SHOW_RESULT_PREFIX.to_vec();
        gui_res.extend_from_slice(&[1, 2, 3]);
        let mut gui_act = crate::gui::remote::ACTIVITY_PREFIX.to_vec();
        gui_act.extend_from_slice(&[1, 2, 3]);

        // Table covering every entry in PRODUCTION_TYPED_DM_PREFIXES:
        // (prefix, valid_wire_payload, expected_content_type, is_decode_gated)
        let cases: Vec<(&[u8], Vec<u8>, &str, bool)> = vec![
            (
                crate::exec::EXEC_DM_PREFIX,
                exec_bytes,
                "protocol/exec",
                true,
            ),
            (
                crate::dm_inbox::GROUP_PREDECESSOR_RELAY_DM_PREFIX,
                predecessor_bytes,
                "protocol/predecessor_relay",
                true,
            ),
            (
                SHARE_GRANT_DM_PREFIX,
                grant_v1,
                "protocol/share_grant",
                true,
            ),
            (
                SHARE_GRANT_V2_DM_PREFIX,
                grant_v2,
                "protocol/share_grant",
                true,
            ),
            (
                crate::share_grant::supersedes::SHARE_GRANT_V3_DM_PREFIX,
                grant_v3,
                "protocol/share_grant",
                true,
            ),
            (
                GROUP_PUBLIC_MESSAGE_DM_PREFIX,
                group_public,
                "protocol/group_public",
                true,
            ),
            (
                KV_STORE_DELTA_DM_PREFIX,
                kv_delta,
                "protocol/kv_delta",
                true,
            ),
            (
                PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX,
                bootstrap,
                "protocol/group_meta",
                true,
            ),
            (
                crate::gui::remote::SHOW_REQUEST_PREFIX,
                gui_req,
                "protocol/gui_remote",
                false,
            ),
            (
                crate::gui::remote::SHOW_RESULT_PREFIX,
                gui_res,
                "protocol/gui_remote",
                false,
            ),
            (
                crate::gui::remote::ACTIVITY_PREFIX,
                gui_act,
                "protocol/gui_remote",
                false,
            ),
            (
                GRANT_REVOCATION_PUSH_PREFIX,
                rev_push,
                "protocol/grant_revocation",
                true,
            ),
            (
                crate::groups::join_outcome::JOIN_REQUEST_OUTCOME_DM_PREFIX,
                join_outcome,
                "protocol/join_outcome",
                true,
            ),
            (
                DATA_READ_REQUEST_DM_PREFIX,
                data_read_req,
                "protocol/data_access",
                true,
            ),
            (
                DATA_READ_REPLY_DM_PREFIX,
                data_read_reply,
                "protocol/data_access",
                true,
            ),
            (
                DATA_WRITE_REQUEST_DM_PREFIX,
                data_write_req,
                "protocol/data_access",
                true,
            ),
            (WIRE_V4_ENVELOPE_PREFIX, v4_env, "protocol/wire_v4", true),
            (WIRE_V4_BATCH_PREFIX, v4_batch, "protocol/wire_v4", true),
            (
                NEGENTROPY_SYNC_PREFIX,
                neg_sync,
                "protocol/negentropy_sync",
                true,
            ),
            (LEAF_FILTER_PREFIX, leaf_filter, "protocol/leaf", true),
            (LEAF_LIGHTPUSH_PREFIX, leaf_lightpush, "protocol/leaf", true),
            (
                x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX,
                cert_disclosure,
                "protocol/cert_disclosure",
                true,
            ),
            (
                crate::connect_requests::CONNECT_REQUEST_DM_PREFIX,
                crate::connect_requests::CONNECT_REQUEST_DM_PREFIX.to_vec(),
                "protocol/connect_request",
                false,
            ),
            (
                crate::connect_requests::CONNECT_ACCEPT_DM_PREFIX,
                crate::connect_requests::CONNECT_ACCEPT_DM_PREFIX.to_vec(),
                "protocol/connect_request",
                false,
            ),
            (
                crate::typing::TYPING_DM_PREFIX,
                crate::typing::encode_typing(true),
                "protocol/typing",
                false,
            ),
        ];

        for prefix in PRODUCTION_TYPED_DM_PREFIXES {
            assert!(
                cases.iter().any(|(p, _, _, _)| *p == prefix),
                "PRODUCTION_TYPED_DM_PREFIXES entry {:?} has no history rule test case",
                String::from_utf8_lossy(prefix)
            );
        }
        assert_eq!(cases.len(), PRODUCTION_TYPED_DM_PREFIXES.len());
        for (i, (p, _, _, _)) in cases.iter().enumerate() {
            assert!(
                !cases[i + 1..].iter().any(|(q, _, _, _)| q == p),
                "duplicate prefix in cases: {:?}",
                String::from_utf8_lossy(p)
            );
        }

        for (prefix, valid_payload, expected_ct, is_decode_gated) in &cases {
            assert!(
                valid_payload.starts_with(prefix),
                "fixture for {expected_ct} does not start with expected prefix"
            );
            assert_eq!(
                classify_dm_payload(valid_payload),
                DmPayloadClass::Ephemeral,
                "valid frame for {:?} must be Ephemeral",
                String::from_utf8_lossy(prefix)
            );
            assert_eq!(
                classify_dm_content(valid_payload),
                DmContentClassification::protocol(expected_ct),
                "valid frame for {:?} must be {expected_ct}",
                String::from_utf8_lossy(prefix)
            );
            if *is_decode_gated {
                let mut collision = prefix.to_vec();
                collision.extend_from_slice(b" ordinary message");
                assert_eq!(
                    classify_dm_payload(&collision),
                    DmPayloadClass::Durable("text/plain"),
                    "prefix collision for {:?} must remain Durable",
                    String::from_utf8_lossy(prefix)
                );
                assert_eq!(
                    classify_dm_content(&collision),
                    DmContentClassification::user("chat"),
                    "prefix collision for {:?} must remain user chat",
                    String::from_utf8_lossy(prefix)
                );
            }
        }

        // A signed predecessor relay carrying a non-join_request_created event
        // is not claimed as protocol/predecessor_relay; the signed V2 pubsub
        // envelope is raw binary, so it stays Durable("application/octet-stream").
        let wrong_predecessor = build_signed_v2_predecessor_relay_payload(
            br#"{"event":"member_added","group_id":"g","revision":1}"#,
        );
        assert!(
            std::str::from_utf8(&wrong_predecessor).is_err(),
            "signed V2 pubsub envelope carries binary key/signature bytes"
        );
        assert_eq!(
            classify_dm_payload(&wrong_predecessor),
            DmPayloadClass::Durable("application/octet-stream")
        );
        assert_eq!(
            classify_dm_content(&wrong_predecessor),
            DmContentClassification::user("binary")
        );

        // A grant-revocation-prefixed record whose subject is not ShareGrant
        // is refused by decode_grant_revocation_push and stays Durable.
        let non_grant_rev = RevocationRecord::sign(
            RevokedSubject::Agent(AgentId([0x77; 32])),
            owner.public_key(),
            owner.secret_key(),
            1_500,
            None,
        )
        .expect("sign agent revocation");
        let mut wrong_rev_push = GRANT_REVOCATION_PUSH_PREFIX.to_vec();
        wrong_rev_push.extend_from_slice(&bincode::serialize(&non_grant_rev).expect("bincode"));
        assert_eq!(
            classify_dm_payload(&wrong_rev_push),
            DmPayloadClass::Durable("application/octet-stream")
        );

        for (wire_type, before) in before_counts {
            assert_eq!(
                crate::wire_compat::unknown_variant_count(wire_type),
                before,
                "history classification must not increment wire_compat counter for {wire_type}"
            );
        }
    }

    #[test]
    fn typed_dm_unknown_variant_probes_are_quiet() {
        use crate::identity::{AgentId, MachineId, UserId, UserKeypair};
        use crate::share_grant::names::{
            GrantMachineName, GrantNames, ShareGrantV2, SHARE_GRANT_V2_DM_PREFIX,
        };
        use crate::share_grant::{Grantee, ShareCap, ShareGrant, SHARE_GRANT_DM_PREFIX};

        let _guard = crate::wire_compat::unknown_variant_test_guard();
        let before_exec = crate::wire_compat::unknown_variant_count("ExecFrame");
        let before_grant = crate::wire_compat::unknown_variant_count("ShareGrant");
        let before_grant_v2 = crate::wire_compat::unknown_variant_count("ShareGrantV2");
        let before_neg = crate::wire_compat::unknown_variant_count("NegentropySyncPacket");

        let mut exec_unknown = crate::exec::protocol::EXEC_DM_PREFIX.to_vec();
        exec_unknown.extend_from_slice(&0xfeed_u32.to_le_bytes());
        for probe in [
            &b"x0x-exec-v1\0 ordinary message"[..],
            exec_unknown.as_slice(),
        ] {
            assert_ne!(classify_dm_payload(probe), DmPayloadClass::Ephemeral);
            assert!(!classify_dm_content(probe).is_protocol);
        }

        let grant = ShareGrant {
            grant_id: [1; 32],
            owner: UserId([2; 32]),
            owner_public_key: Vec::new(),
            grantee: Grantee::User(UserId([3; 32])),
            agents: vec![AgentId([4; 32])],
            caps: [ShareCap::Dm].into_iter().collect(),
            not_before: 1,
            expiry: 2,
            signature: Vec::new(),
        };
        let mut v1_unknown = grant.to_dm_payload().expect("encode v1 grant");
        let v1_grantee_tag = SHARE_GRANT_DM_PREFIX.len() + 32 + 32 + 8;
        v1_unknown[v1_grantee_tag..v1_grantee_tag + 4].copy_from_slice(&0xfeed_u32.to_le_bytes());
        assert_ne!(classify_dm_payload(&v1_unknown), DmPayloadClass::Ephemeral);
        assert!(!classify_dm_content(&v1_unknown).is_protocol);

        let owner = UserKeypair::generate().expect("owner");
        let v2_wrap = ShareGrantV2 {
            grant: ShareGrant {
                owner: owner.user_id(),
                ..grant
            },
            names: GrantNames {
                owner_name: Some("Alice".to_string()),
                machines: vec![GrantMachineName {
                    machine_id: MachineId([5; 32]),
                    machine_name: "Box".to_string(),
                }],
            },
            names_signature: Vec::new(),
        };
        let mut v2_unknown = v2_wrap.to_dm_payload().expect("encode v2 grant");
        let v2_grantee_tag = SHARE_GRANT_V2_DM_PREFIX.len() + 32 + 32 + 8;
        v2_unknown[v2_grantee_tag..v2_grantee_tag + 4].copy_from_slice(&0xfeed_u32.to_le_bytes());
        assert_ne!(classify_dm_payload(&v2_unknown), DmPayloadClass::Ephemeral);
        assert!(!classify_dm_content(&v2_unknown).is_protocol);

        let mut neg_unknown_ns = b"X0XNS1\x01".to_vec();
        neg_unknown_ns.extend_from_slice(&[0u8; 16]);
        neg_unknown_ns.push(0x63);
        for probe in [
            &b"X0XNS1 hello"[..],
            &b"X0XNS1\x02\x00"[..],
            neg_unknown_ns.as_slice(),
        ] {
            assert_ne!(classify_dm_payload(probe), DmPayloadClass::Ephemeral);
            assert!(!classify_dm_content(probe).is_protocol);
        }

        assert_eq!(
            crate::wire_compat::unknown_variant_count("ExecFrame"),
            before_exec
        );
        assert_eq!(
            crate::wire_compat::unknown_variant_count("ShareGrant"),
            before_grant
        );
        assert_eq!(
            crate::wire_compat::unknown_variant_count("ShareGrantV2"),
            before_grant_v2
        );
        assert_eq!(
            crate::wire_compat::unknown_variant_count("NegentropySyncPacket"),
            before_neg
        );
    }
}
