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

/// JSON `"type"` tag values that are protocol plumbing (never recorded):
/// file-transfer chunk traffic plus the `WelcomeBlobMessage` /
/// `JoinResultMessage` snake_case variant tags.
const EPHEMERAL_TYPE_TAGS: &[&str] = &[
    "file-chunk",
    "file-chunk-ack",
    "file-control-ack",
    "fetch_request",
    "offer",
    "chunk",
    "chunk_ack",
    "complete",
    "result",
];

/// JSON `"type"` tag values recorded as the durable record of a transfer.
const DURABLE_FILE_TAGS: &[&str] = &["file-offer", "file-accept", "file-reject", "file-complete"];

/// `"message_type"` values for TreeKEM catch-up anti-entropy frames:
/// requests, responses, and the #1657 typed refusal that answers a
/// request from a revoked device. All are plumbing on the catch-up
/// lane, never DM history.
const EPHEMERAL_MESSAGE_TYPES: &[&str] = &[
    "treekem_catchup_request",
    "treekem_catchup_response",
    "treekem_catchup_refusal",
];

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
    type_tag: Option<String>,
    message_type: Option<String>,
    event: Option<String>,
    jsonrpc: Option<String>,
}

/// Classify a decrypted DM payload per the ADR-0023 §4 taxonomy.
///
/// Unrecognized payloads default to Durable — an unknown shape is user
/// communication until a protocol family claims it explicitly.
#[must_use]
pub fn classify_dm_payload(payload: &[u8]) -> DmPayloadClass {
    // ADR 0083 §6: gui-show typed DMs are daemon plumbing. They are not
    // inbox messages and they are not history.
    if payload.starts_with(crate::gui::remote::SHOW_REQUEST_PREFIX)
        || payload.starts_with(crate::gui::remote::SHOW_RESULT_PREFIX)
        || payload.starts_with(crate::gui::remote::ACTIVITY_PREFIX)
    {
        return DmPayloadClass::Ephemeral;
    }

    // Typed byte-prefix frames: plumbing families with their own durable
    // surfaces (group ingest, KV store, exec audit log, card import).
    if payload
        .strip_prefix(GROUP_PUBLIC_MESSAGE_DM_PREFIX)
        .is_some_and(|bytes| crate::groups::GroupPublicMessage::decode_wire(bytes).is_ok())
        || payload
            .strip_prefix(KV_STORE_DELTA_DM_PREFIX)
            .is_some_and(|bytes| {
                // #1041: the payload is bincode; a legacy r1 JSON
                // payload stays recognized.
                bincode::deserialize::<crate::kv::KvStoreDirectDelta>(bytes).is_ok()
                    || serde_json::from_slice::<crate::kv::KvStoreDirectDelta>(bytes).is_ok()
            })
        || crate::exec::protocol::decode_frame_payload(payload).is_ok()
        || payload.starts_with(LTC_CARD_FRAME_PREFIX)
        || payload.starts_with(VOICE_SIGNALING_DM_PREFIX)
        // ADR 0110 §4: S4 hand-off and crypto-only exclusion frames (`X0XCE1`
        // and `X0XCE2`, #2196) are protocol traffic. Only a frame that decodes
        // is claimed, so a user message that starts with the prefix stays
        // history.
        || crate::groups::eviction::decode_handoff(payload).is_ok()
        || crate::groups::crypto_exclusion::decode_any_frame(payload).is_ok()
        // ADR 0109 §5: S3 attestation requests and responses, likewise.
        || crate::groups::recovery::decode_message(payload).is_ok()
        || crate::groups::cert_rebind::decode_frame(payload).is_ok()
        || crate::groups::owner_recovery::decode_frame(payload).is_ok()
        || crate::groups::key_republish::decode_frame(payload).is_ok()
    {
        return DmPayloadClass::Ephemeral;
    }

    if payload.first() == Some(&b'{') {
        if let Ok(probe) = serde_json::from_slice::<Probe>(payload) {
            if let Some(tag) = probe.type_tag.as_deref() {
                if EPHEMERAL_TYPE_TAGS.contains(&tag) {
                    return DmPayloadClass::Ephemeral;
                }
                if DURABLE_FILE_TAGS.contains(&tag) {
                    return DmPayloadClass::Durable("application/json");
                }
            }
            if let Some(mt) = probe.message_type.as_deref() {
                if EPHEMERAL_MESSAGE_TYPES.contains(&mt) {
                    return DmPayloadClass::Ephemeral;
                }
            }
            // Named-group metadata events are tagged `"event": "<kind>"`
            // (serde tag on `NamedGroupMetadataEvent`); their durable effect
            // lives in the group state chain.
            if probe.event.is_some() {
                return DmPayloadClass::Ephemeral;
            }
            // a2a JSON-RPC task traffic: the ADR's "agents need memory" case.
            if probe.jsonrpc.is_some() {
                return DmPayloadClass::Durable("application/json");
            }
            return DmPayloadClass::Durable("application/json");
        }
    }

    classify_ordinary_dm_payload(payload)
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
        for tag in EPHEMERAL_TYPE_TAGS {
            let payload = format!("{{\"type\":\"{tag}\",\"x\":1}}");
            assert_eq!(
                classify_dm_payload(payload.as_bytes()),
                DmPayloadClass::Ephemeral,
                "tag {tag} must be ephemeral"
            );
        }
        for tag in DURABLE_FILE_TAGS {
            let payload = format!("{{\"type\":\"{tag}\",\"x\":1}}");
            assert_eq!(
                classify_dm_payload(payload.as_bytes()),
                DmPayloadClass::Durable("application/json"),
                "tag {tag} must be durable"
            );
        }
    }

    #[test]
    fn catchup_and_metadata_events_are_ephemeral() {
        assert_eq!(
            classify_dm_payload(br#"{"message_type":"treekem_catchup_request","group_id":"g"}"#),
            DmPayloadClass::Ephemeral
        );
        assert_eq!(
            classify_dm_payload(br#"{"message_type":"treekem_catchup_response","group_id":"g"}"#),
            DmPayloadClass::Ephemeral
        );
        assert_eq!(
            classify_dm_payload(br#"{"event":"member_added","group_id":"g","revision":1}"#),
            DmPayloadClass::Ephemeral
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
            classify_dm_payload(b"hello over x0x"),
            DmPayloadClass::Durable("text/plain")
        );
        assert_eq!(
            classify_dm_payload(&[0u8, 159, 146, 150]),
            DmPayloadClass::Durable("application/octet-stream")
        );
        assert_eq!(
            classify_dm_payload(br#"{"note":"plain json chat"}"#),
            DmPayloadClass::Durable("application/json")
        );
    }
}
