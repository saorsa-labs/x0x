//! ADR-0023 Phase-2 wiring tests: the §4 taxonomy deny-set (payload-shape
//! classification at the DM wiring point) plus the restart-survival proof.
//!
//! The classification tests run everywhere. The restart-survival test is
//! `#[ignore]` — it boots real x0xd daemons via the shared cluster harness.
//! Run with: cargo nextest run --test history_wiring -- --ignored
//! Before running: cargo build --release --bin x0xd

use x0x::history::classify::{classify_dm_payload, DmPayloadClass};
use x0x::history::store::Store;
use x0x::history::{Direction, Scope};

#[path = "harness/src/cluster.rs"]
mod cluster;

/// Helper to build a real signed V2 pubsub predecessor-relay DM payload.
fn build_predecessor_relay_payload() -> Vec<u8> {
    let kp = x0x::identity::AgentKeypair::generate().expect("generate predecessor author");
    let ctx = x0x::gossip::SigningContext::from_keypair(&kp);
    let topic = "x0x.test.predecessor";
    let inner = br#"{"event":"join_request_created","group_id":"g","revision":1}"#;
    let mut signable = Vec::new();
    signable.extend_from_slice(b"x0x-msg-v2");
    signable.extend_from_slice(ctx.agent_id.as_bytes());
    signable.extend_from_slice(topic.as_bytes());
    signable.extend_from_slice(inner);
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
    env.extend_from_slice(inner);

    let mut out = x0x::dm_inbox::GROUP_PREDECESSOR_RELAY_DM_PREFIX.to_vec();
    out.extend_from_slice(&env);
    out
}

/// The Ephemeral DM payload families from the §4 table, constructed with
/// their real wire shapes. None of these may ever produce a history row.
fn ephemeral_family_payloads() -> Vec<(&'static str, Vec<u8>)> {
    let chunk = serde_json::to_vec(&x0x::files::FileMessage::Chunk(x0x::files::FileChunk {
        transfer_id: "t1".into(),
        sequence: 0,
        data: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            vec![0u8; 32 * 1024],
        ),
    }))
    .expect("serialize file chunk");
    let chunk_ack = serde_json::to_vec(&x0x::files::FileMessage::ChunkAck {
        transfer_id: "t1".into(),
        sequence: 0,
    })
    .expect("serialize chunk ack");
    let control_ack = serde_json::to_vec(&x0x::files::FileMessage::ControlAck {
        transfer_id: "t1".into(),
        op: "offer".into(),
    })
    .expect("serialize control ack");

    let keypair = x0x::identity::AgentKeypair::generate().expect("generate group author");
    let group_message = x0x::groups::GroupPublicMessage::sign(
        "g".into(),
        "state-hash".into(),
        1,
        &keypair,
        None,
        x0x::groups::GroupPublicMessageKind::Chat,
        "hello group".into(),
        1_000,
        None,
        None,
        None,
    )
    .expect("sign group public message");
    let mut group_public = x0x::history::classify::GROUP_PUBLIC_MESSAGE_DM_PREFIX.to_vec();
    group_public.extend_from_slice(
        &serde_json::to_vec(&group_message).expect("serialize group public message"),
    );
    let mut kv_delta = b"X0X-KV-DELTA-V1\n".to_vec();
    kv_delta.extend_from_slice(
        &serde_json::to_vec(&serde_json::json!({
            "store_id": "store-1",
            "peer_id": saorsa_gossip_types::PeerId::new([9; 32]),
            "delta": x0x::kv::KvStoreDelta::new(42),
        }))
        .expect("serialize KV delta"),
    );
    let mut ltc_card = b"X0X-LTC-CARD-V1\n".to_vec();
    ltc_card.extend_from_slice(b"frame");
    let exec = x0x::exec::encode_frame_payload(&x0x::exec::ExecFrame::LeaseRenew {
        request_id: x0x::exec::ExecRequestId([7; 16]),
    })
    .expect("encode exec frame");
    let mut voice_sig = x0x::history::classify::VOICE_SIGNALING_DM_PREFIX.to_vec();
    voice_sig.extend_from_slice(br#"{"type":"connection_ready","session_id":"call-1"}"#);
    let mut public_group_bootstrap_v2 =
        x0x::history::classify::PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX.to_vec();
    public_group_bootstrap_v2
        .extend_from_slice(br#"{"message_type":"public_group_bootstrap","group":{}}"#);
    let leaf_filter_request = x0x::leaf_protocol::LeafFilterMessage::Request {
        request_id: 1,
        op: x0x::leaf_protocol::LeafFilterOp::Subscribe {
            topics: vec![[7; 32]],
            lease_secs: 300,
        },
    }
    .encode()
    .expect("encode leaf filter request");
    let leaf_filter_response = x0x::leaf_protocol::LeafFilterMessage::Response {
        request_id: 1,
        status: x0x::leaf_protocol::LeafFilterStatus::Accepted,
        active_topic_count: 1,
        lease_secs: 300,
    }
    .encode()
    .expect("encode leaf filter response");
    let leaf_filter_push = x0x::leaf_protocol::LeafFilterMessage::Push {
        topic_id: [7; 32],
        payload: b"a topic message a relay forwards".to_vec(),
    }
    .encode()
    .expect("encode leaf filter push");
    let leaf_lightpush_request = x0x::leaf_protocol::LeafLightPushMessage::Request {
        request_id: 2,
        topic: "t".into(),
        payload: b"a topic message a leaf publishes".to_vec(),
    }
    .encode()
    .expect("encode leaf lightpush request");
    let leaf_lightpush_response = x0x::leaf_protocol::LeafLightPushMessage::Response {
        request_id: 2,
        status: x0x::leaf_protocol::LeafLightPushStatus::Accepted,
    }
    .encode()
    .expect("encode leaf lightpush response");

    let predecessor_relay = build_predecessor_relay_payload();
    let owner = x0x::identity::UserKeypair::generate().expect("generate grant owner");
    let share_grant = x0x::share_grant::ShareGrant::sign(
        &owner,
        [0x11; 32],
        x0x::share_grant::Grantee::Agent(keypair.agent_id()),
        vec![x0x::identity::AgentId([0x22; 32])],
        vec![x0x::share_grant::ShareCap::Dm],
        1_000,
        2_000,
    )
    .expect("sign share grant v1");
    let share_grant_v1 = share_grant.to_dm_payload().expect("encode share grant v1");
    let share_grant_v2 = x0x::share_grant::names::ShareGrantV2::sign(
        &owner,
        share_grant,
        x0x::share_grant::names::GrantNames {
            owner_name: Some("Alice".into()),
            machines: vec![x0x::share_grant::names::GrantMachineName {
                machine_id: x0x::identity::MachineId([0x22; 32]),
                machine_name: "Workstation".into(),
            }],
        },
    )
    .expect("sign share grant v2")
    .to_dm_payload()
    .expect("encode share grant v2");

    let rev_record = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::ShareGrant(x0x::revocation::ShareGrantRevocation {
            grant_id: [0x33; 32],
            owner: owner.user_id(),
            grant_expiry: 2_000,
        }),
        owner.public_key(),
        owner.secret_key(),
        1_500,
        None,
    )
    .expect("sign grant revocation");
    let grant_revocation_push = x0x::revocation_push::encode_grant_revocation_push(&rev_record)
        .expect("encode grant revocation push");

    let join_request_outcome = x0x::groups::join_outcome::JoinRequestOutcome {
        group_id: "g".into(),
        request_id: "req-1".into(),
        envelope_digest: "aa".repeat(32),
        reason: x0x::groups::join_outcome::JoinRequestRefusalReason::Stale,
        head: None,
    }
    .encode()
    .expect("encode join request outcome");

    let data_read_request = x0x::share_grant::data_read::DataReadRequest {
        request_id: "req-1".into(),
        group: "g".into(),
        store: "s".into(),
        op: x0x::share_grant::data_read::DataReadOp::Keys,
        watch: None,
    }
    .encode()
    .expect("encode data read request");
    let data_read_reply = x0x::share_grant::data_read::DataReadReply::status(
        "req-1",
        x0x::share_grant::data_read::DataReadStatus::Ok,
    )
    .encode()
    .expect("encode data read reply");
    let data_write_request = x0x::share_grant::data_read::DataWriteRequest {
        request_id: "req-2".into(),
        group: "g".into(),
        store: "s".into(),
        op: x0x::share_grant::data_read::DataWriteOp::Delete { key: "k".into() },
        watch: None,
    }
    .encode()
    .expect("encode data write request");
    let data_changed_notice = x0x::share_grant::data_read::DataChangedNotice {
        kind: x0x::share_grant::data_read::DataChangedKind::DataChanged,
        grant_id: "11".repeat(32),
        group_id: "g".into(),
        store_id: "s".into(),
        revision: 1,
    }
    .encode()
    .expect("encode data changed notice");

    let wire_v4_envelope =
        x0x::wire_v4::V4Envelope::seal(&keypair, [0x44; 32], 1_700_000_000, b"v4 payload")
            .expect("seal v4 envelope")
            .encode()
            .expect("encode v4 envelope");
    let wire_v4_batch = x0x::wire_v4::V4BatchEnvelope::seal(
        &keypair,
        1_700_000_000,
        &[x0x::wire_v4::V4BatchInputItem {
            topic_id: [0x55; 32],
            item_created_at_secs: 1_700_000_000,
            payload: b"batch item",
        }],
    )
    .expect("seal v4 batch")
    .encode()
    .expect("encode v4 batch");

    let mut neg_session = x0x::negentropy::NegentropySession::new_initiator(
        x0x::negentropy::NegentropyStorage::from_items(Vec::new()),
        4096,
    )
    .expect("negentropy session");
    let negentropy_sync_request = x0x::negentropy_carrier::NegentropySyncPacket {
        session_id: [0x66; 16],
        namespace: x0x::negentropy_carrier::NegentropyNamespace::DirectoryCards,
        kind: x0x::negentropy_carrier::NegentropyPacketKind::Request,
        frame: neg_session.initiate().expect("negentropy initiate"),
    }
    .encode()
    .expect("encode negentropy request");
    let negentropy_sync_close = x0x::negentropy_carrier::NegentropySyncPacket {
        session_id: [0x66; 16],
        namespace: x0x::negentropy_carrier::NegentropyNamespace::DirectoryCards,
        kind: x0x::negentropy_carrier::NegentropyPacketKind::Close,
        frame: Vec::new(),
    }
    .encode()
    .expect("encode negentropy close");

    let mut gui_show_request = x0x::gui::remote::SHOW_REQUEST_PREFIX.to_vec();
    gui_show_request.extend_from_slice(&[1, 2, 3]);
    let mut gui_show_result = x0x::gui::remote::SHOW_RESULT_PREFIX.to_vec();
    gui_show_result.extend_from_slice(&[1, 2, 3]);
    let mut gui_activity = x0x::gui::remote::ACTIVITY_PREFIX.to_vec();
    gui_activity.extend_from_slice(&[1, 2, 3]);

    vec![
        ("file-chunk", chunk),
        ("file-chunk-ack", chunk_ack),
        ("file-control-ack", control_ack),
        (
            "control-blob-ref",
            br#"{"type":"control_blob_ref","reference":{"kind":"named_group_event","group_id":"g","source":"s","recipient":"r","digest":"d","byte_len":1}}"#
                .to_vec(),
        ),
        (
            "control-blob-fetch",
            br#"{"type":"control_blob_fetch","reference":{"kind":"named_group_event","group_id":"g","source":"s","recipient":"r","digest":"d","byte_len":1},"sequence":0}"#
                .to_vec(),
        ),
        (
            "control-blob-chunk",
            br#"{"type":"control_blob_chunk","reference":{"kind":"named_group_event","group_id":"g","source":"s","recipient":"r","digest":"d","byte_len":1},"sequence":0,"data_b64":"AA=="}"#
                .to_vec(),
        ),
        (
            "control-blob-release",
            br#"{"type":"control_blob_release","reference":{"kind":"named_group_event","group_id":"g","source":"s","recipient":"r","digest":"d","byte_len":1}}"#
                .to_vec(),
        ),
        (
            "welcome-blob-chunk",
            br#"{"type":"chunk","group_id":"g","welcome_id":"w","index":0,"data_b64":"AAAA"}"#
                .to_vec(),
        ),
        (
            "welcome-blob-offer",
            br#"{"type":"offer","group_id":"g","welcome_id":"w","byte_len":1,"chunk_size":1,"total_chunks":1,"blake3_hex":"00"}"#
                .to_vec(),
        ),
        (
            "join-result-fetch",
            br#"{"type":"fetch_request","group_id":"g","member_agent_id":"m"}"#.to_vec(),
        ),
        (
            "join-result-refused",
            br#"{"type":"refused","receipt":{"group_id":"g"}}"#.to_vec(),
        ),
        (
            "join-result-pending",
            br#"{"type":"pending","notice":{"group_id":"g"}}"#.to_vec(),
        ),
        (
            "join-result-base-roster-fetch",
            br#"{"type":"base_roster_fetch","group_id":"g","member_agent_id":"m","roster_root":"r","secret_hash":"s"}"#
                .to_vec(),
        ),
        (
            "join-result-base-roster",
            br#"{"type":"base_roster","group_id":"g","roster_root":"r","roster":{}}"#.to_vec(),
        ),
        (
            "join-result-base-roster-chunk",
            br#"{"type":"base_roster_chunk","group_id":"g","roster_root":"r","chunk_index":0,"total_chunks":1,"entries":{}}"#
                .to_vec(),
        ),
        (
            "join-result-base-roster-unavailable",
            br#"{"type":"base_roster_unavailable","group_id":"g","roster_root":"r"}"#.to_vec(),
        ),
        (
            "join-result-open-join-request",
            br#"{"type":"open_join_request","group_id":"g","member_agent_id":"m"}"#.to_vec(),
        ),
        (
            "treekem-catchup-request",
            br#"{"message_type":"treekem_catchup_request","group_id":"g","requester_agent_id":"r","from_revision":0,"from_treekem_epoch":0,"current_state_hash":"h","missing_prev_state_hash":null,"limit":8}"#
                .to_vec(),
        ),
        (
            "treekem-catchup-response",
            br#"{"message_type":"treekem_catchup_response","group_id":"g","events":[],"truncated":false}"#
                .to_vec(),
        ),
        (
            "treekem-catchup-refusal",
            br#"{"message_type":"treekem_catchup_refusal","group_id":"g","reason":"revoked"}"#
                .to_vec(),
        ),
        (
            "public-group-bootstrap-legacy",
            br#"{"message_type":"public_group_bootstrap","group":{}}"#.to_vec(),
        ),
        ("public-group-bootstrap-v2", public_group_bootstrap_v2),
        (
            "report-bundle",
            br#"{"schema":"x0x-report-bundle","version":1,"created_unix":1}"#.to_vec(),
        ),
        (
            "named-group-metadata-event",
            br#"{"event":"member_added","group_id":"g","revision":1,"actor":"a","agent_id":"b"}"#
                .to_vec(),
        ),
        ("group-public-dm-frame", group_public),
        ("kv-delta-dm-frame", kv_delta),
        ("ltc-card-frame", ltc_card),
        ("exec-frame", exec),
        ("voice-signaling-frame", voice_sig),
        ("leaf-filter-request", leaf_filter_request),
        ("leaf-filter-response", leaf_filter_response),
        ("leaf-filter-push", leaf_filter_push),
        ("leaf-lightpush-request", leaf_lightpush_request),
        ("leaf-lightpush-response", leaf_lightpush_response),
        ("predecessor-relay", predecessor_relay),
        ("share-grant-v1", share_grant_v1),
        ("share-grant-v2", share_grant_v2),
        ("grant-revocation-push", grant_revocation_push),
        ("join-request-outcome", join_request_outcome),
        ("data-read-request", data_read_request),
        ("data-read-reply", data_read_reply),
        ("data-write-request", data_write_request),
        ("data-changed-notice", data_changed_notice),
        ("wire-v4-envelope", wire_v4_envelope),
        ("wire-v4-batch", wire_v4_batch),
        ("negentropy-sync-request", negentropy_sync_request),
        ("negentropy-sync-close", negentropy_sync_close),
        ("gui-remote-show-request", gui_show_request),
        ("gui-remote-show-result", gui_show_result),
        ("gui-remote-activity", gui_activity),
    ]
}

/// §4 deny-test: every Ephemeral payload family classifies Ephemeral at the
/// DM wiring point — by payload shape, not topic — so the store never sees
/// them. This is the test that fails if a new plumbing family is added to
/// the DM plane without a taxonomy decision.
#[test]
fn ephemeral_dm_families_are_never_recorded() {
    for (name, payload) in ephemeral_family_payloads() {
        assert_eq!(
            classify_dm_payload(&payload),
            DmPayloadClass::Ephemeral,
            "family `{name}` must classify Ephemeral"
        );
    }
}

/// Positive side of the taxonomy: user communication and durable
/// file-transfer records classify Durable.
#[test]
fn durable_dm_families_are_recorded() {
    let offer = serde_json::to_vec(&x0x::files::FileMessage::Offer(x0x::files::FileOffer {
        transfer_id: "t1".into(),
        filename: "a.txt".into(),
        size: 1,
        sha256: "00".into(),
        chunk_size: 1,
        total_chunks: 1,
    }))
    .expect("serialize offer");
    for (name, payload, want_ct) in [
        ("chat-text", b"hello over x0x".to_vec(), "text/plain"),
        (
            "malformed-group-public-prefix",
            b"X0X-GROUP-PUBLIC-V1\n{\"group_id\":\"g\"}".to_vec(),
            "text/plain",
        ),
        (
            "bare-group-public-prefix",
            x0x::history::classify::GROUP_PUBLIC_MESSAGE_DM_PREFIX.to_vec(),
            "text/plain",
        ),
        (
            "bare-kv-prefix",
            x0x::history::classify::KV_STORE_DELTA_DM_PREFIX.to_vec(),
            "text/plain",
        ),
        (
            "bare-exec-prefix",
            x0x::exec::protocol::EXEC_DM_PREFIX.to_vec(),
            "text/plain",
        ),
        (
            "a2a-jsonrpc",
            br#"{"jsonrpc":"2.0","method":"tasks/send","id":1}"#.to_vec(),
            "application/json",
        ),
        ("file-offer", offer, "application/json"),
    ] {
        assert_eq!(
            classify_dm_payload(&payload),
            DmPayloadClass::Durable(want_ct),
            "family `{name}` must classify Durable({want_ct})"
        );
    }
}

/// Text that merely starts with a decode-gated typed-DM prefix must remain
/// Durable user communication (`text/plain`).
#[test]
fn typed_dm_prefix_collision_text_is_durable() {
    for (name, prefix) in [
        ("exec", x0x::exec::protocol::EXEC_DM_PREFIX),
        (
            "predecessor-relay",
            x0x::dm_inbox::GROUP_PREDECESSOR_RELAY_DM_PREFIX,
        ),
        ("share-grant-v1", x0x::share_grant::SHARE_GRANT_DM_PREFIX),
        (
            "share-grant-v2",
            x0x::share_grant::names::SHARE_GRANT_V2_DM_PREFIX,
        ),
        (
            "share-grant-v3",
            x0x::share_grant::supersedes::SHARE_GRANT_V3_DM_PREFIX,
        ),
        (
            "group-public",
            x0x::history::classify::GROUP_PUBLIC_MESSAGE_DM_PREFIX,
        ),
        ("kv-delta", x0x::history::classify::KV_STORE_DELTA_DM_PREFIX),
        (
            "public-group-bootstrap-v2",
            x0x::history::classify::PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX,
        ),
        (
            "grant-revocation-push",
            x0x::revocation_push::GRANT_REVOCATION_PUSH_PREFIX,
        ),
        (
            "join-request-outcome",
            x0x::groups::join_outcome::JOIN_REQUEST_OUTCOME_DM_PREFIX,
        ),
        (
            "data-read-request",
            x0x::share_grant::data_read::DATA_READ_REQUEST_DM_PREFIX,
        ),
        (
            "data-read-reply",
            x0x::share_grant::data_read::DATA_READ_REPLY_DM_PREFIX,
        ),
        (
            "data-write-request",
            x0x::share_grant::data_read::DATA_WRITE_REQUEST_DM_PREFIX,
        ),
        ("wire-v4-envelope", x0x::wire_v4::WIRE_V4_ENVELOPE_PREFIX),
        ("wire-v4-batch", x0x::wire_v4::WIRE_V4_BATCH_PREFIX),
        (
            "negentropy-sync",
            x0x::negentropy_carrier::NEGENTROPY_SYNC_PREFIX,
        ),
        ("leaf-filter", x0x::leaf_protocol::LEAF_FILTER_PREFIX),
        ("leaf-lightpush", x0x::leaf_protocol::LEAF_LIGHTPUSH_PREFIX),
    ] {
        let mut payload = prefix.to_vec();
        payload.extend_from_slice(b" ordinary message");
        assert_eq!(
            classify_dm_payload(&payload),
            DmPayloadClass::Durable("text/plain"),
            "prefix collision for `{name}` must stay Durable"
        );
    }
}

/// The wire-prefix literals in `history::classify` mirror
/// `pub(in crate::server)` constants that cannot be imported here. Pin the
/// exec prefix (importable) against the real constant so at least one
/// mirror is structurally verified, and pin the others as byte literals so
/// any drift shows up as a deliberate diff in this file.
#[test]
fn classify_prefix_literals_are_pinned() {
    assert_eq!(
        x0x::history::classify::GROUP_PUBLIC_MESSAGE_DM_PREFIX,
        b"X0X-GROUP-PUBLIC-V1\n"
    );
    assert_eq!(
        x0x::history::classify::KV_STORE_DELTA_DM_PREFIX,
        b"X0X-KV-DELTA-V1\n"
    );
    assert_eq!(
        x0x::history::classify::LTC_CARD_FRAME_PREFIX,
        b"X0X-LTC-CARD-V1\n"
    );
    assert_eq!(
        x0x::history::classify::PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX,
        b"X0X-PUBLIC-GROUP-BOOTSTRAP-V2\n"
    );
    assert_eq!(x0x::exec::protocol::EXEC_DM_PREFIX, b"x0x-exec-v1\0");
}

/// ADR-0023 restart survival (the design's headline integration test):
/// a DM sent between two real daemons lands in BOTH daemons' history.db —
/// outbound row on the sender, inbound row with the verbatim signed
/// artifact on the receiver — and both survive a hard process kill.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "boots real x0xd daemons"]
async fn dm_history_survives_daemon_kill() {
    let mut mesh = cluster::pair().await;
    let alice_id = mesh.alice.agent_id().await;
    let bob_id = mesh.bob.agent_id().await;

    // A bare /direct/send is durable since ADR 0030 slice 4; wait for Bob's v2
    // advert so this test fails only on the history persistence it is about.
    mesh.alice
        .wait_for_durable_capability(std::time::Duration::from_secs(30))
        .await;

    let message = b"history restart-survival probe";
    let payload_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, message);
    let resp = mesh
        .alice
        .post(
            "/direct/send",
            serde_json::json!({ "agent_id": bob_id, "payload": payload_b64 }),
        )
        .await;
    assert!(
        resp.status().is_success(),
        "direct send failed: {}",
        resp.status()
    );

    // The inbound write is asynchronous (bounded writer thread) — poll the
    // sender-side DB for the outbound row and the receiver side for the
    // inbound row before killing anything.
    let alice_db = mesh.alice.data_dir().join("history.db");
    let bob_db = mesh.bob.data_dir().join("history.db");

    // Hard-kill both daemons; Child::kill is SIGKILL on unix. The store
    // must be readable and complete after the kill (WAL recovery).
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    mesh.alice.stop();
    mesh.bob.stop();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    let alice_store = Store::open(&alice_db).expect("open alice history.db after kill");
    let outbound = alice_store
        .query(&x0x::history::HistoryQuery {
            scope: Some(Scope::Dm(bob_id.clone())),
            ..Default::default()
        })
        .expect("query alice history");
    assert!(
        outbound
            .iter()
            .any(|r| r.record.payload == message && r.record.direction == Direction::Outbound),
        "sender must hold an outbound row for the DM (rows: {})",
        outbound.len()
    );
    drop(alice_store);

    let bob_store = Store::open(&bob_db).expect("open bob history.db after kill");
    let inbound = bob_store
        .query(&x0x::history::HistoryQuery {
            scope: Some(Scope::Dm(alice_id.clone())),
            ..Default::default()
        })
        .expect("query bob history");
    let row = inbound
        .iter()
        .find(|r| r.record.payload == message && r.record.direction == Direction::Inbound)
        .expect("receiver must hold the inbound DM row");
    let artifact = row
        .record
        .signed_artifact
        .as_deref()
        .expect("inbound row must carry the verbatim signed artifact");
    let envelope = x0x::dm::DmEnvelope::from_wire_bytes(artifact)
        .expect("signed artifact must decode as a DmEnvelope");
    assert_eq!(hex::encode(envelope.sender_agent_id), alice_id);
    assert!(
        !envelope.signature.is_empty(),
        "artifact must retain the ML-DSA signature"
    );
    assert_eq!(
        row.record.author_pubkey.as_deref().map(<[u8]>::is_empty),
        Some(false),
        "inbound row must retain the author's public key"
    );
}
