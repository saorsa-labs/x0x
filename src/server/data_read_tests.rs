#![cfg(test)]
//! Issue #1094 slice D1: a grantee reads a store through a `ShareCap::Data`
//! grant. The granted agent's handler runs for real (grant evaluation with
//! an authenticated machine binding, a real store); the grantee side runs
//! its real route against the reply handler.

use super::*;
use crate::identity::AgentKeypair;
use crate::identity::{MachineId, UserKeypair};
use crate::share_grant::data_read::DataChangedKind;
use crate::share_grant::{DataAccess, Grantee, ShareCap, ShareGrant, ShareGrantStore};

const GROUP: &str = "1094d1aa1094d1aa1094d1aa1094d1aa";
const STORE: &str = "scratch";

fn unix_secs() -> u64 {
    now_ms() / 1000
}

/// Loopback-only network: the store needs an in-process gossip runtime.
fn loopback() -> crate::network::NetworkConfig {
    crate::network::NetworkConfig {
        bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
        bootstrap_nodes: Vec::new(),
        mdns_enabled: false,
        port_mapping_enabled: false,
        ..crate::network::NetworkConfig::default()
    }
}

async fn state_with_store() -> (Arc<AppState>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("dir");
    let data_dir = dir.path().to_path_buf();
    let agent = Arc::new(
        crate::Agent::builder()
            .with_identity_dir(&data_dir)
            .with_machine_key(data_dir.join("machine.key"))
            .with_agent_key(AgentKeypair::generate().expect("key"))
            .with_agent_cert_path(data_dir.join("agent.cert"))
            .with_peer_cache_disabled()
            .with_contact_store_path(data_dir.join("contacts.json"))
            .with_network_config(loopback())
            .build()
            .await
            .expect("agent"),
    );
    let state =
        crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(&data_dir, agent)
            .await
            .expect("state");
    let (_, topic) = crate::kv::encrypted::group_store_identity(GROUP, STORE);
    let handle = state
        .agent
        .create_kv_store(STORE, &topic)
        .await
        .expect("store");
    handle
        .put_with_delta("note".to_string(), b"hello".to_vec(), "text/plain".into())
        .await
        .expect("put");
    state.kv_stores.write().await.insert(topic, handle);
    (state, dir)
}

/// The owner of `state`'s install signs a grant to `grantee` with `caps`.
async fn install_grant(state: &AppState, grantee: AgentId, caps: Vec<ShareCap>) {
    let owner = UserKeypair::generate().expect("owner");
    let local = state.agent.agent_id();
    let grants = Arc::new(ShareGrantStore::in_memory(local, Some(owner.user_id())));
    if !caps.is_empty() {
        let grant = ShareGrant::sign(
            &owner,
            rand::random(),
            Grantee::Agent(grantee),
            vec![local],
            caps,
            unix_secs().saturating_sub(30),
            unix_secs().saturating_add(3_600),
        )
        .expect("sign");
        grants.accept(grant, unix_secs()).await.expect("accept");
    }
    state.agent.install_share_grant_store(grants);
}

fn data_cap(access: DataAccess) -> ShareCap {
    ShareCap::Data {
        group: GROUP.to_string(),
        store: STORE.to_string(),
        access,
    }
}

async fn bound_sender(state: &AppState) -> (AgentId, MachineId) {
    let agent = AgentKeypair::generate().expect("grantee").agent_id();
    let machine = MachineId(rand::random());
    state
        .agent
        .record_authenticated_binding_for_testing(agent, machine, unix_secs())
        .await;
    (agent, machine)
}

fn serve_slots() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(DATA_SERVE_SLOTS))
}

fn typed(sender: AgentId, machine: MachineId, payload: Vec<u8>) -> DmTypedPayload {
    DmTypedPayload {
        sender,
        machine_id: machine,
        payload,
        verified: true,
        trust_decision: None,
        received_at_unix_ms: now_ms(),
        request_id: [0u8; 16],
        completion: None,
    }
}

fn request(op: DataReadOp) -> Vec<u8> {
    DataReadRequest {
        request_id: hex::encode(rand::random::<[u8; 16]>()),
        group: GROUP.to_string(),
        store: STORE.to_string(),
        op,
        watch: None,
    }
    .encode()
    .expect("encode")
}

async fn serve(
    state: &AppState,
    sender: AgentId,
    machine: MachineId,
    op: DataReadOp,
) -> DataReadReply {
    let (to, bytes) = serve_data_read(state, &typed(sender, machine, request(op)))
        .await
        .expect("a reply");
    assert_eq!(to, sender, "the reply goes to the sender");
    DataReadReply::decode(&bytes).expect("reply")
}

/// #1094: "a grantee without the cap gets 403". A sender with no grant,
/// and one whose grant has other caps only, is refused; nothing is read.
#[tokio::test]
async fn issue1094_grantee_without_the_data_cap_is_forbidden() {
    let (state, _dir) = state_with_store().await;
    let (agent, machine) = bound_sender(&state).await;
    install_grant(&state, agent, vec![ShareCap::Dm]).await;
    for op in [
        DataReadOp::Keys,
        DataReadOp::Get {
            key: "note".to_string(),
        },
    ] {
        let reply = serve(&state, agent, machine, op).await;
        assert_eq!(reply.status, DataReadStatus::Forbidden);
        assert!(reply.keys.is_none() && reply.entry.is_none());
    }
    let (stranger, stranger_machine) = bound_sender(&state).await;
    let reply = serve(&state, stranger, stranger_machine, DataReadOp::Keys).await;
    assert_eq!(reply.status, DataReadStatus::Forbidden);
}

/// A grant for ANOTHER store of the group, or the same store of another
/// group, does not cover this one.
#[tokio::test]
async fn issue1094_a_data_cap_covers_only_its_store() {
    let (state, _dir) = state_with_store().await;
    let (agent, machine) = bound_sender(&state).await;
    install_grant(
        &state,
        agent,
        vec![
            ShareCap::Data {
                group: GROUP.to_string(),
                store: "notes".to_string(),
                access: DataAccess::Rw,
            },
            ShareCap::Data {
                group: "ff".repeat(16),
                store: STORE.to_string(),
                access: DataAccess::Rw,
            },
        ],
    )
    .await;
    let reply = serve(&state, agent, machine, DataReadOp::Keys).await;
    assert_eq!(reply.status, DataReadStatus::Forbidden);
}

/// `ro` and `rw` grantees read the keys and a value; a missing key is
/// `not_found`. The sender's machine must be its authenticated binding: the
/// same agent on another machine is refused.
#[tokio::test]
async fn issue1094_data_grantee_reads_keys_and_values() {
    for access in [DataAccess::Ro, DataAccess::Rw] {
        let (state, _dir) = state_with_store().await;
        let (agent, machine) = bound_sender(&state).await;
        install_grant(&state, agent, vec![data_cap(access)]).await;

        let keys = serve(&state, agent, machine, DataReadOp::Keys).await;
        assert_eq!(keys.status, DataReadStatus::Ok, "{access:?}");
        let keys = keys.keys.expect("keys");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key, "note");
        assert_eq!(keys[0].size, 5);

        let value = serve(
            &state,
            agent,
            machine,
            DataReadOp::Get {
                key: "note".to_string(),
            },
        )
        .await;
        assert_eq!(value.status, DataReadStatus::Ok);
        let entry = value.entry.expect("entry");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(entry.value_b64)
                .expect("b64"),
            b"hello"
        );

        let missing = serve(
            &state,
            agent,
            machine,
            DataReadOp::Get {
                key: "absent".to_string(),
            },
        )
        .await;
        assert_eq!(missing.status, DataReadStatus::NotFound);

        let other_machine = MachineId(rand::random());
        let spoofed = serve(&state, agent, other_machine, DataReadOp::Keys).await;
        assert_eq!(
            spoofed.status,
            DataReadStatus::Forbidden,
            "an unauthenticated machine never pairs with the grant"
        );
    }
}

/// A store this daemon does not hold open is `unavailable`; an unverified
/// or malformed request gets no reply.
#[tokio::test]
async fn issue1094_unheld_store_and_bad_requests() {
    let (state, _dir) = state_with_store().await;
    let (agent, machine) = bound_sender(&state).await;
    install_grant(
        &state,
        agent,
        vec![ShareCap::Data {
            group: "ee".repeat(16),
            store: STORE.to_string(),
            access: DataAccess::Ro,
        }],
    )
    .await;
    let payload = DataReadRequest {
        request_id: "aa".repeat(16),
        group: "ee".repeat(16),
        store: STORE.to_string(),
        op: DataReadOp::Keys,
        watch: None,
    }
    .encode()
    .expect("encode");
    let (_, bytes) = serve_data_read(&state, &typed(agent, machine, payload.clone()))
        .await
        .expect("reply");
    assert_eq!(
        DataReadReply::decode(&bytes).expect("reply").status,
        DataReadStatus::Unavailable
    );
    let mut unverified = typed(agent, machine, payload);
    unverified.verified = false;
    assert!(serve_data_read(&state, &unverified).await.is_none());
    assert!(serve_data_read(
        &state,
        &typed(agent, machine, b"x0x-data-read-v1\0{".to_vec())
    )
    .await
    .is_none());
}

/// The serve limit: a sender gets at most `DATA_READ_SERVE_PER_WINDOW`
/// replies per window.
#[tokio::test]
async fn issue1094_serve_limit_per_sender() {
    let (state, _dir) = state_with_store().await;
    let (agent, machine) = bound_sender(&state).await;
    install_grant(&state, agent, vec![data_cap(DataAccess::Ro)]).await;
    for _ in 0..DATA_READ_SERVE_PER_WINDOW {
        assert!(
            serve_data_read(&state, &typed(agent, machine, request(DataReadOp::Keys)))
                .await
                .is_some()
        );
    }
    assert!(
        serve_data_read(&state, &typed(agent, machine, request(DataReadOp::Keys)))
            .await
            .is_none(),
        "over the limit"
    );
}

/// Grantee side: the route sends one request to the granted agent and
/// answers with its reply. A reply from any other agent is ignored. A
/// `forbidden` reply is a 403.
#[tokio::test]
async fn issue1094_grantee_route_waits_for_the_granted_agents_reply() {
    let (grantee, _dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
        .await
        .expect("state");
    let granted = AgentKeypair::generate().expect("granted").agent_id();
    let mut caps = crate::dm::DmCapabilities::v2_durable_gossip_ready(
        grantee.agent_kem_keypair.public_bytes.clone(),
    );
    caps.application_registry = crate::dm::CapabilityRegistry {
        version: 1,
        bits: crate::dm::CapabilityRegistry::DATA_READ_V1,
    };
    assert!(grantee.agent.capability_store().insert(
        granted,
        MachineId(rand::random()),
        caps,
        crate::dm_capability::now_unix_ms(),
    ));

    for (status, code) in [
        (DataReadStatus::Forbidden, StatusCode::FORBIDDEN),
        (DataReadStatus::Ok, StatusCode::OK),
    ] {
        let route_state = Arc::clone(&grantee);
        let call = tokio::spawn(async move {
            read_granted_store(
                &route_state,
                granted,
                GROUP.to_string(),
                STORE.to_string(),
                DataReadOp::Keys,
            )
            .await
        });
        let sent = loop {
            if let Some((to, payload)) = test_seam::sent_by(&grantee)
                .into_iter()
                .filter(|(to, _)| *to == granted)
                .filter_map(|(to, p)| DataReadRequest::decode(&p).map(|r| (to, r)))
                .find(|(_, r)| {
                    grantee
                        .data_read_waiters
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains_key(&r.request_id)
                })
            {
                break (to, payload);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(sent.0, granted);
        let mut reply = DataReadReply::status(&sent.1.request_id, status);
        if status == DataReadStatus::Ok {
            reply.keys = Some(Vec::new());
        }
        // A reply from another agent does not complete the call.
        let imposter = AgentKeypair::generate().expect("imposter").agent_id();
        handle_data_read_typed(
            &grantee,
            &serve_slots(),
            typed(
                imposter,
                MachineId([0; 32]),
                DataReadReply::status(&sent.1.request_id, DataReadStatus::Ok)
                    .encode()
                    .expect("encode"),
            ),
        )
        .await;
        assert!(!call.is_finished());
        handle_data_read_typed(
            &grantee,
            &serve_slots(),
            typed(granted, MachineId([0; 32]), reply.encode().expect("encode")),
        )
        .await;
        let (got, _) = call.await.expect("route");
        assert_eq!(got, code);
    }
    assert!(grantee
        .data_read_waiters
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_empty());
}

/// Mixed versions: a granted agent without `data_read_v1` is never sent a
/// request; the route answers 424.
#[tokio::test]
async fn issue1094_grantee_route_needs_the_peer_capability() {
    let (grantee, _dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
        .await
        .expect("state");
    let old_peer = AgentKeypair::generate().expect("peer").agent_id();
    let (code, _) = read_granted_store(
        &grantee,
        old_peer,
        GROUP.to_string(),
        STORE.to_string(),
        DataReadOp::Keys,
    )
    .await;
    assert_eq!(code, StatusCode::FAILED_DEPENDENCY);
    assert!(test_seam::sent_by(&grantee)
        .iter()
        .all(|(to, _)| *to != old_peer));
}

/// Review of #1935: a value at the 32 KiB read limit is served; one byte
/// over it, and a 40 KB value (a store takes up to 64 KiB inline), is
/// `too_large`, which the grantee route answers with 413.
#[tokio::test]
async fn issue1094_value_size_limit_is_typed() {
    let (state, _dir) = state_with_store().await;
    let (_, topic) = crate::kv::encrypted::group_store_identity(GROUP, STORE);
    let handle = state
        .kv_stores
        .read()
        .await
        .get(&topic)
        .cloned()
        .expect("store");
    for (key, len) in [
        ("at-limit", MAX_DATA_READ_VALUE_BYTES),
        ("over-limit", MAX_DATA_READ_VALUE_BYTES + 1),
        ("forty-kb", 40_000),
    ] {
        handle
            .put_with_delta(key.to_string(), vec![b'v'; len], "text/plain".into())
            .await
            .expect("put");
    }
    // Review of #1935: the worst-case key (256 control characters, 6 bytes
    // each once escaped) with a value at the limit still fits one reply,
    // and a content type over its bound has its own status.
    let worst_key = "\u{1}".repeat(crate::share_grant::data_read::MAX_DATA_READ_FIELD_BYTES);
    handle
        .put_with_delta(
            worst_key.clone(),
            vec![b'v'; MAX_DATA_READ_VALUE_BYTES],
            "\u{1}".repeat(MAX_DATA_READ_CONTENT_TYPE_BYTES),
        )
        .await
        .expect("put");
    handle
        .put_with_delta(
            "long-type".to_string(),
            b"small".to_vec(),
            "t".repeat(MAX_DATA_READ_CONTENT_TYPE_BYTES + 1),
        )
        .await
        .expect("put");
    let (agent, machine) = bound_sender(&state).await;
    install_grant(&state, agent, vec![data_cap(DataAccess::Ro)]).await;

    let get = |key: &str| DataReadOp::Get {
        key: key.to_string(),
    };
    let at = serve(&state, agent, machine, get("at-limit")).await;
    assert_eq!(at.status, DataReadStatus::Ok);
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(at.entry.expect("entry").value_b64)
            .expect("b64")
            .len(),
        MAX_DATA_READ_VALUE_BYTES
    );
    let worst = serve(&state, agent, machine, get(&worst_key)).await;
    assert_eq!(worst.status, DataReadStatus::Ok, "the worst case fits");
    let long_type = serve(&state, agent, machine, get("long-type")).await;
    assert_eq!(long_type.status, DataReadStatus::ContentTypeTooLong);
    let (code, body) = reply_response(long_type);
    assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(body.0.to_string().contains("content type"));
    for key in ["over-limit", "forty-kb"] {
        let reply = serve(&state, agent, machine, get(key)).await;
        assert_eq!(reply.status, DataReadStatus::TooLarge, "{key}");
        let (code, _) = reply_response(reply);
        assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE);
    }
}

/// Review of #1935: senders without a data grant have their own small
/// bucket, so a crowd of strangers cannot take the grantees' slots.
#[tokio::test]
async fn issue1094_strangers_cannot_crowd_out_grantees() {
    let (state, _dir) = state_with_store().await;
    let (grantee, grantee_machine) = bound_sender(&state).await;
    install_grant(&state, grantee, vec![data_cap(DataAccess::Ro)]).await;
    for _ in 0..DATA_READ_SERVE_STRANGERS_CAP {
        let (stranger, machine) = bound_sender(&state).await;
        assert!(
            serve_data_read(&state, &typed(stranger, machine, request(DataReadOp::Keys)))
                .await
                .is_some()
        );
    }
    let (late, late_machine) = bound_sender(&state).await;
    assert!(
        serve_data_read(
            &state,
            &typed(late, late_machine, request(DataReadOp::Keys))
        )
        .await
        .is_none(),
        "the strangers' bucket is full"
    );
    let reply = serve(&state, grantee, grantee_machine, DataReadOp::Keys).await;
    assert_eq!(
        reply.status,
        DataReadStatus::Ok,
        "the grantee is still served"
    );
}

// ── Slice D2: an `rw` grantee writes ────────────────────────────────────

fn write_request(op: DataWriteOp) -> Vec<u8> {
    DataWriteRequest {
        request_id: hex::encode(rand::random::<[u8; 16]>()),
        group: GROUP.to_string(),
        store: STORE.to_string(),
        op,
        watch: None,
    }
    .encode()
    .expect("encode")
}

fn put_op(key: &str, value: &[u8]) -> DataWriteOp {
    DataWriteOp::Put {
        key: key.to_string(),
        value_b64: base64::engine::general_purpose::STANDARD.encode(value),
        content_type: "text/plain".to_string(),
    }
}

async fn serve_write(
    state: &Arc<AppState>,
    sender: AgentId,
    machine: MachineId,
    op: DataWriteOp,
) -> DataReadReply {
    let (to, bytes) = serve_data_write(state, &typed(sender, machine, write_request(op)))
        .await
        .expect("a reply");
    assert_eq!(to, sender, "the reply goes to the sender");
    DataReadReply::decode(&bytes).expect("reply")
}

async fn stored(state: &AppState, key: &str) -> Option<Vec<u8>> {
    let (_, topic) = crate::kv::encrypted::group_store_identity(GROUP, STORE);
    let handle = state
        .kv_stores
        .read()
        .await
        .get(&topic)
        .cloned()
        .expect("store");
    handle.get(key).await.expect("get").map(|e| e.value)
}

/// #1094: "a `ro` grantee cannot write". A `ro` grantee, a grantee with
/// other caps only, a stranger and an `rw` grant for another store are all
/// `forbidden`, and the store is unchanged.
#[tokio::test]
async fn issue1094_d2_ro_grantee_cannot_write() {
    let (state, _dir) = state_with_store().await;
    let (ro, ro_machine) = bound_sender(&state).await;
    let (other_caps, other_machine) = bound_sender(&state).await;
    let (stranger, stranger_machine) = bound_sender(&state).await;
    let (wrong_store, wrong_machine) = bound_sender(&state).await;
    let owner = UserKeypair::generate().expect("owner");
    let local = state.agent.agent_id();
    let grants = Arc::new(ShareGrantStore::in_memory(local, Some(owner.user_id())));
    for (grantee, caps) in [
        (ro, vec![data_cap(DataAccess::Ro)]),
        (other_caps, vec![ShareCap::Dm]),
        (
            wrong_store,
            vec![ShareCap::Data {
                group: GROUP.to_string(),
                store: "notes".to_string(),
                access: DataAccess::Rw,
            }],
        ),
    ] {
        let grant = ShareGrant::sign(
            &owner,
            rand::random(),
            Grantee::Agent(grantee),
            vec![local],
            caps,
            unix_secs().saturating_sub(30),
            unix_secs().saturating_add(3_600),
        )
        .expect("sign");
        grants.accept(grant, unix_secs()).await.expect("accept");
    }
    state.agent.install_share_grant_store(grants);

    for (agent, machine) in [
        (ro, ro_machine),
        (other_caps, other_machine),
        (stranger, stranger_machine),
        (wrong_store, wrong_machine),
    ] {
        for op in [
            put_op("note", b"changed"),
            DataWriteOp::Delete {
                key: "note".to_string(),
            },
        ] {
            let reply = serve_write(&state, agent, machine, op).await;
            assert_eq!(reply.status, DataReadStatus::Forbidden);
            assert_eq!(reply_response(reply).0, StatusCode::FORBIDDEN);
        }
    }
    assert_eq!(stored(&state, "note").await.as_deref(), Some(&b"hello"[..]));
    // A `ro` grantee still reads.
    let read = serve(&state, ro, ro_machine, DataReadOp::Keys).await;
    assert_eq!(read.status, DataReadStatus::Ok);
}

/// #1094: "a `rw` grantee's put is read back". The granted agent applies
/// the put and the delete as its own writes to the store: the store holds
/// the new value, and a reader (here the grantee, through the D1 read
/// path) sees it. The same agent on an unauthenticated machine is refused.
#[tokio::test]
async fn issue1094_d2_rw_grantee_writes_and_reads_back() {
    let (state, _dir) = state_with_store().await;
    let (agent, machine) = bound_sender(&state).await;
    install_grant(&state, agent, vec![data_cap(DataAccess::Rw)]).await;

    let put = serve_write(&state, agent, machine, put_op("note", b"from the grantee")).await;
    assert_eq!(put.status, DataReadStatus::Ok);
    assert!(put.published.is_some(), "a write says whether it published");
    assert_eq!(
        stored(&state, "note").await.as_deref(),
        Some(&b"from the grantee"[..])
    );
    let new = serve_write(&state, agent, machine, put_op("fresh", b"new key")).await;
    assert_eq!(new.status, DataReadStatus::Ok);
    let read = serve(
        &state,
        agent,
        machine,
        DataReadOp::Get {
            key: "fresh".to_string(),
        },
    )
    .await;
    assert_eq!(read.status, DataReadStatus::Ok);
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(read.entry.expect("entry").value_b64)
            .expect("b64"),
        b"new key"
    );

    let removed = serve_write(
        &state,
        agent,
        machine,
        DataWriteOp::Delete {
            key: "fresh".to_string(),
        },
    )
    .await;
    assert_eq!(removed.status, DataReadStatus::Ok);
    assert_eq!(stored(&state, "fresh").await, None);

    let spoofed = serve_write(
        &state,
        agent,
        MachineId(rand::random()),
        put_op("note", b"spoofed"),
    )
    .await;
    assert_eq!(spoofed.status, DataReadStatus::Forbidden);
    assert_eq!(
        stored(&state, "note").await.as_deref(),
        Some(&b"from the grantee"[..])
    );
}

/// The store handler's answer maps to a typed write status: a store or
/// group refusal is `refused` with its reason (409 on the grantee's route),
/// an unheld store is `unavailable`, and an over-limit value `too_large`.
#[tokio::test]
async fn issue1094_d2_store_refusals_are_typed() {
    let body = serde_json::json!({ "ok": false, "error": "waiting_for_eligible_admin_revocation" });
    for (code, status) in [
        (StatusCode::OK, DataReadStatus::Ok),
        (StatusCode::ACCEPTED, DataReadStatus::Ok),
        (StatusCode::CONFLICT, DataReadStatus::Refused),
        (StatusCode::FORBIDDEN, DataReadStatus::Refused),
        (StatusCode::GONE, DataReadStatus::Refused),
        (StatusCode::NOT_FOUND, DataReadStatus::Unavailable),
        (StatusCode::PAYLOAD_TOO_LARGE, DataReadStatus::TooLarge),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            DataReadStatus::Unavailable,
        ),
    ] {
        assert_eq!(write_reply("id", code, &body).status, status, "{code}");
    }
    assert_eq!(
        write_reply("id", StatusCode::ACCEPTED, &body).published,
        Some(false)
    );
    // Review of #1953: a refusal carries a fixed code, never the store's
    // own error text.
    let secret = "store /home/owner/.x0x/kv/1094 refused: Unauthorized writer";
    let waiting = serde_json::json!({
        "error": secret,
        "reason": "waiting_for_eligible_admin_revocation",
    });
    let leaky = serde_json::json!({ "error": secret });
    for (code, body, code_text) in [
        (
            StatusCode::CONFLICT,
            &waiting,
            "waiting_for_eligible_admin_revocation",
        ),
        (StatusCode::CONFLICT, &leaky, "immutable_key"),
        (StatusCode::FORBIDDEN, &leaky, "store_policy"),
        (StatusCode::GONE, &leaky, "group_admin_revoked"),
        (StatusCode::BAD_REQUEST, &leaky, "refused"),
    ] {
        let refused = write_reply("id", code, body);
        assert_eq!(refused.error.as_deref(), Some(code_text), "{code}");
        let wire = String::from_utf8(refused.encode().expect("encode")).expect("utf8");
        assert!(!wire.contains("/home/owner"), "no store text on the wire");
        let (status, json) = reply_response(refused);
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(!json.0.to_string().contains("/home/owner"));
    }
    // An unknown code from a peer reads as a plain refusal.
    let mut odd = DataReadReply::status("id", DataReadStatus::Refused);
    odd.error = Some("anything else".to_string());
    let (_, json) = reply_response(odd);
    assert!(json.0.to_string().contains("the store refused the write"));

    // A store this daemon does not hold is `unavailable`, for real.
    let (state, _dir) = state_with_store().await;
    let (agent, machine) = bound_sender(&state).await;
    let other_group = "ee".repeat(16);
    install_grant(
        &state,
        agent,
        vec![ShareCap::Data {
            group: other_group.clone(),
            store: STORE.to_string(),
            access: DataAccess::Rw,
        }],
    )
    .await;
    let payload = DataWriteRequest {
        request_id: "aa".repeat(16),
        group: other_group,
        store: STORE.to_string(),
        op: put_op("k", b"v"),
        watch: None,
    }
    .encode()
    .expect("encode");
    let (_, bytes) = serve_data_write(&state, &typed(agent, machine, payload.clone()))
        .await
        .expect("reply");
    assert_eq!(
        DataReadReply::decode(&bytes).expect("reply").status,
        DataReadStatus::Unavailable
    );
    // Unverified or malformed: no reply.
    let mut unverified = typed(agent, machine, payload);
    unverified.verified = false;
    assert!(serve_data_write(&state, &unverified).await.is_none());
    assert!(serve_data_write(
        &state,
        &typed(agent, machine, b"x0x-data-write-v1\0{".to_vec())
    )
    .await
    .is_none());
}

/// Grantee side: the write routes send one write request to the granted
/// agent and answer with its reply. Mixed versions: an agent that
/// advertises `data_read_v1` but not `data_write_v1` is never sent a write
/// (424). An over-limit value is 413 and nothing is sent.
#[tokio::test]
async fn issue1094_d2_grantee_write_routes() {
    let (grantee, _dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
        .await
        .expect("state");
    let insert_peer = |bits: u64| {
        let peer = AgentKeypair::generate().expect("peer").agent_id();
        let mut caps = crate::dm::DmCapabilities::v2_durable_gossip_ready(
            grantee.agent_kem_keypair.public_bytes.clone(),
        );
        caps.application_registry = crate::dm::CapabilityRegistry { version: 1, bits };
        assert!(grantee.agent.capability_store().insert(
            peer,
            MachineId(rand::random()),
            caps,
            crate::dm_capability::now_unix_ms(),
        ));
        peer
    };
    let read_only_peer = insert_peer(crate::dm::CapabilityRegistry::DATA_READ_V1);
    let granted = insert_peer(
        crate::dm::CapabilityRegistry::DATA_READ_V1 | crate::dm::CapabilityRegistry::DATA_WRITE_V1,
    );
    let hex_of = |agent: AgentId| hex::encode(agent.as_bytes());

    let (code, _) = put_granted_store_value(
        State(Arc::clone(&grantee)),
        Path((
            hex_of(read_only_peer),
            GROUP.to_string(),
            STORE.to_string(),
            "k".to_string(),
        )),
        Json(PutGrantedValueRequest {
            value: base64::engine::general_purpose::STANDARD.encode(b"v"),
            content_type: None,
        }),
    )
    .await;
    assert_eq!(code, StatusCode::FAILED_DEPENDENCY);
    let (code, _) = put_granted_store_value(
        State(Arc::clone(&grantee)),
        Path((
            hex_of(granted),
            GROUP.to_string(),
            STORE.to_string(),
            "k".to_string(),
        )),
        Json(PutGrantedValueRequest {
            value: base64::engine::general_purpose::STANDARD.encode(vec![
                b'v';
                MAX_DATA_WRITE_VALUE_BYTES
                    + 1
            ]),
            content_type: None,
        }),
    )
    .await;
    assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        test_seam::sent_by(&grantee).is_empty(),
        "nothing is sent for a refused call"
    );

    for (delete, status, code) in [
        (false, DataReadStatus::Forbidden, StatusCode::FORBIDDEN),
        (false, DataReadStatus::Ok, StatusCode::OK),
        (true, DataReadStatus::Refused, StatusCode::CONFLICT),
        (true, DataReadStatus::Ok, StatusCode::OK),
    ] {
        let route_state = Arc::clone(&grantee);
        let path = (
            hex_of(granted),
            GROUP.to_string(),
            STORE.to_string(),
            "k".to_string(),
        );
        let call = tokio::spawn(async move {
            if delete {
                delete_granted_store_value(State(route_state), Path(path)).await
            } else {
                put_granted_store_value(
                    State(route_state),
                    Path(path),
                    Json(PutGrantedValueRequest {
                        value: base64::engine::general_purpose::STANDARD.encode(b"v"),
                        content_type: Some("text/plain".to_string()),
                    }),
                )
                .await
            }
        });
        let request = loop {
            if let Some(request) = test_seam::sent_by(&grantee)
                .into_iter()
                .filter(|(to, _)| *to == granted)
                .filter_map(|(_, p)| DataWriteRequest::decode(&p))
                .find(|r| {
                    grantee
                        .data_read_waiters
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains_key(&r.request_id)
                })
            {
                break request;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(
            matches!(request.op, DataWriteOp::Delete { .. }),
            delete,
            "the op the route was called with"
        );
        let mut reply = DataReadReply::status(&request.request_id, status);
        if status == DataReadStatus::Ok {
            reply.published = Some(true);
        }
        handle_data_read_typed(
            &grantee,
            &serve_slots(),
            typed(granted, MachineId([0; 32]), reply.encode().expect("encode")),
        )
        .await;
        let (got, body) = call.await.expect("route");
        assert_eq!(got, code);
        if status == DataReadStatus::Ok {
            assert_eq!(body.0["published"], serde_json::json!(true));
        }
    }
    assert!(test_seam::sent_by(&grantee)
        .iter()
        .all(|(to, _)| *to != read_only_peer));
}

// ── #1953 review: request serves do not hold replies ────────────────────

/// Insert a waiter on `state` for `request_id`, sent to `to`.
fn waiter(state: &AppState, request_id: &str, to: AgentId) -> oneshot::Receiver<DataReadReply> {
    let (tx, rx) = oneshot::channel();
    state
        .data_read_waiters
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(request_id.to_string(), (to, tx));
    rx
}

/// The `Ok` reply bytes for `request_id`.
fn ok_reply(request_id: &str) -> Vec<u8> {
    let mut reply = DataReadReply::status(request_id, DataReadStatus::Ok);
    reply.keys = Some(Vec::new());
    reply.encode().expect("encode")
}

/// The replies `state` sent to `to`, oldest first.
fn replies_to(state: &AppState, to: AgentId) -> Vec<DataReadReply> {
    test_seam::sent_by(state)
        .into_iter()
        .filter(|(sent_to, _)| *sent_to == to)
        .filter_map(|(_, payload)| DataReadReply::decode(&payload))
        .collect()
}

/// WHY (#1953 review): requests and replies share one consumer. A write
/// can take up to the GSS publish deadline (30 s); the grantee's waiter
/// gives up at 15 s. A held write must not hold a reply for another
/// waiter: the reply completes its waiter at once, and the write still
/// finishes, and is answered, when it is released.
#[tokio::test]
async fn issue1953_a_held_write_does_not_hold_another_waiters_reply() {
    let (state, _dir) = state_with_store().await;
    let (writer, machine) = bound_sender(&state).await;
    install_grant(&state, writer, vec![data_cap(DataAccess::Rw)]).await;
    // This daemon is also a grantee: it waits on its own request to `peer`.
    let peer = AgentKeypair::generate().expect("peer").agent_id();
    let reply_rx = waiter(&state, "r1", peer);

    let gate = test_seam::hold_serves(&state);
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let consumer = tokio::spawn(run_data_read_consumer(Arc::clone(&state), rx));
    tx.send(typed(writer, machine, write_request(put_op("held", b"v"))))
        .await
        .expect("send write");
    tx.send(typed(peer, MachineId([0; 32]), ok_reply("r1")))
        .await
        .expect("send reply");

    let got = tokio::time::timeout(Duration::from_secs(5), reply_rx)
        .await
        .expect("the reply completes its waiter while the write is held")
        .expect("reply");
    assert_eq!(got.status, DataReadStatus::Ok);
    assert_eq!(stored(&state, "held").await, None, "the write is held");

    gate.close();
    let served = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(reply) = replies_to(&state, writer).pop() {
                break reply;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the released write is answered");
    assert_eq!(served.status, DataReadStatus::Ok);
    assert_eq!(stored(&state, "held").await.as_deref(), Some(&b"v"[..]));
    drop(tx);
    consumer.await.expect("consumer");
}

/// WHY (#1953 review): detached serves are bounded. With
/// [`DATA_SERVE_SLOTS`] serves held, one more request is dropped unserved
/// (no reply, as over the serve limit), and a reply still completes its
/// waiter. Released, the held serves are all answered.
#[tokio::test]
async fn issue1953_serves_in_flight_are_bounded() {
    let (state, _dir) = state_with_store().await;
    let (reader, machine) = bound_sender(&state).await;
    install_grant(&state, reader, vec![data_cap(DataAccess::Ro)]).await;
    let peer = AgentKeypair::generate().expect("peer").agent_id();
    let reply_rx = waiter(&state, "r1", peer);

    let gate = test_seam::hold_serves(&state);
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let consumer = tokio::spawn(run_data_read_consumer(Arc::clone(&state), rx));
    for _ in 0..=DATA_SERVE_SLOTS {
        tx.send(typed(reader, machine, request(DataReadOp::Keys)))
            .await
            .expect("send request");
    }
    tx.send(typed(peer, MachineId([0; 32]), ok_reply("r1")))
        .await
        .expect("send reply");
    // The consumer handles DMs in order: once the reply is in, every
    // request before it was admitted or dropped.
    tokio::time::timeout(Duration::from_secs(5), reply_rx)
        .await
        .expect("the reply completes its waiter while the slots are full")
        .expect("reply");
    assert!(replies_to(&state, reader).is_empty(), "the serves are held");

    gate.close();
    tokio::time::timeout(Duration::from_secs(30), async {
        while replies_to(&state, reader).len() < DATA_SERVE_SLOTS {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the held serves are answered");
    drop(tx);
    consumer.await.expect("consumer");
    // The consumer has ended, so no task can still be admitted; give any
    // admitted serve time to send before the count is final.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let replies = replies_to(&state, reader);
    assert_eq!(replies.len(), DATA_SERVE_SLOTS, "one request was dropped");
    assert!(replies.iter().all(|r| r.status == DataReadStatus::Ok));
}

/// Review of #1966: a raw client can send `%2E%2E`, which the route
/// decodes to `..`. The grantee routes refuse an empty, `.` or `..` group,
/// store or key with 400 and send nothing, for reads and writes.
#[tokio::test]
async fn issue1094_grantee_routes_refuse_dot_segments() {
    let (grantee, _dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
        .await
        .expect("state");
    let peer = AgentKeypair::generate().expect("peer").agent_id();
    for bad in ["", ".", ".."] {
        for (group, store, key) in [(bad, STORE, "k"), (GROUP, bad, "k"), (GROUP, STORE, bad)] {
            let (code, _) = read_granted_store(
                &grantee,
                peer,
                group.to_string(),
                store.to_string(),
                DataReadOp::Get {
                    key: key.to_string(),
                },
            )
            .await;
            assert_eq!(
                code,
                StatusCode::BAD_REQUEST,
                "read {group:?}/{store:?}/{key:?}"
            );
            let (code, _) = write_granted_store(
                &grantee,
                peer,
                group.to_string(),
                store.to_string(),
                DataWriteOp::Delete {
                    key: key.to_string(),
                },
            )
            .await;
            assert_eq!(
                code,
                StatusCode::BAD_REQUEST,
                "write {group:?}/{store:?}/{key:?}"
            );
        }
    }
    let (code, _) = read_granted_store(
        &grantee,
        peer,
        "..".to_string(),
        STORE.to_string(),
        DataReadOp::Keys,
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(test_seam::sent_by(&grantee)
        .iter()
        .all(|(to, _)| *to != peer));
}

/// Review of #1953: the write path runs the full grant evaluation. A grant
/// the owner revoked, and a grant that has expired, no longer cover a
/// write (or a read); the store is unchanged.
#[tokio::test]
async fn issue1094_d2_revoked_or_expired_grant_cannot_write() {
    let (state, _dir) = state_with_store().await;
    let (revoked, revoked_machine) = bound_sender(&state).await;
    let (expired, expired_machine) = bound_sender(&state).await;
    let owner = UserKeypair::generate().expect("owner");
    let local = state.agent.agent_id();
    let grants = Arc::new(ShareGrantStore::in_memory(local, Some(owner.user_id())));
    let now = unix_secs();
    let sign = |grantee, not_before, expiry| {
        ShareGrant::sign(
            &owner,
            rand::random(),
            Grantee::Agent(grantee),
            vec![local],
            vec![data_cap(DataAccess::Rw)],
            not_before,
            expiry,
        )
        .expect("sign")
    };
    let revoked_grant = sign(revoked, now.saturating_sub(30), now + 3_600);
    grants
        .accept(revoked_grant.clone(), now)
        .await
        .expect("accept");
    // Valid when accepted an hour ago, expired now.
    let expired_grant = sign(expired, now - 7_200, now - 1_800);
    grants
        .accept(expired_grant, now - 3_600)
        .await
        .expect("accept while valid");
    state.agent.install_share_grant_store(grants);

    // Before the revocation the grant writes.
    let before = serve_write(&state, revoked, revoked_machine, put_op("note", b"one")).await;
    assert_eq!(before.status, DataReadStatus::Ok);

    let record = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::ShareGrant(crate::revocation::ShareGrantRevocation {
            grant_id: revoked_grant.grant_id,
            owner: revoked_grant.owner,
            grant_expiry: revoked_grant.expiry,
        }),
        owner.public_key(),
        owner.secret_key(),
        now,
        None,
    )
    .expect("revocation");
    assert!(state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert_at(record, None, now)
        .expect("verify revocation"));

    for (agent, machine) in [(revoked, revoked_machine), (expired, expired_machine)] {
        for op in [
            put_op("note", b"two"),
            DataWriteOp::Delete {
                key: "note".to_string(),
            },
        ] {
            let reply = serve_write(&state, agent, machine, op).await;
            assert_eq!(reply.status, DataReadStatus::Forbidden);
        }
        let read = serve(&state, agent, machine, DataReadOp::Keys).await;
        assert_eq!(read.status, DataReadStatus::Forbidden);
    }
    assert_eq!(stored(&state, "note").await.as_deref(), Some(&b"one"[..]));
}

// ── Item 3.9b: ShareCap::Data invalidation push (`grant.data_changed`) ───

fn watched_request(op: DataReadOp) -> Vec<u8> {
    DataReadRequest {
        request_id: hex::encode(rand::random::<[u8; 16]>()),
        group: GROUP.to_string(),
        store: STORE.to_string(),
        op,
        watch: Some(true),
    }
    .encode()
    .expect("encode watched read")
}

fn notices_to(state: &AppState, to: AgentId) -> Vec<(Vec<u8>, DataChangedNotice)> {
    test_seam::sent_by(state)
        .into_iter()
        .filter(|(sent_to, _)| *sent_to == to)
        .filter_map(|(_, payload)| {
            let decoded = DataChangedNotice::decode(&payload)?;
            Some((payload, decoded))
        })
        .collect()
}

async fn setup_grantor_and_grantee(
    access: DataAccess,
    not_before: u64,
    expiry: u64,
) -> (
    Arc<AppState>,
    tempfile::TempDir,
    UserKeypair,
    Arc<AppState>,
    tempfile::TempDir,
    MachineId,
    ShareGrant,
) {
    let (grantor, grantor_dir) = state_with_store().await;
    let grantor_owner = UserKeypair::generate().expect("grantor owner");
    let grantor_agent = grantor.agent.agent_id();

    let grantee_dir = tempfile::tempdir().expect("grantee dir");
    let grantee_data_dir = grantee_dir.path().to_path_buf();
    let grantee_owner = UserKeypair::generate().expect("grantee owner");
    let grantee_agent_arc = Arc::new(
        crate::Agent::builder()
            .with_identity_dir(&grantee_data_dir)
            .with_machine_key(grantee_data_dir.join("machine.key"))
            .with_agent_key(AgentKeypair::generate().expect("grantee key"))
            .with_agent_cert_path(grantee_data_dir.join("agent.cert"))
            .with_peer_cache_disabled()
            .with_contact_store_path(grantee_data_dir.join("contacts.json"))
            .with_history(crate::history::HistoryConfig {
                enabled: true,
                db_path: Some(grantee_data_dir.join("history.db")),
                ..crate::history::HistoryConfig::default()
            })
            .with_network_config(loopback())
            .build()
            .await
            .expect("grantee agent"),
    );
    let grantee = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
        &grantee_data_dir,
        grantee_agent_arc,
    )
    .await
    .expect("grantee state");

    let grantee_agent = grantee.agent.agent_id();
    let grantee_machine = grantee.agent.machine_id();
    grantor
        .agent
        .record_authenticated_binding_for_testing(grantee_agent, grantee_machine, unix_secs())
        .await;

    let grant = ShareGrant::sign(
        &grantor_owner,
        rand::random(),
        Grantee::Agent(grantee_agent),
        vec![grantor_agent],
        vec![ShareCap::Data {
            group: GROUP.to_string(),
            store: STORE.to_string(),
            access,
        }],
        not_before,
        expiry,
    )
    .expect("sign grant");

    let accept_at = not_before.max(1);
    let grantor_store = Arc::new(ShareGrantStore::in_memory(
        grantor_agent,
        Some(grantor_owner.user_id()),
    ));
    grantor_store
        .accept(grant.clone(), accept_at)
        .await
        .expect("grantor accept");
    grantor.agent.install_share_grant_store(grantor_store);

    let grantee_store = Arc::new(ShareGrantStore::in_memory(
        grantee_agent,
        Some(grantee_owner.user_id()),
    ));
    grantee_store
        .accept(grant.clone(), accept_at)
        .await
        .expect("grantee accept");
    grantee.agent.install_share_grant_store(grantee_store);
    grantee
        .contacts
        .write()
        .await
        .set_trust(&grantor_agent, crate::contacts::TrustLevel::Known);

    (
        grantor,
        grantor_dir,
        grantor_owner,
        grantee,
        grantee_dir,
        grantee_machine,
        grant,
    )
}

async fn read_sse_until_contains<S>(stream: &mut S, needle: &str) -> String
where
    S: futures_util::Stream<Item = Result<bytes::Bytes, axum::Error>> + Unpin,
{
    use futures_util::StreamExt as _;
    let mut acc = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !acc.contains(needle) {
        let next = tokio::time::timeout_at(deadline, stream.next())
            .await
            .expect("timed out waiting for SSE chunk")
            .expect("SSE stream ended")
            .expect("SSE chunk");
        acc.push_str(&String::from_utf8_lossy(&next));
    }
    acc
}

async fn issue_test_rider(
    state: &AppState,
    groups: Vec<String>,
    scopes: Vec<&str>,
) -> crate::server::rider_auth::ActorContext {
    let sub_hex = hex::encode(AgentKeypair::generate().expect("sub").agent_id().as_bytes());
    let scopes_vec: Vec<String> = scopes.into_iter().map(str::to_string).collect();
    let now = unix_secs();
    let (_secret, record) = state
        .rider_tokens
        .lock()
        .await
        .issue(
            sub_hex.clone(),
            groups.clone(),
            None,
            600,
            "dd".repeat(32),
            None,
            None,
            now,
            scopes_vec.clone(),
        )
        .await
        .expect("issue rider token");
    crate::server::rider_auth::ActorContext::Rider {
        sub_agent_id: sub_hex,
        token_id: record.token_id,
        token_hash: record.token_hash,
        groups,
        scopes: scopes_vec,
        stores: Vec::new(),
    }
}

#[tokio::test]
async fn sharecap_data_mutation_pushes_notice_and_emits_on_events_ws_and_webhook_but_not_to_riders()
{
    use axum::routing::{get, post};
    use axum::Router;
    use futures_util::StreamExt as _;

    let now = unix_secs();
    let (grantor, _gdir, _gowner, grantee, grantee_dir, grantee_machine, grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now.saturating_sub(30), now + 3_600).await;
    let grantor_agent = grantor.agent.agent_id();
    let grantor_machine = grantor.agent.machine_id();
    let grantee_agent = grantee.agent.agent_id();
    test_seam::set_online(&grantor, grantee_agent);

    let inv_task = tokio::spawn(
        crate::server::kv_change_events::forward_grant_data_invalidations(
            Arc::clone(&grantor),
            grantor.agent.subscribe_kv_changes(),
            Duration::from_millis(20),
            Duration::from_millis(20),
            grantor.shutdown_started.clone(),
        ),
    );

    let (_, reply_bytes) = serve_data_read(
        &grantor,
        &typed(
            grantee_agent,
            grantee_machine,
            watched_request(DataReadOp::Keys),
        ),
    )
    .await
    .expect("watched read reply");
    let reply = DataReadReply::decode(&reply_bytes).expect("decode watched reply");
    assert_eq!(reply.status, DataReadStatus::Ok);
    assert_eq!(reply.watch_registered, Some(true));

    let sse = crate::server::sse::events_sse(
        State(Arc::clone(&grantee)),
        Some(axum::extract::Extension(
            crate::server::rider_auth::ActorContext::Owner { durable: true },
        )),
        axum::extract::Query(Default::default()),
    )
    .await;
    let mut events_stream = axum::response::IntoResponse::into_response(sse)
        .into_body()
        .into_data_stream();

    let ws_app = Router::new()
        .route("/ws", get(crate::server::ws::ws_handler))
        .layer(axum::Extension(
            crate::server::rider_auth::ActorContext::Owner { durable: true },
        ))
        .with_state(Arc::clone(&grantee));
    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws");
    let ws_addr = ws_listener.local_addr().expect("ws addr");
    let ws_server = tokio::spawn(async move {
        let _ = axum::serve(ws_listener, ws_app).await;
    });
    let (mut ws_client, _) = tokio_tungstenite::connect_async(format!("ws://{ws_addr}/ws"))
        .await
        .expect("connect ws");
    let first_ws = tokio::time::timeout(Duration::from_secs(3), ws_client.next())
        .await
        .expect("ws connected timeout")
        .expect("ws frame")
        .expect("ws ok");
    let first_ws_json: serde_json::Value =
        serde_json::from_str(first_ws.to_text().expect("text")).expect("json");
    assert_eq!(first_ws_json["type"], "connected");

    let rider = issue_test_rider(
        &grantee,
        vec![GROUP.to_string()],
        vec!["inbox:read", "scratch:read"],
    )
    .await;
    let mut rider_stream = crate::server::routes::rider::rider_events_sse(
        State(Arc::clone(&grantee)),
        axum::extract::Extension(rider),
        axum::extract::Query(serde_json::from_value(serde_json::json!({})).expect("params")),
    )
    .await
    .into_body()
    .into_data_stream();
    let session_sse = crate::server::sse::events_sse(
        State(Arc::clone(&grantee)),
        Some(axum::extract::Extension(
            crate::server::rider_auth::ActorContext::Owner { durable: false },
        )),
        axum::extract::Query(Default::default()),
    )
    .await;
    let mut session_stream = axum::response::IntoResponse::into_response(session_sse)
        .into_body()
        .into_data_stream();

    let (hook_tx, mut hook_rx) = tokio::sync::mpsc::unbounded_channel::<bytes::Bytes>();
    let hook_app = Router::new()
        .route(
            "/hook",
            post(
                |State(tx): State<tokio::sync::mpsc::UnboundedSender<bytes::Bytes>>,
                 body: bytes::Bytes| async move {
                    let _ = tx.send(body);
                    StatusCode::OK
                },
            ),
        )
        .with_state(hook_tx);
    let hook_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind hook");
    let hook_addr = hook_listener.local_addr().expect("hook addr");
    let hook_server = tokio::spawn(async move {
        let _ = axum::serve(hook_listener, hook_app).await;
    });
    let mut hook_cfg = crate::server::webhook::WebhookConfig {
        name: "grant-hook".to_string(),
        url: format!("http://{hook_addr}/hook"),
        events: vec!["grant.data_changed".to_string()],
        fast_window_ms: 20,
        max_per_hour: 100,
        max_per_day: 500,
        ..crate::server::webhook::WebhookConfig::default()
    };
    hook_cfg.allow_insecure_loopback_for_test = true;
    let webhook_svc = crate::server::webhook::WebhookService::new(
        &crate::server::webhook::NotifyConfig {
            webhook: vec![hook_cfg],
            ..crate::server::webhook::NotifyConfig::default()
        },
        grantee_dir.path(),
    )
    .expect("webhook service");
    webhook_svc.start(Arc::clone(&grantee)).await;

    let (grantee_dm_tx, grantee_dm_rx) = tokio::sync::mpsc::channel(32);
    let grantee_consumer =
        tokio::spawn(run_data_read_consumer(Arc::clone(&grantee), grantee_dm_rx));

    let (_, topic) = crate::kv::encrypted::group_store_identity(GROUP, STORE);
    let handle = grantor
        .kv_stores
        .read()
        .await
        .get(&topic)
        .cloned()
        .expect("store handle");
    handle
        .put_with_delta(
            "secret-key-name".to_string(),
            b"top-secret-value".to_vec(),
            "text/plain".into(),
        )
        .await
        .expect("put");

    let (wire_put, notice_put) = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(found) = notices_to(&grantor, grantee_agent).into_iter().next() {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("put invalidation notice");
    let wire_text = String::from_utf8_lossy(&wire_put);
    assert!(
        !wire_text.contains("secret-key-name") && !wire_text.contains("top-secret-value"),
        "wire notice must carry neither key names nor values: {wire_text}"
    );
    assert_eq!(notice_put.grant_id, grant.id_hex());
    assert_eq!(notice_put.group_id, GROUP);
    assert_eq!(notice_put.store_id, STORE);
    let rev_put = notice_put.revision;

    grantee_dm_tx
        .send(typed(grantor_agent, grantor_machine, wire_put))
        .await
        .expect("deliver put notice");

    let sse_text = read_sse_until_contains(&mut events_stream, "event: grant.data_changed").await;
    assert!(sse_text.contains(&grant.id_hex()), "{sse_text}");
    assert!(
        sse_text.contains(&format!("\"revision\":{rev_put}")),
        "{sse_text}"
    );

    let ws_frame = loop {
        let raw = tokio::time::timeout(Duration::from_secs(3), ws_client.next())
            .await
            .expect("ws event timeout")
            .expect("ws frame")
            .expect("ws ok");
        if let tokio_tungstenite::tungstenite::Message::Text(txt) = raw {
            let v: serde_json::Value = serde_json::from_str(&txt).expect("ws json");
            if v["type"] == "grant.data_changed" {
                break v;
            }
        }
    };
    assert_eq!(ws_frame["data"]["grant_id"], grant.id_hex());
    assert_eq!(
        ws_frame["data"]["agent_id"],
        hex::encode(grantor_agent.as_bytes())
    );
    assert_eq!(ws_frame["data"]["group_id"], GROUP);
    assert_eq!(ws_frame["data"]["store_id"], STORE);
    assert_eq!(ws_frame["data"]["revision"], rev_put);
    let ws_received_at = ws_frame["data"]["received_at"]
        .as_u64()
        .expect("received_at u64");
    let ws_received_at_utc = ws_frame["data"]["received_at_utc"]
        .as_str()
        .expect("received_at_utc str");
    assert_eq!(
        x0x_api::timestamp::parse_utc_rfc3339_ms(ws_received_at_utc),
        Some(ws_received_at),
        "ws grant.data_changed received_at_utc must match received_at: {ws_frame}"
    );
    assert!(
        sse_text.contains(&format!("\"received_at_utc\":\"{ws_received_at_utc}\"")),
        "sse grant.data_changed missing received_at_utc: {sse_text}"
    );

    for (stream, who) in [
        (&mut rider_stream, "a rider"),
        (&mut session_stream, "a session token"),
    ] {
        assert!(
            tokio::time::timeout(Duration::from_millis(120), stream.next())
                .await
                .is_err(),
            "{who} cannot read /grants/data, so it must not see grant.data_changed"
        );
    }

    let hook_body = tokio::time::timeout(Duration::from_secs(3), hook_rx.recv())
        .await
        .expect("webhook delivery timeout")
        .expect("webhook body");
    let hook_json: serde_json::Value = serde_json::from_slice(&hook_body).expect("webhook json");
    let item = &hook_json["items"][0];
    assert_eq!(item["kind"], "grant.data_changed");
    assert_eq!(item["grant_id"], grant.id_hex());
    assert_eq!(item["group_id"], GROUP);
    assert_eq!(item["store_id"], STORE);
    assert_eq!(item["revision"], rev_put);
    assert_eq!(item["from"], hex::encode(grantor_agent.as_bytes()));
    let hook_ts = item["ts"].as_u64().expect("webhook ts u64");
    let hook_ts_utc = item["ts_utc"].as_str().expect("webhook ts_utc str");
    assert_eq!(
        x0x_api::timestamp::parse_utc_rfc3339_ms(hook_ts_utc),
        Some(hook_ts),
        "webhook grant.data_changed ts_utc must match ts: {item}"
    );

    tokio::time::sleep(Duration::from_millis(30)).await;
    handle.remove("secret-key-name").await.expect("delete");
    let (wire_del, notice_del) = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(found) = notices_to(&grantor, grantee_agent)
                .into_iter()
                .find(|(_, n)| n.revision > rev_put)
            {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("delete invalidation notice");
    let rev_del = notice_del.revision;
    grantee_dm_tx
        .send(typed(grantor_agent, grantor_machine, wire_del))
        .await
        .expect("deliver delete notice");
    let sse_del =
        read_sse_until_contains(&mut events_stream, &format!("\"revision\":{rev_del}")).await;
    assert!(sse_del.contains("event: grant.data_changed"));

    let evict_store = "self-dir";
    let (_, evict_topic) = crate::kv::encrypted::group_store_identity(GROUP, evict_store);
    let evict_handle = grantor
        .agent
        .create_kv_store_persistent(
            evict_store,
            &evict_topic,
            crate::kv::AccessPolicy::SelfKeyed,
            &grantor.kv_store_state_dir,
        )
        .await
        .expect("create self-keyed store");
    grantor
        .kv_stores
        .write()
        .await
        .insert(evict_topic.clone(), evict_handle.clone());
    let evict_grant = ShareGrant::sign(
        &_gowner,
        rand::random(),
        Grantee::Agent(grantee_agent),
        vec![grantor_agent],
        vec![ShareCap::Data {
            group: GROUP.to_string(),
            store: evict_store.to_string(),
            access: DataAccess::Ro,
        }],
        now.saturating_sub(30),
        now + 3_600,
    )
    .expect("sign evict grant");
    grantor
        .agent
        .share_grant_store()
        .expect("grantor store")
        .accept(evict_grant.clone(), now)
        .await
        .expect("accept evict grant on grantor");
    let me = hex::encode(grantor_agent.as_bytes());
    for i in 1..=64 {
        let out = evict_handle
            .put_with_outcome_by(
                format!("{me}/{i:03}"),
                b"v".to_vec(),
                "text/plain".into(),
                None,
            )
            .await
            .expect("fill self-keyed");
        assert!(out.evicted_keys.is_empty());
    }
    let opt_in_evict = DataReadRequest {
        request_id: "ee".repeat(16),
        group: GROUP.to_string(),
        store: evict_store.to_string(),
        op: DataReadOp::Keys,
        watch: Some(true),
    }
    .encode()
    .expect("encode evict watch");
    let _ = serve_data_read(
        &grantor,
        &typed(grantee_agent, grantee_machine, opt_in_evict),
    )
    .await
    .expect("serve evict watch");
    let evict_out = evict_handle
        .put_with_outcome_by(
            format!("{me}/000"),
            b"v".to_vec(),
            "text/plain".into(),
            None,
        )
        .await
        .expect("evicting put");
    assert_eq!(evict_out.evicted_keys, vec![format!("{me}/064")]);
    let (_, evict_notice) = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(found) = notices_to(&grantor, grantee_agent)
                .into_iter()
                .find(|(_, n)| n.store_id == evict_store)
            {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("eviction invalidation notice");
    assert_eq!(evict_notice.grant_id, evict_grant.id_hex());

    webhook_svc.shutdown_and_wait().await;
    drop(grantee_dm_tx);
    let _ = grantee_consumer.await;
    ws_server.abort();
    hook_server.abort();
    inv_task.abort();
}

#[tokio::test]
async fn sharecap_data_backfill_replays_missed_changes_on_events_and_ws() {
    use axum::routing::get;
    use axum::Router;
    use futures_util::StreamExt as _;

    let now = unix_secs();
    let (grantor, _gdir, grantor_owner, grantee, _edir, _gmachine, grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now.saturating_sub(30), now + 3_600).await;
    let grantor_agent = grantor.agent.agent_id();
    let grantor_machine = grantor.agent.machine_id();

    for rev in [1_u64, 2_u64] {
        handle_data_changed_notice(
            &grantee,
            grantor_agent,
            grantor_machine,
            DataChangedNotice {
                kind: DataChangedKind::DataChanged,
                grant_id: grant.id_hex(),
                group_id: GROUP.to_string(),
                store_id: STORE.to_string(),
                revision: rev,
            },
        )
        .await;
    }

    let sse = crate::server::sse::events_sse(
        State(Arc::clone(&grantee)),
        Some(axum::extract::Extension(
            crate::server::rider_auth::ActorContext::Owner { durable: true },
        )),
        axum::extract::Query(
            serde_json::from_value(serde_json::json!({ "backfill": 10 })).expect("params"),
        ),
    )
    .await;
    let mut sse_stream = axum::response::IntoResponse::into_response(sse)
        .into_body()
        .into_data_stream();
    let replay_sse = read_sse_until_contains(&mut sse_stream, "event: live").await;
    let changed_pos = replay_sse
        .find("event: grant.data_changed")
        .expect("backfilled grant.data_changed before live");
    let live_pos = replay_sse.find("event: live").expect("live marker");
    assert!(changed_pos < live_pos, "{replay_sse}");
    assert!(replay_sse.contains("\"revision\":2"), "{replay_sse}");
    assert!(!replay_sse.contains("\"revision\":1"), "{replay_sse}");

    let ws_app = Router::new()
        .route("/ws", get(crate::server::ws::ws_handler))
        .layer(axum::Extension(
            crate::server::rider_auth::ActorContext::Owner { durable: true },
        ))
        .with_state(Arc::clone(&grantee));
    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws");
    let ws_addr = ws_listener.local_addr().expect("ws addr");
    let ws_server = tokio::spawn(async move {
        let _ = axum::serve(ws_listener, ws_app).await;
    });
    let (mut ws_client, _) =
        tokio_tungstenite::connect_async(format!("ws://{ws_addr}/ws?backfill=10"))
            .await
            .expect("connect ws backfill");
    let mut ws_frames = Vec::new();
    while ws_frames.len() < 3 {
        let raw = tokio::time::timeout(Duration::from_secs(3), ws_client.next())
            .await
            .expect("ws backfill timeout")
            .expect("ws frame")
            .expect("ws ok");
        if let tokio_tungstenite::tungstenite::Message::Text(txt) = raw {
            let v: serde_json::Value = serde_json::from_str(&txt).expect("json");
            if v["type"] != "pong" {
                ws_frames.push(v);
            }
        }
    }
    assert_eq!(ws_frames[0]["type"], "connected");
    assert_eq!(ws_frames[1]["type"], "grant.data_changed");
    assert_eq!(ws_frames[1]["data"]["revision"], 2);
    assert_eq!(ws_frames[2]["type"], "live");

    // Revoking the grant prunes retained backfill entries on subsequent reconnects.
    let rev_rec = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::ShareGrant(crate::revocation::ShareGrantRevocation {
            grant_id: grant.grant_id,
            owner: grant.owner,
            grant_expiry: grant.expiry,
        }),
        grantor_owner.public_key(),
        grantor_owner.secret_key(),
        now,
        None,
    )
    .expect("sign revocation");
    grantee
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert_at(rev_rec, None, now)
        .expect("insert revocation");
    assert!(
        active_grant_data_changes_for_backfill(&grantee, 10)
            .await
            .is_empty(),
        "revoked grant must not replay in backfill"
    );

    ws_server.abort();
}

#[tokio::test]
async fn sharecap_data_revoked_and_expired_grantees_receive_none() {
    let now = unix_secs();
    let (grantor, _dir) = state_with_store().await;
    let owner = UserKeypair::generate().expect("owner");
    let local = grantor.agent.agent_id();
    let (revoked_agent, revoked_machine) = bound_sender(&grantor).await;
    let (expired_agent, expired_machine) = bound_sender(&grantor).await;

    let grants = Arc::new(ShareGrantStore::in_memory(local, Some(owner.user_id())));
    let revoked_grant = ShareGrant::sign(
        &owner,
        rand::random(),
        Grantee::Agent(revoked_agent),
        vec![local],
        vec![data_cap(DataAccess::Ro)],
        now.saturating_sub(30),
        now + 3_600,
    )
    .expect("sign revoked grant");
    grants
        .accept(revoked_grant.clone(), now)
        .await
        .expect("accept");

    let short_grant = ShareGrant::sign(
        &owner,
        rand::random(),
        Grantee::Agent(expired_agent),
        vec![local],
        vec![data_cap(DataAccess::Ro)],
        now.saturating_sub(120),
        now + 60,
    )
    .expect("sign short grant");
    grants.accept(short_grant, now).await.expect("accept short");
    grantor.agent.install_share_grant_store(grants);

    for (agent, machine) in [
        (revoked_agent, revoked_machine),
        (expired_agent, expired_machine),
    ] {
        let (_, bytes) = serve_data_read(
            &grantor,
            &typed(agent, machine, watched_request(DataReadOp::Keys)),
        )
        .await
        .expect("opt-in read");
        assert_eq!(
            DataReadReply::decode(&bytes)
                .expect("decode")
                .watch_registered,
            Some(true)
        );
    }

    let after_grants = Arc::new(ShareGrantStore::in_memory(local, Some(owner.user_id())));
    after_grants
        .accept(revoked_grant.clone(), now)
        .await
        .expect("re-insert revoked_grant");
    let already_expired = ShareGrant::sign(
        &owner,
        rand::random(),
        Grantee::Agent(expired_agent),
        vec![local],
        vec![data_cap(DataAccess::Ro)],
        now - 7_200,
        now - 1_800,
    )
    .expect("sign expired");
    after_grants
        .accept(already_expired.clone(), now - 3_600)
        .await
        .expect("accept expired at past time");
    grantor.agent.install_share_grant_store(after_grants);

    let rev = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::ShareGrant(crate::revocation::ShareGrantRevocation {
            grant_id: revoked_grant.grant_id,
            owner: revoked_grant.owner,
            grant_expiry: revoked_grant.expiry,
        }),
        owner.public_key(),
        owner.secret_key(),
        now,
        None,
    )
    .expect("revocation");
    grantor
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert_at(rev.clone(), None, now)
        .expect("insert revocation");

    let (_, topic) = crate::kv::encrypted::group_store_identity(GROUP, STORE);
    crate::server::data_watch::flush_store_change(&grantor, &topic).await;
    assert!(
        notices_to(&grantor, revoked_agent).is_empty(),
        "revoked grantee must receive no notice"
    );
    assert!(
        notices_to(&grantor, expired_agent).is_empty(),
        "expired grantee must receive no notice"
    );
    assert!(
        !grantor
            .data_watch_registry
            .lock()
            .unwrap()
            .is_topic_watched(&topic),
        "expired and revoked watchers must be pruned"
    );

    let (exp_grantor, _gd1, _go1, exp_grantee, _ed1, _gm1, exp_grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now - 7_200, now - 1_800).await;
    let mut exp_bcast = exp_grantee.broadcast_tx.subscribe();
    handle_data_changed_notice(
        &exp_grantee,
        exp_grantor.agent.agent_id(),
        exp_grantor.agent.machine_id(),
        DataChangedNotice {
            kind: DataChangedKind::DataChanged,
            grant_id: exp_grant.id_hex(),
            group_id: GROUP.to_string(),
            store_id: STORE.to_string(),
            revision: 1,
        },
    )
    .await;
    assert!(matches!(
        exp_bcast.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));

    let (rev_grantor, _gd2, rev_owner, rev_grantee, _ed2, _gm2, rev_grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now.saturating_sub(30), now + 3_600).await;
    let rev_rec = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::ShareGrant(crate::revocation::ShareGrantRevocation {
            grant_id: rev_grant.grant_id,
            owner: rev_grant.owner,
            grant_expiry: rev_grant.expiry,
        }),
        rev_owner.public_key(),
        rev_owner.secret_key(),
        now,
        None,
    )
    .expect("revocation");
    rev_grantee
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert_at(rev_rec, None, now)
        .expect("insert revocation");
    let mut rev_bcast = rev_grantee.broadcast_tx.subscribe();
    handle_data_changed_notice(
        &rev_grantee,
        rev_grantor.agent.agent_id(),
        rev_grantor.agent.machine_id(),
        DataChangedNotice {
            kind: DataChangedKind::DataChanged,
            grant_id: rev_grant.id_hex(),
            group_id: GROUP.to_string(),
            store_id: STORE.to_string(),
            revision: 1,
        },
    )
    .await;
    assert!(matches!(
        rev_bcast.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn sharecap_data_forged_notice_from_non_grantor_is_ignored() {
    let now = unix_secs();
    let (grantor, _gdir, _owner, grantee, _edir, _gm, grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now.saturating_sub(30), now + 3_600).await;
    let grantor_agent = grantor.agent.agent_id();
    let grantor_machine = grantor.agent.machine_id();
    let mut rx = grantee.broadcast_tx.subscribe();

    let attacker = AgentKeypair::generate().expect("attacker").agent_id();
    let attacker_machine = MachineId(rand::random());

    let valid_notice = DataChangedNotice {
        kind: DataChangedKind::DataChanged,
        grant_id: grant.id_hex(),
        group_id: GROUP.to_string(),
        store_id: STORE.to_string(),
        revision: 1,
    };

    handle_data_changed_notice(&grantee, attacker, attacker_machine, valid_notice.clone()).await;
    handle_data_changed_notice(
        &grantee,
        grantor_agent,
        grantor_machine,
        DataChangedNotice {
            store_id: "ungranted-store".to_string(),
            ..valid_notice.clone()
        },
    )
    .await;
    handle_data_changed_notice(
        &grantee,
        grantor_agent,
        grantor_machine,
        DataChangedNotice {
            grant_id: "ff".repeat(32),
            ..valid_notice.clone()
        },
    )
    .await;
    let mut unverified = typed(
        grantor_agent,
        grantor_machine,
        valid_notice.encode().expect("encode"),
    );
    unverified.verified = false;
    handle_data_read_typed(&grantee, &serve_slots(), unverified).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        matches!(
            rx.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ),
        "forged, ungranted, unknown-grant, and unverified notices must emit nothing"
    );

    handle_data_changed_notice(
        &grantee,
        grantor_agent,
        grantor_machine,
        valid_notice.clone(),
    )
    .await;
    let first = rx.recv().await.expect("legitimate notice");
    assert_eq!(first.event_type, GRANT_DATA_CHANGED_EVENT);
    handle_data_changed_notice(&grantee, grantor_agent, grantor_machine, valid_notice).await;
    assert!(
        matches!(
            rx.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ),
        "replayed revision must be ignored"
    );
}

#[tokio::test]
async fn sharecap_data_old_grantee_without_opt_in_receives_nothing_new() {
    let (grantor, _dir) = state_with_store().await;
    let (old_grantee, old_machine) = bound_sender(&grantor).await;
    install_grant(&grantor, old_grantee, vec![data_cap(DataAccess::Rw)]).await;

    let (_, read_reply_bytes) = serve_data_read(
        &grantor,
        &typed(old_grantee, old_machine, request(DataReadOp::Keys)),
    )
    .await
    .expect("legacy read reply");
    let read_reply_text = String::from_utf8_lossy(&read_reply_bytes);
    assert!(
        !read_reply_text.contains("watch_registered"),
        "legacy reply must stay byte-compatible: {read_reply_text}"
    );
    assert_eq!(
        DataReadReply::decode(&read_reply_bytes)
            .expect("decode")
            .watch_registered,
        None
    );

    let (_, write_reply_bytes) = serve_data_write(
        &grantor,
        &typed(
            old_grantee,
            old_machine,
            write_request(put_op("legacy", b"1")),
        ),
    )
    .await
    .expect("legacy write reply");
    assert!(
        !String::from_utf8_lossy(&write_reply_bytes).contains("watch_registered"),
        "legacy write reply must omit watch_registered"
    );

    let (_, topic) = crate::kv::encrypted::group_store_identity(GROUP, STORE);
    assert!(
        !grantor
            .data_watch_registry
            .lock()
            .unwrap()
            .is_topic_watched(&topic),
        "old grantee without opt-in must not register a watch"
    );
    crate::server::data_watch::flush_store_change(&grantor, &topic).await;
    assert!(
        notices_to(&grantor, old_grantee).is_empty(),
        "old grantee must never receive DataChangedNotice frames"
    );
}

#[tokio::test(start_paused = true)]
async fn sharecap_data_coalescing_and_rate_cap_bound_fanout() {
    let (grantor, _dir) = state_with_store().await;
    let (grantee, machine) = bound_sender(&grantor).await;
    test_seam::set_online(&grantor, grantee);
    install_grant(&grantor, grantee, vec![data_cap(DataAccess::Ro)]).await;

    let (_, reply_bytes) = serve_data_read(
        &grantor,
        &typed(grantee, machine, watched_request(DataReadOp::Keys)),
    )
    .await
    .expect("watched read");
    assert_eq!(
        DataReadReply::decode(&reply_bytes)
            .expect("decode watched read")
            .watch_registered,
        Some(true)
    );

    let (_, topic) = crate::kv::encrypted::group_store_identity(GROUP, STORE);
    let (kv_tx, kv_rx) = tokio::sync::broadcast::channel(128);
    let cancel = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(
        crate::server::kv_change_events::forward_grant_data_invalidations(
            Arc::clone(&grantor),
            kv_rx,
            Duration::from_millis(200),
            Duration::from_millis(1_000),
            cancel.clone(),
        ),
    );

    for _ in 0..50 {
        kv_tx
            .send(crate::kv::KvStoreChanged {
                topic: topic.clone(),
                origin: crate::kv::KvChangeOrigin::Local,
            })
            .expect("send kv change");
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    let after_first_burst = notices_to(&grantor, grantee);
    assert_eq!(after_first_burst.len(), 1);

    for _ in 0..20 {
        kv_tx
            .send(crate::kv::KvStoreChanged {
                topic: topic.clone(),
                origin: crate::kv::KvChangeOrigin::Remote,
            })
            .expect("send second burst");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        notices_to(&grantor, grantee).len(),
        1,
        "per-store rate cap must hold second notice until min_interval elapses"
    );

    tokio::time::sleep(Duration::from_millis(750)).await;
    let after_interval = notices_to(&grantor, grantee);
    assert_eq!(after_interval.len(), 2);
    assert!(after_interval[1].1.revision > after_interval[0].1.revision);

    cancel.cancel();
    task.await.expect("coalescer task");
}

fn notice(grant: &ShareGrant, revision: u64) -> DataChangedNotice {
    DataChangedNotice {
        kind: DataChangedKind::DataChanged,
        grant_id: grant.id_hex(),
        group_id: GROUP.to_string(),
        store_id: STORE.to_string(),
        revision,
    }
}

async fn deliver(state: &Arc<AppState>, from: (AgentId, MachineId), notice: &DataChangedNotice) {
    handle_data_read_typed(
        state,
        &serve_slots(),
        typed(from.0, from.1, notice.encode().expect("encode notice")),
    )
    .await;
}

async fn next_event(
    rx: &mut tokio::sync::broadcast::Receiver<crate::server::sse::SseEvent>,
) -> crate::server::sse::SseEvent {
    tokio::time::timeout(Duration::from_secs(60), rx.recv())
        .await
        .expect("event in time")
        .expect("event")
}

/// WHY: any number of agents without a grant must not use up what a real
/// grantor's notices need.
#[tokio::test]
async fn sharecap_data_strangers_cannot_suppress_a_grantors_notice() {
    let now = unix_secs();
    let (grantor, _gdir, _owner, grantee, _edir, _gm, grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now.saturating_sub(30), now + 3_600).await;
    let mut rx = grantee.broadcast_tx.subscribe();
    for i in 0..=u16::try_from(DATA_CHANGED_INBOUND_SENDERS_CAP).expect("cap") {
        let mut id = [0xAB; 32];
        id[..2].copy_from_slice(&i.to_be_bytes());
        deliver(&grantee, (AgentId(id), MachineId(id)), &notice(&grant, 1)).await;
    }
    {
        let tracker = tracker(&grantee);
        assert!(
            tracker.inbound.is_empty(),
            "a stranger must not start a task"
        );
        assert!(!tracker.resync_scheduled);
    }
    deliver(
        &grantee,
        (grantor.agent.agent_id(), grantor.agent.machine_id()),
        &notice(&grant, 1),
    )
    .await;
    let event = next_event(&mut rx).await;
    assert_eq!(event.event_type, GRANT_DATA_CHANGED_EVENT);
    assert_eq!(event.data["revision"], 1);
}

async fn wait_inboxes_done(state: &AppState) {
    while !tracker(state).inbound.is_empty() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// WHY: a grantor that sends faster than it may must not flood listeners, and
/// what is merged must end with its newest change, not with a `resync`.
#[tokio::test(start_paused = true)]
async fn sharecap_data_changed_bursts_for_one_store_are_merged() {
    let now = unix_secs();
    let (grantor, _gdir, _owner, grantee, _edir, _gm, grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now.saturating_sub(30), now + 3_600).await;
    let from = (grantor.agent.agent_id(), grantor.agent.machine_id());
    let mut rx = grantee.broadcast_tx.subscribe();
    deliver(&grantee, from, &notice(&grant, 1)).await;
    assert_eq!(next_event(&mut rx).await.data["revision"], 1);
    for revision in 2..=200 {
        deliver(&grantee, from, &notice(&grant, revision)).await;
    }
    assert_eq!(next_event(&mut rx).await.data["revision"], 200);
    wait_inboxes_done(&grantee).await;
    assert!(rx.try_recv().is_err());
    assert!(!tracker(&grantee).resync_scheduled);
}

/// WHY: one grantor may push once a second for each store and grant. A
/// grantee of many busy stores must get every change, and never the `resync`
/// that makes its listeners re-read everything.
#[tokio::test(start_paused = true)]
async fn sharecap_data_changed_many_busy_stores_cause_no_resync() {
    const STORES: usize = 40;
    let now = unix_secs();
    let (grantor, _gdir, owner, grantee, _edir, _gm, _grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now - 30, now + 3_600).await;
    let from = (grantor.agent.agent_id(), grantor.agent.machine_id());
    let stores: Vec<String> = (0..STORES).map(|i| format!("store-{i}")).collect();
    let caps: Vec<ShareCap> = stores
        .iter()
        .map(|store| ShareCap::Data {
            group: GROUP.to_string(),
            store: store.clone(),
            access: DataAccess::Ro,
        })
        .collect();
    let held = Arc::new(ShareGrantStore::in_memory(grantee.agent.agent_id(), None));
    let mut grants = Vec::new();
    for _ in 0..2 {
        let grant = ShareGrant::sign(
            &owner,
            rand::random(),
            Grantee::Agent(grantee.agent.agent_id()),
            vec![from.0],
            caps.clone(),
            now - 30,
            now + 3_600,
        )
        .expect("sign");
        held.accept(grant.clone(), now).await.expect("accept");
        grants.push(grant);
    }
    grantee.agent.install_share_grant_store(held);

    for revision in 1..=30 {
        for store in &stores {
            for grant in &grants {
                let notice = DataChangedNotice {
                    store_id: store.clone(),
                    ..notice(grant, revision)
                };
                deliver(&grantee, from, &notice).await;
            }
        }
        tokio::time::sleep(DATA_CHANGED_INBOUND_INTERVAL).await;
        let tracker = tracker(&grantee);
        assert!(!tracker.resync_scheduled, "round {revision}");
        assert_eq!(tracker.entries.len(), STORES * 2);
        assert!(tracker
            .entries
            .values()
            .all(|retained| retained.event.revision == revision));
    }
}

/// WHY: the consumer also hands replies to waiting reads, so a writer that
/// holds the contacts must not stop it. The notice is checked when the lock
/// is free, and a stranger's then leaves nothing behind.
#[tokio::test]
async fn sharecap_data_changed_does_not_hold_the_consumer_on_a_busy_lock() {
    let now = unix_secs();
    let (grantor, _gdir, _owner, grantee, _edir, _gm, grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now.saturating_sub(30), now + 3_600).await;
    let from = (grantor.agent.agent_id(), grantor.agent.machine_id());
    let stranger_owner = UserKeypair::generate().expect("stranger");
    let stranger = AgentKeypair::generate().expect("stranger").agent_id();
    let self_signed = ShareGrant::sign(
        &stranger_owner,
        rand::random(),
        Grantee::Agent(grantee.agent.agent_id()),
        vec![stranger],
        vec![data_cap(DataAccess::Ro)],
        now - 30,
        now + 3_600,
    )
    .expect("sign");
    grantee
        .agent
        .share_grant_store()
        .expect("grants")
        .accept(self_signed.clone(), now)
        .await
        .expect("accept");
    let mut rx = grantee.broadcast_tx.subscribe();
    let (tx, reply_rx) = oneshot::channel();
    let request_id = "ab".repeat(16);
    grantee
        .data_read_waiters
        .lock()
        .unwrap()
        .insert(request_id.clone(), (from.0, tx));

    let contacts = Arc::clone(&grantee.contacts);
    let held = contacts.write().await;
    tokio::time::timeout(Duration::from_secs(20), async {
        deliver(
            &grantee,
            (stranger, MachineId([7; 32])),
            &notice(&self_signed, 1),
        )
        .await;
        deliver(&grantee, from, &notice(&grant, 1)).await;
        let reply = DataReadReply::status(&request_id, DataReadStatus::NotFound)
            .encode()
            .expect("reply");
        handle_data_read_typed(&grantee, &serve_slots(), typed(from.0, from.1, reply)).await;
        reply_rx.await.expect("reply");
    })
    .await
    .expect("the consumer does not wait for the contacts");
    assert!(rx.try_recv().is_err(), "nothing is emitted unchecked");
    drop(held);

    let event = next_event(&mut rx).await;
    assert_eq!(event.data["grant_id"], grant.id_hex());
    tokio::time::timeout(Duration::from_secs(20), wait_inboxes_done(&grantee))
        .await
        .expect("inboxes end");
    assert!(rx.try_recv().is_err(), "nothing from the stranger");
    assert!(!tracker(&grantee).resync_scheduled);
}

/// WHY: notices with no room are lost, so listeners must be told to re-read,
/// once for all of them.
#[tokio::test(start_paused = true)]
async fn sharecap_data_changed_drops_over_the_cap_give_one_resync() {
    let now = unix_secs();
    let (grantor, _gdir, _owner, grantee, _edir, _gm, grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now.saturating_sub(30), now + 3_600).await;
    let agent = grantor.agent.agent_id();
    let mut rx = grantee.broadcast_tx.subscribe();

    for i in 0..DATA_CHANGED_INBOUND_STORES_CAP + 5 {
        let mut machine = [0; 32];
        machine[..8].copy_from_slice(&i.to_be_bytes());
        deliver(&grantee, (agent, MachineId(machine)), &notice(&grant, 1)).await;
    }
    assert_eq!(
        tracker(&grantee).inbound[&agent].stores.len(),
        DATA_CHANGED_INBOUND_STORES_CAP
    );
    wait_inboxes_done(&grantee).await;
    let sse = crate::server::sse::events_sse(
        State(Arc::clone(&grantee)),
        Some(axum::extract::Extension(
            crate::server::rider_auth::ActorContext::Owner { durable: true },
        )),
        axum::extract::Query(Default::default()),
    )
    .await;
    let mut resyncs = 0;
    while let Ok(Ok(event)) = tokio::time::timeout(Duration::from_secs(30), rx.recv()).await {
        resyncs += usize::from(event.event_type == GRANT_DATA_RESYNC_EVENT);
    }
    assert_eq!(resyncs, 1);
    assert!(!tracker(&grantee).resync_scheduled);

    let mut stream = axum::response::IntoResponse::into_response(sse)
        .into_body()
        .into_data_stream();
    let text = read_sse_until_contains(&mut stream, "event: resync").await;
    assert!(
        text.contains(r#""stream":"grant.data_changed""#),
        "listeners get the public resync frame: {text}"
    );
}

/// WHY: a revocation in the contact store, or of the machine that sent a
/// notice, must stop both live events and replay.
#[tokio::test]
async fn sharecap_data_changed_stops_for_a_revoked_or_blocked_grantor() {
    let now = unix_secs();
    for case in ["contact-revoked", "blocked", "repinned"] {
        let (grantor, _gdir, _owner, grantee, _edir, _gm, grant) =
            setup_grantor_and_grantee(DataAccess::Ro, now.saturating_sub(30), now + 3_600).await;
        let (agent, machine) = (grantor.agent.agent_id(), grantor.agent.machine_id());
        handle_data_changed_notice(&grantee, agent, machine, notice(&grant, 1)).await;
        assert_eq!(
            active_grant_data_changes_for_backfill(&grantee, 10)
                .await
                .len(),
            1
        );
        {
            let mut contacts = grantee.contacts.write().await;
            match case {
                "contact-revoked" => contacts.revoke(&agent, "test"),
                "blocked" => contacts.set_trust(&agent, crate::contacts::TrustLevel::Blocked),
                _ => {
                    contacts.add_machine(
                        &agent,
                        crate::contacts::MachineRecord::new(MachineId([7; 32]), None),
                    );
                    contacts.set_identity_type(&agent, crate::contacts::IdentityType::Pinned);
                    assert!(contacts.pin_machine(&agent, &MachineId([7; 32])));
                }
            }
        }
        let mut rx = grantee.broadcast_tx.subscribe();
        handle_data_changed_notice(&grantee, agent, machine, notice(&grant, 2)).await;
        assert!(rx.try_recv().is_err(), "{case}: no live event");
        assert!(
            active_grant_data_changes_for_backfill(&grantee, 10)
                .await
                .is_empty(),
            "{case}: no replay"
        );
    }
}

/// WHY: a listener whose backfill overlaps its live tap gets each change
/// once, whichever side is first, and later changes still arrive.
#[test]
fn grant_data_changed_replay_gate_delivers_each_change_once() {
    let event = |store: &str, received_at| GrantDataChangedEvent {
        grant_id: "g".to_string(),
        agent_id: "a".to_string(),
        group_id: "r".to_string(),
        store_id: store.to_string(),
        revision: 1,
        received_at,
    };
    let live = |ev: &GrantDataChangedEvent| serde_json::to_value(ev).expect("json");
    let mut gate = GrantDataReplayGate::new(true);
    assert!(gate.admit_live(&live(&event("s", 5))), "live came first");
    assert!(!gate.admit(&event("s", 5)), "its replay is a duplicate");
    assert!(gate.admit(&event("t", 6)));
    gate.finish_replay();
    assert!(!gate.admit_live(&live(&event("t", 4))), "older than replay");
    assert!(!gate.admit_live(&live(&event("t", 6))));
    assert!(gate.admit_live(&live(&event("t", 7))));
    assert!(gate.admit_live(&live(&event("s", 8))));
    assert!(
        gate.delivered.is_empty(),
        "nothing is kept after the overlap"
    );
}

/// WHY: the caller must learn whether changes will be pushed to it.
#[tokio::test]
async fn sharecap_data_read_response_reports_watch_registered() {
    let (state, _dir) = state_with_store().await;
    let agent = AgentKeypair::generate().expect("grantor").agent_id();
    let mut caps = crate::dm::DmCapabilities::v2_durable_gossip_ready(vec![1; 32]);
    caps.application_registry =
        crate::dm::CapabilityRegistry::advertised([DATA_READ_REQUEST_DM_PREFIX]);
    assert!(state
        .agent
        .capability_store()
        .insert(agent, MachineId([9; 32]), caps, now_ms()));
    let owner = UserKeypair::generate().expect("owner");
    let now = unix_secs();
    let grant = ShareGrant::sign(
        &owner,
        rand::random(),
        Grantee::Agent(state.agent.agent_id()),
        vec![agent],
        vec![data_cap(DataAccess::Ro)],
        now.saturating_sub(30),
        now + 3_600,
    )
    .expect("sign");
    let grants = Arc::new(ShareGrantStore::in_memory(state.agent.agent_id(), None));
    grants.accept(grant, now).await.expect("accept");
    state.agent.install_share_grant_store(grants);
    for (trust, from_grantor, registered) in [
        (crate::contacts::TrustLevel::Known, Some(true), Some(true)),
        (crate::contacts::TrustLevel::Known, Some(false), Some(false)),
        (crate::contacts::TrustLevel::Known, None, None),
        (crate::contacts::TrustLevel::Unknown, None, Some(false)),
    ] {
        state.contacts.write().await.set_trust(&agent, trust);
        let call_state = Arc::clone(&state);
        let call = tokio::spawn(async move {
            read_granted_store(
                &call_state,
                agent,
                GROUP.to_string(),
                STORE.to_string(),
                DataReadOp::Keys,
            )
            .await
        });
        let request_id = loop {
            if let Some(id) = state.data_read_waiters.lock().unwrap().keys().next() {
                break id.clone();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        let asked = test_seam::sent_by(&state)
            .iter()
            .filter_map(|(_, payload)| DataReadRequest::decode(payload))
            .find(|request| request.request_id == request_id)
            .expect("request sent");
        assert_eq!(
            asked.watch,
            (trust == crate::contacts::TrustLevel::Known).then_some(true),
            "a watch is asked for only when its notices would be accepted"
        );
        let reply = DataReadReply::keys_fitting_watched(&request_id, Vec::new(), from_grantor)
            .expect("reply");
        handle_data_read_typed(
            &state,
            &serve_slots(),
            typed(agent, MachineId([9; 32]), reply),
        )
        .await;
        let (code, Json(body)) = call.await.expect("call");
        assert_eq!(code, StatusCode::OK);
        assert_eq!(
            body.get("watch_registered").and_then(|v| v.as_bool()),
            registered
        );
    }
}

fn grant_revocation(
    owner: &UserKeypair,
    grant: &ShareGrant,
) -> crate::revocation::RevocationRecord {
    crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::ShareGrant(crate::revocation::ShareGrantRevocation {
            grant_id: grant.grant_id,
            owner: grant.owner,
            grant_expiry: grant.expiry,
        }),
        owner.public_key(),
        owner.secret_key(),
        unix_secs(),
        None,
    )
    .expect("sign revocation")
}

/// WHY: anyone can deliver a self-signed grant, and ended grants stay in the
/// store. Neither may emit an event, use up a real grantor's slots and rate
/// limit, or make listeners re-read.
#[tokio::test]
async fn sharecap_data_changed_needs_an_accepted_grantor_and_an_active_grant() {
    let now = unix_secs();
    for case in ["stranger", "expired", "revoked"] {
        let (not_before, expiry) = if case == "expired" {
            (now - 7_200, now - 1_800)
        } else {
            (now - 30, now + 3_600)
        };
        let (grantor, _gdir, owner, grantee, _edir, _gm, grant) =
            setup_grantor_and_grantee(DataAccess::Ro, not_before, expiry).await;
        let from = (grantor.agent.agent_id(), grantor.agent.machine_id());
        match case {
            "stranger" => {
                grantee
                    .contacts
                    .write()
                    .await
                    .set_trust(&from.0, crate::contacts::TrustLevel::Unknown);
            }
            "revoked" => {
                assert!(grantee
                    .agent
                    .revocation_set()
                    .write()
                    .await
                    .verify_and_insert_at(grant_revocation(&owner, &grant), None, now)
                    .expect("insert revocation"));
            }
            _ => {}
        }
        let mut rx = grantee.broadcast_tx.subscribe();
        for revision in 1..=20 {
            deliver(&grantee, from, &notice(&grant, revision)).await;
        }
        {
            let tracker = tracker(&grantee);
            assert!(tracker.inbound.is_empty(), "{case}: no inbox");
            assert!(!tracker.resync_scheduled, "{case}: no resync");
            assert!(tracker.entries.is_empty(), "{case}: nothing retained");
        }
        assert!(rx.try_recv().is_err(), "{case}: no event");
    }
}

/// WHY: a grant from this install's own owner is held as `Issued`, and must
/// still let the granted agent announce changes, contact or not. An issued
/// grant for someone else must not.
#[tokio::test]
async fn sharecap_data_changed_is_accepted_between_agents_of_one_owner() {
    let now = unix_secs();
    let (grantor, _gdir, owner, grantee, _edir, _gm, grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now - 30, now + 3_600).await;
    let from = (grantor.agent.agent_id(), grantor.agent.machine_id());
    let for_another = ShareGrant::sign(
        &owner,
        rand::random(),
        Grantee::Agent(AgentKeypair::generate().expect("other").agent_id()),
        vec![from.0],
        vec![data_cap(DataAccess::Ro)],
        now - 30,
        now + 3_600,
    )
    .expect("sign");
    let grants = Arc::new(ShareGrantStore::in_memory(
        grantee.agent.agent_id(),
        Some(owner.user_id()),
    ));
    for held in [&grant, &for_another] {
        assert_eq!(
            grants.classify(held),
            Some(crate::share_grant::GrantRole::Issued)
        );
        grants.accept(held.clone(), now).await.expect("accept");
    }
    grantee.agent.install_share_grant_store(grants);
    grantee
        .contacts
        .write()
        .await
        .set_trust(&from.0, crate::contacts::TrustLevel::Unknown);
    assert!(accepts_notices_from(&grantee, &from.0, GROUP, STORE).await);

    let mut rx = grantee.broadcast_tx.subscribe();
    deliver(&grantee, from, &notice(&for_another, 1)).await;
    assert!(tracker(&grantee).inbound.is_empty());
    deliver(&grantee, from, &notice(&grant, 2)).await;
    let event = next_event(&mut rx).await;
    assert_eq!(event.event_type, GRANT_DATA_CHANGED_EVENT);
    assert_eq!(event.data["grant_id"], grant.id_hex());
}

/// Read the store from `from` on `state`; its reply carries
/// `watch_registered: true`.
async fn read_with_confirmed_watch(state: &Arc<AppState>, from: (AgentId, MachineId)) {
    let mut caps = crate::dm::DmCapabilities::v2_durable_gossip_ready(vec![1; 32]);
    caps.application_registry =
        crate::dm::CapabilityRegistry::advertised([DATA_READ_REQUEST_DM_PREFIX]);
    state
        .agent
        .capability_store()
        .insert(from.0, from.1, caps, now_ms());
    let call_state = Arc::clone(state);
    let call = tokio::spawn(async move {
        read_granted_store(
            &call_state,
            from.0,
            GROUP.to_string(),
            STORE.to_string(),
            DataReadOp::Keys,
        )
        .await
    });
    let request_id = loop {
        if let Some(id) = state.data_read_waiters.lock().unwrap().keys().next() {
            break id.clone();
        }
        assert!(!call.is_finished(), "the read was not sent");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let reply =
        DataReadReply::keys_fitting_watched(&request_id, Vec::new(), Some(true)).expect("reply");
    handle_data_read_typed(state, &serve_slots(), typed(from.0, from.1, reply)).await;
    let (code, Json(body)) = call.await.expect("call");
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["watch_registered"], true);
}

/// WHY: a granted agent that lost its watch file counts from below what this
/// daemon retained. After the re-read that registers the watch again, its
/// changes must reach listeners and the backfill.
#[tokio::test(start_paused = true)]
async fn sharecap_data_changed_revision_restart_after_a_new_watch_is_accepted() {
    let now = unix_secs();
    let (grantor, _gdir, _owner, grantee, _edir, _gm, grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now - 30, now + 3_600).await;
    let from = (grantor.agent.agent_id(), grantor.agent.machine_id());
    let mut rx = grantee.broadcast_tx.subscribe();
    handle_data_changed_notice(&grantee, from.0, from.1, notice(&grant, 1_000)).await;
    assert_eq!(next_event(&mut rx).await.data["revision"], 1_000);

    read_with_confirmed_watch(&grantee, from).await;
    assert_eq!(
        active_grant_data_changes_for_backfill(&grantee, 10)
            .await
            .len(),
        1,
        "a read by one listener must not take the change from another's backfill"
    );
    handle_data_changed_notice(&grantee, from.0, from.1, notice(&grant, 1_000)).await;
    assert!(rx.try_recv().is_err(), "a repeat is still a repeat");

    for revision in [10, 11] {
        deliver(&grantee, from, &notice(&grant, revision)).await;
        let event = next_event(&mut rx).await;
        assert_eq!(event.event_type, GRANT_DATA_CHANGED_EVENT);
        assert_eq!(event.data["revision"], revision);
    }
    assert_eq!(
        active_grant_data_changes_for_backfill(&grantee, 10).await[0].revision,
        11
    );
    assert!(!tracker(&grantee).resync_scheduled);

    handle_data_changed_notice(&grantee, from.0, from.1, notice(&grant, 5)).await;
    assert!(rx.try_recv().is_err(), "one restart per confirmed watch");
    assert!(tracker(&grantee).resync_scheduled);
}

/// WHY: one accepted grantor can sign itself any number of grants. Its
/// changes must not take another grantor's from the backfill.
#[tokio::test]
async fn sharecap_data_changed_one_grantor_cannot_evict_anothers_retained_change() {
    const STORES_PER_GRANT: usize = 40;
    let now = unix_secs();
    let (grantor, _gdir, _owner, grantee, _edir, _gm, grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now - 30, now + 3_600).await;
    let quiet = (grantor.agent.agent_id(), grantor.agent.machine_id());
    handle_data_changed_notice(&grantee, quiet.0, quiet.1, notice(&grant, 1)).await;

    let busy_owner = UserKeypair::generate().expect("owner");
    let busy = AgentKeypair::generate().expect("agent").agent_id();
    grantee
        .contacts
        .write()
        .await
        .set_trust(&busy, crate::contacts::TrustLevel::Known);
    let held = grantee.agent.share_grant_store().expect("grants");
    let stores: Vec<String> = (0..STORES_PER_GRANT).map(|i| format!("s{i}")).collect();
    let mut sent = Vec::new();
    while sent.len() <= MAX_RETAINED_DATA_CHANGES_PER_SENDER {
        let grant = ShareGrant::sign(
            &busy_owner,
            rand::random(),
            Grantee::Agent(grantee.agent.agent_id()),
            vec![busy],
            stores
                .iter()
                .map(|store| ShareCap::Data {
                    group: GROUP.to_string(),
                    store: store.clone(),
                    access: DataAccess::Ro,
                })
                .collect(),
            now - 30,
            now + 3_600,
        )
        .expect("sign");
        held.accept(grant.clone(), now).await.expect("accept");
        for store in &stores {
            let notice = DataChangedNotice {
                store_id: store.clone(),
                ..notice(&grant, 1)
            };
            sent.push((grant.id_hex(), store.clone()));
            let standing =
                handle_data_changed_notice(&grantee, busy, MachineId([7; 32]), notice).await;
            assert_eq!(standing, NoticeStanding::Allowed);
        }
    }

    let quiet_id = hex::encode(quiet.0.as_bytes());
    let retained = active_grant_data_changes_for_backfill(&grantee, usize::MAX).await;
    let (from_quiet, from_busy): (Vec<_>, Vec<_>) = retained
        .into_iter()
        .partition(|event| event.agent_id == quiet_id);
    assert_eq!(from_quiet.len(), 1);
    let from_busy: Vec<_> = from_busy
        .into_iter()
        .map(|event| (event.grant_id, event.store_id))
        .collect();
    let newest = sent.len() - MAX_RETAINED_DATA_CHANGES_PER_SENDER;
    assert_eq!(from_busy, sent[newest..], "its own oldest ones went");
}

/// WHY: when all the room is used, a sender with few retained changes must
/// not pay for the ones with many.
#[test]
fn sharecap_data_changed_full_retention_takes_from_the_largest_sender() {
    fn retain(tracker: &mut DataChangedTracker, agent: &str, store: usize) {
        tracker.make_room(agent);
        tracker.last_received_at += 1;
        let event = GrantDataChangedEvent {
            grant_id: "g".to_string(),
            agent_id: agent.to_string(),
            group_id: GROUP.to_string(),
            store_id: store.to_string(),
            revision: 1,
            received_at: tracker.last_received_at,
        };
        tracker.entries.insert(
            event.key(),
            RetainedChange {
                machine: MachineId([7; 32]),
                event,
                watch_confirmed: false,
                resynced_revision: 0,
                held_resynced: false,
            },
        );
    }
    let count = |tracker: &DataChangedTracker, agent: &str| {
        tracker
            .entries
            .keys()
            .filter(|key| key.agent_id == agent)
            .count()
    };
    let mut tracker = DataChangedTracker::default();
    retain(&mut tracker, "small", 0);
    let mut large = 0;
    while tracker.entries.len() < MAX_RETAINED_DATA_CHANGES {
        let agent = format!("large-{}", large / MAX_RETAINED_DATA_CHANGES_PER_SENDER);
        retain(&mut tracker, &agent, large);
        large += 1;
    }
    for store in 0..3 {
        retain(&mut tracker, "late", store);
    }
    assert_eq!(tracker.entries.len(), MAX_RETAINED_DATA_CHANGES);
    assert_eq!(count(&tracker, "small"), 1);
    assert_eq!(count(&tracker, "late"), 3);
}

/// WHY: a grantee whose data-read route is full drops the notice and
/// withholds the gossip ACK. The granted agent keeps the notice only if it
/// waits for that ACK and never takes a raw-QUIC receipt for it.
#[test]
fn sharecap_data_changed_is_delivered_only_by_a_gossip_ack() {
    let config = send_config();
    assert!(config.require_gossip && config.require_gossip_ack);
    assert!(!config.prefer_raw_quic_if_connected);
}

/// WHY: a granted agent whose older watch file was restored still has the
/// watch, so nothing registers it again. Its lower revisions must make
/// listeners re-read, and late repeats of one must not do so again.
#[tokio::test(start_paused = true)]
async fn sharecap_data_changed_lower_revision_without_a_new_watch_gives_one_resync() {
    let now = unix_secs();
    let (grantor, _gdir, _owner, grantee, _edir, _gm, grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now - 30, now + 3_600).await;
    let from = (grantor.agent.agent_id(), grantor.agent.machine_id());
    let mut rx = grantee.broadcast_tx.subscribe();
    handle_data_changed_notice(&grantee, from.0, from.1, notice(&grant, 1_000)).await;
    assert_eq!(next_event(&mut rx).await.data["revision"], 1_000);

    for revision in [1_000, 9, 10] {
        handle_data_changed_notice(&grantee, from.0, from.1, notice(&grant, revision)).await;
        assert_eq!(tracker(&grantee).resync_scheduled, revision != 1_000);
    }
    assert_eq!(
        next_event(&mut rx).await.event_type,
        GRANT_DATA_RESYNC_EVENT
    );
    for revision in [9, 10, 1_000] {
        handle_data_changed_notice(&grantee, from.0, from.1, notice(&grant, revision)).await;
    }
    assert!(!tracker(&grantee).resync_scheduled, "repeats are ignored");
    assert!(rx.try_recv().is_err());

    handle_data_changed_notice(&grantee, from.0, from.1, notice(&grant, 11)).await;
    assert_eq!(
        next_event(&mut rx).await.event_type,
        GRANT_DATA_RESYNC_EVENT,
        "a later change is not covered by the earlier resync"
    );

    read_with_confirmed_watch(&grantee, from).await;
    handle_data_changed_notice(&grantee, from.0, from.1, notice(&grant, 12)).await;
    assert_eq!(next_event(&mut rx).await.data["revision"], 12);
}

/// WHY: a listener that answers `resync` by reconnecting with `?backfill`
/// must not get another one each time while an entry cannot be verified.
#[tokio::test(start_paused = true)]
async fn sharecap_data_changed_held_backfill_gives_one_resync() {
    let now = unix_secs();
    let (grantor, _gdir, _owner, grantee, _edir, _gm, grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now - 30, now + 3_600).await;
    let from = (grantor.agent.agent_id(), grantor.agent.machine_id());
    let mut rx = grantee.broadcast_tx.subscribe();
    handle_data_changed_notice(&grantee, from.0, from.1, notice(&grant, 1)).await;
    assert_eq!(
        next_event(&mut rx).await.event_type,
        GRANT_DATA_CHANGED_EVENT
    );
    let revocations = grantee.agent.revocation_set();
    for round in ["first hold", "second hold"] {
        let readable = std::mem::replace(
            &mut *revocations.write().await,
            crate::revocation::RevocationSet::quarantined_carrier(
                crate::revocation::REVOCATION_CARRIER_V1,
            ),
        );
        assert!(active_grant_data_changes_for_backfill(&grantee, 10)
            .await
            .is_empty());
        assert_eq!(
            next_event(&mut rx).await.event_type,
            GRANT_DATA_RESYNC_EVENT,
            "{round}"
        );
        for _ in 0..3 {
            active_grant_data_changes_for_backfill(&grantee, 10).await;
            assert!(!tracker(&grantee).resync_scheduled, "{round}: no loop");
        }
        *revocations.write().await = readable;
        assert_eq!(
            active_grant_data_changes_for_backfill(&grantee, 10)
                .await
                .len(),
            1,
            "{round}: replayed once it can be verified"
        );
    }
}

/// WHY: the dedupe keys of a webhook sink outlive a restart of the granted
/// agent's revisions. A sink that was sent revision 10 before the restart must
/// be sent the new revision 10 too, but no event twice.
#[tokio::test(start_paused = true)]
async fn webhook_sharecap_data_changed_restarted_revision_is_delivered() {
    use crate::server::webhook::grant_data_seam::deliver as to_webhook;
    let now = unix_secs();
    let (grantor, _gdir, _owner, grantee, dir, _gm, grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now - 30, now + 3_600).await;
    let from = (grantor.agent.agent_id(), grantor.agent.machine_id());
    let db = dir.path().join("dedupe.db");
    let mut rx = grantee.broadcast_tx.subscribe();
    for revision in [10, 1_000] {
        handle_data_changed_notice(&grantee, from.0, from.1, notice(&grant, revision)).await;
        let event = next_event(&mut rx).await;
        assert_eq!(
            to_webhook(&grantee, &db, event.clone()).await,
            [Some(revision)]
        );
        assert!(to_webhook(&grantee, &db, event).await.is_empty());
    }

    read_with_confirmed_watch(&grantee, from).await;
    handle_data_changed_notice(&grantee, from.0, from.1, notice(&grant, 10)).await;
    let restarted = next_event(&mut rx).await;
    assert_eq!(restarted.data["revision"], 10);
    assert_eq!(
        to_webhook(&grantee, &db, restarted.clone()).await,
        [Some(10)]
    );
    assert!(to_webhook(&grantee, &db, restarted).await.is_empty());
}

/// WHY: a client answers `resync` by reconnecting with `?backfill`. A replay
/// that does not fit the outbound queue must not itself cause a `resync`, or
/// the client reconnects for ever.
#[tokio::test]
async fn sharecap_data_changed_ws_backfill_larger_than_the_queue_is_complete() {
    use crate::server::ws::WS_OUTBOUND_CAPACITY;
    use futures_util::StreamExt as _;
    const STORES_PER_GRANT: usize = 40;
    const GRANTS_PER_SENDER: usize = 6;
    let now = unix_secs();
    let (_grantor, _gdir, _owner, grantee, _edir, _gm, _grant) =
        setup_grantor_and_grantee(DataAccess::Ro, now - 30, now + 3_600).await;
    let held = grantee.agent.share_grant_store().expect("grants");
    let owner = UserKeypair::generate().expect("owner");
    let mut sent = 0;
    while sent <= WS_OUTBOUND_CAPACITY {
        let sender = AgentId(rand::random());
        grantee
            .contacts
            .write()
            .await
            .set_trust(&sender, crate::contacts::TrustLevel::Known);
        for _ in 0..GRANTS_PER_SENDER {
            let stores: Vec<String> = (0..STORES_PER_GRANT).map(|i| format!("s{i}")).collect();
            let grant = ShareGrant::sign(
                &owner,
                rand::random(),
                Grantee::Agent(grantee.agent.agent_id()),
                vec![sender],
                stores
                    .iter()
                    .map(|store| ShareCap::Data {
                        group: GROUP.to_string(),
                        store: store.clone(),
                        access: DataAccess::Ro,
                    })
                    .collect(),
                now - 30,
                now + 3_600,
            )
            .expect("sign");
            held.accept(grant.clone(), now).await.expect("accept");
            for store_id in stores {
                let notice = DataChangedNotice {
                    store_id,
                    ..notice(&grant, 1)
                };
                handle_data_changed_notice(&grantee, sender, MachineId([7; 32]), notice).await;
                sent += 1;
            }
        }
    }
    assert_eq!(tracker(&grantee).entries.len(), sent);

    let app = axum::Router::new()
        .route("/ws", axum::routing::get(crate::server::ws::ws_handler))
        .layer(axum::Extension(
            crate::server::rider_auth::ActorContext::Owner { durable: true },
        ))
        .with_state(Arc::clone(&grantee));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let (mut client, _) =
        tokio_tungstenite::connect_async(format!("ws://{addr}/ws?backfill={sent}"))
            .await
            .expect("connect");
    let mut kinds: Vec<String> = Vec::new();
    while kinds.last().is_none_or(|kind| kind != "live") {
        let frame = tokio::time::timeout(Duration::from_secs(20), client.next())
            .await
            .expect("frame in time")
            .expect("open")
            .expect("frame");
        let json: serde_json::Value =
            serde_json::from_str(frame.to_text().expect("text")).expect("json");
        let kind = json["type"].as_str().expect("type");
        if kind != "pong" {
            kinds.push(kind.to_string());
        }
    }
    assert_eq!(kinds.remove(0), "connected");
    assert_eq!(kinds.pop().as_deref(), Some("live"));
    assert_eq!(kinds.len(), sent);
    assert!(kinds.iter().all(|kind| kind == GRANT_DATA_CHANGED_EVENT));
    server.abort();
}

#[test]
fn xx318_grant_data_changed_event_serializes_all_fields_and_matching_received_at_utc() {
    const VECTOR_MS: u64 = 1_798_645_440_123;
    const VECTOR_UTC: &str = "2026-12-30T15:44:00.123Z";

    let ev = GrantDataChangedEvent {
        grant_id: "aa".repeat(32),
        agent_id: "bb".repeat(32),
        group_id: "cc".repeat(32),
        store_id: "store-1".to_string(),
        revision: 9,
        received_at: VECTOR_MS,
    };
    let val = serde_json::to_value(&ev).expect("serialize GrantDataChangedEvent");
    assert_eq!(val["grant_id"], "aa".repeat(32));
    assert_eq!(val["agent_id"], "bb".repeat(32));
    assert_eq!(val["group_id"], "cc".repeat(32));
    assert_eq!(val["store_id"], "store-1");
    assert_eq!(val["revision"], 9);
    assert_eq!(val["received_at"], VECTOR_MS);
    assert_eq!(val["received_at_utc"], VECTOR_UTC);
    assert_eq!(
        x0x_api::timestamp::parse_utc_rfc3339_ms(val["received_at_utc"].as_str().unwrap()),
        Some(VECTOR_MS)
    );
    let round_trip: GrantDataChangedEvent =
        serde_json::from_value(val).expect("deserialize ignores additive received_at_utc");
    assert_eq!(round_trip, ev);
}
