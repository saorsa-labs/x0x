//! #2986: multi-daemon e2e for displaced self-leave convergence and the
//! four-daemon leave-first boundary.
//!
//! Runs in-process daemons (`x0x::server::serve`) on a private loopback QUIC
//! mesh, driven through the public HTTP API only:
//!
//! 1. Three-daemon convergence: owner A removes C while isolated so admin B
//!    leaves on the stale parent revision and arms bounded resend. Once A
//!    reconnects and receives B's displaced self-leave, A commits a follow-up
//!    removal of B with no fork quarantine.
//! 2. Four-daemon leave-first boundary (Fable condition 5): fourth member D
//!    applies B's self-leave before seeing A's removal of C. A still converges
//!    cleanly without quarantine; D refuses A's conflicting branch, stays on
//!    the leave branch (still seating C), and records fork quarantine.
//!    Convergence invariant 1 applies only to nodes that applied the admin's
//!    commit first; D's leave-first branch is recorded here, not fixed.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Once;
use std::time::Duration;

use serde_json::{json, Value};
use x0x::server::{serve_with_options, DaemonConfig, ServeOptions, ServerHandle};

static FAST_REDELIVERY_ENV: Once = Once::new();

fn configure_fast_redelivery() {
    FAST_REDELIVERY_ENV.call_once(|| {
        std::env::set_var(
            "X0X_TEST_GROUP_REDELIVERY_SCHEDULE_MS",
            "1500,3500,7000,14000,25000,40000",
        );
    });
}

struct Daemon {
    handle: ServerHandle,
    api: SocketAddr,
    token: String,
    agent_id: String,
    data_dir: PathBuf,
    identity_dir: PathBuf,
    _dir: tempfile::TempDir,
}

fn free_udp_port() -> u16 {
    let sock = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("bind probe udp socket");
    sock.local_addr().expect("probe local_addr").port()
}

async fn call(
    client: &reqwest::Client,
    daemon: &Daemon,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut request = client
        .request(method, format!("http://{}{path}", daemon.api))
        .bearer_auth(&daemon.token);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.expect("http request");
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn wait_for<F, Fut>(limit: Duration, label: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let reached = tokio::time::timeout(limit, async {
        let mut ticker = tokio::time::interval(Duration::from_millis(200));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if cond().await {
                return;
            }
        }
    })
    .await;
    assert!(reached.is_ok(), "timed out waiting for: {label}");
}

async fn start_with_dirs(
    client: &reqwest::Client,
    dir: tempfile::TempDir,
    data_dir: PathBuf,
    identity_dir: PathBuf,
    quic_port: u16,
    network_id: &str,
    bootstrap: Vec<SocketAddr>,
) -> Daemon {
    tokio::fs::create_dir_all(&identity_dir)
        .await
        .expect("mkdir identity");
    tokio::fs::create_dir_all(&data_dir)
        .await
        .expect("mkdir data");
    let config: DaemonConfig = serde_json::from_value(json!({
        "api_address": "127.0.0.1:0",
        "bind_address": format!("127.0.0.1:{quic_port}"),
        "bootstrap_peers": bootstrap,
        "network_id": network_id,
        "mdns_enabled": false,
        "port_mapping_enabled": false,
        "update": {"enabled": false},
        "data_dir": data_dir,
        "identity_dir": identity_dir,
    }))
    .expect("daemon config");
    let handle = serve_with_options(
        config.clone(),
        ServeOptions {
            skip_update_check: true,
            self_update_enabled: false,
            cli_disable_peer_cache: true,
            ..ServeOptions::default()
        },
    )
    .await
    .expect("serve_with_options() starts");
    let token_path = config.data_dir.join("api-token");
    let token = tokio::time::timeout(Duration::from_secs(15), async {
        let mut ticker = tokio::time::interval(Duration::from_millis(50));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Ok(raw) = tokio::fs::read_to_string(&token_path).await {
                let trimmed = raw.trim().to_string();
                if !trimmed.is_empty() {
                    return trimmed;
                }
            }
        }
    })
    .await
    .expect("timed out waiting for api-token file");
    let mut daemon = Daemon {
        api: handle.local_addr(),
        handle,
        token,
        agent_id: String::new(),
        data_dir,
        identity_dir,
        _dir: dir,
    };
    let (status, id_body) = call(client, &daemon, reqwest::Method::GET, "/agent", None).await;
    assert_eq!(status, 200, "GET /agent failed: {id_body}");
    daemon.agent_id = id_body["agent_id"].as_str().expect("agent_id").to_string();
    daemon
}

async fn start(
    client: &reqwest::Client,
    quic_port: u16,
    network_id: &str,
    bootstrap: Vec<SocketAddr>,
) -> Daemon {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let identity_dir = dir.path().join("identity");
    start_with_dirs(
        client,
        dir,
        data_dir,
        identity_dir,
        quic_port,
        network_id,
        bootstrap,
    )
    .await
}

async fn restart_daemon(
    client: &reqwest::Client,
    daemon: Daemon,
    quic_port: u16,
    network_id: &str,
    bootstrap: Vec<SocketAddr>,
) -> Daemon {
    let Daemon {
        handle,
        data_dir,
        identity_dir,
        _dir,
        ..
    } = daemon;
    handle
        .shutdown_and_wait()
        .await
        .expect("daemon shutdown before restart");
    start_with_dirs(
        client,
        _dir,
        data_dir,
        identity_dir,
        quic_port,
        network_id,
        bootstrap,
    )
    .await
}

/// Restart with no way to reach a peer. An empty bootstrap list is not enough,
/// because a daemon also dials the peer addresses it has saved.
async fn restart_isolated(
    client: &reqwest::Client,
    daemon: Daemon,
    quic_port: u16,
    network_id: &str,
) -> Daemon {
    let Daemon {
        handle,
        data_dir,
        identity_dir,
        _dir,
        ..
    } = daemon;
    handle
        .shutdown_and_wait()
        .await
        .expect("daemon shutdown before isolated restart");
    if let Err(error) = tokio::fs::remove_file(data_dir.join("peer-evidence.bin")).await {
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::NotFound,
            "forget saved peer addresses: {error}"
        );
    }
    start_with_dirs(
        client,
        _dir,
        data_dir,
        identity_dir,
        quic_port,
        network_id,
        Vec::new(),
    )
    .await
}

async fn assert_no_peers(client: &reqwest::Client, daemon: &Daemon) {
    let (st, body) = call(client, daemon, reqwest::Method::GET, "/peers", None).await;
    assert_eq!(st, 200, "GET /peers failed: {body}");
    assert_eq!(
        body["peers"].as_array().map(Vec::len),
        Some(0),
        "the isolated daemon must have no peer: {body}"
    );
}

async fn wait_peered(client: &reqwest::Client, daemon: &Daemon, min_peers: usize, label: &str) {
    wait_for(Duration::from_secs(30), label, || async {
        let (st, body) = call(client, daemon, reqwest::Method::GET, "/peers", None).await;
        st == 200
            && body["peers"]
                .as_array()
                .is_some_and(|peers| peers.len() >= min_peers)
    })
    .await;
}

async fn join_by_invite(
    client: &reqwest::Client,
    owner: &Daemon,
    joiner: &Daemon,
    group_id: &str,
    display_name: &str,
) -> String {
    let (st, inv) = call(
        client,
        owner,
        reqwest::Method::POST,
        &format!("/groups/{group_id}/invite"),
        Some(json!({})),
    )
    .await;
    assert!(st == 200 || st == 201, "create invite failed ({st}): {inv}");
    let invite_link = inv["invite_link"]
        .as_str()
        .or_else(|| inv["invite"].as_str())
        .expect("invite_link")
        .to_string();

    let (st, joined) = call(
        client,
        joiner,
        reqwest::Method::POST,
        "/groups/join",
        Some(json!({ "invite": invite_link, "display_name": display_name })),
    )
    .await;
    assert!(
        st == 200 || st == 201 || st == 202,
        "join failed ({st}): {joined}"
    );
    let joiner_gid = joined["group_id"].as_str().unwrap_or(group_id).to_string();

    wait_for(
        Duration::from_secs(30),
        &format!("{display_name} seated on owner and local"),
        || async {
            let (ost, om) = call(
                client,
                owner,
                reqwest::Method::GET,
                &format!("/groups/{group_id}/members"),
                None,
            )
            .await;
            let on_owner = ost == 200 && is_active_member(&om, &joiner.agent_id);
            let (jst, jm) = call(
                client,
                joiner,
                reqwest::Method::GET,
                &format!("/groups/{joiner_gid}/members"),
                None,
            )
            .await;
            let on_joiner = jst == 200 && is_active_member(&jm, &joiner.agent_id);
            on_owner && on_joiner
        },
    )
    .await;
    joiner_gid
}

fn is_active_member(members_body: &Value, agent_id: &str) -> bool {
    members_body["members"].as_array().is_some_and(|members| {
        members.iter().any(|m| {
            let id = m["agent_id"].as_str().unwrap_or_default();
            let state = m["state"].as_str();
            id.eq_ignore_ascii_case(agent_id)
                && state.is_some_and(|s| s.eq_ignore_ascii_case("active"))
        })
    })
}

async fn group_revision(client: &reqwest::Client, daemon: &Daemon, group_id: &str) -> Option<u64> {
    let (st, body) = call(
        client,
        daemon,
        reqwest::Method::GET,
        &format!("/groups/{group_id}/state"),
        None,
    )
    .await;
    (st == 200)
        .then(|| body["state_revision"].as_u64())
        .flatten()
}

async fn group_info_json(client: &reqwest::Client, daemon: &Daemon, group_id: &str) -> Value {
    let (st, body) = call(
        client,
        daemon,
        reqwest::Method::GET,
        &format!("/groups/{group_id}"),
        None,
    )
    .await;
    assert_eq!(st, 200, "GET /groups/{group_id} failed: {body}");
    body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue2986_three_daemon_displaced_self_leave_converges_via_resend() {
    configure_fast_redelivery();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .expect("http client");
    let plane = format!("x0x-test-2986-3d-{}", rand::random::<u32>());

    let b_port = free_udp_port();
    let c_port = free_udp_port();
    let a_port = free_udp_port();
    let b_addr: SocketAddr = format!("127.0.0.1:{b_port}").parse().unwrap();

    let b = start(&client, b_port, &plane, Vec::new()).await;
    let c = start(&client, c_port, &plane, vec![b_addr]).await;
    let a = start(&client, a_port, &plane, vec![b_addr]).await;

    wait_peered(&client, &a, 1, "A peered").await;
    wait_peered(&client, &b, 2, "B peered").await;
    wait_peered(&client, &c, 1, "C peered").await;

    let (st, created) = call(
        &client,
        &a,
        reqwest::Method::POST,
        "/groups",
        Some(json!({
            "name": "soak-main-2986-3d",
            "description": "3-daemon displaced self-leave test",
            "preset": "public_open",
        })),
    )
    .await;
    assert!(
        st == 200 || st == 201,
        "create group failed ({st}): {created}"
    );
    let gid = created["group_id"].as_str().expect("group_id").to_string();

    let b_gid = join_by_invite(&client, &a, &b, &gid, "bob").await;
    let _c_gid = join_by_invite(&client, &a, &c, &gid, "charlie").await;

    let (st, promoted) = call(
        &client,
        &a,
        reqwest::Method::PATCH,
        &format!("/groups/{gid}/members/{}/role", b.agent_id),
        Some(json!({ "role": "admin" })),
    )
    .await;
    assert_eq!(st, 200, "promote B failed: {promoted}");

    let shared_rev = group_revision(&client, &a, &gid)
        .await
        .expect("A revision after promote");
    wait_for(
        Duration::from_secs(30),
        "B catches up to shared_rev",
        || async { group_revision(&client, &b, &b_gid).await == Some(shared_rev) },
    )
    .await;

    // Isolate A so its removal of C cannot reach B before B leaves.
    let iso_port = free_udp_port();
    let a = restart_isolated(&client, a, iso_port, &plane).await;

    let (st, removed_c) = call(
        &client,
        &a,
        reqwest::Method::DELETE,
        &format!("/groups/{gid}/members/{}", c.agent_id),
        None,
    )
    .await;
    assert_eq!(st, 200, "isolated A remove C failed: {removed_c}");
    assert_no_peers(&client, &a).await;
    assert_eq!(
        group_revision(&client, &a, &gid).await,
        Some(shared_rev + 1)
    );

    // B is still at `shared_rev` and self-leaves; its initial volley cannot
    // reach isolated A, so B's bounded resend (Part 3) must deliver it later.
    let (st, left_b) = call(
        &client,
        &b,
        reqwest::Method::DELETE,
        &format!("/groups/{b_gid}"),
        None,
    )
    .await;
    assert_eq!(st, 200, "B self-leave failed: {left_b}");

    // Reconnect A to B on a fresh UDP port so B's bounded resend reaches A.
    let reconnect_port = free_udp_port();
    let a = restart_daemon(&client, a, reconnect_port, &plane, vec![b_addr]).await;
    wait_peered(&client, &a, 1, "reconnected A peered with B").await;
    let _ = call(
        &client,
        &a,
        reqwest::Method::POST,
        "/announce",
        Some(json!({})),
    )
    .await;

    wait_for(
        Duration::from_secs(35),
        "A commits follow-up removal of B from displaced self-leave",
        || async {
            let (st, m) = call(
                &client,
                &a,
                reqwest::Method::GET,
                &format!("/groups/{gid}/members"),
                None,
            )
            .await;
            st == 200
                && !is_active_member(&m, &b.agent_id)
                && !is_active_member(&m, &c.agent_id)
                && is_active_member(&m, &a.agent_id)
        },
    )
    .await;

    let a_info = group_info_json(&client, &a, &gid).await;
    assert_eq!(
        group_revision(&client, &a, &gid).await,
        Some(shared_rev + 2),
        "A must advance by +1 for C's removal and +1 for B's follow-up removal"
    );
    assert!(
        a_info["fork_quarantine"].is_null(),
        "A must NOT be fork-quarantined after displaced self-leave: {a_info}"
    );

    a.handle.shutdown_and_wait().await.expect("shutdown A");
    b.handle.shutdown_and_wait().await.expect("shutdown B");
    c.handle.shutdown_and_wait().await.expect("shutdown C");
}

/// Fable condition 5: four-daemon test recording today's behaviour when a
/// fourth member D applies B's self-leave before A's concurrent removal of C.
///
/// Convergence invariant 1 applies only to nodes that applied the admin's
/// commit first (here A). D applies B's leave at `r+1`, then refuses A's
/// follow-up commit (built on A's `r+1` branch), stays on the leave branch
/// with C still active, and sets fork quarantine. This test pins today's
/// behaviour without changing it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue2986_four_daemon_member_applying_leave_first_records_fork_quarantine() {
    configure_fast_redelivery();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .expect("http client");
    let plane = format!("x0x-test-2986-4d-{}", rand::random::<u32>());

    let d_port = free_udp_port();
    let b_port = free_udp_port();
    let c_port = free_udp_port();
    let a_port = free_udp_port();
    let d_addr: SocketAddr = format!("127.0.0.1:{d_port}").parse().unwrap();
    let b_addr: SocketAddr = format!("127.0.0.1:{b_port}").parse().unwrap();

    let d = start(&client, d_port, &plane, Vec::new()).await;
    let b = start(&client, b_port, &plane, vec![d_addr]).await;
    let c = start(&client, c_port, &plane, vec![d_addr]).await;
    let a = start(&client, a_port, &plane, vec![d_addr, b_addr]).await;

    wait_peered(&client, &d, 3, "D peered with A, B, C").await;
    wait_peered(&client, &a, 2, "A peered").await;
    wait_peered(&client, &b, 2, "B peered").await;

    let (st, created) = call(
        &client,
        &a,
        reqwest::Method::POST,
        "/groups",
        Some(json!({
            "name": "soak-main-2986-4d",
            "description": "4-daemon leave-first boundary test",
            "preset": "public_open",
        })),
    )
    .await;
    assert!(
        st == 200 || st == 201,
        "create group failed ({st}): {created}"
    );
    let gid = created["group_id"].as_str().expect("group_id").to_string();

    let b_gid = join_by_invite(&client, &a, &b, &gid, "bob").await;
    let _c_gid = join_by_invite(&client, &a, &c, &gid, "charlie").await;
    let d_gid = join_by_invite(&client, &a, &d, &gid, "dave").await;

    let (st, promoted) = call(
        &client,
        &a,
        reqwest::Method::PATCH,
        &format!("/groups/{gid}/members/{}/role", b.agent_id),
        Some(json!({ "role": "admin" })),
    )
    .await;
    assert_eq!(st, 200, "promote B failed: {promoted}");

    let shared_rev = group_revision(&client, &a, &gid)
        .await
        .expect("A revision after promote");
    wait_for(
        Duration::from_secs(30),
        "B and D catch up to shared_rev",
        || async {
            group_revision(&client, &b, &b_gid).await == Some(shared_rev)
                && group_revision(&client, &d, &d_gid).await == Some(shared_rev)
        },
    )
    .await;

    // Isolate A so A's removal of C cannot reach B or D.
    let iso_port = free_udp_port();
    let a = restart_isolated(&client, a, iso_port, &plane).await;

    let (st, removed_c) = call(
        &client,
        &a,
        reqwest::Method::DELETE,
        &format!("/groups/{gid}/members/{}", c.agent_id),
        None,
    )
    .await;
    assert_eq!(st, 200, "isolated A remove C failed: {removed_c}");
    assert_no_peers(&client, &a).await;
    assert_eq!(
        group_revision(&client, &a, &gid).await,
        Some(shared_rev + 1)
    );

    // B leaves while connected to D (and still at shared_rev). D applies B's
    // leave FIRST at `shared_rev + 1`.
    let (st, left_b) = call(
        &client,
        &b,
        reqwest::Method::DELETE,
        &format!("/groups/{b_gid}"),
        None,
    )
    .await;
    assert_eq!(st, 200, "B self-leave failed: {left_b}");

    wait_for(
        Duration::from_secs(30),
        "D applies B's leave first at shared_rev + 1",
        || async {
            let rev_ok = group_revision(&client, &d, &d_gid).await == Some(shared_rev + 1);
            let (st, m) = call(
                &client,
                &d,
                reqwest::Method::GET,
                &format!("/groups/{d_gid}/members"),
                None,
            )
            .await;
            rev_ok
                && st == 200
                && !is_active_member(&m, &b.agent_id)
                && is_active_member(&m, &c.agent_id)
        },
    )
    .await;

    // Reconnect A to D and B on a fresh UDP port.
    let reconnect_port = free_udp_port();
    let a = restart_daemon(&client, a, reconnect_port, &plane, vec![d_addr, b_addr]).await;
    wait_peered(&client, &a, 2, "reconnected A peered with D and B").await;
    let _ = call(
        &client,
        &a,
        reqwest::Method::POST,
        "/announce",
        Some(json!({})),
    )
    .await;

    // Convergence invariant (limited to nodes that applied the admin's commit
    // first): A receives B's displaced leave via B's resend, commits B's
    // follow-up removal at `shared_rev + 2`, and is NOT fork-quarantined.
    wait_for(
        Duration::from_secs(35),
        "A converges to shared_rev + 2 without quarantine",
        || async {
            let (st, m) = call(
                &client,
                &a,
                reqwest::Method::GET,
                &format!("/groups/{gid}/members"),
                None,
            )
            .await;
            st == 200
                && group_revision(&client, &a, &gid).await == Some(shared_rev + 2)
                && !is_active_member(&m, &b.agent_id)
                && !is_active_member(&m, &c.agent_id)
                && is_active_member(&m, &d.agent_id)
        },
    )
    .await;
    let a_info = group_info_json(&client, &a, &gid).await;
    assert!(
        a_info["fork_quarantine"].is_null(),
        "A applied its own commit first and must stay unquarantined: {a_info}"
    );

    // Record today's behaviour on D (which applied B's leave first): once D
    // receives A's follow-up commit (rev `shared_rev + 2`, prev_state_hash = Ha
    // != D's Hb), D refuses it, stays at `shared_rev + 1` on the leave branch
    // with C still active, and sets `fork_quarantine`.
    wait_for(
        Duration::from_secs(35),
        "D receives A's conflicting follow-up commit and records fork_quarantine",
        || async {
            let info = group_info_json(&client, &d, &d_gid).await;
            !info["fork_quarantine"].is_null()
        },
    )
    .await;
    let d_info = group_info_json(&client, &d, &d_gid).await;
    let (st, d_members) = call(
        &client,
        &d,
        reqwest::Method::GET,
        &format!("/groups/{d_gid}/members"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        group_revision(&client, &d, &d_gid).await,
        Some(shared_rev + 1),
        "D stays on the leave branch at shared_rev + 1"
    );
    assert!(
        is_active_member(&d_members, &c.agent_id),
        "D stays on the leave branch where C is still active"
    );
    assert!(
        !d_info["fork_quarantine"].is_null(),
        "D records today's fork_quarantine when applying B's leave before A's commit"
    );

    a.handle.shutdown_and_wait().await.expect("shutdown A");
    b.handle.shutdown_and_wait().await.expect("shutdown B");
    c.handle.shutdown_and_wait().await.expect("shutdown C");
    d.handle.shutdown_and_wait().await.expect("shutdown D");
}
