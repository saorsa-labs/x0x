//! #2872: this build with `group_delivery = "roster"` next to the published
//! v0.73.0 daemon, first as a relay outside the group, then as a member.
//!
//! `scripts/ci/prepare-v073-pinned.sh` installs that daemon before the
//! loopback-only test namespace starts.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use reqwest::Method;
use serde_json::{json, Value};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

const STEP: Duration = Duration::from_secs(120);

struct Daemon {
    child: Child,
    api: String,
    udp: u16,
    client: reqwest::Client,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn released_bin() -> PathBuf {
    let path = std::env::var_os("X0XD_V073_BIN").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("target/v073-pinned/x0xd"),
        PathBuf::from,
    );
    assert!(
        path.is_file(),
        "{} is missing; run scripts/ci/prepare-v073-pinned.sh or set X0XD_V073_BIN",
        path.display()
    );
    path
}

fn this_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_x0xd"))
}

async fn until<T>(what: &str, mut step: impl AsyncFnMut() -> Option<T>) -> T {
    let mut poll = tokio::time::interval(Duration::from_millis(200));
    tokio::time::timeout(STEP, async {
        loop {
            poll.tick().await;
            if let Some(value) = step().await {
                return value;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("not reached: {what}"))
}

impl Daemon {
    async fn start(
        bin: &Path,
        root: &Path,
        name: &str,
        bootstrap: &[&Daemon],
        gossip: &str,
    ) -> Self {
        let home = root.join(name);
        let (data, identity) = (home.join("data"), home.join("identity"));
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&identity).unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let peers: Vec<String> = bootstrap
            .iter()
            .map(|peer| format!("127.0.0.1:{}", peer.udp))
            .collect();
        let config = home.join("config.toml");
        std::fs::write(
            &config,
            format!(
                "bind_address = \"127.0.0.1:{udp}\"\n\
                 api_address = \"127.0.0.1:0\"\n\
                 data_dir = {data:?}\n\
                 identity_dir = {identity:?}\n\
                 network_id = \"x0x.test.2872\"\n\
                 mdns_enabled = false\n\
                 port_mapping_enabled = false\n\
                 rendezvous_enabled = false\n\
                 bootstrap_peers = {peers:?}\n\
                 [update]\n\
                 enabled = false\n\
                 [gossip]\n\
                 {gossip}\n"
            ),
        )
        .unwrap();
        let log = std::fs::File::create(home.join("daemon.log")).unwrap();
        let child = Command::new(bin)
            .args(["--name", name, "--config"])
            .arg(&config)
            .args(["--no-hard-coded-bootstrap", "--no-port-mapping"])
            .env("X0X_HOME", &home)
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut daemon = Self {
            child,
            api: String::new(),
            udp,
            client: reqwest::Client::new(),
        };
        let (api, token) = until(&format!("{name} serves its API"), async || {
            let api = std::fs::read_to_string(data.join("api.port")).ok()?;
            let token = std::fs::read_to_string(data.join("api-token")).ok()?;
            let ready = !api.trim().is_empty() && !token.trim().is_empty();
            ready.then(|| (api.trim().to_string(), token.trim().to_string()))
        })
        .await;
        daemon.api = format!("http://{api}");
        let bearer = format!("Bearer {token}").parse().unwrap();
        daemon.client = reqwest::Client::builder()
            .default_headers(
                [(reqwest::header::AUTHORIZATION, bearer)]
                    .into_iter()
                    .collect(),
            )
            .timeout(Duration::from_secs(25))
            .build()
            .unwrap();
        daemon
    }

    async fn call(&self, method: Method, path: &str, body: Value) -> Option<Value> {
        let response = self
            .client
            .request(method, format!("{}{path}", self.api))
            .json(&body)
            .send()
            .await
            .ok()?;
        let accepted = response.status().is_success();
        response.json().await.ok().filter(|_| accepted)
    }

    async fn get(&self, path: &str) -> Option<Value> {
        self.call(Method::GET, path, json!({})).await
    }

    async fn put(&self, store: &str, key: &str, value: &str) {
        let path = format!("/stores/{}/{key}", store.replace('/', "%2F"));
        let body = json!({"value": BASE64.encode(value), "content_type": "text/plain"});
        until(&format!("put {key}"), async || {
            self.call(Method::PUT, &path, body.clone()).await
        })
        .await;
    }

    async fn wait_value(&self, store: &str, key: &str, value: &str) {
        let path = format!("/stores/{}/{key}", store.replace('/', "%2F"));
        until(&format!("read {key}"), async || {
            let body = self.get(&path).await?;
            (body["value"] == BASE64.encode(value)).then_some(())
        })
        .await;
    }

    /// Inbound frames on topics that v0.73.0 has no class for. Group store
    /// topics are among them.
    async fn unclassed_frames(&self) -> u64 {
        let body = self.get("/diagnostics/gossip").await.expect("diagnostics");
        body["inbound_by_topic"]["other"]
            .as_object()
            .map_or(0, |kinds| {
                kinds
                    .values()
                    .filter_map(|kind| kind["frames"].as_u64())
                    .sum()
            })
    }
}

/// `owner` creates a private group, `joiner` joins it, and both open one store.
async fn share_store(owner: &Daemon, joiner: &Daemon) -> String {
    let group = until("create the group", async || {
        let body = json!({"name": "roster", "display_name": "owner", "preset": "private_secure"});
        owner.call(Method::POST, "/groups", body).await
    })
    .await["group_id"]
        .as_str()
        .unwrap()
        .to_string();
    let invite = owner
        .call(Method::POST, &format!("/groups/{group}/invite"), json!({}))
        .await
        .expect("invite");
    until("join the group", async || {
        let body = json!({"invite": invite["invite_link"], "display_name": "joiner"});
        joiner.call(Method::POST, "/groups/join", body).await
    })
    .await;
    let mut stores = Vec::new();
    for daemon in [owner, joiner] {
        let opened = until("open the store", async || {
            let path = format!("/groups/{group}/stores");
            daemon
                .call(Method::POST, &path, json!({"name": "wiki"}))
                .await
        })
        .await;
        stores.push(opened["id"].as_str().unwrap().to_string());
    }
    assert_eq!(stores[0], stores[1]);
    stores.remove(0)
}

/// Store frames that a v0.73.0 relay gets while two members exchange writes.
async fn frames_at_released_relay(mode: &str) -> u64 {
    let root = tempfile::tempdir().unwrap();
    let gossip = format!("group_delivery = \"{mode}\"");
    let relay = Daemon::start(&released_bin(), root.path(), "relay", &[], "relay = true").await;
    let a = Daemon::start(&this_bin(), root.path(), "a", &[&relay], &gossip).await;
    let b = Daemon::start(&this_bin(), root.path(), "b", &[&relay, &a], &gossip).await;
    let store = share_store(&a, &b).await;
    a.put(&store, "setup", "a").await;
    b.wait_value(&store, "setup", "a").await;
    if mode == "roster" {
        until("a direct path between the members", async || {
            let body = a.get("/diagnostics/state-sync").await?;
            (body["stores"][&store]["delivery"]["path"] == "direct").then_some(())
        })
        .await;
    }
    let mut before = relay.unclassed_frames().await;
    let mut unchanged = 0;
    until("group setup traffic settles", async || {
        let now = relay.unclassed_frames().await;
        unchanged = if now == before { unchanged + 1 } else { 0 };
        before = now;
        (unchanged == 25 || mode == "open").then_some(())
    })
    .await;
    for n in 0..10 {
        let (key, value) = (format!("k{n}"), format!("v{n}"));
        a.put(&store, &key, &value).await;
        b.wait_value(&store, &key, &value).await;
    }
    relay.unclassed_frames().await - before
}

#[tokio::test]
async fn a_v0_73_relay_gets_store_frames_in_open_and_none_in_roster() {
    assert!(
        frames_at_released_relay("open").await > 0,
        "positive control"
    );
    assert_eq!(frames_at_released_relay("roster").await, 0);
}

#[tokio::test]
async fn a_v0_73_member_exchanges_store_writes_with_a_roster_member() {
    let root = tempfile::tempdir().unwrap();
    let roster = "group_delivery = \"roster\"";
    for (n, released_owns) in [true, false].into_iter().enumerate() {
        let root = root.path().join(n.to_string());
        let released = Daemon::start(&released_bin(), &root, "released", &[], "").await;
        let current = Daemon::start(&this_bin(), &root, "current", &[&released], roster).await;
        let store = if released_owns {
            share_store(&released, &current).await
        } else {
            share_store(&current, &released).await
        };
        current.put(&store, "from-current", "1").await;
        released.wait_value(&store, "from-current", "1").await;
        released.put(&store, "from-released", "2").await;
        current.wait_value(&store, "from-released", "2").await;
    }
}
