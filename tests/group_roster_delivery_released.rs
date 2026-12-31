//! #2872: this build with `group_delivery = "roster"` next to the published
//! v0.73.0 daemon, first as a relay outside the group, then as a member.
//!
//! The relay's evidence is its own topic list: v0.73.0 creates state for a
//! topic on the first `EAGER`, `IHAVE`, `IWANT` or anti-entropy operation it
//! accepts, signed or in a control batch, and lists it in
//! `pubsub_stages.topic_caches`. State lasts 10 minutes after the last
//! operation, which is longer than one run. The list does not show a lone
//! `PRUNE`, `GRAFT` or `IDONTWANT`, nor topic ids inside a Leaf Filter DM.
//! `w3h_2872_roster_relay_gets_no_store_frame` covers the first three from raw
//! bytes.
//!
//! Run on Linux; `scripts/ci/prepare-v073-pinned.sh` runs first and installs
//! the released daemon:
//!
//! ```text
//! python3 scripts/dev/test-isolated.py nextest --all-features \
//!     --test group_roster_delivery_released
//! ```

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use reqwest::Method;
use saorsa_gossip_types::TopicId;
use serde_json::{json, Value};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

const STEP: Duration = Duration::from_secs(120);

/// Three anti-entropy rounds are 30 s apart and take about 90 s.
const DIGEST_ROUNDS: Duration = Duration::from_secs(240);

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

async fn until<T>(what: &str, step: impl AsyncFnMut() -> Option<T>) -> T {
    until_within(STEP, what, step).await
}

async fn until_within<T>(
    limit: Duration,
    what: &str,
    mut step: impl AsyncFnMut() -> Option<T>,
) -> T {
    let mut poll = tokio::time::interval(Duration::from_millis(200));
    tokio::time::timeout(limit, async {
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
        let request = self.client.request(method, format!("{}{path}", self.api));
        Self::answer(request.json(&body)).await
    }

    async fn answer(request: reqwest::RequestBuilder) -> Option<Value> {
        let response = request.send().await.ok()?;
        let accepted = response.status().is_success();
        response.json().await.ok().filter(|_| accepted)
    }

    /// `pubsub_stages` with every row: this build pages its topic lists, and
    /// v0.73.0 ignores `limit` and always returns all of them.
    async fn pubsub_stages(&self) -> Option<Value> {
        let mut body = self.get("/diagnostics/gossip?limit=500").await?;
        assert_ne!(body["pubsub_stages_paging"]["truncated"], true);
        Some(body["pubsub_stages"].take())
    }

    async fn get(&self, path: &str) -> Option<Value> {
        Self::answer(self.client.get(format!("{}{path}", self.api))).await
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

    /// Whether this v0.73.0 daemon has state for the store topic or its
    /// `/state-sync` topic.
    async fn has_store_topic(&self, store: &str) -> bool {
        let stages = self.pubsub_stages().await.expect("diagnostics");
        let topics = stages["topic_caches"].as_array().expect("topic list");
        assert!(!topics.is_empty(), "the relay carries gossip");
        [store.to_string(), format!("{store}/state-sync")]
            .iter()
            .map(|name| TopicId::from_entity(name.as_bytes()).to_string())
            .any(|id| topics.iter().any(|row| row["topic"] == id))
    }

    /// Wait until this daemon has run a whole anti-entropy round after the
    /// call. saorsa-gossip runs one round at a time and sends at most one digest
    /// for a topic in each, so the third digest for `store` from now on proves
    /// that the round of the second one started after the call and has ended.
    async fn wait_digest_round(&self, store: &str) {
        let topic = TopicId::from_entity(store.as_bytes()).to_string();
        let digests = async || {
            let stages = self.pubsub_stages().await?;
            let sent = &stages["outbound_by_topic"][&topic]["anti_entropy"]["msgs"];
            Some(sent.as_u64().unwrap_or(0))
        };
        let before = until("the digest count", async || digests().await).await;
        until_within(DIGEST_ROUNDS, "a whole anti-entropy round", async || {
            (digests().await? >= before + 3).then_some(())
        })
        .await;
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

/// Whether store traffic reaches a v0.73.0 relay from the moment that two
/// members start until a digest round after their last write.
async fn store_reaches_released_relay(mode: &str) -> bool {
    let root = tempfile::tempdir().unwrap();
    let gossip = format!("group_delivery = \"{mode}\"");
    let relay = Daemon::start(&released_bin(), root.path(), "relay", &[], "relay = true").await;
    let a = Daemon::start(&this_bin(), root.path(), "a", &[&relay], &gossip).await;
    let b = Daemon::start(&this_bin(), root.path(), "b", &[&relay, &a], &gossip).await;
    let store = share_store(&a, &b).await;
    for n in 0..10 {
        let (key, value) = (format!("k{n}"), format!("v{n}"));
        a.put(&store, &key, &value).await;
        b.wait_value(&store, &key, &value).await;
    }
    let after_writes = relay.has_store_topic(&store).await;
    tokio::join!(a.wait_digest_round(&store), b.wait_digest_round(&store));
    after_writes || relay.has_store_topic(&store).await
}

#[tokio::test]
async fn a_v0_73_relay_learns_the_store_topic_in_open_and_not_in_roster() {
    assert!(
        store_reaches_released_relay("open").await,
        "positive control"
    );
    assert!(!store_reaches_released_relay("roster").await);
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
