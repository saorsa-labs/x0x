#![cfg(test)]
//! `x0x harness` enrolment and rekey against the real member routes.

use super::*;
use crate::cli::commands::harness::{
    enrol_rider_with_grants, rekey_all_in_dir, rekey_in_dir, remove_in_dir, EnrolAdapterOptions,
    EnrolWakeBudgets, SeatProblems,
};
use crate::cli::{DaemonClient, OutputFormat};
use crate::server::rider_auth::ActorContext;
use x0x::mls::TreeKemMlsGroup;

const LABEL: &str = "claude";

struct Fixture {
    state: Arc<AppState>,
    data_dir: tempfile::TempDir,
    client: DaemonClient,
    server: tokio::task::JoinHandle<()>,
    rider: AgentId,
    gid: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn fixed(body: serde_json::Value) -> axum::routing::MethodRouter<Arc<AppState>> {
    axum::routing::any(move || std::future::ready(Json(body.clone())))
}

async fn create_group(state: &Arc<AppState>, name: &str) -> Result<String> {
    let created = create_named_group(
        State(Arc::clone(state)),
        Json(CreateGroupRequest {
            name: name.to_string(),
            description: String::new(),
            display_name: None,
            preset: Some("private_secure".to_string()),
            policy: None,
            tags: Vec::new(),
        }),
    )
    .await
    .into_response();
    let (status, body) = response_json(created).await?;
    anyhow::ensure!(status == StatusCode::CREATED, "create: {status} {body}");
    Ok(body["group_id"].as_str().context("group_id")?.to_string())
}

impl Fixture {
    async fn new() -> Result<Self> {
        let (state, data_dir) = secure_endpoint_test_state().await?;
        let gid = create_group(&state, "harnesses").await?;

        let daemon_hex = hex::encode(state.agent.agent_id().as_bytes());
        let app = axum::Router::new()
            .route("/groups", axum::routing::get(list_named_groups))
            .route(
                "/groups/:id/members",
                axum::routing::get(get_named_group_members).post(add_named_group_member),
            )
            .route(
                "/groups/:id/members/:agent_id",
                axum::routing::delete(remove_named_group_member),
            )
            .route(
                "/groups/:id/members/:agent_id/role",
                axum::routing::patch(update_member_role),
            )
            .route("/groups/:id/state", axum::routing::get(get_group_state))
            .route(
                "/agent",
                fixed(serde_json::json!({ "agent_id": daemon_hex })),
            )
            .route("/owner/agents/issue", fixed(serde_json::json!({})))
            .route(
                "/owner/riders",
                fixed(serde_json::json!({ "riders": [], "token": "t", "token_id": 7 })),
            )
            .route("/owner/harnesses", fixed(serde_json::json!({})))
            .route(
                "/owner/harnesses/:label",
                fixed(serde_json::json!({ "ok": true })),
            )
            .route("/owner/riders/:id", fixed(serde_json::json!({})))
            .layer(Extension(ActorContext::Owner { durable: true }))
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        let rider = x0x_client::rider::load_or_generate_keypair(data_dir.path(), LABEL)?.agent_id();
        Ok(Self {
            state,
            data_dir,
            client: DaemonClient::new(None, Some(&url), OutputFormat::Text)?,
            server,
            rider,
            gid,
        })
    }

    fn rider_hex(&self) -> String {
        hex::encode(self.rider.as_bytes())
    }

    async fn enrol(&self) -> Result<Vec<String>> {
        let (problems, warnings) = self.enrol_with_problems().await?;
        anyhow::ensure!(
            problems == SeatProblems::default(),
            "{problems:?} {warnings:?}"
        );
        Ok(warnings)
    }

    async fn enrol_with_problems(&self) -> Result<(SeatProblems, Vec<String>)> {
        let mut warnings = Vec::new();
        let (_, problems) = enrol_rider_with_grants(
            &self.client,
            self.data_dir.path(),
            LABEL,
            Some(&self.gid),
            &[],
            None,
            None,
            None,
            30,
            false,
            Some(false),
            None,
            vec!["inbox:read".to_string()],
            Vec::new(),
            &EnrolWakeBudgets::default(),
            &EnrolAdapterOptions::default(),
            true,
            &mut |w| warnings.push(w),
        )
        .await?;
        Ok((problems, warnings))
    }

    fn public_input_key(&self, agent: AgentId) -> Result<Vec<u8>> {
        Self::public_input_key_in(&self.gid, agent)
    }

    fn public_input_key_in(gid: &str, agent: AgentId) -> Result<Vec<u8>> {
        let input = format!("x0x.harness.tk|{}|{gid}", hex::encode(agent.as_bytes()));
        let seed = *blake3::hash(input.as_bytes()).as_bytes();
        Ok(TreeKemMlsGroup::prepare_member(agent, &seed)?
            .key_package_bytes()
            .to_vec())
    }

    async fn add(&self, agent: AgentId, name: &str, key_package: &[u8]) -> Result<()> {
        self.client
            .post(
                &format!("/groups/{}/members", self.gid),
                &serde_json::json!({
                    "agent_id": hex::encode(agent.as_bytes()),
                    "display_name": name,
                    "treekem_key_package_b64": BASE64.encode(key_package),
                }),
            )
            .await?;
        Ok(())
    }

    /// Seat a member on its public-input key, as every x0xd did before the
    /// member route refused such keys.
    async fn seat_public_input_key(&self, agent: AgentId, name: &str) -> Result<Vec<u8>> {
        self.seat_public_input_key_in(&self.gid, agent, name).await
    }

    async fn seat_public_input_key_in(
        &self,
        gid: &str,
        agent: AgentId,
        name: &str,
    ) -> Result<Vec<u8>> {
        let key_package = Self::public_input_key_in(gid, agent)?;
        let (status, Json(body)) = add_treekem_named_group_member(
            Arc::clone(&self.state),
            gid.to_string(),
            agent,
            AddNamedGroupMemberRequest {
                agent_id: hex::encode(agent.as_bytes()),
                display_name: Some(name.to_string()),
                treekem_key_package_b64: Some(BASE64.encode(&key_package)),
            },
        )
        .await;
        anyhow::ensure!(status == StatusCode::OK, "seat: {status} {body}");
        Ok(key_package)
    }

    async fn unseat_rider(&self) -> Result<()> {
        self.client
            .delete(&format!(
                "/groups/{}/members/{}",
                self.gid,
                self.rider_hex()
            ))
            .await?;
        Ok(())
    }

    /// Whether a key package made now from the public inputs matches a live leaf.
    async fn public_input_leaf_is_live(&self) -> Result<bool> {
        self.has_leaf(&self.public_input_key(self.rider)?).await
    }

    async fn tree(&self) -> Result<Arc<tokio::sync::Mutex<TreeKemMlsGroup>>> {
        self.tree_in(&self.gid).await
    }

    async fn tree_in(&self, gid: &str) -> Result<Arc<tokio::sync::Mutex<TreeKemMlsGroup>>> {
        let trees = self.state.treekem_groups.read().await;
        trees.get(gid).cloned().context("tree")
    }

    async fn has_leaf(&self, key_package: &[u8]) -> Result<bool> {
        Ok(self
            .tree()
            .await?
            .lock()
            .await
            .has_key_package_leaf(key_package))
    }

    async fn leaf_count(&self) -> Result<u32> {
        Ok(self.tree().await?.lock().await.member_count())
    }

    fn seed_files(&self) -> usize {
        let dir = x0x_client::rider::harness_dir(self.data_dir.path(), LABEL);
        std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "seed"))
            .count()
    }

    async fn rekey_all(&self) -> Result<(usize, SeatProblems, Vec<String>)> {
        let mut warnings = Vec::new();
        let (checked, problems) = rekey_all_in_dir(&self.client, self.data_dir.path(), &mut |w| {
            warnings.push(w)
        })
        .await?;
        Ok((checked, problems, warnings))
    }

    async fn rekey(&self) -> Result<String> {
        rekey_in_dir(&self.client, self.data_dir.path(), LABEL, &mut |_| {}).await
    }

    async fn promote_to_admin(&self) -> Result<()> {
        self.client
            .patch(
                &format!("/groups/{}/members/{}/role", self.gid, self.rider_hex()),
                &serde_json::json!({ "role": "admin" }),
            )
            .await?;
        Ok(())
    }

    async fn role(&self) -> Option<x0x::groups::GroupRole> {
        let groups = self.state.named_groups.read().await;
        groups.get(&self.gid)?.caller_role(&self.rider_hex())
    }

    async fn roster_key(&self) -> Result<(Vec<u8>, String)> {
        let groups = self.state.named_groups.read().await;
        let seat = groups
            .get(&self.gid)
            .and_then(|info| info.members_v2.get(&self.rider_hex()))
            .context("rider seat")?;
        anyhow::ensure!(seat.state == x0x::groups::GroupMemberState::Active);
        Ok((
            BASE64.decode(seat.treekem_key_package_b64.as_deref().context("package")?)?,
            seat.treekem_key_package_hash.clone().context("hash")?,
        ))
    }
}

#[tokio::test]
async fn harness_enrol_seats_a_secret_leaf_and_keeps_it_on_re_enrol() -> Result<()> {
    let fx = Fixture::new().await?;
    let warnings = fx.enrol().await?;
    assert!(
        warnings.iter().all(|w| !w.contains("group")),
        "{warnings:?}"
    );
    assert!(!fx.public_input_leaf_is_live().await?);
    let (package, hash) = fx.roster_key().await?;
    assert!(fx.has_leaf(&package).await?);

    fx.enrol().await?;
    assert_eq!(fx.roster_key().await?.1, hash);
    assert_eq!(fx.leaf_count().await?, 2);
    Ok(())
}

#[tokio::test]
async fn harness_enrol_rotates_a_rider_off_its_public_input_leaf() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.seat_public_input_key(fx.rider, LABEL).await?;
    assert!(fx.public_input_leaf_is_live().await?);
    let (_, old_hash) = fx.roster_key().await?;
    fx.promote_to_admin().await?;

    let warnings = fx.enrol().await?;
    assert!(
        warnings.iter().any(|w| w.starts_with("security: replaced")),
        "{warnings:?}"
    );
    assert!(!fx.public_input_leaf_is_live().await?);
    let (package, new_hash) = fx.roster_key().await?;
    assert_ne!(new_hash, old_hash);
    assert_eq!(fx.role().await, Some(x0x::groups::GroupRole::Admin));
    assert!(fx.has_leaf(&package).await?);
    assert_eq!(fx.leaf_count().await?, 2);
    Ok(())
}

#[tokio::test]
async fn harness_rekey_replaces_the_leaf_every_time() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.enrol().await?;
    let (first, first_hash) = fx.roster_key().await?;

    assert_eq!(fx.rekey().await?, fx.gid);
    let (second, second_hash) = fx.roster_key().await?;
    assert_ne!(first_hash, second_hash);
    assert!(!fx.has_leaf(&first).await?);
    assert!(fx.has_leaf(&second).await?);
    assert_eq!(fx.role().await, Some(x0x::groups::GroupRole::Member));
    assert_eq!(fx.leaf_count().await?, 2);
    Ok(())
}

#[tokio::test]
async fn harness_enrol_removes_an_orphaned_public_input_leaf_and_no_other_member() -> Result<()> {
    let fx = Fixture::new().await?;
    let orphan = x0x::identity::AgentKeypair::generate()?.agent_id();
    let orphan_key = fx.seat_public_input_key(orphan, "old-harness").await?;
    let bystander = x0x::identity::AgentKeypair::generate()?.agent_id();
    let bystander_key = TreeKemMlsGroup::prepare_member(bystander, &[7; 32])?
        .key_package_bytes()
        .to_vec();
    fx.add(bystander, "friend", &bystander_key).await?;
    assert!(fx.has_leaf(&orphan_key).await?);

    let warnings = fx.enrol().await?;
    assert!(
        warnings.iter().any(|w| w.starts_with("security: removed")
            && w.contains("old-harness")
            && w.contains(&hex::encode(orphan.as_bytes()))),
        "{warnings:?}"
    );
    assert!(!fx.has_leaf(&orphan_key).await?);
    assert!(fx.has_leaf(&bystander_key).await?);
    assert_eq!(fx.leaf_count().await?, 3, "daemon, rider and bystander");
    Ok(())
}

#[tokio::test]
async fn harness_enrol_rotates_another_local_harness() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.enrol().await?;
    let other = x0x_client::rider::load_or_generate_keypair(fx.data_dir.path(), "grok")?.agent_id();
    let mut state = x0x_client::rider::load_local_state(fx.data_dir.path(), LABEL)?;
    state.label = "grok".to_string();
    state.sub_agent_id = hex::encode(other.as_bytes());
    x0x_client::rider::save_local_state(fx.data_dir.path(), &state)?;
    let other_key = fx.seat_public_input_key(other, "grok").await?;

    let warnings = fx.enrol().await?;
    assert!(
        warnings
            .iter()
            .any(|w| w.starts_with("security: replaced") && w.contains("grok")),
        "{warnings:?}"
    );
    assert!(!fx.has_leaf(&other_key).await?);
    assert_eq!(fx.leaf_count().await?, 3);
    Ok(())
}

#[tokio::test]
async fn harness_enrol_rotates_a_public_input_leaf_behind_a_stale_seed_file() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.enrol().await?;
    fx.unseat_rider().await?;
    fx.seat_public_input_key(fx.rider, LABEL).await?;
    assert_eq!(fx.seed_files(), 1);
    assert!(fx.public_input_leaf_is_live().await?);

    fx.enrol().await?;
    assert!(!fx.public_input_leaf_is_live().await?);
    assert_eq!(fx.leaf_count().await?, 2);
    Ok(())
}

#[tokio::test]
async fn harness_remove_unseats_the_rider() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.enrol().await?;
    let (package, _) = fx.roster_key().await?;
    let mut warnings = Vec::new();
    let (_, problems) = remove_in_dir(&fx.client, fx.data_dir.path(), LABEL, &mut |w| {
        warnings.push(w)
    })
    .await?;
    assert_eq!(problems, SeatProblems::default());
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(!fx.has_leaf(&package).await?);
    assert_eq!(fx.leaf_count().await?, 1);
    assert_eq!(fx.role().await, None);
    assert_eq!(fx.seed_files(), 0);
    Ok(())
}

#[tokio::test]
async fn harness_rekey_without_an_agent_key_fails_and_creates_none() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.enrol().await?;
    let (package, _) = fx.roster_key().await?;
    let key = x0x_client::rider::harness_dir(fx.data_dir.path(), LABEL).join("agent.key");
    std::fs::remove_file(&key)?;

    let err = fx.rekey().await.expect_err("no agent key");
    assert!(err.to_string().contains("agent key"), "{err}");
    assert!(!key.exists());
    assert!(fx.has_leaf(&package).await?);
    Ok(())
}

#[tokio::test]
async fn harness_enrol_removes_the_public_input_leaf_of_a_replaced_agent_key() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.enrol().await?;
    fx.unseat_rider().await?;
    fx.seat_public_input_key(fx.rider, LABEL).await?;
    let key = x0x_client::rider::harness_dir(fx.data_dir.path(), LABEL).join("agent.key");
    std::fs::remove_file(&key)?;

    let warnings = fx.enrol().await?;
    assert!(
        warnings.iter().any(|w| w.starts_with("security: removed")
            && w.contains(&fx.rider_hex())
            && w.contains("missing or has changed")),
        "{warnings:?}"
    );
    assert!(!fx.public_input_leaf_is_live().await?);
    assert_eq!(fx.leaf_count().await?, 2, "daemon and the new rider key");
    Ok(())
}

#[tokio::test]
async fn rekey_all_sweeps_groups_that_no_harness_uses() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.enrol().await?;
    let healthy = fx.roster_key().await?;

    // The harness was enrolled in this group before it moved to `fx.gid`, and
    // the state directory of another harness was deleted.
    let old_gid = create_group(&fx.state, "old room").await?;
    let moved_key = fx
        .seat_public_input_key_in(&old_gid, fx.rider, LABEL)
        .await?;
    let orphan = x0x::identity::AgentKeypair::generate()?.agent_id();
    let orphan_key = fx
        .seat_public_input_key_in(&old_gid, orphan, "deleted")
        .await?;

    let (checked, problems, warnings) = fx.rekey_all().await?;
    assert_eq!((checked, problems), (2, SeatProblems::default()));
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings.iter().all(|w| w.starts_with("security: removed")));
    {
        let tree = fx.tree_in(&old_gid).await?;
        let tree = tree.lock().await;
        assert!(!tree.has_key_package_leaf(&moved_key));
        assert!(!tree.has_key_package_leaf(&orphan_key));
        assert_eq!(tree.member_count(), 1, "the daemon keeps its seat");
    }
    assert_eq!(fx.roster_key().await?, healthy, "healthy keys are kept");

    let (checked, problems, warnings) = fx.rekey_all().await?;
    assert_eq!((checked, problems), (2, SeatProblems::default()));
    assert!(warnings.is_empty(), "{warnings:?}");
    Ok(())
}

#[tokio::test]
async fn rekey_all_rotates_a_local_harness_and_keeps_its_role() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.enrol().await?;
    fx.unseat_rider().await?;
    fx.seat_public_input_key(fx.rider, LABEL).await?;
    fx.promote_to_admin().await?;

    let (checked, problems, warnings) = fx.rekey_all().await?;
    assert_eq!((checked, problems), (1, SeatProblems::default()));
    assert!(
        warnings.iter().any(|w| w.starts_with("security: replaced")),
        "{warnings:?}"
    );
    assert!(!fx.public_input_leaf_is_live().await?);
    let (package, _) = fx.roster_key().await?;
    assert!(fx.has_leaf(&package).await?);
    assert_eq!(fx.role().await, Some(x0x::groups::GroupRole::Admin));
    assert_eq!(fx.leaf_count().await?, 2);
    Ok(())
}

/// An owner-certified group is an empty placeholder in named_groups.json and
/// complete in home-suite-groups.json.
#[tokio::test]
async fn rekey_all_reads_owner_certified_groups() -> Result<()> {
    let fx = Fixture::new().await?;
    let orphan = x0x::identity::AgentKeypair::generate()?.agent_id();
    let orphan_key = fx.seat_public_input_key(orphan, "old").await?;
    let named = fx.data_dir.path().join("named_groups.json");
    let mut groups: serde_json::Value = serde_json::from_slice(&std::fs::read(&named)?)?;
    let home = serde_json::json!({ fx.gid.clone(): groups[&fx.gid].clone() });
    std::fs::write(
        fx.data_dir.path().join("home-suite-groups.json"),
        serde_json::to_vec(&home)?,
    )?;
    groups[&fx.gid]["members_v2"] = serde_json::json!({});
    std::fs::write(&named, serde_json::to_vec(&groups)?)?;

    let (checked, problems, _) = fx.rekey_all().await?;
    assert_eq!((checked, problems), (1, SeatProblems::default()));
    assert!(!fx.has_leaf(&orphan_key).await?);
    Ok(())
}

#[tokio::test]
async fn rekey_all_reports_a_group_it_cannot_verify() -> Result<()> {
    let fx = Fixture::new().await?;
    let bystander = x0x::identity::AgentKeypair::generate()?.agent_id();
    let key = TreeKemMlsGroup::prepare_member(bystander, &[7; 32])?
        .key_package_bytes()
        .to_vec();
    fx.add(bystander, "friend", &key).await?;
    let unverified = SeatProblems {
        unverified: 1,
        ..SeatProblems::default()
    };

    let named = fx.data_dir.path().join("named_groups.json");
    let mut groups: serde_json::Value = serde_json::from_slice(&std::fs::read(&named)?)?;
    let member = hex::encode(bystander.as_bytes());
    groups[&fx.gid]["members_v2"][&member]["treekem_key_package_b64"] = serde_json::Value::Null;
    std::fs::write(&named, serde_json::to_vec(&groups)?)?;
    let (_, problems, warnings) = fx.rekey_all().await?;
    assert_eq!(problems, unverified);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("does not hold the keys of 1 member")),
        "{warnings:?}"
    );

    std::fs::remove_file(&named)?;
    let (_, problems, _) = fx.rekey_all().await?;
    assert_eq!(problems, unverified);
    assert!(fx.has_leaf(&key).await?, "an unreadable member is kept");
    Ok(())
}

/// A seed file from an earlier seat must not vouch for a key nobody can read.
#[tokio::test]
async fn a_stale_seed_file_does_not_hide_an_unreadable_key() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.enrol().await?;
    fx.unseat_rider().await?;
    fx.seat_public_input_key(fx.rider, LABEL).await?;
    assert_eq!(fx.seed_files(), 1);
    let named = fx.data_dir.path().join("named_groups.json");
    let mut groups: serde_json::Value = serde_json::from_slice(&std::fs::read(&named)?)?;
    groups[&fx.gid]["members_v2"][&fx.rider_hex()]["treekem_key_package_b64"] =
        serde_json::Value::Null;
    std::fs::write(&named, serde_json::to_vec(&groups)?)?;

    let (problems, warnings) = fx.enrol_with_problems().await?;
    assert_eq!(problems.unverified, 1, "{warnings:?}");
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("could not verify the key")),
        "{warnings:?}"
    );

    // Rekey replaces the key without having to read the old one.
    fx.rekey().await?;
    assert!(!fx.public_input_leaf_is_live().await?);
    Ok(())
}

#[tokio::test]
async fn rekey_and_remove_fail_when_the_roster_cannot_be_read() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.enrol().await?;
    let (old, _) = fx.roster_key().await?;
    // As for `--api` to another computer: the state is there, the files are not.
    let elsewhere = tempfile::tempdir()?;
    let from = x0x_client::rider::harness_dir(fx.data_dir.path(), LABEL);
    let to = x0x_client::rider::harness_dir(elsewhere.path(), LABEL);
    std::fs::create_dir_all(&to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            std::fs::copy(entry.path(), to.join(entry.file_name()))?;
        }
    }

    let err = rekey_in_dir(&fx.client, elsewhere.path(), LABEL, &mut |_| {})
        .await
        .expect_err("unverified roster")
        .to_string();
    assert!(
        err.contains("replaced the key") && err.contains("could not be fully checked"),
        "{err}"
    );
    assert!(!fx.has_leaf(&old).await?);

    let (_, problems) = remove_in_dir(&fx.client, elsewhere.path(), LABEL, &mut |_| {}).await?;
    assert_eq!((problems.unverified, problems.misplaced), (1, 0));
    assert_eq!(fx.role().await, None);
    Ok(())
}

#[tokio::test]
async fn h2_warning_names_searched_directory_and_missing_files_while_matching_dir_is_quiet(
) -> Result<()> {
    let fx = Fixture::new().await?;

    let (problems, warnings) = fx.enrol_with_problems().await?;
    assert_eq!(problems, SeatProblems::default(), "{warnings:?}");
    assert!(
        !warnings
            .iter()
            .any(|w| w.contains("could not read the seated keys")),
        "matching dir must not emit seated-keys warning: {warnings:?}"
    );

    let mut matching_warnings = Vec::new();
    let (_, matching_problems) = rekey_all_in_dir(&fx.client, fx.data_dir.path(), &mut |w| {
        matching_warnings.push(w)
    })
    .await?;
    assert_eq!(
        matching_problems,
        SeatProblems::default(),
        "{matching_warnings:?}"
    );
    assert!(
        matching_warnings.is_empty(),
        "matching dir sweep must emit no warnings: {matching_warnings:?}"
    );

    let wrong_dir = tempfile::tempdir()?;
    let mut wrong_warnings = Vec::new();
    let (_, wrong_problems) = rekey_all_in_dir(&fx.client, wrong_dir.path(), &mut |w| {
        wrong_warnings.push(w)
    })
    .await?;
    assert_eq!(wrong_problems.unverified, 1, "{wrong_warnings:?}");
    let searched = wrong_dir.path().display().to_string();
    assert!(
        wrong_warnings.iter().any(|w| {
            w.contains(&searched)
                && w.contains("home-suite-groups.json")
                && w.contains("named_groups.json")
                && w.contains("--data-dir")
        }),
        "expected warning naming searched dir {searched:?} and missing files, got: {wrong_warnings:?}"
    );
    Ok(())
}
