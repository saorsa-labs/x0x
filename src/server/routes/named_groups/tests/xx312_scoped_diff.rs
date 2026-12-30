//! XX-312 M4: a roster change copies only the records it touches.
//!
//! Inert: tempdirs only, no network config, no sockets.

use super::issue1187_durable_journal::{apply_seal, rebind_fixture, seal_fixture};
use super::*;
use crate::groups::CloneProbe;

const GROUPS: usize = 200;

type Roster = HashMap<String, x0x::groups::GroupInfo>;

fn hex_id(seed: usize) -> String {
    format!("{seed:032x}")
}

fn group(seed: usize, name: &str) -> x0x::groups::GroupInfo {
    let mut info = x0x::groups::GroupInfo::new(
        name.to_string(),
        String::new(),
        AgentId([0xc7; 32]),
        hex_id(seed),
    );
    info.members_v2.insert(
        "c7".repeat(32),
        x0x::groups::GroupMember::new_admin("c7".repeat(32), None, 1),
    );
    info
}

/// Add `GROUPS` bystander groups, one of them an unconfirmed join stub, and
/// return a clone counter for each.
async fn add_counted_bystanders(state: &AppState) -> Vec<Arc<AtomicUsize>> {
    let mut groups = state.named_groups.write().await;
    let counters = (0..GROUPS)
        .map(|seed| {
            let counter = Arc::new(AtomicUsize::new(0));
            let mut info = group(seed, "bystander");
            info.clone_probe = CloneProbe::counting(&counter);
            groups.insert(hex_id(seed), info);
            counter
        })
        .collect();
    state
        .pending_join_stubs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(hex_id(0));
    counters
}

/// The clones of each bystander since the last call, as (least, most).
fn take_clones(counters: &[Arc<AtomicUsize>]) -> (usize, usize) {
    counters
        .iter()
        .map(|counter| counter.swap(0, Ordering::SeqCst))
        .fold((usize::MAX, 0), |(least, most), n| {
            (least.min(n), most.max(n))
        })
}

#[tokio::test]
async fn a_single_record_write_clones_no_untouched_group() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let key = hex_id(GROUPS);
    let info = group(GROUPS, "before");
    state
        .named_groups
        .write()
        .await
        .insert(key.clone(), info.clone());
    let counters = add_counted_bystanders(&state).await;

    let mut next = info;
    next.name = "after".to_string();
    let touched = Arc::new(AtomicUsize::new(0));
    next.clone_probe = CloneProbe::counting(&touched);
    assert_eq!(
        persist_named_group_info(&state, &key, next).await?,
        AtomicWriteOutcome::Durable
    );
    assert_eq!(take_clones(&counters), (0, 0));
    assert!(
        touched.load(Ordering::SeqCst) > 0,
        "the probe sees the clone of the touched record"
    );
    Ok(())
}

/// The mutation closure is opaque, so this path keeps one whole-map copy to
/// diff against. Nothing else in the transaction may copy a bystander.
#[tokio::test]
async fn a_closure_mutation_clones_an_untouched_group_once() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let key = hex_id(GROUPS);
    state
        .named_groups
        .write()
        .await
        .insert(key.clone(), group(GROUPS, "before"));
    let counters = add_counted_bystanders(&state).await;
    let outcome = persist_named_groups_mutation(&state, |groups| {
        groups
            .get_mut(&key)
            .map(|info| info.name = "after".to_string())
            .is_some()
    })
    .await?;
    assert_eq!(outcome, AtomicWriteOutcome::Durable);
    assert_eq!(take_clones(&counters), (1, 1));
    Ok(())
}

#[tokio::test]
async fn a_treekem_rebind_clones_no_untouched_group() -> Result<()> {
    let fixture = rebind_fixture(0x31).await?;
    let counters = add_counted_bystanders(&fixture.state).await;
    let mut next = fixture
        .state
        .named_groups
        .read()
        .await
        .get(&fixture.group_id)
        .cloned()
        .context("fixture record")?;
    next.name = "after".to_string();
    assert_eq!(
        persist_named_group_info(&fixture.state, &fixture.group_id, next).await?,
        AtomicWriteOutcome::Durable
    );
    assert_eq!(take_clones(&counters), (0, 0));
    Ok(())
}

#[tokio::test]
async fn a_treekem_seal_clones_no_untouched_group() -> Result<()> {
    let fixture = seal_fixture(0x32).await?;
    let counters = add_counted_bystanders(&fixture.state).await;
    apply_seal(&fixture).await?;
    assert!(fixture
        .state
        .named_groups
        .read()
        .await
        .get(&fixture.group_id)
        .is_some_and(|info| info.has_active_member(&fixture.added_hex)));
    assert_eq!(take_clones(&counters), (0, 0));
    let on_disk = load_named_groups(&fixture.state.named_groups_path).await?;
    assert_eq!(on_disk.len(), GROUPS, "every group except the join stub");
    assert!(!on_disk.contains_key(&hex_id(0)));
    Ok(())
}

/// The events of one `before` → `after` change, with `live` as the live map.
async fn emitted(state: &AppState, before: &Roster, after: &Roster, live: &Roster) -> Vec<String> {
    *state.named_groups.write().await = live.clone();
    state
        .join_status_tracker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    let mut events = state.broadcast_tx.subscribe();
    lifecycle_events::emit_durable_group_transitions(state, before, after).await;
    let mut out = Vec::new();
    while let Ok(event) = events.try_recv() {
        out.push(format!("{} {}", event.event_type, event.data));
    }
    out
}

#[tokio::test]
async fn the_scoped_emitter_matches_the_whole_map_over_aliases() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    // One base per group: a new record has a random genesis and a new member
    // has the current time, so two of them are never equal or aliases.
    let bases: Vec<_> = (0..10)
        .map(|seed| {
            let mut info = group(seed, "g");
            info.add_member(
                local_hex.clone(),
                x0x::groups::GroupRole::Member,
                None,
                None,
            );
            info
        })
        .collect();
    let seated = |seed: usize, revision: u64| {
        let mut info = bases[seed].clone();
        info.state_revision = revision;
        info
    };
    let unseated = |seed: usize, revision: u64| {
        let mut info = seated(seed, revision);
        info.members_v2.remove(&local_hex);
        info
    };
    let withdrawn = |seed: usize, revision: u64| {
        let mut info = seated(seed, revision);
        info.withdrawn = true;
        info
    };
    let rows = |rows: Vec<(&str, x0x::groups::GroupInfo)>| -> Roster {
        rows.into_iter()
            .map(|(key, info)| (key.to_string(), info))
            .chain([("other".to_string(), seated(9, 4))])
            .collect()
    };
    let (low, high) = ("alias-low", "alias-high");
    let pair = || rows(vec![(low, seated(1, 1)), (high, seated(1, 5))]);

    assert_eq!(
        pair()[low].stable_group_id(),
        pair()[high].stable_group_id()
    );
    let cases = [
        ("no change", pair(), pair()),
        (
            "low alias loses the seat, higher alias unchanged",
            pair(),
            rows(vec![(low, unseated(1, 2)), (high, seated(1, 5))]),
        ),
        (
            "low alias removed, higher alias unchanged",
            pair(),
            rows(vec![(high, seated(1, 5))]),
        ),
        (
            "higher alias removed, low alias unchanged",
            pair(),
            rows(vec![(low, seated(1, 1))]),
        ),
        (
            "low alias added beside a higher one",
            rows(vec![(high, seated(1, 5))]),
            pair(),
        ),
        (
            "higher alias added beside an unseated one",
            rows(vec![(low, unseated(1, 1))]),
            rows(vec![(low, unseated(1, 1)), (high, seated(1, 5))]),
        ),
        (
            "higher alias loses the seat",
            pair(),
            rows(vec![(low, seated(1, 1)), (high, unseated(1, 6))]),
        ),
        (
            "low alias overtakes, unseated",
            pair(),
            rows(vec![(low, unseated(1, 7)), (high, seated(1, 5))]),
        ),
        (
            "higher alias withdrawn",
            pair(),
            rows(vec![(low, seated(1, 1)), (high, withdrawn(1, 6))]),
        ),
        ("both aliases removed", pair(), rows(vec![])),
        ("group added", rows(vec![]), pair()),
        (
            "key rebound to another group",
            pair(),
            rows(vec![(low, seated(2, 1)), (high, seated(1, 5))]),
        ),
        (
            "only alias rebound to another group",
            rows(vec![(low, seated(1, 1))]),
            rows(vec![(low, seated(2, 1))]),
        ),
        (
            "two groups change",
            rows(vec![(low, seated(1, 1)), (high, unseated(2, 1))]),
            rows(vec![(low, unseated(1, 2)), (high, seated(2, 2))]),
        ),
    ];
    let mut with_events = 0;
    for (name, before, after) in cases {
        let whole = emitted(&state, &before, &after, &after).await;
        let scope = changed_stable_ids(&before, &after);
        let scoped_after = clone_alias_scope(&after, &scope);
        let scoped_before = narrow_to_alias_scope(before.clone(), &scope);
        assert!(!scoped_before.contains_key("other") && !scoped_after.contains_key("other"));
        let scoped = emitted(&state, &scoped_before, &scoped_after, &after).await;
        assert_eq!(scoped, whole, "{name}");
        with_events += usize::from(!whole.is_empty());
    }
    assert!(with_events >= 6, "the matrix emits events: {with_events}");

    // Control: a delta of only the changed key emits a removal that the whole
    // map does not, so the scope has to include the unchanged alias.
    let after = rows(vec![(high, seated(1, 5))]);
    assert!(emitted(&state, &pair(), &after, &after).await.is_empty());
    let key_only = HashMap::from([(low.to_string(), seated(1, 1))]);
    assert!(!emitted(&state, &key_only, &HashMap::new(), &after)
        .await
        .is_empty());
    Ok(())
}

/// The borrowed encode writes what an encode of owned copies writes, and a
/// load and a second save give the same content.
#[tokio::test]
async fn the_store_files_round_trip_unchanged() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = x0x::identity::UserKeypair::from_seed(&[0x33; 32])?.user_id();
    let mut home = group(1, "home");
    home.policy.admission = x0x::groups::GroupAdmission::OwnerCertified(owner);
    let mut placeholder = home.clone();
    placeholder.shared_secret = None;
    for member in placeholder.members_v2.values_mut() {
        member.state = x0x::groups::GroupMemberState::Removed;
    }
    assert!(x0x::groups::recovery::is_s3_placeholder(&placeholder));
    let groups: Roster = HashMap::from([
        ("plain".to_string(), group(2, "plain")),
        ("home".to_string(), home.clone()),
        ("s3".to_string(), placeholder.clone()),
    ]);

    let mut legacy = groups.clone();
    legacy.insert("home".to_string(), legacy_safe_placeholder(&home));
    let mut s3_legacy = legacy_safe_placeholder(&placeholder);
    s3_legacy.members_v2 = placeholder.members_v2.clone();
    legacy.insert("s3".to_string(), s3_legacy);
    let mut sidecar = groups.clone();
    sidecar.remove("plain");
    let expected = (
        serde_json::to_value(&legacy)?,
        serde_json::to_value(&sidecar)?,
    );

    let read = |path: PathBuf| -> Result<serde_json::Value> {
        Ok(serde_json::from_slice(&std::fs::read(path)?)?)
    };
    *state.named_groups.write().await = groups;
    for pass in ["first save", "save after a load"] {
        assert!(save_named_groups(&state).await, "{pass}");
        let on_disk = (
            read(state.named_groups_path.clone())?,
            read(state.home_suite_groups_path.clone())?,
        );
        assert_eq!(on_disk, expected, "{pass}");
        let loaded =
            load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path)
                .await?;
        assert_eq!(loaded.len(), 3);
        *state.named_groups.write().await = loaded;
    }
    Ok(())
}
