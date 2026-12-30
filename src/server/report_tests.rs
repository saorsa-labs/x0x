#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! #1354 slice 2: `POST /report` bundle redaction, bounds, storage and
//! rate limit.

use super::*;
use std::sync::Arc;

/// Secrets planted in the temporary data directory and log file. None of
/// them may appear in any byte of the bundle.
struct Planted {
    api_token: String,
    agent_id_hex: String,
    machine_id_hex: String,
    user_id_hex: String,
    user_name: String,
    contact_label: String,
    message_payload: String,
    kv_value: String,
    mls_secret_b64: String,
    agent_key_marker: String,
}

impl Planted {
    fn new() -> Self {
        Self {
            api_token: "9f1c2e3d4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0".into(),
            agent_id_hex: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".into(),
            machine_id_hex: "0fedcba98765432100112233445566778899aabbccddeeff0123456789abcdef"
                .into(),
            user_id_hex: "5566778899aabbcc5566778899aabbcc5566778899aabbcc5566778899aabbcc".into(),
            user_name: "zorblaxuser".into(),
            contact_label: "Zebediah Quillfeather".into(),
            message_payload: "meet me at the old mill at midnight".into(),
            kv_value: "kv secret recipe: two eggs and saffron".into(),
            mls_secret_b64: "c2VjcmV0LWdyb3VwLWtleS1tYXRlcmlhbC0xMjM0NTY3ODkw".into(),
            agent_key_marker: "AGENT-KEY-SECRET-MATERIAL-7f3a".into(),
        }
    }

    /// Every planted string, with a label for the failure message.
    fn all(&self) -> Vec<(&'static str, &str)> {
        vec![
            ("api token", self.api_token.as_str()),
            ("full agent id", self.agent_id_hex.as_str()),
            ("full machine id", self.machine_id_hex.as_str()),
            ("full user id", self.user_id_hex.as_str()),
            ("user name", self.user_name.as_str()),
            ("contact label", self.contact_label.as_str()),
            ("message payload", self.message_payload.as_str()),
            ("kv value", self.kv_value.as_str()),
            ("mls secret", self.mls_secret_b64.as_str()),
            ("agent key marker", self.agent_key_marker.as_str()),
        ]
    }

    /// The planted strings that reach the builder through the log file, so
    /// a disabled redactor must let them through (red proof).
    fn in_logs(&self) -> Vec<&str> {
        vec![
            self.api_token.as_str(),
            self.agent_id_hex.as_str(),
            self.machine_id_hex.as_str(),
            self.user_id_hex.as_str(),
            self.user_name.as_str(),
            self.contact_label.as_str(),
            self.message_payload.as_str(),
            self.kv_value.as_str(),
            self.mls_secret_b64.as_str(),
        ]
    }
}

/// A fake home `<tmp>/Users/<user_name>` with an x0x data directory and a
/// log file full of planted secrets.
struct Fixture {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    data_dir: PathBuf,
    log_file: PathBuf,
}

fn plant(p: &Planted) -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("Users").join(&p.user_name);
    let data_dir = home.join("Library/Application Support/x0x");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::write(data_dir.join("api-token"), &p.api_token).unwrap();
    let mut key = p.agent_key_marker.as_bytes().to_vec();
    key.extend_from_slice(&[0xAB; 64]);
    std::fs::write(data_dir.join("agent.key"), &key).unwrap();
    std::fs::write(data_dir.join("machine.key"), &key).unwrap();
    std::fs::write(
        data_dir.join("contacts.json"),
        format!("{{\"label\":\"{}\"}}", p.contact_label),
    )
    .unwrap();
    std::fs::write(data_dir.join("mls-group.secret"), &p.mls_secret_b64).unwrap();
    // A file whose NAME carries an id: the listing must cut it.
    std::fs::write(data_dir.join(format!("group-{}.kv", p.user_id_hex)), b"x").unwrap();

    let log_dir = tmp.path().join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();
    let log_file = log_dir.join("x0xd-4242.log");
    let home_s = home.display().to_string();
    let lines = [
        format!(
            "2026-11-20T10:00:00Z  INFO x0x::server::auth: API token loaded from {}/api-token",
            data_dir.display()
        ),
        format!(
            "2026-11-20T10:00:01Z  WARN x0x::server: bearer {} refused",
            p.api_token
        ),
        format!(
            "2026-11-20T10:00:02Z  INFO x0x::identity: agent_id={} machine_id={} user={}",
            p.agent_id_hex, p.machine_id_hex, p.user_id_hex
        ),
        format!(
            "2026-11-20T10:00:03Z  INFO x0x::dm: delivered payload=\"{}\"",
            p.message_payload
        ),
        format!(
            "2026-11-20T10:00:04Z ERROR x0x::contacts: contact {} unreachable",
            p.contact_label
        ),
        format!(
            "2026-11-20T10:00:05Z DEBUG x0x::mls: installed epoch secret {}",
            p.mls_secret_b64
        ),
        format!(
            "2026-11-20T10:00:06Z  INFO x0x::upgrade: staging in {home_s}/.local/share/x0x and /Users/{}/Downloads",
            p.user_name
        ),
        serde_json::json!({
            "timestamp": "2026-11-20T10:00:07Z",
            "level": "WARN",
            "target": "x0x::kv",
            "fields": {
                "message": format!("put rejected for \"{}\"", p.kv_value),
                "value": p.kv_value,
                "owner": p.contact_label,
            }
        })
        .to_string(),
        format!("plain line by {} on host", p.user_name),
    ];
    std::fs::write(&log_file, lines.join("\n")).unwrap();
    Fixture {
        _tmp: tmp,
        home,
        data_dir,
        log_file,
    }
}

fn inputs_for(p: &Planted, f: &Fixture) -> ReportInputs {
    ReportInputs {
        data_dir: f.data_dir.clone(),
        log_file: Some(f.log_file.clone()),
        health: serde_json::json!({
            "ok": true,
            "data": { "status": "healthy", "note": format!("seen {}", p.agent_id_hex) }
        }),
        agent_id_hex: p.agent_id_hex.clone(),
        machine_id_hex: p.machine_id_hex.clone(),
        uptime_secs: 42,
        created_unix: 1_763_600_000,
    }
}

/// The redactor the route builds, for the fixture: the API token comes
/// from the planted `api-token` file, the contact label from the contact
/// list.
fn redactor_for(p: &Planted, f: &Fixture) -> Redactor {
    let mut secrets = vec![p.contact_label.clone()];
    secrets.extend(read_api_token(&f.data_dir));
    Redactor::new(
        secrets,
        Some(&f.data_dir),
        Some(&f.home),
        Some(p.user_name.clone()),
    )
}

/// #1354 core rule: a bundle holds no keys, tokens, ids, names, paths with
/// the user name, or message/KV content — checked against every byte.
/// The second half is the red proof: with redaction disabled the same
/// builder leaks every log-borne secret, so this test can see a leak.
#[test]
fn report_bundle_contains_no_planted_secret() {
    let p = Planted::new();
    let f = plant(&p);
    let inputs = inputs_for(&p, &f);

    let built = build_report(&inputs, &redactor_for(&p, &f)).unwrap();
    let text = String::from_utf8_lossy(&built.bytes);
    for (label, secret) in p.all() {
        assert!(
            !text.contains(secret),
            "bundle leaks the planted {label}: {secret}\n{text}"
        );
    }
    let home_s = f.home.display().to_string();
    assert!(!text.contains(&home_s), "bundle leaks the home path");

    // The bundle is still useful: it parses, keeps the log lines, and
    // names the ids by short prefix only.
    let value: serde_json::Value = serde_json::from_slice(&built.bytes).unwrap();
    assert_eq!(value["schema"], REPORT_SCHEMA);
    assert_eq!(value["identity"]["agent_id_prefix"], &p.agent_id_hex[..8]);
    assert_eq!(
        value["identity"]["machine_id_prefix"],
        &p.machine_id_hex[..8]
    );
    assert_eq!(built.log_lines, 9);
    assert!(text.contains("API token loaded from <x0x-data>/api-token"));
    assert!(text.contains("x0x::kv: put rejected for"));
    let names: Vec<&str> = value["data_dir"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["name"].as_str())
        .collect();
    assert!(
        names.contains(&"agent.key"),
        "listing names key files: {names:?}"
    );

    // Red proof: the same build with redaction off leaks every log-borne
    // secret, so the assertions above can fail.
    let leaky = build_report(&inputs, &redactor_for(&p, &f).disabled_for_red_proof()).unwrap();
    let leaky_text = String::from_utf8_lossy(&leaky.bytes);
    for secret in p.in_logs() {
        assert!(
            leaky_text.contains(secret),
            "red proof: with redaction off the bundle must carry {secret}"
        );
    }
    // Key file contents are never read, redaction on or off.
    assert!(!leaky_text.contains(&p.agent_key_marker));
}

/// Bounded size: a huge log file is read only from its end, at most
/// MAX_LOG_LINES lines are kept, and the bundle fits MAX_BUNDLE_BYTES.
#[test]
fn report_bundle_is_bounded_for_a_huge_log() {
    let p = Planted::new();
    let f = plant(&p);
    let line = format!(
        "2026-11-20T10:00:00Z  INFO x0x::gossip: {}\n",
        "word ".repeat(150)
    );
    let mut big = String::with_capacity(line.len() * 2_000);
    for _ in 0..2_000 {
        big.push_str(&line);
    }
    std::fs::write(&f.log_file, big).unwrap();
    let built = build_report(&inputs_for(&p, &f), &redactor_for(&p, &f)).unwrap();
    assert!(built.bytes.len() <= MAX_BUNDLE_BYTES);
    assert!(built.log_lines <= MAX_LOG_LINES);
    assert!(built.log_lines > 0);
    let value: serde_json::Value = serde_json::from_slice(&built.bytes).unwrap();
    for row in value["log_tail"]["lines"].as_array().unwrap() {
        assert!(row.as_str().unwrap().chars().count() <= MAX_LOG_LINE_CHARS + " [cut]".len());
    }
}

/// Lines that do not fit the byte bound are dropped oldest first.
#[test]
fn report_bundle_drops_oldest_log_lines_to_fit() {
    let p = Planted::new();
    let f = plant(&p);
    // A control byte serializes as a 6-byte `\u0001` escape, so 200 lines
    // of 400 such bytes are ~480 KB of JSON, over the bound.
    let line = format!("{}\n", "\u{1}".repeat(MAX_LOG_LINE_CHARS));
    std::fs::write(&f.log_file, line.repeat(2 * MAX_LOG_LINES)).unwrap();
    let built = build_report(&inputs_for(&p, &f), &redactor_for(&p, &f)).unwrap();
    assert!(built.bytes.len() <= MAX_BUNDLE_BYTES);
    assert!(built.log_lines_dropped > 0, "the bound must have cut lines");
    assert!(built.log_lines > 0);
    assert_eq!(built.log_lines + built.log_lines_dropped, MAX_LOG_LINES);
}

#[test]
fn scrub_rules() {
    let r = Redactor::new(
        vec!["tok3n-secret".to_string(), "ab".to_string()],
        None,
        None,
        None,
    );
    // Long hex is cut to an 8-character prefix; short hex stays.
    assert_eq!(
        r.scrub("id 0123456789abcdef0123456789abcdef end"),
        "id 01234567… end"
    );
    assert_eq!(r.scrub("port 9a3f"), "port 9a3f");
    // Long base64-like runs go; plain words stay.
    assert_eq!(
        r.scrub("k=c2VjcmV0LWdyb3VwLWtleS1tYXRlcmlhbC0xMjM0 ok"),
        "k=[redacted] ok"
    );
    assert_eq!(r.scrub("x0x::server::routes"), "x0x::server::routes");
    // Known secrets go; a too-short secret is ignored, not applied.
    assert_eq!(r.scrub("t=tok3n-secret ab"), "t=[redacted] ab");
    // User directories lose the user segment on every platform.
    assert_eq!(
        r.scrub("/Users/alice/x and /home/bob/y and C:\\Users\\carol\\z"),
        "/Users/<user>/x and /home/<user>/y and C:\\Users\\<user>\\z"
    );
    // Quoted log values are removed, escapes included.
    assert_eq!(
        r.scrub_log_line(r#"INFO a: sent body="hi \"there\"" to=x"#),
        r#"INFO a: sent body="[redacted]" to=x"#
    );
    assert_eq!(
        r.scrub_log_line(r#"INFO a: open "unterminated"#),
        r#"INFO a: open "[redacted]"#
    );
}

#[test]
fn store_report_is_new_0600_and_prune_keeps_newest() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join(REPORTS_DIR);
    for secs in 1..=12u64 {
        store_report(&dir, secs, b"{}").unwrap();
    }
    // The same second again is refused, never overwritten.
    assert!(store_report(&dir, 12, b"{\"x\":1}").is_err());
    assert_eq!(
        std::fs::read(dir.join(report_file_name(12))).unwrap(),
        b"{}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join(report_file_name(1)))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(dir_mode & 0o777, 0o700);
    }
    // An unrelated file in the directory is never touched.
    std::fs::write(dir.join("notes.txt"), b"keep").unwrap();
    assert_eq!(prune_reports(&dir, MAX_STORED_REPORTS), 2);
    assert!(!dir.join(report_file_name(1)).exists());
    assert!(!dir.join(report_file_name(2)).exists());
    assert!(dir.join(report_file_name(3)).exists());
    assert!(dir.join(report_file_name(12)).exists());
    assert!(dir.join("notes.txt").exists());
}

#[test]
fn report_rate_limit_is_per_data_dir() {
    let slots = Mutex::new(HashMap::new());
    let a = Path::new("/tmp/x0x-a");
    let b = Path::new("/tmp/x0x-b");
    let t0 = Instant::now();
    assert!(claim_report_slot(&slots, a, t0).is_ok());
    let wait = claim_report_slot(&slots, a, t0 + Duration::from_secs(10)).unwrap_err();
    assert_eq!(wait, 50);
    assert!(claim_report_slot(&slots, b, t0).is_ok());
    assert!(claim_report_slot(&slots, a, t0 + REPORT_MIN_INTERVAL).is_ok());
    // A failed build gives its slot back.
    let t1 = t0 + REPORT_MIN_INTERVAL;
    release_report_slot(&slots, a, t1);
    assert!(claim_report_slot(&slots, a, t1 + Duration::from_secs(1)).is_ok());
}

async fn route_test_state() -> (Arc<AppState>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_path_buf();
    let agent = Arc::new(
        crate::Agent::builder()
            .with_identity_dir(&data_dir)
            .with_machine_key(data_dir.join("machine.key"))
            .with_agent_key(crate::identity::AgentKeypair::generate().unwrap())
            .with_contact_store_path(data_dir.join("contacts.json"))
            .build()
            .await
            .unwrap(),
    );
    let state =
        crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(&data_dir, agent)
            .await
            .unwrap();
    (state, dir)
}

async fn body_json(response: Response) -> (StatusCode, serde_json::Value) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// `POST /report` end to end on a test daemon state: a session bearer is
/// refused, the durable owner gets a stored 0600 bundle with no API token
/// and no full agent id, and a second report inside a minute is 429.
#[tokio::test]
async fn post_report_route_writes_a_redacted_local_bundle() {
    let (state, _dir) = route_test_state().await;

    let (status, body) = body_json(
        create_report(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: false }),
            no_body(),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "durable_owner_required");

    let (status, body) = body_json(
        create_report(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            no_body(),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["sent"], false);
    let path = PathBuf::from(body["path"].as_str().unwrap());
    assert!(path.starts_with(state.data_dir.join(REPORTS_DIR)));
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(body["size_bytes"].as_u64().unwrap() as usize, bytes.len());
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains(&state.api_token));
    let agent_hex = hex::encode(state.agent.agent_id().as_bytes());
    assert!(!text.contains(&agent_hex));
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["identity"]["agent_id_prefix"], &agent_hex[..8]);
    assert!(value["health"].is_object());

    let (status, body) = body_json(
        create_report(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            no_body(),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "rate_limited");
}

/// Hardening (#2114 review): a symlinked log path is never followed, and
/// (unix) a FIFO is skipped without blocking. The bundle is still built,
/// with a note in `log_tail.source`.
#[cfg(unix)]
#[test]
fn report_skips_a_symlinked_or_fifo_log() {
    let p = Planted::new();
    let f = plant(&p);
    let link = f.log_file.with_file_name("x0xd-link.log");
    std::os::unix::fs::symlink(&f.log_file, &link).unwrap();
    let mut inputs = inputs_for(&p, &f);
    inputs.log_file = Some(link);
    let built = build_report(&inputs, &redactor_for(&p, &f)).unwrap();
    assert_eq!(built.log_lines, 0);
    let value: serde_json::Value = serde_json::from_slice(&built.bytes).unwrap();
    assert!(value["log_tail"]["source"]
        .as_str()
        .unwrap()
        .starts_with("skipped: the daemon log path is not a regular file"));

    {
        use std::os::unix::ffi::OsStrExt;
        let fifo = f.log_file.with_file_name("x0xd-fifo.log");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_path is a valid NUL-terminated path for this call.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo");
        inputs.log_file = Some(fifo);
        // No writer ever opens the FIFO: a blocking open would hang here.
        let built = build_report(&inputs, &redactor_for(&p, &f)).unwrap();
        assert_eq!(built.log_lines, 0);
        let value: serde_json::Value = serde_json::from_slice(&built.bytes).unwrap();
        assert!(value["log_tail"]["source"]
            .as_str()
            .unwrap()
            .starts_with("skipped: the daemon log path is not a regular file"));
    }
}

/// Hardening (#2114 review): a symlinked `reports/` is refused, nothing is
/// written through it; a fresh `reports/` is created 0700.
#[cfg(unix)]
#[test]
fn store_report_refuses_a_symlinked_reports_dir() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("elsewhere");
    std::fs::create_dir_all(&target).unwrap();
    let reports = tmp.path().join(REPORTS_DIR);
    std::os::unix::fs::symlink(&target, &reports).unwrap();
    let err = store_report(&reports, 7, b"{}").unwrap_err();
    assert!(
        format!("{err:#}").contains("not a plain directory"),
        "{err:#}"
    );
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);

    let fresh = tmp.path().join("data").join(REPORTS_DIR);
    store_report(&fresh, 7, b"{}").unwrap();
    let mode = std::fs::metadata(&fresh).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

/// A rider token is refused with 403 and writes nothing.
#[tokio::test]
async fn post_report_route_refuses_a_rider() {
    let (state, _dir) = route_test_state().await;
    let rider = ActorContext::Rider {
        sub_agent_id: "00".repeat(32),
        token_id: 1,
        token_hash: "11".repeat(32),
        groups: Vec::new(),
        scopes: Vec::new(),
        stores: Vec::new(),
    };
    let (status, body) = body_json(
        create_report(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider),
            no_body(),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "durable_owner_required");
    assert!(!state.data_dir.join(REPORTS_DIR).exists());
}

// ---------------------------------------------------------------------------
// #1354 slice 3: the sent copy and its delivery to an owner device
// ---------------------------------------------------------------------------

/// The request body the route gets when the caller sends none.
fn no_body() -> std::result::Result<Json<ReportRequest>, axum::extract::rejection::JsonRejection> {
    Ok(Json(ReportRequest::default()))
}

fn deliver_to(
    hex_id: &str,
) -> std::result::Result<Json<ReportRequest>, axum::extract::rejection::JsonRejection> {
    Ok(Json(ReportRequest {
        deliver_to: Some(hex_id.to_string()),
        deliver_to_maintainer: false,
    }))
}

/// Text the local redactor keeps (peer address, four-word address, free
/// text in a log message, a file name), planted so the sent copy can be
/// checked for it.
const KEPT_BY_REDACTOR: [&str; 4] = [
    "203.0.113.77:5483",
    "ocean-tiger-maple-river",
    "zorgflask",
    "private-diary-notes.txt",
];

fn plant_kept_text(f: &Fixture) {
    let mut log = std::fs::read_to_string(&f.log_file).unwrap();
    log.push_str(
        "\n2026-11-20T10:00:08Z  INFO x0x::network: peer 203.0.113.77:5483 \
         (ocean-tiger-maple-river) said zorgflask",
    );
    std::fs::write(&f.log_file, log).unwrap();
    std::fs::write(f.data_dir.join("private-diary-notes.txt"), b"x").unwrap();
}

/// WHY (#1354 slice 3): the copy that leaves the machine must carry no
/// planted secret and none of the text the local redactor keeps; the
/// log tail and the data-directory listing are withheld whole, and the
/// rest still passes the redactor (the red half shows the redactor is
/// what removes the full agent id from the health body).
#[test]
fn sent_report_withholds_log_and_listing_and_is_redacted() {
    let p = Planted::new();
    let f = plant(&p);
    plant_kept_text(&f);
    let inputs = inputs_for(&p, &f);

    // The local bundle does keep that text: the sent copy has to drop it.
    let local = build_report(&inputs, &redactor_for(&p, &f)).unwrap();
    let local_text = String::from_utf8_lossy(&local.bytes);
    for kept in KEPT_BY_REDACTOR {
        assert!(local_text.contains(kept), "fixture: local keeps {kept}");
    }

    let sent = build_sent_report(&inputs, &redactor_for(&p, &f), MAX_SENT_REPORT_BYTES).unwrap();
    assert!(sent.len() <= MAX_SENT_REPORT_BYTES);
    let text = String::from_utf8_lossy(&sent);
    for (label, secret) in p.all() {
        assert!(!text.contains(secret), "sent copy leaks the {label}");
    }
    for kept in KEPT_BY_REDACTOR {
        assert!(!text.contains(kept), "sent copy leaks kept text {kept}");
    }
    assert!(!text.contains(&f.home.display().to_string()));
    let value: serde_json::Value = serde_json::from_slice(&sent).unwrap();
    assert_eq!(value["schema"], REPORT_SCHEMA);
    assert_eq!(value["profile"], "sent");
    assert_eq!(value["withheld"], serde_json::json!(SENT_REPORT_WITHHELD));
    for section in SENT_REPORT_WITHHELD {
        assert!(value.get(section).is_none(), "{section} must be withheld");
    }
    assert_eq!(value["identity"]["agent_id_prefix"], &p.agent_id_hex[..8]);
    assert_eq!(value["health"]["data"]["status"], "healthy");

    // Red proof: with the redactor off, the full agent id in the health
    // body reaches the sent bytes.
    let leaky = build_sent_report(
        &inputs,
        &redactor_for(&p, &f).disabled_for_red_proof(),
        MAX_SENT_REPORT_BYTES,
    )
    .unwrap();
    assert!(String::from_utf8_lossy(&leaky).contains(&p.agent_id_hex));
}

/// WHY: the sent copy rides one DM, so it has a hard bound below the DM
/// payload limit; an oversized copy is refused, never cut silently.
#[test]
fn sent_report_over_its_bound_is_refused() {
    const _: () = assert!(MAX_SENT_REPORT_BYTES <= crate::dm::BASELINE_MAX_PAYLOAD_BYTES);
    let p = Planted::new();
    let f = plant(&p);
    let mut inputs = inputs_for(&p, &f);
    inputs.health = serde_json::json!({ "pad": "word ".repeat(MAX_SENT_REPORT_BYTES / 5 + 1) });
    match build_sent_report(&inputs, &redactor_for(&p, &f), MAX_SENT_REPORT_BYTES) {
        Err(SentReportError::TooLarge(len)) => assert!(len > MAX_SENT_REPORT_BYTES),
        other => panic!("expected TooLarge, got {other:?}"),
    }
}

fn roster_entry(
    agent: &crate::identity::AgentId,
    mode: crate::profile::CertMode,
) -> crate::OwnerIssuedCert {
    crate::OwnerIssuedCert {
        agent_id: hex::encode(agent.as_bytes()),
        issued_at: 1,
        not_after: None,
        digest: "00".repeat(32),
        from_journal: true,
        mode,
        label: None,
    }
}

/// WHY: a report goes only to one of the owner's own devices: an agent
/// on the owner's issued-certificate roster, not a rider, not this
/// daemon, not with an expired certificate.
#[test]
fn deliver_to_must_be_an_owner_device() {
    use crate::identity::AgentId;
    use crate::profile::CertMode;
    let own = AgentId([1; 32]);
    let device = AgentId([2; 32]);
    let rider = AgentId([3; 32]);
    let expired = AgentId([4; 32]);
    let mut expired_entry = roster_entry(&expired, CertMode::Acp);
    expired_entry.not_after = Some(100);
    let roster = vec![
        roster_entry(&own, CertMode::Acp),
        roster_entry(&device, CertMode::Acp),
        roster_entry(&rider, CertMode::Rider),
        expired_entry,
    ];
    let code = |hex_id: &str| {
        check_owner_recipient(hex_id, &own, &roster, &[], 1_000)
            .err()
            .map(|(_, code, _)| code)
    };
    assert_eq!(
        check_owner_recipient(
            &hex::encode([2; 32]).to_uppercase(),
            &own,
            &roster,
            &[],
            1_000
        )
        .ok(),
        Some(device)
    );
    assert_eq!(code("zz"), Some("invalid_agent_id"));
    assert_eq!(code(&hex::encode([2; 16])), Some("invalid_agent_id"));
    assert_eq!(code(&hex::encode([1; 32])), Some("deliver_to_self"));
    assert_eq!(code(&hex::encode([9; 32])), Some("not_an_owner_device"));
    assert_eq!(code(&hex::encode([3; 32])), Some("not_an_owner_device"));
    assert_eq!(code(&hex::encode([4; 32])), Some("certificate_expired"));
}

/// A transport whose recipient is offline until `online` is set; it
/// records the payloads it carried.
#[derive(Default)]
struct OfflineDevice {
    online: std::sync::atomic::AtomicBool,
    attempts: std::sync::atomic::AtomicUsize,
    delivered: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl super::super::routes::direct_outbox::DirectSendTransport for OfflineDevice {
    fn recipient_blocked(
        &self,
        _recipient: crate::identity::AgentId,
    ) -> super::super::routes::direct_outbox::TransportFuture<'_, bool> {
        Box::pin(async { false })
    }

    fn send(
        &self,
        _recipient: crate::identity::AgentId,
        payload: Vec<u8>,
        _config: crate::dm::DmSendConfig,
        _budget: Duration,
    ) -> super::super::routes::direct_outbox::TransportFuture<'_, Result<(), crate::dm::DmError>>
    {
        use std::sync::atomic::Ordering;
        self.attempts.fetch_add(1, Ordering::SeqCst);
        let result = if self.online.load(Ordering::SeqCst) {
            self.delivered.lock().unwrap().push(payload);
            Ok(())
        } else {
            Err(crate::dm::DmError::PeerLikelyOffline {
                phi: 12.0,
                last_seen_ms_ago: Some(60_000),
            })
        };
        Box::pin(async move { result })
    }
}

/// WHY (#1354 done-when): a report reaches an owner device that was
/// offline when it was sent. The sent copy is queued on the durable
/// direct-send outbox; attempts while the device is offline keep it, a
/// daemon restart keeps it, and the first attempt after the device comes
/// back delivers exactly the queued bytes.
#[tokio::test]
async fn sent_report_reaches_an_owner_device_that_was_offline() {
    use super::super::routes::direct_outbox::{
        DirectSendNow, DirectSendOutbox, EnqueueOutcome, LedgerReceipt, DIRECT_SEND_OUTBOX_FILE,
        DIRECT_SEND_RESTART_SPREAD_MS, DIRECT_SEND_RETRY_SECS,
    };
    use std::sync::atomic::Ordering;
    let p = Planted::new();
    let f = plant(&p);
    let payload = build_sent_report(
        &inputs_for(&p, &f),
        &redactor_for(&p, &f),
        MAX_SENT_REPORT_BYTES,
    )
    .unwrap();
    let sender = crate::identity::AgentId([1; 32]);
    let device = crate::identity::AgentId([2; 32]);
    let now_ms = super::super::routes::direct_outbox::now_unix_ms();
    let obligation =
        report_obligation(sender, device, 1_763_600_000, payload.clone(), now_ms).unwrap();
    assert_eq!(obligation.logical_id, "x0x-report-1763600000");
    assert!(obligation.deliver_until_ms > now_ms);
    let rid = obligation.request_id_bytes().unwrap();
    let no_record = |_: &[u8; 16]| LedgerReceipt {
        status: crate::dm::DmReceiptStatus::Unknown,
        digest: None,
        machine: None,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DIRECT_SEND_OUTBOX_FILE);
    let outbox = DirectSendOutbox::new(path.clone());
    assert_eq!(
        outbox.enqueue(obligation, no_record(&rid)).await,
        EnqueueOutcome::Queued
    );

    let device_link = OfflineDevice::default();
    let at = |mono_ms| DirectSendNow {
        wall_ms: super::super::routes::direct_outbox::now_unix_ms(),
        mono_ms,
    };
    outbox.step(at(0), &no_record, &device_link).await;
    assert_eq!(device_link.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(outbox.snapshot().await.len(), 1, "offline: still queued");
    let queued = outbox.receipt(&device, &rid, no_record(&rid)).await;
    assert_eq!(queued.status, "queued");

    // The daemon restarts while the device is still offline.
    drop(outbox);
    let outbox = DirectSendOutbox::new(path);
    outbox.load(0).await.unwrap();
    assert_eq!(outbox.snapshot().await.len(), 1, "restart keeps the report");
    outbox
        .step(at(DIRECT_SEND_RESTART_SPREAD_MS), &no_record, &device_link)
        .await;
    assert_eq!(device_link.attempts.load(Ordering::SeqCst), 2);
    assert!(device_link.delivered.lock().unwrap().is_empty());

    // The device reconnects: the next due attempt delivers.
    device_link.online.store(true, Ordering::SeqCst);
    let later = DIRECT_SEND_RESTART_SPREAD_MS
        + DIRECT_SEND_RETRY_SECS[DIRECT_SEND_RETRY_SECS.len() - 1] * 1_200
        + 1;
    outbox.step(at(later), &no_record, &device_link).await;
    assert_eq!(*device_link.delivered.lock().unwrap(), vec![payload]);
    assert!(outbox.snapshot().await.is_empty());
    assert_eq!(
        outbox.receipt(&device, &rid, no_record(&rid)).await.status,
        "delivered"
    );
}

/// A route state whose daemon has an owner identity, plus the agent id of
/// a second owner device on the owner's certificate journal.
async fn owner_route_state() -> (
    Arc<AppState>,
    tempfile::TempDir,
    crate::identity::AgentKeypair,
) {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_path_buf();
    let seed = [0x5A; 32];
    let issuer = crate::identity::UserKeypair::from_seed(&seed).unwrap();
    let device = crate::identity::AgentKeypair::generate().unwrap();
    let cert = crate::identity::AgentCertificate::issue(&issuer, &device).unwrap();
    let record = crate::profile::IssuedCertRecord::from_cert(&issuer.user_id(), &cert).unwrap();
    crate::profile::IssuedCertRecord::append(
        &data_dir.join(crate::profile::CERT_JOURNAL_FILE),
        &record,
    )
    .await
    .unwrap();
    let agent = Arc::new(
        crate::Agent::builder()
            .with_identity_dir(&data_dir)
            .with_machine_key(data_dir.join("machine.key"))
            .with_agent_key(crate::identity::AgentKeypair::generate().unwrap())
            .with_agent_cert_path(data_dir.join("agent.cert"))
            .with_user_key(crate::identity::UserKeypair::from_seed(&seed).unwrap())
            .with_contact_store_path(data_dir.join("contacts.json"))
            .build()
            .await
            .unwrap(),
    );
    let state =
        crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(&data_dir, agent)
            .await
            .unwrap();
    (state, dir, device)
}

/// The real route with a durable-owner actor, for requests with a body.
async fn post_report_http(
    state: &Arc<AppState>,
    body: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    use tower::ServiceExt;
    let app = axum::Router::new()
        .route("/report", axum::routing::post(create_report))
        .layer(axum::Extension(ActorContext::Owner { durable: true }))
        .with_state(Arc::clone(state));
    let mut request = axum::http::Request::post("/report");
    if body.is_some() {
        request = request.header("content-type", "application/json");
    }
    let request = request
        .body(axum::body::Body::from(body.unwrap_or_default().to_string()))
        .unwrap();
    body_json(app.oneshot(request).await.unwrap()).await
}

/// WHY (#1354 slice 3): with `deliver_to` naming an owner device, the
/// route stores the bundle and queues the sent copy (redacted, withheld
/// sections absent) on the durable outbox under the report's logical id.
#[tokio::test]
async fn post_report_deliver_to_queues_the_sent_copy() {
    let (state, _dir, device) = owner_route_state().await;
    let device = device.agent_id();
    let device_hex = hex::encode(device.as_bytes());
    let (status, body) = post_report_http(
        &state,
        Some(&serde_json::json!({ "deliver_to": device_hex }).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["sent"], false);
    let delivery = &body["delivery"];
    assert_eq!(delivery["outcome"], "queued");
    assert_eq!(delivery["agent_id"], device_hex.as_str());
    let created = body["created_unix"].as_u64().unwrap();
    assert_eq!(delivery["logical_id"], report_logical_id(created).as_str());
    assert!(PathBuf::from(body["path"].as_str().unwrap()).exists());

    let held = state.direct_send_outbox.snapshot().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].recipient, device_hex);
    assert_eq!(
        delivery["size_bytes"].as_u64().unwrap() as usize,
        held[0].payload.len()
    );
    let text = String::from_utf8_lossy(&held[0].payload);
    assert!(!text.contains(&state.api_token));
    assert!(!text.contains(&hex::encode(state.agent.agent_id().as_bytes())));
    let value: serde_json::Value = serde_json::from_slice(&held[0].payload).unwrap();
    assert_eq!(value["profile"], "sent");
    for section in SENT_REPORT_WITHHELD {
        assert!(value.get(section).is_none());
    }
}

/// WHY: a refused `deliver_to` is answered before the rate slot is taken
/// and queues nothing; a body with an unknown field is a 400, not a
/// silent local-only report; no body is still the local-only report.
#[tokio::test]
async fn post_report_refuses_a_bad_target_without_using_the_slot() {
    let (state, _dir, _device) = owner_route_state().await;
    for (body, code) in [
        (r#"{"deliver_to":"zz"}"#.to_string(), "invalid_agent_id"),
        (
            serde_json::json!({ "deliver_to": "ab".repeat(32) }).to_string(),
            "not_an_owner_device",
        ),
        (
            serde_json::json!({
                "deliver_to": hex::encode(state.agent.agent_id().as_bytes())
            })
            .to_string(),
            "deliver_to_self",
        ),
        (
            r#"{"send_to_maintainers":true}"#.to_string(),
            "invalid_request",
        ),
    ] {
        let (status, reply) = post_report_http(&state, Some(&body)).await;
        assert!(status.is_client_error(), "{body}: {status} {reply}");
        assert_eq!(reply["error"], code, "{body}: {reply}");
    }
    assert!(state.direct_send_outbox.snapshot().await.is_empty());
    assert!(!state.data_dir.join(REPORTS_DIR).exists());

    let (status, reply) = post_report_http(&state, None).await;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    assert!(reply["delivery"].is_null());
    assert!(state.direct_send_outbox.snapshot().await.is_empty());
}

/// WHY: without an owner identity there is no owner device to send to.
#[tokio::test]
async fn post_report_deliver_to_needs_an_owner_identity() {
    let (state, _dir) = route_test_state().await;
    let (status, body) = body_json(
        create_report(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            deliver_to(&"ab".repeat(32)),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "no_owner_identity");
}

/// WHY (#2156 review; #2158): a rider later re-issued as ACP shows `acp`
/// on the roster, so it would pass on the roster mode alone. Any journal
/// line of this owner in rider mode refuses it; another owner's rider
/// lines do not count.
#[test]
fn a_rider_reset_to_acp_on_the_roster_is_still_refused() {
    use crate::identity::AgentId;
    use crate::profile::{CertMode, IssuedCertRecord};
    let own = AgentId([1; 32]);
    let rider = AgentId([3; 32]);
    let roster = vec![roster_entry(&rider, CertMode::Acp)];
    let line = |user: &str, mode| IssuedCertRecord {
        user_id: user.to_string(),
        agent_id: hex::encode(rider.as_bytes()),
        cert_digest: "11".repeat(32),
        issued_at: 1,
        not_after: None,
        mode,
        label: None,
        cert_b64: None,
        synced_mode: false,
    };
    let owner_hex = "aa".repeat(32);
    let journal = vec![
        line(&owner_hex, CertMode::Rider),
        line(&owner_hex, CertMode::Acp),
        line(&"bb".repeat(32), CertMode::Rider),
    ];
    let riders = journal_riders(&journal, &owner_hex);
    assert_eq!(riders, vec![hex::encode(rider.as_bytes())]);
    let rider_hex = hex::encode(rider.as_bytes());
    assert_eq!(
        check_owner_recipient(&rider_hex, &own, &roster, &riders, 1_000)
            .err()
            .map(|(_, code, _)| code),
        Some("not_an_owner_device")
    );
    assert!(journal_riders(&journal[1..2], &owner_hex).is_empty());
    assert!(journal_riders(&journal[2..], &owner_hex).is_empty());
}

/// WHY (#2156 review): a recipient the owner revoked (owner delete, lost
/// device) or the contact store blocked can never take the copy, so the
/// route refuses it before the slot is taken and queues nothing.
#[tokio::test]
async fn post_report_refuses_a_revoked_or_blocked_device() {
    let (state, _dir, device) = owner_route_state().await;
    let device_id = device.agent_id();
    let body = serde_json::json!({ "deliver_to": hex::encode(device_id.as_bytes()) }).to_string();

    let record = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Agent(device_id),
        device.public_key(),
        device.secret_key(),
        1_000,
        None,
    )
    .unwrap();
    assert!(state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(record, None)
        .unwrap());
    let (status, reply) = post_report_http(&state, Some(&body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
    assert_eq!(reply["error"], "recipient_revoked");

    let (state, _dir, device) = owner_route_state().await;
    let device_id = device.agent_id();
    let body = serde_json::json!({ "deliver_to": hex::encode(device_id.as_bytes()) }).to_string();
    state
        .contacts
        .write()
        .await
        .set_trust(&device_id, crate::contacts::TrustLevel::Blocked);
    let (status, reply) = post_report_http(&state, Some(&body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
    assert_eq!(reply["error"], "recipient_blocked");
    assert!(state.direct_send_outbox.snapshot().await.is_empty());
    assert!(!state.data_dir.join(REPORTS_DIR).exists());
    assert!(claim_report_slot(report_slots(), &state.data_dir, Instant::now()).is_ok());
}

/// WHY (#2156 review): a sent copy over its bound stores nothing, queues
/// nothing and gives the one-per-minute slot back.
#[tokio::test]
async fn post_report_too_large_to_send_stores_nothing_and_frees_the_slot() {
    let (state, _dir, device) = owner_route_state().await;
    sent_limit_overrides()
        .lock()
        .unwrap()
        .insert(state.data_dir.clone(), 16);
    let body =
        serde_json::json!({ "deliver_to": hex::encode(device.agent_id().as_bytes()) }).to_string();
    let (status, reply) = post_report_http(&state, Some(&body)).await;
    sent_limit_overrides()
        .lock()
        .unwrap()
        .remove(&state.data_dir);
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{reply}");
    assert_eq!(reply["error"], "report_too_large_to_send");
    assert!(!state.data_dir.join(REPORTS_DIR).exists());
    assert!(state.direct_send_outbox.snapshot().await.is_empty());
    assert!(claim_report_slot(report_slots(), &state.data_dir, Instant::now()).is_ok());
}

/// WHY (#2156 review): when the outbox refuses the copy (here: full for
/// the device), the stored bundle is kept, its path is in the body, and
/// the slot goes back so the owner can retry.
#[tokio::test]
async fn post_report_failed_enqueue_keeps_the_bundle_and_frees_the_slot() {
    use super::super::routes::direct_outbox::{
        EnqueueOutcome, LedgerReceipt, DIRECT_SEND_OUTBOX_CAPS,
    };
    let (state, _dir, device) = owner_route_state().await;
    let device_id = device.agent_id();
    let now_ms = super::super::routes::direct_outbox::now_unix_ms();
    for i in 0..DIRECT_SEND_OUTBOX_CAPS.per_partition {
        let filler =
            report_obligation(state.agent.agent_id(), device_id, i as u64, vec![0], now_ms)
                .unwrap();
        let none = LedgerReceipt {
            status: crate::dm::DmReceiptStatus::Unknown,
            digest: None,
            machine: None,
        };
        assert_eq!(
            state.direct_send_outbox.enqueue(filler, none).await,
            EnqueueOutcome::Queued
        );
    }
    let body = serde_json::json!({ "deliver_to": hex::encode(device_id.as_bytes()) }).to_string();
    let (status, reply) = post_report_http(&state, Some(&body)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{reply}");
    assert_eq!(reply["error"], "outbox_full");
    assert!(reply["delivery"].is_null());
    assert!(PathBuf::from(reply["path"].as_str().unwrap()).exists());
    assert!(claim_report_slot(report_slots(), &state.data_dir, Instant::now()).is_ok());
}

#[test]
fn queue_refusals_give_the_slot_back() {
    use super::super::routes::direct_outbox::EnqueueOutcome;
    let delivery = || serde_json::json!({ "outcome": "queued", "logical_id": "x0x-report-1" });
    for (outcome, code) in [
        (EnqueueOutcome::Full, "outbox_full"),
        (EnqueueOutcome::Conflict, "idempotency_conflict"),
        (EnqueueOutcome::InFlight, "idempotency_conflict"),
        (
            EnqueueOutcome::WriteFailed("disk".into()),
            "outbox_write_failed",
        ),
    ] {
        let refusal = queue_outcome(outcome, delivery()).unwrap_err();
        assert_eq!(refusal.code, code);
        assert!(!refusal.keep_slot, "{code} must give the slot back");
        assert!(refusal.delivery.is_none());
    }
    assert_eq!(
        queue_outcome(EnqueueOutcome::Queued, delivery()).unwrap()["outcome"],
        "queued"
    );
}

// ---------------------------------------------------------------------------
// #2157: opt-in maintainer delivery & receiver-side report recognition/display
// ---------------------------------------------------------------------------

async fn route_test_state_with_report_config(
    report_config: super::super::DaemonReportConfig,
) -> (Arc<AppState>, tempfile::TempDir) {
    let (mut state, dir) = route_test_state().await;
    Arc::get_mut(&mut state)
        .expect("fresh test state has unique Arc")
        .report_config = report_config;
    (state, dir)
}

/// #2157: maintainer report delivery and third-party report acceptance MUST
/// both be off by default; requesting `deliver_to_maintainer: true` without
/// explicit owner opt-in is refused (`403 maintainer_delivery_disabled`)
/// before claiming the rate slot, storing nothing and queuing nothing.
#[tokio::test]
async fn maintainer_delivery_is_off_by_default() {
    let cfg = super::super::DaemonReportConfig::default();
    assert!(!cfg.maintainer_delivery_enabled);
    assert!(cfg.maintainer_agent_id.is_none());
    assert!(!cfg.accept_third_party_reports);

    let (state, _dir) = route_test_state().await;
    let body = serde_json::json!({ "deliver_to_maintainer": true }).to_string();
    let (status, reply) = post_report_http(&state, Some(&body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
    assert_eq!(reply["error"], "maintainer_delivery_disabled");
    assert!(!state.data_dir.join(REPORTS_DIR).exists());
    assert!(state.direct_send_outbox.snapshot().await.is_empty());
    assert!(claim_report_slot(report_slots(), &state.data_dir, Instant::now()).is_ok());
}

/// #2157: opting into maintainer delivery via `[report]` queues a redacted
/// sent copy (`audience: "maintainer"`, `x0x-report-maintainer-<secs>`) with
/// no log lines or data-dir names; misconfigured/invalid/self/blocked/conflicting
/// targets are refused before claiming the rate slot.
#[tokio::test]
async fn maintainer_delivery_opt_in_queues_redacted_sent_copy() {
    let maintainer_kp = crate::identity::AgentKeypair::generate().unwrap();
    let maintainer_hex = hex::encode(maintainer_kp.agent_id().as_bytes());

    // Enabled without a configured maintainer_agent_id -> 409 before slot.
    let (state_missing, _d1) =
        route_test_state_with_report_config(super::super::DaemonReportConfig {
            maintainer_delivery_enabled: true,
            maintainer_agent_id: None,
            accept_third_party_reports: false,
        })
        .await;
    let body = serde_json::json!({ "deliver_to_maintainer": true }).to_string();
    let (status, reply) = post_report_http(&state_missing, Some(&body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    assert_eq!(reply["error"], "maintainer_agent_not_configured");
    assert!(state_missing.direct_send_outbox.snapshot().await.is_empty());
    assert!(claim_report_slot(report_slots(), &state_missing.data_dir, Instant::now()).is_ok());

    // Malformed maintainer_agent_id in daemon config -> 409 server config error.
    let (state_bad_cfg, _d_bad) =
        route_test_state_with_report_config(super::super::DaemonReportConfig {
            maintainer_delivery_enabled: true,
            maintainer_agent_id: Some("not-hex".to_string()),
            accept_third_party_reports: false,
        })
        .await;
    let (status, reply) = post_report_http(&state_bad_cfg, Some(&body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    assert_eq!(reply["error"], "maintainer_agent_invalid");
    assert!(claim_report_slot(report_slots(), &state_bad_cfg.data_dir, Instant::now()).is_ok());

    // Enabled with valid maintainer_agent_id.
    let (state, _d2) = route_test_state_with_report_config(super::super::DaemonReportConfig {
        maintainer_delivery_enabled: true,
        maintainer_agent_id: Some(maintainer_hex.clone()),
        accept_third_party_reports: false,
    })
    .await;

    // Specifying both deliver_to and deliver_to_maintainer -> 400 before slot.
    let both = serde_json::json!({
        "deliver_to": maintainer_hex,
        "deliver_to_maintainer": true,
    })
    .to_string();
    let (status, reply) = post_report_http(&state, Some(&both)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
    assert_eq!(reply["error"], "invalid_request");

    // Opted-in request queues a redacted sent copy under maintainer prefix.
    let (status, reply) = post_report_http(&state, Some(&body)).await;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    assert_eq!(reply["sent"], false);
    assert_eq!(reply["delivery"]["outcome"], "queued");
    assert_eq!(reply["delivery"]["audience"], "maintainer");
    assert_eq!(reply["delivery"]["agent_id"], maintainer_hex);
    assert!(reply["delivery"]["logical_id"]
        .as_str()
        .unwrap()
        .starts_with(REPORT_MAINTAINER_LOGICAL_ID_PREFIX));

    let queued = state.direct_send_outbox.snapshot().await;
    assert_eq!(queued.len(), 1);
    let sent_value: serde_json::Value = serde_json::from_slice(&queued[0].payload).unwrap();
    assert_eq!(sent_value["schema"], REPORT_SCHEMA);
    assert_eq!(sent_value["profile"], "sent");
    assert_eq!(sent_value["audience"], "maintainer");
    assert!(sent_value.get("log_tail").is_none());
    assert!(sent_value.get("data_dir").is_none());
    let sent_text = String::from_utf8_lossy(&queued[0].payload);
    assert!(!sent_text.contains(&state.api_token));
}

/// #2157: receiver-side recognition, owner-device default gate, stranger
/// rejection, persistence, deduplication, event emission (`received_at_ms`),
/// and `GET /reports` + `GET /reports/:id` routes (distinct from ordinary
/// DMs; riders refused; session bearer + owner allowed).
#[tokio::test]
async fn received_report_routes_list_and_get() {
    let (state, _dir, device) = owner_route_state().await;
    let mut events_rx = state.broadcast_tx.subscribe();

    let owner_device_id = device.agent_id();
    let stranger_kp = crate::identity::AgentKeypair::generate().unwrap();
    let stranger_id = stranger_kp.agent_id();
    let machine_id = crate::identity::MachineId([0x42; 32]);

    // Build a realistic sent-copy payload.
    let p = Planted::new();
    let f = plant(&p);
    let inputs = inputs_for(&p, &f);
    let payload = build_sent_report_for_audience(
        &inputs,
        &redactor_for(&p, &f),
        MAX_SENT_REPORT_BYTES,
        ReportAudience::Owner,
    )
    .unwrap();

    // Ordinary non-report DM from an owner device is NOT recognized as a report.
    let plain_dm = crate::direct::DirectMessage::new_verified(
        owner_device_id,
        machine_id,
        br#"{"hello":"world"}"#.to_vec(),
        true,
        None,
    );
    assert!(!handle_inbound_report_dm(&state, &plain_dm).await);

    // Unverified report DM is refused.
    let unverified_dm =
        crate::direct::DirectMessage::new(owner_device_id, machine_id, payload.clone());
    assert!(!handle_inbound_report_dm(&state, &unverified_dm).await);

    // Stranger report DM is refused by default (accept_third_party_reports = false).
    let stranger_dm = crate::direct::DirectMessage::new_verified(
        stranger_id,
        machine_id,
        payload.clone(),
        true,
        None,
    );
    assert!(!handle_inbound_report_dm(&state, &stranger_dm).await);

    // Verified report DM from an owner device is recognized, persisted, and
    // emits system.report_received with received_at_ms in Unix milliseconds.
    let mut verified_dm = crate::direct::DirectMessage::new_verified(
        owner_device_id,
        machine_id,
        payload.clone(),
        true,
        None,
    );
    verified_dm.received_at = 1_774_900_000_123;
    assert!(handle_inbound_report_dm(&state, &verified_dm).await);

    let ev = events_rx
        .try_recv()
        .expect("system.report_received event emitted");
    assert_eq!(ev.event_type, REPORT_RECEIVED_EVENT);
    let report_id = ev.data["report_id"].as_str().unwrap().to_string();
    assert!(is_valid_report_id(&report_id));
    assert_eq!(ev.data["sender"], hex::encode(owner_device_id.as_bytes()));
    assert_eq!(ev.data["received_at_ms"], 1_774_900_000_123u64);
    let expected_report_utc = x0x_api::timestamp::format_utc_rfc3339_ms(1_774_900_000_123);
    assert_eq!(ev.data["received_at_utc"], expected_report_utc);
    assert_eq!(
        x0x_api::timestamp::parse_utc_rfc3339_ms(ev.data["received_at_utc"].as_str().unwrap()),
        Some(1_774_900_000_123u64)
    );
    assert_eq!(ev.data["audience"], "owner");

    // Duplicate delivery is idempotent and does NOT emit a second event or trip
    // the per-sender rate limit.
    assert!(handle_inbound_report_dm(&state, &verified_dm).await);
    assert!(
        events_rx.try_recv().is_err(),
        "duplicate report must not re-emit event"
    );

    // Rapid second DISTINCT report from the same sender is rate-limited.
    let mut second_inputs = inputs.clone();
    second_inputs.created_unix += 1;
    let second_payload = build_sent_report_for_audience(
        &second_inputs,
        &redactor_for(&p, &f),
        MAX_SENT_REPORT_BYTES,
        ReportAudience::Owner,
    )
    .unwrap();
    let second_dm = crate::direct::DirectMessage::new_verified(
        owner_device_id,
        machine_id,
        second_payload,
        true,
        None,
    );
    assert!(
        !handle_inbound_report_dm(&state, &second_dm).await,
        "rapid second report from same sender must be rate-limited"
    );

    // GET /reports lists the received report (allowed for GUI session bearer too).
    let (status, list_body) = body_json(
        list_reports(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: false }),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list_body}");
    assert_eq!(list_body["ok"], true);
    assert_eq!(list_body["count"], 1);
    assert_eq!(list_body["reports"][0]["report_id"], report_id);
    assert_eq!(
        list_body["reports"][0]["received_at_ms"],
        1_774_900_000_123u64
    );
    assert_eq!(
        list_body["reports"][0]["received_at_utc"],
        expected_report_utc
    );
    assert_eq!(
        x0x_api::timestamp::parse_utc_rfc3339_ms(
            list_body["reports"][0]["received_at_utc"].as_str().unwrap()
        ),
        Some(1_774_900_000_123u64)
    );
    assert_eq!(
        list_body["reports"][0]["sender"],
        hex::encode(owner_device_id.as_bytes())
    );

    // GET /reports/:id returns the full envelope and bundle.
    let (status, get_body) = body_json(
        get_report(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            AxumPath(report_id.clone()),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{get_body}");
    assert_eq!(get_body["ok"], true);
    assert_eq!(get_body["report"]["summary"]["report_id"], report_id);
    assert_eq!(
        get_body["report"]["summary"]["received_at_ms"],
        1_774_900_000_123u64
    );
    assert_eq!(
        get_body["report"]["summary"]["received_at_utc"],
        expected_report_utc
    );
    assert_eq!(
        x0x_api::timestamp::parse_utc_rfc3339_ms(
            get_body["report"]["summary"]["received_at_utc"]
                .as_str()
                .unwrap()
        ),
        Some(1_774_900_000_123u64)
    );
    assert_eq!(get_body["report"]["bundle"]["schema"], REPORT_SCHEMA);

    // Invalid / traversal id -> 400; unknown valid hex id -> 404.
    let (status, bad_body) = body_json(
        get_report(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            AxumPath("../secret".to_string()),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_body}");
    assert_eq!(bad_body["error"], "invalid_report_id");

    let (status, missing_body) = body_json(
        get_report(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            AxumPath("0".repeat(32)),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing_body}");
    assert_eq!(missing_body["error"], "report_not_found");

    // Riders are refused on both GET /reports and GET /reports/:id.
    let rider = ActorContext::Rider {
        sub_agent_id: hex::encode(owner_device_id.as_bytes()),
        token_id: 1,
        token_hash: "0".repeat(64),
        groups: Vec::new(),
        scopes: Vec::new(),
        stores: Vec::new(),
    };
    let (status, rider_body) = body_json(
        list_reports(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider.clone()),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{rider_body}");
    assert_eq!(rider_body["error"], "rider_not_allowed");

    let (status, rider_get) = body_json(
        get_report(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider),
            AxumPath(report_id),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{rider_get}");
    assert_eq!(rider_get["error"], "rider_not_allowed");
}

/// #2157 hardening: maintainer inbox (`accept_third_party_reports = true`),
/// blocked/revoked sender filtering, deep JSON nesting & oversize rejection,
/// wrong schema version rejection, per-sender eviction cap (one noisy sender
/// cannot flush another sender's reports), and symlink refusal.
#[tokio::test]
async fn received_report_hardening_per_sender_quota_and_validation() {
    let (state, _dir) = route_test_state_with_report_config(super::super::DaemonReportConfig {
        maintainer_delivery_enabled: false,
        maintainer_agent_id: None,
        accept_third_party_reports: true,
    })
    .await;

    let sender_a = crate::identity::AgentKeypair::generate()
        .unwrap()
        .agent_id();
    let sender_b = crate::identity::AgentKeypair::generate()
        .unwrap()
        .agent_id();
    let blocked_sender = crate::identity::AgentKeypair::generate()
        .unwrap()
        .agent_id();
    let machine_id = crate::identity::MachineId([0x77; 32]);

    // Block blocked_sender in contact store.
    state
        .contacts
        .write()
        .await
        .set_trust(&blocked_sender, crate::contacts::TrustLevel::Blocked);

    let valid_bundle = |secs: u64| {
        serde_json::to_vec(&serde_json::json!({
            "schema": REPORT_SCHEMA,
            "version": 1,
            "created_unix": secs,
            "profile": "sent",
            "audience": "maintainer",
            "generator": { "name": "x0xd", "version": "0.52.0" },
            "host": { "os": "linux", "arch": "x86_64", "uptime_secs": 10 },
            "health": { "status": "ok" },
        }))
        .unwrap()
    };

    // Blocked sender is ignored even with accept_third_party_reports = true.
    let blocked_dm = crate::direct::DirectMessage::new_verified(
        blocked_sender,
        machine_id,
        valid_bundle(100),
        true,
        None,
    );
    assert!(!handle_inbound_report_dm(&state, &blocked_dm).await);

    // Wrong version is rejected.
    let bad_ver = serde_json::to_vec(&serde_json::json!({
        "schema": REPORT_SCHEMA,
        "version": 2,
        "created_unix": 100,
        "generator": {},
        "host": {},
        "health": {},
    }))
    .unwrap();
    assert!(
        parse_received_report(&crate::direct::DirectMessage::new_verified(
            sender_a, machine_id, bad_ver, true, None,
        ))
        .is_none()
    );

    // Deeply nested JSON (> MAX_REPORT_JSON_DEPTH) is rejected.
    let mut nested = serde_json::json!("leaf");
    for _ in 0..24 {
        nested = serde_json::json!([nested]);
    }
    let deep_payload = serde_json::to_vec(&serde_json::json!({
        "schema": REPORT_SCHEMA,
        "version": 1,
        "created_unix": 100,
        "generator": {},
        "host": {},
        "health": { "nested": nested },
    }))
    .unwrap();
    assert!(
        parse_received_report(&crate::direct::DirectMessage::new_verified(
            sender_a,
            machine_id,
            deep_payload,
            true,
            None,
        ))
        .is_none()
    );

    // Oversize payload (> MAX_RECEIVED_REPORT_BYTES) is rejected.
    let mut huge = valid_bundle(100);
    huge.resize(MAX_RECEIVED_REPORT_BYTES + 1, b' ');
    assert!(
        parse_received_report(&crate::direct::DirectMessage::new_verified(
            sender_a, machine_id, huge, true, None,
        ))
        .is_none()
    );

    // Per-sender eviction: store 1 report for sender_b, then 15 for sender_a.
    // sender_a is capped at MAX_RECEIVED_REPORTS_PER_SENDER (10) and sender_b's
    // older report MUST NOT be evicted!
    let tmp = tempfile::tempdir().unwrap();
    let mut dm_b = crate::direct::DirectMessage::new_verified(
        sender_b,
        machine_id,
        valid_bundle(1),
        true,
        None,
    );
    dm_b.received_at = 1_000;
    let env_b = parse_received_report(&dm_b).unwrap();
    assert_eq!(
        store_received_report(tmp.path(), &env_b).unwrap(),
        StoreReceivedOutcome::Stored
    );

    for i in 0..15u64 {
        let mut dm_a = crate::direct::DirectMessage::new_verified(
            sender_a,
            machine_id,
            valid_bundle(100 + i),
            true,
            None,
        );
        dm_a.received_at = 2_000 + i * 1_000;
        let env_a = parse_received_report(&dm_a).unwrap();
        assert_eq!(
            store_received_report(tmp.path(), &env_a).unwrap(),
            StoreReceivedOutcome::Stored
        );
    }

    let listed = list_received_reports(tmp.path()).unwrap();
    assert_eq!(listed.len(), MAX_RECEIVED_REPORTS_PER_SENDER + 1);
    let sender_b_hex = hex::encode(sender_b.as_bytes());
    let sender_a_hex = hex::encode(sender_a.as_bytes());
    assert!(
        listed.iter().any(|s| s.sender == sender_b_hex),
        "noisy sender_a must never evict sender_b's report"
    );
    assert_eq!(
        listed.iter().filter(|s| s.sender == sender_a_hex).count(),
        MAX_RECEIVED_REPORTS_PER_SENDER
    );

    // Symlinked reports/received/ is refused.
    #[cfg(unix)]
    {
        let sym_dir = tempfile::tempdir().unwrap();
        let target = sym_dir.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::fs::create_dir(sym_dir.path().join(REPORTS_DIR)).unwrap();
        std::os::unix::fs::symlink(
            &target,
            sym_dir.path().join(REPORTS_DIR).join(RECEIVED_REPORTS_DIR),
        )
        .unwrap();
        assert!(store_received_report(sym_dir.path(), &env_b).is_err());
        assert!(list_received_reports(sym_dir.path()).is_err());
    }
}

/// #2157 + #1860: a certificate-only owner device (no local `user.key`, bound
/// by an owner-issued `AgentCertificate`) accepts inbound reports from another
/// verified device certified by the same owner, while rejecting expired sender
/// certificates, foreign-owner certificates, its own agent, strangers, and any
/// report when the receiver's own certificate has expired.
#[tokio::test]
async fn received_report_certificate_only_owner_device_gate() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_path_buf();
    let owner_kp = crate::identity::UserKeypair::from_seed(&[0x6B; 32]).unwrap();
    let foreign_owner_kp = crate::identity::UserKeypair::from_seed(&[0x6C; 32]).unwrap();
    let receiver_kp = crate::identity::AgentKeypair::generate().unwrap();
    let receiver_cert = crate::identity::AgentCertificate::issue(&owner_kp, &receiver_kp).unwrap();
    let cert_path = data_dir.join("agent.cert");
    crate::storage::save_agent_certificate_to(&receiver_cert, &cert_path)
        .await
        .unwrap();

    let agent = Arc::new(
        crate::Agent::builder()
            .with_identity_dir(&data_dir)
            .with_machine_key(data_dir.join("machine.key"))
            .with_agent_key(receiver_kp)
            .with_agent_cert_path(cert_path)
            .with_contact_store_path(data_dir.join("contacts.json"))
            .build()
            .await
            .unwrap(),
    );
    assert!(agent.identity().user_id().is_none());
    assert_eq!(
        agent.identity().disclosed_user_id(),
        Some(owner_kp.user_id())
    );
    let state =
        crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(&data_dir, agent)
            .await
            .unwrap();

    let good_sender_kp = crate::identity::AgentKeypair::generate().unwrap();
    let good_sender_cert =
        crate::identity::AgentCertificate::issue(&owner_kp, &good_sender_kp).unwrap();
    state
        .agent
        .record_discovered_agent_cert_for_testing(
            good_sender_kp.agent_id(),
            good_sender_cert.clone(),
        )
        .await;

    let expired_sender_kp = crate::identity::AgentKeypair::generate().unwrap();
    let expired_cert = crate::identity::AgentCertificate::issue_with_expiry(
        &owner_kp,
        &expired_sender_kp,
        Some(1),
    )
    .unwrap();
    state
        .agent
        .record_discovered_agent_cert_for_testing(expired_sender_kp.agent_id(), expired_cert)
        .await;

    let foreign_sender_kp = crate::identity::AgentKeypair::generate().unwrap();
    let foreign_cert =
        crate::identity::AgentCertificate::issue(&foreign_owner_kp, &foreign_sender_kp).unwrap();
    state
        .agent
        .record_discovered_agent_cert_for_testing(foreign_sender_kp.agent_id(), foreign_cert)
        .await;

    let stranger_id = crate::identity::AgentKeypair::generate()
        .unwrap()
        .agent_id();
    let machine_id = crate::identity::MachineId([0x88; 32]);
    let bundle = |secs: u64| {
        serde_json::to_vec(&serde_json::json!({
            "schema": REPORT_SCHEMA,
            "version": 1,
            "created_unix": secs,
            "profile": "sent",
            "audience": "owner",
            "generator": { "name": "x0xd", "version": "0.52.0" },
            "host": { "os": "macos", "arch": "aarch64", "uptime_secs": 42 },
            "health": { "status": "ok" },
        }))
        .unwrap()
    };

    let ok_dm = crate::direct::DirectMessage::new_verified(
        good_sender_kp.agent_id(),
        machine_id,
        bundle(500),
        true,
        None,
    );
    assert!(handle_inbound_report_dm(&state, &ok_dm).await);

    for (label, sender, secs) in [
        ("expired", expired_sender_kp.agent_id(), 501),
        ("foreign", foreign_sender_kp.agent_id(), 502),
        ("self", state.agent.agent_id(), 504),
        ("stranger", stranger_id, 505),
    ] {
        let dm = crate::direct::DirectMessage::new_verified(
            sender,
            machine_id,
            bundle(secs),
            true,
            None,
        );
        assert!(
            !handle_inbound_report_dm(&state, &dm).await,
            "certificate-only receiver must reject {label} sender"
        );
    }

    let listed = list_received_reports(&data_dir).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].sender,
        hex::encode(good_sender_kp.agent_id().as_bytes())
    );

    let exp_dir = tempfile::tempdir().unwrap();
    let exp_data_dir = exp_dir.path().to_path_buf();
    let exp_receiver_kp = crate::identity::AgentKeypair::generate().unwrap();
    let exp_receiver_cert =
        crate::identity::AgentCertificate::issue_with_expiry(&owner_kp, &exp_receiver_kp, Some(1))
            .unwrap();
    let exp_cert_path = exp_data_dir.join("agent.cert");
    crate::storage::save_agent_certificate_to(&exp_receiver_cert, &exp_cert_path)
        .await
        .unwrap();
    let exp_agent = Arc::new(
        crate::Agent::builder()
            .with_identity_dir(&exp_data_dir)
            .with_machine_key(exp_data_dir.join("machine.key"))
            .with_agent_key(exp_receiver_kp)
            .with_agent_cert_path(exp_cert_path)
            .with_contact_store_path(exp_data_dir.join("contacts.json"))
            .build()
            .await
            .unwrap(),
    );
    let exp_state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
        &exp_data_dir,
        exp_agent,
    )
    .await
    .unwrap();
    exp_state
        .agent
        .record_discovered_agent_cert_for_testing(good_sender_kp.agent_id(), good_sender_cert)
        .await;
    let dm_to_expired = crate::direct::DirectMessage::new_verified(
        good_sender_kp.agent_id(),
        machine_id,
        bundle(506),
        true,
        None,
    );
    assert!(
        !handle_inbound_report_dm(&exp_state, &dm_to_expired).await,
        "certificate-only receiver with an expired own certificate must reject inbound reports"
    );
}

/// #2157 hardening boundary tests: 64 KiB compact envelope write/read parity
/// (both exact-limit acceptance and limit+1 refusal), global 50-report cap
/// across distinct senders, 1024-sender rate-limit table bound, and
/// `ensure_private_dir` existing-dir / regular-file checks.
#[test]
fn received_report_envelope_limits_global_cap_rate_table_and_private_dir() {
    let dir = tempfile::tempdir().unwrap();
    let machine_id = crate::identity::MachineId([0x99; 32]);

    let sender = crate::identity::AgentKeypair::generate()
        .unwrap()
        .agent_id();
    let make_env = |report_id: &str, blob_len: usize| ReceivedReportEnvelope {
        summary: ReceivedReportSummary {
            report_id: report_id.to_string(),
            sender: hex::encode(sender.as_bytes()),
            machine_id: hex::encode(machine_id.as_bytes()),
            received_at_ms: 1_000,
            created_unix: 100,
            schema: REPORT_SCHEMA.to_string(),
            version: 1,
            profile: Some("sent".to_string()),
            audience: Some("maintainer".to_string()),
            generator_version: Some("0.52.0".to_string()),
            host_os: Some("linux".to_string()),
            host_arch: Some("x86_64".to_string()),
            uptime_secs: Some(1),
            agent_id_prefix: None,
            health_status: Some("ok".to_string()),
            size_bytes: 100,
        },
        bundle: serde_json::json!({ "blob": "x".repeat(blob_len) }),
    };

    let base_len = serde_json::to_vec(&make_env(&"a".repeat(32), 0))
        .unwrap()
        .len();
    let exact_env = make_env(&"a".repeat(32), MAX_RECEIVED_ENVELOPE_BYTES - base_len);
    assert_eq!(
        serde_json::to_vec(&exact_env).unwrap().len(),
        MAX_RECEIVED_ENVELOPE_BYTES
    );
    assert_eq!(
        store_received_report(dir.path(), &exact_env).unwrap(),
        StoreReceivedOutcome::Stored
    );
    let loaded = load_received_report(dir.path(), &"a".repeat(32))
        .unwrap()
        .expect("exact 64 KiB envelope must read back");
    assert_eq!(loaded.summary.report_id, "a".repeat(32));

    let over_env = make_env(&"b".repeat(32), MAX_RECEIVED_ENVELOPE_BYTES - base_len + 1);
    let over_bytes = serde_json::to_vec(&over_env).unwrap();
    assert_eq!(over_bytes.len(), MAX_RECEIVED_ENVELOPE_BYTES + 1);
    let write_err = store_received_report(dir.path(), &over_env).unwrap_err();
    assert!(
        write_err.to_string().contains("limit"),
        "expected size-limit error on write, got: {write_err}"
    );
    let oversized_path = dir.path().join("oversized.json");
    std::fs::write(&oversized_path, &over_bytes).unwrap();
    let read_err = read_received_envelope(&oversized_path).unwrap_err();
    assert!(
        read_err.to_string().contains("limit"),
        "expected size-limit error on read, got: {read_err}"
    );

    // ensure_private_dir succeeds on an existing plain dir and refuses a regular file.
    let existing_dir = dir.path().join("existing_private");
    std::fs::create_dir(&existing_dir).unwrap();
    ensure_private_dir(&existing_dir).unwrap();
    let plain_file = dir.path().join("not_a_dir");
    std::fs::write(&plain_file, b"hello").unwrap();
    assert!(ensure_private_dir(&plain_file).is_err());

    // Global cap of MAX_RECEIVED_REPORTS (50): 6 distinct senders x 10 reports = 60 stored,
    // keeping only the newest 50.
    let cap_dir = tempfile::tempdir().unwrap();
    let mut seq = 0u64;
    for s in 0..6u64 {
        let sender_id = crate::identity::AgentKeypair::generate()
            .unwrap()
            .agent_id();
        for i in 0..10u64 {
            seq += 1;
            let payload = serde_json::to_vec(&serde_json::json!({
                "schema": REPORT_SCHEMA,
                "version": 1,
                "created_unix": 1_000 + seq,
                "generator": { "name": "x0xd", "version": "0.52.0" },
                "host": { "os": "linux", "arch": "x86_64", "uptime_secs": s * 10 + i },
                "health": { "status": "ok" },
            }))
            .unwrap();
            let mut dm = crate::direct::DirectMessage::new_verified(
                sender_id, machine_id, payload, true, None,
            );
            dm.received_at = 10_000 + seq * 100;
            let env = parse_received_report(&dm).unwrap();
            assert_eq!(
                store_received_report(cap_dir.path(), &env).unwrap(),
                StoreReceivedOutcome::Stored
            );
        }
    }
    let listed = list_received_reports(cap_dir.path()).unwrap();
    assert_eq!(listed.len(), MAX_RECEIVED_REPORTS);
    assert_eq!(listed[0].received_at_ms, 10_000 + 60 * 100);
    assert_eq!(
        listed[MAX_RECEIVED_REPORTS - 1].received_at_ms,
        10_000 + 11 * 100
    );

    // Rate-limit tracked-sender table bound (1024 active senders within 30 s).
    let rl_dir = tempfile::tempdir().unwrap();
    let slots = Mutex::new(HashMap::new());
    let t0 = Instant::now();
    for i in 0..1024usize {
        assert!(
            check_received_report_rate_limit_in(
                &slots,
                rl_dir.path(),
                &format!("sender-{i:04}"),
                t0
            ),
            "sender {i} should be admitted up to table capacity"
        );
    }
    assert!(
        !check_received_report_rate_limit_in(&slots, rl_dir.path(), "sender-overflow", t0),
        "1025th distinct sender within 30 s must be refused when table is full"
    );
    let t1 = t0 + RECEIVED_REPORT_MIN_INTERVAL + Duration::from_secs(1);
    assert!(
        check_received_report_rate_limit_in(&slots, rl_dir.path(), "sender-after-window", t1),
        "expired entries must be evicted once the 30 s window elapses"
    );
}
