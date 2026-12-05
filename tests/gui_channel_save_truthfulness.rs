//! Behavioral truthfulness tests for the GUI's Space channel-index save
//! path (issue #565).
//!
//! The GUI is one inline classic script; these tests EXECUTE it (the same
//! `node:vm` approach as `gui_script_syntax.rs`, which exists because
//! substring suites stayed green while the GUI was dead in v0.41.1/v0.41.2)
//! against a fully mocked DOM and REST surface, then drive
//! `createChannel`/`loadSpaceChannels` directly.
//!
//! WHY THIS MATTERS (#565): a save that cannot report its own failure is
//! user-visible data loss — the user is told "Channel created" for a write
//! that never landed. The old code ignored the create/PUT responses and
//! toasted success unconditionally. These tests pin the contract from both
//! sides: a FAILED save must NOT be reported as success (and must keep the
//! user's draft), and a successful save still is. They also pin the
//! store-binding half: a PRIVATE space's channel index must go to the
//! group-bound store, never the unbound generic Signed store.
//!
//! Node is required (as for the parse gate); a missing Node FAILS the test
//! rather than skipping it, so the gate cannot pass vacuously.

use std::process::Command;

const GUI_HTML: &str = include_str!("../src/gui/x0x-gui.html");

/// Run the GUI script plus `driver` (appended in the same classic-script
/// scope, so it can observe and reassign the script's own globals) inside a
/// sandboxed `node:vm` context. Returns (success, captured stdout).
fn run_driver(driver: &str, label: &str) -> (bool, String) {
    let dir = std::env::temp_dir().join(format!(
        "x0x-gui-565-{}-{}",
        std::process::id(),
        label.replace(|c: char| !c.is_ascii_alphanumeric(), "_")
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir for the GUI driver");
    let html_path = dir.join("gui.html");
    std::fs::write(&html_path, GUI_HTML).expect("write GUI html");

    let node_program = r#"
        const fs = require('node:fs');
        const vm = require('node:vm');
        const html = fs.readFileSync(process.env.X0X_GUI_HTML_PATH, 'utf8');
        let best = '';
        let rest = html;
        for (;;) {
            const open = rest.indexOf('<script');
            if (open < 0) break;
            const gt = rest.indexOf('>', open);
            if (gt < 0) break;
            const close = rest.indexOf('</script>', gt);
            if (close < 0) break;
            const body = rest.slice(gt + 1, close);
            if (body.length > best.length) best = body;
            rest = rest.slice(close + 9);
        }
        // ---- minimal DOM/storage/network sandbox ----
        function fakeElement(id) {
            const el = {
                id: id, value: '', innerHTML: '', srcdoc: '',
                style: {}, dataset: {}, checked: false, files: [],
                isConnected: true,
                children: [], _listeners: {},
                setAttribute() {}, getAttribute() { return null },
                appendChild(c) { this.children.push(c); return c },
                removeChild() {}, remove() {},
                addEventListener(t, f) { (this._listeners[t] ||= []).push(f) },
                removeEventListener() {},
                dispatchEvent() { return true },
                focus() {}, click() {}, blur() {}, select() {},
                querySelector() { return fakeElement(id + '-q') },
                querySelectorAll() { return [] },
                closest() { return null },
                contains() { return false },
                classList: { add() {}, remove() {}, toggle() {}, contains() { return false } },
                insertAdjacentHTML() {},
            };
            // Production `esc` assigns textContent and reads innerHTML. Model
            // that DOM contract instead of leaving the two unrelated, which
            // turns every escaped user/API value into an empty string.
            let textContent = '';
            Object.defineProperty(el, 'textContent', {
                set(v) {
                    textContent = String(v ?? '');
                    this.innerHTML = textContent
                        .replaceAll('&', '&amp;')
                        .replaceAll('<', '&lt;')
                        .replaceAll('>', '&gt;');
                },
                get() { return textContent; },
            });
            Object.defineProperty(el, 'src', { set() {}, get() { return '' } });
            return el;
        }
        const byId = new Map();
        function elem(id) {
            if (!byId.has(id)) byId.set(id, fakeElement(id));
            return byId.get(id);
        }
        const modalOverlay = fakeElement('modal-overlay');
        modalOverlay.closest = () => modalOverlay;
        modalOverlay.remove = () => { sandbox.__modalRemoved = true; };
        const storage = () => {
            const m = new Map();
            return {
                getItem: k => (m.has(k) ? m.get(k) : null),
                setItem: (k, v) => m.set(k, String(v)),
                removeItem: k => m.delete(k),
                clear: () => m.clear(),
            };
        };
        const captured = [];
        const sandbox = {
            console: {
                log(...a) { captured.push(a.map(String).join(' ')) },
                error(...a) { captured.push('console.error ' + a.map(String).join(' ')) },
                warn(...a) { captured.push('console.warn ' + a.map(String).join(' ')) },
            },
            setTimeout: () => 0, clearTimeout() {}, setInterval: () => 0,
            clearInterval() {}, queueMicrotask() {},
            Date, Math, JSON, Object, Array, String, Number, Boolean, Map, Set,
            Promise, RegExp, Error, Uint8Array, ArrayBuffer, TextEncoder,
            TextDecoder, URL, encodeURIComponent, decodeURIComponent,
            btoa: s => Buffer.from(s, 'binary').toString('base64'),
            atob: s => Buffer.from(s, 'base64').toString('binary'),
            fetch: () => Promise.resolve({ ok: false, status: 0, statusText: 'stub', json: () => Promise.resolve({}) }),
            WebSocket: class { constructor() {} send() {} close() {} addEventListener() {} },
            EventSource: class { constructor() {} addEventListener() {} close() {} },
            matchMedia: () => ({ matches: false, media: '', addEventListener() {}, removeEventListener() {} }),
            navigator: { userAgent: 'test' },
            location: { href: 'http://127.0.0.1/', origin: 'http://127.0.0.1', reload() {} },
            history: { pushState() {}, replaceState() {} },
            alert() {}, prompt: () => null, confirm: () => false,
            localStorage: storage(), sessionStorage: storage(),
            document: {
                getElementById: id => elem(id),
                querySelector: sel => (sel === '.modal-overlay' ? modalOverlay : fakeElement(sel)),
                querySelectorAll: () => [],
                createElement: tag => fakeElement(tag),
                createTextNode: t => ({ textContent: t }),
                addEventListener() {}, removeEventListener() {},
                body: fakeElement('body'), documentElement: fakeElement('html'),
            },
            __modalRemoved: false,
            window: null,
        };
        sandbox.window = sandbox;
        sandbox.globalThis = sandbox;
        (async () => {
            try {
                vm.runInNewContext(best + '\n;\n' + process.env.X0X_DRIVER, sandbox, {
                    filename: 'gui.js', timeout: 20000,
                });
                // The driver stores its completion promise on globalThis so
                // its async continuations (awaited API stubs) finish before
                // the process reads the captured console output.
                if (sandbox.__done) await sandbox.__done;
                await new Promise(resolve => setImmediate(resolve));
            } catch (e) {
                process.stdout.write('DRIVER_THREW ' + e + '\n');
                process.exit(3);
            }
            process.stdout.write(captured.join('\n') + '\n');
        })();
        "#;

    let out = Command::new("node")
        .arg("-e")
        .arg(node_program)
        .env("X0X_GUI_HTML_PATH", html_path)
        .env("X0X_DRIVER", driver)
        .output();
    let _ = std::fs::remove_dir_all(&dir);
    match out {
        Ok(o) => {
            let stdout = String::from_utf8_lossy(&o.stdout).to_string();
            (o.status.success(), stdout)
        }
        Err(e) => (false, format!("failed to run node: {e}")),
    }
}

#[test]
fn gui_legacy_discovery_shows_conflicts_and_explicit_import() {
    let driver = format!(
        r#"
{DRIVER_PREAMBLE}
ROUTES['GET /groups/sid1/stores/wiki/legacy-imports'] = {{ _http_ok: true, ok: true, candidates: [{{ target_group_id: 'sid1', source_store_id: 'source1', source_digest: 'digest1', keys: ['old-page'], conflicts: ['shared'], ambiguous_group_prefix: true, imported: false, can_import: true, import_refusal_reason: null }}] }};
ROUTES['POST /groups/sid1/stores/wiki/legacy-imports/source1'] = {{ _http_ok: true, ok: true, imported_locally: true, publish_accepted: true, receipt: {{}} }};
globalThis.__done = loadLegacyPageImport('sid1','wiki').then(async () => {{
    const panel = document.getElementById('wiki-legacy').innerHTML;
    await importLegacyPages('sid1','wiki','source1','digest1');
    console.log(JSON.stringify({{ panel, calls: CALLS, toasts: TOASTS }}));
}});
"#
    );
    let (ok, out) = run_driver(&driver, "legacy_import");
    assert!(ok, "driver failed: {out}");
    let value: serde_json::Value =
        serde_json::from_str(out.lines().last().expect("driver JSON")).expect("parse driver JSON");
    let panel = value["panel"].as_str().expect("rendered panel");
    assert!(panel.contains("old-page"), "candidate keys visible: {out}");
    assert!(
        panel.contains("Target sid1 · Source source1"),
        "exact ambiguity binding visible: {out}"
    );
    assert!(
        panel.contains("data-legacy-import=\"source1\""),
        "selected source retained in control: {out}"
    );
    assert!(
        panel.contains("data-legacy-digest=\"digest1\""),
        "reviewed digest retained in control: {out}"
    );
    assert!(
        panel.contains("Conflicting current pages"),
        "conflicts visible: {out}"
    );
    assert!(
        panel.contains("historical alias is shared"),
        "ambiguity visible: {out}"
    );
    assert!(
        out.contains("POST /groups/sid1/stores/wiki/legacy-imports/source1"),
        "explicit selected source imported: {out}"
    );
    assert!(
        out.contains("Legacy pages imported locally and offered for space sync"),
        "truthful success: {out}"
    );
}

#[test]
fn gui_legacy_pending_reload_uses_server_key_for_retry() {
    let driver = format!(
        r#"
{DRIVER_PREAMBLE}
ROUTES['GET /groups/sid1/stores/wiki/legacy-imports'] = {{ _http_ok: true, ok: true, candidates: [{{ target_group_id: 'sid1', source_store_id: 'source1', source_digest: 'digest1', keys: ['old-page'], conflicts: [], ambiguous_group_prefix: false, imported: true, publish_pending: true, publish_accepted: false, import_idempotency_key: 'durable-retry-key', can_import: true, import_refusal_reason: null }}] }};
ROUTES['POST /groups/sid1/stores/wiki/legacy-imports/source1'] = {{ _http_ok: true, ok: true, imported_locally: true, publish_accepted: true, receipt: {{}} }};
globalThis.__done = loadLegacyPageImport('sid1','wiki').then(async () => {{
    const panel = document.getElementById('wiki-legacy').innerHTML;
    await importLegacyPages('sid1','wiki','source1','digest1');
    console.log(JSON.stringify({{ panel, calls: CALLS, bodies: CALL_BODIES, toasts: TOASTS }}));
}});
"#
    );
    let (ok, out) = run_driver(&driver, "legacy_pending_retry");
    assert!(ok, "driver failed: {out}");
    let value: serde_json::Value =
        serde_json::from_str(out.lines().last().expect("driver JSON")).expect("driver JSON");
    let panel = value["panel"].as_str().expect("panel");
    assert!(panel.contains("sharing has not been accepted"), "{out}");
    assert!(
        panel.contains("Retry sharing this imported snapshot"),
        "{out}"
    );
    let posted: serde_json::Value = serde_json::from_str(
        value["bodies"]
            .as_array()
            .expect("request bodies")
            .iter()
            .find_map(serde_json::Value::as_str)
            .expect("POST body"),
    )
    .expect("POST JSON");
    assert_eq!(posted["idempotency_key"], "durable-retry-key");
    assert_eq!(posted["source_digest"], "digest1");
    assert!(out.contains("offered for space sync"), "{out}");
}

#[test]
fn gui_legacy_reload_separates_pending_intent_from_changed_current_source() {
    let driver = format!(
        r#"
{DRIVER_PREAMBLE}
ROUTES['GET /groups/sid1/stores/wiki/legacy-imports'] = {{ _http_ok: true, ok: true, candidates: [
  {{ target_group_id: 'sid1', source_store_id: 'source1', source_digest: 'reviewed-digest', keys: ['reviewed-page'], conflicts: [], ambiguous_group_prefix: false, imported: false, import_pending: true, publish_pending: false, publish_accepted: false, import_idempotency_key: 'durable-review-key', can_import: true, import_refusal_reason: null }},
  {{ target_group_id: 'sid1', source_store_id: 'source1', source_digest: 'changed-digest', keys: ['new-page'], conflicts: [], ambiguous_group_prefix: false, imported: false, import_pending: false, publish_pending: false, publish_accepted: false, import_idempotency_key: null, can_import: true, import_refusal_reason: null }}
] }};
ROUTES['GET /groups/sid1/stores/wiki/legacy-imports/source1?idempotency_key=durable-review-key'] = {{ _http_ok: true, ok: true, snapshot_b64: 'eA==' }};
ROUTES['POST /groups/sid1/stores/wiki/legacy-imports/source1'] = {{ _http_ok: true, ok: true, imported_locally: true, publish_accepted: true }};
globalThis.__done = loadLegacyPageImport('sid1','wiki').then(async () => {{
    const panel = document.getElementById('wiki-legacy').innerHTML;
    await downloadLegacyPages('sid1','wiki','source1','durable-review-key');
    await importLegacyPages('sid1','wiki','source1','reviewed-digest');
    console.log(JSON.stringify({{ panel, calls: CALLS, bodies: CALL_BODIES }}));
}});
"#
    );
    let (ok, out) = run_driver(&driver, "legacy_intent_and_current");
    assert!(ok, "driver failed: {out}");
    let value: serde_json::Value =
        serde_json::from_str(out.lines().last().expect("driver JSON")).expect("driver JSON");
    let panel = value["panel"].as_str().expect("panel");
    assert_eq!(
        panel.matches("class=\"card\"").count(),
        2,
        "pending intent and changed current source need separate cards: {out}"
    );
    assert!(
        panel.contains("Previously reviewed legacy wiki import"),
        "{out}"
    );
    assert!(
        panel.contains("has not been confirmed as imported locally"),
        "{out}"
    );
    assert!(panel.contains("Resume this reviewed import"), "{out}");
    assert!(panel.contains("reviewed-digest"), "{out}");
    assert!(panel.contains("changed-digest"), "{out}");
    assert!(
        value["calls"]
            .as_array()
            .expect("calls")
            .iter()
            .any(|call| call.as_str() == Some("GET /groups/sid1/stores/wiki/legacy-imports/source1?idempotency_key=durable-review-key")),
        "pending download must address the preserved reviewed snapshot: {out}"
    );
    let posted: serde_json::Value = serde_json::from_str(
        value["bodies"]
            .as_array()
            .expect("request bodies")
            .iter()
            .find_map(serde_json::Value::as_str)
            .expect("POST body"),
    )
    .expect("POST JSON");
    assert_eq!(posted["idempotency_key"], "durable-review-key");
    assert_eq!(posted["source_digest"], "reviewed-digest");
}

#[test]
fn gui_legacy_failed_import_is_uncertain_and_reuses_idempotency_key() {
    let driver = format!(
        r#"
{DRIVER_PREAMBLE}
ROUTES['POST /groups/sid1/stores/wiki/legacy-imports/source1'] = {{ _http_ok: false, _http_status: 500, error: 'destination persisted but receipt did not' }};
globalThis.__done = (async () => {{
    const first=legacyImportAttemptKey('sid1','wiki','source1','digest1');
    await importLegacyPages('sid1','wiki','source1','digest1');
    const second=legacyImportAttemptKey('sid1','wiki','source1','digest1');
    await importLegacyPages('sid1','wiki','source1','digest1');
    console.log(JSON.stringify({{ first, second, calls: CALLS, toasts: TOASTS }}));
}})();
"#
    );
    let (ok, out) = run_driver(&driver, "legacy_uncertain_retry");
    assert!(ok, "driver failed: {out}");
    assert!(
        out.contains("Some content may already have been applied"),
        "uncertainty is explicit: {out}"
    );
    let line = out.lines().last().expect("JSON output");
    let value: serde_json::Value = serde_json::from_str(line).expect("driver JSON");
    assert_eq!(
        value["first"], value["second"],
        "retry key must remain stable"
    );
}

#[test]
fn gui_legacy_publication_failure_reports_known_local_import() {
    let driver = format!(
        r#"
{DRIVER_PREAMBLE}
ROUTES['POST /groups/sid1/stores/wiki/legacy-imports/source1'] = {{ _http_ok: false, _http_status: 503, ok: false, imported_locally: true, publish_accepted: false, idempotency_key: 'durable-key', error: 'sync publication pending' }};
globalThis.__done = (async () => {{
    const first=legacyImportAttemptKey('sid1','wiki','source1','digest1');
    await importLegacyPages('sid1','wiki','source1','digest1');
    const second=legacyImportAttemptKey('sid1','wiki','source1','digest1');
    console.log(JSON.stringify({{ first, second, toasts: TOASTS }}));
}})();
"#
    );
    let (ok, out) = run_driver(&driver, "legacy_publish_pending");
    assert!(ok, "driver failed: {out}");
    assert!(
        out.contains("imported locally; sharing is pending"),
        "{out}"
    );
    let value: serde_json::Value =
        serde_json::from_str(out.lines().last().expect("driver JSON")).expect("driver JSON");
    assert_eq!(value["first"], value["second"], "retry key remains stable");
}

#[test]
fn gui_legacy_nonwriter_can_discover_and_download_but_not_import() {
    let driver = format!(
        r#"
{DRIVER_PREAMBLE}
ROUTES['GET /groups/sid1/stores/web/legacy-imports'] = {{ _http_ok: true, ok: true, candidates: [{{ target_group_id: 'sid1', source_store_id: 'source2', source_digest: 'digest2', keys: ['index'], conflicts: [], ambiguous_group_prefix: false, imported: false, can_import: false, import_refusal_reason: 'your current group role cannot endorse legacy history' }}] }};
globalThis.__done = loadLegacyPageImport('sid1','web').then(() => console.log(document.getElementById('web-legacy').innerHTML));
"#
    );
    let (ok, out) = run_driver(&driver, "legacy_nonwriter");
    assert!(ok, "driver failed: {out}");
    assert!(
        out.contains("Download snapshot"),
        "download remains available: {out}"
    );
    assert!(
        out.contains("Import unavailable"),
        "write refusal is visible: {out}"
    );
    assert!(
        out.contains("disabled"),
        "import control is disabled: {out}"
    );
}

/// Shared driver preamble: stub `api` after the script has loaded (the
/// script's own `api` is a top-level function declaration, so reassigning
/// the binding replaces it for every later caller), capture toasts, seed the
/// modal inputs, and provide a small routing table.
const DRIVER_PREAMBLE: &str = r#"
const CALLS = [];
const CALL_BODIES = [];
const CALL_RECORDS = [];
const TOASTS = [];
toast = (msg, type) => { TOASTS.push({ msg: String(msg), type: type || 'info' }); };
let ROUTES = {};
api = async (path, opt) => {
    const method = (opt && opt.method) || 'GET';
    CALLS.push(method + ' ' + path);
    if (opt && opt.body) CALL_BODIES.push(opt.body);
    CALL_RECORDS.push({ method, path, body: (opt && opt.body) || null });
    const key = method + ' ' + path;
    const r = (ROUTES[key] !== undefined) ? ROUTES[key] : { _http_ok: true, ok: true };
    return Object.assign({}, r);
};
function seedModal(name, desc) {
    document.getElementById('modal-chan-name').value = name;
    document.getElementById('modal-chan-desc').value = desc;
    document.getElementById('modal-chan-error').style.display = 'none';
    document.getElementById('modal-chan-error').textContent = '';
    __modalRemoved = false;
}
function modalErrorText() {
    const e = document.getElementById('modal-chan-error');
    return { shown: e.style.display !== 'none', text: e.textContent };
}
"#;

fn public_space_routes() -> &'static str {
    // A signed_public space whose shared page store opens successfully.
    r#"
    ROUTES['GET /groups/sid1'] = { _http_ok: true, ok: true, policy: { confidentiality: 'signed_public' } };
    ROUTES['POST /groups/sid1/stores'] = { _http_ok: true, ok: true, id: 'x0x-channels-sid1' };
    "#
}

/// #565 (the serious half): a FAILED index PUT must NOT be reported as
/// success — no success toast, the modal stays open with the draft and an
/// error, and the channel is not cached or navigated to.
#[test]
fn gui_failed_channel_save_is_not_reported_as_success() {
    let driver = format!(
        r#"
{DRIVER_PREAMBLE}
{routes}
ROUTES['GET /stores/x0x-channels-sid1/channels_index'] = {{ _http_ok: false, _http_status: 404 }};
ROUTES['PUT /stores/x0x-channels-sid1/channels_index'] = {{ _http_ok: false, _http_status: 500, error: 'disk on fire' }};
S.set('agentId', 'aa');
seedModal('launch', 'the launch channel');
globalThis.__done = createChannel('sid1').then(() => {{
    const toasts = TOASTS;
    const err = modalErrorText();
    const cached = channelCache['sid1'];
    const result = {{
        successToastShown: toasts.some(t => t.msg.indexOf('created') !== -1 && t.type === 'success'),
        errorToastShown: toasts.some(t => t.type === 'error'),
        modalErrorShown: err.shown,
        modalErrorMentionsFailure: err.shown && /NOT created/i.test(err.text),
        modalKeptOpen: !__modalRemoved,
        channelNotCached: !cached,
        stayedOnChannel: (S.get('channel') || 'general') === 'general',
    }};
    console.log('RESULT ' + JSON.stringify(result));
}}).catch(e => {{ console.log('DRIVER_THREW ' + e); process.exit(4); }});
"#,
        DRIVER_PREAMBLE = DRIVER_PREAMBLE,
        routes = public_space_routes(),
    );
    let (ok, stdout) = run_driver(&driver, "failed-save");
    assert!(ok, "node driver failed; stdout:\n{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.starts_with("RESULT "))
        .unwrap_or_else(|| panic!("driver printed no RESULT; stdout:\n{stdout}"));
    let r: serde_json::Value =
        serde_json::from_str(line.trim_start_matches("RESULT ")).expect("RESULT json");
    let get = |k: &str| r[k].as_bool().unwrap_or_else(|| panic!("field {k}"));
    assert!(
        !get("successToastShown"),
        "a FAILED save must not produce a success toast"
    );
    assert!(
        get("modalErrorShown"),
        "a failed save must surface its error"
    );
    assert!(
        get("modalErrorMentionsFailure"),
        "the error must say the channel was NOT created"
    );
    assert!(
        get("modalKeptOpen"),
        "a failed save must keep the modal (and the user's draft) open"
    );
    assert!(
        get("channelNotCached"),
        "a failed save must not update the channel cache"
    );
    assert!(
        get("stayedOnChannel"),
        "a failed save must not navigate into the channel"
    );
}

/// The other side of the same contract: a genuinely successful save IS
/// reported (exactly once), cached, and navigated to.
#[test]
fn gui_successful_channel_save_is_reported_and_cached() {
    let driver = format!(
        r#"
{DRIVER_PREAMBLE}
{routes}
ROUTES['GET /stores/x0x-channels-sid1/channels_index'] = {{ _http_ok: false, _http_status: 404 }};
ROUTES['PUT /stores/x0x-channels-sid1/channels_index'] = {{ _http_ok: true, ok: true }};
S.set('agentId', 'aa');
seedModal('launch', 'the launch channel');
globalThis.__done = createChannel('sid1').then(() => {{
    const idxPut = CALL_RECORDS.filter(r => r.method === 'PUT' && r.path.endsWith('/channels_index')).pop();
    const result = {{
        successToastShown: TOASTS.filter(t => t.type === 'success' && t.msg.indexOf('#launch') !== -1).length,
        modalClosed: __modalRemoved,
        channelCached: !!(channelCache['sid1'] || []).some(c => c.name === 'launch'),
        cachedNames: (channelCache['sid1'] || []).map(c => c.name),
        putNames: JSON.parse(u8decode(JSON.parse(idxPut.body).value)).map(c => c.name),
        wroteChGeneral: CALLS.some(c => c === 'PUT /stores/x0x-channels-sid1/ch%2Fgeneral'),
        navigated: S.get('channel') === 'launch',
    }};
    console.log('RESULT ' + JSON.stringify(result));
}});
"#,
        DRIVER_PREAMBLE = DRIVER_PREAMBLE,
        routes = public_space_routes(),
    );
    let (ok, stdout) = run_driver(&driver, "ok-save");
    assert!(ok, "node driver failed; stdout:\n{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.starts_with("RESULT "))
        .unwrap_or_else(|| panic!("driver printed no RESULT; stdout:\n{stdout}"));
    let r: serde_json::Value =
        serde_json::from_str(line.trim_start_matches("RESULT ")).expect("RESULT json");
    assert_eq!(
        r["successToastShown"].as_i64(),
        Some(1),
        "a successful save reports success exactly once"
    );
    assert_eq!(r["modalClosed"].as_bool(), Some(true));
    assert_eq!(r["channelCached"].as_bool(), Some(true));
    assert_eq!(r["cachedNames"], serde_json::json!(["general", "launch"]));
    assert_eq!(r["putNames"], serde_json::json!(["general", "launch"]));
    assert_eq!(r["wroteChGeneral"].as_bool(), Some(true));
    assert_eq!(r["navigated"].as_bool(), Some(true));
}

/// #565 (the binding half): in a PRIVATE space the channel index must be
/// written to the GROUP-BOUND store returned by POST /groups/:id/stores —
/// the unbound generic `/stores` path must never be touched, not even to
/// create or list.
#[test]
fn gui_private_space_channel_index_uses_group_store_only() {
    let driver = format!(
        r#"
{DRIVER_PREAMBLE}
ROUTES['GET /groups/sid2'] = {{ _http_ok: true, ok: true, policy: {{ confidentiality: 'mls_encrypted' }} }};
ROUTES['POST /groups/sid2/stores'] = {{ _http_ok: true, ok: true, id: 'x0x/group/g2/kv/channels', topic: 'x0x/group/g2/kv/channels' }};
ROUTES['GET /stores/x0x%2Fgroup%2Fg2%2Fkv%2Fchannels/channels_index'] = {{ _http_ok: false, _http_status: 404 }};
ROUTES['PUT /stores/x0x%2Fgroup%2Fg2%2Fkv%2Fchannels/channels_index'] = {{ _http_ok: true, ok: true }};
S.set('agentId', 'aa');
seedModal('ops', '');
globalThis.__done = createChannel('sid2').then(() => {{
    const generic = CALLS.some(c => c === 'GET /stores' || c === 'POST /stores' || /^PUT \/stores\/x0x-channels/.test(c));
    const groupPut = CALLS.some(c => c === 'PUT /stores/x0x%2Fgroup%2Fg2%2Fkv%2Fchannels/channels_index');
    const result = {{ genericStoresTouched: generic, groupStoreWritten: groupPut, successToastShown: TOASTS.some(t => t.type === 'success'), modalError: modalErrorText().text, calls: CALLS.join(' ; ') }};
    console.log('RESULT ' + JSON.stringify(result));
}}).catch(e => {{ console.log('DRIVER_THREW ' + e); process.exit(4); }});
"#,
        DRIVER_PREAMBLE = DRIVER_PREAMBLE,
    );
    let (ok, stdout) = run_driver(&driver, "private-binding");
    assert!(ok, "node driver failed; stdout:\n{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.starts_with("RESULT "))
        .unwrap_or_else(|| panic!("driver printed no RESULT; stdout:\n{stdout}"));
    let r: serde_json::Value =
        serde_json::from_str(line.trim_start_matches("RESULT ")).expect("RESULT json");
    assert_eq!(
        r["genericStoresTouched"].as_bool(),
        Some(false),
        "a private space must never touch the generic /stores API",
    );
    assert_eq!(
        r["groupStoreWritten"].as_bool(),
        Some(true),
        "the channel index must land in the group-bound store; calls: {}",
        r["calls"].as_str().unwrap_or_default()
    );
    assert_eq!(r["successToastShown"].as_bool(), Some(true));
}

/// #565 (loads): a FAILED channel-index read must not masquerade as "this
/// space has no channels" — the failure is recorded and surfaced, while the
/// functional default keeps the chat usable.
#[test]
fn gui_failed_channel_load_is_distinguished_from_empty() {
    let driver = format!(
        r#"
{DRIVER_PREAMBLE}
{routes}
ROUTES['GET /stores/x0x-channels-sid1/channels_index'] = {{ _http_ok: false, _http_status: 500, error: 'store backend down' }};
globalThis.__done = loadSpaceChannels('sid1').then(channels => {{
    const result = {{
        errorRecorded: !!channelErrors['sid1'],
        errorTextMentionsFailure: /Could not load/.test(String(channelErrors['sid1'] || '')),
        functionalDefault: channels.length === 1 && channels[0].name === 'general',
    }};
    console.log('RESULT ' + JSON.stringify(result));
}}).catch(e => {{ console.log('DRIVER_THREW ' + e); process.exit(4); }});
"#,
        DRIVER_PREAMBLE = DRIVER_PREAMBLE,
        routes = public_space_routes(),
    );
    let (ok, stdout) = run_driver(&driver, "failed-load");
    assert!(ok, "node driver failed; stdout:\n{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.starts_with("RESULT "))
        .unwrap_or_else(|| panic!("driver printed no RESULT; stdout:\n{stdout}"));
    let r: serde_json::Value =
        serde_json::from_str(line.trim_start_matches("RESULT ")).expect("RESULT json");
    assert_eq!(
        r["errorRecorded"].as_bool(),
        Some(true),
        "a failed read must be recorded as a failure"
    );
    assert!(r["errorTextMentionsFailure"].as_bool() == Some(true));
    assert_eq!(
        r["functionalDefault"].as_bool(),
        Some(true),
        "the default #general must remain usable after a failed read"
    );
}

#[test]
fn gui_channel_index_preserves_general_across_create_and_load() {
    let driver = format!(
        r#"
{DRIVER_PREAMBLE}
ROUTES['GET /groups/priv1'] = {{ _http_ok: true, ok: true, policy: {{ confidentiality: 'mls_encrypted' }} }};
ROUTES['POST /groups/priv1/stores'] = {{ _http_ok: true, ok: true, id: 'x0x/group/p1/kv/channels', topic: 'x0x/group/p1/kv/channels' }};
ROUTES['GET /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/channels_index'] = {{ _http_ok: false, _http_status: 404 }};
ROUTES['PUT /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/channels_index'] = {{ _http_ok: true, ok: true }};
ROUTES['PUT /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/ch%2Fsupport'] = {{ _http_ok: true, ok: true }};
ROUTES['PUT /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/ch%2Fgeneral'] = {{ _http_ok: true, ok: true }};
ROUTES['PUT /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/ch%2Fops'] = {{ _http_ok: true, ok: true }};
ROUTES['PUT /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/ch%2Fdev'] = {{ _http_ok: true, ok: true }};
S.set('agentId', 'aa');
seedModal('support', 'Help desk');

globalThis.__done = (async () => {{
    const lastIndexPut = () => {{
        const rec = CALL_RECORDS.filter(r => r.method === 'PUT' && r.path.endsWith('/channels_index')).pop();
        return JSON.parse(u8decode(JSON.parse(rec.body).value));
    }};
    await createChannel('priv1');
    const firstPut = lastIndexPut();
    const firstCached = (channelCache['priv1'] || []).map(c => c.name);
    const firstWroteChGeneral = CALLS.includes('PUT /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/ch%2Fgeneral');

    const callsBeforeDup = CALLS.length;
    seedModal('general', 'dup');
    await createChannel('priv1');
    const dup404Err = modalErrorText();
    const dup404Puts = CALLS.slice(callsBeforeDup).filter(c => c.startsWith('PUT ')).length;

    const legacySupport = u8encode(JSON.stringify([{{ name: 'support', description: '', creator: 'bb', topic: 'x0x.group.priv1.chat/support' }}]));
    ROUTES['GET /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/channels_index'] = {{ _http_ok: true, ok: true, value: legacySupport }};
    const callsBeforeLegacyDup = CALLS.length;
    seedModal('General', 'workaround');
    await createChannel('priv1');
    const dupLegacyErr = modalErrorText();
    const dupLegacyPuts = CALLS.slice(callsBeforeLegacyDup).filter(c => c.startsWith('PUT ')).length;

    const callsBeforeLegacyLoad = CALLS.length;
    ROUTES['GET /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/keys'] = {{ _http_ok: true, ok: true, keys: [] }};
    const loadedLegacy = await loadSpaceChannels('priv1');
    const legacyLoadPuts = CALLS.slice(callsBeforeLegacyLoad).filter(c => c.startsWith('PUT ')).length;

    ROUTES['GET /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/channels_index'] = {{ _http_ok: false, _http_status: 404 }};
    ROUTES['GET /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/keys'] = {{ _http_ok: true, ok: true, keys: ['ch/support'] }};
    ROUTES['GET /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/ch%2Fsupport'] = {{ _http_ok: true, ok: true, value: u8encode(JSON.stringify({{ name: 'support', description: 'from key' }})) }};
    const loadedFromChKeys = await loadSpaceChannels('priv1');

    const reorderedVal = u8encode(JSON.stringify([
        {{ name: 'support', description: 'Help' }},
        {{ name: 'general', description: 'Custom general', creator: 'alice', created_at: 1234, topic: 'wrong/topic' }},
    ]));
    ROUTES['GET /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/channels_index'] = {{ _http_ok: true, ok: true, value: reorderedVal }};
    ROUTES['GET /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/keys'] = {{ _http_ok: true, ok: true, keys: [] }};
    const loadedReordered = await loadSpaceChannels('priv1');

    const callsBeforeExistingGeneralCreate = CALLS.length;
    seedModal('dev', 'Engineering');
    await createChannel('priv1');
    const existingGeneralPut = lastIndexPut();
    const existingGeneralWroteChGeneral = CALLS.slice(callsBeforeExistingGeneralCreate)
        .includes('PUT /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/ch%2Fgeneral');

    const malformedAndPadded = u8encode(JSON.stringify([
        null, 42, {{}}, {{ name: '   ' }}, {{ name: ' support ' }}, {{ name: 'support' }},
    ]));
    ROUTES['GET /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/channels_index'] = {{ _http_ok: true, ok: true, value: malformedAndPadded }};
    const loadedMalformed = await loadSpaceChannels('priv1');
    const callsBeforePaddedDup = CALLS.length;
    seedModal('support', 'dup padded');
    await createChannel('priv1');
    const dupPaddedErr = modalErrorText();
    const dupPaddedPuts = CALLS.slice(callsBeforePaddedDup).filter(c => c.startsWith('PUT ')).length;

    const foreignVal = u8encode(JSON.stringify([{{ name: 'Gabfest_Meta', description: 'ext' }}]));
    ROUTES['GET /stores/x0x%2Fgroup%2Fp1%2Fkv%2Fchannels/channels_index'] = {{ _http_ok: true, ok: true, value: foreignVal }};
    const loadedForeign = await loadSpaceChannels('priv1');
    seedModal('ops', '');
    await createChannel('priv1');
    const foreignPut = lastIndexPut().map(c => c.name);

    console.log('RESULT ' + JSON.stringify({{
        firstPutNames: firstPut.map(c => c.name),
        firstPutGeneralTopic: firstPut[0].topic,
        firstCached,
        firstWroteChGeneral,
        dup404Shown: dup404Err.shown && /already exists/i.test(dup404Err.text),
        dup404Puts,
        dupLegacyShown: dupLegacyErr.shown && /already exists/i.test(dupLegacyErr.text),
        dupLegacyPuts,
        loadedLegacyNames: loadedLegacy.map(c => c.name),
        legacyLoadPuts,
        loadedFromChKeyNames: loadedFromChKeys.map(c => c.name),
        reorderedNames: loadedReordered.map(c => c.name),
        reorderedGeneralDesc: loadedReordered[0].description,
        reorderedGeneralCreator: loadedReordered[0].creator,
        reorderedGeneralCreatedAt: loadedReordered[0].created_at,
        reorderedGeneralTopic: loadedReordered[0].topic,
        existingGeneralPutNames: existingGeneralPut.map(c => c.name),
        existingGeneralPutDesc: existingGeneralPut[0].description,
        existingGeneralPutCreator: existingGeneralPut[0].creator,
        existingGeneralPutCreatedAt: existingGeneralPut[0].created_at,
        existingGeneralWroteChGeneral,
        loadedMalformedNames: loadedMalformed.map(c => c.name),
        dupPaddedShown: dupPaddedErr.shown && /already exists/i.test(dupPaddedErr.text),
        dupPaddedPuts,
        loadedForeignNames: loadedForeign.map(c => c.name),
        foreignPut,
    }}));
}})().catch(e => {{ console.log('DRIVER_THREW ' + e); process.exit(4); }});
"#,
        DRIVER_PREAMBLE = DRIVER_PREAMBLE,
    );
    let (ok, stdout) = run_driver(&driver, "preserve-general");
    assert!(ok, "node driver failed; stdout:\n{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.starts_with("RESULT "))
        .unwrap_or_else(|| panic!("driver printed no RESULT; stdout:\n{stdout}"));
    let r: serde_json::Value =
        serde_json::from_str(line.trim_start_matches("RESULT ")).expect("RESULT json");
    assert_eq!(
        r["firstPutNames"],
        serde_json::json!(["general", "support"])
    );
    assert_eq!(
        r["firstPutGeneralTopic"].as_str(),
        Some("x0x.group.priv1.chat/general")
    );
    assert_eq!(r["firstCached"], serde_json::json!(["general", "support"]));
    assert_eq!(r["firstWroteChGeneral"].as_bool(), Some(true));
    assert_eq!(r["dup404Shown"].as_bool(), Some(true));
    assert_eq!(r["dup404Puts"].as_i64(), Some(0));
    assert_eq!(r["dupLegacyShown"].as_bool(), Some(true));
    assert_eq!(r["dupLegacyPuts"].as_i64(), Some(0));
    assert_eq!(
        r["loadedLegacyNames"],
        serde_json::json!(["general", "support"])
    );
    assert_eq!(r["legacyLoadPuts"].as_i64(), Some(0));
    assert_eq!(
        r["loadedFromChKeyNames"],
        serde_json::json!(["general", "support"])
    );
    assert_eq!(
        r["reorderedNames"],
        serde_json::json!(["general", "support"])
    );
    assert_eq!(r["reorderedGeneralDesc"].as_str(), Some("Custom general"));
    assert_eq!(r["reorderedGeneralCreator"].as_str(), Some("alice"));
    assert_eq!(r["reorderedGeneralCreatedAt"].as_i64(), Some(1234));
    assert_eq!(
        r["reorderedGeneralTopic"].as_str(),
        Some("x0x.group.priv1.chat/general")
    );
    assert_eq!(
        r["existingGeneralPutNames"],
        serde_json::json!(["general", "support", "dev"])
    );
    assert_eq!(r["existingGeneralPutDesc"].as_str(), Some("Custom general"));
    assert_eq!(r["existingGeneralPutCreator"].as_str(), Some("alice"));
    assert_eq!(r["existingGeneralPutCreatedAt"].as_i64(), Some(1234));
    assert_eq!(r["existingGeneralWroteChGeneral"].as_bool(), Some(false));
    assert_eq!(
        r["loadedMalformedNames"],
        serde_json::json!(["general", "support"])
    );
    assert_eq!(r["dupPaddedShown"].as_bool(), Some(true));
    assert_eq!(r["dupPaddedPuts"].as_i64(), Some(0));
    assert_eq!(
        r["loadedForeignNames"],
        serde_json::json!(["general", "Gabfest_Meta"])
    );
    assert_eq!(
        r["foreignPut"],
        serde_json::json!(["general", "Gabfest_Meta", "ops"])
    );
}

#[test]
fn gui_mount_space_resets_missing_channel_only_when_list_is_authoritative() {
    let driver = format!(
        r#"
{DRIVER_PREAMBLE}
ROUTES['GET /groups/priv2'] = {{ _http_ok: true, ok: true, policy: {{ confidentiality: 'mls_encrypted' }}, members: [] }};
ROUTES['POST /groups/priv2/stores'] = {{ _http_ok: true, ok: true, id: 'x0x/group/p2/kv/channels', topic: 'x0x/group/p2/kv/channels' }};
ROUTES['GET /stores/x0x%2Fgroup%2Fp2%2Fkv%2Fchannels/channels_index'] = {{ _http_ok: false, _http_status: 404 }};
ROUTES['GET /stores/x0x%2Fgroup%2Fp2%2Fkv%2Fchannels/keys'] = {{ _http_ok: true, ok: true, keys: [] }};
S.set('view', 'space');
S.set('spaceId', 'priv2');
S.set('spaceApp', 'chat');

globalThis.__done = (async () => {{
    S.set('channel', 'other-space-chan');
    await mountSpace();
    const afterAuthoritative = S.get('channel');

    ROUTES['GET /stores/x0x%2Fgroup%2Fp2%2Fkv%2Fchannels/channels_index'] = {{ _http_ok: false, _http_status: 500, error: 'backend down' }};
    S.set('channel', 'keep-on-index-err');
    await mountSpace();
    const afterIndexErr = S.get('channel');

    ROUTES['GET /stores/x0x%2Fgroup%2Fp2%2Fkv%2Fchannels/channels_index'] = {{ _http_ok: false, _http_status: 404 }};
    ROUTES['GET /stores/x0x%2Fgroup%2Fp2%2Fkv%2Fchannels/keys'] = {{ _http_ok: false, _http_status: 500, error: 'keys down' }};
    S.set('channel', 'keep-on-keys-err');
    await mountSpace();
    const afterKeysErr = S.get('channel');

    ROUTES['GET /stores/x0x%2Fgroup%2Fp2%2Fkv%2Fchannels/keys'] = {{ _http_ok: true, ok: true, keys: ['ch/ops'] }};
    ROUTES['GET /stores/x0x%2Fgroup%2Fp2%2Fkv%2Fchannels/ch%2Fops'] = {{ _http_ok: false, _http_status: 500, error: 'key read down' }};
    S.set('channel', 'ops');
    await mountSpace();
    const afterSingleKeyErr = S.get('channel');

    ROUTES['GET /stores/x0x%2Fgroup%2Fp2%2Fkv%2Fchannels/ch%2Fops'] = {{ _http_ok: true, ok: true, value: u8encode(JSON.stringify({{ name: 'ops', description: 'Ops' }})) }};
    S.set('channel', 'ops');
    await mountSpace();
    const afterExistingRecovered = S.get('channel');

    S.set('channel', 'gone-chan');
    await mountSpace();
    const afterRecoveryReset = S.get('channel');

    console.log('RESULT ' + JSON.stringify({{
        afterAuthoritative,
        afterIndexErr,
        afterKeysErr,
        afterSingleKeyErr,
        afterExistingRecovered,
        afterRecoveryReset,
    }}));
}})().catch(e => {{ console.log('DRIVER_THREW ' + e); process.exit(4); }});
"#,
        DRIVER_PREAMBLE = DRIVER_PREAMBLE,
    );
    let (ok, stdout) = run_driver(&driver, "mount-space-reset");
    assert!(ok, "node driver failed; stdout:\n{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.starts_with("RESULT "))
        .unwrap_or_else(|| panic!("driver printed no RESULT; stdout:\n{stdout}"));
    let r: serde_json::Value =
        serde_json::from_str(line.trim_start_matches("RESULT ")).expect("RESULT json");
    assert_eq!(r["afterAuthoritative"].as_str(), Some("general"));
    assert_eq!(r["afterIndexErr"].as_str(), Some("keep-on-index-err"));
    assert_eq!(r["afterKeysErr"].as_str(), Some("keep-on-keys-err"));
    assert_eq!(r["afterSingleKeyErr"].as_str(), Some("ops"));
    assert_eq!(r["afterExistingRecovered"].as_str(), Some("ops"));
    assert_eq!(r["afterRecoveryReset"].as_str(), Some("general"));
}
