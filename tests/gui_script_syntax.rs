//! Parse gate for the embedded GUI's inline script.
//!
//! The GUI is ONE inline `<script>`: a single unbalanced delimiter makes the
//! whole script fail to parse, so nothing binds, nothing fetches and the page
//! renders blank — with only a console `SyntaxError` to show for it.
//!
//! That shipped. v0.41.1 (commit `bdd3f46`) converted the peer-events log from
//! `onmessage = e => {...};` to `addEventListener('peer-lifecycle', e => {...}`
//! and kept the assignment's `};` terminator instead of `});`. The GUI was dead
//! in v0.41.1 and v0.41.2 while every existing GUI suite stayed green, because
//! those suites match endpoint strings and never check that the script parses.
//!
//! The check therefore uses a REAL JavaScript parser rather than a hand-rolled
//! scanner: correctly distinguishing a regex literal from division needs full
//! parser context, so any heuristic either rejects valid code
//! (`return /[)]/.test(s)`) or accepts invalid code (`i++ / (x;`).
//!
//! Specifically it compiles with `node:vm`'s `Script`, which is the BROWSER
//! CLASSIC-SCRIPT grammar the GUI is actually served under — not `node --check`,
//! whose CommonJS grammar diverges in both directions (it accepts top-level
//! `return;` and rejects `let require = 1;`). All GitHub-hosted runner images
//! ship Node, so this runs for real in CI; if Node is missing the test FAILS
//! LOUDLY rather than skipping, so the gate can never pass vacuously.

use std::process::Command;

const GUI_HTML: &str = x0x_gui::INDEX_HTML;

/// The largest inline `<script>` body — the GUI's application script.
fn extract_main_script(html: &str) -> &str {
    let mut best = "";
    let mut rest = html;
    while let Some(open) = rest.find("<script") {
        let after_tag = match rest[open..].find('>') {
            Some(i) => open + i + 1,
            None => break,
        };
        let Some(close) = rest[after_tag..].find("</script>") else {
            break;
        };
        let body = &rest[after_tag..after_tag + close];
        if body.len() > best.len() {
            best = body;
        }
        rest = &rest[after_tag + close..];
    }
    best
}

/// Compile `source` as a BROWSER CLASSIC SCRIPT and report any syntax error.
///
/// Deliberately not `node --check`: that applies CommonJS grammar, which
/// diverges from a `<script>` in both directions — it accepts top-level
/// `return;` (a browser rejects it) and rejects `let require = 1;` (a browser
/// accepts it). `new vm.Script(...)` compiles a real classic script and never
/// executes it, which is exactly the grammar the GUI is served under. Both
/// divergences are pinned by `parse_gate_uses_browser_script_grammar`.
fn parse_as_classic_script(source: &str, label: &str) -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!(
        "x0x-gui-parse-{}-{}",
        std::process::id(),
        label.replace(|c: char| !c.is_ascii_alphanumeric(), "_")
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir for the parse check");
    let path = dir.join("script.js");
    std::fs::write(&path, source).expect("write the extracted script");

    let out = Command::new("node")
        .arg("-e")
        .arg(
            "const fs=require('node:fs'),vm=require('node:vm');\
             const p=process.env.X0X_GUI_SCRIPT_PATH;\
             new vm.Script(fs.readFileSync(p,'utf8'),{filename:p});",
        )
        .env("X0X_GUI_SCRIPT_PATH", &path)
        .output();
    let _ = std::fs::remove_dir_all(&dir);

    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Err(e) => panic!(
            "cannot run Node to validate the embedded GUI script: {e}.\n\
             This gate needs Node — every GitHub-hosted runner image ships it, and \
             it is required locally too. It deliberately fails instead of skipping: \
             a fatal GUI SyntaxError shipped twice (v0.41.1, v0.41.2) precisely \
             because nothing parsed the script."
        ),
    }
}

/// The regression gate: the embedded GUI's inline script must parse.
///
/// A failure here means the browser throws `SyntaxError` on load and the entire
/// GUI renders blank.
#[test]
fn embedded_gui_script_parses() {
    let script = extract_main_script(GUI_HTML);
    assert!(
        script.len() > 10_000,
        "expected to extract the GUI's application script from \
         crates/x0x-gui/assets/x0x-gui.html, got {} bytes — the extractor is broken, which \
         would make this gate pass vacuously",
        script.len()
    );

    if let Err(stderr) = parse_as_classic_script(script, "gui") {
        panic!(
            "crates/x0x-gui/assets/x0x-gui.html: the inline GUI script does NOT parse.\n\
             The whole GUI is ONE script, so this renders a blank page in every \
             browser (regression of v0.41.1 commit bdd3f46, where an \
             addEventListener(...) call was closed with '}};' instead of '}});').\n\
             Line numbers below are relative to the extracted script.\n\n{stderr}"
        );
    }
}

/// Guards the gate itself: it must reject the exact defect shape and accept the
/// corrected one, so a broken harness cannot silently pass.
#[test]
fn parse_gate_rejects_the_v0_41_1_defect_shape() {
    let broken = r#"
      el.addEventListener('peer-lifecycle', e => {
        doThing(e.data);
      };
      el.onerror = () => {};
    "#;
    assert!(
        parse_as_classic_script(broken, "broken").is_err(),
        "the gate must reject an addEventListener call closed with '}};'"
    );

    let fixed = r#"
      el.addEventListener('peer-lifecycle', e => {
        doThing(e.data);
      });
      el.onerror = () => {};
    "#;
    assert!(
        parse_as_classic_script(fixed, "fixed").is_ok(),
        "the gate must accept the corrected form"
    );

    // Constructs a hand-rolled scanner gets wrong, which a real parser does not:
    // a regex literal containing brackets, division that looks like a regex, and
    // template literals nested inside `${...}` (the space renderer's shape).
    let tricky = r#"
      function f(s){ return /[)}\]]/.test(s); }
      let i = 2; let q = i++ / (i + 1);
      const html = `<div>${items.map(t => `<b>${t}</b>`).join('')}</div>`;
    "#;
    assert!(
        parse_as_classic_script(tricky, "tricky").is_ok(),
        "the gate must accept valid regex literals, division and nested templates"
    );
}

/// The gate must use browser classic-script grammar, not Node's CommonJS
/// grammar. These two cases are exactly where the two diverge, so they fail if
/// anyone swaps `vm.Script` back for `node --check`.
#[test]
fn parse_gate_uses_browser_script_grammar() {
    assert!(
        parse_as_classic_script("return;", "toplevel_return").is_err(),
        "top-level `return;` is invalid in a browser <script> and must be \
         rejected — `node --check` wrongly accepts it via the CommonJS wrapper"
    );
    assert!(
        parse_as_classic_script("let require = 1;", "shadow_require").is_ok(),
        "`let require = 1;` is valid in a browser <script> and must be \
         accepted — `node --check` wrongly rejects it as a CommonJS binding"
    );
}

/// Cut one top-level `function NAME(...){...}` out of the GUI script: from
/// its `function` keyword to the first line that is exactly `}` (or, for a
/// one-line function, to the end of that line).
fn extract_function<'a>(script: &'a str, name: &str) -> &'a str {
    let start = script
        .find(&format!("\nfunction {name}("))
        .map(|i| i + 1)
        .unwrap_or_else(|| panic!("function {name} not found in the GUI script"));
    let rest = &script[start..];
    let first_line_end = rest.find('\n').unwrap_or(rest.len());
    if rest[..first_line_end].trim_end().ends_with('}') {
        return &rest[..first_line_end];
    }
    let end = rest
        .find("\n}\n")
        .unwrap_or_else(|| panic!("function {name} has no closing line"));
    &rest[..end + 2]
}

const CHAT_DECODE_FUNCTIONS: &[&str] = &[
    "isSafeRemoteId",
    "isSafeReactionEmoji",
    "parseChatText",
    "decodeChatPayload",
    "fromMsgV1",
    "chatTimestamp",
    "decodeDirectMessagePayload",
];

fn extract_functions(script: &str, names: &[&str]) -> String {
    names
        .iter()
        .map(|name| extract_function(script, name))
        .collect::<Vec<_>>()
        .join("\n")
}

/// WHY (#1893 review, XSS): store keys are written by any group writer and
/// the GUI holds the API token. A key such as `x" onmouseover="…` or
/// `<img onerror=…>` must never become markup. `esc()` must escape both
/// quote kinds as well as `<`, `>` and `&`, and the Scratch/Wiki/Web key
/// lists must build their cards with DOM calls (label via `textContent`,
/// handler via a closure), never by putting the key into an HTML string.
#[test]
fn issue1094_store_keys_never_become_markup() {
    let script = extract_main_script(GUI_HTML);
    let esc = extract_function(script, "esc");
    let card = extract_function(script, "storeKeyCard");
    let probe = format!(
        r#"{esc}
{card}
const evil = 'x" onmouseover="alert(1)<img src=x onerror=alert(2)>\'&';
const out = esc(evil);
for (const bad of ['"', "'", '<', '>']) {{
  if (out.includes(bad)) throw new Error('esc left ' + bad + ' in ' + out);
}}
if (esc(null) !== '' || esc(undefined) !== '' || esc(0) !== '0') throw new Error('esc defaults changed');
// A minimal DOM: records how each element is filled.
const made = [];
globalThis.document = {{ createElement(tag) {{
  const el = {{ tag, style: {{}}, children: [], listeners: [], textContent: undefined,
    set innerHTML(v) {{ throw new Error('storeKeyCard must not set innerHTML: ' + v); }},
    appendChild(c) {{ this.children.push(c); }},
    addEventListener(t, f) {{ this.listeners.push([t, f]); }} }};
  made.push(el); return el; }} }};
let clicked = null;
const c = storeKeyCard(evil, 'Click to edit', () => {{ clicked = evil; }});
if (c.children[0].textContent !== evil) throw new Error('label is not the raw key');
if (c.listeners.length !== 1 || c.listeners[0][0] !== 'click') throw new Error('no click handler');
c.listeners[0][1]();
if (clicked !== evil) throw new Error('handler did not receive the raw key');
"#
    );
    let out = Command::new("node")
        .arg("-e")
        .arg(&probe)
        .output()
        .expect("node is required for the GUI script gates");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for attr in ["data-wiki-slug=", "data-scratch-key=", "data-web-path="] {
        assert!(
            !GUI_HTML.contains(attr),
            "{attr} is back: a store key is being put into an HTML attribute"
        );
    }
    for list in [
        "editWikiPage(sid,k)",
        "editScratchKey(sid,k)",
        "previewWebPage(sid,k)",
    ] {
        assert!(
            GUI_HTML.contains("storeKeyCard(k,") && GUI_HTML.contains(list),
            "the key list for {list} must use storeKeyCard"
        );
    }
}

/// Issue #2284: plain-text DMs sent via `x0x direct send` base64-encode raw
/// UTF-8 bytes rather than JSON `{text, sender_name, ts}`. `handleWsMsg` must
/// deliver both JSON and plain-text DMs to `onDirectMessage`, ignore internal
/// JSON control objects without a `text` string and invalid UTF-8 binary
/// payloads, and escape HTML via `renderMd`/`esc` without innerHTML injection.
#[test]
fn issue2284_direct_message_accepts_plaintext_and_escapes_html() {
    let script = extract_main_script(GUI_HTML);
    let decode = extract_functions(script, CHAT_DECODE_FUNCTIONS);
    let handle = extract_function(script, "handleWsMsg");
    let esc = extract_function(script, "esc");
    let render_md = extract_function(script, "renderMd");
    let probe = format!(
        r#"{esc}
{render_md}
{decode}
{handle}
const received = [];
function onDirectMessage(sender, data) {{ received.push({{ sender, data }}); }}
function b64(str) {{ return Buffer.from(str, 'utf8').toString('base64'); }}

// 1. Plain-text CLI DM (ASCII + UTF-8 multibyte/emoji, plus ordinary text starting with "x0x ").
handleWsMsg({{ type: 'direct_message', sender: 'alice', payload: b64('hello from CLI 🌍'), received_at: 1700000123456 }});
if (received.length !== 1) throw new Error('expected plain-text DM delivery');
if (received[0].sender !== 'alice' || received[0].data.text !== 'hello from CLI 🌍') {{
  throw new Error('wrong plain-text DM payload: ' + JSON.stringify(received[0]));
}}
if (received[0].data.ts !== 1700000123456) {{
  throw new Error('received_at is already ms and must not be scaled, got ' + received[0].data.ts);
}}
handleWsMsg({{ type: 'direct_message', sender: 'alice', payload: b64('x0x is working great!'), received_at: 1700000123500 }});
if (received.length !== 2 || received[1].data.text !== 'x0x is working great!') {{
  throw new Error('ordinary text mentioning x0x must not be filtered');
}}

// 2. Plain-text DM containing HTML/XSS must escape safely through renderMd/esc.
const xss = '<img src=x onerror="alert(1)"> & \'quote\'';
handleWsMsg({{ type: 'direct_message', sender: 'mallory', payload: b64(xss), received_at: 1700000123600 }});
if (received.length !== 3 || received[2].data.text !== xss) {{
  throw new Error('expected raw XSS text delivered to onDirectMessage');
}}
const rendered = renderMd(received[2].data.text);
if (rendered.includes('<img') || rendered.includes('onerror="')) {{
  throw new Error('renderMd left unescaped HTML: ' + rendered);
}}
if (!rendered.includes('&lt;img') || !rendered.includes('&quot;alert(1)&quot;')) {{
  throw new Error('renderMd did not escape expected entities: ' + rendered);
}}

// 3. GUI JSON DM preserves text, sender_name, and valid numeric ts; invalid ts falls back to received_at.
const jsonDm = JSON.stringify({{ text: 'hi from gui', sender_name: 'Bob', ts: 1700000999000 }});
handleWsMsg({{ type: 'direct_message', sender: 'bob', payload: b64(jsonDm), received_at: 1700000123456 }});
if (received.length !== 4) throw new Error('expected JSON DM delivery');
if (received[3].data.text !== 'hi from gui' || received[3].data.sender_name !== 'Bob' || received[3].data.ts !== 1700000999000) {{
  throw new Error('JSON DM fields altered: ' + JSON.stringify(received[3]));
}}
const badTsDm = JSON.stringify({{ text: 'bad ts', sender_name: 'Bob', ts: 'not-a-number' }});
handleWsMsg({{ type: 'direct_message', sender: 'bob', payload: b64(badTsDm), received_at: 1700000888000 }});
if (received.length !== 5 || received[4].data.ts !== 1700000888000) {{
  throw new Error('non-numeric JSON ts must fall back to received_at: ' + JSON.stringify(received[4]));
}}

// 4. Plain-text JSON primitives (e.g. "42", "true", "[1,2]") still display as plain text.
for (const prim of ['42', 'true', '[1,2]']) {{
  const before = received.length;
  handleWsMsg({{ type: 'direct_message', sender: 'cli', payload: b64(prim), received_at: 1700000123700 }});
  if (received.length !== before + 1 || received[received.length - 1].data.text !== prim) {{
    throw new Error('JSON primitive plain-text DM dropped: ' + prim);
  }}
}}

// 5. Internal daemon typed-DM control frames, JSON control objects without a
//    non-empty string `text`, empty payloads, invalid base64, and non-UTF-8
//    binary frames must be ignored.
const countBeforeIgnored = received.length;
for (const payload of [
  b64('X0X-GROUP-PUBLIC-V1\n{{"group_id":"abc","text":"plumbing"}}'),
  b64('X0X-KV-DELTA-V1\n{{"store":"s1"}}'),
  b64('X0X-LTC-CARD-V1\n{{"card":1}}'),
  b64('x0x-delegation:v1:{{"grant":"g1"}}'),
  b64('x0x-voice-sig-v1\n{{"sdp":"..."}}'),
  b64('x0x-group-join-outcome-v1\0{{"status":"ok"}}'),
  b64('x0x-sharegrant-v1\0payload'),
  b64('x0x-exec-v1\0cmd'),
  b64('X0XFLT1payload'),
  b64(JSON.stringify({{ type: 'file_offer', filename: 'a.bin' }})),
  b64(JSON.stringify({{ text: '' }})),
  b64(JSON.stringify({{ text: 123 }})),
  b64(''),
  'not valid base64!!!',
  Buffer.from([0xff, 0xfe, 0x00, 0x01]).toString('base64'),
]) {{
  handleWsMsg({{ type: 'direct_message', sender: 'sys', payload }});
}}
if (received.length !== countBeforeIgnored) {{
  throw new Error('ignored DM payload unexpectedly triggered onDirectMessage');
}}
"#
    );
    let out = Command::new("node")
        .arg("-e")
        .arg(&probe)
        .output()
        .expect("node is required for the GUI script gates");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Issue #2909: the DM decoder accepts `x0x.msg.v1`, unversioned GUI JSON and
/// plain text, and never lets an envelope field set local message state.
#[test]
fn issue2909_direct_message_decoder_reads_all_three_formats() {
    let script = extract_main_script(GUI_HTML);
    let decode = extract_functions(script, CHAT_DECODE_FUNCTIONS);
    let probe = format!(
        r#"{decode}
const assert = require('node:assert/strict');
const b64 = s => Buffer.from(s, 'utf8').toString('base64');
const read = o => decodeDirectMessagePayload(b64(typeof o === 'string' ? o : JSON.stringify(o)));
const v1 = fields => ({{ schema: 'x0x.msg.v1', id: 'm-1', sender_name: 'Alice', ts: 1000, ...fields }});

const text = read(v1({{ kind: 'text', body: 'hi 🌍' }}));
assert.equal(text.text, 'hi 🌍');
assert.equal(text.sender_name, 'Alice');
assert.equal(text.ts, 1000);
assert.equal(read(v1({{ kind: 'text', body: 'canonical', text: 'alias' }})).text, 'canonical');

assert.equal(read(v1({{ kind: 'poll', body: 'Lunch?' }})).text, 'Lunch?');
assert.equal(read(v1({{ body: 'no kind' }})).text, 'no kind');
assert.equal(read(v1({{ kind: {{}}, body: 'odd kind' }})).text, 'odd kind');
for (const body of [undefined, '', 7, null, {{}}]) assert.equal(read(v1({{ kind: 'poll', body }})), null);

assert.equal(read(v1({{ kind: 'text', body: 'r', parent_id: 'p-1' }})).reply_to, 'p-1');
assert.equal(read(v1({{ kind: 'text', body: 'r', parent_id: "x');alert(1)//" }})).reply_to, undefined);
assert.equal(read(v1({{ kind: 'edit', body: 'fixed', replaces_id: 'p-1' }})).edited, true);
assert.equal(read(v1({{ kind: 'reaction', body: '👍', emoji: '👍', parent_id: 'p-1' }})).text, 'Reacted 👍');
assert.equal(read(v1({{ kind: 'reaction', body: '<b>', emoji: '<b>', parent_id: 'p-1' }})), null);

const hostile = read(v1({{ kind: 'text', body: 'x', own: true, state: 'delivered', msg_id: 'z', signed_public: true, sender_name: {{}} }}));
for (const key of ['own', 'state', 'msg_id', 'signed_public']) assert(!(key in hostile), key);
assert.equal(hostile.sender_name, '');

assert.equal(read({{ text: 'old', sender_name: 'Bob', ts: 5 }}).ts, 5);
assert.equal(read({{ text: 'old', sender_name: 'Bob', timestamp: 6 }}).ts, 6);
assert.equal(read('plain from the CLI').text, 'plain from the CLI');
assert.equal(read({{ type: 'reaction', emoji: '👍' }}), null);
assert.equal(read({{ schema: 'x0x.msg.v2', body: 'future' }}), null);
assert.equal(read({{ schema: 'x0x.msg.v2', body: 'future', text: 'fallback' }}).text, 'fallback');
"#
    );
    let out = Command::new("node")
        .arg("-e")
        .arg(&probe)
        .output()
        .expect("node is required for the GUI script gates");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
