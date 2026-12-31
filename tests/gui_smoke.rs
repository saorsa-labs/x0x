//! GUI smoke tests.
//!
//! Verifies the embedded HTML GUI serves correctly and calls only
//! endpoints that exist in the ENDPOINTS registry.
//!
//! Run with: cargo nextest run --test gui_smoke -- --ignored

use std::collections::HashSet;
use x0x::api::ENDPOINTS;

/// Verify the GUI HTML file contains expected content.
#[test]
fn gui_html_contains_brand() {
    let html = x0x_gui::INDEX_HTML;
    assert!(
        html.contains("x0x"),
        "GUI HTML should contain the brand name 'x0x'"
    );
}

/// Verify the GUI HTML is valid (starts with doctype or html tag).
#[test]
fn gui_html_is_valid() {
    let html = x0x_gui::INDEX_HTML;
    let lower = html.trim().to_lowercase();
    assert!(
        lower.starts_with("<!doctype") || lower.starts_with("<html"),
        "GUI HTML should start with <!DOCTYPE or <html"
    );
}

/// Verify the GUI direct-send composer exposes the require_ack toggle.
///
/// Closes the historical parity gap `Send + receive-ACK / GUI` by proving
/// the composer (a) renders the checkbox and (b) wires it to
/// `require_ack_ms` on the `/direct/send` body.
/// #2473: topic subscriptions default to trusted publishers. The GUI shows
/// chat from every group member, so each of its subscribe frames opts out.
#[test]
fn gui_topic_subscriptions_accept_any_verified_publisher() {
    let html = x0x_gui::INDEX_HTML;
    let frames: Vec<&str> = html
        .lines()
        .filter(|line| line.contains("wsSend({type:'subscribe'"))
        .collect();
    assert_eq!(frames.len(), 2, "{frames:?}");
    for frame in frames {
        assert!(frame.contains("publishers:'anyone'"), "{frame}");
    }
}

#[test]
fn gui_dm_composer_exposes_require_ack_toggle() {
    let html = x0x_gui::INDEX_HTML;
    assert!(
        html.contains(r#"id="dm-require-ack""#),
        "DM composer should include the require_ack checkbox (id=dm-require-ack)"
    );
    assert!(
        html.contains("require_ack_ms"),
        "sendDm() must include `require_ack_ms` in the /direct/send body when checked"
    );
    assert!(
        html.contains("resp.outcome==='queued'")
            && html.contains("Message queued — will retry for up to 24 h"),
        "sendDm() must surface a queued toast when /direct/send returns outcome=queued"
    );
}

/// Verify the embedded Files app requires an explicit recipient selection.
///
/// This prevents a privacy/safety regression where file sends silently target
/// the first contact in the address book.
#[test]
fn gui_files_requires_explicit_recipient_selection() {
    let html = x0x_gui::INDEX_HTML;
    assert!(
        html.contains(r#"id="file-recipient""#),
        "Files app should expose an explicit recipient select"
    );
    assert!(
        html.contains("selectedFileRecipient()"),
        "Files send path should read the selected recipient"
    );
    assert!(
        html.contains("Select a recipient before sending files"),
        "Files app should warn before sending without a recipient"
    );
    assert!(
        !html.contains("contacts[0].agent_id"),
        "Files app must not auto-send to the first contact"
    );
}

/// Verify named-group roster role controls can both promote and demote.
#[test]
fn gui_named_group_roster_exposes_demote_role_binding() {
    let html = x0x_gui::INDEX_HTML;
    assert!(
        html.contains("Demote to member"),
        "Roster actions should expose a Demote to member control"
    );
    assert!(
        html.contains(r#"data-nag-role="admin""#),
        "Promote control should carry desired admin role"
    );
    assert!(
        html.contains(r#"data-nag-role="member""#),
        "Demote control should carry desired member role"
    );
    assert!(
        html.contains("data-nag-role-agent"),
        "Role controls should carry a separate target agent id"
    );
    let compact = compact_html(html);
    assert!(
        compact.contains(
            "nagSetRole(gid,btn.getAttribute('data-nag-role-agent'),btn.getAttribute('data-nag-role'))"
        ),
        "Role binding should pass target id and desired role from button attributes"
    );
    assert!(
        !compact.contains("getAttribute('data-nag-role'),'admin'"),
        "Role binding must not hard-code all role changes to admin"
    );
}

/// Verify named-group roster management controls are hidden on the caller row.
#[test]
fn gui_named_group_roster_hides_self_management_actions() {
    let html = x0x_gui::INDEX_HTML;
    let compact = compact_html(html);
    assert!(
        compact.contains("constisSelf=m.agent_id===myAid;"),
        "Roster renderer should identify the caller's own row"
    );
    assert!(
        compact.contains("constmanage=canManage&&!isSelf;"),
        "Ban/Promote/Demote/Unban actions should be disabled for the caller's own row"
    );
}

/// Verify that API paths called from the GUI exist in ENDPOINTS.
///
/// Extracts `api("/path"...)` calls from the JavaScript and checks each
/// against the ENDPOINTS registry. This catches the GUI calling endpoints
/// that were removed or renamed.
#[test]
fn gui_api_paths_exist_in_registry() {
    let html = x0x_gui::INDEX_HTML;
    let endpoint_paths: HashSet<&str> = ENDPOINTS.iter().map(|e| e.path).collect();

    let unmatched = unmatched_gui_api_paths(html, &endpoint_paths);

    assert!(
        unmatched.is_empty(),
        "\nGUI calls {} API paths not found in ENDPOINTS:\n  {}",
        unmatched.len(),
        unmatched.join("\n  ")
    );
}

/// Verify the GUI HTML has a reasonable size (not empty, not truncated).
#[test]
fn gui_html_reasonable_size() {
    let html = x0x_gui::INDEX_HTML;
    assert!(
        html.len() > 1000,
        "GUI HTML is suspiciously small ({} bytes)",
        html.len()
    );
    assert!(
        html.len() < 500_000,
        "GUI HTML is suspiciously large ({} bytes)",
        html.len()
    );
}

/// Verify the GUI HTML contains key UI elements.
#[test]
fn gui_has_key_elements() {
    let html = x0x_gui::INDEX_HTML;

    // Should have a script section (it's a single-page app)
    assert!(html.contains("<script"), "GUI should contain <script> tags");

    // Should have a style section
    assert!(
        html.contains("<style") || html.contains("style="),
        "GUI should contain styles"
    );

    // Should reference the API somehow
    assert!(
        html.contains("api(") || html.contains("fetch("),
        "GUI should make API calls"
    );
}

// ── Helpers ─────────────────────────────────────────────────────────────

fn unmatched_gui_api_paths(html: &str, endpoint_paths: &HashSet<&str>) -> Vec<String> {
    let mut unmatched = Vec::new();

    for path in extract_gui_api_paths(html) {
        if !endpoint_paths.contains(path.as_str()) && !matches_parameterized(&path, endpoint_paths)
        {
            unmatched.push(path);
        }
    }

    unmatched.sort();
    unmatched.dedup();
    unmatched
}

fn compact_html(html: &str) -> String {
    html.split_whitespace().collect()
}

fn extract_gui_api_paths(html: &str) -> Vec<String> {
    let mut gui_paths = Vec::new();

    for line in html.lines() {
        let trimmed = line.trim();
        let mut search_from = 0;
        while let Some(pos) = trimmed[search_from..].find("api(") {
            let start = search_from + pos + "api(".len();
            if let Some(path) = extract_path(&trimmed[start..]) {
                if path.starts_with('/') {
                    gui_paths.push(path);
                }
            }
            search_from = start;
        }
    }

    gui_paths
}

fn extract_path(s: &str) -> Option<String> {
    let arg = first_api_arg(s)?;
    Some(normalize_path(arg))
}

fn first_api_arg(args: &str) -> Option<&str> {
    let bytes = args.as_bytes();
    let mut depth = 0usize;
    let mut in_str: Option<u8> = None;
    let mut i = 0usize;

    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                in_str = None;
            }
        } else {
            match c {
                b'\'' | b'"' | b'`' => in_str = Some(c),
                b'(' | b'{' | b'[' => depth += 1,
                b')' if depth == 0 => return Some(args[..i].trim()),
                b')' | b'}' | b']' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => return Some(args[..i].trim()),
                _ => {}
            }
        }
        i += 1;
    }

    let arg = args.trim();
    if arg.is_empty() {
        None
    } else {
        Some(arg)
    }
}

fn normalize_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut normalized = String::new();
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' => i = append_quoted_literal(path, i, &mut normalized),
            b'`' => i = append_template_literal(path, i, &mut normalized),
            b'+' | b' ' | b'\n' | b'\r' | b'\t' => i += 1,
            _ => {
                normalized.push_str(":id");
                i = skip_dynamic_operand(bytes, i);
            }
        }
    }

    if let Some(index) = normalized.find('?') {
        normalized.truncate(index);
    }
    normalized
}

fn append_quoted_literal(expr: &str, start: usize, normalized: &mut String) -> usize {
    let bytes = expr.as_bytes();
    let quote = bytes[start];
    let mut i = start + 1;

    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\\' {
            if let Some(next) = bytes.get(i + 1) {
                normalized.push(*next as char);
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if c == quote {
            return i + 1;
        }
        if c == b'$' && bytes.get(i + 1) == Some(&b'{') {
            normalized.push_str(":id");
            i = skip_template_placeholder(bytes, i + 2);
            continue;
        }
        normalized.push(c as char);
        i += 1;
    }

    i
}

fn append_template_literal(expr: &str, start: usize, normalized: &mut String) -> usize {
    let bytes = expr.as_bytes();
    let mut i = start + 1;

    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if let Some(next) = bytes.get(i + 1) {
                    normalized.push(*next as char);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'`' => return i + 1,
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                normalized.push_str(":id");
                i = skip_template_placeholder(bytes, i + 2);
            }
            c => {
                normalized.push(c as char);
                i += 1;
            }
        }
    }

    i
}

fn skip_dynamic_operand(bytes: &[u8], start: usize) -> usize {
    let mut depth = 0usize;
    let mut in_str: Option<u8> = None;
    let mut i = start;

    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                in_str = None;
            }
        } else {
            match c {
                b'\'' | b'"' | b'`' => in_str = Some(c),
                b'(' | b'{' | b'[' => depth += 1,
                b')' | b'}' | b']' => depth = depth.saturating_sub(1),
                b'+' if depth == 0 => return i,
                _ => {}
            }
        }
        i += 1;
    }

    i
}

fn skip_template_placeholder(bytes: &[u8], start: usize) -> usize {
    let mut depth = 1usize;
    let mut in_str: Option<u8> = None;
    let mut i = start;

    while i < bytes.len() && depth > 0 {
        let c = bytes[i];
        if let Some(q) = in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                in_str = None;
            }
        } else {
            match c {
                b'\'' | b'"' | b'`' => in_str = Some(c),
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => {}
            }
        }
        i += 1;
    }

    i
}

fn matches_parameterized(path: &str, endpoints: &HashSet<&str>) -> bool {
    let path_parts: Vec<&str> = path.split('/').collect();
    for ep_path in endpoints {
        let ep_parts: Vec<&str> = ep_path.split('/').collect();
        if path_parts.len() == ep_parts.len() {
            let matches = path_parts
                .iter()
                .zip(ep_parts.iter())
                .all(|(p, e)| e.starts_with(':') || p == e);
            if matches {
                return true;
            }
        }
    }
    false
}

#[test]
fn gui_api_path_checker_rejects_unknown_literal_path() {
    let endpoint_paths: HashSet<&str> = ["/health"].into_iter().collect();

    assert_eq!(
        unmatched_gui_api_paths(
            "api('/health'); api('/definitely-missing');",
            &endpoint_paths
        ),
        vec![String::from("/definitely-missing")]
    );
}

#[test]
fn gui_api_path_checker_accepts_concatenated_parameterized_paths() {
    let endpoint_paths: HashSet<&str> = ["/stores/:id/:key", "/agent/card"].into_iter().collect();
    let html = r#"
        api('/stores/'+storeId+'/channels_index');
        api('/agent/card?display_name='+encodeURIComponent(name)+'&include_groups=true');
    "#;

    assert!(
        unmatched_gui_api_paths(html, &endpoint_paths).is_empty(),
        "concatenated and query-bearing GUI paths should normalize to registered endpoints"
    );
}

/// Exercise the actual owner API helper with offline HTTP and tab-storage fakes.
/// Bounds auth recovery without retrying successful mutations or other failures.
#[test]
fn gui_owner_token_recovery_is_bounded() {
    let output = std::process::Command::new("node")
        .arg("-e")
        .arg(r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const start=html.indexOf('function readOwnerToken()');
const end=html.indexOf('const DEFAULT_SYMPHONY_DAEMON_URL=',start);
assert(start>=0&&end>start,'owner API helper section exists');
const source=html.slice(start,end);
const ok={status:200,data:{ok:true}};
const unauthorized={status:401,data:{ok:false,error:'invalid bearer'}};
const durable={status:403,data:{ok:false,error:'requires the durable API token'}};
const denied={status:403,data:{ok:false,error:'blocked'}};
const cases=[
 {name:'valid saved owner',owner:'owner',responses:[ok],tokens:['owner'],saved:'owner'},
 {name:'ordinary session',responses:[ok],tokens:['session']},
 {name:'rejected owner falls back to session',owner:'stale',responses:[unauthorized,ok],tokens:['stale','session']},
 {name:'rejected owner prompts once when durable required',owner:'stale',responses:[unauthorized,durable,ok],answers:[' fresh '],tokens:['stale','session','fresh'],saved:'fresh'},
 {name:'rejected prompted token is forgotten',responses:[durable,unauthorized],answers:['wrong'],tokens:['session','wrong'],status:401},
 {name:'cancel after rejected owner',owner:'stale',responses:[unauthorized,durable],answers:[null],tokens:['stale','session'],status:403},
 {name:'blank after rejected owner',owner:'stale',responses:[unauthorized,durable],answers:['  '],tokens:['stale','session'],status:403},
 {name:'generic forbidden is not retried',owner:'owner',responses:[denied],tokens:['owner'],saved:'owner',status:403},
 {name:'network failure is not retried',owner:'owner',responses:[{networkError:true}],tokens:['owner'],saved:'owner',status:null},
 {name:'server failure is not retried',owner:'owner',responses:[{status:500,data:{ok:false}}],tokens:['owner'],saved:'owner',status:500},
 {name:'invalid session does not prompt',responses:[unauthorized],tokens:['session'],status:401},
 {name:'newer owner survives stale response',owner:'stale',responses:[{...unauthorized,install:'newer'},ok],tokens:['stale','session'],saved:'newer'},
 {name:'newer owner survives rejected prompt response',responses:[durable,{...unauthorized,install:'newer'}],answers:['wrong'],tokens:['session','wrong'],saved:'newer',status:401},
 {name:'unavailable sessionStorage does not break prompt',responses:[durable,ok],answers:['fresh'],tokens:['session','fresh'],saved:'fresh',storageThrows:true},
 {name:'prompted token network failure does not retry',responses:[durable,{networkError:true}],answers:['fresh'],tokens:['session','fresh'],saved:'fresh',status:null},
 {name:'rejected fallback session stops',owner:'stale',responses:[unauthorized,unauthorized],tokens:['stale','session'],status:401},
 {name:'successful HTTP refusal does not retry',owner:'owner',responses:[{status:200,data:{ok:false,error:'not applied'}}],tokens:['owner'],saved:'owner'},
];
(async()=>{
 let failed=0;
 for(const c of cases){
  try{
   const stored=new Map(c.owner?[['x0x_owner_token',c.owner]]:[]);
   const calls=[],prompts=[];
   let context;
   const storage={
    getItem(k){if(c.storageThrows)throw Error('storage unavailable');return stored.get(k)||null},
    setItem(k,v){if(c.storageThrows)throw Error('storage unavailable');stored.set(k,v)},
    removeItem(k){if(c.storageThrows)throw Error('storage unavailable');stored.delete(k)},
   };
   context=vm.createContext({SESSION_TOKEN:'session',BASE:'http://127.0.0.1:12700',sessionStorage:storage,
    prompt(message){prompts.push(message);assert(prompts.length<2,'at most one prompt');return(c.answers||[])[prompts.length-1]},
    async fetch(url,opt){
     const i=calls.length;calls.push({url,opt});
     assert(i<c.responses.length,'no unexpected retry');
     const response=c.responses[i];
     if(response.install){context.installedOwner=response.install;vm.runInContext('OWNER_TOKEN=installedOwner',context);stored.set('x0x_owner_token',response.install)}
     if(response.networkError)throw Error('offline');
     return{status:response.status,ok:response.status>=200&&response.status<300,json:async()=>({...response.data})};
    }
   });
   vm.runInContext(source,context);
   const result=await vm.runInContext('ownerApi("/owner-action",{method:"POST",body:"requested-change"})',context);
   assert.deepEqual(calls.map(x=>x.opt.headers.Authorization?.replace('Bearer ','')),c.tokens,'bearers and bounded request count');
   assert.equal(prompts.length,(c.answers||[]).length,'prompt count');
   assert.equal(vm.runInContext('OWNER_TOKEN',context),c.saved||'','in-memory token');
   if(!c.storageThrows)assert.equal(stored.get('x0x_owner_token')||'',c.saved||'','tab token');
   assert.equal(result?result._http_status:null,c.status===undefined?200:c.status,'final status');
   for(const call of calls){assert.equal(call.url,'http://127.0.0.1:12700/owner-action');assert.equal(call.opt.method,'POST');assert.equal(call.opt.body,'requested-change')}
   console.log('PASS '+c.name);
  }catch(error){failed++;console.error('FAIL '+c.name+': '+error.message)}
 }
 console.log((cases.length-failed)+' passed; '+failed+' failed');
 process.exitCode=failed?1:0;
})();
"#)
        .env(
            "X0X_GUI_HTML_PATH",
            concat!(env!("CARGO_MANIFEST_DIR"), "/crates/x0x-gui/assets/x0x-gui.html"),
        )
        .output()
        .expect("Node is required for the offline GUI behavior check");
    assert!(
        output.status.success(),
        "owner-token behavior check failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn gui_spaces_community_hardening_invariants() {
    let html = x0x_gui::INDEX_HTML;
    // P0 XSS: Space description and DM contact label are HTML-escaped.
    assert!(
        html.contains("${esc(g.description||'No description')}"),
        "Space detail must escape g.description"
    );
    assert!(
        html.contains("esc(agentDisplayName(c.agent_id,c,disc))"),
        "Sidebar DM list must escape derived contact display_name"
    );
    // P0 Invite reuse: never cache single-use invites across clicks.
    assert!(
        !html.contains("savedInvites"),
        "GUI must not cache single-use invites in savedInvites"
    );
    assert!(
        html.contains("copySpaceCard("),
        "Space detail should expose reusable Copy Group Card for discoverable spaces"
    );
    // P0 Destructive delete requires confirmation.
    let withdraw_start = html
        .find("async function nagWithdrawState(")
        .expect("nagWithdrawState exists");
    let withdraw_snippet = &html[withdraw_start..withdraw_start + 300];
    assert!(
        withdraw_snippet.contains("confirm("),
        "nagWithdrawState must require explicit user confirmation"
    );
    // P0 Private chat encrypts/decrypts via /groups/:id/secure/{encrypt,decrypt} and verifies edit/delete authors.
    assert!(
        html.contains("publishSpaceGossip(") && html.contains("decryptSpaceGossip("),
        "Private space gossip must encrypt and decrypt through the group secure plane"
    );
    let edit_start = html
        .find("function applyRemoteEdit(")
        .expect("applyRemoteEdit exists");
    assert!(
        html[edit_start..edit_start + 260].contains("msg.sender_id!==senderId"),
        "applyRemoteEdit must enforce sender ownership"
    );
    let del_start = html
        .find("function applyRemoteDelete(")
        .expect("applyRemoteDelete exists");
    assert!(
        html[del_start..del_start + 260].contains("msg.sender_id!==senderId"),
        "applyRemoteDelete must enforce sender ownership"
    );
    // P1 SignedPublic pagination, thread_root sends, and admin_only composer guard.
    assert!(
        html.contains("loadOlderSignedPublicMessages("),
        "SignedPublic chat must support loading older messages"
    );
    assert!(
        html.contains("Announcement space — only admins can post."),
        "SignedPublic admin_only spaces must gate the composer for non-admins"
    );
    // P2 Space apps: Feed uses group store, Web sandbox is empty, Discover supports open-join.
    assert!(
        html.contains("openSpacePageStore(sid,'feed')"),
        "Space Feed must use the policy-bound group store"
    );
    assert!(
        html.contains("iframe.setAttribute('sandbox','')"),
        "Web preview iframe must use a strict empty sandbox"
    );
    assert!(
        html.contains("data-nag-open-join"),
        "Discover cards must wire OpenJoin admission"
    );
    assert!(
        html.contains("data-nag-roster-search") && html.contains("data-nag-roster-filter"),
        "Manage roster must provide search and role/state filtering for large communities"
    );
    // Review hardening: reaction emoji XSS escape, escJs double-quote safety,
    // scoped roster listener binding, and fail-closed isEncryptedSpace.
    assert!(
        html.contains("esc(emoji)"),
        "Reaction emoji must be HTML-escaped before insertion into innerHTML"
    );
    assert!(
        html.contains("isSafeReactionEmoji(") && html.contains("isSafeRemoteId("),
        "Remote reaction emoji and message IDs must be validated before storage/rendering"
    );
    assert!(
        html.contains(r#".replace(/"/g,'\\u0022')"#),
        "escJs must encode double quotes as \\u0022 to prevent HTML attribute breakout"
    );
    assert!(
        html.contains("function nagBindRosterHandlers(panel,gid)"),
        "Roster re-renders must bind only the replaced roster panel, never host-wide admin buttons"
    );
    assert!(
        html.contains("function isCanonicalMsgId(id)")
            && html.contains("function upgradeSignedPublicMsgId(")
            && html.contains("function scheduleSignedPublicBackfill("),
        "SignedPublic live messages must gate Thread on canonical 64-hex msg_id and upgrade via REST backfill"
    );
    assert!(
        html.contains("chatHistory[chatKey]._pagedOlder=true"),
        "Backward pagination past 1,000 messages must preserve both older pages and the live tail"
    );
    assert!(
        html.contains("api('/groups/'+encSeg(data.groupId)+'/join-status')"),
        "Space detail join-status path must encode groupId"
    );
}

/// Offline Node behavior test for SignedPublic live msg_id upgrade, backward
/// pagination past 1,000 entries, and exhausted-history cursor preservation.
#[test]
fn gui_signed_public_live_msg_id_upgrade_and_backward_pagination_behavior() {
    let output = std::process::Command::new("node")
        .arg("-e")
        .arg(r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const start=html.indexOf('let signedPublicBackfillTimer=null;');
const end=html.indexOf('// --- Space: Board ---',start);
assert(start>=0&&end>start,'SignedPublic chat section exists');
const source=html.slice(start,end);

function makeElem(tag){
  const el={
    tagName:tag.toUpperCase(),
    id:'',
    className:'',
    innerHTML:'',
    children:[],
    parentNode:null,
    scrollHeight:100,
    scrollTop:0,
    appendChild(child){child.parentNode=this;this.children.push(child);return child},
    replaceWith(next){
      if(!this.parentNode)return;
      const idx=this.parentNode.children.indexOf(this);
      if(idx>=0){next.parentNode=this.parentNode;this.parentNode.children[idx]=next}
    },
    get firstChild(){return this.children[0]||null},
  };
  return el;
}

(async()=>{
  const stateMap=new Map([['agentId','aa'.repeat(32)],['view','space'],['spaceId','g1'],['spaceApp','chat']]);
  const chatMsgsEl=makeElem('div');
  chatMsgsEl.id='chat-msgs';
  const lsStore=new Map();
  let apiQueue=[];
  const ctx=vm.createContext({
    S:{get:k=>stateMap.get(k),set:(k,v)=>stateMap.set(k,v)},
    LS:{get:(k,d)=>lsStore.has(k)?lsStore.get(k):d,set:(k,v)=>lsStore.set(k,v)},
    currentSpaceConfidentiality:'signed_public',
    signedPublicPagination:{},
    chatHistory:{},
    msgCache:{},
    threadReplies:{},
    threadCache:{},
    deletedMsgs:{},
    editedMsgs:{},
    EMOJI_QUICK:['👍'],
    encSeg:s=>encodeURIComponent(String(s)),
    esc:s=>String(s),
    escJs:s=>String(s),
    renderMd:s=>String(s),
    fmtTime:()=>'12:00',
    short:s=>String(s).slice(0,8),
    getContactTrust:()=>'',
    getReactions:()=>({}),
    isSafeReactionEmoji:()=>true,
    resolveSpaceSenderName:(_sid,aid)=>aid.slice(0,8),
    getChatKeyFromContext:()=>'g1_general',
    cacheMsg(m){if(m&&m.id)ctx.msgCache[m.id]=m},
    updateLoadOlderBar(){},
    renderSidebar(){},
    toast(msg){throw new Error('unexpected toast: '+msg)},
    apiError:r=>(r&&r.error)||'err',
    setTimeout,clearTimeout,
    document:{
      createElement:makeElem,
      getElementById(id){
        if(id==='chat-msgs')return chatMsgsEl;
        return chatMsgsEl.children.find(c=>c.id===id)||null;
      },
    },
    async api(path){
      assert(apiQueue.length>0,'unexpected api call: '+path);
      return apiQueue.shift()(path);
    },
  });
  vm.runInContext(source,ctx);
  const {signedPublicSeen,signedPublicIdByKey}=vm.runInContext('({signedPublicSeen,signedPublicIdByKey})',ctx);

  // 1. WS message arrives without msg_id: gets temporary colon id and NO Thread button.
  const rawWs={author_agent_id:'bb'.repeat(32),timestamp:5000,signature:'abcdef1234567890',body:'hello live'};
  const normWs=ctx.normalizeSignedPublicMsg('g1',rawWs);
  assert(!ctx.isCanonicalMsgId(normWs.msg.id),'WS fallback id is not 64-hex');
  signedPublicSeen.add(normWs.dedupKey);
  signedPublicIdByKey.set(normWs.dedupKey,normWs.msg.id);
  ctx.addChatMsg('g1_general',normWs.msg);
  assert.equal(chatMsgsEl.children.length,1);
  assert(!chatMsgsEl.children[0].innerHTML.includes('openThreadById'),'Thread button hidden before canonical msg_id');

  // 2. REST poll returns the same message with canonical 64-hex msg_id: upgrades in place.
  const canonicalId='0123456789abcdef'.repeat(4);
  apiQueue.push(()=>({ok:true,messages:[{...rawWs,msg_id:canonicalId}],has_more:false,next_before:null}));
  await ctx.signedPublicPoll('g1',true);
  assert.equal(ctx.chatHistory['g1_general'][0].id,canonicalId,'chatHistory id upgraded');
  assert.equal(ctx.msgCache[canonicalId].text,'hello live','msgCache upgraded');
  assert.equal(chatMsgsEl.children[0].id,'msg-'+canonicalId,'DOM id upgraded');
  assert(chatMsgsEl.children[0].innerHTML.includes("openThreadById('g1','"+canonicalId+"')"),'Thread button enabled with canonical 64-hex id');

  // 3. Backward pagination past 1,000 entries preserves both the newly loaded older page AND the live tail + LS cache.
  ctx.chatHistory['g1_general']=Array.from({length:1000},(_,i)=>({
    id:String(i+1000).padStart(64,'0'),
    text:'recent-'+i,
    sender_id:'bb'.repeat(32),
    sender_name:'bob',
    timestamp:20000+i,
    signed_public:true,
  }));
  ctx.signedPublicPagination['g1']={hasMore:true,nextBefore:20000,loading:false,exhausted:false};
  const olderId='fedcba9876543210'.repeat(4);
  apiQueue.push(path=>{
    assert(path.includes('before=20000'),'requests cursor 20000');
    return {ok:true,messages:[{author_agent_id:'cc'.repeat(32),timestamp:1000,signature:'oldsig123456',body:'very-old',msg_id:olderId}],has_more:false,next_before:null};
  });
  await ctx.loadOlderSignedPublicMessages('g1');
  assert.equal(ctx.chatHistory['g1_general'].length,1001,'grows past 1000 without dropping live tail');
  assert.equal(ctx.chatHistory['g1_general'][0].id,olderId,'older page kept at index 0');
  assert.equal(ctx.chatHistory['g1_general'][1000].text,'recent-999','live tail preserved');
  assert.equal(lsStore.get('chat_g1_general').length,200,'LS keeps 200 newest');
  assert.equal(lsStore.get('chat_g1_general')[199].text,'recent-999','LS tail stays newest message');
  assert.equal(ctx.signedPublicPagination['g1'].hasMore,false,'hasMore cleared');
  assert.equal(ctx.signedPublicPagination['g1'].exhausted,true,'marked exhausted');

  // 4. Live message arriving after backward pagination appends without evicting older page or corrupting LS.
  const liveAfterId='abcdef0123456789'.repeat(4);
  ctx.addChatMsg('g1_general',{id:liveAfterId,text:'brand-new',sender_id:'dd'.repeat(32),sender_name:'dave',timestamp:99999,signed_public:true});
  assert.equal(ctx.chatHistory['g1_general'].length,1002,'live message appended');
  assert.equal(ctx.chatHistory['g1_general'][0].id,olderId,'older page still present after live message');
  assert.equal(ctx.chatHistory['g1_general'][1001].id,liveAfterId,'live message at tail');
  assert.equal(lsStore.get('chat_g1_general')[199].id,liveAfterId,'LS tail updated to newest live message');

  // 5. Subsequent poll must NOT resurrect hasMore after history is exhausted.
  apiQueue.push(()=>({ok:true,messages:[],has_more:true,next_before:15000}));
  await ctx.signedPublicPoll('g1',false);
  assert.equal(ctx.signedPublicPagination['g1'].hasMore,false,'exhausted stays false across polls');
  console.log('ALL SIGNED PUBLIC GUI CHECKS PASSED');
})();
"#)
        .env(
            "X0X_GUI_HTML_PATH",
            concat!(env!("CARGO_MANIFEST_DIR"), "/crates/x0x-gui/assets/x0x-gui.html"),
        )
        .output()
        .expect("Node is required for the offline GUI behavior check");
    assert!(
        output.status.success(),
        "SignedPublic GUI behavior check failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn run_gui_node_behavior(label: &str, script: &str) {
    let output = std::process::Command::new("node")
        .arg("-e")
        .arg(script)
        .env(
            "X0X_GUI_HTML_PATH",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/crates/x0x-gui/assets/x0x-gui.html"
            ),
        )
        .output()
        .expect("Node is required for the offline GUI behavior check");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("PASS "),
        "{label} failed:\n{stdout}\n{stderr}",
    );
}

#[test]
fn gui_navigate_closes_detail_and_thread_panels() {
    run_gui_node_behavior(
        "navigate detail/thread cleanup check",
        r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeClassList(){
  const s=new Set();
  return {
    add(...a){a.forEach(x=>s.add(x))},
    remove(...a){a.forEach(x=>s.delete(x))},
    toggle(x,f){if(f===undefined){if(s.has(x)){s.delete(x);return false}s.add(x);return true}if(f)s.add(x);else s.delete(x);return !!f},
    contains(x){return s.has(x)},
  };
}
function makeEl(id=''){
  return {
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],classList:makeClassList(),
    appendChild(c){this.children.push(c);return c},remove(){},focus(){},
    querySelector(){return null},querySelectorAll(){return []},addEventListener(){},
    setAttribute(){},getAttribute(){return null},removeAttribute(){},
    scrollTop:0,scrollHeight:0,
  };
}
(async()=>{
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
  const store=new Map();
  const storage={getItem:k=>store.has(k)?store.get(k):null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)};
  const ctx=vm.createContext({
    console,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  const S=vm.runInContext('S',ctx);

  const subs=[],unsubs=[];
  let deferred=null;
  ctx.wsSub=t=>subs.push(t);
  ctx.wsUnsub=t=>unsubs.push(t);
  ctx.renderView=()=>{};
  ctx.updateSidebarActive=()=>{};
  ctx.nagRenderAdmin=()=>{};
  ctx.api=async path=>{
    if(path==='/groups/g1'){
      if(deferred)return await deferred;
      return {ok:true,group_id:'g1',name:'Alpha Space',member_count:2,creator:'aa'.repeat(32),policy:{confidentiality:'mls_encrypted'}};
    }
    if(path==='/groups/g2'){
      return {ok:true,group_id:'g2',name:'Beta Space',member_count:3,creator:'aa'.repeat(32),policy:{confidentiality:'mls_encrypted'}};
    }
    return {ok:true};
  };

  const flush=()=>new Promise(r=>setImmediate(r));
  S.set('groups',[{group_id:'g1',name:'Alpha Space'},{group_id:'g2',name:'Beta Space'}]);
  S.set('view','space');
  S.set('spaceId','g1');

  ctx.showSpaceInfo('g1');
  await flush();
  assert.equal(S.get('detailOpen'),true,'space info opens detail');
  assert.equal(S.get('detailType'),'space');
  assert.equal(getEl('app').classList.contains('detail-open'),true);
  assert(getEl('detail-content').innerHTML.includes('Alpha Space'),'space info rendered');

  ctx.navigateSpace('g2','chat');
  assert.equal(S.get('detailOpen'),false,'navigate closes space info detail');
  assert.equal(S.get('detailType'),'','detailType cleared on navigate');
  assert.equal(S.get('detailData'),null,'detailData cleared on navigate');
  assert.equal(getEl('app').classList.contains('detail-open'),false,'detail-open class removed');
  assert.equal(getEl('detail-content').innerHTML,'','detail-content emptied');

  const rootMsg={id:'msg-1',text:'hello thread',sender_id:'bb'.repeat(32),sender_name:'Bob',timestamp:1000};
  ctx.openThread('g2',rootMsg);
  assert.equal(S.get('detailOpen'),true,'thread panel opens');
  assert.equal(S.get('detailType'),'thread');
  assert.equal(S.get('threadId'),'msg-1');
  assert.equal(getEl('app').classList.contains('detail-open'),true);
  assert(getEl('detail-content').innerHTML.includes('hello thread'),'thread rendered');
  const threadTopic=ctx.getThreadTopic('g2','msg-1');
  assert(subs.includes(threadTopic),'subscribed to thread topic');

  ctx.navigate('home');
  assert.equal(S.get('detailOpen'),false,'navigate closes thread detail');
  assert.equal(S.get('detailType'),'','thread detailType cleared');
  assert.equal(S.get('detailData'),null,'thread detailData cleared');
  assert.equal(S.get('threadId'),'','threadId cleared on navigate');
  assert.equal(getEl('app').classList.contains('detail-open'),false);
  assert.equal(getEl('detail-content').innerHTML,'');
  assert(unsubs.includes(threadTopic),'unsubscribed from thread topic on navigate');

  ctx.navigateSpace('g2','chat');
  ctx.showSpaceInfo('g2');
  await flush();
  assert.equal(S.get('detailOpen'),true,'opening panel after navigate stays open');
  assert.equal(S.get('detailType'),'space');
  assert.equal(getEl('app').classList.contains('detail-open'),true);
  assert(getEl('detail-content').innerHTML.includes('Beta Space'),'new space info rendered');

  let resolveDeferred;
  deferred=new Promise(r=>{resolveDeferred=r});
  ctx.showSpaceInfo('g1');
  ctx.navigate('home');
  resolveDeferred({ok:true,group_id:'g1',name:'Alpha Space',member_count:2,creator:'aa'.repeat(32)});
  await flush();
  assert.equal(S.get('detailOpen'),false,'stale async space fetch stays closed');
  assert.equal(getEl('detail-content').innerHTML,'','stale async space fetch does not repopulate detail');
  console.log('PASS gui_navigate_closes_detail_and_thread_panels');
})();
"#,
    );
}

const SPACE_INFO_HARNESS: &str = r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeEl(id=''){
  return {
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],classList:{add(){},remove(){},toggle(){},contains(){return false}},
    appendChild(c){this.children.push(c);return c},remove(){},focus(){},
    querySelector(){return null},querySelectorAll(){return []},addEventListener(){},
    setAttribute(){},getAttribute(){return null},removeAttribute(){},
  };
}
const els=new Map();
const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
const storage={getItem:()=>null,setItem(){},removeItem(){}};
const me='aa'.repeat(32);
const routes={};
const ctx=vm.createContext({
  console,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
  setTimeout:()=>0,clearTimeout(){},setInterval:()=>0,clearInterval(){},
  location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
  history:{replaceState(){}},localStorage:storage,sessionStorage:storage,navigator:{},
  matchMedia:()=>({matches:false,addEventListener(){}}),
  document:{
    getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
    createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
  },
  confirm:()=>true,prompt:()=>null,WebSocket:function(){},
  fetch:async url=>{
    const hit=routes[new URL(url,'http://127.0.0.1:12700').pathname];
    if(hit===undefined)throw new Error('network down');
    const [status,body]=await hit;
    return {ok:status<400,status,statusText:'',json:async()=>body};
  },
  btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
});
ctx.window=ctx;ctx.globalThis=ctx;
vm.runInContext(script,ctx);
const S=vm.runInContext('S',ctx);
const settle=async()=>{for(let i=0;i<20;i++)await new Promise(r=>setImmediate(r))};
const panel=()=>getEl('detail-content').innerHTML;
const admin=()=>getEl('nag-admin-g1').innerHTML;
const policy=(admission)=>({discoverability:'hidden',admission,confidentiality:'mls_encrypted',read_access:'members_only',write_access:'members_only'});
const members=[{agent_id:me,role:'admin',state:'active',display_name:'Me'}];
const details=(admission)=>({ok:true,group_id:'g1',membership_state:'active',name:'Secret Space',creator:me,policy:policy(admission),member_count:1,members});
S.set('groups',[{group_id:'g1',name:'Secret Space'}]);
routes['/agent']=[200,{ok:true,agent_id:me}];
"#;

fn run_space_info_behavior(label: &str, body: &str) {
    run_gui_node_behavior(
        label,
        &format!("{SPACE_INFO_HARNESS}(async()=>{{{body}}})();"),
    );
}

#[test]
fn gui_space_info_names_the_space_in_every_sparse_state() {
    run_space_info_behavior(
        "space info sparse state check",
        r#"
  for(const [state,text] of [['awaiting_keys','encryption keys yet'],['pending_authority_commit','confirm your membership']]){
    routes['/groups/g1']=[200,{ok:true,group_id:'g1',membership_state:state}];
    routes['/groups/g1/join-status']=[200,{ok:true}];
    ctx.showSpaceInfo('g1');
    await settle();
    assert(panel().includes('Secret Space'),state+' panel names the space: '+panel());
    assert(panel().includes(text),state+' panel explains the state');
    assert(panel().includes('hideDetail()'),state+' panel can be closed');
  }
  console.log('PASS gui_space_info_names_the_space_in_every_sparse_state');
"#,
    );
}

#[test]
fn gui_space_info_reports_why_details_are_unavailable() {
    run_space_info_behavior(
        "space info refusal check",
        r#"
  let release;
  routes['/groups/g1']=new Promise(r=>{release=r});
  getEl('detail-content').innerHTML='PREVIOUS PANEL';
  ctx.showSpaceInfo('g1');
  assert(!panel().includes('PREVIOUS PANEL'),'a slow reply must not leave the previous panel up');
  assert(panel().includes('Secret Space')&&panel().includes('Loading'),'loading state names the space');
  release([403,{ok:false,error:'active local group membership <required>'}]);
  await settle();
  assert(panel().includes('active local group membership &lt;required&gt;'),'refusal reason shown: '+panel());
  assert(!panel().includes('Space not found'),'a refusal is not a missing space');
  assert(panel().includes('Secret Space')&&panel().includes('hideDetail()'),'refusal keeps title and close button');

  routes['/groups/g1']=[404,{ok:false,error:'group not found'}];
  ctx.showSpaceInfo('g1');
  await settle();
  assert(panel().includes('Space not found'));

  delete routes['/groups/g1'];
  ctx.showSpaceInfo('g1');
  await settle();
  assert(panel().includes('network error'),'network failure shown: '+panel());
  console.log('PASS gui_space_info_reports_why_details_are_unavailable');
"#,
    );
}

#[test]
fn gui_space_admin_reports_failed_state_and_roster_reads() {
    run_space_info_behavior(
        "space admin failure check",
        r#"
  routes['/groups/g1']=[200,details('invite_only')];
  routes['/groups/g1/state']=[500,{ok:false,error:'state boom'}];
  routes['/groups/g1/members']=[403,{ok:false,error:'roster refused'}];
  ctx.showSpaceInfo('g1');
  await settle();
  assert(admin().includes('state boom'),'state failure shown: '+admin());
  assert(!admin().includes('Loading state chain'),'a failed read is not still loading');
  assert(admin().includes('roster refused'),'roster failure shown');
  assert(!admin().includes('No members yet'),'a failed read is not an empty roster');
  console.log('PASS gui_space_admin_reports_failed_state_and_roster_reads');
"#,
    );
}

#[test]
fn gui_space_admin_refresh_shows_the_current_policy() {
    run_space_info_behavior(
        "space admin policy refresh check",
        r#"
  routes['/groups/g1']=[200,details('invite_only')];
  routes['/groups/g1/state']=[200,{ok:true,state_revision:1}];
  routes['/groups/g1/members']=[200,{ok:true,members}];
  routes['/groups/g1/requests']=[200,{ok:true,requests:[]}];
  vm.runInContext('currentSpacePolicy='+JSON.stringify(policy('invite_only')),ctx);
  ctx.showSpaceInfo('g1');
  await settle();
  assert(admin().includes('>invite only</span>'));
  routes['/groups/g1']=[200,details('request_access')];
  await ctx.nagRenderAdmin('g1');
  assert(admin().includes('>request access</span>'),'badges follow the daemon policy: '+admin());
  assert(!admin().includes('>invite only</span>'),'the old policy badge is gone');
  console.log('PASS gui_space_admin_refresh_shows_the_current_policy');
"#,
    );
}

#[test]
fn gui_destructive_confirms_and_mint_invite_name_target_space() {
    run_gui_node_behavior(
        "destructive confirms and mint invite check",
        r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeClassList(){
  const s=new Set();
  return {add(...a){a.forEach(x=>s.add(x))},remove(...a){a.forEach(x=>s.delete(x))},toggle(){},contains(x){return s.has(x)}};
}
function makeEl(id=''){
  return {
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],classList:makeClassList(),
    appendChild(c){this.children.push(c);return c},remove(){},focus(){},
    querySelector(){return null},querySelectorAll(){return []},addEventListener(){},
    setAttribute(){},getAttribute(){return null},removeAttribute(){},
    scrollTop:0,scrollHeight:0,
  };
}
(async()=>{
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
  const store=new Map();
  const storage={getItem:k=>store.has(k)?store.get(k):null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)};
  const confirms=[];
  let confirmResult=false;
  const ctx=vm.createContext({
    console,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm(msg){confirms.push(String(msg));return confirmResult},
    prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  const S=vm.runInContext('S',ctx);

  const apiCalls=[];
  ctx.nagRenderAdmin=()=>{};
  ctx.pollGroups=async()=>{};
  ctx.renderView=()=>{};
  ctx.updateSidebarActive=()=>{};
  ctx.toast=()=>{};
  ctx.copyText=()=>{};
  ctx.api=async(path,opt)=>{
    apiCalls.push({path,method:(opt&&opt.method)||'GET'});
    if(path==='/groups/g1')return {ok:true,group_id:'g1',name:'Alpha "Ops" <Lab>',member_count:2,creator:'aa'.repeat(32)};
    if(path==='/groups/g2')return {ok:true,group_id:'g2',name:'Pending Quorum',membership_state:'pending_authority_commit'};
    if(path==='/groups/g2/join-status')return {ok:true};
    if(path==='/groups/g1/invite')return {ok:true,invite_link:'x0x://invite/fresh'};
    return {ok:true};
  };

  const spaceName='Alpha "Ops" <Lab>';
  S.set('groups',[{group_id:'g1',name:spaceName}]);
  const memberId='bb'.repeat(32);

  confirmResult=false;
  await ctx.nagWithdrawState('g1');
  await ctx.nagRemoveMember('g1',memberId);
  await ctx.nagBan('g1',memberId);
  await ctx.genSpaceInvite('g1');
  assert.equal(apiCalls.length,0,'declined confirms must not call API');
  assert.equal(confirms.length,4,'withdraw/remove/ban/mint-invite must all prompt confirm');
  for(const msg of confirms){
    assert(msg.includes(spaceName),'confirm message must name target space: '+msg);
  }
  ctx.confirmLeaveSpace('g1');
  assert.equal(apiCalls.length,0,'declined leave confirm must not call API');
  assert.equal(confirms.length,5,'leave space prompted confirm');
  assert(confirms[4].includes(spaceName),'leave confirm message must name target space: '+confirms[4]);

  confirmResult=true;
  await ctx.genSpaceInvite('g1');
  assert.equal(apiCalls.length,1,'confirmed Mint Invite calls API once');
  assert.equal(apiCalls[0].path,'/groups/g1/invite');
  assert.equal(apiCalls[0].method,'POST');

  const flush=()=>new Promise(r=>setImmediate(r));
  ctx.showSpaceInfo('g1');
  await flush();
  assert(getEl('detail-content').innerHTML.includes("confirmLeaveSpace('g1')"),'Leave Space button wires confirmLeaveSpace');

  ctx.showSpaceInfo('g2');
  await flush();
  assert(getEl('detail-content').innerHTML.includes("confirmCancelJoin('g2')"),'Cancel join button wires confirmCancelJoin');
  confirms.length=0;
  confirmResult=false;
  ctx.confirmCancelJoin('g2');
  assert.equal(confirms.length,1,'Cancel join prompts confirm');
  assert(confirms[0].includes('Pending Quorum'),'Cancel join confirm names loaded pending space: '+confirms[0]);

  assert.equal(ctx.spaceDisplayName('0123456789abcdef0123'),'0123456789…','unknown group falls back to short id');
  console.log('PASS gui_destructive_confirms_and_mint_invite_name_target_space');
})();
"#,
    );
}

#[test]
fn gui_trust_level_filtering_and_display_are_case_insensitive() {
    run_gui_node_behavior(
        "trust_level case-insensitivity check",
        r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeClassList(){
  const s=new Set();
  return {add(...a){a.forEach(x=>s.add(x))},remove(...a){a.forEach(x=>s.delete(x))},toggle(){},contains(x){return s.has(x)}};
}
function makeEl(id=''){
  return {
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],classList:makeClassList(),
    appendChild(c){this.children.push(c);return c},remove(){},focus(){},
    querySelector(){return null},querySelectorAll(){return []},addEventListener(){},
    setAttribute(){},getAttribute(){return null},removeAttribute(){},
    scrollTop:0,scrollHeight:0,
  };
}
(async()=>{
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
  const store=new Map();
  const storage={getItem:k=>store.has(k)?store.get(k):null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)};
  const ctx=vm.createContext({
    console,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  const S=vm.runInContext('S',ctx);

  const contacts=[
    {agent_id:'a1'.repeat(32),label:'BlockedLower',trust_level:'blocked',machines:[]},
    {agent_id:'a2'.repeat(32),label:'BlockedUpper',trust_level:'Blocked',machines:[]},
    {agent_id:'a3'.repeat(32),label:'BlockedMixed',trust_level:'bLoCkEd',machines:[]},
    {agent_id:'b1'.repeat(32),label:'KnownLower',trust_level:'known',machines:[]},
    {agent_id:'b2'.repeat(32),label:'TrustedLower',trust_level:'trusted',machines:[]},
    {agent_id:'b3'.repeat(32),label:'UnknownLower',trust_level:'unknown',machines:[]},
  ];
  S.set('contacts',contacts);
  S.set('discovered',[]);
  S.set('groups',[]);
  S.set('agentId','ff'.repeat(32));

  ctx.renderSidebar();
  const dmsHtml=getEl('sb-dms').innerHTML;
  assert(dmsHtml.includes('KnownLower')&&dmsHtml.includes('TrustedLower')&&dmsHtml.includes('UnknownLower'),'active contacts appear in sidebar');
  assert(!dmsHtml.includes('BlockedLower')&&!dmsHtml.includes('BlockedUpper')&&!dmsHtml.includes('BlockedMixed'),'blocked contacts filtered from sidebar');

  const recipients=ctx.fileRecipients();
  assert.deepEqual(recipients.map(c=>c.label),['KnownLower','TrustedLower','UnknownLower'],'fileRecipients filters all blocked variants');
  assert(ctx.fileRecipientLabel(contacts[3]).endsWith(' · Known'),'fileRecipientLabel capitalises trust');

  ctx.renderPeopleList();
  const peopleHtml=getEl('people-list').innerHTML;
  const blockedSplitIdx=peopleHtml.indexOf('id="blocked-list"');
  assert(blockedSplitIdx>0,'people view renders blocked section');
  const activePart=peopleHtml.slice(0,blockedSplitIdx);
  const blockedPart=peopleHtml.slice(blockedSplitIdx);
  assert(peopleHtml.includes('Blocked (3)'),'blocked count includes lowercase and mixed-case blocked contacts');
  assert(!activePart.includes('BlockedLower')&&!activePart.includes('BlockedUpper')&&!activePart.includes('BlockedMixed'),'no blocked contacts in active people section');
  assert(blockedPart.includes('BlockedLower')&&blockedPart.includes('BlockedUpper')&&blockedPart.includes('BlockedMixed'),'all blocked contacts in blocked section');
  assert(blockedPart.includes('&#10007; Blocked'),'blocked badge keeps symbol and Capitalised text');
  assert(activePart.includes('&#10003;&#10003; Trusted'),'trusted badge keeps symbol and Capitalised text');
  assert(activePart.includes('&#10003; Known'),'known badge keeps symbol and Capitalised text');

  const machineCalls=[];
  ctx.api=async path=>{machineCalls.push(path);return {machines:[]}};
  await ctx.checkNewMachines();
  assert.deepEqual(
    machineCalls,
    ['/contacts/'+contacts[3].agent_id+'/machines','/contacts/'+contacts[4].agent_id+'/machines'],
    'checkNewMachines polls only Known and Trusted contacts (skips Blocked and Unknown)'
  );

  const detailEl=makeEl('detail-content');
  ctx.renderAgentDetail(detailEl,{agentId:contacts[4].agent_id,contact:contacts[4],disc:null});
  assert(detailEl.innerHTML.includes(`class="pri" style="flex:1;padding:4px;font-size:10px;" onclick="setTrust('${contacts[4].agent_id}','Trusted')">Trusted</button>`),'lowercase trusted highlights Trusted button');
  assert(!detailEl.innerHTML.includes(`class="pri" style="flex:1;padding:4px;font-size:10px;" onclick="setTrust('${contacts[4].agent_id}','Known')"`),'non-matching trust buttons stay unhighlighted');

  const chatBox=makeEl('chat-msgs');
  ctx.appendChatMsg(chatBox,{id:'m1',text:'hi',sender_id:contacts[4].agent_id,sender_name:'TrustedLower',timestamp:1000},'g1');
  assert(chatBox.children[0].innerHTML.includes('class="who trusted"'),'chat sender uses trusted class for lowercase trust_level');
  assert(chatBox.children[0].innerHTML.includes('>Trusted</span>'),'chat badge stays Capitalised');

  const threadEl=makeEl('detail-content');
  ctx.renderThreadPanel(threadEl,{spaceId:'g1',parentMsg:{id:'m1',text:'hi',sender_id:contacts[3].agent_id,sender_name:'KnownLower',timestamp:1000}});
  assert(threadEl.innerHTML.includes('class="who known"'),'thread parent uses known class for lowercase trust_level');
  assert(threadEl.innerHTML.includes('>Known</span>'),'thread badge stays Capitalised');
  console.log('PASS gui_trust_level_filtering_and_display_are_case_insensitive');
})();
"#,
    );
}

#[test]
fn gui_check_new_machines_guards_overlapping_passes() {
    run_gui_node_behavior(
        "checkNewMachines overlap guard check",
        r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeEl(id=''){
  return {
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],
    classList:{add(){},remove(){},toggle(){},contains(){return false}},
    appendChild(c){this.children.push(c);return c},remove(){},focus(){},
    querySelector(){return null},querySelectorAll(){return []},addEventListener(){},
    setAttribute(){},getAttribute(){return null},removeAttribute(){},
  };
}
(async()=>{
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
  const store=new Map();
  const storage={getItem:k=>store.has(k)?store.get(k):null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)};
  const ctx=vm.createContext({
    console,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  const S=vm.runInContext('S',ctx);

  const c1={agent_id:'c1'.repeat(32),label:'Alice',trust_level:'known'};
  const c2={agent_id:'c2'.repeat(32),label:'Bob',trust_level:'trusted'};
  const c3={agent_id:'c3'.repeat(32),label:'Mallory',trust_level:'blocked'};
  S.set('contacts',[c1,c2,c3]);

  const calls=[];
  let releaseFirst=null;
  let gateFirst=true;
  let shouldReject=false;
  ctx.api=path=>{
    calls.push(path);
    if(shouldReject)return Promise.reject(new Error('transient'));
    if(gateFirst){
      gateFirst=false;
      return new Promise(resolve=>{releaseFirst=()=>resolve({machines:[{machine_id:'m1'}]})});
    }
    return Promise.resolve({machines:[{machine_id:'m2'}]});
  };

  const pass1=ctx.checkNewMachines();
  assert.equal(calls.length,1,'first pass starts and awaits first contact');
  const pass2=ctx.checkNewMachines();
  await pass2;
  assert.equal(calls.length,1,'overlapping call must not start a second pass');

  releaseFirst();
  await pass1;
  assert.deepEqual(
    calls,
    ['/contacts/'+c1.agent_id+'/machines','/contacts/'+c2.agent_id+'/machines'],
    'first pass completes once across non-blocked contacts only'
  );

  shouldReject=true;
  await assert.rejects(()=>ctx.checkNewMachines(),/transient/);
  shouldReject=false;

  calls.length=0;
  await ctx.checkNewMachines();
  assert.deepEqual(
    calls,
    ['/contacts/'+c1.agent_id+'/machines','/contacts/'+c2.agent_id+'/machines'],
    'subsequent pass runs again after completion and after rejected pass'
  );
  console.log('PASS gui_check_new_machines_guards_overlapping_passes');
})();
"#,
    );
}

#[test]
fn gui_check_new_machines_filters_bounds_and_avoids_redundant_writes() {
    run_gui_node_behavior(
        "checkNewMachines filtering, batching, and storage write check",
        r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeEl(id=''){
  return {
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],
    classList:{add(){},remove(){},toggle(){},contains(){return false}},
    appendChild(c){this.children.push(c);return c},remove(){},focus(){},
    querySelector(){return null},querySelectorAll(){return []},addEventListener(){},
    setAttribute(){},getAttribute(){return null},removeAttribute(){},
  };
}
(async()=>{
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
  const store=new Map();
  const knownWrites=[];
  const storage={
    getItem:k=>store.has(k)?store.get(k):null,
    setItem:(k,v)=>{
      if(k==='x0x_v2_known_machines')knownWrites.push(JSON.parse(v));
      store.set(k,String(v));
    },
    removeItem:k=>store.delete(k),
  };
  const ctx=vm.createContext({
    console,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  const S=vm.runInContext('S',ctx);
  const BATCH=vm.runInContext('MACHINE_POLL_BATCH_SIZE',ctx);
  assert(Number.isInteger(BATCH)&&BATCH>0&&BATCH<=25,'MACHINE_POLL_BATCH_SIZE is a small positive integer');

  const mkId=i=>i.toString(16).padStart(64,'0');
  const eligibleCount=BATCH*2+5;
  const contacts=[];
  const expectedEligible=[];
  for(let i=0;i<eligibleCount;i++){
    const id=mkId(i+1);
    const trust=['Known','known','Trusted','TRUSTED'][i%4];
    contacts.push({agent_id:id,label:'E'+i,trust_level:trust});
    expectedEligible.push(id);
  }
  // Interleave Unknown, Blocked, missing-trust, and missing-agent_id contacts.
  contacts.splice(2,0,{agent_id:mkId(9001),label:'U1',trust_level:'Unknown'});
  contacts.splice(7,0,{agent_id:mkId(9002),label:'U2',trust_level:'unknown'});
  contacts.splice(11,0,{agent_id:mkId(9003),label:'B1',trust_level:'Blocked'});
  contacts.splice(15,0,{agent_id:mkId(9004),label:'B2',trust_level:'blocked'});
  contacts.splice(20,0,{agent_id:mkId(9005),label:'MissingTrust'});
  contacts.splice(22,0,{label:'NoAgentId',trust_level:'Trusted'});
  S.set('contacts',contacts);

  const calls=[];
  const machineMap=new Map();
  ctx.api=async path=>{
    calls.push(path);
    const id=path.split('/')[2];
    return {machines:machineMap.get(id)||[]};
  };

  // Pass 1..3: bounded per-pass request count, skips Unknown/Blocked, rotates across all eligible contacts.
  const seenIds=new Set();
  for(let pass=0;pass<3;pass++){
    calls.length=0;
    await ctx.checkNewMachines();
    assert.equal(calls.length,BATCH,'pass '+(pass+1)+' polls at most MACHINE_POLL_BATCH_SIZE contacts');
    for(const path of calls){
      const id=path.split('/')[2];
      assert(expectedEligible.includes(id),'polled contact must be Known or Trusted: '+id);
      seenIds.add(id);
    }
  }
  assert.equal(seenIds.size,eligibleCount,'all eligible contacts are covered across rotating passes');
  assert.equal(knownWrites.length,0,'no localStorage write when no machines were added');

  // Shrink to 2 eligible contacts and test change-only persistence + new machine alert.
  const a1=mkId(101),a2=mkId(102);
  S.set('contacts',[
    {agent_id:a1,label:'Alice',trust_level:'Known'},
    {agent_id:a2,label:'Bob',trust_level:'Trusted'},
    {agent_id:mkId(103),label:'UnknownPeer',trust_level:'Unknown'},
    {agent_id:mkId(104),label:'BlockedPeer',trust_level:'Blocked'},
  ]);
  machineMap.set(a1,[{machine_id:'mach-1'}]);
  machineMap.set(a2,[]);
  calls.length=0;
  await ctx.checkNewMachines();
  assert.deepEqual(
    [...calls].sort(),
    ['/contacts/'+a1+'/machines','/contacts/'+a2+'/machines'].sort()
  );
  assert.equal(knownWrites.length,1,'writes localStorage once when a machine is first learned');
  assert.deepEqual(knownWrites[0][a1],['mach-1']);
  assert.equal(getEl('toasts').children.length,0,'first seen machine does not toast');

  // Re-poll with unchanged machines: must not rewrite localStorage.
  await ctx.checkNewMachines();
  assert.equal(knownWrites.length,1,'unchanged pass does not rewrite localStorage');

  // Add a second machine for Alice: triggers toast and writes localStorage once.
  machineMap.set(a1,[{machine_id:'mach-1'},{machine_id:'mach-2'}]);
  await ctx.checkNewMachines();
  assert.equal(knownWrites.length,2,'new machine triggers localStorage write');
  assert.deepEqual(knownWrites[1][a1],['mach-1','mach-2']);
  assert.equal(getEl('toasts').children.length,1,'second machine triggers warning toast');

  // Mid-batch error persists earlier contact progress and resumes at the failed contact.
  const a5=mkId(105);
  S.set('contacts',[
    {agent_id:a1,label:'Alice',trust_level:'Known'},
    {agent_id:a2,label:'Bob',trust_level:'Trusted'},
    {agent_id:a5,label:'Carol',trust_level:'Trusted'},
  ]);
  // Reset cursor by polling zero-eligible once.
  S.set('contacts',[]);
  await ctx.checkNewMachines();
  S.set('contacts',[
    {agent_id:a1,label:'Alice',trust_level:'Known'},
    {agent_id:a2,label:'Bob',trust_level:'Trusted'},
    {agent_id:a5,label:'Carol',trust_level:'Trusted'},
  ]);
  machineMap.set(a1,[{machine_id:'mach-1'},{machine_id:'mach-2'},{machine_id:'mach-3'}]);
  let failOn=a2;
  ctx.api=async path=>{
    calls.push(path);
    const id=path.split('/')[2];
    if(id===failOn)throw new Error('transient');
    return {machines:machineMap.get(id)||[]};
  };
  calls.length=0;
  await assert.rejects(()=>ctx.checkNewMachines(),/transient/);
  assert.deepEqual(calls,['/contacts/'+a1+'/machines','/contacts/'+a2+'/machines']);
  assert.equal(knownWrites.length,3,'earlier contact machine progress persisted even when later contact fails');
  failOn=null;
  calls.length=0;
  await ctx.checkNewMachines();
  assert.deepEqual(
    calls,
    ['/contacts/'+a2+'/machines','/contacts/'+a5+'/machines','/contacts/'+a1+'/machines'],
    'next pass resumes from the failed contact instead of skipping it'
  );

  // Zero eligible contacts: zero API calls, zero storage writes.
  S.set('contacts',[{agent_id:mkId(201),trust_level:'Unknown'},{agent_id:mkId(202),trust_level:'Blocked'}]);
  calls.length=0;
  await ctx.checkNewMachines();
  assert.equal(calls.length,0,'no API calls when only Unknown/Blocked contacts exist');
  assert.equal(knownWrites.length,3,'no storage write when zero eligible contacts exist');

  console.log('PASS gui_check_new_machines_filters_bounds_and_avoids_redundant_writes');
})();
"#,
    );
}

#[test]
fn gui_signed_public_structured_mentions_behavior() {
    let output = std::process::Command::new("node")
        .arg("-e")
        .arg(r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const mentionStart=html.indexOf('const MAX_MENTIONS=');
const mentionEnd=html.indexOf('function renderSidebar()',mentionStart);
assert(mentionStart>=0&&mentionEnd>mentionStart,'mention resolver section exists');
const sendStart=html.indexOf('async function sendSpaceChatSignedPublic(');
const sendEnd=html.indexOf('let signedPublicBackfillTimer=null;',sendStart);
assert(sendStart>=0&&sendEnd>sendStart,'sendSpaceChatSignedPublic exists');
const threadStart=html.indexOf('async function sendThreadReply(');
const threadEnd=html.indexOf('async function showAgentDetail(',threadStart);
assert(threadStart>=0&&threadEnd>threadStart,'sendThreadReply exists');
const source=html.slice(mentionStart,mentionEnd)+'\n'+html.slice(sendStart,sendEnd)+'\n'+html.slice(threadStart,threadEnd);

(async()=>{
  const SELF='00'.repeat(32);
  const A='aa'.repeat(32);
  const B='bb'.repeat(32);
  const C='cc'.repeat(32);
  const D='dd'.repeat(32);
  const ROOT='11'.repeat(32);
  const stateMap=new Map([
    ['agentId',SELF],
    ['view','space'],
    ['spaceId','g1'],
    ['threadId',ROOT],
    ['channel','general'],
  ]);
  const apiCalls=[];
  const toasts=[];
  const threadInput={value:'',focused:false,focus(){this.focused=true}};
  const membersResponses={};
  const ctx=vm.createContext({
    S:{get:k=>stateMap.get(k),set:(k,v)=>stateMap.set(k,v)},
    LS:{get:(_k,d)=>d,set(){}},
    currentSpaceConfidentiality:'signed_public',
    currentSpaceMembers:{},
    encSeg:s=>encodeURIComponent(String(s)),
    esc:s=>String(s),
    escJs:s=>String(s),
    short:s=>String(s).slice(0,8),
    isCanonicalMsgId:id=>typeof id==='string'&&/^[0-9a-f]{64}$/.test(id),
    clearQuote(){},
    signedPublicPoll(){},
    loadSignedPublicThreadReplies(){},
    sendTypingEvent(){},
    toast(msg,type){toasts.push({msg,type})},
    document:{
      getElementById(id){
        if(id==='thread-in')return threadInput;
        return null;
      },
    },
    async api(path,opt){
      if(path.endsWith('/members')){
        apiCalls.push({path,method:'GET'});
        return membersResponses[path]||{ok:true,members:[]};
      }
      const parsed=opt&&opt.body?JSON.parse(opt.body):null;
      apiCalls.push({path,method:opt&&opt.method||'GET',body:parsed});
      return {ok:true};
    },
  });
  vm.runInContext(source,ctx);

  function makeInp(val){return {value:val,focused:false,focus(){this.focused=true}}}
  function lastPost(){
    const posts=apiCalls.filter(c=>c.method==='POST');
    return posts[posts.length-1];
  }

  // (a) Message with @alice resolves to [A] and keeps body unchanged.
  ctx.currentSpaceMembers['g1']={[SELF]:'me',[A]:'alice',[C]:'carol'};
  await ctx.sendSpaceChatSignedPublic('g1','hey @alice please look',makeInp('hey @alice please look'));
  let post=lastPost();
  assert.equal(post.path,'/groups/g1/send');
  assert.equal(post.body.body,'hey @alice please look','body unchanged');
  assert.deepEqual(post.body.mentions,[A],'resolved @alice to [A]');
  assert.equal(toasts.length,0,'no toast for unambiguous mention');

  // (b) No mentions field when none resolve (plain text and unknown @name).
  await ctx.sendSpaceChatSignedPublic('g1','hello everyone',makeInp('hello everyone'));
  post=lastPost();
  assert.equal('mentions' in post.body,false,'omit mentions when no @ token');
  await ctx.sendSpaceChatSignedPublic('g1','hey @nobody and user@alice',makeInp('hey @nobody and user@alice'));
  post=lastPost();
  assert.equal('mentions' in post.body,false,'omit mentions for unknown name or email');
  assert.equal(toasts.length,0,'no toast for unknown name');

  // (c) Ambiguous duplicate names produce no mention for that token and show a toast.
  ctx.currentSpaceMembers['g1']={[SELF]:'me',[A]:'alice',[B]:'Alice',[C]:'carol'};
  await ctx.sendSpaceChatSignedPublic('g1','hey @alice please look',makeInp('hey @alice please look'));
  post=lastPost();
  assert.equal('mentions' in post.body,false,'no mention sent when only token is ambiguous');
  assert.equal(toasts.length,1,'ambiguity toast shown');
  assert(/ambiguous/i.test(toasts[0].msg),'toast explains ambiguity');

  toasts.length=0;
  await ctx.sendSpaceChatSignedPublic('g1','@alice and @carol',makeInp('@alice and @carol'));
  post=lastPost();
  assert.deepEqual(post.body.mentions,[C],'unambiguous @carol still sent while @alice skipped');
  assert.equal(toasts.length,1,'ambiguity toast shown for @alice');

  // (d) Explicit @<64-hex> works (case-insensitive, lowercased) even if not in display-name map.
  toasts.length=0;
  ctx.currentSpaceMembers['g1']={[SELF]:'me',[A]:'alice'};
  const upperD=D.toUpperCase();
  await ctx.sendSpaceChatSignedPublic('g1','ping @'+upperD+'.',makeInp('ping @'+upperD+'.'));
  post=lastPost();
  assert.deepEqual(post.body.mentions,[D],'explicit @<64-hex> resolves and lowercases');

  // (e) Thread reply includes mentions when resolved, omits when empty.
  threadInput.value='@alice check this thread';
  await ctx.sendThreadReply();
  post=lastPost();
  assert.equal(post.path,'/groups/g1/send');
  assert.equal(post.body.thread_root,ROOT,'thread_root preserved');
  assert.equal(post.body.body,'@alice check this thread','thread body unchanged');
  assert.deepEqual(post.body.mentions,[A],'thread reply includes resolved mentions');

  threadInput.value='plain thread reply';
  await ctx.sendThreadReply();
  post=lastPost();
  assert.equal(post.body.thread_root,ROOT,'thread_root preserved');
  assert.equal('mentions' in post.body,false,'thread reply omits mentions when empty');

  // (f) Sender itself is excluded by both display name and explicit 64-hex.
  await ctx.sendSpaceChatSignedPublic('g1','@me and @'+SELF+' and @alice',makeInp(''));
  post=lastPost();
  assert.deepEqual(post.body.mentions,[A],'self excluded from mentions');

  await ctx.sendSpaceChatSignedPublic('g1','@me @'+SELF,makeInp(''));
  post=lastPost();
  assert.equal('mentions' in post.body,false,'only-self mentions omit field');

  // (g) Duplicate tokens dedupe across case and name/hex aliases.
  await ctx.sendSpaceChatSignedPublic('g1','@alice @ALICE @alice. @'+A,makeInp(''));
  post=lastPost();
  assert.deepEqual(post.body.mentions,[A],'duplicate tokens deduped');

  // Cap at 20 and ignore non-64-hex roster keys.
  const manyText=Array.from({length:25},(_,i)=>'@'+(i+1).toString(16).padStart(64,'0')).join(' ');
  const capped=ctx.resolveMentions(manyText,{'not-hex':'bad',[A]:'alice'},SELF);
  assert.equal(capped.mentions.length,20,'mentions capped at 20');
  const badRoster=ctx.resolveMentions('@bad',{'not-hex':'bad'},SELF);
  assert.deepEqual(Array.from(badRoster.mentions),[],'invalid non-64-hex roster ids never emitted');

  // Lazy /groups/:id/members fallback when currentSpaceMembers[sid] is not loaded.
  membersResponses['/groups/g2/members']={ok:true,members:[{agent_id:A,display_name:'alice',state:'active'}]};
  await ctx.sendSpaceChatSignedPublic('g2','hi @alice',makeInp('hi @alice'));
  post=lastPost();
  assert.equal(post.path,'/groups/g2/send');
  assert.deepEqual(post.body.mentions,[A],'resolved via lazy /members fetch');

  console.log('ALL STRUCTURED MENTION CHECKS PASSED');
})();
"#)
        .env(
            "X0X_GUI_HTML_PATH",
            concat!(env!("CARGO_MANIFEST_DIR"), "/crates/x0x-gui/assets/x0x-gui.html"),
        )
        .output()
        .expect("Node is required for the offline GUI behavior check");
    assert!(
        output.status.success(),
        "Structured mentions GUI behavior check failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn gui_mention_autocomplete_round_trips_through_resolver() {
    let output = std::process::Command::new("node")
        .arg("-e")
        .arg(r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const mentionStart=html.indexOf('const MAX_MENTIONS=');
const mentionEnd=html.indexOf('function renderSidebar()',mentionStart);
assert(mentionStart>=0&&mentionEnd>mentionStart,'mention section exists');
const source=html.slice(mentionStart,mentionEnd);

const SELF='00'.repeat(32);
const A='aa'.repeat(32);
const B1='b1'.repeat(32);
const B2='b2'.repeat(32);
const C='cc'.repeat(32);
const D='dd'.repeat(32);

const stateMap=new Map([['agentId',SELF],['view','space'],['spaceId','g1']]);
const classes=new Set();
let acItems=[];
const acEl={
  _html:'',
  classList:{add:c=>classes.add(c),remove:c=>classes.delete(c),contains:c=>classes.has(c)},
  set innerHTML(v){
    this._html=v;
    acItems=[];
    const re=/<div class="ac-item([^"]*)"[^>]*data-token="([^"]*)"[^>]*><span class="ac-name">([^<]*)<\/span>/g;
    let m;
    while((m=re.exec(v))!==null){
      const itemClasses=new Set(m[1].trim().split(/\s+/).filter(Boolean));
      const token=m[2];
      const name=m[3];
      acItems.push({
        classList:{toggle:(c,on)=>on?itemClasses.add(c):itemClasses.delete(c)},
        getAttribute:a=>a==='data-token'?token:null,
        querySelector:sel=>sel==='.ac-name'?{textContent:name}:null,
      });
    }
  },
  get innerHTML(){return this._html},
  querySelectorAll:sel=>sel==='.ac-item'?acItems:[],
};
const chatIn={value:'',selectionStart:0,selectionEnd:0,focus(){}};

const ctx=vm.createContext({
  S:{get:k=>stateMap.get(k),set:(k,v)=>stateMap.set(k,v)},
  LS:{get:(_k,d)=>d,set(){}},
  currentSpaceMembers:{
    g1:{
      [SELF]:'me',
      [A]:'alice',
      [B1]:'bob',
      [B2]:'bob',
      [C]:'Alice Smith',
      [D]:'code-bot.1',
    },
  },
  esc:s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'),
  escJs:s=>String(s).replace(/\\/g,'\\\\').replace(/'/g,"\\'"),
  short:(s,n)=>String(s).slice(0,n||8),
  sendTypingEvent(){},
  document:{
    getElementById(id){
      if(id==='mention-ac')return acEl;
      if(id==='chat-in')return chatIn;
      return null;
    },
  },
});
vm.runInContext(source,ctx);

function typeAndPick(prefix,arrowDowns,key){
  chatIn.value=prefix;
  chatIn.selectionStart=chatIn.selectionEnd=prefix.length;
  ctx.onChatInput({target:chatIn});
  assert(classes.has('open'),'autocomplete opens for '+prefix);
  for(let i=0;i<arrowDowns;i++){
    let prevented=false;
    assert.equal(ctx.handleMentionKey({key:'ArrowDown',preventDefault(){prevented=true}}),true);
    assert(prevented);
  }
  let prevented=false;
  assert.equal(ctx.handleMentionKey({key:key||'Enter',preventDefault(){prevented=true}}),true);
  assert(prevented);
  assert(!classes.has('open'),'autocomplete closes after pick');
  return chatIn.value;
}

// Self is excluded from space autocomplete.
chatIn.value='@me';
chatIn.selectionStart=chatIn.selectionEnd=3;
ctx.onChatInput({target:chatIn});
assert(!classes.has('open'),'self is not offered in space autocomplete');

function resolved(text){
  const r=ctx.resolveMentions(text,ctx.currentSpaceMembers.g1,SELF);
  return {mentions:Array.from(r.mentions),ambiguous:Array.from(r.ambiguous)};
}

// 1. Unique simple name inserts @alice and round-trips to [A].
let text=typeAndPick('hey @ali',0,'Enter');
assert.equal(text,'hey @alice ');
assert.deepEqual(resolved(text),{mentions:[A],ambiguous:[]});

// 2. Dot/hyphen name stays open across '.'/'-' and round-trips to [D].
text=typeAndPick('check @code-bot.',0,'Tab');
assert.equal(text,'check @code-bot.1 ');
assert.deepEqual(resolved(text),{mentions:[D],ambiguous:[]});

// 3. Duplicate ambiguous names insert @<64-hex> and round-trip unambiguously to B1 and B2.
text=typeAndPick('ping @bo',0,'Enter');
assert.equal(text,'ping @'+B1+' ');
assert.deepEqual(resolved(text),{mentions:[B1],ambiguous:[]});

text=typeAndPick('ping @bo',1,'Enter');
assert.equal(text,'ping @'+B2+' ');
assert.deepEqual(resolved(text),{mentions:[B2],ambiguous:[]});

// 4. Display name with spaces inserts @<64-hex> and round-trips unambiguously to [C].
text=typeAndPick('hi @smith',0,'Enter');
assert.equal(text,'hi @'+C+' ');
assert.deepEqual(resolved(text),{mentions:[C],ambiguous:[]});

console.log('ALL MENTION AUTOCOMPLETE ROUND-TRIP CHECKS PASSED');
"#)
        .env(
            "X0X_GUI_HTML_PATH",
            concat!(env!("CARGO_MANIFEST_DIR"), "/crates/x0x-gui/assets/x0x-gui.html"),
        )
        .output()
        .expect("Node is required for the offline GUI behavior check");
    assert!(
        output.status.success(),
        "Mention autocomplete round-trip check failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn gui_dm_and_channel_history_hydration_handles_real_daemon_records() {
    run_gui_node_behavior(
        "DM and channel history hydration check",
        r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeClassList(){
  const s=new Set();
  return {add(...a){a.forEach(x=>s.add(x))},remove(...a){a.forEach(x=>s.delete(x))},toggle(){},contains(x){return s.has(x)}};
}
function makeEl(id=''){
  return {
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],classList:makeClassList(),
    appendChild(c){this.children.push(c);return c},remove(){},focus(){},
    querySelector(){return null},querySelectorAll(){return []},addEventListener(){},
    setAttribute(){},getAttribute(){return null},removeAttribute(){},
    scrollTop:0,scrollHeight:0,clientHeight:0,
  };
}
const b64Json=obj=>Buffer.from(JSON.stringify(obj),'utf8').toString('base64');
(async()=>{
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
  const store=new Map();
  const storage={getItem:k=>store.has(k)?store.get(k):null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)};
  const ctx=vm.createContext({
    console,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  const S=vm.runInContext('S',ctx);
  const LS=vm.runInContext('LS',ctx);
  const currentSpaceMembers=vm.runInContext('currentSpaceMembers',ctx);
  const dmHistory=vm.runInContext('dmHistory',ctx);
  const chatHistory=vm.runInContext('chatHistory',ctx);

  const ME='00'.repeat(32);
  const ALICE='aa'.repeat(32);
  const BOB='bb'.repeat(32);
  const MALLORY='cc'.repeat(32);
  const MLS_SID='11'.repeat(32);
  const STABLE_GID='22'.repeat(32);
  const PLAIN_SID='33'.repeat(32);
  const PLAIN_GID='44'.repeat(32);

  S.set('agentId',ME);
  S.set('groups',[
    {group_id:MLS_SID,name:'Encrypted',policy:{confidentiality:'mls_encrypted'}},
    {group_id:PLAIN_SID,name:'PlainTest',policy:{confidentiality:'mls_encrypted'}},
  ]);
  currentSpaceMembers[MLS_SID]={[ME]:'Me',[ALICE]:'Alice',[BOB]:'Bob',[MALLORY]:'Mallory'};
  currentSpaceMembers[PLAIN_SID]={[ME]:'Me',[ALICE]:'Alice'};
  ctx.renderSidebar=()=>{};
  ctx.toast=()=>{};

  const historyByScope=new Map();
  const decryptMap=new Map();
  ctx.api=async(path,opt)=>{
    if(path==='/groups/'+encodeURIComponent(MLS_SID)+'/state')return {ok:true,group_id:STABLE_GID};
    if(path==='/groups/'+encodeURIComponent(PLAIN_SID)+'/state')return {ok:true,group_id:PLAIN_GID};
    if(path.startsWith('/history?')){
      const u=new URL('http://local'+path);
      const scope=u.searchParams.get('scope');
      return {ok:true,records:historyByScope.get(scope)||[]};
    }
    if(path.endsWith('/secure/decrypt')){
      const body=JSON.parse(opt.body);
      const plain=decryptMap.get(body.ciphertext_b64);
      if(!plain)return {ok:false,_http_ok:false,_http_status:400,error:'unknown ciphertext'};
      return {ok:true,payload_b64:b64Json(plain)};
    }
    return {ok:true};
  };

  // --- 1. DM hydration, legacy adoption, repeated redelivery dedupe, scroll preservation ---
  const dmPayloadIn=b64Json({text:'hello from alice',sender_name:'Alice',ts:1000});
  const dmPayloadOut=b64Json({text:'reply to alice',sender_name:'Me',ts:1100});
  const dmPayloadPlain=Buffer.from('plain raw dm','utf8').toString('base64');
  // Pre-seed legacy localStorage entry (no msg_id, no pk) matching dmPayloadIn, plus scrolled-up DOM.
  dmHistory[ALICE]=[{text:'hello from alice',sender_name:'Alice',sender_id:ALICE,timestamp:1000,own:false}];
  S.set('view','dm');
  S.set('dmTarget',ALICE);
  const dmBox=getEl('dm-msgs');
  dmBox.scrollHeight=500;
  dmBox.clientHeight=200;
  dmBox.scrollTop=100;

  historyByScope.set('dm:'+ALICE,[
    {msg_id:'dm-3',direction:'Inbound',author_agent:ALICE,sent_at_ms:1200,payload:dmPayloadPlain},
    {msg_id:'dm-2',direction:'Outbound',author_agent:ME,sent_at_ms:1105,payload:dmPayloadOut},
    {msg_id:'dm-1',direction:'Inbound',author_agent:ALICE,sent_at_ms:1000,payload:dmPayloadIn},
  ]);

  await ctx.hydrateDm(ALICE);
  assert.equal(dmHistory[ALICE].length,3,'DM hydration merges legacy entry and adds 2 new records');
  assert.equal(dmHistory[ALICE][0].msg_id,'dm-1','legacy DM adopted history msg_id');
  assert.equal(dmHistory[ALICE][2].text,'plain raw dm','raw UTF-8 DM hydrated');
  assert.equal(dmBox.scrollTop,100,'DM scrollTop preserved when user was scrolled up');

  // Repeated live redeliveries for hydrated DM must all be absorbed without duplicates or unread bumps.
  S.set('view','dash');
  ctx.handleWsMsg({type:'direct_message',sender:ALICE,payload:dmPayloadIn,received_at:1000});
  ctx.handleWsMsg({type:'direct_message',sender:ALICE,payload:dmPayloadIn,received_at:1000});
  ctx.handleWsMsg({type:'direct_message',sender:ALICE,payload:dmPayloadIn,received_at:1000});
  assert.equal(dmHistory[ALICE].length,3,'repeated DM redeliveries do not duplicate');
  assert.equal(LS.get('unread_'+ALICE,0),0,'suppressed DM redeliveries do not bump unread');

  // --- 2. Channel hydration with real daemon record shapes ---
  const chanTopic=ctx.getChannelTopic(MLS_SID,'general');
  const legacyTopic='x0x.group.legacy0000000000.chat/general';
  vm.runInContext('spaceChatTopic='+JSON.stringify(legacyTopic),ctx);
  S.set('view','space');
  S.set('spaceApp','chat');
  S.set('spaceId',MLS_SID);
  S.set('channel','general');
  const chatBox=getEl('chat-msgs');
  chatBox.scrollHeight=600;
  chatBox.clientHeight=200;
  chatBox.scrollTop=120;

  // Seed one live decrypted message (author_agent will be null in group: /secure/decrypt row)
  // and one spoofed message from Mallory reusing Alice's id.
  chatHistory[MLS_SID+'_general']=[
    {id:'msg-live-dec',text:'live decrypted',sender_id:ALICE,sender_name:'Alice',timestamp:2050,own:false,channel:'general'},
    {id:'victim-id',text:'mallory spoof',sender_id:MALLORY,sender_name:'Mallory',timestamp:2600,own:false,channel:'general'},
  ];

  decryptMap.set('ct-topic-1',{id:'msg-topic-enc',text:'from encrypted topic',sender_name:'Bob',timestamp:2400,channel:'general'});
  decryptMap.set('ct-legacy-1',{id:'msg-legacy-enc',text:'from legacy topic',sender_name:'Bob',timestamp:2450,channel:'general'});
  decryptMap.set('ct-topic-own',{id:'msg-topic-own',text:'own via topic',timestamp:2500,channel:'general'});

  historyByScope.set('group:'+STABLE_GID,[
    // Non-chat records that must be ignored:
    {msg_id:'g-card',direction:'Inbound',author_agent:null,sent_at_ms:100,replace_key:'group-card:'+STABLE_GID,payload:b64Json({name:'Encrypted'})},
    {msg_id:'g-signed',direction:'Inbound',author_agent:ALICE,sent_at_ms:150,signed:true,payload:Buffer.from('signed').toString('base64')},
    {msg_id:'g-deleg',direction:'Inbound',author_agent:ALICE,sent_at_ms:160,content_type:'application/x0x-delegation+json',payload:b64Json({text:'ignore'})},
    // Other channel message (must not bleed into #general):
    {msg_id:'g-dev',direction:'Outbound',author_agent:null,sent_at_ms:2010,payload:b64Json({id:'msg-dev',text:'dev only',channel:'dev',timestamp:2010})},
    // Live-decrypted duplicate with author_agent: null (must attach hmid, not add Member (unverified)):
    {msg_id:'g-live-dup',direction:'Inbound',author_agent:null,sent_at_ms:2050,payload:b64Json({id:'msg-live-dec',text:'live decrypted',sender_id:ALICE,timestamp:2050,channel:'general'})},
    // Cold /secure/decrypt inbound row with author_agent: null (must render unverified):
    {msg_id:'g-cold-unverified',direction:'Inbound',author_agent:null,sent_at_ms:2075,payload:b64Json({id:'msg-cold-uv',text:'cold unverified',sender_id:ALICE,sender_name:'Spoofed',timestamp:2075,channel:'general'})},
    // /groups/:id/secure/send inbound wrapper (body + sender_daemon_id + sent_at_ms, no text):
    {msg_id:'g-sec-in',direction:'Inbound',author_agent:ALICE,sent_at_ms:2100,content_type:'application/x0x-secure-group-msg+json',payload:b64Json({version:1,content_type:'application/x0x-secure-group-msg+json',body:'agent secure inbound',mentions:[ME],sender_daemon_id:ALICE,sent_at_ms:2100})},
    // /groups/:id/secure/send outbound wrapper:
    {msg_id:'g-sec-out',direction:'Outbound',author_agent:null,sent_at_ms:2200,content_type:'text/plain',payload:b64Json({version:1,content_type:'application/x0x-secure-group-msg+json',body:'agent secure outbound',mentions:[],sender_daemon_id:ME,sent_at_ms:2200})},
    // GUI /secure/encrypt outbound record:
    {msg_id:'g-gui-out',direction:'Outbound',author_agent:null,sent_at_ms:2300,content_type:'text/plain',payload:b64Json({id:'msg-gui-out',text:'gui outbound',sender_id:ME,timestamp:2300,channel:'general'})},
    // Alice's real message sharing id='victim-id' with Mallory's spoofed copy:
    {msg_id:'g-victim',direction:'Inbound',author_agent:ALICE,sent_at_ms:2650,payload:b64Json({id:'victim-id',text:'alice real',sender_id:ALICE,timestamp:2650,channel:'general'})},
  ]);

  historyByScope.set('topic:'+chanTopic,[
    // Encrypted topic record:
    {msg_id:'t-enc-1',direction:'Inbound',author_agent:BOB,sent_at_ms:2400,payload:b64Json({v:1,enc:true,ciphertext_b64:'ct-topic-1',secret_epoch:1,nonce_b64:'n1'})},
    // Unencrypted plaintext topic record inside an encrypted space (must be rejected fail-closed):
    {msg_id:'t-unenc-spoof',direction:'Inbound',author_agent:MALLORY,sent_at_ms:2410,payload:b64Json({id:'msg-unenc-spoof',text:'unencrypted spoof',timestamp:2410,channel:'general'})},
    // Own message echoed back through record_topic_message (direction: Inbound, author_agent: ME):
    {msg_id:'t-own',direction:'Inbound',author_agent:ME,sent_at_ms:2500,payload:b64Json({v:1,enc:true,ciphertext_b64:'ct-topic-own',secret_epoch:1,nonce_b64:'n3'})},
  ]);

  historyByScope.set('topic:'+legacyTopic,[
    {msg_id:'t-legacy-1',direction:'Inbound',author_agent:BOB,sent_at_ms:2450,payload:b64Json({v:1,enc:true,ciphertext_b64:'ct-legacy-1',secret_epoch:1,nonce_b64:'n2'})},
  ]);

  await ctx.hydrateChannel(MLS_SID,'general');
  const msgs=chatHistory[MLS_SID+'_general'];
  const texts=msgs.map(m=>m.text);
  assert(!texts.includes('dev only'),'other channel excluded');
  assert(!texts.includes('unencrypted spoof'),'unencrypted topic frame rejected in encrypted space');
  assert(texts.includes('agent secure inbound'),'secure/send inbound wrapper hydrated');
  assert(texts.includes('agent secure outbound'),'secure/send outbound wrapper hydrated');
  assert(texts.includes('gui outbound'),'GUI /secure/encrypt outbound hydrated');
  assert(texts.includes('from encrypted topic'),'encrypted topic record decrypted and hydrated');
  assert(texts.includes('from legacy topic'),'legacy spaceChatTopic encrypted record hydrated');
  assert(texts.includes('own via topic'),'own topic record hydrated');
  assert(texts.includes('alice real'),'Alice real message not suppressed by Mallory spoofed id');
  assert.equal(msgs.filter(m=>m.id==='msg-live-dec').length,1,'live-decrypted message not duplicated as Member (unverified)');
  assert.equal(msgs.find(m=>m.id==='msg-live-dec').hmid,'g-live-dup','live-decrypted message adopted hmid');
  const coldUv=msgs.find(m=>m.id==='msg-cold-uv');
  assert.equal(coldUv.sender_name,'Member (unverified)','inbound without author_agent never resolves name');
  assert.equal(coldUv.unverified,true,'inbound without author_agent marked unverified');
  const secIn=msgs.find(m=>m.text==='agent secure inbound');
  assert.equal(secIn.sender_id,ALICE);
  assert.equal(secIn.sender_name,'Alice');
  assert.equal(secIn.unverified,false);
  const secOut=msgs.find(m=>m.text==='agent secure outbound');
  assert.equal(secOut.own,true);
  assert.equal(secOut.sender_id,ME);
  const topicOwn=msgs.find(m=>m.text==='own via topic');
  assert.equal(topicOwn.own,true,'topic Inbound with author_agent===me treated as own');
  assert.equal(chatBox.scrollTop,120,'channel scrollTop preserved when user was scrolled up');

  // --- 3. addChatMsg sender-scoped id dedupe ---
  ctx.addChatMsg(MLS_SID+'_general',{id:'race-id',text:'mallory first',sender_id:MALLORY,sender_name:'Mallory',timestamp:3000,own:false});
  ctx.addChatMsg(MLS_SID+'_general',{id:'race-id',text:'alice real live',sender_id:ALICE,sender_name:'Alice',timestamp:3001,own:false});
  assert.equal(msgs.filter(m=>m.id==='race-id').length,2,'addChatMsg dedupes on (sender_id, id), not id alone');

  // --- 4. Plain topic: record when space is non-encrypted ---
  const origIsEnc=ctx.isEncryptedSpace;
  ctx.isEncryptedSpace=sid=>sid!==PLAIN_SID;
  const plainTopic=ctx.getChannelTopic(PLAIN_SID,'general');
  historyByScope.set('topic:'+plainTopic,[
    {msg_id:'p-1',direction:'Inbound',author_agent:ALICE,sent_at_ms:4000,payload:b64Json({id:'plain-1',text:'plain topic hello',timestamp:4000,channel:'general'})},
  ]);
  await ctx.hydrateChannel(PLAIN_SID,'general');
  ctx.isEncryptedSpace=origIsEnc;
  const plainMsgs=chatHistory[PLAIN_SID+'_general'];
  assert.equal(plainMsgs.length,1,'plain topic record hydrated for non-encrypted space');
  assert.equal(plainMsgs[0].text,'plain topic hello');
  assert.equal(plainMsgs[0].sender_name,'Alice');

  console.log('PASS gui_dm_and_channel_history_hydration_handles_real_daemon_records');
})();
"#,
    );
}

#[test]
fn gui_has_show_parked_setting_toggle() {
    let html = x0x_gui::INDEX_HTML;
    assert!(
        html.contains(r#"id="set-show-parked""#),
        "Settings view must include the show_parked checkbox (id=set-show-parked)"
    );
    assert!(
        html.contains("isShowParked()"),
        "GUI must expose isShowParked()"
    );
    assert!(
        html.contains(r#"data-parked="1""#),
        "GUI sidebar must mark parked items with data-parked=\"1\""
    );
    assert!(
        html.contains("fetchDaemonStatus()"),
        "GUI startup must call fetchDaemonStatus()"
    );
}

#[test]
fn gui_parked_visibility_defaults_toggle_deep_links_and_status_failure() {
    run_gui_node_behavior(
        "parked visibility defaults, toggle, deep links, and /status failure",
        r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeClassList(){
  const s=new Set();
  return {
    add(...a){a.forEach(x=>s.add(x))},
    remove(...a){a.forEach(x=>s.delete(x))},
    toggle(x,f){if(f===undefined){if(s.has(x)){s.delete(x);return false}s.add(x);return true}if(f)s.add(x);else s.delete(x);return !!f},
    contains(x){return s.has(x)},
  };
}
function makeEl(id=''){
  return {
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],classList:makeClassList(),
    appendChild(c){this.children.push(c);return c},remove(){},focus(){},
    querySelector(){return null},querySelectorAll(){return []},addEventListener(){},
    setAttribute(){},getAttribute(){return null},removeAttribute(){},
    scrollTop:0,scrollHeight:0,
  };
}
(async()=>{
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
  const bodyEl=makeEl('body');
  const store=new Map();
  const storage={getItem:k=>store.has(k)?store.get(k):null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)};
  let nextStatus=null;
  const ctx=vm.createContext({
    console,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      body:bodyEl,
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  const S=vm.runInContext('S',ctx);

  const SID='aa'.repeat(16);
  ctx.api=async path=>{
    if(path==='/status')return nextStatus;
    if(path.startsWith('/groups/'))return {ok:true,group_id:SID,name:'Alpha',members:[],policy:{confidentiality:'mls_encrypted'}};
    if(path==='/mls/groups')return {ok:true,groups:[]};
    return {ok:true};
  };
  ctx.wsSub=()=>{};ctx.wsUnsub=()=>{};
  ctx.mountHome=()=>{};ctx.mountSpace=()=>{};ctx.mountMls=()=>{};ctx.mountAdmin=()=>{};ctx.mountSettings=()=>{};ctx.mountNetwork=()=>{};

  // 1. Default state: localStorage unset, S.showParked false -> launch surface.
  S.set('groups',[{group_id:SID,name:'Alpha'}]);
  S.set('view','space');
  S.set('spaceId',SID);
  S.set('spaceApp','chat');
  ctx.applyParkedVisibility();
  assert.equal(ctx.isShowParked(),false);
  assert.equal(bodyEl.classList.contains('show-parked'),false);

  ctx.renderSidebar();
  const sbSpaces=getEl('sb-spaces').innerHTML;
  assert(sbSpaces.includes('>general</span>'),'launch sidebar shows chat channels');
  assert(!sbSpaces.includes('Board'),'launch sidebar hides Board');
  assert(!sbSpaces.includes('Wiki'),'launch sidebar hides Wiki');

  const spaceHtml=ctx.renderSpace();
  assert(spaceHtml.includes('>Chat</button>'),'launch space shows Chat tab');
  for(const parked of ['Board','Files','Swarm','Feed','Wiki','Web','Scratch']){
    assert(!spaceHtml.includes('>'+parked+'</button>'),'launch space hides '+parked);
  }

  const netHtml=ctx.renderNetwork();
  assert(!netHtml.includes('refreshDiagExec'),'launch network hides Exec card');
  assert(!netHtml.includes('Discovered Machines'),'launch network hides Discovered Machines');

  const setHtml=ctx.renderSettings();
  assert(setHtml.includes('id="set-show-parked"'),'settings includes toggle');
  assert(!setHtml.includes('id="set-show-parked" checked'),'toggle unchecked by default');
  assert(!setHtml.includes('Symphony Daemon'),'launch settings hides Symphony Daemon');
  assert(!setHtml.includes('Cross-Machine Sync'),'launch settings hides Cross-Machine Sync');

  const aboutHtml=ctx.renderAbout();
  assert(!aboutHtml.includes('AI Swarms'),'launch about hides AI Swarms');
  assert(!aboutHtml.includes('voice and video calling'),'launch about hides WebRTC voice/video');

  // 2. Corrupt localStorage fails closed to launch surface.
  store.set('x0x_v2_show_parked','{bad');
  assert.equal(ctx.isShowParked(),false);
  store.set('x0x_v2_show_parked',JSON.stringify('garbage'));
  assert.equal(ctx.isShowParked(),false);
  store.delete('x0x_v2_show_parked');

  // 3. /status network failure & HTTP 500 fail closed without throwing, and matching show_parked=false avoids re-render.
  let sidebarCalls=0,viewCalls=0;
  const origRenderSidebar=ctx.renderSidebar,origRenderView=ctx.renderView;
  ctx.renderSidebar=()=>{sidebarCalls++;return origRenderSidebar();};
  ctx.renderView=()=>{viewCalls++;return origRenderView();};

  nextStatus=null;
  await ctx.fetchDaemonStatus();
  assert.equal(ctx.isShowParked(),false);
  nextStatus={ok:false,_http_status:500,error:'boom'};
  await ctx.fetchDaemonStatus();
  assert.equal(ctx.isShowParked(),false);
  for(const v of ['network','settings','space']){
    S.set('view',v);
    sidebarCalls=0;viewCalls=0;
    nextStatus={ok:true,show_parked:false};
    await ctx.fetchDaemonStatus();
    assert.equal(sidebarCalls,0,'no sidebar re-render when show_parked stays false on '+v);
    assert.equal(viewCalls,0,'no view re-render when show_parked stays false on '+v);
  }

  // 4. Daemon /status with show_parked: true transitions false -> true and re-renders once when localStorage is unset.
  S.set('view','space');
  sidebarCalls=0;viewCalls=0;
  nextStatus={ok:true,show_parked:true};
  await ctx.fetchDaemonStatus();
  assert.equal(ctx.isShowParked(),true);
  assert.equal(bodyEl.classList.contains('show-parked'),true);
  assert.equal(sidebarCalls,1,'sidebar re-renders once on false -> true');
  assert.equal(viewCalls,1,'view re-renders once on false -> true');
  assert(getEl('sb-spaces').innerHTML.includes('Board'),'daemon show_parked=true reveals sidebar Board');
  const fullSpaceHtml=ctx.renderSpace();
  for(const tab of ['Chat','Board','Files','Swarm','Feed','Wiki','Web','Scratch']){
    assert(fullSpaceHtml.includes('>'+tab+'</button>'),'daemon show_parked=true shows '+tab);
  }
  const fullNet=ctx.renderNetwork();
  assert(fullNet.includes('refreshDiagExec'),'daemon show_parked=true shows Exec');
  assert(fullNet.includes('Discovered Machines'),'daemon show_parked=true shows Discovered Machines');
  const fullSet=ctx.renderSettings();
  assert(fullSet.includes('id="set-show-parked" checked'));
  assert(fullSet.includes('Symphony Daemon'));
  assert(fullSet.includes('Cross-Machine Sync'));
  const fullAbout=ctx.renderAbout();
  assert(fullAbout.includes('AI Swarms'));
  assert(fullAbout.includes('voice and video calling'));

  // 5. Explicit user toggle overrides daemon status and persists without re-rendering on mismatched /status.
  ctx.setShowParked(false);
  assert.equal(ctx.isShowParked(),false);
  assert.equal(store.get('x0x_v2_show_parked'),'false');
  assert.equal(bodyEl.classList.contains('show-parked'),false);
  S.set('view','settings');
  sidebarCalls=0;viewCalls=0;
  nextStatus={ok:true,show_parked:true};
  await ctx.fetchDaemonStatus();
  assert.equal(ctx.isShowParked(),false);
  assert.equal(sidebarCalls,0,'localStorage override prevents sidebar re-render on /status');
  assert.equal(viewCalls,0,'localStorage override prevents view re-render on /status');

  // 6. Deep links still render even with toggle off.
  ctx.navigate('mls');
  assert.equal(S.get('view'),'mls');
  assert(getEl('view-container').innerHTML.includes('Encrypted Groups (MLS)'));
  ctx.navigate('admin');
  assert.equal(S.get('view'),'admin');
  assert(getEl('view-container').innerHTML.includes('Admin'));
  ctx.navigateSpace(SID,'board');
  assert.equal(S.get('view'),'space');
  assert.equal(S.get('spaceApp'),'board');

  ctx.setShowParked(true);
  assert.equal(ctx.isShowParked(),true);
  assert.equal(store.get('x0x_v2_show_parked'),'true');

  // 7. In-memory fallback works if localStorage throws.
  ctx.renderSidebar=origRenderSidebar;
  ctx.renderView=origRenderView;
  storage.getItem=()=>{throw new Error('storage disabled');};
  storage.setItem=()=>{throw new Error('storage disabled');};
  ctx.setShowParked(false);
  assert.equal(ctx.isShowParked(),false);
  ctx.setShowParked(true);
  assert.equal(ctx.isShowParked(),true);
  console.log('PASS gui_parked_visibility_defaults_toggle_deep_links_and_status_failure');
})();
"#,
    );
}

/// Regression test for #2388: outbound DMs record and display delivery state
/// (`sending`, `queued`, `delivered`, `ack_unknown`, `expired`, `failed`)
/// across `sendDm()`, `hydrateDm()` reconciliation, `localStorage` persistence,
/// legacy back-compat, and `pollAll()` refresh.
#[test]
fn gui_dm_delivery_state_tracks_send_hydration_and_polling() {
    run_gui_node_behavior(
        "gui_dm_delivery_state_tracks_send_hydration_and_polling",
        r#"
(async () => {
  const vm=require('node:vm');
  const assert=require('node:assert/strict');
  const fs=require('node:fs');
  const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
  const m=html.match(/<script>([\s\S]*?)<\/script>/);
  assert(m,'GUI HTML must contain an inline <script>');
  const script=m[1].split('// Apply theme on startup')[0];

  const storage=new Map();
  const makeEl=()=>({
    innerHTML:'',value:'',checked:false,textContent:'',className:'',style:{},
    scrollTop:0,scrollHeight:0,clientHeight:0,children:[],
    appendChild(c){this.children.push(c);this.innerHTML+=(c.innerHTML||'');return c;},
    focus(){},addEventListener(){},removeEventListener(){},querySelector:()=>null,querySelectorAll:()=>[],
    setAttribute(){},getAttribute:()=>null,classList:{add(){},remove(){},toggle(){},contains:()=>false},
  });
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl());return els.get(id);};
  const ctx=vm.createContext({
    console,crypto,setTimeout,clearTimeout,setInterval:()=>0,clearInterval(){},
    URL,URLSearchParams,TextEncoder,TextDecoder,Uint8Array,ArrayBuffer,
    localStorage:{
      getItem:k=>storage.has(k)?storage.get(k):null,
      setItem:(k,v)=>storage.set(k,String(v)),
      removeItem:k=>storage.delete(k),
    },
    sessionStorage:{getItem:()=>null,setItem(){},removeItem(){}},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:''},
    history:{replaceState(){}},
    navigator:{clipboard:{writeText:async()=>{}}},
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    matchMedia:()=>({matches:false,addEventListener(){}}),addEventListener(){},
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);

  const S=vm.runInContext('S',ctx);
  const LS=vm.runInContext('LS',ctx);
  const dmHistory=vm.runInContext('dmHistory',ctx);
  const ME='00'.repeat(32);
  const ALICE='aa'.repeat(32);
  S.set('agentId',ME);
  S.set('view','dm');
  S.set('dmTarget',ALICE);
  ctx.renderSidebar=()=>{};
  const toasts=[];
  ctx.toast=(msg,kind)=>toasts.push({msg,kind});

  const dmBox=getEl('dm-msgs');
  const dmIn=getEl('dm-in');

  // Legacy entry without state + inbound message must render cleanly with no dm-state badge.
  dmHistory[ALICE]=[
    {text:'legacy outbound',sender_name:'Me',sender_id:ME,timestamp:900,own:true},
    {text:'hello from alice',sender_name:'Alice',sender_id:ALICE,timestamp:950,own:false},
  ];
  ctx.rerenderDmIfActive(ALICE);
  assert(!dmBox.innerHTML.includes('data-delivery-state'),'legacy and inbound bubbles must not show delivery state');

  // Space channel own bubble must not show DM delivery state even if state is set.
  const spaceBox=makeEl();
  ctx.appendChatMsg(spaceBox,{text:'in space',sender_name:'Me',sender_id:ME,timestamp:960,own:true,state:'queued'},'space-1');
  assert(!spaceBox.innerHTML.includes('data-delivery-state'),'space messages must not render DM delivery state');

  let nextSendHandler=null;
  let historyCalls=0;
  let historyRows=[];
  ctx.api=async(path,opt)=>{
    if(path==='/direct/send')return nextSendHandler(JSON.parse(opt.body));
    if(path.startsWith('/history?')){historyCalls++;return {ok:true,records:historyRows};}
    return {ok:true};
  };

  // 1. Queued send: shows 'sending' in flight, then transitions to 'queued' on 202.
  let resolveQueued;
  const queuedPromise=new Promise(r=>{resolveQueued=r;});
  let sentQueuedPayload=null;
  nextSendHandler=body=>{sentQueuedPayload=body.payload;return queuedPromise;};
  dmIn.value='offline hello';
  const send1=ctx.sendDm();
  const qMsg=dmHistory[ALICE].find(x=>x.text==='offline hello');
  assert.equal(qMsg.state,'sending','in-flight DM starts in sending state');
  assert(dmBox.innerHTML.includes('data-delivery-state="sending"'),'DOM renders sending badge in flight');
  resolveQueued({ok:true,outcome:'queued',logical_id:'log-1',request_id:'req-1'});
  await send1;
  assert.equal(qMsg.state,'queued','202 outcome=queued transitions bubble to queued');
  assert.equal(qMsg.logical_id,'log-1');
  assert.equal(qMsg.request_id,'req-1');
  assert(dmBox.innerHTML.includes('data-delivery-state="queued"'),'DOM renders queued badge');
  assert.equal(LS.get('dm_'+ALICE,[]).find(x=>x.text==='offline hello').state,'queued','localStorage persists queued state');

  // 2. Synchronous 200 OK send transitions directly to 'delivered'.
  nextSendHandler=async()=>({ok:true,request_id:'req-2'});
  dmIn.value='sync hello';
  await ctx.sendDm();
  const dMsg=dmHistory[ALICE].find(x=>x.text==='sync hello');
  assert.equal(dMsg.state,'delivered','200 OK send transitions to delivered');
  assert(dmBox.innerHTML.includes('data-delivery-state="delivered"'),'DOM renders delivered badge');

  // 3. Error response marks bubble 'failed' with escaped state_error tooltip.
  nextSendHandler=async()=>({_http_ok:false,ok:false,error:'peer <unreachable>'});
  dmIn.value='bad hello';
  await ctx.sendDm();
  const fMsg=dmHistory[ALICE].find(x=>x.text==='bad hello');
  assert.equal(fMsg.state,'failed','error response transitions bubble to failed');
  assert(dmBox.innerHTML.includes('data-delivery-state="failed"'),'DOM renders failed badge');
  assert(dmBox.innerHTML.includes('peer &lt;unreachable&gt;'),'state_error tooltip is HTML-escaped');

  // 4. Thrown transport error also marks bubble 'failed' instead of sticking in 'sending'.
  nextSendHandler=async()=>{throw new Error('socket reset');};
  dmIn.value='throw hello';
  await ctx.sendDm();
  assert.equal(dmHistory[ALICE].find(x=>x.text==='throw hello').state,'failed','thrown fetch transitions to failed');

  // 5. hydrateDm reconciles pending -> queued, then updates already-hydrated msg_id to delivered,
  //    and never regresses delivered back to queued.
  const expPayload=Buffer.from(JSON.stringify({text:'will expire',sender_name:'Me',ts:2000})).toString('base64');
  const unkPayload=Buffer.from(JSON.stringify({text:'ack unk',sender_name:'Me',ts:2100})).toString('base64');
  historyRows=[
    {msg_id:'m-unk',direction:'Outbound',author_agent:ME,sent_at_ms:2100,payload:unkPayload,delivery_state:'ack_unknown'},
    {msg_id:'m-exp',direction:'Outbound',author_agent:ME,sent_at_ms:2000,payload:expPayload,delivery_state:'pending'},
    {msg_id:'m-q1',direction:'Outbound',author_agent:ME,sent_at_ms:qMsg.timestamp,payload:sentQueuedPayload,delivery_state:'pending'},
  ];
  await ctx.hydrateDm(ALICE);
  assert.equal(qMsg.msg_id,'m-q1','queued DM adopted history msg_id');
  assert.equal(qMsg.state,'queued','pending history state maps cleanly to queued');
  assert.equal(dmHistory[ALICE].find(x=>x.msg_id==='m-exp').state,'queued');
  assert.equal(dmHistory[ALICE].find(x=>x.msg_id==='m-unk').state,'ack_unknown');
  assert(dmBox.innerHTML.includes('data-delivery-state="ack_unknown"'),'DOM renders ack_unknown badge');

  // 6. pollAll refreshes the open DM view and updates unsettled messages to delivered/expired.
  historyCalls=0;
  historyRows=[
    {msg_id:'m-unk',direction:'Outbound',author_agent:ME,sent_at_ms:2100,payload:unkPayload,delivery_state:'delivered'},
    {msg_id:'m-exp',direction:'Outbound',author_agent:ME,sent_at_ms:2000,payload:expPayload,delivery_state:'expired'},
    {msg_id:'m-q1',direction:'Outbound',author_agent:ME,sent_at_ms:qMsg.timestamp,payload:sentQueuedPayload,delivery_state:'delivered'},
  ];
  await ctx.pollAll();
  // Allow the unawaited hydrateDm inside pollAll to finish.
  await new Promise(r=>setTimeout(r,20));
  assert.equal(historyCalls,1,'pollAll refreshes /history when unsettled DMs exist');
  assert.equal(qMsg.state,'delivered','hydrated queued DM updated to delivered in place');
  assert.equal(dmHistory[ALICE].find(x=>x.msg_id==='m-exp').state,'expired','hydrated queued DM updated to expired in place');
  assert.equal(dmHistory[ALICE].find(x=>x.msg_id==='m-unk').state,'delivered','ack_unknown updated to delivered');
  assert(dmBox.innerHTML.includes('data-delivery-state="expired"'),'DOM renders expired badge');

  // Stale pending row must never regress delivered back to queued.
  historyRows=[
    {msg_id:'m-q1',direction:'Outbound',author_agent:ME,sent_at_ms:qMsg.timestamp,payload:sentQueuedPayload,delivery_state:'pending'},
  ];
  await ctx.hydrateDm(ALICE);
  assert.equal(qMsg.state,'delivered','delivered state must not regress to queued on stale read');

  // Stale pending row must never regress expired or ack_unknown back to queued.
  const unk2Payload=Buffer.from(JSON.stringify({text:'ack unk 2',sender_name:'Me',ts:2200})).toString('base64');
  historyRows=[
    {msg_id:'m-unk2',direction:'Outbound',author_agent:ME,sent_at_ms:2200,payload:unk2Payload,delivery_state:'ack_unknown'},
  ];
  await ctx.hydrateDm(ALICE);
  historyRows=[
    {msg_id:'m-exp',direction:'Outbound',author_agent:ME,sent_at_ms:2000,payload:expPayload,delivery_state:'pending'},
    {msg_id:'m-unk2',direction:'Outbound',author_agent:ME,sent_at_ms:2200,payload:unk2Payload,delivery_state:'pending'},
  ];
  await ctx.hydrateDm(ALICE);
  assert.equal(dmHistory[ALICE].find(x=>x.msg_id==='m-exp').state,'expired','expired must not regress to queued on stale read');
  assert.equal(dmHistory[ALICE].find(x=>x.msg_id==='m-unk2').state,'ack_unknown','ack_unknown must not regress to queued on stale read');
  historyRows=[{msg_id:'m-unk2',direction:'Outbound',author_agent:ME,sent_at_ms:2200,payload:unk2Payload,delivery_state:'delivered'}];
  await ctx.hydrateDm(ALICE);

  // In-flight send error must not clobber a message that hydrateDm already moved to queued.
  let resolveErrSend,errPayload;
  const errPromise=new Promise(r=>{resolveErrSend=r;});
  nextSendHandler=body=>{errPayload=body.payload;return errPromise;};
  dmIn.value='race error';
  const raceSend=ctx.sendDm();
  const raceMsg=dmHistory[ALICE].find(x=>x.text==='race error');
  historyRows=[{msg_id:'m-race',direction:'Outbound',author_agent:ME,sent_at_ms:raceMsg.timestamp,payload:errPayload,delivery_state:'pending'}];
  await ctx.hydrateDm(ALICE);
  assert.equal(raceMsg.state,'queued','hydrate moved in-flight row to queued');
  resolveErrSend({_http_ok:false,ok:false,error:'timeout'});
  await raceSend;
  assert.equal(raceMsg.state,'queued','late send error must not clobber queued to failed');
  historyRows=[{msg_id:'m-race',direction:'Outbound',author_agent:ME,sent_at_ms:raceMsg.timestamp,payload:errPayload,delivery_state:'delivered'}];
  await ctx.hydrateDm(ALICE);

  // In-flight send error must not clobber a message that hydrateDm already moved to ack_unknown,
  // and pollAll must continue polling /history so a late ACK settles it to delivered.
  let resolveAckErrSend,ackErrPayload;
  const ackErrPromise=new Promise(r=>{resolveAckErrSend=r;});
  nextSendHandler=body=>{ackErrPayload=body.payload;return ackErrPromise;};
  dmIn.value='race ack_unknown error';
  const raceAckSend=ctx.sendDm();
  const raceAckMsg=dmHistory[ALICE].find(x=>x.text==='race ack_unknown error');
  historyRows=[{msg_id:'m-race-ack',direction:'Outbound',author_agent:ME,sent_at_ms:raceAckMsg.timestamp,payload:ackErrPayload,delivery_state:'ack_unknown'}];
  await ctx.hydrateDm(ALICE);
  assert.equal(raceAckMsg.msg_id,'m-race-ack','hydrate adopted msg_id for in-flight ack_unknown row');
  assert.equal(raceAckMsg.state,'ack_unknown','hydrate moved in-flight row to ack_unknown');
  resolveAckErrSend({_http_ok:false,ok:false,error:'proxy reset'});
  await raceAckSend;
  assert.equal(raceAckMsg.state,'ack_unknown','late send error must not clobber ack_unknown to failed');
  historyCalls=0;
  historyRows=[{msg_id:'m-race-ack',direction:'Outbound',author_agent:ME,sent_at_ms:raceAckMsg.timestamp,payload:ackErrPayload,delivery_state:'delivered'}];
  await ctx.pollAll();
  await new Promise(r=>setTimeout(r,20));
  assert.equal(historyCalls,1,'pollAll keeps polling /history while ack_unknown is unsettled');
  assert.equal(raceAckMsg.state,'delivered','ack_unknown recovers to delivered after late send error');

  // Recent unmatched failed send heals via pollAll when daemon actually persisted it.
  let healPayload;
  nextSendHandler=async body=>{healPayload=body.payload;return {_http_ok:false,ok:false,error:'gateway timeout'};};
  dmIn.value='heal me';
  await ctx.sendDm();
  const healMsg=dmHistory[ALICE].find(x=>x.text==='heal me');
  assert.equal(healMsg.state,'failed');
  historyCalls=0;
  historyRows=[{msg_id:'m-heal',direction:'Outbound',author_agent:ME,sent_at_ms:healMsg.timestamp,payload:healPayload,delivery_state:'delivered'}];
  await ctx.pollAll();
  await new Promise(r=>setTimeout(r,20));
  assert.equal(historyCalls,1,'pollAll checks /history for recent unmatched failed send');
  assert.equal(healMsg.state,'delivered','false failed send recovered to delivered from /history');

  // Orphaned pre-reload sending entry (not in dmSendingInFlight and absent from /history) fails cleanly.
  dmHistory[ALICE].push({text:'orphan reload',sender_name:'Me',sender_id:ME,timestamp:100,own:true,state:'sending'});
  historyRows=[];
  await ctx.hydrateDm(ALICE);
  assert.equal(dmHistory[ALICE].find(x=>x.text==='orphan reload').state,'failed','orphaned pre-reload sending transitions to failed');

  // Age out unmatched client-only failed sends (>60s) and verify pollAll still hydrates the open DM once.
  dmHistory[ALICE].forEach(x=>{if(x.state==='failed'&&!x.msg_id)x.timestamp=100;});
  historyCalls=0;
  await ctx.pollAll();
  await new Promise(r=>setTimeout(r,20));
  assert.equal(historyCalls,1,'catch-up reads /history even when all outbound DMs are settled');

  // Durable 504: HTTP error carrying outcome 'ack_unknown' is unconfirmed, not failed.
  nextSendHandler=async()=>({_http_ok:false,_http_status:504,ok:false,error:'timeout',outcome:'ack_unknown',logical_id:'log-504'});
  dmIn.value='timed out';
  await ctx.sendDm();
  const tMsg=dmHistory[ALICE].find(x=>x.text==='timed out');
  assert.equal(tMsg.state,'ack_unknown','durable 504 outcome=ack_unknown shows unconfirmed, not failed');
  assert.equal(tMsg.logical_id,'log-504','durable 504 keeps logical_id');
  assert(dmBox.innerHTML.includes('data-delivery-state="ack_unknown"'),'DOM renders ack_unknown badge for durable 504');
  assert(toasts.some(x=>x.kind==='warning'&&x.msg.startsWith('Delivery unconfirmed')),'durable 504 toasts unconfirmed');
  // History can still settle an unconfirmed send to delivered.
  historyRows=[{msg_id:'m-504',direction:'Outbound',author_agent:ME,sent_at_ms:tMsg.timestamp,payload:tMsg.pk?undefined:undefined,delivery_state:'delivered'}];
  tMsg.msg_id='m-504';
  await ctx.hydrateDm(ALICE);
  assert.equal(tMsg.state,'delivered','ack_unknown from durable 504 later settles to delivered');

  // Raw 'pending' stored on a bubble is treated as queued by the transition rules.
  assert.equal(vm.runInContext("dmStateAllows('pending','delivered',true)",ctx),true,'raw pending behaves as queued');
  assert.equal(vm.runInContext("dmStateAllows('pending','queued',true)",ctx),false,'pending and queued are the same state');
  assert.equal(vm.runInContext("dmStateAllows('ack_unknown','failed',false)",ctx),false,'client send error cannot clobber ack_unknown to failed');
  assert.equal(vm.runInContext("dmStateAllows('ack_unknown','failed',true)",ctx),true,'history authority can move ack_unknown to failed');

  console.log('PASS gui_dm_delivery_state_tracks_send_hydration_and_polling');
})();
"#,
    );
}

/// Event types the daemon sends on `broadcast_tx`, read from the non-test part
/// of `src/server/**/*.rs`.
fn daemon_broadcast_event_types() -> std::collections::BTreeSet<String> {
    const MARKERS: [&str; 3] = [
        "_EVENT: &str = \"",
        "const EVENT: &'static str = \"",
        "event_type: \"",
    ];
    let mut names = std::collections::BTreeSet::new();
    let mut dirs = vec![std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/server"
    ))];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("read daemon source directory") {
            let path = entry.expect("daemon source entry").path();
            let file = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if file.contains("test") || file == "w3h" {
                continue;
            }
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            if !file.ends_with(".rs") {
                continue;
            }
            let source = std::fs::read_to_string(&path).expect("read daemon source file");
            let production = source
                .find("mod tests {")
                .map_or(source.as_str(), |end| &source[..end]);
            for marker in MARKERS {
                for (at, _) in production.match_indices(marker) {
                    let rest = &production[at + marker.len()..];
                    if let Some(end) = rest.find('"') {
                        names.insert(rest[..end].to_string());
                    }
                }
            }
        }
    }
    names
}

/// Regression and behavior test for push-driven GUI refreshes replacing the
/// five removed `setInterval` polling loops.
#[test]
fn gui_push_events_replace_setinterval_polling() {
    let html = x0x_gui::INDEX_HTML;
    let mut intervals = Vec::new();
    let mut rest = html;
    while let Some(pos) = rest.find("setInterval(") {
        let slice = &rest[pos..];
        let end = slice.find(')').map(|i| i + 1).unwrap_or(slice.len());
        intervals.push(&slice[..end]);
        rest = &slice[end..];
    }
    assert_eq!(
        intervals,
        vec![
            "setInterval(renderTypingIndicator,1000)",
            "setInterval(maybeRefreshSession,30000)",
        ],
        "GUI must keep only the typing indicator animation and local session-clock timers, got: {intervals:?}"
    );
    assert!(
        !html.contains("signedPublicPollTimer"),
        "signedPublicPollTimer must be removed"
    );
    assert!(
        !html.contains("nagDiscover.pollTimer"),
        "nagDiscover.pollTimer must be removed"
    );
    assert!(
        !html.contains("DM_FOLLOW_UP") && !html.contains("group.public_message"),
        "the DM re-read chain and the group.public_message listener must stay removed"
    );

    let daemon_events = daemon_broadcast_event_types();
    for expected in [
        "direct_send.expired",
        "file:offer",
        "group.join_request",
        "kv:changed",
        "status",
        "system.health_verdict",
        "task:changed",
    ] {
        assert!(
            daemon_events.contains(expected),
            "daemon event scan missed {expected}: {daemon_events:?}"
        );
    }
    let daemon_events = serde_json::to_string(&daemon_events).expect("event names serialize");
    let script = format!("const DAEMON_EVENTS={daemon_events};\n")
        + r#"
(async () => {
  const vm=require('node:vm');
  const assert=require('node:assert/strict');
  const fs=require('node:fs');
  const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
  const m=html.match(/<script>([\s\S]*?)<\/script>/);
  assert(m,'GUI HTML must contain an inline <script>');
  const script=m[1].split('// Apply theme on startup')[0];

  let now=100000;
  class FakeDate extends Date{
    constructor(...args){super(...(args.length?args:[now]));}
    static now(){return now;}
  }
  let nextTimerId=1;
  const timers=new Map();
  const fakeSetTimeout=(fn,ms)=>{const d=Math.max(0,Number(ms)||0);const id=nextTimerId++;timers.set(id,{fn,ms:d,dueAt:now+d});return id;};
  const fakeClearTimeout=id=>{timers.delete(id);};
  const advanceTo=targetMs=>{
    while(true){
      let nextId=null,nextTimer=null;
      for(const [id,t] of timers.entries()){
        if(t.dueAt<=targetMs&&(!nextTimer||t.dueAt<nextTimer.dueAt||(t.dueAt===nextTimer.dueAt&&id<nextId))){
          nextId=id;nextTimer=t;
        }
      }
      if(!nextTimer)break;
      now=Math.max(now,nextTimer.dueAt);
      timers.delete(nextId);
      nextTimer.fn();
    }
    now=Math.max(now,targetMs);
  };
  const flushTimers=()=>{
    const entries=[...timers.entries()];
    timers.clear();
    for(const [,t] of entries){
      now=Math.max(now,t.dueAt);
      t.fn();
    }
  };

  const storage=new Map();
  const makeEl=()=>({
    innerHTML:'',value:'',checked:false,textContent:'',className:'',style:{},
    scrollTop:0,scrollHeight:0,clientHeight:0,children:[],
    get lastChild(){return this.children[this.children.length-1]||null;},
    appendChild(c){this.children.push(c);return c;},
    prepend(c){this.children.unshift(c);return c;},
    removeChild(c){const i=this.children.indexOf(c);if(i>=0)this.children.splice(i,1);return c;},
    focus(){},addEventListener(){},removeEventListener(){},querySelector:()=>null,querySelectorAll:()=>[],
    setAttribute(){},getAttribute:()=>null,classList:{add(){},remove(){},toggle(){},contains:()=>false},
  });
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl());return els.get(id);};

  const sockets=[];
  let throwNextWs=false;
  function FakeWebSocket(url){
    if(throwNextWs){throwNextWs=false;throw new Error('connect refused');}
    this.url=url;
    this.readyState=1;
    this.sent=[];
    this.closed=false;
    this.send=data=>this.sent.push(data);
    this.close=()=>{this.closed=true;this.readyState=3;};
    sockets.push(this);
  }

  const eventSources=[];
  function FakeEventSource(url){
    this.url=url;
    this.closed=false;
    this.listeners=new Map();
    this.onerror=null;
    this.onopen=null;
    this.triggerOpen=()=>{if(this.onopen)this.onopen({});};
    this.addEventListener=(name,fn)=>{
      if(!this.listeners.has(name))this.listeners.set(name,[]);
      this.listeners.get(name).push(fn);
    };
    this.emit=(name,ev)=>{
      for(const fn of (this.listeners.get(name)||[]))fn(ev);
    };
    this.triggerError=()=>{if(this.onerror)this.onerror({});};
    this.close=()=>{this.closed=true;};
    eventSources.push(this);
  }

  const flushMicrotasks=async(ticks=8)=>{
    for(let i=0;i<ticks;i++)await Promise.resolve();
  };

  const registeredIntervals=[];
  const ctx=vm.createContext({
    console,crypto,
    Date:FakeDate,
    setTimeout:fakeSetTimeout,
    clearTimeout:fakeClearTimeout,
    setInterval:(fn,ms)=>{registeredIntervals.push([fn,ms]);return registeredIntervals.length;},
    clearInterval(){},
    URL,URLSearchParams,TextEncoder,TextDecoder,Uint8Array,ArrayBuffer,
    localStorage:{
      getItem:k=>storage.has(k)?storage.get(k):null,
      setItem:(k,v)=>storage.set(k,String(v)),
      removeItem:k=>storage.delete(k),
    },
    sessionStorage:{getItem:()=>null,setItem(){},removeItem(){}},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:''},
    history:{replaceState(){}},
    navigator:{clipboard:{writeText:async()=>{}}},
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    matchMedia:()=>({matches:false,addEventListener(){}}),addEventListener(){},
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},
    WebSocket:FakeWebSocket,
    EventSource:FakeEventSource,
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);

  assert.equal(registeredIntervals.length,1,'only renderTypingIndicator interval may register before startup');
  assert.equal(registeredIntervals[0][0].name,'renderTypingIndicator');
  assert.equal(registeredIntervals[0][1],1000);

  const S=vm.runInContext('S',ctx);
  vm.runInContext("SESSION_TOKEN='test-token';sessionExpired=false;",ctx);

  const origSignedPublicPoll=ctx.signedPublicPoll;
  const origPollContacts=ctx.pollContacts;
  const origPollDiscovered=ctx.pollDiscovered;
  const origHydrateDm=ctx.hydrateDm;
  const origPollTransfers=ctx.pollTransfers;
  const calls={
    hydrateDm:[],pollBoard:0,pollTransfers:0,pollDash:0,pollNetworkView:0,
    refreshUpgradeBanner:0,pollContacts:0,pollDiscovered:0,pollGroups:0,checkNewMachines:0,
    nagFetchDiscover:0,pollPresence:0,signedPublicPoll:[],addChatMsg:[],toasts:[],
  };
  ctx.hydrateDm=async t=>{calls.hydrateDm.push(t);};
  ctx.pollBoard=async()=>{calls.pollBoard++;};
  ctx.pollTransfers=async()=>{calls.pollTransfers++;};
  ctx.pollDash=async()=>{calls.pollDash++;};
  ctx.pollNetworkView=async()=>{calls.pollNetworkView++;};
  ctx.refreshUpgradeBanner=async()=>{calls.refreshUpgradeBanner++;};
  ctx.pollContacts=async()=>{calls.pollContacts++;};
  ctx.pollDiscovered=async()=>{calls.pollDiscovered++;};
  ctx.pollGroups=async()=>{calls.pollGroups++;};
  ctx.checkNewMachines=async()=>{calls.checkNewMachines++;};
  ctx.nagFetchDiscover=async()=>{calls.nagFetchDiscover++;};
  ctx.pollPresence=async()=>{calls.pollPresence++;};
  ctx.signedPublicPoll=async(sid,force)=>{calls.signedPublicPoll.push([sid,force]);};
  ctx.addChatMsg=(key,msg)=>{calls.addChatMsg.push([key,msg]);};
  ctx.toast=(msg,kind)=>{calls.toasts.push([msg,kind]);};
  const reset=()=>{
    calls.hydrateDm=[];calls.pollBoard=0;calls.pollTransfers=0;calls.pollDash=0;
    calls.pollNetworkView=0;calls.refreshUpgradeBanner=0;calls.pollContacts=0;
    calls.pollDiscovered=0;calls.pollGroups=0;calls.checkNewMachines=0;calls.nagFetchDiscover=0;
    calls.pollPresence=0;calls.signedPublicPoll=[];calls.addChatMsg=[];calls.toasts=[];
    vm.runInContext('clearPushRefreshTimers(true);for(const o of [pushRefreshInFlight,pushRefreshLastAt])for(const k of Object.keys(o))delete o[k];signedPublicBackfillTimer=null;signedPublicBackfillLastAt=0;',ctx);
    timers.clear();
  };

  const ME='00'.repeat(32);
  const ALICE='aa'.repeat(32);
  const BOB='bb'.repeat(32);
  S.set('agentId',ME);

  // 1. direct_send.* refreshes open DM view only for matching recipient (or unspecified recipient).
  S.set('view','dm');S.set('dmTarget',ALICE);
  ctx.handleWsMsg({type:'direct_send.delivered',data:{agent_id:BOB}});
  flushTimers();
  assert.deepEqual(calls.hydrateDm,[],'mismatched recipient must not refresh active DM');
  ctx.handleWsMsg({type:'direct_send.delivered',data:{agent_id:ALICE}});
  ctx.handleWsMsg({type:'direct_send.expired',data:{agent_id:ALICE}});
  ctx.handleWsMsg({type:'direct_send.failed',data:{}});
  assert.equal(timers.size,1,'burst direct_send.* events coalesce into one timer');
  flushTimers();
  assert.deepEqual(calls.hydrateDm,[ALICE],'direct_send.* refreshes active DM once');

  // 2. task:changed / kv:changed refresh board only on space/board.
  reset();
  S.set('view','home');S.set('spaceApp','board');
  ctx.handleWsMsg({type:'task:changed',data:{}});
  ctx.handleWsMsg({type:'kv:changed',data:{}});
  flushTimers();
  assert.equal(calls.pollBoard,0,'board events ignored outside space/board');
  S.set('view','space');S.set('spaceApp','board');
  ctx.handleWsMsg({type:'task:changed',data:{}});
  ctx.handleWsMsg({type:'kv:changed',data:{}});
  flushTimers();
  assert.equal(calls.pollBoard,1,'task:changed + kv:changed coalesce into one pollBoard');

  // 3. Burst file:* events coalesce into one pollTransfers only on space/files.
  reset();
  S.set('view','space');S.set('spaceApp','chat');
  ctx.handleWsMsg({type:'file:progress',data:{}});
  flushTimers();
  assert.equal(calls.pollTransfers,0,'file events ignored outside space/files');
  S.set('spaceApp','files');
  ctx.handleWsMsg({type:'file:progress',data:{}});
  ctx.handleWsMsg({type:'file:progress',data:{}});
  ctx.handleWsMsg({type:'file:complete',data:{}});
  assert.equal(timers.size,1,'burst file:* events coalesce into one timer');
  flushTimers();
  assert.equal(calls.pollTransfers,1,'burst file:* triggers one pollTransfers');

  // 4. system.* events refresh home/network/upgrade banner appropriately.
  reset();
  S.set('view','home');
  ctx.handleWsMsg({type:'system.health_verdict',data:{}});
  flushTimers();
  assert.equal(calls.pollDash,1,'system.health_verdict refreshes home dashboard');
  reset();
  S.set('view','network');
  ctx.handleWsMsg({type:'system.network_resume',data:{}});
  flushTimers();
  assert.equal(calls.pollNetworkView,1,'system.network_resume refreshes network view');
  reset();
  S.set('view','people');
  ctx.handleWsMsg({type:'system.upgrade_state',data:{}});
  flushTimers();
  assert.equal(calls.refreshUpgradeBanner,1,'system.upgrade_state off-home refreshes upgrade banner');
  assert.equal(calls.pollDash,0,'system.upgrade_state off-home skips pollDash');
  reset();
  S.set('view','home');
  ctx.handleWsMsg({type:'system.upgrade_state',data:{}});
  flushTimers();
  assert.equal(calls.pollDash,1,'system.upgrade_state on home refreshes pollDash');
  reset();
  S.set('view','home');
  ctx.handleWsMsg({type:'harness.foreign_wake_blocked',data:{}});
  flushTimers();
  assert.equal(calls.pollDash,1,'harness.foreign_wake_blocked refreshes home dashboard');
  reset();
  S.set('view','home');
  ctx.handleWsMsg({type:'harness.foreign_wake_unblocked',data:{}});
  flushTimers();
  assert.equal(calls.pollDash,1,'harness.foreign_wake_unblocked refreshes home dashboard');
  reset();
  S.set('view','home');
  ctx.handleWsMsg({type:'harness_unread_manual_wake',data:{}});
  flushTimers();
  assert.equal(calls.pollDash,1,'harness_unread_manual_wake refreshes home dashboard');

  reset();
  S.set('view','home');
  ctx.handleWsMsg({type:'group.secure_message',data:{group_id:'g1'}});
  assert.equal(timers.size,0,'an encrypted chat message must not reload every group');

  // 5. presence.* events refresh contacts, machines, and active home/network/presence views.
  reset();
  S.set('view','people');
  ctx.handleWsMsg({type:'presence.machine_discovered',data:{}});
  flushTimers();
  await flushMicrotasks();
  assert.equal(calls.pollContacts,1,'presence.machine_discovered refreshes contacts');
  assert.equal(calls.checkNewMachines,1,'presence.machine_discovered checks new machines');
  assert.equal(calls.pollDiscovered,1,'presence.machine_discovered refreshes discovered off-home');
  reset();
  S.set('view','home');
  ctx.handleWsMsg({type:'presence.online',data:{}});
  flushTimers();
  await flushMicrotasks();
  assert.equal(calls.pollContacts,1,'presence.online refreshes contacts');
  assert.equal(calls.checkNewMachines,1,'presence.online checks new machines');
  assert.equal(calls.pollDash,1,'presence.online refreshes home dashboard');

  // 6. owner.synced refreshes contacts, groups, machines (when devices/agents changed), and home.
  reset();
  S.set('view','home');
  ctx.handleWsMsg({type:'owner.synced',data:{changed:['devices']}});
  flushTimers();
  await flushMicrotasks();
  assert.equal(calls.pollContacts,1,'owner.synced refreshes contacts');
  assert.equal(calls.pollGroups,1,'owner.synced refreshes groups');
  assert.equal(calls.checkNewMachines,1,'owner.synced(devices) checks new machines');
  assert.equal(calls.pollDash,1,'owner.synced refreshes home dashboard');
  reset();
  S.set('view','home');
  ctx.handleWsMsg({type:'owner.synced',data:{changed:['names']}});
  flushTimers();
  await flushMicrotasks();
  assert.equal(calls.checkNewMachines,0,'owner.synced(names) skips checkNewMachines');

  // 7. group.member_changed refreshes groups; group.discovered refreshes discover view only.
  reset();
  S.set('view','discover');
  ctx.handleWsMsg({type:'group.discovered',data:{group_id:'g1'}});
  flushTimers();
  assert.equal(calls.nagFetchDiscover,1,'group.discovered refreshes discover view');
  assert.equal(calls.pollGroups,0,'group.discovered does not refresh joined groups');
  reset();
  ctx.handleWsMsg({type:'group.member_changed',data:{group_id:'g1'}});
  flushTimers();
  assert.equal(calls.pollGroups,1,'group.member_changed refreshes groups');

  // 8. SignedPublic message frames (remote + own-agent loopback) and mention backfill.
  reset();
  S.set('view','space');S.set('spaceId','g1');S.set('spaceApp','chat');
  vm.runInContext("currentSpaceConfidentiality='signed_public';signedPublicTopic='x0x.groups.public.g1';signedPublicSpaceId='g1';signedPublicSeen.clear();signedPublicIdByKey.clear();",ctx);
  const b64=obj=>Buffer.from(JSON.stringify(obj),'utf8').toString('base64');
  ctx.handleWsMsg({
    type:'message',
    topic:'x0x.groups.public.g1',
    origin:ALICE,
    payload:b64({author_agent_id:ALICE,body:'hi remote',timestamp:1001,signature:'sig-remote-111111'}),
  });
  ctx.handleWsMsg({
    type:'message',
    topic:'x0x.groups.public.g1',
    origin:ME,
    payload:b64({author_agent_id:ME,body:'hi own cli',timestamp:1002,signature:'sig-own-222222'}),
  });
  await Promise.resolve();
  assert.equal(calls.addChatMsg.length,2,'both remote and own-agent signed-public frames reach onGossipMessage');
  assert.equal(calls.addChatMsg[0][1].text,'hi remote');
  assert.equal(calls.addChatMsg[1][1].text,'hi own cli');
  assert.equal(timers.size,1,'signed-public frames without canonical msg_id schedule one backfill');
  flushTimers();
  assert.deepEqual(calls.signedPublicPoll,[['g1',true]],'backfill timer invokes signedPublicPoll');

  reset();
  ctx.handleWsMsg({type:'mention',topic:'x0x.groups.public.g1',group_id:'g1',author_agent_id:ALICE,reason:'mention'});
  flushTimers();
  assert.deepEqual(calls.signedPublicPoll,[['g1',true]],'mention on open signed-public space schedules backfill');

  // 9. wsConnect: the first open and every reconnect catch up once.
  reset();
  ctx.refreshAgentIdentity=async()=>({ok:true});
  ctx.advertiseGuiVisibility=()=>{};
  let catchUpCalls=0;
  const origCatchUp=ctx.catchUpAfterWsOpen;
  ctx.catchUpAfterWsOpen=()=>{catchUpCalls++;};
  ctx.wsConnect();
  assert.equal(sockets.length,1);
  await sockets[0].onopen();
  assert.equal(catchUpCalls,1,'the first ws.onopen catches up');
  sockets[0].readyState=3;
  sockets[0].onclose({code:1006});
  flushTimers();
  assert.equal(sockets.length,2,'ws reconnect opens a new socket');
  await sockets[1].onopen();
  assert.equal(catchUpCalls,2,'a reconnect catches up once more');

  // Verify real catchUpAfterWsOpen refreshes visible views and chains checkNewMachines.
  reset();
  ctx.catchUpAfterWsOpen=origCatchUp;
  S.set('view','discover');
  await ctx.catchUpAfterWsOpen();
  assert.equal(calls.pollContacts,1,'reconnect catch-up refreshes contacts');
  assert.equal(calls.pollGroups,1,'reconnect catch-up refreshes groups');
  assert.equal(calls.checkNewMachines,1,'reconnect catch-up runs checkNewMachines after pollContacts');
  assert.equal(calls.nagFetchDiscover,1,'reconnect catch-up refreshes discover view when active');
  assert.equal(calls.refreshUpgradeBanner,1,'reconnect catch-up refreshes upgrade banner off-home');
  assert.equal(calls.pollDiscovered,1,'reconnect catch-up refreshes discovered agents off-home');

  reset();
  S.set('view','home');
  await ctx.catchUpAfterWsOpen();
  assert.equal(calls.pollDash,1,'reconnect catch-up on home calls pollDash');
  assert.equal(calls.refreshUpgradeBanner,0,'reconnect catch-up on home relies on pollDash for upgrade banner');
  assert.equal(calls.pollDiscovered,0,'reconnect catch-up on home relies on pollDash for discovered agents');

  reset();
  S.set('view','space');S.set('spaceId','g1');S.set('spaceApp','chat');
  vm.runInContext("currentSpaceConfidentiality='signed_public';",ctx);
  await ctx.catchUpAfterWsOpen();
  assert.deepEqual(calls.signedPublicPoll,[['g1',false]],'reconnect catch-up refreshes signed-public chat');

  // 10. closeActiveWs cancels pending push-refresh timers.
  reset();
  ctx.handleWsMsg({type:'group.member_changed',data:{group_id:'g1'}});
  assert(timers.size>0,'pending timer exists before closeActiveWs');
  ctx.closeActiveWs();
  assert.equal(timers.size,0,'closeActiveWs clears pending push-refresh timers');
  flushTimers();
  assert.equal(calls.pollGroups,0,'cleared timer does not fire after closeActiveWs');

  // 11. B1: steady 50 ms event stream for 2 s still refreshes via max-wait.
  reset();
  S.set('view','space');S.set('spaceApp','files');
  const startNow=now;
  for(let elapsed=0;elapsed<=2000;elapsed+=50){
    advanceTo(startNow+elapsed);
    ctx.handleWsMsg({type:'file:progress',data:{}});
  }
  assert(calls.pollTransfers>=1,'steady 50ms file:progress stream must still trigger pollTransfers within 2s, got '+calls.pollTransfers);
  assert(calls.pollTransfers<=3,'max-wait must keep coalescing active under steady stream, got '+calls.pollTransfers);
  flushTimers();

  // Synchronous flood where clock passes max-wait before timers drain fires immediately.
  reset();
  S.set('view','space');S.set('spaceApp','files');
  ctx.handleWsMsg({type:'file:progress',data:{}});
  assert.equal(calls.pollTransfers,0,'initial debounced event waits before firing');
  now+=1050;
  ctx.handleWsMsg({type:'file:progress',data:{}});
  assert.equal(calls.pollTransfers,1,'event past max-wait fires immediately without waiting for timer');
  timers.clear();

  // 12. B2/B3: signed-public global fallback topic x0x.groups.public.v1 (real GroupPublicMessage JSON shape) and guarded navigate unsubscribe.
  reset();
  S.set('view','space');S.set('spaceId','g1');S.set('spaceApp','chat');
  vm.runInContext("currentSpaceConfidentiality='signed_public';signedPublicTopic='x0x.groups.public.g1';signedPublicSpaceId='g1';signedPublicGroupId='g1';signedPublicSeen.clear();signedPublicIdByKey.clear();",ctx);
  ctx.handleWsMsg({
    type:'message',
    topic:'x0x.groups.public.v1',
    origin:ALICE,
    payload:b64({group_id:'g1',author_agent_id:ALICE,author_name:'Alice',kind:'chat',body:'via global',timestamp:1050,epoch:1,signature:'sig-glob-1111'}),
  });
  flushTimers();
  assert.deepEqual(calls.signedPublicPoll,[['g1',true]],'matching x0x.groups.public.v1 GroupPublicMessage frame schedules backfill');
  reset();
  ctx.handleWsMsg({
    type:'message',
    topic:'x0x.groups.public.v1',
    origin:ALICE,
    payload:b64({group_id:'other-group',author_agent_id:ALICE,author_name:'Alice',kind:'chat',body:'wrong group',timestamp:1051,epoch:1,signature:'sig-glob-2222'}),
  });
  flushTimers();
  assert.deepEqual(calls.signedPublicPoll,[],'non-matching x0x.groups.public.v1 frame must not backfill');

  // Undecodable global-topic frames (e.g. binary X0XPM4) fail open with debounced backfill.
  reset();
  const binaryPayload=Buffer.from('X0XPM4\x00\x01\xff','binary').toString('base64');
  ctx.handleWsMsg({type:'message',topic:'x0x.groups.public.v1',origin:ALICE,payload:binaryPayload});
  ctx.handleWsMsg({type:'message',topic:'x0x.groups.public.v1',origin:ALICE,payload:binaryPayload});
  assert.equal(timers.size,1,'burst undecodable global-topic frames coalesce into one backfill timer');
  flushTimers();
  assert.deepEqual(calls.signedPublicPoll,[['g1',true]],'undecodable global-topic frame schedules debounced backfill');

  // Verify navigate('home') unsubscribes both per-group and global signed-public topics when subscribed.
  const navSock=new FakeWebSocket('ws://127.0.0.1:12700/ws/direct');
  vm.runInContext("ws=null;wsSubs.clear();wsSubs.add('x0x.groups.public.g1');wsSubs.add('x0x.groups.public.v1');",ctx);
  ctx.ws=navSock;
  const origRenderView=ctx.renderView,origUpdateSidebarActive=ctx.updateSidebarActive,origHideDetail=ctx.hideDetail,origSyncHash=ctx.syncHash;
  ctx.renderView=()=>{};ctx.updateSidebarActive=()=>{};ctx.hideDetail=()=>{};ctx.syncHash=()=>{};
  vm.runInContext("ws=globalThis.ws;navigate('home');",ctx);
  const remainingSubs=vm.runInContext('[...wsSubs]',ctx);
  assert(!remainingSubs.includes('x0x.groups.public.g1'),'navigate away must drop per-group topic');
  assert(!remainingSubs.includes('x0x.groups.public.v1'),'navigate away must drop global fallback topic');
  const unsubTopics=navSock.sent.map(s=>JSON.parse(s)).filter(f=>f.type==='unsubscribe').flatMap(f=>f.topics);
  assert(unsubTopics.includes('x0x.groups.public.g1'),'must send unsubscribe for per-group topic');
  assert(unsubTopics.includes('x0x.groups.public.v1'),'must send unsubscribe for global fallback topic');

  // Guarded wsUnsub: navigating away without global topic in wsSubs sends zero unsubscribe frames.
  navSock.sent.length=0;
  vm.runInContext("wsSubs.clear();signedPublicTopic='';navigate('home');",ctx);
  const extraUnsubs=navSock.sent.map(s=>JSON.parse(s)).filter(f=>f.type==='unsubscribe');
  assert.equal(extraUnsubs.length,0,'must not send unsubscribe when SIGNED_PUBLIC_GLOBAL_TOPIC is not subscribed');
  ctx.renderView=origRenderView;ctx.updateSidebarActive=origUpdateSidebarActive;ctx.hideDetail=origHideDetail;ctx.syncHash=origSyncHash;

  // 13. Non-blocking #3: dispatch assertions for direct.request*, grant.*, identity.*, status, rider:*, resync.
  reset();
  S.set('view','dm');S.set('dmTarget',ALICE);
  ctx.handleWsMsg({type:'direct.request',data:{}});
  flushTimers();
  assert.equal(calls.pollContacts,1,'direct.request refreshes contacts');
  assert.deepEqual(calls.hydrateDm,[ALICE],'direct.request refreshes open DM');
  reset();
  ctx.handleWsMsg({type:'direct.request.approved',data:{}});
  flushTimers();
  assert.equal(calls.pollContacts,1,'direct.request.approved refreshes contacts');
  assert.deepEqual(calls.hydrateDm,[ALICE],'direct.request.approved refreshes open DM');

  reset();
  ctx.handleWsMsg({type:'grant.created',data:{}});
  flushTimers();
  assert.equal(calls.pollContacts,1,'grant.created refreshes contacts');
  assert.deepEqual(calls.hydrateDm,[ALICE],'grant.created refreshes open DM');
  reset();
  ctx.handleWsMsg({type:'grant.revoked',data:{}});
  flushTimers();
  assert.equal(calls.pollContacts,1,'grant.revoked refreshes contacts');
  assert.deepEqual(calls.hydrateDm,[ALICE],'grant.revoked refreshes open DM');

  reset();
  S.set('view','home');
  ctx.handleWsMsg({type:'identity.revoked',data:{}});
  flushTimers();
  await flushMicrotasks();
  assert.equal(calls.pollContacts,1,'identity.revoked refreshes contacts');
  assert.equal(calls.checkNewMachines,1,'identity.revoked checks new machines');
  assert.equal(calls.pollDash,1,'identity.revoked refreshes home dashboard');

  reset();
  ctx.handleWsMsg({type:'status',data:{}});
  flushTimers();
  await flushMicrotasks();
  assert.equal(calls.pollContacts,1,'status refreshes contacts');
  assert.equal(calls.pollDash,1,'status refreshes home dashboard');

  reset();
  ctx.handleWsMsg({type:'rider:updated',data:{}});
  flushTimers();
  assert.equal(calls.pollDash,1,'rider:updated refreshes home dashboard');

  for(const resyncFrame of [{type:'resync'},{type:'resync',stream:'group.join_request'},{type:'resync',stream:'a2a'}]){
    reset();
    S.set('view','home');
    ctx.handleWsMsg(resyncFrame);
    flushTimers();
    await flushMicrotasks();
    assert.equal(calls.pollDash,1,'resync triggers pollDash on home: '+JSON.stringify(resyncFrame));
    assert.equal(calls.pollContacts,1,'resync triggers pollContacts: '+JSON.stringify(resyncFrame));
    assert.equal(calls.pollGroups,1,'resync triggers pollGroups: '+JSON.stringify(resyncFrame));
    reset();
    S.set('view','space');S.set('spaceApp','board');
    ctx.handleWsMsg(resyncFrame);
    flushTimers();
    await flushMicrotasks();
    assert.equal(calls.pollBoard,1,'resync triggers pollBoard on space/board: '+JSON.stringify(resyncFrame));
    reset();
    S.set('view','space');S.set('spaceApp','files');
    ctx.handleWsMsg(resyncFrame);
    flushTimers();
    await flushMicrotasks();
    assert.equal(calls.pollTransfers,1,'resync triggers pollTransfers on space/files: '+JSON.stringify(resyncFrame));
  }

  // 14. Non-blocking #4: GUI-sent signed-public message + own loopback frame renders exactly once.
  const origApi=ctx.api,origResolveMentions=ctx.resolveSpaceMentions,origClearQuote=ctx.clearQuote,origIsMentioned=ctx.isMentioned,origUpdateLoadOlder=ctx.updateLoadOlderBar;
  ctx.signedPublicPoll=origSignedPublicPoll;
  ctx.resolveSpaceMentions=async()=>[];
  ctx.clearQuote=()=>{};
  ctx.isMentioned=()=>false;
  ctx.updateLoadOlderBar=()=>{};
  let apiResponses=[];
  ctx.api=async()=>apiResponses.shift()||{ok:false};

  // Ordering A: REST poll finishes first, then WS loopback arrives.
  reset();
  vm.runInContext("currentSpaceConfidentiality='signed_public';signedPublicTopic='x0x.groups.public.g1';signedPublicSpaceId='g1';signedPublicGroupId='g1';signedPublicSeen.clear();signedPublicIdByKey.clear();",ctx);
  const canonA='a'.repeat(64);
  apiResponses=[
    {ok:true},
    {ok:true,messages:[{author_agent_id:ME,body:'hello gui A',timestamp:2001,signature:'sig-gui-a-123456',msg_id:canonA}],has_more:false},
  ];
  await ctx.sendSpaceChatSignedPublic('g1','hello gui A',makeEl());
  ctx.handleWsMsg({
    type:'message',
    topic:'x0x.groups.public.g1',
    origin:ME,
    payload:b64({author_agent_id:ME,body:'hello gui A',timestamp:2001,signature:'sig-gui-a-123456'}),
  });
  await Promise.resolve();
  assert.equal(calls.addChatMsg.length,1,'GUI send followed by loopback must render once');

  // Ordering B: WS loopback arrives first, then REST poll completes and upgrades canonical id.
  reset();
  vm.runInContext("signedPublicSeen.clear();signedPublicIdByKey.clear();",ctx);
  const canonB='b'.repeat(64);
  ctx.handleWsMsg({
    type:'message',
    topic:'x0x.groups.public.g1',
    origin:ME,
    payload:b64({author_agent_id:ME,body:'hello gui B',timestamp:2002,signature:'sig-gui-b-123456'}),
  });
  await Promise.resolve();
  apiResponses=[
    {ok:true,messages:[{author_agent_id:ME,body:'hello gui B',timestamp:2002,signature:'sig-gui-b-123456',msg_id:canonB}],has_more:false},
  ];
  await ctx.signedPublicPoll('g1',true);
  assert.equal(calls.addChatMsg.length,1,'loopback followed by REST poll must render once');
  const upgradedId=vm.runInContext("[...signedPublicIdByKey.values()][0]",ctx);
  assert.equal(upgradedId,canonB,'REST poll upgrades loopback message to canonical msg_id');

  ctx.signedPublicPoll=async(sid,force)=>{calls.signedPublicPoll.push([sid,force]);};
  ctx.api=origApi;ctx.resolveSpaceMentions=origResolveMentions;ctx.clearQuote=origClearQuote;ctx.isMentioned=origIsMentioned;ctx.updateLoadOlderBar=origUpdateLoadOlder;

  // 15. Non-blocking #2: renderPeopleList skips no-op writes and preserves scrollTop + expanded blocked section.
  let peopleWrites=0;
  let peopleHtmlVal='';
  const peopleEl={
    get innerHTML(){return peopleHtmlVal;},
    set innerHTML(v){peopleWrites++;peopleHtmlVal=v;},
    querySelectorAll:()=>[],
  };
  els.set('people-list',peopleEl);
  const mainEl=getEl('main');
  mainEl.scrollTop=240;
  const blockedEl=getEl('blocked-list');
  blockedEl.style.display='block';
  S.set('contacts',[
    {agent_id:ALICE,label:'Alice',trust_level:'trusted',machines:[]},
    {agent_id:BOB,label:'Bob',trust_level:'blocked',machines:[]},
  ]);
  S.set('discovered',[]);
  ctx.renderPeopleList();
  assert.equal(peopleWrites,1,'initial renderPeopleList writes DOM once');
  assert(peopleHtmlVal.includes('id="blocked-list" style="display:block"'),'expanded blocked section stays open');
  assert.equal(mainEl.scrollTop,240,'renderPeopleList preserves #main.scrollTop');
  ctx.renderPeopleList();
  assert.equal(peopleWrites,1,'identical contacts renderPeopleList is a no-op');

  // 16. Carbon 1: checkNewMachines waits for async pollContacts() to update S.get('contacts').
  const runChainedMachineCheckTest=async(ev,label)=>{
    reset();
    S.set('view','people');
    S.set('contacts',[]);
    let resolveContacts=null;
    const seenSnapshots=[];
    const expectedContact={agent_id:ALICE,label:'Alice',trust_level:'trusted',machines:[{machine_id:'m1'}]};
    ctx.pollContacts=()=>{
      calls.pollContacts++;
      return new Promise(r=>{resolveContacts=r;});
    };
    ctx.checkNewMachines=async()=>{
      calls.checkNewMachines++;
      seenSnapshots.push((S.get('contacts')||[]).map(c=>c.agent_id+':'+((c.machines||[]).length)));
    };
    ctx.handleWsMsg(ev);
    flushTimers();
    await flushMicrotasks();
    assert.equal(calls.pollContacts,1,label+' starts pollContacts');
    assert.equal(calls.checkNewMachines,0,label+' must NOT call checkNewMachines before pollContacts resolves');
    S.set('contacts',[expectedContact]);
    resolveContacts();
    await flushMicrotasks();
    assert.equal(calls.checkNewMachines,1,label+' runs checkNewMachines after pollContacts resolves');
    assert.deepEqual(seenSnapshots,[[ALICE+':1']],label+' sees updated contacts inside checkNewMachines');
  };
  await runChainedMachineCheckTest({type:'presence.machine_discovered',data:{}},'presence.machine_discovered');
  await runChainedMachineCheckTest({type:'owner.synced',data:{generation:1,registers:['devices']}},'owner.synced(devices)');
  await runChainedMachineCheckTest({type:'identity.revoked',data:{}},'identity.revoked');

  // Coalescing presence.machine_discovered + presence.offline preserves pendingMachineCheck.
  reset();
  let resolveCoalesced=null;
  const coalescedSnapshots=[];
  S.set('contacts',[]);
  ctx.pollContacts=()=>{calls.pollContacts++;return new Promise(r=>{resolveCoalesced=r;});};
  ctx.checkNewMachines=async()=>{calls.checkNewMachines++;coalescedSnapshots.push((S.get('contacts')||[]).length);};
  ctx.handleWsMsg({type:'presence.machine_discovered',data:{}});
  ctx.handleWsMsg({type:'presence.offline',data:{}});
  flushTimers();
  await flushMicrotasks();
  assert.equal(calls.checkNewMachines,0,'coalesced presence events wait for pollContacts');
  S.set('contacts',[{agent_id:ALICE,label:'Alice',trust_level:'trusted',machines:[{machine_id:'m2'}]}]);
  resolveCoalesced();
  await flushMicrotasks();
  assert.equal(calls.checkNewMachines,1,'presence.offline after machine_discovered must not drop machine check');
  assert.deepEqual(coalescedSnapshots,[1],'coalesced machine check sees updated contact count');
  ctx.pollContacts=async()=>{calls.pollContacts++;};
  ctx.checkNewMachines=async()=>{calls.checkNewMachines++;};

  // 17. Carbon 2 + #2977: presence.online / presence.offline refresh S.get('discovered')
  // and S.get('contacts'); derived advertised names from GET /contacts persist across offline
  // while stale discovered user grouping is removed.
  reset();
  const origApiDisc=ctx.api;
  ctx.pollContacts=origPollContacts;
  ctx.pollDiscovered=origPollDiscovered;
  let contactsPayload=[{agent_id:ALICE,label:'',trust_level:'trusted',machines:[],display_name:ALICE.slice(0,8),name_source:'hex',name_conflict:false}];
  let discoveredPayload=[];
  ctx.api=async path=>{
    if(path==='/contacts')return {ok:true,contacts:contactsPayload};
    if(path==='/agents/discovered')return {agents:discoveredPayload};
    return {ok:false};
  };
  const USER_ONE='u1'.repeat(16);
  S.set('view','people');
  S.set('contacts',contactsPayload);
  S.set('discovered',[]);
  peopleEl._lastPeopleHtml='';
  ctx.renderPeopleList();
  assert(!peopleHtmlVal.includes('AliceOnline'),'initial People render has no advertised display_name');

  contactsPayload=[{agent_id:ALICE,label:'',trust_level:'trusted',machines:[],display_name:'AliceOnline',name_source:'advertised',name_conflict:false}];
  discoveredPayload=[{agent_id:ALICE,user_id:USER_ONE,self_name:'AliceOnline'}];
  ctx.handleWsMsg({type:'presence.online',data:{agent_id:ALICE}});
  flushTimers();
  await flushMicrotasks();
  assert(peopleHtmlVal.includes('AliceOnline'),'presence.online updates rendered People display_name');
  assert(peopleHtmlVal.includes('data-user-id="'+USER_ONE+'"'),'presence.online groups People row by discovered user_id');

  discoveredPayload=[];
  ctx.handleWsMsg({type:'presence.offline',data:{agent_id:ALICE}});
  flushTimers();
  await flushMicrotasks();
  assert(peopleHtmlVal.includes('AliceOnline'),'presence.offline preserves persisted advertised display_name from GET /contacts');
  assert(!peopleHtmlVal.includes('data-user-id="'+USER_ONE+'"'),'presence.offline removes stale user grouping');
  ctx.pollContacts=async()=>{calls.pollContacts++;};
  ctx.pollDiscovered=async()=>{calls.pollDiscovered++;};
  ctx.api=origApiDisc;

  // 18. Carbon 3: initial /ws connect failure (close before onopen, or throw) triggers catch-up on first open.
  ctx.catchUpAfterWsOpen=()=>{catchUpCalls++;};
  catchUpCalls=0;
  sockets.length=0;
  timers.clear();
  vm.runInContext('ws=null;sessionExpired=false;',ctx);
  ctx.wsConnect();
  assert.equal(sockets.length,1);
  sockets[0].readyState=3;
  sockets[0].onclose({code:1006});
  flushTimers();
  assert.equal(sockets.length,2,'retry opens second socket after initial close');
  await sockets[1].onopen();
  assert.equal(catchUpCalls,1,'first open after pre-open close must run catchUpAfterWsOpen');

  catchUpCalls=0;
  sockets.length=0;
  timers.clear();
  vm.runInContext('ws=null;sessionExpired=false;',ctx);
  throwNextWs=true;
  ctx.wsConnect();
  assert.equal(sockets.length,0,'throwing constructor fails before creating socket');
  flushTimers();
  assert.equal(sockets.length,1,'retry opens socket after constructor throw');
  await sockets[0].onopen();
  assert.equal(catchUpCalls,1,'first open after constructor throw must run catchUpAfterWsOpen');
  ctx.catchUpAfterWsOpen=origCatchUp;

  // 19. Carbon 4a + Opus B2: network view refreshes on status, rider:*, and peer-events SSE regardless of toggle.
  reset();
  S.set('view','network');
  ctx.handleWsMsg({type:'status',data:{}});
  flushTimers();
  await flushMicrotasks();
  assert.equal(calls.pollNetworkView,1,'status refreshes network view');
  reset();
  S.set('view','network');
  ctx.handleWsMsg({type:'rider:updated',data:{}});
  flushTimers();
  assert.equal(calls.pollNetworkView,1,'rider:* refreshes network view');

  reset();
  eventSources.length=0;
  vm.runInContext("closePeerEventsStream();peerEventsLogEnabled=false;SESSION_TOKEN='tok-sse-1';sessionExpired=false;",ctx);
  ctx.renderView=()=>{};ctx.updateSidebarActive=()=>{};ctx.hideDetail=()=>{};ctx.syncHash=()=>{};
  vm.runInContext("navigate('network');",ctx);
  assert.equal(eventSources.length,1,'entering network opens /peers/events SSE even with toggle OFF');
  assert(eventSources[0].url.includes('/peers/events?token=tok-sse-1'),'SSE URL uses current token');
  const peerLogEl=getEl('n-peer-events');
  peerLogEl.children=[];
  eventSources[0].emit('peer-lifecycle',{data:'connected p1'});
  assert.equal(peerLogEl.children.length,0,'toggle OFF must not log peer lifecycle lines');
  // Opus nit #7: closeActiveWs must NOT cancel peer-events-driven network refresh.
  ctx.closeActiveWs();
  flushTimers();
  assert.equal(calls.pollNetworkView,1,'peer-lifecycle refreshes network view even after closeActiveWs');

  // Toggle ON logs events and keeps stream alive off-network; toggle OFF off-network closes it.
  ctx.togglePeerEvents(true);
  assert.equal(eventSources.length,1,'toggle ON reuses existing network stream');
  eventSources[0].emit('peer-lifecycle',{data:'connected p2'});
  assert.equal(peerLogEl.children.length,1,'toggle ON appends peer-lifecycle line');
  vm.runInContext("navigate('people');",ctx);
  assert.equal(eventSources[0].closed,false,'toggle ON keeps stream alive off-network');
  ctx.togglePeerEvents(false);
  assert.equal(eventSources[0].closed,true,'toggle OFF off-network closes stream');

  // Navigating to network and away with toggle OFF closes stream.
  vm.runInContext("navigate('network');",ctx);
  assert.equal(eventSources.length,2,'re-entering network reopens stream');
  vm.runInContext("navigate('people');",ctx);
  assert.equal(eventSources[1].closed,true,'leaving network with toggle OFF closes stream');

  // #893 manual reopen with refreshed SESSION_TOKEN on error.
  vm.runInContext("navigate('network');",ctx);
  assert.equal(eventSources.length,3);
  vm.runInContext("SESSION_TOKEN='tok-sse-2';",ctx);
  eventSources[2].triggerError();
  assert.equal(eventSources[2].closed,true,'onerror closes old EventSource');
  flushTimers();
  assert.equal(eventSources.length,4,'onerror manually reopens EventSource');
  assert(eventSources[3].url.includes('token=tok-sse-2'),'reopened EventSource uses rotated token');

  // endSession closes SSE stream and prevents reopening.
  vm.runInContext("endSession('done',false);",ctx);
  assert.equal(eventSources[3].closed,true,'endSession closes active peer-events stream');
  vm.runInContext("SESSION_TOKEN='tok-sse-3';",ctx);
  flushTimers();
  assert.equal(eventSources.length,4,'ended session must not reopen peer-events stream');
  vm.runInContext("sessionExpired=false;SESSION_TOKEN='test-token';",ctx);
  ctx.renderView=origRenderView;ctx.updateSidebarActive=origUpdateSidebarActive;ctx.hideDetail=origHideDetail;ctx.syncHash=origSyncHash;

  // 20. Carbon 4b: Home dashboard refreshes on group.*, direct.request*, grant.*.
  for(const homeEv of [
    {type:'group.member_changed',data:{group_id:'g1'}},
    {type:'direct.request',data:{}},
    {type:'direct.request.approved',data:{}},
    {type:'grant.created',data:{}},
  ]){
    reset();
    S.set('view','home');
    ctx.handleWsMsg(homeEv);
    flushTimers();
    await flushMicrotasks();
    assert.equal(calls.pollDash,1,'home dashboard refreshes on '+homeEv.type);
  }

  // 21. Carbon 4d: board events match task:* and kv:* prefixes.
  reset();
  S.set('view','home');S.set('spaceApp','board');
  ctx.handleWsMsg({type:'task:created',data:{}});
  ctx.handleWsMsg({type:'kv:deleted',data:{}});
  flushTimers();
  assert.equal(calls.pollBoard,0,'task:*/kv:* ignored outside space/board');
  S.set('view','space');S.set('spaceApp','board');
  for(const boardType of ['task:created','kv:deleted','kv:evicted']){
    reset();
    ctx.handleWsMsg({type:boardType,data:{}});
    flushTimers();
    assert.equal(calls.pollBoard,1,boardType+' refreshes board on space/board');
  }

  // 22. Nits: view re-check on timer fire + flattened event payloads.
  reset();
  S.set('view','home');
  ctx.handleWsMsg({type:'status',data:{}});
  S.set('view','people');
  flushTimers();
  await flushMicrotasks();
  assert.equal(calls.pollDash,0,'dash timer must re-check active view before firing');

  reset();
  S.set('view','network');
  ctx.handleWsMsg({type:'status',data:{}});
  S.set('view','people');
  flushTimers();
  await flushMicrotasks();
  assert.equal(calls.pollNetworkView,0,'network timer must re-check active view before firing');

  // Flattened (non-nested data) event payloads.
  reset();
  S.set('view','dm');S.set('dmTarget',ALICE);
  ctx.handleWsMsg({type:'direct_send.delivered',agent_id:ALICE});
  flushTimers();
  assert.deepEqual(calls.hydrateDm,[ALICE],'flattened direct_send.delivered matches recipient');

  reset();
  S.set('view','home');
  ctx.handleWsMsg({type:'owner.synced',generation:2,registers:['devices']});
  flushTimers();
  await flushMicrotasks();
  assert.equal(calls.checkNewMachines,1,'flattened owner.synced(devices) triggers checkNewMachines');

  // 23. /peers/events has no replay: every open and reopen refreshes the view.
  ctx.renderView=()=>{};ctx.updateSidebarActive=()=>{};ctx.hideDetail=()=>{};ctx.syncHash=()=>{};
  for(const [view,counter] of [['network','pollNetworkView'],['home','pollDash']]){
    reset();
    eventSources.length=0;
    vm.runInContext("closePeerEventsStream();peerEventsLogEnabled=false;navigate('"+view+"');",ctx);
    assert.equal(eventSources.length,1,view+' opens /peers/events');
    eventSources[0].triggerOpen();
    assert.equal(calls[counter],0,view+' open refresh is debounced');
    flushTimers();await flushMicrotasks();
    assert.equal(calls[counter],1,view+' refreshes when the stream opens');
    eventSources[0].triggerError();
    flushTimers();await flushMicrotasks();
    assert.equal(eventSources.length,2,view+' reopens the stream');
    assert.equal(calls[counter],1,view+' does not refresh before the stream is back');
    eventSources[0].triggerOpen();
    assert.equal(timers.size,0,view+' ignores a stale stream');
    eventSources[1].triggerOpen();
    flushTimers();await flushMicrotasks();
    assert.equal(calls[counter],2,view+' refreshes after the stream reopens');
    eventSources[1].emit('peer-lifecycle',{data:'closed p1'});
    flushTimers();await flushMicrotasks();
    assert.equal(calls[counter],3,view+' refreshes on peer-lifecycle');
  }

  // A hidden tab releases its connection; reveal reopens it.
  ctx.document.visibilityState='hidden';
  ctx.syncPeerEventsStream();
  assert.equal(eventSources[1].closed,true,'hidden tab closes the stream');
  ctx.document.visibilityState='visible';
  ctx.syncPeerEventsStream();
  assert.equal(eventSources.length,3,'revealed tab reopens the stream');

  // A peer event and a /ws event for the network view share one refresh.
  reset();
  vm.runInContext("navigate('network');",ctx);
  eventSources[2].emit('peer-lifecycle',{data:'p'});
  ctx.handleWsMsg({type:'status',data:{}});
  flushTimers();await flushMicrotasks();
  assert.equal(calls.pollNetworkView,1,'peer event and status share one network refresh');
  vm.runInContext("navigate('people');",ctx);
  ctx.renderView=origRenderView;ctx.updateSidebarActive=origUpdateSidebarActive;ctx.hideDetail=origHideDetail;ctx.syncHash=origSyncHash;

  // 24. direct_send.*: agent_id names the recipient.
  for(const [msg,want,why] of [
    [{type:'direct_send.expired',data:{agent_id:BOB}},[],'expired for another recipient is ignored'],
    [{type:'direct_send.expired',data:{agent_id:ALICE}},[ALICE],'expired for the open DM refreshes'],
    [{type:'direct_send.delivered',data:{agent_id:BOB}},[],'delivered for another recipient is ignored'],
    [{type:'direct_send.delivered',data:{agent_id:ALICE}},[ALICE],'delivered for the open DM refreshes'],
  ]){
    reset();
    S.set('view','dm');S.set('dmTarget',ALICE);
    ctx.handleWsMsg(msg);
    flushTimers();
    assert.deepEqual(calls.hydrateDm,want,why);
  }

  // 25. Overlapping refreshes: one in flight, one trailing rerun.
  reset();
  S.set('view','people');
  const pendingGroups=[];
  ctx.pollGroups=()=>{calls.pollGroups++;return new Promise(r=>pendingGroups.push(r));};
  ctx.handleWsMsg({type:'group.member_changed',data:{}});
  flushTimers();
  for(let i=0;i<3;i++){ctx.handleWsMsg({type:'group.member_changed',data:{}});flushTimers();}
  await flushMicrotasks();
  assert.equal(calls.pollGroups,1,'no second request while one is in flight');
  pendingGroups[0]();
  await flushMicrotasks();
  assert.equal(calls.pollGroups,2,'exactly one trailing rerun');
  pendingGroups[1]();
  await flushMicrotasks();
  assert.equal(calls.pollGroups,2,'the rerun does not repeat');
  assert.equal(timers.size,0);

  // 26. A failed refresh is retried once, whether it resolves false or rejects.
  for(const fail of [async()=>false,async()=>{throw new Error('down');}]){
    reset();
    ctx.pollGroups=()=>{calls.pollGroups++;return fail();};
    ctx.handleWsMsg({type:'group.member_changed',data:{}});
    for(let i=0;i<5;i++){flushTimers();await flushMicrotasks();}
    assert.equal(calls.pollGroups,2,'one refresh and one retry');
    assert.equal(timers.size,0,'no further retry');
  }
  ctx.pollGroups=async()=>{calls.pollGroups++;};

  // 27. Presence churn refreshes at once, then at most every 5 s; other events stay prompt.
  reset();
  S.set('view','home');
  const churnStart=now;
  for(let t=0;t<=20000;t+=300){
    advanceTo(churnStart+t);
    ctx.handleWsMsg({type:'presence.offline',data:{}});
    await flushMicrotasks();
  }
  assert(calls.pollDash>=4&&calls.pollDash<=5,'20 s of churn gives 4-5 dash refreshes, got '+calls.pollDash);
  assert(calls.pollContacts>=4&&calls.pollContacts<=5,'20 s of churn gives 4-5 contacts refreshes, got '+calls.pollContacts);
  const beforeStatus=calls.pollDash;
  ctx.handleWsMsg({type:'status',data:{}});
  ctx.handleWsMsg({type:'presence.offline',data:{}});
  advanceTo(now+1000);
  await flushMicrotasks();
  assert.equal(calls.pollDash,beforeStatus+1,'presence churn does not delay a status refresh');

  // 28. Opaque signed-public frames: prompt once, then at most one backfill per 30 s.
  reset();
  S.set('view','space');S.set('spaceId','g1');S.set('spaceApp','chat');
  vm.runInContext("currentSpaceConfidentiality='signed_public';signedPublicTopic='x0x.groups.public.g1';signedPublicSpaceId='g1';signedPublicGroupId='g1';",ctx);
  const opaque={type:'message',topic:'x0x.groups.public.v1',origin:ALICE,payload:binaryPayload};
  const opaqueStart=now;
  for(let t=0;t<=60000;t+=200){advanceTo(opaqueStart+t);ctx.handleWsMsg(opaque);}
  assert.equal(calls.signedPublicPoll.length,2,'60 s of opaque traffic gives 2 backfills');

  // 29. Catch-up subscribes when the state fetch failed at mount, unless the user left.
  const origApiSub=ctx.api;
  const unsubscribed="wsSubs.clear();signedPublicTopic='';signedPublicSpaceId='';signedPublicGroupId='';currentSpaceConfidentiality='signed_public';";
  ctx.api=async()=>({ok:true,group_id:'stable-g1'});
  reset();
  vm.runInContext(unsubscribed,ctx);
  await ctx.catchUpAfterWsOpen();await flushMicrotasks();
  assert.deepEqual([...vm.runInContext('[...wsSubs]',ctx)],['x0x.groups.public.stable-g1','x0x.groups.public.v1'],'catch-up restores both subscriptions');
  reset();
  vm.runInContext(unsubscribed,ctx);
  let resolveState=null;
  ctx.api=()=>new Promise(r=>{resolveState=r;});
  ctx.catchUpAfterWsOpen();
  S.set('view','people');
  resolveState({ok:true,group_id:'stable-g1'});
  await flushMicrotasks();
  assert.equal(vm.runInContext('wsSubs.size',ctx),0,'no subscription after the user left the space');
  ctx.api=origApiSub;

  // 30. Every event type the daemon broadcasts schedules a refresh in some view.
  // No GUI view shows owner names, suggestions or the history of encrypted group chat.
  // a2a.* frames are for the local agent or app that runs the A2A task. The GUI
  // has no A2A view, and its DM view omits stream and push DMs (`protocol/a2a`).
  // exec.completed is for the durable token only; the GUI holds a session token.
  const NOT_REFRESHES=new Set(['message','gui.show','live','resync','names.changed','names.suggestion_received','group.secure_message','a2a.stream','a2a.stream_end','a2a.push','exec.completed']);
  const VIEWS=[['home',''],['network',''],['people',''],['dm',''],['discover',''],['presence',''],['space','board'],['space','files']];
  const unhandled=DAEMON_EVENTS.filter(type=>{
    if(NOT_REFRESHES.has(type)||type.startsWith('call.'))return false;
    return !VIEWS.some(([view,app])=>{
      reset();
      S.set('view',view);S.set('spaceApp',app);S.set('dmTarget',ALICE);
      ctx.handleWsMsg({type,data:{agent_id:ALICE,group_id:'g1'}});
      return timers.size>0;
    });
  });
  assert.deepEqual(unhandled,[],'daemon event types with no GUI refresh');
  reset();

  // 31. closeActiveWs keeps an in-flight refresh tracked: its queued rerun
  // still happens and no second request overlaps it.
  S.set('view','network');
  const pendingNetwork=[];
  let activeNetwork=0,maxActiveNetwork=0;
  ctx.pollNetworkView=()=>{
    calls.pollNetworkView++;
    maxActiveNetwork=Math.max(maxActiveNetwork,++activeNetwork);
    return new Promise(r=>pendingNetwork.push(()=>{activeNetwork--;r();}));
  };
  ctx.schedulePeerEventsRefresh();
  flushTimers();
  assert.equal(calls.pollNetworkView,1,'peer event starts a refresh');
  ctx.schedulePeerEventsRefresh();
  flushTimers();
  ctx.closeActiveWs();
  ctx.startPushRefresh('network',()=>ctx.pollNetworkView());
  assert.equal(calls.pollNetworkView,1,'no overlapping request after closeActiveWs');
  pendingNetwork[0]();
  await flushMicrotasks();
  assert.equal(calls.pollNetworkView,2,'the queued rerun survives closeActiveWs');
  ctx.schedulePeerEventsRefresh();
  flushTimers();
  ctx.closeActiveWs();
  pendingNetwork[1]();
  await flushMicrotasks();
  assert.equal(calls.pollNetworkView,3,'a rerun queued before closeActiveWs is not dropped');
  ctx.schedulePeerEventsRefresh();
  flushTimers();
  vm.runInContext('sessionExpired=true;',ctx);
  pendingNetwork[2]();
  await flushMicrotasks();
  assert.equal(calls.pollNetworkView,3,'no rerun after the session ended');
  vm.runInContext('sessionExpired=false;',ctx);
  assert.equal(maxActiveNetwork,1,'one network request at a time');
  ctx.pollNetworkView=async()=>{calls.pollNetworkView++;};

  // 32. Signed-public state does not leak from space A into encrypted space B.
  const signedPublicA="wsSubs.clear();wsSubs.add('x0x.groups.public.gA');wsSubs.add('x0x.groups.public.v1');currentSpaceConfidentiality='signed_public';signedPublicTopic='x0x.groups.public.gA';signedPublicSpaceId='gA';signedPublicGroupId='gA';";
  const confidentiality=()=>vm.runInContext('currentSpaceConfidentiality',ctx);
  const publicSubs=()=>[...vm.runInContext('[...wsSubs]',ctx)].filter(t=>t.startsWith('x0x.groups.public'));
  const origApiNav=ctx.api,origLoadChannels=ctx.loadSpaceChannels;
  ctx.renderView=()=>{};ctx.updateSidebarActive=()=>{};ctx.hideDetail=()=>{};ctx.syncHash=()=>{};
  reset();
  S.set('view','space');S.set('spaceId','gA');S.set('spaceApp','chat');
  vm.runInContext(signedPublicA+"navigate('people');",ctx);
  assert.equal(confidentiality(),'','leaving the space view resets the confidentiality');
  for(const held of ['group','channels']){
    reset();
    let release=null;
    const hold=()=>new Promise(r=>{release=r;});
    const apiPaths=[];
    ctx.api=path=>{
      apiPaths.push(path);
      if(path.endsWith('/state'))return Promise.resolve({ok:true,group_id:'gB'});
      if(path==='/groups/gB'&&held==='group')return hold();
      return Promise.resolve({ok:true,policy:{confidentiality:'mls_encrypted'},members:[]});
    };
    ctx.loadSpaceChannels=()=>held==='channels'?hold():Promise.resolve([]);
    S.set('view','space');S.set('spaceId','gB');S.set('spaceApp','chat');
    vm.runInContext(signedPublicA,ctx);
    ctx.mountSpace();
    await flushMicrotasks();
    assert(release,'mount of B waits on '+held);
    assert.notEqual(confidentiality(),'signed_public','B is not signed_public while it waits on '+held);
    assert.deepEqual(publicSubs(),[],'A subscriptions are dropped before B waits on '+held);
    ctx.handleWsMsg({type:'mention',group_id:'gB',topic:'t',author_agent_id:ALICE});
    ctx.handleWsMsg({type:'resync'});
    flushTimers();
    await flushMicrotasks();
    flushTimers();
    assert.deepEqual(calls.signedPublicPoll,[],'no signed-public poll of B while it waits on '+held);
    assert(!apiPaths.includes('/groups/gB/state'),'no signed-public subscribe to B while it waits on '+held);
    assert.deepEqual(publicSubs(),[]);
    S.set('view','people');
    release(null);
    await flushMicrotasks();
  }
  ctx.api=origApiNav;ctx.loadSpaceChannels=origLoadChannels;
  ctx.renderView=origRenderView;ctx.updateSidebarActive=origUpdateSidebarActive;ctx.hideDetail=origHideDetail;ctx.syncHash=origSyncHash;

  // 33. Reconnect and resync hydrate the open DM with no own message pending.
  const setDm=rows=>{ctx.dmRows=rows;vm.runInContext("dmHistory['"+ALICE+"']=dmRows;",ctx);};
  reset();
  S.set('view','dm');S.set('dmTarget',ALICE);
  setDm([]);
  await ctx.catchUpAfterWsOpen();
  await flushMicrotasks();
  assert.deepEqual(calls.hydrateDm,[ALICE],'reconnect hydrates the open DM');
  reset();
  setDm([{text:'x',own:true,state:'delivered',msg_id:'m1',timestamp:1}]);
  ctx.handleWsMsg({type:'resync'});
  flushTimers();
  await flushMicrotasks();
  assert.deepEqual(calls.hydrateDm,[ALICE],'resync hydrates the open DM');

  // The catch-up moves a stale pending_approval row to delivered.
  reset();
  const origApiDm=ctx.api;
  ctx.hydrateDm=origHydrateDm;
  const held={text:'hold',own:true,state:'pending_approval',msg_id:'m-held',timestamp:1};
  setDm([held]);
  ctx.api=async path=>path.startsWith('/history?')?{records:[{msg_id:'m-held',direction:'Outbound',delivery_state:'delivered'}]}:{ok:false};
  await ctx.catchUpAfterWsOpen();
  await flushMicrotasks();
  assert.equal(held.state,'delivered','catch-up settles pending_approval');
  ctx.api=origApiDm;
  ctx.hydrateDm=async t=>{calls.hydrateDm.push(t);};

  // 34. Besides the outcome event, frames that show the recipient
  // is reachable refresh an open DM with an unsettled send.
  const cues=[
    {type:'direct_message',sender:ALICE,payload:b64({text:'ok',ts:5})},
    {type:'presence.online',data:{agent_id:ALICE}},
    {type:'owner.synced',data:{changed:['agents']}},
    {type:'grant.created',data:{}},
    {type:'direct.request',data:{}},
    {type:'direct_send.expired',data:{agent_id:ALICE}},
    {type:'system.network_resume',data:{}},
    {type:'system.health_verdict',data:{}},
  ];
  for(const state of ['pending_approval','queued','ack_unknown']){
    for(const cue of cues){
      reset();
      S.set('view','dm');S.set('dmTarget',ALICE);
      setDm([{text:'w',own:true,state,msg_id:'m2',timestamp:1}]);
      ctx.handleWsMsg(cue);
      flushTimers();
      await flushMicrotasks();
      assert.deepEqual(calls.hydrateDm,[ALICE],cue.type+' refreshes an open DM in state '+state);
    }
  }
  for(const [state,cue,why] of [
    ['pending_approval',{type:'direct_message',sender:BOB,payload:b64({text:'ok',ts:5})},'a message from another agent'],
    ['pending_approval',{type:'presence.online',data:{agent_id:BOB}},'presence of another agent'],
    ['delivered',cues[0],'a message when every send is settled'],
    ['delivered',cues[1],'presence when every send is settled'],
  ]){
    reset();
    S.set('view','dm');S.set('dmTarget',ALICE);
    setDm([{text:'w',own:true,state,msg_id:'m2',timestamp:1}]);
    ctx.handleWsMsg(cue);
    flushTimers();
    await flushMicrotasks();
    assert.deepEqual(calls.hydrateDm,[],why+' does not read /history');
  }

  // 35. The 30 s opaque gap applies to the shared topic, not the per-group one.
  reset();
  S.set('view','space');S.set('spaceId','g1');S.set('spaceApp','chat');
  vm.runInContext("currentSpaceConfidentiality='signed_public';signedPublicTopic='x0x.groups.public.g1';signedPublicSpaceId='g1';signedPublicGroupId='g1';",ctx);
  const perGroupOpaque={...opaque,topic:'x0x.groups.public.g1'};
  for(let i=1;i<=3;i++){
    ctx.handleWsMsg(perGroupOpaque);
    advanceTo(now+250);
    assert.equal(calls.signedPublicPoll.length,i,'per-group opaque frame backfills promptly');
  }
  ctx.handleWsMsg(opaque);
  advanceTo(now+1000);
  assert.equal(calls.signedPublicPoll.length,3,'global opaque frame keeps the gap');
  ctx.handleWsMsg(perGroupOpaque);
  advanceTo(now+250);
  assert.equal(calls.signedPublicPoll.length,4,'per-group frame is not held behind a waiting global one');

  // 36. The stream opening just after a mount does not fetch again at once.
  // One refresh follows after the churn gap, for events lost before the open.
  for(const [view,mount,counter] of [['home','mountHome','pollDash'],['network','mountNetwork','pollNetworkView']]){
    vm.runInContext('closePeerEventsStream();',ctx);
    reset();
    eventSources.length=0;
    S.set('view',view);
    ctx[mount]();
    assert.equal(calls[counter],1,mount+' fetches once');
    assert.equal(eventSources.length,1,mount+' opens the stream');
    await flushMicrotasks();
    const mountedAt=now;
    advanceTo(mountedAt+50);
    eventSources[0].triggerOpen();
    advanceTo(mountedAt+4900);
    await flushMicrotasks();
    assert.equal(calls[counter],1,mount+' + stream open must not fetch twice');
    advanceTo(mountedAt+5000);
    await flushMicrotasks();
    assert.equal(calls[counter],2,mount+' refreshes once after the gap');
    assert.equal(timers.size,0);
  }
  vm.runInContext('closePeerEventsStream();',ctx);

  // 37. Startup: one retry for each fetch, and the machine check waits for contacts.
  const startSource=m[1].match(/function startGuiActive\(\)\{[\s\S]*?\n\}/);
  assert(startSource,'startGuiActive exists');
  vm.runInContext(startSource[0],ctx);
  const startStubs={wsConnect:ctx.wsConnect,fetchDaemonStatus:ctx.fetchDaemonStatus,applyHashRoute:ctx.applyHashRoute,renderView:ctx.renderView,renderSidebar:ctx.renderSidebar};
  ctx.wsConnect=()=>{};ctx.fetchDaemonStatus=()=>{};ctx.applyHashRoute=()=>false;ctx.renderSidebar=()=>{};
  ctx.renderView=()=>{if(S.get('view')==='home')ctx.mountHome();};
  for(const view of ['people','home']){
    vm.runInContext('closePeerEventsStream();',ctx);
    reset();
    S.set('view',view);
    const failOnce=name=>async()=>++calls[name]>1?undefined:false;
    ctx.pollDash=failOnce('pollDash');
    ctx.pollContacts=failOnce('pollContacts');
    ctx.pollGroups=failOnce('pollGroups');
    ctx.startGuiActive();
    await flushMicrotasks();
    assert.deepEqual([calls.pollDash,calls.pollContacts,calls.pollGroups],[1,1,1],'startup fetches once on '+view);
    assert.equal(calls.checkNewMachines,0,'no machine check after contacts failed');
    for(let i=0;i<4;i++){flushTimers();await flushMicrotasks();}
    assert.deepEqual([calls.pollDash,calls.pollContacts,calls.pollGroups],[2,2,2],'startup retries once on '+view);
    assert.equal(calls.checkNewMachines,1,'machine check runs after contacts succeeded');
  }
  vm.runInContext('closePeerEventsStream();',ctx);
  Object.assign(ctx,startStubs);
  ctx.pollDash=async()=>{calls.pollDash++;};
  ctx.pollContacts=async()=>{calls.pollContacts++;};
  ctx.pollGroups=async()=>{calls.pollGroups++;};

  // 38. A machine check that throws is run again by the retry.
  reset();
  S.set('view','people');
  ctx.checkNewMachines=async()=>{if(++calls.checkNewMachines===1)throw new Error('down');};
  ctx.handleWsMsg({type:'identity.revoked',data:{}});
  for(let i=0;i<4;i++){flushTimers();await flushMicrotasks();}
  assert.equal(calls.pollContacts,2,'contacts refresh is retried once');
  assert.equal(calls.checkNewMachines,2,'the retry repeats the machine check');
  ctx.checkNewMachines=async()=>{calls.checkNewMachines++;};
  reset();

  // 39. An unsettled DM is read again when its outcome event arrives, and
  // never on a timer.
  const origApiOutcome=ctx.api;
  ctx.hydrateDm=origHydrateDm;
  let delivery='pending';
  let reads=0;
  const runTo=async target=>{
    await flushMicrotasks(20);
    while(now<target){advanceTo(Math.min(now+250,target));await flushMicrotasks(20);}
  };
  ctx.api=async path=>{
    if(!path.startsWith('/history?'))return {ok:false};
    reads++;
    return {records:[{msg_id:'m-out',direction:'Outbound',delivery_state:delivery}]};
  };
  const triggers={
    presence:()=>ctx.handleWsMsg({type:'presence.online',data:{agent_id:ALICE}}),
    resync:()=>ctx.handleWsMsg({type:'resync'}),
    'ws open':()=>ctx.catchUpAfterWsOpen(),
    'opening the DM':()=>ctx.mountDm(),
  };
  for(const [name,trigger] of Object.entries(triggers)){
    for(const [state,raw] of [['queued','pending'],['pending_approval','pending_approval'],['ack_unknown','ack_unknown']]){
      reset();
      reads=0;delivery=raw;
      S.set('view','dm');S.set('dmTarget',ALICE);
      const row={text:'w',own:true,state,msg_id:'m-out',timestamp:1};
      setDm([row]);
      trigger();
      await runTo(now+120000);
      assert.equal(row.state,state,name+': still '+state);
      assert.equal(reads,1,name+': one read, no timed re-read');
      assert.equal(timers.size,0,name+': no timer left');
      delivery='delivered';
      ctx.handleWsMsg({type:'direct_send.delivered',data:{agent_id:BOB}});
      await runTo(now+1000);
      assert.equal(reads,1,name+': the outcome of another DM reads nothing');
      ctx.handleWsMsg({type:'direct_send.delivered',data:{agent_id:ALICE}});
      await runTo(now+1000);
      assert.equal(row.state,'delivered',name+': '+state+' settles on the outcome event');
      assert.equal(reads,2);
    }
  }

  // 40. An unsettled send reads /history once after its response: the outcome
  // event may have arrived first. After that only an event reads it.
  const dmIn=getEl('dm-in');
  for(const [resp,state,unsettled] of [
    [{ok:true,outcome:'queued'},'queued',true],
    [{ok:false,reason:'queued_pending_approval',error:'held'},'pending_approval',true],
    [{ok:false,outcome:'ack_unknown',error:'timeout'},'ack_unknown',true],
    [{ok:true,outcome:'delivered'},'delivered',false],
  ]){
    for(const deliveredBeforeResponse of [false,true]){
      if(deliveredBeforeResponse&&!unsettled)continue;
      reset();
      reads=0;
      delivery=deliveredBeforeResponse?'delivered':(state==='queued'?'pending':state);
      S.set('view','dm');S.set('dmTarget',ALICE);
      setDm([]);
      let payload='';
      ctx.api=async(path,opt)=>{
        if(path==='/direct/send'){payload=JSON.parse(opt.body).payload;return resp;}
        if(!path.startsWith('/history?'))return {ok:false};
        reads++;
        return {records:[{msg_id:'m-sent',direction:'Outbound',author_agent:ME,sent_at_ms:now,payload,delivery_state:delivery}]};
      };
      dmIn.value='hello '+state;
      await ctx.sendDm();
      const sent=vm.runInContext("dmHistory['"+ALICE+"'][0]",ctx);
      await runTo(now+120000);
      assert.equal(reads,unsettled?1:0,state+' send: reads of /history');
      assert.equal(sent.state,deliveredBeforeResponse?'delivered':state);
      assert.equal(timers.size,0);
      if(unsettled&&!deliveredBeforeResponse){
        delivery='delivered';
        ctx.handleWsMsg({type:'direct_send.delivered',data:{agent_id:ALICE}});
        await runTo(now+1000);
        assert.equal(sent.state,'delivered',state+' send settles on the event');
      }
    }
  }
  ctx.api=origApiOutcome;
  ctx.hydrateDm=async t=>{calls.hydrateDm.push(t);};
  setDm([]);

  // 41. Catch-up of the board and files views: one retry, one request at a time.
  const catchUps={
    'ws open':()=>ctx.catchUpAfterWsOpen(),
    resync:()=>{ctx.handleWsMsg({type:'resync'});flushTimers();},
  };
  for(const [app,poll,event] of [['board','pollBoard','task:changed'],['files','pollTransfers','file:progress']]){
    for(const [name,catchUp] of Object.entries(catchUps)){
      reset();
      S.set('view','space');S.set('spaceApp',app);
      ctx[poll]=async()=>{calls[poll]++;return false;};
      catchUp();
      await flushMicrotasks();
      assert.equal(calls[poll],1,name+' refreshes '+app);
      for(let i=0;i<4;i++){flushTimers();await flushMicrotasks();}
      assert.equal(calls[poll],2,name+' retries '+app+' once');
      assert.equal(timers.size,0);

      reset();
      const pending=[];
      ctx[poll]=()=>{calls[poll]++;return new Promise(res=>pending.push(res));};
      ctx.handleWsMsg({type:event,data:{}});
      flushTimers();
      assert.equal(calls[poll],1);
      catchUp();
      await flushMicrotasks();
      assert.equal(calls[poll],1,name+' does not overlap a running '+app+' refresh');
      pending[0]();
      await flushMicrotasks();
      assert.equal(calls[poll],2,name+' refreshes '+app+' after the running one');

      ctx.handleWsMsg({type:event,data:{}});
      flushTimers();
      S.set('view','people');
      pending[1]();
      await flushMicrotasks();
      assert.equal(calls[poll],2,app+' is not fetched after the user left');
    }
    ctx[poll]=async()=>{calls[poll]++;};
  }

  // An older transfers response does not replace a newer one, whoever asked.
  reset();
  const transferReplies=[];
  ctx.api=()=>new Promise(res=>transferReplies.push(res));
  const older=origPollTransfers(),newer=origPollTransfers();
  transferReplies[1]({transfers:[{filename:'new.bin'}]});
  await newer;
  transferReplies[0]({transfers:[{filename:'old.bin'}]});
  await older;
  assert(getEl('file-transfers').innerHTML.includes('new.bin'),'the newer transfers response stays');
  ctx.api=origApiOutcome;

  // 42. Churn does not delay a refresh that is already queued.
  reset();
  S.set('view','home');
  ctx.handleWsMsg({type:'status',data:{}});
  const queuedAt=now;
  advanceTo(queuedAt+50);
  ctx.handleWsMsg({type:'presence.offline',data:{}});
  advanceTo(queuedAt+150);
  assert.equal(calls.pollDash,1,'status keeps its 150 ms delay');
  await flushMicrotasks();
  ctx.handleWsMsg({type:'status',data:{}});
  advanceTo(now+50);
  ctx.handleWsMsg({type:'presence.offline',data:{}});
  advanceTo(now+100);
  assert.equal(calls.pollDash,2,'also when the churn gap is running');

  // 43. Joined-group events refresh the network view, only while it is open.
  reset();
  S.set('view','network');
  ctx.handleWsMsg({type:'group.member_changed',data:{group_id:'g1'}});
  flushTimers();
  assert.equal(calls.pollNetworkView,1,'group.* refreshes the network view');
  reset();
  S.set('view','people');
  ctx.handleWsMsg({type:'group.member_changed',data:{group_id:'g1'}});
  flushTimers();
  assert.equal(calls.pollNetworkView,0,'group.* leaves a closed network view alone');

  // 44. endSession clears timers that /peers/events asked for.
  reset();
  S.set('view','network');
  ctx.schedulePeerEventsRefresh();
  assert.equal(timers.size,1);
  vm.runInContext("endSession('done',false);",ctx);
  assert.equal(vm.runInContext('Object.keys(pushRefreshTimers).length',ctx),0,'no refresh timer after the session ended');
  vm.runInContext("sessionExpired=false;SESSION_TOKEN='test-token';",ctx);

  // 45. People joins the contacts request that startup has in flight.
  reset();
  S.set('view','people');
  let releaseContacts=null;
  ctx.pollContacts=()=>{calls.pollContacts++;return new Promise(res=>{releaseContacts=res;});};
  ctx.startPushRefresh('contacts',ctx.refreshContactsAndMachines);
  const mounted=ctx.mountPeople();
  assert.equal(calls.pollContacts,1,'no second /contacts request');
  releaseContacts();
  await mounted;
  await flushMicrotasks();
  assert.equal(calls.pollContacts,1);
  ctx.pollContacts=async()=>{calls.pollContacts++;};
  await ctx.mountPeople();
  assert.equal(calls.pollContacts,2,'a later mount fetches contacts itself');
  reset();

  console.log('PASS gui_push_events_replace_setinterval_polling');
})();
"#;
    run_gui_node_behavior("gui_push_events_replace_setinterval_polling", &script);
}

/// Issue #2443: the GUI must use x0x / mootstone.com naming, not the old
/// 'x0x communitas' title or the 'showcase application' self-description.
#[test]
fn gui_issue2443_branding_uses_x0x_naming() {
    let html = x0x_gui::INDEX_HTML;
    assert!(html.contains("<title>x0x</title>"), "document title is x0x");
    assert!(
        html.contains(r#"<div class="sb-logo">x0x<span>mootstone.com</span></div>"#),
        "sidebar logo reads x0x mootstone.com"
    );
    let lower = html.to_lowercase();
    assert!(
        !lower.contains("communitas"),
        "no 'communitas' wording left in the GUI"
    );
    assert!(
        !lower.contains("showcase application"),
        "no 'showcase application' wording left in the GUI"
    );
    assert!(
        html.contains("textContent='x0x '+(h.version||'')"),
        "status bar shows x0x plus the daemon version"
    );
}

/// Issue #2443: newcomers get a dismissible first-run panel on the dashboard.
#[test]
fn gui_issue2443_first_run_panel_hooks_exist() {
    let html = x0x_gui::INDEX_HTML;
    for needle in [
        "function renderFirstRunPanel()",
        "function shouldShowFirstRun()",
        "function dismissFirstRun()",
        "function saveFirstRunName()",
        "${renderFirstRunPanel()}<div id=\"h-upgrade-banner\"",
        "id=\"first-run-panel\"",
        "id=\"first-run-step-name\"",
        "id=\"first-run-step-connect\"",
        "id=\"first-run-step-message\"",
        "id=\"first-run-dismiss\"",
        "https://mootstone.com",
        "const FIRST_RUN_DISMISSED_KEY='first_run_dismissed'",
    ] {
        assert!(
            html.contains(needle),
            "first-run panel hook missing: {needle}"
        );
    }
}

/// Issue #2443: first-run panel visibility, dismissal persistence, and the
/// inline display-name save, exercised offline in Node.
#[test]
fn gui_issue2443_first_run_panel_behavior() {
    run_gui_node_behavior(
        "issue 2443 first-run panel check",
        r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeClassList(){
  const s=new Set();
  return {add(...a){a.forEach(x=>s.add(x))},remove(...a){a.forEach(x=>s.delete(x))},
    toggle(){return false},contains(x){return s.has(x)}};
}
function makeEl(id=''){
  return {
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],classList:makeClassList(),
    appendChild(c){this.children.push(c);return c},remove(){this.removed=true},focus(){this.focused=true},
    querySelector(){return null},querySelectorAll(){return []},addEventListener(){},
    setAttribute(){},getAttribute(){return null},removeAttribute(){},scrollTop:0,scrollHeight:0,
  };
}
function boot(seed){
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
  const store=new Map(Object.entries(seed||{}));
  const storage={getItem:k=>store.has(k)?store.get(k):null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)};
  const ctx=vm.createContext({
    console,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  return {ctx,els,store,getEl};
}

// 1. Fresh browser, no display name: the dashboard leads with the panel.
{
  const {ctx,getEl}=boot();
  assert.equal(ctx.shouldShowFirstRun(),true,'panel offered to a newcomer');
  const home=ctx.renderHome();
  assert(home.startsWith('<section class="first-run" id="first-run-panel"'),'dashboard starts with the first-run panel');
  for(const id of ['first-run-step-name','first-run-step-connect','first-run-step-message','first-run-dismiss','first-run-skip']){
    assert(home.includes('id="'+id+'"'),'panel contains '+id);
  }
  assert(home.includes('https://mootstone.com'),'panel links to mootstone.com');
  const panel=getEl('first-run-panel');
  ctx.dismissFirstRun();
  assert.equal(panel.removed,true,'dismiss removes the panel element');
  assert.equal(ctx.shouldShowFirstRun(),false,'dismissed panel stays hidden');
  assert(!ctx.renderHome().includes('first-run-panel'),'dashboard omits a dismissed panel');
}

// 2. Dismissal survives a reload (same localStorage contents).
{
  const {ctx}=boot({x0x_v2_first_run_dismissed:'true'});
  assert.equal(ctx.shouldShowFirstRun(),false,'dismissal persisted in localStorage');
  assert(!ctx.renderHome().includes('first-run-panel'),'no panel after reload once dismissed');
}

// 3. A saved display name means the newcomer has already started: no panel.
{
  const {ctx}=boot({x0x_v2_display_name:'"Robin"'});
  assert.equal(ctx.shouldShowFirstRun(),false,'named profile hides the panel');
  const home=ctx.renderHome();
  assert(!home.includes('first-run-panel'),'no panel for a named profile');
  assert(home.includes('<h2>Dashboard</h2>'),'dashboard still renders');
}

// 4. Inline name save stores the trimmed name, updates the sidebar, hides the panel.
{
  const {ctx,getEl,store}=boot();
  const input=getEl('first-run-name');
  input.value='   ';
  ctx.saveFirstRunName();
  assert.equal(store.has('x0x_v2_display_name'),false,'blank name is not saved');
  assert.equal(input.focused,true,'blank save refocuses the input');
  input.value='  Robin ';
  const panel=getEl('first-run-panel');
  ctx.saveFirstRunName();
  assert.equal(store.get('x0x_v2_display_name'),'"Robin"','trimmed display name saved');
  assert.equal(getEl('sb-name').textContent,'Robin','sidebar shows the new name');
  assert.equal(panel.removed,true,'panel closes once a name is saved');
  assert.equal(ctx.shouldShowFirstRun(),false,'panel stays hidden after naming');
}

console.log('PASS gui_issue2443_first_run_panel_behavior');
"#,
    );
}

/// Issue #2443: both About-page variants (parked features shown or hidden)
/// describe the x0x app, and neither calls it a showcase application.
#[test]
fn gui_issue2443_about_variants_use_x0x_naming() {
    run_gui_node_behavior(
        "issue 2443 About variants check",
        r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeEl(id=''){
  return {id,innerHTML:'',textContent:'',value:'',style:{},children:[],
    classList:{add(){},remove(){},toggle(){return false},contains(){return false}},
    appendChild(c){this.children.push(c);return c},remove(){},focus(){},
    querySelector(){return null},querySelectorAll(){return []},addEventListener(){},
    setAttribute(){},getAttribute(){return null},removeAttribute(){}};
}
const els=new Map();
const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
const store=new Map();
const storage={getItem:k=>store.has(k)?store.get(k):null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)};
const ctx=vm.createContext({
  console,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
  setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
  location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
  history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
  navigator:{clipboard:{writeText:async()=>{}}},
  matchMedia:()=>({matches:false,addEventListener(){}}),
  document:{body:makeEl('body'),getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
    createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible'},
  confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
  btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
});
ctx.window=ctx;ctx.globalThis=ctx;
vm.runInContext(script,ctx);
for(const parked of [false,true]){
  ctx.setShowParked(parked);
  assert.equal(ctx.isShowParked(),parked);
  const about=ctx.renderAbout();
  assert(about.includes('<h1>x0x</h1>'),'About heading is x0x (parked='+parked+')');
  assert(about.includes('This is the <strong>x0x</strong> app'),'About intro names the x0x app (parked='+parked+')');
  assert(!about.toLowerCase().includes('showcase application'),'no showcase wording (parked='+parked+')');
  assert(!about.toLowerCase().includes('communitas'),'no communitas wording (parked='+parked+')');
}
console.log('PASS gui_issue2443_about_variants_use_x0x_naming');
"#,
    );
}

/// Issue #2438: the sign-in overlay uses held-claim push (no polling timers),
/// keeps main's push-only setInterval count, and wording says per-machine key.
#[test]
fn gui_issue2438_pairing_overlay_and_wording() {
    let html = x0x_gui::INDEX_HTML;
    for needle in [
        r#"id="pair-box""#,
        r#"id="pair-code""#,
        r#"id="pair-retry-btn""#,
        "async function startPairing()",
        "async function awaitPairingApproval(",
        "'/auth/pair'",
        "'/auth/pair/claim'",
        "x0x approve <span id=\"pair-code-cmd\">",
        "async function recoverSessionAfter401(",
    ] {
        assert!(html.contains(needle), "pairing hook missing: {needle}");
    }
    for forbidden in ["pollPairing", "pairPollTimer"] {
        assert!(
            !html.contains(forbidden),
            "claim polling symbol must not exist in GUI: {forbidden}"
        );
    }
    assert!(
        html.matches("setInterval(").count() <= 2,
        "GUI must not add setInterval loops beyond main's 2"
    );
    let root = env!("CARGO_MANIFEST_DIR");
    for file in [
        "README.md",
        "SKILL.md",
        "docs/ecosystem.md",
        "docs/identity-architecture.md",
        "src/revocation.rs",
        "crates/x0x-identity/src/identity.rs",
    ] {
        let text = std::fs::read_to_string(std::path::Path::new(root).join(file))
            .unwrap_or_else(|e| panic!("read {file}: {e}"));
        assert!(
            !text.to_lowercase().contains("hardware-pinned"),
            "{file} still calls the machine key hardware-pinned"
        );
        assert!(
            text.to_lowercase().contains("per-machine key"),
            "{file} should say per-machine key"
        );
    }
}

/// Issue #2438: pairing makes one /auth/pair request and one held
/// /auth/pair/claim request with zero timers; expiry/disconnect offers manual
/// retry without scheduling any timer; stopPairing aborts the in-flight claim.
#[test]
fn gui_issue2438_pairing_push_no_polling_behavior() {
    run_gui_node_behavior(
        "issue 2438 push pairing check",
        r#"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeClassList(){
  const s=new Set();
  return {add(...a){a.forEach(x=>s.add(x))},remove(...a){a.forEach(x=>s.delete(x))},
    toggle(){return false},contains(x){return s.has(x)}};
}
function makeEl(id=''){
  return {
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],classList:makeClassList(),
    appendChild(c){this.children.push(c);return c},remove(){},focus(){},
    querySelector(){return null},querySelectorAll(){return []},addEventListener(){},
    setAttribute(){},getAttribute(){return null},removeAttribute(){},
  };
}
function boot(fetchImpl){
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
  const store=new Map();
  const storage={getItem:k=>store.has(k)?store.get(k):null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)};
  let timeouts=0,intervals=0;
  const ctx=vm.createContext({
    console,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,AbortController,
    setTimeout:()=>{timeouts++;return timeouts},clearTimeout:()=>{},
    setInterval:()=>{intervals++;return intervals},clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm:()=>true,prompt:()=>null,fetch:fetchImpl,WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  ctx.closeActiveWs=()=>{};
  ctx.startGuiActive=()=>{ctx._started=(ctx._started||0)+1;};
  const resetCounts=()=>{timeouts=0;intervals=0;};
  return {ctx,els,store,getEl,counts:()=>({timeouts,intervals}),resetCounts};
}

(async()=>{
  // 1. Happy path: exactly one POST /auth/pair and one held POST /auth/pair/claim, zero timers.
  const calls=[];
  let resolveClaim=null;
  const {ctx,getEl,store,counts,resetCounts}=boot(async(url,opts)=>{
    calls.push({url,body:opts&&opts.body,signal:opts&&opts.signal});
    if(url.endsWith('/auth/pair')){
      return {ok:true,status:200,json:async()=>({code:'654321',pairing_id:'pid-1',expires_in:300})};
    }
    if(url.endsWith('/auth/pair/claim')){
      return new Promise(res=>{resolveClaim=res;});
    }
    throw new Error('unexpected '+url);
  });
  resetCounts();
  const pairingDone=ctx.startPairing();
  await new Promise(r=>setImmediate(r));
  assert.equal(calls.length,2,'one start + one held claim');
  assert(calls[0].url.endsWith('/auth/pair'));
  assert(calls[1].url.endsWith('/auth/pair/claim'));
  assert.equal(getEl('pair-code').textContent,'654321');
  assert.equal(getEl('pair-status').textContent,'Waiting for approval…');
  assert.equal(counts().timeouts,0,'no pairing poll timers');
  assert.equal(counts().intervals,0,'no pairing intervals');
  resolveClaim({ok:true,status:200,json:async()=>({status:'approved',session_token:'sess-ok',idle_timeout_secs:1800})});
  await pairingDone;
  assert.equal(store.get('x0x_session_token'),'sess-ok','session accepted');
  assert.equal(ctx._started,1,'GUI started after approval');
  assert.equal(calls.length,2,'never polled claim');
  assert.equal(counts().timeouts,0,'still zero timers after approval');

  // 2. Expiry/cancel pushed by server: shows expired status and manual retry button, zero timers.
  const expCalls=[];
  const b2=boot(async(url)=>{
    expCalls.push(url);
    if(url.endsWith('/auth/pair')){
      return {ok:true,status:200,json:async()=>({code:'111222',pairing_id:'pid-2',expires_in:300})};
    }
    return {ok:true,status:200,json:async()=>({status:'unknown'})};
  });
  b2.resetCounts();
  await b2.ctx.startPairing();
  assert.equal(expCalls.length,2,'no automatic restart after expiry');
  assert.equal(b2.getEl('pair-code').textContent,'------');
  assert.equal(b2.getEl('pair-retry-btn').style.display,'inline-block','manual retry shown');
  assert.equal(b2.counts().timeouts,0,'no restart timer on expiry');

  // 3. Dropped connection: clear status + manual retry, zero timers.
  const dropCalls=[];
  const b3=boot(async(url)=>{
    dropCalls.push(url);
    if(url.endsWith('/auth/pair')){
      return {ok:true,status:200,json:async()=>({code:'333444',pairing_id:'pid-3',expires_in:300})};
    }
    throw new Error('ECONNRESET');
  });
  b3.resetCounts();
  await b3.ctx.startPairing();
  assert.equal(dropCalls.length,2,'no silent retry on connection drop');
  assert.equal(b3.getEl('pair-retry-btn').style.display,'inline-block','manual retry shown on drop');
  assert.equal(b3.counts().timeouts,0,'no retry timer on drop');

  // 4. Closing overlay aborts the held claim request cleanly.
  let claimSignal=null;
  const b4=boot(async(url,opts)=>{
    if(url.endsWith('/auth/pair')){
      return {ok:true,status:200,json:async()=>({code:'555666',pairing_id:'pid-4',expires_in:300})};
    }
    claimSignal=opts.signal;
    return new Promise((_,rej)=>{
      opts.signal.addEventListener('abort',()=>rej(new Error('aborted')));
    });
  });
  b4.resetCounts();
  const p4=b4.ctx.startPairing();
  await new Promise(r=>setImmediate(r));
  assert(claimSignal&&!claimSignal.aborted,'held claim active');
  b4.ctx.hideSessionOverlay();
  assert.equal(claimSignal.aborted,true,'hideSessionOverlay aborts held claim');
  await p4;
  assert.equal(b4.counts().timeouts,0,'zero timers after abort');

  console.log('PASS gui_issue2438_pairing_push_no_polling_behavior');
})().catch(e=>{console.error(e);process.exit(1);});
"#,
    );
}

/// Issue #2909: Space and DM messages use `x0x.msg.v1` on the wire, keep the
/// aliases that GUIs up to v0.71 read, and all three inbound formats render.
#[test]
fn gui_issue2909_chat_envelope_round_trip() {
    run_gui_node_behavior(
        "x0x.msg.v1 chat envelope check",
        r##"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeEl(id=''){
  return {
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],
    classList:{add(){},remove(){},toggle(){},contains(){return false}},
    appendChild(c){this.children.push(c);return c},remove(){},focus(){},
    querySelector(){return null},querySelectorAll(){return []},addEventListener(){},
    setAttribute(){},getAttribute(){return null},removeAttribute(){},
    scrollTop:0,scrollHeight:0,clientHeight:0,
  };
}
const b64=s=>Buffer.from(s,'utf8').toString('base64');
const b64Json=o=>b64(JSON.stringify(o));
const unb64=s=>JSON.parse(Buffer.from(s,'base64').toString('utf8'));
const settle=async()=>{for(let i=0;i<20;i++)await Promise.resolve()};
(async()=>{
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
  const store=new Map();
  const storage={getItem:k=>store.has(k)?store.get(k):null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)};
  const ctx=vm.createContext({
    console,crypto,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  const S=vm.runInContext('S',ctx),LS=vm.runInContext('LS',ctx);
  const dmHistory=vm.runInContext('dmHistory',ctx),chatHistory=vm.runInContext('chatHistory',ctx);
  const threadReplies=vm.runInContext('threadReplies',ctx);
  const ME='00'.repeat(32),ALICE='aa'.repeat(32),MALLORY='cc'.repeat(32);
  const SID='33'.repeat(32),GID='44'.repeat(32),ENC='55'.repeat(32);
  S.set('agentId',ME);
  LS.set('display_name','Me');
  S.set('groups',[
    {group_id:SID,name:'Plain',policy:{confidentiality:'none'}},
    {group_id:ENC,name:'Encrypted',policy:{confidentiality:'mls_encrypted'}},
  ]);
  ctx.isEncryptedSpace=sid=>sid===ENC;
  ctx.renderSidebar=()=>{};ctx.toast=()=>{};
  ctx.refreshUnsettledDm=()=>{};
  const published=[];
  ctx.wsPub=(topic,obj)=>published.push({topic,obj});
  const history=new Map();
  let sentDm=null;
  ctx.api=async(path,opt)=>{
    if(path==='/direct/send'){sentDm=JSON.parse(opt.body).payload;return {ok:true,outcome:'delivered'}}
    if(path==='/groups/'+SID+'/state')return {ok:true,group_id:GID};
    if(path.startsWith('/history?'))return {ok:true,records:history.get(new URL('http://l'+path).searchParams.get('scope'))||[]};
    if(path.endsWith('/secure/decrypt'))return {ok:true,payload_b64:JSON.parse(opt.body).ciphertext_b64};
    return {ok:true};
  };

  const topic=ctx.getChannelTopic(SID,'dev');
  vm.runInContext('currentChannelTopic='+JSON.stringify(topic),ctx);
  S.set('view','space');S.set('spaceApp','chat');S.set('spaceId',SID);S.set('channel','dev');
  const key=SID+'_dev';
  const inbound=async(origin,payload,on=topic)=>{
    ctx.handleWsMsg({type:'message',topic:on,origin,payload:typeof payload==='string'?b64(payload):b64Json(payload)});
    await settle();
  };
  const last=()=>chatHistory[key][chatHistory[key].length-1];
  const v1=f=>({schema:'x0x.msg.v1',ts:1000,...f});

  // Outbound Space text.
  getEl('chat-in').value='first 🌍';
  await ctx.sendSpaceChat();
  const sent=published.pop().obj;
  assert.equal(sent.schema,'x0x.msg.v1');
  assert.equal(sent.kind,'text');
  assert.equal(sent.body,'first 🌍');
  assert.equal(sent.channel,'dev');
  assert.equal(sent.sender_id,ME);
  assert.equal(sent.sender_name,'Me');
  assert.equal(typeof sent.ts,'number');
  assert.equal(sent.text,sent.body,'transition alias');
  assert.equal(sent.timestamp,sent.ts,'transition alias');
  assert.equal(last().text,'first 🌍');
  assert.equal(last().own,true);

  // The emitted envelope reads back; the verified origin wins over sender_id.
  await inbound(ALICE,{...sent,id:'a-1',sender_id:ME,own:true});
  assert.equal(last().text,'first 🌍');
  assert.equal(last().sender_id,ALICE);
  assert.equal(last().own,false);

  // Replies quote the local parent, not text the replier supplies.
  await inbound(ALICE,v1({id:'a-2',kind:'text',body:'a reply',parent_id:'a-1',quote_text:'forged',quote_name:'forged'}));
  assert.equal(last().quote_id,'a-1');
  assert.equal(last().quote_text,'first 🌍');
  await inbound(ALICE,v1({id:'a-3',kind:'text',body:'orphan reply',parent_id:'gone'}));
  assert.equal(last().quote_text,'Earlier message');

  ctx.setQuote('a-1');
  getEl('chat-in').value='quoting';
  await ctx.sendSpaceChat();
  const reply=published.pop().obj;
  assert.equal(reply.parent_id,'a-1');
  assert.equal(reply.quote_id,'a-1');
  assert.equal(last().quote_text,'first 🌍');

  // Edits: only the verified author of the target may replace it.
  await inbound(MALLORY,v1({id:'x-1',kind:'edit',body:'hijack',replaces_id:'a-1',sender_id:ALICE}));
  assert.equal(chatHistory[key].find(m=>m.id==='a-1').text,'first 🌍');
  await inbound(ALICE,v1({id:'a-4',kind:'edit',body:'fixed',replaces_id:'a-1'}));
  assert.equal(chatHistory[key].find(m=>m.id==='a-1').text,'fixed');
  await inbound(ALICE,{type:'edit',msg_id:'a-1',text:'fixed again'});
  assert.equal(chatHistory[key].find(m=>m.id==='a-1').text,'fixed again');

  // Reactions.
  await inbound(ALICE,v1({id:'a-5',kind:'reaction',body:'👍',emoji:'👍',parent_id:'a-1'}));
  assert.equal(ctx.getReactions(key,'a-1')['👍'].join(),ALICE);
  await inbound(ALICE,v1({id:'a-6',kind:'reaction',body:'👍',emoji:'👍',parent_id:'a-1',action:'remove'}));
  assert.equal(ctx.getReactions(key,'a-1')['👍'],undefined);
  ctx.toggleReaction(key,'a-1','🎉');
  const rxn=published.pop().obj;
  assert.equal(rxn.schema,'x0x.msg.v1');
  assert.deepEqual([rxn.kind,rxn.parent_id,rxn.emoji,rxn.action,rxn.body],['reaction','a-1','🎉','add','🎉']);
  assert.deepEqual([rxn.type,rxn.msg_id,rxn.text],['reaction','a-1',undefined]);
  getEl('edit-'+sent.id).value='first, edited';
  await ctx.confirmEdit(key,sent.id);
  const edit=published.pop().obj;
  assert.deepEqual([edit.kind,edit.replaces_id,edit.body],['edit',sent.id,'first, edited']);
  assert.deepEqual([edit.type,edit.msg_id,edit.text],['edit',sent.id,'first, edited']);

  // Unknown kinds show their body, or nothing.
  await inbound(ALICE,v1({id:'a-7',kind:'poll',body:'Lunch?'}));
  assert.equal(last().text,'Lunch?');
  const count=chatHistory[key].length;
  await inbound(ALICE,v1({id:'a-8',kind:'poll'}));
  assert.equal(chatHistory[key].length,count);

  // Unversioned GUI JSON and plain text.
  await inbound(ALICE,{id:'l-1',text:'legacy',sender_id:ALICE,sender_name:'Alice',timestamp:2000,channel:'dev'});
  assert.equal(last().text,'legacy');
  assert.equal(last().timestamp,2000);
  await inbound(ALICE,'plain group text');
  assert.equal(last().text,'plain group text');
  assert.equal(typeof last().timestamp,'number');

  // An unversioned object cannot smuggle in an unchecked reply target, and a
  // reply must not bring back deleted text.
  await inbound(ALICE,{id:'l-2',text:'bad target',reply_to:'<x>',timestamp:2100});
  assert.equal(last().quote_id,'');
  await inbound(ALICE,v1({id:'del-1',kind:'text',body:'secret'}));
  await inbound(ALICE,{type:'delete',msg_id:'del-1'});
  await inbound(ALICE,v1({id:'del-2',kind:'text',body:'about that',parent_id:'del-1'}));
  assert.equal(last().quote_text,'Earlier message');

  // Threads.
  S.set('threadId','a-1');
  getEl('thread-in').value='in thread';
  getEl('thread-broadcast').checked=false;
  await ctx.sendThreadReply();
  const threaded=published.pop();
  assert.equal(threaded.topic,ctx.getThreadTopic(SID,'a-1'));
  assert.deepEqual([threaded.obj.parent_id,threaded.obj.thread_root],['a-1','a-1']);
  await inbound(ALICE,v1({id:'t-1',kind:'text',body:'thread answer',parent_id:'a-1'}),threaded.topic);
  assert.equal(threadReplies['a-1'].map(m=>m.text).join(),'in thread,thread answer');

  // An encrypted Space still refuses every frame that is not encrypted.
  const encTopic=ctx.getChannelTopic(ENC,'general');
  await inbound(MALLORY,'plain spoof',encTopic);
  await inbound(MALLORY,v1({id:'e-0',kind:'text',body:'v1 spoof'}),encTopic);
  assert.equal(chatHistory[ENC+'_general'],undefined);
  await inbound(ALICE,{v:1,enc:true,ciphertext_b64:b64Json(v1({id:'e-1',kind:'text',body:'sealed'}))},encTopic);
  assert.equal(chatHistory[ENC+'_general'].map(m=>m.text).join(),'sealed');

  // Channel history. A v1 message may omit channel; its topic decides.
  delete chatHistory[key];store.clear();
  const row=(msg_id,sent_at_ms,payload)=>({msg_id,direction:'Inbound',author_agent:ALICE,sent_at_ms,payload});
  history.set('topic:'+topic,[
    row('h-5',5000,b64Json(v1({id:'c-5',kind:'reaction',emoji:'👍',body:'👍',parent_id:'c-1'}))),
    row('h-4',4000,b64('plain in history')),
    row('h-3',3000,b64Json({id:'c-3',text:'legacy in history',timestamp:3000,channel:'dev'})),
    row('h-2',2000,b64Json(v1({id:'c-2',kind:'text',body:'v1 reply',parent_id:'c-1',ts:2000}))),
    row('h-1',1000,b64Json(v1({id:'c-1',kind:'text',body:'v1 in history'}))),
  ]);
  await ctx.hydrateChannel(SID,'dev');
  assert.equal(chatHistory[key].map(m=>m.text).join('|'),'v1 in history|v1 reply|legacy in history|plain in history');
  assert.equal(chatHistory[key][1].quote_text,'v1 in history');

  // A plain-text message received live is not repeated by its history row.
  await inbound(ALICE,'live plain');
  history.set('topic:'+topic,[row('h-6',last().timestamp-2000,b64('live plain'))]);
  await ctx.hydrateChannel(SID,'dev');
  assert.equal(chatHistory[key].filter(m=>m.text==='live plain').length,1);

  // DMs: send, then adopt the history row and suppress the redelivery.
  S.set('view','dm');S.set('dmTarget',ALICE);
  getEl('dm-in').value='dm hello';
  await ctx.sendDm();
  const dm=unb64(sentDm);
  assert.deepEqual([dm.schema,dm.kind,dm.body,dm.text],['x0x.msg.v1','text','dm hello','dm hello']);
  assert.equal(typeof dm.ts,'number');
  history.set('dm:'+ALICE,[
    row('d-2',dm.ts+1,b64Json(v1({id:'d-2',kind:'text',body:'dm reply',parent_id:dm.id,ts:dm.ts+1}))),
    {msg_id:'d-1',direction:'Outbound',author_agent:ME,sent_at_ms:dm.ts,payload:sentDm,delivery_state:'delivered'},
  ]);
  await ctx.hydrateDm(ALICE);
  assert.equal(dmHistory[ALICE].map(m=>m.text).join('|'),'dm hello|dm reply');
  assert.equal(dmHistory[ALICE][1].quote_id,dm.id);
  const receive=payload=>ctx.handleWsMsg({type:'direct_message',sender:ALICE,payload,received_at:dm.ts+10});
  receive(history.get('dm:'+ALICE)[0].payload);
  assert.equal(dmHistory[ALICE].length,2);
  receive(b64Json(v1({id:'d-3',kind:'edit',body:'dm edit',replaces_id:'d-2'})));
  assert.equal(dmHistory[ALICE][2].edited,true);
  receive(b64Json(v1({id:'d-4',kind:'poll',body:'<img src=x>'})));
  receive(b64Json({text:'dm legacy',sender_name:'Alice',ts:9}));
  receive(b64('dm plain'));
  assert.equal(dmHistory[ALICE].slice(3).map(m=>m.text).join('|'),'<img src=x>|dm legacy|dm plain');
  const box=makeEl();
  dmHistory[ALICE].forEach(m=>ctx.appendChatMsg(box,m));
  const rendered=box.children.map(c=>c.innerHTML).join('');
  assert(rendered.includes('(edited)')&&rendered.includes('&lt;img src=x&gt;')&&!rendered.includes('<img src=x>'));

  console.log('PASS gui_issue2909_chat_envelope_round_trip');
})().catch(e=>{console.error(e);process.exit(1)});
"##,
    );
}

/// XX-318: GUI UTC receive timestamps never label sender-claimed clocks or
/// own/outbound messages as "Received (UTC)", never duplicate "Z UTC", and
/// preserve hydration of true daemon receive times.
#[test]
fn xx318_gui_utc_timestamps_distinguish_receive_and_sender_clocks() {
    run_gui_node_behavior(
        "XX-318 GUI UTC clock labeling check",
        r##"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeEl(id=''){
  const el={
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],parentNode:null,
    classList:{add(){},remove(){},toggle(){},contains(){return false}},
    appendChild(c){c.parentNode=this;this.children.push(c);return c},
    replaceWith(next){
      if(!this.parentNode)return;
      const idx=this.parentNode.children.indexOf(this);
      if(idx>=0){next.parentNode=this.parentNode;this.parentNode.children[idx]=next}
    },
    get firstChild(){return this.children[0]||null},
    remove(){},focus(){},querySelector(){return null},querySelectorAll(){return []},
    addEventListener(){},setAttribute(){},getAttribute(){return null},removeAttribute(){},
    scrollTop:0,scrollHeight:0,clientHeight:0,
  };
  return el;
}
const b64=s=>Buffer.from(s,'utf8').toString('base64');
const b64Json=o=>b64(JSON.stringify(o));
const settle=async()=>{for(let i=0;i<20;i++)await Promise.resolve()};
(async()=>{
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
  const store=new Map();
  const storage={getItem:k=>store.has(k)?store.get(k):null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)};
  const ctx=vm.createContext({
    console,crypto,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  const S=vm.runInContext('S',ctx);
  const dmHistory=vm.runInContext('dmHistory',ctx);
  const ME='00'.repeat(32),ALICE='aa'.repeat(32),SID='33'.repeat(32);
  S.set('agentId',ME);
  ctx.renderSidebar=()=>{};ctx.toast=()=>{};ctx.refreshUnsettledDm=()=>{};

  const SENT_MS=1798645440000, SENT_UTC='2026-12-30T15:44:00.000Z';
  const RECV_MS=1798645440123, RECV_UTC='2026-12-30T15:44:00.123Z';

  // 1. SignedPublic message WITHOUT seen_at_utc must NOT store sender time in received_at_utc.
  const spCache=ctx.normalizeSignedPublicMsg(SID,{
    author_agent_id:ALICE,body:'cache-only',timestamp:SENT_MS,timestamp_utc:SENT_UTC,signature:'sig1'
  }).msg;
  assert.equal(spCache.received_at_utc,'','sender timestamp must never populate received_at_utc');
  assert.equal(spCache.sent_at_utc,SENT_UTC);
  const box1=makeEl();
  ctx.appendChatMsg(box1,spCache,SID);
  const h1=box1.children[0].innerHTML;
  assert(!h1.includes('Received (UTC)'),'cache-only signed-public must not be labeled Received (UTC)');
  assert(h1.includes('Sender claimed time (UTC)'),'cache-only signed-public labeled as sender claimed time');
  assert(h1.includes(SENT_UTC)&&!h1.includes(SENT_UTC+' UTC'),'no redundant Z UTC');

  // 2. SignedPublic message WITH seen_at_utc renders Received (UTC) with exact seen_at_utc.
  const spHist=ctx.normalizeSignedPublicMsg(SID,{
    author_agent_id:ALICE,body:'with-history',timestamp:SENT_MS,timestamp_utc:SENT_UTC,
    seen_at_ms:RECV_MS,seen_at_utc:RECV_UTC,signature:'sig2',msg_id:'11'.repeat(32)
  }).msg;
  assert.equal(spHist.received_at_utc,RECV_UTC);
  const box2=makeEl();
  ctx.appendChatMsg(box2,spHist,SID);
  const h2=box2.children[0].innerHTML;
  assert(h2.includes('title="Received (UTC)"')&&h2.includes(RECV_UTC));
  assert(!h2.includes(RECV_UTC+' UTC'),'no redundant Z UTC');

  // 3. Own SignedPublic and own channel history messages are NEVER labeled Received (UTC).
  const spOwn=ctx.normalizeSignedPublicMsg(SID,{
    author_agent_id:ME,body:'my-msg',timestamp:SENT_MS,timestamp_utc:SENT_UTC,
    seen_at_ms:RECV_MS,seen_at_utc:RECV_UTC,signature:'sig3'
  }).msg;
  assert.equal(spOwn.own,true);
  assert.equal(spOwn.received_at_utc,'','own signed-public message has no received_at_utc');
  const box3=makeEl();
  ctx.appendChatMsg(box3,spOwn,SID);
  assert(!box3.children[0].innerHTML.includes('Received (UTC)'));

  const chOut=await ctx.normalizeChannelHistoryRow(SID,'general',{
    msg_id:'22'.repeat(32),direction:'Outbound',author_agent:ME,
    sent_at_ms:SENT_MS,sent_at_utc:SENT_UTC,seen_at_ms:RECV_MS,seen_at_utc:RECV_UTC,
    payload:b64Json({text:'own channel msg',ts:SENT_MS,channel:'general'}),
  },ME,false,'general');
  assert.equal(chOut.msg.own,true);
  assert.equal(chOut.msg.received_at_utc,'','outbound channel row must not set received_at_utc');
  const box4=makeEl();
  ctx.appendChatMsg(box4,chOut.msg,SID);
  assert(!box4.children[0].innerHTML.includes('Received (UTC)'));
  assert(box4.children[0].innerHTML.includes('Sent (UTC)'));

  // 4. Live DM without daemon receive time leaves received_at_utc empty so hydrateDm can populate it.
  const payloadB64=b64Json({text:'dm hi',ts:SENT_MS});
  ctx.handleWsMsg({type:'direct_message',sender:ALICE,payload:payloadB64});
  assert.equal(dmHistory[ALICE][0].received_at_utc,'','must not fall back to sender data.ts');
  ctx.api=async(path)=>{
    if(path.startsWith('/history?'))return {ok:true,records:[{
      msg_id:'33'.repeat(32),direction:'Inbound',author_agent:ALICE,
      sent_at_ms:SENT_MS,sent_at_utc:SENT_UTC,seen_at_ms:RECV_MS,seen_at_utc:RECV_UTC,
      payload:payloadB64,
    }]};
    if(path==='/files/transfers')return {ok:true,transfers:[{
      transfer_id:'t1',filename:'doc.pdf',direction:'Receiving',status:'Pending',
      total_size:100,bytes_transferred:0,remote_agent_id:ALICE,
      started_at_unix_ms:RECV_MS,started_at_utc:RECV_UTC,
    }]};
    return {ok:true};
  };
  await ctx.hydrateDm(ALICE);
  assert.equal(dmHistory[ALICE][0].received_at_utc,RECV_UTC,'hydrateDm fills true daemon receive time');

  // 5. File transfers view renders UTC without redundant "Z UTC".
  await ctx.pollTransfers();
  await settle();
  assert(getEl('file-transfers').innerHTML.includes(RECV_UTC));
  assert(!getEl('file-transfers').innerHTML.includes(RECV_UTC+' UTC'));
  assert(getEl('file-incoming').innerHTML.includes(RECV_UTC));
  assert(!getEl('file-incoming').innerHTML.includes(RECV_UTC+' UTC'));

  console.log('PASS xx318_gui_utc_timestamps_distinguish_receive_and_sender_clocks');
})().catch(e=>{console.error(e);process.exit(1)});
"##,
    );
}

/// XX-318: Live WebSocket paths reject peer-forged receive/UTC fields, use
/// daemon receive times, upgrade stored signed-public receive times from API
/// history, format pre-2001 ms values without scaling, and render em-dash for
/// missing or out-of-range transfer timestamps.
#[test]
fn xx318_gui_forged_timestamps_and_transfer_fallbacks() {
    run_gui_node_behavior(
        "XX-318 GUI forged timestamps and transfer fallback check",
        r##"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeEl(id=''){
  const el={
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],parentNode:null,
    classList:{add(){},remove(){},toggle(){},contains(){return false}},
    appendChild(c){c.parentNode=this;this.children.push(c);return c},
    replaceWith(next){
      if(!this.parentNode)return;
      const idx=this.parentNode.children.indexOf(this);
      if(idx>=0){next.parentNode=this.parentNode;this.parentNode.children[idx]=next}
    },
    get firstChild(){return this.children[0]||null},
    remove(){},focus(){},querySelector(){return null},querySelectorAll(){return []},
    addEventListener(){},setAttribute(){},getAttribute(){return null},removeAttribute(){},
    scrollTop:0,scrollHeight:0,clientHeight:0,
  };
  return el;
}
const b64=s=>Buffer.from(s,'utf8').toString('base64');
const b64Json=o=>b64(JSON.stringify(o));
const settle=async()=>{for(let i=0;i<20;i++)await Promise.resolve()};
(async()=>{
  const els=new Map();
  const getEl=id=>{
    if(els.has(id))return els.get(id);
    for(const el of els.values()){
      const found=el.children.find(c=>c.id===id);
      if(found)return found;
    }
    const created=makeEl(id);
    els.set(id,created);
    return created;
  };
  const store=new Map();
  const storage={getItem:k=>store.has(k)?store.get(k):null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)};
  const ctx=vm.createContext({
    console,crypto,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  const S=vm.runInContext('S',ctx);
  const dmHistory=vm.runInContext('dmHistory',ctx);
  const chatHistory=vm.runInContext('chatHistory',ctx);
  const threadReplies=vm.runInContext('threadReplies',ctx);
  const ME='00'.repeat(32),ALICE='aa'.repeat(32),SID='33'.repeat(32),CHAN_SID='44'.repeat(32);
  S.set('agentId',ME);
  ctx.renderSidebar=()=>{};ctx.toast=()=>{};ctx.refreshUnsettledDm=()=>{};

  const SENT_MS=1798645440000, SENT_UTC='2026-12-30T15:44:00.000Z';
  const RECV_MS=1798645440123, RECV_UTC='2026-12-30T15:44:00.123Z';
  const API_RECV_MS=1798645440128, API_RECV_UTC='2026-12-30T15:44:00.128Z';
  const COMP_MS=1798645500000, COMP_UTC='2026-12-30T15:45:00.000Z';
  const FORGED_UTC='2001-01-01T00:00:00.000Z';

  // 1. Live SignedPublic handleWsMsg ignores forged seen_at_utc / seen_at_ms / timestamp_utc / msg_id
  //    and uses only the daemon WS frame receive time, then lets API seen_at_utc replace it.
  vm.runInContext(`
    currentSpaceConfidentiality='signed_public';
    signedPublicTopic='x0x.groups.public.${SID}';
    signedPublicSpaceId='${SID}';
    signedPublicGroupId='${SID}';
    signedPublicSeen.clear();
    signedPublicIdByKey.clear();
  `,ctx);
  S.set('view','space');S.set('spaceId',SID);S.set('spaceApp','chat');S.set('channel','general');
  getEl('chat-msgs');
  const forgedSignedPub={
    author_agent_id:ALICE,
    body:'live signed public',
    timestamp:SENT_MS,
    signature:'deadbeef1234567890',
    seen_at_utc:FORGED_UTC,
    seen_at_ms:978307200000,
    timestamp_utc:'1999-01-01T00:00:00.000Z',
    received_at_utc:'2002-02-02T00:00:00.000Z',
    sent_at_utc:'2003-03-03T00:00:00.000Z',
    msg_id:'ff'.repeat(32),
  };
  ctx.handleWsMsg({
    type:'message',
    topic:'x0x.groups.public.'+SID,
    origin:ALICE,
    payload:b64Json(forgedSignedPub),
    received_at:RECV_MS,
    received_at_utc:RECV_UTC,
  });
  await settle();
  const spList=chatHistory[SID+'_general'];
  assert.equal(spList.length,1,'live signed-public message appended');
  assert.equal(spList[0].received_at_utc,RECV_UTC,'live signed-public uses daemon received_at_utc, not forged seen_at_utc');
  assert.equal(spList[0].sent_at_utc,SENT_UTC,'live signed-public derives sent_at_utc from numeric timestamp');
  assert(!ctx.isCanonicalMsgId(spList[0].id),'forged msg_id stripped on live gossip path');
  assert(getEl('chat-msgs').children[0].innerHTML.includes(RECV_UTC));
  assert(!getEl('chat-msgs').children[0].innerHTML.includes(FORGED_UTC));

  // Authoritative API seen_at_utc replaces the live WS receive timestamp on upgrade.
  const canonicalId='1234567890abcdef'.repeat(4);
  const apiNorm=ctx.normalizeSignedPublicMsg(SID,{
    author_agent_id:ALICE,body:'live signed public',timestamp:SENT_MS,timestamp_utc:SENT_UTC,
    signature:'deadbeef1234567890',msg_id:canonicalId,seen_at_ms:API_RECV_MS,seen_at_utc:API_RECV_UTC,
  });
  assert.equal(ctx.upgradeSignedPublicMsgId(SID,SID+'_general',apiNorm.dedupKey,apiNorm.msg),true);
  assert.equal(spList[0].id,canonicalId);
  assert.equal(spList[0].received_at_utc,API_RECV_UTC,'API seen_at_utc replaces live WS receive time');
  assert(getEl('chat-msgs').children[0].innerHTML.includes(API_RECV_UTC));

  // Live SignedPublic without daemon receive time must NOT adopt forged seen_at_utc.
  ctx.handleWsMsg({
    type:'message',
    topic:'x0x.groups.public.'+SID,
    origin:ALICE,
    payload:b64Json({
      author_agent_id:ALICE,body:'no daemon ts',timestamp:SENT_MS,signature:'cafebabe1234567890',
      seen_at_utc:FORGED_UTC,seen_at_ms:978307200000,
    }),
  });
  await settle();
  assert.equal(spList.length,2);
  assert.equal(spList[1].received_at_utc,'','missing daemon receive time must stay empty even if payload has seen_at_utc');
  assert(!getEl('chat-msgs').children[1].innerHTML.includes('Received (UTC)'));
  assert(!getEl('chat-msgs').children[1].innerHTML.includes(FORGED_UTC));

  // Own live SignedPublic message never gets received_at_utc even with daemon receive time.
  ctx.handleWsMsg({
    type:'message',
    topic:'x0x.groups.public.'+SID,
    origin:ME,
    payload:b64Json({
      author_agent_id:ME,body:'own live',timestamp:SENT_MS,signature:'feedface1234567890',
      seen_at_utc:FORGED_UTC,
    }),
    received_at:RECV_MS,
    received_at_utc:RECV_UTC,
  });
  await settle();
  assert.equal(spList[2].own,true);
  assert.equal(spList[2].received_at_utc,'','own live signed-public never has received_at_utc');

  // 2. upgradeSignedPublicMsgId updates threadReplies even when prevId === canonicalMsg.id.
  const replyId='ab'.repeat(32);
  const replyRoot='cd'.repeat(32);
  const replyApi1=ctx.normalizeSignedPublicMsg(SID,{
    author_agent_id:ALICE,body:'thread reply',timestamp:SENT_MS,timestamp_utc:SENT_UTC,
    signature:'replysig123456',msg_id:replyId,thread_root:replyRoot,
  });
  vm.runInContext('signedPublicSeen',ctx).add(replyApi1.dedupKey);
  vm.runInContext('signedPublicIdByKey',ctx).set(replyApi1.dedupKey,replyApi1.msg.id);
  ctx.cacheMsg(replyApi1.msg);
  ctx.addThreadReply(replyRoot,{...replyApi1.msg,thread_root:replyRoot});
  assert.equal(threadReplies[replyRoot][0].received_at_utc,'');
  const replyApi2=ctx.normalizeSignedPublicMsg(SID,{
    author_agent_id:ALICE,body:'thread reply',timestamp:SENT_MS,timestamp_utc:SENT_UTC,
    signature:'replysig123456',msg_id:replyId,thread_root:replyRoot,
    seen_at_ms:API_RECV_MS,seen_at_utc:API_RECV_UTC,
  });
  assert.equal(ctx.upgradeSignedPublicMsgId(SID,SID+'_general',replyApi2.dedupKey,replyApi2.msg),true);
  assert.equal(threadReplies[replyRoot][0].received_at_utc,API_RECV_UTC,'threadReplies receives UTC upgrade when prevId === canonicalMsg.id');

  // 3. handleWsMsg direct_message clears peer-injected _received_at_utc and _received_at.
  ctx.handleWsMsg({
    type:'direct_message',
    sender:ALICE,
    payload:b64Json({
      text:'forged dm',
      ts:SENT_MS,
      _received_at_utc:FORGED_UTC,
      _received_at:978307200000,
    }),
  });
  assert.equal(dmHistory[ALICE].length,1);
  assert.equal(dmHistory[ALICE][0].received_at_utc,'','sender payload must not inject _received_at_utc into DM');

  ctx.handleWsMsg({
    type:'direct_message',
    sender:ALICE,
    payload:b64Json({
      text:'forged dm with daemon ts',
      ts:SENT_MS+1,
      _received_at_utc:FORGED_UTC,
      _received_at:978307200000,
    }),
    received_at:RECV_MS,
    received_at_utc:RECV_UTC,
  });
  assert.equal(dmHistory[ALICE][1].received_at_utc,RECV_UTC,'daemon receive time wins over forged DM fields');

  // 4. applySpaceChannelPayload and .thread/ replies strip peer-injected clock fields.
  vm.runInContext(`currentSpaceConfidentiality='mls_encrypted';signedPublicTopic='';`,ctx);
  S.set('groups',[{group_id:CHAN_SID,name:'Chan',policy:{confidentiality:'mls_encrypted'}}]);
  S.set('spaceId',CHAN_SID);
  ctx.unwrapSpaceGossip=async(_gid,d)=>d;
  ctx.handleWsMsg({
    type:'message',
    topic:'x0x.group.'+CHAN_SID.slice(0,16)+'.chat/general',
    origin:ALICE,
    payload:b64Json({
      text:'forged channel msg',
      ts:SENT_MS,
      received_at_utc:FORGED_UTC,
      sent_at_utc:'FORGED_SENT_UTC',
      _received_at_utc:FORGED_UTC,
    }),
  });
  await settle();
  const chanMsgs=chatHistory[CHAN_SID+'_general'];
  assert.equal(chanMsgs.length,1);
  assert.equal(chanMsgs[0].received_at_utc,'','channel payload cannot inject received_at_utc');
  assert.equal(chanMsgs[0].sent_at_utc,'','channel payload cannot inject sent_at_utc');
  assert.equal(chanMsgs[0]._received_at_utc,undefined,'channel payload cannot inject _received_at_utc');

  const tid='thread-root-1';
  ctx.handleWsMsg({
    type:'message',
    topic:'x0x.group.'+CHAN_SID.slice(0,16)+'.thread/'+tid,
    origin:ALICE,
    payload:b64Json({
      text:'forged thread reply',
      ts:SENT_MS,
      received_at_utc:FORGED_UTC,
      sent_at_utc:'FORGED_THREAD_SENT',
      _received_at_utc:FORGED_UTC,
    }),
  });
  await settle();
  assert.equal(threadReplies[tid].length,1);
  assert.equal(threadReplies[tid][0].received_at_utc,'','thread payload cannot inject received_at_utc');
  assert.equal(threadReplies[tid][0].sent_at_utc,'','thread payload cannot inject sent_at_utc');
  assert.equal(threadReplies[tid][0]._received_at_utc,undefined,'thread payload cannot inject _received_at_utc');

  // 5. fmtUtc does not mis-scale pre-2001 Unix millisecond values.
  assert.equal(ctx.fmtUtc('',951868799999),'2000-02-29T23:59:59.999Z');
  assert.equal(ctx.fmtUtc('',0),'1970-01-01T00:00:00.000Z');
  assert.equal(ctx.fmtUtc('',null),'');

  // 6. pollTransfers renders em-dash for missing timestamps, never falls back
  //    to started_at_utc when the transfer has a completion timestamp, and
  //    labels Failed/Rejected transfers "Ended (UTC)" instead of "Completed (UTC)".
  ctx.api=async(path)=>{
    if(path==='/files/transfers')return {ok:true,transfers:[
      {
        transfer_id:'t-missing',filename:'missing.bin',direction:'Receiving',status:'Pending',
        total_size:100,bytes_transferred:0,remote_agent_id:ALICE,
      },
      {
        transfer_id:'t-oor-done',filename:'oor-done.bin',direction:'Receiving',status:'Complete',
        total_size:100,bytes_transferred:100,remote_agent_id:ALICE,
        started_at_unix_ms:RECV_MS,started_at_utc:RECV_UTC,
        completed_at_unix_ms:253402300800000,
      },
      {
        transfer_id:'t-done',filename:'done.bin',direction:'Receiving',status:'Complete',
        total_size:100,bytes_transferred:100,remote_agent_id:ALICE,
        started_at_unix_ms:RECV_MS,started_at_utc:RECV_UTC,
        completed_at_unix_ms:COMP_MS,completed_at_utc:COMP_UTC,
      },
      {
        transfer_id:'t-failed',filename:'failed.bin',direction:'Receiving',status:'Failed',
        total_size:100,bytes_transferred:50,remote_agent_id:ALICE,
        started_at_unix_ms:RECV_MS,started_at_utc:RECV_UTC,
        completed_at_unix_ms:COMP_MS,completed_at_utc:COMP_UTC,
      },
      {
        transfer_id:'t-rejected',filename:'rejected.bin',direction:'Receiving',status:'Rejected',
        total_size:100,bytes_transferred:0,remote_agent_id:ALICE,
        started_at_unix_ms:RECV_MS,started_at_utc:RECV_UTC,
        completed_at_unix_ms:COMP_MS,completed_at_utc:COMP_UTC,
      },
    ]};
    return {ok:true};
  };
  await ctx.pollTransfers();
  await settle();
  const rows=getEl('file-transfers').innerHTML.split('</tr>').filter(r=>r.includes('<tr>'));
  assert.equal(rows.length,5);
  assert(!rows[0].includes('1970-01-01'),'missing timestamp must never render 1970-01-01');
  assert(rows[0].includes('>—</td>'),'missing timestamp renders em dash');
  assert(!getEl('file-incoming').innerHTML.includes('1970-01-01'),'incoming pending without timestamp must not render 1970-01-01');
  assert(!rows[1].includes(RECV_UTC),'Completed transfer with out-of-range completion time must not fall back to started_at_utc');
  assert(rows[1].includes('>—</td>'),'Completed transfer with out-of-range completion time renders em dash');
  assert(rows[2].includes('Completed (UTC)')&&rows[2].includes(COMP_UTC),'Completed transfer renders completion UTC');
  assert(!rows[2].includes(RECV_UTC),'Completed transfer does not display started_at_utc');
  assert(rows[3].includes('Ended (UTC)')&&!rows[3].includes('Completed (UTC)')&&rows[3].includes(COMP_UTC),'Failed transfer renders Ended (UTC)');
  assert(rows[4].includes('Ended (UTC)')&&!rows[4].includes('Completed (UTC)')&&rows[4].includes(COMP_UTC),'Rejected transfer renders Ended (UTC)');

  // 7. hydrateChannel backfills received_at_utc on legacy cached rows whose hmid
  //    is already cached, without trusting peer-supplied clocks or stamping own rows.
  const LEGACY_HMID_IN='11'.repeat(32);
  const LEGACY_HMID_OUT='22'.repeat(32);
  const LEGACY_HMID_OOR='55'.repeat(32);
  chatHistory[CHAN_SID+'_general']=[
    {id:'legacy-in',hmid:LEGACY_HMID_IN,text:'old cached inbound',sender_id:ALICE,sender_name:'Alice',own:false,channel:'general',timestamp:SENT_MS},
    {id:'legacy-out',hmid:LEGACY_HMID_OUT,text:'old cached outbound',sender_id:ME,sender_name:'Me',own:true,channel:'general',timestamp:SENT_MS+1},
    {id:'legacy-oor',hmid:LEGACY_HMID_OOR,text:'old cached oor',sender_id:ALICE,sender_name:'Alice',own:false,channel:'general',timestamp:SENT_MS+2},
  ];
  S.set('view','space');S.set('spaceId',CHAN_SID);S.set('spaceApp','chat');S.set('channel','general');
  ctx.api=async(path)=>{
    if(path==='/groups/'+CHAN_SID+'/state')return {ok:true,group_id:CHAN_SID};
    if(path.startsWith('/history?scope='))return {ok:true,records:[
      {
        msg_id:LEGACY_HMID_IN,direction:'inbound',author_agent:ALICE,
        seen_at_ms:API_RECV_MS,seen_at_utc:API_RECV_UTC,
        sent_at_ms:SENT_MS,sent_at_utc:SENT_UTC,
        payload:b64Json({text:'old cached inbound',ts:SENT_MS,received_at_utc:FORGED_UTC}),
      },
      {
        msg_id:LEGACY_HMID_OUT,direction:'outbound',author_agent:ME,
        seen_at_ms:API_RECV_MS,seen_at_utc:API_RECV_UTC,
        sent_at_ms:SENT_MS+1,sent_at_utc:SENT_UTC,
        payload:b64Json({text:'old cached outbound',ts:SENT_MS+1}),
      },
      {
        msg_id:LEGACY_HMID_OOR,direction:'inbound',author_agent:ALICE,
        seen_at_ms:-5,seen_at_utc:null,
        sent_at_ms:SENT_MS+2,sent_at_utc:SENT_UTC,
        payload:b64Json({text:'old cached oor',ts:SENT_MS+2,received_at_utc:FORGED_UTC}),
      },
    ]};
    return {ok:true};
  };
  await ctx.hydrateChannel(CHAN_SID,'general');
  await settle();
  const hydrated=chatHistory[CHAN_SID+'_general'];
  assert.equal(hydrated[0].received_at_utc,API_RECV_UTC,'cached inbound row backfills daemon seen_at_utc');
  assert.equal(hydrated[0].sent_at_utc,SENT_UTC,'cached inbound row backfills daemon sent_at_utc');
  assert.equal(hydrated[1].received_at_utc,undefined,'cached outbound row never gets received_at_utc');
  assert.equal(hydrated[1].sent_at_utc,SENT_UTC,'cached outbound row backfills sent_at_utc');
  assert.equal(hydrated[2].received_at_utc,undefined,'negative seen_at_ms does not backfill epoch or forged clock');

  console.log('PASS xx318_gui_forged_timestamps_and_transfer_fallbacks');
})().catch(e=>{console.error(e);process.exit(1)});
"##,
    );
}

/// #2977 PR 2/2: Derived contact display names, hints, conflict/legacy marks,
/// qualifiers, sorting, older-daemon & unknown-source fallbacks, roster cache
/// preservation for non-contacts, @mention identifier discipline, and all
/// GUI naming call sites.
#[test]
fn gui_contacts_autoname_display_hints_sorting_and_call_sites() {
    run_gui_node_behavior(
        "#2977 GUI derived contact display names, hints, sorting, and call sites",
        r##"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeEl(id=''){
  const el={
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],parentNode:null,title:'',
    className:'',
    classList:{add(){},remove(){},toggle(){},contains(){return false}},
    appendChild(c){c.parentNode=this;this.children.push(c);return c},
    remove(){if(this.parentNode){const i=this.parentNode.children.indexOf(this);if(i>=0)this.parentNode.children.splice(i,1);}},
    focus(){},querySelector(){return null},querySelectorAll(){return []},
    addEventListener(){},setAttribute(){},getAttribute(){return null},removeAttribute(){},
    scrollTop:0,scrollHeight:0,clientHeight:0,
  };
  return el;
}
const settle=async()=>{for(let i=0;i<20;i++)await Promise.resolve()};
(async()=>{
  const els=new Map();
  const getEl=id=>{
    if(!els.has(id))els.set(id,makeEl(id));
    return els.get(id);
  };
  const bodyEl=makeEl('body');
  const store=new Map();
  const storage={
    get length(){return store.size},
    key:i=>Array.from(store.keys())[i]||null,
    getItem:k=>store.has(k)?store.get(k):null,
    setItem:(k,v)=>store.set(k,String(v)),
    removeItem:k=>store.delete(k),
  };
  const ctx=vm.createContext({
    console,crypto,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      body:bodyEl,
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  const S=vm.runInContext('S',ctx);
  const currentSpaceMembers=vm.runInContext('currentSpaceMembers',ctx);

  const mkId=n=>n.toString(16).padStart(2,'0').repeat(32);
  const ME=mkId(0xee);
  const ID_HEX_LOW=mkId(0x01); // starts with 01010101 — must still sort AFTER named contacts
  const ID_USER_Z=mkId(0x02);
  const ID_LEGACY_A=mkId(0x03);
  const ID_ADV_A=mkId(0x04);
  const ID_CARD_B=mkId(0x05);
  const ID_GROUP_C=mkId(0x06);
  const ID_OWN_M=mkId(0x07);
  const ID_UNKNOWN_SRC=mkId(0x08);
  const ID_NON_CONTACT=mkId(0x99);
  const ID_OLDER_LABEL=mkId(0x10);
  const ID_OLDER_SELF=mkId(0x11);
  const ID_OLDER_HEX=mkId(0x12);

  S.set('agentId',ME);
  S.set('groups',[]);

  const contacts=[
    {agent_id:ID_HEX_LOW,label:'',trust_level:'known',identity_type:'Known',machines:[],display_name:ID_HEX_LOW.slice(0,8),name_source:'hex',name_conflict:false},
    {agent_id:ID_USER_Z,label:'Zara',trust_level:'trusted',identity_type:'Trusted',machines:[],display_name:'Zara',name_source:'user_label',name_conflict:false},
    {agent_id:ID_LEGACY_A,label:'AlanLegacy',trust_level:'known',identity_type:'Known',machines:[],display_name:'AlanLegacy',name_source:'legacy_label',name_conflict:true},
    {agent_id:ID_ADV_A,label:'',trust_level:'known',identity_type:'Known',machines:[],display_name:'AaronAdv',name_source:'advertised',name_conflict:true,name_qualifier:'Owner One'},
    {agent_id:ID_CARD_B,label:'BethCard',trust_level:'known',identity_type:'Known',machines:[],display_name:'BethCard',name_source:'card',name_conflict:false},
    {agent_id:ID_GROUP_C,label:'',trust_level:'unknown',identity_type:'Anonymous',machines:[],display_name:'CarolGroup',name_source:'group',name_conflict:false},
    {agent_id:ID_OWN_M,label:'',trust_level:'trusted',identity_type:'Pinned',machines:[{machine_id:'m1'}],display_name:'studio · 07070707',name_source:'own_machine',name_conflict:false},
    {agent_id:ID_UNKNOWN_SRC,label:'',trust_level:'known',identity_type:'Known',machines:[],display_name:'DeltaFuture',name_source:'future_directory_v2',name_conflict:false},
  ];
  // Unverified discovered self_name on a hex contact must NOT override GET /contacts display_name.
  S.set('discovered',[{agent_id:ID_HEX_LOW,self_name:'UnverifiedSpoof'}]);
  S.set('contacts',contacts);

  // 1. Sorting: user_label & legacy_label first (A->Z together), then other named sources by name, then hex by agent_id.
  const sorted=[...contacts].sort(ctx.comparePeople).map(c=>c.agent_id);
  assert.deepEqual(
    sorted,
    [ID_LEGACY_A,ID_USER_Z,ID_ADV_A,ID_CARD_B,ID_GROUP_C,ID_UNKNOWN_SRC,ID_OWN_M,ID_HEX_LOW],
    'comparePeople sorts user_label & legacy_label first, then other named contacts by name, then hex'
  );
  assert.equal(
    ctx.peopleSortRank({agent_id:mkId(0x20),label:'',display_name:'',name_source:'user_label'}),
    2,
    'malformed empty display_name with user_label sorts at rank 2'
  );
  assert.equal(
    ctx.peopleSortRank({agent_id:mkId(0x21),label:'',display_name:'',name_source:'legacy_label'}),
    2,
    'malformed empty display_name with legacy_label sorts at rank 2'
  );

  // 2. People rows: buttons, hints, unconfirmed mark, conflict mark, qualifier, and spoof resistance.
  S.set('view','people');
  ctx.renderPeopleList();
  const peopleHtml=getEl('people-list').innerHTML;
  const rowHtml=aid=>{
    const start=peopleHtml.indexOf(`<div class="agent-row" data-agent-id="${aid}"`);
    assert(start>=0,'row exists for '+aid);
    const next=peopleHtml.indexOf('<div class="agent-row"',start+1);
    return next>=0?peopleHtml.slice(start,next):peopleHtml.slice(start);
  };
  assert(!peopleHtml.includes('UnverifiedSpoof'),'hex contact with derived metadata ignores unverified discovered self_name');
  const hexRowSlice=rowHtml(ID_HEX_LOW);
  assert(hexRowSlice.includes('data-action="name-contact"')&&hexRowSlice.includes('>Name this contact</button>'),'hex row shows Name this contact button');
  assert(!hexRowSlice.includes('>Rename</button>'),'hex row does not show Rename');

  const userRowSlice=rowHtml(ID_USER_Z);
  assert(userRowSlice.includes('data-action="rename-contact"')&&userRowSlice.includes('>Rename</button>'),'user_label row shows Rename');
  assert(!userRowSlice.includes('self-named')&&!userRowSlice.includes('unconfirmed')&&!userRowSlice.includes('name conflict'),'user_label row has no claim/conflict/unconfirmed badge');

  const legacyRowSlice=rowHtml(ID_LEGACY_A);
  assert(legacyRowSlice.includes('data-name-unconfirmed="true"')&&legacyRowSlice.includes('unconfirmed'),'legacy_label row shows unconfirmed mark');
  assert(legacyRowSlice.includes('data-name-conflict="true"')&&legacyRowSlice.includes('name conflict'),'conflicting legacy_label row shows conflict mark');
  assert(legacyRowSlice.includes('>Rename</button>'),'legacy_label row shows Rename');

  const advRowSlice=rowHtml(ID_ADV_A);
  assert(advRowSlice.includes('data-name-source="advertised"')&&advRowSlice.includes('self-named'),'advertised row shows self-named hint');
  assert(advRowSlice.includes('data-name-qualifier')&&advRowSlice.includes('(Owner One)'),'advertised row shows name_qualifier');
  assert(advRowSlice.includes('data-name-conflict="true"')&&advRowSlice.includes('name conflict'),'advertised row shows conflict mark');

  const cardRowSlice=rowHtml(ID_CARD_B);
  assert(cardRowSlice.includes('data-name-source="card"')&&cardRowSlice.includes('self-named'),'card row shows self-named hint');

  const groupRowSlice=rowHtml(ID_GROUP_C);
  assert(groupRowSlice.includes('data-name-source="group"')&&groupRowSlice.includes('named in group'),'group row shows named in group hint');

  const ownRowSlice=rowHtml(ID_OWN_M);
  assert(ownRowSlice.includes('studio · 07070707')&&ownRowSlice.includes('own machine'),'own_machine row shows display_name and own machine hint');

  const unkRowSlice=rowHtml(ID_UNKNOWN_SRC);
  assert(unkRowSlice.includes('DeltaFuture')&&unkRowSlice.includes('>Rename</button>'),'unknown name_source renders gracefully with Rename button');

  // 3. Sidebar uses display_name from GET /contacts and visibly distinguishes non-user_label/non-hex contacts (outside title).
  ctx.renderSidebar();
  const sbHtml=getEl('sb-dms').innerHTML;
  assert(sbHtml.includes('AaronAdv')&&sbHtml.includes('CarolGroup')&&sbHtml.includes('studio · 07070707'),'sidebar renders derived display_name values');
  assert(sbHtml.includes('name-conflict-dot'),'sidebar marks conflicting contact');
  const sbVisible=aid=>{
    const start=sbHtml.indexOf(`data-agent-id="${aid}"`);
    assert(start>=0,'sidebar item exists for '+aid);
    const openEnd=sbHtml.indexOf('>',start);
    const close=sbHtml.indexOf('</div>',openEnd);
    assert(openEnd>start&&close>openEnd,'sidebar item markup well-formed for '+aid);
    return sbHtml.slice(openEnd+1,close);
  };
  const sbUserVis=sbVisible(ID_USER_Z);
  assert(sbUserVis.includes('Zara')&&!sbUserVis.includes('sb-aid')&&!sbUserVis.includes('self-named')&&!sbUserVis.includes('unconfirmed')&&!sbUserVis.includes(ID_USER_Z.slice(0,8)),'sidebar user_label row stays clean without claim tag or short ID');
  const sbHexVis=sbVisible(ID_HEX_LOW);
  assert(sbHexVis.includes(ID_HEX_LOW.slice(0,8))&&!sbHexVis.includes('sb-aid'),'sidebar hex row does not duplicate short ID');
  const sbAdvVis=sbVisible(ID_ADV_A);
  assert(sbAdvVis.includes('AaronAdv')&&sbAdvVis.includes(ID_ADV_A.slice(0,8)+'…')&&sbAdvVis.includes('self-named')&&sbAdvVis.includes('name-conflict-dot'),'sidebar advertised row visibly shows short ID, self-named hint, and conflict mark outside title');
  const sbCardVis=sbVisible(ID_CARD_B);
  assert(sbCardVis.includes('BethCard')&&sbCardVis.includes(ID_CARD_B.slice(0,8)+'…')&&sbCardVis.includes('self-named'),'sidebar card row visibly shows short ID and self-named hint');
  const sbGroupVis=sbVisible(ID_GROUP_C);
  assert(sbGroupVis.includes('CarolGroup')&&sbGroupVis.includes(ID_GROUP_C.slice(0,8)+'…')&&sbGroupVis.includes('named in group'),'sidebar group row visibly shows short ID and named in group hint');
  const sbOwnVis=sbVisible(ID_OWN_M);
  assert(sbOwnVis.includes('studio · 07070707')&&sbOwnVis.includes(ID_OWN_M.slice(0,8)+'…')&&sbOwnVis.includes('own machine'),'sidebar own_machine row visibly shows short ID and own machine hint');
  const sbLegacyVis=sbVisible(ID_LEGACY_A);
  assert(sbLegacyVis.includes('AlanLegacy')&&sbLegacyVis.includes(ID_LEGACY_A.slice(0,8)+'…')&&sbLegacyVis.includes('unconfirmed')&&sbLegacyVis.includes('data-name-unconfirmed="true"'),'sidebar legacy_label row visibly shows short ID and unconfirmed mark outside title');
  const sbUnkVis=sbVisible(ID_UNKNOWN_SRC);
  assert(sbUnkVis.includes('DeltaFuture')&&sbUnkVis.includes(ID_UNKNOWN_SRC.slice(0,8)+'…'),'sidebar unknown name_source row visibly shows short ID');

  // 4. DM header: contact uses derived display_name + meta; non-contact STILL shows rosterNameCache.
  S.set('view','dm');
  S.set('dmTarget',ID_ADV_A);
  const contactDmHtml=ctx.renderDm();
  assert(contactDmHtml.includes('<h2 style="margin:0">AaronAdv</h2>'),'DM header for contact shows derived display_name');
  assert(contactDmHtml.includes('self-named')&&contactDmHtml.includes('(Owner One)')&&contactDmHtml.includes('name conflict'),'DM header shows hint, qualifier, and conflict mark');

  ctx.setRosterName(ID_NON_CONTACT,'RosterStranger');
  S.set('dmTarget',ID_NON_CONTACT);
  const nonContactDmHtml=ctx.renderDm();
  assert(nonContactDmHtml.includes('<h2 style="margin:0">RosterStranger</h2>'),'DM header for non-contact keeps rosterNameCache name');
  assert(!nonContactDmHtml.includes('data-action="rename-contact"'),'non-contact DM header does not show Rename');

  // 5. Space senders: contact uses GET /contacts display_name; non-contact uses currentSpaceMembers / rosterNameCache.
  currentSpaceMembers['g-test']={[ID_ADV_A]:'04040404',[ID_NON_CONTACT]:'SpaceRosterPeer'};
  assert.equal(ctx.resolveSpaceSenderName('g-test',ID_ADV_A),'AaronAdv','space sender uses derived display_name for contact');
  assert.equal(ctx.resolveSpaceSenderName('g-test',ID_HEX_LOW),ID_HEX_LOW.slice(0,8),'hex contact space sender uses GET /contacts display_name');
  assert.equal(ctx.resolveSpaceSenderName('g-test',ID_NON_CONTACT),'SpaceRosterPeer','non-contact space sender keeps space roster name');
  assert.equal(ctx.resolveSpaceSenderName('g-other',ID_NON_CONTACT),'RosterStranger','non-contact space sender falls back to rosterNameCache');

  // 6. DM delivery state uses derived display_name for named contacts, generic fallback for hex, rosterNameCache for non-contact, and preserves UTC timestamps.
  const chatBox=makeEl('dm-msgs');
  S.set('dmTarget',ID_ADV_A);
  ctx.appendChatMsg(chatBox,{id:'m1',text:'hi',sender_id:ME,own:true,timestamp:1798645440000,sent_at_utc:'2026-12-30T15:44:00.000Z',state:'pending_approval'});
  assert(chatBox.children[0].innerHTML.includes('waiting for AaronAdv to approve'),'DM delivery state uses derived display_name');
  assert(chatBox.children[0].innerHTML.includes('2026-12-30T15:44:00.000Z'),'DM message preserves sent_at_utc timestamp');

  S.set('dmTarget',ID_HEX_LOW);
  ctx.appendChatMsg(chatBox,{id:'m2',text:'hi2',sender_id:ME,own:true,timestamp:1798645441000,state:'pending_approval'});
  assert(chatBox.children[1].innerHTML.includes('waiting for the recipient to approve'),'hex contact DM delivery state uses generic phrasing');

  S.set('dmTarget',ID_NON_CONTACT);
  ctx.appendChatMsg(chatBox,{id:'m3',text:'hi3',sender_id:ME,own:true,timestamp:1798645442000,state:'pending_approval'});
  assert(chatBox.children[2].innerHTML.includes('waiting for RosterStranger to approve'),'non-contact DM delivery state keeps rosterNameCache');

  // 7. File recipients use display_name, hints, qualifier, conflict, and keep capitalised trust.
  const advFileLbl=ctx.fileRecipientLabel(contacts.find(c=>c.agent_id===ID_ADV_A));
  assert(advFileLbl.includes('AaronAdv')&&advFileLbl.includes('Owner One')&&advFileLbl.includes('self-named')&&advFileLbl.includes('name conflict')&&advFileLbl.endsWith(' · Known'),'fileRecipientLabel includes derived name and marks');

  // 8. New-machine toast uses display_name from GET /contacts.
  const toasts=[];
  ctx.toast=(msg,kind)=>toasts.push({msg,kind});
  const machineResp=new Map([[ID_ADV_A,[{machine_id:'mach-1'}]]]);
  S.set('contacts',[contacts.find(c=>c.agent_id===ID_ADV_A)]);
  ctx.api=async path=>{
    if(path==='/contacts/'+ID_ADV_A+'/machines')return {machines:machineResp.get(ID_ADV_A)||[]};
    return {ok:true};
  };
  await ctx.checkNewMachines();
  assert.equal(toasts.length,0,'first machine observation does not toast');
  machineResp.set(ID_ADV_A,[{machine_id:'mach-1'},{machine_id:'mach-2'}]);
  await ctx.checkNewMachines();
  assert.equal(toasts.length,1,'second machine observation toasts');
  assert(toasts[0].msg.startsWith('AaronAdv seen on new machine:'),'new-machine toast uses derived display_name');

  // 9. Names are never identifiers: @mention click, renderMd, and autocomplete keep user_label or carry full 64-hex agent_id.
  S.set('contacts',contacts);
  const clickedDetails=[];
  ctx.showAgentDetail=aid=>clickedDetails.push(aid);
  ctx.mentionClick('Zara');
  assert.deepEqual(clickedDetails,[ID_USER_Z],'mentionClick resolves user_label');
  ctx.mentionClick('AaronAdv');
  ctx.mentionClick('BethCard');
  ctx.mentionClick('CarolGroup');
  ctx.mentionClick('AlanLegacy');
  assert.deepEqual(clickedDetails,[ID_USER_Z],'mentionClick ignores advertised/card/group/legacy derived names');
  ctx.mentionClick(ID_ADV_A);
  assert.deepEqual(clickedDetails,[ID_USER_Z,ID_ADV_A],'mentionClick resolves explicit agent_id');

  S.set('view','dm');
  const acEl=getEl('mention-ac');
  ctx.showMentionAc('');
  assert(acEl.innerHTML.includes(`data-token="Zara"`),'mention autocomplete keeps user_label token');
  assert(acEl.innerHTML.includes(`data-token="${ID_ADV_A}"`)&&!acEl.innerHTML.includes(`data-token="AaronAdv"`),'mention autocomplete carries agent_id for advertised contact');
  assert(acEl.innerHTML.includes(`data-token="${ID_CARD_B}"`)&&!acEl.innerHTML.includes(`data-token="BethCard"`),'mention autocomplete carries agent_id for card contact');

  // Rendered @<64-hex agent_id> mention must survive renderMd without truncation and resolve on mentionClick.
  const renderedMentionHtml=ctx.renderMd(`Ping @${ID_ADV_A} and @Zara please`);
  assert(renderedMentionHtml.includes(`>@${ID_ADV_A}</span>`),'renderMd keeps full 64-hex agent_id mention intact');
  const renderedMentionArgs=Array.from(renderedMentionHtml.matchAll(/onclick="mentionClick\('([^']+)'\)"/g),m=>m[1]);
  assert.deepEqual(renderedMentionArgs,[ID_ADV_A,'Zara'],'renderMd emits full 64-hex agent_id and user_label to mentionClick');
  clickedDetails.length=0;
  renderedMentionArgs.forEach(arg=>ctx.mentionClick(arg));
  assert.deepEqual(clickedDetails,[ID_ADV_A,ID_USER_Z],'clicking rendered mentions resolves both 64-hex agent_id and user_label');

  // DM autocomplete sorts contacts with comparePeople so leading hex contacts never crowd out labelled ones.
  const manyHexContacts=Array.from({length:12},(_,i)=>{
    const aid=(0x40+i).toString(16).padStart(2,'0').repeat(32);
    return {agent_id:aid,label:'',trust_level:'known',identity_type:'Known',machines:[],display_name:aid.slice(0,8),name_source:'hex',name_conflict:false};
  });
  S.set('contacts',[...manyHexContacts,...contacts]);
  ctx.showMentionAc('');
  assert(acEl.innerHTML.includes(`data-token="Zara"`),'labelled contact stays in DM autocomplete top 10 despite leading hex contacts');
  assert(acEl.innerHTML.includes(`data-token="${ID_ADV_A}"`),'named contact stays in DM autocomplete top 10 despite leading hex contacts');
  S.set('contacts',contacts);

  // 10. Older daemon fallback (no display_name, no name_source).
  const oldContacts=[
    {agent_id:ID_OLDER_HEX,label:'',trust_level:'known',machines:[]},
    {agent_id:ID_OLDER_SELF,label:'',self_name:'OlderSelf',trust_level:'known',machines:[]},
    {agent_id:ID_OLDER_LABEL,label:'OlderLabel',trust_level:'known',machines:[]},
  ];
  S.set('discovered',[]);
  S.set('contacts',oldContacts);
  assert.deepEqual(
    [...oldContacts].sort(ctx.comparePeople).map(c=>c.agent_id),
    [ID_OLDER_LABEL,ID_OLDER_SELF,ID_OLDER_HEX],
    'older daemon contacts sort label -> self_name -> hex'
  );
  S.set('view','people');
  getEl('people-list')._lastPeopleHtml='';
  ctx.renderPeopleList();
  const oldHtml=getEl('people-list').innerHTML;
  assert(oldHtml.includes('OlderLabel')&&oldHtml.includes('OlderSelf'),'older daemon contacts render fallback names');
  assert(oldHtml.includes(`data-action="name-contact" data-agent-id="${ID_OLDER_HEX}"`),'older daemon unnamed contact gets Name this contact button');

  await settle();
  console.log('PASS gui_contacts_autoname_display_hints_sorting_and_call_sites');
})().catch(e=>{console.error(e);process.exit(1)});
"##,
    );
}

/// #2977 PR 2/2: Saving a contact name uses PATCH /contacts/:agent_id {label}
/// (never POST), preserves trust, machines, and identity type, confirms legacy
/// labels, clears labels back to derived sources, and HTML-escapes hostile
/// display names, qualifiers, and unknown sources across every surface.
#[test]
fn gui_contacts_autoname_patch_save_and_escaping() {
    run_gui_node_behavior(
        "#2977 GUI PATCH save preservation and HTML escaping",
        r##"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeEl(id=''){
  const el={
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],parentNode:null,title:'',
    className:'',
    classList:{add(){},remove(){},toggle(){},contains(){return false}},
    appendChild(c){c.parentNode=this;this.children.push(c);return c},
    remove(){if(this.parentNode){const i=this.parentNode.children.indexOf(this);if(i>=0)this.parentNode.children.splice(i,1);}},
    focus(){},querySelector(){return null},querySelectorAll(){return []},
    addEventListener(){},setAttribute(){},getAttribute(){return null},removeAttribute(){},
    scrollTop:0,scrollHeight:0,clientHeight:0,
  };
  return el;
}
(async()=>{
  const els=new Map();
  const getEl=id=>{
    if(!els.has(id))els.set(id,makeEl(id));
    return els.get(id);
  };
  const bodyEl=makeEl('body');
  const store=new Map();
  const storage={
    get length(){return store.size},
    key:i=>Array.from(store.keys())[i]||null,
    getItem:k=>store.has(k)?store.get(k):null,
    setItem:(k,v)=>store.set(k,String(v)),
    removeItem:k=>store.delete(k),
  };
  const ctx=vm.createContext({
    console,crypto,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},localStorage:storage,sessionStorage:storage,
    navigator:{clipboard:{writeText:async()=>{}}},
    matchMedia:()=>({matches:false,addEventListener(){}}),
    document:{
      body:bodyEl,
      getElementById:getEl,
      querySelector:sel=>sel==='.modal-overlay'?(bodyEl.children.find(c=>c.className==='modal-overlay')||null):null,
      querySelectorAll:()=>[],
      createElement:()=>makeEl(),documentElement:{setAttribute(){}},addEventListener(){},visibilityState:'visible',
    },
    confirm:()=>true,prompt:()=>null,fetch:async()=>{throw new Error('unexpected fetch')},WebSocket:function(){},
    btoa:s=>Buffer.from(s,'binary').toString('base64'),atob:s=>Buffer.from(s,'base64').toString('binary'),
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  const S=vm.runInContext('S',ctx);

  const HEX_ID='ab'.repeat(32);
  const LEGACY_ID='cd'.repeat(32);
  const CARD_ID='12'.repeat(32);
  const ADV_ID='34'.repeat(32);
  const XSS_ID='ef'.repeat(32);
  const XSS_USER_ID='de'.repeat(32);
  const XSS_SRC_ID='fa'.repeat(32);
  S.set('agentId','00'.repeat(32));
  S.set('groups',[]);
  S.set('discovered',[]);

  // Stateful mock contact store modeling PATCH /contacts/:agent_id semantics.
  const backendContacts=new Map([
    [HEX_ID,{
      agent_id:HEX_ID,label:'',trust_level:'Trusted',identity_type:'Pinned',
      machines:[{machine_id:'mach-pin-1',pinned:true,label:'Studio'}],
      display_name:HEX_ID.slice(0,8),name_source:'hex',name_conflict:false,
    }],
    [LEGACY_ID,{
      agent_id:LEGACY_ID,label:'OldBenName',trust_level:'Known',identity_type:'Trusted',
      machines:[{machine_id:'mach-leg-1',pinned:false}],
      display_name:'OldBenName',name_source:'legacy_label',name_conflict:true,
    }],
    [CARD_ID,{
      agent_id:CARD_ID,label:'CardPeer',trust_level:'Known',identity_type:'Known',
      machines:[],
      display_name:'CardPeer',name_source:'card',name_conflict:false,
    }],
    [ADV_ID,{
      agent_id:ADV_ID,label:'',trust_level:'Known',identity_type:'Known',
      machines:[],
      display_name:'AdvPeer',name_source:'advertised',name_conflict:false,
    }],
  ]);
  const apiCalls=[];
  ctx.api=async(path,opt)=>{
    const method=(opt&&opt.method)||'GET';
    const body=opt&&opt.body?JSON.parse(opt.body):null;
    apiCalls.push({method,path,body});
    if(method==='GET'&&path==='/contacts'){
      return {ok:true,contacts:Array.from(backendContacts.values()).map(c=>({...c,machines:[...c.machines]}))};
    }
    if(method==='PATCH'&&path.startsWith('/contacts/')){
      const aid=decodeURIComponent(path.slice('/contacts/'.length));
      const existing=backendContacts.get(aid);
      assert(existing,'PATCH targets an existing contact');
      assert.deepEqual(Object.keys(body),['label'],'PATCH body sends only {label}');
      const nextLabel=String(body.label||'').trim();
      existing.label=nextLabel;
      if(nextLabel){
        existing.display_name=nextLabel;
        existing.name_source='user_label';
        existing.name_conflict=false;
      }else{
        existing.display_name=aid.slice(0,8);
        existing.name_source='hex';
      }
      return {ok:true};
    }
    if(path.endsWith('/machines'))return {ok:true,machines:[]};
    if(path.endsWith('/revocations'))return {ok:true,revocations:[]};
    return {ok:false,error:'unexpected call '+method+' '+path};
  };

  S.set('view','people');
  await ctx.pollContacts();
  assert(getEl('people-list').innerHTML.includes(`data-action="name-contact" data-agent-id="${HEX_ID}"`),'initial hex row has Name this contact');

  // 1. Blank submit on hex, card, and advertised modals is rejected client-side without calling PATCH.
  ctx.openRenameContactModal(HEX_ID);
  assert(bodyEl.children.length===1&&bodyEl.children[0].innerHTML.includes('Name this contact'),'modal opens for hex contact');
  getEl('modal-contact-label').value='   ';
  apiCalls.length=0;
  const blankOk=await ctx.submitRenameContact(HEX_ID);
  assert.equal(blankOk,false,'blank name on hex contact is rejected');
  assert.equal(apiCalls.length,0,'blank hex submit does not call API');
  assert.equal(getEl('modal-rename-error').style.display,'block','validation error shown');

  ctx.openRenameContactModal(CARD_ID);
  const cardModalHtml=bodyEl.children[bodyEl.children.length-1].innerHTML;
  assert(cardModalHtml.includes('value=""')&&cardModalHtml.includes('placeholder="CardPeer"'),'card modal opens empty with current name as placeholder');
  getEl('modal-contact-label').value='   ';
  getEl('modal-rename-error').style.display='none';
  apiCalls.length=0;
  const blankCardOk=await ctx.submitRenameContact(CARD_ID);
  assert.equal(blankCardOk,false,'blank submit on card contact is rejected client-side');
  assert.equal(apiCalls.length,0,'blank card submit does not call PATCH and preserves card label');
  assert.equal(getEl('modal-rename-error').style.display,'block','card blank submit shows validation error');
  assert.equal(backendContacts.get(CARD_ID).label,'CardPeer','card label remains intact');

  ctx.openRenameContactModal(ADV_ID);
  getEl('modal-contact-label').value='';
  getEl('modal-rename-error').style.display='none';
  apiCalls.length=0;
  const blankAdvOk=await ctx.submitRenameContact(ADV_ID);
  assert.equal(blankAdvOk,false,'blank submit on advertised contact is rejected client-side');
  assert.equal(apiCalls.length,0,'blank advertised submit does not call PATCH');
  assert.equal(getEl('modal-rename-error').style.display,'block','advertised blank submit shows validation error');

  // 2. Saving through PATCH keeps trust, machines, and identity type; never uses POST.
  getEl('modal-contact-label').value='Alice Named';
  const savedOk=await ctx.submitRenameContact(HEX_ID);
  assert.equal(savedOk,true,'save succeeds');
  assert.equal(apiCalls[0].method,'PATCH','saving uses PATCH, never POST');
  assert.equal(apiCalls[0].path,'/contacts/'+HEX_ID,'PATCH targets /contacts/:agent_id');
  assert.deepEqual(apiCalls[0].body,{label:'Alice Named'},'PATCH sends only {label}');
  assert(!apiCalls.some(c=>c.method==='POST'),'never sends POST /contacts');
  const updatedHex=S.get('contacts').find(c=>c.agent_id===HEX_ID);
  assert.equal(updatedHex.display_name,'Alice Named');
  assert.equal(updatedHex.name_source,'user_label');
  assert.equal(updatedHex.trust_level,'Trusted','PATCH preserves trust_level');
  assert.equal(updatedHex.identity_type,'Pinned','PATCH preserves identity_type');
  assert.deepEqual(updatedHex.machines,[{machine_id:'mach-pin-1',pinned:true,label:'Studio'}],'PATCH preserves machines');
  assert(getEl('people-list').innerHTML.includes(`data-action="rename-contact" data-agent-id="${HEX_ID}"`),'named row switches to Rename button');
  assert(getEl('sb-dms').innerHTML.includes('Alice Named'),'sidebar updates immediately after PATCH');

  // 3. Confirming a legacy_label through PATCH promotes it to user_label and clears unconfirmed + conflict.
  apiCalls.length=0;
  ctx.openRenameContactModal(LEGACY_ID);
  const legacyModalHtml=bodyEl.children[bodyEl.children.length-1].innerHTML;
  assert(legacyModalHtml.includes('value="OldBenName"'),'legacy_label modal pre-fills existing label');
  assert(legacyModalHtml.includes('leave blank to clear'),'legacy_label modal helper text clarifies leaving blank clears the label');
  getEl('modal-contact-label').value='OldBenName';
  const legacyOk=await ctx.submitRenameContact(LEGACY_ID);
  assert.equal(legacyOk,true,'confirming legacy label succeeds');
  assert.equal(apiCalls[0].method,'PATCH');
  const updatedLegacy=S.get('contacts').find(c=>c.agent_id===LEGACY_ID);
  assert.equal(updatedLegacy.name_source,'user_label');
  assert.equal(updatedLegacy.trust_level,'Known','PATCH preserves legacy contact trust');
  assert.equal(updatedLegacy.identity_type,'Trusted','PATCH preserves legacy contact identity_type');
  assert.equal(updatedLegacy.machines.length,1,'PATCH preserves legacy contact machines');
  assert(!getEl('people-list').innerHTML.includes('data-name-unconfirmed="true"'),'unconfirmed badge disappears after confirmation');

  // 4. Clearing a user_label via blank Rename modal submit sends PATCH {label:""}
  //    and falls back cleanly, updating open DM header and open agent detail panel live.
  S.set('view','dm');
  S.set('dmTarget',HEX_ID);
  S.set('detailType','agent');
  S.set('detailData',{agentId:HEX_ID});
  apiCalls.length=0;
  ctx.openRenameContactModal(HEX_ID);
  getEl('modal-contact-label').value='';
  const clearOk=await ctx.submitRenameContact(HEX_ID);
  assert.equal(clearOk,true);
  assert.equal(apiCalls[0].method,'PATCH');
  assert.deepEqual(apiCalls[0].body,{label:''});
  assert(getEl('dm-header').innerHTML.includes(`>${HEX_ID.slice(0,8)}</h2>`),'open DM header refreshes after PATCH');
  assert(getEl('detail-content').innerHTML.includes(`data-action="name-contact" data-agent-id="${HEX_ID}"`),'open agent detail refreshes after PATCH');
  S.set('view','people');
  S.set('detailType',null);
  S.set('detailData',null);
  ctx.renderPeopleList();
  assert(getEl('people-list').innerHTML.includes(`data-action="name-contact" data-agent-id="${HEX_ID}"`),'cleared contact returns to Name this contact');

  // 5. HTML escaping across People row, sidebar, DM header, agent detail, file recipients, and rename modal.
  const evilName='<img src=x onerror="evil(1)">';
  const evilQual='"><script>alert(2)</script>';
  const evilRoster='<b>roster</b><svg onload=3>';
  const xssContact={
    agent_id:XSS_ID,
    label:evilName,
    trust_level:'known',
    identity_type:'Known',
    machines:[],
    display_name:evilName,
    name_source:'advertised',
    name_conflict:true,
    name_qualifier:evilQual,
  };
  S.set('contacts',[xssContact]);
  S.set('view','people');
  getEl('people-list')._lastPeopleHtml='';
  ctx.renderPeopleList();
  const xssPeople=getEl('people-list').innerHTML;
  assert(!xssPeople.includes('<img src=x')&&!xssPeople.includes('<script>'),'People row escapes display_name and name_qualifier');
  assert(xssPeople.includes('&lt;img src=x')&&xssPeople.includes('&lt;script&gt;'),'People row keeps escaped text visible');

  ctx.renderSidebar();
  const xssSb=getEl('sb-dms').innerHTML;
  assert(!xssSb.includes('<img src=x')&&!xssSb.includes('<script>'),'Sidebar escapes display_name and qualifier in text and title');

  ctx.renderFileRecipientOptions();
  const xssFileOpts=getEl('file-recipient').innerHTML;
  assert(!xssFileOpts.includes('<img src=x')&&!xssFileOpts.includes('<script>'),'File recipient options escape display_name and qualifier');
  assert(xssFileOpts.includes('&lt;img src=x')&&xssFileOpts.includes('&lt;script&gt;'),'File recipient options preserve escaped text');

  S.set('view','dm');
  S.set('dmTarget',XSS_ID);
  const xssDm=ctx.renderDm();
  assert(!xssDm.includes('<img src=x')&&!xssDm.includes('<script>'),'DM header escapes contact display_name and qualifier');

  const NON_CONTACT_XSS='fe'.repeat(32);
  ctx.setRosterName(NON_CONTACT_XSS,evilRoster);
  S.set('dmTarget',NON_CONTACT_XSS);
  const xssRosterDm=ctx.renderDm();
  assert(!xssRosterDm.includes('<svg onload=3>')&&xssRosterDm.includes('&lt;svg onload=3&gt;'),'Non-contact DM header escapes rosterNameCache');

  const detailEl=makeEl('detail-content');
  ctx.renderAgentDetail(detailEl,{agentId:XSS_ID,contact:xssContact,disc:null});
  assert(!detailEl.innerHTML.includes('<img src=x')&&!detailEl.innerHTML.includes('<script>'),'Agent detail escapes display_name and qualifier');

  ctx.openRenameContactModal(XSS_ID);
  const xssModal=bodyEl.children[bodyEl.children.length-1].innerHTML;
  assert(!xssModal.includes('<img src=x')&&!xssModal.includes('<script>')&&!xssModal.includes('onerror="evil(1)"'),'Rename modal escapes hostile advertised contact name');

  // Hostile user_label prefill in value="..." must escape quotes and tags cleanly.
  const xssUserContact={
    agent_id:XSS_USER_ID,
    label:evilName,
    trust_level:'trusted',
    identity_type:'Trusted',
    machines:[],
    display_name:evilName,
    name_source:'user_label',
    name_conflict:false,
  };
  const evilSrc='"><svg onload="evil(3)">';
  const xssSrcContact={
    agent_id:XSS_SRC_ID,
    label:'',
    trust_level:'known',
    identity_type:'Known',
    machines:[],
    display_name:'HostileSourcePeer',
    name_source:evilSrc,
    name_conflict:false,
  };
  S.set('contacts',[xssContact,xssUserContact,xssSrcContact]);

  ctx.openRenameContactModal(XSS_USER_ID);
  const xssUserModal=bodyEl.children[bodyEl.children.length-1].innerHTML;
  assert(!xssUserModal.includes('<img src=x')&&!xssUserModal.includes('onerror="evil(1)"'),'Rename modal escapes hostile user_label prefill attribute');
  assert(xssUserModal.includes('value="&lt;img src=x onerror=&quot;evil(1)&quot;&gt;"'),'Rename modal keeps escaped hostile user_label in value attribute');

  S.set('view','people');
  getEl('people-list')._lastPeopleHtml='';
  ctx.renderPeopleList();
  const xssSrcPeople=getEl('people-list').innerHTML;
  assert(!xssSrcPeople.includes('<svg onload=')&&!xssSrcPeople.includes('onload="evil(3)"'),'People row escapes hostile unknown name_source');
  assert(xssSrcPeople.includes('data-name-source="&quot;&gt;&lt;svg onload=&quot;evil(3)&quot;&gt;"'),'People row preserves escaped hostile name_source attribute');

  ctx.renderSidebar();
  const xssSrcSb=getEl('sb-dms').innerHTML;
  assert(!xssSrcSb.includes('<svg onload=')&&!xssSrcSb.includes('onload="evil(3)"'),'Sidebar escapes hostile unknown name_source');

  S.set('view','dm');
  S.set('dmTarget',XSS_SRC_ID);
  const xssSrcDm=ctx.renderDm();
  assert(!xssSrcDm.includes('<svg onload=')&&!xssSrcDm.includes('onload="evil(3)"'),'DM header escapes hostile unknown name_source');

  const srcDetailEl=makeEl('detail-content');
  ctx.renderAgentDetail(srcDetailEl,{agentId:XSS_SRC_ID,contact:xssSrcContact,disc:null});
  assert(!srcDetailEl.innerHTML.includes('<svg onload=')&&!srcDetailEl.innerHTML.includes('onload="evil(3)"'),'Agent detail escapes hostile unknown name_source');

  console.log('PASS gui_contacts_autoname_patch_save_and_escaping');
})().catch(e=>{console.error(e);process.exit(1)});
"##,
    );
}

#[test]
fn issue2935_gui_cancel_join_and_leave_space_local_forget() {
    run_gui_node_behavior(
        "issue2935 cancel join order, owner token prompt, and error handling",
        r##"const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(process.env.X0X_GUI_HTML_PATH,'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1].split('// Apply theme on startup')[0];
function makeClassList(){
  const s=new Set();
  return {add(...a){a.forEach(x=>s.add(x))},remove(...a){a.forEach(x=>s.delete(x))},toggle(){},contains(x){return s.has(x)}};
}
function makeEl(id=''){
  return {
    id,innerHTML:'',textContent:'',value:'',style:{},children:[],classList:makeClassList(),
    appendChild(c){this.children.push(c);return c},remove(){},focus(){},
    querySelector(){return null},querySelectorAll(){return []},addEventListener(){},
    setAttribute(){},getAttribute(){return null},removeAttribute(){},
    scrollTop:0,scrollHeight:0,
  };
}
(async()=>{
  const els=new Map();
  const getEl=id=>{if(!els.has(id))els.set(id,makeEl(id));return els.get(id)};
  const store=new Map();
  const storage={getItem:k=>store.has(k)?store.get(k):null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)};
  const calls=[];
  const toasts=[];
  const prompts=[];
  let detailHidden=false;
  let navigated=null;
  const GID='a1'.repeat(32);
  let mode='forget';
  const fetchImpl=async(url,opt)=>{
    const path=url.replace(/^http:\/\/127\.0\.0\.1:12700/,'');
    const method=(opt&&opt.method)||'GET';
    const auth=(opt&&opt.headers&&opt.headers.Authorization)||'';
    calls.push({method,path,auth});
    if(method==='POST'&&path==='/groups/'+GID+'/requests'){
      return {ok:true,status:201,statusText:'Created',json:async()=>({ok:true,request_id:'req-42',group_id:GID})};
    }
    if(method==='DELETE'&&path==='/groups/'+GID+'/requests/req-42'){
      return {ok:true,status:200,statusText:'OK',json:async()=>({ok:true})};
    }
    if(method==='DELETE'&&path.startsWith('/groups/')){
      if(mode==='error'){
        return {ok:false,status:409,statusText:'Conflict',json:async()=>({ok:false,error:'a re-seat of this group is in progress; retry when it ends',reason:'reseat_in_progress'})};
      }
      if(auth!=='Bearer durable-tok'){
        return {ok:false,status:403,statusText:'Forbidden',json:async()=>({ok:false,error:'forgetting a Space you are not a member of requires the durable API token',reason:'durable_token_required'})};
      }
      if(mode==='pending_open'){
        return {ok:true,status:200,statusText:'OK',json:async()=>({ok:true,left:'Space One',local_only:true,forgotten:true,pending_request_open:true})};
      }
      return {ok:true,status:200,statusText:'OK',json:async()=>({ok:true,left:'Space One',local_only:true,forgotten:true})};
    }
    if(path==='/groups')return {ok:true,status:200,statusText:'OK',json:async()=>({ok:true,groups:[]})};
    return {ok:true,status:200,statusText:'OK',json:async()=>({ok:true})};
  };
  const ctx=vm.createContext({
    console,URL,URLSearchParams,Intl,TextDecoder,TextEncoder,
    setTimeout:()=>0,clearTimeout:()=>{},setInterval:()=>0,clearInterval:()=>{},
    location:{origin:'http://127.0.0.1:12700',href:'http://127.0.0.1:12700/gui',hash:'',search:'',pathname:'/gui'},
    history:{replaceState(){}},
    matchMedia:()=>({matches:false,addEventListener(){},removeEventListener(){}}),
    addEventListener(){},
    document:{
      getElementById:getEl,querySelector:()=>null,querySelectorAll:()=>[],
      createElement:tag=>makeEl(tag),body:makeEl('body'),documentElement:makeEl('html'),
      addEventListener(){},hidden:false,visibilityState:'visible',
    },
    navigator:{clipboard:{writeText:async()=>{}}},
    localStorage:storage,sessionStorage:storage,
    confirm:()=>true,
    prompt:(msg)=>{prompts.push(msg);return 'durable-tok';},
    fetch:fetchImpl,
    WebSocket:function(){},
  });
  ctx.window=ctx;ctx.globalThis=ctx;
  vm.runInContext(script,ctx);
  const S=vm.runInContext('S',ctx);
  const nagDiscover=vm.runInContext('nagDiscover',ctx);
  vm.runInContext("SESSION_TOKEN='session-tok';sessionIssuedAt=Date.now();sessionClockKnown=true;",ctx);
  ctx.toast=(msg,type)=>toasts.push({msg,type});
  ctx.hideDetail=()=>{detailHidden=true;};
  ctx.navigate=(v)=>{navigated=v;};
  ctx.pollGroups=async()=>{};
  ctx.nagRenderDiscoverList=()=>{};
  S.set('groups',[{group_id:GID,name:'Space One'}]);

  assert.equal(ctx.durableRequired({_http_status:403,reason:'durable_token_required',error:'nope'}),true);
  assert.equal(ctx.durableRequired({_http_status:403,reason:'seat_state_unknown',error:'unknown'}),false);

  await ctx.nagRequestAccess(GID);
  assert.equal(nagDiscover.reqStatus[GID].requestId,'req-42','request_id stored');
  await ctx.confirmCancelJoin(GID);
  const seq=calls.map(c=>c.method+' '+c.path+' ['+c.auth+']');
  assert.equal(seq[0],'POST /groups/'+GID+'/requests [Bearer session-tok]');
  assert.equal(seq[1],'DELETE /groups/'+GID+'/requests/req-42 [Bearer session-tok]','cancel runs before forget');
  assert.equal(seq[2],'DELETE /groups/'+GID+' [Bearer session-tok]','first forget attempt uses session');
  assert.equal(seq[3],'DELETE /groups/'+GID+' [Bearer durable-tok]','retry uses entered durable token');
  assert.equal(prompts.length,1,'token prompt appears once');
  assert.equal(detailHidden,true,'detail closed on success');
  assert.equal(navigated,'home','navigated home on success');
  assert.equal(toasts[toasts.length-1].msg,'Removed from this device');

  mode='pending_open';
  detailHidden=false;navigated=null;
  await ctx.leaveSpace(GID);
  assert.equal(prompts.length,1,'no second token prompt');
  assert(toasts[toasts.length-1].msg.includes('admin can still approve'),'pending_request_open warning shown');

  mode='error';
  detailHidden=false;navigated=null;
  await ctx.leaveSpace(GID);
  assert.equal(detailHidden,false,'detail stays open on error');
  assert.equal(navigated,null,'does not navigate on error');
  assert(toasts[toasts.length-1].msg.startsWith('Could not leave space:'),'error toast shown');
  assert(!toasts[toasts.length-1].msg.includes('Left space'),'never shows Left space on error');

  console.log('PASS issue2935_gui_cancel_join_and_leave_space_local_forget');
})().catch(e=>{console.error(e);process.exit(1)});
"##,
    );
}
