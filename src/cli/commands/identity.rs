//! Identity CLI commands.

use crate::cli::{print_value, DaemonClient, OutputFormat};
use anyhow::{bail, Context, Result};
use base64::Engine;
use four_word_networking::IdentityEncoder;
use std::io::Read;
use x0x_api::harness::RiderStoreGrant;

/// Compute 4-word speakable identity from a hex agent/user ID.
fn identity_words(encoder: &IdentityEncoder, hex_id: &str) -> Option<String> {
    encoder.encode_hex(hex_id).ok().map(|w| w.to_string())
}

/// Inject `identity_words` field into a JSON object next to an `agent_id` field.
pub fn inject_identity_words(encoder: &IdentityEncoder, value: &mut serde_json::Value) {
    if let Some(obj) = value.as_object_mut() {
        if let Some(agent_hex) = obj
            .get("agent_id")
            .and_then(|v| v.as_str())
            .map(String::from)
        {
            if let Some(words) = identity_words(encoder, &agent_hex) {
                obj.insert(
                    "identity_words".to_string(),
                    serde_json::Value::String(words),
                );
            }
        }
        if let Some(user_hex) = obj
            .get("user_id")
            .and_then(|v| v.as_str())
            .map(String::from)
        {
            if let Some(words) = identity_words(encoder, &user_hex) {
                obj.insert("user_words".to_string(), serde_json::Value::String(words));
            }
        }
    }
}

fn is_hidden_agent_key_field(key: &str) -> bool {
    matches!(key, "agent_public_key" | "kem_public_key_b64") || key.contains("public_key")
}

/// Filter multi-KB public key fields out of `GET /agent` responses for compact
/// human (`OutputFormat::Text`) output unless `show_keys` is true.
pub(crate) fn format_agent_text_view(
    resp: &serde_json::Value,
    show_keys: bool,
) -> (serde_json::Value, Option<String>) {
    if show_keys {
        return (resp.clone(), None);
    }
    let mut filtered = resp.clone();
    let mut hid_any = false;
    if let Some(obj) = filtered.as_object_mut() {
        let keys_to_remove: Vec<String> = obj
            .keys()
            .filter(|k| is_hidden_agent_key_field(k))
            .cloned()
            .collect();
        for key in keys_to_remove {
            if let Some(val) = obj.remove(&key) {
                if !val.is_null() {
                    hid_any = true;
                }
            }
        }
    }
    let hint = hid_any.then(|| "keys: hidden (use `x0x agent --keys` or `--json`)".to_string());
    (filtered, hint)
}

/// `x0x agent` — GET /agent
pub async fn agent(client: &DaemonClient, show_keys: bool) -> Result<()> {
    client.ensure_running().await?;
    let mut resp = client.get("/agent").await?;
    let encoder = IdentityEncoder::new();
    inject_identity_words(&encoder, &mut resp);
    match client.format() {
        OutputFormat::Json => print_value(OutputFormat::Json, &resp),
        OutputFormat::Text => {
            let (display, hint) = format_agent_text_view(&resp, show_keys);
            print_value(OutputFormat::Text, &display);
            if !client.dumping_requests() {
                if let Some(hint) = hint {
                    println!("{hint}");
                }
            }
        }
    }
    Ok(())
}

/// `x0x agent user-id` — GET /agent/user-id
pub async fn user_id(client: &DaemonClient) -> Result<()> {
    client.run_get("/agent/user-id").await
}

/// `x0x profile` — GET /profile (ADR-0036 self-profile names).
pub async fn profile(client: &DaemonClient) -> Result<()> {
    client.run_get("/profile").await
}

/// Format the post-`x0x profile set --display-name <X>` human clarification
/// distinguishing this x0x daemon's display name from enrolled AI harness labels.
pub(crate) fn format_profile_display_name_note(
    display_name: &str,
    enrolled_harnesses: &[String],
) -> Option<String> {
    let clean_name = x0x_api::harness_wakes::sanitize_display_name(display_name, 64)?;
    if enrolled_harnesses.is_empty() {
        Some(format!(
            "Note: \"{clean_name}\" is the display name of this x0x daemon shown to peers; enrolled AI harnesses keep their own labels (for example, claude).\n\
             To let another user wake an enrolled harness by DM, cover its label in the grant: x0x grant dm --user <USER_ID> --harness <label>"
        ))
    } else {
        let labels = enrolled_harnesses.join(", ");
        let flags = enrolled_harnesses
            .iter()
            .map(|label| format!("--harness {label}"))
            .collect::<Vec<_>>()
            .join(" ");
        Some(format!(
            "Note: \"{clean_name}\" is the display name of this x0x daemon shown to peers; enrolled AI harnesses keep their own labels ({labels}).\n\
             To let another user wake an enrolled harness by DM, cover its label in the grant: x0x grant dm --user <USER_ID> {flags}"
        ))
    }
}

/// `x0x profile set` — PUT /profile (partial update; omitted names are kept).
///
/// The daemon persists the names and, for `display_name`, live-updates the
/// V3 announce self-name so peers render it without importing a card.
pub async fn profile_set(
    client: &DaemonClient,
    human_name: Option<&str>,
    display_name: Option<&str>,
    machine_name: Option<&str>,
) -> Result<()> {
    let mut stdout = std::io::stdout();
    profile_set_with_note_writer(
        client,
        client.instance_dir(),
        human_name,
        display_name,
        machine_name,
        &mut stdout,
    )
    .await
}

async fn profile_set_with_note_writer(
    client: &DaemonClient,
    data_dir: Option<&std::path::Path>,
    human_name: Option<&str>,
    display_name: Option<&str>,
    machine_name: Option<&str>,
    note_out: &mut dyn std::io::Write,
) -> Result<()> {
    let body = serde_json::json!({
        "human_name": human_name,
        "display_name": display_name,
        "machine_name": machine_name,
    });
    let resp = client.put("/profile", &body).await?;
    print_value(client.format(), &resp);
    if matches!(client.format(), OutputFormat::Text) && !client.dumping_requests() {
        if let Some(name) = display_name.map(str::trim).filter(|s| !s.is_empty()) {
            let enrolled = data_dir
                .map(super::harness::enrolled_local_harness_labels)
                .unwrap_or_default();
            if let Some(note) = format_profile_display_name_note(name, &enrolled) {
                let _ = writeln!(note_out, "{note}");
            }
        }
    }
    Ok(())
}

/// `x0x owner agents` — GET /owner/agents (the "my agents" roster,
/// derived from issued AgentCertificates + contact store).
pub async fn owner_agents(client: &DaemonClient) -> Result<()> {
    client.run_get("/owner/agents").await
}

/// `x0x owner machines` — GET /owner/machines (the M1 machine census over
/// owner-sync: enrolled devices, last-sync status, and this machine's
/// version/policy digest, #1383).
pub async fn owner_machines(client: &DaemonClient) -> Result<()> {
    client.run_get("/owner/machines").await
}

/// `x0x announce` — POST /announce
pub async fn announce(
    client: &DaemonClient,
    include_user: bool,
    consent: bool,
    withdraw_consent: bool,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = serde_json::json!({
        "include_user_identity": include_user,
        "human_consent": consent,
    });
    // #1107: sent only when asked, so the body an older daemon sees is
    // unchanged for an ordinary announce.
    if withdraw_consent {
        body["withdraw_consent"] = serde_json::Value::Bool(true);
    }
    let resp = client.post("/announce", &body).await?;
    print_value(client.format(), &resp);
    // #1107: a daemon older than `withdraw_consent` ignores the unknown
    // field, announces, and answers 200. Without this check the operator
    // would believe the consent is withdrawn while that daemon still
    // discloses the identity.
    if withdraw_consent && resp.get("consent_withdrawn") != Some(&serde_json::Value::Bool(true)) {
        bail!(
            "this daemon did not withdraw the consent; it is older than the withdraw_consent option — upgrade it, or restart it to drop the in-memory consent"
        );
    }
    Ok(())
}

/// `x0x agent card` — GET /agent/card
#[allow(clippy::too_many_arguments)]
pub async fn card(
    client: &DaemonClient,
    display_name: Option<&str>,
    include_groups: bool,
    include_local_addresses: bool,
    include_stores: bool,
    no_addresses: bool,
    compact: bool,
    verbose: bool,
) -> Result<()> {
    client.ensure_running().await?;
    // Build the query with reqwest's encoder so a `display_name` containing
    // spaces, `&`, or `=` is percent-encoded rather than corrupting the query.
    let mut query: Vec<(&str, &str)> = Vec::new();
    if let Some(name) = display_name {
        query.push(("display_name", name));
    }
    if include_groups {
        query.push(("include_groups", "true"));
    }
    if include_local_addresses {
        query.push(("include_local_addresses", "true"));
    }
    if include_stores {
        query.push(("include_stores", "true"));
    }
    if no_addresses {
        query.push(("no_addresses", "true"));
    }
    if compact {
        query.push(("compact", "true"));
    }
    let resp = client.get_query("/agent/card", &query).await?;

    if super::direct::full_output(client, verbose) {
        if !matches!(client.format(), OutputFormat::Json) {
            if let Some(link) = resp.get("link").and_then(|v| v.as_str()) {
                let card_val = resp.get("card").unwrap_or(&serde_json::Value::Null);
                eprintln!("\nYour shareable identity card:\n");
                eprintln!("  {link}\n");
                eprintln!("{}\n", card_reveal_note(card_val));
                eprintln!("Share this link with anyone — they can import it with:");
                eprintln!("  x0x agent import <link> --trust known");
                eprintln!(
                    "That records the contact only (does not deliver DMs); on the recipient run:"
                );
                eprintln!("  x0x trust set <agent_id> trusted\n");
            }
        }
        print_value(client.format(), &resp);
        return Ok(());
    }
    // The full card is about 1,300 lines of text; the link alone goes to
    // stdout so `x0x agent card | pbcopy` copies what a user shares.
    let (summary, link) = card_summary(&resp);
    eprintln!("{summary}");
    match link {
        Some(link) => println!("{link}"),
        None => print_value(client.format(), &resp),
    }
    Ok(())
}

const ONBOARD_ADDRESS_HINT: &str =
    "use `x0x agent card --no-addresses` or `x0x onboard --no-card` to omit dial addresses";

/// Decode an `x0x://agent/...` card link (legacy JSON or compact v3) into JSON.
fn decode_card_link_json(link: &str) -> Option<serde_json::Value> {
    x0x_identity::card_wire::decode_card_link_json(link)
}

fn card_reveal_note_with_hint(card: &serde_json::Value, address_hint: &str) -> String {
    let mut parts = vec!["agent_id", "machine_id", "public keys"];
    if card
        .get("user_id")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty())
    {
        parts.push("user_id");
    }
    let has_addresses = card
        .get("addresses")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty());
    if has_addresses {
        parts.push("dial addresses");
    }
    if card
        .get("groups")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty())
    {
        parts.push("group invites");
    }
    if card
        .get("stores")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty())
    {
        parts.push("store topics");
    }
    if has_addresses {
        format!("Reveals: {} ({address_hint}).", parts.join(", "))
    } else {
        format!("Reveals: {} (dial addresses omitted).", parts.join(", "))
    }
}

/// One-line summary of what a shared `AgentCard` JSON payload reveals.
pub(super) fn card_reveal_note(card: &serde_json::Value) -> String {
    card_reveal_note_with_hint(card, "pass --no-addresses to omit dial addresses")
}

/// One-line reveal note decoded from an `x0x://agent/...` card link.
pub(super) fn card_link_reveal_note(link: &str) -> String {
    if let Some(val) = decode_card_link_json(link) {
        return card_reveal_note_with_hint(&val, ONBOARD_ADDRESS_HINT);
    }
    format!(
        "Reveals: agent_id, machine_id, public keys, and any dial addresses on the card ({ONBOARD_ADDRESS_HINT})."
    )
}

/// The human summary of a `GET /agent/card` response and its share link.
fn card_summary(resp: &serde_json::Value) -> (String, Option<&str>) {
    let card = resp.get("card").unwrap_or(&serde_json::Value::Null);
    let field = |key: &str| {
        card.get(key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    };
    let mut out = String::from("Your shareable identity card:\n");
    match field("display_name") {
        Some(name) => out.push_str(&format!("  name:    {name}\n")),
        None => out.push_str("  name:    (not set; run: x0x profile set --display-name <NAME>)\n"),
    }
    if let Some(agent) = field("agent_id") {
        out.push_str(&format!("  agent:   {agent}\n"));
    }
    if let Some(machine) = field("machine_id") {
        out.push_str(&format!("  machine: {machine}\n"));
    }
    if let Some(user) = field("user_id") {
        out.push_str(&format!("  user:    {user}\n"));
    }
    let link = resp.get("link").and_then(|v| v.as_str());
    if link.is_some() {
        out.push_str(&format!(
            "\n{}\nShare the link below. Others import it with: x0x agent import <link> --trust known\n\
             That records the contact only (does not deliver DMs); on the recipient run: x0x trust set <agent_id> trusted\n\
             Full card: x0x agent card --verbose\n",
            card_reveal_note(card),
        ));
    }
    (out, link)
}

/// `x0x agent introduction` — GET /introduction
pub async fn introduction(client: &DaemonClient, peer: Option<&str>) -> Result<()> {
    match peer {
        Some(peer_id) => {
            client
                .run_get_query("/introduction", &[("peer", peer_id)])
                .await
        }
        None => client.run_get("/introduction").await,
    }
}

/// `x0x agent import` — POST /agent/card/import
pub async fn import_card(
    client: &DaemonClient,
    card_link: &str,
    trust_level: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = serde_json::json!({ "card": card_link });
    if let Some(tl) = trust_level {
        body["trust_level"] = serde_json::Value::String(tl.to_string());
    }
    let resp = client.post("/agent/card/import", &body).await?;
    print_value(client.format(), &resp);
    if let Some(hint) = import_known_hint(&resp) {
        eprintln!("{hint}");
    }
    Ok(())
}

/// Hint printed on stderr when `x0x agent import` records a contact at `known`.
pub(crate) fn import_known_hint(resp: &serde_json::Value) -> Option<String> {
    let level = resp.get("trust_level").and_then(|v| v.as_str())?;
    if !level.eq_ignore_ascii_case("known") {
        return None;
    }
    let agent_id = resp
        .get("agent_id")
        .and_then(|v| v.as_str())
        .filter(|id| !id.is_empty())
        .unwrap_or("<agent_id>");
    Some(format!(
        "imported at known, which does not deliver DMs; run: x0x trust set {agent_id} trusted"
    ))
}

/// `x0x agent sign` — POST /agent/sign
///
/// Reads bytes from `--file <PATH>` (or stdin when path is `-`) OR uses
/// `--payload-b64 <BASE64>` directly, base64-encodes the bytes, and asks
/// the daemon to produce a detached ML-DSA-65 signature over the
/// domain-separated external DST `[0xF0]|magic|len|context|payload`. The
/// required `--context <STRING>` names the caller's application protocol
/// and is provably disjoint from every internal x0x signing input
/// (issue #133); callers should canonicalize structured payloads.
pub async fn sign(
    client: &DaemonClient,
    file: Option<&str>,
    payload_b64: Option<&str>,
    context: &str,
) -> Result<()> {
    client.ensure_running().await?;

    let payload_b64 = payload_b64_from_args(file, payload_b64)?;

    let body = serde_json::json!({ "context": context, "payload_b64": payload_b64 });
    let resp = client.post("/agent/sign", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x agent verify` — POST /agent/verify
///
/// Verifies a detached ML-DSA-65 signature against a caller-supplied
/// public key. The payload comes from `--file <PATH>` (or stdin when the
/// path is `-`) OR `--payload-b64 <BASE64>`, exactly as for `sign`. The
/// required `--context <STRING>` must match the context the signature was
/// produced with — verification reconstructs the same external DST
/// (`[0xF0]|magic|len|context|payload`, issue #133). Verification is
/// stateless — the daemon uses only the supplied public material.
///
/// Exit status: 0 when the signature is valid; non-zero when it is not
/// (the daemon reports `valid: false`) or on malformed input.
pub async fn verify(
    client: &DaemonClient,
    file: Option<&str>,
    payload_b64: Option<&str>,
    signature_b64: &str,
    public_key_b64: &str,
    context: &str,
    algorithm: Option<&str>,
) -> Result<()> {
    // Usage errors (missing/ambiguous payload args) must win over daemon
    // reachability, so validate local inputs before probing the daemon.
    let payload_b64 = payload_b64_from_args(file, payload_b64)?;

    client.ensure_running().await?;

    let mut body = serde_json::json!({
        "context": context,
        "payload_b64": payload_b64,
        "signature_b64": signature_b64,
        "public_key_b64": public_key_b64,
    });
    if let Some(algorithm) = algorithm {
        body["algorithm"] = serde_json::json!(algorithm);
    }
    let resp = client.post("/agent/verify", &body).await?;
    print_value(client.format(), &resp);
    if resp.get("valid").and_then(|v| v.as_bool()) != Some(true) {
        bail!("signature verification failed");
    }
    Ok(())
}

/// `x0x identity revoke` — POST /identity/revoke
///
/// The one-id form supports revoking the daemon's own agent (signed with the
/// agent key) or its own machine (signed with the machine key). It
/// supplies no subject certificate, so it cannot issue user-authority
/// revocations. Use `x0x owner agents revoke` for a registered
/// sub-agent and `x0x owner lose-device` for a lost device. Both ids plus
/// `move_epoch` select the separate owner-signed binding form. Every form
/// requires the durable API token.
pub async fn revoke(
    client: &DaemonClient,
    agent_id: Option<&str>,
    machine_id: Option<&str>,
    move_epoch: Option<u64>,
    reason: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = serde_json::json!({});
    if let Some(id) = agent_id {
        body["agent_id"] = serde_json::Value::String(id.to_string());
    }
    if let Some(id) = machine_id {
        body["machine_id"] = serde_json::Value::String(id.to_string());
    }
    if let Some(epoch) = move_epoch {
        body["move_epoch"] = serde_json::json!(epoch);
    }
    if let Some(r) = reason {
        body["reason"] = serde_json::Value::String(r.to_string());
    }
    let resp = client.post("/identity/revoke", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x identity revocations` — GET /identity/revocations
///
/// Lists every revocation record held by this daemon: agent, machine,
/// binding and share-grant subjects. Each row has a `subject_kind`.
pub async fn revocations(client: &DaemonClient) -> Result<()> {
    client.run_get("/identity/revocations").await
}

/// Resolve the payload for `sign`/`verify` from `--file <PATH>` (with `-`
/// meaning stdin) or `--payload-b64 <BASE64>`, returning base64 bytes.
fn payload_b64_from_args(file: Option<&str>, payload_b64: Option<&str>) -> Result<String> {
    match (file, payload_b64) {
        (Some(path), None) => {
            let bytes = if path == "-" {
                let mut buf = Vec::new();
                std::io::stdin()
                    .read_to_end(&mut buf)
                    .context("failed to read stdin")?;
                buf
            } else {
                std::fs::read(path).with_context(|| format!("failed to read file: {path}"))?
            };
            Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
        }
        (None, Some(b64)) => Ok(b64.to_string()),
        (Some(_), Some(_)) => bail!("pass either --file or --payload-b64, not both"),
        (None, None) => bail!("pass either --file <PATH> or --payload-b64 <BASE64>"),
    }
}

/// `x0x home` — GET /home (ADR-0038 the owner's personal space).
pub async fn home(client: &DaemonClient) -> Result<()> {
    client.run_get("/home").await
}

/// `x0x home rename` — POST /home/rename.
pub async fn home_rename(client: &DaemonClient, name: &str) -> Result<()> {
    let body = serde_json::json!({ "name": name });
    let resp = client.post("/home/rename", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x home seat <AGENT_ID>` — POST /home/seat (#449 owner-driven adoption).
pub async fn home_seat(client: &DaemonClient, agent_id: &str) -> Result<()> {
    let body = serde_json::json!({ "agent_id": agent_id });
    let resp = client.post("/home/seat", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x owner agents issue` — POST /owner/agents/issue (ADR-0039).
pub async fn owner_agents_issue(
    client: &DaemonClient,
    public_key_hex: &str,
    mode: &str,
    label: Option<&str>,
    not_after: Option<u64>,
) -> Result<()> {
    let mut body = serde_json::json!({ "agent_public_key": public_key_hex, "mode": mode });
    if let Some(label) = label {
        body["label"] = serde_json::json!(label);
    }
    if let Some(not_after) = not_after {
        body["not_after"] = serde_json::json!(not_after);
    }
    let resp = client.post("/owner/agents/issue", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x sync` / `x0x sync devices` — GET /sync/devices (ADR-0041 Tier-1).
pub async fn sync_devices(client: &DaemonClient) -> Result<()> {
    client.run_get("/sync/devices").await
}

/// `x0x sync enroll [MACHINE_ID]` — POST /sync/devices/enroll. Pair each new
/// machine once with any one already-linked machine (each side enrolls the
/// other for that first owner-sync session; omitting the id enrolls THIS
/// machine), and owner sync spreads the device set to all other machines;
/// `--ttl-secs` bounds the enrollment's lifetime.
pub async fn sync_enroll(
    client: &DaemonClient,
    machine_id: Option<&str>,
    ttl_secs: Option<u64>,
) -> Result<()> {
    let body = serde_json::json!({ "machine_id": machine_id, "ttl_secs": ttl_secs });
    let resp = client.post("/sync/devices/enroll", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x owner agents revoke` — DELETE /owner/agents/:id (ADR-0039).
pub async fn owner_agents_revoke(
    client: &DaemonClient,
    agent_id: &str,
    reason: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let body = serde_json::json!({ "reason": reason });
    let resp = client
        .delete_with_body(&format!("/owner/agents/{agent_id}"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x owner lose-device` — POST /owner/devices/:machine_id/lose (#1108).
pub async fn owner_lose_device(
    client: &DaemonClient,
    machine_id: &str,
    reason: Option<&str>,
    force: bool,
) -> Result<()> {
    // The id goes into the URL path: refuse anything that is not an id.
    if machine_id.len() != 64 || !machine_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("MACHINE_ID must be 64 hex characters (see `x0x owner machines`)");
    }
    client.ensure_running().await?;
    let mut body = serde_json::json!({ "force": force });
    if let Some(reason) = reason {
        body["reason"] = serde_json::json!(reason);
    }
    let resp = client
        .post(&format!("/owner/devices/{machine_id}/lose"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x owner groups recovery-mandate` — POST
/// /owner/groups/:id/recovery-mandate (ADR 0110 §4b(1)).
pub async fn owner_group_recovery_mandate(
    client: &DaemonClient,
    group_id: &str,
    promoted_agent_id: &str,
) -> Result<()> {
    client.ensure_running().await?;
    let body = serde_json::json!({ "promoted_agent_id": promoted_agent_id });
    let resp = client
        .post(&format!("/owner/groups/{group_id}/recovery-mandate"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x owner riders` — GET /owner/riders (ADR-0039).
pub async fn owner_riders_list(client: &DaemonClient) -> Result<()> {
    client.run_get("/owner/riders").await
}

/// `x0x owner riders issue` — POST /owner/riders (ADR-0039).
#[allow(clippy::too_many_arguments)]
pub async fn owner_riders_issue(
    client: &DaemonClient,
    sub_agent_id: &str,
    groups: &[String],
    label: Option<&str>,
    ttl_secs: Option<u64>,
    delegation_payload_b64: Option<&str>,
    delegation_signature: Option<&str>,
    scopes: &[String],
    stores: &[RiderStoreGrant],
) -> Result<()> {
    let mut body = serde_json::json!({
        "sub_agent_id": sub_agent_id,
        "groups": groups,
        "scopes": scopes,
    });
    if !stores.is_empty() {
        body["stores"] = serde_json::json!(stores);
    }
    if let Some(label) = label {
        body["label"] = serde_json::json!(label);
    }
    if let Some(ttl) = ttl_secs {
        body["ttl_secs"] = serde_json::json!(ttl);
    }
    // The daemon REQUIRES the sub-agent-signed delegation capability
    // (ADR-0039 review r3 option B): payload_b64 carries the canonical
    // rider-delegation bytes, signature is the sub-agent key's hex sig.
    if let (Some(payload_b64), Some(signature)) = (delegation_payload_b64, delegation_signature) {
        body["delegation"] = serde_json::json!({
            "payload_b64": payload_b64,
            "signature": signature,
        });
    }
    let resp = client.post("/owner/riders", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x sync revoke MACHINE_ID` — DELETE /sync/devices/:machine_id.
pub async fn sync_revoke(client: &DaemonClient, machine_id: &str) -> Result<()> {
    let resp = client
        .delete(&format!("/sync/devices/{machine_id}"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x owner riders revoke` — DELETE /owner/riders/:id (ADR-0039).
pub async fn owner_riders_revoke(client: &DaemonClient, token_id: u64) -> Result<()> {
    client
        .run_delete(&format!("/owner/riders/{token_id}"))
        .await
}

/// `x0x owner riders clear-vetoes TOKEN_ID` — DELETE /owner/riders/:id/vetoes.
pub async fn owner_riders_clear_vetoes(client: &DaemonClient, token_id: u64) -> Result<()> {
    client
        .run_delete(&format!("/owner/riders/{token_id}/vetoes"))
        .await
}

// ── ADR-0043 agent key-move ceremony ─────────────────────────────────────────

/// `x0x owner placement` — GET /owner/placement (mints lazily; shows the
/// derived ledger + ≥1-Roaming Home invariant status).
pub async fn owner_placement(client: &DaemonClient) -> Result<()> {
    client.run_get("/owner/placement").await
}

/// `x0x owner agents placement AGENT` — GET /owner/agents/:id/placement.
pub async fn owner_agent_placement(client: &DaemonClient, agent_id: &str) -> Result<()> {
    client
        .run_get(&format!("/owner/agents/{agent_id}/placement"))
        .await
}

/// `x0x move authorize AGENT TO_MACHINE PLACEMENT` — POST /agent/move.
pub async fn move_authorize(
    client: &DaemonClient,
    agent_id: &str,
    to_machine: &str,
    placement: &str,
) -> Result<()> {
    let mut body = serde_json::json!({
        "agent_id": agent_id,
        "to_machine": to_machine,
        "placement": placement,
    });
    if placement == "pinned" {
        // Clause 5: a pinned move may only pin to its target.
        body["pin"] = serde_json::json!(to_machine);
    }
    let resp = client.post("/agent/move", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x move export BUNDLE_JSON` — POST /agent/move/export (run on the
/// source machine).
pub async fn move_export(client: &DaemonClient, bundle_json: &str) -> Result<()> {
    let bundle = read_bundle_json(bundle_json)?;
    let resp = client.post("/agent/move/export", &bundle).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x move import BUNDLE_JSON` — POST /agent/move/import (run on the
/// target machine).
pub async fn move_import(client: &DaemonClient, bundle_json: &str) -> Result<()> {
    let bundle = read_bundle_json(bundle_json)?;
    let resp = client.post("/agent/move/import", &bundle).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x move activate AGENT EPOCH` — POST /agent/move/activate.
pub async fn move_activate(client: &DaemonClient, agent_id: &str, move_epoch: u64) -> Result<()> {
    let body = serde_json::json!({ "agent_id": agent_id, "move_epoch": move_epoch });
    let resp = client.post("/agent/move/activate", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x move abort AGENT EPOCH` — POST /agent/move/abort.
pub async fn move_abort(
    client: &DaemonClient,
    agent_id: &str,
    move_epoch: u64,
    reason: Option<&str>,
) -> Result<()> {
    let mut body = serde_json::json!({ "agent_id": agent_id, "move_epoch": move_epoch });
    if let Some(reason) = reason {
        body["reason"] = serde_json::json!(reason);
    }
    let resp = client.post("/agent/move/abort", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x move retire AGENT EPOCH` — POST /agent/move/retire.
pub async fn move_retire(client: &DaemonClient, agent_id: &str, move_epoch: u64) -> Result<()> {
    let body = serde_json::json!({ "agent_id": agent_id, "move_epoch": move_epoch });
    let resp = client.post("/agent/move/retire", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x move list [AGENT]` — GET /agent/moves.
pub async fn move_list(client: &DaemonClient, agent_id: Option<&str>) -> Result<()> {
    match agent_id {
        Some(agent) => {
            client
                .run_get(&format!("/agent/moves?agent_id={agent}"))
                .await
        }
        None => client.run_get("/agent/moves").await,
    }
}

/// Read a transfer bundle from a literal JSON string, a `@file` path, or
/// `-` (stdin).
fn read_bundle_json(spec: &str) -> Result<serde_json::Value> {
    let text = if spec == "-" {
        use std::io::Read;
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| anyhow::anyhow!("stdin read failed: {e}"))?;
        buf
    } else if let Some(path) = spec.strip_prefix('@') {
        std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("read {path}: {e}"))?
    } else {
        spec.to_string()
    };
    serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("bundle JSON parse: {e}"))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{DaemonClient, OutputFormat};

    use crate::cli::commands::test_support::{start_capturing_mock_server, start_mock_server};

    async fn capture_client() -> (
        crate::cli::DaemonClient,
        std::sync::Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (url, shutdown, captured) =
            start_capturing_mock_server(serde_json::json!({"ok": true})).await;
        let client =
            crate::cli::DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json)
                .unwrap();
        (client, captured, shutdown)
    }

    /// WHY (review r2, finding 2): the rider delegation capability is
    /// REQUIRED by the daemon — prove the CLI serializes the nested object.
    #[tokio::test]
    async fn rider_issue_serializes_the_delegation_capability() {
        let (client, captured, _shutdown) = capture_client().await;
        owner_riders_issue(
            &client,
            &"ab".repeat(32),
            &["group-1".to_string()],
            Some("label"),
            Some(3600),
            Some("cGF5bG9hZA=="),
            Some("sig-hex"),
            &[],
            &[],
        )
        .await
        .unwrap();
        let (_, body) = captured.lock().unwrap().last().cloned().unwrap();
        assert_eq!(body["delegation"]["payload_b64"], "cGF5bG9hZA==");
        assert_eq!(body["delegation"]["signature"], "sig-hex");
        assert_eq!(body["ttl_secs"], 3600);
        assert_eq!(body["scopes"], serde_json::json!([]));
    }

    /// `gui:show` is a rider-token scope on the same mint body.
    #[tokio::test]
    async fn rider_issue_serializes_gui_show_scope() {
        let (client, captured, _shutdown) = capture_client().await;
        owner_riders_issue(
            &client,
            &"ab".repeat(32),
            &[],
            None,
            None,
            Some("cGF5bG9hZA=="),
            Some("sig-hex"),
            &["gui:show".to_string()],
            &[RiderStoreGrant::parse_cli("g:canvas:ro").unwrap()],
        )
        .await
        .unwrap();
        let (_, body) = captured.lock().unwrap().last().cloned().unwrap();
        assert_eq!(body["scopes"], serde_json::json!(["gui:show"]));
        assert_eq!(
            body["stores"],
            serde_json::json!([{ "group": "g", "store": "canvas", "access": "ro" }])
        );
    }

    /// WHY (review r2, finding 2): the DELETE body reason is only visible
    /// on the wire.
    #[tokio::test]
    async fn owner_agents_revoke_sends_reason_in_delete_body() {
        let (client, captured, _shutdown) = capture_client().await;
        owner_agents_revoke(&client, &"cd".repeat(32), Some("superseded"))
            .await
            .unwrap();
        let (path, body) = captured.lock().unwrap().last().cloned().unwrap();
        assert_eq!(path, format!("/owner/agents/{}", "cd".repeat(32)));
        assert_eq!(body["reason"], "superseded");
    }

    /// WHY: the machine id goes into the URL path. A value that is not an
    /// id must not reach the daemon as a path.
    #[tokio::test]
    async fn owner_lose_device_refuses_a_value_that_is_not_a_machine_id() {
        let (client, captured, _shutdown) = capture_client().await;
        for bad in ["zz", "../agents/issue", &"ab".repeat(31), &"zz".repeat(32)] {
            assert!(owner_lose_device(&client, bad, None, false).await.is_err());
        }
        assert!(captured.lock().unwrap().is_empty(), "no request was sent");

        owner_lose_device(&client, &"cd".repeat(32), Some("lost"), true)
            .await
            .unwrap();
        let (path, body) = captured.lock().unwrap().last().cloned().unwrap();
        assert_eq!(path, format!("/owner/devices/{}/lose", "cd".repeat(32)));
        assert_eq!(body["reason"], "lost");
        assert_eq!(body["force"], true);
    }

    /// WHY (review r2, finding 2): the ADR-0043 binding form must serialize.
    #[tokio::test]
    async fn identity_revoke_serializes_move_epoch() {
        let (client, captured, _shutdown) = capture_client().await;
        revoke(
            &client,
            Some(&"ab".repeat(32)),
            Some(&"cd".repeat(32)),
            Some(7),
            None,
        )
        .await
        .unwrap();
        let (_, body) = captured.lock().unwrap().last().cloned().unwrap();
        assert_eq!(body["move_epoch"], 7);
        assert_eq!(body["agent_id"], "ab".repeat(32));
        assert_eq!(body["machine_id"], "cd".repeat(32));
    }

    /// WHY (review r2, finding 2): cert expiry must serialize.
    #[tokio::test]
    async fn owner_agents_issue_serializes_not_after() {
        let (client, captured, _shutdown) = capture_client().await;
        owner_agents_issue(&client, "pubhex", "acp", Some("lbl"), Some(1893456000))
            .await
            .unwrap();
        let (_, body) = captured.lock().unwrap().last().cloned().unwrap();
        assert_eq!(body["not_after"], 1893456000);
    }

    /// WHY (review r2, finding 2): the explicit scheme id must serialize.
    #[tokio::test]
    async fn verify_serializes_algorithm() {
        let (url, _shutdown, captured) =
            start_capturing_mock_server(serde_json::json!({"ok": true, "valid": true})).await;
        let client =
            crate::cli::DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json)
                .unwrap();
        verify(
            &client,
            None,
            Some("aGVsbG8="),
            "c2ln",
            "cGs=",
            "ctx.v1",
            Some("x0x.agent-sign.v2.ml-dsa-65"),
        )
        .await
        .unwrap();
        let (_, body) = captured.lock().unwrap().last().cloned().unwrap();
        assert_eq!(body["algorithm"], "x0x.agent-sign.v2.ml-dsa-65");
    }
    #[test]
    fn identity_words_encodes_known_hex() {
        let encoder = IdentityEncoder::new();
        let hex_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let result = identity_words(&encoder, hex_id);
        assert!(result.is_some(), "should encode valid hex");
        let words = result.unwrap();
        assert!(!words.is_empty(), "should produce non-empty words");
        // Should be 4 words separated by hyphens
        assert!(!words.is_empty(), "should produce non-empty words: {words}");
    }

    #[test]
    fn identity_words_rejects_invalid_hex() {
        let encoder = IdentityEncoder::new();
        let result = identity_words(&encoder, "not-hex");
        assert!(result.is_none(), "should reject invalid hex");
    }

    #[test]
    fn identity_words_rejects_short_hex() {
        let encoder = IdentityEncoder::new();
        let result = identity_words(&encoder, "aabb");
        assert!(result.is_none(), "should reject short hex");
    }

    #[test]
    fn inject_identity_words_adds_words_to_object() {
        let encoder = IdentityEncoder::new();
        let agent_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut value = serde_json::json!({
            "agent_id": agent_hex,
            "name": "test-agent"
        });
        inject_identity_words(&encoder, &mut value);
        assert!(
            value.get("identity_words").is_some(),
            "should add identity_words"
        );
        let words = value["identity_words"].as_str().unwrap().to_string();
        assert!(!words.is_empty(), "should produce non-empty words: {words}");
    }

    #[test]
    fn inject_identity_words_skips_missing_agent_id() {
        let encoder = IdentityEncoder::new();
        let mut value = serde_json::json!({"name": "no-id"});
        inject_identity_words(&encoder, &mut value);
        assert!(
            value.get("identity_words").is_none(),
            "should not add words without agent_id"
        );
    }

    #[test]
    fn inject_identity_words_adds_user_words() {
        let encoder = IdentityEncoder::new();
        let user_hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut value = serde_json::json!({
            "agent_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "user_id": user_hex,
        });
        inject_identity_words(&encoder, &mut value);
        assert!(
            value.get("identity_words").is_some(),
            "should add identity_words"
        );
        assert!(value.get("user_words").is_some(), "should add user_words");
    }

    #[test]
    fn inject_identity_words_handles_non_object() {
        let encoder = IdentityEncoder::new();
        let mut value = serde_json::json!([1, 2, 3]);
        inject_identity_words(&encoder, &mut value);
        // Should not panic, should not modify array
        assert!(value.is_array());
    }

    #[tokio::test]
    async fn agent_fetches_identity_and_injects_words() {
        let mock_resp = serde_json::json!({
            "agent_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "user_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        });
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let result = agent(&client, false).await;
        assert!(result.is_ok(), "agent should succeed: {:?}", result);
    }

    #[test]
    fn format_agent_text_view_hides_keys_by_default_and_keeps_them_with_flag() {
        let resp = serde_json::json!({
            "ok": true,
            "agent_id": "aa",
            "identity_words": "one-two-three-four",
            "machine_id": "mm",
            "user_id": "uu",
            "user_words": "five-six-seven-eight",
            "display_name": "Klaus",
            "human_name": "David",
            "machine_name": "mac",
            "user_identity_consented": true,
            "agent_public_key": "ff".repeat(100),
            "kem_public_key_b64": "AAAA",
            "extra_public_key_hex": "11",
        });

        let (hidden, hint) = format_agent_text_view(&resp, false);
        assert!(hidden.get("agent_public_key").is_none());
        assert!(hidden.get("kem_public_key_b64").is_none());
        assert!(hidden.get("extra_public_key_hex").is_none());
        assert_eq!(hidden["ok"], true);
        assert_eq!(hidden["agent_id"], "aa");
        assert_eq!(hidden["identity_words"], "one-two-three-four");
        assert_eq!(hidden["machine_id"], "mm");
        assert_eq!(hidden["user_id"], "uu");
        assert_eq!(hidden["user_words"], "five-six-seven-eight");
        assert_eq!(hidden["display_name"], "Klaus");
        assert_eq!(hidden["human_name"], "David");
        assert_eq!(hidden["machine_name"], "mac");
        assert_eq!(hidden["user_identity_consented"], true);
        let hint = hint.expect("hint when keys hidden");
        assert!(hint.contains("x0x agent --keys"), "{hint}");
        assert!(hint.contains("--json"), "{hint}");

        let (shown, no_hint) = format_agent_text_view(&resp, true);
        assert_eq!(shown["agent_public_key"], resp["agent_public_key"]);
        assert_eq!(shown["kem_public_key_b64"], "AAAA");
        assert_eq!(shown["extra_public_key_hex"], "11");
        assert!(no_hint.is_none());

        let dump = serde_json::json!({ "ok": true });
        let (dump_view, dump_hint) = format_agent_text_view(&dump, false);
        assert_eq!(dump_view, dump);
        assert!(dump_hint.is_none());
    }

    #[tokio::test]
    async fn agent_runs_in_text_and_json_modes_with_and_without_keys() {
        let mock_resp = serde_json::json!({
            "ok": true,
            "agent_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "machine_id": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "agent_public_key": "dd".repeat(16),
            "kem_public_key_b64": "AAAA",
        });
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        for format in [OutputFormat::Text, OutputFormat::Json] {
            for show_keys in [false, true] {
                let client = DaemonClient::new(None, Some(&url), format).unwrap();
                agent(&client, show_keys)
                    .await
                    .expect("agent call succeeds");
            }
        }
    }

    #[tokio::test]
    async fn user_id_returns_mock_response() {
        let mock_resp = serde_json::json!({"user_id": "user-1"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let result = user_id(&client).await;
        assert!(result.is_ok(), "user_id should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn announce_posts_mock_response() {
        let mock_resp = serde_json::json!({"announced": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let result = announce(&client, true, true, false).await;
        assert!(result.is_ok(), "announce should succeed: {:?}", result);
    }

    /// #1107: `x0x announce --withdraw-consent` sends `withdraw_consent`,
    /// and an ordinary announce does not send the field at all.
    #[tokio::test]
    async fn announce_withdraw_consent_request_body() {
        use crate::cli::commands::test_support::start_capturing_mock_server;
        let (url, _shutdown, captured) =
            start_capturing_mock_server(serde_json::json!({"ok": true, "consent_withdrawn": true}))
                .await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();

        announce(&client, false, false, true).await.unwrap();
        let (path, body) = captured.lock().unwrap().last().cloned().unwrap();
        assert_eq!(path, "/announce");
        assert_eq!(
            body,
            serde_json::json!({
                "include_user_identity": false,
                "human_consent": false,
                "withdraw_consent": true,
            })
        );

        announce(&client, true, true, false).await.unwrap();
        let (_, body) = captured.lock().unwrap().last().cloned().unwrap();
        assert_eq!(
            body,
            serde_json::json!({ "include_user_identity": true, "human_consent": true })
        );
    }

    /// #1107: a daemon older than `withdraw_consent` answers 200 with no
    /// `consent_withdrawn`. The CLI must fail, not report success. An
    /// ordinary announce to the same daemon still succeeds.
    #[tokio::test]
    async fn announce_withdraw_consent_fails_when_the_daemon_did_not_withdraw() {
        for old_daemon_answer in [
            serde_json::json!({"ok": true, "include_user_identity": false}),
            serde_json::json!({"ok": true, "consent_withdrawn": false}),
        ] {
            let (url, _shutdown) = start_mock_server(old_daemon_answer).await;
            let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
            let error = announce(&client, false, false, true)
                .await
                .expect_err("no consent_withdrawn: true in the answer");
            assert!(
                error
                    .to_string()
                    .contains("this daemon did not withdraw the consent"),
                "{error}"
            );
            announce(&client, false, false, false)
                .await
                .expect("an ordinary announce does not need the field");
        }
    }

    /// S2 (fresh-install test, 10 Dec 2026): the default card output was
    /// about 1,270 lines with the link at the bottom.
    #[test]
    fn card_summary_is_short_and_returns_the_link() {
        let resp = serde_json::json!({
            "ok": true,
            "link": "x0x://agent/AAAA",
            "card": {
                "display_name": "x0x Fresh Test",
                "agent_id": "a0cea267",
                "machine_id": "7a9ae856",
                "user_id": null,
                "agent_public_key": "5f25f0f3".repeat(500),
                "stores": [{"name": "s", "topic": "t"}],
            },
        });
        let (summary, link) = card_summary(&resp);
        assert_eq!(link, Some("x0x://agent/AAAA"));
        assert_eq!(
            summary,
            "Your shareable identity card:\n  \
             name:    x0x Fresh Test\n  \
             agent:   a0cea267\n  \
             machine: 7a9ae856\n\n\
             Reveals: agent_id, machine_id, public keys, store topics (dial addresses omitted).\n\
             Share the link below. Others import it with: x0x agent import <link> --trust known\n\
             That records the contact only (does not deliver DMs); on the recipient run: x0x trust set <agent_id> trusted\n\
             Full card: x0x agent card --verbose\n"
        );
        assert!(
            !summary.contains("5f25f0f3"),
            "no key material in the summary"
        );
    }

    #[test]
    fn import_known_hint_warns_for_known_and_is_silent_for_trusted() {
        let known = serde_json::json!({
            "ok": true,
            "agent_id": "abc123",
            "trust_level": "Known",
            "trust_change_ignored": false,
        });
        assert_eq!(
            import_known_hint(&known).as_deref(),
            Some(
                "imported at known, which does not deliver DMs; run: x0x trust set abc123 trusted"
            )
        );

        let trusted = serde_json::json!({
            "ok": true,
            "agent_id": "abc123",
            "trust_level": "Trusted",
            "trust_change_ignored": true,
        });
        assert!(import_known_hint(&trusted).is_none());
        assert!(import_known_hint(&serde_json::json!({"imported": true})).is_none());
    }

    #[test]
    fn card_summary_without_a_name_says_how_to_set_one() {
        let resp =
            serde_json::json!({"ok": true, "link": "x0x://agent/AAAA", "card": {"agent_id": "a0"}});
        let (summary, _) = card_summary(&resp);
        assert!(
            summary.contains("x0x profile set --display-name <NAME>"),
            "{summary}"
        );
    }

    #[tokio::test]
    async fn card_text_mode_succeeds_with_and_without_verbose() {
        let mock_resp =
            serde_json::json!({"ok": true, "link": "x0x://agent/AAAA", "card": {"agent_id": "a0"}});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Text).unwrap();
        for verbose in [false, true] {
            card(&client, None, false, false, false, false, false, verbose)
                .await
                .expect("text-mode card");
        }
    }

    #[tokio::test]
    async fn card_handles_shareable_link_response() {
        let mock_resp = serde_json::json!({"link": "x0x-card:abc", "ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let result = card(
            &client,
            Some("Alice"),
            true,
            false,
            false,
            false,
            false,
            false,
        )
        .await;
        assert!(result.is_ok(), "card should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn card_serializes_include_stores_and_no_addresses_query_params() {
        let captured = std::sync::Arc::new(tokio::sync::Mutex::new(None::<String>));
        let cap = std::sync::Arc::clone(&captured);
        let app =
            axum::Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
                let cap = std::sync::Arc::clone(&cap);
                async move {
                    if req.uri().path() != "/health" {
                        *cap.lock().await = Some(req.uri().to_string());
                    }
                    axum::http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from("{\"ok\":true}"))
                        .unwrap()
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .with_graceful_shutdown(async {
                    rx.await.ok();
                })
                .await
                .ok();
        });
        let url = format!("http://{addr}");
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        card(&client, None, false, false, true, true, true, false)
            .await
            .unwrap();
        let uri = captured.lock().await.clone().expect("request captured");
        assert!(uri.contains("include_stores=true"), "uri: {uri}");
        assert!(uri.contains("no_addresses=true"), "uri: {uri}");
        assert!(uri.contains("compact=true"), "uri: {uri}");
        drop(tx);
    }

    #[tokio::test]
    async fn introduction_returns_mock_response() {
        let mock_resp = serde_json::json!({"introduction": "hello"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let result = introduction(&client, None).await;
        assert!(result.is_ok(), "introduction should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn import_card_posts_mock_response() {
        let mock_resp = serde_json::json!({"imported": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let result = import_card(&client, "x0x-card:abc", Some("trusted")).await;
        assert!(result.is_ok(), "import_card should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn sign_posts_payload_b64_response() {
        let mock_resp = serde_json::json!({"signature_b64": "c2ln"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let result = sign(&client, None, Some("aGVsbG8="), "test.sign.v1").await;
        assert!(result.is_ok(), "sign should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn sign_reads_file_payload() {
        let mock_resp = serde_json::json!({"signature_b64": "c2ln"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("payload.txt");
        std::fs::write(&path, b"hello").unwrap();
        let result = sign(&client, path.to_str(), None, "test.sign.v1").await;
        assert!(result.is_ok(), "sign file should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn sign_rejects_ambiguous_or_missing_payload() {
        let mock_resp = serde_json::json!({"unused": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();

        let both = sign(&client, Some("-"), Some("aGVsbG8="), "test.sign.v1").await;
        assert!(both.is_err());
        assert!(both.unwrap_err().to_string().contains("pass either --file"));

        let neither = sign(&client, None, None, "test.sign.v1").await;
        assert!(neither.is_err());
        assert!(neither
            .unwrap_err()
            .to_string()
            .contains("pass either --file <PATH>"));
    }

    /// Regression: `card` must percent-encode `display_name`, so a name with
    /// spaces and `&` cannot corrupt the query string. Captures the raw
    /// request URI on a mock server and asserts the value round-trips.
    #[tokio::test]
    async fn card_url_encodes_display_name() {
        use std::sync::Arc;
        use tokio::sync::Mutex;

        let captured: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let captured_for_handler = Arc::clone(&captured);

        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let captured = Arc::clone(&captured_for_handler);
            async move {
                *captured.lock().await = Some(req.uri().to_string());
                axum::response::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from("{\"ok\":true}"))
                    .unwrap()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .with_graceful_shutdown(async {
                    rx.await.ok();
                })
                .await
                .ok();
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let url = format!("http://{addr}");
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let result = card(
            &client,
            Some("Alice & Bob"),
            false,
            false,
            false,
            false,
            false,
            false,
        )
        .await;
        assert!(result.is_ok(), "card should succeed: {result:?}");

        let uri = captured.lock().await.clone().expect("request captured");
        // The literal "Alice & Bob" must be encoded, never appearing raw with
        // a bare `&` that would split into a second query parameter.
        assert!(
            uri.contains("display_name=Alice"),
            "expected encoded display_name in {uri}"
        );
        assert!(
            !uri.contains("display_name=Alice & Bob"),
            "raw space/ampersand leaked into query: {uri}"
        );
        assert!(
            uri.contains("%26") || uri.contains("Alice%20%26%20Bob") || uri.contains("Alice+%26"),
            "ampersand was not percent-encoded: {uri}"
        );
        drop(tx);
    }

    #[tokio::test]
    async fn verify_posts_full_body_to_verify_endpoint() {
        let mock_resp = serde_json::json!({
            "ok": true, "valid": true, "algorithm": "x0x.agent-sign.v1.ml-dsa-65"
        });
        let (url, _shutdown, captured) = start_capturing_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();

        let result = verify(
            &client,
            None,
            Some("aGVsbG8="),
            "c2ln",
            "cGs=",
            "x0x.test.v1",
            None,
        )
        .await;
        assert!(result.is_ok(), "verify should succeed: {:?}", result);

        let captured = captured.lock().unwrap();
        let (_, body) = captured
            .iter()
            .find(|(path, _)| path == "/agent/verify")
            .expect("a request must be POSTed to /agent/verify");
        assert_eq!(body["payload_b64"], "aGVsbG8=");
        assert_eq!(body["signature_b64"], "c2ln");
        assert_eq!(body["public_key_b64"], "cGs=");
        assert_eq!(body["context"], "x0x.test.v1");
    }

    #[tokio::test]
    async fn verify_always_sends_context() {
        // `context` is required (issue #133), so it is always present in the
        // request body — there is no "omit context" path.
        let mock_resp = serde_json::json!({"ok": true, "valid": true});
        let (url, _shutdown, captured) = start_capturing_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();

        let result = verify(
            &client,
            None,
            Some("aGVsbG8="),
            "c2ln",
            "cGs=",
            "x0x.test.v1",
            None,
        )
        .await;
        assert!(result.is_ok(), "verify should succeed: {:?}", result);

        let captured = captured.lock().unwrap();
        let (_, body) = captured
            .iter()
            .find(|(path, _)| path == "/agent/verify")
            .expect("a request must be POSTed to /agent/verify");
        assert_eq!(
            body["context"], "x0x.test.v1",
            "request must carry the required context field"
        );
    }

    #[tokio::test]
    async fn verify_fails_when_daemon_reports_invalid() {
        // The daemon's 200 + valid:false is a result, not an HTTP error —
        // but for scripts the CLI exit code must still reflect it.
        let mock_resp = serde_json::json!({
            "ok": true, "valid": false, "algorithm": "x0x.agent-sign.v1.ml-dsa-65"
        });
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();

        let result = verify(
            &client,
            None,
            Some("aGVsbG8="),
            "c2ln",
            "cGs=",
            "x0x.test.v1",
            None,
        )
        .await;
        assert!(result.is_err(), "valid:false must map to a non-zero exit");
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("signature verification failed"));
    }

    #[tokio::test]
    async fn verify_rejects_ambiguous_or_missing_payload() {
        let mock_resp = serde_json::json!({"unused": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();

        let both = verify(
            &client,
            Some("-"),
            Some("aGVsbG8="),
            "c2ln",
            "cGs=",
            "x0x.test.v1",
            None,
        )
        .await;
        assert!(both.is_err());
        assert!(both.unwrap_err().to_string().contains("pass either --file"));

        let neither = verify(&client, None, None, "c2ln", "cGs=", "x0x.test.v1", None).await;
        assert!(neither.is_err());
        assert!(neither
            .unwrap_err()
            .to_string()
            .contains("pass either --file <PATH>"));
    }

    #[tokio::test]
    async fn verify_arg_errors_win_over_unreachable_daemon() {
        // No server listening: if verify probed the daemon before validating
        // its arguments, this would surface a connectivity error instead of
        // the usage error.
        let client =
            DaemonClient::new(None, Some("http://127.0.0.1:9"), OutputFormat::Json).unwrap();
        let neither = verify(&client, None, None, "c2ln", "cGs=", "x0x.test.v1", None).await;
        assert!(neither.is_err());
        assert!(neither
            .unwrap_err()
            .to_string()
            .contains("pass either --file <PATH>"));
    }

    #[test]
    fn card_summary_includes_one_line_reveal_note() {
        let with_addrs = serde_json::json!({
            "ok": true,
            "link": "x0x://agent/AAAA",
            "card": {
                "display_name": "Alice",
                "agent_id": "a0",
                "machine_id": "m0",
                "addresses": ["198.51.100.1:5483"],
                "stores": [{"name": "s", "topic": "t"}],
                "groups": [{"name": "g", "invite_link": "x0x://invite/1"}],
            },
        });
        let (summary, _) = card_summary(&with_addrs);
        let reveal_lines: Vec<&str> = summary
            .lines()
            .filter(|l| l.starts_with("Reveals:"))
            .collect();
        assert_eq!(
            reveal_lines.len(),
            1,
            "expected one Reveals line:\n{summary}"
        );
        let line = reveal_lines[0];
        assert!(line.contains("dial addresses"), "{line}");
        assert!(line.contains("--no-addresses"), "{line}");
        assert!(line.contains("store topics"), "{line}");
        assert!(line.contains("group invites"), "{line}");

        let no_addrs = serde_json::json!({
            "ok": true,
            "link": "x0x://agent/AAAA",
            "card": {
                "display_name": "Alice",
                "agent_id": "a0",
                "machine_id": "m0",
                "addresses": [],
            },
        });
        let (summary_no_addr, _) = card_summary(&no_addrs);
        let reveal_line = summary_no_addr
            .lines()
            .find(|l| l.starts_with("Reveals:"))
            .expect("Reveals line when addresses omitted");
        assert!(
            reveal_line.contains("dial addresses omitted"),
            "{reveal_line}"
        );
    }

    #[test]
    fn card_link_reveal_note_decodes_and_falls_back() {
        let with_addrs = serde_json::json!({
            "display_name": "Alice",
            "agent_id": "a0",
            "machine_id": "m0",
            "user_id": "u0",
            "created_at": 1_700_000_000u64,
            "addresses": ["198.51.100.1:5483"],
        });
        let encoded_with_addrs = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(with_addrs.to_string().as_bytes());
        let note = card_link_reveal_note(&format!("x0x://agent/{encoded_with_addrs}"));
        assert!(note.starts_with("Reveals:"), "{note}");
        assert!(note.contains("user_id"), "{note}");
        assert!(note.contains("dial addresses"), "{note}");
        assert!(note.contains("x0x agent card --no-addresses"), "{note}");
        assert!(note.contains("x0x onboard --no-card"), "{note}");
        assert!(!note.contains("(pass --no-addresses to omit"), "{note}");

        let no_addrs = serde_json::json!({
            "display_name": "Alice",
            "agent_id": "a0",
            "machine_id": "m0",
            "created_at": 1_700_000_000u64,
            "addresses": [],
        });
        let encoded_no_addrs = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(no_addrs.to_string().as_bytes());
        let note_no_addr = card_link_reveal_note(&format!("x0x://agent/{encoded_no_addrs}"));
        assert!(
            note_no_addr.contains("dial addresses omitted"),
            "{note_no_addr}"
        );

        let fallback = card_link_reveal_note("not-valid-base64!!!");
        assert!(fallback.starts_with("Reveals:"), "{fallback}");
        assert!(
            fallback.contains("x0x agent card --no-addresses"),
            "{fallback}"
        );

        let chunks: Vec<&str> = encoded_with_addrs
            .as_bytes()
            .chunks(24)
            .map(|c| std::str::from_utf8(c).expect("ascii"))
            .collect();
        let wrapped_link = format!(" \r\nx0x://agent/{}\r\n ", chunks.join("\r\n  \t"));
        assert!(
            decode_card_link_json(&wrapped_link).is_some(),
            "wrapped card link should decode"
        );
        assert_eq!(card_link_reveal_note(&wrapped_link), note);
    }

    #[test]
    fn card_link_reveal_note_decodes_compact_v3_links() {
        use x0x_identity::card_wire::{
            encode_v3_link, AgentCardWireV3, CardGroupWireV3, CardStoreWireV3, DmCapabilitiesWireV3,
        };

        let wire_with_addrs = AgentCardWireV3 {
            display_name: "Alice".to_string(),
            agent_id: [0x11; 32],
            machine_id: [0x22; 32],
            user_id: Some([0x33; 32]),
            addresses: vec!["198.51.100.1:5483".to_string()],
            groups: vec![CardGroupWireV3 {
                name: "g".to_string(),
                invite_link: "x0x://invite/abc".to_string(),
            }],
            stores: vec![CardStoreWireV3 {
                name: "s".to_string(),
                topic: "t".to_string(),
            }],
            created_at: 1_700_000_000,
            dm_capabilities: Some(DmCapabilitiesWireV3 {
                max_protocol_version: 2,
                gossip_inbox: true,
                kem_algorithm: "ML-KEM-768".to_string(),
                max_envelope_bytes: 65_536,
                kem_public_key: vec![0x44; 1184],
                digest_support: true,
            }),
            agent_public_key: Some(vec![0x55; 32]),
            signature: Some(vec![0x66; 64]),
            owner_name: Some("Alice Owner".to_string()),
            signature_scheme: Some("x0x.agent-card.v2.ml-dsa-65".to_string()),
        };
        let v3_link = encode_v3_link(&wire_with_addrs).expect("v3 link");
        let note = card_link_reveal_note(&v3_link);
        assert!(note.starts_with("Reveals:"), "{note}");
        assert!(note.contains("user_id"), "{note}");
        assert!(note.contains("dial addresses"), "{note}");
        assert!(note.contains("group invites"), "{note}");
        assert!(note.contains("store topics"), "{note}");

        let mut wire_no_addrs = wire_with_addrs;
        wire_no_addrs.addresses.clear();
        wire_no_addrs.user_id = None;
        let v3_no_addr_link = encode_v3_link(&wire_no_addrs).expect("v3 no-addr link");
        let note_no_addr = card_link_reveal_note(&v3_no_addr_link);
        assert!(!note_no_addr.contains("user_id"), "{note_no_addr}");
        assert!(
            note_no_addr.contains("dial addresses omitted"),
            "{note_no_addr}"
        );
    }

    #[tokio::test]
    async fn profile_set_display_name_prints_harness_note_in_text_mode_only() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("harnesses.json"),
            r#"{"schema_version":2,"harnesses":{"claude":{"label":"claude"}}}"#,
        )
        .unwrap();

        let (url, _shutdown) = start_mock_server(serde_json::json!({
            "ok": true,
            "profile": { "display_name": "Klaus" }
        }))
        .await;

        let text_client = DaemonClient::new(None, Some(&url), OutputFormat::Text).unwrap();
        let mut text_note = Vec::new();
        profile_set_with_note_writer(
            &text_client,
            Some(dir.path()),
            None,
            Some("Klaus"),
            None,
            &mut text_note,
        )
        .await
        .unwrap();
        let note_str = String::from_utf8(text_note).unwrap();
        assert!(
            note_str.contains("\"Klaus\" is the display name of this x0x daemon"),
            "{note_str}"
        );
        assert!(note_str.contains("(claude)"), "{note_str}");
        assert!(
            note_str.contains("x0x grant dm --user <USER_ID> --harness claude"),
            "{note_str}"
        );

        // Clearing display_name (`""`) or setting only human_name prints no note.
        let mut empty_note = Vec::new();
        profile_set_with_note_writer(
            &text_client,
            Some(dir.path()),
            Some("Olga"),
            Some(""),
            None,
            &mut empty_note,
        )
        .await
        .unwrap();
        assert!(empty_note.is_empty());

        // `--json` output stays untouched (zero extra note lines).
        let json_client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let mut json_note = Vec::new();
        profile_set_with_note_writer(
            &json_client,
            Some(dir.path()),
            None,
            Some("Klaus"),
            None,
            &mut json_note,
        )
        .await
        .unwrap();
        assert!(json_note.is_empty());
    }

    #[test]
    fn format_profile_display_name_note_lists_enrolled_harnesses_and_skips_empty() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("harnesses.json"),
            r#"{"schema_version":2,"harnesses":{"claude":{"label":"claude"},"gemini":{"label":"gemini"}}}"#,
        )
        .unwrap();
        let labels = crate::cli::commands::harness::enrolled_local_harness_labels(dir.path());
        assert_eq!(labels, vec!["claude".to_string(), "gemini".to_string()]);

        let note = format_profile_display_name_note("Klaus", &labels).unwrap();
        assert!(
            note.contains("\"Klaus\" is the display name of this x0x daemon shown to peers"),
            "{note}"
        );
        assert!(note.contains("(claude, gemini)"), "{note}");
        assert!(
            note.contains("x0x grant dm --user <USER_ID> --harness claude --harness gemini"),
            "{note}"
        );

        let fallback = format_profile_display_name_note("Klaus", &[]).unwrap();
        assert!(fallback.contains("(for example, claude)"), "{fallback}");
        assert!(
            fallback.contains("x0x grant dm --user <USER_ID> --harness <label>"),
            "{fallback}"
        );

        assert!(format_profile_display_name_note("   \n\t  ", &labels).is_none());
    }
}
