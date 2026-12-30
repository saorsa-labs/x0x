//! `x0x store` subcommands.

use crate::cli::{encode_segment, print_value, DaemonClient, OutputFormat};
use anyhow::Result;

/// `x0x store list` — GET /stores.
pub async fn list(client: &DaemonClient) -> Result<()> {
    client.run_get("/stores").await
}

/// `x0x store create` — POST /stores.
///
/// `policy` is the optional access policy: `"signed"` (default),
/// `"append_only"` (existing keys immutable, even to the owner), or
/// `"self_keyed"` (owner-free directory: joiners write only keys prefixed
/// by their own AgentId).
pub async fn create(
    client: &DaemonClient,
    name: &str,
    topic: &str,
    policy: Option<&str>,
) -> Result<()> {
    create_with_notice_sink(client, name, topic, policy, |note| eprintln!("{note}")).await
}

fn plain_store_visibility_note(topic: &str) -> &'static str {
    if topic.starts_with("local:") {
        "note: this is a plain (unencrypted) local-only store (`local:` topics stay on this daemon and are not sent over the network)."
    } else {
        "note: this is a plain (unencrypted) store; values are readable by peers on the topic and direct delta copies go only to peers that joined this store. Use `x0x group store create` for an encrypted store."
    }
}

async fn create_with_notice_sink(
    client: &DaemonClient,
    name: &str,
    topic: &str,
    policy: Option<&str>,
    mut on_notice: impl FnMut(&str),
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = serde_json::json!({ "name": name, "topic": topic });
    if let Some(p) = policy {
        body["policy"] = serde_json::Value::String(p.to_string());
    }
    let resp = client.post("/stores", &body).await?;
    print_value(client.format(), &resp);
    if !client.dumping_requests() && matches!(client.format(), OutputFormat::Text) {
        on_notice(plain_store_visibility_note(topic));
    }
    Ok(())
}

/// `x0x store join` — POST /stores/:id/join.
///
/// `owner` is the REQUIRED hex-encoded AgentId of the authoritative owner
/// (the anchor). The joiner accepts the owner's deltas and writes iff it is
/// the owner. The daemon rejects a join without an anchor (422 owner_required).
pub async fn join(
    client: &DaemonClient,
    topic: &str,
    owner: Option<&str>,
    policy: Option<&str>,
    wait_ms: Option<u64>,
) -> Result<()> {
    client.ensure_running().await?;
    // `expected_owner` omitted = owner-free join (self_keyed directory
    // stores, issue #340); `policy` overrides the inferred join policy.
    let mut body = serde_json::json!({});
    if let Some(owner) = owner {
        body["expected_owner"] = serde_json::json!(owner);
    }
    if let Some(policy) = policy {
        body["policy"] = serde_json::json!(policy);
    }
    if let Some(wait_ms) = wait_ms {
        body["wait_ms"] = serde_json::json!(wait_ms);
    }
    let resp = client
        .post(&format!("/stores/{}/join", encode_segment(topic)?), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x store keys` — GET /stores/:id/keys.
pub async fn keys(client: &DaemonClient, store_id: &str) -> Result<()> {
    client.run_get(&keys_path(store_id)?).await
}

/// `x0x store put` — PUT /stores/:id/:key.
pub async fn put(
    client: &DaemonClient,
    store_id: &str,
    key: &str,
    value: &str,
    content_type: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    use base64::Engine;
    let value_b64 = base64::engine::general_purpose::STANDARD.encode(value.as_bytes());
    let mut body = serde_json::json!({ "value": value_b64 });
    if let Some(ct) = content_type {
        body["content_type"] = serde_json::Value::String(ct.to_string());
    }
    let resp = client.put(&key_path(store_id, key)?, &body).await?;
    print_value(client.format(), &resp);
    // #849: a self_keyed put over quota evicts the writer's lex-highest keys.
    if let Some(evicted) = resp["evicted_keys"].as_array().filter(|e| !e.is_empty()) {
        eprintln!(
            "warning: this put evicted {} of your keys (self_keyed quota, lowest-N admission):",
            evicted.len()
        );
        for key in evicted.iter().filter_map(|k| k.as_str()) {
            eprintln!("  {key}");
        }
    }
    Ok(())
}

/// `x0x store get` — GET /stores/:id/:key.
pub async fn get(client: &DaemonClient, store_id: &str, key: &str) -> Result<()> {
    client.run_get(&key_path(store_id, key)?).await
}

/// `x0x store rm` — DELETE /stores/:id/:key, with `?absent=<mode>` when
/// `absent` is set.
pub async fn rm(
    client: &DaemonClient,
    store_id: &str,
    key: &str,
    absent: Option<&str>,
) -> Result<()> {
    client.run_delete(&rm_path(store_id, key, absent)?).await
}

/// `x0x store delete` — DELETE /stores/:id.
pub async fn delete(client: &DaemonClient, store_id: &str) -> Result<()> {
    client.run_delete(&store_path(store_id)?).await
}

fn store_path(store_id: &str) -> Result<String> {
    Ok(format!("/stores/{}", encode_segment(store_id)?))
}

fn keys_path(store_id: &str) -> Result<String> {
    Ok(format!("/stores/{}/keys", encode_segment(store_id)?))
}

fn key_path(store_id: &str, key: &str) -> Result<String> {
    Ok(format!(
        "/stores/{}/{}",
        encode_segment(store_id)?,
        encode_segment(key)?
    ))
}

fn rm_path(store_id: &str, key: &str, absent: Option<&str>) -> Result<String> {
    let path = key_path(store_id, key)?;
    Ok(match absent {
        Some(mode) => format!("{path}?absent={}", encode_segment(mode)?),
        None => path,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::cli::DaemonClient;

    use crate::cli::commands::test_support::{start_capturing_mock_server, start_mock_server};

    #[test]
    fn rm_sends_absent_as_a_query() {
        assert_eq!(rm_path("s", "k", None).unwrap(), "/stores/s/k");
        assert_eq!(
            rm_path("s", "k", Some("publish")).unwrap(),
            "/stores/s/k?absent=publish"
        );
    }

    /// Mootstone defect 9: a group store id is its topic and holds slashes;
    /// every store path keeps it as one segment, and the server's decode of
    /// that segment gives the id back.
    #[test]
    fn group_store_ids_stay_one_path_segment() {
        let id = "x0x/group/abc/kv/wiki";
        let encoded = "x0x%2Fgroup%2Fabc%2Fkv%2Fwiki";
        assert_eq!(store_path(id).unwrap(), format!("/stores/{encoded}"));
        assert_eq!(keys_path(id).unwrap(), format!("/stores/{encoded}/keys"));
        assert_eq!(
            key_path(id, "a/b c").unwrap(),
            format!("/stores/{encoded}/a%2Fb%20c")
        );
        assert_eq!(
            rm_path(id, "k", Some("publish")).unwrap(),
            format!("/stores/{encoded}/k?absent=publish")
        );
        let segment = keys_path(id).unwrap();
        let segment = segment
            .strip_prefix("/stores/")
            .and_then(|rest| rest.strip_suffix("/keys"))
            .unwrap();
        let decoded = percent_decode(segment);
        assert_eq!(decoded, id);
        assert!(keys_path("..").is_err());
    }

    fn percent_decode(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
                out.push(u8::from_str_radix(hex, 16).unwrap());
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8(out).unwrap()
    }

    /// WHY (review r2, finding 2): prove the join body omits `expected_owner`
    /// for owner-free joins and carries the policy override.
    #[tokio::test]
    async fn join_omits_owner_when_absent_and_carries_policy() {
        let (url, _shutdown, captured) =
            start_capturing_mock_server(serde_json::json!({"ok": true})).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        join(&client, "topic-x", None, Some("self_keyed"), None)
            .await
            .unwrap();
        join(&client, "topic-y", Some(&"aa".repeat(32)), None, Some(5000))
            .await
            .unwrap();
        let reqs = captured.lock().unwrap().clone();
        let (p1, b1) = reqs
            .iter()
            .find(|(p, _)| p == "/stores/topic-x/join")
            .unwrap();
        assert_eq!(p1, "/stores/topic-x/join");
        assert_eq!(b1["policy"], "self_keyed");
        assert!(
            b1.get("expected_owner").is_none(),
            "owner-free join must omit expected_owner"
        );
        assert!(
            b1.get("wait_ms").is_none(),
            "join without wait must omit wait_ms"
        );
        let (_, b2) = reqs
            .iter()
            .find(|(p, _)| p == "/stores/topic-y/join")
            .unwrap();
        assert_eq!(b2["expected_owner"], "aa".repeat(32));
        assert!(b2.get("policy").is_none());
        assert_eq!(b2["wait_ms"], 5000);
    }
    #[tokio::test]
    async fn join_keeps_a_slash_bearing_topic_one_segment() {
        let (url, _shutdown, captured) =
            start_capturing_mock_server(serde_json::json!({"ok": true})).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let topic = "x0x/group/abc/kv/wiki";
        join(&client, topic, None, None, None).await.unwrap();
        let reqs = captured.lock().unwrap().clone();
        let (path, _) = reqs.iter().find(|(path, _)| path != "/health").unwrap();
        assert_eq!(path, "/stores/x0x%2Fgroup%2Fabc%2Fkv%2Fwiki/join");
        let segment = path
            .strip_prefix("/stores/")
            .and_then(|rest| rest.strip_suffix("/join"))
            .unwrap();
        assert_eq!(percent_decode(segment), topic);
    }

    #[tokio::test]
    async fn list_returns_mock_response() {
        let mock_resp = serde_json::json!({"stores": [{"name": "test-store"}]});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = list(&client).await;
        assert!(result.is_ok(), "list should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn keys_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = keys(&client, "store-1").await;
        assert!(result.is_ok(), "keys should succeed: {:?}", result);
    }
    #[tokio::test]
    async fn get_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = get(&client, "store-1", "my-key").await;
        assert!(result.is_ok(), "get should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn delete_encodes_store_id_as_one_segment() {
        let (url, _shutdown, captured) =
            start_capturing_mock_server(serde_json::json!({"ok": true, "id": "s"})).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        delete(&client, "x0x/group/abc/kv/wiki").await.unwrap();
        let reqs = captured.lock().unwrap().clone();
        let (path, _) = reqs.iter().find(|(path, _)| path != "/health").unwrap();
        assert_eq!(path, "/stores/x0x%2Fgroup%2Fabc%2Fkv%2Fwiki");
    }

    #[tokio::test]
    async fn create_prints_visibility_note_in_text_mode_only_2436() {
        let mock_resp = serde_json::json!({"ok": true, "id": "demo-store"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;

        let text_client = DaemonClient::new(None, Some(&url), OutputFormat::Text).unwrap();
        let mut text_notes = Vec::new();
        create_with_notice_sink(&text_client, "demo", "demo-store", None, |n| {
            text_notes.push(n.to_string())
        })
        .await
        .unwrap();
        assert_eq!(text_notes.len(), 1);
        assert!(text_notes[0].contains("plain (unencrypted)"));
        assert!(text_notes[0].contains("joined this store"));
        assert!(text_notes[0].contains("x0x group store create"));

        let mut local_notes = Vec::new();
        create_with_notice_sink(&text_client, "local", "local:demo-store", None, |n| {
            local_notes.push(n.to_string())
        })
        .await
        .unwrap();
        assert_eq!(local_notes.len(), 1);
        assert!(local_notes[0].contains("plain (unencrypted)"));
        assert!(local_notes[0].contains("local:"));

        let json_client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let mut json_notes = Vec::new();
        create_with_notice_sink(&json_client, "demo", "demo-store", None, |n| {
            json_notes.push(n.to_string())
        })
        .await
        .unwrap();
        assert!(
            json_notes.is_empty(),
            "JSON mode must not emit plain-language visibility notes"
        );

        let dump_client = DaemonClient::new(None, Some(&url), OutputFormat::Text)
            .unwrap()
            .dump_requests(true);
        let mut dump_notes = Vec::new();
        create_with_notice_sink(&dump_client, "demo", "demo-store", None, |n| {
            dump_notes.push(n.to_string())
        })
        .await
        .unwrap();
        assert!(
            dump_notes.is_empty(),
            "--dump-request must not emit visibility notes"
        );
    }
}
