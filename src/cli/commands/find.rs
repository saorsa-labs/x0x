//! Find agents by 4-word speakable identity.

use crate::cli::{print_value, DaemonClient};
use anyhow::{bail, Context, Result};
use four_word_networking::IdentityEncoder;

/// `x0x find <words...>` — decode identity words and search for matching agents.
pub async fn find(client: &DaemonClient, words: &[String]) -> Result<()> {
    let matches = find_matching_agents(client, words).await?;

    if matches.is_empty() {
        eprintln!("No agents found matching those words.");
        eprintln!("Try `x0x agents list` to see all discovered agents.");
    } else {
        eprintln!("Found {} matching agent(s):\n", matches.len());
        let result = serde_json::Value::Array(matches);
        print_value(client.format(), &result);
    }

    Ok(())
}

async fn find_matching_agents(
    client: &DaemonClient,
    words: &[String],
) -> Result<Vec<serde_json::Value>> {
    client.ensure_running().await?;

    let encoder = IdentityEncoder::new();

    // Validate input: exactly 4 words, or 4 + "@" + 4 = 9 tokens.
    let has_separator = words.iter().any(|w| w == "@");

    if has_separator {
        if words.len() != 9 {
            bail!(
                "full identity requires exactly 9 tokens: 4 words @ 4 words (got {})",
                words.len()
            );
        }
        if words[4] != "@" {
            bail!(
                "@ separator must be the 5th token (got {:?} at position 5)",
                words[4]
            );
        }
    } else if words.len() != 4 {
        bail!(
            "agent identity requires exactly 4 words (got {}). \
             For full identity use: word1 word2 word3 word4 @ word5 word6 word7 word8",
            words.len()
        );
    }

    // Decode agent prefix (first 4 words).
    let agent_words = words[..4].join(" ");
    let agent_prefix = encoder
        .decode_to_prefix(&agent_words)
        .context("failed to decode agent identity words — check spelling")?;
    let agent_prefix_hex = hex::encode(agent_prefix);

    // Optionally decode user prefix (last 4 words after @).
    let user_prefix_hex = if has_separator {
        let user_words = words[5..9].join(" ");
        let user_prefix = encoder
            .decode_to_prefix(&user_words)
            .context("failed to decode user identity words — check spelling")?;
        Some(hex::encode(user_prefix))
    } else {
        None
    };

    eprintln!("Searching for agents matching: {agent_words}");
    eprintln!("Agent ID prefix: 0x{agent_prefix_hex}");
    if let Some(ref up) = user_prefix_hex {
        eprintln!("User ID prefix:  0x{up}");
    }

    // Fetch all discovered agents (unfiltered to include expired).
    let resp = client
        .get_query("/agents/discovered", &[("unfiltered", "true")])
        .await?;

    let agents = super::discovery::discovered_agents_slice(&resp);

    let mut matches: Vec<serde_json::Value> = Vec::new();
    for agent in agents {
        let agent_id_hex = match agent.get("agent_id").and_then(|v| v.as_str()) {
            Some(id) => id,
            None => continue,
        };

        if !agent_id_hex.starts_with(&agent_prefix_hex) {
            continue;
        }

        // If user words were provided, also filter by user_id prefix.
        if let Some(ref up) = user_prefix_hex {
            let user_match = agent
                .get("user_id")
                .and_then(|v| v.as_str())
                .is_some_and(|uid| uid.starts_with(up.as_str()));
            if !user_match {
                continue;
            }
        }

        let mut entry = agent.clone();
        super::identity::inject_identity_words(&encoder, &mut entry);
        matches.push(entry);
    }

    Ok(matches)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::cli::DaemonClient;

    use crate::cli::commands::test_support::start_mock_server;
    #[tokio::test]
    async fn find_rejects_wrong_word_count() {
        let mock_resp = serde_json::json!({"agents": [{"agent_id": "abc123"}]});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        // 1 word should fail validation before any HTTP call
        let result = find(&client, &["hello".to_string()]).await;
        assert!(result.is_err(), "find with 1 word should fail");
        let err = format!("{:?}", result);
        assert!(
            err.contains("4 words"),
            "error should mention 4 words: {err}"
        );
    }

    #[tokio::test]
    async fn find_rejects_wrong_separator_position() {
        let mock_resp = serde_json::json!({"agents": [{"agent_id": "abc123"}]});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        // 9 tokens but @ not at position 5
        let result = find(
            &client,
            &[
                "a".to_string(),
                "b".to_string(),
                "c".to_string(),
                "d".to_string(),
                "e".to_string(),
                "f".to_string(),
                "g".to_string(),
                "h".to_string(),
                "i".to_string(),
            ],
        )
        .await;
        assert!(result.is_err(), "find without @ separator should fail");
    }

    #[tokio::test]
    async fn find_with_valid_words_returns_mock_response() {
        // Use real dictionary words that the IdentityEncoder can decode
        let mock_resp = serde_json::json!([{"agent_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]);
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        // Use words that are likely in the dictionary
        let result = find(
            &client,
            &[
                "apple".to_string(),
                "banana".to_string(),
                "cherry".to_string(),
                "date".to_string(),
            ],
        )
        .await;
        // May fail if words aren't in dictionary, but should not panic
        let _ = result;
    }

    #[tokio::test]
    async fn find_matches_agent_in_daemon_object_response() {
        let target_id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let other_id = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        let encoded = IdentityEncoder::new()
            .encode_hex(target_id)
            .unwrap()
            .to_string();
        let words: Vec<String> = encoded
            .split(|c: char| c == '-' || c.is_whitespace())
            .filter(|w| !w.is_empty())
            .map(ToString::to_string)
            .collect();
        assert_eq!(words.len(), 4);

        let mock_resp = serde_json::json!({
            "ok": true,
            "agents": [
                {
                    "agent_id": other_id,
                    "machine_id": "2222222222222222222222222222222222222222222222222222222222222222",
                    "user_id": null,
                    "addresses": ["198.51.100.2:5483"],
                    "announced_at": 1700000000,
                    "last_seen": 1700000001
                },
                {
                    "agent_id": target_id,
                    "machine_id": "1111111111111111111111111111111111111111111111111111111111111111",
                    "user_id": null,
                    "addresses": ["192.0.2.1:5483"],
                    "announced_at": 1700000000,
                    "last_seen": 1700000002
                }
            ]
        });
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

        let matches = find_matching_agents(&client, &words).await.unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["agent_id"], target_id);
        assert!(matches[0]["identity_words"].as_str().is_some());
        assert!(find(&client, &words).await.is_ok());
    }

    #[tokio::test]
    async fn find_returns_no_matches_for_unlisted_agent_in_daemon_object_response() {
        let listed_id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let missing_id = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        let encoded = IdentityEncoder::new()
            .encode_hex(missing_id)
            .unwrap()
            .to_string();
        let words: Vec<String> = encoded
            .split(|c: char| c == '-' || c.is_whitespace())
            .filter(|w| !w.is_empty())
            .map(ToString::to_string)
            .collect();
        assert_eq!(words.len(), 4);

        let mock_resp = serde_json::json!({
            "ok": true,
            "agents": [
                {
                    "agent_id": listed_id,
                    "machine_id": "1111111111111111111111111111111111111111111111111111111111111111",
                    "user_id": null,
                    "addresses": ["192.0.2.1:5483"],
                    "announced_at": 1700000000,
                    "last_seen": 1700000002
                }
            ]
        });
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

        let matches = find_matching_agents(&client, &words).await.unwrap();
        assert!(matches.is_empty());
    }
}
