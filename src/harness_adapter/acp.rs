//! Zero-config ACP (Agent Client Protocol) Registry and `acp-stdio` launch core.
//!
//! Uses `acp-stdio` (never bare `acp`, which denotes `CertMode::Acp`). Generic
//! ACP agents are strictly same-owner only (`foreign_text_only` is always `None`).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub(crate) const ACP_REGISTRY_URL: &str =
    "https://cdn.agentclientprotocol.com/registry/v1/latest/registry.json";

/// Maximum newline-delimited JSON-RPC frame accepted from an ACP child.
pub(crate) const MAX_ACP_LINE_BYTES: usize = 1024 * 1024;
/// Maximum captured text reply size across `agent_message_chunk` updates.
pub(crate) const MAX_ACP_REPLY_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AcpProtocolVersion {
    V1,
    V2Preview,
}

impl AcpProtocolVersion {
    pub(crate) fn as_u64(self) -> u64 {
        match self {
            Self::V1 => 1,
            Self::V2Preview => 2,
        }
    }

    pub(crate) fn negotiate(requested: Self, response: &Value) -> Option<Self> {
        let server = response["result"]["protocolVersion"].as_u64()?;
        match (requested, server) {
            (Self::V1, 1) => Some(Self::V1),
            (Self::V2Preview, 1) => Some(Self::V1),
            (Self::V2Preview, 2) => Some(Self::V2Preview),
            _ => None,
        }
    }
}

/// Curated ACP Registry entry subset needed for zero-config discovery and install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RegistryEntry {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub distribution: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct RegistryIndex {
    #[serde(default)]
    pub agents: Vec<RegistryEntry>,
}

impl RegistryIndex {
    pub(crate) fn parse(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }

    pub(crate) fn find(&self, id: &str) -> Option<&RegistryEntry> {
        self.agents.iter().find(|entry| entry.id == id)
    }
}

/// Auth method advertised by an ACP agent during `initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AuthMethod {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

pub(crate) fn parse_auth_methods(initialize_response: &Value) -> Vec<AuthMethod> {
    initialize_response["result"]["authMethods"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| serde_json::from_value(item.clone()).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Builds the `initialize` request advertising zero client fs/terminal capabilities.
pub(crate) fn initialize_request(id: u64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": AcpProtocolVersion::V1.as_u64(),
            "clientCapabilities": {
                "fs": { "readTextFile": false, "writeTextFile": false },
                "terminal": false,
            },
            "clientInfo": {
                "name": "x0x",
                "version": env!("CARGO_PKG_VERSION"),
            }
        }
    })
}

/// Builds `session/new` with an empty `mcpServers` list for headless wakes.
pub(crate) fn session_new_request(id: u64, cwd: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "session/new",
        "params": {
            "cwd": cwd,
            "mcpServers": [],
        }
    })
}

/// Builds `session/prompt` carrying a single text block.
pub(crate) fn session_prompt_request(
    id: u64,
    session_id: &str,
    prompt: &str,
    idempotency_key: Option<&str>,
) -> Value {
    let mut params = json!({
        "sessionId": session_id,
        "prompt": [{ "type": "text", "text": prompt }],
    });
    if let Some(key) = idempotency_key {
        params["idempotencyKey"] = json!(key);
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "session/prompt",
        "params": params,
    })
}

/// Builds `session/cancel` notification for timeouts and shutdown.
pub(crate) fn session_cancel_notification(session_id: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "session/cancel",
        "params": { "sessionId": session_id },
    })
}

/// Answers any `session/request_permission` without granting persistence or approval.
/// Chooses an offered `reject_once` option, otherwise returns `cancelled`.
pub(crate) fn deny_permission_response(id: &Value, request_params: &Value) -> Value {
    let reject_option = request_params["options"]
        .as_array()
        .and_then(|opts| {
            opts.iter()
                .find(|opt| opt["kind"].as_str() == Some("reject_once"))
        })
        .and_then(|opt| opt["optionId"].as_str())
        .filter(|id| !id.is_empty());

    let outcome = match reject_option {
        Some(option_id) => json!({ "outcome": "selected", "optionId": option_id }),
        None => json!({ "outcome": "cancelled" }),
    };

    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "outcome": outcome },
    })
}

/// Accumulates `agent_message_chunk` text updates, preferring text emitted after
/// the last tool call so replies are not filled with preamble narration.
#[derive(Debug, Default)]
pub(crate) struct ReplyAccumulator {
    all_text: String,
    all_truncated: bool,
    after_last_tool: String,
    after_tool_truncated: bool,
}

impl ReplyAccumulator {
    pub(crate) fn push_update(&mut self, params: &Value) {
        let update = &params["update"];
        match update["sessionUpdate"].as_str() {
            Some("tool_call") | Some("tool_call_update") => {
                self.after_last_tool.clear();
                self.after_tool_truncated = false;
            }
            Some("agent_message_chunk") => {
                let content = &update["content"];
                if content["type"].as_str() == Some("text") {
                    if let Some(text) = content["text"].as_str() {
                        append_capped(&mut self.all_text, text, &mut self.all_truncated);
                        append_capped(
                            &mut self.after_last_tool,
                            text,
                            &mut self.after_tool_truncated,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    pub(crate) fn finish(self) -> (String, bool) {
        if self.after_last_tool.trim().is_empty() {
            (self.all_text.trim().to_string(), self.all_truncated)
        } else {
            (
                self.after_last_tool.trim().to_string(),
                self.after_tool_truncated,
            )
        }
    }
}

fn append_capped(dst: &mut String, chunk: &str, truncated: &mut bool) {
    if chunk.is_empty() {
        return;
    }
    let remaining = MAX_ACP_REPLY_BYTES.saturating_sub(dst.len());
    if remaining == 0 {
        *truncated = true;
        return;
    }
    if chunk.len() <= remaining {
        dst.push_str(chunk);
    } else {
        let mut end = remaining;
        while !chunk.is_char_boundary(end) {
            end -= 1;
        }
        dst.push_str(&chunk[..end]);
        *truncated = true;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn registry_parses_and_finds_agent() {
        let raw = r#"{
            "agents": [
                { "id": "goose", "name": "Goose", "version": "1.2.3", "description": "Agent" }
            ]
        }"#;
        let index = RegistryIndex::parse(raw).unwrap();
        let entry = index.find("goose").unwrap();
        assert_eq!(entry.version, "1.2.3");
        assert!(index.find("missing").is_none());
    }

    #[test]
    fn registry_entry_without_name_still_parses() {
        let raw = r#"{
            "agents": [
                { "id": "nameless" },
                { "id": "goose", "name": "Goose", "version": "1.2.3" }
            ]
        }"#;
        let index = RegistryIndex::parse(raw).unwrap();
        assert_eq!(index.find("nameless").unwrap().name, "");
        assert_eq!(index.find("goose").unwrap().name, "Goose");
    }

    #[test]
    fn initialize_advertises_no_client_fs_or_terminal() {
        let req = initialize_request(1);
        assert_eq!(
            req["params"]["clientCapabilities"]["fs"]["readTextFile"],
            false
        );
        assert_eq!(
            req["params"]["clientCapabilities"]["fs"]["writeTextFile"],
            false
        );
        assert_eq!(req["params"]["clientCapabilities"]["terminal"], false);
        assert_eq!(
            AcpProtocolVersion::negotiate(
                AcpProtocolVersion::V1,
                &json!({ "result": { "protocolVersion": 1 } })
            ),
            Some(AcpProtocolVersion::V1)
        );
        assert_eq!(
            AcpProtocolVersion::negotiate(
                AcpProtocolVersion::V1,
                &json!({ "result": { "protocolVersion": 2 } })
            ),
            None
        );
        assert_eq!(
            AcpProtocolVersion::negotiate(
                AcpProtocolVersion::V2Preview,
                &json!({ "result": { "protocolVersion": 2 } })
            ),
            Some(AcpProtocolVersion::V2Preview)
        );
        assert_eq!(
            AcpProtocolVersion::negotiate(
                AcpProtocolVersion::V1,
                &json!({ "result": { "protocolVersion": 99 } })
            ),
            None
        );
    }

    #[test]
    fn permission_response_prefers_reject_once_else_cancelled() {
        let with_reject = json!({
            "options": [
                { "optionId": "allow", "kind": "allow_always" },
                { "optionId": "deny", "kind": "reject_once" }
            ]
        });
        let resp = deny_permission_response(&json!(7), &with_reject);
        assert_eq!(resp["result"]["outcome"]["optionId"], "deny");

        let only_allow = json!({
            "options": [{ "optionId": "allow", "kind": "allow_always" }]
        });
        let resp = deny_permission_response(&json!(8), &only_allow);
        assert_eq!(resp["result"]["outcome"]["outcome"], "cancelled");
    }

    #[test]
    fn reply_accumulator_prefers_text_after_last_tool_call() {
        let mut acc = ReplyAccumulator::default();
        acc.push_update(&json!({
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": "Let me check..." }
            }
        }));
        acc.push_update(&json!({
            "update": { "sessionUpdate": "tool_call" }
        }));
        acc.push_update(&json!({
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": "Final answer." }
            }
        }));
        let (reply, truncated) = acc.finish();
        assert_eq!(reply, "Final answer.");
        assert!(!truncated);
    }

    #[test]
    fn cross_owner_gate_always_refuses_acp_stdio() {
        let entry = crate::harness_adapter::AdapterEntry {
            label: "acp-test",
            bin: "claude",
            adapter: Some("acp-stdio"),
            allow_foreign_wake: true,
            foreign_wake_profile: x0x_api::harness::ForeignWakeProfile::TextOnly,
        };
        let auth = crate::harness_adapter::AuthorizedForeignSender::new_unchecked_for_supervisor();
        assert_eq!(
            crate::harness_adapter::cross_owner_gate(&entry, &auth),
            Err(crate::harness_adapter::CrossOwnerRefusal::UnsupportedCli)
        );
    }
}
