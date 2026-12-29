//! MCP protocol revision negotiation for `x0x mcp`.
//!
//! `2025-11-25` and earlier fix one version per process in the `initialize`
//! handshake. `2026-07-28` declares it on every request in `_meta` and adds
//! `server/discover`. One process serves both.

use serde_json::{json, Map, Value};

use super::{mcp_events, mcp_tasks};

const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

const INVALID_PARAMS: i64 = -32602;
const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

/// The advertised catalogues are compiled in, so they change only on upgrade.
const CATALOGUE_TTL_MS: u64 = 3_600_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProtocolVersion {
    V2024_11_05,
    V2025_11_25,
    V2026_07_28,
}

impl ProtocolVersion {
    const NEWEST_FIRST: [Self; 3] = [Self::V2026_07_28, Self::V2025_11_25, Self::V2024_11_05];

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::V2024_11_05 => "2024-11-05",
            Self::V2025_11_25 => "2025-11-25",
            Self::V2026_07_28 => "2026-07-28",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        Self::NEWEST_FIRST.into_iter().find(|v| v.as_str() == raw)
    }

    /// Version to answer an `initialize` request with. Absent and unknown
    /// versions get `2024-11-05`, which `x0x mcp` has always answered.
    pub(super) fn negotiate(initialize: &Value) -> Self {
        initialize["params"]["protocolVersion"]
            .as_str()
            .and_then(Self::parse)
            .unwrap_or(Self::V2024_11_05)
    }

    /// Whether this revision has per-request `_meta`, `resultType` and extensions.
    pub(super) fn is_modern(self) -> bool {
        self == Self::V2026_07_28
    }
}

pub(super) fn error_response(id: &Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut error = json!({ "code": code, "message": message });
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": error })
}

/// Decide which version governs `req`, given the version `initialize` settled.
///
/// Returns the JSON-RPC error reply when the request's `_meta` is not acceptable.
pub(super) fn request_version(
    req: &Value,
    session: ProtocolVersion,
) -> Result<ProtocolVersion, Value> {
    let id = &req["id"];
    let meta = &req["params"]["_meta"];
    let version = match meta.get(META_PROTOCOL_VERSION) {
        None => session,
        Some(raw) => {
            let Some(requested) = raw.as_str() else {
                return Err(error_response(
                    id,
                    INVALID_PARAMS,
                    &format!("_meta[{META_PROTOCOL_VERSION:?}] must be a string"),
                    None,
                ));
            };
            ProtocolVersion::parse(requested).ok_or_else(|| {
                error_response(
                    id,
                    UNSUPPORTED_PROTOCOL_VERSION,
                    "Unsupported protocol version",
                    Some(json!({
                        "supported": supported_versions(),
                        "requested": requested,
                    })),
                )
            })?
        }
    };
    if version.is_modern() {
        let acceptable = match meta.get(META_CLIENT_CAPABILITIES) {
            Some(capabilities) => capabilities.is_object(),
            // An `initialize` client already sent its capabilities.
            None => session.is_modern(),
        };
        if !acceptable {
            return Err(error_response(
                id,
                INVALID_PARAMS,
                &format!("_meta[{META_CLIENT_CAPABILITIES:?}] must be an object"),
                None,
            ));
        }
    }
    Ok(version)
}

fn supported_versions() -> Vec<&'static str> {
    ProtocolVersion::NEWEST_FIRST
        .map(ProtocolVersion::as_str)
        .to_vec()
}

pub(super) fn server_info() -> Value {
    json!({ "name": "x0x-mcp", "version": env!("CARGO_PKG_VERSION") })
}

pub(super) fn capabilities(version: ProtocolVersion) -> Value {
    if version.is_modern() {
        json!({
            "tools": {},
            "resources": { "subscribe": true },
            "logging": {},
            "extensions": {
                mcp_events::EXTENSION_ID: mcp_events::extension_settings(),
                mcp_tasks::EXTENSION_ID: mcp_tasks::extension_settings(),
            },
        })
    } else {
        json!({
            "tools": {},
            "resources": { "subscribe": true },
            "logging": {},
        })
    }
}

pub(super) fn discover_result(instructions: &str) -> Value {
    let mut result = json!({
        "supportedVersions": supported_versions(),
        "capabilities": capabilities(ProtocolVersion::V2026_07_28),
        "instructions": instructions,
    });
    add_modern_fields("server/discover", &mut result);
    result
}

/// Add the result fields `2026-07-28` requires. Error replies are unchanged.
pub(super) fn modernize_reply(method: &str, reply: &mut Value) {
    if let Some(result) = reply.get_mut("result") {
        add_modern_fields(method, result);
    }
}

fn add_modern_fields(method: &str, result: &mut Value) {
    let Some(result) = result.as_object_mut() else {
        return;
    };
    result.insert("resultType".to_string(), json!("complete"));
    if matches!(method, "server/discover" | "tools/list") {
        result.insert("ttlMs".to_string(), json!(CATALOGUE_TTL_MS));
        result.insert("cacheScope".to_string(), json!("public"));
    }
    if let Some(meta) = result
        .entry("_meta")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
    {
        meta.insert(META_SERVER_INFO.to_string(), server_info());
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn request(meta: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": { "_meta": meta } })
    }

    #[test]
    fn initialize_negotiates_known_versions_and_falls_back_for_others() {
        for (requested, answered) in [
            (json!("2024-11-05"), "2024-11-05"),
            (json!("2025-11-25"), "2025-11-25"),
            (json!("2026-07-28"), "2026-07-28"),
            (json!("2025-06-18"), "2024-11-05"),
            (json!("1900-01-01"), "2024-11-05"),
            (json!(7), "2024-11-05"),
            (Value::Null, "2024-11-05"),
        ] {
            let req = json!({ "params": { "protocolVersion": requested } });
            assert_eq!(ProtocolVersion::negotiate(&req).as_str(), answered, "{req}");
        }
        assert_eq!(
            ProtocolVersion::negotiate(&json!({})),
            ProtocolVersion::V2024_11_05
        );
    }

    #[test]
    fn per_request_meta_selects_the_version() {
        let legacy = ProtocolVersion::V2024_11_05;
        let modern = ProtocolVersion::V2026_07_28;
        let full = request(json!({
            META_PROTOCOL_VERSION: "2026-07-28",
            META_CLIENT_CAPABILITIES: { "extensions": { mcp_events::EXTENSION_ID: {} } },
        }));
        assert_eq!(request_version(&full, legacy), Ok(modern));

        assert_eq!(request_version(&request(json!({})), legacy), Ok(legacy));
        assert_eq!(request_version(&json!({ "id": 1 }), legacy), Ok(legacy));
        assert_eq!(request_version(&request(json!({})), modern), Ok(modern));

        // Legacy clients are never held to the modern `_meta` rules.
        let odd = request(json!({ META_CLIENT_CAPABILITIES: "nope" }));
        assert_eq!(request_version(&odd, legacy), Ok(legacy));
    }

    #[test]
    fn unsupported_request_version_reports_supported_versions() {
        let req = request(json!({
            META_PROTOCOL_VERSION: "1900-01-01",
            META_CLIENT_CAPABILITIES: {},
        }));
        let reply = request_version(&req, ProtocolVersion::V2024_11_05).unwrap_err();
        assert_eq!(reply["id"], 4);
        assert_eq!(reply["error"]["code"], -32022);
        assert_eq!(
            reply["error"]["data"],
            json!({
                "supported": ["2026-07-28", "2025-11-25", "2024-11-05"],
                "requested": "1900-01-01",
            })
        );
    }

    #[test]
    fn malformed_modern_meta_is_invalid_params() {
        for meta in [
            json!({ META_PROTOCOL_VERSION: 7, META_CLIENT_CAPABILITIES: {} }),
            json!({ META_PROTOCOL_VERSION: "2026-07-28" }),
            json!({ META_PROTOCOL_VERSION: "2026-07-28", META_CLIENT_CAPABILITIES: [] }),
        ] {
            let reply =
                request_version(&request(meta.clone()), ProtocolVersion::V2024_11_05).unwrap_err();
            assert_eq!(reply["error"]["code"], -32602, "{meta}");
        }
    }

    #[test]
    fn modernize_reply_leaves_errors_alone_and_keeps_existing_meta() {
        let mut error = error_response(&json!(1), -32601, "nope", None);
        let before = error.clone();
        modernize_reply("tools/list", &mut error);
        assert_eq!(error, before);

        let mut reply = json!({ "id": 1, "result": { "_meta": { "k": 1 } } });
        modernize_reply("tools/call", &mut reply);
        assert_eq!(reply["result"]["resultType"], "complete");
        assert_eq!(reply["result"]["_meta"]["k"], 1);
        assert_eq!(reply["result"]["_meta"][META_SERVER_INFO], server_info());
        assert!(reply["result"].get("ttlMs").is_none());
    }
}
