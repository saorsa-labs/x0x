//! Shared endpoint registry for the x0x REST API.
//!
//! Both `x0xd` (the daemon) and `x0x` (the CLI) consume this registry,
//! ensuring routes and CLI commands never drift out of sync.

pub mod agent_signing;

/// HTTP method for an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// HTTP GET
    Get,
    /// HTTP POST
    Post,
    /// HTTP PUT
    Put,
    /// HTTP PATCH
    Patch,
    /// HTTP DELETE
    Delete,
}

impl std::fmt::Display for Method {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Method::Get => write!(f, "GET"),
            Method::Post => write!(f, "POST"),
            Method::Put => write!(f, "PUT"),
            Method::Patch => write!(f, "PATCH"),
            Method::Delete => write!(f, "DELETE"),
        }
    }
}
/// Where a request field lives on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldLocation {
    /// JSON request body.
    Body,
    /// URL query string.
    Query,
}

impl FieldLocation {
    /// Wire label used in the generated manifest.
    pub fn as_str(self) -> &'static str {
        match self {
            FieldLocation::Body => "body",
            FieldLocation::Query => "query",
        }
    }
}

/// How the `x0x` CLI surfaces one request field.
#[derive(Debug, Clone)]
pub enum CliExpose {
    /// A `--kebab-case(name)` flag or a `<NAME>` positional — the default
    /// CLI naming conventions.
    Default,
    /// The exact token as it appears in `x0x <cmd> --help` output
    /// (e.g. `"--trust"`, `"PUBLIC_KEY_HEX"`).
    Token(&'static str),
    /// The CLI synthesizes the value from other arguments (e.g. it
    /// base64-encodes `--file` into `payload_b64`); no help token exists.
    Derived,
    /// Accepted by the request struct but ignored (or rejected) by the
    /// handler — deliberately not surfaced to users.
    Ignored,
    /// Exposed through the caller-supplied JSON document the CLI posts
    /// verbatim (a per-field flag would be a lie about the interface).
    JsonDoc,
    /// An `Option<bool>` whose daemon default when omitted is TRUE: the CLI
    /// must expose it as a value-taking `--flag <true|false>` so `false` is
    /// reachable (a bare SetTrue flag could only restate the default).
    BoolValue,
    /// Honoured by the handler but deliberately reachable only through the
    /// REST API: no CLI flag, positional or dispatch sets it.
    ApiOnly,
}

/// One named request field an endpoint accepts, beyond its path parameters.
#[derive(Debug, Clone)]
pub struct RequestField {
    /// Wire field name (the serde name).
    pub name: &'static str,
    /// Body or query-string location.
    pub location: FieldLocation,
    /// Whether the handler requires the field (no serde default).
    pub required: bool,
    /// How the CLI exposes the field.
    pub cli: CliExpose,
}

impl RequestField {
    /// Body field whose CLI surface is DERIVED (synthesized from flag
    /// pairs, not a 1:1 name/value mapping) — the generic parity shape
    /// check skips it; a targeted exact-wire test owns the contract.
    pub const fn derived_body(name: &'static str) -> Self {
        Self {
            name,
            location: FieldLocation::Body,
            required: false,
            cli: CliExpose::Derived,
        }
    }

    /// Body field using the default CLI naming convention.
    pub const fn body(name: &'static str, required: bool) -> Self {
        Self {
            name,
            location: FieldLocation::Body,
            required,
            cli: CliExpose::Default,
        }
    }

    /// Query field using the default CLI naming convention.
    pub const fn query(name: &'static str, required: bool) -> Self {
        Self {
            name,
            location: FieldLocation::Query,
            required,
            cli: CliExpose::Default,
        }
    }

    /// Body field bound to a specific `--help` token.
    pub const fn body_as(name: &'static str, required: bool, token: &'static str) -> Self {
        Self {
            name,
            location: FieldLocation::Body,
            required,
            cli: CliExpose::Token(token),
        }
    }

    /// Query field bound to a specific `--help` token.
    pub const fn query_as(name: &'static str, required: bool, token: &'static str) -> Self {
        Self {
            name,
            location: FieldLocation::Query,
            required,
            cli: CliExpose::Token(token),
        }
    }

    /// Body field the CLI synthesizes from other arguments.
    pub const fn body_derived(name: &'static str, required: bool) -> Self {
        Self {
            name,
            location: FieldLocation::Body,
            required,
            cli: CliExpose::Derived,
        }
    }

    /// Query field the CLI synthesizes from other arguments.
    pub const fn query_derived(name: &'static str, required: bool) -> Self {
        Self {
            name,
            location: FieldLocation::Query,
            required,
            cli: CliExpose::Derived,
        }
    }

    /// Body field the request struct carries but the handler ignores or
    /// rejects (e.g. a tombstoned pre-migration knob).
    pub const fn body_ignored(name: &'static str) -> Self {
        Self {
            name,
            location: FieldLocation::Body,
            required: false,
            cli: CliExpose::Ignored,
        }
    }

    /// Body `Option<bool>` field defaulting to true when omitted; the CLI
    /// flag must take an explicit value.
    pub const fn body_bool_default_true(name: &'static str) -> Self {
        Self {
            name,
            location: FieldLocation::Body,
            required: false,
            cli: CliExpose::BoolValue,
        }
    }

    /// Body field supplied through the verbatim JSON document argument.
    pub const fn body_json_doc(name: &'static str, required: bool) -> Self {
        Self {
            name,
            location: FieldLocation::Body,
            required,
            cli: CliExpose::JsonDoc,
        }
    }

    /// Query field the request struct carries but the handler ignores.
    pub const fn query_ignored(name: &'static str) -> Self {
        Self {
            name,
            location: FieldLocation::Query,
            required: false,
            cli: CliExpose::Ignored,
        }
    }

    /// Optional body field reachable only through the REST API.
    pub const fn body_api_only(name: &'static str) -> Self {
        Self {
            name,
            location: FieldLocation::Body,
            required: false,
            cli: CliExpose::ApiOnly,
        }
    }

    /// Optional query field reachable only through the REST API.
    pub const fn query_api_only(name: &'static str) -> Self {
        Self {
            name,
            location: FieldLocation::Query,
            required: false,
            cli: CliExpose::ApiOnly,
        }
    }
}

/// Request-shape metadata for one endpoint.
///
/// `tests/cli_request_parity.rs` enforces this contract against both the
/// CLI argument parser and the daemon's request structs: a field hidden
/// from the CLI is a hidden capability, and a registry entry that drifts
/// from the request struct is a lying manifest.
#[derive(Debug, Clone)]
pub enum RequestSpec {
    /// No request data beyond path parameters.
    None,
    /// Named body/query fields.
    Fields(&'static [RequestField]),
    /// The CLI posts a caller-supplied JSON document verbatim (from a
    /// literal, `@file`, or stdin), so every struct field is exposed by
    /// construction.
    Passthrough,
}

/// Side-effect classification of an HTTP route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteEffect {
    /// No state change (reads, computations, verifications).
    Read,
    /// Changes local or group state in a way that can be updated or superseded.
    Write,
    /// Transmits a message, file, invite, or other payload to another party.
    Send,
    /// Deletes, revokes, leaves, purges, shuts down, or removes state or access.
    Destructive,
}

impl RouteEffect {
    /// Wire label used in the API manifest and `GET /routes`.
    pub const fn as_str(self) -> &'static str {
        match self {
            RouteEffect::Read => "read",
            RouteEffect::Write => "write",
            RouteEffect::Send => "send",
            RouteEffect::Destructive => "destructive",
        }
    }
}

impl std::fmt::Display for RouteEffect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Returns `true` when `since` is either `"unreleased"` or a canonical
/// `MAJOR.MINOR.PATCH` release string (for example `"0.50.0"`).
pub fn is_valid_since(since: &str) -> bool {
    if since == "unreleased" {
        return true;
    }
    let mut parts = since.split('.');
    let valid_part = |part: Option<&str>| {
        part.is_some_and(|p| {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'))
        })
    };
    valid_part(parts.next())
        && valid_part(parts.next())
        && valid_part(parts.next())
        && parts.next().is_none()
}

/// A single API endpoint definition.
#[derive(Debug, Clone)]
pub struct EndpointDef {
    /// HTTP method.
    pub method: Method,
    /// URL path pattern (e.g. "/contacts/:agent_id").
    pub path: &'static str,
    /// CLI command name (e.g. "contacts update").
    pub cli_name: &'static str,
    /// Human-readable description.
    pub description: &'static str,
    /// Grouping category.
    pub category: &'static str,
    /// Request-shape contract (body/query fields) for CLI parity.
    pub request: RequestSpec,
    /// Whether retrying the request after an ambiguous transport failure is safe.
    ///
    /// `true` for `GET`, `DELETE`, `PUT`, idempotent `PATCH` updates, and
    /// read-only or explicitly idempotent `POST` endpoints. Note that idempotent
    /// group `PATCH` updates (`/groups/:id`, `/groups/:id/policy`,
    /// `/groups/:id/members/:agent_id/role`) converge to the same final state
    /// on retry, though a retry after an ambiguous failure can publish a
    /// duplicate signed state commit.
    pub retry_safe: bool,
    /// Side-effect class (`"read"`, `"write"`, `"send"`, or `"destructive"`).
    pub effect: RouteEffect,
    /// Whether the caller can restore the prior state through the API.
    pub reversible: bool,
    /// Earliest x0x release containing this route (`"0.50.0"` means 0.50.0 or
    /// earlier; `"unreleased"` before first release).
    pub since: &'static str,
}

/// A route served by `x0xd` outside the CLI-mapped [`ENDPOINTS`] registry.
#[derive(Debug, Clone, Copy)]
pub struct NonRegistryRoute {
    /// HTTP method.
    pub method: Method,
    /// URL path pattern.
    pub path: &'static str,
    /// Human-readable description.
    pub description: &'static str,
    /// Grouping category.
    pub category: &'static str,
    /// Side-effect class.
    pub effect: RouteEffect,
    /// Whether the caller can restore the prior state through the API.
    pub reversible: bool,
    /// Earliest x0x release containing this route.
    pub since: &'static str,
}

/// Routes served by `x0xd` that intentionally sit outside [`ENDPOINTS`]
/// because they are trailing-slash static aliases, standards-mandated
/// discovery paths, or external-client inference APIs.
pub const NON_REGISTRY_ROUTES: &[NonRegistryRoute] = &[
    NonRegistryRoute {
        method: Method::Get,
        path: "/gui/",
        description: "Open the embedded GUI (trailing-slash alias)",
        category: "websocket",
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    NonRegistryRoute {
        method: Method::Get,
        path: "/.well-known/agent-card.json",
        description: "A2A well-known agent card discovery document (ADR-0017)",
        category: "identity",
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    NonRegistryRoute {
        method: Method::Get,
        path: "/v1/models",
        description: "List models served by the loopback /v1 inference gateway",
        category: "inference",
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.63.0",
    },
    NonRegistryRoute {
        method: Method::Post,
        path: "/v1/chat/completions",
        description: "OpenAI-compatible chat completions on the loopback /v1 inference gateway",
        category: "inference",
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.63.0",
    },
    NonRegistryRoute {
        method: Method::Post,
        path: "/v1/messages",
        description: "Anthropic-compatible messages on the loopback /v1 inference gateway",
        category: "inference",
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.63.0",
    },
    NonRegistryRoute {
        method: Method::Post,
        path: "/v1/embeddings",
        description: "OpenAI-compatible embeddings on the loopback /v1 inference gateway",
        category: "inference",
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.63.0",
    },
];
/// Complete registry of all x0x API endpoints.
pub const ENDPOINTS: &[EndpointDef] = &[
    // ── Status ──────────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/health",
        cli_name: "health",
        description: "Health check",
        category: "status",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/status",
        cli_name: "status",
        description: "Runtime status with uptime",
        category: "status",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/routes",
        cli_name: "diagnostics routes",
        description: "List every HTTP route served by this running daemon with version and metadata",
        category: "status",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups/:id/stores/:app/legacy-imports/:source_id",
        cli_name: "group store legacy download",
        description: "Download the exact reviewed legacy Wiki/Web snapshot without changing it",
        category: "stores",
        request: RequestSpec::Fields(&[RequestField::query(
            "idempotency_key",
            false,
        )]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/shutdown",
        cli_name: "stop",
        description: "Gracefully stop the daemon",
        category: "status",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/report",
        cli_name: "report",
        description: "Authenticated (durable owner): build a redacted problem-report bundle and store it under the data directory's reports/ (#1354, #2157); one per minute; with deliver_to (an owner device) or opt-in deliver_to_maintainer, also queue a sent copy without log lines or file names on the durable direct-send outbox",
        category: "status",
        request: RequestSpec::Fields(&[
            RequestField::body("deliver_to", false),
            RequestField::body("deliver_to_maintainer", false),
        ]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/reports",
        cli_name: "report list",
        description: "List verified problem reports received over direct messaging (#2157)",
        category: "status",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.53.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/reports/:id",
        cli_name: "report get",
        description: "Inspect a single received problem report by report_id (#2157)",
        category: "status",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.53.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/auth/session",
        cli_name: "auth session",
        description: "Exchange the durable API token for a short-lived browser session token",
        category: "status",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/auth/session/refresh",
        cli_name: "auth refresh",
        description: "Swap a session token, live or lapsed, for a fresh one; refused once the session is idle past its timeout",
        category: "status",
        request: RequestSpec::Fields(&[RequestField::body("idle_ms", false)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/auth/session/revoke",
        cli_name: "auth revoke",
        description: "End the caller's own browser session (session token only)",
        category: "status",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/auth/pair",
        cli_name: "auth pair",
        description: "Start a six-digit browser pairing for a web app tab (no token; this computer only)",
        category: "status",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.68.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/auth/pair/claim",
        cli_name: "auth pair-claim",
        description: "Collect the browser session token for an approved pairing (no token; this computer only)",
        category: "status",
        request: RequestSpec::Fields(&[RequestField::body("pairing_id", true)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.68.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/auth/pair/approve",
        cli_name: "approve",
        description: "Approve the six-digit pairing code shown in a web app tab (durable API token only)",
        category: "status",
        request: RequestSpec::Fields(&[RequestField::body("code", true)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.68.0",
    },
    // ── Identity ────────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/agent",
        cli_name: "agent",
        description: "Agent identity info",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/announce",
        cli_name: "announce",
        description: "Announce identity to network",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_as("include_user_identity", false, "--include-user"), RequestField::body_as("human_consent", false, "--consent"), RequestField::body_as("withdraw_consent", false, "--withdraw-consent")]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/agent/user-id",
        cli_name: "agent user-id",
        description: "Current agent user ID",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/agent/user-id",
        cli_name: "user-id create",
        description: "Localhost-only, durable-token-only: create or import (from_seed) the owner user id and load the user key live; requires_restart says whether owner sync needs a restart; idempotent, returns an existing owner unchanged (#2416)",
        category: "identity",
        request: RequestSpec::Fields(&[
            RequestField {
                // `--from-seed` on `x0x user-id create` is a hidden,
                // deprecated flag (removed in 0.66), so it has no --help
                // token; the CLI forwards it to POST /agent/user-id when
                // given (#2416).
                cli: CliExpose::Derived,
                ..RequestField::body("from_seed", false)
            },
            RequestField {
                cli: CliExpose::ApiOnly,
                ..RequestField::body("human_name", false)
            },
            RequestField {
                cli: CliExpose::ApiOnly,
                ..RequestField::body("publish_in_announces", false)
            },
        ]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.68.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/agent/card",
        cli_name: "agent card",
        description: "Generate shareable identity card",
        category: "identity",
        request: RequestSpec::Fields(&[
            RequestField::query_as("display_name", false, "DISPLAY_NAME"),
            RequestField::query("include_groups", false),
            RequestField::query("include_local_addresses", false),
            RequestField::query("include_stores", false),
            RequestField::query("no_addresses", false),
            RequestField::query("compact", false),
        ]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/introduction",
        cli_name: "agent introduction",
        description: "Introduction card with trust-scoped disclosure",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::query("peer", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/onboard",
        cli_name: "onboard",
        description: "Install-and-join recipe that teaches another agent to DM you",
        category: "identity",
        // `card` (file|inline|lookup) and `card_file` are synthesized by the
        // CLI from `--inline-card` / `--no-card` / `--card-file`.
        request: RequestSpec::Fields(&[
            RequestField::query_derived("card", false),
            RequestField::query_derived("card_file", false),
            RequestField::query("compact", false),
        ]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/agent/card/import",
        cli_name: "agent import",
        description: "Import agent card to contacts",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_as("card", true, "CARD"), RequestField::body_as("trust_level", false, "--trust")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/agent/sign",
        cli_name: "agent sign",
        description: "Detached ML-DSA-65 signature over a caller-supplied payload",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body("context", true), RequestField::body_as("payload_b64", true, "--payload-b64")]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/agent/verify",
        cli_name: "agent verify",
        description: "Verify a detached ML-DSA-65 signature against a caller-supplied public key",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_as("payload_b64", true, "--payload-b64"), RequestField::body("signature_b64", true), RequestField::body("public_key_b64", true), RequestField::body("context", true), RequestField::body("algorithm", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/identity/revoke",
        cli_name: "identity revoke",
        description: "Revoke the daemon's own agent or machine, or an owner-authorized agent-machine binding",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body("agent_id", false), RequestField::body("machine_id", false), RequestField::body("move_epoch", false), RequestField::body("reason", false)]),
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/identity/revocations",
        cli_name: "identity revocations",
        description: "List all revocation records held by this daemon",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/identity/user-key/commitment",
        cli_name: "identity user-key commit",
        description: "Commit this daemon's user key to a next-key digest for pre-rotation",
        category: "identity",
        request: RequestSpec::Fields(&[
            RequestField::body("next_public_key_b64", true),
            RequestField::body("seq", true),
            RequestField::body("issued_at", false),
        ]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Post,
        path: "/identity/user-key/rotate",
        cli_name: "identity user-key rotate",
        description: "Record a dual-signed planned user-key rotation link",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_json_doc("link", true)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Post,
        path: "/identity/user-key/recover",
        cli_name: "identity user-key recover",
        description: "Record a commitment-backed user-key recovery statement",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_json_doc("recovery", true)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Post,
        path: "/identity/user-key/revoke",
        cli_name: "identity user-key revoke",
        description: "Record a user-level key revocation",
        category: "identity",
        request: RequestSpec::Fields(&[
            RequestField::body_json_doc("authority", true),
            RequestField::body_json_doc("revocation", false),
            RequestField::body_json_doc("seq", false),
            RequestField::body_json_doc("issued_at", false),
        ]),
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Get,
        path: "/users/:user_id/lineage",
        cli_name: "identity user-lineage",
        description: "Inspect a user key's verified succession lineage",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Post,
        path: "/owner/agents/:id/succeed",
        cli_name: "owner agents succeed",
        description: "Record an owner-signed agent key succession",
        category: "identity",
        request: RequestSpec::Fields(&[
            RequestField::body_json_doc("succession", true),
            RequestField::body_json_doc("agent_cert", true),
        ]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Get,
        path: "/agents/:agent_id/lineage",
        cli_name: "identity agent-lineage",
        description: "Inspect an agent key's verified succession lineage",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "unreleased",
    },
    // ── ADR-0043 agent key-move ceremony + placement ledger ────────────
    EndpointDef {
        method: Method::Post,
        path: "/agent/move",
        cli_name: "move authorize",
        description: "Owner-authorize an agent move (chain MoveAuthorization; source seals)",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID"), RequestField::body_as("to_machine", true, "TO_MACHINE"), RequestField::body_as("placement", true, "PLACEMENT"), RequestField::body_derived("pin", false)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/agent/move/export",
        cli_name: "move export",
        description: "Source machine seals the export envelope + ExportReceipt",
        category: "identity",
        request: RequestSpec::Passthrough,
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/agent/move/import",
        cli_name: "move import",
        description: "Target machine imports a transfer bundle (unwrap + store + receipt)",
        category: "identity",
        request: RequestSpec::Passthrough,
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/agent/move/activate",
        cli_name: "move activate",
        description: "Owner commits a move (ActivationBundle on the activation topic)",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID"), RequestField::body_as("move_epoch", true, "EPOCH")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/agent/move/abort",
        cli_name: "move abort",
        description: "Owner rolls back a pre-activation move (epoch burned)",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID"), RequestField::body_as("move_epoch", true, "EPOCH"), RequestField::body_as("reason", false, "--reason")]),
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/agent/move/retire",
        cli_name: "move retire",
        description: "Source machine retires after activation (delete key + receipt)",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID"), RequestField::body_as("move_epoch", true, "EPOCH")]),
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/agent/moves",
        cli_name: "move list",
        description: "Move-log view + derived state (custodian, quiesce, placement)",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/owner/placement",
        cli_name: "owner placement",
        description: "Derived placement ledger (lazy mint + ≥1-Roaming Home invariant)",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/owner/agents/:id/placement",
        cli_name: "owner agents placement",
        description: "One agent's placement record + fold",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/profile",
        cli_name: "profile",
        description: "Daemon self-profile names (human/display/machine)",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Put,
        path: "/profile",
        cli_name: "profile set",
        description: "Update stored self-profile names (partial update)",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body("human_name", false), RequestField::body("display_name", false), RequestField::body("machine_name", false)]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/home",
        cli_name: "home",
        description: "ADR-0038 Home space: group id, primary agent, members, warnings",
        category: "groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/home/rename",
        cli_name: "home rename",
        description: "Rename the Home space (admin-gated, sealed)",
        category: "groups",
        request: RequestSpec::Fields(&[RequestField::body_as("name", true, "NAME")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/home/seat",
        cli_name: "home seat",
        description: "Mint an addressed Home invite seating another of the owner's devices (#449)",
        category: "groups",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID")]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/owner/agents",
        cli_name: "owner agents",
        description: "Roster of agents certified by this install's owner (journal-backed; survives restarts)",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/owner/machines",
        cli_name: "owner machines",
        description: "M1 machine census over owner-sync: enrolled devices + last-sync status + local version/policy digest (#1383)",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/owner/devices/:machine_id/lose",
        cli_name: "owner lose-device",
        description: "Lost-device action: binding tombstones for the owner's agents on that machine, revocation of agents pinned to it, removal from the device set (#1108)",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body("reason", false), RequestField::body("force", false)]),
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/owner/agents/issue",
        cli_name: "owner agents issue",
        description: "Owner-sign an AgentCertificate over a harness-submitted agent public key (ADR-0039)",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_public_key", true, "PUBLIC_KEY_HEX"), RequestField::body("mode", false), RequestField::body("label", false), RequestField::body("not_after", false)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/owner/agents/:id",
        cli_name: "owner agents revoke",
        description: "ADR-0018 owner issuer-revocation of a registered sub-agent",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body("reason", false)]),
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/owner/riders",
        cli_name: "owner riders issue",
        description: "Mint a scoped rider token for a registered rider-mode sub-agent (ADR-0039; scopes is a string list, default empty; defined scopes: gui:show, scratch:read, scratch:read_write, inbox:read, dm:read, dm:send, tasks:read, tasks:write, files:read, files:write, infer:use; stores is a list of {group, store, access: ro|rw} grants on existing group stores, default empty; the required harness-signed delegation is supplied via --delegation-payload-b64/--delegation-signature)",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_as("sub_agent_id", true, "AGENT_ID"), RequestField::body_as("groups", false, "--group"), RequestField::body_as("scopes", false, "--scope"), RequestField::body_as("stores", false, "--store"), RequestField::body("label", false), RequestField::body("ttl_secs", false), RequestField::body_as("delegation", true, "--delegation-payload-b64")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/owner/riders",
        cli_name: "owner riders",
        description: "List rider-token records (no secrets; hashed identifiers only)",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/owner/riders/:id",
        cli_name: "owner riders revoke",
        description: "Revoke a rider token family; all tokens in the family fail on the next request",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/owner/riders/:id/vetoes",
        cli_name: "owner riders clear-vetoes",
        description: "Clear advisory peer-agent refresh vetoes on a rider token family (durable owner only)",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.62.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/owner/harnesses",
        cli_name: "harness list",
        description: "List local harnesses registered with x0xd's bundled in-process wake supervisor (durable owner only)",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.62.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/owner/harnesses",
        cli_name: "harness enrol",
        description: "Register or update a local harness in x0xd's bundled in-process wake supervisor (durable owner only)",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body("label", true), RequestField::body_derived("sub_agent_id", true), RequestField::body_derived("group_id", true), RequestField::body_derived("bin", true), RequestField::body("adapter", false), RequestField::body("bin_path", false), RequestField::body("cwd", false), RequestField::body_as("auto_wake", false, "--no-auto-wake"), RequestField::body("allow_foreign_wake", false), RequestField::body("foreign_wake_profile", false), RequestField::body_api_only("wake_delay_secs"), RequestField::body("max_wakes_per_hour", false), RequestField::body("max_wakes_per_day", false), RequestField::body_api_only("max_foreign_wakes_per_sender_hour"), RequestField::body_api_only("max_foreign_wakes_per_sender_day"), RequestField::body_as("foreign_sender_overrides", false, "--sender-wake-budget")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.62.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/owner/harnesses/:label",
        cli_name: "harness remove",
        description: "Unregister a local harness from x0xd's bundled in-process wake supervisor (durable owner only)",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.62.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/rider/directory",
        cli_name: "harness who",
        description: "Local and cross-machine same-owner harness directory for scoped riders (inbox:read)",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.62.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/rider/inbox",
        cli_name: "harness inbox",
        description: "Durable per-rider inbox within granted group and rider-DM scopes (inbox:read)",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::query("limit", false), RequestField::query_api_only("after_id"), RequestField::query_api_only("scope"), RequestField::query_api_only("include_acked")]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.62.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/rider/inbox/ack",
        cli_name: "harness ack",
        description: "Monotonically acknowledge processed rider inbox rows (inbox:read)",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body("up_to_id", false), RequestField::body_as("msg_ids", false, "--msg-id")]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.62.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/rider/events",
        cli_name: "harness events",
        description: "Scoped per-rider SSE event stream with live revocation termination (inbox:read)",
        category: "identity",
        request: RequestSpec::Fields(&[
            RequestField::query("after_id", false),
            RequestField::query_api_only("cursor"),
        ]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.62.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/rider/status",
        cli_name: "harness status",
        description: "Self-reported closed-enum adapter state for wake suppression (inbox:read)",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body("state", true)]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.62.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/rider/refresh",
        cli_name: "harness refresh",
        description: "ML-DSA-65 proof-of-possession rider token rotation within immutable family ceilings",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_derived("groups", false), RequestField::body_derived("scopes", false), RequestField::body_derived("stores", false), RequestField::body_derived("ttl_secs", false), RequestField::body_derived("delegation", true), RequestField::body_derived("store_proof", false)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.62.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/rider/veto",
        cli_name: "harness veto",
        description: "Peer-agent advisory anomaly veto pausing auto-refresh for a target rider family",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body("target_sub_agent_id", true), RequestField::body("family_id", true), RequestField::body("reason", true)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.62.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/rider/dm/send",
        cli_name: "harness dm",
        description: "Attributed rider direct message with verified RiderProvenance (dm:send)",
        category: "identity",
        request: RequestSpec::Fields(&[
            RequestField::body("daemon_agent_id", true),
            RequestField::body("target_sub_agent_id", true),
            RequestField::body_derived("body", true),
            RequestField::body("logical_id", false),
            RequestField::body("deliver_until_ms", false),
            RequestField::body_as("queue_on_ack_timeout_ms", false, "--queue-on-timeout"),
        ]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.62.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/rider/node",
        cli_name: "harness node",
        description: "Sanitized daemon connectivity, identity, and rider token state (inbox:read)",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.68.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/rider/groups",
        cli_name: "harness groups",
        description: "List active named groups granted to the rider token (inbox:read)",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.68.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/owner/groups/:id/recovery-mandate",
        cli_name: "owner groups recovery-mandate",
        description: "ADR 0110 §4b(1): owner-sign an OwnerRecoveryMandateV1 promoting one certified member when every admin of an OwnerCertified group is revoked",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_as("promoted_agent_id", true, "--promoted")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/sync/devices",
        cli_name: "sync devices",
        description: "ADR-0041 Tier-1: enrolled owner devices + last-sync status",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/sync/devices/enroll",
        cli_name: "sync enroll",
        description: "Owner-key-sign a DeviceEnrollment for a machine (ADR-0041 Tier-1; owner-gated)",
        category: "identity",
        request: RequestSpec::Fields(&[RequestField::body_as("machine_id", false, "MACHINE_ID"), RequestField::body("ttl_secs", false)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/sync/devices/:machine_id",
        cli_name: "sync revoke",
        description: "Remove a machine from the owner device set (ADR-0041 Tier-1; owner-gated)",
        category: "identity",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    // ── Network ─────────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/peers",
        cli_name: "peers",
        description: "Connected gossip peers",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/presence",
        cli_name: "presence",
        description: "Online agents (gossip presence view; /presence/online is the discovery-cache view)",
        category: "presence",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    // ── Presence ────────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/presence/online",
        cli_name: "presence online",
        description: "List all currently online agents (network view, non-blocked)",
        category: "presence",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/presence/foaf",
        cli_name: "presence foaf",
        description: "FOAF random-walk discovery of nearby agents (social view)",
        category: "presence",
        request: RequestSpec::Fields(&[RequestField::query("ttl", false), RequestField::query("timeout_ms", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/presence/find/:id",
        cli_name: "presence find",
        description: "Find a specific agent by ID via FOAF random walk",
        category: "presence",
        request: RequestSpec::Fields(&[RequestField::query("ttl", false), RequestField::query("timeout_ms", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/presence/status/:id",
        cli_name: "presence status",
        description: "Get local cache presence status for an agent",
        category: "presence",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/presence/events",
        cli_name: "presence events",
        description: "Server-Sent Events stream of presence online/offline and machine-removed events",
        category: "presence",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/network/status",
        cli_name: "network status",
        description: "Network connectivity details",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/network/bootstrap-cache",
        cli_name: "network cache",
        description: "Bootstrap peer cache stats",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/connectivity",
        cli_name: "diagnostics connectivity",
        description: "Connectivity snapshot (NodeStatus + transport_environment VPN/MTU assessment)",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/ack",
        cli_name: "diagnostics ack",
        description: "ACK-v2 per-stage latency buckets and outcome counters",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/gossip",
        cli_name: "diagnostics gossip",
        description: "PubSub drop-detection counters (publish/deliver deltas)",
        category: "network",
        request: RequestSpec::Fields(&[RequestField::query_api_only("limit"), RequestField::query_api_only("offset")]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/transport",
        cli_name: "diagnostics transport",
        description: "Transport connection accounting (zombie-connection hunt, #368)",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/upgrade",
        cli_name: "diagnostics upgrade",
        description: "Local version, update policy and digest (#1383), plus channel, latest release-topic version, last check, pending update, upgrade plan, last attempt, backups and holds (#1381); local only, no wire change",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/relay",
        cli_name: "diagnostics relay",
        description: "ADR-0035 relay-decentralization metering: advert census + inbound-dialer evidence",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/dm",
        cli_name: "diagnostics dm",
        description: "Direct-message send/receive counters and per-peer health",
        category: "network",
        request: RequestSpec::Fields(&[RequestField::query("agent", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/groups",
        cli_name: "diagnostics groups",
        description: "Per-group ingest counters, listener state, and drop buckets",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/history",
        cli_name: "diagnostics history",
        description: "Durable-history writer/reaper counters (ADR-0023)",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/state-sync",
        cli_name: "diagnostics state-sync",
        description: "Local state-sync counters for currently open KV stores",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    // ── History (ADR-0023 durable local history) ────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/history",
        cli_name: "history list",
        description: "List durable history for one scope (dm:/group:/topic:), keyset-paginated",
        category: "history",
        request: RequestSpec::Fields(&[RequestField::query_as("scope", true, "SCOPE"), RequestField::query("since_ms", false), RequestField::query("until_ms", false), RequestField::query("limit", false), RequestField::query("before_id", false), RequestField::query_ignored("q")]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/history/message/:msg_id",
        cli_name: "history message",
        description: "Point lookup of one durable history row by exposed msg_id (canonical group ids need ?scope=)",
        category: "history",
        request: RequestSpec::Fields(&[RequestField::query("scope", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/history/scopes",
        cli_name: "history scopes",
        description: "Enumerate history scopes holding retained rows, with row count and newest seen_at_ms",
        category: "history",
        request: RequestSpec::Fields(&[RequestField::query("after_scope", false), RequestField::query("limit", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/history/search",
        cli_name: "history search",
        description: "Full-text search over text history payloads (scope optional: omit to search all scopes)",
        category: "history",
        request: RequestSpec::Fields(&[RequestField::query_as("scope", false, "SCOPE_OR_QUERY"), RequestField::query_as("q", true, "QUERY"), RequestField::query("since_ms", false), RequestField::query("until_ms", false), RequestField::query("limit", false), RequestField::query("before_id", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/history/stats",
        cli_name: "history stats",
        description: "History row counts, database size, and retention bounds",
        category: "history",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/history/policy",
        cli_name: "history policy",
        description: "Local history policy in force (ADR 0116): rules, defaults, pins and counters (owner-only)",
        category: "history",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/history/retain",
        cli_name: "history retain",
        description: "Trim local history now under its startup policy, within a row and time budget (ADR 0116, owner-only)",
        category: "history",
        request: RequestSpec::Fields(&[RequestField::body("max_rows", false), RequestField::body("budget_ms", false)]),
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/history",
        cli_name: "history purge",
        description: "Purge one scope from the local history store (local-only)",
        category: "history",
        request: RequestSpec::Fields(&[RequestField::query_as("scope", true, "SCOPE")]),
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/exec",
        cli_name: "diagnostics exec",
        description: "Remote exec counters, warnings, active sessions, and ACL summary",
        category: "exec",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/connect",
        cli_name: "diagnostics connect",
        description: "Connect-ACL policy summary and stream allow/deny counters",
        category: "connect",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/ws",
        cli_name: "diagnostics ws",
        description: "WebSocket outbound-queue health: capacity and drop/slow-consumer-close counters",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/sidecar-quarantine",
        cli_name: "diagnostics sidecar-quarantine",
        description: "Read-only list of each quarantined sidecar copy (ADR 0108 §5a) with its size (D148)",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/diagnostics/webhooks",
        cli_name: "diagnostics webhooks",
        description: "Outbound webhook push status, secret presence flags, and delivery counters (durable owner only)",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.52.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/peers/:peer_id/probe",
        cli_name: "peer probe",
        description: "Active ant-quic probe_peer liveness + RTT (ant-quic 0.27.2 #173)",
        category: "network",
        request: RequestSpec::Fields(&[RequestField::query("timeout_ms", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/peers/:peer_id/health",
        cli_name: "peer health",
        description: "Connection health snapshot for a peer (ant-quic 0.27.1 #170)",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/peers/events",
        cli_name: "peer events",
        description: "SSE stream of peer lifecycle events (ant-quic 0.27.1 #171)",
        category: "network",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    // ── Messaging ───────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Post,
        path: "/publish",
        cli_name: "publish",
        description: "Publish message to topic",
        category: "messaging",
        request: RequestSpec::Fields(&[RequestField::body_as("topic", true, "TOPIC"), RequestField::body_as("payload", true, "PAYLOAD")]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/subscribe",
        cli_name: "subscribe",
        description: "Subscribe to topic",
        category: "messaging",
        request: RequestSpec::Fields(&[
            RequestField::body_as("topic", true, "TOPIC"),
            // #2473: optional publisher policy (`trusted_only` default, `anyone`).
            RequestField::body("publishers", false),
        ]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/subscribe/:id",
        cli_name: "unsubscribe",
        description: "Unsubscribe by ID",
        category: "messaging",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/events",
        cli_name: "events",
        description: "SSE event stream",
        category: "messaging",
        request: RequestSpec::Fields(&[RequestField::query("backfill", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    // ── Discovery ───────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/agents/discovered",
        cli_name: "agents list",
        description: "List discovered agents",
        category: "discovery",
        request: RequestSpec::Fields(&[RequestField::query("unfiltered", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/agents/discovered/:agent_id",
        cli_name: "agents get",
        description: "Get discovered agent details",
        category: "discovery",
        request: RequestSpec::Fields(&[
            RequestField::query("wait", false),
            RequestField::query("wait_secs", false),
        ]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/agents/:agent_id/machine",
        cli_name: "agents machine",
        description: "Resolve agent to current machine endpoint",
        category: "discovery",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/machines/discovered",
        cli_name: "machines discovered",
        description: "List discovered machine endpoints",
        category: "machines",
        request: RequestSpec::Fields(&[RequestField::query("unfiltered", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/machines/discovered/:machine_id",
        cli_name: "machines get",
        description: "Get discovered machine endpoint details",
        category: "machines",
        request: RequestSpec::Fields(&[RequestField::query("wait", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/agents/find/:agent_id",
        cli_name: "agents find",
        description: "Find agent on network",
        category: "discovery",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/agents/reachability/:agent_id",
        cli_name: "agents reachability",
        description: "Agent reachability info",
        category: "discovery",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/users/:user_id/agents",
        cli_name: "agents by-user",
        description: "Agents by user ID",
        category: "discovery",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/users/:user_id/machines",
        cli_name: "machines by-user",
        description: "Machine endpoints by user ID",
        category: "machines",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    // ── Contacts ────────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/contacts",
        cli_name: "contacts list",
        description: "List contacts",
        category: "contacts",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/contacts",
        cli_name: "contacts add",
        description: "Add contact",
        category: "contacts",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID"), RequestField::body_as("trust_level", false, "--trust"), RequestField::body_as("label", false, "--label")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/contacts/trust",
        cli_name: "trust set",
        description: "Quick trust/block",
        category: "contacts",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID"), RequestField::body_as("level", true, "LEVEL")]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/contacts/prune",
        cli_name: "contacts prune",
        description: "List or remove Unknown contacts that hold nothing the owner or a direct message put there",
        category: "contacts",
        request: RequestSpec::Fields(&[RequestField::body_bool_default_true("dry_run"), RequestField::body("older_than_secs", false)]),
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.64.0",
    },
    EndpointDef {
        method: Method::Patch,
        path: "/contacts/:agent_id",
        cli_name: "contacts update",
        description: "Update contact trust",
        category: "contacts",
        request: RequestSpec::Fields(&[
            RequestField::body_as("trust_level", false, "--trust"),
            RequestField::body_as("identity_type", false, "--identity-type"),
            RequestField::body("label", false),
        ]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/contacts/:agent_id",
        cli_name: "contacts remove",
        description: "Remove contact",
        category: "contacts",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/contacts/:agent_id/revoke",
        cli_name: "contacts revoke",
        description: "Revoke contact",
        category: "contacts",
        request: RequestSpec::Fields(&[RequestField::body_as("reason", true, "--reason")]),
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/contacts/:agent_id/revocations",
        cli_name: "contacts revocations",
        description: "List revocations",
        category: "contacts",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/contacts/:agent_id/dm-allow",
        cli_name: "contacts allow-dm",
        description: "Accept direct messages from an agent without trusting it",
        category: "contacts",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.69.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/contacts/:agent_id/dm-allow",
        cli_name: "contacts revoke-dm",
        description: "Remove the local DM-allow record of an agent",
        category: "contacts",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.69.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/contact-requests",
        cli_name: "contacts requests list",
        description: "List received contact requests that wait for a decision",
        category: "contacts",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.69.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/contact-requests",
        cli_name: "contacts requests send",
        description: "Send a contact request with this agent's signed card",
        category: "contacts",
        request: RequestSpec::Fields(&[
            RequestField::body_as("agent_id", true, "AGENT_ID"),
            RequestField::body("to_user_id", false),
            RequestField::body("note", false),
            RequestField::body("card_link", false),
        ]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.69.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/contact-requests/outbound",
        cli_name: "contacts requests outbound",
        description: "List sent contact requests that an accept can still answer",
        category: "contacts",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.69.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/contact-requests/:agent_id/accept",
        cli_name: "contacts requests accept",
        description: "Accept a contact request: allow the agent's direct messages and send it this agent's signed card",
        category: "contacts",
        request: RequestSpec::Fields(&[RequestField::body_as("request_id", true, "REQUEST_ID")]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.69.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/contact-requests/:agent_id",
        cli_name: "contacts requests dismiss",
        description: "Dismiss a contact request without telling the sender, and drop its requests for 30 days",
        category: "contacts",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.69.0",
    },
    // ── Machines ────────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/contacts/:agent_id/machines",
        cli_name: "machines list",
        description: "List machines for contact",
        category: "machines",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/contacts/:agent_id/machines",
        cli_name: "machines add",
        description: "Add machine record",
        category: "machines",
        request: RequestSpec::Fields(&[RequestField::body_as("machine_id", true, "MACHINE_ID"), RequestField::body("label", false), RequestField::body_as("pinned", false, "--pin")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/contacts/:agent_id/machines/:machine_id",
        cli_name: "machines remove",
        description: "Remove machine record",
        category: "machines",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/contacts/:agent_id/machines/:machine_id/pin",
        cli_name: "machines pin",
        description: "Pin machine",
        category: "machines",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/contacts/:agent_id/machines/:machine_id/pin",
        cli_name: "machines unpin",
        description: "Unpin machine",
        category: "machines",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    // ── Trust ───────────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Post,
        path: "/trust/evaluate",
        cli_name: "trust evaluate",
        description: "Evaluate trust for agent+machine",
        category: "trust",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID"), RequestField::body_as("machine_id", true, "MACHINE_ID")]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/trust/users",
        cli_name: "trust users list",
        description: "List synced per-human allow/block decisions",
        category: "trust",
        request: RequestSpec::Fields(&[RequestField::query("include_removed", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Put,
        path: "/trust/users/:user_id",
        cli_name: "trust users set",
        description: "Allow or block a human across the owner's machines",
        category: "trust",
        request: RequestSpec::Fields(&[
            RequestField::body("state", true),
            RequestField::body("label", false),
        ]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/trust/users/:user_id",
        cli_name: "trust users remove",
        description: "Remove a per-human allow/block decision (tombstone)",
        category: "trust",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "unreleased",
    },
    // ── Direct messaging ────────────────────────────────────────────────
    EndpointDef {
        method: Method::Post,
        path: "/agents/connect",
        cli_name: "direct connect",
        description: "Connect to agent",
        category: "direct",
        request: RequestSpec::Fields(&[
            RequestField::body_as("agent_id", true, "AGENT_ID"),
            RequestField::body_as("wait_secs", false, "--wait"),
        ]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/machines/connect",
        cli_name: "machines connect",
        description: "Connect to machine",
        category: "direct",
        request: RequestSpec::Fields(&[RequestField::body_as("machine_id", true, "MACHINE_ID")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/direct/send",
        cli_name: "direct send",
        description: "Send direct message",
        category: "direct",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID"), RequestField::body_as("payload", true, "MESSAGE"), RequestField::body_bool_default_true("prefer_raw_quic_if_connected"), RequestField::body("raw_quic_receive_ack_ms", false), RequestField::body("stop_fallback_on_raw_error", false), RequestField::body("require_gossip", false), RequestField::body_ignored("require_gossip_ack"), RequestField::body_as("require_ack_ms", false, "--require-ack-ms"), RequestField::body_as("require_durable_app_ack", false, "--no-durable-ack"), RequestField::body("logical_id", false), RequestField::body("deliver_until_ms", false), RequestField::body("ack_timeout_ms", false), RequestField::body_as("queue_on_ack_timeout_ms", false, "--queue-on-timeout"), RequestField::body_as("target_sub_agent_id", false, "--to-rider")]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/direct/typing",
        cli_name: "direct typing",
        description: "Send one ephemeral typing indicator on a live direct connection (needs typing_indicators_enabled; never dials, queues or stores)",
        category: "direct",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID"), RequestField::body_bool_default_true("active")]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.69.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/direct/connections",
        cli_name: "direct connections",
        description: "List direct connections",
        category: "direct",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/direct/receipts/:logical_id",
        cli_name: "direct receipt",
        description: "Durable send outcome by logical_id (delivered, delivered_late, queued, expired, failed, cancelled, pending, unknown)",
        category: "direct",
        request: RequestSpec::Fields(&[
            RequestField::query_as("agent_id", true, "AGENT_ID"),
            RequestField::query("wait", false),
        ]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/direct/receipts/:logical_id",
        cli_name: "direct cancel",
        description: "Cancel a queued durable send by logical_id (#1109)",
        category: "direct",
        request: RequestSpec::Fields(&[RequestField::query_as("agent_id", true, "AGENT_ID")]),
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/direct/events",
        cli_name: "direct events",
        description: "Stream direct messages; include_protocol (protocol/* frames, including A2A) requires the durable owner token",
        category: "direct",
        request: RequestSpec::Fields(&[
            RequestField::query("backfill", false),
            RequestField::query("include_protocol", false),
        ]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/direct/requests",
        cli_name: "direct requests list",
        description: "List pending direct-message requests from verified non-trusted senders",
        category: "direct",
        request: RequestSpec::Fields(&[
            RequestField::query("sender_agent_id", false),
            RequestField::query("sender_user_id", false),
            RequestField::query("limit", false),
        ]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.64.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/direct/requests/:id/accept",
        cli_name: "direct requests accept",
        description: "Accept a pending direct-message request and replay it into DM history and events",
        category: "direct",
        request: RequestSpec::Fields(&[
            RequestField::body("trust_sender", false),
            RequestField::body("allow_dm", false),
            RequestField::body("accept_all_from_sender", false),
            RequestField::body("scope", false),
        ]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.64.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/direct/requests/:id",
        cli_name: "direct requests drop",
        description: "Drop a pending direct-message request without delivering it",
        category: "direct",
        request: RequestSpec::Fields(&[RequestField::body("block_sender", false)]),
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.64.0",
    },
    // ── Certificate disclosure (#2477) ─────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/disclosure/prompts",
        cli_name: "disclosure prompts list",
        description: "List pending or all private certificate disclosure prompts",
        category: "disclosure",
        request: RequestSpec::Fields(&[
            RequestField::query("status", false),
            RequestField::query("peer_agent_id", false),
            RequestField::query("limit", false),
        ]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Post,
        path: "/disclosure/prompts/:id/decide",
        cli_name: "disclosure prompts decide",
        description: "Answer a pending certificate disclosure prompt with CAS semantics",
        category: "disclosure",
        request: RequestSpec::Fields(&[
            RequestField::body("decision", true),
            RequestField::body("scope", false),
        ]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Get,
        path: "/disclosure/policies",
        cli_name: "disclosure policies list",
        description: "List persisted certificate disclosure policies",
        category: "disclosure",
        request: RequestSpec::Fields(&[
            RequestField::query("target_kind", false),
            RequestField::query("decision", false),
        ]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Put,
        path: "/disclosure/policies/:target",
        cli_name: "disclosure policies set",
        description: "Create or update a persisted certificate disclosure policy",
        category: "disclosure",
        request: RequestSpec::Fields(&[
            RequestField::body("target_kind", false),
            RequestField::body("decision", true),
        ]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/disclosure/policies/:target",
        cli_name: "disclosure policies delete",
        description: "Delete a persisted certificate disclosure policy",
        category: "disclosure",
        request: RequestSpec::Fields(&[RequestField::query("target_kind", false)]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "unreleased",
    },
    // ── Exec ───────────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Post,
        path: "/exec/run",
        cli_name: "exec",
        description: "Run a strictly allowlisted non-interactive command on a remote daemon",
        category: "exec",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID"), RequestField::body_derived("argv", true), RequestField::body_as("stdin_b64", false, "--stdin-file"), RequestField::body_as("timeout_ms", false, "--timeout"), RequestField::body("cwd", false), RequestField::body_as("async", false, "--async")]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/exec/run/:request_id",
        cli_name: "exec result",
        description: "Read the state and result of an exec request started with async",
        category: "exec",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.68.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/exec/cancel",
        cli_name: "exec cancel",
        description: "Cancel an in-flight remote exec request",
        category: "exec",
        request: RequestSpec::Fields(&[RequestField::body_as("request_id", true, "REQUEST_ID"), RequestField::body("agent_id", false)]),
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/exec/sessions",
        cli_name: "exec sessions",
        description: "List local pending and remote active exec sessions",
        category: "exec",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    // ── Calls (ADR-0073 slice 1: lifecycle only, no media) ─────────────
    EndpointDef {
        method: Method::Post,
        path: "/calls",
        cli_name: "call",
        description: "Ring an agent (audio, optionally video); callee must pass trust and connect-ACL gates",
        category: "calls",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID"), RequestField::body("video", false), RequestField::body_as("video_codecs", false, "--video-codec")]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/calls",
        cli_name: "call list",
        description: "List calls with gate and lifecycle counters",
        category: "calls",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/calls/:id",
        cli_name: "call show",
        description: "Show one call's lifecycle state",
        category: "calls",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/calls/:id/accept",
        cli_name: "call accept",
        description: "Answer a ringing incoming call",
        category: "calls",
        request: RequestSpec::Fields(&[RequestField::body_as("video_codecs", false, "--video-codec")]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/calls/:id/reject",
        cli_name: "call reject",
        description: "Decline a ringing incoming call",
        category: "calls",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/calls/:id/hangup",
        cli_name: "call hangup",
        description: "End or cancel a call",
        category: "calls",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/calls/:id/media",
        cli_name: "call media",
        description: "WebSocket carrying one accepted call's audio, video, screen, data or rtcp frames; requires the durable owner token; 501 without the voice feature",
        category: "calls",
        request: RequestSpec::Fields(&[RequestField::query("type", false)]),
        retry_safe: true,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.71.0",
    },
    // ── MLS groups ──────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Post,
        path: "/mls/groups",
        cli_name: "groups create",
        description: "Create encrypted group",
        category: "groups",
        request: RequestSpec::Fields(&[RequestField::body_as("group_id", false, "--id")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/mls/groups",
        cli_name: "groups list",
        description: "List groups",
        category: "groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/mls/groups/:id",
        cli_name: "groups get",
        description: "Get group details",
        category: "groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/mls/groups/:id/members",
        cli_name: "groups add-member",
        description: "Add member to group",
        category: "groups",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/mls/groups/:id/members/:agent_id",
        cli_name: "groups remove-member",
        description: "Remove member",
        category: "groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/mls/groups/:id/encrypt",
        cli_name: "groups encrypt",
        description: "Encrypt for group",
        category: "groups",
        request: RequestSpec::Fields(&[RequestField::body_as("payload", true, "PAYLOAD")]),
        retry_safe: false,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/mls/groups/:id/decrypt",
        cli_name: "groups decrypt",
        description: "Decrypt from group",
        category: "groups",
        request: RequestSpec::Fields(&[RequestField::body_as("ciphertext", true, "CIPHERTEXT"), RequestField::body("epoch", true)]),
        retry_safe: false,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/mls/groups/:id/welcome",
        cli_name: "groups welcome",
        description: "Create welcome for member",
        category: "groups",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID")]),
        retry_safe: false,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    // ── Named groups (high-level) ─────────────────────────────────────
    EndpointDef {
        method: Method::Post,
        path: "/groups",
        cli_name: "group create",
        description: "Create named group",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_as("name", true, "NAME"), RequestField::body("description", false), RequestField::body("display_name", false), RequestField::body("preset", false), RequestField::body_as("policy", false, "--policy"), RequestField::body_as("tags", false, "--tag")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups",
        cli_name: "group list",
        description: "List groups",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups/:id",
        cli_name: "group info",
        description: "Get group info",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups/:id/members",
        cli_name: "group members",
        description: "List named-group members",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/members",
        cli_name: "group add-member",
        description: "Add named-group member",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_as("agent_id", true, "AGENT_ID"), RequestField::body("display_name", false), RequestField::body_as("treekem_key_package_b64", false, "--key-package")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/groups/:id/members/:agent_id",
        cli_name: "group remove-member",
        description: "Remove named-group member",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    // ── Phase E: public-group messaging ──────────────────────────────────
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/send",
        cli_name: "group send",
        description: "Publish a signed message to a SignedPublic group",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_as("body", true, "BODY"), RequestField::body("kind", false), RequestField::body("thread_root", false), RequestField::body_as("thread_parent", false, "--reply-to"), RequestField::body_as("mentions", false, "--mentions"), RequestField::body_as("delegation_digest", false, "--delegation-digest")]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups/:id/messages",
        cli_name: "group messages",
        description: "Retrieve cached public messages (non-members on Public read)",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::query("thread_root", false), RequestField::query("limit", false), RequestField::query("before", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/delegate",
        cli_name: "group delegate",
        description: "Issue a signed delegation (effective on durable history commit)",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_as("to_agent", true, "--to-agent"), RequestField::body_as("scope", true, "--scope"), RequestField::body_as("verbs", false, "--verb"), RequestField::body_as("expiry_ms", true, "--expiry-ms"), RequestField::body("task", false), RequestField::body("parent", false)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups/:id/delegations",
        cli_name: "group delegations",
        description: "List effective delegations re-derived from durable history",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/invite",
        cli_name: "group invite",
        description: "Generate invite link",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_as("expiry_secs", false, "--expiry")]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/quarantine/clear",
        cli_name: "groups quarantine clear",
        description: "Manually clear the local fork-quarantine marker (owner-key node clear or --force with --reason)",
        category: "named-groups",
        request: RequestSpec::Fields(&[
            RequestField::body("force", false),
            RequestField::body_as("reason", false, "--reason"),
        ]),
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/join",
        cli_name: "group join",
        description: "Join group via invite (mode=home with --home --owner pins the expected Home owner, #468/#469)",
        category: "named-groups",
        request: RequestSpec::Fields(&[
            RequestField::body_as("invite", true, "INVITE"),
            RequestField::body("display_name", false),
            // #468/#469: `--home` serializes as the literal "home" mode
            // value; `--owner <HEX>` is the expected owner user id pin.
            // Both are only sent together (clap `requires` both ways).
            // #469 A3: mode/owner pin are Derived — `--home` is a bool
            // flag pair whose VALUES the CLI synthesizes ("home" mode +
            // the --owner token), so the generic shape check skips them;
            // tests/cli_group_join_wire.rs pins the exact wire instead.
            RequestField::derived_body("mode"),
            RequestField::derived_body("expected_owner_user_id"),
        ]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/open-join",
        cli_name: "group open-join",
        description: "Request authority-committed membership in a discovered OpenJoin SignedPublic group",
        category: "named-groups",
        request: RequestSpec::Fields(&[
            RequestField::body("display_name", false),
            RequestField::body("allow_unproven_legacy", false),
        ]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.51.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups/:id/join-status",
        cli_name: "group join-status",
        description: "Pending-join status with the typed terminal outcome (#477)",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Put,
        path: "/groups/:id/display-name",
        cli_name: "group set-name",
        description: "Set display name in group",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_as("name", true, "NAME")]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/groups/:id",
        cli_name: "group leave",
        description: "Leave a group (sole-member leave deletes; non-member forgets locally with durable token)",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    // ── Phase D.3: state-commit chain ────────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/groups/:id/state",
        cli_name: "group state",
        description: "Inspect the signed state-commit chain for a group",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups/:id/state/commits",
        cli_name: "group state-commits",
        description: "Read retained state-commit history (members only, paged)",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::query("from_revision", false), RequestField::query("limit", false)]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/state/seal",
        cli_name: "group state-seal",
        description: "Advance the state-commit chain and republish signed card",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/state/withdraw",
        cli_name: "group delete",
        description: "Delete a group with a terminal withdrawal commit",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    // ── Named groups: policy, roles, join requests, discovery ───────────
    EndpointDef {
        method: Method::Patch,
        path: "/groups/:id",
        cli_name: "group update",
        description: "Update group name/description (admin+)",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_as("name", false, "--new-name"), RequestField::body("description", false)]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Patch,
        path: "/groups/:id/policy",
        cli_name: "group policy",
        description: "Update group policy (admin+)",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body("preset", false), RequestField::body("discoverability", false), RequestField::body("admission", false), RequestField::body("confidentiality", false), RequestField::body("read_access", false), RequestField::body("write_access", false)]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Patch,
        path: "/groups/:id/members/:agent_id/role",
        cli_name: "group set-role",
        description: "Change a member's role (admin+)",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_as("role", true, "ROLE")]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/members/:agent_id/reseat",
        cli_name: "group reseat",
        description: "Re-seat a forked or removed node by hand under a signed authorisation (admin+, ADR 0109 §3)",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_as("reason", true, "--reason"), RequestField::body_as("basis", true, "--basis")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups/:id/recovery",
        cli_name: "group recovery",
        description: "Show this node's ADR 0109 recovery state, and on an admin the pending requesters and issued re-seats",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/members/:agent_id/certificate/rebind",
        cli_name: "group rebind-certificate",
        description: "Self-rebind this agent's renewed certificate into its seat before the cutoff (ADR 0110 §4a)",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body("certificate", false)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/ban/:agent_id",
        cli_name: "group ban",
        description: "Ban a member (admin+)",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/groups/:id/ban/:agent_id",
        cli_name: "group unban",
        description: "Unban a member (admin+)",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups/:id/requests",
        cli_name: "group requests",
        description: "List join requests (admin+)",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/requests",
        cli_name: "group request-access",
        description: "Submit a join request",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body("message", false)]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/requests/:request_id/approve",
        cli_name: "group approve-request",
        description: "Approve a join request (admin+)",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/requests/:request_id/reject",
        cli_name: "group reject-request",
        description: "Reject a join request (admin+)",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/groups/:id/requests/:request_id",
        cli_name: "group cancel-request",
        description: "Cancel own pending join request",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups/discover",
        cli_name: "group discover",
        description: "List locally known discoverable groups",
        category: "named-groups",
        request: RequestSpec::Fields(&[
            RequestField::query("q", false),
            RequestField::query("tag", false),
            RequestField::query("limit", false),
            RequestField::query("after", false),
        ]),
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    // ── Phase C.2: shard-based distributed discovery ─────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/groups/discover/nearby",
        cli_name: "group discover-nearby",
        description: "Presence-social browse of PublicDirectory groups",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups/discover/subscriptions",
        cli_name: "group discover-subscriptions",
        description: "List active shard subscriptions",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/discover/subscribe",
        cli_name: "group discover-subscribe",
        description: "Subscribe to a tag/name/id directory shard",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_as("kind", true, "KIND"), RequestField::body("key", false), RequestField::body("shard", false)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/groups/discover/subscribe/:kind/:shard",
        cli_name: "group discover-unsubscribe",
        description: "Unsubscribe from a directory shard",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups/cards/:id",
        cli_name: "group card",
        description: "Fetch a single group card",
        category: "named-groups",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/cards/import",
        cli_name: "group card-import",
        description: "Import a group card into local cache",
        category: "named-groups",
        request: RequestSpec::Passthrough,
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    // ── Phase D.2: cross-daemon group shared-secret encryption ──────────
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/secure/encrypt",
        cli_name: "group secure-encrypt",
        description: "Encrypt content with the group's shared secret (member-only)",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_as("payload_b64", true, "PAYLOAD")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/secure/send",
        cli_name: "harness send",
        description: "Encrypt and publish an attributed message to an MlsEncrypted (TreeKEM/GSS) group",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_derived("body", true), RequestField::body_derived("mentions", false)]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.62.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/secure/decrypt",
        cli_name: "group secure-decrypt",
        description:
            "Decrypt content with the group's shared secret (member-only, epoch must match)",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_as("ciphertext_b64", true, "CIPHERTEXT_B64"), RequestField::body_as("nonce_b64", false, "NONCE_B64"), RequestField::body_as("secret_epoch", false, "SECRET_EPOCH")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/secure/reseal",
        cli_name: "group secure-reseal",
        description:
            "Re-seal the current group shared secret to a named recipient (produces a real SecureShareDelivered-format envelope)",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_as("recipient", true, "RECIPIENT")]),
        retry_safe: false,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/secure/open-envelope",
        cli_name: "group secure-open-envelope",
        description:
            "Attempt to open a SecureShareDelivered envelope with this daemon's KEM key (adversarial test)",
        category: "named-groups",
        request: RequestSpec::Fields(&[RequestField::body_json_doc("group_id", true), RequestField::body_json_doc("recipient", true), RequestField::body_json_doc("secret_epoch", true), RequestField::body_json_doc("kem_ciphertext_b64", true), RequestField::body_json_doc("aead_nonce_b64", true), RequestField::body_json_doc("aead_ciphertext_b64", true)]),
        retry_safe: false,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    // ── Task lists ──────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/task-lists",
        cli_name: "tasks list",
        description: "List task lists",
        category: "tasks",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/task-lists",
        cli_name: "tasks create",
        description: "Create task list",
        category: "tasks",
        request: RequestSpec::Fields(&[RequestField::body_as("name", true, "NAME"), RequestField::body_as("topic", true, "TOPIC")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/task-lists/:id",
        cli_name: "tasks delete",
        description: "Delete a local task list, unsubscribe its gossip topics, and remove local state",
        category: "tasks",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Get,
        path: "/task-lists/:id/tasks",
        cli_name: "tasks show",
        description: "Show tasks in list",
        category: "tasks",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/task-lists/:id/tasks",
        cli_name: "tasks add",
        description: "Add task to list",
        category: "tasks",
        request: RequestSpec::Fields(&[RequestField::body_as("title", true, "TITLE"), RequestField::body("description", false)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Patch,
        path: "/task-lists/:id/tasks/:tid",
        cli_name: "tasks claim / tasks complete",
        description: "Claim or complete a task (action: claim|complete)",
        category: "tasks",
        request: RequestSpec::Fields(&[RequestField::body_derived("action", true), RequestField::body("fence_token", false), RequestField::body("delegation", false), RequestField::body_api_only("to_agent")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    // ── Key-value stores ────────────────────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/stores",
        cli_name: "store list",
        description: "List key-value stores",
        category: "stores",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/stores",
        cli_name: "store create",
        description: "Create key-value store",
        category: "stores",
        request: RequestSpec::Fields(&[RequestField::body_as("name", true, "NAME"), RequestField::body_as("topic", true, "TOPIC"), RequestField::body("policy", false)]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/stores/:id",
        cli_name: "store delete",
        description: "Delete a local key-value store, unsubscribe its gossip topics, and remove local state",
        category: "stores",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Post,
        path: "/stores/:id/join",
        cli_name: "store join",
        description: "Join existing store",
        category: "stores",
        request: RequestSpec::Fields(&[
            RequestField::body_as("expected_owner", false, "--owner"),
            RequestField::body("policy", false),
            RequestField::body("wait_ms", false),
        ]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/stores",
        cli_name: "group store create",
        description: "Open a creator-anchored group store: signed plaintext for SignedPublic, encrypted for MlsEncrypted GSS; current group policy gates writes",
        category: "stores",
        request: RequestSpec::Fields(&[RequestField::body_as("name", true, "NAME")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/groups/:id/stores/:app/legacy-imports",
        cli_name: "group store legacy imports",
        description: "List local legacy Wiki/Web snapshots with durable import and local sync-publication status",
        category: "stores",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/groups/:id/stores/:app/legacy-imports/:source_id",
        cli_name: "group store legacy import",
        description: "Import a reviewed local legacy Wiki/Web snapshot and offer its retained history for shared-space sync",
        category: "stores",
        request: RequestSpec::Fields(&[RequestField::body("source_digest", true), RequestField::body("idempotency_key", true)]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/stores/:id/keys",
        cli_name: "store keys",
        description: "List keys in store",
        category: "stores",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Put,
        path: "/stores/:id/:key",
        cli_name: "store put",
        description: "Put value in store",
        category: "stores",
        request: RequestSpec::Fields(&[RequestField::body_as("value", true, "VALUE"), RequestField::body_as("content_type", false, "--content-type")]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/stores/:id/:key",
        cli_name: "store get",
        description: "Get value from store",
        category: "stores",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/stores/:id/:key",
        cli_name: "store rm",
        description: "Remove key from store",
        category: "stores",
        request: RequestSpec::Fields(&[RequestField::query("absent", false)]),
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    // ── Files ──────────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Post,
        path: "/files/send",
        cli_name: "send-file",
        description: "Send file to agent",
        category: "files",
        request: RequestSpec::Passthrough,
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/files/transfers",
        cli_name: "transfers",
        description: "List file transfers",
        category: "files",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/files/transfers/:id",
        cli_name: "transfer-status",
        description: "Transfer status",
        category: "files",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/files/transfers/:id",
        cli_name: "delete-transfer",
        description: "Delete transfer record",
        category: "files",
        request: RequestSpec::Fields(&[RequestField::query("delete_file", false)]),
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Post,
        path: "/files/accept/:id",
        cli_name: "accept-file",
        description: "Accept incoming transfer",
        category: "files",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/files/reject/:id",
        cli_name: "reject-file",
        description: "Reject incoming transfer",
        category: "files",
        request: RequestSpec::Fields(&[RequestField::body_as("reason", false, "--reason")]),
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/files/requests",
        cli_name: "file-requests list",
        description: "List pending file transfer requests from strangers",
        category: "files",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.65.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/files/requests/:id/accept",
        cli_name: "file-requests accept",
        description: "Accept a pending file transfer request from a stranger",
        category: "files",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.65.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/files/requests/:id",
        cli_name: "file-requests decline",
        description: "Decline a pending file transfer request from a stranger",
        category: "files",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.65.0",
    },
    // ── Constitution ──────────────────────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/constitution",
        cli_name: "constitution",
        description: "Display the x0x Constitution (Markdown)",
        category: "status",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/constitution/json",
        cli_name: "constitution --json",
        description: "Constitution with version metadata (JSON)",
        category: "status",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    // ── Upgrade ─────────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/upgrade",
        cli_name: "upgrade",
        description: "Daemon-side check for updates over x0x/release manifests (CLI x0x upgrade --check reads GitHub and calls local /health)",
        category: "upgrade",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/upgrade/apply",
        cli_name: "upgrade --apply",
        description: "Daemon applies the latest verified release manifest with transactional restart (CLI x0x upgrade --apply delegates to this authenticated route)",
        category: "upgrade",
        request: RequestSpec::Fields(&[RequestField::query("now", false)]),
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/upgrade/announce",
        cli_name: "upgrade --announce",
        description: "Authenticated: fetch the latest release manifest (or take the signed manifest bytes from the optional body), verify its ML-DSA-65 signature and timestamp, and publish it on x0x/release (#1169); needs no signing key; this node installs only through its normal staggered gossip path",
        category: "upgrade",
        request: RequestSpec::Fields(&[
            RequestField::body_as("manifest_b64", false, "--manifest-file"),
            RequestField::body_as("signature_b64", false, "--signature-file"),
        ]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/upgrade/clear-hold",
        cli_name: "upgrade --clear-hold",
        description: "Authenticated, recorded local clear of this install's failed-release probe hold for one version (D190); never clears recovery-failed",
        category: "upgrade",
        request: RequestSpec::Fields(&[RequestField::query("version", false)]),
        retry_safe: false,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    // ── WebSocket ───────────────────────────────────────────────────────
    EndpointDef {
        method: Method::Get,
        path: "/ws",
        cli_name: "ws",
        description: "General-purpose WebSocket session",
        category: "websocket",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/ws/direct",
        cli_name: "ws direct",
        description: "WebSocket session for direct messaging; include_protocol (protocol/* frames, including A2A) requires the durable owner token",
        category: "websocket",
        request: RequestSpec::Fields(&[
            RequestField::query("backfill", false),
            RequestField::query("include_protocol", false),
            RequestField::query("include_typing", false),
        ]),
        retry_safe: true,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/ws/webrtc",
        cli_name: "ws webrtc",
        description: "Owner-only raw binary WebRtcV1 data lane to one peer (no call; not WebRTC signalling)",
        category: "websocket",
        request: RequestSpec::Fields(&[
            RequestField::query("peer", true),
            RequestField::query("type", false),
        ]),
        retry_safe: true,
        effect: RouteEffect::Send,
        reversible: false,
        since: "unreleased",
    },
    EndpointDef {
        method: Method::Get,
        path: "/ws/sessions",
        cli_name: "ws sessions",
        description: "List WebSocket sessions",
        category: "websocket",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/gui",
        cli_name: "gui",
        description: "Open the embedded GUI",
        category: "websocket",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/gui/show",
        cli_name: "show",
        description: "Show a GUI view on this machine or, with --on, on an owner machine",
        category: "gui",
        request: RequestSpec::Fields(&[
            RequestField::body_as("view", true, "VIEW"),
            RequestField::body_as("target_machine", false, "--on"),
        ]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    // ── Tailnet forwarding (#132 T6) ────────────────────────────────────
    EndpointDef {
        method: Method::Post,
        path: "/forwards",
        cli_name: "forward add",
        description: "Add a local port forward to a peer's loopback service",
        category: "connect",
        request: RequestSpec::Fields(&[RequestField::body_as("local_addr", true, "--local"), RequestField::body_as("peer_agent", true, "--peer"), RequestField::body_as("target_host", true, "--target"), RequestField::body_as("target_port", true, "--target-port"), RequestField::body_as("ephemeral", false, "--ephemeral")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/forwards",
        cli_name: "forward list",
        description: "List registered port forwards",
        category: "connect",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/forwards/:local_addr",
        cli_name: "forward rm",
        description: "Remove a port forward by its local bind address",
        category: "connect",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/streams",
        cli_name: "streams",
        description: "Active forward-stream count + connect-ACL counters",
        category: "connect",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    // ── ACL management (ADR-0070 §3; durable owner token only) ─────────
    EndpointDef {
        method: Method::Get,
        path: "/acl/connect",
        cli_name: "acl connect list",
        description: "List connect ACL entries (TOML floor + API-managed) and reload status",
        category: "acl",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/acl/connect",
        cli_name: "acl connect add",
        description: "Add an API-managed connect ACL entry (TOML entry schema as JSON)",
        category: "acl",
        request: RequestSpec::Passthrough,
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/acl/connect/:id",
        cli_name: "acl connect rm",
        description: "Remove an API-managed connect ACL entry (floor entries: 409)",
        category: "acl",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/acl/exec",
        cli_name: "acl exec list",
        description: "List exec ACL entries (TOML floor + API-managed) and reload status",
        category: "acl",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/acl/exec",
        cli_name: "acl exec add",
        description: "Add an API-managed exec ACL entry (TOML entry schema as JSON)",
        category: "acl",
        request: RequestSpec::Passthrough,
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/acl/exec/:id",
        cli_name: "acl exec rm",
        description: "Remove an API-managed exec ACL entry (floor entries: 409)",
        category: "acl",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/acl/reload",
        cli_name: "acl reload",
        description: "Re-read the connect/exec ACL floors and overlays; rejects keep the last good ACL",
        category: "acl",
        request: RequestSpec::None,
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    // ── Share grants (ADR-0070 §2; durable owner token only) ────────────
    EndpointDef {
        method: Method::Get,
        path: "/grants",
        cli_name: "grant list",
        description: "List share grants this install's owner issued, with status",
        category: "grants",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/grants",
        cli_name: "grant issue",
        description: "Sign a share grant with the owner key, store it, and deliver it by durable DM",
        category: "grants",
        request: RequestSpec::Fields(&[
            RequestField::body_json_doc("grantee_user", false),
            RequestField::body_json_doc("grantee_agent", false),
            RequestField::body_json_doc("agents", false),
            RequestField::body_json_doc("all_own_agents", false),
            RequestField::body_json_doc("caps", true),
            RequestField::body_json_doc("not_before", false),
            RequestField::body_json_doc("expiry", false),
            RequestField::body_json_doc("ttl_secs", false),
            RequestField::body_json_doc("deliver_to", false),
            RequestField::body_json_doc("include_names", false),
            RequestField::body_json_doc("supersedes", false),
        ]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/grants/:id",
        cli_name: "grant revoke",
        description: "Revoke a share grant (owner key; gossiped on x0x.revocation.v3 and pushed directly to capable recipients)",
        category: "grants",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/grants/:id/renew",
        cli_name: "grant renew",
        description: "Renew an issued share grant: sign a new grant with the same grantee, agents and caps, valid from now (at most 90 days), that names the old one in `supersedes`, and deliver it. The old grant stays valid to its own expiry",
        category: "grants",
        request: RequestSpec::Fields(&[
            RequestField::body("ttl_secs", false),
            RequestField::body("deliver_to", false),
            RequestField::body_as("include_names", false, "--no-names"),
        ]),
        retry_safe: false,
        effect: RouteEffect::Send,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/grants/received",
        cli_name: "grant received",
        description: "List share grants that name this install as grantee",
        category: "grants",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/grants/data/:agent/:group/:store",
        cli_name: "grant data keys",
        description: "List the keys of a store on a granted agent, read through a received ShareCap::Data grant (#1094)",
        category: "grants",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Get,
        path: "/grants/data/:agent/:group/:store/:key",
        cli_name: "grant data get",
        description: "Read one value of a store on a granted agent, through a received ShareCap::Data grant (#1094)",
        category: "grants",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Put,
        path: "/grants/data/:agent/:group/:store/:key",
        cli_name: "grant data put",
        description: "Set one value of a store on a granted agent, through a received rw ShareCap::Data grant (#1094)",
        category: "grants",
        request: RequestSpec::Fields(&[RequestField::body_as("value", true, "VALUE"), RequestField::body_as("content_type", false, "--content-type")]),
        retry_safe: true,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/grants/data/:agent/:group/:store/:key",
        cli_name: "grant data rm",
        description: "Remove one key of a store on a granted agent, through a received rw ShareCap::Data grant (#1094)",
        category: "grants",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    // ── Names (ADR-0074 §1; durable owner token only) ───────────────────
    EndpointDef {
        method: Method::Get,
        path: "/names",
        cli_name: "names list",
        description: "List owner petnames and pinned names",
        category: "names",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Read,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/names/resolve",
        cli_name: "names resolve",
        description: "Resolve [agent:|machine:]<label>.<owner> locally; pins the name at first use",
        category: "names",
        // Positional NAME — dump-request must not synthesize `--name`
        // (collides with the global instance `--name` flag).
        request: RequestSpec::Fields(&[RequestField::body_as("name", true, "NAME")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/names/owners",
        cli_name: "names owner add",
        description: "Bind a local owner petname to a user id (frozen at first bind)",
        category: "names",
        request: RequestSpec::Fields(&[
            RequestField::body_as("label", true, "LABEL"),
            RequestField::body_as("user_id", true, "USER_ID"),
        ]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/names/owners/:label",
        cli_name: "names owner rm",
        description: "Remove a local owner petname and every pin under it",
        category: "names",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/names/machines",
        cli_name: "names machine label",
        description: "Label a shared machine (machine:<label>.<owner> -> machine id)",
        category: "names",
        // Same positional NAME rule as `/names/resolve` (global `--name` clash).
        request: RequestSpec::Fields(&[
            RequestField::body_as("name", true, "NAME"),
            RequestField::body_as("machine_id", true, "MACHINE_ID"),
        ]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: true,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/names/pins/:name",
        cli_name: "names unpin",
        description: "Drop a TOFU pin so the name re-pins at next use",
        category: "names",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Post,
        path: "/names/accept",
        cli_name: "names accept",
        description: "Apply a pending grant-names suggestion (ADR 0079)",
        category: "names",
        request: RequestSpec::Fields(&[RequestField::body_as("label", true, "LABEL")]),
        retry_safe: false,
        effect: RouteEffect::Write,
        reversible: false,
        since: "0.50.0",
    },
    EndpointDef {
        method: Method::Delete,
        path: "/names/suggestions/:label",
        cli_name: "names dismiss",
        description: "Drop a pending grant-names suggestion",
        category: "names",
        request: RequestSpec::None,
        retry_safe: true,
        effect: RouteEffect::Destructive,
        reversible: false,
        since: "0.50.0",
    },
];

/// Find an endpoint by its CLI name.
pub fn find_by_cli_name(name: &str) -> Option<&'static EndpointDef> {
    ENDPOINTS.iter().find(|e| e.cli_name == name)
}

/// Find an endpoint definition matching an HTTP `method` and concrete or
/// parameterized `route` (e.g. `"/groups/abc123/members?limit=10"`).
///
/// Query strings are stripped before matching. Exact path matches take
/// precedence over `:param` route patterns.
pub fn find_endpoint(method: Method, route: &str) -> Option<&'static EndpointDef> {
    let path = route.split_once('?').map_or(route, |(p, _)| p);
    if path.is_empty() {
        return None;
    }
    if let Some(exact) = ENDPOINTS
        .iter()
        .find(|ep| ep.method == method && ep.path == path)
    {
        return Some(exact);
    }
    ENDPOINTS
        .iter()
        .find(|ep| ep.method == method && route_matches(ep.path, path))
}

fn route_matches(pattern: &str, path: &str) -> bool {
    let mut pat_segs = pattern.split('/');
    let mut path_segs = path.split('/');
    loop {
        match (pat_segs.next(), path_segs.next()) {
            (None, None) => return true,
            (Some(pat), Some(seg)) => {
                if pat.starts_with(':') {
                    if seg.is_empty() {
                        return false;
                    }
                } else if pat != seg {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Get all endpoints in a given category.
pub fn by_category(category: &str) -> Vec<&'static EndpointDef> {
    ENDPOINTS
        .iter()
        .filter(|e| e.category == category)
        .collect()
}

/// Get all unique categories, in order of first appearance.
pub fn categories() -> Vec<&'static str> {
    let mut cats: Vec<&'static str> = Vec::new();
    for ep in ENDPOINTS {
        if !cats.contains(&ep.category) {
            cats.push(ep.category);
        }
    }
    cats
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_is_not_empty() {
        assert!(!ENDPOINTS.is_empty());
    }

    #[test]
    fn every_endpoint_has_non_empty_fields() {
        for ep in ENDPOINTS {
            assert!(!ep.path.is_empty(), "path empty for {}", ep.cli_name);
            assert!(!ep.cli_name.is_empty(), "cli_name empty for {}", ep.path);
            assert!(
                !ep.description.is_empty(),
                "description empty for {}",
                ep.cli_name
            );
            assert!(
                !ep.category.is_empty(),
                "category empty for {}",
                ep.cli_name
            );
        }
    }

    #[test]
    fn every_path_starts_with_slash() {
        for ep in ENDPOINTS {
            assert!(
                ep.path.starts_with('/'),
                "path '{}' for {} does not start with /",
                ep.path,
                ep.cli_name
            );
        }
    }

    #[test]
    fn cli_names_are_unique() {
        let mut names: Vec<&str> = ENDPOINTS.iter().map(|e| e.cli_name).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), ENDPOINTS.len());
    }

    #[test]
    fn paths_are_unique_per_method() {
        // Same path can appear with different methods (e.g. GET vs POST)
        // Use a HashSet of (method, path) tuples
        let mut seen = std::collections::HashSet::new();
        for ep in ENDPOINTS {
            let key = (ep.method as u8, ep.path);
            assert!(
                seen.insert(key),
                "duplicate (method={}, path={})",
                ep.method,
                ep.path
            );
        }
    }

    #[test]
    fn find_by_cli_name_finds_existing() {
        let health = find_by_cli_name("health");
        assert!(health.is_some());
        assert_eq!(health.unwrap().path, "/health");
    }

    #[test]
    fn find_by_cli_name_returns_none_for_unknown() {
        assert!(find_by_cli_name("nonexistent-command-xyz").is_none());
    }

    #[test]
    fn by_category_returns_all_matching() {
        let status = by_category("status");
        assert!(!status.is_empty());
        for ep in &status {
            assert_eq!(ep.category, "status");
        }
    }

    #[test]
    fn by_category_returns_empty_for_unknown() {
        let result = by_category("nonexistent-category");
        assert!(result.is_empty());
    }

    #[test]
    fn categories_returns_unique_sorted_order() {
        let cats = categories();
        assert!(!cats.is_empty());
        // Verify no duplicates
        let mut sorted = cats.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), cats.len());
    }

    #[test]
    fn method_display() {
        assert_eq!(Method::Get.to_string(), "GET");
        assert_eq!(Method::Post.to_string(), "POST");
        assert_eq!(Method::Put.to_string(), "PUT");
        assert_eq!(Method::Patch.to_string(), "PATCH");
        assert_eq!(Method::Delete.to_string(), "DELETE");
    }

    #[test]
    fn every_endpoint_has_valid_method() {
        for ep in ENDPOINTS {
            match ep.method {
                Method::Get | Method::Post | Method::Put | Method::Patch | Method::Delete => {}
            }
        }
    }

    #[test]
    fn categories_contains_expected() {
        let cats = categories();
        assert!(cats.contains(&"status"), "missing status");
        assert!(cats.contains(&"identity"), "missing identity");
        assert!(cats.contains(&"contacts"), "missing contacts");
        assert!(cats.contains(&"groups"), "missing groups");
        assert!(cats.contains(&"named-groups"), "missing named-groups");
        assert!(cats.contains(&"tasks"), "missing tasks");
        assert!(cats.contains(&"files"), "missing files");
        assert!(cats.contains(&"exec"), "missing exec");
        assert!(cats.contains(&"upgrade"), "missing upgrade");
        assert!(cats.contains(&"network"), "missing network");
        assert!(cats.contains(&"presence"), "missing presence");
        assert!(cats.contains(&"messaging"), "missing messaging");
        assert!(cats.contains(&"stores"), "missing stores");
        assert!(cats.contains(&"direct"), "missing direct");
        assert!(cats.contains(&"discovery"), "missing discovery");
        assert!(cats.contains(&"machines"), "missing machines");
        assert!(cats.contains(&"trust"), "missing trust");
        assert!(cats.contains(&"websocket"), "missing websocket");
    }

    #[test]
    fn find_endpoint_matches_exact_and_parameterized_routes() {
        let health = find_endpoint(Method::Get, "/health").expect("GET /health");
        assert!(health.retry_safe);

        let routes = find_endpoint(Method::Get, "/routes").expect("GET /routes");
        assert_eq!(routes.cli_name, "diagnostics routes");
        assert!(routes.retry_safe);
        assert_eq!(routes.effect, RouteEffect::Read);
        assert!(routes.reversible);

        let discover =
            find_endpoint(Method::Get, "/groups/discover").expect("GET /groups/discover");
        assert_eq!(discover.path, "/groups/discover");
        assert!(discover.retry_safe);

        let concrete_group =
            find_endpoint(Method::Get, "/groups/abc123/members?limit=5").expect("group members");
        assert_eq!(concrete_group.path, "/groups/:id/members");
        assert!(concrete_group.retry_safe);

        let send = find_endpoint(Method::Post, "/direct/send").expect("POST /direct/send");
        assert!(!send.retry_safe);

        let refresh = find_endpoint(Method::Post, "/rider/refresh").expect("POST /rider/refresh");
        assert!(!refresh.retry_safe);

        let sign = find_endpoint(Method::Post, "/agent/sign").expect("POST /agent/sign");
        assert!(sign.retry_safe);

        let task_patch =
            find_endpoint(Method::Patch, "/task-lists/list1/tasks/task1").expect("PATCH task");
        assert!(!task_patch.retry_safe);

        let prune = find_endpoint(Method::Post, "/contacts/prune").expect("POST /contacts/prune");
        assert!(!prune.retry_safe);

        let store_keys =
            find_endpoint(Method::Get, "/stores/s1/keys").expect("GET /stores/s1/keys");
        assert_eq!(store_keys.path, "/stores/:id/keys");
        assert!(store_keys.retry_safe);

        let store_key_get =
            find_endpoint(Method::Get, "/stores/s1/mykey").expect("GET /stores/s1/mykey");
        assert_eq!(store_key_get.path, "/stores/:id/:key");
        assert!(store_key_get.retry_safe);

        let store_key_put =
            find_endpoint(Method::Put, "/stores/s1/keys").expect("PUT /stores/s1/keys");
        assert_eq!(store_key_put.path, "/stores/:id/:key");
        assert!(store_key_put.retry_safe);

        let group_by_id = find_endpoint(Method::Get, "/groups/g1").expect("GET /groups/g1");
        assert_eq!(group_by_id.path, "/groups/:id");
        assert!(group_by_id.retry_safe);

        let rider_node = find_endpoint(Method::Get, "/rider/node").expect("GET /rider/node");
        assert!(rider_node.retry_safe);

        let rider_groups = find_endpoint(Method::Get, "/rider/groups").expect("GET /rider/groups");
        assert!(rider_groups.retry_safe);

        let exec_run = find_endpoint(Method::Post, "/exec/run").expect("POST /exec/run");
        assert!(!exec_run.retry_safe);

        let exec_result =
            find_endpoint(Method::Get, "/exec/run/req-1").expect("GET /exec/run/:request_id");
        assert_eq!(exec_result.path, "/exec/run/:request_id");
        assert!(exec_result.retry_safe);

        let file_reqs = find_endpoint(Method::Get, "/files/requests").expect("GET /files/requests");
        assert!(file_reqs.retry_safe);

        let file_req_accept = find_endpoint(Method::Post, "/files/requests/t1/accept")
            .expect("POST /files/requests/:id/accept");
        assert!(!file_req_accept.retry_safe);

        let file_req_decline = find_endpoint(Method::Delete, "/files/requests/t1")
            .expect("DELETE /files/requests/:id");
        assert!(file_req_decline.retry_safe);

        let file_transfer_delete = find_endpoint(Method::Delete, "/files/transfers/t1")
            .expect("DELETE /files/transfers/:id");
        assert!(file_transfer_delete.retry_safe);

        for pair_route in ["/auth/pair", "/auth/pair/claim", "/auth/pair/approve"] {
            let ep = find_endpoint(Method::Post, pair_route).expect("pairing route");
            assert!(!ep.retry_safe, "{pair_route} must not be retry_safe");
        }

        assert!(find_endpoint(Method::Get, "/health/").is_none());
        assert!(find_endpoint(Method::Get, "/no/such/route").is_none());
    }

    #[test]
    fn every_endpoint_has_valid_effect_reversible_and_since() {
        for ep in ENDPOINTS {
            assert!(
                matches!(
                    ep.effect.as_str(),
                    "read" | "write" | "send" | "destructive"
                ),
                "unexpected effect for {} {}",
                ep.method,
                ep.path
            );
            match ep.effect {
                RouteEffect::Read => assert!(
                    ep.reversible,
                    "read endpoint {} {} must be reversible",
                    ep.method, ep.path
                ),
                RouteEffect::Send | RouteEffect::Destructive => assert!(
                    !ep.reversible,
                    "{} endpoint {} {} must not be reversible",
                    ep.effect, ep.method, ep.path
                ),
                RouteEffect::Write => {}
            }
            assert!(
                is_valid_since(ep.since),
                "invalid since {:?} for {} {}",
                ep.since,
                ep.method,
                ep.path
            );
        }

        for nr in NON_REGISTRY_ROUTES {
            assert!(!nr.path.is_empty() && nr.path.starts_with('/'));
            assert!(!nr.description.is_empty());
            assert!(!nr.category.is_empty());
            assert!(
                is_valid_since(nr.since),
                "invalid since {:?} for non-registry {} {}",
                nr.since,
                nr.method,
                nr.path
            );
            match nr.effect {
                RouteEffect::Read => assert!(nr.reversible),
                RouteEffect::Send | RouteEffect::Destructive => assert!(!nr.reversible),
                RouteEffect::Write => {}
            }
        }
    }

    #[test]
    fn non_registry_routes_are_unique_disjoint_and_cover_v1() {
        let mut seen = std::collections::HashSet::new();
        for nr in NON_REGISTRY_ROUTES {
            assert!(
                seen.insert((nr.method as u8, nr.path)),
                "duplicate non-registry route {} {}",
                nr.method,
                nr.path
            );
        }
        for ep in ENDPOINTS {
            assert!(
                !seen.contains(&(ep.method as u8, ep.path)),
                "route {} {} appears in both ENDPOINTS and NON_REGISTRY_ROUTES",
                ep.method,
                ep.path
            );
        }
        let v1_in_nr: std::collections::BTreeSet<(String, &str)> = NON_REGISTRY_ROUTES
            .iter()
            .filter(|nr| nr.path.starts_with("/v1/"))
            .map(|nr| (nr.method.to_string(), nr.path))
            .collect();
        let v1_expected: std::collections::BTreeSet<(String, &str)> = crate::ai_openai::V1_ROUTES
            .iter()
            .map(|(m, p)| ((*m).to_string(), *p))
            .collect();
        assert_eq!(v1_in_nr, v1_expected);
    }

    #[test]
    fn is_valid_since_accepts_semver_and_unreleased() {
        assert!(is_valid_since("0.50.0"));
        assert!(is_valid_since("0.73.0"));
        assert!(is_valid_since("1.0.0"));
        assert!(is_valid_since("unreleased"));
        assert!(!is_valid_since(""));
        assert!(!is_valid_since("v0.50.0"));
        assert!(!is_valid_since("0.50"));
        assert!(!is_valid_since("0.50.0.1"));
        assert!(!is_valid_since("0.05.0"));
        assert!(!is_valid_since("0.50.0-rc.1"));
    }

    #[test]
    fn overlapping_same_method_endpoints_agree_on_retry_safe() {
        fn patterns_overlap(a: &str, b: &str) -> bool {
            let a_segs: Vec<&str> = a.split('/').collect();
            let b_segs: Vec<&str> = b.split('/').collect();
            a_segs.len() == b_segs.len()
                && a_segs.iter().zip(&b_segs).all(|(sa, sb)| {
                    sa == sb
                        || (sa.starts_with(':') && !sb.is_empty())
                        || (sb.starts_with(':') && !sa.is_empty())
                })
        }

        for (i, a) in ENDPOINTS.iter().enumerate() {
            for b in &ENDPOINTS[i + 1..] {
                if a.method == b.method && patterns_overlap(a.path, b.path) {
                    assert_eq!(
                        a.retry_safe, b.retry_safe,
                        "overlapping endpoints disagree on retry_safe: {} {} ({}) vs {} {} ({})",
                        a.method, a.path, a.retry_safe, b.method, b.path, b.retry_safe,
                    );
                }
            }
        }
    }
}
