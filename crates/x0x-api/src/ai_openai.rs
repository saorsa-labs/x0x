//! OpenAI- and Anthropic-shaped request and response types for the
//! loopback `/v1` inference gateway, with their size validators.
//!
//! Unknown JSON fields are ignored on input, so that clients which send
//! extra vendor fields still work. Size-bounded fields are checked by the
//! `validate` methods before a request reaches a backend.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Largest accepted `/v1` request body, in bytes.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Largest accepted number of messages in one chat or messages request.
pub const MAX_MESSAGES: usize = 512;
/// Largest accepted number of tool definitions in one request.
pub const MAX_TOOLS: usize = 128;
/// Largest accepted number of tool calls in one assistant message.
pub const MAX_TOOL_CALLS_PER_MESSAGE: usize = 128;
/// Largest accepted number of stop sequences.
pub const MAX_STOP_SEQUENCES: usize = 16;
/// Largest accepted number of embedding inputs in one request.
pub const MAX_EMBEDDING_INPUTS: usize = 2048;

/// Error `code` for every `/v1` route when no inference backend is set.
pub const ERROR_CODE_INFERENCE_DISABLED: &str = "inference_disabled";

/// The served `/v1` routes as `(method, path)`. They are outside the CLI
/// endpoint registry because their shapes follow external client APIs.
pub const V1_ROUTES: &[(&str, &str)] = &[
    ("GET", "/v1/models"),
    ("POST", "/v1/chat/completions"),
    ("POST", "/v1/messages"),
    ("POST", "/v1/embeddings"),
];

/// `true` when `(method, path)` is one of [`V1_ROUTES`].
pub fn is_v1_route(method: &str, path: &str) -> bool {
    V1_ROUTES.iter().any(|(m, p)| *m == method && *p == path)
}

/// A request that is well-formed JSON but outside the accepted bounds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ValidationError {
    /// A list field has more entries than its limit.
    #[error("{field} has {actual} entries; the limit is {limit}")]
    TooMany {
        /// Wire name of the field.
        field: &'static str,
        /// Entries received.
        actual: usize,
        /// Maximum allowed.
        limit: usize,
    },
    /// A required list field is empty.
    #[error("{0} must not be empty")]
    Empty(&'static str),
    /// A numeric field is out of range.
    #[error("{0} is out of range")]
    OutOfRange(&'static str),
}

fn bound(field: &'static str, actual: usize, limit: usize) -> Result<(), ValidationError> {
    if actual > limit {
        Err(ValidationError::TooMany {
            field,
            actual,
            limit,
        })
    } else {
        Ok(())
    }
}

fn check_temperature(temperature: Option<f32>) -> Result<(), ValidationError> {
    match temperature {
        Some(t) if !(0.0..=2.0).contains(&t) => Err(ValidationError::OutOfRange("temperature")),
        _ => Ok(()),
    }
}

/// OpenAI-shaped error body: `{"error":{"message","type","code"}}`.
///
/// `/v1/messages` also sets the top-level `"type":"error"` that Anthropic
/// clients look for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// `"error"` on Anthropic-shaped responses; absent otherwise.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The error detail.
    pub error: ErrorDetail,
}

/// The inner object of [`ErrorBody`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorDetail {
    /// Human-readable message. Never contains prompt or completion text.
    pub message: String,
    /// Error class, for example `invalid_request_error`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Stable machine code, for example [`ERROR_CODE_INFERENCE_DISABLED`].
    pub code: String,
}

impl ErrorBody {
    /// Build an OpenAI-shaped error body.
    pub fn new(kind: &str, code: &str, message: impl Into<String>) -> Self {
        Self {
            kind: None,
            error: ErrorDetail {
                message: message.into(),
                kind: kind.to_string(),
                code: code.to_string(),
            },
        }
    }

    /// The same body with the Anthropic top-level `"type":"error"`.
    pub fn anthropic(mut self) -> Self {
        self.kind = Some("error".to_string());
        self
    }
}

/// `GET /v1/models` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelList {
    /// Always `"list"`.
    pub object: String,
    /// The models the backend serves.
    pub data: Vec<ModelInfo>,
}

impl ModelList {
    /// Build a list with `object = "list"`.
    pub fn new(data: Vec<ModelInfo>) -> Self {
        Self {
            object: "list".to_string(),
            data,
        }
    }
}

/// One entry of [`ModelList`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelInfo {
    /// Model id used in requests.
    pub id: String,
    /// Always `"model"`.
    pub object: String,
    /// Unix seconds.
    #[serde(default)]
    pub created: u64,
    /// Owner label.
    #[serde(default)]
    pub owned_by: String,
}

impl ModelInfo {
    /// Build a model entry with `object = "model"`.
    pub fn new(id: impl Into<String>, owned_by: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            object: "model".to_string(),
            created: 0,
            owned_by: owned_by.into(),
        }
    }
}

/// Speaker of a chat message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChatRole {
    /// System prompt.
    System,
    /// OpenAI's newer name for a system prompt.
    Developer,
    /// The user.
    User,
    /// The model.
    Assistant,
    /// A tool result.
    Tool,
}

/// Message content: a plain string or a list of typed parts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MessageContent {
    /// Plain text.
    Text(String),
    /// Typed parts. Only `text` parts carry text.
    Parts(Vec<ContentPart>),
}

impl MessageContent {
    /// The text of all `text` parts, joined with no separator.
    pub fn as_text(&self) -> String {
        match self {
            MessageContent::Text(text) => text.clone(),
            MessageContent::Parts(parts) => parts
                .iter()
                .filter(|part| part.kind == "text")
                .filter_map(|part| part.text.as_deref())
                .collect(),
        }
    }
}

/// One typed part of [`MessageContent::Parts`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentPart {
    /// Part type, for example `"text"`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Text of a `text` part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// One chat message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatMessage {
    /// Speaker.
    pub role: ChatRole,
    /// Content. An assistant message with only tool calls has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<MessageContent>,
    /// Optional participant name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Tool calls made by an assistant message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ToolCall>>,
    /// The call a `tool` message answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

impl ChatMessage {
    /// A message with plain-text content and no tool fields.
    pub fn text(role: ChatRole, text: impl Into<String>) -> Self {
        Self {
            role,
            content: Some(MessageContent::Text(text.into())),
            name: None,
            tool_calls: None,
            tool_call_id: None,
        }
    }
}

/// A tool call made by the model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    /// Call id; a later `tool` message refers to it.
    pub id: String,
    /// Always `"function"`.
    #[serde(rename = "type", default = "function_kind")]
    pub kind: String,
    /// The function and its JSON-encoded arguments.
    pub function: FunctionCall,
}

fn function_kind() -> String {
    "function".to_string()
}

/// Function name and arguments of a [`ToolCall`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FunctionCall {
    /// Function name.
    pub name: String,
    /// Arguments as a JSON-encoded string.
    #[serde(default)]
    pub arguments: String,
}

/// A tool the model may call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tool {
    /// Always `"function"`.
    #[serde(rename = "type", default = "function_kind")]
    pub kind: String,
    /// The function definition.
    pub function: FunctionDef,
}

/// Function definition of a [`Tool`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FunctionDef {
    /// Function name.
    pub name: String,
    /// What the function does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// JSON Schema of the arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<Value>,
}

/// `stop`: one string or a list of strings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StopSequences {
    /// One stop string.
    One(String),
    /// Several stop strings.
    Many(Vec<String>),
}

impl StopSequences {
    /// Number of stop strings.
    pub fn len(&self) -> usize {
        match self {
            StopSequences::One(_) => 1,
            StopSequences::Many(many) => many.len(),
        }
    }

    /// `true` when there are no stop strings.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `POST /v1/chat/completions` request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatCompletionRequest {
    /// Model id.
    pub model: String,
    /// The conversation.
    pub messages: Vec<ChatMessage>,
    /// Tools the model may call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<Tool>>,
    /// `"auto"`, `"none"`, `"required"` or a named-function object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<Value>,
    /// Sampling temperature, 0 to 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    /// Completion token limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    /// Stream the answer as server-sent events.
    #[serde(default)]
    pub stream: bool,
    /// Stop sequences.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop: Option<StopSequences>,
}

impl ChatCompletionRequest {
    /// Check the size bounds.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.messages.is_empty() {
            return Err(ValidationError::Empty("messages"));
        }
        bound("messages", self.messages.len(), MAX_MESSAGES)?;
        if let Some(tools) = &self.tools {
            bound("tools", tools.len(), MAX_TOOLS)?;
        }
        for message in &self.messages {
            if let Some(calls) = &message.tool_calls {
                bound("tool_calls", calls.len(), MAX_TOOL_CALLS_PER_MESSAGE)?;
            }
        }
        if let Some(stop) = &self.stop {
            bound("stop", stop.len(), MAX_STOP_SEQUENCES)?;
        }
        check_temperature(self.temperature)
    }
}

/// Token counts of one completion.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Prompt tokens.
    pub prompt_tokens: u32,
    /// Completion tokens.
    pub completion_tokens: u32,
    /// Sum of both.
    pub total_tokens: u32,
}

/// `POST /v1/chat/completions` non-streaming response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatCompletionResponse {
    /// Completion id.
    pub id: String,
    /// Always `"chat.completion"`.
    pub object: String,
    /// Unix seconds.
    pub created: u64,
    /// Model that answered.
    pub model: String,
    /// The answers; the gateway produces one.
    pub choices: Vec<ChatChoice>,
    /// Token counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
}

/// One answer of [`ChatCompletionResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatChoice {
    /// Choice index.
    pub index: u32,
    /// The assistant message.
    pub message: ChatMessage,
    /// `stop`, `length` or `tool_calls`.
    #[serde(default)]
    pub finish_reason: Option<String>,
}

/// One server-sent event of a streaming chat completion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatCompletionChunk {
    /// Completion id, the same on every chunk.
    pub id: String,
    /// Always `"chat.completion.chunk"`.
    pub object: String,
    /// Unix seconds.
    pub created: u64,
    /// Model that answers.
    pub model: String,
    /// Deltas; the gateway produces one choice.
    pub choices: Vec<ChunkChoice>,
    /// Token counts, on the last chunk when the backend reports them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
}

/// One delta of [`ChatCompletionChunk`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChunkChoice {
    /// Choice index.
    pub index: u32,
    /// The increment.
    pub delta: ChatDelta,
    /// Set on the last chunk.
    #[serde(default)]
    pub finish_reason: Option<String>,
}

/// The increment of one streaming chunk.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ChatDelta {
    /// Set on the first chunk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<ChatRole>,
    /// Text increment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Tool-call increments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ToolCallDelta>>,
}

/// Increment of one tool call, keyed by `index`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCallDelta {
    /// Position of the call in the message.
    pub index: u32,
    /// Call id, on the first increment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// `"function"`, on the first increment.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Name and argument text increments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<FunctionCallDelta>,
}

/// Function increment of a [`ToolCallDelta`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FunctionCallDelta {
    /// Function name, on the first increment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Next part of the JSON-encoded arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<String>,
}

/// `input`: one string or a list of strings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EmbeddingInput {
    /// One text.
    One(String),
    /// Several texts.
    Many(Vec<String>),
}

impl EmbeddingInput {
    /// Number of texts.
    pub fn len(&self) -> usize {
        match self {
            EmbeddingInput::One(_) => 1,
            EmbeddingInput::Many(many) => many.len(),
        }
    }

    /// `true` when there are no texts.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `POST /v1/embeddings` request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbeddingsRequest {
    /// Model id.
    pub model: String,
    /// Texts to embed.
    pub input: EmbeddingInput,
    /// `"float"` when given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding_format: Option<String>,
}

impl EmbeddingsRequest {
    /// Check the size bounds.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.input.is_empty() {
            return Err(ValidationError::Empty("input"));
        }
        bound("input", self.input.len(), MAX_EMBEDDING_INPUTS)
    }
}

/// `POST /v1/embeddings` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbeddingsResponse {
    /// Always `"list"`.
    pub object: String,
    /// One vector per input, in input order.
    pub data: Vec<Embedding>,
    /// Model that answered.
    pub model: String,
    /// Token counts.
    pub usage: EmbeddingUsage,
}

/// One vector of [`EmbeddingsResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Embedding {
    /// Always `"embedding"`.
    pub object: String,
    /// Index of the input.
    pub index: u32,
    /// The vector.
    pub embedding: Vec<f32>,
}

/// Token counts of an embeddings call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddingUsage {
    /// Input tokens.
    pub prompt_tokens: u32,
    /// Same as `prompt_tokens`.
    pub total_tokens: u32,
}

/// Speaker of an Anthropic message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnthropicRole {
    /// The user, including tool results.
    User,
    /// The model.
    Assistant,
}

/// One typed content block.
#[derive(Debug, Clone, PartialEq)]
pub enum ContentBlock {
    /// Text.
    Text {
        /// The text.
        text: String,
    },
    /// A tool call made by the model.
    ToolUse {
        /// Call id.
        id: String,
        /// Tool name.
        name: String,
        /// Arguments as a JSON object.
        input: Value,
    },
    /// The result of a tool call, sent by the user.
    ToolResult {
        /// The call this answers.
        tool_use_id: String,
        /// Result content.
        content: Option<ToolResultContent>,
        /// The tool failed.
        is_error: Option<bool>,
    },
    /// A block type the gateway does not translate (images, thinking).
    Unsupported {
        /// The raw `type` field from the wire.
        kind: String,
    },
}

impl Serialize for ContentBlock {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(Serialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum KnownBlock<'a> {
            Text {
                text: &'a str,
            },
            ToolUse {
                id: &'a str,
                name: &'a str,
                input: &'a Value,
            },
            ToolResult {
                tool_use_id: &'a str,
                #[serde(skip_serializing_if = "Option::is_none")]
                content: &'a Option<ToolResultContent>,
                #[serde(skip_serializing_if = "Option::is_none")]
                is_error: &'a Option<bool>,
            },
        }

        #[derive(Serialize)]
        struct UnsupportedBlock<'a> {
            #[serde(rename = "type")]
            kind: &'a str,
        }

        match self {
            ContentBlock::Text { text } => KnownBlock::Text { text }.serialize(serializer),
            ContentBlock::ToolUse { id, name, input } => {
                KnownBlock::ToolUse { id, name, input }.serialize(serializer)
            }
            ContentBlock::ToolResult {
                tool_use_id,
                content,
                is_error,
            } => KnownBlock::ToolResult {
                tool_use_id,
                content,
                is_error,
            }
            .serialize(serializer),
            ContentBlock::Unsupported { kind } => UnsupportedBlock { kind }.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ContentBlock {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        let Some(obj) = value.as_object() else {
            return Err(serde::de::Error::custom("content block must be an object"));
        };
        let Some(block_type) = obj.get("type").and_then(Value::as_str) else {
            return Err(serde::de::Error::custom(
                "content block must have a string \"type\" field",
            ));
        };
        match block_type {
            "text" => {
                #[derive(Deserialize)]
                struct TextBlock {
                    text: String,
                }
                let block: TextBlock =
                    serde_json::from_value(value).map_err(serde::de::Error::custom)?;
                Ok(ContentBlock::Text { text: block.text })
            }
            "tool_use" => {
                #[derive(Deserialize)]
                struct ToolUseBlock {
                    id: String,
                    name: String,
                    input: Value,
                }
                let block: ToolUseBlock =
                    serde_json::from_value(value).map_err(serde::de::Error::custom)?;
                Ok(ContentBlock::ToolUse {
                    id: block.id,
                    name: block.name,
                    input: block.input,
                })
            }
            "tool_result" => {
                #[derive(Deserialize)]
                struct ToolResultBlock {
                    tool_use_id: String,
                    #[serde(default)]
                    content: Option<ToolResultContent>,
                    #[serde(default)]
                    is_error: Option<bool>,
                }
                let block: ToolResultBlock =
                    serde_json::from_value(value).map_err(serde::de::Error::custom)?;
                Ok(ContentBlock::ToolResult {
                    tool_use_id: block.tool_use_id,
                    content: block.content,
                    is_error: block.is_error,
                })
            }
            other => Ok(ContentBlock::Unsupported {
                kind: other.to_string(),
            }),
        }
    }
}

/// Content of a `tool_result` block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ToolResultContent {
    /// Plain text.
    Text(String),
    /// Blocks; only text blocks carry text.
    Blocks(Vec<ContentBlock>),
}

/// Message content: a string or a list of blocks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AnthropicContent {
    /// Plain text.
    Text(String),
    /// Typed blocks.
    Blocks(Vec<ContentBlock>),
}

/// One Anthropic message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnthropicMessage {
    /// Speaker.
    pub role: AnthropicRole,
    /// Content.
    pub content: AnthropicContent,
}

/// `system`: a string or a list of text blocks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AnthropicSystem {
    /// Plain text.
    Text(String),
    /// Blocks; only text blocks carry text.
    Blocks(Vec<ContentBlock>),
}

/// A tool the model may call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnthropicTool {
    /// Tool name.
    pub name: String,
    /// What the tool does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// JSON Schema of the input.
    #[serde(default)]
    pub input_schema: Value,
}

/// `POST /v1/messages` request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MessagesRequest {
    /// Model id.
    pub model: String,
    /// The conversation.
    pub messages: Vec<AnthropicMessage>,
    /// System prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<AnthropicSystem>,
    /// Completion token limit (required by the Anthropic API).
    pub max_tokens: u32,
    /// Tools the model may call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<AnthropicTool>>,
    /// `{"type":"auto"|"any"|"tool"|"none","name"?}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<Value>,
    /// Sampling temperature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    /// Stop sequences.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_sequences: Option<Vec<String>>,
    /// Stream the answer as server-sent events.
    #[serde(default)]
    pub stream: bool,
}

impl MessagesRequest {
    /// Check the size bounds.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.messages.is_empty() {
            return Err(ValidationError::Empty("messages"));
        }
        bound("messages", self.messages.len(), MAX_MESSAGES)?;
        if let Some(tools) = &self.tools {
            bound("tools", tools.len(), MAX_TOOLS)?;
        }
        for message in &self.messages {
            if let AnthropicContent::Blocks(blocks) = &message.content {
                let calls = blocks
                    .iter()
                    .filter(|b| matches!(b, ContentBlock::ToolUse { .. }))
                    .count();
                bound("tool_use", calls, MAX_TOOL_CALLS_PER_MESSAGE)?;
                let results = blocks
                    .iter()
                    .filter(|b| matches!(b, ContentBlock::ToolResult { .. }))
                    .count();
                bound("tool_result", results, MAX_TOOL_CALLS_PER_MESSAGE)?;
            }
        }
        if let Some(stop) = &self.stop_sequences {
            bound("stop_sequences", stop.len(), MAX_STOP_SEQUENCES)?;
        }
        check_temperature(self.temperature)
    }
}

/// Token counts of an Anthropic response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnthropicUsage {
    /// Prompt tokens.
    pub input_tokens: u32,
    /// Completion tokens.
    pub output_tokens: u32,
}

/// `POST /v1/messages` non-streaming response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MessagesResponse {
    /// Message id.
    pub id: String,
    /// Always `"message"`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Always assistant.
    pub role: AnthropicRole,
    /// Text and `tool_use` blocks.
    pub content: Vec<ContentBlock>,
    /// Model that answered.
    pub model: String,
    /// `end_turn`, `max_tokens`, `stop_sequence` or `tool_use`.
    pub stop_reason: Option<String>,
    /// The stop sequence that matched, when known.
    pub stop_sequence: Option<String>,
    /// Token counts.
    pub usage: AnthropicUsage,
}

/// One server-sent event of a streaming `/v1/messages` response. The SSE
/// `event:` name equals the `type` tag.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MessagesStreamEvent {
    /// First event: the message with empty content.
    MessageStart {
        /// The message so far.
        message: MessagesResponse,
    },
    /// A content block opens.
    ContentBlockStart {
        /// Block index.
        index: u32,
        /// The block with empty text or input.
        content_block: ContentBlock,
    },
    /// An increment of the open block.
    ContentBlockDelta {
        /// Block index.
        index: u32,
        /// The increment.
        delta: ContentDelta,
    },
    /// The open block closes.
    ContentBlockStop {
        /// Block index.
        index: u32,
    },
    /// Final stop reason and usage.
    MessageDelta {
        /// Stop reason.
        delta: MessageDeltaBody,
        /// Token counts.
        usage: AnthropicUsage,
    },
    /// Last event.
    MessageStop,
    /// Keep-alive.
    Ping,
    /// The stream failed.
    Error {
        /// The failure.
        error: AnthropicStreamError,
    },
}

impl MessagesStreamEvent {
    /// The SSE `event:` name.
    pub fn event_name(&self) -> &'static str {
        match self {
            MessagesStreamEvent::MessageStart { .. } => "message_start",
            MessagesStreamEvent::ContentBlockStart { .. } => "content_block_start",
            MessagesStreamEvent::ContentBlockDelta { .. } => "content_block_delta",
            MessagesStreamEvent::ContentBlockStop { .. } => "content_block_stop",
            MessagesStreamEvent::MessageDelta { .. } => "message_delta",
            MessagesStreamEvent::MessageStop => "message_stop",
            MessagesStreamEvent::Ping => "ping",
            MessagesStreamEvent::Error { .. } => "error",
        }
    }
}

/// Increment inside a `content_block_delta` event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentDelta {
    /// Text increment.
    TextDelta {
        /// The text.
        text: String,
    },
    /// Next part of a `tool_use` input, as JSON text.
    InputJsonDelta {
        /// The JSON text.
        partial_json: String,
    },
}

/// Body of a `message_delta` event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MessageDeltaBody {
    /// Stop reason.
    pub stop_reason: Option<String>,
    /// The stop sequence that matched, when known.
    pub stop_sequence: Option<String>,
}

/// Body of a stream `error` event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnthropicStreamError {
    /// Error class.
    #[serde(rename = "type")]
    pub kind: String,
    /// Human-readable message.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_request_ignores_unknown_fields_and_reads_tool_calls() {
        let req: ChatCompletionRequest = serde_json::from_value(serde_json::json!({
            "model": "m",
            "vendor_extension": {"x": 1},
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "hi"}], "extra": true},
                {"role": "assistant", "content": null, "tool_calls": [
                    {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}
                ]},
                {"role": "tool", "tool_call_id": "c1", "content": "42"}
            ],
            "tools": [{"type": "function", "function": {"name": "f", "parameters": {}}}],
            "tool_choice": "auto",
            "stop": "END"
        }))
        .unwrap();
        assert_eq!(req.messages.len(), 3);
        assert_eq!(req.messages[0].content.as_ref().unwrap().as_text(), "hi");
        assert_eq!(req.messages[1].tool_calls.as_ref().unwrap()[0].id, "c1");
        assert_eq!(req.stop, Some(StopSequences::One("END".into())));
        assert!(req.validate().is_ok());
    }

    #[test]
    fn chat_request_bounds_are_enforced() {
        let message = ChatMessage::text(ChatRole::User, "x");
        let tool = Tool {
            kind: "function".into(),
            function: FunctionDef {
                name: "f".into(),
                description: None,
                parameters: None,
            },
        };
        let mut req = ChatCompletionRequest {
            model: "m".into(),
            messages: vec![message.clone(); MAX_MESSAGES],
            tools: Some(vec![tool.clone(); MAX_TOOLS]),
            tool_choice: None,
            temperature: Some(1.0),
            max_tokens: None,
            stream: false,
            stop: None,
        };
        assert!(req.validate().is_ok());
        req.messages.push(message);
        assert!(matches!(
            req.validate(),
            Err(ValidationError::TooMany {
                field: "messages",
                ..
            })
        ));
        req.messages.pop();
        req.tools.as_mut().unwrap().push(tool);
        assert!(matches!(
            req.validate(),
            Err(ValidationError::TooMany { field: "tools", .. })
        ));
        req.tools = None;
        req.temperature = Some(3.0);
        assert_eq!(
            req.validate(),
            Err(ValidationError::OutOfRange("temperature"))
        );
        req.temperature = None;
        req.messages.clear();
        assert_eq!(req.validate(), Err(ValidationError::Empty("messages")));
    }

    #[test]
    fn anthropic_blocks_round_trip_and_unknown_blocks_are_flagged() {
        let req: MessagesRequest = serde_json::from_value(serde_json::json!({
            "model": "m",
            "max_tokens": 64,
            "system": [{"type": "text", "text": "sys"}],
            "messages": [
                {"role": "user", "content": "hi"},
                {"role": "assistant", "content": [
                    {"type": "tool_use", "id": "t1", "name": "f", "input": {"a": 1}}
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "t1", "content": "ok"},
                    {"type": "image", "source": {}}
                ]}
            ]
        }))
        .unwrap();
        assert!(req.validate().is_ok());
        let AnthropicContent::Blocks(blocks) = &req.messages[2].content else {
            panic!("blocks");
        };
        assert_eq!(
            blocks[1],
            ContentBlock::Unsupported {
                kind: "image".into(),
            }
        );

        assert!(serde_json::from_value::<ContentBlock>(serde_json::json!({"source": {}})).is_err());
        assert!(serde_json::from_value::<ContentBlock>(serde_json::json!({"type": 123})).is_err());
        assert!(serde_json::from_value::<ContentBlock>(serde_json::json!({"type": null})).is_err());
        assert!(serde_json::from_value::<ContentBlock>(serde_json::json!("text")).is_err());
        assert!(
            serde_json::from_value::<ContentBlock>(serde_json::json!({"type": "text"})).is_err()
        );
        assert!(serde_json::from_value::<ContentBlock>(
            serde_json::json!({"type": "tool_use", "id": "t1"})
        )
        .is_err());
        assert!(
            serde_json::from_value::<ContentBlock>(serde_json::json!({"type": "tool_result"}))
                .is_err()
        );

        let thinking: ContentBlock = serde_json::from_value(serde_json::json!({
            "type": "thinking",
            "thinking": "secret",
            "signature": "sig"
        }))
        .unwrap();
        assert_eq!(
            thinking,
            ContentBlock::Unsupported {
                kind: "thinking".into(),
            }
        );

        let round_trip_cases = [
            (
                ContentBlock::Text { text: "hi".into() },
                serde_json::json!({"type": "text", "text": "hi"}),
            ),
            (
                ContentBlock::ToolUse {
                    id: "t1".into(),
                    name: "get_weather".into(),
                    input: serde_json::json!({"city": "Oban"}),
                },
                serde_json::json!({
                    "type": "tool_use",
                    "id": "t1",
                    "name": "get_weather",
                    "input": {"city": "Oban"}
                }),
            ),
            (
                ContentBlock::ToolResult {
                    tool_use_id: "t1".into(),
                    content: None,
                    is_error: None,
                },
                serde_json::json!({"type": "tool_result", "tool_use_id": "t1"}),
            ),
            (
                ContentBlock::ToolResult {
                    tool_use_id: "t2".into(),
                    content: Some(ToolResultContent::Text("rain".into())),
                    is_error: Some(true),
                },
                serde_json::json!({
                    "type": "tool_result",
                    "tool_use_id": "t2",
                    "content": "rain",
                    "is_error": true
                }),
            ),
            (
                ContentBlock::ToolResult {
                    tool_use_id: "t3".into(),
                    content: Some(ToolResultContent::Blocks(vec![ContentBlock::Text {
                        text: "nested".into(),
                    }])),
                    is_error: Some(false),
                },
                serde_json::json!({
                    "type": "tool_result",
                    "tool_use_id": "t3",
                    "content": [{"type": "text", "text": "nested"}],
                    "is_error": false
                }),
            ),
            (
                ContentBlock::Unsupported {
                    kind: "thinking".into(),
                },
                serde_json::json!({"type": "thinking"}),
            ),
        ];
        for (block, expected_json) in round_trip_cases {
            let serialized = serde_json::to_value(&block).unwrap();
            assert_eq!(serialized, expected_json);
            let deserialized: ContentBlock = serde_json::from_value(serialized).unwrap();
            assert_eq!(deserialized, block);
        }
        let event = MessagesStreamEvent::ContentBlockDelta {
            index: 0,
            delta: ContentDelta::TextDelta { text: "a".into() },
        };
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["type"], event.event_name());
        assert_eq!(json["delta"]["type"], "text_delta");
    }

    #[test]
    fn error_body_shapes() {
        let body = ErrorBody::new("unavailable", ERROR_CODE_INFERENCE_DISABLED, "off");
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["error"]["code"], "inference_disabled");
        assert_eq!(json["error"]["type"], "unavailable");
        assert!(json.get("type").is_none());
        let json = serde_json::to_value(body.anthropic()).unwrap();
        assert_eq!(json["type"], "error");
    }

    #[test]
    fn v1_route_table() {
        assert!(is_v1_route("POST", "/v1/chat/completions"));
        assert!(!is_v1_route("GET", "/v1/chat/completions"));
        assert!(!is_v1_route("POST", "/v1/chat/completions/"));
    }
}
