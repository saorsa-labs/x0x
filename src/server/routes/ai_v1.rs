//! Loopback `/v1` inference gateway (E3a, D12): OpenAI-shaped
//! `/v1/models`, `/v1/chat/completions` and `/v1/embeddings`, and the
//! Anthropic-shaped `/v1/messages`, all served by the
//! [`crate::ai::InferenceBackend`] installed on [`AppState`].
//!
//! With no backend installed every route answers `503`
//! `inference_disabled`. Riders need the `infer:use` scope; the auth
//! middleware enforces it. Prompt and completion text is never logged.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::rejection::BytesRejection;
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures::{Stream, StreamExt};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use x0x_api::ai_openai::{
    AnthropicContent, AnthropicMessage, AnthropicRole, AnthropicStreamError, AnthropicSystem,
    AnthropicUsage, ChatChoice, ChatCompletionChunk, ChatCompletionRequest, ChatCompletionResponse,
    ChatDelta, ChatMessage, ChatRole, ChunkChoice, ContentBlock, ContentDelta, EmbeddingsRequest,
    ErrorBody, FunctionCall, FunctionCallDelta, FunctionDef, MessageContent, MessageDeltaBody,
    MessagesRequest, MessagesResponse, MessagesStreamEvent, StopSequences, Tool, ToolCall,
    ToolCallDelta, ToolResultContent, Usage, ValidationError, ERROR_CODE_INFERENCE_DISABLED,
    MAX_BODY_BYTES,
};

use super::super::state::AppState;
use crate::ai::{BackendError, ChatOutput, ChunkStream, GatePermit, GateRejection, InferenceGate};

const RETRY_AFTER_SECS: &str = "1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flavor {
    OpenAi,
    Anthropic,
}

fn error_response(
    flavor: Flavor,
    status: StatusCode,
    kind: &str,
    code: &str,
    message: impl Into<String>,
) -> Response {
    let body = ErrorBody::new(kind, code, message);
    let body = match flavor {
        Flavor::OpenAi => body,
        Flavor::Anthropic => body.anthropic(),
    };
    (status, Json(body)).into_response()
}

fn disabled(flavor: Flavor) -> Response {
    error_response(
        flavor,
        StatusCode::SERVICE_UNAVAILABLE,
        "service_unavailable",
        ERROR_CODE_INFERENCE_DISABLED,
        "local inference is disabled on this daemon",
    )
}

fn invalid_request(flavor: Flavor, err: &ValidationError) -> Response {
    error_response(
        flavor,
        StatusCode::BAD_REQUEST,
        "invalid_request_error",
        "invalid_request",
        err.to_string(),
    )
}

fn gate_rejected(flavor: Flavor, rejection: GateRejection) -> Response {
    match rejection {
        GateRejection::QueueFull => {
            let mut response = error_response(
                flavor,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_error",
                "queue_full",
                rejection.to_string(),
            );
            response.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from_static(RETRY_AFTER_SECS),
            );
            response
        }
        GateRejection::QueueTimeout => error_response(
            flavor,
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
            "queue_timeout",
            rejection.to_string(),
        ),
    }
}

fn backend_failed(flavor: Flavor, err: &BackendError) -> Response {
    let (status, kind, code) = backend_error_class(err);
    error_response(flavor, status, kind, code, err.to_string())
}

fn backend_error_class(err: &BackendError) -> (StatusCode, &'static str, &'static str) {
    match err {
        BackendError::BadRequest(_) => (
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "backend_rejected",
        ),
        BackendError::ModelNotFound(_) => {
            (StatusCode::NOT_FOUND, "not_found_error", "model_not_found")
        }
        BackendError::Unavailable(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
            "backend_unavailable",
        ),
        BackendError::Internal(_) => (StatusCode::BAD_GATEWAY, "api_error", "backend_error"),
    }
}

fn parse_body<T: DeserializeOwned>(
    flavor: Flavor,
    body: Result<Bytes, BytesRejection>,
) -> Result<T, Box<Response>> {
    let bytes = body.map_err(|rejection| {
        let status = rejection.status();
        Box::new(if status == StatusCode::PAYLOAD_TOO_LARGE {
            error_response(
                flavor,
                status,
                "invalid_request_error",
                "body_too_large",
                format!("request body exceeds {MAX_BODY_BYTES} bytes"),
            )
        } else {
            error_response(
                flavor,
                status,
                "invalid_request_error",
                "invalid_body",
                rejection.body_text(),
            )
        })
    })?;
    serde_json::from_slice(&bytes).map_err(|err| {
        Box::new(error_response(
            flavor,
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "invalid_json",
            err.to_string(),
        ))
    })
}

fn sse_response<S>(stream: S) -> Response
where
    S: Stream<Item = Result<Bytes, Infallible>> + Send + 'static,
{
    let mut response = Response::new(Body::from_stream(stream));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

fn sse_data(value: &impl serde::Serialize) -> Bytes {
    let json = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
    Bytes::from(format!("data: {json}\n\n"))
}

fn sse_event(event: &MessagesStreamEvent) -> Bytes {
    let json = serde_json::to_string(event).unwrap_or_else(|_| "{}".to_string());
    Bytes::from(format!("event: {}\ndata: {json}\n\n", event.event_name()))
}

async fn admit_and_chat(
    flavor: Flavor,
    gate: &InferenceGate,
    request: ChatCompletionRequest,
) -> Result<(ChatOutput, GatePermit), Box<Response>> {
    let permit = gate
        .admit()
        .await
        .map_err(|rejection| Box::new(gate_rejected(flavor, rejection)))?;
    let output = gate
        .backend()
        .chat(request)
        .await
        .map_err(|err| Box::new(backend_failed(flavor, &err)))?;
    Ok((output, permit))
}

pub(in crate::server) async fn v1_models(State(state): State<Arc<AppState>>) -> Response {
    let Some(gate) = state.inference_gate() else {
        return disabled(Flavor::OpenAi);
    };
    match gate.backend().list_models().await {
        Ok(list) => Json(list).into_response(),
        Err(err) => backend_failed(Flavor::OpenAi, &err),
    }
}

pub(in crate::server) async fn v1_chat_completions(
    State(state): State<Arc<AppState>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let flavor = Flavor::OpenAi;
    let Some(gate) = state.inference_gate() else {
        return disabled(flavor);
    };
    let request: ChatCompletionRequest = match parse_body(flavor, body) {
        Ok(request) => request,
        Err(response) => return *response,
    };
    if let Err(err) = request.validate() {
        return invalid_request(flavor, &err);
    }
    let want_stream = request.stream;
    let (output, permit) = match admit_and_chat(flavor, &gate, request).await {
        Ok(pair) => pair,
        Err(response) => return *response,
    };
    if want_stream {
        return sse_response(openai_sse(into_chunk_stream(output), permit));
    }
    let collected = collect_response(output).await;
    drop(permit);
    match collected {
        Ok(response) => Json(response).into_response(),
        Err(err) => backend_failed(flavor, &err),
    }
}

pub(in crate::server) async fn v1_messages(
    State(state): State<Arc<AppState>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let flavor = Flavor::Anthropic;
    let Some(gate) = state.inference_gate() else {
        return disabled(flavor);
    };
    let request: MessagesRequest = match parse_body(flavor, body) {
        Ok(request) => request,
        Err(response) => return *response,
    };
    if let Err(err) = request.validate() {
        return invalid_request(flavor, &err);
    }
    let want_stream = request.stream;
    let chat = match anthropic_to_chat(request) {
        Ok(chat) => chat,
        Err(message) => {
            return error_response(
                flavor,
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "invalid_request",
                message,
            )
        }
    };
    if let Err(err) = chat.validate() {
        return invalid_request(flavor, &err);
    }
    let (output, permit) = match admit_and_chat(flavor, &gate, chat).await {
        Ok(pair) => pair,
        Err(response) => return *response,
    };
    if want_stream {
        return sse_response(anthropic_sse(into_chunk_stream(output), permit));
    }
    let collected = collect_response(output).await;
    drop(permit);
    match collected.and_then(chat_to_anthropic) {
        Ok(response) => Json(response).into_response(),
        Err(err) => backend_failed(flavor, &err),
    }
}

pub(in crate::server) async fn v1_embeddings(
    State(state): State<Arc<AppState>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let flavor = Flavor::OpenAi;
    let Some(gate) = state.inference_gate() else {
        return disabled(flavor);
    };
    let request: EmbeddingsRequest = match parse_body(flavor, body) {
        Ok(request) => request,
        Err(response) => return *response,
    };
    if let Err(err) = request.validate() {
        return invalid_request(flavor, &err);
    }
    let _permit = match gate.admit().await {
        Ok(permit) => permit,
        Err(rejection) => return gate_rejected(flavor, rejection),
    };
    match gate.backend().embeddings(request).await {
        Ok(response) => Json(response).into_response(),
        Err(err) => backend_failed(flavor, &err),
    }
}

fn into_chunk_stream(output: ChatOutput) -> ChunkStream {
    match output {
        ChatOutput::Stream(stream) => stream,
        ChatOutput::Full(response) => Box::pin(futures::stream::iter(
            full_to_chunks(response).into_iter().map(Ok),
        )),
    }
}

fn full_to_chunks(response: ChatCompletionResponse) -> Vec<ChatCompletionChunk> {
    let ChatCompletionResponse {
        id,
        created,
        model,
        choices,
        usage,
        ..
    } = response;
    let choices = choices
        .into_iter()
        .map(|choice| {
            let tool_calls = choice.message.tool_calls.map(|calls| {
                calls
                    .into_iter()
                    .zip(0u32..)
                    .map(|(call, index)| ToolCallDelta {
                        index,
                        id: Some(call.id),
                        kind: Some(call.kind),
                        function: Some(FunctionCallDelta {
                            name: Some(call.function.name),
                            arguments: Some(call.function.arguments),
                        }),
                    })
                    .collect()
            });
            ChunkChoice {
                index: choice.index,
                delta: ChatDelta {
                    role: Some(ChatRole::Assistant),
                    content: choice.message.content.map(|content| content.as_text()),
                    tool_calls,
                },
                finish_reason: choice.finish_reason,
            }
        })
        .collect();
    vec![ChatCompletionChunk {
        id,
        object: "chat.completion.chunk".to_string(),
        created,
        model,
        choices,
        usage,
    }]
}

#[derive(Default)]
struct PartialCall {
    id: String,
    name: String,
    arguments: String,
}

async fn collect_response(output: ChatOutput) -> Result<ChatCompletionResponse, BackendError> {
    let mut stream = match output {
        ChatOutput::Full(response) => return Ok(response),
        ChatOutput::Stream(stream) => stream,
    };
    let mut head: Option<(String, u64, String)> = None;
    let mut text = String::new();
    let mut calls: BTreeMap<u32, PartialCall> = BTreeMap::new();
    let mut finish_reason = None;
    let mut usage = None;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if head.is_none() {
            head = Some((chunk.id.clone(), chunk.created, chunk.model.clone()));
        }
        if chunk.usage.is_some() {
            usage = chunk.usage;
        }
        for choice in chunk.choices.into_iter().filter(|c| c.index == 0) {
            if let Some(content) = choice.delta.content {
                text.push_str(&content);
            }
            for delta in choice.delta.tool_calls.unwrap_or_default() {
                let call = calls.entry(delta.index).or_default();
                if let Some(id) = delta.id.filter(|id| !id.is_empty()) {
                    call.id = id;
                }
                if let Some(function) = delta.function {
                    if let Some(name) = function.name {
                        call.name.push_str(&name);
                    }
                    if let Some(arguments) = function.arguments {
                        call.arguments.push_str(&arguments);
                    }
                }
            }
            if choice.finish_reason.is_some() {
                finish_reason = choice.finish_reason;
            }
        }
    }
    let (id, created, model) =
        head.ok_or_else(|| BackendError::Internal("backend returned an empty stream".into()))?;
    let tool_calls: Vec<ToolCall> = calls
        .into_values()
        .map(|call| ToolCall {
            id: call.id,
            kind: "function".to_string(),
            function: FunctionCall {
                name: call.name,
                arguments: call.arguments,
            },
        })
        .collect();
    let content = if text.is_empty() && !tool_calls.is_empty() {
        None
    } else {
        Some(MessageContent::Text(text))
    };
    Ok(ChatCompletionResponse {
        id,
        object: "chat.completion".to_string(),
        created,
        model,
        choices: vec![ChatChoice {
            index: 0,
            message: ChatMessage {
                role: ChatRole::Assistant,
                content,
                name: None,
                tool_calls: (!tool_calls.is_empty()).then_some(tool_calls),
                tool_call_id: None,
            },
            finish_reason,
        }],
        usage,
    })
}

fn openai_sse(
    mut chunks: ChunkStream,
    permit: GatePermit,
) -> impl Stream<Item = Result<Bytes, Infallible>> + Send {
    async_stream::stream! {
        let _permit = permit;
        while let Some(chunk) = chunks.next().await {
            match chunk {
                Ok(chunk) => yield Ok(sse_data(&chunk)),
                Err(err) => {
                    let (_, kind, code) = backend_error_class(&err);
                    yield Ok(sse_data(&ErrorBody::new(kind, code, err.to_string())));
                    return;
                }
            }
        }
        yield Ok(Bytes::from_static(b"data: [DONE]\n\n"));
    }
}

const MAX_REPORTED_BLOCK_TYPE_LEN: usize = 64;

fn sanitize_block_type(raw: &str) -> String {
    raw.chars()
        .take(MAX_REPORTED_BLOCK_TYPE_LEN)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '?'
            }
        })
        .collect()
}

fn unsupported_block_error(raw_type: &str) -> String {
    let kind = sanitize_block_type(raw_type);
    format!(
        "content block type \"{kind}\" is not supported by this gateway (text, tool_use and tool_result only)"
    )
}

fn text_of_blocks(blocks: &[ContentBlock], context: &str) -> Result<String, String> {
    let mut parts = Vec::new();
    for block in blocks {
        match block {
            ContentBlock::Text { text } => parts.push(text.as_str()),
            ContentBlock::ToolUse { .. } => {
                return Err(format!(
                    "content block type \"tool_use\" is not supported in {context} (text only)"
                ));
            }
            ContentBlock::ToolResult { .. } => {
                return Err(format!(
                    "content block type \"tool_result\" is not supported in {context} (text only)"
                ));
            }
            ContentBlock::Unsupported { kind } => {
                let kind = sanitize_block_type(kind);
                return Err(format!(
                    "content block type \"{kind}\" is not supported in {context} (text only)"
                ));
            }
        }
    }
    Ok(parts.join("\n"))
}

fn tool_result_message(
    tool_use_id: String,
    content: Option<ToolResultContent>,
    is_error: Option<bool>,
) -> Result<ChatMessage, String> {
    let body = match content {
        None => String::new(),
        Some(ToolResultContent::Text(text)) => text,
        Some(ToolResultContent::Blocks(blocks)) => text_of_blocks(&blocks, "tool_result content")?,
    };
    let body = if is_error == Some(true) {
        format!("Error: {body}")
    } else {
        body
    };
    Ok(ChatMessage {
        role: ChatRole::Tool,
        content: Some(MessageContent::Text(body)),
        name: None,
        tool_calls: None,
        tool_call_id: Some(tool_use_id),
    })
}

fn push_text(buffer: &mut String, text: &str) {
    if !buffer.is_empty() {
        buffer.push('\n');
    }
    buffer.push_str(text);
}

fn translate_message(message: AnthropicMessage, out: &mut Vec<ChatMessage>) -> Result<(), String> {
    let blocks = match message.content {
        AnthropicContent::Text(text) => {
            let role = match message.role {
                AnthropicRole::User => ChatRole::User,
                AnthropicRole::Assistant => ChatRole::Assistant,
            };
            out.push(ChatMessage::text(role, text));
            return Ok(());
        }
        AnthropicContent::Blocks(blocks) => blocks,
    };
    let mut text = String::new();
    let mut calls = Vec::new();
    for block in blocks {
        match (message.role, block) {
            (_, ContentBlock::Text { text: part }) => push_text(&mut text, &part),
            (
                AnthropicRole::User,
                ContentBlock::ToolResult {
                    tool_use_id,
                    content,
                    is_error,
                },
            ) => out.push(tool_result_message(tool_use_id, content, is_error)?),
            (AnthropicRole::Assistant, ContentBlock::ToolUse { id, name, input }) => {
                calls.push(ToolCall {
                    id,
                    kind: "function".to_string(),
                    function: FunctionCall {
                        name,
                        arguments: input.to_string(),
                    },
                });
            }
            (AnthropicRole::User, ContentBlock::ToolUse { .. }) => {
                return Err("tool_use blocks are only valid in assistant messages".to_string())
            }
            (AnthropicRole::Assistant, ContentBlock::ToolResult { .. }) => {
                return Err("tool_result blocks are only valid in user messages".to_string())
            }
            (_, ContentBlock::Unsupported { kind }) => return Err(unsupported_block_error(&kind)),
        }
    }
    match message.role {
        AnthropicRole::User => {
            if !text.is_empty() {
                out.push(ChatMessage::text(ChatRole::User, text));
            }
        }
        AnthropicRole::Assistant => out.push(ChatMessage {
            role: ChatRole::Assistant,
            content: (!text.is_empty() || calls.is_empty()).then_some(MessageContent::Text(text)),
            name: None,
            tool_calls: (!calls.is_empty()).then_some(calls),
            tool_call_id: None,
        }),
    }
    Ok(())
}

fn translate_tool_choice(choice: &Value) -> Result<Value, String> {
    let Some(obj) = choice.as_object() else {
        return Err("tool_choice must be an object".to_string());
    };
    match obj.get("type").and_then(Value::as_str) {
        Some("auto") => Ok(json!("auto")),
        Some("any") => Ok(json!("required")),
        Some("none") => Ok(json!("none")),
        Some("tool") => match obj.get("name").and_then(Value::as_str) {
            Some(name) if !name.trim().is_empty() => {
                Ok(json!({"type": "function", "function": {"name": name}}))
            }
            _ => Err("tool_choice with type \"tool\" requires a non-empty string name".to_string()),
        },
        Some(other) => {
            let kind = sanitize_block_type(other);
            Err(format!("unsupported tool_choice type \"{kind}\""))
        }
        None => Err("tool_choice must have a string type".to_string()),
    }
}

fn anthropic_to_chat(request: MessagesRequest) -> Result<ChatCompletionRequest, String> {
    let mut messages = Vec::with_capacity(request.messages.len() + 1);
    match request.system {
        Some(AnthropicSystem::Text(text)) => {
            messages.push(ChatMessage::text(ChatRole::System, text))
        }
        Some(AnthropicSystem::Blocks(blocks)) => {
            messages.push(ChatMessage::text(
                ChatRole::System,
                text_of_blocks(&blocks, "system")?,
            ));
        }
        None => {}
    }
    for message in request.messages {
        translate_message(message, &mut messages)?;
    }
    let tools = request.tools.map(|tools| {
        tools
            .into_iter()
            .map(|tool| Tool {
                kind: "function".to_string(),
                function: FunctionDef {
                    name: tool.name,
                    description: tool.description,
                    parameters: Some(tool.input_schema),
                },
            })
            .collect()
    });
    let tool_choice = request
        .tool_choice
        .as_ref()
        .map(translate_tool_choice)
        .transpose()?;
    Ok(ChatCompletionRequest {
        model: request.model,
        messages,
        tools,
        tool_choice,
        temperature: request.temperature,
        max_tokens: Some(request.max_tokens),
        stream: request.stream,
        stop: request
            .stop_sequences
            .filter(|stops| !stops.is_empty())
            .map(StopSequences::Many),
    })
}

fn stop_reason(finish_reason: Option<&str>) -> String {
    match finish_reason {
        Some("length") => "max_tokens",
        Some("tool_calls") | Some("function_call") => "tool_use",
        _ => "end_turn",
    }
    .to_string()
}

fn anthropic_usage(usage: Option<Usage>) -> AnthropicUsage {
    usage.map_or_else(AnthropicUsage::default, |usage| AnthropicUsage {
        input_tokens: usage.prompt_tokens,
        output_tokens: usage.completion_tokens,
    })
}

fn chat_to_anthropic(response: ChatCompletionResponse) -> Result<MessagesResponse, BackendError> {
    let choice = response
        .choices
        .into_iter()
        .next()
        .ok_or_else(|| BackendError::Internal("backend returned no choices".into()))?;
    let mut content = Vec::new();
    if let Some(text) = choice.message.content.map(|c| c.as_text()) {
        if !text.is_empty() {
            content.push(ContentBlock::Text { text });
        }
    }
    for call in choice.message.tool_calls.unwrap_or_default() {
        let input = if call.function.arguments.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&call.function.arguments).map_err(|_| {
                BackendError::Internal("backend returned tool arguments that are not JSON".into())
            })?
        };
        content.push(ContentBlock::ToolUse {
            id: call.id,
            name: call.function.name,
            input,
        });
    }
    Ok(MessagesResponse {
        id: format!("msg_{}", response.id),
        kind: "message".to_string(),
        role: AnthropicRole::Assistant,
        content,
        model: response.model,
        stop_reason: Some(stop_reason(choice.finish_reason.as_deref())),
        stop_sequence: None,
        usage: anthropic_usage(response.usage),
    })
}

enum OpenBlock {
    Text {
        index: u32,
    },
    Tool {
        index: u32,
        call_index: u32,
    },
    /// A backend may split a tool call's `id` and `name` across deltas, so the
    /// `content_block_start` that carries them waits for the first arguments
    /// or for the block to close.
    PendingTool {
        call_index: u32,
        id: String,
        name: String,
    },
}

/// Turns OpenAI chunks into the Anthropic event sequence: `message_start`,
/// then per block `content_block_start` / `_delta` / `_stop`, then
/// `message_delta` and `message_stop`.
#[derive(Default)]
struct AnthropicStreamTranslator {
    started: bool,
    next_index: u32,
    open: Option<OpenBlock>,
    finish_reason: Option<String>,
    usage: AnthropicUsage,
}

impl AnthropicStreamTranslator {
    fn close(&mut self, out: &mut Vec<MessagesStreamEvent>) {
        if self.open.is_none() {
            return;
        }
        if let Some(index) = self.start_pending_tool(out) {
            self.open = None;
            out.push(MessagesStreamEvent::ContentBlockStop { index });
        }
    }

    fn start_pending_tool(&mut self, out: &mut Vec<MessagesStreamEvent>) -> Option<u32> {
        match self.open.take()? {
            OpenBlock::PendingTool {
                call_index,
                id,
                name,
            } => {
                let index = self.start_block(
                    out,
                    ContentBlock::ToolUse {
                        id,
                        name,
                        input: json!({}),
                    },
                );
                self.open = Some(OpenBlock::Tool { index, call_index });
                Some(index)
            }
            block @ (OpenBlock::Text { index } | OpenBlock::Tool { index, .. }) => {
                self.open = Some(block);
                Some(index)
            }
        }
    }

    fn open_block(&mut self, out: &mut Vec<MessagesStreamEvent>, block: ContentBlock) -> u32 {
        self.close(out);
        self.start_block(out, block)
    }

    fn start_block(&mut self, out: &mut Vec<MessagesStreamEvent>, block: ContentBlock) -> u32 {
        let index = self.next_index;
        self.next_index = self.next_index.saturating_add(1);
        out.push(MessagesStreamEvent::ContentBlockStart {
            index,
            content_block: block,
        });
        index
    }

    fn push(&mut self, chunk: ChatCompletionChunk) -> Vec<MessagesStreamEvent> {
        let mut out = Vec::new();
        if !self.started {
            self.started = true;
            out.push(MessagesStreamEvent::MessageStart {
                message: MessagesResponse {
                    id: format!("msg_{}", chunk.id),
                    kind: "message".to_string(),
                    role: AnthropicRole::Assistant,
                    content: Vec::new(),
                    model: chunk.model.clone(),
                    stop_reason: None,
                    stop_sequence: None,
                    usage: AnthropicUsage::default(),
                },
            });
        }
        if chunk.usage.is_some() {
            self.usage = anthropic_usage(chunk.usage);
        }
        for choice in chunk.choices.into_iter().filter(|c| c.index == 0) {
            if let Some(text) = choice.delta.content.filter(|t| !t.is_empty()) {
                let index = match self.open {
                    Some(OpenBlock::Text { index }) => index,
                    _ => {
                        let index = self.open_block(
                            &mut out,
                            ContentBlock::Text {
                                text: String::new(),
                            },
                        );
                        self.open = Some(OpenBlock::Text { index });
                        index
                    }
                };
                out.push(MessagesStreamEvent::ContentBlockDelta {
                    index,
                    delta: ContentDelta::TextDelta { text },
                });
            }
            for call in choice.delta.tool_calls.unwrap_or_default() {
                let function = call.function.unwrap_or_default();
                let same_call = matches!(
                    self.open,
                    Some(OpenBlock::Tool { call_index, .. } | OpenBlock::PendingTool { call_index, .. })
                        if call_index == call.index
                );
                if !same_call {
                    self.close(&mut out);
                    self.open = Some(OpenBlock::PendingTool {
                        call_index: call.index,
                        id: String::new(),
                        name: String::new(),
                    });
                }
                if let Some(OpenBlock::PendingTool { id, name, .. }) = &mut self.open {
                    if let Some(part) = call.id.filter(|part| !part.is_empty()) {
                        *id = part;
                    }
                    if let Some(part) = function.name {
                        name.push_str(&part);
                    }
                }
                if let Some(partial_json) = function.arguments.filter(|a| !a.is_empty()) {
                    if let Some(index) = self.start_pending_tool(&mut out) {
                        out.push(MessagesStreamEvent::ContentBlockDelta {
                            index,
                            delta: ContentDelta::InputJsonDelta { partial_json },
                        });
                    }
                }
            }
            if choice.finish_reason.is_some() {
                self.finish_reason = choice.finish_reason;
            }
        }
        out
    }

    fn finish(mut self) -> Vec<MessagesStreamEvent> {
        if !self.started {
            return vec![stream_error_event(&BackendError::Internal(
                "backend returned an empty stream".into(),
            ))];
        }
        let mut out = Vec::new();
        self.close(&mut out);
        out.push(MessagesStreamEvent::MessageDelta {
            delta: MessageDeltaBody {
                stop_reason: Some(stop_reason(self.finish_reason.as_deref())),
                stop_sequence: None,
            },
            usage: self.usage,
        });
        out.push(MessagesStreamEvent::MessageStop);
        out
    }
}

fn stream_error_event(err: &BackendError) -> MessagesStreamEvent {
    let (_, kind, _) = backend_error_class(err);
    MessagesStreamEvent::Error {
        error: AnthropicStreamError {
            kind: kind.to_string(),
            message: err.to_string(),
        },
    }
}

fn anthropic_sse(
    mut chunks: ChunkStream,
    permit: GatePermit,
) -> impl Stream<Item = Result<Bytes, Infallible>> + Send {
    async_stream::stream! {
        let _permit = permit;
        let mut translator = AnthropicStreamTranslator::default();
        while let Some(chunk) = chunks.next().await {
            match chunk {
                Ok(chunk) => {
                    for event in translator.push(chunk) {
                        yield Ok(sse_event(&event));
                    }
                }
                Err(err) => {
                    yield Ok(sse_event(&stream_error_event(&err)));
                    return;
                }
            }
        }
        for event in translator.finish() {
            yield Ok(sse_event(&event));
        }
    }
}

#[cfg(test)]
mod tests;
