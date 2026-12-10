use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use axum::body::to_bytes;
use axum::http::Request;
use tower::ServiceExt;
use x0x_api::ai_openai::{
    Embedding, EmbeddingUsage, EmbeddingsResponse, ModelInfo, ModelList, MAX_TOOL_CALLS_PER_MESSAGE,
};

use super::*;
use crate::ai::{GateLimits, InferenceBackend};
use crate::server::routes::named_groups::tests::secure_endpoint_test_state;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    /// Answer in the form the client asked for.
    Normal,
    /// Always answer as a stream.
    AlwaysStream,
    /// Always answer in full, even when the client asked for a stream.
    AlwaysFull,
    /// Send the first chunk, then fail the stream.
    FailMidStream,
    /// Hold every request for `delay`, then answer in full.
    Slow,
    /// Never finish: the future (non-stream) or the stream after one
    /// chunk stays pending until dropped.
    Hang,
}

struct Mock {
    slots: usize,
    behaviour: Behaviour,
    delay: Duration,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    cancelled: Arc<AtomicUsize>,
    requests: StdMutex<Vec<ChatCompletionRequest>>,
}

impl Mock {
    fn new(slots: usize, behaviour: Behaviour) -> Arc<Self> {
        Arc::new(Self {
            slots,
            behaviour,
            delay: Duration::from_millis(300),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            cancelled: Arc::new(AtomicUsize::new(0)),
            requests: StdMutex::new(Vec::new()),
        })
    }
}

/// Counts a cancellation when dropped while still armed.
struct CancelGuard {
    counter: Arc<AtomicUsize>,
    armed: bool,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.counter.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn chunk(delta: ChatDelta, finish: Option<&str>) -> ChatCompletionChunk {
    ChatCompletionChunk {
        id: "cmpl-1".into(),
        object: "chat.completion.chunk".into(),
        created: 1,
        model: "mock-model".into(),
        choices: vec![ChunkChoice {
            index: 0,
            delta,
            finish_reason: finish.map(str::to_string),
        }],
        usage: finish.map(|_| Usage {
            prompt_tokens: 3,
            completion_tokens: 2,
            total_tokens: 5,
        }),
    }
}

fn text_chunks(text: &str) -> Vec<ChatCompletionChunk> {
    let (a, b) = text.split_at(text.len() / 2);
    vec![
        chunk(
            ChatDelta {
                role: Some(ChatRole::Assistant),
                content: Some(a.into()),
                tool_calls: None,
            },
            None,
        ),
        chunk(
            ChatDelta {
                content: Some(b.into()),
                ..ChatDelta::default()
            },
            Some("stop"),
        ),
    ]
}

fn tool_call_chunks() -> Vec<ChatCompletionChunk> {
    vec![
        chunk(
            ChatDelta {
                role: Some(ChatRole::Assistant),
                content: None,
                tool_calls: Some(vec![ToolCallDelta {
                    index: 0,
                    id: Some("call_1".into()),
                    kind: Some("function".into()),
                    function: Some(FunctionCallDelta {
                        name: Some("get_weather".into()),
                        arguments: Some("{\"city\":".into()),
                    }),
                }]),
            },
            None,
        ),
        chunk(
            ChatDelta {
                tool_calls: Some(vec![ToolCallDelta {
                    index: 0,
                    id: None,
                    kind: None,
                    function: Some(FunctionCallDelta {
                        name: None,
                        arguments: Some("\"Oban\"}".into()),
                    }),
                }]),
                ..ChatDelta::default()
            },
            Some("tool_calls"),
        ),
    ]
}

/// Tools and no tool result yet: call `get_weather`. A tool result: echo
/// it. Otherwise: say hello.
fn script(request: &ChatCompletionRequest) -> Vec<ChatCompletionChunk> {
    let last = request.messages.last();
    if let Some(result) = last.filter(|m| m.role == ChatRole::Tool) {
        let text = result
            .content
            .as_ref()
            .map(MessageContent::as_text)
            .unwrap_or_default();
        return text_chunks(&format!("weather is {text}"));
    }
    if request.tools.as_ref().is_some_and(|t| !t.is_empty()) {
        return tool_call_chunks();
    }
    text_chunks("hello there")
}

#[async_trait::async_trait]
impl InferenceBackend for Mock {
    fn slots(&self) -> usize {
        self.slots
    }

    async fn list_models(&self) -> Result<ModelList, BackendError> {
        Ok(ModelList::new(vec![ModelInfo::new("mock-model", "x0x")]))
    }

    async fn chat(&self, request: ChatCompletionRequest) -> Result<ChatOutput, BackendError> {
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(now, Ordering::SeqCst);
        let mut guard = CancelGuard {
            counter: Arc::clone(&self.cancelled),
            armed: true,
        };
        self.requests
            .lock()
            .map_err(|_| BackendError::Internal("poisoned".into()))?
            .push(request.clone());
        let chunks = script(&request);
        let result = match self.behaviour {
            Behaviour::Hang if !request.stream => std::future::pending().await,
            Behaviour::Hang => {
                guard.armed = false;
                let first = chunks.into_iter().next();
                let counter = Arc::clone(&self.cancelled);
                let stream = async_stream::stream! {
                    let _guard = CancelGuard { counter, armed: true };
                    if let Some(first) = first {
                        yield Ok(first);
                    }
                    std::future::pending::<()>().await;
                };
                Ok(ChatOutput::Stream(Box::pin(stream)))
            }
            Behaviour::Slow => {
                tokio::time::sleep(self.delay).await;
                collect_response(ChatOutput::Stream(Box::pin(futures::stream::iter(
                    chunks.into_iter().map(Ok),
                ))))
                .await
                .map(ChatOutput::Full)
            }
            Behaviour::AlwaysFull => collect_response(ChatOutput::Stream(Box::pin(
                futures::stream::iter(chunks.into_iter().map(Ok)),
            )))
            .await
            .map(ChatOutput::Full),
            Behaviour::FailMidStream => {
                let first = chunks.into_iter().next().map(Ok);
                let failure = Err(BackendError::Unavailable("engine exited".into()));
                Ok(ChatOutput::Stream(Box::pin(futures::stream::iter(
                    first.into_iter().chain(std::iter::once(failure)),
                ))))
            }
            Behaviour::AlwaysStream => Ok(ChatOutput::Stream(Box::pin(futures::stream::iter(
                chunks.into_iter().map(Ok),
            )))),
            Behaviour::Normal if request.stream => Ok(ChatOutput::Stream(Box::pin(
                futures::stream::iter(chunks.into_iter().map(Ok)),
            ))),
            Behaviour::Normal => collect_response(ChatOutput::Stream(Box::pin(
                futures::stream::iter(chunks.into_iter().map(Ok)),
            )))
            .await
            .map(ChatOutput::Full),
        };
        guard.armed = false;
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        result
    }

    async fn embeddings(
        &self,
        request: EmbeddingsRequest,
    ) -> Result<EmbeddingsResponse, BackendError> {
        let data = (0..request.input.len() as u32)
            .map(|index| Embedding {
                object: "embedding".into(),
                index,
                embedding: vec![index as f32, 0.5],
            })
            .collect();
        Ok(EmbeddingsResponse {
            object: "list".into(),
            data,
            model: request.model,
            usage: EmbeddingUsage::default(),
        })
    }
}

async fn state_with(
    mock: Option<Arc<Mock>>,
    limits: GateLimits,
) -> (Arc<AppState>, tempfile::TempDir) {
    let (state, dir) = secure_endpoint_test_state().await.expect("state");
    state.set_inference_backend(mock.map(|m| m as Arc<dyn InferenceBackend>), limits);
    (state, dir)
}

fn router(state: &Arc<AppState>) -> axum::Router {
    crate::server::build_api_router(state)
}

fn request(method: &str, path: &str, bearer: Option<&str>, body: Option<Value>) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(bearer) = bearer {
        builder = builder.header("authorization", format!("Bearer {bearer}"));
    }
    let body = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    builder.body(body).expect("request")
}

async fn send(app: &axum::Router, req: Request<Body>) -> (StatusCode, Response) {
    let response = app.clone().oneshot(req).await.expect("response");
    (response.status(), response)
}

async fn json_body(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), 16 << 20)
        .await
        .expect("body");
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}))
}

async fn sse_frames(response: Response) -> Vec<String> {
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream")
    );
    let bytes = to_bytes(response.into_body(), 16 << 20)
        .await
        .expect("body");
    String::from_utf8(bytes.to_vec())
        .expect("utf8")
        .split("\n\n")
        .filter(|frame| !frame.is_empty())
        .map(str::to_string)
        .collect()
}

fn frame_json(frame: &str) -> Value {
    let data = frame
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .expect("data line");
    serde_json::from_str(data).expect("frame json")
}

fn chat_body(stream: bool) -> Value {
    json!({
        "model": "mock-model",
        "stream": stream,
        "messages": [{"role": "user", "content": "hi"}],
        "some_vendor_field": {"ignored": true}
    })
}

async fn issue_rider(state: &Arc<AppState>, scopes: Vec<String>) -> String {
    let mut store = state.rider_tokens.lock().await;
    let (token, _) = store
        .issue(
            "aa".repeat(32),
            Vec::new(),
            None,
            60,
            String::new(),
            None,
            None,
            crate::server::rider_auth::unix_now_secs(),
            scopes,
        )
        .await
        .expect("issue rider");
    token
}

#[tokio::test]
async fn v1_disabled_by_default_answers_503_inference_disabled() {
    let (state, _dir) = state_with(None, GateLimits::default()).await;
    let app = router(&state);
    let token = state.api_token.clone();
    for (method, path) in x0x_api::ai_openai::V1_ROUTES {
        let body = (*method == "POST").then(|| chat_body(false));
        let (status, response) = send(&app, request(method, path, Some(&token), body)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{method} {path}");
        let body = json_body(response).await;
        assert_eq!(body["error"]["code"], "inference_disabled", "{body}");
    }
}

#[tokio::test]
async fn v1_models_and_embeddings_answer_with_backend() {
    let (state, _dir) =
        state_with(Some(Mock::new(1, Behaviour::Normal)), GateLimits::default()).await;
    let app = router(&state);
    let token = state.api_token.clone();
    let (status, response) = send(&app, request("GET", "/v1/models", Some(&token), None)).await;
    assert_eq!(status, StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["object"], "list");
    assert_eq!(body["data"][0]["id"], "mock-model");

    let (status, response) = send(
        &app,
        request(
            "POST",
            "/v1/embeddings",
            Some(&token),
            Some(json!({"model": "mock-model", "input": ["a", "b"]})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["data"].as_array().map(Vec::len), Some(2));
    assert_eq!(body["data"][1]["index"], 1);
}

#[tokio::test]
async fn v1_chat_non_stream_and_stream() {
    for behaviour in [Behaviour::Normal, Behaviour::AlwaysStream] {
        let (state, _dir) = state_with(Some(Mock::new(1, behaviour)), GateLimits::default()).await;
        let app = router(&state);
        let token = state.api_token.clone();

        let (status, response) = send(
            &app,
            request(
                "POST",
                "/v1/chat/completions",
                Some(&token),
                Some(chat_body(false)),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(body["object"], "chat.completion");
        assert_eq!(body["choices"][0]["message"]["role"], "assistant");
        assert_eq!(body["choices"][0]["message"]["content"], "hello there");
        assert_eq!(body["choices"][0]["finish_reason"], "stop");
        assert_eq!(body["usage"]["total_tokens"], 5);

        let (status, response) = send(
            &app,
            request(
                "POST",
                "/v1/chat/completions",
                Some(&token),
                Some(chat_body(true)),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let frames = sse_frames(response).await;
        assert_eq!(frames.last().map(String::as_str), Some("data: [DONE]"));
        let text: String = frames[..frames.len() - 1]
            .iter()
            .map(|f| frame_json(f))
            .inspect(|c| assert_eq!(c["object"], "chat.completion.chunk"))
            .filter_map(|c| {
                c["choices"][0]["delta"]["content"]
                    .as_str()
                    .map(str::to_string)
            })
            .collect();
        assert_eq!(text, "hello there");
    }
}

#[tokio::test]
async fn v1_chat_tool_call_round_trip() {
    let mock = Mock::new(1, Behaviour::Normal);
    let (state, _dir) = state_with(Some(Arc::clone(&mock)), GateLimits::default()).await;
    let app = router(&state);
    let token = state.api_token.clone();
    let tools = json!([{
        "type": "function",
        "function": {
            "name": "get_weather",
            "description": "Weather for a city",
            "parameters": {"type": "object", "properties": {"city": {"type": "string"}}}
        }
    }]);
    let first = json!({
        "model": "mock-model",
        "messages": [{"role": "user", "content": "weather in Oban?"}],
        "tools": tools,
        "tool_choice": "auto"
    });
    let (status, response) = send(
        &app,
        request("POST", "/v1/chat/completions", Some(&token), Some(first)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = json_body(response).await;
    let message = body["choices"][0]["message"].clone();
    assert_eq!(body["choices"][0]["finish_reason"], "tool_calls");
    assert_eq!(message["tool_calls"][0]["id"], "call_1");
    assert_eq!(message["tool_calls"][0]["function"]["name"], "get_weather");
    assert_eq!(
        message["tool_calls"][0]["function"]["arguments"],
        "{\"city\":\"Oban\"}"
    );

    let second = json!({
        "model": "mock-model",
        "messages": [
            {"role": "user", "content": "weather in Oban?"},
            message,
            {"role": "tool", "tool_call_id": "call_1", "content": "sunny"}
        ],
        "tools": tools
    });
    let (status, response) = send(
        &app,
        request("POST", "/v1/chat/completions", Some(&token), Some(second)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["choices"][0]["message"]["content"], "weather is sunny");

    let requests = mock.requests.lock().expect("requests");
    let replayed = &requests[1].messages[1];
    assert_eq!(replayed.role, ChatRole::Assistant);
    assert_eq!(
        replayed
            .tool_calls
            .as_ref()
            .map(|c| c[0].function.name.as_str()),
        Some("get_weather")
    );
    assert_eq!(
        requests[1].messages[2].tool_call_id.as_deref(),
        Some("call_1")
    );
}

#[tokio::test]
async fn v1_messages_translates_tools_and_results() {
    let mock = Mock::new(1, Behaviour::Normal);
    let (state, _dir) = state_with(Some(Arc::clone(&mock)), GateLimits::default()).await;
    let app = router(&state);
    let token = state.api_token.clone();
    let tools = json!([{
        "name": "get_weather",
        "description": "Weather for a city",
        "input_schema": {"type": "object"}
    }]);
    let first = json!({
        "model": "mock-model",
        "max_tokens": 64,
        "system": "be brief",
        "messages": [{"role": "user", "content": "weather in Oban?"}],
        "tools": tools,
        "tool_choice": {"type": "any"}
    });
    let (status, response) = send(
        &app,
        request("POST", "/v1/messages", Some(&token), Some(first)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["type"], "message");
    assert_eq!(body["role"], "assistant");
    assert_eq!(body["stop_reason"], "tool_use");
    assert_eq!(body["content"][0]["type"], "tool_use");
    assert_eq!(body["content"][0]["id"], "call_1");
    assert_eq!(body["content"][0]["input"], json!({"city": "Oban"}));
    assert_eq!(body["usage"]["input_tokens"], 3);

    let second = json!({
        "model": "mock-model",
        "max_tokens": 64,
        "messages": [
            {"role": "user", "content": "weather in Oban?"},
            {"role": "assistant", "content": body["content"]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "call_1", "content": "rain"}
            ]}
        ],
        "tools": tools
    });
    let (status, response) = send(
        &app,
        request("POST", "/v1/messages", Some(&token), Some(second)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(
        body["content"][0],
        json!({"type": "text", "text": "weather is rain"})
    );
    assert_eq!(body["stop_reason"], "end_turn");

    let requests = mock.requests.lock().expect("requests");
    let first = &requests[0];
    assert_eq!(first.messages[0].role, ChatRole::System);
    assert_eq!(first.max_tokens, Some(64));
    assert_eq!(first.tool_choice, Some(json!("required")));
    assert_eq!(
        first.tools.as_ref().map(|t| t[0].function.name.as_str()),
        Some("get_weather")
    );
    let second = &requests[1];
    assert_eq!(
        second.messages[1]
            .tool_calls
            .as_ref()
            .map(|c| c[0].function.arguments.as_str()),
        Some("{\"city\":\"Oban\"}")
    );
    assert_eq!(second.messages[2].role, ChatRole::Tool);
    assert_eq!(second.messages[2].tool_call_id.as_deref(), Some("call_1"));
}

#[tokio::test]
async fn v1_messages_stream_emits_anthropic_events() {
    let (state, _dir) =
        state_with(Some(Mock::new(1, Behaviour::Normal)), GateLimits::default()).await;
    let app = router(&state);
    let token = state.api_token.clone();
    let body = json!({
        "model": "mock-model",
        "max_tokens": 64,
        "stream": true,
        "messages": [{"role": "user", "content": "hi"}]
    });
    let (status, response) = send(
        &app,
        request("POST", "/v1/messages", Some(&token), Some(body)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let frames = sse_frames(response).await;
    let names: Vec<&str> = frames
        .iter()
        .filter_map(|f| f.lines().next()?.strip_prefix("event: "))
        .collect();
    assert_eq!(
        names,
        [
            "message_start",
            "content_block_start",
            "content_block_delta",
            "content_block_delta",
            "content_block_stop",
            "message_delta",
            "message_stop"
        ]
    );
    let text: String = frames
        .iter()
        .map(|f| frame_json(f))
        .filter(|e| e["type"] == "content_block_delta")
        .filter_map(|e| e["delta"]["text"].as_str().map(str::to_string))
        .collect();
    assert_eq!(text, "hello there");
    let delta = frame_json(&frames[5]);
    assert_eq!(delta["delta"]["stop_reason"], "end_turn");
    assert_eq!(delta["usage"]["output_tokens"], 2);

    let tool_stream = json!({
        "model": "mock-model",
        "max_tokens": 64,
        "stream": true,
        "messages": [{"role": "user", "content": "weather?"}],
        "tools": [{"name": "get_weather", "input_schema": {"type": "object"}}]
    });
    let (status, response) = send(
        &app,
        request("POST", "/v1/messages", Some(&token), Some(tool_stream)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events: Vec<Value> = sse_frames(response)
        .await
        .iter()
        .map(|f| frame_json(f))
        .collect();
    assert_eq!(events[1]["content_block"]["type"], "tool_use");
    assert_eq!(events[1]["content_block"]["name"], "get_weather");
    let json_text: String = events
        .iter()
        .filter_map(|e| e["delta"]["partial_json"].as_str().map(str::to_string))
        .collect();
    assert_eq!(json_text, "{\"city\":\"Oban\"}");
    let stop = events
        .iter()
        .find(|e| e["type"] == "message_delta")
        .expect("message_delta");
    assert_eq!(stop["delta"]["stop_reason"], "tool_use");
}

#[tokio::test]
async fn v1_slots_queue_extra_requests_and_refuse_overflow() {
    let mock = Mock::new(2, Behaviour::Slow);
    let (state, _dir) = state_with(
        Some(Arc::clone(&mock)),
        GateLimits {
            max_queue: 4,
            queue_wait: Duration::from_secs(10),
        },
    )
    .await;
    let app = router(&state);
    let token = state.api_token.clone();
    let calls = (0..3).map(|_| {
        send(
            &app,
            request(
                "POST",
                "/v1/chat/completions",
                Some(&token),
                Some(chat_body(false)),
            ),
        )
    });
    let statuses: Vec<StatusCode> = futures::future::join_all(calls)
        .await
        .into_iter()
        .map(|(status, _)| status)
        .collect();
    assert_eq!(statuses, [StatusCode::OK; 3]);
    assert_eq!(mock.max_in_flight.load(Ordering::SeqCst), 2);

    let mock = Mock::new(2, Behaviour::Slow);
    let (state, _dir) = state_with(
        Some(Arc::clone(&mock)),
        GateLimits {
            max_queue: 1,
            queue_wait: Duration::from_secs(10),
        },
    )
    .await;
    let app = router(&state);
    let token = state.api_token.clone();
    let calls = (0..4).map(|_| {
        send(
            &app,
            request(
                "POST",
                "/v1/chat/completions",
                Some(&token),
                Some(chat_body(false)),
            ),
        )
    });
    let mut ok = 0;
    let mut refused = Vec::new();
    for (status, response) in futures::future::join_all(calls).await {
        match status {
            StatusCode::OK => ok += 1,
            StatusCode::TOO_MANY_REQUESTS => refused.push(response),
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!(ok, 3);
    assert_eq!(refused.len(), 1);
    let response = refused.remove(0);
    assert_eq!(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some(RETRY_AFTER_SECS)
    );
    assert_eq!(json_body(response).await["error"]["code"], "queue_full");
}

#[tokio::test]
async fn v1_queue_wait_times_out_with_503() {
    let mock = Mock::new(1, Behaviour::Slow);
    let (state, _dir) = state_with(
        Some(mock),
        GateLimits {
            max_queue: 1,
            queue_wait: Duration::from_millis(50),
        },
    )
    .await;
    let app = router(&state);
    let token = state.api_token.clone();
    let calls = (0..2).map(|_| {
        send(
            &app,
            request(
                "POST",
                "/v1/chat/completions",
                Some(&token),
                Some(chat_body(false)),
            ),
        )
    });
    let mut statuses: Vec<StatusCode> = futures::future::join_all(calls)
        .await
        .into_iter()
        .map(|(status, _)| status)
        .collect();
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::SERVICE_UNAVAILABLE]);
}

#[tokio::test]
async fn v1_auth_owner_rider_scope_and_unauthenticated() {
    let (state, _dir) =
        state_with(Some(Mock::new(1, Behaviour::Normal)), GateLimits::default()).await;
    let app = router(&state);

    let (status, _) = send(&app, request("GET", "/v1/models", None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(
        &app,
        request(
            "POST",
            "/v1/chat/completions",
            Some("not-a-token"),
            Some(chat_body(false)),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let scopeless = issue_rider(&state, Vec::new()).await;
    for (method, path) in x0x_api::ai_openai::V1_ROUTES {
        let body = (*method == "POST").then(|| chat_body(false));
        let (status, response) = send(&app, request(method, path, Some(&scopeless), body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
        let body = json_body(response).await;
        assert_eq!(body["reason"], "missing_scope", "{body}");
        assert!(body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("infer:use"));
    }

    let other_scope = issue_rider(&state, vec!["gui:show".into()]).await;
    let (status, _) = send(&app, request("GET", "/v1/models", Some(&other_scope), None)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let rider = issue_rider(&state, vec!["infer:use".into()]).await;
    let (status, _) = send(&app, request("GET", "/v1/models", Some(&rider), None)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, response) = send(
        &app,
        request(
            "POST",
            "/v1/chat/completions",
            Some(&rider),
            Some(chat_body(false)),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json_body(response).await["choices"][0]["message"]["content"],
        "hello there"
    );
    let (status, _) = send(&app, request("GET", "/status", Some(&rider), None)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "infer:use opens only /v1");

    let session = state.sessions.issue();
    let (status, _) = send(&app, request("GET", "/v1/models", Some(&session), None)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "GUI session tokens remain accepted on /v1"
    );
}

#[tokio::test]
async fn v1_body_limit_is_4_mib_and_bounds_are_checked() {
    let (state, _dir) =
        state_with(Some(Mock::new(1, Behaviour::Normal)), GateLimits::default()).await;
    let app = router(&state);
    let token = state.api_token.clone();

    let two_mib = json!({
        "model": "mock-model",
        "messages": [{"role": "user", "content": "x".repeat(2 * 1024 * 1024)}]
    });
    let (status, _) = send(
        &app,
        request("POST", "/v1/chat/completions", Some(&token), Some(two_mib)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "bodies above the 1 MiB default fit");

    let oversized = json!({
        "model": "mock-model",
        "messages": [{"role": "user", "content": "x".repeat(MAX_BODY_BYTES)}]
    });
    for path in ["/v1/chat/completions", "/v1/messages", "/v1/embeddings"] {
        let (status, response) = send(
            &app,
            request("POST", path, Some(&token), Some(oversized.clone())),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        assert_eq!(json_body(response).await["error"]["code"], "body_too_large");
    }

    let too_many = json!({
        "model": "mock-model",
        "messages": vec![json!({"role": "user", "content": "x"}); 513]
    });
    let (status, response) = send(
        &app,
        request("POST", "/v1/chat/completions", Some(&token), Some(too_many)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(response).await["error"]["code"],
        "invalid_request"
    );

    let (status, response) = send(
        &app,
        request(
            "POST",
            "/v1/messages",
            Some(&token),
            Some(json!({"model": "m"})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["code"], "invalid_json");
}

#[tokio::test]
async fn v1_client_abort_cancels_backend_call() {
    let mock = Mock::new(1, Behaviour::Hang);
    let (state, _dir) = state_with(Some(Arc::clone(&mock)), GateLimits::default()).await;
    let app = router(&state);
    let token = state.api_token.clone();

    let pending = send(
        &app,
        request(
            "POST",
            "/v1/chat/completions",
            Some(&token),
            Some(chat_body(false)),
        ),
    );
    assert!(tokio::time::timeout(Duration::from_millis(200), pending)
        .await
        .is_err());
    assert_eq!(mock.cancelled.load(Ordering::SeqCst), 1);

    let (status, response) = send(
        &app,
        request(
            "POST",
            "/v1/chat/completions",
            Some(&token),
            Some(chat_body(true)),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mut body = response.into_body().into_data_stream();
    let first = body.next().await.expect("first frame").expect("bytes");
    assert!(first.starts_with(b"data: "));
    assert_eq!(mock.cancelled.load(Ordering::SeqCst), 1);
    drop(body);
    assert_eq!(mock.cancelled.load(Ordering::SeqCst), 2);

    let (status, _) = send(&app, request("GET", "/v1/models", Some(&token), None)).await;
    assert_eq!(status, StatusCode::OK);
    let stream_again = send(
        &app,
        request(
            "POST",
            "/v1/chat/completions",
            Some(&token),
            Some(chat_body(true)),
        ),
    );
    let (status, _) = tokio::time::timeout(Duration::from_secs(5), stream_again)
        .await
        .expect("the dropped stream released its slot");
    assert_eq!(status, StatusCode::OK);
}

fn messages_body(stream: bool, messages: Value) -> Value {
    json!({
        "model": "mock-model",
        "max_tokens": 64,
        "stream": stream,
        "messages": messages
    })
}

#[tokio::test]
async fn v1_messages_bounds_the_translated_request() {
    let mock = Mock::new(1, Behaviour::Normal);
    let (state, _dir) = state_with(Some(Arc::clone(&mock)), GateLimits::default()).await;
    let app = router(&state);
    let token = state.api_token.clone();

    let result = json!({"type": "tool_result", "tool_use_id": "call_1", "content": "ok"});
    let one_message_many_results = messages_body(
        false,
        json!([{"role": "user", "content": vec![result.clone(); 5000]}]),
    );
    let results_per_message = vec![result; MAX_TOOL_CALLS_PER_MESSAGE];
    let spread_results = messages_body(
        false,
        Value::Array(vec![
            json!({"role": "user", "content": results_per_message});
            8
        ]),
    );
    let empty_blocks = messages_body(false, json!([{"role": "user", "content": []}]));
    let empty_text = messages_body(
        false,
        json!([{"role": "user", "content": [{"type": "text", "text": ""}]}]),
    );
    for body in [
        one_message_many_results,
        spread_results,
        empty_blocks,
        empty_text,
    ] {
        let (status, response) = send(
            &app,
            request("POST", "/v1/messages", Some(&token), Some(body)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let body = json_body(response).await;
        assert_eq!(body["type"], "error");
        assert_eq!(body["error"]["code"], "invalid_request");
    }
    assert!(mock.requests.lock().expect("requests").is_empty());
}

#[tokio::test]
async fn v1_full_backend_output_streams_when_client_asks() {
    let (state, _dir) = state_with(
        Some(Mock::new(1, Behaviour::AlwaysFull)),
        GateLimits::default(),
    )
    .await;
    let app = router(&state);
    let token = state.api_token.clone();

    let (status, response) = send(
        &app,
        request(
            "POST",
            "/v1/chat/completions",
            Some(&token),
            Some(chat_body(true)),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let frames = sse_frames(response).await;
    assert_eq!(frames.last().map(String::as_str), Some("data: [DONE]"));
    let chunk = frame_json(&frames[0]);
    assert_eq!(chunk["object"], "chat.completion.chunk");
    assert_eq!(chunk["choices"][0]["delta"]["content"], "hello there");
    assert_eq!(chunk["choices"][0]["finish_reason"], "stop");

    let (status, response) = send(
        &app,
        request(
            "POST",
            "/v1/messages",
            Some(&token),
            Some(messages_body(
                true,
                json!([{"role": "user", "content": "hi"}]),
            )),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events: Vec<Value> = sse_frames(response)
        .await
        .iter()
        .map(|f| frame_json(f))
        .collect();
    let types: Vec<&str> = events.iter().filter_map(|e| e["type"].as_str()).collect();
    assert_eq!(
        types,
        [
            "message_start",
            "content_block_start",
            "content_block_delta",
            "content_block_stop",
            "message_delta",
            "message_stop"
        ]
    );
    assert_eq!(events[2]["delta"]["text"], "hello there");
}

#[tokio::test]
async fn v1_mid_stream_backend_error_becomes_an_sse_error_event() {
    let (state, _dir) = state_with(
        Some(Mock::new(1, Behaviour::FailMidStream)),
        GateLimits::default(),
    )
    .await;
    let app = router(&state);
    let token = state.api_token.clone();

    let (status, response) = send(
        &app,
        request(
            "POST",
            "/v1/chat/completions",
            Some(&token),
            Some(chat_body(true)),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let frames = sse_frames(response).await;
    assert_eq!(frames.len(), 2, "one chunk, then the error, and no [DONE]");
    assert_eq!(
        frame_json(&frames[0])["choices"][0]["delta"]["content"],
        "hello"
    );
    let error = frame_json(&frames[1]);
    assert_eq!(error["error"]["code"], "backend_unavailable");
    assert_eq!(error["error"]["type"], "service_unavailable");

    let (status, response) = send(
        &app,
        request(
            "POST",
            "/v1/messages",
            Some(&token),
            Some(messages_body(
                true,
                json!([{"role": "user", "content": "hi"}]),
            )),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let frames = sse_frames(response).await;
    let last = frames.last().expect("frames");
    assert!(last.starts_with("event: error\n"), "{last}");
    let error = frame_json(last);
    assert_eq!(error["type"], "error");
    assert_eq!(error["error"]["type"], "service_unavailable");
    assert!(!frames.iter().any(|f| f.starts_with("event: message_stop")));
}

#[test]
fn anthropic_stream_joins_a_split_tool_name_and_id() {
    let call = |index: u32, id: Option<&str>, name: Option<&str>, arguments: Option<&str>| {
        chunk(
            ChatDelta {
                tool_calls: Some(vec![ToolCallDelta {
                    index,
                    id: id.map(str::to_string),
                    kind: None,
                    function: Some(FunctionCallDelta {
                        name: name.map(str::to_string),
                        arguments: arguments.map(str::to_string),
                    }),
                }]),
                ..ChatDelta::default()
            },
            None,
        )
    };
    let mut translator = AnthropicStreamTranslator::default();
    let mut events = Vec::new();
    events.extend(translator.push(call(0, Some("call_1"), Some("get_"), None)));
    events.extend(translator.push(call(0, Some(""), Some("weather"), Some("{}"))));
    events.extend(translator.push(call(1, Some("call_2"), Some("noop"), None)));
    events.extend(translator.finish());
    let events: Vec<Value> = events
        .iter()
        .map(|e| serde_json::to_value(e).expect("event json"))
        .collect();
    let starts: Vec<&Value> = events
        .iter()
        .filter(|e| e["type"] == "content_block_start")
        .collect();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[0]["content_block"]["id"], "call_1");
    assert_eq!(starts[0]["content_block"]["name"], "get_weather");
    assert_eq!(starts[1]["index"], 1);
    assert_eq!(starts[1]["content_block"]["id"], "call_2");
    assert_eq!(starts[1]["content_block"]["name"], "noop");
    let stops = events
        .iter()
        .filter(|e| e["type"] == "content_block_stop")
        .count();
    assert_eq!(stops, 2);
}

#[tokio::test]
async fn collect_response_keeps_a_tool_call_id_over_an_empty_continuation() {
    let mut chunks = tool_call_chunks();
    if let Some(calls) = chunks[1].choices[0].delta.tool_calls.as_mut() {
        calls[0].id = Some(String::new());
    }
    let output = ChatOutput::Stream(Box::pin(futures::stream::iter(chunks.into_iter().map(Ok))));
    let response = collect_response(output).await.expect("response");
    let calls = response.choices[0]
        .message
        .tool_calls
        .clone()
        .expect("tool calls");
    assert_eq!(calls[0].id, "call_1");
}

#[test]
fn anthropic_empty_stop_sequences_are_dropped() {
    let request: MessagesRequest = serde_json::from_value(json!({
        "model": "mock-model",
        "max_tokens": 8,
        "stop_sequences": [],
        "messages": [{"role": "user", "content": "hi"}]
    }))
    .expect("request");
    assert_eq!(anthropic_to_chat(request).expect("chat").stop, None);
}

#[tokio::test]
async fn v1_messages_tool_choice_maps_valid_values_and_rejects_malformed_with_400() {
    let mock = Mock::new(1, Behaviour::Normal);
    let (state, _dir) = state_with(Some(Arc::clone(&mock)), GateLimits::default()).await;
    let app = router(&state);
    let token = state.api_token.clone();

    let valid_cases = [
        (json!({"type": "auto"}), json!("auto")),
        (json!({"type": "any"}), json!("required")),
        (json!({"type": "none"}), json!("none")),
        (
            json!({"type": "tool", "name": "get_weather"}),
            json!({"type": "function", "function": {"name": "get_weather"}}),
        ),
    ];
    for (input, expected) in &valid_cases {
        let body = json!({
            "model": "mock-model",
            "max_tokens": 32,
            "messages": [{"role": "user", "content": "hi"}],
            "tool_choice": input
        });
        let (status, _) = send(
            &app,
            request("POST", "/v1/messages", Some(&token), Some(body)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "valid tool_choice {input}");
        let recorded = mock.requests.lock().expect("requests");
        assert_eq!(
            recorded.last().and_then(|r| r.tool_choice.as_ref()),
            Some(expected),
            "mapped tool_choice for {input}"
        );
    }

    let valid_count = mock.requests.lock().expect("requests").len();
    assert_eq!(valid_count, valid_cases.len());

    let invalid_cases = [
        json!({"type": "tool"}),
        json!({"type": "tool", "name": ""}),
        json!({"type": "tool", "name": "   "}),
        json!({"type": "tool", "name": 123}),
        json!({"type": "tool", "name": null}),
        json!({"type": "unknown"}),
        json!({}),
        json!({"type": 42}),
        json!("auto"),
        json!(123),
        json!(["auto"]),
        json!(true),
    ];
    for bad in invalid_cases {
        let body = json!({
            "model": "mock-model",
            "max_tokens": 32,
            "messages": [{"role": "user", "content": "hi"}],
            "tool_choice": bad
        });
        let (status, response) = send(
            &app,
            request("POST", "/v1/messages", Some(&token), Some(body)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "malformed tool_choice {bad} must return 400"
        );
        let err = json_body(response).await;
        assert_eq!(err["type"], "error", "{err}");
        assert_eq!(err["error"]["type"], "invalid_request_error", "{err}");
        assert_eq!(err["error"]["code"], "invalid_request", "{err}");
    }

    let long_choice = "x".repeat(120);
    let odd_choice = "bad\"choice\n<x>/é 1_2-3";
    for (raw, expected) in [
        (long_choice.as_str(), "x".repeat(64)),
        (odd_choice, "bad?choice??x????1_2-3".to_string()),
    ] {
        let body = json!({
            "model": "mock-model",
            "max_tokens": 32,
            "messages": [{"role": "user", "content": "hi"}],
            "tool_choice": {"type": raw}
        });
        let (status, response) = send(
            &app,
            request("POST", "/v1/messages", Some(&token), Some(body)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err = json_body(response).await;
        assert_eq!(err["type"], "error", "{err}");
        assert_eq!(err["error"]["type"], "invalid_request_error", "{err}");
        assert_eq!(err["error"]["code"], "invalid_request", "{err}");
        assert_eq!(
            err["error"]["message"].as_str(),
            Some(format!("unsupported tool_choice type \"{expected}\"").as_str())
        );
    }

    assert_eq!(
        mock.requests.lock().expect("requests").len(),
        valid_count,
        "malformed tool_choice requests must never reach the backend"
    );
}

#[tokio::test]
async fn v1_messages_rejects_unsupported_content_blocks_naming_sanitized_type() {
    let mock = Mock::new(1, Behaviour::Normal);
    let (state, _dir) = state_with(Some(Arc::clone(&mock)), GateLimits::default()).await;
    let app = router(&state);
    let token = state.api_token.clone();

    let secret = "TOP_SECRET_PAYLOAD_DO_NOT_ECHO";
    let long_type = "a".repeat(100);
    let long_expected = "a".repeat(64);
    let odd_type = "bad\"type\n<x>/é 1_2-3";
    let odd_expected = "bad?type??x????1_2-3";

    let message_cases = [
        (
            "user",
            json!({"type": "image", "source": {"type": "base64", "data": secret}}),
            "image",
        ),
        (
            "assistant",
            json!({"type": "thinking", "thinking": secret, "signature": "sig"}),
            "thinking",
        ),
        (
            "assistant",
            json!({"type": "redacted_thinking", "data": secret}),
            "redacted_thinking",
        ),
        (
            "user",
            json!({"type": long_type, "secret": secret}),
            long_expected.as_str(),
        ),
        (
            "user",
            json!({"type": odd_type, "secret": secret}),
            odd_expected,
        ),
    ];

    for (role, block, expected_type) in message_cases {
        let body = messages_body(false, json!([{"role": role, "content": [block]}]));
        let (status, response) = send(
            &app,
            request("POST", "/v1/messages", Some(&token), Some(body)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 for {expected_type}"
        );
        let err = json_body(response).await;
        assert_eq!(err["type"], "error", "{err}");
        assert_eq!(err["error"]["type"], "invalid_request_error", "{err}");
        assert_eq!(err["error"]["code"], "invalid_request", "{err}");
        let msg = err["error"]["message"].as_str().expect("message");
        assert_eq!(
            msg,
            format!(
                "content block type \"{expected_type}\" is not supported by this gateway (text, tool_use and tool_result only)"
            )
        );
        assert!(!msg.contains(secret), "message leaked block content: {msg}");
    }

    let nested_cases = [
        (
            json!({"type": "image", "source": {"data": secret}}),
            "image",
        ),
        (json!({"type": "thinking", "thinking": secret}), "thinking"),
        (
            json!({"type": "redacted_thinking", "data": secret}),
            "redacted_thinking",
        ),
        (
            json!({"type": long_type, "secret": secret}),
            long_expected.as_str(),
        ),
        (json!({"type": odd_type, "secret": secret}), odd_expected),
    ];

    for (block, expected_type) in &nested_cases {
        let system_body = json!({
            "model": "mock-model",
            "max_tokens": 32,
            "system": [block],
            "messages": [{"role": "user", "content": "hi"}]
        });
        let (status, response) = send(
            &app,
            request("POST", "/v1/messages", Some(&token), Some(system_body)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err = json_body(response).await;
        assert_eq!(err["type"], "error", "{err}");
        assert_eq!(err["error"]["code"], "invalid_request", "{err}");
        let msg = err["error"]["message"].as_str().expect("message");
        assert_eq!(
            msg,
            format!(
                "content block type \"{expected_type}\" is not supported in system (text only)"
            )
        );
        assert!(!msg.contains(secret), "message leaked block content: {msg}");

        let tool_result_body = messages_body(
            false,
            json!([{
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": "call_1",
                    "content": [block]
                }]
            }]),
        );
        let (status, response) = send(
            &app,
            request("POST", "/v1/messages", Some(&token), Some(tool_result_body)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err = json_body(response).await;
        assert_eq!(err["type"], "error", "{err}");
        assert_eq!(err["error"]["code"], "invalid_request", "{err}");
        let msg = err["error"]["message"].as_str().expect("message");
        assert_eq!(
            msg,
            format!(
                "content block type \"{expected_type}\" is not supported in tool_result content (text only)"
            )
        );
        assert!(!msg.contains(secret), "message leaked block content: {msg}");
    }

    let missing_or_non_string_type_blocks = [
        json!({"secret": secret}),
        json!({"type": 42, "secret": secret}),
        json!({"type": null, "secret": secret}),
        json!({"type": true, "secret": secret}),
    ];
    for block in &missing_or_non_string_type_blocks {
        let requests = [
            messages_body(false, json!([{"role": "user", "content": [block]}])),
            json!({
                "model": "mock-model",
                "max_tokens": 32,
                "system": [block],
                "messages": [{"role": "user", "content": "hi"}]
            }),
            messages_body(
                false,
                json!([{
                    "role": "user",
                    "content": [{
                        "type": "tool_result",
                        "tool_use_id": "call_1",
                        "content": [block]
                    }]
                }]),
            ),
        ];
        for body in requests {
            let (status, response) = send(
                &app,
                request("POST", "/v1/messages", Some(&token), Some(body)),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "block with missing/non-string type must return 400: {block}"
            );
            let err = json_body(response).await;
            assert_eq!(err["type"], "error", "{err}");
            assert_eq!(err["error"]["type"], "invalid_request_error", "{err}");
            assert_eq!(err["error"]["code"], "invalid_json", "{err}");
            let msg = err["error"]["message"].as_str().expect("message");
            assert!(!msg.contains(secret), "message leaked block content: {msg}");
        }
    }

    assert!(
        mock.requests.lock().expect("requests").is_empty(),
        "unsupported or malformed content blocks must never reach the backend"
    );
}
