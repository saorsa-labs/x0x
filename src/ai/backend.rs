//! The seam between the `/v1` gateway routes and an inference engine, and
//! the bounded-concurrency gate in front of it.
//!
//! A backend serves OpenAI-shaped calls. The `/v1/messages` route
//! translates Anthropic requests to the same calls.
//!
//! Cancellation contract: the gateway drops the future returned by
//! [`InferenceBackend::chat`] or [`InferenceBackend::embeddings`], or the
//! [`ChunkStream`] it yielded, when the client goes away. An implementation
//! must stop the engine work when that happens (for example with a drop
//! guard that aborts the upstream request).

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures::Stream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use x0x_api::ai_openai::{
    ChatCompletionChunk, ChatCompletionRequest, ChatCompletionResponse, EmbeddingsRequest,
    EmbeddingsResponse, ModelList,
};

/// A stream of chat chunks. Dropping it cancels the backend work.
pub type ChunkStream =
    Pin<Box<dyn Stream<Item = Result<ChatCompletionChunk, BackendError>> + Send>>;

/// What [`InferenceBackend::chat`] returns. The gateway converts between
/// the two forms when the client asked for the other one.
pub enum ChatOutput {
    /// The whole answer.
    Full(ChatCompletionResponse),
    /// The answer as incremental chunks.
    Stream(ChunkStream),
}

/// A failure reported by a backend. Messages go to the client, so a
/// backend must not put prompt or completion text in them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BackendError {
    /// The request is not acceptable to the engine.
    #[error("{0}")]
    BadRequest(String),
    /// The model id is unknown.
    #[error("model not found: {0}")]
    ModelNotFound(String),
    /// The engine is not ready or has stopped.
    #[error("{0}")]
    Unavailable(String),
    /// The engine failed.
    #[error("{0}")]
    Internal(String),
}

/// A local inference engine behind the `/v1` gateway.
#[async_trait::async_trait]
pub trait InferenceBackend: Send + Sync + 'static {
    /// Requests the engine can run at the same time. The gate admits this
    /// many; `0` is treated as `1`.
    fn slots(&self) -> usize;

    /// The models the engine serves.
    async fn list_models(&self) -> Result<ModelList, BackendError>;

    /// Run one chat completion. `request.stream` says which form the
    /// client wants; either form is accepted back.
    async fn chat(&self, request: ChatCompletionRequest) -> Result<ChatOutput, BackendError>;

    /// Embed the inputs.
    async fn embeddings(
        &self,
        request: EmbeddingsRequest,
    ) -> Result<EmbeddingsResponse, BackendError>;
}

/// Queue settings of an [`InferenceGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateLimits {
    /// Requests allowed to wait for a slot. One more is refused with 429.
    pub max_queue: usize,
    /// How long a queued request waits for a slot before a 503.
    pub queue_wait: Duration,
}

impl Default for GateLimits {
    fn default() -> Self {
        Self {
            max_queue: 16,
            queue_wait: Duration::from_secs(60),
        }
    }
}

/// Why the gate did not admit a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GateRejection {
    /// All slots are busy and the wait queue is full.
    #[error("inference queue is full")]
    QueueFull,
    /// The request waited `queue_wait` without getting a slot.
    #[error("timed out waiting for an inference slot")]
    QueueTimeout,
}

/// A held inference slot. The slot is released on drop.
#[derive(Debug)]
pub struct GatePermit {
    _slot: OwnedSemaphorePermit,
}

/// A backend plus its concurrency gate: `slots()` requests run, up to
/// `max_queue` more wait, the rest are refused.
pub struct InferenceGate {
    backend: Arc<dyn InferenceBackend>,
    slots: Arc<Semaphore>,
    queue: Arc<Semaphore>,
    queue_wait: Duration,
}

impl std::fmt::Debug for InferenceGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InferenceGate")
            .field("available_slots", &self.slots.available_permits())
            .field("queue_wait", &self.queue_wait)
            .finish_non_exhaustive()
    }
}

impl InferenceGate {
    /// Wrap `backend` with a gate sized by `backend.slots()`.
    pub fn new(backend: Arc<dyn InferenceBackend>, limits: GateLimits) -> Self {
        let slots = backend.slots().max(1);
        Self {
            backend,
            slots: Arc::new(Semaphore::new(slots)),
            queue: Arc::new(Semaphore::new(limits.max_queue)),
            queue_wait: limits.queue_wait,
        }
    }

    /// The wrapped backend.
    pub fn backend(&self) -> &Arc<dyn InferenceBackend> {
        &self.backend
    }

    /// Take a slot, waiting in the bounded queue when all are busy.
    pub async fn admit(&self) -> Result<GatePermit, GateRejection> {
        if let Ok(slot) = Arc::clone(&self.slots).try_acquire_owned() {
            return Ok(GatePermit { _slot: slot });
        }
        let _queued = Arc::clone(&self.queue)
            .try_acquire_owned()
            .map_err(|_| GateRejection::QueueFull)?;
        match tokio::time::timeout(self.queue_wait, Arc::clone(&self.slots).acquire_owned()).await {
            Ok(Ok(slot)) => Ok(GatePermit { _slot: slot }),
            Ok(Err(_)) | Err(_) => Err(GateRejection::QueueTimeout),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Slots(usize);

    #[async_trait::async_trait]
    impl InferenceBackend for Slots {
        fn slots(&self) -> usize {
            self.0
        }
        async fn list_models(&self) -> Result<ModelList, BackendError> {
            Ok(ModelList::new(Vec::new()))
        }
        async fn chat(&self, _: ChatCompletionRequest) -> Result<ChatOutput, BackendError> {
            Err(BackendError::Unavailable("test".into()))
        }
        async fn embeddings(
            &self,
            _: EmbeddingsRequest,
        ) -> Result<EmbeddingsResponse, BackendError> {
            Err(BackendError::Unavailable("test".into()))
        }
    }

    #[tokio::test]
    async fn gate_queues_then_refuses_then_times_out() {
        let gate = Arc::new(InferenceGate::new(
            Arc::new(Slots(1)),
            GateLimits {
                max_queue: 1,
                queue_wait: Duration::from_millis(200),
            },
        ));
        let held = gate.admit().await.unwrap();
        let waiter = tokio::spawn({
            let gate = Arc::clone(&gate);
            async move { gate.admit().await.map(drop) }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(gate.admit().await.unwrap_err(), GateRejection::QueueFull);
        drop(held);
        assert!(waiter.await.unwrap().is_ok());

        let held = gate.admit().await.unwrap();
        assert_eq!(gate.admit().await.unwrap_err(), GateRejection::QueueTimeout);
        drop(held);
    }

    #[tokio::test]
    async fn zero_slots_is_treated_as_one() {
        let gate = InferenceGate::new(Arc::new(Slots(0)), GateLimits::default());
        let held = gate.admit().await.unwrap();
        drop(held);
    }
}
