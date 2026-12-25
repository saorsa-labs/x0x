//! Detached local exec requests: results are kept in memory for the owner to
//! fetch by request id. Nothing here changes the exec wire protocol.

use super::protocol::{ExecRequestId, ExecRunResult};
use super::service::ExecServiceError;
use crate::identity::AgentId;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

/// Detached requests that may run at the same time.
pub const MAX_RUNNING_JOBS: usize = 32;
/// Finished results kept, oldest dropped first.
pub const MAX_FINISHED_JOBS: usize = 256;
/// Output bytes kept across finished results. The newest result is always
/// kept, whatever its size.
pub const MAX_FINISHED_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
/// How long a finished result can be fetched.
pub const FINISHED_JOB_TTL: Duration = Duration::from_secs(60 * 60);

/// Why a detached request could not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExecStartError {
    #[error("argv must not be empty")]
    EmptyArgv,
    #[error("too many detached exec requests are running (limit {MAX_RUNNING_JOBS})")]
    TooManyRunning,
    #[error("the exec service is shutting down")]
    ShuttingDown,
}

/// State of one detached request.
#[derive(Debug, Clone)]
pub enum ExecJobState {
    Running,
    Finished(Arc<Result<ExecRunResult, ExecServiceError>>),
}

/// Snapshot of one detached request.
#[derive(Debug, Clone)]
pub struct ExecJob {
    pub request_id: ExecRequestId,
    pub target: AgentId,
    /// Time since the start while running; the total wall time once finished.
    pub elapsed: Duration,
    pub state: ExecJobState,
}

struct RunningJob {
    target: AgentId,
    started_at: Instant,
    handle: JoinHandle<()>,
}

struct FinishedJob {
    job: ExecJob,
    finished_at: Instant,
    output_bytes: usize,
}

#[derive(Default)]
pub(super) struct ExecJobs {
    running: HashMap<ExecRequestId, RunningJob>,
    finished: std::collections::VecDeque<FinishedJob>,
}

impl ExecJobs {
    pub(super) fn has_capacity(&self) -> bool {
        self.running.len() < MAX_RUNNING_JOBS
    }

    pub(super) fn insert_running(
        &mut self,
        request_id: ExecRequestId,
        target: AgentId,
        started_at: Instant,
        handle: JoinHandle<()>,
    ) {
        self.running.insert(
            request_id,
            RunningJob {
                target,
                started_at,
                handle,
            },
        );
    }

    pub(super) fn finish(
        &mut self,
        request_id: ExecRequestId,
        result: Result<ExecRunResult, ExecServiceError>,
        now: Instant,
    ) -> Option<ExecJob> {
        let running = self.running.remove(&request_id)?;
        let output_bytes = result
            .as_ref()
            .map_or(0, |r| r.stdout.len().saturating_add(r.stderr.len()));
        let job = ExecJob {
            request_id,
            target: running.target,
            elapsed: now.saturating_duration_since(running.started_at),
            state: ExecJobState::Finished(Arc::new(result)),
        };
        self.finished.push_back(FinishedJob {
            job: job.clone(),
            finished_at: now,
            output_bytes,
        });
        self.prune(now);
        Some(job)
    }

    pub(super) fn get(&mut self, request_id: ExecRequestId, now: Instant) -> Option<ExecJob> {
        self.prune(now);
        if let Some(running) = self.running.get(&request_id) {
            return Some(ExecJob {
                request_id,
                target: running.target,
                elapsed: now.saturating_duration_since(running.started_at),
                state: ExecJobState::Running,
            });
        }
        self.finished
            .iter()
            .find(|finished| finished.job.request_id == request_id)
            .map(|finished| finished.job.clone())
    }

    pub(super) fn take_running_handles(&mut self) -> Vec<JoinHandle<()>> {
        self.running.drain().map(|(_, job)| job.handle).collect()
    }

    fn prune(&mut self, now: Instant) {
        while self
            .finished
            .front()
            .is_some_and(|job| now.saturating_duration_since(job.finished_at) >= FINISHED_JOB_TTL)
        {
            self.finished.pop_front();
        }
        let mut bytes: usize = self.finished.iter().map(|job| job.output_bytes).sum();
        while self.finished.len() > MAX_FINISHED_JOBS
            || (self.finished.len() > 1 && bytes > MAX_FINISHED_OUTPUT_BYTES)
        {
            let Some(dropped) = self.finished.pop_front() else {
                break;
            };
            bytes = bytes.saturating_sub(dropped.output_bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u16) -> ExecRequestId {
        let mut bytes = [0; 16];
        bytes[..2].copy_from_slice(&n.to_be_bytes());
        ExecRequestId(bytes)
    }

    fn finish_with_output(jobs: &mut ExecJobs, n: u16, stdout: Vec<u8>, now: Instant) {
        jobs.insert_running(id(n), AgentId([1; 32]), now, tokio::spawn(async {}));
        let result = ExecRunResult {
            request_id: id(n),
            code: Some(0),
            signal: None,
            duration_ms: 1,
            stdout_bytes_total: stdout.len() as u64,
            stdout,
            stderr: Vec::new(),
            stderr_bytes_total: 0,
            truncated: false,
            denial_reason: None,
            warnings: Vec::new(),
        };
        assert!(jobs.finish(id(n), Ok(result), now).is_some());
    }

    #[tokio::test]
    async fn finished_jobs_expire_after_the_ttl() {
        let mut jobs = ExecJobs::default();
        let start = Instant::now();
        finish_with_output(&mut jobs, 1, Vec::new(), start);
        let before = start + FINISHED_JOB_TTL - Duration::from_secs(1);
        assert!(jobs.get(id(1), before).is_some());
        assert!(jobs.get(id(1), start + FINISHED_JOB_TTL).is_none());
    }

    #[tokio::test]
    async fn finished_jobs_are_bounded_by_count() {
        let mut jobs = ExecJobs::default();
        let now = Instant::now();
        let last = MAX_FINISHED_JOBS as u16;
        for n in 0..=last {
            finish_with_output(&mut jobs, n, Vec::new(), now);
        }
        assert!(jobs.get(id(0), now).is_none());
        assert!(jobs.get(id(1), now).is_some());
        assert!(jobs.get(id(last), now).is_some());
    }

    #[tokio::test]
    async fn output_bytes_evict_the_oldest_but_never_the_newest() {
        let mut jobs = ExecJobs::default();
        let now = Instant::now();
        finish_with_output(&mut jobs, 1, vec![0; 16], now);
        finish_with_output(&mut jobs, 2, vec![0; MAX_FINISHED_OUTPUT_BYTES + 1], now);
        assert!(jobs.get(id(1), now).is_none());
        assert!(jobs.get(id(2), now).is_some());
    }
}
