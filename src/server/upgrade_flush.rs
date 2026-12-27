//! The approved local arm-and-flush control plane stays alive while HTTP drains.
//! Unix serves it on `<data_root>/upgrade-flush.sock` (mode 0600). Windows
//! serves the same newline-delimited JSON protocol on a local named pipe
//! whose DACL admits only the pipe owner (#1588); see `pipe_name`.

use super::state::AppState;
use crate::upgrade::{journal, log_flush, shutdown_flush};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{mpsc, Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

#[cfg(unix)]
const SOCKET: &str = "upgrade-flush.sock";
const MAX_REQUEST: usize = 1024 * 1024;
/// Consecutive accept errors the control loop absorbs before it stops:
/// `ACCEPT_RETRIES` × `ACCEPT_BACKOFF`, about 10 s of failures in a row.
const ACCEPT_RETRIES: u32 = 100;
/// Pause after one failed accept, before the control loop tries again.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

pub(super) struct FlushOwner {
    _registration: shutdown_flush::Registration,
    complete: mpsc::SyncSender<io::Result<()>>,
    control: tokio::task::JoinHandle<()>,
    #[cfg(unix)]
    socket: PathBuf,
    /// Process exit after a completed socket flush or a started failure.
    /// Tests capture the carried status instead of ending the test process.
    exit: Arc<dyn Fn(i32) + Send + Sync>,
    /// Set (with a stored permit) by the control loop after a started flush
    /// failed and its recovery finished; `finish` exits EX_TEMPFAIL on it.
    flush_failed: Arc<tokio::sync::Notify>,
    logs: Option<log_flush::FlushCallback>,
}

/// Result of an arm-and-flush request. `FlushFailed` means the
/// acknowledged flush started in this process and then failed or overran:
/// the daemon is stopped behind the hook, recovery has been attempted,
/// and the process must exit EX_TEMPFAIL (engineer ruling
/// 23 Oct 2026) so the service manager restarts the old version.
#[derive(Debug)]
enum ArmFailure {
    /// Refused before any flush started; the daemon keeps serving.
    Refused(io::Error),
    /// The started flush failed; recovery ran inside `arm`.
    FlushFailed(shutdown_flush::FlushFailure),
}
impl ArmFailure {
    #[cfg(test)]
    fn kind(&self) -> io::ErrorKind {
        match self {
            ArmFailure::Refused(error) => error.kind(),
            ArmFailure::FlushFailed(failure) => failure.kind(),
        }
    }
}

impl std::fmt::Display for ArmFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ArmFailure::Refused(error) => error.fmt(formatter),
            ArmFailure::FlushFailed(failure) => failure.fmt(formatter),
        }
    }
}

impl Drop for FlushOwner {
    fn drop(&mut self) {
        self.control.abort();
        #[cfg(unix)]
        let _ = std::fs::remove_file(&self.socket);
    }
}

impl FlushOwner {
    pub(super) fn start(
        state: &Arc<AppState>,
        data_root: &Path,
        identity_root: &Path,
        exit: Arc<dyn Fn(i32) + Send + Sync>,
    ) -> io::Result<Self> {
        // An unreadable suspend-inclusive clock (for example a missing
        // Windows `BootId`) disables supervised apply here, at startup,
        // instead of at the first arm.
        shutdown_flush::boot_identity()?;
        let root = data_root.canonicalize()?;
        let identity_root = identity_root.canonicalize()?;
        let roots = vec![root.clone(), identity_root.clone()];
        #[cfg(unix)]
        let socket = root.join(SOCKET);
        #[cfg(unix)]
        let listener = {
            use std::os::unix::fs::{FileTypeExt, PermissionsExt};
            match std::fs::symlink_metadata(&socket) {
                Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(&socket)?,
                Ok(_) => return Err(io::Error::other("upgrade control path is not a socket")),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            // Restrict this path before accepting requests. Authentication
            // still checks the API token for a connection queued between bind
            // and chmod. Do not change the process-wide umask while other
            // threads create files.
            let listener = tokio::net::UnixListener::bind(&socket)?;
            std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
            listener
        };
        // The owner-only DACL applies from the first instance, before any
        // client can connect; the API token is still checked per request.
        #[cfg(windows)]
        let mut listener = windows_pipe::PipeListener::bind(&pipe_name(&root))?;
        let logs = log_flush::capture(&tracing::dispatcher::get_default(Clone::clone))?;
        let hook_logs = Arc::clone(&logs);
        let stop = super::routes::daemon_shutdown_hook(&state.shutdown_notify, &state.shutdown_tx);
        let (complete, receive) = mpsc::sync_channel(1);
        let receive = Mutex::new(receive);
        let preflight_roots = roots.clone();
        let registration = shutdown_flush::register_with_preflight(
            root.clone(),
            Arc::new(move |deadline, stopped| {
                // The deadline decision and stop marker share the waiter's
                // cancellation lock. A timed-out refusal cannot stop later.
                deadline.commit_stop(stopped)?;
                stop();
                {
                    let receive = receive
                        .lock()
                        .map_err(|_| io::Error::other("shutdown acknowledgement poisoned"))?;
                    wait_shutdown(&receive, &deadline)?;
                }
                for root in &roots {
                    sync_tree(root, &deadline)?;
                }
                deadline.check()?;
                deadline.set_phase(shutdown_flush::FlushPhase::FlushLogs);
                flush_logs(&hook_logs, &deadline)
            }),
            Arc::new(move || scan_flush_state(&preflight_roots)),
        )?;
        let state = Arc::new(ControlContext {
            api_token: state.api_token.clone(),
            api_address: state.api_address,
            identity_root,
            health_snapshot: Arc::clone(&state.health_snapshot),
        });
        let flush_failed = Arc::new(tokio::sync::Notify::new());
        let failure_signal = Arc::clone(&flush_failed);
        let control_exit = Arc::clone(&exit);
        let control_logs = Arc::clone(&logs);
        let control = tokio::spawn(async move {
            let mut accept_failures = 0_u32;
            loop {
                #[cfg(unix)]
                let accepted = listener.accept().await.map(|(stream, _)| stream);
                #[cfg(windows)]
                let accepted = listener.accept().await;
                let mut stream = match accepted {
                    Ok(stream) => {
                        accept_failures = 0;
                        stream
                    }
                    // A transient accept error (for example EMFILE, or a
                    // pipe client that closed before connect) must not end
                    // the control plane until restart.
                    Err(error) => {
                        accept_failures += 1;
                        if accept_failures >= ACCEPT_RETRIES {
                            tracing::error!(%error, "upgrade control accept keeps failing; stopping");
                            break;
                        }
                        tracing::warn!(%error, "upgrade control accept failed; retrying");
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                        continue;
                    }
                };
                let response = serve_request(&mut stream, &state, &root).await;
                let started_flush_failed = matches!(response, Err(ArmFailure::FlushFailed(_)));
                let success_exit = response.as_ref().ok().map(|armed| armed.exit_code);
                if let Some(code) = success_exit {
                    // The live receipt proves the barriers completed. End the
                    // old participant after the existing bounded reply attempt,
                    // even if the requester disconnected or `finish` is parked.
                    // Do not log or wait for another shutdown notification after
                    // the acknowledged log barrier. The frozen owner retains
                    // restart/reap/start authority; this only ends this process.
                    // A transactional arm without an established restart-capable
                    // owner is refused at admission and never reaches this
                    // exit (#1670).
                    (control_exit)(code);
                }
                // Only after the reply is written does the failed flush end
                // this process. `arm` completed its recovery (the hold, the
                // restore, the journal archive), so the daemon behind the
                // hook is stopped with no API and no network. Exit
                // EX_TEMPFAIL from the control loop itself (issue #1595,
                // Claude #1566 finding 1): waiting for the shutdown tail to
                // reach `finish` would park that stopped daemon forever if
                // the Agent shutdown hangs, the exact state the 23 Oct 2026
                // ruling forbids. The stored permit still lets an already
                // parked `finish` exit first; either path ends the process.
                if started_flush_failed {
                    failure_signal.notify_one();
                    tracing::error!(
                        exit_code = crate::upgrade::restart::flush_failure_exit_code(),
                        "acknowledged shutdown flush failed; exiting EX_TEMPFAIL \
                         for a service-manager restart on the previous binary"
                    );
                    log_flush::flush_before_exit(Some(&control_logs));
                    (control_exit)(crate::upgrade::restart::flush_failure_exit_code());
                }
            }
        });
        Ok(Self {
            _registration: registration,
            complete,
            control,
            #[cfg(unix)]
            socket,
            exit,
            flush_failed,
            logs: Some(logs),
        })
    }

    pub(super) async fn finish(
        &self,
        result: &anyhow::Result<()>,
        producers_finished: bool,
        cancel: &tokio_util::sync::CancellationToken,
    ) {
        if self._registration.seal_admission() {
            let result = result
                .as_ref()
                .map(|_| ())
                .map_err(|error| io::Error::other(error.to_string()));
            let result = result.and_then(|()| {
                if producers_finished {
                    Ok(())
                } else {
                    // The shared marker names a transient started-flush cause
                    // that draws the bounded retry budget instead of an
                    // immediate hold (issue #1595).
                    Err(io::Error::other(shutdown_flush::PRODUCERS_UNFINISHED))
                }
            });
            let _ = self.complete.try_send(result);
            // An unused replacement releases an ordinary shutdown that yielded
            // to it. A started receipt keeps recovery custody after failure;
            // only its owner or explicit cancellation may end that wait.
            tokio::select! {
                _ = cancel.cancelled() => {},
                _ = self._registration.wait_for_unused_release() => {},
                _ = self.flush_failed.notified() => {
                    // Engineer ruling 23 Oct 2026: a started flush that
                    // failed or overran must not leave this daemon running
                    // with no API and no network. Recovery already attempted
                    // the restore and marked the upgrade failed;
                    // exit EX_TEMPFAIL so the service manager restarts the
                    // daemon on the old version.
                    tracing::error!(
                        exit_code = crate::upgrade::restart::flush_failure_exit_code(),
                        "acknowledged shutdown flush failed; exiting EX_TEMPFAIL \
                         for a service-manager restart on the previous binary"
                    );
                    log_flush::flush_before_exit(self.logs.as_ref());
                    (self.exit)(crate::upgrade::restart::flush_failure_exit_code());
                },
            }
        }
    }
}

struct ControlContext {
    api_token: String,
    api_address: std::net::SocketAddr,
    identity_root: PathBuf,
    /// The live peer counts; the handoff records the send-ready count
    /// (D193, #1377).
    health_snapshot: Arc<super::routes::status::HealthSnapshot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    token: String,
    transaction_id: String,
    generation: u64,
    instance_id: String,
    plan: journal::FrozenPlan,
}

/// An authenticated arm request that matched the frozen transaction.
struct AdmittedArm {
    plan: journal::FrozenPlan,
    binding: shutdown_flush::Binding,
    handoff: journal::M2HandoffRecord,
    /// `(target, backup)` for exactly the artifacts the transaction swapped.
    /// Recovery verifies every backup before starting the restore.
    restore_set: Vec<(PathBuf, PathBuf)>,
    journal: Box<journal::JournalRecord>,
    /// Completion status from this participant's frozen restart owner.
    exit_code: i32,
}

/// Only the live acknowledgement creates successful completion authority.
/// The socket still serializes the receipt alone; this status stays local.
#[derive(Debug)]
struct ArmedFlush {
    receipt: shutdown_flush::Receipt,
    exit_code: i32,
}

/// Serve one request on an accepted control stream (Unix socket or Windows
/// pipe): a bounded read of one line, `arm`, then one bounded reply. The
/// caller acts on the result after the reply attempt.
async fn serve_request<S>(
    stream: &mut S,
    state: &Arc<ControlContext>,
    root: &Path,
) -> Result<ArmedFlush, ArmFailure>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut bytes = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), async {
        let mut reader = tokio::io::BufReader::new(&mut *stream);
        tokio::io::AsyncReadExt::take(&mut reader, (MAX_REQUEST + 1) as u64)
            .read_until(b'\n', &mut bytes)
            .await
    })
    .await;
    let response = if matches!(read, Ok(Ok(_))) && bytes.len() <= MAX_REQUEST {
        let state = Arc::clone(state);
        let root = root.to_path_buf();
        tokio::task::spawn_blocking(move || arm(&state, &root, &bytes))
            .await
            .map_err(|error| ArmFailure::Refused(io::Error::other(error)))
            .and_then(|result| result)
    } else {
        Err(ArmFailure::Refused(io::Error::other(
            "invalid or incomplete arm-and-flush request",
        )))
    };
    let value = match &response {
        Ok(armed) => serde_json::json!({"receipt": armed.receipt}),
        Err(error) => serde_json::json!({"error": error.to_string()}),
    };
    if let Ok(mut bytes) = serde_json::to_vec(&value) {
        bytes.push(b'\n');
        let _ = tokio::time::timeout(Duration::from_secs(1), stream.write_all(&bytes)).await;
    }
    response
}

fn admit(state: &ControlContext, root: &Path, bytes: &[u8]) -> io::Result<AdmittedArm> {
    let request: Request = serde_json::from_slice(bytes)?;
    if !bool::from(
        Sha256::digest(request.token.as_bytes()).ct_eq(&Sha256::digest(state.api_token.as_bytes())),
    ) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid control credential",
        ));
    }
    let journal::RecordRead::Journal(record) = journal::read_boot_records(root).journal else {
        return Err(io::Error::other("no prepared host transaction"));
    };
    if record.transaction_id != request.transaction_id
        || record.generation != request.generation
        || !matches!(
            record.phase,
            journal::Phase::SwappedCli | journal::Phase::HandoffArmed
        )
        || serde_json::to_vec(&record.plan)? != serde_json::to_vec(&request.plan)?
    {
        return Err(io::Error::other(
            "arm request does not match the frozen transaction",
        ));
    }
    let participant = request
        .plan
        .participants
        .iter()
        .find(|p| p.instance_id == request.instance_id)
        .ok_or_else(|| io::Error::other("participant absent from frozen plan"))?;
    if participant.data_root.canonicalize()? != root
        || participant.identity_root.canonicalize()? != state.identity_root
        || !participant.was_running
        || participant.process_start != Some(process_start()?)
        || participant.old_pid != Some(std::process::id())
        || participant.boot_id != shutdown_flush::boot_identity()?
        || participant.executable != current_executable()?
    {
        return Err(io::Error::other(
            "arm request names a different old participant",
        ));
    }
    let exit_code = match participant.restart.mode {
        journal::RestartOwner::SupervisedExit => participant
            .restart
            .supervised_exit_code
            .unwrap_or_else(crate::upgrade::restart::supervised_exit_code),
        // The participant stops cleanly only for an established external
        // handoff owner that can reap it and start the candidate. No owner
        // can be established yet (#1670), so refuse before the shutdown;
        // the daemon keeps serving. This path neither requests a supervisor
        // restart nor starts a helper/candidate.
        journal::RestartOwner::TransactionalHandoff => {
            crate::upgrade::restart::transactional_flush_owner(&participant.restart)
                .map_err(|reason| io::Error::new(io::ErrorKind::Unsupported, reason))?;
            0
        }
        journal::RestartOwner::LauncherChild => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "launcher-child handoff ownership is not implemented",
            ));
        }
    };
    let started_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or_default();
    let legacy = serde_json::json!({
        "from_version": request.plan.previous_version, "to_version": request.plan.candidate_version,
        "target_path": request.plan.daemon.target_path, "backup_path": request.plan.daemon.backup_path,
        "argv": participant.argv, "cwd": participant.cwd, "env": participant.env,
        "old_pid": participant.old_pid, "api_addr": state.api_address.to_string(), "started_at": started_at,
        "mode": participant.restart.mode, "launchd_verified": participant.restart.launchd_verified,
        "systemd_verified": participant.restart.systemd_verified,
        // D193 (#1377): the candidate needs peer continuity only when this
        // OLD instance had a send-ready peer.
        journal::HANDOFF_SEND_READY_PEERS: state.health_snapshot.load().1,
    });
    let handoff = journal::M2HandoffRecord {
        schema_version: journal::SCHEMA_VERSION,
        record_kind: "handoff".into(),
        transaction_id: request.transaction_id.clone(),
        generation: request.generation,
        instance_id: request.instance_id.clone(),
        legacy: serde_json::from_value(legacy)?,
    };
    let plan = request.plan.clone();
    // A14 (#2074 review): the arming caller releases the host lock before
    // it arms. A held lock is refused here, before this call owns
    // anything, because the refusal restore below could not take it.
    #[cfg(unix)]
    crate::upgrade::prepare::HostLock::acquire_within(&plan, Duration::ZERO).map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "the host lock is held: release it before arming",
            )
        } else {
            error
        }
    })?;
    let binding = shutdown_flush::Binding::new(
        request.transaction_id,
        request.generation,
        &(request.instance_id, request.plan),
    )?;
    let restore_set = [
        (record.daemon_progress.swapped, &plan.daemon),
        (record.cli_progress.swapped, &plan.cli),
    ]
    .into_iter()
    .filter(|(swapped, _)| *swapped)
    .map(|(_, artifact)| (artifact.target_path.clone(), artifact.backup_path.clone()))
    .collect();
    Ok(AdmittedArm {
        plan,
        binding,
        handoff,
        restore_set,
        journal: record,
        exit_code,
    })
}

#[derive(Default)]
struct ArmPreparation {
    cancelled: bool,
    wrote_handoff: bool,
}

fn arm(state: &ControlContext, root: &Path, bytes: &[u8]) -> Result<ArmedFlush, ArmFailure> {
    let admitted = match admit(state, root, bytes) {
        Ok(admitted) => admitted,
        Err(error) => return Err(ArmFailure::Refused(error)),
    };
    // Retain the reservation through refusal recovery. A competing socket
    // arm or auto-apply cannot see the restored bytes with the old journal.
    let reservation = shutdown_flush::reserve(root).map_err(ArmFailure::Refused)?;
    reservation.activate().map_err(ArmFailure::Refused)?;
    // Admission may have changed since authentication read the journal.
    let current = admit(state, root, bytes).map_err(ArmFailure::Refused)?;
    if serde_json::to_vec(&current.journal)
        .map_err(io::Error::from)
        .map_err(ArmFailure::Refused)?
        != serde_json::to_vec(&admitted.journal)
            .map_err(io::Error::from)
            .map_err(ArmFailure::Refused)?
    {
        return Err(ArmFailure::Refused(io::Error::other(
            "host transaction changed before admission",
        )));
    }
    let AdmittedArm {
        plan,
        binding,
        handoff,
        restore_set,
        journal,
        exit_code,
    } = current;
    let handoff_path = root.join(journal::HANDOFF_FILE_NAME);
    // Serialize a late prepare with refusal cleanup, including a timed-out
    // worker. A cancelled prepare can never leave a handoff after cleanup.
    let preparation = Arc::new(Mutex::new(ArmPreparation::default()));
    let worker_preparation = Arc::clone(&preparation);
    let worker_handoff = handoff.clone();
    let flush = shutdown_flush::acknowledge_reserved(
        root,
        binding,
        move || {
            let mut state = worker_preparation
                .lock()
                .map_err(|_| io::Error::other("arm preparation poisoned"))?;
            if state.cancelled {
                return Err(io::Error::other("arm preparation cancelled"));
            }
            match std::fs::symlink_metadata(&handoff_path) {
                Ok(_) => return Err(io::Error::other("handoff already exists")),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            // A failed final directory sync can still leave the written record.
            state.wrote_handoff = true;
            journal::write_record(&handoff_path, &worker_handoff)
        },
        &reservation,
    );
    match flush {
        Ok(receipt) => Ok(ArmedFlush { receipt, exit_code }),
        Err(shutdown_flush::FlushFailure::NotOwned(error)) => Err(ArmFailure::Refused(error)),
        Err(failure @ shutdown_flush::FlushFailure::Started(_)) => {
            // The flush started and the daemon stopped behind the hook. Hold
            // the failed release first — or spend one of the bounded transient
            // retries (engineer ruling, 23 Oct 2026; issues #1595, #2326) — so
            // the restart this exit creates cannot re-apply a release that
            // fails deterministically, then restore every binary the
            // transaction swapped and leave the EX_TEMPFAIL exit to the
            // control loop after its reply.
            let held = shutdown_flush::hold_or_retry_started_failure(
                root,
                &plan.candidate_version,
                &failure,
            );
            let recovery_complete = match restore_arm(
                root,
                *journal,
                &handoff,
                true,
                &restore_set,
                journal::Cause {
                    class: journal::CauseClass::Failed,
                    reason: format!("shutdown flush failure: {failure}"),
                },
            ) {
                Ok(()) => true,
                Err(error) => {
                    tracing::error!(
                        %error,
                        restore_set = ?restore_set
                            .iter()
                            .map(|(target, _)| target.display().to_string())
                            .collect::<Vec<_>>(),
                        "cannot resolve the failed arm; active records retained, manual recovery applies"
                    );
                    false
                }
            };
            tracing::error!(
                error = %failure,
                installed_bytes = true,
                recovery_complete,
                held,
                restart = "not_started",
                recovery = "exited_tempfail",
                "acknowledged shutdown flush failed after the daemon stopped; \
                 release {} {} and the process exits EX_TEMPFAIL",
                plan.candidate_version,
                if held { "is held" } else { "will be retried" }
            );
            Err(ArmFailure::FlushFailed(failure))
        }
        Err(shutdown_flush::FlushFailure::Refused(error)) => {
            let recovery = (|| {
                let mut state = preparation
                    .lock()
                    .map_err(|_| io::Error::other("arm preparation poisoned"))?;
                state.cancelled = true;
                restore_arm(
                    root,
                    *journal,
                    &handoff,
                    state.wrote_handoff,
                    &restore_set,
                    journal::Cause {
                        class: journal::CauseClass::Interrupted,
                        reason: error.to_string(),
                    },
                )
            })();
            if let Err(recovery_error) = recovery {
                tracing::error!(%error, %recovery_error,
                    "owned arm refused; recovery incomplete, active records retained for manual recovery");
            } else {
                tracing::warn!(%error,
                    "owned arm refused; swapped bytes restored, journal archived, daemon keeps serving");
            }
            Err(ArmFailure::Refused(error))
        }
    }
}

/// How long the arm handler's restore waits for the host lock. This does
/// not fit inside the launcher's 30 s reply timeout
/// (`launcher::control::flush_and_reap`): a refused arm can reply after the
/// flush `LIMIT` (30 s), the worker join (`WORKER_JOIN_BOUND`, 2 s) and this
/// wait, about 37 s. A launcher that times out stops and reaps this daemon,
/// and its recovery, which takes the host lock, restores the pair.
#[cfg(unix)]
const RESTORE_LOCK_WAIT: Duration = Duration::from_secs(5);

/// This call owns admission until recovery finishes. Mark rollback before
/// touching installed bytes, so a partial restore can never admit a retry.
fn restore_arm(
    root: &Path,
    mut record: journal::JournalRecord,
    handoff: &journal::M2HandoffRecord,
    wrote_handoff: bool,
    restore_set: &[(PathBuf, PathBuf)],
    cause: journal::Cause,
) -> io::Result<()> {
    let journal_path = root.join(journal::JOURNAL_FILE_NAME);
    // The journal writes and the binary restore below are transaction
    // changes, so they run under the host lock (#2065 review). The arming
    // caller has released it (A14; `admit` refuses otherwise), but another
    // holder may have it, so the wait is bounded: past it, nothing is
    // changed and the launcher's recovery (which takes the lock) restores
    // the pair.
    #[cfg(unix)]
    let _host_lock =
        crate::upgrade::prepare::HostLock::acquire_within(&record.plan, RESTORE_LOCK_WAIT)?;
    let journal::RecordRead::Journal(current) = journal::read_boot_records(root).journal else {
        return Err(io::Error::other("arm recovery journal unavailable"));
    };
    if serde_json::to_vec(&current)? != serde_json::to_vec(&record)? {
        return Err(io::Error::other("arm recovery journal changed"));
    }
    record.sequence = record
        .sequence
        .checked_add(1)
        .ok_or_else(|| io::Error::other("journal sequence exhausted"))?;
    record.phase = journal::Phase::RollingBack;
    let archive_kind = match cause.class {
        journal::CauseClass::Failed => "failed",
        journal::CauseClass::Interrupted => "refused",
    };
    record.cause = Some(cause);
    journal::write_record(&journal_path, &record)?;
    crate::upgrade::restore_swapped_binaries(restore_set).map_err(io::Error::other)?;
    for progress in [&mut record.daemon_progress, &mut record.cli_progress] {
        if progress.swapped {
            progress.swapped = false;
            progress.restored = true;
            // No hash was observed by the rename-based restore.
            progress.observed_sha256 = None;
        }
    }
    record.sequence = record
        .sequence
        .checked_add(1)
        .ok_or_else(|| io::Error::other("journal sequence exhausted"))?;
    record.phase = journal::Phase::Restored;
    journal::write_record(&journal_path, &record)?;
    if wrote_handoff {
        match journal::read_boot_records(root).handoff {
            journal::RecordRead::Missing => {}
            journal::RecordRead::Handoff(current)
                if serde_json::to_vec(&current)? == serde_json::to_vec(handoff)? =>
            {
                std::fs::remove_file(root.join(journal::HANDOFF_FILE_NAME))?;
                journal::open_for_sync(root, true)?.sync_all()?;
            }
            _ => return Err(io::Error::other("arm recovery handoff changed; preserved")),
        }
    }
    // Keep the resolved evidence without weakening blocks_apply's rule for
    // active M2 journals. A replay has no active swapped plan to acknowledge.
    let archive = root.join(format!(
        "upgrade-{archive_kind}-{}.json",
        uuid::Uuid::new_v4()
    ));
    std::fs::rename(&journal_path, &archive)?;
    journal::open_for_sync(root, true)?.sync_all()
}

/// Run the log barrier. A line that the bounded stdout queue dropped, at any
/// time since the previous barrier, is not durable state and must not hold a
/// release (#2895). Every other barrier failure stays fatal.
fn flush_logs(
    logs: &log_flush::FlushCallback,
    deadline: &shutdown_flush::Deadline,
) -> io::Result<()> {
    let barrier_lost_a_write = || match log_flush::flush_captured(logs, deadline.instant()) {
        Ok(()) => Ok(false),
        Err(error) if log_flush::is_lost_write(&error) => Ok(true),
        Err(error) => {
            if error.kind() == io::ErrorKind::TimedOut {
                deadline.check()?;
            }
            Err(error)
        }
    };
    if barrier_lost_a_write()? {
        tracing::warn!(
            "log lines were dropped before the shutdown flush; the upgrade continues \
             because dropped log lines are not durable state"
        );
        // The process exits next, so the warning needs its own barrier.
        barrier_lost_a_write()?;
    }
    Ok(())
}

fn wait_shutdown(
    receive: &mpsc::Receiver<io::Result<()>>,
    deadline: &shutdown_flush::Deadline,
) -> io::Result<()> {
    wait_shutdown_with(receive, deadline, &mut mpsc::Receiver::recv_timeout)
}

fn wait_shutdown_with(
    receive: &mpsc::Receiver<io::Result<()>>,
    deadline: &shutdown_flush::Deadline,
    recv: &mut impl FnMut(
        &mpsc::Receiver<io::Result<()>>,
        Duration,
    ) -> Result<io::Result<()>, mpsc::RecvTimeoutError>,
) -> io::Result<()> {
    deadline.set_phase(shutdown_flush::FlushPhase::WaitShutdown);
    loop {
        deadline.check()?;
        let remaining = deadline
            .instant()
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(50));
        match recv(receive, remaining) {
            Ok(result) => return result,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("shutdown acknowledgement disconnected"));
            }
        }
    }
}

fn sync_tree(path: &Path, deadline: &shutdown_flush::Deadline) -> io::Result<()> {
    sync_tree_with(path, deadline, &mut std::fs::File::sync_all)
}

/// Walk of the flush roots with the flush's own refusal rules (issue
/// #1595). It writes no bytes and runs no fsync, so a long clock ceiling
/// bounds only the walk. On Windows each open asks for write access, as
/// the flush does (#1588). Sockets — including this control plane's own —
/// are accepted exactly as at flush time; the first refused path is named
/// in the error so admission can surface it before an upgrade changes any
/// byte.
pub(super) fn scan_flush_state(roots: &[PathBuf]) -> io::Result<()> {
    let deadline = shutdown_flush::Deadline::preflight()?;
    for root in roots {
        sync_tree_with(root, &deadline, &mut |_| Ok(()))?;
    }
    Ok(())
}

// All producers are drained before this barrier. A symlink is not a verified
// store root; refuse it — naming the path — rather than silently omit
// storage from the receipt. A path that vanishes mid-walk (the CLI deletes
// a scratch file under the shared identity root between read_dir and open)
// has nothing left to sync: skip it instead of failing the flush.
fn sync_tree_with(
    path: &Path,
    deadline: &shutdown_flush::Deadline,
    sync: &mut impl FnMut(&std::fs::File) -> io::Result<()>,
) -> io::Result<()> {
    deadline.set_phase(shutdown_flush::FlushPhase::SyncTree {
        root: path.to_path_buf(),
        entries: 0,
    });
    sync_tree_under(path, path, deadline, sync)
}

fn sync_tree_under(
    root: &Path,
    path: &Path,
    deadline: &shutdown_flush::Deadline,
    sync: &mut impl FnMut(&std::fs::File) -> io::Result<()>,
) -> io::Result<()> {
    deadline.check()?;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    deadline.check()?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::other(format!(
            "unverified symlink in shutdown state: {}",
            path.display()
        )));
    }
    // `instance.lock` at a flush root is the live daemon's own process lock
    // (ephemeral, recreated on every start). On Windows its FILE_SHARE_READ
    // share mode IS the lock, so opening it for write (`FlushFileBuffers`)
    // fails with ERROR_SHARING_VIOLATION while the daemon is running (#1764).
    if meta.is_file()
        && path.parent() == Some(root)
        && path.file_name()
            == Some(std::ffi::OsStr::new(
                super::instance_lock::INSTANCE_LOCK_FILE,
            ))
    {
        return Ok(());
    }
    if meta.is_dir() {
        deadline.check()?;
        let mut entries = std::fs::read_dir(path)?;
        loop {
            deadline.check()?;
            let entry = entries.next();
            deadline.check()?;
            let Some(entry) = entry else { break };
            match entry {
                Ok(entry) => sync_tree_under(root, &entry.path(), deadline, sync)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            }
        }
    }
    if meta.is_dir() || meta.is_file() {
        deadline.check()?;
        // Windows opens with write access for FlushFileBuffers, so a
        // read-only-attribute file refuses here. The admission preflight
        // runs this same open, so that refusal comes before any byte changes.
        let file = match journal::open_for_sync(path, meta.is_dir()) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("cannot open shutdown state {}: {error}", path.display()),
                ))
            }
        };
        deadline.check()?;
        sync(&file)?;
        deadline.note_synced_entry();
        deadline.check()?;
    } else {
        // Only the Unix control socket is accepted. The Windows control pipe
        // lives in the pipe namespace, not in the data root.
        #[cfg(unix)]
        let accepted = {
            use std::os::unix::fs::FileTypeExt;
            meta.file_type().is_socket()
        };
        #[cfg(not(unix))]
        let accepted = false;
        if !accepted {
            return Err(io::Error::other(format!(
                "unsupported shutdown state file type: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// The running executable, canonical, as the prepare producer records it
/// (`upgrade::prepare_live`, #2065 review): a daemon started through a
/// symlink is compared by the file it runs, not refused.
fn current_executable() -> io::Result<PathBuf> {
    crate::upgrade::apply::current_binary_path()
        .map_err(io::Error::other)?
        .canonicalize()
}

// Native start identity: Linux /proc start ticks, Darwin start microseconds,
// Windows creation time in 100 ns FILETIME units. The prepare producer
// (`upgrade::prepare_live`, #2012) records the same value.
pub(crate) fn process_start() -> io::Result<u64> {
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string("/proc/self/stat")?;
        let fields = stat
            .rsplit_once(')')
            .ok_or_else(|| io::Error::other("invalid process stat"))?
            .1;
        fields
            .split_whitespace()
            .nth(19)
            .ok_or_else(|| io::Error::other("missing process start"))?
            .parse()
            .map_err(io::Error::other)
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: proc_bsdinfo contains integer fields and fixed byte arrays;
        // zero is a valid initial value for each field.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of_val(&info) as i32;
        // SAFETY: proc_pidinfo writes at most `size` bytes into the owned,
        // sized `info` buffer and reads only the pid and arguments passed.
        let received = unsafe {
            libc::proc_pidinfo(
                std::process::id() as i32,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        if received != size {
            return Err(io::Error::other("cannot read process start identity"));
        }
        info.pbi_start_tvsec
            .checked_mul(1_000_000)
            .and_then(|n| n.checked_add(info.pbi_start_tvusec))
            .ok_or_else(|| io::Error::other("process start identity overflow"))
    }
    #[cfg(windows)]
    {
        windows_pipe::process_creation_time()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "process identity unsupported",
        ))
    }
}

/// Windows control pipe for one data root (#1588): a local requester derives
/// it from the canonical data root, as a Unix requester derives
/// `<data_root>/upgrade-flush.sock`. Windows paths are case-insensitive, so
/// the root is lowercased before hashing.
///
/// Security requirement for a future arm client (engineer ruling, #1588):
/// the name is in the machine-wide named-pipe namespace and anyone can
/// derive it, so a local user can create it first. The daemon fails safe:
/// `first_pipe_instance` refuses a name another process holds. But a
/// client MUST NOT treat a successful connect to this name as server
/// authentication. Before it sends the API token, it must verify the
/// server, for example the pipe server process from
/// `GetNamedPipeServerProcessId` and an owner SID that matches the
/// expected daemon user. A concurrent second client can also get
/// `ERROR_PIPE_BUSY` before the daemon creates the next instance, so the
/// client must retry with `WaitNamedPipe` or a backoff.
#[cfg(any(windows, test))]
pub(super) fn pipe_name(root: &Path) -> String {
    let digest = Sha256::digest(root.to_string_lossy().to_lowercase().as_bytes());
    let hex: String = digest
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!(r"\\.\pipe\x0x-upgrade-flush-{hex}")
}

/// Owner-only pipe DACL: protected (no inherited ACEs), full access for the
/// `OWNER RIGHTS` SID only. Other local users cannot open the pipe, and
/// `reject_remote_clients` refuses network clients.
#[cfg(windows)]
const PIPE_SDDL: &str = "D:P(A;;GA;;;OW)";

#[cfg(windows)]
mod windows_pipe {
    use std::{ffi::c_void, io, os::windows::ffi::OsStrExt};
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
        fn GetCurrentProcess() -> isize;
        fn GetProcessTimes(
            process: isize,
            creation: *mut u64,
            exit: *mut u64,
            kernel: *mut u64,
            user: *mut u64,
        ) -> i32;
    }

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }

    /// A self-relative security descriptor owned by `LocalFree`.
    struct Descriptor(*mut c_void);
    // SAFETY: the descriptor is immutable after creation and only read by
    // CreateNamedPipeW; LocalFree runs once, in Drop.
    unsafe impl Send for Descriptor {}
    unsafe impl Sync for Descriptor {}
    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: the pointer came from the SDDL conversion and is freed once.
            unsafe { LocalFree(self.0) };
        }
    }

    pub(super) struct PipeListener {
        name: String,
        descriptor: Descriptor,
        server: NamedPipeServer,
    }

    impl PipeListener {
        pub(super) fn bind(name: &str) -> io::Result<Self> {
            let sddl: Vec<u16> = std::ffi::OsStr::new(super::PIPE_SDDL)
                .encode_wide()
                .chain(Some(0))
                .collect();
            let mut descriptor = std::ptr::null_mut();
            // SAFETY: `sddl` is a nul-terminated UTF-16 buffer that outlives
            // the call; the output pointer is owned by `Descriptor` on success.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut descriptor,
                    std::ptr::null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            let descriptor = Descriptor(descriptor);
            // The first instance refuses a name another process already
            // holds, so a squatter cannot receive the owner's requests.
            let server = create(name, &descriptor, true)?;
            Ok(Self {
                name: name.to_owned(),
                descriptor,
                server,
            })
        }

        /// Wait for one client. The next instance is created before the
        /// connected one is handed out, so the name is never unowned. A
        /// failed connect also replaces its instance, which may be broken
        /// (for example a client that closed first), so the control loop
        /// can retry on a fresh pending instance.
        pub(super) async fn accept(&mut self) -> io::Result<NamedPipeServer> {
            let connected = self.server.connect().await;
            let next = create(&self.name, &self.descriptor, false)?;
            let current = std::mem::replace(&mut self.server, next);
            connected.map(|()| current)
        }
    }

    fn create(name: &str, descriptor: &Descriptor, first: bool) -> io::Result<NamedPipeServer> {
        let mut attributes = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: descriptor.0,
            inherit: 0,
        };
        // SAFETY: `attributes` is a valid SECURITY_ATTRIBUTES whose descriptor
        // stays alive in the listener for every instance it creates.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(
                    name,
                    (&mut attributes as *mut SecurityAttributes).cast(),
                )
        }
    }

    pub(super) fn process_creation_time() -> io::Result<u64> {
        let (mut creation, mut exit, mut kernel, mut user) = (0_u64, 0_u64, 0_u64, 0_u64);
        // SAFETY: the pseudo-handle needs no close; each output is an owned,
        // 8-byte FILETIME-sized buffer.
        if unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(creation)
    }
}

#[cfg(all(test, unix))]
include!("../../tests/upgrade_arm_flush.rs");
#[cfg(all(test, unix))]
arm_flush_regression_tests!();
#[cfg(all(test, unix))]
mod arm_flush_regressions_unused_reservation {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio_util::sync::CancellationToken;

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let root = std::env::var_os("X0X_UPGRADE_FLUSH_EVIDENCE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/upgrade-flush-fixtures")
            });
        std::fs::create_dir_all(&root).unwrap();
        let dir = tempfile::Builder::new()
            .prefix("unused-waiter-")
            .tempdir_in(root)
            .unwrap();
        let root = dir.path().canonicalize().unwrap();
        (dir, root)
    }

    /// What the fixture hook does: succeed, fail after committing the stop
    /// (a started failure), or fail before it (an ordinary refusal).
    #[derive(Clone, Copy, PartialEq)]
    enum HookOutcome {
        Ok,
        StartedFailure,
        PreStopRefusal,
    }

    fn owner(
        root: &Path,
        outcome: HookOutcome,
    ) -> (
        FlushOwner,
        mpsc::Receiver<io::Result<()>>,
        Arc<AtomicBool>,
        Arc<std::sync::atomic::AtomicI32>,
    ) {
        let called = Arc::new(AtomicBool::new(false));
        let observed = called.clone();
        let registration = shutdown_flush::register(
            root.to_path_buf(),
            Arc::new(move |_, stopped| {
                observed.store(true, Ordering::SeqCst);
                match outcome {
                    HookOutcome::Ok => Ok(()),
                    HookOutcome::StartedFailure => {
                        stopped.store(true, Ordering::SeqCst);
                        Err(io::Error::other("injected started flush failure"))
                    }
                    HookOutcome::PreStopRefusal => {
                        Err(io::Error::other("injected pre-stop flush refusal"))
                    }
                }
            }),
        )
        .unwrap();
        let (complete, receive) = mpsc::sync_channel(1);
        let exit_code = Arc::new(std::sync::atomic::AtomicI32::new(-1));
        let observed_exit = Arc::clone(&exit_code);
        (
            FlushOwner {
                _registration: registration,
                complete,
                control: tokio::spawn(std::future::pending()),
                // This fixture creates no socket and no Agent or network runtime.
                socket: root.join("never-bound.sock"),
                exit: Arc::new(move |code| {
                    observed_exit.store(code, Ordering::SeqCst);
                }),
                flush_failed: Arc::new(tokio::sync::Notify::new()),
                logs: None,
            },
            receive,
            called,
            exit_code,
        )
    }

    async fn finish_observed_armed(receive: mpsc::Receiver<io::Result<()>>) {
        tokio::task::spawn_blocking(move || receive.recv_timeout(Duration::from_secs(5)))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_finish_wakes_when_unused_reservation_is_released() {
        let (_dir, root) = fixture();
        let (owner, receive, _called, _exit_code) = owner(&root, HookOutcome::Ok);
        let reservation = shutdown_flush::reserve(&root).unwrap();
        reservation.activate().unwrap();
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let mut finish = tokio::spawn(async move {
            owner.finish(&Ok(()), true, &worker_cancel).await;
        });
        // Receipt of complete proves finish observed armed=true before release.
        finish_observed_armed(receive).await;
        drop(reservation);
        assert!(shutdown_flush::ensure_ready(&root).is_err());
        assert!(shutdown_flush::reserve(&root).is_err());
        let outcome = tokio::time::timeout(Duration::from_secs(2), &mut finish).await;
        let resumed_without_cancel = outcome.is_ok();
        cancel.cancel();
        match outcome {
            Ok(result) => result.unwrap(),
            Err(_) => finish.await.unwrap(),
        }
        assert!(
            resumed_without_cancel,
            "ordinary shutdown remained parked after unused release"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_finish_keeps_started_acknowledgment_custody_until_cancelled() {
        let (_dir, root) = fixture();
        let (owner, receive, called, _exit_code) = owner(&root, HookOutcome::StartedFailure);
        let reservation = shutdown_flush::reserve(&root).unwrap();
        reservation.activate().unwrap();
        let binding =
            shutdown_flush::Binding::new(uuid::Uuid::new_v4().to_string(), 1, &"plan").unwrap();
        assert!(
            shutdown_flush::acknowledge_reserved(&root, binding, || Ok(()), &reservation,).is_err()
        );
        owner._registration.join_workers();
        assert!(called.load(Ordering::SeqCst));
        drop(reservation);
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let mut finish = tokio::spawn(async move {
            owner.finish(&Ok(()), true, &worker_cancel).await;
        });
        finish_observed_armed(receive).await;
        let outcome = tokio::time::timeout(Duration::from_millis(100), &mut finish).await;
        let retained_custody = outcome.is_err();
        cancel.cancel();
        match outcome {
            Ok(result) => result.unwrap(),
            Err(_) => finish.await.unwrap(),
        }
        assert!(
            retained_custody,
            "started acknowledgment must retain recovery custody"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_finish_refuses_the_receipt_when_producers_are_unfinished() {
        let (_dir, root) = fixture();
        let (owner, receive, _called, _exit_code) = owner(&root, HookOutcome::Ok);
        let reservation = shutdown_flush::reserve(&root).unwrap();
        reservation.activate().unwrap();
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let mut finish = tokio::spawn(async move {
            owner.finish(&Ok(()), false, &worker_cancel).await;
        });
        // A clean process result cannot authorize a receipt while a producer
        // (an aborted HTTP drain or background straggler) remains unfinished.
        let refusal =
            tokio::task::spawn_blocking(move || receive.recv_timeout(Duration::from_secs(5)))
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
        assert_eq!(refusal.to_string(), "shutdown producers remain unfinished");
        // The unused reservation releases the parked ordinary shutdown.
        drop(reservation);
        match tokio::time::timeout(Duration::from_secs(2), &mut finish).await {
            Ok(result) => result.unwrap(),
            Err(_) => {
                cancel.cancel();
                finish.await.unwrap();
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_finish_exits_tempfail_after_a_failed_started_flush() {
        let (_dir, root) = fixture();
        let (mut owner, receive, _called, exit_code) = owner(&root, HookOutcome::StartedFailure);
        let flushed = Arc::new(AtomicBool::new(false));
        let observed_flush = flushed.clone();
        owner.logs = Some(Arc::new(move |_| {
            observed_flush.store(true, Ordering::Release);
            let (send, receive) = mpsc::channel();
            send.send(Ok(())).unwrap();
            vec![receive]
        }));
        let previous_exit = owner.exit.clone();
        owner.exit = Arc::new(move |code| {
            assert!(
                flushed.load(Ordering::Acquire),
                "finish exited before its log barrier"
            );
            previous_exit(code);
        });
        let reservation = shutdown_flush::reserve(&root).unwrap();
        reservation.activate().unwrap();
        let binding =
            shutdown_flush::Binding::new(uuid::Uuid::new_v4().to_string(), 1, &"plan").unwrap();
        assert!(
            shutdown_flush::acknowledge_reserved(&root, binding, || Ok(()), &reservation).is_err()
        );
        owner._registration.join_workers();
        drop(reservation);
        let failed_signal = Arc::clone(&owner.flush_failed);
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let mut finish = tokio::spawn(async move {
            owner.finish(&Ok(()), true, &worker_cancel).await;
        });
        finish_observed_armed(receive).await;
        // Engineer ruling 23 Oct 2026: the failed started flush must not
        // park this daemon with no API and no network. The failure signal
        // alone ends the wait with EX_TEMPFAIL, without cancellation.
        failed_signal.notify_one();
        tokio::time::timeout(Duration::from_secs(2), &mut finish)
            .await
            .expect("finish must end on the failure signal")
            .unwrap();
        assert_eq!(
            exit_code.load(Ordering::SeqCst),
            crate::upgrade::restart::flush_failure_exit_code()
        );
        assert!(!cancel.is_cancelled());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_finish_completes_promptly_after_a_refused_flush() {
        // Engineer ruling, 24 Oct 2026: a flush refused before the daemon
        // stopped is not a failed start. Once its unused reservation is
        // released, an ordinary shutdown that yielded to the flush must
        // resume on its own — without cancellation and without the
        // EX_TEMPFAIL exit, which belongs only to a started failure.
        let (_dir, root) = fixture();
        let (owner, _receive, _called, exit_code) = owner(&root, HookOutcome::PreStopRefusal);
        let reservation = shutdown_flush::reserve(&root).unwrap();
        reservation.activate().unwrap();
        let binding =
            shutdown_flush::Binding::new(uuid::Uuid::new_v4().to_string(), 1, &"plan").unwrap();
        let refused = tokio::task::spawn_blocking(move || {
            let outcome =
                shutdown_flush::acknowledge_reserved(&root, binding, || Ok(()), &reservation);
            // The refused reservation's last owner releases admission here.
            drop(reservation);
            outcome
        })
        .await
        .unwrap();
        assert!(refused.is_err());
        assert!(!refused.unwrap_err().started());
        owner._registration.join_workers();
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let finish = tokio::spawn(async move {
            owner.finish(&Ok(()), true, &worker_cancel).await;
        });
        tokio::time::timeout(Duration::from_secs(2), finish)
            .await
            .expect("finish must resume without cancellation after a refusal")
            .unwrap();
        assert_eq!(
            exit_code.load(Ordering::SeqCst),
            -1,
            "a refusal must not exit EX_TEMPFAIL"
        );
        assert!(!cancel.is_cancelled());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn later_ordinary_shutdown_after_a_pre_stop_deadline_overrun_exits_normally() {
        // Engineer ruling, 24 Oct 2026: when the 30 s deadline passes before
        // the hook calls stop(), the daemon never stopped, so the overrun is
        // a refusal. No "flush failed" permit is stored and admission is
        // released, so a later ordinary SIGTERM finishes normally (exit 0),
        // never EX_TEMPFAIL — exit 75 belongs only to a flush that started
        // (the daemon stopped) and then failed or overran.
        let (_dir, root) = fixture();
        let (entered, entering) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let released = Mutex::new(released);
        let registration = shutdown_flush::register_with_limit(
            root.clone(),
            Arc::new(move |deadline, _| {
                let _ = entered.send(());
                // Hold past the deadline without ever committing the stop,
                // then concede the deadline like the production hook's
                // entry check would.
                released
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(30))
                    .map_err(io::Error::other)?;
                deadline.check()
            }),
            crate::upgrade::shutdown_flush::TEST_OVERRUN_LIMIT,
        )
        .unwrap();
        let (complete, _receive) = mpsc::sync_channel(1);
        let exit_code = Arc::new(std::sync::atomic::AtomicI32::new(-1));
        let observed_exit = Arc::clone(&exit_code);
        let owner = FlushOwner {
            _registration: registration,
            complete,
            control: tokio::spawn(std::future::pending()),
            // This fixture creates no socket and no Agent or network runtime.
            socket: root.join("never-bound.sock"),
            exit: Arc::new(move |code| {
                observed_exit.store(code, Ordering::SeqCst);
            }),
            flush_failed: Arc::new(tokio::sync::Notify::new()),
            logs: None,
        };
        let overrun_root = root.clone();
        let overrun = tokio::task::spawn_blocking(move || {
            let binding =
                shutdown_flush::Binding::new(uuid::Uuid::new_v4().to_string(), 1, &"plan").unwrap();
            shutdown_flush::acknowledge(&overrun_root, binding, || Ok(()))
        });
        entering.recv_timeout(Duration::from_secs(5)).unwrap();
        let failure = overrun.await.unwrap().unwrap_err();
        assert!(
            !failure.started(),
            "the daemon never stopped behind the hook"
        );
        let _ = release.send(());
        owner._registration.join_workers();
        let cancel = tokio_util::sync::CancellationToken::new();
        let worker_cancel = cancel.clone();
        let finish = tokio::spawn(async move { owner.finish(&Ok(()), true, &worker_cancel).await });
        tokio::time::timeout(Duration::from_secs(2), finish)
            .await
            .expect("an ordinary shutdown after the overrun must not wait")
            .unwrap();
        assert_eq!(
            exit_code.load(Ordering::SeqCst),
            -1,
            "an overrun before the stop must not exit EX_TEMPFAIL"
        );
        assert!(!cancel.is_cancelled());
    }
}

#[cfg(test)]
mod windows_control_channel_regressions {
    use super::*;

    #[test]
    fn pipe_name_is_local_stable_per_root_and_case_insensitive() {
        let root = Path::new(r"\\?\C:\Users\Alice\AppData\Roaming\x0x");
        let name = pipe_name(root);
        assert!(name.starts_with(r"\\.\pipe\x0x-upgrade-flush-"));
        assert_eq!(name.len(), r"\\.\pipe\x0x-upgrade-flush-".len() + 32);
        assert_eq!(name, pipe_name(root));
        assert_eq!(
            name,
            pipe_name(Path::new(r"\\?\c:\users\alice\appdata\roaming\x0x"))
        );
        assert_ne!(name, pipe_name(Path::new(r"\\?\C:\Users\Bob\x0x")));
    }
}

/// Windows-only: these run on the windows-latest CI runner (#1588). They use
/// a local pipe named from a temp dir and no daemon, journal or network.
#[cfg(test)]
#[cfg(windows)]
mod windows_exec_regressions {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::windows::named_pipe::ClientOptions;

    fn unique_pipe() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().expect("temp dir");
        let name = pipe_name(dir.path());
        (dir, name)
    }

    #[tokio::test]
    async fn pipe_exchanges_bytes_and_keeps_a_pending_instance() {
        let (_dir, name) = unique_pipe();
        let mut listener = windows_pipe::PipeListener::bind(&name).expect("bind");
        // first_pipe_instance: a second server cannot take the held name.
        assert!(windows_pipe::PipeListener::bind(&name).is_err());

        let mut client = ClientOptions::new().open(&name).expect("first client");
        let mut server = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("accept in time")
            .expect("accept");
        client.write_all(b"ping\n").await.expect("client write");
        let mut received = [0_u8; 5];
        server.read_exact(&mut received).await.expect("server read");
        assert_eq!(&received, b"ping\n");
        server.write_all(b"pong\n").await.expect("server write");
        client.read_exact(&mut received).await.expect("client read");
        assert_eq!(&received, b"pong\n");

        // The next instance exists before the first is handed out, so a
        // second client connects while the first is still open.
        let _second_client = ClientOptions::new().open(&name).expect("second client");
        let _second_server = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("accept in time")
            .expect("second accept");
        // The squatter refusal holds after instances were handed out.
        assert!(windows_pipe::PipeListener::bind(&name).is_err());
    }

    #[tokio::test]
    async fn pipe_name_is_free_again_after_every_instance_closes() {
        let (_dir, name) = unique_pipe();
        let listener = windows_pipe::PipeListener::bind(&name).expect("bind");
        drop(listener);
        let _again = windows_pipe::PipeListener::bind(&name).expect("rebind");
    }

    /// The real handler, driven through the pipe: a wrong API token is
    /// refused before the journal is read, and no receipt is sent.
    #[tokio::test]
    async fn pipe_request_with_a_wrong_token_is_refused() {
        let (dir, name) = unique_pipe();
        let root = dir.path().canonicalize().expect("canonical root");
        let mut listener = windows_pipe::PipeListener::bind(&name).expect("bind");
        let state = Arc::new(ControlContext {
            api_token: "owned fixture credential".into(),
            api_address: std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
            identity_root: root.clone(),
            health_snapshot: Arc::default(),
        });
        let artifact = serde_json::json!({
            "target_path": root.join("x0xd.exe"), "staged_path": root.join("x0xd.staged"),
            "backup_path": root.join("x0xd.backup"),
            "previous_sha256": vec![1_u8; 32], "candidate_sha256": vec![2_u8; 32],
        });
        let request = serde_json::json!({
            "token": "wrong credential", "transaction_id": "fixture", "generation": 1,
            "instance_id": "alice",
            "plan": {
                "previous_version": "1.0.0", "candidate_version": "2.0.0",
                "manifest_sha256": vec![3_u8; 32], "daemon": artifact, "cli": artifact,
                "participants": [],
            },
        });
        let mut line = serde_json::to_vec(&request).expect("request json");
        line.push(b'\n');

        let mut client = ClientOptions::new().open(&name).expect("client");
        let mut server = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("accept in time")
            .expect("accept");
        client.write_all(&line).await.expect("client write");
        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            serve_request(&mut server, &state, &root),
        )
        .await
        .expect("handler in time");
        let failure = outcome.expect_err("a wrong token must refuse");
        assert!(matches!(failure, ArmFailure::Refused(_)));
        assert_eq!(failure.kind(), io::ErrorKind::PermissionDenied);

        let mut reply = Vec::new();
        let mut reader = tokio::io::BufReader::new(&mut client);
        tokio::time::timeout(Duration::from_secs(5), reader.read_until(b'\n', &mut reply))
            .await
            .expect("reply in time")
            .expect("reply");
        let reply: serde_json::Value = serde_json::from_slice(&reply).expect("reply json");
        assert_eq!(reply["error"], "invalid control credential");
        assert!(reply.get("receipt").is_none());
        assert!(!root.join(shutdown_flush::RECORD).exists());
    }

    #[test]
    fn process_creation_time_is_nonzero_and_stable() {
        let first = windows_pipe::process_creation_time().expect("creation time");
        assert!(first > 0);
        assert_eq!(
            first,
            windows_pipe::process_creation_time().expect("creation time")
        );
        assert_eq!(first, process_start().expect("process start"));
    }
}

/// #2065 review: the arm handler accepts a journal the prepare producer
/// (#2012) wrote for this process, and refuses the same journal for another
/// boot, another pid or another host (identity root). Those refusals live
/// in `admit`; the producer checks only that a running participant has a
/// pid and a process start.
#[cfg(test)]
#[cfg(unix)]
mod prepare_round_trip {
    use super::*;
    use crate::upgrade::prepare::{freeze_plan, HostLock, PlanInput, Prepared};
    use std::os::unix::fs::PermissionsExt;

    const TOKEN: &str = "owned fixture credential";

    fn sha256(path: &Path) -> [u8; 32] {
        Sha256::digest(std::fs::read(path).expect("read")).into()
    }

    /// Prepare a journal for this process as participant `alice` (after
    /// `edit`) up to `SwappedCli`, and return its root, its identity root
    /// and the arm request for it. The daemon target is this test binary,
    /// as `admit` compares the running executable.
    fn prepared(
        edit: impl FnOnce(&mut journal::Participant),
    ) -> (tempfile::TempDir, PathBuf, PathBuf, Vec<u8>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().canonicalize().expect("canonical");
        let root = base.join("data");
        let identity = base.join("identity");
        for path in [&root, &identity] {
            std::fs::create_dir(path).expect("mkdir");
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        let restart = journal::RestartBinding {
            mode: journal::RestartOwner::SupervisedExit,
            supervised_exit_code: None,
            supervision_signal: None,
            launchd_verified: None,
            systemd_verified: None,
            launcher: None,
        };
        let mut alice =
            crate::upgrade::prepare_live::observe_this_daemon("alice", &root, &identity, restart)
                .expect("observe");
        edit(&mut alice);
        let artifact = |target: PathBuf, name: &str| {
            let backup = base.join(format!("{name}.backup"));
            std::fs::write(&backup, format!("previous-{name}")).expect("backup");
            journal::ArtifactPlan {
                previous_sha256: sha256(&backup),
                candidate_sha256: sha256(&target),
                staged_path: base.join(format!("{name}.staged")),
                target_path: target,
                backup_path: backup,
            }
        };
        let cli_target = base.join("x0x");
        std::fs::write(&cli_target, "candidate-cli").expect("cli");
        let plan = freeze_plan(PlanInput {
            previous_version: "0.0.1".into(),
            candidate_version: "9.9.9".into(),
            manifest_sha256: [7; 32],
            daemon: artifact(alice.executable.clone(), "daemon"),
            cli: artifact(cli_target, "cli"),
            participants: vec![alice],
        })
        .expect("freeze");
        let lock = HostLock::acquire(&plan).expect("host lock");
        let anchor = crate::upgrade::plan_binding::test_anchored(&plan);
        let mut prepared_journal =
            Prepared::stage(&lock, &root, "tx-round-trip", plan, &anchor).expect("stage");
        for phase in [
            journal::Phase::Prepared,
            journal::Phase::SwappedDaemon,
            journal::Phase::SwappedCli,
        ] {
            prepared_journal.advance(&lock, phase).expect("advance");
        }
        drop(lock);
        let request = serde_json::to_vec(&serde_json::json!({
            "token": TOKEN,
            "transaction_id": "tx-round-trip",
            "generation": prepared_journal.record().generation,
            "instance_id": "alice",
            "plan": prepared_journal.record().plan.clone(),
        }))
        .expect("request");
        (dir, root, identity, request)
    }

    fn state(identity_root: PathBuf) -> ControlContext {
        ControlContext {
            api_token: TOKEN.into(),
            api_address: std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
            identity_root,
            health_snapshot: Arc::default(),
        }
    }

    #[test]
    fn the_arm_handler_accepts_a_producer_journal_for_this_process() {
        let (_dir, root, identity, request) = prepared(|_| {});
        if let Err(error) = admit(&state(identity), &root, &request) {
            panic!("admit refused the producer's journal: {error}");
        }
    }

    #[test]
    fn the_arm_handler_refuses_it_for_another_boot_pid_or_host() {
        let (_dir, root, identity, request) =
            prepared(|alice| alice.boot_id = "another-boot".into());
        assert!(admit(&state(identity), &root, &request).is_err(), "boot");
        let (_dir, root, identity, request) =
            prepared(|alice| alice.old_pid = alice.old_pid.map(|pid| pid + 1));
        assert!(admit(&state(identity), &root, &request).is_err(), "pid");
        let (dir, root, _identity, request) = prepared(|_| {});
        let other_host = dir.path().canonicalize().expect("canonical");
        assert!(admit(&state(other_host), &root, &request).is_err(), "host");
    }

    /// #2065 review: the arm handler's restore runs under the host lock. While
    /// another holder (the arming caller) has it, the restore gives up after
    /// its bounded wait and changes nothing; once it is free, the restore
    /// completes and archives the journal.
    #[test]
    fn the_arm_restore_takes_the_host_lock() {
        let (_dir, root, _identity, _request) = prepared(|_| {});
        let journal::RecordRead::Journal(record) = journal::read_boot_records(&root).journal else {
            panic!("no prepared journal");
        };
        let handoff = journal::M2HandoffRecord {
            schema_version: journal::SCHEMA_VERSION,
            record_kind: "handoff".into(),
            transaction_id: record.transaction_id.clone(),
            generation: record.generation,
            instance_id: "alice".into(),
            legacy: std::collections::BTreeMap::new(),
        };
        let cause = || journal::Cause {
            class: journal::CauseClass::Interrupted,
            reason: "test".into(),
        };
        let held = HostLock::acquire(&record.plan).expect("host lock");
        let refused = restore_arm(&root, (*record).clone(), &handoff, false, &[], cause())
            .expect_err("restore under another holder's lock");
        assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
        let journal::RecordRead::Journal(unchanged) = journal::read_boot_records(&root).journal
        else {
            panic!("the journal was moved");
        };
        assert_eq!(unchanged.phase, journal::Phase::SwappedCli);
        drop(held);
        restore_arm(&root, (*record).clone(), &handoff, false, &[], cause()).expect("restore");
        assert!(!root.join(journal::JOURNAL_FILE_NAME).exists());
    }

    /// #2074 review: the arming caller releases the host lock before it
    /// arms. An arm while the lock is held is refused at admission, typed,
    /// before the handler owns anything; the journal is unchanged. Each
    /// test keeps its daemon lock in its own temporary directory.
    #[test]
    fn an_arm_while_the_host_lock_is_held_is_refused_at_admission() {
        let (dir, root, identity, request) = prepared(|_| {});
        let journal::RecordRead::Journal(record) = journal::read_boot_records(&root).journal else {
            panic!("no prepared journal");
        };
        let mut daemon_lock = record.plan.cli.target_path.clone().into_os_string();
        daemon_lock.push(".test-daemon.upgrade.lock");
        assert!(Path::new(&daemon_lock).starts_with(dir.path().canonicalize().expect("dir")));
        assert!(Path::new(&daemon_lock).exists());
        let held = HostLock::acquire(&record.plan).expect("host lock");
        let refused = admit(&state(identity.clone()), &root, &request)
            .err()
            .expect("an arm under a held host lock");
        assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
        let journal::RecordRead::Journal(unchanged) = journal::read_boot_records(&root).journal
        else {
            panic!("the journal was moved");
        };
        assert_eq!(unchanged.phase, journal::Phase::SwappedCli);
        drop(held);
        assert!(admit(&state(identity), &root, &request).is_ok());
    }

    /// #2074 review: the producer adopts the guards that the apply path's
    /// lock function returns (`acquire_install_lock`, the body of
    /// `acquire_host_upgrade_lock`).
    #[test]
    fn the_apply_paths_own_install_locks_are_adopted() {
        let (_dir, root) = crate::upgrade::prepare::tests::root();
        let plan = freeze_plan(crate::upgrade::prepare::tests::input_in(&root)).expect("plan");
        let cli = crate::upgrade::acquire_install_lock(&plan.cli.target_path).expect("cli");
        let daemon =
            crate::upgrade::acquire_install_lock(&plan.daemon.target_path).expect("daemon");
        let Ok(lock) = HostLock::adopt(&plan, cli, daemon) else {
            panic!("the apply path's own locks were refused");
        };
        crate::upgrade::prepare::tests::stage(&lock, &root, "tx", plan.clone()).expect("stage");
        assert_eq!(
            HostLock::acquire_within(&plan, Duration::from_millis(100))
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        drop(lock);
        assert!(HostLock::acquire_within(&plan, Duration::from_millis(100)).is_ok());
    }

    #[test]
    fn scan_and_sync_accept_a_live_instance_lock_at_the_flush_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical");
        std::fs::write(root.join("state.json"), b"{}").expect("state file");
        let _lock = crate::server::instance_lock::InstanceLock::acquire(&root).expect("lock");
        scan_flush_state(std::slice::from_ref(&root))
            .expect("preflight accepts held instance.lock");
        let deadline = shutdown_flush::Deadline::preflight().expect("deadline");
        sync_tree(&root, &deadline).expect("flush sync accepts held instance.lock");
    }
}

#[cfg(test)]
mod wait_shutdown_regressions {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn early_recv_timeout_loops_until_ack_or_budget_overrun() {
        let boot_ms = Arc::new(AtomicU64::new(10_000));
        let clock_ms = Arc::clone(&boot_ms);
        let deadline = shutdown_flush::Deadline::for_test_with_clock(
            Duration::from_secs(30),
            Arc::new(move || Ok(("test-boot".to_string(), clock_ms.load(Ordering::SeqCst)))),
        )
        .expect("deadline");
        let (tx, rx) = mpsc::sync_channel(1);
        let mut polls = 0usize;
        wait_shutdown_with(&rx, &deadline, &mut |receiver, timeout| {
            polls += 1;
            assert!(timeout <= Duration::from_millis(50));
            if polls == 1 {
                return Err(mpsc::RecvTimeoutError::Timeout);
            }
            tx.try_send(Ok(())).expect("send ack");
            receiver.recv_timeout(timeout)
        })
        .expect("early recv timeout must loop until shutdown ack arrives");
        assert_eq!(polls, 2);

        let (_tx, rx) = mpsc::sync_channel(1);
        let mut polls = 0usize;
        let error = wait_shutdown_with(&rx, &deadline, &mut |_, _| {
            polls += 1;
            if polls == 2 {
                boot_ms.fetch_add(251_400, Ordering::SeqCst);
            }
            Err(mpsc::RecvTimeoutError::Timeout)
        })
        .expect_err("overrun after looping must fail through budget check");
        assert_eq!(polls, 2);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(shutdown_flush::host_suspended(&error), "{error}");
        let text = error.to_string();
        assert!(
            text.starts_with(shutdown_flush::DEADLINE_EXCEEDED),
            "{text}"
        );
        assert!(text.contains("phase wait_shutdown"), "{text}");
        let suspended_secs: f64 = text
            .split(", suspended ")
            .nth(1)
            .and_then(|rest| rest.strip_suffix(" s)"))
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(|| panic!("missing suspended seconds in {text}"));
        assert!(
            (220.0..=251.5).contains(&suspended_secs),
            "unexpected suspended seconds {suspended_secs} in {text}"
        );
    }
}

#[cfg(test)]
mod lost_log_write_regressions {
    use super::*;
    use tracing_subscriber::prelude::*;

    struct Sink {
        bytes: Arc<Mutex<Vec<u8>>>,
        fails: bool,
    }

    impl io::Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.fails {
                return Err(io::Error::other("injected sink failure"));
            }
            self.bytes.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Drop one oversized line, then run the production log barrier.
    fn flush_after_a_lost_write(fails: bool) -> (io::Result<()>, String) {
        // With one live dispatcher, tracing can cache the warn! callsite as
        // disabled from a sibling test thread (#2200).
        let _second_live_dispatcher = tracing::Dispatch::new(
            tracing_subscriber::registry()
                .with(tracing_subscriber::fmt::layer().with_writer(io::sink)),
        );
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let (mut writer, _guard) = log_flush::acknowledged(Sink {
            bytes: Arc::clone(&bytes),
            fails,
        })
        .unwrap();
        let dispatch = tracing::Dispatch::new(
            tracing_subscriber::registry()
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_ansi(false)
                        .with_writer(writer.clone()),
                )
                .with(log_flush::FlushLayer::new(vec![writer.clone()]).unwrap()),
        );
        io::Write::write_all(&mut writer, &vec![b'x'; 128 * 1024]).unwrap_err();
        if fails {
            io::Write::write_all(&mut writer, b"admitted").unwrap();
        }
        let logs = log_flush::capture(&dispatch).unwrap();
        let deadline = shutdown_flush::Deadline::for_test(Duration::from_secs(30)).unwrap();
        let result = tracing::dispatcher::with_default(&dispatch, || flush_logs(&logs, &deadline));
        let text = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
        (result, text)
    }

    #[test]
    fn a_dropped_log_line_warns_and_does_not_fail_the_flush() {
        let (result, text) = flush_after_a_lost_write(false);
        result.unwrap();
        assert!(text.contains("1 log lines dropped"), "{text}");
        assert!(
            text.contains("log lines were dropped before the shutdown flush"),
            "the warning must be flushed before the exit: {text}"
        );
    }

    #[test]
    fn a_sink_failure_stays_fatal_beside_a_dropped_log_line() {
        let (result, _) = flush_after_a_lost_write(true);
        // The loss marker is the first write that the broken sink refuses.
        assert_eq!(
            result.unwrap_err().to_string(),
            "log loss marker write failed"
        );
    }
}
