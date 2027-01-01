//! Owned log sinks with acknowledged transaction barriers.
//! Files apply back-pressure; bounded stdout reports dropped lines.
//! The transaction checks its suspend-inclusive deadline around this local wait.
//! Transaction barriers leave admission open for rollback. Only guard teardown
//! closes admission and terminates the worker.
#![allow(dead_code)] // Shared privately by the daemon binary and the library.

use std::any::TypeId;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub(crate) const ACK_LIMIT: Duration = Duration::from_secs(30);
const MAX_MESSAGES: usize = 1024;
const MAX_BYTES: usize = 1024 * 1024;
const MAX_MESSAGE_BYTES: usize = 64 * 1024;
const LOST_WRITE: &str = "logging queue lost a write";

// Standard-library types preserve TypeId across the private binary/lib copies.
pub(crate) type FlushCallback =
    Arc<dyn Fn(Instant) -> Vec<mpsc::Receiver<io::Result<()>>> + Send + Sync>;

enum Message {
    Write(Vec<u8>),
    Flush {
        deadline: Instant,
        ack: mpsc::Sender<io::Result<()>>,
        terminal: bool,
        setup_failure: Option<(io::ErrorKind, &'static str)>,
        lost_write: bool,
    },
}

struct State {
    // Each entry carries the losses that precede it, including flush markers.
    queue: VecDeque<(Message, usize)>,
    bytes: usize,
    dropped_lines: usize,
    lost_write: bool,
    setup_failure: Option<(io::ErrorKind, &'static str)>,
    deadline: Option<Instant>,
    closed: bool,
    alive: bool,
}

struct Shared {
    state: Mutex<State>,
    ready: Condvar,
    space: Condvar,
    capacity: usize,
    lossless: bool,
}

#[derive(Clone)]
pub(crate) struct LogWriter {
    shared: Arc<Shared>,
}

pub(crate) struct LogGuard {
    writer: LogWriter,
    worker: Option<JoinHandle<()>>,
}

pub(crate) fn acknowledged<W: Write + Send + 'static>(
    sink: W,
) -> io::Result<(LogWriter, LogGuard)> {
    start(sink, Write::flush, MAX_MESSAGES, false)
}

#[cfg(test)]
pub(crate) fn acknowledged_with_capacity<W: Write + Send + 'static>(
    sink: W,
    capacity: usize,
) -> io::Result<(LogWriter, LogGuard)> {
    start(sink, Write::flush, capacity, false)
}

fn start<W, F>(
    sink: W,
    barrier: F,
    capacity: usize,
    lossless: bool,
) -> io::Result<(LogWriter, LogGuard)>
where
    W: Write + Send + 'static,
    F: FnMut(&mut W) -> io::Result<()> + Send + 'static,
{
    if capacity == 0 || capacity > MAX_MESSAGES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid logging queue capacity",
        ));
    }
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            queue: VecDeque::new(),
            bytes: 0,
            dropped_lines: 0,
            lost_write: false,
            setup_failure: None,
            deadline: None,
            closed: false,
            alive: true,
        }),
        ready: Condvar::new(),
        space: Condvar::new(),
        capacity,
        lossless,
    });
    let worker_state = Arc::clone(&shared);
    let worker = thread::Builder::new()
        .name("x0x-log-writer".into())
        .spawn(move || {
            let _exit = WorkerExit(Arc::clone(&worker_state));
            run(sink, barrier, &worker_state);
        })?;
    let writer = LogWriter { shared };
    Ok((
        writer.clone(),
        LogGuard {
            writer,
            worker: Some(worker),
        },
    ))
}

impl LogWriter {
    pub(crate) fn record_setup_error(&self, error: &io::Error) {
        if let Ok(mut state) = self.shared.state.lock() {
            // The configured sink never started, so later barriers cannot
            // recover it. Directory-access warnings do not take this path.
            state
                .setup_failure
                .get_or_insert((error.kind(), "configured log sink setup failed"));
        }
    }

    pub(crate) fn flush_until(&self, deadline: Instant) -> io::Result<()> {
        let deadline = deadline.min(next_deadline());
        let ack = self.request(deadline, true);
        self.wait(&ack, deadline)
    }

    fn request(&self, deadline: Instant, terminal: bool) -> mpsc::Receiver<io::Result<()>> {
        let (ack, receiver) = mpsc::channel();
        let result = (|| {
            let mut state = self.shared.state.lock().map_err(|_| poisoned())?;
            let deadline = state.deadline.map_or(deadline, |prior| prior.min(deadline));
            if terminal {
                state.deadline = Some(deadline);
            }
            if !state.alive || state.closed {
                return Err(unavailable());
            }
            // Reserve a control slot even when writes fill the queue. Further
            // callers fail their own request without poisoning a later barrier.
            if !terminal && state.queue.len() > self.shared.capacity {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "logging queue is full",
                ));
            }
            state.closed = terminal;
            // Errors after this marker belong to the next transaction. Sink
            // errors are ordered by the worker's own position in the queue.
            let setup_failure = state.setup_failure;
            let lost_write = std::mem::take(&mut state.lost_write);
            let dropped_lines = std::mem::take(&mut state.dropped_lines);
            state.queue.push_back((
                Message::Flush {
                    deadline,
                    ack: ack.clone(),
                    terminal,
                    setup_failure,
                    lost_write,
                },
                dropped_lines,
            ));
            if terminal {
                self.shared.space.notify_all();
            }
            self.shared.ready.notify_one();
            Ok(())
        })();
        if let Err(error) = result {
            let _ = ack.send(Err(error));
        }
        receiver
    }

    fn wait(&self, ack: &mpsc::Receiver<io::Result<()>>, deadline: Instant) -> io::Result<()> {
        let deadline = self
            .shared
            .state
            .lock()
            .map_err(|_| poisoned())?
            .deadline
            .map_or(deadline, |prior| prior.min(deadline));
        // A timed-out non-terminal request must not constrain future requests.
        // The queued marker consumes its own error window when the sink resumes.
        wait_ack(ack, deadline)
    }
}

impl Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let mut state = self.shared.state.lock().map_err(|_| poisoned())?;
        loop {
            if !state.alive || state.closed {
                return Err(unavailable());
            }
            // Keep each file event intact. One event larger than the byte
            // budget may enter an otherwise byte-empty queue; subsequent
            // writes wait for space. Stdout retains its per-event cap.
            if (self.shared.lossless || bytes.len() <= MAX_MESSAGE_BYTES)
                && state.queue.len() < self.shared.capacity
                && (bytes.len() <= MAX_BYTES.saturating_sub(state.bytes)
                    || (self.shared.lossless && state.bytes == 0))
            {
                break;
            }
            if self.shared.lossless {
                state = self.shared.space.wait(state).map_err(|_| poisoned())?;
                continue;
            }
            // tracing submits a formatted event in one write_all. Count its
            // lines, including a final line without a newline.
            state.dropped_lines += bytes.iter().filter(|&&byte| byte == b'\n').count()
                + usize::from(!bytes.ends_with(b"\n"));
            state.lost_write = true;
            self.shared.ready.notify_one();
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "logging queue capacity exceeded",
            ));
        }
        state.bytes += bytes.len();
        let dropped_lines = std::mem::take(&mut state.dropped_lines);
        state
            .queue
            .push_back((Message::Write(bytes.to_vec()), dropped_lines));
        self.shared.ready.notify_one();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let deadline = next_deadline();
        let ack = self.request(deadline, false);
        self.wait(&ack, deadline)
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogWriter {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl LogGuard {
    pub(crate) fn shutdown_until(&mut self, deadline: Instant) -> io::Result<()> {
        let result = self.writer.flush_until(deadline);
        // Never join a blocked sink. A timeout retains its sink in the worker.
        if self.worker.as_ref().is_some_and(JoinHandle::is_finished)
            && self
                .worker
                .take()
                .is_some_and(|worker| worker.join().is_err())
        {
            return Err(unavailable());
        }
        result
    }
}

impl Drop for LogGuard {
    fn drop(&mut self) {
        // flush_until reuses the earliest deadline, including after timeout.
        let _ = self.shutdown_until(next_deadline());
    }
}

struct WorkerExit(Arc<Shared>);
impl Drop for WorkerExit {
    fn drop(&mut self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.alive = false;
        state.closed = true;
        state.queue.clear(); // Pending receivers disconnect, never acknowledge.
        self.0.space.notify_all();
    }
}

fn run<W: Write, F: FnMut(&mut W) -> io::Result<()>>(mut sink: W, mut barrier: F, shared: &Shared) {
    let mut sink_failure = None;
    loop {
        let (message, dropped_lines) = {
            let Ok(mut state) = shared.state.lock() else {
                return;
            };
            while state.queue.is_empty() && state.dropped_lines == 0 {
                let Ok(next) = shared.ready.wait(state) else {
                    return;
                };
                state = next;
            }
            // Report overflow even if no further writes or barriers arrive.
            let (message, dropped_lines) = state.queue.pop_front().unwrap_or_else(|| {
                (
                    Message::Write(Vec::new()),
                    std::mem::take(&mut state.dropped_lines),
                )
            });
            if let Message::Write(bytes) = &message {
                state.bytes = state.bytes.saturating_sub(bytes.len());
            }
            shared.space.notify_all();
            (message, dropped_lines)
        };
        if dropped_lines != 0 {
            if let Err(error) = writeln!(sink, "{dropped_lines} log lines dropped") {
                sink_failure.get_or_insert((error.kind(), "log loss marker write failed"));
            }
        }
        match message {
            Message::Write(bytes) => {
                if let Err(error) = sink.write_all(&bytes) {
                    sink_failure.get_or_insert((error.kind(), "log sink write failed"));
                }
                if let Err(error) = sink.flush() {
                    sink_failure.get_or_insert((error.kind(), "log sink flush failed"));
                }
            }
            Message::Flush {
                deadline,
                ack,
                terminal,
                setup_failure,
                lost_write,
            } => {
                // Consume this window even if its deadline or barrier fails.
                // A later transaction can succeed after the sink recovers.
                // A lost write ranks last: callers may tolerate it, so it must
                // not hide a sink failure.
                let failure = setup_failure
                    .or(sink_failure.take())
                    .or(lost_write.then_some((io::ErrorKind::WouldBlock, LOST_WRITE)));
                let result = (|| {
                    if Instant::now() >= deadline {
                        return Err(timed_out());
                    }
                    barrier(&mut sink)?;
                    let state = shared.state.lock().map_err(|_| poisoned())?;
                    let deadline = state.deadline.map_or(deadline, |prior| prior.min(deadline));
                    if Instant::now() >= deadline {
                        return Err(timed_out());
                    }
                    failure.map_or(Ok(()), |(kind, message)| Err(io::Error::new(kind, message)))
                })();
                let _ = ack.send(result);
                if terminal {
                    return;
                }
            }
        }
    }
}

fn next_deadline() -> Instant {
    let now = Instant::now();
    now.checked_add(ACK_LIMIT).unwrap_or(now)
}

fn wait_ack(ack: &mpsc::Receiver<io::Result<()>>, deadline: Instant) -> io::Result<()> {
    let now = Instant::now();
    if now >= deadline {
        return Err(timed_out());
    }
    let result = match ack.recv_timeout(deadline.saturating_duration_since(now)) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(timed_out()),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(unavailable()),
    };
    if Instant::now() >= deadline {
        Err(timed_out())
    } else {
        result
    }
}

fn timed_out() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "logging flush exceeded its deadline",
    )
}
fn unavailable() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "logging worker is unavailable")
}
fn poisoned() -> io::Error {
    io::Error::other("logging state is poisoned")
}

pub(crate) const DEFAULT_ROTATE_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const DEFAULT_LOG_FILE_NAME: &str = "x0xd.log";
pub(crate) const JOURNAL_STREAM_ENV: &str = "JOURNAL_STREAM";

pub(crate) fn journal_stream_active() -> bool {
    std::env::var_os(JOURNAL_STREAM_ENV).is_some_and(|v| !v.is_empty())
}

#[cfg(unix)]
pub(crate) fn fd_is_null_device(fd: impl std::os::fd::AsFd) -> bool {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

    let Ok(owned) = fd.as_fd().try_clone_to_owned() else {
        return false;
    };
    let file = File::from(owned);
    let (Ok(meta), Ok(null_meta)) = (file.metadata(), std::fs::metadata("/dev/null")) else {
        return false;
    };
    meta.file_type().is_char_device()
        && null_meta.file_type().is_char_device()
        && meta.dev() == null_meta.dev()
        && meta.ino() == null_meta.ino()
        && meta.rdev() == null_meta.rdev()
}

#[cfg(unix)]
pub(crate) fn fd_matches_file(fd: impl std::os::fd::AsFd, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let Ok(owned) = fd.as_fd().try_clone_to_owned() else {
        return false;
    };
    let (Ok(fd_meta), Ok(path_meta)) = (File::from(owned).metadata(), std::fs::metadata(path))
    else {
        return false;
    };
    fd_meta.dev() == path_meta.dev() && fd_meta.ino() == path_meta.ino()
}

#[cfg(windows)]
fn handle_is_null_or_invalid(stream: &impl std::os::windows::io::AsRawHandle) -> bool {
    let handle = stream.as_raw_handle();
    handle.is_null() || handle == (-1_isize as *mut std::ffi::c_void)
}

pub(crate) fn stdout_is_null_device() -> bool {
    #[cfg(unix)]
    {
        fd_is_null_device(io::stdout())
    }
    #[cfg(windows)]
    {
        handle_is_null_or_invalid(&io::stdout())
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

pub(crate) fn stdout_matches_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        fd_matches_file(io::stdout(), path)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

pub(crate) fn stderr_is_null_device() -> bool {
    #[cfg(unix)]
    {
        fd_is_null_device(io::stderr())
    }
    #[cfg(windows)]
    {
        handle_is_null_or_invalid(&io::stderr())
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

pub(crate) fn create_private_log_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

pub(crate) fn open_default_log_file(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

struct FileRotation {
    path: PathBuf,
    written: u64,
    max_bytes: u64,
}

struct FileSink {
    file: File,
    parent: Option<File>,
    rotation: Option<FileRotation>,
}

fn rotated_path(path: &Path) -> PathBuf {
    let mut prev = path.as_os_str().to_os_string();
    prev.push(".1");
    PathBuf::from(prev)
}

impl FileSink {
    fn try_rotate(&mut self) {
        let Some(rotation) = self.rotation.as_mut() else {
            return;
        };
        if self.file.flush().is_err() {
            rotation.written = 0;
            return;
        }
        let prev = rotated_path(&rotation.path);
        if std::fs::rename(&rotation.path, &prev).is_err() {
            rotation.written = 0;
            return;
        }
        match open_default_log_file(&rotation.path) {
            Ok(fresh) => {
                self.file = fresh;
                rotation.written = self.file.metadata().map(|m| m.len()).unwrap_or(0);
                #[cfg(unix)]
                if let Some(parent) = self.parent.as_ref() {
                    let _ = parent.sync_all();
                }
            }
            Err(_) => {
                rotation.written = 0;
            }
        }
    }
}

// An unavailable directory handle is warned about at setup. It must not disable
// file logging or block upgrades; the file still receives its durability barrier.
pub(crate) fn acknowledged_file(
    file: File,
    parent: Option<File>,
) -> io::Result<(LogWriter, LogGuard)> {
    acknowledged_file_with_rotation(file, parent, None)
}

pub(crate) fn acknowledged_rotating_file(
    path: PathBuf,
    file: File,
    parent: Option<File>,
    max_bytes: u64,
) -> io::Result<(LogWriter, LogGuard)> {
    if max_bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid log rotation size",
        ));
    }
    let written = file.metadata()?.len();
    acknowledged_file_with_rotation(
        file,
        parent,
        Some(FileRotation {
            path,
            written,
            max_bytes,
        }),
    )
}

fn acknowledged_file_with_rotation(
    file: File,
    parent: Option<File>,
    rotation: Option<FileRotation>,
) -> io::Result<(LogWriter, LogGuard)> {
    if !file.metadata()?.is_file()
        || parent
            .as_ref()
            .map(File::metadata)
            .transpose()?
            .is_some_and(|meta| !meta.is_dir())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid log barrier handles",
        ));
    }
    start(
        FileSink {
            file,
            parent,
            rotation,
        },
        |sink| {
            sink.file.flush()?;
            sink.file.sync_all()?;
            sink.parent.as_ref().map_or(Ok(()), File::sync_all)
        },
        MAX_MESSAGES,
        true,
    )
}

/// Create the log directory and sync only the directories this call creates.
/// Directory barriers are best effort at startup. The file barrier remains strict.
#[cfg(unix)]
pub(crate) fn prepare_log_dir(
    dir: &Path,
    sync: impl FnMut(&Path) -> io::Result<()>,
    warn: impl FnMut(&Path, &io::Error),
) -> io::Result<()> {
    prepare_log_dir_with_mode(dir, None, sync, warn)
}

#[cfg(unix)]
pub(crate) fn prepare_private_log_dir(
    dir: &Path,
    sync: impl FnMut(&Path) -> io::Result<()>,
    warn: impl FnMut(&Path, &io::Error),
) -> io::Result<()> {
    prepare_log_dir_with_mode(dir, Some(0o700), sync, warn)
}

#[cfg(unix)]
fn prepare_log_dir_with_mode(
    dir: &Path,
    dir_mode: Option<u32>,
    mut sync: impl FnMut(&Path) -> io::Result<()>,
    mut warn: impl FnMut(&Path, &io::Error),
) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut parent = dir;
    loop {
        match std::fs::metadata(parent) {
            Ok(meta) if meta.is_dir() => break,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "log parent is not a directory",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing.push(parent.to_path_buf());
                parent = parent
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
            }
            Err(error) => return Err(error),
        }
    }
    let mut created = Vec::new();
    for path in missing.iter().rev() {
        let create_result = if let Some(mode) = dir_mode {
            use std::os::unix::fs::DirBuilderExt as _;
            std::fs::DirBuilder::new().mode(mode).create(path)
        } else {
            std::fs::create_dir(path)
        };
        match create_result {
            Ok(()) => created.push(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => {}
            Err(error) => return Err(error),
        }
    }
    for path in created.into_iter().rev() {
        if let Err(error) = sync(path) {
            warn(path, &error);
        }
    }
    Ok(())
}
impl Write for FileSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(rotation) = self.rotation.as_ref() {
            if rotation.written > 0
                && rotation.written.saturating_add(bytes.len() as u64) > rotation.max_bytes
            {
                self.try_rotate();
            }
        }
        let written = self.file.write(bytes)?;
        if let Some(rotation) = self.rotation.as_mut() {
            rotation.written = rotation.written.saturating_add(written as u64);
        }
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

pub(crate) fn capture(dispatch: &tracing::Dispatch) -> io::Result<FlushCallback> {
    dispatch
        .downcast_ref::<FlushCallback>()
        .cloned()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "daemon logger has no acknowledged flush bridge",
            )
        })
}

pub(crate) struct FlushLayer {
    callback: FlushCallback,
}
impl FlushLayer {
    pub(crate) fn new(writers: Vec<LogWriter>) -> io::Result<Self> {
        if writers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "flush bridge has no log sinks",
            ));
        }
        Ok(Self {
            callback: Arc::new(move |deadline| {
                let deadline = deadline.min(next_deadline());
                writers
                    .iter()
                    // Receipt publication can still fail after this barrier.
                    // Keep admission open until the daemon actually exits.
                    .map(|writer| writer.request(deadline, false))
                    .collect()
            }),
        })
    }
}
impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for FlushLayer {
    unsafe fn downcast_raw(&self, id: TypeId) -> Option<*const ()> {
        // SAFETY: each live field pointer is returned only for its exact TypeId.
        if id == TypeId::of::<Self>() {
            Some(std::ptr::from_ref(self).cast())
        } else if id == TypeId::of::<FlushCallback>() {
            Some(std::ptr::from_ref(&self.callback).cast())
        } else {
            None
        }
    }
}

/// True when a barrier completed and its only fault was a line that the
/// bounded queue had dropped. The match is on the message because a private
/// error type would have a different `TypeId` in the daemon binary's copy of
/// this module.
pub(crate) fn is_lost_write(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock && error.to_string() == LOST_WRITE
}

/// Wait for every sink. A lost write is reported only if no sink failed.
pub(crate) fn flush_captured(callback: &FlushCallback, deadline: Instant) -> io::Result<()> {
    let deadline = deadline.min(next_deadline());
    let receivers = callback(deadline);
    if receivers.is_empty() {
        return Err(unavailable());
    }
    let mut failure = None;
    for receiver in receivers {
        if let Err(error) = wait_ack(&receiver, deadline) {
            if failure.as_ref().is_none_or(is_lost_write) {
                failure = Some(error);
            }
        }
    }
    failure.map_or(Ok(()), Err)
}

/// Drain failure diagnostics before process::exit skips the worker guard.
/// This has a fresh, short budget because the upgrade deadline may have passed.
pub(crate) fn flush_before_exit(captured: Option<&FlushCallback>) {
    let current;
    let callback = match captured {
        Some(callback) => callback,
        None => {
            current = capture(&tracing::dispatcher::get_default(Clone::clone));
            match &current {
                Ok(callback) => callback,
                Err(error) => {
                    eprintln!("cannot flush upgrade failure logs before exit: {error}");
                    return;
                }
            }
        }
    };
    if let Err(error) = flush_captured(callback, Instant::now() + Duration::from_secs(1)) {
        eprintln!("cannot flush upgrade failure logs before exit: {error}");
    }
}

/// Build the fallback `EnvFilter` directive for a config `log_level` when
/// `RUST_LOG` is unset or invalid.
///
/// The directive is the normalized `log_level` itself (`trace`, `debug`,
/// `info`, `warn` or `error`); unknown values fall back to the
/// privacy-preserving `warn` default (#85). Shared with the daemon binary,
/// which includes this file by path.
///
/// Earlier releases clamped `ant_quic::connection` to `error` at `warn` and
/// `info` as an interim mitigation for the per-poll NAT traversal validation
/// `WARN` flood (#2654). That flood is fixed in ant-quic 0.37.4 (ant-quic
/// #454), and x0x pins a newer release, so the clamp is removed and ant-quic
/// connection warnings are visible again at the configured level.
pub(crate) fn default_filter_directive(level: &str) -> String {
    let normalized = level.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "trace" | "debug" | "info" | "warn" | "error" => normalized,
        // Unknown values fall back to the privacy-preserving default (#85).
        _ => "warn".to_owned(),
    }
}

#[cfg(test)]
include!("../../tests/upgrade_log_flush.rs");
#[cfg(test)]
log_flush_regression_tests!();

#[cfg(test)]
mod rotation_tests {
    use super::*;

    #[test]
    fn rotating_file_sink_bounds_size_and_keeps_one_previous_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(DEFAULT_LOG_FILE_NAME);
        let file = open_default_log_file(&path).expect("open log");
        #[cfg(unix)]
        let parent = std::fs::File::open(dir.path()).ok();
        #[cfg(not(unix))]
        let parent = None;
        let (mut writer, mut guard) =
            acknowledged_rotating_file(path.clone(), file, parent, 32).expect("rotating sink");

        writer.write_all(b"line-1-aaaaaaaaaaaa\n").expect("write 1");
        writer.write_all(b"line-2-bbbbbbbbbbbb\n").expect("write 2");
        writer.write_all(b"line-3-cccccccccccc\n").expect("write 3");
        guard
            .shutdown_until(Instant::now() + Duration::from_secs(5))
            .expect("flush and shutdown");

        let active = std::fs::read_to_string(&path).expect("read active");
        let previous = std::fs::read_to_string(rotated_path(&path)).expect("read previous");
        assert_eq!(active, "line-3-cccccccccccc\n");
        assert_eq!(previous, "line-2-bbbbbbbbbbbb\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(rotated_path(&path))
                    .expect("meta .1")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["x0xd.log", "x0xd.log.1"]);
    }

    #[cfg(unix)]
    #[test]
    fn failed_rotation_continues_on_current_handle_and_backs_off() {
        use std::io::Read as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let logs_dir = dir.path().join("logs");
        create_private_log_dir(&logs_dir).expect("create logs dir");
        let path = logs_dir.join(DEFAULT_LOG_FILE_NAME);
        let file = open_default_log_file(&path).expect("open log");
        let mut original_inode = File::open(&path).expect("open original inode");
        let parent = File::open(&logs_dir).ok();

        let (mut writer, mut guard) =
            acknowledged_rotating_file(path.clone(), file, parent, 32).expect("rotating sink");
        let barrier = FlushLayer::new(vec![writer.clone()]).expect("flush layer");

        writer
            .write_all(b"first-12345678901234\n")
            .expect("write 1");
        flush_captured(&barrier.callback, Instant::now() + Duration::from_secs(5))
            .expect("flush 1");

        std::fs::remove_dir_all(&logs_dir).expect("remove logs dir under sink");

        writer
            .write_all(b"second-1234567890123\n")
            .expect("write 2");
        flush_captured(&barrier.callback, Instant::now() + Duration::from_secs(5))
            .expect("flush 2 after failed rotation");

        create_private_log_dir(&logs_dir).expect("recreate logs dir");
        std::fs::write(&path, b"sentinel\n").expect("write sentinel");

        writer.write_all(b"tiny\n").expect("write 3");
        flush_captured(&barrier.callback, Instant::now() + Duration::from_secs(5))
            .expect("flush 3");

        assert!(!rotated_path(&path).exists());
        assert_eq!(
            std::fs::read_to_string(&path).expect("sentinel"),
            "sentinel\n"
        );

        let mut original_contents = String::new();
        original_inode
            .read_to_string(&mut original_contents)
            .expect("read original inode");
        assert_eq!(
            original_contents,
            "first-12345678901234\nsecond-1234567890123\ntiny\n"
        );

        writer
            .write_all(b"recovery-12345678901\n")
            .expect("write 4");
        guard
            .shutdown_until(Instant::now() + Duration::from_secs(5))
            .expect("shutdown");

        assert_eq!(
            std::fs::read_to_string(rotated_path(&path)).expect("rotated sentinel"),
            "sentinel\n"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("recovered active"),
            "recovery-12345678901\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fd_is_null_device_matches_dev_null_only() {
        let dev_null = File::open("/dev/null").expect("open /dev/null");
        assert!(fd_is_null_device(&dev_null));

        let (pipe_r, pipe_w) = io::pipe().expect("pipe");
        assert!(!fd_is_null_device(&pipe_r));
        assert!(!fd_is_null_device(&pipe_w));

        let (sock_a, sock_b) = std::os::unix::net::UnixStream::pair().expect("unix socket pair");
        assert!(!fd_is_null_device(&sock_a));
        assert!(!fd_is_null_device(&sock_b));

        let dir = tempfile::tempdir().expect("tempdir");
        let regular = File::create(dir.path().join("stdout.log")).expect("regular file");
        assert!(!fd_is_null_device(&regular));
    }

    #[cfg(unix)]
    #[test]
    fn fd_matches_file_only_for_the_same_existing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("x0xd.log");
        let other = dir.path().join("other.log");
        let file = File::create(&path).expect("log file");
        File::create(&other).expect("other file");

        assert!(fd_matches_file(&file, &path));
        assert!(fd_matches_file(file.try_clone().expect("dup"), &path));
        assert!(fd_matches_file(File::open(&path).expect("reopen"), &path));
        assert!(!fd_matches_file(&file, &other));
        assert!(!fd_matches_file(&file, &dir.path().join("missing.log")));
    }

    #[cfg(unix)]
    #[test]
    fn private_log_dir_and_file_use_restricted_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let logs_dir = dir.path().join("logs");
        prepare_private_log_dir(
            &logs_dir,
            |path| File::open(path)?.sync_all(),
            |_, error| panic!("unexpected warning: {error}"),
        )
        .expect("prepare private log dir");
        let log_file = logs_dir.join(DEFAULT_LOG_FILE_NAME);
        let _file = open_default_log_file(&log_file).expect("open default log file");

        assert_eq!(
            std::fs::metadata(&logs_dir)
                .expect("logs dir meta")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&log_file)
                .expect("log file meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[cfg(test)]
mod filter_tests {
    use super::*;

    fn parses(directive: &str) {
        tracing_subscriber::EnvFilter::try_new(directive)
            .unwrap_or_else(|e| panic!("directive {directive:?} must parse: {e}"));
    }

    #[test]
    fn default_filter_directive_keeps_warn_and_info_unclamped() {
        for (input, expected) in [
            ("warn", "warn"),
            ("WARN", "warn"),
            ("info", "info"),
            ("Info", "info"),
        ] {
            let directive = default_filter_directive(input);
            assert_eq!(directive, expected, "input={input:?}");
            parses(&directive);
        }
    }

    #[test]
    fn issue_2654_default_filter_never_clamps_ant_quic_connection() {
        for input in [
            "trace", "debug", "info", "warn", "error", "", "   ", "verbose", "bogus",
        ] {
            let directive = default_filter_directive(input);
            assert!(
                !directive.contains("ant_quic"),
                "input={input:?} still clamps ant-quic: {directive:?}"
            );
            parses(&directive);
        }
    }

    #[test]
    fn default_filter_directive_leaves_debug_trace_and_error_unchanged() {
        for (input, expected) in [
            ("debug", "debug"),
            ("DEBUG", "debug"),
            ("trace", "trace"),
            ("TRACE", "trace"),
            ("error", "error"),
            ("ERROR", "error"),
        ] {
            let directive = default_filter_directive(input);
            assert_eq!(directive, expected, "input={input:?}");
            parses(&directive);
        }
    }

    #[test]
    fn default_filter_directive_unknown_level_falls_back_to_warn() {
        for input in ["", "   ", "verbose", "bogus", "warn,foo=debug"] {
            let directive = default_filter_directive(input);
            assert_eq!(directive, "warn", "input={input:?}");
            parses(&directive);
        }
    }
}
