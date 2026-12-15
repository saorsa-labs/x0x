// Copyright 2026 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! OS network-change and sleep-wake monitor (ADR-025 Pillar 3C).
//!
//! Linux listens on an `AF_NETLINK` / `NETLINK_ROUTE` socket and macOS / BSD
//! on a `PF_ROUTE` socket, both through [`tokio::io::unix::AsyncFd`]. When the
//! socket cannot be opened (for example in a sandbox), and on every other
//! platform, the monitor polls [`NetworkFingerprint::current`] every
//! [`FALLBACK_POLL_INTERVAL`]. Bursts of OS notifications are coalesced by a
//! [`Debouncer`], and a wall-clock jump that the monotonic clock did not see is
//! reported as [`NetworkChangeEvent::SleepWake`].

use std::time::{Duration, Instant, SystemTime};

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::happy_eyeballs::NetworkFingerprint;

/// Wall-clock gap beyond the monotonic gap that counts as a sleep-wake.
pub(crate) const DEFAULT_SLEEP_WAKE_THRESHOLD: Duration = Duration::from_secs(5);

/// Quiet period that ends a burst of OS route/address notifications.
pub(crate) const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(350);

/// Fingerprint poll interval; also the sleep-wake sampling tick.
pub(crate) const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Longest a continuous burst can defer its event, as a multiple of the
/// debounce window.
const DEBOUNCE_MAX_FACTOR: u32 = 4;

/// Shortest spacing between two events raised only by OS route / address
/// notifications that left the fingerprint unchanged.
pub(crate) const DEFAULT_OS_ONLY_MIN_INTERVAL: Duration = Duration::from_secs(10);

/// A change the endpoint reacts to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkChangeEvent {
    /// The OS reported a route / address change. `previous == current` when
    /// the default-route source addresses stayed the same, for example a move
    /// between two networks that both hand out the same RFC 1918 address.
    InterfaceChanged {
        previous: NetworkFingerprint,
        current: NetworkFingerprint,
    },
    /// The host slept: wall time advanced `wall_jump` more than monotonic time.
    /// Covers any interface change seen in the same check.
    SleepWake { wall_jump: Duration },
}

/// Latest-wins delivery: a send never blocks, and a newer event replaces one
/// the endpoint has not taken yet. The counter makes repeated equal events
/// distinct.
pub(crate) type NetworkChangeSender = watch::Sender<Option<(u64, NetworkChangeEvent)>>;

/// Receiving side of [`NetworkChangeSender`].
pub(crate) type NetworkChangeReceiver = watch::Receiver<Option<(u64, NetworkChangeEvent)>>;

/// A new latest-wins event channel.
pub(crate) fn network_change_channel() -> (NetworkChangeSender, NetworkChangeReceiver) {
    watch::channel(None)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct MonitorConfig {
    pub(crate) poll_interval: Duration,
    pub(crate) debounce: Duration,
    pub(crate) sleep_wake_threshold: Duration,
    /// Rate limit for events raised only by OS notifications.
    pub(crate) os_only_min_interval: Duration,
    /// Try the OS notification socket before falling back to polling.
    pub(crate) use_os_notifier: bool,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            poll_interval: FALLBACK_POLL_INTERVAL,
            debounce: DEFAULT_DEBOUNCE,
            sleep_wake_threshold: DEFAULT_SLEEP_WAKE_THRESHOLD,
            os_only_min_interval: DEFAULT_OS_ONLY_MIN_INTERVAL,
            use_os_notifier: true,
        }
    }
}

/// The amount by which wall time advanced beyond monotonic time between two
/// samples, when it exceeds `threshold`. Monotonic clocks stop while the host
/// sleeps; the wall clock does not. A backward wall step is not a sleep.
pub(crate) fn detect_sleep_wake_jump(
    prev_mono: Instant,
    now_mono: Instant,
    prev_wall: SystemTime,
    now_wall: SystemTime,
    threshold: Duration,
) -> Option<Duration> {
    let mono = now_mono.saturating_duration_since(prev_mono);
    let wall = now_wall.duration_since(prev_wall).ok()?;
    let jump = wall.checked_sub(mono)?;
    (jump > threshold).then_some(jump)
}

/// Coalesces a burst of notifications into one firing.
///
/// It fires `window` after the last notification, but never later than
/// `DEBOUNCE_MAX_FACTOR * window` after the first one, so a continuous stream
/// still produces events.
#[derive(Debug, Clone)]
pub(crate) struct Debouncer {
    window: Duration,
    first: Option<Instant>,
    last: Option<Instant>,
}

impl Debouncer {
    pub(crate) fn new(window: Duration) -> Self {
        Self {
            window,
            first: None,
            last: None,
        }
    }

    pub(crate) fn note(&mut self, now: Instant) {
        self.first.get_or_insert(now);
        self.last = Some(now);
    }

    pub(crate) fn fire_at(&self) -> Option<Instant> {
        let first = self.first?;
        let last = self.last?;
        Some((last + self.window).min(first + self.window * DEBOUNCE_MAX_FACTOR))
    }

    /// `true` once when a pending burst is due at `now`.
    pub(crate) fn take_if_due(&mut self, now: Instant) -> bool {
        match self.fire_at() {
            Some(at) if at <= now => {
                self.first = None;
                self.last = None;
                true
            }
            _ => false,
        }
    }
}

/// Spawn the monitor. It ends on `shutdown` or when every receiver of `tx`
/// is gone.
pub(crate) fn spawn_network_monitor(
    shutdown: CancellationToken,
    tx: NetworkChangeSender,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run_monitor(
        shutdown,
        tx,
        MonitorConfig::default(),
        NetworkFingerprint::current,
    ))
}

/// Publish `event` without waiting; `false` once no receiver is left.
fn publish(tx: &NetworkChangeSender, seq: &mut u64, event: NetworkChangeEvent) -> bool {
    *seq = seq.wrapping_add(1);
    tx.send_replace(Some((*seq, event)));
    !tx.is_closed()
}

/// Source of OS route / address notifications.
enum Notifier {
    Os(os::RouteNotifier),
    #[cfg(test)]
    Injected(tokio::sync::mpsc::Receiver<()>),
}

impl Notifier {
    async fn wait(&mut self) -> std::io::Result<()> {
        match self {
            Self::Os(notifier) => notifier.wait().await,
            #[cfg(test)]
            Self::Injected(rx) => match rx.recv().await {
                Some(()) => Ok(()),
                None => Err(std::io::Error::other("injected notifier closed")),
            },
        }
    }
}

pub(crate) async fn run_monitor<F>(
    shutdown: CancellationToken,
    tx: NetworkChangeSender,
    config: MonitorConfig,
    fingerprint: F,
) where
    F: FnMut() -> NetworkFingerprint,
{
    let notifier = if config.use_os_notifier {
        match os::RouteNotifier::open() {
            Ok(notifier) => Some(Notifier::Os(notifier)),
            Err(error) => {
                debug!(%error, "network monitor: OS route socket unavailable; polling");
                None
            }
        }
    } else {
        None
    };
    run_monitor_with(shutdown, tx, config, fingerprint, notifier).await;
}

async fn run_monitor_with<F>(
    shutdown: CancellationToken,
    tx: NetworkChangeSender,
    config: MonitorConfig,
    mut fingerprint: F,
    mut notifier: Option<Notifier>,
) where
    F: FnMut() -> NetworkFingerprint,
{
    let mut previous = fingerprint();
    let mut prev_mono = Instant::now();
    let mut prev_wall = SystemTime::now();
    let mut debouncer = Debouncer::new(config.debounce);
    let mut tick = tokio::time::interval(config.poll_interval.max(Duration::from_millis(10)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    let mut seq = 0u64;
    let mut last_emit: Option<Instant> = None;
    // An OS-only burst inside the rate limit is not dropped: it is checked
    // again when the limit ends.
    let mut deferred_os: Option<Instant> = None;

    loop {
        let fire_at = debouncer.fire_at().map(tokio::time::Instant::from_std);
        let deferred_at = deferred_os.map(tokio::time::Instant::from_std);
        let mut check_fingerprint = false;
        let mut os_burst = false;
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tx.closed() => return,
            _ = tick.tick() => check_fingerprint = true,
            result = wait_os(&mut notifier) => match result {
                Ok(()) => debouncer.note(Instant::now()),
                Err(error) => {
                    debug!(%error, "network monitor: OS route socket failed; polling");
                    notifier = None;
                }
            },
            _ = sleep_until_opt(fire_at) => {}
            _ = sleep_until_opt(deferred_at) => {
                deferred_os = None;
                check_fingerprint = true;
                os_burst = true;
            }
        }
        let now_mono = Instant::now();
        if debouncer.take_if_due(now_mono) {
            check_fingerprint = true;
            os_burst = true;
        }

        let now_wall = SystemTime::now();
        let sleep_wake = detect_sleep_wake_jump(
            prev_mono,
            now_mono,
            prev_wall,
            now_wall,
            config.sleep_wake_threshold,
        );
        prev_mono = now_mono;
        prev_wall = now_wall;

        if let Some(wall_jump) = sleep_wake {
            // One event covers the wake and any interface change found now;
            // a pending OS burst is part of the same change.
            previous = fingerprint();
            debouncer = Debouncer::new(config.debounce);
            deferred_os = None;
            last_emit = Some(now_mono);
            if !publish(&tx, &mut seq, NetworkChangeEvent::SleepWake { wall_jump }) {
                return;
            }
            continue;
        }

        if !check_fingerprint {
            continue;
        }
        let current = fingerprint();
        let changed = current != previous;
        let os_only_due = os_burst
            && last_emit.is_none_or(|at| {
                now_mono.saturating_duration_since(at) >= config.os_only_min_interval
            });
        if changed || os_only_due {
            let event = NetworkChangeEvent::InterfaceChanged { previous, current };
            previous = current;
            last_emit = Some(now_mono);
            deferred_os = None;
            if !publish(&tx, &mut seq, event) {
                return;
            }
        } else if os_burst && deferred_os.is_none() {
            deferred_os = last_emit.map(|at| at + config.os_only_min_interval);
        }
    }
}

async fn wait_os(notifier: &mut Option<Notifier>) -> std::io::Result<()> {
    match notifier {
        Some(notifier) => notifier.wait().await,
        None => std::future::pending().await,
    }
}

async fn sleep_until_opt(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
mod os {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;

    /// A non-blocking route/address notification socket.
    pub(super) struct RouteNotifier {
        fd: AsyncFd<OwnedFd>,
    }

    impl RouteNotifier {
        pub(super) fn open() -> io::Result<Self> {
            let fd = open_socket()?;
            set_nonblocking_cloexec(&fd)?;
            // SAFETY: `fd` is an open socket owned by the `AsyncFd` for its
            // whole lifetime, and `OwnedFd::as_raw_fd` always returns it.
            let fd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }
                .map_err(io::Error::from)?;
            Ok(Self { fd })
        }

        /// Wait for at least one notification and drain all pending ones.
        pub(super) async fn wait(&mut self) -> io::Result<()> {
            loop {
                let mut guard = self.fd.readable().await?;
                match guard.try_io(|inner| drain(inner.get_ref().as_raw_fd())) {
                    Ok(Ok(0)) => continue,
                    Ok(Ok(_)) => return Ok(()),
                    Ok(Err(error)) => return Err(error),
                    Err(_would_block) => continue,
                }
            }
        }
    }

    /// Read every queued message. Returns the number of relevant ones (see
    /// [`is_relevant`]); `WouldBlock` when none was queued, so the readiness
    /// guard is cleared.
    fn drain(fd: i32) -> io::Result<usize> {
        let mut buf = [0u8; 8192];
        let mut read = 0usize;
        let mut relevant = 0usize;
        loop {
            // SAFETY: `buf` is a valid writable buffer of `buf.len()` bytes
            // and `fd` is an open socket owned by the caller.
            let n = unsafe {
                libc::recv(
                    fd,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n > 0 {
                read += 1;
                let len = usize::try_from(n).unwrap_or(0).min(buf.len());
                if is_relevant(&buf[..len]) {
                    relevant += 1;
                }
                continue;
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "route socket closed",
                ));
            }
            let error = io::Error::last_os_error();
            return match error.kind() {
                io::ErrorKind::WouldBlock if read > 0 => Ok(relevant),
                io::ErrorKind::Interrupted => continue,
                // ENOBUFS: the kernel dropped notifications. Something changed.
                _ if error.raw_os_error() == Some(libc::ENOBUFS) => Ok(relevant.max(1)),
                _ => Err(error),
            };
        }
    }

    /// Netlink: the socket subscribes only to address and route groups.
    #[cfg(target_os = "linux")]
    fn is_relevant(_message: &[u8]) -> bool {
        true
    }

    /// `PF_ROUTE` delivers every routing message, ARP / NDP neighbour churn
    /// included. Only address, route and interface changes count.
    /// `rt_msghdr` starts `u16 rtm_msglen, u8 rtm_version, u8 rtm_type`.
    #[cfg(not(target_os = "linux"))]
    fn is_relevant(message: &[u8]) -> bool {
        message
            .get(3)
            .is_some_and(|&kind| is_relevant_route_type(i32::from(kind)))
            && !is_neighbour_entry(message)
    }

    /// macOS adds and deletes ARP / NDP entries as `RTM_ADD` / `RTM_DELETE`
    /// with `RTF_LLINFO` set.
    #[cfg(target_os = "macos")]
    fn is_neighbour_entry(message: &[u8]) -> bool {
        let offset = std::mem::offset_of!(libc::rt_msghdr, rtm_flags);
        message
            .get(offset..offset + 4)
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
            .is_some_and(|bytes| i32::from_ne_bytes(bytes) & libc::RTF_LLINFO != 0)
    }

    #[cfg(all(not(target_os = "linux"), not(target_os = "macos")))]
    fn is_neighbour_entry(_message: &[u8]) -> bool {
        false
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn is_relevant_route_type(kind: i32) -> bool {
        [
            libc::RTM_NEWADDR,
            libc::RTM_DELADDR,
            libc::RTM_ADD,
            libc::RTM_DELETE,
            libc::RTM_CHANGE,
            libc::RTM_IFINFO,
        ]
        .contains(&kind)
    }

    fn set_nonblocking_cloexec(fd: &OwnedFd) -> io::Result<()> {
        let raw = fd.as_raw_fd();
        // SAFETY: fcntl on an owned, open descriptor with standard flags.
        unsafe {
            let flags = libc::fcntl(raw, libc::F_GETFL);
            if flags < 0 || libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd_flags = libc::fcntl(raw, libc::F_GETFD);
            if fd_flags < 0 || libc::fcntl(raw, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn open_socket() -> io::Result<OwnedFd> {
        // SAFETY: socket() with constant arguments; the result is checked.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a freshly created descriptor owned by nobody else.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: sockaddr_nl is plain data; all-zero is a valid value.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = (libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV6_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV6_ROUTE) as u32;
        // SAFETY: `addr` is a valid sockaddr_nl and the length matches it.
        let bound = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bound < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    #[cfg(not(target_os = "linux"))]
    fn open_socket() -> io::Result<OwnedFd> {
        // SAFETY: socket() with constant arguments; the result is checked.
        let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a freshly created descriptor owned by nobody else.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
mod os {
    use std::io;

    /// No OS notification socket on this platform; the monitor polls.
    pub(super) struct RouteNotifier;

    impl RouteNotifier {
        pub(super) fn open() -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no route notification socket on this platform",
            ))
        }

        pub(super) async fn wait(&mut self) -> io::Result<()> {
            std::future::pending().await
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn sleep_wake_detects_wall_jump_only() {
        let mono = Instant::now();
        let wall = SystemTime::now();
        let threshold = DEFAULT_SLEEP_WAKE_THRESHOLD;
        assert_eq!(
            detect_sleep_wake_jump(
                mono,
                mono + Duration::from_secs(2),
                wall,
                wall + Duration::from_secs(62),
                threshold
            ),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            detect_sleep_wake_jump(
                mono,
                mono + Duration::from_secs(2),
                wall,
                wall + Duration::from_secs(6),
                threshold
            ),
            None
        );
        assert_eq!(
            detect_sleep_wake_jump(
                mono,
                mono + Duration::from_secs(2),
                wall,
                wall - Duration::from_secs(60),
                threshold
            ),
            None,
            "a backward wall step is not a sleep"
        );
    }

    #[test]
    fn debouncer_coalesces_bursts() {
        let start = Instant::now();
        let window = DEFAULT_DEBOUNCE;
        let mut debouncer = Debouncer::new(window);
        assert!(!debouncer.take_if_due(start));
        debouncer.note(start);
        debouncer.note(start + Duration::from_millis(100));
        debouncer.note(start + Duration::from_millis(200));
        assert!(!debouncer.take_if_due(start + Duration::from_millis(400)));
        assert!(debouncer.take_if_due(start + Duration::from_millis(550)));
        assert!(
            !debouncer.take_if_due(start + Duration::from_millis(600)),
            "fires once"
        );
    }

    #[test]
    fn debouncer_bounds_a_continuous_stream() {
        let start = Instant::now();
        let window = DEFAULT_DEBOUNCE;
        let mut debouncer = Debouncer::new(window);
        for i in 0..100 {
            debouncer.note(start + Duration::from_millis(100 * i));
        }
        assert_eq!(
            debouncer.fire_at(),
            Some(start + window * DEBOUNCE_MAX_FACTOR)
        );
    }

    async fn next_event(
        rx: &mut NetworkChangeReceiver,
        within: Duration,
    ) -> Option<NetworkChangeEvent> {
        tokio::time::timeout(within, rx.changed())
            .await
            .ok()?
            .ok()?;
        rx.borrow_and_update().map(|(_, event)| event)
    }

    #[tokio::test]
    async fn poll_fallback_reports_interface_change_once() {
        let a = NetworkFingerprint::new(Some(Ipv4Addr::new(192, 0, 2, 10)), None);
        let b = NetworkFingerprint::new(Some(Ipv4Addr::new(198, 51, 100, 10)), None);
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let fingerprint = move || {
            if counter.fetch_add(1, Ordering::SeqCst) < 2 {
                a
            } else {
                b
            }
        };
        let (tx, mut rx) = network_change_channel();
        let shutdown = CancellationToken::new();
        let config = MonitorConfig {
            poll_interval: Duration::from_millis(20),
            use_os_notifier: false,
            ..MonitorConfig::default()
        };
        let task = tokio::spawn(run_monitor(shutdown.clone(), tx, config, fingerprint));
        let event = next_event(&mut rx, Duration::from_secs(5))
            .await
            .expect("event in time");
        assert_eq!(
            event,
            NetworkChangeEvent::InterfaceChanged {
                previous: a,
                current: b
            }
        );
        assert!(
            next_event(&mut rx, Duration::from_millis(200))
                .await
                .is_none(),
            "no repeat while the fingerprint is stable"
        );
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("monitor stops on shutdown")
            .expect("monitor task");
    }

    /// M3: an OS notification burst raises an event even when the
    /// fingerprint stays the same (same RFC 1918 address on a new network),
    /// rate-limited, and a burst inside the limit is deferred, not dropped.
    #[tokio::test]
    async fn os_notification_with_same_fingerprint_raises_rate_limited_event() {
        let same = NetworkFingerprint::new(Some(Ipv4Addr::new(192, 168, 1, 20)), None);
        let (os_tx, os_rx) = tokio::sync::mpsc::channel(8);
        let (tx, mut rx) = network_change_channel();
        let shutdown = CancellationToken::new();
        let config = MonitorConfig {
            poll_interval: Duration::from_secs(3600),
            debounce: Duration::from_millis(20),
            os_only_min_interval: Duration::from_millis(400),
            use_os_notifier: false,
            ..MonitorConfig::default()
        };
        let task = tokio::spawn(run_monitor_with(
            shutdown.clone(),
            tx,
            config,
            move || same,
            Some(Notifier::Injected(os_rx)),
        ));

        for _ in 0..3 {
            os_tx.send(()).await.expect("inject");
        }
        let event = next_event(&mut rx, Duration::from_secs(2))
            .await
            .expect("OS-only event");
        assert_eq!(
            event,
            NetworkChangeEvent::InterfaceChanged {
                previous: same,
                current: same
            }
        );

        os_tx.send(()).await.expect("inject");
        assert!(
            next_event(&mut rx, Duration::from_millis(150))
                .await
                .is_none(),
            "a second burst inside the rate limit waits"
        );
        assert!(
            next_event(&mut rx, Duration::from_secs(2)).await.is_some(),
            "the deferred burst fires when the limit ends"
        );

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("monitor stops on shutdown")
            .expect("monitor task");
    }

    /// M7: delivery is latest-wins and never waits for the receiver.
    #[test]
    fn publish_never_blocks_and_keeps_latest() {
        let (tx, mut rx) = network_change_channel();
        let mut seq = 0;
        let a = NetworkFingerprint::new(Some(Ipv4Addr::new(192, 0, 2, 1)), None);
        for _ in 0..100 {
            assert!(publish(
                &tx,
                &mut seq,
                NetworkChangeEvent::InterfaceChanged {
                    previous: a,
                    current: a
                }
            ));
        }
        let wake = NetworkChangeEvent::SleepWake {
            wall_jump: Duration::from_secs(9),
        };
        assert!(publish(&tx, &mut seq, wake));
        assert_eq!(*rx.borrow_and_update(), Some((101, wake)));
        drop(rx);
        assert!(!publish(&tx, &mut seq, wake), "no receiver left");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn route_filter_ignores_neighbour_churn() {
        use super::os::is_relevant_route_type;
        for kind in [
            libc::RTM_NEWADDR,
            libc::RTM_DELADDR,
            libc::RTM_ADD,
            libc::RTM_DELETE,
            libc::RTM_CHANGE,
            libc::RTM_IFINFO,
        ] {
            assert!(is_relevant_route_type(kind));
        }
        for kind in [
            libc::RTM_RESOLVE,
            libc::RTM_MISS,
            libc::RTM_GET,
            libc::RTM_LOSING,
        ] {
            assert!(!is_relevant_route_type(kind));
        }
    }

    #[tokio::test]
    async fn os_notifier_opens_or_falls_back() {
        let (tx, _rx) = network_change_channel();
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(run_monitor(
            shutdown.clone(),
            tx,
            MonitorConfig::default(),
            NetworkFingerprint::current,
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("monitor stops on shutdown")
            .expect("monitor task");
    }
}
