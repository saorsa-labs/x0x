// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

use std::{
    fmt::Debug,
    future::Future,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, atomic::AtomicU16},
    task::{Context, Poll},
};

use quinn_udp::{RecvMeta, Transmit};
use tracing::error;

use crate::{Instant, SocketSlotId};

/// Abstracts I/O and timer operations for runtime independence
pub trait Runtime: Send + Sync + Debug + 'static {
    /// Construct a timer that will expire at `i`
    fn new_timer(&self, i: Instant) -> Pin<Box<dyn AsyncTimer>>;
    /// Drive `future` to completion in the background
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>);
    /// Convert `t` into the socket type used by this runtime
    #[cfg(not(wasm_browser))]
    fn wrap_udp_socket(&self, t: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>>;
    /// Look up the current time
    ///
    /// Allows simulating the flow of time for testing.
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Abstract implementation of an async timer for runtime independence
pub trait AsyncTimer: Send + Debug + 'static {
    /// Update the timer to expire at `i`
    fn reset(self: Pin<&mut Self>, i: Instant);
    /// Check whether the timer has expired, and register to be woken if not
    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<()>;
}

/// Abstract implementation of a UDP socket for runtime independence
pub trait AsyncUdpSocket: Send + Sync + Debug + 'static {
    /// Create a [`UdpSender`] with independent write-readiness notifications.
    ///
    /// A `poll_send` method on a single object can usually store only one
    /// [`Waker`] at a time. This method allows any number of interested tasks
    /// to construct their own [`UdpSender`] object, each with a separate
    /// readiness registration.
    ///
    /// [`Waker`]: std::task::Waker
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>>;

    /// Receive UDP datagrams, or register to be woken if receiving may succeed in the future
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>>;

    /// Receive UDP datagrams along with the [`SocketSlotId`] on which each datagram
    /// arrived (ADR-021).
    ///
    /// Default implementations tag every datagram with [`SocketSlotId::PRIMARY`].
    /// Multi-port / virtual-route sockets override this to preserve exact slot identity.
    fn poll_recv_with_slots(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        slots: &mut [SocketSlotId],
    ) -> Poll<io::Result<usize>> {
        match self.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(count)) => {
                for slot in slots.iter_mut().take(count) {
                    *slot = SocketSlotId::PRIMARY;
                }
                Poll::Ready(Ok(count))
            }
            other => other,
        }
    }

    /// Return the current dynamic inner 1-RTT virtual path MTU for `remote`, if
    /// `remote` targets a virtual MASQUE route on this socket (ADR-021).
    ///
    /// Returns `None` for physical UDP paths so they use standard `INITIAL_MTU = 1200`
    /// and full physical DPLPMTUD.
    fn virtual_path_mtu(&self, _remote: SocketAddr) -> Option<u16> {
        None
    }

    /// Return a shared live `AtomicU16` virtual path MTU handle for `remote`, if
    /// `remote` targets a virtual MASQUE route whose outer datagram ceiling can
    /// shrink mid-session (ADR-021).
    fn virtual_path_mtu_handle(&self, _remote: SocketAddr) -> Option<Arc<AtomicU16>> {
        None
    }

    /// Look up the local IP address and port used by this socket
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Return every OS address owned by this socket abstraction.
    ///
    /// Most implementations own one descriptor. Dual-stack wrappers override
    /// this so shutdown can verify both their IPv4 and IPv6 descriptors.
    fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.local_addr().map(|address| vec![address])
    }

    /// Maximum number of datagrams that might be described by a single [`RecvMeta`]
    fn max_receive_segments(&self) -> usize {
        1
    }

    /// Whether datagrams might get fragmented into multiple parts
    ///
    /// Sockets should prevent this for best performance. See e.g. the `IPV6_DONTFRAG` socket
    /// option.
    fn may_fragment(&self) -> bool {
        true
    }
}

/// An object for asynchronously writing to an associated [`AsyncUdpSocket`].
///
/// Any number of `UdpSender`s may exist for a single socket. Each sender is
/// responsible for notifying at most one task for send readiness.
pub trait UdpSender: Send + Sync + Debug + 'static {
    /// Send a UDP datagram, or register to be woken if sending may succeed in
    /// the future.
    ///
    /// A single `UdpSender` is reused even after returning `Ready`, unlike a
    /// `Future`, so implementations must tolerate repeated calls.
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>>;

    /// Send a UDP datagram strictly via `local_slot` (ADR-021).
    ///
    /// Default implementations ignore `local_slot` and delegate to [`UdpSender::poll_send`].
    fn poll_send_on_slot(
        self: Pin<&mut Self>,
        transmit: &Transmit,
        _local_slot: SocketSlotId,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_send(transmit, cx)
    }

    /// Maximum number of datagrams that a [`Transmit`] may encode.
    fn max_transmit_segments(&self) -> usize {
        1
    }
}

/// An object polled to detect when an associated [`AsyncUdpSocket`] is writable
///
/// Any number of `UdpPoller`s may exist for a single [`AsyncUdpSocket`]. Each `UdpPoller` is
/// responsible for notifying at most one task when that socket becomes writable.
pub(crate) trait UdpPoller: Send + Sync + Debug + 'static {
    /// Check whether the associated socket is likely to be writable
    ///
    /// Must be called after [`AsyncUdpSocket::try_send`] returns [`io::ErrorKind::WouldBlock`] to
    /// register the task associated with `cx` to be woken when a send should be attempted
    /// again. Unlike in [`Future::poll`], a [`UdpPoller`] may be reused indefinitely no matter how
    /// many times `poll_writable` returns [`Poll::Ready`].
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>>;
}

pin_project_lite::pin_project! {
    /// Helper adapting a function `MakeFut` that constructs a single-use future `Fut` into a
    /// [`UdpPoller`] that may be reused indefinitely
    struct UdpPollHelper<MakeFut, Fut> {
        make_fut: MakeFut,
        #[pin]
        fut: Option<Fut>,
    }
}

impl<MakeFut, Fut> UdpPollHelper<MakeFut, Fut> {
    /// Construct a [`UdpPoller`] that calls `make_fut` to get the future to poll, storing it until
    /// it yields [`Poll::Ready`], then creating a new one on the next
    /// [`poll_writable`](UdpPoller::poll_writable)
    fn new(make_fut: MakeFut) -> Self {
        Self {
            make_fut,
            fut: None,
        }
    }
}

impl<MakeFut, Fut> UdpPoller for UdpPollHelper<MakeFut, Fut>
where
    MakeFut: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = io::Result<()>> + Send + Sync + 'static,
{
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let mut this = self.project();
        if this.fut.is_none() {
            this.fut.set(Some((this.make_fut)()));
        }
        // We're forced to use expect here because `Fut` may be `!Unpin`, which means we can't safely
        // obtain an `&mut Fut` after storing it in `self.fut` when `self` is already behind `Pin`,
        // and if we didn't store it then we wouldn't be able to keep it alive between
        // `poll_writable` calls.
        let result = match this.fut.as_mut().as_pin_mut() {
            Some(fut) => fut.poll(cx),
            None => {
                error!("Future not set when UdpPollHelper is polled");
                Poll::Ready(Err(std::io::Error::other("Future not set")))
            }
        };
        if result.is_ready() {
            // Polling an arbitrary `Future` after it becomes ready is a logic error, so arrange for
            // a new `Future` to be created on the next call.
            this.fut.set(None);
        }
        result
    }
}

impl<MakeFut, Fut> Debug for UdpPollHelper<MakeFut, Fut> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpPollHelper").finish_non_exhaustive()
    }
}

/// Automatically select an appropriate runtime from those enabled at compile time
///
/// This function is called from within a Tokio runtime context (tokio is always available),
/// then `TokioRuntime` is returned. If `runtime-smol` is enabled and not in tokio context,
/// `SmolRuntime` is returned. Otherwise, `None` is returned.
/// Returns the default runtime (Tokio) if available.
pub fn default_runtime() -> Option<Arc<dyn Runtime>> {
    // Tokio is always available (required dependency)
    if ::tokio::runtime::Handle::try_current().is_ok() {
        return Some(Arc::new(TokioRuntime));
    }
    None
}

// Tokio runtime (always available)
mod tokio;
pub use self::tokio::TokioRuntime;

// Dual-stack socket (separate IPv4 + IPv6 sockets behind single AsyncUdpSocket)
pub mod dual_stack;

// Unified multi-slot physical + virtual MASQUE UDP socket (ADR-021)
pub mod multiplexed;
