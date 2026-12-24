//! Safe (`#![forbid(unsafe_code)]`), cross-platform `s2n-quic` UDP I/O
//! provider that preserves caller-configured `initial_mtu` / `base_mtu` /
//! `max_mtu` on platforms (Windows and macOS) where `s2n-quic-platform`'s
//! default `IoBuilder` silently clamps MTU to `1228` B because
//! `IP_PMTUDISC_PROBE` is Linux-only.

use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use s2n_quic_core::endpoint::Endpoint;
use s2n_quic_core::event;
use s2n_quic_core::inet::{self, datagram, ExplicitCongestionNotification, SocketAddress};
use s2n_quic_core::io::event_loop::{EventLoop, Stats};
use s2n_quic_core::io::{rx, tx};
use s2n_quic_core::path::{self, mtu};
use s2n_quic_core::task::cooldown::Cooldown;
use s2n_quic_core::time::clock::{Clock, ClockWithTimer, StdClock, Timer};
use s2n_quic_core::time::Timestamp;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::runtime::Handle;
use tokio::time::{sleep_until, Instant, Sleep};

/// Cross-platform `s2n_quic::provider::io::Provider` built on
/// `tokio::net::UdpSocket` without clamping MTU on Windows/macOS.
pub(crate) struct MtuPinnedUdpIo {
    bind_addr: SocketAddr,
    initial_mtu: u16,
    base_mtu: u16,
    max_mtu: u16,
}

impl MtuPinnedUdpIo {
    /// Creates a new UDP I/O provider enforcing `base_mtu <= initial_mtu <= max_mtu`.
    pub(crate) fn new(
        bind_addr: SocketAddr,
        base_mtu: u16,
        initial_mtu: u16,
        max_mtu: u16,
    ) -> Self {
        Self {
            bind_addr,
            initial_mtu,
            base_mtu,
            max_mtu,
        }
    }
}

impl s2n_quic::provider::io::Provider for MtuPinnedUdpIo {
    type PathHandle = path::Tuple;
    type Error = io::Error;

    fn start<E: Endpoint<PathHandle = Self::PathHandle>>(
        self,
        mut endpoint: E,
    ) -> Result<SocketAddress, Self::Error> {
        let mtu_config = mtu::Config::builder()
            .with_max_mtu(self.max_mtu)
            .map_err(|e| io::Error::new(ErrorKind::InvalidInput, format!("{e}")))?
            .with_initial_mtu(self.initial_mtu)
            .map_err(|e| io::Error::new(ErrorKind::InvalidInput, format!("{e}")))?
            .with_base_mtu(self.base_mtu)
            .map_err(|e| io::Error::new(ErrorKind::InvalidInput, format!("{e}")))?
            .build()
            .map_err(|e| io::Error::new(ErrorKind::InvalidInput, format!("{e}")))?;

        endpoint.set_mtu_config(mtu_config);

        let handle = Handle::try_current().map_err(io::Error::other)?;
        let _guard = handle.enter();

        let std_sock = std::net::UdpSocket::bind(self.bind_addr)?;
        std_sock.set_nonblocking(true)?;
        let local_std = std_sock.local_addr()?;
        let local_addr: SocketAddress = local_std.into();
        let socket = Arc::new(UdpSocket::from_std(std_sock)?);

        let buf_len = usize::from(self.max_mtu).max(2048);
        let rx = UdpRx::new(Arc::clone(&socket), local_addr, buf_len);
        let tx = UdpTx::new(socket, buf_len);
        let clock = SafeTokioClock::new();

        handle.spawn(
            EventLoop {
                endpoint,
                clock,
                rx,
                tx,
                cooldown: Cooldown::default(),
                stats: NoopStats,
            }
            .start(local_addr),
        );

        Ok(local_addr)
    }
}

struct NoopStats;

impl Stats for NoopStats {
    fn publish<P: event::EndpointPublisher>(&mut self, _publisher: &mut P) {}
}

#[derive(Clone, Debug)]
struct SafeTokioClock(StdClock);

impl SafeTokioClock {
    fn new() -> Self {
        Self(StdClock::default())
    }
}

impl Clock for SafeTokioClock {
    fn get_time(&self) -> Timestamp {
        self.0.get_time()
    }
}

impl ClockWithTimer for SafeTokioClock {
    type Timer = SafeTokioTimer;

    fn timer(&self) -> Self::Timer {
        SafeTokioTimer {
            clock: self.clone(),
            armed: false,
            sleep: Box::pin(sleep_until(Instant::now() + Duration::from_secs(1))),
        }
    }
}

struct SafeTokioTimer {
    clock: SafeTokioClock,
    armed: bool,
    sleep: Pin<Box<Sleep>>,
}

impl Timer for SafeTokioTimer {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if !self.armed {
            return Poll::Pending;
        }
        let res = self.sleep.as_mut().poll(cx);
        if res.is_ready() {
            self.armed = false;
        }
        res
    }

    fn update(&mut self, timestamp: Timestamp) {
        let now = self.clock.get_time();
        let delay = timestamp.saturating_duration_since(now);
        self.sleep.as_mut().reset(Instant::now() + delay);
        self.armed = true;
    }
}

struct UdpRx {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddress,
    buf: Vec<u8>,
    ready: Option<(usize, SocketAddr)>,
}

impl UdpRx {
    fn new(socket: Arc<UdpSocket>, local_addr: SocketAddress, buf_len: usize) -> Self {
        Self {
            socket,
            local_addr,
            buf: vec![0u8; buf_len],
            ready: None,
        }
    }
}

impl rx::Rx for UdpRx {
    type PathHandle = path::Tuple;
    type Queue = UdpRxQueue;
    type Error = io::Error;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.ready.is_some() {
            return Poll::Ready(Ok(()));
        }
        loop {
            let mut rb = ReadBuf::new(&mut self.buf);
            match self.socket.poll_recv_from(cx, &mut rb) {
                Poll::Ready(Ok(peer)) => {
                    self.ready = Some((rb.filled().len(), peer));
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e))
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionReset | ErrorKind::Interrupted | ErrorKind::WouldBlock
                    ) =>
                {
                    // Ignore transient Windows ICMP Port Unreachable (WSAECONNRESET)
                    // so the QUIC event loop waits cleanly for retries/timeout.
                    continue;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn queue<F: FnOnce(&mut Self::Queue)>(&mut self, f: F) {
        let mut q = UdpRxQueue {
            local_addr: self.local_addr,
            packet: self
                .ready
                .take()
                .map(|(len, peer)| (peer, self.buf[..len].to_vec())),
        };
        f(&mut q);
    }

    fn handle_error<E: event::EndpointPublisher>(self, _error: Self::Error, _event: &mut E) {}
}

struct UdpRxQueue {
    local_addr: SocketAddress,
    packet: Option<(SocketAddr, Vec<u8>)>,
}

impl rx::Queue for UdpRxQueue {
    type Handle = path::Tuple;

    fn for_each<F: FnMut(datagram::Header<Self::Handle>, &mut [u8])>(&mut self, mut on_packet: F) {
        if let Some((peer, mut payload)) = self.packet.take() {
            let header = datagram::Header {
                path: path::Tuple {
                    remote_address: inet::SocketAddress::from(peer).into(),
                    local_address: self.local_addr.into(),
                },
                ecn: ExplicitCongestionNotification::default(),
            };
            on_packet(header, &mut payload);
        }
    }

    fn is_empty(&self) -> bool {
        self.packet.is_none()
    }
}

struct UdpTx {
    socket: Arc<UdpSocket>,
    pending: VecDeque<(SocketAddr, Vec<u8>)>,
    scratch: Vec<u8>,
    max_pending: usize,
}

impl UdpTx {
    fn new(socket: Arc<UdpSocket>, buf_len: usize) -> Self {
        Self {
            socket,
            pending: VecDeque::with_capacity(64),
            scratch: vec![0u8; buf_len],
            max_pending: 64,
        }
    }
}

impl tx::Tx for UdpTx {
    type PathHandle = path::Tuple;
    type Queue = UdpTxQueue;
    type Error = io::Error;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.pending.is_empty() {
            return Poll::Pending;
        }
        let mut drained_any = false;
        while let Some((dst, payload)) = self.pending.front() {
            match self.socket.poll_send_to(cx, payload, *dst) {
                Poll::Ready(Ok(_)) => {
                    self.pending.pop_front();
                    drained_any = true;
                }
                Poll::Ready(Err(e)) if e.kind() == ErrorKind::WouldBlock => {
                    return if drained_any {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Poll::Ready(Err(_)) => {
                    // Drop datagram on EMSGSIZE/send error so QUIC observes packet loss/timeout.
                    self.pending.pop_front();
                    drained_any = true;
                }
                Poll::Pending => {
                    return if drained_any {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn queue<F: FnOnce(&mut Self::Queue)>(&mut self, f: F) {
        let mut q = UdpTxQueue {
            socket: Arc::clone(&self.socket),
            pending: std::mem::take(&mut self.pending),
            scratch: std::mem::take(&mut self.scratch),
            max_pending: self.max_pending,
        };
        f(&mut q);
        self.pending = q.pending;
        self.scratch = q.scratch;
    }

    fn handle_error<E: event::EndpointPublisher>(self, _error: Self::Error, _event: &mut E) {}
}

struct UdpTxQueue {
    socket: Arc<UdpSocket>,
    pending: VecDeque<(SocketAddr, Vec<u8>)>,
    scratch: Vec<u8>,
    max_pending: usize,
}

impl tx::Queue for UdpTxQueue {
    type Handle = path::Tuple;

    fn push<M: tx::Message<Handle = Self::Handle>>(
        &mut self,
        mut message: M,
    ) -> Result<tx::Outcome, tx::Error> {
        if self.pending.len() >= self.max_pending {
            return Err(tx::Error::AtCapacity);
        }
        let remote: SocketAddr = message.path_handle().remote_address.into();
        let len = message.write_payload(tx::PayloadBuffer::new(&mut self.scratch), 0)?;
        if self.pending.is_empty() {
            if let Err(e) = self.socket.try_send_to(&self.scratch[..len], remote) {
                if e.kind() == ErrorKind::WouldBlock {
                    self.pending
                        .push_back((remote, self.scratch[..len].to_vec()));
                }
            }
        } else {
            self.pending
                .push_back((remote, self.scratch[..len].to_vec()));
        }
        Ok(tx::Outcome { len, index: 0 })
    }

    fn capacity(&self) -> usize {
        self.max_pending.saturating_sub(self.pending.len())
    }
}
