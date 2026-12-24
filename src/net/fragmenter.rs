//! Write-segmenting transport wrapper.
//!
//! [`FragmentedStream`] wraps any `AsyncRead + AsyncWrite + Unpin` transport
//! and forces every outbound write to be split into chunks of at most
//! `max_chunk_size` bytes, optionally separated by a non-blocking
//! inter-chunk delay. This emulates small path MTUs and middleboxes that
//! re-segment TCP streams, which is the failure surface exercised by large
//! TLS 1.3 `ClientHello` messages (RFC 8446, Section 4.1.2) carrying hybrid
//! `X25519MLKEM768` key shares (ML-KEM-768 encapsulation key of 1,184 bytes,
//! FIPS 203, Section 8).
//!
//! The wrapper never alters payload bytes; it only constrains how they are
//! handed to the underlying transport, records counters, and passively notes
//! the wire length of an initial TLS `ClientHello` record (RFC 8446,
//! Sections 4.1.2 and 5.1) from its 6-byte header.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

use crate::MlmtuError;

/// Sentinel stored in `AtomicU64` before the first server byte is observed.
const UNSET_U64: u64 = u64::MAX;

/// RFC 8446 Section 4.1.3 & 4.1.4 `HelloRetryRequest` special `random` value
/// (`SHA-256("HelloRetryRequest")`).
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Snapshot of transport-level I/O counters recorded by a [`FragmentedStream`].
///
/// Counters saturate at [`u64::MAX`] instead of wrapping.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamMetrics {
    /// Total bytes actually accepted by the underlying transport's writes.
    pub bytes_written: u64,
    /// Total bytes delivered by the underlying transport's reads.
    pub bytes_read: u64,
    /// Number of underlying write calls that completed successfully
    /// (`Poll::Ready(Ok(_))`) with a non-empty chunk.
    pub write_syscalls: u64,
    /// Number of underlying read calls that completed successfully
    /// (`Poll::Ready(Ok(()))`), including zero-byte end-of-stream reads.
    pub read_syscalls: u64,
    /// Total wire length across all initial outbound TLS `Handshake`
    /// records carrying the `ClientHello` (RFC 8446, Sections 4.1.2 and
    /// 5.1), or `None` if no `ClientHello` header was observed.
    pub client_hello_record_bytes: Option<u64>,
    /// Number of outbound TLS `Handshake` (`0x16`) records used to transmit
    /// the initial `ClientHello` flight (`1` by default, `> 1` when TLS
    /// record fragmentation via `max_fragment_size` is enabled).
    #[serde(default)]
    pub client_hello_records: Option<u64>,
    /// Total wire length (`5 + record_length`) of the initial inbound TLS
    /// `Handshake` record carrying a `ServerHello` or `HelloRetryRequest`
    /// (RFC 8446, Sections 4.1.3, 4.1.4 and 5.1), or `None` if none arrived.
    pub server_hello_record_bytes: Option<u64>,
    /// `true` if the initial inbound `ServerHello` record carried the
    /// RFC 8446 Section 4.1.4 `HelloRetryRequest` sentinel `random` value,
    /// indicating an extra round-trip before key exchange completed.
    #[serde(default)]
    pub hello_retry_request: bool,
    /// Elapsed microseconds from the first non-empty outbound write to the
    /// first non-empty inbound read (server time-to-first-byte), or `None`
    /// if no outbound write followed by an inbound read occurred.
    pub time_to_first_server_byte_us: Option<u64>,
}

/// Lock-free shared storage for [`StreamMetrics`] counters.
#[derive(Debug)]
struct SharedCounters {
    /// See [`StreamMetrics::bytes_written`].
    bytes_written: AtomicU64,
    /// See [`StreamMetrics::bytes_read`].
    bytes_read: AtomicU64,
    /// See [`StreamMetrics::write_syscalls`].
    write_syscalls: AtomicU64,
    /// See [`StreamMetrics::read_syscalls`].
    read_syscalls: AtomicU64,
    /// `0` until a TLS `ClientHello` record header is observed; otherwise
    /// total wire bytes across all initial `ClientHello` records.
    client_hello_record_bytes: AtomicU64,
    /// `0` until a TLS `ClientHello` record header is observed; otherwise
    /// count of initial `0x16` records.
    client_hello_records: AtomicU64,
    /// `0` until a TLS `ServerHello` / HRR record header is observed;
    /// otherwise `5 + record_length`.
    server_hello_record_bytes: AtomicU64,
    /// `true` once the RFC 8446 Section 4.1.4 HRR `random` is matched.
    hello_retry_request: AtomicBool,
    /// `UNSET_U64` until the first server byte is read after a client write.
    time_to_first_server_byte_us: AtomicU64,
}

impl Default for SharedCounters {
    fn default() -> Self {
        Self {
            bytes_written: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
            write_syscalls: AtomicU64::new(0),
            read_syscalls: AtomicU64::new(0),
            client_hello_record_bytes: AtomicU64::new(0),
            client_hello_records: AtomicU64::new(0),
            server_hello_record_bytes: AtomicU64::new(0),
            hello_retry_request: AtomicBool::new(false),
            time_to_first_server_byte_us: AtomicU64::new(UNSET_U64),
        }
    }
}

/// Adds `n` to `counter`, saturating at [`u64::MAX`].
fn saturating_add(counter: &AtomicU64, n: u64) {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current.saturating_add(n);
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => current = actual,
        }
    }
}

/// Cloneable, thread-safe handle to the counters of a [`FragmentedStream`].
///
/// The handle remains valid after the stream has been moved or dropped,
/// e.g. when a TLS connector (RFC 8446 handshake driver) takes ownership of
/// the transport and fails mid-handshake. This guarantees that on-the-wire
/// byte and segment counts are never lost on error paths.
#[derive(Debug, Clone)]
pub struct MetricsHandle(Arc<SharedCounters>);

impl MetricsHandle {
    /// Returns a point-in-time snapshot of the counters.
    ///
    /// Each counter is read atomically; the four reads are not a single
    /// atomic transaction, which is irrelevant once the stream is idle.
    pub fn snapshot(&self) -> StreamMetrics {
        let ch = self.0.client_hello_record_bytes.load(Ordering::Relaxed);
        let ch_recs = self.0.client_hello_records.load(Ordering::Relaxed);
        let sh = self.0.server_hello_record_bytes.load(Ordering::Relaxed);
        let ttfb = self.0.time_to_first_server_byte_us.load(Ordering::Relaxed);
        StreamMetrics {
            bytes_written: self.0.bytes_written.load(Ordering::Relaxed),
            bytes_read: self.0.bytes_read.load(Ordering::Relaxed),
            write_syscalls: self.0.write_syscalls.load(Ordering::Relaxed),
            read_syscalls: self.0.read_syscalls.load(Ordering::Relaxed),
            client_hello_record_bytes: (ch > 0).then_some(ch),
            client_hello_records: (ch_recs > 0).then_some(ch_recs),
            server_hello_record_bytes: (sh > 0).then_some(sh),
            hello_retry_request: self.0.hello_retry_request.load(Ordering::Relaxed),
            time_to_first_server_byte_us: (ttfb != UNSET_U64).then_some(ttfb),
        }
    }
}

/// Passive byte-stream scanner for initial outbound TLS `ClientHello`
/// records (supports both single-record and multi-record TLS fragmentation).
#[derive(Debug, Default)]
struct OutboundClientHelloScanner {
    header_buf: [u8; 6],
    header_len: usize,
    skip_remaining: usize,
    records_seen: u64,
    done: bool,
}

impl OutboundClientHelloScanner {
    fn feed(&mut self, mut data: &[u8], counters: &SharedCounters) {
        while !self.done && !data.is_empty() {
            if self.skip_remaining > 0 {
                let skip = data.len().min(self.skip_remaining);
                self.skip_remaining -= skip;
                data = data.get(skip..).unwrap_or(&[]);
                continue;
            }

            let needed: usize = if self.records_seen == 0 { 6 } else { 5 };
            let remaining = needed.saturating_sub(self.header_len);
            let take = data.len().min(remaining);
            if let (Some(src), Some(dst)) = (
                data.get(..take),
                self.header_buf
                    .get_mut(self.header_len..self.header_len + take),
            ) {
                dst.copy_from_slice(src);
                self.header_len += take;
                data = data.get(take..).unwrap_or(&[]);
            } else {
                self.done = true;
                return;
            }

            if self.header_len < needed {
                return;
            }

            let is_handshake_record = self.header_buf[0] == 0x16
                && self.header_buf[1] == 0x03
                && self.header_buf[2] <= 0x03;

            if self.records_seen == 0 {
                if is_handshake_record && self.header_buf[5] == 0x01 {
                    let frag_len =
                        usize::from(u16::from_be_bytes([self.header_buf[3], self.header_buf[4]]));
                    self.records_seen = 1;
                    counters.client_hello_records.store(1, Ordering::Relaxed);
                    counters
                        .client_hello_record_bytes
                        .store(5_u64.saturating_add(to_u64(frag_len)), Ordering::Relaxed);
                    // Byte 5 was already the first byte of the fragment payload.
                    self.skip_remaining = frag_len.saturating_sub(1);
                    self.header_len = 0;
                } else {
                    self.done = true;
                }
            } else if is_handshake_record {
                let frag_len =
                    usize::from(u16::from_be_bytes([self.header_buf[3], self.header_buf[4]]));
                self.records_seen = self.records_seen.saturating_add(1);
                counters
                    .client_hello_records
                    .store(self.records_seen, Ordering::Relaxed);
                saturating_add(
                    &counters.client_hello_record_bytes,
                    5_u64.saturating_add(to_u64(frag_len)),
                );
                self.skip_remaining = frag_len;
                self.header_len = 0;
            } else {
                self.done = true;
            }
        }
    }
}

/// Async transport wrapper that caps each underlying write at
/// `max_chunk_size` bytes and optionally pauses between chunks.
///
/// Used to emulate TCP segmentation of oversized TLS 1.3 handshake flights
/// (RFC 8446, Section 5.1 permits handshake messages to span records and
/// records to span segments) produced by hybrid post-quantum key exchange
/// (FIPS 203 ML-KEM-768 within `X25519MLKEM768`).
///
/// The delay, when configured, is armed after every successful non-empty
/// chunk and must elapse before the *next* chunk is written. It is driven by
/// a stored [`tokio::time::Sleep`], so it never blocks the runtime. Flush and
/// shutdown are delegated immediately and are not delayed.
pub struct FragmentedStream<S> {
    /// Wrapped transport.
    inner: S,
    /// Upper bound, in bytes, for each underlying write. Always `> 0`.
    max_chunk_size: usize,
    /// Optional pause between consecutive chunks.
    inter_chunk_delay: Option<Duration>,
    /// Pending inter-chunk timer, if one is currently armed.
    pending_delay: Option<Pin<Box<Sleep>>>,
    /// Accumulated I/O counters, shared with every [`MetricsHandle`].
    counters: Arc<SharedCounters>,
    /// Passive scanner for initial outbound TLS `ClientHello` record(s).
    outbound_ch: OutboundClientHelloScanner,
    /// First 43 inbound bytes observed, used to parse an initial TLS
    /// `ServerHello` / `HelloRetryRequest` header + 32-byte `random`
    /// (RFC 8446, Sections 4.1.3, 4.1.4 & 5.1).
    inbound_prefix: [u8; 43],
    /// Number of valid bytes stored in `inbound_prefix` (`0..=43`).
    inbound_prefix_len: usize,
    /// Whether `server_hello_record_bytes` was already checked at 6 bytes.
    server_hello_checked: bool,
    /// Timestamp of the first non-empty outbound write.
    first_write_at: Option<Instant>,
    /// Whether `time_to_first_server_byte_us` has already been latched.
    first_read_recorded: bool,
}

impl<S> FragmentedStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Wraps `inner`, limiting each underlying write to `max_chunk_size`
    /// bytes and optionally waiting `inter_chunk_delay` between chunks.
    ///
    /// # Errors
    ///
    /// Returns [`MlmtuError::InvalidChunkSize`] if `max_chunk_size` is `0`.
    pub fn new(
        inner: S,
        max_chunk_size: usize,
        inter_chunk_delay: Option<Duration>,
    ) -> Result<Self, MlmtuError> {
        if max_chunk_size == 0 {
            return Err(MlmtuError::InvalidChunkSize);
        }
        Ok(Self {
            inner,
            max_chunk_size,
            inter_chunk_delay,
            pending_delay: None,
            counters: Arc::new(SharedCounters::default()),
            outbound_ch: OutboundClientHelloScanner::default(),
            inbound_prefix: [0; 43],
            inbound_prefix_len: 0,
            server_hello_checked: false,
            first_write_at: None,
            first_read_recorded: false,
        })
    }

    /// Returns a snapshot of the I/O counters accumulated so far.
    pub fn metrics(&self) -> StreamMetrics {
        self.metrics_handle().snapshot()
    }

    /// Returns a handle that keeps observing this stream's counters even
    /// after the stream itself is moved into another owner or dropped.
    pub fn metrics_handle(&self) -> MetricsHandle {
        MetricsHandle(Arc::clone(&self.counters))
    }

    /// Returns the configured maximum chunk size in bytes.
    pub fn max_chunk_size(&self) -> usize {
        self.max_chunk_size
    }

    /// Returns the configured inter-chunk delay, if any.
    pub fn inter_chunk_delay(&self) -> Option<Duration> {
        self.inter_chunk_delay
    }

    /// Returns a shared reference to the wrapped transport.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Returns a mutable reference to the wrapped transport.
    ///
    /// Writing directly to the inner transport bypasses fragmentation and
    /// metrics accounting.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Consumes the wrapper and returns the inner transport.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S> fmt::Debug for FragmentedStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FragmentedStream")
            .field("max_chunk_size", &self.max_chunk_size)
            .field("inter_chunk_delay", &self.inter_chunk_delay)
            .field("delay_pending", &self.pending_delay.is_some())
            .field(
                "metrics",
                &MetricsHandle(Arc::clone(&self.counters)).snapshot(),
            )
            .finish_non_exhaustive()
    }
}

/// Converts a byte count to `u64` without panicking.
fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Appends inbound bytes into `prefix` (up to 43 bytes) to record the
/// initial `ServerHello` / `HelloRetryRequest` TLS record length at byte 6
/// and check the RFC 8446 Section 4.1.4 HRR sentinel `random` at byte 43.
fn observe_inbound_server_hello(
    prefix: &mut [u8; 43],
    prefix_len: &mut usize,
    server_hello_checked: &mut bool,
    data: &[u8],
    counters: &SharedCounters,
) {
    if *prefix_len >= prefix.len() || data.is_empty() {
        return;
    }
    let remaining = prefix.len() - *prefix_len;
    let take = data.len().min(remaining);
    if let (Some(src), Some(dst)) = (
        data.get(..take),
        prefix.get_mut(*prefix_len..*prefix_len + take),
    ) {
        dst.copy_from_slice(src);
        *prefix_len += take;
    }

    if !*server_hello_checked && *prefix_len >= 6 {
        *server_hello_checked = true;
        if prefix[0] == 0x16 && prefix[1] == 0x03 && prefix[2] <= 0x03 && prefix[5] == 0x02 {
            let fragment_len = u64::from(u16::from_be_bytes([prefix[3], prefix[4]]));
            counters
                .server_hello_record_bytes
                .store(5 + fragment_len, Ordering::Relaxed);
        }
    }

    if *prefix_len == prefix.len()
        && prefix[0] == 0x16
        && prefix[1] == 0x03
        && prefix[2] <= 0x03
        && prefix[5] == 0x02
    {
        if let Some(random) = prefix.get(11..43) {
            if random == HELLO_RETRY_REQUEST_RANDOM {
                counters.hello_retry_request.store(true, Ordering::Relaxed);
            }
        }
    }
}

impl<S> AsyncWrite for FragmentedStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Writes at most `max_chunk_size` bytes of `buf` to the inner transport,
    /// first waiting for any armed inter-chunk delay to elapse.
    ///
    /// An empty `buf` returns `Ok(0)` immediately without touching the inner
    /// transport or the counters.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if let Some(delay) = this.pending_delay.as_mut() {
            if delay.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.pending_delay = None;
        }

        let chunk_len = buf.len().min(this.max_chunk_size);
        let chunk = buf.get(..chunk_len).unwrap_or(buf);

        match Pin::new(&mut this.inner).poll_write(cx, chunk) {
            Poll::Ready(Ok(written)) => {
                if written > 0 {
                    if this.first_write_at.is_none() {
                        this.first_write_at = Some(Instant::now());
                    }
                    saturating_add(&this.counters.write_syscalls, 1);
                    saturating_add(&this.counters.bytes_written, to_u64(written));
                    if !this.first_read_recorded {
                        if let Some(written_bytes) = chunk.get(..written) {
                            this.outbound_ch.feed(written_bytes, &this.counters);
                        }
                    }
                    if let Some(d) = this.inter_chunk_delay {
                        this.pending_delay = Some(Box::pin(tokio::time::sleep(d)));
                    }
                }
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }

    /// Delegates flushing to the inner transport without delay.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    /// Delegates shutdown to the inner transport without delay.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S> AsyncRead for FragmentedStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Delegates to the inner transport and records the exact number of
    /// bytes appended to `buf` by each completed read.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let filled = buf.filled();
                let read = filled.len().saturating_sub(before);
                saturating_add(&this.counters.read_syscalls, 1);
                saturating_add(&this.counters.bytes_read, to_u64(read));
                if read > 0 {
                    if !this.first_read_recorded {
                        this.first_read_recorded = true;
                        if let Some(started) = this.first_write_at {
                            let elapsed_us = u64::try_from(started.elapsed().as_micros())
                                .unwrap_or(UNSET_U64 - 1)
                                .min(UNSET_U64 - 1);
                            this.counters
                                .time_to_first_server_byte_us
                                .store(elapsed_us, Ordering::Relaxed);
                        }
                    }
                    if let Some(new_bytes) = filled.get(before..) {
                        observe_inbound_server_hello(
                            &mut this.inbound_prefix,
                            &mut this.inbound_prefix_len,
                            &mut this.server_hello_checked,
                            new_bytes,
                            &this.counters,
                        );
                    }
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    /// Deterministic, non-uniform test payload.
    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// Writes `data` through a `FragmentedStream` over a duplex pipe and
    /// returns the bytes observed by the peer plus the final metrics.
    async fn roundtrip(
        data: &[u8],
        chunk: usize,
        delay: Option<Duration>,
    ) -> anyhow::Result<(Vec<u8>, StreamMetrics)> {
        let (client, mut server) = duplex(64 * 1024);
        let mut stream = FragmentedStream::new(client, chunk, delay)?;

        let reader = tokio::spawn(async move {
            let mut received = Vec::new();
            server.read_to_end(&mut received).await.map(|_| received)
        });

        stream.write_all(data).await?;
        stream.flush().await?;
        stream.shutdown().await?;
        let metrics = stream.metrics();
        drop(stream);

        let received = reader.await??;
        Ok((received, metrics))
    }

    #[tokio::test]
    async fn splits_1600_bytes_into_four_400_byte_chunks() -> anyhow::Result<()> {
        let data = payload(1600);
        let (received, m) = roundtrip(&data, 400, None).await?;
        assert_eq!(received, data);
        assert_eq!(m.bytes_written, 1600);
        assert_eq!(m.write_syscalls, 4);
        Ok(())
    }

    #[tokio::test]
    async fn payload_below_limit_uses_single_write() -> anyhow::Result<()> {
        let data = payload(120);
        let (received, m) = roundtrip(&data, 512, None).await?;
        assert_eq!(received, data);
        assert_eq!(m.write_syscalls, 1);
        assert_eq!(m.bytes_written, 120);
        Ok(())
    }

    #[tokio::test]
    async fn empty_payload_is_handled_safely() -> anyhow::Result<()> {
        let (received, m) = roundtrip(&[], 400, Some(Duration::from_millis(10))).await?;
        assert!(received.is_empty());
        assert_eq!(m, StreamMetrics::default());

        // Direct zero-length write must return Ok(0) without looping.
        let (client, _server) = duplex(16);
        let mut stream = FragmentedStream::new(client, 4, None)?;
        let n = tokio::time::timeout(Duration::from_secs(1), stream.write(&[])).await??;
        assert_eq!(n, 0);
        assert_eq!(stream.metrics().write_syscalls, 0);
        Ok(())
    }

    #[tokio::test]
    async fn zero_chunk_size_is_rejected() {
        let (client, _server) = duplex(16);
        let result = FragmentedStream::new(client, 0, None);
        assert!(matches!(result, Err(MlmtuError::InvalidChunkSize)));
    }

    #[tokio::test]
    async fn inter_chunk_delay_is_respected() -> anyhow::Result<()> {
        let delay = Duration::from_millis(10);
        let data = payload(300);
        let start = Instant::now();
        let (received, m) = roundtrip(&data, 100, Some(delay)).await?;
        let elapsed = start.elapsed();

        assert_eq!(received, data);
        assert_eq!(m.write_syscalls, 3);
        assert_eq!(m.bytes_written, 300);
        // Three chunks => two inter-chunk gaps.
        assert!(
            elapsed >= delay * 2,
            "elapsed {elapsed:?} shorter than expected {:?}",
            delay * 2
        );
        Ok(())
    }

    #[tokio::test]
    async fn counts_only_bytes_accepted_under_backpressure() -> anyhow::Result<()> {
        // Duplex buffer (100) smaller than chunk size (400): the inner
        // transport accepts partial writes, which must be counted exactly.
        let (client, mut server) = duplex(100);
        let mut stream = FragmentedStream::new(client, 400, None)?;
        let data = payload(1000);

        let reader = tokio::spawn(async move {
            let mut received = Vec::new();
            server.read_to_end(&mut received).await.map(|_| received)
        });

        stream.write_all(&data).await?;
        stream.shutdown().await?;
        let m = stream.metrics();
        drop(stream);

        assert_eq!(reader.await??, data);
        assert_eq!(m.bytes_written, 1000);
        assert!(m.write_syscalls >= 10);
        Ok(())
    }

    #[tokio::test]
    async fn read_metrics_are_accurate() -> anyhow::Result<()> {
        let (client, mut server) = duplex(4096);
        let mut stream = FragmentedStream::new(client, 64, None)?;
        let data = payload(777);

        server.write_all(&data).await?;
        server.shutdown().await?;

        let mut received = Vec::new();
        stream.read_to_end(&mut received).await?;
        let m = stream.metrics();

        assert_eq!(received, data);
        assert_eq!(m.bytes_read, 777);
        // At least one data read plus the terminating EOF read.
        assert!(m.read_syscalls >= 2);
        assert_eq!(m.bytes_written, 0);
        Ok(())
    }

    #[tokio::test]
    async fn metrics_handle_survives_stream_drop() -> anyhow::Result<()> {
        let (client, mut server) = duplex(4096);
        let mut stream = FragmentedStream::new(client, 10, None)?;
        let handle = stream.metrics_handle();

        stream.write_all(&payload(35)).await?;
        drop(stream);

        let mut sink = Vec::new();
        server.read_to_end(&mut sink).await?;
        let m = handle.snapshot();
        assert_eq!(m.bytes_written, 35);
        assert_eq!(m.write_syscalls, 4);
        assert_eq!(m.client_hello_record_bytes, None);
        Ok(())
    }

    #[tokio::test]
    async fn parses_client_hello_record_bytes_even_at_one_byte_chunks() -> anyhow::Result<()> {
        // Synthetic TLS 1.3 ClientHello record header: 0x16 0x03 0x01 <len=1422> 0x01 ...
        let mut fake_hello = vec![0x16, 0x03, 0x01, 0x05, 0x8E, 0x01];
        fake_hello.extend_from_slice(&[0xAA; 10]);

        let (received, m) = roundtrip(&fake_hello, 1, None).await?;
        assert_eq!(received, fake_hello);
        assert_eq!(m.client_hello_record_bytes, Some(5 + 0x058E));
        Ok(())
    }

    #[tokio::test]
    async fn observes_server_hello_record_bytes_and_ttfb() -> anyhow::Result<()> {
        let (client, mut server) = duplex(4096);
        let mut stream = FragmentedStream::new(client, 64, None)?;

        let responder = tokio::spawn(async move {
            let mut req = [0u8; 4];
            server.read_exact(&mut req).await?;
            tokio::time::sleep(Duration::from_millis(10)).await;
            // Synthetic TLS 1.3 ServerHello record: 0x16 0x03 0x03 <len=1210> 0x02 ...
            let mut sh = vec![0x16, 0x03, 0x03, 0x04, 0xBA, 0x02];
            sh.extend_from_slice(&[0xBB; 20]);
            server.write_all(&sh).await?;
            server.shutdown().await?;
            Ok::<(), io::Error>(())
        });

        stream.write_all(b"ping").await?;
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await?;
        responder.await??;

        let m = stream.metrics();
        assert_eq!(m.server_hello_record_bytes, Some(5 + 0x04BA));
        assert!(!m.hello_retry_request);
        assert!(
            m.time_to_first_server_byte_us.is_some_and(|us| us >= 5_000),
            "ttfb = {:?}",
            m.time_to_first_server_byte_us
        );
        Ok(())
    }

    #[tokio::test]
    async fn detects_rfc8446_hello_retry_request_magic_random() -> anyhow::Result<()> {
        let (client, mut server) = duplex(4096);
        let mut stream = FragmentedStream::new(client, 64, None)?;

        let responder = tokio::spawn(async move {
            let mut req = [0u8; 4];
            server.read_exact(&mut req).await?;
            // TLS record header (5 B) + Handshake header (4 B, type 0x02) +
            // legacy_version (2 B) + 32-byte RFC 8446 §4.1.4 HRR random.
            let mut hrr = vec![
                0x16, 0x03, 0x03, 0x00, 0x26, 0x02, 0x00, 0x00, 0x22, 0x03, 0x03,
            ];
            hrr.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
            server.write_all(&hrr).await?;
            server.shutdown().await?;
            Ok::<(), io::Error>(())
        });

        stream.write_all(b"ping").await?;
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await?;
        responder.await??;

        let m = stream.metrics();
        assert!(m.hello_retry_request);
        assert_eq!(m.server_hello_record_bytes, Some(5 + 0x26));
        Ok(())
    }

    #[tokio::test]
    async fn counts_multi_record_client_hello_headers() -> anyhow::Result<()> {
        // Two consecutive 0x16 TLS records carrying a fragmented ClientHello:
        // record 1: 5 + 10 bytes, record 2: 5 + 8 bytes.
        let mut flight = vec![0x16, 0x03, 0x01, 0x00, 0x0A, 0x01];
        flight.extend_from_slice(&[0x11; 9]);
        flight.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x08]);
        flight.extend_from_slice(&[0x22; 8]);

        let (received, m) = roundtrip(&flight, 3, None).await?;
        assert_eq!(received, flight);
        assert_eq!(m.client_hello_records, Some(2));
        assert_eq!(m.client_hello_record_bytes, Some((5 + 10) + (5 + 8)));
        Ok(())
    }
}
