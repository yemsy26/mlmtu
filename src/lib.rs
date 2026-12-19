//! # mlmtu
//!
//! Auditable network diagnostic toolkit for evaluating the resilience of
//! TLS 1.3 endpoints (RFC 8446) against hybrid post-quantum key exchange
//! (`X25519MLKEM768`, combining X25519 with ML-KEM-768 as specified in
//! FIPS 203).
//!
//! Hybrid key shares inflate the TLS `ClientHello` beyond a single typical
//! TCP segment (> 1,400 bytes). This crate provides instrumented transports
//! that deliberately segment outbound traffic to emulate small path MTUs and
//! fragmenting middleboxes, so that handshake behaviour can be measured
//! reproducibly.
//!
//! All cryptography is delegated to `rustls` backed by `aws-lc-rs`; this
//! crate implements no cryptographic primitives of its own.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]

pub mod net;
pub mod report;
pub mod tls;

#[cfg(test)]
mod test_support;

/// Root error type for every fallible operation exposed by the `mlmtu` library.
#[derive(Debug, thiserror::Error)]
pub enum MlmtuError {
    /// The configured maximum chunk size was zero.
    ///
    /// A zero-byte segment limit would prevent any forward progress when
    /// writing a TLS record stream (RFC 8446, Section 5.1), so it is rejected
    /// at construction time.
    #[error("invalid chunk size: max_chunk_size must be greater than 0")]
    InvalidChunkSize,

    /// The configured repetition count was zero.
    ///
    /// A diagnostic matrix must run at least once (`repeat >= 1`).
    #[error("invalid repeat count: repeat must be at least 1")]
    InvalidRepeatCount,

    /// Target hostname resolution failed, timed out, or returned no address
    /// matching the requested IP family.
    #[error("DNS resolution error: {0}")]
    DnsResolution(String),

    /// The target host is not a valid TLS `server_name` (RFC 6066, Section 3,
    /// as used by RFC 8446, Section 4.4.2.2): neither a DNS name nor an IP
    /// address literal.
    #[error("invalid TLS server name: {0:?}")]
    InvalidServerName(String),

    /// `rustls` rejected the TLS client configuration (e.g. the selected
    /// key exchange groups are incompatible with TLS 1.3, RFC 8446).
    #[error("TLS configuration error: {0}")]
    TlsConfig(#[from] rustls::Error),

    /// An I/O error reported by the underlying transport.
    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),
}
