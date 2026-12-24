//! TLS 1.3 handshake probing (RFC 8446).
//!
//! Hosts the `rustls` (backed by `aws-lc-rs`) client probe used to negotiate
//! either the classic `X25519` group (RFC 8446, Section 4.2.7) or the hybrid
//! `X25519MLKEM768` group (draft-ietf-tls-ecdhe-mlkem; ML-KEM-768 per
//! FIPS 203) over instrumented, optionally fragmented transports from
//! [`crate::net`].

pub mod probe;

pub use probe::{
    execute_tls_probe, FailureKind, HandshakeTelemetry, HybridGroup, KeyExchangeProfile,
    NoCertVerification, ProbeConfig, MAX_TLS_RECORD_SIZE, MIN_TLS_RECORD_SIZE,
};
