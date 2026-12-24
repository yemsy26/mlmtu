//! QUIC / HTTP/3 hybrid post-quantum handshake probing (RFC 9000, RFC 9001,
//! RFC 9114, FIPS 203).
//!
//! Uses `s2n-quic` backed exclusively by `rustls` + `aws-lc-rs` (zero `ring`
//! dependency) with a typed event subscriber to measure real UDP datagram
//! counts, Initial packet splits, QUIC `Retry` packets (RFC 9000 §17.2.5),
//! packet loss, path MTU updates, and exact negotiated key exchange groups.

pub mod probe;
mod udp_io;

pub use probe::{
    execute_quic_probe, run_quic_matrix, QuicHandshakeTelemetry, QuicMatrixConfig,
    QuicMatrixReport, QuicMtuSweepReport, QuicMtuSweepStep, QuicProbeConfig, QuicVerdict,
    MAX_QUIC_SWEEP_MTU, MIN_QUIC_INITIAL_MTU,
};
