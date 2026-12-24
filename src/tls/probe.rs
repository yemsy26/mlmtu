//! Hybrid post-quantum TLS 1.3 handshake probe.
//!
//! [`execute_tls_probe`] performs a single TLS 1.3 handshake (RFC 8446,
//! Section 2) against a target endpoint while offering exactly one key
//! exchange group, selected by [`KeyExchangeProfile`]:
//!
//! * `X25519` (IANA `NamedGroup` `0x001D`, RFC 8446, Section 4.2.7), or
//! * `X25519MLKEM768` (IANA `NamedGroup` `0x11EC`,
//!   draft-ietf-tls-ecdhe-mlkem), a hybrid of X25519 and ML-KEM-768
//!   (FIPS 203) whose 1,216-byte client key share pushes the `ClientHello`
//!   past a typical single TCP segment.
//!
//! The TCP transport is wrapped in a [`FragmentedStream`] so that outbound
//! handshake bytes can be segmented to emulate small path MTUs, and so that
//! on-the-wire counters are preserved even when the handshake fails.
//!
//! All cryptography is performed by `rustls` with the
//! [`rustls::crypto::aws_lc_rs`] provider; nothing here implements a
//! cryptographic primitive.

use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::net::{FragmentedStream, StreamMetrics};
use crate::MlmtuError;

/// Hybrid post-quantum key exchange group family supported natively by
/// `rustls` + `aws-lc-rs` (draft-ietf-tls-ecdhe-mlkem; ML-KEM per FIPS 203).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HybridGroup {
    /// `X25519MLKEM768` (IANA `0x11EC`): X25519 (32 B) + ML-KEM-768
    /// (1,184 B client / 1,088 B server). Classic fallback: `X25519` (`0x001D`).
    #[default]
    X25519MlKem768,
    /// `secp256r1MLKEM768` (IANA `0x11EB`): P-256 (65 B) + ML-KEM-768
    /// (1,184 B client / 1,088 B server). Classic fallback: `secp256r1` (`0x0017`).
    SecP256r1MlKem768,
    /// `secp384r1MLKEM1024` (IANA `0x11ED`, NIST Level 5 / CNSA 2.0): P-384
    /// (97 B) + ML-KEM-1024 (1,568 B client / 1,568 B server). Classic
    /// fallback: `secp384r1` (`0x0018`).
    SecP384r1MlKem1024,
}

impl HybridGroup {
    /// Returns the IANA `NamedGroup` code point for the hybrid group.
    pub fn iana_code_point(self) -> u16 {
        match self {
            Self::X25519MlKem768 => 0x11EC,
            Self::SecP256r1MlKem768 => 0x11EB,
            Self::SecP384r1MlKem1024 => 0x11ED,
        }
    }

    /// Returns the exact `rustls::NamedGroup` debug/registry name for the
    /// hybrid group.
    pub fn hybrid_iana_name(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::SecP256r1MlKem768 => "secp256r1MLKEM768",
            Self::SecP384r1MlKem1024 => "secp384r1MLKEM1024",
        }
    }

    /// Returns the exact `rustls::NamedGroup` debug/registry name for the
    /// paired classical ECDHE group.
    pub fn classic_iana_name(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "X25519",
            Self::SecP256r1MlKem768 => "secp256r1",
            Self::SecP384r1MlKem1024 => "secp384r1",
        }
    }

    /// Returns the paired classic-only [`KeyExchangeProfile`].
    pub fn classic_profile(self) -> KeyExchangeProfile {
        match self {
            Self::X25519MlKem768 => KeyExchangeProfile::ClassicX25519,
            Self::SecP256r1MlKem768 => KeyExchangeProfile::ClassicSecP256r1,
            Self::SecP384r1MlKem1024 => KeyExchangeProfile::ClassicSecP384r1,
        }
    }

    /// Returns the hybrid-only [`KeyExchangeProfile`].
    pub fn hybrid_profile(self) -> KeyExchangeProfile {
        match self {
            Self::X25519MlKem768 => KeyExchangeProfile::HybridX25519MlKem768,
            Self::SecP256r1MlKem768 => KeyExchangeProfile::HybridSecP256r1MlKem768,
            Self::SecP384r1MlKem1024 => KeyExchangeProfile::HybridSecP384r1MlKem1024,
        }
    }

    /// Returns the browser-style `[hybrid, classic]` fallback
    /// [`KeyExchangeProfile`].
    pub fn browser_like_profile(self) -> KeyExchangeProfile {
        match self {
            Self::X25519MlKem768 => KeyExchangeProfile::BrowserLikeHybridWithFallback,
            Self::SecP256r1MlKem768 => KeyExchangeProfile::BrowserLikeSecP256r1MlKem768,
            Self::SecP384r1MlKem1024 => KeyExchangeProfile::BrowserLikeSecP384r1MlKem1024,
        }
    }

    /// Returns the ML-KEM encapsulation key size in bytes (FIPS 203, Table 3).
    pub fn mlkem_encap_key_bytes(self) -> u64 {
        match self {
            Self::X25519MlKem768 | Self::SecP256r1MlKem768 => 1184,
            Self::SecP384r1MlKem1024 => 1568,
        }
    }

    /// Returns the ML-KEM ciphertext size in bytes (FIPS 203, Table 3).
    pub fn mlkem_ciphertext_bytes(self) -> u64 {
        match self {
            Self::X25519MlKem768 | Self::SecP256r1MlKem768 => 1088,
            Self::SecP384r1MlKem1024 => 1568,
        }
    }
}

impl fmt::Display for HybridGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.hybrid_iana_name())
    }
}

/// Key exchange groups offered by the probe in the `supported_groups` and
/// `key_share` extensions of the `ClientHello` (RFC 8446, Sections 4.2.7
/// and 4.2.8).
///
/// The single-group profiles force the server to either accept that group
/// or abort the handshake; the browser-like fallback profiles let a server
/// without ML-KEM support fall back to the paired classical ECDHE group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyExchangeProfile {
    /// Classic elliptic-curve Diffie-Hellman over Curve25519
    /// (IANA `NamedGroup` `0x001D`, RFC 8446, Section 4.2.7; RFC 7748).
    ClassicX25519,
    /// Hybrid X25519 + ML-KEM-768 key agreement
    /// (IANA `NamedGroup` `0x11EC`, draft-ietf-tls-ecdhe-mlkem; ML-KEM per
    /// FIPS 203). The client key share carries a 1,184-byte ML-KEM-768
    /// encapsulation key plus a 32-byte X25519 public key.
    HybridX25519MlKem768,
    /// Browser-style offer: `X25519MLKEM768` preferred, `X25519` as
    /// fallback, in the same `ClientHello` (preference order per RFC 8446,
    /// Section 4.2.7), mirroring current Chrome and Firefox defaults. The
    /// `ClientHello` is as large as the hybrid-only offer, but a server
    /// without ML-KEM support can still complete the handshake with
    /// `X25519`, directly or via `HelloRetryRequest` (Section 4.1.4).
    BrowserLikeHybridWithFallback,
    /// Classic NIST P-256 ECDHE (`secp256r1`, IANA `0x0017`, RFC 8446 §4.2.7).
    ClassicSecP256r1,
    /// Hybrid P-256 + ML-KEM-768 (`secp256r1MLKEM768`, IANA `0x11EB`,
    /// draft-ietf-tls-ecdhe-mlkem; FIPS 203). Client share: 1,249 bytes.
    HybridSecP256r1MlKem768,
    /// Browser-style `[secp256r1MLKEM768, secp256r1]` offer with fallback.
    BrowserLikeSecP256r1MlKem768,
    /// Classic NIST P-384 ECDHE (`secp384r1`, IANA `0x0018`, RFC 8446 §4.2.7).
    ClassicSecP384r1,
    /// Hybrid P-384 + ML-KEM-1024 (`secp384r1MLKEM1024`, IANA `0x11ED`,
    /// draft-ietf-tls-ecdhe-mlkem; FIPS 203). Client share: 1,665 bytes.
    HybridSecP384r1MlKem1024,
    /// Browser-style `[secp384r1MLKEM1024, secp384r1]` offer with fallback.
    BrowserLikeSecP384r1MlKem1024,
}

impl KeyExchangeProfile {
    /// Returns the IANA TLS `NamedGroup` code point of this profile's most
    /// preferred group (RFC 8446, Section 4.2.7).
    pub fn iana_code_point(self) -> u16 {
        match self {
            Self::ClassicX25519 => 0x001D,
            Self::HybridX25519MlKem768 | Self::BrowserLikeHybridWithFallback => 0x11EC,
            Self::ClassicSecP256r1 => 0x0017,
            Self::HybridSecP256r1MlKem768 | Self::BrowserLikeSecP256r1MlKem768 => 0x11EB,
            Self::ClassicSecP384r1 => 0x0018,
            Self::HybridSecP384r1MlKem1024 | Self::BrowserLikeSecP384r1MlKem1024 => 0x11ED,
        }
    }

    /// Returns the IANA registry name of this profile's most preferred
    /// `NamedGroup`.
    pub fn iana_name(self) -> &'static str {
        match self {
            Self::ClassicX25519 => "X25519",
            Self::HybridX25519MlKem768 | Self::BrowserLikeHybridWithFallback => "X25519MLKEM768",
            Self::ClassicSecP256r1 => "secp256r1",
            Self::HybridSecP256r1MlKem768 | Self::BrowserLikeSecP256r1MlKem768 => {
                "secp256r1MLKEM768"
            }
            Self::ClassicSecP384r1 => "secp384r1",
            Self::HybridSecP384r1MlKem1024 | Self::BrowserLikeSecP384r1MlKem1024 => {
                "secp384r1MLKEM1024"
            }
        }
    }

    /// Returns every offered group, in preference order, as a
    /// human-readable label (e.g. `"X25519MLKEM768, X25519"`).
    pub fn offered_groups(self) -> &'static str {
        match self {
            Self::ClassicX25519 => "X25519",
            Self::HybridX25519MlKem768 => "X25519MLKEM768",
            Self::BrowserLikeHybridWithFallback => "X25519MLKEM768, X25519",
            Self::ClassicSecP256r1 => "secp256r1",
            Self::HybridSecP256r1MlKem768 => "secp256r1MLKEM768",
            Self::BrowserLikeSecP256r1MlKem768 => "secp256r1MLKEM768, secp256r1",
            Self::ClassicSecP384r1 => "secp384r1",
            Self::HybridSecP384r1MlKem1024 => "secp384r1MLKEM1024",
            Self::BrowserLikeSecP384r1MlKem1024 => "secp384r1MLKEM1024, secp384r1",
        }
    }

    /// Builds a [`CryptoProvider`] derived from
    /// [`aws_lc_rs::default_provider`] whose `kx_groups` contains exactly
    /// this profile's groups, in preference order. Cipher suites, signature
    /// verification algorithms and randomness remain those of the
    /// `aws-lc-rs` default provider.
    pub fn crypto_provider(self) -> CryptoProvider {
        let kx_groups = match self {
            Self::ClassicX25519 => vec![aws_lc_rs::kx_group::X25519],
            Self::HybridX25519MlKem768 => vec![aws_lc_rs::kx_group::X25519MLKEM768],
            Self::BrowserLikeHybridWithFallback => vec![
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::X25519,
            ],
            Self::ClassicSecP256r1 => vec![aws_lc_rs::kx_group::SECP256R1],
            Self::HybridSecP256r1MlKem768 => vec![aws_lc_rs::kx_group::SECP256R1MLKEM768],
            Self::BrowserLikeSecP256r1MlKem768 => vec![
                aws_lc_rs::kx_group::SECP256R1MLKEM768,
                aws_lc_rs::kx_group::SECP256R1,
            ],
            Self::ClassicSecP384r1 => vec![aws_lc_rs::kx_group::SECP384R1],
            Self::HybridSecP384r1MlKem1024 => vec![aws_lc_rs::kx_group::SECP384R1MLKEM1024],
            Self::BrowserLikeSecP384r1MlKem1024 => vec![
                aws_lc_rs::kx_group::SECP384R1MLKEM1024,
                aws_lc_rs::kx_group::SECP384R1,
            ],
        };
        CryptoProvider {
            kx_groups,
            ..aws_lc_rs::default_provider()
        }
    }
}

impl fmt::Display for KeyExchangeProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.offered_groups())
    }
}

/// Machine-readable cause of a failed probe.
///
/// The distinction between a TLS alert and a transport-level failure is
/// diagnostically decisive: an alert (RFC 8446, Section 6) proves the
/// `ClientHello` reached a TLS endpoint that parsed and rejected it, whereas
/// a reset, premature EOF or timeout without any alert is consistent with a
/// path element discarding or truncating the flight.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum FailureKind {
    /// The TCP connection could not be established (e.g. refused, unroutable).
    TcpConnect,
    /// The probe deadline expired during TCP connect or the TLS handshake.
    Timeout,
    /// The peer sent a fatal TLS alert (RFC 8446, Section 6.2).
    TlsAlert {
        /// Alert description as reported by `rustls`, e.g. `"HandshakeFailure"`.
        alert: String,
    },
    /// The connection was reset or aborted by the peer or a path element.
    PeerReset,
    /// The peer closed the connection before the handshake completed,
    /// without sending a TLS alert.
    PeerEof,
    /// The server certificate was rejected by the client verifier
    /// (RFC 8446, Section 4.4.2.4).
    CertificateRejected,
    /// Any other TLS or I/O error (see `failure_reason` for details).
    Other,
}

impl FailureKind {
    /// Returns `true` for transport-level failures that carried no TLS
    /// alert: [`Self::PeerReset`], [`Self::PeerEof`] and [`Self::Timeout`].
    pub fn is_silent_transport_failure(&self) -> bool {
        matches!(self, Self::PeerReset | Self::PeerEof | Self::Timeout)
    }

    /// Classifies a handshake error returned by `tokio-rustls`, which wraps
    /// [`rustls::Error`] inside [`io::Error`] values.
    fn from_handshake_error(err: &io::Error) -> Self {
        if let Some(tls) = err
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            return match tls {
                rustls::Error::AlertReceived(alert) => Self::TlsAlert {
                    alert: format!("{alert:?}"),
                },
                rustls::Error::InvalidCertificate(_) => Self::CertificateRejected,
                _ => Self::Other,
            };
        }
        match err.kind() {
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe => Self::PeerReset,
            io::ErrorKind::UnexpectedEof => Self::PeerEof,
            io::ErrorKind::TimedOut => Self::Timeout,
            _ => Self::Other,
        }
    }
}

impl fmt::Display for FailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TlsAlert { alert } => write!(f, "TlsAlert({alert})"),
            other => fmt::Debug::fmt(other, f),
        }
    }
}

/// Minimum valid TLS record fragment size accepted by `rustls` (RFC 8446 §5.1).
pub const MIN_TLS_RECORD_SIZE: usize = 32;
/// Maximum valid TLS record fragment size accepted by `rustls` (16,384 B
/// payload + 5 B TLS record header, RFC 8446 §5.1).
pub const MAX_TLS_RECORD_SIZE: usize = 16_389;

/// Parameters of a single TLS 1.3 handshake probe.
#[derive(Debug, Clone)]
pub struct ProbeConfig {
    /// Host name sent in the `server_name` extension (RFC 6066, Section 3;
    /// RFC 8446, Section 4.2) and used for certificate name validation.
    /// May also be an IP address literal.
    pub target_host: String,
    /// TCP endpoint to connect to, as `host:port` or `ip:port`.
    pub target_addr: String,
    /// Key exchange group to offer (RFC 8446, Section 4.2.7).
    pub profile: KeyExchangeProfile,
    /// Maximum bytes per underlying TCP write. `Some(n)` segments the
    /// handshake flights into writes of at most `n` bytes; `None` disables
    /// artificial segmentation (`usize::MAX`) while still measuring traffic.
    /// `Some(0)` is rejected with [`MlmtuError::InvalidChunkSize`].
    pub max_chunk_size: Option<usize>,
    /// Optional TLS record-layer fragment cap (`32..=16389` bytes, passed to
    /// `rustls::ClientConfig::max_fragment_size`, RFC 8446 Section 5.1) that
    /// splits the outbound `ClientHello` across multiple `0x16` TLS records.
    pub max_tls_record_size: Option<usize>,
    /// Optional non-blocking pause inserted between consecutive segments.
    pub inter_chunk_delay: Option<Duration>,
    /// Global deadline covering both the TCP connect and the TLS handshake,
    /// measured from the start of the probe.
    pub timeout: Duration,
    /// Disables server certificate chain and host name validation
    /// (RFC 8446, Section 4.4.2.4) via [`NoCertVerification`], while still
    /// verifying the `CertificateVerify` signature (Section 4.4.3).
    /// Intended only for lab endpoints and self-signed test servers.
    pub allow_invalid_certs: bool,
}

/// Outcome and wire-level measurements of a single TLS 1.3 handshake probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeTelemetry {
    /// Key exchange profile offered in the `ClientHello`.
    pub profile_requested: KeyExchangeProfile,
    /// `true` if the TLS 1.3 handshake completed (client `Finished` sent,
    /// RFC 8446, Section 4.4.4).
    pub succeeded: bool,
    /// Negotiated `NamedGroup` as reported by `rustls`, e.g.
    /// `"X25519MLKEM768"`; `None` if the handshake failed.
    pub negotiated_kx_group: Option<String>,
    /// Negotiated TLS 1.3 cipher suite (RFC 8446, Appendix B.4).
    pub negotiated_cipher_suite: Option<String>,
    /// Negotiated protocol version (RFC 8446, Section 4.2.1).
    pub protocol_version: Option<String>,
    /// Wall-clock duration of the TLS handshake only (excluding TCP
    /// connect), in microseconds. `0` if the handshake was never started.
    pub handshake_duration_us: u128,
    /// Bytes written to the TCP socket during the handshake (includes
    /// `ClientHello`, optional `ChangeCipherSpec`, and client `Finished`).
    pub bytes_sent: u64,
    /// Exact total wire length across all initial outbound TLS `ClientHello`
    /// records (RFC 8446, Sections 4.1.2 and 5.1), excluding later handshake
    /// records such as `Finished`; `None` if no `ClientHello` record was
    /// written (e.g. TCP connect failed).
    #[serde(default)]
    pub client_hello_bytes: Option<u64>,
    /// Number of outbound TLS `Handshake` (`0x16`) records carrying the
    /// initial `ClientHello` flight (`1` normally; `> 1` when
    /// `max_tls_record_size` fragments the `ClientHello` across records).
    #[serde(default)]
    pub client_hello_records: Option<u64>,
    /// Bytes read from the TCP socket during the handshake (the server
    /// flight: `ServerHello`, `EncryptedExtensions`, `Certificate`,
    /// `CertificateVerify`, `Finished`).
    pub bytes_received: u64,
    /// Exact wire length (`5 + record_length`) of the initial inbound TLS
    /// `ServerHello` (or `HelloRetryRequest` when `hello_retry_request` is
    /// `true`) record (RFC 8446, Sections 4.1.3, 4.1.4 and 5.1); `None` if
    /// none arrived before failure.
    #[serde(default)]
    pub server_hello_bytes: Option<u64>,
    /// `true` if the server's initial `ServerHello` record carried the
    /// RFC 8446 Section 4.1.4 `HelloRetryRequest` sentinel `random` value,
    /// adding an extra round-trip before key exchange completed.
    #[serde(default)]
    pub hello_retry_request: bool,
    /// Number of X.509 certificates presented by the server in its
    /// `Certificate` message (RFC 8446, Section 4.4.2), observed via
    /// `rustls::Connection::peer_certificates()`; `None` on handshake failure.
    #[serde(default)]
    pub server_cert_chain_len: Option<usize>,
    /// Total DER size in bytes of the server's presented certificate chain,
    /// observed via `rustls::Connection::peer_certificates()`; `None` on
    /// handshake failure.
    #[serde(default)]
    pub server_cert_chain_bytes: Option<u64>,
    /// Number of successful TCP write calls during the handshake; with
    /// `TCP_NODELAY` this approximates the number of segments emitted.
    pub write_syscalls: u64,
    /// Number of completed TCP read calls during the server flight.
    #[serde(default)]
    pub read_syscalls: u64,
    /// Microseconds elapsed between the first outbound `ClientHello` write
    /// and the first inbound byte from the server, or `None` if no server
    /// byte arrived.
    #[serde(default)]
    pub time_to_first_server_byte_us: Option<u64>,
    /// Human-readable cause of failure (TCP error, TLS alert, or timeout);
    /// `None` on success.
    pub failure_reason: Option<String>,
    /// Machine-readable classification of the failure; `None` on success.
    #[serde(default)]
    pub failure_kind: Option<FailureKind>,
}

impl HandshakeTelemetry {
    /// Builds a failed-probe record preserving the given wire counters.
    fn failure(
        profile: KeyExchangeProfile,
        kind: FailureKind,
        reason: String,
        metrics: StreamMetrics,
        handshake_duration_us: u128,
    ) -> Self {
        Self {
            profile_requested: profile,
            succeeded: false,
            negotiated_kx_group: None,
            negotiated_cipher_suite: None,
            protocol_version: None,
            handshake_duration_us,
            bytes_sent: metrics.bytes_written,
            client_hello_bytes: metrics.client_hello_record_bytes,
            client_hello_records: metrics.client_hello_records,
            bytes_received: metrics.bytes_read,
            server_hello_bytes: metrics.server_hello_record_bytes,
            hello_retry_request: metrics.hello_retry_request,
            server_cert_chain_len: None,
            server_cert_chain_bytes: None,
            write_syscalls: metrics.write_syscalls,
            read_syscalls: metrics.read_syscalls,
            time_to_first_server_byte_us: metrics.time_to_first_server_byte_us,
            failure_reason: Some(reason),
            failure_kind: Some(kind),
        }
    }
}

/// Server certificate verifier that accepts any certificate chain and
/// server name.
///
/// # Security
///
/// This skips X.509 path validation and identity checks
/// (RFC 8446, Section 4.4.2.4), so it provides **no authentication** and
/// must only be used for diagnostics against lab or self-signed endpoints.
/// The handshake signature in `CertificateVerify` (RFC 8446, Section 4.4.3)
/// is still verified against the presented leaf key using the
/// `aws-lc-rs` default provider's signature verification algorithms, so the
/// peer must at least possess the private key of the certificate it sent.
#[derive(Debug)]
pub struct NoCertVerification {
    /// Signature algorithms used for `CertificateVerify` checks.
    algorithms: WebPkiSupportedAlgorithms,
}

impl NoCertVerification {
    /// Creates a verifier delegating signature checks to
    /// `aws_lc_rs::default_provider().signature_verification_algorithms`.
    pub fn new() -> Self {
        Self {
            algorithms: aws_lc_rs::default_provider().signature_verification_algorithms,
        }
    }
}

impl Default for NoCertVerification {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerCertVerifier for NoCertVerification {
    /// Unconditionally accepts the server certificate chain and name.
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    /// Verifies a TLS 1.2 `ServerKeyExchange` signature with `aws-lc-rs`.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    /// Verifies a TLS 1.3 `CertificateVerify` signature (RFC 8446,
    /// Section 4.4.3) with `aws-lc-rs`.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    /// Advertises the signature schemes supported by the `aws-lc-rs`
    /// provider in `signature_algorithms` (RFC 8446, Section 4.2.3).
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Builds a TLS 1.3-only `rustls::ClientConfig` shared by both TCP and QUIC
/// probes.
pub(crate) fn build_tls_client_config(
    profile: KeyExchangeProfile,
    allow_invalid_certs: bool,
    alpn_protocols: &[&[u8]],
    max_tls_record_size: Option<usize>,
) -> Result<ClientConfig, MlmtuError> {
    if let Some(sz) = max_tls_record_size {
        if !(MIN_TLS_RECORD_SIZE..=MAX_TLS_RECORD_SIZE).contains(&sz) {
            return Err(MlmtuError::InvalidTlsRecordSize(sz));
        }
    }

    let builder = ClientConfig::builder_with_provider(Arc::new(profile.crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?;

    let mut client_config = if allow_invalid_certs {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerification::new()))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    if !alpn_protocols.is_empty() {
        client_config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    }
    client_config.max_fragment_size = max_tls_record_size;
    Ok(client_config)
}

/// Builds a TLS 1.3-only client configuration for a TCP `ProbeConfig`.
fn build_client_config(config: &ProbeConfig) -> Result<ClientConfig, MlmtuError> {
    build_tls_client_config(
        config.profile,
        config.allow_invalid_certs,
        &[],
        config.max_tls_record_size,
    )
}

/// Executes one TLS 1.3 handshake probe and returns its telemetry.
///
/// Network-level outcomes (TCP connect failure, TLS alert such as
/// `handshake_failure` when the server shares no group, RFC 8446,
/// Section 4.1.1, connection reset, or deadline expiry) are reported as
/// `Ok(HandshakeTelemetry { succeeded: false, .. })`, with the bytes and
/// writes that reached the socket before the failure preserved.
///
/// The probe offers only TLS 1.3 and only the groups selected by
/// [`ProbeConfig::profile`]. `TCP_NODELAY` is enabled so that each
/// fragment is handed to the network without Nagle coalescing. Failures
/// are classified in [`HandshakeTelemetry::failure_kind`].
///
/// # Errors
///
/// * [`MlmtuError::InvalidChunkSize`] if `max_chunk_size == Some(0)`
///   (checked before any socket is opened).
/// * [`MlmtuError::InvalidServerName`] if `target_host` is not a valid
///   DNS name or IP address.
/// * [`MlmtuError::TlsConfig`] if `rustls` rejects the configuration.
/// * [`MlmtuError::Io`] if `TCP_NODELAY` cannot be set on the socket.
pub async fn execute_tls_probe(config: ProbeConfig) -> Result<HandshakeTelemetry, MlmtuError> {
    let deadline = tokio::time::Instant::now() + config.timeout;
    let profile = config.profile;

    let chunk_size = match config.max_chunk_size {
        Some(0) => return Err(MlmtuError::InvalidChunkSize),
        Some(n) => n,
        None => usize::MAX,
    };
    let server_name = ServerName::try_from(config.target_host.clone())
        .map_err(|_| MlmtuError::InvalidServerName(config.target_host.clone()))?;
    let connector = TlsConnector::from(Arc::new(build_client_config(&config)?));

    let tcp = match tokio::time::timeout_at(deadline, TcpStream::connect(&config.target_addr)).await
    {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(e)) => {
            return Ok(HandshakeTelemetry::failure(
                profile,
                FailureKind::TcpConnect,
                format!("TCP connect to {} failed: {e}", config.target_addr),
                StreamMetrics::default(),
                0,
            ))
        }
        Err(_) => {
            return Ok(HandshakeTelemetry::failure(
                profile,
                FailureKind::Timeout,
                format!(
                    "timeout: TCP connect to {} exceeded {} ms",
                    config.target_addr,
                    config.timeout.as_millis()
                ),
                StreamMetrics::default(),
                0,
            ))
        }
    };
    tcp.set_nodelay(true)?;

    let stream = FragmentedStream::new(tcp, chunk_size, config.inter_chunk_delay)?;
    let metrics = stream.metrics_handle();

    let started = Instant::now();
    let outcome = tokio::time::timeout_at(deadline, connector.connect(server_name, stream)).await;
    let handshake_duration_us = started.elapsed().as_micros();
    // Snapshot before any post-handshake traffic; the handle outlives the
    // stream even when `connect` consumed and dropped it on failure.
    let wire = metrics.snapshot();

    let telemetry = match outcome {
        Ok(Ok(tls_stream)) => {
            let (_, conn) = tls_stream.get_ref();
            let (server_cert_chain_len, server_cert_chain_bytes) = match conn.peer_certificates() {
                Some(certs) if !certs.is_empty() => {
                    let total = certs.iter().fold(0_u64, |acc, c| {
                        acc.saturating_add(u64::try_from(c.as_ref().len()).unwrap_or(u64::MAX))
                    });
                    (Some(certs.len()), Some(total))
                }
                _ => (None, None),
            };
            HandshakeTelemetry {
                profile_requested: profile,
                succeeded: true,
                negotiated_kx_group: conn
                    .negotiated_key_exchange_group()
                    .map(|g| format!("{:?}", g.name())),
                negotiated_cipher_suite: conn
                    .negotiated_cipher_suite()
                    .map(|s| format!("{:?}", s.suite())),
                protocol_version: conn.protocol_version().map(|v| format!("{v:?}")),
                handshake_duration_us,
                bytes_sent: wire.bytes_written,
                client_hello_bytes: wire.client_hello_record_bytes,
                client_hello_records: wire.client_hello_records,
                bytes_received: wire.bytes_read,
                server_hello_bytes: wire.server_hello_record_bytes,
                hello_retry_request: wire.hello_retry_request,
                server_cert_chain_len,
                server_cert_chain_bytes,
                write_syscalls: wire.write_syscalls,
                read_syscalls: wire.read_syscalls,
                time_to_first_server_byte_us: wire.time_to_first_server_byte_us,
                failure_reason: None,
                failure_kind: None,
            }
        }
        Ok(Err(e)) => HandshakeTelemetry::failure(
            profile,
            FailureKind::from_handshake_error(&e),
            format!("TLS handshake failed: {e}"),
            wire,
            handshake_duration_us,
        ),
        Err(_) => HandshakeTelemetry::failure(
            profile,
            FailureKind::Timeout,
            format!(
                "timeout: TLS handshake did not complete within the {} ms deadline",
                config.timeout.as_millis()
            ),
            wire,
            handshake_duration_us,
        ),
    };
    Ok(telemetry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::ServerConfig;
    use std::net::SocketAddr;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    /// Spawns an ephemeral TLS 1.3 server on `127.0.0.1:0` using a
    /// self-signed `rcgen` certificate for `localhost` and `provider`.
    async fn spawn_tls_server(provider: CryptoProvider) -> anyhow::Result<SocketAddr> {
        let CertifiedKey { cert, key_pair } =
            generate_simple_self_signed(vec!["localhost".to_string()])?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let server_config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)?;
        let acceptor = TlsAcceptor::from(Arc::new(server_config));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let mut sink = Vec::new();
                        let _ = tls.read_to_end(&mut sink).await;
                    }
                });
            }
        });
        Ok(addr)
    }

    /// Server A: full `aws-lc-rs` default provider (X25519MLKEM768 + X25519).
    async fn spawn_pqc_server() -> anyhow::Result<SocketAddr> {
        spawn_tls_server(aws_lc_rs::default_provider()).await
    }

    /// Server B: `aws-lc-rs` provider restricted to classic X25519 only.
    async fn spawn_classic_only_server() -> anyhow::Result<SocketAddr> {
        spawn_tls_server(KeyExchangeProfile::ClassicX25519.crypto_provider()).await
    }

    fn config(addr: SocketAddr, profile: KeyExchangeProfile) -> ProbeConfig {
        ProbeConfig {
            target_host: "localhost".to_string(),
            target_addr: addr.to_string(),
            profile,
            max_chunk_size: None,
            max_tls_record_size: None,
            inter_chunk_delay: None,
            timeout: Duration::from_secs(5),
            allow_invalid_certs: true,
        }
    }

    #[tokio::test]
    async fn test_hybrid_pqc_handshake_succeeds_and_measures_larger_client_hello(
    ) -> anyhow::Result<()> {
        let addr = spawn_pqc_server().await?;

        let hybrid =
            execute_tls_probe(config(addr, KeyExchangeProfile::HybridX25519MlKem768)).await?;
        let classic = execute_tls_probe(config(addr, KeyExchangeProfile::ClassicX25519)).await?;

        assert!(hybrid.succeeded, "{:?}", hybrid.failure_reason);
        assert!(classic.succeeded, "{:?}", classic.failure_reason);
        assert_eq!(
            hybrid.negotiated_kx_group.as_deref(),
            Some("X25519MLKEM768")
        );
        assert_eq!(classic.negotiated_kx_group.as_deref(), Some("X25519"));
        assert_eq!(hybrid.protocol_version.as_deref(), Some("TLSv1_3"));
        assert!(
            hybrid.bytes_sent > 1200,
            "hybrid sent {}",
            hybrid.bytes_sent
        );
        // The hybrid key share adds the 1,184-byte ML-KEM-768 encapsulation
        // key (FIPS 203) on top of the 32-byte X25519 share.
        assert!(
            hybrid.bytes_sent >= classic.bytes_sent + 1184,
            "hybrid {} vs classic {}",
            hybrid.bytes_sent,
            classic.bytes_sent
        );
        // Exact ClientHello record delta must equal the 1,184-byte ML-KEM-768
        // encapsulation key (FIPS 203).
        let (Some(h_ch), Some(c_ch)) = (hybrid.client_hello_bytes, classic.client_hello_bytes)
        else {
            anyhow::bail!("client_hello_bytes not captured");
        };
        assert_eq!(h_ch - c_ch, 1184);
        assert!(h_ch < hybrid.bytes_sent);
        // ServerHello delta must equal the 1,088-byte ML-KEM-768 ciphertext
        // (FIPS 203).
        let (Some(h_sh), Some(c_sh)) = (hybrid.server_hello_bytes, classic.server_hello_bytes)
        else {
            anyhow::bail!("server_hello_bytes not captured");
        };
        assert_eq!(h_sh - c_sh, 1088);
        assert!(!hybrid.hello_retry_request);
        assert!(!classic.hello_retry_request);
        assert_eq!(hybrid.client_hello_records, Some(1));
        assert_eq!(hybrid.server_cert_chain_len, Some(1));
        assert!(hybrid.server_cert_chain_bytes.is_some_and(|b| b > 200));
        assert!(hybrid.read_syscalls >= 1);
        assert!(hybrid.time_to_first_server_byte_us.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn test_hybrid_pqc_fragmented_handshake_succeeds() -> anyhow::Result<()> {
        let addr = spawn_pqc_server().await?;
        let mut cfg = config(addr, KeyExchangeProfile::HybridX25519MlKem768);
        cfg.max_chunk_size = Some(256);

        let t = execute_tls_probe(cfg).await?;
        assert!(t.succeeded, "{:?}", t.failure_reason);
        assert_eq!(t.negotiated_kx_group.as_deref(), Some("X25519MLKEM768"));
        assert!(
            t.write_syscalls >= 5,
            "write_syscalls = {}",
            t.write_syscalls
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_hybrid_pqc_against_classic_only_server_reports_clean_failure(
    ) -> anyhow::Result<()> {
        let addr = spawn_classic_only_server().await?;
        let t = execute_tls_probe(config(addr, KeyExchangeProfile::HybridX25519MlKem768)).await?;

        assert!(!t.succeeded);
        assert!(t.bytes_sent > 1200, "bytes_sent = {}", t.bytes_sent);
        assert_eq!(t.client_hello_bytes, Some(t.bytes_sent));
        assert!(t.failure_reason.is_some());
        assert!(t.negotiated_kx_group.is_none());
        // The server parsed the ClientHello and rejected it with an alert.
        assert_eq!(
            t.failure_kind,
            Some(FailureKind::TlsAlert {
                alert: "HandshakeFailure".into()
            })
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_handshake_timeout_captured_in_telemetry() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut tcp, _)) = listener.accept().await {
                // Consume the ClientHello but never answer.
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = tcp.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            }
        });

        let mut cfg = config(addr, KeyExchangeProfile::HybridX25519MlKem768);
        cfg.timeout = Duration::from_millis(80);
        let t = execute_tls_probe(cfg).await?;

        assert!(!t.succeeded);
        assert!(t.bytes_sent > 0);
        let reason = t.failure_reason.unwrap_or_default();
        assert!(reason.contains("timeout"), "reason = {reason}");
        assert_eq!(t.failure_kind, Some(FailureKind::Timeout));
        Ok(())
    }

    #[tokio::test]
    async fn tcp_connect_failure_reports_zero_counters() -> anyhow::Result<()> {
        // Bind then drop to obtain a port with no listener.
        let addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
        let t = execute_tls_probe(config(addr, KeyExchangeProfile::ClassicX25519)).await?;
        assert!(!t.succeeded);
        assert_eq!(
            (t.bytes_sent, t.bytes_received, t.write_syscalls),
            (0, 0, 0)
        );
        assert_eq!(t.client_hello_bytes, None);
        assert!(t.failure_reason.is_some());
        assert_eq!(t.failure_kind, Some(FailureKind::TcpConnect));
        Ok(())
    }

    #[tokio::test]
    async fn browser_like_profile_falls_back_to_x25519_on_classic_server() -> anyhow::Result<()> {
        let addr = spawn_classic_only_server().await?;
        let t = execute_tls_probe(config(
            addr,
            KeyExchangeProfile::BrowserLikeHybridWithFallback,
        ))
        .await?;
        assert!(t.succeeded, "{:?}", t.failure_reason);
        assert_eq!(t.negotiated_kx_group.as_deref(), Some("X25519"));
        // The offer still carried the ML-KEM-768 share, so it is large.
        assert!(t.bytes_sent > 1200, "bytes_sent = {}", t.bytes_sent);
        Ok(())
    }

    #[tokio::test]
    async fn browser_like_profile_prefers_hybrid_on_pqc_server() -> anyhow::Result<()> {
        let addr = spawn_pqc_server().await?;
        let t = execute_tls_probe(config(
            addr,
            KeyExchangeProfile::BrowserLikeHybridWithFallback,
        ))
        .await?;
        assert!(t.succeeded, "{:?}", t.failure_reason);
        assert_eq!(t.negotiated_kx_group.as_deref(), Some("X25519MLKEM768"));
        Ok(())
    }

    #[tokio::test]
    async fn peer_close_without_alert_is_classified_as_silent_failure() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut tcp, _)) = listener.accept().await {
                // Read part of the ClientHello, then drop the socket.
                let mut header = [0u8; 5];
                let _ = tcp.read_exact(&mut header).await;
            }
        });

        let t = execute_tls_probe(config(addr, KeyExchangeProfile::HybridX25519MlKem768)).await?;
        assert!(!t.succeeded);
        let kind = t.failure_kind.clone().unwrap_or(FailureKind::Other);
        assert!(
            matches!(kind, FailureKind::PeerReset | FailureKind::PeerEof),
            "kind = {kind:?}, reason = {:?}",
            t.failure_reason
        );
        assert!(kind.is_silent_transport_failure());
        Ok(())
    }

    #[tokio::test]
    async fn invalid_inputs_are_rejected_before_connecting() {
        let addr: SocketAddr = ([127, 0, 0, 1], 9).into();
        let mut cfg = config(addr, KeyExchangeProfile::ClassicX25519);
        cfg.max_chunk_size = Some(0);
        assert!(matches!(
            execute_tls_probe(cfg).await,
            Err(MlmtuError::InvalidChunkSize)
        ));

        let mut cfg = config(addr, KeyExchangeProfile::ClassicX25519);
        cfg.target_host = "not a valid host!".to_string();
        assert!(matches!(
            execute_tls_probe(cfg).await,
            Err(MlmtuError::InvalidServerName(_))
        ));

        let mut cfg = config(addr, KeyExchangeProfile::ClassicX25519);
        cfg.max_tls_record_size = Some(16);
        assert!(matches!(
            execute_tls_probe(cfg).await,
            Err(MlmtuError::InvalidTlsRecordSize(16))
        ));
    }

    #[tokio::test]
    async fn tls_record_size_fragments_client_hello_into_multiple_tls_records() -> anyhow::Result<()>
    {
        let addr = spawn_pqc_server().await?;
        let mut cfg = config(addr, KeyExchangeProfile::HybridX25519MlKem768);
        cfg.max_tls_record_size = Some(512);

        let t = execute_tls_probe(cfg).await?;
        assert!(t.succeeded, "{:?}", t.failure_reason);
        assert_eq!(t.negotiated_kx_group.as_deref(), Some("X25519MLKEM768"));
        // A ~1,420 B hybrid ClientHello split into <=512 B TLS records spans
        // at least 3 distinct 0x16 TLS records.
        assert!(
            t.client_hello_records.is_some_and(|n| n >= 3),
            "client_hello_records = {:?}",
            t.client_hello_records
        );
        Ok(())
    }

    #[tokio::test]
    async fn detects_real_hello_retry_request_from_rustls_server() -> anyhow::Result<()> {
        // Server accepts only secp256r1; client offers [X25519, secp256r1]
        // (sends only X25519 key_share initially) => real RFC 8446 §4.1.4 HRR.
        let addr = spawn_tls_server(KeyExchangeProfile::ClassicSecP256r1.crypto_provider()).await?;

        let provider = CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1],
            ..aws_lc_rs::default_provider()
        };
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerification::new()))
            .with_no_client_auth();

        let tcp = TcpStream::connect(addr).await?;
        let stream = FragmentedStream::new(tcp, usize::MAX, None)?;
        let metrics = stream.metrics_handle();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tls = connector
            .connect(ServerName::try_from("localhost")?, stream)
            .await?;

        let (_, conn) = tls.get_ref();
        assert_eq!(
            conn.negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name())),
            Some("secp256r1".to_string())
        );
        assert!(
            metrics.snapshot().hello_retry_request,
            "expected real RFC 8446 HelloRetryRequest to be detected"
        );
        Ok(())
    }

    #[tokio::test]
    async fn three_cert_chain_reports_exact_len_and_der_bytes() -> anyhow::Result<()> {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

        let mut root_params = CertificateParams::new(Vec::<String>::new())?;
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root_key = KeyPair::generate()?;
        let root_cert = root_params.self_signed(&root_key)?;

        let mut int_params = CertificateParams::new(Vec::<String>::new())?;
        int_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let int_key = KeyPair::generate()?;
        let int_cert = int_params.signed_by(&int_key, &root_cert, &root_key)?;

        let leaf_params = CertificateParams::new(vec!["localhost".to_string()])?;
        let leaf_key = KeyPair::generate()?;
        let leaf_cert = leaf_params.signed_by(&leaf_key, &int_cert, &int_key)?;

        let chain = vec![
            leaf_cert.der().clone(),
            int_cert.der().clone(),
            root_cert.der().clone(),
        ];
        let expected_der_bytes: u64 = chain.iter().map(|c| c.as_ref().len() as u64).sum();

        let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let server_config =
            ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(chain, server_key)?;
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut sink = Vec::new();
                    let _ = tls.read_to_end(&mut sink).await;
                }
            }
        });

        let t = execute_tls_probe(config(addr, KeyExchangeProfile::HybridX25519MlKem768)).await?;
        assert!(t.succeeded, "{:?}", t.failure_reason);
        assert_eq!(t.server_cert_chain_len, Some(3));
        assert_eq!(t.server_cert_chain_bytes, Some(expected_der_bytes));
        Ok(())
    }

    #[test]
    fn profiles_restrict_provider_to_single_group() {
        for (profile, code) in [
            (KeyExchangeProfile::ClassicX25519, 0x001D_u16),
            (KeyExchangeProfile::HybridX25519MlKem768, 0x11EC_u16),
            (KeyExchangeProfile::ClassicSecP256r1, 0x0017_u16),
            (KeyExchangeProfile::HybridSecP256r1MlKem768, 0x11EB_u16),
            (KeyExchangeProfile::ClassicSecP384r1, 0x0018_u16),
            (KeyExchangeProfile::HybridSecP384r1MlKem1024, 0x11ED_u16),
        ] {
            let provider = profile.crypto_provider();
            assert_eq!(provider.kx_groups.len(), 1);
            assert_eq!(u16::from(provider.kx_groups[0].name()), code);
            assert_eq!(profile.iana_code_point(), code);
        }

        let browser = KeyExchangeProfile::BrowserLikeHybridWithFallback.crypto_provider();
        let codes: Vec<u16> = browser
            .kx_groups
            .iter()
            .map(|g| u16::from(g.name()))
            .collect();
        assert_eq!(codes, vec![0x11EC, 0x001D]);
    }

    #[tokio::test]
    async fn secp256r1_and_secp384r1_hybrid_groups_negotiate_with_exact_deltas(
    ) -> anyhow::Result<()> {
        let provider = CryptoProvider {
            kx_groups: aws_lc_rs::ALL_KX_GROUPS.to_vec(),
            ..aws_lc_rs::default_provider()
        };
        let addr = spawn_tls_server(provider).await?;

        for group in [
            HybridGroup::SecP256r1MlKem768,
            HybridGroup::SecP384r1MlKem1024,
        ] {
            let hybrid = execute_tls_probe(config(addr, group.hybrid_profile())).await?;
            let classic = execute_tls_probe(config(addr, group.classic_profile())).await?;
            assert!(hybrid.succeeded, "{group}: {:?}", hybrid.failure_reason);
            assert!(classic.succeeded, "{group}: {:?}", classic.failure_reason);
            assert_eq!(
                hybrid.negotiated_kx_group.as_deref(),
                Some(group.hybrid_iana_name())
            );
            assert_eq!(
                classic.negotiated_kx_group.as_deref(),
                Some(group.classic_iana_name())
            );
            let ch_delta = hybrid
                .client_hello_bytes
                .unwrap_or(0)
                .saturating_sub(classic.client_hello_bytes.unwrap_or(0));
            let sh_delta = hybrid
                .server_hello_bytes
                .unwrap_or(0)
                .saturating_sub(classic.server_hello_bytes.unwrap_or(0));
            assert_eq!(ch_delta, group.mlkem_encap_key_bytes(), "{group} CH delta");
            assert_eq!(sh_delta, group.mlkem_ciphertext_bytes(), "{group} SH delta");
        }
        Ok(())
    }

    #[test]
    fn failure_kind_serializes_with_tag() -> anyhow::Result<()> {
        let alert = serde_json::to_value(FailureKind::TlsAlert {
            alert: "HandshakeFailure".into(),
        })?;
        assert_eq!(alert["kind"], "TlsAlert");
        assert_eq!(alert["alert"], "HandshakeFailure");
        assert_eq!(
            serde_json::to_value(FailureKind::Timeout)?["kind"],
            "Timeout"
        );
        Ok(())
    }
}
