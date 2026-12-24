//! Hybrid post-quantum QUIC (RFC 9000 / RFC 9001) handshake probe engine.
//!
//! Unlike TLS over TCP, QUIC mandates that Initial UDP datagrams be padded
//! to at least 1,200 bytes (RFC 9000, Section 14.1). A classic `X25519`
//! `ClientHello` (~240 B) fits in a single Initial datagram, whereas a
//! hybrid `X25519MLKEM768` (FIPS 203) or `secp384r1MLKEM1024` `ClientHello`
//! (>1,400 B) spans multiple Initial datagrams, exercising UDP middleboxes,
//! anti-amplification limits (RFC 9000, Section 8.1), and QUIC `Retry`
//! flows (Section 17.2.5).
//!
//! All TLS cryptography is performed by `rustls` + `aws-lc-rs` through
//! `s2n-quic` + `s2n-quic-rustls`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{ContentArrangement, Table};
use rustls::pki_types::CertificateDer;
use rustls::AlertDescription;
use s2n_quic::client::Connect;
use s2n_quic::connection;
use s2n_quic::provider::event::{events, ConnectionInfo, ConnectionMeta, Subscriber};
use s2n_quic::provider::io::tokio::Builder as IoBuilder;
use s2n_quic::Client;
use serde::{Deserialize, Serialize};

use crate::quic::udp_io::MtuPinnedUdpIo;
use crate::tls::probe::build_tls_client_config;
use crate::tls::{FailureKind, HybridGroup, KeyExchangeProfile};
use crate::{MlmtuError, REPORT_SCHEMA_VERSION};

/// Minimum QUIC initial IP-layer MTU (1,200 B QUIC payload per RFC 9000
/// Section 14.1 + 20 B IPv4 header + 8 B UDP header).
pub const MIN_QUIC_INITIAL_MTU: u16 = 1228;
/// Maximum IP-layer MTU probed by `--quic-sweep` (standard Ethernet MTU).
pub const MAX_QUIC_SWEEP_MTU: u16 = 1500;
/// Ascending canonical IP-layer MTUs probed during `--quic-sweep`.
const CANONICAL_QUIC_SWEEP_MTUS: [u16; 6] = [1228, 1280, 1350, 1420, 1492, 1500];
/// Stop binary search once `fail_hi - pass_lo <= QUIC_SWEEP_TOLERANCE_BYTES`.
const QUIC_SWEEP_TOLERANCE_BYTES: u16 = 16;
/// Hard upper bound on binary search iterations during `--quic-sweep`.
const MAX_QUIC_BINARY_SEARCH_STEPS: usize = 8;

/// ALPN protocol offered on QUIC probes (HTTP/3, RFC 9114).
const H3_ALPN: &[&[u8]] = &[b"h3"];

/// Parameters of a single QUIC handshake probe.
#[derive(Debug, Clone)]
pub struct QuicProbeConfig {
    /// Host name sent in the TLS `server_name` extension (SNI).
    pub target_host: String,
    /// Resolved UDP endpoint (`ip:port`).
    pub target_addr: SocketAddr,
    /// Key exchange group profile to offer in the QUIC CRYPTO `ClientHello`.
    pub profile: KeyExchangeProfile,
    /// Initial IP-layer MTU in bytes (`>= 1228`, RFC 9000 Section 14.1).
    pub initial_mtu: u16,
    /// When `true`, also pins `s2n-quic`'s `base_mtu` to `initial_mtu` so
    /// PMTUD/black-hole recovery cannot silently fall back to 1,228 B during
    /// `--quic-sweep` ceiling probes.
    pub pin_base_mtu: bool,
    /// Deadline for completing the QUIC handshake.
    pub timeout: Duration,
    /// Disables X.509 certificate chain and hostname validation (lab only).
    pub allow_invalid_certs: bool,
    /// Additional X.509 trust anchors appended to `webpki-roots` when
    /// `allow_invalid_certs` is `false`.
    pub extra_root_certs: Vec<CertificateDer<'static>>,
}

/// Wire-level measurements and outcome of one QUIC handshake probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicHandshakeTelemetry {
    /// Key exchange profile offered in the QUIC `ClientHello`.
    pub profile_requested: KeyExchangeProfile,
    /// `true` if the QUIC 1-RTT handshake completed.
    pub succeeded: bool,
    /// Negotiated `NamedGroup` reported by `s2n-quic`'s `rustls` session.
    pub negotiated_kx_group: Option<String>,
    /// Negotiated ALPN protocol (typically `"h3"`), if any.
    pub alpn_protocol: Option<String>,
    /// Wall-clock duration of the QUIC handshake attempt, in microseconds.
    pub handshake_duration_us: u128,
    /// Microseconds elapsed from the first outbound UDP datagram to the
    /// first inbound UDP datagram from the server.
    pub time_to_first_server_byte_us: Option<u64>,
    /// Number of UDP datagrams transmitted during the handshake.
    pub udp_datagrams_sent: u64,
    /// Total UDP payload bytes transmitted during the handshake.
    pub udp_bytes_sent: u64,
    /// Largest single outbound UDP datagram payload observed, in bytes.
    pub max_outbound_datagram_bytes: u16,
    /// Number of UDP datagrams received from the peer during the handshake.
    pub udp_datagrams_received: u64,
    /// Total UDP payload bytes received from the peer during the handshake.
    pub udp_bytes_received: u64,
    /// Largest single inbound UDP datagram payload observed, in bytes.
    pub max_inbound_datagram_bytes: u16,
    /// Number of QUIC `Initial` packets transmitted (including splits and
    /// retransmissions).
    pub initial_packets_sent: u64,
    /// `true` if a QUIC `Retry` packet (RFC 9000, Section 17.2.5) arrived.
    pub retry_received: bool,
    /// Number of QUIC packets declared lost via RFC 9002 Section 6.1
    /// (acknowledgment-based loss detection) during the handshake.
    pub packets_lost: u64,
    /// Number of QUIC Probe Timeout (PTO) loss-recovery probe packets
    /// transmitted (RFC 9002, Section 6.2; `TransmissionMode::LossRecoveryProbing`).
    /// Unlike `packets_lost`, this increments even when a middlebox silently
    /// drops the 2nd Initial datagram and every retransmission of it (so no
    /// higher packet number is ever acknowledged).
    #[serde(default)]
    pub pto_retransmissions: u64,
    /// Latest path MTU reported by `s2n-quic`, if an MTU event fired.
    pub observed_mtu: Option<u16>,
    /// Human-readable cause of failure; `None` on success.
    pub failure_reason: Option<String>,
    /// Machine-readable classification of the failure; `None` on success.
    pub failure_kind: Option<FailureKind>,
}

/// Shared mutable state updated by [`QuicTelemetrySubscriber`].
#[derive(Debug, Default, Clone)]
struct QuicCollector {
    first_tx_at: Option<Instant>,
    ttfb_us: Option<u64>,
    negotiated_kx_group: Option<String>,
    udp_datagrams_sent: u64,
    udp_bytes_sent: u64,
    max_outbound_datagram_bytes: u16,
    udp_datagrams_received: u64,
    udp_bytes_received: u64,
    max_inbound_datagram_bytes: u16,
    initial_packets_sent: u64,
    retry_received: bool,
    packets_lost: u64,
    pto_retransmissions: u64,
    observed_mtu: Option<u16>,
    tls_failure_detail: Option<String>,
}

/// `s2n-quic` event subscriber that records wire telemetry without
/// introducing any custom socket layer or cryptographic logic.
#[derive(Debug, Clone)]
struct QuicTelemetrySubscriber {
    state: Arc<Mutex<QuicCollector>>,
}

impl QuicTelemetrySubscriber {
    fn new() -> (Self, Arc<Mutex<QuicCollector>>) {
        let state = Arc::new(Mutex::new(QuicCollector::default()));
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }

    fn with_state(&self, f: impl FnOnce(&mut QuicCollector)) {
        if let Ok(mut guard) = self.state.lock() {
            f(&mut guard);
        }
    }
}

impl Subscriber for QuicTelemetrySubscriber {
    type ConnectionContext = ();

    fn create_connection_context(
        &mut self,
        _meta: &ConnectionMeta,
        _info: &ConnectionInfo,
    ) -> Self::ConnectionContext {
    }

    fn on_key_exchange_group(
        &mut self,
        _context: &mut Self::ConnectionContext,
        _meta: &ConnectionMeta,
        event: &events::KeyExchangeGroup,
    ) {
        let name = event.chosen_group_name.to_string();
        self.with_state(|s| s.negotiated_kx_group = Some(name));
    }

    fn on_datagram_sent(
        &mut self,
        _context: &mut Self::ConnectionContext,
        _meta: &ConnectionMeta,
        event: &events::DatagramSent,
    ) {
        let len = event.len;
        self.with_state(|s| {
            if s.first_tx_at.is_none() {
                s.first_tx_at = Some(Instant::now());
            }
            s.udp_datagrams_sent = s.udp_datagrams_sent.saturating_add(1);
            s.udp_bytes_sent = s.udp_bytes_sent.saturating_add(u64::from(len));
            s.max_outbound_datagram_bytes = s.max_outbound_datagram_bytes.max(len);
        });
    }

    fn on_datagram_received(
        &mut self,
        _context: &mut Self::ConnectionContext,
        _meta: &ConnectionMeta,
        event: &events::DatagramReceived,
    ) {
        let len = event.len;
        self.with_state(|s| {
            if s.ttfb_us.is_none() {
                if let Some(started) = s.first_tx_at {
                    s.ttfb_us =
                        Some(u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
                }
            }
            s.udp_datagrams_received = s.udp_datagrams_received.saturating_add(1);
            s.udp_bytes_received = s.udp_bytes_received.saturating_add(u64::from(len));
            s.max_inbound_datagram_bytes = s.max_inbound_datagram_bytes.max(len);
        });
    }

    fn on_packet_sent(
        &mut self,
        _context: &mut Self::ConnectionContext,
        _meta: &ConnectionMeta,
        event: &events::PacketSent,
    ) {
        let is_initial = matches!(event.packet_header, events::PacketHeader::Initial { .. });
        let is_pto = matches!(
            event.transmission_mode,
            events::TransmissionMode::LossRecoveryProbing { .. }
        );
        if is_initial || is_pto {
            self.with_state(|s| {
                if is_initial {
                    s.initial_packets_sent = s.initial_packets_sent.saturating_add(1);
                }
                if is_pto {
                    s.pto_retransmissions = s.pto_retransmissions.saturating_add(1);
                }
            });
        }
    }

    fn on_packet_received(
        &mut self,
        _context: &mut Self::ConnectionContext,
        _meta: &ConnectionMeta,
        event: &events::PacketReceived,
    ) {
        if matches!(event.packet_header, events::PacketHeader::Retry { .. }) {
            self.with_state(|s| s.retry_received = true);
        }
    }

    fn on_packet_lost(
        &mut self,
        _context: &mut Self::ConnectionContext,
        _meta: &ConnectionMeta,
        _event: &events::PacketLost,
    ) {
        self.with_state(|s| s.packets_lost = s.packets_lost.saturating_add(1));
    }

    fn on_mtu_updated(
        &mut self,
        _context: &mut Self::ConnectionContext,
        _meta: &ConnectionMeta,
        event: &events::MtuUpdated,
    ) {
        let mtu = event.mtu;
        self.with_state(|s| s.observed_mtu = Some(mtu));
    }

    fn on_tls_handshake_failed(
        &mut self,
        _context: &mut Self::ConnectionContext,
        _meta: &ConnectionMeta,
        event: &events::TlsHandshakeFailed,
    ) {
        let detail = event.error.to_string();
        self.with_state(|s| s.tls_failure_detail = Some(detail));
    }
}

/// Classifies an `s2n-quic` connection error into [`FailureKind`].
///
/// Per RFC 9001 Section 4.8, QUIC transport error codes in `0x0100..=0x01FF`
/// carry a TLS 1.3 `AlertDescription` in the low byte.
fn classify_quic_error(err: &connection::Error, tls_detail: Option<&str>) -> FailureKind {
    match err {
        connection::Error::Transport { code, .. } => {
            let raw = code.as_u64();
            if (0x0100..=0x01FF).contains(&raw) {
                let alert_byte = (raw - 0x0100) as u8;
                let desc = AlertDescription::from(alert_byte);
                if matches!(
                    desc,
                    AlertDescription::BadCertificate
                        | AlertDescription::UnsupportedCertificate
                        | AlertDescription::CertificateRevoked
                        | AlertDescription::CertificateExpired
                        | AlertDescription::CertificateUnknown
                        | AlertDescription::UnknownCA
                ) {
                    return FailureKind::CertificateRejected;
                }
                return FailureKind::TlsAlert {
                    alert: format!("{desc:?}"),
                };
            }
            if tls_detail.is_some_and(|d| d.to_ascii_lowercase().contains("certificate")) {
                return FailureKind::CertificateRejected;
            }
            FailureKind::Other
        }
        connection::Error::IdleTimerExpired { .. }
        | connection::Error::MaxHandshakeDurationExceeded { .. } => FailureKind::Timeout,
        connection::Error::StatelessReset { .. } | connection::Error::Closed { .. } => {
            FailureKind::PeerReset
        }
        _ => FailureKind::Other,
    }
}

/// Executes one QUIC / HTTP/3 handshake probe over UDP and returns its
/// telemetry.
///
/// Network and TLS handshake failures (including `CRYPTO_ERROR` alerts,
/// stateless resets, and timeouts) return `Ok(QuicHandshakeTelemetry {
/// succeeded: false, .. })` with all observed UDP counters preserved.
///
/// # Errors
///
/// * [`MlmtuError::InvalidQuicMtu`] if `initial_mtu < 1228`.
/// * [`MlmtuError::TlsConfig`] if `rustls` rejects the configuration.
/// * [`MlmtuError::QuicConfig`] if the local UDP socket or QUIC client
///   cannot be initialized.
pub async fn execute_quic_probe(
    config: QuicProbeConfig,
) -> Result<QuicHandshakeTelemetry, MlmtuError> {
    if config.initial_mtu < MIN_QUIC_INITIAL_MTU {
        return Err(MlmtuError::InvalidQuicMtu(config.initial_mtu));
    }

    let h3_alpn: Vec<Vec<u8>> = H3_ALPN.iter().map(|p| p.to_vec()).collect();
    let tls_config = build_tls_client_config(
        config.profile,
        config.allow_invalid_certs,
        &config.extra_root_certs,
        &h3_alpn,
        None,
    )?;
    let tls_provider = s2n_quic::provider::tls::rustls::Client::from(Arc::new(tls_config));

    let bind_addr = match config.target_addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let (subscriber, collector) = QuicTelemetrySubscriber::new();
    let max_mtu = config.initial_mtu.max(MAX_QUIC_SWEEP_MTU);
    let base_mtu = if config.pin_base_mtu {
        config.initial_mtu
    } else {
        MIN_QUIC_INITIAL_MTU
    };

    // On Linux, `s2n-quic`'s built-in `IoBuilder` sets `IP_PMTUDISC_PROBE`
    // (DF=1) and respects `initial_mtu` / `base_mtu` natively. On Windows
    // and macOS, `s2n-quic-platform` clamps MTU to `1228` B, so we use our
    // safe `MtuPinnedUdpIo` whenever an MTU > 1228 B or pinned sweep is
    // requested.
    let use_pinned_udp_io = !cfg!(target_os = "linux")
        && (config.pin_base_mtu || config.initial_mtu > MIN_QUIC_INITIAL_MTU);

    let client = if use_pinned_udp_io {
        let io_provider = MtuPinnedUdpIo::new(bind_addr, base_mtu, config.initial_mtu, max_mtu);
        Client::builder()
            .with_tls(tls_provider)
            .map_err(|e| MlmtuError::QuicConfig(format!("QUIC TLS provider error: {e}")))?
            .with_io(io_provider)
            .map_err(|e| MlmtuError::QuicConfig(format!("QUIC IO provider error: {e}")))?
            .with_event(subscriber)
            .map_err(|e| MlmtuError::QuicConfig(format!("QUIC event subscriber error: {e}")))?
            .start()
            .map_err(|e| MlmtuError::QuicConfig(format!("QUIC client start failed: {e}")))?
    } else {
        let mut io_builder = IoBuilder::default()
            .with_receive_address(bind_addr)
            .map_err(|e| MlmtuError::QuicConfig(format!("UDP bind {bind_addr} failed: {e}")))?
            .with_max_mtu(max_mtu)
            .map_err(|e| MlmtuError::QuicConfig(format!("max_mtu failed: {e}")))?
            .with_initial_mtu(config.initial_mtu)
            .map_err(|e| MlmtuError::QuicConfig(format!("initial_mtu failed: {e}")))?;
        if config.pin_base_mtu {
            io_builder = io_builder
                .with_base_mtu(config.initial_mtu)
                .map_err(|e| MlmtuError::QuicConfig(format!("base_mtu failed: {e}")))?;
        }
        let io_provider = io_builder
            .with_gso_disabled()
            .map_err(|e| MlmtuError::QuicConfig(format!("disabling GSO failed: {e}")))?
            .build()
            .map_err(|e| MlmtuError::QuicConfig(format!("QUIC IO build failed: {e}")))?;

        Client::builder()
            .with_tls(tls_provider)
            .map_err(|e| MlmtuError::QuicConfig(format!("QUIC TLS provider error: {e}")))?
            .with_io(io_provider)
            .map_err(|e| MlmtuError::QuicConfig(format!("QUIC IO provider error: {e}")))?
            .with_event(subscriber)
            .map_err(|e| MlmtuError::QuicConfig(format!("QUIC event subscriber error: {e}")))?
            .start()
            .map_err(|e| MlmtuError::QuicConfig(format!("QUIC client start failed: {e}")))?
    };

    let connect = Connect::new(config.target_addr).with_server_name(config.target_host.as_str());
    let started = Instant::now();
    let outcome = tokio::time::timeout(config.timeout, client.connect(connect)).await;
    let handshake_duration_us = started.elapsed().as_micros();

    let (succeeded, alpn_protocol, failure_kind, failure_reason) = match outcome {
        Ok(Ok(conn)) => {
            let alpn = conn
                .application_protocol()
                .ok()
                .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok());
            drop(conn);
            (true, alpn, None, None)
        }
        Ok(Err(err)) => {
            let detail = collector
                .lock()
                .ok()
                .and_then(|g| g.tls_failure_detail.clone());
            let kind = classify_quic_error(&err, detail.as_deref());
            let reason = match detail {
                Some(d) => format!("QUIC handshake failed: {err} ({d})"),
                None => format!("QUIC handshake failed: {err}"),
            };
            (false, None, Some(kind), Some(reason))
        }
        Err(_) => (
            false,
            None,
            Some(FailureKind::Timeout),
            Some(format!(
                "timeout: QUIC handshake did not complete within the {} ms deadline",
                config.timeout.as_millis()
            )),
        ),
    };

    // Stop the endpoint task cleanly after capturing the handshake result.
    drop(client);

    let snap = collector.lock().map(|g| g.clone()).unwrap_or_default();

    Ok(QuicHandshakeTelemetry {
        profile_requested: config.profile,
        succeeded,
        negotiated_kx_group: snap.negotiated_kx_group,
        alpn_protocol,
        handshake_duration_us,
        time_to_first_server_byte_us: snap.ttfb_us,
        udp_datagrams_sent: snap.udp_datagrams_sent,
        udp_bytes_sent: snap.udp_bytes_sent,
        max_outbound_datagram_bytes: snap.max_outbound_datagram_bytes,
        udp_datagrams_received: snap.udp_datagrams_received,
        udp_bytes_received: snap.udp_bytes_received,
        max_inbound_datagram_bytes: snap.max_inbound_datagram_bytes,
        initial_packets_sent: snap.initial_packets_sent,
        retry_received: snap.retry_received,
        packets_lost: snap.packets_lost,
        pto_retransmissions: snap.pto_retransmissions,
        observed_mtu: snap.observed_mtu,
        failure_reason,
        failure_kind,
    })
}

/// Deterministic diagnosis derived strictly from the three QUIC UDP probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum QuicVerdict {
    /// The QUIC handshake negotiated the requested hybrid post-quantum group.
    QuicPqcReady,
    /// The browser-style hybrid+classic QUIC offer completed with the classic
    /// group, proving a multi-datagram hybrid Initial flight crossed UDP;
    /// the server does not support the hybrid group over QUIC.
    QuicClassicOnlyNoPqcSupport,
    /// Classic QUIC succeeded, but both hybrid-sized QUIC offers failed
    /// silently without a TLS alert (timeout or reset). Consistent with a
    /// UDP middlebox, MTU drop, or anti-amplification failure on
    /// multi-datagram hybrid QUIC Initial flights.
    QuicHybridBlockedOrDropped,
    /// Even classic QUIC failed (UDP port blocked, server does not speak
    /// QUIC/HTTP/3, certificate rejected, or timeout).
    QuicUnreachableOrError,
    /// Observations across the three QUIC probes contradicted each other.
    Inconclusive,
}

impl QuicVerdict {
    /// Classifies the three QUIC probe outcomes for `group`.
    pub fn from_evidence(
        group: HybridGroup,
        baseline_classic: &QuicHandshakeTelemetry,
        hybrid_pqc: &QuicHandshakeTelemetry,
        browser_like_fallback: &QuicHandshakeTelemetry,
    ) -> Self {
        let hybrid_name = group.hybrid_iana_name();
        let classic_name = group.classic_iana_name();

        if negotiated_quic(hybrid_pqc, hybrid_name) {
            return Self::QuicPqcReady;
        }
        if !baseline_classic.succeeded {
            return if browser_like_fallback.succeeded {
                Self::Inconclusive
            } else {
                Self::QuicUnreachableOrError
            };
        }
        if negotiated_quic(browser_like_fallback, classic_name) {
            return Self::QuicClassicOnlyNoPqcSupport;
        }
        if browser_like_fallback.succeeded {
            return Self::Inconclusive;
        }
        if quic_silent_failure(hybrid_pqc) && quic_silent_failure(browser_like_fallback) {
            Self::QuicHybridBlockedOrDropped
        } else {
            Self::Inconclusive
        }
    }

    /// Process exit code: `0` PQC ready, `2` PQC unsupported or UDP hybrid
    /// blocked, `1` unreachable or inconclusive.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::QuicPqcReady => 0,
            Self::QuicClassicOnlyNoPqcSupport | Self::QuicHybridBlockedOrDropped => 2,
            Self::QuicUnreachableOrError | Self::Inconclusive => 1,
        }
    }
}

impl fmt::Display for QuicVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

fn negotiated_quic(t: &QuicHandshakeTelemetry, expected: &str) -> bool {
    t.succeeded
        && t.negotiated_kx_group
            .as_deref()
            .is_some_and(|g| g.eq_ignore_ascii_case(expected))
}

fn quic_silent_failure(t: &QuicHandshakeTelemetry) -> bool {
    !t.succeeded
        && t.failure_kind
            .as_ref()
            .is_some_and(FailureKind::is_silent_transport_failure)
}

/// One pinned-MTU hybrid probe executed during `--quic-sweep`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicMtuSweepStep {
    /// Configured IP-layer initial/base MTU in bytes (`1228..=1500`).
    pub initial_mtu: u16,
    /// Largest outbound UDP payload observed on the wire for this step.
    pub max_outbound_datagram_bytes: u16,
    /// Full QUIC telemetry recorded for this step.
    pub telemetry: QuicHandshakeTelemetry,
}

/// Results of an ascending + binary-search QUIC initial MTU ceiling sweep
/// (`--quic-sweep`, `1228..=1500` B).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicMtuSweepReport {
    /// Ordered sequence of MTU sweep probes executed.
    pub steps: Vec<QuicMtuSweepStep>,
    /// Largest tested IP-layer MTU that negotiated the hybrid group, if any.
    pub max_passing_mtu_bytes: Option<u16>,
    /// Smallest tested IP-layer MTU that failed to negotiate the hybrid
    /// group, if any.
    pub min_failing_mtu_bytes: Option<u16>,
    /// Largest observed outbound UDP payload among passing sweep probes.
    pub max_passing_udp_payload_bytes: Option<u16>,
}

/// Configuration for [`run_quic_matrix`].
#[derive(Debug, Clone)]
pub struct QuicMatrixConfig {
    /// TLS `server_name` (SNI).
    pub target_host: String,
    /// Resolved UDP endpoint (`ip:port`).
    pub target_addr: SocketAddr,
    /// Hybrid PQC group family to evaluate.
    pub group: HybridGroup,
    /// Initial QUIC IP-layer MTU (`>= 1228`).
    pub initial_mtu: u16,
    /// Per-probe handshake deadline.
    pub timeout: Duration,
    /// Skip X.509 certificate verification (lab only).
    pub allow_invalid_certs: bool,
    /// Additional X.509 trust anchors appended to `webpki-roots` when
    /// `allow_invalid_certs` is `false`.
    pub extra_root_certs: Vec<CertificateDer<'static>>,
    /// When `true` and the hybrid QUIC probe succeeds, run an ascending +
    /// binary-search MTU ceiling sweep across `1228..=1500` B.
    pub sweep: bool,
}

/// Results of the three-handshake QUIC / HTTP/3 diagnostic matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicMatrixReport {
    /// Explicit JSON schema version (`1` since `v0.5.0`; `0` on legacy
    /// snapshots that omit the field).
    #[serde(default)]
    pub schema_version: u32,
    /// `mlmtu` crate version that produced the report.
    pub tool_version: String,
    /// TLS `server_name` used for all probes.
    pub target_host: String,
    /// Resolved UDP endpoint string.
    pub target_addr: String,
    /// Hybrid group family evaluated.
    #[serde(default)]
    pub hybrid_group: HybridGroup,
    /// Initial QUIC IP MTU configured on the client.
    pub initial_mtu: u16,
    /// Classic ECDHE QUIC baseline probe.
    pub baseline_classic: QuicHandshakeTelemetry,
    /// Hybrid-only PQC QUIC probe.
    pub hybrid_pqc: QuicHandshakeTelemetry,
    /// Browser-style `[hybrid, classic]` QUIC fallback probe.
    pub browser_like_fallback: QuicHandshakeTelemetry,
    /// Deterministic QUIC diagnosis.
    pub verdict: QuicVerdict,
    /// Concise explanation citing observed datagrams, Initials, and Retries.
    pub verdict_summary: String,
    /// Optional ascending + binary-search QUIC initial MTU ceiling sweep
    /// results (`--quic-sweep`).
    #[serde(default)]
    pub mtu_sweep: Option<QuicMtuSweepReport>,
}

/// Executes the three-probe QUIC matrix sequentially against one endpoint
/// and optional MTU ceiling sweep (`--quic-sweep`).
///
/// # Errors
///
/// Returns [`MlmtuError::InvalidQuicMtu`] if `initial_mtu < 1228` or any
/// configuration error from [`execute_quic_probe`].
pub async fn run_quic_matrix(config: QuicMatrixConfig) -> Result<QuicMatrixReport, MlmtuError> {
    if config.initial_mtu < MIN_QUIC_INITIAL_MTU {
        return Err(MlmtuError::InvalidQuicMtu(config.initial_mtu));
    }
    let make = |profile, initial_mtu, pin_base_mtu| QuicProbeConfig {
        target_host: config.target_host.clone(),
        target_addr: config.target_addr,
        profile,
        initial_mtu,
        pin_base_mtu,
        timeout: config.timeout,
        allow_invalid_certs: config.allow_invalid_certs,
        extra_root_certs: config.extra_root_certs.clone(),
    };

    let baseline_classic = execute_quic_probe(make(
        config.group.classic_profile(),
        config.initial_mtu,
        false,
    ))
    .await?;
    let hybrid_pqc = execute_quic_probe(make(
        config.group.hybrid_profile(),
        config.initial_mtu,
        false,
    ))
    .await?;
    let browser_like_fallback = execute_quic_probe(make(
        config.group.browser_like_profile(),
        config.initial_mtu,
        false,
    ))
    .await?;

    let mut report = QuicMatrixReport::from_probes(
        config.target_host.clone(),
        config.target_addr.to_string(),
        config.group,
        config.initial_mtu,
        [baseline_classic, hybrid_pqc, browser_like_fallback],
    );

    if config.sweep && report.verdict == QuicVerdict::QuicPqcReady {
        report.mtu_sweep = Some(run_quic_mtu_sweep(&config, &make).await?);
    }

    Ok(report)
}

/// Sweeps ascending QUIC initial MTUs (`1228..=1500` B) with `base_mtu`
/// pinned and binary-searches any pass->fail ceiling down to a 16-byte
/// window.
async fn run_quic_mtu_sweep<F>(
    config: &QuicMatrixConfig,
    make: &F,
) -> Result<QuicMtuSweepReport, MlmtuError>
where
    F: Fn(KeyExchangeProfile, u16, bool) -> QuicProbeConfig,
{
    let hybrid_profile = config.group.hybrid_profile();
    let hybrid_name = config.group.hybrid_iana_name();
    let mut steps = Vec::new();
    let mut max_passing: Option<u16> = None;
    let mut min_failing: Option<u16> = None;
    let mut max_passing_udp: Option<u16> = None;

    for mtu in CANONICAL_QUIC_SWEEP_MTUS {
        let telemetry = execute_quic_probe(make(hybrid_profile, mtu, true)).await?;
        let ok = negotiated_quic(&telemetry, hybrid_name);
        let max_tx = telemetry.max_outbound_datagram_bytes;
        steps.push(QuicMtuSweepStep {
            initial_mtu: mtu,
            max_outbound_datagram_bytes: max_tx,
            telemetry,
        });
        if ok {
            max_passing = Some(max_passing.map_or(mtu, |p| p.max(mtu)));
            max_passing_udp = Some(max_passing_udp.map_or(max_tx, |p| p.max(max_tx)));
        } else {
            min_failing = Some(min_failing.map_or(mtu, |f| f.min(mtu)));
            break;
        }
    }

    if let (Some(mut pass_lo), Some(mut fail_hi)) = (max_passing, min_failing) {
        for _ in 0..MAX_QUIC_BINARY_SEARCH_STEPS {
            if fail_hi.saturating_sub(pass_lo) <= QUIC_SWEEP_TOLERANCE_BYTES {
                break;
            }
            let mid = pass_lo + (fail_hi - pass_lo) / 2;
            if mid <= pass_lo || mid >= fail_hi {
                break;
            }
            let telemetry = execute_quic_probe(make(hybrid_profile, mid, true)).await?;
            let ok = negotiated_quic(&telemetry, hybrid_name);
            let max_tx = telemetry.max_outbound_datagram_bytes;
            steps.push(QuicMtuSweepStep {
                initial_mtu: mid,
                max_outbound_datagram_bytes: max_tx,
                telemetry,
            });
            if ok {
                max_passing = Some(max_passing.map_or(mid, |p| p.max(mid)));
                max_passing_udp = Some(max_passing_udp.map_or(max_tx, |p| p.max(max_tx)));
                pass_lo = mid;
            } else {
                min_failing = Some(min_failing.map_or(mid, |f| f.min(mid)));
                fail_hi = mid;
            }
        }
    }

    Ok(QuicMtuSweepReport {
        steps,
        max_passing_mtu_bytes: max_passing,
        min_failing_mtu_bytes: min_failing,
        max_passing_udp_payload_bytes: max_passing_udp,
    })
}

impl QuicMatrixReport {
    /// Assembles a [`QuicMatrixReport`] from three completed QUIC probes.
    pub fn from_probes(
        target_host: String,
        target_addr: String,
        hybrid_group: HybridGroup,
        initial_mtu: u16,
        probes: [QuicHandshakeTelemetry; 3],
    ) -> Self {
        let [baseline_classic, hybrid_pqc, browser_like_fallback] = probes;
        let verdict = QuicVerdict::from_evidence(
            hybrid_group,
            &baseline_classic,
            &hybrid_pqc,
            &browser_like_fallback,
        );
        let (c, h, b) = (&baseline_classic, &hybrid_pqc, &browser_like_fallback);
        let retry_note = if h.retry_received {
            " (server issued a QUIC Retry)"
        } else {
            ""
        };
        let verdict_summary = match verdict {
            QuicVerdict::QuicPqcReady => format!(
                "{hybrid_group} was negotiated over QUIC/UDP ({} datagrams / {} B sent, {} \
                 Initial packets, {} lost{retry_note}) vs classic baseline ({} datagrams / {} B).",
                h.udp_datagrams_sent,
                h.udp_bytes_sent,
                h.initial_packets_sent,
                h.packets_lost,
                c.udp_datagrams_sent,
                c.udp_bytes_sent
            ),
            QuicVerdict::QuicClassicOnlyNoPqcSupport => format!(
                "The browser-style QUIC offer ({} datagrams / {} B) crossed UDP and fell back to \
                 {}, while the {hybrid_group}-only offer failed ({}). The server does not \
                 negotiate {hybrid_group} over QUIC.",
                b.udp_datagrams_sent,
                b.udp_bytes_sent,
                hybrid_group.classic_iana_name(),
                h.failure_reason.as_deref().unwrap_or("unknown error")
            ),
            QuicVerdict::QuicHybridBlockedOrDropped => format!(
                "Classic QUIC ({}) succeeded ({} datagrams), but both hybrid-sized QUIC offers \
                 failed without a TLS alert (hybrid: {} datagrams, {} lost; browser-style: {} \
                 datagrams). Consistent with UDP MTU / middlebox drops on multi-datagram Initials.",
                hybrid_group.classic_iana_name(),
                c.udp_datagrams_sent,
                h.udp_datagrams_sent,
                h.packets_lost,
                b.udp_datagrams_sent
            ),
            QuicVerdict::QuicUnreachableOrError => format!(
                "Classic QUIC ({}) failed ({}) and no hybrid QUIC handshake succeeded.",
                hybrid_group.classic_iana_name(),
                c.failure_reason.as_deref().unwrap_or("unknown error")
            ),
            QuicVerdict::Inconclusive => format!(
                "Contradictory QUIC observations (classic ok={}, hybrid ok={}, browser-style \
                 ok={}); re-run the QUIC matrix.",
                c.succeeded, h.succeeded, b.succeeded
            ),
        };

        Self {
            schema_version: REPORT_SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            target_host,
            target_addr,
            hybrid_group,
            initial_mtu,
            baseline_classic,
            hybrid_pqc,
            browser_like_fallback,
            verdict,
            verdict_summary,
            mtu_sweep: None,
        }
    }

    /// Renders the QUIC matrix as a human-readable table + verdict block.
    pub fn render_table(&self) -> String {
        let mut table = Table::new();
        table
            .load_preset(UTF8_FULL_CONDENSED)
            .set_content_arrangement(ContentArrangement::Dynamic)
            .set_width(175)
            .set_header(vec![
                "QUIC Test",
                "Offered Groups",
                "Status",
                "Negotiated Group",
                "UDP TX (dg/B)",
                "Initials",
                "Retry",
                "Lost/PTO",
                "TTFB (ms)",
                "Latency (ms)",
                "Failure Kind",
            ]);

        let rows: [(&str, &QuicHandshakeTelemetry); 3] = [
            ("Classic QUIC", &self.baseline_classic),
            ("Hybrid PQC QUIC", &self.hybrid_pqc),
            ("Browser-style QUIC", &self.browser_like_fallback),
        ];
        for (label, t) in rows {
            table.add_row(vec![
                label.to_string(),
                t.profile_requested.offered_groups().to_string(),
                if t.succeeded { "PASS" } else { "FAIL" }.to_string(),
                t.negotiated_kx_group.clone().unwrap_or_else(|| "-".into()),
                format!("{} / {}", t.udp_datagrams_sent, t.udp_bytes_sent),
                t.initial_packets_sent.to_string(),
                if t.retry_received { "yes" } else { "no" }.to_string(),
                format!("{} / {}", t.packets_lost, t.pto_retransmissions),
                t.time_to_first_server_byte_us
                    .map_or_else(|| "-".into(), |us| format!("{:.2}", us as f64 / 1000.0)),
                format!("{:.2}", t.handshake_duration_us as f64 / 1000.0),
                t.failure_kind
                    .as_ref()
                    .map_or_else(|| "-".into(), ToString::to_string),
            ]);
        }

        let mut out = format!(
            "mlmtu v{} | QUIC/UDP target {} ({}) | group {} | initial MTU {} B\n{table}\n\
             QUIC Verdict: {}\n{}\n",
            self.tool_version,
            self.target_host,
            self.target_addr,
            self.hybrid_group,
            self.initial_mtu,
            self.verdict,
            self.verdict_summary
        );

        if let Some(sweep) = &self.mtu_sweep {
            let mut sweep_table = Table::new();
            sweep_table
                .load_preset(UTF8_FULL_CONDENSED)
                .set_content_arrangement(ContentArrangement::Dynamic)
                .set_width(135)
                .set_header(vec![
                    "IP MTU (B)",
                    "UDP Max TX (B)",
                    "Status",
                    "Initials",
                    "Latency (ms)",
                    "Failure Kind",
                ]);
            for step in &sweep.steps {
                let t = &step.telemetry;
                sweep_table.add_row(vec![
                    step.initial_mtu.to_string(),
                    step.max_outbound_datagram_bytes.to_string(),
                    if t.succeeded { "PASS" } else { "FAIL" }.to_string(),
                    t.initial_packets_sent.to_string(),
                    format!("{:.2}", t.handshake_duration_us as f64 / 1000.0),
                    t.failure_kind
                        .as_ref()
                        .map_or_else(|| "-".into(), ToString::to_string),
                ]);
            }
            let ceiling = match (
                sweep.max_passing_mtu_bytes,
                sweep.min_failing_mtu_bytes,
                sweep.max_passing_udp_payload_bytes,
            ) {
                (Some(pass), Some(fail), Some(udp)) => format!(
                    "Functional QUIC MTU ceiling: passes at <= {pass} B (UDP payload <= {udp} B), \
                     fails at >= {fail} B"
                ),
                (Some(pass), None, Some(udp)) => format!(
                    "Functional QUIC MTU ceiling: passes up to {pass} B (UDP payload {udp} B; no \
                     MTU drops observed)"
                ),
                (None, Some(fail), _) => {
                    format!("All swept QUIC MTUs failed (smallest failing: {fail} B)")
                }
                _ => "No QUIC MTU sweep probes executed".to_string(),
            };
            out.push_str(&format!("\nQUIC MTU sweep:\n{sweep_table}\n{ceiling}\n"));
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use rustls::crypto::{aws_lc_rs, CryptoProvider};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::ServerConfig;
    use s2n_quic::Server;
    use tokio::net::UdpSocket;

    async fn spawn_quic_server(provider: CryptoProvider) -> anyhow::Result<SocketAddr> {
        let CertifiedKey { cert, key_pair } =
            generate_simple_self_signed(vec!["localhost".to_string()])?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let mut server_config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)?;
        server_config.alpn_protocols = vec![b"h3".to_vec()];
        let tls = s2n_quic::provider::tls::rustls::Server::from(Arc::new(server_config));

        let mut server = Server::builder()
            .with_tls(tls)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .with_io("127.0.0.1:0")
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .start()
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let addr = server.local_addr()?;

        tokio::spawn(async move {
            while let Some(mut conn) = server.accept().await {
                tokio::spawn(async move {
                    let _ = conn.accept_bidirectional_stream().await;
                });
            }
        });
        Ok(addr)
    }

    fn matrix_cfg(addr: SocketAddr, group: HybridGroup) -> QuicMatrixConfig {
        QuicMatrixConfig {
            target_host: "localhost".into(),
            target_addr: addr,
            group,
            initial_mtu: MIN_QUIC_INITIAL_MTU,
            timeout: Duration::from_secs(5),
            allow_invalid_certs: true,
            extra_root_certs: Vec::new(),
            sweep: false,
        }
    }

    #[tokio::test]
    async fn quic_pqc_ready_measures_multi_initial_datagrams() -> anyhow::Result<()> {
        let addr = spawn_quic_server(aws_lc_rs::default_provider()).await?;
        let report = run_quic_matrix(matrix_cfg(addr, HybridGroup::X25519MlKem768)).await?;

        assert_eq!(report.verdict, QuicVerdict::QuicPqcReady, "{report:?}");
        assert_eq!(report.verdict.exit_code(), 0);
        assert_eq!(
            report.hybrid_pqc.negotiated_kx_group.as_deref(),
            Some("X25519MLKEM768")
        );
        assert_eq!(report.hybrid_pqc.alpn_protocol.as_deref(), Some("h3"));
        // Hybrid ClientHello (~1420 B) exceeds one 1,200 B QUIC Initial datagram.
        assert!(
            report.hybrid_pqc.initial_packets_sent >= 2,
            "hybrid initials = {}",
            report.hybrid_pqc.initial_packets_sent
        );
        assert!(report.hybrid_pqc.udp_bytes_sent > report.baseline_classic.udp_bytes_sent);
        assert!(report.hybrid_pqc.time_to_first_server_byte_us.is_some());
        assert!(report.render_table().contains("QUIC Verdict: QuicPqcReady"));
        Ok(())
    }

    #[tokio::test]
    async fn quic_classic_only_server_reports_classic_only_verdict() -> anyhow::Result<()> {
        let addr = spawn_quic_server(KeyExchangeProfile::ClassicX25519.crypto_provider()).await?;
        let report = run_quic_matrix(matrix_cfg(addr, HybridGroup::X25519MlKem768)).await?;

        assert_eq!(
            report.verdict,
            QuicVerdict::QuicClassicOnlyNoPqcSupport,
            "{}",
            report.verdict_summary
        );
        assert_eq!(report.verdict.exit_code(), 2);
        assert!(matches!(
            report.hybrid_pqc.failure_kind,
            Some(FailureKind::TlsAlert { .. })
        ));
        assert_eq!(
            report.browser_like_fallback.negotiated_kx_group.as_deref(),
            Some("X25519")
        );
        Ok(())
    }

    #[tokio::test]
    async fn quic_blackhole_udp_socket_reports_timeout_and_preserves_tx_counts(
    ) -> anyhow::Result<()> {
        let blackhole = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = blackhole.local_addr()?;
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while blackhole.recv_from(&mut buf).await.is_ok() {}
        });

        let mut cfg = matrix_cfg(addr, HybridGroup::X25519MlKem768);
        cfg.timeout = Duration::from_millis(200);
        let report = run_quic_matrix(cfg).await?;

        assert_eq!(report.verdict, QuicVerdict::QuicUnreachableOrError);
        assert_eq!(report.verdict.exit_code(), 1);
        assert_eq!(
            report.baseline_classic.failure_kind,
            Some(FailureKind::Timeout)
        );
        assert!(report.hybrid_pqc.udp_datagrams_sent >= 1);
        assert!(report.hybrid_pqc.udp_bytes_sent >= 1200);
        Ok(())
    }

    #[tokio::test]
    async fn quic_rejects_mtu_below_rfc9000_minimum() {
        let addr: SocketAddr = ([127, 0, 0, 1], 443).into();
        let mut cfg = matrix_cfg(addr, HybridGroup::X25519MlKem768);
        cfg.initial_mtu = 1199;
        assert!(matches!(
            run_quic_matrix(cfg).await,
            Err(MlmtuError::InvalidQuicMtu(1199))
        ));
    }

    #[derive(Clone, Copy)]
    enum UdpDropMode {
        /// Forward the 1st Initial; if a 2nd datagram arrives before any
        /// server reply (multi-datagram hybrid Initial flight), permanently
        /// drop that 2nd Initial and all subsequent retransmissions.
        PermanentSecondInitial,
        /// Drop only the first transmission of the 2nd datagram (`seq == 2`)
        /// on a multi-Initial flight, forwarding subsequent PTO
        /// retransmissions so RFC 9002 ACK-based loss detection fires.
        TransientSecondInitial,
    }

    /// Spawns a UDP proxy in front of `upstream` enforcing `mode` per client
    /// ephemeral UDP port.
    async fn spawn_udp_drop_proxy(
        upstream: SocketAddr,
        mode: UdpDropMode,
    ) -> anyhow::Result<SocketAddr> {
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let addr = front.local_addr()?;

        tokio::spawn(async move {
            struct ClientRelay {
                back: Arc<UdpSocket>,
                server_responded: Arc<AtomicBool>,
                multi_initial_detected: AtomicBool,
                client_datagrams: AtomicUsize,
            }

            let mut clients: HashMap<SocketAddr, ClientRelay> = HashMap::new();
            let mut buf = vec![0u8; 4096];

            while let Ok((n, client_addr)) = front.recv_from(&mut buf).await {
                let relay = match clients.get(&client_addr) {
                    Some(r) => r,
                    None => {
                        let Ok(back) = UdpSocket::bind("127.0.0.1:0").await else {
                            continue;
                        };
                        if back.connect(upstream).await.is_err() {
                            continue;
                        }
                        let back = Arc::new(back);
                        let server_responded = Arc::new(AtomicBool::new(false));
                        let back_rx = Arc::clone(&back);
                        let front_tx = Arc::clone(&front);
                        let responded_tx = Arc::clone(&server_responded);
                        tokio::spawn(async move {
                            let mut sbuf = vec![0u8; 4096];
                            while let Ok(sn) = back_rx.recv(&mut sbuf).await {
                                responded_tx.store(true, Ordering::Relaxed);
                                let _ = front_tx.send_to(&sbuf[..sn], client_addr).await;
                            }
                        });
                        clients.insert(
                            client_addr,
                            ClientRelay {
                                back,
                                server_responded,
                                multi_initial_detected: AtomicBool::new(false),
                                client_datagrams: AtomicUsize::new(0),
                            },
                        );
                        let Some(r) = clients.get(&client_addr) else {
                            continue;
                        };
                        r
                    }
                };

                let seq = relay.client_datagrams.fetch_add(1, Ordering::Relaxed) + 1;
                if seq == 2 && !relay.server_responded.load(Ordering::Relaxed) {
                    relay.multi_initial_detected.store(true, Ordering::Relaxed);
                }
                let drop_packet = if relay.multi_initial_detected.load(Ordering::Relaxed) {
                    match mode {
                        UdpDropMode::PermanentSecondInitial => seq >= 2,
                        UdpDropMode::TransientSecondInitial => seq == 2,
                    }
                } else {
                    false
                };
                if !drop_packet {
                    let _ = relay.back.send(&buf[..n]).await;
                }
            }
        });

        Ok(addr)
    }

    #[tokio::test]
    async fn quic_udp_proxy_dropping_second_initial_reports_hybrid_blocked() -> anyhow::Result<()> {
        let upstream = spawn_quic_server(aws_lc_rs::default_provider()).await?;
        let proxy = spawn_udp_drop_proxy(upstream, UdpDropMode::PermanentSecondInitial).await?;

        let mut cfg = matrix_cfg(proxy, HybridGroup::X25519MlKem768);
        cfg.timeout = Duration::from_millis(800);
        let report = run_quic_matrix(cfg).await?;

        assert!(
            report.baseline_classic.succeeded,
            "classic baseline failed: {:?}",
            report.baseline_classic
        );
        assert_eq!(
            report.verdict,
            QuicVerdict::QuicHybridBlockedOrDropped,
            "{report:?}"
        );
        assert_eq!(report.verdict.exit_code(), 2);
        assert!(
            report.hybrid_pqc.udp_datagrams_sent >= 3,
            "expected multi-Initial + PTO datagrams, got {}",
            report.hybrid_pqc.udp_datagrams_sent
        );
        assert!(
            report.hybrid_pqc.pto_retransmissions >= 1,
            "expected RFC 9002 §6.2 PTO retransmissions when 2nd Initial is silently dropped, got {:?}",
            report.hybrid_pqc
        );
        Ok(())
    }

    #[tokio::test]
    async fn quic_udp_proxy_transient_drop_triggers_rfc9002_packet_loss() -> anyhow::Result<()> {
        let upstream = spawn_quic_server(aws_lc_rs::default_provider()).await?;
        let proxy = spawn_udp_drop_proxy(upstream, UdpDropMode::TransientSecondInitial).await?;

        let report = run_quic_matrix(matrix_cfg(proxy, HybridGroup::X25519MlKem768)).await?;

        assert_eq!(report.verdict, QuicVerdict::QuicPqcReady, "{report:?}");
        assert!(
            report.hybrid_pqc.packets_lost >= 1,
            "expected RFC 9002 §6.1 ACK-confirmed packet loss, got {:?}",
            report.hybrid_pqc
        );
        assert!(
            report.hybrid_pqc.pto_retransmissions >= 1,
            "expected PTO recovery probe, got {:?}",
            report.hybrid_pqc
        );
        Ok(())
    }

    #[tokio::test]
    async fn quic_server_retry_packet_sets_retry_received() -> anyhow::Result<()> {
        use s2n_quic::provider::endpoint_limits;

        let CertifiedKey { cert, key_pair } =
            generate_simple_self_signed(vec!["localhost".to_string()])?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let mut server_config =
            ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(vec![cert.der().clone()], key)?;
        server_config.alpn_protocols = vec![b"h3".to_vec()];
        let tls = s2n_quic::provider::tls::rustls::Server::from(Arc::new(server_config));

        // Setting inflight_handshake_limit(0) makes s2n-quic emit a real
        // RFC 9000 §17.2.5 Retry packet on every unvalidated Initial and then
        // permit the connection once the client echoes the Retry token.
        let limits = endpoint_limits::Default::builder()
            .with_inflight_handshake_limit(0)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .build()
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        let mut server = Server::builder()
            .with_tls(tls)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .with_io("127.0.0.1:0")
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .with_endpoint_limits(limits)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .start()
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let addr = server.local_addr()?;

        tokio::spawn(async move {
            while let Some(mut conn) = server.accept().await {
                tokio::spawn(async move {
                    let _ = conn.accept_bidirectional_stream().await;
                });
            }
        });

        let report = run_quic_matrix(matrix_cfg(addr, HybridGroup::X25519MlKem768)).await?;
        assert_eq!(report.verdict, QuicVerdict::QuicPqcReady, "{report:?}");
        assert_eq!(report.verdict.exit_code(), 0);
        assert!(
            report.hybrid_pqc.retry_received,
            "expected retry_received == true, got {:?}",
            report.hybrid_pqc
        );
        assert!(
            report.baseline_classic.retry_received,
            "expected classic retry_received == true, got {:?}",
            report.baseline_classic
        );
        assert!(report.verdict_summary.contains("QUIC Retry"));
        Ok(())
    }

    #[tokio::test]
    async fn quic_mtu_sweep_pinpoints_udp_drop_ceiling_within_16_bytes() -> anyhow::Result<()> {
        use std::collections::HashMap;

        let upstream = spawn_quic_server(aws_lc_rs::default_provider()).await?;

        // UDP proxy dropping any client datagram whose UDP payload exceeds
        // 1,320 bytes (equivalent to an IPv4 IP-layer path MTU of 1,348 bytes).
        const MAX_UDP_PAYLOAD: usize = 1320;
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let proxy_addr = front.local_addr()?;
        tokio::spawn(async move {
            let mut clients: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut buf = vec![0u8; 4096];
            while let Ok((n, client_addr)) = front.recv_from(&mut buf).await {
                if n > MAX_UDP_PAYLOAD {
                    continue;
                }
                let back = match clients.get(&client_addr) {
                    Some(b) => Arc::clone(b),
                    None => {
                        let Ok(b) = UdpSocket::bind("127.0.0.1:0").await else {
                            continue;
                        };
                        if b.connect(upstream).await.is_err() {
                            continue;
                        }
                        let b = Arc::new(b);
                        let back_rx = Arc::clone(&b);
                        let front_tx = Arc::clone(&front);
                        tokio::spawn(async move {
                            let mut sbuf = vec![0u8; 4096];
                            while let Ok(sn) = back_rx.recv(&mut sbuf).await {
                                let _ = front_tx.send_to(&sbuf[..sn], client_addr).await;
                            }
                        });
                        clients.insert(client_addr, Arc::clone(&b));
                        b
                    }
                };
                let _ = back.send(&buf[..n]).await;
            }
        });

        let mut cfg = matrix_cfg(proxy_addr, HybridGroup::X25519MlKem768);
        cfg.timeout = Duration::from_millis(500);
        cfg.sweep = true;
        let report = run_quic_matrix(cfg).await?;

        assert_eq!(report.schema_version, REPORT_SCHEMA_VERSION);
        assert_eq!(report.verdict, QuicVerdict::QuicPqcReady, "{report:?}");
        let sweep = report
            .mtu_sweep
            .as_ref()
            .expect("expected QUIC MTU sweep report");
        let (Some(pass), Some(fail)) = (sweep.max_passing_mtu_bytes, sweep.min_failing_mtu_bytes)
        else {
            anyhow::bail!("expected both pass and fail MTU bounds, got {sweep:?}");
        };
        // IPv4 ceiling for 1,320 B UDP payload = 1,320 + 28 = 1,348 B IP MTU.
        assert!(pass <= 1348, "pass={pass} exceeded 1348");
        assert!(fail > 1348, "fail={fail} did not exceed 1348");
        assert!(
            fail - pass <= QUIC_SWEEP_TOLERANCE_BYTES,
            "margin too wide: pass={pass}, fail={fail}"
        );
        assert!(
            sweep
                .max_passing_udp_payload_bytes
                .is_some_and(|udp| (1300..=1320).contains(&udp)),
            "unexpected max passing UDP payload: {:?}",
            sweep.max_passing_udp_payload_bytes
        );
        assert!(report
            .render_table()
            .contains("Functional QUIC MTU ceiling:"));
        Ok(())
    }
}
