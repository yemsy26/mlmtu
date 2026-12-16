//! Diagnostic probe matrix and report rendering.
//!
//! [`run_probe_matrix`] runs three sequential TLS 1.3 handshakes (RFC 8446)
//! against one endpoint and derives a deterministic [`DiagnosticVerdict`]
//! strictly from what those three handshakes observed:
//!
//! 1. `baseline_classic`: `X25519` (RFC 8446, Section 4.2.7), unsegmented.
//! 2. `hybrid_pqc_full`: `X25519MLKEM768` (draft-ietf-tls-ecdhe-mlkem,
//!    ML-KEM-768 per FIPS 203), unsegmented.
//! 3. `hybrid_pqc_fragmented`: `X25519MLKEM768`, with every TCP write capped
//!    at `mtu_chunk_size` bytes.
//!
//! The report can be rendered as a table ([`ProbeMatrixReport::render_table`])
//! or serialised to JSON through its [`serde::Serialize`] implementation.

use std::fmt;
use std::time::Duration;

use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{ContentArrangement, Table};
use serde::Serialize;

use crate::tls::{execute_tls_probe, HandshakeTelemetry, KeyExchangeProfile, ProbeConfig};
use crate::MlmtuError;

/// Deterministic diagnosis derived only from the three matrix handshakes.
///
/// A hybrid probe counts as successful only if the handshake completed
/// **and** `rustls` reported `X25519MLKEM768` (IANA `0x11EC`) as the
/// negotiated group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum DiagnosticVerdict {
    /// Both the unsegmented and the segmented hybrid handshakes negotiated
    /// `X25519MLKEM768`.
    PqcReadyAndFragmentResilient,
    /// The unsegmented hybrid handshake negotiated `X25519MLKEM768`, but the
    /// segmented one failed or timed out. Consistent with a path element
    /// (firewall, WAF, load balancer) that mishandles a `ClientHello`
    /// spanning several TCP segments (RFC 8446, Section 5.1).
    MiddleboxFragmentationSuspected,
    /// The classic `X25519` baseline succeeded, but neither hybrid
    /// handshake negotiated `X25519MLKEM768`.
    ClassicOnlyNoPqcSupport,
    /// The classic baseline failed and no hybrid handshake succeeded
    /// (endpoint down, port closed, certificate rejected, or timeout).
    EndpointUnreachableOrTlsError,
    /// The segmented hybrid handshake succeeded while the unsegmented one
    /// failed. This contradicts every other pattern and does not support a
    /// stable conclusion (e.g. transient network or server behaviour);
    /// re-run the matrix.
    Inconclusive,
}

impl DiagnosticVerdict {
    /// Classifies the three matrix outcomes. Pure and deterministic.
    pub fn from_evidence(
        baseline_classic: &HandshakeTelemetry,
        hybrid_pqc_full: &HandshakeTelemetry,
        hybrid_pqc_fragmented: &HandshakeTelemetry,
    ) -> Self {
        let full = negotiated_hybrid(hybrid_pqc_full);
        let fragmented = negotiated_hybrid(hybrid_pqc_fragmented);
        match (full, fragmented, baseline_classic.succeeded) {
            (true, true, _) => Self::PqcReadyAndFragmentResilient,
            (true, false, _) => Self::MiddleboxFragmentationSuspected,
            (false, true, _) => Self::Inconclusive,
            (false, false, true) => Self::ClassicOnlyNoPqcSupport,
            (false, false, false) => Self::EndpointUnreachableOrTlsError,
        }
    }

    /// Process exit code for the CLI: `0` PQC ready, `2` PQC degradation or
    /// incompatibility detected, `1` endpoint unreachable or inconclusive.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::PqcReadyAndFragmentResilient => 0,
            Self::MiddleboxFragmentationSuspected | Self::ClassicOnlyNoPqcSupport => 2,
            Self::EndpointUnreachableOrTlsError | Self::Inconclusive => 1,
        }
    }
}

impl fmt::Display for DiagnosticVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Returns `true` if the probe completed and negotiated `X25519MLKEM768`.
fn negotiated_hybrid(t: &HandshakeTelemetry) -> bool {
    t.succeeded
        && t.negotiated_kx_group.as_deref()
            == Some(KeyExchangeProfile::HybridX25519MlKem768.iana_name())
}

/// Input parameters of [`run_probe_matrix`].
#[derive(Debug, Clone)]
pub struct ProbeMatrixConfig {
    /// TLS `server_name` (RFC 6066, Section 3) and certificate identity.
    pub target_host: String,
    /// TCP endpoint, as `host:port` or `ip:port`.
    pub target_addr: String,
    /// Maximum bytes per TCP write in the segmented hybrid probe. Must be
    /// greater than `0`.
    pub mtu_chunk_size: usize,
    /// Optional pause between segments, applied to the segmented probe only.
    pub inter_chunk_delay: Option<Duration>,
    /// Per-probe deadline covering TCP connect and TLS handshake.
    pub timeout: Duration,
    /// Skips certificate chain validation (see
    /// [`crate::tls::NoCertVerification`]).
    pub allow_invalid_certs: bool,
}

/// Results of the three-handshake diagnostic matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeMatrixReport {
    /// `mlmtu` crate version that produced the report.
    pub tool_version: String,
    /// TLS `server_name` used for all probes.
    pub target_host: String,
    /// TCP endpoint used for all probes.
    pub target_addr: String,
    /// TCP write cap, in bytes, used by `hybrid_pqc_fragmented`.
    pub mtu_chunk_size: usize,
    /// `X25519` probe without artificial segmentation.
    pub baseline_classic: HandshakeTelemetry,
    /// `X25519MLKEM768` probe without artificial segmentation.
    pub hybrid_pqc_full: HandshakeTelemetry,
    /// `X25519MLKEM768` probe with `max_chunk_size = Some(mtu_chunk_size)`.
    pub hybrid_pqc_fragmented: HandshakeTelemetry,
    /// `hybrid_pqc_full.bytes_sent - baseline_classic.bytes_sent`, computed
    /// with saturating arithmetic. When both handshakes succeed this is the
    /// extra client handshake bytes, dominated by the 1,184-byte ML-KEM-768
    /// encapsulation key in the `ClientHello` `key_share` (FIPS 203).
    pub client_hello_overhead_bytes: i64,
    /// Deterministic diagnosis.
    pub verdict: DiagnosticVerdict,
    /// One- to two-sentence explanation citing the observed counters.
    pub verdict_summary: String,
}

/// Runs the three probes sequentially and builds a [`ProbeMatrixReport`].
///
/// # Errors
///
/// * [`MlmtuError::InvalidChunkSize`] if `mtu_chunk_size == 0` (checked
///   before any probe runs).
/// * Any configuration error from [`execute_tls_probe`]
///   ([`MlmtuError::InvalidServerName`], [`MlmtuError::TlsConfig`],
///   [`MlmtuError::Io`]). Network failures are not errors; they are
///   recorded in the telemetry.
pub async fn run_probe_matrix(config: ProbeMatrixConfig) -> Result<ProbeMatrixReport, MlmtuError> {
    if config.mtu_chunk_size == 0 {
        return Err(MlmtuError::InvalidChunkSize);
    }
    let probe = |profile, max_chunk_size, inter_chunk_delay| ProbeConfig {
        target_host: config.target_host.clone(),
        target_addr: config.target_addr.clone(),
        profile,
        max_chunk_size,
        inter_chunk_delay,
        timeout: config.timeout,
        allow_invalid_certs: config.allow_invalid_certs,
    };

    let baseline_classic =
        execute_tls_probe(probe(KeyExchangeProfile::ClassicX25519, None, None)).await?;
    let hybrid_pqc_full =
        execute_tls_probe(probe(KeyExchangeProfile::HybridX25519MlKem768, None, None)).await?;
    let hybrid_pqc_fragmented = execute_tls_probe(probe(
        KeyExchangeProfile::HybridX25519MlKem768,
        Some(config.mtu_chunk_size),
        config.inter_chunk_delay,
    ))
    .await?;

    Ok(ProbeMatrixReport::from_probes(
        config.target_host,
        config.target_addr,
        config.mtu_chunk_size,
        baseline_classic,
        hybrid_pqc_full,
        hybrid_pqc_fragmented,
    ))
}

/// Converts a byte counter to `i64`, saturating at [`i64::MAX`].
fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Returns the failure reason or a placeholder.
fn reason(t: &HandshakeTelemetry) -> &str {
    t.failure_reason
        .as_deref()
        .unwrap_or("no failure reason recorded")
}

impl ProbeMatrixReport {
    /// Assembles a report from already-executed probes, computing the
    /// overhead, verdict and summary.
    pub fn from_probes(
        target_host: String,
        target_addr: String,
        mtu_chunk_size: usize,
        baseline_classic: HandshakeTelemetry,
        hybrid_pqc_full: HandshakeTelemetry,
        hybrid_pqc_fragmented: HandshakeTelemetry,
    ) -> Self {
        let client_hello_overhead_bytes =
            to_i64(hybrid_pqc_full.bytes_sent).saturating_sub(to_i64(baseline_classic.bytes_sent));
        let verdict = DiagnosticVerdict::from_evidence(
            &baseline_classic,
            &hybrid_pqc_full,
            &hybrid_pqc_fragmented,
        );
        let (c, h, f) = (&baseline_classic, &hybrid_pqc_full, &hybrid_pqc_fragmented);
        let verdict_summary = match verdict {
            DiagnosticVerdict::PqcReadyAndFragmentResilient => format!(
                "X25519MLKEM768 was negotiated both unsegmented ({} B in {} TCP writes) and \
                 segmented at {mtu_chunk_size} B ({} B in {} TCP writes). The hybrid handshake \
                 sent {client_hello_overhead_bytes:+} B relative to the X25519 baseline.",
                h.bytes_sent, h.write_syscalls, f.bytes_sent, f.write_syscalls
            ),
            DiagnosticVerdict::MiddleboxFragmentationSuspected => format!(
                "The unsegmented hybrid handshake negotiated X25519MLKEM768 ({} B in {} TCP \
                 writes), but the same handshake segmented at {mtu_chunk_size} B failed after \
                 {} B in {} TCP writes ({}). This pattern is consistent with a path element \
                 that mishandles a multi-segment ClientHello.",
                h.bytes_sent,
                h.write_syscalls,
                f.bytes_sent,
                f.write_syscalls,
                reason(f)
            ),
            DiagnosticVerdict::ClassicOnlyNoPqcSupport => format!(
                "The X25519 baseline succeeded ({} B sent), but the unsegmented X25519MLKEM768 \
                 handshake did not complete after {} B sent ({}).",
                c.bytes_sent,
                h.bytes_sent,
                reason(h)
            ),
            DiagnosticVerdict::EndpointUnreachableOrTlsError => format!(
                "The X25519 baseline failed ({}) and no hybrid handshake succeeded.",
                reason(c)
            ),
            DiagnosticVerdict::Inconclusive => format!(
                "The segmented hybrid handshake succeeded but the unsegmented one failed ({}); \
                 the evidence is contradictory, re-run the matrix.",
                reason(h)
            ),
        };

        Self {
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            target_host,
            target_addr,
            mtu_chunk_size,
            baseline_classic,
            hybrid_pqc_full,
            hybrid_pqc_fragmented,
            client_hello_overhead_bytes,
            verdict,
            verdict_summary,
        }
    }

    /// Renders the matrix as a text table followed by the verdict block.
    ///
    /// Columns: test, offered group, PASS/FAIL, negotiated group, bytes
    /// sent, TCP segments (`write_syscalls` with `TCP_NODELAY`), handshake
    /// latency in milliseconds, and failure reason.
    pub fn render_table(&self) -> String {
        let mut table = Table::new();
        table
            .load_preset(UTF8_FULL_CONDENSED)
            .set_content_arrangement(ContentArrangement::Dynamic)
            .set_width(140)
            .set_header(vec![
                "Test",
                "Offered Group",
                "Status",
                "Negotiated Group",
                "Bytes Sent",
                "TCP Segments",
                "Latency (ms)",
                "Failure Reason",
            ]);

        let fragmented_label = format!("Hybrid PQC (segmented {} B)", self.mtu_chunk_size);
        let rows: [(&str, &HandshakeTelemetry); 3] = [
            ("Classic baseline", &self.baseline_classic),
            ("Hybrid PQC (full)", &self.hybrid_pqc_full),
            (&fragmented_label, &self.hybrid_pqc_fragmented),
        ];
        for (label, t) in rows {
            table.add_row(vec![
                label.to_string(),
                t.profile_requested.iana_name().to_string(),
                if t.succeeded { "PASS" } else { "FAIL" }.to_string(),
                t.negotiated_kx_group.clone().unwrap_or_else(|| "-".into()),
                t.bytes_sent.to_string(),
                t.write_syscalls.to_string(),
                format!("{:.2}", t.handshake_duration_us as f64 / 1000.0),
                t.failure_reason.clone().unwrap_or_else(|| "-".into()),
            ]);
        }

        format!(
            "mlmtu v{} | target {} ({}) | segmentation cap {} B\n{table}\n\
             ClientHello overhead (hybrid - classic, client bytes): {:+} B\n\
             Verdict: {}\n{}\n",
            self.tool_version,
            self.target_host,
            self.target_addr,
            self.mtu_chunk_size,
            self.client_hello_overhead_bytes,
            self.verdict,
            self.verdict_summary
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::spawn_tls_server;
    use rustls::crypto::aws_lc_rs;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn telemetry(profile: KeyExchangeProfile, ok: bool, bytes: u64) -> HandshakeTelemetry {
        HandshakeTelemetry {
            profile_requested: profile,
            succeeded: ok,
            negotiated_kx_group: ok.then(|| profile.iana_name().to_string()),
            negotiated_cipher_suite: None,
            protocol_version: None,
            handshake_duration_us: 1500,
            bytes_sent: bytes,
            bytes_received: 0,
            write_syscalls: 2,
            failure_reason: (!ok).then(|| "simulated failure".to_string()),
        }
    }

    #[test]
    fn verdict_truth_table() {
        use DiagnosticVerdict::*;
        use KeyExchangeProfile::*;
        let cases = [
            (true, true, true, PqcReadyAndFragmentResilient),
            (false, true, true, PqcReadyAndFragmentResilient),
            (true, true, false, MiddleboxFragmentationSuspected),
            (true, false, false, ClassicOnlyNoPqcSupport),
            (false, false, false, EndpointUnreachableOrTlsError),
            (true, false, true, Inconclusive),
        ];
        for (c, h, f, expected) in cases {
            let v = DiagnosticVerdict::from_evidence(
                &telemetry(ClassicX25519, c, 300),
                &telemetry(HybridX25519MlKem768, h, 1500),
                &telemetry(HybridX25519MlKem768, f, 1500),
            );
            assert_eq!(v, expected, "classic={c} full={h} frag={f}");
        }
    }

    #[test]
    fn hybrid_success_requires_negotiated_mlkem_group() {
        let mut full = telemetry(KeyExchangeProfile::HybridX25519MlKem768, true, 1500);
        full.negotiated_kx_group = Some("X25519".into());
        let v = DiagnosticVerdict::from_evidence(
            &telemetry(KeyExchangeProfile::ClassicX25519, true, 300),
            &full,
            &full,
        );
        assert_eq!(v, DiagnosticVerdict::ClassicOnlyNoPqcSupport);
    }

    #[test]
    fn overhead_saturates_and_renders() -> anyhow::Result<()> {
        let report = ProbeMatrixReport::from_probes(
            "example.test".into(),
            "127.0.0.1:443".into(),
            512,
            telemetry(KeyExchangeProfile::ClassicX25519, true, u64::MAX),
            telemetry(KeyExchangeProfile::HybridX25519MlKem768, true, 0),
            telemetry(KeyExchangeProfile::HybridX25519MlKem768, true, 0),
        );
        assert_eq!(report.client_hello_overhead_bytes, -i64::MAX);
        assert_eq!(report.verdict.exit_code(), 0);

        let table = report.render_table();
        for needle in ["Offered Group", "TCP Segments", "PASS", "Verdict:"] {
            assert!(table.contains(needle), "missing {needle}");
        }
        let json = serde_json::to_value(&report)?;
        assert_eq!(json["verdict"], "PqcReadyAndFragmentResilient");
        Ok(())
    }

    fn matrix(addr: SocketAddr, delay: Option<Duration>) -> ProbeMatrixConfig {
        ProbeMatrixConfig {
            target_host: "localhost".into(),
            target_addr: addr.to_string(),
            mtu_chunk_size: 256,
            inter_chunk_delay: delay,
            timeout: Duration::from_secs(5),
            allow_invalid_certs: true,
        }
    }

    /// TCP proxy emulating a middlebox: it reassembles the first TLS record
    /// (RFC 8446, Section 5.1) and forwards it upstream only if it arrived
    /// in at most `max_segments` reads; otherwise it closes the connection.
    async fn spawn_segment_limiting_middlebox(
        upstream: SocketAddr,
        max_segments: usize,
    ) -> anyhow::Result<SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut record = Vec::new();
                    let mut buf = vec![0u8; 16 * 1024];
                    let mut segments = 0usize;
                    loop {
                        let n = match client.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        segments += 1;
                        if segments > max_segments {
                            return; // drop => connection closed mid-ClientHello
                        }
                        record.extend_from_slice(&buf[..n]);
                        if record.len() >= 5 {
                            let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
                            if record.len() >= 5 + len {
                                break;
                            }
                        }
                    }
                    let Ok(mut up) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    if up.write_all(&record).await.is_ok() {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
                    }
                });
            }
        });
        Ok(addr)
    }

    #[tokio::test]
    async fn verdict_pqc_ready_against_pqc_server() -> anyhow::Result<()> {
        let addr = spawn_tls_server(aws_lc_rs::default_provider()).await?;
        let r = run_probe_matrix(matrix(addr, None)).await?;
        assert_eq!(r.verdict, DiagnosticVerdict::PqcReadyAndFragmentResilient);
        assert!(r.client_hello_overhead_bytes >= 1184);
        assert!(r.hybrid_pqc_fragmented.write_syscalls > r.hybrid_pqc_full.write_syscalls);
        Ok(())
    }

    #[tokio::test]
    async fn verdict_classic_only_against_classic_server() -> anyhow::Result<()> {
        let addr = spawn_tls_server(KeyExchangeProfile::ClassicX25519.crypto_provider()).await?;
        let r = run_probe_matrix(matrix(addr, None)).await?;
        assert_eq!(r.verdict, DiagnosticVerdict::ClassicOnlyNoPqcSupport);
        assert_eq!(r.verdict.exit_code(), 2);
        assert!(r.baseline_classic.succeeded);
        Ok(())
    }

    #[tokio::test]
    async fn verdict_unreachable_on_closed_port() -> anyhow::Result<()> {
        let addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
        let r = run_probe_matrix(matrix(addr, None)).await?;
        assert_eq!(r.verdict, DiagnosticVerdict::EndpointUnreachableOrTlsError);
        assert_eq!(r.verdict.exit_code(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn verdict_middlebox_suspected_when_multi_segment_hello_blocked() -> anyhow::Result<()> {
        let upstream = spawn_tls_server(aws_lc_rs::default_provider()).await?;
        let middlebox = spawn_segment_limiting_middlebox(upstream, 2).await?;
        // The delay keeps each 256-byte segment in its own read at the proxy.
        let r = run_probe_matrix(matrix(middlebox, Some(Duration::from_millis(20)))).await?;

        assert!(r.hybrid_pqc_full.succeeded, "{:?}", r.hybrid_pqc_full);
        assert!(!r.hybrid_pqc_fragmented.succeeded);
        assert!(r.hybrid_pqc_fragmented.write_syscalls > 2);
        assert_eq!(
            r.verdict,
            DiagnosticVerdict::MiddleboxFragmentationSuspected
        );
        assert_eq!(r.verdict.exit_code(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn zero_chunk_rejected_before_probing() {
        let addr: SocketAddr = ([127, 0, 0, 1], 9).into();
        let mut cfg = matrix(addr, None);
        cfg.mtu_chunk_size = 0;
        assert!(matches!(
            run_probe_matrix(cfg).await,
            Err(MlmtuError::InvalidChunkSize)
        ));
    }
}
