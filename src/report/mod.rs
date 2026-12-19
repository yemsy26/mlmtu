//! Diagnostic probe matrix and report rendering.
//!
//! [`run_probe_matrix`] runs four sequential TLS 1.3 handshakes (RFC 8446)
//! against one endpoint and derives a deterministic [`DiagnosticVerdict`]
//! strictly from what those handshakes observed:
//!
//! 1. `baseline_classic`: `X25519` only (RFC 8446, Section 4.2.7),
//!    unsegmented. Small `ClientHello`.
//! 2. `hybrid_pqc_full`: `X25519MLKEM768` only (draft-ietf-tls-ecdhe-mlkem,
//!    ML-KEM-768 per FIPS 203), unsegmented. Large `ClientHello`.
//! 3. `hybrid_pqc_fragmented`: `X25519MLKEM768` only, with every TCP write
//!    capped at `mtu_chunk_size` bytes.
//! 4. `browser_like_fallback`: `X25519MLKEM768` preferred with `X25519`
//!    fallback, unsegmented. Large `ClientHello`, but negotiable by servers
//!    without ML-KEM support.
//!
//! Probe 4 separates "the server does not support ML-KEM" (it completes
//! with `X25519`) from "the path drops large `ClientHello` messages" (it
//! fails without a TLS alert, exactly like probe 2).
//!
//! The report can be rendered as a table ([`ProbeMatrixReport::render_table`])
//! or serialised to JSON through its [`serde::Serialize`] implementation.

use std::fmt;
use std::time::Duration;

use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{ContentArrangement, Table};
use serde::Serialize;

use crate::tls::{
    execute_tls_probe, FailureKind, HandshakeTelemetry, KeyExchangeProfile, ProbeConfig,
};
use crate::MlmtuError;

/// IANA name of the hybrid group (draft-ietf-tls-ecdhe-mlkem, FIPS 203).
const HYBRID_GROUP: &str = "X25519MLKEM768";
/// IANA name of the classic group (RFC 8446, Section 4.2.7).
const CLASSIC_GROUP: &str = "X25519";

/// Deterministic diagnosis derived only from the four matrix handshakes.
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
    /// The server does not negotiate `X25519MLKEM768`: the browser-style
    /// offer, whose `ClientHello` is as large as the hybrid-only one,
    /// completed with `X25519`. The path therefore carries large
    /// `ClientHello` messages; the limitation is server-side.
    ClassicOnlyNoPqcSupport,
    /// The `X25519` baseline succeeded, but both offers carrying the
    /// ML-KEM-768 key share failed without any TLS alert (reset, premature
    /// EOF or timeout). Consistent with a path element that discards or
    /// stalls large `ClientHello` messages rather than a server-side
    /// rejection.
    LargeClientHelloBlocked,
    /// The classic baseline failed and no other handshake succeeded
    /// (endpoint down, port closed, certificate rejected, or timeout).
    EndpointUnreachableOrTlsError,
    /// The observations contradict each other (e.g. the segmented hybrid
    /// handshake succeeded while the unsegmented one failed, or the server
    /// alerted on the hybrid offer while the browser-style offer failed
    /// silently). No stable conclusion is supported; re-run the matrix.
    Inconclusive,
}

impl DiagnosticVerdict {
    /// Classifies the four matrix outcomes. Pure and deterministic.
    pub fn from_evidence(
        baseline_classic: &HandshakeTelemetry,
        hybrid_pqc_full: &HandshakeTelemetry,
        hybrid_pqc_fragmented: &HandshakeTelemetry,
        browser_like_fallback: &HandshakeTelemetry,
    ) -> Self {
        match (
            negotiated(hybrid_pqc_full, HYBRID_GROUP),
            negotiated(hybrid_pqc_fragmented, HYBRID_GROUP),
        ) {
            (true, true) => return Self::PqcReadyAndFragmentResilient,
            (true, false) => return Self::MiddleboxFragmentationSuspected,
            (false, true) => return Self::Inconclusive,
            (false, false) => {}
        }

        if !baseline_classic.succeeded {
            return if browser_like_fallback.succeeded {
                Self::Inconclusive
            } else {
                Self::EndpointUnreachableOrTlsError
            };
        }

        if negotiated(browser_like_fallback, CLASSIC_GROUP) {
            // A ClientHello of hybrid size crossed the path and the server
            // chose X25519: the server lacks ML-KEM support.
            return Self::ClassicOnlyNoPqcSupport;
        }
        if browser_like_fallback.succeeded {
            // Browser-style negotiated the hybrid group while the
            // hybrid-only offer failed: contradictory.
            return Self::Inconclusive;
        }

        if silent_failure(hybrid_pqc_full) && silent_failure(browser_like_fallback) {
            Self::LargeClientHelloBlocked
        } else {
            Self::Inconclusive
        }
    }

    /// Process exit code for the CLI: `0` PQC ready, `2` PQC unsupported or
    /// blocked on the path, `1` endpoint unreachable or inconclusive.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::PqcReadyAndFragmentResilient => 0,
            Self::MiddleboxFragmentationSuspected
            | Self::ClassicOnlyNoPqcSupport
            | Self::LargeClientHelloBlocked => 2,
            Self::EndpointUnreachableOrTlsError | Self::Inconclusive => 1,
        }
    }
}

impl fmt::Display for DiagnosticVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Returns `true` if the probe completed and negotiated `group`.
fn negotiated(t: &HandshakeTelemetry, group: &str) -> bool {
    t.succeeded && t.negotiated_kx_group.as_deref() == Some(group)
}

/// Returns `true` if the probe failed with a reset, EOF or timeout and no
/// TLS alert.
fn silent_failure(t: &HandshakeTelemetry) -> bool {
    !t.succeeded
        && t.failure_kind
            .as_ref()
            .is_some_and(FailureKind::is_silent_transport_failure)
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

/// Results of the four-handshake diagnostic matrix.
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
    /// Browser-style `X25519MLKEM768` + `X25519` probe without artificial
    /// segmentation.
    pub browser_like_fallback: HandshakeTelemetry,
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

/// Runs the four probes sequentially and builds a [`ProbeMatrixReport`].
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
    let browser_like_fallback = execute_tls_probe(probe(
        KeyExchangeProfile::BrowserLikeHybridWithFallback,
        None,
        None,
    ))
    .await?;

    Ok(ProbeMatrixReport::from_probes(
        config.target_host,
        config.target_addr,
        config.mtu_chunk_size,
        [
            baseline_classic,
            hybrid_pqc_full,
            hybrid_pqc_fragmented,
            browser_like_fallback,
        ],
    ))
}

/// Converts a byte counter to `i64`, saturating at [`i64::MAX`].
fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Returns `"<kind>: <reason>"` for a failed probe, or a placeholder.
fn failure(t: &HandshakeTelemetry) -> String {
    let kind = t
        .failure_kind
        .as_ref()
        .map_or_else(|| "Unknown".to_string(), ToString::to_string);
    let reason = t
        .failure_reason
        .as_deref()
        .unwrap_or("no failure reason recorded");
    format!("{kind}: {reason}")
}

/// Returns `"PASS(<group>)"` or `"FAIL(<kind>)"` for compact summaries.
fn outcome(t: &HandshakeTelemetry) -> String {
    if t.succeeded {
        format!("PASS({})", t.negotiated_kx_group.as_deref().unwrap_or("?"))
    } else {
        format!(
            "FAIL({})",
            t.failure_kind
                .as_ref()
                .map_or_else(|| "Unknown".to_string(), ToString::to_string)
        )
    }
}

impl ProbeMatrixReport {
    /// Assembles a report from already-executed probes, computing the
    /// overhead, verdict and summary.
    ///
    /// `probes` is `[baseline_classic, hybrid_pqc_full,
    /// hybrid_pqc_fragmented, browser_like_fallback]`.
    pub fn from_probes(
        target_host: String,
        target_addr: String,
        mtu_chunk_size: usize,
        probes: [HandshakeTelemetry; 4],
    ) -> Self {
        let [baseline_classic, hybrid_pqc_full, hybrid_pqc_fragmented, browser_like_fallback] =
            probes;
        let client_hello_overhead_bytes =
            to_i64(hybrid_pqc_full.bytes_sent).saturating_sub(to_i64(baseline_classic.bytes_sent));
        let verdict = DiagnosticVerdict::from_evidence(
            &baseline_classic,
            &hybrid_pqc_full,
            &hybrid_pqc_fragmented,
            &browser_like_fallback,
        );
        let (c, h, f, b) = (
            &baseline_classic,
            &hybrid_pqc_full,
            &hybrid_pqc_fragmented,
            &browser_like_fallback,
        );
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
                failure(f)
            ),
            DiagnosticVerdict::ClassicOnlyNoPqcSupport => format!(
                "The browser-style offer ({} B sent, ML-KEM-768 share included) completed with \
                 X25519, so a hybrid-sized ClientHello crosses the path; the hybrid-only offer \
                 failed ({}). The server does not negotiate X25519MLKEM768.",
                b.bytes_sent,
                failure(h)
            ),
            DiagnosticVerdict::LargeClientHelloBlocked => format!(
                "The X25519 baseline succeeded ({} B sent), but both offers carrying the \
                 ML-KEM-768 share failed without a TLS alert (hybrid-only after {} B: {}; \
                 browser-style after {} B: {}). This is consistent with a path element that \
                 drops or stalls large ClientHello messages, not with server-side rejection.",
                c.bytes_sent,
                h.bytes_sent,
                failure(h),
                b.bytes_sent,
                failure(b)
            ),
            DiagnosticVerdict::EndpointUnreachableOrTlsError => format!(
                "The X25519 baseline failed ({}) and no other handshake succeeded.",
                failure(c)
            ),
            DiagnosticVerdict::Inconclusive => format!(
                "Contradictory observations (classic {}, hybrid {}, segmented {}, browser-style \
                 {}); no stable conclusion is supported, re-run the matrix.",
                outcome(c),
                outcome(h),
                outcome(f),
                outcome(b)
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
            browser_like_fallback,
            client_hello_overhead_bytes,
            verdict,
            verdict_summary,
        }
    }

    /// Renders the matrix as a text table followed by the verdict block.
    ///
    /// Columns: test, offered groups, PASS/FAIL, negotiated group, bytes
    /// sent, TCP write calls (`TCP_NODELAY` enabled), handshake latency in
    /// milliseconds, failure kind, and failure reason.
    pub fn render_table(&self) -> String {
        let mut table = Table::new();
        table
            .load_preset(UTF8_FULL_CONDENSED)
            .set_content_arrangement(ContentArrangement::Dynamic)
            .set_width(160)
            .set_header(vec![
                "Test",
                "Offered Groups",
                "Status",
                "Negotiated Group",
                "Bytes Sent",
                "TCP Writes",
                "Latency (ms)",
                "Failure Kind",
                "Failure Reason",
            ]);

        let fragmented_label = format!("Hybrid PQC (segmented {} B)", self.mtu_chunk_size);
        let rows: [(&str, &HandshakeTelemetry); 4] = [
            ("Classic baseline", &self.baseline_classic),
            ("Hybrid PQC (full)", &self.hybrid_pqc_full),
            (&fragmented_label, &self.hybrid_pqc_fragmented),
            ("Browser-style (full)", &self.browser_like_fallback),
        ];
        for (label, t) in rows {
            table.add_row(vec![
                label.to_string(),
                t.profile_requested.offered_groups().to_string(),
                if t.succeeded { "PASS" } else { "FAIL" }.to_string(),
                t.negotiated_kx_group.clone().unwrap_or_else(|| "-".into()),
                t.bytes_sent.to_string(),
                t.write_syscalls.to_string(),
                format!("{:.2}", t.handshake_duration_us as f64 / 1000.0),
                t.failure_kind
                    .as_ref()
                    .map_or_else(|| "-".into(), ToString::to_string),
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
    use DiagnosticVerdict::*;
    use KeyExchangeProfile::*;

    /// Synthetic outcome: `Ok(group)` or `Err(kind)`.
    type Outcome = Result<&'static str, FailureKind>;

    fn telemetry(profile: KeyExchangeProfile, outcome: Outcome) -> HandshakeTelemetry {
        let (succeeded, group, kind) = match outcome {
            Ok(g) => (true, Some(g.to_string()), None),
            Err(k) => (false, None, Some(k)),
        };
        HandshakeTelemetry {
            profile_requested: profile,
            succeeded,
            negotiated_kx_group: group,
            negotiated_cipher_suite: None,
            protocol_version: None,
            handshake_duration_us: 1500,
            bytes_sent: 1500,
            bytes_received: 0,
            write_syscalls: 2,
            failure_reason: kind.as_ref().map(|_| "simulated failure".to_string()),
            failure_kind: kind,
        }
    }

    fn classify(c: Outcome, h: Outcome, f: Outcome, b: Outcome) -> DiagnosticVerdict {
        DiagnosticVerdict::from_evidence(
            &telemetry(ClassicX25519, c),
            &telemetry(HybridX25519MlKem768, h),
            &telemetry(HybridX25519MlKem768, f),
            &telemetry(BrowserLikeHybridWithFallback, b),
        )
    }

    fn alert() -> FailureKind {
        FailureKind::TlsAlert {
            alert: "HandshakeFailure".into(),
        }
    }

    #[test]
    fn verdict_truth_table() {
        use FailureKind::{PeerEof, PeerReset, TcpConnect, Timeout};
        let (x, h) = (Ok(CLASSIC_GROUP), Ok(HYBRID_GROUP));
        let cases: [(Outcome, Outcome, Outcome, Outcome, DiagnosticVerdict); 12] = [
            (
                x.clone(),
                h.clone(),
                h.clone(),
                h.clone(),
                PqcReadyAndFragmentResilient,
            ),
            (
                Err(Timeout),
                h.clone(),
                h.clone(),
                h.clone(),
                PqcReadyAndFragmentResilient,
            ),
            (
                x.clone(),
                h.clone(),
                Err(PeerReset),
                h.clone(),
                MiddleboxFragmentationSuspected,
            ),
            (
                x.clone(),
                Err(alert()),
                Err(alert()),
                x.clone(),
                ClassicOnlyNoPqcSupport,
            ),
            // Silent close on unknown group, but large ClientHello crossed.
            (
                x.clone(),
                Err(PeerEof),
                Err(PeerEof),
                x.clone(),
                ClassicOnlyNoPqcSupport,
            ),
            (
                x.clone(),
                Err(PeerReset),
                Err(PeerReset),
                Err(PeerReset),
                LargeClientHelloBlocked,
            ),
            (
                x.clone(),
                Err(Timeout),
                Err(Timeout),
                Err(PeerEof),
                LargeClientHelloBlocked,
            ),
            (
                Err(TcpConnect),
                Err(TcpConnect),
                Err(TcpConnect),
                Err(TcpConnect),
                EndpointUnreachableOrTlsError,
            ),
            (x.clone(), Err(Timeout), h.clone(), x.clone(), Inconclusive),
            // Server alerted on hybrid, yet browser-style failed silently.
            (
                x.clone(),
                Err(alert()),
                Err(alert()),
                Err(Timeout),
                Inconclusive,
            ),
            // Browser-style negotiated hybrid while hybrid-only failed.
            (
                x.clone(),
                Err(Timeout),
                Err(Timeout),
                h.clone(),
                Inconclusive,
            ),
            (
                Err(Timeout),
                Err(Timeout),
                Err(Timeout),
                x.clone(),
                Inconclusive,
            ),
        ];
        for (i, (c, hy, f, b, expected)) in cases.into_iter().enumerate() {
            assert_eq!(classify(c, hy, f, b), expected, "case #{i}");
        }
    }

    #[test]
    fn hybrid_success_requires_negotiated_mlkem_group() {
        let v = classify(
            Ok(CLASSIC_GROUP),
            Ok(CLASSIC_GROUP),
            Ok(CLASSIC_GROUP),
            Ok(CLASSIC_GROUP),
        );
        assert_eq!(v, ClassicOnlyNoPqcSupport);
    }

    #[test]
    fn exit_codes_are_stable() {
        assert_eq!(PqcReadyAndFragmentResilient.exit_code(), 0);
        for v in [
            MiddleboxFragmentationSuspected,
            ClassicOnlyNoPqcSupport,
            LargeClientHelloBlocked,
        ] {
            assert_eq!(v.exit_code(), 2, "{v}");
        }
        for v in [EndpointUnreachableOrTlsError, Inconclusive] {
            assert_eq!(v.exit_code(), 1, "{v}");
        }
    }

    #[test]
    fn overhead_saturates_and_renders() -> anyhow::Result<()> {
        let mut classic = telemetry(ClassicX25519, Ok(CLASSIC_GROUP));
        classic.bytes_sent = u64::MAX;
        let mut hybrid = telemetry(HybridX25519MlKem768, Ok(HYBRID_GROUP));
        hybrid.bytes_sent = 0;
        let report = ProbeMatrixReport::from_probes(
            "example.test".into(),
            "127.0.0.1:443".into(),
            512,
            [
                classic,
                hybrid.clone(),
                hybrid,
                telemetry(BrowserLikeHybridWithFallback, Ok(HYBRID_GROUP)),
            ],
        );
        assert_eq!(report.client_hello_overhead_bytes, -i64::MAX);
        assert_eq!(report.verdict, PqcReadyAndFragmentResilient);

        let table = report.render_table();
        for needle in [
            "Offered Groups",
            "TCP Writes",
            "Failure Kind",
            "Browser-style (full)",
            "Verdict:",
        ] {
            assert!(table.contains(needle), "missing {needle}");
        }
        let json = serde_json::to_value(&report)?;
        assert_eq!(json["verdict"], "PqcReadyAndFragmentResilient");
        assert!(json["browser_like_fallback"].is_object());
        assert!(json["baseline_classic"]["failure_kind"].is_null());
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

    /// Behaviour of the emulated middlebox for the first TLS record
    /// (RFC 8446, Section 5.1).
    #[derive(Debug, Clone, Copy)]
    enum Policy {
        /// Close the connection if the record arrives in more reads.
        MaxSegments(usize),
        /// Close the connection if the record is longer than this.
        DropLargerThan(usize),
        /// Swallow records longer than this and never answer.
        BlackholeLargerThan(usize),
    }

    /// TCP proxy emulating a middlebox in front of `upstream`. It
    /// reassembles the first TLS record, applies `policy`, and forwards
    /// accepted connections transparently.
    async fn spawn_middlebox(upstream: SocketAddr, policy: Policy) -> anyhow::Result<SocketAddr> {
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
                        if matches!(policy, Policy::MaxSegments(m) if segments > m) {
                            return; // drop => connection closed mid-ClientHello
                        }
                        record.extend_from_slice(&buf[..n]);
                        if record.len() < 5 {
                            continue;
                        }
                        let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
                        match policy {
                            Policy::DropLargerThan(t) if len > t => return,
                            Policy::BlackholeLargerThan(t) if len > t => {
                                while matches!(client.read(&mut buf).await, Ok(n) if n > 0) {}
                                return;
                            }
                            _ => {}
                        }
                        if record.len() >= 5 + len {
                            break;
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
        assert_eq!(r.verdict, PqcReadyAndFragmentResilient);
        assert!(r.client_hello_overhead_bytes >= 1184);
        assert!(r.hybrid_pqc_fragmented.write_syscalls > r.hybrid_pqc_full.write_syscalls);
        assert_eq!(
            r.browser_like_fallback.negotiated_kx_group.as_deref(),
            Some(HYBRID_GROUP)
        );
        Ok(())
    }

    #[tokio::test]
    async fn verdict_classic_only_against_classic_server() -> anyhow::Result<()> {
        let addr = spawn_tls_server(ClassicX25519.crypto_provider()).await?;
        let r = run_probe_matrix(matrix(addr, None)).await?;
        assert_eq!(r.verdict, ClassicOnlyNoPqcSupport, "{}", r.verdict_summary);
        assert_eq!(r.verdict.exit_code(), 2);
        assert!(matches!(
            r.hybrid_pqc_full.failure_kind,
            Some(FailureKind::TlsAlert { .. })
        ));
        assert_eq!(
            r.browser_like_fallback.negotiated_kx_group.as_deref(),
            Some(CLASSIC_GROUP)
        );
        Ok(())
    }

    #[tokio::test]
    async fn verdict_unreachable_on_closed_port() -> anyhow::Result<()> {
        let addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
        let r = run_probe_matrix(matrix(addr, None)).await?;
        assert_eq!(r.verdict, EndpointUnreachableOrTlsError);
        assert_eq!(r.verdict.exit_code(), 1);
        assert_eq!(
            r.baseline_classic.failure_kind,
            Some(FailureKind::TcpConnect)
        );
        Ok(())
    }

    #[tokio::test]
    async fn verdict_middlebox_suspected_when_multi_segment_hello_blocked() -> anyhow::Result<()> {
        let upstream = spawn_tls_server(aws_lc_rs::default_provider()).await?;
        let middlebox = spawn_middlebox(upstream, Policy::MaxSegments(2)).await?;
        // The delay keeps each 256-byte segment in its own read at the proxy.
        let r = run_probe_matrix(matrix(middlebox, Some(Duration::from_millis(20)))).await?;

        assert!(r.hybrid_pqc_full.succeeded, "{:?}", r.hybrid_pqc_full);
        assert!(!r.hybrid_pqc_fragmented.succeeded);
        assert!(r.hybrid_pqc_fragmented.write_syscalls > 2);
        assert_eq!(r.verdict, MiddleboxFragmentationSuspected);
        assert_eq!(r.verdict.exit_code(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn verdict_large_client_hello_blocked_when_path_resets() -> anyhow::Result<()> {
        // PQC-capable server behind a box that kills >1,000-byte records.
        let upstream = spawn_tls_server(aws_lc_rs::default_provider()).await?;
        let middlebox = spawn_middlebox(upstream, Policy::DropLargerThan(1000)).await?;
        let r = run_probe_matrix(matrix(middlebox, None)).await?;

        assert!(r.baseline_classic.succeeded, "{:?}", r.baseline_classic);
        assert_eq!(r.verdict, LargeClientHelloBlocked, "{}", r.verdict_summary);
        assert_eq!(r.verdict.exit_code(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn verdict_large_client_hello_blocked_when_path_blackholes() -> anyhow::Result<()> {
        let upstream = spawn_tls_server(aws_lc_rs::default_provider()).await?;
        let middlebox = spawn_middlebox(upstream, Policy::BlackholeLargerThan(1000)).await?;
        let mut cfg = matrix(middlebox, None);
        cfg.timeout = Duration::from_millis(500);
        let r = run_probe_matrix(cfg).await?;

        assert!(r.baseline_classic.succeeded, "{:?}", r.baseline_classic);
        assert_eq!(r.hybrid_pqc_full.failure_kind, Some(FailureKind::Timeout));
        assert_eq!(
            r.browser_like_fallback.failure_kind,
            Some(FailureKind::Timeout)
        );
        assert_eq!(r.verdict, LargeClientHelloBlocked, "{}", r.verdict_summary);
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
