//! Diagnostic probe matrix, multi-run consensus, chunk-size sweep, and
//! report rendering.
//!
//! [`run_probe_matrix`] runs four sequential TLS 1.3 handshakes (RFC 8446)
//! against one endpoint (optionally repeated `repeat` times for consensus)
//! and derives a deterministic [`DiagnosticVerdict`] strictly from what
//! those handshakes observed:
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
//! When `sweep` is enabled and the unsegmented hybrid handshake succeeds,
//! [`run_probe_matrix`] additionally sweeps descending TCP write caps and
//! binary-searches any transition to pinpoint the breaking chunk threshold.
//!
//! The report can be rendered as a table ([`ProbeMatrixReport::render_table`])
//! or serialised to JSON through its [`serde::Serialize`] implementation, or
//! exported as OASIS SARIF 2.1.0 via [`sarif`].

pub mod sarif;

use std::fmt;
use std::time::Duration;

use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{ContentArrangement, Table};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};

use crate::quic::{QuicMatrixReport, QuicVerdict};
use crate::tls::{
    execute_resumption_probe, execute_tls_probe, FailureKind, HandshakeTelemetry, HybridGroup,
    KeyExchangeProfile, ProbeConfig, ResumptionTelemetry, MAX_TLS_RECORD_SIZE, MIN_TLS_RECORD_SIZE,
};
use crate::{MlmtuError, REPORT_SCHEMA_VERSION};

/// Canonical descending TCP write caps probed during `--sweep`.
const CANONICAL_SWEEP_CHUNKS: [usize; 7] = [1400, 1200, 1024, 768, 512, 256, 128];
/// Stop binary search once `pass_hi - fail_lo <= SWEEP_TOLERANCE_BYTES`.
const SWEEP_TOLERANCE_BYTES: usize = 16;
/// Hard upper bound on binary search iterations during a sweep.
const MAX_BINARY_SEARCH_STEPS: usize = 8;

/// Deterministic diagnosis derived only from the four matrix handshakes.
///
/// A hybrid probe counts as successful only if the handshake completed
/// **and** `rustls` reported the requested hybrid `NamedGroup` as negotiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    /// handshake succeeded while the unsegmented one failed, the server
    /// alerted on the hybrid offer while the browser-style offer failed
    /// silently, or repeated runs disagreed). No stable conclusion is
    /// supported; re-run the matrix.
    Inconclusive,
}

impl DiagnosticVerdict {
    /// Classifies the four matrix outcomes for `X25519MLKEM768` / `X25519`.
    /// Pure and deterministic.
    pub fn from_evidence(
        baseline_classic: &HandshakeTelemetry,
        hybrid_pqc_full: &HandshakeTelemetry,
        hybrid_pqc_fragmented: &HandshakeTelemetry,
        browser_like_fallback: &HandshakeTelemetry,
    ) -> Self {
        Self::from_evidence_for_group(
            HybridGroup::X25519MlKem768,
            baseline_classic,
            hybrid_pqc_full,
            hybrid_pqc_fragmented,
            browser_like_fallback,
        )
    }

    /// Classifies the four matrix outcomes for the given [`HybridGroup`].
    pub fn from_evidence_for_group(
        group: HybridGroup,
        baseline_classic: &HandshakeTelemetry,
        hybrid_pqc_full: &HandshakeTelemetry,
        hybrid_pqc_fragmented: &HandshakeTelemetry,
        browser_like_fallback: &HandshakeTelemetry,
    ) -> Self {
        let hybrid_name = group.hybrid_iana_name();
        let classic_name = group.classic_iana_name();

        match (
            negotiated(hybrid_pqc_full, hybrid_name),
            negotiated(hybrid_pqc_fragmented, hybrid_name),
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

        if negotiated(browser_like_fallback, classic_name) {
            // A ClientHello of hybrid size crossed the path and the server
            // chose the paired classic group: the server lacks ML-KEM support.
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

    /// Ordered health rank for regression diffing (higher = healthier).
    pub fn health_rank(self) -> u8 {
        match self {
            Self::PqcReadyAndFragmentResilient => 4,
            Self::ClassicOnlyNoPqcSupport => 3,
            Self::MiddleboxFragmentationSuspected => 2,
            Self::LargeClientHelloBlocked => 1,
            Self::EndpointUnreachableOrTlsError | Self::Inconclusive => 0,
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

/// One segmented hybrid probe executed during a chunk-size sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepStep {
    /// TCP write cap, in bytes, used for this probe.
    pub chunk_size: usize,
    /// Wire telemetry recorded for this probe.
    pub telemetry: HandshakeTelemetry,
}

/// Results of an automatic TCP write-cap threshold sweep (`--sweep`).
///
/// The sweep probes descending canonical chunk caps (`1400, 1200, 1024, 768,
/// 512, 256, 128` bytes) and, upon encountering a failure, binary-searches
/// the interval between the lowest passing cap and highest failing cap down
/// to a 16-byte window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepReport {
    /// Ordered sequence of segmented hybrid probes executed.
    pub steps: Vec<SweepStep>,
    /// Smallest tested chunk size that successfully negotiated the hybrid
    /// group, if any.
    pub min_passing_chunk_bytes: Option<usize>,
    /// Largest tested chunk size that failed to negotiate the hybrid group,
    /// if any.
    pub max_failing_chunk_bytes: Option<usize>,
}

/// Input parameters of [`run_probe_matrix`].
#[derive(Debug, Clone)]
pub struct ProbeMatrixConfig {
    /// TLS `server_name` (RFC 6066, Section 3) and certificate identity.
    pub target_host: String,
    /// TCP endpoint, as `host:port` or `ip:port`.
    pub target_addr: String,
    /// Hybrid PQC group family to evaluate (default: `X25519MLKEM768`).
    pub group: HybridGroup,
    /// Maximum bytes per TCP write in the segmented hybrid probe. Must be
    /// greater than `0`.
    pub mtu_chunk_size: usize,
    /// Optional TLS 1.3 handshake record size limit (`32..=16389` B, RFC 8446
    /// Section 5.1) applied via `rustls::ClientConfig::max_fragment_size` on
    /// segmented probes so `ClientHello` spans multiple `0x16` TLS records.
    pub max_tls_record_size: Option<usize>,
    /// Optional pause between segments, applied to segmented probes only.
    pub inter_chunk_delay: Option<Duration>,
    /// Per-probe deadline covering TCP connect and TLS handshake.
    pub timeout: Duration,
    /// Skips certificate chain validation (see
    /// [`crate::tls::NoCertVerification`]).
    pub allow_invalid_certs: bool,
    /// Additional X.509 root CA certificates appended to `webpki-roots`
    /// when `allow_invalid_certs` is `false` (`--ca-cert`).
    pub extra_root_certs: Vec<CertificateDer<'static>>,
    /// Optional ALPN protocol list (RFC 7301, `--alpn`) offered in TCP
    /// probes.
    pub alpn_protocols: Vec<Vec<u8>>,
    /// When `true`, also runs a two-connection TLS 1.3 PSK + hybrid PQC
    /// session resumption audit (`--test-resumption`).
    pub test_resumption: bool,
    /// Number of complete matrix repetitions to run for verdict consensus
    /// (`>= 1`). When `> 1`, any disagreement across repetitions yields
    /// [`DiagnosticVerdict::Inconclusive`].
    pub repeat: usize,
    /// When `true` and the unsegmented hybrid handshake succeeds, run a
    /// descending chunk-size sweep with binary-search threshold refinement.
    pub sweep: bool,
}

/// Results of the four-handshake diagnostic matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeMatrixReport {
    /// Explicit JSON schema version (`1` since `v0.5.0`; `0` on legacy
    /// snapshots that omit the field).
    #[serde(default)]
    pub schema_version: u32,
    /// `mlmtu` crate version that produced the report.
    pub tool_version: String,
    /// TLS `server_name` used for all probes.
    pub target_host: String,
    /// TCP endpoint used for all probes.
    pub target_addr: String,
    /// Hybrid PQC group family audited.
    #[serde(default)]
    pub hybrid_group: HybridGroup,
    /// TCP write cap, in bytes, used by `hybrid_pqc_fragmented`.
    pub mtu_chunk_size: usize,
    /// Optional TLS 1.3 record fragment cap, in bytes, applied to segmented
    /// probes (`--tls-record-size`).
    #[serde(default)]
    pub max_tls_record_size: Option<usize>,
    /// Number of complete matrix runs executed (`>= 1`).
    #[serde(default = "default_one")]
    pub runs: usize,
    /// `true` if every repetition produced the same [`DiagnosticVerdict`].
    #[serde(default = "default_true")]
    pub verdict_consistent: bool,
    /// Per-run verdicts in execution order (length equals `runs`).
    #[serde(default)]
    pub run_verdicts: Vec<DiagnosticVerdict>,
    /// Classic ECDHE probe without artificial segmentation (from the final
    /// run).
    pub baseline_classic: HandshakeTelemetry,
    /// Hybrid PQC probe without artificial segmentation (from the final run).
    pub hybrid_pqc_full: HandshakeTelemetry,
    /// Hybrid PQC probe with `max_chunk_size = Some(mtu_chunk_size)` (from
    /// the final run).
    pub hybrid_pqc_fragmented: HandshakeTelemetry,
    /// Browser-style `[hybrid, classic]` probe without artificial
    /// segmentation (from the final run).
    pub browser_like_fallback: HandshakeTelemetry,
    /// Exact `ClientHello` TLS record overhead (`hybrid - classic`) when
    /// both `ClientHello` headers were observed, otherwise falls back to
    /// `hybrid_pqc_full.bytes_sent - baseline_classic.bytes_sent`.
    pub client_hello_overhead_bytes: i64,
    /// Exact `ServerHello` TLS record overhead (`hybrid - classic`) when
    /// both `ServerHello` headers were observed, otherwise `0`. Dominated
    /// by the ML-KEM ciphertext (1,088 B for ML-KEM-768, 1,568 B for
    /// ML-KEM-1024, FIPS 203).
    #[serde(default)]
    pub server_hello_overhead_bytes: i64,
    /// Deterministic diagnosis (or [`DiagnosticVerdict::Inconclusive`] if
    /// repeated runs disagreed).
    pub verdict: DiagnosticVerdict,
    /// Concise explanation citing the observed counters.
    pub verdict_summary: String,
    /// Optional chunk-size threshold sweep results (`None` unless `sweep`
    /// was enabled and the unsegmented hybrid handshake succeeded).
    #[serde(default)]
    pub sweep: Option<SweepReport>,
    /// Optional TLS 1.3 PSK + hybrid PQC resumption audit results
    /// (`--test-resumption`).
    #[serde(default)]
    pub resumption: Option<ResumptionTelemetry>,
}

fn default_one() -> usize {
    1
}

fn default_true() -> bool {
    true
}

/// Combined TCP + QUIC report produced by `--proto both`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualProtoReport {
    /// Explicit JSON schema version (`1` since `v0.5.0`; `0` on legacy
    /// snapshots that omit the field).
    #[serde(default)]
    pub schema_version: u32,
    /// `mlmtu` crate version.
    pub tool_version: String,
    /// Target hostname (SNI).
    pub target_host: String,
    /// Resolved IP:port used for both TCP and UDP probes.
    pub target_addr: String,
    /// TCP TLS 1.3 diagnostic matrix report.
    pub tcp: ProbeMatrixReport,
    /// QUIC / HTTP/3 UDP diagnostic matrix report.
    pub quic: QuicMatrixReport,
}

impl DualProtoReport {
    /// Combined CLI exit code: `1` if either protocol is unreachable or
    /// inconclusive, else `2` if either reports PQC degradation/blocking,
    /// else `0`.
    pub fn exit_code(&self) -> u8 {
        let a = self.tcp.exit_code();
        let b = self.quic.verdict.exit_code();
        if a == 1 || b == 1 {
            1
        } else if a == 2 || b == 2 {
            2
        } else {
            0
        }
    }

    /// Renders both the TCP and QUIC tables sequentially.
    pub fn render_table(&self) -> String {
        format!("{}\n{}", self.tcp.render_table(), self.quic.render_table())
    }
}

/// Helper for converting [`QuicVerdict`] into an ordered health rank.
pub fn quic_health_rank(v: QuicVerdict) -> u8 {
    match v {
        QuicVerdict::QuicPqcReady => 3,
        QuicVerdict::QuicClassicOnlyNoPqcSupport => 2,
        QuicVerdict::QuicHybridBlockedOrDropped => 1,
        QuicVerdict::QuicUnreachableOrError | QuicVerdict::Inconclusive => 0,
    }
}

/// Runs the diagnostic matrix (`config.repeat` times) and optional chunk
/// sweep, returning a [`ProbeMatrixReport`].
///
/// # Errors
///
/// * [`MlmtuError::InvalidChunkSize`] if `mtu_chunk_size == 0` (checked
///   before any probe runs).
/// * [`MlmtuError::InvalidRepeatCount`] if `repeat == 0` (checked before
///   any probe runs).
/// * Any configuration error from [`execute_tls_probe`]
///   ([`MlmtuError::InvalidServerName`], [`MlmtuError::TlsConfig`],
///   [`MlmtuError::Io`]). Network failures are not errors; they are
///   recorded in the telemetry.
pub async fn run_probe_matrix(config: ProbeMatrixConfig) -> Result<ProbeMatrixReport, MlmtuError> {
    if config.mtu_chunk_size == 0 {
        return Err(MlmtuError::InvalidChunkSize);
    }
    if config.repeat == 0 {
        return Err(MlmtuError::InvalidRepeatCount);
    }
    if let Some(record_size) = config.max_tls_record_size {
        if !(MIN_TLS_RECORD_SIZE..=MAX_TLS_RECORD_SIZE).contains(&record_size) {
            return Err(MlmtuError::InvalidTlsRecordSize(record_size));
        }
    }

    let make_probe =
        |profile, max_chunk_size, max_tls_record_size, inter_chunk_delay| ProbeConfig {
            target_host: config.target_host.clone(),
            target_addr: config.target_addr.clone(),
            profile,
            max_chunk_size,
            max_tls_record_size,
            inter_chunk_delay,
            timeout: config.timeout,
            allow_invalid_certs: config.allow_invalid_certs,
            extra_root_certs: config.extra_root_certs.clone(),
            alpn_protocols: config.alpn_protocols.clone(),
        };

    let mut reports = Vec::with_capacity(config.repeat);
    for _ in 0..config.repeat {
        let baseline_classic =
            execute_tls_probe(make_probe(config.group.classic_profile(), None, None, None)).await?;
        let hybrid_pqc_full =
            execute_tls_probe(make_probe(config.group.hybrid_profile(), None, None, None)).await?;
        let hybrid_pqc_fragmented = execute_tls_probe(make_probe(
            config.group.hybrid_profile(),
            Some(config.mtu_chunk_size),
            config.max_tls_record_size,
            config.inter_chunk_delay,
        ))
        .await?;
        let browser_like_fallback = execute_tls_probe(make_probe(
            config.group.browser_like_profile(),
            None,
            None,
            None,
        ))
        .await?;

        let mut single = ProbeMatrixReport::from_probes_for_group(
            config.target_host.clone(),
            config.target_addr.clone(),
            config.group,
            config.mtu_chunk_size,
            [
                baseline_classic,
                hybrid_pqc_full,
                hybrid_pqc_fragmented,
                browser_like_fallback,
            ],
        );
        single.max_tls_record_size = config.max_tls_record_size;
        reports.push(single);
    }

    let mut report = ProbeMatrixReport::combine_runs(reports)?;

    if config.sweep
        && report.verdict_consistent
        && negotiated(&report.hybrid_pqc_full, config.group.hybrid_iana_name())
    {
        report.sweep = Some(
            run_chunk_sweep(
                &config,
                report.hybrid_pqc_full.client_hello_bytes,
                &make_probe,
            )
            .await?,
        );
    }

    if config.test_resumption {
        let res_probe = make_probe(config.group.browser_like_profile(), None, None, None);
        report.resumption = Some(execute_resumption_probe(res_probe, config.group).await?);
    }

    Ok(report)
}

/// Sweeps descending canonical chunk caps and binary-searches any pass/fail
/// transition to pinpoint the breaking TCP write size.
async fn run_chunk_sweep<F>(
    config: &ProbeMatrixConfig,
    full_client_hello_bytes: Option<u64>,
    make_probe: &F,
) -> Result<SweepReport, MlmtuError>
where
    F: Fn(KeyExchangeProfile, Option<usize>, Option<usize>, Option<Duration>) -> ProbeConfig,
{
    let hybrid_profile = config.group.hybrid_profile();
    let hybrid_name = config.group.hybrid_iana_name();
    let mut steps = Vec::new();
    let mut min_passing: Option<usize> = None;
    let mut max_failing: Option<usize> = None;
    let mut upper_pass: usize = full_client_hello_bytes
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(1600)
        .max(1401);

    for chunk in CANONICAL_SWEEP_CHUNKS {
        let telemetry = execute_tls_probe(make_probe(
            hybrid_profile,
            Some(chunk),
            config.max_tls_record_size,
            config.inter_chunk_delay,
        ))
        .await?;
        let ok = negotiated(&telemetry, hybrid_name);
        steps.push(SweepStep {
            chunk_size: chunk,
            telemetry,
        });
        if ok {
            min_passing = Some(min_passing.map_or(chunk, |p| p.min(chunk)));
            upper_pass = chunk;
        } else {
            max_failing = Some(max_failing.map_or(chunk, |f| f.max(chunk)));
            break;
        }
    }

    if let Some(mut fail_lo) = max_failing {
        let mut pass_hi = upper_pass;
        for _ in 0..MAX_BINARY_SEARCH_STEPS {
            if pass_hi.saturating_sub(fail_lo) <= SWEEP_TOLERANCE_BYTES {
                break;
            }
            let mid = fail_lo + (pass_hi - fail_lo) / 2;
            if mid <= fail_lo || mid >= pass_hi {
                break;
            }
            let telemetry = execute_tls_probe(make_probe(
                hybrid_profile,
                Some(mid),
                config.max_tls_record_size,
                config.inter_chunk_delay,
            ))
            .await?;
            let ok = negotiated(&telemetry, hybrid_name);
            steps.push(SweepStep {
                chunk_size: mid,
                telemetry,
            });
            if ok {
                min_passing = Some(min_passing.map_or(mid, |p| p.min(mid)));
                pass_hi = mid;
            } else {
                max_failing = Some(max_failing.map_or(mid, |f| f.max(mid)));
                fail_lo = mid;
            }
        }
    }

    Ok(SweepReport {
        steps,
        min_passing_chunk_bytes: min_passing,
        max_failing_chunk_bytes: max_failing,
    })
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
    /// Assembles a single-run `X25519MLKEM768` report from already-executed
    /// probes.
    pub fn from_probes(
        target_host: String,
        target_addr: String,
        mtu_chunk_size: usize,
        probes: [HandshakeTelemetry; 4],
    ) -> Self {
        Self::from_probes_for_group(
            target_host,
            target_addr,
            HybridGroup::X25519MlKem768,
            mtu_chunk_size,
            probes,
        )
    }

    /// Assembles a single-run report for `hybrid_group`, computing exact
    /// `ClientHello` and `ServerHello` overheads, verdict, and summary.
    ///
    /// `probes` is `[baseline_classic, hybrid_pqc_full,
    /// hybrid_pqc_fragmented, browser_like_fallback]`.
    pub fn from_probes_for_group(
        target_host: String,
        target_addr: String,
        hybrid_group: HybridGroup,
        mtu_chunk_size: usize,
        probes: [HandshakeTelemetry; 4],
    ) -> Self {
        let [baseline_classic, hybrid_pqc_full, hybrid_pqc_fragmented, browser_like_fallback] =
            probes;
        let client_hello_overhead_bytes = match (
            hybrid_pqc_full.client_hello_bytes,
            baseline_classic.client_hello_bytes,
        ) {
            (Some(h), Some(c)) => to_i64(h).saturating_sub(to_i64(c)),
            _ => to_i64(hybrid_pqc_full.bytes_sent)
                .saturating_sub(to_i64(baseline_classic.bytes_sent)),
        };
        let server_hello_overhead_bytes = match (
            hybrid_pqc_full.server_hello_bytes,
            baseline_classic.server_hello_bytes,
        ) {
            (Some(h), Some(c)) => to_i64(h).saturating_sub(to_i64(c)),
            _ => 0,
        };
        let verdict = DiagnosticVerdict::from_evidence_for_group(
            hybrid_group,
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
        let h_name = hybrid_group.hybrid_iana_name();
        let c_name = hybrid_group.classic_iana_name();
        let verdict_summary = match verdict {
            DiagnosticVerdict::PqcReadyAndFragmentResilient => format!(
                "{h_name} was negotiated both unsegmented ({} B in {} TCP writes) and \
                 segmented at {mtu_chunk_size} B ({} B in {} TCP writes). The hybrid ClientHello \
                 overhead was {client_hello_overhead_bytes:+} B relative to the {c_name} baseline.",
                h.bytes_sent, h.write_syscalls, f.bytes_sent, f.write_syscalls
            ),
            DiagnosticVerdict::MiddleboxFragmentationSuspected => format!(
                "The unsegmented hybrid handshake negotiated {h_name} ({} B in {} TCP \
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
                "The browser-style offer ({} B sent, ML-KEM share included) completed with \
                 {c_name}, so a hybrid-sized ClientHello crosses the path; the {h_name}-only \
                 offer failed ({}). The server does not negotiate {h_name}.",
                b.bytes_sent,
                failure(h)
            ),
            DiagnosticVerdict::LargeClientHelloBlocked => format!(
                "The {c_name} baseline succeeded ({} B sent), but both offers carrying the \
                 ML-KEM share failed without a TLS alert (hybrid-only after {} B: {}; \
                 browser-style after {} B: {}). This is consistent with a path element that \
                 drops or stalls large ClientHello messages, not with server-side rejection.",
                c.bytes_sent,
                h.bytes_sent,
                failure(h),
                b.bytes_sent,
                failure(b)
            ),
            DiagnosticVerdict::EndpointUnreachableOrTlsError => format!(
                "The {c_name} baseline failed ({}) and no other handshake succeeded.",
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
            schema_version: REPORT_SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            target_host,
            target_addr,
            hybrid_group,
            mtu_chunk_size,
            max_tls_record_size: None,
            runs: 1,
            verdict_consistent: true,
            run_verdicts: vec![verdict],
            baseline_classic,
            hybrid_pqc_full,
            hybrid_pqc_fragmented,
            browser_like_fallback,
            client_hello_overhead_bytes,
            server_hello_overhead_bytes,
            verdict,
            verdict_summary,
            sweep: None,
            resumption: None,
        }
    }

    /// Process exit code for the report, escalating a healthy (`0`) verdict
    /// to `2` when `--test-resumption` observed blocked or downgraded PSK
    /// resumption.
    pub fn exit_code(&self) -> u8 {
        let base = self.verdict.exit_code();
        if base == 0
            && self
                .resumption
                .as_ref()
                .is_some_and(|r| r.verdict.is_degraded())
        {
            2
        } else {
            base
        }
    }

    /// Combines one or more repeated matrix runs, enforcing unanimous
    /// verdict consensus.
    ///
    /// # Errors
    ///
    /// Returns [`MlmtuError::InvalidRepeatCount`] if `runs` is empty.
    pub fn combine_runs(mut runs: Vec<Self>) -> Result<Self, MlmtuError> {
        let run_verdicts: Vec<DiagnosticVerdict> = runs.iter().map(|r| r.verdict).collect();
        let Some(mut final_report) = runs.pop() else {
            return Err(MlmtuError::InvalidRepeatCount);
        };
        let consistent = run_verdicts
            .first()
            .is_some_and(|first| run_verdicts.iter().all(|v| v == first));

        final_report.runs = run_verdicts.len();
        final_report.verdict_consistent = consistent;
        final_report.run_verdicts = run_verdicts;

        if !consistent {
            final_report.verdict = DiagnosticVerdict::Inconclusive;
            final_report.verdict_summary = format!(
                "Verdicts disagreed across {} runs ({:?}); transient packet loss, rate limiting, \
                 or unstable path behaviour suspected.",
                final_report.runs, final_report.run_verdicts
            );
        }
        Ok(final_report)
    }

    /// Renders the matrix as a text table followed by the verdict block and
    /// optional sweep threshold table.
    ///
    /// Columns: test, offered groups, PASS/FAIL, negotiated group,
    /// `ClientHello` record bytes, total bytes sent, TCP write calls
    /// (`TCP_NODELAY` enabled), handshake latency in milliseconds, failure
    /// kind, and failure reason.
    pub fn render_table(&self) -> String {
        let mut table = Table::new();
        table
            .load_preset(UTF8_FULL_CONDENSED)
            .set_content_arrangement(ContentArrangement::Dynamic)
            .set_width(180)
            .set_header(vec![
                "Test",
                "Offered Groups",
                "Status",
                "Negotiated Group",
                "CH / SH (B)",
                "TX / RX (B)",
                "TCP Writes",
                "TTFB (ms)",
                "Latency (ms)",
                "Failure Kind",
            ]);

        let fragmented_label = format!("Hybrid PQC ({} B)", self.mtu_chunk_size);
        let rows: [(&str, &HandshakeTelemetry); 4] = [
            ("Classic baseline", &self.baseline_classic),
            ("Hybrid PQC (full)", &self.hybrid_pqc_full),
            (&fragmented_label, &self.hybrid_pqc_fragmented),
            ("Browser-style (full)", &self.browser_like_fallback),
        ];
        for (label, t) in rows {
            let ch = match (t.client_hello_bytes, t.client_hello_records) {
                (Some(b), Some(r)) if r > 1 => format!("{b} ({r}r)"),
                (Some(b), _) => b.to_string(),
                (None, _) => "-".into(),
            };
            let sh = t
                .server_hello_bytes
                .map_or_else(|| "-".into(), |b| b.to_string());
            let negotiated_col = match (&t.negotiated_kx_group, t.hello_retry_request) {
                (Some(g), true) => format!("{g} (HRR)"),
                (Some(g), false) => g.clone(),
                (None, true) => "- (HRR)".into(),
                (None, false) => "-".into(),
            };
            table.add_row(vec![
                label.to_string(),
                t.profile_requested.offered_groups().to_string(),
                if t.succeeded { "PASS" } else { "FAIL" }.to_string(),
                negotiated_col,
                format!("{ch} / {sh}"),
                format!("{} / {}", t.bytes_sent, t.bytes_received),
                t.write_syscalls.to_string(),
                t.time_to_first_server_byte_us
                    .map_or_else(|| "-".into(), |us| format!("{:.2}", us as f64 / 1000.0)),
                format!("{:.2}", t.handshake_duration_us as f64 / 1000.0),
                t.failure_kind
                    .as_ref()
                    .map_or_else(|| "-".into(), ToString::to_string),
            ]);
        }

        let runs_suffix = if self.runs > 1 {
            let state = if self.verdict_consistent {
                "consistent"
            } else {
                "inconsistent"
            };
            format!(" | runs {} ({state})", self.runs)
        } else {
            String::new()
        };

        let tls_record_suffix = self
            .max_tls_record_size
            .map_or_else(String::new, |sz| format!(" | TLS record cap {sz} B"));

        let server_overhead = if self.server_hello_overhead_bytes != 0 {
            format!(
                " | ServerHello overhead: {:+} B",
                self.server_hello_overhead_bytes
            )
        } else {
            String::new()
        };

        let cert_line = [
            &self.hybrid_pqc_full,
            &self.baseline_classic,
            &self.browser_like_fallback,
        ]
        .into_iter()
        .find_map(
            |p| match (p.server_cert_chain_len, p.server_cert_chain_bytes) {
                (Some(n), Some(b)) => Some(format!("Server cert chain: {n} certs ({b} B DER)")),
                _ => None,
            },
        );
        let any_hrr = [
            &self.baseline_classic,
            &self.hybrid_pqc_full,
            &self.hybrid_pqc_fragmented,
            &self.browser_like_fallback,
        ]
        .into_iter()
        .any(|p| p.hello_retry_request);
        let alpn_note = [
            &self.hybrid_pqc_full,
            &self.baseline_classic,
            &self.browser_like_fallback,
        ]
        .into_iter()
        .find_map(|p| p.negotiated_alpn.as_ref())
        .map(|a| format!("ALPN: {a}"));
        let mut meta_parts = Vec::new();
        if let Some(c) = cert_line {
            meta_parts.push(c);
        }
        if let Some(a) = alpn_note {
            meta_parts.push(a);
        }
        if any_hrr {
            meta_parts.push("HelloRetryRequest observed".to_string());
        }
        let extra_meta = if meta_parts.is_empty() {
            String::new()
        } else {
            format!("{}\n", meta_parts.join(" | "))
        };

        let mut out = format!(
            "mlmtu v{} | target {} ({}) | group {} | segmentation cap {} B{tls_record_suffix}{runs_suffix}\n{table}\n\
             ClientHello overhead (hybrid - classic): {:+} B{server_overhead}\n\
             {extra_meta}Verdict: {}\n{}\n",
            self.tool_version,
            self.target_host,
            self.target_addr,
            self.hybrid_group,
            self.mtu_chunk_size,
            self.client_hello_overhead_bytes,
            self.verdict,
            self.verdict_summary
        );

        if let Some(sweep) = &self.sweep {
            let mut sweep_table = Table::new();
            sweep_table
                .load_preset(UTF8_FULL_CONDENSED)
                .set_content_arrangement(ContentArrangement::Dynamic)
                .set_width(120)
                .set_header(vec![
                    "Chunk (B)",
                    "Status",
                    "TCP Writes",
                    "Latency (ms)",
                    "Failure Kind",
                ]);
            for step in &sweep.steps {
                let t = &step.telemetry;
                sweep_table.add_row(vec![
                    step.chunk_size.to_string(),
                    if t.succeeded { "PASS" } else { "FAIL" }.to_string(),
                    t.write_syscalls.to_string(),
                    format!("{:.2}", t.handshake_duration_us as f64 / 1000.0),
                    t.failure_kind
                        .as_ref()
                        .map_or_else(|| "-".into(), ToString::to_string),
                ]);
            }
            let threshold = match (sweep.min_passing_chunk_bytes, sweep.max_failing_chunk_bytes) {
                (Some(pass), Some(fail)) => {
                    format!("Breaking threshold: passes at >= {pass} B, fails at <= {fail} B")
                }
                (Some(pass), None) => format!("Resilient down to {pass} B (no failures observed)"),
                (None, Some(fail)) => {
                    format!("All swept chunk sizes failed (largest failing: {fail} B)")
                }
                (None, None) => "No sweep probes executed".to_string(),
            };
            out.push_str(&format!(
                "\nChunk-size sweep:\n{sweep_table}\n{threshold}\n"
            ));
        }

        if let Some(res) = &self.resumption {
            let init_ch = res
                .initial
                .client_hello_bytes
                .map_or_else(|| "-".into(), |b| format!("{b} B"));
            let res_ch = res
                .resumed_client_hello_bytes
                .map_or_else(|| "-".into(), |b| format!("{b} B"));
            out.push_str(&format!(
                "\nTLS 1.3 PSK resumption: {} | ticket={} | CH {} -> {} | kind={} | group={}\n{}\n",
                res.verdict,
                if res.ticket_received { "yes" } else { "no" },
                init_ch,
                res_ch,
                res.handshake_kind.as_deref().unwrap_or("-"),
                res.negotiated_kx_group.as_deref().unwrap_or("-"),
                res.summary
            ));
        }

        out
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

    const HYBRID_GROUP: &str = "X25519MLKEM768";
    const CLASSIC_GROUP: &str = "X25519";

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
            negotiated_alpn: None,
            handshake_kind: Some("Full".into()),
            handshake_duration_us: 1500,
            bytes_sent: 1500,
            client_hello_bytes: Some(1427),
            client_hello_records: Some(1),
            bytes_received: 2800,
            server_hello_bytes: Some(1215),
            hello_retry_request: false,
            server_cert_chain_len: None,
            server_cert_chain_bytes: None,
            write_syscalls: 2,
            read_syscalls: 3,
            time_to_first_server_byte_us: Some(400),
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
    fn combine_runs_enforces_consensus() -> anyhow::Result<()> {
        let pass = ProbeMatrixReport::from_probes(
            "example.test".into(),
            "127.0.0.1:443".into(),
            512,
            [
                telemetry(ClassicX25519, Ok(CLASSIC_GROUP)),
                telemetry(HybridX25519MlKem768, Ok(HYBRID_GROUP)),
                telemetry(HybridX25519MlKem768, Ok(HYBRID_GROUP)),
                telemetry(BrowserLikeHybridWithFallback, Ok(HYBRID_GROUP)),
            ],
        );
        let flaky = ProbeMatrixReport::from_probes(
            "example.test".into(),
            "127.0.0.1:443".into(),
            512,
            [
                telemetry(ClassicX25519, Ok(CLASSIC_GROUP)),
                telemetry(HybridX25519MlKem768, Ok(HYBRID_GROUP)),
                telemetry(HybridX25519MlKem768, Err(FailureKind::Timeout)),
                telemetry(BrowserLikeHybridWithFallback, Ok(HYBRID_GROUP)),
            ],
        );

        let unanimous = ProbeMatrixReport::combine_runs(vec![pass.clone(), pass.clone()])?;
        assert!(unanimous.verdict_consistent);
        assert_eq!(unanimous.runs, 2);
        assert_eq!(unanimous.verdict, PqcReadyAndFragmentResilient);

        let disagreed = ProbeMatrixReport::combine_runs(vec![pass, flaky])?;
        assert!(!disagreed.verdict_consistent);
        assert_eq!(disagreed.runs, 2);
        assert_eq!(disagreed.verdict, Inconclusive);
        assert_eq!(disagreed.verdict.exit_code(), 1);
        assert!(disagreed.render_table().contains("runs 2 (inconsistent)"));

        assert!(matches!(
            ProbeMatrixReport::combine_runs(vec![]),
            Err(MlmtuError::InvalidRepeatCount)
        ));
        Ok(())
    }

    #[test]
    fn overhead_saturates_and_renders() -> anyhow::Result<()> {
        let mut classic = telemetry(ClassicX25519, Ok(CLASSIC_GROUP));
        classic.client_hello_bytes = Some(u64::MAX);
        let mut hybrid = telemetry(HybridX25519MlKem768, Ok(HYBRID_GROUP));
        hybrid.client_hello_bytes = Some(0);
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
            "CH / SH (B)",
            "TCP Writes",
            "TTFB (ms)",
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
        assert_eq!(json["runs"], 1);
        assert_eq!(json["verdict_consistent"], true);
        Ok(())
    }

    fn matrix(addr: SocketAddr, delay: Option<Duration>) -> ProbeMatrixConfig {
        ProbeMatrixConfig {
            target_host: "localhost".into(),
            target_addr: addr.to_string(),
            group: HybridGroup::X25519MlKem768,
            mtu_chunk_size: 256,
            max_tls_record_size: None,
            inter_chunk_delay: delay,
            timeout: Duration::from_secs(5),
            allow_invalid_certs: true,
            extra_root_certs: Vec::new(),
            alpn_protocols: Vec::new(),
            test_resumption: false,
            repeat: 1,
            sweep: false,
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
        let mut cfg = matrix(addr, None);
        cfg.repeat = 2;
        cfg.sweep = true;
        let r = run_probe_matrix(cfg).await?;
        assert_eq!(r.verdict, PqcReadyAndFragmentResilient);
        assert_eq!(r.runs, 2);
        assert!(r.verdict_consistent);
        assert_eq!(r.client_hello_overhead_bytes, 1184);
        assert!(r.hybrid_pqc_fragmented.write_syscalls > r.hybrid_pqc_full.write_syscalls);
        assert_eq!(
            r.browser_like_fallback.negotiated_kx_group.as_deref(),
            Some(HYBRID_GROUP)
        );
        let sweep = r.sweep.as_ref().expect("sweep report expected");
        assert_eq!(sweep.min_passing_chunk_bytes, Some(128));
        assert_eq!(sweep.max_failing_chunk_bytes, None);
        assert!(r.render_table().contains("Resilient down to 128 B"));
        Ok(())
    }

    #[tokio::test]
    async fn verdict_classic_only_against_classic_server() -> anyhow::Result<()> {
        let addr = spawn_tls_server(ClassicX25519.crypto_provider()).await?;
        let mut cfg = matrix(addr, None);
        cfg.sweep = true;
        let r = run_probe_matrix(cfg).await?;
        assert_eq!(r.verdict, ClassicOnlyNoPqcSupport, "{}", r.verdict_summary);
        assert_eq!(r.verdict.exit_code(), 2);
        // Exact ClientHello overhead is preserved even when hybrid fails!
        assert_eq!(r.client_hello_overhead_bytes, 1184);
        // Sweep is skipped when unsegmented hybrid failed.
        assert!(r.sweep.is_none());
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
    async fn verdict_middlebox_suspected_and_sweep_pinpoints_threshold() -> anyhow::Result<()> {
        let upstream = spawn_tls_server(aws_lc_rs::default_provider()).await?;
        let middlebox = spawn_middlebox(upstream, Policy::MaxSegments(2)).await?;
        // The delay keeps each chunk in its own read at the proxy.
        let mut cfg = matrix(middlebox, Some(Duration::from_millis(20)));
        cfg.sweep = true;
        let r = run_probe_matrix(cfg).await?;

        assert!(r.hybrid_pqc_full.succeeded, "{:?}", r.hybrid_pqc_full);
        assert!(!r.hybrid_pqc_fragmented.succeeded);
        assert!(r.hybrid_pqc_fragmented.write_syscalls > 2);
        assert_eq!(r.verdict, MiddleboxFragmentationSuspected);
        assert_eq!(r.verdict.exit_code(), 2);

        let sweep = r.sweep.as_ref().expect("sweep expected on pass->fail path");
        let (Some(pass), Some(fail)) =
            (sweep.min_passing_chunk_bytes, sweep.max_failing_chunk_bytes)
        else {
            anyhow::bail!("expected both pass and fail bounds, got {sweep:?}");
        };
        assert!(pass > fail, "pass={pass} fail={fail}");
        assert!(pass - fail <= SWEEP_TOLERANCE_BYTES);
        // For ~1,430 B ClientHello with a 2-segment limit, cutoff is ~715 B.
        assert!((680..=768).contains(&pass), "pass={pass}");
        assert!(r.render_table().contains("Breaking threshold:"));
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
    async fn invalid_matrix_configs_rejected_before_probing() {
        let addr: SocketAddr = ([127, 0, 0, 1], 9).into();

        let mut cfg = matrix(addr, None);
        cfg.mtu_chunk_size = 0;
        assert!(matches!(
            run_probe_matrix(cfg).await,
            Err(MlmtuError::InvalidChunkSize)
        ));

        let mut cfg = matrix(addr, None);
        cfg.repeat = 0;
        assert!(matches!(
            run_probe_matrix(cfg).await,
            Err(MlmtuError::InvalidRepeatCount)
        ));
    }
}
