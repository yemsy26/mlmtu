//! Historical regression diffing between two `mlmtu --json` reports
//! (`mlmtu diff <before.json> <after.json>`).
//!
//! Compares single-target TCP, QUIC, dual-protocol, or batch JSON snapshots
//! and flags any degradation in PQC readiness or segmentation threshold
//! resilience as a regression (exit code `2`) suitable for CI/CD gating.

use std::collections::BTreeMap;
use std::fmt;

use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{ContentArrangement, Table};
use serde::{Deserialize, Serialize};

use crate::batch::BatchReport;
use crate::quic::QuicMatrixReport;
use crate::report::{quic_health_rank, DualProtoReport, ProbeMatrixReport};
use crate::{MlmtuError, REPORT_SCHEMA_VERSION};

/// Any JSON report produced by `mlmtu --json` / `--format json`.
#[derive(Debug, Clone)]
pub enum AuditSnapshot {
    /// Output from `--file`.
    Batch(Box<BatchReport>),
    /// Output from `--proto both`.
    Dual(Box<DualProtoReport>),
    /// Output from `--proto tcp` (default).
    Tcp(Box<ProbeMatrixReport>),
    /// Output from `--proto quic`.
    Quic(Box<QuicMatrixReport>),
}

/// Classification of the transition from `before` to `after` for one target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChangeStatus {
    /// PQC readiness or segmentation resilience degraded.
    Regression,
    /// PQC readiness or segmentation resilience improved.
    Improvement,
    /// No meaningful change in verdict or sweep threshold.
    Unchanged,
    /// Target exists only in the `after` snapshot.
    Added,
    /// Target existed in `before` but is absent from `after`.
    Removed,
}

impl fmt::Display for ChangeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Comparison entry for a single `(target, protocol)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetDiff {
    /// Target identifier (`host` or `host:port`).
    pub target: String,
    /// Transport protocol (`"tcp"` or `"quic"`).
    pub protocol: String,
    /// Change classification.
    pub status: ChangeStatus,
    /// Verdict recorded in the `before` snapshot, if present.
    pub before_verdict: Option<String>,
    /// Verdict recorded in the `after` snapshot, if present.
    pub after_verdict: Option<String>,
    /// Minimum passing TCP chunk size in `before`, when `--sweep` was run.
    pub before_min_passing_chunk: Option<usize>,
    /// Minimum passing TCP chunk size in `after`, when `--sweep` was run.
    pub after_min_passing_chunk: Option<usize>,
    /// Concise human-readable explanation of the delta.
    pub detail: String,
}

/// Aggregated regression diff across two snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    /// Explicit JSON schema version (`1` since `v0.5.0`; `0` on legacy
    /// snapshots that omit the field).
    #[serde(default)]
    pub schema_version: u32,
    /// `mlmtu` crate version.
    pub tool_version: String,
    /// Path or label of the baseline (`before`) report.
    pub before_source: String,
    /// Path or label of the candidate (`after`) report.
    pub after_source: String,
    /// Number of detected regressions.
    pub regressions: usize,
    /// Number of detected improvements.
    pub improvements: usize,
    /// Number of unchanged entries.
    pub unchanged: usize,
    /// Number of targets added in `after`.
    pub added: usize,
    /// Number of targets removed in `after`.
    pub removed: usize,
    /// Per-target comparison entries.
    pub changes: Vec<TargetDiff>,
}

impl DiffReport {
    /// Process exit code for `mlmtu diff`: `2` if any regression was
    /// detected, `0` otherwise.
    pub fn exit_code(&self) -> u8 {
        if self.regressions > 0 {
            2
        } else {
            0
        }
    }

    /// Renders the diff as a `comfy-table` summary.
    pub fn render_table(&self) -> String {
        let mut table = Table::new();
        table
            .load_preset(UTF8_FULL_CONDENSED)
            .set_content_arrangement(ContentArrangement::Dynamic)
            .set_width(175)
            .set_header(vec![
                "Target", "Proto", "Status", "Before", "After", "Detail",
            ]);

        for c in &self.changes {
            table.add_row(vec![
                c.target.clone(),
                c.protocol.clone(),
                c.status.to_string(),
                c.before_verdict.clone().unwrap_or_else(|| "-".into()),
                c.after_verdict.clone().unwrap_or_else(|| "-".into()),
                c.detail.clone(),
            ]);
        }

        format!(
            "mlmtu v{} | diff {} -> {}\n{table}\n\
             Summary: {} regressions, {} improvements, {} unchanged, {} added, {} removed\n",
            self.tool_version,
            self.before_source,
            self.after_source,
            self.regressions,
            self.improvements,
            self.unchanged,
            self.added,
            self.removed
        )
    }
}

/// Normalized comparable record extracted from any [`AuditSnapshot`].
#[derive(Debug, Clone)]
struct NormalizedRecord {
    verdict: String,
    rank: u8,
    min_passing_chunk: Option<usize>,
}

fn extract_records(snapshot: &AuditSnapshot) -> BTreeMap<(String, String), NormalizedRecord> {
    let mut map = BTreeMap::new();
    match snapshot {
        AuditSnapshot::Tcp(r) => {
            map.insert(
                (r.target_host.clone(), "tcp".into()),
                NormalizedRecord {
                    verdict: r.verdict.to_string(),
                    rank: r.verdict.health_rank(),
                    min_passing_chunk: r.sweep.as_ref().and_then(|s| s.min_passing_chunk_bytes),
                },
            );
        }
        AuditSnapshot::Quic(r) => {
            map.insert(
                (r.target_host.clone(), "quic".into()),
                NormalizedRecord {
                    verdict: r.verdict.to_string(),
                    rank: quic_health_rank(r.verdict),
                    min_passing_chunk: None,
                },
            );
        }
        AuditSnapshot::Dual(r) => {
            map.insert(
                (r.target_host.clone(), "tcp".into()),
                NormalizedRecord {
                    verdict: r.tcp.verdict.to_string(),
                    rank: r.tcp.verdict.health_rank(),
                    min_passing_chunk: r.tcp.sweep.as_ref().and_then(|s| s.min_passing_chunk_bytes),
                },
            );
            map.insert(
                (r.target_host.clone(), "quic".into()),
                NormalizedRecord {
                    verdict: r.quic.verdict.to_string(),
                    rank: quic_health_rank(r.quic.verdict),
                    min_passing_chunk: None,
                },
            );
        }
        AuditSnapshot::Batch(b) => {
            let mut host_port_counts: BTreeMap<(&str, u16), usize> = BTreeMap::new();
            for e in &b.entries {
                *host_port_counts
                    .entry((e.target_host.as_str(), e.port))
                    .or_insert(0) += 1;
            }
            for e in &b.entries {
                let duplicate = host_port_counts
                    .get(&(e.target_host.as_str(), e.port))
                    .copied()
                    .unwrap_or(0)
                    > 1;
                let key_host = if duplicate {
                    format!(
                        "{}:{} ({})",
                        e.target_host,
                        e.port,
                        e.target_addr.as_deref().unwrap_or("unresolved")
                    )
                } else {
                    format!("{}:{}", e.target_host, e.port)
                };
                if let Some(tcp) = &e.tcp {
                    map.insert(
                        (key_host.clone(), "tcp".into()),
                        NormalizedRecord {
                            verdict: tcp.verdict.to_string(),
                            rank: tcp.verdict.health_rank(),
                            min_passing_chunk: tcp
                                .sweep
                                .as_ref()
                                .and_then(|s| s.min_passing_chunk_bytes),
                        },
                    );
                }
                if let Some(quic) = &e.quic {
                    map.insert(
                        (key_host.clone(), "quic".into()),
                        NormalizedRecord {
                            verdict: quic.verdict.to_string(),
                            rank: quic_health_rank(quic.verdict),
                            min_passing_chunk: None,
                        },
                    );
                }
                if e.tcp.is_none() && e.quic.is_none() {
                    map.insert(
                        (key_host, "error".into()),
                        NormalizedRecord {
                            verdict: e.error.clone().unwrap_or_else(|| "TargetError".to_string()),
                            rank: 0,
                            min_passing_chunk: None,
                        },
                    );
                }
            }
        }
    }
    map
}

/// Parses a JSON string into an [`AuditSnapshot`].
///
/// Deserializes directly into concrete report types (avoiding serde's
/// untagged intermediate buffering, which does not support `u128` durations).
///
/// # Errors
///
/// Returns [`MlmtuError::ReportParse`] if the JSON does not match any
/// supported `mlmtu` report format.
pub fn parse_snapshot_json(json: &str) -> Result<AuditSnapshot, MlmtuError> {
    if let Ok(b) = serde_json::from_str::<BatchReport>(json) {
        return Ok(AuditSnapshot::Batch(Box::new(b)));
    }
    if let Ok(d) = serde_json::from_str::<DualProtoReport>(json) {
        return Ok(AuditSnapshot::Dual(Box::new(d)));
    }
    if let Ok(t) = serde_json::from_str::<ProbeMatrixReport>(json) {
        return Ok(AuditSnapshot::Tcp(Box::new(t)));
    }
    if let Ok(q) = serde_json::from_str::<QuicMatrixReport>(json) {
        return Ok(AuditSnapshot::Quic(Box::new(q)));
    }
    Err(MlmtuError::ReportParse(
        "JSON does not match a BatchReport, DualProtoReport, ProbeMatrixReport, or QuicMatrixReport"
            .into(),
    ))
}

/// Compares two parsed [`AuditSnapshot`]s and builds a [`DiffReport`].
pub fn diff_snapshots(
    before_source: String,
    before: &AuditSnapshot,
    after_source: String,
    after: &AuditSnapshot,
) -> DiffReport {
    let before_map = extract_records(before);
    let after_map = extract_records(after);

    let mut keys: Vec<(String, String)> =
        before_map.keys().chain(after_map.keys()).cloned().collect();
    keys.sort();
    keys.dedup();

    let mut changes = Vec::with_capacity(keys.len());
    let (mut regressions, mut improvements, mut unchanged, mut added, mut removed) =
        (0, 0, 0, 0, 0);

    for (target, protocol) in keys {
        match (
            before_map.get(&(target.clone(), protocol.clone())),
            after_map.get(&(target.clone(), protocol.clone())),
        ) {
            (Some(b), Some(a)) => {
                let (status, detail) = if a.rank < b.rank {
                    (
                        ChangeStatus::Regression,
                        format!("verdict degraded: {} -> {}", b.verdict, a.verdict),
                    )
                } else if a.rank > b.rank {
                    (
                        ChangeStatus::Improvement,
                        format!("verdict improved: {} -> {}", b.verdict, a.verdict),
                    )
                } else {
                    match (b.min_passing_chunk, a.min_passing_chunk) {
                        (Some(b_min), Some(a_min)) if a_min > b_min => (
                            ChangeStatus::Regression,
                            format!(
                                "segmentation tolerance worsened: min passing chunk {b_min} B -> {a_min} B"
                            ),
                        ),
                        (Some(b_min), Some(a_min)) if a_min < b_min => (
                            ChangeStatus::Improvement,
                            format!(
                                "segmentation tolerance improved: min passing chunk {b_min} B -> {a_min} B"
                            ),
                        ),
                        _ => (
                            ChangeStatus::Unchanged,
                            format!("verdict stable ({})", a.verdict),
                        ),
                    }
                };
                match status {
                    ChangeStatus::Regression => regressions += 1,
                    ChangeStatus::Improvement => improvements += 1,
                    ChangeStatus::Unchanged => unchanged += 1,
                    ChangeStatus::Added | ChangeStatus::Removed => {}
                }
                changes.push(TargetDiff {
                    target,
                    protocol,
                    status,
                    before_verdict: Some(b.verdict.clone()),
                    after_verdict: Some(a.verdict.clone()),
                    before_min_passing_chunk: b.min_passing_chunk,
                    after_min_passing_chunk: a.min_passing_chunk,
                    detail,
                });
            }
            (None, Some(a)) => {
                added += 1;
                changes.push(TargetDiff {
                    target,
                    protocol,
                    status: ChangeStatus::Added,
                    before_verdict: None,
                    after_verdict: Some(a.verdict.clone()),
                    before_min_passing_chunk: None,
                    after_min_passing_chunk: a.min_passing_chunk,
                    detail: format!("target added ({})", a.verdict),
                });
            }
            (Some(b), None) => {
                removed += 1;
                changes.push(TargetDiff {
                    target,
                    protocol,
                    status: ChangeStatus::Removed,
                    before_verdict: Some(b.verdict.clone()),
                    after_verdict: None,
                    before_min_passing_chunk: b.min_passing_chunk,
                    after_min_passing_chunk: None,
                    detail: format!("target removed (was {})", b.verdict),
                });
            }
            (None, None) => {}
        }
    }

    DiffReport {
        schema_version: REPORT_SCHEMA_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        before_source,
        after_source,
        regressions,
        improvements,
        unchanged,
        added,
        removed,
        changes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{DiagnosticVerdict, SweepReport};
    use crate::tls::{FailureKind, HandshakeTelemetry, KeyExchangeProfile};

    fn dummy_tcp(
        host: &str,
        verdict_ok: bool,
        blocked: bool,
        min_chunk: Option<usize>,
    ) -> ProbeMatrixReport {
        let mk = |profile, ok, kind: Option<FailureKind>| HandshakeTelemetry {
            profile_requested: profile,
            succeeded: ok,
            negotiated_kx_group: ok.then(|| profile.iana_name().to_string()),
            negotiated_cipher_suite: None,
            protocol_version: None,
            negotiated_alpn: None,
            handshake_kind: ok.then(|| "Full".into()),
            handshake_duration_us: 1000,
            bytes_sent: 1500,
            client_hello_bytes: Some(1420),
            client_hello_records: Some(1),
            bytes_received: 2800,
            server_hello_bytes: Some(1210),
            hello_retry_request: false,
            server_cert_chain_len: None,
            server_cert_chain_bytes: None,
            write_syscalls: 3,
            read_syscalls: 2,
            time_to_first_server_byte_us: Some(500),
            failure_reason: kind.as_ref().map(|_| "fail".into()),
            failure_kind: kind,
        };
        let mut r = if verdict_ok {
            ProbeMatrixReport::from_probes(
                host.into(),
                "127.0.0.1:443".into(),
                512,
                [
                    mk(KeyExchangeProfile::ClassicX25519, true, None),
                    mk(KeyExchangeProfile::HybridX25519MlKem768, true, None),
                    mk(KeyExchangeProfile::HybridX25519MlKem768, true, None),
                    mk(
                        KeyExchangeProfile::BrowserLikeHybridWithFallback,
                        true,
                        None,
                    ),
                ],
            )
        } else if blocked {
            ProbeMatrixReport::from_probes(
                host.into(),
                "127.0.0.1:443".into(),
                512,
                [
                    mk(KeyExchangeProfile::ClassicX25519, true, None),
                    mk(
                        KeyExchangeProfile::HybridX25519MlKem768,
                        false,
                        Some(FailureKind::PeerReset),
                    ),
                    mk(
                        KeyExchangeProfile::HybridX25519MlKem768,
                        false,
                        Some(FailureKind::PeerReset),
                    ),
                    mk(
                        KeyExchangeProfile::BrowserLikeHybridWithFallback,
                        false,
                        Some(FailureKind::PeerReset),
                    ),
                ],
            )
        } else {
            let mut browser = mk(
                KeyExchangeProfile::BrowserLikeHybridWithFallback,
                true,
                None,
            );
            browser.negotiated_kx_group = Some("X25519".into());
            ProbeMatrixReport::from_probes(
                host.into(),
                "127.0.0.1:443".into(),
                512,
                [
                    mk(KeyExchangeProfile::ClassicX25519, true, None),
                    mk(
                        KeyExchangeProfile::HybridX25519MlKem768,
                        false,
                        Some(FailureKind::TlsAlert {
                            alert: "HandshakeFailure".into(),
                        }),
                    ),
                    mk(
                        KeyExchangeProfile::HybridX25519MlKem768,
                        false,
                        Some(FailureKind::TlsAlert {
                            alert: "HandshakeFailure".into(),
                        }),
                    ),
                    browser,
                ],
            )
        };
        if let Some(m) = min_chunk {
            r.sweep = Some(SweepReport {
                steps: vec![],
                min_passing_chunk_bytes: Some(m),
                max_failing_chunk_bytes: None,
            });
        }
        r
    }

    #[test]
    fn detects_verdict_regression_and_improvement() -> anyhow::Result<()> {
        let before = parse_snapshot_json(&serde_json::to_string(&dummy_tcp(
            "api.example.com",
            true,
            false,
            None,
        ))?)?;
        let after = parse_snapshot_json(&serde_json::to_string(&dummy_tcp(
            "api.example.com",
            false,
            true,
            None,
        ))?)?;

        let diff = diff_snapshots("before.json".into(), &before, "after.json".into(), &after);
        assert_eq!(diff.regressions, 1);
        assert_eq!(diff.exit_code(), 2);
        assert_eq!(diff.changes[0].status, ChangeStatus::Regression);
        assert_eq!(
            diff.changes[0].after_verdict.as_deref(),
            Some("LargeClientHelloBlocked")
        );
        assert!(diff.render_table().contains("1 regressions"));

        let rev = diff_snapshots("after.json".into(), &after, "before.json".into(), &before);
        assert_eq!(rev.regressions, 0);
        assert_eq!(rev.improvements, 1);
        assert_eq!(rev.exit_code(), 0);
        Ok(())
    }

    #[test]
    fn detects_sweep_threshold_regression_even_when_verdict_unchanged() -> anyhow::Result<()> {
        let before = parse_snapshot_json(&serde_json::to_string(&dummy_tcp(
            "edge.example.com",
            true,
            false,
            Some(128),
        ))?)?;
        let after = parse_snapshot_json(&serde_json::to_string(&dummy_tcp(
            "edge.example.com",
            true,
            false,
            Some(768),
        ))?)?;

        let diff = diff_snapshots("b.json".into(), &before, "a.json".into(), &after);
        assert_eq!(diff.regressions, 1);
        assert_eq!(diff.exit_code(), 2);
        assert!(diff.changes[0].detail.contains("128 B -> 768 B"));
        assert_eq!(
            DiagnosticVerdict::PqcReadyAndFragmentResilient.health_rank(),
            4
        );
        Ok(())
    }

    #[test]
    fn diff_disambiguates_multi_ip_batch_entries() -> anyhow::Result<()> {
        use crate::batch::{BatchEntry, BatchReport, ProtoMode};
        use crate::tls::HybridGroup;

        let mk_entry = |addr: &str, ok: bool, blocked: bool| BatchEntry {
            target_host: "vip.example.com".into(),
            port: 443,
            target_addr: Some(addr.into()),
            tcp: Some(dummy_tcp("vip.example.com", ok, blocked, None)),
            quic: None,
            error: None,
        };
        let before = BatchReport {
            schema_version: REPORT_SCHEMA_VERSION,
            tool_version: "0.4.0".into(),
            proto: ProtoMode::Tcp,
            hybrid_group: HybridGroup::X25519MlKem768,
            concurrency: 2,
            total_targets: 2,
            entries: vec![
                mk_entry("198.51.100.1:443", true, false),
                mk_entry("198.51.100.2:443", true, false),
            ],
        };
        let after = BatchReport {
            entries: vec![
                mk_entry("198.51.100.1:443", true, false),
                mk_entry("198.51.100.2:443", false, true),
            ],
            ..before.clone()
        };

        let b_snap = parse_snapshot_json(&serde_json::to_string(&before)?)?;
        let a_snap = parse_snapshot_json(&serde_json::to_string(&after)?)?;
        let diff = diff_snapshots("before.json".into(), &b_snap, "after.json".into(), &a_snap);
        assert_eq!(diff.changes.len(), 2);
        assert_eq!(diff.regressions, 1);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.exit_code(), 2);
        assert!(
            diff.changes
                .iter()
                .any(|c| c.target.contains("198.51.100.2:443")
                    && c.status == ChangeStatus::Regression)
        );
        Ok(())
    }
}
