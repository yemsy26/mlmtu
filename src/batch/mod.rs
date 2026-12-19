//! Concurrent batch auditing over target lists (`--file` + `--concurrency`).
//!
//! Uses a bounded [`tokio::sync::Semaphore`] so large target lists do not
//! exhaust OS file descriptors or distort handshake latency measurements,
//! while preserving the input target order in [`BatchReport`].

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{ContentArrangement, Table};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::net::{resolve_target, IpFamily};
use crate::quic::{run_quic_matrix, QuicMatrixConfig, QuicMatrixReport, MIN_QUIC_INITIAL_MTU};
use crate::report::{run_probe_matrix, ProbeMatrixConfig, ProbeMatrixReport};
use crate::tls::HybridGroup;
use crate::MlmtuError;

/// Transport protocol mode selected for auditing (`--proto`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtoMode {
    /// TLS 1.3 over TCP with write segmentation (default).
    #[default]
    Tcp,
    /// QUIC / HTTP/3 over UDP.
    Quic,
    /// Run both TCP and QUIC matrices against the same resolved IP.
    Both,
}

/// One parsed entry from a `--file` target list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetSpec {
    /// Hostname (SNI) or IP literal.
    pub host: String,
    /// Target TCP/UDP port.
    pub port: u16,
}

/// Parses a newline-delimited target list (`host`, `host:port`,
/// `[ipv6]:port`, or bare IPv6 literal), ignoring blank lines and `#`
/// comments.
///
/// # Errors
///
/// Returns [`MlmtuError::ReportParse`] if a line contains an invalid port
/// or malformed bracketed IPv6 literal.
pub fn parse_target_list(input: &str, default_port: u16) -> Result<Vec<TargetSpec>, MlmtuError> {
    let mut specs = Vec::new();
    for (idx, raw_line) in input.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let spec = parse_single_target(line, default_port).map_err(|msg| {
            MlmtuError::ReportParse(format!("line {} ({line:?}): {msg}", idx + 1))
        })?;
        specs.push(spec);
    }
    Ok(specs)
}

fn parse_single_target(line: &str, default_port: u16) -> Result<TargetSpec, String> {
    if let Some(rest) = line.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err("missing closing ']' in IPv6 target".into());
        };
        if host.is_empty() {
            return Err("empty IPv6 host".into());
        }
        let port = if after.is_empty() {
            default_port
        } else if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port {port_str:?}"))?
        } else {
            return Err(format!("unexpected trailing characters {after:?}"));
        };
        return Ok(TargetSpec {
            host: host.to_string(),
            port,
        });
    }

    // Bare IPv6 address literal without brackets (e.g. `::1`).
    if IpAddr::from_str(line).is_ok() {
        return Ok(TargetSpec {
            host: line.to_string(),
            port: default_port,
        });
    }

    if let Some((host, port_str)) = line.rsplit_once(':') {
        if host.is_empty() {
            return Err("empty hostname".into());
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port {port_str:?}"))?;
        return Ok(TargetSpec {
            host: host.to_string(),
            port,
        });
    }

    Ok(TargetSpec {
        host: line.to_string(),
        port: default_port,
    })
}

/// Configuration for [`run_batch_audit`].
#[derive(Debug, Clone)]
pub struct BatchConfig {
    /// Targets to audit, in output order.
    pub targets: Vec<TargetSpec>,
    /// Protocol(s) to probe per target.
    pub proto: ProtoMode,
    /// IP address family filter (`Any`, `V4`, `V6`).
    pub family: IpFamily,
    /// Hybrid PQC group family to evaluate.
    pub group: HybridGroup,
    /// TCP write cap for segmented probes (`> 0`).
    pub mtu_chunk_size: usize,
    /// Initial QUIC IP MTU (`>= 1228`).
    pub quic_initial_mtu: u16,
    /// Optional inter-chunk pause on TCP segmented probes.
    pub inter_chunk_delay: Option<Duration>,
    /// Per-probe timeout.
    pub timeout: Duration,
    /// Skip X.509 validation (lab only).
    pub allow_invalid_certs: bool,
    /// TCP matrix repetitions (`>= 1`).
    pub repeat: usize,
    /// Enable TCP chunk-size threshold sweep.
    pub sweep: bool,
    /// Maximum concurrent target audits (`>= 1`).
    pub concurrency: usize,
}

/// Result for a single target inside a [`BatchReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchEntry {
    /// Target hostname (SNI) or IP literal.
    pub target_host: String,
    /// Target TCP/UDP port.
    pub port: u16,
    /// Resolved socket address used for this target, if DNS succeeded.
    pub target_addr: Option<String>,
    /// TCP diagnostic report, when `proto` includes TCP and DNS succeeded.
    pub tcp: Option<ProbeMatrixReport>,
    /// QUIC diagnostic report, when `proto` includes QUIC and DNS succeeded.
    pub quic: Option<QuicMatrixReport>,
    /// Target-level error (e.g. DNS failure or config error).
    pub error: Option<String>,
}

impl BatchEntry {
    /// Returns this target's worst exit code (`1` > `2` > `0`).
    pub fn exit_code(&self) -> u8 {
        if self.error.is_some() {
            return 1;
        }
        let tcp_code = self.tcp.as_ref().map_or(0, |r| r.verdict.exit_code());
        let quic_code = self.quic.as_ref().map_or(0, |r| r.verdict.exit_code());
        if tcp_code == 1 || quic_code == 1 {
            1
        } else if tcp_code == 2 || quic_code == 2 {
            2
        } else {
            0
        }
    }
}

/// Aggregated results of a concurrent batch audit (`--file`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchReport {
    /// `mlmtu` crate version.
    pub tool_version: String,
    /// Protocol mode executed.
    pub proto: ProtoMode,
    /// Hybrid PQC group audited.
    #[serde(default)]
    pub hybrid_group: HybridGroup,
    /// Concurrency limit used.
    pub concurrency: usize,
    /// Number of targets audited.
    pub total_targets: usize,
    /// Per-target results in exact input order.
    pub entries: Vec<BatchEntry>,
}

impl BatchReport {
    /// Aggregate CLI exit code across all targets (`1` if any target
    /// errored/unreachable/inconclusive, else `2` if any target lacks PQC or
    /// shows middlebox interference, else `0`).
    pub fn exit_code(&self) -> u8 {
        let mut worst = 0_u8;
        for entry in &self.entries {
            let code = entry.exit_code();
            if code == 1 {
                return 1;
            }
            if code == 2 {
                worst = 2;
            }
        }
        worst
    }

    /// Renders a compact summary table across all targets in the batch.
    pub fn render_table(&self) -> String {
        let mut table = Table::new();
        table
            .load_preset(UTF8_FULL_CONDENSED)
            .set_content_arrangement(ContentArrangement::Dynamic)
            .set_width(175)
            .set_header(vec![
                "Target",
                "Resolved Addr",
                "TCP Verdict",
                "CH Overhead",
                "QUIC Verdict",
                "Error",
            ]);

        for entry in &self.entries {
            let target_col = format!("{}:{}", entry.target_host, entry.port);
            let addr_col = entry.target_addr.clone().unwrap_or_else(|| "-".to_string());
            let tcp_verdict = entry
                .tcp
                .as_ref()
                .map_or_else(|| "-".to_string(), |r| r.verdict.to_string());
            let ch_overhead = entry.tcp.as_ref().map_or_else(
                || "-".to_string(),
                |r| format!("{:+} B", r.client_hello_overhead_bytes),
            );
            let quic_verdict = entry
                .quic
                .as_ref()
                .map_or_else(|| "-".to_string(), |r| r.verdict.to_string());
            let err_col = entry.error.clone().unwrap_or_else(|| "-".to_string());
            table.add_row(vec![
                target_col,
                addr_col,
                tcp_verdict,
                ch_overhead,
                quic_verdict,
                err_col,
            ]);
        }

        let healthy = self.entries.iter().filter(|e| e.exit_code() == 0).count();
        let degraded = self.entries.iter().filter(|e| e.exit_code() == 2).count();
        let errors = self.entries.iter().filter(|e| e.exit_code() == 1).count();

        format!(
            "mlmtu v{} | batch audit ({} targets, group {}, concurrency {})\n{table}\n\
             Summary: {healthy} PQC-ready, {degraded} degraded/no-PQC, {errors} unreachable/error\n",
            self.tool_version, self.total_targets, self.hybrid_group, self.concurrency
        )
    }
}

/// Runs a bounded-concurrency audit across `config.targets`.
///
/// # Errors
///
/// Validates shared configuration upfront (`mtu_chunk_size > 0`,
/// `repeat >= 1`, `concurrency >= 1`, and `quic_initial_mtu >= 1228` when
/// QUIC is enabled). Individual target DNS/network errors are recorded in
/// [`BatchEntry::error`] rather than aborting the batch.
pub async fn run_batch_audit(config: BatchConfig) -> Result<BatchReport, MlmtuError> {
    if config.mtu_chunk_size == 0 && !matches!(config.proto, ProtoMode::Quic) {
        return Err(MlmtuError::InvalidChunkSize);
    }
    if config.repeat == 0 {
        return Err(MlmtuError::InvalidRepeatCount);
    }
    if config.concurrency == 0 {
        return Err(MlmtuError::InvalidConcurrency);
    }
    if matches!(config.proto, ProtoMode::Quic | ProtoMode::Both)
        && config.quic_initial_mtu < MIN_QUIC_INITIAL_MTU
    {
        return Err(MlmtuError::InvalidQuicMtu(config.quic_initial_mtu));
    }

    let total_targets = config.targets.len();
    let shared_cfg = Arc::new(config);
    let sem = Arc::new(Semaphore::new(shared_cfg.concurrency));
    let mut set = JoinSet::new();

    for (idx, spec) in shared_cfg.targets.iter().cloned().enumerate() {
        let cfg = Arc::clone(&shared_cfg);
        let sem = Arc::clone(&sem);
        set.spawn(async move {
            let _permit = match sem.acquire_owned().await {
                Ok(p) => p,
                Err(_) => {
                    return (
                        idx,
                        BatchEntry {
                            target_host: spec.host,
                            port: spec.port,
                            target_addr: None,
                            tcp: None,
                            quic: None,
                            error: Some("batch concurrency semaphore closed".into()),
                        },
                    )
                }
            };
            let entry = audit_one_target(&spec, &cfg).await;
            (idx, entry)
        });
    }

    let mut indexed = Vec::with_capacity(total_targets);
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            indexed.push(item);
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    let entries: Vec<BatchEntry> = indexed.into_iter().map(|(_, e)| e).collect();

    Ok(BatchReport {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        proto: shared_cfg.proto,
        hybrid_group: shared_cfg.group,
        concurrency: shared_cfg.concurrency,
        total_targets,
        entries,
    })
}

async fn audit_one_target(spec: &TargetSpec, cfg: &BatchConfig) -> BatchEntry {
    let resolved = match resolve_target(&spec.host, spec.port, cfg.family, cfg.timeout).await {
        Ok(addr) => addr,
        Err(e) => {
            return BatchEntry {
                target_host: spec.host.clone(),
                port: spec.port,
                target_addr: None,
                tcp: None,
                quic: None,
                error: Some(e.to_string()),
            };
        }
    };

    let mut tcp = None;
    let mut quic = None;
    let mut error = None;

    if matches!(cfg.proto, ProtoMode::Tcp | ProtoMode::Both) {
        let matrix_cfg = ProbeMatrixConfig {
            target_host: spec.host.clone(),
            target_addr: resolved.to_string(),
            group: cfg.group,
            mtu_chunk_size: cfg.mtu_chunk_size,
            inter_chunk_delay: cfg.inter_chunk_delay,
            timeout: cfg.timeout,
            allow_invalid_certs: cfg.allow_invalid_certs,
            repeat: cfg.repeat,
            sweep: cfg.sweep,
        };
        match run_probe_matrix(matrix_cfg).await {
            Ok(report) => tcp = Some(report),
            Err(e) => error = Some(e.to_string()),
        }
    }

    if error.is_none() && matches!(cfg.proto, ProtoMode::Quic | ProtoMode::Both) {
        let quic_cfg = QuicMatrixConfig {
            target_host: spec.host.clone(),
            target_addr: resolved,
            group: cfg.group,
            initial_mtu: cfg.quic_initial_mtu,
            timeout: cfg.timeout,
            allow_invalid_certs: cfg.allow_invalid_certs,
        };
        match run_quic_matrix(quic_cfg).await {
            Ok(report) => quic = Some(report),
            Err(e) => error = Some(e.to_string()),
        }
    }

    BatchEntry {
        target_host: spec.host.clone(),
        port: spec.port,
        target_addr: Some(resolved.to_string()),
        tcp,
        quic,
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::DiagnosticVerdict;
    use crate::test_support::spawn_tls_server;
    use crate::tls::KeyExchangeProfile;
    use rustls::crypto::aws_lc_rs;

    #[test]
    fn parses_hosts_ports_ipv6_and_comments() -> anyhow::Result<()> {
        let input = "\
            # leading comment\n\
            \n\
            cloudflare.com\n\
            api.example.com:8443 # inline comment\n\
            127.0.0.1:9443\n\
            [::1]:4433\n\
            ::1\n\
        ";
        let specs = parse_target_list(input, 443)?;
        assert_eq!(
            specs,
            vec![
                TargetSpec {
                    host: "cloudflare.com".into(),
                    port: 443
                },
                TargetSpec {
                    host: "api.example.com".into(),
                    port: 8443
                },
                TargetSpec {
                    host: "127.0.0.1".into(),
                    port: 9443
                },
                TargetSpec {
                    host: "::1".into(),
                    port: 4433
                },
                TargetSpec {
                    host: "::1".into(),
                    port: 443
                },
            ]
        );
        assert!(parse_target_list("badhost:notaport", 443).is_err());
        assert!(parse_target_list("[::1", 443).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn batch_audit_preserves_order_and_computes_exit_codes() -> anyhow::Result<()> {
        let pqc_addr = spawn_tls_server(aws_lc_rs::default_provider()).await?;
        let classic_addr =
            spawn_tls_server(KeyExchangeProfile::ClassicX25519.crypto_provider()).await?;

        let report = run_batch_audit(BatchConfig {
            targets: vec![
                TargetSpec {
                    host: "127.0.0.1".into(),
                    port: pqc_addr.port(),
                },
                TargetSpec {
                    host: "127.0.0.1".into(),
                    port: classic_addr.port(),
                },
            ],
            proto: ProtoMode::Tcp,
            family: IpFamily::V4,
            group: HybridGroup::X25519MlKem768,
            mtu_chunk_size: 256,
            quic_initial_mtu: MIN_QUIC_INITIAL_MTU,
            inter_chunk_delay: None,
            timeout: Duration::from_secs(5),
            allow_invalid_certs: true,
            repeat: 1,
            sweep: false,
            concurrency: 2,
        })
        .await?;

        assert_eq!(report.total_targets, 2);
        assert_eq!(report.entries[0].port, pqc_addr.port());
        assert_eq!(
            report.entries[0].tcp.as_ref().map(|r| r.verdict),
            Some(DiagnosticVerdict::PqcReadyAndFragmentResilient)
        );
        assert_eq!(report.entries[1].port, classic_addr.port());
        assert_eq!(
            report.entries[1].tcp.as_ref().map(|r| r.verdict),
            Some(DiagnosticVerdict::ClassicOnlyNoPqcSupport)
        );
        assert_eq!(report.exit_code(), 2);
        assert!(report
            .render_table()
            .contains("1 PQC-ready, 1 degraded/no-PQC"));
        Ok(())
    }

    #[tokio::test]
    async fn batch_rejects_zero_concurrency() {
        let res = run_batch_audit(BatchConfig {
            targets: vec![],
            proto: ProtoMode::Tcp,
            family: IpFamily::Any,
            group: HybridGroup::X25519MlKem768,
            mtu_chunk_size: 512,
            quic_initial_mtu: MIN_QUIC_INITIAL_MTU,
            inter_chunk_delay: None,
            timeout: Duration::from_secs(1),
            allow_invalid_certs: true,
            repeat: 1,
            sweep: false,
            concurrency: 0,
        })
        .await;
        assert!(matches!(res, Err(MlmtuError::InvalidConcurrency)));
    }
}
