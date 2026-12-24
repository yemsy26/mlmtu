//! SARIF 2.1.0 output formatter (`--format sarif`) for GitHub Code Scanning
//! and Security Tab integration.
//!
//! Produces OASIS SARIF 2.1.0 JSON directly with `serde_json` (zero extra
//! dependencies). Healthy endpoints emit zero SARIF findings so security
//! dashboards remain noise-free.

use serde_json::{json, Value};

use crate::batch::BatchReport;
use crate::diff::{ChangeStatus, DiffReport};
use crate::quic::{QuicMatrixReport, QuicVerdict};
use crate::report::{DiagnosticVerdict, DualProtoReport, ProbeMatrixReport};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const REPO_URI: &str = "https://github.com/yemsy26/mlmtu";

fn rules_catalog() -> Value {
    json!([
        {
            "id": "MLMTU001",
            "name": "MiddleboxFragmentationSuspected",
            "shortDescription": { "text": "TLS 1.3 hybrid PQC ClientHello blocked when segmented across TCP writes" },
            "defaultConfiguration": { "level": "error" },
            "helpUri": REPO_URI
        },
        {
            "id": "MLMTU002",
            "name": "LargeClientHelloBlocked",
            "shortDescription": { "text": "Large hybrid PQC ClientHello silently dropped or stalled on network path" },
            "defaultConfiguration": { "level": "error" },
            "helpUri": REPO_URI
        },
        {
            "id": "MLMTU003",
            "name": "ClassicOnlyNoPqcSupport",
            "shortDescription": { "text": "Endpoint lacks hybrid post-quantum key exchange (FIPS 203) support" },
            "defaultConfiguration": { "level": "warning" },
            "helpUri": REPO_URI
        },
        {
            "id": "MLMTU004",
            "name": "EndpointUnreachableOrTlsError",
            "shortDescription": { "text": "Target endpoint unreachable or failed baseline TLS 1.3 handshake" },
            "defaultConfiguration": { "level": "error" },
            "helpUri": REPO_URI
        },
        {
            "id": "MLMTU005",
            "name": "InconclusiveAudit",
            "shortDescription": { "text": "Diagnostic probes yielded contradictory or inconsistent verdicts" },
            "defaultConfiguration": { "level": "note" },
            "helpUri": REPO_URI
        },
        {
            "id": "MLMTU006",
            "name": "QuicPqcDegradation",
            "shortDescription": { "text": "QUIC / HTTP/3 hybrid PQC handshake unsupported or blocked over UDP" },
            "defaultConfiguration": { "level": "error" },
            "helpUri": REPO_URI
        },
        {
            "id": "MLMTU007",
            "name": "PqcRegressionDetected",
            "shortDescription": { "text": "Regression detected in PQC readiness or segmentation threshold" },
            "defaultConfiguration": { "level": "error" },
            "helpUri": REPO_URI
        },
        {
            "id": "MLMTU008",
            "name": "ResumptionPqcDegradation",
            "shortDescription": { "text": "TLS 1.3 PSK + hybrid PQC session resumption blocked or downgraded" },
            "defaultConfiguration": { "level": "error" },
            "helpUri": REPO_URI
        }
    ])
}

fn make_result(rule_id: &str, level: &str, target: &str, message: &str) -> Value {
    json!({
        "ruleId": rule_id,
        "level": level,
        "message": { "text": message },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": { "uri": format!("tls://{target}") }
                }
            }
        ]
    })
}

fn wrap_sarif(results: Vec<Value>) -> Value {
    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mlmtu",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": REPO_URI,
                        "rules": rules_catalog()
                    }
                },
                "results": results
            }
        ]
    })
}

fn push_tcp_results(report: &ProbeMatrixReport, out: &mut Vec<Value>) {
    let mapping = match report.verdict {
        DiagnosticVerdict::PqcReadyAndFragmentResilient => None,
        DiagnosticVerdict::MiddleboxFragmentationSuspected => Some(("MLMTU001", "error")),
        DiagnosticVerdict::LargeClientHelloBlocked => Some(("MLMTU002", "error")),
        DiagnosticVerdict::ClassicOnlyNoPqcSupport => Some(("MLMTU003", "warning")),
        DiagnosticVerdict::EndpointUnreachableOrTlsError => Some(("MLMTU004", "error")),
        DiagnosticVerdict::Inconclusive => Some(("MLMTU005", "note")),
    };
    if let Some((rule_id, level)) = mapping {
        let msg = format!(
            "[TCP {} ({})] {}: {}",
            report.target_host, report.target_addr, report.verdict, report.verdict_summary
        );
        out.push(make_result(rule_id, level, &report.target_host, &msg));
    }
    if let Some(res) = &report.resumption {
        if res.verdict.is_degraded() {
            let msg = format!(
                "[TCP-Resumption {} ({})] {}: {}",
                report.target_host, report.target_addr, res.verdict, res.summary
            );
            out.push(make_result("MLMTU008", "error", &report.target_host, &msg));
        }
    }
}

fn push_quic_results(report: &QuicMatrixReport, out: &mut Vec<Value>) {
    let mapping = match report.verdict {
        QuicVerdict::QuicPqcReady => None,
        QuicVerdict::QuicHybridBlockedOrDropped => Some(("MLMTU006", "error")),
        QuicVerdict::QuicClassicOnlyNoPqcSupport => Some(("MLMTU006", "warning")),
        QuicVerdict::QuicUnreachableOrError => Some(("MLMTU004", "error")),
        QuicVerdict::Inconclusive => Some(("MLMTU005", "note")),
    };
    if let Some((rule_id, level)) = mapping {
        let msg = format!(
            "[QUIC {} ({})] {}: {}",
            report.target_host, report.target_addr, report.verdict, report.verdict_summary
        );
        out.push(make_result(rule_id, level, &report.target_host, &msg));
    }
}

/// Converts a TCP [`ProbeMatrixReport`] into a SARIF 2.1.0 JSON document.
pub fn sarif_from_tcp(report: &ProbeMatrixReport) -> Value {
    let mut results = Vec::new();
    push_tcp_results(report, &mut results);
    wrap_sarif(results)
}

/// Converts a QUIC [`QuicMatrixReport`] into a SARIF 2.1.0 JSON document.
pub fn sarif_from_quic(report: &QuicMatrixReport) -> Value {
    let mut results = Vec::new();
    push_quic_results(report, &mut results);
    wrap_sarif(results)
}

/// Converts a [`DualProtoReport`] into a SARIF 2.1.0 JSON document.
pub fn sarif_from_dual(report: &DualProtoReport) -> Value {
    let mut results = Vec::new();
    push_tcp_results(&report.tcp, &mut results);
    push_quic_results(&report.quic, &mut results);
    wrap_sarif(results)
}

/// Converts a [`BatchReport`] into a SARIF 2.1.0 JSON document.
pub fn sarif_from_batch(report: &BatchReport) -> Value {
    let mut results = Vec::new();
    for entry in &report.entries {
        if let Some(err) = &entry.error {
            let target = format!("{}:{}", entry.target_host, entry.port);
            results.push(make_result(
                "MLMTU004",
                "error",
                &target,
                &format!("[{target}] target audit failed: {err}"),
            ));
            continue;
        }
        if let Some(tcp) = &entry.tcp {
            push_tcp_results(tcp, &mut results);
        }
        if let Some(quic) = &entry.quic {
            push_quic_results(quic, &mut results);
        }
    }
    wrap_sarif(results)
}

/// Converts a [`DiffReport`] into a SARIF 2.1.0 JSON document, emitting one
/// `MLMTU007` error per detected regression.
pub fn sarif_from_diff(report: &DiffReport) -> Value {
    let mut results = Vec::new();
    for change in &report.changes {
        if change.status == ChangeStatus::Regression {
            let msg = format!(
                "[{} {}] PQC regression: {}",
                change.protocol.to_uppercase(),
                change.target,
                change.detail
            );
            results.push(make_result("MLMTU007", "error", &change.target, &msg));
        }
    }
    wrap_sarif(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{FailureKind, HandshakeTelemetry, KeyExchangeProfile};

    #[test]
    fn sarif_emits_zero_findings_for_healthy_and_errors_for_blocked() {
        let ok = |profile| HandshakeTelemetry {
            profile_requested: profile,
            succeeded: true,
            negotiated_kx_group: Some(profile.iana_name().to_string()),
            negotiated_cipher_suite: None,
            protocol_version: None,
            negotiated_alpn: None,
            handshake_kind: Some("Full".into()),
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
            time_to_first_server_byte_us: Some(300),
            failure_reason: None,
            failure_kind: None,
        };
        let healthy = ProbeMatrixReport::from_probes(
            "ok.example.com".into(),
            "127.0.0.1:443".into(),
            512,
            [
                ok(KeyExchangeProfile::ClassicX25519),
                ok(KeyExchangeProfile::HybridX25519MlKem768),
                ok(KeyExchangeProfile::HybridX25519MlKem768),
                ok(KeyExchangeProfile::BrowserLikeHybridWithFallback),
            ],
        );
        let doc = sarif_from_tcp(&healthy);
        assert_eq!(doc["version"], "2.1.0");
        assert_eq!(doc["runs"][0]["results"].as_array().map(Vec::len), Some(0));

        let mut fail_frag = ok(KeyExchangeProfile::HybridX25519MlKem768);
        fail_frag.succeeded = false;
        fail_frag.negotiated_kx_group = None;
        fail_frag.failure_kind = Some(FailureKind::PeerReset);
        fail_frag.failure_reason = Some("reset".into());

        let degraded = ProbeMatrixReport::from_probes(
            "bad.example.com".into(),
            "127.0.0.1:443".into(),
            512,
            [
                ok(KeyExchangeProfile::ClassicX25519),
                ok(KeyExchangeProfile::HybridX25519MlKem768),
                fail_frag,
                ok(KeyExchangeProfile::BrowserLikeHybridWithFallback),
            ],
        );
        let doc = sarif_from_tcp(&degraded);
        assert_eq!(doc["runs"][0]["results"][0]["ruleId"], "MLMTU001");
        assert_eq!(doc["runs"][0]["results"][0]["level"], "error");
    }
}
