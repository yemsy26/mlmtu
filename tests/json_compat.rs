//! Golden JSON contract compatibility tests across `mlmtu` `v0.2.0`,
//! `v0.3.0`, `v0.4.0`, and `v0.5.0`.
//!
//! Ensures that adding `schema_version` and new telemetry fields never
//! breaks deserialization, `mlmtu diff`, or SARIF 2.1.0 emission against
//! historical snapshots.

use mlmtu::diff::{diff_snapshots, parse_snapshot_json, AuditSnapshot, ChangeStatus};
use mlmtu::report::sarif::{sarif_from_batch, sarif_from_diff, sarif_from_quic, sarif_from_tcp};
use mlmtu::REPORT_SCHEMA_VERSION;

const V02_TCP: &str = include_str!("fixtures/v0.2.0_tcp.json");
const V03_TCP: &str = include_str!("fixtures/v0.3.0_tcp.json");
const V03_QUIC: &str = include_str!("fixtures/v0.3.0_quic.json");
const V04_BATCH: &str = include_str!("fixtures/v0.4.0_batch.json");
const V05_TCP: &str = include_str!("fixtures/v0.5.0_tcp.json");
const V05_QUIC: &str = include_str!("fixtures/v0.5.0_quic.json");

#[test]
fn parses_all_historical_and_current_golden_fixtures() -> anyhow::Result<()> {
    let s02 = parse_snapshot_json(V02_TCP)?;
    match &s02 {
        AuditSnapshot::Tcp(r) => {
            assert_eq!(r.schema_version, 0);
            assert_eq!(r.tool_version, "0.2.0");
            assert_eq!(r.client_hello_overhead_bytes, 1184);
            assert!(r.resumption.is_none());
            let sarif = sarif_from_tcp(r);
            assert_eq!(sarif["version"], "2.1.0");
            assert_eq!(
                sarif["runs"][0]["results"].as_array().map(Vec::len),
                Some(0)
            );
        }
        other => anyhow::bail!("expected Tcp snapshot, got {other:?}"),
    }

    let s03_tcp = parse_snapshot_json(V03_TCP)?;
    match &s03_tcp {
        AuditSnapshot::Tcp(r) => {
            assert_eq!(r.schema_version, 0);
            assert_eq!(r.tool_version, "0.3.0");
            assert_eq!(r.server_hello_overhead_bytes, 1088);
            let sarif = sarif_from_tcp(r);
            assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "MLMTU001");
        }
        other => anyhow::bail!("expected Tcp snapshot, got {other:?}"),
    }

    let s03_quic = parse_snapshot_json(V03_QUIC)?;
    match &s03_quic {
        AuditSnapshot::Quic(r) => {
            assert_eq!(r.schema_version, 0);
            assert_eq!(r.tool_version, "0.3.0");
            assert_eq!(r.hybrid_pqc.pto_retransmissions, 0);
            assert!(r.mtu_sweep.is_none());
            let sarif = sarif_from_quic(r);
            assert_eq!(
                sarif["runs"][0]["results"].as_array().map(Vec::len),
                Some(0)
            );
        }
        other => anyhow::bail!("expected Quic snapshot, got {other:?}"),
    }

    let s04_batch = parse_snapshot_json(V04_BATCH)?;
    match &s04_batch {
        AuditSnapshot::Batch(b) => {
            assert_eq!(b.schema_version, 0);
            assert_eq!(b.tool_version, "0.4.0");
            assert_eq!(b.total_targets, 2);
            assert!(b.has_ip_asymmetry());
            assert_eq!(b.exit_code(), 2);
            let sarif = sarif_from_batch(b);
            assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "MLMTU002");
        }
        other => anyhow::bail!("expected Batch snapshot, got {other:?}"),
    }

    let s05_tcp = parse_snapshot_json(V05_TCP)?;
    match &s05_tcp {
        AuditSnapshot::Tcp(r) => {
            assert_eq!(r.schema_version, REPORT_SCHEMA_VERSION);
            assert_eq!(r.tool_version, "0.5.0");
            assert_eq!(r.hybrid_pqc_full.negotiated_alpn.as_deref(), Some("h2"));
            assert_eq!(
                r.resumption
                    .as_ref()
                    .and_then(|res| res.handshake_kind.as_deref()),
                Some("Resumed")
            );
            let sarif = sarif_from_tcp(r);
            assert_eq!(
                sarif["runs"][0]["results"].as_array().map(Vec::len),
                Some(0)
            );
        }
        other => anyhow::bail!("expected Tcp snapshot, got {other:?}"),
    }

    let s05_quic = parse_snapshot_json(V05_QUIC)?;
    match &s05_quic {
        AuditSnapshot::Quic(r) => {
            assert_eq!(r.schema_version, REPORT_SCHEMA_VERSION);
            assert_eq!(r.hybrid_pqc.pto_retransmissions, 2);
            assert_eq!(
                r.mtu_sweep.as_ref().and_then(|s| s.max_passing_mtu_bytes),
                Some(1341)
            );
            let sarif = sarif_from_quic(r);
            assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "MLMTU006");
        }
        other => anyhow::bail!("expected Quic snapshot, got {other:?}"),
    }
    Ok(())
}

#[test]
fn cross_version_diff_and_sarif_detect_regressions_and_improvements() -> anyhow::Result<()> {
    let s02 = parse_snapshot_json(V02_TCP)?;
    let s03_tcp = parse_snapshot_json(V03_TCP)?;
    let s05_tcp = parse_snapshot_json(V05_TCP)?;
    let s03_quic = parse_snapshot_json(V03_QUIC)?;
    let s05_quic = parse_snapshot_json(V05_QUIC)?;

    // v0.2.0 (healthy) -> v0.3.0 (middlebox fragmentation) => Regression (exit 2, MLMTU007).
    let reg = diff_snapshots("v0.2.0".into(), &s02, "v0.3.0".into(), &s03_tcp);
    assert_eq!(reg.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(reg.regressions, 1);
    assert_eq!(reg.exit_code(), 2);
    assert_eq!(reg.changes[0].status, ChangeStatus::Regression);
    let reg_sarif = sarif_from_diff(&reg);
    assert_eq!(reg_sarif["version"], "2.1.0");
    assert_eq!(reg_sarif["runs"][0]["results"][0]["ruleId"], "MLMTU007");

    // v0.3.0 (degraded) -> v0.5.0 (healthy) => Improvement (exit 0).
    let imp = diff_snapshots("v0.3.0".into(), &s03_tcp, "v0.5.0".into(), &s05_tcp);
    assert_eq!(imp.regressions, 0);
    assert_eq!(imp.improvements, 1);
    assert_eq!(imp.exit_code(), 0);

    // v0.2.0 (healthy) -> v0.5.0 (healthy) => Unchanged (exit 0).
    let stable = diff_snapshots("v0.2.0".into(), &s02, "v0.5.0".into(), &s05_tcp);
    assert_eq!(stable.regressions, 0);
    assert_eq!(stable.unchanged, 1);
    assert_eq!(stable.exit_code(), 0);

    // v0.3.0 QUIC (ready) -> v0.5.0 QUIC (hybrid blocked) => Regression (exit 2).
    let qreg = diff_snapshots("v0.3.0-q".into(), &s03_quic, "v0.5.0-q".into(), &s05_quic);
    assert_eq!(qreg.regressions, 1);
    assert_eq!(qreg.exit_code(), 2);
    Ok(())
}
