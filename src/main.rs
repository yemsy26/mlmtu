//! `mlmtu` command-line interface.
//!
//! Runs a four-handshake TLS 1.3 diagnostic matrix (classic `X25519`,
//! unsegmented hybrid `X25519MLKEM768`, TCP-segmented `X25519MLKEM768`, and
//! browser-style `X25519MLKEM768` + `X25519` fallback) against a target
//! endpoint, optionally repeated for consensus (`--repeat`) and followed by
//! an automatic chunk-size threshold sweep (`--sweep`), printing either a
//! summary table or structured JSON.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]

use std::process::ExitCode;
use std::time::Duration;

use anyhow::Context;
use clap::Parser;

use mlmtu::net::{resolve_target, IpFamily};
use mlmtu::report::{run_probe_matrix, DiagnosticVerdict, ProbeMatrixConfig};

/// Auditable CLI for evaluating TLS 1.3 hybrid post-quantum (`X25519MLKEM768` /
/// FIPS 203) resilience under TCP segmentation and middlebox interference.
#[derive(Debug, Parser)]
#[command(
    name = "mlmtu",
    version,
    about = "Evaluate TLS 1.3 X25519MLKEM768 (FIPS 203) resilience under TCP segmentation",
    long_about = None
)]
struct Cli {
    /// Target hostname (SNI) or IP address (e.g. cloudflare.com).
    #[arg(long, value_name = "HOST")]
    target: String,

    /// Target TCP port.
    #[arg(long, value_name = "PORT", default_value_t = 443)]
    port: u16,

    /// Resolve and connect over IPv4 only.
    #[arg(short = '4', long = "ipv4", conflicts_with = "ipv6")]
    ipv4: bool,

    /// Resolve and connect over IPv6 only.
    #[arg(short = '6', long = "ipv6", conflicts_with = "ipv4")]
    ipv6: bool,

    /// Maximum TCP write chunk size in bytes for the segmented hybrid probe.
    #[arg(long = "mtu-chunk", value_name = "BYTES", default_value_t = 512)]
    mtu_chunk: usize,

    /// Optional inter-chunk delay in milliseconds for segmented probes.
    #[arg(long = "delay-ms", value_name = "MS")]
    delay_ms: Option<u64>,

    /// Per-probe timeout in milliseconds (TCP connect + TLS handshake).
    #[arg(long = "timeout-ms", value_name = "MS", default_value_t = 5000)]
    timeout_ms: u64,

    /// Number of complete matrix runs to execute for verdict consensus (>= 1).
    #[arg(long, value_name = "N", default_value_t = 1)]
    repeat: usize,

    /// Sweep descending TCP write caps (1400..128 B + binary search) to find
    /// the breaking segmentation threshold when unsegmented hybrid succeeds.
    #[arg(long, default_value_t = false)]
    sweep: bool,

    /// Skip X.509 certificate chain and hostname validation (lab/self-signed only).
    #[arg(long, default_value_t = false)]
    insecure: bool,

    /// Emit the full ProbeMatrixReport as pretty-printed JSON.
    #[arg(long, default_value_t = false)]
    json: bool,
}

impl Cli {
    fn ip_family(&self) -> IpFamily {
        if self.ipv4 {
            IpFamily::V4
        } else if self.ipv6 {
            IpFamily::V6
        } else {
            IpFamily::Any
        }
    }
}

async fn run(args: Cli) -> anyhow::Result<DiagnosticVerdict> {
    if args.mtu_chunk == 0 {
        return Err(mlmtu::MlmtuError::InvalidChunkSize.into());
    }
    if args.repeat == 0 {
        return Err(mlmtu::MlmtuError::InvalidRepeatCount.into());
    }
    let timeout = Duration::from_millis(args.timeout_ms);
    let family = args.ip_family();

    // Resolve once so every matrix probe hits the same backend IP rather
    // than drifting across round-robin DNS records.
    let resolved = resolve_target(&args.target, args.port, family, timeout).await?;

    let config = ProbeMatrixConfig {
        target_host: args.target,
        target_addr: resolved.to_string(),
        mtu_chunk_size: args.mtu_chunk,
        inter_chunk_delay: args.delay_ms.map(Duration::from_millis),
        timeout,
        allow_invalid_certs: args.insecure,
        repeat: args.repeat,
        sweep: args.sweep,
    };

    let report = run_probe_matrix(config)
        .await
        .context("failed to execute TLS diagnostic matrix")?;

    if args.json {
        let json =
            serde_json::to_string_pretty(&report).context("failed to serialize report to JSON")?;
        println!("{json}");
    } else {
        print!("{}", report.render_table());
    }

    Ok(report.verdict)
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Cli::parse();
    match run(args).await {
        Ok(verdict) => ExitCode::from(verdict.exit_code()),
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_defaults_and_flags() {
        let cli = Cli::parse_from(["mlmtu", "--target", "cloudflare.com"]);
        assert_eq!(cli.target, "cloudflare.com");
        assert_eq!(cli.port, 443);
        assert_eq!(cli.ip_family(), IpFamily::Any);
        assert_eq!(cli.mtu_chunk, 512);
        assert_eq!(cli.delay_ms, None);
        assert_eq!(cli.timeout_ms, 5000);
        assert_eq!(cli.repeat, 1);
        assert!(!cli.sweep);
        assert!(!cli.insecure);
        assert!(!cli.json);

        let cli = Cli::parse_from([
            "mlmtu",
            "--target",
            "127.0.0.1",
            "-4",
            "--port",
            "8443",
            "--mtu-chunk",
            "256",
            "--delay-ms",
            "15",
            "--timeout-ms",
            "2000",
            "--repeat",
            "3",
            "--sweep",
            "--insecure",
            "--json",
        ]);
        assert_eq!(cli.target, "127.0.0.1");
        assert_eq!(cli.port, 8443);
        assert_eq!(cli.ip_family(), IpFamily::V4);
        assert_eq!(cli.mtu_chunk, 256);
        assert_eq!(cli.delay_ms, Some(15));
        assert_eq!(cli.timeout_ms, 2000);
        assert_eq!(cli.repeat, 3);
        assert!(cli.sweep);
        assert!(cli.insecure);
        assert!(cli.json);

        let v6 = Cli::parse_from(["mlmtu", "--target", "::1", "-6"]);
        assert_eq!(v6.ip_family(), IpFamily::V6);
        assert!(Cli::try_parse_from(["mlmtu", "--target", "example.com", "-4", "-6"]).is_err());
    }
}
