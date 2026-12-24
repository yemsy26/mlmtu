//! `mlmtu` command-line interface.
//!
//! Evaluates TLS 1.3 (TCP) and QUIC / HTTP/3 (UDP) hybrid post-quantum key
//! exchange (`X25519MLKEM768`, `secp256r1MLKEM768`, `secp384r1MLKEM1024` /
//! FIPS 203) resilience under TCP segmentation, multi-datagram QUIC Initials,
//! concurrent batch scans (`--file`), regression diffing (`mlmtu diff`), and
//! table / JSON / SARIF 2.1.0 reporting.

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

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand, ValueEnum};

use mlmtu::batch::{
    parse_target_list, run_batch_audit, run_multi_ip_audit, BatchConfig, ProtoMode,
};
use mlmtu::diff::{diff_snapshots, parse_snapshot_json};
use mlmtu::net::{resolve_all_targets, resolve_target, IpFamily};
use mlmtu::quic::{run_quic_matrix, QuicMatrixConfig, MIN_QUIC_INITIAL_MTU};
use mlmtu::report::sarif::{
    sarif_from_batch, sarif_from_diff, sarif_from_dual, sarif_from_quic, sarif_from_tcp,
};
use mlmtu::report::{run_probe_matrix, DualProtoReport, ProbeMatrixConfig};
use mlmtu::tls::{
    load_ca_certs_from_pem, parse_alpn_list, HybridGroup, MAX_TLS_RECORD_SIZE, MIN_TLS_RECORD_SIZE,
};
use mlmtu::REPORT_SCHEMA_VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ProtoArg {
    Tcp,
    Quic,
    Both,
}

impl From<ProtoArg> for ProtoMode {
    fn from(value: ProtoArg) -> Self {
        match value {
            ProtoArg::Tcp => Self::Tcp,
            ProtoArg::Quic => Self::Quic,
            ProtoArg::Both => Self::Both,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum GroupArg {
    #[value(name = "x25519mlkem768")]
    X25519MlKem768,
    #[value(name = "secp256r1mlkem768")]
    SecP256r1MlKem768,
    #[value(name = "secp384r1mlkem1024")]
    SecP384r1MlKem1024,
}

impl From<GroupArg> for HybridGroup {
    fn from(value: GroupArg) -> Self {
        match value {
            GroupArg::X25519MlKem768 => Self::X25519MlKem768,
            GroupArg::SecP256r1MlKem768 => Self::SecP256r1MlKem768,
            GroupArg::SecP384r1MlKem1024 => Self::SecP384r1MlKem1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
    Sarif,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Compare two `mlmtu --json` reports and flag PQC or segmentation
    /// regressions (exits 2 if regressions are detected, 0 otherwise).
    Diff {
        /// Baseline (`before`) JSON report file.
        before: PathBuf,
        /// Candidate (`after`) JSON report file.
        after: PathBuf,
        /// Output format (`table`, `json`, or `sarif`).
        #[arg(long, value_enum, conflicts_with = "json")]
        format: Option<OutputFormat>,
        /// Shorthand for `--format json`.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

/// Auditable CLI for evaluating TLS 1.3 and QUIC hybrid post-quantum
/// (`X25519MLKEM768` / FIPS 203) resilience under TCP segmentation and
/// middlebox interference.
#[derive(Debug, Parser)]
#[command(
    name = "mlmtu",
    version,
    about = "Evaluate TLS 1.3 & QUIC hybrid PQC (FIPS 203) resilience under segmentation",
    long_about = None,
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Target hostname (SNI) or IP address (e.g. cloudflare.com).
    #[arg(long, value_name = "HOST", conflicts_with = "file")]
    target: Option<String>,

    /// Path to a newline-delimited target list (`host`, `host:port`, `[ipv6]:port`).
    #[arg(long, value_name = "PATH", conflicts_with = "target")]
    file: Option<PathBuf>,

    /// Target TCP/UDP port (also used as default port for `--file` entries).
    #[arg(long, value_name = "PORT", default_value_t = 443)]
    port: u16,

    /// Transport protocol(s) to probe (`tcp`, `quic`, or `both`).
    #[arg(long, value_enum, default_value_t = ProtoArg::Tcp)]
    proto: ProtoArg,

    /// Hybrid post-quantum key exchange group family to audit.
    #[arg(long, value_enum, default_value_t = GroupArg::X25519MlKem768)]
    group: GroupArg,

    /// Resolve and connect over IPv4 only.
    #[arg(short = '4', long = "ipv4", conflicts_with = "ipv6")]
    ipv4: bool,

    /// Resolve and connect over IPv6 only.
    #[arg(short = '6', long = "ipv6", conflicts_with = "ipv4")]
    ipv6: bool,

    /// Audit every A/AAAA IP address returned by DNS for `--target` and
    /// flag per-IP verdict asymmetries.
    #[arg(
        long = "all-ips",
        default_value_t = false,
        conflicts_with_all = ["file", "connect_to"]
    )]
    all_ips: bool,

    /// Connect directly to this IP address while preserving `--target` as
    /// the TLS SNI and X.509 certificate validation hostname.
    #[arg(
        long = "connect-to",
        value_name = "IP",
        conflicts_with_all = ["file", "all_ips"]
    )]
    connect_to: Option<IpAddr>,

    /// Maximum TCP write chunk size in bytes for the segmented hybrid probe.
    #[arg(long = "mtu-chunk", value_name = "BYTES", default_value_t = 512)]
    mtu_chunk: usize,

    /// Cap TLS 1.3 handshake record size (`32..=16389` B, RFC 8446 §5.1)
    /// on segmented TCP probes via `rustls::ClientConfig::max_fragment_size`,
    /// splitting `ClientHello` across multiple `0x16` TLS records.
    #[arg(long = "tls-record-size", value_name = "BYTES")]
    tls_record_size: Option<usize>,

    /// Initial IP-layer MTU in bytes for QUIC probes (>= 1228, RFC 9000 §14.1).
    #[arg(long = "quic-initial-mtu", value_name = "BYTES", default_value_t = MIN_QUIC_INITIAL_MTU)]
    quic_initial_mtu: u16,

    /// Optional inter-chunk delay in milliseconds for TCP segmented probes.
    #[arg(long = "delay-ms", value_name = "MS")]
    delay_ms: Option<u64>,

    /// Per-probe timeout in milliseconds.
    #[arg(long = "timeout-ms", value_name = "MS", default_value_t = 5000)]
    timeout_ms: u64,

    /// Number of complete TCP matrix runs to execute for verdict consensus (>= 1).
    #[arg(long, value_name = "N", default_value_t = 1)]
    repeat: usize,

    /// Sweep descending TCP write caps (1400..128 B + binary search) to find
    /// the breaking segmentation threshold when unsegmented hybrid succeeds.
    #[arg(long, default_value_t = false)]
    sweep: bool,

    /// Sweep ascending QUIC initial MTUs (1228..=1500 B + binary search) to
    /// locate the functional UDP MTU ceiling when hybrid QUIC succeeds.
    #[arg(long = "quic-sweep", default_value_t = false)]
    quic_sweep: bool,

    /// Run a two-connection TLS 1.3 PSK + hybrid PQC resumption audit
    /// (obtains `NewSessionTicket` on connection 1 and measures the resumed
    /// `ClientHello` and `HandshakeKind` on connection 2).
    #[arg(long = "test-resumption", default_value_t = false)]
    test_resumption: bool,

    /// Comma-separated ALPN protocol list for TCP probes (e.g. `h2,http/1.1`).
    #[arg(long, value_name = "PROTO1,PROTO2")]
    alpn: Option<String>,

    /// Path to a PEM file with additional corporate/private root CA
    /// certificates appended to `webpki-roots` (avoids `--insecure`).
    #[arg(long = "ca-cert", value_name = "PATH", conflicts_with = "insecure")]
    ca_cert: Option<PathBuf>,

    /// Maximum concurrent target audits when using `--file` (>= 1).
    #[arg(long, value_name = "N", default_value_t = 4)]
    concurrency: usize,

    /// Skip X.509 certificate chain and hostname validation (lab/self-signed only).
    #[arg(long, default_value_t = false)]
    insecure: bool,

    /// Output format (`table`, `json`, or `sarif`).
    #[arg(long, value_enum, conflicts_with = "json")]
    format: Option<OutputFormat>,

    /// Emit the full report as pretty-printed JSON (shorthand for `--format json`).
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

    fn output_format(&self) -> OutputFormat {
        if self.json {
            OutputFormat::Json
        } else {
            self.format.unwrap_or(OutputFormat::Table)
        }
    }
}

fn print_json(value: &impl serde::Serialize) -> anyhow::Result<()> {
    let json = serde_json::to_string_pretty(value).context("failed to serialize JSON output")?;
    println!("{json}");
    Ok(())
}

async fn run_diff(before: PathBuf, after: PathBuf, format: OutputFormat) -> anyhow::Result<u8> {
    let before_raw = std::fs::read_to_string(&before)
        .with_context(|| format!("failed to read baseline report {}", before.display()))?;
    let after_raw = std::fs::read_to_string(&after)
        .with_context(|| format!("failed to read candidate report {}", after.display()))?;

    let before_snap = parse_snapshot_json(&before_raw)
        .with_context(|| format!("failed to parse {}", before.display()))?;
    let after_snap = parse_snapshot_json(&after_raw)
        .with_context(|| format!("failed to parse {}", after.display()))?;

    let report = diff_snapshots(
        before.display().to_string(),
        &before_snap,
        after.display().to_string(),
        &after_snap,
    );

    match format {
        OutputFormat::Table => print!("{}", report.render_table()),
        OutputFormat::Json => print_json(&report)?,
        OutputFormat::Sarif => print_json(&sarif_from_diff(&report))?,
    }
    Ok(report.exit_code())
}

async fn run(args: Cli) -> anyhow::Result<u8> {
    if let Some(Commands::Diff {
        before,
        after,
        format,
        json,
    }) = args.command
    {
        let fmt = if json {
            OutputFormat::Json
        } else {
            format.unwrap_or(OutputFormat::Table)
        };
        return run_diff(before, after, fmt).await;
    }

    let proto: ProtoMode = args.proto.into();
    let group: HybridGroup = args.group.into();
    let format = args.output_format();
    let timeout = Duration::from_millis(args.timeout_ms);
    let family = args.ip_family();

    if args.mtu_chunk == 0 && !matches!(proto, ProtoMode::Quic) {
        return Err(mlmtu::MlmtuError::InvalidChunkSize.into());
    }
    if let Some(record_size) = args.tls_record_size {
        if !matches!(proto, ProtoMode::Quic)
            && !(MIN_TLS_RECORD_SIZE..=MAX_TLS_RECORD_SIZE).contains(&record_size)
        {
            return Err(mlmtu::MlmtuError::InvalidTlsRecordSize(record_size).into());
        }
    }
    if args.repeat == 0 {
        return Err(mlmtu::MlmtuError::InvalidRepeatCount.into());
    }
    if matches!(proto, ProtoMode::Quic | ProtoMode::Both)
        && args.quic_initial_mtu < MIN_QUIC_INITIAL_MTU
    {
        return Err(mlmtu::MlmtuError::InvalidQuicMtu(args.quic_initial_mtu).into());
    }

    let extra_root_certs = match &args.ca_cert {
        Some(path) => load_ca_certs_from_pem(path)?,
        None => Vec::new(),
    };
    let alpn_protocols = match &args.alpn {
        Some(raw) => {
            let parsed = parse_alpn_list(raw);
            if parsed.is_empty() {
                bail!("--alpn must contain at least one non-empty protocol identifier");
            }
            parsed
        }
        None => Vec::new(),
    };

    if let Some(file_path) = args.file {
        if args.concurrency == 0 {
            return Err(mlmtu::MlmtuError::InvalidConcurrency.into());
        }
        let raw = std::fs::read_to_string(&file_path)
            .with_context(|| format!("failed to read target file {}", file_path.display()))?;
        let targets = parse_target_list(&raw, args.port)?;
        if targets.is_empty() {
            bail!("target file {} contains no targets", file_path.display());
        }

        let report = run_batch_audit(BatchConfig {
            targets,
            proto,
            family,
            group,
            mtu_chunk_size: args.mtu_chunk,
            max_tls_record_size: args.tls_record_size,
            quic_initial_mtu: args.quic_initial_mtu,
            inter_chunk_delay: args.delay_ms.map(Duration::from_millis),
            timeout,
            allow_invalid_certs: args.insecure,
            extra_root_certs,
            alpn_protocols,
            test_resumption: args.test_resumption,
            repeat: args.repeat,
            sweep: args.sweep,
            quic_sweep: args.quic_sweep,
            concurrency: args.concurrency,
        })
        .await
        .context("failed to execute batch audit")?;

        match format {
            OutputFormat::Table => print!("{}", report.render_table()),
            OutputFormat::Json => print_json(&report)?,
            OutputFormat::Sarif => print_json(&sarif_from_batch(&report))?,
        }
        return Ok(report.exit_code());
    }

    let Some(target) = args.target else {
        bail!("either --target <HOST>, --file <PATH>, or subcommand `diff` is required");
    };

    if args.all_ips {
        if args.concurrency == 0 {
            return Err(mlmtu::MlmtuError::InvalidConcurrency.into());
        }
        let addrs = resolve_all_targets(&target, args.port, family, timeout).await?;
        let report = run_multi_ip_audit(
            target,
            addrs,
            BatchConfig {
                targets: vec![],
                proto,
                family,
                group,
                mtu_chunk_size: args.mtu_chunk,
                max_tls_record_size: args.tls_record_size,
                quic_initial_mtu: args.quic_initial_mtu,
                inter_chunk_delay: args.delay_ms.map(Duration::from_millis),
                timeout,
                allow_invalid_certs: args.insecure,
                extra_root_certs,
                alpn_protocols,
                test_resumption: args.test_resumption,
                repeat: args.repeat,
                sweep: args.sweep,
                quic_sweep: args.quic_sweep,
                concurrency: args.concurrency,
            },
        )
        .await
        .context("failed to execute multi-IP audit")?;

        match format {
            OutputFormat::Table => print!("{}", report.render_table()),
            OutputFormat::Json => print_json(&report)?,
            OutputFormat::Sarif => print_json(&sarif_from_batch(&report))?,
        }
        return Ok(report.exit_code());
    }

    // Resolve once (or connect directly to `--connect-to`) so every matrix
    // probe hits the exact same backend IP while preserving `--target` as SNI.
    let resolved = if let Some(ip) = args.connect_to {
        let addr = SocketAddr::new(ip, args.port);
        if !family.matches(&addr) {
            bail!("--connect-to {ip} does not match requested IP family ({family})");
        }
        addr
    } else {
        resolve_target(&target, args.port, family, timeout).await?
    };

    match proto {
        ProtoMode::Tcp => {
            let report = run_probe_matrix(ProbeMatrixConfig {
                target_host: target,
                target_addr: resolved.to_string(),
                group,
                mtu_chunk_size: args.mtu_chunk,
                max_tls_record_size: args.tls_record_size,
                inter_chunk_delay: args.delay_ms.map(Duration::from_millis),
                timeout,
                allow_invalid_certs: args.insecure,
                extra_root_certs,
                alpn_protocols,
                test_resumption: args.test_resumption,
                repeat: args.repeat,
                sweep: args.sweep,
            })
            .await
            .context("failed to execute TLS diagnostic matrix")?;

            match format {
                OutputFormat::Table => print!("{}", report.render_table()),
                OutputFormat::Json => print_json(&report)?,
                OutputFormat::Sarif => print_json(&sarif_from_tcp(&report))?,
            }
            Ok(report.exit_code())
        }
        ProtoMode::Quic => {
            let report = run_quic_matrix(QuicMatrixConfig {
                target_host: target,
                target_addr: resolved,
                group,
                initial_mtu: args.quic_initial_mtu,
                timeout,
                allow_invalid_certs: args.insecure,
                extra_root_certs,
                sweep: args.quic_sweep,
            })
            .await
            .context("failed to execute QUIC diagnostic matrix")?;

            match format {
                OutputFormat::Table => print!("{}", report.render_table()),
                OutputFormat::Json => print_json(&report)?,
                OutputFormat::Sarif => print_json(&sarif_from_quic(&report))?,
            }
            Ok(report.verdict.exit_code())
        }
        ProtoMode::Both => {
            let tcp = run_probe_matrix(ProbeMatrixConfig {
                target_host: target.clone(),
                target_addr: resolved.to_string(),
                group,
                mtu_chunk_size: args.mtu_chunk,
                max_tls_record_size: args.tls_record_size,
                inter_chunk_delay: args.delay_ms.map(Duration::from_millis),
                timeout,
                allow_invalid_certs: args.insecure,
                extra_root_certs: extra_root_certs.clone(),
                alpn_protocols,
                test_resumption: args.test_resumption,
                repeat: args.repeat,
                sweep: args.sweep,
            })
            .await
            .context("failed to execute TLS diagnostic matrix")?;

            let quic = run_quic_matrix(QuicMatrixConfig {
                target_host: target.clone(),
                target_addr: resolved,
                group,
                initial_mtu: args.quic_initial_mtu,
                timeout,
                allow_invalid_certs: args.insecure,
                extra_root_certs,
                sweep: args.quic_sweep,
            })
            .await
            .context("failed to execute QUIC diagnostic matrix")?;

            let report = DualProtoReport {
                schema_version: REPORT_SCHEMA_VERSION,
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                target_host: target,
                target_addr: resolved.to_string(),
                tcp,
                quic,
            };
            match format {
                OutputFormat::Table => print!("{}", report.render_table()),
                OutputFormat::Json => print_json(&report)?,
                OutputFormat::Sarif => print_json(&sarif_from_dual(&report))?,
            }
            Ok(report.exit_code())
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Cli::parse();
    match run(args).await {
        Ok(code) => ExitCode::from(code),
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
    fn cli_parses_defaults_new_flags_and_diff_subcommand() {
        let cli = Cli::parse_from(["mlmtu", "--target", "cloudflare.com"]);
        assert_eq!(cli.target.as_deref(), Some("cloudflare.com"));
        assert_eq!(cli.port, 443);
        assert_eq!(cli.proto, ProtoArg::Tcp);
        assert_eq!(cli.group, GroupArg::X25519MlKem768);
        assert_eq!(cli.ip_family(), IpFamily::Any);
        assert_eq!(cli.mtu_chunk, 512);
        assert_eq!(cli.tls_record_size, None);
        assert!(!cli.all_ips);
        assert_eq!(cli.connect_to, None);
        assert_eq!(cli.quic_initial_mtu, MIN_QUIC_INITIAL_MTU);
        assert_eq!(cli.delay_ms, None);
        assert_eq!(cli.timeout_ms, 5000);
        assert_eq!(cli.repeat, 1);
        assert_eq!(cli.concurrency, 4);
        assert!(!cli.sweep);
        assert!(!cli.insecure);
        assert_eq!(cli.output_format(), OutputFormat::Table);

        let cli = Cli::parse_from([
            "mlmtu",
            "--target",
            "127.0.0.1",
            "-4",
            "--proto",
            "both",
            "--group",
            "secp384r1mlkem1024",
            "--port",
            "8443",
            "--mtu-chunk",
            "256",
            "--quic-initial-mtu",
            "1350",
            "--delay-ms",
            "15",
            "--timeout-ms",
            "2000",
            "--repeat",
            "3",
            "--sweep",
            "--insecure",
            "--format",
            "sarif",
        ]);
        assert_eq!(cli.proto, ProtoArg::Both);
        assert_eq!(cli.group, GroupArg::SecP384r1MlKem1024);
        assert_eq!(cli.quic_initial_mtu, 1350);
        assert_eq!(cli.output_format(), OutputFormat::Sarif);

        let diff = Cli::parse_from(["mlmtu", "diff", "before.json", "after.json", "--json"]);
        assert!(matches!(
            diff.command,
            Some(Commands::Diff { json: true, .. })
        ));

        assert!(Cli::try_parse_from(["mlmtu", "--target", "example.com", "-4", "-6"]).is_err());
        assert!(Cli::try_parse_from([
            "mlmtu",
            "--target",
            "example.com",
            "--format",
            "sarif",
            "--json"
        ])
        .is_err());

        let connect_cli = Cli::parse_from([
            "mlmtu",
            "--target",
            "localhost",
            "--connect-to",
            "127.0.0.1",
            "--tls-record-size",
            "512",
        ]);
        assert_eq!(
            connect_cli.connect_to,
            Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        );
        assert_eq!(connect_cli.tls_record_size, Some(512));

        let all_ips_cli = Cli::parse_from(["mlmtu", "--target", "example.com", "--all-ips"]);
        assert!(all_ips_cli.all_ips);

        assert!(Cli::try_parse_from([
            "mlmtu",
            "--target",
            "example.com",
            "--all-ips",
            "--connect-to",
            "127.0.0.1"
        ])
        .is_err());

        let v05_cli = Cli::parse_from([
            "mlmtu",
            "--target",
            "internal.corp",
            "--ca-cert",
            "corp-ca.pem",
            "--alpn",
            "h2,http/1.1",
            "--test-resumption",
            "--quic-sweep",
        ]);
        assert_eq!(v05_cli.ca_cert, Some(PathBuf::from("corp-ca.pem")));
        assert_eq!(v05_cli.alpn.as_deref(), Some("h2,http/1.1"));
        assert!(v05_cli.test_resumption);
        assert!(v05_cli.quic_sweep);

        assert!(Cli::try_parse_from([
            "mlmtu",
            "--target",
            "internal.corp",
            "--ca-cert",
            "corp-ca.pem",
            "--insecure"
        ])
        .is_err());
    }
}
