//! End-to-end integration tests for the compiled `mlmtu` CLI binary.
//!
//! Spawns ephemeral local TLS 1.3 servers and emulated middleboxes on
//! loopback, invokes `mlmtu` via `std::process::Command`, and verifies exit
//! codes (`0`, `2`, `1`), table output, JSON schema, `--repeat`, `--sweep`,
//! and `-4`/`-6` IP family flags.

use std::net::SocketAddr;
use std::process::{Command, Output};
use std::sync::Arc;

use mlmtu::tls::KeyExchangeProfile;
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

/// Runs the compiled `mlmtu` binary without blocking the Tokio runtime
/// driving the local test servers.
async fn run_cli(args: &[&str]) -> anyhow::Result<Output> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_mlmtu"))
            .args(&owned)
            .output()
    })
    .await??;
    Ok(output)
}

async fn spawn_tls_server_on(bind: &str, provider: CryptoProvider) -> anyhow::Result<SocketAddr> {
    let CertifiedKey { cert, key_pair } =
        generate_simple_self_signed(vec!["localhost".to_string()])?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let server_config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let listener = TcpListener::bind(bind).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut sink = Vec::new();
                    let _ = tls.read_to_end(&mut sink).await;
                }
            });
        }
    });
    Ok(addr)
}

#[derive(Clone, Copy)]
enum MiddleboxPolicy {
    MaxSegments(usize),
    DropLargerThan(usize),
}

async fn spawn_middlebox(
    upstream: SocketAddr,
    policy: MiddleboxPolicy,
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
                    if matches!(policy, MiddleboxPolicy::MaxSegments(m) if segments > m) {
                        return;
                    }
                    record.extend_from_slice(&buf[..n]);
                    if record.len() < 5 {
                        continue;
                    }
                    let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
                    if matches!(policy, MiddleboxPolicy::DropLargerThan(t) if len > t) {
                        return;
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
async fn cli_pqc_ready_table_and_json_exit_0() -> anyhow::Result<()> {
    let addr = spawn_tls_server_on("127.0.0.1:0", aws_lc_rs::default_provider()).await?;
    let port = addr.port().to_string();

    let json_out = run_cli(&[
        "--target",
        "localhost",
        "-4",
        "--port",
        &port,
        "--repeat",
        "2",
        "--insecure",
        "--json",
    ])
    .await?;
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(report["verdict"], "PqcReadyAndFragmentResilient");
    assert_eq!(report["runs"], 2);
    assert_eq!(report["verdict_consistent"], true);
    assert_eq!(report["client_hello_overhead_bytes"], 1184);
    assert!(report["hybrid_pqc_full"]["client_hello_bytes"].as_u64() > Some(1200));

    let table_out = run_cli(&["--target", "127.0.0.1", "--port", &port, "--insecure"]).await?;
    assert_eq!(table_out.status.code(), Some(0));
    let stdout = String::from_utf8(table_out.stdout)?;
    assert!(stdout.contains("Verdict: PqcReadyAndFragmentResilient"));
    assert!(stdout.contains("ClientHello (B)"));
    Ok(())
}

#[tokio::test]
async fn cli_classic_only_exits_2() -> anyhow::Result<()> {
    let addr = spawn_tls_server_on(
        "127.0.0.1:0",
        KeyExchangeProfile::ClassicX25519.crypto_provider(),
    )
    .await?;
    let port = addr.port().to_string();

    let out = run_cli(&[
        "--target",
        "127.0.0.1",
        "--port",
        &port,
        "--insecure",
        "--json",
    ])
    .await?;
    assert_eq!(out.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report["verdict"], "ClassicOnlyNoPqcSupport");
    assert_eq!(
        report["hybrid_pqc_full"]["failure_kind"]["kind"],
        "TlsAlert"
    );
    assert_eq!(
        report["browser_like_fallback"]["negotiated_kx_group"],
        "X25519"
    );
    assert_eq!(report["client_hello_overhead_bytes"], 1184);
    Ok(())
}

#[tokio::test]
async fn cli_middlebox_segmentation_and_sweep_exit_2() -> anyhow::Result<()> {
    let upstream = spawn_tls_server_on("127.0.0.1:0", aws_lc_rs::default_provider()).await?;
    let middlebox = spawn_middlebox(upstream, MiddleboxPolicy::MaxSegments(2)).await?;
    let port = middlebox.port().to_string();

    let out = run_cli(&[
        "--target",
        "127.0.0.1",
        "--port",
        &port,
        "--mtu-chunk",
        "256",
        "--delay-ms",
        "20",
        "--sweep",
        "--insecure",
        "--json",
    ])
    .await?;
    assert_eq!(out.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report["verdict"], "MiddleboxFragmentationSuspected");
    let pass = report["sweep"]["min_passing_chunk_bytes"]
        .as_u64()
        .expect("min_passing_chunk_bytes");
    let fail = report["sweep"]["max_failing_chunk_bytes"]
        .as_u64()
        .expect("max_failing_chunk_bytes");
    assert!(pass > fail, "pass={pass} fail={fail}");
    assert!(pass - fail <= 16, "pass={pass} fail={fail}");
    Ok(())
}

#[tokio::test]
async fn cli_large_client_hello_blocked_exits_2() -> anyhow::Result<()> {
    let upstream = spawn_tls_server_on("127.0.0.1:0", aws_lc_rs::default_provider()).await?;
    let middlebox = spawn_middlebox(upstream, MiddleboxPolicy::DropLargerThan(1000)).await?;
    let port = middlebox.port().to_string();

    let out = run_cli(&[
        "--target",
        "127.0.0.1",
        "--port",
        &port,
        "--insecure",
        "--json",
    ])
    .await?;
    assert_eq!(out.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report["verdict"], "LargeClientHelloBlocked");
    Ok(())
}

#[tokio::test]
async fn cli_closed_port_and_invalid_flags_exit_1() -> anyhow::Result<()> {
    // Bind and drop to obtain an unused loopback port.
    let closed_port = TcpListener::bind("127.0.0.1:0")
        .await?
        .local_addr()?
        .port()
        .to_string();

    let out = run_cli(&[
        "--target",
        "127.0.0.1",
        "--port",
        &closed_port,
        "--insecure",
        "--json",
    ])
    .await?;
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report["verdict"], "EndpointUnreachableOrTlsError");

    let bad_chunk = run_cli(&["--target", "127.0.0.1", "--mtu-chunk", "0"]).await?;
    assert_eq!(bad_chunk.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_chunk.stderr).contains("max_chunk_size"));

    let bad_repeat = run_cli(&["--target", "127.0.0.1", "--repeat", "0"]).await?;
    assert_eq!(bad_repeat.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_repeat.stderr).contains("repeat"));
    Ok(())
}

#[tokio::test]
async fn cli_ipv6_loopback_flag_works_when_available() -> anyhow::Result<()> {
    let Ok(addr) = spawn_tls_server_on("[::1]:0", aws_lc_rs::default_provider()).await else {
        // Skip cleanly on IPv4-only environments where ::1 is unavailable.
        return Ok(());
    };
    let port = addr.port().to_string();

    let out = run_cli(&[
        "--target",
        "::1",
        "-6",
        "--port",
        &port,
        "--insecure",
        "--json",
    ])
    .await?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report["verdict"], "PqcReadyAndFragmentResilient");
    assert!(report["target_addr"]
        .as_str()
        .is_some_and(|s| s.starts_with("[::1]:")));
    Ok(())
}
