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
    assert!(stdout.contains("CH / SH (B)"));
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

#[tokio::test]
async fn cli_quic_and_sarif_and_batch_and_diff_e2e() -> anyhow::Result<()> {
    // 1. QUIC PQC server -> --proto quic exits 0 and negotiates X25519MLKEM768.
    let CertifiedKey { cert, key_pair } =
        generate_simple_self_signed(vec!["localhost".to_string()])?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let mut quic_srv_cfg =
        ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)?;
    quic_srv_cfg.alpn_protocols = vec![b"h3".to_vec()];
    let mut quic_srv = s2n_quic::Server::builder()
        .with_tls(s2n_quic::provider::tls::rustls::Server::from(Arc::new(
            quic_srv_cfg,
        )))
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .with_io("127.0.0.1:0")
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .start()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let quic_port = quic_srv.local_addr()?.port().to_string();
    tokio::spawn(async move {
        while let Some(mut conn) = quic_srv.accept().await {
            tokio::spawn(async move {
                let _ = conn.accept_bidirectional_stream().await;
            });
        }
    });

    let quic_out = run_cli(&[
        "--target",
        "localhost",
        "-4",
        "--port",
        &quic_port,
        "--proto",
        "quic",
        "--insecure",
        "--json",
    ])
    .await?;
    assert_eq!(
        quic_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&quic_out.stderr)
    );
    let quic_json: serde_json::Value = serde_json::from_slice(&quic_out.stdout)?;
    assert_eq!(quic_json["verdict"], "QuicPqcReady");

    // 2. TCP PQC vs Classic servers -> --file batch + --format sarif + diff regression (exit 2).
    let pqc_tcp = spawn_tls_server_on("127.0.0.1:0", aws_lc_rs::default_provider()).await?;
    let classic_tcp = spawn_tls_server_on(
        "127.0.0.1:0",
        KeyExchangeProfile::ClassicX25519.crypto_provider(),
    )
    .await?;

    let tmp_dir = std::env::temp_dir().join(format!("mlmtu-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir)?;
    let targets_file = tmp_dir.join("targets.txt");
    let before_json = tmp_dir.join("before.json");
    let after_json = tmp_dir.join("after.json");

    std::fs::write(
        &targets_file,
        format!(
            "# e2e batch list\n127.0.0.1:{}\n127.0.0.1:{}\n",
            pqc_tcp.port(),
            classic_tcp.port()
        ),
    )?;

    let targets_str = targets_file.to_string_lossy().to_string();
    let sarif_out = run_cli(&[
        "--file",
        &targets_str,
        "--concurrency",
        "2",
        "--insecure",
        "--format",
        "sarif",
    ])
    .await?;
    assert_eq!(sarif_out.status.code(), Some(2));
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_out.stdout)?;
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "MLMTU003");

    // Generate before (PQC ready) and after (Classic only) JSON snapshots, then diff.
    let before_out = run_cli(&[
        "--target",
        "127.0.0.1",
        "--port",
        &pqc_tcp.port().to_string(),
        "--insecure",
        "--json",
    ])
    .await?;
    let after_out = run_cli(&[
        "--target",
        "127.0.0.1",
        "--port",
        &classic_tcp.port().to_string(),
        "--insecure",
        "--json",
    ])
    .await?;
    std::fs::write(&before_json, &before_out.stdout)?;
    std::fs::write(&after_json, &after_out.stdout)?;

    let before_str = before_json.to_string_lossy().to_string();
    let after_str = after_json.to_string_lossy().to_string();
    let diff_out = run_cli(&["diff", &before_str, &after_str, "--format", "sarif"]).await?;
    assert_eq!(diff_out.status.code(), Some(2));
    let diff_sarif: serde_json::Value = serde_json::from_slice(&diff_out.stdout)?;
    assert_eq!(diff_sarif["runs"][0]["results"][0]["ruleId"], "MLMTU007");

    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(())
}

#[tokio::test]
async fn cli_connect_to_preserves_sni_and_tls_record_size_splits_records() -> anyhow::Result<()> {
    use std::sync::Mutex;

    // Spawn a TLS 1.3 PQC server that records the SNI sent by each client.
    let CertifiedKey { cert, key_pair } =
        generate_simple_self_signed(vec!["localhost".to_string()])?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let server_config =
        ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let port = addr.port().to_string();

    let observed_snis: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let snis_bg = Arc::clone(&observed_snis);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let snis = Arc::clone(&snis_bg);
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let sni = tls.get_ref().1.server_name().map(str::to_string);
                    if let Ok(mut guard) = snis.lock() {
                        guard.push(sni);
                    }
                    let mut sink = Vec::new();
                    let _ = tls.read_to_end(&mut sink).await;
                }
            });
        }
    });

    // 1. --target localhost --connect-to 127.0.0.1 --tls-record-size 512 --mtu-chunk 16384
    let out = run_cli(&[
        "--target",
        "localhost",
        "--connect-to",
        "127.0.0.1",
        "--port",
        &port,
        "--tls-record-size",
        "512",
        "--mtu-chunk",
        "16384",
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
    assert_eq!(report["target_host"], "localhost");
    assert_eq!(report["target_addr"], format!("127.0.0.1:{port}"));
    assert_eq!(report["max_tls_record_size"], 512);
    assert_eq!(report["hybrid_pqc_full"]["client_hello_records"], 1);
    assert!(
        report["hybrid_pqc_fragmented"]["client_hello_records"]
            .as_u64()
            .is_some_and(|n| n >= 3),
        "expected >= 3 TLS records, got {}",
        report["hybrid_pqc_fragmented"]["client_hello_records"]
    );
    assert_eq!(report["hybrid_pqc_full"]["server_cert_chain_len"], 1);
    assert!(report["hybrid_pqc_full"]["server_cert_chain_bytes"]
        .as_u64()
        .is_some_and(|n| n > 100));

    {
        let snis = observed_snis.lock().expect("lock snis");
        assert_eq!(snis.len(), 4, "expected 4 matrix handshakes, got {snis:?}");
        assert!(
            snis.iter().all(|s| s.as_deref() == Some("localhost")),
            "expected every probe to preserve SNI=localhost, got {snis:?}"
        );
    }

    // 2. --all-ips works cleanly on loopback and emits BatchReport JSON.
    let all_out = run_cli(&[
        "--target",
        "127.0.0.1",
        "--all-ips",
        "--port",
        &port,
        "--insecure",
        "--json",
    ])
    .await?;
    assert_eq!(
        all_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&all_out.stderr)
    );
    let batch: serde_json::Value = serde_json::from_slice(&all_out.stdout)?;
    assert_eq!(batch["total_targets"], 1);
    assert_eq!(
        batch["entries"][0]["tcp"]["verdict"],
        "PqcReadyAndFragmentResilient"
    );

    // 3. Invalid --tls-record-size and family-mismatched --connect-to fail with exit 1.
    let bad_rec = run_cli(&["--target", "127.0.0.1", "--tls-record-size", "16"]).await?;
    assert_eq!(bad_rec.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_rec.stderr).contains("32 and 16389"));

    let bad_fam = run_cli(&["--target", "localhost", "--connect-to", "127.0.0.1", "-6"]).await?;
    assert_eq!(bad_fam.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_fam.stderr).contains("IP family"));
    Ok(())
}

#[tokio::test]
async fn cli_ca_cert_alpn_resumption_and_quic_sweep_e2e() -> anyhow::Result<()> {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    // 1. 3-cert rcgen chain (root -> intermediate -> leaf) with ALPN ["h2", "http/1.1"].
    let mut root_params = CertificateParams::new(Vec::<String>::new())?;
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root_key = KeyPair::generate()?;
    let root_cert = root_params.self_signed(&root_key)?;

    let mut int_params = CertificateParams::new(Vec::<String>::new())?;
    int_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let int_key = KeyPair::generate()?;
    let int_cert = int_params.signed_by(&int_key, &root_cert, &root_key)?;

    let leaf_params = CertificateParams::new(vec!["localhost".to_string()])?;
    let leaf_key = KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &int_cert, &int_key)?;

    let chain = vec![leaf_cert.der().clone(), int_cert.der().clone()];
    let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let mut server_config =
        ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(chain, server_key)?;
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let tcp_port = listener.local_addr()?.port().to_string();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let _ = tls.flush().await;
                    let mut sink = Vec::new();
                    let _ = tls.read_to_end(&mut sink).await;
                }
            });
        }
    });

    // Without --ca-cert and without --insecure => CertificateRejected (exit 1).
    let untrusted = run_cli(&[
        "--target",
        "localhost",
        "--connect-to",
        "127.0.0.1",
        "--port",
        &tcp_port,
        "--json",
    ])
    .await?;
    assert_eq!(untrusted.status.code(), Some(1));
    let untrusted_json: serde_json::Value = serde_json::from_slice(&untrusted.stdout)?;
    assert_eq!(
        untrusted_json["baseline_classic"]["failure_kind"]["kind"],
        "CertificateRejected"
    );

    // With --ca-cert + --alpn h2,http/1.1 + --test-resumption (NO --insecure!) => exit 0.
    let ca_file = std::env::temp_dir().join(format!(
        "mlmtu-e2e-ca-{}-{}.pem",
        std::process::id(),
        tcp_port
    ));
    std::fs::write(&ca_file, root_cert.pem())?;
    let ca_str = ca_file.to_string_lossy().to_string();

    let trusted = run_cli(&[
        "--target",
        "localhost",
        "--connect-to",
        "127.0.0.1",
        "--port",
        &tcp_port,
        "--ca-cert",
        &ca_str,
        "--alpn",
        "h2,http/1.1",
        "--test-resumption",
        "--json",
    ])
    .await?;
    let _ = std::fs::remove_file(&ca_file);
    assert_eq!(
        trusted.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&trusted.stdout)?;
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["verdict"], "PqcReadyAndFragmentResilient");
    assert_eq!(report["hybrid_pqc_full"]["negotiated_alpn"], "h2");
    assert_eq!(report["resumption"]["verdict"], "PqcResumed");
    assert_eq!(report["resumption"]["handshake_kind"], "Resumed");
    assert_eq!(
        report["resumption"]["negotiated_kx_group"],
        "X25519MLKEM768"
    );

    // 2. QUIC PQC server + --quic-sweep => schema_version 1 & mtu_sweep ceiling == 1500.
    let CertifiedKey { cert, key_pair } =
        generate_simple_self_signed(vec!["localhost".to_string()])?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let mut quic_srv_cfg =
        ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)?;
    quic_srv_cfg.alpn_protocols = vec![b"h3".to_vec()];
    let mut quic_srv = s2n_quic::Server::builder()
        .with_tls(s2n_quic::provider::tls::rustls::Server::from(Arc::new(
            quic_srv_cfg,
        )))
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .with_io("127.0.0.1:0")
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .start()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let quic_port = quic_srv.local_addr()?.port().to_string();
    tokio::spawn(async move {
        while let Some(mut conn) = quic_srv.accept().await {
            tokio::spawn(async move {
                let _ = conn.accept_bidirectional_stream().await;
            });
        }
    });

    let quic_out = run_cli(&[
        "--target",
        "localhost",
        "--connect-to",
        "127.0.0.1",
        "--port",
        &quic_port,
        "--proto",
        "quic",
        "--quic-sweep",
        "--insecure",
        "--json",
    ])
    .await?;
    assert_eq!(
        quic_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&quic_out.stderr)
    );
    let quic_json: serde_json::Value = serde_json::from_slice(&quic_out.stdout)?;
    assert_eq!(quic_json["schema_version"], 1);
    assert_eq!(quic_json["verdict"], "QuicPqcReady");
    assert_eq!(quic_json["mtu_sweep"]["max_passing_mtu_bytes"], 1500);
    assert!(quic_json["mtu_sweep"]["min_failing_mtu_bytes"].is_null());
    Ok(())
}
