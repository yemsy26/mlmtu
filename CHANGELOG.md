# Changelog

All notable changes to `mlmtu` are documented in this file.

## [0.5.0] - 2026-12-24

### Added
- **Custom corporate root CA trust store (`--ca-cert <PEM>`):** Loads PEM X.509 trust anchors via `rustls::pki_types::pem::PemObject` (`load_ca_certs_from_pem`) and appends them to `webpki-roots` on both TCP and QUIC probes so internal PKI endpoints can be audited with full X.509 validation without `--insecure`.
- **TCP ALPN negotiation (`--alpn <PROTO1,PROTO2>`):** Passes caller-specified ALPN protocol lists (RFC 7301, e.g. `h2,http/1.1`) through `rustls::ClientConfig::alpn_protocols` and records `negotiated_alpn` and `handshake_kind` in `HandshakeTelemetry`.
- **TLS 1.3 PSK + hybrid PQC session resumption audit (`--test-resumption`):** Executes a two-connection resumption probe (`execute_resumption_probe`) using `rustls::client::ClientSessionStore` + `ClientConnection::handshake_kind()`. Captures `NewSessionTicket` receipt, measures `resumed_client_hello_bytes` (hybrid `key_share` + `pre_shared_key`), diagnoses `PqcResumed` / `ResumedDowngradedToClassic` / `NoTicketOrFullFallback` / `ResumptionBlocked`, emits SARIF rule `MLMTU008` on degradation, and escalates exit code to `2`.
- **QUIC initial MTU ceiling sweep (`--quic-sweep`):** Sweeps ascending pinned QUIC initial MTUs (`1228..=1500` B) with binary search down to a `<= 16 B` window (`QuicMtuSweepReport`). Includes a `#![forbid(unsafe_code)]` cross-platform `MtuPinnedUdpIo` provider so Windows and macOS honor configured initial/base MTUs up to `1500 B` (while Linux continues using `s2n-quic`'s native `IP_PMTUDISC_PROBE` `IoBuilder`).
- **Explicit JSON contract (`schema_version`) & golden compatibility fixtures:** Added `REPORT_SCHEMA_VERSION = 1` (`#[serde(default)]` -> `0` on legacy snapshots) across `ProbeMatrixReport`, `QuicMatrixReport`, `DualProtoReport`, `BatchReport`, and `DiffReport`, verified by committed golden fixtures (`v0.2.0`, `v0.3.0`, `v0.4.0`, `v0.5.0`) in `tests/fixtures/` and `tests/json_compat.rs`.
- **Expanded test suite (72 tests):** Added deterministic local tests for 3-cert `rcgen` `--ca-cert` validation, ALPN policy selection, PSK+PQC resumption and middlebox blocking over `1,800 B`, UDP `> 1,320 B` drop proxy `--quic-sweep` ceiling (`<= 16 B`), CLI E2E coverage, and cross-version golden JSON/diff/SARIF compatibility.

### Changed
- Aligned `s2n-quic` (`1.94`) and `s2n-quic-core` (`0.94`) in `Cargo.toml` (zero new crates in dependency graph, zero `ring` across all targets).
- `ProbeMatrixReport::exit_code()` escalates a `0` verdict to `2` when `--test-resumption` reports `ResumptionBlocked` or `ResumedDowngradedToClassic`.
- Updated `action.yml` default `version` to `v0.5.0` and added `ca-cert`, `alpn`, `test-resumption`, and `quic-sweep` inputs.

## [0.4.0] - 2026-12-24

### Added
- **Multi-IP / fleet VIP auditing (`--all-ips`):** Resolves every unique `A`/`AAAA` address via `resolve_all_targets`, audits all VIPs with bounded concurrency (`run_multi_ip_audit`), flags per-IP verdict asymmetries (`BatchReport::has_ip_asymmetry()`), disambiguates multi-IP entries in `mlmtu diff`, and surfaces exit code `2`/`1` if any VIP degrades or fails.
- **Direct IP connect with SNI preservation (`--connect-to <IP>`):** Connects directly to a specific IP/VIP while keeping `--target <HOST>` as TLS `server_name` (SNI) and X.509 certificate hostname—ideal for auditing individual load balancers, staging origins, or CDN POPs behind round-robin DNS.
- **TLS 1.3 record-level fragmentation (`--tls-record-size <BYTES>`):** Verified against `rustls 0.23.49` (`ClientConfig::max_fragment_size`, `32..=16389` B, RFC 8446 §5.1) to genuinely split the initial `ClientHello` across multiple `0x16 0x03 ...` TLS records. `FragmentedStream` passively counts outbound `ClientHello` records (`client_hello_records`) and sums total wire bytes across the initial multi-record flight.
- **Passive `HelloRetryRequest` detection (RFC 8446 §4.1.4):** `FragmentedStream` inspects the first 43 inbound bytes for the RFC 8446 §4.1.4 SHA-256("HelloRetryRequest") magic `random`, populating `HandshakeTelemetry::hello_retry_request` without any active probing overhead.
- **Server certificate chain metrics:** Captures `server_cert_chain_len` and exact `server_cert_chain_bytes` (DER sum) from `rustls::Connection::peer_certificates()` and renders them in the report table.
- **QUIC PTO retransmission counter (`pto_retransmissions`) & adversarial local tests:** Tracks RFC 9002 §6.2 `TransmissionMode::LossRecoveryProbing` probes alongside RFC 9002 §6.1 `packets_lost`. Added deterministic local UDP adversarial tests covering permanent 2nd-Initial drop (`QuicHybridBlockedOrDropped`, exit `2`), transient 2nd-Initial drop (`packets_lost >= 1`), and real `s2n-quic` `Retry` packet handling (`retry_received == true`).
- **CI gates:** Added `cargo tree -e all --target all -i ring` zero-`ring` verification gate, `docker build` + `docker run --rm mlmtu:ci --version` verification, and composite `action.yml` smoke test in `.github/workflows/ci.yml`.
- **Expanded test suite (65 tests):** Added unit, integration, and CLI E2E tests for `--all-ips` asymmetry, `--connect-to` SNI verification, `--tls-record-size` multi-record splitting, HRR magic & real `rustls` HRR, 3-cert `rcgen` chain sizing, multi-IP `diff`, and adversarial QUIC UDP/Retry flows.

### Changed
- `HandshakeTelemetry` adds `client_hello_records`, `hello_retry_request`, `server_cert_chain_len`, and `server_cert_chain_bytes` (all with `#[serde(default)]` for backwards-compatible JSON diffing against `v0.2.0`/`v0.3.0` reports).
- `QuicHandshakeTelemetry` adds `pto_retransmissions` (`#[serde(default)]`) and renders `Lost/PTO` in the QUIC table.
- `ProbeMatrixConfig`, `ProbeMatrixReport`, and `BatchConfig` add `max_tls_record_size: Option<usize>`.
- Fixed `action.yml` `version: source` binary copy to copy `mlmtu` / `mlmtu.exe` explicitly instead of matching `mlmtu.d`.

## [0.3.0] - 2026-12-19

### Added
- **QUIC / HTTP/3 UDP probe engine (`--proto tcp|quic|both`, `--quic-initial-mtu`):** Integrated `s2n-quic` + `s2n-quic-rustls` backed exclusively by `rustls` + `aws-lc-rs` (zero `ring` dependency on any platform, verified with `cargo tree -e all --target all -i ring`). Uses a typed event subscriber to observe UDP datagrams sent/received, Initial packet splits, QUIC `Retry` packets (RFC 9000 §17.2.5), packet loss, path MTU updates, TTFB, and exact negotiated key exchange groups (`QuicVerdict`).
- **Server-flight telemetry (TCP):** `FragmentedStream` passively captures the exact inbound `ServerHello` TLS record length (`server_hello_bytes`, RFC 8446 §4.1.3 & §5.1), `read_syscalls`, `time_to_first_server_byte_us`, and `server_hello_overhead_bytes` (`+1088 B` for ML-KEM-768, `+1568 B` for ML-KEM-1024).
- **Additional native hybrid PQC groups (`--group`):** Added `secp256r1mlkem768` (`0x11EB`, P-256 + ML-KEM-768) and `secp384r1mlkem1024` (`0x11ED`, P-384 + ML-KEM-1024 / CNSA 2.0) alongside default `x25519mlkem768` (`0x11EC`).
- **Concurrent batch auditing (`--file targets.txt --concurrency N`):** Bounded `tokio::sync::Semaphore` scanner supporting `host`, `host:port`, `[ipv6]:port`, and comments while preserving input order in `BatchReport`.
- **Historical regression diffing (`mlmtu diff <before.json> <after.json>`):** Compares TCP, QUIC, dual-proto, or batch JSON snapshots and exits `2` on verdict degradation or worsened `--sweep` segmentation thresholds.
- **SARIF 2.1.0 output (`--format sarif`):** Zero-dependency OASIS SARIF 2.1.0 emitter (`MLMTU001`–`MLMTU007`) for GitHub Code Scanning integration.
- **Distribution:** Added multi-stage `Dockerfile` (`gcr.io/distroless/cc-debian12:nonroot`) and composite GitHub Action (`action.yml`) with `SHA256SUMS` verification.
- **Expanded test suite (54 tests):** Added deterministic local tests for QUIC PQC/classic/blackhole, P-256 & P-384 hybrid groups, `ServerHello`/TTFB telemetry, batch scanning, regression diffing, SARIF output, and full CLI E2E integration.

### Changed
- `HandshakeTelemetry` adds `server_hello_bytes`, `read_syscalls`, and `time_to_first_server_byte_us` (with `#[serde(default)]` for backwards-compatible deserialization of `v0.2.0` JSON snapshots in `mlmtu diff`).
- `ProbeMatrixReport` adds `hybrid_group` and `server_hello_overhead_bytes`.
- MSRV updated to Rust `1.95+` (required by `s2n-quic 1.93`, which patches `RUSTSEC-2026-0676` / `CVE-2026-150127`).
- Preserved 100% backwards compatibility for all existing CLI flags (`--target`, `--port`, `--mtu-chunk`, `--repeat`, `--sweep`, `-4`/`-6`, `--json`) and exit codes (`0`/`2`/`1`).

## [0.2.0] - 2026-12-19

### Added
- Typed failure classification (`FailureKind`), browser-style 4th probe (`BrowserLikeHybridWithFallback`), `LargeClientHelloBlocked` verdict, exact `ClientHello` wire sizing, `--repeat <N>` consensus, `--sweep` threshold search, `-4`/`-6` IP family filtering, and CLI E2E tests (41 tests).

## [0.1.0] - 2026-12-16

### Added
- Initial release: `FragmentedStream` async TCP write segmenter, `rustls` + `aws-lc-rs` TLS 1.3 probe engine (`X25519`, `X25519MLKEM768`), 3-probe diagnostic matrix, table and `--json` output, and multi-platform GitHub Releases with `SHA256SUMS`.
