# Changelog

All notable changes to `mlmtu` are documented in this file.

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
