# Changelog

All notable changes to `mlmtu` are documented in this file.

## [0.2.0] - 2026-12-19

### Added
- **Typed failure classification (`FailureKind`):** Every failed probe classifies its transport or TLS cause (`TcpConnect`, `Timeout`, `TlsAlert { alert }`, `PeerReset`, `PeerEof`, `CertificateRejected`, `Other`) by inspecting `rustls::Error` and `std::io::ErrorKind`, rather than treating all failures as opaque strings.
- **Browser-style 4th probe (`KeyExchangeProfile::BrowserLikeHybridWithFallback`):** Offers `[X25519MLKEM768, X25519]` in a single large `ClientHello` (matching modern Chrome/Firefox defaults). Separates servers lacking ML-KEM support (which negotiate `X25519`) from middleboxes that drop or stall large `ClientHello` flights.
- **New verdict `DiagnosticVerdict::LargeClientHelloBlocked` (exit code `2`):** Emitted when the classic baseline succeeds while both hybrid-sized offers fail silently without any TLS alert (`PeerReset`, `PeerEof`, or `Timeout`).
- **Exact `ClientHello` wire measurement (`client_hello_bytes`):** `FragmentedStream` passively inspects the initial 6-byte TLS record header (RFC 8446, Sections 4.1.2 & 5.1) without altering payload bytes, recording the exact `ClientHello` record size (even at 1-byte fragmentation and on failed handshakes where `Finished` is never sent).
- **Multi-run consensus (`--repeat <N>`):** Repeats the full matrix `N` times (`>= 1`) and requires unanimous verdict agreement; disagreement yields `Inconclusive` (exit code `1`) with per-run `run_verdicts` and `verdict_consistent: false`.
- **Automatic chunk-size threshold sweep (`--sweep`):** Probes descending canonical write caps (`1400, 1200, 1024, 768, 512, 256, 128` B) and binary-searches any pass/fail transition down to a 16-byte window to pinpoint `min_passing_chunk_bytes` and `max_failing_chunk_bytes`.
- **IP family filtering (`-4`/`--ipv4`, `-6`/`--ipv6`):** Explicit IPv4 or IPv6 path selection via `mlmtu::net::resolve_target` and `IpFamily`.
- **CLI end-to-end integration tests (`tests/cli_e2e.rs`):** 6 E2E tests verifying exit codes `0`/`2`/`1`, JSON & table output, `--repeat`, `--sweep`, `-4`, `-6` (IPv6 loopback), and invalid flag rejection (41 tests total).

### Changed
- **Breaking (library API & `--json` schema):**
  - `StreamMetrics` adds `client_hello_record_bytes: Option<u64>`.
  - `HandshakeTelemetry` adds `client_hello_bytes: Option<u64>` and `failure_kind: Option<FailureKind>`.
  - `ProbeMatrixConfig` adds `repeat: usize` and `sweep: bool`.
  - `ProbeMatrixReport` adds `runs`, `verdict_consistent`, `run_verdicts`, `browser_like_fallback`, and `sweep: Option<SweepReport>`.
  - `ProbeMatrixReport::from_probes` accepts `[HandshakeTelemetry; 4]`.
  - `DiagnosticVerdict::from_evidence` takes four `HandshakeTelemetry` references.
- **Table clarity:** Renamed `Offered Group` → `Offered Groups`, `TCP Segments` → `TCP Writes`, and added `ClientHello (B)` and `Failure Kind` columns.

## [0.1.0] - 2026-12-16

### Added
- Initial release: `FragmentedStream` async TCP write segmenter with lock-free `MetricsHandle`, `rustls` + `aws-lc-rs` TLS 1.3 probe engine (`X25519`, `X25519MLKEM768`), 3-probe diagnostic matrix, table and `--json` output, and multi-platform GitHub Releases with `SHA256SUMS`.
