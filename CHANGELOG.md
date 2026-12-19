# Changelog

All notable changes to `mlmtu` are documented in this file.

## [0.2.0] - 2026-12-19

### Added
- **Typed failure classification (`FailureKind`):** Every failed probe now classifies its transport or TLS cause (`TcpConnect`, `Timeout`, `TlsAlert { alert }`, `PeerReset`, `PeerEof`, `CertificateRejected`, `Other`) by inspecting `rustls::Error` and `std::io::ErrorKind`, rather than treating all failures as opaque strings.
- **Browser-style 4th probe (`KeyExchangeProfile::BrowserLikeHybridWithFallback`):** Offers `[X25519MLKEM768, X25519]` in a single large `ClientHello` (matching modern Chrome/Firefox defaults). Distinguishes servers lacking ML-KEM support (which negotiate `X25519`) from middleboxes that drop or stall large `ClientHello` flights.
- **New verdict `DiagnosticVerdict::LargeClientHelloBlocked` (exit code `2`):** Emitted when the classic baseline succeeds, while both hybrid-sized offers fail silently without any TLS alert (`PeerReset`, `PeerEof`, or `Timeout`).
- **Expanded test suite (31 tests):** Added deterministic integration tests covering TLS alerts, silent middlebox resets (>1,000 B records), middlebox blackholes (timeouts), browser-style fallback, and verdict truth tables.

### Changed
- **Breaking (library API & `--json` schema):**
  - `HandshakeTelemetry` adds `failure_kind: Option<FailureKind>`.
  - `ProbeMatrixReport` adds `browser_like_fallback: HandshakeTelemetry`.
  - `ProbeMatrixReport::from_probes` accepts `[HandshakeTelemetry; 4]`.
  - `DiagnosticVerdict::from_evidence` takes four `HandshakeTelemetry` references.
- **Table clarity:** Renamed `Offered Group` → `Offered Groups`, `TCP Segments` → `TCP Writes`, and added the `Failure Kind` column.

## [0.1.0] - 2026-12-16

### Added
- Initial release: `FragmentedStream` async TCP write segmenter with lock-free `MetricsHandle`, `rustls` + `aws-lc-rs` TLS 1.3 probe engine (`X25519`, `X25519MLKEM768`), 3-probe diagnostic matrix, table and `--json` output, and multi-platform GitHub Releases with `SHA256SUMS`.
