# mlmtu

[![CI](https://github.com/yemsy26/mlmtu/actions/workflows/ci.yml/badge.svg)](https://github.com/yemsy26/mlmtu/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.95%2B%20%7C%20stable-orange.svg)](https://www.rust-lang.org/)

Auditable network diagnostic CLI for evaluating **TLS 1.3 (RFC 8446)** and **QUIC / HTTP/3 (RFC 9000 / RFC 9001)** endpoint resilience under hybrid post-quantum key exchange (**`X25519MLKEM768`**, **`secp256r1MLKEM768`**, **`secp384r1MLKEM1024`** / **FIPS 203**), **ClientHello fragmentation** / **TCP segmentation**, multi-datagram UDP Initial flights, and **middlebox** interference.

## Problem

Hybrid post-quantum key agreement (`X25519MLKEM768`, IANA `0x11EC`; `secp256r1MLKEM768`, `0x11EB`; `secp384r1MLKEM1024`, `0x11ED`) embeds a 1,184-byte ML-KEM-768 or 1,568-byte ML-KEM-1024 encapsulation key (**FIPS 203**) inside the TLS 1.3 `ClientHello` `key_share` extension (**RFC 8446**, Section 4.2.8), and returns a 1,088-byte or 1,568-byte ciphertext in `ServerHello`:

- **Over TCP:** `ClientHello` exceeds 1,400–1,850 bytes—spanning multiple TCP segments on Ethernet/VPN/PPPoE paths. Legacy firewalls, WAFs, load balancers, and DPI middleboxes often assume `ClientHello` fits in the first segment and reset, drop, or stall multi-segment handshakes.
- **Over QUIC / UDP:** QUIC pads Initial datagrams to at least 1,200 bytes (RFC 9000 §14.1), so hybrid `ClientHello` messages split across multiple UDP Initial datagrams, exercising UDP middleboxes, path MTU drops, QUIC `Retry` flows, and anti-amplification limits (RFC 9000 §8.1).

`mlmtu` separates server-side PQC capability from middlebox/MTU interference using deterministic probe matrices against a single resolved IP:

- **TCP matrix (4 probes + optional PSK resumption):** Classic baseline (`X25519`/`P-256`/`P-384`), Hybrid PQC unsegmented, Hybrid PQC segmented (`--mtu-chunk` and optional TLS record splitting via `--tls-record-size`), Browser-style `[hybrid, classic]` fallback, and optional two-connection TLS 1.3 PSK + PQC resumption (`--test-resumption`)—with custom CA trust (`--ca-cert`), ALPN (`--alpn`), passive `HelloRetryRequest` detection (RFC 8446 §4.1.4), and server certificate chain DER sizing.
- **QUIC matrix (`--proto quic` or `both`, 3 probes + optional MTU sweep):** Classic QUIC, Hybrid PQC QUIC, and Browser-style QUIC over UDP with configurable `--quic-initial-mtu` and ascending/binary-search `--quic-sweep` (`1228..=1500` B), capturing UDP datagram counts, Initial packet splits, QUIC `Retry` packets, RFC 9002 packet loss & PTO retransmissions, and negotiated key exchange group.
- **Fleet coverage, JSON contract & CI/CD:** Multi-IP VIP auditing (`--all-ips` with per-IP asymmetry detection), direct VIP pinning with SNI preserved (`--connect-to <IP>`), concurrent batch scanning (`--file` + `--concurrency`), explicit `schema_version` with backwards-compatible historical diffing (`mlmtu diff <before.json> <after.json>`), `--repeat` consensus, `--sweep` binary-search threshold finder, and **SARIF 2.1.0** (`--format sarif`) for GitHub Code Scanning.

## Example Output

### Dual-protocol audit (`--proto both --alpn h2,http/1.1 --test-resumption --quic-sweep`)

```text
$ mlmtu --target cloudflare.com -4 --proto both --alpn h2,http/1.1 --test-resumption --quic-sweep
mlmtu v0.5.0 | target cloudflare.com (104.16.133.229:443) | group X25519MLKEM768 | segmentation cap 512 B
┌──────────────────────┬────────────────────────┬────────┬──────────────────┬─────────────┬─────────────┬────────────┬───────────┬──────────────┬──────────────┐
│ Test                 ┆ Offered Groups         ┆ Status ┆ Negotiated Group ┆ CH / SH (B) ┆ TX / RX (B) ┆ TCP Writes ┆ TTFB (ms) ┆ Latency (ms) ┆ Failure Kind │
╞══════════════════════╪════════════════════════╪════════╪══════════════════╪═════════════╪═════════════╪════════════╪═══════════╪══════════════╪══════════════╡
│ Classic baseline     ┆ X25519                 ┆ PASS   ┆ X25519           ┆ 255 / 127   ┆ 335 / 2886  ┆ 3          ┆ 37.45     ┆ 71.43        ┆ -            │
│ Hybrid PQC (full)    ┆ X25519MLKEM768         ┆ PASS   ┆ X25519MLKEM768   ┆ 1439 / 1215 ┆ 1519 / 3975 ┆ 3          ┆ 36.62     ┆ 50.01        ┆ -            │
│ Hybrid PQC (512 B)   ┆ X25519MLKEM768         ┆ PASS   ┆ X25519MLKEM768   ┆ 1439 / 1215 ┆ 1519 / 3974 ┆ 5          ┆ 37.01     ┆ 50.59        ┆ -            │
│ Browser-style (full) ┆ X25519MLKEM768, X25519 ┆ PASS   ┆ X25519MLKEM768   ┆ 1477 / 1215 ┆ 1557 / 3974 ┆ 3          ┆ 36.22     ┆ 48.40        ┆ -            │
└──────────────────────┴────────────────────────┴────────┴──────────────────┴─────────────┴─────────────┴────────────┴───────────┴──────────────┴──────────────┘
ClientHello overhead (hybrid - classic): +1184 B | ServerHello overhead: +1088 B
Server cert chain: 3 certs (2558 B DER) | ALPN: h2
Verdict: PqcReadyAndFragmentResilient
X25519MLKEM768 was negotiated both unsegmented (1519 B in 3 TCP writes) and segmented at 512 B (1519 B in 5 TCP writes). The hybrid ClientHello overhead was +1184 B relative to the X25519 baseline.

TLS 1.3 PSK resumption: PqcResumed | ticket=yes | CH 1477 B -> 1712 B | kind=Resumed | group=X25519MLKEM768
TLS 1.3 PSK resumption succeeded with X25519MLKEM768 (ClientHello grew from 1477 B to 1712 B).

mlmtu v0.5.0 | QUIC/UDP target cloudflare.com (104.16.133.229:443) | group X25519MLKEM768 | initial MTU 1228 B
┌────────────────────┬────────────────────────┬────────┬──────────────────┬───────────────┬──────────┬───────┬──────────┬───────────┬──────────────┬──────────────┐
│ QUIC Test          ┆ Offered Groups         ┆ Status ┆ Negotiated Group ┆ UDP TX (dg/B) ┆ Initials ┆ Retry ┆ Lost/PTO ┆ TTFB (ms) ┆ Latency (ms) ┆ Failure Kind │
╞════════════════════╪════════════════════════╪════════╪══════════════════╪═══════════════╪══════════╪═══════╪══════════╪═══════════╪══════════════╪══════════════╡
│ Classic QUIC       ┆ X25519                 ┆ PASS   ┆ X25519           ┆ 2 / 2400      ┆ 2        ┆ no    ┆ 0 / 0    ┆ 36.22     ┆ 50.66        ┆ -            │
│ Hybrid PQC QUIC    ┆ X25519MLKEM768         ┆ PASS   ┆ X25519MLKEM768   ┆ 4 / 3723      ┆ 3        ┆ no    ┆ 0 / 0    ┆ 35.25     ┆ 50.78        ┆ -            │
│ Browser-style QUIC ┆ X25519MLKEM768, X25519 ┆ PASS   ┆ X25519MLKEM768   ┆ 4 / 3723      ┆ 3        ┆ no    ┆ 0 / 0    ┆ 33.73     ┆ 48.22        ┆ -            │
└────────────────────┴────────────────────────┴────────┴──────────────────┴───────────────┴──────────┴───────┴──────────┴───────────┴──────────────┴──────────────┘
QUIC Verdict: QuicPqcReady
X25519MLKEM768 was negotiated over QUIC/UDP (4 datagrams / 3723 B sent, 3 Initial packets, 0 lost) vs classic baseline (2 datagrams / 2400 B).

QUIC MTU sweep:
┌────────────┬────────────────┬────────┬──────────┬──────────────┬──────────────┐
│ IP MTU (B) ┆ UDP Max TX (B) ┆ Status ┆ Initials ┆ Latency (ms) ┆ Failure Kind │
╞════════════╪════════════════╪════════╪══════════╪══════════════╪══════════════╡
│ 1228       ┆ 1200           ┆ PASS   ┆ 4        ┆ 48.63        ┆ -            │
│ 1280       ┆ 1252           ┆ PASS   ┆ 4        ┆ 49.06        ┆ -            │
│ 1350       ┆ 1322           ┆ PASS   ┆ 4        ┆ 48.17        ┆ -            │
│ 1420       ┆ 1392           ┆ PASS   ┆ 4        ┆ 48.20        ┆ -            │
│ 1492       ┆ 1464           ┆ PASS   ┆ 4        ┆ 53.25        ┆ -            │
│ 1500       ┆ 1472           ┆ PASS   ┆ 4        ┆ 49.27        ┆ -            │
└────────────┴────────────────┴────────┴──────────┴──────────────┴──────────────┘
Functional QUIC MTU ceiling: passes up to 1500 B (UDP payload 1472 B; no MTU drops observed)
```

## Installation & Usage

### Install from GitHub

Requires Rust `1.95+` (stable) and `cmake` (for building `aws-lc-sys`).

```bash
cargo install --git https://github.com/yemsy26/mlmtu.git
```

Prebuilt binaries for Linux (`x86_64`), Windows (`x86_64`), and macOS (`x86_64` / `aarch64`) with `SHA256SUMS` verification are published on [GitHub Releases](https://github.com/yemsy26/mlmtu/releases).

### Docker (distroless non-root)

```bash
docker build -t mlmtu .
docker run --rm mlmtu --target cloudflare.com --proto both
```

### GitHub Action (`action.yml`)

```yaml
- name: Audit PQC TLS & QUIC resilience
  uses: yemsy26/mlmtu@v0.5.0
  with:
    target: api.example.com
    proto: both
    sweep: "true"
    format: sarif
    output-file: mlmtu.sarif

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: mlmtu.sarif
```

### Fleet Auditing, TLS Record Splitting & Regression Diffing

```bash
# Audit every A/AAAA VIP behind a hostname and flag asymmetric backends
mlmtu --target cloudflare.com --all-ips --concurrency 4

# Audit one specific VIP/origin IP while keeping real SNI & X.509 validation
mlmtu --target api.example.com --connect-to 198.51.100.10

# Split the hybrid ClientHello across multiple 0x16 TLS records (RFC 8446 §5.1)
mlmtu --target cloudflare.com --tls-record-size 512 --mtu-chunk 16384

# Audit an internal PKI endpoint with a corporate root CA, ALPN h2, and TLS 1.3 PSK+PQC resumption
mlmtu --target internal.corp --ca-cert corp-root.pem --alpn h2,http/1.1 --test-resumption

# Pinpoint the functional UDP initial MTU ceiling over QUIC/HTTP/3 (1228..=1500 B)
mlmtu --target cloudflare.com -4 --proto quic --quic-sweep

# Audit a list of targets concurrently (supports host, host:port, [ipv6]:port, # comments)
mlmtu --file targets.txt --concurrency 8 --proto both --format json > today.json

# Gate CI/CD on historical PQC or segmentation regressions (exits 2 on regression, 0 otherwise)
mlmtu diff baseline.json today.json --format sarif > regressions.sarif
```

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--target <HOST>` | — | Target hostname (SNI) or IP literal (mutually exclusive with `--file`). |
| `--file <PATH>` | — | Newline-delimited target list for concurrent batch auditing. |
| `--port <PORT>` | `443` | Target TCP/UDP port (also default port for `--file` entries). |
| `--proto <PROTO>` | `tcp` | Protocol mode: `tcp`, `quic`, or `both`. |
| `--group <GROUP>` | `x25519mlkem768` | Hybrid PQC group: `x25519mlkem768`, `secp256r1mlkem768`, or `secp384r1mlkem1024`. |
| `-4`, `--ipv4` | `false` | Resolve and connect over IPv4 only. |
| `-6`, `--ipv6` | `false` | Resolve and connect over IPv6 only. |
| `--all-ips` | `false` | Audit every resolved `A`/`AAAA` address for `--target` and flag per-IP verdict asymmetries. |
| `--connect-to <IP>` | none | Connect directly to `<IP>` while preserving `--target` as TLS SNI and X.509 certificate hostname. |
| `--mtu-chunk <BYTES>` | `512` | Maximum bytes per TCP write in the segmented hybrid probe (`> 0`). |
| `--tls-record-size <BYTES>` | none | Cap TLS 1.3 handshake record size (`32..=16389` B, RFC 8446 §5.1) on segmented TCP probes, splitting `ClientHello` across multiple `0x16` TLS records. |
| `--quic-initial-mtu <BYTES>` | `1228` | Initial QUIC IP-layer MTU (`>= 1228`, RFC 9000 §14.1). |
| `--quic-sweep` | `false` | Sweep ascending QUIC initial MTUs (`1228..=1500` B) with binary search to pinpoint UDP MTU ceiling. |
| `--alpn <LIST>` | none | Comma-separated ALPN protocol list for TCP probes (e.g. `h2,http/1.1`, RFC 7301). |
| `--ca-cert <PATH>` | none | PEM file with additional corporate/private root CAs appended to `webpki-roots` (conflicts with `--insecure`). |
| `--test-resumption` | `false` | Run a two-connection TLS 1.3 PSK + hybrid PQC resumption audit (`NewSessionTicket` + resumed `ClientHello`). |
| `--delay-ms <MS>` | none | Optional non-blocking pause between consecutive segments in TCP segmented probes. |
| `--timeout-ms <MS>` | `5000` | Per-probe deadline in milliseconds. |
| `--repeat <N>` | `1` | Repeat the TCP matrix `N` times (`>= 1`); disagreement yields `Inconclusive`. |
| `--sweep` | `false` | Sweep descending TCP write caps (`1400..128` B) and binary-search any failure threshold. |
| `--concurrency <N>` | `4` | Max concurrent target audits for `--file` (`>= 1`). |
| `--format <FMT>` | `table` | Output format: `table`, `json`, or `sarif` (OASIS SARIF 2.1.0). |
| `--json` | `false` | Shorthand alias for `--format json`. |
| `--insecure` | `false` | Skip X.509 certificate chain validation (still verifies `CertificateVerify`). Lab only. |

### Exit Codes (CI/CD Integration)

| Exit Code | Meaning | Verdicts / Modes |
| --- | --- | --- |
| `0` | **Healthy / No Regressions** | `PqcReadyAndFragmentResilient`, `QuicPqcReady`, `diff` with 0 regressions |
| `2` | **PQC Unsupported, Blocked, or Regression** | `MiddleboxFragmentationSuspected`, `LargeClientHelloBlocked`, `ClassicOnlyNoPqcSupport`, `ResumptionBlocked`, `ResumedDowngradedToClassic`, `QuicHybridBlockedOrDropped`, `QuicClassicOnlyNoPqcSupport`, `diff` regressions > 0 |
| `1` | **Unreachable / Inconclusive / Runtime Error** | `EndpointUnreachableOrTlsError`, `QuicUnreachableOrError`, `Inconclusive`, DNS/CLI/config/parse error |

## Architecture & Methodology

- **Zero custom cryptography & pure `aws-lc-rs`:** All TLS 1.3 and QUIC cryptographic operations delegate to `rustls` (`0.23`) and `s2n-quic` (`1.94` via `s2n-quic-rustls`) backed exclusively by `aws-lc-rs`. `ring` is completely absent across all targets and dev-dependencies, enforced on every CI push via `cargo tree -e all --target all -i ring`.
- **Why `s2n-quic` over `quinn`:** `s2n-quic` natively exposes `on_key_exchange_group` from `rustls` (without unstable feature flags), provides a typed zero-overhead event subscriber (`DatagramSent`, `PacketSent` including RFC 9002 §6.2 PTO retransmissions, `PacketReceived` including `Retry`, `PacketLost`, `MtuUpdated`), supports `with_initial_mtu` + `with_gso_disabled()` (and a `#![forbid(unsafe_code)]` `MtuPinnedUdpIo` provider on Windows/macOS so `--quic-sweep` operates consistently across all 3 OSes), and keeps the entire dependency tree 100% `ring`-free on every target.
- **Versioned JSON contract (`schema_version`):** Reports emit `schema_version: 1` while retaining full backwards-compatible deserialization (`#[serde(default)]`) for legacy `v0.2.0`–`v0.4.0` snapshots, enforced by committed golden fixtures in `tests/fixtures/` and `tests/json_compat.rs`.
- **Bidirectional passive TLS record telemetry (`FragmentedStream`):** Wraps `tokio::net::TcpStream` with `TCP_NODELAY`, caps outbound writes, supports optional TLS 1.3 record-level splitting via `rustls::ClientConfig::max_fragment_size` (`--tls-record-size`), and passively parses outbound `ClientHello` record counts/bytes (including multi-record flights), inbound `ServerHello` record bytes, RFC 8446 §4.1.4 `HelloRetryRequest` magic random detection, `time_to_first_server_byte_us`, and `read_syscalls` using lock-free `Arc`-shared atomics (`MetricsHandle`), alongside server certificate chain DER sizing from `rustls::Connection::peer_certificates()`.
- **Typed failure classification (`FailureKind`):** Inspects `rustls::Error`, `io::ErrorKind`, and QUIC `CRYPTO_ERROR` (`0x0100..=0x01FF`, RFC 9001 §4.8) to distinguish explicit TLS alerts (`TlsAlert`) from silent path drops (`PeerReset`, `PeerEof`, `Timeout`), certificate errors (`CertificateRejected`), and connect failures (`TcpConnect`).
- **Strict safety invariants:** `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, and compile-time denial of `unwrap_used`, `expect_used`, `panic`, `todo`, and `unimplemented` outside `#[cfg(test)]`.

## Scope & Limitations

- **Layer 4 TCP segmentation vs. Layer 3 IP fragmentation:** TCP probes operate in user space over standard TCP sockets (Layer 4). Capping write sizes with `TCP_NODELAY` exercises multi-segment TLS `ClientHello` delivery, **not** IPv4/IPv6 datagram fragmentation (Layer 3). Testing actual IP-level fragmentation or ICMP PMTUD black holes requires raw sockets or kernel interface MTU tuning.
- **Why `SO_RCVBUF` receive-window shrinking is intentionally omitted:** Operating system kernels double, clamp, or dynamically auto-tune `SO_RCVBUF` differently across Linux (`tcp_rmem` / `tcp_moderate_rcvbuf`), Windows (AFD Receive Window Auto-Tuning), and macOS (XNU cluster rounding). Exposing a flag claiming to advertise an exact small TCP `rwnd` via `SO_RCVBUF` would produce misleading, non-portable results. Instead, `mlmtu` measures real, portable server-flight telemetry (`server_hello_bytes`, `bytes_received`, `read_syscalls`, `time_to_first_server_byte_us`).
- **Kernel & NIC coalescing:** Even with `TCP_NODELAY` (and `with_gso_disabled()` on QUIC), OS stacks or virtual NICs can coalesce back-to-back TCP writes; pass `--delay-ms 10` to space TCP chunks in time.
- **`--insecure` flag:** Disables X.509 trust-chain and hostname checks (RFC 8446 §4.4.2.4) while still verifying `CertificateVerify` signatures (§4.4.3) via `aws-lc-rs`. Never treat `--insecure` as peer authentication.

## Security & Contributing

- Security policy and responsible disclosure: [SECURITY.md](SECURITY.md)
- Contributing guidelines: [CONTRIBUTING.md](CONTRIBUTING.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE).
