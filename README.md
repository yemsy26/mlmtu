# mlmtu

[![CI](https://github.com/yemsy26/mlmtu/actions/workflows/ci.yml/badge.svg)](https://github.com/yemsy26/mlmtu/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.75%2B%20%7C%20stable-orange.svg)](https://www.rust-lang.org/)

Auditable network diagnostic CLI for evaluating TLS 1.3 (**RFC 8446**) endpoint resilience under hybrid post-quantum key exchange (**`X25519MLKEM768`** / **FIPS 203**) and **ClientHello fragmentation** / **TCP segmentation** through **middleboxes**, firewalls, and WAFs.

## Problem

Hybrid post-quantum key agreement (`X25519MLKEM768`, IANA `NamedGroup` `0x11EC`, `draft-ietf-tls-ecdhe-mlkem`) embeds a 1,184-byte ML-KEM-768 encapsulation key (**FIPS 203**) alongside the 32-byte X25519 public key inside the TLS 1.3 `ClientHello` `key_share` extension (**RFC 8446**, Section 4.2.8). That pushes the `ClientHello` past 1,400 bytes—exceeding a single standard Ethernet TCP MSS (~1,460 B on IPv4, ~1,440 B on IPv6, and smaller across VPN/PPPoE tunnels).

Although RFC 8446 Section 5.1 explicitly allows TLS records and handshake messages to span multiple TCP segments, legacy firewalls, WAFs, load balancers, and DPI middleboxes frequently assume a `ClientHello` fits inside the first TCP packet and drop, reset, or stall connections when **ClientHello fragmentation** across TCP segments occurs.

`mlmtu` separates server-side PQC support from path/middlebox interference by executing a deterministic four-probe matrix against a single resolved endpoint IP:

1. **Classic baseline** — TLS 1.3 offering only `X25519` (`0x001D`), unsegmented (small `ClientHello`).
2. **Hybrid PQC (full)** — TLS 1.3 offering only `X25519MLKEM768` (`0x11EC`), unsegmented (large `ClientHello`).
3. **Hybrid PQC (segmented)** — TLS 1.3 offering only `X25519MLKEM768` (`0x11EC`), with every outbound TCP write capped at `--mtu-chunk` bytes (and optional `--delay-ms` pacing).
4. **Browser-style (full)** — TLS 1.3 offering `X25519MLKEM768` with `X25519` fallback (mirroring Chrome/Firefox defaults). If a classic-only server negotiates `X25519`, the large `ClientHello` crossed the path (`ClassicOnlyNoPqcSupport`); if both large offers fail silently without a TLS alert (`PeerReset`, `PeerEof`, or `Timeout`), the path itself is blocking large `ClientHello` flights (`LargeClientHelloBlocked`).

Optional `--repeat <N>` enforces unanimous verdict consensus across multiple runs to guard against transient packet loss, and `--sweep` probes descending TCP write caps (`1400..128 B`) with binary search to pinpoint the exact breaking chunk size.

## Example Output

### Terminal table (with `--sweep`)

```text
$ mlmtu --target cloudflare.com -4 --sweep
mlmtu v0.2.0 | target cloudflare.com (104.16.132.229:443) | segmentation cap 512 B
┌──────────────────────┬────────────────────────┬────────┬──────────────────┬─────────────────┬────────────┬────────────┬──────────────┬──────────────┬────────────────┐
│ Test                 ┆ Offered Groups         ┆ Status ┆ Negotiated Group ┆ ClientHello (B) ┆ Bytes Sent ┆ TCP Writes ┆ Latency (ms) ┆ Failure Kind ┆ Failure Reason │
╞══════════════════════╪════════════════════════╪════════╪══════════════════╪═════════════════╪════════════╪════════════╪══════════════╪══════════════╪════════════════╡
│ Classic baseline     ┆ X25519                 ┆ PASS   ┆ X25519           ┆ 237             ┆ 317        ┆ 3          ┆ 74.56        ┆ -            ┆ -              │
│ Hybrid PQC (full)    ┆ X25519MLKEM768         ┆ PASS   ┆ X25519MLKEM768   ┆ 1421            ┆ 1501       ┆ 3          ┆ 48.78        ┆ -            ┆ -              │
│ Hybrid PQC (512 B)   ┆ X25519MLKEM768         ┆ PASS   ┆ X25519MLKEM768   ┆ 1421            ┆ 1501       ┆ 5          ┆ 49.23        ┆ -            ┆ -              │
│ Browser-style (full) ┆ X25519MLKEM768, X25519 ┆ PASS   ┆ X25519MLKEM768   ┆ 1459            ┆ 1539       ┆ 3          ┆ 53.47        ┆ -            ┆ -              │
└──────────────────────┴────────────────────────┴────────┴──────────────────┴─────────────────┴────────────┴────────────┴──────────────┴──────────────┴────────────────┘
ClientHello overhead (hybrid - classic): +1184 B
Verdict: PqcReadyAndFragmentResilient
X25519MLKEM768 was negotiated both unsegmented (1501 B in 3 TCP writes) and segmented at 512 B (1501 B in 5 TCP writes). The hybrid ClientHello overhead was +1184 B relative to the X25519 baseline.

Chunk-size sweep:
┌───────────┬────────┬────────────┬──────────────┬──────────────┐
│ Chunk (B) ┆ Status ┆ TCP Writes ┆ Latency (ms) ┆ Failure Kind │
╞═══════════╪════════╪════════════╪══════════════╪══════════════╡
│ 1400      ┆ PASS   ┆ 4          ┆ 47.73        ┆ -            │
│ 1200      ┆ PASS   ┆ 4          ┆ 49.59        ┆ -            │
│ 1024      ┆ PASS   ┆ 4          ┆ 49.65        ┆ -            │
│ 768       ┆ PASS   ┆ 4          ┆ 49.65        ┆ -            │
│ 512       ┆ PASS   ┆ 5          ┆ 49.33        ┆ -            │
│ 256       ┆ PASS   ┆ 8          ┆ 53.74        ┆ -            │
│ 128       ┆ PASS   ┆ 14         ┆ 49.60        ┆ -            │
└───────────┴────────┴────────────┴──────────────┴──────────────┘
Resilient down to 128 B (no failures observed)
```

### JSON (`--repeat 2 --json`)

```json
{
  "tool_version": "0.2.0",
  "target_host": "cloudflare.com",
  "target_addr": "104.16.132.229:443",
  "mtu_chunk_size": 512,
  "runs": 2,
  "verdict_consistent": true,
  "run_verdicts": [
    "PqcReadyAndFragmentResilient",
    "PqcReadyAndFragmentResilient"
  ],
  "baseline_classic": {
    "profile_requested": "ClassicX25519",
    "succeeded": true,
    "negotiated_kx_group": "X25519",
    "negotiated_cipher_suite": "TLS13_AES_256_GCM_SHA384",
    "protocol_version": "TLSv1_3",
    "handshake_duration_us": 47309,
    "bytes_sent": 317,
    "client_hello_bytes": 237,
    "bytes_received": 2876,
    "write_syscalls": 3,
    "failure_reason": null,
    "failure_kind": null
  },
  "hybrid_pqc_full": {
    "profile_requested": "HybridX25519MlKem768",
    "succeeded": true,
    "negotiated_kx_group": "X25519MLKEM768",
    "negotiated_cipher_suite": "TLS13_AES_256_GCM_SHA384",
    "protocol_version": "TLSv1_3",
    "handshake_duration_us": 49434,
    "bytes_sent": 1501,
    "client_hello_bytes": 1421,
    "bytes_received": 3965,
    "write_syscalls": 3,
    "failure_reason": null,
    "failure_kind": null
  },
  "hybrid_pqc_fragmented": {
    "profile_requested": "HybridX25519MlKem768",
    "succeeded": true,
    "negotiated_kx_group": "X25519MLKEM768",
    "negotiated_cipher_suite": "TLS13_AES_256_GCM_SHA384",
    "protocol_version": "TLSv1_3",
    "handshake_duration_us": 56733,
    "bytes_sent": 1501,
    "client_hello_bytes": 1421,
    "bytes_received": 3965,
    "write_syscalls": 5,
    "failure_reason": null,
    "failure_kind": null
  },
  "browser_like_fallback": {
    "profile_requested": "BrowserLikeHybridWithFallback",
    "succeeded": true,
    "negotiated_kx_group": "X25519MLKEM768",
    "negotiated_cipher_suite": "TLS13_AES_256_GCM_SHA384",
    "protocol_version": "TLSv1_3",
    "handshake_duration_us": 52186,
    "bytes_sent": 1539,
    "client_hello_bytes": 1459,
    "bytes_received": 3965,
    "write_syscalls": 3,
    "failure_reason": null,
    "failure_kind": null
  },
  "client_hello_overhead_bytes": 1184,
  "verdict": "PqcReadyAndFragmentResilient",
  "verdict_summary": "X25519MLKEM768 was negotiated both unsegmented (1501 B in 3 TCP writes) and segmented at 512 B (1501 B in 5 TCP writes). The hybrid ClientHello overhead was +1184 B relative to the X25519 baseline.",
  "sweep": null
}
```

## Installation & Usage

### Install from GitHub

Requires a stable Rust toolchain (edition 2021) and `cmake` (for building `aws-lc-sys`).

```bash
cargo install --git https://github.com/yemsy26/mlmtu.git
```

Or install from a local clone:

```bash
git clone https://github.com/yemsy26/mlmtu.git
cd mlmtu
cargo install --path .
```

Prebuilt binaries for Linux (`x86_64`), Windows (`x86_64`), and macOS (`x86_64` / `aarch64`) with `SHA256SUMS` verification are published on the [GitHub Releases](https://github.com/yemsy26/mlmtu/releases) page.

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--target <HOST>` | *(required)* | Target hostname (used for DNS resolution and TLS SNI) or IP literal. |
| `--port <PORT>` | `443` | Target TCP port. |
| `-4`, `--ipv4` | `false` | Resolve and connect over IPv4 only (mutually exclusive with `-6`). |
| `-6`, `--ipv6` | `false` | Resolve and connect over IPv6 only (mutually exclusive with `-4`). |
| `--mtu-chunk <BYTES>` | `512` | Maximum bytes per TCP write in the segmented hybrid probe (`> 0`). |
| `--delay-ms <MS>` | none | Optional non-blocking pause between consecutive segments in segmented probes. |
| `--timeout-ms <MS>` | `5000` | Per-probe deadline covering TCP connect and TLS handshake. |
| `--repeat <N>` | `1` | Repeat the full matrix `N` times (`>= 1`); disagreement yields `Inconclusive`. |
| `--sweep` | `false` | Sweep descending TCP write caps (`1400..128` B) and binary-search any failure threshold. |
| `--insecure` | `false` | Skip X.509 certificate chain and hostname verification (still verifies `CertificateVerify` signatures). Lab/self-signed endpoints only. |
| `--json` | `false` | Emit the full `ProbeMatrixReport` as pretty-printed JSON. |

### Exit Codes (CI/CD Integration)

`mlmtu` exposes deterministic exit codes so it can gate deployments or run as a scheduled middlebox regression check in CI/CD pipelines:

| Exit Code | Meaning | Verdicts |
| --- | --- | --- |
| `0` | **PQC Ready & Fragment Resilient** | `PqcReadyAndFragmentResilient` |
| `2` | **PQC Unsupported or Middlebox / Large-ClientHello Block** | `MiddleboxFragmentationSuspected`, `LargeClientHelloBlocked`, `ClassicOnlyNoPqcSupport` |
| `1` | **Unreachable / Inconclusive / Runtime Error** | `EndpointUnreachableOrTlsError`, `Inconclusive`, DNS/CLI/config error |

```bash
# Example CI gate: 3-run consensus over IPv4 + chunk-size sweep
mlmtu --target api.example.com -4 --mtu-chunk 512 --delay-ms 10 --repeat 3 --sweep --json > pqc-audit.json
```

## Architecture & Methodology

- **Zero custom cryptography:** All TLS 1.3 framing, `X25519`, and `ML-KEM-768` (**FIPS 203**) operations are delegated to `rustls` (`0.23`) backed exclusively by `aws-lc-rs` (`ring` is absent from the dependency tree). Each probe builds a `CryptoProvider` with an explicit `kx_groups` list (`[X25519]`, `[X25519MLKEM768]`, or `[X25519MLKEM768, X25519]`) and restricts protocol versions to TLS 1.3 only, preventing silent downgrade to TLS 1.2.
- **Typed failure classification (`FailureKind`):** Inspects `rustls::Error` (wrapped inside `std::io::Error`) and OS `io::ErrorKind` to distinguish explicit TLS alerts (`TlsAlert`) from silent path failures (`PeerReset`, `PeerEof`, `Timeout`), certificate errors (`CertificateRejected`), and TCP connect failures (`TcpConnect`).
- **Single-IP resolution (`IpFamily`):** The CLI resolves `--target` once before running the matrix (optionally filtered with `-4` or `-6`) so all handshakes hit the same backend IP instead of drifting across round-robin DNS records.
- **Instrumented TCP segmentation (`FragmentedStream`):** Wraps `tokio::net::TcpStream` with `TCP_NODELAY` enabled to suppress Nagle coalescing. Each `AsyncWrite::poll_write` caps the slice passed to the inner socket at `max_chunk_size` bytes, passively records the exact initial TLS `ClientHello` record length (`client_hello_bytes`, RFC 8446 Section 5.1) from the first 6 outbound bytes without altering payload data, and optionally arms a non-blocking `tokio::time::Sleep` before the next write.
- **Failure-resilient telemetry (`MetricsHandle`):** Counters (`bytes_written`, `bytes_read`, `write_syscalls`, `read_syscalls`, `client_hello_record_bytes`) are stored in lock-free `Arc`-shared atomics, so wire measurements remain available even when `TlsConnector::connect` consumes and drops the stream on a TLS alert, TCP reset, or timeout.
- **Strict safety invariants:** `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, and compile-time denial of `unwrap_used`, `expect_used`, `panic`, `todo`, and `unimplemented` outside `#[cfg(test)]`.

## Scope & Limitations

- **Layer 4 TCP segmentation vs. Layer 3 IP fragmentation:** `mlmtu` operates strictly in user space over standard TCP sockets (Layer 4). Capping write sizes with `TCP_NODELAY` encourages the OS TCP stack to emit smaller TCP segments (simulating a lower path MSS and multi-segment TLS `ClientHello` delivery), **not** IPv4/IPv6 datagram fragmentation (Layer 3). Testing actual IP-level fragmentation or PMTUD black holes (ICMP `Fragmentation Needed` / `Packet Too Big` drops) requires raw sockets or kernel-level interface MTU configuration.
- **Kernel & NIC coalescing:** Even with `TCP_NODELAY` enabled, OS TCP stacks, virtualised NICs, or TSO/GSO offload engines can occasionally coalesce back-to-back writes when the congestion window is open or retransmissions occur. Passing `--delay-ms` (e.g. `--delay-ms 10`) spaces writes in time so consecutive chunks are flushed as distinct segments. The `TCP Writes` column reports `write_syscalls` observed at the `AsyncWrite` boundary.
- **Evidence-only verdicts:** Verdicts are derived strictly from observed handshakes. Use `--repeat 3` to require consensus across repetitions when testing lossy or rate-limited paths.
- **`--insecure` flag:** Disables X.509 trust-chain and hostname checks (RFC 8446, Section 4.4.2.4) while still verifying the `CertificateVerify` handshake signature (Section 4.4.3) via `aws-lc-rs`. Never treat an `--insecure` run as authenticating the peer.

## Security & Contributing

- Security policy and responsible disclosure: [SECURITY.md](SECURITY.md)
- Contributing guidelines: [CONTRIBUTING.md](CONTRIBUTING.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE).
