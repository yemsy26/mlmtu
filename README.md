# mlmtu

[![CI](https://github.com/yemsy26/mlmtu/actions/workflows/ci.yml/badge.svg)](https://github.com/yemsy26/mlmtu/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.75%2B%20%7C%20stable-orange.svg)](https://www.rust-lang.org/)

Auditable network diagnostic CLI for evaluating TLS 1.3 (**RFC 8446**) endpoint resilience under hybrid post-quantum key exchange (**`X25519MLKEM768`** / **FIPS 203**) and **ClientHello fragmentation** / **TCP segmentation** through **middleboxes**, firewalls, and WAFs.

## Problem

Hybrid post-quantum key agreement (`X25519MLKEM768`, IANA `NamedGroup` `0x11EC`, `draft-ietf-tls-ecdhe-mlkem`) embeds a 1,184-byte ML-KEM-768 encapsulation key (**FIPS 203**) alongside the 32-byte X25519 public key inside the TLS 1.3 `ClientHello` `key_share` extension (**RFC 8446**, Section 4.2.8). That pushes the `ClientHello` past 1,400 bytes—exceeding a single standard Ethernet TCP MSS (~1,460 B on IPv4, ~1,440 B on IPv6, and smaller across VPN/PPPoE tunnels).

Although RFC 8446 Section 5.1 explicitly allows TLS records and handshake messages to span multiple TCP segments, legacy firewalls, WAFs, load balancers, and DPI middleboxes frequently assume a `ClientHello` fits inside the first TCP packet and drop, reset, or stall connections when **ClientHello fragmentation** across TCP segments occurs.

`mlmtu` isolates this failure mode by executing a deterministic three-probe matrix against a single resolved endpoint IP:

1. **Classic baseline** — TLS 1.3 offering only `X25519` (`0x001D`), unsegmented.
2. **Hybrid PQC (full)** — TLS 1.3 offering only `X25519MLKEM768` (`0x11EC`), unsegmented.
3. **Hybrid PQC (segmented)** — TLS 1.3 offering only `X25519MLKEM768` (`0x11EC`), with every outbound TCP write capped at `--mtu-chunk` bytes (and optional `--delay-ms` pacing).

## Example Output

### Terminal table

```text
$ mlmtu --target cloudflare.com
mlmtu v0.1.0 | target cloudflare.com (104.16.132.229:443) | segmentation cap 512 B
┌──────────────────────────────┬────────────────┬────────┬──────────────────┬────────────┬──────────────┬──────────────┬────────────────┐
│ Test                         ┆ Offered Group  ┆ Status ┆ Negotiated Group ┆ Bytes Sent ┆ TCP Segments ┆ Latency (ms) ┆ Failure Reason │
╞══════════════════════════════╪════════════════╪════════╪══════════════════╪════════════╪══════════════╪══════════════╪════════════════╡
│ Classic baseline             ┆ X25519         ┆ PASS   ┆ X25519           ┆ 317        ┆ 3            ┆ 72.22        ┆ -              │
│ Hybrid PQC (full)            ┆ X25519MLKEM768 ┆ PASS   ┆ X25519MLKEM768   ┆ 1501       ┆ 3            ┆ 50.62        ┆ -              │
│ Hybrid PQC (segmented 512 B) ┆ X25519MLKEM768 ┆ PASS   ┆ X25519MLKEM768   ┆ 1501       ┆ 5            ┆ 53.01        ┆ -              │
└──────────────────────────────┴────────────────┴────────┴──────────────────┴────────────┴──────────────┴──────────────┴────────────────┘
ClientHello overhead (hybrid - classic, client bytes): +1184 B
Verdict: PqcReadyAndFragmentResilient
X25519MLKEM768 was negotiated both unsegmented (1501 B in 3 TCP writes) and segmented at 512 B (1501 B in 5 TCP writes). The hybrid handshake sent +1184 B relative to the X25519 baseline.
```

### JSON (`--json`)

```json
{
  "tool_version": "0.1.0",
  "target_host": "cloudflare.com",
  "target_addr": "104.16.132.229:443",
  "mtu_chunk_size": 512,
  "baseline_classic": {
    "profile_requested": "ClassicX25519",
    "succeeded": true,
    "negotiated_kx_group": "X25519",
    "negotiated_cipher_suite": "TLS13_AES_256_GCM_SHA384",
    "protocol_version": "TLSv1_3",
    "handshake_duration_us": 75009,
    "bytes_sent": 317,
    "bytes_received": 2878,
    "write_syscalls": 3,
    "failure_reason": null
  },
  "hybrid_pqc_full": {
    "profile_requested": "HybridX25519MlKem768",
    "succeeded": true,
    "negotiated_kx_group": "X25519MLKEM768",
    "negotiated_cipher_suite": "TLS13_AES_256_GCM_SHA384",
    "protocol_version": "TLSv1_3",
    "handshake_duration_us": 47987,
    "bytes_sent": 1501,
    "bytes_received": 3965,
    "write_syscalls": 3,
    "failure_reason": null
  },
  "hybrid_pqc_fragmented": {
    "profile_requested": "HybridX25519MlKem768",
    "succeeded": true,
    "negotiated_kx_group": "X25519MLKEM768",
    "negotiated_cipher_suite": "TLS13_AES_256_GCM_SHA384",
    "protocol_version": "TLSv1_3",
    "handshake_duration_us": 52612,
    "bytes_sent": 1501,
    "bytes_received": 3965,
    "write_syscalls": 5,
    "failure_reason": null
  },
  "client_hello_overhead_bytes": 1184,
  "verdict": "PqcReadyAndFragmentResilient",
  "verdict_summary": "X25519MLKEM768 was negotiated both unsegmented (1501 B in 3 TCP writes) and segmented at 512 B (1501 B in 5 TCP writes). The hybrid handshake sent +1184 B relative to the X25519 baseline."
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
| `--mtu-chunk <BYTES>` | `512` | Maximum bytes per TCP write in the segmented hybrid probe (`> 0`). |
| `--delay-ms <MS>` | none | Optional non-blocking pause between consecutive segments in the segmented probe. |
| `--timeout-ms <MS>` | `5000` | Per-probe deadline covering TCP connect and TLS handshake. |
| `--insecure` | `false` | Skip X.509 certificate chain and hostname verification (still verifies `CertificateVerify` signatures). Lab/self-signed endpoints only. |
| `--json` | `false` | Emit the full `ProbeMatrixReport` as pretty-printed JSON. |

### Exit Codes (CI/CD Integration)

`mlmtu` exposes deterministic exit codes so it can gate deployments or run as a scheduled middlebox regression check in CI/CD pipelines:

| Exit Code | Meaning | Verdicts |
| --- | --- | --- |
| `0` | **PQC Ready & Fragment Resilient** | `PqcReadyAndFragmentResilient` |
| `2` | **PQC Unsupported or Middlebox Segmentation Block** | `MiddleboxFragmentationSuspected`, `ClassicOnlyNoPqcSupport` |
| `1` | **Unreachable / Runtime Error** | `EndpointUnreachableOrTlsError`, `Inconclusive`, DNS/CLI/config error |

```bash
# Example CI gate: fail if endpoint lacks X25519MLKEM768 or blocks multi-segment ClientHello
mlmtu --target api.example.com --mtu-chunk 512 --delay-ms 10 --json > pqc-audit.json
```

## Architecture & Methodology

- **Zero custom cryptography:** All TLS 1.3 framing, `X25519`, and `ML-KEM-768` (**FIPS 203**) operations are delegated to `rustls` (`0.23`) backed exclusively by `aws-lc-rs` (`ring` is absent from the dependency tree). Each probe builds a `CryptoProvider` whose `kx_groups` contains a single group (`X25519` or `X25519MLKEM768`) and restricts protocol versions to TLS 1.3 only, preventing silent downgrade to TLS 1.2 or classic fallback.
- **Single-IP resolution:** The CLI resolves `--target` once before running the matrix so all three handshakes hit the same backend IP instead of drifting across round-robin DNS records.
- **Instrumented TCP segmentation (`FragmentedStream`):** Wraps `tokio::net::TcpStream` with `TCP_NODELAY` enabled to suppress Nagle coalescing. Each `AsyncWrite::poll_write` caps the slice passed to the inner socket at `max_chunk_size` bytes and optionally arms a non-blocking `tokio::time::Sleep` before the next write.
- **Failure-resilient telemetry (`MetricsHandle`):** Counters (`bytes_written`, `bytes_read`, `write_syscalls`, `read_syscalls`) are stored in lock-free `Arc`-shared atomics, so byte and segment counts remain available even when `TlsConnector::connect` consumes and drops the stream on a TLS alert, TCP reset, or timeout.
- **Strict safety invariants:** `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, and compile-time denial of `unwrap_used`, `expect_used`, `panic`, `todo`, and `unimplemented` outside `#[cfg(test)]`.

## Scope & Limitations

- **Layer 4 TCP segmentation vs. Layer 3 IP fragmentation:** `mlmtu` operates strictly in user space over standard TCP sockets (Layer 4). Capping write sizes with `TCP_NODELAY` encourages the OS TCP stack to emit smaller TCP segments (simulating a lower path MSS and multi-segment TLS `ClientHello` delivery), **not** IPv4/IPv6 datagram fragmentation (Layer 3). Testing actual IP-level fragmentation or PMTUD black holes (ICMP `Fragmentation Needed` / `Packet Too Big` drops) requires raw sockets or kernel-level interface MTU configuration.
- **Kernel & NIC coalescing:** Even with `TCP_NODELAY` enabled, OS TCP stacks, virtualised NICs, or TSO/GSO offload engines can occasionally coalesce back-to-back writes when the congestion window is open or retransmissions occur. Passing `--delay-ms` (e.g. `--delay-ms 10`) spaces writes in time so consecutive chunks are flushed as distinct segments. The `TCP Segments` column reports `write_syscalls` observed at the `AsyncWrite` boundary.
- **Evidence-only verdicts:** Verdicts are derived strictly from the three sequential handshakes. Transient packet loss, rate limiting, or anycast route shifts between probes can affect individual handshakes; re-running the matrix confirms reproducibility.
- **`--insecure` flag:** Disables X.509 trust-chain and hostname checks (RFC 8446, Section 4.4.2.4) while still verifying the `CertificateVerify` handshake signature (Section 4.4.3) via `aws-lc-rs`. Never treat an `--insecure` run as authenticating the peer.

## Security & Contributing

- Security policy and responsible disclosure: [SECURITY.md](SECURITY.md)
- Contributing guidelines: [CONTRIBUTING.md](CONTRIBUTING.md)

## License

MIT — see [LICENSE](LICENSE).
