# Security Policy

## Supported Versions

Security fixes are applied to the current minor release line:

| Version | Supported |
| --- | --- |
| `0.5.x` | Yes |
| `0.4.x` | No |
| `0.3.x` | No |
| `0.2.x` | No |
| `0.1.x` | No |

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Please report suspected vulnerabilities privately using [GitHub Private Vulnerability Reporting](https://github.com/yemsy26/mlmtu/security/advisories/new) on `yemsy26/mlmtu`.

Include as much of the following as possible:

- Affected `mlmtu` version or commit SHA
- Reproduction steps, command flags, and minimal test case
- Impact assessment and any suggested remediation

You can expect an initial acknowledgment within 72 hours and coordinated disclosure once a fix is ready.

## Security Scope & Trust Boundaries

- **No hand-rolled cryptography:** `mlmtu` implements zero cryptographic primitives. All TLS 1.3 framing, `X25519`, and `ML-KEM-768` (FIPS 203) operations are delegated exclusively to `rustls` backed by `aws-lc-rs`. Vulnerabilities inside `rustls` or `aws-lc-rs` should also be coordinated with their upstream security teams.
- **Memory safety:** Both the library and binary enforce `#![forbid(unsafe_code)]` and deny panicking APIs (`unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`) in production code at compile time.
- **Diagnostic-only `--insecure` flag vs `--ca-cert`:** For internal/corporate PKIs, prefer `--ca-cert <PEM>` so full X.509 path and hostname validation stays active. Passing `--insecure` intentionally bypasses X.509 certificate chain and hostname validation (RFC 8446, Section 4.4.2.4) while still verifying the `CertificateVerify` handshake signature (Section 4.4.3) via `aws-lc-rs`; treating an `--insecure` run as peer authentication is out of scope and unsafe by design.
- **Dependency hygiene:** Every push and pull request runs `rustsec/audit-check` against `Cargo.lock` to detect known RustSec advisories and CVEs.
