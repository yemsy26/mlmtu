# Contributing to `mlmtu`

Thank you for your interest in contributing to `mlmtu`.

## Engineering Invariants

All pull requests must preserve the crate's core guarantees:

1. **Zero custom cryptography:** Never implement cryptographic primitives. Use `rustls` backed exclusively by `aws-lc-rs` (`ring` must not enter the dependency tree).
2. **Zero panics in production code:** `#![forbid(unsafe_code)]` and compile-time denial of `unwrap_used`, `expect_used`, `panic`, `todo`, and `unimplemented` are enforced outside `#[cfg(test)]`. Propagate errors via `MlmtuError` (`thiserror`) in the library and `anyhow` in the CLI.
3. **Complete documentation:** `#![deny(missing_docs)]` is enabled on the library crate. Public items must have precise technical doc-comments citing RFC 8446 / FIPS 203 where applicable.
4. **Evidence-based diagnostics:** Verdicts must be derived strictly from observed probe telemetry without speculative claims.

## Local Development & Verification

Prerequisites: stable Rust toolchain (edition 2021) and `cmake` (required to build `aws-lc-sys`).

Run the full verification suite before opening a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

Verify that `ring` has not been pulled into the dependency graph:

```bash
cargo tree -e all --target all -i ring
```

## Pull Requests

- Keep changes focused and include deterministic unit or integration tests (`tokio::io::duplex`, local loopback `TcpListener`/`UdpSocket` servers, or golden JSON fixtures under `tests/fixtures/`—no tests that depend on live internet hosts).
- Do not open public issues or pull requests for security vulnerabilities; see [SECURITY.md](SECURITY.md).
