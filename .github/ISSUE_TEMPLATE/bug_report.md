---
name: Bug Report / Middlebox Anomaly
about: Report a bug in mlmtu or an unexpected middlebox/firewall segmentation behavior
title: "[Bug]: "
labels: ["bug"]
assignees: []
---

## Summary

Describe the unexpected behavior or middlebox/firewall anomaly concisely.

## Reproduction Command

```bash
mlmtu --target <HOST> --port 443 --mtu-chunk 512 --json
```

## Environment

- **mlmtu version:** (`mlmtu --version`)
- **OS & architecture:** (e.g., Ubuntu 24.04 x86_64, Windows 11 x86_64, macOS 15 arm64)
- **Rust version (if built from source):** (`rustc --version`)
- **Network path context (optional):** (e.g., corporate firewall, VPN/PPPoE MTU, cloud WAF/ALB, ISP)

## Probe Parameters

- **Target host / service (redact if private):**
- **`--proto` / `--group` / `-4` or `-6` / `--all-ips` / `--connect-to` / `--alpn`:**
- **`--mtu-chunk` / `--tls-record-size` / `--quic-initial-mtu` / `--quic-sweep`:**
- **`--delay-ms` / `--timeout-ms` / `--test-resumption`:**
- **`--repeat` / `--sweep`:**
- **`--ca-cert` or `--insecure` used?** Yes / No

## JSON Output (`--json`)

Paste the full `--json` output here (redact internal IPs or private hostnames if needed):

```json
{
}
```

## Expected vs. Actual Behavior

- **Expected:**
- **Actual:**
