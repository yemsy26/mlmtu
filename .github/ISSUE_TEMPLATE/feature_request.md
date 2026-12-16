---
name: Feature Request
about: Propose a new diagnostic capability, output format, or CLI option
title: "[Feature]: "
labels: ["enhancement"]
assignees: []
---

## Problem Statement

Describe the TLS 1.3 / PQC / network diagnostic gap this feature would solve.

## Proposed Solution

Describe the desired CLI flag, library API, or report output (include an example invocation if applicable).

```bash
mlmtu --target example.com ...
```

## Scope & Constraints Check

- Does this remain within user-space Layer 4 TCP / TLS 1.3 diagnostics without requiring custom cryptographic primitives?
- Does it preserve backward compatibility for `--json` output and exit codes (`0` / `2` / `1`)?

## Alternatives Considered

Mention any workarounds or alternative designs you considered.
