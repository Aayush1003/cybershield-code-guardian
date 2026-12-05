# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Security & Privacy Guarantees

CyberShield Code Guardian is built with a zero-telemetry, local-first security model:

- **Offline by design**: No network requests, telemetry, or external uploads are performed.
- **Zero third-party runtime dependencies**: Uses only the Python standard library to minimize supply-chain risk.
- **Bounded filesystem scans**: Enforces per-file size, total byte budget, file count, and directory depth limits.
- **Symlink & path traversal protection**: Refuses symlink targets, skips symlinked files/directories during traversal, and verifies paths remain inside the scan root.
- **Secret-safe reporting**: Masks matched credentials and strips terminal control characters from snippets in text, JSON, and SARIF outputs.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories for this repository (`Security` -> `Advisories` -> `Report a vulnerability`) with:

- Affected version and environment details
- Minimal reproduction steps or proof of concept
- Impact assessment and any suggested remediation

We aim to acknowledge reports within 72 hours and provide a fix or mitigation plan promptly.
