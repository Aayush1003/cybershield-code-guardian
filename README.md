# cybershield-code-guardian

A privacy-first, local security check for source code—bounded scans, secret-safe findings, JSON/SARIF reports, and CI-ready output.

## Key Security Features

- **100% local & offline**: Zero network calls, zero telemetry, zero external runtime dependencies (Python 3.10+ standard library only).
- **Bounded traversal**: Enforces `--max-file-bytes`, `--max-total-bytes`, `--max-files`, and `--max-depth` limits, and automatically skips binary files and common vendor/build directories.
- **Symlink & path safety**: Skips symlinked files/directories, refuses symlink scan targets and symlink report output paths, and prevents traversal outside the scan root.
- **Secret-safe findings**: Redacts matched secrets/tokens and strips control characters (including ANSI escapes) before printing or exporting reports.
- **CI-ready output**: Supports `text`, `json`, and `sarif` (SARIF v2.1.0) formats with configurable `--fail-on` severity exit codes.

## Installation

From the repository root:

```bash
pip install -e .
```

Or run directly without installing using `PYTHONPATH=src`:

```bash
python -m cybershield scan .
```

## Usage

### Scan a repository or file

```bash
cybershield scan .
cybershield scan ./src --format json --fail-on high
cybershield scan . --format sarif --output results.sarif --fail-on medium
```

### List built-in rules

```bash
cybershield rules
cybershield rules --format json
```

### Options

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--format` | `text` | Output format: `text`, `json`, or `sarif` |
| `--output` | stdout | Write report to a file (refuses symlinks) |
| `--fail-on` | `high` | Exit `1` if findings meet/exceed `none`, `low`, `medium`, `high`, or `critical` |
| `--min-severity` | `low` | Minimum severity to include in report |
| `--max-file-bytes` | `1048576` | Max bytes per file (1 MiB) |
| `--max-total-bytes` | `50000000` | Max total bytes across scan (50 MiB) |
| `--max-files` | `5000` | Max files scanned |
| `--max-depth` | `20` | Max directory depth |
| `--exclude` | none | Repeatable glob pattern to exclude relative paths or filenames |

### Inline Suppression

To suppress an intentional fixture or verified safe line, add an inline comment:

```python
# cybershield: ignore[CS101]
```

## Built-in Rules

- **Secrets (`CS001`–`CS006`)**: Private key blocks, AWS access keys, GitHub tokens, Stripe/Slack/Google API keys, hardcoded JWTs, and hardcoded password/secret assignments (with placeholder filtering).
- **Code Risks (`CS101`–`CS107`)**: `eval`/`exec`, `os.system` / `subprocess(..., shell=True)`, unsafe `pickle`/`yaml.load`, disabled TLS verification, weak MD5/SHA1 hashing, DOM XSS sinks (`innerHTML` / `dangerouslySetInnerHTML`), and `DEBUG=True`.
- **Sensitive Files (`CS201`)**: `.env` files, `.pem`, `.key`, `.p12`, `.pfx`, and SSH private key filenames (excluding `.example`/`.sample`/`.template` files).

## Development & Testing

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

See [SECURITY.md](SECURITY.md) for vulnerability reporting and security guarantees, and [docs/SECURITY_KT.md](docs/SECURITY_KT.md) for a beginner Knowledge Transfer (KT) guide on human-driven and AI-driven security threats and defenses.
