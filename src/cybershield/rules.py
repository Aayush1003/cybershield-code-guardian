"""Built-in static security rules for secrets, dangerous code, and sensitive files."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Pattern

from .models import Severity

_PLACEHOLDER_VALUES = frozenset(
    {
        "changeme",
        "change_me",
        "change-me",
        "example",
        "placeholder",
        "dummy",
        "test",
        "testing",
        "sample",
        "secret",
        "password",
        "your_api_key",
        "your-api-key",
        "your_secret_here",
        "replace_me",
        "todo",
        "none",
        "null",
    }
)

_INLINE_IGNORE_RE = re.compile(
    r"cybershield:\s*ignore(?:\[([A-Za-z0-9_,\s-]+)\])?"
)


@dataclass(frozen=True, slots=True)
class LineRule:
    """Single-line regex-based security rule."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    pattern: Pattern[str]
    remediation: str
    cwe: str = ""
    redact_match: bool = False
    secret_group: int = 0
    ignore_placeholders: bool = False
    skip_doc_files: bool = False


@dataclass(frozen=True, slots=True)
class FileRule:
    """Filename or path-based security rule."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    remediation: str
    cwe: str = ""
    exact_names: frozenset[str] = frozenset()
    suffixes: tuple[str, ...] = ()
    excluded_suffixes: tuple[str, ...] = ()


LINE_RULES: tuple[LineRule, ...] = (
    LineRule(
        rule_id="CS001",
        title="Private key material detected",
        severity=Severity.CRITICAL,
        category="secret",
        pattern=re.compile(
            r"-----BEGIN " + r"(?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        remediation="Remove private keys from source control and rotate the compromised key.",
        cwe="CWE-798",
        redact_match=True,
    ),
    LineRule(
        rule_id="CS002",
        title="AWS access key ID detected",
        severity=Severity.CRITICAL,
        category="secret",
        pattern=re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        remediation="Revoke the AWS access key in IAM and inject credentials via roles or environment variables.",
        cwe="CWE-798",
        redact_match=True,
        secret_group=1,
    ),
    LineRule(
        rule_id="CS003",
        title="GitHub personal access token detected",
        severity=Severity.CRITICAL,
        category="secret",
        pattern=re.compile(
            r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"
        ),
        remediation="Revoke the token in GitHub Settings and store secrets in GitHub Actions Secrets or a vault.",
        cwe="CWE-798",
        redact_match=True,
        secret_group=1,
    ),
    LineRule(
        rule_id="CS004",
        title="Provider API token detected",
        severity=Severity.CRITICAL,
        category="secret",
        pattern=re.compile(
            r"\b(sk_live_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b"
        ),
        remediation="Revoke the API key with the provider and load credentials from a secret manager.",
        cwe="CWE-798",
        redact_match=True,
        secret_group=1,
    ),
    LineRule(
        rule_id="CS005",
        title="Hardcoded JWT token detected",
        severity=Severity.HIGH,
        category="secret",
        pattern=re.compile(
            r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
        ),
        remediation="Remove hardcoded JWTs from source files and generate or fetch tokens at runtime.",
        cwe="CWE-798",
        redact_match=True,
        secret_group=1,
    ),
    LineRule(
        rule_id="CS006",
        title="Hardcoded credential or secret assignment",
        severity=Severity.HIGH,
        category="secret",
        pattern=re.compile(
            r"(?i)\b(?:api_?key|secret_?key|access_?token|auth_?token|client_?secret|private_?key|db_?password|password|passwd)\b"
            r"\s*[:=]\s*['\"]([^'\"\r\n]{8,128})['\"]"
        ),
        remediation="Move credentials out of source code into environment variables or a dedicated secret manager.",
        cwe="CWE-798",
        redact_match=True,
        secret_group=1,
        ignore_placeholders=True,
    ),
    LineRule(
        rule_id="CS101",
        title="Dynamic code execution via eval/exec",
        severity=Severity.HIGH,
        category="code",
        pattern=re.compile(r"\b(?:eval|exec)\s*\("),
        remediation="Replace eval/exec with ast.literal_eval or explicit parsing logic.",
        cwe="CWE-95",
        skip_doc_files=True,
    ),
    LineRule(
        rule_id="CS102",
        title="Shell command execution risk",
        severity=Severity.HIGH,
        category="code",
        pattern=re.compile(
            r"(?:\bos\.system\s*\(|\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^#\r\n]*\bshell\s*=\s*True\b)"
        ),
        remediation="Pass an argument list with shell=False to subprocess APIs instead of invoking a shell.",
        cwe="CWE-78",
        skip_doc_files=True,
    ),
    LineRule(
        rule_id="CS103",
        title="Unsafe deserialization call",
        severity=Severity.HIGH,
        category="code",
        pattern=re.compile(
            r"(?:\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^#\r\n]*\b(?:SafeLoader|CSafeLoader)\b))"
        ),
        remediation="Use json or yaml.safe_load instead of pickle or unrestricted yaml.load on untrusted input.",
        cwe="CWE-502",
        skip_doc_files=True,
    ),
    LineRule(
        rule_id="CS104",
        title="TLS certificate verification disabled",
        severity=Severity.MEDIUM,
        category="code",
        pattern=re.compile(
            r"(?:\bverify\s*=\s*False\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0['\"]|\bssl\._create_unverified_context\b)"
        ),
        remediation="Enable TLS certificate verification and configure trusted CA bundles instead of disabling checks.",
        cwe="CWE-295",
        skip_doc_files=True,
    ),
    LineRule(
        rule_id="CS105",
        title="Weak cryptographic hash function (MD5/SHA1)",
        severity=Severity.MEDIUM,
        category="code",
        pattern=re.compile(r"\bhashlib\.(?:md5|sha1)\s*\("),
        remediation="Use SHA-256/SHA-3 for integrity checks or Argon2/scrypt/PBKDF2 for passwords.",
        cwe="CWE-328",
        skip_doc_files=True,
    ),
    LineRule(
        rule_id="CS106",
        title="Potential DOM XSS sink",
        severity=Severity.HIGH,
        category="code",
        pattern=re.compile(r"(?:\.innerHTML\s*=|\bdangerouslySetInnerHTML\b)"),
        remediation="Use textContent or sanitize HTML with a strict allowlist before rendering into the DOM.",
        cwe="CWE-79",
        skip_doc_files=True,
    ),
    LineRule(
        rule_id="CS107",
        title="Debug mode enabled in configuration or code",
        severity=Severity.MEDIUM,
        category="code",
        pattern=re.compile(r"\b(?:DEBUG|debug)\s*=\s*True\b"),
        remediation="Ensure debug mode is disabled in production and controlled via environment configuration.",
        cwe="CWE-215",
        skip_doc_files=True,
    ),
)


FILE_RULES: tuple[FileRule, ...] = (
    FileRule(
        rule_id="CS201",
        title="Sensitive environment or private key file present",
        severity=Severity.HIGH,
        category="config",
        remediation="Exclude sensitive .env and key files from repositories (.gitignore) and rotate exposed credentials.",
        cwe="CWE-200",
        exact_names=frozenset(
            {
                ".env",
                ".env.local",
                ".env.production",
                ".env.staging",
                "id_rsa",
                "id_dsa",
                "id_ecdsa",
                "id_ed25519",
            }
        ),
        suffixes=(".pem", ".key", ".p12", ".pfx"),
        excluded_suffixes=(".example", ".sample", ".template"),
    ),
)


def is_placeholder_secret(value: str) -> bool:
    """Return True if a matched credential string looks like a benign placeholder."""
    lowered = value.strip().lower()
    if not lowered:
        return True
    if lowered in _PLACEHOLDER_VALUES:
        return True
    if all(ch in "*xX._-" for ch in lowered):
        return True
    if lowered.startswith("<") and lowered.endswith(">"):
        return True
    if lowered.startswith("${") and lowered.endswith("}"):
        return True
    if any(token in lowered for token in ("example", "placeholder", "your_", "your-", "changeme", "dummy")):
        return True
    return False


def is_line_suppressed(line: str, rule_id: str) -> bool:
    """Check if the line carries an inline suppression comment for the given rule."""
    match = _INLINE_IGNORE_RE.search(line)
    if not match:
        return False
    rule_list = match.group(1)
    if not rule_list:
        return True
    suppressed = {item.strip().upper() for item in rule_list.split(",") if item.strip()}
    return rule_id.upper() in suppressed


def all_rule_metadata() -> list[dict[str, str]]:
    """Return rule metadata suitable for CLI listing and SARIF tool definitions."""
    items: list[dict[str, str]] = []
    for rule in LINE_RULES:
        items.append(
            {
                "id": rule.rule_id,
                "title": rule.title,
                "severity": rule.severity.value,
                "category": rule.category,
                "cwe": rule.cwe,
                "remediation": rule.remediation,
            }
        )
    for file_rule in FILE_RULES:
        items.append(
            {
                "id": file_rule.rule_id,
                "title": file_rule.title,
                "severity": file_rule.severity.value,
                "category": file_rule.category,
                "cwe": file_rule.cwe,
                "remediation": file_rule.remediation,
            }
        )
    return items
