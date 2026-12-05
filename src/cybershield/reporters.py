"""Text, JSON, and SARIF v2.1.0 output formatters."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import ScanResult, Severity
from .rules import all_rule_metadata

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}

_SARIF_SECURITY_SCORE: dict[str, str] = {
    "critical": "9.5",
    "high": "7.5",
    "medium": "5.0",
    "low": "2.5",
}


def format_text(result: ScanResult) -> str:
    """Format scan findings as a concise, secret-safe terminal report."""
    counts = result.counts_by_severity()
    lines: list[str] = [
        f"CyberShield scan: {result.root_name}",
        (
            f"Files scanned: {result.files_scanned} | "
            f"Files skipped: {result.files_skipped} | "
            f"Findings: {len(result.findings)}"
        ),
        (
            f"Severity breakdown: critical={counts['critical']} "
            f"high={counts['high']} medium={counts['medium']} low={counts['low']}"
        ),
    ]
    if result.truncated:
        lines.append("Warning: scan bounds reached; results may be partial.")

    if not result.findings:
        lines.append("No security issues found.")
        return "\n".join(lines)

    lines.append("")
    for finding in result.findings:
        cwe_part = f" ({finding.cwe})" if finding.cwe else ""
        lines.append(
            f"[{finding.severity.value.upper()}] {finding.rule_id}{cwe_part}: "
            f"{finding.title}"
        )
        lines.append(f"  Location: {finding.file_path}:{finding.line}:{finding.column}")
        lines.append(f"  Snippet:  {finding.redacted_snippet}")
        lines.append(f"  Fix:      {finding.remediation}")

    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    """Format scan findings as deterministic, secret-safe JSON."""
    payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "tool": {
            "name": "cybershield-code-guardian",
            "version": __version__,
        },
        "summary": {
            "root_name": result.root_name,
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
            "bytes_scanned": result.bytes_scanned,
            "truncated": result.truncated,
            "skipped_reasons": result.skipped_reasons,
            "finding_count": len(result.findings),
            "counts_by_severity": result.counts_by_severity(),
        },
        "findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity.value,
                "category": f.category,
                "cwe": f.cwe,
                "file_path": f.file_path,
                "line": f.line,
                "column": f.column,
                "redacted_snippet": f.redacted_snippet,
                "remediation": f.remediation,
            }
            for f in result.findings
        ],
    }
    return json.dumps(payload, indent=2)


def format_sarif(result: ScanResult) -> str:
    """Format scan findings as SARIF v2.1.0 for CI/CD and GitHub Code Scanning."""
    driver_rules = [
        {
            "id": rule["id"],
            "name": rule["title"],
            "shortDescription": {"text": rule["title"]},
            "help": {"text": rule["remediation"]},
            "defaultConfiguration": {
                "level": _SARIF_LEVEL[Severity(rule["severity"])]
            },
            "properties": {
                "category": rule["category"],
                "security-severity": _SARIF_SECURITY_SCORE[rule["severity"]],
                **({"tags": ["security", rule["cwe"]]} if rule["cwe"] else {"tags": ["security"]}),
            },
        }
        for rule in all_rule_metadata()
    ]

    sarif_results = [
        {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {
                "text": f"{f.title}. Snippet: {f.redacted_snippet}. Fix: {f.remediation}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.file_path,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": f.line,
                            "startColumn": f.column,
                        },
                    }
                }
            ],
            "properties": {
                "severity": f.severity.value,
                "category": f.category,
                "cwe": f.cwe,
            },
        }
        for f in result.findings
    ]

    sarif_doc: dict[str, Any] = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cybershield-code-guardian",
                        "version": __version__,
                        "informationUri": "https://github.com/Aayush1003/cybershield-code-guardian",
                        "rules": driver_rules,
                    }
                },
                "results": sarif_results,
                "properties": {
                    "rootName": result.root_name,
                    "filesScanned": result.files_scanned,
                    "filesSkipped": result.files_skipped,
                    "truncated": result.truncated,
                    "countsBySeverity": result.counts_by_severity(),
                },
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
