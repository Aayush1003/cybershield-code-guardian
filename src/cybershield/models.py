"""Data models for CyberShield scan configuration, findings, and results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    """Ordered finding severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self]

    def meets_threshold(self, threshold: "Severity") -> bool:
        return self.rank >= threshold.rank


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True, slots=True)
class ScanLimits:
    """Bounds applied to every filesystem scan."""

    max_file_bytes: int = 1_048_576  # 1 MiB
    max_total_bytes: int = 50_000_000  # 50 MiB
    max_files: int = 5_000
    max_depth: int = 20

    def __post_init__(self) -> None:
        if self.max_file_bytes <= 0:
            raise ValueError("max_file_bytes must be positive")
        if self.max_total_bytes <= 0:
            raise ValueError("max_total_bytes must be positive")
        if self.max_files <= 0:
            raise ValueError("max_files must be positive")
        if self.max_depth < 0:
            raise ValueError("max_depth must be non-negative")


@dataclass(frozen=True, slots=True)
class Finding:
    """Single secret-safe security finding."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    file_path: str
    line: int
    column: int
    redacted_snippet: str
    remediation: str
    cwe: str = ""


@dataclass(slots=True)
class ScanResult:
    """Aggregated outcome of a bounded local scan."""

    root_name: str
    files_scanned: int = 0
    files_skipped: int = 0
    bytes_scanned: int = 0
    truncated: bool = False
    skipped_reasons: dict[str, int] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    def record_skip(self, reason: str) -> None:
        self.files_skipped += 1
        self.skipped_reasons[reason] = self.skipped_reasons.get(reason, 0) + 1

    def counts_by_severity(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def has_findings_at_or_above(self, threshold: Severity) -> bool:
        return any(f.severity.meets_threshold(threshold) for f in self.findings)
