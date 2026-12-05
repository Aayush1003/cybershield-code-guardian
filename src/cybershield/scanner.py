"""Bounded, symlink-safe local filesystem scanner."""

from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import Iterable

from .models import Finding, ScanLimits, ScanResult, Severity
from .redaction import redact_line
from .rules import FILE_RULES, LINE_RULES, is_line_suppressed, is_placeholder_secret

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        ".venv",
        "venv",
        "env",
        ".tox",
        ".eggs",
        "dist",
        "build",
    }
)

_BINARY_PROBE_BYTES = 8192
_DOC_SUFFIXES: frozenset[str] = frozenset({".md", ".markdown", ".rst", ".txt", ".adoc"})


def _matches_exclude(rel_posix: str, patterns: Iterable[str]) -> bool:
    for pattern in patterns:
        if fnmatch.fnmatch(rel_posix, pattern) or fnmatch.fnmatch(
            Path(rel_posix).name, pattern
        ):
            return True
    return False


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.resolve(strict=True).relative_to(root)
        return True
    except (OSError, ValueError):
        return False


def _check_file_rules(
    rel_posix: str,
    filename: str,
    min_severity: Severity,
    result: ScanResult,
) -> None:
    lowered = filename.lower()
    for rule in FILE_RULES:
        if not rule.severity.meets_threshold(min_severity):
            continue
        if rule.excluded_suffixes and lowered.endswith(rule.excluded_suffixes):
            continue
        matched = lowered in rule.exact_names or (
            bool(rule.suffixes) and lowered.endswith(rule.suffixes)
        )
        if matched:
            result.findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    category=rule.category,
                    file_path=rel_posix,
                    line=1,
                    column=1,
                    redacted_snippet=filename,
                    remediation=rule.remediation,
                    cwe=rule.cwe,
                )
            )


def _scan_text_file(
    file_path: Path,
    rel_posix: str,
    min_severity: Severity,
    limits: ScanLimits,
    result: ScanResult,
) -> bool:
    """Scan a single bounded text file. Returns False if global budget is exhausted."""
    try:
        stat = file_path.stat()
    except OSError:
        result.record_skip("unreadable")
        return True

    if stat.st_size > limits.max_file_bytes:
        result.record_skip("too_large")
        return True

    if result.files_scanned >= limits.max_files:
        result.record_skip("max_files")
        result.truncated = True
        return False

    if result.bytes_scanned + stat.st_size > limits.max_total_bytes:
        result.record_skip("max_total_bytes")
        result.truncated = True
        return False

    try:
        with file_path.open("rb") as handle:
            raw = handle.read(limits.max_file_bytes + 1)
    except OSError:
        result.record_skip("unreadable")
        return True

    if len(raw) > limits.max_file_bytes:
        result.record_skip("too_large")
        return True

    if _is_binary_bytes(raw[:_BINARY_PROBE_BYTES]):
        result.record_skip("binary")
        return True

    text = raw.decode("utf-8", errors="replace")
    is_doc_file = file_path.suffix.lower() in _DOC_SUFFIXES
    result.files_scanned += 1
    result.bytes_scanned += len(raw)

    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule in LINE_RULES:
            if rule.skip_doc_files and is_doc_file:
                continue
            if not rule.severity.meets_threshold(min_severity):
                continue
            if is_line_suppressed(line, rule.rule_id):
                continue
            for match in rule.pattern.finditer(line):
                span_start, span_end = match.span(rule.secret_group)
                if rule.ignore_placeholders and is_placeholder_secret(
                    line[span_start:span_end]
                ):
                    continue
                snippet = redact_line(
                    line,
                    span_start,
                    span_end,
                    mask_match=rule.redact_match,
                )
                result.findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        category=rule.category,
                        file_path=rel_posix,
                        line=line_no,
                        column=match.start() + 1,
                        redacted_snippet=snippet,
                        remediation=rule.remediation,
                        cwe=rule.cwe,
                    )
                )
                break  # At most one finding per rule per line to avoid noisy duplicates.
    return True


def scan_path(
    target: str | Path,
    *,
    limits: ScanLimits | None = None,
    min_severity: Severity = Severity.LOW,
    exclude_patterns: Iterable[str] = (),
    ignored_dirs: frozenset[str] = DEFAULT_IGNORED_DIRS,
) -> ScanResult:
    """Scan a local file or directory with strict bounds and symlink protection."""
    active_limits = limits or ScanLimits()
    excludes = tuple(exclude_patterns)

    raw_target = Path(target)
    if raw_target.is_symlink():
        raise ValueError("Refusing to scan a symlink target directly.")

    resolved_target = raw_target.resolve(strict=True)
    result = ScanResult(root_name=resolved_target.name or str(resolved_target))

    if resolved_target.is_file():
        _check_file_rules(
            resolved_target.name, resolved_target.name, min_severity, result
        )
        _scan_text_file(
            resolved_target,
            resolved_target.name,
            min_severity,
            active_limits,
            result,
        )
        return result

    if not resolved_target.is_dir():
        raise ValueError("Target path must be a regular file or directory.")

    stack: list[tuple[Path, int]] = [(resolved_target, 0)]
    while stack:
        current_dir, depth = stack.pop()
        try:
            entries = sorted(current_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            result.record_skip("unreadable")
            continue

        dirs_to_visit: list[tuple[Path, int]] = []
        for entry in entries:
            if entry.is_symlink():
                result.record_skip("symlink")
                continue

            try:
                rel_posix = entry.relative_to(resolved_target).as_posix()
            except ValueError:
                result.record_skip("outside_root")
                continue

            if _matches_exclude(rel_posix, excludes):
                result.record_skip("excluded")
                continue

            if entry.is_dir():
                if entry.name in ignored_dirs:
                    result.record_skip("ignored_dir")
                    continue
                if depth + 1 > active_limits.max_depth:
                    result.record_skip("depth_limit")
                    result.truncated = True
                    continue
                if not _is_within_root(entry, resolved_target):
                    result.record_skip("outside_root")
                    continue
                dirs_to_visit.append((entry, depth + 1))
            elif entry.is_file():
                if not _is_within_root(entry, resolved_target):
                    result.record_skip("outside_root")
                    continue
                _check_file_rules(rel_posix, entry.name, min_severity, result)
                keep_going = _scan_text_file(
                    entry, rel_posix, min_severity, active_limits, result
                )
                if not keep_going:
                    return result

        # Push in reverse sorted order so LIFO stack pops in ascending order.
        for child_dir, next_depth in reversed(dirs_to_visit):
            stack.append((child_dir, next_depth))

    return result
