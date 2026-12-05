"""Secret-safe redaction and terminal-safe snippet sanitization."""

from __future__ import annotations

import re

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_text(text: str) -> str:
    """Strip control characters (including ANSI escapes) to prevent terminal injection."""
    cleaned = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return _CONTROL_CHARS_RE.sub("", cleaned)


def redact_secret(secret: str) -> str:
    """Mask a secret value so raw credentials never appear in reports."""
    stripped = secret.strip()
    if len(stripped) < 16:
        return "[REDACTED]"
    return f"{stripped[:4]}...[REDACTED]"


def redact_line(
    line: str,
    span_start: int,
    span_end: int,
    *,
    mask_match: bool = True,
    max_len: int = 160,
) -> str:
    """Return a bounded, control-char-free snippet with sensitive span redacted."""
    safe_start = max(0, min(span_start, len(line)))
    safe_end = max(safe_start, min(span_end, len(line)))

    if mask_match:
        masked = redact_secret(line[safe_start:safe_end])
        rendered = f"{line[:safe_start]}{masked}{line[safe_end:]}"
    else:
        rendered = line

    rendered = sanitize_text(rendered).strip()
    if len(rendered) <= max_len:
        return rendered

    # Keep context centered around the match location when truncating long lines.
    half = max_len // 2
    center = min(len(rendered), safe_start)
    window_start = max(0, center - half)
    window_end = min(len(rendered), window_start + max_len)
    if window_end - window_start < max_len:
        window_start = max(0, window_end - max_len)

    prefix = "..." if window_start > 0 else ""
    suffix = "..." if window_end < len(rendered) else ""
    return f"{prefix}{rendered[window_start:window_end]}{suffix}"
