"""Tests for secret redaction and terminal snippet sanitization."""

from __future__ import annotations

import unittest

from cybershield.redaction import redact_line, redact_secret, sanitize_text


class RedactionTests(unittest.TestCase):
    def test_short_secret_is_fully_redacted(self) -> None:
        self.assertEqual(redact_secret("s3cr3t!"), "[REDACTED]")
        self.assertEqual(redact_secret("short_pass_12"), "[REDACTED]")

    def test_long_secret_preserves_only_short_prefix(self) -> None:
        token = "ghp_" + "A1b2C3d4E5f6" * 3
        masked = redact_secret(token)
        self.assertTrue(masked.startswith("ghp_"))
        self.assertTrue(masked.endswith("[REDACTED]"))
        self.assertNotIn("A1b2C3d4", masked)

    def test_redact_line_strips_control_characters(self) -> None:
        line = 'token = "abc\x1b[31mdef"\r\n'
        snippet = redact_line(line, 9, 20, mask_match=True)
        self.assertNotIn("\x1b", snippet)
        self.assertNotIn("\r", snippet)
        self.assertNotIn("\n", snippet)
        self.assertIn("[REDACTED]", snippet)

    def test_redact_line_truncates_long_lines_around_match(self) -> None:
        prefix = "x" * 200
        secret = "AKIA" + "1234567890ABCDEF"
        line = f"{prefix} {secret} {'y' * 200}"
        start = len(prefix) + 1
        end = start + len(secret)
        snippet = redact_line(line, start, end, mask_match=True, max_len=80)
        self.assertLessEqual(len(snippet), 86)  # max_len + "..." ellipsis
        self.assertIn("[REDACTED]", snippet)
        self.assertNotIn("1234567890ABCDEF", snippet)

    def test_sanitize_text_removes_ansi_escape(self) -> None:
        self.assertEqual(sanitize_text("ok\x1b[2Jbad"), "ok[2Jbad")


if __name__ == "__main__":
    unittest.main()
