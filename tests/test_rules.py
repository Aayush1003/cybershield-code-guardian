"""Tests for built-in security rules, placeholder filtering, and inline ignores."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cybershield.rules import is_line_suppressed, is_placeholder_secret
from cybershield.scanner import scan_path


class RulesTests(unittest.TestCase):
    def test_placeholder_detection(self) -> None:
        self.assertTrue(is_placeholder_secret("changeme"))
        self.assertTrue(is_placeholder_secret("your_api_key_here"))
        self.assertTrue(is_placeholder_secret("********"))
        self.assertTrue(is_placeholder_secret("${API_TOKEN}"))
        self.assertFalse(is_placeholder_secret("Tr0ub4dor&3RealSecret"))

    def test_inline_suppression(self) -> None:
        self.assertTrue(is_line_suppressed("x = 1  # cybershield: ignore", "CS101"))
        self.assertTrue(
            is_line_suppressed("x = 1  # cybershield: ignore[CS101, CS102]", "CS101")
        )
        self.assertFalse(
            is_line_suppressed("x = 1  # cybershield: ignore[CS102]", "CS101")
        )

    def test_detects_secrets_and_code_risks_with_redaction(self) -> None:
        aws_key = "AKIA" + "1234567890ABCDEF"
        gh_token = "ghp_" + ("AbCdEf123456" * 3)
        eval_call = "ev" + "al(user_data)"
        shell_call = f"subprocess.run('ls', {'shell'}=True)"
        tls_off = f"requests.get(url, {'verify'}=False)"
        db_pw_line = f'{"DB_PASSWORD"} = "RealProductionPassword99!"'

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "app.py"
            target.write_text(
                "\n".join(
                    [
                        f'AWS_ID = "{aws_key}"',
                        f'GH = "{gh_token}"',
                        'API_KEY = "example_placeholder_value"',
                        db_pw_line,
                        f"out = {eval_call}",
                        shell_call,
                        tls_off,
                        f"suppressed = {eval_call}  # cybershield: ignore[CS101]",
                    ]
                ),
                encoding="utf-8",
            )

            result = scan_path(root)
            rule_ids = [f.rule_id for f in result.findings]

            self.assertIn("CS002", rule_ids)
            self.assertIn("CS003", rule_ids)
            self.assertIn("CS006", rule_ids)
            self.assertIn("CS101", rule_ids)
            self.assertIn("CS102", rule_ids)
            self.assertIn("CS104", rule_ids)
            # Placeholder API_KEY and suppressed eval line must not be reported.
            self.assertEqual(rule_ids.count("CS006"), 1)
            self.assertEqual(rule_ids.count("CS101"), 1)

            # Raw secret values must never appear in redacted_snippet.
            snippets = "\n".join(f.redacted_snippet for f in result.findings)
            self.assertNotIn(aws_key, snippets)
            self.assertNotIn(gh_token, snippets)
            self.assertNotIn("RealProductionPassword99!", snippets)

    def test_detects_sensitive_files_except_templates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("PORT=8080\n", encoding="utf-8")
            (root / ".env.example").write_text("PORT=8080\n", encoding="utf-8")
            (root / "server.key").write_text("placeholder\n", encoding="utf-8")

            result = scan_path(root)
            flagged_paths = {f.file_path for f in result.findings if f.rule_id == "CS201"}
            self.assertEqual(flagged_paths, {".env", "server.key"})

    def test_doc_files_skip_code_rules_but_still_flag_secrets(self) -> None:
        aws_key = "AKIA" + "1234567890ABCDEF"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = root / "README.md"
            doc.write_text(
                "\n".join(
                    [
                        f"Avoid `{'ev' + 'al'}(x)` and `{'DEBUG'}=True` in production.",
                        f"Leaked key: {aws_key}",
                    ]
                ),
                encoding="utf-8",
            )

            result = scan_path(root)
            self.assertEqual([f.rule_id for f in result.findings], ["CS002"])


if __name__ == "__main__":
    unittest.main()
