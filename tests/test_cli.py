"""Tests for the CyberShield CLI entry point."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from cybershield.cli import main


class CliTests(unittest.TestCase):
    def test_rules_subcommand_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["rules", "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(any(r["id"] == "CS001" for r in data["rules"]))

    def test_scan_clean_directory_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["scan", str(root), "--format", "json"])
            self.assertEqual(code, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["summary"]["finding_count"], 0)

    def test_scan_fail_on_threshold_and_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "vuln.py").write_text("x = " + "ev" + "al('2+2')\n", encoding="utf-8")
            out_file = root / "reports" / "out.sarif"
            code = main(
                [
                    "scan",
                    str(root),
                    "--format",
                    "sarif",
                    "--output",
                    str(out_file),
                    "--fail-on",
                    "high",
                ]
            )
            self.assertEqual(code, 1)
            self.assertTrue(out_file.exists())
            sarif = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CS101")

    def test_missing_path_returns_exit_code_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            code = main(["scan", "nonexistent_path_xyz_123"])
        self.assertEqual(code, 2)
        self.assertIn("Error:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
