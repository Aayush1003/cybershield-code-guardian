"""Tests for text, JSON, and SARIF v2.1.0 reporters."""

from __future__ import annotations

import json
import unittest

from cybershield.models import Finding, ScanResult, Severity
from cybershield.reporters import format_json, format_sarif, format_text


class ReportersTests(unittest.TestCase):
    def _sample_result(self) -> ScanResult:
        res = ScanResult(root_name="sample-repo", files_scanned=3, files_skipped=1)
        res.findings.append(
            Finding(
                rule_id="CS002",
                title="AWS access key ID detected",
                severity=Severity.CRITICAL,
                category="secret",
                file_path="src/config.py",
                line=4,
                column=11,
                redacted_snippet='AWS_KEY = "AKIA...[REDACTED]"',
                remediation="Revoke key.",
                cwe="CWE-798",
            )
        )
        return res

    def test_format_text_contains_summary_and_finding(self) -> None:
        output = format_text(self._sample_result())
        self.assertIn("CyberShield scan: sample-repo", output)
        self.assertIn("[CRITICAL] CS002 (CWE-798)", output)
        self.assertIn("src/config.py:4:11", output)

    def test_format_json_structure(self) -> None:
        parsed = json.loads(format_json(self._sample_result()))
        self.assertEqual(parsed["schema_version"], "1.0.0")
        self.assertEqual(parsed["summary"]["finding_count"], 1)
        self.assertEqual(parsed["summary"]["counts_by_severity"]["critical"], 1)
        self.assertEqual(parsed["findings"][0]["rule_id"], "CS002")

    def test_format_sarif_v210_structure(self) -> None:
        parsed = json.loads(format_sarif(self._sample_result()))
        self.assertEqual(parsed["version"], "2.1.0")
        self.assertEqual(len(parsed["runs"]), 1)
        run = parsed["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "cybershield-code-guardian")
        self.assertGreaterEqual(len(run["tool"]["driver"]["rules"]), 1)
        self.assertEqual(len(run["results"]), 1)
        self.assertEqual(run["results"][0]["ruleId"], "CS002")
        self.assertEqual(run["results"][0]["level"], "error")
        self.assertEqual(
            run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/config.py",
        )


if __name__ == "__main__":
    unittest.main()
