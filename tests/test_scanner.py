"""Tests for bounded scanning, binary skipping, exclusions, and symlink safety."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cybershield.models import ScanLimits
from cybershield.scanner import scan_path


class ScannerTests(unittest.TestCase):
    def test_enforces_file_size_and_file_count_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("x = 1\n", encoding="utf-8")
            (root / "b.py").write_text("x = 2\n", encoding="utf-8")
            (root / "big.py").write_text("x = '" + ("a" * 200) + "'\n", encoding="utf-8")

            limits = ScanLimits(max_file_bytes=64, max_files=1, max_depth=5)
            result = scan_path(root, limits=limits)

            self.assertEqual(result.files_scanned, 1)
            self.assertTrue(result.truncated)
            self.assertGreaterEqual(result.skipped_reasons.get("max_files", 0), 1)

    def test_skips_binary_and_ignored_dirs_and_excludes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "node_modules").mkdir()
            (root / "node_modules" / "dep.js").write_text(
                "x." + "innerHTML = y;\n", encoding="utf-8"
            )
            (root / "binary.dat").write_bytes(b"\x00\x01\x02binary")
            (root / "ignored_by_glob.py").write_text(
                "x = " + "ev" + "al('1')\n", encoding="utf-8"
            )
            (root / "clean.py").write_text("print('hello')\n", encoding="utf-8")

            result = scan_path(root, exclude_patterns=("ignored_by_glob.py",))
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual(result.findings, [])
            self.assertEqual(result.skipped_reasons.get("ignored_dir"), 1)
            self.assertEqual(result.skipped_reasons.get("binary"), 1)
            self.assertEqual(result.skipped_reasons.get("excluded"), 1)

    def test_enforces_max_depth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nested = root / "lvl1" / "lvl2"
            nested.mkdir(parents=True)
            (root / "top.py").write_text("x = 1\n", encoding="utf-8")
            (nested / "deep.py").write_text("x = " + "ev" + "al('1')\n", encoding="utf-8")

            result = scan_path(root, limits=ScanLimits(max_depth=1))
            self.assertEqual(result.files_scanned, 1)
            self.assertTrue(result.truncated)
            self.assertEqual(result.skipped_reasons.get("depth_limit"), 1)
            self.assertEqual(result.findings, [])

    def test_skips_symlinks_when_supported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside.py"
            outside.write_text("x = " + "ev" + "al('1')\n", encoding="utf-8")
            scan_dir = root / "target"
            scan_dir.mkdir()
            link_path = scan_dir / "link.py"
            try:
                os.symlink(outside, link_path)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation requires elevated privileges on this host.")

            result = scan_path(scan_dir)
            self.assertEqual(result.files_scanned, 0)
            self.assertEqual(result.skipped_reasons.get("symlink"), 1)
            with self.assertRaises(ValueError):
                scan_path(link_path)

    def test_refuses_symlink_target_and_skips_symlink_entries_mocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "app.py"
            target.write_text("print('ok')\n", encoding="utf-8")

            with patch.object(Path, "is_symlink", autospec=True) as mock_sym:
                mock_sym.side_effect = lambda p: p == target
                result = scan_path(root)
                self.assertEqual(result.files_scanned, 0)
                self.assertEqual(result.skipped_reasons.get("symlink"), 1)

                with self.assertRaises(ValueError):
                    scan_path(target)


if __name__ == "__main__":
    unittest.main()
