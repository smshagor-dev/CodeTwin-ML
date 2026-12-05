"""Mocked tests of the local benchmark capture; no Rust/external tests run here."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from research.tools.collect_loopback import collect


class CollectionTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def _fake_git(self, *arguments: str) -> str:
        if arguments == ("rev-parse", "HEAD"):
            return "a" * 40
        if arguments == ("branch", "--show-current"):
            return "research/original-research-article"
        if arguments == ("status", "--porcelain", "--untracked-files=no"):
            return ""
        raise AssertionError(arguments)

    def _fake_run(self, command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        self.assertEqual(command[:3], ["cargo", "test", "-p"])
        output_file = Path(kwargs["env"]["CODETWIN_BENCH_REPORT"])  # type: ignore[index]
        repetitions = int(kwargs["env"]["CODETWIN_BENCH_REPETITIONS"])  # type: ignore[index]
        output_file.write_text(json.dumps({
            "suite": "explicit-object-policy-loopback", "repetitions": repetitions,
            "cases": 7, "samples": [{}] * (7 * repetitions),
        }), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0)

    def test_success_writes_hashed_receipt(self) -> None:
        with mock.patch("research.tools.collect_loopback._git", self._fake_git), mock.patch(
            "research.tools.collect_loopback.subprocess.run", self._fake_run
        ), mock.patch("research.tools.collect_loopback.platform.platform", return_value="test-os"), mock.patch(
            "research.tools.collect_loopback.platform.processor", return_value="test-cpu"
        ):
            directory, valid = collect(self.root, 2, 30)
        self.assertTrue(valid)
        manifest = json.loads((directory / "manifest.json").read_text())
        self.assertEqual(manifest["source_commit"], "a" * 40)
        self.assertTrue(manifest["source_unchanged"])
        self.assertEqual(manifest["result"], "completed")
        self.assertEqual(manifest["files"]["loopback-report.json"]["size_bytes"],
                         (directory / "loopback-report.json").stat().st_size)

    def test_nonzero_command_records_unvalidated_failure(self) -> None:
        with mock.patch("research.tools.collect_loopback._git", self._fake_git), mock.patch(
            "research.tools.collect_loopback.subprocess.run", return_value=subprocess.CompletedProcess([], 1)
        ), mock.patch("research.tools.collect_loopback.platform.platform", return_value="test-os"), mock.patch(
            "research.tools.collect_loopback.platform.processor", return_value="test-cpu"
        ):
            directory, valid = collect(self.root, 2, 30)
        self.assertFalse(valid)
        manifest = json.loads((directory / "manifest.json").read_text())
        self.assertEqual(manifest["result"], "not_validated")
        self.assertEqual(manifest["exit_code"], 1)

    def test_invalid_repetition_rejected_before_any_run(self) -> None:
        with self.assertRaisesRegex(ValueError, "1..10"):
            collect(self.root, 11, 30)

    def test_dirty_worktree_is_refused(self) -> None:
        def dirty_git(*arguments: str) -> str:
            if arguments[0] == "status":
                return " M src/lib.rs"
            return self._fake_git(*arguments)
        with mock.patch("research.tools.collect_loopback._git", dirty_git):
            with self.assertRaisesRegex(ValueError, "dirty"):
                collect(self.root, 3, 30)


if __name__ == "__main__":
    unittest.main()
