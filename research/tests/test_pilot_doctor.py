"""Synthetic-only offline pilot runtime preflight; never starts Docker/exploits."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from research.tools.pilot_doctor import PilotDoctorError, examine

PINNED_IMAGE = "trusted.local/offline-oracle@sha256:" + "a" * 64


def git(*args: str) -> str:
    result = subprocess.run(["git", *args], check=True, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
    return result.stdout.strip()


class PilotDoctorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.checkout = self.root / "pinned-vul4py"
        self.checkout.mkdir()
        git("-C", str(self.checkout), "init", "-q")
        (self.checkout / "README.md").write_text("fixture repo\n")
        git("-C", str(self.checkout), "add", "README.md")
        git("-C", str(self.checkout), "-c", "user.name=Fixture",
            "-c", "user.email=fixture@example.test", "commit", "-qm", "lab fixture")
        self.commit = git("-C", str(self.checkout), "rev-parse", "HEAD")
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        (self.workspace / "scan_report.tsv").write_text("synthetic only\n")
        self.output_parent = self.root / "private-output"

    def check(self, **kw):
        args = {
            "expected_commit": self.commit, "output_parent": self.output_parent,
            "image": PINNED_IMAGE, "min_free_gib": 1,
            "command": lambda a: True, "locate": lambda a: "/mock/" + a,
        }
        args.update(kw)
        return examine(self.checkout, self.workspace, **args)

    def test_clean_matching_local_pin_allows_tooling_ready(self):
        report = self.check()
        self.assertEqual(report["status"], "environment_checks_passed")
        self.assertEqual(report["blockers"], [])
        self.assertIn("No benchmark case", " ".join(report["limitations"]))

    def test_wrong_commit_is_explicit_blocker(self):
        report = self.check(expected_commit="0" * 40)
        self.assertEqual(report["status"], "blocked")
        self.assertIn("benchmark_pin_or_cleanliness_unverified", report["blockers"])

    def test_dirty_tracked_checkout_is_rejected(self):
        (self.checkout / "README.md").write_text("mutated\n")
        self.assertIn("benchmark_pin_or_cleanliness_unverified", self.check()["blockers"])

    def test_untracked_files_reject_clean_checkout_claim(self):
        (self.checkout / "undocumented.txt").write_text("unknown input")
        self.assertIn("benchmark_pin_or_cleanliness_unverified", self.check()["blockers"])

    def test_no_docker_cli_blocks_tooling_readiness(self):
        report = self.check(locate=lambda name: None if name == "docker" else "/mock/" + name)
        self.assertIn("docker_cli_missing", report["blockers"])
        self.assertIn("docker_daemon_unavailable", report["blockers"])

    def test_daemon_down_does_not_attempt_image_inspection(self):
        calls = []
        def probe(args):
            calls.append(args)
            return False
        report = self.check(command=probe)
        self.assertIn("docker_daemon_unavailable", report["blockers"])
        self.assertFalse(any(a[:3] == ["docker", "image", "inspect"] for a in calls))

    def test_image_missing_is_blocker(self):
        report = self.check(command=lambda a: a[:3] != ["docker", "image", "inspect"])
        self.assertIn("pinned_oracle_image_missing", report["blockers"])

    def test_missing_scan_is_blocker(self):
        (self.workspace / "scan_report.tsv").unlink()
        self.assertIn("vul4py_scan_missing", self.check()["blockers"])

    def test_outside_output_required(self):
        with self.assertRaisesRegex(PilotDoctorError, "inside"):
            self.check(output_parent=self.workspace / "result")

    def test_unpinned_oci_image_rejected(self):
        with self.assertRaisesRegex(PilotDoctorError, "OCI sha256"):
            self.check(image="alpine:latest")

    def test_bad_commit_pin_rejected(self):
        with self.assertRaisesRegex(PilotDoctorError, "40 lowercase"):
            self.check(expected_commit="main")

    def test_cli_blocks_on_missing_docker_without_overwriting(self):
        output = self.output_parent / "pilot-doctor.json"
        args = [sys.executable, "-m", "research.tools.pilot_doctor",
                "--benchmark-checkout", str(self.checkout),
                "--workspace-root", str(self.workspace),
                "--oracle-image", PINNED_IMAGE,
                "--benchmark-revision", self.commit,
                "--min-free-gib", "1", "--output", str(output)]
        env = os.environ.copy()
        env["CODETWIN_DISABLE_DOCKER"] = "1"
        first = subprocess.run(args, cwd=Path(__file__).resolve().parents[2], env=env,
                               capture_output=True, text=True, timeout=10)
        self.assertEqual(first.returncode, 1, first.stderr)
        report = json.loads(output.read_text())
        self.assertEqual(report["status"], "blocked")
        self.assertIn("docker_cli_missing", report["blockers"])
        second = subprocess.run(args, cwd=Path(__file__).resolve().parents[2], env=env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(second.returncode, 2)
        self.assertIn("overwrite", second.stderr)


if __name__ == "__main__":
    unittest.main()
