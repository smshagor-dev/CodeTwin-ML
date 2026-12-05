"""Self-contained synthetic fixture tests; NO external containers or exploits."""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from research.tools.oracle_runner import (
    OracleError, _execute, collect, docker_command, load_spec, tree_sha256,
    MAX_LOG_BYTES,
)


class OracleRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "isolated"
        self.workspace.mkdir()
        (self.workspace / "src").mkdir()
        (self.workspace / "src" / "hello.py").write_text("print('safe')\n")
        self.spec = {
            "schema_version": 1,
            "case_id": "pilot-01",
            "workspace": str(self.workspace.resolve()),
            "expected_tree_sha256": tree_sha256(self.workspace.resolve()),
            "oracle_image": "lab/approved-oracles@sha256:" + "a" * 64,
            "commands": {"exploit": ["/oracle/exploit", "--case", "pilot-01"],
                         "functional": ["/oracle/functional", "--case", "pilot-01"]},
            "timeout_seconds": 15,
        }
        self.output = self.root / "outputs"

    def validated(self):
        p = self.root / "spec.json"
        p.write_text(json.dumps(self.spec))
        return load_spec(p)

    def test_manifest_is_strict_and_loads_valid_data(self):
        self.assertEqual(self.validated()["case_id"], "pilot-01")

    def test_duplicate_keys_are_rejected(self):
        p = self.root / "dup.json"
        p.write_text('{"schema_version":1,"schema_version":1}')
        with self.assertRaisesRegex(OracleError, "Duplicate"):
            load_spec(p)

    def test_nonfinite_json_is_rejected(self):
        p = self.root / "nan.json"
        p.write_text('{"schema_version":NaN}')
        with self.assertRaisesRegex(OracleError, "Nonfinite"):
            load_spec(p)

    def test_container_must_be_pinned_by_digest(self):
        self.spec["oracle_image"] = "lab/approved-oracles:latest"
        with self.assertRaisesRegex(OracleError, "pinned"):
            self.validated()

    def test_only_oracle_image_programs_allowed(self):
        self.spec["commands"]["exploit"][0] = "/bin/sh"
        with self.assertRaisesRegex(OracleError, "executable"):
            self.validated()

    def test_missing_functional_command_rejected(self):
        del self.spec["commands"]["functional"]
        with self.assertRaisesRegex(OracleError, "Both"):
            self.validated()

    def test_boolean_timeout_is_rejected(self):
        self.spec["timeout_seconds"] = True
        with self.assertRaisesRegex(OracleError, "Timeout"):
            self.validated()

    def test_host_mount_delimiters_rejected(self):
        self.spec["workspace"] += ",dst=/tmp"
        with self.assertRaisesRegex(OracleError, "delimiter"):
            self.validated()

    def test_workspace_symlink_ancestor_rejected(self):
        alias = self.root / "alias"
        try:
            alias.symlink_to(self.workspace, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Directory symlink unsupported")
        self.spec["workspace"] = str(alias / "src")
        with self.assertRaisesRegex(OracleError, "ancestor"):
            self.validated()

    def test_actual_snapshot_digest_changes_with_bytes(self):
        original = tree_sha256(self.workspace.resolve())
        (self.workspace / "src" / "hello.py").write_text("print('evil')\n")
        self.assertNotEqual(original, tree_sha256(self.workspace.resolve()))

    def test_empty_directory_mutation_changes_tree_hash(self):
        original = tree_sha256(self.workspace.resolve())
        (self.workspace / "empty-added").mkdir()
        self.assertNotEqual(original, tree_sha256(self.workspace.resolve()))

    def test_source_symlink_refused(self):
        try:
            (self.workspace / "link").symlink_to(self.workspace / "src" / "hello.py")
        except (OSError, NotImplementedError):
            self.skipTest("Symlink creation unsupported")
        with self.assertRaisesRegex(OracleError, "Symlink"):
            tree_sha256(self.workspace.resolve())

    def test_source_hardlink_refused(self):
        try:
            os.link(self.workspace / "src" / "hello.py", self.workspace / "linked")
        except (OSError, NotImplementedError):
            self.skipTest("Hardlinks unsupported")
        with self.assertRaisesRegex(OracleError, "hardlinked"):
            tree_sha256(self.workspace.resolve())

    def test_git_metadata_excluded_from_tree_digest(self):
        expected = tree_sha256(self.workspace.resolve())
        (self.workspace / ".git").mkdir()
        (self.workspace / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        self.assertEqual(expected, tree_sha256(self.workspace.resolve()))

    def test_no_docker_socket_network_or_mutable_mount(self):
        args = docker_command(self.validated(), "exploit", "random-test-123")
        self.assertIn("--network=none", args)
        self.assertIn("--read-only", args)
        self.assertIn("--cap-drop=ALL", args)
        self.assertIn("--security-opt=no-new-privileges", args)
        self.assertIn("--pull=never", args)
        self.assertIn("--user=65534:65534", args)
        self.assertTrue(any(a.endswith("dst=/workspace,readonly") for a in args))
        self.assertNotIn("--privileged", args)
        self.assertNotIn("-v", args)

    def test_both_oracles_generate_receipts_and_provenance(self):
        calls = []

        def fake_exec(args, log_path, seconds, container_name):
            calls.append(args)
            log_path.write_text("SYNTHETIC UNIT TEST ONLY\n")
            return {"status": "passed", "exit_code": 0, "detail": "synthetic"}

        with mock.patch("research.tools.oracle_runner._execute", side_effect=fake_exec):
            out, report = collect(self.validated(), self.output)
        self.assertEqual(len(calls), 2)
        self.assertEqual(report["source_after_sha256"], self.spec["expected_tree_sha256"])
        self.assertEqual(report["exploit"]["result"], "passed")
        self.assertEqual(report["functional"]["result"], "passed")
        meta = json.loads((out / "execution.json").read_text())
        self.assertEqual(meta["executions"]["exploit"]["exit_code"], 0)
        self.assertEqual(len(meta["log_files"]["functional.log"]["sha256"]), 64)

    def test_mutating_workspace_forces_inconclusive_and_skips_second(self):
        def mutating_exec(args, log_path, seconds, container_name):
            log_path.write_text("synthetic forced mutation")
            (self.workspace / "src" / "hello.py").write_text("mutated")
            return {"status": "passed", "exit_code": 0, "detail": "synthetic"}

        with mock.patch("research.tools.oracle_runner._execute", side_effect=mutating_exec) as exe:
            out, report = collect(self.validated(), self.output)
        self.assertEqual(exe.call_count, 1)
        self.assertEqual(report["exploit"]["result"], "unavailable")
        self.assertEqual(report["functional"]["result"], "unavailable")
        meta = json.loads((out / "execution.json").read_text())
        self.assertEqual(meta["executions"]["exploit"]["detail"], "source_snapshot_mutated")

    def test_unpinned_mutated_source_cannot_execute(self):
        self.validated()
        (self.workspace / "src" / "hello.py").write_text("tampered")
        with mock.patch("research.tools.oracle_runner._execute") as exe:
            with self.assertRaisesRegex(OracleError, "differs"):
                collect(self.spec, self.output)
        exe.assert_not_called()

    def test_output_inside_workspace_rejected(self):
        with self.assertRaisesRegex(OracleError, "outside"):
            collect(self.validated(), self.workspace / "output")

    def test_docker_unavailable_does_not_fake_oracle_failure(self):
        path = self.root / "docker-unavailable.log"
        with mock.patch("research.tools.oracle_runner.shutil.which", return_value=None):
            result = _execute(["docker", "run"], path, 1, "fake")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("no oracle executed", path.read_text())

    def test_oracle_exit_one_is_failed(self):
        path = self.root / "nonzero.log"
        with mock.patch("research.tools.oracle_runner.shutil.which", return_value="docker"):
            result = _execute([sys.executable, "-c", "import sys;sys.exit(1)"],
                              path, 3, "mock")
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["exit_code"], 1)

    def test_other_nonzero_oracle_code_is_unavailable(self):
        path = self.root / "oracle-error.log"
        with mock.patch("research.tools.oracle_runner.shutil.which", return_value="docker"):
            result = _execute([sys.executable, "-c", "import sys;sys.exit(2)"],
                              path, 3, "mock")
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["detail"], "oracle_execution_error")

    def test_docker_runtime_failure_is_unavailable(self):
        path = self.root / "runtime.log"
        with mock.patch("research.tools.oracle_runner.shutil.which", return_value="docker"):
            result = _execute([sys.executable, "-c", "import sys;sys.exit(125)"],
                              path, 3, "mock")
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["detail"], "container_runtime_error")

    def test_log_overflow_is_not_reported_as_success(self):
        path = self.root / "overflow.log"
        with mock.patch("research.tools.oracle_runner.shutil.which", return_value="docker"):
            result = _execute([sys.executable, "-c", f"print('X'*{MAX_LOG_BYTES+65536})"],
                              path, 4, "mock")
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["detail"], "log_limit_exceeded")
        self.assertLessEqual(path.stat().st_size, MAX_LOG_BYTES)

    def test_timeout_is_not_reported_as_success(self):
        path = self.root / "timeout.log"
        with mock.patch("research.tools.oracle_runner.shutil.which", return_value="docker"):
            result = _execute([sys.executable, "-c", "import time;time.sleep(3)"],
                              path, 1, "mock")
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["detail"], "timeout")


if __name__ == "__main__":
    unittest.main()
