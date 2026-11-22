"""Offline, synthetic fixtures; no Docker or vulnerable program is executed."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest

from research.tools.calibrate_oracles import CalibrationError, calibrate, sha256


class CalibrateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.img = "example/oracles@sha256:" + "f" * 64
        self.commands = {"exploit": ["/oracle/exploit"],
                         "functional": ["/oracle/functional"]}
        self.manifest = {
            "schema_version": 1, "case_id": "synthetic-1",
            "benchmark_id": "synthetic-only", "benchmark_revision": "a" * 40,
            "oracle_image": self.img, "commands": self.commands,
            "timeout_seconds": 120,
            "revisions": {
                "vulnerable": self.build("vulnerable", "1" * 64, "failed", "passed"),
                "fixed": self.build("fixed", "2" * 64, "passed", "passed"),
            },
        }

    def pin(self, name: str, obj) -> dict:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        contents = obj if isinstance(obj, bytes) else (json.dumps(obj, sort_keys=True) + "\n").encode()
        path.write_bytes(contents)
        return {"path": name, "sha256": sha256(contents)}

    def build(self, phase: str, source: str, exploit: str, functional: str) -> dict:
        executions, observations, logs = {}, {"source_after_sha256": source}, {}
        refs = {}
        for i, (kind, status) in enumerate((("exploit", exploit), ("functional", functional))):
            log_name = kind + ".log"
            log_data = f"SYNTHETIC {phase}/{kind}\n".encode()
            refs[log_name] = self.pin(f"{phase}/{log_name}", log_data)
            logs[log_name] = {"sha256": refs[log_name]["sha256"], "bytes": len(log_data)}
            executions[kind] = {
                "status": status, "exit_code": 0 if status == "passed" else 1,
                "detail": "process_exit", "started_at": 100 + i * 10,
                "finished_at": 101 + i * 10,
                "source_before_sha256": source, "source_after_sha256": source,
                "log_sha256": refs[log_name]["sha256"],
            }
            observations[kind] = {
                "source_after_sha256": source, "result": status,
                "finished_at": 101 + i * 10,
                "executor_id": "docker-image-" + "f" * 16,
            }
        refs["verification.json"] = self.pin(f"{phase}/verification.json", observations)
        refs["execution.json"] = self.pin(f"{phase}/execution.json", {
            "schema_version": 1, "case_id": "synthetic-1",
            "source_tree_sha256": source, "oracle_image": self.img,
            "commands": self.commands, "timeout_seconds": 120,
            "executions": executions, "log_files": logs,
            "limitation": "Synthetic test only",
        })
        return {"source_tree_sha256": source, "files": refs}

    def run_case(self):
        file = self.root / "manifest.json"
        file.write_text(json.dumps(self.manifest, sort_keys=True))
        return calibrate(file)

    def edit(self, phase: str, filename: str, change):
        ref = self.manifest["revisions"][phase]["files"][filename]
        path = self.root / ref["path"]
        object_ = json.loads(path.read_text())
        change(object_)
        self.manifest["revisions"][phase]["files"][filename] = self.pin(ref["path"], object_)

    def test_valid_synthetic_flip_is_calibrated(self):
        report = self.run_case()
        self.assertEqual(report["status"], "calibrated")
        self.assertTrue(all(report["conditions"].values()))

    def test_inverted_exploit_oracle_is_rejected_without_tampering(self):
        self.manifest["revisions"]["vulnerable"] = self.build(
            "vulnerable", "1" * 64, "passed", "passed")
        report = self.run_case()
        self.assertEqual(report["status"], "failed_calibration")
        self.assertFalse(report["conditions"]["vulnerable_reproduces"])

    def test_functional_regression_rejected(self):
        self.manifest["revisions"]["fixed"] = self.build(
            "fixed", "2" * 64, "passed", "failed")
        self.assertEqual(self.run_case()["status"], "failed_calibration")

    def test_missing_revision_ref_fails_closed(self):
        del self.manifest["revisions"]["fixed"]
        with self.assertRaisesRegex(CalibrationError, "both|Vulnerable and fixed"):
            self.run_case()

    def test_identical_source_tree_rejected(self):
        self.manifest["revisions"]["fixed"] = self.build(
            "fixed", "1" * 64, "passed", "passed")
        with self.assertRaisesRegex(CalibrationError, "identical bytes"):
            self.run_case()

    def test_log_tamper_caught(self):
        (self.root / "fixed/exploit.log").write_text("TAMPER\n")
        with self.assertRaisesRegex(CalibrationError, "SHA-256 mismatch"):
            self.run_case()

    def test_self_rehashed_log_mismatch_caught(self):
        self.edit("fixed", "execution.json", lambda x: x["log_files"]["exploit.log"].update(
            sha256="a" * 64))
        with self.assertRaisesRegex(CalibrationError, "log digest"):
            self.run_case()

    def test_oracle_image_drift_rejected(self):
        self.edit("fixed", "execution.json", lambda x: x.update(
            oracle_image="example/other@sha256:" + "f" * 64))
        with self.assertRaisesRegex(CalibrationError, "image, oracle commands"):
            self.run_case()

    def test_resource_timeout_drift_rejected(self):
        self.edit("fixed", "execution.json", lambda x: x.update(timeout_seconds=15))
        with self.assertRaisesRegex(CalibrationError, "budget drifted"):
            self.run_case()

    def test_oracle_path_traversal_command_rejected(self):
        self.manifest["commands"]["exploit"] = ["/oracle/../../bin/sh"]
        with self.assertRaisesRegex(CalibrationError, "unsafe independent oracle"):
            self.run_case()

    def test_exit_code_conflict_rejected(self):
        self.edit("fixed", "execution.json", lambda x: x["executions"]["exploit"].update(
            exit_code=1))
        with self.assertRaisesRegex(CalibrationError, "contradicts process exit"):
            self.run_case()

    def test_bad_executor_id_rejected(self):
        self.edit("fixed", "verification.json", lambda x: x["functional"].update(
            executor_id="wrong-image"))
        with self.assertRaisesRegex(CalibrationError, "differs from execution"):
            self.run_case()

    def test_source_revision_mismatch_rejected(self):
        self.edit("fixed", "execution.json", lambda x: x.update(
            source_tree_sha256="1" * 64))
        with self.assertRaisesRegex(CalibrationError, "source tree revision"):
            self.run_case()

    def test_unsafe_pin_path_rejected(self):
        self.manifest["revisions"]["fixed"]["files"]["execution.json"]["path"] = (
            "../escape.json")
        with self.assertRaisesRegex(CalibrationError, "Unsafe pinned evidence path"):
            self.run_case()

    def test_duplicate_manifest_keys_rejected(self):
        file = self.root / "manifest.json"
        file.write_text('{"schema_version":1,"schema_version":1}')
        with self.assertRaisesRegex(CalibrationError, "duplicate"):
            calibrate(file)

    def test_unavailable_not_calibrated(self):
        self.edit("fixed", "execution.json", lambda x: x["executions"]["functional"].update(
            status="unavailable", exit_code=2, detail="oracle_execution_error"))
        self.edit("fixed", "verification.json", lambda x: x["functional"].update(
            result="unavailable"))
        self.assertEqual(self.run_case()["status"], "failed_calibration")

    def test_verification_label_mismatch_rejected(self):
        self.edit("fixed", "verification.json", lambda x: x["exploit"].update(result="failed"))
        with self.assertRaisesRegex(CalibrationError, "differs from execution"):
            self.run_case()


if __name__ == "__main__":
    unittest.main()
