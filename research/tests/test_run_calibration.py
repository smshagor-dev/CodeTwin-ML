"""Synthetic, mocked runner to exercise exact two-revision evidence assembly."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from research.tools.calibrate_oracles import sha256
from research.tools.run_calibration import run_pair
from research.tests import test_calibrate_oracles as fixtures


class PairedCalibrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mock_fixture = fixtures.CalibrateTests("test_valid_synthetic_flip_is_calibrated")
        self.mock_fixture.setUp()
        self.addCleanup(self.mock_fixture.doCleanups)
        source = self.mock_fixture
        self.root = source.root
        self.specs = {
            p: {
                "case_id": "synthetic-1", "oracle_image": source.img,
                "commands": source.commands, "timeout_seconds": 120,
                "workspace": str(self.root / p),
                "expected_tree_sha256": source.manifest["revisions"][p]["source_tree_sha256"],
            }
            for p in ("vulnerable", "fixed")
        }
        self.call_order = []

    def load(self, spec):
        return self.specs[Path(spec).stem]

    def collect(self, spec, output):
        p = "vulnerable" if spec is self.specs["vulnerable"] else "fixed"
        self.call_order.append(p)
        # Copy synthetic runner-shaped files; no Docker or exploit is executed.
        import shutil
        out = output / "mock-run"
        out.mkdir(parents=True)
        for name in ("execution.json", "verification.json", "exploit.log", "functional.log"):
            shutil.copy2(self.root / p / name, out / name)
        return out, {}

    def execute(self):
        return run_pair(Path("vulnerable.json"), Path("fixed.json"), self.root / "output",
                        "synthetic-only", "a" * 40,
                        load_spec_fn=self.load, collect_fn=self.collect)

    def test_calibration_runs_both_and_writes_pinned_manifest(self):
        path, result = self.execute()
        self.assertEqual(self.call_order, ["vulnerable", "fixed"])
        self.assertEqual(result["status"], "calibrated")
        manifest = json.loads((path / "calibration-input.json").read_text())
        self.assertEqual(manifest["timeout_seconds"], 120)
        self.assertEqual(manifest["benchmark_revision"], "a" * 40)
        self.assertEqual(json.loads((path / "calibration-result.json").read_text()), result)

    def test_different_image_cannot_be_compared(self):
        self.specs["fixed"]["oracle_image"] = "other@sha256:" + "f" * 64
        with self.assertRaisesRegex(ValueError, "oracle_image"):
            self.execute()
        self.assertFalse(self.call_order)

    def test_different_budget_cannot_be_compared(self):
        self.specs["fixed"]["timeout_seconds"] = 100
        with self.assertRaisesRegex(ValueError, "timeout_seconds"):
            self.execute()

    def test_identical_source_revisions_rejected(self):
        self.specs["fixed"]["expected_tree_sha256"] = "1" * 64
        with self.assertRaisesRegex(ValueError, "must differ"):
            self.execute()

    def test_different_case_id_rejected(self):
        self.specs["fixed"]["case_id"] = "other-case"
        with self.assertRaisesRegex(ValueError, "case_id"):
            self.execute()

    def test_overlapping_workspaces_are_refused_before_collection(self):
        for parent, child in (("vulnerable", "fixed"), ("fixed", "vulnerable")):
            with self.subTest(parent=parent, child=child):
                original = self.specs[child]["workspace"]
                self.specs[child]["workspace"] = str(
                    Path(self.specs[parent]["workspace"]) / "nested")
                try:
                    with self.assertRaisesRegex(ValueError, "workspaces must be disjoint"):
                        self.execute()
                    self.assertFalse(self.call_order)
                    self.assertFalse((self.root / "output").exists())
                finally:
                    self.specs[child]["workspace"] = original

    def test_resolved_workspace_alias_is_refused(self):
        self.specs["fixed"]["workspace"] = str(
            self.root / "alias" / ".." / "vulnerable")
        with self.assertRaisesRegex(ValueError, "workspaces must be disjoint"):
            self.execute()
        self.assertFalse(self.call_order)

    def test_cross_phase_runner_output_is_refused(self):
        def bad_collect(spec, output):
            return self.collect(spec, output.parent / "fixed")
        with self.assertRaisesRegex(ValueError, "outside the assigned phase"):
            run_pair(Path("vulnerable.json"), Path("fixed.json"), self.root / "output",
                     "synthetic-only", "a" * 40,
                     load_spec_fn=self.load, collect_fn=bad_collect)
        self.assertEqual(self.call_order, ["vulnerable"])

    def test_untrusted_runner_output_cannot_be_calibrated(self):
        def bad_collect(spec, output):
            out, result = self.collect(spec, output)
            (out / "functional.log").write_text("tampered")
            return out, result
        with self.assertRaisesRegex(ValueError, "log digest"):
            run_pair(Path("vulnerable.json"), Path("fixed.json"), self.root / "output",
                     "synthetic-only", "a" * 40,
                     load_spec_fn=self.load, collect_fn=bad_collect)


if __name__ == "__main__":
    unittest.main()
