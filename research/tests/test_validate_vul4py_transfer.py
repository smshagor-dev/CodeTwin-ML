import json, tempfile, unittest
from pathlib import Path
from unittest import mock
from research.scripts.validate_vul4py_transfer import validate, EXCLUDED, PIN

class TransferValidationTests(unittest.TestCase):
    def test_metadata_schema_uses_actual_refs(self):
        self.assertEqual(EXCLUDED, {"CVE-2024-47164", "CVE-2024-4941"})
        self.assertEqual(len(PIN), 40)

    def test_custom_root_is_passed_to_validator(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "workspaces").mkdir()
            (root / "workspaces/prepare_summary.tsv").write_text("vuln_id\tstatus\tmessage\n" +
                "\n".join(f"C{i}\tOK\tmeta" for i in range(98)) + "\n" +
                "CVE-2024-47164\tERROR\tx\nCVE-2024-4941\tERROR\tx\n")
            with mock.patch("research.scripts.validate_vul4py_transfer.run", side_effect=lambda *a, cwd: PIN if a[:2] == ("git", "rev-parse") else ""):
                with self.assertRaises(AssertionError):
                    validate(root)

if __name__ == "__main__":
    unittest.main()
