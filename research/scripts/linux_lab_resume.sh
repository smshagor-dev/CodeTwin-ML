#!/usr/bin/env bash
set -Eeuo pipefail

# Run this script on an authorized disposable Ubuntu VM. It deliberately does
# not call prepare.py: the prepared Windows workspaces are transferred intact.
LAB_ROOT="${LAB_ROOT:-/srv/codetwin-lab}"
VUL4PY="${LAB_ROOT}/vul4py"
RESEARCH="${LAB_ROOT}/CodeTwin-ML"
PIN="f80f861012cb7b7cfeca7323be51d33e72eaf8f3"

command -v git >/dev/null
command -v python3 >/dev/null
command -v docker >/dev/null
test "$(git -C "$VUL4PY" rev-parse HEAD)" = "$PIN"
test "$(docker info --format '{{.ServerVersion}}')" != ""
python3 - <<'PY'
from pathlib import Path
import json, os, stat, subprocess
root = Path(os.environ.get("VUL4PY", "/srv/codetwin-lab/vul4py"))
summary = root / "workspaces/prepare_summary.tsv"
rows = summary.read_text(encoding="utf-8").splitlines()[1:]
assert len(rows) == 100, len(rows)
assert sum("\tOK\t" in r for r in rows) == 98
assert sum("\tERROR\t" in r for r in rows) == 2
for case in ("CVE-2024-47164", "CVE-2024-4941"):
    row = next(r for r in rows if r.startswith(case + "\t"))
    assert "ERROR" in row
for meta in root.glob("workspaces/*/meta.json"):
    data = json.loads(meta.read_text(encoding="utf-8"))
    for key in ("vulnerable_revision", "fixed_revision"):
        assert len(data[key]) == 40 and all(c in "0123456789abcdef" for c in data[key])
    for tree in (meta.parent / "vulnerable", meta.parent / "fixed"):
        assert tree.is_dir() and not tree.is_symlink()
        for p in tree.rglob("*"):
            assert not p.is_symlink(), p
            if p.is_file():
                assert stat.S_ISREG(p.stat().st_mode)
print("transfer integrity checks passed")
PY

export VUL4PY_TOOLS_ROOT="${VUL4PY}/workspaces/.vul4py_tools"
export VUL4PY_TEST_TIMEOUT="900"
cd "$VUL4PY"
python3 scripts/vul4py.py --workspace-root workspaces scan --jobs "${JOBS:-1}"

cd "$RESEARCH"
python3 -m research.tools.admit_vul4py \
  --dataset-csv "$VUL4PY/dataset/vul4py.csv" \
  --scan-report "$VUL4PY/workspaces/scan_report.tsv" \
  --workspace-root "$VUL4PY/workspaces" \
  --benchmark-revision "$PIN" --pilot-size 20 --seed 20261123 \
  --output "$LAB_ROOT/vul4py-pilot-candidates.json"

echo "Scan and strict admission completed. Review license eligibility and oracle image custody before calibration."
