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
LAB_ROOT="$LAB_ROOT" VUL4PY="$VUL4PY" python3 "$RESEARCH/research/scripts/validate_vul4py_transfer.py" --vul4py "$VUL4PY"

export VUL4PY_TOOLS_ROOT="${VUL4PY}/workspaces/.vul4py_tools"
export VUL4PY_TEST_TIMEOUT="900"
cd "$VUL4PY"
if [[ -f workspaces/scan_report.tsv ]]; then
  if LAB_ROOT="$LAB_ROOT" VUL4PY="$VUL4PY" python3 - <<'PY'
import csv, os
from pathlib import Path
root = Path(os.environ["VUL4PY"])
summary = {r.split("\t", 1)[0] for r in (root / "workspaces/prepare_summary.tsv").read_text().splitlines()[1:]}
with (root / "workspaces/scan_report.tsv").open(newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f, delimiter="\t"))
ids = {r.get("vuln_id") or r.get("case_id") for r in rows}
raise SystemExit(0 if len(rows) == 100 and ids == summary else 1)
PY
  then
    echo "Complete scan_report.tsv preserved; skipping scan."
  else
    echo "Partial scan_report.tsv detected; resuming missing cases." >&2
    python3 scripts/vul4py.py --workspace-root workspaces scan --jobs "${JOBS:-1}"
  fi
else
  python3 scripts/vul4py.py --workspace-root workspaces scan --jobs "${JOBS:-1}"
fi

cd "$RESEARCH"
LAB_ROOT="$LAB_ROOT" VUL4PY="$VUL4PY" python3 -m research.tools.admit_vul4py \
  --dataset-csv "$VUL4PY/dataset/vul4py.csv" \
  --scan-report "$VUL4PY/workspaces/scan_report.tsv" \
  --workspace-root "$VUL4PY/workspaces" \
  --benchmark-revision "$PIN" --pilot-size 20 --seed 20261123 \
  --output "$LAB_ROOT/vul4py-pilot-candidates.json"

echo "Scan and strict admission completed. Review license eligibility and oracle image custody before calibration."
