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
if [[ -f workspaces/scan_report.tsv && "${RESUME_SCAN:-0}" != "1" ]]; then
  echo "Existing scan_report.tsv preserved; set RESUME_SCAN=1 only for an explicitly reviewed rerun." >&2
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
