#!/usr/bin/env bash
# Run a real, operator-reviewed calibration on a dedicated disposable Linux VM.
set -euo pipefail
usage() {
  printf '%s\n' 'Usage: bash research/lab/run-pilot.sh BENCHMARK_CHECKOUT WORKSPACES ORACLE_IMAGE VULNERABLE_SPEC FIXED_SPEC PRIVATE_OUTPUT_DIR' >&2
  exit 2
}
[[ $# -eq 6 ]] || usage
[[ ${CODETWIN_DISPOSABLE_VM:-} == acknowledged ]] || {
  echo 'Refusing: use an isolated disposable VM; explicitly acknowledge it.' >&2; exit 2;
}
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$ROOT"
checkout="$(realpath -e -- "$1")"
workspaces="$(realpath -e -- "$2")"
image="$3"
vulnerable="$(realpath -e -- "$4")"
fixed="$(realpath -e -- "$5")"
out="$(realpath -m -- "$6")"
revision=f80f861012cb7b7cfeca7323be51d33e72eaf8f3
[[ "$image" =~ ^[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}$ ]] || { echo 'Image must have a repository digest' >&2; exit 2; }
# Use an actual local Docker daemon, not a production or remote context.
[[ -z ${DOCKER_HOST:-} && -z ${DOCKER_CONTEXT:-} ]] || { echo 'Unset Docker remote/context overrides' >&2; exit 2; }
[[ "$(docker context inspect --format '{{.Endpoints.docker.Host}}')" == unix:///var/run/docker.sock ]] || { echo 'Dedicated Linux VM local daemon required' >&2; exit 2; }
python - "$ROOT" "$checkout" "$workspaces" "$out" "$image" "$vulnerable" "$fixed" <<'PY'
import json
import sys
from pathlib import Path
from research.tools.oracle_runner import load_spec
root, checkout, workspaces, out = map(Path, sys.argv[1:5])
if any(out.is_relative_to(p) or p.is_relative_to(out) for p in (root, checkout, workspaces)):
    raise SystemExit("Private output must be disjoint from all source and benchmark roots")
if out.exists():
    raise SystemExit("Use a new private output directory")
for path in sys.argv[6:]:
    spec = load_spec(Path(path))
    if spec["oracle_image"] != sys.argv[5]:
        raise SystemExit("Spec image differs from reviewed lab image")
    workspace = Path(spec["workspace"])
    if out.is_relative_to(workspace) or workspace.is_relative_to(out):
        raise SystemExit("Output overlaps oracle source snapshot")
PY
umask 077
mkdir -p -- "$(dirname -- "$out")"
mkdir -- "$out"
python -m research.tools.pilot_doctor \
  --benchmark-checkout "$checkout" --workspace-root "$workspaces" \
  --benchmark-revision "$revision" --oracle-image "$image" \
  --min-free-gib 8 --output "$out/doctor.json"
python -m research.tools.run_calibration \
  --vulnerable-spec "$vulnerable" --fixed-spec "$fixed" \
  --output-dir "$out/calibrations" --benchmark-id vul4py --benchmark-revision "$revision"
