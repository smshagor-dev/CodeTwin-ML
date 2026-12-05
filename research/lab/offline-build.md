# Stage the first three real projects and prepare reviewed images

In an isolated staging VM, obtain authorized local Git repositories for the three exact upstream projects, including both pinned commits. No checkout or project dependency execution is done by the new source materializer.

From CodeTwin repository root:

    python -m research.lab.stage_sources --case CVE-2021-32839 --repo /staging/sqlparse --output /staging/pairs/sqlparse
    python -m research.lab.stage_sources --case CVE-2021-28363 --repo /staging/urllib3 --output /staging/pairs/urllib3
    python -m research.lab.stage_sources --case CVE-2019-10800 --repo /staging/codecov-python --output /staging/pairs/codecov

Use a private, trusted Linux staging filesystem, no concurrent writers, and an output path with no symlink ancestors. The tool exports raw Git object bytes (not checkout-filtered content), preserves executable modes, rejects unsupported tree types and checks the fix first parent. It produces distinct vulnerable/fixed snapshots and a per-file SHA-256 manifest. This is source preparation only; it is not upstream benchmark admission or oracle evidence. The upstream Vul4Py preparation additionally backports test/support files: keep those independently reviewed oracle inputs separate from these original trees.

For each case, the independent reviewer prepares a private build context containing only:

- requirements.lock: exact dependency versions and trusted wheel hashes (including transitive dependencies).
- wheelhouse/: audited wheels for the chosen Python/platform.
- oracles/exploit and oracles/functional: independently reviewed executable scripts implementing the exit contract from ../protocol/oracle-execution.md.

Build in a dedicated staging VM using a reviewed, locally available digest-pinned base. No dependency fetching or source builds are permitted by the Dockerfile. For example, after the reviewer sets PYTHON_BASE and LAB_IMAGE_TAG:

    docker build --network=none --pull=false -f research/lab/Dockerfile.oracle --build-arg PYTHON_BASE="$PYTHON_BASE" -t "$LAB_IMAGE_TAG" /staging/reviewed-context

A build tag is NOT an oracle identity. Publish to an approved staging registry, verify its repository digest, and preload that exact image into the offline disposable execution VM. The existing run-pilot.sh rejects unpinned references. Never publish source snapshots, private tests or credentials to a public registry. If reviewer-approved wheel dependencies or scripts are missing, the image is not ready.

Then use the existing calibration and baseline pipeline. No Docker build, real upstream source export or benchmark run has been verified here. Local source-materialization test used a temporary real Git repository with artificial files, not a vulnerability benchmark.
