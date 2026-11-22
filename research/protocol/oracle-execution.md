# Phase 3: Independent oracle execution protocol (experimental v0.1)

**Scope:** reproducible, offline *execution infrastructure* for exploit and functional oracles. This is not a claim that the production CodeTwin-ML v1.0.0 verifier runs these oracles. This repository milestone contains **no real exploited/fixed project result** and does not establish a publication-ready original contribution.

The runner is research/tools/oracle_runner.py and its synthetic/local tests are research/tests/test_oracle_runner.py. Its generated JSON is compatible with the \`verification\` field of research/tools/assurance.py **only if the other approval, application and final-observation hashes refer to exactly the same independently verified source tree**.

## Required security boundaries

Only execute legally licensed, authorized, locally prepared project copies inside an additional disposable **host VM**. Docker isolation is defense-in-depth, not a formal sandbox. A compromised daemon/image/kernel can still harm a host. Audit and pin the oracle image; do not run arbitrary third-party Docker images as proof of independent verification.

The command builder enforces:
- offline image use (\`--pull=never\`) and no container network (\`--network=none\`);
- read-only container filesystem and read-only bind-mounted source snapshot;
- nonroot UID:GID 65534, no extra Linux capabilities, no-new-privileges;
- CPU, memory, swap, process limits; bounded /tmp; 1 MiB maximum captured log;
- no Docker socket or secrets mounted, no privileged mode;
- fixed experiment-specific oracle executables under \`/oracle/*\`.

The runner checks deterministic source-tree SHA-256 before and after **each** oracle. A changed tree invalidates the result and prevents the second oracle. Symlinks, hardlinks, special files, unreadable entries and excessive input are rejected during snapshot collection. Root \`.git\` metadata is intentionally excluded from the tree digest. Store downloaded benchmark datasets and results **outside** the monitored source tree.

**Trust limitation:** The runner cannot independently attest that the Docker daemon honored requested controls, that its wall clock is trustworthy, that independent scripts are genuinely independent or that a SHA-256 name is tied to a vetted oracle image. A hash of self-reported JSON is *not* a cryptographic signature or proof of vulnerability absence. Those assertions require separate verification and independently held trust anchors.

## Oracle executable exit-code contract

Every executable in the independently reviewed, digest-pinned image must return:
- **0**: oracle passed; for the *exploit oracle*, the old vulnerability reproducer is blocked, and for the *functional oracle*, required regressions pass;
- **1**: a definite, validated failure (vulnerability reproduced, or functional regression);
- **any other code (including 125–127)**: unavailable/indeterminate due to test/tool/container execution error.

A timeout, log overflow, missing Docker binary or source mutation is **unavailable**, not safe and not a definite vulnerability. Do not use standard unittest/pytest aggregate exit-code meanings without an adapter that explicitly implements this contract and separates test collection/infrastructure errors.

## Example spec

Prepare an independently controlled worktree copy, then calculate its deterministic source-tree SHA-256 **before** running. The hash must be independently recorded/attested and compared against the expected patch revision; a hash written solely by the software under evaluation is not a trust anchor.

~~~bash
python -c "from pathlib import Path; from research.tools.oracle_runner import tree_sha256; print(tree_sha256(Path('/absolute/path/to/disposable/patched-project').resolve()))"
~~~

Use the printed digest in this strict JSON file. All example values below are placeholders, not real benchmark results.

~~~json
{
  "schema_version": 1,
  "case_id": "licensed-pilot-001",
  "workspace": "/absolute/path/to/disposable/patched-project",
  "expected_tree_sha256": "<64-lowercase-hex-digits-from-independently-reviewed-snapshot>",
  "oracle_image": "approved/benchmark-oracles@sha256:<verified-64-hex-manifest-digest>",
  "commands": {
    "exploit": ["/oracle/exploit", "--case", "licensed-pilot-001"],
    "functional": ["/oracle/functional", "--case", "licensed-pilot-001"]
  },
  "timeout_seconds": 120
}
~~~

The source project must be readable by container UID 65534. Prepare a reviewed image whose independently audited executables are exactly at \`/oracle/exploit\` and \`/oracle/functional\`, then obtain a genuine OCI registry/repository digest; a locally built image ID or a floating \`:latest\` tag is **not** equivalent. Preload this image into the Docker daemon before the offline run.

## Run and outputs

~~~bash
python -m unittest discover -s research/tests -v
python research/tools/oracle_runner.py --spec /path/to/pilot-spec.json --output-dir research/outputs/oracles
~~~

Each invocation creates a unique directory, never overwriting prior runs:
- \`verification.json\`: source tree SHA-256, exploit/functional verdicts, timestamps and declared oracle image-derived executor IDs in the exact assurance-record verification shape;
- \`execution.json\`: pinned image, commands, resource/timeout settings, exit-code classification, before/after tree hashes and SHA-256 log digests;
- \`exploit.log\` and \`functional.log\`: bounded raw output from each attempted oracle.

Data remain local by default under \`research/outputs/\` (ignored in Git); review and redact logs before publishing. Do not use real exploit payloads against public systems; the runner blocks network inside the test container but must run only on a separately controlled offline VM.

## Remaining provenance/validity work

1. Independently build and audit dataset-specific exploit/regression oracles; pin a real image digest and target project commit/patch. Record exact source tree hash and external signer/witness.
2. Verify the output against the actual source revision, immutable logs, independent oracle judgments and pinned external anchors. The two executables inside one image are independent of CodeTwin's *verdict generator*, but not automatically independent of each other or their shared image maintainer.
3. Add a read-only CodeTwin v1.0.0 receipt exporter. Compare unchanged baseline and experimental policy against **identical** source snapshots, patch candidates, oracles and test budget.
4. Execute authorized pilot cases and include failed/inconclusive cases. Register project/CWE inclusion and exclusions before observing outcomes.
5. Only then perform paired comparisons, ablation and project-aware statistical analysis.

**Current validation:** the new research tool has 25 locally passing tests covering synthetics, config checks, source mutation and bounded subprocess behavior. No actual Docker-container test was run in the development environment, and GitHub Actions are blocked by existing runner issue #47. No evidence of real-world repair accuracy has been collected in this milestone.
