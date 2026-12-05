# Dedicated Docker research lab

This lab adds a containerized test environment and a host-side entry point for the existing real benchmark calibration pipeline. It does not expose a Docker socket to the test container, alter production services, or bypass required CI. No benchmark or Docker build has been verified by this commit.

## 1. Dedicated VM

Use a disposable Linux VM (not a production WSL distribution or shared production Docker daemon), with approximately 4 GB RAM, 2 CPU cores and at least 30 GB free disk. Install Git, Python 3.11+ and Docker Engine with Compose using the official instructions: https://docs.docker.com/engine/install/ubuntu/. Do not mount credentials, host home directories, or production databases. Disconnect the VM from the network before executing reviewed oracle workloads. Docker is not a VM-level security boundary.

## 2. Research tooling smoke test

From the repository root, set PYTHON_BASE to an independently reviewed Python 3.11+ repository digest, already obtained in the provisioning stage. Do not use a mutable tag.

    export PYTHON_BASE='python@sha256:REPLACE_WITH_REVIEWED_DIGEST'
    docker compose -f research/lab/compose.yaml build
    docker compose -f research/lab/compose.yaml run --rm research-tests

The placeholder is not a valid digest; replace it first. These tests are harness tests, not benchmark measurements. Do not weaken existing CI if a test fails.

## 3. Real Vul4Py pilot

Start with the three previously identified candidate projects (sqlparse, urllib3 and codecov-python). The exact catalog is pinned to f80f861012cb7b7cfeca7323be51d33e72eaf8f3. Follow the upstream preparation process in https://github.com/tabudz/vul4py/tree/f80f861012cb7b7cfeca7323be51d33e72eaf8f3 and the existing [admission protocol](../protocol/vul4py-admission.md). Review licenses, dependency provenance and actual vulnerable/fixed commits before executing code. The upstream setup can download dependencies; provision in a disposable staging VM with no secrets and review the inputs before transferring them to the offline execution VM. The upstream scan is preliminary, not independent evidence.

Use the existing [calibration protocol](../protocol/benchmark-calibration.md) to create independently reviewed, digest-pinned oracle image(s) and separate vulnerable/fixed specs. The image must provide the reviewed /oracle/ executables and comply with the runner's 512 MiB/1 CPU limits; tool errors and timeouts are unavailable. Do not use the test image above as the oracle image. Use the same image and commands for both snapshots.

Once the reviewed image, clean pinned checkout, scan report and specs are available in the offline VM:

    export CODETWIN_DISPOSABLE_VM=acknowledged
    bash research/lab/run-pilot.sh /lab/vul4py /lab/workspaces "$ORACLE_IMAGE" /lab/specs/vulnerable.json /lab/specs/fixed.json /private/audit/pilot-001

The command runs the existing pilot doctor and actual paired oracle calibration, retains private evidence outside all source roots, and propagates failures. Run once per admitted case using a fresh output directory. The acknowledgement is an operator assertion, not attestation of isolation.

## 4. Study expansion

After calibration, execute the unchanged CodeTwin v1.0.0 baseline and the proposed verifier against the identical patch and follow [paired evaluation](../protocol/paired-evaluation.md). Keep Vul4J and authorized first-party projects (OpenMindAI, Ekushey AI, LLM Bridge) as separately reported cohorts. Never use live production deployments, credentials or user data for tests. Record exclusions, unavailable results and actual oracle receipts. Raw evidence stays outside Git. No result or effect size is implied by lab setup.
