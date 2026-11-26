# Paired sqlparse functional pilot

The two pinned upstream revisions have 21 Python package files each. All 22 unique blobs were retrieved and matched against the stored Git object identities, including the two versions of the changed file. This is source-identity evidence only: the source bytes could not be transferred into the local execution container, and the complete repositories were not run.

In an isolated disposable Linux VM, pre-provision the reviewed Python repository-digest image and an authorized local clone of sqlparse containing both pinned commits. Disconnect networking before running the experiment. From the CodeTwin research checkout:

    export CODETWIN_DISPOSABLE_VM=acknowledged
    python -m research.lab.run_sqlparse_functional --repo /lab/sqlparse --python-image "$PYTHON_IMAGE" --output /private/pilot/sqlparse-001

This command stages exact Git blobs, runs the same eight normal API controls for each revision in separately named restricted containers, and records the before/after tree digests, bounded logs, image pin and per-revision outcome. It refuses missing Docker, remote daemon overrides, mutable image tags and reused output directories. It does not replace independent security oracle calibration or the paired CodeTwin policy study.

Local validation on 2026-11-26: source-stage and command-construction unit tests passed (2/2); the missing-Docker path returned exit 2 without creating output. The tested stage_sources.py and its test have exact committed Git blob identities. Docker execution remains unverified. No full-project functional or security outcome is claimed.

Source identity receipt: [sqlparse-package-byte-identity-2026-11-26.json](../protocol/sqlparse-package-byte-identity-2026-11-26.json).
