# Independent oracle review package

This package is a checklist and not an oracle approval. The existing
`Dockerfile.oracle`, `Dockerfile.pytest-oracle`, `oracle_runner.py`, and
`run_calibration.py` are the execution infrastructure. A case-specific image
must be built from a private reviewed context containing:

- exactly two reviewed executables under `/oracle/exploit` and
  `/oracle/functional`;
- hash-locked dependencies and a recorded Linux/AMD64 base image digest;
- no benchmark source, mutable host-mounted tests, credentials, Docker socket,
  or network access;
- explicit exit-code semantics from `research/protocol/oracle-execution.md`.

The reviewer must independently record the image repository manifest digest,
source-tree digests for vulnerable/fixed revisions, license decisions, test
identities, and the raw oracle logs. A local image ID or self-authored JSON hash
is not an independent approval. No executable oracle image is claimed or
fabricated by this package.
