# Phase 4: Unmodified CodeTwin-ML verification baseline

**Implementation:** research/tools/export_baseline.py
**Source mapping:** crates/codetwin-core/src/repair_workflow.rs (VerifiedRepairService).
**Status:** read-only baseline export implemented and tested using a synthetic SQLite schema fixture. No live production database was opened, and no real vulnerability experiment has been conducted.

## What the actual existing verifier checks

The product's existing \`verify_plan\` reads proposed \`repair_changes\`, compares each proposed-content hash to the current file hash and, when a finding is linked, checks whether the finding state is resolved. Its run statuses include \`verified\`, \`mismatch\`, \`incomplete\`, and \`applied_finding_open\`. The product's \`verified\` status **does not by itself prove exploit elimination, functional regression correctness or externally audited provenance**.

The research exporter uses the same underlying persisted SQLite tables as the Rust implementation:
\`repair_plans\`, \`repair_changes\`, \`repair_verification_runs\`, \`repair_verification_items\`.
It does not call or modify the verifier; this is crucial to retaining an **unchanged** v1.0.0 baseline.

## Privacy, source reproducibility and trust

1. Obtain explicit authorization for any DB analysis. Prefer entirely synthetic/authorized experimental databases and disposable copied projects. Do not read or publish user production data as research evidence without consent and data review.
2. Create an **offline SQLite backup with SQLite's online backup API**, not a raw copy of an active WAL-mode database. Never run the exporter on a live production database.
3. Keep the backup, source patches, oracle logs and HMAC key outside Git; the repository ignores \`research/outputs/\`. Treat the backup as confidential.
4. Generate and retain a separate **random 32-byte pseudonymization key** in a protected location outside the repository. This key must be retained securely for matching the same repair across runs; never commit or upload it. Path, project, run and repair IDs are replaced by HMAC-SHA256 pseudonyms.
5. Supply the **actual exact source commit of the tested CodeTwin v1.0.0 build**. Merely knowing the Git tag or product version is insufficient to prove an installed binary was built from that commit.
6. The exporter never emits original patch contents, relative paths, project identifiers, finding identifiers, report text or source snippets. Nonetheless, inspect metadata and receipts for sensitive information before publication. It cannot guarantee de-identification under all auxiliary information.

## Example commands

First: from an authorized, offline CodeTwin local test database create a consistent backup. This **illustrative** command must be run on the local machine; never use the live production path as the research input.

~~~python
import sqlite3
from pathlib import Path

source = Path("/path/to/authorized/test-database.sqlite").resolve()
backup = Path("/private/research-data/test-database-snapshot.sqlite")
if backup.exists():
    raise FileExistsError(backup)
backup.parent.mkdir(parents=True, exist_ok=True)
with sqlite3.connect(source.as_uri() + "?mode=ro", uri=True) as src:
    with sqlite3.connect(backup) as dst:
        src.backup(dst)
~~~

Create a protected key outside the repository (example only; protect permissions/backup independently):

~~~python
from pathlib import Path
import secrets

key = Path("/private/research-data/pseudonym-key.bin")
if key.exists():
    raise FileExistsError(key)
key.parent.mkdir(parents=True, exist_ok=True)
key.write_bytes(secrets.token_bytes(32))
~~~

Then from repository root:

~~~bash
python research/tools/export_baseline.py \
  --database /private/research-data/test-database-snapshot.sqlite \
  --repair-id "EXACT_APPROVED_TEST_REPAIR_ID" \
  --key-file /private/research-data/pseudonym-key.bin \
  --source-commit "EXACT_40_CHARACTER_V1_SOURCE_COMMIT" \
  --output research/outputs/baseline/test-case-001.json
~~~

Run local tests:

~~~bash
python -m unittest discover -s research/tests -v
~~~

Output contains \`case_id\`, \`policy: codetwin_v1_internal\`, \`verdict\`, pseudonymized project/change references, bounded per-run statuses/counts, and a compulsory limitation statement. \`verified\` here means the CodeTwin internal workflow's own verified claim, *not* an independently verified repair. Rejected/mismatched and inconclusive/not-run are distinct. It fails closed on unexpected status, inconsistent counts, missing change rows, contradicted hashes, project mismatches or export truncation.

## Research pairing and the next experiment

A paired study must use the identical licensed vulnerable case, candidate patch, source snapshot and oracle definitions for both the unmodified CodeTwin v1 baseline and the proposed evidence-dependent method. The new [read-only exact-byte verifier](byte-pairing.md) recomputes the baseline export from an offline SQLite backup, checks persisted proposed content against frozen before/after sources, and emits an independently reviewable private pairing receipt. It changes no production CodeTwin code.

The independent exploit-and-functional oracle runner outputs \`research/tools/oracle_runner.py\` must be adjudicated independently before declaring ground truth. Map the experiment's dataset case ID to the pseudonymized CodeTwin repair ID using a separately held, access-controlled mapping; never infer the pairing from timestamps or project names. The study assembler now requires a pinned byte-pairing receipt per repetition and produces a schema-v2 manifest; the statistical analyzer rejects unpaired schema-v1 manifests. Neither the tool nor a self-signed hash provides independent assessor custody or actual exploit proof.

To prevent artificial gains, treat an existing CodeTwin internal \`verified\` claim as a baseline prediction to evaluate against external oracles; never mark it objectively safe just because a file-hash comparison succeeds. Failures, abstentions and unavailable oracles must remain in the study accounting.

Before population-scale results: prepare audited offline oracle container images, pin vulnerable/fixed projects, preregister permitted CWE families and cases, independently capture approval/source revisions and run the same candidate patch across all policies. The 22 baseline fixture tests pass locally; this is instrumentation validation only. GitHub-hosted CI remains blocked by runner allocation issue #47.
