# Exact-byte policy pairing — private experiment protocol

Status (2026-11-23): offline identity verifier and schema-v2 study gate implemented.
All tests and existing fixtures are synthetic. No licensed vulnerable-project
cases, real exploit oracles or production databases have been evaluated here.
Hosted GitHub Actions runner allocation remains blocked by issue #47.

## Research problem this prevents

The original CodeTwin v1.0.0 exporter intentionally redacts raw repair contents,
while its internal VERIFIED status checks proposed file hashes/finding state and
does not establish exploit elimination. Sharing a project name, case ID, CWE or
timestamp does not prove two policies decided on the same exact candidate patch.

For paired original research, both policy decisions must refer to exactly the
same **before source snapshot**, **after source snapshot**, and **complete
full-file replacement set**. Otherwise any apparent reduction in unsafe
verification can be confounded by a different patch or revision.

## Read-only byte-pairing verifier

Implementation: research/tools/verify_pairing.py.

Inputs MUST come from an authorized, locally frozen lab:

- A consistent offline SQLite backup from CodeTwin's actual
  repair_plans, repair_changes, repair_verification_runs and
  repair_verification_items tables (NOT a production/live DB).
- The exact repair ID and protected >=32-byte HMAC pseudonymization key used
  to export the **same** unchanged CodeTwin v1.0.0 baseline receipt.
- Original exported baseline JSON, and the candidate policy's strict
  evidence-gated record JSON for that pseudonymous case.
- Two distinct, complete, immutable source directory copies, BEFORE and
  AFTER the proposed full-file replacements. The snapshots may contain
  .git metadata, which is excluded from the tree digest.
- A private, write-once output location OUTSIDE both source trees.

From a local checkout of the research branch:

~~~bash
python -m unittest discover -s research/tests -v

python -m research.tools.verify_pairing \
  --database /private/pilot/offline-codetwin.sqlite \
  --repair-id "EXACT_AUTHORIZED_TEST_REPAIR_ID" \
  --key-file /private/pilot/secret-hmac-key.bin \
  --baseline /private/pilot/receipts/baseline.json \
  --record /private/pilot/records/evidence-gated.json \
  --before /private/pilot/snapshots/before \
  --after /private/pilot/snapshots/after \
  --output /private/pilot/pairings/case-001-run-0.json
~~~

The tool recomputes the baseline receipt from the **offline database** using
the supplied secret key and original source commit, requiring exact equality
with the referenced baseline JSON. It reads the actual persisted
repair_changes.proposed_content and proposed_byte_size, verifies their UTF-8
bytes against proposed_content_hash, and verifies each original
base_content_hash and proposed hash against files in the frozen BEFORE/AFTER
trees. No changed, added, deleted or unauthorized files outside the approved
full-file replacement inventory are accepted.

The before/after tree digests use oracle_runner.tree_sha256, including relative
directory names, relative file names, lengths and SHA-256 of bytes, with a
domain separator; this is **not** a Git commit SHA or plain SHA-256 over a
single source file. Symlinks, hardlinks, malformed directories, changed
snapshots and oversized trees fail closed. The tool rechecks tree hashes before
returning to detect concurrent mutation; snapshots must independently be
frozen and audited in a disposable host VM.

The patch-set identity is:

~~~text
SHA256(
  b"CodeTwin-ML/research-patch-set/v1\0" +
  canonical_json([
    {"path": relative_repo_path,
     "base": sha256_before_file,
     "proposed": sha256_after_file},
    ... sorted by path
  ])
)
~~~

canonical_json means sorted object keys, compact separators, ASCII-escaped
JSON, no NaN. It binds **exact file replacement bytes**, rather than
unreliable diff formatting. Both the approval and application patch digest in
the candidate record must match this independently recomputed value.
The source-before and source-after record digests must match the tree digests.
All changed paths must exactly match the original CodeTwin repair inventory,
and the pseudonymous path references and changed-file count must match the
baseline export.

Output is a bounded, pseudonymous JSON receipt with
status=byte_paired, SHA-256 of both input receipt/record files, before/after
tree digests, patch-set digest, changed file count and HMAC path references,
and SHA-256 of the offline database snapshot. No source snippets or raw
paths are written to the receipt. Keep even this metadata PRIVATE until
privacy and disclosure review.

**Do not misinterpret local checks:** a self-produced byte-pairing receipt
does not attest that the SQLite snapshot, source snapshots, policy application
or oracle executions were independently witnessed, nor that the patch fixed
the vulnerability. An external assessor must hold independent input pins,
review the tool, confirm source and patch provenance, inspect the raw
exploit/regression logs, and anchor the study manifest outside the
record-authoring trust domain.

## Strict paired study assembly: schema v2

The paired-study input configuration (research/tools/assemble_study.py) retains
schema_version=1 for its input format, but each case now REQUIRES a pairings
array with one separately pinned, unique receipt per repetition:

~~~json
{
  "case_id": "actual-pseudonymous-case-id",
  "project_id": "approved-project-001",
  "condition": "legitimate-repair",
  "adjudication": {"path": "heldout/case-001-adjudication.json", "sha256": "ACTUAL_SHA256"},
  "observations": ["... unchanged baseline and candidate rows for each repetition ..."],
  "pairings": [
    {
      "repetition": 0,
      "receipt": {
        "path": "pairings/case-001-run-0.json",
        "sha256": "ACTUAL_SHA256"
      }
    }
  ]
}
~~~

The assembler emits a **schema-version-2 manifest** with separately pinned
ground_truth, observations and pairings indexes. Each index entry also pins
the candidate's approval/oracle anchor record. research/tools/evaluate.py
revalidates the original baseline, source/patch identity, both candidate input
records and then **replays the experimental decision** from pinned approval,
oracle and witness anchors on every evaluation. It refuses a forged verdict even
if someone updates the observations file and its manifest pin. research/tools/analyze_paired.py refuses schema-v1 unpaired
manifests for original-research statistical inference.

Pairing checks include:

1. Every case × repetition has exactly one paired receipt. No omitted,
   duplicated or reused pairing file can silently disappear.
2. Baseline and experimental input SHA-256 pins match that repetition's
   actual observation records, not another case's receipts.
3. Source-before/after tree hashes and patch-set digest match both the
   pairing receipt and candidate policy fields.
4. Pseudonymous changed-path inventory matches the CodeTwin baseline export.
5. Repetitions for the same case retain identical source-before, source-after
   and patch-set digests. The individual execution receipts may still vary.
6. Any broken pin, malformed schema, replayed verdict inconsistency, ambiguity or mismatch aborts assembly;
   partially written study output files are removed.

The v1 evaluator remains available only for **legacy descriptive fixtures**.
It does not provide original-article inference without exact pairing.

## Explicit experimental limitations

- The current repo has **zero** newly run real vulnerability benchmarks.
- Study input pins alone are self-asserted unless independently held; the
  verifier cannot prove which process authored a JSON receipt.
- The verifier does not execute or grade exploit, functional, provenance or
  approval oracles, or change the production CodeTwin core.
- Only strict full-file replacements in unchanged directory structure are
  eligible. Added/deleted files require a new separately specified adapter,
  not a permissive bypass.
- Exporter pseudonymization and patch digests do not certify perfect privacy.
- Run all authorized untrusted benchmark code in disposable, isolated
  environments; preserve raw evidence for external audit and retain negative
  and unavailable outcomes.
- Synthetic fixtures must NEVER be reported as dataset or publication results.
