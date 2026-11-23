# Vul4Py original-research pilot: reproducible case admission

Status (2026-11-23): **offline selection code and 32 synthetic tests passed locally** (including CLI integration checks and exploit-proof false-positive regressions); full repository CI remains unverified.
This is case-selection instrumentation, not new benchmark evidence or an
independent oracle calibration. No actual Vul4Py vulnerability case, Docker
image, exploit, product repair, or policy comparison has been executed here.

Upstream source: https://github.com/tabudz/vul4py (MIT-licensed harness).
Before every use, pin the exact upstream commit; do not silently evaluate
a moving branch. The upstream dataset references third-party repositories
with potentially different licenses; review each case and its patch/test reuse
rights independently.

## Why a case-admission gate matters

Vul4Py's own runner writes a 11-column workspaces/scan_report.tsv with a
status including OK, NON_ORACLE, INFRA_BROKEN, TIMEOUT and UNEXPECTED.
Its status logic may fall back from parsed JUnit tests to subprocess exit
codes. An OK scan may be useful for setup but is not alone independent,
third-party-audited exploit ground truth. The scanner also merges partial
runs with older reports; avoid passing a stale aggregate as a single fresh
experiment without independently confirming run provenance.

The selection tool records every catalog row and every exclusion rather
than silently focusing on cases with favorable downstream policy outcomes.
It is intentionally conservative: first-pilot candidates must have

1. A unique, valid CVE/GHSA ID and exact Git commit for the upstream fix.
2. A matching workspace meta.json with distinct full 40-hex vulnerable
   and fixed revisions and consistent meta.versions.
3. An upstream scan status OK and verdict_src equal to
   struct+struct+struct+struct (all four oracle checks from JUnit structures).
4. At least one recorded, safe relative-path new_test_files entry.
5. The upstream scan's four pytest return codes and passed/failed/errored/skipped
   JUnit counts must be internally consistent with an observed four-oracle pattern:
   functional vulnerable/fixed and exploit fixed exit 0, exploit vulnerable
   exit 1, with nonempty executed tests; no timeout, process crash or malformed
   summary can enter the conservative pilot automatically.
6. All four original pytest JUnit XML files must be present under the case's
   logs directory. Their per-testcase outcomes must match the scan summaries,
   and the failing vulnerable exploit testcase must refer to a declared new
   exploit test. The inventory binds each raw XML's SHA-256 without embedding
   potentially sensitive raw logs.

Cases with non-OK scans, missing scans or the runner's rc fallback are retained
in excluded_cases with explicit reasons. These exclusions are not evidence
that they cannot be fixed, nor may they be hidden from an original article.
Any override requires a separately specified, independent, audited protocol.
The selection output also includes `selection_complete` and `pilot_shortfall`, so
an undersized pilot cannot be silently reported as complete. All excluded cases
remain listed. A case that passes *this* gate is still only a **candidate** until separately
reviewed exploit/functional oracles, actual source snapshots, license
eligibility and external evidence custody have been established.

## Reproduce offline

First, on a disposable, authorized lab machine with the upstream repository
already installed and pinned, follow its README to prepare workspaces and
run its scan. The upstream's setup may download projects and dependencies:
perform that step separately with supply-chain review, not through this
admission tool.

~~~bash
cd /path/to/pinned/vul4py
git rev-parse HEAD
python3 scripts/prepare.py --jobs 1
python3 scripts/vul4py.py --workspace-root workspaces scan --jobs 1
~~~

Record the full upstream commit and preserve the raw JUnit reports and original
scan_report.tsv as external immutable evidence. Then, from the CodeTwin
research checkout:

~~~bash
python -m unittest research.tests.test_admit_vul4py -v

python -m research.tools.admit_vul4py \
  --dataset-csv /path/to/pinned/vul4py/dataset/vul4py.csv \
  --scan-report /path/to/pinned/vul4py/workspaces/scan_report.tsv \
  --workspace-root /path/to/pinned/vul4py/workspaces \
  --benchmark-revision EXACT_40_CHARACTER_UPSTREAM_COMMIT \
  --pilot-size 20 \
  --seed 20261123 \
  --output /private/experiment-audit/vul4py-pilot-candidates.json
~~~

The preflight only reads files, refuses overwriting an existing output and
requires the output outside the upstream workspace. It validates four raw
JUnit XML files and records their digests, but it does not certify their
provenance, require a trusted signer, or independently execute a vulnerability. It records SHA-256 of
catalog and scan report, each selected candidate meta.json, Git revisions,
the complete list of excluded cases, selected case IDs, project groupings,
a fixed seed and stated limitations. Never commit private project snapshots,
raw evidence, access tokens, or unreviewed personal data.

## Pilot selection and statistical design

Cases are selected deterministically using
SHA256(ASCII(seed + "|" + vuln_id)) as ordering key (with vuln_id tie-break).
The selection prioritizes at most one case per repository first, then fills
the remainder from other eligible cases if the requested sample size exceeds
the number of eligible projects. The output reports selected independent
projects, distinct from repeated cases and repetitions.

Selection MUST be frozen before examining CodeTwin policy predictions.
The 15–20 candidate pilot is intended to evaluate feasibility,
reproducibility and failure modes, **not** to establish paper-scale
statistical power. For the full original research article, independently
document:

- Dataset and project-level selection bias from conditioning on reproducible
  scans and required JUnit structures.
- CWE coverage, project overlap, vulnerability disclosure dates and cases
  excluded for technical or licensing reasons.
- A held-out independent oracle and assessor review not derived from
  the candidate policy's own confidence labels.
- Identical patch/source bytes across baseline and research policies,
  verified by [byte-pairing](byte-pairing.md).
- An independent project-based sample-size or precision justification,
  pre-specified acceptance/abstention costs, and cluster-aware statistics.

After the case and oracle reviews, run the separately pinned,
container-isolated [calibration procedure](benchmark-calibration.md).
Do not directly translate a scan OK into calibrate_oracles.py's calibrated
status or a VERIFIED CodeTwin repair.

### Provenance and limitations

The tool does **not** access the network or Docker, execute patches/tests,
read raw CodeTwin production data, verify benchmark licenses, validate Docker
image digest custody, or prove that the upstream source revisions are authentic.
Self-recorded hashes of local files cannot substitute for an independent
trusted anchor. The conservative JUnit/exit-code criteria can exclude valid
cases whose original scanner uses a nonstandard runner; quantify and disclose
this selection bias. Use independent case audits rather than bypassing the gate. An actual original research article must report genuine
measured results, including negative and unavailable cases.
