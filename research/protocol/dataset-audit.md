# Dataset suitability audit — baseline code review (2026-11-22)

This audit reviews the existing pinned dataset catalog in datasets/catalog.json and the current Rust dataset-benchmark implementation. It is a static code/catalog audit, **not a measured benchmark result**. Before any external dataset is downloaded or used for publication, check original upstream documentation, licensing, data quality, splits, leakage risk, and individual oracle availability.

| Catalog ID | Current dataset-benchmark task | Research use / limitation |
| --- | --- | --- |
| code_x_glue_defect_detection | vulnerability_detection | CodeXGLUE defect labels are not automatically security vulnerability labels. Do not call the resulting precision/recall security-vulnerability performance without re-annotation. |
| code_x_glue_code_refinement | repair_pairs | Before/after code refinement comparisons can measure rule disappearance, NOT proven functional or exploit-based security repair. |
| swe_bench_verified | secret_probe | Current adapter scans patch/test-patch text for secret-scanner noise; it does NOT reproduce full SWE-bench Verified repair correctness. |
| code_security_vulnerability | vulnerability_detection | Candidate labeled vulnerability dataset; audit label provenance, supported language coverage and train/test leakage. |
| diversevul | vulnerability_detection | Candidate C/C++ vulnerability labels; verify original license and dataset duplication/selection limitations. |
| big_vul | vulnerability_detection | Candidate CVE dataset; verify upstream licenses, duplicates and release/temporal leakage. |
| devign | vulnerability_detection | Candidate C-code defect/vulnerability benchmark; verify true labels and representativeness before any claims. |

Implementation evidence:

- crates/dataset-benchmark/src/lib.rs evaluates locally present Parquet files only after size/SHA-256 catalog checks; defaults include split=test, max_samples=2,000 and a sample stride. A strided subset must NOT be misrepresented as a full-dataset result.
- crates/dataset-benchmark/src/metrics.rs computes vulnerability confusion metrics, CWE/rule diagnostics and repair-pair rule-change statistics, not an exploit oracle.
- crates/dataset-benchmark/src/report.rs explicitly describes public labels as noisy and reported values as regression signals.
- crates/web-security-testing/tests/local_lab.rs contains security_readiness_benchmark with seven synthetic loopback object-policy cases, not a population security benchmark.

## Dataset decision for MRRA paper

The primary study needs **independent per-patch exploit/reproducer and functional oracles**, whereas existing catalog tasks often cover only source labels or rule noise. Therefore these catalog datasets are supporting/regression datasets, not automatically eligible primary ground truth for RQ1–RQ4.

Before selecting Vul4Py, PVBench, Vul4J or another benchmark: verify source version/date, actual artifact availability, exact license, executable oracle, supported platform, safe local execution and per-case equivalence under all tested policies. Register exclusions *before* policy outcomes are inspected. Freeze eligible cases and report every excluded/missing case.

Use a pilot of 15–20 cases only to validate harness and feasibility, then power/precision justify a primary sample. Do not manufacture the number or claims of evaluated cases. Publishing source code or vulnerability payloads requires permission and safe redaction; keep private raw data untracked.

## Independent labels must be distinct from tool verdicts

A CodeTwin finding, approved patch, valid signature, clean static report or CI success cannot itself establish a correct security repair. The independent oracle should provide: post-patch exploit reproduction outcome, functional-regression outcome, patch/approved-scope integrity, and evidence freshness. Reviewer adjudication and applicability decisions must be recorded. Unknown or inconclusive oracle outcomes cannot silently become safe negatives.
