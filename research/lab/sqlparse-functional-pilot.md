# sqlparse project-level functional oracle candidate

This executable checks eight ordinary API behaviors on a locally supplied source snapshot. It uses no third-party test dependency and verifies that the imported package originates from the supplied workspace. Exit 0 means these controls passed; exit 1 means a control failed; exit 2 means the source or runtime was unavailable. These controls are not a complete upstream regression suite or a security oracle.

Prepare the exact before/after source trees using the existing stage_sources tool and independently verify their manifests. In an isolated offline VM, run the script with the respective source workspace as its argument:

    python research/lab/sqlparse_functional_oracle.py --workspace /lab/pairs/sqlparse/vulnerable
    python research/lab/sqlparse_functional_oracle.py --workspace /lab/pairs/sqlparse/fixed

The script can also be installed as the reviewed functional executable in the existing oracle Dockerfile context. The security executable remains independently reviewed and separate.

## Actual local work on 2026-11-26

- The existing component microbenchmark was re-executed, collecting another 72 timing samples and six equal ordinary component controls. The largest tested condition had medians 27,140,539 ns before and 24,116 ns after. These are component timings, not CodeTwin performance.
- Local source-staging and pytest receipt-classification fixture tests each passed again; the temporary test copies used direct module imports instead of the repository package import paths.
- The new project-level functional script compiled locally and returned unavailable (exit 2) for a missing source tree, as intended.
- Direct GitHub archive download failed (DNS unavailable in the local execution container); the PyPI archive download also failed. Docker CLI remains unavailable. No actual project-level functional control, security oracle, full benchmark or paired CodeTwin policy evaluation has been executed.

Raw repeat samples: [repeat receipt](../protocol/sqlparse-component-repeat-2026-11-26.json). Do not use either component microbenchmark as publication-grade repair-verification evidence.
